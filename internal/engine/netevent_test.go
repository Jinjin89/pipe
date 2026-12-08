// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/control"
)

func testUplink(name string, index int, addresses ...string) *control.Interface {
	iface := &control.Interface{Name: name, Index: index}
	for _, address := range addresses {
		iface.Addresses = append(iface.Addresses, netip.MustParsePrefix(address))
	}
	return iface
}

func TestNetworkFunnelSuppressesOnlyDNSEchoes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var events []NetworkEvent
		var resets, legacy int
		instance := &Instance{}
		instance.events.changed = func(bool, uint64) { resets++ }
		stop := instance.OnNetworkEvent(func(event NetworkEvent) { events = append(events, event) })
		defer instance.OnNetworkChange(func() { legacy++ })()
		defer instance.events.close()
		uplink := testUplink("en0", 1, "192.0.2.1/24", "2001:db8::1/64")
		same := testUplink("en0", 1, "2001:db8::1/64", "192.0.2.1/24")
		instance.events.start(uplink)
		instance.SuppressSelfDNSChange(time.Second)
		instance.events.observe(same, 0)
		if len(events) != 0 || resets != 0 || legacy != 0 {
			t.Fatalf("suppressed echo published %+v with %d resets and %d legacy events", events, resets, legacy)
		}
		newUplink := testUplink("en7", 2, "192.0.2.2/24")
		instance.events.observe(newUplink, 0)
		if want := []NetworkEvent{{InterfaceChanged: true}}; !slices.Equal(events, want) || resets != 1 || legacy != 1 {
			t.Fatalf("interface switch published %+v with %d resets and %d legacy events", events, resets, legacy)
		}
		time.Sleep(time.Second)
		instance.events.observe(newUplink, 0)
		if want := []NetworkEvent{{InterfaceChanged: true}, {DNSOnly: true}}; !slices.Equal(events, want) || resets != 1 || legacy != 1 {
			t.Fatalf("DNS notification published %+v with %d resets and %d legacy events", events, resets, legacy)
		}
		stop()
		instance.events.observe(newUplink, 0)
		if len(events) != 2 {
			t.Fatal("unsubscribed reader received another event")
		}
	})
}

func TestNetworkFunnelCoalescesAddressChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		resets := make(chan time.Duration, 8)
		funnel := networkEventFunnel{changed: func(bool, uint64) { resets <- time.Since(start) }}
		defer funnel.close()
		funnel.start(testUplink("en0", 1, "192.0.2.1/24"))
		funnel.observe(testUplink("en0", 1, "192.0.2.2/24"), 0)
		time.Sleep(addressChangeDebounce / 2)
		funnel.observe(testUplink("en0", 1, "192.0.2.3/24"), 0)
		time.Sleep(addressChangeDebounce)
		synctest.Wait()
		first := addressChangeDebounce + addressChangeDebounce/2
		checkResetAt := func(want time.Duration) {
			t.Helper()
			select {
			case got := <-resets:
				if got != want {
					t.Fatalf("reset at %v, want %v", got, want)
				}
			default:
				t.Fatalf("no reset at %v", want)
			}
		}
		checkResetAt(first)
		funnel.observe(testUplink("en0", 1, "192.0.2.4/24"), 0)
		time.Sleep(addressChangeDebounce)
		synctest.Wait()
		if len(resets) != 0 {
			t.Fatal("same-interface reset bypassed minimum spacing")
		}
		time.Sleep(addressResetInterval - addressChangeDebounce)
		synctest.Wait()
		checkResetAt(first + addressResetInterval)
		funnel.observe(testUplink("en0", 1, "192.0.2.5/24"), 0)
		funnel.observe(testUplink("en7", 2, "192.0.2.6/24"), 0)
		checkResetAt(first + addressResetInterval)
		time.Sleep(addressResetInterval)
		synctest.Wait()
		if len(resets) != 0 {
			t.Fatal("interface switch left an obsolete reset scheduled")
		}
	})
}

func TestNetworkFunnelVerifiesSuppressedDNSOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const window = 3 * time.Second
		events := make(chan NetworkEvent, 8)
		funnel := networkEventFunnel{}
		defer funnel.close()
		funnel.subscribe(func(event NetworkEvent) { events <- event })
		uplink := testUplink("en0", 1, "192.0.2.1/24")
		funnel.start(uplink)
		funnel.suppressDNS(window)
		funnel.observe(uplink, 0)
		time.Sleep(time.Second)
		funnel.suppressDNS(window)
		funnel.observe(uplink, 0)
		funnel.observe(uplink, 0)
		time.Sleep(window - time.Second)
		synctest.Wait()
		if len(events) != 0 {
			t.Fatal("verification ran before the extended window expired")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(events) != 1 || (<-events) != (NetworkEvent{DNSOnly: true}) {
			t.Fatal("expected one trailing DNS-only verification")
		}
		funnel.suppressDNS(window)
		funnel.observe(uplink, 0)
		funnel.close()
		time.Sleep(window)
		synctest.Wait()
		if len(events) != 0 {
			t.Fatal("closed funnel published DNS verification")
		}
	})
}

func TestFilteredInterfaceMonitorOnlyDeliversPhysicalChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		funnel := &networkEventFunnel{}
		monitor := &filteredInterfaceMonitor{funnel: funnel}
		funnel.notifyNative = monitor.notify
		defer monitor.Close()
		events := make(chan NetworkEvent, 8)
		funnel.subscribe(func(event NetworkEvent) { events <- event })
		type notification struct {
			iface *control.Interface
			flags int
		}
		native := make(chan notification, 8)
		callback := monitor.RegisterCallback(func(iface *control.Interface, flags int) {
			native <- notification{iface, flags}
		})
		defer monitor.UnregisterCallback(callback)
		wired := testUplink("en0", 1, "192.0.2.1/24", "2001:db8::1/64")
		funnel.start(wired)
		funnel.observe(testUplink("en0", 1, "2001:db8::1/64", "192.0.2.1/24"), 1)
		if len(native) != 0 || len(events) != 1 || (<-events) != (NetworkEvent{DNSOnly: true}) {
			t.Fatal("DNS-only callback must reach only Pipe subscribers")
		}
		funnel.observe(nil, 2)
		wifi := testUplink("en7", 7, "192.0.2.2/24")
		funnel.observe(wifi, 3)
		if len(native) != 2 || (<-native) != (notification{nil, 2}) || (<-native) != (notification{wifi, 3}) {
			t.Fatal("native subscribers missed the immediate pause and wake notifications")
		}
		funnel.observe(testUplink("en7", 7, "192.0.2.3/24"), 4)
		time.Sleep(addressChangeDebounce / 2)
		latest := testUplink("en7", 7, "192.0.2.4/24")
		funnel.observe(latest, 5)
		time.Sleep(addressChangeDebounce)
		synctest.Wait()
		if len(native) != 0 {
			t.Fatal("address chatter bypassed the native reset interval")
		}
		time.Sleep(addressResetInterval)
		synctest.Wait()
		if len(native) != 1 || (<-native) != (notification{latest, 5}) {
			t.Fatal("native subscribers missed the single coalesced address change")
		}
		if len(events) != 3 {
			t.Fatalf("Pipe received %d physical updates, want 3", len(events))
		}
		for range 3 {
			if got := <-events; got != (NetworkEvent{InterfaceChanged: true}) {
				t.Fatalf("Pipe received %+v, want physical change", got)
			}
		}
	})
}

func TestFilteredInterfaceMonitorDeliversLinkPropertyChanges(t *testing.T) {
	for _, change := range []string{"MTU", "flags", "MAC address"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				funnel := &networkEventFunnel{}
				monitor := &filteredInterfaceMonitor{funnel: funnel}
				funnel.notifyNative = monitor.notify
				defer monitor.Close()
				received := make(chan *control.Interface, 2)
				callback := monitor.RegisterCallback(func(iface *control.Interface, _ int) { received <- iface })
				defer monitor.UnregisterCallback(callback)
				uplink := testUplink("en0", 1, "192.0.2.5/24")
				uplink.MTU = 1500
				uplink.Flags = net.FlagUp
				uplink.HardwareAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
				funnel.start(uplink)
				funnel.suppressDNS(3 * time.Second)
				updated := *uplink
				switch change {
				case "MTU":
					updated.MTU = 1280
				case "flags":
					updated.Flags |= net.FlagMulticast
				case "MAC address":
					// The cached identity owns its link-layer address bytes.
					updated.HardwareAddr[5] = 2
				}
				funnel.observe(&updated, 0)
				time.Sleep(addressChangeDebounce)
				synctest.Wait()
				if len(received) != 1 || <-received != &updated {
					t.Fatalf("native subscriber missed the %s change", change)
				}
			})
		})
	}
}

func TestFilteredInterfaceMonitorIgnoresIPv6PrivacyAddressRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		funnel := &networkEventFunnel{}
		monitor := &filteredInterfaceMonitor{funnel: funnel}
		funnel.notifyNative = monitor.notify
		defer monitor.Close()
		callback := monitor.RegisterCallback(func(*control.Interface, int) { t.Error("DNS notification reset the native subscriber") })
		defer monitor.UnregisterCallback(callback)
		dnsEvents := make(chan NetworkEvent, 2)
		funnel.subscribe(func(event NetworkEvent) { dnsEvents <- event })
		uplink := testUplink("en0", 1, "192.0.2.5/24", "2001:db8:42::1/64", "2001:db8:42::20/128")
		funnel.start(uplink)
		funnel.suppressDNS(3 * time.Second)
		rotated := testUplink("en0", 1, "2001:db8:42::a3/128", "192.0.2.5/24")
		funnel.observe(rotated, 0)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if len(dnsEvents) != 1 || (<-dnsEvents) != (NetworkEvent{DNSOnly: true}) {
			t.Fatal("IPv6 privacy rotation should leave one trailing DNS-only verification")
		}
	})
}

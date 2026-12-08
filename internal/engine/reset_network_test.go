// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
)

func TestInstanceResetNetwork(t *testing.T) {
	absent, empty := (*Instance)(nil), new(Instance)
	absent.ResetNetwork()
	empty.ResetNetwork()
	if absent.ResetNetworkForSleep(time.Second) || empty.ResetNetworkForSleep(time.Second) {
		t.Fatal("reset reported success without an engine")
	}
	for _, state := range []string{"canceled", "closed"} {
		t.Run(state, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			instance, bootstrap, lan := newResetNetworkTestInstance(t, ctx)
			relay := instance.relay
			nativeUpdate := instance.vpn.monitor.callbacks.Front().Value
			uplink := &control.Interface{Name: "en0", Index: 4}
			nativeUpdate(uplink, 0)
			instance.ResetNetwork()
			if instance.ResetNetworkForSleep(time.Second) || relay.generation != 0 || instance.lastNativeReset.Load() != 0 {
				t.Fatal("reset ran before the engine started")
			}
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA)
			answer := bootstrapAddressReply(query, "203.0.113.7")
			record := &bootstrapRecord{response: answer, refresh: time.Now().Add(time.Minute), err: errors.New("previous refresh failed")}
			bootstrap.cache[query.Question[0]] = record
			lan.hasServers = true
			relay.retryAt = time.Now().Add(time.Minute)
			relay.lastDial["fast"] = "via"
			relay.fastStalled = true

			instance.ResetNetwork()
			if relay.generation != 1 || !relay.retryAt.IsZero() || relay.fastStalled || instance.RelayState("fast") != "pending" {
				t.Fatal("network reset did not clear the relay state")
			}
			if bootstrap.generation != 1 || !record.refresh.IsZero() || record.err != nil || record.response != answer {
				t.Fatal("network reset did not invalidate the bootstrap lookup while retaining its answer")
			}
			if lan.generation != 1 || lan.hasServers {
				t.Fatal("network reset did not invalidate the LAN DNS servers")
			}

			if state == "canceled" {
				cancel()
			} else {
				start := make(chan struct{})
				var resets sync.WaitGroup
				for range 8 {
					resets.Go(func() {
						<-start
						nativeUpdate(uplink, 0)
						instance.ResetNetwork()
					})
				}
				close(start)
				err := instance.Close()
				resets.Wait()
				if err != nil {
					t.Fatal(err)
				}
			}
			generation := relay.generation
			lastNativeReset := instance.lastNativeReset.Load()
			nativeUpdate(uplink, 0)
			instance.ResetNetwork()
			if instance.ResetNetworkForSleep(time.Second) || relay.generation != generation || bootstrap.generation != generation || lan.generation != generation {
				t.Errorf("%s instance changed generations during reset", state)
			}
			if instance.lastNativeReset.Load() != lastNativeReset {
				t.Errorf("%s instance accepted a native network update", state)
			}
		})
	}
}

func TestInstanceResetNetworkForSleep(t *testing.T) {
	const slept = 10 * time.Second
	const updateTime = time.Minute
	uplink := &control.Interface{Name: "en0", Index: 4}
	for _, test := range []struct {
		name        string
		iface       *control.Interface
		sinceUpdate time.Duration
		wantReset   bool
	}{
		{"post-wake notification", uplink, time.Second, false},
		{"missing interface", nil, time.Second, true},
		{"pre-sleep notification", uplink, slept + time.Second, true},
		{"sleep boundary", uplink, slept, true},
		{"clock regression", uplink, -time.Second, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			instance, bootstrap, lan := newResetNetworkTestInstance(t, t.Context())
			monitor := &instance.vpn.monitor
			callbacks := monitor.callbacks.Array()
			if len(callbacks) != 1 {
				t.Fatalf("got %d callbacks before start, want one native reset observer", len(callbacks))
			}
			now := uint64(updateTime)
			instance.continuousNs = func() uint64 { return now }
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			// Deliver the notification to Pipe's observer. sing-box's own
			// interface handling runs independently of this test.
			callbacks[0](test.iface, 0)
			now = uint64(updateTime + test.sinceUpdate)
			if got := instance.ResetNetworkForSleep(slept); got != test.wantReset {
				t.Fatalf("ResetNetworkForSleep() = %t, want %t", got, test.wantReset)
			}
			var wantGeneration uint64
			if test.wantReset {
				wantGeneration = 1
			}
			wantRelayGeneration := wantGeneration
			if test.iface != nil {
				wantRelayGeneration++
			}
			if instance.relay.generation != wantRelayGeneration || bootstrap.generation != wantGeneration || lan.generation != wantGeneration {
				t.Fatalf("generations after wake: relay=%d bootstrap=%d LAN=%d, want relay=%d bootstrap/LAN=%d", instance.relay.generation, bootstrap.generation, lan.generation, wantRelayGeneration, wantGeneration)
			}
			if !test.wantReset {
				instance.ResetNetwork()
				if instance.relay.generation != wantRelayGeneration+1 || bootstrap.generation != 1 || lan.generation != 1 {
					t.Fatal("recent native reset suppressed an unconditional reset")
				}
			}
			if err := instance.Close(); err != nil {
				t.Fatal(err)
			}
			if got := monitor.callbacks.Len(); got != 0 {
				t.Errorf("engine left %d monitor callbacks after Close", got)
			}
		})
	}
}

func TestInstanceResetNetworkClearsReverseMapping(t *testing.T) {
	const host, fakeHost = "cached.example", "proxied.example"
	const slept = 10 * time.Second
	address := netip.MustParseAddr("192.0.2.80")
	for _, reset := range []string{"explicit", "wake", "native", "tier"} {
		t.Run(reset, func(t *testing.T) {
			fakeIP := &FakeIP{}
			t.Cleanup(func() { _ = fakeIP.Close() })
			instance, err := New(t.Context(), Options{
				VPN:    &VPNOptions{Platform: &testVPNPlatform{network: "{}"}},
				FakeIP: fakeIP,
				Config: Object{
					"log": Object{"disabled": true},
					"outbounds": []Object{
						{"type": "direct", "tag": "fast"},
						{"type": "direct", "tag": "stealth"},
						{"type": "selector", "tag": "proxy", "outbounds": []string{"fast", "stealth"}, "default": "fast"},
					},
					"dns": Object{
						"servers": []Object{
							{"type": "hosts", "tag": TestHostsTag, "predefined": map[string]netip.Addr{host: address}},
							{"type": "fakeip", "tag": "fake-ip", "inet4_range": "198.18.0.0/15"},
						},
						"final":           TestHostsTag,
						"reverse_mapping": true,
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = instance.Close() })
			nativeUpdate := instance.vpn.monitor.callbacks.Front().Value
			instance.continuousNs = func() uint64 { return uint64(time.Minute) }
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			router := service.FromContext[adapter.DNSRouter](instance.ctx)
			resolveHost := func() {
				t.Helper()
				query := new(mDNS.Msg).SetQuestion(mDNS.Fqdn(host), mDNS.TypeA)
				response, err := router.Exchange(t.Context(), query, adapter.DNSQueryOptions{})
				if got := adapter.DNSResponseAddresses(response); err != nil || len(got) != 1 || got[0] != address {
					t.Fatalf("hosts lookup returned %v, %v; want %s", got, err, address)
				}
				if name, ok := router.LookupReverseMapping(address); !ok || name != host {
					t.Fatalf("hosts answer initialized reverse mapping to (%q, %t), want %q", name, ok, host)
				}
			}
			resolveHost()
			transports := service.FromContext[adapter.DNSTransportManager](instance.ctx)
			store := transports.FakeIP().Store()
			fakeAddress, err := store.Create(fakeHost, false)
			if err != nil {
				t.Fatal(err)
			}

			switch reset {
			case "explicit":
				instance.ResetNetwork()
			case "wake":
				if !instance.ResetNetworkForSleep(slept) {
					t.Fatal("wake reset was skipped")
				}
			case "native":
				nativeUpdate(nil, 0)
				if name, ok := router.LookupReverseMapping(address); !ok || name != host {
					t.Fatal("missing default interface cleared the DNS reverse mapping")
				}
				nativeUpdate(&control.Interface{Name: "en0", Index: 4}, 0)
			case "tier":
				if err := instance.SelectTier("fast"); err != nil {
					t.Fatal(err)
				}
				if name, ok := router.LookupReverseMapping(address); !ok || name != host {
					t.Fatal("re-selecting the current tier cleared the DNS reverse mapping")
				}
				if err := instance.SelectTier("stealth"); err != nil {
					t.Fatal(err)
				}
			}
			if name, ok := router.LookupReverseMapping(address); ok || name != "" {
				t.Fatalf("DNS reverse mapping after reset = (%q, %t), want empty", name, ok)
			}
			if name, ok := store.Lookup(fakeAddress); !ok || name != fakeHost {
				t.Fatalf("FakeIP reverse lookup after reset = (%q, %t), want %q", name, ok, fakeHost)
			}
			if got, err := store.Create(fakeHost, false); err != nil || got != fakeAddress {
				t.Fatalf("FakeIP allocation after reset = %s, %v; want %s", got, err, fakeAddress)
			}
			if reset == "native" {
				resolveHost()
				if instance.ResetNetworkForSleep(slept) {
					t.Fatal("wake reset repeated the native reset")
				}
				if name, ok := router.LookupReverseMapping(address); !ok || name != host {
					t.Fatal("coalesced wake discarded the new DNS reverse mapping")
				}
			}
		})
	}
}

func TestDebouncedPreSleepInterfaceUpdatePreservesRawTimestamp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rawTime = time.Minute
		const slept = 10 * time.Second
		instance, bootstrap, _ := newResetNetworkTestInstance(t, t.Context())
		nativeUpdate := instance.vpn.monitor.callbacks.Front().Value
		now := uint64(rawTime)
		instance.continuousNs = func() uint64 { return now }
		if err := instance.Start(); err != nil {
			t.Fatal(err)
		}
		instance.events.start(testUplink("en0", 1, "192.0.2.1/24"))
		nativeUpdate(testUplink("en0", 1, "192.0.2.2/24"), 0)
		now = uint64(rawTime + slept + time.Second)
		time.Sleep(addressChangeDebounce)
		synctest.Wait()
		if got := instance.lastNativeReset.Load(); got != uint64(rawTime) {
			t.Fatalf("debounced event stamped %v, want %v", time.Duration(got), rawTime)
		}
		if !instance.ResetNetworkForSleep(slept) || bootstrap.generation != 1 {
			t.Fatal("debounced pre-sleep update suppressed the wake reset")
		}
	})
}

func newResetNetworkTestInstance(t *testing.T, ctx context.Context) (*Instance, *bootstrapDNS, *lanDNS) {
	t.Helper()
	instance, err := New(ctx, Options{
		VPN: &VPNOptions{Platform: &testVPNPlatform{network: "{}"}},
		Config: Object{
			"log": Object{"disabled": true},
			"dns": Object{"servers": []Object{
				{"type": "https", "tag": "doh", "server": "192.0.2.53"},
				{"type": BootstrapDNSType, "tag": "bootstrap", "hosts": []string{bootstrapTestHost}, "upstreams": []string{"doh"}},
				{"type": LANDNSType, "tag": "lan"},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	instance.relay = newRelayState(Relay{Host: "192.0.2.2", Tags: []string{"fast"}})
	transports := service.FromContext[adapter.DNSTransportManager](instance.ctx)
	bootstrap, _ := transports.Transport("bootstrap")
	lan, _ := transports.Transport("lan")
	return instance, bootstrap.(*bootstrapDNS), lan.(*lanDNS)
}

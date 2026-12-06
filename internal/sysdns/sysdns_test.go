// SPDX-License-Identifier: GPL-3.0-or-later

package sysdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type dnsCommandRecorder struct {
	calls   []string
	outputs map[string]string
	fail    map[string]error
	before  func(string)
}

func (r *dnsCommandRecorder) run(name string, args ...string) (string, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	r.calls = append(r.calls, call)
	if r.before != nil {
		r.before(call)
	}
	if err := r.fail[call]; err != nil {
		return "", err
	}
	if output, ok := r.outputs[call]; ok {
		return output, nil
	}
	return "", nil
}

func baseDNSCommands() map[string]string {
	return map[string]string{
		listNetworkServices: networkServicesHeader + "Wi-Fi\n*Old VPN\nEthernet\n",
		getWiFiDNS:          "192.168.1.1\nfe80::1%en0\n",
		"/usr/sbin/networksetup -getdnsservers Ethernet":  "There aren't any DNS Servers set on Ethernet.\n",
		"/usr/sbin/scutil show State:/Network/Global/DNS": "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n    1 : fe80::1%en0\n  }\n}\n",
	}
}

func TestOwnerLockExclusionAndCancellation(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("flock-based ownership is available on Darwin and Linux")
	}
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "private", "dns.armed")
		first := New(Networksetup{}, path)
		second := New(Networksetup{}, path)
		release, err := first.TryAcquireOwner()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if releaseOther, err := second.TryAcquireOwner(); !errors.Is(err, ErrDNSOwned) {
			if releaseOther != nil {
				releaseOther()
			}
			t.Fatalf("TryAcquireOwner while held returned %v, want %v", err, ErrDNSOwned)
		}
		if info, err := os.Stat(path + ".lock"); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("owner lock permissions: %v, %v", info, err)
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			unlock, err := second.AcquireOwner(ctx)
			if unlock != nil {
				unlock()
			}
			done <- err
		}()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("AcquireOwner returned while the lock was held: %v", err)
		default:
		}
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("AcquireOwner returned %v, want context.Canceled", err)
			}
		default:
			t.Fatal("AcquireOwner remained blocked after cancellation")
		}

		go func() {
			unlock, err := second.AcquireOwner(t.Context())
			if unlock != nil {
				unlock()
			}
			done <- err
		}()
		synctest.Wait()
		release()
		release()
		if err := <-done; err != nil {
			t.Fatalf("waiting owner could not acquire released lock: %v", err)
		}
	})
}

func TestSetSavesAndSetsEnabledServicesBeforeApplying(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	recorder.before = func(call string) {
		if strings.Contains(call, "-setdnsservers") {
			if _, err := os.Stat(path); err != nil {
				t.Errorf("armed snapshot must exist before apply: %v", err)
			}
		}
	}
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("armed file permissions: %v, %v", info, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file armedFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	var saved macSnapshot
	if err := json.Unmarshal(file.Saved, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Services) != 2 || saved.Services[0].Name != "Wi-Fi" || saved.Services[1].Name != "Ethernet" ||
		!saved.Services[1].Automatic || !reflect.DeepEqual(saved.Global, []string{"192.168.1.1", "fe80::1%en0"}) {
		t.Fatalf("captured DNS state: %+v", saved)
	}
	all := strings.Join(recorder.calls, "\n")
	for _, want := range []string{
		"/usr/sbin/networksetup -setdnsservers Wi-Fi 172.19.0.2",
		"/usr/sbin/networksetup -setdnsservers Ethernet 172.19.0.2",
		"/usr/bin/dscacheutil -flushcache",
		"/usr/bin/killall -HUP mDNSResponder",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing command %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "Old VPN") {
		t.Fatalf("disabled service was changed:\n%s", all)
	}
}

func TestSetRejectsNoEnabledServices(t *testing.T) {
	for _, test := range []struct {
		name     string
		services string
	}{
		{"header only", networkServicesHeader},
		{"disabled Wi-Fi", networkServicesHeader + "*Wi-Fi\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			recorder := &dnsCommandRecorder{outputs: map[string]string{listNetworkServices: test.services}}
			manager := New(Networksetup{Run: recorder.run}, path)
			if err := manager.Set(); !errors.Is(err, ErrNoNetworkServices) {
				t.Fatalf("Set returned %v, want %v", err, ErrNoNetworkServices)
			}
			if want := []string{listNetworkServices}; !slices.Equal(recorder.calls, want) {
				t.Fatalf("Set commands = %v, want %v", recorder.calls, want)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("Set left an armed snapshot: %v", err)
			}
		})
	}
}

func TestRestoreUsesEmptyForAutomaticDNS(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.calls = nil
	if err := manager.Restore(); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(recorder.calls, "\n")
	if !strings.Contains(all, "/usr/sbin/networksetup -setdnsservers Ethernet Empty") ||
		!strings.Contains(all, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0") {
		t.Fatalf("saved DNS settings were not restored:\n%s", all)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("armed file remains after restore: %v", err)
	}
}

func TestRestoreAndRepairRetainSnapshotWithNoServices(t *testing.T) {
	for _, test := range []struct {
		name    string
		restore func(*Manager) error
	}{
		{"restore", (*Manager).Restore},
		{"repair", (*Manager).Repair},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			const saved = `{"saved":{"services":[{"name":"Wi-Fi","servers":["192.168.1.1"]}],"resolver":"` + TUNDNSAddress + `"}}`
			if err := os.WriteFile(path, []byte(saved), 0600); err != nil {
				t.Fatal(err)
			}
			recorder := &dnsCommandRecorder{outputs: map[string]string{
				listNetworkServices: networkServicesHeader,
				getWiFiDNS:          TUNDNSAddress + "\n",
			}}
			manager := New(Networksetup{Run: recorder.run}, path)
			if err := test.restore(manager); !errors.Is(err, ErrNoNetworkServices) {
				t.Fatalf("empty inventory returned %v, want %v", err, ErrNoNetworkServices)
			}
			if want := []string{listNetworkServices}; !slices.Equal(recorder.calls, want) {
				t.Fatalf("empty inventory commands = %v, want %v", recorder.calls, want)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != saved {
				t.Fatalf("empty inventory changed the snapshot: %q, %v", got, err)
			}

			recorder.outputs[listNetworkServices] = networkServicesHeader + "*Wi-Fi\n"
			recorder.calls = nil
			if err := test.restore(manager); err != nil {
				t.Fatalf("restoring disabled Wi-Fi: %v", err)
			}
			if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1") {
				t.Fatalf("disabled Wi-Fi DNS was not restored: %v", recorder.calls)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("snapshot remains after restoring disabled Wi-Fi: %v", err)
			}
		})
	}
}

func TestRepairRestoresLegacyTunnelResolver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	saved := []byte(`{"saved":{"services":[{"name":"Wi-Fi","automatic":true}]}}`)
	if err := os.WriteFile(path, saved, 0600); err != nil {
		t.Fatal(err)
	}
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Wi-Fi"] = "223.5.5.5\n"
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Repair(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(recorder.calls, "\n"), "-setdnsservers Wi-Fi Empty") {
		t.Fatalf("legacy DNS was not restored: %v", recorder.calls)
	}
}

func TestRepairOnlyRestoresServicesStillPointingAtPipe(t *testing.T) {
	outputs := baseDNSCommands()
	recorder := &dnsCommandRecorder{outputs: outputs}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Wi-Fi"] = TUNDNSAddress + "\n"
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Ethernet"] = "9.9.9.9\n"
	recorder.calls = nil
	if err := manager.Repair(); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(recorder.calls, "\n")
	if !strings.Contains(all, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0") || strings.Contains(all, "-setdnsservers Ethernet") {
		t.Fatalf("repair must only restore Pipe-owned DNS settings:\n%s", all)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("armed file remains after repair: %v", err)
	}
}

func TestRepairKeepsOnlyServicesThatFailedToRestore(t *testing.T) {
	outputs := baseDNSCommands()
	recorder := &dnsCommandRecorder{outputs: outputs}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Wi-Fi"] = TUNDNSAddress + "\n"
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Ethernet"] = TUNDNSAddress + "\n"
	recorder.fail = map[string]error{"/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0": os.ErrPermission}
	recorder.calls = nil
	if err := manager.Repair(); err == nil {
		t.Fatal("expected a per-service restore error")
	}
	all := strings.Join(recorder.calls, "\n")
	if !strings.Contains(all, "/usr/sbin/networksetup -setdnsservers Ethernet Empty") {
		t.Fatalf("repair stopped before later services:\n%s", all)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("partial snapshot was not retained: %v", err)
	}
	var file armedFile
	var saved macSnapshot
	if json.Unmarshal(data, &file) != nil || json.Unmarshal(file.Saved, &saved) != nil ||
		len(saved.Services) != 1 || saved.Services[0].Name != "Wi-Fi" {
		t.Fatalf("snapshot should retain only failed service: %s", data)
	}
	delete(recorder.fail, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0")
	if err := manager.Repair(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("armed file remains after retry: %v", err)
	}
}

func TestRepairKeepsFullSnapshotWhenEveryRestoreFails(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Wi-Fi"] = TUNDNSAddress + "\n"
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Ethernet"] = TUNDNSAddress + "\n"
	recorder.fail = map[string]error{
		"/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0": os.ErrPermission,
		"/usr/sbin/networksetup -setdnsservers Ethernet Empty":                os.ErrPermission,
	}
	if err := manager.Repair(); err == nil {
		t.Fatal("expected restore failure")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("full failed snapshot was removed: %v", err)
	}
	var file armedFile
	var saved macSnapshot
	if json.Unmarshal(data, &file) != nil || json.Unmarshal(file.Saved, &saved) != nil || len(saved.Services) != 2 {
		t.Fatalf("full snapshot should remain after total failure: %s", data)
	}
}

func TestRestoreAndRepairContextCancelInFlightCommands(t *testing.T) {
	for _, tc := range []struct {
		name     string
		command  string
		repair   bool
		keepFrom int
		fail     string
	}{
		{name: "repair inventory", command: listNetworkServices, repair: true},
		{name: "repair DNS read", command: getWiFiDNS, repair: true},
		{name: "repair DNS write after first restore", command: "/usr/sbin/networksetup -setdnsservers Ethernet Empty", repair: true, keepFrom: 1},
		{name: "repair cache flush", command: flushDNSCache, repair: true},
		{name: "restore inventory", command: listNetworkServices},
		{name: "restore DNS write after first service", command: "/usr/sbin/networksetup -setdnsservers Ethernet Empty", keepFrom: 1},
		{name: "restore cache flush after write failure", command: flushDNSCache, keepFrom: 2, fail: "/usr/sbin/networksetup -setdnsservers USB LAN 192.168.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "dns.armed")
				file := struct {
					Saved macSnapshot `json:"saved"`
				}{Saved: macSnapshot{
					Services: []serviceDNS{
						{Name: "Wi-Fi", Servers: []string{"192.168.1.1"}},
						{Name: "Ethernet", Automatic: true},
						{Name: "USB LAN", Servers: []string{"192.168.2.1"}},
					},
					Global:   []string{"192.168.1.1"},
					Resolver: TUNDNSAddress,
				}}
				original, err := json.Marshal(file)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
				recorder := &dnsCommandRecorder{outputs: map[string]string{
					listNetworkServices: networkServicesHeader + "Wi-Fi\nEthernet\nUSB LAN\n",
					getWiFiDNS:          TUNDNSAddress + "\n",
					"/usr/sbin/networksetup -getdnsservers Ethernet": TUNDNSAddress + "\n",
					"/usr/sbin/networksetup -getdnsservers USB LAN":  TUNDNSAddress + "\n",
				}}
				if tc.fail != "" {
					recorder.fail = map[string]error{tc.fail: os.ErrPermission}
				}
				err = cancelDuringDNSCommand(t, recorder, tc.command, 1, func(ctx context.Context, backend Networksetup) error {
					manager := New(backend, path)
					if tc.repair {
						return manager.RepairContext(ctx)
					}
					return manager.RestoreContext(ctx)
				})
				if tc.fail != "" && !errors.Is(err, os.ErrPermission) {
					t.Fatalf("restore lost the earlier write failure: %v", err)
				}
				file.Saved.Services = file.Saved.Services[tc.keepFrom:]
				want, err := json.Marshal(file)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != string(want) {
					t.Fatalf("armed snapshot = %s, want %s, read error %v", got, want, err)
				}
			})
		})
	}
}

func cancelDuringDNSCommand(t *testing.T, recorder *dnsCommandRecorder, command string, occurrence int, run func(context.Context, Networksetup) error) error {
	t.Helper()
	started := make(chan struct{})
	backend := Networksetup{RunContext: func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := recorder.run(name, args...)
		if recorder.calls[len(recorder.calls)-1] == command {
			occurrence--
			if occurrence == 0 {
				close(started)
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-t.Context().Done():
					return "", t.Context().Err()
				}
			}
		}
		return out, err
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, backend) }()
	synctest.Wait()
	select {
	case <-started:
	default:
		t.Fatalf("DNS operation did not reach %s", command)
	}
	cancel()
	synctest.Wait()
	var err error
	select {
	case err = <-done:
	default:
		t.Fatal("DNS operation remained blocked after cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DNS operation returned %v, want context.Canceled", err)
	}
	if last := recorder.calls[len(recorder.calls)-1]; last != command {
		t.Fatalf("commands ran after cancellation: %q", recorder.calls)
	}
	return err
}

type legacyRepairBackend struct {
	Backend
	cancel context.CancelFunc
}

func (b legacyRepairBackend) RestoreIfApplied(json.RawMessage) (json.RawMessage, error) {
	b.cancel()
	return nil, nil
}

func TestRepairContextRetainsSnapshotWhenLegacyRepairIsCanceled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	const original = `{"saved":{"services":[{"name":"Wi-Fi","automatic":true}]}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	manager := New(legacyRepairBackend{cancel: cancel}, path)
	if err := manager.RepairContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RepairContext returned %v, want context.Canceled", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != original {
		t.Fatalf("canceled legacy repair changed the snapshot: %s, %v", got, err)
	}
}

func TestDamagedSnapshotPreservesArmedFile(t *testing.T) {
	for _, tc := range []struct{ name, contents string }{
		{"invalid envelope", "damaged"},
		{"missing saved value", ` { } `},
		{"null saved value", ` { "saved": null } `},
		{"array saved value", ` { "saved": [] } `},
		{"primitive saved value", ` { "saved": true } `},
		{"missing services", ` { "saved": {} } `},
		{"null services", ` { "saved": {"services": null} } `},
		{"invalid services", ` { "saved": {"services": "invalid"} } `},
		{"null service", ` { "saved": {"services": [null]} } `},
		{"blank name", ` { "saved": {"services": [{"name": " \t "}]} } `},
		{"name only", ` { "saved": {"services": [{"name": "Wi-Fi"}]} } `},
		{"automatic with manual servers", ` { "saved": {"services": [{"name": "Wi-Fi", "automatic": true, "servers": ["1.1.1.1"]}]} } `},
		{"invalid manual server", ` { "saved": {"services": [{"name": "Wi-Fi", "servers": ["1.1.1.1", "invalid"]}]} } `},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			if err := os.WriteFile(path, []byte(tc.contents), 0600); err != nil {
				t.Fatal(err)
			}
			recorder := &dnsCommandRecorder{}
			manager := New(Networksetup{Run: recorder.run}, path)
			for _, operation := range []func() error{manager.Set, manager.Repair, manager.Restore} {
				if err := operation(); !errors.Is(err, ErrDamagedArmedFile) {
					t.Fatalf("operation returned %v, want %v", err, ErrDamagedArmedFile)
				}
				if data, err := os.ReadFile(path); err != nil || string(data) != tc.contents {
					t.Fatalf("damaged armed file changed: %q, %v", data, err)
				}
			}
			if len(recorder.calls) != 0 {
				t.Fatalf("ran native commands with a damaged snapshot: %q", recorder.calls)
			}
		})
	}
}

func TestRepairAcceptsLegacyEmptyServices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	if err := os.WriteFile(path, []byte(`{"saved":{"services":[]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Repair(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy empty snapshot remains after repair: %v", err)
	}
}

func TestSetExtendsSnapshotWithoutRecapturingSavedServices(t *testing.T) {
	outputs := map[string]string{
		"/usr/sbin/networksetup -listallnetworkservices":  "An asterisk (*) denotes a network service is disabled.\nWi-Fi\n",
		"/usr/sbin/networksetup -getdnsservers Wi-Fi":     "192.168.1.1\n",
		"/usr/sbin/scutil show State:/Network/Global/DNS": "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n  }\n}\n",
	}
	recorder := &dnsCommandRecorder{outputs: outputs}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.outputs["/usr/sbin/networksetup -listallnetworkservices"] = "An asterisk (*) denotes a network service is disabled.\nWi-Fi\nEthernet\n"
	recorder.outputs["/usr/sbin/networksetup -getdnsservers Ethernet"] = "There aren't any DNS Servers set on Ethernet.\n"
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	var wifiReads, ethernetApplies int
	for _, call := range recorder.calls {
		if call == "/usr/sbin/networksetup -getdnsservers Wi-Fi" {
			wifiReads++
		}
		if call == "/usr/sbin/networksetup -setdnsservers Ethernet "+TUNDNSAddress {
			ethernetApplies++
		}
	}
	if wifiReads != 1 || ethernetApplies != 1 {
		t.Fatalf("saved service recaptured or new service unapplied: wifi reads=%d, ethernet applies=%d; calls=%v", wifiReads, ethernetApplies, recorder.calls)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file armedFile
	var saved macSnapshot
	if json.Unmarshal(data, &file) != nil || json.Unmarshal(file.Saved, &saved) != nil || len(saved.Services) != 2 ||
		saved.Services[0].Servers[0] != "192.168.1.1" || !saved.Services[1].Automatic ||
		!reflect.DeepEqual(saved.Global, []string{"192.168.1.1"}) {
		t.Fatalf("extended snapshot: %+v", saved)
	}
}

const (
	networkServicesHeader = "An asterisk (*) denotes a network service is disabled.\n"
	listNetworkServices   = "/usr/sbin/networksetup -listallnetworkservices"
	getNetworkLocation    = "/usr/sbin/networksetup -getcurrentlocation"
	getWiFiDNS            = "/usr/sbin/networksetup -getdnsservers Wi-Fi"
	getEthernetDNS        = "/usr/sbin/networksetup -getdnsservers Ethernet"
	showScutilServices    = "/usr/sbin/scutil show ^(Setup:/?|Setup:/Network/Service/[^/]+(/DNS)?)$ pattern"
	setWiFiDNS            = "/usr/sbin/networksetup -setdnsservers Wi-Fi " + TUNDNSAddress
	setEthernetDNS        = "/usr/sbin/networksetup -setdnsservers Ethernet " + TUNDNSAddress
	flushDNSCache         = "/usr/bin/dscacheutil -flushcache"
	reloadDNSResponder    = "/usr/bin/killall -HUP mDNSResponder"

	armedEthernetDNS = `  Setup:/Network/Service/ETHERNET-3456/DNS : <dictionary> {
    ServerAddresses : <array> {
      0 : 172.19.0.2
    }
  }
`
	ethernetScutil = `  Setup:/Network/Service/ETHERNET-3456 : <dictionary> {
    UserDefinedName : Ethernet
  }
`
	armedScutilSnapshot = `<dictionary> {
  Setup: : <dictionary> {
    CurrentSet : /Sets/SET-A
  }
  Setup:/ : <dictionary> {
    UserDefinedName : Location A
  }
  Setup:/Network/Service/WIFI-1234 : <dictionary> {
    Metadata : <array> {
      0 : <dictionary> {
        UserDefinedName : Nested
      }
    }
    UserDefinedName : Wi-Fi
  }
  Setup:/Network/Service/WIFI-1234/DNS : <dictionary> {
    Metadata : <dictionary> {
      ServerAddresses : <array> {
        0 : 1.1.1.1
      }
    }
    ServerAddresses : <array> {
      0 : 172.19.0.2
    }
  }
  Setup:/Network/Service/OLD-2345 : <dictionary> {
    UserDefinedName : Wi-Fi
    __INACTIVE__ : 1
  }
` + ethernetScutil + armedEthernetDNS + "}\n"
)

func armedDNSCommands() map[string]string {
	outputs := baseDNSCommands()
	outputs[getNetworkLocation] = "Location A\n"
	outputs[showScutilServices] = armedScutilSnapshot
	return outputs
}

func networkPreferencesXML(setID, location string, names map[string]string, members ...string) []byte {
	var services, links strings.Builder
	for id, name := range names {
		fmt.Fprintf(&services, "<key>%s</key><dict><key>UserDefinedName</key><string>%s</string></dict>", id, name)
	}
	for _, id := range members {
		fmt.Fprintf(&links, "<key>%s</key><dict><key>__LINK__</key><string>/NetworkServices/%s</string></dict>", id, id)
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CurrentSet</key><string>/Sets/%[1]s</string>
  <key>NetworkServices</key><dict>%[2]s</dict>
  <key>Sets</key><dict><key>%[1]s</key><dict>
    <key>UserDefinedName</key><string>%[3]s</string>
    <key>Network</key><dict><key>Service</key><dict>%[4]s</dict></dict>
  </dict></dict>
</dict></plist>`, setID, services.String(), location, links.String()))
}

func TestSetSkipsWritesWhenScutilVerifiesArmedServices(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		listNetworkServices, getNetworkLocation, showScutilServices,
		getWiFiDNS, getNetworkLocation, showScutilServices,
		getEthernetDNS, getNetworkLocation, showScutilServices,
		"/usr/sbin/scutil show State:/Network/Global/DNS",
		listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
		listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("first Set commands:\n%q\nwant:\n%q", recorder.calls, want)
	}

	want = []string{
		listNetworkServices, getNetworkLocation, showScutilServices,
		listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices, getNetworkLocation,
	}
	for range 2 {
		recorder.calls = nil
		if err := manager.Set(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(recorder.calls, want) {
			t.Fatalf("verified Set commands:\n%q\nwant:\n%q", recorder.calls, want)
		}
	}

	recorder.calls = nil
	manager = New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	want = []string{
		listNetworkServices, getNetworkLocation, showScutilServices,
		listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
		listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("first Set with an existing snapshot commands:\n%q\nwant:\n%q", recorder.calls, want)
	}
}

func TestSetContextReappliesAfterNoEnabledServices(t *testing.T) {
	for _, test := range []struct {
		name      string
		emptyRead int
		wantCalls []string
	}{
		{"extend", 1, []string{listNetworkServices}},
		{"apply", 2, []string{listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices}},
		{"verify armed services", 3, []string{
			listNetworkServices, getNetworkLocation, showScutilServices,
			listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
			path := filepath.Join(t.TempDir(), "dns.armed")
			manager := New(Networksetup{
				Run:            recorder.run,
				PrefsSignature: func() (string, bool) { return "committed", true },
			}, path)
			ctx := t.Context()
			if err := manager.SetContext(ctx); err != nil {
				t.Fatal(err)
			}
			if manager.applied.location == "" {
				t.Fatal("initial SetContext did not establish an armed fingerprint")
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			enabled := recorder.outputs[listNetworkServices]
			reads := 0
			recorder.before = func(call string) {
				if call == listNetworkServices {
					reads++
					if reads == test.emptyRead {
						recorder.outputs[listNetworkServices] = networkServicesHeader
					} else {
						recorder.outputs[listNetworkServices] = enabled
					}
				}
			}
			recorder.calls = nil
			if err := manager.SetContext(ctx); !errors.Is(err, ErrNoNetworkServices) {
				t.Fatalf("reconciliation returned %v, want %v", err, ErrNoNetworkServices)
			}
			if !slices.Equal(recorder.calls, test.wantCalls) {
				t.Fatalf("reconciliation commands = %v, want %v", recorder.calls, test.wantCalls)
			}
			if !reflect.DeepEqual(manager.applied, appliedFingerprint{}) {
				t.Fatalf("reconciliation retained the armed fingerprint: %+v", manager.applied)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != string(saved) {
				t.Fatalf("reconciliation changed the armed snapshot: %q, %v", after, err)
			}

			recorder.before = nil
			recorder.outputs[listNetworkServices] = enabled
			recorder.calls = nil
			// scutil and the preferences signature still match the original fingerprint.
			if err := manager.SetContext(ctx); err != nil {
				t.Fatalf("SetContext after services returned: %v", err)
			}
			if !slices.Contains(recorder.calls, setWiFiDNS) {
				t.Fatalf("SetContext did not reapply Wi-Fi DNS: %v", recorder.calls)
			}
		})
	}
}

func TestSetReappliesWhenPreferencesSignatureCannotBeVerified(t *testing.T) {
	for _, change := range []string{"between sets", "during scutil verification", "unavailable"} {
		t.Run(change, func(t *testing.T) {
			recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
			signature, available := "initial", true
			manager := New(Networksetup{
				Run: recorder.run,
				PrefsSignature: func() (string, bool) {
					return signature, available
				},
			}, filepath.Join(t.TempDir(), "dns.armed"))
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}

			// Keep returning the original armed Setup: snapshot.
			switch change {
			case "during scutil verification":
				reads := 0
				recorder.before = func(call string) {
					if call == showScutilServices {
						reads++
						if reads == 2 {
							signature = "updated"
						}
					}
				}
			case "unavailable":
				available = false
			default:
				signature = "updated"
			}
			checkReapply := func() {
				t.Helper()
				recorder.calls = nil
				if err := manager.Set(); err != nil {
					t.Fatal(err)
				}
				calls := strings.Join(recorder.calls, "\n")
				for _, want := range []string{setWiFiDNS, setEthernetDNS, flushDNSCache, reloadDNSResponder} {
					if !strings.Contains(calls, want) {
						t.Fatalf("Set did not reapply DNS with an unverifiable preferences signature: %q", recorder.calls)
					}
				}
				if strings.Contains(calls, "-getdnsservers") {
					t.Fatalf("Set recaptured saved DNS: %q", recorder.calls)
				}
			}
			checkReapply()

			recorder.before = nil
			if !available {
				// The previous write could not establish a signature.
				available = true
				checkReapply()
			}
			recorder.calls = nil
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			want := []string{
				listNetworkServices, getNetworkLocation, showScutilServices,
				listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices, getNetworkLocation,
			}
			if !reflect.DeepEqual(recorder.calls, want) {
				t.Fatalf("Set did not skip writes with the refreshed preferences signature: %q", recorder.calls)
			}
		})
	}
}

func TestSetKeepsDistinctBaselinesAcrossNetworkLocations(t *testing.T) {
	outputs := armedDNSCommands()
	outputs[listNetworkServices] = "Wi-Fi\n"
	locationA := strings.Replace(armedScutilSnapshot, ethernetScutil+armedEthernetDNS, "", 1)
	locationB := strings.NewReplacer("SET-A", "SET-B", "Location A", "Location B", "WIFI-1234", "WIFI-5678").Replace(locationA)
	outputs[showScutilServices] = locationA
	dnsByLocation := map[string]string{"Location A\n": "192.168.1.1", "Location B\n": "1.1.1.1"}
	recorder := &dnsCommandRecorder{outputs: outputs, before: func(call string) {
		location := outputs[getNetworkLocation]
		if call == getWiFiDNS {
			outputs[getWiFiDNS] = dnsByLocation[location] + "\n"
		}
		if resolver, write := strings.CutPrefix(call, "/usr/sbin/networksetup -setdnsservers Wi-Fi "); write {
			dnsByLocation[location] = resolver
		}
	}}
	path := filepath.Join(t.TempDir(), "dns.armed")
	backend := Networksetup{Run: recorder.run}
	manager := New(backend, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	home := readArmedMacSnapshot(t, path)
	if len(home.Services) != 1 || home.Services[0].ID != "WIFI-1234" || home.Services[0].Location != "Location A" {
		t.Fatalf("Home capture = %+v", home.Services)
	}

	outputs[getNetworkLocation] = "Location B\n"
	if err := manager.Set(); !errors.Is(err, ErrServicesChanged) || dnsByLocation["Location B\n"] != "1.1.1.1" {
		t.Fatalf("Set accepted Work while Setup still described Home: %v, DNS %v", err, dnsByLocation)
	}
	outputs[showScutilServices] = locationB
	raw, err := json.Marshal(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Apply(raw); !errors.Is(err, ErrServicesChanged) || dnsByLocation["Location B\n"] != "1.1.1.1" {
		t.Fatalf("Apply reused Home's identity on Work Wi-Fi: %v, DNS %v", err, dnsByLocation)
	}
	recorder.calls = nil
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	if read, write := slices.Index(recorder.calls, getWiFiDNS), slices.Index(recorder.calls, setWiFiDNS); read < 0 || write <= read {
		t.Fatalf("Work Wi-Fi must be captured before arming: %q", recorder.calls)
	}
	wantWork := serviceDNS{
		ID: "WIFI-5678", Location: "Location B", CurrentSet: "/Sets/SET-B", Name: "Wi-Fi", Servers: []string{"1.1.1.1"},
	}
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, []serviceDNS{home.Services[0], wantWork}) {
		t.Fatalf("separate baselines = %+v", got.Services)
	}
	if err := manager.Restore(); !errors.Is(err, ErrNetworkServicesPending) ||
		dnsByLocation["Location A\n"] != TUNDNSAddress || dnsByLocation["Location B\n"] != "1.1.1.1" {
		t.Fatalf("Restore on Work returned %v, DNS %v", err, dnsByLocation)
	}
	wantHome := home.Services[0]
	wantHome.PendingRepair = true
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, []serviceDNS{wantHome}) {
		t.Fatalf("restore should retain only Home: %+v", got.Services)
	}
	outputs[getNetworkLocation], outputs[showScutilServices] = "Location A\n", locationA
	if err := manager.Repair(); err != nil || dnsByLocation["Location A\n"] != "192.168.1.1" {
		t.Fatalf("Repair on Home returned %v, DNS %v", err, dnsByLocation)
	}
}

func TestExtendAndRepairFollowRenamedServiceID(t *testing.T) {
	const renamed = "Renamed Wi-Fi"
	for _, source := range []string{"scutil", "preferences"} {
		t.Run(source, func(t *testing.T) {
			outputs := armedDNSCommands()
			outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
			recorder := &dnsCommandRecorder{outputs: outputs}
			backend := Networksetup{Run: recorder.run}
			persistentName := "Wi-Fi"
			if source == "preferences" {
				backend.ReadPreferences = func() ([]byte, error) {
					return networkPreferencesXML("SET-A", "Location A", map[string]string{"WIFI-1234": persistentName}, "WIFI-1234"), nil
				}
			}
			path := filepath.Join(t.TempDir(), "dns.armed")
			manager := New(backend, path)
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			original := readArmedMacSnapshot(t, path)
			outputs[listNetworkServices] = networkServicesHeader + renamed + "\n"
			outputs["/usr/sbin/networksetup -getdnsservers "+renamed] = TUNDNSAddress + "\n"
			persistentName = renamed
			if source == "scutil" {
				outputs[showScutilServices] = strings.Replace(armedScutilSnapshot, "UserDefinedName : Wi-Fi", "UserDefinedName : "+renamed, 1)
			} else {
				outputs[showScutilServices] = ""
			}
			raw, err := json.Marshal(original)
			if err != nil {
				t.Fatal(err)
			}
			updated, err := backend.Extend(raw)
			if err != nil {
				t.Fatal(err)
			}
			extended, err := decodeMacSnapshot(updated)
			if err != nil {
				t.Fatal(err)
			}
			want := original.Services[0]
			want.Name = renamed
			if !reflect.DeepEqual(extended.Services, []serviceDNS{want}) {
				t.Fatalf("Extend changed the renamed service baseline: %+v", extended.Services)
			}
			recorder.calls = nil
			if err := manager.Repair(); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers "+renamed+" 192.168.1.1 fe80::1%en0") ||
				slices.Contains(recorder.calls, getWiFiDNS) {
				t.Fatalf("Repair did not use the service's live name: %q", recorder.calls)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("armed file remains after repair: %v", err)
			}
		})
	}
}

func TestSetPreservesBaselineAfterLocationRenameOrSetChange(t *testing.T) {
	for _, tc := range []struct{ name, location, set string }{
		{"renamed location", "Renamed Location", "/Sets/SET-A"},
		{"shared UUID in another set", "Location B", "/Sets/SET-B"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			outputs := armedDNSCommands()
			outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
			recorder := &dnsCommandRecorder{outputs: outputs}
			manager := New(Networksetup{Run: recorder.run}, path)
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			original := readArmedMacSnapshot(t, path).Services[0]
			outputs[getWiFiDNS] = TUNDNSAddress + "\n"
			outputs[getNetworkLocation] = tc.location + "\n"
			outputs[showScutilServices] = strings.NewReplacer("Location A", tc.location, "/Sets/SET-A", tc.set).Replace(armedScutilSnapshot)
			recorder.calls = nil
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			original.Location, original.CurrentSet = tc.location, tc.set
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, []serviceDNS{original}) {
				t.Fatalf("Set replaced the original baseline: %+v", got.Services)
			}
			if slices.Contains(recorder.calls, getWiFiDNS) {
				t.Fatalf("Set recaptured an already armed UUID: %q", recorder.calls)
			}
			recorder.calls = nil
			if err := manager.Restore(); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0") {
				t.Fatalf("Restore missed the original baseline: %q", recorder.calls)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("armed file remains after restore: %v", err)
			}
		})
	}
}

func TestRestorePrefersFirstBaselineForDuplicateUUID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	const snapshot = `{"saved":{"services":[
        {"name":"Wi-Fi","id":"WIFI-1234","location":"Previous Location","currentSet":"/Sets/SET-B","servers":["192.0.2.53"]},
        {"name":"Wi-Fi","id":"WIFI-1234","location":"Location A","currentSet":"/Sets/SET-A","servers":["172.19.0.2"]}
    ]}}`
	if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Restore(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.0.2.53") || slices.Contains(recorder.calls, setWiFiDNS) {
		t.Fatalf("Restore must use the first baseline for the shared UUID: %q", recorder.calls)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("armed file remains after restore of shared UUID: %v", err)
	}
}

func TestRestoreRetriesListedServicesWithUnverifiedID(t *testing.T) {
	for _, source := range []string{"unavailable UUID", "Setup and preferences disagree"} {
		t.Run(source, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			const snapshot = `{"saved":{"services":[{"id":"WIFI-1234","location":"Location A","currentSet":"/Sets/SET-A","name":"Wi-Fi","automatic":true}]}}`
			if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
				t.Fatal(err)
			}
			outputs := armedDNSCommands()
			outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
			outputs[getWiFiDNS] = TUNDNSAddress + "\n"
			recorder := &dnsCommandRecorder{outputs: outputs}
			backend := Networksetup{Run: recorder.run}
			if source == "unavailable UUID" {
				outputs[showScutilServices] = ""
			} else {
				backend.ReadPreferences = func() ([]byte, error) {
					return networkPreferencesXML("SET-A", "Location A", map[string]string{"NEW-WIFI": "Wi-Fi"}, "NEW-WIFI"), nil
				}
			}
			manager := New(backend, path)
			if err := manager.Restore(); !errors.Is(err, ErrServicesChanged) || errors.Is(err, ErrNetworkServicesPending) {
				t.Fatalf("Restore returned %v, want only %v", err, ErrServicesChanged)
			}
			if strings.Contains(strings.Join(recorder.calls, "\n"), "-setdnsservers") {
				t.Fatalf("Restore used an unverified service identity: %q", recorder.calls)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != snapshot {
				t.Fatalf("Restore changed recovery data for the listed service: %s, %v", data, err)
			}
		})
	}
}

func TestRestoreAndExtendCheckUnresolvedServiceDNS(t *testing.T) {
	const getOfficeDNS = "/usr/sbin/networksetup -getdnsservers Office WLAN"
	for _, tc := range []struct {
		name, resolver, savedResolver  string
		readErr, restoreErr, extendErr error
	}{
		{"Pipe DNS", TUNDNSAddress, TUNDNSAddress, nil, ErrServicesChanged, ErrServicesChanged},
		{"legacy Pipe DNS", "223.5.5.5", "", nil, ErrServicesChanged, ErrServicesChanged},
		{"unreadable DNS", "", TUNDNSAddress, os.ErrPermission, ErrServicesChanged, os.ErrPermission},
		{"manual DNS", "9.9.9.9", TUNDNSAddress, nil, ErrNetworkServicesPending, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			raw := fmt.Sprintf(`{"services":[
                {"id":"WIFI-1234","location":"Location A","currentSet":"/Sets/SET-A","name":"Wi-Fi","automatic":true},
                {"id":"ETHERNET-3456","location":"Location A","currentSet":"/Sets/SET-A","name":"Ethernet","automatic":true}
            ],"resolver":%q}`, tc.savedResolver)
			if err := os.WriteFile(path, []byte(`{"saved":`+raw+`}`), 0600); err != nil {
				t.Fatal(err)
			}
			recorder := &dnsCommandRecorder{
				outputs: map[string]string{
					listNetworkServices: networkServicesHeader + "Office WLAN\n",
					getNetworkLocation:  "Location A\n",
					getOfficeDNS:        tc.resolver + "\n",
				},
				fail: map[string]error{getOfficeDNS: tc.readErr},
			}
			backend := Networksetup{Run: recorder.run}
			manager := New(backend, path)
			want := readArmedMacSnapshot(t, path)
			if err := manager.Restore(); !errors.Is(err, tc.restoreErr) || (tc.restoreErr == ErrServicesChanged && errors.Is(err, ErrNetworkServicesPending)) {
				t.Fatalf("Restore returned %v, want %v", err, tc.restoreErr)
			}
			commands := strings.Join(recorder.calls, "\n")
			if strings.Count(commands, getOfficeDNS) != 1 || strings.Contains(commands, "-setdnsservers") {
				t.Fatalf("Restore must inspect the unresolved candidate once: %q", recorder.calls)
			}
			for i := range want.Services {
				want.Services[i].PendingRepair = tc.restoreErr == ErrNetworkServicesPending
			}
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got, want) {
				t.Fatalf("Restore changed the saved baselines: %+v", got.Services)
			}

			updated, err := backend.Extend(json.RawMessage(raw))
			if !errors.Is(err, tc.extendErr) {
				t.Fatalf("Extend returned %v, want %v", err, tc.extendErr)
			}
			if err != nil {
				if updated != nil {
					t.Fatalf("Extend returned an unverified baseline: %s", updated)
				}
				return
			}
			got, err := decodeMacSnapshot(updated)
			if err != nil || len(got.Services) != 3 || got.Services[2].Name != "Office WLAN" ||
				!slices.Equal(got.Services[2].Servers, []string{tc.resolver}) {
				t.Fatalf("Extend did not capture the manual resolver: %+v, %v", got.Services, err)
			}
		})
	}
}

func TestUnmatchedUUIDLessBaselineChecksRenamedServiceWithKnownUUID(t *testing.T) {
	const getOfficeDNS = "/usr/sbin/networksetup -getdnsservers Office WLAN"
	for _, tc := range []struct {
		name, scope string
		readErr     error
	}{
		{name: "legacy baseline"},
		{name: "location recorded", scope: `,"location":"Location A","currentSet":"/Sets/SET-A"`},
		{name: "DNS read fails", readErr: os.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			snapshot := `{"saved":{"services":[{"name":"Wi-Fi","servers":["192.0.2.53"]` + tc.scope + `}]}}`
			if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
				t.Fatal(err)
			}
			outputs := armedDNSCommands()
			outputs[listNetworkServices] = networkServicesHeader + "Office WLAN\n"
			outputs[showScutilServices] = strings.Replace(armedScutilSnapshot, "UserDefinedName : Wi-Fi", "UserDefinedName : Office WLAN", 1)
			outputs[getOfficeDNS] = TUNDNSAddress + "\n"
			recorder := &dnsCommandRecorder{outputs: outputs, fail: map[string]error{getOfficeDNS: tc.readErr}}
			manager := New(Networksetup{
				Run: recorder.run,
				ReadPreferences: func() ([]byte, error) {
					return networkPreferencesXML("SET-A", "Location A", map[string]string{"WIFI-1234": "Office WLAN"}, "WIFI-1234"), nil
				},
			}, path)
			want := readArmedMacSnapshot(t, path)
			if err := manager.Restore(); !errors.Is(err, ErrServicesChanged) || errors.Is(err, ErrNetworkServicesPending) {
				t.Fatalf("Restore returned %v, want %v", err, ErrServicesChanged)
			}
			if count := strings.Count(strings.Join(recorder.calls, "\n"), getOfficeDNS); count != 1 {
				t.Fatalf("Restore read Office WLAN DNS %d times, want 1", count)
			}
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got, want) {
				t.Fatalf("Restore changed the unmatched baseline: %+v", got.Services)
			}
			wantSetErr := tc.readErr
			if wantSetErr == nil {
				wantSetErr = ErrServicesChanged
			}
			if err := manager.Set(); !errors.Is(err, wantSetErr) {
				t.Fatalf("Set returned %v, want %v", err, wantSetErr)
			}
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got, want) {
				t.Fatalf("Set changed the unmatched baseline: %+v", got.Services)
			}
			if strings.Contains(strings.Join(recorder.calls, "\n"), "-setdnsservers") {
				t.Fatalf("DNS was changed with an unmatched baseline: %q", recorder.calls)
			}
		})
	}
}

func TestSetReappliesWhenPublishedNetworkIdentityChanges(t *testing.T) {
	for _, test := range []struct {
		name string
		old  string
		new  string
	}{
		{"current set", "/Sets/SET-A", "/Sets/SET-B"},
		{"service ID", "WIFI-1234", "WIFI-5678"},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
			manager := New(Networksetup{Run: recorder.run}, filepath.Join(t.TempDir(), "dns.armed"))
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			recorder.outputs[showScutilServices] = strings.ReplaceAll(armedScutilSnapshot, test.old, test.new)
			recorder.calls = nil
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			calls := strings.Join(recorder.calls, "\n")
			if !strings.Contains(calls, setWiFiDNS) || !strings.Contains(calls, flushDNSCache) {
				t.Fatalf("Set skipped writes after the %s changed: %q", test.name, recorder.calls)
			}
		})
	}
}

func TestSetReappliesWithUnmatchedActiveService(t *testing.T) {
	outputs := armedDNSCommands()
	const extraService = `  Setup:/Network/Service/USB-7890 : <dictionary> {
    UserDefinedName : USB LAN
  }
`
	extraDNS := strings.Replace(armedEthernetDNS, "ETHERNET-3456", "USB-7890", 1)
	outputs[showScutilServices] = strings.TrimSuffix(armedScutilSnapshot, "}\n") + extraService + extraDNS + "}\n"
	recorder := &dnsCommandRecorder{outputs: outputs}
	manager := New(Networksetup{Run: recorder.run}, filepath.Join(t.TempDir(), "dns.armed"))
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.calls = nil
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		listNetworkServices, getNetworkLocation, showScutilServices,
		listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
		listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("Set trusted a snapshot with an unmatched active service: %q", recorder.calls)
	}
}

func TestSetReappliesOnlyWhenServiceIdentitiesAreKnown(t *testing.T) {
	ethernetDNS := func(dns string) string {
		return strings.Replace(armedScutilSnapshot, armedEthernetDNS, dns, 1)
	}
	addEntry := func(entry string) string {
		return strings.TrimSuffix(armedScutilSnapshot, "}\n") + entry + "}\n"
	}
	const resolverEntry = "      0 : " + TUNDNSAddress + "\n"
	oldDNS := strings.Replace(armedEthernetDNS, "ETHERNET-3456", "OLD-2345", 1)
	for _, tt := range []struct {
		name            string
		snapshot        string
		err             error
		identityUnknown bool
	}{
		{name: "drifted DNS", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, TUNDNSAddress, "1.1.1.1", 1))},
		{name: "quoted DNS address", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, TUNDNSAddress, `"`+TUNDNSAddress+`"`, 1))},
		{name: "missing DNS key", snapshot: ethernetDNS("")},
		{name: "disabled Ethernet", snapshot: strings.Replace(armedScutilSnapshot, "UserDefinedName : Ethernet", "UserDefinedName : Ethernet\n    __INACTIVE__ : 1", 1)},
		{name: "disabled DNS", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, "    ServerAddresses", "    __INACTIVE__ : 1\n    ServerAddresses", 1))},
		{name: "show error", snapshot: armedScutilSnapshot, err: os.ErrPermission, identityUnknown: true},
		{name: "truncated snapshot", snapshot: strings.TrimSuffix(armedScutilSnapshot, "}\n"), identityUnknown: true},
		{name: "extra response", snapshot: armedScutilSnapshot + "<dictionary> {\n}\n", identityUnknown: true},
		{name: "unbalanced nested dictionary", snapshot: ethernetDNS(strings.TrimSuffix(armedEthernetDNS, "  }\n")), identityUnknown: true},
		{name: "duplicate key", snapshot: addEntry(ethernetScutil), identityUnknown: true},
		{name: "duplicate active Wi-Fi", snapshot: strings.Replace(addEntry(oldDNS), "    __INACTIVE__ : 1\n", "", 1), identityUnknown: true},
		{name: "empty active name", snapshot: addEntry("  Setup:/Network/Service/EMPTY : <dictionary> {\n    UserDefinedName : \n  }\n")},
		{name: "missing setup root", snapshot: strings.Replace(armedScutilSnapshot, "  Setup:/ : <dictionary> {\n    UserDefinedName : Location A\n  }\n", "", 1), identityUnknown: true},
		{name: "empty current set", snapshot: strings.Replace(armedScutilSnapshot, "CurrentSet : /Sets/SET-A", "CurrentSet : ", 1), identityUnknown: true},
		{name: "extra DNS address", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, resolverEntry, resolverEntry+"      1 : 1.1.1.1\n", 1))},
		{name: "unparseable extra DNS address", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, resolverEntry, resolverEntry+"      1 : invalid\n", 1))},
		{name: "nested DNS only", snapshot: ethernetDNS(`  Setup:/Network/Service/ETHERNET-3456/DNS : <dictionary> {
    Metadata : <dictionary> {
      ServerAddresses : <array> {
        0 : 172.19.0.2
      }
    }
  }
`)},
		{name: "whitespace in service ID", snapshot: strings.ReplaceAll(armedScutilSnapshot, "ETHERNET-3456", "ETHERNET-3456 "), identityUnknown: true},
		{name: "newline in service ID", snapshot: strings.ReplaceAll(armedScutilSnapshot, "ETHERNET-3456", "ETHERNET-3456\ninvalid"), identityUnknown: true},
		{name: "unexpected key", snapshot: addEntry("  Setup:/Network/Service/UNEXPECTED/IPv4 : <dictionary> {\n  }\n"), identityUnknown: true},
		{name: "wrong value type", snapshot: addEntry("  Setup:/Network/Service/UNEXPECTED : <array> {\n  }\n"), identityUnknown: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
			manager := New(Networksetup{Run: recorder.run}, filepath.Join(t.TempDir(), "dns.armed"))
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			recorder.calls = nil
			recorder.outputs[showScutilServices] = tt.snapshot
			if tt.err != nil {
				recorder.fail = map[string]error{showScutilServices: tt.err}
			}
			err := manager.Set()
			want := []string{listNetworkServices, getNetworkLocation, showScutilServices}
			if tt.identityUnknown {
				if !errors.Is(err, ErrServicesChanged) {
					t.Fatalf("Set with unknown identity returned %v, want %v", err, ErrServicesChanged)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				want = append(want,
					listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
					listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
				)
			}
			if !reflect.DeepEqual(recorder.calls, want) {
				t.Fatalf("fallback commands:\n%q\nwant:\n%q", recorder.calls, want)
			}
		})
	}
}

func TestSetRechecksServicesAfterScutilVerification(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
	manager := New(Networksetup{Run: recorder.run}, filepath.Join(t.TempDir(), "dns.armed"))
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.before = func(call string) {
		if call == showScutilServices {
			recorder.outputs[listNetworkServices] = "An asterisk denotes a disabled service.\nWi-Fi\nEthernet\nUSB LAN\n"
			recorder.outputs["/usr/sbin/networksetup -getdnsservers USB LAN"] = "There aren't any DNS Servers set on USB LAN.\n"
		}
	}
	recorder.calls = nil
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	calls := strings.Join(recorder.calls, "\n")
	if strings.Count(calls, "-getdnsservers") != 1 ||
		!strings.Contains(calls, "-getdnsservers USB LAN") ||
		!strings.Contains(calls, "-setdnsservers USB LAN "+TUNDNSAddress) {
		t.Fatalf("Set failed to capture and apply DNS to the new service:\n%s", calls)
	}
}

func TestSetWritesAfterFailedRestoreOrRepair(t *testing.T) {
	for _, test := range []struct {
		name    string
		restore func(*Manager) error
	}{
		{"restore", (*Manager).Restore},
		{"repair", (*Manager).Repair},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
			manager := New(Networksetup{Run: recorder.run}, filepath.Join(t.TempDir(), "dns.armed"))
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			recorder.fail = map[string]error{listNetworkServices: os.ErrPermission}
			if err := test.restore(manager); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("restore or repair returned %v, want permission error", err)
			}
			recorder.fail = nil
			recorder.calls = nil
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			want := []string{
				listNetworkServices, getNetworkLocation, showScutilServices,
				listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
				listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
			}
			if !reflect.DeepEqual(recorder.calls, want) {
				t.Fatalf("Set commands after %s:\n%q\nwant:\n%q", test.name, recorder.calls, want)
			}
		})
	}
}

func TestSetFlushesAfterPostWriteListFailure(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
	manager := New(Networksetup{Run: recorder.run}, filepath.Join(t.TempDir(), "dns.armed"))
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	driftedDNS := strings.Replace(armedEthernetDNS, TUNDNSAddress, "1.1.1.1", 1)
	recorder.outputs[showScutilServices] = strings.Replace(armedScutilSnapshot, armedEthernetDNS, driftedDNS, 1)
	recorder.before = func(call string) {
		if call == setEthernetDNS {
			recorder.fail = map[string]error{listNetworkServices: os.ErrPermission}
			recorder.outputs[showScutilServices] = armedScutilSnapshot
		}
	}
	recorder.calls = nil
	if err := manager.Set(); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("post-write list returned %v, want permission error", err)
	}
	want := []string{
		listNetworkServices, getNetworkLocation, showScutilServices,
		listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
		listNetworkServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("Set commands after post-write failure:\n%q\nwant:\n%q", recorder.calls, want)
	}

	recorder.fail = nil
	recorder.before = nil
	recorder.calls = nil
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	want = []string{
		listNetworkServices, getNetworkLocation, showScutilServices,
		listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
		listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("retry commands:\n%q\nwant:\n%q", recorder.calls, want)
	}
}

func TestSetContextWithCanceledContextDoesNotTouchBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(struct{ Backend }{}, path)
	manager.applied = appliedFingerprint{location: "Location A"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := manager.SetContext(ctx); err != context.Canceled {
		t.Fatalf("SetContext returned %v, want context.Canceled", err)
	}
	if !reflect.DeepEqual(manager.applied, appliedFingerprint{}) {
		t.Fatalf("canceled Set retained the armed fingerprint: %+v", manager.applied)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("canceled Set changed the armed snapshot: %v", err)
	}
}

func TestSetContextCancelsInFlightWrite(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	started := make(chan struct{})
	backend := Networksetup{RunContext: func(ctx context.Context, name string, args ...string) (string, error) {
		out, err := recorder.run(name, args...)
		if recorder.calls[len(recorder.calls)-1] == setWiFiDNS {
			close(started)
			<-ctx.Done()
			return "", ctx.Err()
		}
		return out, err
	}}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(backend, path)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- manager.SetContext(ctx) }()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("SetContext returned before the write started: %v", err)
	case <-timeout.C:
		t.Fatal("SetContext did not reach the write")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SetContext returned %v, want context.Canceled", err)
		}
	case <-timeout.C:
		t.Fatal("canceling SetContext did not release the write")
	}
	if last := recorder.calls[len(recorder.calls)-1]; last != setWiFiDNS {
		t.Fatalf("commands ran after the canceled write: %q", recorder.calls)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("canceled Set lost the armed snapshot: %v", err)
	}
	if err := manager.Restore(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("armed snapshot remained after Restore: %v", err)
	}
}

func TestSetContextCancelsFreshRollback(t *testing.T) {
	const getEthernetDNS = "/usr/sbin/networksetup -getdnsservers Ethernet"
	const denyUSBLAN = "/usr/sbin/networksetup -setdnsservers USB LAN " + TUNDNSAddress
	for _, tc := range []struct {
		name       string
		command    string
		occurrence int
		keepFrom   int
	}{
		{name: "inventory", command: listNetworkServices, occurrence: 3},
		{name: "service restore", command: "/usr/sbin/networksetup -setdnsservers Ethernet Empty", occurrence: 1, keepFrom: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				recorder := &dnsCommandRecorder{outputs: baseDNSCommands(), fail: map[string]error{denyUSBLAN: os.ErrPermission}}
				recorder.outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\nEthernet\nUSB LAN\n"
				recorder.outputs["/usr/sbin/networksetup -getdnsservers USB LAN"] = "192.168.2.1\n"
				recorder.before = func(call string) {
					switch call {
					case setWiFiDNS:
						recorder.outputs[getWiFiDNS] = TUNDNSAddress + "\n"
					case setEthernetDNS:
						recorder.outputs[getEthernetDNS] = TUNDNSAddress + "\n"
					}
				}
				path := filepath.Join(t.TempDir(), "dns.armed")
				err := cancelDuringDNSCommand(t, recorder, tc.command, tc.occurrence, func(ctx context.Context, backend Networksetup) error {
					return New(backend, path).SetContext(ctx)
				})
				if !errors.Is(err, os.ErrPermission) {
					t.Fatalf("SetContext lost the apply error during rollback: %v", err)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var file struct {
					Saved macSnapshot `json:"saved"`
				}
				if err := json.Unmarshal(data, &file); err != nil {
					t.Fatal(err)
				}
				want := macSnapshot{
					Services: []serviceDNS{
						{Name: "Wi-Fi", Servers: []string{"192.168.1.1", "fe80::1%en0"}},
						{Name: "Ethernet", Automatic: true},
						{Name: "USB LAN", Servers: []string{"192.168.2.1"}},
					},
					Global:   []string{"192.168.1.1", "fe80::1%en0"},
					Resolver: TUNDNSAddress,
				}
				want.Services = want.Services[tc.keepFrom:]
				if !reflect.DeepEqual(file.Saved, want) {
					t.Fatalf("snapshot after canceled rollback = %+v, want %+v", file.Saved, want)
				}
			})
		})
	}
}

func TestFreshSetPreservesManualDNSOnNewlyDisabledService(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	recorder.outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
	recorder.outputs[getWiFiDNS] = "192.168.1.1\n"
	reads := 0
	recorder.before = func(call string) {
		if call == listNetworkServices {
			reads++
			if reads == 2 {
				recorder.outputs[listNetworkServices] = networkServicesHeader + "*Wi-Fi\n"
				recorder.outputs[getWiFiDNS] = "9.9.9.9\n"
			}
		}
	}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); !errors.Is(err, ErrNoNetworkServices) {
		t.Fatalf("Set returned %v, want %v", err, ErrNoNetworkServices)
	}
	want := []string{
		listNetworkServices, getNetworkLocation, getWiFiDNS, "/usr/sbin/scutil show State:/Network/Global/DNS",
		listNetworkServices, listNetworkServices, getNetworkLocation, getWiFiDNS, flushDNSCache, reloadDNSResponder,
	}
	if !slices.Equal(recorder.calls, want) {
		t.Fatalf("rollback commands = %v, want %v", recorder.calls, want)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("snapshot remained after rollback: %v", err)
	}
}

func TestSetFailureKeepsServicesThatCouldNotBeRolledBack(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands(), fail: map[string]error{
		setEthernetDNS: os.ErrPermission,
		"/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0": os.ErrPermission,
	}}
	recorder.before = func(call string) {
		if call == setWiFiDNS {
			recorder.outputs[getWiFiDNS] = TUNDNSAddress + "\n"
		}
	}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err == nil {
		t.Fatal("expected apply failure")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed rollback lost the armed file: %v", err)
	}
	var file armedFile
	var saved macSnapshot
	if json.Unmarshal(data, &file) != nil || json.Unmarshal(file.Saved, &saved) != nil ||
		len(saved.Services) != 1 || saved.Services[0].Name != "Wi-Fi" {
		t.Fatalf("armed file should contain only the service still needing restore: %s", data)
	}
	if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -getdnsservers Ethernet") ||
		slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Ethernet Empty") {
		t.Fatalf("rollback should verify and preserve untouched Ethernet DNS: %v", recorder.calls)
	}
}

func TestFailedRepeatedSetKeepsArmedDNS(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	recorder.calls = nil
	recorder.fail = map[string]error{
		"/usr/sbin/networksetup -setdnsservers Ethernet " + TUNDNSAddress: os.ErrPermission,
	}
	if err := manager.Set(); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("reapply returned %v", err)
	}
	for _, call := range recorder.calls {
		if strings.Contains(call, "-setdnsservers") && !strings.HasSuffix(call, " "+TUNDNSAddress) {
			t.Fatalf("reapply restored physical DNS while armed: %s", call)
		}
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Fatalf("reapply lost the original DNS snapshot: %v", err)
	}
}

func TestFlushDNSFailuresDoNotFailSetOrRestore(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands(), fail: map[string]error{
		"/usr/bin/dscacheutil -flushcache":    os.ErrPermission,
		"/usr/bin/killall -HUP mDNSResponder": os.ErrPermission,
	}}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatalf("flush error failed Set: %v", err)
	}
	if err := manager.Restore(); err != nil {
		t.Fatalf("flush error failed Restore: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("armed file retained after successful restore: %v", err)
	}
}

func TestRestoreSkipsRemovedServices(t *testing.T) {
	outputs := armedDNSCommands()
	recorder := &dnsCommandRecorder{outputs: outputs}
	path := filepath.Join(t.TempDir(), "dns.armed")
	names := map[string]string{"WIFI-1234": "Wi-Fi", "ETHERNET-3456": "Ethernet"}
	members := []string{"WIFI-1234", "ETHERNET-3456"}
	manager := New(Networksetup{
		Run: recorder.run,
		ReadPreferences: func() ([]byte, error) {
			return networkPreferencesXML("SET-A", "Location A", names, members...), nil
		},
	}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
	outputs[showScutilServices] = strings.Replace(armedScutilSnapshot, ethernetScutil+armedEthernetDNS, "", 1)
	delete(names, "ETHERNET-3456")
	members = members[:1]
	recorder.calls = nil
	if err := manager.Restore(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(recorder.calls, "\n"), "Ethernet") {
		t.Fatalf("removed service was not skipped: %v", recorder.calls)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("armed file remains: %v", err)
	}
}

func readArmedMacSnapshot(t *testing.T, path string) macSnapshot {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file armedFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	var saved macSnapshot
	if err := json.Unmarshal(file.Saved, &saved); err != nil {
		t.Fatal(err)
	}
	return saved
}

func TestRepairRetainsServicesDuringStagedDiscovery(t *testing.T) {
	outputs := armedDNSCommands()
	recorder := &dnsCommandRecorder{outputs: outputs, fail: make(map[string]error)}
	path := filepath.Join(t.TempDir(), "dns.armed")
	signature := "before apply"
	manager := New(Networksetup{
		Run: recorder.run, PrefsSignature: func() (string, bool) { return signature, true },
	}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	saved := readArmedMacSnapshot(t, path)
	if saved.PrefsSig != signature ||
		len(saved.Services) != 2 || saved.Services[0].ID != "WIFI-1234" || saved.Services[1].ID != "ETHERNET-3456" {
		t.Fatalf("snapshot identity = %+v", saved)
	}
	for _, service := range saved.Services {
		if service.Location != "Location A" || service.CurrentSet != "/Sets/SET-A" {
			t.Fatalf("service missing its location and set: %+v", service)
		}
	}
	signature = "after apply"
	outputs[getWiFiDNS], outputs[getEthernetDNS] = TUNDNSAddress+"\n", TUNDNSAddress+"\n"
	outputs[listNetworkServices] = networkServicesHeader
	if err := manager.Repair(); !errors.Is(err, ErrNoNetworkServices) {
		t.Fatalf("repair with empty inventory returned %v, want %v", err, ErrNoNetworkServices)
	}
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got, saved) {
		t.Fatalf("empty inventory changed the snapshot: %+v", got)
	}

	outputs[listNetworkServices] = networkServicesHeader + "Ethernet\n"
	recorder.fail[getEthernetDNS] = context.DeadlineExceeded
	if err := manager.Repair(); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrNetworkServicesPending) {
		t.Fatalf("repair with a native timeout and absent Wi-Fi returned %v", err)
	}
	pendingWiFi := saved.Services[0]
	pendingWiFi.PendingRepair = true
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, []serviceDNS{pendingWiFi, saved.Services[1]}) {
		t.Fatalf("native timeout lost services from the snapshot: %+v", got.Services)
	}

	delete(recorder.fail, getEthernetDNS)
	recorder.calls = nil
	if err := manager.Repair(); !errors.Is(err, ErrNetworkServicesPending) {
		t.Fatalf("repair with only Ethernet returned %v, want %v", err, ErrNetworkServicesPending)
	}
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, []serviceDNS{pendingWiFi}) {
		t.Fatalf("partial inventory saved %+v, want pending Wi-Fi", got.Services)
	}
	if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Ethernet Empty") || slices.Contains(recorder.calls, getWiFiDNS) {
		t.Fatalf("repair should only restore present Ethernet: %v", recorder.calls)
	}

	outputs[listNetworkServices] = networkServicesHeader + "Ethernet\nWi-Fi\n"
	recorder.calls = nil
	if err := manager.Repair(); err != nil {
		t.Fatalf("repair with both services present: %v", err)
	}
	if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0") || slices.Contains(recorder.calls, getEthernetDNS) {
		t.Fatalf("repair should only restore returning Wi-Fi: %v", recorder.calls)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("armed file remains after repair: %v", err)
	}
}

func TestRepairRequiresConfirmedServiceDeletion(t *testing.T) {
	const setupRoot = `<dictionary> {
  Setup:/ : <dictionary> {
    UserDefinedName : Location A
    CurrentSet : /Sets/SET-A
  }
`
	partialSetup := setupRoot + "}\n"
	withoutWiFi := setupRoot + ethernetScutil + armedEthernetDNS + "}\n"
	onlyEthernet := map[string]string{"ETHERNET-3456": "Ethernet"}
	both := map[string]string{"ETHERNET-3456": "Ethernet", "WIFI-1234": "Wi-Fi"}
	read := func(setID string, names map[string]string, members ...string) func() ([]byte, error) {
		return func() ([]byte, error) { return networkPreferencesXML(setID, "Location A", names, members...), nil }
	}
	removedWiFi := read("SET-A", both, "ETHERNET-3456")
	for _, tc := range []struct {
		name, setup string
		readPrefs   func() ([]byte, error)
		deleted     bool
	}{
		{name: "partial Setup and changed signature", setup: partialSetup},
		{name: "missing persistent inventory", setup: withoutWiFi},
		{name: "unreadable preferences", setup: withoutWiFi, readPrefs: func() ([]byte, error) { return nil, os.ErrPermission }},
		{name: "binary preferences", setup: withoutWiFi, readPrefs: func() ([]byte, error) { return []byte("bplist00"), nil }},
		{name: "incomplete preferences", setup: withoutWiFi, readPrefs: func() ([]byte, error) {
			return []byte(`<plist><dict><key>Sets</key><dict><key>SET-A</key><dict/></dict><key>NetworkServices</key><dict/></dict></plist>`), nil
		}},
		{name: "partial Setup with persistent removal", setup: partialSetup, readPrefs: removedWiFi},
		{name: "missing persistent current set", setup: withoutWiFi, readPrefs: func() ([]byte, error) {
			data, err := removedWiFi()
			return []byte(strings.Replace(string(data), "<key>CurrentSet</key><string>/Sets/SET-A</string>", "", 1)), err
		}},
		{name: "still in original set", setup: withoutWiFi, readPrefs: read("SET-A", both, "ETHERNET-3456", "WIFI-1234")},
		{name: "ID still published", setup: armedScutilSnapshot, readPrefs: removedWiFi},
		{name: "removed from original set", setup: withoutWiFi, readPrefs: removedWiFi, deleted: true},
		{name: "removed set with empty Setup", setup: strings.ReplaceAll(partialSetup, "/Sets/SET-A", "/Sets/SET-B"), readPrefs: read("SET-B", onlyEthernet, "ETHERNET-3456")},
		{name: "removed set with ID still published", setup: strings.ReplaceAll(armedScutilSnapshot, "/Sets/SET-A", "/Sets/SET-B"), readPrefs: read("SET-B", onlyEthernet, "ETHERNET-3456")},
		{name: "removed set with service still defined", setup: strings.ReplaceAll(withoutWiFi, "/Sets/SET-A", "/Sets/SET-B"), readPrefs: read("SET-B", both, "ETHERNET-3456")},
		{name: "removed set and service", setup: strings.ReplaceAll(withoutWiFi, "/Sets/SET-A", "/Sets/SET-B"), readPrefs: read("SET-B", onlyEthernet, "ETHERNET-3456"), deleted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			const snapshot = `{"saved":{"location":"Location A","currentSet":"/Sets/SET-A","prefsSig":"before apply","services":[{"name":"Wi-Fi","id":"WIFI-1234","automatic":true}]}}`
			if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
				t.Fatal(err)
			}
			recorder := &dnsCommandRecorder{outputs: map[string]string{
				listNetworkServices: networkServicesHeader + "Ethernet\n",
				getNetworkLocation:  "Location A\n",
				getEthernetDNS:      "There aren't any DNS Servers set on Ethernet.\n",
				showScutilServices:  tc.setup,
			}}
			manager := New(Networksetup{
				Run: recorder.run, ReadPreferences: tc.readPrefs,
				PrefsSignature: func() (string, bool) { return "Pipe changed DNS", true },
			}, path)
			err := manager.Repair()
			if tc.deleted {
				if err != nil {
					t.Fatalf("confirmed deletion returned %v", err)
				}
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("armed file remains after confirmed deletion: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNetworkServicesPending) {
				t.Fatalf("unconfirmed deletion returned %v, want %v", err, ErrNetworkServicesPending)
			}
			want := serviceDNS{ID: "WIFI-1234", Location: "Location A", CurrentSet: "/Sets/SET-A", Name: "Wi-Fi", Automatic: true, PendingRepair: true}
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, []serviceDNS{want}) {
				t.Fatalf("unconfirmed deletion should retain pending Wi-Fi: %+v", got.Services)
			}
		})
	}
}

const homeWiFiPreferencesSet = `<key>SET-A</key><dict>
    <key>UserDefinedName</key><string>Location A</string>
    <key>Network</key><dict><key>Service</key><dict>
      <key>WIFI-1234</key><dict><key>__LINK__</key><string>/NetworkServices/WIFI-1234</string></dict>
    </dict></dict>
</dict>`

func TestRestoreKeepsBaselineForUUIDLinkedToAnotherSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	const snapshot = `{"saved":{"services":[{"id":"WIFI-1234","location":"Location B","currentSet":"/Sets/SET-B","name":"Wi-Fi","servers":["192.0.2.53"]}]}}`
	if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	preferences := string(networkPreferencesXML("SET-B", "Location B", map[string]string{
		"WIFI-1234": "Wi-Fi", "ETHERNET-3456": "Ethernet",
	}, "ETHERNET-3456"))
	preferences = strings.Replace(preferences, "<key>Sets</key><dict>", "<key>Sets</key><dict>"+homeWiFiPreferencesSet, 1)
	outputs := armedDNSCommands()
	outputs[listNetworkServices] = networkServicesHeader + "Ethernet\n"
	outputs[getNetworkLocation] = "Location B\n"
	outputs[showScutilServices] = `<dictionary> {
  Setup:/ : <dictionary> {
    UserDefinedName : Location B
    CurrentSet : /Sets/SET-B
  }
` + ethernetScutil + "}\n"
	recorder := &dnsCommandRecorder{outputs: outputs}
	manager := New(Networksetup{
		Run:             recorder.run,
		ReadPreferences: func() ([]byte, error) { return []byte(preferences), nil },
	}, path)
	if err := manager.Restore(); !errors.Is(err, ErrNetworkServicesPending) {
		t.Fatalf("Restore with Wi-Fi linked only to Home returned %v", err)
	}
	if got := readArmedMacSnapshot(t, path); len(got.Services) != 1 || !got.Services[0].PendingRepair || got.Services[0].ID != "WIFI-1234" {
		t.Fatalf("lost the baseline for the shared UUID: %+v", got.Services)
	}

	preferences = strings.Replace(preferences, "<key>CurrentSet</key><string>/Sets/SET-B</string>", "<key>CurrentSet</key><string>/Sets/SET-A</string>", 1)
	outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
	outputs[getNetworkLocation] = "Location A\n"
	outputs[showScutilServices] = armedScutilSnapshot
	outputs[getWiFiDNS] = TUNDNSAddress + "\n"
	if err := manager.Repair(); err != nil {
		t.Fatalf("Repair after returning to Home: %v", err)
	}
	if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.0.2.53") {
		t.Fatalf("the shared service did not get its original resolver: %q", recorder.calls)
	}
}

func TestLegacySnapshotWaitsForPipeDNSBeforeBindingSharedName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	const snapshot = `{"saved":{"services":[{"name":"Wi-Fi","servers":["192.0.2.53"]}]}}`
	if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	preferences := string(networkPreferencesXML("SET-B", "Location B", map[string]string{
		"WIFI-1234": "Wi-Fi", "WORK-WIFI": "Wi-Fi",
	}, "WORK-WIFI"))
	preferences = strings.Replace(preferences, "<key>Sets</key><dict>", "<key>Sets</key><dict>"+homeWiFiPreferencesSet, 1)
	outputs := armedDNSCommands()
	outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
	outputs[getNetworkLocation] = "Location B\n"
	outputs[showScutilServices] = strings.NewReplacer(
		"Location A", "Location B", "/Sets/SET-A", "/Sets/SET-B", "WIFI-1234", "WORK-WIFI",
	).Replace(armedScutilSnapshot)
	outputs[getWiFiDNS] = "9.9.9.9\n"
	recorder := &dnsCommandRecorder{outputs: outputs, fail: map[string]error{getWiFiDNS: os.ErrPermission}}
	manager := New(Networksetup{
		Run:             recorder.run,
		ReadPreferences: func() ([]byte, error) { return []byte(preferences), nil },
	}, path)
	want := readArmedMacSnapshot(t, path).Services
	if err := manager.Repair(); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Repair returned %v, want the DNS read error", err)
	}
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, want) {
		t.Fatalf("an unsuccessful read bound the legacy baseline: %+v", got.Services)
	}
	delete(recorder.fail, getWiFiDNS)
	if err := manager.Repair(); !errors.Is(err, ErrNetworkServicesPending) {
		t.Fatalf("Repair on Work returned %v, want %v", err, ErrNetworkServicesPending)
	}
	want[0].PendingRepair = true
	if err := manager.Set(); !errors.Is(err, ErrServicesChanged) {
		t.Fatalf("Set on Work returned %v, want %v", err, ErrServicesChanged)
	}
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, want) {
		t.Fatalf("the clean Work service changed Home's baseline: %+v", got.Services)
	}
	if strings.Contains(strings.Join(recorder.calls, "\n"), "-setdnsservers") {
		t.Fatalf("Work's DNS was written: %q", recorder.calls)
	}

	preferences = strings.Replace(preferences, "<key>CurrentSet</key><string>/Sets/SET-B</string>", "<key>CurrentSet</key><string>/Sets/SET-A</string>", 1)
	outputs[getNetworkLocation], outputs[showScutilServices] = "Location A\n", armedScutilSnapshot
	outputs[getWiFiDNS] = TUNDNSAddress + "\n"
	const restoreWiFi = "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.0.2.53"
	recorder.fail[restoreWiFi] = os.ErrPermission
	if err := manager.Repair(); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Repair returned %v, want the DNS write error", err)
	}
	want[0].ID, want[0].Location, want[0].CurrentSet = "WIFI-1234", "Location A", "/Sets/SET-A"
	if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, want) {
		t.Fatalf("a verified Pipe resolver did not bind Home's UUID: %+v", got.Services)
	}
	delete(recorder.fail, restoreWiFi)
	if err := manager.Repair(); err != nil {
		t.Fatalf("retry on Home: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("armed file remains after repair: %v", err)
	}
}

func TestRestoreDropsDeletedServiceWhenNameIsReused(t *testing.T) {
	const replacement = "NEW-WIFI"
	const replacementOnlyInPreferences = `<dictionary> {
  Setup:/ : <dictionary> {
    UserDefinedName : Location A
    CurrentSet : /Sets/SET-A
  }
` + ethernetScutil + "}\n"
	replacementSetup := strings.ReplaceAll(armedScutilSnapshot, "WIFI-1234", replacement)
	for _, tc := range []struct {
		name, setup, originalSet string
		deleted                  bool
	}{
		{"replacement published by both inventories", replacementSetup, "/Sets/SET-A", true},
		{"replacement only in preferences", replacementOnlyInPreferences, "/Sets/SET-A", false},
		{"removed set and corroborated replacement", replacementSetup, "/Sets/SET-B", true},
		{"removed set and replacement only in preferences", replacementOnlyInPreferences, "/Sets/SET-B", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			snapshot := fmt.Sprintf(`{"saved":{"services":[{"id":"WIFI-1234","currentSet":%q,"name":"Wi-Fi","servers":["192.0.2.53"]}]}}`, tc.originalSet)
			if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
				t.Fatal(err)
			}
			outputs := armedDNSCommands()
			outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
			outputs[showScutilServices] = tc.setup
			recorder := &dnsCommandRecorder{outputs: outputs}
			manager := New(Networksetup{
				Run: recorder.run,
				ReadPreferences: func() ([]byte, error) {
					return networkPreferencesXML("SET-A", "Location A", map[string]string{replacement: "Wi-Fi"}, replacement), nil
				},
			}, path)
			err := manager.Restore()
			if strings.Contains(strings.Join(recorder.calls, "\n"), "-setdnsservers") {
				t.Fatalf("Restore touched the replacement service: %q", recorder.calls)
			}
			if tc.deleted {
				if err != nil {
					t.Fatalf("confirmed deletion with a reused name returned %v", err)
				}
				if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("confirmed deleted UUID remains armed: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNetworkServicesPending) {
				t.Fatalf("Restore returned %v, want %v", err, ErrNetworkServicesPending)
			}
			if got := readArmedMacSnapshot(t, path); len(got.Services) != 1 || got.Services[0].ID != "WIFI-1234" || !got.Services[0].PendingRepair {
				t.Fatalf("Restore did not retain the old Wi-Fi UUID: %+v", got.Services)
			}
		})
	}
}

func TestRestoreRetainsUnverifiedBaselinesAfterLocationSwitch(t *testing.T) {
	const restoreWiFi = "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0"
	const restoreEthernet = "/usr/sbin/networksetup -setdnsservers Ethernet Empty"
	for _, tc := range []struct {
		name, workWiFi string
		keepFrom       int
	}{
		{"different Wi-Fi UUID", "WORK-WIFI", 0},
		{"shared Wi-Fi UUID", "WIFI-1234", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			outputs := armedDNSCommands()
			recorder := &dnsCommandRecorder{outputs: outputs}
			manager := New(Networksetup{Run: recorder.run}, path)
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			home := readArmedMacSnapshot(t, path)
			recorder.before = func(call string) {
				if call == restoreWiFi {
					outputs[getNetworkLocation] = "Location B\n"
					outputs[showScutilServices] = strings.NewReplacer(
						"Location A", "Location B", "/Sets/SET-A", "/Sets/SET-B", "WIFI-1234", tc.workWiFi, "ETHERNET-3456", "WORK-ETHERNET",
					).Replace(armedScutilSnapshot)
				}
			}
			recorder.calls = nil
			if err := manager.Restore(); !errors.Is(err, ErrServicesChanged) || errors.Is(err, ErrNetworkServicesPending) {
				t.Fatalf("Restore returned %v, want only %v", err, ErrServicesChanged)
			}
			if !slices.Contains(recorder.calls, restoreWiFi) || slices.Contains(recorder.calls, restoreEthernet) {
				t.Fatalf("restore continued using the old inventory: %q", recorder.calls)
			}
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, home.Services[tc.keepFrom:]) {
				t.Fatalf("restore lost the unverified Home baselines: %+v", got.Services)
			}
			outputs[getNetworkLocation], outputs[showScutilServices] = "Location A\n", armedScutilSnapshot
			recorder.before = nil
			if err := manager.Restore(); err != nil {
				t.Fatalf("restore after returning to Home: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("armed file remains after restore: %v", err)
			}
		})
	}
}

func TestRepairRetainsHomeBaselinesAfterLocationSwitch(t *testing.T) {
	const restoreWiFi = "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.0.2.53"
	const restoreEthernet = "/usr/sbin/networksetup -setdnsservers Ethernet Empty"
	for _, tc := range []struct {
		name, switchCommand string
		legacy              bool
	}{
		{"DNS read", getWiFiDNS, false},
		{"legacy DNS read", getWiFiDNS, true},
		{"legacy DNS write", restoreWiFi, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			home := []serviceDNS{
				{ID: "WIFI-1234", Location: "Location A", CurrentSet: "/Sets/SET-A", Name: "Wi-Fi", Servers: []string{"192.0.2.53"}},
				{ID: "ETHERNET-3456", Location: "Location A", CurrentSet: "/Sets/SET-A", Name: "Ethernet", Automatic: true},
			}
			services := slices.Clone(home)
			if tc.legacy {
				for i := range services {
					services[i].ID, services[i].Location, services[i].CurrentSet = "", "", ""
				}
			}
			data, err := json.Marshal(struct {
				Saved macSnapshot `json:"saved"`
			}{Saved: macSnapshot{Services: services, Resolver: TUNDNSAddress}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			outputs := armedDNSCommands()
			outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\nEthernet\n"
			outputs[getWiFiDNS], outputs[getEthernetDNS] = TUNDNSAddress+"\n", TUNDNSAddress+"\n"
			recorder := &dnsCommandRecorder{outputs: outputs, before: func(call string) {
				if call == tc.switchCommand {
					outputs[getNetworkLocation] = "Location B\n"
					outputs[showScutilServices] = strings.NewReplacer(
						"Location A", "Location B", "/Sets/SET-A", "/Sets/SET-B", "WIFI-1234", "WORK-WIFI", "ETHERNET-3456", "WORK-ETHERNET",
					).Replace(armedScutilSnapshot)
					outputs[getWiFiDNS] = "9.9.9.9\n"
				}
			}}
			manager := New(Networksetup{Run: recorder.run}, path)
			if err := manager.Repair(); !errors.Is(err, ErrServicesChanged) || errors.Is(err, ErrNetworkServicesPending) {
				t.Fatalf("Repair returned %v, want %v", err, ErrServicesChanged)
			}
			if slices.Contains(recorder.calls, restoreWiFi) != (tc.switchCommand == restoreWiFi) || slices.Contains(recorder.calls, restoreEthernet) {
				t.Fatalf("Repair did not stop on the location change: %q", recorder.calls)
			}
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, home) {
				t.Fatalf("Repair lost the Home baselines: %+v", got.Services)
			}

			recorder.before, recorder.calls = nil, nil
			if err := manager.Repair(); !errors.Is(err, ErrNetworkServicesPending) {
				t.Fatalf("Repair on Work returned %v, want %v", err, ErrNetworkServicesPending)
			}
			if slices.Contains(recorder.calls, getWiFiDNS) || slices.Contains(recorder.calls, getEthernetDNS) {
				t.Fatalf("Repair matched Work services to Home baselines: %q", recorder.calls)
			}
			outputs[getNetworkLocation], outputs[showScutilServices] = "Location A\n", armedScutilSnapshot
			outputs[getWiFiDNS] = TUNDNSAddress + "\n"
			if err := manager.Repair(); err != nil {
				t.Fatalf("Repair after Home returned: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("armed file remains after repair: %v", err)
			}
		})
	}
}

func TestRepairRechecksScopeWhenServiceUUIDIsUnavailable(t *testing.T) {
	const setup = `<dictionary> {
  Setup:/ : <dictionary> {
    UserDefinedName : %s
    CurrentSet : %s
  }
}
`
	const restoreWiFi = "/usr/sbin/networksetup -setdnsservers Wi-Fi 192.0.2.53"
	const homeLocation, homeSet = "Location A", "/Sets/SET-A"
	for _, tc := range []struct {
		name, command, location, set string
	}{
		{"location changes during read", getWiFiDNS, "Location B", homeSet},
		{"set changes during write", restoreWiFi, homeLocation, "/Sets/SET-B"},
		{"scope becomes unavailable", getWiFiDNS, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			const snapshot = `{"saved":{"services":[{"name":"Wi-Fi","servers":["192.0.2.53"]}]}}`
			if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
				t.Fatal(err)
			}
			outputs := map[string]string{
				listNetworkServices: networkServicesHeader + "Wi-Fi\n",
				getNetworkLocation:  homeLocation + "\n",
				showScutilServices:  fmt.Sprintf(setup, homeLocation, homeSet),
				getWiFiDNS:          TUNDNSAddress + "\n",
			}
			recorder := &dnsCommandRecorder{outputs: outputs, before: func(call string) {
				if call == tc.command {
					outputs[getNetworkLocation] = tc.location + "\n"
					outputs[showScutilServices] = fmt.Sprintf(setup, tc.location, tc.set)
					outputs[getWiFiDNS] = "9.9.9.9\n"
				}
			}}
			manager := New(Networksetup{Run: recorder.run}, path)
			if err := manager.Repair(); !errors.Is(err, ErrServicesChanged) {
				t.Fatalf("Repair returned %v, want %v", err, ErrServicesChanged)
			}
			if slices.Contains(recorder.calls, restoreWiFi) != (tc.command == restoreWiFi) {
				t.Fatalf("unexpected DNS writes during Repair: %q", recorder.calls)
			}
			want := []serviceDNS{{Name: "Wi-Fi", Location: homeLocation, CurrentSet: homeSet, Servers: []string{"192.0.2.53"}}}
			if got := readArmedMacSnapshot(t, path); !reflect.DeepEqual(got.Services, want) {
				t.Fatalf("Repair lost the original baseline or scope: %+v", got.Services)
			}
			recorder.before = nil
			if err := manager.Repair(); !errors.Is(err, ErrServicesChanged) {
				t.Fatalf("retry outside Home returned %v, want %v", err, ErrServicesChanged)
			}
			outputs[getNetworkLocation] = homeLocation + "\n"
			outputs[showScutilServices] = fmt.Sprintf(setup, homeLocation, homeSet)
			outputs[getWiFiDNS] = TUNDNSAddress + "\n"
			if err := manager.Repair(); err != nil {
				t.Fatalf("Repair after Home returned: %v", err)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("armed file remains after repair: %v", err)
			}
		})
	}
}

func TestSetRejectsBaselineWhenIdentityChangesDuringDNSRead(t *testing.T) {
	for _, tc := range []struct {
		name, snapshot, old, new string
	}{
		{
			name: "fresh capture and changed UUID", old: "WIFI-1234", new: "WORK-WIFI",
		},
		{
			name: "new service and changed location", old: "Location A", new: "Location B",
			snapshot: `{"saved":{"services":[{"id":"ETHERNET-3456","name":"Ethernet","automatic":true}]}}`,
		},
		{
			name: "pending baseline and changed set", old: "/Sets/SET-A", new: "/Sets/SET-B",
			snapshot: `{"saved":{"services":[{"id":"WIFI-1234","name":"Wi-Fi","servers":["192.0.2.53"],"pendingRepair":true}]}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dns.armed")
			if tc.snapshot != "" {
				if err := os.WriteFile(path, []byte(tc.snapshot), 0600); err != nil {
					t.Fatal(err)
				}
			}
			outputs := armedDNSCommands()
			outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
			recorder := &dnsCommandRecorder{outputs: outputs, before: func(call string) {
				if call == getWiFiDNS {
					outputs[getNetworkLocation] = strings.ReplaceAll(outputs[getNetworkLocation], tc.old, tc.new)
					outputs[showScutilServices] = strings.ReplaceAll(armedScutilSnapshot, tc.old, tc.new)
					outputs[getWiFiDNS] = "9.9.9.9\n"
				}
			}}
			manager := New(Networksetup{Run: recorder.run}, path)
			if err := manager.Set(); !errors.Is(err, ErrServicesChanged) {
				t.Fatalf("Set returned %v, want %v", err, ErrServicesChanged)
			}
			if strings.Contains(strings.Join(recorder.calls, "\n"), "-setdnsservers") {
				t.Fatalf("Set used an unverified baseline: %q", recorder.calls)
			}
			data, err := os.ReadFile(path)
			if tc.snapshot == "" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("capture created an armed snapshot: %s, %v", data, err)
				}
			} else if err != nil || string(data) != tc.snapshot {
				t.Fatalf("Extend changed the armed snapshot: %s, %v", data, err)
			}
		})
	}
}

func TestSetRefreshesReturningPendingServiceUsingManualAliDNS(t *testing.T) {
	outputs := armedDNSCommands()
	outputs[listNetworkServices] = networkServicesHeader + "Wi-Fi\n"
	recorder := &dnsCommandRecorder{outputs: outputs}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}

	outputs[listNetworkServices] = networkServicesHeader + "Ethernet\n"
	if err := manager.Repair(); !errors.Is(err, ErrNetworkServicesPending) {
		t.Fatalf("repair while Wi-Fi is absent returned %v, want %v", err, ErrNetworkServicesPending)
	}
	if err := manager.Set(); err != nil {
		t.Fatalf("arming Ethernet while Wi-Fi is absent: %v", err)
	}
	if got := readArmedMacSnapshot(t, path); len(got.Services) != 2 || !got.Services[0].PendingRepair || got.Services[0].ID != "WIFI-1234" {
		t.Fatalf("snapshot should retain pending Wi-Fi: %+v", got)
	}

	// Wi-Fi returns after Extend's first inventory read, while the OS is
	// already using its manually changed resolver.
	reads := 0
	recorder.before = func(call string) {
		if call != listNetworkServices {
			return
		}
		reads++
		if reads == 2 {
			outputs[listNetworkServices] = networkServicesHeader + "Ethernet\nWi-Fi\n"
			outputs[getWiFiDNS] = "223.5.5.5\n"
		}
	}
	recorder.calls = nil
	if err := manager.Set(); err != nil {
		t.Fatalf("applying DNS after Wi-Fi returned: %v", err)
	}
	if read, write := slices.Index(recorder.calls, getWiFiDNS), slices.Index(recorder.calls, setWiFiDNS); read < 0 || write <= read {
		t.Fatalf("Wi-Fi must be recaptured before arming: %v", recorder.calls)
	}
	saved := readArmedMacSnapshot(t, path)
	if len(saved.Services) != 2 || saved.Services[0].ID != "WIFI-1234" || saved.Services[0].PendingRepair ||
		saved.Services[0].Automatic || !slices.Equal(saved.Services[0].Servers, []string{"223.5.5.5"}) {
		t.Fatalf("returning Wi-Fi's resolver or identity was not recaptured: %+v", saved)
	}
	recorder.calls = nil
	if err := manager.Restore(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Wi-Fi 223.5.5.5") {
		t.Fatalf("restore should use Wi-Fi's refreshed baseline: %v", recorder.calls)
	}
}

func TestRestorePreservesManualDNSOnReturningPendingService(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	const snapshot = `{"saved":{"services":[{"name":"Wi-Fi","automatic":true,"pendingRepair":true}]}}`
	if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands()}
	recorder.outputs[getWiFiDNS] = "9.9.9.9\n"
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Restore(); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(recorder.calls, "/usr/sbin/networksetup -setdnsservers Wi-Fi Empty") {
		t.Fatalf("restore overwrote DNS for a pending service: %v", recorder.calls)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("armed file remains after restore: %v", err)
	}
}

func TestExtendKeepsBaselineWhenReturningServiceStillUsesPipe(t *testing.T) {
	for _, resolver := range []string{TUNDNSAddress, "223.5.5.5"} {
		t.Run(resolver, func(t *testing.T) {
			recorder := &dnsCommandRecorder{outputs: map[string]string{
				listNetworkServices: networkServicesHeader + "Wi-Fi\n",
				getWiFiDNS:          resolver + "\n",
			}}
			backend := Networksetup{Run: recorder.run}
			updated, err := backend.Extend(json.RawMessage(`{"services":[{"name":"Wi-Fi","automatic":true,"pendingRepair":true}]}`))
			if err != nil {
				t.Fatal(err)
			}
			var saved macSnapshot
			if err := json.Unmarshal(updated, &saved); err != nil {
				t.Fatal(err)
			}
			if want := []serviceDNS{{Name: "Wi-Fi", Automatic: true}}; !reflect.DeepEqual(saved.Services, want) {
				t.Fatalf("Extend replaced the saved baseline or left it pending: %+v", saved.Services)
			}
		})
	}
}

func TestCurrentServersUsePrimaryServiceAndSavedGlobalFallback(t *testing.T) {
	outputs := baseDNSCommands()
	outputs["/usr/sbin/scutil show State:/Network/Global/IPv4"] = "<dictionary> {\n  PrimaryService : 1234-ABCD\n}\n"
	outputs["/usr/sbin/scutil show State:/Network/Service/1234-ABCD/DNS"] = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : " + TUNDNSAddress + "\n  }\n}\n"
	recorder := &dnsCommandRecorder{outputs: outputs}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	got := manager.Servers()
	want := []string{"192.168.1.1:53", "[fe80::1%en0]:53"}
	var actual []string
	for _, server := range got {
		actual = append(actual, server.String())
	}
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("saved resolver fallback: %v", actual)
	}
}

type serversTestBackend struct {
	Backend
	apply   func()
	current func() []netip.AddrPort
}

func (b serversTestBackend) Capture() (json.RawMessage, error) {
	return json.RawMessage(`{"global":["192.0.2.53"]}`), nil
}

func (b serversTestBackend) Apply(json.RawMessage) error {
	b.apply()
	return nil
}

func (b serversTestBackend) CurrentServers() ([]netip.AddrPort, error) {
	return b.current(), nil
}

func TestServersCompletesWhileSetIsApplying(t *testing.T) {
	applying := make(chan struct{})
	release := make(chan struct{})
	finishApply := sync.OnceFunc(func() { close(release) })
	defer finishApply()
	backend := serversTestBackend{
		Backend: Networksetup{},
		apply: func() {
			close(applying)
			<-release
		},
		current: func() []netip.AddrPort {
			return []netip.AddrPort{netip.MustParseAddrPort(TUNDNSAddress + ":53")}
		},
	}
	manager := New(backend, filepath.Join(t.TempDir(), "dns.armed"))
	setDone := make(chan error, 1)
	go func() { setDone <- manager.Set() }()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	select {
	case <-applying:
	case err := <-setDone:
		t.Fatalf("Set returned before Apply: %v", err)
	case <-timeout.C:
		t.Fatal("Set did not reach Apply")
	}

	serversDone := make(chan []netip.AddrPort, 1)
	go func() { serversDone <- manager.Servers() }()
	select {
	case got := <-serversDone:
		want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Servers returned %v, want saved resolver %v", got, want)
		}
	case <-timeout.C:
		t.Fatal("Servers blocked while Set was in Apply")
	}
	finishApply()
	select {
	case err := <-setDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-timeout.C:
		t.Fatal("Set did not finish after Apply was released")
	}
}

func TestServersReadsFreshStateDuringEarlierLookup(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	finishLookup := sync.OnceFunc(func() { close(release) })
	defer finishLookup()
	var reads atomic.Int32
	first := netip.MustParseAddrPort("192.0.2.53:53")
	next := netip.MustParseAddrPort("192.0.2.54:53")
	manager := New(serversTestBackend{current: func() []netip.AddrPort {
		if reads.Add(1) == 1 {
			close(started)
			<-release
			return []netip.AddrPort{first}
		}
		return []netip.AddrPort{next}
	}}, filepath.Join(t.TempDir(), "dns.armed"))

	firstResult := make(chan []netip.AddrPort, 1)
	go func() { firstResult <- manager.Servers() }()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	select {
	case <-started:
	case <-timeout.C:
		t.Fatal("first lookup did not start")
	}

	nextResult := make(chan []netip.AddrPort, 1)
	go func() { nextResult <- manager.Servers() }()
	select {
	case got := <-nextResult:
		if len(got) != 1 || got[0] != next || reads.Load() != 2 {
			t.Fatalf("second lookup got %v after %d reads, want [%v] after 2 reads", got, reads.Load(), next)
		}
	case <-timeout.C:
		t.Fatal("second lookup waited for the earlier lookup")
	}

	finishLookup()
	select {
	case got := <-firstResult:
		if len(got) != 1 || got[0] != first {
			t.Fatalf("first lookup got %v, want [%v]", got, first)
		}
	case <-timeout.C:
		t.Fatal("first lookup did not finish after release")
	}
}

func TestCurrentServersFallsBackToIPv6AndZonesLinkLocalDNS(t *testing.T) {
	outputs := map[string]string{
		"/usr/sbin/scutil show State:/Network/Global/IPv4":           "<dictionary> {\n  Router : 192.0.2.1\n}\n",
		"/usr/sbin/scutil show State:/Network/Global/IPv6":           "<dictionary> {\n  PrimaryService : 6F00-ABCD\n  PrimaryInterface : en7\n}\n",
		"/usr/sbin/scutil show State:/Network/Service/6F00-ABCD/DNS": "<dictionary> {\n  ServerAddresses : <array> {\n    0 : fe80::1\n    1 : 2001:db8::53\n  }\n}\n",
	}
	servers, err := (Networksetup{Run: (&dnsCommandRecorder{outputs: outputs}).run}).CurrentServers()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"[fe80::1%en7]:53", "[2001:db8::53]:53"}
	var got []string
	for _, server := range servers {
		got = append(got, server.String())
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("IPv6 service resolvers: %v, want %v", got, want)
	}
}

func TestScutilParsersKeepScopedAddresses(t *testing.T) {
	ipv4 := "<dictionary> {\n  PrimaryService : 49F9-12AB\n}\n"
	dns := "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n    1 : fe80::1%en0\n  }\n  SearchDomains : <array> {\n  }\n}\n"
	if got := parseScutilValue(ipv4, "PrimaryService"); got != "49F9-12AB" {
		t.Fatalf("primary service %q", got)
	}
	if got, want := parseScutilServers(dns), []string{"192.168.1.1", "fe80::1%en0"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("scutil DNS servers %v, want %v", got, want)
	}
}

func TestUnsupportedBackendIsNoOp(t *testing.T) {
	manager := New(nil, filepath.Join(t.TempDir(), "dns.armed"))
	if manager.Supported() || manager.Set() != nil || manager.Restore() != nil || manager.Repair() != nil || manager.Servers() != nil {
		t.Fatal("unsupported DNS manager must be harmless")
	}
}

func TestNonDarwinDefaultIsNoOp(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the default backend is supported on macOS")
	}
	manager := NewDefault()
	if manager.Supported() || manager.Set() != nil || manager.Restore() != nil || manager.Repair() != nil || manager.Servers() != nil {
		t.Fatal("non-darwin default manager must be a no-op")
	}
}

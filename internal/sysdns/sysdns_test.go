// SPDX-License-Identifier: GPL-3.0-or-later

package sysdns

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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
		"/usr/sbin/networksetup -listallnetworkservices":  "An asterisk (*) denotes a network service is disabled.\nWi-Fi\n*Old VPN\nEthernet\n",
		"/usr/sbin/networksetup -getdnsservers Wi-Fi":     "192.168.1.1\nfe80::1%en0\n",
		"/usr/sbin/networksetup -getdnsservers Ethernet":  "There aren't any DNS Servers set on Ethernet.\n",
		"/usr/sbin/scutil show State:/Network/Global/DNS": "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 192.168.1.1\n    1 : fe80::1%en0\n  }\n}\n",
	}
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

func TestRepairPreservesUnreadableArmedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	manager := New(Networksetup{Run: (&dnsCommandRecorder{}).run}, path)
	if err := manager.Repair(); err == nil {
		t.Fatal("expected damaged snapshot error")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "damaged" {
		t.Fatalf("unreadable armed file was discarded: %q, %v", data, err)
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
	listNetworkServices = "/usr/sbin/networksetup -listallnetworkservices"
	getNetworkLocation  = "/usr/sbin/networksetup -getcurrentlocation"
	showScutilServices  = "/usr/sbin/scutil show ^(Setup:/?|Setup:/Network/Service/[^/]+(/DNS)?)$ pattern"
	setWiFiDNS          = "/usr/sbin/networksetup -setdnsservers Wi-Fi " + TUNDNSAddress
	setEthernetDNS      = "/usr/sbin/networksetup -setdnsservers Ethernet " + TUNDNSAddress
	flushDNSCache       = "/usr/bin/dscacheutil -flushcache"
	reloadDNSResponder  = "/usr/bin/killall -HUP mDNSResponder"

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

func TestSetSkipsWritesWhenScutilVerifiesArmedServices(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: armedDNSCommands()}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		listNetworkServices,
		"/usr/sbin/networksetup -getdnsservers Wi-Fi",
		"/usr/sbin/networksetup -getdnsservers Ethernet",
		"/usr/sbin/scutil show State:/Network/Global/DNS",
		listNetworkServices, getNetworkLocation, setWiFiDNS, setEthernetDNS, listNetworkServices,
		getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("first Set commands:\n%q\nwant:\n%q", recorder.calls, want)
	}

	want = []string{listNetworkServices, listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices, getNetworkLocation}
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
		listNetworkServices, listNetworkServices, getNetworkLocation, setWiFiDNS, setEthernetDNS,
		listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("first Set with an existing snapshot commands:\n%q\nwant:\n%q", recorder.calls, want)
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
				recorder.before = func(call string) {
					if call == showScutilServices {
						signature = "updated"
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
			want := []string{listNetworkServices, listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices, getNetworkLocation}
			if !reflect.DeepEqual(recorder.calls, want) {
				t.Fatalf("Set did not skip writes with the refreshed preferences signature: %q", recorder.calls)
			}
		})
	}
}

func TestSetReappliesAfterNetworkLocationSwitch(t *testing.T) {
	outputs := armedDNSCommands()
	outputs[listNetworkServices] = "Wi-Fi\n"
	locationA := strings.Replace(armedScutilSnapshot, ethernetScutil+armedEthernetDNS, "", 1)
	locationB := strings.NewReplacer("SET-A", "SET-B", "Location A", "Location B", "WIFI-1234", "WIFI-5678").Replace(locationA)
	outputs[showScutilServices] = locationA
	dnsByLocation := map[string]string{"Location A\n": "192.168.1.1", "Location B\n": "1.1.1.1"}
	recorder := &dnsCommandRecorder{outputs: outputs, before: func(call string) {
		if call == setWiFiDNS {
			dnsByLocation[outputs[getNetworkLocation]] = TUNDNSAddress
		}
	}}
	manager := New(Networksetup{Run: recorder.run}, filepath.Join(t.TempDir(), "dns.armed"))
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}

	outputs[getNetworkLocation] = "Location B\n"
	for _, snapshot := range []string{locationA, locationA, locationB} {
		outputs[showScutilServices] = snapshot
		dnsByLocation["Location B\n"] = "1.1.1.1"
		recorder.calls = nil
		if err := manager.Set(); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(recorder.calls, "\n")
		if dnsByLocation["Location B\n"] != TUNDNSAddress || !strings.Contains(calls, flushDNSCache) ||
			!strings.Contains(calls, reloadDNSResponder) || strings.Contains(calls, "-getdnsservers") {
			t.Fatalf("Set failed to arm Location B using the saved snapshot: %q", recorder.calls)
		}
	}

	recorder.calls = nil
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	want := []string{listNetworkServices, listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices, getNetworkLocation}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("Set failed to use the refreshed Location B fingerprint: %q", recorder.calls)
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
		listNetworkServices, listNetworkServices, getNetworkLocation, setWiFiDNS, setEthernetDNS,
		listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("Set trusted a snapshot with an unmatched active service: %q", recorder.calls)
	}
}

func TestSetReappliesWhenScutilCannotVerifyArmedServices(t *testing.T) {
	ethernetDNS := func(dns string) string {
		return strings.Replace(armedScutilSnapshot, armedEthernetDNS, dns, 1)
	}
	addEntry := func(entry string) string {
		return strings.TrimSuffix(armedScutilSnapshot, "}\n") + entry + "}\n"
	}
	const resolverEntry = "      0 : " + TUNDNSAddress + "\n"
	oldDNS := strings.Replace(armedEthernetDNS, "ETHERNET-3456", "OLD-2345", 1)
	for _, tt := range []struct {
		name     string
		snapshot string
		err      error
	}{
		{name: "drifted DNS", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, TUNDNSAddress, "1.1.1.1", 1))},
		{name: "quoted DNS address", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, TUNDNSAddress, `"`+TUNDNSAddress+`"`, 1))},
		{name: "missing DNS key", snapshot: ethernetDNS("")},
		{name: "disabled Ethernet", snapshot: strings.Replace(armedScutilSnapshot, "UserDefinedName : Ethernet", "UserDefinedName : Ethernet\n    __INACTIVE__ : 1", 1)},
		{name: "disabled DNS", snapshot: ethernetDNS(strings.Replace(armedEthernetDNS, "    ServerAddresses", "    __INACTIVE__ : 1\n    ServerAddresses", 1))},
		{name: "show error", snapshot: armedScutilSnapshot, err: os.ErrPermission},
		{name: "truncated snapshot", snapshot: strings.TrimSuffix(armedScutilSnapshot, "}\n")},
		{name: "extra response", snapshot: armedScutilSnapshot + "<dictionary> {\n}\n"},
		{name: "unbalanced nested dictionary", snapshot: ethernetDNS(strings.TrimSuffix(armedEthernetDNS, "  }\n"))},
		{name: "duplicate key", snapshot: addEntry(ethernetScutil)},
		{name: "duplicate active Wi-Fi", snapshot: strings.Replace(addEntry(oldDNS), "    __INACTIVE__ : 1\n", "", 1)},
		{name: "empty active name", snapshot: addEntry("  Setup:/Network/Service/EMPTY : <dictionary> {\n    UserDefinedName : \n  }\n")},
		{name: "missing setup root", snapshot: strings.Replace(armedScutilSnapshot, "  Setup:/ : <dictionary> {\n    UserDefinedName : Location A\n  }\n", "", 1)},
		{name: "empty current set", snapshot: strings.Replace(armedScutilSnapshot, "CurrentSet : /Sets/SET-A", "CurrentSet : ", 1)},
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
		{name: "whitespace in service ID", snapshot: strings.ReplaceAll(armedScutilSnapshot, "ETHERNET-3456", "ETHERNET-3456 ")},
		{name: "newline in service ID", snapshot: strings.ReplaceAll(armedScutilSnapshot, "ETHERNET-3456", "ETHERNET-3456\ninvalid")},
		{name: "unexpected key", snapshot: addEntry("  Setup:/Network/Service/UNEXPECTED/IPv4 : <dictionary> {\n  }\n")},
		{name: "wrong value type", snapshot: addEntry("  Setup:/Network/Service/UNEXPECTED : <array> {\n  }\n")},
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
			if err := manager.Set(); err != nil {
				t.Fatal(err)
			}
			want := []string{
				listNetworkServices, listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
				listNetworkServices, getNetworkLocation, showScutilServices, flushDNSCache, reloadDNSResponder,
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
				listNetworkServices, listNetworkServices, getNetworkLocation, setWiFiDNS, setEthernetDNS,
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
		listNetworkServices, listNetworkServices, getNetworkLocation, showScutilServices, setWiFiDNS, setEthernetDNS,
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
	want = []string{listNetworkServices, listNetworkServices, getNetworkLocation, showScutilServices, listNetworkServices, getNetworkLocation}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("verified retry commands:\n%q\nwant:\n%q", recorder.calls, want)
	}
}

func TestSetContextWithCanceledContextDoesNotTouchBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(struct{ Backend }{}, path)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := manager.SetContext(ctx); err != context.Canceled {
		t.Fatalf("SetContext returned %v, want context.Canceled", err)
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

func TestSetFailureKeepsServicesThatCouldNotBeRolledBack(t *testing.T) {
	recorder := &dnsCommandRecorder{outputs: baseDNSCommands(), fail: map[string]error{
		"/usr/sbin/networksetup -setdnsservers Ethernet " + TUNDNSAddress:     os.ErrPermission,
		"/usr/sbin/networksetup -setdnsservers Wi-Fi 192.168.1.1 fe80::1%en0": os.ErrPermission,
	}}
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
	if !strings.Contains(strings.Join(recorder.calls, "\n"), "/usr/sbin/networksetup -setdnsservers Ethernet Empty") {
		t.Fatalf("rollback did not continue after a service error: %v", recorder.calls)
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
	outputs := baseDNSCommands()
	recorder := &dnsCommandRecorder{outputs: outputs}
	path := filepath.Join(t.TempDir(), "dns.armed")
	manager := New(Networksetup{Run: recorder.run}, path)
	if err := manager.Set(); err != nil {
		t.Fatal(err)
	}
	recorder.outputs["/usr/sbin/networksetup -listallnetworkservices"] = "An asterisk (*) denotes a network service is disabled.\nWi-Fi\n"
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

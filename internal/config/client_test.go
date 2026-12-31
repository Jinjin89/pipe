// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"pipe/internal/engine"
	"pipe/internal/failover"
	"pipe/internal/link"
)

func TestClientRelayEndpoints(t *testing.T) {
	const host = "relay.example"
	const hop = "20000-20005"
	pin := link.EncodeKey([32]byte{1})
	profile := link.Profile{Host: "origin.example", CDN: "cdn.example", FastPort: 3000, StealthPort: 4000}
	options := ClientOptions{Preferences: Defaults(), Profile: &profile}
	for _, tc := range []struct {
		name, code, pin, directHop string
		want                       engine.Relay
	}{
		{"disabled", "", pin, hop, engine.Relay{}},
		{"bare unpinned", host, "", hop, engine.Relay{Host: host, Tags: []string{"stealth"}, StealthPort: 4000}},
		{"bare pinned", host, pin, "", engine.Relay{Host: host, Tags: []string{"stealth", "fast"}, StealthPort: 4000, FastPort: 3000}},
		{"bare hopping", host, pin, hop, engine.Relay{Host: host, Tags: []string{"stealth", "fast"}, StealthPort: 4000, FastPort: 20000, FastPorts: "20000:20005"}},
		{"TCP only", host + ":8444", pin, hop, engine.Relay{Host: host, Tags: []string{"stealth"}, StealthPort: 8444}},
		{"UDP only", host + "/444", pin, hop, engine.Relay{Host: host, Tags: []string{"fast"}, FastPort: 444}},
		{"hop only", host + "/30000-30005", pin, "", engine.Relay{Host: host, Tags: []string{"fast"}, FastPort: 30000, FastPorts: "30000:30005"}},
		{"TCP and hop", host + ":8444/30000-30005", pin, hop, engine.Relay{Host: host, Tags: []string{"stealth", "fast"}, StealthPort: 8444, FastPort: 30000, FastPorts: "30000:30005"}},
		{"UDP only unpinned", host + "/444", "", hop, engine.Relay{Host: host}},
		{"TCP and hop unpinned", host + ":8444/30000-30005", "", "", engine.Relay{Host: host, Tags: []string{"stealth"}, StealthPort: 8444}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile.FastPin, profile.FastHop, options.Relay = tc.pin, tc.directHop, tc.code
			compiled, err := BuildClient(options)
			if err != nil {
				t.Fatal(err)
			}
			if got := compiled.Relay; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("relay %+v, want %+v", got, tc.want)
			}
			options.Relay = ""
			direct, err := BuildClient(options)
			if err != nil || !reflect.DeepEqual(compiled.Config["outbounds"], direct.Config["outbounds"]) {
				t.Fatalf("relay changed the origin ports or authentication: %v", err)
			}
		})
	}
	options.Relay = profile.Host + ":8444/444"
	if _, err := BuildClient(options); err == nil {
		t.Fatal("accepted the origin as its own relay")
	}
	options.Mode, options.Profile = Direct, nil
	if _, err := BuildClient(options); err == nil {
		t.Fatal("accepted a relay without a profile")
	}
}

func TestRelayBootstrapUsesProxyEndpointResolver(t *testing.T) {
	profile := link.Profile{
		Host: "origin.example", CDN: "cdn.example", FastPin: link.EncodeKey([32]byte{1}),
	}
	options := ClientOptions{Preferences: Defaults(), Profile: &profile, Relay: "relay.example:8444/30000-30005"}
	compiled, err := BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	if hosts := clientDNSByTag(compiled)[proxyBootstrapDoH]["hosts"]; !reflect.DeepEqual(hosts, []string{"origin.example", "cdn.example", "relay.example"}) {
		t.Fatalf("bootstrap hosts %v", hosts)
	}

	options.TestAddress, options.TestCAFile = netip.MustParseAddr("127.0.0.1"), "ca.pem"
	options.IPv6 = false
	compiled, err = BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := clientDNSByTag(compiled)[proxyBootstrapDoH]
	if !reflect.DeepEqual(bootstrap["hosts"], []string{"relay.example"}) ||
		!reflect.DeepEqual(bootstrap["upstreams"], []string{bootstrapAliDNSDoH, bootstrapBackupDoH}) {
		t.Fatalf("bootstrap with an IPv4-only literal origin: %v", bootstrap)
	}
	outbounds := clientOutboundsByTag(compiled)
	for _, tier := range []string{"fast", "stealth"} {
		want := engine.Object{"server": proxyBootstrapDoH, "strategy": "ipv4_only", "disable_cache": true}
		if got := outbounds[tier]["domain_resolver"]; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s bootstrap resolver %v, want %v", tier, got, want)
		}
	}
	if outbounds["rescue"]["domain_resolver"] != nil {
		t.Fatal("Rescue must not look up the relay")
	}

	options.Relay = "127.0.0.2:8444/444"
	compiled, err = BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	if clientDNSByTag(compiled)[proxyBootstrapDoH] != nil {
		t.Fatal("literal relay must not need bootstrap DNS")
	}
}

func TestUnusedRelayDoesNotAddBootstrap(t *testing.T) {
	options := ClientOptions{
		Preferences: Defaults(), Profile: &link.Profile{Host: "origin.example"}, Relay: "relay.example/444",
	}
	compiled, err := BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	if hosts := clientDNSByTag(compiled)[proxyBootstrapDoH]["hosts"]; !reflect.DeepEqual(hosts, []string{"origin.example"}) {
		t.Fatalf("bootstrap hosts %v", hosts)
	}

	options.TestAddress, options.TestCAFile = netip.MustParseAddr("127.0.0.1"), "ca.pem"
	compiled, err = BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	if clientDNSByTag(compiled)[proxyBootstrapDoH] != nil {
		t.Fatal("an unused relay name created a bootstrap resolver")
	}
}

func TestRescueUsesExplicitPayloadEncryption(t *testing.T) {
	options, err := BuildClient(ClientOptions{
		Preferences: Defaults(), Profile: &link.Profile{Host: "origin.example", CDN: "cdn.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, outbound := range options.Config["outbounds"].([]engine.Object) {
		if outbound["tag"] == "rescue" {
			if outbound["security"] != "chacha20-poly1305" || outbound["alter_id"] != 0 {
				t.Fatalf("rescue must explicitly encrypt its VMess-AEAD payload, got %v", outbound["security"])
			}
			return
		}
	}
	t.Fatal("missing rescue outbound")
}

func TestSmartRouteKeepsProxyDestinationsUnresolved(t *testing.T) {
	options, err := BuildClient(ClientOptions{Preferences: Defaults(), Profile: &link.Profile{Host: "origin.example"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"geosite-cn", "geosite-geolocation-!cn", "geoip-cn"} {
		if !slices.Contains(options.RuleSets, name) {
			t.Errorf("missing rule set %q", name)
		}
	}
	route := options.Config["route"].(engine.Object)
	rules := route["rules"].([]engine.Object)
	for _, rule := range rules {
		if rule["action"] == "resolve" {
			t.Fatal("client routing may not resolve a proxy destination before transit")
		}
	}
	google := smartProxyGoogleDomains()
	google["outbound"] = "proxy"
	want := []engine.Object{
		google,
		{"rule_set": "geosite-cn", "outbound": "direct"},
		{"rule_set": "geosite-geolocation-!cn", "outbound": "proxy"},
		{"type": "logical", "mode": "and", "outbound": "direct", "rules": []engine.Object{
			{"type": "logical", "mode": "or", "rules": []engine.Object{{"ip_version": 4}, {"ip_version": 6}}},
			{"rule_set": "geoip-cn"},
		}},
	}
	if route["final"] != "proxy" || len(rules) < len(want) || !reflect.DeepEqual(rules[len(rules)-len(want):], want) {
		t.Fatal("expected Google override, CN and non-CN site rules, IP-only GeoIP, and proxy fallback")
	}
}

func TestClientTestHostsResolveOnlyMappedNames(t *testing.T) {
	const host = "cn.split.test"
	options := ClientOptions{
		Preferences: Defaults(),
		Profile:     &link.Profile{Host: "origin.example"},
		TestHosts:   map[string]netip.Addr{host: netip.MustParseAddr("11.0.0.80")},
	}
	if _, err := BuildClient(options); err == nil || err.Error() != "--test-hosts requires --test-ca" {
		t.Fatalf("BuildClient without test CA returned %v", err)
	}
	options.TestCAFile = "test-ca.pem"
	options.Rules = []Rule{{"domain", host, "direct"}}
	compiled, err := BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	resolver := clientDNSByTag(compiled)[engine.TestHostsTag]
	if resolver["type"] != "hosts" || !reflect.DeepEqual(resolver["predefined"], options.TestHosts) {
		t.Fatalf("expected predefined test hosts, got %v", resolver)
	}
	rules := compiled.Config["route"].(engine.Object)["rules"].([]engine.Object)
	for i, rule := range rules {
		if rule["action"] == "resolve" {
			if rule["server"] != engine.TestHostsTag || !reflect.DeepEqual(rule["domain"], []string{host}) ||
				!slices.ContainsFunc(rules[i+1:], func(r engine.Object) bool {
					return reflect.DeepEqual(r, engine.Object{"domain": host, "outbound": "direct"})
				}) {
				t.Fatalf("expected the test mapping before its direct rule, got %v", rules)
			}
			return
		}
	}
	t.Fatal("missing test hosts resolve rule")
}

func TestProxyHostBootstrapUsesDirectDoH(t *testing.T) {
	preferences := Defaults()
	preferences.TUN = true
	options, err := BuildClient(ClientOptions{
		Preferences: preferences, Profile: &link.Profile{Host: "origin.example", CDN: "cdn.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	servers, outbounds := clientDNSByTag(options), clientOutboundsByTag(options)
	bootstrap := servers[proxyBootstrapDoH]
	if bootstrap["type"] != engine.BootstrapDNSType ||
		!reflect.DeepEqual(bootstrap["hosts"], []string{"origin.example", "cdn.example"}) ||
		!reflect.DeepEqual(bootstrap["upstreams"], []string{bootstrapAliDNSDoH, bootstrapBackupDoH, bootstrapAliDNSV6, bootstrapBackupV6}) {
		t.Fatalf("unexpected bootstrap transport: %v", bootstrap)
	}
	for tag, want := range map[string]string{
		bootstrapAliDNSDoH: "223.5.5.5", bootstrapBackupDoH: "1.1.1.1",
		bootstrapAliDNSV6: "2400:3200::1", bootstrapBackupV6: "2606:4700:4700::1111",
	} {
		server := servers[tag]
		if server["type"] != "https" || server["server"] != want || server["detour"] != nil || server["tls"].(engine.Object)["enabled"] != true {
			t.Fatalf("%s must dial %s directly with TLS: %v", tag, want, server)
		}
	}
	for tag, want := range map[string]string{
		bootstrapAliDNSDoH: "dns.alidns.com", bootstrapAliDNSV6: "dns.alidns.com",
		bootstrapBackupDoH: "cloudflare-dns.com", bootstrapBackupV6: "cloudflare-dns.com",
	} {
		if servers[tag]["tls"].(engine.Object)["server_name"] != want {
			t.Errorf("%s has the wrong TLS name: %v", tag, servers[tag]["tls"])
		}
	}
	for _, tier := range []string{"fast", "stealth", "rescue"} {
		resolver := outbounds[tier]["domain_resolver"].(engine.Object)
		if resolver["server"] != proxyBootstrapDoH || resolver["disable_cache"] != true {
			t.Errorf("%s must use the dedicated bootstrap cache: %v", tier, resolver)
		}
	}
	route := options.Config["route"].(engine.Object)
	if route["auto_detect_interface"] != true || route["default_domain_resolver"].(engine.Object)["server"] != domesticDoH {
		t.Fatal("outbound bootstrap must use the detected physical interface and an encrypted default resolver")
	}
	if servers[privateLocalDNS]["type"] != "local" || outbounds["lan"]["domain_resolver"].(engine.Object)["server"] != privateLocalDNS {
		t.Fatal("private LAN hostnames should still use the local resolver")
	}
	for _, r := range options.Config["dns"].(engine.Object)["rules"].([]engine.Object) {
		if r["server"] == privateLocalDNS {
			want := privateDomains()
			want["server"] = privateLocalDNS
			if !reflect.DeepEqual(r, want) {
				t.Fatalf("local DNS selected for a nonprivate rule: %v", r)
			}
		}
	}
}

func TestLANProviderRoutesPrivateNamesAndUsesPlatformMDNS(t *testing.T) {
	provider := func() []netip.AddrPort { return []netip.AddrPort{netip.MustParseAddrPort("192.168.1.1:53")} }
	preferences := Defaults()
	preferences.TUN = true
	options := ClientOptions{
		Preferences: preferences, Profile: &link.Profile{Host: "origin.example"},
		TUNIPv6: true, LANDNSServers: provider,
	}
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			compiled, err := buildClientForOS(options, goos)
			if err != nil {
				t.Fatal(err)
			}
			servers, outbounds := clientDNSByTag(compiled), clientOutboundsByTag(compiled)
			if compiled.LANDNSServers == nil || servers[privateLocalDNS]["type"] != engine.LANDNSType {
				t.Fatal("engine options dropped the LAN DNS provider")
			}
			privateDNS, privateRoute := privateDomains(), privateDomains()
			privateDNS["server"], privateRoute["outbound"] = privateLocalDNS, "lan"
			wantDNS, wantRoute := []engine.Object{privateDNS}, []engine.Object{privateRoute}
			if goos == "darwin" {
				wantOutbound := engine.Object{"type": "direct", "tag": lanMDNS, "domain_resolver": engine.Object{"server": localMDNS}}
				if servers[localMDNS]["type"] != "local" || !reflect.DeepEqual(outbounds[lanMDNS], wantOutbound) {
					t.Fatalf("Darwin mDNS server %v, outbound %v", servers[localMDNS], outbounds[lanMDNS])
				}
				wantDNS = append([]engine.Object{{"domain_suffix": "local", "server": localMDNS}}, wantDNS...)
				wantRoute = append([]engine.Object{{"domain_suffix": "local", "outbound": lanMDNS}}, wantRoute...)
			} else if servers[localMDNS] != nil || outbounds[lanMDNS] != nil {
				t.Fatal("Darwin mDNS options were emitted on Linux")
			}
			dns := compiled.Config["dns"].(engine.Object)["rules"].([]engine.Object)
			route := compiled.Config["route"].(engine.Object)["rules"].([]engine.Object)
			if !reflect.DeepEqual(dns[:len(wantDNS)], wantDNS) || !reflect.DeepEqual(route[3:3+len(wantRoute)], wantRoute) {
				t.Fatalf("unexpected LAN precedence in DNS %v and route %v", dns, route)
			}
		})
	}
}

func TestProxyBootstrapBypassesLiteralAddresses(t *testing.T) {
	for _, test := range []struct {
		name, host, cdn, originIP, cdnIP string
		address                          netip.Addr
	}{
		{"literal", "203.0.113.1", "2001:db8::1", "203.0.113.1", "2001:db8::1", netip.Addr{}},
		{"test address", "origin.example", "cdn.example", "127.0.0.1", "127.0.0.1", netip.MustParseAddr("127.0.0.1")},
	} {
		t.Run(test.name, func(t *testing.T) {
			options, err := BuildClient(ClientOptions{
				Preferences: Defaults(), Profile: &link.Profile{Host: test.host, CDN: test.cdn, Port: 18443},
				TestAddress: test.address, TestCAFile: "test-ca.pem",
			})
			if err != nil {
				t.Fatal(err)
			}
			servers, outbounds := clientDNSByTag(options), clientOutboundsByTag(options)
			if servers[proxyBootstrapDoH] != nil || servers[bootstrapAliDNSDoH] != nil || servers[bootstrapBackupDoH] != nil {
				t.Fatal("literal endpoints should not need bootstrap DNS transports")
			}
			for tag, ip := range map[string]string{"fast": test.originIP, "stealth": test.originIP, "rescue": test.cdnIP} {
				outbound := outbounds[tag]
				if outbound["server"] != ip || outbound["domain_resolver"] != nil {
					t.Errorf("%s did not dial the literal endpoint without a resolver", tag)
				}
			}
			rescue := outbounds["rescue"]
			if test.address.IsValid() && rescue["server_port"] != uint16(18443) {
				t.Fatal("Rescue should still use the configured test port")
			}
			if rescue["tls"].(engine.Object)["server_name"] != test.cdn {
				t.Fatal("address override changed the CDN TLS name")
			}
		})
	}
}

func TestProxyTLSFingerprintsAndRescueUserAgent(t *testing.T) {
	options, err := BuildClient(ClientOptions{
		Preferences: Defaults(), Profile: &link.Profile{Host: "origin.example", CDN: "cdn.example"}, TestCAFile: "test-ca.pem",
	})
	if err != nil {
		t.Fatal(err)
	}
	outbounds := clientOutboundsByTag(options)
	for _, tier := range []string{"fast", "stealth", "rescue"} {
		tlsOptions := outbounds[tier]["tls"].(engine.Object)
		if tlsOptions["certificate_path"] != "test-ca.pem" {
			t.Errorf("%s dropped the test CA", tier)
		}
		if tier == "fast" {
			if tlsOptions["utls"] != nil {
				t.Fatal("uTLS would break the native QUIC transport")
			}
			continue
		}
		if !reflect.DeepEqual(tlsOptions["utls"], engine.Object{"enabled": true, "fingerprint": "chrome"}) {
			t.Errorf("%s must use the Chrome uTLS profile", tier)
		}
	}
	headers := outbounds["rescue"]["transport"].(engine.Object)["headers"].(engine.Object)
	userAgent, _ := headers["User-Agent"].(string)
	if !strings.Contains(userAgent, "Chrome/133.0.0.0") || strings.Contains(userAgent, "Go-http-client") || headers["Host"] != "cdn.example" {
		t.Fatalf("invalid Rescue WebSocket headers: %v", headers)
	}
}

func TestSharedClientEndpointsUseIndependentPortsAndNames(t *testing.T) {
	pin := [32]byte{45, 67}
	profile := &link.Profile{
		Host: "origin.example", CDN: "static.website.example", CDNPort: 2053, FastPort: 14443, StealthPort: 8443,
		FastSNI: "fast.example", RealitySNI: "cover.example", FastPin: link.EncodeKey(pin), FastHop: "20000-40000",
	}
	options, err := BuildClient(ClientOptions{
		Preferences: Defaults(), Profile: profile, TestCAFile: "fixture-ca.pem",
		TestAddress: netip.MustParseAddr("10.83.0.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := clientOutboundsByTag(options)
	for tag, want := range map[string]struct {
		port uint16
		name string
	}{
		"fast": {14443, "fast.example"}, "stealth": {8443, "cover.example"}, "rescue": {2053, "static.website.example"},
	} {
		if out[tag]["server_port"] != want.port || out[tag]["tls"].(engine.Object)["server_name"] != want.name {
			t.Errorf("wrong %s endpoint", tag)
		}
	}
	rescue := out["rescue"]
	if rescue["server"] != "10.83.0.1" || rescue["transport"].(engine.Object)["headers"].(engine.Object)["Host"] != profile.CDN {
		t.Fatal("Rescue must dial the test address with the CDN hostname in the WebSocket Host header")
	}
	fast, fastTLS := out["fast"], out["fast"]["tls"].(engine.Object)
	if fastTLS["certificate_path"] != nil || !reflect.DeepEqual(fastTLS["certificate_public_key_sha256"], [][]byte{pin[:]}) {
		t.Fatal("Fast pin must replace the CA and use the standard binary JSON representation")
	}
	if !reflect.DeepEqual(fast["server_ports"], []string{"20000:40000"}) || fast["hop_interval"] != "30s" {
		t.Fatal("incorrect Fast port hopping configuration")
	}
}

func TestLiteralOriginUsesFastSNIForStealthByDefault(t *testing.T) {
	profile := &link.Profile{Host: "2001:db8::1", FastSNI: "origin.example"}
	options, err := BuildClient(ClientOptions{Preferences: Defaults(), Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	out := clientOutboundsByTag(options)
	stealth := out["stealth"]
	if stealth["server"] != profile.Host || stealth["tls"].(engine.Object)["server_name"] != profile.FastSNI {
		t.Fatal("Stealth did not use the DNS name configured for the literal origin")
	}
}

func clientDNSByTag(options engine.Options) map[string]engine.Object {
	return optionsByTag(options.Config["dns"].(engine.Object)["servers"].([]engine.Object))
}

func clientOutboundsByTag(options engine.Options) map[string]engine.Object {
	return optionsByTag(options.Config["outbounds"].([]engine.Object))
}

func optionsByTag(objects []engine.Object) map[string]engine.Object {
	result := make(map[string]engine.Object, len(objects))
	for _, object := range objects {
		result[object["tag"].(string)] = object
	}
	return result
}

func TestRuleRoundTrip(t *testing.T) {
	for _, text := range []string{
		"example.com -> proxy",
		"suffix:example.com -> direct",
		"keyword:ads -> block",
		"192.0.2.0/24 -> direct",
		"192.0.2.7 -> proxy",
		"2001:db8::/32 -> block",
		"app:com.example.app -> proxy",
		"process:curl -> direct",
		"process:/usr/bin/curl -> proxy",
	} {
		rule, err := ParseRule(text)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		again, err := ParseRule(FormatRule(rule))
		if err != nil || again != rule {
			t.Errorf("%s: %q -> %+v, %v (want %+v)", text, FormatRule(rule), again, err, rule)
		}
	}
	if _, err := ParseRule("example.com -> maybe"); err == nil {
		t.Error("accepted a bad action")
	}
}

func TestClientLogLevel(t *testing.T) {
	for level, want := range map[string]string{"": "warn", "warn": "warn", "info": "info", "debug": "debug"} {
		options, err := BuildClient(ClientOptions{Preferences: Preferences{Mode: Direct}, LogLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		if got := options.Config["log"].(engine.Object)["level"]; got != want {
			t.Errorf("level %q -> %v, want %v", level, got, want)
		}
	}
	if _, err := BuildClient(ClientOptions{Preferences: Preferences{Mode: Direct}, LogLevel: "trace"}); err == nil {
		t.Error("accepted trace")
	}
}

func TestLANRulesPrecedeUserRules(t *testing.T) {
	compiled, err := BuildClient(ClientOptions{
		Preferences: Preferences{Mode: Global, Rules: []Rule{{"domain", "example.com", "proxy"}}},
		Profile:     &link.Profile{Host: "origin.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rules := compiled.Config["route"].(engine.Object)["rules"].([]engine.Object)
	private, user := -1, -1
	for i, r := range rules {
		if r["ip_is_private"] == true {
			private = i
		}
		if r["domain"] == "example.com" {
			user = i
		}
	}
	if private < 0 || user < 0 || private > user {
		t.Fatalf("LAN rule at %d, user rule at %d", private, user)
	}
}

func TestTUNInboundForOS(t *testing.T) {
	for _, test := range []struct {
		name   string
		goos   string
		mobile bool
		mtu    any
		stack  string
	}{
		{"Darwin desktop", "darwin", false, nil, "mixed"},
		{"Darwin mobile", "darwin", true, 9000, "gvisor"},
		{"Android mobile", "android", true, 9000, "gvisor"},
		{"Android without mobile options", "android", false, nil, "gvisor"},
		{"Linux desktop", "linux", false, nil, "mixed"},
		{"Windows desktop", "windows", false, nil, "mixed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			inbound := tunInboundForOS(ClientOptions{Mobile: test.mobile}, test.goos)
			if got, present := inbound["mtu"]; got != test.mtu || present != (test.mtu != nil) {
				t.Errorf("mtu = %v (present: %t), want %v", got, present, test.mtu)
			}
			if got := inbound["stack"]; got != test.stack {
				t.Errorf("stack = %v, want %q", got, test.stack)
			}
		})
	}
}

func TestTUNInboundUDPMapping(t *testing.T) {
	profile := &link.Profile{Host: "origin.example"}
	proxy := []Rule{{Field: "domain", Match: "remote.example", Action: "proxy"}}
	for _, tc := range []struct {
		name, mode string
		profile    *link.Profile
		rules      []Rule
		want       bool
	}{
		{"Direct without profile", Direct, nil, nil, false},
		{"Direct with block rule", Direct, nil, []Rule{{Field: "domain", Match: "blocked.example", Action: "block"}}, true},
		{"Direct with profile", Direct, profile, nil, true},
		{"Direct with proxy rule", Direct, profile, proxy, true},
		{"Smart", Smart, profile, nil, true},
		{"Global", Global, profile, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inbound := tunInboundForOS(ClientOptions{
				Preferences: Preferences{Mode: tc.mode, TUN: true, Rules: tc.rules}, Profile: tc.profile,
			}, "darwin")
			got, present := inbound["udp_mapping"]
			if !tc.want && present {
				t.Errorf("udp_mapping = %v, want omitted", got)
			}
			if tc.want && got != "address_and_port_dependent" {
				t.Errorf("udp_mapping = %v, want address_and_port_dependent", got)
			}
		})
	}
}

func TestTUNListenAddsLoopbackMixedInbound(t *testing.T) {
	build := func(o ClientOptions) map[string]engine.Object {
		o.Preferences = Defaults()
		o.TUN = true
		o.Profile = &link.Profile{Host: "origin.example"}
		options, err := BuildClient(o)
		if err != nil {
			t.Fatal(err)
		}
		return optionsByTag(options.Config["inbounds"].([]engine.Object))
	}
	both := build(ClientOptions{TUNListen: true, Listen: "127.0.0.1:7999"})
	tun, mixed := both["tun-in"], both["mixed-in"]
	if tun == nil || mixed == nil {
		t.Fatalf("want both inbounds, got %v", both)
	}
	if tun["dns_mode"] != "hijack" || mixed["dns_mode"] != nil {
		t.Fatalf("DNS hijack must stay on the TUN inbound only: %v %v", tun, mixed)
	}
	if mixed["listen"] != "127.0.0.1" || mixed["listen_port"] != uint16(7999) || mixed["set_system_proxy"] != false {
		t.Fatalf("unexpected mixed inbound: %v", mixed)
	}
	if one := build(ClientOptions{}); one["mixed-in"] != nil || one["tun-in"] == nil {
		t.Fatalf("plain TUN must stay TUN only: %v", one)
	}
	if one := build(ClientOptions{TUNListen: true, Mobile: true}); one["mixed-in"] != nil {
		t.Fatalf("Mobile must not get the mixed inbound: %v", one)
	}
	preferences := Defaults()
	preferences.TUN = true
	_, err := BuildClient(ClientOptions{Preferences: preferences, TUNListen: true, Listen: "0.0.0.0:7890",
		Profile: &link.Profile{Host: "origin.example"}})
	if err == nil {
		t.Fatal("TUNListen must validate the listen address as loopback")
	}
}

func TestTUNAddressFollowsTUNIPv6(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			prefs := Defaults()
			prefs.TUN = true
			prefs.IPv6 = !ipv6 // the preference alone doesn't decide
			compiled, err := BuildClient(ClientOptions{
				Preferences: prefs, Mobile: mobile, TUNIPv6: ipv6, Profile: &link.Profile{Host: "origin.example"},
			})
			if err != nil {
				t.Fatalf("mobile=%t ipv6=%t: %v", mobile, ipv6, err)
			}
			tun := optionsByTag(compiled.Config["inbounds"].([]engine.Object))["tun-in"]
			addrs := tun["address"].([]string)
			want := []string{"172.19.0.1/30"}
			if ipv6 {
				want = append(want, "fdfe:dcba:9876::1/126")
			}
			if !slices.Equal(addrs, want) {
				t.Errorf("mobile=%t ipv6=%t: TUN addresses = %v, want %v", mobile, ipv6, addrs, want)
			}
		}
	}
}

func TestTUNFakeIPDNSRules(t *testing.T) {
	direct := Rule{Field: "domain_suffix", Match: "direct.example", Action: "direct"}
	proxy := Rule{Field: "domain", Match: "weixin.qq.com", Action: "proxy"}
	remote := Rule{Field: "domain", Match: "remote.example", Action: "proxy"}
	cidr := Rule{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "proxy"}
	process := Rule{Field: "process_name", Match: "curl", Action: "proxy"}
	block := Rule{Field: "process_name", Match: "blockedapp", Action: "block"}
	before := Rule{Field: "domain", Match: "direct.before.example", Action: "direct"}
	after := Rule{Field: "domain", Match: "direct.after.example", Action: "direct"}
	t.Run("CIDR proxy requires profile", func(t *testing.T) {
		_, err := BuildClient(ClientOptions{Preferences: Preferences{Mode: Direct, TUN: true, Rules: []Rule{cidr}}})
		if err == nil {
			t.Fatal("accepted a proxy CIDR without a profile")
		}
	})

	private := privateDomains()
	private["server"] = privateLocalDNS
	directHints := fakeIPHintRule(engine.Object{"domain_suffix": direct.Match})
	directDNS := engine.Object{"domain_suffix": direct.Match, "server": domesticDoH}
	googleDNS := smartProxyGoogleDomains()
	googleDNS["server"] = "proxy-doh"
	processRules := []engine.Object{
		fakeIPRule(engine.Object{"process_name": process.Match}), fakeIPHintRule(engine.Object{"process_name": process.Match}),
		{"process_name": process.Match, "server": "proxy-doh"},
	}
	afterProcess := []engine.Object{
		fakeIPRule(engine.Object{"domain": after.Match}), fakeIPHintRule(engine.Object{"domain": after.Match}),
		{"domain": after.Match, "server": domesticDoH},
		fakeIPRule(smartProxyGoogleDomains()), fakeIPHintRule(smartProxyGoogleDomains()), googleDNS,
		fakeIPRule(engine.Object{"rule_set": "geosite-cn"}), fakeIPHintRule(engine.Object{"rule_set": "geosite-cn"}),
		{"rule_set": "geosite-cn", "server": domesticDoH},
		fakeIPRule(nil), fakeIPHintRule(nil),
	}

	for _, tc := range []struct {
		name, mode, final string
		rules             []Rule
		want              []engine.Object
	}{
		{
			name: "Smart", mode: Smart, final: "proxy-doh", rules: []Rule{direct, proxy},
			want: []engine.Object{
				private,
				directHints, directDNS,
				fakeIPRule(engine.Object{"domain": proxy.Match}), fakeIPHintRule(engine.Object{"domain": proxy.Match}),
				{"domain": proxy.Match, "server": "proxy-doh"},
				fakeIPRule(smartProxyGoogleDomains()), fakeIPHintRule(smartProxyGoogleDomains()), googleDNS,
				fakeIPHintRule(engine.Object{"rule_set": "geosite-cn"}),
				{"rule_set": "geosite-cn", "server": domesticDoH},
				fakeIPRule(nil), fakeIPHintRule(nil),
			},
		},
		{
			name: "Smart process proxy", mode: Smart, final: "proxy-doh", rules: []Rule{before, process, after},
			want: slices.Concat([]engine.Object{
				private,
				fakeIPHintRule(engine.Object{"domain": before.Match}),
				{"domain": before.Match, "server": domesticDoH},
			}, processRules, afterProcess),
		},
		{
			name: "Smart process block", mode: Smart, final: "proxy-doh", rules: []Rule{block, after},
			want: slices.Concat([]engine.Object{
				private,
				{"process_name": block.Match, "action": "predefined", "rcode": "NXDOMAIN"},
			}, afterProcess),
		},
		{
			name: "Global", mode: Global, final: "proxy-doh", rules: []Rule{direct},
			want: []engine.Object{private, directHints, directDNS, fakeIPRule(nil), fakeIPHintRule(nil)},
		},
		{
			name: "Direct", mode: Direct, final: domesticDoH,
			want: []engine.Object{private},
		},
		{
			name: "Direct with CIDR proxy", mode: Direct, final: domesticDoH, rules: []Rule{cidr},
			want: []engine.Object{private},
		},
		{
			name: "Direct with proxy rule", mode: Direct, final: domesticDoH, rules: []Rule{remote},
			want: []engine.Object{
				private,
				fakeIPRule(engine.Object{"domain": remote.Match}), fakeIPHintRule(engine.Object{"domain": remote.Match}),
				{"domain": remote.Match, "server": "proxy-doh"},
				fakeIPHintRule(nil),
			},
		},
		{
			name: "Direct with process proxy", mode: Direct, final: domesticDoH, rules: []Rule{process},
			want: slices.Concat([]engine.Object{private}, processRules, []engine.Object{fakeIPRule(nil), fakeIPHintRule(nil)}),
		},
		{
			name: "Direct with process block and domain proxy", mode: Direct, final: domesticDoH, rules: []Rule{block, remote},
			want: []engine.Object{
				private,
				{"process_name": block.Match, "action": "predefined", "rcode": "NXDOMAIN"},
				fakeIPRule(engine.Object{"domain": remote.Match}), fakeIPHintRule(engine.Object{"domain": remote.Match}),
				{"domain": remote.Match, "server": "proxy-doh"},
				fakeIPRule(nil), fakeIPHintRule(nil),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefs := Defaults()
			prefs.Mode, prefs.TUN, prefs.Rules = tc.mode, true, tc.rules
			compiled, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "origin.example"}})
			if err != nil {
				t.Fatal(err)
			}
			if server := clientDNSByTag(compiled)["fake-ip"]; server["type"] != "fakeip" {
				t.Errorf("want attached fake-ip transport for cached addresses, got %v", server)
			}
			dns := compiled.Config["dns"].(engine.Object)
			if dns["final"] != tc.final {
				t.Errorf("DNS final = %v, want %s", dns["final"], tc.final)
			}
			rules := dns["rules"].([]engine.Object)
			if len(rules) != len(tc.want) {
				t.Fatalf("got %d DNS rules, want %d: %v", len(rules), len(tc.want), rules)
			}
			for i, want := range tc.want {
				if !reflect.DeepEqual(rules[i], want) {
					t.Fatalf("DNS rule %d = %v, want %v", i, rules[i], want)
				}
			}
		})
	}
}

func TestIPv4OnlyDNSStripsIPv6HintsAndOmitsIPv6Bootstrap(t *testing.T) {
	prefs := Defaults()
	prefs.IPv6 = false
	compiled, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "origin.example"}})
	if err != nil {
		t.Fatal(err)
	}
	dns := compiled.Config["dns"].(engine.Object)
	servers := clientDNSByTag(compiled)
	bootstrap := servers[proxyBootstrapDoH]
	if dns["strategy"] != "ipv4_only" {
		t.Fatalf("IPv4-only DNS must strip IPv6 hints, got %v", dns["strategy"])
	}
	if servers[bootstrapAliDNSV6] != nil || servers[bootstrapBackupV6] != nil ||
		!reflect.DeepEqual(bootstrap["upstreams"], []string{bootstrapAliDNSDoH, bootstrapBackupDoH}) {
		t.Fatalf("IPv4-only config included IPv6 bootstrap upstreams: %v", servers)
	}
}

func TestClientCIDRRulesMatchLiteralIPFamiliesInOrder(t *testing.T) {
	rules := []Rule{
		{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "block"},
		{Field: "domain_suffix", Match: "home.example", Action: "direct"},
		{Field: "ip_cidr", Match: "2001:db8::/32", Action: "direct"},
		{Field: "domain_suffix", Match: "remote.example", Action: "proxy"},
	}
	want := []engine.Object{
		{"type": "logical", "mode": "and", "outbound": "block", "rules": []engine.Object{{"ip_version": 4}, {"ip_cidr": "192.0.2.0/24"}}},
		{"domain_suffix": "home.example", "outbound": "direct"},
		{"type": "logical", "mode": "and", "outbound": "direct", "rules": []engine.Object{{"ip_version": 6}, {"ip_cidr": "2001:db8::/32"}}},
		{"domain_suffix": "remote.example", "outbound": "proxy"},
	}
	for _, goos := range []string{"linux", "darwin"} {
		for _, mode := range []string{Smart, Global, Direct} {
			for _, inbound := range []string{"proxy", "tun"} {
				t.Run(goos+"/"+mode+"/"+inbound, func(t *testing.T) {
					compiled, err := buildClientForOS(ClientOptions{
						Preferences: Preferences{Mode: mode, TUN: inbound == "tun", IPv6: true, Rules: rules},
						Profile:     &link.Profile{Host: "origin.example"}, SystemProxy: inbound == "proxy",
						LANDNSServers: func() []netip.AddrPort { return nil },
					}, goos)
					if err != nil {
						t.Fatal(err)
					}
					route := compiled.Config["route"].(engine.Object)["rules"].([]engine.Object)
					if slices.ContainsFunc(route, func(rule engine.Object) bool { return rule["action"] == "resolve" }) {
						t.Fatalf("production routing includes DNS resolution: %v", route)
					}
					lan := slices.IndexFunc(route, func(rule engine.Object) bool { return rule["ip_is_private"] == true })
					if lan < 0 || len(route) < lan+1+len(want) || !reflect.DeepEqual(route[lan+1:lan+1+len(want)], want) {
						t.Fatalf("user rules after LAN = %v, want %v", route, want)
					}
				})
			}
		}
	}
}

func TestDNSIgnoresCIDRRulesAndKeepsDomainOrder(t *testing.T) {
	domains := []Rule{
		{Field: "domain", Match: "blocked.home.example", Action: "block"},
		{Field: "domain_suffix", Match: "home.example", Action: "direct"},
		{Field: "domain_suffix", Match: "remote.example", Action: "proxy"},
	}
	options := ClientOptions{Preferences: Defaults(), Profile: &link.Profile{Host: "origin.example"}}
	options.TUN, options.Rules = true, domains
	withoutCIDRs, err := BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	options.Rules = []Rule{
		{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "block"}, domains[0], domains[1],
		{Field: "ip_cidr", Match: "2001:db8::/32", Action: "direct"}, domains[2],
	}
	withCIDRs, err := BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := withCIDRs.Config["dns"], withoutCIDRs.Config["dns"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("CIDRs changed DNS options: got %v, want %v", got, want)
	}
}

func TestClientDoHTransportOptions(t *testing.T) {
	for _, tc := range []struct {
		name, initial string
		tier          failover.Tier
		ipv6          bool
	}{
		{name: "default", initial: "fast"},
		{name: "auto", tier: failover.Auto, initial: "fast", ipv6: true},
		{name: "fast", tier: failover.Fast, initial: "fast"},
		{name: "stealth", tier: failover.Stealth, initial: "stealth", ipv6: true},
		{name: "rescue", tier: failover.Rescue, initial: "rescue", ipv6: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const caFile = "test-ca.pem"
			compiled, err := BuildClient(ClientOptions{
				Preferences: Preferences{Mode: Smart, IPv6: tc.ipv6},
				Profile:     &link.Profile{Host: "origin.example", CDN: "cdn.example"}, Tier: tc.tier, TestCAFile: caFile,
			})
			if err != nil {
				t.Fatal(err)
			}
			servers, outbounds := clientDNSByTag(compiled), clientOutboundsByTag(compiled)
			wantDomestic := engine.Object{
				"type": engine.DomesticDNSType, "tag": domesticDoH, "servers": []string{"223.5.5.5", "223.6.6.6"},
				"server_name": "dns.alidns.com", "certificate_path": caFile,
			}
			wantResolver := engine.Object{"server": domesticDoH}
			if tc.ipv6 {
				wantDomestic["servers_v6"] = []string{"2400:3200::1", "2400:3200:baba::1"}
			} else {
				wantResolver["strategy"] = "ipv4_only"
			}
			wantProxy := engine.Object{
				"type": engine.ProxyDNSType, "tag": "proxy-doh", "server": "1.1.1.1",
				"server_name": "cloudflare-dns.com", "initial_tier": tc.initial, "certificate_path": caFile,
			}
			if got := servers[domesticDoH]; !reflect.DeepEqual(got, wantDomestic) {
				t.Fatalf("domestic DoH = %v, want %v", got, wantDomestic)
			}
			if got := servers["proxy-doh"]; !reflect.DeepEqual(got, wantProxy) || outbounds["proxy"]["default"] != tc.initial {
				t.Fatalf("proxy DoH = %v, selector = %v, want DoH %v and tier %s", got, outbounds["proxy"], wantProxy, tc.initial)
			}
			route := compiled.Config["route"].(engine.Object)
			if compiled.IPv6Allowed != tc.ipv6 || !reflect.DeepEqual(route["default_domain_resolver"], wantResolver) ||
				!reflect.DeepEqual(outbounds["direct"]["domain_resolver"], wantResolver) {
				t.Fatalf("IPv6 %t, default resolver %v, direct resolver %v, want IPv6 %t and %v", compiled.IPv6Allowed,
					route["default_domain_resolver"], outbounds["direct"]["domain_resolver"], tc.ipv6, wantResolver)
			}
		})
	}
}

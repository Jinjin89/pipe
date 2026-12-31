// SPDX-License-Identifier: GPL-3.0-or-later
//go:build with_quic && with_utls

package config

import (
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"pipe/internal/engine"
	"pipe/internal/link"
)

func TestGeneratedClientOptions(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	profile := &link.Profile{Host: "origin.example", CDN: "cdn.example", WSPath: "/ws", Name: "test", PublicKey: [32]byte(key.PublicKey().Bytes())}
	for _, mode := range []string{Smart, Global, Direct} {
		for _, tun := range []bool{false, true} {
			options, err := BuildClient(ClientOptions{
				Profile: profile,
				Preferences: Preferences{Mode: mode, TUN: tun, IPv6: false, Rules: []Rule{
					{"ip_cidr", "192.0.2.0/24", "block"},
					{"ip_cidr", "2001:db8::/32", "direct"},
					{"domain", "blocked.example", "block"},
					{"domain_suffix", "direct.example", "direct"},
					{"process_name", "curl", "proxy"},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			instance, err := engine.New(t.Context(), options)
			if err != nil {
				t.Fatalf("sing-box rejected mode %s with TUN %t: %v", mode, tun, err)
			}
			instance.Close()
		}
	}
}

func TestGeneratedDarwinTUNOptions(t *testing.T) {
	options := ClientOptions{
		Preferences:   Preferences{Mode: Global, TUN: true},
		Profile:       &link.Profile{Host: "origin.example"},
		LANDNSServers: func() []netip.AddrPort { return nil },
	}
	compiled, err := buildClientForOS(options, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	inbound := compiled.Config["inbounds"].([]engine.Object)[0]
	if got, present := inbound["mtu"]; present {
		t.Fatalf("Darwin desktop mtu = %v, want omitted", got)
	}
	if got := inbound["udp_mapping"]; got != "address_and_port_dependent" {
		t.Fatalf("profiled Darwin udp_mapping = %v, want address_and_port_dependent", got)
	}
	instance, err := engine.New(t.Context(), compiled)
	if err != nil {
		t.Fatalf("sing-box rejected Darwin TUN options: %v", err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGeneratedProbeOptions(t *testing.T) {
	for _, options := range []ProbeOptions{
		{Profile: link.Profile{Host: "192.0.2.1"}},
		{
			Profile: link.Profile{Host: "origin.example", CDN: "cdn.example", FastPin: link.EncodeKey([32]byte{1})},
			Relay:   "relay.example:8444/444", IPv6: true, Interface: "uplink0",
		},
	} {
		compiled, err := BuildProbe(options)
		if err != nil {
			t.Fatal(err)
		}
		instance, err := engine.New(t.Context(), compiled)
		if err != nil {
			t.Fatalf("sing-box rejected probe options for %s: %v", options.Profile.Host, err)
		}
		if err := instance.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGeneratedClientHTTPSFakeIPAndExemptions(t *testing.T) {
	prefs := Defaults()
	prefs.Mode, prefs.TUN = Global, true
	prefs.Rules = []Rule{{Field: "domain", Match: "blocked.pipe-test.com", Action: "block"}}
	options, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	dnsOptions := options.Config["dns"].(engine.Object)
	dnsRules := dnsOptions["rules"].([]engine.Object)
	private := privateDomains()
	private["server"] = privateLocalDNS
	if len(dnsRules) < 2 || !reflect.DeepEqual(dnsRules[0], private) || dnsRules[1]["rcode"] != "NXDOMAIN" {
		t.Fatalf("private and blocked DNS rules must precede fake-IP rules: %v", dnsRules)
	}
	// These fallback rules make an accidental fake-IP match visible.
	dnsOptions["rules"] = append(dnsRules,
		engine.Object{"domain_suffix": "pool.ntp.org", "action": "predefined", "rcode": "NXDOMAIN"},
		engine.Object{"domain_suffix": "pipe-test.net", "action": "predefined", "rcode": "NXDOMAIN"},
		engine.Object{"domain_suffix": "connectivitycheck.gstatic.com", "action": "predefined", "rcode": "NXDOMAIN"},
	)
	fixture := newTestDoHServer(t, func(path string, q mDNS.Question) []mDNS.RR {
		t.Errorf("unexpected upstream query for %s at %s", q.Name, path)
		return nil
	})
	pointTestDoHServers(t, options, fixture, map[string]string{domesticDoH: "/direct", "proxy-doh": "/proxy"})
	dnsAddress, _ := startClientFixture(t, options)
	for _, queryType := range []uint16{mDNS.TypeHTTPS, mDNS.TypeSVCB} {
		for _, tc := range []struct {
			host  string
			rcode int
		}{
			{"fake.pipe-test.com", mDNS.RcodeSuccess},
			{"blocked.pipe-test.com", mDNS.RcodeNameError},
			{"time.pool.ntp.org", mDNS.RcodeNameError},
			{"stun.pipe-test.net", mDNS.RcodeNameError},
			{"connectivitycheck.gstatic.com", mDNS.RcodeNameError},
		} {
			t.Run(tc.host+"/"+mDNS.TypeToString[queryType], func(t *testing.T) {
				response := exchangeTestDNS(t, dnsAddress, tc.host, queryType)
				if response.Rcode != tc.rcode || len(response.Answer) != 0 {
					t.Fatalf("query returned %v, want rcode %v and no answers", response, tc.rcode)
				}
			})
		}
	}
}

func TestCIDRRulesKeepLaterDomainPolicy(t *testing.T) {
	fixture := newSmartPolicyDoHServer(t)
	matcher := newSmartPolicyMatcher(t, fixture, []Rule{
		{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "proxy"},
		{Field: "domain", Match: "blocked.pipe-test.net", Action: "block"},
		{Field: "domain_suffix", Match: "home.pipe-test.net", Action: "direct"},
		{Field: "ip_cidr", Match: "2001:db8::/32", Action: "block"},
		{Field: "domain", Match: "remote.pipe-test.net", Action: "proxy"},
	})
	matcher.match(t, "home.pipe-test.net", "direct")
	matcher.checkDNS(t, "home.pipe-test.net", domesticDoH)
	if route := matcher.match(t, "remote.pipe-test.net", "proxy"); route != "" {
		t.Fatalf("remote.pipe-test.net matched %q instead of its user rule", route)
	}
	matcher.checkDNS(t, "remote.pipe-test.net", "proxy-doh")
	matcher.match(t, "blocked.pipe-test.net", "block")
	response := exchangeTestDNS(t, matcher.dnsAddress, "blocked.pipe-test.net", mDNS.TypeTXT)
	if response.Rcode != mDNS.RcodeNameError {
		t.Fatalf("blocked name received %v, want NXDOMAIN", response)
	}
}

func TestSmartGoogleRoutingAndDNS(t *testing.T) {
	fixture := newSmartPolicyDoHServer(t)
	groups := []struct {
		outbound, dnsServer string
		hosts               []string
	}{
		{"proxy", "proxy-doh", []string{
			"www.gstatic.com", "fonts.gstatic.com", "fonts.googleapis.com", "fontfiles.googleapis.com",
			"ssl.gstatic.com", "dl.google.com", "update.googleapis.com", "recaptcha.net", "googletagmanager.com",
			"ocsp.pki.goog", "redirector.gvt1.com", "r1---sn-2x3abcde.googlevideo.com",
			"redirector.c.youtubeeducation.com", "app-analytics-services.com", "clickserve.cc-dt.com",
			"apps5.oingo.com", "www.destinationurl.com", "www.pxcc.com", "redirector.xn--ngstr-lra8j.com", "redirector.bdn.dev",
		}},
		{"direct", domesticDoH, []string{
			"connectivitycheck.gstatic.com", "google.cn", "gstatic.cn", "googleapis-cn.com",
			"updates.cdn-apple.com", "download.microsoft.com", "baidu.com", "www.bilibili.com",
		}},
	}
	cidr := Rule{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "block"}
	for _, test := range []struct {
		name  string
		rules []Rule
	}{
		{"no user rules", nil},
		{"unrelated CIDR", []Rule{cidr}},
	} {
		t.Run(test.name, func(t *testing.T) {
			matcher := newSmartPolicyMatcher(t, fixture, test.rules)
			for _, group := range groups {
				for _, host := range group.hosts {
					t.Run(host, func(t *testing.T) {
						matcher.match(t, host, group.outbound)
						matcher.checkDNS(t, host, group.dnsServer)
					})
				}
			}
		})
	}
	t.Run("exact alias boundaries", func(t *testing.T) {
		matcher := newSmartPolicyMatcher(t, fixture, nil)
		for _, test := range []struct{ host, outbound, dnsServer, ruleSet string }{
			{"example.bdn.dev", "proxy", "proxy-doh", "geosite-geolocation-!cn"},
			{"sub.redirector.bdn.dev", "proxy", "proxy-doh", "geosite-geolocation-!cn"},
			{"r1---sn-2x3abcde.xn--ngstr-lra8j.com", "direct", domesticDoH, "geosite-cn"},
		} {
			t.Run(test.host, func(t *testing.T) {
				if got := matcher.match(t, test.host, test.outbound); got != test.ruleSet {
					t.Fatalf("matched rule set %q, want %q", got, test.ruleSet)
				}
				matcher.checkDNS(t, test.host, test.dnsServer)
			})
		}
	})
	t.Run("user direct rule after CIDR", func(t *testing.T) {
		const host = "fonts.gstatic.com"
		matcher := newSmartPolicyMatcher(t, fixture, []Rule{cidr, {Field: "domain", Match: host, Action: "direct"}})
		matcher.match(t, host, "direct")
		matcher.checkDNS(t, host, domesticDoH)
	})
}

func TestScopedTUNFakeIP(t *testing.T) {
	// The bundled geosite-private sends .example to LAN DNS ahead of user rules.
	const remote = "remote.pipe-smart-regression.net"
	const direct = "direct.pipe-smart-regression.net"
	for _, tc := range []struct {
		name, mode  string
		rules       []Rule
		direct      []string
		fake        []string
		exemptProxy string
	}{
		{
			name: "Smart", mode: Smart,
			direct: []string{"weixin.qq.com", "vweixinf.tc.qq.com", "baidu.com", "google.cn", "connectivitycheck.gstatic.com"},
			fake: []string{
				"www.gstatic.com", "fonts.gstatic.com", "dl.google.com", "redirector.bdn.dev",
				"unclassified.pipe-smart-regression.net",
			},
			exemptProxy: "time.google.com",
		},
		{
			name: "Smart overrides", mode: Smart,
			rules: []Rule{
				{Field: "domain", Match: "fonts.gstatic.com", Action: "direct"},
				{Field: "domain", Match: "weixin.qq.com", Action: "proxy"},
			},
			direct: []string{"fonts.gstatic.com"},
			fake:   []string{"weixin.qq.com"},
		},
		{
			name: "Smart process block", mode: Smart,
			rules: []Rule{
				{Field: "domain", Match: direct, Action: "direct"},
				{Field: "process_path", Match: "/usr/bin/blockedapp", Action: "block"},
				{Field: "domain", Match: remote, Action: "direct"},
			},
			direct: []string{direct},
			fake:   []string{remote, "baidu.com"},
		},
		{
			name: "Global with direct override", mode: Global,
			rules:  []Rule{{Field: "domain", Match: direct, Action: "direct"}},
			direct: []string{direct},
			fake:   []string{"baidu.com"},
		},
		{
			name: "Direct", mode: Direct,
			direct: []string{remote, "www.gstatic.com", "unclassified.pipe-smart-regression.net"},
		},
		{
			name: "Direct with proxy rule", mode: Direct,
			rules:  []Rule{{Field: "domain", Match: remote, Action: "proxy"}},
			direct: []string{direct, "www.gstatic.com"},
			fake:   []string{remote},
		},
		{
			name: "Direct with package proxy", mode: Direct,
			rules: []Rule{{Field: "package_name", Match: "net.pipe.regression", Action: "proxy"}},
			fake:  []string{remote, "baidu.com"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Fail on any unexpected upstream query, even if the client receives
			// the right answer from another transport.
			fixture := newTestDoHServer(t, func(path string, q mDNS.Question) []mDNS.RR {
				host := strings.TrimSuffix(q.Name, ".")
				var allowed bool
				switch path {
				case "/" + domesticDoH:
					allowed = slices.Contains(tc.direct, host) && (q.Qtype == mDNS.TypeA || q.Qtype == mDNS.TypeAAAA)
				case "/proxy-doh":
					allowed = host == tc.exemptProxy && q.Qtype == mDNS.TypeA
				}
				if !allowed {
					t.Errorf("unexpected %s query for %s at %s", mDNS.TypeToString[q.Qtype], host, path)
				}
				return smartPolicyDoHAnswers(path, q)
			})
			opts := tunClientTestOptions(t, tc.mode, tc.rules, fixture)
			opts.NetworkIPv6Check = func(string) bool { return true }
			address, _ := startClientFixture(t, opts)
			for _, host := range tc.direct {
				t.Run(host, func(t *testing.T) {
					if got := lookupTestIPv4(t, address, host).A.String(); got != "223.5.5.5" {
						t.Errorf("A for %s = %s, want domestic 223.5.5.5", host, got)
					}
					response := exchangeTestDNS(t, address, host, mDNS.TypeAAAA)
					if response.Rcode != mDNS.RcodeSuccess || len(response.Answer) != 1 {
						t.Fatalf("AAAA for %s returned %v", host, response)
					}
					if a, ok := response.Answer[0].(*mDNS.AAAA); !ok || a.AAAA.String() != "2400:3200::1" {
						t.Errorf("AAAA for %s = %v, want domestic 2400:3200::1", host, response.Answer)
					}
					if host == "connectivitycheck.gstatic.com" || (tc.mode == Direct && len(tc.rules) == 0) {
						return
					}
					for _, queryType := range []uint16{mDNS.TypeHTTPS, mDNS.TypeSVCB} {
						reply := exchangeTestDNS(t, address, host, queryType)
						if reply.Rcode != mDNS.RcodeSuccess || len(reply.Answer) != 0 {
							t.Errorf("%s for %s returned %v, want empty NOERROR", mDNS.TypeToString[queryType], host, reply)
						}
					}
				})
			}
			for _, host := range tc.fake {
				t.Run(host, func(t *testing.T) {
					lookupFakeIPv4(t, address, host)
				})
			}
			if host := tc.exemptProxy; host != "" {
				response := exchangeTestDNS(t, address, host, mDNS.TypeA)
				if response.Rcode != mDNS.RcodeSuccess || len(response.Answer) != 2 {
					t.Fatalf("A for %s returned %v, want both proxy answers", host, response)
				}
				if !slices.ContainsFunc(response.Answer, func(rr mDNS.RR) bool {
					a, ok := rr.(*mDNS.A)
					return ok && a.A.String() == "142.251.153.120"
				}) {
					t.Errorf("A for %s = %v, want proxy answer from /proxy-doh", host, response.Answer)
				}
			}
		})
	}
	t.Run("Direct with process block and domain proxy", func(t *testing.T) {
		rules := []Rule{
			{Field: "process_name", Match: "blockedapp", Action: "block"},
			{Field: "domain", Match: remote, Action: "proxy"},
		}
		checkFakeIPWithLiveIPv6(t, Direct, rules, direct)
	})
}

func TestTUNFakeIPFollowsLiveIPv6(t *testing.T) {
	checkFakeIPWithLiveIPv6(t, Smart, nil, "www.gstatic.com")
}

func checkFakeIPWithLiveIPv6(t *testing.T, mode string, rules []Rule, host string) {
	t.Helper()
	fixture := newTestDoHServer(t, func(path string, q mDNS.Question) []mDNS.RR {
		t.Errorf("unexpected upstream %s query for %s at %s", mDNS.TypeToString[q.Qtype], q.Name, path)
		return nil
	})
	var live atomic.Bool
	live.Store(true)
	opts := tunClientTestOptions(t, mode, rules, fixture)
	opts.NetworkIPv6Check = func(string) bool { return live.Load() }
	address, instance := startClientFixture(t, opts)
	for _, available := range []bool{true, false, true} {
		live.Store(available)
		if got := instance.RefreshLiveIPv6(); got != available || instance.LiveIPv6() != available {
			t.Fatalf("refreshed LiveIPv6 = %t, want %t", got, available)
		}
		lookupFakeIPv4(t, address, host)
		response := exchangeTestDNS(t, address, host, mDNS.TypeAAAA)
		if response.Rcode != mDNS.RcodeSuccess {
			t.Fatalf("AAAA with LiveIPv6 = %t returned %v", available, response)
		}
		if !available {
			if len(response.Answer) != 0 {
				t.Fatalf("AAAA with IPv6 unavailable = %v, want empty NOERROR", response.Answer)
			}
			continue
		}
		if len(response.Answer) != 1 {
			t.Fatalf("AAAA with IPv6 available = %v, want one FakeIP", response.Answer)
		}
		a, ok := response.Answer[0].(*mDNS.AAAA)
		if !ok || !netip.MustParsePrefix("fc00::/18").Contains(netip.MustParseAddr(a.AAAA.String())) || a.Hdr.Ttl != 1 {
			t.Fatalf("AAAA for %s = %v, want FakeIP with TTL 1", host, response.Answer)
		}
	}
}

func TestTUNFakeIPRecoveryInDirect(t *testing.T) {
	const cachedHost = "cached.pipe-smart-regression.net"
	const newHost = "new.pipe-smart-regression.net"
	shared := &engine.FakeIP{}
	t.Cleanup(func() {
		if err := shared.Close(); err != nil {
			t.Error(err)
		}
	})
	fixture := newTestDoHServer(t, func(path string, q mDNS.Question) []mDNS.RR {
		if path != "/"+domesticDoH || q.Name != mDNS.Fqdn(newHost) || q.Qtype != mDNS.TypeA {
			t.Errorf("unexpected upstream %s query for %s at %s", mDNS.TypeToString[q.Qtype], q.Name, path)
		}
		return smartPolicyDoHAnswers(path, q)
	})
	global := tunClientTestOptions(t, Global, nil, fixture)
	global.FakeIP = shared
	address, first := startClientFixture(t, global)
	cached := netip.MustParseAddr(lookupFakeIPv4(t, address, cachedHost))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	direct := tunClientTestOptions(t, Direct, nil, fixture)
	direct.FakeIP = shared
	address, replacement := startClientFixture(t, direct)
	if got := lookupTestIPv4(t, address, newHost).A.String(); got != "223.5.5.5" {
		t.Errorf("Direct A for %s = %s, want domestic 223.5.5.5", newHost, got)
	}
	transports := service.FromContext[adapter.DNSTransportManager](replacement.ProbeContext(t.Context()))
	if transports == nil || transports.FakeIP() == nil {
		t.Fatal("Direct engine lost the shared FakeIP transport")
	}
	if got, ok := transports.FakeIP().Store().Lookup(cached); !ok || got != cachedHost {
		t.Errorf("Direct recovered %s as %q, found %t, want %s", cached, got, ok, cachedHost)
	}
}

func lookupTestIPv4(t *testing.T, address, host string) *mDNS.A {
	t.Helper()
	response := exchangeTestDNS(t, address, host, mDNS.TypeA)
	if response.Rcode != mDNS.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("A for %s returned %v", host, response)
	}
	a, ok := response.Answer[0].(*mDNS.A)
	if !ok {
		t.Fatalf("A for %s got %v", host, response.Answer)
	}
	return a
}

func lookupFakeIPv4(t *testing.T, address, host string) string {
	t.Helper()
	a := lookupTestIPv4(t, address, host)
	ip, ok := netip.AddrFromSlice(a.A)
	if !ok || !netip.MustParsePrefix("198.18.0.0/15").Contains(ip.Unmap()) || a.Hdr.Ttl != 1 {
		t.Fatalf("A for %s = %v, want a fake IPv4 address with TTL 1", host, a)
	}
	return a.A.String()
}

func TestSmartGeoIPMatchesOnlyLiteralDestinations(t *testing.T) {
	const host = "unclassified.pipe-smart-regression.net"
	fixture := newSmartPolicyDoHServer(t)
	matcher := newSmartPolicyMatcher(t, fixture, []Rule{
		{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "block"},
		{Field: "ip_cidr", Match: "2001:db8::/32", Action: "direct"},
		{Field: "ip_cidr", Match: "198.18.0.0/15", Action: "block"},
	})
	fakeAddress := lookupFakeIPv4(t, matcher.dnsAddress, host)
	for _, tc := range []struct {
		name, destination, outbound string
		final                       bool
	}{
		{"user IPv4 CIDR", "192.0.2.17", "block", false},
		{"user IPv6 CIDR", "2001:db8::17", "direct", false},
		{"China IPv4", "223.5.5.5", "direct", false},
		{"China IPv6", "2400:3200::1", "direct", false},
		{"non-China IP", "142.251.153.120", "proxy", true},
		{"unknown hostname", host, "proxy", true},
		{"fake-IP recovery", fakeAddress, "proxy", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := matcher.match(t, tc.destination, tc.outbound); (got == "final") != tc.final {
				t.Fatalf("%s matched route %q, want final = %v", tc.destination, got, tc.final)
			}
		})
	}
	matcher.checkDNS(t, host, "proxy-doh")
}

type smartPolicyMatcher struct {
	http       *http.Client
	dnsAddress string
}

func tunClientTestOptions(t *testing.T, mode string, rules []Rule, fixture *httptest.Server) engine.Options {
	t.Helper()
	prefs := Defaults()
	prefs.Mode, prefs.TUN, prefs.Rules = mode, true, rules
	opts, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	pointTestDoHServers(t, opts, fixture, map[string]string{domesticDoH: "/" + domesticDoH, "proxy-doh": "/proxy-doh"})
	return opts
}

func newSmartPolicyMatcher(t *testing.T, fixture *httptest.Server, rules []Rule) *smartPolicyMatcher {
	t.Helper()
	opts := tunClientTestOptions(t, Smart, rules, fixture)

	// Keep the generated match conditions and send selected routes to local
	// HTTP listeners that identify the selected outbound and rule set.
	outbounds := opts.Config["outbounds"].([]engine.Object)
	for i, outbound := range outbounds {
		outbounds[i] = engine.Object{"type": "direct", "tag": outbound["tag"]}
	}
	route := opts.Config["route"].(engine.Object)
	routeRules := append(route["rules"].([]engine.Object), engine.Object{"network": "tcp", "outbound": route["final"]})
	markers := make(map[string]netip.AddrPort)
	for i, rule := range routeRules {
		outbound, ok := rule["outbound"].(string)
		if !ok {
			continue
		}
		marker := outbound
		if set, ok := rule["rule_set"].(string); ok {
			marker += "/" + set
		}
		if i == len(routeRules)-1 {
			marker += "/final"
		}
		addr, exists := markers[marker]
		if !exists {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, marker)
			}))
			t.Cleanup(target.Close)
			addr = target.Listener.Addr().(*net.TCPAddr).AddrPort()
			markers[marker] = addr
		}
		rule["override_address"], rule["override_port"] = addr.Addr().String(), addr.Port()
	}
	route["rules"] = routeRules
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	dnsAddress, _ := startClientFixture(t, opts, engine.Object{
		"type": "mixed", "tag": "policy-test", "listen": addr.Addr().String(), "listen_port": addr.Port(),
	})
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr.String()})}
	t.Cleanup(transport.CloseIdleConnections)
	return &smartPolicyMatcher{http: &http.Client{Transport: transport, Timeout: 3 * time.Second}, dnsAddress: dnsAddress}
}

func startClientFixture(t *testing.T, opts engine.Options, inbounds ...engine.Object) (string, *engine.Instance) {
	t.Helper()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	opts.Config["inbounds"] = append(inbounds, engine.Object{
		"type": "direct", "tag": "dns-test", "network": "udp",
		"listen": addr.Addr().String(), "listen_port": addr.Port(),
		"override_address": "192.0.2.53", "override_port": 53,
	})
	opts.Config["log"] = engine.Object{"disabled": true}
	opts.Config["route"].(engine.Object)["auto_detect_interface"] = false
	clientDNSByTag(opts)[privateLocalDNS]["type"] = "hosts"
	instance, err := engine.New(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := instance.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return addr.String(), instance
}

func (m *smartPolicyMatcher) match(t *testing.T, destination, want string) string {
	t.Helper()
	target := url.URL{Scheme: "http", Host: net.JoinHostPort(destination, "80")}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := m.http.Do(req)
	if err != nil {
		t.Fatalf("route to %s: %v", destination, err)
	}
	defer response.Body.Close()
	marker, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	outbound, ruleSet, _ := strings.Cut(string(marker), "/")
	if response.StatusCode != http.StatusOK || outbound != want {
		t.Fatalf("route to %s returned %s %q, want outbound %q", destination, response.Status, marker, want)
	}
	return ruleSet
}

func (m *smartPolicyMatcher) checkDNS(t *testing.T, host, want string) {
	t.Helper()
	response := exchangeTestDNS(t, m.dnsAddress, host, mDNS.TypeTXT)
	if len(response.Answer) != 1 {
		t.Fatalf("TXT lookup for %s returned %v", host, response)
	}
	txt, ok := response.Answer[0].(*mDNS.TXT)
	if !ok || !slices.Equal(txt.Txt, []string{want}) {
		t.Fatalf("TXT lookup for %s got %v, want a marker from %s", host, response.Answer[0], want)
	}
}

func exchangeTestDNS(t *testing.T, address, host string, queryType uint16) *mDNS.Msg {
	t.Helper()
	client := &mDNS.Client{Timeout: 3 * time.Second}
	query := new(mDNS.Msg).SetQuestion(mDNS.Fqdn(host), queryType)
	response, _, err := client.ExchangeContext(t.Context(), query, address)
	if err != nil || response == nil {
		t.Fatalf("DNS lookup for %s returned %v, %v", host, response, err)
	}
	return response
}

func newSmartPolicyDoHServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newTestDoHServer(t, smartPolicyDoHAnswers)
}

func smartPolicyDoHAnswers(path string, q mDNS.Question) []mDNS.RR {
	header := mDNS.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}
	switch {
	case q.Qtype == mDNS.TypeTXT:
		return []mDNS.RR{&mDNS.TXT{Hdr: header, Txt: []string{strings.TrimPrefix(path, "/")}}}
	case q.Qtype == mDNS.TypeA && path == "/"+domesticDoH:
		return []mDNS.RR{&mDNS.A{Hdr: header, A: net.IPv4(223, 5, 5, 5)}}
	case q.Qtype == mDNS.TypeAAAA && path == "/"+domesticDoH:
		return []mDNS.RR{&mDNS.AAAA{Hdr: header, AAAA: net.ParseIP("2400:3200::1")}}
	case q.Qtype == mDNS.TypeA && path == "/proxy-doh":
		return []mDNS.RR{
			&mDNS.A{Hdr: header, A: net.IPv4(142, 251, 153, 120)},
			&mDNS.A{Hdr: header, A: net.IPv4(223, 5, 5, 5)},
		}
	}
	return nil
}

func newTestDoHServer(t *testing.T, answers func(string, mDNS.Question) []mDNS.RR) *httptest.Server {
	t.Helper()
	fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		var query mDNS.Msg
		if err != nil || query.Unpack(data) != nil || len(query.Question) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response := new(mDNS.Msg).SetReply(&query)
		response.Answer = answers(r.URL.Path, query.Question[0])
		reply, err := response.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	fixture.EnableHTTP2 = true
	fixture.StartTLS()
	t.Cleanup(fixture.Close)
	return fixture
}

func pointTestDoHServers(t *testing.T, opts engine.Options, fixture *httptest.Server, paths map[string]string) {
	t.Helper()
	host, rawPort, err := net.SplitHostPort(fixture.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	for tag, server := range clientDNSByTag(opts) {
		if path, ok := paths[tag]; ok {
			server["server_port"], server["path"], server["insecure"] = port, path, true
			switch server["type"] {
			case engine.ProxyDNSType:
				server["server"], server["direct_test"] = host, true
			case engine.DomesticDNSType:
				server["servers"] = []string{host}
				delete(server, "servers_v6")
			default:
				t.Fatalf("unexpected DoH transport %s: %v", tag, server["type"])
			}
		}
	}
}

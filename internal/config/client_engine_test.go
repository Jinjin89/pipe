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
	"testing"
	"time"

	mDNS "github.com/miekg/dns"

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
	dnsAddress := startClientFixture(t, options)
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

func TestSmartGeoIPMatchesOnlyLiteralDestinations(t *testing.T) {
	const host = "unclassified.pipe-smart-regression.net"
	fixture := newSmartPolicyDoHServer(t)
	matcher := newSmartPolicyMatcher(t, fixture, []Rule{
		{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "block"},
		{Field: "ip_cidr", Match: "2001:db8::/32", Action: "direct"},
		{Field: "ip_cidr", Match: "198.18.0.0/15", Action: "block"},
	})
	response := exchangeTestDNS(t, matcher.dnsAddress, host, mDNS.TypeA)
	if len(response.Answer) != 1 {
		t.Fatalf("fake-IP lookup for %s returned %v", host, response)
	}
	fakeAddress, ok := response.Answer[0].(*mDNS.A)
	if !ok || !netip.MustParsePrefix("198.18.0.0/15").Contains(netip.MustParseAddr(fakeAddress.A.String())) {
		t.Fatalf("lookup for %s did not return a fake IPv4 address: %v", host, response.Answer)
	}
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
		{"fake-IP recovery", fakeAddress.A.String(), "proxy", true},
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

func newSmartPolicyMatcher(t *testing.T, fixture *httptest.Server, rules []Rule) *smartPolicyMatcher {
	t.Helper()
	prefs := Defaults()
	prefs.TUN, prefs.Rules = true, rules
	opts, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	pointTestDoHServers(t, opts, fixture, map[string]string{domesticDoH: "/" + domesticDoH, "proxy-doh": "/proxy-doh"})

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
	dnsAddress := startClientFixture(t, opts, engine.Object{
		"type": "mixed", "tag": "policy-test", "listen": addr.Addr().String(), "listen_port": addr.Port(),
	})
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr.String()})}
	t.Cleanup(transport.CloseIdleConnections)
	return &smartPolicyMatcher{http: &http.Client{Transport: transport, Timeout: 3 * time.Second}, dnsAddress: dnsAddress}
}

func startClientFixture(t *testing.T, opts engine.Options, inbounds ...engine.Object) string {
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
	return addr.String()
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
	return newTestDoHServer(t, func(path string, q mDNS.Question) []mDNS.RR {
		header := mDNS.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60}
		switch {
		case q.Qtype == mDNS.TypeTXT:
			return []mDNS.RR{&mDNS.TXT{Hdr: header, Txt: []string{strings.TrimPrefix(path, "/")}}}
		case q.Qtype == mDNS.TypeA && path == "/proxy-doh":
			return []mDNS.RR{
				&mDNS.A{Hdr: header, A: net.IPv4(142, 251, 153, 120)},
				&mDNS.A{Hdr: header, A: net.IPv4(223, 5, 5, 5)},
			}
		}
		return nil
	})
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

// SPDX-License-Identifier: GPL-3.0-or-later
//go:build with_quic && with_utls

package config

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxlog "github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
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
		Preferences: Preferences{Mode: Global, TUN: true},
		Profile:     &link.Profile{Host: "origin.example"},
	}
	compiled, err := BuildClient(options)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the Darwin inbound even when the test runs on another OS.
	inbound := tunInboundForOS(options, "darwin")
	if got, present := inbound["mtu"]; present {
		t.Fatalf("Darwin desktop mtu = %v, want omitted", got)
	}
	if got := inbound["udp_mapping"]; got != "address_and_port_dependent" {
		t.Fatalf("profiled Darwin udp_mapping = %v, want address_and_port_dependent", got)
	}
	inbounds := compiled.Config["inbounds"].([]engine.Object)
	inbounds[0] = inbound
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
	options, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "origin.example"}})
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
	// These fallback answers make an accidental fake-IP match visible without
	// sending the exempt names to an external resolver in the test.
	dnsRules = append(dnsRules,
		engine.Object{"domain_suffix": "pool.ntp.org", "action": "predefined", "rcode": "NXDOMAIN"},
		engine.Object{"domain_suffix": "pipe-test.net", "action": "predefined", "rcode": "NXDOMAIN"},
		engine.Object{"domain_suffix": "connectivitycheck.gstatic.com", "action": "predefined", "rcode": "NXDOMAIN"},
	)
	dnsOptions["rules"] = dnsRules
	ctx := service.ContextWithDefaultRegistry(t.Context())
	instance, err := engine.New(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	router := service.FromContext[adapter.DNSRouter](ctx)
	if router == nil {
		t.Fatal("missing DNS router")
	}
	scope := adapter.NewScope(t.Context(), boxlog.NewNOPFactory().NewLogger("dns-test"))
	if err := router.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := scope.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, queryType := range []uint16{mDNS.TypeHTTPS, mDNS.TypeSVCB} {
		for _, test := range []struct {
			host  string
			rcode int
			count int
		}{
			{"fake.pipe-test.com", mDNS.RcodeSuccess, 0},
			{"blocked.pipe-test.com", mDNS.RcodeNameError, 0},
			{"time.pool.ntp.org", mDNS.RcodeNameError, 0},
			{"stun.pipe-test.net", mDNS.RcodeNameError, 0},
			{"connectivitycheck.gstatic.com", mDNS.RcodeNameError, 0},
		} {
			t.Run(test.host+"/"+mDNS.TypeToString[queryType], func(t *testing.T) {
				query := new(mDNS.Msg).SetQuestion(test.host+".", queryType)
				queryCtx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				response, err := router.Exchange(queryCtx, query, adapter.DNSQueryOptions{})
				if err != nil {
					t.Fatalf("%s query failed: %v", mDNS.TypeToString[queryType], err)
				}
				if response == nil || response.Rcode != test.rcode || len(response.Answer) != test.count {
					t.Fatalf("%s query returned response=%v; want rcode=%v and %d answers", mDNS.TypeToString[queryType], response, test.rcode, test.count)
				}
			})
		}
	}
}

func TestDNSCIDRRuleOrderWithRecordedResolvers(t *testing.T) {
	seen := make(chan string, 2)
	fixture := newTestDoHServer(t, func(path string, _ mDNS.Question) []mDNS.RR {
		seen <- path
		return nil
	})
	const name = "home.pipe-test.net"
	direct := Rule{Field: "domain", Match: name, Action: "direct"}
	cidr := Rule{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "proxy"}
	for _, tc := range []struct {
		rules []Rule
		want  string
	}{{[]Rule{direct, cidr}, "/direct"}, {[]Rule{cidr, direct}, "/proxy"}} {
		t.Run(tc.want, func(t *testing.T) {
			prefs := Defaults()
			prefs.TUN, prefs.Rules = true, tc.rules
			opts, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "origin.example"}})
			if err != nil {
				t.Fatal(err)
			}
			// The fixture uses loopback in a namespace without an uplink.
			opts.Config["route"].(engine.Object)["auto_detect_interface"] = false
			pointTestDoHServers(t, opts, fixture, map[string]string{domesticDoH: "/direct", "proxy-doh": "/proxy"})
			ctx := service.ContextWithDefaultRegistry(t.Context())
			instance, err := engine.New(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			router := service.FromContext[adapter.DNSRouter](ctx)
			scope := adapter.NewScope(t.Context(), boxlog.NewNOPFactory().NewLogger("dns-order-fixture"))
			defer scope.Close()
			if err := router.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			query := new(mDNS.Msg).SetQuestion(name+".", mDNS.TypeTXT)
			queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if _, err := router.Exchange(queryCtx, query, adapter.DNSQueryOptions{}); err != nil {
				t.Fatal(err)
			}
			select {
			case path := <-seen:
				if path != tc.want {
					t.Fatalf("TXT query reached %s, want %s", path, tc.want)
				}
			default:
				t.Fatal("recording resolver saw no query")
			}
		})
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
			"updates.cdn-apple.com", "download.microsoft.com", "baidu.com",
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
				wantDNS := group.dnsServer
				if len(test.rules) > 0 {
					// DNS keeps the tunneled fallback while a CIDR is undecided.
					wantDNS = "proxy-doh"
				}
				for _, host := range group.hosts {
					t.Run(host, func(t *testing.T) {
						matcher.match(t, host, group.outbound)
						matcher.checkDNS(t, host, wantDNS)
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
				matched := matcher.match(t, test.host, test.outbound)
				if want := "rule_set=" + test.ruleSet; matched.RouteRule != want {
					t.Fatalf("route matched %q, want %q", matched.RouteRule, want)
				}
				matcher.checkDNS(t, test.host, test.dnsServer)
			})
		}
	})
	t.Run("earlier user direct rule", func(t *testing.T) {
		const host = "fonts.gstatic.com"
		matcher := newSmartPolicyMatcher(t, fixture, []Rule{{Field: "domain", Match: host, Action: "direct"}, cidr})
		matcher.match(t, host, "direct")
		matcher.checkDNS(t, host, domesticDoH)
	})
}

func TestSmartGeoIPMatchesOnlyLiteralDestinations(t *testing.T) {
	const host = "unclassified.pipe-smart-regression.net"
	fixture := newSmartPolicyDoHServer(t)
	matcher := newSmartPolicyMatcher(t, fixture, []Rule{{Field: "ip_cidr", Match: "192.0.2.0/24", Action: "block"}})
	fakeAddress, err := matcher.fakeIP.Create(host, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, destination, outbound string
		resolves                    bool
	}{
		{"China IPv4", "223.5.5.5", "direct", false},
		{"China IPv6", "2400:3200::1", "direct", false},
		{"non-China IP", "142.251.153.120", "proxy", false},
		{"unknown hostname", host, "proxy", true},
		{"fake-IP recovery", fakeAddress.String(), "proxy", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			matched := matcher.match(t, test.destination, test.outbound)
			if test.resolves {
				if matched.Destination.Fqdn != host || matched.RouteRule != "" ||
					!slices.Contains(matched.DestinationAddresses, netip.MustParseAddr("142.251.153.120")) ||
					!slices.Contains(matched.DestinationAddresses, netip.MustParseAddr("223.5.5.5")) {
					t.Fatalf("expected proxy fallback for %s with mixed resolved addresses, got %s, rule %q, addresses %v",
						host, matched.Destination, matched.RouteRule, matched.DestinationAddresses)
				}
			}
		})
	}
}

type smartPolicyMatcher struct {
	adapter.ConnectionTracker
	router  adapter.Router
	dns     adapter.DNSRouter
	fakeIP  adapter.FakeIPStore
	matched adapter.InboundContext
}

func newSmartPolicyMatcher(t *testing.T, fixture *httptest.Server, rules []Rule) *smartPolicyMatcher {
	t.Helper()
	prefs := Defaults()
	prefs.TUN, prefs.Rules = true, rules
	opts, err := BuildClient(ClientOptions{Preferences: prefs, Profile: &link.Profile{Host: "192.0.2.1"}})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the generated rules and embedded sets using in-memory TCP
	// flows and loopback DNS. Block stubs retain tags without opening tunnels.
	delete(opts.Config, "inbounds")
	opts.Config["log"] = engine.Object{"disabled": true}
	opts.Config["route"].(engine.Object)["auto_detect_interface"] = false
	outbounds := opts.Config["outbounds"].([]engine.Object)
	for i, outbound := range outbounds {
		outbounds[i] = engine.Object{"type": "block", "tag": outbound["tag"]}
	}
	clientDNSByTag(opts)[privateLocalDNS]["type"] = "hosts"
	pointTestDoHServers(t, opts, fixture, map[string]string{
		domesticDoH: "/" + domesticDoH, domesticDoHIPv6: "/" + domesticDoHIPv6, "proxy-doh": "/proxy-doh",
	})
	ctx := service.ContextWithDefaultRegistry(t.Context())
	instance, err := engine.New(ctx, opts)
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
	matcher := &smartPolicyMatcher{
		router: service.FromContext[adapter.Router](ctx),
		dns:    service.FromContext[adapter.DNSRouter](ctx),
		fakeIP: service.FromContext[adapter.DNSTransportManager](ctx).FakeIP().Store(),
	}
	matcher.router.AppendTracker(matcher)
	return matcher
}

func (m *smartPolicyMatcher) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	m.matched = metadata
	return conn
}

func (m *smartPolicyMatcher) match(t *testing.T, destination, want string) adapter.InboundContext {
	t.Helper()
	m.matched = adapter.InboundContext{}
	conn, peer := net.Pipe()
	defer conn.Close()
	_ = peer.Close() // Let the router's sniff finish without waiting for payload.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	metadata := adapter.InboundContext{Inbound: "tun-in", InboundType: "tun", Destination: M.ParseSocksaddrHostPort(destination, 443)}
	var routingErr error
	m.router.RouteConnectionEx(ctx, conn, metadata, func(err error) { routingErr = err })
	if m.matched.RouteOutbound != want {
		t.Fatalf("route to %s picked %q, want %q (rule %q, error %v)", destination, m.matched.RouteOutbound, want, m.matched.RouteRule, routingErr)
	}
	return m.matched
}

func (m *smartPolicyMatcher) checkDNS(t *testing.T, host, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	query := new(mDNS.Msg).SetQuestion(mDNS.Fqdn(host), mDNS.TypeTXT)
	response, err := m.dns.Exchange(ctx, query, adapter.DNSQueryOptions{})
	if err != nil || response == nil || len(response.Answer) != 1 {
		t.Fatalf("TXT lookup for %s returned %v, %v", host, response, err)
	}
	txt, ok := response.Answer[0].(*mDNS.TXT)
	if !ok || !slices.Equal(txt.Txt, []string{want}) {
		t.Fatalf("TXT lookup for %s got %v, want a marker from %s", host, response.Answer[0], want)
	}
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
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			server["server"], server["server_port"], server["path"] = host, port, path
			server["tls"] = engine.Object{"enabled": true, "insecure": true}
			delete(server, "detour")
		}
	}
}

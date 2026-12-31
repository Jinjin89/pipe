// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
)

const (
	fakeIPTestIPv4 = "198.18.0.0/15"
	fakeIPTestIPv6 = "fc00::/18"
)

func startTestFakeIPTransport(t *testing.T, cache *FakeIP, liveIPv6 func() bool) (adapter.FakeIPTransport, *adapter.Scope) {
	t.Helper()
	options := option.FakeIPDNSServerOptions{
		Inet4Range: (*badoption.Prefix)(new(netip.MustParsePrefix(fakeIPTestIPv4))),
		Inet6Range: (*badoption.Prefix)(new(netip.MustParsePrefix(fakeIPTestIPv6))),
	}
	log := logger.NOP()
	transport, err := cache.newTransport(t.Context(), log, "fake-ip", options, liveIPv6)
	if err != nil {
		t.Fatal(err)
	}
	scope := adapter.NewScope(t.Context(), log)
	t.Cleanup(func() { _ = scope.Close() })
	if err := transport.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	return transport.(adapter.FakeIPTransport), scope
}

func TestFakeIPSurvivesEngineReplacement(t *testing.T) {
	cache := &FakeIP{}
	t.Cleanup(func() { _ = cache.Close() })
	old, oldScope := startTestFakeIPTransport(t, cache, nil)
	address, err := old.Store().Create("cached.example", false)
	if err != nil {
		t.Fatal(err)
	}
	replacement, _ := startTestFakeIPTransport(t, cache, nil)
	other, err := replacement.Store().Create("new.example", false)
	if err != nil || other == address {
		t.Fatalf("replacement reused a cached IP: %s, %v", other, err)
	}
	if err := oldScope.Close(); err != nil {
		t.Fatal(err)
	}
	if domain, ok := replacement.Store().Lookup(address); !ok || domain != "cached.example" {
		t.Fatalf("cached address after replacement maps to %q, found %v", domain, ok)
	}
}

func checkFakeIPAnswers(t *testing.T, exchange func(context.Context, *mDNS.Msg) (*mDNS.Msg, error), liveIPv6 bool) {
	t.Helper()
	for _, qtype := range []uint16{mDNS.TypeA, mDNS.TypeAAAA} {
		name := mDNS.TypeToString[qtype]
		query := new(mDNS.Msg).SetQuestion("proxy.example.", qtype)
		response, err := exchange(t.Context(), query)
		if err != nil || response == nil || response.Rcode != mDNS.RcodeSuccess || !response.RecursionAvailable {
			t.Fatalf("%s with live IPv6 %v: got %v, %v; want recursive NOERROR", name, liveIPv6, response, err)
		}
		if qtype == mDNS.TypeAAAA && !liveIPv6 {
			if len(response.Answer) != 0 {
				t.Fatalf("AAAA without live IPv6 returned %v, want empty answer", response.Answer)
			}
			continue
		}
		want := netip.MustParsePrefix(fakeIPTestIPv4)
		if qtype == mDNS.TypeAAAA {
			want = netip.MustParsePrefix(fakeIPTestIPv6)
		}
		addresses := adapter.DNSResponseAddresses(response)
		if len(addresses) != 1 || !want.Contains(addresses[0]) {
			t.Fatalf("%s with live IPv6 %v returned %v, want one address in %s", name, liveIPv6, addresses, want)
		}
	}
}

func TestGatedFakeIPTransport(t *testing.T) {
	cache := &FakeIP{}
	t.Cleanup(func() { _ = cache.Close() })
	var live atomic.Bool
	transport, _ := startTestFakeIPTransport(t, cache, live.Load)
	exchangeAsync := func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
		var response *mDNS.Msg
		var err error
		transport.ExchangeAsync(ctx, query, func(reply *mDNS.Msg, exchangeErr error) {
			response, err = reply, exchangeErr
		})
		return response, err
	}
	for _, available := range []bool{false, true, false} {
		live.Store(available)
		checkFakeIPAnswers(t, transport.Exchange, available)
		checkFakeIPAnswers(t, exchangeAsync, available)
	}
}

func TestFakeIPSharedStoreIndependentLiveIPv6(t *testing.T) {
	cache := &FakeIP{}
	t.Cleanup(func() { _ = cache.Close() })
	ipv4Only, _ := startTestFakeIPTransport(t, cache, func() bool { return false })
	dualStack, _ := startTestFakeIPTransport(t, cache, func() bool { return true })
	if ipv4Only.Store() != dualStack.Store() {
		t.Fatal("overlapping transports have different FakeIP stores")
	}
	checkFakeIPAnswers(t, dualStack.Exchange, true)
	checkFakeIPAnswers(t, ipv4Only.Exchange, false)
}

func TestEngineFakeIPFollowsLiveIPv6(t *testing.T) {
	for _, mode := range []string{"standalone", "shared"} {
		t.Run(mode, func(t *testing.T) {
			var cache *FakeIP
			if mode == "shared" {
				cache = &FakeIP{}
				t.Cleanup(func() { _ = cache.Close() })
			}
			var live atomic.Bool
			instance, err := New(t.Context(), Options{
				IPv6Allowed:      true,
				NetworkIPv6Check: func(string) bool { return live.Load() },
				FakeIP:           cache,
				Config: Object{
					"log": Object{"disabled": true},
					"dns": Object{
						"servers": []Object{
							{"type": "hosts", "tag": "hosts"},
							{"type": "fakeip", "tag": "fake-ip", "inet4_range": fakeIPTestIPv4, "inet6_range": fakeIPTestIPv6},
						},
						"rules": []Object{{"query_type": []string{"A", "AAAA"}, "server": "fake-ip"}},
						"final": "hosts",
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = instance.Close() })
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			router := service.FromContext[adapter.DNSRouter](instance.ctx)
			exchange := func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
				return router.Exchange(ctx, query, adapter.DNSQueryOptions{})
			}
			if instance.LiveIPv6() {
				t.Fatal("IPv6 available on IPv4-only network at startup")
			}
			checkFakeIPAnswers(t, exchange, false)
			for _, available := range []bool{true, false} {
				live.Store(available)
				if got := instance.RefreshLiveIPv6(); got != available || instance.LiveIPv6() != available {
					t.Fatalf("refreshed IPv6 availability %v, want %v", got, available)
				}
				checkFakeIPAnswers(t, exchange, available)
			}
		})
	}
}

// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func startTestDomesticDNS(t *testing.T, options domesticDNSOptions, liveIPv6 func() bool, dialer N.Dialer) *domesticDNS {
	t.Helper()
	logger := log.NewNOPFactory().Logger()
	resolver, err := newDomesticDNS(t.Context(), logger, "domestic", options, liveIPv6)
	if err != nil {
		t.Fatal(err)
	}
	resolver.dialer = dialer
	scope := adapter.NewScope(t.Context(), logger)
	t.Cleanup(func() { _ = scope.Close() })
	if err := resolver.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	return resolver
}

func TestDomesticDoHTimeoutKeepsPrimaryPoolAndFindsSecondary(t *testing.T) {
	primary, options := newDoHTestServer(t, func(req *http.Request, _ *mDNS.Msg) *mDNS.Msg {
		<-req.Context().Done()
		return nil
	})
	secondary, _ := newDoHTestServer(t, func(_ *http.Request, q *mDNS.Msg) *mDNS.Msg {
		return bootstrapAddressReply(q, "203.0.113.9")
	})
	const first, second = "223.5.5.5", "223.6.6.6"
	primaryClosed := make(chan struct{})
	var primaryDials, secondaryDials atomic.Int32
	var dialer net.Dialer
	resolver := startTestDomesticDNS(t, domesticDNSOptions{
		Servers: []string{first, second}, ServerPort: options.ServerPort, Certificate: options.Certificate, ServerName: options.ServerName,
	}, nil, dohTestOutbound{dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		switch destination.Addr.String() {
		case first:
			primaryDials.Add(1)
			conn, err := dialer.DialContext(ctx, network, primary.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return &dohTestConn{Conn: conn, closed: primaryClosed}, nil
		case second:
			secondaryDials.Add(1)
			return dialer.DialContext(ctx, network, secondary.Listener.Addr().String())
		default:
			return nil, errors.New("unexpected domestic DNS endpoint")
		}
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	query := new(mDNS.Msg).SetQuestion("domestic.example.", mDNS.TypeA)
	started := time.Now()
	response, err := resolver.Exchange(ctx, query)
	checkBootstrapAddress(t, response, err, "203.0.113.9")
	if elapsed := time.Since(started); elapsed < domesticDoHAttemptTimeout || ctx.Err() != nil {
		t.Fatalf("fallback completed after %v with caller context %v", elapsed, ctx.Err())
	}
	select {
	case <-primaryClosed:
		t.Fatal("query timeout closed the shared primary socket")
	default:
	}
	response, err = resolver.Exchange(ctx, query)
	checkBootstrapAddress(t, response, err, "203.0.113.9")
	if got, backup := primaryDials.Load(), secondaryDials.Load(); got != 1 || backup != 1 {
		t.Fatalf("reusing preferred connection caused %d primary and %d secondary dials", got, backup)
	}
	resolver.Reset()
	waitDoHTest(t, ctx, primaryClosed, "reset did not retire the primary socket")
	if got := resolver.Environment(); !slices.Equal(got, []string{"2", "v4"}) {
		t.Fatalf("environment after reset %v", got)
	}
	resolver.mu.Lock()
	preferred := resolver.preferred
	resolver.mu.Unlock()
	if preferred != 0 {
		t.Fatalf("reset retained preferred endpoint %d", preferred)
	}
}

func TestDomesticDoHIPv6EligibilityAndTerminalNXDOMAIN(t *testing.T) {
	server, options := newDoHTestServer(t, func(_ *http.Request, q *mDNS.Msg) *mDNS.Msg {
		return new(mDNS.Msg).SetRcode(q, mDNS.RcodeNameError)
	})
	const ipv4, ipv6, fallbackIPv6 = "223.5.5.5", "2400:3200::1", "2400:3200:baba::1"
	var live atomic.Bool
	var calls []netip.Addr
	var callsMu sync.Mutex
	var dialer net.Dialer
	resolver := startTestDomesticDNS(t, domesticDNSOptions{
		Servers: []string{ipv4}, ServersV6: []string{ipv6, fallbackIPv6},
		ServerPort: options.ServerPort, Certificate: options.Certificate, ServerName: options.ServerName,
	}, live.Load, dohTestOutbound{dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		callsMu.Lock()
		calls = append(calls, destination.Addr)
		callsMu.Unlock()
		if destination.Addr.Is4() {
			return nil, errors.New("IPv4 endpoint unavailable")
		}
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	query := new(mDNS.Msg).SetQuestion("absent.example.", mDNS.TypeA)
	if _, err := resolver.Exchange(ctx, query); err == nil {
		t.Fatal("IPv4-only query unexpectedly reached an IPv6 resolver")
	}
	live.Store(true)
	response, err := resolver.Exchange(ctx, query)
	if err != nil || response.Rcode != mDNS.RcodeNameError {
		t.Fatalf("expected terminal NXDOMAIN, got %v, %v", response, err)
	}
	live.Store(false)
	if _, err := resolver.Exchange(ctx, query); err == nil {
		t.Fatal("preferred IPv6 resolver remained eligible after IPv6 was lost")
	}
	callsMu.Lock()
	defer callsMu.Unlock()
	v4 := netip.MustParseAddr(ipv4)
	if want := []netip.Addr{v4, v4, netip.MustParseAddr(ipv6), v4}; !slices.Equal(calls, want) {
		t.Fatalf("resolver dials %v, want %v", calls, want)
	}
}

func TestDomesticDoHRetriesQueryAcrossReset(t *testing.T) {
	for _, test := range []struct {
		name   string
		opcode int
	}{
		{"query", mDNS.OpcodeQuery},
		{"non-query", mDNS.OpcodeUpdate},
	} {
		t.Run(test.name, func(t *testing.T) {
			entered := make(chan struct{})
			var requests atomic.Int32
			_, options := newDoHTestServer(t, func(req *http.Request, q *mDNS.Msg) *mDNS.Msg {
				if requests.Add(1) == 1 {
					close(entered)
					<-req.Context().Done()
					return nil
				}
				return bootstrapAddressReply(q, "203.0.113.9")
			})
			var dialer net.Dialer
			resolver := startTestDomesticDNS(t, domesticDNSOptions{
				Servers: []string{options.Server}, ServerPort: options.ServerPort, Certificate: options.Certificate, ServerName: options.ServerName,
			}, nil, dohTestOutbound{dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
				return dialer.DialContext(ctx, network, destination.String())
			}})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			query := new(mDNS.Msg).SetQuestion("domestic.example.", mDNS.TypeA)
			query.Opcode = test.opcode
			result := make(chan bootstrapTestResult, 1)
			resolver.ExchangeAsync(ctx, query, func(response *mDNS.Msg, err error) { result <- bootstrapTestResult{response, err} })
			waitDoHTest(t, ctx, entered, "domestic query did not reach the first pool")
			resolver.Reset()
			select {
			case reply := <-result:
				if test.opcode == mDNS.OpcodeQuery {
					checkBootstrapAddress(t, reply.response, reply.err, "203.0.113.9")
					if requests.Load() != 2 {
						t.Fatalf("query reached endpoint %d times, want 2", requests.Load())
					}
				} else if !errors.Is(reply.err, errDoHGenerationRetired) || requests.Load() != 1 {
					t.Fatalf("non-query reached endpoint %d times and returned %v", requests.Load(), reply.err)
				}
			case <-ctx.Done():
				t.Fatal("exchange did not complete after reset")
			}
		})
	}
}

func TestDomesticDoHDoesNotReplayNonQueryToBackup(t *testing.T) {
	var dials atomic.Int32
	dialFailure := errors.New("endpoint unavailable")
	resolver := startTestDomesticDNS(t, domesticDNSOptions{Servers: []string{"223.5.5.5", "223.6.6.6"}}, nil,
		dohTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			dials.Add(1)
			return nil, dialFailure
		}})
	query := new(mDNS.Msg).SetQuestion("domestic.example.", mDNS.TypeA)
	query.Opcode = mDNS.OpcodeUpdate
	if _, err := resolver.Exchange(t.Context(), query); !errors.Is(err, dialFailure) || dials.Load() != 1 {
		t.Fatalf("non-query reached %d endpoints with error %v", dials.Load(), err)
	}
}

func TestDomesticDoHSuppressesAAAABasedOnLiveIPv6(t *testing.T) {
	_, options := newDoHTestServer(t, func(_ *http.Request, q *mDNS.Msg) *mDNS.Msg {
		return bootstrapAddressReply(q, "2408:8000::1")
	})
	var dials atomic.Int32
	var live atomic.Bool
	var dialer net.Dialer
	resolver := startTestDomesticDNS(t, domesticDNSOptions{
		Servers: []string{options.Server}, ServerPort: options.ServerPort, Certificate: options.Certificate, ServerName: options.ServerName,
	}, live.Load, dohTestOutbound{dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		dials.Add(1)
		return dialer.DialContext(ctx, network, destination.String())
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	query := new(mDNS.Msg).SetQuestion("domestic.example.", mDNS.TypeAAAA)
	response, err := resolver.Exchange(ctx, query)
	if err != nil || response == nil || response.Id != query.Id || response.Rcode != mDNS.RcodeSuccess || len(response.Answer) != 0 || dials.Load() != 0 {
		t.Fatalf("IPv4-only AAAA returned %v, %v, dials %d", response, err, dials.Load())
	}
	v4 := resolver.Environment()
	live.Store(true)
	v6 := resolver.Environment()
	if !slices.Equal(v4, []string{"1", "v4"}) || !slices.Equal(v6, []string{"1", "v6"}) {
		t.Fatalf("family environments got %v and %v", v4, v6)
	}
	response, err = resolver.Exchange(ctx, query)
	checkBootstrapAddress(t, response, err, "2408:8000::1")
}

func TestDomesticDoHSkipsIPv6WithdrawnDuringIPv4Attempt(t *testing.T) {
	var live atomic.Bool
	live.Store(true)
	entered, failed := make(chan struct{}), make(chan struct{})
	var ipv6Dials atomic.Int32
	ipv4Error := errors.New("IPv4 resolver unavailable")
	resolver := startTestDomesticDNS(t, domesticDNSOptions{
		Servers: []string{"223.5.5.5"}, ServersV6: []string{"2400:3200::1"},
	}, live.Load, dohTestOutbound{dial: func(ctx context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
		if destination.Addr.Is6() {
			ipv6Dials.Add(1)
			return nil, errors.New("unexpected IPv6 fallback")
		}
		close(entered)
		select {
		case <-failed:
			return nil, ipv4Error
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	resolver.ExchangeAsync(ctx, new(mDNS.Msg).SetQuestion("domestic.example.", mDNS.TypeA), func(_ *mDNS.Msg, err error) { result <- err })
	waitDoHTest(t, ctx, entered, "IPv4 resolver dial did not start")
	live.Store(false)
	close(failed)
	select {
	case err := <-result:
		if !errors.Is(err, ipv4Error) || ipv6Dials.Load() != 0 {
			t.Fatalf("query returned %v after %d IPv6 dials", err, ipv6Dials.Load())
		}
	case <-ctx.Done():
		t.Fatal("query did not finish after IPv6 was withdrawn")
	}
}

func TestDomesticDoHFiltersServiceBindingsAndGlueWhenIPv6Unavailable(t *testing.T) {
	for _, queryType := range []uint16{mDNS.TypeHTTPS, mDNS.TypeSVCB} {
		t.Run(mDNS.TypeToString[queryType], func(t *testing.T) {
			_, options := newDoHTestServer(t, func(_ *http.Request, query *mDNS.Msg) *mDNS.Msg {
				name := query.Question[0].Name
				header := func(typ uint16) mDNS.RR_Header {
					return mDNS.RR_Header{Name: name, Rrtype: typ, Class: mDNS.ClassINET, Ttl: 60}
				}
				binding := func(target string, params ...mDNS.SVCBKeyValue) mDNS.RR {
					value := mDNS.SVCB{Hdr: header(queryType), Priority: 1, Target: target, Value: params}
					if queryType == mDNS.TypeHTTPS {
						return &mDNS.HTTPS{SVCB: value}
					}
					return &value
				}
				ipv4Hint := &mDNS.SVCBIPv4Hint{Hint: []net.IP{net.ParseIP("203.0.113.3")}}
				ipv6Hint := &mDNS.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2408:8000::1")}}
				response := new(mDNS.Msg).SetReply(query)
				response.AuthenticatedData = true
				response.Answer = []mDNS.RR{
					binding("ipv6-only.example.", ipv6Hint),
					binding("mandatory.example.", &mDNS.SVCBMandatory{Code: []mDNS.SVCBKey{mDNS.SVCB_IPV6HINT}}, ipv4Hint, ipv6Hint),
					binding("unusable-v4.example.", &mDNS.SVCBIPv4Hint{Hint: []net.IP{net.IPv4zero}}, ipv6Hint),
					&mDNS.RRSIG{Hdr: header(mDNS.TypeRRSIG), TypeCovered: queryType, SignerName: "example.", Signature: "AA=="},
				}
				if name != "no-service.example." {
					response.Answer = append(response.Answer,
						binding("dual.example.", &mDNS.SVCBAlpn{Alpn: []string{"h2"}}, ipv4Hint, ipv6Hint),
						&mDNS.AAAA{Hdr: header(mDNS.TypeAAAA), AAAA: net.ParseIP("2408:8000::1")},
					)
				}
				response.Extra = []mDNS.RR{
					&mDNS.A{Hdr: header(mDNS.TypeA), A: net.ParseIP("203.0.113.3")},
					&mDNS.AAAA{Hdr: header(mDNS.TypeAAAA), AAAA: net.ParseIP("2408:8000::1")},
				}
				return response
			})
			var live atomic.Bool
			var dialer net.Dialer
			resolver := startTestDomesticDNS(t, domesticDNSOptions{
				Servers: []string{options.Server}, ServerPort: options.ServerPort, Certificate: options.Certificate, ServerName: options.ServerName,
			}, live.Load, dohTestOutbound{dial: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
				return dialer.DialContext(ctx, network, address.String())
			}})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			query := new(mDNS.Msg).SetQuestion("service.example.", queryType)
			response, err := resolver.Exchange(ctx, query)
			if err != nil || response == nil || len(response.Answer) != 1 || len(response.Extra) != 1 || response.Extra[0].Header().Rrtype != mDNS.TypeA || response.AuthenticatedData {
				t.Fatalf("IPv4-only service reply = %v, %v", response, err)
			}
			var service *mDNS.SVCB
			switch record := response.Answer[0].(type) {
			case *mDNS.HTTPS:
				service = &record.SVCB
			case *mDNS.SVCB:
				service = record
			default:
				t.Fatalf("expected a service binding, got %T", record)
			}
			if service.Target != "dual.example." || len(service.Value) != 2 || service.Value[0].Key() != mDNS.SVCB_ALPN || service.Value[1].Key() != mDNS.SVCB_IPV4HINT {
				t.Fatalf("IPv4-capable binding = %v", service)
			}
			response, err = resolver.Exchange(ctx, new(mDNS.Msg).SetQuestion("no-service.example.", queryType))
			if err != nil || response == nil || response.Rcode != mDNS.RcodeSuccess || len(response.Answer) != 0 {
				t.Fatalf("expected NODATA for unusable bindings, got %v, %v", response, err)
			}
			live.Store(true)
			response, err = resolver.Exchange(ctx, query)
			if err != nil || response == nil || len(response.Answer) != 6 || len(response.Extra) != 2 || !response.AuthenticatedData {
				t.Fatalf("dual-stack service reply = %v, %v", response, err)
			}
		})
	}
}

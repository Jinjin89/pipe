// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type dohTestManager struct {
	adapter.OutboundManager
	tiers map[string]adapter.Outbound
}

func (m dohTestManager) Outbound(tag string) (adapter.Outbound, bool) {
	o, ok := m.tiers[tag]
	return o, ok
}

type dohTestOutbound struct {
	adapter.Outbound
	dial func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (o dohTestOutbound) DialContext(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
	return o.dial(ctx, network, address)
}

type dohTestConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *dohTestConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func newDoHTestServer(t *testing.T, reply func(*http.Request, *mDNS.Msg) *mDNS.Msg) (*httptest.Server, proxyDNSOptions) {
	t.Helper()
	return newDoHTestHTTPServer(t, func(w http.ResponseWriter, req *http.Request, query *mDNS.Msg) {
		if response := reply(req, query); response != nil {
			writeDoHTestReply(t, w, response)
		}
	})
}

func writeDoHTestReply(t *testing.T, w http.ResponseWriter, response *mDNS.Msg) {
	t.Helper()
	wire, err := response.Pack()
	if err != nil {
		t.Error(err)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(wire)
}

func newDoHTestHTTPServer(t *testing.T, reply func(http.ResponseWriter, *http.Request, *mDNS.Msg)) (*httptest.Server, proxyDNSOptions) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.ProtoMajor != 2 || req.Method != http.MethodPost || req.URL.Path != "/dns-query" {
			t.Errorf("unexpected DoH request: %s %s %s", req.Proto, req.Method, req.URL)
		}
		wire, err := io.ReadAll(req.Body)
		if err != nil {
			return
		}
		var query mDNS.Msg
		if err := query.Unpack(wire); err != nil {
			t.Error(err)
			return
		}
		reply(w, req, &query)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	certPath := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(certPath, cert, 0600); err != nil {
		t.Fatal(err)
	}
	addr := srv.Listener.Addr().(*net.TCPAddr).AddrPort()
	return srv, proxyDNSOptions{Server: addr.Addr().String(), ServerPort: addr.Port(), Certificate: certPath, ServerName: srv.Certificate().DNSNames[0]}
}

func startTestProxyDNS(t *testing.T, options proxyDNSOptions, tiers map[string]adapter.Outbound, demand func()) (*proxyDNS, *adapter.Scope) {
	t.Helper()
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), dohTestManager{tiers: tiers})
	logger := log.NewNOPFactory().Logger()
	var observe func(uint64)
	if demand != nil {
		observe = func(gen uint64) {
			if gen != 7 {
				t.Errorf("Fast demand generation %d, want 7", gen)
			}
			demand()
		}
	}
	resolver, err := newProxyDNS(ctx, logger, "protected", options, func() uint64 { return 7 }, observe, nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { _ = scope.Close() })
	if err := resolver.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	return resolver, scope
}

func waitDoHTest(t *testing.T, ctx context.Context, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-ctx.Done():
		t.Fatalf("%s: %v", what, ctx.Err())
	}
}

func TestProxyDoHSwitchDiscardsLateDialAndRetries(t *testing.T) {
	var requests atomic.Int32
	srv, options := newDoHTestServer(t, func(_ *http.Request, q *mDNS.Msg) *mDNS.Msg {
		requests.Add(1)
		return bootstrapAddressReply(q, "203.0.113.7")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	releaseFast := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseFast)
	lateClosed, stealthClosed := make(chan struct{}), make(chan struct{})
	var fastDemand, fastDials, stealthDials atomic.Int32
	var dialer net.Dialer
	resolver, scope := startTestProxyDNS(t, options, map[string]adapter.Outbound{
		"fast": dohTestOutbound{dial: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
			if fastDials.Add(1) != 1 || address.String() != srv.Listener.Addr().String() {
				t.Errorf("unexpected Fast dial to %s", address)
				return nil, errors.New("unexpected Fast dial")
			}
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			localCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			conn, err := dialer.DialContext(localCtx, network, address.String())
			if err != nil {
				return nil, err
			}
			return &dohTestConn{Conn: conn, closed: lateClosed}, nil
		}},
		"stealth": dohTestOutbound{dial: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
			stealthDials.Add(1)
			conn, err := dialer.DialContext(ctx, network, address.String())
			if err != nil {
				return nil, err
			}
			return &dohTestConn{Conn: conn, closed: stealthClosed}, nil
		}},
	}, func() { fastDemand.Add(1) })
	if got := resolver.Environment(); !slices.Equal(got, []string{"1"}) {
		t.Fatalf("initial environment %v", got)
	}
	query := new(mDNS.Msg).SetQuestion("protected.example.", mDNS.TypeA)
	result := make(chan bootstrapTestResult, 1)
	resolver.ExchangeAsync(ctx, query, func(response *mDNS.Msg, err error) { result <- bootstrapTestResult{response, err} })
	waitDoHTest(t, ctx, entered, "Fast dial did not start")
	if got := fastDemand.Load(); got != 1 {
		t.Fatalf("Fast demand before dial completed = %d, want 1", got)
	}
	resolver.SwitchTier("stealth")
	waitDoHTest(t, ctx, canceled, "retired Fast dial did not observe cancellation")
	if got := resolver.Environment(); !slices.Equal(got, []string{"2"}) {
		t.Fatalf("environment after switching tiers %v", got)
	}
	response, err := resolver.Exchange(ctx, query)
	checkBootstrapAddress(t, response, err, "203.0.113.7")
	releaseFast()
	waitDoHTest(t, ctx, lateClosed, "late Fast socket remained open")
	select {
	case got := <-result:
		checkBootstrapAddress(t, got.response, got.err, "203.0.113.7")
	case <-ctx.Done():
		t.Fatal("retired query did not retry within the caller's deadline")
	}
	if got, dials := requests.Load(), stealthDials.Load(); got != 2 || dials != 1 || fastDemand.Load() != 1 {
		t.Fatalf("got %d HTTPS requests, %d Stealth dials and %d Fast demands", got, dials, fastDemand.Load())
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	waitDoHTest(t, ctx, stealthClosed, "shutdown did not close the active socket")
	if _, err := resolver.Exchange(ctx, query); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Exchange after shutdown: %v", err)
	}
}

func TestProxyDoHDirectTestUsesNoTierOrDemand(t *testing.T) {
	_, options := newDoHTestServer(t, func(_ *http.Request, q *mDNS.Msg) *mDNS.Msg {
		return bootstrapAddressReply(q, "203.0.113.7")
	})
	options.DirectTest = true
	resolver, _ := startTestProxyDNS(t, options, nil, func() { t.Error("direct test reported Fast demand") })
	resolver.observeTraffic = func() { t.Error("direct test reported tier traffic") }
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	response, err := resolver.Exchange(ctx, new(mDNS.Msg).SetQuestion("protected.example.", mDNS.TypeA))
	checkBootstrapAddress(t, response, err, "203.0.113.7")
	resolver.Reset()
	if got := resolver.Environment(); !slices.Equal(got, []string{"2"}) {
		t.Fatalf("environment after Reset %v", got)
	}
}

func TestProxyDoHRequestFailuresKeepHTTP2SiblingAlive(t *testing.T) {
	for _, test := range []struct {
		name   string
		opcode int
	}{
		{name: "HTTP 500"},
		{name: "malformed reply"},
		{name: "caller deadline"},
		{name: "truncated reply with QUERY sibling", opcode: mDNS.OpcodeQuery},
		{name: "truncated reply with UPDATE sibling", opcode: mDNS.OpcodeUpdate},
	} {
		t.Run(test.name, func(t *testing.T) {
			truncated := strings.HasPrefix(test.name, "truncated reply")
			entered, release := make(chan struct{}), make(chan struct{})
			finish := sync.OnceFunc(func() { close(release) })
			defer finish()
			var healthyRequests atomic.Int32
			_, options := newDoHTestHTTPServer(t, func(w http.ResponseWriter, req *http.Request, q *mDNS.Msg) {
				if q.Question[0].Name == "healthy.example." {
					if healthyRequests.Add(1) == 1 {
						close(entered)
					}
					select {
					case <-release:
						writeDoHTestReply(t, w, bootstrapAddressReply(q, "203.0.113.7"))
					case <-req.Context().Done():
						t.Error("request-level failure canceled the healthy HTTP/2 stream")
					}
					return
				}
				switch {
				case test.name == "HTTP 500":
					w.WriteHeader(http.StatusInternalServerError)
				case test.name == "malformed reply":
					_, _ = w.Write([]byte("bad DNS"))
				case test.name == "caller deadline":
					<-req.Context().Done()
				case truncated:
					w.Header().Set("Content-Length", "32")
					_, _ = w.Write([]byte("shortdns"))
				}
			})
			var dials atomic.Int32
			var dialer net.Dialer
			resolver, _ := startTestProxyDNS(t, options, map[string]adapter.Outbound{
				"fast": dohTestOutbound{dial: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
					dials.Add(1)
					return dialer.DialContext(ctx, network, address.String())
				}},
			}, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			query := new(mDNS.Msg).SetQuestion("healthy.example.", mDNS.TypeA)
			query.Id = 4321
			query.Opcode = test.opcode
			result := make(chan bootstrapTestResult, 1)
			resolver.ExchangeAsync(ctx, query, func(response *mDNS.Msg, err error) { result <- bootstrapTestResult{response, err} })
			waitDoHTest(t, ctx, entered, "healthy query did not open its HTTP/2 stream")
			badCtx := ctx
			if test.name == "caller deadline" {
				var stop context.CancelFunc
				badCtx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}
			_, err := resolver.Exchange(badCtx, new(mDNS.Msg).SetQuestion("bad.example.", mDNS.TypeA))
			if err == nil || isDoHTransportError(err) || test.name == "caller deadline" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("bad query returned %v", err)
			}
			if test.name == "HTTP 500" && !strings.Contains(err.Error(), "500") {
				t.Fatalf("expected HTTP 500, got %v", err)
			}
			if truncated && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("expected a short-body error, got %v", err)
			}
			finish()
			select {
			case reply := <-result:
				checkBootstrapAddress(t, reply.response, reply.err, "203.0.113.7")
				if reply.response.Id != query.Id {
					t.Fatalf("response ID %d, want %d", reply.response.Id, query.Id)
				}
			case <-ctx.Done():
				t.Fatal("healthy query did not complete")
			}
			if dials.Load() != 1 || healthyRequests.Load() != 1 {
				t.Fatalf("one pool should serve both queries, got %d sockets and %d healthy queries", dials.Load(), healthyRequests.Load())
			}
		})
	}
}

func TestProxyDoHSiblingRetriesOnTransportPoolRetirement(t *testing.T) {
	entered := make(chan struct{}, 2)
	var requests atomic.Int32
	server, options := newDoHTestHTTPServer(t, func(w http.ResponseWriter, req *http.Request, q *mDNS.Msg) {
		if requests.Add(1) <= 2 {
			entered <- struct{}{}
			<-req.Context().Done()
			return
		}
		writeDoHTestReply(t, w, bootstrapAddressReply(q, "203.0.113.7"))
	})
	var dials atomic.Int32
	var dialer net.Dialer
	resolver, _ := startTestProxyDNS(t, options, map[string]adapter.Outbound{
		"fast": dohTestOutbound{dial: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
			dials.Add(1)
			return dialer.DialContext(ctx, network, address.String())
		}},
	}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan bootstrapTestResult, 2)
	for _, name := range []string{"first.example.", "second.example."} {
		resolver.ExchangeAsync(ctx, new(mDNS.Msg).SetQuestion(name, mDNS.TypeA), func(response *mDNS.Msg, err error) {
			result <- bootstrapTestResult{response, err}
		})
		waitDoHTest(t, ctx, entered, "query did not enter the shared HTTP/2 connection")
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("the two in-flight queries opened %d sockets, want 1", got)
	}
	server.CloseClientConnections()
	var failures, successes int
	for range 2 {
		select {
		case reply := <-result:
			if isDoHTransportError(reply.err) {
				failures++
			} else {
				checkBootstrapAddress(t, reply.response, reply.err, "203.0.113.7")
				successes++
			}
		case <-ctx.Done():
			t.Fatal("in-flight queries did not finish after socket failure")
		}
	}
	if failures != 1 || successes != 1 || dials.Load() != 2 || requests.Load() != 3 || !slices.Equal(resolver.Environment(), []string{"1"}) {
		t.Fatalf("got %d failures, %d successes, %d sockets, %d requests, environment %v", failures, successes, dials.Load(), requests.Load(), resolver.Environment())
	}
}

func TestProxyDoHReportsProtectedTrafficOnEveryTier(t *testing.T) {
	_, options := newDoHTestServer(t, func(_ *http.Request, q *mDNS.Msg) *mDNS.Msg {
		return bootstrapAddressReply(q, "203.0.113.7")
	})
	var dialer net.Dialer
	upstream := dohTestOutbound{dial: func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
		return dialer.DialContext(ctx, network, address.String())
	}}
	var demand, traffic int
	resolver, _ := startTestProxyDNS(t, options, map[string]adapter.Outbound{"fast": upstream, "stealth": upstream, "rescue": upstream}, func() { demand++ })
	resolver.observeTraffic = func() { traffic++ }
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, tier := range []string{"fast", "stealth", "rescue"} {
		resolver.SwitchTier(tier)
		query := new(mDNS.Msg).SetQuestion(tier+".example.", mDNS.TypeA)
		response, err := resolver.Exchange(ctx, query)
		checkBootstrapAddress(t, response, err, "203.0.113.7")
	}
	response, err := resolver.Exchange(withProbeContext(ctx), new(mDNS.Msg).SetQuestion("probe.example.", mDNS.TypeA))
	checkBootstrapAddress(t, response, err, "203.0.113.7")
	if traffic != 3 || demand != 1 {
		t.Fatalf("reported %d foreground queries and %d Fast demands", traffic, demand)
	}
}

func TestProxyDoHRetriesOnlyOneRetiredGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	fast, stealth := make(chan struct{}), make(chan struct{})
	block := func(entered chan struct{}) adapter.Outbound {
		return dohTestOutbound{dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	}
	resolver, _ := startTestProxyDNS(t, proxyDNSOptions{Server: "1.1.1.1"}, map[string]adapter.Outbound{
		"fast": block(fast), "stealth": block(stealth),
		"rescue": dohTestOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
			t.Error("single DNS query tried a third generation")
			return nil, errors.New("unexpected rescue dial")
		}},
	}, nil)
	done := make(chan error, 1)
	query := new(mDNS.Msg).SetQuestion("protected.example.", mDNS.TypeA)
	resolver.ExchangeAsync(ctx, query, func(_ *mDNS.Msg, err error) { done <- err })
	waitDoHTest(t, ctx, fast, "Fast dial did not start")
	resolver.SwitchTier("stealth")
	waitDoHTest(t, ctx, stealth, "query did not retry over Stealth")
	resolver.SwitchTier("rescue")
	select {
	case err := <-done:
		if !errors.Is(err, errDoHGenerationRetired) {
			t.Fatalf("Exchange after two retirements returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("query did not finish within the caller's deadline")
	}
}

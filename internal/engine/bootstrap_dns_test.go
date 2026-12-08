// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
)

const bootstrapTestHost = "origin.example."

func TestBootstrapStartsOnlyWithDirectDoH(t *testing.T) {
	for _, detour := range []string{"", "proxy"} {
		resolver, err := newBootstrapDNS(t.Context(), nil, "bootstrap", bootstrapDNSOptions{
			Hosts: []string{bootstrapTestHost}, Upstreams: []string{"primary", "backup"},
		})
		if err != nil {
			t.Fatal(err)
		}
		bootstrap := resolver.(*bootstrapDNS)
		bootstrap.manager = testBootstrapManager{transports: map[string]adapter.DNSTransport{
			"primary": &testDoHTransport{tag: "primary"},
			"backup":  &testDoHTransport{tag: "backup", detour: detour},
		}}
		scope := adapter.NewScope(t.Context(), log.NewNOPFactory().NewLogger("bootstrap-test"))
		err = bootstrap.Start(adapter.StartStateStart, scope)
		if closeErr := scope.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if (err != nil) != (detour != "") {
			t.Fatalf("unexpected bootstrap startup for detour %q: %v", detour, err)
		}
	}
}

func TestBootstrapDoHFallsBackOnResolverFailure(t *testing.T) {
	for _, rcode := range []int{mDNS.RcodeServerFailure, mDNS.RcodeNameError} {
		t.Run(mDNS.RcodeToString[rcode], func(t *testing.T) {
			var calls []string
			resolver := testBootstrapDNS(t,
				&testDoHTransport{tag: "primary", exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
					calls = append(calls, "primary")
					return new(mDNS.Msg).SetRcode(q, rcode), nil
				}},
				&testDoHTransport{tag: "backup", exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
					calls = append(calls, "backup")
					return bootstrapAddressReply(q, "203.0.113.7"), nil
				}},
			)
			query := new(mDNS.Msg).SetQuestion("Origin.Example.", mDNS.TypeA)
			response, err := resolver.Exchange(t.Context(), query)
			checkBootstrapAddress(t, response, err, "203.0.113.7")
			if response.Id != query.Id || !reflect.DeepEqual(calls, []string{"primary", "backup"}) {
				t.Fatalf("lookup did not use primary before backup: %v", calls)
			}
			if _, err := resolver.Exchange(t.Context(), new(mDNS.Msg).SetQuestion("unlisted.example.", mDNS.TypeA)); err == nil {
				t.Fatal("bootstrap answered a non-endpoint DNS question")
			}
		})
	}
}

func TestBootstrapDoHSkipsIPv6WithoutLiveIPv6(t *testing.T) {
	resolver := testBootstrapDNS(t,
		&testDoHTransport{tag: "v6", exchange: func(_ context.Context, _ *mDNS.Msg) (*mDNS.Msg, error) {
			t.Error("bootstrap queried an IPv6 resolver without live IPv6")
			return nil, errors.New("unexpected IPv6 query")
		}},
		&testDoHTransport{tag: "v4", exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
			return bootstrapAddressReply(q, "203.0.113.7"), nil
		}},
	)
	resolver.liveIPv6 = func() bool { return false }
	resolver.ipv6Upstreams = map[string]bool{"v6": true}
	response, err := resolver.Exchange(t.Context(), new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA))
	checkBootstrapAddress(t, response, err, "203.0.113.7")
}

func TestBootstrapDoHSuppressesCachedAAAAWithoutLiveIPv6(t *testing.T) {
	var live atomic.Bool
	var calls atomic.Int32
	live.Store(true)
	resolver := testBootstrapDNS(t, &testDoHTransport{tag: "v4", exchange: func(_ context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
		calls.Add(1)
		return bootstrapAddressReply(query, "2408:8000::1"), nil
	}})
	resolver.liveIPv6 = live.Load
	query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeAAAA)
	response, err := resolver.Exchange(t.Context(), query)
	checkBootstrapAddress(t, response, err, "2408:8000::1")
	live.Store(false)
	response, err = resolver.Exchange(t.Context(), query)
	if err != nil || response == nil || response.Id != query.Id || response.Rcode != mDNS.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("disabled AAAA lookup returned %v, %v", response, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("disabled AAAA lookup queried upstream, got %d calls", got)
	}
	live.Store(true)
	response, err = resolver.Exchange(t.Context(), query)
	checkBootstrapAddress(t, response, err, "2408:8000::1")
}

func TestBootstrapDoHFiltersIPv6FromCachedAddressReplies(t *testing.T) {
	var live atomic.Bool
	live.Store(true)
	resolver := testBootstrapDNS(t, &testDoHTransport{tag: "v4", exchange: func(_ context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
		response := bootstrapAddressReply(query, "203.0.113.7")
		response.Answer = append(response.Answer, &mDNS.AAAA{
			Hdr:  mDNS.RR_Header{Name: query.Question[0].Name, Rrtype: mDNS.TypeAAAA, Class: mDNS.ClassINET, Ttl: 60},
			AAAA: net.ParseIP("2408:8000::1"),
		})
		return response, nil
	}})
	resolver.liveIPv6 = live.Load
	query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA)
	for _, enabled := range []bool{true, false, true} {
		live.Store(enabled)
		response, err := resolver.Exchange(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		addresses := adapter.DNSResponseAddresses(response)
		if enabled && len(addresses) != 2 || !enabled && len(addresses) != 1 {
			t.Fatalf("addresses with IPv6=%v: %v", enabled, addresses)
		}
		if !enabled && !addresses[0].Is4() {
			t.Fatalf("IPv4-only reply contained %v", addresses)
		}
	}
}

func TestBootstrapKeepsLastGoodAddressWhileRefreshing(t *testing.T) {
	var calls atomic.Int32
	refreshStarted, refreshRelease := make(chan struct{}), make(chan struct{})
	resolver := testBootstrapDNS(t,
		&testDoHTransport{tag: "primary", exchange: func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
			switch calls.Add(1) {
			case 1:
				return bootstrapAddressReply(q, "203.0.113.7"), nil
			case 2:
				close(refreshStarted)
				select {
				case <-refreshRelease:
					return new(mDNS.Msg).SetRcode(q, mDNS.RcodeNameError), nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			default:
				return bootstrapAddressReply(q, "203.0.113.8"), nil
			}
		}},
		&testDoHTransport{tag: "backup", exchange: func(context.Context, *mDNS.Msg) (*mDNS.Msg, error) {
			return nil, errors.New("backup temporarily unavailable")
		}},
	)
	query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA)
	response, err := resolver.Exchange(t.Context(), query)
	checkBootstrapAddress(t, response, err, "203.0.113.7")

	resolver.Reset()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	response, err = resolver.Exchange(ctx, query)
	checkBootstrapAddress(t, response, err, "203.0.113.7")
	select {
	case <-refreshStarted:
	case <-ctx.Done():
		t.Fatal("stale answer did not schedule a refresh")
	}
	close(refreshRelease)
	resolver.lookups.Wait()
	response, err = resolver.Exchange(t.Context(), query)
	checkBootstrapAddress(t, response, err, "203.0.113.7")
	if calls.Load() != 2 {
		t.Fatal("a failed refresh should back off while serving the cached address")
	}

	resolver.Reset()
	if _, err := resolver.Exchange(t.Context(), query); err != nil {
		t.Fatal(err)
	}
	resolver.lookups.Wait()
	response, err = resolver.Exchange(t.Context(), query)
	checkBootstrapAddress(t, response, err, "203.0.113.8")
}

func TestBootstrapColdAWaitsForItsAnswerWithinPeerGrace(t *testing.T) {
	aStarted, aRelease := make(chan struct{}), make(chan struct{})
	resolver := testBootstrapDNS(t, &testDoHTransport{tag: "primary", exchange: func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		if q.Question[0].Qtype == mDNS.TypeA {
			close(aStarted)
			select {
			case <-aRelease:
				return bootstrapAddressReply(q, "203.0.113.7"), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return bootstrapAddressReply(q, "2001:db8::7"), nil
	}})
	type result struct {
		response *mDNS.Msg
		err      error
	}
	aResult := make(chan result, 1)
	go func() {
		response, err := resolver.Exchange(t.Context(), new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA))
		aResult <- result{response, err}
	}()
	select {
	case <-aStarted:
	case <-time.After(time.Second):
		t.Fatal("A lookup did not start")
	}
	response, err := resolver.Exchange(t.Context(), new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeAAAA))
	checkBootstrapAddress(t, response, err, "2001:db8::7")
	close(aRelease)
	select {
	case got := <-aResult:
		checkBootstrapAddress(t, got.response, got.err, "203.0.113.7")
	case <-time.After(time.Second):
		t.Fatal("cold A lookup did not return its answer inside the family grace")
	}
}

func TestBootstrapColdAAAAReturnsEmptyAfterPeerGraceAndKeepsLooking(t *testing.T) {
	aaaaStarted, aaaaRelease := make(chan struct{}), make(chan struct{})
	resolver := testBootstrapDNS(t, &testDoHTransport{tag: "primary", exchange: func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		if q.Question[0].Qtype == mDNS.TypeAAAA {
			close(aaaaStarted)
			select {
			case <-aaaaRelease:
				return bootstrapAddressReply(q, "2001:db8::7"), nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return bootstrapAddressReply(q, "203.0.113.7"), nil
	}})
	response, err := resolver.Exchange(t.Context(), new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA))
	checkBootstrapAddress(t, response, err, "203.0.113.7")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	type answer struct {
		response *mDNS.Msg
		err      error
	}
	result := make(chan answer, 1)
	started := time.Now()
	go func() {
		response, err := resolver.Exchange(ctx, new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeAAAA))
		result <- answer{response, err}
	}()
	select {
	case <-aaaaStarted:
	case <-time.After(time.Second):
		t.Fatal("AAAA lookup did not start")
	}
	var elapsed time.Duration
	select {
	case got := <-result:
		response, err = got.response, got.err
		elapsed = time.Since(started)
	case <-ctx.Done():
		t.Fatal("cold AAAA query did not return after family grace")
	}
	if err != nil || response == nil || response.Rcode != mDNS.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("cold AAAA should become an empty success after peer grace: response=%v error=%v", response, err)
	}
	if elapsed < bootstrapFamilyGrace/2 || elapsed > time.Second {
		t.Fatalf("cold AAAA returned after %v; expected the short family grace", elapsed)
	}
	// The grace belongs to the lookup: a later caller does not wait it again.
	started = time.Now()
	response, err = resolver.Exchange(t.Context(), new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeAAAA))
	if elapsed = time.Since(started); err != nil || response == nil || len(response.Answer) != 0 || elapsed > bootstrapFamilyGrace/2 {
		t.Fatalf("later cold AAAA after %v: response=%v error=%v", elapsed, response, err)
	}
	close(aaaaRelease)
	resolver.lookups.Wait()
	response, err = resolver.Exchange(t.Context(), new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeAAAA))
	checkBootstrapAddress(t, response, err, "2001:db8::7")
}

func TestBootstrapColdFailureRetriesOnNextQuery(t *testing.T) {
	var calls atomic.Int32
	resolver := testBootstrapDNS(t, &testDoHTransport{tag: "primary", exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("temporary lookup failure")
		}
		return bootstrapAddressReply(q, "203.0.113.8"), nil
	}})
	query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA)
	if _, err := resolver.Exchange(t.Context(), query); err == nil {
		t.Fatal("first cold lookup should report its failure")
	}
	response, err := resolver.Exchange(t.Context(), query)
	checkBootstrapAddress(t, response, err, "203.0.113.8")
	if calls.Load() != 2 {
		t.Fatalf("cold failure was suppressed instead of retried: %d upstream calls", calls.Load())
	}
}

func TestBootstrapResetRejoinsColdWaiters(t *testing.T) {
	for _, test := range []struct {
		name   string
		oldErr error
	}{
		{name: "stale success"},
		{name: "stale failure", oldErr: errors.New("old network failed")},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				oldStarted, oldCanceled, oldRelease := make(chan struct{}), make(chan struct{}), make(chan struct{})
				freshStarted, freshRelease := make(chan struct{}), make(chan struct{})
				releaseOld := sync.OnceFunc(func() { close(oldRelease) })
				defer releaseOld()
				var calls atomic.Int32
				resolver := testBootstrapDNS(t, &testDoHTransport{tag: "primary", exchange: func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
					switch calls.Add(1) {
					case 1:
						close(oldStarted)
						<-ctx.Done()
						if ctx.Err() != context.Canceled {
							t.Errorf("old lookup ended with %v, want cancellation by reset", ctx.Err())
						}
						close(oldCanceled)
						<-oldRelease
						if test.oldErr != nil {
							return nil, test.oldErr
						}
						response := bootstrapAddressReply(q, "203.0.113.7")
						response.Answer[0].Header().Ttl = 3600
						return response, nil
					case 2:
						close(freshStarted)
						select {
						case <-freshRelease:
							return bootstrapAddressReply(q, "203.0.113.8"), nil
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					default:
						return nil, errors.New("unexpected bootstrap lookup")
					}
				}})
				query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA)
				startWaiter := func(id uint16) <-chan bootstrapTestResult {
					request := query.Copy()
					request.Id = id
					return exchangeBootstrapAsync(t.Context(), resolver, request)
				}
				before := []<-chan bootstrapTestResult{startWaiter(1), startWaiter(2)}
				<-oldStarted
				synctest.Wait()

				resolver.Reset()
				after := startWaiter(3)
				<-oldCanceled
				<-freshStarted
				close(freshRelease)
				for index, waiter := range append(before, after) {
					result := <-waiter
					checkBootstrapAddress(t, result.response, result.err, "203.0.113.8")
					if result.response.Id != uint16(index+1) {
						t.Errorf("waiter %d got query ID %d", index+1, result.response.Id)
					}
				}
				record := resolver.cache[query.Question[0]]
				freshTTL := record.refresh
				releaseOld()
				resolver.lookups.Wait()
				if record.refresh != freshTTL || record.err != nil || record.pending != nil {
					t.Fatalf("stale completion changed refresh %v to %v, error %v, pending %v", freshTTL, record.refresh, record.err, record.pending)
				}
				response, err := resolver.Exchange(t.Context(), query)
				checkBootstrapAddress(t, response, err, "203.0.113.8")
				if calls.Load() != 2 {
					t.Fatalf("got %d upstream lookups, want 2", calls.Load())
				}
			})
		})
	}
}

func TestBootstrapResetDiscardsCompletedColdError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		finishOld := make(chan struct{})
		oldErr := errors.New("old network failed")
		var calls atomic.Int32
		resolver := testBootstrapDNS(t, &testDoHTransport{tag: "primary", exchange: func(ctx context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
			if calls.Add(1) == 1 {
				select {
				case <-finishOld:
					return nil, oldErr
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return bootstrapAddressReply(q, "203.0.113.8"), nil
		}})
		waiterPaused, resumeWaiter := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(resumeWaiter) })
		defer resume()
		// Pause the caller after it has captured the old pending lookup.
		ctx := bootstrapColdWaitContext{Context: t.Context(), beforeWait: sync.OnceFunc(func() {
			close(waiterPaused)
			<-resumeWaiter
		})}
		query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA)
		waiter := exchangeBootstrapAsync(ctx, resolver, query)
		<-waiterPaused
		resolver.mu.Lock()
		record := resolver.cache[query.Question[0]]
		old := record.pending
		resolver.mu.Unlock()
		if old == nil {
			t.Fatal("waiter did not start a cold lookup")
		}

		close(finishOld)
		resolver.lookups.Wait()
		if record.pending != nil || old.completed.IsZero() || !errors.Is(old.err, oldErr) {
			t.Fatal("old lookup did not detach after completing with an error")
		}
		resolver.Reset()
		response, err := resolver.Exchange(t.Context(), query)
		checkBootstrapAddress(t, response, err, "203.0.113.8")
		resume()
		result := <-waiter
		checkBootstrapAddress(t, result.response, result.err, "203.0.113.8")
		if calls.Load() != 2 {
			t.Fatalf("got %d upstream lookups, want 2", calls.Load())
		}
	})
}

type bootstrapColdWaitContext struct {
	context.Context
	beforeWait func()
}

func (c bootstrapColdWaitContext) Done() <-chan struct{} {
	c.beforeWait()
	return c.Context.Done()
}

func TestBootstrapScopeWaitsForResetGenerations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const generations = 4
		var release [generations]chan struct{}
		var finish [generations]func()
		for index := range release {
			release[index] = make(chan struct{})
			finish[index] = sync.OnceFunc(func() { close(release[index]) })
			defer finish[index]()
		}
		started, canceled := make(chan int, generations), make(chan int, generations)
		var calls atomic.Int32
		upstream := &testDoHTransport{tag: "primary", exchange: func(ctx context.Context, _ *mDNS.Msg) (*mDNS.Msg, error) {
			index := int(calls.Add(1)) - 1
			if index >= generations {
				return nil, errors.New("unexpected bootstrap lookup")
			}
			started <- index
			<-ctx.Done()
			canceled <- index
			<-release[index]
			return nil, ctx.Err()
		}}
		resolver := testBootstrapDNS(t, upstream)
		resolver.manager = testBootstrapManager{transports: map[string]adapter.DNSTransport{upstream.tag: upstream}}
		scope := adapter.NewScope(t.Context(), log.NewNOPFactory().NewLogger("bootstrap-test"))
		t.Cleanup(func() { _ = scope.Close() })
		if err := resolver.Start(adapter.StartStateStart, scope); err != nil {
			t.Fatal(err)
		}
		query := new(mDNS.Msg).SetQuestion(bootstrapTestHost, mDNS.TypeA)
		waiter := exchangeBootstrapAsync(t.Context(), resolver, query)
		for index := range generations {
			if got := <-started; got != index {
				t.Fatalf("started lookup %d, want %d", got, index)
			}
			if index < generations-1 {
				resolver.Reset()
				if got := <-canceled; got != index {
					t.Fatalf("reset canceled lookup %d, want %d", got, index)
				}
			}
		}

		closed := make(chan error, 1)
		go func() { closed <- scope.Close() }()
		if got := <-canceled; got != generations-1 {
			t.Fatalf("scope canceled lookup %d, want %d", got, generations-1)
		}
		for index := 1; index < generations; index++ {
			finish[index]()
		}
		if got := <-waiter; !errors.Is(got.err, context.Canceled) {
			t.Fatalf("cold waiter returned %v, want scope cancellation", got.err)
		}
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("scope closed while the oldest lookup was still running")
		default:
		}
		finish[0]()
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.Exchange(t.Context(), query); err == nil || calls.Load() != generations {
			t.Fatalf("stopped resolver returned %v after %d lookups", err, calls.Load())
		}
	})
}

type bootstrapTestResult struct {
	response *mDNS.Msg
	err      error
}

func exchangeBootstrapAsync(ctx context.Context, resolver *bootstrapDNS, query *mDNS.Msg) <-chan bootstrapTestResult {
	results := make(chan bootstrapTestResult, 1)
	resolver.ExchangeAsync(ctx, query, func(response *mDNS.Msg, err error) {
		results <- bootstrapTestResult{response, err}
	})
	return results
}

func testBootstrapDNS(t *testing.T, upstreams ...adapter.DNSTransport) *bootstrapDNS {
	t.Helper()
	tags := make([]string, 0, len(upstreams))
	for _, upstream := range upstreams {
		tags = append(tags, upstream.Tag())
	}
	transport, err := newBootstrapDNS(t.Context(), nil, "bootstrap", bootstrapDNSOptions{
		Hosts: []string{bootstrapTestHost}, Upstreams: tags,
	})
	if err != nil {
		t.Fatal(err)
	}
	resolver := transport.(*bootstrapDNS)
	resolver.ctx, resolver.upstreams = t.Context(), upstreams
	t.Cleanup(resolver.lookups.Wait)
	return resolver
}

func bootstrapAddressReply(query *mDNS.Msg, address string) *mDNS.Msg {
	response := new(mDNS.Msg).SetReply(query)
	header := mDNS.RR_Header{Name: query.Question[0].Name, Class: mDNS.ClassINET, Ttl: 60}
	switch query.Question[0].Qtype {
	case mDNS.TypeA:
		header.Rrtype = mDNS.TypeA
		response.Answer = []mDNS.RR{&mDNS.A{Hdr: header, A: net.ParseIP(address).To4()}}
	case mDNS.TypeAAAA:
		header.Rrtype = mDNS.TypeAAAA
		response.Answer = []mDNS.RR{&mDNS.AAAA{Hdr: header, AAAA: net.ParseIP(address).To16()}}
	default:
		panic("unsupported bootstrap address query")
	}
	return response
}

func checkBootstrapAddress(t *testing.T, response *mDNS.Msg, err error, want string) {
	t.Helper()
	if err != nil || response == nil {
		t.Fatalf("wanted %s, got response %v, error %v", want, response, err)
	}
	addresses := adapter.DNSResponseAddresses(response)
	if len(addresses) != 1 || addresses[0] != netip.MustParseAddr(want) {
		t.Fatalf("wanted %s, got addresses %v", want, addresses)
	}
}

type testDoHTransport struct {
	adapter.DNSTransport
	tag      string
	detour   string
	exchange func(context.Context, *mDNS.Msg) (*mDNS.Msg, error)
}

func (t *testDoHTransport) Tag() string { return t.tag }

func (t *testDoHTransport) Type() string { return "https" }

func (t *testDoHTransport) Dependencies() []string { return nil }

func (t *testDoHTransport) References() []string {
	if t.detour != "" {
		return []string{t.detour}
	}
	return nil
}

func (t *testDoHTransport) Exchange(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
	return t.exchange(ctx, query)
}

type testBootstrapManager struct {
	adapter.DNSTransportManager
	transports map[string]adapter.DNSTransport
}

func (m testBootstrapManager) Transport(tag string) (adapter.DNSTransport, bool) {
	transport, ok := m.transports[tag]
	return transport, ok
}

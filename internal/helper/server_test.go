// SPDX-License-Identifier: GPL-3.0-or-later

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pipe/internal/clientctl"
)

type guardedSessionFixture struct {
	*fakeSession
	status   clientctl.Status
	stops    int
	ready    func() error
	startErr error
}

func (s *guardedSessionFixture) Status() clientctl.Status { return s.status }

func (s *guardedSessionFixture) StartWithReady(_ clientctl.Options, ready func() error) error {
	if s.startErr != nil {
		return s.startErr
	}
	if err := ready(); err != nil {
		s.pauseCapture()
		return err
	}
	s.ready = ready
	return nil
}

func (s *guardedSessionFixture) ApplyWithReady(opts clientctl.Options, ready func() error) error {
	return s.StartWithReady(opts, ready)
}

func (s *guardedSessionFixture) SetMode(string) error {
	s.pauseCapture()
	return errors.New("fixture rebuild failed")
}

func (s *guardedSessionFixture) pauseCapture() {
	s.status = clientctl.Status{State: clientctl.StateError, Guarded: true}
}

func (s *guardedSessionFixture) Stop() error {
	s.stops++
	s.status = clientctl.Status{State: clientctl.StateOff}
	return nil
}

func TestGuardedHelperKeepsLeaseAndDNS(t *testing.T) {
	for _, method := range []string{"start", "apply", "setMode"} {
		t.Run(method, func(t *testing.T) {
			session := &guardedSessionFixture{fakeSession: &fakeSession{}, status: clientctl.Status{State: clientctl.StateOn}}
			dns := &fakeSystemDNS{onSet: func() error { return errors.New("fixture DNS setup failed") }}
			s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
			s.dnsTUN.Store(true)
			s.armLease()
			defer s.disarmLease()
			wire, err := EncodeOptions(testOptions(t))
			if err != nil {
				t.Fatal(err)
			}
			params, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			var wantDNS []string
			if method == "setMode" {
				params = []byte(`{"mode":"global"}`)
			} else {
				wantDNS = []string{"set"}
			}
			if _, message := s.dispatch(t.Context(), Request{Method: method, Params: params}); message == "" {
				t.Fatal("guarded failure was reported as success")
			}
			s.sessionStopped() // A stale stop callback must also respect the guard.
			if !session.Status().Guarded || !s.active || !s.dnsTUN.Load() || session.stops != 0 || !slices.Equal(dns.recorded(), wantDNS) {
				t.Fatalf("guard lost its lease or DNS protection: active=%t, DNS=%v, stops=%d", s.active, dns.recorded(), session.stops)
			}
			if method == "apply" {
				s.expire(s.gen)
			} else if _, message := s.dispatch(t.Context(), Request{Method: "stop"}); message != "" {
				t.Fatal(message)
			}
			if session.Status().Guarded || s.active || s.dnsTUN.Load() || session.stops != 1 || !slices.Equal(dns.recorded(), append(wantDNS, "restore")) {
				t.Fatalf("lease cleanup did not release guard and DNS: %v", dns.recorded())
			}
		})
	}
}

func TestFailedDNSOnUnchangedApplyKeepsHelperActive(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	dns := &fakeSystemDNS{}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	wire, err := EncodeOptions(testOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, message := s.dispatch(t.Context(), Request{Method: "start", Params: params}); message != "" {
		t.Fatal(message)
	}
	dns.onSet = func() error { return errors.New("fixture reapply failed") }
	if _, message := s.dispatch(t.Context(), Request{Method: "apply", Params: params}); message != "Could not set system DNS: fixture reapply failed" {
		t.Fatalf("unchanged apply returned %q", message)
	}
	if !s.active || !s.dnsTUN.Load() || !session.running() || session.stops != 0 || !slices.Equal(dns.recorded(), []string{"set", "set"}) {
		t.Fatalf("unchanged apply dropped protection: lease=%t, stops=%d, DNS=%v", s.active, session.stops, dns.recorded())
	}
	dns.onSet = nil
	if err := session.ready(); err != nil {
		t.Fatalf("failed apply invalidated the previous readiness callback: %v", err)
	}
}

type retainedReadySession struct {
	*fakeSession
	ready        func() error
	beforeStatus func()
	beforeStop   func()
}

func (s *retainedReadySession) StartWithReady(opts clientctl.Options, ready func() error) error {
	if err := s.fakeSession.StartWithReady(opts, ready); err != nil {
		return err
	}
	s.ready = ready
	return nil
}

func (s *retainedReadySession) Status() clientctl.Status {
	if s.beforeStatus != nil {
		s.beforeStatus()
	}
	return s.fakeSession.Status()
}

func (s *retainedReadySession) Stop() error {
	if s.beforeStop != nil {
		s.beforeStop()
	}
	return s.fakeSession.Stop()
}

func helperStartRequest(t *testing.T) Request {
	t.Helper()
	wire, err := EncodeOptions(testOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return Request{Method: "start", Params: params}
}

func TestRetainedReadyFailureDoesNotChangeStartResponse(t *testing.T) {
	for _, test := range []struct {
		name            string
		waitForCallback bool
	}{
		{"before reply", true},
		{"overlapping reply", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			backgroundFailure := errors.New("background DNS failed")
			dns := &fakeSystemDNS{}
			dns.onSet = func() error {
				if len(dns.recorded()) == 1 {
					return nil
				}
				return backgroundFailure
			}
			session := &retainedReadySession{fakeSession: &fakeSession{}}
			backgroundDone := make(chan struct{})
			backgroundResult := make(chan error, 1)
			session.beforeStatus = func() {
				go func() {
					defer close(backgroundDone)
					backgroundResult <- session.ready()
				}()
				if test.waitForCallback {
					select {
					case <-backgroundDone:
					case <-time.After(5 * time.Second):
						t.Fatal("retained readiness callback did not finish")
					}
				}
			}
			s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
			defer s.disarmLease()
			_, message := s.dispatch(t.Context(), helperStartRequest(t))
			if message != "" {
				t.Fatalf("start returned the background failure: %q", message)
			}
			select {
			case err := <-backgroundResult:
				var de *dnsError
				if !errors.As(err, &de) || !errors.Is(err, backgroundFailure) {
					t.Fatalf("background callback returned %v, want wrapped %v", err, backgroundFailure)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("retained readiness callback did not finish")
			}
		})
	}
}

type contextDNSFixture struct {
	*fakeSystemDNS
	onSetContext func(context.Context) error
}

func (d *contextDNSFixture) SetContext(ctx context.Context) error {
	_ = d.call("setContext")
	if d.onSetContext != nil {
		return d.onSetContext(ctx)
	}
	return nil
}

func TestHelperTeardownCancelsBackgroundDNS(t *testing.T) {
	for _, method := range []string{"stop", "expire", "shutdown"} {
		t.Run(method, func(t *testing.T) {
			session := &retainedReadySession{fakeSession: &fakeSession{}}
			dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
			s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
			defer s.disarmLease()
			if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "" {
				t.Fatal(message)
			}
			s.lmu.Lock()
			gen := s.gen
			s.lmu.Unlock()
			entered := make(chan context.Context, 1)
			release := make(chan struct{})
			defer close(release)
			dns.onSetContext = func(ctx context.Context) error {
				entered <- ctx
				select {
				case <-ctx.Done():
					// A command can finish as teardown cancels its context.
					return nil
				case <-release:
					return context.Canceled
				}
			}
			backgroundDone := make(chan struct{})
			backgroundResult := make(chan error, 1)
			go func() {
				defer close(backgroundDone)
				backgroundResult <- session.ready()
			}()
			var dnsCtx context.Context
			select {
			case dnsCtx = <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("background callback did not enter SetContext")
			}

			var ctxErrAtStop error
			session.beforeStop = func() {
				ctxErrAtStop = dnsCtx.Err()
				<-backgroundDone
			}
			stopped := make(chan string, 1)
			go func() {
				switch method {
				case "expire":
					s.expire(gen)
					stopped <- ""
				case "shutdown":
					s.shutdown()
					stopped <- ""
				default:
					_, message := s.dispatch(t.Context(), Request{Method: "stop"})
					stopped <- message
				}
			}()
			select {
			case message := <-stopped:
				if message != "" {
					t.Fatal(message)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s waited for uncanceled DNS", method)
			}
			if ctxErrAtStop != context.Canceled {
				t.Fatalf("DNS context at Session.Stop was %v, want context.Canceled", ctxErrAtStop)
			}
			if err := <-backgroundResult; !errors.Is(err, context.Canceled) {
				t.Fatalf("background callback returned %v, want context.Canceled", err)
			}

			dns.onSetContext = nil
			if err := session.ready(); !errors.Is(err, context.Canceled) {
				t.Fatalf("stale callback returned %v, want context.Canceled", err)
			}
			wantCalls := []string{"setContext", "setContext", "restore"}
			if got := dns.recorded(); !slices.Equal(got, wantCalls) || s.dnsTUN.Load() || session.stopCount() != 1 {
				t.Fatalf("%s left DNS or the session active: calls=%v, dnsTUN=%v, stops=%d", method, got, s.dnsTUN.Load(), session.stopCount())
			}
		})
	}
}

func awaitHelperResult[T any](t *testing.T, result <-chan T, operation string) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", operation)
		var zero T
		return zero
	}
}

func TestHelperLeaseExpiryCancelsForegroundApply(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour, LastHold: time.Hour}, holds: 1}
	defer s.disarmLease()
	req := helperStartRequest(t)
	if _, message := s.dispatch(t.Context(), req); message != "" {
		t.Fatal(message)
	}

	// Model the last holder disconnecting and deliver the timer callback
	// after the foreground apply has reached DNS.
	s.lmu.Lock()
	s.holds--
	s.schedule(s.opts.LastHold)
	gen := s.gen
	s.timer.Stop()
	s.lmu.Unlock()
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	dns.onSetContext = func(ctx context.Context) error {
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return context.Canceled
		}
	}
	req.Method = "apply"
	applied := make(chan string, 1)
	go func() {
		_, message := s.dispatch(t.Context(), req)
		applied <- message
	}()
	awaitHelperResult(t, entered, "foreground SetContext")

	expired := make(chan struct{})
	go func() {
		defer close(expired)
		s.expire(gen)
	}()
	if message := awaitHelperResult(t, applied, "canceled apply"); message != "Could not set system DNS: context canceled" {
		t.Fatalf("apply returned %q after lease expiry", message)
	}
	awaitHelperResult(t, expired, "lease expiry")
	want := []string{"setContext", "setContext", "restore"}
	s.lmu.Lock()
	active := s.active
	s.lmu.Unlock()
	if active || session.running() || s.dnsTUN.Load() || !slices.Equal(dns.recorded(), want) {
		t.Fatalf("lease expiry left an active lease, session or DNS override: active=%t DNS=%v", active, dns.recorded())
	}
}

func TestHelperRenewedHoldKeepsDNSReadiness(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	var setterCtx context.Context
	dns := &contextDNSFixture{
		fakeSystemDNS: &fakeSystemDNS{},
		onSetContext: func(ctx context.Context) error {
			setterCtx = ctx
			return ctx.Err()
		},
	}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "" {
		t.Fatal(message)
	}
	oldCtx := setterCtx
	s.lmu.Lock()
	gen := s.gen
	s.lmu.Unlock()

	s.ctl.Lock()
	unlock := sync.OnceFunc(s.ctl.Unlock)
	defer unlock()
	expired := make(chan struct{})
	go func() {
		defer close(expired)
		s.expire(gen)
	}()
	awaitHelperResult(t, oldCtx.Done(), "expiry to cancel the old DNS context")

	// Renew the lease as hold does while expiry waits for ctl.
	s.lmu.Lock()
	s.holds++
	s.gen++
	s.timer.Stop()
	s.lmu.Unlock()
	unlock()
	awaitHelperResult(t, expired, "expiry to observe the renewed hold")

	s.lmu.Lock()
	active := s.active
	s.lmu.Unlock()
	if !active || !session.running() || !s.dnsTUN.Load() {
		t.Fatal("expiry shut down the session after the hold renewed")
	}
	if err := session.ready(); err != nil {
		t.Fatalf("retained readiness failed after the hold renewed: %v", err)
	}
	if setterCtx == oldCtx || setterCtx.Err() != nil {
		t.Fatal("retained readiness did not use a fresh DNS context")
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"setContext", "setContext"}) {
		t.Fatalf("unexpected DNS calls after lease renewal: %v", got)
	}
}

func TestHelperStaleReadyCannotCancelNewStart(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	req := helperStartRequest(t)
	if _, message := s.dispatch(t.Context(), req); message != "" {
		t.Fatal(message)
	}
	staleReady := session.ready
	entered := make(chan context.Context, 2)
	release := make(chan struct{})
	finishSet := sync.OnceFunc(func() { close(release) })
	defer finishSet()
	dns.onSetContext = func(ctx context.Context) error {
		entered <- ctx
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	}
	started := make(chan string, 1)
	go func() {
		_, message := s.dispatch(t.Context(), req)
		started <- message
	}()
	foreground := awaitHelperResult(t, entered, "new start's SetContext")

	staleResult := make(chan error, 1)
	go func() { staleResult <- staleReady() }()
	if stale := awaitHelperResult(t, entered, "stale callback's SetContext"); stale != foreground {
		t.Fatal("stale readiness and the foreground start used different DNS contexts")
	}
	if err := foreground.Err(); err != nil {
		t.Fatalf("stale readiness canceled the foreground start: %v", err)
	}
	finishSet()
	if err := awaitHelperResult(t, staleResult, "stale readiness callback"); err != nil {
		t.Fatal(err)
	}
	if message := awaitHelperResult(t, started, "new start"); message != "" {
		t.Fatal(message)
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"setContext", "setContext", "setContext"}) {
		t.Fatalf("unexpected DNS calls: %v", got)
	}
}

func TestHelperFailedSupersedingStartKeepsGuardedReadiness(t *testing.T) {
	session := &guardedSessionFixture{fakeSession: &fakeSession{}, status: clientctl.Status{State: clientctl.StateOn}}
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	req := helperStartRequest(t)
	if _, message := s.dispatch(t.Context(), req); message != "" {
		t.Fatal(message)
	}
	recoveryReady := session.ready
	session.pauseCapture()
	before := s.currentDNSEpoch()

	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	defer close(release)
	dns.onSetContext = func(ctx context.Context) error {
		entered <- ctx
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return context.Canceled
		}
	}
	inFlight := make(chan error, 1)
	go func() { inFlight <- recoveryReady() }()
	oldCtx := awaitHelperResult(t, entered, "in-flight guarded retry")

	session.startErr = errors.New("replacement start failed")
	if _, message := s.dispatch(t.Context(), req); message != session.startErr.Error() {
		t.Fatalf("superseding start returned %q, want %q", message, session.startErr)
	}
	if err := awaitHelperResult(t, inFlight, "canceled guarded retry"); !errors.Is(err, context.Canceled) || oldCtx.Err() != context.Canceled {
		t.Fatalf("superseding start left the old setter active: callback=%v context=%v", err, oldCtx.Err())
	}
	if got := s.currentDNSEpoch(); got != before {
		t.Fatalf("superseding start advanced the DNS epoch from %d to %d", before, got)
	}
	if !session.Status().Guarded {
		t.Fatal("failed superseding start released the guard")
	}

	var recoveryCtx context.Context
	dns.onSetContext = func(ctx context.Context) error {
		recoveryCtx = ctx
		return ctx.Err()
	}
	if err := recoveryReady(); err != nil {
		t.Fatalf("the original readiness callback failed during recovery: %v", err)
	}
	if recoveryCtx == nil || recoveryCtx == oldCtx || recoveryCtx.Err() != nil {
		t.Fatal("guarded recovery did not use a fresh DNS context")
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"setContext", "setContext", "setContext"}) {
		t.Fatalf("unexpected DNS calls during guarded recovery: %v", got)
	}
}

func TestHelperStopWaitsForLegacyDNSSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session := &retainedReadySession{fakeSession: &fakeSession{}}
		dns := &fakeSystemDNS{}
		s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
		defer s.disarmLease()
		if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "" {
			t.Fatal(message)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		finishSet := sync.OnceFunc(func() { close(release) })
		defer finishSet()
		dns.onSet = func() error {
			close(entered)
			<-release
			return dns.call("set completed")
		}
		restored := make(chan struct{})
		dns.onRestore = func() { close(restored) }
		background := make(chan error, 1)
		go func() { background <- session.ready() }()
		<-entered

		stopped := make(chan string, 1)
		go func() {
			_, message := s.dispatch(t.Context(), Request{Method: "stop"})
			stopped <- message
		}()
		synctest.Wait()
		select {
		case <-restored:
			t.Fatal("DNS was restored while Set was still running")
		default:
		}
		finishSet()
		if message := <-stopped; message != "" {
			t.Fatal(message)
		}
		if err := <-background; !errors.Is(err, context.Canceled) {
			t.Fatalf("background readiness returned %v, want context.Canceled", err)
		}
		want := []string{"set", "set", "set completed", "restore"}
		if got := dns.recorded(); !slices.Equal(got, want) || s.dnsTUN.Load() {
			t.Fatalf("DNS restoration did not follow the legacy setter: %v", got)
		}
	})
}

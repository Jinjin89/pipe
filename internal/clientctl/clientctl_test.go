// SPDX-License-Identifier: GPL-3.0-or-later

package clientctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/log"

	"pipe/internal/config"
	"pipe/internal/engine"
	"pipe/internal/failover"
	"pipe/internal/link"
	"pipe/internal/logring"
	"pipe/internal/sysdns"
)

type fakeEngine struct {
	mu            sync.Mutex
	options       engine.Options
	beforeStart   func()
	startErr      error
	closeErr      error
	selectErr     error
	started       atomic.Bool
	closed        atomic.Bool
	closeCalls    atomic.Int32
	selected      []string
	relayStates   map[string]string
	viaRelay      map[string]bool
	uplink        string
	probeBudget   chan time.Duration
	latency       map[string]time.Duration
	failTier      map[string]bool
	block         bool // ProbeLatency waits for ctx
	inProbe       atomic.Int32
	resets        func()
	resetForSleep func(time.Duration) bool
}

func (e *fakeEngine) Start() error {
	if e.beforeStart != nil {
		e.beforeStart()
	}
	e.started.Store(e.startErr == nil)
	return e.startErr
}
func (e *fakeEngine) Close() error {
	e.closeCalls.Add(1)
	e.closed.Store(true)
	return e.closeErr
}
func (e *fakeEngine) SelectTier(t string) error {
	if e.selectErr != nil {
		return e.selectErr
	}
	e.mu.Lock()
	e.selected = append(e.selected, t)
	e.mu.Unlock()
	return nil
}
func (e *fakeEngine) RelayState(tag string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.relayStates[tag]
}
func (e *fakeEngine) DefaultInterface() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.uplink
}

func (e *fakeEngine) ResetNetworkForSleep(slept time.Duration) bool {
	if e.resetForSleep != nil {
		return e.resetForSleep(slept)
	}
	return true
}

func (e *fakeEngine) ProbeLatency(ctx context.Context, tier string, _ bool) (bool, time.Duration, bool, error) {
	if e.probeBudget != nil {
		deadline, _ := ctx.Deadline()
		select {
		case e.probeBudget <- time.Until(deadline):
		default:
		}
	}
	if e.block {
		e.inProbe.Add(1)
		<-ctx.Done()
		if e.closed.Load() {
			panic("probe outlived engine.Close")
		}
		return false, 0, false, ctx.Err()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failTier[tier] {
		return false, 0, e.viaRelay[tier], errors.New("unreachable")
	}
	return false, e.latency[tier], e.viaRelay[tier], nil
}
func (e *fakeEngine) OnNetworkChange(reset func()) func() { e.resets = reset; return func() {} }

type harness struct {
	c       *Controller
	logs    *logring.Ring
	mu      sync.Mutex
	engines []*fakeEngine
	next    func(*fakeEngine)
	err     error
}

func newHarness() *harness {
	h := &harness{logs: logring.New(100)}
	h.c = New(h.logs)
	h.c.ipv6LossConfirm, h.c.ipv6GainStability = 0, 0
	h.c.newSleepDetector = nil
	h.c.trafficNow = time.Now
	h.c.wakeResetDelay = 0
	h.c.dnsReconcileRetryDelay = 5 * time.Millisecond
	h.c.startTUNGuard = func() (io.Closer, error) { return testGuard(func() error { return nil }), nil }
	h.c.newEngine = func(_ context.Context, o engine.Options) (engineAPI, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.err != nil {
			return nil, h.err
		}
		e := &fakeEngine{options: o, latency: map[string]time.Duration{
			"fast": 42 * time.Millisecond, "stealth": 90 * time.Millisecond, "rescue": 200 * time.Millisecond,
		}}
		if h.next != nil {
			h.next(e)
		}
		h.engines = append(h.engines, e)
		return e, nil
	}
	return h
}

func (h *harness) engineCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.engines)
}

func (h *harness) engine(i int) *fakeEngine {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.engines[i]
}

func opts() Options {
	return Options{Profile: link.Profile{Name: "phone", Host: "origin.example", CDN: "cdn.example"}, IPv6: true}
}

func (h *harness) messages() string {
	entries, _ := h.logs.Since(0, 0)
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.Message + "\n")
	}
	return b.String()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestControllerRelayThroughRebuilds(t *testing.T) {
	const host = "relay.example"
	h := newHarness()
	var network atomic.Bool
	h.c.networkIPv6 = network.Load
	h.next = func(e *fakeEngine) { e.relayStates = map[string]string{"stealth": "via"} }
	o := opts()
	o.Relay, o.Tier = host+":8444", failover.Stealth
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	checkRelay := func(index int, port uint16) {
		t.Helper()
		if got := h.engine(index).options.Relay; got.Host != host || got.StealthPort != port {
			t.Fatalf("engine %d relay %+v, want host %q and port %d", index, got, host, port)
		}
		if st := h.c.Status(); st.Relay != host || st.RelayState != "via" {
			t.Fatalf("relay status %+v", st)
		}
	}
	checkRelay(0, 8444)

	network.Store(true)
	h.engine(0).resets()
	waitFor(t, "IPv6 rebuild", func() bool {
		st := h.c.Status()
		return h.engineCount() == 2 && st.IPv6Available != nil && *st.IPv6Available
	})
	checkRelay(1, 8444)

	o.Relay = host + ":8445"
	if err := h.c.Apply(o); err != nil || h.engineCount() != 3 || !h.engine(1).closed.Load() {
		t.Fatalf("relay change did not restart: %v", err)
	}
	checkRelay(2, 8445)
	if err := h.c.SetTier("rescue"); err != nil {
		t.Fatal(err)
	}
	if st := h.c.Status(); st.Tier != "rescue" || st.Relay != host || st.RelayState != "" {
		t.Fatalf("status after selecting an unrelayed tier: %+v", st)
	}

	o.Relay, o.Tier = "", failover.Stealth
	if err := h.c.Apply(o); err != nil || h.engineCount() != 4 {
		t.Fatalf("turning off the relay did not restart: %v", err)
	}
	if st := h.c.Status(); st.Relay != "" || st.RelayState != "" || h.engine(3).options.Relay.Host != "" {
		t.Fatalf("status with relay off: %+v", st)
	}
}

func TestControllerReportsRelayStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const host = "2001:db8::9"
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.settings.SkipConnectProbe = true
		o := opts()
		o.Relay, o.Tier = "["+host+"]:8444", failover.Stealth
		h.next = func(e *fakeEngine) { e.relayStates = map[string]string{"stealth": "pending"} }
		type report struct{ host, state string }
		reports := make(chan report, 1)
		h.c.settings.OnRelayStatus = func(host, state string) {
			select {
			case reports <- report{host, state}:
			default:
			}
		}
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		check := func(want string) {
			t.Helper()
			if st := h.c.Status(); st.Relay != host || st.RelayState != want {
				t.Fatalf("relay status %+v, want %q", st, want)
			}
			select {
			case got := <-reports:
				if got != (report{host, want}) {
					t.Fatalf("reported %+v, want %q", got, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("missing relay status update")
			}
		}
		if body, err := json.Marshal(h.c.Status()); err != nil || !strings.Contains(string(body), `"relayState":"pending"`) {
			t.Fatalf("relay status JSON %s: %v", body, err)
		}
		check("pending")
		e := h.engine(0)
		for _, state := range []string{"via", "direct", "pending"} {
			e.mu.Lock()
			e.relayStates["stealth"] = state
			e.mu.Unlock()
			check(state)
		}
		if err := h.c.SetTier("rescue"); err != nil {
			t.Fatal(err)
		}
		check("")
		if err := h.c.Stop(); err != nil {
			t.Fatal(err)
		}
		if st := h.c.Status(); st.Relay != "" || st.RelayState != "" {
			t.Fatalf("relay status after stop: %+v", st)
		}
	})
}

func TestControllerRelayAddsProbeTime(t *testing.T) {
	for _, tc := range []struct {
		name, relay string
		wantExtra   time.Duration
	}{
		{"no relay", "", 0},
		{"with relay", "relay.example", engine.RelayFallbackDelay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				h.c.settings.SkipConnectProbe = true
				budgets := make(chan time.Duration, 1)
				h.next = func(e *fakeEngine) { e.probeBudget = budgets }
				o := opts()
				o.Relay = tc.relay
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				h.engine(0).options.ObserveTraffic()
				select {
				case got := <-budgets:
					if want := 1800*time.Millisecond + tc.wantExtra; got != want {
						t.Fatalf("probe budget %v, want %v", got, want)
					}
				case <-time.After(time.Second):
					t.Fatal("missing failover probe")
				}
			})
		})
	}
}

func TestStartStopLifecycle(t *testing.T) {
	h := newHarness()
	if st := h.c.Status(); st.State != "off" || st.Routes == nil {
		t.Fatalf("initial %+v", st)
	}
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	st := h.c.Status()
	if st.State != "on" || st.Profile != "phone" || st.Server != "origin.example" || st.Mode != "smart" ||
		st.TierPreference != "auto" || st.Tier != "fast" || !st.RescueAvailable || st.Listen != config.DefaultListen || st.ConnectedSince == nil {
		t.Fatalf("status %+v", st)
	}
	if h.engines[0].options.VPN != nil {
		t.Fatal("desktop engine must not use a VPN platform")
	}
	if h.engines[0].options.LogWriter == nil || h.engines[0].options.CountBytes == nil {
		t.Fatal("log writer and byte counter must be wired")
	}
	waitFor(t, "connect probe", func() bool { st := h.c.Status(); return st.LatencyMs != nil })
	if ms := *h.c.Status().LatencyMs; ms != 42 {
		t.Fatalf("latency %d", ms)
	}
	waitFor(t, "connect log", func() bool { return strings.Contains(h.messages(), "Connected to phone via Fast (42 ms)") })
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
	st = h.c.Status()
	if st.State != "off" || st.Tier != "" || st.ConnectedSince != nil || !h.engines[0].closed.Load() {
		t.Fatalf("after stop %+v", st)
	}
	if !strings.Contains(h.messages(), "Disconnected") {
		t.Fatal("missing Disconnected event")
	}
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestWatchIPv6ReportsChangesAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		h := newHarness()
		var available atomic.Bool
		h.c.networkIPv6 = available.Load
		h.c.ipv6Every = time.Second
		s := &session{ctx: ctx}
		h.c.current, h.c.owner = s, s
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.c.watchIPv6(s)
		}()
		synctest.Wait()
		for _, want := range []bool{true, false} {
			available.Store(want)
			time.Sleep(h.c.ipv6Every)
			synctest.Wait()
			if got := h.c.Status().IPv6Available; got == nil || *got != want {
				t.Fatalf("status IPv6 availability = %v, want %t", got, want)
			}
		}
		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("watcher did not stop with its context")
		}
	})
}

type queuedSleepDetector struct {
	wakes  <-chan time.Duration
	primed bool
}

func (*queuedSleepDetector) Supported() bool { return true }

func (d *queuedSleepDetector) Check() (time.Duration, bool) {
	var slept time.Duration
	select {
	case slept = <-d.wakes:
	default:
	}
	if !d.primed {
		d.primed = true
		return 0, false
	}
	return slept, slept > 0
}

func injectWake(c *Controller) chan<- time.Duration {
	wakes := make(chan time.Duration, 1)
	c.newSleepDetector = func() sleepDetector { return &queuedSleepDetector{wakes: wakes} }
	return wakes
}

func TestWatchWakeRefreshesAutoAndManualSessions(t *testing.T) {
	for _, tier := range []failover.Tier{failover.Auto, failover.Stealth} {
		t.Run(string(tier), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				wakes := injectWake(h.c)
				h.c.settings.SkipConnectProbe = true
				var sleepOffset atomic.Int64
				h.c.trafficNow = func() time.Time { return time.Now().Add(time.Duration(sleepOffset.Load())) }
				var available atomic.Bool
				h.c.networkIPv6 = available.Load
				probes := make(chan time.Duration, 4)
				var resets atomic.Int32
				h.next = func(e *fakeEngine) {
					e.uplink = "uplink0"
					e.resetForSleep = func(slept time.Duration) bool {
						if slept != time.Hour {
							t.Errorf("reset after %s of sleep, want %s", slept, time.Hour)
						}
						resets.Add(1)
						return true
					}
					e.probeBudget = probes
				}
				o := opts()
				o.Tier, o.IPv6 = tier, false
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				if tier == failover.Auto {
					h.engine(0).options.ObserveTraffic()
					synctest.Wait()
					if len(probes) != 1 {
						t.Fatalf("initial traffic sent %d probes, want 1", len(probes))
					}
					<-probes
				}
				synctest.Wait()
				sleepOffset.Store(int64(time.Hour))
				// A route notification can arrive before the next wake poll.
				h.engine(0).resets()
				synctest.Wait()
				if len(probes) != 0 {
					t.Fatal("route change before the wake poll probed an idle session")
				}
				available.Store(true)
				wakes <- time.Hour
				time.Sleep(h.c.wakeEvery)
				synctest.Wait()
				if st := h.c.Status(); resets.Load() != 1 || st.IPv6Available == nil || !*st.IPv6Available || h.engineCount() != 1 {
					t.Fatalf("wake: resets = %d, engines = %d, status = %+v", resets.Load(), h.engineCount(), st)
				}
				if !strings.Contains(h.messages(), "System woke after 1h0m0s; refreshing network connections") {
					t.Fatal("missing wake event")
				}
				if len(probes) != 0 {
					t.Fatal("wake treated pre-sleep traffic as recent")
				}
				if tier == failover.Auto {
					h.engine(0).options.ObserveTraffic()
					synctest.Wait()
					if len(probes) != 1 {
						t.Fatalf("first post-wake traffic sent %d probes, want 1", len(probes))
					}
				}
			})
		})
	}
}

func TestWatchWakeCoalescesNativeReset(t *testing.T) {
	for _, tc := range []struct {
		name       string
		didReset   bool
		wantProbes int
	}{
		{"synthetic reset", true, 3},
		{"native reset already ran", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				wakes := injectWake(h.c)
				h.c.settings.SkipConnectProbe = true
				h.c.networkIPv6 = func() bool { return false }
				var sleepOffset atomic.Int64
				h.c.trafficNow = func() time.Time { return time.Now().Add(time.Duration(sleepOffset.Load())) }
				probes := make(chan time.Duration, 8)
				var resetChecks atomic.Int32
				h.next = func(e *fakeEngine) {
					e.uplink = "en0"
					e.probeBudget = probes
					e.resetForSleep = func(time.Duration) bool {
						resetChecks.Add(1)
						return tc.didReset
					}
				}
				if err := h.c.Start(opts()); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				instance := h.engine(0)
				instance.options.ObserveTraffic()
				synctest.Wait()
				if len(probes) != 1 {
					t.Fatalf("first traffic sent %d probes, want 1", len(probes))
				}
				<-probes
				sleepOffset.Store(int64(time.Hour))
				instance.options.ObserveTraffic() // Traffic can resume before the wake poll.
				if !tc.didReset {
					instance.resets()
					synctest.Wait()
					if len(probes) != 3 {
						t.Fatalf("native reset sent %d probes, want 3", len(probes))
					}
					for range 3 {
						<-probes
					}
				}
				wakes <- time.Hour
				time.Sleep(h.c.wakeEvery)
				synctest.Wait()
				if resetChecks.Load() != 1 || len(probes) != tc.wantProbes {
					t.Fatalf("wake checked the engine %d times and sent %d probes, want 1 check and %d probes", resetChecks.Load(), len(probes), tc.wantProbes)
				}
			})
		})
	}
}

func TestWatchWakeDetectsSleepBeforeFirstPoll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		wakes := injectWake(h.c)
		h.c.hostHasIPv4Default = nil
		h.c.networkIPv6 = func() bool { return false }
		reset := make(chan time.Duration, 1)
		h.next = func(e *fakeEngine) {
			e.resetForSleep = func(slept time.Duration) bool {
				reset <- slept
				return true
			}
		}
		if err := h.c.Start(opts()); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		wakes <- time.Minute
		synctest.Wait()
		time.Sleep(h.c.wakeEvery)
		synctest.Wait()
		select {
		case slept := <-reset:
			if slept != time.Minute {
				t.Fatalf("reported %s of sleep, want %s", slept, time.Minute)
			}
		default:
			t.Fatal("first poll missed the sleep immediately after Start")
		}
	})
}

func TestWatchWakeLetsNativeResetSettle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		wakes := injectWake(h.c)
		h.c.wakeResetDelay = 1200 * time.Millisecond
		h.c.networkIPv6 = func() bool { return false }
		var nativeReset atomic.Bool
		var syntheticResets atomic.Int32
		checks := make(chan time.Duration, 1)
		h.next = func(e *fakeEngine) {
			e.uplink = "en0"
			e.resetForSleep = func(slept time.Duration) bool {
				checks <- slept
				if nativeReset.Load() {
					return false
				}
				syntheticResets.Add(1)
				return true
			}
		}
		if err := h.c.Start(opts()); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		wakes <- time.Minute
		time.Sleep(h.c.wakeEvery + time.Second)
		synctest.Wait()
		if len(checks) != 0 {
			t.Fatal("checked for a synthetic reset before the native debounce settled")
		}
		nativeReset.Store(true)
		h.engine(0).resets()
		time.Sleep(h.c.wakeResetDelay - time.Second)
		synctest.Wait()
		select {
		case slept := <-checks:
			if slept != time.Minute+h.c.wakeResetDelay || syntheticResets.Load() != 0 {
				t.Fatalf("wake reset window = %s, synthetic resets = %d", slept, syntheticResets.Load())
			}
		default:
			t.Fatal("wake did not check for a reset after the settle delay")
		}
	})
}

func TestWakeAndNetworkChangeReconcileDNSWithoutRebuild(t *testing.T) {
	for _, tc := range []struct {
		name           string
		tun            bool
		withReady      bool
		wake           bool
		failedAttempts int32
		wantReady      int32
	}{
		{"wake", true, true, true, 0, 2},
		{"native change", true, true, false, 0, 2},
		{"transient failure", true, true, false, 2, 4},
		{"proxy", false, true, false, 0, 1},
		{"no readiness callback", true, false, true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				wakes := injectWake(h.c)
				h.c.networkIPv6 = func() bool { return true }
				h.next = func(e *fakeEngine) { e.uplink = "en0" }
				var readyCalls, guardStarts atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					guardStarts.Add(1)
					return testGuard(func() error { return nil }), nil
				}
				var ready func() error
				if tc.withReady {
					ready = func() error {
						if calls := readyCalls.Add(1); calls > 1 && calls <= 1+tc.failedAttempts {
							return errors.New("DNS service changed while arming")
						}
						return nil
					}
				}
				o := opts()
				o.TUN = tc.tun
				if err := h.c.StartWithReady(o, ready); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				if tc.wake {
					wakes <- time.Minute
					time.Sleep(h.c.wakeEvery)
				} else {
					h.engine(0).resets()
				}
				synctest.Wait()
				for retry := range tc.failedAttempts {
					if st := h.c.Status(); readyCalls.Load() != 2+retry || st.State != StateOn || st.Guarded {
						t.Fatalf("before retry %d: readiness calls = %d, status = %+v", retry+1, readyCalls.Load(), st)
					}
					time.Sleep(h.c.dnsReconcileRetryDelay)
					synctest.Wait()
				}
				if st := h.c.Status(); readyCalls.Load() != tc.wantReady || h.engineCount() != 1 || guardStarts.Load() != 0 || st.Guarded || st.State != StateOn {
					t.Fatalf("readiness calls = %d, engines = %d, status = %+v", readyCalls.Load(), h.engineCount(), st)
				}
				if warnings := strings.Count(h.messages(), "Could not update system DNS after network change: DNS service changed while arming"); warnings != int(tc.failedAttempts) {
					t.Fatalf("DNS warnings = %d, want %d", warnings, tc.failedAttempts)
				}
			})
		})
	}
}

func TestDNSReconcileFailureEntersGuardedRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.guardedRetrySchedule = []time.Duration{time.Second, time.Second}
		var readyCalls, guardCloses atomic.Int32
		var dnsUnavailable atomic.Bool
		h.c.startTUNGuard = func() (io.Closer, error) {
			if h.engine(0).closed.Load() {
				t.Error("DNS reconciliation closed live capture before installing the guard")
			}
			return testGuard(func() error { guardCloses.Add(1); return nil }), nil
		}
		o := opts()
		o.TUN, o.Tier = true, failover.Stealth
		if err := h.c.StartWithReady(o, func() error {
			if readyCalls.Add(1) > 4 && !h.c.Status().Guarded {
				t.Error("guarded retry checked readiness without protection")
			}
			if dnsUnavailable.Load() {
				return errors.New("could not arm the new DNS service")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		since := *h.c.Status().ConnectedSince
		dnsUnavailable.Store(true)
		h.engine(0).resets()
		synctest.Wait()
		time.Sleep(2 * h.c.dnsReconcileRetryDelay)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 4 || h.engineCount() != 1 || h.engine(0).closeCalls.Load() != 1 ||
			st.State != StateError || !st.Guarded || !st.TUNIPv6 || st.ConnectedSince != nil || guardCloses.Load() != 0 ||
			!strings.Contains(st.LastError, "Network traffic is paused") {
			t.Fatalf("persistent DNS failure: readiness calls = %d, guard closes = %d, status = %+v", readyCalls.Load(), guardCloses.Load(), st)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 5 || guardCloses.Load() != 0 || !st.Guarded || st.State != StateError {
			t.Fatalf("failed guarded retry: readiness calls = %d, guard closes = %d, status = %+v", readyCalls.Load(), guardCloses.Load(), st)
		}
		dnsUnavailable.Store(false)
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 6 || h.engineCount() != 3 || guardCloses.Load() != 1 || st.Guarded || st.State != StateOn ||
			st.Profile != o.Profile.Name || st.TierPreference != string(o.Tier) || st.ConnectedSince == nil || !st.ConnectedSince.Equal(since) {
			t.Fatalf("recovered DNS: readiness calls = %d, guard closes = %d, status = %+v", readyCalls.Load(), guardCloses.Load(), st)
		}
	})
}

func TestDNSReconcileRetryDelayCancelsOnStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.dnsReconcileRetryDelay = time.Hour
		o := opts()
		o.TUN = true
		var readyCalls atomic.Int32
		if err := h.c.StartWithReady(o, func() error {
			if readyCalls.Add(1) > 1 {
				return errors.New("fixture DNS failure")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		h.engine(0).resets()
		synctest.Wait()
		if readyCalls.Load() != 2 {
			t.Fatal("DNS reconciliation did not begin")
		}
		before := time.Now()
		if err := h.c.Stop(); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(before); elapsed != 0 {
			t.Fatalf("Stop waited %s for DNS retry delay", elapsed)
		}
		time.Sleep(2 * h.c.dnsReconcileRetryDelay)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 2 || h.engineCount() != 1 || st.State != StateOff || st.Guarded {
			t.Fatalf("DNS work continued after Stop: readiness calls = %d, status = %+v", readyCalls.Load(), st)
		}
	})
}

func TestNetworkChangeCoalescesDNSReconciliations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return true }
		o := opts()
		o.TUN = true
		var readyCalls atomic.Int32
		release := make(chan struct{})
		finish := sync.OnceFunc(func() { close(release) })
		if err := h.c.StartWithReady(o, func() error {
			if readyCalls.Add(1) == 2 {
				<-release
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		defer finish()
		instance := h.engine(0)
		instance.resets()
		synctest.Wait()
		if readyCalls.Load() != 2 {
			t.Fatal("network change did not start reconciliation")
		}
		for range 5 {
			instance.resets()
		}
		synctest.Wait()
		if readyCalls.Load() != 2 {
			t.Fatal("network changes started concurrent DNS reconciliations")
		}
		finish()
		synctest.Wait()
		if readyCalls.Load() != 3 || h.engineCount() != 1 {
			t.Fatalf("coalesced DNS changes ran %d readiness calls on %d engines", readyCalls.Load(), h.engineCount())
		}
	})
}

func TestWakeDoesNotDeadlockWithSessionClose(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close func(*Controller) error
		state string
	}{
		{"stop", (*Controller).Stop, StateOff},
		{"replace", func(c *Controller) error { return c.SetMode(config.Global) }, StateOn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness()
			wakes := injectWake(h.c)
			h.c.wakeEvery = time.Millisecond
			h.c.networkIPv6 = func() bool { return false }
			resetStarted, resetContinue := make(chan struct{}), make(chan struct{})
			resumeReset := sync.OnceFunc(func() { close(resetContinue) })
			defer resumeReset()
			h.next = func(e *fakeEngine) {
				e.resetForSleep = func(time.Duration) bool {
					close(resetStarted)
					<-resetContinue
					if e.closed.Load() {
						t.Error("engine closed while network reset was running")
					}
					return true
				}
			}
			if err := h.c.Start(opts()); err != nil {
				t.Fatal(err)
			}
			s := h.c.current
			wakes <- time.Hour
			select {
			case <-resetStarted:
			case <-time.After(time.Second):
				t.Fatal("watcher did not reset the engine")
			}
			done := make(chan error, 1)
			go func() { done <- tc.close(h.c) }()
			select {
			case <-s.ctx.Done():
			case <-time.After(time.Second):
				t.Fatal("closing the session did not cancel its context")
			}
			resumeReset()
			select {
			case err := <-done:
				defer h.c.Stop()
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("wake handler and controller lifecycle operation deadlocked")
			}
			if !h.engine(0).closed.Load() || h.c.Status().State != tc.state {
				t.Fatalf("session did not close: %+v", h.c.Status())
			}
		})
	}
}

func TestWakeRecoversStrandedDefault(t *testing.T) {
	for _, tc := range []struct {
		name          string
		initialUplink string
		initialRoute  bool
		changeDelay   time.Duration
		uplink        string
		hasRoute      bool
		wantEngines   int
	}{
		{"monitor loses uplink after wake", "en0", true, time.Second, "", true, 2},
		{"DHCP restores default after the initial delay", "", false, 4 * time.Second, "", true, 2},
		{"monitor recovers during delay", "", true, time.Second, "en0", true, 1},
		{"host stays offline", "", false, 4 * time.Second, "", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				wakes := injectWake(h.c)
				h.c.wakeEvery = time.Second
				h.c.networkIPv6 = func() bool { return true }
				var hasRoute atomic.Bool
				hasRoute.Store(tc.initialRoute)
				var hostChecks atomic.Int32
				h.c.hostHasIPv4Default = func() bool { hostChecks.Add(1); return hasRoute.Load() }
				h.next = func(e *fakeEngine) {
					e.uplink = tc.initialUplink
					if len(h.engines) > 0 {
						e.uplink = "en0"
					}
				}
				o := opts()
				o.TUN, o.Tier = true, failover.Fast
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				advance := func(d time.Duration) {
					time.Sleep(d)
					synctest.Wait()
				}
				wakes <- time.Minute
				advance(h.c.wakeEvery + tc.changeDelay)
				if h.engineCount() != 1 {
					t.Fatal("rebuilt before the monitor or host route changed")
				}
				if tc.initialUplink != "" && hostChecks.Load() != 0 {
					t.Fatal("polled host routes while the monitor still had a default interface")
				}
				instance := h.engine(0)
				instance.mu.Lock()
				instance.uplink = tc.uplink
				instance.mu.Unlock()
				hasRoute.Store(tc.hasRoute)
				advance(h.c.wakeEvery) // First poll after the monitor or DHCP changes.
				advance(h.c.strandedDefaultDelay - h.c.wakeEvery)
				if h.engineCount() != 1 {
					t.Fatal("rebuilt before the restored host route had been observed for the full delay")
				}
				advance(h.c.wakeEvery)
				if st := h.c.Status(); h.engineCount() != tc.wantEngines || st.State != StateOn || st.Guarded {
					t.Fatalf("after reconciliation: got %d engines, want %d, status = %+v", h.engineCount(), tc.wantEngines, st)
				}
				advance(2 * h.c.strandedDefaultDelay)
				if h.engineCount() != tc.wantEngines {
					t.Fatal("rebuild did not stop after reconciliation settled")
				}
			})
		})
	}
}

func TestWakeStrandedDefaultRebuildsOncePerEventWithoutProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		wakes := injectWake(h.c)
		h.c.wakeEvery = 2 * time.Second
		h.c.strandedDefaultDelay = time.Second
		var hostRoute atomic.Bool
		hostRoute.Store(true)
		h.c.hostHasIPv4Default = hostRoute.Load
		h.c.networkIPv6 = func() bool { return false }
		probes := make(chan time.Duration, 8)
		h.next = func(e *fakeEngine) { e.probeBudget = probes }
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		advance := func(d time.Duration) {
			time.Sleep(d)
			synctest.Wait()
		}
		check := func(wantEngines int) {
			t.Helper()
			if h.engineCount() != wantEngines || len(probes) != 1 {
				t.Fatalf("got %d engines and %d probes, want %d engines and only the foreground connect probe", h.engineCount(), len(probes), wantEngines)
			}
		}
		advance(h.c.strandedDefaultDelay) // The first poll observes the host route.
		check(1)
		advance(h.c.strandedDefaultDelay)
		check(2)
		advance(time.Minute)
		check(2)
		wakes <- time.Minute
		advance(2 * h.c.strandedDefaultDelay)
		check(3)
		advance(2 * time.Minute)
		check(3)
		wakes <- time.Minute
		advance(2 * h.c.strandedDefaultDelay)
		check(4)
		hostRoute.Store(false)
		advance(h.c.strandedDefaultDelay)
		check(4)
		hostRoute.Store(true)
		advance(2 * h.c.strandedDefaultDelay)
		check(5)
		advance(time.Minute)
		check(5)
	})
}

func TestHealthyColdStartSkipsStrandedDefaultRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		injectWake(h.c)
		h.c.networkIPv6 = func() bool { return false }
		h.next = func(e *fakeEngine) { e.uplink = "en0" }
		var hostChecks atomic.Int32
		h.c.hostHasIPv4Default = func() bool {
			hostChecks.Add(1)
			return true
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		time.Sleep(time.Minute)
		synctest.Wait()
		if st := h.c.Status(); hostChecks.Load() != 0 || h.engineCount() != 1 || st.State != StateOn || st.Guarded {
			t.Fatalf("healthy start made %d host route checks and started %d engines: %+v", hostChecks.Load(), h.engineCount(), st)
		}
	})
}

func TestStrandedDefaultRetriesGuardPreflight(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recovers bool
	}{
		{"guard becomes available", true},
		{"retry budget exhausted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				wakes := injectWake(h.c)
				h.c.wakeEvery = time.Second
				h.c.strandedDefaultDelay = 3 * time.Second
				h.c.strandedPreflightRetrySchedule = []time.Duration{2 * time.Second, 3 * time.Second, 4 * time.Second}
				h.c.hostHasIPv4Default = func() bool { return true }
				var ipv6Available atomic.Bool
				h.c.networkIPv6 = ipv6Available.Load
				h.c.settings.RawErrors = true
				var guardAttempts, guardCloses atomic.Int32
				var guardAvailable atomic.Bool
				h.c.startTUNGuard = func() (io.Closer, error) {
					guardAttempts.Add(1)
					if !guardAvailable.Load() {
						return nil, errors.New("fixture guard route conflict")
					}
					return testGuard(func() error {
						guardCloses.Add(1)
						return nil
					}), nil
				}
				probes := make(chan time.Duration, 8)
				h.next = func(e *fakeEngine) { e.probeBudget = probes }
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				advance := func(d time.Duration) {
					time.Sleep(d)
					synctest.Wait()
				}
				original := h.engine(0)
				checkOriginal := func(wantAttempts int32) {
					t.Helper()
					if st := h.c.Status(); guardAttempts.Load() != wantAttempts || h.engineCount() != 1 || original.closed.Load() ||
						st.State != StateOn || st.Guarded {
						t.Fatalf("guard attempts = %d, want %d, engines = %d, status = %+v", guardAttempts.Load(), wantAttempts, h.engineCount(), st)
					}
				}

				advance(h.c.wakeEvery + h.c.strandedDefaultDelay)
				checkOriginal(1)
				for index, delay := range h.c.strandedPreflightRetrySchedule {
					advance(delay - h.c.wakeEvery)
					checkOriginal(int32(index + 1))
					if tc.recovers && index == len(h.c.strandedPreflightRetrySchedule)-1 {
						guardAvailable.Store(true)
					}
					advance(h.c.wakeEvery)
				}
				const maxAttempts = 4
				advance(time.Minute)
				wantAttempts := int32(maxAttempts)
				if !tc.recovers {
					checkOriginal(wantAttempts)
					// A first IPv6 change during this outage inherits the exhausted budget.
					ipv6Available.Store(true)
					original.resets()
					synctest.Wait()
					checkOriginal(wantAttempts)
					ipv6Available.Store(false)
					original.resets()
					synctest.Wait()
					// An exhausted opportunity stays idle until a new wake. The
					// new opportunity gets its own preflight retry budget.
					wakes <- time.Minute
					advance(h.c.wakeEvery + h.c.strandedDefaultDelay)
					wantAttempts++
					checkOriginal(wantAttempts)
					guardAvailable.Store(true)
					advance(h.c.strandedPreflightRetrySchedule[0])
					wantAttempts++
				}
				advance(time.Minute)
				if st := h.c.Status(); guardAttempts.Load() != wantAttempts || guardCloses.Load() != 1 || h.engineCount() != 2 ||
					!original.closed.Load() || len(probes) != 1 || st.State != StateOn || st.Guarded {
					t.Fatalf("after recovery: guard attempts = %d, guard closes = %d, engines = %d, probes = %d, status = %+v",
						guardAttempts.Load(), guardCloses.Load(), h.engineCount(), len(probes), st)
				}
				if messages := h.messages(); !strings.Contains(messages, "Rebuilding session to recover the missing uplink") ||
					!strings.Contains(messages, "Stranded uplink rebuild preflight failed") || !strings.Contains(messages, "fixture guard route conflict") {
					t.Fatalf("missing stranded recovery logs:\n%s", messages)
				}
			})
		})
	}
}

func TestStrandedDefaultBackoffDelaysIPv6Replacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		injectWake(h.c)
		h.c.wakeEvery = time.Second
		h.c.strandedDefaultDelay = 2 * time.Second
		const backoff = 8*time.Second + 250*time.Millisecond
		h.c.strandedPreflightRetrySchedule = []time.Duration{backoff}
		h.c.hostHasIPv4Default = func() bool { return true }
		var available atomic.Bool
		h.c.networkIPv6 = available.Load
		var guardAttempts atomic.Int32
		h.c.startTUNGuard = func() (io.Closer, error) {
			if guardAttempts.Add(1) == 1 {
				return nil, errors.New("fixture guard route conflict")
			}
			return testGuard(func() error { return nil }), nil
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		time.Sleep(h.c.wakeEvery + h.c.strandedDefaultDelay)
		synctest.Wait()
		if guardAttempts.Load() != 1 || h.engineCount() != 1 {
			t.Fatal("first stranded recovery did not fail during guard preflight")
		}
		available.Store(true)
		h.engine(0).resets()
		synctest.Wait()
		time.Sleep(backoff - time.Millisecond)
		synctest.Wait()
		if guardAttempts.Load() != 1 || h.engineCount() != 1 {
			t.Fatal("IPv6 change tried guard preflight before the shared deadline")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if guardAttempts.Load() != 2 || h.engineCount() != 2 || !engineHasIPv6(h.engine(1)) {
			t.Fatal("IPv6 change did not replace the stranded engine at the shared deadline")
		}
		time.Sleep(h.c.wakeEvery + h.c.strandedDefaultDelay)
		synctest.Wait()
		if guardAttempts.Load() != 3 || h.engineCount() != 3 {
			t.Fatal("IPv6 replacement lost the pending stranded recovery")
		}
	})
}

func TestWakeKeepsStrandedRecoveryAcrossIPv6Rebuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		wakes := injectWake(h.c)
		h.c.wakeEvery = time.Second
		h.c.strandedDefaultDelay = 2 * time.Second
		h.c.hostHasIPv4Default = func() bool { return true }
		var available atomic.Bool
		h.c.networkIPv6 = available.Load
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		available.Store(true)
		wakes <- time.Minute
		time.Sleep(h.c.wakeEvery)
		synctest.Wait()
		if h.engineCount() != 2 || !engineHasIPv6(h.engine(1)) {
			t.Fatal("wake did not rebuild for the IPv6 change")
		}
		time.Sleep(h.c.wakeEvery + h.c.strandedDefaultDelay)
		synctest.Wait()
		if h.engineCount() != 3 {
			t.Fatal("IPv6 replacement lost the pending wake recovery")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if h.engineCount() != 3 {
			t.Fatal("the same wake triggered another stranded rebuild")
		}
	})
}

func TestBytesAndRates(t *testing.T) {
	h := newHarness()
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	count := h.engines[0].options.CountBytes
	count(1000, 0)
	count(0, 5000)
	waitFor(t, "rates", func() bool {
		st := h.c.Status()
		return st.UpBytes == 1000 && st.DownBytes == 5000 && st.UpRate > 0 && st.DownRate > 0
	})
	h.c.Stop()
	if st := h.c.Status(); st.UpBytes != 1000 || st.DownRate != 0 {
		t.Fatalf("after stop %+v", st)
	}
}

func TestProxyRatesAcrossSessionChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.settings.SkipConnectProbe = true
		h.next = func(e *fakeEngine) { e.uplink = "uplink0" }
		o := opts()
		o.Tier = failover.Fast
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		if got := h.c.DefaultInterface(); got != "uplink0" {
			t.Fatalf("active uplink %q, want uplink0", got)
		}
		tick := func() {
			synctest.Wait()
			time.Sleep(time.Second)
			synctest.Wait()
		}
		live := h.engine(0).options
		live.CountBytes(1_000, 5_000)
		live.CountProxyBytes(200, 300)
		tick()
		if st := h.c.Status(); st.UpRate != 1_000 || st.DownRate != 5_000 || st.ProxyUpRate != 200 || st.ProxyDownRate != 300 {
			t.Fatalf("unexpected byte rates %+v", st)
		}
		o.Mode = config.Global
		if err := h.c.Apply(o); err != nil {
			t.Fatal(err)
		}
		if st := h.c.Status(); st.ProxyUpRate != 0 || st.ProxyDownRate != 0 {
			t.Fatalf("proxy rates survived a rebuild: %+v", st)
		}
		live = h.engine(1).options
		live.CountBytes(600, 800)
		tick()
		if st := h.c.Status(); st.UpBytes != 1_600 || st.DownBytes != 5_800 || st.UpRate != 600 || st.DownRate != 800 || st.ProxyUpRate != 0 || st.ProxyDownRate != 0 {
			t.Fatalf("unexpected status after direct-only traffic: %+v", st)
		}
		live.CountBytes(150, 250)
		live.CountProxyBytes(150, 250)
		tick()
		if st := h.c.Status(); st.ProxyUpRate != 150 || st.ProxyDownRate != 250 {
			t.Fatalf("unexpected proxy rates after rebuild: %+v", st)
		}
		if err := h.c.Stop(); err != nil {
			t.Fatal(err)
		}
		if st := h.c.Status(); st.ProxyUpRate != 0 || st.ProxyDownRate != 0 || h.c.DefaultInterface() != "" {
			t.Fatalf("active proxy rates or uplink after stop: %+v", st)
		}
	})
}

func TestStartErrorIsFriendly(t *testing.T) {
	h := newHarness()
	h.next = func(e *fakeEngine) {
		e.startErr = errors.New("start inbound/mixed[mixed-in]: listen tcp 127.0.0.1:7890: bind: address already in use")
	}
	err := h.c.Start(opts())
	if err == nil || !strings.Contains(err.Error(), "port 7890 is already in use") {
		t.Fatalf("error %v", err)
	}
	st := h.c.Status()
	if st.State != "error" || st.LastError != err.Error() || strings.Contains(st.LastError, "127.0.0.1") {
		t.Fatalf("status %+v", st)
	}
	if !h.engines[0].closed.Load() {
		t.Fatal("failed engine must be closed")
	}
	h.next = nil
	if err := h.c.Start(opts()); err != nil || h.c.Status().State != "on" || h.c.Status().LastError != "" {
		t.Fatalf("retry: %v %+v", err, h.c.Status())
	}
}

func TestRawEngineErrors(t *testing.T) {
	h := newHarness()
	h.c.settings.RawErrors = true
	h.c.networkIPv6 = func() bool { return false }
	o := opts()
	o.TUN, o.SystemProxy = true, true
	if err := h.c.Start(o); err == nil || err.Error() != "--tun and --system-proxy are mutually exclusive" {
		t.Fatalf("conflicting flags: %v", err)
	}

	o.SystemProxy = false
	h.next = func(e *fakeEngine) { e.startErr = fmt.Errorf("configure tun interface: %w", os.ErrPermission) }
	err := h.c.Start(o)
	if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "configure tun interface") {
		t.Fatalf("TUN startup: %v", err)
	}
	if st := h.c.Status(); st.State != StateError || st.LastError != err.Error() || !h.engine(0).closed.Load() {
		t.Fatalf("TUN startup status: %+v", st)
	}

	failure := errors.New("close TUN failed")
	h.next = func(e *fakeEngine) { e.closeErr = failure }
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Stop(); !errors.Is(err, failure) {
		t.Fatalf("TUN shutdown: %v", err)
	}
}

func TestInvalidOptions(t *testing.T) {
	h := newHarness()
	bad := opts()
	bad.Mode = "weird"
	if h.c.Start(bad) == nil {
		t.Fatal("accepted bad mode")
	}
	bad = opts()
	bad.Profile.CDN = ""
	bad.Tier = failover.Rescue
	if h.c.Start(bad) == nil {
		t.Fatal("accepted rescue without CDN")
	}
	if h.c.Status().State != "off" {
		t.Fatalf("state %s", h.c.Status().State)
	}
}

func TestRuleLimitConfigurable(t *testing.T) {
	o := opts()
	o.Rules = make([]config.Rule, 501)
	if _, err := New(nil).normalize(o); err == nil {
		t.Fatal("desktop rule limit was lost")
	}
	if _, err := NewWithSettings(Settings{}).normalize(o); err != nil {
		t.Fatalf("caller-managed rule limit: %v", err)
	}
}

func TestStartWithReadyErrorClosesEngine(t *testing.T) {
	h := newHarness()
	want := errors.New("post-start setup failed")
	err := h.c.StartWithReady(opts(), func() error {
		e := h.engine(0)
		if !e.started.Load() || e.closed.Load() {
			t.Error("ready ran without an open engine")
		}
		if got := h.c.Status().Listen; got != config.DefaultListen {
			t.Errorf("ready sees listen address %q, want %q", got, config.DefaultListen)
		}
		return want
	})
	if !errors.Is(err, want) || h.c.Status().State != StateError || !h.engine(0).closed.Load() {
		t.Fatalf("start returned %v with status %+v", err, h.c.Status())
	}
}

func TestInitialDNSReadinessRetries(t *testing.T) {
	noServices := fmt.Errorf("set system DNS: %w", sysdns.ErrNoNetworkServices)
	servicesChanged := fmt.Errorf("identify Wi-Fi: %w", sysdns.ErrServicesChanged)
	permanent := errors.New("could not write DNS settings")
	for _, tc := range []struct {
		name      string
		waits     int
		retryErr  error
		lastError error
		wantState string
	}{
		{"services become available", 2, noServices, nil, StateOn},
		{"service identity settles", 1, servicesChanged, nil, StateOn},
		{"retry budget exhausted", 5, noServices, noServices, StateError},
		{"service identity retry budget exhausted", 5, servicesChanged, servicesChanged, StateError},
		{"different error ends retries", 1, noServices, permanent, StateError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				o := opts()
				o.TUN = true
				var calls atomic.Int32
				done := make(chan error, 1)
				go func() {
					done <- h.c.StartWithReadyContext(context.Background(), o, func() error {
						if int(calls.Add(1)) <= tc.waits {
							return tc.retryErr
						}
						return tc.lastError
					})
				}()
				defer h.c.Stop()
				synctest.Wait()
				candidate := h.engine(0)
				for i := range tc.waits {
					delay := time.Duration(i+1) * time.Second
					time.Sleep(delay - time.Millisecond)
					synctest.Wait()
					if st := h.c.Status(); int(calls.Load()) != i+1 || st.State != StateConnecting || st.Guarded ||
						!candidate.started.Load() || candidate.closed.Load() {
						t.Fatalf("before retry %d: readiness calls = %d, status = %+v", i+1, calls.Load(), st)
					}
					time.Sleep(time.Millisecond)
					synctest.Wait()
				}
				select {
				case err := <-done:
					if !errors.Is(err, tc.lastError) {
						t.Fatalf("start error = %v, want %v", err, tc.lastError)
					}
				default:
					t.Fatal("start did not finish after the final readiness call")
				}
				if st := h.c.Status(); int(calls.Load()) != tc.waits+1 || h.engineCount() != 1 || st.State != tc.wantState ||
					st.Guarded || candidate.closed.Load() != (tc.wantState == StateError) {
					t.Fatalf("after readiness: calls = %d, engines = %d, candidate closed = %t, status = %+v",
						calls.Load(), h.engineCount(), candidate.closed.Load(), st)
				}
			})
		})
	}
}

func TestInitialDNSReadinessStopCancelsRetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		beforeWait bool
	}{
		{"during retry delay", false},
		{"before the first delay is registered", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.NewTimer(2 * time.Second)
			defer deadline.Stop()
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				h.c.initialDNSRetrySchedule = []time.Duration{time.Hour}
				o := opts()
				o.TUN = true
				var calls atomic.Int32
				release := make(chan struct{})
				finishReady := sync.OnceFunc(func() { close(release) })
				started := make(chan error, 1)
				go func() {
					started <- h.c.StartWithReady(o, func() error {
						if calls.Add(1) == 1 && tc.beforeWait {
							<-release
						}
						return sysdns.ErrNoNetworkServices
					})
				}()
				defer h.c.Stop()
				defer finishReady()
				synctest.Wait()
				h.c.retryMu.Lock()
				gen, waiting := h.c.retryGen, h.c.retryCancel != nil
				h.c.retryMu.Unlock()
				if st := h.c.Status(); calls.Load() != 1 || waiting == tc.beforeWait || st.State != StateConnecting {
					t.Fatalf("before Stop: readiness calls = %d, waiting = %t, status = %+v", calls.Load(), waiting, st)
				}
				stopped := make(chan error, 1)
				before := time.Now()
				go func() { stopped <- h.c.Stop() }()
				if tc.beforeWait {
					// Wait for Stop to invalidate the generation while readiness
					// still holds the lifecycle lock and no timer is registered.
					for {
						h.c.retryMu.Lock()
						canceled := h.c.retryGen != gen
						h.c.retryMu.Unlock()
						if canceled {
							break
						}
						select {
						case <-deadline.C:
							t.Fatal("Stop did not cancel readiness before acquiring the lifecycle lock")
						default:
							runtime.Gosched()
						}
					}
					finishReady()
				}
				select {
				case err := <-stopped:
					if err != nil {
						t.Fatal(err)
					}
				case <-deadline.C:
					t.Fatal("Stop did not interrupt the retry delay")
				}
				if elapsed := time.Since(before); elapsed != 0 {
					t.Fatalf("Stop took %s of simulated time", elapsed)
				}
				if err := <-started; !errors.Is(err, context.Canceled) {
					t.Fatalf("start error = %v, want cancellation", err)
				}
				time.Sleep(2 * time.Hour)
				synctest.Wait()
				if st := h.c.Status(); calls.Load() != 1 || h.engineCount() != 1 || h.engine(0).closeCalls.Load() != 1 || st.State != StateOff || st.Guarded {
					t.Fatalf("after Stop: readiness calls = %d, engines = %d, status = %+v", calls.Load(), h.engineCount(), st)
				}
			})
		})
	}
}

type startCheckpointContext struct {
	context.Context
	check func()
}

func (ctx startCheckpointContext) Err() error {
	ctx.check()
	return ctx.Context.Err()
}

func TestStopCancelsAdmittedStartBeforeLaunch(t *testing.T) {
	// Use a real deadline because Stop waits on the lifecycle lock.
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.initialDNSRetrySchedule = []time.Duration{time.Hour}
		entered, release := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		pause := sync.OnceFunc(func() {
			close(entered)
			<-release
		})
		defer h.c.cancelActiveRetry()
		defer resume()
		ctx := startCheckpointContext{Context: context.Background(), check: func() {
			if h.c.mu.TryLock() {
				h.c.mu.Unlock()
				return
			}
			pause()
		}}
		o := opts()
		o.TUN = true
		started := make(chan error, 1)
		readyCalled := make(chan struct{}, 1)
		go func() {
			started <- h.c.StartWithReadyContext(ctx, o, func() error {
				select {
				case readyCalled <- struct{}{}:
				default:
				}
				return sysdns.ErrNoNetworkServices
			})
		}()
		synctest.Wait()
		select {
		case <-entered:
		default:
			t.Fatal("start did not pause with the lifecycle lock held")
		}
		h.c.retryMu.Lock()
		startGen := h.c.retryGen
		h.c.retryMu.Unlock()
		before := time.Now()
		stopped := make(chan error, 1)
		go func() { stopped <- h.c.Stop() }()
		for !h.c.isRetryCanceled(startGen) {
			select {
			case <-deadline.C:
				t.Fatal("Stop did not cancel the start before waiting for the lifecycle lock")
			default:
				runtime.Gosched()
			}
		}
		resume()
		select {
		case err := <-started:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("start error = %v, want cancellation", err)
			}
		case <-readyCalled:
			t.Fatal("readiness ran after Stop canceled the admitted start")
		case <-deadline.C:
			t.Fatal("the canceled start did not return")
		}
		select {
		case err := <-stopped:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline.C:
			t.Fatal("Stop remained blocked after startup cancellation")
		}
		if st := h.c.Status(); time.Since(before) != 0 || h.engineCount() != 0 || len(readyCalled) != 0 || st.State != StateOff || st.Guarded {
			t.Fatalf("after Stop: elapsed = %s, engines = %d, readiness called = %t, status = %+v",
				time.Since(before), h.engineCount(), len(readyCalled) != 0, st)
		}
	})
}

func TestStartWithReadyContextCancelsInitialDNSRetry(t *testing.T) {
	for _, retryErr := range []error{sysdns.ErrNoNetworkServices, sysdns.ErrServicesChanged} {
		t.Run(retryErr.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				h.c.initialDNSRetrySchedule = []time.Duration{time.Hour}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				o := opts()
				o.TUN = true
				var calls atomic.Int32
				done := make(chan error, 1)
				go func() {
					done <- h.c.StartWithReadyContext(ctx, o, func() error {
						calls.Add(1)
						return retryErr
					})
				}()
				defer h.c.Stop()
				synctest.Wait()
				h.c.retryMu.Lock()
				waiting := h.c.retryCancel != nil
				h.c.retryMu.Unlock()
				if st := h.c.Status(); !waiting || calls.Load() != 1 || st.State != StateConnecting {
					t.Fatalf("before cancellation: waiting = %t, readiness calls = %d, status = %+v", waiting, calls.Load(), st)
				}
				candidate := h.engine(0)
				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("start error = %v, want cancellation", err)
					}
				default:
					t.Fatal("startup remained blocked after context cancellation")
				}
				h.c.retryMu.Lock()
				waiting = h.c.retryCancel != nil
				h.c.retryMu.Unlock()
				if st := h.c.Status(); waiting || calls.Load() != 1 || candidate.closeCalls.Load() != 1 || h.c.current != nil || st.State != StateError || st.Guarded {
					t.Fatalf("after cancellation: waiting = %t, readiness calls = %d, engine closes = %d, status = %+v",
						waiting, calls.Load(), candidate.closeCalls.Load(), st)
				}
			})
		})
	}
}

func TestStartWithReadyContextCancelsBeforeCommit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		beforeReady bool
	}{
		{"before readiness", true},
		{"during successful readiness", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness()
			h.c.networkIPv6 = func() bool { return false }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.beforeReady {
				h.next = func(e *fakeEngine) { e.beforeStart = cancel }
			}
			readyCalled := false
			err := h.c.StartWithReadyContext(ctx, opts(), func() error {
				readyCalled = true
				cancel()
				return nil
			})
			defer h.c.Stop()
			if st := h.c.Status(); !errors.Is(err, context.Canceled) || readyCalled == tc.beforeReady || h.engineCount() != 1 ||
				h.engine(0).closeCalls.Load() != 1 || st.State != StateError {
				t.Fatalf("start error = %v, readiness called = %t, engines = %d, status = %+v", err, readyCalled, h.engineCount(), st)
			}
		})
	}
}

func TestStartWithReadyContextKeepsSessionAfterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		factory := h.c.newEngine
		var engineCtx context.Context
		h.c.newEngine = func(ctx context.Context, o engine.Options) (engineAPI, error) {
			engineCtx = ctx
			return factory(ctx, o)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := h.c.StartWithReadyContext(ctx, opts(), nil); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		cancel()
		synctest.Wait()
		if st := h.c.Status(); engineCtx.Err() != nil || h.engine(0).closed.Load() || st.State != StateOn {
			t.Fatalf("after request cancellation: engine context = %v, status = %+v", engineCtx.Err(), st)
		}
	})
}

func TestControllerClientOptions(t *testing.T) {
	h := newHarness()
	var out bytes.Buffer
	h.c.settings.EngineLogOutput = &out
	h.c.settings.SkipConnectProbe = true
	h.next = func(e *fakeEngine) { e.block = true }
	o := opts()
	o.LogLevel, o.TestCAFile = "info", "test-ca.pem"
	o.SystemProxy = true
	o.TestAddress = netip.MustParseAddr("10.1.2.3")
	o.TestHosts = map[string]netip.Addr{"test.example": netip.MustParseAddr("192.0.2.1")}
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	e := h.engine(0)
	inbounds := e.options.Config["inbounds"].([]engine.Object)
	if len(inbounds) != 1 || inbounds[0]["type"] != "mixed" || inbounds[0]["set_system_proxy"] != true {
		t.Fatalf("inbounds %+v", inbounds)
	}
	for _, ob := range e.options.Config["outbounds"].([]engine.Object) {
		switch ob["tag"] {
		case "fast", "stealth", "rescue":
			if ob["server"] != o.TestAddress.String() || ob["tls"].(engine.Object)["certificate_path"] != o.TestCAFile {
				t.Errorf("test override lost on %s", ob["tag"])
			}
		}
	}
	e.options.LogWriter.WriteMessage(log.LevelInfo, "INFO[0000] engine started")
	e.options.LogWriter.WriteMessage(log.LevelDebug, "DEBUG[0000] quiet")
	if got := out.String(); got != "info: engine started\n" {
		t.Fatalf("engine log %q", got)
	}
	if err := h.c.Apply(o); err != nil || h.engineCount() != 1 {
		t.Fatalf("equal options rebuilt: %v", err)
	}
	o.TestHosts["test.example"] = netip.MustParseAddr("192.0.2.2")
	if err := h.c.Apply(o); err != nil || h.engineCount() != 2 {
		t.Fatalf("changed test hosts did not rebuild: %v", err)
	}
	for i, want := range []string{"192.0.2.1", "192.0.2.2"} {
		e := h.engine(i)
		servers := e.options.Config["dns"].(engine.Object)["servers"].([]engine.Object)
		found := false
		for _, server := range servers {
			if server["tag"] == engine.TestHostsTag {
				found = server["predefined"].(map[string]netip.Addr)["test.example"].String() == want
			}
		}
		if !found {
			t.Errorf("engine %d lost test host %s", i, want)
		}
	}
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
	if h.engine(0).inProbe.Load() != 0 || h.engine(1).inProbe.Load() != 0 {
		t.Fatal("ran a connect probe without application traffic")
	}
}

func TestTUNOnlyControlsMixedInbound(t *testing.T) {
	h := newHarness()
	o := opts()
	o.TUN, o.TUNOnly = true, true
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	if in := h.engine(0).options.Config["inbounds"].([]engine.Object); len(in) != 1 || in[0]["type"] != "tun" {
		t.Fatalf("TUN-only inbounds %+v", in)
	}
	o.TUNOnly = false
	if err := h.c.Apply(o); err != nil || h.engineCount() != 2 {
		t.Fatalf("failed to add a mixed inbound: %v", err)
	}
	if in := h.engine(1).options.Config["inbounds"].([]engine.Object); len(in) != 2 || in[1]["type"] != "mixed" {
		t.Fatalf("TUN and mixed inbounds %+v", in)
	}
	o.SystemProxy = true
	if err := h.c.Apply(o); err == nil || h.c.Status().State != StateOn {
		t.Fatalf("TUN plus system proxy: %v, status %+v", err, h.c.Status())
	}
}

func TestSetModeRebuildsAndKeepsTotals(t *testing.T) {
	h := newHarness()
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	h.engines[0].options.CountBytes(10, 20)
	since := *h.c.Status().ConnectedSince
	if err := h.c.SetMode("global"); err != nil {
		t.Fatal(err)
	}
	if len(h.engines) != 2 || !h.engines[0].closed.Load() {
		t.Fatalf("engines %d", len(h.engines))
	}
	st := h.c.Status()
	if st.Mode != "global" || st.State != "on" || !st.ConnectedSince.Equal(since) {
		t.Fatalf("status %+v", st)
	}
	h.engines[1].options.CountBytes(1, 1)
	waitFor(t, "totals carried", func() bool { st := h.c.Status(); return st.UpBytes == 11 && st.DownBytes == 21 })
	if err := h.c.SetMode("bogus"); err == nil {
		t.Fatal("accepted bogus mode")
	}
	if err := h.c.SetMode("direct"); err != nil {
		t.Fatal(err)
	}
	if st := h.c.Status(); st.Tier != "direct" {
		t.Fatalf("tier %q", st.Tier)
	}
}

func TestSetModeFailureRollsBack(t *testing.T) {
	h := newHarness()
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	calls := 0
	h.next = func(e *fakeEngine) {
		calls++
		if calls == 1 {
			e.startErr = errors.New("boom")
		}
	}
	if err := h.c.SetMode("global"); err == nil {
		t.Fatal("expected failure")
	}
	st := h.c.Status()
	if st.State != "on" || st.Mode != "smart" || st.LastError == "" {
		t.Fatalf("status %+v", st)
	}
}

func TestOnStoppedRunsWhenReplaceAndRollbackFail(t *testing.T) {
	h := newHarness()
	stopped := make(chan struct{}, 1)
	h.c.SetOnStopped(func() { stopped <- struct{}{} })
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.err = errors.New("engine unavailable")
	h.mu.Unlock()
	if err := h.c.SetMode("global"); err == nil {
		t.Fatal("expected rebuild failure")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("OnStopped was not called")
	}
	if st := h.c.Status(); st.State != StateError || !h.engine(0).closed.Load() {
		t.Fatalf("session was not stopped after failed rollback: %+v", st)
	}
}

type testGuard func() error

func (f testGuard) Close() error { return f() }

type guardDNS struct {
	sysdns.Backend
	server string
}

func (d *guardDNS) Capture() (json.RawMessage, error) { return json.Marshal(d.server) }

func (d *guardDNS) Extend(saved json.RawMessage) (json.RawMessage, error) { return saved, nil }

func (d *guardDNS) Apply(json.RawMessage) error {
	d.server = sysdns.TUNDNSAddress
	return nil
}

func (d *guardDNS) Restore(snapshot json.RawMessage) (json.RawMessage, error) {
	return nil, json.Unmarshal(snapshot, &d.server)
}

func TestTUNReplacementKeepsCaptureAndDNSUntilReadyOrStop(t *testing.T) {
	for _, test := range []struct {
		name string
		fail int
	}{
		{"replacement starts", 0},
		{"rollback starts", 1},
		{"explicit stop after failed rollback", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness()
			dns := &guardDNS{server: "192.168.1.1"}
			manager := sysdns.New(dns, filepath.Join(t.TempDir(), "dns.armed"))
			defer manager.Restore()
			defer h.c.Stop()
			o := opts()
			o.TUN = true
			if err := h.c.StartWithReady(o, manager.Set); err != nil {
				t.Fatal(err)
			}

			guarded, released, stopped := false, false, false
			h.c.SetOnStopped(func() { stopped = true })
			h.c.startTUNGuard = func() (io.Closer, error) {
				if h.engine(0).closed.Load() {
					t.Error("old capture closed before the guard was installed")
				}
				guarded = true
				return testGuard(func() error {
					if test.fail < 2 && !h.engine(test.fail+1).started.Load() {
						t.Error("guard released before capture resumed")
					}
					if err := manager.Restore(); !errors.Is(err, sysdns.ErrTUNProtected) {
						t.Errorf("DNS restore during guard cleanup returned %v", err)
					}
					guarded, released = false, true
					return nil
				}), nil
			}
			var starts int
			h.next = func(e *fakeEngine) {
				if !guarded || !h.engines[0].closed.Load() {
					t.Error("engine rebuild began without a guard covering the old capture")
				}
				if err := manager.Restore(); !errors.Is(err, sysdns.ErrTUNProtected) {
					t.Errorf("DNS restore during rebuild returned %v", err)
				}
				starts++
				if starts <= test.fail {
					e.startErr = errors.New("test engine could not start")
				}
			}
			err := h.c.SetMode(config.Global)
			if (err != nil) != (test.fail != 0) {
				t.Errorf("rebuild error = %v", err)
			}
			if test.fail == 2 {
				status := h.c.Status()
				if released || stopped || !guarded || status.State != StateError || !status.Guarded ||
					!strings.Contains(status.LastError, "Network traffic is paused") {
					t.Errorf("failed rollback lost protection or error state: %v", status)
				}
				if err := manager.Restore(); !errors.Is(err, sysdns.ErrTUNProtected) {
					t.Errorf("failed rollback allowed DNS restoration: %v", err)
				}
			} else if !released || guarded || h.c.Status().State != StateOn || h.c.Status().Guarded {
				t.Error("working capture did not replace the guard")
			}
			if dns.server != "172.19.0.2" {
				t.Errorf("system DNS during rebuild = %q", dns.server)
			}
			if err := h.c.Stop(); err != nil {
				t.Fatal(err)
			}
			if err := manager.Restore(); err != nil {
				t.Fatal(err)
			}
			if guarded || !released || dns.server != "192.168.1.1" || h.c.Status().TUNIPv6 || h.c.Status().Guarded {
				t.Errorf("Stop did not release the guard and restore the original resolver")
			}
		})
	}
}

func TestTUNApplyDNSFailureKeepsGuardUntilReady(t *testing.T) {
	h := newHarness()
	o := opts()
	o.TUN = true
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	o.Mode = config.Global
	var attempts int
	err := h.c.ApplyWithReady(o, func() error {
		attempts++
		if !h.c.Status().Guarded {
			t.Error("DNS readiness ran after releasing the guard")
		}
		return errors.New("DNS setup failed")
	})
	if st := h.c.Status(); err == nil || attempts != 2 || !st.Guarded || st.State != StateError {
		t.Fatalf("failed DNS on apply and rollback: attempts=%d status=%+v error=%v", attempts, st, err)
	}
	if err := h.c.StartWithReady(o, func() error {
		if !h.c.Status().Guarded {
			t.Error("fresh connection released the guard before readiness")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if st := h.c.Status(); st.Guarded || st.State != StateOn {
		t.Fatalf("successful connection left the guard holding capture: %+v", st)
	}
}

func TestGuardedRetryRecoversTUN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		var available atomic.Bool
		available.Store(true)
		h.c.networkIPv6 = available.Load
		h.c.guardedRetrySchedule = []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}
		probes := make(chan time.Duration, 8)
		h.next = func(e *fakeEngine) { e.probeBudget = probes }
		var guardCloses, stopped, readyCalls atomic.Int32
		h.c.startTUNGuard = func() (io.Closer, error) {
			return testGuard(func() error { guardCloses.Add(1); return nil }), nil
		}
		h.c.SetOnStopped(func() { stopped.Add(1) })
		o := opts()
		o.TUN = true
		if err := h.c.StartWithReady(o, func() error {
			calls := readyCalls.Add(1)
			if calls > 1 && (guardCloses.Load() != 0 || !h.c.Status().Guarded) {
				t.Error("TUN guard was released before readiness")
			}
			if calls >= 2 && calls <= 4 {
				return errors.New("DNS is temporarily unavailable")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		since := *h.c.Status().ConnectedSince
		h.engine(0).options.CountBytes(41, 59)
		if err := h.c.SetMode(config.Global); err == nil || readyCalls.Load() != 3 {
			t.Fatalf("replacement and rollback: ready calls = %d, err = %v", readyCalls.Load(), err)
		}
		available.Store(false)
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 4 || guardCloses.Load() != 0 || stopped.Load() != 0 ||
			st.State != StateError || !st.Guarded || !st.TUNIPv6 || !strings.Contains(st.LastError, "Network traffic is paused") {
			t.Fatalf("first retry: ready = %d, guard closes = %d, stopped = %d, status = %+v", readyCalls.Load(), guardCloses.Load(), stopped.Load(), st)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 5 || guardCloses.Load() != 1 || stopped.Load() != 0 || st.State != StateOn || st.Guarded ||
			st.LastError != "" || st.Mode != config.Smart || st.ConnectedSince == nil || !st.ConnectedSince.Equal(since) ||
			st.IPv6Available == nil || *st.IPv6Available || engineHasIPv6(h.engine(4)) {
			t.Fatalf("second retry: ready = %d, guard closes = %d, stopped = %d, status = %+v", readyCalls.Load(), guardCloses.Load(), stopped.Load(), st)
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if st := h.c.Status(); h.engineCount() != 5 || len(probes) != 1 || st.UpBytes != 41 || st.DownBytes != 59 {
			t.Fatalf("after recovery: %d engines, %d probes, status = %+v", h.engineCount(), len(probes), st)
		}
		h.c.mu.Lock()
		ctx := h.c.current.ctx
		h.c.mu.Unlock()
		if ctx.Err() != nil {
			t.Fatal("committed session inherited startup cancellation")
		}
	})
}

func TestGuardedRetryCancellationAndExhaustion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		action  func(*harness, Options) error
		engines int
		state   string
	}{
		{"stop", func(h *harness, _ Options) error { return h.c.Stop() }, 4, StateOff},
		{"restart", func(h *harness, o Options) error { h.next = nil; return h.c.Start(o) }, 5, StateOn},
		{"exhausted", nil, 5, StateError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				h.c.guardedRetrySchedule = []time.Duration{time.Second, 2 * time.Second}
				var guardCloses, stopped atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					return testGuard(func() error { guardCloses.Add(1); return nil }), nil
				}
				h.c.SetOnStopped(func() { stopped.Add(1) })
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				h.next = func(e *fakeEngine) { e.startErr = errors.New("engine unavailable") }
				if err := h.c.SetMode(config.Global); err == nil {
					t.Fatal("expected rebuild and rollback to fail")
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if h.engineCount() != 4 || guardCloses.Load() != 0 || !h.c.Status().Guarded {
					t.Fatal("first unsuccessful retry lost protection")
				}
				if tc.action != nil {
					if err := tc.action(h, o); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(10 * time.Second)
				synctest.Wait()
				st := h.c.Status()
				if h.engineCount() != tc.engines || st.State != tc.state || stopped.Load() != 0 {
					t.Fatalf("got %d engines, stopped = %d, status = %+v", h.engineCount(), stopped.Load(), st)
				}
				if tc.state == StateError {
					if guardCloses.Load() != 0 || !st.Guarded || !st.TUNIPv6 || !strings.Contains(st.LastError, "Network traffic is paused") {
						t.Fatalf("exhausted retries lost protection: guard closes = %d, status = %+v", guardCloses.Load(), st)
					}
				} else if guardCloses.Load() != 1 || st.Guarded {
					t.Fatalf("guard closes = %d, status = %+v", guardCloses.Load(), st)
				}
			})
		})
	}
}

func TestGuardedRetryAfterFailedStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.guardedRetrySchedule = []time.Duration{time.Second}
		o := opts()
		o.TUN = true
		var readyCalls atomic.Int32
		if err := h.c.StartWithReady(o, func() error { readyCalls.Add(1); return nil }); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		o.Mode = config.Global
		if err := h.c.StartWithReady(o, func() error { return errors.New("could not set DNS") }); err == nil || !h.c.Status().Guarded {
			t.Fatalf("failed Start returned %v, status = %+v", err, h.c.Status())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 2 || st.State != StateOn || st.Mode != config.Smart || st.Guarded {
			t.Fatalf("retry after Start: ready = %d, status = %+v", readyCalls.Load(), st)
		}
	})
}

func TestGuardedRetryPreservesProfileAfterFailedSupersedingStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.guardedRetrySchedule = []time.Duration{time.Second}
		previous := opts()
		previous.TUN, previous.Tier = true, failover.Stealth
		var previousCalls atomic.Int32
		if err := h.c.StartWithReady(previous, func() error { previousCalls.Add(1); return nil }); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		since := *h.c.Status().ConnectedSince
		failNextEngineStarts(h, 3)
		if err := h.c.SetMode(config.Global); err == nil || !h.c.Status().Guarded {
			t.Fatalf("original replacement = %v, status = %+v", err, h.c.Status())
		}
		next := previous
		next.Profile.Name, next.Profile.Host, next.Tier = "rejected profile", "rejected.example", failover.Fast
		var rejectedCalls atomic.Int32
		if err := h.c.StartWithReady(next, func() error { rejectedCalls.Add(1); return nil }); err == nil || !h.c.Status().Guarded {
			t.Fatalf("superseding start = %v, status = %+v", err, h.c.Status())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); st.State != StateOn || st.Guarded || st.Profile != previous.Profile.Name ||
			st.Server != previous.Profile.Host || st.TierPreference != string(previous.Tier) ||
			st.ConnectedSince == nil || !st.ConnectedSince.Equal(since) || previousCalls.Load() != 2 || rejectedCalls.Load() != 0 {
			t.Fatalf("retry changed the recovery target: original readiness = %d, rejected readiness = %d, status = %+v",
				previousCalls.Load(), rejectedCalls.Load(), st)
		}
	})
}

func failNextEngineStarts(h *harness, count int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next = func(e *fakeEngine) {
		if count > 0 {
			count--
			e.startErr = errors.New("engine temporarily unavailable")
		}
	}
}

func TestGuardedRetryRejectsLiveEdits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.guardedRetrySchedule = []time.Duration{time.Second}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		failNextEngineStarts(h, 2)
		if err := h.c.SetMode(config.Global); err == nil || !h.c.Status().Guarded {
			t.Fatalf("rebuild = %v, status = %+v", err, h.c.Status())
		}
		h.c.mu.Lock()
		timer, gen := h.c.guardedRetryTimer, h.c.guardedRetryGen
		h.c.mu.Unlock()
		next := o
		next.Mode, next.Tier, next.Profile.Name = config.Global, failover.Stealth, "new profile"
		for _, edit := range []struct {
			name string
			call func() error
		}{
			{"SetMode", func() error { return h.c.SetMode(next.Mode) }},
			{"SetTier", func() error { return h.c.SetTier(string(next.Tier)) }},
			{"ApplyWithReady", func() error {
				return h.c.ApplyWithReady(next, func() error {
					t.Error("rejected edit installed its readiness callback")
					return nil
				})
			}},
		} {
			if err := edit.call(); !errors.Is(err, errGuardedPaused) {
				t.Errorf("guarded %s returned %v, want %v", edit.name, err, errGuardedPaused)
			}
		}
		h.c.mu.Lock()
		sameRetry := timer != nil && timer == h.c.guardedRetryTimer && gen == h.c.guardedRetryGen
		h.c.mu.Unlock()
		if !sameRetry || h.engineCount() != 3 || !h.c.Status().Guarded {
			t.Fatal("live edit disturbed the pending retry")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); st.State != StateOn || st.Guarded || st.Mode != config.Smart ||
			st.TierPreference != string(failover.Auto) || st.Profile != o.Profile.Name || h.engineCount() != 4 {
			t.Fatalf("retry did not restore the previous session: %+v", st)
		}
	})
}

func TestApplyWithReadyRetainsPreviousCallbackOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name             string
		rollbackSucceeds bool
	}{
		{"guarded retry", false},
		{"successful rollback", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				h.c.guardedRetrySchedule = []time.Duration{time.Second}
				o := opts()
				o.TUN = true
				var previousCalls, newCalls atomic.Int32
				if err := h.c.StartWithReady(o, func() error {
					if previousCalls.Add(1) == 2 && !tc.rollbackSucceeds {
						return errors.New("previous readiness temporarily failed")
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				o.Mode = config.Global
				failure := errors.New("new readiness failed")
				err := h.c.ApplyWithReady(o, func() error {
					newCalls.Add(1)
					return failure
				})
				if !errors.Is(err, failure) || newCalls.Load() != 1 || previousCalls.Load() != 2 {
					t.Fatalf("failed apply returned %v after %d new and %d previous readiness calls", err, newCalls.Load(), previousCalls.Load())
				}
				st := h.c.Status()
				wantMode := config.Smart
				if tc.rollbackSucceeds {
					if st.State != StateOn || st.Guarded || st.Mode != config.Smart {
						t.Fatalf("rollback status = %+v", st)
					}
					if err := h.c.SetMode(config.Global); err != nil {
						t.Fatal(err)
					}
					wantMode = config.Global
				} else {
					if st.State != StateError || !st.Guarded {
						t.Fatalf("failed rollback status = %+v", st)
					}
					time.Sleep(time.Second)
					synctest.Wait()
				}
				if st := h.c.Status(); previousCalls.Load() != 3 || newCalls.Load() != 1 ||
					st.State != StateOn || st.Guarded || st.Mode != wantMode {
					t.Fatalf("after rebuild: previous readiness calls = %d, new calls = %d, status = %+v", previousCalls.Load(), newCalls.Load(), st)
				}
			})
		})
	}
}

func TestGuardedRetryUsesFirstReadinessCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.guardedRetrySchedule = []time.Duration{time.Second, time.Second}
		var readyCalls, guardCloses atomic.Int32
		var readySucceeded atomic.Bool
		h.c.startTUNGuard = func() (io.Closer, error) {
			return testGuard(func() error { guardCloses.Add(1); return nil }), nil
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		o.Mode = config.Global
		failure := errors.New("DNS readiness failed")
		err := h.c.ApplyWithReady(o, func() error {
			readyCalls.Add(1)
			if !readySucceeded.Load() {
				return failure
			}
			return nil
		})
		if !errors.Is(err, failure) || readyCalls.Load() != 2 || !h.c.Status().Guarded {
			t.Fatalf("apply or rollback skipped readiness: err = %v, calls = %d, status = %+v", err, readyCalls.Load(), h.c.Status())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 3 || guardCloses.Load() != 0 || st.State != StateError || !st.Guarded {
			t.Fatalf("failed retry lost protection: readiness = %d, guard closes = %d, status = %+v", readyCalls.Load(), guardCloses.Load(), st)
		}
		readySucceeded.Store(true)
		time.Sleep(time.Second)
		synctest.Wait()
		if st := h.c.Status(); readyCalls.Load() != 4 || guardCloses.Load() != 1 || st.State != StateOn || st.Guarded || st.Mode != config.Smart {
			t.Fatalf("successful retry did not commit: readiness = %d, guard closes = %d, status = %+v", readyCalls.Load(), guardCloses.Load(), st)
		}
		h.engine(4).resets()
		synctest.Wait()
		if readyCalls.Load() != 5 {
			t.Fatal("recovered session did not retain the required readiness callback")
		}
	})
}

func TestGuardedRetryConstructionCanBeSuperseded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reconnect bool
		state     string
	}{
		{"stop", false, StateOff},
		{"reconnect", true, StateOn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := time.NewTimer(2 * time.Second)
			defer deadline.Stop()
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				h.c.guardedRetrySchedule = []time.Duration{time.Second}
				var guardCloses, factoryCalls atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					return testGuard(func() error { guardCloses.Add(1); return nil }), nil
				}
				entered := make(chan context.Context, 1)
				orphan := make(chan *fakeEngine, 1)
				release := make(chan struct{})
				finishFactory := sync.OnceFunc(func() { close(release) })
				newEngine := h.c.newEngine
				h.c.newEngine = func(ctx context.Context, opts engine.Options) (engineAPI, error) {
					if factoryCalls.Add(1) != 4 {
						return newEngine(ctx, opts)
					}
					entered <- ctx
					<-release
					instance, err := newEngine(ctx, opts)
					if err == nil {
						orphan <- instance.(*fakeEngine)
					}
					return instance, err
				}
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				defer finishFactory()
				failNextEngineStarts(h, 2)
				if err := h.c.SetMode(config.Global); err == nil || !h.c.Status().Guarded {
					t.Fatalf("rebuild = %v, status = %+v", err, h.c.Status())
				}
				time.Sleep(time.Second)
				synctest.Wait()
				var ctx context.Context
				select {
				case ctx = <-entered:
				default:
					t.Fatal("guarded retry did not reach engine construction")
				}
				o.Profile.Name = "manual reconnect"
				done := make(chan error, 1)
				go func() {
					if tc.reconnect {
						done <- h.c.Start(o)
					} else {
						done <- h.c.Stop()
					}
				}()
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-deadline.C:
					t.Fatal("lifecycle operation waited for the blocked factory")
				}
				synctest.Wait()
				if ctx.Err() != context.Canceled {
					t.Fatal("engine factory context stayed live after cancellation")
				}
				check := func() {
					t.Helper()
					if st := h.c.Status(); st.State != tc.state || st.Guarded || st.TUNIPv6 != tc.reconnect || guardCloses.Load() != 1 ||
						(tc.reconnect && st.Profile != o.Profile.Name) {
						t.Fatalf("guard closes = %d, status = %+v", guardCloses.Load(), st)
					}
				}
				check()
				finishFactory()
				synctest.Wait()
				select {
				case e := <-orphan:
					if e.started.Load() || e.closeCalls.Load() != 1 {
						t.Fatalf("superseded candidate started = %t, closes = %d", e.started.Load(), e.closeCalls.Load())
					}
				default:
					t.Fatal("blocked factory did not return its engine")
				}
				check()
			})
		})
	}
}

func TestGuardedRetryRouteInstallationIsFencedAgainstStop(t *testing.T) {
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		h.c.networkIPv6 = func() bool { return false }
		h.c.guardedRetrySchedule = []time.Duration{time.Second}
		var factoryCalls, guardCloses atomic.Int32
		var routesInstalled, engineClosedBeforeGuard atomic.Bool
		h.c.startTUNGuard = func() (io.Closer, error) {
			return testGuard(func() error {
				engineClosedBeforeGuard.Store(routesInstalled.Load() && h.engine(3).closed.Load())
				guardCloses.Add(1)
				return nil
			}), nil
		}
		entered := make(chan context.Context, 1)
		release := make(chan struct{})
		finishStart := sync.OnceFunc(func() { close(release) })
		newEngine := h.c.newEngine
		h.c.newEngine = func(ctx context.Context, opts engine.Options) (engineAPI, error) {
			instance, err := newEngine(ctx, opts)
			if err == nil && factoryCalls.Add(1) == 4 {
				instance.(*fakeEngine).beforeStart = func() {
					entered <- ctx
					<-release
					routesInstalled.Store(true)
				}
			}
			return instance, err
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		defer finishStart()
		failNextEngineStarts(h, 2)
		if err := h.c.SetMode(config.Global); err == nil || !h.c.Status().Guarded {
			t.Fatalf("rebuild = %v, status = %+v", err, h.c.Status())
		}
		time.Sleep(time.Second)
		synctest.Wait()
		var ctx context.Context
		select {
		case ctx = <-entered:
		default:
			t.Fatal("guarded retry did not reach route installation")
		}
		if h.c.mu.TryLock() {
			h.c.mu.Unlock()
			t.Fatal("route installation ran outside the lifecycle lock")
		}
		done := make(chan error, 1)
		go func() { done <- h.c.Stop() }()
		select {
		case <-ctx.Done():
		case <-deadline.C:
			t.Fatal("Stop did not cancel startup before waiting for the lock")
		}
		select {
		case err := <-done:
			t.Fatalf("Stop returned %v while route installation was blocked", err)
		default:
		}
		if st := h.c.Status(); st.State != StateConnecting || !st.Guarded || guardCloses.Load() != 0 {
			t.Fatalf("Stop released protection during route installation: %+v", st)
		}
		finishStart()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline.C:
			t.Fatal("Stop did not finish after route installation")
		}
		synctest.Wait()
		if st := h.c.Status(); st.State != StateOff || st.Guarded || !engineClosedBeforeGuard.Load() || guardCloses.Load() != 1 ||
			h.engine(3).closeCalls.Load() != 1 {
			t.Fatalf("Stop did not fence startup and cleanup: guard closes = %d, engine closed before guard = %t, status = %+v",
				guardCloses.Load(), engineClosedBeforeGuard.Load(), st)
		}
	})
}

func TestGuardedRetryReadinessCanBeSuperseded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reconnect bool
		state     string
		engines   int
	}{
		{"stop", false, StateOff, 4},
		{"reconnect", true, StateOn, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// This timer runs outside the bubble so mutex contention cannot stop it.
			deadline := time.NewTimer(2 * time.Second)
			defer deadline.Stop()
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				h.c.networkIPv6 = func() bool { return false }
				h.c.guardedRetrySchedule = []time.Duration{time.Second, time.Second}
				var readyCalls, guardCloses atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					return testGuard(func() error { guardCloses.Add(1); return nil }), nil
				}
				entered, release := make(chan struct{}), make(chan struct{})
				finishReady := sync.OnceFunc(func() { close(release) })
				o := opts()
				o.TUN = true
				if err := h.c.StartWithReady(o, func() error {
					if readyCalls.Add(1) == 2 {
						close(entered)
						<-release
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				defer finishReady()
				failNextEngineStarts(h, 2)
				if err := h.c.SetMode(config.Global); err == nil || !h.c.Status().Guarded {
					t.Fatalf("rebuild = %v, status = %+v", err, h.c.Status())
				}
				time.Sleep(time.Second)
				synctest.Wait()
				select {
				case <-entered:
				default:
					t.Fatal("guarded retry did not start readiness")
				}
				retry := h.engine(3)
				if st := h.c.Status(); !st.Guarded || !st.TUNIPv6 || st.State != StateConnecting || guardCloses.Load() != 0 {
					t.Fatalf("readiness in progress lost protection: %+v", st)
				}
				o.Profile.Name = "manual reconnect"
				done := make(chan error, 1)
				go func() {
					if tc.reconnect {
						done <- h.c.StartWithReady(o, func() error {
							if !h.c.Status().Guarded || retry.closeCalls.Load() != 1 {
								t.Error("manual reconnect reached readiness before closing the retry under guard")
							}
							return nil
						})
					} else {
						done <- h.c.Stop()
					}
				}()
				select {
				case err := <-done:
					if err != nil {
						t.Fatal(err)
					}
				case <-deadline.C:
					t.Fatal("lifecycle operation waited for the blocked retry readiness callback")
				}
				check := func() {
					st := h.c.Status()
					if retry.closeCalls.Load() != 1 || guardCloses.Load() != 1 || h.engineCount() != tc.engines ||
						st.State != tc.state || st.Guarded || st.TUNIPv6 != tc.reconnect ||
						(tc.reconnect && st.Profile != o.Profile.Name) {
						t.Fatalf("retry closes = %d, guard closes = %d, engines = %d, status = %+v",
							retry.closeCalls.Load(), guardCloses.Load(), h.engineCount(), st)
					}
				}
				check()
				finishReady()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				check()
			})
		})
	}
}

func TestUnchangedTUNApplyKeepsEngineOnDNSFailure(t *testing.T) {
	h := newHarness()
	o := opts()
	o.TUN = true
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	dnsErr := errors.New("fixture DNS reapply failed")
	if err := h.c.ApplyWithReady(o, func() error { return dnsErr }); !errors.Is(err, dnsErr) {
		t.Fatalf("unchanged Apply returned %v", err)
	}
	if st := h.c.Status(); st.State != StateOn || st.Guarded || h.engineCount() != 1 || h.engine(0).closed.Load() {
		t.Fatalf("failed reapply changed the active engine: %+v", st)
	}
}

func TestTUNRebuildKeepsLiveEngineWhenGuardCannotStart(t *testing.T) {
	h := newHarness()
	o := opts()
	o.TUN = true
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	h.c.startTUNGuard = func() (io.Closer, error) { return nil, errors.New("no guard routes available") }
	if err := h.c.SetMode(config.Global); err == nil {
		t.Fatal("rebuilt without a guard")
	}
	if h.engine(0).closed.Load() || h.engineCount() != 1 || h.c.Status().State != StateOn {
		t.Fatal("guard failure closed working capture")
	}
}

func TestTUNGuardCapturesBothFamiliesWithMoreSpecificRoutes(t *testing.T) {
	options, err := guardTUNOptions()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		addresses []string
		routes    []netip.Prefix
	}{
		{[]string{"192.0.2.1", sysdns.TUNDNSAddress}, options.Inet4RouteAddress},
		{[]string{"2001:db8::1", "fdfe:dcba:9876::2"}, options.Inet6RouteAddress},
	} {
		for _, raw := range test.addresses {
			addr := netip.MustParseAddr(raw)
			if !slices.ContainsFunc(test.routes, func(route netip.Prefix) bool {
				return route.Bits() > 0 && route.Contains(addr)
			}) {
				t.Errorf("guard has no specific route covering %s", addr)
			}
		}
	}
}

func TestSetTierIsLive(t *testing.T) {
	h := newHarness()
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	if err := h.c.SetTier("stealth"); err != nil {
		t.Fatal(err)
	}
	if len(h.engines) != 1 {
		t.Fatal("SetTier rebuilt the engine")
	}
	e := h.engines[0]
	if got := e.selected[len(e.selected)-1]; got != "stealth" {
		t.Fatalf("selected %v", e.selected)
	}
	st := h.c.Status()
	if st.TierPreference != "stealth" || st.Tier != "stealth" {
		t.Fatalf("status %+v", st)
	}
	if !strings.Contains(h.messages(), "Route switched: Fast → Stealth") {
		t.Fatalf("log: %s", h.messages())
	}
	if err := h.c.SetTier("auto"); err != nil {
		t.Fatal(err)
	}
	if h.c.current.controller.Load() == nil {
		t.Fatal("auto must re-enable failover")
	}
	if h.c.SetTier("nope") == nil {
		t.Fatal("accepted a bad tier")
	}
}

func TestFailoverSwitchLogsAndUpdates(t *testing.T) {
	h := newHarness()
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "probe", func() bool { return h.c.Status().LatencyMs != nil })
	s := h.c.current
	if err := s.engine.SelectTier("stealth"); err != nil {
		t.Fatal(err)
	}
	h.c.switched(s, "stealth")
	st := h.c.Status()
	if st.Tier != "stealth" || st.LatencyMs != nil {
		t.Fatalf("status %+v", st)
	}
	h.c.recordRoute(s, "stealth", routeLatency(90*time.Millisecond, true, false))
	if ms := h.c.Status().LatencyMs; ms == nil || *ms != 90 {
		t.Fatalf("latency %v", ms)
	}
	if !strings.Contains(h.messages(), "Route switched: Fast → Stealth (Fast stopped answering)") {
		t.Fatalf("log: %s", h.messages())
	}
}

func TestTestRoutes(t *testing.T) {
	h := newHarness()
	if got := h.c.TestRoutes(context.Background()); len(got) != 0 {
		t.Fatalf("off: %v", got)
	}
	h.next = func(e *fakeEngine) { e.failTier = map[string]bool{"stealth": true} }
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	got := h.c.TestRoutes(context.Background())
	if len(got) != 3 || !got["fast"].OK || got["fast"].Ms != 42 || got["stealth"].OK || !got["rescue"].OK || got["rescue"].Ms != 200 {
		t.Fatalf("routes %+v", got)
	}
	st := h.c.Status()
	if len(st.Routes) != 3 || st.Routes["stealth"].OK || st.LatencyMs == nil || *st.LatencyMs != 42 {
		t.Fatalf("status %+v", st)
	}
	no := opts()
	no.Profile.CDN = ""
	if err := h.c.Start(no); err != nil {
		t.Fatal(err)
	}
	if got := h.c.TestRoutes(context.Background()); len(got) != 2 {
		t.Fatalf("no rescue: %v", got)
	}
}

func TestApplyRebuildsOnlyWhenNeeded(t *testing.T) {
	h := newHarness()
	o := opts()
	if err := h.c.Apply(o); err != nil || len(h.engines) != 0 {
		t.Fatalf("apply while off: %v", err)
	}
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	same := opts()
	same.Tier = failover.Fast
	if err := h.c.Apply(same); err != nil || len(h.engines) != 1 || h.c.Status().Tier != "fast" || h.c.Status().TierPreference != "fast" {
		t.Fatalf("tier-only apply: %v %d", err, len(h.engines))
	}
	rules := same
	rules.Rules = []config.Rule{{Field: "process_name", Match: "curl", Action: "direct"}}
	if err := h.c.Apply(rules); err != nil || len(h.engines) != 2 {
		t.Fatalf("rules apply: %v %d", err, len(h.engines))
	}
	if st := h.c.Status(); st.State != "on" || st.TierPreference != "fast" {
		t.Fatalf("status %+v", st)
	}
	rules.LogLevel = "info"
	if err := h.c.Apply(rules); err != nil || len(h.engines) != 3 {
		t.Fatalf("log level apply: %v", err)
	}
}

func TestDirectModeSkipsFailover(t *testing.T) {
	h := newHarness()
	o := opts()
	o.Mode = "direct"
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	if st := h.c.Status(); st.Tier != "direct" {
		t.Fatalf("tier %q", st.Tier)
	}
	if h.c.current.controller.Load() != nil {
		t.Fatal("failover must not run in direct mode")
	}
	waitFor(t, "log", func() bool { return strings.Contains(h.messages(), "Connected (direct mode") })
	if got := h.c.TestRoutes(context.Background()); len(got) != 0 {
		t.Fatalf("direct: %v", got)
	}
}

func TestEngineConfigureFailure(t *testing.T) {
	h := newHarness()
	h.err = errors.New("bad config at 203.0.113.9")
	err := h.c.Start(opts())
	if err == nil || strings.Contains(err.Error(), "203.0.113.9") {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(h.messages(), "203.0.113.9") {
		t.Fatal("log leaked the raw error")
	}
}

func hasUserRule(e *fakeEngine) bool {
	rules := e.options.Config["route"].(engine.Object)["rules"].([]engine.Object)
	for _, r := range rules {
		if r["domain"] == "example.com" {
			return true
		}
	}
	return false
}

func TestDirectModeIgnoresButKeepsRules(t *testing.T) {
	h := newHarness()
	o := opts()
	o.Rules = []config.Rule{{Field: "domain", Match: "example.com", Action: "proxy"}}
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	if !hasUserRule(h.engines[0]) {
		t.Fatal("rule missing in smart mode")
	}
	if err := h.c.SetMode("direct"); err != nil {
		t.Fatal(err)
	}
	if hasUserRule(h.engines[1]) || h.c.Status().Tier != "direct" {
		t.Fatal("direct mode must ignore rules")
	}
	if err := h.c.SetMode("smart"); err != nil {
		t.Fatal(err)
	}
	if !hasUserRule(h.engines[2]) {
		t.Fatal("rules lost after direct -> smart")
	}
	o.Mode = "direct"
	if err := h.c.Start(o); err != nil || hasUserRule(h.engines[3]) || len(h.c.current.opts.Rules) != 1 {
		t.Fatalf("start in direct: %v", err)
	}
}

func TestDirectModeCanApplyRules(t *testing.T) {
	h := newHarness()
	o := Options{Mode: config.Direct, RulesInDirect: true,
		Rules: []config.Rule{{Field: "domain", Match: "example.com", Action: "block"}}}
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	if !hasUserRule(h.engine(0)) || h.c.Status().Tier != config.Direct || h.c.current.controller.Load() != nil {
		t.Fatal("profile-free direct mode did not apply the block rule")
	}
	o.Rules[0].Action = "proxy"
	o.Profile = opts().Profile
	if err := h.c.Apply(o); err != nil {
		t.Fatal(err)
	}
	if !hasUserRule(h.engine(1)) || h.c.Status().Tier != "fast" || h.c.current.controller.Load() == nil {
		t.Fatal("a proxy rule in direct mode must enable the configured tiers and failover")
	}
}

func TestApplyDetectsProfileKeyChange(t *testing.T) {
	h := newHarness()
	o := opts()
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	o.Profile.Seed[0] = 9
	if err := h.c.Apply(o); err != nil || len(h.engines) != 2 {
		t.Fatalf("key change did not rebuild: %v %d", err, len(h.engines))
	}
}

func TestStopDuringTestRoutes(t *testing.T) {
	h := newHarness()
	h.next = func(e *fakeEngine) { e.block = true }
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	e := h.engines[0]
	done := make(chan map[string]RouteLatency)
	go func() { done <- h.c.TestRoutes(context.Background()) }()
	waitFor(t, "probes in flight", func() bool { return e.inProbe.Load() >= 3 })
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		for _, r := range got {
			if r.OK {
				t.Fatal("cancelled probe reported ok")
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("TestRoutes did not return after Stop")
	}
	if !e.closed.Load() {
		t.Fatal("engine not closed")
	}
}

func TestEventsNeverLogHost(t *testing.T) {
	h := newHarness()
	o := opts()
	o.Profile.Name = ""
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "connect log", func() bool { return strings.Contains(h.messages(), "Connected to server via") })
	if strings.Contains(h.messages(), "origin.example") {
		t.Fatal("host logged")
	}
}

func TestFriendlyTUNFailureComesBeforePortMessages(t *testing.T) {
	tun := Options{TUN: true, Listen: "127.0.0.1:7890"}
	want := "Pipe Helper couldn't create the TUN device. Another VPN may be using it."
	if got := friendly(errors.New("start service: initialize inbound[0]: configure tun interface: device busy"), tun); got != want {
		t.Fatalf("got %q", got)
	}
	if got := friendly(errors.New("configure tun interface: permission denied"), tun); got != want {
		t.Fatalf("got %q", got)
	}
	if got := friendly(errors.New("listen tcp 127.0.0.1:7890: bind: address already in use"), tun); !strings.Contains(got, "already in use") {
		t.Fatalf("got %q", got)
	}
	if got := friendly(errors.New("configure tun interface: permission denied"), Options{}); strings.Contains(got, "TUN") {
		t.Fatalf("non-TUN options must not get the TUN message: %q", got)
	}
}

func engineHasIPv6(e *fakeEngine) bool {
	for _, ob := range e.options.Config["outbounds"].([]engine.Object) {
		if ob["tag"] == "direct" {
			return ob["domain_resolver"].(engine.Object)["strategy"] != "ipv4_only"
		}
	}
	return false
}

func tunHasIPv6(e *fakeEngine) bool {
	return len(e.options.Config["inbounds"].([]engine.Object)[0]["address"].([]string)) == 2
}

// The engine follows the network: IPv6 inside the TUN exactly when the network
// has it, Pipe's own IPv6 only when the user also allows it.
func TestIPv6FollowsTheNetwork(t *testing.T) {
	h := newHarness()
	var network atomic.Bool
	h.c.networkIPv6 = network.Load
	o := opts()
	o.TUN = true
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	if h.engineCount() != 1 || !tunHasIPv6(h.engine(0)) || engineHasIPv6(h.engine(0)) {
		t.Fatal("TUN must capture IPv6 before the physical network gains it")
	}
	if st := h.c.Status(); st.IPv6Available == nil || *st.IPv6Available {
		t.Fatalf("status %+v", st)
	}
	const none = "This network has no IPv6; Pipe uses IPv4."
	h.engine(0).resets() // a network change that keeps IPv4 only
	time.Sleep(50 * time.Millisecond)
	if h.engineCount() != 1 || strings.Count(h.messages(), none) != 1 {
		t.Fatalf("unchanged network rebuilt or logged again: %d engines\n%s", h.engineCount(), h.messages())
	}
	network.Store(true)
	h.engine(0).resets()
	waitFor(t, "IPv6 rebuild", func() bool {
		st := h.c.Status()
		return h.engineCount() == 2 && st.IPv6Available != nil && *st.IPv6Available
	})
	if !tunHasIPv6(h.engine(1)) || !engineHasIPv6(h.engine(1)) || !h.engine(0).closed.Load() {
		t.Fatal("a network with IPv6 must rebuild with IPv6")
	}
	if st := h.c.Status(); st.IPv6Available == nil || !*st.IPv6Available || !strings.Contains(h.messages(), "This network has IPv6 again.") {
		t.Fatalf("status %+v\n%s", st, h.messages())
	}
	o.IPv6 = false // the user's switch: the TUN still carries IPv6, Pipe doesn't use it
	if err := h.c.Apply(o); err != nil {
		t.Fatal(err)
	}
	if last := h.engine(h.engineCount() - 1); !tunHasIPv6(last) || engineHasIPv6(last) {
		t.Fatal("IPv6 off must keep the TUN's IPv6 route and stop using IPv6")
	}
	if body, _ := json.Marshal(h.c.Status()); !strings.Contains(string(body), `"ipv6Available":true`) {
		t.Fatalf("status JSON %s", body)
	}
}

func TestIPv6DisabledFollowsNetworkWithoutRebuild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		var available atomic.Bool
		available.Store(true)
		h.c.networkIPv6 = available.Load
		h.c.startTUNGuard = func() (io.Closer, error) {
			t.Error("IPv6 availability installed a TUN guard with IPv6 disabled")
			return testGuard(func() error { return nil }), nil
		}
		o := opts()
		o.TUN, o.IPv6 = true, false
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		original := h.engine(0)
		for _, tc := range []struct {
			available bool
			message   string
		}{
			{false, "This network has no IPv6; Pipe uses IPv4."},
			{true, "This network has IPv6 again."},
		} {
			available.Store(tc.available)
			original.resets()
			original.resets()
			synctest.Wait()
			if st := h.c.Status(); st.IPv6Available == nil || *st.IPv6Available != tc.available || !st.TUNIPv6 || st.Guarded {
				t.Fatalf("IPv6 available = %t, status = %+v", tc.available, st)
			}
			if h.engineCount() != 1 || original.closed.Load() || strings.Count(h.messages(), tc.message) != 1 {
				t.Fatalf("got %d engines and logs:\n%s", h.engineCount(), h.messages())
			}
		}
	})
}

func TestTUNIPv6DebouncesLossAndGain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		var available atomic.Bool
		available.Store(true)
		h.c.networkIPv6 = available.Load
		h.c.ipv6Every = time.Minute
		h.c.ipv6LossConfirm, h.c.ipv6GainStability = 8*time.Second, 3*time.Second
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		first := h.engine(0)

		available.Store(false)
		first.resets()
		synctest.Wait()
		time.Sleep(4 * time.Second)
		available.Store(true)
		first.resets()
		synctest.Wait()
		if h.c.ipv6Timer != nil {
			t.Fatal("route recovery did not cancel the pending loss")
		}
		time.Sleep(h.c.ipv6LossConfirm)
		synctest.Wait()
		if h.engineCount() != 1 {
			t.Fatal("transient IPv6 loss rebuilt TUN")
		}

		available.Store(false)
		first.resets()
		synctest.Wait()
		time.Sleep(4 * time.Second)
		first.resets() // A repeated notification must keep the original deadline.
		synctest.Wait()
		if h.engineCount() != 1 {
			t.Fatal("rebuilt before confirming IPv6 loss")
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if h.engineCount() != 2 || engineHasIPv6(h.engine(1)) {
			t.Fatal("confirmed IPv6 loss did not rebuild TUN once with IPv4")
		}

		available.Store(true)
		h.engine(1).resets()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if h.engineCount() != 2 {
			t.Fatal("rebuilt before IPv6 gain stabilized")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if h.engineCount() != 3 || !engineHasIPv6(h.engine(2)) {
			t.Fatal("stable IPv6 gain did not rebuild TUN once with IPv6")
		}
	})
}

func TestTUNIPv6RetriesGuardPreflight(t *testing.T) {
	for _, tc := range []struct {
		name string
		wake bool
	}{
		{"wake rearms retries", true},
		{"target flip rearms retries", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				wakes := injectWake(h.c)
				h.c.wakeEvery, h.c.ipv6Every = time.Second, time.Second
				h.c.ipv6GainStability = 3 * time.Second
				h.c.strandedPreflightRetrySchedule = []time.Duration{2 * time.Second, 5 * time.Second, 7 * time.Second}
				h.next = func(e *fakeEngine) { e.uplink = "en0" }
				var available, guardAvailable atomic.Bool
				h.c.networkIPv6 = available.Load
				var attempts atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					attempts.Add(1)
					if !guardAvailable.Load() {
						return nil, errors.New("fixture guard route conflict")
					}
					return testGuard(func() error { return nil }), nil
				}
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				original := h.engine(0)
				advance := func(delay time.Duration) {
					time.Sleep(delay)
					synctest.Wait()
				}
				checkOriginal := func(want int32) {
					t.Helper()
					if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || original.closed.Load() || st.State != StateOn || st.Guarded {
						t.Fatalf("attempts = %d, want %d, engines = %d, status = %+v", attempts.Load(), want, h.engineCount(), st)
					}
				}
				available.Store(true)
				firstAttempt := h.c.ipv6Every + h.c.ipv6GainStability
				advance(firstAttempt - time.Millisecond)
				checkOriginal(0)
				advance(time.Millisecond)
				want := int32(1)
				checkOriginal(want)
				for _, delay := range h.c.strandedPreflightRetrySchedule {
					advance(max(h.c.ipv6GainStability, delay) - time.Millisecond)
					checkOriginal(want)
					advance(time.Millisecond)
					want++
					checkOriginal(want)
				}
				advance(2*time.Minute + time.Second)
				checkOriginal(want)

				if tc.wake {
					wakes <- time.Minute
				} else {
					available.Store(false)
					advance(h.c.ipv6Every)
					checkOriginal(want)
					available.Store(true)
				}
				advance(firstAttempt)
				want++
				checkOriginal(want)
				guardAvailable.Store(true)
				advance(max(h.c.ipv6GainStability, h.c.strandedPreflightRetrySchedule[0]))
				want++
				advance(2 * time.Minute)
				if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 2 || !original.closed.Load() || !engineHasIPv6(h.engine(1)) ||
					st.State != StateOn || st.Guarded || st.IPv6Available == nil || !*st.IPv6Available {
					t.Fatalf("after rearm: attempts = %d, want %d, engines = %d, status = %+v", attempts.Load(), want, h.engineCount(), st)
				}
			})
		})
	}
}

func TestTUNIPv6AndStrandedShareGuardPreflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		injectWake(h.c)
		h.c.wakeEvery, h.c.ipv6Every = time.Second, time.Second
		h.c.strandedDefaultDelay, h.c.ipv6GainStability = 3*time.Second, 3*time.Second
		h.c.strandedPreflightRetrySchedule = []time.Duration{1500 * time.Millisecond, 8 * time.Second}
		h.c.hostHasIPv4Default = func() bool { return true }
		var available atomic.Bool
		h.c.networkIPv6 = available.Load
		var attempts atomic.Int32
		h.c.startTUNGuard = func() (io.Closer, error) {
			attempts.Add(1)
			return nil, errors.New("fixture guard route conflict")
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		start := time.Now()
		checkAt := func(elapsed time.Duration, want int32) {
			t.Helper()
			time.Sleep(time.Until(start.Add(elapsed)))
			synctest.Wait()
			if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || h.engine(0).closed.Load() || st.State != StateOn || st.Guarded {
				t.Fatalf("at %s: attempts = %d, want %d, engines = %d, status = %+v", elapsed, attempts.Load(), want, h.engineCount(), st)
			}
		}
		available.Store(true)
		h.engine(0).resets()
		synctest.Wait()
		checkAt(3*time.Second, 1) // IPv6 failure starts the shared backoff.
		checkAt(4*time.Second, 1)
		checkAt(5*time.Second, 2) // Stranded recovery consumes the second delay.
		if !strings.Contains(h.messages(), "Stranded uplink rebuild preflight failed") {
			t.Fatal("stranded recovery did not use the shared retry")
		}
		checkAt(6*time.Second, 2) // The pending IPv6 timer must honor the newer deadline.
		checkAt(12*time.Second, 2)
		checkAt(13*time.Second, 3)
		checkAt(3*time.Minute, 3) // Both rebuild paths honor exhaustion.
	})
}

func TestTUNHandoffSharesGuardPreflightInBothOrders(t *testing.T) {
	for _, tc := range []struct {
		name         string
		uplink       string
		changeAt     time.Duration
		ipv6Debounce time.Duration
		firstGuardAt time.Duration
	}{
		{
			name:         "stranded check first",
			changeAt:     3 * time.Second,
			ipv6Debounce: time.Second + 250*time.Millisecond,
			firstGuardAt: 4 * time.Second,
		},
		{
			name:         "IPv6 timer first",
			uplink:       "en0",
			changeAt:     time.Second,
			ipv6Debounce: 250 * time.Millisecond,
			firstGuardAt: time.Second + 250*time.Millisecond,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				injectWake(h.c)
				h.c.wakeEvery, h.c.strandedDefaultDelay = time.Second, 3*time.Second
				h.c.ipv6Every, h.c.ipv6GainStability = time.Minute, tc.ipv6Debounce
				h.c.hostHasIPv4Default = func() bool { return true }
				h.next = func(e *fakeEngine) { e.uplink = tc.uplink }
				var available atomic.Bool
				h.c.networkIPv6 = available.Load
				var attempts atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					attempts.Add(1)
					return nil, errors.New("fixture guard route conflict")
				}
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				original := h.engine(0)
				start := time.Now()
				checkAt := func(elapsed time.Duration, want int32) {
					t.Helper()
					time.Sleep(time.Until(start.Add(elapsed)))
					synctest.Wait()
					if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || original.closed.Load() || st.State != StateOn || st.Guarded {
						t.Fatalf("at %s: preflight attempts = %d, want %d, engines = %d, status = %+v", elapsed, attempts.Load(), want, h.engineCount(), st)
					}
				}
				checkAt(tc.changeAt, 0)
				original.mu.Lock()
				original.uplink = ""
				original.mu.Unlock()
				available.Store(true)
				original.resets()
				synctest.Wait()
				checkAt(tc.firstGuardAt, 1)
				checkAt(tc.changeAt+tc.ipv6Debounce, 1)
				retryAt := tc.firstGuardAt
				for i, delay := range []time.Duration{5 * time.Second, 10 * time.Second, 15 * time.Second} {
					retryAt += delay
					checkAt(retryAt-time.Millisecond, int32(i+1))
					checkAt(retryAt, int32(i+2))
				}
				checkAt(3*time.Minute, 4)
			})
		})
	}
}

func TestIPv4StrandingRearmsExhaustedIPv6Preflight(t *testing.T) {
	for _, tc := range []struct {
		name   string
		uplink string
	}{
		{"healthy uplink disappears", "en0"},
		{"host default route returns", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				injectWake(h.c)
				h.c.wakeEvery, h.c.strandedDefaultDelay = time.Second, 3*time.Second
				h.c.ipv6Every = time.Minute
				h.next = func(e *fakeEngine) { e.uplink = tc.uplink }
				var hostRoute, ipv6Available, guardAvailable atomic.Bool
				hostRoute.Store(tc.uplink != "")
				var hostChecks, attempts atomic.Int32
				h.c.hostHasIPv4Default = func() bool {
					hostChecks.Add(1)
					return hostRoute.Load()
				}
				h.c.networkIPv6 = ipv6Available.Load
				h.c.startTUNGuard = func() (io.Closer, error) {
					attempts.Add(1)
					if !guardAvailable.Load() {
						return nil, errors.New("fixture guard route conflict")
					}
					return testGuard(func() error { return nil }), nil
				}
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				original := h.engine(0)
				advance := func(delay time.Duration) {
					time.Sleep(delay)
					synctest.Wait()
				}
				checkOriginal := func(want int32) {
					t.Helper()
					if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || original.closed.Load() || st.State != StateOn || st.Guarded {
						t.Fatalf("preflight attempts = %d, want %d, engines = %d, status = %+v", attempts.Load(), want, h.engineCount(), st)
					}
				}
				advance(h.c.wakeEvery)
				ipv6Available.Store(true)
				original.resets()
				synctest.Wait()
				checkOriginal(1)
				for _, delay := range h.c.strandedPreflightRetrySchedule {
					advance(delay)
				}
				const exhausted = 4
				checkOriginal(exhausted)
				guardAvailable.Store(true)
				advance(2 * time.Minute)
				checkOriginal(exhausted)
				if tc.uplink != "" && hostChecks.Load() != 0 {
					t.Fatalf("healthy uplink triggered %d host route checks", hostChecks.Load())
				}

				original.mu.Lock()
				original.uplink = ""
				original.mu.Unlock()
				hostRoute.Store(true)
				advance(h.c.wakeEvery + h.c.strandedDefaultDelay - time.Millisecond)
				checkOriginal(exhausted)
				advance(time.Millisecond)
				if st := h.c.Status(); attempts.Load() != exhausted+1 || h.engineCount() != 2 || !original.closed.Load() ||
					st.State != StateOn || st.Guarded || !strings.Contains(h.messages(), "Rebuilding session to recover the missing uplink") {
					t.Fatalf("after IPv4 stranding: preflight attempts = %d, engines = %d, status = %+v", attempts.Load(), h.engineCount(), st)
				}
				advance(2 * time.Minute)
				if attempts.Load() != exhausted+1 || h.engineCount() != 2 {
					t.Fatalf("IPv4 outage rebuilt again: preflight attempts = %d, engines = %d", attempts.Load(), h.engineCount())
				}
			})
		})
	}
}

func TestIPv4UplinkRecoveryRearmsIPv6AfterStrandedPreflightExhaustion(t *testing.T) {
	for _, tc := range []struct {
		name           string
		waitForWatcher bool
	}{
		{"wake watcher observes recovery", true},
		{"network callback before next wake tick", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				injectWake(h.c)
				h.c.wakeEvery, h.c.strandedDefaultDelay = time.Second, 3*time.Second
				h.c.ipv6Every = time.Hour
				h.c.hostHasIPv4Default = func() bool { return true }
				var available, guardAvailable atomic.Bool
				h.c.networkIPv6 = available.Load
				var attempts atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					attempts.Add(1)
					if !guardAvailable.Load() {
						return nil, errors.New("fixture guard route conflict")
					}
					return testGuard(func() error { return nil }), nil
				}
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				original := h.engine(0)
				advance := func(delay time.Duration) {
					time.Sleep(delay)
					synctest.Wait()
				}
				checkOriginal := func(want int32) {
					t.Helper()
					if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || original.closed.Load() || st.State != StateOn || st.Guarded {
						t.Fatalf("preflight attempts = %d, want %d, engines = %d, status = %+v", attempts.Load(), want, h.engineCount(), st)
					}
				}
				advance(h.c.wakeEvery + h.c.strandedDefaultDelay)
				checkOriginal(1)
				for i, delay := range h.c.strandedPreflightRetrySchedule {
					advance(delay)
					checkOriginal(int32(i + 2))
				}
				// A new IPv6 target shares exhaustion while the uplink is missing.
				guardAvailable.Store(true)
				available.Store(true)
				original.resets()
				synctest.Wait()
				checkOriginal(4)
				available.Store(false)
				original.resets()
				synctest.Wait()
				original.mu.Lock()
				original.uplink = "en0"
				original.mu.Unlock()
				if tc.waitForWatcher {
					advance(h.c.wakeEvery)
					checkOriginal(4)
					h.c.mu.Lock()
					reset := h.c.strandedPreflightRetries == 0 && h.c.strandedPreflightRetryAt.IsZero() && !h.c.ipv6PreflightExhausted &&
						!h.c.strandedPreflightFailed && !h.c.strandedPreflightFailedHint.Load()
					h.c.mu.Unlock()
					if !reset {
						t.Fatal("healthy wake tick did not clear the IPv4 preflight budget")
					}
				}
				available.Store(true)
				original.resets()
				synctest.Wait()
				if st := h.c.Status(); attempts.Load() != 5 || h.engineCount() != 2 || !original.closed.Load() || !engineHasIPv6(h.engine(1)) ||
					st.State != StateOn || st.Guarded {
					t.Fatalf("after uplink recovery: preflight attempts = %d, engines = %d, status = %+v", attempts.Load(), h.engineCount(), st)
				}
			})
		})
	}
}

func TestFailedIPv6TargetStaysCappedAfterUplinkRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		injectWake(h.c)
		h.c.wakeEvery, h.c.strandedDefaultDelay = time.Second, 3*time.Second
		// The first deadline falls between wake ticks, so IPv6 takes the retry.
		h.c.strandedPreflightRetrySchedule = []time.Duration{5*time.Second + 250*time.Millisecond, 10 * time.Second, 15 * time.Second}
		h.c.hostHasIPv4Default = func() bool { return true }
		var available, guardAvailable atomic.Bool
		h.c.networkIPv6 = available.Load
		var attempts atomic.Int32
		h.c.startTUNGuard = func() (io.Closer, error) {
			attempts.Add(1)
			if !guardAvailable.Load() {
				return nil, errors.New("fixture guard route conflict")
			}
			return testGuard(func() error { return nil }), nil
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		original := h.engine(0)
		advance := func(delay time.Duration) {
			time.Sleep(delay)
			synctest.Wait()
		}
		checkOriginal := func(want int32) {
			t.Helper()
			if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || original.closed.Load() || st.State != StateOn || st.Guarded {
				t.Fatalf("preflight attempts = %d, want %d, engines = %d, status = %+v", attempts.Load(), want, h.engineCount(), st)
			}
		}
		advance(h.c.wakeEvery + h.c.strandedDefaultDelay)
		checkOriginal(1)
		available.Store(true)
		original.resets()
		synctest.Wait()
		for i, delay := range h.c.strandedPreflightRetrySchedule {
			advance(delay)
			checkOriginal(int32(i + 2))
		}
		h.c.mu.Lock()
		exhaustedIPv6 := h.c.strandedPreflightFailed && h.c.ipv6PreflightFailed && h.c.ipv6PreflightTarget && h.c.ipv6PreflightExhausted
		h.c.mu.Unlock()
		if !exhaustedIPv6 {
			t.Fatal("IPv6 did not exhaust the shared budget")
		}
		guardAvailable.Store(true)
		original.mu.Lock()
		original.uplink = "en0"
		original.mu.Unlock()
		original.resets()
		synctest.Wait()
		checkOriginal(4)
		advance(2 * time.Minute)
		checkOriginal(4)

		available.Store(false)
		original.resets()
		synctest.Wait()
		checkOriginal(4)
		available.Store(true)
		original.resets()
		synctest.Wait()
		if st := h.c.Status(); attempts.Load() != 5 || h.engineCount() != 2 || !original.closed.Load() || !engineHasIPv6(h.engine(1)) ||
			st.State != StateOn || st.Guarded {
			t.Fatalf("after distinct IPv6 gain: preflight attempts = %d, engines = %d, status = %+v", attempts.Load(), h.engineCount(), st)
		}
	})
}

func TestIPv6TargetReversalPreservesStrandedPreflightBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		injectWake(h.c)
		h.c.wakeEvery, h.c.strandedDefaultDelay = time.Second, 3*time.Second
		// The first deadline falls between wake ticks, so IPv6 takes the retry.
		h.c.strandedPreflightRetrySchedule = []time.Duration{5*time.Second + 250*time.Millisecond, 10 * time.Second, 15 * time.Second}
		h.c.hostHasIPv4Default = func() bool { return true }
		var available, guardAvailable atomic.Bool
		h.c.networkIPv6 = available.Load
		var attempts atomic.Int32
		h.c.startTUNGuard = func() (io.Closer, error) {
			attempts.Add(1)
			if !guardAvailable.Load() {
				return nil, errors.New("fixture guard route conflict")
			}
			return testGuard(func() error { return nil }), nil
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		original := h.engine(0)
		advance := func(delay time.Duration) {
			time.Sleep(delay)
			synctest.Wait()
		}
		checkOriginal := func(want int32) {
			t.Helper()
			if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || original.closed.Load() || st.State != StateOn || st.Guarded {
				t.Fatalf("preflight attempts = %d, want %d, engines = %d, status = %+v", attempts.Load(), want, h.engineCount(), st)
			}
		}
		advance(h.c.wakeEvery + h.c.strandedDefaultDelay)
		checkOriginal(1)
		available.Store(true)
		original.resets()
		synctest.Wait()
		for i, delay := range h.c.strandedPreflightRetrySchedule {
			advance(delay)
			checkOriginal(int32(i + 2))
		}
		h.c.mu.Lock()
		sharedBudgetExhausted := h.c.strandedPreflightFailed && h.c.ipv6PreflightFailed && h.c.preflightRetriesExhausted()
		h.c.mu.Unlock()
		if !sharedBudgetExhausted {
			t.Fatal("stranded and IPv6 preflights did not exhaust the shared budget")
		}

		available.Store(false)
		original.resets()
		synctest.Wait()
		checkOriginal(4)
		available.Store(true)
		original.resets()
		advance(2 * time.Minute)
		checkOriginal(4)

		guardAvailable.Store(true)
		original.mu.Lock()
		original.uplink = "en0"
		original.mu.Unlock()
		original.resets()
		synctest.Wait()
		if st := h.c.Status(); attempts.Load() != 5 || h.engineCount() != 2 || !original.closed.Load() || !engineHasIPv6(h.engine(1)) ||
			st.State != StateOn || st.Guarded {
			t.Fatalf("after uplink recovery: preflight attempts = %d, engines = %d, status = %+v", attempts.Load(), h.engineCount(), st)
		}
	})
}

func TestIPv6FirstStrandingRetainsPreflightBudget(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		hostRouteDuringPreflight bool
	}{
		{"host route present throughout", true},
		{"host route returns before IPv6 reversal", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness()
				injectWake(h.c)
				defaults := New(nil)
				h.c.ipv6GainStability, h.c.ipv6LossConfirm = defaults.ipv6GainStability, defaults.ipv6LossConfirm
				var hostRoute, available, guardAvailable atomic.Bool
				hostRoute.Store(tc.hostRouteDuringPreflight)
				h.c.hostHasIPv4Default = hostRoute.Load
				h.c.networkIPv6 = available.Load
				var attempts atomic.Int32
				h.c.startTUNGuard = func() (io.Closer, error) {
					attempts.Add(1)
					if !guardAvailable.Load() {
						return nil, errors.New("fixture guard route conflict")
					}
					return testGuard(func() error { return nil }), nil
				}
				o := opts()
				o.TUN = true
				if err := h.c.Start(o); err != nil {
					t.Fatal(err)
				}
				defer h.c.Stop()
				synctest.Wait()
				original := h.engine(0)
				advance := func(delay time.Duration) {
					time.Sleep(delay)
					synctest.Wait()
				}
				checkOriginal := func(want int32) {
					t.Helper()
					if st := h.c.Status(); attempts.Load() != want || h.engineCount() != 1 || original.closed.Load() || st.State != StateOn || st.Guarded {
						t.Fatalf("preflight attempts = %d, want %d, engines = %d, status = %+v", attempts.Load(), want, h.engineCount(), st)
					}
				}
				// IPv6's timer expires at 3.25s, before the stranded check at 6s.
				advance(250 * time.Millisecond)
				available.Store(true)
				original.resets()
				synctest.Wait()
				advance(h.c.ipv6GainStability)
				checkOriginal(1)
				for i, delay := range h.c.strandedPreflightRetrySchedule {
					advance(delay)
					checkOriginal(int32(i + 2))
				}
				if strings.Contains(h.messages(), "Stranded uplink rebuild preflight failed") {
					t.Fatal("stranded recovery attempted preflight before IPv6 exhausted the budget")
				}
				h.c.mu.Lock()
				strandedFailure, strandedHint := h.c.strandedPreflightFailed, h.c.strandedPreflightFailedHint.Load()
				h.c.mu.Unlock()
				if strandedFailure != tc.hostRouteDuringPreflight || strandedHint != strandedFailure {
					t.Fatalf("stranded preflight failure = %t, hint = %t, want both %t", strandedFailure, strandedHint, tc.hostRouteDuringPreflight)
				}

				hostRoute.Store(true)
				available.Store(false)
				original.resets()
				synctest.Wait()
				available.Store(true)
				original.resets()
				advance(2 * time.Minute)
				checkOriginal(4)

				guardAvailable.Store(true)
				original.mu.Lock()
				original.uplink = "en0"
				original.mu.Unlock()
				original.resets()
				synctest.Wait()
				checkOriginal(4)
				advance(h.c.ipv6GainStability)
				if st := h.c.Status(); attempts.Load() != 5 || h.engineCount() != 2 || !original.closed.Load() || !engineHasIPv6(h.engine(1)) ||
					st.State != StateOn || st.Guarded {
					t.Fatalf("after uplink recovery: preflight attempts = %d, engines = %d, status = %+v", attempts.Load(), h.engineCount(), st)
				}
			})
		})
	}
}

func TestOfflineIPv6ReversalRearmsStrandedPreflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		injectWake(h.c)
		h.c.ipv6GainStability = New(nil).ipv6GainStability
		var hostRoute, available, guardAvailable atomic.Bool
		hostRoute.Store(true)
		h.c.hostHasIPv4Default = hostRoute.Load
		h.c.networkIPv6 = available.Load
		var attempts atomic.Int32
		h.c.startTUNGuard = func() (io.Closer, error) {
			attempts.Add(1)
			if !guardAvailable.Load() {
				return nil, errors.New("fixture guard route conflict")
			}
			return testGuard(func() error { return nil }), nil
		}
		o := opts()
		o.TUN = true
		if err := h.c.Start(o); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		synctest.Wait()
		original := h.engine(0)
		advance := func(delay time.Duration) {
			time.Sleep(delay)
			synctest.Wait()
		}
		// Put IPv6 preflights between wake ticks while the uplink stays empty.
		advance(250 * time.Millisecond)
		available.Store(true)
		original.resets()
		synctest.Wait()
		advance(h.c.ipv6GainStability)
		for _, delay := range h.c.strandedPreflightRetrySchedule {
			advance(delay)
		}
		h.c.mu.Lock()
		exhausted := h.c.strandedPreflightFailed && h.c.ipv6PreflightFailed && h.c.preflightRetriesExhausted()
		h.c.mu.Unlock()
		if attempts.Load() != 4 || h.engineCount() != 1 || original.closed.Load() || !exhausted {
			t.Fatalf("IPv6 did not exhaust the stranded preflight budget: attempts = %d, engines = %d", attempts.Load(), h.engineCount())
		}

		// Only the network callback sees the host offline between wake ticks.
		hostRoute.Store(false)
		available.Store(false)
		original.resets()
		synctest.Wait()
		hostRoute.Store(true)
		guardAvailable.Store(true)
		advance(h.c.wakeEvery)
		if st := h.c.Status(); attempts.Load() != 5 || h.engineCount() != 2 || !original.closed.Load() || engineHasIPv6(h.engine(1)) ||
			st.State != StateOn || st.Guarded {
			t.Fatalf("after short offline handoff: attempts = %d, engines = %d, status = %+v", attempts.Load(), h.engineCount(), st)
		}
	})
}

func TestProxyIPv6RebuildsImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness()
		var available atomic.Bool
		available.Store(true)
		h.c.networkIPv6 = available.Load
		h.c.ipv6LossConfirm, h.c.ipv6GainStability = time.Minute, time.Minute
		if err := h.c.Start(opts()); err != nil {
			t.Fatal(err)
		}
		defer h.c.Stop()
		available.Store(false)
		h.engine(0).resets()
		synctest.Wait()
		if h.engineCount() != 2 || engineHasIPv6(h.engine(1)) || h.c.Status().Guarded {
			t.Fatal("proxy session did not rebuild immediately after IPv6 loss")
		}
	})
}

// IPv6 that appears without a network callback is found by the periodic check.
func TestIPv6PeriodicCheck(t *testing.T) {
	h := newHarness()
	var network atomic.Bool
	h.c.networkIPv6, h.c.ipv6Every = network.Load, 10*time.Millisecond
	o := opts()
	o.TUN = true
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	time.Sleep(50 * time.Millisecond)
	if h.engineCount() != 1 {
		t.Fatalf("unchanged network rebuilt: %d engines", h.engineCount())
	}
	network.Store(true)
	waitFor(t, "periodic IPv6 rebuild", func() bool {
		st := h.c.Status()
		return h.engineCount() == 2 && st.IPv6Available != nil && *st.IPv6Available
	})
	time.Sleep(50 * time.Millisecond)
	if h.engineCount() != 2 || !tunHasIPv6(h.engine(1)) {
		t.Fatalf("expected one rebuild with IPv6: %d engines", h.engineCount())
	}
}

func TestTUNRefusesUnprotectedIPv6Fallback(t *testing.T) {
	h := newHarness()
	h.c.networkIPv6, h.c.ipv6Every = func() bool { return true }, 10*time.Millisecond
	h.next = func(e *fakeEngine) {
		if tunHasIPv6(e) {
			e.startErr = errors.New("add IPv6 address: permission denied")
		}
	}
	o := opts()
	o.TUN = true
	if err := h.c.Start(o); err == nil || h.engineCount() != 1 || h.c.Status().State == StateOn {
		h.c.Stop()
		t.Fatalf("IPv6 capture failure result: %v, %d engines", err, h.engineCount())
	}
}

func TestTierNotificationsFollowAutoAndRebuild(t *testing.T) {
	h := newHarness()
	var network atomic.Bool
	h.c.networkIPv6 = network.Load
	tiers := make(chan failover.Tier, 5)
	h.c.settings.OnTier = func(tier failover.Tier) { tiers <- tier }
	h.next = func(e *fakeEngine) { e.failTier = map[string]bool{"fast": true} }
	checkTier := func(want failover.Tier) {
		t.Helper()
		select {
		case got := <-tiers:
			if got != want || h.c.Status().Tier != string(want) {
				t.Fatalf("tier event %q, status %+v, want %q", got, h.c.Status(), want)
			}
		case <-time.After(time.Second):
			t.Fatalf("missing tier event %q", want)
		}
	}
	readyCalls := 0
	if err := h.c.StartWithReady(opts(), func() error {
		readyCalls++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	checkTier(failover.Fast)
	h.engine(0).options.ObserveTraffic()
	checkTier(failover.Stealth)
	network.Store(true)
	h.engine(0).resets()
	checkTier(failover.Fast)
	if !h.engine(0).closed.Load() || h.engineCount() != 2 || !h.engine(1).started.Load() || readyCalls != 1 {
		t.Fatal("rebuild must close the previous engine, start the new engine and keep setup once per start")
	}
	if err := h.c.SetTier("rescue"); err != nil {
		t.Fatal(err)
	}
	checkTier(failover.Rescue)
}

func TestFailoverErrorNotification(t *testing.T) {
	h := newHarness()
	want := errors.New("could not select tier")
	h.next = func(e *fakeEngine) {
		e.failTier = map[string]bool{"fast": true}
		e.selectErr = want
	}
	failures := make(chan error, 1)
	h.c.settings.OnFailoverError = func(err error) { failures <- err }
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	defer h.c.Stop()
	h.engine(0).options.ObserveTraffic()
	select {
	case got := <-failures:
		if !errors.Is(got, want) || h.c.Status().LastError == "" {
			t.Fatalf("failover error %v, status %+v", got, h.c.Status())
		}
	case <-time.After(time.Second):
		t.Fatal("missing automatic selection error")
	}
}

// A network change that arrives after Stop must not rebuild anything.
func TestIPv6ChangeAfterStop(t *testing.T) {
	h := newHarness()
	var network atomic.Bool
	h.c.networkIPv6 = network.Load
	if err := h.c.Start(opts()); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
	network.Store(true)
	h.engine(0).resets()
	time.Sleep(50 * time.Millisecond)
	if h.engineCount() != 1 || h.c.Status().State != StateOff || h.c.Status().IPv6Available != nil {
		t.Fatalf("closed session rebuilt: %d engines, %+v", h.engineCount(), h.c.Status())
	}
}

// Apps cache fake IPs, so every engine the controller builds shares one table.
func TestSessionsShareFakeIP(t *testing.T) {
	h := newHarness()
	o := opts()
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	o.IPv6 = !o.IPv6
	if err := h.c.Apply(o); err != nil {
		t.Fatal(err)
	}
	first, second := h.engine(0).options.FakeIP, h.engine(h.engineCount()-1).options.FakeIP
	if first == nil || first != second || h.engineCount() < 2 {
		t.Fatalf("rebuild did not share the fake-IP table: %p %p (%d engines)", first, second, h.engineCount())
	}
	if err := h.c.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Start(o); err != nil {
		t.Fatal(err)
	}
	if next := h.engine(h.engineCount() - 1).options.FakeIP; next != first {
		t.Fatalf("stop and start must keep the fake-IP table: %p %p", first, next)
	}
}

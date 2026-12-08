// SPDX-License-Identifier: GPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestProbeExtraTime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra time.Duration
	}{
		{"default", 0},
		{"with extra time", time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var budgets []time.Duration
				c, err := New(Options{
					Tiers:          Available(false),
					ExtraProbeTime: tc.extra,
					Select:         func(Tier) error { return nil },
					Probe: func(ctx context.Context, _ Tier, _ bool) (bool, error) {
						deadline, ok := ctx.Deadline()
						if !ok {
							t.Error("probe has no deadline")
						}
						budgets = append(budgets, time.Until(deadline))
						return false, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, burst := range []bool{false, true} {
					if _, err := c.probe(t.Context(), 0, burst); err != nil {
						t.Fatal(err)
					}
				}
				if want := []time.Duration{probeTimeout + tc.extra, burstTimeout + tc.extra}; !slices.Equal(budgets, want) {
					t.Fatalf("probe budgets %v, want %v", budgets, want)
				}
			})
		})
	}
}

func TestTierPriorityAndCooldown(t *testing.T) {
	now := time.Unix(0, 0)
	unhealthy := map[Tier]bool{Fast: true}
	var selected []Tier
	var bursts []Tier
	c, err := New(Options{
		Tiers: Available(true), Now: func() time.Time { return now },
		Select: func(tier Tier) error { selected = append(selected, tier); return nil },
		Probe: func(_ context.Context, tier Tier, burst bool) (bool, error) {
			if burst {
				bursts = append(bursts, tier)
			}
			if unhealthy[tier] {
				return false, errors.New("unhealthy")
			}
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(times int) {
		t.Helper()
		for range times {
			if err := c.check(t.Context(), false); err != nil {
				t.Fatal(err)
			}
		}
	}
	check(2)
	if len(selected) != 0 {
		t.Fatal("demoted before three failures")
	}
	check(1)
	if !slices.Equal(selected, []Tier{Stealth}) {
		t.Fatalf("expected stealth, got %v", selected)
	}
	unhealthy[Fast] = false
	now = now.Add(5*time.Minute - time.Second)
	check(4)
	if len(selected) != 1 {
		t.Fatal("promoted within cooldown")
	}
	now = now.Add(time.Second)
	check(2)
	if len(selected) != 1 {
		t.Fatal("promoted before three clean probes")
	}
	check(1)
	if !slices.Equal(selected, []Tier{Stealth, Fast}) || !slices.Equal(bursts, []Tier{Fast}) {
		t.Fatalf("expected fast after a burst, got %v and bursts %v", selected, bursts)
	}
	check(30)
	if !slices.Equal(bursts, []Tier{Fast}) {
		t.Fatalf("active health checks sent extra bursts: %v", bursts)
	}
	unhealthy[Fast], unhealthy[Stealth] = true, true
	check(3)
	if !slices.Equal(selected, []Tier{Stealth, Fast, Rescue}) {
		t.Fatalf("expected rescue after both failures, got %v", selected)
	}
	if retry := c.tiers[0].retryAfter.Sub(now); retry != 15*time.Minute {
		t.Fatalf("second fast cooldown = %v", retry)
	}
}

func TestNetworkChangeAndStall(t *testing.T) {
	var selected Tier
	stall := true
	c, err := New(Options{
		Tiers:  Available(true),
		Select: func(tier Tier) error { selected = tier; return nil },
		Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
			if tier == Fast && stall {
				return true, errors.New("stalled download")
			}
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.check(t.Context(), false); err != nil || selected != Stealth {
		t.Fatalf("stall did not immediately demote fast: %v, %v", selected, err)
	}
	stall = false
	c.Reset()
	<-c.resetWake
	if err := c.networkChanged(t.Context()); err != nil || selected != Fast || c.tiers[0].backoff != 0 {
		t.Fatalf("reset did not restore strict tier priorities: %v, %v", selected, err)
	}
}

func TestDialFailureStreak(t *testing.T) {
	dialErr := errors.New("Fast dial failed")
	var selected Tier
	c, err := New(Options{
		Tiers: Available(false), Select: func(tier Tier) error { selected = tier; return nil },
		Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
			if tier == Fast {
				return false, dialErr
			}
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		c.ObserveFastDial(dialErr)
	}
	c.ObserveFastDial(nil)
	for range 2 {
		c.ObserveFastDial(dialErr)
	}
	if err := c.check(t.Context(), false); err != nil || selected != "" {
		t.Fatalf("demoted on non-consecutive dial failures: %v, %v", selected, err)
	}
	c.ObserveFastDial(dialErr)
	if err := c.check(t.Context(), false); err != nil || selected != Stealth {
		t.Fatalf("did not demote after three dial failures: %v, %v", selected, err)
	}
}

func TestDialFailuresConfirmFastHealth(t *testing.T) {
	for _, test := range []struct {
		name       string
		fastErr    error
		wantActive Tier
		wantRetire int
	}{
		{name: "healthy Fast", wantActive: Fast},
		{name: "failed Fast", fastErr: errors.New("Fast probe failed"), wantActive: Stealth, wantRetire: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var fastProbes, stealthProbes atomic.Int32
				retired := 0
				c, err := New(Options{
					Tiers:      Available(false),
					Select:     func(Tier) error { return nil },
					RetireFast: func() { retired++ },
					Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
						if tier == Fast {
							fastProbes.Add(1)
							return false, test.fastErr
						}
						stealthProbes.Add(1)
						return false, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.verified = true
				stop := startTestController(t, c)
				failure := errors.New("Fast connection failed")
				for range failureLimit {
					c.ObserveFastFailure(1, failure)
				}
				synctest.Wait()
				stop()
				if fast, stealth := fastProbes.Load(), stealthProbes.Load(); fast != 1 || stealth != 1 {
					t.Fatalf("failure check sent %d Fast and %d Stealth probes, want one each", fast, stealth)
				}
				if got := c.options.Tiers[c.active]; got != test.wantActive || retired != test.wantRetire || c.dialFailures.Load() != 0 {
					t.Fatalf("active = %s, retirements = %d, remaining dial failures = %d", got, retired, c.dialFailures.Load())
				}
			})
		})
	}
}

func TestRegularFastProbeClearsDialFailures(t *testing.T) {
	c, err := New(Options{
		Tiers: Available(false),
		Select: func(tier Tier) error {
			t.Errorf("healthy Fast switched to %s", tier)
			return nil
		},
		RetireFast: func() { t.Error("retired Fast despite a healthy probe") },
		Probe:      func(context.Context, Tier, bool) (bool, error) { return false, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("Fast connection failed")
	for range failureLimit {
		c.ObserveFastFailure(1, failure)
	}
	if err := c.check(t.Context(), false); err != nil || c.active != 0 || c.dialFailures.Load() != 0 {
		t.Fatalf("healthy Fast check = %v, active = %d, dial failures = %d", err, c.active, c.dialFailures.Load())
	}
}

func TestIdleProbeScheduleAndTrafficExpiry(t *testing.T) {
	now := time.Unix(100, 0)
	c, err := New(Options{
		Tiers: Available(false), Now: func() time.Time { return now }, Select: func(Tier) error { return nil },
		Probe: func(context.Context, Tier, bool) (bool, error) {
			t.Error("idle controller probed without application traffic")
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	c.Reset()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	c.ObserveTraffic()
	if !c.recentTraffic() {
		t.Fatal("newly observed traffic should be recent")
	}
	now = now.Add(-time.Second)
	c.ObserveTraffic()
	if c.recentTraffic() {
		t.Fatal("traffic should be stale while the clock is behind its timestamp")
	}
	now = now.Add(time.Second)
	if !c.recentTraffic() {
		t.Fatal("clock regression dropped the last traffic timestamp")
	}
	now = now.Add(recentTrafficWindow)
	if c.recentTraffic() {
		t.Fatal("application traffic should expire after ten minutes")
	}
	var first time.Duration
	var varied bool
	for i := range 32 {
		delay := c.schedule(now).Sub(now)
		if delay < 60*time.Second || delay > 90*time.Second {
			t.Fatalf("idle probe delay %v outside the jitter window", delay)
		}
		if i == 0 {
			first = delay
		}
		varied = varied || delay != first
	}
	if !varied {
		t.Fatal("idle interval did not vary")
	}
	c.failedProbes = 1
	if delay := c.schedule(now).Sub(now); delay != 2*time.Second {
		t.Fatalf("degraded probe delay = %v", delay)
	}
}

func TestSuspectedDownloadStallWakesHealthySchedule(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var selected Tier
	c, err := New(Options{
		Tiers: Available(false),
		Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) { return tier == Fast, nil },
		Select: func(tier Tier) error {
			selected = tier
			cancel()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.ObserveTraffic()
	c.SuspectFastStall()
	if err := c.Run(ctx); err != nil || selected != Stealth {
		t.Fatalf("active stall did not wake the controller and demote: tier %s, %v", selected, err)
	}
}

func TestStallProbeCooldownIsSharedAcrossConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var offset atomic.Int64
		now := func() time.Time { return start.Add(time.Duration(offset.Load())) }
		checks := make(chan time.Time, 8)
		c, err := New(Options{
			Tiers: Available(false), Now: now, Select: func(Tier) error { return nil },
			Probe: func(context.Context, Tier, bool) (bool, error) {
				checks <- now()
				return false, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true // This test counts stall probes only.
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()
		c.ObserveTraffic()
		for _, elapsed := range []time.Duration{0, time.Second, 59 * time.Second, 60 * time.Second} {
			offset.Store(int64(elapsed))
			c.SuspectFastStall()
			synctest.Wait()
		}
		var probes []time.Time
		for len(checks) > 0 {
			probes = append(probes, <-checks)
		}
		if !slices.Equal(probes, []time.Time{start, start.Add(time.Minute)}) {
			t.Fatalf("stall probes at %v, want times one minute apart", probes)
		}
	})
}

func TestSilentLossDemotesWithinFifteenSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		var selected Tier
		c, err := New(Options{
			Tiers: Available(false),
			Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
				if tier == Fast {
					<-ctx.Done()
					return false, ctx.Err()
				}
				return false, nil
			},
			Select: func(tier Tier) error {
				selected = tier
				cancel()
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true // Fast worked before it went silent.
		c.ObserveTraffic()
		go func() {
			time.Sleep(5 * time.Second)
			c.SuspectFastStall()
		}()
		if err := c.Run(ctx); err != nil || selected != Stealth {
			t.Fatalf("silent loss did not demote in time: selected %s, error %v", selected, err)
		}
	})
}

func TestFastDemandDemotesWithConcurrentProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const extra = 100 * time.Millisecond
		type probeStart struct {
			tier   Tier
			at     time.Time
			budget time.Duration
		}
		probes := make(chan probeStart, 4)
		events := make(chan string, 4)
		c, err := New(Options{
			Tiers:          Available(true),
			ExtraProbeTime: extra,
			Select: func(tier Tier) error {
				events <- string(tier)
				return nil
			},
			RetireFast: func() { events <- "retire Fast" },
			Probe: func(ctx context.Context, tier Tier, burst bool) (bool, error) {
				if burst {
					t.Error("demand check used a burst probe")
				}
				deadline, _ := ctx.Deadline()
				probes <- probeStart{tier, time.Now(), time.Until(deadline)}
				if tier == Fast {
					<-ctx.Done()
					return false, ctx.Err()
				}
				return false, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		startTestController(t, c)
		start := time.Now()
		c.ObserveFastDemand(1)
		time.Sleep(2*time.Second - time.Nanosecond)
		synctest.Wait()
		if len(probes) != 0 {
			t.Fatal("probed before the default Fast demand timeout")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if len(probes) != 2 {
			t.Fatalf("started %d probes, want Fast and Stealth before either timeout", len(probes))
		}
		var tiers []Tier
		for range 2 {
			probe := <-probes
			if probe.at.Sub(start) != 2*time.Second || probe.budget != probeTimeout+extra {
				t.Errorf("%s started after %v with %v budget", probe.tier, probe.at.Sub(start), probe.budget)
			}
			tiers = append(tiers, probe.tier)
		}
		slices.Sort(tiers)
		if !slices.Equal(tiers, []Tier{Fast, Stealth}) || len(events) != 0 {
			t.Fatalf("probes %v, %d switch events before Fast timed out", tiers, len(events))
		}
		time.Sleep(probeTimeout + extra)
		synctest.Wait()
		var switched []string
		for len(events) != 0 {
			switched = append(switched, <-events)
		}
		if !slices.Equal(switched, []string{string(Stealth), "retire Fast"}) || c.active != 1 {
			t.Fatalf("switch events = %v, active tier = %s", switched, c.options.Tiers[c.active])
		}
		if retry := time.Until(c.tiers[0].retryAfter); retry != cooldowns[0] || len(probes) != 0 {
			t.Fatalf("Fast cooldown = %v, extra probes = %d", retry, len(probes))
		}
	})
}

func TestFastDemandChecksHealthyFastOncePerEpisode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 20 * time.Millisecond
		var fastProbes, stealthProbes atomic.Int32
		c, err := New(Options{
			Tiers:             Available(false),
			FastDemandTimeout: timeout,
			Select: func(tier Tier) error {
				t.Errorf("healthy Fast switched to %s", tier)
				return nil
			},
			RetireFast: func() { t.Error("retired healthy Fast") },
			Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
				if tier == Fast {
					fastProbes.Add(1)
				} else {
					stealthProbes.Add(1)
				}
				return false, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		startTestController(t, c)
		c.ObserveFastDemand(1)
		time.Sleep(timeout)
		synctest.Wait()
		if fast, stealth := fastProbes.Load(), stealthProbes.Load(); fast != 1 || stealth != 1 || c.tiers[0].healthySince.IsZero() {
			t.Fatalf("initial check sent %d Fast and %d Stealth probes, healthy since %v", fast, stealth, c.tiers[0].healthySince)
		}
		for range 5 {
			c.ObserveFastDemand(1)
			time.Sleep(timeout)
		}
		synctest.Wait()
		if fast, stealth := fastProbes.Load(), stealthProbes.Load(); fast != 1 || stealth != 1 {
			t.Fatalf("one unprogressed episode sent %d Fast and %d Stealth probes", fast, stealth)
		}

		c.ObserveFastProgress(1)
		c.ObserveFastDemand(1)
		time.Sleep(timeout)
		synctest.Wait()
		if n := stealthProbes.Load(); n != 2 {
			t.Fatalf("peer progress did not allow a fresh check, Stealth probes = %d", n)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if n := stealthProbes.Load(); n != 2 {
			t.Fatalf("cooldown expired without new demand and sent %d Stealth probes", n)
		}
		c.ObserveFastDemand(1)
		time.Sleep(timeout)
		synctest.Wait()
		if n := stealthProbes.Load(); n != 3 {
			t.Fatalf("fresh demand after cooldown sent %d total Stealth probes, want 3", n)
		}
	})
}

func TestFastDemandQueuedDuringCooldown(t *testing.T) {
	for _, test := range []struct {
		name     string
		progress bool
	}{
		{name: "one-shot demand checks at cooldown expiry"},
		{name: "peer progress cancels queued demand", progress: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const timeout = 20 * time.Millisecond
				var failed atomic.Bool
				var probes atomic.Int32
				retired := 0
				c, err := New(Options{
					Tiers:             Available(false),
					FastDemandTimeout: timeout,
					Select:            func(Tier) error { return nil },
					RetireFast:        func() { retired++ },
					Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
						probes.Add(1)
						return tier == Fast && failed.Load(), nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.verified = true
				stop := startTestController(t, c)
				c.ObserveFastDemand(1)
				time.Sleep(timeout)
				synctest.Wait()
				due := time.Now().Add(10 * time.Second)
				failed.Store(true)
				time.Sleep(time.Second)
				c.ObserveFastDemand(1)
				c.fastMu.Lock()
				deadline := c.demandDeadline
				c.fastMu.Unlock()
				if !deadline.Equal(due) {
					t.Fatalf("queued demand deadline = %v, want %v", deadline, due)
				}
				if test.progress {
					c.ObserveFastProgress(1)
				}
				time.Sleep(time.Until(due) - time.Nanosecond)
				synctest.Wait()
				if n := probes.Load(); n != 2 {
					t.Fatalf("sent %d probes before cooldown expiry, want only the first pair", n)
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				stop()
				if test.progress {
					if probes.Load() != 2 || c.active != 0 || retired != 0 {
						t.Fatal("queued demand still ran after peer progress")
					}
				} else if probes.Load() != 4 || c.active != 1 || retired != 1 {
					t.Fatal("one-shot demand did not demote failed Fast at cooldown expiry")
				}
			})
		})
	}
}

func TestFastProgressDisarmsPendingDemand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 30 * time.Millisecond
		var probes atomic.Int32
		retired := 0
		c, err := New(Options{
			Tiers:             Available(false),
			FastDemandTimeout: timeout,
			Select:            func(Tier) error { return nil },
			RetireFast:        func() { retired++ },
			Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
				probes.Add(1)
				return tier == Fast, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		startTestController(t, c)
		c.ObserveFastDemand(1)
		time.Sleep(timeout / 2)
		c.ObserveFastProgress(1)
		c.ObserveFastDemand(1)
		time.Sleep(timeout / 2)
		synctest.Wait()
		if n := probes.Load(); n != 0 {
			t.Fatalf("old deadline sent %d probes after peer progress", n)
		}
		time.Sleep(timeout / 2)
		synctest.Wait()
		if n := probes.Load(); n != 2 || retired != 1 || c.active != 1 {
			t.Fatalf("fresh blackhole sent %d probes, retired Fast %d times, active = %s", n, retired, c.options.Tiers[c.active])
		}
	})
}

func TestFastDemandUsesOptionsClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = time.Second
		base := time.Unix(100, 0)
		var elapsed atomic.Int64
		var probes atomic.Int32
		c, err := New(Options{
			Tiers:             Available(false),
			Now:               func() time.Time { return base.Add(time.Duration(elapsed.Load())) },
			TrafficNow:        time.Now,
			FastDemandTimeout: timeout,
			Select:            func(Tier) error { return nil },
			Probe: func(context.Context, Tier, bool) (bool, error) {
				probes.Add(1)
				return false, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		stop := startTestController(t, c)
		c.ObserveFastDemand(1)
		time.Sleep(2 * timeout)
		synctest.Wait()
		if n := probes.Load(); n != 0 {
			t.Fatalf("sent %d probes while Options.Now was unchanged", n)
		}
		elapsed.Store(int64(timeout))
		wake(c.demandWake)
		synctest.Wait()
		stop()
		if n := probes.Load(); n != 2 || !c.demandRetryAfter.Equal(base.Add(timeout+10*time.Second)) {
			t.Fatalf("after advancing Options.Now, probes = %d, demand retry after = %v", n, c.demandRetryAfter)
		}
	})
}

func TestFastProgressAbortsDemotion(t *testing.T) {
	for _, test := range []struct {
		name     string
		next     Tier
		dialWake bool
		newGen   bool
	}{
		{name: "demand check to Stealth", next: Stealth},
		{name: "failure check to Stealth", next: Stealth, dialWake: true},
		{name: "progress during Rescue probe", next: Rescue},
		{name: "generation changes during check", next: Stealth, newGen: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const timeout = 20 * time.Millisecond
				failed := errors.New("probe failed")
				started, finish := make(chan struct{}), make(chan struct{})
				c, err := New(Options{
					Tiers:             Available(true),
					FastDemandTimeout: timeout,
					Select: func(tier Tier) error {
						t.Errorf("stale probe selected %s", tier)
						return nil
					},
					RetireFast: func() { t.Error("stale probe retired Fast") },
					Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
						if tier != test.next {
							return false, failed
						}
						close(started)
						select {
						case <-finish:
							return false, nil
						case <-ctx.Done():
							return false, ctx.Err()
						}
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.verified = true
				stop := startTestController(t, c)
				if test.dialWake {
					for range failureLimit {
						c.ObserveFastFailure(1, failed)
					}
				} else {
					c.ObserveFastDemand(1)
					time.Sleep(timeout)
				}
				synctest.Wait()
				select {
				case <-started:
				default:
					t.Fatalf("check did not reach %s", test.next)
				}
				if test.newGen {
					c.ObserveFastFailure(2, failed)
				} else {
					c.ObserveFastProgress(1)
					c.ObserveFastFailure(1, failed)
				}
				close(finish)
				synctest.Wait()
				stop()
				if c.active != 0 || c.pendingNetworkCheck || c.dialFailures.Load() != 1 || !c.tiers[0].retryAfter.IsZero() {
					t.Fatalf("stale probe left active = %d, pending = %t, failures = %d, Fast cooldown = %v",
						c.active, c.pendingNetworkCheck, c.dialFailures.Load(), c.tiers[0].retryAfter)
				}
			})
		})
	}
}

func TestFastProgressDuringSelectionSkipsRetirement(t *testing.T) {
	var c *Controller
	var selected []Tier
	c, err := New(Options{
		Tiers: Available(false),
		Select: func(tier Tier) error {
			selected = append(selected, tier)
			if tier == Stealth {
				c.ObserveFastProgress(1)
			}
			return nil
		},
		RetireFast: func() { t.Error("retired Fast after peer progress during selection") },
		Probe:      func(_ context.Context, tier Tier, _ bool) (bool, error) { return tier == Fast, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	c.ObserveTraffic()
	if err := c.checkFastDemand(t.Context(), c.captureFastProbeStart()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(selected, []Tier{Stealth}) || c.active != 1 || c.minFastGen != 1 {
		t.Fatalf("after progress during selection, selected %v, active = %d, Fast generation = %d", selected, c.active, c.minFastGen)
	}
}

func TestFastProbeSupersededByEngineGenerationOrReset(t *testing.T) {
	for _, test := range []struct {
		name  string
		reset bool
	}{
		{name: "engine advances without an observation"},
		{name: "Reset invalidates before Run handles its wake", reset: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const timeout = 20 * time.Millisecond
				var generation atomic.Uint64
				generation.Store(1)
				var fastProbes, stealthProbes atomic.Int32
				finish := make(chan struct{})
				c, err := New(Options{
					Tiers:             Available(false),
					FastDemandTimeout: timeout,
					FastGeneration:    generation.Load,
					RetireFastGeneration: func(expected uint64) bool {
						t.Errorf("superseded probe tried to retire generation %d", expected)
						return false
					},
					Select: func(tier Tier) error {
						t.Errorf("superseded probe selected %s", tier)
						return nil
					},
					Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
						if tier == Fast {
							return fastProbes.Add(1) == 1, nil
						}
						if stealthProbes.Add(1) == 1 {
							select {
							case <-finish:
							case <-ctx.Done():
								return false, ctx.Err()
							}
						}
						return false, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.verified = true
				stop := startTestController(t, c)
				c.ObserveFastDemand(1)
				time.Sleep(timeout)
				synctest.Wait()
				if fastProbes.Load() != 1 || stealthProbes.Load() != 1 {
					t.Fatal("initial probe pair did not start")
				}
				wantProbes := int32(1)
				if test.reset {
					c.Reset()
					wantProbes++
				} else {
					generation.Store(2)
				}
				close(finish)
				synctest.Wait()
				stop()
				if c.active != 0 || fastProbes.Load() != wantProbes || stealthProbes.Load() != wantProbes {
					t.Fatalf("active = %s, Fast probes = %d, Stealth probes = %d, want Fast and %d probes each",
						c.options.Tiers[c.active], fastProbes.Load(), stealthProbes.Load(), wantProbes)
				}
			})
		})
	}
}

func TestFastCompareAndRetireUsesProbedGeneration(t *testing.T) {
	for _, test := range []struct {
		name            string
		advanceAtRetire bool
	}{
		{name: "retire the probed generation"},
		{name: "engine advances at retirement", advanceAtRetire: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			const probedGen uint64 = 4
			var generation atomic.Uint64
			generation.Store(probedGen)
			var attempts []uint64
			retired := false
			failed := errors.New("Fast failed")
			var c *Controller
			c, err := New(Options{
				Tiers:          Available(false),
				FastGeneration: generation.Load,
				RetireFast:     func() { t.Error("used legacy retirement with compare-and-retire set") },
				RetireFastGeneration: func(expected uint64) bool {
					attempts = append(attempts, expected)
					if test.advanceAtRetire {
						generation.Add(1)
					}
					retired = generation.CompareAndSwap(expected, expected+1)
					c.ObserveFastFailure(generation.Load(), failed)
					return retired
				},
				Select: func(Tier) error { return nil },
				Probe:  func(_ context.Context, tier Tier, _ bool) (bool, error) { return tier == Fast, nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			c.ObserveTraffic()
			if err := c.checkFastDemand(t.Context(), c.captureFastProbeStart()); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(attempts, []uint64{probedGen}) || retired == test.advanceAtRetire || c.active != 1 {
				t.Fatalf("attempts = %v, retired = %t, active = %s", attempts, retired, c.options.Tiers[c.active])
			}
			if c.minFastGen != probedGen+1 || c.dialFailures.Load() != 1 {
				t.Fatalf("generation floor = %d, new generation failures = %d", c.minFastGen, c.dialFailures.Load())
			}
		})
	}
}

func TestStaleFastProbePreservesNewDialFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 20 * time.Millisecond
		var fastProbes, stealthProbes atomic.Int32
		finishOldCheck := make(chan struct{})
		failed := errors.New("Fast failed")
		c, err := New(Options{
			Tiers:             Available(false),
			FastDemandTimeout: timeout,
			Select: func(tier Tier) error {
				t.Errorf("stale probe selected %s", tier)
				return nil
			},
			RetireFast: func() { t.Error("stale probe retired Fast") },
			Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
				if tier == Fast {
					if fastProbes.Add(1) == 1 {
						return false, failed
					}
					// Hold the new check in flight so its failure streak is observable.
					<-ctx.Done()
					return false, ctx.Err()
				}
				if stealthProbes.Add(1) == 1 {
					select {
					case <-finishOldCheck:
					case <-ctx.Done():
						return false, ctx.Err()
					}
				}
				return false, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		stop := startTestController(t, c)
		c.ObserveFastDemand(1)
		time.Sleep(timeout)
		synctest.Wait()
		if fastProbes.Load() != 1 || stealthProbes.Load() != 1 {
			t.Fatal("initial probe pair did not start")
		}
		c.ObserveFastProgress(1)
		for range failureLimit {
			c.ObserveFastFailure(1, failed)
		}
		close(finishOldCheck)
		synctest.Wait()
		stop()
		if fastProbes.Load() != 2 || stealthProbes.Load() != 2 || c.dialFailures.Load() != failureLimit {
			t.Fatalf("Fast probes = %d, Stealth probes = %d, retained failures = %d", fastProbes.Load(), stealthProbes.Load(), c.dialFailures.Load())
		}
	})
}

func TestFastDemandChecksRescueAfterBothProbesFail(t *testing.T) {
	for _, rescueHealthy := range []bool{true, false} {
		name := "Rescue succeeds"
		if !rescueHealthy {
			name = "all tiers fail"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const timeout = 25 * time.Millisecond
				tiers := Available(true)
				var probes [3]atomic.Int32
				var stealthRecovered atomic.Bool
				finishStealth := make(chan struct{})
				retired := 0
				c, err := New(Options{
					Tiers:             tiers,
					FastDemandTimeout: timeout,
					Select:            func(Tier) error { return nil },
					RetireFast:        func() { retired++ },
					Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
						count := probes[slices.Index(tiers, tier)].Add(1)
						if tier == Stealth && count == 1 {
							select {
							case <-finishStealth:
							case <-ctx.Done():
								return false, ctx.Err()
							}
						}
						healthy := (tier == Stealth && stealthRecovered.Load()) || (tier == Rescue && rescueHealthy)
						return !healthy, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.verified = true
				startTestController(t, c)
				c.ObserveFastDemand(1)
				time.Sleep(timeout)
				synctest.Wait()
				if probes[0].Load() != 1 || probes[1].Load() != 1 || probes[2].Load() != 0 {
					t.Fatal("Rescue must wait for Fast and Stealth to fail")
				}
				close(finishStealth)
				synctest.Wait()
				if probes[1].Load() != 1 || probes[2].Load() != 1 {
					t.Fatal("fallback must check Rescue once without repeating Stealth")
				}
				if rescueHealthy {
					if c.active != 2 || retired != 1 {
						t.Fatalf("healthy Rescue selected %s and retired Fast %d times", tiers[c.active], retired)
					}
					return
				}
				if c.active != 0 || retired != 0 || !c.pendingNetworkCheck || c.failedProbes == 0 {
					t.Fatal("the all-failed check should keep Fast and schedule another scan")
				}
				stealthRecovered.Store(true)
				time.Sleep(probePeriod)
				synctest.Wait()
				if c.active != 1 || retired != 1 || c.pendingNetworkCheck {
					t.Fatalf("retry selected %s, retirements = %d, pending = %t", tiers[c.active], retired, c.pendingNetworkCheck)
				}
			})
		})
	}
}

func TestRetiredFastGenerationCannotAffectPromotedFast(t *testing.T) {
	now := time.Unix(100, 0)
	broken := errors.New("Fast failed")
	var selected []Tier
	retired := 0
	var c *Controller
	c, err := New(Options{
		Tiers:  Available(false),
		Now:    func() time.Time { return now },
		Probe:  func(context.Context, Tier, bool) (bool, error) { return false, nil },
		Select: func(tier Tier) error { selected = append(selected, tier); return nil },
		RetireFast: func() {
			retired++
			c.ObserveFastFailure(1, broken)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.ObserveFastDemand(1)
	if err := c.demote(t.Context(), 1, c.captureFastProbeStart()); err != nil || c.dialFailures.Load() != 0 {
		t.Fatalf("demotion = %v, failures from retirement = %d", err, c.dialFailures.Load())
	}
	now = now.Add(cooldowns[0])
	for range failureLimit {
		if err := c.promote(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(selected, []Tier{Stealth, Fast}) || retired != 1 {
		t.Fatalf("selections = %v, retirements = %d, want one retirement on demotion", selected, retired)
	}
	c.ObserveFastFailure(2, broken)
	c.ObserveFastFailure(2, nil)
	if failures := c.dialFailures.Load(); failures != 1 {
		t.Fatalf("one new-generation error and a nil error produced %d failures", failures)
	}
	lastTraffic := c.lastTraffic.Load()
	now = now.Add(time.Second)
	c.ObserveFastProgress(1)
	c.ObserveFastFailure(1, broken)
	c.ObserveFastDemand(1)
	if c.dialFailures.Load() != 1 || c.lastTraffic.Load() != lastTraffic || !c.demandDeadline.IsZero() {
		t.Fatal("a retired generation changed the current failure streak, traffic time, or demand deadline")
	}
	c.ObserveFastProgress(2)
	if c.dialFailures.Load() != 0 || c.lastTraffic.Load() == lastTraffic {
		t.Fatal("progress on the promoted generation did not clear failures and record traffic")
	}
}

func TestFailedDemotionKeepsFastGeneration(t *testing.T) {
	selectErr := errors.New("could not select Stealth")
	c, err := New(Options{
		Tiers:      Available(false),
		Probe:      func(context.Context, Tier, bool) (bool, error) { return false, nil },
		Select:     func(Tier) error { return selectErr },
		RetireFast: func() { t.Error("retired Fast after Select failed") },
	})
	if err != nil {
		t.Fatal(err)
	}
	c.ObserveFastDemand(1)
	if err := c.demote(t.Context(), 1, c.captureFastProbeStart()); !errors.Is(err, selectErr) || c.active != 0 {
		t.Fatalf("demotion returned %v, active tier %s", err, c.options.Tiers[c.active])
	}
	c.ObserveFastFailure(1, errors.New("Fast failed"))
	if n := c.dialFailures.Load(); n != 1 {
		t.Fatalf("failed demotion retired the active generation, failures = %d", n)
	}
}

func TestFastDemandSendsNoIdleOrManualProbes(t *testing.T) {
	for _, manual := range []Tier{Auto, Fast} {
		t.Run(string(manual), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sleepOffset atomic.Int64
				c, err := New(Options{
					Tiers:      Available(false),
					Manual:     manual,
					TrafficNow: func() time.Time { return time.Now().Add(time.Duration(sleepOffset.Load())) },
					Select:     func(Tier) error { return nil },
					RetireFast: func() { t.Error("retired Fast during idle or manual operation") },
					Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
						t.Errorf("sent a %s probe during idle or manual operation", tier)
						return false, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.verified = true
				startTestController(t, c)
				c.ObserveFastProgress(1)
				c.ObserveFastDemand(1)
				synctest.Wait()
				if manual == Auto {
					// Expire traffic while the demand timer is still armed.
					sleepOffset.Store(int64(recentTrafficWindow))
				}
				time.Sleep(2 * recentTrafficWindow)
				synctest.Wait()
				if manual == Auto && !c.demandDeadline.IsZero() {
					t.Fatal("expired traffic left an unresolved demand episode")
				}
			})
		})
	}
}

func TestSustainedHealthResetsBackoffAndBurstDeadline(t *testing.T) {
	now := time.Unix(100, 0)
	c, err := New(Options{
		Tiers: Available(false), Now: func() time.Time { return now }, Select: func(Tier) error { return nil },
		Probe: func(ctx context.Context, _ Tier, burst bool) (bool, error) {
			deadline, _ := ctx.Deadline()
			if burst && (time.Until(deadline) < 4*time.Second || time.Until(deadline) > 5*time.Second) {
				t.Error("burst did not receive a five-second deadline")
			}
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.tiers[0].backoff = 2
	if err := c.check(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	now = now.Add(29 * time.Minute)
	if err := c.check(t.Context(), false); err != nil || c.tiers[0].backoff != 2 {
		t.Fatalf("backoff reset too early: %v", err)
	}
	now = now.Add(time.Minute)
	if err := c.check(t.Context(), false); err != nil || c.tiers[0].backoff != 0 {
		t.Fatalf("backoff did not reset after 30 healthy minutes: %v", err)
	}
	if _, err := c.probe(t.Context(), 0, true); err != nil {
		t.Fatal(err)
	}
}

func TestStallWithoutErrorIsUnhealthyAtEachTier(t *testing.T) {
	now := time.Unix(100, 0)
	stalled := map[Tier]bool{Fast: true, Stealth: true}
	c, err := New(Options{
		Tiers: Available(true), Now: func() time.Time { return now }, Select: func(Tier) error { return nil },
		Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) { return stalled[tier], nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.check(t.Context(), false); err != nil || c.active != 2 {
		t.Fatalf("expected demotion past both stalled tiers, active = %d: %v", c.active, err)
	}
	now = now.Add(5 * time.Minute)
	if err := c.promote(t.Context()); err != nil || c.tiers[0].clean != 0 || c.tiers[1].clean != 0 {
		t.Fatalf("stalled promotion probes were counted as successes: %v", err)
	}
	stalled[Stealth] = false
	if err := c.networkChanged(t.Context()); err != nil || c.active != 1 {
		t.Fatalf("network reset selected a stalled tier, active = %d: %v", c.active, err)
	}
}

func TestFirstTrafficChecksActiveTierAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var probes atomic.Int32
		selected := make(chan Tier, 1)
		c, err := New(Options{
			Tiers: Available(true),
			Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
				probes.Add(1)
				if tier == Fast { // UDP blocked: the probe never answers.
					<-ctx.Done()
					return false, ctx.Err()
				}
				return false, nil
			},
			Select: func(tier Tier) error { selected <- tier; return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		time.Sleep(time.Hour)
		synctest.Wait()
		if n := probes.Load(); n != 0 {
			t.Fatalf("idle session sent %d probes", n)
		}
		start := time.Now()
		c.ObserveTraffic()
		if tier := <-selected; tier != Stealth || time.Since(start) > 2*time.Second || probes.Load() != 2 {
			t.Fatalf("first traffic selected %s after %v with %d probes", tier, time.Since(start), probes.Load())
		}
		// Healthy Stealth is kept; more traffic doesn't check again.
		synctest.Wait()
		before := probes.Load()
		c.ObserveTraffic()
		synctest.Wait()
		if probes.Load() != before {
			t.Fatal("more traffic checked again")
		}
		// After an idle network change, the next traffic checks again.
		time.Sleep(11 * time.Minute)
		synctest.Wait()
		c.Reset()
		synctest.Wait()
		before = probes.Load()
		c.ObserveTraffic()
		synctest.Wait()
		if probes.Load() == before {
			t.Fatal("traffic after an idle network change was not checked")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestNetworkChangeRetriesAllTiers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		active    Tier
		recovered []Tier
		want      Tier
		idleReset bool
	}{
		{name: "only stealth recovers", active: Fast, recovered: []Tier{Stealth}, want: Stealth},
		{name: "fast recovers", active: Fast, recovered: []Tier{Fast}, want: Fast},
		{name: "stealth and rescue recover", active: Rescue, recovered: []Tier{Stealth, Rescue}, want: Stealth},
		{name: "first traffic after idle reset fails", active: Fast, recovered: []Tier{Stealth}, want: Stealth, idleReset: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tiers := Available(true)
				offline := errors.New("network unavailable")
				var recovered atomic.Bool
				var probes atomic.Int32
				var selected []Tier
				retired := 0
				c, err := New(Options{
					Tiers:      tiers,
					Select:     func(tier Tier) error { selected = append(selected, tier); return nil },
					RetireFast: func() { retired++ },
					Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
						probes.Add(1)
						if recovered.Load() && slices.Contains(tc.recovered, tier) {
							return false, nil
						}
						return false, offline
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.active = slices.Index(tiers, tc.active)
				c.verified = !tc.idleReset
				stop := startTestController(t, c)
				if tc.idleReset {
					c.Reset()
					synctest.Wait()
					if n := probes.Load(); n != 0 {
						t.Fatalf("idle reset sent %d probes", n)
					}
					c.ObserveTraffic()
				} else {
					c.ObserveTraffic()
					synctest.Wait()
					c.Reset()
				}
				synctest.Wait()
				if n := int(probes.Load()); n != len(tiers) || len(selected) != 0 {
					t.Fatalf("initial failure sent %d probes and selected %v", n, selected)
				}
				if c.verified || !c.pendingNetworkCheck || c.failedProbes != 1 {
					t.Fatalf("after failure, verified = %t, pending = %t, failures = %d", c.verified, c.pendingNetworkCheck, c.failedProbes)
				}

				recovered.Store(true)
				time.Sleep(probePeriod - time.Nanosecond)
				synctest.Wait()
				if n := int(probes.Load()); n != len(tiers) {
					t.Fatalf("sent %d probes before the retry was due", n)
				}
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if n := int(probes.Load()); n != 2*len(tiers) {
					t.Fatalf("first retry sent %d total probes, want %d", n, 2*len(tiers))
				}
				recoveredAt := time.Now()
				time.Sleep(idleInterval - idleJitter - time.Nanosecond)
				synctest.Wait()
				if n := int(probes.Load()); n != 2*len(tiers) {
					t.Fatalf("healthy controller sent extra probes before 60 seconds, total %d", n)
				}
				stop()

				if tiers[c.active] != tc.want {
					t.Fatalf("active tier %s, want %s", tiers[c.active], tc.want)
				}
				var wantSelected []Tier
				if tc.want != tc.active {
					wantSelected = []Tier{tc.want}
				}
				if !slices.Equal(selected, wantSelected) {
					t.Fatalf("selected %v, want %v", selected, wantSelected)
				}
				wantRetired := 0
				if tc.active == Fast && tc.want != Fast {
					wantRetired = 1
				}
				if retired != wantRetired {
					t.Fatalf("network scan retired Fast %d times, want %d", retired, wantRetired)
				}
				if c.pendingNetworkCheck || !c.verified || c.failedProbes != 0 || c.dialFailures.Load() != 0 {
					t.Fatalf("after recovery, verified = %t, pending = %t, probe failures = %d, dial failures = %d",
						c.verified, c.pendingNetworkCheck, c.failedProbes, c.dialFailures.Load())
				}
				if got := c.tiers[c.active].healthySince; !got.Equal(recoveredAt) {
					t.Fatalf("active tier healthy since %v, want %v", got, recoveredAt)
				}
				for i := range c.active {
					if got := c.tiers[i].retryAfter.Sub(recoveredAt); got != cooldowns[0] {
						t.Fatalf("failed tier %s cooldown = %v, want %v", tiers[i], got, cooldowns[0])
					}
				}
				if got := c.schedule(recoveredAt).Sub(recoveredAt); got < 60*time.Second || got > 90*time.Second {
					t.Fatalf("healthy probe delay %v outside the jitter window", got)
				}
			})
		})
	}
}

func TestUnresolvedNetworkChangeStopsWhenTrafficExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		offline := errors.New("network unavailable")
		var recovered atomic.Bool
		var probes atomic.Int32
		c, err := New(Options{
			Tiers:  Available(false),
			Select: func(Tier) error { return nil },
			Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
				probes.Add(1)
				if recovered.Load() && tier == Stealth {
					return false, nil
				}
				return false, offline
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		c.ObserveTraffic()
		time.Sleep(recentTrafficWindow - 2*probePeriod)
		startTestController(t, c)
		c.Reset()
		synctest.Wait()
		if n := probes.Load(); n != 2 {
			t.Fatalf("reset sent %d probes, want 2", n)
		}

		for range failureLimit {
			c.ObserveFastDial(offline)
		}
		c.SuspectFastStall()
		synctest.Wait()
		if n, failures := probes.Load(), c.dialFailures.Load(); n != 2 || failures != failureLimit {
			t.Fatalf("before retry, probes = %d, dial failures = %d, want 2 and %d", n, failures, failureLimit)
		}
		time.Sleep(probePeriod)
		synctest.Wait()
		if n := probes.Load(); n != 4 || c.dialFailures.Load() != failureLimit || !c.pendingNetworkCheck || c.failedProbes != 1 {
			t.Fatalf("after all-failed retry, probes = %d, dial failures = %d, pending = %t, probe failures = %d",
				n, c.dialFailures.Load(), c.pendingNetworkCheck, c.failedProbes)
		}

		time.Sleep(probePeriod + idleInterval + idleJitter)
		synctest.Wait()
		if n := probes.Load(); n != 4 {
			t.Fatalf("controller kept probing after traffic expired, total %d", n)
		}
		recovered.Store(true)
		c.ObserveTraffic()
		synctest.Wait()
		if n := probes.Load(); n != 6 || c.options.Tiers[c.active] != Stealth || !c.verified {
			t.Fatalf("first traffic after expiry sent %d probes, active tier %s, verified = %t", n, c.options.Tiers[c.active], c.verified)
		}
	})
}

func TestTrafficClockAcrossSleep(t *testing.T) {
	for _, tc := range []struct {
		name        string
		slept       time.Duration
		traffic     bool
		resetProbes int32
	}{
		{name: "long sleep", slept: recentTrafficWindow},
		{name: "traffic before wake reset", slept: recentTrafficWindow, traffic: true, resetProbes: 2},
		{name: "short sleep", slept: 2 * time.Minute, resetProbes: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var sleepOffset atomic.Int64
				var probes atomic.Int32
				c, err := New(Options{
					Tiers: Available(false),
					Now:   func() time.Time { return start },
					TrafficNow: func() time.Time {
						return start.Add(time.Duration(sleepOffset.Load()))
					},
					Select: func(Tier) error { return nil },
					Probe: func(context.Context, Tier, bool) (bool, error) {
						probes.Add(1)
						return false, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.verified = true
				startTestController(t, c)
				c.ObserveTraffic()
				synctest.Wait()

				// Sleep advances the traffic clock while the probe clock stays frozen.
				sleepOffset.Store(int64(tc.slept))
				if tc.traffic {
					c.ObserveTraffic()
				}
				c.Reset()
				synctest.Wait()
				if n := probes.Load(); n != tc.resetProbes {
					t.Fatalf("reset sent %d probes, want %d", n, tc.resetProbes)
				}
				if recent := c.recentTraffic(); recent != (tc.resetProbes != 0) {
					t.Fatalf("recent traffic after reset = %t, want %t", recent, tc.resetProbes != 0)
				}
				if tc.resetProbes != 0 {
					return
				}

				time.Sleep(idleInterval + idleJitter)
				synctest.Wait()
				if n := probes.Load(); n != 0 {
					t.Fatalf("expired traffic caused %d probes", n)
				}
				c.ObserveTraffic()
				synctest.Wait()
				if n := probes.Load(); n != 1 || !c.verified {
					t.Fatalf("first traffic sent %d probes, want 1, verified = %t", n, c.verified)
				}
			})
		})
	}
}

func TestCancelDuringTierScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var probes atomic.Int32
		c, err := New(Options{
			Tiers: Available(true),
			Select: func(tier Tier) error {
				t.Errorf("selected %s after cancellation", tier)
				return nil
			},
			Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
				probes.Add(1)
				if tier == Stealth {
					return false, nil
				}
				<-ctx.Done()
				return false, ctx.Err()
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- c.Run(ctx) }()
		c.ObserveTraffic()
		synctest.Wait()
		c.Reset()
		synctest.Wait()
		if n := probes.Load(); n != 3 {
			t.Fatalf("scan started %d parallel probes, want 3", n)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if c.verified || c.active != 0 || !c.tiers[0].retryAfter.IsZero() {
			t.Fatal("canceled scan committed a result")
		}
	})
}

func TestFastProgressCompletesTierScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const generation uint64 = 8
		var fastProbes, stealthProbes atomic.Int32
		finishScan := make(chan struct{})
		c, err := New(Options{
			Tiers:          Available(false),
			FastGeneration: func() uint64 { return generation },
			Select: func(tier Tier) error {
				t.Errorf("network scan selected %s after Fast peer progress", tier)
				return nil
			},
			RetireFast: func() { t.Error("network scan retired Fast after peer progress") },
			Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
				if tier == Fast {
					fastProbes.Add(1)
					return true, nil
				}
				stealthProbes.Add(1)
				select {
				case <-finishScan:
					return false, nil
				case <-ctx.Done():
					return false, ctx.Err()
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		stop := startTestController(t, c)
		c.ObserveTraffic()
		synctest.Wait()
		c.Reset()
		synctest.Wait()
		if fastProbes.Load() != 1 || stealthProbes.Load() != 1 {
			t.Fatal("network scan did not start both probes")
		}
		c.ObserveFastProgress(generation)
		close(finishScan)
		synctest.Wait()
		time.Sleep(3 * probePeriod)
		synctest.Wait()
		stop()
		if fastProbes.Load() != 1 || stealthProbes.Load() != 1 || c.pendingNetworkCheck || !c.verified || c.failedProbes != 0 || c.active != 0 {
			t.Fatalf("after progress, Fast probes = %d, Stealth probes = %d, pending = %t, verified = %t, failures = %d, active = %s",
				fastProbes.Load(), stealthProbes.Load(), c.pendingNetworkCheck, c.verified, c.failedProbes, c.options.Tiers[c.active])
		}
	})
}

func TestTierScanPreservesNewDialFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failedDial := errors.New("fast dial failed during scan")
		finishScan := make(chan struct{})
		selected := make(chan Tier, 1)
		var fastProbes, stealthProbes atomic.Int32
		c, err := New(Options{
			Tiers:  Available(false),
			Select: func(tier Tier) error { selected <- tier; return nil },
			Probe: func(ctx context.Context, tier Tier, _ bool) (bool, error) {
				if tier == Fast {
					if fastProbes.Add(1) > 1 {
						return false, failedDial
					}
				} else if stealthProbes.Add(1) == 1 {
					select {
					case <-finishScan:
					case <-ctx.Done():
						return false, ctx.Err()
					}
				}
				return false, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		startTestController(t, c)
		c.ObserveTraffic()
		synctest.Wait()
		c.Reset()
		synctest.Wait()
		if fast, stealth := fastProbes.Load(), stealthProbes.Load(); fast != 1 || stealth != 1 {
			t.Fatalf("scan sent %d Fast probes and %d Stealth probes, want one each", fast, stealth)
		}

		for range failureLimit {
			c.ObserveFastDial(failedDial)
		}
		close(finishScan)
		synctest.Wait()
		select {
		case tier := <-selected:
			if tier != Stealth {
				t.Fatalf("dial failures selected %s, want Stealth", tier)
			}
		default:
			t.Fatal("dial failures during the scan did not trigger immediate demotion")
		}
		if fast, stealth := fastProbes.Load(), stealthProbes.Load(); fast != 2 || stealth != 2 {
			t.Fatalf("scan and confirmation sent %d Fast probes and %d Stealth probes, want two each", fast, stealth)
		}
	})
}

func TestTierScanReplaysDialFailuresBetweenRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		offline := errors.New("network unavailable")
		var recovered atomic.Bool
		var fastProbes, stealthProbes atomic.Int32
		selected := make(chan Tier, 1)
		c, err := New(Options{
			Tiers:  Available(false),
			Select: func(tier Tier) error { selected <- tier; return nil },
			Probe: func(_ context.Context, tier Tier, _ bool) (bool, error) {
				var count int32
				if tier == Fast {
					count = fastProbes.Add(1)
				} else {
					count = stealthProbes.Add(1)
				}
				if recovered.Load() && (tier == Stealth || count == 2) {
					return false, nil
				}
				return false, offline
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.verified = true
		startTestController(t, c)
		c.ObserveTraffic()
		synctest.Wait()
		c.Reset()
		synctest.Wait()
		if n := fastProbes.Load() + stealthProbes.Load(); n != 2 {
			t.Fatalf("initial scan sent %d probes, want two", n)
		}

		for range failureLimit {
			c.ObserveFastDial(offline)
		}
		synctest.Wait()
		if n := fastProbes.Load() + stealthProbes.Load(); n != 2 || len(c.dialWake) != 0 {
			t.Fatalf("before the retry, probes = %d, queued dial wakes = %d", n, len(c.dialWake))
		}

		recovered.Store(true)
		time.Sleep(probePeriod)
		synctest.Wait()
		select {
		case tier := <-selected:
			if tier != Stealth {
				t.Fatalf("dial failures selected %s, want Stealth", tier)
			}
		default:
			t.Fatal("dial failures between scans did not trigger demotion on the first retry")
		}
		if fast, stealth := fastProbes.Load(), stealthProbes.Load(); fast != 3 || stealth != 3 {
			t.Fatalf("two scans and one confirmation sent %d Fast probes and %d Stealth probes, want three each", fast, stealth)
		}
	})
}

func startTestController(t *testing.T, c *Controller) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := c.Run(ctx); err != nil {
			t.Error(err)
		}
	}()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	synctest.Wait()
	return stop
}

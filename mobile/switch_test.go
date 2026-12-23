// SPDX-License-Identifier: GPL-3.0-or-later

package mobile

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"pipe/internal/engine"
	"pipe/internal/link"
)

func secondSampleProfile(t *testing.T, withCDN bool) (string, link.Profile) {
	t.Helper()
	profile := link.Profile{
		Name: "Tokyo", Host: "tokyo.example",
		SubID: "tokyo-sub", Seed: [32]byte{9, 8, 7}, PublicKey: [32]byte{6, 5, 4},
	}
	if withCDN {
		profile.CDN = "tokyo-cdn.example"
		profile.WSPath = "/tokyo-ws"
	}
	raw, err := profile.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw, profile
}

func TestSwitchProfileFromHealthyResetsMetricsAndFallsBackFromRescue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rawA, _ := sampleProfile(t)
		rawB, profileB := secondSampleProfile(t, false)
		platform := &fakePlatform{statuses: make(chan string, 64)}
		var events []string
		var instances []*fakeEngine
		var count int
		b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
			name := []string{"Phone", "Tokyo"}[count]
			count++
			inst := &fakeEngine{
				options: opts,
				onStart: func() error {
					events = append(events, "start "+name)
					return nil
				},
				onEstablished: func() error {
					events = append(events, "establish "+name)
					return nil
				},
				onClose:      func() { events = append(events, "close "+name) },
				onReleaseTun: func() { events = append(events, "release "+name) },
			}
			instances = append(instances, inst)
			return inst, nil
		}}
		defer b.stop()

		if err := b.start(rawA, `{"tier":"rescue","mode":"global"}`, platform); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		instances[0].options.VPN.CountBytes(500, 1200)
		b.testRoutes()
		time.Sleep(5 * time.Second)
		synctest.Wait()

		before := testStatus(t, b.statusJSON())
		if !before.Running || before.Server != "Phone" || before.TierPreference != "rescue" ||
			!before.RescueAvailable || before.UpBytes != 500 || before.DownBytes != 1200 ||
			before.MeasurementAt == nil || before.LatencyMs == nil || before.ConnectedSince == 0 {
			t.Fatalf("unexpected status before switch: %+v", before)
		}

		// Target profile B has no CDN, so Rescue must fall back to Auto.
		if err := b.switchProfile(rawB, `{"tier":"rescue","mode":"global"}`); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		wantEvents := []string{
			"start Phone", "establish Phone",
			"start Tokyo", "establish Tokyo",
			"close Phone", "release Phone",
		}
		if !slices.Equal(events, wantEvents) {
			t.Fatalf("switch sequence = %v, want %v", events, wantEvents)
		}

		after := testStatus(t, b.statusJSON())
		if !after.Running || after.Blocked || after.Server != profileB.Name ||
			after.Mode != "global" || after.TierPreference != "auto" || after.Tier != "fast" ||
			after.RescueAvailable {
			t.Fatalf("unexpected switched status: %+v", after)
		}
		if after.UpBytes != 0 || after.DownBytes != 0 || after.UpRate != 0 || after.DownRate != 0 {
			t.Fatalf("switch carried over traffic counters: %+v", after)
		}
		if after.MeasurementAt != nil || after.LatencyMs != nil || len(after.Routes) != 0 {
			t.Fatalf("switch carried over route measurements: %+v", after)
		}
		if after.ConnectedSince <= before.ConnectedSince {
			t.Fatalf("switch did not reset ConnectedSince: before=%d after=%d", before.ConnectedSince, after.ConnectedSince)
		}
	})
}

func TestSwitchProfileFromHealthyFailureAndRollback(t *testing.T) {
	rawA, profileA := sampleProfile(t)
	rawB, _ := secondSampleProfile(t, true)
	platform := &fakePlatform{statuses: make(chan string, 64)}
	var count int
	var instances []*fakeEngine
	b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
		count++
		attempt := count
		inst := &fakeEngine{
			options: opts,
			onStart: func() error {
				if attempt == 2 {
					return errors.New("pre-establish failure")
				}
				return nil
			},
			onEstablished: func() error {
				if attempt == 3 {
					return errors.New("post-establish failure")
				}
				return nil
			},
		}
		instances = append(instances, inst)
		return inst, nil
	}}
	defer b.stop()

	if err := b.start(rawA, `{"tier":"fast"}`, platform); err != nil {
		t.Fatal(err)
	}
	instances[0].options.VPN.CountBytes(300, 700)
	b.testRoutes()
	before := testStatus(t, b.statusJSON())

	// Pre-establishment failure keeps healthy session A untouched.
	if err := b.switchProfile(rawB, `{"tier":"fast"}`); err == nil {
		t.Fatal("expected pre-establish error")
	}
	st := testStatus(t, b.statusJSON())
	if !st.Running || st.Server != profileA.Name || st.LastError != "" || st.MeasurementAt == nil {
		t.Fatalf("pre-establish failure disturbed healthy session: %+v", st)
	}

	// Post-establishment failure rolls back to A preserving metrics and measurements.
	if err := b.switchProfile(rawB, `{"tier":"fast"}`); err == nil {
		t.Fatal("expected post-establish error")
	}
	st = testStatus(t, b.statusJSON())
	if !st.Running || st.Blocked || st.Server != profileA.Name || st.LastError != "" ||
		st.ConnectedSince != before.ConnectedSince || st.MeasurementAt == nil ||
		st.UpBytes != 300 || st.DownBytes != 700 {
		t.Fatalf("rollback did not preserve original session state: before=%+v after=%+v", before, st)
	}
}

func TestSwitchProfileFromBlockedRecovery(t *testing.T) {
	rawA, _ := sampleProfile(t)
	rawB, profileB := secondSampleProfile(t, true)
	platform := &fakePlatform{statuses: make(chan string, 64)}
	var released []string
	var count int
	b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
		count++
		step := count
		return &fakeEngine{
			options: opts,
			onStart: func() error {
				switch step {
				case 3:
					return errors.New("rollback failed")
				case 4:
					return errors.New("recovery failed before establish")
				}
				return nil
			},
			onEstablished: func() error {
				switch step {
				case 2:
					return errors.New("replace failed after establish")
				case 5:
					return errors.New("recovery failed after establish")
				}
				return nil
			},
			onReleaseTun: func() {
				released = append(released, string(rune('0'+step)))
			},
		}, nil
	}}
	defer b.stop()

	if err := b.start(rawA, `{"tier":"fast"}`, platform); err != nil {
		t.Fatal(err)
	}
	// Trigger blocked state (step 2 establishes guard "2", step 3 rollback fails before establish).
	if err := b.setMode("global"); err == nil {
		t.Fatal("expected blocked failure")
	}
	st := testStatus(t, b.statusJSON())
	if st.Running || !st.Blocked || !slices.Equal(released, []string{"1"}) {
		t.Fatalf("unexpected blocked state: status=%+v released=%v", st, released)
	}

	// Step 4: recovery fails before establishing a new TUN -> retain existing guard "2".
	if err := b.switchProfile(rawB, `{"tier":"fast"}`); err == nil {
		t.Fatal("expected pre-establish recovery failure")
	}
	st = testStatus(t, b.statusJSON())
	if st.Running || !st.Blocked || st.LastError == "" || !slices.Equal(released, []string{"1"}) {
		t.Fatalf("pre-establish recovery failure dropped existing guard: status=%+v released=%v", st, released)
	}

	// Step 5: recovery fails after establishing a new TUN -> release old guard "2", retain newest guard "5".
	if err := b.switchProfile(rawB, `{"tier":"fast"}`); err == nil {
		t.Fatal("expected post-establish recovery failure")
	}
	st = testStatus(t, b.statusJSON())
	if st.Running || !st.Blocked || st.LastError == "" || !slices.Equal(released, []string{"1", "2"}) {
		t.Fatalf("post-establish recovery failure did not swap guards cleanly: status=%+v released=%v", st, released)
	}

	// Step 6: recovery succeeds -> release guard "5", become Running on profile B.
	if err := b.switchProfile(rawB, `{"tier":"stealth"}`); err != nil {
		t.Fatalf("expected recovery to succeed: %v", err)
	}
	st = testStatus(t, b.statusJSON())
	if !st.Running || st.Blocked || st.Server != profileB.Name || st.Tier != "stealth" || st.LastError != "" ||
		!slices.Equal(released, []string{"1", "2", "5"}) {
		t.Fatalf("successful recovery state wrong: status=%+v released=%v", st, released)
	}

	b.stop()
	if !slices.Equal(released, []string{"1", "2", "5", "6"}) {
		t.Fatalf("stop did not release recovered guard cleanly: %v", released)
	}
}

func TestSwitchProfileWhenStoppedFails(t *testing.T) {
	raw, _ := sampleProfile(t)
	b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
		t.Fatal("should not construct an engine when stopped")
		return &fakeEngine{options: opts}, nil
	}}
	if err := b.switchProfile(raw, `{}`); err == nil {
		t.Fatal("expected error switching while stopped")
	}
}

func TestSameProfileApplyPreferencesPreservesDurationCountersAndMeasurements(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, _ := sampleProfile(t)
		platform := &fakePlatform{statuses: make(chan string, 64)}
		var instances []*fakeEngine
		b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
			inst := &fakeEngine{options: opts}
			instances = append(instances, inst)
			return inst, nil
		}}
		defer b.stop()

		if err := b.start(raw, `{"mode":"smart","tier":"fast","ipv6":true}`, platform); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		instances[0].options.VPN.CountBytes(1000, 4000)
		b.testRoutes()
		time.Sleep(3 * time.Second)
		synctest.Wait()

		before := testStatus(t, b.statusJSON())
		if before.UpBytes != 1000 || before.DownBytes != 4000 || before.MeasurementAt == nil || before.LatencyMs == nil {
			t.Fatalf("unexpected status before apply: %+v", before)
		}

		// Same profile, relay, and IPv6 -> preserve ConnectedSince, counters, AND measurements.
		if err := b.applyPreferences(`{"mode":"global","tier":"fast","ipv6":true}`); err != nil {
			t.Fatal(err)
		}
		after := testStatus(t, b.statusJSON())
		if len(instances) != 2 || !after.Running || after.Mode != "global" ||
			after.ConnectedSince != before.ConnectedSince ||
			after.UpBytes != 1000 || after.DownBytes != 4000 ||
			after.MeasurementAt == nil || after.LatencyMs == nil {
			t.Fatalf("same-profile apply did not preserve session metrics/measurements: before=%+v after=%+v", before, after)
		}

		// Next tick adds only delta to rates (no spike from carried-over totals).
		instances[1].options.VPN.CountBytes(50, 200)
		time.Sleep(time.Second)
		synctest.Wait()
		ticked := testStatus(t, b.statusJSON())
		if ticked.UpBytes != 1050 || ticked.DownBytes != 4200 || ticked.UpRate != 50 || ticked.DownRate != 200 {
			t.Fatalf("unexpected counters/rates after rebuild: %+v", ticked)
		}

		// Changing IPv6 invalidates measurements while still preserving ConnectedSince and counters.
		if err := b.applyPreferences(`{"mode":"global","tier":"fast","ipv6":false}`); err != nil {
			t.Fatal(err)
		}
		ipv6Changed := testStatus(t, b.statusJSON())
		if ipv6Changed.ConnectedSince != before.ConnectedSince ||
			ipv6Changed.UpBytes != 1050 || ipv6Changed.DownBytes != 4200 ||
			ipv6Changed.MeasurementAt != nil || ipv6Changed.LatencyMs != nil {
			t.Fatalf("IPv6 change did not reset measurements while preserving totals: %+v", ipv6Changed)
		}
	})
}

func TestHandoverTrafficDuringEstablishmentDoesNotSpikeFirstRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, _ := sampleProfile(t)
		platform := &fakePlatform{statuses: make(chan string, 64)}
		var instances []*fakeEngine
		b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
			idx := len(instances)
			inst := &fakeEngine{
				options: opts,
				onEstablished: func() error {
					if idx == 1 {
						// Simulate traffic arriving on the replacement engine before previous.close() and FreeOSMemory().
						opts.VPN.CountBytes(8000, 20000)
					}
					return nil
				},
			}
			instances = append(instances, inst)
			return inst, nil
		}}
		defer b.stop()

		if err := b.start(raw, `{"mode":"smart","tier":"fast"}`, platform); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		instances[0].options.VPN.CountBytes(1000, 4000)
		time.Sleep(time.Second)
		synctest.Wait()

		if err := b.applyPreferences(`{"mode":"global","tier":"fast"}`); err != nil {
			t.Fatal(err)
		}
		activated := testStatus(t, b.statusJSON())
		if activated.UpBytes != 9000 || activated.DownBytes != 24000 || activated.UpRate != 0 || activated.DownRate != 0 {
			t.Fatalf("unexpected status right after handover: %+v", activated)
		}

		instances[1].options.VPN.CountBytes(60, 180)
		time.Sleep(time.Second)
		synctest.Wait()
		ticked := testStatus(t, b.statusJSON())
		if ticked.UpBytes != 9060 || ticked.DownBytes != 24180 || ticked.UpRate != 60 || ticked.DownRate != 180 {
			t.Fatalf("first rate after handover spiked: %+v", ticked)
		}
	})
}

func TestPhysicalNetworkChangeInvalidatesRTTAndTestRoutesForChecksSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, _ := sampleProfile(t)
		platform := &fakePlatform{
			statuses: make(chan string, 64),
			network:  `{"defaultInterface":"wlan0","defaultIPv6Route":false,"defaultAddresses":["192.0.2.4/24"],"interfaces":[]}`,
		}
		var instances []*fakeEngine
		b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
			inst := &fakeEngine{options: opts}
			instances = append(instances, inst)
			return inst, nil
		}}
		defer b.stop()

		if err := b.start(raw, `{"mode":"smart","tier":"fast","ipv6":false}`, platform); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		st := testStatus(t, b.statusJSON())
		if st.SessionID <= 0 {
			t.Fatalf("expected positive sessionId, got %+v", st)
		}
		// Wrong session ID must not probe the active engine.
		if got := b.testRoutesFor(st.SessionID + 99); got != "{}" {
			t.Fatalf("testRoutesFor wrong session returned %s, want {}", got)
		}
		// Matching session ID probes and records measurements.
		if got := b.testRoutesFor(st.SessionID); got == "{}" {
			t.Fatal("testRoutesFor matching session returned empty map")
		}
		before := testStatus(t, b.statusJSON())
		if before.MeasurementAt == nil || before.LatencyMs == nil || len(before.Routes) == 0 {
			t.Fatalf("expected RTT measurement before network reset: %+v", before)
		}

		// Physical network change with identical IPv6 availability must invalidate RTT measurements.
		platform.network = `{"defaultInterface":"rmnet0","defaultIPv6Route":false,"defaultAddresses":["198.51.100.4/24"],"interfaces":[]}`
		b.networkChanged(true)
		after := testStatus(t, b.statusJSON())
		if after.MeasurementAt != nil || after.LatencyMs != nil || len(after.Routes) != 0 {
			t.Fatalf("physical network change did not invalidate RTT measurements: %+v", after)
		}
	})
}

func TestTestRoutesCancelsAndDiscardsOnPhysicalNetworkChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, _ := sampleProfile(t)
		platform := &fakePlatform{
			statuses: make(chan string, 64),
			network:  `{"defaultInterface":"wlan0","defaultIPv6Route":false,"defaultAddresses":["192.0.2.4/24"],"interfaces":[]}`,
		}
		var probeActive atomic.Bool
		startedProbe := make(chan struct{}, 4)
		b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
			return &fakeEngine{
				options: opts,
				onProbe: func(ctx context.Context, _ string) error {
					if !probeActive.Load() {
						return nil
					}
					startedProbe <- struct{}{}
					<-ctx.Done()
					return ctx.Err()
				},
			}, nil
		}}
		defer b.stop()

		if err := b.start(raw, `{"mode":"smart","tier":"fast","ipv6":false}`, platform); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		probeActive.Store(true)
		sid := testStatus(t, b.statusJSON()).SessionID
		done := make(chan string, 1)
		go func() { done <- b.testRoutesFor(sid) }()
		<-startedProbe
		b.networkChanged(true)
		if res := <-done; res != "{}" {
			t.Fatalf("expected cancelled probe to return {}, got %s", res)
		}
		after := testStatus(t, b.statusJSON())
		if after.MeasurementAt != nil || after.LatencyMs != nil || len(after.Routes) != 0 {
			t.Fatalf("cancelled probe wrote stale measurements: %+v", after)
		}
	})
}

type failingRefreshEngine struct {
	fakeEngine
	refreshErr error
}

func (e *failingRefreshEngine) RefreshVPNNetwork(reset bool) (bool, error) {
	if e.refreshErr != nil {
		return true, e.refreshErr
	}
	return e.fakeEngine.RefreshVPNNetwork(reset)
}

func TestNetworkRebuildAndRefreshErrorsSurface(t *testing.T) {
	raw, _ := sampleProfile(t)
	platform := &fakePlatform{
		statuses: make(chan string, 64),
		network:  `{"defaultInterface":"wlan0","defaultIPv6Route":false,"defaultAddresses":["192.0.2.4/24"],"interfaces":[]}`,
	}
	var count int
	b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
		count++
		attempt := count
		return &failingRefreshEngine{
			fakeEngine: fakeEngine{
				options: opts,
				onStart: func() error {
					if attempt == 2 {
						return errors.New("rebuild failed before tun")
					}
					return nil
				},
			},
			refreshErr: errors.New("refresh failed"),
		}, nil
	}}
	defer b.stop()

	if err := b.start(raw, `{"mode":"smart","tier":"fast","ipv6":false}`, platform); err != nil {
		t.Fatal(err)
	}
	// IPv6 flip triggers rebuild failure before TUN -> surface error while keeping session alive.
	platform.network = `{"defaultInterface":"wlan0","defaultIPv6Route":true,"defaultAddresses":["192.0.2.4/24","fd12::1/64"],"interfaces":[]}`
	b.networkChanged(false)
	st := testStatus(t, b.statusJSON())
	if !st.Running || st.LastError == "" {
		t.Fatalf("recoverable network rebuild failure was silently ignored: %+v", st)
	}

	// Same IPv6 availability triggers RefreshVPNNetwork failure -> surface error.
	platform.network = `{"defaultInterface":"wlan0","defaultIPv6Route":false,"defaultAddresses":["192.0.2.5/24"],"interfaces":[]}`
	b.networkChanged(true)
	st = testStatus(t, b.statusJSON())
	if !st.Running || st.LastError != "Could not refresh the VPN network" {
		t.Fatalf("network refresh failure was silently ignored: %+v", st)
	}
}

func TestNetworkRebuildPostEstablishRollbackReportsErrorAndClearsRTT(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, _ := sampleProfile(t)
		platform := &fakePlatform{
			statuses: make(chan string, 64),
			network:  `{"defaultInterface":"wlan0","defaultIPv6Route":false,"defaultAddresses":["192.0.2.4/24"],"interfaces":[]}`,
		}
		var count int
		b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
			count++
			attempt := count
			return &fakeEngine{
				options: opts,
				onEstablished: func() error {
					if attempt == 2 {
						return errors.New("post-establish network rebuild failure")
					}
					return nil
				},
			}, nil
		}}
		defer b.stop()

		if err := b.start(raw, `{"mode":"smart","tier":"fast","ipv6":false}`, platform); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if got := b.testRoutes(); got == "{}" {
			t.Fatal("expected route measurements before network rebuild")
		}
		before := testStatus(t, b.statusJSON())
		if len(before.Routes) == 0 || before.MeasurementAt == nil || before.LatencyMs == nil {
			t.Fatalf("expected populated RTT before network rebuild: %+v", before)
		}

		// Drain earlier status notifications.
		for len(platform.statuses) > 0 {
			<-platform.statuses
		}

		// Flip IPv6 route availability: attempt 2 fails after establishing TUN, attempt 3 rolls back.
		platform.network = `{"defaultInterface":"rmnet0","defaultIPv6Route":true,"defaultAddresses":["198.51.100.4/24","fd12::1/64"],"interfaces":[]}`
		b.networkChanged(true)
		synctest.Wait()

		after := testStatus(t, b.statusJSON())
		if !after.Running || after.Blocked {
			t.Fatalf("expected surviving rolled-back session to remain running: %+v", after)
		}
		if after.LastError == "" {
			t.Fatalf("network rebuild rollback lost LastError on surviving session: %+v", after)
		}
		if len(after.Routes) != 0 || after.MeasurementAt != nil || after.LatencyMs != nil {
			t.Fatalf("network rebuild rollback retained stale RTT: %+v", after)
		}
		if after.SessionID == before.SessionID {
			t.Fatalf("expected rollback to install a new session ID, still %d", after.SessionID)
		}
		var sawErrorStatus bool
		for len(platform.statuses) > 0 {
			s := testStatus(t, <-platform.statuses)
			if s.Running && s.LastError != "" && len(s.Routes) == 0 {
				sawErrorStatus = true
			}
		}
		if !sawErrorStatus {
			t.Fatal("platform.OnStatus was not notified of rollback error with cleared routes")
		}
	})
}

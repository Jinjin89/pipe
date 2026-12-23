// SPDX-License-Identifier: GPL-3.0-or-later

package mobile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"pipe/internal/config"
	"pipe/internal/engine"
	"pipe/internal/failover"
	"pipe/internal/link"
	"pipe/internal/logring"
	"pipe/internal/update"
)

type clientEngine interface {
	Start() error
	Close() error
	ProbeLatency(context.Context, string, bool) (bool, time.Duration, bool, error)
	MeasureRTT(context.Context, string) (time.Duration, bool, error)
	SelectTier(string) error
	FastGeneration() uint64
	RetireFastGeneration(uint64) bool
	RelayState(string) string
	VPNOnline() bool
	RefreshVPNNetwork(reset bool) (bool, error)
}

func createEngine(ctx context.Context, options engine.Options) (clientEngine, error) {
	return engine.New(ctx, options)
}

type vpnStatus struct {
	Running         bool                    `json:"running"`
	Blocked         bool                    `json:"blocked,omitempty"`
	SessionID       int64                   `json:"sessionId,omitempty"`
	Mode            string                  `json:"mode"`
	Tier            string                  `json:"tier"`
	TierPreference  string                  `json:"tierPreference"`
	RescueAvailable bool                    `json:"rescueAvailable"`
	Server          string                  `json:"server"`
	Relay           string                  `json:"relay"`
	RelayState      string                  `json:"relayState"`
	UpBytes         int64                   `json:"upBytes"`
	DownBytes       int64                   `json:"downBytes"`
	UpRate          int64                   `json:"upBytesPerSecond"`
	DownRate        int64                   `json:"downBytesPerSecond"`
	LastError       string                  `json:"lastError"`
	LatencyMs       *int64                  `json:"latencyMs"`
	Routes          map[string]routeLatency `json:"routes"`
	MeasurementAt   *time.Time              `json:"measurementAt,omitempty"`
	ConnectedSince  int64                   `json:"connectedSince"` // unix milliseconds, 0 when off
}

type routeLatency struct {
	Ms  int64     `json:"ms"`
	OK  bool      `json:"ok"`
	At  time.Time `json:"at"`
	Via string    `json:"via,omitempty"`
}

type bridge struct {
	mu            sync.Mutex
	active        *session
	starting      bool
	updates       []*update.Manager
	newEngine     func(context.Context, engine.Options) (clientEngine, error)
	nextSessionID atomic.Int64
	guard         func()   // owns the current Android VPN descriptor independent of the engine
	guardPlatform Platform // owning service platform retained while blocked

	stateMu sync.Mutex
	state   vpnStatus
	owner   *session

	// fakeIP outlives every session (see clientctl.Controller.fakeIP).
	fakeIP *engine.FakeIP
}

type session struct {
	settings
	sessionID     int64
	platform      Platform
	engine        clientEngine
	ctx           context.Context
	cancel        context.CancelFunc
	networkCtx    context.Context
	cancelNetwork context.CancelFunc

	up, down   atomic.Int64
	wake       chan struct{}
	reportDone chan struct{}
	online     atomic.Bool
	controller atomic.Pointer[failover.Controller]
	stopAuto   context.CancelFunc
	autoDone   chan struct{}
	netIPv6    bool

	life        sync.Mutex
	closing     bool
	probeCancel context.CancelFunc // guarded by life
	work        sync.WaitGroup     // in-flight operations that use the engine
}

// begin registers a background task; it fails once the session is closing.
func (s *session) begin() bool {
	s.life.Lock()
	defer s.life.Unlock()
	if s.closing {
		return false
	}
	s.work.Add(1)
	return true
}

func (b *bridge) start(profile, prefsJSON string, platform Platform) error {
	if platform == nil {
		return errors.New("VPN platform is required")
	}
	next, err := prepare(profile, prefsJSON)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.starting = true
	defer func() { b.starting = false }()
	for _, manager := range b.updates {
		manager.CancelDirect()
	}
	if b.active != nil || b.guard != nil {
		return errors.New("VPN is already running")
	}
	if runtime.GOOS == "android" {
		debug.SetMemoryLimit(32 * 1024 * 1024)
		debug.SetGCPercent(50)
	}
	if b.fakeIP == nil {
		b.fakeIP = &engine.FakeIP{}
	}
	netIPv6 := engine.VPNNetworkIPv6(platform.NetworkState())
	s, release, err := b.buildGuarded(next, platform, netIPv6)
	if err != nil {
		if release != nil {
			release()
		}
		return b.startError(err.Error())
	}
	b.activate(s, release, true)
	return nil
}

func profileIdentity(profile *link.Profile) string {
	if profile == nil {
		return ""
	}
	encoded, err := profile.Encode()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(encoded))
	return hex.EncodeToString(sum[:])
}

func (b *bridge) switchProfile(profile, prefsJSON string) error {
	next, err := prepare(profile, prefsJSON)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.starting = true
	defer func() { b.starting = false }()
	for _, manager := range b.updates {
		manager.CancelDirect()
	}
	if previous := b.active; previous != nil {
		netIPv6 := engine.VPNNetworkIPv6(previous.platform.NetworkState())
		return b.replaceForNetworkWithReset(previous, next, netIPv6, true)
	}
	if b.guard != nil {
		platform := b.guardPlatform
		if platform == nil {
			return errors.New("VPN platform is unavailable")
		}
		netIPv6 := engine.VPNNetworkIPv6(platform.NetworkState())
		replacement, guard, err := b.buildGuarded(next, platform, netIPv6)
		if err != nil {
			if guard != nil {
				// A new TUN was established before failure: release the old guard and keep the newest.
				b.replaceGuard(guard)
			}
			b.stateMu.Lock()
			b.state.Running = false
			b.state.Blocked = true
			b.state.LastError = err.Error()
			b.stateMu.Unlock()
			platform.OnStatus(b.statusJSON())
			return err
		}
		b.activate(replacement, guard, true)
		return nil
	}
	return errors.New("VPN is not running")
}

func (b *bridge) buildGuarded(next settings, platform Platform, netIPv6 bool) (s *session, release func(), err error) {
	s, err = b.buildSession(next, platform, func(closeTun func()) {
		release = closeTun
	}, netIPv6)
	return
}

func (b *bridge) buildSession(next settings, platform Platform, holdTun func(func()), netIPv6 bool) (*session, error) {
	client := networkClientOptions(next.client, netIPv6)
	var engineConfig engine.Object
	client.LANDNSServers = func() []netip.AddrPort {
		return engine.VPNNetworkLANDNSServers(platform.NetworkState(), engineConfig)
	}
	if client.Mode == config.Direct {
		client.Rules = nil // Direct means pipe is not used; prefs keep the rules.
	}
	compiled, err := config.BuildClient(client)
	if err != nil {
		return nil, errors.New("VPN configuration is invalid")
	}
	engineConfig = compiled.Config
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{
		settings: next, platform: platform, ctx: ctx, cancel: cancel,
		wake: make(chan struct{}, 1), netIPv6: netIPv6,
	}
	compiled.LogWriter = logs.Writer()
	s.networkCtx, s.cancelNetwork = context.WithCancel(ctx)
	compiled.FakeIP = b.fakeIP
	compiled.VPN = &engine.VPNOptions{
		Platform: platform, PerApp: next.apps.Mode, Packages: next.apps.Packages, HoldTun: holdTun,
		CountBytes: func(up, down int64) {
			s.up.Add(up)
			s.down.Add(down)
		},
	}
	compiled.ObserveTraffic = func() {
		if controller := s.controller.Load(); s.online.Load() && controller != nil {
			controller.ObserveTraffic()
		}
	}
	compiled.ObserveFastDemand = func(gen uint64) {
		if controller := s.controller.Load(); s.online.Load() && controller != nil {
			controller.ObserveFastDemand(gen)
		}
	}
	compiled.ObserveFastProgress = func(gen uint64) {
		if controller := s.controller.Load(); s.online.Load() && controller != nil {
			controller.ObserveFastProgress(gen)
		}
	}
	compiled.ObserveFastFailure = func(gen uint64, err error) {
		if controller := s.controller.Load(); s.online.Load() && controller != nil {
			controller.ObserveFastFailure(gen, err)
		}
	}
	compiled.ObserveFastStall = func() {
		if controller := s.controller.Load(); s.online.Load() && controller != nil {
			controller.SuspectFastStall()
		}
	}
	instance, err := b.newEngine(ctx, compiled)
	if err != nil {
		cancel()
		return nil, errors.New("VPN engine configuration failed")
	}
	s.engine = instance
	if err := b.enableAuto(s); err != nil {
		_ = s.close()
		return nil, err
	}
	if err := instance.Start(); err != nil {
		_ = s.close()
		return nil, errors.New("Could not establish the Android VPN")
	}
	s.online.Store(instance.VPNOnline())
	return s, nil
}

func (b *bridge) activate(s *session, guard func(), resetMetrics bool) {
	connectedSince := time.Now().UnixMilli()
	routes := map[string]routeLatency{}
	var measuredAt *time.Time
	var preserveMetrics bool
	var prevUp, prevDown int64
	if previous := b.active; previous != nil {
		preserveMetrics = !resetMetrics && previous.profileKey != "" && previous.profileKey == s.profileKey
		if preserveMetrics {
			b.stateMu.Lock()
			if b.state.Running && b.state.ConnectedSince != 0 {
				connectedSince = b.state.ConnectedSince
			}
			if previous.client.Relay == s.client.Relay && previous.client.IPv6 == s.client.IPv6 && previous.netIPv6 == s.netIPv6 {
				routes, measuredAt = maps.Clone(b.state.Routes), b.state.MeasurementAt
			}
			b.stateMu.Unlock()
		}
		_ = previous.close()
		if preserveMetrics {
			prevUp, prevDown = previous.up.Load(), previous.down.Load()
			s.up.Add(prevUp)
			s.down.Add(prevDown)
		}
		if runtime.GOOS == "android" {
			debug.FreeOSMemory()
		}
	}
	s.sessionID = b.nextSessionID.Add(1)
	b.active = s
	b.guardPlatform = s.platform
	b.replaceGuard(guard)
	tier := displayedTier(s.client.Mode, s.client.Tier)
	// Snapshot the actual replacement counters and timestamp synchronously after
	// establishment, previous.close(), and FreeOSMemory() so pre-report traffic
	// cannot spike the first reported rate.
	reportStart := time.Now()
	upBytes, downBytes := s.up.Load(), s.down.Load()
	safeName := sanitizeDisplayName(s.client.Profile.Name, s.client.Profile)
	b.stateMu.Lock()
	b.owner = s
	b.state = vpnStatus{
		Running: true, SessionID: s.sessionID, Mode: s.client.Mode, Tier: tier,
		TierPreference: string(s.client.Tier), RescueAvailable: s.client.Profile.CDN != "",
		Server: safeName, Routes: routes, MeasurementAt: measuredAt,
		LatencyMs: routeMs(routes, tier),
		Relay:     sanitizeMetadataField(s.relayHost, s.client.Profile, "[redacted relay]"),
		RelayState: s.engine.RelayState(tier),
		UpBytes: upBytes, DownBytes: downBytes,
		ConnectedSince: connectedSince,
	}
	b.stateMu.Unlock()
	logs.Add(logring.Info, "pipe", "Connected to "+safeName)
	if s.client.Mode != config.Direct && s.online.Load() && s.begin() {
		ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
		s.life.Lock()
		s.probeCancel = cancel
		s.life.Unlock()
		go func() {
			defer s.work.Done()
			defer s.cancelConnectProbe()
			b.connectProbe(ctx, s, tier)
		}()
	}
	b.resumeAuto(s)
	s.reportDone = make(chan struct{})
	go b.report(s, upBytes, downBytes, reportStart)
}

func (s *session) cancelConnectProbe() {
	s.life.Lock()
	defer s.life.Unlock()
	if s.probeCancel != nil {
		s.probeCancel()
		s.probeCancel = nil
	}
}

// connectProbe checks the active tier once after connecting.
func (b *bridge) connectProbe(ctx context.Context, s *session, tier string) {
	b.stateMu.Lock()
	current := b.owner == s && b.state.Tier == tier
	b.stateMu.Unlock()
	if !current || ctx.Err() != nil {
		return
	}
	_, _, _, _ = s.engine.ProbeLatency(ctx, tier, false)
}

func displayedTier(mode string, tier failover.Tier) string {
	if mode == config.Direct {
		return config.Direct
	}
	if tier == failover.Auto {
		return string(failover.Fast)
	}
	return string(tier)
}

func (b *bridge) startError(message string) error {
	b.stateMu.Lock()
	b.state.LastError = message
	b.stateMu.Unlock()
	return errors.New(message)
}

func (b *bridge) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopLocked()
}

func (b *bridge) stopLocked() {
	b.endSession(nil, "")
}

func (b *bridge) replaceGuard(next func()) {
	previous := b.guard
	b.guard = next
	if previous != nil {
		previous()
	}
}

func (b *bridge) endSession(guard func(), reason string) {
	s := b.active
	if s == nil && b.guard == nil {
		return
	}
	b.active = nil
	var err error
	if s != nil {
		err = s.close()
	}
	if guard == nil {
		b.guardPlatform = nil
	} else if s != nil {
		b.guardPlatform = s.platform
	}
	b.replaceGuard(guard)
	b.stateMu.Lock()
	b.owner = nil
	b.state.Running, b.state.Blocked = false, guard != nil
	b.state.SessionID = 0
	b.state.Tier = ""
	b.state.Relay, b.state.RelayState = "", ""
	b.state.LatencyMs, b.state.ConnectedSince = nil, 0
	b.state.Routes, b.state.MeasurementAt = map[string]routeLatency{}, nil
	if s != nil {
		b.state.UpBytes, b.state.DownBytes = s.up.Load(), s.down.Load()
	}
	b.state.UpRate, b.state.DownRate = 0, 0
	b.state.LastError = reason
	if err != nil && reason == "" {
		b.state.LastError = "VPN shutdown reported an error"
	}
	b.stateMu.Unlock()
	if s != nil {
		s.platform.OnStatus(b.statusJSON())
	}
	logs.Add(logring.Info, "pipe", "Disconnected")
}

func (s *session) close() error {
	s.life.Lock()
	s.closing = true
	s.life.Unlock()
	s.cancel()
	s.cancelConnectProbe()
	s.work.Wait()
	s.disableAuto()
	if s.reportDone != nil {
		<-s.reportDone
	}
	err := s.engine.Close()
	s.engine = nil
	return err
}

func (b *bridge) setTier(value string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.active
	if s == nil {
		return errors.New("VPN is not running")
	}
	tier := failover.Tier(value)
	if !validTier(tier, s.client.Profile.CDN != "") {
		return errors.New("tier is unavailable for this profile")
	}
	if tier == s.client.Tier {
		return nil
	}
	s.disableAuto()
	selected := tier
	if selected == failover.Auto {
		selected = failover.Fast
	}
	s.cancelConnectProbe()
	if err := s.engine.SelectTier(string(selected)); err != nil {
		_ = b.enableAuto(s)
		b.resumeAuto(s)
		return errors.New("VPN tier could not be selected")
	}
	s.client.Tier = tier
	b.update(s, func(status *vpnStatus) {
		status.Tier = displayedTier(s.client.Mode, tier)
		status.RelayState = s.engine.RelayState(status.Tier)
		status.LatencyMs = routeMs(status.Routes, status.Tier)
		status.TierPreference = value
		status.LastError = ""
	})
	s.notify()
	err := b.enableAuto(s)
	b.resumeAuto(s)
	return err
}

func (b *bridge) setMode(mode string) error {
	if !config.ValidMode(mode) {
		return errors.New("mode must be smart, global or direct")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.active
	if s == nil {
		return errors.New("VPN is not running")
	}
	if s.client.Mode == mode {
		return nil
	}
	next := s.settings
	next.client.Mode = mode
	return b.replace(s, next)
}

func (b *bridge) applyPreferences(prefsJSON string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.active
	if s == nil {
		return errors.New("VPN is not running")
	}
	next, err := prepareProfile(s.client.Profile, prefsJSON)
	if err != nil {
		return err
	}
	if next.client.Mode == s.client.Mode && next.client.IPv6 == s.client.IPv6 &&
		next.client.Tier == s.client.Tier && next.client.Relay == s.client.Relay && next.apps.Mode == s.apps.Mode &&
		slices.Equal(next.apps.Packages, s.apps.Packages) &&
		next.client.LogLevel == s.client.LogLevel && slices.Equal(next.client.Rules, s.client.Rules) &&
		next.client.TestAddress == s.client.TestAddress && next.client.TestCAFile == s.client.TestCAFile {
		return nil
	}
	return b.replace(s, next)
}

func (b *bridge) replace(previous *session, next settings) error {
	return b.replaceForNetwork(previous, next, engine.VPNNetworkIPv6(previous.platform.NetworkState()))
}

func (b *bridge) replaceForNetwork(previous *session, next settings, netIPv6 bool) error {
	return b.replaceForNetworkWithReset(previous, next, netIPv6, false)
}

func (b *bridge) replaceForNetworkWithReset(previous *session, next settings, netIPv6 bool, resetMetrics bool) error {
	replacement, guard, err := b.buildGuarded(next, previous.platform, netIPv6)
	if err == nil {
		b.activate(replacement, guard, resetMetrics)
		return nil
	}
	if guard == nil {
		return err
	}
	// The most recently established interface owns Android's routes.
	// Retain it across a failed engine start, including a failed rollback.
	restored, rollbackGuard, restoreErr := b.buildGuarded(previous.settings, previous.platform, previous.netIPv6)
	if restoreErr == nil {
		b.activate(restored, rollbackGuard, false)
		guard()
	} else {
		if rollbackGuard != nil {
			guard()
			guard = rollbackGuard
		}
		b.endSession(guard, err.Error())
	}
	return err
}

func (b *bridge) networkChanged(reset bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := b.active; s != nil {
		// Offline is not "no IPv6": the TUN stays as it is and the engine
		// pauses until a network returns, so a handoff swaps the TUN at most once.
		state := s.platform.NetworkState()
		if netIPv6 := engine.VPNNetworkIPv6(state); netIPv6 != s.netIPv6 && engine.VPNNetworkOnline(state) {
			// Invalidate RTT measurements and cancel in-flight probes before attempting rebuild
			// so stale RTT can never survive a failed rebuild and rollback.
			s.cancelNetwork()
			b.update(s, func(status *vpnStatus) {
				status.Routes = map[string]routeLatency{}
				status.MeasurementAt = nil
				status.LatencyMs = nil
			})
			if err := b.replaceForNetwork(s, s.settings, netIPv6); err != nil {
				if current := b.active; current != nil {
					if current == s && current.networkCtx.Err() != nil {
						current.networkCtx, current.cancelNetwork = context.WithCancel(current.ctx)
					}
					b.update(current, func(status *vpnStatus) { status.LastError = err.Error() })
					current.notify()
					current.platform.OnStatus(b.statusJSON())
				}
			}
			return
		}
		// Invalidate RTT measurements and cancel in-flight probes on any physical network change,
		// even when IPv6 availability stays unchanged.
		if reset {
			s.cancelNetwork()
			b.update(s, func(status *vpnStatus) {
				status.Routes = map[string]routeLatency{}
				status.MeasurementAt = nil
				status.LatencyMs = nil
			})
		}
		online, err := s.engine.RefreshVPNNetwork(reset)
		if err != nil {
			b.update(s, func(status *vpnStatus) { status.LastError = "Could not refresh the VPN network" })
			s.notify()
			return
		}
		s.online.Store(online)
		if !online {
			s.cancelNetwork()
			s.pauseAuto()
			if reset {
				s.notify()
			}
			return
		}
		if s.networkCtx.Err() != nil {
			s.networkCtx, s.cancelNetwork = context.WithCancel(s.ctx)
		}
		b.update(s, func(status *vpnStatus) {
			if status.LastError == "Could not refresh the VPN network" {
				status.LastError = ""
			}
		})
		if reset && s.client.Relay != "" {
			b.refreshRelayState(s)
		}
		if reset {
			s.notify()
		}
		if controller := s.controller.Load(); reset && controller != nil {
			controller.Reset()
		}
		b.resumeAuto(s)
	}
}

func (b *bridge) enableAuto(s *session) error {
	if s.client.Mode == config.Direct || s.client.Tier != failover.Auto {
		return nil
	}
	var extraProbeTime time.Duration
	if s.client.Relay != "" {
		extraProbeTime = engine.RelayFallbackDelay
	}
	controller, err := failover.New(failover.Options{
		Tiers:                failover.Available(s.client.Profile.CDN != ""),
		ExtraProbeTime:       extraProbeTime,
		FastGeneration:       s.engine.FastGeneration,
		RetireFastGeneration: s.engine.RetireFastGeneration,
		Probe: func(ctx context.Context, tier failover.Tier, burst bool) (bool, error) {
			stalled, _, _, err := s.engine.ProbeLatency(ctx, string(tier), burst)
			return stalled, err
		},
		Select: func(tier failover.Tier) error {
			s.cancelConnectProbe()
			if err := s.engine.SelectTier(string(tier)); err != nil {
				return err
			}
			var from string
			b.update(s, func(status *vpnStatus) {
				from = status.Tier
				status.Tier = string(tier)
				status.RelayState = s.engine.RelayState(status.Tier)
				status.LatencyMs = routeMs(status.Routes, string(tier))
			})
			if from != "" && from != string(tier) {
				logs.Add(logring.Info, "pipe", "Route switched: "+from+" -> "+string(tier))
			}
			s.notify()
			return nil
		},
	})
	if err != nil {
		return errors.New("VPN failover could not start")
	}
	s.controller.Store(controller)
	return nil
}

func (b *bridge) resumeAuto(s *session) {
	controller := s.controller.Load()
	if !s.online.Load() || controller == nil || s.stopAuto != nil {
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	s.stopAuto, s.autoDone = cancel, done
	go func() {
		defer close(done)
		if err := controller.Run(ctx); err != nil && ctx.Err() == nil {
			b.update(s, func(status *vpnStatus) { status.LastError = "VPN failover could not select a tier" })
			s.notify()
		}
	}()
}

func (s *session) disableAuto() {
	s.controller.Store(nil)
	s.pauseAuto()
}

func (s *session) pauseAuto() {
	if s.stopAuto != nil {
		s.stopAuto()
		<-s.autoDone
		s.stopAuto = nil
	}
}

func (s *session) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (b *bridge) update(s *session, update func(*vpnStatus)) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if b.owner == s {
		update(&b.state)
	}
}

func routeMs(routes map[string]routeLatency, tier string) *int64 {
	if r, ok := routes[tier]; ok && r.OK && r.Ms > 0 {
		ms := r.Ms
		return &ms
	}
	return nil
}

// testRoutes measures the application RTT of each available route in parallel.
func (b *bridge) testRoutes() string { return b.testRoutesFor(0) }

// testRoutesFor binds the route probe to expectedSessionID under b.mu when
// expectedSessionID > 0, and ties the probe lifetime to the active network context.
func (b *bridge) testRoutesFor(expectedSessionID int64) string {
	b.mu.Lock()
	s := b.active
	var instance clientEngine
	var netCtx context.Context
	var sessionCtx context.Context
	started := false
	if s != nil && s.engine != nil && s.client.Mode != config.Direct &&
		(expectedSessionID <= 0 || s.sessionID == expectedSessionID) && s.begin() {
		instance = s.engine
		netCtx = s.networkCtx
		sessionCtx = s.ctx
		started = true
	}
	b.mu.Unlock()
	result := map[string]routeLatency{}
	if started {
		defer s.work.Done()
		ctx, cancel := context.WithTimeout(netCtx, 12*time.Second)
		defer cancel()
		if e, ok := instance.(interface {
			ProbeContext(context.Context) context.Context
		}); ok {
			ctx = e.ProbeContext(ctx)
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, tier := range failover.Available(s.client.Profile.CDN != "") {
			wg.Add(1)
			go func() {
				defer wg.Done()
				probeCtx, stop := context.WithTimeout(ctx, 8*time.Second)
				defer stop()
				rtt, via, err := instance.MeasureRTT(probeCtx, string(tier))
				entry := routeLatency{At: time.Now(), OK: err == nil && probeCtx.Err() == nil && netCtx.Err() == nil}
				if entry.OK && rtt > 0 {
					entry.Ms = max(rtt.Round(time.Millisecond).Milliseconds(), 1)
				}
				if entry.OK && via {
					entry.Via = "relay"
				}
				mu.Lock()
				result[string(tier)] = entry
				mu.Unlock()
			}()
		}
		wg.Wait()
		if netCtx.Err() == nil && sessionCtx.Err() == nil {
			at := time.Now()
			b.update(s, func(status *vpnStatus) {
				if netCtx.Err() == nil && sessionCtx.Err() == nil {
					status.Routes = result
					status.MeasurementAt = &at
					status.LatencyMs = routeMs(result, status.Tier)
				}
			})
			s.notify()
		} else {
			result = map[string]routeLatency{}
		}
	}
	body, _ := json.Marshal(result)
	return string(body)
}

func (b *bridge) statusJSON() string {
	b.stateMu.Lock()
	status := b.state
	if status.Routes != nil {
		status.Routes = maps.Clone(status.Routes)
	} else {
		status.Routes = map[string]routeLatency{}
	}
	if status.LatencyMs != nil {
		v := *status.LatencyMs
		status.LatencyMs = &v
	}
	b.stateMu.Unlock()
	body, _ := json.Marshal(status)
	return string(body)
}

func (b *bridge) refreshRelayState(s *session) {
	b.update(s, func(status *vpnStatus) { status.RelayState = s.engine.RelayState(status.Tier) })
}

func (b *bridge) report(s *session, up, down int64, last time.Time) {
	defer close(s.reportDone)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if s.client.Relay != "" {
			b.refreshRelayState(s)
		}
		s.platform.OnStatus(b.statusJSON())
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
		case now := <-ticker.C:
			newUp, newDown := s.up.Load(), s.down.Load()
			duration := now.Sub(last).Seconds()
			if duration > 0 {
				b.update(s, func(status *vpnStatus) {
					status.UpBytes, status.DownBytes = newUp, newDown
					status.UpRate = int64(float64(newUp-up) / duration)
					status.DownRate = int64(float64(newDown-down) / duration)
				})
				up, down, last = newUp, newDown, now
			}
		}
	}
}

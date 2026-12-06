// SPDX-License-Identifier: GPL-3.0-or-later

// Package clientctl runs the desktop and command-line client sessions.
package clientctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pipe/internal/config"
	"pipe/internal/engine"
	"pipe/internal/failover"
	"pipe/internal/link"
	"pipe/internal/logring"
	"pipe/internal/sysdns"
)

const (
	StateOff        = "off"
	StateConnecting = "connecting"
	StateOn         = "on"
	StateError      = "error"

	probeTimeout       = 8 * time.Second
	IPv6WatchInterval  = 10 * time.Second
	wakeSleepThreshold = 5 * time.Second
)

var errGuardedPaused = errors.New("Network traffic is paused while Pipe restores the TUN connection. Reconnect or disconnect first.")

type Options struct {
	Profile  link.Profile  // zero for a session without a proxy profile
	Relay    string        // optional relay code
	Mode     string        // smart|global|direct
	Tier     failover.Tier // auto|fast|stealth|rescue
	IPv6     bool
	Rules    []config.Rule
	Listen   string // loopback addr:port, default 127.0.0.1:7890
	LogLevel string // warn|info|debug
	// TUN also keeps the mixed inbound on Listen unless TUNOnly is set.
	TUN, TUNOnly bool
	// RulesInDirect applies user rules even when the default route is direct.
	RulesInDirect bool
	SystemProxy   bool
	TestCAFile    string
	TestAddress   netip.Addr
	TestHosts     map[string]netip.Addr
}

// UsesProxy reports whether any traffic can use a proxy tier.
func (o Options) UsesProxy() bool {
	return o.Mode != config.Direct || (o.RulesInDirect && slices.ContainsFunc(o.Rules, func(r config.Rule) bool {
		return r.Action == "proxy"
	}))
}

// Settings configure reporting for the controller's lifetime.
// Callbacks must not call lifecycle methods on the controller.
type Settings struct {
	Logs             *logring.Ring
	EngineLogOutput  io.Writer
	OnTier           func(failover.Tier)
	OnRelayStatus    func(host, state string) // status tick for a configured relay
	OnFailoverError  func(error)
	RawErrors        bool // keep underlying engine errors in results and status
	SkipConnectProbe bool
	MaxRules         int // zero leaves the limit to the caller
}

type RouteLatency struct {
	Ms  int64     `json:"ms"`
	OK  bool      `json:"ok"`
	At  time.Time `json:"at"`
	Via string    `json:"via,omitempty"`
}

type Status struct {
	State           string                  `json:"state"`             // off|connecting|on|error
	Guarded         bool                    `json:"guarded,omitempty"` // the drop-only TUN device holds capture
	Profile         string                  `json:"profile"`
	Server          string                  `json:"server"` // host only
	Relay           string                  `json:"relay"`
	RelayState      string                  `json:"relayState"`
	Mode            string                  `json:"mode"`
	TierPreference  string                  `json:"tierPreference"`
	Tier            string                  `json:"tier"` // active route: fast|stealth|rescue|direct|""
	RescueAvailable bool                    `json:"rescueAvailable"`
	IPv6Available   *bool                   `json:"ipv6Available"` // the network has IPv6; null when off
	TUNIPv6         bool                    `json:"tunIPv6"`       // the active TUN has IPv6 capture configured
	LatencyMs       *int64                  `json:"latencyMs"`     // null until measured
	Routes          map[string]RouteLatency `json:"routes"`
	Listen          string                  `json:"listen"`
	UpBytes         int64                   `json:"upBytes"`
	DownBytes       int64                   `json:"downBytes"`
	UpRate          int64                   `json:"upBytesPerSecond"`
	DownRate        int64                   `json:"downBytesPerSecond"`
	ProxyUpRate     int64                   `json:"proxyUpBytesPerSecond"`
	ProxyDownRate   int64                   `json:"proxyDownBytesPerSecond"`
	ConnectedSince  *time.Time              `json:"connectedSince"`
	LastError       string                  `json:"lastError"`
}

// engineAPI is the part of engine.Instance the controller uses.
type engineAPI interface {
	probeEngine
	SelectTier(string) error
	RelayState(tag string) string
	DefaultInterface() string
	OnNetworkChange(reset func()) func()
	ResetNetworkForSleep(slept time.Duration) bool
}

type sleepDetector interface {
	Supported() bool
	Check() (slept time.Duration, ok bool)
}

// Controller owns at most one running session.
type Controller struct {
	settings       Settings
	newEngine      func(context.Context, engine.Options) (engineAPI, error)
	landDNSServers func() []netip.AddrPort
	OnStopped      func()

	mu      sync.Mutex // serializes lifecycle operations
	current *session
	ready   func() error // readiness callback (e.g. macOS DNS check) retained across rebuilds

	initialDNSRetrySchedule []time.Duration
	dnsReconcileRetryDelay  time.Duration
	// The guard is held across a TUN rebuild and can outlive both engines.
	startTUNGuard        func() (io.Closer, error)
	tunGuard             io.Closer
	releaseDNS           func()
	guardedRetrySchedule []time.Duration
	guardedRetryGen      uint64
	guardedRetryTimer    *time.Timer
	guardedRecovery      *guardedRecoveryState
	retrying             *session
	// Cancellation can run before a lifecycle operation acquires mu.
	retryMu     sync.Mutex
	retryCancel context.CancelFunc
	retryGen    uint64
	// networkIPv6 reports whether the network offers IPv6 (engine.NetworkIPv6).
	networkIPv6        func() bool
	ipv6Seen           int8          // last logged network state: 0 unknown, 1 yes, -1 no
	ipv6Every          time.Duration // how often a session re-checks networkIPv6
	ipv6LossConfirm    time.Duration
	ipv6GainStability  time.Duration
	ipv6Timer          *time.Timer
	ipv6PendingSession *session
	ipv6PendingTarget  bool
	ipv6Gen            uint64

	// Guard preflight state for the last failed IPv6 target, protected by mu.
	ipv6PreflightFailed    bool
	ipv6PreflightExhausted bool
	ipv6PreflightTarget    bool

	trafficNow           func() time.Time
	newSleepDetector     func() sleepDetector
	wakeEvery            time.Duration
	wakeResetDelay       time.Duration
	hostHasIPv4Default   func() bool
	strandedDefaultDelay time.Duration
	strandedRebuildArmed bool // a start, wake or route observation armed recovery
	strandedRebuildUsed  bool // the current opportunity was consumed

	// Stranded uplink and IPv6 rebuilds share the preflight retry budget under mu.
	strandedPreflightRetrySchedule []time.Duration
	strandedPreflightRetries       int // failed preflights in the current opportunity
	strandedPreflightRetryAt       time.Time
	preflightFailureEpoch          atomic.Uint64 // sampled by watchWake before route lookups
	strandedPreflightFailed        bool          // a guard preflight failed during IPv4 stranding
	strandedPreflightFailedHint    atomic.Bool   // mirrors strandedPreflightFailed for watchWake

	// fakeIP lives as long as the controller: apps keep fake IPs after a
	// rebuild or a stop, so an address must never point at a new name.
	fakeIP *engine.FakeIP

	stateMu sync.Mutex
	owner   *session
	status  Status
}

type guardedRecoveryState struct {
	opts     Options
	since    *time.Time
	up, down int64
	tier     string
	ready    func() error
}

func New(logs *logring.Ring) *Controller {
	return NewWithSettings(Settings{Logs: logs, MaxRules: 500})
}

func NewWithSettings(settings Settings) *Controller {
	if settings.Logs == nil {
		settings.Logs = logring.New(0)
	}
	return &Controller{
		settings: settings,
		newEngine: func(ctx context.Context, options engine.Options) (engineAPI, error) {
			return engine.New(ctx, options)
		},
		dnsReconcileRetryDelay: 3 * time.Second,
		startTUNGuard:          startTUNGuard,
		guardedRetrySchedule:   []time.Duration{15 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second},
		networkIPv6:            engine.NetworkIPv6,
		ipv6Every:              IPv6WatchInterval,
		ipv6LossConfirm:        8 * time.Second,
		ipv6GainStability:      3 * time.Second,
		trafficNow:             engine.NewSleepInclusiveClock(),
		newSleepDetector:       func() sleepDetector { return engine.NewSleepDetector(wakeSleepThreshold) },
		wakeEvery:              2 * time.Second,
		wakeResetDelay:         1200 * time.Millisecond,
		hostHasIPv4Default:     engine.HostHasIPv4DefaultRoute,
		strandedDefaultDelay:   3 * time.Second,
		fakeIP:                 &engine.FakeIP{},
		status:                 Status{State: StateOff, Routes: map[string]RouteLatency{}},

		initialDNSRetrySchedule:        []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second, 5 * time.Second},
		strandedPreflightRetrySchedule: []time.Duration{5 * time.Second, 10 * time.Second, 15 * time.Second},
	}
}

// SetLANDNSServers supplies DNS servers from the active physical network.
func (c *Controller) SetLANDNSServers(provider func() []netip.AddrPort) {
	c.mu.Lock()
	c.landDNSServers = provider
	c.mu.Unlock()
}

// SetOnStopped sets the callback for a session that ends without Stop. The
// callback runs after engine shutdown and must not call lifecycle methods.
func (c *Controller) SetOnStopped(callback func()) {
	c.mu.Lock()
	c.OnStopped = callback
	c.mu.Unlock()
}

func (c *Controller) notifyStopped() {
	if c.current == nil && c.tunGuard == nil && c.OnStopped != nil {
		c.OnStopped()
	}
}

type session struct {
	opts       Options // immutable; the live tier is in tier
	relayHost  string
	netIPv6    atomic.Bool  // last network IPv6 state applied to the session
	tier       atomic.Value // failover.Tier
	life       sync.Mutex
	closing    bool
	work       sync.WaitGroup // in-flight operations that use the engine
	closeOnce  sync.Once
	closeErr   error
	engine     engineAPI
	ctx        context.Context
	cancel     context.CancelFunc
	dnsChanges chan struct{}

	up, down           atomic.Int64
	proxyUp, proxyDown atomic.Int64
	controller         atomic.Pointer[failover.Controller]
	stopAuto           context.CancelFunc
	autoDone           chan struct{}
	unregister         func()
	reportDone         chan struct{}
}

// current returns the session options with the live route preference.
func (s *session) current() Options {
	o := s.opts
	o.Tier = s.tier.Load().(failover.Tier)
	return o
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

func (c *Controller) Status() Status {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	s := c.status
	if s.Relay != "" && c.owner != nil {
		s.RelayState = c.owner.engine.RelayState(s.Tier)
	}
	s.Routes = make(map[string]RouteLatency, len(c.status.Routes))
	for k, v := range c.status.Routes {
		s.Routes[k] = v
	}
	if c.status.IPv6Available != nil {
		v := *c.status.IPv6Available
		s.IPv6Available = &v
	}
	if c.status.LatencyMs != nil {
		v := *c.status.LatencyMs
		s.LatencyMs = &v
	}
	if c.status.ConnectedSince != nil {
		v := *c.status.ConnectedSince
		s.ConnectedSince = &v
	}
	return s
}

// DefaultInterface returns the active engine's physical uplink, if available.
func (c *Controller) DefaultInterface() string {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.owner == nil {
		return ""
	}
	return c.owner.engine.DefaultInterface()
}

func (c *Controller) update(s *session, fn func(*Status)) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.owner == s {
		fn(&c.status)
	}
}

func (c *Controller) event(level, format string, args ...any) {
	c.settings.Logs.Add(level, "pipe", fmt.Sprintf(format, args...))
}

func (c *Controller) reportTier(previous, current string) {
	if c.settings.OnTier != nil && current != config.Direct && current != previous {
		c.settings.OnTier(failover.Tier(current))
	}
}

func (c *Controller) normalize(o Options) (Options, error) {
	if o.Mode == "" {
		o.Mode = config.Smart
	}
	if !config.ValidMode(o.Mode) {
		return o, errors.New("Routing mode must be Smart, Global or Direct.")
	}
	if o.Tier == "" {
		o.Tier = failover.Auto
	}
	if !validTier(o.Tier, o.Profile.CDN != "") {
		return o, errors.New("That route is not available for this profile.")
	}
	if o.Listen == "" {
		o.Listen = config.DefaultListen
	}
	if o.LogLevel == "" {
		o.LogLevel = "warn"
	}
	if limit := c.settings.MaxRules; limit > 0 && len(o.Rules) > limit {
		return o, fmt.Errorf("Too many rules (%d at most).", limit)
	}
	o.Rules = slices.Clone(o.Rules)
	o.TestHosts = maps.Clone(o.TestHosts)
	return o, nil
}

func validTier(tier failover.Tier, cdn bool) bool {
	return tier == failover.Auto || slices.Contains(failover.Available(cdn), tier)
}

func displayedTier(o Options) string {
	if !o.UsesProxy() {
		return config.Direct
	}
	if o.Tier == failover.Auto {
		return string(failover.Fast)
	}
	return string(o.Tier)
}

func routeName(tier string) string {
	if tier == "" {
		return ""
	}
	return strings.ToUpper(tier[:1]) + tier[1:]
}

// Start starts the engine, or replaces a running one. It returns once the
// listener is up.
func (c *Controller) Start(opts Options) error {
	return c.StartWithReady(opts, nil)
}

// StartWithReady starts a session with a readiness callback.
func (c *Controller) StartWithReady(opts Options, ready func() error) error {
	return c.StartWithReadyContext(context.Background(), opts, ready)
}

// StartWithReadyContext calls ready after the engine is up, before probes or
// rebuilds. A fresh connection retries transient system DNS readiness errors.
// The context governs startup through readiness. A running session
// has its own lifetime. During background recovery and network changes the
// retained callback can overlap lifecycle work and must avoid lifecycle calls.
func (c *Controller) StartWithReadyContext(ctx context.Context, opts Options, ready func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	opts, err := c.normalize(opts)
	if err != nil {
		return err
	}
	startGen := c.cancelActiveRetry()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isRetryCanceled(startGen) {
		return context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.protectReplacement(); err != nil {
		return err
	}
	c.cancelGuardedRetry()
	_ = c.closeRetrying()
	c.strandedRebuildArmed, c.strandedRebuildUsed = true, false
	c.resetPreflightRetries()
	recovery := c.guardedRecovery
	if s := c.current; s != nil && c.tunGuard != nil {
		rollbackReady := c.ready
		if rollbackReady == nil {
			rollbackReady = ready
		}
		recovery = c.recoverySnapshot(s, rollbackReady)
	}
	hadSession := c.current != nil
	retryDNS := !hadSession && c.tunGuard == nil
	c.closeCurrent()
	c.stateMu.Lock()
	c.status = Status{State: StateOff, Guarded: c.tunGuard != nil, Routes: map[string]RouteLatency{}}
	c.stateMu.Unlock()
	now := time.Now()
	err = c.launch(ctx, opts, &now, 0, 0, "", ready, true, retryDNS, startGen)
	if err != nil && (hadSession || c.tunGuard != nil) {
		if recovery == nil {
			recovery = &guardedRecoveryState{opts: opts, since: &now, ready: ready}
		}
		return c.failedRebuild(err, nil, recovery)
	}
	if err == nil {
		c.ready = ready
	}
	return err
}

// launch builds and starts a session. Callers hold c.mu and have closed any
// previous session.
func (c *Controller) launch(startCtx context.Context, opts Options, since *time.Time, up, down int64, previousTier string, ready func() error, probe, retryDNS bool, startGen uint64) error {
	if err := c.startError(startCtx, startGen); err != nil {
		return err
	}
	detector := c.prepareSession(opts)
	s, stopCancel, err := c.buildForContext(startCtx, opts, c.checkIPv6(), c.landDNSServers)
	if err == nil {
		if err = c.startError(startCtx, startGen); err == nil {
			err = c.startSession(s)
		}
	}
	if err != nil {
		if s != nil {
			stopCancel()
			_ = s.close()
		}
		if startErr := c.startError(startCtx, startGen); startErr != nil {
			c.fail(opts, startErr)
			return startErr
		}
		return c.fail(opts, err)
	}
	if err = c.startError(startCtx, startGen); err == nil && ready != nil {
		err = ready()
		if retryDNS && isTransientInitialDNSError(err) {
			err = c.retryInitialDNS(startCtx, ready, err, startGen)
		}
	}
	// Detach the engine from the request context before publishing the session.
	stopCancel()
	if startErr := c.startError(startCtx, startGen); startErr != nil {
		err = startErr
	}
	if err != nil {
		err = errors.Join(err, s.close())
		c.fail(opts, err)
		return err
	}
	c.commitSession(s, detector, since, up, down, previousTier, probe)
	return nil
}

// startError checks the caller's context and the admission generation.
// Rebuilds use generation zero.
func (c *Controller) startError(ctx context.Context, gen uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if gen != 0 && c.isRetryCanceled(gen) {
		return context.Canceled
	}
	return nil
}

func isTransientInitialDNSError(err error) bool {
	return errors.Is(err, sysdns.ErrNoNetworkServices) || errors.Is(err, sysdns.ErrServicesChanged)
}

func (c *Controller) retryInitialDNS(startCtx context.Context, ready func() error, err error, gen uint64) error {
	for _, delay := range c.initialDNSRetrySchedule {
		if !isTransientInitialDNSError(err) {
			break
		}
		if waitErr := c.waitInitialDNSRetry(startCtx, delay, gen); waitErr != nil {
			return waitErr
		}
		if startErr := c.startError(startCtx, gen); startErr != nil {
			return startErr
		}
		err = ready()
	}
	if startErr := c.startError(startCtx, gen); startErr != nil {
		return startErr
	}
	return err
}

// waitInitialDNSRetry runs while launch holds mu. Lifecycle calls can cancel
// this wait through retryMu before they acquire mu.
func (c *Controller) waitInitialDNSRetry(startCtx context.Context, delay time.Duration, gen uint64) error {
	if err := startCtx.Err(); err != nil {
		return err
	}
	waitCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.retryMu.Lock()
	if c.retryGen != gen {
		c.retryMu.Unlock()
		return context.Canceled
	}
	c.retryCancel = cancel
	c.retryMu.Unlock()

	c.event(logring.Info, "Waiting %s for network services before setting system DNS", delay)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-startCtx.Done():
	case <-waitCtx.Done():
	case <-timer.C:
	}
	c.retryMu.Lock()
	canceled := c.retryGen != gen
	if !canceled {
		c.retryCancel = nil
	}
	c.retryMu.Unlock()
	if err := startCtx.Err(); err != nil {
		return err
	}
	if canceled {
		return context.Canceled
	}
	return nil
}

// prepareSession sets connecting status and samples the clock before startup.
// Callers hold c.mu.
func (c *Controller) prepareSession(opts Options) sleepDetector {
	c.stateMu.Lock()
	c.owner = nil
	c.status.State = StateConnecting
	c.status.Profile, c.status.Server = opts.Profile.Name, opts.Profile.Host
	c.status.Relay = ""
	c.status.Mode, c.status.TierPreference = opts.Mode, string(opts.Tier)
	c.status.Tier, c.status.RescueAvailable = "", opts.Profile.CDN != ""
	c.status.IPv6Available = nil
	c.status.TUNIPv6 = c.status.Guarded
	c.status.Listen = opts.Listen
	if opts.TUN && opts.TUNOnly {
		c.status.Listen = ""
	}
	c.status.LatencyMs, c.status.LastError = nil, ""
	c.status.Routes = map[string]RouteLatency{}
	c.stateMu.Unlock()
	if c.newSleepDetector != nil {
		if d := c.newSleepDetector(); d != nil && d.Supported() {
			d.Check() // Capture a baseline before the engine can start.
			return d
		}
	}
	return nil
}

// commitSession publishes a ready session while the caller holds c.mu.
func (c *Controller) commitSession(s *session, detector sleepDetector, since *time.Time, up, down int64, previousTier string, probe bool) {
	if err := c.releaseTUNGuard(); err != nil {
		c.event(logring.Warn, "Could not clean up TUN protection: %s", err)
	}
	c.cancelGuardedRetry()
	c.guardedRecovery = nil
	s.up.Store(up)
	s.down.Store(down)
	c.current = s
	c.stateMu.Lock()
	c.owner = s
	c.status.State = StateOn
	c.status.Relay = s.relayHost
	tier := displayedTier(s.opts)
	c.status.Tier = tier
	c.status.ConnectedSince = since
	netIPv6 := s.netIPv6.Load()
	c.status.IPv6Available = &netIPv6
	c.status.TUNIPv6 = s.opts.TUN
	c.stateMu.Unlock()
	c.reportTier(previousTier, tier)
	c.resumeAuto(s)
	s.reportDone = make(chan struct{})
	go c.report(s, up, down)
	go c.watchIPv6(s)
	if detector != nil {
		go c.watchWake(s, detector)
	}
	if s.dnsChanges != nil {
		go c.watchDNSChanges(s)
	}
	if probe && !c.settings.SkipConnectProbe && s.begin() {
		go func() {
			defer s.work.Done()
			c.connectProbe(s)
		}()
	}
}

// buildForContext constructs an engine without starting it. Both TUN address
// families are configured so newly acquired IPv6 stays captured.
// The returned stop function detaches the session from the startup attempt.
func (c *Controller) buildForContext(attemptCtx context.Context, opts Options, netIPv6 bool, lanDNS func() []netip.AddrPort) (*session, func() bool, error) {
	useIPv6 := opts.IPv6 && netIPv6
	client := config.ClientOptions{
		Preferences: config.Preferences{Mode: opts.Mode, IPv6: useIPv6, Rules: opts.Rules, TUN: opts.TUN},
		Relay:       opts.Relay,
		Listen:      opts.Listen, Tier: opts.Tier, LogLevel: opts.LogLevel, SystemProxy: opts.SystemProxy,
		TUNListen: !opts.TUNOnly, TUNIPv6: opts.TUN,
		TestCAFile: opts.TestCAFile, TestAddress: opts.TestAddress, TestHosts: opts.TestHosts,
	}
	if opts.Profile.Host != "" {
		client.Profile = &opts.Profile
	}
	if opts.TUN && runtime.GOOS == "darwin" {
		client.LANDNSServers = lanDNS
	}
	if opts.Mode == config.Direct && !opts.RulesInDirect {
		client.Rules = nil
	}
	compiled, err := config.BuildClient(client)
	if err != nil {
		return nil, nil, err
	}
	if err := attemptCtx.Err(); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopCancel := context.AfterFunc(attemptCtx, cancel)
	s := &session{opts: opts, relayHost: compiled.Relay.Host, ctx: ctx, cancel: cancel}
	if opts.TUN {
		s.dnsChanges = make(chan struct{}, 1)
	}
	s.netIPv6.Store(netIPv6)
	s.tier.Store(opts.Tier)
	compiled.FakeIP = c.fakeIP
	compiled.LogWriter = c.settings.Logs.Writer()
	if c.settings.EngineLogOutput != nil {
		compiled.LogWriter = logring.NewPrinter(c.settings.EngineLogOutput, opts.LogLevel)
	}
	compiled.CountBytes = func(up, down int64) {
		s.up.Add(up)
		s.down.Add(down)
	}
	compiled.CountProxyBytes = func(up, down int64) {
		s.proxyUp.Add(up)
		s.proxyDown.Add(down)
	}
	compiled.ObserveTraffic = func() {
		if ctl := s.controller.Load(); ctl != nil {
			ctl.ObserveTraffic()
		}
	}
	compiled.ObserveFastDial = func(err error) {
		if ctl := s.controller.Load(); ctl != nil {
			ctl.ObserveFastDial(err)
		}
	}
	compiled.ObserveFastStall = func() {
		if ctl := s.controller.Load(); ctl != nil {
			ctl.SuspectFastStall()
		}
	}
	instance, err := c.newEngine(ctx, compiled)
	if err != nil {
		stopCancel()
		cancel()
		return nil, nil, fmt.Errorf("configure client engine: %w", err)
	}
	s.engine = instance
	if err := c.enableAuto(s); err != nil {
		stopCancel()
		_ = s.close()
		return nil, nil, err
	}
	return s, stopCancel, nil
}

// startSession installs routes under c.mu so they cannot appear after Stop.
func (c *Controller) startSession(s *session) error {
	if err := s.engine.Start(); err != nil {
		return fmt.Errorf("start client engine: %w", err)
	}
	s.unregister = s.engine.OnNetworkChange(func() {
		if ctl := s.controller.Load(); ctl != nil {
			ctl.Reset()
		}
		// A return to the session's IPv6 state can cancel a pending rebuild.
		go func() {
			c.followIPv6(s)
			s.requestDNSReconcile()
		}()
	})
	return nil
}

// checkIPv6 reports whether the network has IPv6 and logs when that changes.
// Callers hold c.mu.
func (c *Controller) checkIPv6() bool {
	has := c.networkIPv6()
	c.recordIPv6Seen(has)
	return has
}

// recordIPv6Seen logs network IPv6 transitions. Callers hold c.mu.
func (c *Controller) recordIPv6Seen(has bool) {
	seen := int8(-1)
	if has {
		seen = 1
	}
	if seen != c.ipv6Seen {
		if !has {
			c.event(logring.Info, "This network has no IPv6; Pipe uses IPv4.")
		} else if c.ipv6Seen != 0 {
			c.event(logring.Info, "This network has IPv6 again.")
		}
		c.ipv6Seen = seen
	}
}

// watchIPv6 re-checks the network every ipv6Every until s closes. Network
// callbacks follow the default interface only, so IPv6 can appear unnoticed
// on another one; the check reads local state and sends nothing.
func (c *Controller) watchIPv6(s *session) {
	every := c.ipv6Every
	if every <= 0 {
		every = IPv6WatchInterval
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			c.followIPv6(s)
		}
	}
}

// followIPv6 reconciles a network change with the live session. A return to
// the session's current network state cancels any pending rebuild.
func (c *Controller) followIPv6(s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != s {
		return
	}
	now := c.observeNetworkIPv6(s)
	if now == s.netIPv6.Load() {
		c.cancelPendingIPv6()
		return
	}
	if !s.opts.IPv6 {
		c.recordIPv6Seen(now)
		s.netIPv6.Store(now)
		c.update(s, func(st *Status) { st.IPv6Available = new(now) })
		c.cancelPendingIPv6()
		return
	}
	if s.opts.TUN {
		c.reconcileTUNIPv6(s, now, c.ipv6Debounce(now))
		return
	}
	_ = c.rebuildForNetworkChange(s)
}

// observeNetworkIPv6 reconciles preflight state with the observed IPv6 target
// and engine uplink.
func (c *Controller) observeNetworkIPv6(s *session) bool {
	target := c.networkIPv6()
	if c.ipv6PreflightFailed && (target == s.netIPv6.Load() || target != c.ipv6PreflightTarget) {
		if s.engine.DefaultInterface() == "" && c.hostHasIPv4Default != nil && c.hostHasIPv4Default() {
			// The IPv4 outage still owns the shared deadline and retry count.
			c.setStrandedPreflightFailedLocked(true)
			c.cancelPendingIPv6()
			c.ipv6PreflightFailed, c.ipv6PreflightTarget = false, false
			c.ipv6PreflightExhausted = c.preflightRetriesExhausted()
		} else {
			c.resetPreflightRetries()
		}
	} else {
		c.resetPreflightIfUplinkRecovered(s)
	}
	return target
}

func (c *Controller) ipv6Debounce(target bool) time.Duration {
	if target {
		return c.ipv6GainStability
	}
	return c.ipv6LossConfirm
}

func (c *Controller) reconcileTUNIPv6(s *session, target bool, delay time.Duration) {
	if c.ipv6PreflightExhausted || c.preflightRetriesExhausted() {
		c.ipv6PreflightExhausted = true
		c.cancelPendingIPv6()
		return
	}
	if c.strandedPreflightRetries > 0 {
		delay = max(delay, time.Until(c.strandedPreflightRetryAt))
	}
	if delay > 0 {
		c.scheduleIPv6(s, target, delay)
		return
	}
	c.cancelPendingIPv6()
	if err := c.rebuildForNetworkChange(s); err != nil && c.current == s {
		c.ipv6PreflightFailed, c.ipv6PreflightTarget = true, target
		if s.engine.DefaultInterface() == "" && c.hostHasIPv4Default != nil && c.hostHasIPv4Default() {
			c.setStrandedPreflightFailedLocked(true)
		}
		c.ipv6PreflightExhausted = !c.schedulePreflightRetry()
		if !c.ipv6PreflightExhausted {
			c.scheduleIPv6(s, target, max(c.ipv6Debounce(target), time.Until(c.strandedPreflightRetryAt)))
		}
	}
}

func (c *Controller) scheduleIPv6(s *session, target bool, delay time.Duration) {
	if c.ipv6PendingSession == s && c.ipv6PendingTarget == target {
		return
	}
	c.cancelPendingIPv6()
	c.ipv6Gen++
	gen := c.ipv6Gen
	c.ipv6PendingSession, c.ipv6PendingTarget = s, target
	c.ipv6Timer = time.AfterFunc(delay, func() { c.applyPendingIPv6(s, target, gen) })
}

func (c *Controller) cancelPendingIPv6() {
	if c.ipv6Timer != nil {
		c.ipv6Timer.Stop()
		c.ipv6Timer, c.ipv6PendingSession = nil, nil
		c.ipv6Gen++
	}
}

func (c *Controller) applyPendingIPv6(s *session, target bool, gen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.ipv6Gen || c.current != s {
		return
	}
	c.cancelPendingIPv6()
	if c.observeNetworkIPv6(s) == target && target != s.netIPv6.Load() {
		c.reconcileTUNIPv6(s, target, 0)
	}
}

// rebuildForNetworkChange runs with c.mu held and s still current.
func (c *Controller) rebuildForNetworkChange(s *session) error {
	var ready func() error
	if s.opts.TUN {
		ready = c.ready
	}
	return c.replace(s.current(), ready, ready, false)
}

func (s *session) requestDNSReconcile() {
	select {
	case s.dnsChanges <- struct{}{}:
	default:
	}
}

// watchDNSChanges runs one reconciliation at a time and retains one pending
// notification so a route change during a DNS update is checked again.
func (c *Controller) watchDNSChanges(s *session) {
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.dnsChanges:
			c.reconcileDNS(s)
		}
	}
}

func (c *Controller) reconcileDNS(s *session) {
	c.mu.Lock()
	if c.current != s || !s.opts.TUN || c.ready == nil {
		c.mu.Unlock()
		return
	}
	ready := c.ready
	c.mu.Unlock()
	err := c.tryReconcileDNS(s, ready)
	if err == nil {
		return
	}

	// The session work slot has been released, so closeCurrent can wait for work.
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != s || !s.opts.TUN || s.ctx.Err() != nil {
		return
	}
	if guardErr := c.protectReplacement(); guardErr != nil {
		c.event(logring.Warn, "%s", guardErr)
		return
	}
	recovery := c.recoverySnapshot(s, c.ready)
	c.closeCurrent()
	_ = c.failedRebuild(err, nil, recovery)
}

func (c *Controller) tryReconcileDNS(s *session, ready func() error) error {
	if !s.begin() {
		return nil
	}
	defer s.work.Done()
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			timer := time.NewTimer(c.dnsReconcileRetryDelay)
			select {
			case <-s.ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
		if s.ctx.Err() != nil {
			return nil
		}
		err = ready()
		if err == nil || s.ctx.Err() != nil {
			return nil
		}
		c.event(logring.Warn, "Could not update system DNS after network change: %s", err)
	}
	return err
}

func (c *Controller) watchWake(s *session, detector sleepDetector) {
	c.mu.Lock()
	if c.current != s {
		c.mu.Unlock()
		return
	}
	eligible := c.strandedRebuildArmed && !c.strandedRebuildUsed
	c.mu.Unlock()
	every := c.wakeEvery
	if c.hostHasIPv4Default != nil && c.strandedDefaultDelay > 0 {
		every = min(every, c.strandedDefaultDelay)
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var routeStableAt time.Time
	var sawHealthyUplink, sawHostOffline bool
	var notStrandedEpoch uint64
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		slept, woke := detector.Check()
		if s.ctx.Err() != nil {
			return
		}
		if woke {
			routeStableAt = time.Time{}
			eligible = true
			sawHealthyUplink, sawHostOffline = false, false
			c.handleWake(s, slept)
		}
		if c.hostHasIPv4Default == nil {
			continue
		}
		epoch := c.preflightFailureEpoch.Load()
		if !s.hasNoDefaultInterface() {
			if c.strandedPreflightFailedHint.Load() {
				c.mu.Lock()
				c.resetPreflightIfUplinkRecovered(s)
				c.mu.Unlock()
			}
			sawHealthyUplink = true
			notStrandedEpoch = epoch
			routeStableAt = time.Time{}
			continue
		}
		epoch = c.preflightFailureEpoch.Load()
		if !c.hostHasIPv4Default() {
			sawHostOffline = true
			notStrandedEpoch = epoch
			routeStableAt = time.Time{}
			continue
		}
		if sawHealthyUplink || sawHostOffline {
			c.armStrandedRebuild(s, &notStrandedEpoch)
			eligible = true
			sawHealthyUplink, sawHostOffline = false, false
		}
		if !eligible {
			continue
		}
		now := time.Now()
		if routeStableAt.IsZero() {
			routeStableAt = now.Add(c.strandedDefaultDelay)
		}
		if !now.Before(routeStableAt) {
			used, deferred := c.rebuildIfStranded(s)
			eligible = !used
			if !deferred {
				routeStableAt = time.Time{}
			}
		}
	}
}

func (c *Controller) handleWake(s *session, slept time.Duration) {
	c.armStrandedRebuild(s, nil)
	c.event(logring.Info, "System woke after %s; refreshing network connections", slept.Round(time.Second))
	if delay := c.wakeResetDelay; delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-s.ctx.Done():
			return
		case <-timer.C:
		}
		slept += delay
	}
	s.resetAfterSleep(slept)
	c.followIPv6(s)
	s.requestDNSReconcile()
}

func (s *session) resetAfterSleep(slept time.Duration) {
	if !s.begin() {
		return
	}
	// Stop and replace hold c.mu while waiting for s.work to finish. Keep
	// network resets scoped to this work item before following up under c.mu.
	defer s.work.Done()
	if s.engine.ResetNetworkForSleep(slept) {
		if ctl := s.controller.Load(); ctl != nil {
			ctl.Reset()
		}
	}
}

func (s *session) hasNoDefaultInterface() bool {
	if !s.begin() {
		return false
	}
	defer s.work.Done()
	return s.engine.DefaultInterface() == ""
}

// armStrandedRebuild preserves preflight failures recorded since the last
// healthy or offline route observation. A wake supplies no observation and
// refreshes the budget.
func (c *Controller) armStrandedRebuild(s *session, notStrandedEpoch *uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == s {
		c.strandedRebuildArmed, c.strandedRebuildUsed = true, false
		if notStrandedEpoch == nil || *notStrandedEpoch >= c.preflightFailureEpoch.Load() {
			c.resetPreflightRetries()
		}
	}
}

// Preflight retry state is accessed with mu held. Each failure either reserves
// the next delay or exhausts the budget after the final retry fails.
func (c *Controller) schedulePreflightRetry() bool {
	c.preflightFailureEpoch.Add(1)
	failure := c.strandedPreflightRetries
	if failure >= len(c.strandedPreflightRetrySchedule) {
		c.strandedPreflightRetries = len(c.strandedPreflightRetrySchedule) + 1
		c.strandedPreflightRetryAt = time.Time{}
		return false
	}
	c.strandedPreflightRetries++
	c.strandedPreflightRetryAt = time.Now().Add(c.strandedPreflightRetrySchedule[failure])
	return true
}

func (c *Controller) preflightRetriesExhausted() bool {
	return c.strandedPreflightRetries > len(c.strandedPreflightRetrySchedule)
}

// resetPreflightIfUplinkRecovered rechecks the live session under mu and
// preserves the budget of a failed IPv6 target.
func (c *Controller) resetPreflightIfUplinkRecovered(s *session) {
	if c.current == s && c.strandedPreflightFailed && !c.ipv6PreflightFailed && s.engine.DefaultInterface() != "" {
		c.resetPreflightRetries()
	}
}

func (c *Controller) setStrandedPreflightFailedLocked(failed bool) {
	c.strandedPreflightFailed = failed
	c.strandedPreflightFailedHint.Store(failed)
}

func (c *Controller) resetPreflightRetries() {
	if c.ipv6PreflightFailed {
		c.cancelPendingIPv6()
	}
	c.ipv6PreflightFailed, c.ipv6PreflightExhausted, c.ipv6PreflightTarget = false, false, false
	c.strandedPreflightRetries, c.strandedPreflightRetryAt = 0, time.Time{}
	c.setStrandedPreflightFailedLocked(false)
}

// rebuildIfStranded reports whether the opportunity was used or deferred by
// the shared guard preflight budget.
func (c *Controller) rebuildIfStranded(s *session) (used, deferred bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != s || !c.strandedRebuildArmed || c.strandedRebuildUsed {
		return true, false
	}
	if c.preflightRetriesExhausted() || time.Now().Before(c.strandedPreflightRetryAt) {
		return false, true
	}
	if s.engine.DefaultInterface() != "" {
		c.resetPreflightIfUplinkRecovered(s)
		return false, false
	}
	if c.hostHasIPv4Default == nil || !c.hostHasIPv4Default() {
		c.resetPreflightRetries()
		return false, false
	}
	// The native monitor can recover while the host route check is running.
	if s.engine.DefaultInterface() != "" {
		c.resetPreflightIfUplinkRecovered(s)
		return false, false
	}
	c.strandedRebuildUsed = true
	c.strandedPreflightRetryAt = time.Time{}
	c.event(logring.Info, "Host IPv4 default route is available. Rebuilding session to recover the missing uplink.")
	if err := c.rebuildForNetworkChange(s); err != nil && c.current == s {
		c.setStrandedPreflightFailedLocked(true)
		c.event(logring.Warn, "Stranded uplink rebuild preflight failed (%s)", err)
		if c.schedulePreflightRetry() {
			c.strandedRebuildUsed = false
			return false, true
		}
	}
	return true, false
}

func (s *session) close() error {
	s.closeOnce.Do(func() {
		s.life.Lock()
		s.closing = true
		s.life.Unlock()
		s.cancel()
		s.work.Wait()
		s.pauseAuto()
		s.controller.Store(nil)
		if s.unregister != nil {
			s.unregister()
		}
		if s.reportDone != nil {
			<-s.reportDone
		}
		s.closeErr = s.engine.Close()
	})
	return s.closeErr
}

// closeCurrent stops the running session without touching the status.
func (c *Controller) closeCurrent() {
	c.cancelPendingIPv6()
	if s := c.current; s != nil {
		c.current = nil
		c.stateMu.Lock()
		c.owner = nil
		c.status.ProxyUpRate, c.status.ProxyDownRate = 0, 0
		c.stateMu.Unlock()
		_ = s.close()
	}
}

func (c *Controller) fail(opts Options, err error) error {
	if !c.settings.RawErrors {
		err = errors.New(friendly(err, opts))
	}
	message := err.Error()
	c.stateMu.Lock()
	c.status.State, c.status.LastError = StateError, message
	c.status.Tier, c.status.ConnectedSince = "", nil
	c.stateMu.Unlock()
	c.event(logring.Error, "Could not connect: %s", message)
	return err
}

// friendly maps engine errors to short messages that name no addresses.
func friendly(err error, opts Options) string {
	text := strings.ToLower(err.Error())
	switch {
	case opts.TUN && (strings.Contains(text, "tun") || strings.Contains(text, "utun") || strings.Contains(text, "wintun")) &&
		!strings.Contains(text, "address already in use"):
		return "Pipe Helper couldn't create the TUN device. Another VPN may be using it."
	case strings.Contains(text, "address already in use") || strings.Contains(text, "only one usage of each socket"):
		return fmt.Sprintf("The local port %s is already in use. Choose another port in Settings.", portOf(opts.Listen))
	case strings.Contains(text, "permission denied") || strings.Contains(text, "access permissions"):
		return "Pipe is not allowed to use that local port. Choose another port in Settings."
	case strings.Contains(text, "loopback"):
		return "The local address must be 127.0.0.1 with a port."
	case strings.Contains(text, "tier") && strings.Contains(text, "unavailable"):
		return "That route is not available for this profile."
	case strings.Contains(text, "configure client engine"):
		return "The profile could not be loaded. Check the profile and try again."
	}
	return "Pipe could not start the connection."
}

func portOf(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i+1:]
	}
	return listen
}

// Stop disconnects. It is safe to call when already off.
func (c *Controller) Stop() error {
	c.cancelActiveRetry()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cancelPendingIPv6()
	c.cancelGuardedRetry()
	c.strandedRebuildArmed, c.strandedRebuildUsed = false, false
	c.resetPreflightRetries()
	c.ready = nil
	retryErr := c.closeRetrying()
	if c.current == nil {
		c.stateMu.Lock()
		c.status.State, c.status.LastError = StateOff, ""
		c.status.Relay = ""
		c.status.TUNIPv6 = false
		c.stateMu.Unlock()
		err := errors.Join(retryErr, c.releaseTUNGuard())
		c.guardedRecovery = nil
		if err != nil && !c.settings.RawErrors {
			return errors.New("Pipe stopped, but TUN protection reported a cleanup error.")
		}
		return err
	}
	s := c.current
	c.current = nil
	c.stateMu.Lock()
	c.owner = nil
	up, down := s.up.Load(), s.down.Load()
	c.status.State, c.status.Tier, c.status.LastError = StateOff, "", ""
	c.status.Relay = ""
	c.status.UpBytes, c.status.DownBytes = up, down
	c.status.UpRate, c.status.DownRate = 0, 0
	c.status.ProxyUpRate, c.status.ProxyDownRate = 0, 0
	c.status.ConnectedSince, c.status.LatencyMs, c.status.IPv6Available = nil, nil, nil
	c.status.TUNIPv6 = false
	c.status.Routes = map[string]RouteLatency{}
	c.stateMu.Unlock()
	err := errors.Join(s.close(), c.releaseTUNGuard())
	c.guardedRecovery = nil
	c.event(logring.Info, "Disconnected")
	if err != nil && !c.settings.RawErrors {
		return errors.New("Pipe stopped, but shutdown reported an error.")
	}
	return err
}

// SetMode switches routing mode live by rebuilding the engine. When off it
// only validates; the caller passes the mode to the next Start.
func (c *Controller) SetMode(mode string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil && c.tunGuard != nil {
		return errGuardedPaused
	}
	if !config.ValidMode(mode) {
		return errors.New("Routing mode must be Smart, Global or Direct.")
	}
	if c.current == nil || c.current.opts.Mode == mode {
		return nil
	}
	next := c.current.current()
	next.Mode = mode
	var ready func() error
	if next.TUN {
		ready = c.ready
	}
	return c.replace(next, ready, ready, true)
}

// SetTier switches the route preference. The engine is not rebuilt. When off
// it only validates.
func (c *Controller) SetTier(tier string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := failover.Tier(tier)
	s := c.current
	if s == nil {
		if c.tunGuard != nil {
			return errGuardedPaused
		}
		return nil
	}
	if !validTier(t, s.opts.Profile.CDN != "") || tier == "" {
		return errors.New("That route is not available for this profile.")
	}
	return c.setTier(s, t)
}

func (c *Controller) setTier(s *session, tier failover.Tier) error {
	if tier == s.current().Tier {
		return nil
	}
	s.pauseAuto()
	s.controller.Store(nil)
	next := s.current()
	next.Tier = tier
	selected := displayedTier(next)
	if next.UsesProxy() {
		if err := s.engine.SelectTier(selected); err != nil {
			_ = c.enableAuto(s)
			c.resumeAuto(s)
			return errors.New("Could not switch route.")
		}
	}
	previous := c.activeTier()
	s.tier.Store(tier)
	c.update(s, func(st *Status) {
		st.TierPreference = string(tier)
		st.Tier = selected
		st.LastError = ""
		st.LatencyMs = latencyFor(st.Routes, selected)
	})
	c.reportTier(previous, selected)
	if previous != selected && next.UsesProxy() {
		c.event(logring.Info, "Route switched: %s → %s (you chose it)", routeName(previous), routeName(selected))
	}
	err := c.enableAuto(s)
	c.resumeAuto(s)
	return err
}

func (c *Controller) activeTier() string {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.status.Tier
}

func latencyFor(routes map[string]RouteLatency, tier string) *int64 {
	if r, ok := routes[tier]; ok && r.OK {
		ms := r.Ms
		return &ms
	}
	return nil
}

// Apply re-applies options to the running session: rules, IPv6, listen
// address, log level, mode and route. Nothing happens when off.
func (c *Controller) Apply(opts Options) error {
	return c.ApplyWithReady(opts, nil)
}

// ApplyWithReady checks readiness before releasing protection on a rebuild or
// rollback. After a successful apply, the callback is retained as described in
// StartWithReady.
func (c *Controller) ApplyWithReady(opts Options, ready func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.current
	if s == nil {
		if c.tunGuard != nil {
			return errGuardedPaused
		}
		return nil
	}
	if ready == nil && opts.TUN {
		ready = c.ready
	}
	rollbackReady := c.ready
	if rollbackReady == nil {
		rollbackReady = ready
	}
	opts, err := c.normalize(opts)
	if err != nil {
		return err
	}
	old := s.current()
	if opts.Profile != old.Profile || opts.Relay != old.Relay ||
		opts.Mode != old.Mode || opts.IPv6 != old.IPv6 || opts.Listen != old.Listen ||
		opts.LogLevel != old.LogLevel || !slices.Equal(opts.Rules, old.Rules) ||
		opts.TUN != old.TUN || opts.TUNOnly != old.TUNOnly || opts.SystemProxy != old.SystemProxy ||
		opts.RulesInDirect != old.RulesInDirect || opts.TestCAFile != old.TestCAFile ||
		opts.TestAddress != old.TestAddress || !maps.Equal(opts.TestHosts, old.TestHosts) {
		err = c.replace(opts, ready, rollbackReady, true)
	} else {
		err = c.setTier(s, opts.Tier)
		if err == nil && ready != nil {
			err = ready()
		}
	}
	if err == nil && ready != nil {
		c.ready = ready
	}
	return err
}

// replace rebuilds the session, keeping the byte totals and connect time. If
// the new session fails it tries to bring the previous one back.
func (c *Controller) replace(next Options, ready, rollbackReady func() error, probe bool) error {
	if err := c.protectReplacement(); err != nil {
		return err
	}
	recovery := c.recoverySnapshot(c.current, rollbackReady)
	c.closeCurrent()
	recovery.tier = c.activeTier()
	err := c.launch(context.Background(), next, recovery.since, recovery.up, recovery.down, recovery.tier, ready, probe, false, 0)
	if err == nil {
		return nil
	}
	failure := c.Status().LastError
	if rollback := c.launch(context.Background(), recovery.opts, recovery.since, recovery.up, recovery.down, recovery.tier, recovery.ready, probe, false, 0); rollback != nil {
		return c.failedRebuild(err, rollback, recovery)
	}
	if recovery.ready != nil {
		c.ready = recovery.ready
	}
	c.update(c.current, func(st *Status) { st.LastError = failure })
	return err
}

func (c *Controller) recoverySnapshot(s *session, ready func() error) *guardedRecoveryState {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return &guardedRecoveryState{
		opts: s.current(), since: c.status.ConnectedSince,
		up: s.up.Load(), down: s.down.Load(), tier: c.status.Tier, ready: ready,
	}
}

func (c *Controller) protectReplacement() error {
	if c.current == nil || !c.current.opts.TUN || c.tunGuard != nil {
		return nil
	}
	releaseDNS := sysdns.HoldRestore()
	guard, err := c.startTUNGuard()
	if err != nil {
		releaseDNS()
		message := "Pipe couldn't protect traffic during the TUN rebuild."
		if c.settings.RawErrors {
			err = fmt.Errorf("%s %w", message, err)
		} else {
			err = errors.New(message)
		}
		c.update(c.current, func(st *Status) { st.LastError = err.Error() })
		return err
	}
	c.tunGuard, c.releaseDNS = guard, releaseDNS
	c.stateMu.Lock()
	c.status.Guarded = true
	c.stateMu.Unlock()
	return nil
}

func (c *Controller) releaseTUNGuard() error {
	if c.tunGuard == nil {
		return nil
	}
	err := c.tunGuard.Close()
	c.tunGuard = nil
	c.releaseDNS()
	c.releaseDNS = nil
	c.stateMu.Lock()
	c.status.Guarded = false
	c.stateMu.Unlock()
	return err
}

func (c *Controller) failedRebuild(err, rollback error, recovery *guardedRecoveryState) error {
	if c.tunGuard == nil {
		c.notifyStopped()
		return err
	}
	c.cancelGuardedRetry()
	if c.guardedRecovery == nil {
		c.guardedRecovery = recovery
	}
	if len(c.guardedRetrySchedule) > 0 {
		c.scheduleGuardedRetry(0, c.guardedRetryGen)
	}
	return c.reportGuardedFailure(errors.Join(err, rollback))
}

const guardedRebuildMessage = "Pipe couldn't restore the TUN connection. Network traffic is paused. Reconnect or disconnect to continue."

// guardedRebuildError keeps readiness errors inspectable by callers while
// showing the actionable guarded message in status and logs.
type guardedRebuildError struct{ cause error }

func (e guardedRebuildError) Error() string { return guardedRebuildMessage }
func (e guardedRebuildError) Unwrap() error { return e.cause }

func (c *Controller) reportGuardedFailure(err error) error {
	if c.settings.RawErrors {
		err = fmt.Errorf("%s %w", guardedRebuildMessage, err)
	} else {
		err = guardedRebuildError{cause: err}
	}
	c.stateMu.Lock()
	c.status.State, c.status.LastError = StateError, err.Error()
	c.status.Tier, c.status.ConnectedSince, c.status.LatencyMs = "", nil, nil
	c.status.UpRate, c.status.DownRate = 0, 0
	c.status.Guarded, c.status.TUNIPv6 = true, true
	c.stateMu.Unlock()
	c.event(logring.Error, "%s", err)
	return err
}

// cancelGuardedRetry runs under mu. It also cancels an attempt that registered
// while the caller was waiting for mu, preserving any admitted start's generation.
func (c *Controller) cancelGuardedRetry() {
	c.stopGuardedRetryTimerLocked()
	c.retryMu.Lock()
	c.cancelRetryLocked()
	c.retryMu.Unlock()
}

func (c *Controller) stopGuardedRetryTimerLocked() {
	if c.guardedRetryTimer != nil {
		c.guardedRetryTimer.Stop()
		c.guardedRetryTimer = nil
	}
	c.guardedRetryGen++
}

func (c *Controller) isRetryCanceled(gen uint64) bool {
	c.retryMu.Lock()
	defer c.retryMu.Unlock()
	return c.retryGen != gen
}

func (c *Controller) cancelActiveRetry() uint64 {
	c.retryMu.Lock()
	defer c.retryMu.Unlock()
	c.retryGen++
	c.cancelRetryLocked()
	return c.retryGen
}

func (c *Controller) cancelRetryLocked() {
	if c.retryCancel != nil {
		c.retryCancel()
		c.retryCancel = nil
	}
}

// detachRetry serializes cancellation and the handoff to a live session.
func (c *Controller) detachRetry(attemptCtx context.Context, stopCancel func() bool) bool {
	c.retryMu.Lock()
	defer c.retryMu.Unlock()
	if attemptCtx.Err() != nil || !stopCancel() {
		return false
	}
	c.retryCancel = nil
	return true
}

// closeRetrying tears down the unpublished engine while c.mu is held.
func (c *Controller) closeRetrying() error {
	s := c.retrying
	if s == nil {
		return nil
	}
	c.retrying = nil
	return s.close()
}

func (c *Controller) scheduleGuardedRetry(attempt int, gen uint64) {
	c.guardedRetryTimer = time.AfterFunc(c.guardedRetrySchedule[attempt], func() {
		c.runGuardedRetry(attempt, gen)
	})
}

func (c *Controller) canRetry(gen uint64) bool {
	return gen == c.guardedRetryGen && c.tunGuard != nil && c.current == nil
}

func (c *Controller) runGuardedRetry(attempt int, gen uint64) {
	c.mu.Lock()
	recovery := c.guardedRecovery
	if !c.canRetry(gen) || recovery == nil {
		c.mu.Unlock()
		return
	}
	c.guardedRetryTimer = nil
	c.event(logring.Info, "Retrying TUN connection (%d/%d)...", attempt+1, len(c.guardedRetrySchedule))
	netIPv6, lanDNS := c.checkIPv6(), c.landDNSServers
	detector := c.prepareSession(recovery.opts)
	attemptCtx, attemptCancel := context.WithCancel(context.Background())
	defer attemptCancel()
	c.retryMu.Lock()
	c.retryCancel = attemptCancel
	c.retryMu.Unlock()
	c.mu.Unlock()

	s, stopCancel, err := c.buildForContext(attemptCtx, recovery.opts, netIPv6, lanDNS)
	c.mu.Lock()
	if !c.canRetry(gen) || attemptCtx.Err() != nil {
		c.mu.Unlock()
		if s != nil {
			_ = s.close()
		}
		return
	}
	if err == nil {
		err = c.startSession(s)
	}
	if err == nil {
		c.retrying = s
		c.mu.Unlock()
		if recovery.ready != nil && attemptCtx.Err() == nil && s.ctx.Err() == nil {
			err = recovery.ready()
		}
		c.mu.Lock()
		if !c.canRetry(gen) || c.retrying != s || attemptCtx.Err() != nil {
			c.mu.Unlock()
			_ = s.close()
			return
		}
		if err == nil && !c.detachRetry(attemptCtx, stopCancel) {
			c.mu.Unlock()
			_ = s.close()
			return
		}
		c.retrying = nil
	}
	defer c.mu.Unlock()
	if err == nil {
		c.ready = recovery.ready
		c.commitSession(s, detector, recovery.since, recovery.up, recovery.down, recovery.tier, false)
		return
	}
	c.retryMu.Lock()
	c.cancelRetryLocked()
	c.retryMu.Unlock()
	if s != nil {
		err = errors.Join(err, s.close())
	}
	c.reportGuardedFailure(err)
	if next := attempt + 1; next < len(c.guardedRetrySchedule) {
		c.scheduleGuardedRetry(next, gen)
	}
}

func (c *Controller) enableAuto(s *session) error {
	if s.current().Tier != failover.Auto || !s.opts.UsesProxy() {
		return nil
	}
	var extraProbeTime time.Duration
	if s.opts.Relay != "" {
		extraProbeTime = engine.RelayFallbackDelay
	}
	ctl, err := failover.New(failover.Options{
		Tiers:          failover.Available(s.opts.Profile.CDN != ""),
		TrafficNow:     c.trafficNow,
		ExtraProbeTime: extraProbeTime,
		Probe: func(ctx context.Context, tier failover.Tier, burst bool) (bool, error) {
			stalled, latency, via, err := s.engine.ProbeLatency(ctx, string(tier), burst)
			if !burst {
				c.recordRoute(s, string(tier), routeLatency(latency, err == nil && !stalled, via))
			}
			return stalled, err
		},
		Select: func(tier failover.Tier) error {
			if err := s.engine.SelectTier(string(tier)); err != nil {
				return err
			}
			c.switched(s, string(tier))
			return nil
		},
	})
	if err != nil {
		return errors.New("Automatic route switching could not start.")
	}
	s.controller.Store(ctl)
	return nil
}

func (c *Controller) switched(s *session, tier string) {
	var from string
	c.update(s, func(st *Status) {
		from = st.Tier
		st.Tier = tier
		st.LatencyMs = latencyFor(st.Routes, tier)
	})
	if from == "" || from == tier {
		return
	}
	c.reportTier(from, tier)
	reason := routeName(from) + " stopped answering"
	if order(tier) < order(from) {
		reason = routeName(tier) + " is answering again"
	}
	c.event(logring.Info, "Route switched: %s → %s (%s)", routeName(from), routeName(tier), reason)
}

func order(tier string) int {
	return slices.Index([]string{"fast", "stealth", "rescue"}, tier)
}

func (c *Controller) recordRoute(s *session, tier string, entry RouteLatency) {
	c.update(s, func(st *Status) {
		st.Routes[tier] = entry
		if tier == st.Tier {
			st.LatencyMs = latencyFor(st.Routes, tier)
		}
	})
}

func (c *Controller) resumeAuto(s *session) {
	ctl := s.controller.Load()
	if ctl == nil || s.stopAuto != nil {
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan struct{})
	s.stopAuto, s.autoDone = cancel, done
	go func() {
		defer close(done)
		if err := ctl.Run(ctx); err != nil && ctx.Err() == nil {
			c.update(s, func(st *Status) { st.LastError = "Could not switch route automatically." })
			c.event(logring.Warn, "Could not switch route automatically.")
			if c.settings.OnFailoverError != nil {
				c.settings.OnFailoverError(err)
			}
		}
	}()
}

func (s *session) pauseAuto() {
	if s.stopAuto != nil {
		s.stopAuto()
		<-s.autoDone
		s.stopAuto = nil
	}
}

// connectProbe measures the active route once after connecting.
func (c *Controller) connectProbe(s *session) {
	name := s.opts.Profile.Name
	if name == "" {
		name = "server"
	}
	if !s.opts.UsesProxy() {
		c.event(logring.Info, "Connected (direct mode, no route in use)")
		return
	}
	tier := displayedTier(s.current())
	ctx, cancel := context.WithTimeout(s.ctx, probeTimeout)
	defer cancel()
	stalled, latency, via, err := s.engine.ProbeLatency(ctx, tier, false)
	if s.ctx.Err() != nil {
		return
	}
	entry := routeLatency(latency, err == nil && !stalled, via)
	c.recordRoute(s, tier, entry)
	if entry.OK {
		c.event(logring.Info, "Connected to %s via %s (%d ms)", name, routeName(tier), entry.Ms)
		return
	}
	c.event(logring.Info, "Connected to %s via %s (no reply from the server yet)", name, routeName(tier))
}

// TestRoutes probes each available route once and records the result in the
// status. It returns an empty map when not connected.
func (c *Controller) TestRoutes(ctx context.Context) map[string]RouteLatency {
	c.stateMu.Lock()
	s := c.owner
	c.stateMu.Unlock()
	if s == nil || !s.opts.UsesProxy() || !s.begin() {
		return map[string]RouteLatency{}
	}
	defer s.work.Done()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	return probeRoutes(ctx, s.engine, failover.Available(s.opts.Profile.CDN != ""), probeTimeout, func(tier string, entry RouteLatency) {
		c.recordRoute(s, tier, entry)
	})
}

// report publishes byte totals, rates and relay status once a second.
func (c *Controller) report(s *session, up, down int64) {
	defer close(s.reportDone)
	last := time.Now()
	var proxyUp, proxyDown int64
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			newProxyUp, newProxyDown := s.proxyUp.Load(), s.proxyDown.Load()
			newUp, newDown := s.up.Load(), s.down.Load()
			if seconds := now.Sub(last).Seconds(); seconds > 0 {
				var relay, relayState string
				c.update(s, func(st *Status) {
					st.UpBytes, st.DownBytes = newUp, newDown
					st.UpRate = int64(float64(newUp-up) / seconds)
					st.DownRate = int64(float64(newDown-down) / seconds)
					st.ProxyUpRate = int64(float64(newProxyUp-proxyUp) / seconds)
					st.ProxyDownRate = int64(float64(newProxyDown-proxyDown) / seconds)
					if c.settings.OnRelayStatus != nil && st.Relay != "" {
						relay, relayState = st.Relay, s.engine.RelayState(st.Tier)
					}
				})
				if relay != "" {
					c.settings.OnRelayStatus(relay, relayState)
				}
				up, down, last = newUp, newDown, now
				proxyUp, proxyDown = newProxyUp, newProxyDown
			}
		}
	}
}

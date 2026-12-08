// SPDX-License-Identifier: GPL-3.0-or-later

// Package failover selects a healthy proxy tier in priority order.
package failover

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type Tier string

const (
	Auto    Tier = "auto"
	Fast    Tier = "fast"
	Stealth Tier = "stealth"
	Rescue  Tier = "rescue"

	failureLimit        = 3
	probePeriod         = 2 * time.Second
	probeTimeout        = 1800 * time.Millisecond
	burstTimeout        = 5 * time.Second
	recentTrafficWindow = 10 * time.Minute
	backoffReset        = 30 * time.Minute
	idleInterval        = 75 * time.Second // With 20% jitter, the minimum is 60 seconds.
	idleJitter          = idleInterval / 5
	stallProbeCooldown  = time.Minute
	demandProbeCooldown = 10 * time.Second
)

var cooldowns = [...]time.Duration{5 * time.Minute, 15 * time.Minute, 60 * time.Minute}

func Available(cdn bool) []Tier {
	if cdn {
		return []Tier{Fast, Stealth, Rescue}
	}
	return []Tier{Fast, Stealth}
}

type Options struct {
	Tiers          []Tier
	Manual         Tier
	Now            func() time.Time
	TrafficNow     func() time.Time // sleep-inclusive traffic clock, defaults to Now
	Probe          func(ctx context.Context, tier Tier, burst bool) (stalled bool, err error)
	Select         func(Tier) error
	ExtraProbeTime time.Duration // time added to regular and burst probes
	// RetireFast is called after demoting from Fast to a verified healthier tier.
	RetireFast func()
	// FastGeneration, when set, returns the engine's authoritative Fast generation.
	FastGeneration func() uint64
	// RetireFastGeneration, when set, retires Fast only if expected still matches
	// the engine's live generation. Preferred over RetireFast.
	RetireFastGeneration func(expected uint64) bool
	// FastDemandTimeout is how long active foreground demand on Fast may wait
	// without peer progress before suspecting Fast. Zero uses the default (2s).
	FastDemandTimeout time.Duration
}

type Controller struct {
	options             Options
	active              int
	failedProbes        int
	tiers               []tierHealth
	stallProbeAfter     time.Time
	verified            bool // The active tier has passed a probe for this session and network.
	pendingNetworkCheck bool // Run retries the full scan until a tier passes.
	lastTraffic         atomic.Pointer[time.Time]
	dialFailures        atomic.Int32
	dialWake            chan struct{}
	trafficWake         chan struct{}
	stallWake           chan struct{}
	resetWake           chan struct{}
	resetEpoch          atomic.Uint64

	fastMu           sync.Mutex // serializes generation changes and Fast observations
	minFastGen       uint64
	fastProgressSeq  uint64
	demandDeadline   time.Time
	demandRetryAfter time.Time
	demandWake       chan struct{}
}

type fastProbeStart struct {
	minGen      uint64
	progressSeq uint64
	resetEpoch  uint64
	engineGen   uint64
}

type tierHealth struct {
	backoff      int
	retryAfter   time.Time
	healthySince time.Time
	clean        int
}

func New(options Options) (*Controller, error) {
	if !slices.Equal(options.Tiers, Available(len(options.Tiers) == 3)) {
		return nil, fmt.Errorf("failover requires fast and stealth, with optional rescue")
	}
	if options.Manual == "" {
		options.Manual = Auto
	}
	active := 0
	if options.Manual != Auto {
		active = slices.Index(options.Tiers, options.Manual)
		if active < 0 {
			return nil, fmt.Errorf("tier %q is unavailable", options.Manual)
		}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.TrafficNow == nil {
		options.TrafficNow = options.Now
	}
	if options.Probe == nil || options.Select == nil {
		return nil, fmt.Errorf("failover requires a probe and selector")
	}
	if options.FastDemandTimeout <= 0 {
		options.FastDemandTimeout = 2 * time.Second
	}
	options.Tiers = slices.Clone(options.Tiers)
	return &Controller{
		options: options, active: active, tiers: make([]tierHealth, len(options.Tiers)),
		dialWake: make(chan struct{}, 1), trafficWake: make(chan struct{}, 1),
		stallWake: make(chan struct{}, 1), resetWake: make(chan struct{}, 1),
		minFastGen: 1, demandWake: make(chan struct{}, 1),
	}, nil
}

// ObserveTraffic records proxied application activity. A one-second resolution
// is sufficient for the idle gate and avoids waking the scheduler for each packet.
func (c *Controller) ObserveTraffic() {
	now := c.options.TrafficNow()
	for {
		previous := c.lastTraffic.Load()
		// Coalesce nearby observations and keep the newer timestamp if the clock regresses.
		if previous != nil && now.Sub(*previous) < time.Second {
			return
		}
		if !c.lastTraffic.CompareAndSwap(previous, &now) {
			continue
		}
		if previous == nil || now.Sub(*previous) >= recentTrafficWindow {
			wake(c.trafficWake)
		}
		return
	}
}

func (c *Controller) recentTraffic() bool {
	return c.trafficRemaining() > 0
}

func (c *Controller) trafficRemaining() time.Duration {
	last := c.lastTraffic.Load()
	if last == nil {
		return 0
	}
	age := c.options.TrafficNow().Sub(*last)
	if age < 0 {
		return 0
	}
	return max(0, recentTrafficWindow-age)
}

// ObserveFastDial takes results from actual new application connections, not
// the controller's probes. A successful dial clears this failure streak.
func (c *Controller) ObserveFastDial(err error) {
	if err == nil {
		c.dialFailures.Store(0)
		return
	}
	if failures := c.dialFailures.Add(1); failures == 1 || failures >= failureLimit {
		wake(c.dialWake)
	}
}

// ObserveFastDemand starts a suspicion deadline for foreground work awaiting a reply.
func (c *Controller) ObserveFastDemand(gen uint64) {
	c.fastMu.Lock()
	defer c.fastMu.Unlock()
	if !c.acceptFastGeneration(gen) {
		return
	}
	if !c.recentTraffic() {
		c.clearFastDemand()
	}
	c.ObserveTraffic()
	if !c.demandDeadline.IsZero() {
		return
	}
	now := c.options.Now()
	due := now.Add(c.options.FastDemandTimeout)
	if due.Before(c.demandRetryAfter) {
		due = c.demandRetryAfter
	}
	c.demandDeadline = due
	wake(c.demandWake)
}

// ObserveFastProgress records inbound peer traffic and disarms demand suspicion.
func (c *Controller) ObserveFastProgress(gen uint64) {
	c.fastMu.Lock()
	defer c.fastMu.Unlock()
	if !c.acceptFastGeneration(gen) {
		return
	}
	c.fastProgressSeq++
	if !c.demandDeadline.IsZero() {
		wake(c.demandWake)
	}
	c.clearFastDemand()
	c.dialFailures.Store(0)
	c.ObserveTraffic()
}

// ObserveFastFailure records a transport error for a live Fast generation.
func (c *Controller) ObserveFastFailure(gen uint64, err error) {
	if err == nil {
		return
	}
	c.fastMu.Lock()
	defer c.fastMu.Unlock()
	if c.acceptFastGeneration(gen) {
		c.ObserveTraffic()
		c.ObserveFastDial(err)
	}
}

func (c *Controller) engineFastGeneration() uint64 {
	if c.options.FastGeneration != nil {
		return c.options.FastGeneration()
	}
	return 0
}

// acceptFastGeneration requires fastMu.
func (c *Controller) acceptFastGeneration(gen uint64) bool {
	c.advanceFastGenerationLocked(c.engineFastGeneration())
	if gen != 0 && gen < c.minFastGen {
		return false
	}
	c.advanceFastGenerationLocked(gen)
	return true
}

func (c *Controller) advanceFastGenerationLocked(gen uint64) {
	if gen <= c.minFastGen {
		return
	}
	c.minFastGen = gen
	if !c.demandDeadline.IsZero() {
		wake(c.demandWake)
	}
	c.clearFastDemand()
	c.dialFailures.Store(0)
}

// clearFastDemand requires fastMu.
func (c *Controller) clearFastDemand() {
	c.demandDeadline = time.Time{}
	c.demandRetryAfter = time.Time{}
}

// SuspectFastStall requests a health check after a download stops progressing.
// The download and its transport are left open while the check runs.
func (c *Controller) SuspectFastStall() { wake(c.stallWake) }

// Reset requests fresh tier checks after a network change or system wake.
func (c *Controller) Reset() {
	c.fastMu.Lock()
	c.resetEpoch.Add(1)
	c.clearFastDemand()
	c.dialFailures.Store(0)
	c.fastMu.Unlock()
	wake(c.resetWake)
}

func wake(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (c *Controller) Run(ctx context.Context) error {
	if c.options.Manual != Auto {
		<-ctx.Done()
		return nil
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	demandTimer := time.NewTimer(time.Hour)
	defer demandTimer.Stop()
	var nextProbe time.Time
	for {
		var tick <-chan time.Time
		var trafficExpires bool
		if remaining := c.trafficRemaining(); remaining > 0 {
			now := c.options.Now()
			if nextProbe.IsZero() {
				nextProbe = c.schedule(now)
			}
			delay := nextProbe.Sub(now)
			trafficExpires = remaining < delay
			timer.Reset(min(remaining, delay))
			tick = timer.C
		} else {
			timer.Stop()
			nextProbe = time.Time{}
		}
		demandTick := c.scheduleFastDemand(demandTimer)
		select {
		case <-ctx.Done():
			return nil
		case <-c.trafficWake:
			if !c.recentTraffic() {
				continue
			}
			c.tiers[c.active].healthySince = time.Time{}
			if !c.verified {
				// First traffic checks immediately and lets unverified Fast
				// demote after one failed probe.
				if err := c.check(ctx, true); err != nil {
					return err
				}
				if ctx.Err() == nil && c.failedProbes > 0 {
					c.pendingNetworkCheck = true
				}
				nextProbe = time.Time{}
			}
		case <-tick:
			if trafficExpires {
				continue
			}
			nextProbe = time.Time{}
			if c.recentTraffic() {
				if err := c.check(ctx, false); err != nil {
					return err
				}
			}
		case <-c.demandWake:
			// Reevaluate the deadline after demand begins or progress clears it.
		case <-demandTick:
			if start, ok := c.beginFastDemandCheck(); ok {
				if err := c.checkFastDemand(ctx, start); err != nil {
					return err
				}
				nextProbe = time.Time{}
			}
		case <-c.dialWake:
			c.fastMu.Lock()
			start := c.captureFastProbeStartLocked()
			failures := c.dialFailures.Load()
			c.fastMu.Unlock()
			if !c.pendingNetworkCheck && c.active == 0 && failures > 0 && c.recentTraffic() {
				c.tiers[0].healthySince = time.Time{}
				if failures >= failureLimit {
					if err := c.checkFastDemand(ctx, start); err != nil {
						return err
					}
					nextProbe = time.Time{}
				} else {
					due := c.options.Now().Add(probePeriod)
					if nextProbe.IsZero() || due.Before(nextProbe) {
						nextProbe = due
					}
				}
			}
		case <-c.stallWake:
			now := c.options.Now()
			if !c.pendingNetworkCheck && c.active == 0 && c.recentTraffic() && !now.Before(c.stallProbeAfter) {
				c.stallProbeAfter = now.Add(stallProbeCooldown)
				if err := c.check(ctx, true); err != nil {
					return err
				}
				nextProbe = time.Time{}
			}
		case <-c.resetWake:
			if c.recentTraffic() {
				if err := c.networkChanged(ctx); err != nil {
					return err
				}
			} else {
				c.resetHealth()
			}
			nextProbe = time.Time{}
		}
	}
}

func (c *Controller) scheduleFastDemand(timer *time.Timer) <-chan time.Time {
	c.fastMu.Lock()
	defer c.fastMu.Unlock()
	c.advanceFastGenerationLocked(c.engineFastGeneration())
	if !c.recentTraffic() {
		c.clearFastDemand()
	} else if c.active == 0 && c.verified && !c.pendingNetworkCheck && !c.demandDeadline.IsZero() {
		delay := max(0, c.demandDeadline.Sub(c.options.Now()))
		timer.Reset(delay)
		return timer.C
	}
	timer.Stop()
	return nil
}

func (c *Controller) beginFastDemandCheck() (fastProbeStart, bool) {
	c.fastMu.Lock()
	defer c.fastMu.Unlock()
	start := c.captureFastProbeStartLocked()
	now := c.options.Now()
	if c.demandDeadline.IsZero() || now.Before(c.demandDeadline) || !c.recentTraffic() {
		return fastProbeStart{}, false
	}
	c.demandDeadline = time.Time{}
	c.demandRetryAfter = now.Add(demandProbeCooldown)
	return start, true
}

func (c *Controller) captureFastProbeStart() fastProbeStart {
	c.fastMu.Lock()
	defer c.fastMu.Unlock()
	return c.captureFastProbeStartLocked()
}

func (c *Controller) captureFastProbeStartLocked() fastProbeStart {
	start := c.fastProbeStateLocked()
	c.advanceFastGenerationLocked(start.engineGen)
	start.minGen = c.minFastGen
	return start
}

func (c *Controller) fastProbeStateLocked() fastProbeStart {
	return fastProbeStart{
		minGen:      c.minFastGen,
		progressSeq: c.fastProgressSeq,
		resetEpoch:  c.resetEpoch.Load(),
		engineGen:   c.engineFastGeneration(),
	}
}

func (c *Controller) fastProbeSuperseded(start fastProbeStart) bool {
	c.fastMu.Lock()
	defer c.fastMu.Unlock()
	return c.fastProbeStateLocked() != start
}

func (c *Controller) schedule(now time.Time) time.Time {
	if c.pendingNetworkCheck || c.failedProbes > 0 {
		return now.Add(probePeriod)
	}
	due := now.Add(idleInterval - idleJitter + rand.N(2*idleJitter))
	for _, health := range c.tiers[:c.active] {
		if !now.Before(health.retryAfter) {
			return now.Add(probePeriod)
		}
		if health.retryAfter.Before(due) {
			due = health.retryAfter
		}
	}
	return due
}

func (c *Controller) probe(ctx context.Context, index int, burst bool) (bool, error) {
	timeout := probeTimeout
	if burst {
		timeout = burstTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout+c.options.ExtraProbeTime)
	defer cancel()
	return c.options.Probe(probeCtx, c.options.Tiers[index], burst)
}

func (c *Controller) check(ctx context.Context, confirmedStall bool) error {
	if c.pendingNetworkCheck {
		return c.scanTiers(ctx)
	}
	start := c.captureFastProbeStart()
	stalled, err := c.probe(ctx, c.active, false)
	if ctx.Err() != nil {
		return nil
	}
	failed := stalled || err != nil
	if failed {
		if c.active == 0 && c.fastProbeSuperseded(start) {
			return nil
		}
		c.failedProbes++
		c.tiers[c.active].healthySince = time.Time{}
	} else if c.active == 0 {
		c.recordHealthyFastProbe(start)
	} else {
		c.recordHealthyProbe()
	}
	demote := failed && c.failedProbes >= failureLimit
	if c.active == 0 && failed {
		demote = demote || stalled || confirmedStall || c.dialFailures.Load() >= failureLimit
	}
	if demote {
		before := c.active
		if err := c.demote(ctx, before+1, start); err != nil || c.active != before {
			return err
		}
	}
	return c.promote(ctx)
}

func (c *Controller) recordHealthyFastProbe(start fastProbeStart) {
	c.fastMu.Lock()
	current := c.fastProbeStateLocked() == start
	if current {
		c.dialFailures.Store(0)
	}
	c.fastMu.Unlock()
	if current {
		c.recordHealthyProbe()
	}
}

func (c *Controller) recordHealthyProbe() {
	c.verified = true
	c.failedProbes = 0
	now := c.options.Now()
	active := &c.tiers[c.active]
	if active.healthySince.IsZero() {
		active.healthySince = now
	} else if now.Sub(active.healthySince) >= backoffReset {
		active.backoff = 0
		active.retryAfter = time.Time{}
	}
}

func (c *Controller) checkFastDemand(ctx context.Context, start fastProbeStart) error {
	if ctx.Err() != nil || !c.recentTraffic() || c.fastProbeSuperseded(start) {
		return nil
	}
	best := c.probeTiers(ctx, 2)
	if ctx.Err() != nil || c.fastProbeSuperseded(start) {
		return nil
	}
	switch best {
	case 0:
		c.recordHealthyFastProbe(start)
		return nil
	case 1:
		return c.demoteTo(1, start)
	}

	// Both probes failed. Continue with Rescue if it is available.
	c.tiers[0].healthySince = time.Time{}
	if !c.options.Now().Before(c.tiers[1].retryAfter) {
		c.coolDown(1)
	}
	if c.recentTraffic() {
		if err := c.demote(ctx, 2, start); err != nil || c.active != 0 || ctx.Err() != nil {
			return err
		}
	}
	if c.fastProbeSuperseded(start) {
		return nil
	}
	c.verified = false
	c.failedProbes = 1
	c.pendingNetworkCheck = true
	return nil
}

func (c *Controller) demote(ctx context.Context, next int, start fastProbeStart) error {
	for ; next < len(c.tiers); next++ {
		stalled, err := c.probe(ctx, next, false)
		if ctx.Err() != nil {
			return nil
		}
		if !stalled && err == nil {
			return c.demoteTo(next, start)
		}
		if !c.options.Now().Before(c.tiers[next].retryAfter) {
			c.coolDown(next)
		}
	}
	return nil
}

func (c *Controller) demoteTo(index int, start fastProbeStart) error {
	before := c.active
	err := c.switchTo(index, start)
	if c.active != before {
		c.coolDown(before)
	}
	return err
}

func (c *Controller) promote(ctx context.Context) error {
	for next := 0; next < c.active; next++ {
		health := &c.tiers[next]
		if c.options.Now().Before(health.retryAfter) {
			continue
		}
		stalled, err := c.probe(ctx, next, health.clean == failureLimit-1)
		if ctx.Err() != nil {
			return nil
		}
		if stalled || err != nil {
			c.coolDown(next)
			continue
		}
		health.clean++
		if health.clean == failureLimit {
			return c.switchTo(next, fastProbeStart{})
		}
		return nil
	}
	return nil
}

func (c *Controller) coolDown(index int) {
	health := &c.tiers[index]
	health.retryAfter = c.options.Now().Add(cooldowns[health.backoff])
	health.backoff = min(health.backoff+1, len(cooldowns)-1)
	health.healthySince = time.Time{}
	health.clean = 0
}

func (c *Controller) switchTo(index int, start fastProbeStart) error {
	if index == c.active {
		return nil
	}
	demotingFast := c.active == 0 && index > 0 && c.options.Manual == Auto
	if demotingFast && c.fastProbeSuperseded(start) {
		return nil
	}
	if err := c.options.Select(c.options.Tiers[index]); err != nil {
		return err
	}
	// Callers switch only to a tier that just passed a probe.
	c.active, c.failedProbes, c.verified = index, 0, true
	c.fastMu.Lock()
	retireFast := demotingFast && c.fastProbeStateLocked() == start
	if !demotingFast {
		c.dialFailures.Store(0)
	} else if retireFast && c.options.RetireFastGeneration == nil {
		// Fence callbacks before the legacy retirement, which can report errors.
		c.advanceFastGenerationLocked(max(start.minGen, start.engineGen) + 1)
	}
	c.fastMu.Unlock()
	if retireFast {
		if retire := c.options.RetireFastGeneration; retire != nil {
			if retire(start.engineGen) {
				c.fastMu.Lock()
				c.advanceFastGenerationLocked(max(start.minGen, start.engineGen) + 1)
				c.fastMu.Unlock()
			}
		} else if c.options.RetireFast != nil {
			c.options.RetireFast()
		}
	}
	for i := range c.tiers {
		c.tiers[i].clean = 0
		c.tiers[i].healthySince = time.Time{}
	}
	c.tiers[index].healthySince = c.options.Now()
	return nil
}

func (c *Controller) resetHealth() {
	clear(c.tiers)
	c.failedProbes = 0
	c.verified = false
	c.pendingNetworkCheck = false
}

func (c *Controller) networkChanged(ctx context.Context) error {
	c.resetHealth()
	c.pendingNetworkCheck = true
	return c.scanTiers(ctx)
}

// probeTiers checks the first count tiers concurrently and returns the best
// healthy tier, or count if all failed.
func (c *Controller) probeTiers(ctx context.Context, count int) int {
	results := make(chan int, count)
	for index := range count {
		go func() {
			stalled, err := c.probe(ctx, index, false)
			if stalled || err != nil {
				results <- count
				return
			}
			results <- index
		}()
	}
	best := count
	// Drain the probes so Run's caller can close the transport on return.
	for range count {
		best = min(best, <-results)
	}
	return best
}

func (c *Controller) scanTiers(ctx context.Context) error {
	if ctx.Err() != nil {
		return nil
	}
	start := c.captureFastProbeStart()
	best := c.probeTiers(ctx, len(c.tiers))
	if ctx.Err() != nil || (c.active == 0 && best > 0 && c.finishSupersededFastScan(start)) {
		return nil
	}
	if best == len(c.tiers) {
		c.verified = false
		c.failedProbes = 1
		c.pendingNetworkCheck = true
		return nil
	}
	sameTier := best == c.active
	if sameTier {
		health := &c.tiers[best]
		health.clean = 0
		if health.healthySince.IsZero() {
			health.healthySince = c.options.Now()
		}
	} else {
		if err := c.switchTo(best, start); err != nil {
			return err
		}
		if c.active != best {
			c.finishSupersededFastScan(start)
			return nil
		}
	}
	for index := range best {
		c.coolDown(index)
	}
	c.verified = true
	c.failedProbes = 0
	c.pendingNetworkCheck = false
	if sameTier && c.active == 0 && c.dialFailures.Load() > 0 {
		// Run may have consumed the dial wake while the network check was pending.
		wake(c.dialWake)
	}
	return nil
}

func (c *Controller) finishSupersededFastScan(start fastProbeStart) bool {
	c.fastMu.Lock()
	current := c.fastProbeStateLocked()
	c.fastMu.Unlock()
	if current == start {
		return false
	}
	if current.minGen == start.minGen && current.resetEpoch == start.resetEpoch && current.engineGen == start.engineGen {
		// Peer progress established that Fast still works on this network.
		c.pendingNetworkCheck = false
		c.recordHealthyProbe()
		if c.dialFailures.Load() > 0 {
			wake(c.dialWake)
		}
	}
	return true
}

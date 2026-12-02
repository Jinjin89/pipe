// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"math"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultSleepThreshold = 5 * time.Second
	maxSampleSpread       = 500 * time.Millisecond
)

// NewSleepInclusiveClock returns a clock for measuring elapsed time. On macOS
// it uses a clock that advances during sleep, falling back to time.Now when the
// continuous clock is unavailable. Subtract values from the same clock.
func NewSleepInclusiveClock() func() time.Time {
	_, readContinuous := platformSleepClocks()
	return newSleepInclusiveClock(readContinuous, time.Now)
}

func newSleepInclusiveClock(readContinuous func() (uint64, bool), fallback func() time.Time) func() time.Time {
	if readContinuous == nil {
		return fallback
	}
	anchor, ok := readContinuous()
	if !ok {
		return fallback
	}
	base := time.Unix(0, 0).UTC()
	var mu sync.Mutex
	var elapsed time.Duration
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if now, ok := readContinuous(); ok && now >= anchor {
			elapsed = max(elapsed, time.Duration(min(now-anchor, math.MaxInt64)))
		}
		return base.Add(elapsed)
	}
}

func newContinuousNSClock() func() uint64 {
	_, readContinuous := platformSleepClocks()
	if readContinuous != nil {
		return func() uint64 {
			now, ok := readContinuous()
			if !ok {
				return 0
			}
			return now
		}
	}
	epoch := time.Now()
	return func() uint64 {
		// Zero denotes an unavailable timestamp.
		return uint64(max(0, time.Since(epoch))) + 1
	}
}

type sleepClockSample struct {
	continuous   uint64
	uptimeBefore uint64
	uptimeAfter  uint64
}

// SleepDetector estimates time spent asleep between polls.
type SleepDetector struct {
	threshold      time.Duration
	readUptime     func() (uint64, bool)
	readContinuous func() (uint64, bool)

	mu          sync.Mutex
	hasBaseline bool
	previous    sleepClockSample
}

// NewSleepDetector uses a five-second threshold when threshold is nonpositive.
func NewSleepDetector(threshold time.Duration) *SleepDetector {
	readUptime, readContinuous := platformSleepClocks()
	return newSleepDetectorWithClock(threshold, readUptime, readContinuous)
}

func newSleepDetectorWithClock(threshold time.Duration, readUptime, readContinuous func() (uint64, bool)) *SleepDetector {
	if threshold <= 0 {
		threshold = defaultSleepThreshold
	}
	return &SleepDetector{threshold: threshold, readUptime: readUptime, readContinuous: readContinuous}
}

// Supported reports whether the platform provides both clocks.
func (d *SleepDetector) Supported() bool {
	return d != nil && d.readUptime != nil && d.readContinuous != nil
}

// Check reports a sleep interval at least as long as the configured threshold.
func (d *SleepDetector) Check() (slept time.Duration, ok bool) {
	if !d.Supported() {
		return 0, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	u0, ok := d.readUptime()
	if !ok {
		return 0, false
	}
	c, ok := d.readContinuous()
	if !ok {
		return 0, false
	}
	u1, ok := d.readUptime()
	if !ok || u1 < u0 || u1-u0 > uint64(maxSampleSpread) {
		return 0, false
	}
	previous := d.previous
	d.previous = sleepClockSample{continuous: c, uptimeBefore: u0, uptimeAfter: u1}
	if !d.hasBaseline {
		d.hasBaseline = true
		return 0, false
	}
	if c < previous.continuous || u1 < previous.uptimeBefore {
		return 0, false
	}
	dc := c - previous.continuous
	// Subtract the largest possible awake interval between the two samples.
	du := u1 - previous.uptimeBefore
	if dc <= du || dc-du < uint64(d.threshold) {
		return 0, false
	}
	return time.Duration(min(dc-du, math.MaxInt64)), true
}

var (
	pipeTunIPv4Address      = netip.MustParseAddr("172.19.0.1")
	pipeGuardTunIPv4Address = netip.MustParseAddr("172.19.0.5")
)

func hasIPv4DefaultInterface(indexes map[int]struct{}, interfaceByIndex func(int) (*net.Interface, error), listAddrs func(*net.Interface) ([]net.Addr, error)) bool {
	for index := range indexes {
		iface, err := interfaceByIndex(index)
		if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := listAddrs(iface)
		if err == nil && !isPipeTunnelInterface(iface, addresses) {
			return true
		}
	}
	return false
}

func isPipeTunnelInterface(iface *net.Interface, addresses []net.Addr) bool {
	if iface.Flags&net.FlagPointToPoint == 0 {
		return false
	}
	for _, address := range addresses {
		prefix, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ones, bits := prefix.Mask.Size()
		if bits != 32 || (ones != 30 && ones != 32) {
			continue
		}
		ip, _ := netip.AddrFromSlice(prefix.IP)
		switch ip.Unmap() {
		case pipeTunIPv4Address, pipeGuardTunIPv4Address:
			return true
		}
	}
	return false
}

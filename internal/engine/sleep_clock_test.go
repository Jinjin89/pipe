// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"errors"
	"math"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestNewSleepInclusiveClock(t *testing.T) {
	const anchor = uint64(37 * time.Second)
	const sleep = 20*time.Minute + time.Nanosecond
	current, available := anchor, true
	now := newSleepInclusiveClock(func() (uint64, bool) { return current, available }, func() time.Time {
		t.Fatal("clock switched to wall time after anchoring")
		return time.Time{}
	})
	beforeSleep := now()
	for _, test := range []struct {
		name      string
		reading   uint64
		available bool
		elapsed   time.Duration
	}{
		{"wake", anchor + uint64(sleep), true, sleep},
		{"read failure", 0, false, sleep},
		{"regression above anchor", anchor + 1, true, sleep},
		{"regression below anchor", anchor - 1, true, sleep},
		{"clock recovers", anchor + uint64(sleep) + 1, true, sleep + time.Nanosecond},
		{"duration saturation", math.MaxUint64, true, math.MaxInt64},
	} {
		current, available = test.reading, test.available
		if elapsed := now().Sub(beforeSleep); elapsed != test.elapsed {
			t.Errorf("%s: elapsed = %v, want %v", test.name, elapsed, test.elapsed)
		}
	}
}

func TestNewSleepInclusiveClockFallsBackWithoutAnchor(t *testing.T) {
	for _, read := range []func() (uint64, bool){nil, func() (uint64, bool) { return 0, false }} {
		fallback := time.Unix(1700000000, 0)
		now := newSleepInclusiveClock(read, func() time.Time { return fallback })
		if got := now(); got != fallback {
			t.Fatalf("clock returned %v, want fallback %v", got, fallback)
		}
	}
}

func TestSleepDetectorSamples(t *testing.T) {
	const s, ms = uint64(time.Second), uint64(time.Millisecond)
	type sample struct {
		uptimeBefore, continuous, uptimeAfter uint64
		failRead                              int
		want                                  time.Duration
	}
	for _, test := range []struct {
		name      string
		threshold time.Duration
		samples   []sample
	}{
		{
			name:      "awake with scheduling pauses",
			threshold: 50 * time.Millisecond,
			samples: []sample{
				{uptimeBefore: 100 * s, continuous: 400*s + 25*ms, uptimeAfter: 100*s + 100*ms},
				{uptimeBefore: 101 * s, continuous: 401*s + 425*ms, uptimeAfter: 101*s + 500*ms},
				{uptimeBefore: 7200 * s, continuous: 7500 * s, uptimeAfter: 7200*s + 10*ms},
			},
		},
		{
			name: "default threshold and separate sleeps",
			samples: []sample{
				{uptimeBefore: 100 * s, continuous: 200 * s, uptimeAfter: 100 * s},
				{uptimeBefore: 101 * s, continuous: 205 * s, uptimeAfter: 101 * s},
				{uptimeBefore: 102 * s, continuous: 210 * s, uptimeAfter: 102 * s},
				{uptimeBefore: 103 * s, continuous: 216 * s, uptimeAfter: 103 * s, want: 5 * time.Second},
				{uptimeBefore: 104 * s, continuous: 217 * s, uptimeAfter: 104 * s},
				{uptimeBefore: 105 * s, continuous: 225 * s, uptimeAfter: 105 * s, want: 7 * time.Second},
			},
		},
		{
			name:      "negative threshold uses the default",
			threshold: -time.Second,
			samples: []sample{
				{uptimeBefore: 100 * s, continuous: 200 * s, uptimeAfter: 100 * s},
				{uptimeBefore: 101 * s, continuous: 206*s - 1, uptimeAfter: 101 * s},
				{uptimeBefore: 102 * s, continuous: 212*s - 1, uptimeAfter: 102 * s, want: 5 * time.Second},
			},
		},
		{
			name: "wide or reversed bracket preserves baseline",
			samples: []sample{
				{uptimeBefore: 100 * s, continuous: 200 * s, uptimeAfter: 100 * s},
				{uptimeBefore: 101 * s, continuous: 210 * s, uptimeAfter: 101*s + 500*ms + 1},
				{uptimeBefore: 102 * s, continuous: 211 * s, uptimeAfter: 102*s - 1},
				{uptimeBefore: 103 * s, continuous: 212 * s, uptimeAfter: 103 * s, want: 9 * time.Second},
			},
		},
		{
			name: "failed clock reads preserve baseline",
			samples: []sample{
				{failRead: 2},
				{uptimeBefore: 100 * s, continuous: 200 * s, uptimeAfter: 100 * s},
				{uptimeBefore: 101 * s, continuous: 210 * s, uptimeAfter: 101 * s, failRead: 1},
				{uptimeBefore: 102 * s, continuous: 211 * s, uptimeAfter: 102 * s, failRead: 2},
				{uptimeBefore: 103 * s, continuous: 212 * s, uptimeAfter: 103 * s, failRead: 3},
				{uptimeBefore: 104 * s, continuous: 213 * s, uptimeAfter: 104 * s, want: 9 * time.Second},
			},
		},
		{
			name: "counter regression reseeds baseline",
			samples: []sample{
				{uptimeBefore: 100 * s, continuous: 400 * s, uptimeAfter: 100 * s},
				{uptimeBefore: 101 * s, continuous: 300 * s, uptimeAfter: 101 * s},
				{uptimeBefore: 102 * s, continuous: 307 * s, uptimeAfter: 102 * s, want: 6 * time.Second},
				{uptimeBefore: s, continuous: 308 * s, uptimeAfter: s},
				{uptimeBefore: 2 * s, continuous: 314 * s, uptimeAfter: 2 * s, want: 5 * time.Second},
			},
		},
		{
			name: "duration saturates at maximum",
			samples: []sample{
				{},
				{continuous: math.MaxUint64, want: math.MaxInt64},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reading sample
			var calls int
			detector := newSleepDetectorWithClock(test.threshold, func() (uint64, bool) {
				calls++
				switch calls {
				case 1:
					return reading.uptimeBefore, reading.failRead != calls
				case 3:
					return reading.uptimeAfter, reading.failRead != calls
				default:
					t.Fatalf("read uptime at call %d", calls)
					return 0, false
				}
			}, func() (uint64, bool) {
				calls++
				if calls != 2 {
					t.Fatalf("read continuous time at call %d", calls)
				}
				return reading.continuous, reading.failRead != calls
			})
			if !detector.Supported() {
				t.Fatal("injected clocks should be supported")
			}
			for index, current := range test.samples {
				reading, calls = current, 0
				if slept, ok := detector.Check(); slept != reading.want || ok != (reading.want > 0) {
					t.Fatalf("sample %d: Check() = (%v, %v), want (%v, %v)", index, slept, ok, reading.want, reading.want > 0)
				}
			}
		})
	}
}

func TestPlatformSleepDetectorSupport(t *testing.T) {
	detector := NewSleepDetector(0)
	if detector.Supported() != (runtime.GOOS == "darwin") {
		t.Fatalf("unexpected clock support on %s", runtime.GOOS)
	}
	if !detector.Supported() {
		if slept, ok := detector.Check(); slept != 0 || ok {
			t.Fatalf("unsupported clock returned (%v, %v)", slept, ok)
		}
		if HostHasIPv4DefaultRoute() {
			t.Fatal("unsupported host route check reported a default route")
		}
	}
}

func TestIPv4DefaultInterfaceExcludesPipeTunnels(t *testing.T) {
	const (
		missing = iota + 1
		down
		loopback
		unavailable
		tun
		guard
		tunHostMask
		otherVPN
		otherMask
		neighborAddress
		uplink
		uplinkWithTunAddress
	)
	interfaceByIndex := func(index int) (*net.Interface, error) {
		iface := &net.Interface{Index: index, Flags: net.FlagUp, Name: "en0"}
		switch index {
		case missing:
			return nil, errors.New("interface disappeared")
		case down:
			iface.Flags = 0
		case loopback:
			iface.Flags |= net.FlagLoopback
		case tun, guard, tunHostMask, otherVPN, otherMask, neighborAddress:
			iface.Flags |= net.FlagPointToPoint
			iface.Name = "utun0"
		}
		return iface, nil
	}
	addressByIndex := map[int]string{
		down:                 "192.0.2.4/24",
		loopback:             "127.0.0.1/8",
		tun:                  "172.19.0.1/30",
		guard:                "172.19.0.5/30",
		tunHostMask:          "172.19.0.5/32",
		otherVPN:             "10.8.0.2/32",
		otherMask:            "172.19.0.1/24",
		neighborAddress:      "172.19.0.6/30",
		uplink:               "172.19.0.6/24",
		uplinkWithTunAddress: "172.19.0.1/30",
	}
	listAddrs := func(iface *net.Interface) ([]net.Addr, error) {
		if iface.Index == unavailable {
			return nil, errors.New("interface addresses unavailable")
		}
		ip, prefix, err := net.ParseCIDR(addressByIndex[iface.Index])
		if err != nil {
			t.Fatal(err)
		}
		prefix.IP = ip
		return []net.Addr{prefix}, nil
	}
	for _, test := range []struct {
		name    string
		indexes map[int]struct{}
		want    bool
	}{
		{"no default routes", nil, false},
		{"unusable interfaces", map[int]struct{}{missing: {}, down: {}, loopback: {}, unavailable: {}}, false},
		{"main Pipe tunnel", map[int]struct{}{tun: {}}, false},
		{"Pipe guard tunnel", map[int]struct{}{guard: {}}, false},
		{"Pipe tunnel with host mask", map[int]struct{}{tunHostMask: {}}, false},
		{"other VPN tunnel", map[int]struct{}{otherVPN: {}}, true},
		{"point-to-point interface with different mask", map[int]struct{}{otherMask: {}}, true},
		{"point-to-point interface with different address", map[int]struct{}{neighborAddress: {}}, true},
		{"LAN with address in Pipe range", map[int]struct{}{uplink: {}}, true},
		{"LAN with exact tunnel address", map[int]struct{}{uplinkWithTunAddress: {}}, true},
		{"uplink with Pipe route", map[int]struct{}{tun: {}, uplink: {}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := hasIPv4DefaultInterface(test.indexes, interfaceByIndex, listAddrs); got != test.want {
				t.Fatalf("hasIPv4DefaultInterface() = %v, want %v", got, test.want)
			}
		})
	}
}

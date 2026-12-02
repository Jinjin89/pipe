// SPDX-License-Identifier: GPL-3.0-or-later

//go:build darwin && !ios

package engine

import (
	"math"
	"net"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func platformSleepClocks() (readUptime, readContinuous func() (uint64, bool)) {
	return func() (uint64, bool) { return darwinClockNanoseconds(unix.CLOCK_UPTIME_RAW) },
		func() (uint64, bool) { return darwinClockNanoseconds(unix.CLOCK_MONOTONIC_RAW) }
}

func darwinClockNanoseconds(clock int32) (uint64, bool) {
	var ts unix.Timespec
	if err := unix.ClockGettime(clock, &ts); err != nil || ts.Sec < 0 || ts.Nsec < 0 {
		return 0, false
	}
	const nanosPerSecond = uint64(time.Second)
	seconds, nanos := uint64(ts.Sec), uint64(ts.Nsec)
	if nanos >= nanosPerSecond || seconds > (math.MaxUint64-nanos)/nanosPerSecond {
		return 0, false
	}
	return seconds*nanosPerSecond + nanos, true
}

// HostHasIPv4DefaultRoute reports whether Darwin has an IPv4 gateway on an
// active interface outside Pipe's tunnels.
func HostHasIPv4DefaultRoute() bool {
	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return false
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return false
	}
	return hasIPv4DefaultInterface(darwinIPv4DefaultInterfaces(messages), net.InterfaceByIndex, (*net.Interface).Addrs)
}

func darwinIPv4DefaultInterfaces(messages []route.Message) map[int]struct{} {
	const requiredFlags = unix.RTF_UP | unix.RTF_GATEWAY
	interfaces := make(map[int]struct{})
	for _, message := range messages {
		r, ok := message.(*route.RouteMessage)
		if !ok || r == nil || r.Err != nil || r.Index <= 0 || r.Flags&requiredFlags != requiredFlags ||
			r.Flags&(unix.RTF_HOST|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 || len(r.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		destination, ok := r.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok || destination == nil || destination.IP != [4]byte{} {
			continue
		}
		mask, ok := r.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
		if !ok || mask == nil || mask.IP != [4]byte{} {
			continue
		}
		interfaces[r.Index] = struct{}{}
	}
	return interfaces
}

// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !darwin || ios

package engine

func platformSleepClocks() (readUptime, readContinuous func() (uint64, bool)) {
	return nil, nil
}

// HostHasIPv4DefaultRoute is available on macOS.
func HostHasIPv4DefaultRoute() bool { return false }

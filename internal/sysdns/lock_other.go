// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !darwin && !linux

package sysdns

func tryDNSOwnerLock(string) (func(), error) { return func() {}, nil }

// SPDX-License-Identifier: GPL-3.0-or-later
//go:build darwin

package sysdns

import (
	"fmt"
	"os"
	"syscall"
)

func NewDefault() *Manager {
	return New(Networksetup{RunContext: ExecRunnerContext, PrefsSignature: darwinPreferencesSignature}, defaultArmedPath)
}

func darwinPreferencesSignature() (string, bool) {
	info, err := os.Stat("/Library/Preferences/SystemConfiguration/preferences.plist")
	if err != nil {
		return "", false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Size, stat.Mtimespec.Sec, stat.Mtimespec.Nsec), true
}

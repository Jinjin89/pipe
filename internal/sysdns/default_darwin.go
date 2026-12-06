// SPDX-License-Identifier: GPL-3.0-or-later
//go:build darwin

package sysdns

import (
	"fmt"
	"os"
	"syscall"

	"pipe/internal/localfile"
)

const darwinPreferencesPath = "/Library/Preferences/SystemConfiguration/preferences.plist"

func NewDefault() *Manager {
	return New(Networksetup{
		RunContext:     ExecRunnerContext,
		PrefsSignature: darwinPreferencesSignature,
		ReadPreferences: func() ([]byte, error) {
			return localfile.Read(darwinPreferencesPath, 4<<20, false)
		},
	}, defaultArmedPath)
}

func darwinPreferencesSignature() (string, bool) {
	info, err := os.Stat(darwinPreferencesPath)
	if err != nil {
		return "", false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%d:%d:%d:%d:%d", stat.Dev, stat.Ino, stat.Size, stat.Mtimespec.Sec, stat.Mtimespec.Nsec), true
}

// SPDX-License-Identifier: GPL-3.0-or-later
//go:build unix

package update

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"pipe/internal/localfile"
)

func mkdirPrivate(path string) error { return os.Mkdir(path, 0700) }

func directoryAnchor(path string) (string, error) {
	if runtime.GOOS == "android" {
		// Android supplies dataDir/no_backup/updates. Anchor the walk at
		// the private app data directory below the platform's UID aliases.
		return filepath.Dir(filepath.Dir(path)), nil
	}
	return "", nil
}

func checkDirectory(path string, info os.FileInfo, private bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: could not inspect %s", errUnsafeDirectory, path)
	}
	user := uint32(os.Geteuid())
	mode := info.Mode()
	if private {
		if st.Uid != user {
			return fmt.Errorf("%w: %s is owned by uid %d, not current uid %d", errUnsafeDirectory, path, st.Uid, user)
		}
		if mode.Perm()&0077 != 0 {
			return fmt.Errorf("%w: %s has mode %04o; run: chmod 0700 %q", errUnsafeDirectory, path, mode.Perm(), path)
		}
		if localfile.CheckDirectoryACL(path, st, true) != nil {
			return fmt.Errorf("%w: %s grants access through an ACL", errUnsafeDirectory, path)
		}
		return nil
	}
	if user == 0 {
		if st.Uid != 0 {
			return fmt.Errorf("%w: %s is owned by uid %d, not root", errUnsafeDirectory, path, st.Uid)
		}
		// A root-owned sticky directory permits creation of new entries, but
		// only trusted owners can replace the next entry, whose UID we check.
		if mode.Perm()&0022 != 0 && mode&os.ModeSticky == 0 {
			return fmt.Errorf("%w: %s has mode %04o (group- or world-writable); run: chmod go-w %q", errUnsafeDirectory, path, mode.Perm(), path)
		}
		if localfile.CheckDirectoryACL(path, st, false) != nil {
			return fmt.Errorf("%w: %s grants write access through an ACL", errUnsafeDirectory, path)
		}
		return nil
	}
	if runtime.GOOS == "android" && st.Uid == user {
		// Ancestors inside the already verified app sandbox can use Android's
		// own no-backup directory mode.
		return nil
	}
	// Non-root clients (e.g. on shared HPC/cluster filesystems) often live
	// under group-writable, setgid, or admin-owned ancestors without sudo.
	// Keep strict private checks on the updates directory itself and still
	// reject non-sticky world-writable ancestors.
	if mode.Perm()&0002 != 0 && mode&os.ModeSticky == 0 {
		return fmt.Errorf("%w: %s has mode %04o (world-writable without sticky bit); run: chmod o-w %q", errUnsafeDirectory, path, mode.Perm(), path)
	}
	return nil
}

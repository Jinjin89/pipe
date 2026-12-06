// SPDX-License-Identifier: GPL-3.0-or-later
//go:build darwin || linux

package sysdns

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

func tryDNSOwnerLock(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	flags := unix.O_CREAT | unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open(path, flags, 0600)
	if err != nil {
		return nil, fmt.Errorf("open DNS ownership lock %s: %w", path, err)
	}
	locked := false
	defer func() {
		if !locked {
			_ = unix.Close(fd)
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("inspect DNS ownership lock %s: %w", path, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || int(stat.Uid) != os.Geteuid() || stat.Mode&0077 != 0 {
		return nil, fmt.Errorf("DNS ownership lock %s must be a private regular file owned by the current user", path)
	}
	for {
		switch err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err {
		case nil:
			locked = true
			return sync.OnceFunc(func() { _ = unix.Close(fd) }), nil
		case unix.EINTR:
			continue
		case unix.EWOULDBLOCK:
			return nil, ErrDNSOwned
		default:
			return nil, fmt.Errorf("acquire DNS ownership lock %s: %w", path, err)
		}
	}
}

// SPDX-License-Identifier: GPL-3.0-or-later
//go:build darwin || linux

package helper

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type lockedFile struct {
	file       *os.File
	unlockOnce sync.Once
}

func (l *lockedFile) Unlock() {
	if l != nil {
		l.unlockOnce.Do(func() {
			_ = unix.Flock(int(l.file.Fd()), unix.LOCK_UN)
			_ = l.file.Close()
		})
	}
}

// An empty operation-lock file has no pending PID. Keep the record on the
// locked inode so a retry can read it even after launchd forgets the job.
func (l *lockedFile) ReadPID() (int, error) {
	if l == nil {
		return 0, nil
	}
	var record [5]byte // One byte beyond the uint32 record detects trailing data.
	n, err := l.file.ReadAt(record[:], 0)
	if err != nil && err != io.EOF {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	pid := binary.LittleEndian.Uint32(record[:4])
	if n != 4 || pid == 0 || pid > math.MaxInt32 {
		return 0, fmt.Errorf("invalid Pipe Helper PID record")
	}
	return int(pid), nil
}

func (l *lockedFile) WritePID(pid int) error {
	if l == nil {
		return nil
	}
	if pid <= 0 || pid > math.MaxInt32 {
		return fmt.Errorf("invalid Pipe Helper PID %d", pid)
	}
	var record [4]byte
	binary.LittleEndian.PutUint32(record[:], uint32(pid))
	_, err := l.file.WriteAt(record[:], 0)
	return err
}

func (l *lockedFile) ClearPID() error {
	if l == nil {
		return nil
	}
	return l.file.Truncate(0)
}

func acquireFileLock(path string) (*lockedFile, error) {
	return acquireFileLockCtx(context.Background(), path)
}

func acquireFileLockCtx(ctx context.Context, path string) (*lockedFile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	flags := unix.O_CREAT | unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	fd, err := unix.Open(path, flags, 0600)
	if err != nil {
		return nil, fmt.Errorf("open helper lock %s: %w", path, err)
	}
	locked := false
	defer func() {
		if !locked {
			_ = unix.Close(fd)
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("inspect helper lock %s: %w", path, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || int(stat.Uid) != os.Geteuid() || stat.Mode&0077 != 0 {
		return nil, fmt.Errorf("helper lock %s must be a private regular file owned by the helper user", path)
	}

	how := unix.LOCK_EX
	if ctx.Done() != nil {
		how |= unix.LOCK_NB
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch err := unix.Flock(fd, how); err {
		case nil:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			locked = true
			return &lockedFile{file: os.NewFile(uintptr(fd), path)}, nil
		case unix.EINTR:
			continue
		case unix.EWOULDBLOCK:
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		default:
			return nil, fmt.Errorf("acquire helper lock %s: %w", path, err)
		}
	}
}

func helperProcessAlive(pid int) bool {
	return unix.Kill(pid, 0) != unix.ESRCH
}

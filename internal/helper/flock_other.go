// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !darwin && !linux

package helper

import "context"

type lockedFile struct{}

func (*lockedFile) Unlock()               {}
func (*lockedFile) ReadPID() (int, error) { return 0, nil }
func (*lockedFile) WritePID(int) error    { return nil }
func (*lockedFile) ClearPID() error       { return nil }

func acquireFileLock(string) (*lockedFile, error) { return nil, nil }

func acquireFileLockCtx(ctx context.Context, _ string) (*lockedFile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}

func helperProcessAlive(int) bool { return false }

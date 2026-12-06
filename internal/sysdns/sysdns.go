// SPDX-License-Identifier: GPL-3.0-or-later

// Package sysdns temporarily points macOS network services at Pipe's DNS
// listener and keeps enough state to restore them after a crash.
package sysdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"pipe/internal/localfile"
	"pipe/internal/sysproxy"
)

const TUNDNSAddress = "172.19.0.2"

const defaultArmedPath = "/Library/Application Support/io.pipe.helper/dns.armed"

var ErrTUNProtected = errors.New("system DNS remains armed while TUN traffic is blocked")

// ErrNoNetworkServices indicates that the OS reported no eligible network services.
var ErrNoNetworkServices = errors.New("no enabled network services available")

// ErrServicesChanged indicates that the current network services could not be verified.
var ErrServicesChanged = errors.New("network services changed during system DNS operation")

// ErrDNSOwned indicates that another Pipe process holds the DNS ownership lock.
var ErrDNSOwned = errors.New("system DNS is owned by another Pipe process")

// ErrDamagedArmedFile indicates that the saved DNS snapshot could not be decoded.
var ErrDamagedArmedFile = errors.New("system DNS armed file is damaged")

// ErrNetworkServicesPending indicates that only absent services still need repair.
var ErrNetworkServicesPending = errors.New("system DNS repair is waiting for network services to return")

// The controller and its DNS manager can be owned by separate components
// in the same process. Serialize restore operations with guard acquisition.
var restoreProtection struct {
	sync.RWMutex
	guards int
}

// HoldRestore keeps the saved resolver in place during a protected rebuild.
// The caller releases the hold after capture resumes or the user stops TUN.
func HoldRestore() func() {
	restoreProtection.Lock()
	restoreProtection.guards++
	restoreProtection.Unlock()
	return sync.OnceFunc(func() {
		restoreProtection.Lock()
		restoreProtection.guards--
		restoreProtection.Unlock()
	})
}

// Backend owns platform DNS settings. Saved state is opaque JSON owned by the
// platform implementation. CurrentServers and SavedServers may run concurrently
// with the mutating operations.
type Backend interface {
	Capture() (json.RawMessage, error)
	Extend(saved json.RawMessage) (json.RawMessage, error)
	Apply(saved json.RawMessage) error
	Restore(saved json.RawMessage) (json.RawMessage, error)
	RestoreIfApplied(saved json.RawMessage) (json.RawMessage, error)
	CurrentServers() ([]netip.AddrPort, error)
	SavedServers(saved json.RawMessage) []netip.AddrPort
}

type setContextBackend interface {
	CaptureContext(ctx context.Context) (json.RawMessage, error)
	ExtendContext(ctx context.Context, saved json.RawMessage) (json.RawMessage, error)
	ApplyContext(ctx context.Context, saved json.RawMessage, allowSkip bool) error
}

type repairContextBackend interface {
	RestoreIfAppliedContext(ctx context.Context, saved json.RawMessage) (json.RawMessage, error)
}

type restoreContextBackend interface {
	RestoreContext(ctx context.Context, saved json.RawMessage) (json.RawMessage, error)
}

type fingerprintBackend interface {
	applyWithFingerprint(ctx context.Context, saved json.RawMessage, applied *appliedFingerprint) error
}

// Manager applies system DNS while a TUN session is running.
type Manager struct {
	mu        sync.Mutex
	backend   Backend
	armedPath string
	applied   appliedFingerprint
}

type armedFile struct {
	Saved json.RawMessage `json:"saved"`
}

// New returns a manager. A nil backend is a no-op for unsupported systems.
func New(backend Backend, armedPath string) *Manager {
	return &Manager{backend: backend, armedPath: armedPath}
}

// ArmedPath is the path shared by the helper and the CLI DNS manager.
func ArmedPath() string { return defaultArmedPath }

// Supported reports whether the manager can change system DNS.
func (m *Manager) Supported() bool { return m.backend != nil }

// TryAcquireOwner acquires the interprocess DNS lock without waiting and returns its release function.
func (m *Manager) TryAcquireOwner() (func(), error) {
	if m.backend == nil || m.armedPath == "" {
		return func() {}, nil
	}
	return tryDNSOwnerLock(m.armedPath + ".lock")
}

// AcquireOwner waits for the interprocess DNS lock until ctx is canceled.
func (m *Manager) AcquireOwner(ctx context.Context) (func(), error) {
	if m.backend == nil || m.armedPath == "" {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		release, err := m.TryAcquireOwner()
		if !errors.Is(err, ErrDNSOwned) {
			if ctxErr := ctx.Err(); err == nil && ctxErr != nil {
				release()
				return nil, ctxErr
			}
			return release, err
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// Set saves the original DNS settings before pointing every enabled service at
// Pipe's resolver. Repeated calls preserve the first snapshot.
func (m *Manager) Set() error {
	return m.SetContext(context.Background())
}

// SetContext applies system DNS with cancellation. If cancellation interrupts
// an apply, the armed snapshot is retained for Restore or Repair.
func (m *Manager) SetContext(ctx context.Context) (err error) {
	m.mu.Lock()
	defer func() {
		if err != nil {
			m.applied = appliedFingerprint{}
		}
		m.mu.Unlock()
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.backend == nil {
		return nil
	}
	var saved json.RawMessage
	data, err := sysproxy.ReadPrivateLimit(m.armedPath, 64<<10)
	wasArmed := err == nil
	if !wasArmed {
		m.applied = appliedFingerprint{}
	}
	if wasArmed {
		saved, err = decodeArmedSnapshot(data)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	capture, extend, apply := m.backend.Capture, m.backend.Extend, m.backend.Apply
	if backend, ok := m.backend.(setContextBackend); ok {
		capture = func() (json.RawMessage, error) { return backend.CaptureContext(ctx) }
		extend = func(saved json.RawMessage) (json.RawMessage, error) { return backend.ExtendContext(ctx, saved) }
		if withFingerprint, ok := backend.(fingerprintBackend); ok {
			apply = func(saved json.RawMessage) error {
				return withFingerprint.applyWithFingerprint(ctx, saved, &m.applied)
			}
		} else {
			apply = func(saved json.RawMessage) error { return backend.ApplyContext(ctx, saved, false) }
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if saved == nil {
		saved, err = capture()
	} else {
		saved, err = extend(saved)
	}
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err = json.Marshal(armedFile{Saved: saved})
		if err != nil {
			return err
		}
		if err := writeArmedFile(m.armedPath, data); err != nil {
			return fmt.Errorf("save previous DNS settings: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		err = apply(saved)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err == nil {
			return nil
		}
		if errors.Is(err, ErrServicesChanged) && attempt < 2 {
			m.applied = appliedFingerprint{}
			extended, extErr := extend(saved)
			if extErr != nil {
				err = errors.Join(err, extErr)
			} else {
				saved = extended
				continue
			}
		}
		if wasArmed {
			return err // the active TUN still owns the system resolver
		}
		restoreProtection.RLock()
		defer restoreProtection.RUnlock()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if restoreProtection.guards != 0 {
			return err
		}
		remaining, restoreErr := m.restoreSnapshot(ctx, saved, true)
		fileErr := m.saveRemaining(saved, remaining, restoreErr)
		return errors.Join(err, restoreErr, fileErr)
	}
}

// Restore restores all saved service settings. It leaves the armed file in
// place if restoration fails, so a later shutdown or startup can retry.
func (m *Manager) Restore() error {
	return m.RestoreContext(context.Background())
}

// RestoreContext restores saved DNS settings with caller cancellation.
// It retains the armed snapshot needed to resume an interrupted restore.
func (m *Manager) RestoreContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restoreLocked(ctx, false)
}

// Repair restores only services that still point at Pipe's resolver.
func (m *Manager) Repair() error {
	return m.RepairContext(context.Background())
}

// RepairContext restores only services that still point at Pipe's resolver.
// It retains the armed snapshot needed to resume an interrupted repair.
func (m *Manager) RepairContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restoreLocked(ctx, true)
}

func (m *Manager) restoreLocked(ctx context.Context, onlyIfApplied bool) error {
	m.applied = appliedFingerprint{}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.backend == nil || m.armedPath == "" {
		return nil
	}
	restoreProtection.RLock()
	defer restoreProtection.RUnlock()
	if restoreProtection.guards != 0 {
		return ErrTUNProtected
	}
	data, err := sysproxy.ReadPrivateLimit(m.armedPath, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	saved, err := decodeArmedSnapshot(data)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	remaining, err := m.restoreSnapshot(ctx, saved, onlyIfApplied)
	if errors.Is(err, ErrDamagedArmedFile) {
		return err
	}
	if fileErr := m.saveRemaining(saved, remaining, err); fileErr != nil {
		if err == ErrNetworkServicesPending {
			return fileErr
		}
		err = errors.Join(err, fileErr)
	}
	return err
}

func decodeArmedSnapshot(data []byte) (json.RawMessage, error) {
	var file armedFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDamagedArmedFile, err)
	}
	saved := bytes.TrimSpace(file.Saved)
	if len(saved) == 0 || string(saved) == "null" {
		return nil, fmt.Errorf("%w: saved DNS settings are missing", ErrDamagedArmedFile)
	}
	return file.Saved, nil
}

func (m *Manager) restoreSnapshot(ctx context.Context, saved json.RawMessage, onlyIfApplied bool) (json.RawMessage, error) {
	var remaining json.RawMessage
	var err error
	if onlyIfApplied {
		if backend, ok := m.backend.(repairContextBackend); ok {
			remaining, err = backend.RestoreIfAppliedContext(ctx, saved)
		} else {
			remaining, err = m.backend.RestoreIfApplied(saved)
		}
	} else if backend, ok := m.backend.(restoreContextBackend); ok {
		remaining, err = backend.RestoreContext(ctx, saved)
	} else {
		remaining, err = m.backend.Restore(saved)
	}
	// An interrupted restore with no remainder must preserve the original snapshot.
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
		err = errors.Join(err, ctxErr)
	}
	return remaining, err
}

func (m *Manager) saveRemaining(original, remaining json.RawMessage, restoreErr error) error {
	if len(remaining) == 0 && restoreErr != nil {
		remaining = original
	}
	if len(remaining) != 0 {
		data, err := json.Marshal(armedFile{Saved: remaining})
		if err != nil {
			return err
		}
		return writeArmedFile(m.armedPath, data)
	}
	if err := os.Remove(m.armedPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Servers returns the active network's DNS servers. The captured global list
// is used only when the active service has no usable server after Pipe's
// resolver is removed.
func (m *Manager) Servers() []netip.AddrPort {
	if m.backend == nil {
		return nil
	}

	// Atomic replacement lets readers see a complete snapshot during Set or Restore.
	var saved json.RawMessage
	if data, err := sysproxy.ReadPrivateLimit(m.armedPath, 64<<10); err == nil {
		var file armedFile
		if json.Unmarshal(data, &file) == nil {
			saved = file.Saved
		}
	}
	current, _ := m.backend.CurrentServers()
	if current = usableServers(current); len(current) != 0 {
		return current
	}
	return usableServers(m.backend.SavedServers(saved))
}

func usableServers(servers []netip.AddrPort) []netip.AddrPort {
	tunnel := netip.MustParseAddr(TUNDNSAddress)
	seen := make(map[netip.AddrPort]struct{}, len(servers))
	result := make([]netip.AddrPort, 0, len(servers))
	for _, server := range servers {
		if !server.IsValid() || server.Port() == 0 || server.Addr().Unmap() == tunnel {
			continue
		}
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		result = append(result, server)
	}
	return result
}

func writeArmedFile(path string, data []byte) error {
	if path == "" {
		return errors.New("system DNS armed file path is empty")
	}
	return localfile.WritePrivateAtomicSyncDir(path, data)
}

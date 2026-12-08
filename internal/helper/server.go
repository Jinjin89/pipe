// SPDX-License-Identifier: GPL-3.0-or-later

package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pipe/internal/clientctl"
	"pipe/internal/config"
	"pipe/internal/logring"
	"pipe/internal/sysdns"
)

const (
	maxRequestLine = 512 * 1024
	requestTimeout = 5 * time.Second

	defaultFirstHold              = 10 * time.Second
	defaultLastHold               = 5 * time.Second
	defaultShutdownCleanupTimeout = 5 * time.Second

	msgOtherUser       = "Pipe Helper belongs to another user on this computer."
	msgRequestCanceled = "The request was canceled."
)

// Session is the controller driven by the helper.
type Session interface {
	StartWithReady(opts clientctl.Options, ready func() error) error
	Stop() error
	Status() clientctl.Status
	SetMode(mode string) error
	SetTier(tier string) error
	Apply(opts clientctl.Options) error
	TestRoutes(ctx context.Context) map[string]clientctl.RouteLatency
	DefaultInterface() string
}

// SystemDNS is the platform resolver state managed alongside a TUN session.
type SystemDNS interface {
	Set() error
	Restore() error
	Repair() error
	Servers() []netip.AddrPort
}

type contextSystemDNS interface {
	SetContext(ctx context.Context) error
}

type dnsError struct{ err error }

func (e *dnsError) Error() string { return e.err.Error() }
func (e *dnsError) Unwrap() error { return e.err }

// ServeOptions configures Serve.
type ServeOptions struct {
	Socket   string
	OwnerUID int
	Version  string
	Logs     *logring.Ring
	Session  Session
	DNS      SystemDNS

	// Test hooks. Zero values give the production behaviour.
	FirstHold time.Duration                    // lease before the first hold (10 s)
	LastHold  time.Duration                    // lease after the last hold closes (5 s)
	PeerUID   func(*net.UnixConn) (int, error) // kernel peer uid lookup
	// RepairRetrySchedule controls idle repair retries. The last delay repeats.
	RepairRetrySchedule []time.Duration
	// ShutdownCleanupTimeout bounds the final DNS cleanup (5 s by default).
	ShutdownCleanupTimeout time.Duration

	probeProfile func(context.Context, clientctl.ProbeOptions) clientctl.ProfileTestResult
}

// chownSocket is a variable so tests can run without root.
var chownSocket = os.Chown

// ReadOwner reads the owner record: one user id on one line.
func ReadOwner(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || uid <= 0 {
		return 0, errors.New("the owner record is not valid")
	}
	return uid, nil
}

type server struct {
	opts       ServeOptions
	peer       func(*net.UnixConn) (int, error)
	socketInfo os.FileInfo
	serverCtx  context.Context

	probeSlots   chan struct{}
	updateRoutes updateRouteState

	repairDone      chan struct{}
	ctl             sync.Mutex // serializes session changes
	closing         bool       // guarded by ctl
	dnsOwnerRelease func()     // guarded by ctl

	startMu           sync.Mutex // leaf lock guarding start admission and idle repair state
	nextStartID       uint64
	pendingStarts     map[uint64]context.CancelFunc
	idleRepairCancel  context.CancelFunc
	idleRepairPending bool
	idleRepairNext    int
	idleRepairWake    chan struct{}

	dnsMu          sync.Mutex // serializes DNS epoch changes and setter admission
	dnsEpoch       uint64
	dnsEpochCtx    context.Context
	dnsEpochCancel context.CancelFunc
	dnsSets        sync.WaitGroup
	dnsTUN         atomic.Bool // system DNS is pointed at Pipe while a TUN session runs
	dnsTouched     atomic.Bool // this daemon admitted a DNS setter that may need cleanup

	lmu    sync.Mutex // lease state
	holds  int
	active bool // a session was started and not stopped
	gen    uint64
	timer  *time.Timer
}

func daemonLockPath(socketPath string) string { return socketPath + ".lock" }

// Serve listens on opts.Socket until ctx ends, then stops the session and
// removes the socket.
func Serve(ctx context.Context, opts ServeOptions) error {
	if opts.Session == nil || opts.Socket == "" {
		return errors.New("helper: socket and session are required")
	}
	lock, err := acquireFileLockCtx(ctx, daemonLockPath(opts.Socket))
	if err != nil {
		return fmt.Errorf("acquire helper daemon lock: %w", err)
	}
	defer lock.Unlock()

	prepareSystemDNS(&opts)
	if opts.probeProfile == nil {
		opts.probeProfile = clientctl.TestProfile
	}
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := &server{opts: opts, peer: opts.PeerUID, serverCtx: connCtx, probeSlots: make(chan struct{}, 2), repairDone: make(chan struct{}),
		idleRepairWake: make(chan struct{}, 1)}
	if s.peer == nil {
		s.peer = peerUID
	}
	if s.opts.FirstHold <= 0 {
		s.opts.FirstHold = defaultFirstHold
	}
	if s.opts.LastHold <= 0 {
		s.opts.LastHold = defaultLastHold
	}
	ln, err := s.listen()
	if err != nil {
		repairErr := repairUnownedSystemDNSContext(connCtx, opts.DNS)
		if connCtx.Err() == nil {
			logDNSRepairError(repairErr)
		}
		return err
	}
	s.setSessionStopHook()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.runDNSRepairLoop(connCtx)
	}()
	go func() {
		<-connCtx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if connCtx.Err() != nil {
				break
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			cancel()
			wg.Wait()
			s.shutdown()
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handle(connCtx, conn.(*net.UnixConn))
		}()
	}
	cancel()
	wg.Wait()
	s.shutdown()
	return nil
}

func prepareSystemDNS(opts *ServeOptions) {
	if opts.DNS == nil {
		opts.DNS = sysdns.NewDefault()
	}
	if session, ok := opts.Session.(interface{ SetLANDNSServers(func() []netip.AddrPort) }); ok {
		session.SetLANDNSServers(opts.DNS.Servers)
	}
}

func repairSystemDNS(dns SystemDNS) error {
	err := repairUnownedSystemDNSContext(context.Background(), dns)
	logDNSRepairError(err)
	return err
}

func (s *server) daemonContext() context.Context {
	if s.serverCtx != nil {
		return s.serverCtx
	}
	return context.Background()
}

func tryAcquireDNSOwner(dns SystemDNS) (func(), error) {
	if owner, ok := dns.(interface{ TryAcquireOwner() (func(), error) }); ok {
		return owner.TryAcquireOwner()
	}
	return func() {}, nil
}

func repairUnownedSystemDNSContext(ctx context.Context, dns SystemDNS) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	release, err := tryAcquireDNSOwner(dns)
	if err != nil {
		return err
	}
	defer release()
	return repairSystemDNSContext(ctx, dns)
}

func repairSystemDNSContext(ctx context.Context, dns SystemDNS) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if contextual, ok := dns.(interface{ RepairContext(context.Context) error }); ok {
		return contextual.RepairContext(ctx)
	}
	return dns.Repair()
}

func retryableDNSRepair(err error) bool {
	return err != nil && !errors.Is(err, sysdns.ErrDamagedArmedFile)
}

func logDNSRepairError(err error) {
	if err != nil && !errors.Is(err, sysdns.ErrNoNetworkServices) && !errors.Is(err, sysdns.ErrNetworkServicesPending) &&
		!errors.Is(err, sysdns.ErrDNSOwned) && !errors.Is(err, sysdns.ErrTUNProtected) {
		fmt.Fprintln(os.Stderr, "Pipe Helper: could not repair system DNS:", err)
	}
}

func (s *server) repairDNSOnStartup(ctx context.Context) {
	err := repairUnownedSystemDNSContext(ctx, s.opts.DNS)
	if ctx.Err() == nil {
		logDNSRepairError(err)
		if retryableDNSRepair(err) {
			s.scheduleIdleDNSRepair()
		}
	}
	close(s.repairDone)
}

func (s *server) runDNSRepairLoop(ctx context.Context) {
	s.repairDNSOnStartup(ctx)

	delays := s.opts.RepairRetrySchedule
	if len(delays) == 0 {
		delays = []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}
	}
	suspended := false
	for {
		s.startMu.Lock()
		pending, next := s.idleRepairPending, s.idleRepairNext
		s.startMu.Unlock()
		if !pending || suspended {
			select {
			case <-ctx.Done():
				return
			case <-s.idleRepairWake:
			}
			if !pending {
				suspended = false
				continue
			}
		} else {
			delay := delays[next]
			if delay <= 0 {
				delay = 15 * time.Second
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-s.idleRepairWake:
				timer.Stop()
				continue
			case <-timer.C:
			}
		}
		s.ctl.Lock()
		if ctx.Err() != nil || s.closing {
			s.ctl.Unlock()
			return
		}
		owned := s.dnsOwnerRelease != nil || s.dnsTUN.Load() || sessionActive(s.opts.Session.Status())
		// Admission is atomic with registering a start, which can interrupt
		// the repair while ctl still protects DNS from session mutations.
		s.startMu.Lock()
		if !s.idleRepairPending || owned || len(s.pendingStarts) != 0 {
			suspended = s.idleRepairPending
			s.startMu.Unlock()
			s.ctl.Unlock()
			continue
		}
		repairCtx, repairCancel := context.WithCancel(ctx)
		s.idleRepairCancel = repairCancel
		s.startMu.Unlock()

		err := repairUnownedSystemDNSContext(repairCtx, s.opts.DNS)
		s.startMu.Lock()
		s.idleRepairCancel = nil
		suspended = errors.Is(err, context.Canceled) && repairCtx.Err() == context.Canceled
		retry := retryableDNSRepair(err)
		if !suspended {
			if retry {
				s.idleRepairNext = min(s.idleRepairNext+1, len(delays)-1)
			} else {
				s.idleRepairPending = false
				if err == nil {
					s.dnsTouched.Store(false)
				}
			}
		}
		s.startMu.Unlock()
		repairCancel()
		s.ctl.Unlock()
		if ctx.Err() != nil {
			return
		}
		if !suspended {
			logDNSRepairError(err)
		}
	}
}

func (s *server) waitForDNSRepair(ctx context.Context) {
	if s.repairDone != nil {
		select {
		case <-s.repairDone:
		case <-ctx.Done():
		}
	}
}

// lockMutation admits a live request after repair and returns with ctl held.
func (s *server) lockMutation(ctx context.Context) bool {
	s.waitForDNSRepair(ctx)
	if ctx.Err() != nil {
		return false
	}
	s.ctl.Lock()
	if ctx.Err() != nil || s.closing {
		s.ctl.Unlock()
		return false
	}
	return true
}

func sessionActive(status clientctl.Status) bool {
	return status.Guarded || status.State == clientctl.StateOn || status.State == clientctl.StateConnecting
}

func (s *server) sessionStopped() {
	s.waitForDNSRepair(context.Background())
	s.ctl.Lock()
	defer s.ctl.Unlock()
	if s.closing {
		return
	}
	// A start may have taken the lock first: only a session that is still down
	// gives up its lease and the system DNS.
	if sessionActive(s.opts.Session.Status()) {
		return
	}
	s.disarmLease()
	_ = s.cleanupDNSContext(s.daemonContext())
}

func (s *server) setSessionStopHook() {
	if session, ok := s.opts.Session.(interface{ SetOnStopped(func()) }); ok {
		session.SetOnStopped(func() { go s.sessionStopped() })
	}
}

func (s *server) listen() (net.Listener, error) {
	path := s.opts.Socket
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Close must leave pathname cleanup to removeOwnSocket.
	ln.SetUnlinkOnClose(false)
	info, err := os.Lstat(path)
	if err != nil {
		ln.Close()
		return nil, err
	}
	if info.Mode()&os.ModeSocket == 0 {
		ln.Close()
		return nil, fmt.Errorf("%s exists and is not a socket", path)
	}
	s.socketInfo = info
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		s.removeOwnSocket()
		return nil, err
	}
	if err := chownSocket(path, s.opts.OwnerUID, -1); err != nil {
		ln.Close()
		s.removeOwnSocket()
		return nil, err
	}
	return ln, nil
}

func (s *server) removeOwnSocket() {
	if s.socketInfo == nil {
		return
	}
	if current, err := os.Lstat(s.opts.Socket); err == nil && os.SameFile(s.socketInfo, current) {
		_ = os.Remove(s.opts.Socket)
	}
}

func (s *server) shutdown() {
	s.waitForDNSRepair(context.Background())
	s.lmu.Lock()
	s.gen++
	if s.timer != nil {
		s.timer.Stop()
	}
	s.active = false
	s.lmu.Unlock()
	s.cancelPendingStarts()
	s.ctl.Lock()
	s.closing = true
	_ = s.stopSession()
	if s.dnsTUN.Load() || s.dnsTouched.Load() {
		timeout := s.opts.ShutdownCleanupTimeout
		if timeout <= 0 {
			timeout = defaultShutdownCleanupTimeout
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		_ = s.cleanupDNSContext(ctx)
		cancel()
	}
	s.removeOwnSocket()
	s.releaseDNSOwner()
	s.ctl.Unlock()
}

func reply(conn net.Conn, res any, errText string) {
	var r Response
	if errText != "" {
		r.Error = errText
	} else {
		data, err := json.Marshal(res)
		if err != nil {
			r.Error = "Pipe Helper couldn't answer."
		} else {
			r.Result = data
		}
	}
	line, _ := json.Marshal(r)
	conn.SetWriteDeadline(time.Now().Add(requestTimeout))
	conn.Write(append(line, '\n'))
}

// readLine reads one request line of at most maxRequestLine bytes.
func readLine(conn net.Conn) ([]byte, error) {
	lr := &io.LimitedReader{R: conn, N: maxRequestLine + 1}
	line, err := bufio.NewReaderSize(lr, 4096).ReadBytes('\n')
	if len(line) > maxRequestLine {
		return nil, errors.New("That request is too large.")
	}
	if err != nil {
		return nil, errors.New("Pipe Helper couldn't read the request.")
	}
	return line, nil
}

func (s *server) handle(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	uid, err := s.peer(conn)
	if err != nil || (uid != s.opts.OwnerUID && uid != 0) {
		reply(conn, nil, msgOtherUser)
		// Let the client's request arrive so closing doesn't reset the answer.
		conn.SetReadDeadline(time.Now().Add(time.Second))
		io.Copy(io.Discard, io.LimitReader(conn, maxRequestLine))
		return
	}
	conn.SetReadDeadline(time.Now().Add(requestTimeout))
	line, err := readLine(conn)
	if err != nil {
		reply(conn, nil, err.Error())
		return
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		reply(conn, nil, "That request isn't valid.")
		return
	}
	if req.Method == "updateStream" {
		s.serveUpdateStream(ctx, conn, req.Params)
		return
	}
	conn.SetReadDeadline(time.Time{})
	if req.Method == "hold" {
		s.hold(ctx, conn)
		return
	}
	switch req.Method {
	case "testProfile", "testRoutes", "start", "apply", "stop", "setMode", "setTier":
		// Each connection carries one request. A read observes client cancellation
		// while the request runs. The deferred Close also releases the read on success.
		reqCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			var buf [1]byte
			_, _ = conn.Read(buf[:])
			cancel()
		}()
		ctx = reqCtx
	}
	res, errText := s.dispatch(ctx, req)
	reply(conn, res, errText)
}

func (s *server) dispatch(ctx context.Context, req Request) (any, string) {
	ses := s.opts.Session
	switch req.Method {
	case "hello":
		return map[string]any{"version": s.opts.Version, "protocol": ProtocolVersion}, ""
	case "status":
		return ses.Status(), ""
	case "logs":
		var p struct {
			After uint64 `json:"after"`
			Limit int    `json:"limit"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &p) != nil {
			return nil, "That request isn't valid."
		}
		if p.Limit <= 0 || p.Limit > logring.DefaultCapacity {
			p.Limit = 200
		}
		entries, next := []logring.Entry{}, p.After
		if s.opts.Logs != nil {
			entries, next = s.opts.Logs.Since(p.After, p.Limit)
		}
		return map[string]any{"entries": entries, "next": next}, ""
	case "testRoutes":
		tctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		routes := ses.TestRoutes(tctx)
		if routes == nil {
			routes = map[string]clientctl.RouteLatency{}
		}
		return map[string]any{"routes": routes}, ""
	case "testProfile":
		return s.testProfile(ctx, req.Params)
	case "start", "apply":
		var p SessionOptions
		if json.Unmarshal(req.Params, &p) != nil {
			return nil, "That request isn't valid."
		}
		opts, err := DecodeOptions(p)
		if err != nil {
			return nil, err.Error()
		}
		if req.Method == "start" {
			if ctx.Err() != nil {
				return nil, msgRequestCanceled
			}
			startCtx, startCancel := context.WithCancel(ctx)
			id := s.registerPendingStart(startCancel)
			defer s.finishPendingStart(id, startCancel)
			s.waitForDNSRepair(startCtx)
			if startCtx.Err() != nil {
				return nil, msgRequestCanceled
			}
			s.ctl.Lock()
			if startCtx.Err() != nil || s.closing {
				s.ctl.Unlock()
				return nil, msgRequestCanceled
			}
			ctx = startCtx
		} else if !s.lockMutation(ctx) {
			return nil, msgRequestCanceled
		}
		defer s.ctl.Unlock()
		if req.Method == "start" {
			if s.dnsOwnerRelease == nil {
				if owner, ok := s.opts.DNS.(interface {
					AcquireOwner(context.Context) (func(), error)
				}); ok {
					release, err := owner.AcquireOwner(ctx)
					if err != nil {
						return nil, fmt.Sprintf("Could not acquire system DNS ownership: %v", err)
					}
					s.dnsOwnerRelease = release
				}
			}
			if err = ctx.Err(); err == nil {
				err = s.startSession(ctx, opts)
			}
		} else {
			epoch := s.currentDNSEpoch()
			ready := func() error { return s.applyDNSForEpoch(epoch) }
			if session, ok := ses.(interface {
				ApplyWithReady(clientctl.Options, func() error) error
			}); ok {
				err = session.ApplyWithReady(opts, ready)
			} else {
				err = ses.Apply(opts)
				if err == nil && ses.Status().State == clientctl.StateOn {
					err = ready()
				}
			}
		}
		var de *dnsError
		hasDNSErr := errors.As(err, &de)
		status := ses.Status()
		// A failed DNS update on an unchanged session still leaves TUN active.
		if sessionActive(status) {
			s.armLease()
		} else {
			s.disarmLease()
			if hasDNSErr {
				_ = s.stopSession()
			}
			_ = s.cleanupDNSContext(s.daemonContext())
		}
		if hasDNSErr {
			return nil, fmt.Sprintf("Could not set system DNS: %v", de.err)
		}
		if err != nil {
			return nil, err.Error()
		}
		if status.State != clientctl.StateOn {
			return nil, "The client session is not running."
		}
		return status, ""
	case "stop":
		if ctx.Err() != nil {
			return nil, msgRequestCanceled
		}
		s.cancelPendingStarts()
		if !s.lockMutation(ctx) {
			return nil, msgRequestCanceled
		}
		defer s.ctl.Unlock()
		s.disarmLease()
		stopErr := s.stopSession()
		// Cleanup can release DNS ownership even when it returns an error.
		ownsOrTouchedDNS := s.dnsTUN.Load() || s.dnsTouched.Load() || s.dnsOwnerRelease != nil
		dnsErr := s.cleanupDNSContext(s.daemonContext())
		if stopErr != nil {
			return nil, stopErr.Error()
		}
		if dnsErr == nil || errors.Is(dnsErr, sysdns.ErrNetworkServicesPending) {
			return ses.Status(), ""
		}
		if errors.Is(dnsErr, sysdns.ErrDNSOwned) && !ownsOrTouchedDNS {
			if status := ses.Status(); !sessionActive(status) {
				return status, ""
			}
		}
		return nil, fmt.Sprintf("Could not restore system DNS: %v", dnsErr)
	case "setMode":
		var p struct {
			Mode string `json:"mode"`
		}
		if json.Unmarshal(req.Params, &p) != nil || !config.ValidMode(p.Mode) {
			return nil, "Routing mode must be Smart, Global or Direct."
		}
		if !s.lockMutation(ctx) {
			return nil, msgRequestCanceled
		}
		defer s.ctl.Unlock()
		modeErr := ses.SetMode(p.Mode)
		status := ses.Status()
		if status.Guarded {
			s.armLease()
		} else if !sessionActive(status) {
			s.disarmLease()
			_ = s.cleanupDNSContext(s.daemonContext())
		}
		if modeErr != nil {
			return nil, modeErr.Error()
		}
		return status, ""
	case "setTier":
		var p struct {
			Tier string `json:"tier"`
		}
		if json.Unmarshal(req.Params, &p) != nil || !validTier(p.Tier) {
			return nil, "That route isn't available."
		}
		if !s.lockMutation(ctx) {
			return nil, msgRequestCanceled
		}
		defer s.ctl.Unlock()
		if err := ses.SetTier(p.Tier); err != nil {
			return nil, err.Error()
		}
		return ses.Status(), ""
	}
	return nil, "Pipe Helper doesn't know that request."
}

// startSession binds foreground DNS to startup while leaving retained readiness
// tied to the DNS epoch.
func (s *server) startSession(startCtx context.Context, opts clientctl.Options) error {
	epoch := s.refreshDNSEpochContext()
	ses := s.opts.Session
	session, ok := ses.(interface {
		StartWithReadyContext(context.Context, clientctl.Options, func() error) error
	})
	if !ok {
		return ses.StartWithReady(opts, func() error { return s.applyDNSForEpoch(epoch) })
	}
	var inStartup atomic.Bool
	inStartup.Store(true)
	err := session.StartWithReadyContext(startCtx, opts, func() error {
		if inStartup.Load() {
			return s.applyDNSForEpochWithCancel(startCtx, epoch)
		}
		return s.applyDNSForEpoch(epoch)
	})
	inStartup.Store(false)
	return err
}

func (s *server) registerPendingStart(cancel context.CancelFunc) uint64 {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	s.nextStartID++
	if s.pendingStarts == nil {
		s.pendingStarts = make(map[uint64]context.CancelFunc)
	}
	s.pendingStarts[s.nextStartID] = cancel
	if s.idleRepairCancel != nil {
		s.idleRepairCancel()
	}
	return s.nextStartID
}

func (s *server) finishPendingStart(id uint64, cancel context.CancelFunc) {
	s.startMu.Lock()
	delete(s.pendingStarts, id)
	s.startMu.Unlock()
	cancel()
	// A suspended repair can now recheck startup and DNS ownership.
	s.wakeIdleDNSRepair()
}

func (s *server) wakeIdleDNSRepair() {
	select {
	case s.idleRepairWake <- struct{}{}:
	default:
	}
}

func (s *server) scheduleIdleDNSRepair() {
	s.startMu.Lock()
	s.idleRepairPending = true
	s.idleRepairNext = 0
	s.startMu.Unlock()
	s.wakeIdleDNSRepair()
}

func (s *server) clearIdleDNSRepair() {
	s.startMu.Lock()
	pending := s.idleRepairPending
	s.idleRepairPending = false
	s.startMu.Unlock()
	if pending {
		s.wakeIdleDNSRepair()
	}
}

func (s *server) hasPendingStart() bool {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	return len(s.pendingStarts) != 0
}

func (s *server) drainPendingStarts() map[uint64]context.CancelFunc {
	s.startMu.Lock()
	starts := s.pendingStarts
	s.pendingStarts = nil
	s.startMu.Unlock()
	return starts
}

func (s *server) cancelPendingStarts() {
	for _, cancel := range s.drainPendingStarts() {
		cancel()
	}
}

func (s *server) currentDNSEpoch() uint64 {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	if s.dnsEpochCtx == nil {
		s.dnsEpochCtx, s.dnsEpochCancel = context.WithCancel(s.daemonContext())
	}
	return s.dnsEpoch
}

// refreshDNSEpochContext cancels setters already in flight and keeps retained
// callbacks usable if the controller needs one for guarded recovery.
func (s *server) refreshDNSEpochContext() uint64 {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	s.refreshDNSEpochContextLocked()
	return s.dnsEpoch
}

func (s *server) refreshDNSEpochContextLocked() {
	if s.dnsEpochCancel != nil {
		s.dnsEpochCancel()
	}
	s.dnsEpochCtx, s.dnsEpochCancel = context.WithCancel(s.daemonContext())
}

func (s *server) advanceDNSEpoch() uint64 {
	s.dnsMu.Lock()
	s.dnsEpoch++
	epoch := s.dnsEpoch
	cancel := s.dnsEpochCancel
	s.dnsEpochCtx, s.dnsEpochCancel = context.WithCancel(s.daemonContext())
	s.dnsMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return epoch
}

func (s *server) applyDNSForEpoch(epoch uint64) error {
	return s.applyDNSForEpochWithCancel(context.Background(), epoch)
}

func (s *server) applyDNSForEpochWithCancel(fgCtx context.Context, epoch uint64) error {
	s.dnsMu.Lock()
	epochCtx := s.dnsEpochCtx
	if fgCtx.Err() != nil || epoch != s.dnsEpoch || epochCtx == nil || epochCtx.Err() != nil {
		s.dnsMu.Unlock()
		return &dnsError{err: context.Canceled}
	}
	owned := s.dnsTUN.Load()
	s.dnsTouched.Store(true)
	ctx := epochCtx
	if fgCtx.Done() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(fgCtx)
		stop := context.AfterFunc(epochCtx, cancel)
		defer cancel()
		defer stop()
	}
	s.dnsSets.Add(1)
	s.dnsMu.Unlock()
	defer s.dnsSets.Done()

	if fgCtx.Err() != nil || epochCtx.Err() != nil {
		return &dnsError{err: context.Canceled}
	}
	if !owned {
		// Discard a stale snapshot only after checking the live resolver.
		if err := repairSystemDNSContext(ctx, s.opts.DNS); err != nil && !errors.Is(err, sysdns.ErrNetworkServicesPending) {
			return &dnsError{err: err}
		}
		if fgCtx.Err() != nil || epochCtx.Err() != nil {
			return &dnsError{err: context.Canceled}
		}
	}
	const selfDNSChangeWindow = 3 * time.Second
	suppressor, suppresses := s.opts.Session.(interface{ SuppressSelfDNSChange(time.Duration) })
	if suppresses {
		suppressor.SuppressSelfDNSChange(selfDNSChangeWindow)
	}
	var err error
	if dns, ok := s.opts.DNS.(contextSystemDNS); ok {
		err = dns.SetContext(ctx)
	} else {
		err = s.opts.DNS.Set()
	}
	if err != nil {
		return &dnsError{err: err}
	}
	if suppresses {
		suppressor.SuppressSelfDNSChange(selfDNSChangeWindow)
	}

	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	if fgCtx.Err() != nil || epoch != s.dnsEpoch || epochCtx.Err() != nil {
		return &dnsError{err: context.Canceled}
	}
	s.dnsTUN.Store(true)
	s.clearIdleDNSRepair()
	return nil
}

func (s *server) stopSession() error {
	// The controller can be waiting for a readiness callback.
	s.advanceDNSEpoch()
	return s.opts.Session.Stop()
}

func (s *server) releaseDNSOwner() {
	if release := s.dnsOwnerRelease; release != nil {
		s.dnsOwnerRelease = nil
		release()
	}
}

func (s *server) interruptedDNSCleanup(err error) bool {
	return err != nil && !s.closing && s.daemonContext().Err() != nil
}

func (s *server) restoreDNSContext(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		if dns, ok := s.opts.DNS.(interface{ RestoreContext(context.Context) error }); ok {
			err = dns.RestoreContext(ctx)
		} else {
			err = s.opts.DNS.Restore()
		}
	}
	if !s.interruptedDNSCleanup(err) && !errors.Is(err, sysdns.ErrTUNProtected) {
		s.dnsTUN.Store(false)
	}
	return err
}

func (s *server) cleanupDNSContext(ctx context.Context) error {
	// Lifecycle calls hold ctl, so the new epoch cannot admit a setter
	// while the canceled setters drain and DNS ownership is released.
	s.advanceDNSEpoch()
	s.dnsSets.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	var err error
	if s.dnsOwnerRelease == nil {
		var release func()
		release, err = tryAcquireDNSOwner(s.opts.DNS)
		if err == nil {
			defer release()
		}
	}
	if err == nil {
		if s.dnsTUN.Load() {
			err = s.restoreDNSContext(ctx)
		} else {
			err = repairSystemDNSContext(ctx, s.opts.DNS)
		}
	}
	if s.interruptedDNSCleanup(err) {
		return err
	}
	if err == nil {
		s.dnsTouched.Store(false)
		s.clearIdleDNSRepair()
	}
	if !s.closing && s.daemonContext().Err() == nil {
		if retryableDNSRepair(err) {
			s.scheduleIdleDNSRepair()
		}
		if !errors.Is(err, sysdns.ErrTUNProtected) {
			s.releaseDNSOwner()
		}
	}
	return err
}

// HoldSession renews the lease for a session observed through Status, including
// an active session whose Start reply went missing or whose GUI restarted.
func (r *Remote) HoldSession() { r.startHold() }

// hold keeps the lease alive for as long as the connection stays open.
func (s *server) hold(ctx context.Context, conn *net.UnixConn) {
	s.lmu.Lock()
	s.holds++
	s.gen++
	if s.timer != nil {
		s.timer.Stop()
	}
	s.lmu.Unlock()
	reply(conn, struct{}{}, "")

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()
	buf := make([]byte, 512)
	for {
		if _, err := conn.Read(buf); err != nil {
			break
		}
	}
	close(done)

	s.lmu.Lock()
	s.holds--
	if s.holds == 0 && s.active && ctx.Err() == nil {
		s.schedule(s.opts.LastHold)
	}
	s.lmu.Unlock()
}

// armLease starts the first-hold countdown unless a hold is already open.
func (s *server) armLease() {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	wasActive := s.active
	s.active = true
	if !wasActive && s.holds == 0 {
		s.schedule(s.opts.FirstHold)
	}
}

func (s *server) disarmLease() {
	s.lmu.Lock()
	defer s.lmu.Unlock()
	s.active = false
	s.gen++
	if s.timer != nil {
		s.timer.Stop()
	}
}

// schedule must be called with lmu held. A newer schedule or a hold
// invalidates the older timer through gen.
func (s *server) schedule(d time.Duration) {
	s.gen++
	gen := s.gen
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(d, func() { s.expire(gen) })
}

func (s *server) expire(gen uint64) {
	s.lmu.Lock()
	if gen != s.gen || s.holds > 0 || !s.active {
		s.lmu.Unlock()
		return
	}
	s.dnsMu.Lock()
	epochCtx := s.dnsEpochCtx
	s.dnsMu.Unlock()
	starts := s.drainPendingStarts()
	s.lmu.Unlock()

	for _, cancel := range starts {
		cancel()
	}
	// An apply can hold ctl waiting for DNS. A newer start has its own
	// refreshed context and should not be interrupted by this expiry.
	s.dnsMu.Lock()
	if s.dnsEpochCtx == epochCtx {
		s.refreshDNSEpochContextLocked()
	}
	s.dnsMu.Unlock()
	s.ctl.Lock()
	defer s.ctl.Unlock()
	s.lmu.Lock()
	if gen != s.gen || s.holds > 0 || !s.active {
		s.lmu.Unlock()
		return
	}
	s.active = false
	s.lmu.Unlock()
	_ = s.stopSession()
	_ = s.cleanupDNSContext(s.daemonContext())
}

// SPDX-License-Identifier: GPL-3.0-or-later

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pipe/internal/clientctl"
	"pipe/internal/sysdns"
)

type dnsSuppressionSession struct {
	*fakeSession
	suppress func(time.Duration)
}

func (s *dnsSuppressionSession) SuppressSelfDNSChange(d time.Duration) { s.suppress(d) }

func TestHelperSuppressesSelfDNSChangesAroundSet(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setErr error
		want   []string
	}{
		{"success", nil, []string{"suppress", "set", "suppress"}},
		{"failure", errors.New("DNS update failed"), []string{"suppress", "set"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			ses := &dnsSuppressionSession{fakeSession: &fakeSession{}, suppress: func(d time.Duration) {
				if d != 3*time.Second {
					t.Errorf("suppression duration = %s, want 3s", d)
				}
				calls = append(calls, "suppress")
			}}
			dns := &fakeSystemDNS{onSet: func() error {
				calls = append(calls, "set")
				return tc.setErr
			}}
			s := &server{opts: ServeOptions{Session: ses, DNS: dns}}
			s.dnsTUN.Store(true)
			if err := s.applyDNSForEpoch(s.currentDNSEpoch()); !errors.Is(err, tc.setErr) || !slices.Equal(calls, tc.want) {
				t.Fatalf("DNS result = %v, calls = %v, want %v and %v", err, calls, tc.setErr, tc.want)
			}
		})
	}
}

func TestHelperShutdownRemovesOnlyItsSocket(t *testing.T) {
	for _, test := range []struct {
		name    string
		replace bool
	}{
		{"original socket", false},
		{"replacement socket", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "ph")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			path := filepath.Join(dir, "helper.sock")
			s := &server{opts: ServeOptions{
				Socket: path, OwnerUID: os.Getuid(), Session: &fakeSession{}, DNS: &fakeSystemDNS{},
			}}
			ln, err := s.listen()
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			var replacementInfo os.FileInfo
			if test.replace {
				// Keep the original inode allocated while binding the new socket.
				if err := os.Rename(path, filepath.Join(dir, "old.sock")); err != nil {
					t.Fatal(err)
				}
				replacement, err := net.Listen("unix", path)
				if err != nil {
					t.Fatal(err)
				}
				defer replacement.Close()
				replacementInfo, err = os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
			}

			// Serve closes the listener before stopping the session.
			if err := ln.Close(); err != nil {
				t.Fatal(err)
			}
			s.shutdown()
			current, err := os.Lstat(path)
			if test.replace {
				if err != nil || !os.SameFile(replacementInfo, current) {
					t.Fatalf("old helper shutdown displaced the replacement socket: %v", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("helper shutdown left its socket behind: %v", err)
			}
		})
	}
}

func TestHelperShutdownCancelsInitialDNSRepair(t *testing.T) {
	armedPath := seedArmedWiFiDNS(t)
	dir, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	reads := make(chan struct{}, 2)
	releaseRead := make(chan struct{})
	defer close(releaseRead)
	dns := sysdns.Networksetup{RunContext: func(ctx context.Context, _ string, _ ...string) (string, error) {
		reads <- struct{}{}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-releaseRead:
			return "", errors.New("fixture released")
		}
	}}
	stopped := make(chan struct{})
	session := &retainedReadySession{fakeSession: &fakeSession{}, beforeStop: func() { close(stopped) }}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Socket: filepath.Join(dir, "helper.sock"), OwnerUID: os.Getuid(),
			Session: session, DNS: sysdns.New(dns, armedPath), ShutdownCleanupTimeout: 20 * time.Millisecond})
	}()
	awaitHelperResult(t, reads, "boot repair to read the network inventory")
	cancel()
	if err := awaitHelperResult(t, done, "shutdown to cancel boot repair"); err != nil {
		t.Fatal(err)
	}
	awaitHelperResult(t, stopped, "shutdown to stop the session")
	select {
	case <-reads:
		t.Fatal("shutdown started a second DNS cleanup without any session DNS writes")
	default:
	}
	if data, err := os.ReadFile(armedPath); err != nil || !strings.Contains(string(data), "8.8.8.8") {
		t.Fatalf("interrupted boot repair lost dns.armed: %s, %v", data, err)
	}
}

func TestHelperShutdownCancelsStopAndBoundsFinalRestore(t *testing.T) {
	dir, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "helper.sock")
	armedPath := filepath.Join(dir, "dns.armed")
	network := &networkDNSFixture{services: helperNetworkHeader + "Wi-Fi\nEthernet\n", resolvers: map[string]string{
		"Wi-Fi": "8.8.8.8", "Ethernet": "1.1.1.1",
	}}
	cliDNS := sysdns.New(sysdns.Networksetup{RunContext: network.run}, armedPath)
	const cleanupTimeout = 300 * time.Millisecond
	stopEntered, stopInterrupted := make(chan struct{}, 1), make(chan struct{}, 1)
	releaseCommands := make(chan struct{})
	defer close(releaseCommands)
	type finalAttempt struct {
		remaining time.Duration
		ownerErr  error
	}
	finalEntered := make(chan finalAttempt, 2)
	backend := sysdns.Networksetup{RunContext: func(ctx context.Context, name string, args ...string) (string, error) {
		deadline, bounded := ctx.Deadline()
		if name == "/usr/sbin/networksetup" && bounded && args[0] == "-getdnsservers" {
			t.Error("shutdown lost committed DNS ownership and used conditional repair")
		}
		if name != "/usr/sbin/networksetup" || args[0] != "-setdnsservers" || args[1] != "Ethernet" || args[2] == sysdns.TUNDNSAddress {
			return network.run(ctx, name, args...)
		}
		if bounded {
			release, err := cliDNS.TryAcquireOwner()
			if release != nil {
				release()
			}
			finalEntered <- finalAttempt{time.Until(deadline), err}
		} else {
			stopEntered <- struct{}{}
		}
		select {
		case <-ctx.Done():
			if !bounded {
				stopInterrupted <- struct{}{}
			}
			return "", ctx.Err()
		case <-releaseCommands:
			return "", errors.New("fixture released")
		}
	}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Socket: socket, OwnerUID: os.Getuid(), Session: &fakeSession{},
			DNS: sysdns.New(backend, armedPath), FirstHold: time.Hour, ShutdownCleanupTimeout: cleanupTimeout})
	}()
	waitFor(t, "Helper listener", func() bool {
		info, err := os.Stat(socket)
		return err == nil && info.Mode()&os.ModeSocket != 0
	})
	if response := call(t, socket, "start", helperStartRequest(t).Params); response.Error != "" {
		t.Fatal(response.Error)
	}
	stopConn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer stopConn.Close()
	if err := json.NewEncoder(stopConn).Encode(Request{Method: "stop"}); err != nil {
		t.Fatal(err)
	}
	awaitHelperResult(t, stopEntered, "Stop to begin restoring Ethernet")
	cancel()
	select {
	case <-stopInterrupted:
	case <-time.After(time.Second):
		t.Fatal("daemon cancellation did not interrupt Stop's restore")
	}
	final := awaitHelperResult(t, finalEntered, "shutdown's final restore")
	if final.remaining <= 0 || final.remaining > cleanupTimeout || !errors.Is(final.ownerErr, sysdns.ErrDNSOwned) {
		t.Fatalf("final restore budget = %v, CLI lock result = %v", final.remaining, final.ownerErr)
	}
	if err := awaitHelperResult(t, done, "bounded shutdown to finish"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-finalEntered:
		t.Fatal("shutdown ran more than one final restore")
	default:
	}
	data, err := os.ReadFile(armedPath)
	if err != nil || strings.Contains(string(data), "Wi-Fi") || !strings.Contains(string(data), "Ethernet") || !strings.Contains(string(data), "1.1.1.1") {
		t.Fatalf("shutdown snapshot = %s, %v, want only unfinished Ethernet", data, err)
	}
	if network.resolver("Wi-Fi") != "8.8.8.8" || network.resolver("Ethernet") != sysdns.TUNDNSAddress {
		t.Fatalf("shutdown DNS = Wi-Fi %s, Ethernet %s", network.resolver("Wi-Fi"), network.resolver("Ethernet"))
	}
	release, err := cliDNS.TryAcquireOwner()
	if err != nil {
		t.Fatalf("shutdown retained DNS ownership: %v", err)
	}
	release()
}

func TestHelperShutdownCancelsActiveApply(t *testing.T) {
	dir, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "helper.sock")
	armedPath := filepath.Join(dir, "dns.armed")
	network := &networkDNSFixture{services: helperNetworkHeader + "Wi-Fi\n", resolvers: map[string]string{"Wi-Fi": "8.8.8.8"}}
	cliDNS := sysdns.New(sysdns.Networksetup{RunContext: network.run}, armedPath)
	applyEntered := make(chan struct{}, 1)
	applyCanceled := make(chan error, 1)
	releaseApply := make(chan struct{})
	defer close(releaseApply)
	cleanupBudget := make(chan time.Duration, 1)
	backend := sysdns.Networksetup{RunContext: func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "/usr/sbin/networksetup" && args[0] == "-setdnsservers" {
			switch {
			case args[2] == sysdns.TUNDNSAddress && network.resolver("Wi-Fi") == sysdns.TUNDNSAddress:
				applyEntered <- struct{}{}
				select {
				case <-ctx.Done():
					applyCanceled <- ctx.Err()
					return "", ctx.Err()
				case <-releaseApply:
					return "", errors.New("fixture released")
				}
			case args[2] == "8.8.8.8":
				deadline, _ := ctx.Deadline()
				cleanupBudget <- time.Until(deadline)
			}
		}
		return network.run(ctx, name, args...)
	}}
	const cleanupTimeout = 2 * time.Second
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Socket: socket, OwnerUID: os.Getuid(), Session: &fakeSession{},
			DNS: sysdns.New(backend, armedPath), FirstHold: time.Hour, ShutdownCleanupTimeout: cleanupTimeout})
	}()
	waitFor(t, "Helper listener", func() bool {
		info, err := os.Stat(socket)
		return err == nil && info.Mode()&os.ModeSocket != 0
	})
	req := helperStartRequest(t)
	if response := call(t, socket, "start", req.Params); response.Error != "" {
		t.Fatal(response.Error)
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req.Method = "apply"
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		t.Fatal(err)
	}
	awaitHelperResult(t, applyEntered, "active Apply to enter the native DNS setter")
	if release, err := cliDNS.TryAcquireOwner(); !errors.Is(err, sysdns.ErrDNSOwned) {
		if release != nil {
			release()
		}
		t.Fatalf("DNS ownership during active Apply = %v, want %v", err, sysdns.ErrDNSOwned)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(cleanupTimeout):
		t.Fatalf("active Apply delayed shutdown beyond %v", cleanupTimeout)
	}
	if err := awaitHelperResult(t, applyCanceled, "daemon cancellation to reach the Apply setter"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Apply setter returned %v, want canceled", err)
	}
	if budget := awaitHelperResult(t, cleanupBudget, "final shutdown restore to have its own deadline"); budget <= 0 || budget > cleanupTimeout {
		t.Fatalf("final restore budget = %v, want at most %v", budget, cleanupTimeout)
	}
	if got := network.resolver("Wi-Fi"); got != "8.8.8.8" {
		t.Fatalf("shutdown left Wi-Fi DNS at %s", got)
	}
	if _, err := os.Stat(armedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful shutdown retained dns.armed: %v", err)
	}
	release, err := cliDNS.TryAcquireOwner()
	if err != nil {
		t.Fatalf("shutdown retained DNS ownership: %v", err)
	}
	release()
}

type shutdownDNSFixture struct {
	*contextRepairDNSFixture
}

func (d *shutdownDNSFixture) RestoreContext(ctx context.Context) error {
	_ = d.call("restoreContext")
	return d.repairContext(ctx)
}

func TestHelperShutdownBoundsFinalDNSCleanup(t *testing.T) {
	for _, test := range []struct {
		name    string
		owned   bool
		timeout time.Duration
		elapsed time.Duration
		method  string
	}{
		{"owned with default timeout", true, 0, 5 * time.Second, "restoreContext"},
		{"touched with custom timeout", false, 200 * time.Millisecond, 200 * time.Millisecond, "repairContext"},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stopped := false
				session := &retainedReadySession{fakeSession: &fakeSession{}, beforeStop: func() { stopped = true }}
				started := time.Now()
				dns := &shutdownDNSFixture{&contextRepairDNSFixture{
					bootRepairDNSFixture: &bootRepairDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, repair: func() error { return nil }},
					repairContext: func(ctx context.Context) error {
						if !stopped {
							t.Error("DNS cleanup ran before the session stopped")
						}
						if deadline, ok := ctx.Deadline(); !ok || deadline.Sub(started) != test.elapsed {
							t.Fatalf("cleanup deadline = %v, want %v after shutdown began", deadline, test.elapsed)
						}
						<-ctx.Done()
						return ctx.Err()
					},
				}}
				s := &server{opts: ServeOptions{Session: session, DNS: dns, ShutdownCleanupTimeout: test.timeout}}
				s.dnsTUN.Store(test.owned)
				s.dnsTouched.Store(!test.owned)
				s.shutdown()
				if elapsed := time.Since(started); elapsed != test.elapsed {
					t.Fatalf("shutdown took %v, want %v", elapsed, test.elapsed)
				}
				if got := dns.recorded(); !slices.Equal(got, []string{test.method}) || s.dnsTUN.Load() {
					t.Fatalf("shutdown cleanup = %v, owns DNS = %t, want %s to expire", got, s.dnsTUN.Load(), test.method)
				}
			})
		})
	}
}

func TestHelperDaemonLockSerializesSocketHandoff(t *testing.T) {
	dir, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "helper.sock")
	start := func(version string, dns *fakeSystemDNS) (context.CancelFunc, <-chan struct{}) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		var serveErr error
		go func() {
			serveErr = Serve(ctx, ServeOptions{Socket: path, OwnerUID: os.Getuid(), Version: version,
				Session: &fakeSession{}, DNS: dns})
			close(done)
		}()
		t.Cleanup(func() {
			cancel()
			awaitHelperResult(t, done, "Helper "+version+" shutdown")
			if serveErr != nil {
				t.Errorf("Helper %s: %v", version, serveErr)
			}
		})
		return cancel, done
	}
	canDial := func() bool {
		conn, err := net.Dial("unix", path)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}
	restoring, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	stopOld, oldDone := start("1.2.3", &fakeSystemDNS{onRestore: func() {
		close(restoring)
		<-release
	}})
	waitFor(t, "old helper socket", canDial)
	if response := call(t, path, "start", helperStartRequest(t).Params); response.Error != "" {
		t.Fatalf("start old Helper session: %s", response.Error)
	}
	lockBefore, err := os.Stat(daemonLockPath(path))
	if err != nil {
		t.Fatal(err)
	}
	stopOld()
	awaitHelperResult(t, restoring, "old Helper to reach DNS restore")

	repairing := make(chan struct{})
	_, newDone := start("1.2.4", &fakeSystemDNS{onRepair: sync.OnceFunc(func() { close(repairing) })})
	select {
	case <-repairing:
		t.Fatal("replacement Helper reached DNS repair while the old Helper was restoring DNS")
	case <-newDone:
		t.Fatal("replacement Helper exited before the old Helper released the daemon lock")
	case <-time.After(75 * time.Millisecond):
	}
	if canDial() {
		t.Fatal("replacement socket accepted connections before the old Helper shut down")
	}
	resume()
	awaitHelperResult(t, oldDone, "old Helper to finish")
	awaitHelperResult(t, repairing, "replacement Helper to acquire the lock and reach DNS repair")
	if info := newRemote(path, "1.2.4", nil).Info(); info.State != StateOK {
		t.Fatalf("replacement Helper lost its socket after the old Helper exited: %+v", info)
	}
	lockAfter, err := os.Stat(daemonLockPath(path))
	if err != nil || !os.SameFile(lockBefore, lockAfter) {
		t.Fatalf("daemon lock inode changed across the socket handoff: %v", err)
	}
}

func TestHelperRepairsDNSWhenListenFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "helper.sock")
		if err := os.WriteFile(path, []byte("occupied"), 0600); err != nil {
			t.Fatal(err)
		}
		dns := &fakeSystemDNS{onRepair: func() {
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			lock, err := acquireFileLockCtx(ctx, daemonLockPath(path))
			if !errors.Is(err, context.DeadlineExceeded) {
				lock.Unlock()
				t.Errorf("lock acquisition during DNS repair returned %v, want deadline exceeded", err)
			}
		}}
		if err := Serve(t.Context(), ServeOptions{Socket: path, Session: &fakeSession{}, DNS: dns}); err == nil || err.Error() != path+" exists and is not a socket" {
			t.Fatalf("Serve returned %v, want the listen error", err)
		}
		if got := dns.recorded(); !slices.Equal(got, []string{"repair"}) {
			t.Fatalf("DNS calls = %v, want one repair", got)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != "occupied" {
			t.Fatalf("socket path contents = %q, %v, want the existing file", got, err)
		}
	})
}

func TestHelperListenFailureRepairUsesDaemonContext(t *testing.T) {
	armedPath := seedArmedWiFiDNS(t)
	socket := filepath.Join(t.TempDir(), "helper.sock")
	if err := os.WriteFile(socket, []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	releaseRead := make(chan struct{})
	defer close(releaseRead)
	backend := sysdns.Networksetup{RunContext: func(ctx context.Context, _ string, _ ...string) (string, error) {
		close(entered)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-releaseRead:
			return "", errors.New("fixture released")
		}
	}}
	dns := sysdns.New(backend, armedPath)
	cliDNS := sysdns.New(backend, armedPath)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Socket: socket, Session: &fakeSession{}, DNS: dns})
	}()
	awaitHelperResult(t, entered, "listen-failure repair to read the inventory")
	if release, err := cliDNS.TryAcquireOwner(); !errors.Is(err, sysdns.ErrDNSOwned) {
		if release != nil {
			release()
		}
		t.Fatalf("listen-failure repair did not own DNS: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || err.Error() != socket+" exists and is not a socket" {
			t.Fatalf("Serve returned %v, want the listen error", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listen-failure repair ignored daemon cancellation")
	}
	if data, err := os.ReadFile(armedPath); err != nil || !strings.Contains(string(data), "8.8.8.8") {
		t.Fatalf("interrupted repair lost dns.armed: %s, %v", data, err)
	}
	release, err := cliDNS.TryAcquireOwner()
	if err != nil {
		t.Fatalf("interrupted repair retained DNS ownership: %v", err)
	}
	release()
	lockCtx, stopWaiting := context.WithTimeout(t.Context(), time.Second)
	defer stopWaiting()
	lock, err := acquireFileLockCtx(lockCtx, daemonLockPath(socket))
	if err != nil {
		t.Fatalf("interrupted repair retained the daemon lock: %v", err)
	}
	lock.Unlock()
}

func TestHelperListensWhileDNSRepairBlocksMutation(t *testing.T) {
	repairing, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	dns := &fakeSystemDNS{onRepair: sync.OnceFunc(func() {
		close(repairing)
		<-release
	})}
	r := startServer(t, func(opts *ServeOptions) {
		opts.DNS = dns
		opts.FirstHold = time.Hour
	})
	awaitHelperResult(t, repairing, "Helper DNS repair to begin")
	remote := newRemote(r.sock, "1.2.3", nil)
	if info := remote.Info(); info.State != StateOK {
		t.Fatalf("Helper did not answer hello during DNS repair: %+v", info)
	}
	if status := remote.Status(); status.State != clientctl.StateOff {
		t.Fatalf("Helper did not answer status during DNS repair: %+v", status)
	}
	if resp := call(t, r.sock, "logs", nil); resp.Error != "" {
		t.Fatalf("Helper did not answer logs during DNS repair: %s", resp.Error)
	}
	conn, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(helperStartRequest(t)); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(75 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var firstByte [1]byte
	n, err := conn.Read(firstByte[:])
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || r.ses.Status().State != clientctl.StateOff {
		t.Fatalf("start proceeded during DNS repair: read %d bytes, error %v, status %+v", n, err, r.ses.Status())
	}

	resume()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil || resp.Error != "" || r.ses.Status().State != clientctl.StateOn {
		t.Fatalf("start failed after DNS repair: %+v, %v, status %+v", resp, err, r.ses.Status())
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"repair", "repair", "set"}) {
		t.Fatalf("DNS calls = %v, want repair before set", got)
	}
}

func TestHelperStopCancelsStartWaitingForInitialRepair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session := &fakeSession{}
		dns := &fakeSystemDNS{}
		s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}, repairDone: make(chan struct{})}
		finishRepair := sync.OnceFunc(func() { close(s.repairDone) })
		defer finishRepair()
		defer s.disarmLease()
		req := helperStartRequest(t)
		started := make(chan string, 1)
		go func() {
			_, message := s.dispatch(t.Context(), req)
			started <- message
		}()
		synctest.Wait()
		if !s.hasPendingStart() {
			t.Fatal("Start reached the repair barrier before registering")
		}

		type stopResult struct {
			status  any
			message string
		}
		stopped := make(chan stopResult, 1)
		go func() {
			status, message := s.dispatch(t.Context(), Request{Method: "stop"})
			stopped <- stopResult{status, message}
		}()
		synctest.Wait()
		select {
		case message := <-started:
			if message != msgRequestCanceled {
				t.Fatalf("queued Start returned %q, want request canceled", message)
			}
		default:
			t.Fatal("queued Start was still waiting after Stop reached the repair barrier")
		}
		select {
		case result := <-stopped:
			t.Fatalf("Stop returned before repair completed: %+v", result)
		default:
		}
		finishRepair()
		result := awaitHelperResult(t, stopped, "Stop to finish after repair")
		status, ok := result.status.(clientctl.Status)
		if result.message != "" || !ok || status.State != clientctl.StateOff || session.running() {
			t.Fatalf("Stop returned %+v, want StateOff", result)
		}
		if got := dns.recorded(); !slices.Equal(got, []string{"repair"}) {
			t.Fatalf("queued operations changed DNS: %v", got)
		}
	})
}

type bootRepairDNSFixture struct {
	*fakeSystemDNS
	repair func() error
}

func (d *bootRepairDNSFixture) Repair() error {
	_ = d.call("repair")
	return d.repair()
}

func TestHelperBootRepairRetriesWhileIdle(t *testing.T) {
	var attempts int
	recovered := make(chan struct{})
	dns := &bootRepairDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, repair: func() error {
		attempts++
		if attempts == 1 {
			return errors.Join(errors.New("inventory unavailable"), sysdns.ErrNoNetworkServices)
		}
		if attempts == 2 {
			close(recovered)
		}
		return nil
	}}
	r := startServer(t, func(opts *ServeOptions) {
		opts.DNS = dns
		opts.RepairRetrySchedule = []time.Duration{10 * time.Millisecond}
	})
	awaitHelperResult(t, recovered, "idle Helper to retry DNS repair")
	if info := newRemote(r.sock, "1.2.3", nil).Info(); info.State != StateOK {
		t.Fatalf("Helper did not answer after retrying DNS repair: %+v", info)
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"repair", "repair"}) {
		t.Fatalf("DNS repair attempts = %v, want initial repair and one retry", got)
	}
}

func TestHelperBootRepairYieldsToStartup(t *testing.T) {
	for _, state := range []string{"canceled start", "running session"} {
		t.Run(state, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				servicesReady := make(chan struct{})
				dns := &bootRepairDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, repair: func() error {
					select {
					case <-servicesReady:
						return nil
					default:
						return sysdns.ErrNoNetworkServices
					}
				}}
				s := &server{opts: ServeOptions{Session: &fakeSession{}, DNS: dns, FirstHold: time.Hour,
					RepairRetrySchedule: []time.Duration{time.Second, time.Hour}}, repairDone: make(chan struct{}),
					idleRepairWake: make(chan struct{}, 1)}
				defer s.disarmLease()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan struct{})
				go func() {
					s.runDNSRepairLoop(ctx)
					close(done)
				}()
				awaitHelperResult(t, s.repairDone, "first boot repair")

				want := []string{"repair"}
				if state == "canceled start" {
					// The caller withdrew a queued Start before its handler could
					// take ctl and remove the registration.
					_, cancelStart := context.WithCancel(ctx)
					id := s.registerPendingStart(cancelStart)
					cancelStart()
					synctest.Sleep(time.Second)
					select {
					case <-done:
						t.Fatal("repair exited while the canceled Start was still registered")
					default:
					}
					if got := dns.recorded(); !slices.Equal(got, want) {
						t.Fatalf("repair ran while a Start remained registered: %v", got)
					}
					close(servicesReady)
					s.finishPendingStart(id, cancelStart)
					synctest.Wait()
					want = append(want, "repair")
				} else {
					close(servicesReady)
					if _, message := s.dispatch(ctx, helperStartRequest(t)); message != "" {
						t.Fatalf("start queued behind boot repair retries: %s", message)
					}
					synctest.Sleep(2 * time.Second)
					want = append(want, "repair", "set")
				}
				select {
				case <-done:
					t.Fatal("idle repair worker exited before shutdown")
				default:
				}
				if got := dns.recorded(); !slices.Equal(got, want) {
					t.Fatalf("DNS calls with a %s = %v, want %v", state, got, want)
				}
				cancel()
				awaitHelperResult(t, done, "idle repair worker to stop")
			})
		})
	}
}

type contextRepairDNSFixture struct {
	*bootRepairDNSFixture
	repairContext func(context.Context) error
}

func (d *contextRepairDNSFixture) RepairContext(ctx context.Context) error {
	_ = d.call("repairContext")
	return d.repairContext(ctx)
}

func TestHelperStartInterruptsIdleRepair(t *testing.T) {
	for _, outcome := range []string{"commits", "fails"} {
		t.Run(outcome, func(t *testing.T) {
			entered, interrupted := make(chan struct{}), make(chan struct{})
			drain, drained := make(chan struct{}), make(chan struct{})
			finishDrain := sync.OnceFunc(func() { close(drain) })
			defer finishDrain()
			var attempts int
			dns := &contextRepairDNSFixture{
				bootRepairDNSFixture: &bootRepairDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, repair: func() error {
					return sysdns.ErrNoNetworkServices
				}},
				repairContext: func(ctx context.Context) error {
					attempts++
					switch {
					case attempts == 1, outcome == "fails" && attempts == 3:
						return sysdns.ErrNoNetworkServices
					case attempts > 2:
						return nil
					}
					close(entered)
					<-ctx.Done()
					close(interrupted)
					<-drain
					close(drained)
					return ctx.Err()
				},
			}
			startErr := errors.New("fixture start failed")
			session := &contextStartSession{fakeSession: &fakeSession{}}
			session.start = func(_ context.Context, opts clientctl.Options, ready func() error) error {
				select {
				case <-drained:
				default:
					t.Error("Start reached the controller before idle repair drained")
				}
				if outcome == "fails" {
					return startErr
				}
				return session.fakeSession.StartWithReady(opts, ready)
			}
			s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour,
				RepairRetrySchedule: []time.Duration{10 * time.Millisecond, time.Hour}},
				repairDone: make(chan struct{}), idleRepairWake: make(chan struct{}, 1)}
			defer s.disarmLease()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			repaired := make(chan struct{})
			go func() {
				s.runDNSRepairLoop(ctx)
				close(repaired)
			}()
			awaitHelperResult(t, entered, "idle RepairContext to start")
			req := helperStartRequest(t)
			started := make(chan string, 1)
			go func() {
				_, message := s.dispatch(ctx, req)
				started <- message
			}()
			select {
			case <-interrupted:
			case <-time.After(2 * time.Second):
				t.Fatal("Start waited for the idle repair instead of canceling it")
			}
			if s.ctl.TryLock() {
				s.ctl.Unlock()
				t.Fatal("idle repair released ctl before it drained")
			}
			finishDrain()
			message := awaitHelperResult(t, started, "Start to finish after idle repair drained")
			want := []string{"repairContext", "repairContext", "repairContext", "set"}
			if outcome == "fails" {
				want = []string{"repairContext", "repairContext", "repairContext", "repairContext"}
				if message != startErr.Error() {
					t.Fatalf("failed Start returned %q, want %v", message, startErr)
				}
			} else if message != "" || !session.running() {
				t.Fatalf("Start returned %q, running = %t", message, session.running())
			}
			waitFor(t, "idle repair to settle after Start", func() bool {
				s.startMu.Lock()
				defer s.startMu.Unlock()
				return !s.idleRepairPending
			})
			if got := dns.recorded(); !slices.Equal(got, want) {
				t.Fatalf("DNS calls = %v, want %v", got, want)
			}
			cancel()
			awaitHelperResult(t, repaired, "idle repair worker to stop")
		})
	}
}

func TestHelperDiscardsDisconnectedMutationsDuringDNSRepair(t *testing.T) {
	dir, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	addr := &net.UnixAddr{Name: filepath.Join(dir, "helper.sock"), Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	session := &fakeSession{}
	dns := &fakeSystemDNS{}
	s := &server{
		opts:       ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour},
		peer:       func(*net.UnixConn) (int, error) { return 0, nil },
		repairDone: make(chan struct{}),
	}
	defer close(s.repairDone)
	defer s.disarmLease()
	start := helperStartRequest(t)
	for _, req := range []Request{
		start,
		{Method: "apply", Params: start.Params},
		{Method: "stop"},
		{Method: "setMode", Params: json.RawMessage(`{"mode":"global"}`)},
		{Method: "setTier", Params: json.RawMessage(`{"tier":"fast"}`)},
	} {
		t.Run(req.Method, func(t *testing.T) {
			conn, err := net.DialUnix("unix", nil, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			accepted, err := ln.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer accepted.Close()
			ctx := t.Context()
			finished := make(chan struct{})
			go func() {
				s.handle(ctx, accepted)
				close(finished)
			}()
			if err := json.NewEncoder(conn).Encode(req); err != nil {
				t.Fatal(err)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			awaitHelperResult(t, finished, "disconnected request to exit before repair completes")
		})
	}
	if got := dns.recorded(); len(got) != 0 {
		t.Fatalf("abandoned requests changed system DNS: %v", got)
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.started != nil || session.mode != "" || session.tier != "" || session.stops != 0 {
		t.Fatal("abandoned requests changed the session")
	}
}

type guardedSessionFixture struct {
	*fakeSession
	status   clientctl.Status
	stops    int
	ready    func() error
	startErr error
}

func (s *guardedSessionFixture) Status() clientctl.Status { return s.status }

func (s *guardedSessionFixture) StartWithReady(_ clientctl.Options, ready func() error) error {
	if s.startErr != nil {
		return s.startErr
	}
	if err := ready(); err != nil {
		s.pauseCapture()
		return err
	}
	s.ready = ready
	return nil
}

func (s *guardedSessionFixture) ApplyWithReady(opts clientctl.Options, ready func() error) error {
	return s.StartWithReady(opts, ready)
}

func (s *guardedSessionFixture) SetMode(string) error {
	s.pauseCapture()
	return errors.New("fixture rebuild failed")
}

func (s *guardedSessionFixture) pauseCapture() {
	s.status = clientctl.Status{State: clientctl.StateError, Guarded: true}
}

func (s *guardedSessionFixture) Stop() error {
	s.stops++
	s.status = clientctl.Status{State: clientctl.StateOff}
	return nil
}

func TestGuardedHelperKeepsLeaseAndDNS(t *testing.T) {
	for _, method := range []string{"start", "apply", "setMode"} {
		t.Run(method, func(t *testing.T) {
			session := &guardedSessionFixture{fakeSession: &fakeSession{}, status: clientctl.Status{State: clientctl.StateOn}}
			dns := &fakeSystemDNS{onSet: func() error { return errors.New("fixture DNS setup failed") }}
			s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
			s.dnsTUN.Store(true)
			s.armLease()
			defer s.disarmLease()
			wire, err := EncodeOptions(testOptions(t))
			if err != nil {
				t.Fatal(err)
			}
			params, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			var wantDNS []string
			if method == "setMode" {
				params = []byte(`{"mode":"global"}`)
			} else {
				wantDNS = []string{"set"}
			}
			if _, message := s.dispatch(t.Context(), Request{Method: method, Params: params}); message == "" {
				t.Fatal("guarded failure was reported as success")
			}
			s.sessionStopped() // A stale stop callback must also respect the guard.
			if !session.Status().Guarded || !s.active || !s.dnsTUN.Load() || session.stops != 0 || !slices.Equal(dns.recorded(), wantDNS) {
				t.Fatalf("guard lost its lease or DNS protection: active=%t, DNS=%v, stops=%d", s.active, dns.recorded(), session.stops)
			}
			if method == "apply" {
				s.expire(s.gen)
			} else if _, message := s.dispatch(t.Context(), Request{Method: "stop"}); message != "" {
				t.Fatal(message)
			}
			if session.Status().Guarded || s.active || s.dnsTUN.Load() || session.stops != 1 || !slices.Equal(dns.recorded(), append(wantDNS, "restore")) {
				t.Fatalf("lease cleanup did not release guard and DNS: %v", dns.recorded())
			}
		})
	}
}

func TestFailedDNSOnUnchangedApplyKeepsHelperActive(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	dns := &fakeSystemDNS{}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	wire, err := EncodeOptions(testOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, message := s.dispatch(t.Context(), Request{Method: "start", Params: params}); message != "" {
		t.Fatal(message)
	}
	dns.onSet = func() error { return errors.New("fixture reapply failed") }
	if _, message := s.dispatch(t.Context(), Request{Method: "apply", Params: params}); message != "Could not set system DNS: fixture reapply failed" {
		t.Fatalf("unchanged apply returned %q", message)
	}
	if !s.active || !s.dnsTUN.Load() || !session.running() || session.stops != 0 || !slices.Equal(dns.recorded(), []string{"repair", "set", "set"}) {
		t.Fatalf("unchanged apply dropped protection: lease=%t, stops=%d, DNS=%v", s.active, session.stops, dns.recorded())
	}
	dns.onSet = nil
	if err := session.ready(); err != nil {
		t.Fatalf("failed apply invalidated the previous readiness callback: %v", err)
	}
}

type retainedReadySession struct {
	*fakeSession
	ready        func() error
	beforeStatus func()
	beforeStop   func()
}

func (s *retainedReadySession) StartWithReady(opts clientctl.Options, ready func() error) error {
	if err := s.fakeSession.StartWithReady(opts, ready); err != nil {
		return err
	}
	s.ready = ready
	return nil
}

func (s *retainedReadySession) Status() clientctl.Status {
	if s.beforeStatus != nil {
		s.beforeStatus()
	}
	return s.fakeSession.Status()
}

func (s *retainedReadySession) Stop() error {
	if s.beforeStop != nil {
		s.beforeStop()
	}
	return s.fakeSession.Stop()
}

func helperStartRequest(t *testing.T) Request {
	t.Helper()
	wire, err := EncodeOptions(testOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return Request{Method: "start", Params: params}
}

func TestRetainedReadyFailureDoesNotChangeStartResponse(t *testing.T) {
	for _, test := range []struct {
		name            string
		waitForCallback bool
	}{
		{"before reply", true},
		{"overlapping reply", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			backgroundFailure := errors.New("background DNS failed")
			dns := &fakeSystemDNS{}
			dns.onSet = func() error {
				if len(dns.recorded()) == 2 {
					return nil
				}
				return backgroundFailure
			}
			session := &retainedReadySession{fakeSession: &fakeSession{}}
			backgroundDone := make(chan struct{})
			backgroundResult := make(chan error, 1)
			session.beforeStatus = func() {
				go func() {
					defer close(backgroundDone)
					backgroundResult <- session.ready()
				}()
				if test.waitForCallback {
					select {
					case <-backgroundDone:
					case <-time.After(5 * time.Second):
						t.Fatal("retained readiness callback did not finish")
					}
				}
			}
			s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
			defer s.disarmLease()
			_, message := s.dispatch(t.Context(), helperStartRequest(t))
			if message != "" {
				t.Fatalf("start returned the background failure: %q", message)
			}
			select {
			case err := <-backgroundResult:
				var de *dnsError
				if !errors.As(err, &de) || !errors.Is(err, backgroundFailure) {
					t.Fatalf("background callback returned %v, want wrapped %v", err, backgroundFailure)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("retained readiness callback did not finish")
			}
		})
	}
}

type contextDNSFixture struct {
	*fakeSystemDNS
	onSetContext func(context.Context) error
}

func (d *contextDNSFixture) SetContext(ctx context.Context) error {
	_ = d.call("setContext")
	if d.onSetContext != nil {
		return d.onSetContext(ctx)
	}
	return nil
}

type contextStartSession struct {
	*fakeSession
	start func(context.Context, clientctl.Options, func() error) error
}

func (s *contextStartSession) StartWithReadyContext(ctx context.Context, opts clientctl.Options, ready func() error) error {
	return s.start(ctx, opts, ready)
}

func TestHelperStopCancelsAdmittedStarts(t *testing.T) {
	session := &contextStartSession{fakeSession: &fakeSession{}, start: func(ctx context.Context, _ clientctl.Options, _ func() error) error {
		<-ctx.Done()
		return ctx.Err()
	}}
	s := &server{opts: ServeOptions{Session: session, DNS: &fakeSystemDNS{}}}
	req := helperStartRequest(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Pause the first start after it takes ctl and before the controller starts.
	s.dnsMu.Lock()
	resume := sync.OnceFunc(s.dnsMu.Unlock)
	defer resume()
	first := make(chan string, 1)
	go func() {
		_, message := s.dispatch(ctx, req)
		first <- message
	}()
	waitFor(t, "first start to take ctl", func() bool {
		if !s.ctl.TryLock() {
			return true
		}
		s.ctl.Unlock()
		return false
	})
	if !s.hasPendingStart() {
		t.Fatal("start took ctl before registering cancellation")
	}

	second := make(chan string, 1)
	go func() {
		_, message := s.dispatch(ctx, req)
		second <- message
	}()
	waitFor(t, "second start to register while waiting for ctl", func() bool {
		s.startMu.Lock()
		defer s.startMu.Unlock()
		return len(s.pendingStarts) == 2
	})
	stopped := make(chan string, 1)
	go func() {
		_, message := s.dispatch(t.Context(), Request{Method: "stop"})
		stopped <- message
	}()
	waitFor(t, "stop to drain pending starts before taking ctl", func() bool { return !s.hasPendingStart() })
	resume()
	if message := awaitHelperResult(t, first, "cancellation of the admitted start"); message != context.Canceled.Error() {
		t.Fatalf("admitted start returned %q, want context.Canceled", message)
	}
	if message := awaitHelperResult(t, second, "cancellation of the queued start"); message != msgRequestCanceled && message != context.Canceled.Error() {
		t.Fatalf("queued start returned %q, want request canceled", message)
	}
	if message := awaitHelperResult(t, stopped, "stop to finish"); message != "" || session.running() {
		t.Fatalf("stop returned %q, session running = %t", message, session.running())
	}
}

func TestHelperCanceledStartSkipsDNSWrite(t *testing.T) {
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
	session := &contextStartSession{fakeSession: &fakeSession{}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns}}
	session.start = func(ctx context.Context, _ clientctl.Options, ready func() error) error {
		if err := ctx.Err(); err != nil {
			t.Fatalf("startup context was already canceled: %v", err)
		}
		// Stop can cancel startup after the controller's check and before ready.
		s.cancelPendingStarts()
		return ready()
	}
	if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "Could not set system DNS: context canceled" {
		t.Fatalf("canceled readiness returned %q", message)
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"repair"}) || s.dnsTUN.Load() {
		t.Fatalf("canceled fresh start changed DNS: calls=%v, owned=%t", got, s.dnsTUN.Load())
	}
}

func TestHelperStartFailureChoosesDNSCleanup(t *testing.T) {
	for _, test := range []struct {
		name  string
		owned bool
		want  string
	}{
		{"fresh start", false, "repair"},
		{"prior DNS ownership", true, "restore"},
	} {
		t.Run(test.name, func(t *testing.T) {
			expected := errors.New("fixture DNS setup failed")
			dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, onSetContext: func(context.Context) error {
				return expected
			}}
			session := &contextStartSession{fakeSession: &fakeSession{}, start: func(_ context.Context, _ clientctl.Options, ready func() error) error {
				return ready()
			}}
			s := &server{opts: ServeOptions{Session: session, DNS: dns}}
			s.dnsTUN.Store(test.owned)
			if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "Could not set system DNS: "+expected.Error() {
				t.Fatalf("failed readiness returned %q", message)
			}
			want := []string{"setContext", test.want}
			if !test.owned {
				want = append([]string{"repair"}, want...)
			}
			if got := dns.recorded(); !slices.Equal(got, want) || s.dnsTUN.Load() {
				t.Fatalf("failed start cleanup = %v, owned=%t, want %s", got, s.dnsTUN.Load(), test.want)
			}
		})
	}
}

func TestHelperPreservesManualDNSAfterCanceledStart(t *testing.T) {
	for _, method := range []string{"stop", "apply"} {
		t.Run(method, func(t *testing.T) { testManualDNSAfterCanceledStart(t, method) })
	}
}

func testManualDNSAfterCanceledStart(t *testing.T, method string) {
	t.Helper()
	startCtx, cancelStart := context.WithCancel(t.Context())
	defer cancelStart()
	const header = "An asterisk (*) denotes a network service is disabled.\n"
	inventory := header + "Wi-Fi\n"
	resolver := "8.8.8.8"
	reads, writes := 0, 0
	dns := sysdns.Networksetup{RunContext: func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/networksetup" {
			return "", nil
		}
		switch args[0] {
		case "-listallnetworkservices":
			reads++
			if reads == 2 {
				// Capture already wrote dns.armed. Cancel as apply reads the inventory.
				inventory = header
				cancelStart()
				return "", ctx.Err()
			}
			return inventory, nil
		case "-getdnsservers":
			return resolver + "\n", nil
		case "-setdnsservers":
			writes++
			resolver = args[2]
		}
		return "", nil
	}}
	armedPath := filepath.Join(t.TempDir(), "dns.armed")
	session := &contextStartSession{fakeSession: &fakeSession{applyOff: true}, start: func(_ context.Context, _ clientctl.Options, ready func() error) error {
		return ready()
	}}
	s := &server{opts: ServeOptions{Session: session, DNS: sysdns.New(dns, armedPath)}}
	if _, message := s.dispatch(startCtx, helperStartRequest(t)); message != "Could not set system DNS: context canceled" {
		t.Fatalf("canceled Start returned %q", message)
	}
	if _, err := os.Stat(armedPath); err != nil || writes != 0 || s.dnsTUN.Load() {
		t.Fatalf("canceled fresh Start snapshot = %v, writes = %d, owns DNS = %t", err, writes, s.dnsTUN.Load())
	}

	inventory = header + "*Wi-Fi\n"
	resolver = "9.9.9.9"
	req := helperStartRequest(t)
	req.Method = method
	want := ""
	if method == "apply" {
		want = "The client session is not running."
	}
	if _, message := s.dispatch(t.Context(), req); message != want {
		t.Fatalf("%s returned %q, want %q", method, message, want)
	}
	if resolver != "9.9.9.9" || writes != 0 {
		t.Fatalf("%s changed manual DNS to %s in %d writes", method, resolver, writes)
	}
	if _, err := os.Stat(armedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful conditional repair retained dns.armed: %v", err)
	}
}

const helperNetworkHeader = "An asterisk (*) denotes a network service is disabled.\n"

type networkDNSFixture struct {
	mu         sync.Mutex
	services   string
	resolvers  map[string]string
	writes     []string
	beforeRead func(context.Context) error
}

func (n *networkDNSFixture) run(ctx context.Context, name string, args ...string) (string, error) {
	if name != "/usr/sbin/networksetup" {
		return "", nil
	}
	if args[0] == "-getdnsservers" && n.beforeRead != nil {
		if err := n.beforeRead(ctx); err != nil {
			return "", err
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	switch args[0] {
	case "-listallnetworkservices":
		return n.services, nil
	case "-getdnsservers":
		return n.resolvers[args[1]] + "\n", nil
	case "-setdnsservers":
		n.resolvers[args[1]] = args[2]
		n.writes = append(n.writes, args[2])
	}
	return "", nil
}

func (n *networkDNSFixture) setServices(services string) {
	n.mu.Lock()
	n.services = services
	n.mu.Unlock()
}

func (n *networkDNSFixture) written() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.writes)
}

func (n *networkDNSFixture) resolver(service string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.resolvers[service]
}

func seedArmedWiFiDNS(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dns.armed")
	data := `{"saved":{"services":[{"name":"Wi-Fi","servers":["8.8.8.8"]}],"resolver":"` + sysdns.TUNDNSAddress + `"}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

type dnsOwnerWaitFixture struct {
	*sysdns.Manager
	waiting chan struct{}
	result  chan error
}

func (d *dnsOwnerWaitFixture) AcquireOwner(ctx context.Context) (func(), error) {
	release, err := d.Manager.AcquireOwner(dnsOwnerWaitContext{Context: ctx, waiting: d.waiting})
	d.result <- err
	return release, err
}

type dnsOwnerWaitContext struct {
	context.Context
	waiting chan<- struct{}
}

func (ctx dnsOwnerWaitContext) Done() <-chan struct{} {
	// AcquireOwner waits on Done after observing a contended flock.
	select {
	case ctx.waiting <- struct{}{}:
	default:
	}
	return ctx.Context.Done()
}

func TestHelperStopAfterStartCanceledOnForeignDNSLock(t *testing.T) {
	armedPath := filepath.Join(t.TempDir(), "dns.armed")
	network := &networkDNSFixture{services: helperNetworkHeader + "Wi-Fi\n", resolvers: map[string]string{"Wi-Fi": "8.8.8.8"}}
	backend := sysdns.Networksetup{RunContext: network.run}
	cliDNS := sysdns.New(backend, armedPath)
	releaseCLI, err := cliDNS.TryAcquireOwner()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(releaseCLI)
	if err := cliDNS.Set(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := os.ReadFile(armedPath)
	if err != nil {
		t.Fatal(err)
	}

	dns := &dnsOwnerWaitFixture{
		Manager: sysdns.New(backend, armedPath),
		waiting: make(chan struct{}, 1),
		result:  make(chan error, 1),
	}
	const version = "1.2.3"
	rig := startServer(t, func(opts *ServeOptions) {
		opts.DNS = dns
		opts.Version = version
	})
	remote := NewRemote(RemoteOptions{Socket: rig.sock, Version: version})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	startResult := make(chan error, 1)
	opts := testOptions(t)
	go func() { startResult <- remote.StartContext(ctx, opts) }()
	awaitHelperResult(t, dns.waiting, "Helper Start to wait on the CLI DNS lock")
	cancel()
	if err := awaitHelperResult(t, startResult, "client Start cancellation"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start returned %v, want context.Canceled", err)
	}
	if err := awaitHelperResult(t, dns.result, "Helper to stop waiting for DNS"); !errors.Is(err, context.Canceled) {
		t.Fatalf("AcquireOwner returned %v, want context.Canceled", err)
	}

	stopped := call(t, rig.sock, "stop", nil)
	var status clientctl.Status
	if stopped.Error != "" || json.Unmarshal(stopped.Result, &status) != nil || status.State != clientctl.StateOff || status.Guarded {
		t.Fatalf("Stop response = %+v, status = %+v, want Off with no error", stopped, status)
	}
	if rig.ses.stopCount() != 0 {
		t.Fatal("Helper started a session without acquiring DNS ownership")
	}
	if got := network.written(); !slices.Equal(got, []string{sysdns.TUNDNSAddress}) || network.resolver("Wi-Fi") != sysdns.TUNDNSAddress {
		t.Fatalf("Stop changed the CLI DNS, writes = %v, Wi-Fi = %s", got, network.resolver("Wi-Fi"))
	}
	if got, err := os.ReadFile(armedPath); err != nil || string(got) != string(snapshot) {
		t.Fatalf("Stop changed the CLI DNS snapshot: %s, %v", got, err)
	}
}

func TestHelperStartRecapturesDNSAfterInterruptingRepair(t *testing.T) {
	armedPath := seedArmedWiFiDNS(t)
	reading := make(chan struct{})
	reads := 0
	network := &networkDNSFixture{services: helperNetworkHeader, resolvers: map[string]string{"Wi-Fi": "9.9.9.9"}}
	network.beforeRead = func(ctx context.Context) error {
		reads++
		if reads == 1 {
			close(reading)
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	s := &server{
		opts: ServeOptions{Session: &fakeSession{}, DNS: sysdns.New(sysdns.Networksetup{RunContext: network.run}, armedPath),
			FirstHold: time.Hour, RepairRetrySchedule: []time.Duration{10 * time.Millisecond}},
		repairDone: make(chan struct{}), idleRepairWake: make(chan struct{}, 1),
	}
	defer s.disarmLease()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		s.runDNSRepairLoop(ctx)
		close(done)
	}()
	awaitHelperResult(t, s.repairDone, "initial repair to report the empty inventory")
	network.setServices(helperNetworkHeader + "Wi-Fi\n")
	awaitHelperResult(t, reading, "idle repair to read Wi-Fi DNS")
	req := helperStartRequest(t)
	started := make(chan string, 1)
	go func() {
		_, message := s.dispatch(ctx, req)
		started <- message
	}()
	if message := awaitHelperResult(t, started, "start to interrupt repair and recapture DNS"); message != "" {
		t.Fatal(message)
	}
	if data, err := os.ReadFile(armedPath); err != nil || !strings.Contains(string(data), "9.9.9.9") {
		t.Fatalf("start did not capture the live resolver: %s, %v", data, err)
	}
	if _, message := s.dispatch(ctx, Request{Method: "stop"}); message != "" {
		t.Fatal(message)
	}
	if got := network.written(); !slices.Equal(got, []string{sysdns.TUNDNSAddress, "9.9.9.9"}) {
		t.Fatalf("Wi-Fi DNS writes = %v, want tunnel DNS and the live resolver", got)
	}
	cancel()
	awaitHelperResult(t, done, "idle repair worker to stop")
}

func TestHelperRepairsDeferredTeardown(t *testing.T) {
	for _, method := range []string{"stop", "expire"} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				armedPath := filepath.Join(t.TempDir(), "dns.armed")
				wifi := helperNetworkHeader + "Wi-Fi\n"
				network := &networkDNSFixture{services: wifi, resolvers: map[string]string{"Wi-Fi": "8.8.8.8"}}
				backend := sysdns.Networksetup{RunContext: network.run}
				helperDNS := sysdns.New(backend, armedPath)
				cliDNS := sysdns.New(backend, armedPath)
				s := &server{
					opts: ServeOptions{Session: &fakeSession{}, DNS: helperDNS,
						FirstHold: time.Hour, RepairRetrySchedule: []time.Duration{time.Second}},
					repairDone: make(chan struct{}), idleRepairWake: make(chan struct{}, 1),
				}
				defer s.disarmLease()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan struct{})
				go func() {
					s.runDNSRepairLoop(ctx)
					close(done)
				}()
				if _, message := s.dispatch(ctx, helperStartRequest(t)); message != "" {
					t.Fatal(message)
				}
				if release, err := cliDNS.TryAcquireOwner(); !errors.Is(err, sysdns.ErrDNSOwned) {
					if release != nil {
						release()
					}
					t.Fatalf("CLI acquired ownership during the Helper session: %v", err)
				}
				network.setServices(helperNetworkHeader)
				if method == "stop" {
					if _, message := s.dispatch(ctx, Request{Method: "stop"}); !strings.Contains(message, sysdns.ErrNoNetworkServices.Error()) {
						t.Fatalf("stop with empty inventory returned %q", message)
					}
				} else {
					s.expire(s.gen)
				}
				snapshot, err := os.ReadFile(armedPath)
				if err != nil || s.dnsTUN.Load() {
					t.Fatalf("teardown snapshot = %v, owns DNS = %t", err, s.dnsTUN.Load())
				}

				releaseCLI, err := cliDNS.TryAcquireOwner()
				if err != nil {
					t.Fatalf("deferred teardown retained the Helper lock: %v", err)
				}
				defer releaseCLI()
				network.setServices(wifi)
				if _, message := s.dispatch(ctx, Request{Method: "stop"}); !strings.Contains(message, sysdns.ErrDNSOwned.Error()) {
					t.Fatalf("unowned Stop with an active CLI owner returned %q", message)
				}
				synctest.Sleep(time.Second)
				if got, err := os.ReadFile(armedPath); err != nil || string(got) != string(snapshot) {
					t.Fatalf("repair changed the armed snapshot while the CLI held ownership: %s, %v", got, err)
				}
				if got := network.written(); !slices.Equal(got, []string{sysdns.TUNDNSAddress}) {
					t.Fatalf("repair wrote DNS while the CLI held ownership: %v", got)
				}

				_, cancelStart := context.WithCancel(ctx)
				id := s.registerPendingStart(cancelStart)
				finishStart := sync.OnceFunc(func() { s.finishPendingStart(id, cancelStart) })
				defer finishStart()
				releaseCLI()
				synctest.Sleep(time.Second)
				if got := network.written(); !slices.Equal(got, []string{sysdns.TUNDNSAddress}) {
					t.Fatalf("idle repair wrote DNS while Start was pending: %v", got)
				}
				finishStart()
				synctest.Wait()
				if got := network.written(); !slices.Equal(got, []string{sysdns.TUNDNSAddress, "8.8.8.8"}) {
					t.Fatalf("idle repair after %s wrote %v", method, got)
				}
				if _, err := os.Stat(armedPath); !errors.Is(err, os.ErrNotExist) || s.dnsTouched.Load() {
					t.Fatalf("repaired teardown snapshot = %v, DNS touched = %t", err, s.dnsTouched.Load())
				}
				cancel()
				awaitHelperResult(t, done, "idle repair worker to stop")
			})
		})
	}
}

func TestHelperConfiguresPresentServicesWhileDNSRepairIsPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		armedPath := filepath.Join(t.TempDir(), "dns.armed")
		bothServices := helperNetworkHeader + "Ethernet\nWi-Fi\n"
		network := &networkDNSFixture{services: bothServices, resolvers: map[string]string{
			"Ethernet": "1.1.1.1", "Wi-Fi": "8.8.8.8",
		}}
		dns := sysdns.New(sysdns.Networksetup{RunContext: network.run}, armedPath)
		release, err := dns.TryAcquireOwner()
		if err != nil {
			t.Fatal(err)
		}
		err = dns.Set()
		release()
		if err != nil {
			t.Fatal(err)
		}
		network.setServices(helperNetworkHeader)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := &server{opts: ServeOptions{Session: &fakeSession{}, DNS: dns, FirstHold: time.Hour,
			RepairRetrySchedule: []time.Duration{time.Second}}, serverCtx: ctx,
			repairDone: make(chan struct{}), idleRepairWake: make(chan struct{}, 1)}
		defer s.disarmLease()
		done := make(chan struct{})
		go func() {
			s.runDNSRepairLoop(ctx)
			close(done)
		}()
		awaitHelperResult(t, s.repairDone, "boot repair with no services")
		network.setServices(helperNetworkHeader + "Ethernet\n")
		if _, message := s.dispatch(ctx, helperStartRequest(t)); message != "" || network.resolver("Ethernet") != sysdns.TUNDNSAddress {
			t.Fatalf("start with pending Wi-Fi returned %q, Ethernet DNS = %s", message, network.resolver("Ethernet"))
		}

		checkPendingWiFi := func() {
			t.Helper()
			data, err := os.ReadFile(armedPath)
			if err != nil {
				t.Fatal(err)
			}
			var file struct {
				Saved struct {
					Services []struct {
						Name          string
						PendingRepair bool
						Servers       []string
					}
				}
			}
			if err := json.Unmarshal(data, &file); err != nil {
				t.Fatal(err)
			}
			for _, service := range file.Saved.Services {
				if service.Name == "Wi-Fi" && service.PendingRepair && slices.Equal(service.Servers, []string{"8.8.8.8"}) {
					return
				}
			}
			t.Fatalf("snapshot did not retain Wi-Fi's pending baseline: %s", data)
		}
		checkPendingWiFi()
		result, message := s.dispatch(ctx, Request{Method: "stop"})
		status, ok := result.(clientctl.Status)
		if message != "" || !ok || status.State != clientctl.StateOff {
			t.Fatalf("stop with only Ethernet returned %+v, %q, want Off with no error", result, message)
		}
		if ethernet, wifi := network.resolver("Ethernet"), network.resolver("Wi-Fi"); ethernet != "1.1.1.1" || wifi != sysdns.TUNDNSAddress {
			t.Fatalf("stop with Wi-Fi absent left Ethernet=%s, Wi-Fi=%s", ethernet, wifi)
		}
		checkPendingWiFi()
		release, err = dns.TryAcquireOwner()
		if err != nil {
			t.Fatalf("stop with pending repair retained DNS ownership: %v", err)
		}
		release()
		network.setServices(bothServices)
		synctest.Sleep(time.Second)
		synctest.Wait()
		if network.resolver("Wi-Fi") != "8.8.8.8" || network.resolver("Ethernet") != "1.1.1.1" {
			t.Fatalf("staged discovery left Wi-Fi=%s, Ethernet=%s", network.resolver("Wi-Fi"), network.resolver("Ethernet"))
		}
		if _, err := os.Stat(armedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("snapshot remains after Wi-Fi returned: %v", err)
		}
		cancel()
		awaitHelperResult(t, done, "idle repair worker to stop")
	})
}

func TestHelperIdleRepairRetriesNativeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		armedPath := seedArmedWiFiDNS(t)
		reads := 0
		network := &networkDNSFixture{services: helperNetworkHeader, resolvers: map[string]string{"Wi-Fi": sysdns.TUNDNSAddress}}
		network.beforeRead = func(context.Context) error {
			reads++
			if reads == 1 {
				return context.DeadlineExceeded
			}
			return nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s := &server{opts: ServeOptions{Session: &fakeSession{}, DNS: sysdns.New(sysdns.Networksetup{RunContext: network.run}, armedPath),
			RepairRetrySchedule: []time.Duration{time.Second, 2 * time.Second}}, serverCtx: ctx,
			repairDone: make(chan struct{}), idleRepairWake: make(chan struct{}, 1)}
		done := make(chan struct{})
		go func() {
			s.runDNSRepairLoop(ctx)
			close(done)
		}()
		awaitHelperResult(t, s.repairDone, "boot repair with no services")
		network.setServices(helperNetworkHeader + "Wi-Fi\n")
		synctest.Sleep(time.Second)
		if reads != 1 || network.resolver("Wi-Fi") != sysdns.TUNDNSAddress {
			t.Fatalf("first retry after Wi-Fi returned: reads=%d, DNS=%s", reads, network.resolver("Wi-Fi"))
		}
		if _, err := os.Stat(armedPath); err != nil {
			t.Fatalf("native timeout lost the snapshot: %v", err)
		}
		synctest.Sleep(2 * time.Second)
		if reads != 2 || network.resolver("Wi-Fi") != "8.8.8.8" {
			t.Fatalf("retry after native timeout: reads=%d, DNS=%s", reads, network.resolver("Wi-Fi"))
		}
		if _, err := os.Stat(armedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("snapshot remains after native timeout recovered: %v", err)
		}
		cancel()
		awaitHelperResult(t, done, "idle repair worker to stop")
	})
}

func TestHelperPendingStartCancellation(t *testing.T) {
	for _, test := range []struct {
		name       string
		disconnect bool
		blockDNS   bool
	}{
		{name: "stop during DNS retry"},
		{name: "disconnect during DNS retry", disconnect: true},
		{name: "stop during DNS write", blockDNS: true},
		{name: "disconnect during DNS write", disconnect: true, blockDNS: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			waiting := make(chan struct{})
			finished := make(chan error, 1)
			release := make(chan struct{})
			defer close(release)
			dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, onSetContext: func(ctx context.Context) error {
				if !test.blockDNS {
					return sysdns.ErrNoNetworkServices
				}
				close(waiting)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-release:
					return errors.New("test DNS write released")
				}
			}}
			session := &contextStartSession{fakeSession: &fakeSession{}, start: func(ctx context.Context, _ clientctl.Options, ready func() error) error {
				err := ready()
				if errors.Is(err, sysdns.ErrNoNetworkServices) {
					close(waiting)
					// Hold the retry open until cancellation or test cleanup.
					select {
					case <-ctx.Done():
					case <-release:
					}
				}
				if ctxErr := ctx.Err(); ctxErr != nil {
					err = ctxErr
				}
				finished <- err
				return err
			}}
			r := startServer(t, func(opts *ServeOptions) {
				opts.Session = session
				opts.DNS = dns
			})
			conn, err := net.Dial("unix", r.sock)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := json.NewEncoder(conn).Encode(helperStartRequest(t)); err != nil {
				t.Fatal(err)
			}
			awaitHelperResult(t, waiting, "startup to wait for DNS")

			var stopped Response
			if test.disconnect {
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				stopped = call(t, r.sock, "stop", nil)
			}
			if err := awaitHelperResult(t, finished, "pending start cancellation"); !errors.Is(err, context.Canceled) {
				t.Fatalf("start returned %v, want context.Canceled", err)
			}
			if test.disconnect {
				stopped = call(t, r.sock, "stop", nil)
			} else {
				if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				var started Response
				if err := json.NewDecoder(conn).Decode(&started); err != nil || started.Error != context.Canceled.Error() {
					t.Fatalf("start response = %+v, %v, want context.Canceled", started, err)
				}
			}
			var status clientctl.Status
			if stopped.Error != "" || json.Unmarshal(stopped.Result, &status) != nil || status.State != clientctl.StateOff {
				t.Fatalf("stop response = %+v, want StateOff", stopped)
			}
		})
	}
}

func TestHelperContextStartRetainsDNSReadiness(t *testing.T) {
	var startupCtx, setterCtx context.Context
	var retainedReady func() error
	session := &contextStartSession{fakeSession: &fakeSession{}}
	session.start = func(ctx context.Context, opts clientctl.Options, ready func() error) error {
		startupCtx, retainedReady = ctx, ready
		return session.fakeSession.StartWithReady(opts, ready)
	}
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, onSetContext: func(ctx context.Context) error {
		setterCtx = ctx
		return ctx.Err()
	}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	ctx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	if _, message := s.dispatch(ctx, helperStartRequest(t)); message != "" {
		t.Fatal(message)
	}
	if startupCtx == nil || startupCtx.Err() != context.Canceled {
		t.Fatal("completed start did not release its startup context")
	}
	epochCtx := s.dnsEpochCtx
	if setterCtx == nil || setterCtx == epochCtx || setterCtx.Err() != context.Canceled {
		t.Fatal("the foreground setter did not release its startup-bound context")
	}
	disconnect()
	if _, message := s.dispatch(ctx, Request{Method: "stop"}); message != msgRequestCanceled {
		t.Fatalf("canceled stop returned %q", message)
	}
	s.cancelPendingStarts()
	if err := retainedReady(); err != nil {
		t.Fatalf("retained readiness callback failed after start completed: %v", err)
	}
	if epochCtx != setterCtx || setterCtx.Err() != nil || !session.running() {
		t.Fatal("pending-start cancellation disturbed the running session or its DNS context")
	}
}

func TestHelperTeardownCancelsBackgroundDNS(t *testing.T) {
	for _, method := range []string{"stop", "expire", "shutdown"} {
		t.Run(method, func(t *testing.T) {
			session := &retainedReadySession{fakeSession: &fakeSession{}}
			dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
			s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
			defer s.disarmLease()
			if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "" {
				t.Fatal(message)
			}
			s.lmu.Lock()
			gen := s.gen
			s.lmu.Unlock()
			entered := make(chan context.Context, 1)
			release := make(chan struct{})
			defer close(release)
			dns.onSetContext = func(ctx context.Context) error {
				entered <- ctx
				select {
				case <-ctx.Done():
					// A command can finish as teardown cancels its context.
					return nil
				case <-release:
					return context.Canceled
				}
			}
			backgroundDone := make(chan struct{})
			backgroundResult := make(chan error, 1)
			go func() {
				defer close(backgroundDone)
				backgroundResult <- session.ready()
			}()
			var dnsCtx context.Context
			select {
			case dnsCtx = <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("background callback did not enter SetContext")
			}

			var ctxErrAtStop error
			session.beforeStop = func() {
				ctxErrAtStop = dnsCtx.Err()
				<-backgroundDone
			}
			stopped := make(chan string, 1)
			go func() {
				switch method {
				case "expire":
					s.expire(gen)
					stopped <- ""
				case "shutdown":
					s.shutdown()
					stopped <- ""
				default:
					_, message := s.dispatch(t.Context(), Request{Method: "stop"})
					stopped <- message
				}
			}()
			select {
			case message := <-stopped:
				if message != "" {
					t.Fatal(message)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s waited for uncanceled DNS", method)
			}
			if ctxErrAtStop != context.Canceled {
				t.Fatalf("DNS context at Session.Stop was %v, want context.Canceled", ctxErrAtStop)
			}
			if err := <-backgroundResult; !errors.Is(err, context.Canceled) {
				t.Fatalf("background callback returned %v, want context.Canceled", err)
			}

			dns.onSetContext = nil
			if err := session.ready(); !errors.Is(err, context.Canceled) {
				t.Fatalf("stale callback returned %v, want context.Canceled", err)
			}
			wantCalls := []string{"repair", "setContext", "setContext", "restore"}
			if got := dns.recorded(); !slices.Equal(got, wantCalls) || s.dnsTUN.Load() || session.stopCount() != 1 {
				t.Fatalf("%s left DNS or the session active: calls=%v, dnsTUN=%v, stops=%d", method, got, s.dnsTUN.Load(), session.stopCount())
			}
		})
	}
}

func awaitHelperResult[T any](t *testing.T, result <-chan T, operation string) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", operation)
		var zero T
		return zero
	}
}

func TestHelperLeaseExpiryCancelsForegroundApply(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour, LastHold: time.Hour}, holds: 1}
	defer s.disarmLease()
	req := helperStartRequest(t)
	if _, message := s.dispatch(t.Context(), req); message != "" {
		t.Fatal(message)
	}

	// Model the last holder disconnecting and deliver the timer callback
	// after the foreground apply has reached DNS.
	s.lmu.Lock()
	s.holds--
	s.schedule(s.opts.LastHold)
	gen := s.gen
	s.timer.Stop()
	s.lmu.Unlock()
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	dns.onSetContext = func(ctx context.Context) error {
		close(entered)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return context.Canceled
		}
	}
	req.Method = "apply"
	applied := make(chan string, 1)
	go func() {
		_, message := s.dispatch(t.Context(), req)
		applied <- message
	}()
	awaitHelperResult(t, entered, "foreground SetContext")

	expired := make(chan struct{})
	go func() {
		defer close(expired)
		s.expire(gen)
	}()
	if message := awaitHelperResult(t, applied, "canceled apply"); message != "Could not set system DNS: context canceled" {
		t.Fatalf("apply returned %q after lease expiry", message)
	}
	awaitHelperResult(t, expired, "lease expiry")
	want := []string{"repair", "setContext", "setContext", "restore"}
	s.lmu.Lock()
	active := s.active
	s.lmu.Unlock()
	if active || session.running() || s.dnsTUN.Load() || !slices.Equal(dns.recorded(), want) {
		t.Fatalf("lease expiry left an active lease, session or DNS override: active=%t DNS=%v", active, dns.recorded())
	}
}

func TestHelperRenewedHoldKeepsDNSReadiness(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	var setterCtx context.Context
	dns := &contextDNSFixture{
		fakeSystemDNS: &fakeSystemDNS{},
		onSetContext: func(ctx context.Context) error {
			setterCtx = ctx
			return ctx.Err()
		},
	}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "" {
		t.Fatal(message)
	}
	oldCtx := setterCtx
	s.lmu.Lock()
	gen := s.gen
	s.lmu.Unlock()

	s.ctl.Lock()
	unlock := sync.OnceFunc(s.ctl.Unlock)
	defer unlock()
	expired := make(chan struct{})
	go func() {
		defer close(expired)
		s.expire(gen)
	}()
	awaitHelperResult(t, oldCtx.Done(), "expiry to cancel the old DNS context")

	// Renew the lease as hold does while expiry waits for ctl.
	s.lmu.Lock()
	s.holds++
	s.gen++
	s.timer.Stop()
	s.lmu.Unlock()
	unlock()
	awaitHelperResult(t, expired, "expiry to observe the renewed hold")

	s.lmu.Lock()
	active := s.active
	s.lmu.Unlock()
	if !active || !session.running() || !s.dnsTUN.Load() {
		t.Fatal("expiry shut down the session after the hold renewed")
	}
	if err := session.ready(); err != nil {
		t.Fatalf("retained readiness failed after the hold renewed: %v", err)
	}
	if setterCtx == oldCtx || setterCtx.Err() != nil {
		t.Fatal("retained readiness did not use a fresh DNS context")
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"repair", "setContext", "setContext"}) {
		t.Fatalf("unexpected DNS calls after lease renewal: %v", got)
	}
}

func TestHelperObsoleteExpiryKeepsNewStart(t *testing.T) {
	selected := make(chan struct{})
	resumeExpiry := make(chan struct{})
	finishExpiry := sync.OnceFunc(func() { close(resumeExpiry) })
	defer finishExpiry()
	entered := make(chan struct{})
	resumeDNS := make(chan struct{})
	finishDNS := sync.OnceFunc(func() { close(resumeDNS) })
	defer finishDNS()
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}, onSetContext: func(ctx context.Context) error {
		close(entered)
		<-resumeDNS
		return ctx.Err()
	}}
	session := &contextStartSession{fakeSession: &fakeSession{}}
	session.start = func(_ context.Context, opts clientctl.Options, ready func() error) error {
		return session.fakeSession.StartWithReady(opts, ready)
	}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}, active: true, gen: 1}
	defer s.disarmLease()
	s.currentDNSEpoch()
	s.registerPendingStart(func() {
		close(selected)
		<-resumeExpiry
	})
	expired := make(chan struct{})
	go func() {
		s.expire(1)
		close(expired)
	}()
	awaitHelperResult(t, selected, "expiry to select starts from the old lease")
	if !s.lmu.TryLock() {
		t.Fatal("expiry held the lease lock while canceling a start")
	}
	s.holds++
	s.gen++
	s.lmu.Unlock()

	req := helperStartRequest(t)
	started := make(chan string, 1)
	go func() {
		_, message := s.dispatch(t.Context(), req)
		started <- message
	}()
	awaitHelperResult(t, entered, "new start to begin writing DNS")
	s.dnsMu.Lock()
	newEpochCtx := s.dnsEpochCtx
	s.dnsMu.Unlock()
	finishExpiry()
	finishDNS()
	if message := awaitHelperResult(t, started, "new start to finish"); message != "" {
		t.Fatalf("obsolete expiry canceled the newer startup: %s", message)
	}
	awaitHelperResult(t, expired, "obsolete expiry to finish")
	if newEpochCtx.Err() != nil || !session.running() || !s.dnsTUN.Load() {
		t.Fatal("obsolete expiry disturbed the newer start's session or DNS context")
	}
}

func TestHelperStaleReadyCannotCancelNewStart(t *testing.T) {
	session := &retainedReadySession{fakeSession: &fakeSession{}}
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	req := helperStartRequest(t)
	if _, message := s.dispatch(t.Context(), req); message != "" {
		t.Fatal(message)
	}
	staleReady := session.ready
	entered := make(chan context.Context, 2)
	release := make(chan struct{})
	finishSet := sync.OnceFunc(func() { close(release) })
	defer finishSet()
	dns.onSetContext = func(ctx context.Context) error {
		entered <- ctx
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return nil
		}
	}
	started := make(chan string, 1)
	go func() {
		_, message := s.dispatch(t.Context(), req)
		started <- message
	}()
	foreground := awaitHelperResult(t, entered, "new start's SetContext")

	staleResult := make(chan error, 1)
	go func() { staleResult <- staleReady() }()
	if stale := awaitHelperResult(t, entered, "stale callback's SetContext"); stale != foreground {
		t.Fatal("stale readiness and the foreground start used different DNS contexts")
	}
	if err := foreground.Err(); err != nil {
		t.Fatalf("stale readiness canceled the foreground start: %v", err)
	}
	finishSet()
	if err := awaitHelperResult(t, staleResult, "stale readiness callback"); err != nil {
		t.Fatal(err)
	}
	if message := awaitHelperResult(t, started, "new start"); message != "" {
		t.Fatal(message)
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"repair", "setContext", "setContext", "setContext"}) {
		t.Fatalf("unexpected DNS calls: %v", got)
	}
}

func TestHelperFailedSupersedingStartKeepsGuardedReadiness(t *testing.T) {
	session := &guardedSessionFixture{fakeSession: &fakeSession{}, status: clientctl.Status{State: clientctl.StateOn}}
	dns := &contextDNSFixture{fakeSystemDNS: &fakeSystemDNS{}}
	s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
	defer s.disarmLease()
	req := helperStartRequest(t)
	if _, message := s.dispatch(t.Context(), req); message != "" {
		t.Fatal(message)
	}
	recoveryReady := session.ready
	session.pauseCapture()
	before := s.currentDNSEpoch()

	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	defer close(release)
	dns.onSetContext = func(ctx context.Context) error {
		entered <- ctx
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return context.Canceled
		}
	}
	inFlight := make(chan error, 1)
	go func() { inFlight <- recoveryReady() }()
	oldCtx := awaitHelperResult(t, entered, "in-flight guarded retry")

	session.startErr = errors.New("replacement start failed")
	if _, message := s.dispatch(t.Context(), req); message != session.startErr.Error() {
		t.Fatalf("superseding start returned %q, want %q", message, session.startErr)
	}
	if err := awaitHelperResult(t, inFlight, "canceled guarded retry"); !errors.Is(err, context.Canceled) || oldCtx.Err() != context.Canceled {
		t.Fatalf("superseding start left the old setter active: callback=%v context=%v", err, oldCtx.Err())
	}
	if got := s.currentDNSEpoch(); got != before {
		t.Fatalf("superseding start advanced the DNS epoch from %d to %d", before, got)
	}
	if !session.Status().Guarded {
		t.Fatal("failed superseding start released the guard")
	}

	var recoveryCtx context.Context
	dns.onSetContext = func(ctx context.Context) error {
		recoveryCtx = ctx
		return ctx.Err()
	}
	if err := recoveryReady(); err != nil {
		t.Fatalf("the original readiness callback failed during recovery: %v", err)
	}
	if recoveryCtx == nil || recoveryCtx == oldCtx || recoveryCtx.Err() != nil {
		t.Fatal("guarded recovery did not use a fresh DNS context")
	}
	if got := dns.recorded(); !slices.Equal(got, []string{"repair", "setContext", "setContext", "setContext"}) {
		t.Fatalf("unexpected DNS calls during guarded recovery: %v", got)
	}
}

func TestHelperStopWaitsForLegacyDNSSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session := &retainedReadySession{fakeSession: &fakeSession{}}
		dns := &fakeSystemDNS{}
		s := &server{opts: ServeOptions{Session: session, DNS: dns, FirstHold: time.Hour}}
		defer s.disarmLease()
		if _, message := s.dispatch(t.Context(), helperStartRequest(t)); message != "" {
			t.Fatal(message)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		finishSet := sync.OnceFunc(func() { close(release) })
		defer finishSet()
		dns.onSet = func() error {
			close(entered)
			<-release
			return dns.call("set completed")
		}
		restored := make(chan struct{})
		dns.onRestore = func() { close(restored) }
		background := make(chan error, 1)
		go func() { background <- session.ready() }()
		<-entered

		stopped := make(chan string, 1)
		go func() {
			_, message := s.dispatch(t.Context(), Request{Method: "stop"})
			stopped <- message
		}()
		synctest.Wait()
		select {
		case <-restored:
			t.Fatal("DNS was restored while Set was still running")
		default:
		}
		finishSet()
		if message := <-stopped; message != "" {
			t.Fatal(message)
		}
		if err := <-background; !errors.Is(err, context.Canceled) {
			t.Fatalf("background readiness returned %v, want context.Canceled", err)
		}
		want := []string{"repair", "set", "set", "set completed", "restore"}
		if got := dns.recorded(); !slices.Equal(got, want) || s.dnsTUN.Load() {
			t.Fatalf("DNS restoration did not follow the legacy setter: %v", got)
		}
	})
}

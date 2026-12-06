// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"pipe/internal/clientctl"
	"pipe/internal/config"
	"pipe/internal/failover"
	"pipe/internal/link"
	"pipe/internal/localfile"
	"pipe/internal/sysdns"
)

func TestRunClientOptions(t *testing.T) {
	dir := t.TempDir()
	profile := link.Profile{Host: "origin.example", CDN: "cdn.example", Name: "laptop",
		Seed: [32]byte{1}, PublicKey: [32]byte{2}}
	raw, err := profile.Encode()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := localfile.WritePrivate(path, []byte(body)); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("laptop.link", raw+"\n")
	write("default.link", raw+"\n")
	yaml := write("pipe.yaml", "server: laptop\nmode: global\ntun: true\nipv6: false\nrules:\n  - remote.example -> proxy\n")
	direct := write("direct.yaml", "mode: direct\nrules:\n  - blocked.example -> block\n")
	directWithProxy := write("proxy.yaml", "mode: direct\nrules:\n  - remote.example -> proxy\n")
	t.Setenv("PIPE_PROFILE_DIR", dir)

	for _, tc := range []struct {
		name string
		args []string
		want clientctl.Options
	}{
		{"protected link file", []string{"--link-file", filepath.Join(dir, "laptop.link")},
			clientctl.Options{Profile: profile, Mode: config.Smart, IPv6: true, Tier: failover.Auto,
				Listen: config.DefaultListen, LogLevel: "warn"}},
		{"link and flags", []string{"--mode", "global", raw, "--listen", "[::1]:9876", "--system-proxy",
			"--tier", "rescue", "--relay", "relay.example", "--log", "debug", "--test-ca", dir, "--test-address", "10.20.30.40",
			"--test-hosts", "EXAMPLE.COM.=::ffff:192.0.2.1", "--test-hosts", "example.net=2001:db8::1"},
			clientctl.Options{Profile: profile, Relay: "relay.example", Mode: config.Global, IPv6: true, Listen: "[::1]:9876",
				SystemProxy: true, Tier: failover.Rescue, LogLevel: "debug", TestCAFile: filepath.Join(dir, "ca.pem"),
				TestAddress: netip.MustParseAddr("10.20.30.40"), TestHosts: map[string]netip.Addr{
					"example.com": netip.MustParseAddr("192.0.2.1"), "example.net": netip.MustParseAddr("2001:db8::1"),
				}}},
		{"YAML preferences", []string{yaml, "--profile-dir", dir},
			clientctl.Options{Profile: profile, Mode: config.Global, TUN: true, Tier: failover.Auto,
				Listen: config.DefaultListen, LogLevel: "warn", Rules: []config.Rule{{Field: "domain", Match: "remote.example", Action: "proxy"}}}},
		{"flags override YAML", []string{yaml, "--mode", "direct", "--tun=false", "--relay="},
			clientctl.Options{Profile: profile, Mode: config.Direct, Tier: failover.Auto, Listen: config.DefaultListen,
				LogLevel: "warn", Rules: []config.Rule{{Field: "domain", Match: "remote.example", Action: "proxy"}}}},
		{"direct with no profile", []string{direct},
			clientctl.Options{Mode: config.Direct, IPv6: true, Tier: failover.Auto, Listen: config.DefaultListen,
				LogLevel: "warn", Rules: []config.Rule{{Field: "domain", Match: "blocked.example", Action: "block"}}}},
		{"direct with a proxy rule loads the default profile", []string{directWithProxy},
			clientctl.Options{Profile: profile, Mode: config.Direct, IPv6: true, Tier: failover.Auto, Listen: config.DefaultListen,
				LogLevel: "warn", Rules: []config.Rule{{Field: "domain", Match: "remote.example", Action: "proxy"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseClientOptions(tc.args)
			if err != nil {
				t.Fatal(err)
			}
			tc.want.TUNOnly, tc.want.RulesInDirect = true, true
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("options %+v, want %+v", got, tc.want)
			}
		})
	}
	if _, err := parseClientOptions([]string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("--help: %v", err)
	}
	if _, err := parseClientOptions([]string{raw, "--test-address", "bad"}); err == nil {
		t.Fatal("accepted a malformed test address")
	}
}

func TestClientReadsLinkFromStdin(t *testing.T) {
	profile := link.Profile{Host: "origin.example", Name: "laptop", Seed: [32]byte{1}, PublicKey: [32]byte{2}}
	raw, err := profile.Encode()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "stdin")
	if err := os.WriteFile(path, []byte(raw+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	stdin := os.Stdin
	os.Stdin = in
	t.Cleanup(func() { os.Stdin = stdin })
	got, err := parseClientOptions([]string{"-"})
	if err != nil || got.Profile != profile {
		t.Fatalf("stdin link read failed: %v", err)
	}
}

func TestRunClientPrintsRelayChanges(t *testing.T) {
	var stderr bytes.Buffer
	report := printRelayChanges(&stderr)
	report("", "")
	for _, state := range []string{"", "pending", "pending", "via", "via", "pending", "via", "direct", "direct", "", "direct"} {
		report("relay.example", state)
	}
	report("", "")
	want := "Relay relay.example: in use\n" +
		"Relay relay.example: in use\n" +
		"Relay relay.example: not reachable, going direct\n" +
		"Relay relay.example: not reachable, going direct\n"
	if got := stderr.String(); got != want {
		t.Fatalf("stderr %q, want %q", got, want)
	}
}

func TestRunClientReportsFlagErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct.yaml")
	if err := os.WriteFile(path, []byte("mode: direct\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flag, value, want string
	}{
		{"--test-address", "127.0.0.1", "--test-address requires --test-ca and a loopback or private IP address"},
		{"--test-hosts", "example.test=127.0.0.1", "--test-hosts requires --test-ca"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := runClient(ctx, []string{path, tc.flag, tc.value})
			if err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunClientRequiresPathForPrivateACLMigration(t *testing.T) {
	err := runClient(t.Context(), []string{"--migrate-private"})
	if err == nil || err.Error() != "--migrate-private requires a file path" {
		t.Fatalf("migration argument error: %v", err)
	}
}

type fakeClientSession struct {
	calls      *[]string
	startErr   error
	lastError  string
	listen     string
	servers    func() []netip.AddrPort
	onStopped  func()
	afterReady func()
	beforeStop func()
	ready      func() error
	open       bool
}

func (s *fakeClientSession) StartWithReady(_ clientctl.Options, ready func() error) error {
	*s.calls = append(*s.calls, "start")
	if s.startErr != nil {
		return s.startErr
	}
	s.ready = ready
	s.open = true
	if err := ready(); err != nil {
		s.closeEngine()
		return err
	}
	s.afterReady()
	return nil
}

func (s *fakeClientSession) closeEngine() {
	*s.calls = append(*s.calls, "close engine")
	s.open = false
}

func (s *fakeClientSession) Stop() error {
	if s.beforeStop != nil {
		s.beforeStop()
	}
	*s.calls = append(*s.calls, "stop")
	if s.open {
		s.closeEngine()
	}
	return nil
}

func (s *fakeClientSession) Status() clientctl.Status {
	return clientctl.Status{LastError: s.lastError, Listen: s.listen}
}

func (s *fakeClientSession) SetLANDNSServers(servers func() []netip.AddrPort) {
	*s.calls = append(*s.calls, "provide LAN DNS")
	s.servers = servers
}

func (s *fakeClientSession) SetOnStopped(stopped func()) { s.onStopped = stopped }

type retryingClientSession struct {
	fakeClientSession
	retrying chan context.Context
}

func (s *retryingClientSession) StartWithReadyContext(ctx context.Context, _ clientctl.Options, ready func() error) error {
	if err := ready(); !errors.Is(err, sysdns.ErrNoNetworkServices) {
		return err
	}
	s.retrying <- ctx
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Hour):
		return sysdns.ErrNoNetworkServices
	}
}

type fakeClientDNS struct {
	calls                         *[]string
	repairErr, setErr, restoreErr error
	repairResults                 []error
}

func (d *fakeClientDNS) Repair() error {
	*d.calls = append(*d.calls, "repair DNS")
	if len(d.repairResults) > 0 {
		err := d.repairResults[0]
		d.repairResults = d.repairResults[1:]
		return err
	}
	return d.repairErr
}
func (d *fakeClientDNS) Set() error {
	*d.calls = append(*d.calls, "set DNS")
	return d.setErr
}
func (d *fakeClientDNS) Restore() error {
	*d.calls = append(*d.calls, "restore DNS")
	return d.restoreErr
}
func (d *fakeClientDNS) Servers() []netip.AddrPort {
	return []netip.AddrPort{netip.MustParseAddrPort("[fe80::1%en0]:53")}
}

type contextClientDNS struct {
	fakeClientDNS
	setContext func(context.Context) error
}

func (d *contextClientDNS) SetContext(ctx context.Context) error { return d.setContext(ctx) }

func TestRunClientDNSLifecycle(t *testing.T) {
	failure := errors.New("test failure")
	for _, tc := range []struct {
		name         string
		startErr     error
		dns          fakeClientDNS
		endsOnItsOwn bool
		failoverErr  error
		want         []string
		wantErr      string
		ready        bool
	}{
		{name: "cancellation", ready: true,
			want: []string{"repair DNS", "provide LAN DNS", "start", "set DNS", "stop", "close engine", "restore DNS"}},
		{name: "pending absent services", dns: fakeClientDNS{repairErr: sysdns.ErrNetworkServicesPending}, ready: true,
			want: []string{"repair DNS", "provide LAN DNS", "start", "set DNS", "stop", "close engine", "restore DNS"}},
		{name: "failed rebuild", endsOnItsOwn: true, ready: true, wantErr: "rebuild failed",
			want: []string{"repair DNS", "provide LAN DNS", "start", "set DNS", "close engine", "restore DNS", "stop"}},
		{name: "failed failover", failoverErr: failure, ready: true, wantErr: "test failure",
			want: []string{"repair DNS", "provide LAN DNS", "start", "set DNS", "stop", "close engine", "restore DNS"}},
		{name: "failed set", dns: fakeClientDNS{setErr: failure}, wantErr: "set system DNS",
			want: []string{"repair DNS", "provide LAN DNS", "start", "set DNS", "close engine", "stop", "repair DNS"}},
		{name: "failed restore", dns: fakeClientDNS{restoreErr: failure}, ready: true, wantErr: "restore system DNS",
			want: []string{"repair DNS", "provide LAN DNS", "start", "set DNS", "stop", "close engine", "restore DNS"}},
		{name: "failed start", startErr: failure, wantErr: "test failure",
			want: []string{"repair DNS", "provide LAN DNS", "start", "stop"}},
		{name: "failed repair", dns: fakeClientDNS{repairErr: failure}, wantErr: "repair system DNS",
			want: []string{"repair DNS"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			var stderr bytes.Buffer
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ctl := &fakeClientSession{calls: &calls, startErr: tc.startErr}
			failoverErrors := make(chan error, 1)
			ctl.afterReady = func() {
				switch {
				case tc.endsOnItsOwn:
					ctl.closeEngine()
					ctl.lastError = "rebuild failed"
					ctl.onStopped()
				case tc.failoverErr != nil:
					failoverErrors <- tc.failoverErr
				default:
					cancel()
				}
			}
			tc.dns.calls = &calls
			err := runClientSession(ctx, ctl, clientctl.Options{TUN: true}, &tc.dns, failoverErrors, &stderr)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			}
			if !slices.Equal(calls, tc.want) || ctl.open {
				t.Fatalf("lifecycle %v, want %v", calls, tc.want)
			}
			if slices.Contains(tc.want, "provide LAN DNS") && (ctl.servers == nil || !slices.Equal(ctl.servers(), tc.dns.Servers())) {
				t.Fatal("LAN DNS provider was lost")
			}
			var wantOutput string
			if tc.ready {
				wantOutput = "Client started in TUN mode\n"
			}
			if stderr.String() != wantOutput {
				t.Fatalf("stderr %q, want %q", stderr.String(), wantOutput)
			}
		})
	}
}

func TestRunClientHoldsDNSOwnerThroughTeardown(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("flock-based ownership is available on Darwin and Linux")
	}
	path := filepath.Join(t.TempDir(), "dns.armed")
	const snapshot = `{"saved":{"services":[{"name":"Wi-Fi","automatic":true}],"resolver":"` + sysdns.TUNDNSAddress + `"}}`
	if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
		t.Fatal(err)
	}
	otherOwner := sysdns.New(sysdns.Networksetup{}, path)
	assertOwned := func(operation string) {
		t.Helper()
		release, err := otherOwner.TryAcquireOwner()
		if release != nil {
			release()
		}
		if !errors.Is(err, sysdns.ErrDNSOwned) {
			t.Errorf("competing DNS owner during %s got %v, want %v", operation, err, sysdns.ErrDNSOwned)
		}
	}
	var writes []string
	live := sysdns.TUNDNSAddress
	dns := sysdns.New(sysdns.Networksetup{Run: func(name string, args ...string) (string, error) {
		assertOwned(name + " " + strings.Join(args, " "))
		if name == "/usr/sbin/networksetup" {
			switch args[0] {
			case "-listallnetworkservices":
				return "An asterisk (*) denotes a network service is disabled.\nWi-Fi\n", nil
			case "-getdnsservers":
				if live == "Empty" {
					return "There aren't any DNS Servers set on Wi-Fi.\n", nil
				}
				return live + "\n", nil
			case "-setdnsservers":
				live = args[2]
				writes = append(writes, live)
			}
		}
		return "", nil
	}}, path)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls []string
	ctl := &fakeClientSession{
		calls: &calls,
		afterReady: func() {
			assertOwned("running session")
			cancel()
		},
		beforeStop: func() { assertOwned("controller stop") },
	}
	var stderr bytes.Buffer
	if err := runClientSession(ctx, ctl, clientctl.Options{TUN: true}, dns, nil, &stderr); err != nil {
		t.Fatal(err)
	}
	if want := []string{"Empty", sysdns.TUNDNSAddress, "Empty"}; !slices.Equal(writes, want) {
		t.Fatalf("DNS writes = %v, want startup repair, apply, and restore (%v)", writes, want)
	}
	release, err := otherOwner.TryAcquireOwner()
	if err != nil {
		t.Fatalf("DNS lock still held after teardown: %v", err)
	}
	release()
}

func TestRunClientRetriesStartupDNSRepair(t *testing.T) {
	for _, repairErr := range []error{sysdns.ErrNoNetworkServices, sysdns.ErrServicesChanged} {
		t.Run(repairErr.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				var stderr bytes.Buffer
				ctl := &fakeClientSession{calls: &calls, afterReady: cancel}
				dns := &fakeClientDNS{calls: &calls, repairResults: []error{fmt.Errorf("repair inventory: %w", repairErr)}}
				started := time.Now()
				if err := runClientSession(ctx, ctl, clientctl.Options{TUN: true}, dns, nil, &stderr); err != nil {
					t.Fatal(err)
				}
				if elapsed := time.Since(started); elapsed != time.Second {
					t.Fatalf("startup took %v, want the first one-second repair delay", elapsed)
				}
				want := []string{"repair DNS", "repair DNS", "provide LAN DNS", "start", "set DNS", "stop", "close engine", "restore DNS"}
				if !slices.Equal(calls, want) || ctl.open {
					t.Fatalf("lifecycle %v, want %v", calls, want)
				}
			})
		})
	}
}

func TestRunClientCancelsStartupDNSRepairRetry(t *testing.T) {
	for _, repairErr := range []error{sysdns.ErrNoNetworkServices, sysdns.ErrServicesChanged} {
		t.Run(repairErr.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				var stderr bytes.Buffer
				ctl := &fakeClientSession{calls: &calls, afterReady: cancel}
				dns := &fakeClientDNS{calls: &calls, repairErr: fmt.Errorf("repair inventory: %w", repairErr)}
				done := make(chan error, 1)
				go func() {
					done <- runClientSession(ctx, ctl, clientctl.Options{TUN: true}, dns, nil, &stderr)
				}()
				synctest.Wait()
				select {
				case err := <-done:
					t.Fatalf("startup returned before the repair retry, error %v", err)
				default:
				}

				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("startup error = %v, want cancellation", err)
					}
				default:
					t.Fatal("startup remained blocked after cancellation")
				}
				if want := []string{"repair DNS"}; !slices.Equal(calls, want) || stderr.Len() != 0 {
					t.Fatalf("lifecycle %v, want %v. stderr = %q", calls, want, stderr.String())
				}
			})
		})
	}
}

func TestRunClientCancelsInFlightStartupDNSRepair(t *testing.T) {
	for _, tc := range []struct {
		name string
		read int
	}{
		{name: "first inventory", read: 1},
		{name: "retry inventory", read: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "dns.armed")
				const snapshot = `{"saved":{"services":[{"name":"Wi-Fi","automatic":true}],"resolver":"` + sysdns.TUNDNSAddress + `"}}`
				if err := os.WriteFile(path, []byte(snapshot), 0600); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				started := make(chan struct{})
				reads := 0
				dns := sysdns.New(sysdns.Networksetup{RunContext: func(ctx context.Context, name string, args ...string) (string, error) {
					if name != "/usr/sbin/networksetup" || !slices.Equal(args, []string{"-listallnetworkservices"}) {
						t.Errorf("unexpected repair command %s %v", name, args)
						return "", errors.New("unexpected repair command")
					}
					reads++
					if reads < tc.read {
						return "An asterisk (*) denotes a network service is disabled.\n", nil
					}
					close(started)
					timer := time.NewTimer(5 * time.Second)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return "", ctx.Err()
					case <-timer.C:
						return "", context.DeadlineExceeded
					case <-t.Context().Done():
						return "", t.Context().Err()
					}
				}}, path)
				var calls []string
				var stderr bytes.Buffer
				ctl := &fakeClientSession{calls: &calls, afterReady: cancel}
				done := make(chan error, 1)
				go func() {
					done <- runClientSession(ctx, ctl, clientctl.Options{TUN: true}, dns, nil, &stderr)
				}()
				select {
				case <-started:
				case err := <-done:
					t.Fatalf("startup returned before the repair command began: %v", err)
				}
				cancel()
				synctest.Wait()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("startup returned %v, want context.Canceled", err)
					}
				default:
					t.Fatal("startup waited for the repair command timeout after cancellation")
				}
				if len(calls) != 0 || reads != tc.read || stderr.Len() != 0 {
					t.Fatalf("after cancellation, controller calls = %v, reads = %d, stderr = %q", calls, reads, stderr.String())
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != snapshot {
					t.Fatalf("canceled startup changed the snapshot: %s, %v", got, err)
				}
			})
		})
	}
}

func TestRunClientDNSCleanupAfterFirstApply(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wantErr error
	}{
		{name: "committed apply"},
		{name: "failed apply", wantErr: errors.New("DNS apply failed")},
		{name: "canceled apply", wantErr: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			var stderr bytes.Buffer
			ctl := &fakeClientSession{calls: &calls, afterReady: cancel}
			dns := &contextClientDNS{
				fakeClientDNS: fakeClientDNS{calls: &calls},
				setContext: func(context.Context) error {
					calls = append(calls, "set DNS with context")
					if tc.wantErr == context.Canceled {
						cancel()
						// Model a setter completing as the session is canceled.
						return nil
					}
					return tc.wantErr
				},
			}
			if err := runClientSession(ctx, ctl, clientctl.Options{TUN: true}, dns, nil, &stderr); !errors.Is(err, tc.wantErr) {
				t.Fatalf("session error = %v, want %v", err, tc.wantErr)
			}
			want := []string{"repair DNS", "provide LAN DNS", "start", "set DNS with context"}
			if tc.wantErr == nil {
				want = append(want, "stop", "close engine", "restore DNS")
			} else {
				want = append(want, "close engine", "stop", "repair DNS")
			}
			if !slices.Equal(calls, want) || ctl.open {
				t.Fatalf("lifecycle %v, want %v", calls, want)
			}
		})
	}
}

func TestRunClientCancelsInitialDNSRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls []string
		var stderr bytes.Buffer
		ctl := &retryingClientSession{
			fakeClientSession: fakeClientSession{calls: &calls},
			retrying:          make(chan context.Context, 1),
		}
		dns := &fakeClientDNS{calls: &calls, setErr: sysdns.ErrNoNetworkServices}
		done := make(chan error, 1)
		go func() {
			done <- runClientSession(ctx, ctl, clientctl.Options{TUN: true}, dns, nil, &stderr)
		}()
		synctest.Wait()
		select {
		case startCtx := <-ctl.retrying:
			if startCtx != ctx {
				t.Fatal("startup did not receive the CLI context")
			}
		default:
			t.Fatal("startup did not enter the initial DNS retry")
		}
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("session error = %v, want cancellation", err)
			}
		default:
			t.Fatal("startup remained blocked after CLI cancellation")
		}
		want := []string{"repair DNS", "provide LAN DNS", "set DNS", "stop", "repair DNS"}
		if !slices.Equal(calls, want) || stderr.Len() != 0 {
			t.Fatalf("lifecycle = %v, want %v. stderr = %q", calls, want, stderr.String())
		}
	})
}

func TestRunClientCancelsBackgroundDNSBeforeStop(t *testing.T) {
	for _, tc := range []struct {
		name        string
		failoverErr error
	}{
		{name: "context cancellation"},
		{name: "failover error", failoverErr: errors.New("failover stopped")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				var stderr bytes.Buffer
				var setCalls atomic.Int32
				retryStarted := make(chan context.Context, 1)
				retryDone := make(chan error, 1)
				failoverErrors := make(chan error, 1)
				var retryCtx context.Context
				dns := &contextClientDNS{
					fakeClientDNS: fakeClientDNS{calls: &calls},
					setContext: func(ctx context.Context) error {
						if setCalls.Add(1) == 2 {
							retryStarted <- ctx
							<-ctx.Done()
							// Model subprocess cleanup after cancellation.
							time.Sleep(time.Millisecond)
							return ctx.Err()
						}
						return nil
					},
				}
				ctl := &fakeClientSession{calls: &calls}
				ctl.afterReady = func() {
					go func() { retryDone <- ctl.ready() }()
					synctest.Wait()
					select {
					case retryCtx = <-retryStarted:
					default:
						t.Fatal("background readiness did not enter SetContext")
					}
					if tc.failoverErr != nil {
						failoverErrors <- tc.failoverErr
					} else {
						cancel()
					}
				}
				ctl.beforeStop = func() {
					if retryCtx == nil || retryCtx.Err() != context.Canceled {
						t.Error("Stop ran before the background DNS context was canceled")
					}
				}

				if err := runClientSession(ctx, ctl, clientctl.Options{TUN: true}, dns, failoverErrors, &stderr); !errors.Is(err, tc.failoverErr) {
					t.Fatalf("session error %v, want %v", err, tc.failoverErr)
				}
				synctest.Wait()
				select {
				case err := <-retryDone:
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("background readiness returned %v, want cancellation", err)
					}
				default:
					t.Fatal("session returned before background DNS setup finished")
				}
				if err := ctl.ready(); !errors.Is(err, context.Canceled) {
					t.Fatalf("readiness after shutdown returned %v, want cancellation", err)
				}
				if n := setCalls.Load(); n != 2 {
					t.Fatalf("SetContext called %d times, want two", n)
				}
				want := []string{"repair DNS", "provide LAN DNS", "start", "stop", "close engine", "restore DNS"}
				if !slices.Equal(calls, want) {
					t.Fatalf("lifecycle %v, want %v", calls, want)
				}
				if got, want := stderr.String(), "Client started in TUN mode\n"; got != want {
					t.Fatalf("stderr %q, want %q", got, want)
				}
			})
		})
	}
}

func TestRunClientStopsOnCancel(t *testing.T) {
	for _, tc := range []struct {
		name, listen, actual string
	}{
		{"explicit listen address", "127.0.0.1:9000", "127.0.0.1:9000"},
		{"empty listen address", "", config.DefaultListen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			var stderr bytes.Buffer
			ctl := &fakeClientSession{calls: &calls, afterReady: cancel, listen: tc.actual}
			if err := runClientSession(ctx, ctl, clientctl.Options{Listen: tc.listen}, nil, nil, &stderr); err != nil {
				t.Fatal(err)
			}
			if want := []string{"start", "stop", "close engine"}; !slices.Equal(calls, want) || ctl.open {
				t.Fatalf("lifecycle %v, want %v", calls, want)
			}
			if got, want := stderr.String(), "Client listening on "+tc.actual+"\n"; got != want {
				t.Fatalf("stderr %q, want %q", got, want)
			}
		})
	}
}

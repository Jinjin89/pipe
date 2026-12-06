// SPDX-License-Identifier: GPL-3.0-or-later

package desktop

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"pipe/internal/clientctl"
	"pipe/internal/helper"
)

func TestRunAutoConnectCanceledAfterStarted(t *testing.T) {
	e, h := newTUNEnv(t, helper.StateOK)
	if err := e.srv.store.Update(func(d *appData) {
		d.Settings.TUN, d.Settings.ConnectOnLaunch = true, true
	}); err != nil {
		t.Fatal(err)
	}
	helperStarted, release := make(chan context.Context, 1), make(chan struct{})
	defer close(release)
	ready := make(chan *App, 1)
	opts := AppOptions{Config: e.srv.cfg, Background: true, Started: func(a *App) { ready <- a }}
	opts.Helper = &pendingStartHelper{fakeHelper: h, started: helperStarted, release: release}
	type contextKey struct{}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), contextKey{}, "app"))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, opts) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run exited before Started: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("Started was blocked by auto-connect")
	}
	select {
	case startCtx := <-helperStarted:
		if startCtx.Value(contextKey{}) != "app" {
			t.Fatal("Helper.StartContext did not inherit the app context")
		}
	case err := <-done:
		t.Fatalf("Run exited before auto-connect: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("auto-connect did not reach Helper.StartContext")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run remained blocked after context cancellation")
	}
	if st := h.Status(); h.stops != 1 || !tunStopped(st) {
		t.Fatalf("Helper stops = %d, status = %+v", h.stops, st)
	}
	entries, _ := opts.Logs.Since(0, 20)
	for _, entry := range entries {
		if strings.Contains(entry.Message, "Couldn't connect at start") {
			t.Fatalf("auto-connect cancellation was logged as an error: %s", entry.Message)
		}
	}
}

func TestRunAutoConnectRespectsDisconnectInStarted(t *testing.T) {
	for _, test := range []struct {
		name       string
		reattached bool
		registered int
	}{
		{"reattached TUN", true, 0},
		{"fresh auto-connect", false, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			e, h := newTUNEnv(t, helper.StateOK)
			if test.reattached {
				h.state = clientctl.StateOn
			}
			if err := e.srv.store.Update(func(d *appData) {
				d.Settings.TUN, d.Settings.ConnectOnLaunch = true, true
			}); err != nil {
				t.Fatal(err)
			}
			helperStarted, release := make(chan context.Context, 1), make(chan struct{})
			defer close(release)
			type startupResult struct {
				server     *Server
				via        string
				registered int
				err        error
			}
			started := make(chan startupResult, 1)
			opts := AppOptions{Config: e.srv.cfg, Background: true, Started: func(a *App) {
				s := a.Server()
				s.connectMu.Lock()
				registered := len(s.pendingConnects)
				s.connectMu.Unlock()
				via := s.getVia()
				started <- startupResult{s, via, registered, s.Disconnect()}
			}}
			opts.Helper = &pendingStartHelper{fakeHelper: h, started: helperStarted, release: release}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- Run(ctx, opts) }()
			var result startupResult
			select {
			case result = <-started:
			case err := <-done:
				t.Fatalf("Run exited before Disconnect: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("Started did not complete Disconnect")
			}
			if result.err != nil || result.registered != test.registered || (result.via == viaTUN) != test.reattached {
				t.Fatalf("Disconnect error=%v, pre-Disconnect via=%q, registered=%d", result.err, result.via, result.registered)
			}
			if test.reattached {
				select {
				case <-helperStarted:
					t.Fatal("auto-connect restarted the disconnected TUN")
				case <-time.After(200 * time.Millisecond):
				}
			} else {
				limit := time.NewTimer(2 * time.Second)
				defer limit.Stop()
				for {
					result.server.connectMu.Lock()
					pending := len(result.server.pendingConnects)
					result.server.connectMu.Unlock()
					if pending == 0 {
						break
					}
					select {
					case <-helperStarted:
						t.Fatal("auto-connect started after its registration was canceled")
					case <-result.server.Changes():
					case <-limit.C:
						t.Fatal("canceled launch attempt did not clear its registration")
					}
				}
			}
			if st := result.server.Snapshot(); st.State != clientctl.StateOff || st.Via != "" {
				t.Fatalf("auto-connect changed the acknowledged Off status: %+v", st)
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Run did not shut down")
			}
			if len(h.started) != 0 {
				t.Fatal("auto-connect issued a Helper Start after Disconnect")
			}
		})
	}
}

func TestNativeQuitWaitsForProxyRestoration(t *testing.T) {
	e, _ := newTUNEnv(t, helper.StateOK)
	if err := e.srv.Connect(); err != nil {
		t.Fatal(err)
	}
	a := &App{opts: AppOptions{Config: e.srv.cfg}, srv: e.srv, quit: make(chan struct{})}
	e.proxy.restoreErr = errors.New("fixture restore failure")
	if a.Quit() {
		t.Fatal("native Quit allowed termination after restoration failed")
	}
	select {
	case <-a.quit:
		t.Fatal("native Quit signaled process exit while OS proxy still pointed at Pipe")
	default:
	}
	if e.ctl.Status().State != clientctl.StateOn || e.srv.getVia() != viaProxy || !e.srv.cfg.Proxy.Armed() {
		t.Fatal("native Quit lost the local listener or recovery snapshot")
	}
	entries, _ := e.srv.cfg.Logs.Since(0, 20)
	if len(entries) == 0 || !strings.Contains(entries[len(entries)-1].Message, "fixture restore failure") {
		t.Fatal("native Quit did not log the restore failure")
	}
	e.proxy.restoreErr = nil
	if !a.Quit() {
		t.Fatal("native Quit refused termination after restoration succeeded")
	}
	select {
	case <-a.quit:
	default:
		t.Fatal("native Quit did not signal exit after restoring the proxy")
	}
	if e.ctl.Status().State != clientctl.StateOff || e.proxy.state != "orig" || e.srv.cfg.Proxy.Armed() {
		t.Fatal("native Quit failed to restore proxy settings and stop the listener")
	}
	a.srv.mu.Lock()
	defer a.srv.mu.Unlock()
	if st := snapshotPromptly(t, a.srv); st.State != clientctl.StateOff || st.Via != "" || st.SystemProxy != "off" {
		t.Fatalf("cached Snapshot after native Quit = %+v", st)
	}
}

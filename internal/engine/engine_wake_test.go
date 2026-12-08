// SPDX-License-Identifier: GPL-3.0-or-later

//go:build with_quic

package engine

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestDialProbeOutboundMarksFastDial(t *testing.T) {
	const host, port = "trace.example", 443
	destination := M.ParseSocksaddrHostPort(host, port)
	dialFailure := errors.New("dial failed")
	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "success"},
		{name: "failure", err: dialFailure},
		{name: "deadline", err: context.DeadlineExceeded},
		{name: "cancellation", err: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				type parentKey struct{}
				deadline := time.Now().Add(time.Second)
				parent, cancel := context.WithDeadline(context.WithValue(t.Context(), parentKey{}, "parent"), deadline)
				defer cancel()
				client, peer := net.Pipe()
				defer client.Close()
				defer peer.Close()
				wantProbe := true
				base := wakeTestFastOutbound{dial: func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
					if network != "tcp" || target != destination {
						t.Fatalf("dialed %s %s, want tcp %s", network, target, destination)
					}
					if got, ok := ctx.Deadline(); !ok || got != deadline || ctx.Value(parentKey{}) != "parent" {
						t.Fatal("dial lost parent deadline or value")
					}
					if got := ctx.Value(probeContextKey{}) == true; got != wantProbe {
						t.Fatalf("probe marker = %t, want %t", got, wantProbe)
					}
					switch test.err {
					case nil:
						return client, nil
					case context.Canceled:
						cancel()
						return nil, ctx.Err()
					case context.DeadlineExceeded:
						<-ctx.Done()
						return nil, ctx.Err()
					default:
						return nil, test.err
					}
				}}
				relay := newRelayState(Relay{Host: "192.0.2.2", Tags: []string{"fast"}})
				relay.fastStalled = true
				var observed []error
				fast := &observedFast{fastOutbound: base, relay: relay, observe: func(err error) {
					observed = append(observed, err)
				}}
				instance := &Instance{ctx: service.ContextWith[adapter.OutboundManager](t.Context(), fastTestOutboundManager{detour: fast})}
				ctx := instance.ProbeContext(parent)
				conn, err := DialProbeOutbound(ctx, "fast", host, port)
				if !errors.Is(err, test.err) || (conn == client) != (test.err == nil) {
					t.Fatalf("DialProbeOutbound returned (%v, %v), want error %v", conn, err, test.err)
				}
				if len(observed) != 0 {
					t.Fatalf("probe reported dial results %v", observed)
				}
				if got, want := relay.retryAt.After(time.Now()), test.err == context.DeadlineExceeded; got != want {
					t.Errorf("relay entered cooldown = %t, want %t", got, want)
				}
				if test.err == nil || test.err == dialFailure {
					wantProbe = false
					_, _ = fast.DialContext(ctx, "tcp", destination)
					if test.err == nil && len(observed) != 0 {
						t.Errorf("local stream open reported %v, want no observation", observed)
					}
					if test.err != nil && (len(observed) != 1 || !errors.Is(observed[0], test.err)) {
						t.Errorf("unmarked dial reported %v, want [%v]", observed, test.err)
					}
				}
			})
		})
	}
}

type wakeTestFastOutbound struct {
	fastOutbound
	dial func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (o wakeTestFastOutbound) DialContext(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
	return o.dial(ctx, network, target)
}

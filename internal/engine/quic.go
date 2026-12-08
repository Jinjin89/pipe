// SPDX-License-Identifier: GPL-3.0-or-later
//go:build with_quic

package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func registerQUIC(in *inbound.Registry, out *outbound.Registry, reloads map[string]*reloadableInbound, options Options, relay *relayState, generation *atomic.Uint64, sessions ...*deviceSessions) {
	var admission *deviceSessions
	if len(sessions) != 0 {
		admission = sessions[0]
	}
	registerInbound(in, reloads, admission, C.TypeHysteria2, hysteria2.NewInbound)
	outbound.Register(out, C.TypeHysteria2,
		func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, opts option.Hysteria2OutboundOptions) (adapter.Outbound, error) {
			base, err := newFastOutbound(ctx, router, logger, tag, opts, relay)
			if err != nil {
				return nil, err
			}
			outboundGeneration := generation
			if tag != "fast" || outboundGeneration == nil {
				outboundGeneration = new(atomic.Uint64)
				outboundGeneration.Store(1)
			}
			genCtx, genCancel := context.WithCancel(ctx)
			wrapped := &observedFast{
				fastOutbound: base, observe: options.ObserveFastDial, generation: outboundGeneration,
				traffic: options.ObserveTraffic, demand: options.ObserveFastDemand,
				progress: options.ObserveFastProgress, failure: options.ObserveFastFailure,
				parentCtx: ctx, genCtx: genCtx, genCancel: genCancel,
			}
			if relay.enabledFast(tag, opts) {
				wrapped.relay = relay
			}
			return wrapped, nil
		})
}

type fastOutbound interface {
	adapter.OutboundWithMultiplex
	adapter.InterfaceUpdateListener
	adapter.IdleConnectionKeeper
	adapter.Lifecycle
}

// observedFast preserves name-based dialing and reports foreground liveness.
type observedFast struct {
	fastOutbound
	observe    func(error)
	relay      *relayState
	generation *atomic.Uint64
	traffic    func()
	demand     func(uint64)
	progress   func(uint64)
	failure    func(uint64, error)

	// Open snapshots wait for a generation change and its native client
	// close to finish. The reset lock is released before any network I/O.
	resetMu   sync.RWMutex
	genMu     sync.RWMutex
	parentCtx context.Context
	genCtx    context.Context
	genCancel context.CancelFunc
}

func (o *observedFast) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	err := o.fastOutbound.Start(stage, scope)
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			o.resetMu.Lock()
			defer o.resetMu.Unlock()
			o.genMu.Lock()
			defer o.genMu.Unlock()
			if o.genCancel != nil {
				o.genCancel()
			}
			return nil
		})
	}
	return err
}

func (o *observedFast) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	destination, err := requestedName(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	gen, genCtx := o.begin(ctx)
	dialCtx, finish, err := o.openContext(ctx, gen, genCtx)
	if err != nil {
		return nil, err
	}
	defer finish()
	conn, err := o.fastOutbound.DialContext(dialCtx, network, destination)
	if !o.current(gen) {
		if conn != nil {
			conn.Close()
		}
		return nil, net.ErrClosed
	}
	o.report(ctx, gen, err)
	if err != nil || !o.watch(ctx) {
		return conn, err
	}
	observed := &observedFastConn{ExtendedConn: bufio.NewExtendedConn(conn), conn: conn, activity: fastActivity{outbound: o, generation: gen}}
	readCloser, canCloseRead := conn.(N.ReadCloser)
	writeCloser, canCloseWrite := conn.(N.WriteCloser)
	switch {
	case canCloseRead && canCloseWrite:
		return &observedFastDuplexConn{observedFastReadCloser: observedFastReadCloser{observed, readCloser}, WriteCloser: writeCloser}, nil
	case canCloseRead:
		return &observedFastReadCloser{observed, readCloser}, nil
	case canCloseWrite:
		return &observedFastWriteCloser{observed, writeCloser}, nil
	default:
		return observed, nil
	}
}

func (o *observedFast) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var gen uint64
	conn, err := listenFastPacket(ctx, destination, func(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
		var genCtx context.Context
		gen, genCtx = o.begin(ctx)
		dialCtx, finish, err := o.openContext(ctx, gen, genCtx)
		if err != nil {
			return nil, err
		}
		defer finish()
		return o.fastOutbound.ListenPacket(dialCtx, destination)
	})
	if gen != 0 && !o.current(gen) {
		if conn != nil {
			conn.Close()
		}
		return nil, net.ErrClosed
	}
	o.report(ctx, gen, err)
	if err != nil || !o.watch(ctx) {
		return conn, err
	}
	return &observedFastPacketConn{NetPacketConn: bufio.NewPacketConn(conn), conn: conn, activity: fastActivity{outbound: o, generation: gen}}, nil
}

func (o *observedFast) begin(ctx context.Context) (uint64, context.Context) {
	o.resetMu.RLock()
	o.genMu.RLock()
	genCtx := o.genCtx
	if genCtx == nil {
		genCtx = context.Background()
	}
	gen := uint64(1)
	if o.generation != nil {
		gen = o.generation.Load()
	}
	o.genMu.RUnlock()
	o.resetMu.RUnlock()
	if ctx.Err() == nil && ctx.Value(probeContextKey{}) == nil {
		o.reportDemand(gen)
	}
	return gen, genCtx
}

func (o *observedFast) openContext(ctx context.Context, gen uint64, genCtx context.Context) (context.Context, func(), error) {
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(genCtx, cancel)
	finish := func() {
		stop()
		cancel()
	}
	if genCtx.Err() != nil || !o.current(gen) {
		finish()
		return nil, nil, net.ErrClosed
	}
	if err := dialCtx.Err(); err != nil {
		finish()
		return nil, nil, err
	}
	return dialCtx, finish, nil
}

func (o *observedFast) current(gen uint64) bool {
	return o.generation == nil || o.generation.Load() == gen
}

func (o *observedFast) InterfaceUpdated(ctx context.Context) {
	o.resetGeneration(0, func() { o.fastOutbound.InterfaceUpdated(ctx) })
}

func (o *observedFast) resetGeneration(expected uint64, reset func()) bool {
	o.resetMu.Lock()
	defer o.resetMu.Unlock()
	if _, ok := o.advanceGeneration(expected); !ok {
		return false
	}
	reset()
	return true
}

func (o *observedFast) advanceGeneration(expected uint64) (uint64, bool) {
	o.genMu.Lock()
	defer o.genMu.Unlock()
	gen := uint64(1)
	if o.generation != nil {
		gen = o.generation.Load()
	}
	if expected != 0 && gen != expected {
		return gen, false
	}
	if o.generation != nil {
		gen = o.generation.Add(1)
	}
	if o.genCancel != nil {
		o.genCancel()
	}
	parent := o.parentCtx
	if parent == nil {
		parent = context.Background()
	}
	o.genCtx, o.genCancel = context.WithCancel(parent)
	return gen, true
}

func (o *observedFast) watch(ctx context.Context) bool {
	return ctx.Value(probeContextKey{}) == nil && (o.demand != nil || o.progress != nil || o.failure != nil)
}

func (o *observedFast) reportDemand(gen uint64) {
	if !o.current(gen) {
		return
	}
	if o.demand != nil {
		o.demand(gen)
	} else if o.traffic != nil {
		o.traffic()
	}
}

func (o *observedFast) report(ctx context.Context, gen uint64, err error) {
	if !o.current(gen) {
		return
	}
	ctxErr := ctx.Err()
	// A probe can stop waiting before sing-quic finishes its shared login.
	if o.relay != nil && ctxErr == context.DeadlineExceeded && errors.Is(err, context.DeadlineExceeded) {
		o.relay.fastWaitTimedOut()
	}
	if err == nil || ctxErr != nil || errors.Is(err, context.Canceled) || errors.Is(err, errNamedOnce) || ctx.Value(probeContextKey{}) != nil {
		return
	}
	if o.failure != nil {
		o.failure(gen, err)
	}
	if o.observe != nil {
		o.observe(err)
	}
}

var fastActivityEpoch = time.Now()

type fastActivity struct {
	outbound   *observedFast
	generation uint64
	lastDemand atomic.Int64
	failed     atomic.Bool
	readClosed atomic.Bool
}

func (a *fastActivity) write() {
	if a.outbound.demand == nil {
		return
	}
	now := time.Since(fastActivityEpoch).Nanoseconds() + 1
	for {
		last := a.lastDemand.Load()
		if last != 0 && now-last < int64(2*time.Second) {
			return
		}
		if a.lastDemand.CompareAndSwap(last, now) {
			a.outbound.reportDemand(a.generation)
			return
		}
	}
}

func (a *fastActivity) read(progress bool, err error) {
	if !a.outbound.current(a.generation) {
		return
	}
	if progress {
		a.lastDemand.Store(0)
		if a.outbound.progress != nil {
			a.outbound.progress(a.generation)
		}
	}
	if a.outbound.failure != nil && !a.readClosed.Load() && fastReadFailure(err) && a.failed.CompareAndSwap(false, true) {
		a.outbound.failure(a.generation, err)
	}
}

func fastReadFailure(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
		return false
	}
	var streamErr *quic.StreamError
	if errors.As(err, &streamErr) {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		var idle *quic.IdleTimeoutError
		var handshake *quic.HandshakeTimeoutError
		var transport *quic.TransportError
		return errors.As(err, &idle) || errors.As(err, &handshake) || errors.As(err, &transport)
	}
	// Fast can report an origin's rejection before exposing any payload.
	return !strings.HasPrefix(err.Error(), "remote error: ")
}

type observedFastConn struct {
	N.ExtendedConn
	conn     net.Conn
	activity fastActivity
}

func (c *observedFastConn) Upstream() any { return c.conn }

func (c *observedFastConn) Read(p []byte) (int, error) {
	n, err := c.ExtendedConn.Read(p)
	c.activity.read(n > 0, err)
	return n, err
}

func (c *observedFastConn) ReadBuffer(buffer *buf.Buffer) error {
	size := buffer.Len()
	err := c.ExtendedConn.ReadBuffer(buffer)
	c.activity.read(buffer.Len() > size, err)
	return err
}

func (c *observedFastConn) Write(p []byte) (int, error) {
	c.activity.write()
	return c.ExtendedConn.Write(p)
}

func (c *observedFastConn) WriteBuffer(buffer *buf.Buffer) error {
	c.activity.write()
	return c.ExtendedConn.WriteBuffer(buffer)
}

func (c *observedFastConn) Close() error {
	c.activity.readClosed.Store(true)
	return c.ExtendedConn.Close()
}

type observedFastReadCloser struct {
	*observedFastConn
	readCloser N.ReadCloser
}

func (c *observedFastReadCloser) CloseRead() error {
	c.activity.readClosed.Store(true)
	return c.readCloser.CloseRead()
}

type observedFastWriteCloser struct {
	*observedFastConn
	N.WriteCloser
}

type observedFastDuplexConn struct {
	observedFastReadCloser
	N.WriteCloser
}

type observedFastPacketConn struct {
	N.NetPacketConn
	conn     net.PacketConn
	activity fastActivity
}

func (c *observedFastPacketConn) Upstream() any { return c.conn }

func (c *observedFastPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, address, err := c.NetPacketConn.ReadFrom(p)
	c.activity.read(n > 0 || err == nil, err)
	return n, address, err
}

func (c *observedFastPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	size := buffer.Len()
	address, err := c.NetPacketConn.ReadPacket(buffer)
	c.activity.read(buffer.Len() > size || err == nil, err)
	return address, err
}

func (c *observedFastPacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	waiter, ok := bufio.CreatePacketReadWaiter(c.NetPacketConn)
	if !ok {
		return nil, false
	}
	return &observedFastPacketReadWaiter{PacketReadWaiter: waiter, activity: &c.activity}, true
}

type observedFastPacketReadWaiter struct {
	N.PacketReadWaiter
	activity *fastActivity
}

func (w *observedFastPacketReadWaiter) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	buffer, address, err := w.PacketReadWaiter.WaitReadPacket()
	w.activity.read(err == nil, err)
	return buffer, address, err
}

func (c *observedFastPacketConn) WriteTo(p []byte, address net.Addr) (int, error) {
	c.activity.write()
	return c.NetPacketConn.WriteTo(p, address)
}

func (c *observedFastPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	c.activity.write()
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *observedFastPacketConn) Close() error {
	c.activity.readClosed.Store(true)
	return c.NetPacketConn.Close()
}

func retireFastOutbound(ctx context.Context, out adapter.Outbound, generation *atomic.Uint64, expected uint64) bool {
	if observed, ok := out.(*observedFast); ok {
		return observed.resetGeneration(expected, func() { closeFastOutbound(ctx, observed.fastOutbound) })
	}
	if !advanceFastCounter(generation, expected) {
		return false
	}
	closeFastOutbound(ctx, out)
	return true
}

func closeFastOutbound(ctx context.Context, out adapter.Outbound) {
	switch fast := out.(type) {
	case interface{ retire() }:
		fast.retire()
	case *hysteria2.Outbound:
		// This is the stock client's session close hook. Upstream labels its error "network changed".
		fast.InterfaceUpdated(ctx)
	}
}

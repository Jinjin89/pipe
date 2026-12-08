// SPDX-License-Identifier: GPL-3.0-or-later
//go:build with_quic

package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxdialer "github.com/sagernet/sing-box/common/dialer"
	boxtls "github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestFastObservationDistinguishesTimeoutFromCancellation(t *testing.T) {
	var observed []error
	var failures []error
	fast := observedFast{
		observe: func(err error) { observed = append(observed, err) },
		failure: func(_ uint64, err error) { failures = append(failures, err) },
	}
	deadline, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	fast.report(deadline, 1, fmt.Errorf("dial: %w", context.DeadlineExceeded))
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	fast.report(canceled, 1, errors.New("caller went away"))
	fast.report(t.Context(), 1, fmt.Errorf("dial: %w", context.Canceled))
	fast.report(context.WithValue(t.Context(), probeContextKey{}, true), 1, context.DeadlineExceeded)
	transportErr := errors.New("transport timed out with caller still active")
	fast.report(t.Context(), 1, transportErr)
	if !slices.Equal(observed, []error{transportErr}) || !slices.Equal(failures, observed) {
		t.Fatalf("expected only a failure with a live caller, got legacy %v and failures %v", observed, failures)
	}
}

type fastObservationTestOutbound struct {
	wakeTestFastOutbound
	packet net.PacketConn
}

func (o fastObservationTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return o.packet, nil
}

type fastObservationStream struct {
	net.Conn
	read func([]byte) (int, error)
}

func (s *fastObservationStream) Read(p []byte) (int, error)  { return s.read(p) }
func (s *fastObservationStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *fastObservationStream) Close() error                { return nil }

func TestFastObservationRequiresPeerDataAndTagsExistingFlows(t *testing.T) {
	instance := &Instance{}
	instance.fastGen.Store(1)
	target := M.ParseSocksaddrHostPort("192.0.2.1", 443)
	wire := &fastObservationStream{read: func(p []byte) (int, error) { return copy(p, "peer"), nil }}
	packetWire := &recordedPacketConn{readFromAddr: target.UDPAddr(), readPacketAddr: target}
	var demands, progress, failures []uint64
	fast := &observedFast{
		fastOutbound: fastObservationTestOutbound{
			wakeTestFastOutbound: wakeTestFastOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
				return wire, nil
			}},
			packet: packetWire,
		},
		generation: &instance.fastGen,
		demand:     func(gen uint64) { demands = append(demands, gen) },
		progress:   func(gen uint64) { progress = append(progress, gen) },
		failure:    func(gen uint64, _ error) { failures = append(failures, gen) },
		observe:    func(err error) { t.Errorf("local open reported a dial result: %v", err) },
	}
	stream, err := fast.DialContext(t.Context(), N.NetworkTCP, target)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	packet, err := fast.ListenPacket(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if !slices.Equal(demands, []uint64{1, 1}) || len(progress) != 0 || len(failures) != 0 {
		t.Fatalf("local opens reported demand %v, progress %v, failures %v", demands, progress, failures)
	}
	if stream.(*observedFastConn).Upstream() != wire || packet.(*observedFastPacketConn).Upstream() != packetWire {
		t.Fatal("flow wrappers lost access to the underlying connections")
	}
	for range 2 {
		if _, err := stream.Write([]byte("request")); err != nil {
			t.Fatal(err)
		}
	}
	message := buf.New()
	_, _ = message.Write([]byte("request"))
	if err := packet.(N.NetPacketConn).WritePacket(message, target); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(demands, []uint64{1, 1, 1, 1}) || len(progress) != 0 {
		t.Fatalf("writes reported demand %v and progress %v", demands, progress)
	}
	buffer := buf.New()
	defer buffer.Release()
	if err := stream.(N.ExtendedConn).ReadBuffer(buffer); err != nil || string(buffer.Bytes()) != "peer" {
		t.Fatalf("stream read %q, %v", buffer.Bytes(), err)
	}
	buffer.Reset()
	if address, err := packet.(N.NetPacketConn).ReadPacket(buffer); err != nil || address != target || string(buffer.Bytes()) != "reply" {
		t.Fatalf("packet read %q from %s, %v", buffer.Bytes(), address, err)
	}
	if !slices.Equal(progress, []uint64{1, 1}) {
		t.Fatalf("peer data reported progress %v", progress)
	}
	for _, readErr := range []error{io.EOF, os.ErrDeadlineExceeded, context.Canceled,
		fmt.Errorf("wrapped: %w", &quic.StreamError{StreamID: 7, Remote: true})} {
		wire.read = func([]byte) (int, error) { return 0, readErr }
		_, _ = stream.Read(make([]byte, 16))
	}
	if len(failures) != 0 {
		t.Fatalf("ordinary reads reported failures %v", failures)
	}
	wire.read = func([]byte) (int, error) { return 0, errors.New("QUIC connection lost") }
	for range 2 {
		_, _ = stream.Read(make([]byte, 16))
	}
	if !slices.Equal(failures, []uint64{1}) {
		t.Fatalf("live stream reported failure generations %v, want [1]", failures)
	}
	instance.RetireFast()
	if got := instance.fastGen.Load(); got != 2 {
		t.Fatalf("retirement left generation %d", got)
	}
	if _, _, err := packet.ReadFrom(make([]byte, 16)); err != nil || len(progress) != 2 {
		t.Fatalf("retired packet flow reported progress %v, error %v", progress, err)
	}
	if _, err := fast.DialContext(withProbeContext(t.Context()), N.NetworkTCP, target); err != nil || len(demands) != 4 {
		t.Fatalf("probe reported foreground demand %v, error %v", demands, err)
	}
}

type fastTestHalfCloser struct{ reads, writes int }

func (c *fastTestHalfCloser) CloseRead() error  { c.reads++; return nil }
func (c *fastTestHalfCloser) CloseWrite() error { c.writes++; return nil }

func TestFastObservationPreservesHalfCloseCapabilities(t *testing.T) {
	base := &fastObservationStream{}
	closer := &fastTestHalfCloser{}
	for _, test := range []struct {
		name  string
		conn  net.Conn
		read  bool
		write bool
	}{
		{name: "full close only", conn: base},
		{name: "read half", conn: struct {
			net.Conn
			N.ReadCloser
		}{base, closer}, read: true},
		{name: "write half", conn: struct {
			net.Conn
			N.WriteCloser
		}{base, closer}, write: true},
		{name: "both halves", conn: struct {
			net.Conn
			*fastTestHalfCloser
		}{base, closer}, read: true, write: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fast := &observedFast{
				fastOutbound: wakeTestFastOutbound{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
					return test.conn, nil
				}},
				demand: func(uint64) {},
			}
			conn, err := fast.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddrHostPort("192.0.2.1", 80))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, ok := conn.(N.ExtendedConn); !ok || conn.(interface{ Upstream() any }).Upstream() != test.conn {
				t.Fatal("observer lost the buffered copy methods or upstream connection")
			}
			read, canRead := conn.(N.ReadCloser)
			write, canWrite := conn.(N.WriteCloser)
			if canRead != test.read || canWrite != test.write {
				t.Fatalf("half-close methods read=%v write=%v, want read=%v write=%v", canRead, canWrite, test.read, test.write)
			}
			if canRead {
				_ = read.CloseRead()
			}
			if canWrite {
				_ = write.CloseWrite()
			}
		})
	}
	if closer.reads != 2 || closer.writes != 2 {
		t.Fatalf("underlying close calls read=%d write=%d", closer.reads, closer.writes)
	}
}

type fastTestPacketReadWaiter struct {
	*recordedPacketConn
	initialized bool
	buffer      *buf.Buffer
	err         error
}

func (c *fastTestPacketReadWaiter) InitializeReadWaiter(N.ReadWaitOptions) bool {
	c.initialized = true
	return false
}

func (c *fastTestPacketReadWaiter) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	return c.buffer, c.readPacketAddr, c.err
}

func TestFastObservationForwardsNamedUDPReadWaiter(t *testing.T) {
	target := M.ParseSocksaddrHostPort("192.0.2.1", 443)
	name := M.ParseSocksaddrHostPort("udp.example", 443)
	wire := &fastTestPacketReadWaiter{recordedPacketConn: &recordedPacketConn{readPacketAddr: name}, buffer: buf.New()}
	defer wire.buffer.Release()
	_, _ = wire.buffer.WriteString("datagram")
	var progress, failures int
	fast := &observedFast{
		fastOutbound: fastObservationTestOutbound{packet: wire},
		progress:     func(uint64) { progress++ },
		failure:      func(uint64, error) { failures++ },
	}
	ctx := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: C.TypeTun, Protocol: C.ProtocolQUIC, Destination: target, Domain: name.Fqdn})
	conn, err := fast.ListenPacket(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waiter, ok := bufio.CreatePacketReadWaiter(conn.(N.NetPacketConn))
	if !ok || waiter.InitializeReadWaiter(N.ReadWaitOptions{}) || !wire.initialized {
		t.Fatal("observer lost the underlying packet waiter")
	}
	buffer, source, err := waiter.WaitReadPacket()
	if err != nil || buffer != wire.buffer || source != target || progress != 1 || failures != 0 {
		t.Fatalf("waiter returned %v, %v, %v, progress %d, failures %d", buffer, source, err, progress, failures)
	}
	wire.buffer = nil
	wire.err = net.ErrClosed
	if _, _, err := waiter.WaitReadPacket(); !errors.Is(err, net.ErrClosed) || progress != 1 || failures != 1 {
		t.Fatalf("waiter error %v, progress %d, failures %d", err, progress, failures)
	}
}

func TestFastObservationBusyWritesRearmAfterPeerProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var demands []time.Duration
		activity := fastActivity{outbound: &observedFast{
			demand: func(uint64) { demands = append(demands, time.Since(start)) },
		}}
		activity.write()
		activity.read(true, nil)
		for range 5 {
			time.Sleep(time.Second)
			activity.write()
		}
		if want := []time.Duration{0, time.Second, 3 * time.Second, 5 * time.Second}; !slices.Equal(demands, want) {
			t.Fatalf("demand times %v, want %v", demands, want)
		}
	})
}

type fastLateTestOutbound struct {
	fastOutbound
	openStream func() net.Conn
	openPacket func() net.PacketConn
	updated    func()
}

func (o fastLateTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return o.openStream(), nil
}

func (o fastLateTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return o.openPacket(), nil
}

func (o fastLateTestOutbound) InterfaceUpdated(context.Context) { o.updated() }

type fastRetirementTestOutbound struct {
	fastLateTestOutbound
	retired func()
}

func (o fastRetirementTestOutbound) retire() { o.retired() }

func TestRetireFastGenerationPreservesNewNativeGeneration(t *testing.T) {
	instance, err := New(t.Context(), Options{Config: Object{
		"outbounds": []Object{{"type": "hysteria2", "tag": "fast", "server": "192.0.2.1", "server_port": 443,
			"tls": Object{"enabled": true, "server_name": "fast.example"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	outbound, _ := instance.box.Outbound().Outbound("fast")
	fast := outbound.(*observedFast)
	updates, retirements := 0, 0
	fast.fastOutbound = fastRetirementTestOutbound{
		fastLateTestOutbound: fastLateTestOutbound{updated: func() { updates++ }},
		retired:              func() { retirements++ },
	}
	old := fast.genCtx
	if got := instance.FastGeneration(); got != 1 {
		t.Fatalf("initial Fast generation = %d, want 1", got)
	}
	fast.InterfaceUpdated(t.Context())
	replacement := fast.genCtx
	if instance.FastGeneration() != 2 || old.Err() == nil || replacement.Err() != nil || updates != 1 {
		t.Fatal("native update did not replace the Fast open context")
	}
	if instance.RetireFastGeneration(1) || instance.FastGeneration() != 2 || retirements != 0 || replacement.Err() != nil {
		t.Fatal("a stale Fast probe retired the replacement")
	}
	if !instance.RetireFastGeneration(2) || instance.FastGeneration() != 3 || retirements != 1 || replacement.Err() == nil {
		t.Fatal("compare-and-retire did not invalidate the matching generation")
	}
}

func TestFastRetirementFencesCallersBeforeNativeOpen(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var gen atomic.Uint64
				gen.Store(1)
				entered, release := make(chan struct{}), make(chan struct{})
				oldCtx, oldCancel := context.WithCancel(t.Context())
				defer oldCancel()
				var nativeOpens atomic.Int32
				fast := &observedFast{
					fastOutbound: fastRetirementTestOutbound{
						fastLateTestOutbound: fastLateTestOutbound{
							openStream: func() net.Conn {
								nativeOpens.Add(1)
								return nil
							},
							openPacket: func() net.PacketConn {
								nativeOpens.Add(1)
								return nil
							},
						},
						retired: func() {},
					},
					generation: &gen, parentCtx: t.Context(), genCtx: oldCtx, genCancel: oldCancel,
					demand: func(openGen uint64) {
						if openGen != 1 {
							t.Errorf("paused open was admitted in generation %d", openGen)
						}
						close(entered)
						<-release
					},
				}
				result := make(chan error, 1)
				go func() {
					target := M.ParseSocksaddrHostPort("192.0.2.1", 443)
					if network == N.NetworkTCP {
						_, err := fast.DialContext(t.Context(), network, target)
						result <- err
					} else {
						_, err := fast.ListenPacket(t.Context(), target)
						result <- err
					}
				}()
				<-entered
				retired := retireFastOutbound(t.Context(), fast, &gen, 1)
				close(release)
				if err := <-result; !errors.Is(err, net.ErrClosed) || nativeOpens.Load() != 0 {
					t.Fatalf("old caller made %d native opens and returned %v", nativeOpens.Load(), err)
				}
				if !retired || gen.Load() != 2 || oldCtx.Err() == nil {
					t.Fatal("retirement did not cancel the first generation")
				}
			})
		})
	}
}

func TestFastRetirementCancelsInFlightOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var gen atomic.Uint64
		gen.Store(1)
		genCtx, genCancel := context.WithCancel(t.Context())
		defer genCancel()
		entered := make(chan struct{})
		fast := &observedFast{
			fastOutbound: wakeTestFastOutbound{dial: func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
				close(entered)
				<-ctx.Done()
				return nil, ctx.Err()
			}},
			generation: &gen, parentCtx: t.Context(), genCtx: genCtx, genCancel: genCancel,
		}
		result := make(chan error, 1)
		go func() {
			_, err := fast.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddrHostPort("192.0.2.1", 443))
			result <- err
		}()
		<-entered
		if !retireFastOutbound(t.Context(), fast, &gen, 1) {
			t.Fatal("failed to retire generation 1")
		}
		if err := <-result; !errors.Is(err, net.ErrClosed) || t.Context().Err() != nil {
			t.Fatalf("retired open returned %v with parent state %v", err, t.Context().Err())
		}
	})
}

type fastLateTestPacket struct {
	recordedPacketConn
	closed bool
}

func (c *fastLateTestPacket) Close() error { c.closed = true; return nil }

func TestFastInterfaceUpdateFencesLateTCPAndUDPOpens(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var gen atomic.Uint64
				gen.Store(1)
				entered, release := make(chan struct{}), make(chan struct{})
				client, peer := net.Pipe()
				defer peer.Close()
				defer client.Close()
				packet := &fastLateTestPacket{}
				block := func() { close(entered); <-release }
				fast := &observedFast{
					fastOutbound: fastLateTestOutbound{
						openStream: func() net.Conn { block(); return client },
						openPacket: func() net.PacketConn { block(); return packet },
						updated: func() {
							if gen.Load() != 2 {
								t.Error("native update ran before advancing the Fast generation")
							}
						},
					},
					generation: &gen,
				}
				result := make(chan error, 1)
				go func() {
					target := M.ParseSocksaddrHostPort("192.0.2.1", 443)
					var conn io.Closer
					var err error
					if network == N.NetworkTCP {
						conn, err = fast.DialContext(t.Context(), network, target)
					} else {
						conn, err = fast.ListenPacket(t.Context(), target)
					}
					if conn != nil {
						t.Error("late open escaped the retired generation")
						conn.Close()
					}
					result <- err
				}()
				<-entered
				fast.InterfaceUpdated(t.Context())
				close(release)
				if err := <-result; !errors.Is(err, net.ErrClosed) {
					t.Fatalf("late open error %v, want net.ErrClosed", err)
				}
				if network == N.NetworkUDP && !packet.closed {
					t.Fatal("late packet connection remained open")
				}
				if network == N.NetworkTCP {
					_ = peer.SetReadDeadline(time.Now().Add(time.Second))
					if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
						t.Fatalf("late stream remained open: peer read %v", err)
					}
				}
			})
		})
	}
}

type fastTestOutboundManager struct {
	adapter.OutboundManager
	detour adapter.Outbound
}

func (m fastTestOutboundManager) Outbound(string) (adapter.Outbound, bool) { return m.detour, true }

type fastTestDNSRouter struct {
	adapter.DNSRouter
	lookup func(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error)
}

func (r fastTestDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.lookup(ctx, domain, options)
}

func TestFastObservationReportsAuthenticatedWinner(t *testing.T) {
	testFastObservationReportsAuthenticatedWinner(t, netip.Addr{}, false, false)
}

func TestRelayFastObservationReportsOnlyWinningLogin(t *testing.T) {
	testFastObservationReportsAuthenticatedWinner(t, netip.MustParseAddr("192.0.2.8"), false, false)
}

func TestRelayFastProbeUsesItsSessionPath(t *testing.T) {
	testFastObservationReportsAuthenticatedWinner(t, netip.MustParseAddr("2001:db8::8"), true, false)
}

func TestStockFastRetirementClosesClient(t *testing.T) {
	testFastObservationReportsAuthenticatedWinner(t, netip.Addr{}, false, true)
}

func testFastObservationReportsAuthenticatedWinner(t *testing.T, relayIP netip.Addr, wantVia, stock bool) {
	t.Helper()
	const name = "fast.example.test"
	const password = "test-password"
	const relayPort = 444
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	logger := log.NewNOPFactory().Logger()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(spki)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := boxtls.NewSTDServer(ctx, logger, option.InboundTLSOptions{
		Enabled:     true,
		Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))},
		Key:         []string{string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer serverTLS.Close()
	server, err := hysteria2.NewService[string](hysteria2.ServiceOptions{
		Context: ctx, Logger: logger, TLSConfig: serverTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	server.UpdateUsers([]string{"test"}, []string{password})

	edge := M.ParseSocksaddrHostPort("edge.example.test", 443)
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	if stock {
		edge = M.SocksaddrFrom(v6, edge.Port)
	}
	serverIP := M.SocksaddrFrom(v6, edge.Port).UDPAddr()
	if wantVia {
		serverIP = M.SocksaddrFrom(relayIP, relayPort).UDPAddr()
	}
	clientIP := M.ParseSocksaddrHostPort("2001:db8::2", 30001).UDPAddr()
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	wire := bufio.NewUnbindPacketConn(fastTestConnectedUDP{Conn: serverSide, local: serverIP, remote: clientIP})
	if err := server.Start(wire); err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	silent, discard := net.Pipe()
	defer silent.Close()
	defer discard.Close()
	blackholed := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(io.Discard, discard)
		blackholed <- n
	}()
	var sockets, lookups atomic.Int32
	wireDialer := fastTestPacketDialer{dial: func(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
		sockets.Add(1)
		if destination.Addr == relayIP {
			if destination.Port != relayPort {
				t.Errorf("relay UDP port = %d, want %d", destination.Port, relayPort)
			}
			if wantVia {
				return fastTestConnectedUDP{Conn: clientSide, local: clientIP, remote: serverIP}, nil
			}
			return nil, errors.New("relay unreachable")
		}
		if wantVia {
			return nil, fmt.Errorf("unexpected direct dial to %s", destination)
		}
		if destination.Port != edge.Port {
			t.Errorf("direct UDP port = %d, want %d", destination.Port, edge.Port)
		}
		if destination.Addr == v4 {
			local := M.ParseSocksaddrHostPort("192.0.2.2", 30002).UDPAddr()
			return fastTestConnectedUDP{Conn: silent, local: local, remote: destination.UDPAddr()}, nil
		}
		return fastTestConnectedUDP{Conn: clientSide, local: clientIP, remote: serverIP}, nil
	}}
	query := adapter.DNSQueryOptions{Strategy: C.DomainStrategyPreferIPv4, DisableCache: true}
	ctx = service.ContextWith[adapter.DNSRouter](ctx, fastTestDNSRouter{
		lookup: func(_ context.Context, domain string, opts adapter.DNSQueryOptions) ([]netip.Addr, error) {
			if domain != edge.Fqdn || opts != query {
				t.Errorf("lookup for %s with %+v, want %s with %+v", domain, opts, edge.Fqdn, query)
			}
			lookups.Add(1)
			return []netip.Addr{v4, v6}, nil
		},
	})
	type resolvedOutbound struct {
		outbound.Adapter
		boxdialer.ResolveDialer
	}
	native := &resolvedOutbound{ResolveDialer: boxdialer.NewResolveDialer(ctx, wireDialer, true, "", query, 0)}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, fastTestOutboundManager{detour: native})
	var relay *relayState
	wantSockets, wantLookups := int32(2), int32(1)
	if relayIP.IsValid() {
		relay = newRelayState(Relay{Host: relayIP.String(), Tags: []string{"fast"}, FastPort: relayPort})
		wantSockets++
	}
	if wantVia {
		wantSockets, wantLookups = 1, 0
	}
	if stock {
		wantSockets, wantLookups = 1, 0
	}
	var observed []error
	var generation atomic.Uint64
	generation.Store(1)
	registry := outbound.NewRegistry()
	registerQUIC(inbound.NewRegistry(), registry, nil, Options{ObserveFastDial: func(err error) {
		observed = append(observed, err)
	}}, relay, &generation)
	fast, err := registry.CreateOutbound(ctx, nil, logger, "fast", C.TypeHysteria2, &option.Hysteria2OutboundOptions{
		DialerOptions: option.DialerOptions{Detour: "physical"},
		ServerOptions: option.ServerOptions{Server: edge.AddrString(), ServerPort: edge.Port},
		Password:      password,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
			Enabled: true, ServerName: name, CertificatePublicKeySHA256: [][]byte{pin[:]},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	if err := scope.Start("fast", fast.(adapter.Lifecycle), adapter.StartStateInitialize); err != nil {
		t.Fatal(err)
	}
	destination := M.ParseSocksaddrHostPort("service.example.test", 443)
	stream, err := fast.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	packets, err := fast.ListenPacket(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()
	if wantVia {
		// The reused stream still goes via relay after the public status resets.
		relay.reset()
	} else if !stock {
		select {
		case n := <-blackholed:
			if n == 0 {
				t.Error("the first socket never sent QUIC packets")
			}
		case <-ctx.Done():
			t.Fatal("losing UDP socket stayed open")
		}
	}
	probe, err := fast.DialContext(context.WithValue(ctx, probeContextKey{}, true), N.NetworkTCP, M.ParseSocksaddrHostPort(ProbeDomain, 80))
	if err != nil {
		t.Fatal(err)
	}
	probe.Close()
	if got := probeViaRelay(probe); got != wantVia {
		t.Errorf("Fast probe stream via=%v, want %v", got, wantVia)
	}
	if sockets.Load() != wantSockets || lookups.Load() != wantLookups {
		t.Errorf("got %d UDP attempts and %d lookups, want %d attempts and %d lookups", sockets.Load(), lookups.Load(), wantSockets, wantLookups)
	}
	if len(observed) != 0 {
		t.Errorf("local opens reported dial results %v", observed)
	}
	// Closing the shared client must wake existing packet readers even though
	// the caller's context and the outbound itself remain active.
	if !retireFastOutbound(ctx, fast, &generation, 1) || generation.Load() != 2 {
		t.Fatal("Fast retirement did not close the shared client and advance its generation")
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = packets.SetReadDeadline(deadline)
	}
	if _, _, err := packets.ReadFrom(make([]byte, 16)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("retired Fast session read returned %v", err)
	}
	if relay != nil && !wantVia {
		if relay.retryAt.IsZero() || (&Instance{relay: relay}).RelayState("fast") != "direct" {
			t.Error("recovered relay failure did not select and record the direct path")
		}
		fast.(adapter.InterfaceUpdateListener).InterfaceUpdated(ctx)
		if !relay.retryAt.IsZero() || (&Instance{relay: relay}).RelayState("fast") != "pending" {
			t.Error("Fast interface update kept the relay cooldown")
		}
	}
}

// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxdialer "github.com/sagernet/sing-box/common/dialer"
	boxtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	sHTTP "github.com/sagernet/sing/protocol/http"
	"github.com/sagernet/sing/service"
	"golang.org/x/net/http2"
)

const ProxyDNSType = "pipe-proxy-doh"

var errDoHGenerationRetired = errors.New("DoH generation retired")

type proxyDNSOptions struct {
	Server      string `json:"server"`
	ServerPort  uint16 `json:"server_port,omitempty"`
	Path        string `json:"path,omitempty"`
	ServerName  string `json:"server_name,omitempty"`
	Certificate string `json:"certificate_path,omitempty"`
	Insecure    bool   `json:"insecure,omitempty"`
	DirectTest  bool   `json:"direct_test,omitempty"`
	InitialTier string `json:"initial_tier,omitempty"`
}

type doHEndpoint struct {
	address M.Socksaddr
	url     url.URL
	tls     boxtls.Config
}

func newDoHEndpoint(ctx context.Context, logger log.ContextLogger, options proxyDNSOptions) (doHEndpoint, error) {
	address, err := netip.ParseAddr(options.Server)
	if err != nil {
		return doHEndpoint{}, fmt.Errorf("DoH server must be a literal IP address: %w", err)
	}
	if options.ServerPort == 0 {
		options.ServerPort = 443
	}
	if options.Path == "" {
		options.Path = "/dns-query"
	}
	if options.ServerName == "" {
		options.ServerName = address.String()
	}
	config, err := boxtls.NewClient(ctx, logger, address.String(), option.OutboundTLSOptions{
		Enabled: true, ServerName: options.ServerName, CertificatePath: options.Certificate, Insecure: options.Insecure,
	})
	if err != nil {
		return doHEndpoint{}, err
	}
	config.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
	destination := url.URL{Scheme: "https", Host: net.JoinHostPort(options.ServerName, strconv.Itoa(int(options.ServerPort)))}
	if err := sHTTP.URLSetPath(&destination, options.Path); err != nil {
		return doHEndpoint{}, err
	}
	return doHEndpoint{M.SocksaddrFrom(address.Unmap(), options.ServerPort), destination, config}, nil
}

// httpsPool owns one set of sockets. Individual requests have their own
// deadlines so an expired HTTP/2 stream leaves its siblings running.
type httpsPool struct {
	ctx       context.Context
	cancel    context.CancelFunc
	transport *transport.HTTPSTransportWrapper
	url       string
}

func (e *doHEndpoint) pool(ctx context.Context, base N.Dialer) *httpsPool {
	ctx, cancel := context.WithCancel(ctx)
	dialer := poolDialer{Dialer: boxtls.NewDialer(base, e.tls.Clone()), lifetime: ctx}
	return &httpsPool{
		ctx: ctx, cancel: cancel,
		transport: transport.NewHTTPSTransportWrapper(dialer, e.address, new(atomic.Bool)),
		url:       e.url.String(),
	}
}

func (p *httpsPool) close() {
	if p != nil {
		p.cancel()
		p.transport.Close()
	}
}

func (p *httpsPool) exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(p.ctx, cancel)()
	if err := p.ctx.Err(); err != nil {
		return nil, err
	}
	wireMessage := *message
	wireMessage.Id = 0
	wireMessage.Compress = true
	wire, err := wireMessage.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", transport.MimeType)
	req.Header.Set("Accept", transport.MimeType)
	res, err := p.transport.RoundTrip(req)
	if err != nil {
		return nil, doHRequestError(ctx, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected DoH status: %s", res.Status)
	}
	wire, err = io.ReadAll(io.LimitReader(res.Body, mDNS.MaxMsgSize+1))
	if err != nil {
		// Once headers arrive, a short body can be a framing error on just
		// this stream. RoundTrip errors still use the transport classifier.
		if errors.Is(err, io.ErrUnexpectedEOF) && ctx.Err() == nil {
			return nil, fmt.Errorf("read DoH response body: %w", err)
		}
		return nil, doHRequestError(ctx, err)
	}
	if len(wire) > mDNS.MaxMsgSize {
		return nil, errors.New("oversized DoH reply")
	}
	response := new(mDNS.Msg)
	if err := response.Unpack(wire); err != nil {
		return nil, err
	}
	response.Id = message.Id
	return response, nil
}

type doHTransportError struct{ error }

func (e doHTransportError) Unwrap() error { return e.error }

func doHRequestError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	// A stream reset leaves the shared HTTP/2 connection usable.
	var streamErr http2.StreamError
	var streamErrPtr *http2.StreamError
	if errors.As(err, &streamErr) || errors.As(err, &streamErrPtr) {
		return err
	}
	return doHTransportError{err}
}

func isDoHTransportError(err error) bool {
	var transportErr doHTransportError
	return errors.As(err, &transportErr)
}

type poolDialer struct {
	N.Dialer
	lifetime context.Context
}

func (d poolDialer) DialContext(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(d.lifetime, cancel)()
	if err := d.lifetime.Err(); err != nil {
		return nil, err
	}
	// The resolver connection has its own destination, distinct from the
	// application metadata carried by the DNS request.
	conn, err := d.Dialer.DialContext(adapter.WithContext(ctx, nil), network, address)
	if err != nil {
		return nil, err
	}
	if err := d.lifetime.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

type proxyDNS struct {
	dns.TransportAdapter
	ctx            context.Context
	endpoint       doHEndpoint
	outbound       adapter.OutboundManager
	direct         N.Dialer
	fastGeneration func() uint64
	demand         func(uint64)
	observeTraffic func()

	mu         sync.Mutex
	lifetime   context.Context
	generation uint64
	tier       string
	pool       *httpsPool
	closed     bool
}

var _ adapter.DNSTransportWithEnvironment = (*proxyDNS)(nil)

func newProxyDNS(ctx context.Context, logger log.ContextLogger, tag string, options proxyDNSOptions, fastGeneration func() uint64, demand func(uint64), observeTraffic func()) (*proxyDNS, error) {
	endpoint, err := newDoHEndpoint(ctx, logger, options)
	if err != nil {
		return nil, err
	}
	tier := options.InitialTier
	if tier == "" {
		tier = "fast"
	}
	switch tier {
	case "fast", "stealth", "rescue":
	default:
		return nil, fmt.Errorf("invalid initial DoH tier %q", tier)
	}
	t := &proxyDNS{
		TransportAdapter: dns.NewTransportAdapter(ProxyDNSType, tag, nil),
		ctx:              ctx, endpoint: endpoint, tier: tier, generation: 1,
		fastGeneration: fastGeneration, demand: demand, observeTraffic: observeTraffic,
	}
	if options.DirectTest {
		t.direct, err = boxdialer.New(ctx, option.DialerOptions{}, false)
		if err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t *proxyDNS) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.outbound = service.FromContext[adapter.OutboundManager](t.ctx)
	if _, err := t.dialerLocked(); err != nil {
		return err
	}
	t.lifetime = scope.Context()
	scope.Add(func() error {
		t.mu.Lock()
		t.closed = true
		old := t.pool
		t.pool = nil
		t.mu.Unlock()
		old.close()
		return nil
	})
	return nil
}

func (t *proxyDNS) dialerLocked() (N.Dialer, error) {
	if t.direct != nil {
		return t.direct, nil
	}
	if t.outbound != nil {
		if outbound, ok := t.outbound.Outbound(t.tier); ok {
			return outbound, nil
		}
	}
	return nil, fmt.Errorf("DoH outbound %q is unavailable", t.tier)
}

func (t *proxyDNS) Environment() []string {
	t.mu.Lock()
	gen := t.generation
	t.mu.Unlock()
	return []string{strconv.FormatUint(gen, 10)}
}

func (t *proxyDNS) SwitchTier(tier string) { t.replaceGeneration(tier) }

func (t *proxyDNS) Reset() { t.replaceGeneration("") }

func (t *proxyDNS) replaceGeneration(tier string) {
	t.mu.Lock()
	if t.closed || tier != "" && t.tier == tier {
		t.mu.Unlock()
		return
	}
	if tier != "" {
		t.tier = tier
	}
	t.generation++
	old := t.pool
	t.pool = nil
	t.mu.Unlock()
	old.close()
}

func (t *proxyDNS) acquirePool() (*httpsPool, uint64, uint64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, 0, 0, net.ErrClosed
	}
	if t.lifetime == nil {
		return nil, 0, 0, errors.New("proxy DoH has not started")
	}
	if t.pool == nil {
		dialer, err := t.dialerLocked()
		if err != nil {
			return nil, 0, 0, err
		}
		t.pool = t.endpoint.pool(t.lifetime, dialer)
	}
	var fastGen uint64
	if t.direct == nil && t.tier == "fast" && t.demand != nil {
		fastGen = t.fastGeneration()
	}
	return t.pool, t.generation, fastGen, nil
}

func (t *proxyDNS) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pool, gen, fastGen, err := t.acquirePool()
		if err != nil {
			return nil, err
		}
		if t.direct == nil && ctx.Value(probeContextKey{}) == nil {
			if fastGen != 0 {
				t.demand(fastGen)
			}
			if t.observeTraffic != nil {
				t.observeTraffic()
			}
		}
		response, err := pool.exchange(ctx, message)
		t.mu.Lock()
		closed := t.closed || t.lifetime.Err() != nil
		retired := t.generation != gen || err != nil && t.pool != pool
		discard := !closed && t.pool == pool && ctx.Err() == nil && isDoHTransportError(err)
		if discard {
			t.pool = nil
		}
		t.mu.Unlock()
		if discard {
			pool.close()
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if closed {
			return nil, net.ErrClosed
		}
		if !retired {
			return response, err
		}
		if attempt != 0 || message.Opcode != mDNS.OpcodeQuery {
			if err != nil {
				return nil, errors.Join(errDoHGenerationRetired, err)
			}
			return nil, errDoHGenerationRetired
		}
	}
}

func (t *proxyDNS) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(t.Exchange(ctx, message)) }()
}

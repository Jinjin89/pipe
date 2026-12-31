// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	singDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
)

// FakeIP keeps the fake IPs that apps have cached valid across engine
// replacement: every engine built with the same FakeIP shares one allocator,
// so a settings change or rebuild never forgets an address it handed out.
type FakeIP struct {
	mu        sync.Mutex
	transport *sharedFakeIPTransport
	inet4     netip.Prefix
	inet6     netip.Prefix
}

type sharedFakeIPTransport struct{ adapter.FakeIPTransport }

func (*sharedFakeIPTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }

var _ adapter.FakeIPTransport = (*gatedFakeIPTransport)(nil)

// Overlapping engines can share a store while observing different uplinks.
type gatedFakeIPTransport struct {
	adapter.FakeIPTransport
	liveIPv6 func() bool
}

func (t *gatedFakeIPTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if message != nil && message.Opcode == mDNS.OpcodeQuery && ipv6AddressQuestion(message) && t.liveIPv6 != nil && !t.liveIPv6() {
		return singDNS.FixedResponseStatus(message, mDNS.RcodeSuccess), nil
	}
	return t.FakeIPTransport.Exchange(ctx, message)
}

func (t *gatedFakeIPTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	callback(t.Exchange(ctx, message))
}

func newGatedFakeIPTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.FakeIPDNSServerOptions, liveIPv6 func() bool) (adapter.DNSTransport, error) {
	base, err := fakeip.NewTransport(ctx, logger, tag, options)
	if err != nil {
		return nil, err
	}
	return &gatedFakeIPTransport{FakeIPTransport: base.(adapter.FakeIPTransport), liveIPv6: liveIPv6}, nil
}

func (c *FakeIP) newTransport(_ context.Context, _ log.ContextLogger, tag string, options option.FakeIPDNSServerOptions, liveIPv6 func() bool) (adapter.DNSTransport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	inet4, inet6 := options.Inet4Range.Build(netip.Prefix{}), options.Inet6Range.Build(netip.Prefix{})
	if c.transport != nil {
		if c.transport.Tag() != tag || c.inet4 != inet4 || c.inet6 != inet6 {
			return nil, errors.New("FakeIP ranges changed during engine replacement")
		}
	} else {
		// The store belongs to the owner of FakeIP, independent of any box's
		// context registry and in-memory DNS transport lifecycle.
		base, err := fakeip.NewTransport(context.Background(), logger.NOP(), tag, options)
		if err != nil {
			return nil, err
		}
		transport := base.(adapter.FakeIPTransport)
		if err := transport.Store().Start(); err != nil {
			return nil, err
		}
		c.transport = &sharedFakeIPTransport{transport}
		c.inet4, c.inet6 = inet4, inet6
	}
	return &gatedFakeIPTransport{FakeIPTransport: c.transport, liveIPv6: liveIPv6}, nil
}

func (c *FakeIP) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transport == nil {
		return nil
	}
	err := c.transport.Store().Close()
	c.transport = nil
	return err
}

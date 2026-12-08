// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxdialer "github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

const DomesticDNSType = "pipe-domestic-doh"

const domesticDoHAttemptTimeout = 2 * time.Second

type domesticDNSOptions struct {
	Servers     []string `json:"servers"`
	ServersV6   []string `json:"servers_v6,omitempty"`
	ServerPort  uint16   `json:"server_port,omitempty"`
	Path        string   `json:"path,omitempty"`
	ServerName  string   `json:"server_name,omitempty"`
	Certificate string   `json:"certificate_path,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
}

type domesticDNS struct {
	dns.TransportAdapter
	dialer   N.Dialer
	servers  []doHEndpoint
	liveIPv6 func() bool

	mu         sync.Mutex
	lifetime   context.Context
	generation uint64
	preferred  int
	pools      []*httpsPool
	closed     bool
}

var _ adapter.DNSTransportWithEnvironment = (*domesticDNS)(nil)

func newDomesticDNS(ctx context.Context, logger log.ContextLogger, tag string, options domesticDNSOptions, liveIPv6 func() bool) (*domesticDNS, error) {
	if len(options.Servers) == 0 {
		return nil, errors.New("domestic DoH needs an IPv4 server")
	}
	if options.ServerName == "" {
		options.ServerName = "dns.alidns.com"
	}
	dialer, err := boxdialer.New(ctx, option.DialerOptions{}, false)
	if err != nil {
		return nil, err
	}
	t := &domesticDNS{
		TransportAdapter: dns.NewTransportAdapter(DomesticDNSType, tag, nil),
		dialer:           dialer, liveIPv6: liveIPv6, generation: 1,
	}
	for family, servers := range [][]string{options.Servers, options.ServersV6} {
		for _, server := range servers {
			endpoint, err := newDoHEndpoint(ctx, logger, proxyDNSOptions{
				Server: server, ServerPort: options.ServerPort, Path: options.Path,
				ServerName: options.ServerName, Certificate: options.Certificate, Insecure: options.Insecure,
			})
			if err != nil {
				return nil, err
			}
			if endpoint.address.IsIPv6() != (family == 1) {
				return nil, fmt.Errorf("domestic DoH server %q is in the wrong address family", server)
			}
			t.servers = append(t.servers, endpoint)
		}
	}
	t.pools = make([]*httpsPool, len(t.servers))
	return t, nil
}

func (t *domesticDNS) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStart {
		t.mu.Lock()
		t.lifetime = scope.Context()
		t.mu.Unlock()
		scope.Add(func() error {
			t.reset(true)
			return nil
		})
	}
	return nil
}

func (t *domesticDNS) Reset() { t.reset(false) }

func (t *domesticDNS) reset(closing bool) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	old := t.pools
	t.closed = closing
	t.generation++
	t.preferred = 0
	t.pools = make([]*httpsPool, len(t.servers))
	t.mu.Unlock()
	for _, pool := range old {
		pool.close()
	}
}

func (t *domesticDNS) Environment() []string {
	t.mu.Lock()
	gen := t.generation
	t.mu.Unlock()
	family := "v4"
	if t.allowsIPv6() {
		family = "v6"
	}
	return []string{strconv.FormatUint(gen, 10), family}
}

func (t *domesticDNS) allowsIPv6() bool { return t.liveIPv6 != nil && t.liveIPv6() }

func (t *domesticDNS) acquirePool(gen uint64, index int) (*httpsPool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, net.ErrClosed
	}
	if gen != t.generation {
		return nil, errDoHGenerationRetired
	}
	if t.lifetime == nil {
		return nil, errors.New("domestic DoH has not started")
	}
	if t.pools[index] == nil {
		t.pools[index] = t.servers[index].pool(t.lifetime, t.dialer)
	}
	return t.pools[index], nil
}

func (t *domesticDNS) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	query := message.Opcode == mDNS.OpcodeQuery
	response, err := t.exchange(ctx, message, query)
	if query && errors.Is(err, errDoHGenerationRetired) && ctx.Err() == nil {
		return t.exchange(ctx, message, query)
	}
	return response, err
}

func ipv6AddressQuestion(message *mDNS.Msg) bool {
	return len(message.Question) == 1 && message.Question[0].Qtype == mDNS.TypeAAAA
}

func (t *domesticDNS) exchange(ctx context.Context, message *mDNS.Msg, query bool) (*mDNS.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	gen, preferred := t.generation, t.preferred
	closed := t.closed || t.lifetime != nil && t.lifetime.Err() != nil
	t.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	allowIPv6 := t.allowsIPv6()
	if query && !allowIPv6 && ipv6AddressQuestion(message) {
		return new(mDNS.Msg).SetReply(message), nil
	}
	candidates := make([]int, 0, len(t.servers))
	if allowIPv6 || !t.servers[preferred].address.IsIPv6() {
		candidates = append(candidates, preferred)
	}
	for i, server := range t.servers {
		if i != preferred && (allowIPv6 || !server.address.IsIPv6()) {
			candidates = append(candidates, i)
		}
	}
	var failures []error
	for attempt, index := range candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if t.servers[index].address.IsIPv6() && !t.allowsIPv6() {
			continue
		}
		pool, err := t.acquirePool(gen, index)
		if err != nil {
			return nil, err
		}
		queryCtx, cancel := ctx, func() {}
		if query && slices.ContainsFunc(candidates[attempt+1:], func(next int) bool {
			return !t.servers[next].address.IsIPv6() || t.allowsIPv6()
		}) {
			queryCtx, cancel = context.WithTimeout(ctx, domesticDoHAttemptTimeout)
		}
		if t.servers[index].address.IsIPv6() && !t.allowsIPv6() {
			cancel()
			continue
		}
		response, err := pool.exchange(queryCtx, message)
		cancel()
		t.mu.Lock()
		closed = t.closed || t.lifetime.Err() != nil
		retired := gen != t.generation || err != nil && t.pools[index] != pool
		discard := !closed && t.pools[index] == pool && ctx.Err() == nil && isDoHTransportError(err)
		if discard {
			t.pools[index] = nil
		}
		if !closed && !retired && err == nil {
			t.preferred = index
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
		if retired {
			return nil, errDoHGenerationRetired
		}
		if err == nil {
			if !allowIPv6 || !t.allowsIPv6() {
				if query && ipv6AddressQuestion(message) {
					return new(mDNS.Msg).SetReply(message), nil
				}
				filterDomesticIPv6(response, message)
			}
			return response, nil
		}
		err = fmt.Errorf("%s: %w", t.servers[index].address, err)
		if !query {
			return nil, err
		}
		failures = append(failures, err)
	}
	return nil, errors.Join(failures...)
}

func filterDomesticIPv6(response, query *mDNS.Msg) {
	serviceQuery := slices.ContainsFunc(query.Question, func(question mDNS.Question) bool {
		return question.Qtype == mDNS.TypeHTTPS || question.Qtype == mDNS.TypeSVCB
	})
	type rrset struct {
		name       string
		class, typ uint16
	}
	var changed map[rrset]struct{}
	markChanged := func(record mDNS.RR) {
		if changed == nil {
			changed = make(map[rrset]struct{})
		}
		header := record.Header()
		changed[rrset{mDNS.CanonicalName(header.Name), header.Class, header.Rrtype}] = struct{}{}
	}
	filter := func(record mDNS.RR) bool {
		var service *mDNS.SVCB
		switch record := record.(type) {
		case *mDNS.AAAA:
			markChanged(record)
			return true
		case *mDNS.HTTPS:
			service = &record.SVCB
		case *mDNS.SVCB:
			service = record
		default:
			return false
		}
		previous := len(service.Value)
		drop := removeDomesticIPv6Hint(service, serviceQuery)
		if drop || len(service.Value) != previous {
			markChanged(record)
		}
		return drop
	}
	response.Answer = slices.DeleteFunc(response.Answer, filter)
	response.Extra = slices.DeleteFunc(response.Extra, filter)
	if len(changed) != 0 {
		// Signatures of modified or removed RRsets no longer cover the reply.
		staleSignature := func(record mDNS.RR) bool {
			signature, ok := record.(*mDNS.RRSIG)
			if !ok {
				return false
			}
			_, stale := changed[rrset{mDNS.CanonicalName(signature.Hdr.Name), signature.Hdr.Class, signature.TypeCovered}]
			return stale
		}
		response.Answer = slices.DeleteFunc(response.Answer, staleSignature)
		response.Extra = slices.DeleteFunc(response.Extra, staleSignature)
		response.AuthenticatedData = false
	}
}

func removeDomesticIPv6Hint(service *mDNS.SVCB, serviceQuery bool) (drop bool) {
	var ipv6Hint, usableIPv4Hint bool
	for _, param := range service.Value {
		switch param := param.(type) {
		case *mDNS.SVCBIPv6Hint:
			ipv6Hint = true
		case *mDNS.SVCBIPv4Hint:
			usableIPv4Hint = slices.ContainsFunc(param.Hint, func(ip net.IP) bool {
				return ip.To4() != nil && ip.IsGlobalUnicast()
			})
		case *mDNS.SVCBMandatory:
			if slices.Contains(param.Code, mDNS.SVCB_IPV6HINT) {
				return true
			}
		}
	}
	if !ipv6Hint {
		return false
	}
	if serviceQuery && !usableIPv4Hint {
		return true
	}
	service.Value = slices.DeleteFunc(service.Value, func(param mDNS.SVCBKeyValue) bool {
		return param.Key() == mDNS.SVCB_IPV6HINT
	})
	return false
}

func (t *domesticDNS) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(t.Exchange(ctx, message)) }()
}

// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
)

const BootstrapDNSType = "pipe-bootstrap-doh"

const (
	bootstrapUpstreamTimeout = 2 * time.Second
	bootstrapRefreshRetry    = 15 * time.Second
	bootstrapFamilyGrace     = 250 * time.Millisecond
)

type bootstrapDNSOptions struct {
	Hosts     []string `json:"hosts"`
	Upstreams []string `json:"upstreams"`
}

// bootstrapDNS uses the engine's direct DoH transports and keeps an isolated
// cache for the proxy endpoints. Reconnects can use a cached answer while its
// refresh is pending or an upstream is temporarily unavailable.
type bootstrapDNS struct {
	dns.TransportAdapter
	manager       adapter.DNSTransportManager
	hosts         map[string]bool
	upstreams     []adapter.DNSTransport
	ctx           context.Context
	liveIPv6      func() bool
	ipv6Upstreams map[string]bool

	mu         sync.Mutex
	cache      map[mDNS.Question]*bootstrapRecord
	generation uint64
	changed    chan struct{}
	lookups    sync.WaitGroup
}

type bootstrapRecord struct {
	response *mDNS.Msg
	refresh  time.Time
	pending  *bootstrapLookup
	err      error
}

type bootstrapLookup struct {
	done       chan struct{}
	generation uint64
	cancel     context.CancelFunc
	reset      bool
	response   *mDNS.Msg
	err        error
	completed  time.Time
	// grace is when the cold family stops being waited for, set once for the
	// whole lookup when the other family has addresses (guarded by mu).
	grace time.Time
}

func newBootstrapDNS(ctx context.Context, _ log.ContextLogger, tag string, options bootstrapDNSOptions) (adapter.DNSTransport, error) {
	if len(options.Hosts) == 0 || len(options.Upstreams) == 0 {
		return nil, errors.New("proxy bootstrap needs endpoint names and DoH upstreams")
	}
	hosts := make(map[string]bool, len(options.Hosts))
	for _, host := range options.Hosts {
		hosts[mDNS.CanonicalName(host)] = true
	}
	return &bootstrapDNS{
		TransportAdapter: dns.NewTransportAdapter(BootstrapDNSType, tag, options.Upstreams),
		manager:          service.FromContext[adapter.DNSTransportManager](ctx),
		hosts:            hosts,
		cache:            make(map[mDNS.Question]*bootstrapRecord),
		changed:          make(chan struct{}),
	}, nil
}

func (b *bootstrapDNS) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	var upstreams []adapter.DNSTransport
	for _, tag := range b.Dependencies() {
		upstream, ok := b.manager.Transport(tag)
		if !ok || upstream.Type() != C.DNSTypeHTTPS || len(upstream.Dependencies()) != 0 {
			return fmt.Errorf("proxy bootstrap upstream %q must be a direct DoH transport", tag)
		}
		if referenced, ok := upstream.(adapter.Referrer); ok && len(referenced.References()) != 0 {
			return fmt.Errorf("proxy bootstrap upstream %q cannot use a detour", tag)
		}
		upstreams = append(upstreams, upstream)
	}
	b.mu.Lock()
	b.ctx, b.upstreams = scope.Context(), upstreams
	b.mu.Unlock()
	scope.Add(func() error {
		// The scope cancels ctx first. Synchronize with any lookup being queued.
		b.mu.Lock()
		b.mu.Unlock()
		b.lookups.Wait()
		return nil
	})
	return nil
}

func (b *bootstrapDNS) Reset() {
	var cancels []context.CancelFunc
	b.mu.Lock()
	b.generation++
	// The engine resets the upstream sockets separately. Refresh the addresses
	// on the new network without losing the previous successful answers.
	for _, record := range b.cache {
		record.refresh = time.Time{}
		record.err = nil
		if pending := record.pending; pending != nil {
			record.pending = nil
			pending.reset = true
			close(pending.done)
			if pending.cancel != nil {
				cancels = append(cancels, pending.cancel)
			}
		}
	}
	close(b.changed)
	b.changed = make(chan struct{})
	b.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

func (b *bootstrapDNS) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if len(message.Question) != 1 {
		return nil, errors.New("proxy bootstrap expects one DNS question")
	}
	question := message.Question[0]
	question.Name = mDNS.CanonicalName(question.Name)
	if !b.hosts[question.Name] || question.Qclass != mDNS.ClassINET || (question.Qtype != mDNS.TypeA && question.Qtype != mDNS.TypeAAAA) {
		return nil, errors.New("proxy bootstrap only resolves configured endpoint addresses")
	}
	other := question
	other.Qtype = mDNS.TypeA
	if question.Qtype == mDNS.TypeA {
		other.Qtype = mDNS.TypeAAAA
	}
	aaaa := question.Qtype == mDNS.TypeAAAA

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if aaaa && !b.allowsIPv6() {
			return new(mDNS.Msg).SetReply(message), nil
		}
		b.mu.Lock()
		if b.ctx == nil || b.ctx.Err() != nil {
			b.mu.Unlock()
			return nil, errors.New("proxy bootstrap resolver is stopped")
		}
		record := b.cache[question]
		if record == nil {
			record = &bootstrapRecord{}
			b.cache[question] = record
		}
		if record.pending == nil && !time.Now().Before(record.refresh) {
			lookupCtx, cancel := context.WithCancel(b.ctx)
			pending := &bootstrapLookup{done: make(chan struct{}), generation: b.generation, cancel: cancel}
			record.pending = pending
			b.lookups.Add(1)
			go b.refresh(lookupCtx, record, pending, message.Copy())
		}
		response, err, pending := record.response, record.err, record.pending
		b.mu.Unlock()

		if response != nil {
			return b.reply(response, message), nil
		}
		if pending == nil {
			return nil, err
		}
		for {
			allowIPv6 := b.allowsIPv6()
			if aaaa && !allowIPv6 {
				return new(mDNS.Msg).SetReply(message), nil
			}
			b.mu.Lock()
			// Recheck ownership before handling either completion or grace expiry.
			if pending.reset || pending.generation != b.generation {
				b.mu.Unlock()
				break
			}
			if !pending.completed.IsZero() {
				b.mu.Unlock()
				return b.lookupReply(pending, message)
			}
			usePeer := aaaa || allowIPv6
			if peer := b.cache[other]; usePeer && pending.grace.IsZero() && peer != nil && len(adapter.DNSResponseAddresses(peer.response)) > 0 {
				pending.grace = time.Now().Add(bootstrapFamilyGrace)
			}
			graceDeadline, changed := pending.grace, b.changed
			if !usePeer {
				graceDeadline = time.Time{}
			}
			if !graceDeadline.IsZero() && !time.Now().Before(graceDeadline) {
				b.mu.Unlock()
				return new(mDNS.Msg).SetReply(message), nil
			}
			b.mu.Unlock()

			var timer *time.Timer
			var grace <-chan time.Time
			if !graceDeadline.IsZero() {
				timer = time.NewTimer(time.Until(graceDeadline))
				grace = timer.C
			}
			select {
			case <-ctx.Done():
				stopBootstrapTimer(timer)
				return nil, ctx.Err()
			case <-pending.done:
			case <-changed:
			case <-grace:
			}
			stopBootstrapTimer(timer)
		}
	}
}

func (b *bootstrapDNS) allowsIPv6() bool { return b.liveIPv6 == nil || b.liveIPv6() }

// bootstrapLookupReply always uses an answer that arrived; a failure after the
// other family's grace is an empty answer, so the dial goes on with that family.
func (b *bootstrapDNS) lookupReply(pending *bootstrapLookup, query *mDNS.Msg) (*mDNS.Msg, error) {
	if pending.err == nil {
		return b.reply(pending.response, query), nil
	}
	allowIPv6 := b.allowsIPv6()
	if !allowIPv6 && ipv6AddressQuestion(query) || allowIPv6 && !pending.grace.IsZero() && pending.completed.After(pending.grace) {
		return new(mDNS.Msg).SetReply(query), nil
	}
	return nil, pending.err
}

func stopBootstrapTimer(timer *time.Timer) {
	if timer == nil || timer.Stop() {
		return
	}
	select {
	case <-timer.C:
	default:
	}
}

func (b *bootstrapDNS) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(b.Exchange(ctx, message)) }()
}

func (b *bootstrapDNS) refresh(ctx context.Context, record *bootstrapRecord, pending *bootstrapLookup, message *mDNS.Msg) {
	defer b.lookups.Done()
	defer pending.cancel()
	response, err := b.exchangeUpstream(ctx, message)
	b.mu.Lock()
	defer b.mu.Unlock()
	if pending.generation != b.generation || record.pending != pending {
		return
	}
	if err == nil {
		record.response = response
		record.refresh = time.Now().Add(bootstrapTTL(response))
	} else if record.response != nil {
		record.refresh = time.Now().Add(bootstrapRefreshRetry)
	} else {
		record.refresh = time.Time{}
	}
	record.err, record.pending = err, nil
	pending.response, pending.err = response, err
	pending.completed = time.Now()
	close(pending.done)
	close(b.changed)
	b.changed = make(chan struct{})
}

func (b *bootstrapDNS) exchangeUpstream(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	var failures []error
	for _, upstream := range b.upstreams {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if b.ipv6Upstreams[upstream.Tag()] && !b.allowsIPv6() {
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, bootstrapUpstreamTimeout)
		response, err := upstream.Exchange(attemptCtx, message)
		cancel()
		if err == nil && response != nil && !response.Truncated {
			if response.Rcode == mDNS.RcodeSuccess {
				return response, nil
			}
			err = dns.RcodeError(response.Rcode)
		}
		if err == nil {
			err = errors.New("unusable DNS response")
		}
		failures = append(failures, fmt.Errorf("%s: %w", upstream.Tag(), err))
	}
	if len(failures) == 0 {
		return nil, errors.New("no eligible proxy endpoint DNS upstreams")
	}
	return nil, fmt.Errorf("proxy endpoint DNS lookup failed: %w", errors.Join(failures...))
}

func (b *bootstrapDNS) reply(response, query *mDNS.Msg) *mDNS.Msg {
	allowIPv6 := b.allowsIPv6()
	if !allowIPv6 && ipv6AddressQuestion(query) {
		return new(mDNS.Msg).SetReply(query)
	}
	reply := response.Copy()
	reply.Id = query.Id
	if !allowIPv6 {
		// Bootstrap requests address records only. Ignore any IPv6 address
		// or service bindings included in a cached IPv4 reply.
		otherFamily := func(record mDNS.RR) bool {
			kind := record.Header().Rrtype
			return kind == mDNS.TypeAAAA || kind == mDNS.TypeHTTPS || kind == mDNS.TypeSVCB
		}
		reply.Answer = slices.DeleteFunc(reply.Answer, otherFamily)
		reply.Ns = slices.DeleteFunc(reply.Ns, otherFamily)
		reply.Extra = slices.DeleteFunc(reply.Extra, otherFamily)
	}
	return reply
}

func bootstrapTTL(response *mDNS.Msg) time.Duration {
	if len(response.Answer) == 0 {
		return 30 * time.Second
	}
	ttl := response.Answer[0].Header().Ttl
	for _, answer := range response.Answer[1:] {
		ttl = min(ttl, answer.Header().Ttl)
	}
	return max(time.Second, time.Duration(ttl)*time.Second)
}

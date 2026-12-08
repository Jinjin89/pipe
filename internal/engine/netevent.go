// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing/common/control"
)

type NetworkEvent struct {
	InterfaceChanged bool // default interface or its addresses changed
	DNSOnly          bool // system DNS changed on the same interface
}

const (
	addressChangeDebounce = 500 * time.Millisecond
	addressResetInterval  = 5 * time.Second
)

type interfaceIdentity struct {
	present      bool
	name         string
	index        int
	mtu          int
	flags        net.Flags
	hardwareAddr net.HardwareAddr
	networks     []netip.Prefix
}

func identityOf(iface *control.Interface) interfaceIdentity {
	if iface == nil {
		return interfaceIdentity{}
	}
	networks := make([]netip.Prefix, 0, len(iface.Addresses))
	for _, address := range iface.Addresses {
		if address.Addr().Is6() {
			address = netip.PrefixFrom(address.Addr(), min(address.Bits(), 64)).Masked()
		}
		networks = append(networks, address)
	}
	slices.SortFunc(networks, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return cmp.Compare(a.Bits(), b.Bits())
	})
	return interfaceIdentity{
		present: true, name: iface.Name, index: iface.Index, mtu: iface.MTU, flags: iface.Flags,
		hardwareAddr: slices.Clone(iface.HardwareAddr), networks: slices.Compact(networks),
	}
}

type networkSubscriber struct {
	id      uint64
	handler func(NetworkEvent)
}

type networkEventFunnel struct {
	changed      func(hasInterface bool, observedAtNs uint64)
	notifyNative func(*control.Interface, int)
	continuousNs func() uint64

	mu               sync.Mutex
	active           bool
	closed           bool
	last             interfaceIdentity
	suppressDNSUntil time.Time
	dnsVerifyTimer   *time.Timer
	dnsVerifyAt      time.Time
	dnsRevision      uint64
	lastReset        time.Time
	addressTimer     *time.Timer
	addressRevision  uint64
	nextSubscriber   uint64
	subscribers      []networkSubscriber
}

func (f *networkEventFunnel) start(iface *control.Interface) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.last = identityOf(iface)
		f.active = true
	}
}

func (f *networkEventFunnel) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.subscribers = nil
	f.cancelAddressResetLocked()
	f.cancelDNSVerificationLocked()
}

func (f *networkEventFunnel) cancelAddressResetLocked() {
	f.addressRevision++
	if f.addressTimer != nil {
		f.addressTimer.Stop()
		f.addressTimer = nil
	}
}

func (f *networkEventFunnel) suppressDNS(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if until := time.Now().Add(d); until.After(f.suppressDNSUntil) {
		f.suppressDNSUntil = until
		if f.dnsVerifyTimer != nil {
			f.scheduleDNSVerificationLocked()
		}
	}
}

func (f *networkEventFunnel) cancelDNSVerificationLocked() {
	f.dnsRevision++
	if f.dnsVerifyTimer != nil {
		f.dnsVerifyTimer.Stop()
		f.dnsVerifyTimer = nil
	}
}

func (f *networkEventFunnel) scheduleDNSVerificationLocked() {
	if f.dnsVerifyTimer != nil && f.dnsVerifyAt.Equal(f.suppressDNSUntil) {
		return
	}
	f.cancelDNSVerificationLocked()
	f.dnsVerifyAt = f.suppressDNSUntil
	revision := f.dnsRevision
	f.dnsVerifyTimer = time.AfterFunc(time.Until(f.dnsVerifyAt), func() {
		f.mu.Lock()
		if f.closed || f.dnsRevision != revision {
			f.mu.Unlock()
			return
		}
		f.dnsVerifyTimer = nil
		handlers := slices.Clone(f.subscribers)
		f.mu.Unlock()
		publishNetworkEvent(handlers, NetworkEvent{DNSOnly: true})
	})
}

func (f *networkEventFunnel) subscribe(handler func(NetworkEvent)) func() {
	f.mu.Lock()
	if f.closed || handler == nil {
		f.mu.Unlock()
		return func() {}
	}
	f.nextSubscriber++
	id := f.nextSubscriber
	f.subscribers = append(f.subscribers, networkSubscriber{id, handler})
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		f.subscribers = slices.DeleteFunc(f.subscribers, func(s networkSubscriber) bool { return s.id == id })
		f.mu.Unlock()
	}
}

func (f *networkEventFunnel) observe(iface *control.Interface, flags int) {
	now := time.Now()
	var observedAtNs uint64
	if f.continuousNs != nil {
		observedAtNs = f.continuousNs()
	}
	identity := identityOf(iface)
	f.mu.Lock()
	if !f.active || f.closed {
		f.mu.Unlock()
		return
	}
	newInterface := identity.present != f.last.present || identity.name != f.last.name || identity.index != f.last.index
	sameProperties := identity.mtu == f.last.mtu && identity.flags == f.last.flags && slices.Equal(identity.hardwareAddr, f.last.hardwareAddr)
	if !newInterface && sameProperties && slices.Equal(identity.networks, f.last.networks) {
		if now.Before(f.suppressDNSUntil) {
			f.scheduleDNSVerificationLocked()
			f.mu.Unlock()
			return
		}
		f.cancelDNSVerificationLocked()
		handlers := slices.Clone(f.subscribers)
		f.mu.Unlock()
		publishNetworkEvent(handlers, NetworkEvent{DNSOnly: true})
		return
	}
	f.last = identity
	f.cancelDNSVerificationLocked()
	f.cancelAddressResetLocked()
	revision := f.addressRevision
	if newInterface {
		f.lastReset = now
		f.mu.Unlock()
		f.dispatchPhysical(iface, flags, observedAtNs, revision)
		return
	}
	// Changes on the same uplink share one trailing reset. Changing
	// the interface itself cancels this delay and publishes immediately.
	delay := max(addressChangeDebounce, f.lastReset.Add(addressResetInterval).Sub(now))
	f.addressTimer = time.AfterFunc(delay, func() {
		f.mu.Lock()
		if f.closed || f.addressRevision != revision {
			f.mu.Unlock()
			return
		}
		f.addressTimer = nil
		f.lastReset = time.Now()
		f.mu.Unlock()
		f.dispatchPhysical(iface, flags, observedAtNs, revision)
	})
	f.mu.Unlock()
}

func (f *networkEventFunnel) dispatchPhysical(iface *control.Interface, flags int, observedAtNs, revision uint64) {
	f.mu.Lock()
	if f.closed || f.addressRevision != revision {
		f.mu.Unlock()
		return
	}
	handlers := slices.Clone(f.subscribers)
	f.mu.Unlock()
	if f.notifyNative != nil {
		f.notifyNative(iface, flags)
	}
	if f.changed != nil {
		f.changed(iface != nil, observedAtNs)
	}
	publishNetworkEvent(handlers, NetworkEvent{InterfaceChanged: true})
}

func publishNetworkEvent(handlers []networkSubscriber, event NetworkEvent) {
	for _, sub := range handlers {
		sub.handler(event)
	}
}

// SuppressSelfDNSChange defers DNS-only reconciliation for d.
func (i *Instance) SuppressSelfDNSChange(d time.Duration) { i.events.suppressDNS(d) }

// OnNetworkEvent subscribes to physical interface and system DNS changes.
func (i *Instance) OnNetworkEvent(handler func(NetworkEvent)) func() {
	return i.events.subscribe(handler)
}

func (i *Instance) onPhysicalNetworkChange(hasInterface bool, observedAtNs uint64) {
	i.resetMu.Lock()
	defer i.resetMu.Unlock()
	if !i.started || i.closed || i.ctx.Err() != nil {
		return
	}
	i.refreshLiveIPv6()
	if hasInterface && observedAtNs > i.lastNativeReset.Load() {
		i.lastNativeReset.Store(observedAtNs)
	}
	if i.relay != nil {
		i.relay.reset()
	}
	i.clearDNSCache()
}

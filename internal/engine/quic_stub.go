// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !with_quic

package engine

import (
	"context"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
)

func registerQUIC(*inbound.Registry, *outbound.Registry, map[string]*reloadableInbound, Options, *relayState, *atomic.Uint64, ...*deviceSessions) {
}

func retireFastOutbound(_ context.Context, _ adapter.Outbound, generation *atomic.Uint64, expected uint64) bool {
	return advanceFastCounter(generation, expected)
}

// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

// desktopMonitorPlatform substitutes just the default interface monitor. The
// other capabilities retain sing-box's native implementations.
type desktopMonitorPlatform struct {
	desktopPlatformDefaults
	monitor *filteredInterfaceMonitor
}

var _ adapter.PlatformInterface = (*desktopMonitorPlatform)(nil)

func (p *desktopMonitorPlatform) Initialize(nm adapter.NetworkManager) error {
	p.monitor.networkManager = nm
	return nil
}

func (*desktopMonitorPlatform) UsePlatformDefaultInterfaceMonitor() bool { return true }

func (p *desktopMonitorPlatform) CreateDefaultInterfaceMonitor(logger logger.Logger) tun.DefaultInterfaceMonitor {
	p.monitor.logger = logger
	return p.monitor
}

type desktopPlatformDefaults struct{}

func (desktopPlatformDefaults) UsePlatformAutoDetectInterfaceControl() bool { return false }
func (desktopPlatformDefaults) AutoDetectInterfaceControl(int) error        { return errors.ErrUnsupported }
func (desktopPlatformDefaults) UsePlatformInterface() bool                  { return false }
func (desktopPlatformDefaults) OpenInterface(*tun.Options, option.TunPlatformOptions) (tun.Tun, error) {
	return nil, errors.ErrUnsupported
}
func (desktopPlatformDefaults) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }
func (desktopPlatformDefaults) UsePlatformNetworkInterfaces() bool                     { return false }
func (desktopPlatformDefaults) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return nil, errors.ErrUnsupported
}
func (desktopPlatformDefaults) UnderNetworkExtension() bool              { return false }
func (desktopPlatformDefaults) NetworkExtensionIncludeAllNetworks() bool { return false }
func (desktopPlatformDefaults) ClearDNSCache()                           {}
func (desktopPlatformDefaults) RequestPermissionForWIFIState() error     { return nil }
func (desktopPlatformDefaults) ReadWIFIState(context.Context) adapter.WIFIState {
	return adapter.WIFIState{}
}
func (desktopPlatformDefaults) UsePlatformConnectionOwnerFinder() bool { return false }
func (desktopPlatformDefaults) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, errors.ErrUnsupported
}
func (desktopPlatformDefaults) UsePlatformWIFIMonitor() bool  { return false }
func (desktopPlatformDefaults) UsePlatformNotification() bool { return false }
func (desktopPlatformDefaults) SendNotification(*adapter.Notification) error {
	return errors.ErrUnsupported
}
func (desktopPlatformDefaults) CancelNotification(string, int32) error { return errors.ErrUnsupported }
func (desktopPlatformDefaults) MyInterfaceAddress() []netip.Addr       { return nil }
func (desktopPlatformDefaults) UsePlatformNeighborResolver() bool      { return false }
func (desktopPlatformDefaults) StartNeighborMonitor(adapter.NeighborUpdateListener) error {
	return errors.ErrUnsupported
}
func (desktopPlatformDefaults) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (desktopPlatformDefaults) UsePlatformShell() bool                                    { return false }
func (desktopPlatformDefaults) CheckPlatformShell() error                                 { return errors.ErrUnsupported }
func (desktopPlatformDefaults) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, errors.ErrUnsupported
}
func (desktopPlatformDefaults) LookupUser(string) (*adapter.PlatformUser, error) {
	return nil, errors.ErrUnsupported
}
func (desktopPlatformDefaults) LookupSFTPServer() (string, error) { return "", errors.ErrUnsupported }
func (desktopPlatformDefaults) ReadSystemSSHHostKey() ([]byte, error) {
	return nil, errors.ErrUnsupported
}
func (desktopPlatformDefaults) TailscaleHostname() string { return "" }
func (desktopPlatformDefaults) UsePlatformBridge() bool   { return false }
func (desktopPlatformDefaults) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, errors.ErrUnsupported
}

type filteredInterfaceMonitor struct {
	funnel         *networkEventFunnel
	logger         logger.Logger
	networkManager adapter.NetworkManager

	lifecycleMu sync.Mutex
	closeRaw    func() error
	mu          sync.Mutex
	raw         tun.DefaultInterfaceMonitor
	callbacks   list.List[tun.DefaultInterfaceUpdateCallback]
}

var _ tun.DefaultInterfaceMonitor = (*filteredInterfaceMonitor)(nil)

func (m *filteredInterfaceMonitor) Start() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	network, err := tun.NewNetworkUpdateMonitor(m.logger)
	if err != nil {
		return err
	}
	// A platform-supplied monitor owns the raw route updates that sing-box
	// normally registers for its network environment cache.
	netUpdate := network.RegisterCallback(func() {
		if err := m.networkManager.UpdateInterfaces(); err != nil {
			m.logger.Debug("update interfaces: ", err)
		}
	})
	raw, err := tun.NewDefaultInterfaceMonitor(network, m.logger, tun.DefaultInterfaceMonitorOptions{
		InterfaceFinder: m.networkManager.InterfaceFinder(),
	})
	if err != nil {
		network.UnregisterCallback(netUpdate)
		_ = network.Close()
		return err
	}
	m.mu.Lock()
	m.raw = raw
	m.mu.Unlock()
	m.funnel.start(raw.DefaultInterface())
	update := raw.RegisterCallback(m.funnel.observe)
	closeRaw := func() error {
		raw.UnregisterCallback(update)
		network.UnregisterCallback(netUpdate)
		return errors.Join(raw.Close(), network.Close())
	}
	if err := network.Start(); err != nil {
		m.funnel.close()
		return errors.Join(err, closeRaw())
	}
	if err := raw.Start(); err != nil {
		m.funnel.close()
		return errors.Join(err, closeRaw())
	}
	m.closeRaw = closeRaw
	return nil
}

func (m *filteredInterfaceMonitor) Close() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.funnel.close()
	if m.closeRaw == nil {
		return nil
	}
	err := m.closeRaw()
	m.closeRaw = nil
	return err
}

func (m *filteredInterfaceMonitor) rawMonitor() tun.DefaultInterfaceMonitor {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.raw
}

func (m *filteredInterfaceMonitor) DefaultInterface() *control.Interface {
	if raw := m.rawMonitor(); raw != nil {
		return raw.DefaultInterface()
	}
	return nil
}

func (m *filteredInterfaceMonitor) OverrideAndroidVPN() bool {
	raw := m.rawMonitor()
	return raw != nil && raw.OverrideAndroidVPN()
}

func (m *filteredInterfaceMonitor) AndroidVPNEnabled() bool {
	raw := m.rawMonitor()
	return raw != nil && raw.AndroidVPNEnabled()
}

func (m *filteredInterfaceMonitor) RegisterMyInterface(name string) {
	if raw := m.rawMonitor(); raw != nil {
		raw.RegisterMyInterface(name)
	}
}

func (m *filteredInterfaceMonitor) MyInterfaces() []string {
	if raw := m.rawMonitor(); raw != nil {
		return raw.MyInterfaces()
	}
	return nil
}

func (m *filteredInterfaceMonitor) RegisterCallback(callback tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.callbacks.PushBack(callback)
}

func (m *filteredInterfaceMonitor) UnregisterCallback(element *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbacks.Remove(element)
}

func (m *filteredInterfaceMonitor) notify(iface *control.Interface, flags int) {
	m.mu.Lock()
	callbacks := m.callbacks.Array()
	m.mu.Unlock()
	for _, callback := range callbacks {
		callback(iface, flags)
	}
}

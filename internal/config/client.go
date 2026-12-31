// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"runtime"
	"slices"
	"strings"

	"pipe/internal/engine"
	"pipe/internal/failover"
	"pipe/internal/link"
)

const (
	DefaultListen      = "127.0.0.1:7890"
	privateLocalDNS    = "private-local"
	domesticDoH        = "domestic-doh"
	domesticDoHIPv6    = "domestic-doh-v6"
	proxyBootstrapDoH  = "proxy-bootstrap-doh"
	bootstrapAliDNSDoH = "bootstrap-alidns-doh"
	bootstrapAliDNSV6  = "bootstrap-alidns-doh-v6"
	bootstrapBackupDoH = "bootstrap-backup-doh"
	bootstrapBackupV6  = "bootstrap-backup-doh-v6"
	localMDNS          = "local-mdns"
	lanMDNS            = "lan-mdns"
	// The pinned uTLS Chrome profile uses Chrome 133.
	chromeDesktopUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)

type ClientOptions struct {
	Preferences
	Profile     *link.Profile
	Relay       string // optional relay code
	Listen      string
	SystemProxy bool
	Tier        failover.Tier
	Mobile      bool
	// TUNListen adds the loopback mixed inbound on Listen next to the TUN
	// inbound (APP_DESIGN §8.4). It has no effect without TUN or with Mobile.
	TUNListen bool
	// TUNIPv6 gives the TUN an IPv6 address and routes. Set it when the
	// network has IPv6, so no IPv6 traffic can go around Pipe. Leave it off
	// on IPv4-only networks: a TUN accepts every TCP handshake itself, so an
	// IPv6 route it can't serve leaves apps "connected, then reset" instead
	// of falling back to IPv4.
	TUNIPv6       bool
	LogLevel      string // warn (default), info or debug
	TestAddress   netip.Addr
	TestCAFile    string
	TestHosts     map[string]netip.Addr
	LANDNSServers func() []netip.AddrPort
}

func BuildClient(options ClientOptions) (engine.Options, error) {
	return buildClientForOS(options, runtime.GOOS)
}

func buildClientForOS(options ClientOptions, goos string) (engine.Options, error) {
	var result engine.Options
	if !ValidMode(options.Mode) {
		return result, errors.New("mode must be smart, global or direct")
	}
	if options.TUN && options.SystemProxy {
		return result, errors.New("--tun and --system-proxy are mutually exclusive")
	}
	var inbound engine.Object
	var extra []engine.Object
	if options.TUN {
		inbound = tunInboundForOS(options, goos)
	}
	if !options.TUN || (options.TUNListen && !options.Mobile) {
		if options.Listen == "" {
			options.Listen = DefaultListen
		}
		listen, err := netip.ParseAddrPort(options.Listen)
		if err != nil || !listen.Addr().IsLoopback() || listen.Port() == 0 {
			return result, errors.New("--listen requires a loopback IP address and a nonzero port")
		}
		mixed := engine.Object{
			"type": "mixed", "tag": "mixed-in", "listen": listen.Addr().String(), "listen_port": listen.Port(),
			"set_system_proxy": options.SystemProxy,
		}
		if options.TUN {
			extra = append(extra, mixed)
		} else {
			inbound = mixed
		}
	}
	if options.Profile == nil && (options.Mode != Direct || needsProxy(options.Rules)) {
		return result, errors.New("a server profile is required for proxy routing")
	}
	if options.TestAddress.IsValid() && (options.TestCAFile == "" ||
		(!options.TestAddress.IsLoopback() && !options.TestAddress.IsPrivate())) {
		return result, errors.New("--test-address requires --test-ca and a loopback or private IP address")
	}
	if len(options.TestHosts) != 0 && options.TestCAFile == "" {
		return result, errors.New("--test-hosts requires --test-ca")
	}
	if options.Tier == "" {
		options.Tier = failover.Auto
	}
	if options.Tier != failover.Auto && (options.Profile == nil || !slices.Contains(failover.Available(options.Profile.CDN != ""), options.Tier)) {
		return result, fmt.Errorf("tier %q is unavailable", options.Tier)
	}
	if options.Relay != "" && options.Profile == nil {
		return result, errors.New("a server profile is required for a relay")
	}
	outbounds := []engine.Object{
		{"type": "direct", "tag": "direct", "domain_resolver": resolver(domesticDoH, options.IPv6)},
		{"type": "direct", "tag": "lan", "domain_resolver": resolver(privateLocalDNS, options.IPv6)},
		{"type": "block", "tag": "block"},
	}
	if options.LANDNSServers != nil && goos == "darwin" {
		outbounds = append(outbounds, engine.Object{"type": "direct", "tag": lanMDNS, "domain_resolver": resolver(localMDNS, options.IPv6)})
	}
	var relay engine.Relay
	if options.Profile != nil {
		tiers, compiledRelay, err := tierOutbounds(options)
		if err != nil {
			return result, err
		}
		outbounds = append(outbounds, tiers...)
		outbounds = append(outbounds, proxySelector(tiers, options.Tier))
		relay = compiledRelay
	}
	logLevel := options.LogLevel
	switch logLevel {
	case "":
		logLevel = "warn"
	case "warn", "info", "debug":
	default:
		return result, errors.New("log level must be warn, info or debug")
	}
	result.Config = engine.Object{
		"log":       engine.Object{"level": logLevel, "output": "stderr"},
		"inbounds":  append([]engine.Object{inbound}, extra...),
		"outbounds": outbounds,
		"dns":       clientDNS(options, relay, goos),
		"route":     clientRouteForOS(options, goos),
	}
	result.IPv6Allowed = options.IPv6
	result.LANDNSServers = options.LANDNSServers
	result.Relay = relay
	result.RuleSets = []string{"geosite-private", "geosite-cn"}
	if options.Mode == Smart {
		result.RuleSets = append(result.RuleSets, "geosite-geolocation-!cn", "geoip-cn")
	}
	return result, nil
}

func tunInboundForOS(options ClientOptions, goos string) engine.Object {
	stack := "mixed"
	if options.Mobile || goos == "android" {
		stack = "gvisor"
	}
	address := []string{"172.19.0.1/30"}
	if options.TUNIPv6 {
		address = append(address, "fdfe:dcba:9876::1/126")
	}
	inbound := engine.Object{
		"type": "tun", "tag": "tun-in", "address": address,
		"auto_route": true, "strict_route": true, "stack": stack, "dns_mode": "hijack",
	}
	// Leave desktop MTU unset. On macOS mixed TUN, an MTU <= 9000 enables
	// unsafe sing-tun batch I/O. A small MTU can also fragment IPv6 UDP,
	// which the pinned mixed stack drops.
	if options.Mobile {
		inbound["mtu"] = 9000
	}
	if options.Profile != nil || len(options.Rules) > 0 {
		// Recovered fake IPs and user rules both need a routing decision per
		// destination, even when a socket already has an allowed UDP session.
		inbound["udp_mapping"] = "address_and_port_dependent"
	}
	return inbound
}

func needsProxy(rules []Rule) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.Action == "proxy" })
}

func isProcessRule(r Rule) bool {
	return r.Field == "process_name" || r.Field == "process_path" || r.Field == "package_name"
}

func hasFakeIPProxyRule(rules []Rule) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool {
		return r.Action == "proxy" && r.Field != "ip_cidr"
	})
}

func usesFakeIP(options ClientOptions) bool {
	return options.TUN && options.Profile != nil && (options.Mode != Direct || hasFakeIPProxyRule(options.Rules))
}

func tierOutbounds(options ClientOptions) ([]engine.Object, engine.Relay, error) {
	p := *options.Profile
	var code Relay
	if options.Relay != "" {
		parsed, err := ParseRelay(options.Relay, p.Host)
		if err != nil {
			return nil, engine.Relay{}, err
		}
		code = parsed
	}
	relay, err := relayForProfile(code, p)
	if err != nil {
		return nil, engine.Relay{}, err
	}
	keys := link.Derive(p.Seed)
	origin, cdn, cdnPort := p.Host, p.CDN, p.CDNEndpointPort()
	if options.TestAddress.IsValid() {
		origin = options.TestAddress.String()
		cdn = origin
		if p.CDNPort == 0 {
			cdnPort = p.ServerPort()
		}
	}
	// Hysteria2 requires the native QUIC TLS config, which uTLS cannot export.
	fastTLS := clientTLS(p.FastServerName(), options.TestCAFile)
	if p.FastPin != "" {
		// Parse has already checked the strict base64url form. JSON encodes
		// byte slices as standard base64, as required by sing-box.
		pin, _ := link.DecodeKey(p.FastPin)
		fastTLS["certificate_public_key_sha256"] = [][]byte{pin[:]}
		delete(fastTLS, "certificate_path")
	}
	stealthTLS := chromeTLS(p.StealthServerName(), options.TestCAFile)
	stealthTLS["reality"] = engine.Object{"enabled": true, "public_key": link.EncodeKey(p.PublicKey), "short_id": keys.RealitySID}
	fast := engine.Object{
		"type": "hysteria2", "tag": "fast", "server": origin, "server_port": p.FastEndpointPort(),
		"password": keys.HY2Password, "bbr_profile": "standard", "tls": fastTLS,
	}
	if p.FastHop != "" {
		fast["server_ports"] = []string{strings.Replace(p.FastHop, "-", ":", 1)}
		fast["hop_interval"] = "30s"
	}
	outbounds := []engine.Object{
		fast,
		{
			"type": "vless", "tag": "stealth", "server": origin, "server_port": p.StealthEndpointPort(),
			"uuid": keys.VLESSUUID, "flow": "xtls-rprx-vision", "tls": stealthTLS,
		},
	}
	if p.CDN != "" {
		path := p.WSPath
		if path == "" {
			path = "/"
		}
		outbounds = append(outbounds, engine.Object{
			"type": "vmess", "tag": "rescue", "server": cdn, "server_port": cdnPort,
			"uuid": keys.VMessUUID, "security": "chacha20-poly1305", "alter_id": 0, "tls": chromeTLS(p.CDN, options.TestCAFile),
			"transport": engine.Object{
				"type": "ws", "path": path, "headers": engine.Object{"Host": p.CDN, "User-Agent": chromeDesktopUA},
				"max_early_data": engine.WebSocketEarlyDataLimit, "early_data_header_name": engine.WebSocketEarlyDataHeader,
			},
		})
	}
	hasRelayName := link.ValidDNSName(relay.Host)
	for _, outbound := range outbounds {
		_, err := netip.ParseAddr(outbound["server"].(string))
		if err != nil || (hasRelayName && slices.Contains(relay.Tags, outbound["tag"].(string))) {
			bootstrap := resolver(proxyBootstrapDoH, options.IPv6)
			// The bootstrap transport owns its positive and last-good cache.
			bootstrap["disable_cache"] = true
			outbound["domain_resolver"] = bootstrap
		}
	}
	return outbounds, relay, nil
}

func proxySelector(tiers []engine.Object, tier failover.Tier) engine.Object {
	available := make([]string, 0, len(tiers))
	for _, outbound := range tiers {
		available = append(available, outbound["tag"].(string))
	}
	return engine.Object{
		"type": "selector", "tag": "proxy", "outbounds": available, "default": initialProxyTier(tier), "interrupt_exist_connections": false,
	}
}

func initialProxyTier(tier failover.Tier) string {
	if tier == failover.Auto {
		return string(failover.Fast)
	}
	return string(tier)
}

func relayForProfile(code Relay, profile link.Profile) (engine.Relay, error) {
	relay := engine.Relay{Host: code.Host}
	if code.Host == "" {
		return relay, nil
	}
	if code.bare() {
		code.StealthPort = profile.StealthEndpointPort()
		code.FastPort, code.FastHop = profile.FastEndpointPort(), profile.FastHop
	}
	if code.StealthPort != 0 {
		relay.StealthPort = code.StealthPort
		relay.Tags = append(relay.Tags, "stealth")
	}
	if profile.FastPin == "" {
		return relay, nil
	}
	relay.FastPort = code.FastPort
	if code.FastHop != "" {
		first, _, err := link.ParseHop(code.FastHop)
		if err != nil {
			return engine.Relay{}, err
		}
		relay.FastPort = first
		relay.FastPorts = strings.Replace(code.FastHop, "-", ":", 1)
	}
	if relay.FastPort != 0 {
		relay.Tags = append(relay.Tags, "fast")
	}
	return relay, nil
}

func chromeTLS(name, caFile string) engine.Object {
	options := clientTLS(name, caFile)
	options["utls"] = engine.Object{"enabled": true, "fingerprint": "chrome"}
	return options
}

func clientTLS(name, caFile string) engine.Object {
	options := engine.Object{"enabled": true, "server_name": name}
	if caFile != "" {
		options["certificate_path"] = caFile
	}
	return options
}

func resolver(server string, ipv6 bool) engine.Object {
	options := engine.Object{"server": server}
	if !ipv6 {
		options["strategy"] = "ipv4_only"
	}
	return options
}

func privateDomains() engine.Object {
	return engine.Object{"type": "logical", "mode": "or", "rules": []engine.Object{
		{"rule_set": "geosite-private"}, {"domain_suffix": []string{"local", "lan", "home.arpa"}},
	}}
}

// smartProxyGoogleDomains matches global Google namespaces and exact aliases
// in the legacy CN overlay. The connectivity check keeps its captive-portal path.
func smartProxyGoogleDomains() engine.Object {
	return engine.Object{
		"type": "logical", "mode": "and",
		"rules": []engine.Object{
			{
				"domain": []string{
					"redirector.c.youtubeeducation.com", "app-analytics-services.com", "clickserve.cc-dt.com",
					"apps5.oingo.com", "www.destinationurl.com", "www.pxcc.com",
					"redirector.xn--ngstr-lra8j.com", "redirector.bdn.dev",
				},
				"domain_suffix": []string{
					"google.com", "gstatic.com", "googleapis.com", "googlevideo.com",
					"gvt1.com", "gvt2.com", "pki.goog", "floonet.goog",
					"recaptcha.net", "ampproject.org", "crashlytics.com", "app-measurement.com",
					"google-analytics.com", "googleanalytics.com", "googletagmanager.com", "googleoptimize.com",
					"googlesyndication.com", "googletagservices.com", "googleadservices.com", "googleads.com",
					"googletraveladservices.com", "googleflights.net",
					"doubleclick.net", "2mdn.net", "admob.com", "dartsearch.net", "urchin.com",
				},
			},
			{"domain_suffix": "connectivitycheck.gstatic.com", "invert": true},
		},
	}
}

func clientRouteForOS(options ClientOptions, goos string) engine.Object {
	rules := []engine.Object{{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}, {"port": 53, "action": "hijack-dns"}}
	if len(options.TestHosts) != 0 {
		resolve := resolver(engine.TestHostsTag, options.IPv6)
		resolve["domain"] = slices.Sorted(maps.Keys(options.TestHosts))
		resolve["action"] = "resolve"
		rules = append(rules, resolve)
	}
	if options.LANDNSServers != nil && goos == "darwin" {
		rules = append(rules, engine.Object{"domain_suffix": "local", "outbound": lanMDNS})
	}
	// LAN is always direct, ahead of user rules.
	private := privateDomains()
	private["outbound"] = "lan"
	rules = append(rules, private, engine.Object{"ip_is_private": true, "outbound": "lan"})
	for _, r := range options.Rules {
		if r.Field == "ip_cidr" {
			version := 4
			if prefix, err := netip.ParsePrefix(r.Match); err == nil && prefix.Addr().Is6() {
				version = 6
			}
			rules = append(rules, engine.Object{
				"type": "logical", "mode": "and", "outbound": r.Action,
				"rules": []engine.Object{{"ip_version": version}, {"ip_cidr": r.Match}},
			})
			continue
		}
		rules = append(rules, engine.Object{r.Field: r.Match, "outbound": r.Action})
	}
	if options.Mode == Smart {
		google := smartProxyGoogleDomains()
		google["outbound"] = "proxy"
		rules = append(rules,
			google,
			engine.Object{"rule_set": "geosite-cn", "outbound": "direct"},
			engine.Object{"rule_set": "geosite-geolocation-!cn", "outbound": "proxy"},
			engine.Object{"type": "logical", "mode": "and", "outbound": "direct", "rules": []engine.Object{
				// ip_version describes the destination after fake-IP recovery.
				{"type": "logical", "mode": "or", "rules": []engine.Object{{"ip_version": 4}, {"ip_version": 6}}},
				{"rule_set": "geoip-cn"},
			}},
		)
	}
	final := "proxy"
	if options.Mode == Direct {
		final = "direct"
	}
	return engine.Object{
		"rules": rules, "final": final, "auto_detect_interface": options.TUN || !options.TestAddress.IsValid(),
		"default_domain_resolver": resolver(domesticDoH, options.IPv6),
	}
}

func clientDNS(options ClientOptions, relay engine.Relay, goos string) engine.Object {
	privateType := "local"
	if options.LANDNSServers != nil {
		privateType = engine.LANDNSType
	}
	domestic := engine.Object{
		"type": engine.DomesticDNSType, "tag": domesticDoH,
		"servers": []string{"223.5.5.5", "223.6.6.6"}, "server_name": "dns.alidns.com",
	}
	if options.IPv6 {
		domestic["servers_v6"] = []string{"2400:3200::1", "2400:3200:baba::1"}
	}
	if options.TestCAFile != "" {
		domestic["certificate_path"] = options.TestCAFile
	}
	servers := []engine.Object{{"type": privateType, "tag": privateLocalDNS}, domestic}
	useMDNS := options.LANDNSServers != nil && goos == "darwin"
	if useMDNS {
		servers = append(servers, engine.Object{"type": "local", "tag": localMDNS})
	}
	if len(options.TestHosts) != 0 {
		servers = append(servers, engine.Object{"type": "hosts", "tag": engine.TestHostsTag, "predefined": options.TestHosts})
	}
	if options.Profile != nil {
		proxy := engine.Object{
			"type": engine.ProxyDNSType, "tag": "proxy-doh", "server": "1.1.1.1",
			"server_name": "cloudflare-dns.com", "initial_tier": initialProxyTier(options.Tier),
		}
		if options.TestCAFile != "" {
			proxy["certificate_path"] = options.TestCAFile
		}
		servers = append(servers, proxy)
	}
	servers = append(servers, proxyBootstrapServers(options, relay)...)
	final := "proxy-doh"
	if options.Mode == Direct {
		final = domesticDoH
	}
	var rules []engine.Object
	if !options.IPv6 {
		rules = append(rules, engine.Object{"query_type": "AAAA", "action": "predefined", "rcode": "NOERROR"})
	}
	if useMDNS {
		// mDNSResponder must handle .local multicast while private unicast names
		// use the physical network's DNS servers.
		rules = append(rules, engine.Object{"domain_suffix": "local", "server": localMDNS})
	}
	private := privateDomains()
	private["server"] = privateLocalDNS
	rules = append(rules, private)
	// Direct still needs the shared transport to recover fake IPs cached before
	// a mode switch. Only DNS rules targeting this server issue new addresses.
	attachFakeIP := options.TUN && options.Profile != nil
	if attachFakeIP {
		servers = append(servers, engine.Object{
			"type": "fakeip", "tag": "fake-ip", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18",
		})
	}
	useFake := usesFakeIP(options)
	uncertainProcess := false
	for _, rule := range options.Rules {
		if rule.Field == "ip_cidr" {
			continue
		}
		// The OS resolver can hide the app at DNS time. Keep subsequent direct
		// names synthetic until the connection can match the earlier app rule.
		if useFake && isProcessRule(rule) && (rule.Action == "proxy" || rule.Action == "block") {
			uncertainProcess = true
		}
		switch rule.Action {
		case "block":
			rules = append(rules, engine.Object{rule.Field: rule.Match, "action": "predefined", "rcode": "NXDOMAIN"})
		case "direct":
			if useFake {
				if uncertainProcess {
					rules = append(rules, fakeIPRule(engine.Object{rule.Field: rule.Match}))
				}
				rules = append(rules, fakeIPHintRule(engine.Object{rule.Field: rule.Match}))
			}
			rules = append(rules, engine.Object{rule.Field: rule.Match, "server": domesticDoH})
		case "proxy":
			if useFake {
				rules = append(rules,
					fakeIPRule(engine.Object{rule.Field: rule.Match}),
					fakeIPHintRule(engine.Object{rule.Field: rule.Match}),
				)
			}
			rules = append(rules, engine.Object{rule.Field: rule.Match, "server": "proxy-doh"})
		}
	}
	if options.Mode == Smart {
		if options.Profile != nil {
			if useFake {
				rules = append(rules, fakeIPRule(smartProxyGoogleDomains()), fakeIPHintRule(smartProxyGoogleDomains()))
			}
			google := smartProxyGoogleDomains()
			google["server"] = "proxy-doh"
			rules = append(rules, google)
		}
		if useFake {
			if uncertainProcess {
				rules = append(rules, fakeIPRule(engine.Object{"rule_set": "geosite-cn"}))
			}
			rules = append(rules, fakeIPHintRule(engine.Object{"rule_set": "geosite-cn"}))
		}
		rules = append(rules, engine.Object{"rule_set": "geosite-cn", "server": domesticDoH})
	}
	// Direct can decide unmatched names at DNS time unless an earlier app rule
	// may proxy or block them. Suppress hints either way to preserve routing under ECH.
	if useFake {
		if options.Mode != Direct || uncertainProcess {
			rules = append(rules, fakeIPRule(nil))
		}
		rules = append(rules, fakeIPHintRule(nil))
	}
	dns := engine.Object{"servers": servers, "rules": rules, "final": final, "reverse_mapping": true}
	if !options.IPv6 {
		dns["strategy"] = "ipv4_only"
	}
	return dns
}

func domesticDNS(ipv6 bool) engine.Object {
	tag, address := domesticDoH, "223.5.5.5"
	if ipv6 {
		tag, address = domesticDoHIPv6, "2400:3200::1"
	}
	return nativeDoH(tag, address, "dns.alidns.com")
}

func nativeDoH(tag, address, serverName string) engine.Object {
	return engine.Object{"type": "https", "tag": tag, "server": address, "tls": clientTLS(serverName, "")}
}

func proxyBootstrapServers(options ClientOptions, relay engine.Relay) []engine.Object {
	hosts := proxyEndpointNames(options, relay)
	if len(hosts) == 0 {
		return nil
	}
	// BuildProbe already defines native AliDNS transports as its defaults.
	// A client has a separate domestic transport, so give bootstrap its own.
	primaryV4, primaryV6 := domesticDoH, domesticDoHIPv6
	var servers []engine.Object
	if options.Mode != "" {
		primaryV4, primaryV6 = bootstrapAliDNSDoH, bootstrapAliDNSV6
		servers = append(servers, nativeDoH(primaryV4, "223.5.5.5", "dns.alidns.com"))
		if options.IPv6 {
			servers = append(servers, nativeDoH(primaryV6, "2400:3200::1", "dns.alidns.com"))
		}
	}
	servers = append(servers, nativeDoH(bootstrapBackupDoH, "1.1.1.1", "cloudflare-dns.com"))
	upstreams := []string{primaryV4, bootstrapBackupDoH}
	if options.IPv6 {
		servers = append(servers, nativeDoH(bootstrapBackupV6, "2606:4700:4700::1111", "cloudflare-dns.com"))
		upstreams = append(upstreams, primaryV6, bootstrapBackupV6)
	}
	return append(servers, engine.Object{"type": engine.BootstrapDNSType, "tag": proxyBootstrapDoH, "hosts": hosts, "upstreams": upstreams})
}

func proxyEndpointNames(options ClientOptions, relay engine.Relay) []string {
	var hosts []string
	if options.Profile != nil && !options.TestAddress.IsValid() {
		for _, host := range []string{options.Profile.Host, options.Profile.CDN} {
			if _, err := netip.ParseAddr(host); host != "" && err != nil {
				hosts = append(hosts, host)
			}
		}
	}
	if len(relay.Tags) != 0 && link.ValidDNSName(relay.Host) && !slices.ContainsFunc(hosts, func(host string) bool {
		return strings.EqualFold(host, relay.Host)
	}) {
		hosts = append(hosts, relay.Host)
	}
	return hosts
}

func fakeIPRule(match engine.Object) engine.Object {
	// A 1 s TTL keeps apps from holding fake IPs that a restarted or stopped
	// engine no longer knows (the default is 600 s).
	return engine.Object{
		"type": "logical", "mode": "and", "rules": fakeIPConditions([]string{"A", "AAAA"}, match),
		"server": "fake-ip", "rewrite_ttl": 1,
	}
}

func fakeIPHintRule(match engine.Object) engine.Object {
	// HTTPS and SVCB can carry real address hints that bypass the fake-IP table.
	// Even on direct names, ECH's outer SNI can override the domain used for routing.
	return engine.Object{
		"type": "logical", "mode": "and", "rules": fakeIPConditions([]string{"HTTPS", "SVCB"}, match),
		"action": "predefined", "rcode": "NOERROR",
	}
}

func fakeIPConditions(queryTypes []string, match engine.Object) []engine.Object {
	exempt := engine.Object{
		"type": "logical", "mode": "or", "invert": true,
		"rules": []engine.Object{
			{"domain_suffix": []string{
				"in-addr.arpa", "ip6.arpa", "pool.ntp.org", "time.apple.com", "time.windows.com", "time.google.com",
				"connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com", "captive.apple.com",
				"msftconnecttest.com", "msftncsi.com", "detectportal.firefox.com", "nmcheck.gnome.org", "connectivity-check.ubuntu.com",
			}},
			{"domain_regex": `(?i)(^|\.)(ntp|stun|turn)[0-9-]*(\.|$)`},
		},
	}
	conditions := []engine.Object{{"query_type": queryTypes}, exempt}
	if match != nil {
		conditions = append(conditions, match)
	}
	return conditions
}

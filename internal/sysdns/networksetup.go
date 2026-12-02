// SPDX-License-Identifier: GPL-3.0-or-later

package sysdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Networksetup controls DNS on macOS network services and reads the active
// service's DHCP/RA resolver list from scutil. Its runners can be called concurrently.
type Networksetup struct {
	Run        Runner
	RunContext ContextRunner
	// PrefsSignature optionally identifies the committed network preferences.
	PrefsSignature func() (string, bool)
}

type serviceDNS struct {
	Name      string   `json:"name"`
	Automatic bool     `json:"automatic"`
	Servers   []string `json:"servers,omitempty"`
}

type macSnapshot struct {
	Services []serviceDNS `json:"services"`
	Global   []string     `json:"global,omitempty"`
	Resolver string       `json:"resolver,omitempty"`
}

type appliedFingerprint struct {
	location   string
	currentSet string
	serviceIDs map[string]string
	prefsSig   string
}

func (f appliedFingerprint) matches(other appliedFingerprint) bool {
	return f.location != "" && f.location == other.location &&
		f.currentSet == other.currentSet && maps.Equal(f.serviceIDs, other.serviceIDs)
}

func (n Networksetup) run(name string, args ...string) (string, error) {
	return n.runCtx(context.Background(), name, args...)
}

func (n Networksetup) runCtx(ctx context.Context, name string, args ...string) (string, error) {
	if n.RunContext != nil {
		return n.RunContext(ctx, name, args...)
	}
	if n.Run != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return n.Run(name, args...)
	}
	return ExecRunnerContext(ctx, name, args...)
}

func (n Networksetup) services(ctx context.Context) ([]string, error) {
	out, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	return parseServices(out), nil
}

func (n Networksetup) allServices() ([]string, error) {
	out, err := n.run("/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var names []string
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || (i == 0 && strings.HasPrefix(line, "An asterisk")) {
			continue
		}
		names = append(names, strings.TrimPrefix(line, "*"))
	}
	return names, nil
}

func parseServices(out string) []string {
	var names []string
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "*") || (i == 0 && strings.HasPrefix(line, "An asterisk")) {
			continue
		}
		names = append(names, line)
	}
	return names
}

func parseDNSList(out string) (servers []string, automatic bool, err error) {
	if strings.Contains(strings.ToLower(out), "there aren't any dns servers") {
		return nil, true, nil
	}
	for _, line := range strings.Split(out, "\n") {
		value := strings.TrimSpace(line)
		if addr, err := netip.ParseAddr(value); err == nil {
			servers = append(servers, addr.String())
		}
	}
	if len(servers) == 0 {
		return nil, false, errors.New("networksetup returned an unrecognized DNS server list")
	}
	return servers, false, nil
}

func parseAddresses(values []string, primaryInterface ...string) []netip.AddrPort {
	servers := make([]netip.AddrPort, 0, len(values))
	zone := ""
	if len(primaryInterface) > 0 && !strings.ContainsAny(primaryInterface[0], "/% \t\r\n") {
		zone = primaryInterface[0]
	}
	for _, value := range values {
		addr, err := netip.ParseAddr(strings.TrimSpace(value))
		if err == nil {
			if addr.IsLinkLocalUnicast() && addr.Zone() == "" && zone != "" {
				addr = addr.WithZone(zone)
			}
			servers = append(servers, netip.AddrPortFrom(addr, 53))
		}
	}
	return servers
}

func (n Networksetup) Capture() (json.RawMessage, error) {
	return n.CaptureContext(context.Background())
}

// CaptureContext saves the current DNS settings with caller cancellation.
func (n Networksetup) CaptureContext(ctx context.Context) (json.RawMessage, error) {
	names, err := n.services(ctx)
	if err != nil {
		return nil, err
	}
	saved := macSnapshot{Services: make([]serviceDNS, 0, len(names)), Resolver: TUNDNSAddress}
	for _, name := range names {
		out, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-getdnsservers", name)
		if err != nil {
			return nil, err
		}
		servers, automatic, err := parseDNSList(out)
		if err != nil {
			return nil, err
		}
		saved.Services = append(saved.Services, serviceDNS{Name: name, Automatic: automatic, Servers: servers})
	}
	global, err := n.runCtx(ctx, scutilPath, "show", "State:/Network/Global/DNS")
	if err != nil {
		return nil, err
	}
	saved.Global = parseScutilServers(global)
	return json.Marshal(saved)
}

func (n Networksetup) Extend(raw json.RawMessage) (json.RawMessage, error) {
	return n.ExtendContext(context.Background(), raw)
}

// ExtendContext captures DNS settings for new services with caller cancellation.
func (n Networksetup) ExtendContext(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var saved macSnapshot
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, err
	}
	known := make(map[string]struct{}, len(saved.Services))
	for _, service := range saved.Services {
		known[service.Name] = struct{}{}
	}
	names, err := n.services(ctx)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if _, ok := known[name]; ok {
			continue
		}
		out, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-getdnsservers", name)
		if err != nil {
			return nil, err
		}
		servers, automatic, err := parseDNSList(out)
		if err != nil {
			return nil, err
		}
		saved.Services = append(saved.Services, serviceDNS{Name: name, Automatic: automatic, Servers: servers})
	}
	return json.Marshal(saved)
}

var errDNSServicesChanged = errors.New("network services changed while applying system DNS")

func (n Networksetup) Apply(raw json.RawMessage) error {
	return n.ApplyContext(context.Background(), raw, false)
}

// ApplyContext applies the tunnel resolver with caller cancellation. Skipping
// writes requires a fingerprint from the Manager's previous successful apply.
func (n Networksetup) ApplyContext(ctx context.Context, raw json.RawMessage, _ bool) error {
	return n.applyWithFingerprint(ctx, raw, nil)
}

func (n Networksetup) applyWithFingerprint(ctx context.Context, raw json.RawMessage, applied *appliedFingerprint) error {
	var saved macSnapshot
	if err := json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	names, err := n.services(ctx)
	if err != nil {
		return err
	}
	known := make(map[string]struct{}, len(saved.Services))
	for _, service := range saved.Services {
		known[service.Name] = struct{}{}
	}
	for _, name := range names {
		if _, ok := known[name]; !ok {
			return fmt.Errorf("%w: %q", errDNSServicesChanged, name)
		}
	}
	var location string
	if applied != nil {
		location = n.currentLocation(ctx)
		if applied.location != "" && n.matchesPrefsSignature(applied.prefsSig) &&
			applied.matches(n.armedFingerprint(ctx, location, names)) {
			if err := n.checkServices(ctx, names); err != nil {
				return err
			}
			if n.currentLocation(ctx) != location {
				*applied = appliedFingerprint{}
				return fmt.Errorf("%w: network location changed during verification", errDNSServicesChanged)
			}
			if n.matchesPrefsSignature(applied.prefsSig) {
				return ctx.Err()
			}
		}
	}
	wrote := false
	defer func() {
		if wrote && ctx.Err() == nil {
			_ = flushDNS(func(name string, args ...string) (string, error) {
				return n.runCtx(ctx, name, args...)
			})
		}
	}()
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		wrote = true
		if _, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-setdnsservers", name, TUNDNSAddress); err != nil {
			return err
		}
	}
	var prefsSig string
	var prefsOK bool
	if applied != nil && wrote {
		prefsSig, prefsOK = n.preferencesSignature()
	}
	if err := n.checkServices(ctx, names); err != nil {
		return err
	}
	if applied != nil {
		*applied = appliedFingerprint{}
		if wrote {
			afterLocation := n.currentLocation(ctx)
			if location != "" && afterLocation != "" && location != afterLocation {
				return fmt.Errorf("%w: network location changed from %q to %q", errDNSServicesChanged, location, afterLocation)
			}
			if location == afterLocation && prefsOK {
				fingerprint := n.armedFingerprint(ctx, location, names)
				if fingerprint.location != "" && n.matchesPrefsSignature(prefsSig) {
					fingerprint.prefsSig = prefsSig
					*applied = fingerprint
				}
			}
		}
	}
	return ctx.Err()
}

func (n Networksetup) preferencesSignature() (string, bool) {
	if n.PrefsSignature == nil {
		return "", true
	}
	return n.PrefsSignature()
}

func (n Networksetup) matchesPrefsSignature(expected string) bool {
	current, ok := n.preferencesSignature()
	return ok && current == expected
}

func (n Networksetup) checkServices(ctx context.Context, names []string) error {
	after, err := n.services(ctx)
	if err != nil {
		return err
	}
	if !slices.Equal(names, after) {
		return fmt.Errorf("%w: before %q, after %q", errDNSServicesChanged, names, after)
	}
	return nil
}

const (
	scutilServicePrefix = "Setup:/Network/Service/"
	scutilSetupPattern  = "^(Setup:/?|" + scutilServicePrefix + "[^/]+(/DNS)?)$"
)

var scutilServiceID = regexp.MustCompile(`^[[:alnum:]_-]+$`)

func (n Networksetup) currentLocation(ctx context.Context) string {
	out, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-getcurrentlocation")
	name := strings.TrimSpace(out)
	if err != nil || strings.ContainsAny(name, "\r\n") {
		return ""
	}
	return name
}

func (n Networksetup) armedFingerprint(ctx context.Context, location string, names []string) appliedFingerprint {
	if location == "" || len(names) == 0 {
		return appliedFingerprint{}
	}
	out, err := n.runCtx(ctx, scutilPath, "show", scutilSetupPattern, "pattern")
	if err != nil {
		return appliedFingerprint{}
	}
	snapshot := parseScutilDictionary(out)
	currentSet := scutilCurrentSet(snapshot, location)
	if currentSet == "" {
		return appliedFingerprint{}
	}
	delete(snapshot, "Setup:")
	delete(snapshot, "Setup:/")

	services := make(map[string]map[string]string, len(snapshot))
	for key, raw := range snapshot {
		path, ok := strings.CutPrefix(key, scutilServicePrefix)
		if !ok || !scutilServiceID.MatchString(strings.TrimSuffix(path, "/DNS")) {
			return appliedFingerprint{}
		}
		fields := parseScutilDictionary(raw)
		if fields == nil {
			return appliedFingerprint{}
		}
		services[key] = fields
	}
	applied := make(map[string]struct{}, len(names))
	serviceIDs := make(map[string]string, len(names))
	for key, service := range services {
		if serviceKey, isDNS := strings.CutSuffix(key, "/DNS"); isDNS {
			if _, exists := services[serviceKey]; !exists {
				return appliedFingerprint{}
			}
			continue
		}
		if _, inactive := service["__INACTIVE__"]; inactive {
			continue
		}
		name := service["UserDefinedName"]
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n") {
			return appliedFingerprint{}
		}
		if _, duplicate := applied[name]; duplicate || !scutilDNSArmed(services[key+"/DNS"]) {
			return appliedFingerprint{}
		}
		applied[name] = struct{}{}
		serviceIDs[strings.TrimPrefix(key, scutilServicePrefix)] = name
	}
	for _, name := range names {
		if _, ok := applied[name]; !ok {
			return appliedFingerprint{}
		}
		delete(applied, name) // Each listed name must match a distinct service.
	}
	if len(applied) != 0 {
		return appliedFingerprint{}
	}
	return appliedFingerprint{location: location, currentSet: currentSet, serviceIDs: serviceIDs}
}

func scutilCurrentSet(snapshot map[string]string, location string) string {
	root := parseScutilDictionary(snapshot["Setup:/"])
	if _, inactive := root["__INACTIVE__"]; root == nil || inactive {
		return ""
	}
	publishedLocation, named := root["UserDefinedName"]
	if named && publishedLocation != location {
		return ""
	}
	currentSet := root["CurrentSet"]
	if raw, exists := snapshot["Setup:"]; exists {
		// PreferencesMonitor publishes CurrentSet in Setup: and flattens
		// the set's UserDefinedName into Setup:/ in the same update.
		metadata := parseScutilDictionary(raw)
		if _, inactive := metadata["__INACTIVE__"]; inactive || publishedLocation != location {
			return ""
		}
		if currentSet != "" && currentSet != metadata["CurrentSet"] {
			return ""
		}
		currentSet = metadata["CurrentSet"]
	}
	id, ok := strings.CutPrefix(currentSet, "/Sets/")
	if !ok || !scutilServiceID.MatchString(id) {
		return ""
	}
	return currentSet
}

const (
	scutilDictionaryStart = "<dictionary> {"
	scutilArrayStart      = "<array> {"
)

// parseScutilDictionary reads one complete dictionary, preserving nested
// values so callers can check the fields at the relevant level.
func parseScutilDictionary(out string) map[string]string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if lines[0] != scutilDictionaryStart {
		return nil
	}
	fields := make(map[string]string)
	var container string
	var containerStart int
	depth := 1
	for i := 1; i < len(lines); i++ {
		line := strings.TrimLeft(lines[i], " \t")
		if line == "}" {
			depth--
			switch depth {
			case 0:
				if i != len(lines)-1 {
					return nil
				}
				return fields
			case 1:
				fields[container] += "\n" + strings.Join(lines[containerStart+1:i+1], "\n")
			}
			continue
		}
		key, value, ok := strings.Cut(line, " : ")
		if !ok || key == "" {
			return nil
		}
		if depth == 1 {
			if _, duplicate := fields[key]; duplicate {
				return nil
			}
			fields[key] = value
		}
		if value == scutilDictionaryStart || value == scutilArrayStart {
			if depth == 1 {
				container, containerStart = key, i
			}
			depth++
		}
	}
	return nil
}

func scutilDNSArmed(dns map[string]string) bool {
	if _, inactive := dns["__INACTIVE__"]; inactive {
		return false
	}
	lines := strings.Split(dns["ServerAddresses"], "\n")
	if len(lines) != 3 || lines[0] != scutilArrayStart {
		return false
	}
	return strings.TrimLeft(lines[1], " \t") == "0 : "+TUNDNSAddress
}

func (n Networksetup) Restore(raw json.RawMessage) (json.RawMessage, error) {
	var saved macSnapshot
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, err
	}
	existing, err := n.allServices()
	if err != nil {
		return raw, err
	}
	exists := make(map[string]struct{}, len(existing))
	for _, name := range existing {
		exists[name] = struct{}{}
	}
	var remaining []serviceDNS
	var failures []error
	for _, service := range saved.Services {
		if _, ok := exists[service.Name]; !ok {
			continue
		}
		if err := n.restoreService(service); err != nil {
			remaining = append(remaining, service)
			failures = append(failures, fmt.Errorf("%s: %w", service.Name, err))
		}
	}
	_ = flushDNS(n.run)
	return snapshotRemainder(saved, remaining, failures)
}

func (n Networksetup) RestoreIfApplied(raw json.RawMessage) (json.RawMessage, error) {
	var saved macSnapshot
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, err
	}
	existing, err := n.allServices()
	if err != nil {
		return raw, err
	}
	exists := make(map[string]struct{}, len(existing))
	for _, name := range existing {
		exists[name] = struct{}{}
	}
	var remaining []serviceDNS
	var failures []error
	for _, service := range saved.Services {
		if _, ok := exists[service.Name]; !ok {
			continue
		}
		out, err := n.run("/usr/sbin/networksetup", "-getdnsservers", service.Name)
		if err != nil {
			remaining = append(remaining, service)
			failures = append(failures, fmt.Errorf("%s: %w", service.Name, err))
			continue
		}
		servers, automatic, parseErr := parseDNSList(out)
		if parseErr != nil {
			remaining = append(remaining, service)
			failures = append(failures, fmt.Errorf("%s: %w", service.Name, parseErr))
			continue
		}
		if automatic || len(servers) != 1 {
			continue
		}
		// Snapshots from older versions had no resolver marker.
		if servers[0] != TUNDNSAddress && !(saved.Resolver == "" && servers[0] == "223.5.5.5") {
			continue
		}
		if err := n.restoreService(service); err != nil {
			remaining = append(remaining, service)
			failures = append(failures, fmt.Errorf("%s: %w", service.Name, err))
		}
	}
	_ = flushDNS(n.run)
	return snapshotRemainder(saved, remaining, failures)
}

func snapshotRemainder(saved macSnapshot, remaining []serviceDNS, failures []error) (json.RawMessage, error) {
	if len(remaining) == 0 {
		return nil, wrapRestoreErrors(failures)
	}
	saved.Services = remaining
	updated, err := json.Marshal(saved)
	if err != nil {
		return nil, errors.Join(append(failures, err)...)
	}
	return updated, wrapRestoreErrors(failures)
}

func wrapRestoreErrors(failures []error) error {
	if len(failures) == 0 {
		return nil
	}
	return fmt.Errorf("restore system DNS: %w", errors.Join(failures...))
}

func (n Networksetup) restoreService(service serviceDNS) error {
	args := []string{"-setdnsservers", service.Name}
	if service.Automatic || len(service.Servers) == 0 {
		args = append(args, "Empty")
	} else {
		args = append(args, service.Servers...)
	}
	_, err := n.run("/usr/sbin/networksetup", args...)
	return err
}

func flushDNS(run Runner) error {
	var first error
	for _, command := range [][]string{{"/usr/bin/dscacheutil", "-flushcache"}, {"/usr/bin/killall", "-HUP", "mDNSResponder"}} {
		if _, err := run(command[0], command[1:]...); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func parseScutilValue(out, key string) string {
	for _, line := range strings.Split(out, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(name) == key {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func parseScutilServers(out string) []string {
	var servers []string
	inArray := false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inArray {
			if key, value, ok := strings.Cut(trimmed, ":"); ok && strings.TrimSpace(key) == "ServerAddresses" && strings.Contains(value, "<array>") {
				inArray = true
			}
			continue
		}
		if trimmed == "}" {
			break
		}
		_, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		if addr, err := netip.ParseAddr(value); err == nil {
			servers = append(servers, addr.String())
		}
	}
	return servers
}

func (n Networksetup) CurrentServers() ([]netip.AddrPort, error) {
	global, ipv4Err := n.run(scutilPath, "show", "State:/Network/Global/IPv4")
	service := parseScutilValue(global, "PrimaryService")
	primaryInterface := parseScutilValue(global, "PrimaryInterface")
	if service == "" {
		global6, ipv6Err := n.run(scutilPath, "show", "State:/Network/Global/IPv6")
		if ipv6Err == nil {
			service = parseScutilValue(global6, "PrimaryService")
			if primaryInterface == "" {
				primaryInterface = parseScutilValue(global6, "PrimaryInterface")
			}
		} else if ipv4Err != nil {
			return nil, errors.Join(ipv4Err, ipv6Err)
		}
	}
	if service == "" || strings.ContainsAny(service, "/\r\n") {
		return nil, errors.New("active network service is unavailable")
	}
	state, err := n.run(scutilPath, "show", "State:/Network/Service/"+service+"/DNS")
	if err != nil {
		return nil, err
	}
	return parseAddresses(parseScutilServers(state), primaryInterface), nil
}

func (n Networksetup) SavedServers(raw json.RawMessage) []netip.AddrPort {
	var saved macSnapshot
	if json.Unmarshal(raw, &saved) != nil {
		return nil
	}
	return parseAddresses(saved.Global)
}

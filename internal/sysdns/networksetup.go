// SPDX-License-Identifier: GPL-3.0-or-later

package sysdns

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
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
	// ReadPreferences optionally reads the persistent macOS network inventory.
	ReadPreferences func() ([]byte, error)
}

type serviceDNS struct {
	ID            string   `json:"id,omitempty"`
	Location      string   `json:"location,omitempty"`
	CurrentSet    string   `json:"currentSet,omitempty"`
	Name          string   `json:"name"`
	Automatic     bool     `json:"automatic"`
	Servers       []string `json:"servers,omitempty"`
	PendingRepair bool     `json:"pendingRepair,omitempty"`
}

type macSnapshot struct {
	Services   []serviceDNS `json:"services"`
	Global     []string     `json:"global,omitempty"`
	Resolver   string       `json:"resolver,omitempty"`
	Location   string       `json:"location,omitempty"`
	CurrentSet string       `json:"currentSet,omitempty"`
	PrefsSig   string       `json:"prefsSig,omitempty"`
}

func decodeMacSnapshot(raw json.RawMessage) (macSnapshot, error) {
	var saved macSnapshot
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return saved, fmt.Errorf("%w: macOS DNS snapshot must be an object", ErrDamagedArmedFile)
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		return macSnapshot{}, fmt.Errorf("%w: %w", ErrDamagedArmedFile, err)
	}
	if saved.Services == nil {
		return macSnapshot{}, fmt.Errorf("%w: macOS DNS snapshot requires a services array", ErrDamagedArmedFile)
	}
	for i := range saved.Services {
		service := &saved.Services[i]
		if strings.TrimSpace(service.Name) == "" {
			return macSnapshot{}, fmt.Errorf("%w: network service #%d has no name", ErrDamagedArmedFile, i+1)
		}
		if service.Automatic != (len(service.Servers) == 0) {
			return macSnapshot{}, fmt.Errorf("%w: inconsistent DNS baseline for %q", ErrDamagedArmedFile, service.Name)
		}
		for _, server := range service.Servers {
			if _, err := netip.ParseAddr(server); err != nil {
				return macSnapshot{}, fmt.Errorf("%w: invalid DNS server for %q: %w", ErrDamagedArmedFile, service.Name, err)
			}
		}
		if service.Location == "" {
			service.Location = saved.Location
		}
		if service.CurrentSet == "" {
			service.CurrentSet = saved.CurrentSet
		}
	}
	// Older snapshots could append a second baseline for a shared or renamed service.
	// Keep the first baseline saved for that UUID.
	seenIDs := make(map[string]bool, len(saved.Services))
	saved.Services = slices.DeleteFunc(saved.Services, func(service serviceDNS) bool {
		if service.ID == "" {
			return false
		}
		duplicate := seenIDs[service.ID]
		seenIDs[service.ID] = true
		return duplicate
	})
	// Migrate legacy metadata before combining records from different locations.
	saved.Location, saved.CurrentSet = "", ""
	return saved, nil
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

func (n Networksetup) allServicesContext(ctx context.Context) ([]string, error) {
	out, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-listallnetworkservices")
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

func usesPipeResolver(servers []string, allowLegacy bool) bool {
	return len(servers) == 1 && (servers[0] == TUNDNSAddress || (allowLegacy && servers[0] == "223.5.5.5"))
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
	if len(names) == 0 {
		return nil, ErrNoNetworkServices
	}
	inventory := n.readInventory(ctx, names)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	saved := macSnapshot{Services: make([]serviceDNS, 0, len(names)), Resolver: TUNDNSAddress}
	for _, name := range names {
		if inventory.ambiguous(name) {
			return nil, fmt.Errorf("%w: cannot identify %q", ErrServicesChanged, name)
		}
		service := inventory.service(name)
		service.Servers, service.Automatic, err = n.readVerifiedServiceDNS(ctx, service)
		if err != nil {
			return nil, err
		}
		saved.Services = append(saved.Services, service)
	}
	global, err := n.runCtx(ctx, scutilPath, "show", "State:/Network/Global/DNS")
	if err != nil {
		return nil, err
	}
	saved.Global = parseScutilServers(global)
	if signature, ok := n.preferencesSignature(); ok {
		saved.PrefsSig = signature
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(saved)
}

func (n Networksetup) Extend(raw json.RawMessage) (json.RawMessage, error) {
	return n.ExtendContext(context.Background(), raw)
}

// ExtendContext captures DNS settings for new services with caller cancellation.
func (n Networksetup) ExtendContext(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	saved, err := decodeMacSnapshot(raw)
	if err != nil {
		return nil, err
	}
	names, err := n.services(ctx)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, ErrNoNetworkServices
	}
	inventory := n.readInventory(ctx, names)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, name := range names {
		live := inventory.service(name)
		index := inventory.matchingService(saved.Services, name)
		if index < 0 {
			// Wait for identity if the name might still denote an armed service.
			if inventory.ambiguous(name) || live.ID == "" && slices.ContainsFunc(saved.Services, func(service serviceDNS) bool {
				return service.hasIdentity() && service.Name == name
			}) {
				return nil, fmt.Errorf("%w: cannot identify %q", ErrServicesChanged, name)
			}
			live.Servers, live.Automatic, err = n.readVerifiedServiceDNS(ctx, live)
			if err != nil {
				return nil, err
			}
			if usesPipeResolver(live.Servers, saved.Resolver == "") &&
				inventory.hasUnmatchedSavedService(saved.Services, names) {
				return nil, fmt.Errorf("%w: cannot identify %q", ErrServicesChanged, name)
			}
			saved.Services = append(saved.Services, live)
			continue
		}
		service := &saved.Services[index]
		needsConfirmation := inventory.needsLegacyDNSConfirmation(*service)
		if service.PendingRepair || needsConfirmation {
			servers, automatic, err := n.readVerifiedServiceDNS(ctx, live)
			if err != nil {
				return nil, err
			}
			if !usesPipeResolver(servers, saved.Resolver == "") {
				if needsConfirmation {
					return nil, fmt.Errorf("%w: cannot identify saved service %q", ErrServicesChanged, name)
				}
				service.Servers, service.Automatic = servers, automatic
			}
			service.PendingRepair = false
		}
		service.Name, service.ID = live.Name, live.ID
		if live.Location != "" {
			service.Location = live.Location
		}
		if live.CurrentSet != "" {
			service.CurrentSet = live.CurrentSet
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return json.Marshal(saved)
}

func (n Networksetup) readServiceDNS(ctx context.Context, name string) ([]string, bool, error) {
	out, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-getdnsservers", name)
	if err != nil {
		return nil, false, err
	}
	return parseDNSList(out)
}

func (n Networksetup) readVerifiedServiceDNS(ctx context.Context, service serviceDNS) ([]string, bool, error) {
	servers, automatic, err := n.readServiceDNS(ctx, service.Name)
	if err != nil {
		return nil, false, err
	}
	if service.hasIdentity() {
		after := n.readInventory(ctx, []string{service.Name})
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if after.ambiguous(service.Name) || !service.matchesIdentity(after.service(service.Name)) {
			return nil, false, fmt.Errorf("%s: %w", service.Name, ErrServicesChanged)
		}
	}
	return servers, automatic, ctx.Err()
}

func (s serviceDNS) hasIdentity() bool {
	return s.ID != "" || s.Location != "" || s.CurrentSet != ""
}

func (s serviceDNS) matchesIdentity(live serviceDNS) bool {
	return (s.ID == "" || s.ID == live.ID) &&
		(s.Location == "" || s.Location == live.Location) &&
		(s.CurrentSet == "" || s.CurrentSet == live.CurrentSet)
}

// matchingService prefers the OS service ID and falls back to the display name
// for snapshots captured without an ID. An ID can belong to more than one set.
func (i networkInventory) matchingService(services []serviceDNS, name string) int {
	if i.ambiguous(name) {
		return -1
	}
	live := i.service(name)
	byName := -1
	for i, service := range services {
		if service.ID != "" {
			if service.ID == live.ID {
				return i
			}
			continue
		}
		if service.Name == live.Name && byName < 0 && service.matchesIdentity(live) {
			byName = i
		}
	}
	return byName
}

func (i networkInventory) hasUnmatchedSavedService(services []serviceDNS, names []string) bool {
	matched := make([]bool, len(services))
	for _, name := range names {
		if index := i.matchingService(services, name); index >= 0 {
			matched[index] = true
		}
	}
	return slices.Contains(matched, false)
}

func valuesConflict(a, b string) bool {
	return a != "" && b != "" && a != b
}

func (n Networksetup) Apply(raw json.RawMessage) error {
	return n.ApplyContext(context.Background(), raw, false)
}

// ApplyContext applies the tunnel resolver with caller cancellation. Skipping
// writes requires a fingerprint from the Manager's previous successful apply.
func (n Networksetup) ApplyContext(ctx context.Context, raw json.RawMessage, _ bool) error {
	return n.applyWithFingerprint(ctx, raw, nil)
}

func (n Networksetup) applyWithFingerprint(ctx context.Context, raw json.RawMessage, applied *appliedFingerprint) error {
	saved, err := decodeMacSnapshot(raw)
	if err != nil {
		return err
	}
	names, err := n.services(ctx)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		if applied != nil {
			*applied = appliedFingerprint{}
		}
		return ErrNoNetworkServices
	}
	canSkip := applied != nil && applied.location != "" && n.matchesPrefsSignature(applied.prefsSig)
	inventory := n.readInventory(ctx, names)
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, name := range names {
		// Extend must check the live baseline before arming a returning service.
		if index := inventory.matchingService(saved.Services, name); index < 0 || saved.Services[index].PendingRepair {
			return fmt.Errorf("%w: %q", ErrServicesChanged, name)
		}
	}
	if canSkip && applied.matches(inventory.armedFingerprint(names)) {
		if err := n.checkServices(ctx, names); err != nil {
			*applied = appliedFingerprint{}
			return err
		}
		if n.currentLocation(ctx) != inventory.location {
			*applied = appliedFingerprint{}
			return fmt.Errorf("%w: network location changed during verification", ErrServicesChanged)
		}
		if n.matchesPrefsSignature(applied.prefsSig) {
			return ctx.Err()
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
		if applied != nil {
			*applied = appliedFingerprint{}
		}
		return err
	}
	if applied != nil {
		*applied = appliedFingerprint{}
		after := networkInventory{location: n.currentLocation(ctx)}
		if valuesConflict(inventory.location, after.location) {
			return fmt.Errorf("%w: network location changed from %q to %q", ErrServicesChanged, inventory.location, after.location)
		}
		if inventory.location == after.location && prefsOK {
			after.currentSet, after.setup = n.readScutilSetup(ctx, after.location)
			if valuesConflict(inventory.currentSet, after.currentSet) {
				return fmt.Errorf("%w: network set changed during apply", ErrServicesChanged)
			}
			fingerprint := after.armedFingerprint(names)
			if fingerprint.location != "" && n.matchesPrefsSignature(prefsSig) {
				fingerprint.prefsSig = prefsSig
				*applied = fingerprint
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
	if len(after) == 0 {
		return ErrNoNetworkServices
	}
	if !slices.Equal(names, after) {
		return fmt.Errorf("%w: before %q, after %q", ErrServicesChanged, names, after)
	}
	return nil
}

const (
	scutilServicePrefix = "Setup:/Network/Service/"
	scutilSetupPattern  = "^(Setup:/?|" + scutilServicePrefix + "[^/]+(/DNS)?)$"
)

var scutilServiceID = regexp.MustCompile(`^[[:alnum:]_-]+$`)

type networkInventory struct {
	location, currentSet string
	setup                map[string]map[string]string
	idsByName            map[string]string
	preferences          networkPreferences
}

func (i networkInventory) service(name string) serviceDNS {
	return serviceDNS{Name: name, ID: i.idsByName[name], Location: i.location, CurrentSet: i.currentSet}
}

func (i networkInventory) ambiguous(name string) bool {
	id, seen := i.idsByName[name]
	return seen && id == ""
}

func (i networkInventory) needsLegacyDNSConfirmation(service serviceDNS) bool {
	if service.ID != "" {
		return false
	}
	found := false
	for _, name := range i.preferences.serviceNames {
		if name == service.Name {
			if found {
				return true
			}
			found = true
		}
	}
	return false
}

func (n Networksetup) readInventory(ctx context.Context, names []string) networkInventory {
	inventory := networkInventory{location: n.currentLocation(ctx)}
	inventory.currentSet, inventory.setup = n.readScutilSetup(ctx, inventory.location)
	inventory.idsByName = setupServiceIDs(inventory.setup)
	if n.ReadPreferences != nil && ctx.Err() == nil {
		if data, err := n.ReadPreferences(); err == nil && ctx.Err() == nil {
			if prefs, ok := parseNetworkPreferences(data); ok {
				inventory.preferences = prefs
				inventory.reconcilePreferenceIDs(names)
			}
		}
	}
	return inventory
}

func setupServiceIDs(setup map[string]map[string]string) map[string]string {
	ids := make(map[string]string, len(setup))
	inactiveNames := make(map[string]bool)
	for key, service := range setup {
		name := service["UserDefinedName"]
		if strings.HasSuffix(key, "/DNS") || strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n") {
			continue
		}
		_, inactive := service["__INACTIVE__"]
		if _, alreadySeen := ids[name]; alreadySeen {
			if inactive == inactiveNames[name] {
				ids[name] = "" // Ambiguous even after prioritizing the active service.
				continue
			}
			if inactive {
				continue
			}
		}
		ids[name] = strings.TrimPrefix(key, scutilServicePrefix)
		inactiveNames[name] = inactive
	}
	return ids
}

func (i *networkInventory) reconcilePreferenceIDs(names []string) {
	prefs := i.preferences
	if i.currentSet == "" && i.location != "" && prefs.sets[prefs.currentSet].name == i.location {
		i.currentSet = prefs.currentSet
	}
	if i.currentSet == "" {
		return
	}
	set, exists := prefs.sets[i.currentSet]
	if !exists || valuesConflict(i.currentSet, prefs.currentSet) {
		for _, name := range names {
			i.idsByName[name] = ""
		}
		return
	}
	preferenceIDs := make(map[string]string, len(set.services))
	for id := range set.services {
		if name := prefs.serviceNames[id]; name != "" {
			if _, duplicate := preferenceIDs[name]; duplicate {
				preferenceIDs[name] = ""
			} else {
				preferenceIDs[name] = id
			}
		}
	}
	usedIDs := make(map[string]bool, len(names))
	for _, name := range names {
		id, published := i.idsByName[name]
		if !published || id == "" {
			continue
		}
		if _, inSet := set.services[id]; !inSet || valuesConflict(name, prefs.serviceNames[id]) {
			// A stale Setup entry can name a different service in the same location.
			i.idsByName[name] = ""
		}
		usedIDs[id] = true
	}
	for _, name := range names {
		if _, published := i.idsByName[name]; !published {
			if id := preferenceIDs[name]; id != "" && !usedIDs[id] {
				i.idsByName[name] = id
			}
		}
	}
}

func (n Networksetup) currentLocation(ctx context.Context) string {
	out, err := n.runCtx(ctx, "/usr/sbin/networksetup", "-getcurrentlocation")
	name := strings.TrimSpace(out)
	if err != nil || strings.ContainsAny(name, "\r\n") {
		return ""
	}
	return name
}

func (i networkInventory) armedFingerprint(names []string) appliedFingerprint {
	if i.currentSet == "" || len(names) == 0 {
		return appliedFingerprint{}
	}
	applied := make(map[string]struct{}, len(names))
	serviceIDs := make(map[string]string, len(names))
	for key, service := range i.setup {
		if strings.HasSuffix(key, "/DNS") {
			continue
		}
		if _, inactive := service["__INACTIVE__"]; inactive {
			continue
		}
		name := service["UserDefinedName"]
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n") {
			return appliedFingerprint{}
		}
		if _, duplicate := applied[name]; duplicate || !scutilDNSArmed(i.setup[key+"/DNS"]) {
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
	return appliedFingerprint{location: i.location, currentSet: i.currentSet, serviceIDs: serviceIDs}
}

func (n Networksetup) readScutilSetup(ctx context.Context, location string) (string, map[string]map[string]string) {
	if location == "" {
		return "", nil
	}
	out, err := n.runCtx(ctx, scutilPath, "show", scutilSetupPattern, "pattern")
	if err != nil {
		return "", nil
	}
	snapshot := parseScutilDictionary(out)
	currentSet := scutilCurrentSet(snapshot, location)
	if currentSet == "" {
		return "", nil
	}
	delete(snapshot, "Setup:")
	delete(snapshot, "Setup:/")

	services := make(map[string]map[string]string, len(snapshot))
	for key, raw := range snapshot {
		path, ok := strings.CutPrefix(key, scutilServicePrefix)
		if !ok || !scutilServiceID.MatchString(strings.TrimSuffix(path, "/DNS")) {
			return "", nil
		}
		fields := parseScutilDictionary(raw)
		if fields == nil {
			return "", nil
		}
		if serviceKey, isDNS := strings.CutSuffix(key, "/DNS"); isDNS {
			if _, exists := snapshot[serviceKey]; !exists {
				return "", nil
			}
		}
		services[key] = fields
	}
	return currentSet, services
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
	if !validSetPath(currentSet) {
		return ""
	}
	return currentSet
}

func validSetPath(set string) bool {
	id, ok := strings.CutPrefix(set, "/Sets/")
	return ok && scutilServiceID.MatchString(id)
}

type preferenceSet struct {
	name     string
	services map[string]struct{}
}

type networkPreferences struct {
	currentSet   string
	sets         map[string]preferenceSet
	serviceNames map[string]string
}

func parseNetworkPreferences(data []byte) (networkPreferences, bool) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '<' {
		return networkPreferences{}, false
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var plist plistElement
	if err := decoder.Decode(&plist); err != nil || plist.XMLName != (xml.Name{Local: "plist"}) ||
		len(plist.Children) != 1 || strings.TrimSpace(plist.Text) != "" || !plist.Children[0].valid() {
		return networkPreferences{}, false
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		data, whitespace := token.(xml.CharData)
		_, comment := token.(xml.Comment)
		if err != nil || (!comment && (!whitespace || len(bytes.TrimSpace(data)) != 0)) {
			return networkPreferences{}, false
		}
	}
	root := plist.Children[0].dictionary()
	sets := root["Sets"].dictionary()
	services := root["NetworkServices"].dictionary()
	if len(sets) == 0 || services == nil {
		return networkPreferences{}, false
	}
	prefs := networkPreferences{
		sets:         make(map[string]preferenceSet, len(sets)),
		serviceNames: make(map[string]string, len(services)),
	}
	for id, value := range services {
		fields := value.dictionary()
		name, ok := plistString(fields, "UserDefinedName")
		if !scutilServiceID.MatchString(id) || fields == nil || !ok {
			return networkPreferences{}, false
		}
		prefs.serviceNames[id] = name
	}
	for id, value := range sets {
		fields := value.dictionary()
		name, ok := plistString(fields, "UserDefinedName")
		members := fields["Network"].dictionary()["Service"].dictionary()
		if !scutilServiceID.MatchString(id) || members == nil || !ok {
			return networkPreferences{}, false
		}
		set := preferenceSet{name: name, services: make(map[string]struct{}, len(members))}
		for serviceID, link := range members {
			if _, exists := prefs.serviceNames[serviceID]; !exists || link.dictionary() == nil {
				return networkPreferences{}, false
			}
			set.services[serviceID] = struct{}{}
		}
		prefs.sets["/Sets/"+id] = set
	}
	currentSet, ok := plistString(root, "CurrentSet")
	if !ok || !validSetPath(currentSet) {
		return networkPreferences{}, false
	}
	if _, exists := prefs.sets[currentSet]; !exists {
		return networkPreferences{}, false
	}
	prefs.currentSet = currentSet
	return prefs, true
}

type plistElement struct {
	XMLName  xml.Name
	Text     string         `xml:",chardata"`
	Children []plistElement `xml:",any"`
}

func (p plistElement) dictionary() map[string]plistElement {
	if p.XMLName != (xml.Name{Local: "dict"}) || strings.TrimSpace(p.Text) != "" || len(p.Children)%2 != 0 {
		return nil
	}
	fields := make(map[string]plistElement, len(p.Children)/2)
	for i := 0; i < len(p.Children); i += 2 {
		key := p.Children[i]
		if key.XMLName != (xml.Name{Local: "key"}) || len(key.Children) != 0 || key.Text == "" {
			return nil
		}
		if _, duplicate := fields[key.Text]; duplicate {
			return nil
		}
		fields[key.Text] = p.Children[i+1]
	}
	return fields
}

func (p plistElement) valid() bool {
	if p.XMLName.Space != "" {
		return false
	}
	switch p.XMLName.Local {
	case "dict":
		fields := p.dictionary()
		if fields == nil {
			return false
		}
		for _, value := range fields {
			if !value.valid() {
				return false
			}
		}
		return true
	case "array":
		return strings.TrimSpace(p.Text) == "" && !slices.ContainsFunc(p.Children, func(value plistElement) bool {
			return !value.valid()
		})
	case "string", "integer", "real", "date", "data":
		return len(p.Children) == 0
	case "true", "false":
		return len(p.Children) == 0 && strings.TrimSpace(p.Text) == ""
	default:
		return false
	}
}

func plistString(fields map[string]plistElement, key string) (string, bool) {
	value, present := fields[key]
	return value.Text, !present || value.XMLName == (xml.Name{Local: "string"})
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
	return n.RestoreContext(context.Background(), raw)
}

// RestoreContext restores saved DNS settings with caller cancellation.
func (n Networksetup) RestoreContext(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	return n.restoreContext(ctx, raw, false)
}

func (n Networksetup) RestoreIfApplied(raw json.RawMessage) (json.RawMessage, error) {
	return n.RestoreIfAppliedContext(context.Background(), raw)
}

// RestoreIfAppliedContext restores services still using Pipe's resolver with caller cancellation.
func (n Networksetup) RestoreIfAppliedContext(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	return n.restoreContext(ctx, raw, true)
}

func (i networkInventory) confirmedDeleted(service serviceDNS, exists map[string]struct{}) bool {
	if !scutilServiceID.MatchString(service.ID) || !validSetPath(service.CurrentSet) ||
		i.currentSet == "" || i.currentSet != i.preferences.currentSet || len(i.setup) == 0 {
		return false
	}
	if _, idPublished := i.setup[scutilServicePrefix+service.ID]; idPublished {
		return false
	}
	for _, set := range i.preferences.sets {
		if _, serviceInSet := set.services[service.ID]; serviceInSet {
			return false
		}
	}
	_, serviceConfigured := i.preferences.serviceNames[service.ID]
	if _, originalSetExists := i.preferences.sets[service.CurrentSet]; !originalSetExists && serviceConfigured {
		return false
	}
	if _, nameExists := exists[service.Name]; !nameExists {
		return true
	}
	// A reused name must resolve to the replacement UUID in both inventories.
	liveID := i.service(service.Name).ID
	set := i.preferences.sets[i.currentSet]
	_, replacementInSet := set.services[liveID]
	if serviceConfigured || liveID == "" || liveID == service.ID ||
		setupServiceIDs(i.setup)[service.Name] != liveID ||
		!replacementInSet || i.preferences.serviceNames[liveID] != service.Name {
		return false
	}
	for id := range set.services {
		if id != liveID && i.preferences.serviceNames[id] == service.Name {
			return false
		}
	}
	return true
}

func (n Networksetup) restoreContext(ctx context.Context, raw json.RawMessage, onlyIfApplied bool) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return raw, err
	}
	saved, err := decodeMacSnapshot(raw)
	if err != nil {
		return raw, err
	}
	existing, err := n.allServicesContext(ctx)
	if err != nil {
		return raw, err
	}
	if err := ctx.Err(); err != nil {
		return raw, err
	}
	if len(existing) == 0 && len(saved.Services) > 0 {
		return raw, ErrNoNetworkServices
	}
	inventory := n.readInventory(ctx, existing)
	if err := ctx.Err(); err != nil {
		return raw, err
	}
	exists := make(map[string]struct{}, len(existing))
	liveNames := make(map[int]string, len(existing))
	var unmatched []string
	for _, name := range existing {
		if _, listed := exists[name]; listed {
			continue
		}
		exists[name] = struct{}{}
		live := inventory.service(name)
		if index := inventory.matchingService(saved.Services, name); index >= 0 {
			liveNames[index] = name
			// Keep the observed identity with unambiguous legacy records for retry.
			if service := &saved.Services[index]; service.ID == "" && !inventory.needsLegacyDNSConfirmation(*service) {
				service.ID, service.Location, service.CurrentSet = live.ID, live.Location, live.CurrentSet
			}
		} else {
			unmatched = append(unmatched, name)
		}
	}
	var remaining []serviceDNS
	var failures []error
	candidateMayUsePipeDNS := make(map[string]bool, len(unmatched))
	nextService := 0
	for ; nextService < len(saved.Services) && ctx.Err() == nil; nextService++ {
		service := saved.Services[nextService]
		liveName, found := liveNames[nextService]
		if !found {
			_, listed := exists[service.Name]
			liveID := inventory.service(service.Name).ID
			identityUnverified := listed && (liveID == "" || service.ID == "" || liveID == service.ID)
			if service.ID == "" || !identityUnverified {
				for _, candidate := range unmatched {
					if service.ID != "" && inventory.service(candidate).ID != "" {
						continue
					}
					mayUsePipeDNS, checked := candidateMayUsePipeDNS[candidate]
					if !checked {
						servers, _, err := n.readServiceDNS(ctx, candidate)
						mayUsePipeDNS = err != nil || usesPipeResolver(servers, saved.Resolver == "")
						candidateMayUsePipeDNS[candidate] = mayUsePipeDNS
					}
					if mayUsePipeDNS {
						identityUnverified = true
						break
					}
				}
			}
			if ctx.Err() != nil {
				break
			}
			if identityUnverified {
				remaining = append(remaining, service)
				failures = append(failures, fmt.Errorf("%s: %w", service.Name, ErrServicesChanged))
				continue
			}
			if !inventory.confirmedDeleted(service, exists) {
				service.PendingRepair = true
				remaining = append(remaining, service)
			}
			continue
		}
		service.Name = liveName
		expected := inventory.service(liveName)
		needsConfirmation := inventory.needsLegacyDNSConfirmation(service)
		needsRestore := true
		if onlyIfApplied || service.PendingRepair || needsConfirmation {
			var servers []string
			var err error
			if needsConfirmation {
				servers, _, err = n.readVerifiedServiceDNS(ctx, expected)
			} else {
				servers, _, err = n.readServiceDNS(ctx, liveName)
			}
			if ctx.Err() != nil {
				break
			}
			if err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", service.Name, err))
				if errors.Is(err, ErrServicesChanged) {
					break
				}
				remaining = append(remaining, service)
				continue
			}
			// Snapshots from older versions had no resolver marker.
			needsRestore = usesPipeResolver(servers, saved.Resolver == "")
			if needsConfirmation {
				if !needsRestore {
					service.PendingRepair = true
					remaining = append(remaining, service)
					continue
				}
				if expected.hasIdentity() {
					service.ID, service.Location, service.CurrentSet = expected.ID, expected.Location, expected.CurrentSet
					saved.Services[nextService] = service
				}
			}
		}
		if needsRestore {
			err := n.restoreServiceContext(ctx, service)
			if ctx.Err() != nil {
				break
			}
			if err != nil {
				remaining = append(remaining, service)
				failures = append(failures, fmt.Errorf("%s: %w", service.Name, err))
				continue
			}
		}
		if !expected.hasIdentity() {
			continue
		}
		if expected.ID != "" {
			// A verified UUID identifies the service across locations.
			expected.Location, expected.CurrentSet = "", ""
		}
		after := n.readInventory(ctx, []string{liveName})
		if ctx.Err() != nil {
			break
		}
		if after.ambiguous(liveName) || !expected.matchesIdentity(after.service(liveName)) {
			failures = append(failures, fmt.Errorf("%s: %w", service.Name, ErrServicesChanged))
			break
		}
		if nextService+1 < len(saved.Services) && (after.location != inventory.location || after.currentSet != inventory.currentSet) {
			// Rebuild the inventory before processing the remaining services.
			failures = append(failures, fmt.Errorf("restore inventory: %w", ErrServicesChanged))
			nextService++
			break
		}
	}
	remaining = append(remaining, saved.Services[nextService:]...)
	if err := ctx.Err(); err != nil {
		return snapshotRemainder(saved, remaining, append(failures, err))
	}
	_ = flushDNS(func(name string, args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return n.runCtx(ctx, name, args...)
	})
	if err := ctx.Err(); err != nil {
		failures = append(failures, err)
	}
	updated, err := snapshotRemainder(saved, remaining, failures)
	if err == nil && len(remaining) != 0 {
		err = ErrNetworkServicesPending
	}
	return updated, err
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

func (n Networksetup) restoreServiceContext(ctx context.Context, service serviceDNS) error {
	args := []string{"-setdnsservers", service.Name}
	if service.Automatic {
		args = append(args, "Empty")
	} else {
		args = append(args, service.Servers...)
	}
	_, err := n.runCtx(ctx, "/usr/sbin/networksetup", args...)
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

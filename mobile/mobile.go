// SPDX-License-Identifier: GPL-3.0-or-later

// Package mobile provides the Android binding to the Pipe client.
package mobile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"

	"pipe/internal/link"
	"pipe/internal/logring"
	"pipe/internal/version"
)

// Platform is implemented by the Android VPN service. OpenTun returns a
// detached descriptor owned by Go. NetworkState returns the latest Android
// interfaces and default network as JSON. Callbacks may arrive on a background
// thread and must return without calling back into the VPN lifecycle.
type Platform interface {
	OpenTun(optionsJSON string) (int32, error)
	Protect(fd int32) bool
	NetworkState() string
	OnStatus(statusJSON string)
}

var client = bridge{newEngine: createEngine}

var credentialURIPattern = regexp.MustCompile(`(?i)(?:pipe|vless|vmess|hy2|hysteria2|socks5?)://|[a-z][a-z0-9+.-]*://[^\s]*@|\b[a-z0-9._%+-]+:[^\s@]+@[a-z0-9.-]+`)

func containsSecret(profile *link.Profile, text string) bool {
	if text == "" {
		return false
	}
	if credentialURIPattern.MatchString(text) {
		return true
	}
	if profile != nil {
		lower := strings.ToLower(text)
		seed := strings.ToLower(link.EncodeKey(profile.Seed))
		if seed != "" && strings.Contains(lower, seed) {
			return true
		}
		seedHex := strings.ToLower(hex.EncodeToString(profile.Seed[:]))
		if seedHex != "" && strings.Contains(lower, seedHex) {
			return true
		}
		creds := link.Derive(profile.Seed)
		for _, secret := range []string{
			creds.VLESSUUID,
			creds.HY2Password,
			creds.VMessUUID,
			creds.RealitySID,
			creds.DeviceID,
			creds.HTTPSProxyPassword,
		} {
			if secret != "" && strings.Contains(lower, strings.ToLower(secret)) {
				return true
			}
		}
	}
	return false
}

func sanitizeMetadataField(value string, profile *link.Profile, fallback string) string {
	clean := strings.TrimSpace(value)
	if clean == "" {
		return ""
	}
	if containsSecret(profile, clean) {
		return fallback
	}
	return clean
}

func sanitizeDisplayName(name string, profile *link.Profile) string {
	clean := strings.TrimSpace(name)
	if clean == "" || containsSecret(profile, clean) {
		return "Profile"
	}
	return clean
}

// ContainsSecret reports whether text contains a credential URI or secret derived
// from rawProfile. Used to enforce metadata sanitization on Android.
func ContainsSecret(rawProfile, text string) bool {
	var parsed *link.Profile
	if strings.TrimSpace(rawProfile) != "" {
		if p, err := link.Parse(strings.TrimSpace(rawProfile)); err == nil {
			parsed = &p
		}
	}
	return containsSecret(parsed, text)
}

type linkSummary struct {
	Name            string `json:"name"`
	Domain          string `json:"domain"`
	CDN             string `json:"cdn"`
	KeyFingerprint  string `json:"keyFingerprint"`
	FastEndpoint    string `json:"fastEndpoint,omitempty"`
	StealthEndpoint string `json:"stealthEndpoint,omitempty"`
	ProxyAuthority  string `json:"proxyAuthority,omitempty"`
}

func ParseLink(raw string) (string, error) {
	profile, err := link.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	safeHost := sanitizeMetadataField(profile.Host, &profile, "[redacted host]")
	domain := safeHost
	if port := profile.ServerPort(); port != link.DefaultPort {
		if safeHost == "[redacted host]" {
			domain = safeHost + ":" + strconv.Itoa(int(port))
		} else {
			domain = net.JoinHostPort(safeHost, strconv.Itoa(int(port)))
		}
	}
	fingerprint := sha256.Sum256(profile.PublicKey[:])
	summary := linkSummary{
		Name:           sanitizeDisplayName(profile.Name, &profile),
		Domain:         domain,
		CDN:            sanitizeMetadataField(profile.CDNEndpoint(), &profile, "[redacted CDN]"),
		KeyFingerprint: "SHA-256 " + hex.EncodeToString(fingerprint[:]),
		ProxyAuthority: sanitizeMetadataField(profile.HTTPSProxy, &profile, "[redacted proxy]"),
	}
	if profile.FastPort != 0 || profile.StealthPort != 0 || profile.FastSNI != "" || profile.RealitySNI != "" ||
		profile.FastPin != "" || profile.FastHop != "" {
		summary.FastEndpoint = describeEndpoint(profile.Host, profile.FastEndpointPort(), profile.FastServerName(), &profile)
		summary.StealthEndpoint = describeEndpoint(profile.Host, profile.StealthEndpointPort(), profile.StealthServerName(), &profile)
	}
	body, err := json.Marshal(summary)
	return string(body), err
}

func describeEndpoint(host string, port uint16, name string, profile *link.Profile) string {
	sameName := strings.EqualFold(host, name)
	safeHost := sanitizeMetadataField(host, profile, "[redacted host]")
	address := safeHost
	if port != link.DefaultPort {
		if safeHost == "[redacted host]" {
			address = safeHost + ":" + strconv.Itoa(int(port))
		} else {
			address = net.JoinHostPort(safeHost, strconv.Itoa(int(port)))
		}
	}
	if !sameName {
		safeName := sanitizeMetadataField(name, profile, "[redacted TLS name]")
		address += " (TLS name " + safeName + ")"
	}
	return address
}

func Start(profile, prefsJSON string, platform Platform) error {
	return client.start(profile, prefsJSON, platform)
}

func SwitchProfile(profile, prefsJSON string) error {
	return client.switchProfile(profile, prefsJSON)
}

func Stop()                     { client.stop() }
func Status() string            { return client.statusJSON() }
func SetTier(tier string) error { return client.setTier(tier) }
func SetMode(mode string) error { return client.setMode(mode) }
func ApplyPreferences(prefsJSON string) error {
	return client.applyPreferences(prefsJSON)
}
func RefreshNetwork() { client.networkChanged(false) }
func NetworkChanged() { client.networkChanged(true) }
func Version() string { return version.Version }

var logs = logring.New(0)

// Logs returns {"next":N,"entries":[...]} with entries newer than after. When
// many are pending it returns the newest ones, keeping the reply under 64 KB.
func Logs(after int64) string {
	cursor := uint64(0)
	if after > 0 {
		cursor = uint64(after)
	}
	for limit := 200; ; limit /= 2 {
		entries, next := logs.Since(cursor, limit)
		body, _ := json.Marshal(struct {
			Next    uint64          `json:"next"`
			Entries []logring.Entry `json:"entries"`
		}{next, entries})
		if len(body) <= 60*1024 || limit <= 1 {
			return string(body)
		}
	}
}

func ClearLogs() { logs.Clear() }

// TestRoutes measures each available route (12 s at most) and returns a
// JSON map of route to {ms, ok, at}. Results also appear in Status.
func TestRoutes() string { return client.testRoutes() }

// TestRoutesFor measures routes only if expectedSessionID matches the active
// Go session under the bridge mutex. Returns "{}" on mismatch or stopped state.
func TestRoutesFor(expectedSessionID int64) string {
	if expectedSessionID <= 0 {
		return "{}"
	}
	return client.testRoutesFor(expectedSessionID)
}

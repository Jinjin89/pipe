// SPDX-License-Identifier: GPL-3.0-or-later

package mobile

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"pipe/internal/engine"
	"pipe/internal/link"
)

func TestImportShowsIndependentProxyAndTierEndpoints(t *testing.T) {
	_, profile := sampleProfile(t)
	profile.HTTPSProxy = "proxy.example:9443"
	profile.FastSNI = "fast.example"
	profile.FastPort = 8443
	profile.StealthPort = 7443
	raw, err := profile.Encode()
	if err != nil {
		t.Fatal(err)
	}
	preview, err := ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(preview), &fields); err != nil {
		t.Fatal(err)
	}
	if fields["proxyAuthority"] != "proxy.example:9443" ||
		!strings.Contains(fields["fastEndpoint"], ":8443 (TLS name fast.example)") ||
		!strings.Contains(fields["stealthEndpoint"], ":7443") ||
		strings.Contains(preview, link.EncodeKey(profile.Seed)) {
		t.Fatalf("incorrect import summary: %s", preview)
	}
}

func TestSanitizesCredentialBearingNameInSummaryAndLogs(t *testing.T) {
	_, base := sampleProfile(t)
	seed := link.EncodeKey(base.Seed)
	for _, tc := range []struct {
		name  string
		value string
	}{
		{"own seed", "Node " + seed},
		{"pipe uri", "pipe://secret-node.example#test"},
		{"https userinfo", "https://user:pass@proxy.example:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			p.Name = tc.value
			raw, err := p.Encode()
			if err != nil {
				t.Fatal(err)
			}
			preview, err := ParseLink(raw)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]string
			if err := json.Unmarshal([]byte(preview), &fields); err != nil {
				t.Fatal(err)
			}
			if fields["name"] != "Profile" {
				t.Fatalf("expected sanitized name 'Profile', got %q", fields["name"])
			}
			if strings.Contains(preview, seed) || strings.Contains(preview, "user:pass") || strings.Contains(preview, "pipe://") {
				t.Fatalf("summary leaked credential metadata: %s", preview)
			}
			if !ContainsSecret(raw, tc.value) {
				t.Fatalf("ContainsSecret missed %q", tc.value)
			}
		})
	}
	if ContainsSecret("", "Tokyo VPS") {
		t.Fatal("ContainsSecret falsely flagged ordinary display name")
	}
	// Verify bridge status and connection logs also sanitize a seed-bearing profile name.
	p := base
	p.Name = "Node " + seed
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	logs.Clear()
	platform := &fakePlatform{statuses: make(chan string, 8)}
	b := bridge{newEngine: func(_ context.Context, opts engine.Options) (clientEngine, error) {
		return &fakeEngine{options: opts}, nil
	}}
	if err := b.start(raw, `{"tier":"fast"}`, platform); err != nil {
		t.Fatal(err)
	}
	defer b.stop()
	if st := testStatus(t, b.statusJSON()); st.Server != "Profile" || strings.Contains(b.statusJSON(), seed) {
		t.Fatalf("status leaked credential-bearing profile name: %s", b.statusJSON())
	}
	if logDump := Logs(0); strings.Contains(logDump, seed) || !strings.Contains(logDump, "Connected to Profile") {
		t.Fatalf("logs leaked credential-bearing profile name: %s", logDump)
	}
}

func TestSanitizesCredentialBearingEndpointsInParseLink(t *testing.T) {
	_, base := sampleProfile(t)
	seed := link.EncodeKey(base.Seed)
	lowerSeed := strings.ToLower(seed)
	creds := link.Derive(base.Seed)

	for _, tc := range []struct {
		name   string
		mutate func(*link.Profile)
		check  func(t *testing.T, fields map[string]string)
	}{
		{
			name: "dns domain label",
			mutate: func(p *link.Profile) {
				p.Host = lowerSeed + ".example"
				p.FastPort = 8443
			},
			check: func(t *testing.T, fields map[string]string) {
				if !strings.Contains(fields["domain"], "[redacted host]") ||
					!strings.Contains(fields["fastEndpoint"], "[redacted host]") {
					t.Fatalf("expected redacted host, got %+v", fields)
				}
			},
		},
		{
			name: "cdn endpoint",
			mutate: func(p *link.Profile) {
				p.CDN = lowerSeed + ".cdn.example"
				p.WSPath = "/ws"
			},
			check: func(t *testing.T, fields map[string]string) {
				if fields["cdn"] != "[redacted CDN]" {
					t.Fatalf("expected redacted CDN, got %q", fields["cdn"])
				}
			},
		},
		{
			name: "tls names",
			mutate: func(p *link.Profile) {
				p.FastSNI = lowerSeed + ".fast.example"
				p.RealitySNI = lowerSeed + ".stealth.example"
			},
			check: func(t *testing.T, fields map[string]string) {
				if !strings.Contains(fields["fastEndpoint"], "[redacted TLS name]") ||
					!strings.Contains(fields["stealthEndpoint"], "[redacted TLS name]") {
					t.Fatalf("expected redacted TLS names, got %+v", fields)
				}
			},
		},
		{
			name: "proxy authority",
			mutate: func(p *link.Profile) {
				p.HTTPSProxy = lowerSeed + ".proxy.example:9443"
			},
			check: func(t *testing.T, fields map[string]string) {
				if fields["proxyAuthority"] != "[redacted proxy]" {
					t.Fatalf("expected redacted proxy, got %q", fields["proxyAuthority"])
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.mutate(&p)
			raw, err := p.Encode()
			if err != nil {
				t.Fatal(err)
			}
			preview, err := ParseLink(raw)
			if err != nil {
				t.Fatal(err)
			}
			lowerPreview := strings.ToLower(preview)
			for _, secret := range []string{
				lowerSeed,
				strings.ToLower(creds.VLESSUUID),
				strings.ToLower(creds.HY2Password),
				strings.ToLower(creds.VMessUUID),
				strings.ToLower(creds.RealitySID),
				strings.ToLower(creds.DeviceID),
				strings.ToLower(creds.HTTPSProxyPassword),
			} {
				if secret != "" && strings.Contains(lowerPreview, secret) {
					t.Fatalf("ParseLink summary leaked secret %q: %s", secret, preview)
				}
			}
			var fields map[string]string
			if err := json.Unmarshal([]byte(preview), &fields); err != nil {
				t.Fatal(err)
			}
			tc.check(t, fields)
		})
	}
	if !ContainsSecret("", "user:pass@proxy.example:8443") {
		t.Fatal("ContainsSecret missed bare credential authority")
	}
}

func TestValidateRelayRejectsCredentialBearingRelay(t *testing.T) {
	_, base := sampleProfile(t)
	raw, err := base.Encode()
	if err != nil {
		t.Fatal(err)
	}
	seed := link.EncodeKey(base.Seed)
	lowerSeed := strings.ToLower(seed)
	if msg := ValidateRelay(raw, "relay.example"); msg != "" {
		t.Fatalf("ValidateRelay rejected ordinary relay hostname: %q", msg)
	}
	for _, tc := range []struct {
		name  string
		relay string
	}{
		{"own seed hostname", lowerSeed + ".relay.example"},
		{"pipe uri", "pipe://" + lowerSeed + ".relay.example#test"},
		{"https userinfo", "https://user:pass@relay.example:8443"},
		{"bare userinfo", "user:pass@relay.example:8443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := ValidateRelay(raw, tc.relay)
			if msg == "" {
				t.Fatalf("ValidateRelay accepted credential-bearing relay %q", tc.relay)
			}
			lowerMsg := strings.ToLower(msg)
			if strings.Contains(lowerMsg, lowerSeed) || strings.Contains(lowerMsg, "user:pass") || strings.Contains(lowerMsg, "pipe://") {
				t.Fatalf("ValidateRelay error leaked credential material: %q", msg)
			}
		})
	}
}

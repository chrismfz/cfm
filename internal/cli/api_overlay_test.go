package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	cfgpkg "cfm/internal/config"
)

// A node never given a real token (base placeholder, overlay present but
// empty, as the packaged cfm.api.conf ships) has no AUTH_TOKEN at all: the
// public placeholder must not reach the CLI or the daemon as a token.
func TestLoadConfigWithAPIOverride_PlaceholderBaseEmptyOverlay(t *testing.T) {
	dir := t.TempDir()
	base := []byte("API_URL = \"" + cfgpkg.PlaceholderAPIURL + "\"\nAUTH_TOKEN = \"" + cfgpkg.PlaceholderAuthToken + "\"\n")
	if err := os.WriteFile(filepath.Join(dir, "cfm.api.conf"), []byte("API_URL    =\nAUTH_TOKEN =\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigWithAPIOverride(dir, base)
	if err != nil {
		t.Fatalf("LoadConfigWithAPIOverride: %v", err)
	}
	if cfg.API.URL != "" || cfg.API.AuthToken != "" {
		t.Errorf("API.URL = %q, API.AuthToken = %q; want both unset", cfg.API.URL, cfg.API.AuthToken)
	}
	if got := cfgpkg.OverlayAPIAuthToken(dir); got != "" {
		t.Errorf("OverlayAPIAuthToken = %q, want empty", got)
	}
}

// TestLoadConfigWithAPIOverride_MaxMindAndAPI verifies that cfm.api.conf overlays
// both the cfm-web API secrets and the MaxMind account credentials on top of a
// secret-free base cfm.conf — the "one api.conf holds all per-server secrets"
// design.
func TestLoadConfigWithAPIOverride_MaxMindAndAPI(t *testing.T) {
	dir := t.TempDir()

	// Base config ships secrets blank / placeholder.
	base := []byte("" +
		"API_URL = \"https://placeholder.example\"\n" +
		"AUTH_TOKEN = \"TOKEN-HERE-FROM-CFM-WEB\"\n" +
		"MAXMIND_ACCOUNT_ID=\n" +
		"MAXMIND_LICENSE_KEY=\n")

	// Overlay carries the real per-server secrets.
	overlay := "" +
		"API_URL   = \"https://cfm.myip.gr\"\n" +
		"AUTH_TOKEN = \"real-token-123\"\n" +
		"MAXMIND_ACCOUNT_ID  = 971261\n" +
		"MAXMIND_LICENSE_KEY = maxmind-key-xyz\n"
	if err := os.WriteFile(filepath.Join(dir, "cfm.api.conf"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigWithAPIOverride(dir, base)
	if err != nil {
		t.Fatalf("LoadConfigWithAPIOverride: %v", err)
	}
	if cfg.API.URL != "https://cfm.myip.gr" {
		t.Errorf("API.URL = %q, want the overlay value", cfg.API.URL)
	}
	if cfg.API.AuthToken != "real-token-123" {
		t.Errorf("API.AuthToken = %q, want the overlay value", cfg.API.AuthToken)
	}
	if cfg.MaxMind.AccountID != "971261" {
		t.Errorf("MaxMind.AccountID = %q, want overlaid 971261", cfg.MaxMind.AccountID)
	}
	if cfg.MaxMind.LicenseKey != "maxmind-key-xyz" {
		t.Errorf("MaxMind.LicenseKey = %q, want the overlay value", cfg.MaxMind.LicenseKey)
	}
}

// TestLoadConfigWithAPIOverride_APIOnlyOverlayKeepsBaseMaxMind guards the
// "only overwrite when the overlay sets them" rule: an overlay that carries just
// API keys must not wipe MaxMind credentials configured in the base cfm.conf.
func TestLoadConfigWithAPIOverride_APIOnlyOverlayKeepsBaseMaxMind(t *testing.T) {
	dir := t.TempDir()

	base := []byte("MAXMIND_ACCOUNT_ID=111\nMAXMIND_LICENSE_KEY=base-key\n")
	overlay := "AUTH_TOKEN = \"tok\"\n"
	if err := os.WriteFile(filepath.Join(dir, "cfm.api.conf"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfigWithAPIOverride(dir, base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxMind.AccountID != "111" || cfg.MaxMind.LicenseKey != "base-key" {
		t.Errorf("base MaxMind creds clobbered by an API-only overlay: id=%q key=%q",
			cfg.MaxMind.AccountID, cfg.MaxMind.LicenseKey)
	}
	if cfg.API.AuthToken != "tok" {
		t.Errorf("AUTH_TOKEN overlay not applied: %q", cfg.API.AuthToken)
	}
}

// TestAPIOverlayKeysAreTheOnesApplied pins config.APIOverlayKeys (which the
// config-drift check uses to count a key in cfm.api.conf as present) to what
// LoadConfigWithAPIOverride really takes from the overlay: each listed key
// changes the result, and a key the overlay ignores (MCP) does not.
func TestAPIOverlayKeysAreTheOnesApplied(t *testing.T) {
	values := map[string]string{
		"API_URL": "https://cfm.example", "AUTH_TOKEN": "t1", "TOKEN": "t2",
		"AUTOBLOCK_SEND_TO_API": "1", "MANUAL_BLOCK_SEND_TO_API": "1",
		"UNBLOCK_SEND_TO_API": "1", "DETECTORS_SEND_TO_API": "1",
		"MAXMIND_ACCOUNT_ID": "42", "MAXMIND_LICENSE_KEY": "k",
	}
	base, err := LoadConfigWithAPIOverride("", nil)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(line string) *cfgpkg.Config {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "cfm.api.conf"), []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfigWithAPIOverride(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	for _, k := range cfgpkg.APIOverlayKeys {
		v, ok := values[k]
		if !ok {
			t.Fatalf("no test value for overlay key %s", k)
		}
		if reflect.DeepEqual(base, apply(k+" = "+v)) {
			t.Errorf("%s in cfm.api.conf changed nothing, but APIOverlayKeys lists it", k)
		}
	}
	if !reflect.DeepEqual(base, apply("MCP = off")) {
		t.Errorf("MCP in cfm.api.conf was applied; add it to APIOverlayKeys")
	}
}

// AuthTokenPlaceholder says whether the EFFECTIVE token was the placeholder
// (the MFA key was derived from it): the overlay's real token clears the base
// placeholder, the overlay's placeholder (which used to win) sets it.
func TestLoadConfigWithAPIOverride_PlaceholderFlagFollowsTheEffectiveToken(t *testing.T) {
	const real = "real-token-0123456789abcdef"
	ph := "AUTH_TOKEN = \"" + cfgpkg.PlaceholderAuthToken + "\"\n"
	rl := "AUTH_TOKEN = \"" + real + "\"\n"
	for _, tc := range []struct {
		name, base, overlay string
		wantTok             string
		wantFlag            bool
	}{
		{"base placeholder, overlay real (the fleet layout)", ph, rl, real, false},
		{"base placeholder, overlay empty", ph, "AUTH_TOKEN =\n", "", true},
		{"base real, overlay placeholder", rl, ph, real, true},
		{"base real, no overlay token", rl, "API_URL =\n", real, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "cfm.api.conf"), []byte(tc.overlay), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfigWithAPIOverride(dir, []byte(tc.base))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.API.AuthToken != tc.wantTok || cfg.API.AuthTokenPlaceholder != tc.wantFlag {
				t.Fatalf("token=%q placeholder=%v, want %q %v", cfg.API.AuthToken, cfg.API.AuthTokenPlaceholder, tc.wantTok, tc.wantFlag)
			}
		})
	}
}

package detectors

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/sslcollector"
)

// The Site Cache gates published to the edge: SITE_CACHE and
// MICRO_CACHE_ENFORCE are kill switches that default ON. The per-vhost policy
// store is what arms a vhost, one tier at a time; MICRO_CACHE_ENFORCE = 0 is
// the node-wide dry run for the micro tier. A default flipped here ships to
// every node that does not set the key (CLAUDE.md §6).
func TestWebdetectorBridgeConfig_SiteCacheDefaults(t *testing.T) {
	cfg := webdetectorBridgeConfig(map[string]string{}, map[string]string{})
	if !cfg.SiteCache {
		t.Error("SITE_CACHE unset → SiteCache false; want true (kill switch, default on)")
	}
	if !cfg.MicroCacheEnforce {
		t.Error("MICRO_CACHE_ENFORCE unset → MicroCacheEnforce false; want true (kill switch, default on)")
	}
	for _, c := range []struct {
		kv          map[string]string
		site, micro bool
	}{
		{map[string]string{"SITE_CACHE": "0"}, false, true},
		{map[string]string{"SITE_CACHE": "0 ; panic button"}, false, true},
		{map[string]string{"MICRO_CACHE_ENFORCE": "0"}, true, false},
		{map[string]string{"MICRO_CACHE_ENFORCE": "0 # dry run on this node"}, true, false},
		{map[string]string{"MICRO_CACHE_ENFORCE": "1"}, true, true},
		{map[string]string{"SITE_CACHE": "0", "MICRO_CACHE_ENFORCE": "0"}, false, false},
	} {
		got := webdetectorBridgeConfig(map[string]string{}, c.kv)
		if got.SiteCache != c.site || got.MicroCacheEnforce != c.micro {
			t.Errorf("%v → site_cache=%v micro_cache_enforce=%v, want %v/%v", c.kv, got.SiteCache, got.MicroCacheEnforce, c.site, c.micro)
		}
	}
}

// The origin keep-alive knobs are clamped to what the edge can use: idle in
// [1, 60] s (below Apache's KeepAliveTimeout), max requests ≥ 1 (else 1000).
func TestWebdetectorBridgeConfig_OriginKAClamp(t *testing.T) {
	for _, c := range []struct {
		idle, reqs         string
		wantIdle, wantReqs int
	}{
		{"", "", 3, 1000},
		{"0", "0", 1, 1000},
		{"-5", "-1", 1, 1000},
		{"61", "5", 60, 5},
		{"30", "250", 30, 250},
	} {
		kv := map[string]string{}
		if c.idle != "" {
			kv["ORIGIN_KEEPALIVE_IDLE_SEC"] = c.idle
		}
		if c.reqs != "" {
			kv["ORIGIN_KEEPALIVE_MAX_REQS"] = c.reqs
		}
		got := webdetectorBridgeConfig(map[string]string{}, kv)
		if got.OriginKAIdleSec != c.wantIdle || got.OriginKAMaxReqs != c.wantReqs {
			t.Errorf("idle=%q reqs=%q → %d/%d, want %d/%d", c.idle, c.reqs, got.OriginKAIdleSec, got.OriginKAMaxReqs, c.wantIdle, c.wantReqs)
		}
	}
}

// The reference detectors.conf (what a fresh install ships) states both knobs
// explicitly at their defaults, and the file the daemon renders from it carries
// them to the edge as such.
func TestReferenceDetectorsConf_SiteCacheKnobs(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "detectors.conf")
	secs, err := ReadSectionsFile(path)
	if err != nil {
		t.Fatalf("ReadSectionsFile(%s): %v", path, err)
	}
	wd, ok := secs.ByName["webdetector"]
	if !ok {
		t.Fatal("[webdetector] section missing from the reference detectors.conf")
	}
	// Written explicitly: an absurd fallback proves the value parsed.
	if !kvBool(wd, "SITE_CACHE", false) {
		t.Error("reference detectors.conf: SITE_CACHE is not written as 1")
	}
	if !kvBool(wd, "MICRO_CACHE_ENFORCE", false) {
		t.Error("reference detectors.conf: MICRO_CACHE_ENFORCE is not written as 1")
	}
	cfg := webdetectorBridgeConfig(secs.Global, wd)
	if !cfg.SiteCache || !cfg.MicroCacheEnforce {
		t.Fatalf("reference detectors.conf → site_cache=%v micro_cache_enforce=%v, want true/true", cfg.SiteCache, cfg.MicroCacheEnforce)
	}
	out := filepath.Join(t.TempDir(), "cfm_bridge_config.lua")
	if err := sslcollector.WriteWebdetectorBridgeConfig(out, cfg, 0); err != nil {
		t.Fatalf("WriteWebdetectorBridgeConfig: %v", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"site_cache = true,", "micro_cache_enforce = true,", "clearance_native = false,"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("rendered cfm_bridge_config.lua lacks %q:\n%s", want, b)
		}
	}
}

// EDGE_CLEARANCE_NATIVE is off unless the file says otherwise, and reaches the
// edge's file.
func TestBridgeConfigClearanceNative(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "1": true, "1 ; on virgo first": true, "yes": true, "nonsense": false} {
		kv := map[string]string{}
		if v != "" {
			kv["EDGE_CLEARANCE_NATIVE"] = v
		}
		cfg := webdetectorBridgeConfig(nil, kv)
		if cfg.ClearanceNative != want {
			t.Errorf("%q: %v, want %v", v, cfg.ClearanceNative, want)
		}
		out := filepath.Join(t.TempDir(), "cfm_bridge_config.lua")
		if err := sslcollector.WriteWebdetectorBridgeConfig(out, cfg, 0); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(out)
		if !strings.Contains(string(b), fmt.Sprintf("clearance_native = %v,", want)) {
			t.Errorf("%q: the file lacks it:\n%s", v, b)
		}
	}
}

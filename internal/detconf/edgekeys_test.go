package detconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEdgeKey(t *testing.T) {
	for _, c := range []struct {
		kv   map[string]string
		key  string
		want string
	}{
		{map[string]string{"EDGE_SOCK": "/a", "OPENRESTY_SOCK": "/b"}, "EDGE_SOCK", "EDGE_SOCK"}, // the new name wins
		{map[string]string{"OPENRESTY_SOCK": "/b"}, "EDGE_SOCK", "OPENRESTY_SOCK"},               // only the old one
		{map[string]string{"EDGE_TOKEN": ""}, "EDGE_TOKEN", "EDGE_TOKEN"},                        // present, even empty
		{map[string]string{}, "EDGE_OK_IP_TTL", "EDGE_OK_IP_TTL"},                                // neither: the reader's default
		{nil, "EDGE_BRIDGE_TRACE", "EDGE_BRIDGE_TRACE"},
		{map[string]string{"OPENRESTY_MODE": "1"}, "EDGE_MODE", "EDGE_MODE"}, // not an aliased knob
	} {
		if got := EdgeKey(c.kv, c.key); got != c.want {
			t.Errorf("EdgeKey(%v, %q) = %q, want %q", c.kv, c.key, got, c.want)
		}
	}
	for k, old := range LegacyEdgeKeys {
		if !strings.HasPrefix(k, "EDGE_") || !strings.HasPrefix(old, "OPENRESTY_") || strings.TrimPrefix(k, "EDGE_") != strings.TrimPrefix(old, "OPENRESTY_") {
			t.Errorf("LegacyEdgeKeys %q -> %q: an EDGE_<x> key maps to OPENRESTY_<x>", k, old)
		}
	}
}

// An overlay that still uses an old OPENRESTY_* name beats the base's EDGE_*
// line, and an overlay's EDGE_* line beats the base's OPENRESTY_* line.
func TestEdgeKeyAcrossLayers(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "detectors.conf")
	dropins := filepath.Join(dir, "detectors.d")
	if err := os.MkdirAll(dropins, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(base, "[webdetector]\nEDGE_OK_IP_TTL = 0\nOPENRESTY_SOCK = /base.sock\n")
	write(filepath.Join(dropins, "10-old.conf"), "[webdetector]\nOPENRESTY_OK_IP_TTL = 10m\n")
	write(filepath.Join(dropins, "20-new.conf"), "[webdetector]\nEDGE_SOCK = /overlay.sock\n")
	s, err := ReadLayeredFile(base)
	if err != nil {
		t.Fatal(err)
	}
	kv := s.ByName["webdetector"]
	if k := EdgeKey(kv, "EDGE_OK_IP_TTL"); kv[k] != "10m" {
		t.Errorf("EDGE_OK_IP_TTL reads %s = %q, want the overlay's OPENRESTY_OK_IP_TTL 10m", k, kv[k])
	}
	if k := EdgeKey(kv, "EDGE_SOCK"); kv[k] != "/overlay.sock" {
		t.Errorf("EDGE_SOCK reads %s = %q, want the overlay's /overlay.sock", k, kv[k])
	}
}

func TestEdgeKeyPartner(t *testing.T) {
	for newKey, oldKey := range LegacyEdgeKeys {
		if p, ok := EdgeKeyPartner(newKey); !ok || p != oldKey {
			t.Errorf("EdgeKeyPartner(%s) = %q, %v", newKey, p, ok)
		}
		if p, ok := EdgeKeyPartner(oldKey); !ok || p != newKey {
			t.Errorf("EdgeKeyPartner(%s) = %q, %v", oldKey, p, ok)
		}
	}
	if _, ok := EdgeKeyPartner("CHALLENGE_TOKEN"); ok {
		t.Error("CHALLENGE_TOKEN has no partner")
	}
}

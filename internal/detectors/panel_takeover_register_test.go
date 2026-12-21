package detectors

import (
	"os"
	"path/filepath"
	"testing"

	"cfm/internal/detectors/paneltakeover"
)

func TestPanelTakeoverDefaultsMatchReferenceConfig(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "detectors.conf")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("detectors.conf not found: %v", err)
	}
	secs, err := ReadSectionsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := secs.ByName[panelTakeoverType]
	if !ok {
		t.Fatalf("[%s] missing from the reference config", panelTakeoverType)
	}
	want := panelTakeoverDefaults()
	for k, v := range want {
		if _, present := got[k]; !present {
			t.Errorf("[%s] %s missing from the reference config", panelTakeoverType, k)
		} else if g := kvStrClean(got, k, ""); g != v {
			t.Errorf("[%s] %s = %q, built-in default %q", panelTakeoverType, k, g, v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("[%s] %s is set in the reference config but not in the built-in default", panelTakeoverType, k)
		}
	}
}

func TestApplyBuiltinPanelTakeover(t *testing.T) {
	orig := cpanelAccessLogPresent
	t.Cleanup(func() { cpanelAccessLogPresent = orig })

	// not a cPanel node: nothing added
	cpanelAccessLogPresent = func() bool { return false }
	secs := Sections{ByName: map[string]KV{"global": {}}}
	applyBuiltinPanelTakeover(&secs)
	if _, ok := secs.ByName[panelTakeoverType]; ok {
		t.Fatal("added on a node without cPanel")
	}

	// a cPanel node with no section: the defaults, marked built-in
	cpanelAccessLogPresent = func() bool { return true }
	applyBuiltinPanelTakeover(&secs)
	kv := secs.ByName[panelTakeoverType]
	if kvStrClean(kv, "WINDOW", "") != "15m" || !kvBool(kv, cfmEndpointsSyntheticKey, false) || !kvBool(kv, "ENABLED", false) {
		t.Fatalf("built-in section: %v", kv)
	}

	// a written section, even off, is kept as written
	secs = Sections{ByName: map[string]KV{panelTakeoverType: {"ENABLED": "0"}}}
	applyBuiltinPanelTakeover(&secs)
	if kvBool(secs.ByName[panelTakeoverType], "ENABLED", true) || kvBool(secs.ByName[panelTakeoverType], cfmEndpointsSyntheticKey, false) {
		t.Fatalf("a written section changed: %v", secs.ByName[panelTakeoverType])
	}
	if !ConfigSectionOptional(panelTakeoverType) {
		t.Fatal("the built-in section would read as config drift")
	}
}

// The factory builds a shadow detector: it never sends an alert, so no BLOCK
// policy ever applies.
func TestPanelTakeoverFactoryIsShadow(t *testing.T) {
	f, ok := getFactory(panelTakeoverType)
	if !ok {
		t.Fatal("not registered")
	}
	kv := panelTakeoverDefaults()
	kv["ALLOW_NETS"] = "192.0.2.0/24, 198.51.100.7, garbage"
	kv["BLOCK"] = "1h"
	d, err := f(panelTakeoverType, kv, KV{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(*paneltakeover.Detector); !ok {
		t.Fatalf("built %T", d)
	}
	if got := len(parseNets("t", []string{"192.0.2.0/24", "198.51.100.7", "::ffff:198.51.100.8", "garbage"})); got != 3 {
		t.Fatalf("parseNets: %d", got)
	}
}

package detectors

import (
	"os"
	"path/filepath"
	"testing"

	"cfm/internal/detectors/takeover"
)

func TestAccountTakeoverDefaultsMatchReferenceConfig(t *testing.T) {
	path := filepath.Join("..", "..", "configs", "detectors.conf")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("detectors.conf not found: %v", err)
	}
	secs, err := ReadSectionsFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := secs.ByName[accountTakeoverType]
	if !ok {
		t.Fatalf("[%s] missing from the reference config", accountTakeoverType)
	}
	want := accountTakeoverDefaults()
	for k, v := range want {
		if _, present := got[k]; !present {
			t.Errorf("[%s] %s missing from the reference config", accountTakeoverType, k)
		} else if g := kvStrClean(got, k, ""); g != v {
			t.Errorf("[%s] %s = %q, built-in default %q", accountTakeoverType, k, g, v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("[%s] %s is set in the reference config but not in the built-in default", accountTakeoverType, k)
		}
	}
}

func TestApplyBuiltinAccountTakeover(t *testing.T) {
	// no section: the defaults, marked built-in, on any host
	secs := Sections{ByName: map[string]KV{"global": {}}}
	applyBuiltinAccountTakeover(&secs)
	kv := secs.ByName[accountTakeoverType]
	if kvStrClean(kv, "WINDOW", "") != "15m" || !kvBool(kv, cfmEndpointsSyntheticKey, false) || !kvBool(kv, "ENABLED", false) {
		t.Fatalf("built-in section: %v", kv)
	}

	// a written section, even off, is kept as written
	secs = Sections{ByName: map[string]KV{accountTakeoverType: {"ENABLED": "0"}}}
	applyBuiltinAccountTakeover(&secs)
	if kvBool(secs.ByName[accountTakeoverType], "ENABLED", true) || kvBool(secs.ByName[accountTakeoverType], cfmEndpointsSyntheticKey, false) {
		t.Fatalf("a written section changed: %v", secs.ByName[accountTakeoverType])
	}
	if !ConfigSectionOptional(accountTakeoverType) {
		t.Fatal("the built-in section would read as config drift")
	}
}

// The factory builds a shadow detector: it never sends an alert, so no BLOCK
// policy ever applies.
func TestAccountTakeoverFactoryIsShadow(t *testing.T) {
	f, ok := getFactory(accountTakeoverType)
	if !ok {
		t.Fatal("not registered")
	}
	kv := accountTakeoverDefaults()
	kv["ALLOW_NETS"] = "192.0.2.0/24, 198.51.100.7, garbage"
	kv["BLOCK"] = "1h"
	d, err := f(accountTakeoverType, kv, KV{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.(*takeover.Detector); !ok {
		t.Fatalf("built %T", d)
	}
	if got := len(parseNets("t", []string{"192.0.2.0/24", "198.51.100.7", "::ffff:198.51.100.8", "garbage"})); got != 3 {
		t.Fatalf("parseNets: %d", got)
	}
}

func TestOptionalLog(t *testing.T) {
	for in, want := range map[string]string{"": "/d", "none": "", "OFF": "", "/x": "/x"} {
		if got := optionalLog(KV{"ACCESS_LOG": in}, "ACCESS_LOG", "/d"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// One login feed and one store: a second section is refused.
func TestAccountTakeoverHasOneInstance(t *testing.T) {
	f, _ := getFactory(accountTakeoverType)
	if d, err := f(accountTakeoverType+":two", accountTakeoverDefaults(), KV{}); err == nil || d != nil {
		t.Fatalf("a second instance was built: %v %v", d, err)
	}
}

package webdetector

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A scoped token turns the page cache on only after a day's trial; what was on before may be turned on again.
func TestSiteCacheScopedPagesNeedATrial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sc.json")
	s := newSiteCacheStore(path)
	on := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("micro_safe")}
	off := &SiteCacheTierPatch{Enabled: boolPtr(false)}
	static := &SiteCacheTierPatch{Enabled: boolPtr(true), Recipe: strPtr("static_lean")}
	apply := func(p SiteCachePatch, scoped bool) SiteCacheEntry {
		t.Helper()
		e, err := s.Apply(p, scoped)
		if err != nil {
			t.Fatalf("%+v: %v", p, err)
		}
		return e
	}
	refuse := func(p SiteCachePatch, why string) {
		t.Helper()
		if _, err := s.Apply(p, true); err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("%+v: err = %v, want %q", p, err, why)
		}
	}
	age := func(host string, d time.Duration) {
		e := s.entries[host]
		at := time.Now().Add(-d)
		e.TrialSince = &at
		s.entries[host] = e
	}

	refuse(SiteCachePatch{Host: "a.com", Micro: on}, "start one")
	refuse(SiteCachePatch{Host: "a.com", Preset: "normal"}, "start one")
	refuse(SiteCachePatch{Host: "*.a.com", Micro: on}, "wildcard")
	apply(SiteCachePatch{Host: "a.com", Static: static}, true) // files are free
	refuse(SiteCachePatch{Host: "a.com", Micro: on}, "start one")
	// a recipe kept by a tier that is off is no proof that it was on
	apply(SiteCachePatch{Host: "a.com", Micro: &SiteCacheTierPatch{Enabled: boolPtr(false), Recipe: strPtr("micro_safe")}}, true)
	refuse(SiteCachePatch{Host: "a.com", Micro: on}, "start one")

	apply(SiteCachePatch{Host: "a.com", Trial: boolPtr(true)}, true)
	refuse(SiteCachePatch{Host: "a.com", Micro: on}, "wait until")
	age("a.com", 23*time.Hour)
	// ended too early, and begun again: from the start
	apply(SiteCachePatch{Host: "a.com", Trial: boolPtr(false)}, true)
	refuse(SiteCachePatch{Host: "a.com", Micro: on}, "start one")
	apply(SiteCachePatch{Host: "a.com", Trial: boolPtr(true)}, true)
	age("a.com", 25*time.Hour)
	if e := apply(SiteCachePatch{Host: "a.com", Preset: "normal"}, true); !e.Micro.Enabled || e.TrialSince != nil || e.PagesTried {
		t.Fatalf("after its trial: %+v", e)
	}
	apply(SiteCachePatch{Host: "a.com", Micro: &SiteCacheTierPatch{TTL: strPtr("1h")}}, true) // a change while on

	// off and on again, across a restart
	if e := apply(SiteCachePatch{Host: "a.com", Micro: off}, true); !e.PagesTried {
		t.Fatalf("turned off: %+v", e)
	}
	s = newSiteCacheStore(path)
	if e := apply(SiteCachePatch{Host: "a.com", Micro: on}, true); !e.Micro.Enabled || e.PagesTried {
		t.Fatalf("on again: %+v", e)
	}

	// a day's trial that ended leaves the right to turn it on, on a policy that stays
	apply(SiteCachePatch{Host: "b.com", Static: static}, true)
	apply(SiteCachePatch{Host: "b.com", Trial: boolPtr(true)}, true)
	age("b.com", 25*time.Hour)
	apply(SiteCachePatch{Host: "b.com", Trial: boolPtr(false)}, true)
	apply(SiteCachePatch{Host: "b.com", Micro: on}, true)

	// an admin needs no trial, and the owner may change what the admin turned on
	apply(SiteCachePatch{Host: "c.com", Micro: on}, false)
	apply(SiteCachePatch{Host: "c.com", Micro: &SiteCacheTierPatch{Enabled: boolPtr(true), TTL: strPtr("5m")}}, true)
	// a policy deleted is forgotten
	s.Remove("c.com")
	refuse(SiteCachePatch{Host: "c.com", Micro: on}, "start one")
}

// A preset turns a tier on too: not over a stored policy that this build cannot read.
func TestSiteCachePresetKeepsAnUnreadablePolicy(t *testing.T) {
	path := writeSiteCacheStoreFile(t, `[{"host":"a.com","generation":1758585600008,"static":{"enabled":true,"recipe":"of_a_newer_build"},"micro":{"enabled":false}}]`)
	s := newSiteCacheStore(path)
	if len(s.frozen) != 1 {
		t.Fatalf("frozen rows: %d, want 1", len(s.frozen))
	}
	if _, err := s.Apply(SiteCachePatch{Host: "a.com", Preset: "normal"}, false); err == nil || len(s.frozen) != 1 {
		t.Fatalf("a preset replaced it: err=%v frozen=%d", err, len(s.frozen))
	}
}

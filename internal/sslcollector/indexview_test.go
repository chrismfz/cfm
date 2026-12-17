package sslcollector

import "testing"

// IndexView.Lookup answers as the daemon's own getEntryLocked (and the edge's
// set_cert): exact first, then the longest wildcard suffix, never the apex.
func TestIndexViewLookupMatchesCollector(t *testing.T) {
	ea, ew, ew2 := &Entry{Fingerprint: "a"}, &Entry{Fingerprint: "w"}, &Entry{Fingerprint: "w2"}
	c := &Collector{
		exact:      map[string]*Entry{"a.example.gr": ea},
		wildSuffix: map[string]*Entry{"example.gr": ew, "b.example.gr": ew2},
	}
	v := IndexView{Exact: map[string]IndexEntry{}, Wild: map[string]IndexEntry{}}
	for h, e := range c.exact {
		v.Exact[h] = indexEntry(e)
	}
	for s, e := range c.wildSuffix {
		v.Wild[s] = indexEntry(e)
	}
	for _, h := range []string{"a.example.gr", "x.example.gr", "x.b.example.gr", "y.x.b.example.gr",
		"example.gr", "gr", "b.example.gr", "other.gr", "x.other.gr"} {
		want, wok := c.getEntryLocked(h)
		got, gok := v.Lookup(h)
		if wok != gok || (wok && want.Fingerprint != got.Fingerprint) {
			t.Errorf("%s: view %v/%q, collector %v/%v", h, gok, got.Fingerprint, wok, want)
		}
	}
}

// IndexView on a real collector: a copy, its version is Stats', Since moves
// only when the version does, and an empty index is ok.
func TestCollectorIndexView(t *testing.T) {
	if _, ok := (&Collector{}).IndexView(); ok {
		t.Fatal("a collector that never scanned has no index yet: not ok")
	}
	c := &Collector{exact: map[string]*Entry{}, wildSuffix: map[string]*Entry{}}
	if v, ok := c.IndexView(); !ok || len(v.Exact) != 0 {
		t.Fatalf("empty index: %+v %v", v, ok)
	}
	e := &Entry{Fingerprint: "a"}
	c.mu.Lock()
	c.exact, c.wildSuffix = map[string]*Entry{"a.gr": e}, map[string]*Entry{"w.gr": e}
	c.mu.Unlock()
	c.forgetStats() // after mu, as scan.go: Stats takes statsMu, then mu
	v1, ok := c.IndexView()
	if !ok || v1.Version != c.Stats().Version || v1.Exact["a.gr"].Fingerprint != "a" || v1.Wild["w.gr"].Fingerprint != "a" {
		t.Fatalf("view %+v", v1)
	}
	v1.Exact["b.gr"] = IndexEntry{}
	if _, again := c.exact["b.gr"]; again {
		t.Fatal("the view is not a copy")
	}
	// The same content in new maps (a rescan): same version, same Since.
	c.mu.Lock()
	c.exact, c.wildSuffix = map[string]*Entry{"a.gr": e}, map[string]*Entry{"w.gr": e}
	c.mu.Unlock()
	c.forgetStats() // after mu, as scan.go: Stats takes statsMu, then mu
	v2, _ := c.IndexView()
	if v2.Version != v1.Version || !v2.Since.Equal(v1.Since) {
		t.Fatalf("rescan moved the version: %s %v -> %s %v", v1.Version, v1.Since, v2.Version, v2.Since)
	}
	// Another name: a new version and a later Since.
	c.mu.Lock()
	c.exact = map[string]*Entry{"a.gr": e, "c.gr": e}
	c.mu.Unlock()
	c.forgetStats() // after mu, as scan.go: Stats takes statsMu, then mu
	v3, _ := c.IndexView()
	if v3.Version == v1.Version || v3.Since.Before(v1.Since) {
		t.Fatalf("new name: %s %v", v3.Version, v3.Since)
	}
}

// IndexView while scans swap the maps: every view is consistent (its version
// is the one its maps hash to), never a mix (run under -race).
func TestCollectorIndexViewDuringSwaps(t *testing.T) {
	e := &Entry{Fingerprint: "a"}
	c := &Collector{exact: map[string]*Entry{"ha.gr": e}, wildSuffix: map[string]*Entry{}}
	versions := map[int]string{}
	for n := 1; n <= 2; n++ {
		m := map[string]*Entry{}
		for i := 0; i < n; i++ {
			m["h"+string(rune('a'+i))+".gr"] = e
		}
		probe := &Collector{exact: m, wildSuffix: map[string]*Entry{}}
		versions[n] = probe.Stats().Version
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			m := map[string]*Entry{}
			for j := 0; j < 1+i%2; j++ {
				m["h"+string(rune('a'+j))+".gr"] = e
			}
			c.mu.Lock()
			c.exact, c.wildSuffix = m, map[string]*Entry{}
			c.mu.Unlock()
			c.forgetStats()
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		v, ok := c.IndexView()
		if !ok {
			continue
		}
		if want, known := versions[len(v.Exact)]; known && v.Version != want {
			t.Fatalf("view of %d names carries version %s, want %s", len(v.Exact), v.Version, want)
		}
	}
}

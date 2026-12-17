package sslcollector

import "time"

// IndexEntry is the part of an Entry that edge_health compares the edge's
// served certificate with.
type IndexEntry struct {
	Fingerprint string // sha256 of the leaf, hex (as the edge's dump carries it)
	NotBefore   time.Time
	NotAfter    time.Time
	CertMTime   time.Time
	SelfSigned  bool
}

// IndexView is one consistent view of the index: its version, when that
// version was first reported (Stats), and the exact names and wildcard
// suffixes with their entries. Both maps are fresh copies.
type IndexView struct {
	Version string
	Since   time.Time
	Exact   map[string]IndexEntry
	Wild    map[string]IndexEntry // suffix ("example.com") for "*.example.com"
}

// IndexView returns the index with the version it hashes to. A scan that
// replaces the maps between the two reads is retried; ok is false only when
// the index kept moving (three tries). An empty index is ok, with no names.
func (c *Collector) IndexView() (IndexView, bool) {
	for try := 0; try < 3; try++ {
		c.mu.RLock()
		exact, wild := c.exact, c.wildSuffix
		c.mu.RUnlock()
		if exact == nil && wild == nil {
			return IndexView{Exact: map[string]IndexEntry{}, Wild: map[string]IndexEntry{}}, true // no scan yet
		}
		st := c.Stats()
		c.statsMu.Lock()
		same := c.statsCache.fresh(exact, wild)
		since := c.verSince
		c.statsMu.Unlock()
		if !same {
			continue
		}
		v := IndexView{Version: st.Version, Since: since,
			Exact: make(map[string]IndexEntry, len(exact)), Wild: make(map[string]IndexEntry, len(wild))}
		for h, e := range exact {
			v.Exact[h] = indexEntry(e)
		}
		for s, e := range wild {
			v.Wild[s] = indexEntry(e)
		}
		return v, true
	}
	return IndexView{}, false
}

func indexEntry(e *Entry) IndexEntry {
	return IndexEntry{Fingerprint: e.Fingerprint, NotBefore: e.NotBefore, NotAfter: e.NotAfter,
		CertMTime: e.CertMTime, SelfSigned: e.SelfSigned}
}

// Lookup answers host from the view as the edge's set_cert does (and
// getEntryLocked): the exact name, then the longest wildcard suffix that
// leaves at least one label in front of it and still holds a dot.
func (v IndexView) Lookup(host string) (IndexEntry, bool) {
	if e, ok := v.Exact[host]; ok {
		return e, true
	}
	for i := 0; i < len(host); i++ {
		if host[i] != '.' {
			continue
		}
		suf := host[i+1:]
		if e, ok := v.Wild[suf]; ok && containsDot(suf) && i > 0 {
			return e, true // the first dot from the left gives the longest suffix
		}
	}
	return IndexEntry{}, false
}

func containsDot(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			return true
		}
	}
	return false
}

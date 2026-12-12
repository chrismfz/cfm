package webdetector

import (
	"sort"
	"strings"
)

// The 24 h windows of the form_abuse ledger in its snapshot (2026-12-10).
//
// Before this, a restart started every endpoint's windows empty: the hourly
// counts, the clients / networks / ASNs and a vhost's readers. After each
// deploy an endpoint read posts24h=0 and stayed under the 10-a-day floor for
// up to a day (b2bnodo: 114 at 16:31, 10 at 17:44 after the 16:34 deploy),
// so the signal went blind on every node at every deploy. The snapshot now
// carries them, sparse (only the hours inside the last 24 h that counted
// something), and a load keeps only what is still inside the window at the
// load's own clock. The minute ring (posts10m) and the document-GET memory
// are not saved: ten minutes, gone by the time a restart is over.
//
// A client member keeps its last address and ASN (the form_abuse_client row
// names a real address): the file is root's, 0600, like the other state files
// under /var/lib/cfm that hold addresses.

// formSnapHour is one counted hour of an endpoint's ring.
type formSnapHour struct {
	H int64                    `json:"h"` // unix/3600
	C [fcN]uint32              `json:"c"`
	D [2][formDelayBins]uint16 `json:"d"`
}

// formSnapMember is one client, network or ASN of an endpoint: its counted
// hours and its day pair.
type formSnapMember struct {
	K    string     `json:"k"`
	N    [][3]int64 `json:"n,omitempty"` // [hour, posts, second]
	Last int64      `json:"last"`
	DD   int64      `json:"dd,omitempty"`
	DC   [2]uint16  `json:"dc"`
	DP   [2]uint16  `json:"dp"`
	IP   string     `json:"ip,omitempty"`
	ASN  uint32     `json:"asn,omitempty"`
}

// formSnapWin is an endpoint's windows.
type formSnapWin struct {
	Hours   []formSnapHour   `json:"hours,omitempty"`
	Clients []formSnapMember `json:"clients,omitempty"`
	Nets    []formSnapMember `json:"nets,omitempty"`
	ASNs    []formSnapMember `json:"asns,omitempty"`
}

// formSnapReaders is a tracked vhost's readers (today and yesterday).
type formSnapReaders struct {
	Host     string            `json:"host"`
	Day      int64             `json:"day"`
	Cur      map[string]uint32 `json:"cur,omitempty"`
	Prev     map[string]uint32 `json:"prev,omitempty"`
	CurOther uint32            `json:"cur_other,omitempty"`
	PrevOt   uint32            `json:"prev_other,omitempty"`
	CurTot   uint32            `json:"cur_tot,omitempty"`
	PrevTot  uint32            `json:"prev_tot,omitempty"`
}

// snapWindowsLocked is ep's windows as of hour h (nil when nothing counted).
func (ep *formEP) snapWindowsLocked(h int64) *formSnapWin {
	w := &formSnapWin{}
	for i := int64(0); i < 24; i++ {
		if !ep.hr.valid(i, h) {
			continue
		}
		hr := ep.hr.at - i
		s := hr % 24
		if s < 0 {
			continue
		}
		if ep.hr.c[s] == ([fcN]uint32{}) {
			continue
		}
		w.Hours = append(w.Hours, formSnapHour{H: hr, C: ep.hr.c[s], D: ep.hr.d[s]})
	}
	w.Clients = snapSet(ep.clients, h)
	w.Nets = snapSet(ep.nets, h)
	w.ASNs = snapSet(ep.asns, h)
	if len(w.Hours) == 0 && len(w.Clients) == 0 && len(w.Nets) == 0 && len(w.ASNs) == 0 {
		return nil
	}
	return w
}

func snapSet(s formSet, h int64) []formSnapMember {
	var out []formSnapMember
	for k, m := range s {
		sm := formSnapMember{K: k, Last: m.last, DD: m.d.day, DC: m.d.cur, DP: m.d.prev}
		for i := int64(0); i < 24; i++ {
			hr := m.at - i
			if hr <= h-24 || hr > h {
				continue
			}
			v := m.n[hr%24]
			if v[0] == 0 && v[1] == 0 {
				continue
			}
			sm.N = append(sm.N, [3]int64{hr, int64(v[0]), int64(v[1])})
		}
		if m.cm != nil {
			sm.IP, sm.ASN = m.cm.ip, m.cm.asn
		}
		if len(sm.N) == 0 && sm.DC == ([2]uint16{}) && sm.DP == ([2]uint16{}) {
			continue
		}
		out = append(out, sm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].K < out[j].K })
	return out
}

// restoreWindows puts saved windows back on a loaded endpoint, keeping only
// the hours inside the 24 h ending at hour h and counts no window could hold.
// A malformed entry is skipped, never trusted.
func (ep *formEP) restoreWindows(w *formSnapWin, h, day int64) {
	if w == nil {
		return
	}
	for _, x := range w.Hours {
		if x.H <= h-24 || x.H > h {
			continue
		}
		bad := false
		for k := 0; k < fcN; k++ {
			if x.C[k] > formSnapMaxCount {
				bad = true
			}
		}
		// a class count past the POSTs, a fast count past the timed ones or
		// a seq count past its base is no ring this ledger wrote
		for k := fcOK; k < fcN; k++ {
			if x.C[k] > x.C[fcPosts] {
				bad = true
			}
		}
		if x.C[fcFast] > x.C[fcTimed] || x.C[fcSeq] > x.C[fcSeqKnown] {
			bad = true
		}
		if bad {
			continue
		}
		if x.H > ep.hr.at {
			ep.hr.slot(x.H) // advances at, zeroing the hours in between
		}
		s := x.H % 24
		ep.hr.c[s], ep.hr.d[s] = x.C, x.D
	}
	restoreSet(ep.clients, w.Clients, h, day, formSetCap, true)
	restoreSet(ep.nets, w.Nets, h, day, formNetSetCap, false)
	restoreSet(ep.asns, w.ASNs, h, day, formNetSetCap, false)
}

func restoreSet(s formSet, in []formSnapMember, h, day int64, max int, client bool) {
	for _, sm := range in {
		if len(s) >= max {
			return
		}
		if sm.K == "" || len(sm.K) > 64 || s[sm.K] != nil {
			continue
		}
		m := &formMember{last: sm.Last}
		for _, n := range sm.N {
			hr, a, b := n[0], n[1], n[2]
			if hr <= h-24 || hr > h || a < 0 || b < 0 || a > 0xffff || b > 0xffff || b > a {
				continue
			}
			if hr > m.at {
				m.at = hr
			}
		}
		for _, n := range sm.N {
			hr, a, b := n[0], n[1], n[2]
			if hr <= h-24 || hr > h || hr <= m.at-24 || a < 0 || b < 0 || a > 0xffff || b > 0xffff || b > a {
				continue
			}
			m.n[hr%24] = [2]uint16{uint16(a), uint16(b)}
		}
		if (sm.DD == day || sm.DD == day-1) && sm.DC[1] <= sm.DC[0] && sm.DP[1] <= sm.DP[0] {
			m.d = formDayPair{day: sm.DD, cur: sm.DC, prev: sm.DP}
		}
		if a, _ := m.sum(h); a == 0 {
			if c, _ := m.d.of(day); c == 0 {
				if p, _ := m.d.of(day - 1); p == 0 {
					continue
				}
			}
		}
		if client && sm.IP != "" && len(sm.IP) <= 45 && !strings.ContainsAny(sm.IP, " \t\n\"") {
			m.cm = &formClientMeta{ip: sm.IP, asn: sm.ASN}
		}
		if m.at == 0 {
			m.at = h
		}
		s[strings.Clone(sm.K)] = m
	}
}

// snapReadersLocked is every tracked vhost's readers.
func (l *formLedger) snapReadersLocked() []formSnapReaders {
	var out []formSnapReaders
	for host, r := range l.readers {
		if r == nil || l.perHost[host] <= 0 || r.curTot+r.prevTot == 0 {
			continue
		}
		out = append(out, formSnapReaders{Host: host, Day: r.day,
			Cur: copyReaderMap(r.cur), Prev: copyReaderMap(r.prev),
			CurOther: r.curOther, PrevOt: r.prevOt, CurTot: r.curTot, PrevTot: r.prevTot})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

func copyReaderMap(m map[string]uint32) map[string]uint32 {
	if len(m) == 0 {
		return nil
	}
	c := make(map[string]uint32, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// restoreReadersLocked puts a vhost's readers back when its day is today or
// yesterday (rolled to today), its maps within the cap, and its totals at
// least the sum of its networks.
func (l *formLedger) restoreReadersLocked(in []formSnapReaders, day int64) {
	for _, s := range in {
		host := normalizeHost(s.Host)
		if host == "" || l.perHost[host] <= 0 || l.readers[host] != nil {
			continue
		}
		if s.Day != day && s.Day != day-1 {
			continue
		}
		if len(s.Cur) > formReaderNetsPerHost || len(s.Prev) > formReaderNetsPerHost {
			continue
		}
		if s.CurTot > formSnapMaxCount || s.PrevTot > formSnapMaxCount {
			continue
		}
		if sumReaders(s.Cur)+uint64(s.CurOther) > uint64(s.CurTot) || sumReaders(s.Prev)+uint64(s.PrevOt) > uint64(s.PrevTot) {
			continue
		}
		r := &formReaders{day: s.Day, cur: copyReaderMap(s.Cur), prev: copyReaderMap(s.Prev),
			curOther: s.CurOther, prevOt: s.PrevOt, curTot: s.CurTot, prevTot: s.PrevTot}
		if r.cur == nil {
			r.cur = map[string]uint32{}
		}
		if r.prev == nil {
			r.prev = map[string]uint32{}
		}
		r.roll(day)
		l.readers[host] = r
	}
}

func sumReaders(m map[string]uint32) uint64 {
	var n uint64
	for _, v := range m {
		n += uint64(v)
	}
	return n
}

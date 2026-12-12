package webdetector

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/ipkey"
)

// vol_z and ref_ext (P6 step 2, decided 2026-12-12, SHADOW, scored by
// nothing; docs/challenge-arming.md §6.2, §6.5): two readings on the
// vhost_features and auto_on_ctx lines. The 12-12 replay measured them on a
// week of the fleet's edge logs: vol_z AUC 0.87 (farm against people's arms;
// 0.91-0.94 on vhosts under 20 clients per 5 minutes, 0.79 above), ref_ext
// 0.96. Unarmed windows still cross vol_z >= 5 four to six times per
// vhost-day, so neither arms, lifts or exempts: an annotation and a candidate
// gate, read first.
//
//	vol_z=<z>|-  vol_n=<n>  vol_med=<m>|-  vol_days=<d>
//	ref_ext=<pct>/<entries>|-
//
//   - vol_n: the distinct browser clients (ipkey.Client: an IPv6 client is
//     its /64) that sent the vhost a page in the last closed 5-minute bin.
//     A page is any request but a static asset (isStaticAssetPath); a
//     self-declared bot or library UA (volUAExcluded) is not a client. The
//     edge's own pages (the challenge page, the verify) count: a challenged
//     farm's clients are a crowd too (as in the replay).
//   - vol_med / vol_z: the same time of day on up to volLookbackDays earlier
//     days, the 12 bins from 30 minutes before it to 25 after (the
//     replay's window): their median
//     and MAD (x 1.4826); a day counts with at least volMinDayPts readable
//     bins, and vol_z needs volMinDays days ("-" before). z = (n - median) /
//     max(MAD, 2, sqrt(median)), the replay's floor. A bin is readable when
//     the daemon was ingesting then (cov) and it is not excluded: a bin in
//     which the vhost was challenged (any vhost challenge, read once a
//     minute), the volArmPad bins before an arm began and after it ended,
//     and a bin in which 30 % or more of 5+ clients were sent the challenge.
//     The baseline is the vhost's quiet traffic only.
//   - ref_ext: of the bin's entering clients (the first page a client sent
//     in the bin carried no Referer or one from another site), the share
//     that arrived from a search engine or a social site (volExtRefHost) or
//     with a click id in the query (volClickIDs). The replay counted the
//     clients NEW to the vhost (none seen in the edge logs before); the
//     daemon keeps no client history, and a client's first page in a bin
//     without a same-site Referer stands in for an arrival. The Referer and
//     the query are the client's word: an annotation, never an exemption
//     (docs/challenge-arming.md §7).
//
// Bins follow the log's time (rec.TS), and close against the latest bin a
// request was booked in, never against the wall clock ahead of a lagging
// log; a record older than its host's open bin is not counted. The bin the
// process started in, and the first after the log fell silent, are partial
// and never read (nor saved as covered); nothing booked for 10 minutes, or a
// log ahead of the wall clock (it stepped back), reads unknown. A line the
// edge lost in transit is not seen: under such a loss a bin reads low.
//
// A Host header is the client's to write, so a host enters the store only
// once volAdmitClients distinct clients got a page it served (2xx / 3xx)
// within one to two hours, and a client opens at most volPendingPerClient
// such names an hour: a spray is bounded, not stopped (an origin's default
// vhost answers a made-up name too, and many client keys can still admit
// names; what the table then refuses reads "-", unknown). Its baseline
// starts then. A full table drops the host idle longest, if idle a day. A
// record from beyond the wall clock (a clock step) is dropped.
//
// Only exact hosts: www.X and X are counted apart (P5a), each its own ring.
// The store is package state (an Engine rebuild keeps it) and is saved to
// VhostVolumePath every VhostVolumeSaveEvery and on a stop signal
// (cmd/cfm), with the bins the daemon covered: a downtime reads as unknown,
// never as a quiet vhost (CLAUDE.md §6). Memory: one 8-day ring of uint16 a
// host (4.5 KiB), at most volMaxHosts hosts, and the open bins' clients (at
// most volMaxClientsPerBin a host, volMaxOpenClients in all; past a cap a
// client is not counted, so vol_n saturates there). Collected only with
// ABUSE_SHADOW.

const (
	volBin              = 5 * time.Minute
	volBinsPerDay       = 288
	volRingDays         = 8
	volSlots            = volRingDays * volBinsPerDay
	volLookbackDays     = 7
	volHalfWin          = 6
	volMinDayPts        = 6
	volMinDays          = 2
	volArmPad           = 3
	volMaxClientsPerBin = 20000
	volMaxOpenClients   = 200000
	volMaxHosts         = 5000
	volAdmitClients     = 3
	volPendingBins      = 12
	volMaxPending       = 50000
	volPendingPerClient = 20
	volStaleBins        = 2
	volExcludedFlag     = 0x8000
	volCountMask        = 0x7fff
	volChalExcludeMin   = 5
	volArmRefresh       = time.Minute
)

// VhostVolumePath is the store's snapshot (a var so the tests point it at a
// temp dir; set by the webdetector TestMain).
var VhostVolumePath = "/var/lib/cfm/vhost_volume.json.gz"

// VhostVolumeSaveEvery is the periodic save (cmd/cfm).
const VhostVolumeSaveEvery = 5 * time.Minute

const vhostVolumeSnapVersion = 1

// Client flags in the open bin.
const (
	volFEntry = 1 << iota // its first page in the bin entered the site
	volFExt               // ... from search / social or with a click id
	volFChal              // it was sent the challenge in the bin
)

type volHost struct {
	ring  []uint16 // volSlots, indexed by absolute bin % volSlots
	first int64    // the first bin this ring holds (older slots are not this host's)
	last  int64    // the last closed bin written (0: none)
	cur   int64    // the open bin (0: none)

	clients map[string]uint8

	armed   bool  // a vhost challenge was on at the last refresh
	padTill int64 // close bins up to here as excluded (after an arm ended)
	seen    int64 // the last bin with a client

	// The last closed bin's ref_ext reading.
	lastBin     int64
	lastEntries int
	lastExt     int
}

// volPending is a host not yet admitted: its distinct clients so far (at
// most volAdmitClients) and the bin it was first seen in.
type volPending struct {
	clients map[string]volPendingClient
	since   int64
}

type volPendingClient struct {
	f   uint8
	bin int64
}

type vhostVolStore struct {
	mu      sync.Mutex
	hosts   map[string]*volHost
	pending map[string]*volPending
	cov     [volSlots]int64 // the absolute bin the daemon ingested in, per slot

	// hw is the latest bin a request was booked in (log time): bins close
	// against it, never against the wall clock ahead of the log.
	hw int64
	// startBin is the bin ingest last began or resumed in; partial marks
	// every such bin (per slot), never read and never saved as covered.
	startBin int64
	partial  [volSlots]int64
	// open counts the clients held in open bins, across hosts.
	open int
	// opened counts, per client, the pending hosts it opened since the
	// last prune (volPendingPerClient at most).
	opened map[string]int
	// evictTried is the last bin a full table failed to make room in: one
	// scan a bin.
	evictTried int64

	lastRefresh time.Time
	loaded      bool
}

var vhostVol = newVhostVolStore()

func newVhostVolStore() *vhostVolStore {
	return &vhostVolStore{hosts: make(map[string]*volHost), pending: make(map[string]*volPending), opened: make(map[string]int)}
}

// volAbs is t's absolute 5-minute bin (UTC): a day is volBinsPerDay bins,
// so "the same hour" a day earlier is 288 bins back; across a DST change the
// local day's curve moves by an hour against it, twice a year.
func volAbs(t time.Time) int64 {
	return t.Unix() / int64(volBin/time.Second)
}

// volUAExcluded is a self-declared bot, a library or a monitor: not a
// browser client (the replay's list; isBotUA plus what it misses).
func volUAExcluded(ua string) bool {
	if ua == "" || ua == "-" || isBotUA(ua) {
		return true
	}
	l := strings.ToLower(ua)
	for _, s := range volUATokens {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

var volUATokens = []string{
	"slurp", "scrapy", "preview", "externalhit", "externalagent", "fetcher",
	"monitor", "python", "go-http", "java/", "okhttp", "libwww", "httpclient",
	"axios", "node-fetch", "lighthouse", "pingdom", "uptime",
}

// volClickIDs are the ad / social click ids and campaign tags a link adds.
var volClickIDs = []string{
	"fbclid", "gclid", "gbraid", "wbraid", "dclid", "ttclid", "msclkid",
	"twclid", "li_fat_id", "igshid", "yclid", "utm_source", "utm_medium", "srsltid",
}

// volHasClickID reports a click id as a query key, plain or URL-encoded
// inside another parameter (a challenged request's next=).
func volHasClickID(uri string) bool {
	q := ""
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		q = strings.ToLower(uri[i+1:])
	}
	if q == "" {
		return false
	}
	for _, k := range volClickIDs {
		if strings.HasPrefix(q, k+"=") || strings.Contains(q, "&"+k+"=") ||
			strings.Contains(q, "%3f"+k+"%3d") || strings.Contains(q, "%26"+k+"%3d") {
			return true
		}
	}
	return false
}

// volExtExact / volExtAnyTLD: search engines and social sites, by registrable
// name. An entry of volExtAnyTLD matches under any one- or two-label suffix
// of short labels (google.gr, google.com.gr, yahoo.co.uk).
var volExtExact = []string{
	"bing.com", "duckduckgo.com", "ecosia.org", "baidu.com", "search.brave.com",
	"qwant.com", "startpage.com", "msn.com", "facebook.com", "fb.com", "fb.me",
	"instagram.com", "tiktok.com", "t.co", "x.com", "twitter.com", "youtube.com",
	"youtu.be", "linkedin.com", "lnkd.in", "pin.it", "reddit.com", "threads.net",
	"snapchat.com",
}
var volExtAnyTLD = []string{"google", "yahoo", "yandex", "pinterest"}
var volExtApps = []string{"com.google", "com.facebook", "com.instagram", "com.zhiliaoapp", "com.twitter", "com.linkedin", "com.pinterest"}

// volExtRefHost reports a Referer from a search engine or a social site.
func volExtRefHost(ref string) bool {
	if ref == "" || ref == "-" {
		return false
	}
	l := strings.ToLower(ref)
	if strings.HasPrefix(l, "android-app://") {
		r := l[len("android-app://"):]
		for _, a := range volExtApps {
			if r == a || strings.HasPrefix(r, a+".") || strings.HasPrefix(r, a+"/") {
				return true
			}
		}
		return false
	}
	i := strings.Index(l, "://")
	if i < 0 || (l[:i] != "http" && l[:i] != "https") {
		return false
	}
	h := l[i+3:]
	if j := strings.IndexAny(h, "/?#"); j >= 0 {
		h = h[:j]
	}
	if j := strings.LastIndexByte(h, '@'); j >= 0 {
		h = h[j+1:]
	}
	h = normalizeHost(h)
	if h == "" {
		return false
	}
	for _, d := range volExtExact {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	labels := strings.Split(h, ".")
	for k, lab := range labels {
		rest := labels[k+1:]
		if len(rest) < 1 || len(rest) > 2 {
			continue
		}
		short := true
		for _, r := range rest {
			if len(r) == 0 || len(r) > 3 {
				short = false
			}
		}
		if !short {
			continue
		}
		for _, n := range volExtAnyTLD {
			if lab == n {
				return true
			}
		}
	}
	return false
}

// readable reports whether bin x counts at all: the daemon was ingesting
// through the whole of it (not the partial bin it started in).
func (s *vhostVolStore) readable(x int64) bool {
	return x > 0 && s.cov[x%volSlots] == x && s.partial[x%volSlots] != x
}

// observe books one request (ingest, every request; own lock).
//
// A host enters the store once volAdmitClients distinct clients have sent it
// pages within volPendingBins (a Host header is the client's to write: a
// scanner spraying names would otherwise fill the table); its baseline starts
// then. A record older than the host's open bin (out of order, or a bin
// already closed against a later record) is not counted.
func (s *vhostVolStore) observe(rec LogRec, host string, at time.Time) {
	if host == "" {
		return
	}
	p := rec.URI
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	page := !isStaticAssetPath(p) && !volUAExcluded(rec.UA)
	var ck string
	if page {
		ck = ipkey.Client(rec.IP)
		page = ck != ""
	}
	b := volAbs(at)
	// A record from beyond the wall clock (a clock step) would freeze the
	// host's bins until the clock caught up: dropped.
	if b > volAbs(time.Now())+1 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The first bin of this process, and the first after the log fell
	// silent (an ingest stall, the shadow switched back on), is partial.
	if s.startBin == 0 || (s.hw > 0 && b-s.hw > volStaleBins) {
		s.startBin = b
		s.partial[b%volSlots] = b
	}
	if b > s.hw {
		if s.hw > 0 && b/volPendingBins != s.hw/volPendingBins {
			s.prunePendingLocked(b)
		}
		s.hw = b
	}
	if s.cov[b%volSlots] < b {
		s.cov[b%volSlots] = b
	}
	// A bypass client (a crawler range, QUIC.cloud: one address for many
	// visitors behind it) is not a client of the vhost.
	if !page || rec.Bypass {
		return
	}
	f := uint8(0)
	if rec.Ref == "" || rec.Ref == "-" || !refSameSite(rec.Ref, host) {
		f |= volFEntry
		if volExtRefHost(rec.Ref) || volHasClickID(rec.URI) {
			f |= volFExt
		}
	}
	if strings.HasPrefix(rec.UpstreamName, "cfm_challenge") {
		f |= volFChal
	}
	h := s.hosts[host]
	if h == nil {
		// Only a page served (2xx / 3xx) counts towards admission: a name
		// the origin refuses never enters.
		if rec.Status < 200 || rec.Status >= 400 {
			return
		}
		h = s.admitLocked(host, ck, f, b)
		if h == nil {
			return
		}
	}
	if (h.cur != 0 && b < h.cur) || (h.cur == 0 && b <= h.last) {
		return
	}
	s.advanceLocked(h, b)
	if h.cur == 0 {
		h.cur = b
	}
	s.bookLocked(h, ck, f)
	h.seen = b
}

// bookLocked adds a client to the host's open bin: the first page decides
// the entry flags; a challenge on any of its requests marks it.
func (s *vhostVolStore) bookLocked(h *volHost, ck string, f uint8) {
	if h.clients == nil {
		h.clients = make(map[string]uint8)
	}
	old, ok := h.clients[ck]
	if !ok {
		if len(h.clients) >= volMaxClientsPerBin || s.open >= volMaxOpenClients {
			return
		}
		s.open++
		h.clients[ck] = f
		return
	}
	h.clients[ck] = old | (f & volFChal)
}

// admitLocked books a client of a host the store does not hold yet, and
// admits the host on its volAdmitClients-th distinct client. A full table
// makes room by dropping the host seen longest ago, if it was idle a day.
func (s *vhostVolStore) admitLocked(host, ck string, f uint8, b int64) *volHost {
	pd := s.pending[host]
	if pd == nil {
		// One client opens at most volPendingPerClient names an hour, so a
		// few addresses cannot fill the map (many can: bounded, not stopped).
		if len(s.pending) >= volMaxPending || s.opened[ck] >= volPendingPerClient {
			return nil
		}
		s.opened[ck]++
		pd = &volPending{clients: make(map[string]volPendingClient, volAdmitClients), since: b}
		s.pending[host] = pd
	}
	if old, ok := pd.clients[ck]; ok {
		old.f |= f & volFChal
		if old.bin != b {
			old = volPendingClient{f: f, bin: b}
		}
		pd.clients[ck] = old
		if len(pd.clients) < volAdmitClients {
			return nil
		}
	} else if len(pd.clients) < volAdmitClients {
		pd.clients[ck] = volPendingClient{f: f, bin: b}
	}
	if len(pd.clients) < volAdmitClients {
		return nil
	}
	if len(s.hosts) >= volMaxHosts {
		if s.evictTried == b || !s.evictLocked(b) {
			s.evictTried = b
			return nil
		}
	}
	delete(s.pending, host)
	h := &volHost{ring: make([]uint16, volSlots), first: b, cur: b, seen: b}
	// The pending clients seen in this bin count in it; earlier ones were
	// in bins before the host's ring began.
	for c, pc := range pd.clients {
		if c != ck && pc.bin == b {
			s.bookLocked(h, c, pc.f)
		}
	}
	s.hosts[host] = h
	// The caller books ck (b is h.cur, so nothing closes).
	return h
}

// evictLocked drops the host seen longest ago, if no client came for a day.
func (s *vhostVolStore) evictLocked(b int64) bool {
	var oldest string
	var at int64
	for host, h := range s.hosts {
		if oldest == "" || h.seen < at {
			oldest, at = host, h.seen
		}
	}
	if oldest == "" || b-at < volBinsPerDay {
		return false
	}
	s.dropLocked(oldest)
	return true
}

func (s *vhostVolStore) dropLocked(host string) {
	if h := s.hosts[host]; h != nil {
		s.open -= len(h.clients)
		delete(s.hosts, host)
	}
}

// prunePendingLocked drops the pending hosts not admitted within
// volPendingBins.
func (s *vhostVolStore) prunePendingLocked(b int64) {
	s.opened = make(map[string]int)
	for host, pd := range s.pending {
		if b-pd.since >= volPendingBins {
			delete(s.pending, host)
		}
	}
}

// closeBin is the bin readings close up to: the log's latest bin, never
// the wall clock's when the log lags; (0, false) when nothing was booked for
// volStaleBins (the node is not ingesting: unknown).
func (s *vhostVolStore) closeBin(now time.Time) (int64, bool) {
	b := volAbs(now)
	// Silent for volStaleBins, or ahead of the wall clock (it stepped back):
	// unknown.
	if s.hw == 0 || b-s.hw > volStaleBins || s.hw > b+1 {
		return 0, false
	}
	if s.hw < b {
		b = s.hw
	}
	return b, true
}

// advanceLocked closes the host's open bin when b is past it and writes
// the bins between as zero (no client); a bin the daemon did not cover reads
// as unknown anyway (cov).
func (s *vhostVolStore) advanceLocked(h *volHost, b int64) {
	if h.cur == 0 {
		// Restored from a snapshot: the bins after the last saved one held
		// no client while the daemon was up; zero them so a slot never shows
		// a value from a ring's span ago.
		if h.last > 0 && b > h.last+1 {
			from := h.last + 1
			if b-from > volSlots {
				from = b - volSlots
			}
			for x := from; x < b; x++ {
				h.write(x, 0, h.armed || x <= h.padTill)
			}
		}
		return
	}
	if b <= h.cur {
		return
	}
	n := len(h.clients)
	chal, entries, ext := 0, 0, 0
	for _, f := range h.clients {
		if f&volFChal != 0 {
			chal++
		}
		if f&volFEntry != 0 {
			entries++
			if f&volFExt != 0 {
				ext++
			}
		}
	}
	ex := h.armed || h.cur <= h.padTill || (n >= volChalExcludeMin && chal*10 >= 3*n)
	h.write(h.cur, n, ex)
	h.lastBin, h.lastEntries, h.lastExt = h.cur, entries, ext
	gap := b - h.cur - 1
	if gap > volSlots {
		gap = volSlots
	}
	for x := b - gap; x < b; x++ {
		h.write(x, 0, h.armed || x <= h.padTill)
	}
	h.cur = b
	s.open -= len(h.clients)
	h.clients = nil
}

func (h *volHost) write(x int64, n int, ex bool) {
	if n > volCountMask {
		n = volCountMask
	}
	v := uint16(n)
	if ex {
		v |= volExcludedFlag
	}
	h.ring[x%volSlots] = v
	if x > h.last {
		h.last = x
	}
}

// volReading is one host's readings at a time.
type volReading struct {
	n       int
	med     float64
	z       float64
	days    int
	haveZ   bool
	entries int
	ext     int
	haveRef bool
}

// read takes the host's last closed bin (the bin before closeBin's) and its
// baseline.
func (s *vhostVolStore) read(host string, now time.Time) (volReading, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[host]
	if h == nil {
		return volReading{}, false
	}
	b, ok := s.closeBin(now)
	if !ok {
		return volReading{}, false
	}
	s.advanceLocked(h, b)
	t := b - 1
	if t < h.first || t > h.last || !s.readable(t) {
		return volReading{}, false
	}
	var r volReading
	r.n = int(h.ring[t%volSlots] & volCountMask)
	if h.lastBin == t && h.lastEntries > 0 {
		r.entries, r.ext, r.haveRef = h.lastEntries, h.lastExt, true
	}
	var pts []float64
	for d := int64(1); d <= volLookbackDays; d++ {
		c := t - d*volBinsPerDay
		got := 0
		var dayPts []float64
		// The replay's 12 bins: 30 minutes before the same time to 25 after.
		for x := c - volHalfWin; x < c+volHalfWin; x++ {
			if x < h.first || x > h.last || !s.readable(x) {
				continue
			}
			v := h.ring[x%volSlots]
			if v&volExcludedFlag != 0 {
				continue
			}
			dayPts = append(dayPts, float64(v&volCountMask))
			got++
		}
		if got >= volMinDayPts {
			r.days++
			pts = append(pts, dayPts...)
		}
	}
	if r.days >= volMinDays {
		m := volMedian(pts)
		dev := make([]float64, len(pts))
		for i, p := range pts {
			dev[i] = math.Abs(p - m)
		}
		mad := volMedian(dev) * 1.4826
		den := math.Max(mad, math.Max(2, math.Sqrt(m)))
		r.med, r.z, r.haveZ = m, (float64(r.n)-m)/den, true
	}
	return r, true
}

func volMedian(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

// fields renders the readings for a line: " vol_z= vol_n= vol_med= vol_days=
// ref_ext=", all "-" when the host has no readable last bin.
func (s *vhostVolStore) fields(host string, now time.Time) string {
	r, ok := s.read(host, now)
	if !ok {
		return " vol_z=- vol_n=- vol_med=- vol_days=0 ref_ext=-"
	}
	z, med := "-", "-"
	if r.haveZ {
		z = strconv.FormatFloat(r.z, 'f', 1, 64)
		med = strconv.FormatFloat(r.med, 'f', 1, 64)
	}
	ref := "-"
	if r.haveRef {
		ref = strconv.Itoa(r.ext*100/r.entries) + "/" + strconv.Itoa(r.entries)
	}
	return " vol_z=" + z + " vol_n=" + strconv.Itoa(r.n) + " vol_med=" + med +
		" vol_days=" + strconv.Itoa(r.days) + " ref_ext=" + ref
}

// refresh reads, at most once a volArmRefresh, whether each host with a
// client in the last two bins (or armed at the last refresh) is under a
// vhost challenge (chal: the Engine's vhostChalState, read outside the
// store lock). An arm seen beginning excludes the last volArmPad+1 closed
// bins (the arm may have begun in the newest of them); one seen ending
// excludes the volArmPad bins after it. Hosts with no client for a ring's
// span are dropped.
func (s *vhostVolStore) refresh(now time.Time, chal func(host string) bool) {
	s.mu.Lock()
	if !s.lastRefresh.IsZero() && now.Sub(s.lastRefresh) < volArmRefresh {
		s.mu.Unlock()
		return
	}
	s.lastRefresh = now
	b, ok := s.closeBin(now)
	if !ok {
		s.mu.Unlock()
		return
	}
	var hosts []string
	for host, h := range s.hosts {
		if b-h.seen > volSlots {
			s.dropLocked(host)
			continue
		}
		if h.armed || b-h.seen <= 2 {
			hosts = append(hosts, host)
		}
	}
	s.mu.Unlock()
	state := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		state[host] = chal(host)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for host, on := range state {
		h := s.hosts[host]
		if h == nil {
			continue
		}
		s.advanceLocked(h, b)
		switch {
		case on && !h.armed:
			for x := h.last; x >= h.last-volArmPad && x >= h.first && x > 0; x-- {
				h.ring[x%volSlots] |= volExcludedFlag
			}
		case !on && h.armed:
			h.padTill = b + volArmPad
		}
		h.armed = on
	}
}

// ---- persistence ----

type volHostSnap struct {
	Host  string `json:"host"`
	First int64  `json:"first"`
	Last  int64  `json:"last"`
	Seen  int64  `json:"seen"`
	Ring  string `json:"ring"` // base64 of volSlots little-endian uint16
}

type vhostVolSnap struct {
	Version int           `json:"version"`
	Saved   time.Time     `json:"saved"`
	Cov     string        `json:"cov"` // base64 of volSlots little-endian int64
	Hosts   []volHostSnap `json:"hosts"`
}

type volHostCopy struct {
	host              string
	first, last, seen int64
	ring              []uint16
}

// snapshot copies the store under its lock and encodes outside it. The
// coverage of the bins not yet closed (the log's latest bin and after) is
// not saved: their counts are in the open bins, which are not saved either,
// so after a restart they read unknown, never as a covered zero.
func (s *vhostVolStore) snapshot(now time.Time) vhostVolSnap {
	s.mu.Lock()
	cov := s.cov
	part := s.partial
	hw := s.hw
	// Close every bin before the log's latest, so a bin saved as covered
	// is in its host's ring (an open bin's clients are not saved).
	if hw > 0 {
		for _, h := range s.hosts {
			s.advanceLocked(h, hw)
		}
	}
	hosts := make([]volHostCopy, 0, len(s.hosts))
	for host, h := range s.hosts {
		if h.last == 0 {
			continue
		}
		r := make([]uint16, volSlots)
		copy(r, h.ring)
		hosts = append(hosts, volHostCopy{host, h.first, h.last, h.seen, r})
	}
	s.mu.Unlock()
	cb := make([]byte, 8*volSlots)
	for i, v := range cov {
		if (hw > 0 && v >= hw) || part[i] == v {
			v = 0
		}
		binary.LittleEndian.PutUint64(cb[8*i:], uint64(v))
	}
	out := vhostVolSnap{Version: vhostVolumeSnapVersion, Saved: now, Cov: base64.StdEncoding.EncodeToString(cb)}
	rb := make([]byte, 2*volSlots)
	for _, h := range hosts {
		for i, v := range h.ring {
			binary.LittleEndian.PutUint16(rb[2*i:], v)
		}
		out.Hosts = append(out.Hosts, volHostSnap{Host: h.host, First: h.first, Last: h.last, Seen: h.seen, Ring: base64.StdEncoding.EncodeToString(rb)})
	}
	sort.Slice(out.Hosts, func(i, j int) bool { return out.Hosts[i].Host < out.Hosts[j].Host })
	return out
}

func (s *vhostVolStore) saveTo(path string, now time.Time) error {
	snap := s.snapshot(now)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(snap); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return writeFileAtomic(path, ".vhost_volume-*.json.gz", buf.Bytes())
}

// loadFrom restores a snapshot into an empty store. Values from beyond now
// (a clock that ran ahead and was set back) are dropped. A host's open bin
// was not saved: the bins up to the next request read as zero where the
// daemon was up, unknown where it was down.
func (s *vhostVolStore) loadFrom(r io.Reader, now time.Time) (int, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("vhost_volume snapshot: %w", err)
	}
	var snap vhostVolSnap
	if err := json.NewDecoder(io.LimitReader(zr, 256<<20)).Decode(&snap); err != nil {
		return 0, fmt.Errorf("vhost_volume snapshot: %w", err)
	}
	if snap.Version != vhostVolumeSnapVersion {
		return 0, fmt.Errorf("vhost_volume snapshot version %d, want %d", snap.Version, vhostVolumeSnapVersion)
	}
	cov, err := base64.StdEncoding.DecodeString(snap.Cov)
	if err != nil || len(cov) != 8*volSlots {
		return 0, fmt.Errorf("vhost_volume snapshot: bad coverage")
	}
	nowBin := volAbs(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.cov {
		v := int64(binary.LittleEndian.Uint64(cov[8*i:]))
		if v > s.cov[i] && v%volSlots == int64(i) && v < nowBin {
			s.cov[i] = v
		}
	}
	n := 0
	for _, hs := range snap.Hosts {
		if hs.Host == "" || len(s.hosts) >= volMaxHosts {
			continue
		}
		if _, dup := s.hosts[hs.Host]; dup {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(hs.Ring)
		if err != nil || len(raw) != 2*volSlots || hs.First <= 0 || hs.Last < hs.First || hs.Last >= nowBin || hs.Seen > nowBin {
			continue
		}
		h := &volHost{ring: make([]uint16, volSlots), first: hs.First, last: hs.Last, seen: hs.Seen}
		for i := range h.ring {
			h.ring[i] = binary.LittleEndian.Uint16(raw[2*i:])
		}
		// No open bin: the next request zeroes the bins since the last
		// saved one (advanceLocked) and opens its own.
		s.hosts[hs.Host] = h
		n++
	}
	return n, nil
}

// SaveVhostVolume writes the store to VhostVolumePath (temp file, fsync,
// rename). Before LoadVhostVolume has run it saves nothing.
func SaveVhostVolume() error {
	vhostVol.mu.Lock()
	loaded := vhostVol.loaded
	vhostVol.mu.Unlock()
	if !loaded {
		return nil
	}
	return vhostVol.saveTo(VhostVolumePath, time.Now())
}

// LoadVhostVolume restores the store at start; a missing file is an empty
// store. A file it cannot read is moved aside (<path>.bad) before the first
// save replaces it.
func LoadVhostVolume() (int, error) {
	defer func() {
		vhostVol.mu.Lock()
		vhostVol.loaded = true
		vhostVol.mu.Unlock()
	}()
	removeStaleTemps(VhostVolumePath, ".vhost_volume-*.json.gz")
	f, err := os.Open(VhostVolumePath)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := vhostVol.loadFrom(f, time.Now())
	_ = f.Close()
	if err != nil {
		if rerr := os.Rename(VhostVolumePath, VhostVolumePath+".bad"); rerr != nil {
			return 0, fmt.Errorf("%w (and moving it aside failed: %v)", err, rerr)
		}
		return 0, fmt.Errorf("%w (moved aside to %s.bad)", err, VhostVolumePath)
	}
	return n, nil
}

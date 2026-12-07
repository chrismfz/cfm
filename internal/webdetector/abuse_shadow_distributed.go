package webdetector

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// signal=distributed (2026-12-07, SHADOW, cfm.abuse_shadow.log): once per
// clock hour, one line per browser-UA client the traffic mix's distributed
// tell flags over the hour that just closed (distributedTell: 200+
// requests, 50+ addresses, under 3 requests each, under 10 % static / POST
// / XHR), the biggest pools first, at most distributedMaxLines a run. It
// decides nothing.
//
// Why: the tell is computed only on the live hour (MCP traffic_mix, the Web
// Traffic page), so its scheduled weekly read (due 2026-12-02) had nothing
// to read: the 2026-12-07 weekly read could only take a snapshot (virgo: a
// Mac Chrome 142 population, 330 addresses at 1 request each, 9 880 s of
// origin in the hour). This line keeps each hour's verdict so a week can be
// read.
//
// The window is the closed clock hour [until-1h, until) (SnapshotUntil), so
// consecutive hours neither overlap nor leave gaps. The ring keeps an hour's
// first bucket in full detail one bucket past the hour (bucketLocked), so a
// run within distributedLate of the boundary reads all of it; a run later
// than that (the first after a daemon start, a stalled tick) does not write
// the hour's populations, as part of its detail is gone. Every hour a run
// reaches ends with one signal=distributed_hour line, so a read tells a
// quiet hour from an unread one:
//
//	[abuse-shadow] signal=distributed_hour until=… req=R human_req=H flagged=N written=M skipped=-|late
//
// req counts every request the traffic mix holds for the hour and human_req
// the ones it labels human (browser UA, the automation class excluded): an hour the node did not see (the daemon down, a
// stalled tailer) reads req=0 or far below its neighbours, never as a quiet
// hour. flagged counts the populations the tell flagged, written the lines
// (at most distributedMaxLines); skipped=late an hour read 5 minutes or more
// after its end (req, human_req, flagged and written are then "-"). An hour
// with no distributed_hour line was not read (ABUSE_SHADOW off, the daemon
// down). A restart inside the first distributedLate minutes repeats the hour
// (keep the one with the larger req: the later read saw more of the
// hour); a clock that was 3 or more hours ahead and came back can
// repeat hours too. A fresh install's first hour covers only the minutes the
// node saw. A grep for population lines is "signal=distributed " (the
// trailing space leaves the summaries out).
//
// Fields (every value space-free: an abuse_shadow reader splits on spaces):
//
//	until                  the window's end, UTC (RFC 3339); it starts an hour earlier
//	ua                     the client (its User-Agent), query-escaped (url.QueryUnescape reads it back)
//	self_named             1 when the UA names a program inside its "(KHTML, like Gecko; …)" comment
//	                       (tmNamedInBrowserComment: a self-declared crawler, e.g. a product finder)
//	ips est_ips            the addresses kept (a sample past the per-bucket cap) and the pool they sample
//	req req_per_ip         the hour's requests and the sample's requests per address
//	evidence               the share of the hour's requests a person's browser sends (static, POST, XHR)
//	nets                   distinct /16 (IPv4) and /32 (IPv6) networks of the kept addresses
//	origin_s               the client's origin seconds over the hour
//	hosts                  the top vhosts by requests, host:requests, comma separated, "_other" last
//
// Log only; gated on ABUSE_SHADOW like the other shadow signals.
const (
	// distributedLate: a window read later than this after its end is not
	// written (one bucket: the next one compacts the hour's first).
	distributedLate     = tmBucketSec * time.Second
	distributedMaxLines = 20
	// distributedClientLimit is the snapshot's client limit: the tell is
	// computed on every client before the list is cut, but only the kept
	// rows are read, so it must be past any node's client count.
	distributedClientLimit = 100000
)

var (
	distributedMu       sync.Mutex
	distributedLastHour time.Time // the until of the last window written
)

func resetDistributedForTest() {
	distributedMu.Lock()
	distributedLastHour = time.Time{}
	distributedMu.Unlock()
}

// distributedLog writes a line (a variable so tests can read it).
var distributedLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

func (e *Engine) emitAbuseShadowDistributed(now time.Time) {
	if !e.cfg.AbuseShadow {
		return
	}
	until := now.Truncate(time.Hour)
	distributedMu.Lock()
	if distributedLastHour.Sub(until) > 2*time.Hour {
		distributedLastHour = time.Time{} // the clock was ahead and came back
	}
	if !until.After(distributedLastHour) {
		distributedMu.Unlock()
		return
	}
	distributedLastHour = until
	distributedMu.Unlock()
	head := "[abuse-shadow] signal=distributed_hour until=" + until.UTC().Format(time.RFC3339)
	if now.Sub(until) >= distributedLate {
		// Too late: the hour's first bucket has lost its detail.
		distributedLog(head + " req=- human_req=- flagged=- written=- skipped=late")
		return
	}

	m := trafficMix.SnapshotUntil(until, time.Hour, "", false, 0, distributedClientLimit, TrafficMixSortOrigin)
	var rows []TrafficMixClient
	for _, c := range m.Clients {
		if c.Distributed != nil {
			rows = append(rows, c)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Distributed.EstIPs != rows[j].Distributed.EstIPs {
			return rows[i].Distributed.EstIPs > rows[j].Distributed.EstIPs
		}
		return rows[i].Client < rows[j].Client
	})
	flagged := len(rows)
	if len(rows) > distributedMaxLines {
		rows = rows[:distributedMaxLines]
	}
	for _, c := range rows {
		distributedLog(distributedLine(until, c))
	}
	var human int64
	for _, c := range m.Classes {
		if c.Key == tmClassKeys[tmHuman] {
			human = c.Requests
		}
	}
	distributedLog(head + " req=" + strconv.FormatInt(m.Total.Requests, 10) + " human_req=" + strconv.FormatInt(human, 10) +
		" flagged=" + strconv.Itoa(flagged) + " written=" + strconv.Itoa(len(rows)) + " skipped=-")
}

func distributedLine(until time.Time, c TrafficMixClient) string {
	d := c.Distributed
	var hosts []string
	for _, h := range d.Hosts {
		if distributedHostOK(h.Host) {
			hosts = append(hosts, h.Host+":"+strconv.FormatInt(h.Requests, 10))
		}
	}
	hs := "-"
	if len(hosts) > 0 {
		hs = strings.Join(hosts, ",")
	}
	named := "0"
	if tmNamedInBrowserComment(c.Client) {
		named = "1"
	}
	return "[abuse-shadow] signal=distributed until=" + until.UTC().Format(time.RFC3339) +
		" ua=" + url.QueryEscape(c.Client) +
		" self_named=" + named +
		" ips=" + strconv.Itoa(d.IPs) +
		" est_ips=" + strconv.Itoa(d.EstIPs) +
		" req=" + strconv.FormatInt(d.Requests, 10) +
		" req_per_ip=" + strconv.FormatFloat(d.ReqPerIP, 'f', 2, 64) +
		" evidence=" + strconv.FormatFloat(d.EvidenceShare, 'f', 3, 64) +
		" nets=" + strconv.Itoa(d.Nets) +
		" origin_s=" + strconv.FormatFloat(c.OriginSec, 'f', 0, 64) +
		" hosts=" + hs
}

// distributedHostOK keeps a host out of hosts= when it carries a character
// that would forge a field or split the line (a separator, a quote, a
// control character).
func distributedHostOK(h string) bool {
	if h == "" {
		return false
	}
	for _, r := range h {
		if r <= ' ' || r == 0x7f || strings.ContainsRune("=,:\"", r) {
			return false
		}
	}
	return true
}

package webdetector

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// signal=distributed (2026-12-07, SHADOW, cfm.abuse_shadow.log): once an
// hour, one line per browser-UA client the traffic mix's distributed tell
// flags over the last hour (distributedTell: 50+ addresses, under 3 requests
// each, under 10 % static / POST / XHR), the biggest pools first, at most
// distributedMaxLines a run. It decides nothing.
//
// Why: the tell is computed only on the live hour (MCP traffic_mix, the Web
// Traffic page), so its scheduled weekly read (due 2026-12-02) had nothing
// to read: the 2026-12-07 weekly read could only take a snapshot (virgo: a
// Mac Chrome 142 population, 330 addresses at 1 request each, 9 880 s of
// origin in the hour). This line keeps the hour's verdict so a week can be
// read. Fields:
//
//	ua                     the client (its User-Agent), quoted; '"' and control characters are replaced
//	ips est_ips            the addresses kept (a sample past the per-bucket cap) and the pool they sample
//	req req_per_ip         the hour's requests and the sample's requests per address
//	evidence               the share of the hour's requests a person's browser sends (static, POST, XHR)
//	nets                   distinct /16 (IPv4) and /32 (IPv6) networks of the kept addresses
//	origin_s               the client's origin seconds over the hour
//	hosts                  the top vhosts by requests, host:requests, comma separated, "_other" last
//
// Log only; gated on ABUSE_SHADOW like the other shadow signals.
const (
	distributedInterval = time.Hour
	distributedMaxLines = 20
	// distributedClientLimit is the snapshot's client limit: the tell is
	// computed on every client before the list is cut, but only the kept
	// rows are read, so it must be past any node's client count.
	distributedClientLimit = 100000
)

var (
	distributedMu      sync.Mutex
	distributedLastRun time.Time
)

func resetDistributedForTest() {
	distributedMu.Lock()
	distributedLastRun = time.Time{}
	distributedMu.Unlock()
}

// distributedLog writes a line (a variable so tests can read it).
var distributedLog = func(line string) { logging.LogfABUSESHADOW("%s", line) }

func (e *Engine) emitAbuseShadowDistributed(now time.Time) {
	if !e.cfg.AbuseShadow {
		return
	}
	distributedMu.Lock()
	if !distributedLastRun.IsZero() && now.Sub(distributedLastRun) < distributedInterval {
		distributedMu.Unlock()
		return
	}
	distributedLastRun = now
	distributedMu.Unlock()

	m := trafficMix.Snapshot(now, time.Hour, "", false, 0, distributedClientLimit)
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
	if len(rows) > distributedMaxLines {
		rows = rows[:distributedMaxLines]
	}
	for _, c := range rows {
		distributedLog(distributedLine(c))
	}
}

func distributedLine(c TrafficMixClient) string {
	d := c.Distributed
	var hosts []string
	for _, h := range d.Hosts {
		// A Host with a separator would forge fields on a key=value line.
		if h.Host == "" || strings.ContainsAny(h.Host, " =,:\t\"") {
			continue
		}
		hosts = append(hosts, h.Host+":"+strconv.FormatInt(h.Requests, 10))
	}
	hs := "-"
	if len(hosts) > 0 {
		hs = strings.Join(hosts, ",")
	}
	return "[abuse-shadow] signal=distributed ua=\"" + distributedQuote(c.Client) + "\"" +
		" ips=" + strconv.Itoa(d.IPs) +
		" est_ips=" + strconv.Itoa(d.EstIPs) +
		" req=" + strconv.FormatInt(d.Requests, 10) +
		" req_per_ip=" + strconv.FormatFloat(d.ReqPerIP, 'f', 2, 64) +
		" evidence=" + strconv.FormatFloat(d.EvidenceShare, 'f', 3, 64) +
		" nets=" + strconv.Itoa(d.Nets) +
		" origin_s=" + strconv.FormatFloat(c.OriginSec, 'f', 0, 64) +
		" hosts=" + hs
}

// distributedQuote makes a User-Agent safe inside a quoted field: '"', '\'
// and control characters become '_', so the quote cannot be closed early
// and the line cannot be split.
func distributedQuote(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
}

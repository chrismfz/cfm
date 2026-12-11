// Package challengeasks reads the confirm step's asks back from the
// challenges log as JSON Lines (/var/log/cfm/cfm.challenges.json.log) and
// sums them: C4 (docs/challenge.md §14), "confirm stats in the MCP". It backs
// the read-only `challenge_asks` MCP tool, the reads the daily journal makes
// of the would_ask rule (which member and which rule asked, how many asks
// were clicked and by whom, what the C6 skip spared) and of the shadow
// members (what a member would have asked on the passes nothing asked).
//
// Same cost discipline as abuseshadow: nothing retained; a call reads only
// the last N lines through `tail -n N` under a timeout. Parsing is pure.
//
// What it reads (internal/logging ChallengeLineJSON):
//   - an ask: event=v2_confirm, confirm=would_ask (the would_ask rule; ask_by
//     names the rules that asked it since 2026-12-11, absent before),
//     confirm=fallback (the Rung-1 reject fallback), no confirm key (the
//     under-attack step);
//   - a click: event=solved with v2_confirm=clicked, paired with the latest
//     ask of the same (ip, host) in the window (a click whose ask fell
//     before the window is counted apart: clicked_unpaired);
//   - the C6 skip: a solved line carrying ask_skip;
//   - the shadow members: a solved line (not clicked) carrying would_ask, the
//     members the solve read with nothing asking.
//
// An ask is "settled" once its confirm token can no longer be clicked
// (confirmSettle after it, as the line's ts reads); the click share is over
// settled asks only, so the newest asks never read as unclicked.
package challengeasks

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// LogPath is the challenges log as JSON Lines (internal/logging).
var LogPath = "/var/log/cfm/cfm.challenges.json.log"

const (
	defaultLines = 50000
	maxLines     = 500000
	scanTimeout  = 25 * time.Second
	readerBuf    = 1024 * 1024
	// confirmSettle: the confirm token's life (webdetector confirmTokenTTL,
	// 5 min) and a margin.
	confirmSettle = 6 * time.Minute
	topN          = 10
)

// Count is one bucket: asks, those settled, the settled ones clicked, and
// the distinct clients asked.
type Count struct {
	Asked          int `json:"asked"`
	Settled        int `json:"settled"`
	SettledClicked int `json:"settled_clicked"`
	ClickPct       int `json:"click_pct"` // of the settled asks; -1 with none settled
	Clients        int `json:"clients"`
	clients        map[string]struct{}
}

// Keyed is a named Count (a host, a member, a country, …).
type Keyed struct {
	Key string `json:"key"`
	Count
}

// Shadow is one would_ask member read on passes nothing asked.
type Shadow struct {
	Member string `json:"member"`
	Lines  int    `json:"lines"`
	ByIn   []KeyN `json:"by_input"`   // none / key / ptr1
	ByCC   []KeyN `json:"by_country"` // top countries
	ByASN  []KeyN `json:"by_asn"`     // top ASN names
	TopFP  []KeyN `json:"by_tls_fp"`  // top TLS fingerprints
	Hosts  []KeyN `json:"by_host"`    // top hosts
	byIn   counter
	byCC   counter
	byASN  counter
	byFP   counter
	byHost counter
}

// KeyN is a key and its count.
type KeyN struct {
	Key string `json:"key"`
	N   int    `json:"n"`
}

// Summary is the read.
type Summary struct {
	Lines     int    `json:"lines"`
	Parsed    int    `json:"parsed"`
	FirstTS   string `json:"first_ts,omitempty"`
	LastTS    string `json:"last_ts,omitempty"`
	SettledTo string `json:"settled_to,omitempty"` // asks up to this time are settled
	// ByConfirm: every ask by the step that asked it.
	ByConfirm []Keyed `json:"by_confirm"`
	// The would_ask rule's asks, split.
	ByRule   []Keyed `json:"by_rule"`   // ask_by: ordinary / group / ua_stack ("(unknown)" before ask_by)
	ByMember []Keyed `json:"by_member"` // each would_ask member on the asks it was on
	ByInput  []Keyed `json:"by_input"`  // would_ask_in: none / key / ptr1
	ByCtx    []Keyed `json:"by_ctx"`    // ask_ctx
	ByCC     []Keyed `json:"by_country"`
	ByASN    []Keyed `json:"by_asn"`
	TopHosts []Keyed `json:"top_hosts"`
	// Clickers: the clicks paired with a would_ask ask, by country / ASN.
	ClickersCC      []KeyN `json:"clickers_by_country"`
	ClickersASN     []KeyN `json:"clickers_by_asn"`
	ClickedUnpaired int    `json:"clicked_unpaired"`
	// SkippedClk: solves the C6 skip cleared (ask_skip=clk), by host.
	SkippedClk      int    `json:"skipped_clk"`
	SkippedClkHosts []KeyN `json:"skipped_clk_hosts"`
	// ShadowMembers: what each member read on the passes nothing asked.
	ShadowMembers []Shadow `json:"shadow_members"`
}

type counter map[string]int

func (c counter) top(n int) []KeyN {
	out := make([]KeyN, 0, len(c))
	for k, v := range c {
		out = append(out, KeyN{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Key < out[j].Key
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

type ask struct {
	at                 time.Time
	confirm            string
	rules, members     []string
	input, ctx, cc, as string
	host, client       string
	clicked            bool
}

// line is the subset of a challenges-log JSON line read here.
type line struct {
	TS        string `json:"ts"`
	Event     string `json:"event"`
	IP        string `json:"ip"`
	Host      string `json:"host"`
	Confirm   string `json:"confirm"`
	V2Confirm string `json:"v2_confirm"`
	AskSkip   string `json:"ask_skip"`
	AskCtx    string `json:"ask_ctx"`
	WouldIn   string `json:"would_ask_in"`
	CC        string `json:"cc"`
	ASNName   string `json:"asn_name"`
	TLSFP     string `json:"tls_fp"`
	WouldAsk  []string
	AskBy     []string
}

func parse(s string) (line, bool) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return line{}, false
	}
	str := func(k string) string {
		switch v := raw[k].(type) {
		case string:
			return v
		case float64:
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	list := func(k string) []string {
		switch v := raw[k].(type) {
		case []any:
			out := make([]string, 0, len(v))
			for _, x := range v {
				if s, ok := x.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			return out
		case string:
			if v == "" || v == "-" {
				return nil
			}
			return strings.Split(v, "+")
		}
		return nil
	}
	return line{
		TS: str("ts"), Event: str("event"), IP: str("ip"), Host: str("host"),
		Confirm: str("confirm"), V2Confirm: str("v2_confirm"), AskSkip: str("ask_skip"),
		AskCtx: str("ask_ctx"), WouldIn: str("would_ask_in"), CC: str("cc"),
		ASNName: str("asn_name"), TLSFP: str("tls_fp"),
		WouldAsk: list("would_ask"), AskBy: list("ask_by"),
	}, true
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Summarize reads the lines (oldest first) as of now.
func Summarize(lines []string, now time.Time) Summary {
	sum := Summary{Lines: len(lines)}
	var asks []*ask
	lastAsk := map[string]*ask{} // ip|host → the latest ask
	clickCC, clickASN := counter{}, counter{}
	skipHosts := counter{}
	shadows := map[string]*Shadow{}
	var first, last time.Time
	for _, s := range lines {
		l, ok := parse(s)
		if !ok {
			continue
		}
		sum.Parsed++
		t, err := time.Parse(time.RFC3339, l.TS)
		if err == nil {
			if first.IsZero() || t.Before(first) {
				first = t
			}
			if t.After(last) {
				last = t
			}
		}
		key := l.IP + "|" + l.Host
		switch l.Event {
		case "v2_confirm":
			confirm := l.Confirm
			if confirm == "" {
				confirm = "attack" // the under-attack step writes no confirm=
			}
			a := &ask{at: t, confirm: confirm, input: l.WouldIn, ctx: l.AskCtx, cc: orDash(l.CC),
				as: orDash(l.ASNName), host: l.Host, client: l.IP, members: l.WouldAsk, rules: l.AskBy}
			asks = append(asks, a)
			lastAsk[key] = a
		case "solved":
			if l.V2Confirm == "clicked" {
				if a := lastAsk[key]; a != nil && !a.clicked {
					a.clicked = true
					if a.confirm == "would_ask" {
						clickCC[orDash(l.CC)]++
						clickASN[orDash(l.ASNName)]++
					}
				} else {
					sum.ClickedUnpaired++
				}
				continue
			}
			if l.AskSkip != "" {
				sum.SkippedClk++
				skipHosts[l.Host]++
			}
			for _, m := range l.WouldAsk {
				sh := shadows[m]
				if sh == nil {
					sh = &Shadow{Member: m, byIn: counter{}, byCC: counter{}, byASN: counter{}, byFP: counter{}, byHost: counter{}}
					shadows[m] = sh
				}
				sh.Lines++
				in := l.WouldIn
				if in == "" {
					in = "none"
				}
				sh.byIn[in]++
				sh.byCC[orDash(l.CC)]++
				sh.byASN[orDash(l.ASNName)]++
				sh.byFP[orDash(l.TLSFP)]++
				sh.byHost[l.Host]++
			}
		}
	}
	if !first.IsZero() {
		sum.FirstTS, sum.LastTS = first.Format(time.RFC3339), last.Format(time.RFC3339)
	}
	settledTo := now.Add(-confirmSettle)
	sum.SettledTo = settledTo.Format(time.RFC3339)

	buckets := map[string]map[string]*Count{}
	add := func(group, key string, a *ask) {
		m := buckets[group]
		if m == nil {
			m = map[string]*Count{}
			buckets[group] = m
		}
		c := m[key]
		if c == nil {
			c = &Count{clients: map[string]struct{}{}}
			m[key] = c
		}
		c.Asked++
		c.clients[a.client] = struct{}{}
		if !a.at.IsZero() && !a.at.After(settledTo) {
			c.Settled++
			if a.clicked {
				c.SettledClicked++
			}
		}
	}
	for _, a := range asks {
		add("confirm", a.confirm, a)
		if a.confirm != "would_ask" {
			continue
		}
		if len(a.rules) == 0 {
			add("rule", "(unknown)", a)
		}
		for _, r := range a.rules {
			add("rule", r, a)
		}
		for _, m := range a.members {
			add("member", m, a)
		}
		in := a.input
		if in == "" {
			in = "none"
		}
		add("input", in, a)
		add("ctx", orDash(a.ctx), a)
		add("cc", a.cc, a)
		add("asn", a.as, a)
		add("host", a.host, a)
	}
	list := func(group string, n int) []Keyed {
		out := make([]Keyed, 0, len(buckets[group]))
		for k, c := range buckets[group] {
			c.Clients = len(c.clients)
			c.ClickPct = -1
			if c.Settled > 0 {
				c.ClickPct = c.SettledClicked * 100 / c.Settled
			}
			out = append(out, Keyed{Key: k, Count: *c})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Asked != out[j].Asked {
				return out[i].Asked > out[j].Asked
			}
			return out[i].Key < out[j].Key
		})
		if n > 0 && len(out) > n {
			out = out[:n]
		}
		return out
	}
	sum.ByConfirm = list("confirm", 0)
	sum.ByRule = list("rule", 0)
	sum.ByMember = list("member", 0)
	sum.ByInput = list("input", 0)
	sum.ByCtx = list("ctx", 0)
	sum.ByCC = list("cc", topN)
	sum.ByASN = list("asn", topN)
	sum.TopHosts = list("host", topN)
	sum.ClickersCC = clickCC.top(topN)
	sum.ClickersASN = clickASN.top(topN)
	sum.SkippedClkHosts = skipHosts.top(topN)
	for _, sh := range shadows {
		sh.ByIn, sh.ByCC, sh.ByASN, sh.TopFP, sh.Hosts = sh.byIn.top(0), sh.byCC.top(topN), sh.byASN.top(topN), sh.byFP.top(topN), sh.byHost.top(topN)
		sum.ShadowMembers = append(sum.ShadowMembers, *sh)
	}
	sort.Slice(sum.ShadowMembers, func(i, j int) bool {
		if sum.ShadowMembers[i].Lines != sum.ShadowMembers[j].Lines {
			return sum.ShadowMembers[i].Lines > sum.ShadowMembers[j].Lines
		}
		return sum.ShadowMembers[i].Member < sum.ShadowMembers[j].Member
	})
	return sum
}

// ScanTail streams the last `lines` lines of LogPath to fn: the resolved
// log file ("" when it does not exist: not an error, the JSON log may be
// off), the lines scanned, any error. A bounded `tail -n N` under a timeout.
func ScanTail(ctx context.Context, lines int, fn func(string)) (logFile string, scanned int, err error) {
	if lines <= 0 {
		lines = defaultLines
	}
	if lines > maxLines {
		lines = maxLines
	}
	path := LogPath
	if fi, e := os.Stat(path); e != nil || !fi.Mode().IsRegular() {
		return "", 0, nil
	}
	cctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, tailPath(), "-n", fmt.Sprintf("%d", lines), path)
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		return path, 0, e
	}
	if e := cmd.Start(); e != nil {
		stdout.Close()
		return path, 0, e
	}
	r := bufio.NewReaderSize(stdout, readerBuf)
	for {
		chunk, rerr := r.ReadSlice('\n')
		if len(chunk) > 0 {
			scanned++
			fn(strings.TrimRight(string(chunk), "\r\n"))
		}
		if rerr != nil {
			if rerr == bufio.ErrBufferFull {
				for rerr == bufio.ErrBufferFull {
					_, rerr = r.ReadSlice('\n')
				}
				if rerr == nil {
					continue
				}
			}
			break
		}
	}
	_, _ = io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()
	if cctx.Err() != nil {
		return path, scanned, fmt.Errorf("scan timed out after %s", scanTimeout)
	}
	if waitErr != nil {
		return path, scanned, fmt.Errorf("tail failed: %v", waitErr)
	}
	return path, scanned, nil
}

func tailPath() string {
	if p, err := exec.LookPath("tail"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/bin/tail", "/bin/tail"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "tail"
}

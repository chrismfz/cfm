// Package challengeasks reads the confirm step's asks back from the
// challenges log as JSON Lines (/var/log/cfm/cfm.challenges.json.log) and
// sums them: C4 (docs/challenge.md §7, the ask_by log key), "confirm stats
// in the MCP". It backs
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
//   - a new verify of the same browser (a reload, a second tab) writes
//     another confirm line: one ask per browser (ip, host and ref=, the
//     browser's challenge-cookie reference, not one page) while it is
//     unclicked and within confirmSettle of its first line (reasked counts
//     the extra lines); past that, a new ask. A click goes to the browser's
//     newest ask (a replay of an older token cannot be told apart);
//   - a click: event=solved with v2_confirm=clicked, paired with its
//     browser's ask by ref=, else the latest ask of the same (ip, host)
//     that carries no ref (a click whose ask fell before the window:
//     clicked_unpaired; a second click line on a clicked ask:
//     clicked_repeat);
//   - the C6 skip: a solved line carrying ask_skip;
//   - the shadow members: a solved line (not clicked) carrying would_ask, the
//     members the solve read with nothing asking.
//
// An ask is "settled" once its confirm token can no longer be clicked
// (confirmSettle after its latest confirm line, as the line's ts reads); the click share is over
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
	maxLines     = 200000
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
	Lines  int `json:"lines"`
	Parsed int `json:"parsed"` // the ask and solve lines read (the others are skipped unparsed)
	// Undecoded: lines that looked like an ask or a solve and did not decode
	// (a drift in the values reads here; a renamed event key is not caught:
	// parsed then reads 0).
	Undecoded int    `json:"undecoded"`
	Warning   string `json:"warning,omitempty"`
	FirstTS   string `json:"first_ts,omitempty"`
	LastTS    string `json:"last_ts,omitempty"`
	SettledTo string `json:"settled_to,omitempty"` // asks up to this time are settled
	// ByConfirm: every ask by the step that asked it.
	ByConfirm []Keyed `json:"by_confirm"`
	// The would_ask rule's asks, split.
	ByRule   []Keyed `json:"by_rule"`   // ask_by: ordinary / noctx / noctx_wide / group / ua_stack ("(unknown)" before ask_by)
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
	// ClickedRepeat: a second click line on an ask already clicked (a
	// replayed re-post).
	ClickedRepeat int `json:"clicked_repeat"`
	// Reasked: confirm lines of an ask already counted (the same browser:
	// ip, host and ref, unclicked, within confirmSettle of its first line; a
	// reload or a second tab).
	Reasked int `json:"reasked"`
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
	last               time.Time // its latest confirm line (a re-ask's): settled from it
	ref                string
	confirm            string
	rules, members     []string
	input, ctx, cc, as string
	host, client       string
	clicked            bool
}

// line is the subset of a challenges-log JSON line read here, decoded into
// typed fields (a solve line carries a large sig object, skipped unread).
type line struct {
	TS        flexStr  `json:"ts"`
	Event     flexStr  `json:"event"`
	IP        flexStr  `json:"ip"`
	Host      flexStr  `json:"host"`
	Ref       flexStr  `json:"ref"`
	Confirm   flexStr  `json:"confirm"`
	V2Confirm flexStr  `json:"v2_confirm"`
	AskSkip   flexStr  `json:"ask_skip"`
	AskCtx    flexStr  `json:"ask_ctx"`
	WouldIn   flexStr  `json:"would_ask_in"`
	CC        flexStr  `json:"cc"`
	ASNName   flexStr  `json:"asn_name"`
	TLSFP     flexStr  `json:"tls_fp"`
	WouldAsk  flexList `json:"would_ask"`
	AskBy     flexList `json:"ask_by"`
}

// flexStr reads a JSON string, or a number as its text (the writer types a
// plain decimal value as a number).
type flexStr string

func (f *flexStr) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexStr(s)
		return nil
	}
	if string(b) == "null" {
		return nil
	}
	*f = flexStr(b)
	return nil
}

// flexList reads a JSON list of strings, or a "+"-joined string ("-" or ""
// = empty).
type flexList []string

func (f *flexList) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '[' {
		var xs []string
		if err := json.Unmarshal(b, &xs); err != nil {
			return err
		}
		out := xs[:0]
		for _, x := range xs {
			if x != "" {
				out = append(out, x)
			}
		}
		*f = out
		return nil
	}
	var s flexStr
	if err := s.UnmarshalJSON(b); err != nil {
		return err
	}
	if s == "" || s == "-" {
		*f = nil
		return nil
	}
	*f = strings.Split(string(s), "+")
	return nil
}

func parse(s string) (line, bool) {
	var l line
	if err := json.Unmarshal([]byte(s), &l); err != nil {
		return line{}, false
	}
	return l, true
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Summarizer sums lines one at a time (oldest first), keeping only the asks
// and the counters, never the lines.
type Summarizer struct {
	sum                          Summary
	asks                         []*ask
	lastAsk                      map[string]*ask // ip|host → the latest ask
	byRef                        map[string]*ask // ip|host|ref → its ask
	clickCC, clickASN, skipHosts counter
	shadows                      map[string]*Shadow
	first, last                  time.Time
}

// NewSummarizer starts a read.
func NewSummarizer() *Summarizer {
	return &Summarizer{lastAsk: map[string]*ask{}, byRef: map[string]*ask{}, clickCC: counter{}, clickASN: counter{}, skipHosts: counter{},
		shadows: map[string]*Shadow{}}
}

// Summarize reads the lines (oldest first) as of now.
func Summarize(lines []string, now time.Time) Summary {
	z := NewSummarizer()
	for _, l := range lines {
		z.Add(l)
	}
	return z.Result(now)
}

// Add reads one line. Only an ask (v2_confirm) or a solve is parsed: the
// other lines cost a substring test.
func (z *Summarizer) Add(raw string) {
	z.sum.Lines++
	if !strings.Contains(raw, `"event":"v2_confirm"`) && !strings.Contains(raw, `"event":"solved"`) {
		return
	}
	l, ok := parse(raw)
	if !ok {
		z.sum.Undecoded++
		return
	}
	z.sum.Parsed++
	t, err := time.Parse(time.RFC3339, string(l.TS))
	if err == nil {
		if z.first.IsZero() || t.Before(z.first) {
			z.first = t
		}
		if t.After(z.last) {
			z.last = t
		}
	}
	ip, host, ref := string(l.IP), string(l.Host), string(l.Ref)
	key := ip + "|" + host
	refKey := ""
	if ref != "" && ref != "-" {
		refKey = key + "|" + ref
	}
	switch string(l.Event) {
	case "v2_confirm":
		// A new verify of the same browser (ip, host and ref, which is the
		// browser's challenge-cookie reference, not one page: a reload, a
		// second tab) writes another confirm line: the same ask while it is
		// unclicked and within confirmSettle of its FIRST line (bounded, so
		// a client that keeps coming back unclicked is not one ask forever).
		// Past that, a new ask.
		if refKey != "" {
			if a := z.byRef[refKey]; a != nil && !a.clicked && !t.IsZero() && t.Sub(a.at) < confirmSettle {
				z.sum.Reasked++
				if t.After(a.last) {
					a.last = t
				}
				z.lastAsk[key] = a
				return
			}
		}
		confirm := string(l.Confirm)
		if confirm == "" {
			confirm = "attack" // the under-attack step writes no confirm=
		}
		a := &ask{at: t, last: t, ref: refKey, confirm: confirm, input: string(l.WouldIn), ctx: string(l.AskCtx), cc: orDash(string(l.CC)),
			as: orDash(string(l.ASNName)), host: host, client: ip, members: l.WouldAsk, rules: l.AskBy}
		z.asks = append(z.asks, a)
		z.lastAsk[key] = a
		if refKey != "" {
			z.byRef[refKey] = a
		}
	case "solved":
		if string(l.V2Confirm) == "clicked" {
			// The click's own ask by its browser reference, else the
			// latest ask of the (ip, host) when that ask carries no
			// reference (another browser behind the same address never
			// takes it).
			a := z.byRef[refKey]
			if a == nil {
				if b := z.lastAsk[key]; b != nil && (refKey == "" || b.ref == "") {
					a = b
				}
			}
			switch {
			case a == nil:
				z.sum.ClickedUnpaired++
			case a.clicked:
				z.sum.ClickedRepeat++
			default:
				a.clicked = true
				if a.confirm == "would_ask" {
					z.clickCC[orDash(string(l.CC))]++
					z.clickASN[orDash(string(l.ASNName))]++
				}
			}
			return
		}
		if l.AskSkip != "" {
			z.sum.SkippedClk++
			z.skipHosts[host]++
		}
		for _, m := range l.WouldAsk {
			sh := z.shadows[m]
			if sh == nil {
				sh = &Shadow{Member: m, byIn: counter{}, byCC: counter{}, byASN: counter{}, byFP: counter{}, byHost: counter{}}
				z.shadows[m] = sh
			}
			sh.Lines++
			in := string(l.WouldIn)
			if in == "" {
				in = "none"
			}
			sh.byIn[in]++
			sh.byCC[orDash(string(l.CC))]++
			sh.byASN[orDash(string(l.ASNName))]++
			sh.byFP[orDash(string(l.TLSFP))]++
			sh.byHost[host]++
		}
	}
}

// Result is the summary as of now.
func (z *Summarizer) Result(now time.Time) Summary {
	sum := z.sum
	if sum.Lines > 0 && sum.Parsed == 0 && sum.Undecoded > 0 {
		sum.Warning = "no ask or solve line decoded: the log format may have changed"
	}
	if !z.first.IsZero() {
		sum.FirstTS, sum.LastTS = z.first.Format(time.RFC3339), z.last.Format(time.RFC3339)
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
		if !a.last.IsZero() && !a.last.After(settledTo) {
			c.Settled++
			if a.clicked {
				c.SettledClicked++
			}
		}
	}
	for _, a := range z.asks {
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
	sum.ClickersCC = z.clickCC.top(topN)
	sum.ClickersASN = z.clickASN.top(topN)
	sum.SkippedClkHosts = z.skipHosts.top(topN)
	for _, sh := range z.shadows {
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
	fi, e := os.Stat(path)
	if os.IsNotExist(e) {
		return "", 0, nil // the JSON log is off (CHALLENGE_JSON_LOG = 0) or never written
	}
	if e != nil {
		return "", 0, e // unknown: never read as "no log"
	}
	if !fi.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%s is not a regular file", path)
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
	if ctx.Err() != nil {
		return path, scanned, ctx.Err() // the caller went away
	}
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

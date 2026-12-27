// Package visitors groups the client ledger's lines (one per vhost × client
// visit, internal/webdetector/client_ledger.go) by what the clients have in
// common, an ASN, a TLS fingerprint, a canvas, a vhost, and shows the people
// and the farm in each group side by side. `cfm visitors` and the MCP tool
// visitor_patterns (GET /api/v1/system/visitors) print the same Summary.
//
// It only reads /var/log/cfm/cfm.clients.log and its rotated files. Nothing
// decides from it.
package visitors

import (
	"encoding/json"
	"fmt"
	"hash/maphash"
	"math/bits"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/tlsfp"
)

// What a visit reads as, the first that holds. A visit is one of these; a
// client (an IPv6 /64 is one) is counted once under each one its visits read.
//
//	bot        its UA says it is a bot, or it is on the bypass list
//	people     it solved with real input
//	farm       it was refused, or the challenge groups knew it (chk.group)
//	people     it came to the challenge with the site's own cookies
//	no_input   it solved without input
//	unsolved   it was challenged, or asked for the click, and did not solve
//	free       it met no challenge: nothing is known of it
//
// The labels are the offline replay's (docs/challenge-arming.md §6.0). Input
// and cookies are the client's own word: people is an upper bound.
const (
	labelBot = iota
	labelPeople
	labelFarm
	labelNoInput
	labelUnsolved
	labelFree
	bitRepeat // 2+ unsolved challenges in 3 days and none solved, when the visit opened (rep)
	bitSolved // it solved in one of the visits read: no repeat then
)

var labelNames = [...]string{"bot", "people", "farm", "no_input", "unsolved", "free"}

// ledgerLine is what the view reads of a ledger line.
type ledgerLine struct {
	TS      string `json:"ts"`
	Host    string `json:"host"`
	IP      string `json:"ip"`
	CC      string `json:"cc"`
	ASN     uint   `json:"asn"`
	ASNName string `json:"asn_name"`
	Pages   int64  `json:"pages"`
	Chal    int64  `json:"chal"`
	UA      string `json:"ua"`
	Bot     bool   `json:"bot"`
	Bypass  bool   `json:"bypass"`
	JA4N    string `json:"ja4n"`
	TCPFP   string `json:"tcpfp"`
	H2      string `json:"h2"`
	Go      int64  `json:"go"`
	HO      string `json:"ho"`
	HN      int    `json:"hn"`
	Ref     string `json:"ref"`
	Path    string `json:"path"`
	Pre     *struct {
		CkAny bool `json:"ck_any"`
	} `json:"pre"`
	Chk *struct {
		Asks     int64  `json:"asks"`
		Rejects  int64  `json:"rejects"`
		Solves   int64  `json:"solves"`
		SolvesIn int64  `json:"solves_in"`
		Clicks   int64  `json:"clicks"`
		Grain    string `json:"grain"`
		Src      string `json:"src"`
		GPU      string `json:"gpu"`
		GPUH     string `json:"gpu_h"`
		TZ       string `json:"tz"`
		Lang     string `json:"lang"`
		CVH      string `json:"cvh"`
		Fnt      string `json:"fnt"`
		Voices   string `json:"voices"`
		TLS      string `json:"tls"`
		Group    string `json:"group"`
	} `json:"chk"`
	Rep *struct {
		Unsolved int64 `json:"unsolved"`
		Solved   bool  `json:"solved"`
	} `json:"rep"`

	// the ledger's own count lines (no ip)
	NoVisit      int64  `json:"verifies_no_visit"`
	Suppressed   int64  `json:"suppressed"`
	Capped       int64  `json:"capped_requests"`
	ClientCapped int64  `json:"client_capped_requests"`
	Overflow     int64  `json:"overflow_requests"`
	RepSince     string `json:"rep_since"`
	RepDropped   int64  `json:"rep_dropped"`
	RepRefused   int64  `json:"rep_refused"`
}

func (l *ledgerLine) label() int {
	c := l.Chk
	switch {
	case l.Bot || l.Bypass:
		return labelBot
	case c != nil && c.SolvesIn > 0:
		return labelPeople
	case c != nil && (c.Rejects > 0 || c.Group != ""):
		return labelFarm
	case l.Pre != nil && l.Pre.CkAny:
		return labelPeople
	case c != nil && c.Solves > 0:
		return labelNoInput
	case c != nil || l.Chal > 0:
		return labelUnsolved
	}
	return labelFree
}

// dim is one thing to group or filter by.
type dim struct {
	name, help string
	get        func(l *ledgerLine) string // "" = not reported
}

// chk reads a value of the visit's challenge outcome.
func chk(f func(l *ledgerLine) string) func(l *ledgerLine) string {
	return func(l *ledgerLine) string {
		if l.Chk == nil {
			return ""
		}
		return f(l)
	}
}

var dims = []dim{
	{"asn", "the address's network", func(l *ledgerLine) string {
		if l.ASN == 0 {
			return ""
		}
		return "AS" + strconv.FormatUint(uint64(l.ASN), 10)
	}},
	{"cc", "the address's country", func(l *ledgerLine) string { return l.CC }},
	{"host", "the vhost", func(l *ledgerLine) string { return l.Host }},
	{"ip", "the client (an IPv6 client is its /64)", func(l *ledgerLine) string { return ipkey.Client(l.IP) }},
	{"ua", "the User-Agent", func(l *ledgerLine) string { return l.UA }},
	{"ja4", "the TLS fingerprint (JA4N)", func(l *ledgerLine) string { return l.JA4N }},
	{"tcp", "the TCP SYN fingerprint", func(l *ledgerLine) string { return tlsfp.SYNStackAs(l.TCPFP) }},
	{"h2", "the HTTP/2 fingerprint", func(l *ledgerLine) string { return l.H2 }},
	{"go", "yes: a browser's User-Agent on a Go program's connection; else nothing (not one, or not known)", func(l *ledgerLine) string {
		if l.Go == 0 {
			return ""
		}
		return "yes"
	}},
	{"hdr", "the first page's header order", func(l *ledgerLine) string {
		if l.HN == 0 {
			return ""
		}
		return l.HO + "/" + strconv.Itoa(l.HN)
	}},
	{"ref", "the first page's Referer class", func(l *ledgerLine) string { return l.Ref }},
	{"path", "the first page", func(l *ledgerLine) string { return l.Path }},
	{"label", "what the visit reads as (the columns)", func(l *ledgerLine) string { return labelNames[l.label()] }},
	{"gpu", "the graphics card's maker and a hash of its name *", chk(func(l *ledgerLine) string { return strings.TrimSpace(l.Chk.GPU + " " + l.Chk.GPUH) })},
	{"canvas", "the canvas hash *", chk(func(l *ledgerLine) string { return l.Chk.CVH })},
	{"fonts", "the fonts found *", chk(func(l *ledgerLine) string { return l.Chk.Fnt })},
	{"voices", "the speech voices found *", chk(func(l *ledgerLine) string { return l.Chk.Voices })},
	{"tz", "the time zone *", chk(func(l *ledgerLine) string { return l.Chk.TZ })},
	{"lang", "the browser's language *", chk(func(l *ledgerLine) string { return l.Chk.Lang })},
	{"tls", "the coarse TLS id *", chk(func(l *ledgerLine) string { return l.Chk.TLS })},
	{"group", "the challenge group *", chk(func(l *ledgerLine) string { return l.Chk.Group })},
	{"grain", "what made the challenge strict (the v2 arm) *", chk(func(l *ledgerLine) string { return l.Chk.Grain })},
	{"src", "what had challenged the client *", chk(func(l *ledgerLine) string {
		if l.Chk.Src == "-" {
			return ""
		}
		return l.Chk.Src
	})},
}

func dimOf(name string) (dim, bool) {
	for _, d := range dims {
		if d.name == name {
			return d, true
		}
	}
	return dim{}, false
}

// DimNames is what a query can group and filter by.
func DimNames() []string {
	out := make([]string, len(dims))
	for i, d := range dims {
		out[i] = d.name
	}
	return out
}

// DimHelp is a line per dimension, for the usage text.
func DimHelp() string {
	var b strings.Builder
	for _, d := range dims {
		fmt.Fprintf(&b, "  %-8s %s\n", d.name, d.help)
	}
	return b.String()
}

// Filter keeps the lines whose Dim is Value (letter case aside). gpu also
// takes the maker alone ("software"), ip an address or a CIDR, asn a number.
type Filter struct{ Dim, Value string }

// Query is one question to the ledger.
type Query struct {
	By     []string // 1 to 3 dimensions
	Where  []Filter
	Since  time.Time // visits written from then on
	Top    int       // groups shown
	SortBy string    // a sortKeys name; "" = farm

	// MaxGroups and MaxMembers bound the memory (0 = the default): groups, and
	// clients, vhosts and ASNs counted once per group they are in.
	MaxGroups, MaxMembers int
}

const (
	maxBy      = 3
	defaultTop = 25
	MaxTop     = 500
	// at both, with long values: ~200 MB live, ~300 to 400 MB at the peak
	defaultMaxGroups  = 200000
	defaultMaxMembers = 1500000
)

var sortKeys = map[string]func(g *Group) int64{
	"farm":     func(g *Group) int64 { return int64(g.Farm) },
	"people":   func(g *Group) int64 { return int64(g.People) },
	"clients":  func(g *Group) int64 { return int64(g.Clients) },
	"visits":   func(g *Group) int64 { return g.Visits },
	"pages":    func(g *Group) int64 { return g.Pages },
	"unsolved": func(g *Group) int64 { return int64(g.Unsolved) },
	"no_input": func(g *Group) int64 { return int64(g.NoInput) },
	"free":     func(g *Group) int64 { return int64(g.Free) },
	"repeat":   func(g *Group) int64 { return int64(g.Repeat) },
}

// SortNames is what a query can sort by.
func SortNames() []string {
	out := make([]string, 0, len(sortKeys))
	for k := range sortKeys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseFilter reads "dim=value".
func ParseFilter(s string) (Filter, error) {
	d, v, ok := strings.Cut(s, "=")
	d, v = strings.ToLower(strings.TrimSpace(d)), strings.TrimSpace(v)
	if !ok || v == "" {
		return Filter{}, fmt.Errorf("%q is not a filter (want name=value, e.g. host=example.com)", s)
	}
	return Filter{d, v}, nil
}

// Group is one group's counts. Every count but Visits, Pages and the outcomes
// is of distinct clients.
type Group struct {
	Key     map[string]string `json:"key"`
	ASNName string            `json:"asn_name,omitempty"`

	Visits  int64 `json:"visits"`
	Clients int   `json:"clients"`
	Hosts   int   `json:"hosts"`
	ASNs    int   `json:"asns"`

	People   int `json:"people"`
	Farm     int `json:"farm"`
	Both     int `json:"both"` // of People and Farm: clients that read as both
	NoInput  int `json:"no_input"`
	Unsolved int `json:"unsolved"`
	Free     int `json:"free"`
	Bots     int `json:"bots"`
	Repeat   int `json:"repeat"`

	Pages    int64 `json:"pages"`
	Asks     int64 `json:"asks"`
	Rejects  int64 `json:"rejects"`
	Solves   int64 `json:"solves"`
	SolvesIn int64 `json:"solves_in"`
	Clicks   int64 `json:"clicks"`

	values []string
}

// Missed is what is not in the counts. The first six are the whole node's,
// whatever the filters; the last two are this view's own limits.
type Missed struct {
	LinesSuppressed   int64 `json:"lines_suppressed"`
	RequestsCapped    int64 `json:"requests_capped"`     // node-wide, per-client and per-vhost caps
	OutcomesNoVisit   int64 `json:"outcomes_no_visit"`   // challenge outcomes with no open visit
	RepDropped        int64 `json:"rep_dropped"`         // visits Repeat's 3-day counts left out: their store was full
	RepRefused        int64 `json:"rep_refused"`         // requests they left out: over the ledger's caps
	LinesUndecoded    int64 `json:"lines_undecoded"`     // lines this read could not decode
	VisitsOverGroups  int64 `json:"visits_over_groups"`  // visits of the groups past MaxGroups
	VisitsOverMembers int64 `json:"visits_over_members"` // visits past MaxMembers: every distinct count may be low
}

// Summary is the answer.
type Summary struct {
	By      []string `json:"by"`
	SortBy  string   `json:"sort_by"`
	FirstTS string   `json:"first_ts"` // the first and last visit read; "" = none
	LastTS  string   `json:"last_ts"`
	Total   Group    `json:"total"` // every visit that passed the filters, in a group or not
	// NoValue: of Total, the visits that reported nothing for By (the page's
	// readings exist only for a visit with a challenge outcome)
	NoValue  int64   `json:"no_value_visits"`
	Groups   int     `json:"groups"`
	Top      []Group `json:"top"`
	Missed   Missed  `json:"missed"`
	RepSince string  `json:"rep_since,omitempty"` // Repeat's counts have no break since then; "" = not said in the window (hourly)
}

type filter struct {
	d     dim
	value string
	net   netip.Prefix
}

func (f *filter) match(l *ledgerLine) bool {
	if f.net.IsValid() {
		a, err := netip.ParseAddr(l.IP)
		return err == nil && f.net.Contains(a.Unmap())
	}
	v := f.d.get(l)
	if strings.EqualFold(v, f.value) {
		return true
	}
	return f.d.name == "gpu" && len(v) > len(f.value) && v[len(f.value)] == ' ' && strings.EqualFold(v[:len(f.value)], f.value)
}

// member is one client, vhost or ASN of one group.
type member struct {
	group int32
	kind  uint8
	id    uint64
}

const (
	memberClient = iota
	memberHost
	memberASN
)

// Summarizer adds up a query's lines as they are read; it keeps no line.
type Summarizer struct {
	q       Query
	by      []dim
	where   []filter
	since   string
	seed    maphash.Seed
	index   map[string]int32
	groups  []*Group // groups[0] is the total
	members map[member]uint8
	names   map[string]string // asn -> its last name
	lines   int64             // ledger lines of the window, of any kind
	sum     Summary
}

// NewSummarizer checks the query.
func NewSummarizer(q Query) (*Summarizer, error) {
	z := &Summarizer{q: q, seed: maphash.MakeSeed(), index: map[string]int32{}, groups: []*Group{{}},
		members: map[member]uint8{}, names: map[string]string{}}
	if len(q.By) == 0 || len(q.By) > maxBy {
		return nil, fmt.Errorf("group by 1 to %d of: %s", maxBy, strings.Join(DimNames(), ", "))
	}
	for i, name := range q.By {
		d, ok := dimOf(name)
		if !ok {
			return nil, fmt.Errorf("cannot group by %q; one of: %s", name, strings.Join(DimNames(), ", "))
		}
		for _, prev := range q.By[:i] {
			if prev == name {
				return nil, fmt.Errorf("%q is given twice", name)
			}
		}
		z.by = append(z.by, d)
	}
	for _, w := range q.Where {
		d, ok := dimOf(w.Dim)
		if !ok {
			return nil, fmt.Errorf("cannot filter by %q; one of: %s", w.Dim, strings.Join(DimNames(), ", "))
		}
		f := filter{d: d, value: w.Value}
		switch d.name {
		case "tcp": // a value from an older line
			f.value = tlsfp.SYNStackAs(w.Value)
		case "asn":
			n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(w.Value), "AS"), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("asn=%s is not a number", w.Value)
			}
			f.value = "AS" + strconv.FormatUint(n, 10)
		case "ip":
			p, err := netip.ParsePrefix(w.Value)
			if err != nil {
				a, aerr := netip.ParseAddr(w.Value)
				if aerr != nil {
					return nil, fmt.Errorf("ip=%s is not an address or a CIDR", w.Value)
				}
				a = a.Unmap().WithZone("")
				p = netip.PrefixFrom(a, a.BitLen())
			}
			f.net = p.Masked()
		}
		z.where = append(z.where, f)
	}
	if z.q.SortBy == "" {
		z.q.SortBy = "farm"
	}
	if _, ok := sortKeys[z.q.SortBy]; !ok {
		return nil, fmt.Errorf("cannot sort by %q; one of: %s", q.SortBy, strings.Join(SortNames(), ", "))
	}
	if z.q.Top <= 0 {
		z.q.Top = defaultTop
	}
	if z.q.Top > MaxTop {
		return nil, fmt.Errorf("top %d: want at most %d", z.q.Top, MaxTop)
	}
	if z.q.MaxGroups <= 0 {
		z.q.MaxGroups = defaultMaxGroups
	}
	if z.q.MaxMembers <= 0 {
		z.q.MaxMembers = defaultMaxMembers
	}
	z.since = q.Since.UTC().Format(time.RFC3339)
	return z, nil
}

// Add reads one ledger line. A line written before Since is left out.
func (z *Summarizer) Add(raw []byte) {
	if ts, ok := lineTS(raw); ok && ts < z.since {
		return
	}
	z.lines++
	var l ledgerLine
	if err := json.Unmarshal(raw, &l); err != nil || l.TS == "" {
		z.sum.Missed.LinesUndecoded++
		return
	}
	if l.IP == "" {
		m := &z.sum.Missed
		m.LinesSuppressed += l.Suppressed
		m.RequestsCapped += l.Capped + l.ClientCapped + l.Overflow
		m.OutcomesNoVisit += l.NoVisit
		m.RepDropped += l.RepDropped
		m.RepRefused += l.RepRefused
		if l.RepSince != "" {
			z.sum.RepSince = l.RepSince
		}
		return
	}
	for i := range z.where {
		if !z.where[i].match(&l) {
			return
		}
	}
	if z.sum.FirstTS == "" || l.TS < z.sum.FirstTS {
		z.sum.FirstTS = l.TS
	}
	if l.TS > z.sum.LastTS {
		z.sum.LastTS = l.TS
	}
	label := l.label()
	mask := uint8(1) << label
	if l.Rep != nil && l.Rep.Unsolved >= 2 && !l.Rep.Solved && label != labelBot {
		mask |= 1 << bitRepeat
	}
	if l.Chk != nil && l.Chk.Solves > 0 {
		mask |= 1 << bitSolved
	}
	counted := z.book(0, &l, mask)
	defer func() {
		if !counted {
			z.sum.Missed.VisitsOverMembers++
		}
	}()

	values := make([]string, len(z.by))
	for i, d := range z.by {
		if values[i] = d.get(&l); values[i] == "" {
			z.sum.NoValue++
			return
		}
		if d.name == "asn" && l.ASNName != "" {
			z.names[values[i]] = l.ASNName
		}
	}
	key := strings.Join(values, "\x00")
	g, ok := z.index[key]
	if !ok {
		if len(z.groups) > z.q.MaxGroups {
			z.sum.Missed.VisitsOverGroups++
			return
		}
		g = int32(len(z.groups))
		z.index[key] = g
		z.groups = append(z.groups, &Group{values: values})
	}
	counted = z.book(g, &l, mask) && counted
}

// book adds the visit to a group; false when a distinct count had no room.
func (z *Summarizer) book(group int32, l *ledgerLine, mask uint8) bool {
	g := z.groups[group]
	g.Visits++
	g.Pages += l.Pages
	if c := l.Chk; c != nil {
		g.Asks += c.Asks
		g.Rejects += c.Rejects
		g.Solves += c.Solves
		g.SolvesIn += c.SolvesIn
		g.Clicks += c.Clicks
	}
	ok := z.member(member{group, memberClient, maphash.String(z.seed, ipkey.Client(l.IP))}, mask)
	ok = z.member(member{group, memberHost, maphash.String(z.seed, l.Host)}, 0) && ok
	if l.ASN != 0 {
		ok = z.member(member{group, memberASN, uint64(l.ASN)}, 0) && ok
	}
	return ok
}

func (z *Summarizer) member(m member, mask uint8) bool {
	old, ok := z.members[m]
	if !ok && len(z.members) >= z.q.MaxMembers {
		return false
	}
	if !ok || old|mask != old {
		z.members[m] = old | mask
	}
	return true
}

// Result is the summary so far.
func (z *Summarizer) Result() Summary {
	for m, mask := range z.members {
		g := z.groups[m.group]
		switch m.kind {
		case memberHost:
			g.Hosts++
			continue
		case memberASN:
			g.ASNs++
			continue
		}
		g.Clients++
		for ; mask != 0; mask &= mask - 1 {
			switch bits.TrailingZeros8(mask) {
			case labelBot:
				g.Bots++
			case labelPeople:
				g.People++
				if mask&(1<<labelFarm) != 0 {
					g.Both++
				}
			case labelFarm:
				g.Farm++
			case labelNoInput:
				g.NoInput++
			case labelUnsolved:
				g.Unsolved++
			case labelFree:
				g.Free++
			case bitRepeat:
				if (mask|z.members[member{0, memberClient, m.id}])&(1<<bitSolved) == 0 {
					g.Repeat++
				}
			}
		}
	}
	z.members = map[member]uint8{} // Result is called once
	s := z.sum
	s.By, s.SortBy, s.Total, s.Groups = z.q.By, z.q.SortBy, *z.groups[0], len(z.groups)-1
	s.Total.Key = map[string]string{}
	top := z.groups[1:]
	by := sortKeys[z.q.SortBy]
	sort.Slice(top, func(i, j int) bool {
		a, b := top[i], top[j]
		if x, y := by(a), by(b); x != y {
			return x > y
		}
		if a.Clients != b.Clients {
			return a.Clients > b.Clients
		}
		if a.Visits != b.Visits {
			return a.Visits > b.Visits
		}
		return strings.Join(a.values, "\x00") < strings.Join(b.values, "\x00")
	})
	s.Top = []Group{}
	for _, g := range top[:min(len(top), z.q.Top)] {
		g.Key = map[string]string{}
		for i, d := range z.by {
			g.Key[d.name] = g.values[i]
			if d.name == "asn" {
				g.ASNName = z.names[g.values[i]]
			}
		}
		s.Top = append(s.Top, *g)
	}
	return s
}

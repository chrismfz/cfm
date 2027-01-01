package webdetector

import (
	"encoding/json"
	"fmt"
	"hash/maphash"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/proxyipfilter"
)

// The challenge flow (2026-12-23; docs/challenge-arming.md §5.7): what each
// challenge mechanism did, hour by hour, on which vhosts and from where. For
// reading only: nothing decides from it.
//
// Before it, the vhost arms had a ledger, but what challenges a CLIENT (the
// group challenge, a tell, an ask, a segment) was only in the node's log.
// One store counts them all the same way, so cfm-web draws a mechanism it has
// never heard of: a new one is a name at the place that books it and a row in
// flowMechanisms.
//
// A row is mechanism × dimension × value (challenge_flow row):
//
//   - m, the mechanism: "all" (every challenge, once: the only one whose rows
//     add up), a source family of challenge_src.go (vhost, group, crowd, rule, form,
//     waf, ip, fp, geo, list), "unsolicited" (a solve no challenge covered),
//     a tell with a switch of its own (os_lie), "ask" (the Continue button),
//     "segment" (the segment arm). "family:id" (group:0a0504d1d1,
//     waf:401) is one member of its family.
//   - d / v, the dimension: total, host, cc, asn (n = the ASN's name). A
//     "family:id" has total and host only.
//
// and counts CLIENTS (ipkey.Client), each once per hour, vhost, mechanism and
// outcome:
//
//	met       got the challenge instead of the page (the edge's own log line)
//	rejected  failed the ChallengeV2 gate: refused, or under the unsolicited
//	          grain sent on with no clearance
//	strong    solved, with more than a token input (strongInput): people,
//	          an upper bound, since a farm can send input
//	weak      solved with no input or a token one: unknown, people do too
//	asked     shown the Continue button
//	clicked   passed on the re-post after it, nearly always by the button
//	          (also strong or weak)
//	spared    left out by the mechanism's own rule
//	would     what a mechanism that is off would have caught (its shadow)
//
// So a client on two vhosts, or in two hours, counts twice, one that is
// rejected and then solves counts under both, and several mechanisms can
// cover one client: rows of different mechanisms never add up.
//
// Where it is booked: met at the ingest of a line the edge answered with the
// challenge, with the sources that cover the client then (read again each
// minute, so one that starts later in the hour is met too; a WAF challenge
// whose push has not arrived is in "all" meanwhile; fp needs the handshake,
// so it has no met); every other outcome at the verify, web scope only. Met
// with no outcome: a client that never ran the page's script or left, and an
// ignored address, whose verify is waved through. A verified good bot that
// is waived is no person: it has no outcome either.
//
// Bounds, an hour: a row budget (flowRowCap), past which a new vhost or ASN
// is counted under flowOther ("folded" says how
// many times); flowMaxHosts vhosts of one client, the rest under flowOther
// (a client writes its own Host header, and a challenge on its address covers
// every one it invents); flowMaxSeen dedupe entries, the last fifth of them
// not for met, past which nothing new is counted ("dropped" is how many
// times, a client's repeats included). flowHours hours are kept.
//
// Saved every ChallengeFlowSaveEvery and on stop; the dedupe is not, so an
// hour with a restart in it can count a client twice, misses what came while
// the daemon was down, and says "partial". An hour in which the daemon ran
// but the edge's log did not reach it reads as quiet: edge_health names that.
const (
	flowHours    = 26
	flowMaxSeen  = 150000
	flowMetSeen  = flowMaxSeen / 5 * 4
	flowMaxHosts = 16
	flowRecent   = 50000 // clients a minute whose sources are not read again
	flowSaveVers = 1
	flowOther    = "(other)"
	flowNameMax  = 40
	flowValMax   = 253

	flowAll         = "all"
	flowUnsolicited = "unsolicited"
	flowAsk         = "ask"
	flowSegment     = "segment"
	flowForm        = "form"
)

// flowRowCap is the rows an hour of each budget (flowBudget), so invented
// vhosts or a farm's thousand networks never push out another dimension, nor
// the many rows of the mechanisms those of "all". Countries need none: there
// are only so many.
var flowRowCap = map[string]int{
	"all/host": 800, "family/host": 800, "id/host": 600,
	"all/asn": 1000, "family/asn": 1000,
}

// flowBudget names the budget a row is paid from ("" = none needed).
func flowBudget(m, d string) string {
	class := "family"
	switch {
	case m == flowAll:
		class = "all"
	case strings.Contains(m, ":"):
		class = "id"
	}
	if b := class + "/" + d; flowRowCap[b] > 0 {
		return b
	}
	return ""
}

// ChallengeFlowPath is the store (a var so the tests point it at a temp dir;
// set by the webdetector TestMain).
var ChallengeFlowPath = "/var/lib/cfm/challenge_flow.json"

// ChallengeFlowSaveEvery is the periodic save (cmd/cfm).
const ChallengeFlowSaveEvery = 5 * time.Minute

type flowOutcome uint8

const (
	flowMet flowOutcome = iota
	flowRejected
	flowStrong
	flowWeak
	flowAsked
	flowClicked
	flowSpared
	flowWould
	flowOutcomes
)

// FlowRow is one row, in the API answer and in the file. A count that is
// absent is 0.
type FlowRow struct {
	M        string `json:"m"`
	D        string `json:"d"`
	V        string `json:"v,omitempty"`
	N        string `json:"n,omitempty"`
	Met      uint32 `json:"met,omitempty"`
	Rejected uint32 `json:"rejected,omitempty"`
	Strong   uint32 `json:"strong,omitempty"`
	Weak     uint32 `json:"weak,omitempty"`
	Asked    uint32 `json:"asked,omitempty"`
	Clicked  uint32 `json:"clicked,omitempty"`
	Spared   uint32 `json:"spared,omitempty"`
	Would    uint32 `json:"would,omitempty"`
}

func (r *FlowRow) at(o flowOutcome) *uint32 {
	return [flowOutcomes]*uint32{&r.Met, &r.Rejected, &r.Strong, &r.Weak, &r.Asked, &r.Clicked, &r.Spared, &r.Would}[o]
}

// size orders rows: the clients that met it or, for a mechanism with no met,
// its other outcomes.
func (r *FlowRow) size() uint64 {
	return max(uint64(r.Met), uint64(r.Rejected)+uint64(r.Strong)+uint64(r.Weak)) + uint64(r.Asked) + uint64(r.Spared) + uint64(r.Would)
}

type flowKey struct{ m, d, v string }

type flowHour struct {
	rows    map[flowKey]*FlowRow
	spent   map[string]int      // rows of each budget (flowRowCap)
	seen    map[uint64]struct{} // nil once the hour is closed
	hosts   map[uint64]uint8    // client → its vhosts so far
	folded  uint64
	dropped uint64
	partial bool
	closed  bool // no count reaches it any more: its rows are read unlocked
}

func newFlowHour(partial bool) *flowHour {
	return &flowHour{rows: map[flowKey]*FlowRow{}, spent: map[string]int{}, partial: partial}
}

type flowStore struct {
	mu    sync.Mutex
	hours map[int64]*flowHour
	first int64 // the hour this process started counting (0 = not yet)
	// recent: the clients whose sources were read in minute recentAt
	recent   map[uint64]struct{}
	recentAt int64
	seed     maphash.Seed
	clock    func() time.Time
	loaded   atomic.Bool
}

var challengeFlow = newFlowStore()

func newFlowStore() *flowStore {
	return &flowStore{hours: map[int64]*flowHour{}, seed: maphash.MakeSeed(), clock: time.Now}
}

// hourLocked is at's hour, created when it is this one or the last; nil for
// any other (a backlog line, a clock jump) and for a closed one (a clock set
// back).
func (s *flowStore) hourLocked(at time.Time) (int64, *flowHour) {
	cur := s.clock().Unix() / 3600
	h := at.Unix() / 3600
	if s.first == 0 {
		s.first = cur
	}
	if h != cur && h != cur-1 {
		return 0, nil
	}
	fh := s.hours[h]
	if fh == nil {
		if h == cur {
			for k, old := range s.hours {
				if k <= cur-flowHours || k > cur {
					delete(s.hours, k)
				} else if k < cur-1 {
					old.close()
				}
			}
		}
		// the hour this process started in is not a whole one
		fh = newFlowHour(h <= s.first)
		s.hours[h] = fh
	}
	if fh.closed {
		fh.partial = true // a count is lost here: not a whole hour
		return 0, nil
	}
	if fh.seen == nil {
		fh.seen, fh.hosts = map[uint64]struct{}{}, map[uint64]uint8{}
	}
	return h, fh
}

func (fh *flowHour) close() { fh.closed, fh.seen, fh.hosts = true, nil, nil }

func (s *flowStore) key(parts ...string) uint64 {
	var h maphash.Hash
	h.SetSeed(s.seed)
	for _, p := range parts {
		_, _ = h.WriteString(p)
		_ = h.WriteByte(0)
	}
	return h.Sum64()
}

// flowClient is who an outcome is about.
type flowClient struct {
	host, ip, cc string
	asn          uint
	asnName      string
}

// booked reports whether this client's outcome o was already counted under m
// this hour: the cheap test before anything is resolved.
func (s *flowStore) booked(m string, o flowOutcome, host, ip string, at time.Time) bool {
	client := ipkey.Client(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, fh := s.hourLocked(at)
	if fh == nil {
		return true // not an hour that is counted
	}
	host, _ = s.hostLocked(fh, host, client)
	_, ok := fh.seen[s.key(m, strconv.Itoa(int(o)), host, client)]
	return ok
}

// hostLocked is the vhost a client's count goes under: its own, or flowOther
// for one past the client's first flowMaxHosts; add says it is not one of
// them yet.
func (s *flowStore) hostLocked(fh *flowHour, host, client string) (_ string, add bool) {
	if _, ok := fh.seen[s.key("?host", host, client)]; ok {
		return host, false
	}
	if fh.hosts[s.key(client)] >= flowMaxHosts {
		return flowOther, false
	}
	return host, true
}

// note counts outcome o of client c under every mechanism in ms (and the
// family of each "family:id"), once an hour each.
func (s *flowStore) note(ms []string, o flowOutcome, c flowClient, at time.Time) {
	if c.host == "" || c.ip == "" || o >= flowOutcomes {
		return
	}
	client, out := ipkey.Client(c.ip), strconv.Itoa(int(o))
	s.mu.Lock()
	defer s.mu.Unlock()
	_, fh := s.hourLocked(at)
	if fh == nil {
		return
	}
	limit := flowMaxSeen
	if o == flowMet {
		limit = flowMetSeen // a crowd's pages leave room for the outcomes
	}
	host, add := s.hostLocked(fh, c.host, client)
	if host != c.host {
		fh.folded++
	}
	c.host = host
	one := func(m string) {
		if m == "" {
			return
		}
		k := s.key(m, out, c.host, client)
		if _, dup := fh.seen[k]; dup {
			return
		}
		if len(fh.seen) >= limit {
			fh.dropped++
			return
		}
		if add {
			add = false
			fh.seen[s.key("?host", c.host, client)] = struct{}{}
			fh.hosts[s.key(client)]++
		}
		fh.seen[k] = struct{}{}
		fh.bump(m, "total", "", "", o)
		fh.bump(m, "host", c.host, "", o)
		if strings.Contains(m, ":") {
			return
		}
		cc, asn := c.cc, "-"
		if cc == "" {
			cc = "-" // not known: never dropped
		}
		if c.asn != 0 {
			asn = strconv.FormatUint(uint64(c.asn), 10)
		}
		fh.bump(m, "cc", cc, "", o)
		fh.bump(m, "asn", asn, c.asnName, o)
	}
	for _, m := range ms {
		if fam, _, ok := strings.Cut(m, ":"); ok {
			one(fam)
		}
		one(m)
	}
}

// bump adds one to a row, folding a new value into flowOther once its
// budget is spent. A total row and the fold rows themselves always fit.
func (fh *flowHour) bump(m, d, v, n string, o flowOutcome) {
	r := fh.rows[flowKey{m, d, v}]
	if r == nil {
		if b := flowBudget(m, d); b != "" && fh.spent[b] >= flowRowCap[b] {
			fh.folded++
			if strings.Contains(m, ":") {
				return // the family's own rows hold it
			}
			v, n = flowOther, ""
			r = fh.rows[flowKey{m, d, v}]
		}
		if r == nil {
			// cloned: a key must not pin the log line it was cut from
			m, v = strings.Clone(m), strings.Clone(cutUTF8(v, flowValMax))
			r = &FlowRow{M: m, D: d, V: v}
			fh.rows[flowKey{m, d, v}] = r
			fh.spent[flowBudget(m, d)]++
		}
	}
	if n != "" && r.N == "" {
		r.N = strings.Clone(cutUTF8(n, flowNameMax))
	}
	*r.at(o)++
}

// flowHost is a vhost as a value: normalised, "-" for one no log line could
// carry (a client writes its own Host header).
func flowHost(h string) string {
	h = normalizeHost(h)
	if h != "" && !distributedHostOK(h) {
		return "-"
	}
	return h
}

// flowSources turns the solve's sources into mechanisms: a traffic rule the
// form arm wrote is "form", and a snapshot that found none "unsolicited".
func flowSources(src []string, resolved bool) []string {
	out := []string{flowAll}
	if resolved && len(src) == 0 {
		return append(out, flowUnsolicited)
	}
	for _, x := range src {
		if id, ok := strings.CutPrefix(x, srcRule+":"); ok && isFlowFormRule(id) {
			x = flowForm + ":" + id
		}
		out = append(out, x)
	}
	return out
}

// flowFormRules holds the ids of the automatic form arms' rules that
// challenged someone in this process: a solve can come after its arm ended,
// when no live arm names the rule any more. At most formArm's caps a day.
var flowFormRules = struct {
	mu  sync.Mutex
	ids map[string]struct{}
}{ids: map[string]struct{}{}}

func noteFlowRule(r *TrafficRule) {
	if !isFormArmRule(*r) {
		return
	}
	flowFormRules.mu.Lock()
	defer flowFormRules.mu.Unlock()
	if len(flowFormRules.ids) >= 4096 {
		clear(flowFormRules.ids)
	}
	flowFormRules.ids[r.ID] = struct{}{}
}

func isFlowFormRule(id string) bool {
	flowFormRules.mu.Lock()
	defer flowFormRules.mu.Unlock()
	_, ok := flowFormRules.ids[id]
	return ok
}

// noteFlowMet books a request the edge answered with the challenge.
func (e *Engine) noteFlowMet(host, ip string, at time.Time) {
	host = flowHost(host)
	if host == "" || ip == "" {
		return
	}
	// The repeats of a crowd within a minute cost one hash and one lock.
	if !challengeFlow.readSources(host, ip, at) {
		return
	}
	id := verifyRejectIdentity(ip) // country and ASN, no PTR
	src := e.nginxBridge.challengeSources("", ip, host, id.CountryISO, id.ASN)
	c := flowClient{host: host, ip: ip, cc: id.CountryISO, asn: id.ASN, asnName: id.ASNName}
	challengeFlow.note(flowSources(src, false), flowMet, c, at)
}

// readSources reports whether a challenged client's sources are due: once a
// minute on a vhost, at most flowRecent clients a minute (past it a client
// already met this hour is left as it is), and never while met has no room.
func (s *flowStore) readSources(host, ip string, at time.Time) bool {
	client := ipkey.Client(ip)
	k, minute := s.key(host, client), at.Unix()/60
	s.mu.Lock()
	defer s.mu.Unlock()
	_, fh := s.hourLocked(at)
	if fh == nil {
		return false
	}
	if len(fh.seen) >= flowMetSeen {
		fh.dropped++
		return false
	}
	if minute > s.recentAt || minute < s.recentAt-60 { // not for a line a little late
		s.recent, s.recentAt = map[uint64]struct{}{}, minute
	}
	if _, ok := s.recent[k]; ok {
		return false
	}
	if len(s.recent) < flowRecent {
		s.recent[k] = struct{}{}
		return true
	}
	h, _ := s.hostLocked(fh, host, client)
	_, met := fh.seen[s.key(flowAll, strconv.Itoa(int(flowMet)), h, client)]
	return !met
}

// flowAsks remembers which rule last asked a client on a vhost, for as long as
// its click can come, so the click is counted under the same rule (of two
// tabs asked by two rules, under the later one).
var flowAsks = pairTTLStore[string]{
	m:          map[string]time.Time{},
	vals:       map[string]string{},
	ttl:        confirmTokenTTL + confirmAskPowSlack,
	maxKeys:    50000,
	sweepEvery: 5 * time.Second,
	fullMsg:    "[challenge_flow] ask store full (%d): a click is counted under ask, not under the rule that asked",
}

// noteFlowVerify books a verify outcome (web scope): a reject, a solve or an
// ask, under what covered the client and what decided.
func noteFlowVerify(s *ChallengeSolve, o flowOutcome, at time.Time) {
	if s.Scope != "web" || s.V2Waived != "" {
		return
	}
	c := flowClient{host: flowHost(s.Host), ip: s.IP, cc: s.CountryISO, asn: s.ASN, asnName: s.ASNName}
	ms := flowSources(s.Src, s.SrcResolved)
	if hasTell(s.HumanityTells, tellNameOSLie) {
		ms = append(ms, tellNameOSLie)
	}
	switch o {
	case flowAsked:
		by := flowAskOf(s)
		flowAsks.put(challengeV2MarkKey(s.IP, s.Host), by, at)
		ms = append(ms, by)
	case flowStrong, flowWeak:
		if s.V2Confirm == confirmClicked {
			by, ok := flowAsks.get(challengeV2MarkKey(s.IP, s.Host), at)
			if !ok {
				by = flowAsk // asked before a restart
			}
			ms = append(ms, by)
			challengeFlow.note(ms, flowClicked, c, at)
		}
	}
	challengeFlow.note(ms, o, c, at)
	if s.OSLie != "" {
		challengeFlow.note([]string{tellNameOSLie}, flowWould, c, at)
	}
}

// flowAskOf names the rule that asked.
func flowAskOf(s *ChallengeSolve) string {
	switch {
	case s.ConfirmFallback:
		return flowAsk + ":fallback"
	case s.ConfirmArm == "waf": // a rule at challenge_click
		return flowAsk + ":waf"
	case s.ConfirmArm != "":
		return flowAsk + ":policy"
	case s.ConfirmByAsk:
		// the first rule of ask_by=, "ordinary" when the click ledger spared
		// every named one
		by, _, _ := strings.Cut(s.AskBy, "+")
		if by == "" {
			by = "ordinary"
		}
		return flowAsk + ":" + by
	}
	return flowAsk + ":under_attack"
}

// flowSolved is a solve's outcome.
func flowSolved(s *ChallengeSolve) flowOutcome {
	if s.StrongInput {
		return flowStrong
	}
	return flowWeak
}

// noteFlowSpared books a client a mechanism's own rule left out (the
// decision path: the dedupe is tested before anything is resolved).
func noteFlowSpared(m, host, ip string, at time.Time) {
	host = flowHost(host)
	if host == "" || ip == "" || challengeFlow.booked(m, flowSpared, host, ip, at) {
		return
	}
	id := verifyRejectIdentity(ip)
	challengeFlow.note([]string{m}, flowSpared, flowClient{host: host, ip: ip, cc: id.CountryISO, asn: id.ASN, asnName: id.ASNName}, at)
}

// ── What is on ──────────────────────────────────────────────────────────────

// FlowMechanism names one mechanism and says what it does now: on (it acts),
// log (its shadow only) or off.
type FlowMechanism struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	What  string `json:"what"`
	State string `json:"state"`
	Key   string `json:"key,omitempty"` // the [webdetector] keys that switch it
	// What is not counted for it, so an absent count is unknown, not 0:
	// NoMet, how many met it; NoWould, what its shadow or its off switch
	// would have caught.
	NoMet   bool `json:"no_met,omitempty"`
	NoWould bool `json:"no_would,omitempty"`
}

func flowState(on, shadow bool) string {
	switch {
	case on:
		return "on"
	case shadow:
		return "log"
	}
	return "off"
}

func flowMechanisms() []FlowMechanism {
	challengeV2.mu.RLock()
	v2, unsolicited := challengeV2.enabled, challengeV2.unsolicited
	challengeV2.mu.RUnlock()
	// The button has three switches: the would_ask rules, the fallback of a
	// reject and the under-attack step. (A cfm-web "Challenge + click" policy
	// asks with all three off; it is the operator's own, and counted.)
	challengeV2Fallback.mu.RLock()
	ask := challengeV2Fallback.mode != fallbackOff
	challengeV2Fallback.mu.RUnlock()
	challengeConfirm.mu.RLock()
	ask = ask || challengeConfirm.mode != confirmModeOff
	challengeConfirm.mu.RUnlock()
	ask = v2 && (ask || confirmAskOn.Load())
	fpPolicies.mu.RLock()
	fp := fpPolicies.enabled
	fpPolicies.mu.RUnlock()
	list := proxyipfilter.ChallengeMode()
	groups := challengeGroupShadowOn.Load()
	out := []FlowMechanism{
		{flowAll, "All challenges", "Every challenge, each client once.", "on", "", false, false},
		{srcVhost, "Vhost challenge", "The whole vhost is challenged: automatic, manual or configured.", "on", "", false, false},
		{srcGroup, "Group challenge (G3)", "A client that matches a live farm group and shows both connection signs.", flowState(groups && groupArmOn.Load(), groups), "CHALLENGE_GROUP_ARM", false, false},
		{srcCrowd, "Crowd challenge", "Many addresses with one exact browser on one site, loading none of its files; only they are challenged.", flowState(distributedVhostOn.Load() && crowdArmOn.Load(), distributedVhostOn.Load()), "CHALLENGE_CROWD_ARM", false, false},
		{tellNameOSLie, "False system (os_lie)", "The browser names a system that its fonts, voices, connection and clock contradict.", flowState(v2 && osLieOn.Load(), v2), "CHALLENGE_V2_OS_LIE", true, false},
		{flowSegment, "Segment arm", "Under an automatic vhost challenge, networks with real customers are spared.", flowState(armSegmentOn.Load(), false), "CHALLENGE_VHOST_SEGMENT", true, false},
		{flowAsk, "Continue button", "A solve that looks unsure is asked for one click.", flowState(ask, false), "CHALLENGE_V2_CONFIRM_ASK, CHALLENGE_V2_FALLBACK, CHALLENGE_V2_CONFIRM", true, false},
		{flowForm, "Form arm", "An abused form's POSTs are challenged for a day.", flowState(formArmOn.Load(), false), "CHALLENGE_V2_AUTO_FORM", false, false},
		{srcRule, "Traffic rule", "An operator's rule with a challenge action.", "on", "", false, false},
		{srcWAF, "WAF rule", "A WAF rule answered with the challenge.", "on", "", false, false},
		{srcIP, "Address challenge", "A detector challenged the address.", "on", "", false, false},
		{srcFP, "Fingerprint policy", "An operator's policy on a TLS fingerprint.", flowState(fp, false), "FP_POLICY", true, false},
		{srcGeo, "Country / network policy", "An operator's policy on a country, ASN or address.", flowState(fp, false), "FP_POLICY", false, false},
		{srcList, "Challenge list", "A blocklist feed marked challenge (Tor exits).", flowState(list == "enforce", list == "log"), "LIST_CHALLENGE", false, false},
		{flowUnsolicited, "Unsolicited solve", "A solve no challenge covered: a farm collecting cookies, or an expired page.", flowState(v2 && unsolicited, false), "CHALLENGE_V2_UNSOLICITED", true, false},
	}
	for i := range out {
		out[i].NoWould = out[i].ID != tellNameOSLie // the only one that books would
	}
	return out
}

// ── API and file ────────────────────────────────────────────────────────────

// FlowHour is one hour. An hour missing from the answer was not counted
// (the daemon was down, or it is older than the store): unknown, not zero.
type FlowHour struct {
	Hour    time.Time `json:"hour"`
	Open    bool      `json:"open,omitempty"`    // still being counted
	Partial bool      `json:"partial,omitempty"` // the daemon started in it
	Folded  uint64    `json:"folded,omitempty"`  // counts put under (other)
	Dropped uint64    `json:"dropped,omitempty"` // times nothing was counted: the dedupe was full
	Rows    []FlowRow `json:"rows"`
}

// snapshot is the last n hours, oldest first, the current one included.
func (s *flowStore) snapshot(n int) []FlowHour {
	s.mu.Lock()
	now := s.clock()
	cur := now.Unix() / 3600
	s.hourLocked(now) // a quiet hour is counted too: present, empty
	out := make([]FlowHour, 0, len(s.hours))
	closed := map[int]map[flowKey]*FlowRow{}
	for h, fh := range s.hours {
		if h <= cur-int64(n) || h > cur {
			continue
		}
		if h < cur-1 {
			fh.close()
		}
		o := FlowHour{Hour: time.Unix(h*3600, 0).UTC(), Open: h == cur, Partial: fh.partial, Folded: fh.folded, Dropped: fh.dropped, Rows: make([]FlowRow, 0, len(fh.rows))}
		if fh.closed {
			closed[len(out)] = fh.rows // copied below, outside the lock the ingest waits on
		} else {
			for _, r := range fh.rows {
				o.Rows = append(o.Rows, *r)
			}
		}
		out = append(out, o)
	}
	s.mu.Unlock()
	for i, rows := range closed {
		for _, r := range rows {
			out[i].Rows = append(out[i].Rows, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hour.Before(out[j].Hour) })
	for i := range out {
		sortFlowRows(out[i].Rows)
	}
	return out
}

func sortFlowRows(rows []FlowRow) {
	sort.Slice(rows, func(i, j int) bool {
		a, b := &rows[i], &rows[j]
		if a.M != b.M {
			return a.M < b.M
		}
		if a.D != b.D {
			return a.D < b.D
		}
		if x, y := a.size(), b.size(); x != y {
			return x > y
		}
		return a.V < b.V
	})
}

// sumFlow adds hours up and keeps the top rows of each mechanism and
// dimension. A client counts once an hour, so a sum is client-hours.
func sumFlow(hours []FlowHour, top int) []FlowRow {
	m := map[flowKey]*FlowRow{}
	for _, h := range hours {
		for _, r := range h.Rows {
			k := flowKey{r.M, r.D, r.V}
			t := m[k]
			if t == nil {
				t = &FlowRow{M: r.M, D: r.D, V: r.V, N: r.N}
				m[k] = t
			}
			for o := flowOutcome(0); o < flowOutcomes; o++ {
				*t.at(o) += *r.at(o)
			}
		}
	}
	all := make([]FlowRow, 0, len(m))
	for _, r := range m {
		all = append(all, *r)
	}
	sortFlowRows(all)
	out, n := all[:0], 0
	for i, r := range all {
		if i > 0 && (all[i-1].M != r.M || all[i-1].D != r.D) {
			n = 0
		}
		if n++; n <= top {
			out = append(out, r)
		}
	}
	return out
}

type flowFile struct {
	Version int        `json:"version"`
	Saved   time.Time  `json:"saved"`
	Hours   []FlowHour `json:"hours"`
}

// SaveChallengeFlow writes the store to ChallengeFlowPath atomically. Before
// LoadChallengeFlow has run it saves nothing (as SaveAsnRep).
func SaveChallengeFlow() error {
	if !challengeFlow.loaded.Load() {
		return nil
	}
	b, err := json.Marshal(flowFile{Version: flowSaveVers, Saved: time.Now().UTC(), Hours: challengeFlow.snapshot(flowHours)})
	if err != nil {
		return err
	}
	return writeFileAtomic(ChallengeFlowPath, ".challenge_flow-*.json", b)
}

// LoadChallengeFlow reads ChallengeFlowPath (start); a missing file is an
// empty store. A file that cannot be read leaves the store unloaded, so no
// save replaces it; a corrupt one is replaced by the first save.
func LoadChallengeFlow() (int, error) {
	removeStaleTemps(ChallengeFlowPath, ".challenge_flow-*.json")
	b, err := os.ReadFile(ChallengeFlowPath)
	if os.IsNotExist(err) {
		challengeFlow.loaded.Store(true)
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer challengeFlow.loaded.Store(true)
	var f flowFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, fmt.Errorf("challenge_flow: %w", err)
	}
	if f.Version != flowSaveVers {
		return 0, fmt.Errorf("challenge_flow version %d, want %d", f.Version, flowSaveVers)
	}
	return challengeFlow.restore(f.Hours, f.Saved), nil
}

// restore adds saved hours to the store (rows counted since the start are
// kept). The hour the last process stopped in, and the one this process
// started in, are partial.
func (s *flowStore) restore(hours []FlowHour, saved time.Time) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.clock().Unix() / 3600
	if s.first == 0 {
		s.first = cur
	}
	for _, h := range hours {
		k := h.Hour.Unix() / 3600
		if k <= cur-flowHours || k > cur {
			continue
		}
		fh := s.hours[k]
		if fh == nil {
			fh = newFlowHour(false)
			s.hours[k] = fh
		} else if fh.closed {
			continue // never written again
		}
		fh.partial = fh.partial || h.Partial || k >= saved.Unix()/3600
		fh.folded += h.Folded
		fh.dropped += h.Dropped
		for _, r := range h.Rows {
			key := flowKey{r.M, r.D, r.V}
			if old := fh.rows[key]; old != nil {
				for o := flowOutcome(0); o < flowOutcomes; o++ {
					*old.at(o) += *r.at(o)
				}
			} else if b := flowBudget(r.M, r.D); b == "" || fh.spent[b] < 2*flowRowCap[b] {
				fh.rows[key] = &r
				fh.spent[b]++
			}
		}
		n++
	}
	return n
}

// handleChallengeFlow is GET /api/v1/webdet/challenge_flow[?hours=N][&sum=1
// [&top=N]]: the last N hours (default 2, at most 26), hour by hour, or added
// up with the top rows of each mechanism and dimension. Admin/loopback only:
// the counts are of every tenant's vhosts and clients.
func (e *Engine) handleChallengeFlow(w http.ResponseWriter, r *http.Request) {
	if !RequireAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	hours, top := 2, 20
	if v, err := strconv.Atoi(strings.TrimSpace(q.Get("hours"))); err == nil && v > 0 {
		hours = min(v, flowHours)
	}
	if v, err := strconv.Atoi(strings.TrimSpace(q.Get("top"))); err == nil && v > 0 {
		top = min(v, 500)
	}
	snap := challengeFlow.snapshot(hours)
	resp := map[string]any{
		"mechanisms": flowMechanisms(),
		"loaded":     challengeFlow.loaded.Load(),
		"unit":       "a client (ipkey.Client) once per hour, vhost, mechanism and outcome; rows of different mechanisms never add up; an absent count is 0 (met where no_met, would where no_would: not counted), an absent hour was not counted",
	}
	if q.Get("sum") == "1" {
		resp["rows"] = sumFlow(snap, top)
		for i := range snap {
			snap[i].Rows = []FlowRow{}
		}
	}
	resp["hours"] = snap
	writeJSON(w, http.StatusOK, resp)
}

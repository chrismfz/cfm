package paneltakeover

// engine.go — sessions and their judgment (docs/panel-takeover.md).
//
// A cPanel session is a security token (/cpsessN/) of one login. Its client
// and its country are those of its first request; the account it belongs to
// is the login's user. A session is judged once, against the account's
// history as it stood when the session started:
//
//   - novelty: a country the account has not logged in from within
//     HISTORY_DAYS, or, for an account whose every login came from one
//     network on ASN_MIN_DAYS days or more, another network. An account with
//     fewer than MIN_HISTORY_DAYS days of history is not judged: a new or
//     rarely used account has no "usual" yet.
//   - risky actions within WINDOW of the session's start (actions.go).
//
// Novelty alone is no finding (travel, a VPN): only novelty followed by a
// risky action is. A novel session that did nothing risky within its window
// is then learned, like any other (the owner abroad); a session that became
// a finding never is, so a thief who comes back is still somewhere new.
//
// The engine runs on the logs' own clock: every time it compares comes from
// a log line, or from Tick's now (the wall clock in the daemon, the last
// line's time in a replay).

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"cfm/internal/ipkey"
)

// Config is the engine's half of the [panel_takeover] section.
type Config struct {
	Window           time.Duration  // risky actions this long after the session's start count
	HistoryDays      int            // the history's memory
	MinHistoryDays   int            // an account with fewer days of history is not judged
	ASNMinDays       int            // a single-network history this long makes a new network novel (0 = off)
	AllowNets        []netip.Prefix // clients never judged nor learned (the operator's office)
	SkipRootTransfer bool           // a session root opened from WHM (xfercpanel) is the operator's own
}

func (c *Config) defaults() {
	if c.Window <= 0 {
		c.Window = 15 * time.Minute
	}
	if c.HistoryDays <= 0 {
		c.HistoryDays = 365
	}
	if c.MinHistoryDays <= 0 {
		c.MinHistoryDays = 3
	}
}

const (
	// grace: a session's window is closed this long after its end, so the
	// body facts of its last upload (another log, read in the same tick or
	// the next) are in.
	grace = time.Minute
	// sessionIdle: a session with no request this long is forgotten.
	sessionIdle = 2 * time.Hour
	// linkKeep / pwKeep / uploadKeep: how long the join tables keep a line.
	linkKeep   = 10 * time.Minute
	pwKeep     = 2 * time.Minute
	uploadKeep = sessionIdle
	// bounds on the in-memory tables (a flood must not grow memory)
	maxSessions = 20000
	maxLinks    = 5000
	maxPw       = 5000
	maxUploads  = 5000
	// maxActions per session kept for the finding
	maxActions = 50
	// Type is the detection_history event type (at most 32 characters:
	// cfm-web ingests it).
	Type = "panel_takeover"
)

// Session origins: how the session was opened.
const (
	originPassword = "password"     // cPanel's login form
	originAPI      = "api_session"  // WHM's create_user_session (a billing panel's "log in to cPanel", or any WHM API caller)
	originTransfer = "whm_transfer" // opened from WHM (xfercpanel) by root or a reseller
	originLink     = "session_link" // a session=… link session_log did not explain
	originUnknown  = "unknown"      // already open when first seen
)

type action struct {
	At   time.Time
	Kind string
}

type session struct {
	Account, User, Token string
	Client               string // the address
	Key                  string // ipkey.Client: an IPv6 client is its /64
	CC                   string
	ASN                  uint
	Start, Last          time.Time
	Origin, Creator      string
	LinkID               string
	Mailbox              bool

	judgeable bool   // started after the engine began judging
	exempt    string // why it is never judged nor learned
	novelty   string // "country" | "asn" | ""
	hist      view   // the account's history at the start
	actions   []action
	learnedOn int32 // the last day learned (0 = not learned)
	done      bool  // published
	tried     bool  // a publish was attempted (and failed)
	saved     bool  // the store was saved after it was published
}

// Finding is one likely takeover.
type Finding struct {
	Severity  string
	Key       string
	Message   string
	Account   string
	Client    string
	ClientKey string
	Country   string
	ASN       uint
	Origin    string
	Creator   string
	Novelty   string
	Known     []string // the countries the account was known from
	Samples   []string // the risky actions, one line each
	When      time.Time
	// Retry: an earlier publish of this finding failed (the history store
	// did not take it); the notifier already has it.
	Retry bool
}

// Engine judges sessions. Not safe for concurrent use: the detector calls it
// from its one RunOnce.
type Engine struct {
	cfg       Config
	hist      *history
	judgeFrom time.Time
	prunedDay int32 // the day the history was last pruned

	sessions map[string]*session   // token|user
	links    map[string]sessionNew // session_log NEW by session id
	pw       map[string]time.Time  // password logins: user|client key
	uploads  map[string][]upload   // body facts by token
	owners   map[string]ownerSeen  // mailbox domain → account

	// geo places an address (country, ASN); gateway reports a corporate
	// security gateway's network; self an address of this node; ownersOf the
	// cPanel account of each domain. Set by New; tests replace them.
	geo      func(string) (string, uint)
	gateway  func(uint) bool
	self     func(string) bool
	ownersOf func([]string) map[string]string
	// publish delivers a finding; false = retry at the next tick.
	publish func(Finding) bool
}

type ownerSeen struct {
	owner string
	at    time.Time
}

const ownerKeep = time.Hour

func newEngine(cfg Config, h *history, judgeFrom time.Time) *Engine {
	cfg.defaults()
	return &Engine{
		cfg: cfg, hist: h, judgeFrom: judgeFrom,
		sessions: map[string]*session{}, links: map[string]sessionNew{},
		pw: map[string]time.Time{}, uploads: map[string][]upload{}, owners: map[string]ownerSeen{},
		geo: func(string) (string, uint) { return "", 0 }, gateway: func(uint) bool { return false },
		self: func(string) bool { return false }, ownersOf: func([]string) map[string]string { return nil },
		publish: func(Finding) bool { return true },
	}
}

// OnSessionLine takes one session_log line.
func (e *Engine) OnSessionLine(line string) {
	s, ok := parseSessionNew(line)
	if !ok {
		return
	}
	if len(e.links) >= maxLinks {
		e.pruneLinks(s.At, true)
	}
	e.links[s.ID] = s
}

// OnBodyLine takes one body facts line.
func (e *Engine) OnBodyLine(line string) {
	if !strings.Contains(line, "/cpsess") {
		return
	}
	u, ok := parseBodyFacts(line)
	if !ok || len(u.Files) == 0 {
		return
	}
	if len(e.uploads) >= maxUploads {
		e.pruneUploads(u.At, true)
	}
	if l := e.uploads[u.Token]; len(l) < maxActions {
		e.uploads[u.Token] = append(l, u)
	}
}

// OnAccessLine takes one access_log line.
func (e *Engine) OnAccessLine(line string) {
	// most lines are a session's static assets: no token, no login
	if !strings.Contains(line, "/cpsess") && !strings.Contains(line, "/login/") {
		return
	}
	r, ok := parseAccess(line)
	if !ok || r.Client == "" || r.User == "" {
		return
	}
	if r.Port == 2086 || r.Port == 2087 {
		return // WHM: a reseller's or root's own session, not an account's
	}
	ck := ipkey.Client(r.Client)
	if r.Token == "" {
		if isPasswordLogin(r) {
			if len(e.pw) >= maxPw {
				e.prunePw(r.At, true)
			}
			e.pw[r.User+"|"+ck] = r.At
		}
		return
	}
	key := r.Token + "|" + r.User
	s := e.sessions[key]
	if s == nil {
		s = e.startSession(r, ck)
		if s == nil {
			return
		}
		e.sessions[key] = s
	} else if l, ok := parseLoginLink(r); ok && s.Origin == originUnknown {
		e.setLinkOrigin(s, l)
	}
	if r.At.After(s.Last) {
		s.Last = r.At
	}
	// a session open for days counts each day it is used
	if s.learnedOn != 0 && dayNum(r.At) > s.learnedOn {
		e.learn(s, r.At)
	}
	if s.Mailbox {
		return
	}
	if k := classify(r); k != "" && !r.At.Before(s.Start) && r.At.Sub(s.Start) <= e.cfg.Window && len(s.actions) < maxActions {
		s.actions = append(s.actions, action{At: r.At, Kind: k})
	}
}

func (e *Engine) startSession(r request, ck string) *session {
	s := &session{User: r.User, Token: r.Token, Client: r.Client, Key: ck, Start: r.At, Last: r.At, Origin: originUnknown}
	if i := strings.LastIndexByte(r.User, '@'); i >= 0 {
		s.Mailbox = true
		s.Account = e.ownerOf(strings.ToLower(r.User[i+1:]), r.At)
	} else {
		s.Account = r.User
	}
	if s.Account == "" {
		return nil // a mailbox of a domain no account owns here
	}
	if len(e.sessions) >= maxSessions {
		e.evictSession()
	}
	if e.self(r.Client) {
		s.exempt = "self"
	} else if a, err := netip.ParseAddr(r.Client); err == nil {
		for _, p := range e.cfg.AllowNets {
			if p.Contains(a.Unmap()) {
				s.exempt = "allow_nets"
				break
			}
		}
	}
	cc, asn := e.geo(r.Client)
	if e.gateway(asn) {
		cc = "" // a corporate gateway's exit: no place
	}
	s.CC, s.ASN = cc, asn
	if l, ok := parseLoginLink(r); ok {
		e.setLinkOrigin(s, l)
	} else if at, ok := e.pw[r.User+"|"+ck]; ok && !r.At.Before(at) && r.At.Sub(at) <= pwKeep {
		s.Origin = originPassword
	}
	if s.Origin == originTransfer && s.Creator == "root" && e.cfg.SkipRootTransfer {
		s.exempt = "root_transfer"
	}
	if _, ok := e.hist.Published[findingKey(s)]; ok {
		s.done = true // published before a restart: never again, never learned
	}
	s.judgeable = !s.Start.Before(e.judgeFrom) && !s.Mailbox && s.exempt == "" && !s.done
	s.hist = e.hist.view(s.Account)
	if s.judgeable {
		s.novelty = e.novelty(s)
	}
	if s.novelty == "" && s.exempt == "" {
		e.learn(s, r.At)
	}
	return s
}

// setLinkOrigin explains a session=… login link: session_log's NEW line for
// the session id says who made it and how.
func (e *Engine) setLinkOrigin(s *session, l loginLink) {
	s.LinkID = l.ID
	s.Origin = originLink
	if l.APICreate {
		s.Origin = originAPI
	}
	if n, ok := e.links[l.ID]; ok {
		s.Creator = n.Creator
		switch {
		case n.Method == "create_user_session":
			s.Origin = originAPI
		case n.Method == "handle_auth_transfer" && strings.HasPrefix(n.Path, "xfer"):
			s.Origin = originTransfer
		}
	}
	if s.Origin == originTransfer && s.Creator == "root" && e.cfg.SkipRootTransfer {
		s.exempt = "root_transfer"
		s.judgeable, s.novelty = false, ""
	}
}

// novelty judges a session's place against the account's history.
func (e *Engine) novelty(s *session) string {
	v := s.hist
	if v.Days < e.cfg.MinHistoryDays {
		return ""
	}
	if s.CC != "" && len(v.Countries) > 0 && v.CCDays[s.CC] == 0 {
		return "country"
	}
	if s.ASN != 0 {
		if one := v.singleASN(e.cfg.ASNMinDays); one != "" && one != asnKey(s.ASN) {
			return "asn"
		}
	}
	return ""
}

// learn records the session's day and place in the account's history. A
// mailbox's session (webmail) counts the day, but never teaches the account
// a new country or network: a thief opens webmail too (2026-12-21), and a
// mailbox's user abroad is not the account's owner.
func (e *Engine) learn(s *session, at time.Time) {
	if s.exempt != "" || s.done {
		return
	}
	cc, asn := s.CC, s.ASN
	if s.Mailbox {
		if a := e.hist.Accounts[s.Account]; a == nil {
			cc, asn = "", 0
		} else {
			if a.CC[cc] == nil {
				cc = ""
			}
			if a.ASN[asnKey(asn)] == nil {
				asn = 0
			}
		}
	}
	e.hist.learn(s.Account, cc, asn, at)
	s.learnedOn = dayNum(at)
}

// Tick judges the open sessions at now, publishes what is due and forgets
// what is old.
func (e *Engine) Tick(now time.Time) {
	for key, s := range e.sessions {
		closeAt := s.Start.Add(e.cfg.Window + grace)
		if s.novelty != "" && !s.done {
			sev := e.severity(s)
			if sev != "" && len(s.actions) > 0 && (sev == "critical" || !now.Before(closeAt)) {
				f := e.finding(s, sev)
				f.Retry = s.tried
				s.tried = true
				if e.publish(f) {
					s.done = true
					e.hist.Published[f.Key] = now.Unix()
					e.hist.dirty = true // save soon: a restart must not publish it again
				}
			}
		}
		if s.novelty != "" && !s.done && s.learnedOn == 0 && !now.Before(closeAt) && (len(s.actions) == 0 || e.severity(s) == "") {
			e.learn(s, s.Start) // a new place, nothing risky: the owner abroad
		}
		if now.Sub(s.Last) > sessionIdle {
			delete(e.sessions, key)
		}
	}
	if d := dayNum(now); d != e.prunedDay {
		e.hist.prune(now, e.cfg.HistoryDays)
		e.prunedDay = d
	}
	e.pruneLinks(now, false)
	e.prunePw(now, false)
	e.pruneUploads(now, false)
	for d, o := range e.owners {
		if now.Sub(o.at) > ownerKeep || o.at.After(now.Add(ownerKeep)) {
			delete(e.owners, d)
		}
	}
}

// severity: critical for an executable file uploaded from a new country;
// warning for any other risky action from a new country, or an executable
// upload from a new network in a known country. A new network with no
// executable upload is nothing: the December 2026 replay on orion had a
// Greek customer between two Greek ISPs uploading files twice in three
// weeks, the only two findings of the kind. "" = no finding.
func (e *Engine) severity(s *session) string {
	exec := len(e.execUploads(s)) > 0
	switch {
	case s.novelty == "country" && exec:
		return "critical"
	case s.novelty == "country" || exec:
		return "warning"
	}
	return ""
}

// execUploads lists the executable files the session's uploads carried
// (body facts of its token, from its client, within its window).
func (e *Engine) execUploads(s *session) []filePart {
	var out []filePart
	for _, u := range e.uploads[s.Token] {
		if u.Client != s.Client || u.At.Before(s.Start.Add(-grace)) || u.At.After(s.Start.Add(e.cfg.Window+grace)) {
			continue
		}
		for _, f := range u.Files {
			if f.executable() {
				out = append(out, f)
			}
		}
	}
	return out
}

func (e *Engine) finding(s *session, sev string) Finding {
	f := Finding{
		Severity: sev, Key: findingKey(s),
		Account: s.Account, Client: s.Client, ClientKey: s.Key, Country: s.CC, ASN: s.ASN,
		Origin: s.Origin, Creator: s.Creator, Novelty: s.novelty, Known: s.hist.Countries, When: s.Start,
	}
	place := s.CC
	if place == "" {
		place = "unknown country"
	}
	if s.ASN != 0 {
		place += ", " + asnKey(s.ASN)
	}
	who := s.Client
	if s.Key != s.Client {
		who += " (" + s.Key + ")"
	}
	var why string
	if s.novelty == "country" {
		why = fmt.Sprintf("a country this account has not logged in from in %d days (it did from %s, on %d days)",
			e.cfg.HistoryDays, knownText(s.hist), s.hist.Days)
	} else {
		why = fmt.Sprintf("a network this account has not logged in from (every login in %d days came from %s, on %d days)",
			e.cfg.HistoryDays, s.hist.singleASN(e.cfg.ASNMinDays), s.hist.Days)
	}
	head := fmt.Sprintf("%s: cPanel session from %s (%s), %s; %s at %s UTC",
		s.Account, who, place, why, originText(s), s.Start.UTC().Format("2006-01-02 15:04:05"))
	// what it did, by kind, in the order first done
	counts, order := map[string]int{}, []string{}
	for _, a := range s.actions {
		if counts[a.Kind] == 0 {
			order = append(order, a.Kind)
		}
		counts[a.Kind]++
		f.Samples = append(f.Samples, fmt.Sprintf("%s %s", a.At.UTC().Format("15:04:05"), actionLabels[a.Kind]))
	}
	var did []string
	for _, k := range order {
		t := actionLabels[k]
		if counts[k] > 1 {
			t += fmt.Sprintf(" (%d×)", counts[k])
		}
		if k == actUpload {
			if ex := e.execUploads(s); len(ex) > 0 {
				t += " — " + execText(ex)
			}
		}
		did = append(did, t)
	}
	f.Message = clip(fmt.Sprintf("%s; within %s it %s — a likely account takeover (shadow: nothing was blocked)",
		head, durText(e.cfg.Window), strings.Join(did, ", ")))
	return f
}

func findingKey(s *session) string { return "panel:takeover:" + s.Account + ":" + s.Token }

func knownText(v view) string {
	if len(v.Countries) == 0 {
		return "no known country"
	}
	parts := make([]string, 0, len(v.Countries))
	for _, cc := range v.Countries {
		parts = append(parts, fmt.Sprintf("%s %dd", cc, v.CCDays[cc]))
	}
	return strings.Join(parts, ", ")
}

func originText(s *session) string {
	by := ""
	if s.Creator != "" {
		by = " by " + s.Creator
	}
	switch s.Origin {
	case originPassword:
		return "opened with the account's password"
	case originAPI:
		return "opened through WHM's create_user_session API" + by + " (a billing panel's or WHM's \"log in to cPanel\")"
	case originTransfer:
		return "opened from WHM" + by
	case originLink:
		return "opened from a session link"
	}
	return "already open when first seen"
}

// execText: "executable files: .php (php: php_tag, sg_server, …)".
func execText(ex []filePart) string {
	exts, marks := map[string]bool{}, map[string]bool{}
	for _, f := range ex {
		x := "." + f.Ext
		if f.Ext == "" {
			x = "(no extension)"
		}
		if f.Class != "" && f.Class != "-" {
			x += " " + f.Class
		}
		exts[x] = true
		for _, m := range f.Markers {
			marks[m] = true
		}
	}
	t := fmt.Sprintf("%d executable file(s): %s", len(ex), strings.Join(sortedKeys(exts), ", "))
	if len(marks) > 0 {
		t += " [" + strings.Join(sortedKeys(marks), " ") + "]"
	}
	return t
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func durText(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	return d.String()
}

// clip bounds a message (the history row and the alert travel to cfm-web).
func clip(s string) string {
	const max = 1500
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

// ownerOf is the cPanel account owning a mailbox's domain ("" for none),
// cached for ownerKeep.
func (e *Engine) ownerOf(dom string, now time.Time) string {
	if o, ok := e.owners[dom]; ok {
		return o.owner
	}
	owner := e.ownersOf([]string{dom})[dom]
	e.owners[dom] = ownerSeen{owner: owner, at: now}
	return owner
}

func (e *Engine) evictSession() {
	oldest := ""
	for k, s := range e.sessions {
		if oldest == "" || s.Last.Before(e.sessions[oldest].Last) {
			oldest = k
		}
	}
	delete(e.sessions, oldest)
}

func (e *Engine) pruneLinks(now time.Time, all bool) {
	for k, s := range e.links {
		if all || now.Sub(s.At) > linkKeep {
			delete(e.links, k)
		}
	}
}

func (e *Engine) prunePw(now time.Time, all bool) {
	for k, at := range e.pw {
		if all || now.Sub(at) > pwKeep {
			delete(e.pw, k)
		}
	}
}

func (e *Engine) pruneUploads(now time.Time, all bool) {
	for k, l := range e.uploads {
		if all || (len(l) > 0 && now.Sub(l[len(l)-1].At) > uploadKeep) {
			delete(e.uploads, k)
		}
	}
}

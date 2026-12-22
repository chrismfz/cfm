package takeover

// engine.go — sessions and their judgment (docs/account-takeover.md).
//
// A session is one login of one client: a cPanel security token
// (/cpsessN/), or one user's ssh or FTP logins from one client (login.go).
// Its place is its first request's. It is judged once, against that login's
// history as it stood when the session started:
//
//   - novelty: a country it was not used from within HISTORY_DAYS; for
//     cPanel also, when every login came from one network on ASN_MIN_DAYS
//     days or more, another network. A login with fewer than
//     MIN_HISTORY_DAYS days from a known place is not judged: a new or
//     rarely used one has no "usual" yet.
//   - what it did within WINDOW of its start (actions.go). For cPanel and
//     FTP that is a risky action; an ssh login is a shell, so it is its own.
//
// Novelty alone is no finding (travel, a VPN). A session from a new place
// that did nothing risky within its window is learned, like any other (the
// owner abroad); one that became a finding never is, nor is any other from
// its country while the finding is fresh or on its way, so a thief who comes
// back is still somewhere new. An open session from a new place survives a
// restart (snapshot / resume).
//
// The engine runs on the logs' own clock: every time it compares comes from
// a log line, or from Tick's now (the wall clock in the daemon, the last
// line's time in a replay).

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logins"
)

// Config is the engine's half of the [account_takeover] section.
type Config struct {
	Window           time.Duration  // risky actions this long after the session's start count
	HistoryDays      int            // the history's memory
	MinHistoryDays   int            // an account with fewer days of history is not judged
	ASNMinDays       int            // a single-network history this long makes a new network novel (0 = off)
	AllowNets        []netip.Prefix // clients never judged nor learned (the operator's office)
	SkipRootTransfer bool           // a session root opened from WHM (xfercpanel) is the operator's own
	LearnDays        int            // ssh keys are only learned this long after the first one seen
	SSH, FTP, Mail   bool           // take these services' logins (internal/logins)
	WordPress        bool           // the same for WordPress sites' logins
	// WPHome: countries (ISO codes) a WordPress login is never new from: the
	// site's owner, its developers and the host are there, and the edge knows
	// no user name to tell them apart by.
	WPHome map[string]bool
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

// svcCPanel is a cPanel session's service (the others are internal/logins').
const svcCPanel = "cpanel"

const (
	// grace: a session's window is closed this long after its end, so the
	// body facts of its last upload (another log, read in the same tick or
	// the next) are in.
	grace = time.Minute
	// sessionIdle: a session with no request this long is forgotten.
	sessionIdle = 2 * time.Hour
	// uploadMatch: body facts describe an upload the access_log shows
	// answered this close to them (two logs, two programs' clocks; a slow
	// upload). A refused one has no such line.
	uploadMatch = 2 * time.Minute
	uploadNear  = 5 * time.Second // as good as sure: matched at once
	// linkKeep / pwKeep / uploadKeep: how long the join tables keep a line.
	linkKeep   = 10 * time.Minute
	pwKeep     = 2 * time.Minute
	uploadKeep = 10 * time.Minute
	// bounds on the in-memory tables (a flood must not grow memory)
	maxSessions = 20000
	maxLinks    = 5000
	maxPw       = 5000
	maxUploads  = 5000
	maxFacts    = 1000 // per token
	// maxActions per session kept for the finding
	maxActions = 50
	// Type is the detection_history event type (at most 32 characters:
	// cfm-web ingests it).
	Type = "account_takeover"
)

// Session origins: how the session was opened.
const (
	originPassword = "password"     // cPanel's login form
	originAPI      = "api_session"  // WHM's create_user_session (a billing panel's "log in to cPanel", or any WHM API caller)
	originTransfer = "whm_transfer" // opened from WHM (xfercpanel) by root or a reseller
	originLink     = "session_link" // a session=… link session_log did not explain
	originUnknown  = "unknown"      // already open when first seen
	originCall     = "api_call"     // calls with no session: the password sent along, or a cPanel API token
)

// credAPI is the credential of calls with no session. The log does not say
// which it was, so they are kept apart from the password's places, as an
// automation's ssh key is.
const credAPI = "api"

type action struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
}

// session is one login of one client. The exported fields are what a restart
// keeps of an open one from a new place (history.Open).
type session struct {
	Service string `json:"service"` // svcCPanel, logins.SSH, logins.FTP, logins.WordPress
	// Account is who the finding is about: the cPanel account or system
	// user, an FTP virtual user's owner when known. Principal is whose
	// history the login is judged against and teaches.
	Account   string    `json:"account"`
	Principal string    `json:"principal"`
	User      string    `json:"user"`
	Token     string    `json:"token,omitempty"`
	Cred      string    `json:"cred,omitempty"`   // an ssh key's fingerprint; "" = the password
	Method    string    `json:"method,omitempty"` // ssh: how it authenticated
	Client    string    `json:"client"`           // the address
	Key       string    `json:"key"`              // ipkey.Client: an IPv6 client is its /64
	CC        string    `json:"cc,omitempty"`
	ASN       uint      `json:"asn,omitempty"`
	Start     time.Time `json:"start"`
	Last      time.Time `json:"last"`
	Origin    string    `json:"origin,omitempty"`
	Creator   string    `json:"creator,omitempty"`

	ID     string `json:"id"`                // its key in Engine.sessions
	LinkID string `json:"link_id,omitempty"` // the session= link it was opened with

	NewPlace bool     `json:"new_place,omitempty"` // not one the login is known from: learned only once quiet
	Novelty  string   `json:"novelty,omitempty"`   // "country" | "asn" | "": judged
	NewKey   bool     `json:"new_key,omitempty"`   // ssh: a key this login never used
	Actions  []action `json:"actions,omitempty"`
	// Files are the executable files it uploaded: over FTP, or to cPanel when
	// a body fact matched an answered upload (pair)
	Files []filePart `json:"files,omitempty"`
	// Admin: WordPress served it an admin page. Only such a login teaches a
	// place: a shop's customers log in at the same form.
	Admin bool `json:"admin,omitempty"`
	// Answered: the uploads cPanel answered, no body fact matched yet
	Answered  []time.Time `json:"answered,omitempty"`
	Done      bool        `json:"done,omitempty"`       // published, or part of a published incident
	LearnedOn int32       `json:"learned_on,omitempty"` // the last day learned (0 = not learned)

	exempt string // why it is never judged nor learned
	hist   view   // the history at the start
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
	Service   string // cpanel, ssh, ftp, wordpress
	User      string // the login name (an FTP virtual user differs from Account)
	Origin    string
	Creator   string
	Novelty   string
	Known     []string // the countries the login was known from
	Also      []string // what else the client did on the account ("webmail info@…")
	Samples   []string // the risky actions, one line each
	When      time.Time
}

// Engine judges sessions. Not safe for concurrent use: the detector calls it
// from its one RunOnce.
type Engine struct {
	cfg       Config
	hist      *history
	judgeFrom time.Time
	prunedDay int32 // the day the history was last pruned
	unsaved   bool  // something a restart must not lose happened since the last save
	// seedSkip: tokens of the old logs whose session WHM handed over: who
	// opened them is no longer known, so they teach nothing
	seedSkip map[string]bool

	sessions map[string]*session // token|user, or service|user|client|key
	// recent: account → "service|user|client" → when: what else the client
	// of a finding did (activity)
	recent  map[string]map[string]time.Time
	links   map[string]sessionNew // session_log NEW by session id
	pw      map[string]time.Time  // password logins: user|client key
	uploads map[string][]upload   // body facts by token
	owners  map[string]ownerSeen  // mailbox domain → account

	// geo places an address (country, ASN); gateway reports a corporate
	// security gateway's network; self an address of this node; ownersOf the
	// cPanel account of each domain. Set by New; tests replace them.
	geo      func(string) (string, uint)
	gateway  func(uint) bool
	self     func(string) bool
	ownersOf func([]string) map[string]string
	// hijacked lists the mailboxes with an open mail_hijack finding.
	hijacked func() []string
	// publish hands a finding to the notifier and the log, once.
	publish func(Finding)
	// record writes a detection_history row; false = not taken, tried again
	// (history.Rows).
	record func(row) bool
	// waiting: session= links session_log has not explained yet → session ID
	waiting map[string]string
	// lastLine is the time of the last access_log line read: the engine's
	// clock while a backlog is read (detector.go)
	lastLine time.Time
}

type ownerSeen struct {
	owner string
	at    time.Time
}

const (
	ownerKeep     = time.Hour
	ownerMissKeep = time.Minute
)

func newEngine(cfg Config, h *history, judgeFrom time.Time) *Engine {
	cfg.defaults()
	return &Engine{
		cfg: cfg, hist: h, judgeFrom: judgeFrom,
		sessions: map[string]*session{}, links: map[string]sessionNew{},
		pw: map[string]time.Time{}, uploads: map[string][]upload{}, owners: map[string]ownerSeen{},
		geo: func(string) (string, uint) { return "", 0 }, gateway: func(uint) bool { return false },
		self: func(string) bool { return false }, ownersOf: func([]string) map[string]string { return nil },
		recent:   map[string]map[string]time.Time{},
		seedSkip: map[string]bool{},
		hijacked: func() []string { return nil },
		publish:  func(Finding) {},
		record:   func(row) bool { return true },
		waiting:  map[string]string{},
	}
}

// OnSessionLine takes one session_log line.
func (e *Engine) OnSessionLine(line string) {
	s, ok := parseSessionNew(line)
	if !ok {
		return
	}
	if len(e.links) >= maxLinks {
		e.evictLinks()
	}
	e.links[s.ID] = s
	// the login line may have been read first: two logs
	if id, ok := e.waiting[s.ID]; ok {
		if w := e.sessions[id]; w != nil && w.Origin == originLink {
			e.setLinkOrigin(w, loginLink{User: w.User, ID: s.ID})
		}
	}
}

// OnBodyLine takes one body facts line.
func (e *Engine) OnBodyLine(line string) {
	if !strings.Contains(line, " F:") { // no file in it
		return
	}
	u, ok := parseBodyFacts(line)
	if !ok || len(u.Files) == 0 {
		return
	}
	key := u.Token
	if key == "" {
		key = apiPrefix + ipkey.Client(u.Client)
	}
	l, known := e.uploads[key]
	if !known && len(e.uploads) >= maxUploads {
		// anyone can post to an invented token: what no open session is
		// behind goes first, and nothing else
		open := map[string]bool{}
		for _, s := range e.sessions {
			open[factsKey(s)] = true
		}
		for k := range e.uploads {
			if !open[k] {
				delete(e.uploads, k)
			}
		}
		if len(e.uploads) >= maxUploads {
			return
		}
	}
	if len(l) >= maxFacts {
		l = append(l[:0], l[1:]...)
	}
	e.uploads[key] = append(l, u)
}

// apiPrefix marks a client's calls without a session token.
const apiPrefix = "api|"

// factsKey is where the body facts of a session's uploads wait.
func factsKey(s *session) string {
	if s.Token == "" {
		return apiPrefix + s.Key
	}
	return s.Token
}

// OnAccessLine takes one access_log line.
func (e *Engine) OnAccessLine(line string) {
	// most lines are a session's static assets: no token, no login, no call
	if !strings.Contains(line, "/cpsess") && !strings.Contains(line, "/login/") &&
		!strings.Contains(line, "execute/") && !strings.Contains(line, "json-api/") {
		return
	}
	r, ok := parseAccess(line)
	if !ok {
		return
	}
	if r.At.After(e.lastLine) {
		e.lastLine = r.At
	}
	if r.Client == "" || r.User == "" {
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
			return
		}
		// a call with no session: the password sent with it (Basic), or a
		// cPanel API token
		if !strings.HasPrefix(r.Path, "/execute/") && r.Path != "/json-api/cpanel" {
			return
		}
	}
	if i := strings.LastIndexByte(r.User, '@'); i >= 0 {
		// webmail: what a client did, never a place (a thief opens webmail
		// too, 2026-12-21, and a mailbox's user abroad is not the owner)
		if r.At.Before(e.judgeFrom) {
			return // the old logs: nothing to correlate
		}
		if acct := e.ownerOf(strings.ToLower(r.User[i+1:]), r.At); acct != "" {
			e.note(acct, "webmail", r.User, ck, r.At)
		}
		return
	}
	if r.User == "root" {
		return // WHM through its proxy subdomain: root has no cPanel
	}
	key := r.Token + "|" + r.User
	if r.Token == "" {
		key = apiPrefix + r.User + "|" + ck
	}
	s := e.sessions[key]
	if s == nil {
		if r.Status >= 400 {
			return // refused: nobody is in
		}
		s = e.startSession(r, ck, key)
		e.sessions[key] = s
	} else if l, ok := parseLoginLink(r); ok && s.Origin == originUnknown {
		e.setLinkOrigin(s, l)
	}
	e.used(s, r.At)
	e.note(s.Account, svcCPanel, s.User, s.Key, r.At)
	if k := classify(r); k != "" && !r.At.Before(s.Start) && r.At.Sub(s.Start) <= e.cfg.Window {
		e.act(s, action{At: r.At, Kind: k})
		if k == actUpload && s.Novelty != "" && !s.Done {
			if len(s.Answered) >= maxFacts {
				s.Answered = append(s.Answered[:0], s.Answered[1:]...)
			}
			s.Answered = append(s.Answered, r.At)
		}
	}
}

// used notes a session's activity: a session open for days counts each day
// it is used.
func (e *Engine) used(s *session, at time.Time) {
	if at.After(s.Last) {
		s.Last = at
	}
	if s.LearnedOn != 0 && dayNum(at) > s.LearnedOn {
		e.learn(s, at)
	}
	if s.exempt == exemptRoot {
		e.hist.Exempt[s.ID] = s.Last.Unix()
	}
}

// act records what a session did: the first maxActions, and past them the
// first of each kind (50 images must not hide what came after).
func (e *Engine) act(s *session, a action) {
	if len(s.Actions) >= maxActions {
		for _, old := range s.Actions {
			if old.Kind == a.Kind {
				return
			}
		}
	}
	s.Actions = append(s.Actions, a)
	if s.Novelty != "" && !s.Done {
		e.unsaved = true
	}
}

// Why a session is neither judged nor learned.
const (
	exemptSelf = "self"          // the node's own address
	exemptNets = "allow_nets"    // the operator's office
	exemptRoot = "root_transfer" // opened from WHM by root
	exemptSeed = "seed_link"     // an old session handed over by nobody knows whom
)

func (e *Engine) startSession(r request, ck, key string) *session {
	s := &session{ID: key, Service: svcCPanel, User: r.User, Account: r.User, Principal: r.User, Token: r.Token,
		Client: r.Client, Key: ck, Start: r.At, Last: r.At, Origin: originUnknown}
	if r.Token == "" {
		s.Origin, s.Cred = originCall, credAPI
	}
	e.locate(s)
	if l, ok := parseLoginLink(r); ok {
		e.setLinkOrigin(s, l)
		if s.Start.Before(e.judgeFrom) && s.exempt == "" && s.Origin == originLink {
			e.seedSkip[key] = true
		}
	} else if at, ok := e.pw[r.User+"|"+ck]; ok && !r.At.Before(at) && r.At.Sub(at) <= pwKeep {
		s.Origin = originPassword
	}
	if e.seedSkip[key] {
		s.exempt = exemptSeed
	}
	if _, ok := e.hist.Exempt[key]; ok { // the same session, after a pause or a restart
		s.exempt = exemptRoot
	}
	e.begin(s)
	return s
}

// locate finds where a session's client is, and whether it is exempt.
func (e *Engine) locate(s *session) {
	e.exemptByAddress(s)
	s.CC, s.ASN = e.geo(s.Client)
	if e.gateway(s.ASN) {
		s.CC, s.ASN = "", 0 // a corporate gateway's exit: no place, no network
	}
}

func (e *Engine) exemptByAddress(s *session) {
	if e.self(s.Client) {
		s.exempt = exemptSelf
	} else if a, err := netip.ParseAddr(s.Client); err == nil {
		for _, p := range e.cfg.AllowNets {
			if p.Contains(a.Unmap()) {
				s.exempt = exemptNets
				break
			}
		}
	}
}

// begin judges a new session's place. A place the login is known from is
// learned at once, a new one only when the session stayed quiet (Tick).
func (e *Engine) begin(s *session) {
	if len(e.sessions) >= maxSessions {
		e.evictSessions()
	}
	if s.exempt != "" {
		return
	}
	s.hist = e.viewFor(s)
	if s.Service == svcCPanel && s.Start.Before(e.judgeFrom) { // the history being built from the old logs
		e.learn(s, s.Start)
		return
	}
	s.NewKey = s.Service == logins.SSH && s.Cred != "" && !s.hist.Keys[s.Cred]
	s.Novelty = e.novelty(s)
	s.NewPlace = s.Novelty != "" || (s.CC != "" && s.hist.places(s.Cred, s.Service == svcCPanel, e.cfg.MinHistoryDays)[s.CC] == 0)
	if s.NewKey && e.learningKeys(s) {
		s.Novelty = ""
	}
	if s.NewPlace {
		// a shop's customer from abroad is not worth a save: sawAdmin and
		// act ask for one
		e.unsaved = e.unsaved || s.Service != logins.WordPress
	} else {
		e.learn(s, s.Start)
	}
}

// viewFor is the history a session is judged against: an FTP virtual user's
// own and its owner's; a WordPress site's only its own (another password).
func (e *Engine) viewFor(s *session) view {
	v := e.hist.view(s.Principal, s.Start)
	if s.Principal != s.Account && s.Service != logins.WordPress {
		v = v.merge(e.hist.view(s.Account, s.Start))
	}
	return v
}

// learningKeys reports the learn-only days of ssh keys: on the first day
// every deploy key run from abroad would be "a key it never used".
func (e *Engine) learningKeys(s *session) bool {
	if e.hist.FirstKey == 0 {
		e.hist.FirstKey = s.Start.Unix()
	}
	return s.Start.Before(time.Unix(e.hist.FirstKey, 0).AddDate(0, 0, e.cfg.LearnDays))
}

// setLinkOrigin explains a session=… login link: session_log's NEW line for
// the session id says who made it and how.
func (e *Engine) setLinkOrigin(s *session, l loginLink) {
	s.Origin, s.LinkID = originLink, l.ID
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
		s.exempt = exemptRoot
		s.Novelty, s.NewPlace = "", false
		e.hist.Exempt[s.ID] = s.Last.Unix()
		e.unsaved = true
	}
	if s.Origin == originLink && !s.Start.Before(e.judgeFrom) {
		e.waiting[l.ID] = s.ID
	} else {
		delete(e.waiting, l.ID)
	}
}

// novelty judges a session's place against the login's history.
func (e *Engine) novelty(s *session) string {
	cpanel, minDays := s.Service == svcCPanel, e.cfg.MinHistoryDays
	if s.Service == logins.WordPress {
		return e.noveltyWP(s)
	}
	if s.CC == "" || s.hist.days(s.Cred, cpanel, minDays) < minDays {
		return ""
	}
	if s.hist.places(s.Cred, cpanel, minDays)[s.CC] == 0 {
		return "country"
	}
	if cpanel && s.Cred == "" && s.ASN != 0 {
		if one := s.hist.singleASN(e.cfg.ASNMinDays); one != "" && one != asnKey(s.ASN) {
			return "asn"
		}
	}
	return ""
}

// learn records the session's day and place in the login's history.
func (e *Engine) learn(s *session, at time.Time) {
	if s.exempt != "" || s.Done || !s.teaches() {
		return
	}
	if s.CC == "" && s.Cred != "" {
		return // a key seen nowhere in particular is not a known key
	}
	e.hist.learn(s.Principal, s.Cred, s.CC, s.ASN, at)
	s.LearnedOn = dayNum(at)
}

// closeAt is when a session's window has closed. An FTP session's runs from
// its last activity (a client logs in again for every few files), for a day
// at most: one that syncs all day is learned too. A WordPress session's does
// the same: its actions are read for an hour after each login.
func (e *Engine) closeAt(s *session) time.Time {
	if s.Service != logins.FTP && s.Service != logins.WordPress {
		return s.Start.Add(e.cfg.Window + grace)
	}
	at, most := s.Last.Add(e.cfg.Window+grace), s.Start.Add(24*time.Hour)
	if at.After(most) {
		return most
	}
	return at
}

// Tick judges the open sessions at now, publishes what is due and forgets
// what is old.
func (e *Engine) Tick(now time.Time) {
	// first the findings, then the learning: a finding takes back what a quiet
	// session taught (settleAs), and nothing is learned from its place after
	e.sendRows()
	for _, s := range e.sessions {
		if s.Done {
			if e.worse(s) {
				e.publishIncident(s, severityWP(s), now)
			}
			e.stillSeen(s)
			continue
		}
		if s.Novelty == "" || len(s.Actions) == 0 {
			continue
		}
		e.pair(s, now)
		sev := e.severity(s)
		if sev == "" {
			continue
		}
		if s.Origin == originLink && now.Before(s.Start.Add(grace)) {
			continue // session_log may still say it was root's
		}
		if sev == "critical" || s.Service == logins.SSH || s.ranCode() || !now.Before(e.closeAt(s)) {
			e.publishIncident(s, sev, now)
		}
	}
	for key, s := range e.sessions {
		if s.NewPlace && !s.Done && s.LearnedOn == 0 && s.exempt == "" && s.teaches() && !now.Before(e.closeAt(s)) &&
			!e.incidentIn(s.Account, s.CC, now) {
			e.learn(s, s.Start) // a new place, nothing risky: the owner abroad
			e.unsaved = true
		}
		if now.Sub(s.Last) > sessionIdle {
			delete(e.sessions, key)
			delete(e.waiting, s.LinkID)
		}
	}
	if d := dayNum(now); d != e.prunedDay {
		e.hist.prune(now, e.cfg.HistoryDays)
		e.prunedDay = d
	}
	e.pruneLinks(now)
	e.prunePw(now, false)
	e.pruneUploads(now)
	for a, m := range e.recent {
		for k, at := range m {
			if now.Sub(at) > sessionIdle {
				delete(m, k)
			}
		}
		if len(m) == 0 {
			delete(e.recent, a)
		}
	}
	for d, o := range e.owners {
		keep := ownerKeep
		if o.owner == "" {
			keep = ownerMissKeep // a domain just added, or a map that could not be read
		}
		if now.Sub(o.at) > keep || o.at.After(now.Add(ownerKeep)) {
			delete(e.owners, d)
		}
	}
}

// stillSeen keeps a published session's incident fresh while it goes on.
func (e *Engine) stillSeen(s *session) {
	key := incidentKey(s)
	if in, ok := e.hist.Published[key]; ok && s.Last.Unix() > in.At {
		in.At = s.Last.Unix()
		e.hist.Published[key] = in
		e.hist.dirty = true
	}
}

// publishIncident publishes a session's finding, unless it belongs to one
// published already and is no worse.
func (e *Engine) publishIncident(s *session, sev string, now time.Time) {
	key := incidentKey(s)
	in, ok := e.hist.Published[key]
	if ok && in.fresh(s.Start) && sevRank(sev) <= sevRank(in.Sev) {
		e.settleAs(s)
		e.stillSeen(s)
		return
	}
	f := e.finding(s, sev)
	e.publish(f)
	if len(e.hist.Rows) >= maxRows {
		e.hist.Rows = append(e.hist.Rows[:0], e.hist.Rows[1:]...)
	}
	e.hist.Rows = append(e.hist.Rows, row{Severity: f.Severity, Key: f.Key, Message: f.Message, When: f.When})
	e.sendRows()
	// The alert is out: it is an incident from here on, whatever becomes of
	// its history row.
	e.hist.Published[key] = incident{First: now.Unix(), At: s.Last.Unix(), Sev: sev, Account: s.Account, CC: s.CC}
	e.settleAs(s)
}

// settleAs closes a session as part of a published incident. Its country is
// not known, whatever a quiet session taught since it began; a new network
// in a known country is learned now that it was said (the owner changed
// provider), or it would be news every week.
func (e *Engine) settleAs(s *session) {
	if s.Novelty == "asn" {
		e.learn(s, s.Start)
	} else {
		e.hist.forget(s.Principal, s.Cred, s.CC)
		s.LearnedOn = 0
	}
	s.Done = true
	e.unsaved = true // save at once: a restart must not publish it again
}

// maxRows bounds the history rows waiting for a store that takes none.
const maxRows = 100

// sendRows hands the waiting rows to the history store, in order.
func (e *Engine) sendRows() {
	n := 0
	for n < len(e.hist.Rows) && e.record(e.hist.Rows[n]) {
		n++
	}
	if n > 0 {
		e.hist.Rows = append(e.hist.Rows[:0], e.hist.Rows[n:]...)
		e.unsaved = true
	}
}

// incidentKey is the account and the place that was new. What has its own
// secret has its own incident (an ssh key, calls with no session, an FTP
// virtual user), or a build key flagged from the US would silence the stolen
// password used from there.
func incidentKey(s *session) string {
	if s.Cred != "" {
		return "takeover:" + s.Account + ":" + s.CC + ":" + s.Cred
	}
	if s.Service == logins.WordPress {
		// one per account, not per site: the owner of four sites who logs in
		// to all of them from abroad is one incident (mars, Nov 2026)
		return "takeover:" + s.Account + ":" + s.CC + ":wordpress"
	}
	if s.Principal != s.Account { // an FTP virtual user: a password of its own
		return "takeover:" + s.Account + ":" + s.CC + ":" + s.Principal
	}
	if s.Novelty == "asn" {
		return "takeover:" + s.Account + ":" + asnKey(s.ASN)
	}
	return "takeover:" + s.Account + ":" + s.CC
}

// incidentIn reports a fresh finding about an account from a country.
func (e *Engine) incidentIn(account, cc string, now time.Time) bool {
	for _, in := range e.hist.Published {
		if in.Account == account && in.CC == cc && in.fresh(now) {
			return true
		}
	}
	return false
}

func sevRank(sev string) int {
	switch sev {
	case "critical":
		return 2
	case "warning":
		return 1
	}
	return 0
}

// severity is what a novel session's actions amount to; "" = no finding.
//
//   - cPanel: critical for an executable file uploaded from a new country;
//     warning for any other risky action from there, or an executable upload
//     from a new network in a known country. A new network without one is
//     nothing: a Greek customer between two Greek ISPs uploaded files twice
//     in three weeks (orion, Dec 2026), the only two findings of the kind.
//   - ssh: a password, or a key this login never used, from a new country:
//     warning, critical for root. A known key from a new country is its
//     holder or a build service somewhere else: nothing, but a warning for
//     root. (Four weeks on six nodes, Dec 2026: one password, three new
//     keys, one known key.)
//   - FTP: critical for an executable file uploaded from a new country,
//     nothing otherwise.
//   - WordPress: severityWP.
func (e *Engine) severity(s *session) string {
	switch s.Service {
	case logins.SSH:
		risky, root := s.Cred == "" || s.NewKey, s.User == "root"
		switch {
		case risky && root:
			return "critical"
		case risky || root:
			return "warning"
		}
		return ""
	case logins.FTP:
		if len(s.Files) > 0 {
			return "critical"
		}
		return ""
	case logins.WordPress:
		return severityWP(s)
	}
	exec := len(s.Files) > 0
	switch {
	case s.Novelty == "country" && exec:
		return "critical"
	case s.Novelty == "country" || exec:
		return "warning"
	}
	return ""
}

// pair matches the uploads cPanel answered with the body facts the edge
// wrote, one to one and nearest first, and keeps the executable files among
// them. A refused upload has facts and no answer, so it matches nothing, and
// cannot borrow another's.
func (e *Engine) pair(s *session, now time.Time) {
	key := factsKey(s)
	facts := e.uploads[key]
	if len(s.Answered) == 0 || len(facts) == 0 {
		return
	}
	left := s.Answered[:0:0]
	for _, at := range s.Answered {
		best, dist := -1, uploadNear
		if now.Sub(at) >= uploadMatch { // every nearer one is in by now
			dist = uploadMatch
		}
		for i, u := range facts {
			if d := u.At.Sub(at).Abs(); d <= dist && (best < 0 || d < facts[best].At.Sub(at).Abs()) {
				best = i
			}
		}
		if best < 0 {
			if now.Sub(at) <= uploadKeep {
				left = append(left, at)
			}
			continue
		}
		for _, f := range facts[best].Files {
			if f.executable() && len(s.Files) < maxActions {
				s.Files = append(s.Files, f)
			}
		}
		facts = append(facts[:best:best], facts[best+1:]...)
	}
	s.Answered = left
	if len(facts) == 0 {
		delete(e.uploads, key)
	} else {
		e.uploads[key] = facts
	}
}

// snapshot puts what a restart needs into the store: the open sessions from a
// new place, the body facts not matched and the links. One learned meanwhile
// needs no keeping: its place is not known for a day, so what it does next
// is judged as a new session's.
func (e *Engine) snapshot() {
	h := e.hist
	h.Open, h.Uploads, h.Links = nil, map[string][]upload{}, nil
	for _, s := range e.sessions {
		if s.exempt == "" && s.NewPlace && s.LearnedOn == 0 && (s.teaches() || len(s.Actions) > 0) {
			h.Open = append(h.Open, s)
		}
	}
	for k, l := range e.uploads {
		h.Uploads[k] = l
	}
	for _, l := range e.links {
		h.Links = append(h.Links, l)
	}
}

// resume takes up what a saved store holds.
func (e *Engine) resume() {
	h := e.hist
	for _, s := range h.Open {
		e.exemptByAddress(s) // ALLOW_NETS may be what changed
		if s.exempt != "" || (s.Service == logins.WordPress && !e.cfg.WordPress) {
			continue
		}
		s.hist = e.viewFor(s)
		if s.Service == logins.WordPress { // WORDPRESS_HOME too
			s.Novelty = e.noveltyWP(s)
		}
		e.sessions[s.ID] = s
		if s.Origin == originLink {
			e.waiting[s.LinkID] = s.ID
		}
	}
	for k, l := range h.Uploads {
		e.uploads[k] = l
	}
	for _, l := range h.Links {
		e.links[l.ID] = l
	}
	h.Open, h.Uploads, h.Links = nil, nil, nil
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

// evictSessions drops the tenth of the sessions used longest ago.
func (e *Engine) evictSessions() {
	keys := make([]string, 0, len(e.sessions))
	for k := range e.sessions {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return e.sessions[keys[i]].Last.Before(e.sessions[keys[j]].Last) })
	for _, k := range keys[:len(keys)/10+1] {
		delete(e.waiting, e.sessions[k].LinkID)
		delete(e.sessions, k)
	}
}

func (e *Engine) pruneLinks(now time.Time) {
	for k, s := range e.links {
		if now.Sub(s.At) > linkKeep {
			delete(e.links, k)
		}
	}
}

// evictLinks drops the oldest tenth.
func (e *Engine) evictLinks() {
	ids := make([]string, 0, len(e.links))
	for id := range e.links {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return e.links[ids[i]].At.Before(e.links[ids[j]].At) })
	for _, id := range ids[:len(ids)/10+1] {
		delete(e.links, id)
	}
}

func (e *Engine) prunePw(now time.Time, all bool) {
	for k, at := range e.pw {
		if all || now.Sub(at) > pwKeep {
			delete(e.pw, k)
		}
	}
}

func (e *Engine) pruneUploads(now time.Time) {
	for k, l := range e.uploads {
		if len(l) == 0 || now.Sub(l[len(l)-1].At) > uploadKeep {
			delete(e.uploads, k)
		}
	}
}

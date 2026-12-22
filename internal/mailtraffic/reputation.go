package mailtraffic

// reputation.go — the deliverability / reputation monitor
// (docs/mail-deliverability.md): per big mailbox provider, how many of our
// delivery attempts it blocked (block list, S3150, IB115…), throttled (Gmail
// 4.7.28, Yahoo TSS04…) or refused for SPF / DKIM / DMARC, split forwarded vs
// direct, counted as attempts AND as distinct messages (retries inflate
// attempts), with the forwarders and senders behind them. Three findings ride
// the mail-abuse publisher (same detection_history path, same mail_recovered):
//
//   - mail_provider_blocked: a big provider refused us as blocked (critical;
//     a warning for Microsoft 365, judged per tenant);
//   - mail_provider_throttled: a provider holding back our mail, rate limited
//     or refused for the sender's identity (SPF / DKIM / From:), above the
//     configured distinct messages in the recent window or in 24 h (warning);
//   - mail_backscatter: bounces (null sender) still retrying in the queue
//     over an hour — backscatter to forged senders (warning).
//
// 2026-12-08..10: Microsoft consumer mail refused rigel (S3150, 314 times)
// after Gmail and Yahoo had throttled the fleet for days (earth 4 591
// attempts in 3 days, about half through forwarders), and 460 bounces sat in
// the queues. Every sign was in the mainlog; the customers told us first.
//
// Visibility only: nothing here deletes, holds or changes mail. A suggested
// command in a message is text, never run.

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/mailmeter"
)

// Finding types (detection_history; cfm-web AgentEvent::MAIL_TYPES).
const (
	TypeProviderBlocked   = "mail_provider_blocked"
	TypeProviderThrottled = "mail_provider_throttled"
	TypeBackscatter       = "mail_backscatter"
)

// RepConfig holds the reputation thresholds (cfm.conf MAIL_REP_*).
type RepConfig struct {
	// BlockMin: block answers from one provider within the recent window
	// (this clock hour and the previous one: the hourly buckets) that
	// open mail_provider_blocked (MAIL_REP_BLOCK_MIN, default 1).
	BlockMin int
	// ThrottlePerHour: distinct messages one provider newly held back within
	// the recent window (this clock hour and the previous one). Messages,
	// never attempts: one message retried 88 times is one
	// (MAIL_REP_THROTTLE_PER_HOUR, default 10).
	ThrottlePerHour int
	// ThrottleMsgs24h: distinct messages held back by one provider in 24 h
	// (MAIL_REP_THROTTLE_MSGS_24H, default 20).
	ThrottleMsgs24h int
	// BackscatterStuck: queued bounces still retrying after an hour
	// (MAIL_REP_BACKSCATTER_STUCK, default 30).
	BackscatterStuck int
}

// DefaultRepConfig is the shipped defaults.
var DefaultRepConfig = RepConfig{BlockMin: 1, ThrottlePerHour: 10, ThrottleMsgs24h: 20, BackscatterStuck: 30}

var repCfg atomic.Value // RepConfig

func init() { repCfg.Store(DefaultRepConfig) }

// SetRepConfig sets the thresholds; a zero or negative field keeps its default.
func SetRepConfig(c RepConfig) {
	d := DefaultRepConfig
	if c.BlockMin > 0 {
		d.BlockMin = c.BlockMin
	}
	if c.ThrottlePerHour > 0 {
		d.ThrottlePerHour = c.ThrottlePerHour
	}
	if c.ThrottleMsgs24h > 0 {
		d.ThrottleMsgs24h = c.ThrottleMsgs24h
	}
	if c.BackscatterStuck > 0 {
		d.BackscatterStuck = c.BackscatterStuck
	}
	repCfg.Store(d)
}

func repConfig() RepConfig { return repCfg.Load().(RepConfig) }

const (
	// a blocked finding stays open while blocks keep coming within this
	// window: a block list answer comes once per queue run, not every minute
	repBlockKeep = 6 * time.Hour
	// how long a message counts once per (provider, class): its retries
	// within a day are one message
	repMsgWindow = 24 * time.Hour
	// a message's origin (sender, account, spam score) is kept this long for
	// the attribution of its retries
	repOriginKeep = 72 * time.Hour
	repMaxOrigins = 200000
	repMaxSeen    = 300000
	repSamples    = 3
	repSampleLen  = 300
	// identities kept per (provider, class) in the counters of one poll,
	// beyond which the rest fold into "(other)": a spam run through a
	// forwarder must not grow the table without bound
	repMaxIdentsPerPoll = 500
)

// Identity kinds: who a reputation failure is attributed to.
const (
	IdentForwarder  = "forwarder"   // the local address whose forwarder relayed it
	IdentSender     = "sender"      // the envelope sender of direct mail (of delivered mail too: who writes to the provider)
	IdentBounce     = "bounce"      // a bounce (null sender) — backscatter
	IdentDKIMDomain = "dkim_domain" // the DKIM domain Gmail throttles
	IdentHeaderFrom = "header_from" // the From: address of a message refused for its identity
)

// reputationClass reports whether a class is about the server's reputation
// (worth attributing) rather than one recipient.
func reputationClass(c string) bool {
	return c == mailmeter.ClassBlock || c == mailmeter.ClassThrottle || c == mailmeter.ClassAuth
}

type repKey struct {
	Group, Class string
	Outcome      int
	Forwarded    bool
}

type repCell struct{ Attempts, Msgs int64 }

type identKey struct{ Group, Class, Kind, Ident string }

type identCell struct {
	Attempts int64
	Msgs     int64
	User     string
	Score    float64
}

// RepDelta is one poll's reputation counters.
type RepDelta struct {
	Cells  map[repKey]*repCell
	Idents map[identKey]*identCell
	nIdent map[string]int // group|class → identities kept (repMaxIdentsPerPoll)
	msgs   []repMsg       // messages first refused this poll (mail_rep_msg)
	spool  int            // spool headers read this poll (repMaxSpoolReads)
}

// repMsg is a refused message kept on disk: its retries come for days, and
// after a restart (every upgrade) they would otherwise count as new messages
// from "(unknown)".
type repMsg struct {
	id, group, class string
	o                origin
}

func newRepDelta() *RepDelta {
	return &RepDelta{Cells: map[repKey]*repCell{}, Idents: map[identKey]*identCell{}, nIdent: map[string]int{}}
}

type origin struct {
	sender, user string
	bounce       bool
	score        float64
	at           time.Time
}

// repTracker carries what joins a delivery attempt to its message across
// polls (origin, the distinct-message memory) and the latest sample lines.
// The collector goroutine writes; the read endpoint reads samples.
type repTracker struct {
	mu      sync.Mutex
	origins map[string]origin    // msgid → origin
	seen    map[string]time.Time // msgid|group|class → when counted as a message
	samples map[string][]string  // group|class → newest samples
}

func newRepTracker() *repTracker {
	return &repTracker{origins: map[string]origin{}, seen: map[string]time.Time{}, samples: map[string][]string{}}
}

var (
	reEmailLocal = regexp.MustCompile(`[A-Za-z0-9._%+=-]+@`)
	reSMTPReply  = regexp.MustCompile(`\b[45]\d\d[ -]`)
)

// redactSample cuts a remote answer for a sample, from its SMTP code on
// (exim's "SMTP error from remote mail server after RCPT TO:<…>:" preamble
// says nothing), and hides every address's local part (a recipient's address
// goes to a team channel).
func redactSample(s string) string {
	if loc := reSMTPReply.FindStringIndex(s); loc != nil {
		s = s[loc[0]:]
	}
	s = reEmailLocal.ReplaceAllString(s, "…@")
	if r := []rune(s); len(r) > repSampleLen {
		s = string(r[:repSampleLen]) + "…"
	}
	return s
}

// observeOrigin records an arrival or SpamAssassin line.
func (r *repTracker) observeOrigin(o mailmeter.Origin, now time.Time) {
	if o.MsgID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.origins[o.MsgID]
	if o.SpamScore != "" {
		if f, err := strconv.ParseFloat(o.SpamScore, 64); err == nil {
			cur.score = f
		}
		if cur.user == "" {
			cur.user = o.User
		}
	} else {
		cur.sender = o.Sender
		cur.bounce = o.Sender == ""
		if o.User != "" && o.User != "mailnull" {
			cur.user = o.User
		}
	}
	cur.at = now
	if len(r.origins) >= repMaxOrigins {
		r.pruneLocked(now)
		if len(r.origins) >= repMaxOrigins {
			// a flood: lose the oldest quarter's attribution, never memory
			evictOldest(r.origins, len(r.origins)/4, func(o origin) time.Time { return o.at })
		}
	}
	r.origins[o.MsgID] = cur
}

// observeAttempt folds one delivery attempt into the poll's delta.
func (r *repTracker) observeAttempt(a mailmeter.Attempt, d *RepDelta, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := repKey{Group: a.Group, Class: a.Class, Outcome: int(a.Outcome), Forwarded: a.Forwarded}
	c := d.Cells[k]
	if c == nil {
		c = &repCell{}
		d.Cells[k] = c
	}
	c.Attempts++
	newMsg := true
	o := r.origins[a.MsgID]
	// A delivered attempt is its message's last: no retry to fold, so only
	// failures are remembered (a busy node's deliveries would fill the map).
	if a.MsgID != "" && a.Class != mailmeter.ClassDelivered {
		sk := a.MsgID + "|" + a.Group + "|" + a.Class
		if t, ok := r.seen[sk]; ok && now.Sub(t) < repMsgWindow {
			newMsg = false
		} else {
			if len(r.seen) >= repMaxSeen {
				r.pruneLocked(now)
				if len(r.seen) >= repMaxSeen {
					evictOldest(r.seen, len(r.seen)/4, func(t time.Time) time.Time { return t })
				}
			}
			r.seen[sk] = now
			if reputationClass(a.Class) {
				d.msgs = append(d.msgs, repMsg{a.MsgID, a.Group, a.Class, o})
			}
		}
	}
	if newMsg {
		c.Msgs++
	}
	kind, ident := IdentSender, o.sender
	switch {
	case a.Forwarded:
		kind, ident = IdentForwarder, a.Forwarder
	case o.bounce:
		kind, ident = IdentBounce, "<>"
	}
	if a.Class == mailmeter.ClassDelivered {
		// who writes to a big provider: the other half of "why is it
		// limiting us" (every small domain summed would only grow the table)
		if a.Group != mailmeter.ProvOther && ident != "" {
			d.addIdent(identKey{a.Group, a.Class, kind, ident}, o.user, 0, true)
		}
		return
	}
	if !reputationClass(a.Class) {
		return
	}
	sk := a.Group + "|" + a.Class
	if s := r.samples[sk]; len(s) >= repSamples {
		r.samples[sk] = append(s[1:], redactSample(a.Raw))
	} else {
		r.samples[sk] = append(s, redactSample(a.Raw))
	}
	if ident == "" {
		ident = identUnknown
	}
	d.addIdent(identKey{a.Group, a.Class, kind, ident}, o.user, o.score, newMsg)
	if a.DKIMDomain != "" {
		d.addIdent(identKey{a.Group, a.Class, IdentDKIMDomain, a.DKIMDomain}, "", 0, newMsg)
	}
	if a.Class == mailmeter.ClassAuth && newMsg && d.spool < repMaxSpoolReads {
		// the log has the envelope sender only; what is wrong is the From:
		d.spool++
		if from := spoolFrom(a.MsgID); from != "" {
			who := o.user
			if who == "" && kind != IdentBounce && ident != identUnknown {
				who = ident
			}
			d.addIdent(identKey{a.Group, a.Class, IdentHeaderFrom, from}, who, 0, true)
		}
	}
}

// identUnknown: a refused message whose arrival was never read (it was queued
// before the Mail Monitor first ran).
const identUnknown = "(unknown)"

// repMaxSpoolReads bounds the spool files one poll opens.
const repMaxSpoolReads = 50

// eximSpoolInput is exim's queue directory (a var so tests point elsewhere).
var eximSpoolInput = "/var/spool/exim/input"

var (
	reEximSpoolID = regexp.MustCompile(`^[0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4}$`)
	// a header in exim's -H file: `031F From: Shop <a@b.gr>`, folded lines after
	reSpoolFrom = regexp.MustCompile(`(?mi)^\d{3,}F From:((?:.*)(?:\n[ \t].*)*)`)
	reAddress   = regexp.MustCompile(`[A-Za-z0-9._%+=-]+@[A-Za-z0-9.-]+`)
)

// spoolFrom reads the From: address of a message still in exim's queue ("" for
// any other: delivered, gone, postfix). Read only, header file only.
func spoolFrom(id string) string {
	if !reEximSpoolID.MatchString(id) {
		return ""
	}
	for _, p := range []string{filepath.Join(eximSpoolInput, id[5:6], id+"-H"), filepath.Join(eximSpoolInput, id+"-H")} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(f, 64<<10))
		_ = f.Close()
		m := reSpoolFrom.FindSubmatch(b)
		if m == nil {
			return ""
		}
		// the display name comes first and may itself look like an address
		if all := reAddress.FindAllString(string(m[1]), -1); len(all) > 0 {
			return strings.ToLower(all[len(all)-1])
		}
		return ""
	}
	return ""
}

func (d *RepDelta) addIdent(k identKey, user string, score float64, newMsg bool) {
	c := d.Idents[k]
	if c == nil {
		gc := k.Group + "|" + k.Class
		if d.nIdent[gc] >= repMaxIdentsPerPoll {
			k.Ident = "(other)"
			user, score = "", 0
		}
		if c = d.Idents[k]; c == nil {
			c = &identCell{}
			d.Idents[k] = c
			d.nIdent[gc]++
		}
	}
	c.Attempts++
	if newMsg {
		c.Msgs++
	}
	if user != "" {
		c.User = user
	}
	if score > c.Score {
		c.Score = score
	}
}

// evictOldest deletes the n oldest entries of m (by at). It sorts the whole
// map: run only when a cap is hit, after the expiry prune freed nothing.
func evictOldest[V any](m map[string]V, n int, at func(V) time.Time) {
	if n <= 0 {
		return
	}
	type kt struct {
		k string
		t time.Time
	}
	all := make([]kt, 0, len(m))
	for k, v := range m {
		all = append(all, kt{k, at(v)})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for i := 0; i < n && i < len(all); i++ {
		delete(m, all[i].k)
	}
}

// pruneLocked drops expired origins and message memories.
func (r *repTracker) pruneLocked(now time.Time) {
	for id, o := range r.origins {
		if now.Sub(o.at) > repOriginKeep {
			delete(r.origins, id)
		}
	}
	for k, t := range r.seen {
		if now.Sub(t) >= repMsgWindow {
			delete(r.seen, k)
		}
	}
}

func (r *repTracker) prune(now time.Time) {
	r.mu.Lock()
	r.pruneLocked(now)
	r.mu.Unlock()
}

func (r *repTracker) samplesOf(group, class string) []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.samples[group+"|"+class]...)
}

// ---- store ----

const repSchemaSQL = `
CREATE TABLE IF NOT EXISTS mail_rep (
	bucket   INTEGER NOT NULL,  -- unix epoch truncated to the hour
	grp      TEXT    NOT NULL,  -- mailmeter.ReputationProvider
	class    TEXT    NOT NULL,  -- delivered | block | throttle | auth | recipient | other
	outcome  INTEGER NOT NULL,  -- mailmeter.Outcome
	fwd      INTEGER NOT NULL,  -- 1 = through a forwarder
	attempts INTEGER NOT NULL,
	msgs     INTEGER NOT NULL,  -- distinct messages (once per provider+class per 24 h)
	PRIMARY KEY (bucket, grp, class, outcome, fwd)
);
CREATE INDEX IF NOT EXISTS mail_rep_bucket ON mail_rep(bucket);
CREATE TABLE IF NOT EXISTS mail_rep_ident (
	bucket   INTEGER NOT NULL,
	grp      TEXT    NOT NULL,
	class    TEXT    NOT NULL,
	kind     TEXT    NOT NULL,  -- forwarder | sender | bounce | dkim_domain | header_from
	ident    TEXT    NOT NULL,
	usr      TEXT    NOT NULL DEFAULT '',  -- cPanel / unix account when known
	score    REAL    NOT NULL DEFAULT 0,   -- highest SpamAssassin score seen
	attempts INTEGER NOT NULL,
	msgs     INTEGER NOT NULL DEFAULT 0,   -- distinct messages (added 2026-12)
	PRIMARY KEY (bucket, grp, class, kind, ident)
);
CREATE INDEX IF NOT EXISTS mail_rep_ident_bucket ON mail_rep_ident(bucket);
CREATE TABLE IF NOT EXISTS mail_rep_msg (  -- refused messages, for their retries after a restart
	msgid  TEXT    NOT NULL,
	grp    TEXT    NOT NULL,
	class  TEXT    NOT NULL,
	sender TEXT    NOT NULL,
	usr    TEXT    NOT NULL,
	bounce INTEGER NOT NULL,
	score  REAL    NOT NULL,
	at     INTEGER NOT NULL,  -- when it was counted
	PRIMARY KEY (msgid, grp, class)
);`

// migrateRep adds what a database from an older version lacks.
func migrateRep(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('mail_rep_ident') WHERE name='msgs'`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := db.Exec(`ALTER TABLE mail_rep_ident ADD COLUMN msgs INTEGER NOT NULL DEFAULT 0`)
	return err
}

// loadRepMsgs restores the tracker's memory of refused messages.
func (s *Store) loadRepMsgs(r *repTracker, now time.Time) error {
	rows, err := s.db.Query(`SELECT msgid, grp, class, sender, usr, bounce, score, at FROM mail_rep_msg WHERE at>=?
		ORDER BY at DESC LIMIT ?`, now.Add(-repOriginKeep).Unix(), repMaxOrigins)
	if err != nil {
		return err
	}
	defer rows.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for rows.Next() {
		var id, g, c string
		var o origin
		var at int64
		if err := rows.Scan(&id, &g, &c, &o.sender, &o.user, &o.bounce, &o.score, &at); err != nil {
			return err
		}
		o.at = time.Unix(at, 0)
		if o.sender != "" || o.bounce { // a nameless one stays unknown
			r.origins[id] = o
		}
		if now.Sub(o.at) < repMsgWindow {
			r.seen[id+"|"+g+"|"+c] = o.at
		}
	}
	return rows.Err()
}

func upsertRep(tx *sql.Tx, now time.Time, d *RepDelta) error {
	bucket := bucketOf(now)
	if len(d.Cells) > 0 {
		stmt, err := tx.Prepare(`INSERT INTO mail_rep(bucket,grp,class,outcome,fwd,attempts,msgs) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(bucket,grp,class,outcome,fwd) DO UPDATE SET attempts=attempts+excluded.attempts, msgs=msgs+excluded.msgs`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for k, c := range d.Cells {
			fwd := 0
			if k.Forwarded {
				fwd = 1
			}
			if _, err := stmt.Exec(bucket, k.Group, k.Class, k.Outcome, fwd, c.Attempts, c.Msgs); err != nil {
				return err
			}
		}
	}
	if len(d.Idents) > 0 {
		stmt, err := tx.Prepare(`INSERT INTO mail_rep_ident(bucket,grp,class,kind,ident,usr,score,attempts,msgs) VALUES(?,?,?,?,?,?,?,?,?)
			ON CONFLICT(bucket,grp,class,kind,ident) DO UPDATE SET attempts=attempts+excluded.attempts, msgs=msgs+excluded.msgs,
				usr=CASE WHEN excluded.usr<>'' THEN excluded.usr ELSE usr END,
				score=MAX(score, excluded.score)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for k, c := range d.Idents {
			if _, err := stmt.Exec(bucket, k.Group, k.Class, k.Kind, k.Ident, c.User, c.Score, c.Attempts, c.Msgs); err != nil {
				return err
			}
		}
	}
	for _, m := range d.msgs {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO mail_rep_msg(msgid,grp,class,sender,usr,bounce,score,at) VALUES(?,?,?,?,?,?,?,?)`,
			m.id, m.group, m.class, m.o.sender, m.o.user, m.o.bounce, m.o.score, now.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// ---- reading ----

// RepCount is attempts and distinct messages.
type RepCount struct {
	Attempts int64 `json:"attempts"`
	Msgs     int64 `json:"msgs"`
}

// RepClassCounts splits one provider's counts by path.
type RepClassCounts struct {
	RepCount
	Forwarded RepCount `json:"forwarded"`
	Direct    RepCount `json:"direct"`
}

// RepIdent is one attributed sending identity.
type RepIdent struct {
	Kind     string  `json:"kind"`
	Ident    string  `json:"ident"`
	User     string  `json:"user,omitempty"`
	Score    float64 `json:"spam_score,omitempty"`
	Attempts int64   `json:"attempts"`
	Msgs     int64   `json:"msgs"` // distinct messages (0 for rows from before they were counted)
}

// RepProvider is one provider's reputation picture over a window.
type RepProvider struct {
	Provider string                     `json:"provider"`
	Status   string                     `json:"status"` // ok | throttled | blocked (this hour and the previous one)
	Classes  map[string]*RepClassCounts `json:"classes"`
	Top      []RepIdent                 `json:"top,omitempty"`
	Samples  map[string][]string        `json:"samples,omitempty"`
	// Senders: whose mail the provider ACCEPTED most (messages delivered)
	Senders []RepIdent `json:"senders,omitempty"`
}

// Reputation is the mail_traffic `reputation` block (admin only).
type Reputation struct {
	Window    string        `json:"window"`
	Providers []RepProvider `json:"providers"`
}

// repCounts sums mail_rep since a bucket: group → class → counts.
func (s *Store) repCounts(since int64) (map[string]map[string]*RepClassCounts, error) {
	rows, err := s.db.Query(`SELECT grp, class, fwd, SUM(attempts), SUM(msgs) FROM mail_rep WHERE bucket>=? GROUP BY grp, class, fwd`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]*RepClassCounts{}
	for rows.Next() {
		var g, c string
		var fwd int
		var a, m int64
		if err := rows.Scan(&g, &c, &fwd, &a, &m); err != nil {
			return nil, err
		}
		if out[g] == nil {
			out[g] = map[string]*RepClassCounts{}
		}
		cc := out[g][c]
		if cc == nil {
			cc = &RepClassCounts{}
			out[g][c] = cc
		}
		cc.Attempts += a
		cc.Msgs += m
		if fwd == 1 {
			cc.Forwarded.Attempts += a
			cc.Forwarded.Msgs += m
		} else {
			cc.Direct.Attempts += a
			cc.Direct.Msgs += m
		}
	}
	return out, rows.Err()
}

// repTop returns the top identities of one provider's reputation failures
// (classes "" = every reputation class).
func (s *Store) repTop(since int64, group string, classes []string, limit int) ([]RepIdent, error) {
	if len(classes) == 0 {
		classes = []string{mailmeter.ClassBlock, mailmeter.ClassThrottle, mailmeter.ClassAuth}
	}
	q := `SELECT kind, ident, MAX(usr), MAX(score), SUM(attempts) c, SUM(msgs) m FROM mail_rep_ident
		WHERE bucket>=? AND grp=? AND class IN (` + strings.TrimSuffix(strings.Repeat("?,", len(classes)), ",") + `)
		GROUP BY kind, ident ORDER BY m DESC, c DESC, ident LIMIT ?`
	args := []any{since, group}
	for _, c := range classes {
		args = append(args, c)
	}
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RepIdent
	for rows.Next() {
		var r RepIdent
		if err := rows.Scan(&r.Kind, &r.Ident, &r.User, &r.Score, &r.Attempts, &r.Msgs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func classCount(m map[string]*RepClassCounts, class string) RepClassCounts {
	if m == nil || m[class] == nil {
		return RepClassCounts{}
	}
	return *m[class]
}

// heldBack counts the distinct messages each provider rate limited or refused
// for the sender's identity (SPF / DKIM / From:), whose recipients wait either
// way: over 24 h, and those first held back within the recent window. A message
// refused in both ways is one, so this is not the sum of the two classes.
func (s *Store) heldBack(now time.Time) (day, recent map[string]int64, err error) {
	rows, err := s.db.Query(`SELECT grp, COUNT(*), SUM(first>=?) FROM (
			SELECT grp, msgid, MIN(at) AS first FROM mail_rep_msg
			WHERE at>=? AND class IN (?,?) GROUP BY grp, msgid
		) GROUP BY grp`, bucketOf(now.Add(-time.Hour)), bucketOf(now.Add(-24*time.Hour)), mailmeter.ClassThrottle, mailmeter.ClassAuth)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	day, recent = map[string]int64{}, map[string]int64{}
	for rows.Next() {
		var g string
		var n, r int64
		if err := rows.Scan(&g, &n, &r); err != nil {
			return nil, nil, err
		}
		day[g], recent[g] = n, r
	}
	return day, recent, rows.Err()
}

// providerStatus judges one provider over the recent window (this clock hour
// and the previous one: counts are hourly buckets).
func providerStatus(group string, last map[string]*RepClassCounts, held2h, held24h int64, cfg RepConfig) string {
	if classCount(last, mailmeter.ClassBlock).Attempts >= int64(cfg.BlockMin) && group != mailmeter.ProvOther {
		return "blocked"
	}
	if group != mailmeter.ProvOther && (held2h >= int64(cfg.ThrottlePerHour) || held24h >= int64(cfg.ThrottleMsgs24h)) {
		return "throttled"
	}
	return "ok"
}

// ReputationView builds the `reputation` block over the last hours.
func (s *Store) ReputationView(now time.Time, hours, limit int) (*Reputation, error) {
	win, err := s.repCounts(bucketOf(now.Add(-time.Duration(hours) * time.Hour)))
	if err != nil {
		return nil, err
	}
	last, err := s.repCounts(bucketOf(now.Add(-time.Hour)))
	if err != nil {
		return nil, err
	}
	held24h, held2h, err := s.heldBack(now)
	if err != nil {
		return nil, err
	}
	rt := currentRepTracker()
	cfg := repConfig()
	rep := &Reputation{Window: fmt.Sprintf("%dh", hours), Providers: []RepProvider{}}
	for g, classes := range win {
		p := RepProvider{Provider: g, Classes: classes, Status: providerStatus(g, last[g], held2h[g], held24h[g], cfg)}
		top, err := s.repTop(bucketOf(now.Add(-time.Duration(hours)*time.Hour)), g, nil, limit)
		if err != nil {
			return nil, err
		}
		p.Top = top
		if g != mailmeter.ProvOther {
			if p.Senders, err = s.repTop(bucketOf(now.Add(-time.Duration(hours)*time.Hour)), g, []string{mailmeter.ClassDelivered}, limit); err != nil {
				return nil, err
			}
		}
		for _, c := range []string{mailmeter.ClassBlock, mailmeter.ClassThrottle, mailmeter.ClassAuth} {
			if smp := rt.samplesOf(g, c); len(smp) > 0 {
				if p.Samples == nil {
					p.Samples = map[string][]string{}
				}
				p.Samples[c] = smp
			}
		}
		rep.Providers = append(rep.Providers, p)
	}
	rank := map[string]int{"blocked": 0, "throttled": 1, "ok": 2}
	sort.Slice(rep.Providers, func(i, j int) bool {
		a, b := rep.Providers[i], rep.Providers[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		return failures(a.Classes) > failures(b.Classes) || (failures(a.Classes) == failures(b.Classes) && a.Provider < b.Provider)
	})
	return rep, nil
}

func failures(m map[string]*RepClassCounts) int64 {
	var n int64
	for c, v := range m {
		if c != mailmeter.ClassDelivered {
			n += v.Attempts
		}
	}
	return n
}

// ---- findings ----

// repFindings judges the providers (blocked / throttled). A store that cannot
// be read holds every open finding of these kinds.
func repFindings(st *Store, rt *repTracker, now time.Time, open, held map[string]bool) []AbuseView {
	hold := func() {
		for k := range open {
			if strings.HasPrefix(k, "mail:blocked:") || strings.HasPrefix(k, "mail:throttled:") {
				held[k] = true
			}
		}
	}
	if st == nil {
		return nil
	}
	cfg := repConfig()
	last, err1 := st.repCounts(bucketOf(now.Add(-time.Hour)))
	keep, err2 := st.repCounts(bucketOf(now.Add(-repBlockKeep)))
	day, err3 := st.repCounts(bucketOf(now.Add(-24 * time.Hour)))
	held24h, held2h, err4 := st.heldBack(now)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		hold()
		return nil
	}
	since24 := bucketOf(now.Add(-24 * time.Hour))
	var out []AbuseView
	groups := map[string]bool{}
	for g := range day {
		groups[g] = true
	}
	for _, g := range sortedKeys(groups) {
		if g == mailmeter.ProvOther {
			// every small domain summed: no one receiver's verdict
			continue
		}
		// blocked
		key := "mail:blocked:" + g
		blk1h := classCount(last[g], mailmeter.ClassBlock)
		if blk1h.Attempts >= int64(cfg.BlockMin) || (open[key] && classCount(keep[g], mailmeter.ClassBlock).Attempts > 0) {
			sev := "warning"
			if mailmeter.BigProviders[g] {
				sev = "critical"
			}
			b24 := classCount(day[g], mailmeter.ClassBlock)
			msg := fmt.Sprintf("%s refuses this server as blocked: %d attempts in the last 2h, %d (%d messages) in 24h%s",
				g, blk1h.Attempts, b24.Attempts, b24.Msgs, pathSplit(b24))
			msg += topSuffix(st, since24, g, mailmeter.ClassBlock)
			msg += sampleSuffix(rt, g, mailmeter.ClassBlock)
			out = append(out, AbuseView{Type: TypeProviderBlocked, Severity: sev, Key: key, Message: clipRep(msg), Subject: g, Recent: b24.Attempts})
		}
		// throttled
		key = "mail:throttled:" + g
		n2, n24 := held2h[g], held24h[g]
		over := n2 >= int64(cfg.ThrottlePerHour) || n24 >= int64(cfg.ThrottleMsgs24h)
		if open[key] {
			over = n2 >= int64(cfg.ThrottlePerHour+1)/2 || n24 >= int64(cfg.ThrottleMsgs24h+1)/2
		}
		if over {
			msg := fmt.Sprintf("%s holds back mail from this server: %d messages in 24h, %d of them in the last 2h", g, n24, n2)
			msg += heldBackDetail(st, since24, g, day[g])
			if classCount(day[g], mailmeter.ClassThrottle).Msgs > 0 {
				msg += sampleSuffix(rt, g, mailmeter.ClassThrottle)
			} else {
				msg += sampleSuffix(rt, g, mailmeter.ClassAuth)
			}
			thr24, auth24 := classCount(day[g], mailmeter.ClassThrottle), classCount(day[g], mailmeter.ClassAuth)
			out = append(out, AbuseView{Type: TypeProviderThrottled, Severity: "warning", Key: key, Message: clipRep(msg), Subject: g, Recent: thr24.Attempts + auth24.Attempts})
		}
	}
	return out
}

// heldBackDetail says why and who, one " · " part each (cfm-web shows a line
// per part): wrong sender identity, forwarders, senders, then who writes to
// this provider most.
func heldBackDetail(st *Store, since int64, group string, day map[string]*RepClassCounts) string {
	const show = 3
	pick := func(class string, kinds ...string) string {
		top, err := st.repTop(since, group, []string{class}, 50)
		if err != nil {
			return ""
		}
		var parts []string
		for _, t := range top {
			for _, k := range kinds {
				if t.Kind == k && t.Ident != identUnknown && t.Ident != "(other)" && len(parts) < show {
					parts = append(parts, identLabel(t))
				}
			}
		}
		return strings.Join(parts, ", ")
	}
	var out string
	add := func(label, who string) {
		if who != "" {
			out += " · " + label + ": " + who
		}
	}
	if n := classCount(day, mailmeter.ClassAuth).Msgs; n > 0 {
		who := pick(mailmeter.ClassAuth, IdentHeaderFrom)
		if who == "" {
			who = pick(mailmeter.ClassAuth, IdentSender, IdentForwarder, IdentBounce)
		}
		add(fmt.Sprintf("wrong From/SPF/DKIM (%d)", n), who)
		if who == "" {
			out += fmt.Sprintf(" · wrong From/SPF/DKIM: %d", n)
		}
	}
	if n := classCount(day, mailmeter.ClassThrottle).Msgs; n > 0 {
		out += fmt.Sprintf(" · rate limited: %d", n)
		add("forwarders", strings.ReplaceAll(pick(mailmeter.ClassThrottle, IdentForwarder), " (forward)", ""))
		add("senders", pick(mailmeter.ClassThrottle, IdentSender, IdentBounce))
		add("DKIM domains", strings.ReplaceAll(pick(mailmeter.ClassThrottle, IdentDKIMDomain), "DKIM ", ""))
	}
	add("most mail to "+group, pick(mailmeter.ClassDelivered, IdentSender, IdentForwarder))
	return out
}

// identLabel is one identity with its message count.
func identLabel(t RepIdent) string {
	p := t.Ident
	switch t.Kind {
	case IdentForwarder:
		p += " (forward)"
	case IdentDKIMDomain:
		p = "DKIM " + p
	case IdentBounce:
		p = "bounces"
	case IdentHeaderFrom:
		if t.User != "" {
			return fmt.Sprintf("%s as %s ×%d", t.User, p, max(t.Msgs, 1))
		}
	}
	if t.User != "" {
		p += " [" + t.User + "]"
	}
	n := t.Msgs
	if n == 0 {
		n = t.Attempts // counted before messages were, or only retries since
	}
	return fmt.Sprintf("%s ×%d", p, n)
}

// clipRep bounds a reputation message: longer than the abuse findings' (it
// carries the split, the top senders and a sample answer), still one post.
func clipRep(s string) string {
	if r := []rune(s); len(r) > 700 {
		return string(r[:699]) + "…"
	}
	return s
}

func pathSplit(c RepClassCounts) string {
	if c.Forwarded.Attempts == 0 {
		return " (all direct)"
	}
	return fmt.Sprintf(" (%d forwarded, %d direct)", c.Forwarded.Attempts, c.Direct.Attempts)
}

// topSuffix names the top identities behind one provider's failures.
func topSuffix(st *Store, since int64, group, class string) string {
	top, err := st.repTop(since, group, []string{class}, 4)
	if err != nil || len(top) == 0 {
		return ""
	}
	parts := make([]string, 0, len(top))
	for _, t := range top {
		if t.Kind != IdentHeaderFrom {
			parts = append(parts, identLabel(t))
		}
	}
	return " · top: " + strings.Join(parts, ", ")
}

func sampleSuffix(rt *repTracker, group, class string) string {
	s := rt.samplesOf(group, class)
	if len(s) == 0 {
		return ""
	}
	one := s[len(s)-1]
	if r := []rune(one); len(r) > 200 {
		one = string(r[:200]) + "…"
	}
	return " · «" + one + "»"
}

// backscatterFindings reads the queue detector's latest listing: bounces
// still retrying after an hour.
func backscatterFindings(now time.Time, open, held map[string]bool) []AbuseView {
	const key = "mail:backscatter"
	rep, ok := queueReport()
	if !ok || now.Sub(rep.MeasuredAt) > queueStale {
		if ok && now.Sub(rep.MeasuredAt) <= queueHoldMax && open[key] {
			held[key] = true
		}
		return nil
	}
	if rep.Parsed == 0 {
		if rep.Total > 0 && open[key] {
			held[key] = true // the count worked, the listing did not
		}
		return nil
	}
	cfg := repConfig()
	b := rep.Bounces
	min := cfg.BackscatterStuck
	if open[key] {
		min = (min + 1) / 2
	}
	if b.Stuck < min {
		return nil
	}
	msg := fmt.Sprintf("%d bounces (null sender) still retrying after 1h in the queue, %d frozen, %d bounces queued", b.Stuck, b.Frozen, b.Total)
	if len(b.TopDomains) > 0 {
		var ds []string
		for i, d := range b.TopDomains {
			if i == 5 {
				break
			}
			ds = append(ds, fmt.Sprintf("%s ×%d", d.Domain, d.Count))
		}
		msg += " · to: " + strings.Join(ds, ", ")
	}
	if rep.MTA == "exim" {
		msg += " · to clear (not run): exiqgrep -i -f '^<>$' -o 3600 | xargs exim -Mrm"
	}
	return []AbuseView{{Type: TypeBackscatter, Severity: "warning", Key: key, Message: clipRep(msg), Subject: "<>", Recent: int64(b.Stuck)}}
}

// currentRepTracker is the running collector's tracker (nil when none).
func currentRepTracker() *repTracker {
	sharedMu.RLock()
	defer sharedMu.RUnlock()
	if coll == nil {
		return nil
	}
	return coll.rep
}

package mailtraffic

// abuse.go — turns the Mail Monitor's counters into durable node faults that
// cfm-web routes to the team channel (docs/mail-abuse.md):
//
//   - mail_script_spike: a unix user's LOCAL submissions (sendmail from a PHP
//     app or cron, `U=user P=local`) far above that user's own history — a
//     hacked site or an abused contact form. On titan (Oct 2026) a Joomla
//     form sent ~1 000 messages a day for days, ~43 an hour: never enough for
//     exim_relays' fixed 110-per-15-minutes threshold, obvious against the
//     user's own ~1 a day.
//   - mail_outbound_spike: an authenticated mailbox sending far above its own
//     history (the anomaly whats_wrong already showed, now an alert).
//   - mail_hijack: one mailbox SUCCESSFULLY authenticating from many IPs or
//     countries within an hour (SMTP AUTH, or IMAP/POP3 through dovecot):
//     critical when the password is also being used — mail sent from abroad,
//     a spike of its own, a forwarder or filter set — else a warning, a
//     question for the owner (abuse_hijack.go).
//   - mail_bounce_spike: a sender whose mail bounces in bulk — a hacked
//     account or form writing to harvested / made-up addresses (abuse_signals.go).
//   - mail_queue_hog: one sender holding most of a large queue.
//   - mail_rbl_listed: one of the node's public IPs on a DNS blocklist.
//
// Each finding is published once when it appears (again if its severity
// rises), and resolved with mail_recovered under the same key once it is over.
// A warning hijack back within a week from the same countries is not
// published again (publisher.quiet).
// A spike closes only when the volume is back near what it was BEFORE the
// alert opened: a sender's baseline is its own trailing week, so a long
// incident slowly becomes its own baseline and would otherwise "recover"
// while still spamming.
//
// Visibility only: nothing here blocks, holds or changes mail.

import (
	"bufio"
	"cfm/internal/ipkey"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
	"cfm/internal/logingeo"
	"cfm/internal/logins"
	"cfm/internal/mailmeter"

	"golang.org/x/text/encoding/htmlindex"
)

// Finding types — detection_history event types, so a change here is a wire
// change for cfm-web's ingest.
const (
	TypeScriptSpike   = "mail_script_spike"
	TypeOutboundSpike = "mail_outbound_spike"
	TypeHijack        = "mail_hijack"
	TypeBounceSpike   = "mail_bounce_spike"
	TypeQueueHog      = "mail_queue_hog"
	TypeRBLListed     = "mail_rbl_listed"
	TypeRecovered     = "mail_recovered"
)

const (
	abuseEvalEvery = 5 * time.Minute
	// a hijack: one mailbox logged in from this many countries, or from this
	// many sources of which hijackMinAbroad are outside its main country,
	// within hijackWindow. Sources alone are not enough: a phone's IPv6
	// privacy addresses or a home + VPN are many sources, one or two places.
	hijackWindow       = time.Hour
	hijackMinCountries = 3
	hijackMinIPs       = 10
	hijackMinAbroad    = 5
	// a spike is critical when it is both this many times its usual rate and
	// at least this many messages in the recent window (or a sender with no
	// history sending at least anomalyNewSenderFloor).
	abuseCritRatio = 10.0
	abuseCritFloor = 50
	// a MILD volume spike (under abuseCritRatio×, nothing abusive in its
	// context) becomes an ALERT only from this many messages in the window
	// (mail_traffic's anomalies still list the smaller ones): 20–40 messages
	// at 4–5× a small sender's usual is a newsletter or a busy day, and paged
	// the channel for nothing (titan, orion, Oct 2026)
	abuseAlertFloor = 50
	// a sender with no history is critical only from this many in the window
	abuseNewCritFloor = 200
	// an authenticated mailbox with no baseline from before its spike (a new
	// mailbox, a migrated account) that opened as a warning and stays under
	// abuseNewCritFloor closes once it has not been a finding for this long:
	// its volume is its normal now. Never a script spike (a hacked quiet site
	// opens exactly like this) and never one that was critical.
	abuseNewSettle = 24 * time.Hour
	// a spike closes once the recent volume is under this factor of the
	// expected volume recorded when it opened (or under the spike floor).
	abuseCloseFactor = 1.5
	// spikeManyIPs: a mailbox spiking while it sends from this many addresses
	// at once is a tell of abuse (a botnet with the password), however few
	// countries they are in.
	spikeManyIPs = 10
	// context kept per user / mailbox (bounded: a flood must not grow memory).
	contextWindow   = anomalyRecentHours * time.Hour
	maxSamples      = 2000
	maxTrackedIPs   = 256
	maxTrackedUsers = 5000
)

// systemLocalUsers submit mail that is the host's own (cron output, cPanel
// notices), not a tenant's; a spike there is not a hacked site.
var systemLocalUsers = map[string]bool{"root": true, "mailnull": true, "cpanel": true, "cpanelphpmyadmin": true, "cpanelroundcube": true, "exim": true}

// FaultSink receives a finding as a node fault (detection_history). It reports
// whether it was delivered; an undelivered finding is retried next check.
type FaultSink func(typ, severity, key, message string, when time.Time) bool

var (
	sinkMu sync.RWMutex
	sink   FaultSink

	abuseOn atomic.Bool

	// localDomainFiles list the domains this host serves (cPanel, then
	// DirectAdmin): an envelope sender outside them is noted, since a
	// contact form sending "from" someone's gmail address is forging it.
	// remotedomains and userdomains hold the customers' domains whose mail is
	// received elsewhere (Google Workspace, M365): sending as one of those
	// from here is not forging, and 15 of 23 "not a domain here" warnings in
	// two weeks (Dec 2026) were a mailbox sending as itself.
	localDomainFiles = []string{"/etc/localdomains", "/etc/remotedomains", "/etc/userdomains", "/etc/virtualdomains", "/etc/virtual/domains"}
	// domainOwnerFiles map a domain to the account it belongs to
	// ("dom: user"; cPanel, DirectAdmin).
	domainOwnerFiles = []string{"/etc/userdomains", "/etc/virtual/domainowners"}

	// geoOf resolves an IP to its ISO country ("" when unknown) and ASN (0
	// when unknown). A var so tests stub it; the default is the shared
	// lookup (internal/logingeo), which opens the GeoIP databases lazily.
	geoOf = logingeo.Lookup
)

func init() { abuseOn.Store(true) }

// SetFaultSink registers the consumer of mail-abuse findings (the webdetector
// history store). nil detaches; findings then stay armed and are retried.
func SetFaultSink(fn FaultSink) {
	sinkMu.Lock()
	sink = fn
	sinkMu.Unlock()
}

// SetAbuseAlert turns the findings on or off (cfm.conf MAIL_ABUSE_ALERT).
func SetAbuseAlert(on bool) { abuseOn.Store(on) }

func publish(typ, sev, key, msg string, when time.Time) (ok bool) {
	sinkMu.RLock()
	fn := sink
	sinkMu.RUnlock()
	if fn == nil {
		return false
	}
	defer func() {
		if r := recover(); r != nil {
			logging.Logf("[mailtraffic] fault sink panicked on %s %s: %v", typ, key, r)
			ok = false
		}
	}()
	return fn(typ, sev, key, msg, when)
}

// keySubject is a finding key's subject: "mail:<kind>:<subject>", where the
// subject (an IPv6 address, mail:bounce:local:<user>) may itself hold colons.
func keySubject(key string) string {
	if parts := strings.SplitN(key, ":", 3); len(parts) == 3 {
		return parts[2]
	}
	return key
}

// fetcherASNs are the networks whose servers log in to a mailbox on its owner's
// behalf: Gmail fetching over POP3 or sending "as" the address, Outlook.com,
// Yahoo, iCloud, Mail.ru / VK's mail collector (rimap*.m.smailru.net — the
// myMail app and "collect mail from another box"), and Google Cloud, where
// third-party mail apps and CRMs run their IMAP sync. Their many addresses
// count as one source and their country as none, or every such mailbox would
// look hijacked (orion, Oct 2026: info@ read from the office in GR, the VK
// collector in RU and an app on Google Cloud in the US — 3 countries, one
// owner). A hijacker on a VM in these networks is missed — Google Cloud and
// Azure (AS8075) included, and likely VK Cloud's VMs if they sit in AS47764;
// residential proxies and VPS networks are what show up.
var fetcherASNs = map[uint]bool{
	15169: true, 396982: true, // Google, Google Cloud
	8075:  true,                           // Microsoft (Outlook.com, Azure)
	36647: true, 26101: true, 34010: true, // Yahoo
	714: true, 6185: true, // Apple
	47764: true, // Mail.ru / VK
}

// authSource normalises a login's source address: "" for an address that is not
// a remote client (loopback, private: webmail, a local relay), the network for
// a provider fetching mail, the /64 for IPv6 (one device rotates privacy
// addresses inside it), else the address itself; and the country.
func authSource(ip string) (src, country string) {
	src, country, _ = sourceOf(ip)
	return src, country
}

// sourceOf is authSource with the network's ASN (the hijack rules ask it
// whether the country says anything: logingeo.RoamingASN).
func sourceOf(ip string) (src, country string, asn uint) {
	pip := net.ParseIP(ip)
	if pip == nil || pip.IsLoopback() || pip.IsPrivate() || pip.IsLinkLocalUnicast() || pip.IsUnspecified() {
		return "", "", 0
	}
	// The node's own public address is not a remote login: a site's form or
	// mailer authenticating to the server it runs on connects to its public
	// IP (orion, Oct 2026: nothak.gr's form, 21 SMTP AUTH logins from
	// 157.90.128.246 — orion itself — read as "DE").
	if isSelfIP(ip) {
		return "", "", 0
	}
	cc, asn := geoOf(ip)
	if fetcherASNs[asn] || logingeo.GatewayASN(asn) {
		return fmt.Sprintf("AS%d", asn), "", asn
	}
	if v4 := pip.To4(); v4 != nil {
		return v4.String(), cc, asn // ::ffff:1.2.3.4 is 1.2.3.4
	}
	return ipkey.Client(pip.String()), cc, asn // an IPv6 client is its /64
}

// ---- per-line context (what the counters don't keep) ----

// sample is one recent message of a sender, kept for the alert's context: a
// subject and the recipients tell a newsletter from a hijacked contact form.
type sample struct {
	at      time.Time
	cwd     string // local submissions: the script's directory
	from    string // envelope sender
	subject string
	rcpts   []string
	ip      string // authenticated submissions: the client's address
}

type tracker struct {
	rep        *repTracker // reputation.go (nil in tests that build a bare tracker)
	mu         sync.Mutex
	line       int
	pendingCwd string
	pendingAt  int
	samples    map[string][]sample            // "local:<user>" / "auth:<mailbox>" → recent messages
	authIPs    map[string]map[string]authSeen // mailbox → source IP → last successful login
	owners     map[string]owner               // exim message id / postfix QID → the sender key it was submitted by
	outcomes   map[string][]outcome           // sender key → recent remote delivery outcomes
	rules      map[string]rulesSeen           // mailbox → its forwarder / filter answer (abuse_hijack.go)
	alerted    map[string]bool                // spike keys alerted on within anomalyPeakDays (doneBefore)
	src        *sourceBook                    // every mailbox's sources over a week (abuse_sources.go)

	last      []AbuseView // the latest check's findings, for whats_wrong / mail_traffic
	lastCheck time.Time
	started   time.Time // what is in memory covers only the time since
}

// authSeen is a mailbox's last login from one source, per protocol: a hijack
// is judged on what each source did INSIDE the window (an address that sent
// mail two hours ago and only reads now has not sent mail within the hour).
type authSeen struct {
	at  time.Time    // the latest login over any protocol
	via [3]time.Time // the latest login per authVias protocol
}

// authVias are the login protocols, sorted (the order a message lists them).
var authVias = [3]string{"imap", "pop3", "smtp"}

func viaIndex(via string) int {
	for i, v := range authVias {
		if v == via {
			return i
		}
	}
	return -1
}

// within lists the protocols this source logged in over since cutoff.
func (a authSeen) within(cutoff time.Time) []string {
	var out []string
	for i, at := range a.via {
		if !at.IsZero() && !at.Before(cutoff) {
			out = append(out, authVias[i])
		}
	}
	return out
}

func newTracker() *tracker {
	return &tracker{
		samples:  map[string][]sample{},
		authIPs:  map[string]map[string]authSeen{},
		owners:   map[string]owner{},
		outcomes: map[string][]outcome{},
		started:  time.Now(),
		src:      newSourceBook("", time.Now()),
	}
}

var (
	// `<date> <time> [pid] cwd=/home/u/public_html 4 args: /usr/sbin/sendmail -t -i -f…`
	reCwdLine = regexp.MustCompile(`\scwd=(\S+)\s+\d+\s+args:`)
	reLogTime = regexp.MustCompile(`^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)`)
	reFrom    = regexp.MustCompile(`\s<=\s(\S+)`)
	// the connecting address: `H=name (helo) [ip]:port`, each part before it
	// optional. The HELO is the client's own words and may itself be an
	// address, `H=([192.168.1.5]) [1.2.3.4]`: never taken for the real one
	reHostIP = regexp.MustCompile(`\sH=(?:[^\s\[(]\S*\s+)?(?:\([^)]*\)\s+)?\[([0-9a-fA-F:.]+)\]`)
	// T="subject" (exim log_selector +subject; `\"` escapes a quote)
	reSubject = regexp.MustCompile(`\sT="((?:[^"\\]|\\.)*)"`)
	// Postfix submission: `QID: client=host[ip], sasl_method=PLAIN, sasl_username=user`
	rePostfixAuth = regexp.MustCompile(`(?:\]: ([0-9A-Za-z]+): )?client=[^\[]*\[([0-9a-fA-F:.]+)\].*\bsasl_username=([^\s,]+)`)
	// a postfix line's queue id: `postfix/smtp[123]: 4AB12CD: to=<…>, …`
	rePostfixQID = regexp.MustCompile(`postfix/[^\s\[]+\[\d+\]: ([0-9A-Za-z]+): `)
	// Dovecot: `imap-login: Login: user=<a@b>, method=PLAIN, rip=1.2.3.4, lip=…`
	// (2.4 logs "Logged in").
	reDovecotLogin = regexp.MustCompile(`\b(imap|pop3)-login: (?:Login|Logged in): user=<([^>]+)>.*?\brip=([0-9a-fA-F:.]+)`)
	// an exim mainlog line's message id and flag: `<date> <time> [pid] <id> <flag> `
	reEximID = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?(?: [-+]\d{4})? (?:\[\d+\] )?([0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4}) (<=|=>|->|\*\*|==) `)
)

func logTime(line string, now time.Time) time.Time {
	if m := reLogTime.FindStringSubmatch(line); m != nil {
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], time.Local); err == nil {
			return t
		}
	}
	return now
}

var (
	// subjectDecoder reads any charset x/text knows (windows-1251, koi8-r,
	// iso-8859-7, windows-1253: Russian spam and Greek mail), not only UTF-8.
	subjectDecoder = &mime.WordDecoder{CharsetReader: func(charset string, in io.Reader) (io.Reader, error) {
		enc, err := htmlindex.Get(charset)
		if err != nil {
			return nil, err
		}
		return enc.NewDecoder().Reader(in), nil
	}}
	reEncodedLeft = regexp.MustCompile(`=\?\S*`)
	reEncodedWord = regexp.MustCompile(`=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=`)
)

// decodeSubject turns exim's logged subject (often RFC 2047 encoded words, and
// cut short by exim) into readable text. An encoded word exim cut in half is
// dropped rather than shown as base64.
func decodeSubject(raw string) string {
	raw = strings.ReplaceAll(raw, `\"`, `"`)
	if d, err := subjectDecoder.DecodeHeader(raw); err == nil {
		raw = d
	} else {
		// one bad word must not cost the others: decode word by word
		raw = reEncodedWord.ReplaceAllStringFunc(raw, func(w string) string {
			if d, err := subjectDecoder.Decode(w); err == nil {
				return d
			}
			return w
		})
	}
	// whatever is still an encoded word did not decode (exim cut it short)
	raw = reEncodedLeft.ReplaceAllString(raw, "")
	raw = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, raw)
	raw = strings.Join(strings.Fields(raw), " ")
	if r := []rune(raw); len(r) > 80 {
		raw = string(r[:79]) + "…"
	}
	return raw
}

// observeExim takes one exim mainlog line.
func (t *tracker) observeExim(line string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.line++
	if m := reCwdLine.FindStringSubmatch(line); m != nil {
		t.pendingCwd, t.pendingAt = m[1], t.line
		return
	}
	id := reEximID.FindStringSubmatch(line)
	if id != nil && id[2] != "<=" {
		if d, ok := mailmeter.ParseEximDelivery(line); ok && !localTransport(line) {
			t.addOutcome(id[1], d, logTime(line, now))
		} else if mailmeter.CPanelFailureLimit(line) {
			// not a delivery, but what a sender whose mail keeps failing
			// gets: count it as the bounce it stands for
			t.addOutcome(id[1], mailmeter.Delivery{Outcome: mailmeter.Bounced, Reason: "over-failure-limit"}, logTime(line, now))
		}
		return
	}
	if !strings.Contains(line, " <= ") {
		return
	}
	s := sample{at: logTime(line, now)}
	if f := reFrom.FindStringSubmatch(line); f != nil {
		s.from = strings.ToLower(f[1])
	}
	if m := reSubject.FindStringSubmatch(line); m != nil {
		s.subject = decodeSubject(m[1])
	}
	if i := strings.LastIndex(line, " for "); i >= 0 {
		for _, r := range strings.Fields(line[i+5:]) {
			if strings.Contains(r, "@") {
				s.rcpts = append(s.rcpts, strings.ToLower(r))
			}
		}
	}
	if m := reEximLocalUser.FindStringSubmatch(line); m != nil {
		// the cwd line is logged just before its arrival line, but on a busy
		// node other processes' lines interleave: take it only when it is under
		// this user's own directory, and only once
		if t.line-t.pendingAt <= 4 && cwdOwnedBy(t.pendingCwd, m[1]) {
			s.cwd = t.pendingCwd
			t.pendingCwd = ""
		}
		t.addSample("local:"+m[1], s)
		if id != nil {
			t.addOwner(id[1], "local:"+m[1], s.at)
		}
		return
	}
	if m := reEximAuthed.FindStringSubmatch(line); m != nil {
		user := strings.ToLower(m[1])
		if ip := reHostIP.FindStringSubmatch(line); ip != nil {
			s.ip = ip[1]
		}
		t.addSample("auth:"+user, s)
		if id != nil {
			t.addOwner(id[1], "auth:"+user, s.at)
		}
		if s.ip != "" {
			t.addAuth(user, s.ip, "smtp", s.at, s.at)
		}
	}
}

// observeMaillog takes one syslog maillog line: Postfix submissions and
// deliveries, and Dovecot logins (on any host, exim's included).
func (t *tracker) observeMaillog(line string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if m := reDovecotLogin.FindStringSubmatch(line); m != nil {
		t.addAuth(strings.ToLower(m[2]), m[3], m[1], now, logins.SyslogTime(line, now))
		return
	}
	if m := rePostfixAuth.FindStringSubmatch(line); m != nil {
		user := strings.ToLower(m[3])
		t.addAuth(user, m[2], "smtp", now, logins.SyslogTime(line, now))
		if m[1] != "" {
			t.addOwner(m[1], "auth:"+user, now)
		}
		return
	}
	if q := rePostfixQID.FindStringSubmatch(line); q != nil {
		if d, ok := mailmeter.ParsePostfixDelivery(line); ok {
			t.addOutcome(q[1], d, now)
		} else if strings.HasSuffix(strings.TrimSpace(line), ": removed") {
			delete(t.owners, q[1]) // postfix reuses queue ids
		}
	}
}

// cwdOwnedBy reports whether a script directory belongs to a unix user
// (/home/<user>/…, /home2/<user>/…).
func cwdOwnedBy(cwd, user string) bool {
	if cwd == "" || user == "" {
		return false
	}
	m := reHomeDir.FindStringSubmatch(cwd)
	return m != nil && m[1] == user
}

// reHomeDir: a hosting home directory and its owner (/home/u/…, /home2/u/…).
var reHomeDir = regexp.MustCompile(`^/home\d*/([^/]+)(?:/|$)`)

var reEximTransport = regexp.MustCompile(`\sT=(\S+)`)

// localTransport reports a delivery line through a local transport (a mailbox,
// a pipe): local deliveries are not counted as delivered, so their failures
// (a full or deleted local mailbox) must not count as bounces either. A line
// with no transport at all ("retry timeout exceeded") is a remote give-up.
func localTransport(line string) bool {
	m := reEximTransport.FindStringSubmatch(line)
	return m != nil && !mailmeter.RemoteTransport(m[1])
}

var (
	reEximLocalUser = regexp.MustCompile(`\bU=([^\s]+)\s+P=local\b`)
	reEximAuthed    = regexp.MustCompile(`\bP=esmtps?a\b.*\bA=[^:\s]+:([^\s]+)`)
)

func (t *tracker) addSample(key string, s sample) {
	if _, ok := t.samples[key]; !ok && len(t.samples) >= maxTrackedUsers {
		return
	}
	ss := append(t.samples[key], s)
	if len(ss) > maxSamples {
		ss = ss[len(ss)-maxSamples:]
	}
	t.samples[key] = ss
}

// addAuth records a successful login: at is when it was read (the hour's
// window), logged when the line says it happened (the source book: a backlog
// read after a downtime keeps its own times).
func (t *tracker) addAuth(user, ip, via string, at, logged time.Time) {
	if src, cc, asn := sourceOf(ip); src != "" {
		t.src.add(user, src, cc, via, logingeo.RoamingASN(asn), logged)
		if cc != "" { // a person's client, not a provider fetching the mail
			logins.Report(logins.Event{At: logged, Service: logins.Mail, User: user, IP: ip, Method: via})
		}
	}
	ips := t.authIPs[user]
	if ips == nil {
		if len(t.authIPs) >= maxTrackedUsers {
			return
		}
		ips = map[string]authSeen{}
		t.authIPs[user] = ips
	}
	if _, ok := ips[ip]; !ok && len(ips) >= maxTrackedIPs {
		// full: a SENDING address takes the place of the oldest one that only
		// read (a phone's rotating IPv6 must not keep a botnet's SMTP logins out)
		if via != "smtp" || !evictOldestReader(ips) {
			return
		}
	}
	a := ips[ip]
	if i := viaIndex(via); i >= 0 && at.After(a.via[i]) {
		a.via[i] = at
	}
	if at.After(a.at) {
		a.at = at
	}
	ips[ip] = a
}

// evictOldestReader drops the source that last logged in longest ago and has
// never sent mail (SMTP); false when every source has sent.
func evictOldestReader(ips map[string]authSeen) bool {
	smtp := viaIndex("smtp")
	victim, at := "", time.Time{}
	for ip, a := range ips {
		if a.via[smtp].IsZero() && (victim == "" || a.at.Before(at)) {
			victim, at = ip, a.at
		}
	}
	if victim == "" {
		return false
	}
	delete(ips, victim)
	return true
}

// prune drops context older than the windows it is read over.
func (t *tracker) prune(now time.Time) {
	for k, ss := range t.samples {
		i := 0
		for i < len(ss) && now.Sub(ss[i].at) > contextWindow {
			i++
		}
		if i == len(ss) {
			delete(t.samples, k)
		} else {
			t.samples[k] = ss[i:]
		}
	}
	for u, ips := range t.authIPs {
		for ip, a := range ips {
			if now.Sub(a.at) > hijackWindow {
				delete(ips, ip)
			}
		}
		if len(ips) == 0 {
			delete(t.authIPs, u)
		}
	}
	t.src.prune(now)
	t.pruneOutcomes(now)
}

// Context is what a sender's recent messages looked like — enough to tell a
// newsletter from a hacked contact form without opening a log.
type Context struct {
	Messages    int      `json:"messages"` // in the sample (the last 2 h, capped)
	Cwd         string   `json:"cwd,omitempty"`
	From        string   `json:"from,omitempty"`
	ForeignFrom bool     `json:"foreign_from,omitempty"` // the envelope sender's domain is not on this host
	OtherFrom   bool     `json:"other_from,omitempty"`   // a mailbox sending as an address of ANOTHER domain
	Alias       bool     `json:"alias,omitempty"`        // a mailbox sending as another address of its own domain, a subdomain of it or a domain of the same account (claim@ through mail@): shown, not a tell
	NullFrom    bool     `json:"null_from,omitempty"`    // mostly the empty sender <>: read receipts, auto-replies. Shown, not a tell
	Subjects    []string `json:"subjects,omitempty"`     // the most common, up to 3
	Recipients  int      `json:"recipients"`             // distinct
	RcptDomains []string `json:"rcpt_domains,omitempty"` // "gmail.com×812", top 5
	// CopiedTo is set when one address gets (nearly) every message while the
	// rest go to a new address each time: a contact form's "send a copy to
	// the sender" abused to spam, the owner in copy.
	CopiedTo string `json:"copied_to,omitempty"`
}

func (t *tracker) context(key, self string) Context {
	ss := t.samples[key]
	c := Context{Messages: len(ss)}
	if len(ss) == 0 {
		return c
	}
	cwds, froms, subjects, rcpts, doms := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	others := 0
	for _, s := range ss {
		if s.cwd != "" {
			cwds[s.cwd]++
		}
		if s.from != "" {
			froms[s.from]++
		}
		if s.subject != "" {
			subjects[s.subject]++
		}
		for _, r := range s.rcpts {
			if rcpts[r] == 0 {
				if i := strings.LastIndex(r, "@"); i >= 0 {
					doms[r[i+1:]]++
				}
			}
			rcpts[r]++
		}
		others += len(s.rcpts)
	}
	c.Cwd, c.From, c.Recipients = topKey(cwds), topKey(froms), len(rcpts)
	if c.From == "<>" {
		// the empty sender names nobody: a mail client's read receipts
		// ("another domain", 4 warnings in Dec 2026)
		c.From, c.NullFrom = "", true
	}
	if c.From != "" && c.From != self { // a mailbox sending as itself is never a tell
		switch {
		case !strings.Contains(self, "@"):
			c.ForeignFrom = foreignSender(c.From)
		case sameOwner(domainOf(c.From), domainOf(self)):
			// another address of the same owner (titan: mail@pantelos.gr
			// sending its claim@ notices); another domain is the spoofing tell
			c.Alias = true
		default:
			c.ForeignFrom, c.OtherFrom = foreignSender(c.From), true
		}
	}
	for _, kv := range topN(subjects, 3) {
		c.Subjects = append(c.Subjects, kv.k)
	}
	for _, kv := range topN(doms, 5) {
		c.RcptDomains = append(c.RcptDomains, fmt.Sprintf("%s×%d", kv.k, kv.n))
	}
	// the owner on (nearly) every message, most messages also to someone else,
	// and those others (nearly) all different — not a site mailing its owner only
	if top := topN(rcpts, 1); len(top) == 1 && len(ss) >= 5 &&
		float64(top[0].n) >= 0.8*float64(len(ss)) &&
		float64(others-top[0].n) >= 0.8*float64(len(ss)) &&
		float64(len(rcpts)-1) >= 0.8*float64(others-top[0].n) {
		c.CopiedTo = top[0].k
	}
	return c
}

type kv struct {
	k string
	n int
}

func topN(m map[string]int, n int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].k < out[j].k
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func topKey(m map[string]int) string {
	if t := topN(m, 1); len(t) == 1 {
		return t[0].k
	}
	return ""
}

// describe appends a context's telling parts to an alert message, most
// telling first (the message is cut at the column limit).
func (c Context) describe(msg string) string {
	if c.Cwd != "" {
		msg += " · from " + c.Cwd
	}
	if c.From != "" {
		switch {
		case c.ForeignFrom:
			msg += " · as " + c.From + " (not a domain here)"
		case c.OtherFrom:
			msg += " · as " + c.From + " (another domain)"
		case c.Alias:
			msg += " · as " + c.From
		}
	}
	if c.NullFrom {
		msg += " · empty sender (read receipts, auto-replies)"
	}
	if c.CopiedTo != "" {
		msg += fmt.Sprintf(" · contact-form pattern: %s + a new address each", c.CopiedTo)
	} else if c.Recipients > 0 {
		msg += fmt.Sprintf(" · %d different recipients", c.Recipients)
	}
	if len(c.Subjects) > 0 {
		msg += " · «" + c.Subjects[0] + "»"
	}
	return msg
}

// ---- evaluation ----

type abuseFinding struct {
	Type, Severity, Key, Message string
	Expected                     float64  // the spike's expected volume when it opened
	Countries                    []string // a hijack's countries (re-publishing is judged on them)
	// head: a hijack's first clause (who, how, from where), which the
	// publisher reuses when it escalates a warning (hijackEscalation)
	head string
}

// AbuseView is one current finding with its full context, for whats_wrong
// and the mail_traffic view.
type AbuseView struct {
	Type      string   `json:"type"`
	Severity  string   `json:"severity"`
	Key       string   `json:"key"`
	Message   string   `json:"message"`
	Subject   string   `json:"subject"` // the user / mailbox
	Recent    int64    `json:"recent,omitempty"`
	Context   *Context `json:"context,omitempty"`
	IPs       int      `json:"ips,omitempty"`
	Countries []string `json:"countries,omitempty"`
	// StillOpen marks an alert that is no longer a finding this check but is
	// not resolved yet (its volume is still high, or it is held): cfm-web
	// still shows it, so the views do too, with the message it opened with.
	StillOpen bool `json:"still_open,omitempty"`
}

// evaluate returns this check's findings, plus each spike key's recent volume
// (for closing spikes against their opening baseline). ok=false when the store
// could not be read: nothing should change on such a check.
func (t *tracker) evaluate(st *Store, now time.Time) (fs []abuseFinding, recent map[string]int64, ok bool) {
	fs, recent, _, ok = t.evaluateWith(st, now, nil, nil)
	return fs, recent, ok
}

// evaluateWith is evaluate knowing which keys are open (so a finding can stay
// open on a lower threshold than it took to open) and the latest RBL results.
// held lists open keys this check could not judge (no fresh queue reading, a
// blocklist that did not answer): they are neither re-published nor resolved.
func (t *tracker) evaluateWith(st *Store, now time.Time, open map[string]bool, rbl *rblChecker) (fs []abuseFinding, recent map[string]int64, held map[string]bool, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.prune(now)
	recent = map[string]int64{}
	held = map[string]bool{}

	out, outRecent, err := st.anomalyScan(now, nil, "outbound")
	if err != nil {
		return nil, nil, nil, false
	}
	loc, locRecent, err := st.anomalyScan(now, nil, "local_sub")
	if err != nil {
		return nil, nil, nil, false
	}
	for a, n := range outRecent {
		recent["mail:out:"+a] = n
	}
	for a, n := range locRecent {
		recent["mail:script:"+a] = n
	}

	// keys of this check's findings: a spike's tells include a bounce finding
	// of its own (judged first, listed after the spikes as before); a hijack
	// is confirmed by a bounce finding or a spike at warning or above
	found := map[string]bool{}
	var others []AbuseView
	if t.rep != nil {
		t.rep.prune(now)
	}
	for _, more := range [][]AbuseView{t.bounceFindings(now, open, held), queueFindings(now, open, held), rblFindings(rbl, open, held),
		repFindings(st, t.rep, now, open, held), backscatterFindings(now, open, held)} {
		for _, v := range more {
			found[v.Key] = true
			others = append(others, v)
		}
	}
	var views []AbuseView
	for _, a := range loc {
		if systemLocalUsers[a.Addr] {
			continue
		}
		c := t.context("local:"+a.Addr, "")
		key := "mail:script:" + a.Addr
		tell := c.abusive() || found["mail:bounce:local:"+a.Addr]
		if (!tell && t.doneBefore(a, key, open[key])) || belowAlertFloor(a, tell, open[key]) {
			continue
		}
		head, sev := fmt.Sprintf("%s: %d messages sent by scripts in %dh (%s)", a.Addr, a.Recent, anomalyRecentHours, usual(a)), spikeSeverity(a)
		if !tell && mildScriptSpike(a) && t.seenEnough(c, a, open[key], now) {
			sev = volumeOnly(sev)
			head += " · volume only"
		}
		msg := clip(c.describe(head))
		f := abuseFinding{Type: TypeScriptSpike, Severity: sev, Key: "mail:script:" + a.Addr, Message: msg, Expected: expectedOf(a)}
		fs = append(fs, f)
		views = append(views, AbuseView{Type: f.Type, Severity: f.Severity, Key: f.Key, Message: msg, Subject: a.Addr, Recent: a.Recent, Context: &c})
	}
	// a hijack is spotted first (the spike messages below leave out the IP
	// count it already gives) and judged last: its severity depends on what
	// else the same mailbox is doing this check
	cands := t.hijackCandidates(now)
	hijacked := map[string]bool{}
	for _, h := range cands {
		hijacked[h.user] = true
	}
	if now.Sub(t.started) < hijackWindow {
		// after a restart the logins in memory cover less than the window: an
		// open hijack is neither confirmed nor resolved yet
		for k := range open {
			if strings.HasPrefix(k, "mail:hijack:") && !hijacked[strings.TrimPrefix(k, "mail:hijack:")] {
				held[k] = true
			}
		}
	}
	for _, a := range out {
		c := t.context("auth:"+a.Addr, a.Addr)
		key := "mail:out:" + a.Addr
		senders := t.smtpSources(a.Addr, now)
		// the spike's OWN tells. Many SENDING addresses at once is a botnet
		// using the password, not an office (a phone, a desktop and a webmail
		// are three; phones that only read an office mailbox are not counted).
		// A hijack candidate is not one: the spike CONFIRMS the hijack, and a
		// mailbox read from three countries sending its usual run would
		// otherwise confirm it with its own volume — a loop back to the
		// critical pages the hijack severity removed (review of #1599).
		tell := c.abusive() || found["mail:bounce:auth:"+a.Addr] || senders >= spikeManyIPs
		if (!tell && t.doneBefore(a, key, open[key])) || belowAlertFloor(a, tell, open[key]) {
			continue
		}
		head := fmt.Sprintf("%s: %d authenticated messages in %dh (%s)", a.Addr, a.Recent, anomalyRecentHours, usual(a))
		if senders > 1 && !hijacked[a.Addr] {
			head += fmt.Sprintf(" · sent from %d IPs", senders)
		}
		sev := spikeSeverity(a)
		if !tell && a.Kind == "spike" {
			// volume alone (docs/mail-abuse.md "Volume alone"): a shop's
			// orders, a payroll run — one step down: info is listed and
			// logged, below every warning route; only an extreme one still
			// warns. A new sender (no history at all) is not stepped down
			// for its volume: a dormant mailbox suddenly sending is the
			// strongest signal, except as homeRun has it, below.
			sev = volumeOnly(sev)
			head += " · volume only"
		} else if !tell && !hijacked[a.Addr] && a.Kind == "new-sender" && a.Recent < abuseNewCritFloor {
			// after a restart the messages in memory are not the whole run: an
			// address seen before it is unknown, never "the only one"
			whole := open[key] || now.Sub(t.started) >= contextWindow
			if cc := t.homeRun("auth:"+a.Addr, c); cc != "" && whole {
				// season's greetings from the office PC, not a stolen password
				sev = "info"
				head += " · volume only · from one address in " + cc
			} else if c.Messages == 0 && open[key] {
				// its messages have left the context window while the hourly
				// counters still hold them: nothing new to judge. An open
				// finding keeps the severity it was published with.
				sev = "info"
			}
		}
		msg := clip(c.describe(head))
		f := abuseFinding{Type: TypeOutboundSpike, Severity: sev, Key: "mail:out:" + a.Addr, Message: msg, Expected: expectedOf(a)}
		fs = append(fs, f)
		// a spike confirms a hijack at warning or above (a tell of its own, or
		// extreme), or when it is far past the sender's record: a volume-only
		// info one a little over its record is an owner's run as often as not,
		// and on a trip that is no stolen password; half again its record is
		if sev != "info" || farPastPeak(a) {
			found[f.Key] = true
		}
		// IPs: every login source of the mailbox (as it always was); the
		// message's "sent from N IPs" counts the sending ones
		views = append(views, AbuseView{Type: f.Type, Severity: f.Severity, Key: f.Key, Message: msg, Subject: a.Addr, Recent: a.Recent, IPs: len(t.authIPs[a.Addr]), Context: &c})
	}
	for _, v := range others {
		fs = append(fs, abuseFinding{Type: v.Type, Severity: v.Severity, Key: v.Key, Message: v.Message})
		views = append(views, v)
	}
	var ask []string // only a candidate nothing else confirmed costs file reads
	for _, h := range cands {
		if len(h.used(found)) == 0 {
			ask = append(ask, h.user)
		}
	}
	rules := t.rulesChanged(ask, now)
	for _, h := range cands {
		f := h.finding(found, rules)
		fs = append(fs, f)
		c := t.context("auth:"+h.user, h.user)
		views = append(views, AbuseView{Type: f.Type, Severity: f.Severity, Key: f.Key, Message: f.Message, Subject: h.user, IPs: h.sources, Countries: h.countries, Context: &c})
	}
	t.last, t.lastCheck = views, now
	t.src.save()
	return fs, recent, held, true
}

// CurrentAbuse returns the latest mail-abuse check's findings with their
// context and when it ran; nil and a zero time before the first check, when the
// collector is not running, or when the check is off.
func CurrentAbuse() ([]AbuseView, time.Time) {
	sharedMu.RLock()
	c := coll
	sharedMu.RUnlock()
	if c == nil || !abuseOn.Load() {
		return nil, time.Time{}
	}
	c.ab.mu.Lock()
	views, at := append([]AbuseView(nil), c.ab.last...), c.ab.lastCheck
	c.ab.mu.Unlock()
	if at.IsZero() {
		return nil, at
	}
	current := make(map[string]bool, len(views))
	for _, v := range views {
		current[v.Key] = true
	}
	c.pub.mu.Lock()
	c.pub.load()
	for i, v := range views {
		// an open alert is never downgraded (publishing only follows a rise):
		// a hijack paged critical and re-judged a warning this hour shows as
		// what the team was told, with that message
		if o, ok := c.pub.open[v.Key]; ok && sevRank(o.Severity) > sevRank(v.Severity) {
			views[i].Severity, views[i].Message = o.Severity, o.Message
		}
	}
	for key, o := range c.pub.open {
		if !current[key] {
			views = append(views, AbuseView{Type: o.Type, Severity: o.Severity, Key: key, Message: o.Message,
				Subject: keySubject(key), StillOpen: true})
		}
	}
	c.pub.mu.Unlock()
	return views, at
}

// belowAlertFloor: a MILD small spike (under abuseAlertFloor messages, under
// abuseCritRatio× its usual) is not an alert — a newsletter or a busy day. A
// small one far above its usual (a quiet site hacked, 45 a day at 45×), or one
// with a tell of abuse (Context.abusive, bounces of its own, many SENDING
// addresses — not a hijack candidate, which the spike confirms instead),
// still is; and an open one keeps being judged.
func belowAlertFloor(a Anomaly, tell, open bool) bool {
	if open || a.Recent >= abuseAlertFloor || a.Ratio >= abuseCritRatio {
		return false
	}
	return !tell
}

// abusive: the context carries a tell of abuse — a sender outside this
// host's domains, a mailbox sending as another domain, the contact-form
// pattern. The caller adds what lives outside the context (bounces of its
// own, 10+ sending addresses); logins from many countries are not a tell of a
// spike (the spike confirms the hijack, never the other way round).
func (c Context) abusive() bool {
	return c.ForeignFrom || c.OtherFrom || c.CopiedTo != ""
}

// doneBefore: a spike under the sender's own peak over the last
// anomalyPeakDays (Anomaly.Peak) is a burst it has sent before — itadmin@'s
// 177 one morning and 176 the next was paged both days (titan, Oct 2026).
// Asked only when nothing looks abusive. Never for an open finding (its own
// incident is in the peak by then), nor for a sender alerted on (warning or
// critical) within the peak's days: that peak may be the thief's first wave.
// Spikes resolved before this memory existed (cfm 2026-10-14) are not in it.
// At or under the peak (Anomaly.UnderPeak): a fixed-size run sent the same
// way every day equals its peak. A peak that could not be read is no peak:
// every spike is judged as before the peak existed (a hacked site's script
// spike must not wait on the store; a mailbox's tell-less one is info).
func (t *tracker) doneBefore(a Anomaly, key string, open bool) bool {
	return !open && !t.alerted[key] && a.UnderPeak
}

// hijackConfirmFactor: a volume-only spike this many times its own peak (or
// with no peak at all) confirms a hijack candidate's hijack.
const hijackConfirmFactor = 1.5

func farPastPeak(a Anomaly) bool {
	if a.Kind != "spike" {
		return true // a new sender: no record to be near
	}
	return a.Peak == 0 || float64(a.Recent) >= hijackConfirmFactor*float64(a.Peak)
}

// setAlerted records the spike keys alerted on within anomalyPeakDays
// (publisher.alertedSpikes), read by doneBefore.
func (t *tracker) setAlerted(keys map[string]bool) {
	t.mu.Lock()
	t.alerted = keys
	t.mu.Unlock()
}

// smtpSources counts the distinct sources a mailbox SENT mail from (SMTP
// AUTH) within hijackWindow — fetchers and gateways each one source, the
// node's own and private addresses none (authSource). Logins are kept for
// hijackWindow (1 h), the spike's window is 2 h: a botnet that stopped over an
// hour ago is not counted.
func (t *tracker) smtpSources(user string, now time.Time) int {
	cutoff := now.Add(-hijackWindow)
	srcs := map[string]bool{}
	smtp := viaIndex("smtp")
	for ip, a := range t.authIPs[user] {
		if a.via[smtp].IsZero() || a.via[smtp].Before(cutoff) {
			continue
		}
		if src, _ := authSource(ip); src != "" {
			srcs[src] = true
		}
	}
	return len(srcs)
}

// volumeOnly is a spike's severity with no tell of abuse: one step down.
func volumeOnly(sev string) string {
	if sev == "critical" {
		return "warning"
	}
	return "info"
}

// mildScriptSpike: a site with a history of its own sending a few times more
// than usual (an e-shop's busy day: 50–121 messages at 3–4×, 15 warnings in two
// weeks, Dec 2026). Volume alone never clears a quiet site: a hacked one sends
// as its own domain and shows no tell, so from abuseCritRatio× (the real ones
// ran at 11–45×) or abuseNewCritFloor messages it warns as before.
func mildScriptSpike(a Anomaly) bool {
	return a.Kind == "spike" && a.Ratio < abuseCritRatio && a.Recent < abuseNewCritFloor
}

// seenEnough: whether "nothing looks abusive" about a spike rests on its own
// messages. The counters survive a restart, the messages behind the tells do
// not: a spike hardly any of which was read is unknown, not harmless. An open
// finding was judged when it opened.
func (t *tracker) seenEnough(c Context, a Anomaly, open bool, now time.Time) bool {
	if open {
		return true
	}
	return c.Messages > 0 && (now.Sub(t.started) >= contextWindow || int64(c.Messages)*2 >= a.Recent)
}

// homeCountries are the fleet's customers' own (the leniency list's: GR, CY).
var homeCountries = map[string]bool{"GR": true, "CY": true}

// homeRunMaxBounce: the share of bounced deliveries an owner's own mailing
// stays under; harvested addresses bounce far more.
const homeRunMaxBounce = 0.05

// homeRun reports the country when every message of a rarely sending mailbox
// in the window came from ONE address in a home country and (nearly) none
// bounced: its owner writing to their contacts (79 greetings from an office in
// 28 minutes, Dec 2026, was paged as a stolen mailbox). "" when anything is
// unknown. The caller has checked the sender (no tell) and the volume. What
// this misses: a stolen password used from one Greek or Cypriot address, under
// abuseNewCritFloor messages, to addresses that exist.
func (t *tracker) homeRun(key string, c Context) string {
	if c.From == "" { // the empty sender or none logged: not known to be the owner
		return ""
	}
	src, country, self := "", "", strings.TrimPrefix(key, "auth:")
	for _, s := range t.samples[key] {
		// every sender, not the most common one: some of the run going out as
		// somebody else is no owner writing to their contacts
		if s.from != "<>" && s.from != self && !sameOwner(domainOf(s.from), domainOf(self)) {
			return ""
		}
		one, cc := authSource(s.ip)
		if one == "" || !homeCountries[cc] || (src != "" && one != src) {
			return ""
		}
		src, country = one, cc
	}
	bounced := 0
	for _, o := range t.outcomes[key] {
		if o.bounced {
			bounced++
		}
	}
	if n := len(t.outcomes[key]); n == 0 || float64(bounced) > homeRunMaxBounce*float64(n) {
		return ""
	}
	return country
}

func usual(a Anomaly) string {
	if a.Kind == "new-sender" {
		return "it rarely sends mail"
	}
	return fmt.Sprintf("%.0f× its usual %.1f/h", a.Ratio, a.BaselinePerHour)
}

func expectedOf(a Anomaly) float64 { return a.BaselinePerHour * anomalyRecentHours }

func spikeSeverity(a Anomaly) string {
	switch {
	case a.Kind == "new-sender" && a.Recent >= abuseNewCritFloor:
		return "critical"
	case a.Kind != "new-sender" && a.Recent >= abuseCritFloor && a.Ratio >= abuseCritRatio:
		return "critical"
	}
	return "warning" // a new shop or a migrated account starting to send is not a page at 50
}

// clip keeps a message inside cfm-web's 255-character event column.
func clip(s string) string {
	if r := []rune(s); len(r) > 240 {
		return string(r[:239]) + "…"
	}
	return s
}

func unionSorted(a, b []string) []string {
	m := map[string]bool{}
	for _, s := range a {
		m[s] = true
	}
	for _, s := range b {
		m[s] = true
	}
	if len(m) == 0 {
		return nil
	}
	return sortedKeys(m)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	localDomMu   sync.Mutex
	localDoms    map[string]bool   // the domains served here
	domOwners    map[string]string // domain → its account
	localDomRead time.Time
)

// loadDomainsLocked refreshes the host's domain lists every 10 minutes.
func loadDomainsLocked() {
	if localDoms != nil && time.Since(localDomRead) <= 10*time.Minute {
		return
	}
	localDoms, domOwners, localDomRead = map[string]bool{}, map[string]string{}, time.Now()
	for _, p := range localDomainFiles {
		readDomainFile(p, func(dom, _ string) { localDoms[dom] = true })
	}
	for _, p := range domainOwnerFiles {
		readDomainFile(p, func(dom, owner string) {
			if owner != "" && owner != "nobody" { // "*: nobody"
				domOwners[dom] = owner
			}
		})
	}
}

// foreignSender reports whether an envelope sender's domain is not one this
// host serves (a subdomain of a served one is). Unknown (no domain list at
// all) is never foreign.
func foreignSender(from string) bool {
	i := strings.LastIndex(from, "@")
	if i < 0 {
		return false
	}
	dom := strings.TrimSuffix(from[i+1:], ">")
	localDomMu.Lock()
	defer localDomMu.Unlock()
	loadDomainsLocked()
	if len(localDoms) == 0 {
		return false
	}
	for ; strings.Contains(dom, "."); dom = dom[strings.IndexByte(dom, '.')+1:] {
		if localDoms[dom] {
			return false
		}
	}
	return true
}

// sameOwner reports whether a mailbox of domain self sending as domain from
// is the same customer: the same domain, two domains of one account, or (when
// the panel does not say whose they are) a subdomain of its own. Never the
// parent domain on the name alone: a tenant's customer.host.gr is not host.gr.
func sameOwner(from, self string) bool {
	if from == self {
		return true
	}
	localDomMu.Lock()
	defer localDomMu.Unlock()
	loadDomainsLocked()
	a, b := domOwners[from], domOwners[self]
	if a != "" && b != "" {
		return a == b
	}
	return self != "" && strings.HasSuffix(from, "."+self)
}

// readDomainFile calls fn for each "dom" or "dom: user" line.
func readDomainFile(p string, fn func(dom, owner string)) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		dom, owner, _ := strings.Cut(l, ":")
		if dom = strings.ToLower(strings.TrimSpace(dom)); dom != "" {
			fn(dom, strings.TrimSpace(owner))
		}
	}
}

// ---- edge-triggered publishing ----

type openFinding struct {
	Type     string  `json:"type"`
	Severity string  `json:"severity"`
	Message  string  `json:"message"`
	Expected float64 `json:"expected"`
	// QuietSince is when a spike stopped being a finding while staying open
	// on volume (zero while it is one).
	QuietSince time.Time `json:"quiet_since,omitempty"`
	// Countries: a hijack's countries when it was published.
	Countries []string `json:"countries,omitempty"`
	// CountrySeen: when an open hijack last listed each country, within
	// hijackEpisode (the episode rule counts these, not Countries: a finding
	// open for days must not add its days up into "within a day")
	CountrySeen map[string]time.Time `json:"country_seen,omitempty"`
}

// pastFinding is a resolved finding remembered after it closed: a hijack for
// hijackQuiet (publisher.quiet), a warning / critical spike for
// anomalyPeakDays (publisher.alertedSpikes).
type pastFinding struct {
	Countries []string  `json:"countries"`
	Severity  string    `json:"severity"`
	At        time.Time `json:"at"` // when it was resolved
	// Last: a hijack's countries of the finding resolved at At alone
	// (Countries holds those of the findings before it within hijackRepeat
	// too); the episode rule reads it
	Last []string `json:"last,omitempty"`
}

type publisher struct {
	mu     sync.Mutex
	path   string // "" = not persisted
	loaded bool
	open   map[string]openFinding
	past   map[string]pastFinding // resolved hijacks and spikes, kept in pastPath()
	// pastDirty: past changed since it was last written (it rarely does; the
	// open findings are written every check, as before)
	pastDirty bool
}

// pastPath is where resolved findings are remembered (hijacks for
// hijackQuiet, spikes for anomalyPeakDays), next to the open findings. The
// file name predates the spikes.
func (p *publisher) pastPath() string {
	return strings.TrimSuffix(p.path, ".json") + "_hijacks.json"
}

// quiet reports a WARNING hijack that is the warning resolved within
// hijackQuiet again, from no new country. It is not published (whats_wrong
// and mail_traffic still list it), and it renews the memory: an owner behind
// the same VPN every day is not paged again every week.
func (p *publisher) quiet(f abuseFinding, now time.Time) bool {
	h, ok := p.past[f.Key]
	if !ok || now.Sub(h.At) >= hijackQuiet || f.Severity == "critical" || h.Severity == "critical" {
		// a critical one is never quiet, nor anything after one: that
		// password was being used, and it may not have been changed
		return false
	}
	was := map[string]bool{}
	for _, cc := range h.Countries {
		was[cc] = true
	}
	for _, cc := range f.Countries {
		if !was[cc] {
			return false
		}
	}
	h.At = now // still the same pattern: remembered from its latest sighting
	p.past[f.Key] = h
	p.pastDirty = true
	return true
}

func (p *publisher) load() {
	if p.loaded {
		return
	}
	p.loaded = true
	p.open = map[string]openFinding{}
	p.past = map[string]pastFinding{}
	if p.path == "" {
		return
	}
	if raw, err := os.ReadFile(p.path); err == nil {
		if json.Unmarshal(raw, &p.open) != nil {
			p.open = map[string]openFinding{}
		}
	}
	if raw, err := os.ReadFile(p.pastPath()); err == nil {
		if json.Unmarshal(raw, &p.past) != nil {
			p.past = map[string]pastFinding{}
		}
	}
}

func (p *publisher) save(now time.Time) {
	for k, h := range p.past {
		keep := hijackRepeat
		if !strings.HasPrefix(k, "mail:hijack:") {
			keep = anomalyPeakDays * 24 * time.Hour
		}
		if now.Sub(h.At) >= keep {
			delete(p.past, k)
			p.pastDirty = true
		}
	}
	if p.path == "" {
		return
	}
	writeState(p.path, p.open)
	if p.pastDirty && writeState(p.pastPath(), p.past) {
		p.pastDirty = false
	}
}

func writeState(path string, v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		logging.Logf("[mailtraffic] abuse state not saved: %v", err)
		return false
	}
	if err := os.Rename(tmp, path); err != nil {
		logging.Logf("[mailtraffic] abuse state not saved: %v", err)
		return false
	}
	return true
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 2
	case "warning":
		return 1
	}
	return 0
}

// alertedSpikes lists the spike keys alerted on (warning or critical) that
// are open or closed within anomalyPeakDays: their sender's peak may hold that
// incident, so it is no "done before" (tracker.doneBefore). An info spike
// (volume only) is not remembered: a sender's usual run that once set a new
// record would otherwise never be "done before" again, and be listed every
// day — a tell-less second wave under a first one is indistinguishable from
// that run, and the first wave was already listed.
func (p *publisher) alertedSpikes(now time.Time) map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.load()
	out := map[string]bool{}
	for k, o := range p.open {
		if (o.Type == TypeOutboundSpike || o.Type == TypeScriptSpike) && sevRank(o.Severity) >= sevRank("warning") {
			out[k] = true
		}
	}
	for k, h := range p.past {
		if !strings.HasPrefix(k, "mail:hijack:") && sevRank(h.Severity) >= sevRank("warning") && now.Sub(h.At) < anomalyPeakDays*24*time.Hour {
			out[k] = true
		}
	}
	return out
}

// openKeys lists the findings currently open.
func (p *publisher) openKeys() map[string]bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.load()
	out := make(map[string]bool, len(p.open))
	for k := range p.open {
		out[k] = true
	}
	return out
}

// apply publishes what is new or worse, and resolves what is over.
func (p *publisher) apply(fs []abuseFinding, recent map[string]int64, now time.Time) {
	p.applyHeld(fs, recent, nil, now)
}

// applyHeld is apply that leaves the held keys (not judged this check) as
// they are.
func (p *publisher) applyHeld(fs []abuseFinding, recent map[string]int64, held map[string]bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.load()
	current := map[string]bool{}
	for _, f := range fs {
		current[f.Key] = true
		prev, seen := p.open[f.Key]
		if seen && !prev.QuietSince.IsZero() {
			prev.QuietSince = time.Time{} // a finding again: not quiet
			p.open[f.Key] = prev
		}
		if seen && f.Type == TypeHijack {
			prev.Countries = unionSorted(prev.Countries, f.Countries) // every country of the episode
			prev.CountrySeen = touchCountries(prev.CountrySeen, f.Countries, now)
			p.open[f.Key] = prev
		}
		if f.Type == TypeHijack && f.Severity == "warning" {
			ep := f.Countries
			if seen {
				ep = recentCountries(prev.CountrySeen, now) // the last day's, not the episode's
			}
			if why := p.hijackEscalation(f.Key, ep, now); why != "" {
				head := f.head
				if head == "" {
					head = f.Message
				}
				f.Severity = "critical"
				f.Message = clip(head + " · " + why + " — likely a stolen password")
			}
		}
		if seen && sevRank(f.Severity) <= sevRank(prev.Severity) {
			continue // still open, no worse: nothing new to say
		}
		if !seen && f.Type == TypeHijack && p.quiet(f, now) {
			continue // the same hijack as last time: already said
		}
		if !publish(f.Type, f.Severity, f.Key, f.Message, now) {
			continue // no sink yet: retried next check
		}
		exp := f.Expected
		if seen {
			exp = prev.Expected // keep the baseline from before the incident
		}
		o := openFinding{Type: f.Type, Severity: f.Severity, Message: f.Message, Expected: exp, Countries: unionSorted(prev.Countries, f.Countries)}
		if f.Type == TypeHijack {
			o.CountrySeen = touchCountries(prev.CountrySeen, f.Countries, now)
		}
		p.open[f.Key] = o
	}
	for key, o := range p.open {
		if current[key] || held[key] {
			continue
		}
		n := recent[key]
		spike := o.Type == TypeScriptSpike || o.Type == TypeOutboundSpike
		settled := false
		if spike && n >= anomalySpikeFloor && float64(n) > math.Max(o.Expected*abuseCloseFactor, 0) {
			// the ratio fell (the incident became its own baseline) but the
			// volume did not — unless there never was a baseline before it (a
			// new sender): then, after a while, this volume is simply its normal
			if o.QuietSince.IsZero() {
				o.QuietSince = now
				p.open[key] = o
			}
			canSettle := o.Expected == 0 && o.Type == TypeOutboundSpike && o.Severity != "critical" && n < abuseNewCritFloor
			if !canSettle || now.Sub(o.QuietSince) < abuseNewSettle {
				continue
			}
			settled = true
		}
		var msg string
		switch o.Type {
		case TypeHijack:
			msg = "no logins from many places within the last hour; back from new countries within 30 days, it is critical (was: " + o.Message + ")"
			if o.Severity == "critical" {
				msg = "no more logins from many places — still change the password (was: " + o.Message + ")"
			}
		case TypeBounceSpike:
			msg = "bounces back to normal (was: " + o.Message + ")"
		case TypeQueueHog:
			msg = "no longer filling the queue (was: " + o.Message + ")"
			if strings.HasSuffix(key, ":<>") || strings.HasSuffix(key, ":MAILER-DAEMON") { // Postfix's name for it, before it was mapped
				// bounces are no longer judged at all (abuse_signals.go)
				msg = "bounce messages are no longer reported as filling the queue (was: " + o.Message + ")"
			}
		case TypeRBLListed:
			msg = "no longer listed (was: " + o.Message + ")"
		default:
			msg = fmt.Sprintf("back to normal, %d in %dh (was: %s)", n, anomalyRecentHours, o.Message)
			if settled {
				msg = fmt.Sprintf("a new sender at a steady %d in %dh — now its usual volume (was: %s)", n, anomalyRecentHours, o.Message)
			}
		}
		msg = clip(msg)
		if publish(TypeRecovered, "info", key, msg, now) {
			if o.Type == TypeHijack {
				p.past[key] = p.hijackPast(key, o, now)
				p.pastDirty = true
			} else if spike && sevRank(o.Severity) >= sevRank("warning") {
				p.past[key] = pastFinding{Countries: o.Countries, Severity: o.Severity, At: now}
				p.pastDirty = true
			}
			delete(p.open, key)
		}
	}
	p.save(now)
}

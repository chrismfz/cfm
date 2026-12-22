package mailmeter

import (
	"regexp"
	"strings"
)

// reputation.go — the reputation half of the deliverability view
// (docs/mail-deliverability.md): which big mailbox provider is blocking or
// throttling this server, why (a reason CLASS, not the per-message text),
// and through which path (a forwarder relaying inbound mail on, or mail the
// node's own senders wrote). On 2026-12-08..10 Microsoft consumer mail
// refused rigel (S3150) after Gmail and Yahoo had been throttling the fleet
// for days, about half of it through forwarders; every sign was in the
// mainlog and nobody saw it.
//
// Pure and read-only like the rest of the package: no I/O, no clock.

// Reason classes. A delivered attempt is ClassDelivered; a failure (defer or
// bounce) is one of the others.
const (
	ClassDelivered = "delivered"
	ClassBlock     = "block"     // hard reputation: an IP / sender on the receiver's block list
	ClassThrottle  = "throttle"  // soft reputation: rate limited, volume, complaints
	ClassAuth      = "auth"      // SPF / DKIM / DMARC policy
	ClassRecipient = "recipient" // no such user: not reputation, feeds the bounce rate
	ClassOther     = "other"
)

// Reputation provider groups, by the MX that answered (not the recipient's
// domain: a company domain hosted at Microsoft 365 answers from
// *.mail.protection.outlook.com and is judged by M365, not by Outlook.com).
const (
	ProvMicrosoftConsumer = "microsoft_consumer" // Outlook.com / Hotmail / Live: *.olc.protection.outlook.com
	ProvMicrosoft365      = "microsoft_365"      // corporate M365: *.mail.protection.outlook.com, *.mx.microsoft
	ProvGoogle            = "google"
	ProvYahooAOL          = "yahoo_aol"
	ProvApple             = "apple"
	ProvTelstra           = "telstra"
	ProvOther             = "other"
)

// BigProviders are the groups whose block of this server is a critical
// alert: each holds a large share of every e-shop's customers.
var BigProviders = map[string]bool{
	ProvMicrosoftConsumer: true,
	ProvGoogle:            true,
	ProvYahooAOL:          true,
	ProvApple:             true,
	ProvTelstra:           true,
}

// consumerMSDomains are Outlook.com's own domains, matched exactly: they
// stand for the provider only when no MX answered and the recipient's domain
// is all there is.
var consumerMSDomains = map[string]bool{
	"hotmail.com": true, "hotmail.gr": true, "outlook.com": true, "outlook.com.gr": true,
	"live.com": true, "msn.com": true,
}

// ReputationProvider maps a remote MX host (or, when no host answered, the
// recipient's domain) to its reputation group.
func ReputationProvider(host string) string {
	host = strings.ToLower(strings.Trim(strings.TrimSuffix(host, "."), "[]"))
	switch {
	case host == "":
		return ProvOther
	case underDomain(host, "mail.protection.outlook.com", "mx.microsoft"):
		// before the consumer row: both sit under outlook.com
		return ProvMicrosoft365
	case underDomain(host, "olc.protection.outlook.com") || consumerMSDomains[host]:
		return ProvMicrosoftConsumer
	case underDomain(host, "google.com", "googlemail.com", "gmail.com"):
		return ProvGoogle
	case underDomain(host, "yahoodns.net", "yahoo.cloud", "yahoo.com", "yahoo.net", "yahoo.gr", "aol.com", "ymail.com"):
		return ProvYahooAOL
	case underDomain(host, "icloud.com", "apple.com", "me.com", "mac.com"):
		return ProvApple
	case underDomain(host, "bigpond.com", "bigpond.net.au", "telstra.com"):
		return ProvTelstra
	}
	return ProvOther
}

// reasonPattern is one row of the reason table: a lowercase substring, or a
// regexp when re is set.
type reasonPattern struct {
	sub string
	re  *regexp.Regexp
}

func (p reasonPattern) match(l string) bool {
	if p.re != nil {
		return p.re.MatchString(l)
	}
	return strings.Contains(l, p.sub)
}

func subs(ss ...string) []reasonPattern {
	out := make([]reasonPattern, 0, len(ss))
	for _, s := range ss {
		out = append(out, reasonPattern{sub: s})
	}
	return out
}

// reasonTable classifies a remote answer, first row first: a block list
// answer also carries "5.7.1", which the auth row would otherwise take. Add a
// provider's new code here, with a fixture line in reputation_test.go.
var reasonTable = []struct {
	class    string
	patterns []reasonPattern
}{
	// A domain list hit (Spamhaus DBL, URIBL, SURBL) is about a domain in the
	// message, the sender's content, not this server's address: never a
	// "blocked" finding, although the answer says "spamhaus" / "blocked".
	{ClassOther, append(subs(
		"uribl", "surbl", "domain present in", "domain block list", "domain blocklist",
	), reasonPattern{re: regexp.MustCompile(`\bdbl\b`)})},
	{ClassBlock, append(subs(
		"s3150", "s3140", "5.7.511", "banned sending ip", "is blacklisted", "blocked using",
		"block list", "blocklist", "spamhaus", "barracuda", "poor reputation", "ib115",
	), reasonPattern{re: regexp.MustCompile(`\blisted (at|in|on|by)\b`)})},
	// Gmail's sender requirements, before the throttle row: "421-4.7.32 Your
	// email has been rate limited because the From: header isn't aligned" is
	// one sender's wrong identity, not a limit on this server (rigel, Dec
	// 2026: a shop's form sending as a gmail address read as "Gmail is
	// rate-limiting this server"). 26/27 SPF, 30 DKIM, 32 From:, 40 DMARC.
	{ClassAuth, []reasonPattern{{re: regexp.MustCompile(`\b[45]\.7\.(26|27|30|32|40)\b`)}}},
	{ClassThrottle, subs(
		"4.7.28", "tss04", "tss09", "4.7.650", "4.7.500", "unusual rate", "unexpected volume",
		"user complaints", "rate limited", "rate-limited",
	)},
	{ClassAuth, append(subs(
		"not authorized to send",
	), reasonPattern{re: regexp.MustCompile(`5\.7\.1\b.*\bdmarc\b`)})},
	{ClassRecipient, subs(
		"5.1.1", "user unknown", "mailbox not found", "no such user", "does not exist",
		"recipient address rejected: user", "mailbox unavailable",
	)},
}

// ReasonClass classifies the text of a failed delivery's remote answer.
func ReasonClass(reason string) string {
	l := strings.ToLower(reason)
	for _, row := range reasonTable {
		for _, p := range row.patterns {
			if p.match(l) {
				return row.class
			}
		}
	}
	return ClassOther
}

// Attempt is one remote delivery attempt with what the reputation view needs.
type Attempt struct {
	Outcome   Outcome
	Group     string // ReputationProvider
	Class     string // reason class (ClassDelivered on success)
	MsgID     string // exim message id / postfix queue id ("" when unknown)
	Forwarded bool   // exim *forwarded* transport: inbound mail relayed on by a forwarder
	// Forwarder is the local address whose forwarder sent it on (exim's
	// `<original>` / `(parent)` on a forwarded delivery), lowercased.
	Forwarder string
	// DKIMDomain is the domain Gmail names in a per-DKIM-domain throttle
	// ("…originating from your DKIM domain [x]"): usually a spam domain whose
	// mail our forwarders relayed.
	DKIMDomain string
	Code       string // leading SMTP code
	Raw        string // the remote answer (for samples)
}

var (
	reDKIMDomain = regexp.MustCompile(`(?i)dkim(?:\\n|\s|\d{3}-[\d.]+)*domain \[([a-z0-9.-]+)`)
	rePfxQID     = regexp.MustCompile(`postfix/smtp\[\d+\]:\s+([0-9A-Za-z]+):`)
)

// ParseEximAttempt is ParseEximDelivery with the reputation fields.
func ParseEximAttempt(line string) (Attempt, bool) {
	d, ok := ParseEximDelivery(line)
	if !ok {
		return Attempt{}, false
	}
	line = strings.TrimRight(line, "\r\n")
	a := Attempt{Outcome: d.Outcome, Code: d.Code, MsgID: eximMsgIDBefore(line)}
	host := ""
	if h := reEximHost.FindStringSubmatch(line); h != nil {
		host = strings.Trim(h[1], "()")
	}
	flag := reEximFlag.FindStringSubmatch(line)
	if host == "" && flag != nil {
		host = eximRecipientDomain(line, flag)
	}
	a.Group = ReputationProvider(host)
	if t := reEximT.FindStringSubmatch(line); t != nil && strings.Contains(strings.ToLower(t[1]), "forward") {
		a.Forwarded = true
		if flag != nil {
			a.Forwarder = eximForwarder(line, flag[1])
		}
	}
	if d.Outcome == Delivered {
		a.Class = ClassDelivered
		return a, true
	}
	a.Raw = eximDeliveryReason(line, false)
	a.Class = ReasonClass(a.Raw)
	if m := reDKIMDomain.FindStringSubmatch(a.Raw); m != nil {
		a.DKIMDomain = strings.ToLower(m[1])
	}
	return a, true
}

// eximForwarder returns the local address a forwarded delivery was redirected
// from: `** final@remote (parent@local) <original@local> R=…` — the original
// in angle brackets when logged, else the parent in parentheses.
func eximForwarder(line, flag string) string {
	i := strings.Index(line, " "+flag+" ")
	if i < 0 {
		return ""
	}
	f := strings.Fields(line[i+len(flag)+2:])
	parent := ""
	for j := 1; j < len(f) && j < 3; j++ {
		tok := strings.TrimRight(f[j], ":")
		switch {
		case strings.HasPrefix(tok, "<") && strings.HasSuffix(tok, ">") && strings.Contains(tok, "@"):
			return lower(strings.Trim(tok, "<>"))
		case strings.HasPrefix(tok, "(") && strings.HasSuffix(tok, ")") && strings.Contains(tok, "@"):
			parent = lower(strings.Trim(tok, "()"))
		}
	}
	return parent
}

// ParsePostfixAttempt is ParsePostfixDelivery with the reputation fields.
// Postfix logs no forwarding path; every attempt counts as direct.
func ParsePostfixAttempt(line string) (Attempt, bool) {
	d, ok := ParsePostfixDelivery(line)
	if !ok {
		return Attempt{}, false
	}
	a := Attempt{Outcome: d.Outcome, Code: d.Code}
	if m := rePfxQID.FindStringSubmatch(line); m != nil {
		a.MsgID = m[1]
	}
	host := ""
	if rel := rePfxRelay.FindStringSubmatch(line); rel != nil {
		host = relayHost(rel[1])
	}
	a.Group = ReputationProvider(host)
	if d.Outcome == Delivered {
		a.Class = ClassDelivered
		return a, true
	}
	a.Raw = postfixDeliveryReason(line)
	a.Class = ReasonClass(a.Raw)
	if m := reDKIMDomain.FindStringSubmatch(a.Raw); m != nil {
		a.DKIMDomain = strings.ToLower(m[1])
	}
	return a, true
}

// Origin is what an arrival line says about who sent a message: the envelope
// sender and, on cPanel, the submitting account.
type Origin struct {
	MsgID  string
	Sender string // envelope sender, lowercased; "" for a bounce (<>)
	User   string // cPanel / unix account (U=), "" when not logged
	// SpamScore is SpamAssassin's score from a `SpamAssassin as <user>
	// detected message as spam (x.x)` warning, "" when none was logged.
	SpamScore string
}

var (
	reEximArrivalSender = regexp.MustCompile(`\s<=\s(\S+)`)
	reEximU             = regexp.MustCompile(`\sU=(\S+)`)
	reEximSpamWarn      = regexp.MustCompile(`SpamAssassin as (\S+) detected message as spam \(([-0-9.]+)\)`)
	reEximMsgIDField    = regexp.MustCompile(`^\S+ \S+ (?:\[\d+\] )?(\S+) `)
	rePfxFrom           = regexp.MustCompile(`postfix/qmgr\[\d+\]:\s+([0-9A-Za-z]+): from=<([^>]*)>`)
)

// ParseEximOrigin reads an arrival (`<=`) line or cPanel's SpamAssassin
// warning for the same message. ok=false for any other line.
func ParseEximOrigin(line string) (Origin, bool) {
	line = strings.TrimRight(line, "\r\n")
	if m := reEximSpamWarn.FindStringSubmatch(line); m != nil {
		id := ""
		if f := reEximMsgIDField.FindStringSubmatch(line); f != nil {
			id = f[1]
		}
		if id == "" {
			return Origin{}, false
		}
		return Origin{MsgID: id, User: m[1], SpamScore: m[2]}, true
	}
	if eximFlag(line) != "<=" {
		return Origin{}, false
	}
	o := Origin{MsgID: eximMsgID(line)}
	if m := reEximArrivalSender.FindStringSubmatch(line); m != nil && m[1] != "<>" {
		o.Sender = lower(strings.Trim(m[1], "<>"))
	}
	if m := reEximU.FindStringSubmatch(line); m != nil {
		o.User = m[1]
	}
	return o, o.MsgID != ""
}

// ParsePostfixOrigin reads qmgr's `QID: from=<sender>` line.
func ParsePostfixOrigin(line string) (Origin, bool) {
	m := rePfxFrom.FindStringSubmatch(line)
	if m == nil {
		return Origin{}, false
	}
	return Origin{MsgID: m[1], Sender: lower(m[2])}, true
}

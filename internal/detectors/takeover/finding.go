package takeover

// finding.go — what a finding says.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"cfm/internal/logins"
)

func (e *Engine) finding(s *session, sev string) Finding {
	places := s.hist.places(s.Cred, s.Service == svcCPanel, e.cfg.MinHistoryDays)
	f := Finding{
		Severity: sev, Key: incidentKey(s), Account: s.Account, Service: s.Service, User: s.User,
		Client: s.Client, ClientKey: s.Key, Country: s.CC, ASN: s.ASN,
		Origin: s.Origin, Creator: s.Creator, Novelty: s.Novelty, When: s.Start,
	}
	for cc := range places {
		f.Known = append(f.Known, cc)
	}
	sort.Strings(f.Known)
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
	what, login := "cPanel session", "this account"
	switch s.Service {
	case logins.SSH:
		what, login = "ssh login", "this login"
	case logins.FTP:
		what, login = "FTP login", "this login"
		if s.User != s.Account {
			what += " as " + s.User
		}
	case logins.WordPress:
		what, login = "WordPress login on "+s.User, "this site"
	}
	var why string
	if s.Service == logins.WordPress && len(places) == 0 {
		why = fmt.Sprintf("a foreign country, and no earlier admin login is known here (in %d days)", e.cfg.HistoryDays)
	} else if s.Novelty == "country" {
		why = fmt.Sprintf("a country %s was not used from in %d days (it was from %s)",
			login, e.cfg.HistoryDays, placesText(places))
	} else {
		why = fmt.Sprintf("a network %s was not used from (every login in %d days came from %s, on %d days)",
			login, e.cfg.HistoryDays, s.hist.singleASN(e.cfg.ASNMinDays), s.hist.PwDays)
	}
	msg := fmt.Sprintf("%s: %s from %s (%s), %s; %s at %s UTC",
		s.Account, what, who, place, why, openedText(s), s.Start.UTC().Format("2006-01-02 15:04:05"))
	// what it did, by kind, in the order first done
	counts, order := map[string]int{}, []string{}
	for _, a := range s.Actions {
		if counts[a.Kind] == 0 {
			order = append(order, a.Kind)
		}
		counts[a.Kind]++
		f.Samples = append(f.Samples, fmt.Sprintf("%s %s", a.At.UTC().Format("15:04:05"), actionLabels[a.Kind]))
	}
	if s.Service != logins.SSH { // an ssh login is its own action
		var did []string
		for _, k := range order {
			t := actionLabels[k]
			if counts[k] > 1 {
				t += fmt.Sprintf(" (%d×)", counts[k])
			}
			var ex []filePart
			switch k {
			case actUpload, actFTPUpload:
				ex = s.Files
			}
			if len(ex) > 0 {
				t += " — " + execText(ex)
			}
			did = append(did, t)
		}
		when := "within " + durText(e.cfg.Window) + " it"
		if s.Service == logins.FTP || s.Service == logins.WordPress {
			when = "it"
		}
		msg += "; " + when + " " + strings.Join(did, ", ")
	}
	if f.Also = e.also(s); len(f.Also) > 0 {
		msg += "; the same client also: " + strings.Join(f.Also, ", ")
	}
	if h := e.hijackedOf(s.Account, s.Last); len(h) > 0 {
		msg += "; open mail_hijack on " + strings.Join(h, ", ")
	}
	f.Message = clip(msg + " — a likely account takeover (shadow: nothing was blocked)")
	return f
}

// placesText: "GR 9d, DE 1d", the most used first.
func placesText(p map[string]int) string {
	cc := make([]string, 0, len(p))
	for c := range p {
		cc = append(cc, c)
	}
	sort.Slice(cc, func(i, j int) bool {
		if p[cc[i]] != p[cc[j]] {
			return p[cc[i]] > p[cc[j]]
		}
		return cc[i] < cc[j]
	})
	for i, c := range cc {
		if i == 8 {
			cc = append(cc[:i], "…")
			break
		}
		cc[i] = fmt.Sprintf("%s %dd", c, p[c])
	}
	return strings.Join(cc, ", ")
}

// openedText says how the session was opened.
func openedText(s *session) string {
	switch {
	case s.Service == logins.SSH && s.NewKey:
		return "with a key it never used (" + s.Cred + ")"
	case s.Service == logins.SSH && s.Cred != "":
		return "with a key it used before (" + s.Cred + ")"
	case s.Service == logins.SSH:
		return "with " + s.Method + " authentication"
	case s.Service == logins.FTP, s.Service == logins.WordPress:
		return "logged in"
	}
	return originText(s)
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
	case originCall:
		return "calls with no session (the password sent along, or an API token)"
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
	return strings.ToValidUTF8(s[:max-3], "") + "..."
}

package takeover

// wordpress.go — WordPress logins (docs/account-takeover.md "WordPress").
//
// The edge sees a login's outcome and what the client asks for next, never
// the user name. So the history is the site's: the countries its admins
// logged in from. A login from any other country (WPHome aside) that is
// followed by something that runs code on the site, or adds a user, is a
// finding. Unlike the other services a site with no history yet is judged
// too, as a warning: the sites whose stolen passwords were used in Dec 2026
// had one day of it (rigel).

import (
	"strings"

	"cfm/internal/logins"
)

// wpCode are the actions that put code on the site.
var wpCode = map[string]bool{logins.WPUpload: true, logins.WPSnippet: true, logins.WPEditor: true}

// teaches reports a session its place may be learned from.
func (s *session) teaches() bool { return s.Service != logins.WordPress || s.Admin }

// ranCode reports a WordPress session that put code on the site: published at
// once, whatever its severity.
func (s *session) ranCode() bool {
	if s.Service != logins.WordPress {
		return false
	}
	for _, a := range s.Actions {
		if wpCode[a.Kind] {
			return true
		}
	}
	return false
}

// wpSiteOf is a host's site: www. is the same one, and the panel's domain
// lists name it without.
func wpSiteOf(host string) string { return strings.TrimPrefix(host, "www.") }

func (e *Engine) onWordPress(ev logins.Event, client string) {
	site := wpSiteOf(ev.User)
	account := e.ownerOf(site, ev.At)
	if account == "" { // no panel here, or a host it does not list
		account = site
	}
	start := ev.At
	if ev.Action != "" {
		start = ev.Login
	}
	s := &session{Service: ev.Service, User: ev.User, Account: account, Principal: "wp:" + site,
		Client: ev.IP, Key: client, Start: start, Last: ev.At}
	s.ID = loginKey(s)
	if old := e.sessions[s.ID]; old != nil {
		s = old
	} else {
		// An action whose session is not here (a detector reload since its
		// login) opens it as of that login: the feed outlives the detector.
		if start.IsZero() {
			return
		}
		e.locate(s)
		e.begin(s)
		e.sessions[s.ID] = s
	}
	e.used(s, ev.At)
	switch ev.Action {
	case "":
	case logins.WPAdmin:
		e.sawAdmin(s, ev)
	default:
		e.sawAdmin(s, ev) // only staff gets these answered
		e.act(s, action{At: ev.At, Kind: ev.Action})
	}
	if s.Admin { // a shop's customers would fill the account's table
		e.note(account, logins.WordPress, ev.User, client, ev.At)
	}
}

// sawAdmin marks a session as an admin's: it teaches its place from now on, at
// once when it is a known one.
func (e *Engine) sawAdmin(s *session, ev logins.Event) {
	if s.Admin {
		return
	}
	s.Admin = true
	if s.NewPlace {
		e.unsaved = true
	} else if s.LearnedOn == 0 {
		e.learn(s, ev.At)
	}
}

// worse reports a published WordPress session that has since done more than
// its incident says: WPCode installed (a warning), then a snippet saved.
func (e *Engine) worse(s *session) bool {
	if s.Service != logins.WordPress || s.Novelty == "" {
		return false
	}
	in, ok := e.hist.Published[incidentKey(s)]
	return ok && sevRank(severityWP(s)) > sevRank(in.Sev)
}

func (e *Engine) noveltyWP(s *session) string {
	if s.CC == "" || e.cfg.WPHome[s.CC] || s.hist.CCDays[s.CC] > 0 {
		return ""
	}
	return "country"
}

// severityWP: critical for code put on a site whose admins are known to log
// in from elsewhere; a warning for code on a site with no history, and for a
// plugin installed or a user added.
func severityWP(s *session) string {
	switch {
	case s.ranCode() && len(s.hist.CCDays) > 0:
		return "critical"
	case len(s.Actions) > 0:
		return "warning"
	}
	return ""
}

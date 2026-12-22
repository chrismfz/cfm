package takeover

// login.go — the logins other readers report (internal/logins): ssh and FTP
// logins become sessions of their own; a mail login is only kept as what the
// client of a finding also did. Mail is judged where it always was
// (internal/mailtraffic, mail_hijack), and teaches no place: a thief reads
// mail too.

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logins"
)

// noKey stands for an ssh key whose fingerprint sshd did not log.
const noKey = "(no fingerprint logged)"

// OnLogins takes the reported logins.
func (e *Engine) OnLogins(evs []logins.Event) {
	// the owners of all their domains in one read of the panel's maps
	var ask []string
	seen := map[string]bool{}
	for _, ev := range evs {
		d := ""
		if ev.Service == logins.WordPress {
			d = wpSiteOf(ev.User)
		} else if i := strings.LastIndexByte(ev.User, '@'); i >= 0 {
			d = strings.ToLower(ev.User[i+1:])
		}
		if d != "" {
			if _, ok := e.owners[d]; !ok && !seen[d] {
				seen[d] = true
				ask = append(ask, d)
			}
		}
	}
	if len(ask) > 0 {
		own := e.ownersOf(ask)
		for _, d := range ask {
			e.owners[d] = ownerSeen{owner: own[d], at: evs[len(evs)-1].At}
		}
	}
	for _, ev := range evs {
		e.onLogin(ev)
	}
}

func (e *Engine) onLogin(ev logins.Event) {
	ip, err := netip.ParseAddr(ev.IP)
	if err != nil || ip.Unmap().IsLoopback() {
		return // the host itself: webmail, a local relay, a panel's own client
	}
	ck := ipkey.Client(ev.IP)
	if ev.Service == logins.WordPress {
		if e.cfg.WordPress {
			e.onWordPress(ev, ck)
		}
		return
	}
	account, virtual := ev.User, false
	if i := strings.LastIndexByte(ev.User, '@'); i >= 0 {
		account, virtual = e.ownerOf(strings.ToLower(ev.User[i+1:]), ev.At), true
	}
	switch ev.Service {
	case logins.Mail:
		if e.cfg.Mail && account != "" {
			e.note(account, "mail", ev.User, ck, ev.At)
		}
		return
	case logins.SSH:
		if !e.cfg.SSH {
			return
		}
	case logins.FTP:
		if !e.cfg.FTP {
			return
		}
	default:
		return
	}
	s := &session{Service: ev.Service, User: ev.User, Account: account, Principal: account,
		Client: ev.IP, Key: ck, Method: ev.Method, Start: ev.At, Last: ev.At}
	if s.Account == "" { // a virtual user of a domain no account owns here
		s.Account, s.Principal = ev.User, ev.User
	}
	if virtual && ev.Service == logins.FTP { // whether its owner is known or not
		s.Principal = "ftp:" + strings.ToLower(ev.User)
	}
	if ev.Service == logins.SSH && (ev.Key != "" || ev.Method == "publickey") {
		if s.Cred = ev.Key; s.Cred == "" {
			s.Cred = noKey
		}
	}
	key := loginKey(s)
	if old := e.sessions[key]; old != nil {
		s = old
	} else {
		s.ID = key
		e.locate(s)
		e.begin(s)
		e.sessions[key] = s
		if s.Service == logins.SSH {
			e.act(s, action{At: ev.At, Kind: actSSHLogin})
		}
	}
	e.used(s, ev.At)
	if ev.Upload && scriptExt[ev.Ext] {
		if len(s.Files) < maxActions {
			s.Files = append(s.Files, filePart{Ext: ev.Ext})
		}
		e.act(s, action{At: ev.At, Kind: actFTPUpload})
	}
	e.note(s.Account, s.Service, s.User, s.Key, ev.At)
}

func loginKey(s *session) string {
	return strings.Join([]string{s.Service, s.User, s.Key, s.Cred}, "|")
}

// maxRecent bounds one account's remembered activity.
const maxRecent = 200

// note remembers that a client used an account's service, for sessionIdle.
func (e *Engine) note(account, service, user, client string, at time.Time) {
	m := e.recent[account]
	if m == nil {
		m = map[string]time.Time{}
		e.recent[account] = m
	}
	k := service + "|" + user + "|" + client
	if old, ok := m[k]; ok && !at.After(old) {
		return
	} else if !ok && len(m) >= maxRecent {
		return
	}
	m[k] = at
}

// also lists what else a session's client did on the same account lately:
// "webmail info@example.gr", "ssh shop".
func (e *Engine) also(s *session) []string {
	var out []string
	for k := range e.recent[s.Account] {
		p := strings.SplitN(k, "|", 3)
		if len(p) != 3 || p[2] != s.Key || (p[0] == s.Service && p[1] == s.User) {
			continue
		}
		out = append(out, p[0]+" "+p[1])
	}
	sort.Strings(out)
	return out
}

// hijackedOf lists an account's mailboxes with an open mail_hijack finding.
func (e *Engine) hijackedOf(account string, now time.Time) []string {
	var out []string
	for _, box := range e.hijacked() {
		if i := strings.LastIndexByte(box, '@'); i >= 0 && e.ownerOf(strings.ToLower(box[i+1:]), now) == account {
			out = append(out, box)
		}
	}
	sort.Strings(out)
	return out
}

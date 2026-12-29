package takeover

// parse.go — the three logs the detector reads, one parser each. Every
// parser answers ok=false for a line it cannot read whole: an unreadable line
// is skipped, never half-used.

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// request is one line of cPanel's access_log
// (/usr/local/cpanel/logs/access_log), as cpsrvd writes it:
//
//	127.0.0.1 - shopacct [12/21/2026:17:31:58 -0000] "GET /cpsess1234567890/login/?… HTTP/1.1" 307 0 "<referer>" "<ua>" "s" "X-Forwarded-For: 203.0.113.106" 2083
//
// The first field is the connecting peer: 127.0.0.1 behind the edge (and
// the address the edge passed on in X-Forwarded-For), the client itself when
// it reached cpsrvd directly, or the client in front of a cPanel proxy
// subdomain (field 2 "proxy"). The user is the logged-in account or mailbox
// (%40 for @), "-" before a login. The time is UTC.
type request struct {
	At     time.Time
	Client string // the remote client's address ("" when none can be told)
	User   string // decoded: "shopacct", "info@example.gr"; "" for "-"
	Method string
	Path   string // the URI path without the /cpsessN prefix and query
	Query  string // the raw query (never logged: it can carry a password)
	Token  string // "cpsess1234567890" ("" when the URI has none)
	Status int
	Port   int // the cpsrvd port the request reached (2083, 2096, 443 for a proxy subdomain …)
}

var reToken = regexp.MustCompile(`^/(cpsess[0-9]{6,12})(/.*)?$`)

// cleanPath is a request's path as the server resolves it: an encoded letter
// or a doubled slash must not hide what a request is.
func cleanPath(uri string) string {
	if strings.Contains(uri, "%") {
		if u, err := url.PathUnescape(uri); err == nil {
			uri = u
		}
	}
	for strings.Contains(uri, "//") {
		uri = strings.ReplaceAll(uri, "//", "/")
	}
	return uri
}

// parseAccess reads one access_log line.
func parseAccess(line string) (request, bool) {
	var r request
	// peer, ident ("-" or "proxy"), user
	f := strings.SplitN(line, " ", 4)
	if len(f) < 4 {
		return r, false
	}
	peer, user, rest := f[0], f[2], f[3]
	if !strings.HasPrefix(rest, "[") {
		return r, false
	}
	end := strings.IndexByte(rest, ']')
	if end < 0 {
		return r, false
	}
	at, err := time.Parse("01/02/2006:15:04:05 -0700", rest[1:end])
	if err != nil {
		return r, false
	}
	rest = rest[end+1:]
	q1 := strings.IndexByte(rest, '"')
	if q1 < 0 {
		return r, false
	}
	// the request ends at its protocol, not at the first quote: a client can
	// put a quote in the URI
	q2 := strings.IndexByte(rest[q1+1:], '"')
	if i := strings.Index(rest[q1+1:], " HTTP/"); i > q2 {
		if q := strings.IndexByte(rest[q1+1+i:], '"'); q >= 0 {
			q2 = i + q
		}
	}
	if q2 < 0 {
		return r, false
	}
	reqLine := rest[q1+1 : q1+1+q2]
	after := rest[q1+1+q2+1:]
	rf := strings.Fields(reqLine)
	if len(rf) < 2 {
		return r, false
	}
	r.At, r.Method = at.UTC(), rf[0]
	uri := rf[1]
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		uri, r.Query = uri[:i], uri[i+1:]
	}
	uri = cleanPath(uri)
	r.Path = uri
	if m := reToken.FindStringSubmatch(uri); m != nil {
		r.Token, r.Path = m[1], m[2]
		if r.Path == "" {
			r.Path = "/"
		}
	}
	if sf := strings.Fields(after); len(sf) > 0 {
		r.Status, _ = strconv.Atoi(sf[0])
	}
	// the port is the line's last field
	if i := strings.LastIndexByte(line, ' '); i >= 0 {
		r.Port, _ = strconv.Atoi(strings.TrimSpace(line[i+1:]))
	}
	if user != "-" && user != "" {
		if u, err := url.PathUnescape(user); err == nil {
			r.User = u
		} else {
			r.User = user
		}
	}
	r.Client = clientOf(peer, after)
	return r, true
}

// clientOf names the remote client: the peer itself, unless it is loopback
// (the edge, or a local proxy), whose client is the LAST address of
// X-Forwarded-For — the one the nearest proxy wrote. A client's own
// X-Forwarded-For entries come before it and are never read. "" when the
// peer is loopback with no header (a local request).
func clientOf(peer, tail string) string {
	ip := net.ParseIP(peer)
	if ip == nil {
		return ""
	}
	if !ip.IsLoopback() {
		return ip.String()
	}
	// The line ends `…, <address>" <port>`. Read from its end: what a client
	// put in its own header stands before what the proxy appended.
	if !strings.Contains(tail, `"X-Forwarded-For: `) {
		return ""
	}
	i := strings.LastIndex(tail, `" `)
	if i < 0 {
		return ""
	}
	last := tail[:i]
	c := net.ParseIP(last[strings.LastIndexAny(last, " ,")+1:])
	if c == nil || c.IsLoopback() {
		return ""
	}
	return c.String()
}

// loginLink is what a /cpsessN/login/?session=… URI says: a session handed
// over by WHM (a transfer, or a session created through the WHM API).
type loginLink struct {
	User      string // the session's account
	ID        string // the session id session_log names it by
	APICreate bool   // ":create_user_session": made by WHM's create_user_session API
}

// parseLoginLink reads the session= argument of a /login/ request; ok=false
// when the request is no such link.
func parseLoginLink(r request) (loginLink, bool) {
	if r.Token == "" || r.Path != "/login/" || r.Query == "" {
		return loginLink{}, false
	}
	vals, err := url.ParseQuery(r.Query)
	if err != nil {
		return loginLink{}, false
	}
	s := vals.Get("session")
	if s == "" {
		return loginLink{}, false
	}
	// "<user>:<id>[:create_user_session],<hash>"
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = s[:i]
	}
	p := strings.Split(s, ":")
	if len(p) < 2 || p[0] == "" || p[1] == "" {
		return loginLink{}, false
	}
	l := loginLink{User: p[0], ID: p[1]}
	for _, x := range p[2:] {
		if x == "create_user_session" {
			l.APICreate = true
		}
	}
	return l, true
}

// isPasswordLogin reports cPanel's own login form answering for a user: a
// POST /login/ (no session token yet) whose line names the user (a failed
// attempt logs "-").
func isPasswordLogin(r request) bool {
	return r.Token == "" && r.Method == "POST" && r.Path == "/login/" && r.User != "" && r.Status > 0 && r.Status < 400
}

// sessionNew is one NEW line of cPanel's session_log
// (/usr/local/cpanel/logs/session_log):
//
//	[2026-12-21 16:39:00 +0200] info [cpaneld] 127.0.0.1 NEW shopacct:AbCdEfGh12345678 address=127.0.0.1,app=cpaneld,creator=reseller1,method=handle_auth_transfer,path=xfercpanel
type sessionNew struct {
	At      time.Time
	User    string
	ID      string
	Creator string // who made it: root, a reseller, the account itself
	Method  string // create_user_session, handle_auth_transfer, handle_form_login …
	Path    string // xfercpanel, form, loadsession:…
}

var reSessionNew = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4})\] \S+ \[[^\]]*\] \S+ NEW (\S+) (\S+)$`)

// parseSessionNew reads one session_log line; ok only for a NEW line.
func parseSessionNew(line string) (sessionNew, bool) {
	var s sessionNew
	if !strings.Contains(line, " NEW ") {
		return s, false
	}
	m := reSessionNew.FindStringSubmatch(line)
	if m == nil {
		return s, false
	}
	at, err := time.Parse("2006-01-02 15:04:05 -0700", m[1])
	if err != nil {
		return s, false
	}
	p := strings.Split(m[2], ":")
	if len(p) < 2 {
		return s, false
	}
	s.At, s.User, s.ID = at.UTC(), p[0], p[1]
	for _, kv := range strings.Split(m[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "creator":
			s.Creator = v
		case "method":
			s.Method = v
		case "path":
			s.Path = v
		}
	}
	return s, true
}

// upload is one request body cfm-edge's body facts described
// (/var/log/cfm-edge/body_facts.log, docs/edge-body-facts.md):
//
//	2026-12-21T19:36:37+02:00 203.0.113.106 host.example.net POST /cpsess1234567890/execute/Fileman/upload_files enc=mp … F:file-0:.php:application/octet-stream:php:23269~av!php_tag+sg_server … us=223
type upload struct {
	At     time.Time
	Client string
	Token  string
	Files  []filePart
}

// filePart is one file part of a body: its extension (without the dot,
// lowercased, "" for none), the class its bytes are (php, text, image …)
// and the markers found in it.
type filePart struct {
	Ext     string
	Class   string
	Markers []string
}

// executable reports a file a web server would run, or whose bytes are PHP.
func (p filePart) executable() bool {
	return scriptExt[p.Ext] || p.Class == "php"
}

// uploadCall is File Manager's upload, the one body worth reading.
const uploadCall = "/execute/Fileman/upload_files"

// parseBodyFacts reads one body facts line of a panel request with a token;
// ok=false for any other line.
func parseBodyFacts(line string) (upload, bool) {
	var u upload
	f := strings.Fields(line)
	if len(f) < 6 {
		return u, false
	}
	at, err := time.Parse(time.RFC3339, f[0])
	if err != nil {
		return u, false
	}
	path, token := cleanPath(strings.SplitN(f[4], "?", 2)[0]), ""
	if !strings.HasSuffix(path, uploadCall) {
		return u, false
	}
	if m := reToken.FindStringSubmatch(path); m != nil {
		token = m[1]
	} else if path != uploadCall {
		return u, false
	}
	ip := net.ParseIP(f[1])
	if ip == nil {
		return u, false
	}
	u.At, u.Client, u.Token = at.UTC(), ip.String(), token
	for _, t := range f[5:] {
		if !strings.HasPrefix(t, "F:") {
			continue
		}
		if p, ok := parseFilePart(t); ok {
			u.Files = append(u.Files, p)
		}
	}
	return u, true
}

// parseFilePart reads `F:name:.ext:ct:class:size[+][~mm][~av][!m1+m2][!name:…]`
// (cfm_waf_detectors.lua parse_bf_part is the reference reader).
func parseFilePart(t string) (filePart, bool) {
	p := strings.SplitN(t, ":", 6)
	if len(p) < 6 {
		return filePart{}, false
	}
	var fp filePart
	if p[2] != "-" {
		fp.Ext = strings.ToLower(strings.TrimPrefix(p[2], "."))
	}
	fp.Class = p[4]
	rest := p[5]
	if i := strings.IndexByte(rest, '!'); i >= 0 {
		marks := rest[i+1:]
		if j := strings.Index(marks, "!name:"); j >= 0 {
			marks = marks[:j]
		}
		if !strings.HasPrefix(rest[i:], "!name:") {
			for _, mk := range strings.Split(marks, "+") {
				if mk != "" && !strings.HasPrefix(mk, "past_") {
					fp.Markers = append(fp.Markers, mk)
				}
			}
		}
	}
	return fp, true
}

// scriptExt is what a web server runs, by an uploaded file's extension: the list of
// WAF rule 419, which is cfm-edge's (modules/cfm_body/src/magic.rs, ext_group Script). Its
// `make test-rust` reads this one and fails where they differ.
var scriptExt = map[string]bool{
	"php": true, "php2": true, "php3": true, "php4": true, "php5": true, "php6": true,
	"php7": true, "php8": true, "phtml": true, "pht": true, "phps": true, "phar": true,
	"inc": true, "shtml": true, "cgi": true, "pl": true, "asp": true, "aspx": true,
	"jsp": true, "jspx": true, "htaccess": true,
}

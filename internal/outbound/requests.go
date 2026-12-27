package outbound

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cfm/internal/safefs"
	"cfm/internal/webdetector"
)

// domlogRoot holds cPanel's per-account access logs, one directory per user
// (a var for tests). Other panels keep none per user: nothing is reported.
var domlogRoot = "/usr/local/apache/domlogs"

const (
	domlogMaxFiles = 10
	domlogTail     = 256 << 10
)

// siteRequests is what an account's sites were asked during the window: a
// burst of outgoing connections is usually a page fetching something each
// time a crawler asks for it.
type siteRequests struct {
	total   int  // from visitors
	self    int  // from the node itself
	partial bool // the logs hold more of the window than was read
	hosts   map[string]int
	clients map[string]int
	paths   map[string]int // visitors' pages, without the query
	selfURL map[string]int // what the node fetched from itself, host + path
}

// readSiteRequests reads the end of the account's access logs, from since
// on. nil when there are none.
func readSiteRequests(user string, since time.Time, isSelf func(string) bool) *siteRequests {
	if user == "" || strings.HasPrefix(user, ".") || strings.ContainsAny(user, "/\x00") {
		return nil
	}
	dir := filepath.Join(domlogRoot, user)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type logFile struct {
		name string
		mod  time.Time
	}
	var files []logFile
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "-bytes_log") || strings.HasPrefix(e.Name(), "ftp.") || strings.HasSuffix(e.Name(), "-ftp_log") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().IsRegular() && !fi.ModTime().Before(since) {
			files = append(files, logFile{e.Name(), fi.ModTime()})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	r := &siteRequests{hosts: map[string]int{}, clients: map[string]int{}, paths: map[string]int{}, selfURL: map[string]int{}}
	if len(files) > domlogMaxFiles {
		files, r.partial = files[:domlogMaxFiles], true
	}
	for _, f := range files {
		r.readTail(filepath.Join(dir, f.name), strings.TrimSuffix(f.name, "-ssl_log"), since, isSelf)
	}
	return r
}

func (r *siteRequests) readTail(path, host string, since time.Time, isSelf func(string) bool) {
	f, err := safefs.OpenRegular(path)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	from := max(st.Size()-domlogTail, 0)
	b, err := io.ReadAll(io.NewSectionReader(f, from, domlogTail))
	if err != nil {
		return
	}
	if from > 0 { // starts inside a line
		_, b, _ = bytes.Cut(b, []byte("\n"))
	}
	first := true
	for len(b) > 0 {
		var line []byte
		line, b, _ = bytes.Cut(b, []byte("\n"))
		q, ok := parseAccessLine(string(line))
		if !ok {
			continue
		}
		in := !q.at.Before(since)
		if first && in && from > 0 {
			r.partial = true
		}
		first = false
		if !in {
			continue
		}
		if net.ParseIP(q.ip).IsLoopback() {
			// The node, or a visitor the edge relayed to an origin that does
			// not restore their address: not known, so not counted.
			continue
		}
		if isSelf(q.ip) {
			r.self++
			r.selfURL[printable(host+q.path, 160)]++
			continue
		}
		r.total++
		r.hosts[printable(host, 80)]++
		r.clients[clientName(q.ua)]++
		if q.path != "" {
			r.paths[printable(q.path, 120)]++
		}
	}
}

type accessLine struct {
	ip, path, ua string
	at           time.Time
}

// parseAccessLine reads a line of the combined log format.
func parseAccessLine(line string) (q accessLine, ok bool) {
	q.ip, _, ok = strings.Cut(line, " ")
	if !ok || net.ParseIP(q.ip) == nil {
		return q, false
	}
	_, rest, ok := strings.Cut(line, "[")
	if !ok {
		return q, false
	}
	stamp, rest, ok := strings.Cut(rest, "] \"")
	if !ok {
		return q, false
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", stamp)
	if err != nil {
		return q, false
	}
	q.at = at
	// "GET /path?query HTTP/1.1"; a broken request is "-" or raw bytes, and
	// the next word is then its status
	if f := strings.SplitN(rest, " ", 3); len(f) > 1 && strings.HasPrefix(f[1], "/") {
		q.path, _, _ = strings.Cut(f[1], "?")
	}
	// the User-Agent is the last quoted field; a quote inside one is written \"
	line = strings.TrimRight(line, " \r")
	if i := strings.LastIndex(line, "\" \""); i >= 0 && strings.HasSuffix(line, "\"") && i+3 < len(line) {
		q.ua = line[i+3 : len(line)-1]
	}
	return q, true
}

// clientName is the bot's name, or "browsers" for anything that says it is
// one (webdetector.NormalizeUA, as in `cfm bots top`).
func clientName(ua string) string {
	switch n := webdetector.NormalizeUA(ua); n {
	case "mozilla":
		return "browsers"
	case "-":
		return "no user agent"
	default:
		return printable(n, 40)
	}
}

// visitors says what the sites were asked ("" when nothing was).
func (r *siteRequests) visitors() string {
	if r == nil || r.total == 0 {
		return ""
	}
	s := fmt.Sprintf("%s - %s; clients: %s", r.count(r.total), counts(r.hosts, 2), counts(r.clients, 3))
	if len(r.paths) > 0 {
		s += "; pages: " + counts(r.paths, 2)
	}
	return s
}

// ownFetches says what the node asked the account's sites for.
func (r *siteRequests) ownFetches() string {
	if r == nil || r.self == 0 {
		return ""
	}
	return r.count(r.self) + ": " + counts(r.selfURL, 3)
}

func (r *siteRequests) count(n int) string {
	if r.partial {
		return fmt.Sprintf("at least %d", n)
	}
	return fmt.Sprint(n)
}

func counts(m map[string]int, n int) string {
	ks := topKeys(m, n)
	for i, k := range ks {
		ks[i] = fmt.Sprintf("%s x%d", k, m[k])
	}
	return strings.Join(ks, ", ")
}

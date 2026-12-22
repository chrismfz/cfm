package webdetector

// wp_admin_feed.go — a WordPress site's logins, and what a logged-in client
// does within an hour of one, reported to internal/logins for the
// account_takeover detector (docs/account-takeover.md "WordPress"). It judges
// nothing.
//
// Only a client whose login the edge saw succeed is followed (li=1, the real
// logged-in cookie; authOutcome). Without it the same requests prove nothing:
// WordPress answers a stranger's POST to user-new.php with a 302 too, to its
// login page (mars, 2026-12-15).

import (
	"net/url"
	"strings"
	"sync"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logins"
)

const (
	// wpFollow: an action counts this long after the client's last login to
	// the site. In the Dec 2026 campaign it came within minutes.
	wpFollow       = time.Hour
	maxWPFollowed  = 20000
	wpRESTPlugins  = "/wp/v2/plugins"
	wpRESTUsers    = "/wp/v2/users"
	wpActionMaxURI = 4096
)

// wpStaffPages are the wp-admin pages that say "staff" when served: WordPress
// refuses them to a shop's customer (403 on edit.php; mars, Dec 2026). The
// rest prove nothing: the dashboard, the profile, about.php and many a
// plugin's admin.php?page= open for any registered user. options-*.php too
// (wpAction).
var wpStaffPages = map[string]bool{
	"edit.php": true, "post.php": true, "post-new.php": true, "edit-comments.php": true, "edit-tags.php": true,
	"upload.php": true, "media-new.php": true, "nav-menus.php": true, "widgets.php": true, "site-editor.php": true,
	"themes.php": true, "theme-install.php": true, "theme-editor.php": true,
	"plugins.php": true, "plugin-install.php": true, "plugin-editor.php": true,
	"users.php": true, "user-new.php": true, "export.php": true, "import.php": true,
	"update-core.php": true, "options.php": true, "site-health.php": true,
}

type wpClient struct {
	at    time.Time // its last login
	admin bool      // an admin page was reported since
}

type wpAdminFeed struct {
	mu     sync.Mutex
	seen   map[string]wpClient // host|client
	report func(logins.Event)
}

// wpFeed outlives an Engine (a config reload builds a new one).
var wpFeed = &wpAdminFeed{seen: map[string]wpClient{}, report: logins.Report}

// wpAdminLine is the cheap test every line gets.
func wpAdminLine(uri string) bool {
	return strings.Contains(uri, "/wp-admin/") || strings.Contains(uri, "/wp-json/wp/v2/") || strings.Contains(uri, "rest_route=")
}

// observe takes a login that succeeded, or a line wpAdminLine picked.
func (f *wpAdminFeed) observe(rec LogRec, host string, login bool, at time.Time) {
	if host == "" || rec.IP == "" {
		return
	}
	ev := logins.Event{At: at, Service: logins.WordPress, User: host, IP: rec.IP}
	key := host + "|" + ipkey.Client(rec.IP)
	f.mu.Lock()
	defer f.mu.Unlock()
	if login {
		if _, ok := f.seen[key]; !ok && len(f.seen) >= maxWPFollowed {
			f.pruneLocked(at)
		}
		f.seen[key] = wpClient{at: at}
		f.report(ev)
		return
	}
	c, ok := f.seen[key]
	if !ok {
		return
	}
	if at.Sub(c.at) > wpFollow {
		delete(f.seen, key)
		return
	}
	// Only the site's own answer counts, not a challenge or a block.
	if !rec.Upstream || !strings.HasPrefix(rec.UpstreamName, "cfm_apache") {
		return
	}
	ev.Action, ev.Login = wpAction(rec.Method, rec.URI, rec.Status), c.at
	if ev.Action == "" || (ev.Action == logins.WPAdmin && c.admin) {
		return
	}
	c.admin = true
	f.seen[key] = c
	f.report(ev)
}

// pruneLocked forgets the logins older than wpFollow; all of them when that
// is not enough.
func (f *wpAdminFeed) pruneLocked(now time.Time) {
	for k, c := range f.seen {
		if now.Sub(c.at) > wpFollow {
			delete(f.seen, k)
		}
	}
	if len(f.seen) >= maxWPFollowed {
		f.seen = map[string]wpClient{}
	}
}

// wpAction names what an answered request did ("" = nothing we follow). Each
// form is one the fleet's logs showed (rigel, virgo, mars, titan, Dec 2026);
// add one only from a log line. Actions whose name travels in the POST body
// (admin-ajax.php) are not seen.
func wpAction(method, uri string, status int) string {
	if status < 200 || status >= 400 || len(uri) > wpActionMaxURI {
		return ""
	}
	path, query, _ := strings.Cut(uri, "?")
	q, _ := url.ParseQuery(query) // what parses is enough
	post := strings.EqualFold(method, "POST")

	rest := q.Get("rest_route")
	if i := strings.Index(path, "/wp-json/"); i >= 0 {
		rest = path[i+len("/wp-json"):]
	}
	if rest != "" {
		if !post || status >= 300 {
			return ""
		}
		switch strings.TrimSuffix(rest, "/") {
		case wpRESTPlugins:
			return logins.WPInstall
		case wpRESTUsers:
			return logins.WPNewUser
		}
		return ""
	}

	i := strings.LastIndex(path, "/wp-admin/")
	if i < 0 {
		return ""
	}
	page := path[i+len("/wp-admin/"):]
	switch page {
	case "update.php":
		switch q.Get("action") {
		case "upload-plugin", "upload-theme":
			if post && status == 200 {
				return logins.WPUpload
			}
		case "install-plugin", "install-theme":
			if status == 200 {
				return logins.WPInstall
			}
		}
	case "plugin-editor.php", "theme-editor.php":
		if post {
			return logins.WPEditor
		}
	case "user-new.php":
		if post && status == 302 {
			return logins.WPNewUser
		}
	case "admin.php":
		if post && strings.HasPrefix(q.Get("page"), "wpcode") {
			return logins.WPSnippet
		}
	}
	if status == 200 && (wpStaffPages[page] || (strings.HasPrefix(page, "options-") && strings.HasSuffix(page, ".php"))) {
		return logins.WPAdmin
	}
	return ""
}

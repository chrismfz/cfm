package webdetector

import (
	"testing"
	"time"

	"cfm/internal/logins"
)

func TestWPAction(t *testing.T) {
	for _, c := range []struct {
		method, uri string
		status      int
		want        string
	}{
		{"POST", "/wp-admin/update.php?action=upload-plugin", 200, logins.WPUpload},
		{"POST", "/blog/wp-admin/update.php?action=upload-theme", 200, logins.WPUpload},
		{"POST", "/wp-admin/update.php?action=upload-plugin", 302, ""}, // to the login page
		{"POST", "/wp-admin/update.php?action=upload-plugin", 403, ""}, // no such right, or a WAF block
		{"GET", "/wp-admin/update.php?action=install-plugin&plugin=insert-headers-and-footers&_wpnonce=x", 200, logins.WPInstall},
		{"POST", "/wp-json/wp/v2/plugins", 201, logins.WPInstall},
		{"POST", "/wp-json/wp/v2/plugins?_locale=user", 201, logins.WPInstall},
		{"POST", "/index.php?rest_route=%2Fwp%2Fv2%2Fplugins", 201, logins.WPInstall},
		{"POST", "/index.php?rest_route=/wp/v2/users", 201, logins.WPNewUser},
		{"POST", "/wp-json/wp/v2/plugins", 401, ""},
		{"GET", "/wp-json/wp/v2/plugins", 200, ""},
		// posts through the REST API: a reseller's own publishing tool does
		// it on ten sites from a VPN (virgo, Dec 2026)
		{"POST", "/wp-json/wp/v2/posts", 201, ""},
		{"POST", "/wp-admin/admin.php?page=wpcode-snippet-manager", 302, logins.WPSnippet},
		{"GET", "/wp-admin/admin.php?page=wpcode-snippet-manager&snippet_id=2045", 200, ""}, // many a plugin's page opens for a customer
		{"POST", "/wp-admin/admin.php?page=wc-settings", 302, ""},
		{"POST", "/wp-admin/theme-editor.php", 302, logins.WPEditor},
		{"POST", "/wp-admin/user-new.php", 302, logins.WPNewUser},
		{"POST", "/wp-admin/user-new.php", 200, logins.WPAdmin}, // refused: the form again
		{"GET", "/wp-admin/plugins.php?show_all=1", 200, logins.WPAdmin},
		{"GET", "/wp-admin/plugins.php", 302, ""},
		{"GET", "/wp-admin/edit.php?post_type=shop_order", 200, logins.WPAdmin},
		{"GET", "/wp-admin/edit.php", 403, ""},
		{"GET", "/wp-admin/options-general.php", 200, logins.WPAdmin},
		// any registered user gets these
		{"GET", "/wp-admin/", 200, ""},
		{"GET", "/wp-admin/index.php", 200, ""},
		{"GET", "/wp-admin/profile.php", 200, ""},
		{"GET", "/wp-admin/about.php", 200, ""},
		{"GET", "/wp-admin/admin.php?page=my-courses", 200, ""},
		{"POST", "/wp-admin/admin-ajax.php?action=rest-nonce", 200, ""},
		{"GET", "/wp-admin/css/login.min.css", 200, ""},
		{"GET", "/wp-admin/maint/repair.php", 200, ""},
		{"GET", "/?rest_route=/", 200, ""},
	} {
		if got := wpAction(c.method, c.uri, c.status); got != c.want {
			t.Errorf("%s %s %d: got %q, want %q", c.method, c.uri, c.status, got, c.want)
		}
		if c.want != "" && !wpAdminLine(c.uri) {
			t.Errorf("%s is not picked by wpAdminLine", c.uri)
		}
	}
}

func TestWPFeedFollowsALoginOnly(t *testing.T) {
	var got []logins.Event
	f := &wpAdminFeed{seen: map[string]wpClient{}, report: func(e logins.Event) { got = append(got, e) }}
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	line := func(ip, method, uri string, status int) LogRec {
		return LogRec{IP: ip, Method: method, URI: uri, Status: status, Upstream: true, UpstreamName: "cfm_apache"}
	}
	up := "/wp-admin/update.php?action=upload-plugin"

	f.observe(line("203.0.113.9", "POST", up, 200), "shop.example.gr", false, at)
	if len(got) != 0 {
		t.Fatalf("an action without a login was reported: %+v", got)
	}
	f.observe(line("203.0.113.9", "POST", "/wp-login.php", 302), "shop.example.gr", true, at)
	for i := 0; i < 3; i++ { // reported once per login
		f.observe(line("203.0.113.9", "GET", "/wp-admin/plugins.php", 200), "shop.example.gr", false, at.Add(time.Minute))
	}
	f.observe(line("203.0.113.9", "POST", up, 200), "shop.example.gr", false, at.Add(2*time.Minute))
	f.observe(line("203.0.113.9", "POST", up, 200), "other.example.gr", false, at.Add(2*time.Minute)) // another site
	blocked := line("203.0.113.9", "POST", up, 200)
	blocked.UpstreamName = "cfm_challenge"
	f.observe(blocked, "shop.example.gr", false, at.Add(3*time.Minute))
	blocked = line("203.0.113.9", "POST", up, 200)
	blocked.Upstream = false
	f.observe(blocked, "shop.example.gr", false, at.Add(3*time.Minute))
	f.observe(line("203.0.113.9", "POST", up, 200), "shop.example.gr", false, at.Add(wpFollow+time.Minute)) // too late

	want := []string{"", logins.WPAdmin, logins.WPUpload}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, w := range want {
		if got[i].Action != w || got[i].Service != logins.WordPress || got[i].User != "shop.example.gr" {
			t.Errorf("event %d: %+v, want action %q", i, got[i], w)
		}
		if (w != "") != got[i].Login.Equal(at) {
			t.Errorf("event %d: the login's time is %v", i, got[i].Login)
		}
	}
}

func TestWPFeedIsBounded(t *testing.T) {
	f := &wpAdminFeed{seen: map[string]wpClient{}, report: func(logins.Event) {}}
	at := time.Now()
	for i := 0; i <= maxWPFollowed+10; i++ {
		f.observe(LogRec{IP: "203.0.113.9"}, "h"+itoaTest(i)+".example.gr", true, at)
	}
	if len(f.seen) > maxWPFollowed {
		t.Fatalf("%d clients kept", len(f.seen))
	}
}

// The engine hands a real login line, and what follows it, to the feed.
func TestIngestReportsWordPressLogins(t *testing.T) {
	old := wpFeed
	var got []logins.Event
	wpFeed = &wpAdminFeed{seen: map[string]wpClient{}, report: func(e logins.Event) { got = append(got, e) }}
	defer func() { wpFeed = old }()
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
	ts := float64(time.Now().Unix())
	rec := LogRec{TS: ts, IP: "203.0.113.9", Host: "Shop.example.gr", Method: "POST", URI: "/wp-login.php", Status: 302,
		Upstream: true, UpstreamName: "cfm_apache", Auth: "WP_LOGIN;li=1;l=/wp-admin/;c=wordpress_test_cookie"}
	e.ingest(rec, "")
	rec.URI, rec.Status, rec.Auth = "/wp-admin/admin.php?page=wpcode-snippet-manager", 302, ""
	e.ingest(rec, "")
	bot := rec
	bot.Bypass, bot.URI, bot.Auth = true, "/wp-login.php", "WP_LOGIN;li=1;l=/wp-admin/;c=wordpress_test_cookie"
	e.ingest(bot, "")
	if len(got) != 2 || got[0].Action != "" || got[1].Action != logins.WPSnippet || got[1].User != "shop.example.gr" {
		t.Fatalf("got %+v", got)
	}
}

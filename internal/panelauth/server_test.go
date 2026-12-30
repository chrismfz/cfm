package panelauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testCPSess = "/cpsess1234567890"

func sessionDir(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := sessionLookupDirs
	sessionLookupDirs = []string{dir}
	t.Cleanup(func() { sessionLookupDirs = old })
}

// resellerOn turns the reseller page on for the test (as reseller.sh does).
func resellerOn(t *testing.T) {
	t.Helper()
	old := resellerAppConfig
	resellerAppConfig = filepath.Join(t.TempDir(), "cfm_whm_reseller.conf")
	oldName := serverHostname
	serverHostname = func() (string, error) { return "Srv.host.gr", nil }
	t.Cleanup(func() { resellerAppConfig, serverHostname = old, oldName })
	if err := os.WriteFile(resellerAppConfig, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func rawSession(user, token, app string) string {
	return "user=" + user + "\ncp_security_token=" + token +
		"\norigin_as_string=address=198.51.100.7,app=" + app + ",creator=" + user + ",method=handle_form_login,path=form,possessed\npass=x\n"
}

var nonceSeq int

func issue(panel, user string) issueReq {
	nonceSeq++
	return issueReq{Panel: panel, User: user, CPSess: testCPSess, TS: time.Now().Unix(),
		Nonce: fmt.Sprintf("n-%d-%d", time.Now().UnixNano(), nonceSeq), RequestHost: "srv.host.gr:2087"}
}

// A reseller's token covers other people's accounts: only a login to WHM opens
// it, never a cPanel, webmail or webdav session of the same user.
func TestWHMPanelTakesOnlyAWHMSession(t *testing.T) {
	resellerOn(t)
	jsonSession := func(app string) string {
		b, _ := json.Marshal(map[string]string{"user": "rita", "cp_security_token": testCPSess,
			"origin_as_string": "address=198.51.100.7,app=" + app + ",creator=rita,method=handle_form_login"})
		return string(b)
	}
	for _, tc := range []struct {
		name, session string
		whm, cpanel   bool
	}{
		{"whm, raw", rawSession("rita", testCPSess, "whostmgrd"), true, true},
		{"whm, json", jsonSession("whostmgrd"), true, true},
		{"cpanel, raw", rawSession("rita", testCPSess, "cpaneld"), false, true},
		{"cpanel, json", jsonSession("cpaneld"), false, true},
		{"webmail", rawSession("rita", testCPSess, "webmaild"), false, true},
		{"no origin", "user=rita\ncp_security_token=" + testCPSess + "\n", false, true},
		{"two apps in one origin", rawSession("rita", testCPSess, "cpaneld,app=whostmgrd"), false, true},
		{"two origin lines", rawSession("rita", testCPSess, "cpaneld") + "origin_as_string=app=whostmgrd\n", false, true},
		{"app only in another key", "user=rita\ncp_security_token=" + testCPSess + "\ncreator=app=whostmgrd\n", false, true},
		{"login not finished, raw", rawSession("rita", testCPSess, "whostmgrd") + "needs_auth=1\n", false, true},
		{"login not finished, json", strings.TrimSuffix(jsonSession("whostmgrd"), "}") + `,"needs_auth":"1"}`, false, true},
		{"another security token", rawSession("rita", "/cpsess0000000000", "whostmgrd"), false, false},
		{"another user's session", rawSession("sam", testCPSess, "whostmgrd"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sessionDir(t, map[string]string{"rita:abc": tc.session})
			for panel, want := range map[string]bool{"whm": tc.whm, "cpanel": tc.cpanel} {
				user, reason, _ := validateCpanelRequest(issue(panel, "rita"), time.Now())
				if got := reason == "" && user == "rita"; got != want {
					t.Errorf("panel %s: accepted=%v (reason %q), want %v", panel, got, reason, want)
				}
			}
		})
	}
}

// The page lives on the host WHM was opened at: on a customer's domain it would
// share its origin, and the token, with that customer's own pages.
func TestWHMPanelOpensOnlyAtTheServersOwnName(t *testing.T) {
	resellerOn(t)
	sessionDir(t, map[string]string{"rita:abc": rawSession("rita", testCPSess, "whostmgrd")})
	ask := func(panel, host string) string {
		req := issue(panel, "rita")
		req.RequestHost = host
		_, reason, _ := validateCpanelRequest(req, time.Now())
		return reason
	}
	for host, want := range map[string]string{
		"srv.host.gr": "", "SRV.host.gr:2087": "",
		"bob.gr": "reseller_host", "bob.gr:2087": "reseller_host", "host.gr": "reseller_host",
		"x.srv.host.gr": "reseller_host", "198.51.100.7:2087": "reseller_host", "": "reseller_host",
	} {
		if got := ask("whm", host); got != want {
			t.Errorf("whm at %q: reason %q, want %q", host, got, want)
		}
	}
	if got := ask("cpanel", "bob.gr"); got != "" {
		t.Errorf("a customer's cPanel at their own domain: reason %q", got)
	}
	serverHostname = func() (string, error) { return "", nil }
	if got := ask("whm", ""); got != "reseller_host" {
		t.Errorf("no host name known: reason %q", got)
	}
}

func TestWHMPanelRefusesRootAndUnknownPanels(t *testing.T) {
	resellerOn(t)
	sessionDir(t, map[string]string{"root:abc": rawSession("root", testCPSess, "whostmgrd")})
	if _, reason, _ := validateCpanelRequest(issue("whm", "root"), time.Now()); reason != "root_has_admin" {
		t.Errorf("root: reason %q", reason)
	}
	if _, reason, _ := validateCpanelRequest(issue("whm-reseller", "rita"), time.Now()); reason != "panel_unsupported" {
		t.Errorf("unknown panel: reason %q", reason)
	}
}

// Off (reseller.sh off, or never on) the broker itself refuses: hiding the page
// is not what keeps the wider token in.
func TestWHMPanelIsOffWithoutItsAppConfig(t *testing.T) {
	resellerOn(t)
	sessionDir(t, map[string]string{"rita:abc": rawSession("rita", testCPSess, "whostmgrd")})
	resellerAppConfig += ".gone"
	if _, reason, _ := validateCpanelRequest(issue("whm", "rita"), time.Now()); reason != "reseller_off" {
		t.Errorf("reseller page off: reason %q", reason)
	}
	if user, reason, _ := validateCpanelRequest(issue("cpanel", "rita"), time.Now()); user != "rita" || reason != "" {
		t.Errorf("cPanel page: user %q reason %q", user, reason)
	}
}

// The whole issue call: what is signed, what is minted, and under what label.
func TestIssueSignsTheScopeOfThePanel(t *testing.T) {
	resellerOn(t)
	for _, tc := range []struct{ panel, scope, label string }{
		{"cpanel", "", "cpanel:rita"},
		{"whm", ScopeReseller, "whm-reseller:rita"},
	} {
		t.Run(tc.panel, func(t *testing.T) {
			var gotScope any
			var minted map[string]any
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/cpanel/user-info":
					parts := strings.Split(r.Header.Get("X-CFM-Actor-Assertion"), ".")
					key, _ := DerivePluginAssertionKey()
					mac := hmac.New(sha256.New, key)
					mac.Write([]byte(parts[0] + "." + parts[1]))
					if base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) != parts[2] {
						t.Error("bad signature")
					}
					b, _ := base64.RawURLEncoding.DecodeString(parts[1])
					var claims map[string]any
					_ = json.Unmarshal(b, &claims)
					gotScope = claims["scope"]
					_, _ = w.Write([]byte(`{"accounts":["alice","rita"],"domains":["a.gr","rita.gr"]}`))
				case "/api/v1/auth/token":
					_ = json.NewDecoder(r.Body).Decode(&minted)
					_, _ = w.Write([]byte(`{"token":"tok"}`))
				default:
					t.Errorf("unexpected call to %s", r.URL.Path)
				}
			}))
			defer api.Close()
			u, _ := url.Parse(api.URL)
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "cfm.conf"), []byte("AUTH_TOKEN=secret\nPORT="+u.Port()+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CFM_CONFIG_DIR", dir)
			sessionDir(t, map[string]string{"rita:abc": rawSession("rita", testCPSess, "whostmgrd")})

			body, _ := json.Marshal(issue(tc.panel, "rita"))
			rr := httptest.NewRecorder()
			handleIssue(rr, httptest.NewRequest(http.MethodPost, "/auth/issue", bytes.NewReader(body)))
			if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"scoped_token":"tok"`) {
				t.Fatalf("issue: %d %s", rr.Code, rr.Body)
			}
			if s, _ := gotScope.(string); s != tc.scope {
				t.Errorf("signed scope %v, want %q", gotScope, tc.scope)
			}
			if minted["label"] != tc.label || minted["role"] != "viewer" || minted["ttl"] != "4h" || minted["max_live"] != float64(maxLiveTokens) {
				t.Errorf("minted %v", minted)
			}
		})
	}
}

// The plugin splits the raw answer at the blank line and decodes the rest, so a
// chunked body reads as no answer at all.
func TestIssueAnswerIsNeverChunked(t *testing.T) {
	var domains []string
	for i := range 900 {
		domains = append(domains, fmt.Sprintf("www.customer-%d.gr", i))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeIssue(w, http.StatusOK, issueResp{ScopedToken: "tok", UserInfo: cpanelUserInfo{Domains: domains}})
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if len(resp.TransferEncoding) != 0 || resp.ContentLength < 2048 {
		t.Errorf("transfer encoding %v, content length %d", resp.TransferEncoding, resp.ContentLength)
	}
}

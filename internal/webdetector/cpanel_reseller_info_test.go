package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"cfm/internal/panelauth"
	"cfm/internal/panelmap"
)

// cpanelFixture is a node with reseller rita (accounts alice, bob), and zed,
// an account of root's.
func cpanelFixture(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	put := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	set := func(p *string, v string) {
		old := *p
		*p = v
		t.Cleanup(func() { *p = old })
	}
	set(&panelmap.ResellersPath, put("resellers", "rita:list-accts\n"))
	set(&panelmap.TrueUserOwnersPath, put("trueuserowners", "alice: rita\nbob: rita\nrita: root\nzed: root\n"))
	set(&panelmap.UserDataDomainsPath, put("userdatadomains",
		"a.gr: alice==rita==main\nb.gr: bob==rita==main\nrita.gr: rita==root==main\nz.gr: zed==root==main\n"))
	set(&panelmap.UserDomainsPath, put("userdomains", ""))
	// bob's userdata names a host under alice's domain and one of zed's.
	put("userdata/bob/b.gr", "serveralias: mail.b.gr evil.a.gr www.z.gr\n")
	set(&panelmap.UserDataDir, filepath.Join(dir, "userdata"))
	for _, u := range []string{"alice", "bob", "rita", "zed"} {
		put("users/"+u, "")
		put("databases/"+u+".json", `{"MYSQL":{"dbs":{"`+u+`_db":"x"},"dbusers":{"`+u+`_u":{}}}}`)
	}
	set(&cpanelUsersDir, filepath.Join(dir, "users"))
	set(&cpanelDatabasesDir, filepath.Join(dir, "databases"))
	writeCFMConf(t, dir, "AUTH_TOKEN=shared-secret\n")
	setConfigDir(t, dir)
	pluginAuthFailTracker.reset()
	t.Cleanup(pluginAuthFailTracker.reset)
}

func userInfoCall(t *testing.T, sub, scope, query string) (int, cpanelUserInfo) {
	t.Helper()
	key, err := panelauth.DerivePluginAssertionKey()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/cpanel/user-info"+query, nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("X-CFM-Actor-Assertion",
		scopedAssertionForTest(t, sub, scope, "r-"+strconv.FormatInt(time.Now().UnixNano(), 36), key, time.Now().UTC()))
	rr := httptest.NewRecorder()
	(&Engine{}).handleCpanelUserInfo(rr, req)
	var info cpanelUserInfo
	_ = json.Unmarshal(rr.Body.Bytes(), &info)
	return rr.Code, info
}

func TestResellerInfoCoversTheirAccountsOnly(t *testing.T) {
	cpanelFixture(t)
	code, info := userInfoCall(t, "rita", panelauth.ScopeReseller, "?user=rita")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	want := cpanelUserInfo{
		User:     "rita",
		Accounts: []string{"alice", "bob", "rita"},
		// evil.a.gr and www.z.gr, from bob's userdata, are under neither of
		// bob's domains and stay out.
		Domains:   []string{"a.gr", "www.a.gr", "b.gr", "mail.b.gr", "www.b.gr", "rita.gr", "www.rita.gr"},
		DBUsers:   []string{"alice_u", "bob_u", "rita_u"},
		Databases: []string{"alice_db", "bob_db", "rita_db"},
	}
	if !reflect.DeepEqual(info, want) {
		t.Errorf("got  %+v\nwant %+v", info, want)
	}
}

// Nothing in the request widens the answer: only the signed claim does.
func TestResellerScopeComesFromTheSignedClaimOnly(t *testing.T) {
	cpanelFixture(t)
	code, info := userInfoCall(t, "rita", "", "?user=rita&scope=reseller&panel=whm")
	if code != http.StatusOK || !reflect.DeepEqual(info.Domains, []string{"rita.gr", "www.rita.gr"}) || info.Accounts != nil {
		t.Errorf("cPanel assertion: status %d, %+v", code, info)
	}
	if code, info = userInfoCall(t, "zed", panelauth.ScopeReseller, ""); code != http.StatusForbidden || info.Domains != nil {
		t.Errorf("not a reseller: status %d, %+v", code, info)
	}
	if code, info = userInfoCall(t, "rita", panelauth.ScopeReseller, "?user=zed"); code != http.StatusForbidden || info.Domains != nil {
		t.Errorf("another user asked for: status %d, %+v", code, info)
	}
	if code, info = userInfoCall(t, "rita", "everything", ""); code != http.StatusUnauthorized || info.Domains != nil {
		t.Errorf("unknown scope: status %d, %+v", code, info)
	}
}

package apiserver

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"cfm/internal/wpsweep"
)

func TestWPSweepEndpoint(t *testing.T) {
	store, h := newSystemStatusTestServer(t)
	origC, origR := wpSweepCurrent, wpSweepRunNow
	t.Cleanup(func() { wpSweepCurrent, wpSweepRunNow = origC, origR })
	const path = "/api/v1/system/wp-sweep"
	get := func(t *testing.T, q string) wpsweep.Response {
		t.Helper()
		rr := doSystemStatusReq(h, http.MethodGet, path+q, "admin-secret", false)
		var b wpsweep.Response
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &b) != nil {
			t.Fatalf("%s: status=%d body=%s", q, rr.Code, rr.Body.String())
		}
		return b
	}

	scoped := store.Issue([]string{"mysite.com"}, nil, nil, "viewer", "scoped", time.Hour)
	wpSweepCurrent = func() wpsweep.View { t.Error("scoped caller read the sweep"); return wpsweep.View{} }
	wpSweepRunNow = func() error { t.Error("scoped caller started a sweep"); return nil }
	if rr := doSystemStatusReq(h, http.MethodGet, path, scoped.Token, false); rr.Code != http.StatusForbidden {
		t.Errorf("scoped GET: %d", rr.Code)
	}
	if rr := doSystemStatusReq(h, http.MethodPost, path+"/run", scoped.Token, false); rr.Code != http.StatusForbidden {
		t.Errorf("scoped POST: %d", rr.Code)
	}

	wpSweepCurrent = func() wpsweep.View { return wpsweep.View{} }
	if b := get(t, ""); b.Enabled || b.SweptAt != nil || b.Findings == nil || b.Partial == nil {
		t.Errorf("off: %+v", b)
	}

	yes := true
	at := time.Date(2027, 1, 3, 5, 10, 0, 0, time.UTC)
	st := &wpsweep.State{FinishedAt: at, StartedAt: at.Add(-time.Minute), Partial: map[string]string{"ann": "cut", "bob": "cut"},
		Installs: []wpsweep.Install{
			{Account: "ann", Path: "/home/ann/public_html", Plugins: []wpsweep.Plugin{{Slug: "wp-rocket", Version: "3.24.2", Active: &yes}}},
			{Account: "bob", Path: "/home/bob/public_html", Plugins: []wpsweep.Plugin{{Slug: "wp-rocket", Version: "3.20"}}, Admins: []wpsweep.Admin{{ID: 1, Login: "x"}}}},
		Findings: []wpsweep.Finding{{Account: "ann", Severity: "critical"}, {Account: "bob", Severity: "warning"}}}
	wpSweepCurrent = func() wpsweep.View { return wpsweep.View{Enabled: true, Hour: 5, State: st} }
	if b := get(t, ""); len(b.Findings) != 2 || b.Sites != nil || b.Summary.Critical != 1 || b.Summary.Sites != 2 || b.TookSec != 60 {
		t.Errorf("plain: %+v", b)
	}
	if b := get(t, "?account=bob"); len(b.Findings) != 1 || len(b.Sites) != 1 || len(b.Sites[0].Admins) != 1 || len(b.Partial) != 1 {
		t.Errorf("account: %+v", b)
	}
	if b := get(t, "?plugin=wp-rocket&below=3.24.2"); len(b.PluginSites) != 1 || b.PluginSites[0].Account != "bob" {
		t.Errorf("below: %+v", b.PluginSites)
	}
	if b := get(t, "?plugin=wp-rocket&limit=1"); len(b.PluginSites) != 1 || b.RowsTotal != 2 {
		t.Errorf("limit: %+v", b)
	}
	if b := get(t, "?plugins=1"); len(b.Plugins) != 1 || b.Plugins[0].Sites != 2 || b.Plugins[0].Active != 1 {
		t.Errorf("plugins: %+v", b.Plugins)
	}
	for _, q := range []string{"?limit=-1", "?sites=x", "?below=1"} {
		if rr := doSystemStatusReq(h, http.MethodGet, path+q, "admin-secret", false); rr.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, rr.Code)
		}
	}

	for err, want := range map[error]int{nil: http.StatusAccepted, wpsweep.ErrOff: http.StatusConflict, wpsweep.ErrRunning: http.StatusConflict} {
		wpSweepRunNow = func() error { return err }
		if rr := doSystemStatusReq(h, http.MethodPost, path+"/run", "admin-secret", false); rr.Code != want {
			t.Errorf("run %v: %d, want %d", err, rr.Code, want)
		}
	}
	wpSweepRunNow = func() error { t.Error("a GET started a sweep"); return nil }
	if rr := doSystemStatusReq(h, http.MethodGet, path+"/run", "admin-secret", false); rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET run: %d", rr.Code)
	}
}

package apiserver

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cfm/internal/edgecerts"
)

func TestCertsServeFinding(t *testing.T) {
	serve := edgecerts.Parsed{Serve: "on"}
	cases := []struct {
		name   string
		engine string
		s      edgecerts.State
		sev    string
		want   string
	}{
		{"no cfm-edge", "", edgecerts.State{}, "ok", "no cfm-edge"},
		{"no store", "cfm-edge", edgecerts.State{}, "ok", "no native certificate store"},
		{"unreadable", "cfm-edge", edgecerts.State{Exists: true, FileErr: errors.New("EACCES")}, "unknown", "cannot read"},
		{"shadow", "cfm-edge", edgecerts.State{Exists: true}, "ok", "shadow"},
		{"shadow, old binary", "cfm-edge", edgecerts.State{Exists: true, BinServe: false}, "ok", "shadow"},
		{"serving", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterPID: 9, MasterServe: true, PkgGuard: true}, "ok", "serves the native store"},
		{"serving, no package guard", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterPID: 9, MasterServe: true}, "warn", "no downgrade guard"},
		{"installed lacks", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, MasterPID: 9, MasterServe: true}, "warn", "the installed"},
		{"master lacks", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterPID: 9}, "warn", "running master (pid 9)"},
		{"serve=off, old binary", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: edgecerts.Parsed{Serve: "off"}}, "warn", "has serve="},
		{"no edge active, serve= the installed binary cannot read", "", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve}, "warn", "cannot start"},
		{"no edge active, serve= it reads", "", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true}, "ok", "no cfm-edge"},
		{"no edge active, binary unreadable", "", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinErr: errors.New("x")}, "ok", "no cfm-edge"},
		{"another shape with serve=, old binary", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, FileErr: edgecerts.ErrShape}, "warn", "has serve="},
		{"another shape without serve=", "cfm-edge", edgecerts.State{Exists: true, FileErr: edgecerts.ErrShape}, "unknown", "cannot read"},
		{"another shape with serve=, binaries read it", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, FileErr: edgecerts.ErrShape, BinServe: true, MasterPID: 9, MasterServe: true}, "unknown", "a shape"},
		{"installed unknown", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinErr: errors.New("x"), MasterPID: 9, MasterServe: true}, "unknown", "could not be read"},
		{"master unknown", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterErr: errors.New("systemctl")}, "unknown", "could not be read"},
		{"master exe unknown", "cfm-edge", edgecerts.State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterPID: 9, MasterExErr: errors.New("EACCES")}, "unknown", "could not be read"},
	}
	for _, c := range cases {
		var sev severityTracker
		f := certsServeFinding(c.engine, c.s, &sev)
		if f["check"] != "certs-serve" || f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) {
			t.Errorf("%s: %v %q", c.name, f["severity"], f["summary"])
		}
		if c.sev == "warn" && !strings.Contains(f["next"].(string), "serve off") {
			t.Errorf("%s: next %q", c.name, f["next"])
		}
	}
}

// The endpoint carries Check K from its probe, for the active engine.
func TestEdgeHealthCarriesCertsServe(t *testing.T) {
	defer stubEdgeHealth(t)()
	edgeHealthDetect = func(context.Context) (string, string, bool) {
		return "cfm-edge", "nginx/1.31.11", true
	}
	var asked string
	edgeHealthCertsServe = func(_ context.Context, engine string) edgecerts.State {
		asked = engine
		return edgecerts.State{Exists: true, ServeParam: true, Parsed: edgecerts.Parsed{Serve: "on"}, MasterPID: 9, MasterServe: true}
	}
	rep := buildEdgeHealthReport(context.Background(), 1000)
	f := findFinding(t, rep, "certs-serve")
	if f["severity"] != "warn" || asked != "cfm-edge" {
		t.Fatalf("finding %v, asked %q", f, asked)
	}
	if rep["overall"] == "ok" {
		t.Fatalf("a warn finding left overall %v", rep["overall"])
	}
}

// blob= (phase 3c step 3) is judged on its own symbol, cfm_certs_blob_v1.
func TestCertsServeFindingBlob(t *testing.T) {
	both := edgecerts.Parsed{Serve: "on", Blob: "on"}
	blob := edgecerts.Parsed{Blob: "on"}
	all := edgecerts.State{Exists: true, ServeParam: true, BlobParam: true, Parsed: both, BinServe: true, BinBlob: true, MasterPID: 9, MasterServe: true, MasterBlob: true, PkgGuard: true}
	cases := []struct {
		name   string
		engine string
		mod    func(*edgecerts.State)
		sev    string
		want   string
		next   string
	}{
		{"both read both", "cfm-edge", nil, "ok", "blob=on (asked", ""},
		{"blob only", "cfm-edge", func(s *edgecerts.State) { s.ServeParam, s.Parsed = false, blob }, "ok", "both read blob=", ""},
		{"installed lacks blob", "cfm-edge", func(s *edgecerts.State) { s.BinBlob = false }, "warn", "has blob=, but the installed", "blob off"},
		{"master lacks blob", "cfm-edge", func(s *edgecerts.State) { s.MasterBlob = false }, "warn", "lacks cfm_certs_blob_v1", "blob off"},
		{"no edge active, blob= the installed binary cannot read", "", func(s *edgecerts.State) { s.BinBlob = false }, "warn", "cannot start", "blob off"},
	}
	for _, c := range cases {
		s := all
		if c.mod != nil {
			c.mod(&s)
		}
		var sev severityTracker
		f := certsServeFinding(c.engine, s, &sev)
		if f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) {
			t.Errorf("%s: %v %q", c.name, f["severity"], f["summary"])
		}
		if c.next != "" && !strings.Contains(f["next"].(string), c.next) {
			t.Errorf("%s: next %q", c.name, f["next"])
		}
	}
}

func TestCertsServeFindingParse(t *testing.T) {
	all := edgecerts.State{Exists: true, ParseParam: true, Parsed: edgecerts.Parsed{ParseOpt: "on"}, BinServe: true, BinBlob: true, BinParse: true, MasterPID: 9, MasterServe: true, MasterBlob: true, MasterParse: true, PkgGuard: true}
	cases := []struct {
		name   string
		engine string
		mod    func(*edgecerts.State)
		sev    string
		want   string
		next   string
	}{
		{"both read parse=", "cfm-edge", nil, "ok", "parse=on (every pair parsed", ""},
		{"installed lacks parse", "cfm-edge", func(s *edgecerts.State) { s.BinParse = false }, "warn", "has parse=, but the installed", "parse off"},
		{"master lacks parse", "cfm-edge", func(s *edgecerts.State) { s.MasterParse = false }, "warn", "lacks cfm_certs_parse_v1", "parse off"},
		{"no edge active, parse= the installed binary cannot read", "", func(s *edgecerts.State) { s.BinParse = false }, "warn", "cannot start", "parse off"},
	}
	for _, c := range cases {
		s := all
		if c.mod != nil {
			c.mod(&s)
		}
		var sev severityTracker
		f := certsServeFinding(c.engine, s, &sev)
		if f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) {
			t.Errorf("%s: %v %q", c.name, f["severity"], f["summary"])
		}
		if c.next != "" && !strings.Contains(f["next"].(string), c.next) {
			t.Errorf("%s: next %q", c.name, f["next"])
		}
	}
}

func TestCertsServeFindingCallback(t *testing.T) {
	all := edgecerts.State{Exists: true, CallbackParam: true, Parsed: edgecerts.Parsed{Callback: "on"}, BinCallback: true, MasterPID: 9, MasterCallback: true, PkgGuard: true}
	for _, c := range []struct {
		name, engine string
		mod          func(*edgecerts.State)
		sev, want    string
		next         string
	}{
		{"both read it", "cfm-edge", nil, "ok", "answers handshakes first", ""},
		{"with serve=", "cfm-edge", func(s *edgecerts.State) {
			s.ServeParam, s.BinServe, s.MasterServe, s.Parsed.Serve = true, true, true, "on"
		}, "ok", "the installed and running binaries both read serve= and callback=", ""},
		{"master lacks it", "cfm-edge", func(s *edgecerts.State) { s.MasterCallback = false }, "warn", "lacks cfm_certs_callback_v1", "cfm edge certs native off"},
		{"no edge active", "", func(s *edgecerts.State) { s.BinCallback = false }, "warn", "cannot start", "cfm edge certs native off"},
	} {
		s := all
		if c.mod != nil {
			c.mod(&s)
		}
		var sev severityTracker
		f := certsServeFinding(c.engine, s, &sev)
		if f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) {
			t.Errorf("%s: %v %q", c.name, f["severity"], f["summary"])
		}
		if c.next != "" && !strings.Contains(f["next"].(string), c.next) {
			t.Errorf("%s: next %q", c.name, f["next"])
		}
	}
}

// Phase 4c step B: judged as ever, but no switch is a way out.
func TestCertsServeFindingShipped(t *testing.T) {
	own := edgecerts.State{Exists: true, Shipped: true, OwnParam: true, BlobParam: true, Parsed: edgecerts.Parsed{Own: "on", Blob: "on"},
		BinServe: true, BinBlob: true, BinParse: true, BinCallback: true, BinAlone: true, BinOwn: true,
		MasterPID: 9, MasterServe: true, MasterBlob: true, MasterParse: true, MasterCallback: true, MasterAlone: true, MasterOwn: true}
	oldBin, oldMaster := own, own
	oldBin.BinOwn, oldMaster.MasterOwn = false, false
	for _, c := range []struct {
		name, engine string
		s            edgecerts.State
		sev          string
	}{
		{"well, no package guard needed", "cfm-edge", own, "ok"},
		{"old binary", "cfm-edge", oldBin, "warn"},
		{"old master", "cfm-edge", oldMaster, "warn"},
		{"edge down, old binary", "", oldBin, "warn"},
	} {
		var sev severityTracker
		f := certsServeFinding(c.engine, c.s, &sev)
		next, _ := f["next"].(string)
		if f["severity"] != c.sev || strings.Contains(next, "certs own off") || strings.Contains(next, "``") {
			t.Errorf("%s: %v", c.name, f)
		}
		if c.sev == "warn" && (!strings.Contains(next, "upgrade cfm-edge") || !strings.Contains(f["summary"].(string), edgecerts.MainConf)) {
			t.Errorf("%s: %v", c.name, f)
		}
	}
}

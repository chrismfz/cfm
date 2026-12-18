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

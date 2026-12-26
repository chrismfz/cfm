package apiserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/edgecerts"
)

func TestCertsServeFinding(t *testing.T) {
	const line = "cfm_certs_shadow /d.json blob=on own=on;"
	lacks := []string{"cfm_certs_own_v1"}
	own := func(mod func(*edgecerts.State)) edgecerts.State {
		s := edgecerts.State{Conf: true, Line: line, Own: true, MasterPID: 9, MasterExe: "/usr/sbin/cfm-edge"}
		if mod != nil {
			mod(&s)
		}
		return s
	}
	for _, c := range []struct {
		name, engine    string
		s               edgecerts.State
		sev, want, next string
	}{
		{"no edge", "", edgecerts.State{}, "ok", "no cfm-edge", ""},
		{"no edge active, the installed one reads it", "", own(nil), "ok", "no cfm-edge", ""},
		{"no edge active, it cannot", "", own(func(s *edgecerts.State) { s.BinMissing = lacks }), "warn", "cannot start", "upgrade cfm-edge"},
		{"no edge active, binary unknown", "", own(func(s *edgecerts.State) { s.BinErr = errors.New("x") }), "ok", "no cfm-edge", ""},
		{"well", "cfm-edge", own(nil), "ok", "both read its line", ""},
		{"an older configuration", "cfm-edge", edgecerts.State{Conf: true}, "warn", "older one than this CFM's", "package-proxy-config-deploy.sh"},
		{"a store that answers nothing", "cfm-edge", edgecerts.State{Conf: true, Line: "cfm_certs_shadow /d.json;"}, "warn", "older one than this CFM's", "package-proxy-config-deploy.sh"},
		{"no configuration at all", "cfm-edge", edgecerts.State{}, "warn", "older one than this CFM's", "package-proxy-config-deploy.sh"},
		{"unreadable", "cfm-edge", edgecerts.State{Conf: true, ConfErr: errors.New("EACCES")}, "unknown", "EACCES", ""},
		{"installed lacks own=", "cfm-edge", own(func(s *edgecerts.State) { s.BinMissing = lacks }), "warn", "the installed", "upgrade cfm-edge"},
		{"master lacks own=", "cfm-edge", own(func(s *edgecerts.State) { s.MasterMissing = lacks }), "warn", "the running master (pid 9)", "cfm edge off"},
		{"installed unknown", "cfm-edge", own(func(s *edgecerts.State) { s.BinErr = errors.New("x") }), "unknown", "installed binary is unknown", ""},
		{"master unknown", "cfm-edge", own(func(s *edgecerts.State) { s.MasterPID, s.MasterErr = 0, errors.New("x") }), "unknown", "running master is unknown", ""},
		{"master's binary unknown", "cfm-edge", own(func(s *edgecerts.State) { s.MasterExErr = errors.New("x") }), "unknown", "master's binary is unknown", ""},
		{"installed lacks it, master unknown", "cfm-edge", own(func(s *edgecerts.State) { s.BinMissing, s.MasterExErr = lacks, errors.New("x") }), "warn", "the installed", "upgrade cfm-edge"},
	} {
		sev := severityTracker{}
		f := certsServeFinding(c.engine, c.s, &sev)
		next, _ := f["next"].(string)
		if f["check"] != "certs-serve" || f["severity"] != c.sev || !strings.Contains(f["summary"].(string), c.want) || !strings.Contains(next, c.next) {
			t.Errorf("%s: %v", c.name, f)
		}
	}
}

// The probe asks for the master only with a line to read.
func TestProbeCertsServe(t *testing.T) {
	oM, oB, oPID := edgecerts.MainConf, edgecerts.EdgeBin, edgeHealthMainPID
	t.Cleanup(func() { edgecerts.MainConf, edgecerts.EdgeBin, edgeHealthMainPID = oM, oB, oPID })
	dir := t.TempDir()
	edgecerts.MainConf, edgecerts.EdgeBin = filepath.Join(dir, "nginx.conf"), filepath.Join(dir, "absent")
	asked := 0
	edgeHealthMainPID = func(context.Context, string) (int, error) { asked++; return 0, errors.New("no systemd") }
	if s := probeCertsServe(context.Background(), "cfm-edge"); s.Conf || asked != 0 {
		t.Errorf("no configuration: %+v, asked %d", s, asked)
	}
	if err := os.WriteFile(edgecerts.MainConf, []byte("cfm_certs_shadow /d.json own=on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s := probeCertsServe(context.Background(), "cfm-edge"); !s.Own || asked != 1 || s.MasterErr == nil || s.BinErr == nil {
		t.Errorf("%+v, asked %d", s, asked)
	}
}

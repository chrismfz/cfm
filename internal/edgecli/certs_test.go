package edgecli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/edgecerts"
)

func TestCertsStatus(t *testing.T) {
	const line = "cfm_certs_shadow /d.json blob=on own=on;"
	own := func(mod func(*certsState)) certsState {
		s := certsState{State: edgecerts.State{Conf: true, Line: line, Own: true, MasterPID: 9}, active: true}
		if mod != nil {
			mod(&s)
		}
		return s
	}
	for _, c := range []struct {
		name string
		s    certsState
		rc   int
		want string
	}{
		{"no cfm-edge", certsState{}, 0, "none (no "},
		{"the package's placeholder", certsState{State: edgecerts.State{Conf: true}}, 0, "not running"},
		{"running without a store", certsState{State: edgecerts.State{Conf: true}, active: true}, 1, "package-proxy-config-deploy.sh"},
		{"running, a store that answers nothing", certsState{State: edgecerts.State{Conf: true, Line: "cfm_certs_shadow /d.json;"}, active: true}, 1, "NOT CFM's"},
		{"unreadable", certsState{State: edgecerts.State{Conf: true, ConfErr: errors.New("EACCES")}}, 1, "UNKNOWN"},
		{"well", own(nil), 0, "answers every handshake"},
		{"installed lacks own=", own(func(s *certsState) { s.BinMissing = []string{"cfm_certs_own_v1"} }), 1, "BROKEN: the installed"},
		{"master lacks own=", own(func(s *certsState) { s.MasterMissing = []string{"cfm_certs_own_v1"} }), 1, "BROKEN: the running master"},
		{"master unknown", own(func(s *certsState) { s.MasterPID, s.MasterErr = 0, errors.New("x") }), 1, "UNKNOWN"},
	} {
		var out, errOut bytes.Buffer
		d := deps{out: &out, errOut: &errOut, certs: func() certsState { return c.s }}
		if rc := run([]string{"certs"}, d); rc != c.rc || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: rc=%d %q", c.name, rc, out.String())
		}
	}
}

// The switches are gone: each is refused before anything is read, and the
// answer names the way back.
func TestCertsNoSwitches(t *testing.T) {
	for _, args := range [][]string{{"own", "off"}, {"own", "on"}, {"native", "off"}, {"alone", "off"}, {"serve", "off"}, {"blob", "off"}, {"parse", "on"}, {"x"}} {
		var out, errOut bytes.Buffer
		d := deps{out: &out, errOut: &errOut, certs: func() certsState { t.Errorf("%v read the state", args); return certsState{} }}
		if rc := run(append([]string{"certs"}, args...), d); rc != 2 || !strings.Contains(errOut.String(), "2026.12.25-1.195219") {
			t.Errorf("%v: rc=%d %q", args, rc, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if rc := run([]string{"certs", "status", "x"}, deps{out: &out, errOut: &errOut}); rc != 2 {
		t.Errorf("status x: rc=%d", rc)
	}
}

// readCertsState asks for the master only with a line to read, and an unknown
// master is never "no master".
func TestReadCertsState(t *testing.T) {
	oM, oB, oRun, oPID := edgecerts.MainConf, edgecerts.EdgeBin, bodyRun, certsMainPID
	t.Cleanup(func() { edgecerts.MainConf, edgecerts.EdgeBin, bodyRun, certsMainPID = oM, oB, oRun, oPID })
	dir := t.TempDir()
	edgecerts.MainConf, edgecerts.EdgeBin = filepath.Join(dir, "nginx.conf"), filepath.Join(dir, "absent")
	bodyRun = func(string, ...string) ([]byte, error) { return []byte("active\n"), nil }
	asked := 0
	certsMainPID = func() (int, error) { asked++; return 0, errors.New("no systemd") }
	if s := readCertsState(); s.Conf || asked != 0 {
		t.Errorf("no configuration: %+v, asked %d", s, asked)
	}
	if err := os.WriteFile(edgecerts.MainConf, []byte("cfm_certs_shadow /d.json blob=on own=on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := readCertsState()
	if !s.Own || !s.active || asked != 1 || s.MasterErr == nil || s.BinErr == nil {
		t.Errorf("%+v, asked %d", s, asked)
	}
}

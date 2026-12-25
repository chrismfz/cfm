package edgecli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/edgegeo"
	"cfm/internal/edgenative"
	"cfm/internal/enrich/mmdbtest"
)

// geoFake is the outside world of `cfm edge geo on|off`.
type geoFake struct {
	bin, master     string // the "symbols" of the installed and the running binary
	tErr, reloadBad bool
	noInclude       bool // the edge config has no include of the drop-in
	active          string
	calls           []string
}

func setupGeoEdge(t *testing.T, f *geoFake, table bool) (deps, *bytes.Buffer) {
	t.Helper()
	dir, oDirs := t.TempDir(), geoDirs
	oDrop, oBin, oRun, oSym, oProc, oPath := geoDropIn, bodyEdgeBin, bodyRun, edgeHasSymbol, edgeProcRoot, edgegeo.Path
	t.Cleanup(func() {
		geoDropIn, bodyEdgeBin, bodyRun, edgeHasSymbol, edgeProcRoot, edgegeo.Path = oDrop, oBin, oRun, oSym, oProc, oPath
		geoDirs = oDirs
	})
	db := filepath.Join(dir, "db")
	geoDirs = func() []string { return []string{db} }
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	edgeHasSymbol = func(path, sym string) (bool, error) {
		b, err := os.ReadFile(path)
		return strings.Contains(string(b), sym), err
	}
	geoDropIn, bodyEdgeBin, edgeProcRoot = filepath.Join(dir, "cfm-geo.conf"), filepath.Join(dir, "cfm-edge"), filepath.Join(dir, "proc")
	edgegeo.Path = filepath.Join(dir, "edge-geo.bin")
	write(bodyEdgeBin, f.bin)
	write(filepath.Join(edgeProcRoot, "4242", "exe"), f.master)
	if table {
		write(filepath.Join(db, "GeoLite2-City.mmdb"), string(mmdbtest.Build("GeoLite2-City", mmdbtest.CityRecord("GR", "Greece", "Athens"))))
		write(filepath.Join(db, "GeoLite2-ASN.mmdb"), string(mmdbtest.Build("GeoLite2-ASN", mmdbtest.ASNRecord(6799, "OTE"))))
		if _, _, err := edgegeo.Update([]string{db}, edgegeo.Limits{}); err != nil {
			t.Fatal(err)
		}
	}
	bodyRun = func(name string, args ...string) ([]byte, error) {
		call := filepath.Base(name) + " " + strings.Join(args, " ")
		switch call {
		case "systemctl is-active cfm-edge.service":
			return []byte(f.active + "\n"), nil
		case "systemctl show -p MainPID --value cfm-edge.service":
			return []byte("4242\n"), nil
		case "cfm-edge -T", "cfm-edge -t", "cfm-edge -e /dev/null -t":
			f.calls = append(f.calls, "test")
			if f.tErr {
				return []byte("nginx: [emerg] unknown directive\n"), errors.New("exit status 1")
			}
			out := "# configuration file /etc/cfm-edge/cfm-edge.conf:\ninclude " + strings.TrimSuffix(geoDropIn, "f") + "[f];\n"
			if _, err := os.Stat(geoDropIn); err == nil && !f.noInclude {
				out += "# configuration file " + geoDropIn + ":\n"
			}
			return []byte(out), nil
		case "systemctl reload cfm-edge.service":
			f.calls = append(f.calls, "reload")
			if f.reloadBad {
				return nil, errors.New("exit status 1")
			}
			return nil, nil
		}
		t.Fatalf("unexpected command %q", call)
		return nil, nil
	}
	var out bytes.Buffer
	d := deps{out: &out, errOut: &out, geoEdge: readGeoEdgeState}
	d.setGeo = func(want string) int { return setGeo(d, want) }
	d.geo = func(string, geoOpts) int { return 0 }
	return d, &out
}

func geoDrop() string {
	b, err := os.ReadFile(geoDropIn)
	if err != nil {
		return "none"
	}
	return string(b)
}

const geoSym = edgenative.GeoSymbol

func TestGeoEdgeOnOff(t *testing.T) {
	f := &geoFake{bin: geoSym, master: geoSym, active: "active"}
	d, out := setupGeoEdge(t, f, true)
	if rc := run([]string{"geo", "on"}, d); rc != 0 || strings.Join(f.calls, " ") != "test reload" {
		t.Fatalf("on: rc=%d calls=%v %s", rc, f.calls, out)
	}
	if got := geoDrop(); got != geoDropInText(true, true) || !strings.Contains(got, "\ncfm_geo_table "+edgegeo.Path+";\n") || !edgenative.GeoOn([]byte(got)) {
		t.Fatalf("drop-in %q", got)
	}
	out.Reset()
	if rc := run([]string{"geo"}, d); rc != 0 || !strings.Contains(out.String(), "Edge reads it: on, and it DECIDES the country and the ASN ALONE") {
		t.Errorf("status: rc=%d %s", rc, out)
	}
	f.calls = nil
	if rc := run([]string{"geo", "off"}, d); rc != 0 || geoDrop() != geoOffText || strings.Join(f.calls, " ") != "test reload" {
		t.Errorf("off: rc=%d calls=%v drop=%q %s", rc, f.calls, geoDrop(), out)
	}
	f.calls = nil
	if rc := run([]string{"geo", "off"}, d); rc != 0 || strings.Join(f.calls, " ") != "test reload" { // an earlier reload may have failed
		t.Errorf("off again: rc=%d calls=%v", rc, f.calls)
	}
}

// Whatever `on` cannot be sure of, it refuses before it writes.
func TestGeoEdgeOnRefuses(t *testing.T) {
	for name, x := range map[string]struct {
		f     geoFake
		table bool
		want  string
	}{
		"an older cfm-edge":          {geoFake{bin: "old", master: "old", active: "active"}, true, "upgrade cfm-edge first"},
		"an older one still running": {geoFake{bin: geoSym, master: "old", active: "active"}, true, "the running master (pid 4242) lacks"},
		"not running":                {geoFake{bin: geoSym, master: geoSym, active: "inactive"}, true, "is not running"},
		"no table":                   {geoFake{bin: geoSym, master: geoSym, active: "active"}, false, "cfm edge geo build"},
	} {
		t.Run(name, func(t *testing.T) {
			d, out := setupGeoEdge(t, &x.f, x.table)
			if rc := run([]string{"geo", "on"}, d); rc != 1 || !strings.Contains(out.String(), x.want) {
				t.Errorf("rc=%d %s, want %q", rc, out, x.want)
			}
			if geoDrop() != "none" || len(x.f.calls) != 0 {
				t.Errorf("wrote %q, ran %v", geoDrop(), x.f.calls)
			}
		})
	}
}

// A failed test puts back what was there; a failed reload is said.
func TestGeoEdgeOnFails(t *testing.T) {
	f := &geoFake{bin: geoSym, master: geoSym, active: "active", tErr: true}
	d, out := setupGeoEdge(t, f, true)
	if rc := run([]string{"geo", "on"}, d); rc != 1 || geoDrop() != "none" || strings.Join(f.calls, " ") != "test" {
		t.Errorf("no file before: rc=%d drop=%q calls=%v %s", rc, geoDrop(), f.calls, out)
	}
	const own = "# mine\ncfm_geo_table /x interval=1m;\n"
	if err := os.WriteFile(geoDropIn, []byte(own), 0o600); err != nil {
		t.Fatal(err)
	}
	if line, bad := geoEdgeSummary(d.geoEdge()); bad || !strings.Contains(line, "the operator's own drop-in") {
		t.Errorf("own drop-in: %q %v", line, bad)
	}
	if rc := run([]string{"geo", "on"}, d); rc != 1 || geoDrop() != own {
		t.Errorf("the operator's file is not back: rc=%d %q", rc, geoDrop())
	}
	f.tErr, f.reloadBad = false, true
	out.Reset()
	if rc := run([]string{"geo", "on"}, d); rc != 1 || !strings.Contains(out.String(), "the running edge did not take it") {
		t.Errorf("reload: rc=%d %s", rc, out)
	}
}

// A config without the include would load nothing: refused, put back, no reload.
func TestGeoEdgeOnNotIncluded(t *testing.T) {
	f := &geoFake{bin: geoSym, master: geoSym, active: "active", noInclude: true}
	d, out := setupGeoEdge(t, f, true)
	if rc := run([]string{"geo", "on"}, d); rc != 1 || geoDrop() != "none" || strings.Join(f.calls, " ") != "test" ||
		!strings.Contains(out.String(), "does not include") {
		t.Errorf("rc=%d drop=%q calls=%v %s", rc, geoDrop(), f.calls, out)
	}
}

// After a downgrade the drop-in breaks the config: said, and `off` still works.
func TestGeoEdgeDowngrade(t *testing.T) {
	f := &geoFake{bin: "old", master: "old", active: "active"}
	d, out := setupGeoEdge(t, f, true)
	if err := os.WriteFile(geoDropIn, []byte(geoDropInText(false, false)), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"geo"}, d); rc != 1 || !strings.Contains(out.String(), "BROKEN") {
		t.Errorf("status: rc=%d %s", rc, out)
	}
	if rc := run([]string{"geo", "off"}, d); rc != 0 || geoDrop() != geoOffText {
		t.Errorf("off: rc=%d %q", rc, geoDrop())
	}
}

// native on needs a table that is read already; on keeps it, native off goes
// back to the shadow's text, off removes the file.
func TestGeoEdgeNative(t *testing.T) {
	f := &geoFake{bin: geoSym, master: geoSym, active: "active"}
	d, out := setupGeoEdge(t, f, true)
	step := func(cmd string, rc int, drop, calls, says string) {
		t.Helper()
		f.calls = nil
		out.Reset()
		if got := run(strings.Fields(cmd), d); got != rc || geoDrop() != drop || strings.Join(f.calls, " ") != calls || !strings.Contains(out.String(), says) {
			t.Fatalf("%s: rc=%d calls=%v drop=%q\n%s", cmd, got, f.calls, geoDrop(), out)
		}
	}
	shadow, native, alone := geoDropInText(false, false), geoDropInText(true, false), geoDropInText(true, true)
	if !edgenative.GeoOn([]byte(native)) || !edgenative.GeoNative([]byte(native)) || edgenative.GeoNative([]byte(shadow)) {
		t.Fatalf("the texts: %q %q", shadow, native)
	}
	step("geo native on", 1, "none", "", "does not read the table: ")
	step("geo native off", 0, "none", "test reload", "does not read the table (reloaded")
	step("geo on", 0, alone, "test reload", "ALONE")
	step("geo alone off", 0, native, "test reload", "it DECIDES")
	step("geo", 0, native, "", "it DECIDES")
	step("geo alone off", 0, native, "test reload", "it DECIDES")
	f.tErr = true
	step("geo native off", 1, native, "test", "failed")
	f.tErr = false
	// a failed reload leaves the old workers deciding: asked again, each way
	// back reloads again
	f.reloadBad = true
	step("geo native off", 1, shadow, "test reload", "did not take it")
	f.reloadBad = false
	step("geo native off", 0, shadow, "test reload", "on, shadow")
	step("geo native on", 0, native, "test reload", "it DECIDES")
	f.reloadBad = true
	step("geo off", 1, geoOffText, "test reload", "did not take it")
	step("geo off", 1, geoOffText, "test reload", "FAILED")
	f.reloadBad = false
	step("geo off", 0, geoOffText, "test reload", "already off (reloaded")
	f.tErr = true
	step("geo off", 1, geoOffText, "test", "NOT reloaded")
	f.tErr = false

	// the operator's own file: native leaves it alone, and one without the
	// directive is not a table that is read
	own := func(s string) {
		if err := os.WriteFile(geoDropIn, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const big = "cfm_geo_table /x max=64m;\n"
	own(big)
	step("geo native on", 1, big, "", "the operator's own")
	own(big + edgenative.GeoNativeLine + "\n")
	step("geo native off", 1, big+edgenative.GeoNativeLine+"\n", "", "the operator's own")
	own("# " + big)
	step("geo native on", 1, "# "+big, "", "does not read the table: ")
	step("geo", 0, "# "+big, "", "without cfm_geo_table")
	step("geo on", 0, alone, "test reload", "ALONE")
	step("geo alone off", 0, native, "test reload", "it DECIDES")

	// alone: only over native; a step up or down leaves the other as it is
	if !edgenative.GeoOn([]byte(alone)) || !edgenative.GeoAlone([]byte(alone)) || edgenative.GeoAlone([]byte(native)) {
		t.Fatalf("the texts: %q %q", native, alone)
	}
	step("geo alone on", 0, alone, "test reload", "ALONE")
	step("geo", 0, alone, "", "ALONE")
	step("geo on", 0, alone, "test reload", "ALONE")
	step("geo native on", 0, alone, "test reload", "ALONE")
	f.tErr = true
	step("geo alone off", 1, alone, "test", "failed")
	f.tErr = false
	step("geo alone off", 0, native, "test reload", "the ASN (")
	step("geo alone off", 0, native, "test reload", "the ASN (") // an earlier reload may have failed
	step("geo alone on", 0, alone, "test reload", "ALONE")
	step("geo native off", 0, shadow, "test reload", "on, shadow")
	step("geo alone on", 1, shadow, "", "does not decide: ")
	step("geo alone off", 0, shadow, "test reload", "on, shadow")
	step("geo alone", 2, shadow, "", "edge geo alone: on or off")
	step("geo off", 0, geoOffText, "test reload", "off")
	step("geo alone on", 1, geoOffText, "", "does not decide: ")
	step("geo alone off", 0, geoOffText, "test reload", "does not read the table (reloaded")
	own(big + edgenative.GeoNativeLine + "\n")
	step("geo alone on", 1, big+edgenative.GeoNativeLine+"\n", "", "add or remove `"+edgenative.GeoAloneLine)
	step("geo alone off", 1, big+edgenative.GeoNativeLine+"\n", "", "the operator's own")
	step("geo on", 0, alone, "test reload", "ALONE")
	step("geo alone off", 0, native, "test reload", "it DECIDES")
	// the way back asks neither for a table nor for a running edge
	if err := os.Remove(edgegeo.Path); err != nil {
		t.Fatal(err)
	}
	step("geo native on", 1, native, "", "no table to read")
	db := t.TempDir()
	if err := os.WriteFile(filepath.Join(db, "GeoLite2-ASN.mmdb"), mmdbtest.Build("GeoLite2-ASN", mmdbtest.ASNRecord(6799, "OTE")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := edgegeo.Update([]string{db}, edgegeo.Limits{AcceptShrink: true}); err != nil {
		t.Fatal(err)
	}
	step("geo alone on", 1, native, "", "no country database")
	f.active = "inactive"
	step("geo native off", 0, shadow, "test", "on, shadow")
	step("geo off", 0, geoOffText, "test", "off")
	step("geo off", 0, geoOffText, "", "already off")
}

// The deploy's default: all of it where nothing was decided, no reload, and
// with no table yet; every decision on disk stays.
func TestGeoEdgeDefault(t *testing.T) {
	for name, x := range map[string]struct {
		f                 geoFake
		had               string
		rc                int
		want, calls, says string
	}{
		"a running edge":       {f: geoFake{bin: geoSym, master: geoSym, active: "active"}, want: "alone", calls: "test", says: "turned on by default"},
		"not running yet":      {f: geoFake{bin: geoSym, active: "inactive"}, want: "alone", calls: "test", says: "turned on by default"},
		"an older cfm-edge":    {f: geoFake{bin: "old", master: "old", active: "active"}, want: "none", says: "cannot read it"},
		"an older one running": {f: geoFake{bin: geoSym, master: "old", active: "active"}, want: "none", says: "the running master"},
		"a failed test":        {f: geoFake{bin: geoSym, master: geoSym, active: "active", tErr: true}, rc: 1, want: "none", calls: "test", says: "took"},
		"off":                  {f: geoFake{bin: geoSym, master: geoSym, active: "active"}, had: geoOffText, want: geoOffText, says: "keeps it off"},
		"shadow":               {f: geoFake{bin: geoSym, master: geoSym, active: "active"}, had: geoDropInText(false, false), want: geoDropInText(false, false), says: "decided"},
		"the operator's own":   {f: geoFake{bin: geoSym, master: geoSym, active: "active"}, had: "cfm_geo_table /x max=64m;\n", want: "cfm_geo_table /x max=64m;\n", says: "decided"},
	} {
		t.Run(name, func(t *testing.T) {
			d, out := setupGeoEdge(t, &x.f, false)
			if x.want == "alone" {
				x.want = geoDropInText(true, true)
			}
			if x.had != "" {
				if err := os.WriteFile(geoDropIn, []byte(x.had), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if rc := run([]string{"geo", "default"}, d); rc != x.rc || geoDrop() != x.want || strings.Join(x.f.calls, " ") != x.calls || !strings.Contains(out.String(), x.says) {
				t.Errorf("rc=%d drop=%q calls=%v\n%s", rc, geoDrop(), x.f.calls, out)
			}
			if left, _ := filepath.Glob(filepath.Join(filepath.Dir(geoDropIn), ".cfm-*")); len(left) > 0 {
				t.Errorf("left %v", left)
			}
		})
	}
}

// The Lua's lookup is not left out before the table can take its place.
func TestGeoEdgeDefaultWithALuaDatabase(t *testing.T) {
	lim := edgegeo.DefaultLimits
	t.Cleanup(func() { edgegeo.DefaultLimits = lim })
	for name, x := range map[string]struct {
		lim  edgegeo.Limits
		want bool
	}{"the table is made": {edgegeo.Limits{}, true}, "it is refused": {edgegeo.Limits{Countries: 200}, false}} {
		t.Run(name, func(t *testing.T) {
			f := &geoFake{bin: geoSym, master: geoSym, active: "active"}
			d, out := setupGeoEdge(t, f, true)
			for _, p := range []string{edgegeo.Path, edgegeo.StatusPath()} {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
			edgegeo.DefaultLimits = x.lim
			rc := run([]string{"geo", "default"}, d)
			if rc != 0 || (geoDrop() == geoDropInText(true, true)) != x.want || !x.want && (geoDrop() != "none" || !strings.Contains(out.String(), "the Lua's lookup works")) {
				t.Errorf("rc=%d drop=%q\n%s", rc, geoDrop(), out)
			}
		})
	}
}

// `off` before cfm-edge is there is kept for when it is.
func TestGeoEdgeOffInAdvance(t *testing.T) {
	f := &geoFake{bin: geoSym, active: "inactive"}
	d, out := setupGeoEdge(t, f, false)
	geoDropIn = filepath.Join(filepath.Dir(geoDropIn), "cfm-edge.d", "cfm-geo.conf")
	if rc := run([]string{"geo", "off"}, d); rc != 0 || geoDrop() != geoOffText || len(f.calls) != 0 {
		t.Fatalf("rc=%d drop=%q calls=%v\n%s", rc, geoDrop(), f.calls, out)
	}
	if rc := run([]string{"geo", "default"}, d); rc != 0 || geoDrop() != geoOffText {
		t.Errorf("then the default: rc=%d drop=%q", rc, geoDrop())
	}
}

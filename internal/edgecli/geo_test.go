package edgecli

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/edgegeo"
	"cfm/internal/enrich"
	"cfm/internal/enrich/mmdbtest"
)

func TestGeoArguments(t *testing.T) {
	for _, x := range []struct {
		args string
		want string // "" = refused
	}{
		{"geo", "status {  false}"},
		{"geo status", "status {  false}"},
		{"geo check", "check {  false}"},
		{"geo check --country a --asn b", "check {a b false}"},
		{"geo build", "build {  false}"},
		{"geo build --accept-shrink", "build {  true}"},
		{"geo build now", ""},
		{"geo status --accept-shrink", ""},
		{"geo check --accept-shrink", ""},
		{"geo check file", ""},
		{"geo rebuild", ""},
		{"geo on", "set on"},
		{"geo off", "set off"},
		{"geo native on", "set native on"},
		{"geo native off", "set native off"},
		{"geo native", ""},
		{"geo native now", ""},
		{"geo native on now", ""},
		{"geo on --accept-shrink", ""},
		{"geo off now", ""},
	} {
		got := ""
		var out bytes.Buffer
		d := deps{out: &out, errOut: &out, geo: func(sub string, o geoOpts) int { got = fmt.Sprint(sub, " ", o); return 0 },
			geoEdge: func() geoState { return geoState{dropState: dropState{engine: engineYes}} },
			setGeo:  func(want string) int { got = "set " + want; return 0 }}
		rc := run(strings.Fields(x.args), d)
		if got != x.want || (x.want == "") != (rc == 2) {
			t.Errorf("%s: rc=%d, ran %q, want %q", x.args, rc, got, x.want)
		}
	}
}

func TestGeoCommand(t *testing.T) {
	dir := t.TempDir()
	was, dirs, lim := edgegeo.Path, geoDirs, edgegeo.DefaultLimits
	t.Cleanup(func() { edgegeo.Path, geoDirs, edgegeo.DefaultLimits = was, dirs, lim })
	edgegeo.Path = filepath.Join(t.TempDir(), "edge-geo.bin")
	geoDirs = func() []string { return []string{dir} }
	edgegeo.DefaultLimits = edgegeo.Limits{Countries: 3}
	put := func(n int) {
		x := mmdbtest.Tree{Type: "GeoLite2-City", RecordSize: 24}
		for i := range n {
			x.Nets = append(x.Nets, mmdbtest.Net{CIDR: fmt.Sprintf("%d.0.0.0/8", 10+i), Record: mmdbtest.CityRecord("A"+string(rune('A'+i)), "x", "y")})
		}
		if err := os.WriteFile(filepath.Join(dir, enrich.CountryFileName), x.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	do := func(want int, text, sub string, o geoOpts) {
		t.Helper()
		var out bytes.Buffer
		if rc := geoCommand(&out, &out, sub, o); rc != want || !strings.Contains(out.String(), text) {
			t.Fatalf("%s %+v: rc=%d, want %d with %q:\n%s", sub, o, rc, want, text, out.String())
		}
	}
	do(1, "none", "status", geoOpts{})
	do(1, "", "check", geoOpts{})
	put(9)
	do(0, "wrote", "build", geoOpts{})
	do(0, "wrote", "build", geoOpts{}) // asked for, so always
	do(0, "the ones on disk now", "status", geoOpts{})
	do(0, " 0 differ", "check", geoOpts{})
	do(0, "table made", "check", geoOpts{country: filepath.Join(dir, enrich.CountryFileName)})
	edgegeo.DefaultLimits.Countries = 10
	do(1, "would refuse these databases: only 9 countries", "check", geoOpts{country: filepath.Join(dir, enrich.CountryFileName)})
	edgegeo.DefaultLimits.Countries = 3
	put(0)
	do(1, "nothing was compared", "check", geoOpts{country: filepath.Join(dir, enrich.CountryFileName)})
	put(4)
	do(1, "NOT the ones", "status", geoOpts{})
	do(1, "was not made from", "check", geoOpts{})
	do(1, "the last table had 9", "build", geoOpts{})
	do(1, "FAILED", "status", geoOpts{})
	do(0, "wrote", "build", geoOpts{acceptShrink: true})

	// A wrong table, well summed (edgegeo's layout): the last pair's country.
	b, err := os.ReadFile(edgegeo.Path)
	if err != nil {
		t.Fatal(err)
	}
	copy(b[len(b)-8:], "QQ")
	clear(b[40:72])
	sum := sha256.Sum256(b)
	copy(b[40:], sum[:])
	if err := os.WriteFile(edgegeo.Path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	do(1, `table "QQ"`, "check", geoOpts{})
	binary.LittleEndian.PutUint32(b[8:], 1)
	if err := os.WriteFile(edgegeo.Path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	do(1, "NOT USABLE", "status", geoOpts{})
}

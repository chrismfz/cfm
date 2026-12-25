package edgecli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/edgegeo"
	"cfm/internal/edgenative"
	"cfm/internal/enrich"
)

// cfm edge geo [status] | check | build | on | off | default |
// native on|off | alone on|off: the country and ASN table the daemon makes for cfm-edge
// (internal/edgegeo, cfm-edge NATIVE-GEO.md). `on` makes the edge read it, and its answers
// ($cfm_geo_cc, $cfm_asn) decide, with only the daemon behind them where the
// table has none (G5's first step). `alone off` puts the Lua's lookup behind the
// table too (G3); `native off` leaves the table in shadow (G2): cfm_native.lua
// and the daemon compare with their own and count, and nothing decides from it.
// edge_health's native-geo check says what they found.
//
// The drop-in is the state, the operator's "off" included; there is no cfm.conf
// key. On by default since 2026-12-26: `default` (the package deploy and
// install-edge.sh) writes the whole of it, native and alone, where nothing was
// decided: no file at all. A cfm-edge without the table refuses the directive,
// so scripts/cfm-edge-waf-guard.sh moves the drop-in aside before an edge start
// or a deploy on such a binary, and the default puts it back once it can be read.

// geoDropIn is the drop-in cfm-edge.conf includes (a seam for tests).
var geoDropIn = edgenative.GeoDropIn

const geoMarker = "# Written by `cfm edge geo on`"

// geoOffMarker opens what `cfm edge geo off` writes: the operator's decision,
// which the default keeps.
const geoOffMarker = "# Written by `cfm edge geo off`"

// geoOffText holds no directive: any cfm-edge accepts it.
const geoOffText = geoOffMarker + ` (CFM, cfm-edge NATIVE-GEO.md).
# The edge does not read the country and ASN table on this node, by the
# operator's choice: the package deploy (cfm edge geo default) leaves it so.
# On again: cfm edge geo on. This file holds no directive.
`

func geoDropInText(native, alone bool) string {
	if native && alone {
		return geoMarker + ` (CFM, cfm-edge NATIVE-GEO.md), native on, alone on.
# cfm-edge answers the client's country and ASN from the table the cfm daemon
# makes ($cfm_geo_cc, $cfm_asn), and they decide. The Lua's own country lookup
# is not loaded: where the table has no answer the daemon looks it up, and a
# WAF exclude by country does not match. The Lua behind it again: cfm edge geo
# alone off. Off: cfm edge geo off. A cfm-edge without the table refuses the
# directive: the edge's start and the package deploy move this file aside then
# (cfm-edge-waf-guard.sh).
` + edgenative.GeoDirective + " " + edgegeo.Path + ";\n" + edgenative.GeoNativeLine + "\n" + edgenative.GeoAloneLine + "\n"
	}
	if native {
		return geoMarker + ` (CFM, cfm-edge NATIVE-GEO.md), native on.
# cfm-edge answers the client's country and ASN from the table the cfm daemon
# makes ($cfm_geo_cc, $cfm_asn), and they decide: the Lua and the daemon look
# up only where the table has no answer, and a few to compare. Back to
# comparing only: cfm edge geo native off. Off: cfm edge geo off. A cfm-edge
# without the table refuses the directive: the edge's start and the package
# deploy move this file aside then (cfm-edge-waf-guard.sh).
` + edgenative.GeoDirective + " " + edgegeo.Path + ";\n" + edgenative.GeoNativeLine + "\n"
	}
	return geoMarker + ` (CFM, cfm-edge NATIVE-GEO.md).
# cfm-edge answers the client's country and ASN from the table the cfm daemon
# makes ($cfm_geo_cc, $cfm_asn). Shadow: compared with the Lua's and the
# daemon's own, nothing decides from them. Off: cfm edge geo off. A cfm-edge
# without the table refuses the directive: the edge's start and the package
# deploy move this file aside then (cfm-edge-waf-guard.sh).
` + edgenative.GeoDirective + " " + edgegeo.Path + `;
`
}

// geoState is the drop-in's state, whether it has the directive (an operator's
// own file may not), whether it lets the table decide, and whether without the
// Lua's lookup behind it.
type geoState struct {
	dropState
	reads, native, alone bool
	off                  bool // the OFF marker
}

func readGeoEdgeState() geoState {
	b, _ := os.ReadFile(geoDropIn) // an error is readDropState's to say
	reads := edgenative.GeoOn(b)
	native := reads && edgenative.GeoNative(b)
	alone := native && edgenative.GeoAlone(b)
	return geoState{readDropState(geoDropIn, geoDropInText(native, alone), geoMarker, edgenative.GeoSymbol), reads, native, alone,
		!reads && strings.HasPrefix(string(b), geoOffMarker)}
}

func geoEdgeSummary(s geoState) (line string, bad bool) {
	switch {
	case s.file == dropUnreadable:
		return fmt.Sprintf("UNKNOWN (%s: %v)", geoDropIn, s.fileErr), true
	case s.off:
		return "off (cfm edge geo off; the package deploy keeps it off)", false
	case s.file != dropNone && s.engine == engineNo:
		return "BROKEN: " + geoDropIn + " is there but this cfm-edge cannot read the table, so its config test fails: run cfm edge geo off", true
	case s.file == dropNone && s.engine == engineNo:
		return "off (this cfm-edge cannot read the table)", false
	case s.file == dropNone:
		return "off (not decided: the next cfm package deploy, or cfm edge geo on, turns it on)", false
	case !s.reads:
		return "off (" + geoDropIn + " is there without cfm_geo_table: cfm edge geo on replaces it with CFM's)", false
	}
	where := ""
	switch s.file {
	case dropCFMOld:
		where = ", an older text: cfm edge geo on rewrites it"
	case dropOther:
		where = ", the operator's own drop-in: cfm edge geo on replaces it with CFM's"
	}
	if s.engine == engineUnknown {
		return fmt.Sprintf("on (%s%s); whether this cfm-edge can read it is UNKNOWN (%v)", geoDropIn, where, s.engErr), true
	}
	if s.alone {
		return fmt.Sprintf("on, and it DECIDES the country and the ASN ALONE, without the Lua's lookup (%s%s; cfm edge check: native-geo)", geoDropIn, where), false
	}
	if s.native {
		return fmt.Sprintf("on, and it DECIDES the country and the ASN (%s%s; cfm edge check: native-geo says how it compares)", geoDropIn, where), false
	}
	return fmt.Sprintf("on, shadow (%s%s; cfm edge check: native-geo says how it compares)", geoDropIn, where), false
}

// What setGeo is asked for.
const (
	geoWantOn        = "on" // all of it: native and alone
	geoWantOff       = "off"
	geoWantNative    = "native on"
	geoWantNotNative = "native off"
	geoWantAlone     = "alone on"
	geoWantNotAlone  = "alone off"
)

// setGeo writes or removes the drop-in, tests the config and reloads a
// running edge.
func setGeo(d deps, want string) int {
	s := d.geoEdge()
	on := want != geoWantOff
	// `on` is all of it; a step up or down leaves the other steps as they are
	native := want == geoWantOn || want == geoWantNative || s.native && want != geoWantNotNative
	alone := native && (want == geoWantOn || want == geoWantAlone || s.alone && want != geoWantNotAlone)
	cmd := "native"
	if want == geoWantAlone || want == geoWantNotAlone {
		cmd = "alone"
	}
	back := want == geoWantNotNative || want == geoWantNotAlone
	if s.file == dropUnreadable {
		fmt.Fprintf(d.errOut, "edge geo: cannot read %s: %v\n", geoDropIn, s.fileErr)
		return 1
	}
	switch {
	case want == geoWantNative && !s.reads:
		fmt.Fprintln(d.errOut, "edge geo native: the edge does not read the table: cfm edge geo on")
		return 1
	case want == geoWantAlone && !s.native:
		fmt.Fprintln(d.errOut, "edge geo alone: the table does not decide: cfm edge geo on")
		return 1
	case want != geoWantOn && want != geoWantOff && s.file == dropOther && s.reads:
		// CFM's text would lose what the operator set (max=)
		line := edgenative.GeoNativeLine
		if cmd == "alone" {
			line = edgenative.GeoAloneLine
		}
		fmt.Fprintf(d.errOut, "edge geo %s: %s is the operator's own: add or remove `%s` in it by hand and reload the edge, or cfm edge geo on first, which replaces it with CFM's\n", cmd, geoDropIn, line)
		return 1
	case back && !s.reads:
		// also after a removal whose reload failed: the old workers decide on
		return reloadGeo(d, s, "the edge does not read the table")
	}
	// a step back asks for nothing new: the config test is enough
	if on && !back {
		problem := ""
		switch s.engine {
		case engineNo:
			problem = "this cfm-edge cannot read the table: upgrade cfm-edge first"
		case engineUnknown:
			problem = fmt.Sprintf("cannot tell whether cfm-edge can read the table (%v)", s.engErr)
		default:
			problem = s.runningEdge.problem(edgenative.GeoSymbol)
		}
		if problem == "" {
			if t, err := edgegeo.Load(); err != nil {
				problem = fmt.Sprintf("there is no table to read (%v): cfm edge geo build", err)
			} else if alone && t.Country.Kind == edgegeo.KindAbsent {
				problem = "the table has no country database, and the Lua's lookup would not be there either"
			}
		}
		if problem != "" {
			fmt.Fprintf(d.errOut, "edge geo: %s\n", problem)
			return 1
		}
	} else if _, err := os.Stat(filepath.Dir(geoDropIn)); !on && errors.Is(err, fs.ErrNotExist) {
		// decided before cfm-edge is installed: nothing to test or reload
		err := os.MkdirAll(filepath.Dir(geoDropIn), 0o755)
		if err == nil {
			err = createFileExclusive(geoDropIn, []byte(geoOffText), 0o644)
		}
		if err != nil {
			fmt.Fprintf(d.errOut, "edge geo: %v\n", err)
			return 1
		}
		fmt.Fprintln(d.out, "Edge reads the geo table: off, also once cfm-edge is installed ("+geoDropIn+")")
		return 0
	} else if !on && s.off {
		return reloadGeo(d, s, "already off")
	}
	if rc := swapDropIn(d, dropInSwap{
		name: "geo", path: geoDropIn, text: geoDropInText(native, alone), offText: geoOffText, on: on,
		had: s.file != dropNone, active: s.active,
		test: "-T", loadProblem: geoNotIncluded,
	}); rc != 0 {
		return rc
	}
	line, bad := geoEdgeSummary(d.geoEdge())
	fmt.Fprintln(d.out, "Edge reads it: "+line)
	if !s.active {
		fmt.Fprintf(d.out, "(%s is not running: nothing reloaded)\n", bodyUnit)
	}
	if bad {
		return 1
	}
	return 0
}

// setGeoDefault is the package deploy's step (and install-edge.sh's): on where
// nothing was decided, that is no file at all. CFM's text at any step, the OFF
// marker and the operator's own file are decisions and stay. It tests the
// config and never reloads: the caller does. A skipped case is rc 0; rc 1 only
// when it tried and failed.
//
// It leaves the Lua's lookup out, so where that has a database and the table is
// not there yet it makes the table first (what the daemon does within a
// minute); without one it skips, and the next deploy tries again. Where there
// is no country database at all the Lua has no answer either: it turns on, and
// the edge takes the first table by itself.
func setGeoDefault(d deps) int {
	s := d.geoEdge()
	skip := func(why string) int {
		fmt.Fprintf(d.out, "Edge reads the geo table: not turned on (%s)\n", why)
		return 0
	}
	switch {
	case s.file == dropUnreadable:
		fmt.Fprintf(d.errOut, "edge geo default: cannot read %s: %v; left as it is\n", geoDropIn, s.fileErr)
		return 1
	case s.file != dropNone:
		line, _ := geoEdgeSummary(s)
		fmt.Fprintln(d.out, "Edge reads the geo table: "+line+" (decided; the default leaves it)")
		return 0
	case s.engine == engineNo:
		return skip("this cfm-edge cannot read it")
	case s.engine != engineYes:
		return skip(fmt.Sprintf("cannot tell whether cfm-edge can read it: %v", s.engErr))
	}
	if s.active {
		// an old binary still running would refuse the reload that follows
		if p := s.runningEdge.problem(edgenative.GeoSymbol); p != "" {
			return skip(p)
		}
	}
	if !geoTableReady() {
		if p, err := enrich.FindGeoFile(geoDirs(), enrich.CountryFileName); err != nil {
			return skip("the country database: " + err.Error())
		} else if p != "" {
			_, _, err := edgegeo.Update(geoDirs(), edgegeo.DefaultLimits)
			if !geoTableReady() {
				return skip(fmt.Sprintf("there is no table with countries yet, and the Lua's lookup works: %v; the next deploy tries again, or cfm edge geo build, then on", err))
			}
		}
	}
	if err := createFileExclusive(geoDropIn, []byte(geoDropInText(true, true)), 0o644); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return skip(geoDropIn + " appeared meanwhile")
		}
		fmt.Fprintf(d.errOut, "edge geo default: %v\n", err)
		return 1
	}
	// -e: on an edge that never ran, the test's own warnings must not become
	// the newest edge error log (install-edge.sh, edge_test)
	if out, terr := bodyRun(bodyEdgeBin, "-e", "/dev/null", "-t"); terr != nil {
		fmt.Fprintf(d.errOut, "WARNING: edge geo default: %s -t failed with the drop-in: %v\n%s", bodyEdgeBin, terr, out)
		if rerr := os.Remove(geoDropIn); rerr != nil {
			fmt.Fprintf(d.errOut, "WARNING: edge geo default: COULD NOT REMOVE %s: %v; remove it before the next reload\n", geoDropIn, rerr)
		} else {
			fmt.Fprintf(d.errOut, "edge geo default: took %s out again; the table stays off\n", geoDropIn)
		}
		return 1
	}
	fmt.Fprintf(d.out, "Edge reads the geo table: turned on by default (%s; applies at the edge's next reload or start; off: cfm edge geo off)\n", geoDropIn)
	return 0
}

// geoTableReady says that the table there reads and has countries.
func geoTableReady() bool {
	t, err := edgegeo.Load()
	return err == nil && t.Country.Kind != edgegeo.KindAbsent
}

// reloadGeo is `off` with nothing to remove. The reload after an earlier
// removal may have failed, and then the running workers still read the table,
// or decide from it: so a running edge is reloaded all the same.
func reloadGeo(d deps, s geoState, says string) int {
	if s.active {
		if out, err := bodyRun(bodyEdgeBin, "-t"); err != nil {
			fmt.Fprintf(d.errOut, "edge geo: %s -t failed: %v\n%sthe edge was NOT reloaded\n", bodyEdgeBin, err, out)
			return 1
		}
		if out, err := bodyRun("systemctl", "reload", bodyUnit); err != nil {
			fmt.Fprintf(d.errOut, "edge geo: systemctl reload %s FAILED: %v\n%s", bodyUnit, err, out)
			return 1
		}
		says += " (reloaded the edge, in case an earlier reload failed)"
	}
	fmt.Fprintln(d.out, "Edge reads it: "+says)
	return 0
}

// geoNotIncluded: a config that does not include the drop-in (an older one, or
// the operator's own) passes its test and loads nothing. -T names each file
// it read.
func geoNotIncluded(out []byte) string {
	if strings.Contains(string(out), "# configuration file "+geoDropIn+":") {
		return ""
	}
	return "the edge's config does not include " + geoDropIn + ": deploy CFM's edge config (the package's deploy) first"
}

const geoUsage = `Usage: cfm edge geo [status]
       cfm edge geo check [--country FILE] [--asn FILE]
       cfm edge geo build [--accept-shrink]
       cfm edge geo on|off|default
       cfm edge geo native on|off
       cfm edge geo alone on|off
  status    the country and ASN table the daemon makes for cfm-edge: its
            databases, their dates, its size, the last build, and whether
            the edge reads it (changes nothing)
  check     compare the table with the databases, wherever either changes its
            answer: up to a minute or two on half the cores (eight at most),
            changes nothing. With files, a table is made of them in memory and
            compared (any GeoLite2 or IPLocate .mmdb, on any machine), and it
            says whether the daemon would refuse them
  build     make it again now (the daemon looks for new databases every 5
            minutes). --accept-shrink writes a table the daemon refused for
            covering far less than the one before, for older databases, or for
            too many divided /64s
  on        write /etc/cfm-edge/cfm-geo.conf: the edge reads the table and it
            decides the country and the ASN, with only the daemon behind it;
            test the config and RELOAD the running edge. Refused without a
            table, with cfm-edge not running, or with one that cannot read it.
            A failed test puts the old file back
  off       write the OFF marker there (no directive), test the config and
            RELOAD the running edge; the package deploy keeps it off
  default   what the package deploy runs: on, only where nothing was decided
            (no file) and cfm-edge can read the table; test the config, never
            reload (the package reloads the edge after the deploy)
Steps back, and up again; each tests the config and RELOADS the running edge:
  alone off   put the Lua's own country lookup behind the table: asked where
            the table has no answer, and for a few to compare
  alone on    leave it out again: it is not loaded. Where the table has no
            answer only the daemon looks the country up (not with
            [webdetector] ENRICH = 0), and a WAF exclude by country does not
            match
  native off  shadow: the table is read, compared with the Lua's and the
            daemon's and counted; nothing decides from it
  native on   it decides again, with the Lua behind it
What the edge answers, and from which databases: cfm edge check, native-geo
(cfm-edge NATIVE-GEO.md).
`

type geoOpts struct {
	country, asn string
	acceptShrink bool
}

func runGeo(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, geoUsage)
		return 0
	}
	sub := "status"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	if sub == "native" || sub == "alone" {
		if len(args) != 1 || args[0] != "on" && args[0] != "off" {
			fmt.Fprintf(d.errOut, "edge geo %s: on or off\n\n%s", sub, geoUsage)
			return 2
		}
		return d.setGeo(sub + " " + args[0])
	}
	var o geoOpts
	set := flag.NewFlagSet("cfm edge geo "+sub, flag.ContinueOnError)
	set.SetOutput(d.errOut)
	set.Usage = func() { fmt.Fprint(d.errOut, geoUsage) }
	switch sub {
	case "status", "on", "off", "default":
	case "check":
		set.StringVar(&o.country, "country", "", "")
		set.StringVar(&o.asn, "asn", "", "")
	case "build":
		set.BoolVar(&o.acceptShrink, "accept-shrink", false, "")
	default:
		fmt.Fprintf(d.errOut, "edge geo: unknown subcommand %q\n\n%s", sub, geoUsage)
		return 2
	}
	if set.Parse(args) != nil {
		return 2
	}
	if set.NArg() > 0 {
		fmt.Fprintf(d.errOut, "edge geo %s: unexpected argument %q\n", sub, set.Arg(0))
		return 2
	}
	switch sub {
	case "on", "off":
		return d.setGeo(sub)
	case "default":
		return setGeoDefault(d)
	case "status":
		line, bad := geoEdgeSummary(d.geoEdge())
		rc := d.geo(sub, o)
		fmt.Fprintln(d.out, "Edge reads it: "+line)
		if bad {
			return 1
		}
		return rc
	}
	return d.geo(sub, o)
}

func geoCommand(out, errOut io.Writer, sub string, o geoOpts) int {
	switch sub {
	case "check":
		return geoCheck(out, errOut, o)
	case "build":
		return geoBuild(out, errOut, o)
	}
	return geoStatus(out)
}

func geoDB(d edgegeo.DB) string {
	kind := "MaxMind"
	switch d.Kind {
	case edgegeo.KindAbsent:
		return "absent (its field is not reported)"
	case edgegeo.KindIPLocate:
		kind = "IPLocate"
	}
	return fmt.Sprintf("%s, %q of %s", kind, d.Type, time.Unix(int64(d.Build), 0).UTC().Format("2006-01-02"))
}

func geoStatus(out io.Writer) int {
	rc := 0
	st, serr := edgegeo.LoadStatus()
	t, err := edgegeo.Load()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(out, "Geo table:   none (%s; the daemon makes it a minute after its start, where cfm-edge is installed)\n", edgegeo.Path)
		rc = 1
	case err != nil:
		fmt.Fprintf(out, "Geo table:   NOT USABLE: %v\n", err)
		rc = 1
	default:
		n := t.Counts()
		fmt.Fprintf(out, "Geo table:   %s\n", edgegeo.Path)
		fmt.Fprintf(out, "  Country:   %s\n  ASN:       %s\n", geoDB(t.Country), geoDB(t.ASN))
		fmt.Fprintf(out, "  Content:   %d IPv4 ranges, %d IPv6 ranges, %d countries, %d ASNs\n", n.IPv4, n.IPv6, n.Countries, n.ASNs)
		if src, err := geoSources(geoOpts{}); err != nil {
			fmt.Fprintf(out, "  Databases: UNKNOWN: %v\n", err)
			rc = 1
		} else {
			if t.MadeFrom(src) {
				fmt.Fprintln(out, "  Databases: the ones on disk now")
			} else {
				fmt.Fprintln(out, "  Databases: NOT the ones on disk now, or an older cfm made the table (the daemon looks every 5 minutes)")
				rc = 1
			}
			src.Close()
		}
	}
	switch {
	case errors.Is(serr, fs.ErrNotExist):
	case serr != nil:
		fmt.Fprintf(out, "  Last build: UNKNOWN: %v\n", serr)
		rc = 1
	case st.Error != "":
		fmt.Fprintf(out, "  Last build: FAILED %s: %s\n", st.At.Format(time.RFC3339), st.Error)
		rc = 1
	default:
		fmt.Fprintf(out, "  Last build: %s, %.2f s (%.2f s CPU), %d bytes", st.At.Format(time.RFC3339), st.Seconds, st.CPU, st.Bytes)
		if st.Divided64 > 0 {
			fmt.Fprintf(out, ", %d /64s with one answer for several", st.Divided64)
		}
		if st.Odd > 0 {
			fmt.Fprintf(out, ", %d records that are no country or ASN left out", st.Odd)
		}
		fmt.Fprintln(out)
	}
	return rc
}

// geoDirs is where the daemon's databases are (a seam for tests).
var geoDirs = enrich.DefaultDirs

// geoSources opens the databases named, or the ones the daemon reads.
func geoSources(o geoOpts) (*edgegeo.Sources, error) {
	if o.country == "" && o.asn == "" {
		var err error
		if o.country, err = enrich.FindGeoFile(geoDirs(), enrich.CountryFileName); err != nil {
			return nil, err
		}
		if o.asn, err = enrich.FindGeoFile(geoDirs(), enrich.ASNFileName); err != nil {
			return nil, err
		}
	}
	return edgegeo.OpenSources(o.country, o.asn)
}

func geoCheck(out, errOut io.Writer, o geoOpts) int {
	src, err := geoSources(o)
	if err != nil {
		fmt.Fprintf(errOut, "edge geo check: %v\n", err)
		return 1
	}
	defer src.Close()
	var t *edgegeo.Table
	if o.country == "" && o.asn == "" {
		if t, err = edgegeo.Load(); err == nil && !t.MadeFrom(src) {
			err = errors.New("the table was not made from the databases on disk, or by an older cfm: cfm edge geo build")
		}
	} else {
		t0 := time.Now()
		var size int
		if t, size, err = edgegeo.InMemory(src); err == nil {
			n := t.Counts()
			fmt.Fprintf(out, "table made in %.2f s: %d bytes, %d IPv4 ranges, %d IPv6 ranges, %d countries, %d ASNs, %d divided /64s\n",
				time.Since(t0).Seconds(), size, n.IPv4, n.IPv6, n.Countries, n.ASNs, t.Divided64)
		}
	}
	if err != nil {
		fmt.Fprintf(errOut, "edge geo check: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "country: %s\nASN:     %s\n", geoDB(t.Country), geoDB(t.ASN))
	for _, p := range t.Prefixes {
		what := "both"
		switch p.Fields {
		case edgegeo.FieldCountry:
			what = "country only"
		case edgegeo.FieldASN:
			what = "ASN only"
		}
		fmt.Fprintf(out, "IPv4 at: %s (%s)\n", p.P, what)
	}
	t0 := time.Now()
	r, err := edgegeo.Check(t, src)
	if err != nil {
		fmt.Fprintf(errOut, "edge geo check: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "compared %d IPv4 and %d IPv6 addresses of %d networks in %.0f s: %d differ\n",
		r.IPv4, r.IPv6, r.Networks, time.Since(t0).Seconds(), r.Wrong)
	if r.Below64 > 0 {
		fmt.Fprintf(out, "%d more are inside a /64 the database divides: the table answers for its largest part\n", r.Below64)
	}
	for _, m := range r.First {
		fmt.Fprintf(out, "  %s\n", m)
	}
	if r.Networks == 0 {
		fmt.Fprintln(errOut, "edge geo check: the databases have no network: nothing was compared")
		return 1
	}
	rc := 0
	if o.country != "" || o.asn != "" {
		// the comparison can be right about databases the daemon would not take
		if err := t.Refused(); err != nil {
			fmt.Fprintf(errOut, "edge geo check: the daemon would refuse these databases: %v\n", err)
			rc = 1
		}
	}
	if r.Wrong > 0 {
		rc = 1
	}
	return rc
}

func geoBuild(out, errOut io.Writer, o geoOpts) int {
	lim := edgegeo.DefaultLimits
	lim.AcceptShrink, lim.Rebuild = o.acceptShrink, true
	_, st, err := edgegeo.Update(geoDirs(), lim)
	if err != nil {
		fmt.Fprintf(errOut, "edge geo build: %v\n", err)
		return 1
	}
	fmt.Fprintf(out, "wrote %s: %d bytes in %.2f s (%.2f s CPU)\n", edgegeo.Path, st.Bytes, st.Seconds, st.CPU)
	return 0
}

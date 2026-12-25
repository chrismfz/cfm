package edgecli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/edgegeo"
	"cfm/internal/edgenative"
	"cfm/internal/enrich"
)

// cfm edge geo [status] | check | build | on | off | native on|off |
// alone on|off: the country and ASN table the daemon makes for cfm-edge
// (internal/edgegeo, cfm-edge NATIVE-GEO.md). `on` makes the edge read it, in shadow (phase G2):
// $cfm_geo_cc and $cfm_asn answer, cfm_native.lua and the daemon compare them
// with their own and count, and nothing decides from them. `native on` (G3)
// lets them decide, with the Lua and the daemon behind them where the table
// has no answer. `alone on` (the first step of G5) leaves the Lua's lookup out:
// only the daemon is behind the table. edge_health's native-geo check says
// what they found.
//
// The drop-in is the state; there is no cfm.conf key. Off by default: a canary
// first. A cfm-edge without the table refuses the directive, so
// scripts/cfm-edge-waf-guard.sh moves the drop-in aside before an edge start
// or a deploy on such a binary.

// geoDropIn is the drop-in cfm-edge.conf includes (a seam for tests).
var geoDropIn = edgenative.GeoDropIn

const geoMarker = "# Written by `cfm edge geo on`"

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
}

func readGeoEdgeState() geoState {
	b, _ := os.ReadFile(geoDropIn) // an error is readDropState's to say
	reads := edgenative.GeoOn(b)
	native := reads && edgenative.GeoNative(b)
	alone := native && edgenative.GeoAlone(b)
	return geoState{readDropState(geoDropIn, geoDropInText(native, alone), geoMarker, edgenative.GeoSymbol), reads, native, alone}
}

func geoEdgeSummary(s geoState) (line string, bad bool) {
	switch {
	case s.file == dropUnreadable:
		return fmt.Sprintf("UNKNOWN (%s: %v)", geoDropIn, s.fileErr), true
	case s.file != dropNone && s.engine == engineNo:
		return "BROKEN: " + geoDropIn + " is there but this cfm-edge cannot read the table, so its config test fails: run cfm edge geo off", true
	case s.file == dropNone && s.engine == engineNo:
		return "off (this cfm-edge cannot read the table)", false
	case s.file == dropNone:
		return "off (cfm edge geo on: shadow, compared and counted)", false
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
	geoWantOn        = "on" // shadow, or as it is where the table decides already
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
	// a step up or down leaves the other steps as they are
	native := want == geoWantNative || s.native && want != geoWantNotNative
	alone := native && (want == geoWantAlone || s.alone && want != geoWantNotAlone)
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
		fmt.Fprintln(d.errOut, "edge geo native: the edge does not read the table yet: cfm edge geo on, then compare for a while (cfm edge check, native-geo)")
		return 1
	case want == geoWantAlone && !s.native:
		fmt.Fprintln(d.errOut, "edge geo alone: the table does not decide yet: cfm edge geo native on, then compare for a while (cfm edge check, native-geo)")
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
	} else if !on && s.file == dropNone {
		return reloadGeo(d, s, "already off")
	}
	if rc := swapDropIn(d, dropInSwap{
		name: "geo", path: geoDropIn, text: geoDropInText(native, alone), on: on,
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
       cfm edge geo on|off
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
  on        write /etc/cfm-edge/cfm-geo.conf (cfm_geo_table with this table),
            test the config and RELOAD the running edge; refused without a
            table, with cfm-edge not running, or with one that cannot read it.
            A failed test puts the old file back
  off       remove it, test the config and RELOAD the running edge
  native on   let the edge's answers decide, once it reads the table (on): the
            Lua and the daemon look up only where the table has no answer, and
            a few to compare. RELOADS the running edge
  native off  back to comparing only; the table stays read
  alone on    leave the Lua's own country lookup out, once the table decides
            (native on): it is not loaded and no longer compared with. Where
            the table has no answer only the daemon looks the country up (not
            with [webdetector] ENRICH = 0), and a WAF exclude by country does
            not match. RELOADS the running edge
  alone off   put the Lua behind the table again (native off does too)
On, the edge's answers are compared with the Lua's and the daemon's and
counted (cfm edge check, native-geo). Nothing decides from them without
native on (cfm-edge NATIVE-GEO.md, phases G2, G3 and G5).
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
	case "status", "on", "off":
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

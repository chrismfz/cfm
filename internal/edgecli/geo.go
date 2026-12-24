package edgecli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/edgegeo"
	"cfm/internal/enrich"
)

// cfm edge geo [status] | check | build: the country and ASN table the daemon
// makes for cfm-edge (internal/edgegeo, cfm-edge NATIVE-GEO.md, phase G1).
// Nothing at the edge reads it yet.

const geoUsage = `Usage: cfm edge geo [status]
       cfm edge geo check [--country FILE] [--asn FILE]
       cfm edge geo build [--accept-shrink]
  status    the country and ASN table the daemon makes for cfm-edge: its
            databases, their dates, its size, the last build (changes nothing)
  check     compare the table with the databases, wherever either changes its
            answer: up to a minute or two on half the cores (eight at most),
            changes nothing. With files, a table is made of them in memory and
            compared (any GeoLite2 or IPLocate .mmdb, on any machine), and it
            says whether the daemon would refuse them
  build     make it again now (the daemon looks for new databases every 5
            minutes). --accept-shrink writes a table the daemon refused for
            covering far less than the one before, for older databases, or for
            too many divided /64s
Nothing at the edge reads the table yet (cfm-edge NATIVE-GEO.md, phase G1).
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
	var o geoOpts
	set := flag.NewFlagSet("cfm edge geo "+sub, flag.ContinueOnError)
	set.SetOutput(d.errOut)
	set.Usage = func() { fmt.Fprint(d.errOut, geoUsage) }
	switch sub {
	case "status":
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

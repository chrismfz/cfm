package visitors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"
	"unicode"

	"cfm/internal/clihelp"
)

const maxLast = 14 * 24 * time.Hour // what logrotate keeps at most

const usage = `usage: cfm visitors <by>[,<by>[,<by>]] [name=value ...] [--last 1h] [--top 25] [--sort farm] [--json]

Groups the visitors of this node by what they have in common, people and farm
side by side. Reads /var/log/cfm/cfm.clients.log (and its rotated files); it
changes nothing.

  cfm visitors ja4                               # TLS fingerprints, most farm clients first
  cfm visitors asn host=www.example.gr --last 6h # one site's networks
  cfm visitors canvas,gpu cc=CN --last 1d
  cfm visitors host label=farm --sort clients    # where the farm goes
  cfm visitors ip asn=45102 --sort repeat --top 50

Group or filter by (* = read by the challenge page: only visits whose challenge
ended in a click request, a refusal or a solve have it):
`

const usageColumns = `
Columns, in distinct clients (an IPv6 client is its /64; one with several
visits can be in more than one):
  people    solved with real input, or came with the site's cookies (an upper
            bound: both are the client's word)
  farm      refused by the challenge, or known to a challenge group
  both      of people and farm, the ones in both
  no_input  solved without any input
  unsolved  challenged and did not solve
  free      met no challenge: nothing is known of them
  bots      say so in their UA, or are on the bypass list
  repeat    2 or more unsolved challenges in the 3 days before a visit, none
            solved then or in the visits read; not the bots

A visit is written when it has been idle 5 minutes, or 30 minutes after it
began: leave the last 30 minutes out of a close comparison.
`

// RunCLI is `cfm visitors`.
func RunCLI(args []string, stdout io.Writer) error {
	if len(args) == 0 || clihelp.Sub(args) {
		fmt.Fprint(stdout, usage, DimHelp(), usageColumns, "\n--sort: ", strings.Join(SortNames(), ", "), "\n")
		return nil
	}
	q, last, asJSON, err := parseArgs(args)
	if err != nil {
		return err
	}
	q.Since = time.Now().Add(-last)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	s, err := Run(ctx, q)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}
	Print(stdout, s)
	return nil
}

func parseArgs(args []string) (q Query, last time.Duration, asJSON bool, err error) {
	last = time.Hour
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			switch {
			case strings.Contains(a, "="):
				f, err := ParseFilter(a)
				if err != nil {
					return q, 0, false, err
				}
				q.Where = append(q.Where, f)
			case len(q.By) == 0:
				q.By = SplitBy(a)
			default:
				return q, 0, false, fmt.Errorf("unexpected argument %q (several dimensions go together: %s,%s)", a, strings.Join(q.By, ","), a)
			}
			continue
		}
		name, val, has := strings.Cut(a, "=")
		if name == "--json" && !has {
			asJSON = true
			continue
		}
		switch name {
		case "--last", "--top", "--sort":
		default:
			return q, 0, false, fmt.Errorf("unknown flag %q (try: cfm visitors help)", a)
		}
		if !has {
			if i++; i >= len(args) {
				return q, 0, false, fmt.Errorf("%s needs a value", name)
			}
			val = args[i]
		}
		switch name {
		case "--last":
			if last, err = parseLast(val); err != nil {
				return q, 0, false, err
			}
		case "--top":
			if q.Top, err = strconv.Atoi(val); err != nil || q.Top < 1 || q.Top > MaxTop {
				return q, 0, false, fmt.Errorf("--top %s: want 1 to %d", val, MaxTop)
			}
		case "--sort":
			q.SortBy = strings.ToLower(val)
		}
	}
	return q, last, asJSON, nil
}

// SplitBy reads "ja4,asn".
func SplitBy(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseLast(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days int
		days, err = strconv.Atoi(n)
		d = time.Duration(min(days, 1000)) * 24 * time.Hour
	}
	if err != nil || d < time.Minute || d > maxLast {
		return 0, fmt.Errorf("--last %s: want 1m to 14d, e.g. 90m, 6h, 2d", s)
	}
	return d, nil
}

// Print writes the table.
func Print(w io.Writer, s Summary) {
	if s.Total.Visits == 0 {
		fmt.Fprintln(w, "No visits in the window (with these filters).")
		printMissed(w, s)
		return
	}
	t := s.Total
	fmt.Fprintf(w, "%s to %s: %d visits, %d clients, %d vhosts. By %s: %d groups, top %d by %s.\n",
		s.FirstTS, s.LastTS, t.Visits, t.Clients, t.Hosts, strings.Join(s.By, " + "), s.Groups, len(s.Top), s.SortBy)
	if s.NoValue > 0 {
		fmt.Fprintf(w, "%d visits did not report %s: they are only in the total.\n", s.NoValue, strings.Join(s.By, " + "))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%8s %8s %8s %6s %8s %8s %8s %7s %7s %8s %6s %5s  %s\n",
		"clients", "people", "farm", "both", "no_input", "unsolved", "free", "bots", "repeat", "pages", "hosts", "asns", strings.Join(s.By, " + "))
	row := func(g Group, name string) {
		fmt.Fprintf(w, "%8d %8d %8d %6d %8d %8d %8d %7d %7d %8d %6d %5d  %s\n",
			g.Clients, g.People, g.Farm, g.Both, g.NoInput, g.Unsolved, g.Free, g.Bots, g.Repeat, g.Pages, g.Hosts, g.ASNs, name)
	}
	for _, g := range s.Top {
		var parts []string
		for _, d := range s.By {
			v := clean(g.Key[d])
			if d == "asn" && g.ASNName != "" {
				v += " " + clean(g.ASNName)
			}
			parts = append(parts, v)
		}
		row(g, strings.Join(parts, " | "))
	}
	row(t, "(total)")
	fmt.Fprintf(w, "\nChallenge outcomes in the total: %d click requests, %d refusals, %d solves (%d with real input, %d after the click).\n",
		t.Asks, t.Rejects, t.Solves, t.SolvesIn, t.Clicks)
	printMissed(w, s)
}

func printMissed(w io.Writer, s Summary) {
	m := s.Missed
	for _, x := range []struct {
		n    int64
		text string
	}{
		{m.LinesSuppressed, "visits not written (the ledger's line limit), whole node"},
		{m.RequestsCapped, "requests of visitors over the ledger's caps, whole node"},
		{m.OutcomesNoVisit, "challenge outcomes with no open visit, whole node"},
		{m.RepDropped, "visits missing from the counts behind repeat, whole node"},
		{m.RepRefused, "requests missing from the counts behind repeat, whole node"},
		{m.LinesUndecoded, "lines that could not be read, whole node"},
		{m.VisitsOverGroups, "visits of groups past this view's limit: they are only in the total"},
		{m.VisitsOverMembers, "visits past this view's limit of distinct counts: the client, hosts and asns columns are low"},
	} {
		if x.n > 0 {
			fmt.Fprintf(w, "Left out: %d %s.\n", x.n, x.text)
		}
	}
	switch {
	case s.RepSince != "":
		fmt.Fprintf(w, "repeat counts without a break since %s (complete after 3 days).\n", s.RepSince)
	case s.Total.Repeat > 0:
		fmt.Fprintln(w, "How far back repeat counts is not in this window (it is written once an hour).")
	}
}

// clean makes a client's own text safe for a terminal, and short.
func clean(s string) string {
	out := []rune(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s))
	if len(out) > 90 {
		return string(out[:89]) + "…"
	}
	return string(out)
}

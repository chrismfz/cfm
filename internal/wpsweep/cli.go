package wpsweep

// cli.go — `cfm wp`, from the daemon's /api/v1/system/wp-sweep.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/clihttp"
	"cfm/internal/persistaudit"
)

// Response is GET /api/v1/system/wp-sweep.
type Response struct {
	SchemaVersion string     `json:"schema_version"`
	GeneratedAt   time.Time  `json:"generated_at"`
	Enabled       bool       `json:"enabled"`
	Hour          int        `json:"hour"`
	Running       bool       `json:"running"`
	RunningSince  *time.Time `json:"running_since"`
	Done          int        `json:"accounts_done"`
	Total         int        `json:"accounts_total"`
	LastError     string     `json:"last_error,omitempty"`
	// SweptAt is null before the first sweep has finished.
	SweptAt    *time.Time        `json:"swept_at"`
	BaselineAt *time.Time        `json:"baseline_at"`
	TookSec    int               `json:"took_sec"`
	Partial    map[string]string `json:"partial"`
	CodeError  string            `json:"code_error,omitempty"`
	Summary    Summary           `json:"summary"`
	Findings   []Finding         `json:"findings"`
	// Sites: with account= or sites=1.
	Sites []Install `json:"sites,omitempty"`
	// Plugins: with plugins=1, every plugin on the node.
	Plugins []PluginCount `json:"plugins,omitempty"`
	// PluginSites: with plugin=.
	PluginSites []PluginRow `json:"plugin_sites,omitempty"`
	// RowsTotal is how many rows the list had before limit=.
	RowsTotal int `json:"rows_total"`
}

// Summary counts what the sweep holds. SitesAdminsUnread and
// SitesPluginsUnread are the sites whose list the last sweep did not read:
// what is shown for them is older, or nothing. Unknown, not clean.
type Summary struct {
	Accounts           int `json:"accounts"`
	Sites              int `json:"sites"`
	Admins             int `json:"admins"`
	Plugins            int `json:"plugins"`
	SitesAdminsUnread  int `json:"sites_admins_unread"`
	SitesPluginsUnread int `json:"sites_plugins_unread"`
	Critical           int `json:"findings_critical"`
	Warning            int `json:"findings_warning"`
}

// PluginCount is one plugin across the node.
type PluginCount struct {
	Slug     string         `json:"slug"`
	Sites    int            `json:"sites"`
	Active   int            `json:"active"`
	Versions map[string]int `json:"versions"`
}

const cliUsage = `cfm wp — the nightly WordPress sweep (docs/wp-sweep.md)

  cfm wp                          last sweep and its open findings
  cfm wp plugins                  every plugin on the node, with how many sites
  cfm wp plugin <slug>            the sites that hold a plugin, and their version
  cfm wp plugin <slug> --below V  only versions below V (an unreadable version is listed too)
  cfm wp sites                    every site (--account <user>: one account's, with its administrators)
  cfm wp sweep                    start a sweep now

Options:
  --account <user>                one account only
  --json                          the API's JSON

It reports only. Off unless WP_SWEEP = 1 in cfm.conf.
`

// RunCLI runs `cfm wp`.
func RunCLI(baseURL string, args []string) error {
	if clihelp.Any(args) {
		fmt.Print(cliUsage)
		return nil
	}
	baseURL = strings.TrimRight(baseURL, "/")
	view, slug, below, acct, raw := "", "", "", "", false
	for i := 0; i < len(args); i++ {
		next := func() (string, error) {
			if i+1 >= len(args) || args[i+1] == "" {
				return "", fmt.Errorf("wp: %s needs a value", args[i])
			}
			i++
			return args[i], nil
		}
		var err error
		switch a := args[i]; {
		case a == "--json":
			raw = true
		case a == "--account":
			acct, err = next()
		case a == "--below":
			below, err = next()
		case view == "" && (a == "plugins" || a == "sites" || a == "sweep"):
			view = a
		case view == "" && a == "plugin":
			view = a
			slug, err = next()
		default:
			err = fmt.Errorf("wp: unknown argument %q (see `cfm wp help`)", a)
		}
		if err != nil {
			return err
		}
	}
	if below != "" && view != "plugin" {
		return fmt.Errorf("wp: --below goes with `cfm wp plugin <slug>`")
	}
	if acct != "" && (view == "plugins" || view == "plugin" || view == "sweep") {
		return fmt.Errorf("wp: --account goes with `cfm wp` and `cfm wp sites`")
	}
	if view == "sweep" {
		if err := call(http.MethodPost, baseURL+"/api/v1/system/wp-sweep/run", nil, nil); err != nil {
			return err
		}
		fmt.Println("sweep started; `cfm wp` shows how far it is")
		return nil
	}
	q := url.Values{}
	switch view {
	case "plugins":
		q.Set("plugins", "1")
	case "plugin":
		q.Set("plugin", slug)
		if below != "" {
			q.Set("below", below)
		}
	case "sites":
		q.Set("sites", "1")
	}
	if acct != "" {
		q.Set("account", acct)
	}
	q.Set("limit", "0")
	var r Response
	var body []byte
	if err := call(http.MethodGet, baseURL+"/api/v1/system/wp-sweep?"+q.Encode(), &r, &body); err != nil {
		return err
	}
	if raw {
		_, err := os.Stdout.Write(append(body, '\n'))
		return err
	}
	if !r.Enabled {
		fmt.Println("The WordPress sweep is off on this node (WP_SWEEP = 0 in cfm.conf).")
		return nil
	}
	if r.Running {
		fmt.Printf("A sweep is running: %d of %d accounts read.\n", r.Done, r.Total)
	}
	if r.LastError != "" {
		fmt.Printf("The last sweep did not finish: %s\n", persistaudit.Printable(r.LastError))
	}
	if r.SweptAt == nil {
		fmt.Printf("No sweep has finished yet: the next starts after %02d:00, or `cfm wp sweep` starts one.\n", r.Hour)
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	defer tw.Flush()
	p := persistaudit.Printable
	switch view {
	case "plugins":
		fmt.Fprintln(tw, "PLUGIN\tSITES\tACTIVE\tVERSIONS")
		for _, pc := range r.Plugins {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\n", p(pc.Slug), pc.Sites, pc.Active, len(pc.Versions))
		}
	case "plugin":
		if n := r.Summary.SitesPluginsUnread; n > 0 {
			fmt.Printf("The plugins of %d of %d sites were not read by the last sweep: they may hold it too.\n", n, r.Summary.Sites)
		}
		if len(r.Partial) > 0 {
			fmt.Printf("%d account(s) were not read whole (`cfm wp` names them): a site there may be missing.\n", len(r.Partial))
		}
		if len(r.PluginSites) == 0 {
			fmt.Fprintln(tw, "No site found.")
			break
		}
		fmt.Fprintln(tw, "VERSION\tACTIVE\tACCOUNT\tSITE\tPATH")
		for _, s := range r.PluginSites {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", orUnknown(p(s.Version)), activeWord(s.Active), p(s.Account), p(s.SiteURL), p(s.Path))
		}
	case "sites":
		fmt.Fprintln(tw, "ACCOUNT\tWORDPRESS\tPLUGINS\tADMINS\tSITE\tPATH")
		for _, in := range r.Sites {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p(in.Account), orUnknown(p(in.WPVersion)), count(in.PluginsAt, len(in.Plugins)),
				count(in.AdminsAt, len(in.Admins)), p(in.SiteURL), p(in.Path))
			if acct != "" {
				for _, a := range in.Admins {
					fmt.Fprintf(tw, "\t  admin %s (id %d, registered %s) %v\n", p(a.Login), a.ID, p(a.Registered), a.Flags)
				}
			}
		}
	default:
		s := r.Summary
		fmt.Fprintf(tw, "Swept %s (%ds): %d accounts, %d sites, %d administrators, %d plugins\n",
			r.SweptAt.Local().Format("2006-01-02 15:04"), r.TookSec, s.Accounts, s.Sites, s.Admins, s.Plugins)
		if s.SitesAdminsUnread+s.SitesPluginsUnread > 0 {
			fmt.Fprintf(tw, "Not read by the last sweep: the administrators of %d sites, the plugins of %d (why: db_error in `cfm wp sites --json`)\n", s.SitesAdminsUnread, s.SitesPluginsUnread)
		}
		if r.CodeError != "" {
			fmt.Fprintf(tw, "Triggers, events and routines not all read: %s\n", p(r.CodeError))
		}
		for u, why := range r.Partial {
			fmt.Fprintf(tw, "Account %s not read whole: %s\n", p(u), p(why))
		}
		if len(r.Findings) == 0 {
			fmt.Fprintln(tw, "No open findings.")
			break
		}
		fmt.Fprintln(tw, "\nSEVERITY\tACCOUNT\tSINCE\tFINDING")
		for _, f := range r.Findings {
			since := f.FirstSeen.Local().Format("2006-01-02")
			if f.Baseline {
				since = "before " + since
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", f.Severity, p(f.Account), since, p(f.Text))
		}
	}
	return nil
}

func call(method, u string, out any, body *[]byte) error {
	var resp *http.Response
	var err error
	if method == http.MethodPost {
		resp, err = clihttp.Post(u, "application/json", strings.NewReader("{}"))
	} else {
		resp, err = clihttp.Get(u)
	}
	if err != nil {
		return fmt.Errorf("wp: cannot reach %s: %w\n(is cfm daemon running?)", u, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("wp: read: %w", err)
	}
	var e struct {
		Error string `json:"error"`
	}
	jerr := json.Unmarshal(raw, &e)
	switch {
	case jerr == nil && e.Error != "":
		return fmt.Errorf("wp: %s", e.Error)
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return fmt.Errorf("wp: HTTP %d", resp.StatusCode)
	case jerr != nil:
		return fmt.Errorf("wp: decode: %w", jerr)
	}
	if body != nil {
		*body = raw
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func orUnknown(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

func activeWord(a *bool) string {
	switch {
	case a == nil:
		return "?"
	case *a:
		return "yes"
	}
	return "no"
}

func count(at time.Time, n int) string {
	if at.IsZero() {
		return "?"
	}
	return fmt.Sprint(n)
}

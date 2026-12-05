package persistaudit

// cli.go — `cfm audit`: the persistence audit from the daemon's
// /api/v1/audit/persistence (handleAuditPersistence).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/clihttp"
)

// cliResponse is the part of the endpoint's answer the CLI prints.
type cliResponse struct {
	Enabled             bool       `json:"enabled"`
	IntervalSeconds     int        `json:"interval_seconds"`
	BaselineAt          *time.Time `json:"baseline_at"`
	ScannedAt           *time.Time `json:"scanned_at"`
	LastError           string     `json:"last_error"`
	AuthorizedKeysFiles []string   `json:"authorized_keys_files"`
	AuthorizedKeysFrom  string     `json:"authorized_keys_from"`
	Summary             struct {
		KeyFiles    int `json:"key_files"`
		Keys        int `json:"keys"`
		FlaggedKeys int `json:"flagged_keys"`
		CronFiles   int `json:"cron_files"`
		CronEntries int `json:"cron_entries"`
		FlaggedCron int `json:"flagged_cron_entries"`
		Changes     int `json:"changes"`
	} `json:"summary"`
	SSHFiles   []KeyFile  `json:"ssh_files"`
	CronFiles  []CronFile `json:"cron_files"`
	Changes    []Change   `json:"changes"`
	UnreadDirs []string   `json:"unread_dirs"`
	Errors     []string   `json:"errors"`
	Error      string     `json:"error"`
}

const cliUsage = `cfm audit — persistence audit: SSH keys and crontabs (docs/persistence-audit.md)

  cfm audit                     summary and the newest 20 changes
  cfm audit changes [N]         the newest N changes (default 50)
  cfm audit keys                every authorized_keys file and its keys
  cfm audit cron                every crontab and its lines

Options:
  --account <user>              one account only
  --flagged                     keys / cron lines with a flag only
  --json                        the API's JSON
`

// RunCLI runs `cfm audit`.
func RunCLI(baseURL string, args []string) error {
	if clihelp.Sub(args) {
		fmt.Print(cliUsage)
		return nil
	}
	view, n, acct, flagged, rawJSON := "summary", 20, "", false, false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "keys", "cron", "changes":
			view = a
			if a == "changes" {
				n = 50
				if i+1 < len(args) {
					if v, err := strconv.Atoi(args[i+1]); err == nil {
						if v <= 0 {
							return fmt.Errorf("audit: changes needs a positive number, got %q", args[i+1])
						}
						n = v
						i++
					}
				}
			}
		case "--account":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return fmt.Errorf("audit: --account needs a user name")
			}
			acct = args[i+1]
			i++
		case "--flagged":
			flagged = true
		case "--json":
			rawJSON = true
		default:
			if clihelp.IsHelpArg(a) { // after a value-less flag: Sub reads it as that flag's value
				fmt.Print(cliUsage)
				return nil
			}
			return fmt.Errorf("audit: unknown argument %q (see `cfm audit help`)", a)
		}
	}

	q := url.Values{}
	q.Set("changes", strconv.Itoa(n))
	if view == "keys" || view == "cron" {
		q.Set("changes", "0")
	}
	if acct != "" {
		q.Set("account", acct)
	}
	u := strings.TrimRight(baseURL, "/") + "/api/v1/audit/persistence?" + q.Encode()
	resp, err := clihttp.Get(u)
	if err != nil {
		return fmt.Errorf("audit: cannot reach %s: %w\n(is cfm daemon running?)", u, err)
	}
	defer resp.Body.Close()
	if rawJSON {
		var raw json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
			return fmt.Errorf("audit: decode: %w", err)
		}
		b, _ := json.MarshalIndent(raw, "", "  ")
		fmt.Println(string(b))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("audit: HTTP %d", resp.StatusCode)
		}
		return nil
	}
	var r cliResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return fmt.Errorf("audit: decode (HTTP %d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := r.Error
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("audit: %s", msg)
	}
	if !r.Enabled {
		fmt.Println("[audit] the persistence audit is off (PERSIST_AUDIT = 0 in cfm.conf)")
		return nil
	}
	if r.ScannedAt == nil {
		if r.LastError != "" {
			fmt.Println("[audit] no scan has succeeded yet: " + printable(r.LastError))
		} else {
			fmt.Println("[audit] the first scan has not finished yet")
		}
		return nil
	}
	switch view {
	case "keys":
		return printKeys(r, flagged)
	case "cron":
		return printCron(r, flagged)
	case "changes":
		return printChanges(r.Changes)
	}
	printSummary(r)
	if len(r.Changes) > 0 {
		fmt.Println()
		return printChanges(r.Changes)
	}
	return nil
}

func ts(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func printSummary(r cliResponse) {
	s := r.Summary
	base := "unknown"
	if r.BaselineAt != nil {
		base = ts(*r.BaselineAt)
	}
	fmt.Printf("[audit] scanned %s (every %ds); baseline %s\n", ts(*r.ScannedAt), r.IntervalSeconds, base)
	fmt.Printf("  ssh:  %d authorized_keys file(s), %d key(s), %d flagged   (AuthorizedKeysFile %s, from %s)\n",
		s.KeyFiles, s.Keys, s.FlaggedKeys, strings.Join(r.AuthorizedKeysFiles, " "), r.AuthorizedKeysFrom)
	fmt.Printf("  cron: %d crontab(s), %d line(s), %d flagged\n", s.CronFiles, s.CronEntries, s.FlaggedCron)
	fmt.Printf("  changes since the baseline: %d\n", s.Changes)
	if r.LastError != "" {
		fmt.Println("  last scan FAILED: " + printable(r.LastError))
	}
	for _, d := range r.UnreadDirs {
		fmt.Println("  not listed (last-known content kept): " + printable(d))
	}
	for _, e := range r.Errors {
		fmt.Println("  note: " + printable(e))
	}
}

func printChanges(ch []Change) error {
	if len(ch) == 0 {
		fmt.Println("  (no change)")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SEEN\tACTION\tSUBJECT\tACCOUNT\tWHAT\tFLAGS")
	for _, c := range ch {
		what := c.Line
		if c.Subject == SubjectSSHKey {
			what = strings.TrimSpace(c.KeyType + " " + c.Fingerprint + " " + c.Comment)
		}
		if c.Subject == SubjectSSHFile || c.Subject == SubjectCronFile {
			what = c.Path
		}
		if c.Detail != "" {
			what += " (" + c.Detail + ")"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", ts(c.At), c.Action, c.Subject, printable(c.Account), printable(what), strings.Join(c.Flags, ","))
	}
	return w.Flush()
}

func printKeys(r cliResponse, flagged bool) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ACCOUNT\tTYPE\tFINGERPRINT\tCOMMENT\tFLAGS\tPATH")
	for _, f := range r.SSHFiles {
		switch {
		case f.Error != "":
			fmt.Fprintf(w, "%s\t-\t-\t-\tunreadable: %s\t%s\n", printable(f.Account), printable(f.Error), printable(f.Path))
			continue
		case f.Unread:
			fmt.Fprintf(w, "%s\t-\t-\t-\t%s\t%s (%s)\n", printable(f.Account), strings.Join(f.Flags, ","), printable(f.Path), printable(f.Symlink))
			continue
		}
		for _, k := range f.Keys {
			fl := append(append([]string{}, k.Flags...), f.Flags...)
			if flagged && len(fl) == 0 {
				continue
			}
			if k.SharedAccounts > 0 {
				fl = append(fl, fmt.Sprintf("%d_accounts", k.SharedAccounts))
			}
			acct := f.Account
			if len(f.AlsoAccounts) > 0 {
				acct += "+" + strings.Join(f.AlsoAccounts, "+")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", printable(acct), printable(dash(k.Type)), printable(k.Fingerprint), printable(dash(k.Comment)), strings.Join(fl, ","), printable(f.Path))
		}
	}
	return w.Flush()
}

func printCron(r cliResponse, flagged bool) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ACCOUNT\tFLAGS\tLINE\tPATH")
	for _, f := range r.CronFiles {
		if f.Error != "" || f.Unread {
			fmt.Fprintf(w, "%s\t%s\t-\t%s\n", printable(f.Account), printable(dash(strings.Join(append(append([]string{}, f.Flags...), f.Error), " "))), printable(f.Path))
			continue
		}
		for _, e := range f.Entries {
			fl := append(append([]string{}, e.Flags...), f.Flags...)
			if flagged && len(fl) == 0 {
				continue
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", printable(f.Account), dash(strings.Join(fl, ",")), printable(e.Line), printable(f.Path))
		}
	}
	return w.Flush()
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

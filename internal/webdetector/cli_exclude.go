package webdetector

import (
	"cfm/internal/clihelp"
	"cfm/internal/clihttp"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

type excludeCLIEntry struct {
	Mode       string   `json:"mode"`
	Type       string   `json:"type"`
	Value      string   `json:"value"`
	RuleIDs    []int    `json:"rule_ids,omitempty"`
	ScopeHosts []string `json:"scope_hosts,omitempty"`
	CountryIn  []string `json:"country_in,omitempty"`
	ASNIn      []uint32 `json:"asn_in,omitempty"`
	CreatedAt  string   `json:"created_at"`
}

func runChallengeExclude(baseURL string, args []string) error {
	return runGenericExclude(baseURL, "challenge", "exclude", args)
}

func runWAFExclude(baseURL string, args []string) error {
	return runGenericExclude(baseURL, "waf", "exclude", args)
}

// RunClamOverride drives `cfm clam override` / `cfm webtop clam override`. The
// per-vhost ClamAV scan toggle is an "override" (a flip from the global
// CLAM_SCAN_DEFAULT), not an "exclude", so it uses the /api/v1/clam/override/*
// resource. Raw add/remove/list of the override host list; whether a listed host
// ends up scanned depends on the global default (the vhost-controls UI shows the
// resolved on/off state).
func RunClamOverride(baseURL string, args []string) error {
	return runGenericExclude(baseURL, "clam", "override", args)
}

// RunClamMode drives `cfm clam mode add|remove|list <host>` — the per-vhost
// async/inline flip against the global CLAM_SCAN_MODE (same XOR shape as the
// scan override, separate /api/v1/clam/mode/* store).
func RunClamMode(baseURL string, args []string) error {
	return runGenericExclude(baseURL, "clam", "mode", args)
}

// resource is the API path segment after the feature prefix ("exclude" for
// waf/challenge, "override" for clam).
func runGenericExclude(baseURL, prefix, resource string, args []string) error {
	usage := fmt.Sprintf("usage: cfm webtop %s %s [add|remove] <value> [--type host|path]%s",
		prefix, resource, ruleFlagUsage(prefix))
	// A help word is usage (`list --help` listed): as the action or the
	// value, or anywhere clihelp.Sub reads one. `--scope help` is the scope's
	// value (refused below as a host), not a help request.
	if clihelp.Sub(args) {
		fmt.Println(usage)
		return nil
	}
	if len(args) == 0 || args[0] == "list" {
		u := fmt.Sprintf("%s/api/v1/%s/%s/list", strings.TrimRight(baseURL, "/"), prefix, resource)
		resp, err := clihttp.Get(u)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var rows []excludeCLIEntry
		if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
			return err
		}
		if len(rows) == 0 {
			fmt.Printf("No %s excludes configured.\n", prefix)
			return nil
		}
		// RULES is "*" for whole-WAF / challenge entries, else the rule-id list.
		// SCOPE is "*" for admin-global entries, else the comma-joined vhost(s)
		// the entry is pinned to — the value to echo back on `remove`.
		// DOES (waf): what the rules do there, "off" = excluded.
		does := func(s string) string { return "" }
		if prefix == "waf" {
			does = func(s string) string { return fmt.Sprintf("%-16s ", s) }
		}
		fmt.Printf("%-8s %-40s %-16s %s%-24s %s\n", "TYPE", "VALUE", "RULES", does("DOES"), "SCOPE", "CREATED")
		for _, r := range rows {
			rules := "*"
			if len(r.RuleIDs) > 0 {
				rules = formatRuleIDs(r.RuleIDs)
			}
			scope := "*"
			if len(r.ScopeHosts) > 0 {
				scope = strings.Join(r.ScopeHosts, ",")
			} else if prefix == "challenge" && r.Type == "path" {
				// An unscoped challenge path entry (an older version) matches
				// nothing: never print it as "every site".
				scope = "none(inert)"
			}
			mode := r.Mode
			if mode == "" {
				mode = "off"
			}
			fmt.Printf("%-8s %-40s %-16s %s%-24s %s%s\n", r.Type, r.Value, rules, does(mode), scope, r.CreatedAt, excludeClientsCLI(r.CountryIn, r.ASNIn))
		}
		return nil
	}
	if len(args) < 2 {
		return fmt.Errorf("%s", usage)
	}
	action := args[0]
	value := args[1]
	if strings.HasPrefix(value, "-") {
		return fmt.Errorf("invalid value %q: looks like a flag (the value comes first)\n%s", value, usage)
	}
	typ := "host"
	var rules []string           // collected raw specifiers; sent verbatim to API for parsing
	var scopes []string          // waf / challenge: host(s) to scope the entry to
	var countries, asns []string // waf: for these clients only
	mode, moded := "", false     // waf: what the rules do there; "" = an exclude
	for i := 2; i < len(args); i++ {
		switch {
		case args[i] == "--type" && i+1 < len(args):
			typ = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--type="):
			typ = strings.TrimPrefix(args[i], "--type=")
		case prefix == "waf" && args[i] == "--rule" && i+1 < len(args):
			rules = append(rules, args[i+1])
			i++
		case prefix == "waf" && strings.HasPrefix(args[i], "--rule="):
			rules = append(rules, strings.TrimPrefix(args[i], "--rule="))
		case (prefix == "waf" || prefix == "challenge") && args[i] == "--scope" && i+1 < len(args):
			scopes = append(scopes, args[i+1])
			i++
		case (prefix == "waf" || prefix == "challenge") && strings.HasPrefix(args[i], "--scope="):
			scopes = append(scopes, strings.TrimPrefix(args[i], "--scope="))
		case prefix == "waf" && args[i] == "--country" && i+1 < len(args):
			countries = append(countries, args[i+1])
			i++
		case prefix == "waf" && strings.HasPrefix(args[i], "--country="):
			countries = append(countries, strings.TrimPrefix(args[i], "--country="))
		case prefix == "waf" && (args[i] == "--mode" && i+1 < len(args) || strings.HasPrefix(args[i], "--mode=")):
			v, inOne := strings.CutPrefix(args[i], "--mode=")
			if !inOne {
				v = args[i+1]
				i++
			}
			m, err := parseSiteMode(v)
			if err != nil || strings.TrimSpace(v) == "" {
				return fmt.Errorf("--mode %q: off, logonly, challenge, challenge_click or block", v)
			}
			mode, moded = m, true
		case prefix == "waf" && args[i] == "--asn" && i+1 < len(args):
			asns = append(asns, args[i+1])
			i++
		case prefix == "waf" && strings.HasPrefix(args[i], "--asn="):
			asns = append(asns, strings.TrimPrefix(args[i], "--asn="))
		default:
			return fmt.Errorf("unknown flag %q", args[i])
		}
	}
	// A host value or --scope host goes through the shared host check: on add
	// the hostname grammar with the stores' glob metacharacters, on remove only
	// "not a flag" (an existing entry may predate the grammar). A path value
	// was only refused above when it looks like a flag.
	kind := cliHostGlob
	if action != "add" {
		kind = cliHostExisting
	}
	if typ == "host" {
		if err := validateCLIHostKind(value, kind); err != nil {
			return fmt.Errorf("invalid host %q: %v\n%s", value, err, usage)
		}
	}
	for _, sc := range scopes {
		if err := validateCLIHostKind(sc, kind); err != nil {
			return fmt.Errorf("invalid --scope host %q: %v\n%s", sc, err, usage)
		}
	}
	var endpoint string
	switch action {
	case "add":
		endpoint = "add"
	case "remove", "rm", "del":
		endpoint = "remove"
	default:
		return fmt.Errorf("unknown exclude action %q (use add/remove/list)", action)
	}
	q := url.Values{}
	q.Set("type", typ)
	q.Set("value", value)
	if len(rules) > 0 {
		// API parser accepts comma-separated mix of N / Nxx / N-M.
		q.Set("rule_ids", strings.Join(rules, ","))
	}
	if len(scopes) > 0 {
		// Host(s) to scope the entry to. WAF: honoured only for an admin token
		// (a scoped token is pinned to its own vhost set). Challenge path
		// excludes: required for an admin, and a scoped token may narrow its
		// own vhost set with it.
		q.Set("scope_hosts", strings.Join(scopes, ","))
	}
	if len(countries)+len(asns) > 0 {
		// The type of an entry for some clients: a daemon older than it
		// refuses it, where it would ignore the two lists and add the entry
		// for every client.
		q.Set("type", clientExcludePrefix+typ)
		if len(countries) > 0 {
			q.Set("country_in", strings.Join(countries, ","))
		}
		if len(asns) > 0 {
			q.Set("asn_in", strings.Join(asns, ","))
		}
	}
	if mode != "" && endpoint == "add" {
		// likewise: an older daemon would switch the rules off
		q.Set("type", modeExcludePrefix+q.Get("type"))
		q.Set("mode", mode)
	} else if moded && endpoint == "add" {
		q.Set("mode", "off") // it may change an entry that has a mode
	}
	u := fmt.Sprintf("%s/api/v1/%s/%s/%s?%s",
		strings.TrimRight(baseURL, "/"), prefix, resource, endpoint, q.Encode())
	resp, err := clihttp.Post(u, "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var result map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&result)
	if errMsg, ok := result["error"].(string); ok {
		return fmt.Errorf("%s exclude %s error: %s", prefix, action, errMsg)
	}
	rulesShown := ""
	if len(rules) > 0 {
		rulesShown = " rules=" + strings.Join(rules, ",")
	}
	if len(scopes) > 0 {
		rulesShown += " scope=" + strings.Join(scopes, ",")
	}
	if len(countries) > 0 {
		rulesShown += " country=" + strings.Join(countries, ",")
	}
	if len(asns) > 0 {
		rulesShown += " asn=" + strings.Join(asns, ",")
	}
	if mode != "" {
		rulesShown += " mode=" + mode
	}
	fmt.Printf("✓ %s exclude %s: type=%s value=%s%s\n", strings.ToUpper(prefix), action, typ, value, rulesShown)
	if note, ok := result["note"].(string); ok && note != "" {
		fmt.Println("Note: " + note)
	}
	return nil
}

// excludeClientsCLI: whom a list row is for, after its CREATED column; "" for
// every client.
func excludeClientsCLI(countries []string, asns []uint32) string {
	out := ""
	if len(countries) > 0 {
		out += "  only country " + strings.Join(countries, ",")
	}
	if len(asns) > 0 {
		out += "  only AS" + strings.ReplaceAll(asnListKey(asns), ",", ",AS")
	}
	return out
}

// formatRuleIDs renders a sorted []int as a comma-joined string, collapsing
// runs of consecutive IDs into "lo-hi" ranges for readability. Pure
// presentation helper — the API/store always sees the fully expanded set.
func formatRuleIDs(ids []int) string {
	if len(ids) == 0 {
		return ""
	}
	var parts []string
	i := 0
	for i < len(ids) {
		j := i
		for j+1 < len(ids) && ids[j+1] == ids[j]+1 {
			j++
		}
		if j == i {
			parts = append(parts, fmt.Sprintf("%d", ids[i]))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", ids[i], ids[j]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

func ruleFlagUsage(prefix string) string {
	if prefix == "challenge" {
		return " [--scope host ...]"
	}
	if prefix != "waf" {
		return ""
	}
	return " [--rule N|Nxx|N-M ...] [--scope host ...] [--country GR ...] [--asn AS15169 ...] [--mode off|logonly|challenge|challenge_click|block]"
}

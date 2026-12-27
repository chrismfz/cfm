package webdetector

// exclude_client.go: a WAF exclude for some clients only, by country or ASN
// (country_in / asn_in; phase G4 of cfm-edge NATIVE-GEO.md): "rule 402 does
// not count on this path for AS15169".
//
// Within a list any value matches; an entry with both lists needs both. A
// country or an ASN is a population, not one client, so such an entry
// (decided 2026-12-24) is the operator's only, always names its rules and a
// host or a path, and never takes a rule of wafTenantKeptFamilies.
//
// The edge decides (cfm_waf_excl.lua skip_for), with its own country and ASN:
// what it does not know matches nothing, so the rule runs. Both are known
// there only where cfm-edge's table decides (`cfm edge geo native on`).
//
// Whoever does not know the two fields would apply such an entry to EVERY
// client. So it never travels as a plain entry: on disk its type is
// "client-host" / "client-path", which an older cfm drops as unknown; the edge
// gets it only when it asks with client=1; and the CLI sends the same types,
// which an older daemon refuses.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"cfm/internal/edgenative"
)

const (
	clientExcludePrefix = "client-"
	// excludeClientMax bounds each of the two lists.
	excludeClientMax = 64
)

// edgeGeoDropIn: a var for the tests.
var edgeGeoDropIn = edgenative.GeoDropIn

// forSomeClients: the entry names countries or ASNs.
func (e excludeEntry) forSomeClients() bool { return len(e.CountryIn) > 0 || len(e.ASNIn) > 0 }

// excludeClientKey is the clients' part of a store key; "" for an entry on every
// client, whose key stays what it was.
func excludeClientKey(countries []string, asns []uint32) string {
	if len(countries) == 0 && len(asns) == 0 {
		return ""
	}
	return "|cc=" + strings.Join(countries, ",") + "|asn=" + asnListKey(asns)
}

func asnListKey(asns []uint32) string {
	out := make([]string, len(asns))
	for i, a := range asns {
		out[i] = strconv.FormatUint(uint64(a), 10)
	}
	return strings.Join(out, ",")
}

// normalizeExcludeClient sorts and checks the two lists.
func normalizeExcludeClient(countries []string, asns []uint32) ([]string, []uint32, error) {
	cc, err := normalizeCodeList(countries, excludeClientMax, true)
	if err != nil {
		return nil, nil, fmt.Errorf("country_in: %w", err)
	}
	for _, c := range cc {
		if c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return nil, nil, fmt.Errorf("country_in: invalid country code %q", c)
		}
	}
	as, err := normalizeASNList(asns, excludeClientMax)
	if err != nil {
		return nil, nil, fmt.Errorf("asn_in: %w", err)
	}
	sort.Strings(cc)
	sort.Slice(as, func(i, j int) bool { return as[i] < as[j] })
	return cc, as, nil
}

// clientExcludeProblem says why an entry for some clients is refused; nil for
// an entry on every client.
func clientExcludeProblem(typ, value string, ruleIDs []int, forSome bool) error {
	if !forSome {
		return nil
	}
	typ, value, ok := (*excludeStore)(nil).normalize(typ, value)
	if !ok {
		return errors.New("an exclude names a host or a path")
	}
	if len(ruleIDs) == 0 {
		return errors.New("an exclude for some countries or ASNs must name its rules: it never switches the whole WAF off")
	}
	for _, id := range ruleIDs {
		rule, ok := WAFRuleByID(id)
		if !ok {
			return fmt.Errorf("no WAF rule %d: an exclude for some countries or ASNs names each rule, not a range or a group", id)
		}
		if WAFFamilyKeptForTenant(rule.ReasonFamily) {
			return fmt.Errorf("rule %d (%s) cannot be excluded for a country or an ASN", id, rule.ReasonFamily)
		}
	}
	if typ == "path" {
		if !validChallengePathExcludeValue(value) {
			return errors.New("an exclude for some countries or ASNs must name a path below the site root")
		}
		return nil
	}
	host := strings.TrimPrefix(value, "*.")
	ps, _ := publicsuffix.PublicSuffix(host)
	if strings.ContainsAny(host, "*?[]") || !strings.Contains(host, ".") || ps == host {
		return errors.New("an exclude for some countries or ASNs must name a host name, or *.<domain>")
	}
	return nil
}

// stored is the entry as it goes to disk, and loaded the way back.
func (e excludeEntry) stored() excludeEntry {
	if e.forSomeClients() {
		e.Type = clientExcludePrefix + e.Type
	}
	return e
}

// loaded reports false for an entry this build must not apply: of the type
// for some clients without a list it can read, or the reverse, one a site owner
// wrote (never by the API), or one that clientExcludeProblem refuses. An id
// this build has no rule for (a removed one) is taken out first, so the entry
// keeps its other rules; with none left it is refused, never the whole WAF off.
func (e excludeEntry) loaded() (excludeEntry, bool) {
	typ, marked := strings.CutPrefix(e.Type, clientExcludePrefix)
	if !marked && !e.forSomeClients() {
		return e, true
	}
	cc, as, err := normalizeExcludeClient(e.CountryIn, e.ASNIn)
	e.Type, e.CountryIn, e.ASNIn = typ, cc, as
	var known []int
	for _, id := range e.RuleIDs {
		if _, ok := WAFRuleByID(id); ok {
			known = append(known, id)
		}
	}
	if len(known) > 0 {
		e.RuleIDs = known
	}
	if err != nil || !marked || !e.forSomeClients() || e.By == excludeByScoped ||
		clientExcludeProblem(typ, e.Value, normalizeRuleIDs(e.RuleIDs), true) != nil {
		return e, false
	}
	return e, true
}

// coversClient: country is a code or "", asn 0 when unknown or without a
// record. The edge's twin is cfm_waf_excl.lua row_client; both run
// scripts/tests/fixtures/waf_exclude_client.txt.
func (e excludeEntry) coversClient(country string, asn uint32) bool {
	if len(e.CountryIn) > 0 {
		country = strings.ToUpper(country)
		hit := false
		for _, c := range e.CountryIn {
			hit = hit || c == country
		}
		if !hit {
			return false
		}
	}
	if len(e.ASNIn) > 0 {
		hit := false
		for _, a := range e.ASNIn {
			hit = hit || a == asn
		}
		return hit
	}
	return true
}

// everyClient leaves out the entries for some clients: what a reader that does
// not know them may be given.
func everyClient(entries []excludeEntry) []excludeEntry {
	out := make([]excludeEntry, 0, len(entries))
	for _, e := range entries {
		if !e.forSomeClients() {
			out = append(out, e)
		}
	}
	return out
}

// readExcludeClient reads country_in= and asn_in= (comma lists; "AS15169" or
// "15169") of a WAF exclude write, and takes the client- prefix off type. The
// prefix without a list is an error.
func readExcludeClient(r *http.Request, typ string) (string, []string, []uint32, error) {
	q := r.URL.Query()
	typ, marked := strings.CutPrefix(strings.ToLower(strings.TrimSpace(typ)), clientExcludePrefix)
	var countries []string
	for _, c := range strings.Split(q.Get("country_in"), ",") {
		if c = strings.TrimSpace(c); c != "" {
			countries = append(countries, c)
		}
	}
	var asns []uint32
	for _, a := range strings.Split(q.Get("asn_in"), ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(a), "as"), 10, 32)
		if err != nil {
			return typ, nil, nil, fmt.Errorf("asn_in: invalid ASN %q", a)
		}
		asns = append(asns, uint32(n))
	}
	cc, as, err := normalizeExcludeClient(countries, asns)
	if err != nil {
		return typ, nil, nil, err
	}
	if len(cc) == 0 && len(as) == 0 && (marked || q.Has("country_in") || q.Has("asn_in")) {
		return typ, nil, nil, errors.New("country_in / asn_in: no value")
	}
	return typ, cc, as, nil
}

// asksForClients: the request is about an entry for some clients (which a
// scoped token may not write).
func asksForClients(r *http.Request, typ string) bool {
	q := r.URL.Query()
	return q.Has("country_in") || q.Has("asn_in") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(typ)), clientExcludePrefix)
}

// clientExcludeNote warns of an entry the edge of this node cannot apply yet.
func clientExcludeNote(clients int) string {
	if clients == 0 {
		return ""
	}
	conf, err := os.ReadFile(edgeGeoDropIn)
	if err == nil && edgenative.GeoNative(conf) {
		return ""
	}
	return "this node's edge does not know a client's country or ASN (`cfm edge geo native on`): until it does, this exclude lets nobody through"
}

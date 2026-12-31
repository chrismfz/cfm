package webdetector

// waf_site_mode.go: what a WAF rule does on one site or path instead of what it
// does elsewhere. An exclude switches it off there; an entry with a Mode has it
// only log, challenge or refuse. It is an entry of the same list (exclude_store.go)
// and goes to cfm-edge in the same file, which decides (its NATIVE-WAF-EXCLUDES.md,
// "Another mode").
//
// Whoever does not know the field would read such an entry as an exclude, and
// switch off a rule that somebody made stronger. So it never travels as a plain
// one, as an entry for some clients does not (exclude_client.go): on disk its type
// is "mode-host" / "mode-path", which an older cfm drops as unknown, and the CLI
// and the page send the same types, which an older daemon refuses.
//
// It is the operator's only.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const modeExcludePrefix = "mode-"

// siteModeWords are the modes an entry can have, by the words that mean one. "" is
// an exclude.
var siteModeWords = map[string]string{
	"": "", "off": "", "exclude": "", "disabled": "",
	"logonly": "logonly", "log": "logonly", "monitor": "logonly",
	"challenge": "challenge_v2", "challenge_v2": "challenge_v2",
	"challenge_click": "challenge_click", "click": "challenge_click",
	"block": "block",
}

// siteModeRank orders them by how much a rule does. An exclude does the least.
var siteModeRank = map[string]int{"": 0, "logonly": 1, "challenge_v2": 2, "challenge_click": 3, "block": 4}

// parseSiteMode reads a mode as the operator writes it.
func parseSiteMode(s string) (string, error) {
	if m, ok := siteModeWords[strings.ToLower(strings.TrimSpace(s))]; ok {
		return m, nil
	}
	return "", fmt.Errorf("unknown mode %q: off, logonly, challenge, challenge_click or block", s)
}

// siteModeProblem says why an entry cannot have this mode; nil: it can, or has none.
func siteModeProblem(e excludeEntry) error {
	if e.Mode == "" {
		return nil
	}
	if siteModeRank[e.Mode] == 0 {
		return fmt.Errorf("unknown mode %q", e.Mode)
	}
	if e.KeepCritical || e.By != "" {
		return errors.New("only the administrator sets what a rule does on a site")
	}
	if len(e.RuleIDs) == 0 {
		if e.Mode != "logonly" {
			return errors.New("name the rules (rule_ids): all of them at once can only be set to logonly")
		}
		return nil
	}
	for _, id := range e.RuleIDs {
		if _, ok := WAFRuleByID(id); ok {
			return nil
		}
	}
	return errors.New("there is no such WAF rule")
}

// siteModeOffRule says that a new entry is for a rule that is off everywhere. One that
// is there already stays: the rule may come back.
func siteModeOffRule(e excludeEntry) error {
	if e.Mode == "" || len(e.RuleIDs) != 1 {
		return nil
	}
	if rule, ok := WAFRuleByID(e.RuleIDs[0]); ok && rule.DefaultMode == "disabled" {
		return fmt.Errorf("rule %d is switched off in the rules file, and no site can switch it on", rule.ID)
	}
	return nil
}

// errSiteModeAdmin answers a site owner where the operator set what a rule does.
var errSiteModeAdmin = errors.New("only the administrator sets what a WAF rule does on a site")

// readSiteMode reads mode= of a WAF exclude write and takes the mode- prefix off its
// type. The two come together, or a daemon without them would have understood
// something else. On a remove the prefix alone will do: an entry is found by what it
// is for, whatever its mode.
func readSiteMode(r *http.Request, typ string, remove bool) (string, string, error) {
	typ, marked := strings.CutPrefix(strings.ToLower(strings.TrimSpace(typ)), modeExcludePrefix)
	mode, err := parseSiteMode(r.URL.Query().Get("mode"))
	switch {
	case err != nil:
		return typ, "", err
	case remove || marked == (mode != ""):
		return typ, mode, nil
	case marked:
		return typ, "", errors.New("mode: logonly, challenge, challenge_click or block")
	}
	return typ, "", errors.New("with a mode the type is mode-host or mode-path")
}

// asksForMode: the request is about what a rule does on a site, which a scoped
// token may not write.
func asksForMode(r *http.Request, typ string) bool {
	return r.URL.Query().Has("mode") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(typ)), modeExcludePrefix)
}

// siteModeNote says what a mode does not do, where that may surprise.
func siteModeNote(e excludeEntry) string {
	if e.Mode != "block" {
		return ""
	}
	for _, id := range e.RuleIDs {
		if rule, ok := WAFRuleByID(id); ok && rule.DefaultMode != "block" {
			return "the edge refuses these requests on this site (403). A rule that refuses only here bans nobody; one that blocks on every site bans here too"
		}
	}
	return ""
}

// ── What the edge says of a hit ─────────────────────────────────────────────

// siteModeWas is one hit whose rule does another thing on its site: the rule, and what
// it would have done without that. "none": nothing.
var siteModeWas = regexp.MustCompile(`^([1-9][0-9]{2,4}):(none|logonly|challenge|challenge_v2|challenge_click|block)$`)

const maxSiteModes = 16

// siteModeList decodes leniently: a malformed value must never fail the decode of the
// message that carries the decision (as alsoRuleIDList).
type siteModeList []string

func (l *siteModeList) UnmarshalJSON(b []byte) error {
	var of []any
	if json.Unmarshal(b, &of) != nil {
		return nil
	}
	for _, v := range of {
		if s, ok := v.(string); ok && len(*l) < 4*maxSiteModes {
			*l = append(*l, s)
		}
	}
	return nil
}

// sanitizeSiteModes keeps what the edge sends as it should be.
func sanitizeSiteModes(in []string) []string {
	var out []string
	for _, s := range in {
		if len(out) < maxSiteModes && siteModeWas.MatchString(s) {
			out = append(out, s)
		}
	}
	return out
}

// payloadSiteModes reads them back from a history row (JSON), or from one not stored yet.
func payloadSiteModes(v any) []string {
	switch l := v.(type) {
	case []string:
		return l
	case []any:
		var out []string
		for _, s := range l {
			if s, ok := s.(string); ok {
				out = append(out, s)
			}
		}
		return sanitizeSiteModes(out)
	}
	return nil
}

// siteModeOwn: rule id does this to the request only because its site says so;
// elsewhere it does more, less or nothing. What it does is for that site: the bridge
// keeps no decision on the address (it would be every site's of the server), and a
// block bans nobody.
func siteModeOwn(action string, id int, siteModes []string) bool {
	for _, s := range siteModes {
		if m := siteModeWas.FindStringSubmatch(s); m != nil && m[1] == fmt.Sprint(id) {
			was := siteModeWords[m[2]] // "none" is no word: ""
			return siteModeRank[was] != siteModeRank[siteModeWords[action]]
		}
	}
	return false
}

// siteModeNotes: the WAF rule that a site has challenge there challenged (ip, host).
// The decision that a WAF challenge else leaves on the address says so in src=; this
// one leaves none.
var siteModeNotes = pairTTLStore[string]{
	m:          map[string]time.Time{},
	vals:       map[string]string{},
	ttl:        challengeV2MarkTTL,
	maxKeys:    challengeV2MarkMaxKeys,
	minRefresh: time.Minute,
	sweepEvery: time.Second,
	fullMsg:    "[challenge] site-set WAF challenge note store full (%d) — new solves lose src=waf:<id> until pressure drops",
}

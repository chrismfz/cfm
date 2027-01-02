package webdetector

// What a node sets for its WAF: `[waf]` in detectors.conf. cfm-edge has the defaults itself (its modules/cfm_flow/src/settings.rs and
// modules/cfm_waf/src/judge.rs) and takes from edge-node.policy only what a node has otherwise, so a default that changes there reaches every node that
// did not write the key. Without the section everything is as it ships.

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"cfm/internal/detconf"
)

// WAFSetting is one of them as cfm-edge reads it: its name there, or the number of a rule whose mode it is.
type WAFSetting struct{ Name, Value string }

// wafSettingKind reads a value; the string is what cfm-edge is given, or what would have been right.
type wafSettingKind func(v string) (string, error)

func wafWhole(from, to uint64) wafSettingKind {
	return func(v string) (string, error) {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n < from || n > to {
			return "", fmt.Errorf("a whole number from %d to %d", from, to)
		}
		return strconv.FormatUint(n, 10), nil
	}
}

func wafYes(v string) (string, error) {
	switch strings.ToLower(v) {
	case "1", "yes", "true", "on":
		return "1", nil
	case "0", "no", "false", "off":
		return "0", nil
	}
	return "", fmt.Errorf("1 or 0")
}

func wafOneOf(words ...string) wafSettingKind {
	return func(v string) (string, error) {
		for _, w := range words {
			if strings.EqualFold(v, w) {
				return w, nil
			}
		}
		return "", fmt.Errorf("one of %s", strings.Join(words, ", "))
	}
}

// wafNets: IPv4 networks with a comma between two. None at all is a list too, but an empty line is no setting: the word none.
func wafNets(v string) (string, error) {
	if strings.EqualFold(v, "none") {
		return ",", nil
	}
	var l []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return "", fmt.Errorf("IPv4 networks such as 192.0.64.0/18, with a comma between two, or none")
		}
		l = append(l, p.String())
	}
	if len(l) == 0 {
		return "", fmt.Errorf("IPv4 networks such as 192.0.64.0/18, with a comma between two, or none")
	}
	return strings.Join(l, ","), nil
}

// wafLongest is the longest that a decision of the WAF holds: 30 days.
const wafLongest = 30 * 86400

var (
	wafSetMode wafSettingKind = func(v string) (string, error) {
		if strings.EqualFold(v, "off") {
			v = "disabled"
		}
		return wafOneOf("disabled", "logonly", "challenge", "challenge_v2", "challenge_click", "block")(v)
	}
	wafSetTTL    = wafWhole(1, wafLongest)
	wafSetWindow = wafWhole(1, 86400)
	wafSetCount  = wafWhole(1, 1000000)
	wafSetBudget = wafWhole(1, 32768)
	wafSetting   = map[string]wafSettingKind{
		"WAF":                           wafYes,
		"WC_CART_CRAWL_REDIRECT":        wafYes,
		"PUSH_COOLDOWN_SEC":             wafSetWindow,
		"MAX_HEADER_LINES":              wafWhole(0, 100000),
		"MAX_HEADER_LINES_MODE":         wafOneOf("logonly", "block"),
		"BODY_SCAN_BUDGET_OTHER":        wafSetBudget,
		"BODY_SCAN_BUDGET_URLENCODED":   wafSetBudget,
		"BODY_SCAN_BUDGET_JSON":         wafSetBudget,
		"BODY_SCAN_BUDGET_XML":          wafSetBudget,
		"BODY_SCAN_BUDGET_MULTIPART":    wafSetBudget,
		"BODY_SCAN_WIDE":                wafWhole(0, 32768),
		"DEFAULT_TTL_SEC":               wafSetTTL,
		"BLOCK_TTL_SEC":                 wafSetTTL,
		"AUTH_TTL_SEC":                  wafSetTTL,
		"AUTH_WP_LOGIN_HEAD_TTL_SEC":    wafSetTTL,
		"AUTH_WP_LOGIN_NOUA_TTL_SEC":    wafSetTTL,
		"AUTH_XMLRPC_MULTICALL_TTL_SEC": wafSetTTL,
		"AUTH_XMLRPC_PINGBACK_TTL_SEC":  wafSetTTL,
		"XMLRPC_POST_TTL_SEC":           wafSetTTL,
		"BAD_UA_MIN_SCORE":              wafWhole(0, 1000),
		"AUTH_BURST_DIRECT_MODE":        wafSetMode,
		"PHP_FILE_BODY_MULTIPART_MODE":  wafSetMode,
		"AUTH_WINDOW_SEC":               wafSetWindow,
		"AUTH_BURST_THRESHOLD":          wafSetCount,
		"AUTH_WP_LOGIN_HEAD_WINDOW_SEC": wafSetWindow,
		"AUTH_WP_LOGIN_HEAD_THRESHOLD":  wafSetCount,
		"XMLRPC_POST_WINDOW_SEC":        wafSetWindow,
		"XMLRPC_POST_THRESHOLD":         wafSetCount,
		"XMLRPC_JETPACK_NETS":           wafNets,
	}
)

// WAFSettingRefused is a line of `[waf]` that changes nothing.
type WAFSettingRefused struct{ Key, Why string }

// ReadWAFSettings reads `[waf]`: what the node has otherwise than it ships, and the lines that are none of it. An empty value is no setting.
//
// ENABLED = 0 is what it is in every section: its lines do not count, and the WAF runs as it ships. cfm-admin has a switch for it on every section, and none
// of those may turn a node's WAF off: that is WAF = off.
func ReadWAFSettings(kv map[string]string) (own []WAFSetting, refused []WAFSettingRefused) {
	counts := true
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, key := strings.TrimSpace(detconf.CleanValue(kv[k])), strings.ToUpper(strings.TrimSpace(k))
		if v == "" {
			continue
		}
		if key == "ENABLED" {
			if yes, err := wafYes(v); err != nil {
				refused = append(refused, WAFSettingRefused{k, "expected " + err.Error()})
			} else if yes == "0" {
				counts = false
			}
			continue
		}
		name, kind := strings.ToLower(key), wafSetting[key]
		if key == "WAF" {
			name = "enabled"
		}
		if kind == nil {
			id, isRule := strings.CutPrefix(key, "RULE_")
			n, err := strconv.Atoi(id)
			if _, there := WAFRuleByID(n); !isRule || err != nil || !there || strconv.Itoa(n) != id {
				refused = append(refused, WAFSettingRefused{k, "no such setting, and no rule's number (RULE_402 = logonly)"})
				continue
			}
			name, kind = id, wafSetMode
		}
		said, err := kind(v)
		if err != nil {
			refused = append(refused, WAFSettingRefused{k, "expected " + err.Error()})
			continue
		}
		own = append(own, WAFSetting{name, said})
	}
	if !counts {
		return nil, refused
	}
	return own, refused
}

// wafSectionMisnamed: a section that somebody means for `[waf]` and that nothing reads: [WAF], [waf:x], [waf_2].
func wafSectionMisnamed(name string) bool {
	rest, is := strings.CutPrefix(strings.ToLower(strings.TrimSpace(name)), "waf")
	return is && name != "waf" && !strings.HasPrefix(rest, "_security") && (rest == "" || rest[0] < 'a' || rest[0] > 'z')
}

// ReadWAFSection is ReadWAFSettings of a whole configuration, by section.
func ReadWAFSection[KV ~map[string]string](sections map[string]KV) (own []WAFSetting, refused []WAFSettingRefused) {
	own, refused = ReadWAFSettings(sections["waf"])
	for name := range sections {
		if wafSectionMisnamed(name) {
			refused = append(refused, WAFSettingRefused{"[" + name + "]", "nothing reads this section: its name is [waf]"})
		}
	}
	sort.SliceStable(refused, func(i, j int) bool { return refused[i].Key < refused[j].Key })
	return own, refused
}

var wafSettingsRefused atomic.Pointer[[]WAFSettingRefused]

// PublishWAFSettingsRefused is called with every configuration that takes effect.
func PublishWAFSettingsRefused(l []WAFSettingRefused) { wafSettingsRefused.Store(&l) }

// WAFSettingsNow: what the node sets for its WAF by the configuration that runs, and the lines that change nothing. ok is false before there is one.
func WAFSettingsNow() (own []WAFSetting, refused []WAFSettingRefused, ok bool) {
	s, r := publishedEdgeNode.Load(), wafSettingsRefused.Load()
	if s == nil || r == nil {
		return nil, nil, false
	}
	return s.WAF, *r, true
}

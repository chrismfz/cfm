package webdetector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// configs/cfm-waf.rules is the native WAF engine's rules file (cfm-edge's
// cfm_waf_rules, NATIVE-WAF.md): data the edge's Rust engine runs, decided
// on by cfm_waf.lua. These tests keep it in step with the registry and the
// Lua: every rule is a registered id of its family, its fields are the
// engine's schema, and the Lua's source switch names only rules the file
// carries. The engine itself refuses (leaves out) a rule it cannot run;
// cfm-edge's tests/cfm-conf.sh loads this file with the real engine.

const nativeRulesPath = "../../configs/cfm-waf.rules"

// The engine's schema (cfm-edge modules/cfm_waf/src/rules.rs RULE_FIELDS
// and the top level). A field outside it would be left out by the engine.
var nativeTopFields = map[string]bool{"version": true, "engine_min": true, "window": true, "rules": true}
var nativeRuleFields = map[string]bool{
	"id": true, "name": true, "description": true, "rev": true, "tag": true, "tags": true, "engine_min": true, "phase": true,
	"where": true, "tf": true, "multi": true, "match": true, "all_of": true, "when": true,
	"head": true, "budget": true, "weight": true, "legs": true,
	"mode": true, "modes": true, "hold": true, // engine 16; waf_modes_test.go
}

var nativeTagRE = regexp.MustCompile(`^[A-Z0-9_]{1,64}$`)
var nativeHeaderRE = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

func readNativeRules(t *testing.T) (map[string]json.RawMessage, []map[string]json.RawMessage) {
	t.Helper()
	b, err := os.ReadFile(nativeRulesPath)
	if err != nil {
		t.Fatalf("read %s: %v", nativeRulesPath, err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		t.Fatalf("%s is not a JSON object: %v", nativeRulesPath, err)
	}
	if k := repeatedKey(b); k != "" {
		t.Fatalf("%s: %q stands twice in one object", nativeRulesPath, k)
	}
	var rules []map[string]json.RawMessage
	if err := json.Unmarshal(top["rules"], &rules); err != nil {
		t.Fatalf("rules: %v", err)
	}
	return top, rules
}

// nativeEngineReleased is the newest engine of a cfm-edge that is released before
// this file ships (modules/cfm_waf/src/rules.rs ENGINE). A rule's engine_min may
// not pass it:
// `cfm edge waf on` and edge_health read a rule left out for a newer engine as
// expected, so a typo would hide the rule on every node.
const nativeEngineReleased = 18

// A leg's fields (engine 2, NATIVE-WAF.md "Phase 2, step 1"): a rule with
// `legs` has none of these itself.
var nativeLegFields = map[string]bool{
	"tag": true, "where": true, "tf": true, "match": true, "head": true, "raw_max": true, "scope": true,
	"when":  true, // engine 5
	"multi": true, // of a request rule only
}

// nativeVocab: the engine that first runs each name a rule can use. Nothing
// but engine_min tells CFM which edges leave a rule out, so a rule that uses
// an engine 2 name with engine_min 1 would make `cfm edge waf on` refuse on
// every engine 1. A name outside it is refused: engine 2's others (NATIVE-WAF.md
// "Engine 2") come in with the first rule that uses them, once someone has
// checked what its twin reads.
var nativeVocab = map[string]map[string]int{
	"target": {"raw_head": 1, "header": 1, "body_status": 1, "raw": 2, "file": 2, "field": 2, "file_name": 2, "uri": 7,
		"raw_uri": 7, "method": 8, "content_type": 8, "request": 8,
		"query": 9, "scan_query": 9, "scan_query_nodata": 9, "scan_query_plus": 9, "scan_args": 9, "scan_args_wide": 9,
		"body": 10, "scan_args_all": 10, "scan_body": 10, "scan_all": 10, "scan_post": 10, "scan_marks": 10,
		"sql_query": 10, "sql_query_ws": 10, "sql_post": 10, "sql_post_ws": 10},
	"transform": {"php": 1, "lowercase": 1, "base64": 17, "lua_normalize": 2, "json_unescape_ascii": 2,
		"json_doc_unescape_ascii": 5, "plus_to_space": 5,
		"cut_query": 7, "basename": 7, "trim_tilde": 7},
	"operator": {"pm": 1, "pm_all": 1, "eq": 1, "check": 1, "rx": 2, "prefix": 2, "suffix": 2, "lines": 8},
	"check": {"php_file_start": 1, "php_short_echo": 2, "php_opener_loose": 2, "php_short_tag": 3, "php_short_tag_code": 3,
		"php_char_pool": 4, "php_decode_chain": 4,
		"php_webshell_score": 5, "obfuscation_score": 5, "php_numeric_xor": 5,
		"upload_filename": 6, "multipart_filenames": 6, "zip_php_entry": 6,
		"ip_host": 7, "ua_fetch_metadata": 7,
		"long_path_segment": 8, "raw_path_dotdot": 8, "content_type_anomaly": 8, "php2shell_boundary": 8,
		"bad_ua_score": 8, "shellshock_header": 8, "smuggling_lengths": 8, "header_flood": 8, "oversized_auth": 8,
		"path_no_data_uri": 9, "cmd_param": 9, "cmd_payload_semi": 9, "cmd_payload_pipe_wget": 9, "cmd_payload_pipe_curl": 9,
		"cmd_payload_pipe_bash": 9, "cmd_payload_pipe_sh": 9, "cmd_payload_backtick": 9, "php_code_args": 9, "lfi_abs": 9,
		"oast_host": 9, "debug_toggles": 9,
		"string_tautology": 10, "number_tautology": 10, "union_operand": 10, "superglobal_key": 10, "b64_injection": 10, "xxe": 10,
		"java_text": 10, "java_body": 10, "lookup_strong": 10, "lookup_weak": 10, "lookup_header_strong": 10, "lookup_header_weak": 10,
		"control_query": 10, "control_body": 10, "crlf": 10, "request_line": 10,
		"dword_address": 10, "tunnel_host": 10, "xss_body": 10, "shell_write": 10,
		"php_object": 11, "php_object_login": 11, "plugin_dropper": 11, "cart_crawl": 11, "litespeed_cookie": 11,
		"revslider": 11, "w3tc_comment": 11, "post_smtp": 11, "fusion_builder": 11, "kirki_password": 11, "gf_uploader": 11,
		"batch_route": 11, "batch_oversize": 11, "gravity_smtp": 11, "pys_cookie": 11, "pys_session": 11, "pagename_traversal": 11,
		"reset_preview": 11, "reset_preview_login": 11, "translation_ids": 11, "fabrik_eval": 11, "drupal_render": 11, "rocket_beacon": 11,
		"sneeit_callback": 11, "joomla_public": 11, "vb_runmaths": 11,
		"simple_file_list": 12, "jce_import": 12, "ninja_forms_upload": 12, "sppagebuilder_upload": 12, "elementor_upload": 12, "multipart_costly": 12,
		"multipart_no_length": 12, "upload_progress": 12, "magento_cart_file": 12, "magento_cart_unseen": 12, "fpm_smuggled": 12, "multipart_unread": 12,
		"magento_nested_xml": 12, "magento_session_kept": 12, "magento_session_elsewhere": 12, "magento_session_object": 12, "tatsu_font": 12,
		"b64_nested": 13, "query_shell_redirect": 13, "yootheme_customizer": 13,
		"login_sent": 14, "wp_login_probe": 14, "xmlrpc_multicall": 14, "xmlrpc_pingback": 14, "xmlrpc_post": 14, "wishlist_crawl": 14,
		"proxy_no_client": 14, "facts_past": 14, "facts_disguise": 14, "facts_glued": 14,
		"ssrf_address": 15},
	"when": {"method": 1, "ct": 1, "media": 5, "media_not": 5, "header_absent": 7, "header_present": 8},
	// how a file target picks its parts
	"file filter": {"ct": 5, "ext": 5},
}

// nativeRequestTargets: what a rule of phase `request` (engine 7, cfm-edge
// NATIVE-WAF-REQUEST.md) can look at. Of the body it has what the Lua holds (engine 10),
// in texts of their own length: head, raw_max and scope are a body rule's.
var nativeRequestTargets = map[string]bool{
	"uri": true, "header": true, "raw_uri": true, "method": true, "content_type": true, "request": true,
	"query": true, "scan_query": true, "scan_query_nodata": true, "scan_query_plus": true, "scan_args": true, "scan_args_wide": true,
	"body": true, "scan_args_all": true, "scan_body": true, "scan_all": true, "scan_post": true, "scan_marks": true,
	"sql_query": true, "sql_query_ws": true, "sql_post": true, "sql_post_ws": true}

// nativeTextTargets: the texts the engine makes of a path, a query and a body as the Lua
// does: decoded twice (but scan_marks's body), in lower case, the sql_ ones without comments.
var nativeTextTargets = map[string]bool{
	"scan_query": true, "scan_query_nodata": true, "scan_query_plus": true, "scan_args": true, "scan_args_wide": true,
	"scan_args_all": true, "scan_body": true, "scan_all": true, "scan_post": true, "scan_marks": true,
	"sql_query": true, "sql_query_ws": true, "sql_post": true, "sql_post_ws": true}

// nativeRequestChecks: the checks that read the target `request` (all the headers, for
// crlf the query and the body, for engine 11's to 14's the request as a whole), and nothing else
// reads it.
var nativeRequestChecks = map[string]bool{
	"bad_ua_score": true, "shellshock_header": true, "smuggling_lengths": true, "header_flood": true, "oversized_auth": true,
	"lookup_header_strong": true, "lookup_header_weak": true, "crlf": true,
	"php_object": true, "php_object_login": true, "plugin_dropper": true, "cart_crawl": true, "litespeed_cookie": true,
	"revslider": true, "w3tc_comment": true, "post_smtp": true, "fusion_builder": true, "kirki_password": true, "gf_uploader": true,
	"batch_route": true, "batch_oversize": true, "gravity_smtp": true, "pys_cookie": true, "pys_session": true, "pagename_traversal": true,
	"reset_preview": true, "reset_preview_login": true, "translation_ids": true, "fabrik_eval": true, "drupal_render": true, "rocket_beacon": true,
	"sneeit_callback": true, "joomla_public": true, "vb_runmaths": true,
	"simple_file_list": true, "jce_import": true, "ninja_forms_upload": true, "sppagebuilder_upload": true, "elementor_upload": true, "multipart_costly": true, "multipart_no_length": true, "upload_progress": true,
	"magento_cart_file": true, "magento_cart_unseen": true, "fpm_smuggled": true, "multipart_unread": true, "magento_nested_xml": true, "magento_session_kept": true, "magento_session_elsewhere": true, "magento_session_object": true, "tatsu_font": true,
	"b64_nested": true, "yootheme_customizer": true,
	"login_sent": true, "wp_login_probe": true, "xmlrpc_multicall": true, "xmlrpc_pingback": true, "xmlrpc_post": true, "wishlist_crawl": true,
	"proxy_no_client": true, "facts_past": true, "facts_disguise": true, "facts_glued": true}

// nativeHeadChecks: the others that only a rule of phase `request` may ask.
var nativeHeadChecks = map[string]bool{
	"long_path_segment": true, "raw_path_dotdot": true, "content_type_anomaly": true, "php2shell_boundary": true,
	"path_no_data_uri": true, "cmd_param": true, "cmd_payload_semi": true, "cmd_payload_pipe_wget": true,
	"cmd_payload_pipe_curl": true, "cmd_payload_pipe_bash": true, "cmd_payload_pipe_sh": true, "cmd_payload_backtick": true,
	"php_code_args": true, "lfi_abs": true, "oast_host": true, "debug_toggles": true,
	"string_tautology": true, "number_tautology": true, "union_operand": true, "superglobal_key": true, "b64_injection": true, "xxe": true,
	"java_text": true, "java_body": true, "lookup_strong": true, "lookup_weak": true, "control_query": true, "control_body": true,
	"request_line": true, "dword_address": true, "tunnel_host": true, "xss_body": true, "shell_write": true, "ssrf_address": true}

// nativeLists: the lists a check reads, each with whether its strings are by tag.
var nativeLists = map[string]map[string]bool{
	"content_type_anomaly": {"charset": false},
	"bad_ua_score":         {"library": true, "machine": false, "secret": true},
	"cmd_param":            {"commands": false, "elfinder": false},
	"oast_host":            {"hosts": false},
	"b64_injection":        {"markers": true},
	"tunnel_host":          {"hosts": true},
	"ssrf_address":         {"schemes": true},
	"xss_body":             {"handlers": false},
	"cart_crawl":           {"crawler": false, "in_app": false, "apps": false},
	"wishlist_crawl":       {"crawler": false, "in_app": false, "apps": false},
	"sneeit_callback":      {"functions": false, "hooks": false},
	"vb_runmaths":          {"fields": false},
}

// nativeFileHeadRules: the rules whose twin reads the first `head` bytes of each
// file part, wherever in the body window it starts, so without raw_max.
var nativeFileHeadRules = map[int]bool{412: true}

// nativeWholeRules: the rules whose own hit a match past the window is.
// cfm_waf.lua's call site of each takes native_decide's second answer
// (a new id needs its own cases in scripts/tests/cfm_waf_native_test.lua, as 426
// has); for any other rule a past=1 match is only counted.
var nativeWholeRules = map[int]bool{426: true, 427: true, 428: true, 441: true, 442: true, 443: true}

// What a whole-scope rule may ask for here: the engine's shortest needle, and
// less than its other limits (cfm-edge modules/cfm_waf/src/whole.rs, rules.rs:
// 64 needles together, 32 ending at one byte, 16 KB in all, 16 operators), so
// that no rule this lets through is left out for one: of one condition, once per
// target. What the rules ask for together: TestNativeWAFRules_WholeTogether.
const nativeWholeNeedleMin, nativeWholeNeedleMax, nativeWholeNeedles = 5, 256, 16

// looksForTheEnd: whether a pattern holds a $, \z or (?m)$.
func looksForTheEnd(x *syntax.Regexp) bool {
	return x.Op == syntax.OpEndText || x.Op == syntax.OpEndLine || slices.ContainsFunc(x.Sub, looksForTheEnd)
}

// nativeRuleProblems checks one rule: the engine's schema, the registry, and
// what CFM's readers can take today.
//
//   - `scope: whole` reads past the Lua's window, so its hit is no answer of
//     a rule whose twin reads the window alone (its ban would be armed by bytes
//     the twin never saw): only a rule in nativeWholeRules may use it, never
//     next to head or raw_max, with needles the engine's search takes.
//   - every rule needs a reader in the Lua (an entry of CFG.native_source): a twin,
//     which decides when the engine is off, older, or did not have the input, or, of
//     NATIVE_ALONE (427, 428, 441 to 443, 614), its own, for which there is no rule then.
//   - `head` and `raw_max` are what the twin reads (`reads`: the Lua's
//     max_scan_len, or its multipart budget for 415), and never above
//     waf_body_max_len; a `raw` target needs the one, a `file` target the other.
//   - every name it uses is one the engine of its engine_min runs.
//   - a rule of phase `request` looks at the request alone, one of phase `body` never
//     at its path; the two are asked and compared by different code
//     (cfm_waf_native_request.lua, cfm_waf.lua).
func nativeRuleProblems(r map[string]json.RawMessage, twins map[int]bool, reads, bodyMax, engine int) []string {
	var bad []string
	add := func(f string, a ...any) { bad = append(bad, fmt.Sprintf(f, a...)) }
	for k := range r {
		if !nativeRuleFields[k] {
			add("unknown field %q (the engine would leave it out)", k)
		}
	}
	var id int
	if err := json.Unmarshal(r["id"], &id); err != nil {
		return append(bad, "no integer id")
	}
	reg, ok := WAFRuleByID(id)
	if !ok {
		return append(bad, "not in the registry (waf_rule_ids.go)")
	}
	if !twins[id] {
		add("no Lua twin (cfm_waf.lua CFG.native_source): nothing reads a rule without one yet")
	}
	engineMin := 1
	if v, ok := r["engine_min"]; ok {
		if err := json.Unmarshal(v, &engineMin); err != nil || engineMin < 1 {
			add("engine_min %s: a version", v)
		}
	}
	if _, ok := r["mode"]; ok && engineMin < 16 {
		add("mode needs engine_min 16")
	}
	if engineMin < 17 && (bytes.Contains(r["mode"], []byte("challenge_click")) || bytes.Contains(r["modes"], []byte("challenge_click"))) {
		add("mode challenge_click needs engine_min 17")
	}
	if engineMin > engine {
		add("engine_min %d: the newest released engine is %d", engineMin, engine)
	}
	// name: the registry's Name (the CFG key), so excludes, searches,
	// the CLI and cfm-admin can use it; description: for people
	var name, desc string
	if err := json.Unmarshal(r["name"], &name); err != nil || name != reg.Name {
		add("name %s, want the registry's %q", r["name"], reg.Name)
	}
	if err := json.Unmarshal(r["description"], &desc); err != nil || desc == "" || len(desc) > 512 {
		add("description %s: 1 to 512 bytes", r["description"])
	}
	var tags []string
	if err := json.Unmarshal(r["tags"], &tags); err != nil || len(tags) == 0 || tags[0] != reg.ReasonFamily {
		add("tags %s: the first must be its family %s", r["tags"], reg.ReasonFamily)
	}

	vocab := func(at, kind, name string) {
		switch first, ok := nativeVocab[kind][name]; {
		case !ok:
			add("%sunknown %s %q", at, kind, name)
		case first > engineMin:
			add("%s%s %q needs engine_min %d", at, kind, name, first)
		}
	}
	for k, v := range r {
		if d := repeatedKey(v); d != "" {
			add("%s: %q stands twice in one object", k, d)
		}
	}
	// the rule's `when`, or a leg's
	when := func(at string, m map[string]json.RawMessage) {
		var w map[string]json.RawMessage
		if v, ok := m["when"]; !ok {
			return
		} else if err := json.Unmarshal(v, &w); err != nil || len(w) == 0 {
			add("%swhen %s: an object", at, v)
		}
		for k, v := range w {
			vocab(at, "when", k)
			if k == "header_absent" || k == "header_present" {
				var l []string
				if err := json.Unmarshal(v, &l); err != nil || len(l) == 0 || len(l) > 32 || slices.ContainsFunc(l, func(h string) bool { return !nativeHeaderRE.MatchString(h) }) {
					add("%swhen %s %s: a list of header names, at most 32", at, k, v)
				}
			}
			if k == "method" || k == "ct" {
				var l []string
				if err := json.Unmarshal(v, &l); err != nil || len(l) == 0 {
					add("%swhen %s %s: a list of strings", at, k, v)
				}
			}
			if k != "media" && k != "media_not" {
				continue
			}
			// against a lowercased type, cut at the first of these: else never true
			var l []string
			if err := json.Unmarshal(v, &l); err != nil || len(l) == 0 {
				add("%swhen %s %s: a list of types", at, k, v)
			}
			for _, s := range l {
				text := strings.TrimSuffix(strings.TrimPrefix(s, "*"), "*")
				if s != strings.ToLower(s) || strings.ContainsAny(s, ";, ") || strings.Contains(text, "*") || (s != "" && text == "") {
					add("%swhen %s %q: never a media type", at, k, s)
				}
			}
		}
	}
	when("", r)
	// reserved: the engine leaves out a rule that sets one of these
	for _, k := range []string{"budget", "weight"} {
		if v, ok := r[k]; ok {
			add("%s %s: no engine reads it", k, v)
		}
	}
	// what the others could not say: nothing to match with
	if string(r["phase"]) == `"unanswered"` {
		if engineMin < 18 {
			add("phase unanswered needs engine_min 18")
		}
		for _, k := range []string{"where", "tf", "match", "multi", "head", "raw_max", "scope", "all_of", "legs", "when", "tag"} {
			if _, ok := r[k]; ok {
				add("phase unanswered: no %s", k)
			}
		}
		var by map[string]string
		_ = json.Unmarshal(r["modes"], &by)
		for tag := range by {
			if tag != "BUDGET" && tag != "BODY" && tag != "FAULT" {
				add("modes %s: phase unanswered says BUDGET, BODY or FAULT", tag)
			}
		}
		return bad
	}
	request := string(r["phase"]) == `"request"`
	switch v, ok := r["phase"]; {
	case request && engineMin < 7:
		add("phase %s needs engine_min 7", v)
	case ok && !request && string(v) != `"body"`:
		add("phase %s: no engine reads it", v)
	}

	// cond: where / tf / match, of the rule, a leg or an all_of entry
	wholeNeedles := 0
	// `guard`: an all_of entry, which the engine reads only after a hit
	cond := func(at string, m map[string]json.RawMessage, guard bool) {
		num := func(k string) bool {
			v, ok := m[k]
			if !ok {
				return false
			}
			n := 0
			switch err := json.Unmarshal(v, &n); {
			case err != nil || n <= 0:
				add("%s%s %s: a byte count", at, k, v)
			case n > bodyMax:
				add("%s%s %d: above waf_body_max_len (%d)", at, k, n, bodyMax)
			case n != reads:
				add("%s%s %d: the Lua reads %d bytes", at, k, n, reads)
			}
			return true
		}
		head, rawMax := num("head"), num("raw_max")
		whole := false
		if request && (head || rawMax || m["scope"] != nil) {
			add("%shead, raw_max and scope: not in phase request", at)
		}
		multi := false
		if v, ok := m["multi"]; ok {
			multi = string(v) == "true"
			if !multi || !request {
				add("%smulti %s: only true, in phase request", at, v)
			}
		}
		if v, ok := m["scope"]; ok {
			whole = string(v) == `"whole"`
			switch {
			case !whole:
				add("%sscope %s: only \"whole\"", at, v)
			case !nativeWholeRules[id]:
				add("%sscope %s: this rule's match past the window has no reader (nativeWholeRules)", at, v)
			case engineMin < 2:
				add("%sscope needs engine_min 2", at)
			}
			if whole && (head || rawMax) {
				add("%sscope whole takes no head and no raw_max", at)
			}
		}
		var where []map[string]json.RawMessage
		if err := json.Unmarshal(m["where"], &where); err != nil || len(where) == 0 || len(where) > 16 {
			add("%swhere %s: a list of targets, at most 16", at, m["where"])
		}
		rawHead := false
		for _, w := range where {
			var target string
			_ = json.Unmarshal(w["t"], &target)
			vocab(at, "target", target)
			rawHead = rawHead || target == "raw_head"
			var key string
			_ = json.Unmarshal(w["key"], &key)
			if target == "header" && !nativeHeaderRE.MatchString(key) {
				add("%starget header, key %s: the header's name in lower case", at, w["key"])
			} else if target != "header" && w["key"] != nil {
				add("%starget %q takes no key", at, target)
			}
			if request != nativeRequestTargets[target] && target != "header" {
				add("%starget %q: not in phase %s", at, target, map[bool]string{true: "request", false: "body"}[request])
			}
			for k, v := range w {
				if target == "file" && (k == "ct" || k == "ext") {
					vocab(at, "file filter", k)
					if whole {
						add("%sscope whole takes no where.%s", at, k)
					}
					var l []string
					if err := json.Unmarshal(v, &l); err != nil || len(l) == 0 || slices.Contains(l, "") {
						add("%swhere %s %s: a list of strings", at, k, v)
					}
				} else if k != "t" && k != "key" {
					add("%swhere: unknown field %q", at, k)
				}
			}
			if whole && target != "raw" && target != "file" && target != "field" {
				add("%sscope whole: not for target %q", at, target)
			}
			if target == "raw" && !head && !whole {
				add("%sa raw target needs head", at)
			}
			if (target == "file" || target == "field" || target == "file_name") && !rawMax && !whole && !(head && nativeFileHeadRules[id]) {
				add("%sa %s target needs raw_max", at, target)
			}
		}
		var tf []string
		if v, ok := m["tf"]; ok {
			if err := json.Unmarshal(v, &tf); err != nil || len(tf) > 16 {
				add("%stf %s: a list of transforms, at most 16", at, v)
			}
		}
		for _, x := range tf {
			vocab(at, "transform", x)
		}
		deep := 0 // what the value holds in base64, or in base64 twice
		for deep < len(tf) && tf[deep] == "base64" {
			deep++
		}
		if deep > 0 && (!whole || deep > 2) {
			add("%stf base64: with scope whole, twice at most", at)
		}
		if whole && !reflect.DeepEqual(tf[deep:], []string{"lowercase"}) {
			add("%sscope whole: tf must be lowercase alone", at)
		}
		var match []map[string]json.RawMessage
		if err := json.Unmarshal(m["match"], &match); err != nil || len(match) == 0 || len(match) > 16 {
			add("%smatch %s: a list of operators, at most 16", at, m["match"])
		}
		// the engine reads the strings of an operator or of a check's list: those
		// without a tag, or by the tag that names the hit
		texts := func(at string, v json.RawMessage) (l []string, tagged bool) {
			var tagOf map[string][]string
			err := json.Unmarshal(v, &l)
			if err != nil && json.Unmarshal(v, &tagOf) == nil {
				l, err, tagged = nil, nil, true
				for tag, v := range tagOf {
					if !nativeTagRE.MatchString(tag) || len(v) == 0 {
						add("%s %q: a tag of A-Z 0-9 _ with its strings", at, tag)
					}
					l = append(l, v...)
				}
			}
			if err != nil || len(l) == 0 || len(l) > 1024 || slices.ContainsFunc(l, func(s string) bool { return s == "" || len(s) > 1024 }) {
				add("%s %s: 1 to 1024 strings of 1 to 1024 bytes", at, v)
			}
			return l, tagged
		}
		target := ""
		if len(where) > 0 {
			_ = json.Unmarshal(where[0]["t"], &target)
		}
		if target == "request" && (len(where) > 1 || m["tf"] != nil || multi) {
			add("%starget request: alone, no tf and no multi", at)
		}
		text := false // the engine takes a text as it is, and makes it in lower case
		for _, w := range where {
			var t string
			_ = json.Unmarshal(w["t"], &t)
			text = text || nativeTextTargets[t]
		}
		if text && (m["tf"] != nil || multi) {
			add("%starget %q: no tf and no multi", at, target)
		}
		byTag := 0
		for _, o := range match {
			var op, name string
			_ = json.Unmarshal(o["op"], &op)
			vocab(at, "operator", op)
			if op == "check" {
				_ = json.Unmarshal(o["v"], &name)
				vocab(at, "check", name)
				if nativeHeadChecks[name] && !request {
					add("%scheck %q: only in phase request", at, name)
				}
			}
			if nativeRequestChecks[name] != (target == "request") {
				add("%s%s %s: the target request is for the checks that read it, and they read no other", at, op, name)
			}
			if op == "lines" {
				n := 0
				if err := json.Unmarshal(o["v"], &n); err != nil || n < 1 || n > 1000 {
					add("%slines %s: 1 to 1000", at, o["v"])
				}
				if slices.ContainsFunc(where, func(w map[string]json.RawMessage) bool { return string(w["t"]) != `"header"` }) {
					add("%slines: only of a header", at)
				}
			}
			var lists map[string]json.RawMessage
			if v, ok := o["lists"]; ok {
				if err := json.Unmarshal(v, &lists); err != nil {
					add("%slists %s: an object", at, v)
				}
			}
			for k := range lists {
				if _, ok := nativeLists[name][k]; !ok {
					add("%slists: %s is none of %s %s's", at, k, op, name)
				}
			}
			for k, want := range nativeLists[name] {
				l, tagged := texts(at+"lists "+k, lists[k])
				if tagged != want {
					add("%slists %s: strings by tag %v, want %v", at, k, tagged, want)
				}
				if tagged && o["negate"] != nil {
					add("%slists %s: strings by tag name no tag here", at, k)
				}
				for _, s := range l {
					if s != strings.ToLower(s) {
						add("%slists %s %q: the check reads lower case", at, k, s)
					}
				}
			}
			if v, ok := o["negate"]; ok && string(v) != "true" && string(v) != "false" {
				add("%s%s: negate %s: true or false", at, op, v)
			}
			if multi && o["negate"] != nil {
				add("%smulti: not with a negated operator", at)
			}
			if op == "suffix" && (head || rawHead) {
				add("%ssuffix: the first bytes have no end", at)
			}
			if op == "pm" || op == "pm_all" || op == "prefix" || op == "suffix" || op == "eq" {
				// what the engine takes (1 to 1024), and what can match: a needle is
				// looked for as it is written, in the value the transforms leave
				l, tagged := texts(at+op, o["v"])
				if tagged {
					byTag++
					if op == "pm_all" {
						add("%spm_all: no strings by tag", at)
					}
					if engineMin < 7 {
						add("%s%s: strings by tag need engine_min 7", at, op)
					}
					if o["negate"] != nil || guard || m["tag"] != nil && r["legs"] != nil {
						add("%s%s: strings by tag name no tag here", at, op)
					}
				}
				for _, s := range l {
					if (text || slices.Contains(tf, "lowercase")) && strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
						add("%s%s %q: never in a lowercased value", at, op, s)
					}
				}
			}
			if op == "rx" {
				// Go's syntax is close to the engine's (regex-syntax): a typo shows
				// here, the engine itself has the last word (cfm-edge's cfm-conf.sh)
				var re string
				if err := json.Unmarshal(o["v"], &re); err != nil || re == "" {
					add("%srx %s: a pattern", at, o["v"])
				} else if x, err := syntax.Parse(re, syntax.Perl); err != nil {
					add("%srx: %v", at, err)
				} else if (head || bytes.Contains(m["where"], []byte(`"raw_head"`))) && looksForTheEnd(x) {
					add("%srx: no $ with a head: the first bytes have no end", at)
				}
				// operators run in order: a string first keeps the pattern off
				// every body that lacks it. An all_of entry on raw_head (256 bytes at
				// most) needs none: it costs a clean body nothing
				var first string
				_ = json.Unmarshal(match[0]["op"], &first)
				short := guard && len(where) == 1 && string(where[0]["t"]) == `"raw_head"`
				if !short && !request && ((first != "pm" && first != "pm_all") || match[0]["negate"] != nil) {
					add("%srx: a pm or pm_all first", at)
				}
			}
			if whole {
				var needles []string
				_ = json.Unmarshal(o["v"], &needles)
				if (op != "pm" && op != "pm_all") || o["negate"] != nil || len(needles) == 0 {
					add("%sscope whole: only pm and pm_all of a list of needles, not negated", at)
				}
				wholeNeedles = max(wholeNeedles, len(needles)*len(where))
				for _, n := range needles {
					if len(n) < nativeWholeNeedleMin || len(n) > nativeWholeNeedleMax || n != strings.ToLower(n) {
						add("%sscope whole: needle %q: %d to %d bytes, lower case", at, n, nativeWholeNeedleMin, nativeWholeNeedleMax)
					}
				}
			}
			for k := range o {
				if k != "op" && k != "v" && k != "negate" && k != "lists" {
					add("%smatch: unknown field %q", at, k)
				}
			}
		}
		if byTag > 1 {
			add("%sstrings by tag in one operator, not in %d", at, byTag)
		}
	}
	list := func(k string) (l []map[string]json.RawMessage) {
		if err := json.Unmarshal(r[k], &l); err != nil || len(l) == 0 {
			add("%s %s: a list of %s", k, r[k], k)
		}
		return l
	}
	fields := func(at string, m map[string]json.RawMessage, known map[string]bool) {
		for k := range m {
			if !known[k] {
				add("%sunknown field %q", at, k)
			}
		}
	}
	tagged := func(at string, m map[string]json.RawMessage) {
		var tag string
		if err := json.Unmarshal(m["tag"], &tag); err != nil || !nativeTagRE.MatchString(tag) {
			add("%stag %s: 1 to 64 of A-Z 0-9 _", at, m["tag"])
		}
	}
	if _, ok := r["all_of"]; ok {
		if n := len(list("all_of")); n > 8 {
			add("all_of: %d entries, at most 8", n)
		}
		for i, c := range list("all_of") {
			at := fmt.Sprintf("all_of #%d: ", i)
			fields(at, c, map[string]bool{"where": true, "tf": true, "match": true, "head": true, "multi": true})
			cond(at, c, true)
		}
	}
	if _, ok := r["legs"]; ok {
		if engineMin < 2 {
			add("legs need engine_min 2")
		}
		// a leg without a tag takes the rule's (engine 5)
		_, shared := r["tag"]
		shared = shared && engineMin >= 5
		if shared {
			tagged("", r)
		}
		for k := range nativeLegFields {
			if _, ok := r[k]; ok && k != "when" && !(k == "tag" && shared) {
				add("%s next to legs: it belongs to each leg", k)
			}
		}
		legs := list("legs")
		if len(legs) > 16 {
			add("%d legs: the engine takes 16", len(legs))
		}
		untagged := false
		for i, l := range legs {
			at := fmt.Sprintf("leg #%d: ", i)
			fields(at, l, nativeLegFields)
			if _, ok := l["tag"]; ok || !shared {
				tagged(at, l)
			} else {
				untagged = true
			}
			if _, ok := l["when"]; ok && engineMin < 5 {
				add("%swhen needs engine_min 5", at)
			}
			if l["when"] != nil && l["scope"] != nil {
				add("%sscope whole takes no when in a leg", at)
			}
			when(at, l)
			cond(at, l, false)
		}
		if shared && !untagged {
			add("tag next to legs that all have one")
		}
	} else {
		tagged("", r)
		cond("", r, false)
	}
	if wholeNeedles > nativeWholeNeedles {
		add("scope whole: %d needles in one condition, at most %d", wholeNeedles, nativeWholeNeedles)
	}
	return bad
}

// nativeDeepRules: the rules whose twin reads each file to the multipart body
// budget, not to max_scan_len.
var nativeDeepRules = map[int]bool{415: true}

// nativeWebshellRules: those whose twin reads php_webshell_max_scan_len.
var nativeWebshellRules = map[int]bool{
	431: true, 434: true, 436: true, 437: true, 438: true, 404: true, 439: true,
}

// nativeBodyRules: those whose twin reads all the body it is given.
var nativeBodyRules = map[int]bool{401: true, 414: true}

var nativeMultipartRE = regexp.MustCompile(`(?m)^\s*multipart\s*=\s*(\d+),`)
var nativeDeepRE = regexp.MustCompile(`(?m)^_M\.NATIVE_415_BYTES = (\d+)$`)
var nativeMaxScanRE = regexp.MustCompile(`(?m)^\s*max_scan_len\s*=\s*(\d+)`)
var nativeWebshellRE = regexp.MustCompile(`(?m)^\s*php_webshell_max_scan_len\s*=\s*(\d+),`)
var nativeDeepScanRE = regexp.MustCompile(`(?m)^\s*php_webshell_deep_scan_len\s*=\s*(\d+),`)
var nativeUploadObfRE = regexp.MustCompile(`(?m)^\s*upload_obfuscation_max_scan_len\s*=\s*(\d+),`)
var nativeScriptObfRE = regexp.MustCompile(`(?m)^\s*script_obfuscation_max_scan_len\s*=\s*(\d+),`)
var nativePolyglotRE = regexp.MustCompile(`local payload = body:sub\(payload_start, payload_start \+ (\d+)\)`)
var nativeBodyMaxRE = regexp.MustCompile(`(?m)^\s*waf_body_max_len\s*=\s*tonumber\(os\.getenv\("CFM_WAF_BODY_MAX_LEN"\) or "(\d+)"\)`)

// nativeLua reads what the twins read: the source switch's ids, how many bytes
// each rule's detector reads, and the body window.
func nativeLua(t *testing.T) (sources map[int]string, reads func(id int) int, bodyMax int) {
	t.Helper()
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one := func(p string, re *regexp.Regexp) int {
		m := re.FindAllSubmatch(read(p), -1)
		if len(m) != 1 {
			t.Fatalf("%s: %d matches of %s, want 1", p, len(m), re)
		}
		n, _ := strconv.Atoi(string(m[0][1]))
		return n
	}
	const waf = "../../configs/lua/cfm_waf.lua"
	if bytes.Count(read(waf), []byte(nativeSourceLua)) != 1 {
		t.Fatal("cfm_waf.lua does not fill CFG.native_source from cfm_waf_modes.lua")
	}
	sources = map[int]string{}
	for _, r := range readWAFModes(t) {
		sources[r.ID] = "native"
	}
	// 415 is compared only where the Lua reads what the engine does: its
	// constant is the shipped budget, or nothing would ever be compared
	const detectors = "../../configs/lua/cfm_waf_detectors.lua"
	maxScan, webshell, multipart := one(waf, nativeMaxScanRE), one(waf, nativeWebshellRE), one(waf, nativeMultipartRE)
	if n := one(detectors, nativeDeepRE); n != multipart {
		t.Errorf("NATIVE_415_BYTES = %d, body_scan_budget.multipart = %d", n, multipart)
	}
	own := map[int]int{
		403: one(waf, nativeUploadObfRE),
		405: one(waf, nativeScriptObfRE),
		412: one(detectors, nativePolyglotRE) + 1,
		417: one(waf, nativeDeepScanRE),
	}
	bodyMax = one("../../configs/lua/cfm_cfg.lua", nativeBodyMaxRE)
	return sources, func(id int) int {
		switch {
		case nativeBodyRules[id]:
			return bodyMax
		case own[id] > 0:
			return own[id]
		case nativeDeepRules[id]:
			return multipart
		case nativeWebshellRules[id]:
			return webshell
		}
		return maxScan
	}, bodyMax
}

func TestNativeWAFRules_Schema(t *testing.T) {
	top, rules := readNativeRules(t)
	for k := range top {
		if !nativeTopFields[k] {
			t.Errorf("top level: unknown field %q (the engine would load nothing)", k)
		}
	}
	var version, engineMin int
	if err := json.Unmarshal(top["version"], &version); err != nil || version != 1 {
		t.Errorf("version = %s, want 1", top["version"])
	}
	// the file's own engine_min: an older engine would load no rule at all
	if err := json.Unmarshal(top["engine_min"], &engineMin); err != nil || engineMin != 1 {
		t.Errorf("engine_min = %s, want 1 (a rule names its own)", top["engine_min"])
	}
	if len(rules) == 0 {
		t.Fatal("no rules")
	}
	sources, reads, bodyMax := nativeLua(t)
	twins := map[int]bool{}
	for id := range sources {
		twins[id] = true
	}
	seen := map[string]bool{}
	for i, r := range rules {
		id := string(r["id"])
		if seen[id] {
			t.Errorf("rule %s: repeated (the engine would load neither)", id)
		}
		seen[id] = true
		n, _ := strconv.Atoi(id)
		for _, p := range nativeRuleProblems(r, twins, reads(n), bodyMax, nativeEngineReleased) {
			t.Errorf("rule #%d (%s): %s", i, id, p)
		}
	}
}

// native402 is a short 402 (engine 2) for the cases below.
const native402 = `{"id": 402, "name": "rule_upload_content", "description": "x", "rev": 1, "engine_min": 2,
 "tags": ["WAF_UPLOAD_CONTENT"], "phase": "body",
 "when": {"method": ["POST"], "ct": ["multipart/form-data"]},
 "legs": [
  {"tag": "UPLOAD_PHP_TAG", "where": [{"t": "raw"}], "head": 2048,
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["<?php"]}]},
  {"tag": "UPLOAD_PHP_SUPERGLOBAL", "where": [{"t": "file"}], "raw_max": 2048,
   "tf": ["lowercase"], "match": [{"op": "check", "v": "php_opener_loose"}]}]}`

func TestNativeWAFRules_LegsAndRefusals(t *testing.T) {
	problems := func(rule string, twins map[int]bool, engine int) string {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rule), &r); err != nil {
			t.Fatalf("%v in %s", err, rule)
		}
		return strings.Join(nativeRuleProblems(r, twins, 2048, 32768, engine), "\n")
	}
	twin := map[int]bool{402: true}
	if p := problems(native402, twin, 2); p != "" {
		t.Errorf("the short 402: %s", p)
	}
	if p := problems(native402, twin, 1); !strings.Contains(p, "the newest released engine is") {
		t.Errorf("engine_min above the released engine: %q", p)
	}
	if p := problems(native402, nil, 2); !strings.Contains(p, "no Lua twin") {
		t.Errorf("no twin: %q", p)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"head": 2048,`, `"scope": "whole",`, "past the window has no reader"},
		{`"head": 2048,`, `"head": 2048, "scope": "window",`, `only "whole"`},
		{`"head": 2048,`, ``, "a raw target needs head"},
		{`"head": 2048,`, `"head": 4096,`, "the Lua reads 2048 bytes"},
		{`"head": 2048,`, `"head": 65536,`, "above waf_body_max_len"},
		{`"head": 2048,`, `"head": 0,`, "a byte count"},
		{`"raw_max": 2048,`, `"raw_max": 1024,`, "raw_max 1024"},
		{`"engine_min": 2,`, `"engine_min": 1,`, "legs need engine_min 2"},
		{`"engine_min": 2,`, ``, "legs need engine_min 2"},
		{`"phase": "body",`, `"phase": "body", "head": 2048,`, "head next to legs"},
		{`"phase": "body",`, `"phase": "body", "scope": "whole",`, "scope next to legs"},
		{`"tag": "UPLOAD_PHP_TAG", `, ``, "leg #0: tag"},
		{`"where": [{"t": "file"}],`, ``, "leg #1: where"},
		{`"tf": ["lowercase"], "match": [{"op": "pm", "v": ["<?php"]}]`, `"tf": ["lowercase"]`, "leg #0: match"},
		{`"tag": "UPLOAD_PHP_TAG", `, `"tag": "UPLOAD_PHP_TAG", "when": {}, `, "leg #0: when {}: an object"},
		{`"tag": "UPLOAD_PHP_TAG", `, `"tag": "UPLOAD_PHP_TAG", "when": {"media": ["a"]}, `, "leg #0: when needs engine_min 5"},
		{`"phase": "body",`, `"phase": "body", "tag": "T",`, "tag next to legs"},
		{`[{"t": "file"}]`, `[{"t": "file", "ext": [".a"]}]`, `leg #1: file filter "ext" needs engine_min 5`},
		{`[{"t": "file"}], "raw_max": 2048,`, `[{"t": "field"}],`, "leg #1: a field target needs raw_max"},
		{`"rev": 1,`, `"rev": 1, "leg": [],`, `unknown field "leg"`},
		{`"raw_max": 2048,`, ``, "a file target needs raw_max"},
		{`"raw_max": 2048,`, `"head": 2048,`, "a file target needs raw_max"},
		{`"raw_max": 2048,`, `"raw_max": 2048, "head": 4096,`, "leg #1: head 4096"},
		{`[{"t": "file"}]`, `[{"t": "fiel"}]`, `leg #1: unknown target "fiel"`},
		{`[{"t": "file"}]`, `[{"t": "file", "class": "zip"}]`, `leg #1: where: unknown field "class"`},
		{`"ct": ["multipart/form-data"]`, `"cts": ["multipart/form-data"]`, `unknown when "cts"`},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "byte_range", "v": ["a"]}`, `leg #0: unknown operator "byte_range"`},
		{`"engine_min": 2,`, `"engine_min": 1, "all_of": [{"where": [{"t": "raw_head"}], "match": [{"op": "prefix", "v": ["a"]}]}],`, `all_of #0: operator "prefix" needs engine_min 2`},
		{`"phase": "body",`, `"phase": "body", "all_of": [{"where": [{"t": "raw"}], "head": 2048, "match": [{"op": "rx", "v": "^a"}]}],`, "all_of #0: rx: a pm or pm_all first"},
		{`"phase": "body",`, `"phase": "body", "all_of": [{"where": [{"t": "raw_head"}, {"t": "raw"}], "head": 2048, "match": [{"op": "rx", "v": "^a"}]}],`, "all_of #0: rx: a pm or pm_all first"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "rx", "v": "a"}`, "leg #0: rx: a pm or pm_all first"},
		{`"where": [{"t": "raw"}], "head": 2048,
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["<?php"]}]`, `"where": [{"t": "raw_head"}], "match": [{"op": "rx", "v": "^a"}]`, "leg #0: rx: a pm or pm_all first"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "pm", "v": ["<?php"]}, {"op": "rx", "v": "a(?:b|c$)"}`, "leg #0: rx: no $ with a head"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "prefix", "v": []}`, "leg #0: prefix []: 1 to 1024 strings"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "pm", "v": "<?php"}`, "leg #0: pm \"<?php\": 1 to 1024 strings"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "pm_all", "v": ["a", ""]}`, "leg #0: pm_all [\"a\", \"\"]: 1 to 1024 strings"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "prefix", "v": ["%PDF-"]}`, `leg #0: prefix "%PDF-": never in a lowercased value`},
		{`"legs": [`, `"legs": [` + strings.Repeat(`{"tag": "A", "where": [{"t": "raw_head"}], "match": [{"op": "pm", "v": ["a"]}]},`, 15), "17 legs: the engine takes 16"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "rx", "v": "a"}, {"op": "pm", "v": ["<?php"]}`, "leg #0: rx: a pm or pm_all first"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "pm", "v": ["<?php"], "negate": true}, {"op": "rx", "v": "a"}`, "leg #0: rx: a pm or pm_all first"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "pm", "v": ["<?php"]}, {"op": "rx", "v": "(a"}`, "leg #0: rx: error parsing regexp"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "pm", "v": ["<?php"]}, {"op": "rx", "v": ["a"]}`, "leg #0: rx [\"a\"]: a pattern"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "pm", "v": ["<?php"], "neg": true}`, `leg #0: match: unknown field "neg"`},
		{`"v": "php_opener_loose"`, `"v": "php_opener"`, `leg #1: unknown check "php_opener"`},
		{`"engine_min": 2,`, `"engine_min": 1,`, `target "raw" needs engine_min 2`},
		{`"engine_min": 2,`, `"engine_min": 1,`, `check "php_opener_loose" needs engine_min 2`},
		{`"phase": "body",`, `"phase": "headers",`, "phase"},
		{`"phase": "body",`, `"phase": "body", "multi": true,`, "multi next to legs"},
		{`{"op": "pm", "v": ["<?php"]}`, `{"op": "suffix", "v": ["a"]}`, "leg #0: suffix: the first bytes have no end"},
		{`"raw_max": 2048,`, `"raw_max": 2048, "multi": true,`, "leg #1: multi true: only true, in phase request"},
		{`[{"t": "file"}]`, `[{"t": "uri"}]`, `leg #1: target "uri" needs engine_min 7`},
		{`"phase": "body",`, `"phase": "request",`, `phase "request" needs engine_min 7`},
		{`"phase": "body",`, `"phase": "body", "all_of": [{"where": [{"t": "header", "key": "x"}], "tf": ["remove_nulls"], "match": [{"op": "eq", "v": "y"}]}],`, `all_of #0: unknown transform "remove_nulls"`},
	} {
		if n := strings.Count(native402, c.from); n != 1 {
			t.Fatalf("%q stands %d times in the sample", c.from, n)
		}
		if p := problems(strings.Replace(native402, c.from, c.to, 1), twin, 2); !strings.Contains(p, c.want) {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, p, c.want)
		}
	}
	// a pattern alone, on the first 256 bytes
	if p := problems(strings.Replace(native402, `"phase": "body",`, `"phase": "body", "all_of": [{"where": [{"t": "raw_head"}], "match": [{"op": "rx", "v": "^a"}]}],`, 1), twin, 2); p != "" {
		t.Errorf("rx alone on raw_head: %s", p)
	}
	// an engine 3 check in a rule for engine 2: an engine 2 would leave it out
	deep := strings.Replace(native402, `"v": "php_opener_loose"`, `"v": "php_short_tag"`, 1)
	if p := problems(deep, twin, 3); !strings.Contains(p, `leg #1: check "php_short_tag" needs engine_min 3`) {
		t.Errorf("an engine 3 check at engine_min 2: %q", p)
	}
	if p := problems(strings.Replace(deep, `"engine_min": 2`, `"engine_min": 3`, 1), twin, 3); p != "" {
		t.Errorf("an engine 3 check at engine_min 3: %s", p)
	}
	// engine 5: a leg without a tag of its own, a leg's `when`, a type, a file's name
	five := strings.NewReplacer(`"engine_min": 2`, `"engine_min": 5, "tag": "T"`, `"tag": "UPLOAD_PHP_TAG", `, `"when": {"media_not": ["", "*json*"]}, `,
		`[{"t": "file"}]`, `[{"t": "file", "ct": ["image/"], "ext": [".a"]}]`).Replace(native402)
	if p := problems(five, twin, 5); p != "" {
		t.Errorf("the short 402 in engine 5's words: %s", p)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"tag": "T"`, `"tag": "t"`, `tag "t": 1 to 64`},
		{`, "tag": "T"`, ``, "leg #0: tag : 1 to 64"},
		{`"*json*"`, `"text/plain; x"`, `leg #0: when media_not "text/plain; x": never a media type`},
		{`"*json*"`, `"*"`, `leg #0: when media_not "*": never a media type`},
		{`"*json*"`, `"text*/x"`, `leg #0: when media_not "text*/x": never a media type`},
		{`"when": {"media_not": ["", "*json*"]}`, `"tag": "A"`, "tag next to legs that all have one"},
		{`"*json*"`, `"JSON"`, `leg #0: when media_not "JSON": never a media type`},
		{`["", "*json*"]`, `[]`, "leg #0: when media_not []: a list of types"},
		{`"media_not"`, `"medium"`, `leg #0: unknown when "medium"`},
		{`[".a"]`, `[""]`, `leg #1: where ext [""]: a list of strings`},
		{`[".a"]`, `".a"`, `leg #1: where ext ".a": a list of strings`},
		{`"t": "file"`, `"t": "field"`, `leg #1: where: unknown field "ext"`},
		{`"engine_min": 5`, `"engine_min": 4`, `leg #0: when "media_not" needs engine_min 5`},
	} {
		if n := strings.Count(five, c.from); n != 1 {
			t.Fatalf("%q stands %d times in the sample", c.from, n)
		}
		if p := problems(strings.Replace(five, c.from, c.to, 1), twin, 5); !strings.Contains(p, c.want) {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, p, c.want)
		}
	}
	if p := problems(`{"id": 402, "engine_min": 2, "legs": []}`, twin, 2); !strings.Contains(p, "a list of legs") {
		t.Errorf("no legs: %q", p)
	}
}

// repeatedKey: a name that stands twice in one object of v. The engine refuses it, and
// Go's maps keep the last without a word.
func repeatedKey(v []byte) string {
	d := json.NewDecoder(bytes.NewReader(v))
	type level struct {
		seen map[string]bool // nil: a list
		name bool            // a name is next
	}
	var in []level
	for {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		switch tok {
		case json.Delim('{'):
			in = append(in, level{map[string]bool{}, true})
			continue
		case json.Delim('['):
			in = append(in, level{})
			continue
		case json.Delim('}'), json.Delim(']'):
			in = in[:len(in)-1]
		default:
			if n := len(in); n > 0 && in[n-1].name {
				k := tok.(string)
				if in[n-1].seen[k] {
					return k
				}
				in[n-1].seen[k], in[n-1].name = true, false
				continue
			}
		}
		if n := len(in); n > 0 && in[n-1].seen != nil {
			in[n-1].name = true
		}
	}
}

// nativeRequest is a short 104: a rule on a request.
const nativeRequest = `{"id": 104, "name": "rule_secret_file_path", "description": "x", "rev": 1, "engine_min": 7,
 "tag": "SECRET_FILE", "tags": ["WAF_SECRET_FILE"], "phase": "request", "when": {"header_absent": ["x-a"]},
 "legs": [
  {"where": [{"t": "uri"}], "tf": ["basename", "lowercase"], "multi": true, "match": [{"op": "eq", "v": {"ENV": [".env"], "GIT": [".git"]}}]},
  {"tag": "A", "where": [{"t": "header", "key": "x"}], "match": [{"op": "rx", "v": "^a$"}, {"op": "suffix", "v": ["a"]}]}],
 "all_of": [{"where": [{"t": "uri"}], "match": [{"op": "pm", "v": ["/x/"], "negate": true}]}]}`

func TestNativeWAFRules_Request(t *testing.T) {
	problems := func(rule string) string {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rule), &r); err != nil {
			t.Fatalf("%v in %s", err, rule)
		}
		return strings.Join(nativeRuleProblems(r, map[int]bool{104: true}, 2048, 32768, 7), "\n")
	}
	if p := problems(nativeRequest); p != "" {
		t.Errorf("the short 104: %s", p)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"engine_min": 7,`, `"engine_min": 6,`, `phase "request" needs engine_min 7`},
		{`"engine_min": 7,`, `"engine_min": 6,`, "leg #0: eq: strings by tag need engine_min 7"},
		{`"engine_min": 7,`, `"engine_min": 6,`, `transform "basename" needs engine_min 7`},
		{`"engine_min": 7,`, `"engine_min": 6,`, `when "header_absent" needs engine_min 7`},
		{`"phase": "request"`, `"phase": "body"`, `leg #0: target "uri": not in phase body`},
		{`"phase": "request"`, `"phase": "body"`, "leg #0: multi true: only true, in phase request"},
		{`"key": "x"}],`, `"key": "x"}], "head": 2048,`, "leg #1: head, raw_max and scope: not in phase request"},
		{`"key": "x"}],`, `"key": "x"}], "scope": "whole",`, "leg #1: head, raw_max and scope: not in phase request"},
		{`{"t": "header", "key": "x"}`, `{"t": "raw_head"}`, `leg #1: target "raw_head": not in phase request`},
		{`["x-a"]`, `["X-A"]`, "header_absent [\"X-A\"]: a list of header names"},
		{`["x-a"]`, `[]`, "header_absent []: a list of header names"},
		{`"multi": true, "match": [{`, `"multi": true, "match": [{"negate": true, `, "leg #0: multi: not with a negated operator"},
		{`"multi": true, "match": [{`, `"match": [{"negate": true, `, "leg #0: eq: strings by tag name no tag here"},
		{`"multi": true`, `"multi": false`, "leg #0: multi false: only true"},
		{`{"where": [{"t": "uri"}], "tf"`, `{"tag": "B", "where": [{"t": "uri"}], "tf"`, "leg #0: eq: strings by tag name no tag here"},
		{`"v": ["/x/"], "negate": true`, `"v": {"X": ["/x/"]}`, "all_of #0: pm: strings by tag name no tag here"},
		{`"ENV": [".env"]`, `"Env": [".env"]`, `leg #0: eq "Env": a tag of A-Z 0-9 _`},
		{`"ENV": [".env"]`, `"ENV": []`, `leg #0: eq "ENV": a tag of A-Z 0-9 _`},
		{`"ENV": [".env"]`, `"ENV": [".Env"]`, `leg #0: eq ".Env": never in a lowercased value`},
		{`"GIT": [".git"]}}`, `"GIT": [".git"]}}, {"op": "pm", "v": {"C": ["c"]}}`, "leg #0: strings by tag in one operator, not in 2"},
		{`"GIT": [".git"]`, `"ENV": [".git"]`, `legs: "ENV" stands twice in one object`},
		{`"key": "x"}]`, `"key": ""}]`, `leg #1: target header, key "": the header's name`},
		{`{"t": "header", "key": "x"}`, `{"t": "header"}`, "leg #1: target header, key : the header's name"},
		{`{"t": "header", "key": "x"}`, `{"t": "uri", "key": "x"}`, `leg #1: target "uri" takes no key`},
		{`["x-a"]`, `["` + strings.Repeat(`a", "`, 32) + `a"]`, "a list of header names, at most 32"},
		{`"negate": true`, `"negate": 1`, "all_of #0: pm: negate 1: true or false"},
		{`"v": ["a"]`, `"v": ["` + strings.Repeat("a", 1025) + `"]`, "1 to 1024 strings of 1 to 1024 bytes"},
		{`"v": ["a"]`, `"v": []`, "leg #1: suffix []: 1 to 1024 strings"},
	} {
		if n := strings.Count(nativeRequest, c.from); n != 1 {
			t.Fatalf("%q stands %d times in the sample", c.from, n)
		}
		if p := problems(strings.Replace(nativeRequest, c.from, c.to, 1)); !strings.Contains(p, c.want) {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, p, c.want)
		}
	}
}

// nativeHeads is a short 201: the words of engine 8.
const nativeHeads = `{"id": 201, "name": "rule_bad_ua", "description": "x", "rev": 1, "engine_min": 8,
 "tag": "UA", "tags": ["WAF_BAD_UA"], "phase": "request", "when": {"header_present": ["x-a"]},
 "legs": [
  {"tag": "A", "where": [{"t": "header", "key": "x"}], "match": [{"op": "lines", "v": 2}]},
  {"where": [{"t": "content_type"}], "tf": ["lowercase"], "match": [{"op": "check", "v": "content_type_anomaly", "lists": {"charset": ["utf-8"]}}]},
  {"tag": "C", "where": [{"t": "raw_uri"}], "match": [{"op": "check", "v": "raw_path_dotdot"}]},
  {"where": [{"t": "method"}], "match": [{"op": "eq", "v": {"M": ["TRACE"]}}]},
  {"where": [{"t": "request"}], "match": [{"op": "check", "v": "bad_ua_score",
    "lists": {"library": {"LIB": ["curl"]}, "machine": ["/api"], "secret": {"KEY": ["k="]}}}]}]}`

func TestNativeWAFRules_Heads(t *testing.T) {
	problems := func(rule string) string {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rule), &r); err != nil {
			t.Fatalf("%v in %s", err, rule)
		}
		return strings.Join(nativeRuleProblems(r, map[int]bool{201: true}, 2048, 32768, 8), "\n")
	}
	if p := problems(nativeHeads); p != "" {
		t.Errorf("the short 201: %s", p)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"engine_min": 8,`, `"engine_min": 7,`, `operator "lines" needs engine_min 8`},
		{`"engine_min": 8,`, `"engine_min": 7,`, `target "method" needs engine_min 8`},
		{`"engine_min": 8,`, `"engine_min": 7,`, `when "header_present" needs engine_min 8`},
		{`"engine_min": 8,`, `"engine_min": 7,`, `check "bad_ua_score" needs engine_min 8`},
		{`"phase": "request"`, `"phase": "body"`, `target "method": not in phase body`},
		{`"phase": "request"`, `"phase": "body"`, `check "raw_path_dotdot": only in phase request`},
		{`["x-a"]`, `["X-A"]`, "header_present [\"X-A\"]: a list of header names"},
		{`"v": 2}`, `"v": 0}`, "leg #0: lines 0: 1 to 1000"},
		{`"v": 2}`, `"v": "2"}`, `leg #0: lines "2": 1 to 1000`},
		{`{"t": "header", "key": "x"}`, `{"t": "uri"}`, "leg #0: lines: only of a header"},
		{`"v": "content_type_anomaly", "lists": {"charset": ["utf-8"]}`, `"v": "content_type_anomaly"`, "leg #1: lists charset"},
		{`{"charset": ["utf-8"]}`, `{"charset": {"A": ["utf-8"]}}`, "leg #1: lists charset: strings by tag true, want false"},
		{`{"charset": ["utf-8"]}`, `{"charset": ["UTF-8"]}`, "the check reads lower case"},
		{`{"charset": ["utf-8"]}`, `{"charset": ["utf-8"], "other": ["a"]}`, "leg #1: lists: other is none of check content_type_anomaly's"},
		{`"v": "raw_path_dotdot"`, `"v": "raw_path_dotdot", "lists": {"a": ["b"]}`, "leg #2: lists: a is none"},
		{`{"M": ["TRACE"]}}`, `{"M": ["TRACE"]}, "lists": {"a": ["b"]}}`, "leg #3: lists: a is none"},
		{`{"LIB": ["curl"]}`, `["curl"]`, "leg #4: lists library: strings by tag false, want true"},
		{`{"LIB": ["curl"]}`, `{"lib": ["curl"]}`, `leg #4: lists library "lib": a tag`},
		{`["/api"]`, `[]`, "leg #4: lists machine []: 1 to 1024 strings"},
		{`"v": "bad_ua_score",`, `"v": "bad_ua_score", "negate": true,`, "strings by tag name no tag here"},
		{`{"t": "request"}`, `{"t": "uri"}`, "leg #4: check bad_ua_score: the target request is for the checks"},
		{`{"t": "raw_uri"}`, `{"t": "request"}`, "leg #2: check raw_path_dotdot: the target request is for the checks"},
		{`[{"t": "request"}]`, `[{"t": "request"}, {"t": "uri"}]`, "leg #4: target request: alone"},
		{`[{"t": "request"}]`, `[{"t": "request"}], "tf": ["lowercase"]`, "leg #4: target request: alone, no tf"},
	} {
		if n := strings.Count(nativeHeads, c.from); n != 1 {
			t.Fatalf("%q stands %d times in the sample", c.from, n)
		}
		if p := problems(strings.Replace(nativeHeads, c.from, c.to, 1)); !strings.Contains(p, c.want) {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, p, c.want)
		}
	}
}

// nativeQuery is a short 335: the words of engine 9.
const nativeQuery = `{"id": 335, "name": "rule_probe_marker", "description": "x", "rev": 1, "engine_min": 9,
 "tag": "T", "tags": ["WAF_PROBE"], "phase": "request",
 "legs": [
  {"where": [{"t": "scan_query"}], "match": [{"op": "pm", "v": ["a.b"]}, {"op": "check", "v": "oast_host", "lists": {"hosts": ["a.b"]}}]},
  {"where": [{"t": "scan_args"}], "match": [{"op": "check", "v": "cmd_param", "lists": {"commands": ["id"], "elfinder": ["open"]}}]},
  {"where": [{"t": "query"}], "tf": ["lowercase"], "match": [{"op": "check", "v": "php_code_args"}]}]}`

func TestNativeWAFRules_Query(t *testing.T) {
	problems := func(rule string) string {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rule), &r); err != nil {
			t.Fatalf("%v in %s", err, rule)
		}
		return strings.Join(nativeRuleProblems(r, map[int]bool{335: true}, 2048, 32768, 9), "\n")
	}
	if p := problems(nativeQuery); p != "" {
		t.Errorf("the short 335: %s", p)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"engine_min": 9,`, `"engine_min": 8,`, `target "scan_query" needs engine_min 9`},
		{`"engine_min": 9,`, `"engine_min": 8,`, `target "query" needs engine_min 9`},
		{`"engine_min": 9,`, `"engine_min": 8,`, `check "cmd_param" needs engine_min 9`},
		{`"phase": "request"`, `"phase": "body"`, `target "scan_args": not in phase body`},
		{`"phase": "request"`, `"phase": "body"`, `check "php_code_args": only in phase request`},
		{`[{"t": "scan_query"}],`, `[{"t": "scan_query"}], "tf": ["lowercase"],`, `leg #0: target "scan_query": no tf and no multi`},
		{`[{"t": "scan_args"}],`, `[{"t": "scan_args"}], "multi": true,`, `leg #1: target "scan_args": no tf and no multi`},
		{`"v": ["a.b"]}`, `"v": ["A.b"]}`, `leg #0: pm "A.b": never in a lowercased value`},
		{`, "lists": {"hosts": ["a.b"]}`, ``, "leg #0: lists hosts"},
		{`, "elfinder": ["open"]`, ``, "leg #1: lists elfinder"},
	} {
		if n := strings.Count(nativeQuery, c.from); n != 1 {
			t.Fatalf("%q stands %d times in the sample", c.from, n)
		}
		if p := problems(strings.Replace(nativeQuery, c.from, c.to, 1)); !strings.Contains(p, c.want) {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, p, c.want)
		}
	}
}

// nativeBody is a short 304: the words of engine 10.
const nativeBody = `{"id": 304, "name": "rule_b64_injection", "description": "x", "rev": 1, "engine_min": 10,
 "tag": "T", "tags": ["WAF_B64_INJECT"], "phase": "request", "when": {"method": ["POST"]},
 "legs": [
  {"where": [{"t": "body"}], "match": [{"op": "check", "v": "b64_injection", "lists": {"markers": {"A": ["a("]}}}]},
  {"where": [{"t": "scan_marks"}], "match": [{"op": "pm", "v": ["a.b"]}]},
  {"where": [{"t": "request"}], "match": [{"op": "check", "v": "crlf"}]}]}`

func TestNativeWAFRules_Body(t *testing.T) {
	problems := func(rule string) string {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rule), &r); err != nil {
			t.Fatalf("%v in %s", err, rule)
		}
		return strings.Join(nativeRuleProblems(r, map[int]bool{304: true}, 2048, 32768, 10), "\n")
	}
	if p := problems(nativeBody); p != "" {
		t.Errorf("the short 304: %s", p)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"engine_min": 10,`, `"engine_min": 9,`, `target "body" needs engine_min 10`},
		{`"engine_min": 10,`, `"engine_min": 9,`, `target "scan_marks" needs engine_min 10`},
		{`"engine_min": 10,`, `"engine_min": 9,`, `check "crlf" needs engine_min 10`},
		{`"phase": "request"`, `"phase": "body"`, `target "body": not in phase body`},
		{`"phase": "request"`, `"phase": "body"`, `check "b64_injection": only in phase request`},
		{`[{"t": "body"}],`, `[{"t": "body"}], "head": 2048,`, `head, raw_max and scope: not in phase request`},
		{`[{"t": "scan_marks"}],`, `[{"t": "scan_marks"}], "tf": ["lowercase"],`, `leg #1: target "scan_marks": no tf and no multi`},
		{`["a.b"]`, `["A.b"]`, `leg #1: pm "A.b": never in a lowercased value`},
		{`{"markers": {"A": ["a("]}}`, `{"markers": ["a("]}`, "leg #0: lists markers: strings by tag false, want true"},
		{`{"markers": {"A": ["a("]}}`, `{"markers": {"A": ["A("]}}`, "the check reads lower case"},
		{`[{"t": "request"}]`, `[{"t": "body"}]`, "the target request is for the checks that read it"},
	} {
		if n := strings.Count(nativeBody, c.from); n != 1 {
			t.Fatalf("%q stands %d times in the sample", c.from, n)
		}
		if p := problems(strings.Replace(nativeBody, c.from, c.to, 1)); !strings.Contains(p, c.want) {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, p, c.want)
		}
	}
}

// native426 is a short 426: a rule that reads files whole.
const native426 = `{"id": 426, "name": "rule_upload_content_whole", "description": "x", "rev": 1, "engine_min": 2,
 "tags": ["WAF_UPLOAD_CONTENT"], "phase": "body", "when": {"method": ["POST"]},
 "legs": [{"tag": "WHOLE_JSP_TAG", "where": [{"t": "file"}], "scope": "whole",
   "tf": ["lowercase"], "match": [{"op": "pm", "v": ["<jsp:"]}]}]}`

func TestNativeWAFRules_ScopeWhole(t *testing.T) {
	problems := func(rule string) string {
		var r map[string]json.RawMessage
		if err := json.Unmarshal([]byte(rule), &r); err != nil {
			t.Fatalf("%v in %s", err, rule)
		}
		return strings.Join(nativeRuleProblems(r, map[int]bool{426: true}, 2048, 32768, 2), "\n")
	}
	if p := problems(native426); p != "" {
		t.Errorf("the short 426: %s", p)
	}
	for _, c := range []struct{ from, to, want string }{
		{`"scope": "whole",`, `"scope": "whole", "head": 2048,`, "no head and no raw_max"},
		{`"scope": "whole",`, `"scope": "whole", "raw_max": 2048,`, "no head and no raw_max"},
		{`"scope": "whole",`, `"scope": "whole", "when": {"media": ["a"]},`, "scope whole takes no when in a leg"},
		{`[{"t": "file"}]`, `[{"t": "file", "ext": [".a"]}]`, "scope whole takes no where.ext"},
		{`"scope": "whole",`, `"scope": "window",`, `only "whole"`},
		{`"scope": "whole",`, ``, "a file target needs raw_max"},
		{`"t": "file"`, `"t": "raw_head"`, `not for target "raw_head"`},
		{`["lowercase"]`, `[]`, "tf must be lowercase alone"},
		{`["lowercase"]`, `["php", "lowercase"]`, "tf must be lowercase alone"},
		{`["lowercase"]`, `["base64", "base64", "base64", "lowercase"]`, "twice at most"},
		{`["lowercase"]`, `["base64"]`, "tf must be lowercase alone"},
		{`["<jsp:"]`, `["<jsp"]`, "5 to 256 bytes, lower case"},
		{`["<jsp:"]`, `["<JSP:"]`, "5 to 256 bytes, lower case"},
		{`["<jsp:"]`, `["` + strings.Repeat("a", 257) + `"]`, "5 to 256 bytes, lower case"},
		{`["<jsp:"]`, `["<jsp:"` + strings.Repeat(`, "<jsp:"`, 16) + `]`, "17 needles in one condition, at most 16"},
		{`["<jsp:"]`, `[]`, "only pm and pm_all"},
		{`["<jsp:"]`, `["<jsp:"], "negate": true`, "not negated"},
		{`"op": "pm", "v": ["<jsp:"]`, `"op": "check", "v": "php_opener_loose"`, "only pm and pm_all"},
		{`"engine_min": 2,`, `"engine_min": 1,`, "scope needs engine_min 2"},
	} {
		if n := strings.Count(native426, c.from); n != 1 {
			t.Fatalf("%q stands %d times in the sample", c.from, n)
		}
		if p := problems(strings.Replace(native426, c.from, c.to, 1)); !strings.Contains(p, c.want) {
			t.Errorf("%s -> %s: %q, want %q", c.from, c.to, p, c.want)
		}
	}
}

// A rule whose match past the window is its own hit has bytes behind it that no
// Lua reads. Block needs its ban decided apart from the family's (402 arms
// WAF_UPLOAD_CONTENT), so it is held until someone arms it on purpose. (A
// tripwire for that promotion: while the rule is logonly only the first half of
// this test says anything.)
func TestNativeWAFRules_WholeRulesAreHeld(t *testing.T) {
	_, rules := readNativeRules(t)
	inFile := map[int]bool{}
	for _, r := range rules {
		var id int
		_ = json.Unmarshal(r["id"], &id)
		inFile[id] = strings.Contains(string(r["legs"])+string(r["scope"]), `"whole"`)
	}
	for id := range nativeWholeRules {
		reg, ok := WAFRuleByID(id)
		if !ok || !inFile[id] {
			t.Errorf("rule %d: registered %v, whole in configs/cfm-waf.rules %v", id, ok, inFile[id])
		}
		if reg.DefaultMode == "block" && !reg.HoldAutoblock {
			t.Errorf("rule %d blocks with its ban armed: set HoldAutoblock, or change this test on purpose", id)
		}
	}
}

// What all rules of scope whole ask of the engine's one search together, well inside its limits.
func TestNativeWAFRules_WholeTogether(t *testing.T) {
	_, rules := readNativeRules(t)
	size := 0
	of := map[string][]string{} // raw, or a part's
	for _, r := range rules {
		var legs []struct {
			Scope string `json:"scope"`
			Where []struct {
				T string `json:"t"`
			} `json:"where"`
			Match []struct {
				V json.RawMessage `json:"v"`
			} `json:"match"`
		}
		if json.Unmarshal(r["legs"], &legs) != nil {
			continue
		}
		for _, l := range legs {
			if l.Scope != "whole" {
				continue
			}
			for _, w := range l.Where {
				stream := map[bool]string{true: "raw", false: "parts"}[w.T == "raw"]
				for _, m := range l.Match {
					var v []string
					if err := json.Unmarshal(m.V, &v); err != nil {
						t.Fatal(err)
					}
					for _, n := range v {
						size += len(n)
					}
					of[stream] = append(of[stream], v...)
				}
			}
		}
	}
	if size == 0 || size > 12<<10 {
		t.Errorf("%d bytes of needles, the engine takes 16384", size)
	}
	for stream, l := range of {
		for _, n := range l {
			ends := 0
			for _, m := range l {
				if strings.HasSuffix(n, m) {
					ends++
				}
			}
			if ends > 16 {
				t.Errorf("%s: %d needles end where %q does, the engine takes 32", stream, ends, n)
			}
		}
	}
}

// 441 looks for PHP and for 427's words, once and twice in base64; 442 for the same, 443 for
// PHP and a shell's.
func TestNativeWAFRules_DeepWords(t *testing.T) {
	_, rules := readNativeRules(t)
	type leg struct {
		Tag   string   `json:"tag"`
		TF    []string `json:"tf"`
		Match []struct {
			V []string `json:"v"`
		} `json:"match"`
	}
	words := map[string]map[string][]string{}
	for _, r := range rules {
		id := string(r["id"])
		if id != "427" && id != "441" && id != "442" && id != "443" {
			continue
		}
		var legs []leg
		if err := json.Unmarshal(r["legs"], &legs); err != nil {
			t.Fatal(err)
		}
		words[id] = map[string][]string{}
		for _, l := range legs {
			words[id][l.Tag] = l.Match[0].V
			if n := len(l.TF) - 1; id != "427" && n != map[bool]int{true: 2, false: 1}[strings.HasPrefix(l.Tag, "DEEP2_")] {
				t.Errorf("%s %s: base64 %d times", id, l.Tag, n)
			}
		}
	}
	if len(words) != 4 || !reflect.DeepEqual(words["441"], words["442"]) || len(words["441"]) != 2*(len(words["427"])+1) || len(words["443"]) != 10 {
		t.Fatalf("legs: 427 %d, 441 %d, 442 %d, 443 %d", len(words["427"]), len(words["441"]), len(words["442"]), len(words["443"]))
	}
	for _, pre := range []string{"DEEP_", "DEEP2_"} {
		for kind, l := range words["427"] {
			if !slices.Equal(words["441"][pre+kind], l) {
				t.Errorf("%s%s: other words than 427's", pre, kind)
			}
		}
		for _, kind := range []string{"PHP", "SHELL", "PERSIST", "FETCH", "MINER"} {
			if l := words["443"][pre+kind]; len(l) == 0 || !slices.Equal(l, words["441"][pre+kind]) {
				t.Errorf("443 %s%s: other words than 441's", pre, kind)
			}
		}
	}
}

// 427 and 428 look for the same words, 428 also as JSON writes them, each kind under one tag;
// those of SHELL to MINER stand first, for of the matches in the window the line has the
// first leg's, and only theirs are a hit there (cfm_waf.lua's PADDED_NEAR).
func TestNativeWAFRules_PaddedWords(t *testing.T) {
	type leg struct {
		Tag   string `json:"tag"`
		Match []struct {
			V []string `json:"v"`
		} `json:"match"`
	}
	words := map[string]map[string][]string{}
	var order [2][]string
	_, rules := readNativeRules(t)
	for _, r := range rules {
		id := string(r["id"])
		if id != "427" && id != "428" {
			continue
		}
		var legs []leg
		if err := json.Unmarshal(r["legs"], &legs); err != nil {
			t.Fatal(err)
		}
		words[id] = map[string][]string{}
		at := &order[id[2]-'7']
		for _, l := range legs {
			if len(*at) == 0 || (*at)[len(*at)-1] != l.Tag {
				*at = append(*at, l.Tag)
			}
			words[id][l.Tag] = append(words[id][l.Tag], l.Match[0].V...)
		}
	}
	if want := []string{"SHELL", "PERSIST", "FETCH", "MINER", "SQL", "LOOKUP", "READ"}; !slices.Equal(order[0], want) || !slices.Equal(order[1], want) {
		t.Errorf("the kinds: 427 %v, 428 %v, want %v", order[0], order[1], want)
	}
	for tag, plain := range words["427"] {
		want := map[string]bool{}
		for _, w := range plain {
			q := strings.ReplaceAll(w, `"`, `\"`)
			want[w], want[q], want[strings.ReplaceAll(q, "/", `\/`)] = true, true, true
		}
		got := map[string]bool{}
		for _, w := range words["428"][tag] {
			got[w] = true
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: 428 has %v, want 427's as they are and as JSON writes them: %v", tag, got, want)
		}
	}
}

// 426's legs, in the rules file and in its Lua twin (WHOLE_NEEDLES): the same
// words under the same tags in the same order.
func TestNativeWAFRules_426Words(t *testing.T) {
	b, err := os.ReadFile("../../configs/lua/cfm_waf_detectors.lua")
	if err != nil {
		t.Fatal(err)
	}
	table := regexp.MustCompile(`(?ms)^_M\.WHOLE_NEEDLES = \{$.*?^\}$`).Find(b)
	var lua, file []string
	for _, m := range regexp.MustCompile(`\{ "([^"]+)",\s*"([A-Z0-9_]+)" \}`).FindAllSubmatch(table, -1) {
		lua = append(lua, string(m[2])+" "+string(m[1]))
	}
	_, rules := readNativeRules(t)
	for _, r := range rules {
		if string(r["id"]) != "426" {
			continue
		}
		var legs []struct {
			Tag   string `json:"tag"`
			Where []struct {
				T string `json:"t"`
			} `json:"where"`
			Match []struct {
				Op string   `json:"op"`
				V  []string `json:"v"`
			} `json:"match"`
		}
		if err := json.Unmarshal(r["legs"], &legs); err != nil {
			t.Fatal(err)
		}
		for _, l := range legs {
			if len(l.Where) != 1 || l.Where[0].T != "file" || len(l.Match) != 1 || l.Match[0].Op != "pm" || len(l.Match[0].V) != 1 {
				t.Fatalf("leg %s: the twin reads one word in uploaded files", l.Tag)
			}
			file = append(file, l.Tag+" "+l.Match[0].V[0])
		}
	}
	if len(lua) < 2 || !reflect.DeepEqual(lua, file) {
		t.Errorf("the Lua looks for %q, configs/cfm-waf.rules for %q", lua, file)
	}
}

// cfm_waf.lua's CFG.native_source ships at "native" for every rule of the file
// (cfm_waf_modes.lua has them): this line fills it.
const nativeSourceLua = `for id, r in pairs(MODES) do CFG[r.name], CFG.native_source[id] = r.mode, "native" end`

// The rules on a request are asked and compared by
// cfm_waf_native_request.lua: its RULES are the file's rules of phase `request`, and its
// TOGETHER, the rules that one twin answers for, names those alone.
func TestNativeWAFRules_RequestRules(t *testing.T) {
	const lua = "../../configs/lua/cfm_waf_native_request.lua"
	b, err := os.ReadFile(lua)
	if err != nil {
		t.Fatal(err)
	}
	table := regexp.MustCompile(`(?ms)^local RULES = \{$.*?^\}$`).Find(b)
	var inLua, inFile []int
	for _, m := range regexp.MustCompile(`(?m)^  \[(\d+)\] = `).FindAllSubmatch(table, -1) {
		id, _ := strconv.Atoi(string(m[1]))
		inLua = append(inLua, id)
	}
	_, rules := readNativeRules(t)
	for _, r := range rules {
		if string(r["phase"]) == `"request"` {
			id, _ := strconv.Atoi(string(r["id"]))
			inFile = append(inFile, id)
		}
	}
	slices.Sort(inLua)
	slices.Sort(inFile)
	if len(inFile) == 0 || !slices.Equal(inLua, inFile) {
		t.Errorf("%s compares %v, configs/cfm-waf.rules has %v of phase request", lua, inLua, inFile)
	}
	together := regexp.MustCompile(`(?ms)^local TOGETHER = \{(.*?)\}$`).FindSubmatch(b)
	if together == nil {
		t.Fatalf("%s: no TOGETHER", lua)
	}
	groups := regexp.MustCompile(`\{([\d, ]+)\}`).FindAllSubmatch(together[1], -1)
	if len(groups) != 3 {
		t.Errorf("TOGETHER: %d groups read, 3 expected", len(groups))
	}
	// the rules whose Lua is gone: a disabled one would run nowhere, whatever a node says
	alone := regexp.MustCompile(`(?ms)^local ALONE = \{(.*?)\}$`).FindSubmatch(b)
	if alone == nil {
		t.Fatalf("%s: no ALONE", lua)
	}
	gone := regexp.MustCompile(`\[(\d+)\] = true`).FindAllSubmatch(alone[1], -1)
	if len(gone) < 66 {
		t.Errorf("ALONE: %d rules read", len(gone))
	}
	for _, m := range gone {
		id, _ := strconv.Atoi(string(m[1]))
		if !slices.Contains(inFile, id) {
			t.Errorf("ALONE: %d is no rule of phase request", id)
		}
		for _, r := range rules {
			if string(r["id"]) == string(m[1]) && string(r["mode"]) == `"disabled"` {
				t.Errorf("rule %d has no Lua and is disabled in the file: nothing can switch it on", id)
			}
		}
		if regexp.MustCompile(`[{ ]` + string(m[1]) + `[ ,}]`).Match(together[1]) {
			t.Errorf("rule %d has no Lua, and TOGETHER has it", id)
		}
	}
	for _, g := range groups {
		for _, w := range strings.Split(string(g[1]), ",") {
			id, err := strconv.Atoi(strings.TrimSpace(w))
			if err != nil || !slices.Contains(inFile, id) {
				t.Fatalf("TOGETHER: %q is no rule of phase request", w)
			}
		}
	}
}

// The engine's answers for the rules in waf_native_twins.tsv (what the Lua is tested
// against) and waf_native_body.tsv (what the removed Lua was: cfm-edge's tests hold the
// engine to them) are of the rules the fixtures name. The rules that ship
// must be those: otherwise a leg dropped, moved or retagged passes every test
// here, and only the edge's shadow would say so.
func TestNativeWAFRules_TheRecordedRules(t *testing.T) {
	b, err := os.ReadFile("../../scripts/tests/fixtures/waf_native_twins.tsv")
	if err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile("../../scripts/tests/fixtures/waf_native_body.tsv")
	if err != nil {
		t.Fatal(err)
	}
	b = append(append(b, '\n'), b2...)
	recorded := map[string]any{}
	for _, m := range regexp.MustCompile(`(?m)^# rule: (\{.*\})$`).FindAllSubmatch(b, -1) {
		var r map[string]any
		if err := json.Unmarshal(m[1], &r); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"name", "description", "rev", "mode", "modes", "hold", "engine_min"} {
			delete(r, k)
		}
		recorded[fmt.Sprint(r["id"])] = r
	}
	want := []string{"102", "103", "201", "202", "308", "321", "411", "603", "604", "607", "608", "609", "613", "10012", "10023", "10032", "104", "336", "401", "402", "403", "404", "405", "410", "412", "413", "414", "415", "417", "431", "434", "436", "437", "438", "439", "602", "612",
		"301", "303", "304", "305", "307", "309", "318", "319", "322", "323", "324", "325", "326", "327", "328", "330", "331", "334", "601", "605", "606", "701", "702"}
	for _, id := range want {
		if recorded[id] == nil || len(recorded) != len(want) {
			t.Fatalf("`# rule:` lines in the fixture for %d rules (%s: %v), want those of %v", len(recorded), id, recorded[id] != nil, want)
		}
	}
	shipped := map[string]any{}
	_, rules := readNativeRules(t)
	for _, r := range rules {
		id := string(r["id"])
		if recorded[id] == nil {
			continue
		}
		// what the engine does not evaluate
		for _, k := range []string{"name", "description", "rev", "mode", "modes", "hold", "engine_min"} {
			delete(r, k)
		}
		j, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(j, &v); err != nil {
			t.Fatal(err)
		}
		shipped[id] = v
	}
	for id := range recorded {
		if !reflect.DeepEqual(recorded[id], shipped[id]) {
			t.Errorf("configs/cfm-waf.rules' %s is not the rule the fixture's answers are of\n shipped: %v\nrecorded: %v", id, shipped[id], recorded[id])
		}
	}
}

// The words rule 402 looks for, in the rules file and in its Lua twin
// (detect_upload_content): a word added to one side only would show in the
// edge's shadow days later. What the two answer on whole bodies is
// scripts/tests/cfm_waf_native_twins_test.lua's.
func TestNativeWAFRules_402Words(t *testing.T) {
	_, rules := readNativeRules(t)
	inFile := map[string]bool{}
	for _, r := range rules {
		if string(r["id"]) != "402" {
			continue
		}
		var legs []struct {
			Match []struct {
				Op string          `json:"op"`
				V  json.RawMessage `json:"v"`
			} `json:"match"`
		}
		if err := json.Unmarshal(r["legs"], &legs); err != nil {
			t.Fatal(err)
		}
		for _, l := range legs {
			for _, m := range l.Match {
				var words []string
				if m.Op != "pm" {
					continue
				}
				if err := json.Unmarshal(m.V, &words); err != nil {
					t.Fatal(err)
				}
				for _, w := range words {
					inFile[w] = true
				}
			}
		}
	}
	b, err := os.ReadFile("../../configs/lua/cfm_waf_detectors.lua")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?ms)^function _M\.detect_upload_content\(.*?^end$`).Find(b)
	inLua := map[string]bool{}
	for _, m := range regexp.MustCompile(`has\((?:b|part),\s*"([^"]+)"\)`).FindAllSubmatch(fn, -1) {
		inLua[string(m[1])] = true
	}
	if len(inLua) < 9 {
		t.Fatalf("read %d words of detect_upload_content, want at least 9", len(inLua))
	}
	for w := range inLua {
		if !inFile[w] {
			t.Errorf("%q: the Lua looks for it, configs/cfm-waf.rules' 402 does not", w)
		}
	}
	for w := range inFile {
		if !inLua[w] {
			t.Errorf("%q: configs/cfm-waf.rules' 402 looks for it, the Lua does not", w)
		}
	}
}

// every string a regular expression without a repetition matches
func rxWords(t *testing.T, r *syntax.Regexp) []string {
	switch r.Op {
	case syntax.OpLiteral:
		return []string{string(r.Rune)}
	case syntax.OpEmptyMatch, syntax.OpBeginText, syntax.OpEndText:
		return []string{""}
	case syntax.OpCharClass:
		var v []string
		for i := 0; i < len(r.Rune); i += 2 {
			for c := r.Rune[i]; c <= r.Rune[i+1]; c++ {
				v = append(v, string(c))
			}
		}
		return v
	case syntax.OpCapture:
		return rxWords(t, r.Sub[0])
	case syntax.OpQuest:
		return append([]string{""}, rxWords(t, r.Sub[0])...)
	case syntax.OpAlternate:
		var v []string
		for _, s := range r.Sub {
			v = append(v, rxWords(t, s)...)
		}
		return v
	case syntax.OpConcat:
		v := []string{""}
		for _, s := range r.Sub {
			var w []string
			for _, a := range v {
				for _, b := range rxWords(t, s) {
					w = append(w, a+b)
				}
			}
			v = w
		}
		return v
	}
	t.Fatalf("cannot list what %s matches", r)
	return nil
}

// Both static-asset locations of cfm-edge.conf skip cfm.lua, and the WAF with it. Their
// regex leaves out the .js names of rule 104's BUILD_CONFIG leg: the same names, or a
// request for one would reach the origin without the rule.
func TestNativeWAFRules_104BuildConfig(t *testing.T) {
	_, rules := readNativeRules(t)
	want := map[string]bool{}
	for _, r := range rules {
		if string(r["id"]) != "104" {
			continue
		}
		var legs []struct {
			Tag   string `json:"tag"`
			Match []struct {
				V json.RawMessage `json:"v"`
			} `json:"match"`
		}
		if err := json.Unmarshal(r["legs"], &legs); err != nil {
			t.Fatal(err)
		}
		for _, l := range legs {
			var rx string
			if l.Tag != "BUILD_CONFIG" {
				continue
			}
			if err := json.Unmarshal(l.Match[0].V, &rx); err != nil {
				t.Fatal(err)
			}
			tree, err := syntax.Parse(rx, syntax.Perl)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range rxWords(t, tree) {
				if strings.HasSuffix(w, ".js") {
					want[w] = true
				}
			}
		}
	}
	if len(want) != 9 {
		t.Fatalf("rule 104's build configs: %v, 9 expected", want)
	}
	conf, err := os.ReadFile("../../configs/cfm-edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(string(conf), "\n") {
		if l = strings.TrimSpace(l); !strings.HasPrefix(l, `location ~* "^(?!.*\.(?:phtml`) || !strings.Contains(l, "css|js") {
			continue
		}
		n++
		got := map[string]bool{}
		if m := regexp.MustCompile(`\(\?!\.\*/\(\?:([^()]+)\)\\\.js\$\)`).FindStringSubmatch(l); m != nil {
			for _, w := range strings.Split(m[1], "|") {
				got[strings.ReplaceAll(w, `\.`, ".")+".js"] = true
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("a static-asset location leaves %v to cfm.lua, rule 104 has %v", got, want)
		}
	}
	if n != 2 {
		t.Errorf("%d static-asset locations read, 2 expected", n)
	}
}

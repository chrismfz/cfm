package webdetector

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"cfm/internal/logging"
)

// The challenge verify outcomes as JSON Lines (logging.ChallengeJSON): one
// object per solved / v2_reject / v2_confirm / verify_reject line, built from
// the TEXT line itself by challengeLineJSON, so the JSON carries exactly what
// the text says and the two never drift (no second copy of the field logic).
//
// Typing, and nothing else:
//   - "event": the result (solved, v2_reject, v2_confirm) or verify_reject;
//   - a quoted value is unquoted (ua, asn_name, next…);
//   - sig is an object of numbers (sig=ptr:12,tch:0,mv:843 → {"ptr":12,…});
//   - tells is a list (split on ","), would_ask / hs_add_by / would_ask_weak
//     on "+", src on ",";
//   - the keys in challengeJSONNumeric are numbers when they parse as one
//     (hs and solve_ms read "-" when there is none: that stays a string);
//     every other value stays a string ("-" included: it means what it means
//     on the text line, e.g. hs=- is "no payload"); a list's "-" (tells=-,
//     none fired) is an empty list;
//   - written without HTML escaping, so grep finds a & < > as it was sent.
//
// A key absent from the text line is absent here (report what was reported).
// A bare word other than the event (none today) is kept under "words".

// challengeJSONNumeric is the keys typed as numbers. Fingerprint ids
// (tls_fp, cvh, ja4…) stay strings even when they are all digits.
var challengeJSONNumeric = map[string]bool{
	"hs": true, "ms": true, "solve_ms": true, "diff": true, "asn": true,
	"hs_add": true, "v2_confirm_ms": true, "re_solve": true, "re_solve_same": true,
	"waf_rule_id": true,
}

// challengeJSONLists maps a list-valued key to its separator.
var challengeJSONLists = map[string]string{
	"tells": ",", "src": ",", "would_ask": "+", "hs_add_by": "+", "would_ask_weak": "+",
}

// challengeLineJSON converts one verify outcome line (without the timestamp
// LogfCHALLENGES adds) to a JSON object stamped with now. ok is false for a
// line that is not a verify outcome.
func challengeLineJSON(line string, now time.Time) ([]byte, bool) {
	rest, found := strings.CutPrefix(line, "[challenge] ")
	if !found {
		return nil, false
	}
	obj := map[string]any{"ts": now.Format(time.RFC3339)}
	var words, dups []string
	// set keeps the FIRST value of a key: the builders write each key once,
	// and a client-controlled value is Go-quoted when it is not a plain token
	// (logToken), so a repeat can only be a forgery; it is listed in "dup".
	set := func(k string, v any) {
		if _, seen := obj[k]; seen {
			dups = append(dups, k)
			return
		}
		obj[k] = v
	}
	for rest != "" {
		rest = strings.TrimLeft(rest, " ")
		if rest == "" {
			break
		}
		eq := strings.IndexByte(rest, '=')
		sp := strings.IndexByte(rest, ' ')
		if eq < 0 || (sp >= 0 && sp < eq) {
			// a bare word (verify_reject)
			w := rest
			if sp >= 0 {
				w, rest = rest[:sp], rest[sp:]
			} else {
				rest = ""
			}
			words = append(words, w)
			continue
		}
		key := rest[:eq]
		rest = rest[eq+1:]
		var val string
		if strings.HasPrefix(rest, `"`) {
			// a Go %q value: find its end, honouring escapes
			end := 1
			for end < len(rest) {
				if rest[end] == '\\' {
					end += 2
					continue
				}
				if rest[end] == '"' {
					break
				}
				end++
			}
			if end >= len(rest) {
				return nil, false // unterminated: not a line we wrote
			}
			q := rest[:end+1]
			rest = rest[end+1:]
			u, err := strconv.Unquote(q)
			if err != nil {
				return nil, false
			}
			set(key, u)
			continue
		}
		if sp2 := strings.IndexByte(rest, ' '); sp2 >= 0 {
			val, rest = rest[:sp2], rest[sp2:]
		} else {
			val, rest = rest, ""
		}
		set(key, challengeJSONValue(key, val))
	}
	ev := ""
	switch r, _ := obj["result"].(string); r {
	case "solved", "v2_reject", "v2_confirm":
		ev = r
	}
	rem := words[:0]
	for _, w := range words {
		if ev == "" && w == "verify_reject" {
			ev = w
			continue
		}
		rem = append(rem, w)
	}
	if ev == "" {
		return nil, false
	}
	obj["event"] = ev
	if len(rem) > 0 {
		obj["words"] = rem
	}
	if len(dups) > 0 {
		obj["dup"] = dups
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, false
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), true
}

func challengeJSONValue(key, val string) any {
	if key == "sig" {
		m := map[string]any{}
		for _, part := range strings.Split(val, ",") {
			k, v, ok := strings.Cut(part, ":")
			if !ok || k == "" {
				continue
			}
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				m[k] = f
			} else {
				m[k] = v // an enum reading (rf=angle-swiftshader)
			}
		}
		return m
	}
	if sep, ok := challengeJSONLists[key]; ok {
		if val == "-" || val == "" {
			return []string{}
		}
		return strings.Split(val, sep)
	}
	if challengeJSONNumeric[key] {
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			return n
		}
	}
	return val
}

// LogChallengeOutcomeJSON writes only the JSON twin of a verify outcome line
// (the detectors layer's solved hook writes its own text line, with a
// free-text geo tail the JSON leaves out).
func LogChallengeOutcomeJSON(line string) {
	if !logging.ChallengeJSONEnabled() {
		return
	}
	if b, ok := challengeLineJSON(line, time.Now()); ok {
		logging.ChallengeJSON(b)
	}
}

// logChallengeOutcome writes a verify outcome line to the challenges log and,
// when CHALLENGE_JSON_LOG is on, its JSON twin.
func logChallengeOutcome(line string) {
	logging.LogfCHALLENGES("%s", line)
	LogChallengeOutcomeJSON(line)
}

// ConfigureChallengeJSONLog applies CHALLENGE_JSON_LOG (every reload).
func ConfigureChallengeJSONLog(on bool) { logging.EnableChallengeJSON(on) }

package logging

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// ChallengeLineJSON converts one challenges-log message (the line without
// the timestamp LogfCHALLENGES adds) to a JSON object stamped with now. Every
// line converts; a line is never dropped.
//
//   - "ts": now, RFC 3339 (the same second the text line carries);
//   - "tag" / "sub": the leading [tag] and [sub] ([challenge][vhost] → tag
//     challenge, sub vhost; a third bracket joins sub with "/"); a line
//     without one is {"ts", "msg"};
//   - key=value pairs become keys (an empty bare value, `fails=`, is not
//     reported, so no key); a Go-quoted value is unquoted; a key
//     repeated on the line keeps its FIRST value and is named in "dup" (the
//     writers write each key once, and a client-controlled value is quoted or
//     percent-encoded, so a repeat can only be a forgery);
//   - "event": the outcome (result=solved / v2_reject / v2_confirm), else
//     the bare word that opens the line before any key (verify_reject,
//     post-intercept, exempt_redirect, unsolved_hold, …); the other bare
//     words are kept in "words";
//   - free text: from the first token that is neither key=value nor a plain
//     word (a parenthesis, a colon, a quoted phrase, a lone "-"), the rest of the line
//     is "msg" (`note=x (per-host, 1/min)` → note plus msg); a line that
//     reaches free text before any key is all "msg" (a warning);
//   - types: sig is an object of numbers; tells / src (",") and would_ask /
//     ask_by / hs_add_by / would_ask_weak ("+") are lists, "-" an empty one; a value
//     that is a plain decimal number (no leading zero, no exponent) is a
//     number, except under the identifier keys (challengeJSONIDKeys); every
//     other value is a string, "-" included (hs=- means no payload).
//
// Written without HTML escaping, so grep finds a & < > as it was sent.
func ChallengeLineJSON(msg string, now time.Time) []byte {
	obj := map[string]any{"ts": now.Format(time.RFC3339)}
	rest := strings.TrimRight(msg, "\n")
	var tags []string
	for strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 2 || !plainWord(rest[1:end]) {
			break
		}
		tags = append(tags, rest[1:end])
		rest = rest[end+1:]
	}
	if len(tags) == 0 {
		obj["msg"] = rest
		return challengeJSONEncode(obj)
	}
	obj["tag"] = tags[0]
	if len(tags) > 1 {
		obj["sub"] = strings.Join(tags[1:], "/")
	}
	body := strings.TrimLeft(rest, " ")
	var words, dups []string
	sawKey := false
	empty := map[string]bool{} // keys seen with an empty value
	set := func(k string, v any) {
		if _, seen := obj[k]; seen || empty[k] || challengeJSONReserved[k] {
			dups = append(dups, k)
			return
		}
		obj[k] = v
	}
	for {
		rest = strings.TrimLeft(rest, " ")
		if rest == "" {
			break
		}
		tok := rest
		if sp := strings.IndexByte(rest, ' '); sp >= 0 {
			tok = rest[:sp]
		}
		eq := strings.IndexByte(tok, '=')
		if eq < 0 {
			if !plainWord(tok) || tok == "-" {
				// free text; a lone "-" opens the legacy " - (AS…, CC)" tail
				obj["msg"] = rest
				break
			}
			if !sawKey && len(words) == 0 {
				obj["event"] = tok
			} else {
				words = append(words, tok)
			}
			rest = rest[len(tok):]
			continue
		}
		key := tok[:eq]
		if !plainKey(key) {
			obj["msg"] = rest
			break
		}
		after := rest[eq+1:]
		// a quoted value ends at its closing quote followed by a space or the
		// end of the line; anything else (`host="a"result=solved`, a Host
		// header nginx accepts, or an unterminated quote) ends the read: the
		// rest is msg, so no key is read out of a value (cfm status's text
		// classifier also stops at a malformed quote; parity on real lines
		// rests on the writers quoting every client value)
		if strings.HasPrefix(after, `"`) {
			q, ok := quotedPrefix(after)
			if !ok || (len(after) > len(q) && after[len(q)] != ' ') {
				obj["msg"] = rest
				break
			}
			u, err := strconv.Unquote(q)
			if err != nil {
				obj["msg"] = rest
				break
			}
			sawKey = true
			set(key, u)
			rest = after[len(q):]
			continue
		}
		val := after
		if sp := strings.IndexByte(after, ' '); sp >= 0 {
			val = after[:sp]
		}
		sawKey = true
		if _, isList := challengeJSONLists[key]; val != "" || isList {
			set(key, challengeJSONValue(key, val)) // a list's empty value is []
		} else if _, present := obj[key]; present || empty[key] || challengeJSONReserved[key] {
			// a repeat after an empty value is still a repeat, and the
			// converter's own keys are never the line's, empty or not
			dups = append(dups, key)
		} else {
			empty[key] = true // `fails= escalated=`: not reported, so not a key
		}
		rest = after[len(val):]
	}
	if _, prose := obj["msg"]; prose && !sawKey {
		// no key before the free text: the whole line is the message
		delete(obj, "event")
		obj["msg"] = body
		words = nil
	}
	if r, _ := obj["result"].(string); r == "solved" || r == "v2_reject" || r == "v2_confirm" {
		if ev, ok := obj["event"].(string); ok {
			words = append([]string{ev}, words...)
		}
		obj["event"] = r
	}
	if len(words) > 0 {
		obj["words"] = words
	}
	if len(dups) > 0 {
		obj["dup"] = dups
	}
	return challengeJSONEncode(obj)
}

// challengeJSONReserved are the names the converter writes itself; a line's
// own key of that name is a dup, never an overwrite.
var challengeJSONReserved = map[string]bool{
	"ts": true, "tag": true, "sub": true, "event": true, "words": true, "dup": true, "msg": true,
}

// challengeJSONIDKeys are values that stay strings even when all digits:
// fingerprints, ids, addresses and names.
var challengeJSONIDKeys = map[string]bool{
	"tls_fp": true, "ja4": true, "ja4n": true, "h2fp": true, "tls_rtt": true, "tcpfp": true, "cvh": true, "fnt": true,
	"ref": true, "req_id": true, "host": true, "ip": true, "first": true, "subnet": true,
	"uri": true, "next": true, "path": true, "ua": true, "ptr": true, "asn_name": true,
	"rule": true, "reason": true, "token": true, "scope": true, "cc": true, "tz": true,
	// codes and bucket labels: res=111 (every resource fetched) is a code,
	// dev_nets / cv_nets read "64+" at the cap
	"res": true, "res_pg": true, "dev_nets": true, "cv_nets": true,
	"would_group": true, // a group id (hex)
	"crowd_challenge": true, "crowd_spared": true, // a UA's hash (hex)
}

// challengeJSONLists maps a list-valued key to its separator.
var challengeJSONLists = map[string]string{
	"tells": ",", "src": ",", "would_ask": "+", "ask_by": "+", "hs_add_by": "+", "would_ask_weak": "+",
	"would_group_pre":       "+",
	"would_group_pre_ja4n":  "+",
	"would_group_pre_stack": "+",
	"group_challenge":       "+",
	"group_spared":          "+",
}

func challengeJSONValue(key, val string) any {
	if key == "sig" {
		m := map[string]any{}
		for _, part := range strings.Split(val, ",") {
			k, v, ok := strings.Cut(part, ":")
			if !ok || k == "" {
				continue
			}
			if n, ok := plainNumber(v); ok {
				m[k] = n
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
	if !challengeJSONIDKeys[key] {
		if n, ok := plainNumber(val); ok {
			return n
		}
	}
	return val
}

// plainNumber reads a plain decimal: -?(0|[1-9][0-9]*)(\.[0-9]+)?, at most
// 15 digits (exact in a float64, so jq reads it back unchanged); ids with a
// leading zero, longer numbers, exponents, inf and NaN stay strings.
func plainNumber(s string) (any, bool) {
	if s == "" {
		return nil, false
	}
	i := 0
	if s[0] == '-' {
		i = 1
	}
	digits, dot := 0, -1
	for j := i; j < len(s); j++ {
		c := s[j]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '.' && dot < 0 && j > i:
			dot = j
		default:
			return nil, false
		}
	}
	if digits == 0 || digits > 15 || dot == len(s)-1 || (s[i] == '0' && len(s) > i+1 && s[i+1] != '.') {
		return nil, false
	}
	if dot < 0 {
		n, err := strconv.ParseInt(s, 10, 64)
		return n, err == nil
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

// plainWord is a bare word or tag: letters, digits and . _ -.
func plainWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// plainKey is a key: a plain word, or one ending in a comparison (bad>=3 →
// "bad>").
func plainKey(s string) bool {
	return plainWord(strings.TrimRight(s, "<>"))
}

// quotedPrefix returns the Go-quoted value at the start of s.
func quotedPrefix(s string) (string, bool) {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[:i+1], true
		}
	}
	return "", false
}

func challengeJSONEncode(obj map[string]any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		b, _ := json.Marshal(map[string]any{"ts": obj["ts"], "msg": "unencodable line"})
		return b
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

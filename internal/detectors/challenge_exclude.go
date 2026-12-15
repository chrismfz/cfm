
package detectors

import (
    "bufio"
    "context"
    "net"
    "net/netip"
    "os"
    "strings"
    "time"

    "cfm/internal/goodbot"
    "cfm/internal/logging"
)

// ChallengeExclude: suppress challenges for known-good/verified crawlers or trusted partners.
//
// File format (one rule per line):
//   ua=*googlebot*; ptr=*.googlebot.com; verify_fcrdns=1; action=skip
//   asn=32934; ua=meta*; action=skip
//   asn=AS8874; action=skip_vhost_only
//
//   nets=139.91.201.40,62.103.124.0/28; action=skip
//
// Supported keys: ua, asn, ptr, host, nets, verify_fcrdns, action, mode
//   - action: skip | skip_vhost_only
//   - mode:   all | any   (default all)
//   - verify_fcrdns=1: require forward-confirmed reverse DNS for ptr match
//
// Matching is case-insensitive. Values are glob patterns using '*' and '?';
// without a wildcard ua= / ptr= are substring matches, asn= is exact and host=
// matches the host and its subdomains (asnMatch / hostMatch). nets= is a
// comma-separated list of client addresses / CIDRs (a bare address is its
// /32 or /128), for a partner that publishes its static IPs and nothing a
// ua / asn / ptr rule could key on (BestPrice: four IPs, no PTR, on shared
// networks). A rule with an entry that does not parse, or one wider than
// minNetsBitsV4 / minNetsBitsV6, is dropped whole: ignoring just that entry
// would turn `nets=typo; ua=*x*` into a ua-only rule.
type ChallengeExclude struct {
    rules []challengeExcludeRule
}

// ChallengeExcludeAIPath is where the package installs the generated AI
// crawler / fetcher rules (configs/challenge_exclude_ai.txt, written by
// scripts/build_ai_fetchers.py at release). [global] CHALLENGE_EXCLUDE_AI_FILE
// overrides it; CHALLENGE_EXCLUDE_AI = 0 turns the file off. Read only.
var ChallengeExcludeAIPath = "/usr/share/cfm/configs/challenge_exclude_ai.txt"

type challengeExcludeRule struct {
    raw    string
    logRaw string // raw, cut to logRawMax for log lines (set at parse: no allocation on the hot path)
    ua     string
    asn    string
    ptr    string
    host   string
    nets   []netip.Prefix
    badNets string // the nets= entry that made the rule invalid (dropped at load)
    modeAny bool
    verifyFcrdns bool
    action string // skip | skip_vhost_only
}

func LoadChallengeExclude(path string) (*ChallengeExclude, error) {
    path = strings.TrimSpace(path)
    if path == "" {
        return nil, nil
    }
    f, err := os.Open(path)
    if err != nil {
        return nil, err
    }
    defer f.Close()

    ce := &ChallengeExclude{}
    sc := bufio.NewScanner(f)
    for sc.Scan() {
        ln := strings.TrimSpace(sc.Text())
        if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
            continue
        }
        r := parseChallengeExcludeRule(ln)
        if r.action == "" {
            r.action = "skip"
        }
        if r.badNets != "" {
            logging.Logf("[detectors] challenge exclude %q: rule dropped, nets entry %q is not an address/CIDR or is wider than /%d (IPv4) or /%d (IPv6): %s",
                path, r.badNets, minNetsBitsV4, minNetsBitsV6, ln)
            continue
        }
        if r.ua == "" && r.asn == "" && r.ptr == "" && r.host == "" && len(r.nets) == 0 {
            continue
        }
        ce.rules = append(ce.rules, r)
    }
    if err := sc.Err(); err != nil {
        return nil, err
    }
    if len(ce.rules) == 0 {
        return nil, nil
    }
    return ce, nil
}

// WithRules returns a ChallengeExclude holding ce's rules followed by
// other's (the operator file first, then the package's generated AI file:
// the first matching rule names the hit). Either may be nil; nil when both
// hold no rule. Neither argument is modified.
func (ce *ChallengeExclude) WithRules(other *ChallengeExclude) *ChallengeExclude {
    var rules []challengeExcludeRule
    if ce != nil {
        rules = append(rules, ce.rules...)
    }
    if other != nil {
        rules = append(rules, other.rules...)
    }
    if len(rules) == 0 {
        return nil
    }
    return &ChallengeExclude{rules: rules}
}

// Len is the number of rules (0 for nil).
func (ce *ChallengeExclude) Len() int {
    if ce == nil {
        return 0
    }
    return len(ce.rules)
}

func parseChallengeExcludeRule(line string) challengeExcludeRule {
    r := challengeExcludeRule{raw: line, logRaw: line}
    if len(line) > logRawMax {
        r.logRaw = line[:logRawMax] + "…"
    }
    parts := strings.Split(line, ";")
    for _, p := range parts {
        p = strings.TrimSpace(p)
        if p == "" { continue }
        kv := strings.SplitN(p, "=", 2)
        if len(kv) != 2 { continue }

        k := strings.ToLower(strings.TrimSpace(kv[0]))
        v := strings.ToLower(strings.TrimSpace(kv[1]))
       switch k {
        case "ua", "useragent", "agent":
           r.ua = v
        case "asn":
            v = strings.TrimSpace(v)
            if v != "" && !strings.HasPrefix(v, "as") {
                if allDigits(v) {
                    v = "as" + v
                }
            }
            r.asn = v
        case "ptr", "rdns":
            r.ptr = v
        case "host", "vhost":
            r.host = v
        case "nets":
            nets, bad := parseExcludeNets(v)
            if bad != "" {
                r.badNets = bad
            }
            r.nets = append(r.nets, nets...)
        case "mode":
            if v == "any" { r.modeAny = true }
        case "verify_fcrdns", "fcrdns":
            if v == "1" || v == "true" || v == "yes" {
                r.verifyFcrdns = true
            }
        case "action":
            if v == "skip" || v == "skip_vhost_only" {
                r.action = v
            }
        }
    }
    return r
}

// logRawMax bounds the rule text Match / MatchNoDNS hand to log lines.
const logRawMax = 160

// minNetsBitsV4 / minNetsBitsV6 bound how wide one nets= entry may be. The
// file names partners' fetchers, not networks: a /8 typo, or a whole
// provider's range, would lift every vhost-wide challenge for everyone in it.
const (
    minNetsBitsV4 = 16
    minNetsBitsV6 = 32
)

// parseExcludeNets parses a nets= value: addresses or CIDRs separated by
// commas or spaces. It returns the prefixes (masked, IPv4-mapped IPv6
// unmapped) and the first entry it refused ("" when every entry parsed).
func parseExcludeNets(v string) ([]netip.Prefix, string) {
    var out []netip.Prefix
    for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
        var pfx netip.Prefix
        if strings.Contains(f, "/") {
            p, err := netip.ParsePrefix(f)
            if err != nil {
                return nil, f
            }
            if p.Addr().Is4In6() {
                bits := p.Bits() - 96
                if bits < 0 {
                    return nil, f
                }
                p = netip.PrefixFrom(p.Addr().Unmap(), bits)
            }
            pfx = p.Masked()
        } else {
            a, err := netip.ParseAddr(f)
            if err != nil || a.Zone() != "" {
                return nil, f
            }
            a = a.Unmap()
            pfx = netip.PrefixFrom(a, a.BitLen())
        }
        if (pfx.Addr().Is4() && pfx.Bits() < minNetsBitsV4) || (pfx.Addr().Is6() && pfx.Bits() < minNetsBitsV6) {
            return nil, f
        }
        out = append(out, pfx)
    }
    if len(out) == 0 {
        return nil, "(empty)"
    }
    return out, ""
}

// netsMatch reports whether ip falls in one of nets. An empty or unparsable
// ip never matches.
func netsMatch(nets []netip.Prefix, ip string) bool {
    a, err := netip.ParseAddr(strings.TrimSpace(ip))
    if err != nil {
        return false
    }
    a = a.Unmap().WithZone("")
    for _, p := range nets {
        if p.Contains(a) {
            return true
        }
    }
    return false
}

func allDigits(s string) bool {
    if s == "" { return false }
    for i := 0; i < len(s); i++ {
        if s[i] < '0' || s[i] > '9' { return false }
    }
    return true
}

// Match returns (action, reason, true) when a rule matches. It is the
// log-driven path (autoblock_sink, engine.isExcluded): asn / ptr are already
// resolved, and a verify_fcrdns=1 ptr condition is forward-confirmed live.
// ruleName is used to implement skip_vhost_only semantics.
func (ce *ChallengeExclude) Match(ip, host, ua, asn, ptr, ruleName string) (string, string, bool) {
    lz := excludeLookup{
        asnV: strings.ToLower(strings.TrimSpace(asn)), asnDone: true,
        ptrV: strings.ToLower(strings.TrimSpace(ptr)), ptrDone: true,
    }
    r, ok := ce.eval(ip, host, ua, &lz, ruleName, false)
    if !ok {
        return "", "", false
    }
    return r.action, r.logRaw, true
}

// MatchNoDNS is Match for the edge decision hot path (one call per request on
// a vhost under a vhost-wide challenge). Same rules, same evaluator, except:
//   - no DNS, ever: a rule whose ptr condition needs verify_fcrdns=1 cannot be
//     confirmed here, so the whole rule is skipped (in mode=any its other
//     conditions would otherwise match on their own, e.g. a spoofed UA).
//     FCrDNS crawlers are the bridge's good-bot exemption's job, verified off
//     the hot path. verify_fcrdns on a rule WITHOUT ptr= changes nothing, as
//     in Match;
//   - asn / ptr are lazy (asnFn / ptrFn, each called at most once, only for a
//     rule whose cheaper host / UA conditions have not already decided it;
//     either may be nil). The bridge serves ptr from the enrich cache.
// This is what lets an `asn=as32934; ua=*meta*` rule exempt Meta's link-preview
// crawlers (IPv6 2a03:2880::/32, no PTR at all, so FCrDNS can never verify
// them) from a vhost-wide challenge.
// ip is the client address, for nets= rules only (no DNS is done with it
// here; "" matches no nets= condition).
// It returns the matched rule's action and its raw text cut to logRawMax (for
// the caller's log: a generated AI rule holds up to 64 ranges).
func (ce *ChallengeExclude) MatchNoDNS(ip, host, ua string, asnFn, ptrFn func() string, ruleName string) (action, rule string, ok bool) {
    lz := excludeLookup{asnFn: asnFn, ptrFn: ptrFn}
    r, ok := ce.eval(ip, host, ua, &lz, ruleName, true)
    if !ok {
        return "", "", false
    }
    return r.action, r.logRaw, true
}

// excludeLookup resolves a request's ASN / PTR at most once, on first use.
type excludeLookup struct {
    asnFn, ptrFn     func() string
    asnV, ptrV       string
    asnDone, ptrDone bool
}

// The values are normalised (trimmed, lower-cased) once and kept, so a file
// with several asn= rules costs one lower-casing per request, not one per rule.
func (l *excludeLookup) asn() string {
    if !l.asnDone {
        l.asnDone = true
        if l.asnFn != nil {
            l.asnV = l.asnFn()
        }
        l.asnV = strings.ToLower(strings.TrimSpace(l.asnV))
    }
    return l.asnV
}

func (l *excludeLookup) ptr() string {
    if !l.ptrDone {
        l.ptrDone = true
        if l.ptrFn != nil {
            l.ptrV = l.ptrFn()
        }
        l.ptrV = strings.ToLower(strings.TrimSpace(l.ptrV))
    }
    return l.ptrV
}

// eval is THE rule evaluator behind Match and MatchNoDNS (one copy, so the log
// path and the serve path can never read the same file differently). It
// checks host, nets, ua, asn, ptr in that order and stops as soon as the rule is
// decided (mode=all: first failed condition; mode=any: first match), so the
// ASN / PTR lookups and any forward-confirm run only when they can matter.
func (ce *ChallengeExclude) eval(ip, host, ua string, lz *excludeLookup, ruleName string, noDNS bool) (*challengeExcludeRule, bool) {
    if ce == nil || len(ce.rules) == 0 {
        return nil, false
    }
    hostL := strings.ToLower(strings.TrimSpace(host))
    uaL := strings.ToLower(strings.TrimSpace(ua))
    rn := strings.ToUpper(strings.TrimSpace(ruleName))
    isVHostWide := rn == "CHALLENGE_VHOST" || rn == "CHALLENGE_SUSPICIOUS_VHOST_SCORE"

    for i := range ce.rules {
        r := &ce.rules[i]
        if r.action == "skip_vhost_only" && !isVHostWide {
            continue
        }
        if noDNS && r.ptr != "" && r.verifyFcrdns {
            continue
        }
        checks := 0
        matched, failed := false, false
        // step records one condition's outcome and reports whether the rule
        // is now decided.
        step := func(m bool) bool {
            checks++
            if m {
                matched = true
            } else {
                failed = true
            }
            if r.modeAny {
                return matched
            }
            return failed
        }
        decided := false
        if r.host != "" {
            decided = step(hostMatch(r.host, hostL))
        }
        if !decided && len(r.nets) > 0 {
            decided = step(netsMatch(r.nets, ip))
        }
        if !decided && r.ua != "" {
            decided = step(globMatch(r.ua, uaL))
        }
        if !decided && r.asn != "" {
            decided = step(asnMatch(r.asn, lz.asn()))
        }
        if !decided && r.ptr != "" {
            ptrL := lz.ptr()
            m := globMatch(r.ptr, ptrL)
            if m && goodbot.NotGoodBotPTR(ptrL) {
                m = false // refused below anyway: spend no forward-confirm on it
            }
            if m && r.verifyFcrdns {
                m = forwardConfirmPTR(ip, ptrL)
            }
            step(m)
        }
        if checks == 0 {
            continue
        }
        if (r.modeAny && matched) || (!r.modeAny && !failed) {
            // A rule that names a CLIENT (any ua / asn / ptr / nets condition, even
            // in mode=any) never exempts one of Google's user-triggered
            // fetchers (goodbot.NotGoodBotPTR): they fetch whatever URL a
            // user hands Google, with the user's own UA, from Google's own
            // ASN, so `ptr=*.google.com` or `asn=as15169; ua=*…*` would let
            // anyone through them. A rule with no client condition (a
            // per-vhost free pass) is about the site and stays. Asked only
            // from AS15169, where they live (an mmdb read; a ptr rule has
            // its PTR already), so other networks' rules fetch no PTR. The
            // PTR is the lazy one the rule uses: cache-only on the serve
            // path, so an IP whose PTR is not cached yet cannot be refused
            // (its first request or two; the cache fills in the background),
            // and none on the vhost uniqIP count, which passes no PTR by
            // design (vhostChallengeExemptClient: no DNS, no cache reads).
            if (r.ua != "" || r.asn != "" || r.ptr != "" || len(r.nets) > 0) && (r.ptr != "" || lz.asn() == "as15169") && goodbot.NotGoodBotPTR(lz.ptr()) {
                continue
            }
            return r, true
        }
    }
    return nil, false
}

// asnMatch compares an asn rule against the request's "asNNN" value. A pattern
// with no wildcard is an EXACT match: the generic substring fallback of
// globMatch made `asn=as714` (Apple) also match AS7140–AS7149, AS71400… —
// unrelated networks exempted from every challenge.
func asnMatch(pattern, value string) bool {
    pattern = strings.TrimSpace(strings.ToLower(pattern))
    value = strings.TrimSpace(strings.ToLower(value))
    if pattern == "" || value == "" {
        return false
    }
    if !strings.ContainsAny(pattern, "*?") {
        return pattern == value
    }
    return wildcardMatch(pattern, value)
}

// hostMatch compares a host rule against the request vhost. A pattern with no
// wildcard matches that host and its subdomains (host=shop.gr covers
// www.shop.gr), never an unrelated vhost that merely contains it (myshop.gr) —
// the substring fallback of globMatch did.
func hostMatch(pattern, value string) bool {
    pattern = strings.TrimSpace(strings.ToLower(pattern))
    value = strings.TrimSpace(strings.ToLower(value))
    if strings.IndexByte(value, ':') >= 0 {
        if h, _, err := net.SplitHostPort(value); err == nil {
            value = h
        }
    }
    value = strings.TrimSuffix(value, ".")
    if pattern == "" || value == "" {
        return false
    }
    if !strings.ContainsAny(pattern, "*?") {
        return value == pattern || strings.HasSuffix(value, "."+pattern)
    }
    return wildcardMatch(pattern, value)
}

// globMatch is a small, case-insensitive glob matcher for '*' and '?'.
// '*' matches any sequence (including empty) of ANY characters — '/' is not
// a separator here, since values are UA strings / hostnames, not paths.
// '?' matches exactly one character. If the pattern contains no wildcards,
// falls back to substring containment for convenience — used for ua= / ptr=;
// asn= and host= go through asnMatch / hostMatch, which do not.
func globMatch(pattern, value string) bool {
    pattern = strings.TrimSpace(strings.ToLower(pattern))
    value = strings.TrimSpace(strings.ToLower(value))
    if pattern == "" { return false }
    if !strings.ContainsAny(pattern, "*?") {
        return strings.Contains(value, pattern)
    }
    return wildcardMatch(pattern, value)
}

// wildcardMatch is the classic iterative '*'/'?' matcher with backtracking.
// O(len(pattern) * len(value)) worst case; both inputs are short here.
func wildcardMatch(pattern, value string) bool {
    pi, vi := 0, 0
    star, mark := -1, 0
    for vi < len(value) {
        if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == value[vi]) {
            pi++
            vi++
            continue
        }
        if pi < len(pattern) && pattern[pi] == '*' {
            star = pi
            mark = vi
            pi++
            continue
        }
        if star != -1 {
            pi = star + 1
            mark++
            vi = mark
            continue
        }
        return false
    }
    for pi < len(pattern) && pattern[pi] == '*' {
        pi++
    }
    return pi == len(pattern)
}

// VerifiedGoodBotName reports whether ip is a good bot per an operator
// `verify_fcrdns=1` PTR rule, and derives a display name for it. It considers ONLY
// rules that carry a ptr pattern AND require forward-confirmation — a ua/asn match
// is client-spoofable and grants no name here — so the answer is spoof-proof (the
// name is the registrable domain of the forward-CONFIRMED PTR). ua/asn conditions on
// such a rule are deliberately NOT required: a forward-confirmed PTR is definitive
// identity on its own, and this feeds a block EXEMPTION where erring toward "is a
// good bot" is the safe direction.
//
// ptr is the caller-resolved reverse-DNS name (the caller owns the cache; this does
// no reverse lookup). The forward-confirm depends only on (ip, ptr), so at most ONE
// is done per call regardless of how many globs match; a glob candidate spends one
// unit of *budget before it, letting a caller bound total DNS across a batch (nil
// budget = unbounded). Returns ("", false) when no fcrdns ptr rule confirms.
func (ce *ChallengeExclude) VerifiedGoodBotName(ip, ptr string, budget *int) (string, bool) {
    if ce == nil || len(ce.rules) == 0 {
        return "", false
    }
    ptrL := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(ptr, ".")))
    if ptrL == "" || goodbot.NotGoodBotPTR(ptrL) {
        return "", false
    }
    // Cheap glob pre-filter (NO DNS): does ANY verify_fcrdns PTR rule match? Once one
    // does there is nothing to gain by testing the rest — the confirm is keyed on
    // (ip, ptr), so overlapping globs must never each re-run the identical lookup.
    matched := false
    for _, r := range ce.rules {
        if r.verifyFcrdns && r.ptr != "" && globMatch(r.ptr, ptrL) {
            matched = true
            break
        }
    }
    if !matched {
        return "", false
    }
    // One budgeted forward-confirm for this (ip, ptr).
    if budget != nil {
        if *budget <= 0 {
            return "", false
        }
        *budget--
    }
    if forwardConfirmPTR(ip, ptrL) {
        return registrableDomain(ptrL), true
    }
    return "", false // matched a glob but failed forward-confirm (spoofed PTR)
}

// registrableDomain derives a good bot's display NAME from its forward-confirmed PTR
// host: the last two dotted labels — crawl.ahrefs.com → ahrefs.com,
// x.y.googlebot.com → googlebot.com. It is a LABEL only (the forward-confirm is what
// makes the tag trustworthy, not this string), so it is intentionally not
// public-suffix-aware; a crawler on a multi-label eTLD (rare) yields the eTLD,
// harmless for display.
func registrableDomain(host string) string {
    host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
    if host == "" {
        return ""
    }
    labels := strings.Split(host, ".")
    if len(labels) <= 2 {
        return host
    }
    return strings.Join(labels[len(labels)-2:], ".")
}

// forwardConfirmPTR is the FCrDNS check eval and VerifiedGoodBotName use. A
// var only so a test can run the real evaluator without DNS
// (TestVerify_RealRuleFile); production never reassigns it.
var forwardConfirmPTR = forwardConfirmPTRDNS

// forwardConfirmPTRDNS verifies FCrDNS: resolve PTR hostname and ensure it maps back to ip.
func forwardConfirmPTRDNS(ip, ptrName string) bool {
    ip = strings.TrimSpace(ip)
    ptrName = strings.TrimSuffix(strings.TrimSpace(ptrName), ".")
    if ip == "" || ptrName == "" { return false }

    ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
    defer cancel()

    ips, err := net.DefaultResolver.LookupHost(ctx, ptrName)
    if err != nil { return false }
    for _, got := range ips {
        if strings.TrimSpace(got) == ip {
            return true
        }
    }
    return false
}

package wpsweep

import (
	"strconv"
	"strings"
)

// CompareVersions orders two plugin versions the way PHP's version_compare
// does (what WordPress uses): numeric parts as numbers, and
// dev < alpha < beta < rc < a number < pl.
func CompareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		switch {
		case i >= len(pa):
			return -compareToEnd(pb[i])
		case i >= len(pb):
			return compareToEnd(pa[i])
		}
		if c := comparePart(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	return 0
}

func isNum(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

func versionParts(v string) []string {
	var out []string
	cur := ""
	flush := func() {
		if cur != "" {
			out = append(out, cur)
			cur = ""
		}
	}
	for _, r := range strings.ToLower(strings.TrimSpace(v)) {
		switch {
		case r >= '0' && r <= '9':
			if cur != "" && !isNum(cur) {
				flush()
			}
			cur += string(r)
		case r >= 'a' && r <= 'z':
			if isNum(cur) {
				flush()
			}
			cur += string(r)
		default:
			flush()
		}
	}
	flush()
	return out
}

// wordRank: a word's place; a number is 5.
func wordRank(s string) int {
	switch {
	case isNum(s):
		return 5
	case s == "dev":
		return 1
	case s == "alpha" || s == "a":
		return 2
	case s == "beta" || s == "b":
		return 3
	case s == "rc":
		return 4
	case s == "pl" || s == "p":
		return 6
	}
	return 0
}

// compareToEnd: a further part against none (1.0.1 > 1.0, 1.0-rc < 1.0).
func compareToEnd(p string) int {
	if wordRank(p) >= 5 {
		return 1
	}
	return -1
}

func comparePart(a, b string) int {
	if isNum(a) && isNum(b) {
		na, ea := strconv.ParseUint(a, 10, 64)
		nb, eb := strconv.ParseUint(b, 10, 64)
		if ea != nil || eb != nil {
			return strings.Compare(a, b)
		}
		switch {
		case na < nb:
			return -1
		case na > nb:
			return 1
		}
		return 0
	}
	switch ra, rb := wordRank(a), wordRank(b); {
	case ra < rb:
		return -1
	case ra > rb:
		return 1
	}
	return 0
}

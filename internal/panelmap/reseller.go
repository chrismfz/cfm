package panelmap

import (
	"bufio"
	"os"
	"sort"
	"strings"
)

// cPanel's reseller files. Package vars so tests can point them at fixtures.
var (
	// TrueUserOwnersPath lists "account: owner", one line per account.
	TrueUserOwnersPath = "/etc/trueuserowners"
	// ResellersPath lists "reseller:acl,acl,…", one line per reseller.
	ResellersPath = "/var/cpanel/resellers"
)

// ResellerAccounts returns the cPanel accounts a reseller answers for: every
// account cPanel says they own, plus their own. Sorted.
//
// It is a scope boundary, so it fails closed: nil for "root" (root owns the
// accounts no reseller has, and has the admin login), for a user WHM does not
// list as a reseller, and when either file cannot be read whole.
func ResellerAccounts(reseller string) []string {
	reseller = strings.ToLower(strings.TrimSpace(reseller))
	if reseller == "" || reseller == "root" {
		return nil
	}
	listed := false
	if !eachPair(ResellersPath, func(name, _ string) {
		if name == reseller {
			listed = true
		}
	}) || !listed {
		return nil
	}
	accounts := map[string]struct{}{reseller: {}}
	if !eachPair(TrueUserOwnersPath, func(account, owner string) {
		if owner == reseller && account != "root" {
			accounts[account] = struct{}{}
		}
	}) {
		return nil
	}
	out := make([]string, 0, len(accounts))
	for a := range accounts {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// eachPair calls fn(key, value) for every "key: value" line, both lowercased.
// It reports false when the file could not be read to its end.
func eachPair(path string, fn func(key, value string)) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if k = strings.ToLower(strings.TrimSpace(k)); ok && k != "" {
			fn(k, strings.ToLower(strings.TrimSpace(v)))
		}
	}
	return sc.Err() == nil
}

// DomainsOf returns the domains of each account, read in one pass per file:
// /etc/userdatadomains, and /etc/userdomains for an account the first does not
// name. An account with no domain is absent.
func DomainsOf(accounts []string) map[string][]string {
	out := map[string][]string{}
	fill := func(path string, userDataDomains bool, want map[string]struct{}) {
		if len(want) == 0 {
			return
		}
		seen := map[string]struct{}{}
		scanFile(path, userDataDomains, func(host, owner string) {
			if _, ok := want[owner]; !ok {
				return
			}
			if _, dup := seen[owner+"\x00"+host]; dup {
				return
			}
			seen[owner+"\x00"+host] = struct{}{}
			out[owner] = append(out[owner], host)
		})
	}
	want := hostSet(accounts)
	fill(UserDataDomainsPath, true, want)
	missing := map[string]struct{}{}
	for a := range want {
		if len(out[a]) == 0 {
			missing[a] = struct{}{}
		}
	}
	fill(UserDomainsPath, false, missing)
	return out
}

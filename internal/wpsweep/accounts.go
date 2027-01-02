package wpsweep

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Where a panel lists its accounts, one entry each; vars for tests.
var (
	passwdPath = "/etc/passwd"
	panelDirs  = []string{"/var/cpanel/users", "/usr/local/directadmin/data/users"}
)

// hostingAccounts lists the node's hosting accounts: the panel's, or without
// a panel the login accounts with a home under /home*. account_forensics
// checks each again before it reads it.
func hostingAccounts() ([]string, error) {
	raw, err := os.ReadFile(passwdPath)
	if err != nil {
		return nil, err
	}
	var panel map[string]bool
	for _, d := range panelDirs {
		ents, err := os.ReadDir(d)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		panel = map[string]bool{}
		for _, e := range ents {
			panel[e.Name()] = true
		}
		break
	}
	var out []string
	for _, ln := range strings.Split(string(raw), "\n") {
		f := strings.Split(ln, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || uid < 500 || uid >= 65534 || filepath.Base(f[5]) != f[0] {
			continue
		}
		if panel != nil && !panel[f[0]] || panel == nil && !strings.HasPrefix(f[5], "/home") {
			continue
		}
		out = append(out, f[0])
	}
	sort.Strings(out)
	return out, nil
}

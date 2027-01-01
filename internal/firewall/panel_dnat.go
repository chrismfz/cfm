package firewall

import (
	"errors"
	"io/fs"
	"os"
)

// PanelDNATMapping describes one cPanel/DirectAdmin panel DNAT port mapping.
type PanelDNATMapping struct {
	From int
	To   int
}

// PanelDNATMappings returns every panel mapping CFM knows, in nft rule order. What is
// installed on this node is ActivePanelDNATMappings.
func PanelDNATMappings() []PanelDNATMapping {
	return []PanelDNATMapping{
		{From: 2082, To: 12082},
		{From: 2083, To: 12083},
		{From: 2086, To: 12086},
		{From: 2087, To: 12087},
		{From: 2095, To: 12095},
		{From: 2096, To: 12096},
		{From: directAdminPort, To: 12222},
	}
}

const directAdminPort = 2222

// The user agents of the daemon's own question to the redirected panel ports
// (internal/dnat/panel_front_door.go), as a program and as a browser. Here for
// the packages that have to know it again: the challenge server shows it the
// page, and cfm-edge.conf and edge_health leave it out of the visitors.
const (
	PanelFrontDoorUA        = "cfm-panel-front-door/1"
	PanelFrontDoorBrowserUA = "Mozilla/5.0 (X11; Linux x86_64) " + PanelFrontDoorUA
)

// Where the panels live; vars for tests.
var (
	cpanelRoot      = "/usr/local/cpanel"
	directAdminRoot = "/usr/local/directadmin"
)

// ActivePanelDNATMappings is what this node redirects: all of them, but for
// DirectAdmin's port on a cPanel node without DirectAdmin. Nothing listens
// behind it there, and a redirect with its accept opened it to strangers only
// (34,000 requests in a week on the fleet). In doubt (neither panel found, or
// the path cannot be read) the port stays: to lose a real DirectAdmin's is worse.
func ActivePanelDNATMappings() []PanelDNATMapping {
	all := PanelDNATMappings()
	if _, err := os.Stat(cpanelRoot); err != nil {
		return all
	}
	if _, err := os.Stat(directAdminRoot); !errors.Is(err, fs.ErrNotExist) {
		return all
	}
	active := all[:0]
	for _, m := range all {
		if m.From != directAdminPort {
			active = append(active, m)
		}
	}
	return active
}

// ServedPanelDNATMappings is the redirected ports that a panel of this node stands behind: what can be asked
// whether it answers. Unlike ActivePanelDNATMappings, doubt leaves out: a node without cPanel has nobody on its ports.
func ServedPanelDNATMappings() []PanelDNATMapping {
	_, cErr := os.Stat(cpanelRoot)
	_, dErr := os.Stat(directAdminRoot)
	var served []PanelDNATMapping
	for _, m := range PanelDNATMappings() {
		if m.From == directAdminPort && dErr == nil || m.From != directAdminPort && cErr == nil {
			served = append(served, m)
		}
	}
	return served
}

// SetPanelRootsForTest points the two at other paths, until the returned func is called.
func SetPanelRootsForTest(cpanel, directAdmin string) func() {
	c, d := cpanelRoot, directAdminRoot
	cpanelRoot, directAdminRoot = cpanel, directAdmin
	return func() { cpanelRoot, directAdminRoot = c, d }
}

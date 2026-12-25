// Package logingeo answers "where did this login come from?" for the
// detectors that keep a per-principal login history: the mail hijack check
// (internal/mailtraffic, per mailbox) and the account takeover detector
// (internal/detectors/takeover, per cPanel account). One lookup and one
// list of corporate gateways, so the two never place the same address in two
// different countries.
package logingeo

import (
	"sync"

	"cfm/internal/enrich"
)

var (
	once sync.Once
	enr  *enrich.Enricher
)

// Lookup resolves an IP to its ISO country ("" when unknown) and ASN (0 when
// unknown), from the node's GeoIP databases, opened lazily on first use.
// Callers keep their own var pointing at it so tests stub it.
func Lookup(ip string) (string, uint) {
	once.Do(func() { enr, _ = enrich.New(enrich.DefaultDirs()...) })
	if enr == nil {
		return "", 0
	}
	r := enr.LookupGeoFast(ip)
	return r.CountryISO, r.ASN
}

// gatewayASNs are corporate security gateways (SASE / secure web gateways):
// a company sends its staff's traffic out through the vendor's nearest point
// of presence, which geolocates anywhere (orion, Oct 2026:
// larrynail@aspirephysiciansolutions.com read from a US phone, the French
// office and Netskope exits in IN and UG — paged as a hijack every few hours).
// A paid enterprise tenant, not a VPN anyone can buy: a login through one has
// no country to judge. ASNs checked on RIPEstat (Oct 2026).
var gatewayASNs = map[uint]bool{
	55256: true,                           // Netskope
	53813: true, 62044: true, 22616: true, // Zscaler
	36692: true, // Cisco Umbrella
}

// GatewayASN reports a corporate security gateway's network: its exits'
// countries say nothing about where the person is.
func GatewayASN(asn uint) bool { return gatewayASNs[asn] }

// roamingASNs are access networks whose addresses geolocate to where the
// NETWORK is, not to where the person is:
//   - Starlink: one customer's address changes country with the ground station
//     and the GeoIP database (titan, Dec 2026: one mailbox read as GR,
//     IS and US in one hour, all three AS14593);
//   - Airalo, a travel eSIM: the phone leaves through the vendor's own exit
//     (titan, Dec 2026: a Greek customer in "AT").
//
// Unlike a corporate gateway anyone can buy one, and proxy pools have Starlink
// exits (earth, 14 Dec 2026: one login of the pool behind that
// month's stolen mailbox). So such a login is only no COUNTRY; it is still an address of its
// own, and whoever uses this list keeps every other rule. Most travel eSIMs
// leave through an ordinary operator's network and cannot be listed. Add one
// when a node has seen it, with its ASN checked on RIPEstat (these: Dec 2026).
var roamingASNs = map[uint]bool{
	14593:  true, // Starlink
	209942: true, // Airalo
}

// RoamingASN reports a satellite or travel-eSIM network: its country is not
// evidence that the person is there.
func RoamingASN(asn uint) bool { return roamingASNs[asn] }

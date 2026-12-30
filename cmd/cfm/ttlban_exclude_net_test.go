package main

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/proxyipfilter"
)

type excludeSetsBE struct {
	firewall.Backend
	sets map[string][]string
}

func (b excludeSetsBE) ListSetElementsTimed(set string) ([]firewall.SetElementTimed, error) {
	var out []firewall.SetElementTimed
	for _, e := range b.sets[set] {
		out = append(out, firewall.SetElementTimed{Elem: e})
	}
	return out, nil
}

// The TTL restore's exclude for an IPv6 client /64: any address of it in an
// allow or ignore set, cfm.ignore or IGNORE_NETS keeps it from coming back
// (the firewall's own guard cannot see those yet at boot).
func TestTTLBanExcludeNetSources(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cfm.ignore"), []byte("2001:db8:3:4::9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), []byte("[global]\nIGNORE_NETS = 2001:db8:5:6:8000::/65\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	be := excludeSetsBE{sets: map[string][]string{"allow_ext_v6_hosts": {"2001:db8:1:2::77"}}}
	host, nets := ttlBanExclude(be, dir)
	for p, want := range map[string]bool{
		"2001:db8:1:2::/64": true, // a fleet-allowed host inside
		"2001:db8:3:4::/64": true, // cfm.ignore
		"2001:db8:5:6::/64": true, // IGNORE_NETS
		"2001:db8:7:8::/64": false,
	} {
		if got := nets(netip.MustParsePrefix(p)); got != want {
			t.Errorf("exclude %s = %v, want %v", p, got, want)
		}
	}
	if !host(net.ParseIP("2001:db8:1:2::77")) || host(net.ParseIP("2001:db8:1:2::78")) {
		t.Error("the host exclude is exact")
	}
}

// The exclude reads the ignore list as the daemon applies it: a line the list
// skips (too wide, over) must not free every saved ban, and an IGNORE feed
// counts as cfm.ignore does.
func TestTTLBanExcludeIgnoreList(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	proxyipfilter.PrepareNoBanFeed("MYIGNORE", []string{"192.0.2.50"}, []string{"2001:db8:9:9::7"}).Publish()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cfm.ignore"), []byte("0.0.0.0/0\n203.0.113.5 until=2020-01-01T00:00:00Z\n203.0.113.6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host, nets := ttlBanExclude(excludeSetsBE{}, dir)
	for ip, want := range map[string]bool{"198.51.100.1": false, "203.0.113.5": false, "203.0.113.6": true, "192.0.2.50": true} {
		if got := host(net.ParseIP(ip)); got != want {
			t.Errorf("exclude %s = %v, want %v", ip, got, want)
		}
	}
	if !nets(netip.MustParsePrefix("2001:db8:9:9::/64")) {
		t.Error("a /64 ban that holds an address of an IGNORE feed is restored")
	}
}

// A cfm.allow / cfm.ignore line whose until= has passed keeps no ban from
// being restored; one still in force does.
func TestTTLBanExcludeSkipsExpiredLines(t *testing.T) {
	past := " until=" + time.Now().Add(-time.Hour).UTC().Format(time.RFC3339) + "\n"
	future := " until=" + time.Now().Add(time.Hour).UTC().Format(time.RFC3339) + "\n"
	dir := t.TempDir()
	for name, body := range map[string]string{
		"cfm.allow":  "192.0.2.1" + past + "198.51.100.0/28" + past + "192.0.2.2" + future + "192.0.2.3 ttl=1h\n",
		"cfm.ignore": "192.0.2.11" + past + "2001:db8:1:2::9" + past + "192.0.2.12" + future + "2001:db8:3:4::9 ttl=1h\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	host, nets := ttlBanExclude(excludeSetsBE{}, dir)
	for ip, want := range map[string]bool{
		"192.0.2.1": false, "198.51.100.5": false, "192.0.2.2": true, "192.0.2.3": true,
		"192.0.2.11": false, "192.0.2.12": true,
	} {
		if got := host(net.ParseIP(ip)); got != want {
			t.Errorf("exclude %s = %v, want %v", ip, got, want)
		}
	}
	for p, want := range map[string]bool{"2001:db8:1:2::/64": false, "2001:db8:3:4::/64": true} {
		if got := nets(netip.MustParsePrefix(p)); got != want {
			t.Errorf("exclude %s = %v, want %v", p, got, want)
		}
	}
}

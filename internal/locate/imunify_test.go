package locate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeImunify puts imunify360-agent (answering from files: byip-<ip>.out,
// list.out) and an always-active systemctl first in PATH.
func fakeImunify(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	agent := fmt.Sprintf(`#!/bin/sh
d=%q
case "$*" in
*--by-ip*) ip=$(echo "$*" | sed 's/.*--by-ip \([^ ]*\).*/\1/'); case "$ip" in *:*/64) ip=$(echo "$ip" | tr / _);; *:*) echo '{"warnings":["Supported only ipv6 /64 networks"]}'; exit 3;; esac; f="$d/byip-$ip.out"; [ -f "$f" ] && cat "$f" || echo '{"items":[]}';;
*--limit*) [ -f "$d/list.out" ] || exit 1; cat "$d/list.out";;
esac
`, dir)
	for name, body := range map[string]string{"imunify360-agent": agent, "systemctl": "#!/bin/sh\nexit 0\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil { // #nosec G306 -- test helper must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func item(ip, purpose string) string {
	return fmt.Sprintf(`{"ip":%q,"purpose":%q}`, ip, purpose)
}

// One query: an unreadable --by-ip answer (a warning on stderr comes back
// with the JSON) goes on to the list, as a miss does.
func TestSearchImunify_UnreadableByIPFallsBackToList(t *testing.T) {
	fakeImunify(t, map[string]string{
		"byip-1.2.3.4.out": "WARNING: deprecated\n" + `{"items":[` + item("1.2.3.4", "drop") + `]}`,
		"list.out":         `{"items":[` + item("1.2.3.0/24", "drop") + `]}`,
	})
	locs, _, why := searchImunify(context.Background(), []*query{mustQuery(t, "1.2.3.4")})
	if why != "" || len(locs) != 1 || len(locs[0]) != 1 || locs[0][0].Match != "1.2.3.0/24" {
		t.Fatalf("locs %+v why %q", locs, why)
	}
}

// imunify takes an IPv6 address only as its /64 (exit 3 for the address), and
// the answer is matched against the address.
func TestSearchImunify_IPv6AsksForThe64(t *testing.T) {
	fakeImunify(t, map[string]string{
		"byip-2001:db8:1:2::_64.out": `{"items":[` + item("2001:db8:1:2::/64", "captcha") + `]}`,
		"list.out":                   `{"items":[]}`,
	})
	for ip, want := range map[string]int{"2001:db8:1:2::7": 1, "2001:db8:1:3::7": 0} {
		locs, _, why := searchImunify(context.Background(), []*query{mustQuery(t, ip)})
		if why != "" || len(locs) != 1 || len(locs[0]) != want {
			t.Errorf("%s: locs %+v why %q, want %d", ip, locs, why, want)
		}
	}
}

// One query whose list cannot be read says so: a covering subnet that
// --by-ip does not show would read as not listed.
func TestSearchImunify_SingleQueryNamesAnUnreadList(t *testing.T) {
	fakeImunify(t, nil)
	if _, _, why := searchImunify(context.Background(), []*query{mustQuery(t, "1.2.3.4")}); why == "" {
		t.Error("an unread list was reported as a clean miss")
	}
}

// Many queries read the list once; a list at the cap may be missing entries,
// so each query is also asked --by-ip and the answers merged.
func TestSearchImunify_CappedListAsksEachQuery(t *testing.T) {
	var entries []string
	for i := 0; i < imunifyListCap-1; i++ {
		entries = append(entries, item(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "drop"))
	}
	entries = append(entries, item("1.2.3.4", "white"))
	fakeImunify(t, map[string]string{
		"list.out":         `{"items":[` + strings.Join(entries, ",") + `]}`,
		"byip-1.2.3.4.out": `{"items":[` + item("1.2.3.4", "white") + "," + item("1.2.3.4", "drop") + `]}`,
		"byip-5.6.7.8.out": "not json",
	})
	qs := []*query{mustQuery(t, "1.2.3.4"), mustQuery(t, "5.6.7.8"), mustQuery(t, "9.9.9.9")}
	locs, skip, why := searchImunify(context.Background(), qs)
	if why != "" {
		t.Fatalf("why %q", why)
	}
	if got := sources(locs[0]); got != "imunify360:white:1.2.3.4 imunify360:drop (BLACK):1.2.3.4" {
		t.Errorf("1.2.3.4: %q (want the list's white entry once, plus --by-ip's drop)", got)
	}
	if len(locs[2]) != 0 || skip[2] != "" {
		t.Errorf("9.9.9.9: %+v skip %q", locs[2], skip[2])
	}
	if !strings.Contains(skip[1], "unreadable output") {
		t.Errorf("5.6.7.8 skip = %q, want the unreadable --by-ip answer named", skip[1])
	}
}

// imunify reports netmask as the mask itself (4294967295 for one IPv4
// address), and writes networks as "addr/len" in ip. Taking the mask as a
// prefix length made every IPv4 entry "addr/4294967295", which parses as
// nothing: no IPv4 entry was ever found.
func TestImunifyEntryString(t *testing.T) {
	for _, c := range []struct {
		ip      string
		netmask int64
		want    string
	}{
		{"198.51.100.1", 4294967295, "198.51.100.1"},
		{"198.51.100.0", 4294967040, "198.51.100.0/24"},
		{"198.51.100.1", 0, "198.51.100.1"},
		{"198.51.100.0", 24, "198.51.100.0/24"}, // a length, as some outputs give it
		{"198.51.100.1", 32, "198.51.100.1"},
		{"2001:db8:1:2::/64", -1, "2001:db8:1:2::/64"},
		{"198.51.100.1", 12345, "198.51.100.1"},    // not a mask
		{"198.51.100.1", 64, "198.51.100.1"},       // past IPv4's width
		{"2001:db8::1", 4294967295, "2001:db8::1"}, // an IPv4 mask on an IPv6 address
		{"2001:db8:1:2::", 64, "2001:db8:1:2::/64"},
	} {
		if got := imunifyEntryString(c.ip, c.netmask); got != c.want {
			t.Errorf("imunifyEntryString(%q, %d) = %q, want %q", c.ip, c.netmask, got, c.want)
		}
	}

	// The documented JSON shape, IPv6 netmask included (past int64).
	raw := []byte(`{"items":[{"ip":"198.51.100.1","netmask":4294967295,"network_address":3325256705,"purpose":"drop"},` +
		`{"ip":"2001:db8:1:2::/64","netmask":340282366920938463444927863358058659840,"purpose":"drop"}]}`)
	locs := matchImunifyItems(parseImunifyList(raw), []*query{mustQuery(t, "198.51.100.1"), mustQuery(t, "2001:db8:1:2::7")})
	if len(locs[0]) != 1 || locs[0][0].Match != "198.51.100.1" {
		t.Errorf("IPv4 host entry: %+v", locs[0])
	}
	if len(locs[1]) != 1 || locs[1][0].Match != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 /64 entry: %+v", locs[1])
	}
}

// An object without an "items" array is unreadable, not an empty list: read
// as empty, it would say that imunify lists nothing, and an unblock would
// skip the deletes.
func TestParseImunifyList_ObjectWithoutItems(t *testing.T) {
	for _, raw := range []string{`{"result":"error","messages":["x"]}`, `{"items":null}`, `{"items":{}}`, `"items"`} {
		if items := parseImunifyList([]byte(raw)); items != nil {
			t.Errorf("%s parsed as %+v, want unreadable", raw, items)
		}
	}
	for _, raw := range []string{`{"items":[]}`, `{"Items":[]}`, `[]`} {
		if items := parseImunifyList([]byte(raw)); items == nil {
			t.Errorf("%s read as unreadable, want an empty list", raw)
		}
	}
}

// A list read may be missing entries when it reached the cap, says it holds
// more than it returned, or has entries without an address or a purpose;
// an entry's address can also come as the numeric network_address.
func TestImunifyIncomplete(t *testing.T) {
	for raw, want := range map[string]string{
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"}],"max_count":1}`:                                                      "",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"}]}`:                                                                    "",
		`[{"ip":"10.0.0.1","purpose":"drop"}]`:                                                                              "",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"}],"max_count":3}`:                                                      "it holds 3 entries, 1 returned",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"},{"purpose":"drop"}]}`:                                                 "1 of its entries unreadable",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"},{"ip":"10.0.0.2"}]}`:                                                  "1 of its entries unreadable",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"},{"ip":null,"network_address":null,"country":"BO","purpose":"drop"}]}`: "",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"},{"ip":"junk","country":"BO","purpose":"drop"}]}`:                      "1 of its entries unreadable",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"},{"country":{"code":"CN"},"purpose":"drop"}]}`:                         "",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"},{"ip":null,"type":"country","purpose":"drop"}]}`:                      "",
		`{"items":[{"ip":"10.0.0.1","purpose":"drop"},{"type":"country","purpose":"white"}]}`:                               "",
		`{"items":[{"network_address":167772161,"netmask":4294967295,"purpose":"drop"}]}`:                                   "",
	} {
		items := parseImunifyList([]byte(raw))
		if got := imunifyIncomplete([]byte(raw), items); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
	items := parseImunifyList([]byte(`{"items":[{"network_address":167772161,"netmask":4294967295,"purpose":"drop"}]}`))
	if len(items) != 1 || items[0].IP != "10.0.0.1" {
		t.Errorf("numeric network_address: %+v", items)
	}
}

// Many queries against a list that says it holds more than it returned are
// asked --by-ip too, as at the cap.
func TestSearchImunify_ShortListAsksEachQuery(t *testing.T) {
	fakeImunify(t, map[string]string{
		"list.out":         `{"items":[` + item("10.0.0.1", "drop") + `],"max_count":2}`,
		"byip-1.2.3.4.out": `{"items":[` + item("1.2.3.4", "drop") + `]}`,
	})
	locs, skip, why := searchImunify(context.Background(), []*query{mustQuery(t, "1.2.3.4"), mustQuery(t, "10.0.0.1")})
	if why != "" || len(locs[0]) != 1 || len(locs[1]) != 1 || skip[0] != "" {
		t.Errorf("locs %+v skip %q why %q", locs, skip, why)
	}
}

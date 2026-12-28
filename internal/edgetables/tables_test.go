package edgetables

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func sample() *Tables {
	h := Head{Enforce, 1700000000}
	return &Tables{
		Seq: 7, Written: 1700000005,
		Bans:     &Addrs{h, map[string]int64{"203.0.113.9": 1700000100, "203.0.113.10": 0, "2001:db8:0:1::/64": 5, "2001:db8::1": 9, "2001:db8::/64": 0}},
		Denies:   &Denies{Head{Log, 1}, map[string]int64{"ZZ": 0, "AA": 5}, map[string]int64{"64500": 0, "4294967295": 9}, map[string]int64{"198.51.100.0/24": 0, "0.0.0.0/0": 1, "198.51.100.0/25": 0, "2001:db8::/32": 3}},
		Policies: &Policies{h, map[string]Policy{"00ab00ff": {"deny", false, 0}, "deadbeef": {"challenge_v2", true, 44}}},
		Lockdown: &Hosts{Head{Enforce, 3}, map[string]int64{"example.com": 9, "www.example.com": 9}},
		Revoked:  &Addrs{h, map[string]int64{"192.0.2.4": 8}},
		UA:       &UARules{h, map[string]UARule{"badbot": {"block", 9}, "curl": {"throttle", 8}}},
	}
}

func TestRoundTrip(t *testing.T) {
	for _, in := range []*Tables{sample(), {}, {Bans: &Addrs{Until: map[string]int64{}}}} {
		b, left := in.Encode()
		out, err := Decode(b)
		if err != nil || left != 0 || !reflect.DeepEqual(in, out) {
			t.Errorf("left %d, %v\n in %+v\nout %+v", left, err, in, out)
		}
	}
	// a list that is not there is not an empty one
	b, _ := (&Tables{}).Encode()
	if o, _ := Decode(b); o.Bans != nil || o.UA != nil {
		t.Error("an absent list came back")
	}
}

// The bytes are the contract with cfm-edge's reader (its modules/cfm_tables has
// the same two files): what this package writes, and the answers to it. -update
// writes the first anew.
var update = flag.Bool("update", false, "write scripts/tests/fixtures/edge_tables.bin")

func TestFixture(t *testing.T) {
	const bin = "../../scripts/tests/fixtures/edge_tables.bin"
	b, _ := sample().Encode()
	if *update {
		if err := os.WriteFile(bin, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(bin)
	if err != nil || !bytes.Equal(b, want) {
		t.Fatalf("not the fixture's bytes (%v): cfm-edge's reader has the old ones", err)
	}
	tb, err := Decode(want)
	if err != nil {
		t.Fatal(err)
	}
	q, err := os.ReadFile("../../scripts/tests/fixtures/edge_tables.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for l := range strings.Lines(string(q)) {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(l, "#") || f[0] != "ban" && f[0] != "revoked" {
			continue // the rest is asked of the edge only
		}
		now, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			t.Fatalf("%q", l)
		}
		find, a := (*Addrs).Find, tb.Bans
		if f[0] == "revoked" {
			find, a = (*Addrs).At, tb.Revoked
		}
		key, _ := find(a, netip.MustParseAddr(f[2]), now)
		got := "no"
		if key != "" {
			got = a.Mode.String()
			if strings.Contains(key, "/") {
				got += "/64"
			}
		}
		if got != f[3] {
			t.Errorf("%q: %s", strings.TrimSpace(l), got)
		}
		n++
	}
	if n < 15 {
		t.Errorf("only %d questions", n)
	}
}

func TestEncodeLeavesOut(t *testing.T) {
	in := &Tables{
		Bans:     &Addrs{Until: map[string]int64{"x": 0, "192.0.2.0/24": 0, "2001:db8::/48": 0, "::ffff:192.0.2.1": 5, "192.0.2.1": 9}},
		Denies:   &Denies{Country: map[string]int64{"gr": 0, "GRC": 0}, ASN: map[string]int64{"0": 0, "a": 0, "4294967296": 0}, Net: map[string]int64{"192.0.2.77/24": 0, "nope": 0}},
		Policies: &Policies{ByID: map[string]Policy{"zz": {"deny", false, 0}, "0000000A": {"deny", false, 0}, "0000000a": {"allow", false, 0}, "0000000b": {"", false, 0}}},
		Lockdown: &Hosts{Until: map[string]int64{"": 0, string(make([]byte, MaxString+1)): 0}},
		UA:       &UARules{Rules: map[string]UARule{"a": {"allow", 1}}},
	}
	b, left := in.Encode()
	out, err := Decode(b)
	if err != nil || left != 3+2+3+1+4+2+1 {
		t.Fatalf("left %d, %v", left, err)
	}
	if len(out.Bans.Until) != 1 || out.Bans.Until["192.0.2.1"] != 9 { // two spellings: the longer
		t.Errorf("bans %v", out.Bans.Until)
	}
	if _, ok := out.Denies.Net["192.0.2.0/24"]; !ok || len(out.Denies.Net) != 1 {
		t.Errorf("nets %v", out.Denies.Net)
	}
}

func reseal(b []byte) []byte {
	clear(b[offSum : offSum+32])
	s := sha256.Sum256(b)
	copy(b[offSum:], s[:])
	return b
}

// Every byte of a file means something: one changed under a good checksum is
// another content or a refusal, never the same answer or a panic.
func TestDecodeEveryByte(t *testing.T) {
	good, _ := sample().Encode()
	want, _ := Decode(good)
	for i := range good {
		if i >= offSum && i < offSum+32 {
			continue
		}
		for _, x := range []byte{1, 0x80, 0xff} {
			b := bytes.Clone(good)
			b[i] ^= x
			if _, err := Decode(b); err == nil {
				t.Fatalf("byte %d: the checksum let it through", i)
			}
			if got, err := Decode(reseal(b)); err == nil && reflect.DeepEqual(got, want) {
				t.Fatalf("byte %d changed and nothing with it", i)
			}
		}
	}
	for n := range good {
		if _, err := Decode(good[:n]); err == nil {
			t.Fatalf("%d bytes of the file were accepted", n)
		}
	}
}

func TestSameLists(t *testing.T) {
	a, _ := sample().Encode()
	x := sample()
	x.Seq, x.Written, x.Bans.Confirmed, x.UA.Confirmed = 99, 99, 99, 99
	b, _ := x.Encode()
	if !SameLists(a, b) {
		t.Error("a renewal is a change")
	}
	x.UA.Mode = Log
	c, _ := x.Encode()
	x = sample()
	x.Bans.Until["203.0.113.10"] = 1
	d, _ := x.Encode()
	if SameLists(a, c) || SameLists(a, d) || SameLists(a, nil) {
		t.Error("a change is none")
	}
}

func TestFind(t *testing.T) {
	a := sample().Bans
	for ip, want := range map[string]string{
		"203.0.113.10": "203.0.113.10", "::ffff:203.0.113.10": "203.0.113.10", "203.0.113.11": "",
		"2001:db8:0:0:9::9": "2001:db8::/64", "2001:db8:0:1::7": "", // that /64 has expired
		"2001:db8:0:2::1": "",
	} {
		if got, _ := a.Find(netip.MustParseAddr(ip), 1700000050); got != want {
			t.Errorf("%s: %q", ip, got)
		}
	}
	if got, _ := a.At(netip.MustParseAddr("2001:db8::9"), 0); got != "" { // its /64 is listed, it is not
		t.Errorf("At: %q", got)
	}
	if got, _ := a.At(netip.MustParseAddr("2001:db8::1"), 0); got != "2001:db8::1" {
		t.Errorf("At: %q", got)
	}
	if got, _ := (*Addrs)(nil).Find(netip.MustParseAddr("192.0.2.1"), 0); got != "" {
		t.Error("nil list")
	}
}

func FuzzDecode(f *testing.F) {
	b, _ := sample().Encode()
	f.Add(b)
	e, _ := (&Tables{}).Encode()
	f.Add(e)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) >= headerLen {
			copy(b, Magic)
			le.PutUint32(b[8:], headerLen)
			le.PutUint64(b[16:], uint64(len(b)))
			b = reseal(b)
		}
		if tb, err := Decode(b); err == nil {
			if again, left := tb.Encode(); left != 0 || !bytes.Equal(again, b) {
				t.Fatal("accepted, and written again otherwise")
			}
		}
	})
}

func BenchmarkEncode200k(b *testing.B) {
	a := &Addrs{Until: map[string]int64{}}
	for i := range 200000 {
		a.Until[netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String()] = int64(i + 1)
	}
	t := &Tables{Bans: a}
	for b.Loop() {
		f, _ := t.Encode()
		b.SetBytes(int64(len(f)))
	}
}

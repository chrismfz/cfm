package sslcollector

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The JSON shape the snapshot writes (the keys certBlob reads).
type blobFixture struct {
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Exact       []struct {
		Host, CertPEM, KeyPEM, Fingerprint, NotAfter string
	} `json:"exact"`
	Wild []struct {
		Suffix, CertPEM, KeyPEM, Fingerprint, NotAfter string
	} `json:"wild"`
}

func (f *blobFixture) UnmarshalJSON(b []byte) error {
	type raw struct {
		Version     string `json:"version"`
		GeneratedAt string `json:"generated_at"`
		Exact       []map[string]string
		Wild        []map[string]string
	}
	var r raw
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	f.Version, f.GeneratedAt = r.Version, r.GeneratedAt
	for _, e := range r.Exact {
		f.Exact = append(f.Exact, struct{ Host, CertPEM, KeyPEM, Fingerprint, NotAfter string }{
			e["host"], e["cert_pem"], e["key_pem"], e["fingerprint"], e["not_after"]})
	}
	for _, e := range r.Wild {
		f.Wild = append(f.Wild, struct{ Suffix, CertPEM, KeyPEM, Fingerprint, NotAfter string }{
			e["suffix"], e["cert_pem"], e["key_pem"], e["fingerprint"], e["not_after"]})
	}
	return nil
}

// TestCertBlobGolden: from the entries of cfm-edge's golden dump, in the
// JSON's order, the Go writer makes cfm-edge's golden blob, byte for byte.
func TestCertBlobGolden(t *testing.T) {
	js, err := os.ReadFile("testdata/blob_parity.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/blob_parity.blob")
	if err != nil {
		t.Fatal(err)
	}
	var f blobFixture
	if err := json.Unmarshal(js, &f); err != nil {
		t.Fatal(err)
	}
	b := newCertBlob()
	b.setHeader(f.Version, f.GeneratedAt)
	for _, e := range f.Exact {
		b.add(false, e.Host, e.CertPEM, e.KeyPEM, e.Fingerprint, e.NotAfter)
	}
	for _, e := range f.Wild {
		b.add(true, e.Suffix, e.CertPEM, e.KeyPEM, e.Fingerprint, e.NotAfter)
	}
	got, ok := b.encode()
	if !ok {
		t.Fatal("encode refused the fixture")
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Go's blob differs from cfm-edge's golden blob (%d vs %d bytes)", len(got), len(want))
	}
	// cfm-edge's test pins the same counts (tests/blob_parity.rs)
	if b.ok != 19 || b.fail != 6 {
		t.Fatalf("ok=%d fail=%d, want 19 and 6 as cfm_certs' BuildStats", b.ok, b.fail)
	}
}

// blobView is a test-only reader of CFMCERT1, with cfm_certs' lookup order.
type blobView struct{ b []byte }

func (v blobView) u32(at int) int { return int(binary.LittleEndian.Uint32(v.b[at:])) }

func (v blobView) find(n, tab int, name string) (int, bool) {
	i := sort.Search(n, func(i int) bool {
		at := tab + i*blobNameRec
		o, l := v.u32(at), v.u32(at+4)
		return string(v.b[o:o+l]) >= name
	})
	if i < n {
		at := tab + i*blobNameRec
		o, l := v.u32(at), v.u32(at+4)
		if string(v.b[o:o+l]) == name {
			return v.u32(at + 8), true
		}
	}
	return 0, false
}

func (v blobView) lookup(sni string) (cert string, ok bool) {
	if sni == "" || len(sni) > 255 {
		return "", false
	}
	s := blobNormalizeName(sni)
	id, ok := v.find(v.u32(20), v.u32(24), s)
	for tmp := s; !ok; {
		dot := strings.IndexByte(tmp, '.')
		if dot < 0 {
			return "", false
		}
		tmp = tmp[dot+1:]
		if strings.Contains(tmp, ".") {
			id, ok = v.find(v.u32(28), v.u32(32), tmp)
		}
	}
	at := v.u32(40) + id*blobPairRec
	o, l := v.u32(at), v.u32(at+4)
	return string(v.b[o : o+l]), true
}

func blobUnescape(s string) string {
	if s == "%00" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			x, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b.WriteByte(byte(x))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// TestCertBlobLookupFixture runs cfm-edge's lookup fixture (the edge's
// certificate choice, also run by the Lua) on the blob Go writes.
func TestCertBlobLookupFixture(t *testing.T) {
	fh, err := os.Open("testdata/lookup.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	b := newCertBlob()
	b.setHeader("v", "")
	type q struct{ sni, want, line string }
	var qs []q
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 3 {
			t.Fatalf("bad line %q", sc.Text())
		}
		name := blobUnescape(f[1])
		cert := "-----BEGIN CERTIFICATE-----\n" + f[2] + "\n-----END CERTIFICATE-----\n"
		key := "-----BEGIN PRIVATE KEY-----\n" + f[2] + "\n-----END PRIVATE KEY-----\n"
		switch f[0] {
		case "exact":
			b.add(false, name, cert, key)
		case "wild":
			b.add(true, name, cert, key)
		case "q":
			qs = append(qs, q{name, f[2], sc.Text()})
		default:
			t.Fatalf("bad kind %q", f[0])
		}
	}
	blob, ok := b.encode()
	if !ok || len(qs) == 0 {
		t.Fatal("no blob or no query")
	}
	v := blobView{blob}
	for _, c := range qs {
		got := "-"
		if cert, ok := v.lookup(c.sni); ok {
			got = strings.Split(cert, "\n")[1]
		}
		if got != c.want {
			t.Errorf("%s: got %s", c.line, got)
		}
	}
}

// Invalid UTF-8 is held as the JSON carries it: one U+FFFD per bad byte.
func TestCertBlobInvalidUTF8AsTheJSON(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\n\xff\xfeA\n-----END CERTIFICATE-----\n"
	key := "-----BEGIN PRIVATE KEY-----\nA\n-----END PRIVATE KEY-----\n"
	raw, fixed := newCertBlob(), newCertBlob()
	raw.setHeader("v\xff", "")
	fixed.setHeader("v\uFFFD", "")
	raw.add(false, "Ex\xc3.com", cert, key)
	fixed.add(false, "ex\uFFFD.com", jsonText(cert), key)
	a, _ := raw.encode()
	b, _ := fixed.encode()
	if !bytes.Equal(a, b) || !bytes.Contains(a, []byte("\uFFFD\uFFFDA")) {
		t.Fatal("invalid UTF-8 is not held as the JSON carries it")
	}
	var buf bytes.Buffer
	w := bufio.NewWriter(&buf)
	writeJSONString(w, cert)
	w.Flush()
	var dec string
	if err := json.Unmarshal(buf.Bytes(), &dec); err != nil || dec != jsonText(cert) {
		t.Fatalf("jsonText differs from what writeJSONString writes: %q", dec)
	}
}

// Past the edge JSON reader's limits, no blob (the edge would refuse the
// JSON), whatever string carries it.
func TestCertBlobLimits(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n"
	key := "-----BEGIN PRIVATE KEY-----\nA\n-----END PRIVATE KEY-----\n"
	big := strings.Repeat("x", blobMaxString+1)
	edge := strings.Repeat("x", blobMaxString)
	for name, f := range map[string]func(*certBlob){
		"cert":        func(b *certBlob) { b.add(false, "a.gr", cert+big, key) },
		"fingerprint": func(b *certBlob) { b.add(false, "a.gr", cert, key, big) },
		"skipped name": func(b *certBlob) {
			b.add(true, big, "no pem", key)
		},
		"generated_at": func(b *certBlob) { b.setHeader("v", big) },
		// a 3-byte U+FFFD per bad byte: under the limit raw, over it decoded
		"decoded": func(b *certBlob) { b.add(false, "a.gr", cert, key, strings.Repeat("\xff", blobMaxString/3+1)) },
	} {
		b := newCertBlob()
		b.setHeader("v", "")
		b.add(false, "ok.gr", cert, key)
		f(b)
		if _, ok := b.encode(); ok {
			t.Errorf("%s: a blob past the string limit", name)
		}
	}
	b := newCertBlob()
	b.setHeader("v", edge)
	b.add(false, "ok.gr", cert, key, edge)
	if _, ok := b.encode(); !ok {
		t.Error("a string at the limit refused")
	}
	b = newCertBlob()
	b.entries = blobMaxEntries - 1
	b.add(false, "ok.gr", cert, key)
	if _, ok := b.encode(); !ok {
		t.Error("the millionth entry refused")
	}
	b.add(false, "", "", "")
	if _, ok := b.encode(); ok {
		t.Error("entry 1,000,001 (a skipped one counts) not refused")
	}
}

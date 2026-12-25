package sslcollector

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// One tenant's files must never cost the node its list: cfm-edge refuses
// dump.json whole over one string past 1 MiB, or a file past 256 MiB.

func pairIn(t *testing.T, dir, name string, cert, key, chain []byte) Pair {
	t.Helper()
	write := func(ext string, b []byte) string {
		p := filepath.Join(dir, name+ext)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := Pair{Source: SrcVirtualmin, CertPath: write(".cert", cert), KeyPath: write(".key", key)}
	if chain != nil {
		p.ChainPath = write(".ca", chain)
	}
	return p
}

// A file of a normal size goes out as it is, whatever is in it: Go drops blocks
// that OpenSSL reads (a non-breaking space or a Ctrl-Z after a line, a byte
// order mark), and a certificate must not lose its chain or its key to that.
func TestNormalFilesGoOutUntouched(t *testing.T) {
	_, _, leaf, key := genTestCert(t, "a.example.gr", nil, nil)
	_, _, ca, _ := genTestCert(t, "ca.example.gr", nil, nil)
	j := func(bs ...[]byte) []byte { return bytes.Join(bs, nil) }
	for name, f := range map[string]struct{ cert, key []byte }{
		"as panels write them":  {j(leaf, ca), key},
		"no final newline":      {bytes.TrimSpace(j(leaf, ca)), bytes.TrimSpace(key)},
		"CRLF":                  {bytes.ReplaceAll(j(leaf, ca), []byte("\n"), []byte("\r\n")), bytes.ReplaceAll(key, []byte("\n"), []byte("\r\n"))},
		"text around":           {j([]byte("Bag Attributes: Ελλάδα\n"), leaf, []byte("\nthe CA:\n"), ca), j([]byte("x\n"), key)},
		"a non-breaking space":  {j(leaf, bytes.ReplaceAll(ca, []byte("\n"), []byte("\xc2\xa0\n"))), key},
		"Ctrl-Z at the end":     {j(leaf, bytes.TrimSpace(ca), []byte{0x1a}), key},
		"a key with a BOM":      {leaf, j([]byte("\xef\xbb\xbf"), key)},
		"a cut-off second cert": {j(leaf, ca[:len(ca)/2]), key},
	} {
		t.Run(name, func(t *testing.T) {
			p := pairIn(t, t.TempDir(), "a", f.cert, f.key, nil)
			got, err := assembleCertPEM(p.CertPath, "")
			if err != nil || !bytes.Equal(got, f.cert) {
				t.Errorf("the certificate file was changed (%v): %q", err, got)
			}
			// a readable key goes out alone, as before; one Go cannot read
			// goes out as the file
			if got := privateKeyBlocksOnly(f.key); !bytes.Equal(got, key) && !bytes.Equal(got, f.key) {
				t.Errorf("the key was changed: %q", got)
			}
			if _, err := buildEntry(p, time.Now()); err != nil {
				t.Errorf("not served: %v", err)
			}
		})
	}
	// the old label, which cfm-edge's store does not know
	p := pairIn(t, t.TempDir(), "a", bytes.ReplaceAll(leaf, []byte(" CERTIFICATE"), []byte(" X509 CERTIFICATE")), key, nil)
	if got, _ := assembleCertPEM(p.CertPath, ""); !bytes.Equal(got, leaf) {
		t.Errorf("X509 CERTIFICATE went out as %q", got)
	}
}

// In a large file too, a block OpenSSL reads is not lost.
func TestOnlyBlocksReadsWhatOpenSSLDoes(t *testing.T) {
	_, _, leaf, key := genTestCert(t, "a.example.gr", nil, nil)
	odd := func(b []byte) []byte {
		return append([]byte("\xef\xbb\xbf"), bytes.ReplaceAll(b, []byte("\n"), []byte("\xa0\x1a\n"))...)
	}
	pad := bytes.Repeat([]byte("text\n"), plainText)
	p := pairIn(t, t.TempDir(), "a", append(odd(leaf), pad...), nil, nil)
	if got, _ := assembleCertPEM(p.CertPath, ""); !bytes.Equal(got, leaf) {
		t.Errorf("certificate: %.200q", got)
	}
	if got := privateKeyBlocksOnly(append(odd(key), pad...)); !bytes.Equal(got, key) {
		t.Errorf("key: %.200q", got)
	}
}

// When the list is too much and a name's best pair goes, the next one that has
// the name serves it.
func TestALeftOutPairGivesItsNamesToTheNext(t *testing.T) {
	dir := t.TempDir()
	small := func(name string) Pair {
		_, _, cert, key := genTestCert(t, name, nil, nil)
		return pairIn(t, dir, "s-"+name, cert, key, nil)
	}
	cert, key := genTestCertNames(t, []string{"a.example.gr", "b.example.gr"})
	big := pairIn(t, dir, "big", cert, key, bytes.Repeat(cert, (300<<10)/len(cert)))
	discoverPairsHook = func() []Pair { return []Pair{small("a.example.gr"), big, small("c.example.gr")} }
	defer func(n int64) { discoverPairsHook, maxListBytes = nil, n }(maxListBytes)
	c := New(Config{ReadOnly: true})
	winner := func() string {
		t.Helper()
		if err := c.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		if e := c.EntryForHost("a.example.gr"); e != nil {
			return filepath.Base(e.CertPath)
		}
		return ""
	}
	t.Log("with room:", winner())
	maxListBytes = 100 << 10
	if got := winner(); got != "s-a.example.gr.cert" {
		t.Errorf("a.example.gr is served by %q", got)
	}
	if c.EntryForHost("c.example.gr") == nil || c.EntryForHost("b.example.gr") != nil {
		t.Error("c.example.gr must stay, b.example.gr has no other pair")
	}
}

// Text around the PEM blocks of a large file, whatever its bytes, costs a pair
// nothing: it is served, without the text.
func TestTextAroundThePEMIsNotSent(t *testing.T) {
	_, _, cert, key := genTestCert(t, "a.example.gr", nil, nil)
	for name, pad := range map[string][]byte{
		"text":         bytes.Repeat([]byte("trailing text\n"), 100_000),
		"not UTF-8":    bytes.Repeat([]byte{0xff}, 1<<20),
		"control byte": bytes.Repeat([]byte{1}, 1<<20),
	} {
		t.Run(name, func(t *testing.T) {
			with := func(b []byte) []byte { return append(append(bytes.Clone(b), pad...), '\n') }
			p := pairIn(t, t.TempDir(), "a", with(cert), with(key), with(cert))
			discoverPairsHook = func() []Pair { return []Pair{p} }
			defer func() { discoverPairsHook = nil }()
			c := New(Config{ReadOnly: true})
			if err := c.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if _, err := c.writePayload(&buf, nil); err != nil {
				t.Fatal(err)
			}
			var got struct {
				Exact []struct {
					Cert string `json:"cert_pem"`
					Key  string `json:"key_pem"`
				}
			}
			if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Exact) != 1 || got.Exact[0].Cert != string(cert)+string(cert) || got.Exact[0].Key != string(key) {
				t.Fatalf("payload of %d bytes: not the certificate, its chain and its key alone", buf.Len())
			}
		})
	}
}

func TestAnOversizedPairIsLeftOutAlone(t *testing.T) {
	dir := t.TempDir()
	_, _, goodCert, goodKey := genTestCert(t, "good.example.gr", nil, nil)
	_, _, cert, key := genTestCert(t, "big.example.gr", nil, nil)
	good := pairIn(t, dir, "good", goodCert, goodKey, nil)
	chain := bytes.Repeat(cert, (1<<20)/len(cert)+1)
	odd := pem.EncodeToMemory(&pem.Block{Type: "ODD", Bytes: make([]byte, 1<<20)})
	defer func() { discoverPairsHook = nil }()
	for name, p := range map[string]Pair{
		"1 MiB of certificates":                 pairIn(t, dir, "a", cert, key, chain),
		"1 MiB of key":                          pairIn(t, dir, "b", cert, odd, nil),
		"no certificate label, and 900 KB more": pairIn(t, dir, "d", append(bytes.ReplaceAll(cert, []byte("CERTIFICATE"), []byte("ODD")), bytes.Repeat([]byte{0xff}, 900<<10)...), key, nil),
		"a 4 MiB file":                          pairIn(t, dir, "c", append(bytes.Clone(cert), make([]byte, maxPairFile)...), key, nil),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := buildEntry(p, time.Now()); !errors.Is(err, errPairTooBig) {
				t.Fatalf("buildEntry = %v, want errPairTooBig", err)
			}
			discoverPairsHook = func() []Pair { return []Pair{p, good} }
			c := New(Config{ReadOnly: true})
			if err := c.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			if c.EntryForHost("good.example.gr") == nil {
				t.Error("the good pair is gone too")
			}
			if c.EntryForHost("big.example.gr") != nil {
				t.Error("the oversized pair is served")
			}
			if len(c.tooBigTold) != 1 {
				t.Errorf("told of %d pairs, want 1", len(c.tooBigTold))
			}
			if _, ok := c.knownFiles[absClean(p.CertPath)]; !ok {
				t.Error("its files are not watched: a corrected one would wait")
			}
		})
	}
}

// Large but right certificates are served: many names, and a system's whole CA
// bundle named as the chain.
func TestALargeButRightPairIsServed(t *testing.T) {
	names := make([]string, 250)
	for i := range names {
		names[i] = fmt.Sprintf("n%d.example.gr", i)
	}
	cert, key := genTestCertNames(t, names)
	p := pairIn(t, t.TempDir(), "m", cert, key, bytes.Repeat(cert, (300<<10)/len(cert)))
	discoverPairsHook = func() []Pair { return []Pair{p} }
	defer func() { discoverPairsHook = nil }()
	c := New(Config{ReadOnly: true})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.EntryForHost("n249.example.gr") == nil {
		t.Error("250 names with a 300 KB chain are not served")
	}
}

// A name no client can ask for is not indexed: past 1 MiB the edge would refuse
// the list for it.
func TestAnEndlessNameIsNotIndexed(t *testing.T) {
	long := strings.Repeat("a", 251) + ".gr"
	cert, key := genTestCertNames(t, []string{"ok.example.gr", long[1:], long + "x", strings.Repeat("a", 300_000)})
	p := pairIn(t, t.TempDir(), "a", cert, key, nil)
	discoverPairsHook = func() []Pair { return []Pair{p} }
	defer func() { discoverPairsHook = nil }()
	c := New(Config{ReadOnly: true})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(c.exact) != 3 || c.exact["ok.example.gr"] == nil {
		t.Errorf("%d names indexed, want the 3 a client can ask for", len(c.exact))
	}
}

func TestLeaveOutTheLargest(t *testing.T) {
	index := func() (map[string]*Entry, map[string]*Entry) {
		exact, wild := map[string]*Entry{}, map[string]*Entry{}
		for i := range 1000 {
			exact[fmt.Sprintf("s%d", i)] = &Entry{CertPath: fmt.Sprint("s", i), cost: 7000}
		}
		many := &Entry{CertPath: "many", cost: 100_000}
		for i := range 100 {
			exact[fmt.Sprintf("m%d", i)] = many
		}
		wild["one"] = &Entry{CertPath: "one", cost: 900_000}
		return exact, wild
	}
	for _, c := range []struct {
		name        string
		list, store int64
		want        []string
	}{
		{"fits", 20 << 20, 9 << 20, nil},
		{"the list is over: the pair repeated most", 10 << 20, 9 << 20, []string{"many"}},
		{"the store is over: the largest pair", 20 << 20, 7_200_000, []string{"one"}},
	} {
		exact, wild := index()
		var got []string
		for _, e := range leaveOutTheLargest(exact, wild, c.list, c.store) {
			got = append(got, e.CertPath)
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: left out %v, want %v", c.name, got, c.want)
		}
		for i := range 1000 {
			if exact[fmt.Sprintf("s%d", i)] == nil {
				t.Fatalf("%s: a normal pair was left out", c.name)
			}
		}
		if left := exact["m1"] == nil; left != (len(c.want) == 1 && c.want[0] == "many") {
			t.Errorf("%s: m1 left out = %v", c.name, left)
		}
	}
}

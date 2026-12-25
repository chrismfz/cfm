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

// Text around the PEM blocks, whatever its bytes, costs a pair nothing: it is
// served, without the text.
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
		"1 MiB of certificates": pairIn(t, dir, "a", cert, key, chain),
		"1 MiB of key":          pairIn(t, dir, "b", cert, odd, nil),
		"a 4 MiB file":          pairIn(t, dir, "c", append(bytes.Clone(cert), make([]byte, maxPairFile)...), key, nil),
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

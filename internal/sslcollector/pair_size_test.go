package sslcollector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// One tenant's oversized file must cost its own names only: cfm-edge refuses
// the whole dump.json over one string past 1 MiB.
func TestAnOversizedPairIsLeftOutAlone(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pad := bytes.Repeat([]byte("trailing text\n"), 100_000) // 1.4 MB
	_, _, goodCert, goodKey := genTestCert(t, "good.example.gr", nil, nil)
	_, _, bigCert, bigKey := genTestCert(t, "big.example.gr", nil, nil)
	good := Pair{Source: SrcVirtualmin, CertPath: write("good.cert", goodCert), KeyPath: write("good.key", goodKey)}
	bigs := map[string]Pair{
		"cert":  {CertPath: write("a.cert", append(bytes.Clone(bigCert), pad...)), KeyPath: write("a.key", bigKey)},
		"key":   {CertPath: write("b.cert", bigCert), KeyPath: write("b.key", append(bytes.Clone(bigKey), pad...))},
		"chain": {CertPath: write("c.cert", bigCert), KeyPath: write("c.key", bigKey), ChainPath: write("c.ca", append(bytes.Clone(bigCert), pad...))},
	}
	defer func() { discoverPairsHook = nil }()
	for name, p := range bigs {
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
				t.Errorf("logged %d pairs, want 1", len(c.tooBigTold))
			}
		})
	}
}

// The payload repeats the PEMs per name, so many names on a large file count.
func TestAPairOfTooManyNamesIsLeftOut(t *testing.T) {
	dir := t.TempDir()
	build := func(n, pad int) error {
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("n%d.example.gr", i)
		}
		certPEM, keyPEM := genTestCertNames(t, names)
		cert, key := filepath.Join(dir, "m.cert"), filepath.Join(dir, "m.key")
		for p, b := range map[string][]byte{cert: append(certPEM, bytes.Repeat([]byte("\n"), pad)...), key: keyPEM} {
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := buildEntry(Pair{Source: SrcVirtualmin, CertPath: cert, KeyPath: key}, time.Now())
		return err
	}
	if err := build(100, 0); err != nil {
		t.Errorf("a normal 100-name certificate: %v", err)
	}
	// a system CA bundle as the chain is this large
	if err := build(100, 250<<10); err != nil {
		t.Errorf("100 names of 250 KB each: %v", err)
	}
	if err := build(100, 390<<10); !errors.Is(err, errPairTooBig) {
		t.Errorf("100 names of 390 KB each: %v, want errPairTooBig", err)
	}
}

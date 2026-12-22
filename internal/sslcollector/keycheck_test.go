package sslcollector

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeFiles(t *testing.T, files map[string][]byte) {
	t.Helper()
	for p, b := range files {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func rsaKeyPEM(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func TestKeyIsAnothers(t *testing.T) {
	leaf, priv, certPEM, keyPEM := genTestCert(t, "a.example.gr", nil, nil)
	_, _, _, otherPEM := genTestCert(t, "b.example.gr", nil, nil)
	p8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{6, 0}})
	path := filepath.Join(t.TempDir(), "k")
	for name, c := range map[string]struct {
		text []byte
		want bool
	}{
		"its own (SEC1)":           {keyPEM, false},
		"its own (PKCS8)":          {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}), false},
		"its own after parameters": {append(append([]byte{}, params...), keyPEM...), false},
		"its own in a bundle":      {append(append([]byte{}, certPEM...), keyPEM...), false},
		"another":                  {otherPEM, true},
		"another type":             {rsaKeyPEM(t), true},
		"the first key counts":     {append(append([]byte{}, otherPEM...), keyPEM...), true},
		// nothing proven: the edge's OpenSSL decides, as before
		"encrypted":   {pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: p8}), false},
		"unparseable": {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}), false},
		"no key":      {[]byte("hello"), false},
	} {
		writeFiles(t, map[string][]byte{path: c.text})
		if got, st := keyIsAnothers(leaf, path); got != c.want || st == nil {
			t.Errorf("%s: %v (stat %v), want %v", name, got, st, c.want)
		}
	}
	if got, st := keyIsAnothers(leaf, path+".none"); got || st != nil {
		t.Errorf("a missing file: %v %v", got, st)
	}
}

// A pair with another certificate's key never enters the index: a good pair
// for the name wins although the bad one would rank higher, its other names
// have none, and the files are watched so the repair is seen.
func TestRefreshRefusesAMismatchedPair(t *testing.T) {
	dir := t.TempDir()
	f := func(n string) string { return filepath.Join(dir, n) }
	_, _, goodCert, goodKey := genTestCert(t, "a.example.gr", nil, nil)
	_, _, badCert, badKey := genTestCert(t, "a.example.gr", nil, nil)
	_, _, _, otherKey := genTestCert(t, "x.example.gr", nil, nil)
	writeFiles(t, map[string][]byte{f("g.crt"): goodCert, f("g.key"): goodKey, f("b.crt"): badCert, f("b.key"): otherKey})
	discoverPairsHook = func() []Pair {
		return []Pair{
			{Source: SrcGeneric, CertPath: f("b.crt"), KeyPath: f("b.key")},
			{Source: SrcGeneric, CertPath: f("g.crt"), KeyPath: f("g.key")},
		}
	}
	t.Cleanup(func() { discoverPairsHook = nil })
	c := New(Config{})
	refresh := func() *Entry {
		t.Helper()
		if err := c.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		return c.EntryForHost("a.example.gr")
	}
	for i := 0; i < 2; i++ { // the second scan answers from the memo
		if e := refresh(); e == nil || e.CertPath != f("g.crt") {
			t.Fatalf("scan %d: %+v", i, e)
		}
	}
	if _, ok := c.knownFiles[absClean(f("b.key"))]; !ok {
		t.Error("the refused pair's key is not watched")
	}
	// repaired: a new key file is a new check
	writeFiles(t, map[string][]byte{f("b.key"): badKey})
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(f("b.key"), later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f("g.key")); err != nil {
		t.Fatal(err)
	}
	c2 := c.EntryForHost("a.example.gr")
	if e := refresh(); e == nil || c2 == nil {
		t.Fatal("no entry after the repair")
	}
	if _, err := c.buildPair(pairKeyOf(f("b.crt"), f("b.key")), Pair{CertPath: f("b.crt"), KeyPath: f("b.key")}, time.Now()); err != nil {
		t.Fatalf("the repaired pair: %v", err)
	}
	if len(c.keyChecks) != 2 {
		t.Errorf("%d checks kept", len(c.keyChecks))
	}
	discoverPairsHook = func() []Pair { return nil }
	refresh()
	if len(c.keyChecks) != 0 {
		t.Errorf("checks of pairs that are gone: %d", len(c.keyChecks))
	}
}

// A renewal caught between its two writes: the name keeps its entry until the
// key lands.
func TestRefreshCarriesAPairBetweenItsTwoWrites(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "c"), filepath.Join(dir, "k")
	_, _, c1, k1 := genTestCert(t, "r.example.gr", nil, nil)
	_, _, c2, k2 := genTestCert(t, "r.example.gr", nil, nil)
	writeFiles(t, map[string][]byte{cert: c1, key: k1})
	discoverPairsHook = func() []Pair { return []Pair{{Source: SrcGeneric, CertPath: cert, KeyPath: key}} }
	t.Cleanup(func() { discoverPairsHook = nil })
	c := New(Config{})
	fp := func() string {
		t.Helper()
		if err := c.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		if e := c.EntryForHost("r.example.gr"); e != nil {
			return e.Fingerprint
		}
		return ""
	}
	first := fp()
	writeFiles(t, map[string][]byte{cert: c2})
	if got := fp(); got != first || first == "" {
		t.Fatalf("between the writes: %q, was %q", got, first)
	}
	writeFiles(t, map[string][]byte{key: k2})
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(key, later, later); err != nil {
		t.Fatal(err)
	}
	if got := fp(); got == first || got == "" {
		t.Fatalf("after both: %q", got)
	}
}

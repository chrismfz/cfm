package sslcollector

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"cfm/internal/logging"
)

// A pair whose key is not its certificate's is refused at the scan, like a
// certificate that does not parse: it never enters the index, so another pair
// for the name can win, and the payload stays complete (left out at the dump
// instead, one such pair would keep every payload incomplete, and the edge
// merging for good). An indexed pair whose files became one (a renewal caught
// between its two writes) keeps its entry for buildFailCarry.
//
// The edge cannot serve such a pair: OpenSSL refuses the key next to the
// certificate and the handshake fails. cfm-edge's native store refuses it at
// load under callback=on (phase 4a) and keeps the name's old pair, while the
// Lua took it, so the two stores would differ for that name.
//
// Only a proven mismatch is refused. A key this process cannot read (a curve
// Go does not have, an encrypted key) says nothing: the edge's OpenSSL
// decides, as before.

// errKeyMismatch: the key file's private key is another certificate's.
var errKeyMismatch = errors.New("the private key is not the certificate's")

// keyCheck is a pair's last check, reused while its certificate and its key
// file are the ones it judged: parsing an RSA key at every scan, for
// thousands of pairs, would cost more than the rest of the scan.
type keyCheck struct {
	fp       string // Entry.Fingerprint
	keyMTime time.Time
	keySize  int64
	mismatch bool
}

// buildPair is buildEntry plus the check of the key against the certificate.
func (c *Collector) buildPair(k pairKey, p Pair, now time.Time) (*Entry, error) {
	e, leaf, err := buildEntryCert(p, now)
	if err != nil {
		return nil, err
	}
	c.keyMu.Lock()
	kc, ok := c.keyChecks[k]
	c.keyMu.Unlock()
	if !ok || e.KeyMTime.IsZero() || kc.fp != e.Fingerprint || !kc.keyMTime.Equal(e.KeyMTime) || kc.keySize != e.KeySize {
		mismatch, st := keyIsAnothers(leaf, p.KeyPath)
		kc = keyCheck{fp: e.Fingerprint, mismatch: mismatch}
		if st != nil {
			// the file that was read, not the one buildEntry stat'ed: one
			// replaced in between is checked again at the next scan
			kc.keyMTime, kc.keySize = st.ModTime(), st.Size()
		}
		c.keyMu.Lock()
		if c.keyChecks == nil {
			c.keyChecks = map[pairKey]keyCheck{}
		}
		c.keyChecks[k] = kc
		c.keyMu.Unlock()
		// not from the `cfm ssl` CLI: unlogged-to-file lines go to stdout,
		// ahead of its --json
		if mismatch && !c.cfg.ReadOnly {
			logging.Logf("[sslcollector] pair refused: the key %s is not the key of the certificate %s (%s): a pair already in use is kept for %s; then its names use another certificate, or none", p.KeyPath, p.CertPath, strings.Join(firstNames(e.Names, 3), ", "), buildFailCarry)
		}
	}
	if kc.mismatch {
		return nil, errKeyMismatch
	}
	return e, nil
}

// forgetKeyChecks drops the checks of pairs no longer discovered.
func (c *Collector) forgetKeyChecks(seen map[pairKey]bool) {
	c.keyMu.Lock()
	defer c.keyMu.Unlock()
	for k := range c.keyChecks {
		if !seen[k] {
			delete(c.keyChecks, k)
		}
	}
}

func firstNames(names []string, n int) []string {
	if len(names) > n {
		return append(append([]string{}, names[:n]...), "…")
	}
	return names
}

// keyIsAnothers reports whether the first private key in the file at keyPath
// (the one OpenSSL's PEM reader takes) is proven not to be leaf's, and the
// stat of the file it read (taken on the descriptor, before the read).
// Anything it cannot read or compare is false.
func keyIsAnothers(leaf *x509.Certificate, keyPath string) (bool, os.FileInfo) {
	f, err := os.Open(keyPath)
	if err != nil {
		return false, nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, nil
	}
	rest, err := io.ReadAll(f)
	if err != nil {
		return false, nil
	}
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return false, st
		}
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			pub, ok := publicOf(blk)
			if !ok {
				return false, st
			}
			certPub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
			return ok && !certPub.Equal(pub), st
		}
	}
}

// publicOf is the public key of a PEM private key, false when Go cannot read
// it.
func publicOf(blk *pem.Block) (crypto.PublicKey, bool) {
	var key any
	var err error
	switch blk.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(blk.Bytes)
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, false
	}
	return s.Public(), true
}

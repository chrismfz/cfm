package sslcollector

import (
	"bytes"
	"encoding/binary"
	"math"
	"sort"
	"strings"
	"unicode/utf8"
)

// certBlob builds cfm-edge's native certificate store blob (layout
// "CFMCERT1", cfm-edge modules/cfm_certs/src/blob.rs) from the entries the
// snapshot streams into dump.json, so the edge can load it without parsing
// the JSON (cfm-edge ROADMAP.md §4, phase 3c).
//
// The bytes must be exactly what cfm-edge's encoder writes for the same
// dump.json: encode(Index::build(parse_dump(json))). So every rule of that
// path is reproduced here, on the strings as the JSON carries them:
//   - each invalid UTF-8 byte is U+FFFD (writeJSONString, jsonText);
//   - names are normalised as the edge's normalize_name: C-locale
//     whitespace trimmed at both ends, ASCII lower case, ONE trailing dot
//     removed; an empty name is skipped;
//   - the last entry for a normalised name wins, exact and wild apart;
//   - an entry whose PEMs fail pem_shape_ok is skipped;
//   - pairs are stored once (by their bytes), numbered in the order of the
//     sorted exact names, then the sorted wild names;
//   - past the JSON reader's limits (a string over 1 MiB once decoded, over
//     a million entries) the edge refuses the JSON, so no blob is made.
//
// testdata/blob_parity.{json,blob} is a verbatim copy of cfm-edge's golden
// fixture (modules/cfm_certs/tests/fixtures); TestCertBlobGolden pins the
// bytes. A change here that changes them is a format change: cfm-edge's
// encoder and fixture change with it.
type certBlob struct {
	version string
	exact   map[string]blobPair
	wild    map[string]blobPair
	entries int
	tooBig  bool
	// ok, fail: cfm_certs' BuildStats (an entry stored, a repeated name
	// counted each time; an entry skipped), for the manifest
	ok, fail int
}

type blobPair struct{ cert, key string }

const (
	blobMagic      = "CFMCERT1"
	blobHdr        = 44
	blobNameRec    = 12
	blobPairRec    = 16
	blobMaxString  = 1 << 20   // cfm_certs Limits::max_string
	blobMaxEntries = 1_000_000 // cfm_certs Limits::max_entries
)

func newCertBlob() *certBlob {
	return &certBlob{exact: map[string]blobPair{}, wild: map[string]blobPair{}}
}

// jsonText is s as dump.json carries it once decoded: one U+FFFD per
// invalid UTF-8 byte, as writeJSONString writes it.
func jsonText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b.WriteRune(utf8.RuneError)
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// checkString notes a string the JSON carries (decoded), for the reader's
// per-string limit; every string counts, a skipped field's too.
func (b *certBlob) checkString(s string) string {
	s = jsonText(s)
	if len(s) > blobMaxString {
		b.tooBig = true
	}
	return s
}

// setHeader records the version (and checks generated_at's length, a string
// the reader reads too).
func (b *certBlob) setHeader(version, generatedAt string) {
	b.version = b.checkString(version)
	b.checkString(generatedAt)
}

func isCSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == 0x0b || c == 0x0c || c == '\r'
}

// blobNormalizeName is cfm_certs' normalize_name, on bytes.
func blobNormalizeName(s string) string {
	i, j := 0, len(s)
	for i < j && isCSpace(s[i]) {
		i++
	}
	for j > i && isCSpace(s[j-1]) {
		j--
	}
	out := []byte(s[i:j])
	for k, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[k] = c + ('a' - 'A')
		}
	}
	if n := len(out); n > 0 && out[n-1] == '.' {
		out = out[:n-1]
	}
	return string(out)
}

// blobPEMShapeOK is cfm_certs' pem_shape_ok.
func blobPEMShapeOK(cert, key string) bool {
	return strings.Contains(cert, "-----BEGIN CERTIFICATE-----") &&
		strings.Contains(key, "-----BEGIN ") &&
		strings.Contains(key, "PRIVATE KEY-----")
}

// add takes one entry as the JSON carries it, in the JSON's order. extra
// are the entry's other strings (the fingerprint, not_after), which count
// for the limit only.
func (b *certBlob) add(wild bool, name, cert, key string, extra ...string) {
	b.entries++
	if b.entries > blobMaxEntries {
		b.tooBig = true
	}
	name, cert, key = b.checkString(name), b.checkString(cert), b.checkString(key)
	for _, s := range extra {
		b.checkString(s)
	}
	n := blobNormalizeName(name)
	if n == "" || !blobPEMShapeOK(cert, key) {
		b.fail++
		return
	}
	b.ok++
	if wild {
		b.wild[n] = blobPair{cert, key}
	} else {
		b.exact[n] = blobPair{cert, key}
	}
}

// encode writes the blob; ok is false past a reader limit or past 4 GiB
// (cfm_certs' encode fails there too).
func (b *certBlob) encode() (out []byte, ok bool) {
	if b.tooBig {
		return nil, false
	}
	type rec struct {
		name string
		id   uint32
	}
	ids := map[blobPair]uint32{}
	var pairs []blobPair
	sorted := func(m map[string]blobPair) []rec {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names) // bytewise, as Rust's Vec<u8> order
		v := make([]rec, 0, len(names))
		for _, k := range names {
			p := m[k]
			id, seen := ids[p]
			if !seen {
				id = uint32(len(pairs))
				pairs = append(pairs, p)
				ids[p] = id
			}
			v = append(v, rec{k, id})
		}
		return v
	}
	exact := sorted(b.exact)
	wild := sorted(b.wild)

	size := uint64(blobHdr) + uint64(len(exact)+len(wild))*blobNameRec + uint64(len(pairs))*blobPairRec + uint64(len(b.version))
	for _, r := range exact {
		size += uint64(len(r.name))
	}
	for _, r := range wild {
		size += uint64(len(r.name))
	}
	for _, p := range pairs {
		size += uint64(len(p.cert)) + uint64(len(p.key))
	}
	if size > math.MaxUint32 {
		return nil, false
	}

	exactTab := blobHdr
	wildTab := exactTab + len(exact)*blobNameRec
	pairTab := wildTab + len(wild)*blobNameRec
	data := pairTab + len(pairs)*blobPairRec
	buf := bytes.NewBuffer(make([]byte, data, int(size)))
	le := binary.LittleEndian
	put := func(at int, x int) { le.PutUint32(buf.Bytes()[at:], uint32(x)) }
	push := func(s string) (int, int) {
		off := buf.Len()
		buf.WriteString(s)
		return off, len(s)
	}

	vo, vl := push(b.version)
	for _, t := range []struct {
		at   int
		list []rec
	}{{exactTab, exact}, {wildTab, wild}} {
		for i, r := range t.list {
			o, l := push(r.name)
			at := t.at + i*blobNameRec
			put(at, o)
			put(at+4, l)
			le.PutUint32(buf.Bytes()[at+8:], r.id)
		}
	}
	for i, p := range pairs {
		co, cl := push(p.cert)
		ko, kl := push(p.key)
		at := pairTab + i*blobPairRec
		put(at, co)
		put(at+4, cl)
		put(at+8, ko)
		put(at+12, kl)
	}
	out = buf.Bytes()
	copy(out, blobMagic)
	put(8, len(out))
	put(12, vo)
	put(16, vl)
	put(20, len(exact))
	put(24, exactTab)
	put(28, len(wild))
	put(32, wildTab)
	put(36, len(pairs))
	put(40, pairTab)
	return out, true
}

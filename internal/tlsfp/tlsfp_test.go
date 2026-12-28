package tlsfp

import (
	"flag"
	"os"
	"strings"
	"testing"
)

// A Chrome-shaped tuple in the exact wire format configs/lua/cfm_tlsfp.lua
// produces: version, protocol, offered ciphers, offered curves, ALPN, HTTP
// version, resumption flag.
const chromeTuple = "1|TLSv1.3|TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519:prime256v1:secp384r1|h2|HTTP/2.0|"

func TestParseChromeTuple(t *testing.T) {
	p, ok := Parse(chromeTuple)
	if !ok {
		t.Fatal("Parse returned ok=false for a well-formed tuple")
	}
	if p.Proto != "TLSv1.3" {
		t.Errorf("Proto = %q", p.Proto)
	}
	if !strings.HasPrefix(p.Ciphers, "TLS_AES_128_GCM_SHA256:") {
		t.Errorf("Ciphers = %q", p.Ciphers)
	}
	if p.Curves != "X25519:prime256v1:secp384r1" {
		t.Errorf("Curves = %q", p.Curves)
	}
	if p.ALPN != "h2" || p.HTTP != "HTTP/2.0" {
		t.Errorf("ALPN/HTTP = %q/%q", p.ALPN, p.HTTP)
	}
	if p.Resumed {
		t.Error("Resumed = true, want false for an empty resumption field")
	}
	if len(p.ID) != 8 {
		t.Fatalf("ID = %q, want 8 hex characters", p.ID)
	}
	for _, c := range p.ID {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("ID = %q is not lowercase hex", p.ID)
		}
	}
	if p.Raw != chromeTuple {
		t.Errorf("Raw = %q, want the header verbatim", p.Raw)
	}
}

var updateIDs = flag.Bool("update-ids", false, "write scripts/tests/fixtures/tls_id.txt")

// The ids as cfm-edge computes them too (its modules/cfm_tables, src/keys.rs):
// both repositories have the file. An id that changes here changes there, and
// disarms every armed fingerprint policy.
func TestIDFixture(t *testing.T) {
	const path = "../../scripts/tests/fixtures/tls_id.txt"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	n := 0
	for l := range strings.Lines(string(b)) {
		l = strings.TrimSuffix(l, "\n")
		if strings.HasPrefix(l, "#") {
			out.WriteString(l + "\n")
			continue
		}
		i := strings.LastIndexByte(l, '\t')
		if i < 0 {
			t.Fatalf("no tab: %q", l)
		}
		got := "-"
		if p, ok := Parse(l[:i]); ok {
			got = p.ID
		}
		if got != l[i+1:] && !*updateIDs {
			t.Errorf("%q: %s", l, got)
		}
		out.WriteString(l[:i] + "\t" + got + "\n")
		n++
	}
	if n < 25 {
		t.Errorf("only %d", n)
	}
	if *updateIDs {
		if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIDIsStableAndDiscriminating(t *testing.T) {
	base, _ := Parse(chromeTuple)

	same, _ := Parse(chromeTuple)
	if same.ID != base.ID {
		t.Errorf("same tuple produced %q and %q", base.ID, same.ID)
	}

	// A different cipher list is a different client stack.
	other, _ := Parse("1|TLSv1.3|TLS_AES_256_GCM_SHA384|X25519:prime256v1:secp384r1|h2|HTTP/2.0|")
	if other.ID == base.ID {
		t.Error("a different cipher list produced the same id")
	}
	// ...and so is a different curve list.
	curves, _ := Parse("1|TLSv1.3|TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519|h2|HTTP/2.0|")
	if curves.ID == base.ID {
		t.Error("a different curve list produced the same id")
	}
}

// HTTP version and session resumption are per-request/per-session facts, not
// properties of the client's TLS stack. Folding them into the id would split one
// client across several ids and destroy the grouping the id exists for.
func TestIDIgnoresPerRequestFields(t *testing.T) {
	base, _ := Parse(chromeTuple)
	for _, tuple := range []string{
		strings.Replace(chromeTuple, "|HTTP/2.0|", "|HTTP/1.1|", 1),
		chromeTuple + "r",
		strings.Replace(chromeTuple, "|HTTP/2.0|", "|HTTP/1.1|", 1) + "r",
	} {
		p, ok := Parse(tuple)
		if !ok {
			t.Fatalf("Parse(%q) = !ok", tuple)
		}
		if p.ID != base.ID {
			t.Errorf("id changed with a per-request field: %q vs %q (%q)", p.ID, base.ID, tuple)
		}
	}
	if p, _ := Parse(chromeTuple + "r"); !p.Resumed {
		t.Error("Resumed = false for a tuple ending in the resumption flag")
	}
}

// A value that needs cleaning did not come from the edge's sanitiser, so it is
// not a measurement of anything and must be rejected rather than tidied up. The
// header-splitting cases are the ones that matter: this value reaches a log line.
func TestUnsafeValuesAreRejected(t *testing.T) {
	for _, bad := range []string{
		"1|TLSv1.3|AES\r\nX-Injected: 1|X25519|h2|HTTP/2.0|",
		"1|TLSv1.3|AES\nfoo|X25519|h2|HTTP/2.0|",
		`1|TLSv1.3|"quoted"|X25519|h2|HTTP/2.0|`,
		"1|TLSv1.3|AES;rm -rf|X25519|h2|HTTP/2.0|",
		"1|TLSv1.3|AES X25519|h2|HTTP/2.0|",
		"1|TLSv1.3|café|X25519|h2|HTTP/2.0|",
	} {
		if p, ok := Parse(bad); ok {
			t.Errorf("Parse(%q) = ok, want rejected (got %+v)", bad, p)
		}
	}
}

func TestMalformedOrAbsentHeaders(t *testing.T) {
	for _, s := range []string{
		"",
		"   ",
		"TLSv1.3",                          // no version prefix
		"2|TLSv1.3|AES|X25519|h2|HTTP/2.0", // future wire version
		"1",                                // version only
		"1|",                               // empty protocol
		"1||AES|X25519|h2|HTTP/2.0|",       // empty protocol, fields present
		strings.Repeat("a", maxHeader+1),
	} {
		if _, ok := Parse(s); ok {
			t.Errorf("Parse(%q) = ok, want false", s)
		}
	}
}

// An older edge (nginx without $ssl_curves or $ssl_alpn_protocol) sends a short
// tuple. It must still parse and still yield an id, otherwise the whole signal
// disappears on exactly the hosts most likely to need a look.
func TestShortTupleFromOlderEdge(t *testing.T) {
	p, ok := Parse("1|TLSv1.2")
	if !ok {
		t.Fatal("a version+protocol tuple must parse")
	}
	if p.Proto != "TLSv1.2" || p.Ciphers != "" || p.Curves != "" {
		t.Errorf("unexpected fields: %+v", p)
	}
	if len(p.ID) != 8 {
		t.Errorf("ID = %q", p.ID)
	}
}

func TestRegistryAnnouncesOnce(t *testing.T) {
	r := NewRegistry(3)
	if !r.FirstSeen("aaaaaaaa") {
		t.Fatal("first sighting must announce")
	}
	if r.FirstSeen("aaaaaaaa") {
		t.Fatal("second sighting must not announce")
	}
	if r.FirstSeen("") {
		t.Fatal("an empty id must never announce")
	}
	if got := r.Len(); got != 1 {
		t.Fatalf("Len = %d, want 1", got)
	}
}

// The id is derived from client-controlled bytes, so an unbounded registry is a
// memory bug: a client varying its ClientHello per connection would grow it
// without limit. Reaching the bound must be visible, not silent.
func TestRegistryIsBounded(t *testing.T) {
	r := NewRegistry(2)
	if !r.FirstSeen("a") || !r.FirstSeen("b") {
		t.Fatal("the first two ids must be admitted")
	}
	if r.Capped() {
		t.Fatal("Capped() = true before the bound was exceeded")
	}
	if r.FirstSeen("c") {
		t.Fatal("an id past the bound must not be admitted")
	}
	if !r.Capped() {
		t.Fatal("Capped() = false after refusing an id — the gap would be silent")
	}
	if got := r.Len(); got != 2 {
		t.Fatalf("Len = %d, want the bound", got)
	}
	// Ids already known keep working after the bound is hit.
	if r.FirstSeen("a") {
		t.Fatal("a known id announced again after the bound")
	}
}

func TestNilRegistryIsSafe(t *testing.T) {
	var r *Registry
	if r.FirstSeen("a") || r.Capped() || r.Len() != 0 {
		t.Fatal("a nil registry must be inert, not panic")
	}
}

// GREASE is the single most important normalisation here. RFC 8701 stacks —
// Chrome above all — insert a code point chosen at random per connection into
// the cipher list and the supported_groups, and nginx renders those as hex. Left
// in, one real client would produce up to 16x16 distinct ids: the grouping the
// id exists for would be gone and the first_seen dictionary would fill with
// noise. JA4 strips GREASE for exactly this reason.
func TestGREASEDoesNotChangeTheID(t *testing.T) {
	const base = "1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519:prime256v1|h2|HTTP/2.0|"
	want, ok := Parse(base)
	if !ok {
		t.Fatal("base tuple did not parse")
	}
	if want.GREASE {
		t.Error("GREASE reported on a tuple that has none")
	}

	// The same client on sixteen different connections: a different GREASE value
	// each time, in a different position, in either list, in either case.
	for _, tuple := range []string{
		"1|TLSv1.3|0x0a0a:TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519:prime256v1|h2|HTTP/2.0|",
		"1|TLSv1.3|TLS_AES_128_GCM_SHA256:0x1a1a:ECDHE-RSA-AES128-GCM-SHA256|X25519:prime256v1|h2|HTTP/2.0|",
		"1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256:0xfafa|X25519:prime256v1|h2|HTTP/2.0|",
		"1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|0x9a9a:X25519:prime256v1|h2|HTTP/2.0|",
		"1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519:0xAAAA:prime256v1|h2|HTTP/2.0|",
		"1|TLSv1.3|0x7a7a:TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519:prime256v1:0xdada|h2|HTTP/2.0|",
	} {
		got, ok := Parse(tuple)
		if !ok {
			t.Fatalf("Parse(%q) = !ok", tuple)
		}
		if got.ID != want.ID {
			t.Errorf("GREASE changed the id: %q vs %q for %q", got.ID, want.ID, tuple)
		}
		if !got.GREASE {
			t.Errorf("GREASE not reported for %q", tuple)
		}
		if got.Raw != tuple {
			t.Errorf("Raw was normalised; it must stay verbatim as the evidence line")
		}
		if strings.Contains(got.Ciphers, "0x") || strings.Contains(got.Curves, "0x") {
			t.Errorf("GREASE left in the analysis fields: %q / %q", got.Ciphers, got.Curves)
		}
	}
}

// Only the sixteen GREASE code points may be dropped. A genuine unknown cipher
// or curve rendered as hex is real signal — dropping it would erase exactly the
// oddity that makes an unusual stack recognisable.
func TestNonGREASEHexIsKept(t *testing.T) {
	for _, tok := range []string{"0x00ff", "0x001d", "0x0a0b", "0x1a2a", "0xaaab", "0x0a0", "0x0a0a0", "0xzaza"} {
		if isGREASE(tok) {
			t.Errorf("isGREASE(%q) = true, want false", tok)
		}
	}
	for _, tok := range []string{"0x0a0a", "0x1a1a", "0x9a9a", "0xaaaa", "0xfafa", "0xFAFA", "0X2a2A"} {
		if !isGREASE(tok) {
			t.Errorf("isGREASE(%q) = false, want true", tok)
		}
	}
	p, ok := Parse("1|TLSv1.3|0x00ff:AES128-SHA|0x001d:prime256v1|h2|HTTP/2.0|")
	if !ok {
		t.Fatal("Parse = !ok")
	}
	if p.Ciphers != "0x00ff:AES128-SHA" || p.Curves != "0x001d:prime256v1" {
		t.Fatalf("unknown-but-real hex was stripped: %q / %q", p.Ciphers, p.Curves)
	}
	if p.GREASE {
		t.Error("GREASE reported for ordinary unknown code points")
	}
}

// Stripping must not reorder what is left: the offered order is stable per stack
// and part of what makes the fingerprint discriminating.
func TestStripGREASEPreservesOrder(t *testing.T) {
	got, found := stripGREASE("a:0x0a0a:b:c:0xfafa:d")
	if !found {
		t.Error("found = false")
	}
	if got != "a:b:c:d" {
		t.Fatalf("stripGREASE = %q, want %q", got, "a:b:c:d")
	}
	if only, found := stripGREASE("0x0a0a"); only != "" || !found {
		t.Fatalf("an all-GREASE list gave %q/%v", only, found)
	}
	if s, found := stripGREASE(""); s != "" || found {
		t.Fatalf("empty list gave %q/%v", s, found)
	}
}

// TestTruncatedFieldIsFlaggedAndDistinct covers the case production hit on
// 2026-07-28: Meta's crawler offered a cipher list longer than the edge's field
// bound, so the edge cut it. Two things must hold, and neither is cosmetic.
//
// The print must be marked truncated, because a cut list can be shared by two
// different clients whose offers agree up to the bound — the id is real but it
// counts fewer distinct clients than it appears to, and a reader has to know.
//
// And the cut list must NOT hash equal to a client that genuinely offered
// exactly that shorter list. Without the TRUNC token in the hashed value they
// would collide, and the collision would be invisible: the same id, one from a
// long offer and one from a short one, with nothing in the log to separate them.
func TestTruncatedFieldIsFlaggedAndDistinct(t *testing.T) {
	const short = "1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256|X25519|h2|HTTP/2.0|."
	cut := "1|TLSv1.3|TLS_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256:TRUNC|X25519|h2|HTTP/2.0|."

	whole, ok := Parse(short)
	if !ok {
		t.Fatal("Parse(short) not ok")
	}
	if whole.Truncated {
		t.Error("an untruncated tuple must not be flagged truncated")
	}

	part, ok := Parse(cut)
	if !ok {
		t.Fatal("Parse(cut) not ok")
	}
	if !part.Truncated {
		t.Error("a tuple carrying the TRUNC token must be flagged truncated")
	}
	if part.ID == whole.ID {
		t.Errorf("a truncated list hashes equal to a genuinely shorter one (both %s); "+
			"the TRUNC token must stay in the hashed value", part.ID)
	}

	// The marker is also honoured on the curve list, which is the field a
	// post-quantum-heavy client is most likely to overrun next.
	curves, ok := Parse("1|TLSv1.3|TLS_AES_128_GCM_SHA256|X25519:prime256v1:TRUNC|h2|HTTP/2.0|.")
	if !ok {
		t.Fatal("Parse(curves) not ok")
	}
	if !curves.Truncated {
		t.Error("TRUNC in the curve list must flag the print truncated")
	}

	// A cipher merely *containing* the letters is not the marker — only a whole
	// token is, or a real suite name would start flagging prints at random.
	near, ok := Parse("1|TLSv1.3|TRUNCATED-CIPHER:AES128-SHA|X25519|h2|HTTP/2.0|.")
	if !ok {
		t.Fatal("Parse(near) not ok")
	}
	if near.Truncated {
		t.Error("a token that merely contains TRUNC must not flag the print")
	}
}

// Fields 8 and 9 (cfm-edge's $cfm_ja4 and $cfm_ja4n, SHADOW) carry the real JA4 and its
// session-free form. They are read, validated, and kept OUT of the id: the
// same stack must keep its id whether the edge sends a JA4 or not, and a
// resumed connection (ext 41) changes ja4 but must not change the id.
func TestJA4FieldsAreReadAndNotInTheID(t *testing.T) {
	const fresh = "t13d1514h2_8daaf6152771_bc9a4605e104"
	const resumed = "t13d1515h2_8daaf6152771_0ece2fe8a3fb"
	base, ok := Parse(chromeTuple)
	if !ok {
		t.Fatal("base tuple did not parse")
	}
	if base.JA4 != "" || base.JA4N != "" {
		t.Errorf("seven-field tuple: JA4 = %q/%q, want empty", base.JA4, base.JA4N)
	}
	p, ok := Parse(chromeTuple + "|" + resumed + "|" + fresh)
	if !ok {
		t.Fatal("nine-field tuple did not parse")
	}
	if p.JA4 != resumed || p.JA4N != fresh {
		t.Errorf("JA4/JA4N = %q/%q", p.JA4, p.JA4N)
	}
	if p.ID != base.ID {
		t.Errorf("ID changed with the JA4 fields: %q vs %q", p.ID, base.ID)
	}
	q, _ := Parse(chromeTuple + "|q13d0310h3_55b375c5d22e_116b1f8b5034|q13d0310h3_55b375c5d22e_116b1f8b5034")
	if q.JA4 == "" {
		t.Error("a QUIC JA4 must be accepted")
	}
}

func TestJA4FieldsRejectAnythingElse(t *testing.T) {
	for _, bad := range []string{
		"x13d1514h2_8daaf6152771_bc9a4605e104",  // unknown proto
		"t13d1514h2_8daaf6152771_bc9a4605e10",   // short hash
		"t13d1514h2_8DAAF6152771_bc9a4605e104",  // upper-case hash
		"t13d1514h2_8daaf6152771_bc9a4605e104_", // trailing part
		"t13x1514h2_8daaf6152771_bc9a4605e104",  // SNI flag
		"spoofed",
	} {
		p, ok := Parse(chromeTuple + "|" + bad + "|" + bad)
		if !ok {
			t.Fatalf("%q: the tuple itself must still parse", bad)
		}
		if p.JA4 != "" || p.JA4N != "" {
			t.Errorf("%q accepted as JA4", bad)
		}
	}
}

// Field 10 (cfm-edge's $cfm_h2fp, re-encoded by cfm_tlsfp.lua, SHADOW) is the
// HTTP/2 fingerprint. Read with or without a JA4 in 8 and 9, validated, and
// never part of the id.
func TestH2FPFieldIsReadAndNotInTheID(t *testing.T) {
	const ja4 = "t13d1514h2_8daaf6152771_bc9a4605e104"
	for name, h2 := range map[string]string{
		"chrome":    "1:65536,2:0,4:6291456,6:262144/15663105/0/masp/1:0:256",
		"firefox":   "1:65536,2:0,4:131072,5:16384/12517377/0/mpas/0:0:42",
		"curl":      "3:100,4:10485760,2:0/1048510465/0/msap/0",
		"truncated": "3:100,4:65536,_/1/3:0:0:201,5:1:3:101,_/mxsp_/0",
		"no-set":    "/0/0//0",
	} {
		base, _ := Parse(chromeTuple)
		for _, mid := range []string{"||", "|" + ja4 + "|" + ja4} {
			p, ok := Parse(chromeTuple + mid + "|" + h2)
			if !ok {
				t.Fatalf("%s: did not parse", name)
			}
			if p.H2FP != h2 {
				t.Errorf("%s%s: H2FP = %q", name, mid, p.H2FP)
			}
			if p.ID != base.ID {
				t.Errorf("%s: ID changed with field 10", name)
			}
		}
	}
	if p, _ := Parse(chromeTuple); p.H2FP != "" {
		t.Errorf("seven-field tuple: H2FP = %q", p.H2FP)
	}
}

func TestH2FPFieldRejectsAnythingElse(t *testing.T) {
	for _, bad := range []string{
		"1:65536,2:0/15663105/0/masp",           // four parts
		"1:65536,2:0/15663105/0/masp/1:0:256/x", // six parts
		"1:65536;2:0/15663105/0/masp/0",         // nginx's raw ';' is not field 10
		"1:65536,2:0/15663105/0/m,a,s,p/0",      // pseudo commas
		"1:65536,2:0/15663105/0/masq/0",         // unknown letter
		"1:65536,2:0/15663105/0/masp/2:0:256",   // exclusive is a bit
		"1:65536,2:0/15663105/0/masp/1:0:2560",  // weight is at most 256
		"1:65536,2:0/99999999999/0/masp/0",      // more than uint32 digits
		"1:65536,2:0/15663105/3:0:0/masp/0",     // a PRIORITY frame has four parts
		"spoofed",
	} {
		p, ok := Parse(chromeTuple + "|||" + bad)
		if !ok {
			continue // a value Parse refuses whole is refused too
		}
		if p.H2FP != "" {
			t.Errorf("%q accepted as H2FP", bad)
		}
	}
}

// The shared fixture (scripts/tests/fixtures/h2fp_field.txt, also run by
// cfm_tlsfp_test.lua): every field-10 value the edge's encoding produces
// from a real $cfm_h2fp is one Parse accepts, so the two sides cannot drift.
func TestH2FPFixture(t *testing.T) {
	data, err := os.ReadFile("../../scripts/tests/fixtures/h2fp_field.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, want, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("bad fixture line %q", line)
		}
		if want == "" {
			continue
		}
		n++
		p, ok := Parse(chromeTuple + "|||" + want)
		if !ok || p.H2FP != want {
			t.Errorf("%q -> %q: Parse gave H2FP %q (ok=%v)", raw, want, p.H2FP, ok)
		}
	}
	if n < 8 {
		t.Fatalf("only %d fixture values", n)
	}
}

// The shared fixture (scripts/tests/fixtures/tls_rtt_tcpfp_field.txt, also
// run by cfm_tlsfp_test.lua): every field 11 / 12 value the edge writes is
// one Parse accepts, and every raw value the edge drops reads empty here too
// (its "|" written "/", as the edge would).
func TestTLSRTTAndTCPFPFixture(t *testing.T) {
	data, err := os.ReadFile("../../scripts/tests/fixtures/tls_rtt_tcpfp_field.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			t.Fatalf("bad fixture line %q", line)
		}
		kind, raw, want := f[0], f[1], f[2]
		val := want
		if want == "" {
			val = strings.ReplaceAll(raw, "|", "/")
		}
		var hdr string
		if kind == "rtt" {
			hdr = chromeTuple + "|||" + "|" + val
		} else {
			hdr = chromeTuple + "|||" + "||" + val
		}
		p, ok := Parse(hdr)
		got := p.TLSRTT
		if kind != "rtt" {
			got = p.TCPFP
		}
		if want != "" && (!ok || got != want) {
			t.Errorf("%s %q: Parse gave %q (ok=%v), want %q", kind, raw, got, ok, want)
		}
		if want == "" && got != "" {
			t.Errorf("%s %q: the edge drops it, Parse kept %q", kind, raw, got)
		}
		// a rejected value of safe characters must reach the shape check:
		// the tuple parses, only the field reads empty
		if want == "" && !strings.ContainsAny(val, " ;") && !ok {
			t.Errorf("%s %q: the whole tuple was refused, not just the field", kind, raw)
		}
		n++
	}
	if n < 20 {
		t.Fatalf("only %d fixture lines", n)
	}
}

// Fields 11 and 12 change neither the id nor the earlier fields.
func TestTLSRTTAndTCPFPNotInTheID(t *testing.T) {
	base, _ := Parse(chromeTuple)
	full, ok := Parse(chromeTuple + "|||" + "|4842/3953/1142/0|mnwnns/64240/1452/8/123/d")
	if !ok || full.ID != base.ID || full.TLSRTT != "4842/3953/1142/0" || full.TCPFP != "mnwnns/64240/1452/8/123/d" {
		t.Fatalf("full %+v base id %s", full, base.ID)
	}
	if full.JA4 != "" || full.H2FP != "" {
		t.Fatalf("empty optional fields read as values: %+v", full)
	}
}

// QTPField is $cfm_qtp's shape and nothing else.
func TestQTPField(t *testing.T) {
	if got := QTPField("12_2334d4173f3b_0d9afe9b2f6b"); got != "12_2334d4173f3b_0d9afe9b2f6b" {
		t.Fatalf("qtp rejected: %q", got)
	}
	for _, bad := range []string{"", "12_2334D4173F3B_0d9afe9b2f6b", "1_2334d4173f3b_0d9afe9b2f6b",
		"123_2334d4173f3b_0d9afe9b2f6b", "12_2334d4173f3b_0d9afe9b2f6", "12_2334d4173f3b_0d9afe9b2f6b_",
		"t13d1516h2_8daaf6152771_bc9a4605e104"} {
		if QTPField(bad) != "" {
			t.Errorf("%q accepted as qtp", bad)
		}
	}
}

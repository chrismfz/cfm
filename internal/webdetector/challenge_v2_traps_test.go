package webdetector

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A trap hit is bound only to the client whose page carried it: the same IP,
// UA and cfm_chal value.
func TestTrapHit_Binding(t *testing.T) {
	const ip, cookie = "203.0.113.5", "c1"
	sig := trapSig(ip, pixelTestUA, cookie)
	if sig == trapSig(ip, pixelTestUA, "c2") || sig == trapSig("203.0.113.6", pixelTestUA, cookie) || sig == trapSig(ip, "other", cookie) {
		t.Fatal("the signature does not bind IP, UA and cookie")
	}
	for kind := range trapKinds {
		kind, bound, ok := trapHit(pixelReq(http.MethodGet, trapURL(kind, sig), ip, cookie), ip)
		if !ok || !bound || !trapKinds[kind] {
			t.Errorf("%s: ok=%v bound=%v", kind, ok, bound)
		}
	}
	cases := []struct {
		name, url, ip, cookie string
		ok, bound             bool
	}{
		{"another client's page", trapURL("comment", sig), "198.51.100.9", cookie, true, false},
		{"another cookie", trapURL("comment", sig), ip, "c2", true, false},
		{"no cookie", trapURL("comment", sig), ip, "", true, false},
		{"forged signature", trapURL("comment", "AAAAAAAAAAAAAAAA"), ip, cookie, true, false},
		{"no signature", "/__cfm_verify?trap=comment", ip, cookie, true, false},
		{"unknown kind", trapURL("anything", sig), ip, cookie, false, false},
	}
	for _, c := range cases {
		_, bound, ok := trapHit(pixelReq(http.MethodGet, c.url, c.ip, c.cookie), c.ip)
		if ok != c.ok || bound != c.bound {
			t.Errorf("%s: ok=%v bound=%v, want %v %v", c.name, ok, bound, c.ok, c.bound)
		}
	}
}

func TestServeTrap(t *testing.T) {
	trapRates.reset()
	t.Cleanup(trapRates.reset)
	r := pixelReq(http.MethodGet, trapURL("comment", trapSig("203.0.113.5", pixelTestUA, "c1")), "203.0.113.5", "c1")
	if !isTrapRequest(r) || isPixelRequest(r) {
		t.Fatal("a trap URL is not routed as a trap")
	}
	if isTrapRequest(pixelReq(http.MethodPost, "/__cfm_verify?trap=comment", "x", "")) ||
		isTrapRequest(pixelReq(http.MethodGet, "/__cfm_verify?m=1", "x", "")) {
		t.Fatal("isTrapRequest")
	}
	rec := httptest.NewRecorder()
	serveTrap(rec, r)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 ||
		!strings.Contains(rec.Header().Get("Cache-Control"), "no-store") ||
		rec.Header().Get("X-Robots-Tag") == "" {
		t.Fatalf("status %d, %d bytes, cache %q", rec.Code, rec.Body.Len(), rec.Header().Get("Cache-Control"))
	}
	// Its own per-client limit: past the page budget, 429.
	var last int
	for i := 0; i <= pixelRateBurst; i++ {
		rec = httptest.NewRecorder()
		serveTrap(rec, pixelReq(http.MethodGet, "/__cfm_verify?trap=comment", "203.0.113.7", ""))
		last = rec.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", last)
	}
}

func TestTrapLine(t *testing.T) {
	got := trapLine("css_hidden", true, "203.0.113.5", "www.example.gr", "", `bot "x"`)
	want := `[challenge] trap=css_hidden bound=1 ip=203.0.113.5 host=www.example.gr tls_fp=- ua="bot \"x\""`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// The markup carries each link trap where only a scraper finds it, the hidden
// block that holds the field and the signature for the confirm step's decoy,
// and nothing a person can reach.
func TestTrapPageHTML(t *testing.T) {
	sig := "SIGsig_-0"
	h := trapPageHTML(sig)
	for _, want := range []string{
		`<!-- <a href="/__cfm_verify?trap=comment&s=` + sig + `">`,
		`<script type="ignore"><a href="/__cfm_verify?trap=script_ignore&s=` + sig + `">`,
		`<div id="cfm-hp" style="display:none" aria-hidden="true" data-k="` + sig + `">`,
		`<a href="/__cfm_verify?trap=css_hidden&s=` + sig + `" tabindex="-1">`,
		`<input type="text" name="website" id="cfm-hf" tabindex="-1" autocomplete="off" value="">`,
	} {
		if !strings.Contains(h, want) {
			t.Errorf("missing %s", want)
		}
	}
	// The rendered page carries it after the page script, the confirm
	// step's decoy comes before the real button, and both share one handler.
	page := challengeHTML()
	if i, j := strings.Index(page, "</script>\n  %s\n</body>"), strings.LastIndex(page, "</body>"); i < 0 || j < i {
		t.Fatal("the trap block is not placed after the page script")
	}
	if strings.Index(page, "card.appendChild(d);") > strings.Index(page, "card.appendChild(b);") ||
		!strings.Contains(page, "d.style.display = 'none';") || !strings.Contains(page, "d.tabIndex = -1;") ||
		!strings.Contains(page, "b.addEventListener('click', proceed);") {
		t.Fatal("the decoy button is not first, hidden and sharing the real button's handler")
	}
	if !strings.Contains(page, "cfmCheckHF();") {
		t.Fatal("the hidden field is not checked at the POST")
	}
}

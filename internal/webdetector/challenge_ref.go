package webdetector

import (
	"net/http"
	"time"
)

// The challenge page's reference (Ref, 2026-12-01): a short id printed small
// at the bottom of the page, like a CDN's ray id, so a visitor who is stuck
// can quote it and an operator can find that visitor's lines with one grep
// (ref=<id>). The footer reads "Ref: <id> · <vhost> · <UTC minute>": the
// vhost, never the node's name (a node serves other people's brands), and
// the minute the page was served, so a page that wrote no line at all (no
// JavaScript ran) still names where and when to look in the access log. No
// visitor IP is shown: it would land in every screenshot posted to a forum
// or a ticket, and the operator finds it from the ref, the vhost and the
// minute.
//
// The id is the first refLen characters of the page's signature
// (trapSigOfToken over the page token: IP, UA, cfm_chal), which the page
// already carries in its trap and stylesheet URLs, so it exposes nothing
// new and stays the same across the reloads of one browser while its cookie
// lives: "stuck, retried five times" is one ref, not five. Two visitors share
// one only by a 48-bit collision.
//
// Where ref= is written (refSuffix, the last field before any trailing
// free text):
//   - the solved, v2_reject and confirm lines: from the canonical token at
//     the verify (ChallengeSolve.pageSig);
//   - verify_reject: the X-CFM-Ref header the page sends with every verify
//     (it reads the footer), else the cookie's own page signature. The
//     header is the client's: it only labels the line, never decides;
//   - trap= lines: from the URL's s=; res_orphan= lines: from its p= (both
//     the page's signature, carried as the page wrote it).
//
// Log lines only: the id is not in any history row or API payload.

const (
	refLen    = 8
	refHeader = "X-CFM-Ref"
)

// pageRef is a page signature's reference ("" for a malformed one).
func pageRef(sig string) string {
	if !resPageSigOK(sig) {
		return ""
	}
	return sig[:refLen]
}

// refOK reports a well-formed reference: refLen base64url characters.
func refOK(ref string) bool {
	if len(ref) != refLen {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// refSuffix renders " ref=<id>", "" for none.
func refSuffix(ref string) string {
	if !refOK(ref) {
		return ""
	}
	return " ref=" + ref
}

// RefSuffix is a solve's " ref=" field.
func (s ChallengeSolve) RefSuffix() string { return refSuffix(pageRef(s.pageSig)) }

// verifyRef is a verify request's reference for its verify_reject line: the
// page's X-CFM-Ref header when well-formed, else the cookie's own page
// signature from address ip, else "".
func verifyRef(r *http.Request, ip string) string {
	if h := r.Header.Get(refHeader); refOK(h) {
		return h
	}
	if sig, ok := pageSigOfRequest(r, ip); ok {
		return pageRef(sig)
	}
	return ""
}

// refFooterHTML is the page's footer: the reference, the vhost (escaped)
// and the minute it was served, in UTC.
func refFooterHTML(sig, host string, now time.Time) string {
	return `<div id="cfm-ref" data-ref="` + pageRef(sig) + `" style="position:fixed;left:0;right:0;bottom:10px;text-align:center;font-size:12px;opacity:.55">Ref: ` +
		pageRef(sig) + ` · ` + htmlEscape(host) + ` · ` + now.UTC().Format("2006-01-02 15:04") + ` UTC</div>`
}

package webdetector

import (
	"net/http"
	"strings"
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
// lives, from the same IP and UA (the token binds the full address: a
// mobile handover or an IPv6 privacy-address change makes a new ref):
// "stuck, retried five times" is one ref, not five. Two visitors can share
// one (48 bits: among a million pages a day, the chance that any two share
// one is about 0.2 %); the vhost and the minute in the footer tell them
// apart.
//
// Where ref= is written (refSuffix, the last field before any trailing
// free text):
//   - the solved, v2_reject and confirm lines: from the canonical token at
//     the verify (ChallengeSolve.pageSig);
//   - verify_reject: the X-CFM-Ref header the page sends with every verify
//     (it reads the footer: what the visitor saw, even when the cookie has
//     changed since), else the cookie's own page signature. The header is
//     the client's: anyone can write any well-formed ref, one copied from a
//     visitor's screenshot included, so a grep for that ref also finds
//     their verify_reject lines (and a replayed trap or orphan URL carries
//     whatever signature it holds): the ref labels, never authenticates;
//     read each line's ip=. It never decides;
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
func refOK(ref string) bool { return b64urlOfLen(ref, refLen) }

// b64urlOfLen reports s is exactly n characters of the base64url alphabet
// (no padding): the ONE check behind a page signature and its ref.
func b64urlOfLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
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

// RefSuffix is a solve's " ref=" field (Ref, set at the verify).
func (s ChallengeSolve) RefSuffix() string { return refSuffix(s.Ref) }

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

// refFooterHTML is the page's footer: a rule, then the reference, the vhost
// (escaped; "-" for none) and the minute it was served, in UTC, then the
// product line ("Performance and Security by CFM": the product, never the
// company running the node, nor the node's name). The vhost is a link to
// https://<vhost>/ only on a web-scope challenge (link: on a panel port the
// site on 443 is not where the visitor was going) and only when it is a
// plain DNS name (refLinkHost); any other
// value (an IP literal, a stray character the Host header carried) stays
// plain escaped text. In the page's flow, under the card (the body is a
// centred column), never fixed over it: on a short viewport a fixed footer
// covered the Continue button. A long host wraps instead of overflowing.
// Styled by the page's own inline <style> (#cfm-ref), never the external
// stylesheet.
func refFooterHTML(sig, host string, link bool, now time.Time) string {
	ref := pageRef(sig)
	where := "-"
	if host != "" {
		where = htmlEscape(host)
		if link && refLinkHost(host) {
			where = `<a href="https://` + host + `/">` + where + `</a>`
		}
	}
	return `<footer id="cfm-ref" data-ref="` + ref + `"><hr><p>Ref: <code>` + ref + `</code> · ` +
		where + ` · ` + now.UTC().Format("2006-01-02 15:04") + ` UTC</p>` +
		`<p>Performance and Security by <a href="https://netalyx.com/" rel="noreferrer">CFM</a></p></footer>`
}

// refLinkHost reports a host the footer may link: a lower-case DNS name of
// letters, digits, '-' and '.', with a dot, no empty label, no label
// starting or ending with '-', and a last label (the TLD) that starts with
// a letter. That last rule keeps every IP literal out, the forms a browser
// reads as IPv4 too (203.0.113.5, 0x7f.0x1, 0177.0.0.1: a URL host whose
// last label is a number is an IPv4 address).
func refLinkHost(h string) bool {
	if len(h) == 0 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	return tld[0] >= 'a' && tld[0] <= 'z'
}

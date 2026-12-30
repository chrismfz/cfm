package tlsfp

import (
	"regexp"
	"strings"
)

// The client's TCP SYN, as cfm-edge read it (its patches/nginx/0004, $cfm_syn),
// in CFM's own layout:
//
//	OPTIONS/WINDOW/MSS/SCALE/TTL/FLAGS     mstnw/64240/1460/7/57/d
//
// OPTIONS is a letter per TCP option in wire order: m MSS, s SACK permitted,
// t timestamps, n NOP, w window scale, z end of list (and each padding byte
// after it), x with its number for any other kind (x34). "-" stands for no
// option, no MSS, no scale. TTL is as received; FLAGS: "d" IPv4 DF, "e" ECN,
// "de", "-".

var synShape = regexp.MustCompile(`^(?:-|(?:[mstnwz]|x[0-9]{1,3})+)/[0-9]{1,5}/(?:-|[0-9]{1,5})/(?:-|[0-9]{1,3})/[0-9]{1,3}/(?:d|e|de|-)$`)

// TCPFPField returns a SYN the edge sent; "" when it has not that shape.
func TCPFPField(s string) string { return shaped(synShape, s) }

// SYNStack is the part of a SYN (CFM's layout) that is the client's stack: the
// options, the window, the MSS and the scale, without the TTL and the flags,
// which the path changes. "" for anything else.
func SYNStack(s string) string {
	i := strings.LastIndexByte(s, '/')
	if i < 0 {
		return ""
	}
	i = strings.LastIndexByte(s[:i], '/')
	if i < 0 {
		return ""
	}
	return s[:i]
}

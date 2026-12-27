package tlsfp

import (
	"regexp"
	"strconv"
	"strings"
)

// The client's TCP SYN, as cfm-edge read it (its patches/nginx/0004). CFM keeps
// it in its own layout, cfm-edge's $cfm_syn:
//
//	OPTIONS/WINDOW/MSS/SCALE/TTL/FLAGS     mstnw/64240/1460/7/57/d
//
// OPTIONS is a letter per TCP option in wire order: m MSS, s SACK permitted,
// t timestamps, n NOP, w window scale, z end of list (and each padding byte
// after it), x with its number for any other kind (x34). "-" stands for no
// option, no MSS, no scale. TTL is as received; FLAGS: "d" IPv4 DF, "e" ECN,
// "de", "-".
//
// The older layout, $cfm_tcpfp's, is WINDOW_OPTIONS_MSS_SCALE/TTL/FLAGS with the
// options' numbers joined by "-" and "00" for what is absent; its first part is
// laid out as FoxIO's JA4T (cfm-edge NATIVE-FP.md, "The licence"). It is read,
// written in CFM's layout, and never kept.

// synShape is CFM's layout, oldSYNShape the older one.
var (
	synShape    = regexp.MustCompile(`^(?:-|(?:[mstnwz]|x[0-9]{1,3})+)/[0-9]{1,5}/(?:-|[0-9]{1,5})/(?:-|[0-9]{1,3})/[0-9]{1,3}/(?:d|e|de|-)$`)
	oldSYNShape = regexp.MustCompile(`^[0-9]{1,5}_[0-9]{1,3}(?:-[0-9]{1,3})*_[0-9]{1,5}_[0-9]{1,3}/[0-9]{1,3}/(?:d|e|de|-)$`)
)

// TCPFPField returns a SYN the edge sent, in either layout, in CFM's; "" when it
// has neither shape.
func TCPFPField(s string) string {
	if strings.IndexByte(s, '_') < 0 { // only the older layout has one
		return shaped(synShape, s)
	}
	if !oldSYNShape.MatchString(s) {
		return ""
	}
	first, rest, _ := strings.Cut(s, "/")
	p := strings.Split(first, "_")
	var b strings.Builder
	if p[1] == "00" {
		b.WriteByte('-')
	} else {
		for k := range strings.SplitSeq(p[1], "-") {
			n, _ := strconv.Atoi(k)
			switch n {
			case 0:
				b.WriteByte('z')
			case 1:
				b.WriteByte('n')
			case 2:
				b.WriteByte('m')
			case 3:
				b.WriteByte('w')
			case 4:
				b.WriteByte('s')
			case 8:
				b.WriteByte('t')
			default:
				b.WriteByte('x')
				b.WriteString(strconv.Itoa(n))
			}
		}
	}
	b.WriteString("/" + p[0])
	for _, v := range p[2:] { // MSS, scale
		if v == "00" {
			v = "-"
		}
		b.WriteString("/" + v)
	}
	b.WriteString("/" + rest)
	return b.String()
}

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

// SYNStackAs is a stack CFM kept, in CFM's layout: one written before it kept
// SYNs in that layout (WINDOW_OPTIONS_MSS_SCALE) is rewritten, anything else is
// as it was.
func SYNStackAs(s string) string {
	if strings.IndexByte(s, '_') < 0 {
		return s
	}
	if v := SYNStack(TCPFPField(s + "/0/-")); v != "" {
		return v
	}
	return s
}

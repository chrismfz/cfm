package edgecli

import (
	"bytes"
	"strings"
	"testing"

	"cfm/internal/dnat"
)

// `cfm edge`, `edge status` and `edge web` answer a help word with the usage
// and call nothing (`edge status --help` said "takes no arguments").
func TestCLIHelpWordsCallNothing(t *testing.T) {
	var out, errOut bytes.Buffer
	fail := func(what string) { t.Errorf("%s called on a help word", what) }
	d := deps{
		out:       &out,
		errOut:    &errOut,
		summary:   func() dnat.Summary { fail("summary"); return dnat.Summary{} },
		dnat:      func([]string) int { fail("dnat"); return 0 },
		realip:    func([]string) int { fail("realip"); return 0 },
		verdict:   func(bool) (bool, string) { fail("verdict"); return true, "" },
		ipv6:      func() ([]string, error) { fail("ipv6"); return nil, nil },
		check:     func(int) ([]byte, error) { fail("check"); return nil, nil },
		setIPv6:   func(string, []string) int { fail("setIPv6"); return 0 },
		body:      func() bodyState { fail("body"); return bodyState{} },
		setBody:   func(bool) int { fail("setBody"); return 0 },
		certs:     func() certsState { fail("certs"); return certsState{} },
		setServe:  func(bool) int { fail("setServe"); return 0 },
		setBlob:   func(bool) int { fail("setBlob"); return 0 },
		setParse:  func(bool) int { fail("setParse"); return 0 },
		setNative: func(bool) int { fail("setNative"); return 0 },
		waf:       func() dropState { fail("waf"); return dropState{} },
		setWaf:    func(bool) int { fail("setWaf"); return 0 },
		geoEdge:   func() geoState { fail("geoEdge"); return geoState{} },
		setGeo:    func(string) int { fail("setGeo"); return 0 },
		geo:       func(string, geoOpts) int { fail("geo"); return 0 },
	}
	for _, h := range []string{"-h", "--help", "help"} {
		for _, pre := range [][]string{{}, {"status"}, {"web"}, {"ipv6"}, {"ipv6", "status"}, {"ipv6", "on"}, {"ipv6", "off"}, {"ipv6", "on", "cfm-edge"}, {"body"}, {"body", "status"}, {"body", "on"}, {"body", "off"}, {"body", "default"}, {"certs"}, {"certs", "status"}, {"certs", "serve"}, {"certs", "serve", "on"}, {"certs", "serve", "off"}, {"certs", "blob"}, {"certs", "blob", "on"}, {"certs", "blob", "off"}, {"certs", "parse"}, {"certs", "parse", "on"}, {"certs", "parse", "off"}, {"certs", "native"}, {"certs", "native", "on"}, {"certs", "native", "off"}, {"waf"}, {"waf", "status"}, {"waf", "on"}, {"waf", "off"}, {"geo"}, {"geo", "status"}, {"geo", "check"}, {"geo", "check", "--asn"}, {"geo", "build"}, {"geo", "build", "--accept-shrink"}, {"geo", "on"}, {"geo", "off"}, {"geo", "native"}, {"geo", "native", "on"}, {"geo", "native", "off"}} {
			out.Reset()
			args := append(append([]string{}, pre...), h)
			want := "cfm edge [status]"
			if len(pre) > 0 && pre[0] == "ipv6" {
				want = "cfm edge ipv6"
			}
			if len(pre) > 0 && pre[0] == "body" {
				want = "cfm edge body"
			}
			if len(pre) > 0 && pre[0] == "certs" {
				want = "cfm edge certs"
			}
			if len(pre) > 0 && pre[0] == "waf" {
				want = "cfm edge waf"
			}
			if len(pre) > 0 && pre[0] == "geo" {
				want = "cfm edge geo"
			}
			if rc := run(args, d); rc != 0 || !strings.Contains(out.String(), want) {
				t.Errorf("%q: rc=%d out=%q err=%q", args, rc, out.String(), errOut.String())
			}
		}
	}
}

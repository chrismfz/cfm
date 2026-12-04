package detectorscfg

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rt(t *testing.T, content string, mut func(*AdminConfig)) string {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "detectors.conf"), []byte(content), 0o600)
	cfg, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mut != nil {
		mut(&cfg)
	}
	out, _ := RenderAdminConfig(dir, cfg)
	return out
}

func show(name, in, out string) {
	fmt.Printf("=== %s (identical=%v)\n--- in:\n%s--- out:\n%s\n", name, in == out, strings.ReplaceAll(in, "\r", "\\r"), strings.ReplaceAll(out, "\r", "\\r"))
}

func TestZZReview(t *testing.T) {
	ref, _ := os.ReadFile("../../configs/detectors.conf")
	out := rt(t, string(ref), nil)
	fmt.Printf("reference identical=%v len %d->%d\n", out == string(ref), len(ref), len(out))
	if out != string(ref) {
		a := strings.Split(string(ref), "\n")
		b := strings.Split(out, "\n")
		n := 0
		for i := 0; i < len(a) && i < len(b) && n < 6; i++ {
			if a[i] != b[i] {
				fmt.Printf("first diff line %d: %q vs %q\n", i+1, a[i], b[i])
				n++
				break
			}
		}
		fmt.Println("lines", len(a), len(b))
	}
	cases := map[string]string{
		"dupkey": "[s]\nENABLED = 1\nK = a\n  x\nK = b\nM = 1\n",
		"journal": "[s]\nENABLED = 1\nJOURNAL_MATCHES =\n  _SYSTEMD_UNIT=postfix.service\n  _SYSTEMD_UNIT=dovecot.service\nM = 1\n",
		"other-first": "[s]\n  stray line\nENABLED = 1\n",
		"crlf": "[s]\r\nENABLED = 1\r\nR =\r\n  a\r\n  b\r\n\r\n[t]\r\nX = 1\r\n",
		"noblank": "[s]\nA = 1\n[t]\nB = 2\n\n\n[u]\nC = 3\n",
		"quoted": "[s]\nBLOCK = \"15m\" ; note\nW = '60s'\nE = \"\"\nQ = \"a ; b\"\n",
		"regexbracket": "[custom_x]\nFAIL_REGEX =\n  [Ff]ailed from (?P<ip>\\S+)\n  user=(?P<user>\\S+) rhost=(?P<ip>\\S+)\nM = 1\n",
		"leading-ws": "\n\n# pre\n[s]\nA = 1\n",
		"dupsection": "[s]\nA = 1\n\n[t]\nB = 1\n\n[s]\nC = 2\n",
		"inlinecont": "[s]\nR = first\n  second\nM = 1\n",
	}
	for n, c := range cases {
		show(n, c, rt(t, c, nil))
	}
	// changed
	show("crlf-change", cases["crlf"], rt(t, cases["crlf"], func(c *AdminConfig) { c.Core[0].Keys["R"] = "a\nc" }))
	show("multi->single->", cases["inlinecont"], rt(t, cases["inlinecont"], func(c *AdminConfig) { c.Core[0].Keys["R"] = "first" }))
	show("dup-change-M", cases["dupkey"], rt(t, cases["dupkey"], func(c *AdminConfig) { c.Core[0].Keys["M"] = "2" }))
	show("quoted-change", cases["quoted"], rt(t, cases["quoted"], func(c *AdminConfig) { c.Core[0].Keys["Q"] = "a ; c"; c.Core[0].Keys["BLOCK"] = "30m" }))
	show("regexbracket-typed", "[custom_x]\nFAIL_REGEX = a\n", rt(t, "[custom_x]\nFAIL_REGEX = a\n", func(c *AdminConfig) { c.Core[0].Keys["FAIL_REGEX"] = "[Ff]ailed (?P<ip>\\S+)\nuser=(?P<user>\\S+)" }))
	show("multi with trailing comment then removed tail", "[s]\nR =\n  a\n  b\n# about M\nM = 1\n", rt(t, "[s]\nR =\n  a\n  b\n# about M\nM = 1\n", func(c *AdminConfig) { c.Core[0].Keys["R"] = "" }))
	show("nil global", "[global]\nDEFAULT_EVERY = 30s\n\n[s]\nA = 1\n", rt(t, "[global]\nDEFAULT_EVERY = 30s\n\n[s]\nA = 1\n", func(c *AdminConfig) { c.Global = nil }))
	show("advanced raw", "[webdetector]\nA = 1\n", rt(t, "[webdetector]\nA = 1\n", func(c *AdminConfig) { c.Advanced[0].RawLines = []string{"A = 2", "B = 3"} }))
	show("lowercase json key", "[s]\nBLOCK = 1h\n", rt(t, "[s]\nBLOCK = 1h\n", func(c *AdminConfig) { c.Core[0].Keys["block"] = "permanent" }))
	// what the page sees
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "detectors.conf"), []byte(cases["regexbracket"]+cases["journal"]+"[e]\nFAIL_REGEX =\n  a(?P<ip>x)\n"), 0o600)
	cfg, _, _ := LoadAdminConfig(dir)
	for _, s := range cfg.Core {
		fmt.Printf("SECTION %q keys=%q\n", s.Name, s.Keys)
	}
}

package apiserver

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// A finding's severity is one that sevRank and the root-cause engine (mcpserver) know: "crit" ranked as ok, and an edge
// without its tables or its log line read as healthy.
func TestEdgeHealthSeverities(t *testing.T) {
	files, err := filepath.Glob("edge_health*.go")
	if err != nil || len(files) < 10 {
		t.Fatal(files, err)
	}
	re := regexp.MustCompile(`\.add\([^,"]+,\s*"([a-z]+)"`)
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			n++
			switch m[1] {
			case "ok", "info", "unknown", "warn", "critical":
			default:
				t.Errorf("%s: severity %q", f, m[1])
			}
		}
	}
	if n < 50 {
		t.Errorf("only %d findings seen", n)
	}
}

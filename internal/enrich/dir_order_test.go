package enrich

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// staleFirst finds a reader that names a search order by hand with something
// before the updater's directory.
var staleFirst = regexp.MustCompile(
	`(enrich(pkg)?\.New|EnableEnrichment|preferExisting)\((cfgDir|"[^"]*")|EnrichDirs\s*=\s*\[\]string\{\s*"`)

func TestGeoDirOrder(t *testing.T) {
	if d := DefaultDirs(); len(d) != 2 || d[0] != UpdaterDir {
		t.Fatalf("DefaultDirs() = %v, want the updater's directory first", d)
	}
	for _, bad := range []string{
		`enrich.New("/etc/cfm", "/var/lib/cfm/maxmind")`,
		`be.EnableEnrichment(cfgDir, "/var/lib/cfm/maxmind")`,
		`cfg.EnrichDirs = []string{"/etc/cfm", "/var/lib/cfm/maxmind"}`,
	} {
		if !staleFirst.MatchString(bad) {
			t.Fatalf("the matcher misses %s", bad)
		}
	}
	files := 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files++
			for i, l := range strings.Split(string(b), "\n") {
				if staleFirst.MatchString(l) {
					t.Errorf("%s:%d: use enrich.DefaultDirs() / enrich.UpdaterDir first: %s", p, i+1, strings.TrimSpace(l))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("read only %d Go files: the walk is broken", files)
	}
}

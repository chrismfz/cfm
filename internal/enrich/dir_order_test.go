package enrich

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// byHand finds a reader that writes a search order of its own; etcFirst any
// line that names /etc/cfm before the updater's directory, whatever the shape.
var (
	byHand = regexp.MustCompile(
		`(enrich(pkg)?\.New|EnableEnrichment|preferExisting)\((\w*[cC](on)?f(i)?g(\.|Dir)|"[^"]*")|EnrichDirs\s*[:=]+\s*\[\]string\{\s*"`)
	etcFirst = regexp.MustCompile(`/etc/cfm["':,; ].*(/var/lib/cfm/maxmind|UpdaterDir)`)
)

func staleFirst(l string) bool {
	if strings.HasPrefix(strings.TrimSpace(l), "//") {
		return false
	}
	// cfg.EnrichDirs is the operator's own list (or DefaultDirs).
	return etcFirst.MatchString(l) || byHand.MatchString(strings.ReplaceAll(l, "cfg.EnrichDirs...", ""))
}

func TestGeoDirOrder(t *testing.T) {
	if d := DefaultDirs(); len(d) != 2 || d[0] != UpdaterDir {
		t.Fatalf("DefaultDirs() = %v, want the updater's directory first", d)
	}
	for _, bad := range []string{
		`enrich.New("/etc/cfm", "/var/lib/cfm/maxmind")`,
		`be.EnableEnrichment(cfgDir, "/var/lib/cfm/maxmind")`,
		`cfg.EnrichDirs = []string{"/etc/cfm", "/var/lib/cfm/maxmind"}`,
		`EnrichDirs: []string{"/etc/cfm", "/var/lib/cfm/maxmind"},`,
		`dirs = []string{"/etc/cfm", "/var/lib/cfm/maxmind"}`,
		`kvStrClean(kv, "ENRICH_DIRS", "/etc/cfm:/var/lib/cfm/maxmind")`,
		`enrich.New(cfg.Dir, enrich.UpdaterDir)`,
		`enrich.New(configDir, enrich.UpdaterDir)`,
	} {
		if !staleFirst(bad) {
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
				if staleFirst(l) {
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

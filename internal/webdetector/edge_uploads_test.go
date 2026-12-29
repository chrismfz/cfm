package webdetector

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"cfm/internal/clam"
)

func TestEdgeUploadsPolicy(t *testing.T) {
	t.Cleanup(func() { SetClamScanPolicy(false, false, false); clamPolicyKnown.Store(false) })
	hosts := func(names ...string) func() []excludeEntry {
		return func() (l []excludeEntry) {
			for _, n := range names {
				l = append(l, excludeEntry{Type: "host", Value: n})
			}
			return append(l, excludeEntry{Type: "path", Value: "/x"}, excludeEntry{Type: "host", Value: "a b"})
		}
	}
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	clamPolicyKnown.Store(false)
	if _, ok := b.edgeUploadsPolicy(); ok {
		t.Error("a policy before cfm.conf was read")
	}
	SetClamScanPolicy(true, true, false)
	if _, ok := b.edgeUploadsPolicy(); ok {
		t.Error("a policy without a scanner")
	}
	b.clam.Store(&clamWiring{mgr: &queueScanner{}})
	b.ListClamScanOverrides, b.ListClamModeOverrides = hosts("off.test"), hosts("Wait.test", "off.test")
	for _, x := range []struct {
		on, scan, inline bool
		want             string
	}{
		{true, true, false, "all scan\nhost off.test off\nhost wait.test inline\n"},
		{true, true, true, "all inline\nhost off.test off\nhost wait.test scan\n"},
		{true, false, false, "all off\nhost off.test inline\n"},
		{false, true, false, "all off\n"},
	} {
		SetClamScanPolicy(x.on, x.scan, x.inline)
		got, ok := b.edgeUploadsPolicy()
		if want := "cfm-uploads 1\ndir " + EdgeUploadsDir + "\nmax 104857600\n" + x.want + "end\n"; !ok || got != want {
			t.Errorf("%+v: %v %q", x, ok, got)
		}
	}
	var _ clam.Enqueuer = (*queueScanner)(nil)
}

// A body can be linked only within one mount: cfm-edge's unit makes one of /var/lib/cfm/nginx.
func TestEdgeUploadsDirIsNextToTheBodies(t *testing.T) {
	conf, err := os.ReadFile("../../configs/cfm-edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*client_body_temp_path\s+([^\s;]+)`).FindSubmatch(conf)
	if m == nil || filepath.Dir(string(m[1])) != filepath.Dir(EdgeUploadsDir) || !strings.HasPrefix(EdgeUploadsDir, "/var/lib/cfm/nginx/") {
		t.Errorf("%s and %s", m, EdgeUploadsDir)
	}
}

package webdetector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The file is cfm-edge's modules/cfm_cache/tests/node.policy too. -update-edge-node writes it anew.
func TestEdgeNodeFixture(t *testing.T) {
	const path = "../../scripts/tests/fixtures/edge_node.policy"
	rows := edgeNodeRows(EdgeNodeSwitches{CookieRefresh: true, CookieLifeSec: 3600, Policies: true, SiteCache: true,
		PanelWAF: "logonly", PanelPolicy: "Enforce", PanelDecision: "0",
		WAF:        []WAFSetting{{"402", "logonly"}, {"block_ttl_sec", "60"}},
		WAFTestIPs: []string{"203.0.113.7", " ::ffff:203.0.113.7", "2001:DB8::7", "nobody", "fe80::1%eth0"}})
	got := edgePolicyEncode(edgeNodeMagic, 7, 1700000000, rows)
	if os.Getenv("UPDATE_EDGE_NODE") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestEdgeNodeRowsKeepTheLifeInBounds(t *testing.T) {
	for in, want := range map[int]string{0: " 1\n", -5: " 1\n", 60: " 60\n", 40 * 86400: " 2592000\n"} {
		if got := string(edgeNodeRows(EdgeNodeSwitches{CookieLifeSec: in})); !strings.Contains(got, "s cookie_life"+want) {
			t.Errorf("%d: %s", in, got)
		}
	}
}

// What is the usual has no line: a cfm-edge from before them goes on as it did.
func TestEdgeNodePanelModes(t *testing.T) {
	for _, mode := range []string{"", "enforce", "2", " ENFORCE ", "nonsense"} {
		if got := string(edgeNodeRows(EdgeNodeSwitches{PanelWAF: mode, PanelPolicy: mode, PanelDecision: mode})); strings.Contains(got, "\np ") {
			t.Errorf("%q: %s", mode, got)
		}
	}
	for mode, want := range map[string]string{"off": "off", "0": "off", "LogOnly": "logonly", "1": "logonly"} {
		if got := string(edgeNodeRows(EdgeNodeSwitches{PanelPolicy: mode})); !strings.Contains(got, "\np policy "+want+"\nw on\nend 8\n") {
			t.Errorf("%q: %s", mode, got)
		}
	}
}

// Nothing before the configuration is known; then the bridge that serves writes it, and again when a switch changes.
func TestEdgeNodeTheBridgeWritesIt(t *testing.T) {
	old, state, wanted, was := edgeNodeSpare, defaultStateDir, edgeTablesWanted, publishedEdgeNode.Load()
	edgeNode, defaultStateDir = edgePolicyState{}, t.TempDir()
	edgeNodeSpare = filepath.Join(defaultStateDir, "spare")
	edgeTablesWanted = func() bool { return true }
	publishedEdgeNode.Store(nil)
	path := defaultStatePath(edgeNodeFile)
	if writeEdgeNode(context.Background(), path, time.Now()); fileThere(path) {
		t.Error("switches that nobody knows were written")
	}
	PublishEdgeNodeSwitches(EdgeNodeSwitches{SiteCache: true, CookieLifeSec: 60})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); (&NginxBridge{}).runEdgeNode(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		edgeNode, edgeNodeSpare, defaultStateDir, edgeTablesWanted = edgePolicyState{}, old, state, wanted
		publishedEdgeNode.Store(was)
	})
	has := func(row string) bool {
		for range 60 {
			if b, _ := os.ReadFile(path); strings.Contains(string(b), row) {
				return true
			}
			time.Sleep(100 * time.Millisecond)
		}
		return false
	}
	if !has("\ns site_cache 1\n") {
		t.Fatal("no file")
	}
	PublishEdgeNodeSwitches(EdgeNodeSwitches{CookieLifeSec: 60})
	if !has("\ns site_cache 0\n") {
		t.Error("a switch that changed did not get there")
	}
	src, err := os.ReadFile("nginx_bridge.go")
	if err != nil || !strings.Contains(string(src), "\n\tfiles.Go(func() { b.runEdgeNode(ctx) })\n") {
		t.Error("the bridge does not start it")
	}
}

func fileThere(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Behind: what the configuration says is not in the file, and has had its time to get there.
func TestEdgeNodePolicyFileBehind(t *testing.T) {
	oldSpare, state, was, at := edgeNodeSpare, defaultStateDir, publishedEdgeNode.Load(), publishedEdgeNodeAt.Load()
	defaultStateDir = t.TempDir()
	edgeNodeSpare = filepath.Join(defaultStateDir, "spare")
	t.Cleanup(func() {
		edgeNodeSpare, defaultStateDir = oldSpare, state
		publishedEdgeNode.Store(was)
		publishedEdgeNodeAt.Store(at)
	})
	has := EdgeNodeSwitches{CookieLifeSec: 60}
	if err := os.WriteFile(defaultStatePath(edgeNodeFile), edgePolicyEncode(edgeNodeMagic, 3, 1700000000, edgeNodeRows(has)), 0o600); err != nil {
		t.Fatal(err)
	}
	PublishEdgeNodeSwitches(has)
	later := time.Now().Add(time.Minute)
	if seq, written, behind, err := EdgeNodePolicyFile(later); seq != 3 || written != 1700000000 || behind || err != nil {
		t.Error(seq, written, behind, err)
	}
	PublishEdgeNodeSwitches(EdgeNodeSwitches{CookieLifeSec: 60, WAF: []WAFSetting{{"402", "block"}}})
	if _, _, behind, err := EdgeNodePolicyFile(time.Now()); behind || err != nil {
		t.Error("it had no time yet", err)
	}
	if _, _, behind, err := EdgeNodePolicyFile(later); !behind || err != nil {
		t.Error("not behind", err)
	}
}

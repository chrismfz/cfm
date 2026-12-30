package detectors

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	webdet "cfm/internal/webdetector"
)

// The webdetector names the sockets it serves the edge on: its bridge's
// (none when the bridge is off) and its log ingest's. The manager keeps
// exactly those listeners.
func TestWebdetectorNamesItsEdgeSockets(t *testing.T) {
	defer webdet.SetDefaultDirsForTest(t.TempDir())()
	for _, sock := range []string{"/tmp/cfm-test-not-listened.sock", ""} {
		eng := webdet.NewEngine(webdet.Config{Every: 5 * time.Second, Window: 2 * time.Minute, OpenRestySock: sock})
		eng.SetIngestSocket(webdet.NewIngestSocket()) // as the factory does
		var d interface{} = &webdetectorWrapped{eng: eng}
		es, ok := d.(edgeSockPather)
		if !ok {
			t.Fatal("webdetectorWrapped is not an edgeSockPather")
		}
		want := []string{webdet.DefaultIngestSockPath}
		if sock != "" {
			want = []string{sock, webdet.DefaultIngestSockPath}
		}
		if got := es.EdgeSockPaths(); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("EDGE_SOCK %q: EdgeSockPaths %q, want %q", sock, got, want)
		}
	}
}

// maybeReload collects the started detectors' edge sockets in the section
// loop and keeps only those listeners after it; the daemon's stop closes them
// all. Without the collection every reload would close the socket again.
func TestManagerRetainsTheEdgeSocketsAcrossReloads(t *testing.T) {
	src, err := os.ReadFile("manager.go")
	if err != nil {
		t.Fatal(err)
	}
	s := regexp.MustCompile(`(?m)//.*$`).ReplaceAllString(string(src), "")
	start := strings.Index(s, "func (m *manager) maybeReload(")
	if start < 0 {
		t.Fatal("maybeReload not found")
	}
	body := s[start:]
	if end := strings.Index(body[1:], "\nfunc "); end > 0 {
		body = body[:end+1]
	}
	stop := strings.Index(body, "m.stopAll()")
	loop := strings.LastIndex(body, "for _, secName := range startOrder(secs.ByName) {")
	collect := strings.Index(body, "edgeSocks = append(edgeSocks, es.EdgeSockPaths()...)")
	retain := strings.Index(body, "webdet.RetainEdgeSockets(edgeSocks...)")
	switch {
	case stop < 0 || loop < 0 || collect < 0 || retain < 0:
		t.Fatalf("maybeReload is missing a piece: stopAll=%d loop=%d collect=%d retain=%d", stop, loop, collect, retain)
	case !(stop < loop && loop < collect && collect < retain):
		t.Fatal("the edge sockets must be collected in the section loop and retained after it")
	}

	loopFn := s[strings.Index(s, "func (m *manager) loop("):]
	loopFn = loopFn[:strings.Index(loopFn[1:], "\nfunc ")+1]
	if !regexp.MustCompile(`m\.stopAll\(\)\s*webdet\.RetainEdgeSockets\(\)`).MatchString(loopFn) {
		t.Fatal("the daemon's stop (loop, parent done) must close the edge sockets after stopAll")
	}
}

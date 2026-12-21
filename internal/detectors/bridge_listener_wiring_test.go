package detectors

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	webdet "cfm/internal/webdetector"
)

// The webdetector the factory returns names its bridge's socket, and none
// when the bridge is off: the manager keeps exactly that listener.
func TestWebdetectorNamesItsBridgeSocket(t *testing.T) {
	defer webdet.SetDefaultDirsForTest(t.TempDir())()
	for _, sock := range []string{"/tmp/cfm-test-not-listened.sock", ""} {
		w := &webdetectorWrapped{eng: webdet.NewEngine(webdet.Config{Every: 5 * time.Second, Window: 2 * time.Minute, OpenRestySock: sock})}
		var d interface{} = w
		bs, ok := d.(bridgeSockPather)
		if !ok {
			t.Fatal("webdetectorWrapped is not a bridgeSockPather")
		}
		if got := bs.BridgeSockPath(); got != sock {
			t.Errorf("EDGE_SOCK %q: BridgeSockPath %q", sock, got)
		}
	}
}

// maybeReload collects the started detectors' bridge sockets in the section
// loop and keeps only those listeners after it; the daemon's stop closes them
// all. Without the collection every reload would close the socket again.
func TestManagerRetainsTheBridgeListenerAcrossReloads(t *testing.T) {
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
	loop := strings.LastIndex(body, "for secName, kv := range secs.ByName {")
	collect := strings.Index(body, "bridgeSocks = append(bridgeSocks, bs.BridgeSockPath())")
	retain := strings.Index(body, "webdet.RetainBridgeListeners(bridgeSocks...)")
	switch {
	case stop < 0 || loop < 0 || collect < 0 || retain < 0:
		t.Fatalf("maybeReload is missing a piece: stopAll=%d loop=%d collect=%d retain=%d", stop, loop, collect, retain)
	case !(stop < loop && loop < collect && collect < retain):
		t.Fatal("the bridge sockets must be collected in the section loop and retained after it")
	}

	loopFn := s[strings.Index(s, "func (m *manager) loop("):]
	loopFn = loopFn[:strings.Index(loopFn[1:], "\nfunc ")+1]
	if !regexp.MustCompile(`m\.stopAll\(\)\s*webdet\.RetainBridgeListeners\(\)`).MatchString(loopFn) {
		t.Fatal("the daemon's stop (loop, parent done) must close the bridge listeners after stopAll")
	}
}

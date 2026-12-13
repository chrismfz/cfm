package dnat

import (
	"reflect"
	"testing"
)

// The dnat edge lists take their values from edgeengine.Profiles; these pin
// what they held as literals before (less Angie and OpenResty, both removed
// 2026-12-13).
func TestDNATEdgeListsUnchangedByTheEdgeRegistry(t *testing.T) {
	if want := []string{
		"/etc/cfm-edge/cfm-panel-listeners.conf",
		"configs/cfm-panel-listeners.conf.in",
	}; !reflect.DeepEqual(panelListenerChallengeConfigPaths, want) {
		t.Errorf("panelListenerChallengeConfigPaths = %v, want %v", panelListenerChallengeConfigPaths, want)
	}
	if want := []string{"cfm-edge"}; !reflect.DeepEqual(edgeCommands(), want) {
		t.Errorf("edgeCommands() = %v, want %v", edgeCommands(), want)
	}
	for path, want := range map[string]string{
		"/etc/angie/cfm-panel-listeners.conf":                            "",
		"/usr/local/openresty/nginx/conf/cfm-panel-listeners.conf":       "",
		"/tmp/x/etc/angie/cfm-panel-listeners.conf":                      "",
		"/tmp/x/usr/local/openresty/nginx/conf/cfm-panel-listeners.conf": "",
		"configs/cfm-panel-listeners.conf.in":                            "",
		// OpenResty paths are no longer an edge's.
		"/opt/openresty/nginx/conf/cfm-panel-listeners.conf": "",
		"/srv/openresty/conf/x.conf":                         "",
		"/etc/angiex/cfm-panel-listeners.conf":               "",
		"/etc/cfm-edge/cfm-panel-listeners.conf":             "cfm-edge",
		"/tmp/x/etc/cfm-edge/cfm-panel-listeners.conf":       "cfm-edge",
		"/etc/cfm-edgex/cfm-panel-listeners.conf":            "",
	} {
		if got := panelListenerConfigPathService(path); got != want {
			t.Errorf("panelListenerConfigPathService(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestWorkerUserConfsUnchangedByTheEdgeRegistry(t *testing.T) {
	want := []string{"/etc/nginx/nginx.conf", "/etc/cfm-edge/nginx.conf"}
	if !reflect.DeepEqual(workerUserConfs(), want) {
		t.Fatalf("workerUserConfs() = %v, want %v", workerUserConfs(), want)
	}
}

package healthmodel

import (
	"reflect"
	"testing"
)

// These lists take their edge engines from edgeengine.Profiles; the tests pin
// what they held as literals before, less Angie and OpenResty (both removed
// 2026-12-13) (order included: the service-status order is output, and the
// frontend candidates' order is the scoring tiebreak). cfm-edge comes before
// plain nginx, which the list always appended last. Angie and OpenResty are
// no longer edges (nil).
func TestHealthEdgeListsUnchangedByTheEdgeRegistry(t *testing.T) {
	if want := []string{"cfm.service", "nginx.service", "cfm-edge.service"}; !reflect.DeepEqual(serviceStatusUnits(), want) {
		t.Errorf("serviceStatusUnits() = %v, want %v", serviceStatusUnits(), want)
	}
	want := []frontendSignal{
		{
			name:            "cfm-edge",
			serviceUnit:     "cfm-edge.service",
			processAliases:  []string{"cfm-edge", "nginx"},
			configHookPaths: []string{"/etc/cfm-edge/trusted_proxies.conf"},
			binaryPaths:     []string{"/usr/sbin/cfm-edge"},
			binaryCommands:  []string{"cfm-edge"},
		},
		{
			name:            "nginx",
			serviceUnit:     "nginx.service",
			processAliases:  []string{"nginx"},
			configHookPaths: []string{"/etc/nginx/conf.d/nginx-cfm.conf", "/etc/nginx/nginx.conf"},
			binaryPaths:     []string{"/usr/sbin/nginx", "/usr/bin/nginx"},
			binaryCommands:  []string{"nginx"},
		},
	}
	if got := dnatFrontendCandidates(); !reflect.DeepEqual(got, want) {
		t.Errorf("dnatFrontendCandidates() changed:\n got  %+v\n want %+v", got, want)
	}
	for svc, want := range map[string][]string{
		"angie": nil, "openresty": nil,
		"cfm-edge": {"cfm-edge", "nginx"}, "nginx": {"nginx"}, "httpd": nil,
	} {
		if got := frontendAliases(svc); !reflect.DeepEqual(got, want) {
			t.Errorf("frontendAliases(%q) = %v, want %v", svc, got, want)
		}
	}
}

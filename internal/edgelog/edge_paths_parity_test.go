package edgelog

import (
	"reflect"
	"testing"
)

// The candidate lists take their edge log paths from edgeengine.Profiles; this
// pins the lists (order included: it is the equal-mtime tiebreak) they held as
// literals before (less Angie and OpenResty, both removed 2026-12-13), now cfm-edge's paths only
// (and plain nginx's, which the lists always appended last).
func TestLogCandidatesUnchangedByTheEdgeRegistry(t *testing.T) {
	cases := []struct {
		name      string
		got, want []string
	}{
		{"accessLogCandidates", accessLogCandidates, []string{
			"/var/log/cfm-edge/access.log",
			"/var/log/cfm-edge/access.cfm.log",
			"/var/log/nginx/access.log",
		}},
		{"errorLogCandidates", errorLogCandidates, []string{
			"/var/log/cfm-edge/error.log",
			"/var/log/nginx/error.log",
		}},
		{"fullAccessLogCandidates", fullAccessLogCandidates, []string{
			"/var/log/cfm-edge/access.log",
		}},
	}
	for _, tc := range cases {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s changed:\n got  %v\n want %v", tc.name, tc.got, tc.want)
		}
	}
}

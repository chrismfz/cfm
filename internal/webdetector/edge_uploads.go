package webdetector

// The policy of cfm-edge's cfm_uploads (its modules/ngx_cfm/src/uploads.rs): which sites' uploads
// it hands to the scanner, and where. It is written again every minute, for cfm-edge hands over nothing
// under one older than 3 minutes: no daemon is there to take it. internal/clam/uploads.go takes them.

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"cfm/internal/clam"
	"cfm/internal/logging"
)

// EdgeUploadsDir is where cfm-edge puts the uploads. Next to its client_body_temp_path (edgeBodyDir), which must
// be on the same file system: it links a body, it does not copy it.
const EdgeUploadsDir = "/var/lib/cfm/nginx/uploads"

// EdgeUploadsPolicyPath is the policy's file.
func EdgeUploadsPolicyPath() string { return defaultStatePath(filepath.Join("nginx", "uploads.conf")) }

// ClamUploadScanOn: CLAMD_ENABLED and CLAMD_NGINX_HOOK_ENABLED.
func ClamUploadScanOn() bool { on, _ := clamScanPolicy(); return on }

// runEdgeUploads keeps the policy current while this bridge serves.
func (b *NginxBridge) runEdgeUploads(ctx context.Context) {
	path := EdgeUploadsPolicyPath()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var last, said string
	var wrote time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		text, ok := b.edgeUploadsPolicy()
		if !ok || !edgeTablesWanted() || text == last && time.Since(wrote) < time.Minute {
			continue
		}
		if err := installEdgeTables(path, []byte(text)); err != nil {
			if why := errCause(err); why != said {
				said = why
				logging.Logf("[edge-uploads] cannot write %s: %v; no upload is scanned at the edge", path, err)
			}
			last, wrote = text, time.Now() // again in a minute
			continue
		}
		last, wrote, said = text, time.Now(), ""
		if on, _ := clamScanPolicy(); !on {
			if m := b.clamWired().mgr; m == nil || !m.Enabled() {
				clam.DiscardUploads(EdgeUploadsDir)
			}
		}
	}
}

// edgeUploadsPolicy is the file's text; false: not known yet, and the last one stays.
func (b *NginxBridge) edgeUploadsPolicy() (string, bool) {
	if !clamPolicyKnown.Load() {
		return "", false
	}
	on, scan := clamScanPolicy()
	if m := b.clamWired().mgr; on && (m == nil || !m.Enabled()) {
		return "", false // about to be wired, or its directory was refused
	}
	flipped := func(list func() []excludeEntry) map[string]bool {
		set := map[string]bool{}
		if list != nil && on {
			for _, e := range list() {
				if h := strings.ToLower(e.Value); e.Type == "host" && h != "" && !strings.ContainsAny(h, " \n") {
					set[h] = true
				}
			}
		}
		return set
	}
	scans, modes := flipped(b.ListClamScanOverrides), flipped(b.ListClamModeOverrides)
	mode := func(flipScan, flipMode bool) string {
		switch {
		case !on || scan == flipScan:
			return "off"
		case clamInlineDefault() != flipMode:
			return "inline"
		}
		return "scan"
	}
	all := mode(false, false)
	var hosts []string
	for h := range scans {
		hosts = append(hosts, h)
	}
	for h := range modes {
		if !scans[h] {
			hosts = append(hosts, h)
		}
	}
	slices.Sort(hosts)
	var o strings.Builder
	fmt.Fprintf(&o, "cfm-uploads 1\ndir %s\nmax %d\nall %s\n", EdgeUploadsDir, clam.MaxUpload, all)
	for _, h := range hosts {
		if v := mode(scans[h], modes[h]); v != all {
			o.WriteString("host " + h + " " + v + "\n")
		}
	}
	o.WriteString("end\n")
	return o.String(), true
}

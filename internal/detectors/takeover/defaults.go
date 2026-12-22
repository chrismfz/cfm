package takeover

import (
	"cfm/internal/logingeo"
	"cfm/internal/mailtraffic"
	"cfm/internal/panelmap"
)

// The live lookups (tests give the engine their own).
var (
	defaultGeo      = logingeo.Lookup
	defaultGateway  = logingeo.GatewayASN
	defaultOwners   = panelmap.HostOwners
	defaultHijacked = func() []string {
		views, _ := mailtraffic.CurrentAbuse()
		var out []string
		for _, v := range views {
			if v.Type == mailtraffic.TypeHijack {
				out = append(out, v.Subject)
			}
		}
		return out
	}
)

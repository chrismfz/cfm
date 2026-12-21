package paneltakeover

import (
	"cfm/internal/logingeo"
	"cfm/internal/panelmap"
)

// The live lookups (tests give the engine their own).
var (
	defaultGeo     = logingeo.Lookup
	defaultGateway = logingeo.GatewayASN
	defaultOwners  = panelmap.HostOwners
)

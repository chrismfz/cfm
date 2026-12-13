package detconf

// LegacyEdgeKeys maps each [webdetector] EDGE_* knob to the name it had
// before OpenResty support was removed (2026-12-13). A node's detectors.conf
// may still carry the old name (an edited conffile keeps it across upgrades),
// so every reader asks EdgeKey which of the two to read. The new name wins
// when both are set.
var LegacyEdgeKeys = map[string]string{
	"EDGE_SOCK":         "OPENRESTY_SOCK",
	"EDGE_TOKEN":        "OPENRESTY_TOKEN",
	"EDGE_OK_IP_TTL":    "OPENRESTY_OK_IP_TTL",
	"EDGE_BRIDGE_TRACE": "OPENRESTY_BRIDGE_TRACE",
}

// EdgeKey returns the key to read for the EDGE_* knob key in kv: key itself
// when kv sets it, else its legacy name when kv sets that, else key (so a
// reader falls back to its own default). Keys are upper-case, as the parser
// stores them.
func EdgeKey(kv map[string]string, key string) string {
	if _, ok := kv[key]; ok {
		return key
	}
	if old, ok := LegacyEdgeKeys[key]; ok {
		if _, ok := kv[old]; ok {
			return old
		}
	}
	return key
}

// EdgeKeyPartner returns the other spelling of an EDGE_* / OPENRESTY_* knob
// (EDGE_SOCK ↔ OPENRESTY_SOCK), and false for any other key.
func EdgeKeyPartner(key string) (string, bool) {
	if old, ok := LegacyEdgeKeys[key]; ok {
		return old, true
	}
	for newKey, old := range LegacyEdgeKeys {
		if old == key {
			return newKey, true
		}
	}
	return "", false
}

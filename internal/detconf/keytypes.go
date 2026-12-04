package detconf

import (
	"fmt"
	"strconv"
	"strings"
)

// KeyType is how the daemon reads one detectors.conf key.
type KeyType string

const (
	KeyInt      KeyType = "int"
	KeyDuration KeyType = "duration"
	KeyBool     KeyType = "bool"
	KeyFloat    KeyType = "float"
)

// TypeOf reports how the daemon reads key (any section), from KeyTypes: the
// table generated from the typed readers in internal/detectors (kvInt, kvDur,
// kvBool, kvFlt). A key that is not in it (a string, a list, a regex, a key
// whose name is built at run time) has no type here and must not be refused
// on format.
//
// The table replaced two name heuristics (the API server's and the cfm-admin
// page's: "a key containing WINDOW / TTL / BLOCK is a duration", "one
// containing MAX / LIMIT / THRESHOLD is an integer"), which refused values the
// daemon reads fine: KILL_PER_DB_PER_WINDOW = 8 (an int), SLOW_FAIL_BLOCK = 6
// (an int), OPENRESTY_OK_IP_TTL = 0, a float threshold.
func TypeOf(key string) (KeyType, bool) {
	t, ok := KeyTypes[strings.ToUpper(strings.TrimSpace(key))]
	return t, ok
}

// CheckTyped reports whether the reader of key would take raw, or fall back
// to its built-in default without a word (which is what a save must refuse).
// A negative duration is refused too.
// An empty value and a key with no type pass. The value is cleaned as the
// readers clean it (CleanScalar), and a duration uses their grammar
// (ParseCfgDuration: "0", "90s", "7d").
func CheckTyped(key, raw string) error {
	t, ok := TypeOf(key)
	if !ok {
		return nil
	}
	return CheckValue(t, raw)
}

// CheckValue is CheckTyped for a known type. The cfm-admin page mirrors it
// (typedValueError in detector-key-schema.js); both run
// scripts/tests/fixtures/detector_typed_values.txt.
func CheckValue(t KeyType, raw string) error {
	v := CleanScalar(raw)
	if v == "" {
		return nil
	}
	switch t {
	case KeyInt:
		if _, err := strconv.Atoi(v); err != nil {
			return fmt.Errorf("expected a whole number, e.g. 8")
		}
	case KeyFloat:
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			return fmt.Errorf("expected a number, e.g. 2.5")
		}
	case KeyBool:
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on", "0", "false", "no", "off":
		default:
			return fmt.Errorf("expected one of 1, 0, yes, no, true, false, on, off")
		}
	case KeyDuration:
		// The reader would take a negative one; no key means anything by it,
		// and a negative interval is the kind of value that stops a ticker.
		if d, err := ParseCfgDuration(v); err != nil || d < 0 {
			return fmt.Errorf("expected a duration, e.g. 30s, 10m, 1h30m, 7d (or 0)")
		}
	}
	return nil
}

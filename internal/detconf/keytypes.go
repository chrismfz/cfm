package detconf

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// KeyType is how the daemon reads one detectors.conf key.
type KeyType string

const (
	KeyInt KeyType = "int"
	// KeyDuration must be positive. KeyDurationOrOff also takes 0: a reader
	// whose own built-in default is 0 uses it for "off" (OPENRESTY_OK_IP_TTL).
	// For the others a 0 was always refused on save, and stays refused: a
	// zero WINDOW or TIMEOUT quietly stops a detector.
	KeyDuration      KeyType = "duration"
	KeyDurationOrOff KeyType = "duration0"
	KeyBool          KeyType = "bool"
	KeyFloat         KeyType = "float"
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
// Refused as well, though a reader would take them: a negative number or
// duration, and a 0 for a duration whose reader does not default to 0.
// An empty value and a key with no type pass. The value is cleaned as the
// readers clean it (CleanScalar), and a duration uses their grammar
// (ParseCfgDuration: "90s", "7d").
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
		// No int key means anything by a negative, and some are sizes
		// (SAMPLE_LIMIT is a slice capacity: a negative one panics).
		if n, err := strconv.Atoi(v); err != nil || n < 0 {
			return fmt.Errorf("expected a whole number, 0 or more, e.g. 8")
		}
	case KeyFloat:
		// ParseFloat reads "NaN" and "Inf" too: a NaN threshold makes every
		// comparison false, so the detector would stop firing without a word.
		if f, err := strconv.ParseFloat(v, 64); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("expected a number, e.g. 2.5")
		}
	case KeyBool:
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on", "0", "false", "no", "off":
		default:
			return fmt.Errorf("expected one of 1, 0, yes, no, true, false, on, off")
		}
	case KeyDuration:
		if d, err := ParseCfgDuration(v); err != nil || d <= 0 {
			return fmt.Errorf("expected a duration above 0, e.g. 30s, 10m, 1h30m, 7d")
		}
	case KeyDurationOrOff:
		if d, err := ParseCfgDuration(v); err != nil || d < 0 {
			return fmt.Errorf("expected a duration, e.g. 30s, 10m, 1h30m, 7d, or 0 for off")
		}
	}
	return nil
}

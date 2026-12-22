package detectors

import (
	"maps"
	"testing"
)

func TestCountrySet(t *testing.T) {
	for in, want := range map[string]map[string]bool{
		"GR, CY":         {"GR": true, "CY": true},
		"gr,\tcy":        {"GR": true, "CY": true},
		"none":           {},
		"Greece, CY, 12": {"CY": true},
	} {
		if got := countrySet("account_takeover", in); !maps.Equal(got, want) {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}

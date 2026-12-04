package config

import (
	"reflect"
	"strings"
	"testing"
)

// Every alias CanonicalKey folds must set exactly what its stock spelling
// sets: the config-drift check counts one as the other.
func TestCanonicalKeyAliasesSetTheSameField(t *testing.T) {
	values := map[string]string{
		"AUTH_TOKEN":          "abc123",
		"MCP":                 "off",
		"CFM_FIREWALL_ENGINE": "nftlib",
		"CLAMD_SOCKET":        "127.0.0.1:3310",
	}
	for alias, canon := range keyAliases {
		v, ok := values[canon]
		if !ok {
			t.Fatalf("alias %s → %s: add a sample value for %s", alias, canon, canon)
		}
		if !IsKnownKey(alias) || !IsKnownKey(canon) {
			t.Fatalf("alias %s → %s: both must be known keys", alias, canon)
		}
		a, err := ParseCFMConf(strings.NewReader(alias + " = " + v + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := ParseCFMConf(strings.NewReader(canon + " = " + v + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(a, c) {
			t.Errorf("%s = %s parses differently from %s = %s", alias, v, canon, v)
		}
		if CanonicalKey(strings.ToLower(alias)) != canon || CanonicalKey(canon) != canon {
			t.Errorf("CanonicalKey(%s) = %s, want %s", alias, CanonicalKey(alias), canon)
		}
	}
}

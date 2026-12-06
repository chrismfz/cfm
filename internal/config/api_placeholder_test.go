package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The reference placeholders read as unset: the placeholder token must never
// authenticate (it is public), and the placeholder URL must not start the agent.
func TestParseCFMConf_ReferencePlaceholdersReadAsUnset(t *testing.T) {
	for _, tc := range []struct {
		name, conf, wantURL, wantToken string
	}{
		{"both placeholders",
			"API_URL = \"" + PlaceholderAPIURL + "\"\nAUTH_TOKEN = \"" + PlaceholderAuthToken + "\"\n", "", ""},
		{"TOKEN alias placeholder",
			"TOKEN = " + PlaceholderAuthToken + "\n", "", ""},
		{"unquoted placeholder",
			"API_URL = " + PlaceholderAPIURL + "\nAUTH_TOKEN = " + PlaceholderAuthToken + "\n", "", ""},
		{"real values kept",
			"API_URL = \"https://cfm.example.net\"\nAUTH_TOKEN = \"real-token-123\"\n", "https://cfm.example.net", "real-token-123"},
		{"a value merely containing the placeholder is kept",
			"AUTH_TOKEN = \"x" + PlaceholderAuthToken + "\"\n", "", "x" + PlaceholderAuthToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := ParseCFMConf(strings.NewReader(tc.conf))
			if err != nil {
				t.Fatalf("ParseCFMConf: %v", err)
			}
			if cfg.API.URL != tc.wantURL {
				t.Errorf("API.URL = %q, want %q", cfg.API.URL, tc.wantURL)
			}
			if cfg.API.AuthToken != tc.wantToken {
				t.Errorf("API.AuthToken = %q, want %q", cfg.API.AuthToken, tc.wantToken)
			}
		})
	}
}

// The constants must be what the reference cfm.conf actually ships, or a
// fresh node's placeholder would read as a real value again.
func TestReferenceCfmConfShipsThePlaceholders(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "configs", "cfm.conf"))
	if err != nil {
		t.Skipf("configs/cfm.conf: %v", err)
	}
	for key, want := range map[string]string{"API_URL": PlaceholderAPIURL, "AUTH_TOKEN": PlaceholderAuthToken} {
		m := regexp.MustCompile(`(?m)^`+key+`[ \t]*=[ \t]*"([^"]*)"`).FindAllSubmatch(b, -1)
		if len(m) != 1 {
			t.Fatalf("reference cfm.conf has %d %s lines, want exactly 1", len(m), key)
		}
		if got := string(m[0][1]); got != want {
			t.Errorf("reference cfm.conf %s = %q, want the placeholder constant %q", key, got, want)
		}
	}
}

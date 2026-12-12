package tui

import (
	"net/url"
	"os"
)

// LocalHostname is this machine's name when baseURL is the local daemon (a
// TUI's header shows which server you are looking at); "" otherwise.
func LocalHostname(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		if h, err := os.Hostname(); err == nil {
			return Clean(h)
		}
	}
	return ""
}

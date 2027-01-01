package main

import (
	"os"
	"strings"
	"testing"
)

// The daemon restores the crowd challenge's memory before the detectors start
// and saves it when told to stop.
func TestCrowdFilesPersist_Wired(t *testing.T) {
	for file, want := range map[string]string{
		"main.go":           "\tstartCrowdFilesPersist(ctx)\n",
		"ttlban_persist.go": "\tsaveCrowdFilesOnShutdown(sig.String())\n",
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %q", file, want)
		}
	}
}

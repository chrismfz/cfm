//go:build ignore

// scripts/waf_corpus/gotestwaf_export.go — write GoTestWAF's test cases out
// as raw HTTP/1.1 requests, one file each, for scripts/waf_corpus/run.lua.
//
// This file is NOT part of CFM's build (the ignore tag above): gotestwaf.sh
// copies it into a pinned GoTestWAF checkout as cmd/cfm-export-<pid>/main.go and
// runs it there, so it can use GoTestWAF's own encoders and placeholders
// (internal packages) instead of a copy that would drift. Nothing is sent
// over the network: each request is built as GoTestWAF's Go client would
// build it (its config.yaml headers, then the placeholder's) and serialised
// with httputil.DumpRequestOut.
//
//	go run ./cmd/cfm-export-<pid> <testcases-dir> <out-dir>
//
// Layout: <out>/<set>/<case>/<n>-<placeholder>-<encoder>.{black,white}; a
// set whose name contains "false" (GoTestWAF's rule) is benign (.white).
// <out>/manifest.tsv maps each file to its payload, encoder and placeholder.
// gRPC cases are skipped (not HTTP/1.x); a request Go refuses to write (an
// invalid header value) is counted and listed in skipped.tsv.
package main

import (
	"bufio"
	"fmt"
	"net/http/httputil"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v2"

	"github.com/wallarm/gotestwaf/internal/config"
	"github.com/wallarm/gotestwaf/internal/db"
	"github.com/wallarm/gotestwaf/internal/payload"
	"github.com/wallarm/gotestwaf/internal/payload/placeholder"
	"github.com/wallarm/gotestwaf/internal/scanner/types"
)

const targetURL = "http://waf-corpus.example/"

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return ' '
		}
		return r
	}, s)
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: cfm-export <testcases-dir> <out-dir>")
		os.Exit(2)
	}
	casesDir, outDir := os.Args[1], os.Args[2]

	// GoTestWAF's default request headers (config.yaml), as its Go client
	// sets them: only where the placeholder set none, and never User-Agent
	// on the UserAgent placeholder.
	var conf struct {
		Headers map[string]string `yaml:"headers"`
	}
	raw, err := os.ReadFile("config.yaml")
	if err != nil {
		fmt.Fprintln(os.Stderr, "config.yaml:", err)
		os.Exit(1)
	}
	if err := yaml.Unmarshal(raw, &conf); err != nil {
		fmt.Fprintln(os.Stderr, "config.yaml:", err)
		os.Exit(1)
	}
	hdrNames := make([]string, 0, len(conf.Headers))
	for k := range conf.Headers {
		hdrNames = append(hdrNames, k)
	}
	sort.Strings(hdrNames)

	cases, err := db.LoadTestCases(&config.Config{TestCasesPath: casesDir})
	if err != nil {
		fmt.Fprintln(os.Stderr, "load test cases:", err)
		os.Exit(1)
	}
	sort.Slice(cases, func(i, j int) bool {
		if cases[i].Set != cases[j].Set {
			return cases[i].Set < cases[j].Set
		}
		return cases[i].Name < cases[j].Name
	})

	mf, err := os.Create(filepath.Join(outDir, "manifest.tsv"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	man := bufio.NewWriter(mf)
	fmt.Fprintln(man, "path\tlabel\tset\tcase\ttype\tplaceholder\tencoder\tpayload")
	sf, err := os.Create(filepath.Join(outDir, "skipped.tsv"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	skip := bufio.NewWriter(sf)
	fmt.Fprintln(skip, "set\tcase\tplaceholder\tencoder\treason\tpayload")

	var written, skipped, grpc int
	for _, tc := range cases {
		label := "black"
		if !tc.IsTruePositive {
			label = "white"
		}
		dir := filepath.Join(outDir, tc.Set, tc.Name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		n := 0
		for _, pl := range tc.Payloads {
			for _, enc := range tc.Encoders {
				for _, ph := range tc.Placeholders {
					if ph.Name == placeholder.DefaultGRPC.GetName() {
						grpc++
						continue
					}
					n++
					info := &payload.PayloadInfo{
						Payload:           pl,
						EncoderName:       enc,
						PlaceholderName:   ph.Name,
						PlaceholderConfig: ph.Config,
					}
					fail := func(reason string) {
						skipped++
						fmt.Fprintf(skip, "%s\t%s\t%s\t%s\t%s\t%s\n", tc.Set, tc.Name, ph.Name, enc, clean(reason), clean(pl))
					}
					r, err := info.GetRequest(targetURL, types.GoHTTPClient)
					if err != nil {
						fail(err.Error())
						continue
					}
					gr, ok := r.(*types.GoHTTPRequest)
					if !ok {
						fail(fmt.Sprintf("request type %T", r))
						continue
					}
					req := gr.Req
					isUA := ph.Name == placeholder.DefaultUserAgent.GetName()
					for _, h := range hdrNames {
						if isUA && strings.EqualFold(h, placeholder.UAHeader) {
							continue
						}
						if req.Header.Get(h) == "" {
							req.Header.Set(h, conf.Headers[h])
						}
					}
					dump, err := httputil.DumpRequestOut(req, true)
					if err != nil {
						fail(err.Error())
						continue
					}
					name := fmt.Sprintf("%05d-%s-%s.%s", n, ph.Name, enc, label)
					if err := os.WriteFile(filepath.Join(dir, name), dump, 0o644); err != nil {
						fmt.Fprintln(os.Stderr, err)
						os.Exit(1)
					}
					written++
					rel := filepath.Join(tc.Set, tc.Name, name)
					fmt.Fprintf(man, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", rel, label, tc.Set, tc.Name, clean(tc.Type), ph.Name, enc, clean(pl))
				}
			}
		}
	}
	if err := man.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := skip.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	mf.Close()
	sf.Close()
	fmt.Fprintf(os.Stderr, "exported %d requests (%d skipped: not writable as HTTP/1.1, see skipped.tsv; %d gRPC left out)\n", written, skipped, grpc)
}

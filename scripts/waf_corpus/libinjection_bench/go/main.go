// The Go side of the libinjection benchmark; interface: ../c/bench.c.
// Its own module, so CFM's go.mod never sees the dependency. `diff` prints P
// for a value the port panicked on; `alloc` prints allocations per value.
package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"time"

	libinjection "github.com/corazawaf/libinjection-go"
)

var sink int

func sqli(s string) bool { r, _ := libinjection.IsSQLi(s); return r }
func xss(s string) bool  { return libinjection.IsXSS(s) }

func load(path string) (v []string) {
	d, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	for len(d) > 0 {
		l := binary.LittleEndian.Uint32(d)
		v = append(v, string(d[4:4+l]))
		d = d[4+l:]
	}
	if len(v) == 0 {
		panic("empty corpus")
	}
	return v
}

func pass(v []string, f func(string) bool) {
	for _, s := range v {
		if f(s) {
			sink++
		}
	}
}

func thr(v []string, f func(string) bool, budget time.Duration) float64 {
	pass(v, f)
	t0 := time.Now()
	for n := 1; ; n++ {
		pass(v, f)
		if t := time.Since(t0); t >= budget {
			return float64(t.Nanoseconds()) / float64(n) / float64(len(v))
		}
	}
}

func lat(v []string, f func(string) bool, budget time.Duration) []int64 {
	best := make([]int64, len(v))
	t0 := time.Now()
	for first := true; first || time.Since(t0) < budget; first = false {
		for i, s := range v {
			t := time.Now()
			if f(s) {
				sink++
			}
			if d := time.Since(t).Nanoseconds(); first || d < best[i] {
				best[i] = d
			}
		}
	}
	return best
}

func safe(f func() string) (r string) {
	defer func() {
		if recover() != nil {
			r = "P"
		}
	}()
	return f()
}

func main() {
	v := load(os.Args[2])
	b := 200 * time.Millisecond
	if len(os.Args) > 3 {
		s, err := strconv.ParseFloat(os.Args[3], 64)
		if err != nil {
			panic(err)
		}
		b = time.Duration(s * 1e9)
	}
	if p := os.Getenv("PGO_OUT"); p != "" {
		f, err := os.Create(p)
		if err != nil {
			panic(err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			panic(err)
		}
		defer pprof.StopCPUProfile()
	}
	o := bufio.NewWriter(os.Stdout)
	defer o.Flush()
	switch os.Args[1] {
	case "diff":
		for _, s := range v {
			q := safe(func() string {
				if r, fp := libinjection.IsSQLi(s); r {
					return "1 " + fp
				}
				return "0 -"
			})
			if q == "P" {
				q = "P -"
			}
			x := safe(func() string {
				if xss(s) {
					return "1"
				}
				return "0"
			})
			fmt.Fprintln(o, q, x)
		}
	case "thr":
		s := thr(v, sqli, b)
		fmt.Fprintf(o, "%.2f %.2f\n", s, thr(v, xss, b))
	case "lat":
		s, x := lat(v, sqli, b), lat(v, xss, b)
		for i := range s {
			fmt.Fprintln(o, s[i], x[i])
		}
	case "alloc":
		var r [2]float64
		for i, f := range []func(string) bool{sqli, xss} {
			pass(v, f)
			var a, z runtime.MemStats
			runtime.ReadMemStats(&a)
			pass(v, f)
			runtime.ReadMemStats(&z)
			r[i] = float64(z.Mallocs-a.Mallocs) / float64(len(v))
		}
		fmt.Fprintf(o, "%.2f %.2f\n", r[0], r[1])
	default:
		panic("unknown mode")
	}
}

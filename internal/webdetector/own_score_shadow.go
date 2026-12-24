package webdetector

import (
	"sort"
	"strconv"
)

// score_no_own= (2026-12-11, docs/challenge-arming.md §5.3; since 2026-12-24
// what the automatic arm and its lift decide on, armReadings): the
// vhost scorer's score with the edge's own endpoints (isEdgeOwnEndpoint: the
// challenge page, the verify, the admin auth check; up=cfm_own at the edge)
// left out of every input, written beside own= and the live score. Under a
// vhost challenge every challenged client sends the challenge page and the
// verify (a POST, answered 303 or 403), so an armed vhost's own challenge
// flow adds to the rate, the address count, the POST and 4xx shares: part
// of the score that keeps it armed. Six daily reads (12-05 → 12-11): arms at
// >= 30 % own share re-armed 39-55 % of the time against 8-18 % at < 10 %,
// and read cooled 47-55 % against 81-89 %. The 12-24 read (13 days): 24 % of
// the readings past the holddown were cooled without them. The live score and
// count stay as they were for every other reader (the pages, Under-Attack).
//
// ownTally is a short-window bucket's own-endpoint requests, kept from the
// first one (nil before): what snapshotMiniLocked subtracts to build the
// MiniMetrics without them (miniNoOwn). The per-UA counts are bucketSW's
// uasOwn.
type ownTally struct {
	c2, c3, c4, c5, c401, c403, c404, c499, c50x, c504 int
	post                                               int
	bytes                                              int64
	// ips: the own requests per address (every one, unlike ipsOwn, which
	// only the rate-outlier signal keeps); exIPs: those of them from an
	// exempt client (ipsExempt's share); paths: the own path keys seen
	// (the bucket's paths keys, at most the three endpoints).
	ips   map[string]int
	exIPs map[string]int
	paths map[string]struct{}
}

// note counts one own-endpoint request.
func (o *ownTally) note(status int, method, ip, path string, bytes int64, exempt bool) {
	switch status / 100 {
	case 2:
		o.c2++
	case 3:
		o.c3++
	case 4:
		o.c4++
		switch status {
		case 401:
			o.c401++
		case 403:
			o.c403++
		case 404:
			o.c404++
		}
	case 5:
		o.c5++
		switch status {
		case 500, 502, 503:
			o.c50x++
		case 504:
			o.c504++
		}
	}
	if status == 499 {
		o.c499++
	}
	if method == "post" {
		o.post++
	}
	o.bytes += bytes
	if ip != "" {
		if o.ips == nil {
			o.ips = make(map[string]int)
		}
		o.ips[ip]++
		if exempt {
			if o.exIPs == nil {
				o.exIPs = make(map[string]int)
			}
			o.exIPs[ip]++
		}
	}
	if o.paths == nil {
		o.paths = make(map[string]struct{}, 2)
	}
	o.paths[path] = struct{}{}
}

// add sums another bucket's tally into o (ips and paths merged).
func (o *ownTally) add(x *ownTally) {
	if x == nil {
		return
	}
	o.c2 += x.c2
	o.c3 += x.c3
	o.c4 += x.c4
	o.c5 += x.c5
	o.c401 += x.c401
	o.c403 += x.c403
	o.c404 += x.c404
	o.c499 += x.c499
	o.c50x += x.c50x
	o.c504 += x.c504
	o.post += x.post
	o.bytes += x.bytes
	for ip, n := range x.ips {
		if o.ips == nil {
			o.ips = make(map[string]int)
		}
		o.ips[ip] += n
	}
	for ip, n := range x.exIPs {
		if o.exIPs == nil {
			o.exIPs = make(map[string]int)
		}
		o.exIPs[ip] += n
	}
	for p := range x.paths {
		if o.paths == nil {
			o.paths = make(map[string]struct{}, 2)
		}
		o.paths[p] = struct{}{}
	}
}

// miniInputs are the short window's sums snapshotMiniLocked builds a host's
// MiniMetrics from.
type miniInputs struct {
	tot, c2, c3, c4, c5, c401, c403, c404, c499, c50x, c504, post int
	sumBytes                                                      int64
	winSec                                                        float64
	ipCounts, exemptCounts, uaCounts                              map[string]int
	uniquePaths                                                   int
}

// miniNoOwn returns the host's MiniMetrics with the own requests (own, ownN
// of them; ownUAs per UA) left out of every input, or nil when nothing else
// is left. An exempt client's own requests leave its exempt count too.
func miniNoOwn(in miniInputs, own *ownTally, ownN int, ownUAs map[string]int) *MiniMetrics {
	if own == nil {
		own = &ownTally{}
	}
	tot := in.tot - ownN
	if tot <= 0 {
		return nil
	}
	sub := func(a, b int) int {
		if a -= b; a < 0 {
			return 0
		}
		return a
	}
	ws := in.winSec
	ft := float64(tot)
	m := &MiniMetrics{}
	m.RPSTotal = ft / ws
	m.RPS2xx = float64(sub(in.c2, own.c2)) / ws
	m.RPS3xx = float64(sub(in.c3, own.c3)) / ws
	c4, c5, c499 := sub(in.c4, own.c4), sub(in.c5, own.c5), sub(in.c499, own.c499)
	m.RPS4xx = float64(c4) / ws
	m.RPS5xx = float64(c5) / ws
	c401 := sub(in.c401, own.c401)
	m.RPS401 = float64(c401) / ws
	m.RPS403 = float64(sub(in.c403, own.c403)) / ws
	m.RPS404 = float64(sub(in.c404, own.c404)) / ws
	m.RPS499 = float64(c499) / ws
	m.RPS50x = float64(sub(in.c50x, own.c50x)) / ws
	m.RPS504 = float64(sub(in.c504, own.c504)) / ws
	m.ErrRatio = clamp01(float64(c4+c5+c499) / ft)
	m.Auth401Ratio = float64(c401) / ft
	if b := in.sumBytes - own.bytes; b > 0 {
		m.BytesRPS = float64(b) / ws
	}

	ips := make(map[string]int, len(in.ipCounts))
	for ip, n := range in.ipCounts {
		if n -= own.ips[ip]; n > 0 {
			ips[ip] = n
		}
	}
	exempt := in.exemptCounts
	if len(own.exIPs) > 0 {
		exempt = make(map[string]int, len(in.exemptCounts))
		for ip, n := range in.exemptCounts {
			if n -= own.exIPs[ip]; n > 0 {
				exempt[ip] = n
			}
		}
	}
	if len(ips) > 0 {
		m.UniqueIPs = countedUniqueIPs(ips, exempt)
		vals := make([]float64, 0, len(ips))
		hot := 0
		for _, n := range ips {
			r := float64(n) / ws
			vals = append(vals, r)
			if r >= 1.0 { // snapshotMiniLocked's hotRPS
				hot++
			}
		}
		sort.Float64s(vals)
		m.MedianPerIPRPS = vals[len(vals)/2]
		m.HotIPs = hot
	}

	uas, bot := 0, 0
	for ua, n := range in.uaCounts {
		if n -= ownUAs[ua]; n <= 0 {
			continue
		}
		uas++
		if isBotUA(ua) {
			bot += n
		}
	}
	m.UADiversity = float64(uas) / ft
	m.BotRatio = float64(bot) / ft
	if p := in.uniquePaths - len(own.paths); p > 0 {
		m.PathDiversity = float64(p) / ft
	}
	m.PostRatio = float64(sub(in.post, own.post)) / ft
	return m
}

// bucketSignals is the scorer's Signals for a summed long-window bucket,
// as SuspiciousTop / One / OneFromCache build them.
func bucketSignals(b bucket, hor float64) Signals {
	if hor <= 0 {
		hor = 1
	}
	errR := b.ErrRatio
	if errR == 0 {
		errR = (float64(b.C4) + float64(b.C5) + float64(b.C499)) / maxf(float64(b.Tot), 1)
	}
	return Signals{
		RPS: float64(b.Tot) / hor, R3xx: float64(b.C3) / hor, R4xx: float64(b.C4) / hor, R5xx: float64(b.C5) / hor,
		R401: float64(b.C401) / hor, R403: float64(b.C403) / hor, R404: float64(b.C404) / hor,
		R50x: float64(b.C50x) / hor, R504: float64(b.C504) / hor,
		ErrRatio: errR, Auth401Ratio: b.Auth401, UniqueIPs: b.Uniq,
		MedianPerIP: b.MedPerIP, BytesRPS: b.BytesRPSMax, HotIPs: b.HotIPsMax,
		BotRatio: b.BotRatioMax, PathDiversity: b.PathDivMax,
		UADiversity: b.UADivMax, PostRatio: b.PostRatioMax,
	}
}

// scoreNoOwnField renders SuspiciousRow.ScoreNoOwn and UniqNoOwn as
// " score_no_own=<f> uniq_no_own=<n>", "-" for both when the horizon held
// no request but the own ones (or under one after the rate rounding of
// bucket.add), or no row.
func scoreNoOwnField(row SuspiciousRow) string {
	if !row.NoOwnKnown {
		return " score_no_own=- uniq_no_own=-"
	}
	return " score_no_own=" + strconv.FormatFloat(row.ScoreNoOwn, 'f', 2, 64) +
		" uniq_no_own=" + strconv.Itoa(row.UniqNoOwn)
}

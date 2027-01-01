package webdetector

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/firewall"
)

// Repeat addresses (2026-12-27, SHADOW; docs/challenge-arming.md §6.0, §8):
// how many challenges a client left unsolved on this node in the last 3 days,
// and whether it solved any. The 12-24 read found that 37 % of the clients a
// farm arm met had met a challenge there before and never solved one, while
// 698 of 85,945 GR/CY addresses had one unsolved. The rule under study asks
// such a client, alone, for the click. This store only counts, so the rule can
// be read off the client ledger before it exists.
//
// The client ledger feeds it, one count per visit (a client on one vhost,
// closed after 5 idle minutes or 30 in all): solved when the visit had a solve,
// unsolved when the edge challenged it and it had none. A solve whose visit is
// closed or was never kept is booked too (noteOutcome), so a client that solves
// late reads solved. A page left open, five sites opened at once and a farm's
// one-shot all count the same: half_days tells one burst from a client that
// keeps coming back.
//
// Every ledger line of a client with a count carries it as "rep", read when
// the visit OPENED: what a rule would have known at the first request. The
// client's other visits still open then are not in it.
//
//	rep             absent: nothing known of this client
//	  unsolved      visits challenged and not solved
//	  half_days     the 12-hour periods those fall in, 1 to 7: 2 or more is a
//	                client that came back
//	  solved        any solve; solved_in, any with real input (HasRealInput)
//
// The window is the current 12-hour period and the 6 before it (72 to 84
// hours). A client is firewall.CountKey: an IPv6 client is its /64. Per node:
// nothing is shared across the fleet. Panel ports are not in it.
//
// What is missing is said: an hourly ledger line with
//
//	rep_since       counted without a break from then on (younger than 3 days,
//	                the counts are low). Only a clean stop shorter than
//	                clientRepeatGap keeps it: a crash, or a time with the
//	                ledger off, starts it anew
//	rep_clients     the clients kept
//	rep_dropped     visits not counted because the store was full
//	rep_refused     requests of visitors the ledger's own caps did not keep
//	                (client_ledger.go): in a flood the counts are low
//
// the last two since the line before. A visit open when the daemon stops is
// not counted.
//
// It decides nothing. CLIENT_LEDGER = 0 or ABUSE_SHADOW = 0 switches it off
// with the ledger.

const (
	clientRepeatBin    = 12 * time.Hour
	clientRepeatBins   = 7
	clientRepeatShards = 16
	// clientRepeatMax bounds the clients kept. orion, the busiest node,
	// challenged ~640,000 in 2.6 days (12-24 to 12-26). ~55 MB when full.
	clientRepeatMax = 1000000
	// ClientRepeatSaveEvery is how often the daemon saves the store (~13 MB on
	// orion).
	ClientRepeatSaveEvery = 30 * time.Minute
	// clientRepeatGap: the longest stop that keeps rep_since.
	clientRepeatGap = 5 * time.Minute

	clientRepeatMagic = "cfmrep1\n"
	clientRepeatHead  = len(clientRepeatMagic) + 8 + 8 + 1 + 4
	clientRepeatRec   = 8 + 4 + clientRepeatBins + 1 + 1
)

// ClientRepeatPath is the store (a var so the tests point it at a temp dir;
// set by the webdetector TestMain; saved only by the daemon).
var ClientRepeatPath = "/var/lib/cfm/client_repeat.bin"

// repeatEntry is one client's counts. bin is the newest 12-hour period;
// index i of the counts, and bit i of the masks, is the period bin-i.
type repeatEntry struct {
	bin      uint32
	unsolved [clientRepeatBins]uint8 // saturating
	solved   uint8                   // bit i: a solve in that period
	solvedIn uint8                   // bit i: one with real input
}

func (e *repeatEntry) advance(bin uint32) {
	if bin <= e.bin {
		return
	}
	d := bin - e.bin
	e.bin = bin
	if d >= clientRepeatBins {
		e.unsolved, e.solved, e.solvedIn = [clientRepeatBins]uint8{}, 0, 0
		return
	}
	copy(e.unsolved[d:], e.unsolved[:clientRepeatBins-d])
	for i := range e.unsolved[:d] {
		e.unsolved[i] = 0
	}
	const mask = 1<<clientRepeatBins - 1
	e.solved, e.solvedIn = e.solved<<d&mask, e.solvedIn<<d&mask
}

func (e *repeatEntry) empty() bool {
	return e.unsolved == [clientRepeatBins]uint8{} && e.solved == 0 && e.solvedIn == 0
}

type repeatShard struct {
	mu     sync.Mutex
	m      map[uint64]repeatEntry
	pruned time.Time
}

type clientRepeatT struct {
	shards  [clientRepeatShards]repeatShard
	max     int // clients per shard
	dropped atomic.Int64
	refused atomic.Int64 // counted by clientLedgerT.book
	loaded  atomic.Bool
	since   atomic.Int64 // unix: the counts are complete from here; 0 unknown
	noted   atomic.Int64 // the hour the last status line was written in
}

var clientRepeat = newClientRepeat()

func newClientRepeat() *clientRepeatT {
	r := &clientRepeatT{max: clientRepeatMax / clientRepeatShards}
	for i := range r.shards {
		r.shards[i].m = map[uint64]repeatEntry{}
	}
	return r
}

func repeatBin(at time.Time) uint32 { return uint32(at.Unix() / int64(clientRepeatBin/time.Second)) }

// repeatKey is a client as 8 bytes: an IPv4 address, or an IPv6 /64's prefix.
// An address CountKey keeps whole (its /64 is guarded) is a hash under fe00::/8,
// where no routed /64 is. ok is false for what is no address.
func repeatKey(ip string) (k uint64, ok bool) { return packClientKey(firewall.CountKey(ip)) }

// packClientKey is repeatKey of a client key already made (ipkey.Client,
// firewall.CountKey).
func packClientKey(s string) (k uint64, ok bool) {
	if p, _, net := strings.Cut(s, "/"); net {
		a, err := netip.ParseAddr(p)
		if err != nil {
			return 0, false
		}
		b := a.As16()
		return binary.BigEndian.Uint64(b[:8]), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return 0, false
	}
	if a = a.Unmap(); a.Is4() {
		b := a.As4()
		return uint64(binary.BigEndian.Uint32(b[:])), true
	}
	h := fnv.New64a()
	b := a.As16()
	h.Write(b[:])
	return 0xfe<<56 | h.Sum64()>>8, true
}

func (r *clientRepeatT) shard(k uint64) *repeatShard {
	return &r.shards[k*0x9e3779b97f4a7c15>>60]
}

// note books one closed visit (or a late solve) of ip, last seen at at (the
// log's time: never taken as later than now).
func (r *clientRepeatT) note(ip string, at, now time.Time, solved, input bool) {
	k, ok := repeatKey(ip)
	if !ok {
		return
	}
	if at.After(now) {
		at = now
	}
	bin := repeatBin(at)
	sh := r.shard(k)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, known := sh.m[k]
	if known && e.bin > repeatBin(now) { // the clock was ahead: as prune
		e = repeatEntry{bin: bin}
	}
	if !known {
		if len(sh.m) >= r.max && now.Sub(sh.pruned).Abs() >= time.Minute {
			sh.prune(now)
		}
		if len(sh.m) >= r.max {
			r.dropped.Add(1)
			return
		}
		e.bin = bin
	}
	e.advance(bin)
	i := e.bin - bin // a visit older than the client's newest one
	if i >= clientRepeatBins {
		return
	}
	switch {
	case !solved:
		if e.unsolved[i] < 255 {
			e.unsolved[i]++
		}
	default:
		e.solved |= 1 << i
		if input {
			e.solvedIn |= 1 << i
		}
	}
	sh.m[k] = e
}

// prune drops the clients with nothing left in the window, and one booked
// while the clock was ahead: it would never expire. Caller holds mu.
func (sh *repeatShard) prune(now time.Time) {
	sh.pruned = now
	bin := repeatBin(now)
	for k, e := range sh.m {
		if e.advance(bin); e.empty() || e.bin > bin {
			delete(sh.m, k)
		}
	}
}

// repeatLine is the "rep" object of a ledger line.
type repeatLine struct {
	Unsolved int  `json:"unsolved"`
	HalfDays int  `json:"half_days"`
	Solved   bool `json:"solved"`
	SolvedIn bool `json:"solved_in"`
}

// prior is what is known of ip at at; nil when nothing is.
func (r *clientRepeatT) prior(ip string, at time.Time) *repeatLine {
	k, ok := repeatKey(ip)
	if !ok {
		return nil
	}
	sh := r.shard(k)
	sh.mu.Lock()
	e, known := sh.m[k]
	sh.mu.Unlock()
	if !known {
		return nil
	}
	if e.advance(repeatBin(at)); e.empty() {
		return nil
	}
	l := &repeatLine{Solved: e.solved != 0, SolvedIn: e.solvedIn != 0}
	for _, n := range e.unsolved {
		if n > 0 {
			l.Unsolved += int(n)
			l.HalfDays++
		}
	}
	return l
}

func (r *clientRepeatT) clients() (n int) {
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		n += len(sh.m)
		sh.mu.Unlock()
	}
	return n
}

// status is the hourly line's text, "" when this hour's is written or the
// store was not loaded.
func (r *clientRepeatT) status(now time.Time) string {
	since := r.since.Load()
	h := now.Unix() / 3600
	if since == 0 || r.noted.Swap(h) == h {
		return ""
	}
	return `{"ts":"` + now.UTC().Format(time.RFC3339) + `","rep_since":"` + time.Unix(since, 0).UTC().Format(time.RFC3339) +
		`","rep_clients":` + strconv.Itoa(r.clients()) + `,"rep_dropped":` + strconv.FormatInt(r.dropped.Swap(0), 10) +
		`,"rep_refused":` + strconv.FormatInt(r.refused.Swap(0), 10) + `}`
}

// SaveClientRepeat writes the store; final is the save of a clean stop, which
// alone keeps rep_since. Nothing before LoadClientRepeat has run (a stop during
// the start must not overwrite the file) or while the ledger is off.
func SaveClientRepeat(final bool) error {
	if !clientRepeat.loaded.Load() || !clientLedgerOn.Load() {
		return nil
	}
	return writeFileAtomic(ClientRepeatPath, ".client_repeat-*.bin", clientRepeat.encode(time.Now(), final))
}

// encode is the file: the magic, since, saved, final, the count, the records, and a
// CRC-32 of all before it; little-endian. One shard is locked at a time.
func (r *clientRepeatT) encode(now time.Time, final bool) []byte {
	le := binary.LittleEndian
	b := make([]byte, 0, clientRepeatHead+r.clients()*clientRepeatRec+4)
	b = append(b, clientRepeatMagic...)
	b = le.AppendUint64(b, uint64(r.since.Load()))
	b = le.AppendUint64(b, uint64(now.Unix()))
	b = append(b, 0)
	if final {
		b[len(b)-1] = 1
	}
	b = le.AppendUint32(b, 0)
	n := uint32(0)
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		sh.prune(now)
		for k, e := range sh.m {
			b = le.AppendUint64(b, k)
			b = le.AppendUint32(b, e.bin)
			b = append(b, e.unsolved[:]...)
			b = append(b, e.solved, e.solvedIn)
			n++
		}
		sh.mu.Unlock()
	}
	le.PutUint32(b[clientRepeatHead-4:], n)
	return le.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// LoadClientRepeat restores the store (start, before the log tailers count
// anything) and reports the clients kept. A missing file is an empty store. A
// file that cannot be read leaves the store unsaved until the next start; a
// corrupt one is replaced by the first save.
func LoadClientRepeat() (int, error) {
	removeStaleTemps(ClientRepeatPath, ".client_repeat-*.bin")
	now := time.Now()
	clientRepeat.since.Store(now.Unix())
	b, err := os.ReadFile(ClientRepeatPath)
	if os.IsNotExist(err) {
		clientRepeat.loaded.Store(true)
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer clientRepeat.loaded.Store(true)
	return clientRepeat.decode(b, now)
}

func (r *clientRepeatT) decode(b []byte, now time.Time) (int, error) {
	le := binary.LittleEndian
	if len(b) < clientRepeatHead+4 || !bytes.HasPrefix(b, []byte(clientRepeatMagic)) {
		return 0, fmt.Errorf("client_repeat: not a store of this version (%d bytes)", len(b))
	}
	body := b[:len(b)-4]
	if crc32.ChecksumIEEE(body) != le.Uint32(b[len(b)-4:]) {
		return 0, fmt.Errorf("client_repeat: checksum mismatch (%d bytes)", len(b))
	}
	h := body[len(clientRepeatMagic):]
	since, saved := int64(le.Uint64(h)), int64(le.Uint64(h[8:]))
	final, count := h[16] == 1, le.Uint32(h[17:])
	recs := body[clientRepeatHead:]
	if uint64(len(recs)) != uint64(count)*uint64(clientRepeatRec) {
		return 0, fmt.Errorf("client_repeat: %d bytes of records, want %d records", len(recs), count)
	}
	bin, n := repeatBin(now), 0
	for ; len(recs) > 0; recs = recs[clientRepeatRec:] {
		k := le.Uint64(recs)
		e := repeatEntry{bin: le.Uint32(recs[8:])}
		copy(e.unsolved[:], recs[12:])
		e.solved, e.solvedIn = recs[12+clientRepeatBins], recs[13+clientRepeatBins]
		if e.bin > bin { // as prune
			continue
		}
		if e.advance(bin); e.empty() {
			continue
		}
		sh := r.shard(k)
		sh.mu.Lock()
		if _, known := sh.m[k]; !known && len(sh.m) < r.max {
			sh.m[k] = e
			n++
		}
		sh.mu.Unlock()
	}
	if gap := now.Unix() - saved; final && since > 0 && since <= saved && gap >= 0 && gap <= int64(clientRepeatGap/time.Second) {
		r.since.Store(since)
	}
	return n, nil
}

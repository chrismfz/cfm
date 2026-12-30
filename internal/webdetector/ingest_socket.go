// internal/webdetector/ingest_socket.go
package webdetector

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
	"cfm/internal/telemetry"
)

// DefaultIngestSockPath is the Unix stream socket path that cfm-edge (its
// cfm_log directive) pushes TSV log lines to.
// Hardcoded by design: the arbiter in Engine.RunOnce selects socket-over-file
// automatically based on whether lines arrive here, so users never have to
// flip a config knob when switching between cfm-edge (socket) and
// plain nginx/httpd (file tail) deployments.
const DefaultIngestSockPath = "/run/cfm/ingest.sock"

// SocketActiveWindow is the arbiter's silence threshold. If a line was
// received over the socket within this window, the file tailer output is
// suppressed. When the socket goes quiet for longer than this, the file
// tailer resumes feeding the pipeline.
const SocketActiveWindow = 30 * time.Second

// defaultMaxIngestConns bounds the number of concurrent ingest connections
// (audit F52). Each connection holds a goroutine and an eagerly-allocated 256 KB
// read buffer, and the accept loop previously spawned one per connection with no
// ceiling — a cfm-group peer could open many and pin memory/goroutines.
//
// Sizing: each worker of cfm-edge has one connection (its cfm_log), so there are as many as workers, and
// twice as many for a while across a reload; an edge from before 2026-12-30 had up to 100 idle ones a worker. 1024
// covers both while bounding the worst case to defaultMaxIngestConns * 256 KB (~256 MB).
//
// If the cap is ever reached (a very large, very busy box mid-reload, or a runaway
// peer), the failure is graceful and self-healing: the server accepts-then-closes
// the over-cap connection, so the sender's connect() still succeeds (no backoff)
// and it loses what it had sent on it (a batch, 256 KB at most) before reconnecting —
// proportional, transient line loss, never a crash, a wedge, or a lasting blind
// spot. Hardcoded (no config knob): a safety ceiling, not a tuning knob.
const defaultMaxIngestConns = 1024

// IngestSocket listens on a Unix stream socket for TSV log lines and feeds
// them into the webdetector Engine using the same parser as the file tailer.
// It also tracks LastReceived so the arbiter (and the `cfm webtop source`
// CLI) can decide whether to prefer the socket or fall back to the file.
type IngestSocket struct {
	sockPath string

	// maxConns caps concurrent connections (see defaultMaxIngestConns). Set once
	// at construction; a value <= 0 falls back to the default. A field (not a
	// bare const) only so tests can drive the refusal path with a small cap.
	maxConns int

	lastReceived     atomic.Int64 // unix seconds; 0 == never
	listening        atomic.Bool
	lastOversizedLog atomic.Int64 // unix seconds of the last "oversized line" WARN (throttle)
	lastRefusedLog   atomic.Int64 // unix seconds of the last "connection refused" WARN (throttle)
	connRefused      atomic.Int64 // cumulative connections refused at the maxConns cap
}

// NewIngestSocket creates a listener bound to the default socket path.
func NewIngestSocket() *IngestSocket {
	return &IngestSocket{sockPath: DefaultIngestSockPath, maxConns: defaultMaxIngestConns}
}

// SockPath returns the filesystem path the listener is (or will be) bound to.
func (s *IngestSocket) SockPath() string {
	if s == nil {
		return DefaultIngestSockPath
	}
	return s.sockPath
}

// LastReceived returns the time of the last successfully ingested socket line.
// Zero value means "never".
func (s *IngestSocket) LastReceived() time.Time {
	if s == nil {
		return time.Time{}
	}
	t := s.lastReceived.Load()
	if t == 0 {
		return time.Time{}
	}
	return time.Unix(t, 0)
}

// Listening reports whether this socket is the running one (its Serve is
// live) and the daemon's listener on its path still holds the socket file: a
// file removed under the listener reads false, never OK, until the next
// attach listens again.
func (s *IngestSocket) Listening() bool {
	if s == nil {
		return false
	}
	return s.listening.Load() && ingestPathAlive(s.sockPath)
}

// Active reports whether the socket has received a line within the
// arbiter window, i.e. whether it should be treated as the authoritative
// source for log ingestion right now.
func (s *IngestSocket) Active(now time.Time) bool {
	if s == nil {
		return false
	}
	t := s.lastReceived.Load()
	if t == 0 {
		return false
	}
	return now.Unix()-t <= int64(SocketActiveWindow.Seconds())
}

// Serve makes this socket and e the receivers of the lines on s's path until
// ctx is cancelled. The listener itself belongs to the daemon
// (ingest_listener.go): created at the first Serve on the path (a stale file
// removed, root:cfm 0660), kept across reloads, closed by RetainEdgeSockets.
// Once ctx ends, this pair keeps receiving until its successor attaches.
func (s *IngestSocket) Serve(ctx context.Context, e *Engine) error {
	if s == nil || e == nil {
		return nil
	}
	if err := attachIngest(ctx, s, e); err != nil {
		if errors.Is(err, errBridgeRetired) {
			return nil // a reload ended it first
		}
		return err
	}
	s.listening.Store(true)
	defer s.listening.Store(false)
	noteIngest(time.Now())
	<-ctx.Done()
	return nil
}

// serveConn reads newline-delimited TSV lines off one connection. Line length is
// bounded: bufio.ReadString/ReadBytes accumulate an un-delimited stream WITHOUT
// bound (the buffer size only limits a single fill, and collectFragments grows a
// []byte until it finds the delimiter or EOF), so a sender that never writes '\n'
// could OOM the daemon. ReadSlice instead returns ErrBufferFull once the line
// exceeds the buffer, which lets us drop the oversized line and resync at the
// next newline while keeping memory bounded to maxLine.
//
// Scope: this bounds per-line MEMORY (the OOM vector). It does not add a
// per-connection or goroutine cap — a cfm-group peer can still hold a connection
// and busy one goroutine (streaming valid lines, or repeated oversized+'\n'). That
// is an accepted, pre-existing exposure: the socket is root:cfm 0660, so any caller
// is already trusted at nginx-worker level.
func (s *IngestSocket) serveConn(ctx context.Context, e *Engine, conn net.Conn) {
	serveIngestConn(ctx, conn, func() (*IngestSocket, *Engine) { return s, e })
}

// serveIngestConn is serveConn for the daemon's listener: each line goes to
// the pair current() returns when it is read (the newest Engine after a
// reload), so a pooled edge connection outlives the Engine that accepted it.
// ctx is the listener's life.
func serveIngestConn(ctx context.Context, conn net.Conn, current func() (*IngestSocket, *Engine)) {
	defer conn.Close()

	const (
		maxLine  = 256 * 1024      // per-line memory bound (matches the FileTailer buffer)
		maxDrain = 8 * 1024 * 1024 // give up + close if ONE oversized line runs past this
		// readBudget is an ABSOLUTE deadline per ReadSlice call, not a pure idle
		// timer: it caps how long one read may take, which is what bounds a
		// slow-drip sender (a line that trickles in forever). A legit sender emits
		// whole small lines, so it never pauses >readBudget mid-line.
		readBudget = 60 * time.Second
	)

	br := bufio.NewReaderSize(conn, maxLine)
	for {
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(readBudget))

		line, err := br.ReadSlice('\n')

		if err == bufio.ErrBufferFull {
			// Oversized line: > maxLine with no newline yet. Drop it and resync at
			// the next newline so the connection keeps ingesting; give up (close)
			// if a single line floods past maxDrain. Memory stays bounded to maxLine.
			if s, _ := current(); s != nil {
				s.noteOversizedLine()
			}
			dropped := len(line)
			for err == bufio.ErrBufferFull {
				if ctx.Err() != nil {
					return
				}
				if dropped > maxDrain {
					return // unbounded newline-free stream on one line → close
				}
				_ = conn.SetReadDeadline(time.Now().Add(readBudget))
				line, err = br.ReadSlice('\n')
				dropped += len(line)
			}
			if err != nil {
				return // EOF or read error while draining
			}
			continue // resynced at a newline; the oversized line was dropped
		}

		// Only a newline-terminated record is complete: cfm-edge ends every
		// record with one, so a fragment at EOF or a read error is a record cut
		// off mid-send, and parsing it would read a truncated UA or upstream.
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
			// ReadSlice returns a slice into br's buffer, invalidated by the next
			// read — copy to a string before handing it downstream, which retains it.
			if s, e := current(); s != nil && e != nil {
				s.handleLine(e, string(line))
			}
		} else if len(line) > 0 {
			telemetry.RecordWebdetParseFailure() // a record cut off mid-send
		}
		if err != nil {
			return
		}
	}
}

// noteOversizedLine records a dropped oversized ingest line: it counts as a
// parse failure for telemetry and emits a throttled WARN (at most once per
// minute) so an attack or a broken sender is visible without flooding the log.
func (s *IngestSocket) noteOversizedLine() {
	telemetry.RecordWebdetParseFailure()
	now := time.Now().Unix()
	last := s.lastOversizedLog.Load()
	if now-last >= 60 && s.lastOversizedLog.CompareAndSwap(last, now) {
		logging.Logf("[webdetector] ingest socket dropped a line exceeding the " +
			"256 KB buffer (no newline); resyncing")
	}
}

// noteConnRefused records (and, at most once per 60s, logs) a connection refused
// at the maxConns cap. A refusal on this local cfm-group socket means the open
// connection count reached the ceiling (a runaway peer, or a very large box mid-
// reload; see defaultMaxIngestConns) — worth surfacing, but throttled so a
// persistent flood can't spam the log.
func (s *IngestSocket) noteConnRefused(capN int) {
	total := s.connRefused.Add(1)
	now := time.Now().Unix()
	last := s.lastRefusedLog.Load()
	if now-last >= 60 && s.lastRefusedLog.CompareAndSwap(last, now) {
		logging.Logf("[webdetector] ingest socket at the %d-connection cap; refusing "+
			"new connections (%d refused so far)", capN, total)
	}
}

// maxConnsOrDefault is the connection cap a new listener on this socket's
// path takes (the default for a zero or negative value).
func (s *IngestSocket) maxConnsOrDefault() int {
	if s.maxConns > 0 {
		return s.maxConns
	}
	return defaultMaxIngestConns
}

// handleLine parses a single TSV line and feeds it through the same ingest
// path as the file tailer. On success it marks the socket as active so the
// arbiter will suppress the file tailer until the socket goes quiet again.
func (s *IngestSocket) handleLine(e *Engine, line string) {
	if line == "" {
		return
	}
	// The edge's TSV first (it may carry the upstream column the file formats
	// never do), then the adapter for anything else.
	rec, ok := parseSocketTSV(line)
	if !ok {
		rec, ok = e.adapter.Parse(line)
	}
	if !ok {
		telemetry.RecordWebdetParseFailure()
		return
	}
	telemetry.RecordWebdetLineParsed()

	e.ingest(rec, line)

	// Mark activity AFTER a successful ingest — a malformed line doesn't
	// count as "socket alive" for arbitration.
	now := time.Now()
	s.lastReceived.Store(now.Unix())
	noteIngest(now)
	e.noteActiveSource("socket")
}

// ── Engine-side arbiter helpers ──────────────────────────────────────────────

// IngestSourceState is the shared arbiter view used by the HTTP API, CLI, and
// health collectors. It intentionally mirrors /api/v1/webdet/ingest-source.
type IngestSourceState struct {
	Active           string `json:"active"`
	SockPath         string `json:"sock_path"`
	SockListening    bool   `json:"sock_listening"`
	LastReceivedUnix int64  `json:"last_received_unix"`
	LogFile          string `json:"log_file"`
	FileActive       bool   `json:"file_active"`
}

var currentIngestSourceEngine atomic.Pointer[Engine]

// CurrentIngestSourceState returns the latest package-level arbiter state from
// the webdetector engine currently wired into the daemon. The boolean is false
// when no engine has registered yet.
func CurrentIngestSourceState() (IngestSourceState, bool) {
	e := currentIngestSourceEngine.Load()
	if e == nil {
		return IngestSourceState{}, false
	}
	return e.IngestSourceState(), true
}

// WAFEventsLastHour returns the node-wide count of WAF events
// (waf_observe + waf_trigger) in the last rolling hour, read from the daemon
// engine's durable history store — the SAME source and definition
// /api/v1/waf/engine/summary uses for its total. It exists so the health
// snapshot's cfm_metrics.waf_events_1h reconciles with security_overview's
// waf_last_hour instead of being a structural zero. Uses the same package-level
// engine handle as CurrentIngestSourceState; returns (0,false) when no engine or
// history store is wired yet (the caller then leaves the field at 0).
func WAFEventsLastHour(now time.Time) (int, bool) {
	e := currentIngestSourceEngine.Load()
	if e == nil || e.history == nil {
		return 0, false
	}
	n, err := e.history.CountWAFEventsSince(now.Add(-time.Hour).Unix())
	if err != nil {
		return 0, false
	}
	return n, true
}

// IngestSourceState returns this engine's current arbiter state. It is the
// single source used by /api/v1/webdet/ingest-source and health snapshots.
func (e *Engine) IngestSourceState() IngestSourceState {
	if e == nil {
		return IngestSourceState{Active: "none", SockPath: DefaultIngestSockPath}
	}
	active := e.ActiveLogSource()
	state := IngestSourceState{
		Active:     active,
		SockPath:   DefaultIngestSockPath,
		LogFile:    e.ConfiguredLogFile(),
		FileActive: active == "file",
	}
	if s := e.IngestSocketRef(); s != nil {
		state.SockPath = s.SockPath()
		state.SockListening = s.Listening()
		if t := s.LastReceived(); !t.IsZero() {
			state.LastReceivedUnix = t.Unix()
		}
	}
	return state
}

// SetIngestSocket wires the listener into the engine so the file-tailer loop
// can consult it for arbitration.
func (e *Engine) SetIngestSocket(s *IngestSocket) {
	if e == nil {
		return
	}
	e.ingestSock = s
	currentIngestSourceEngine.Store(e)
}

// IngestSocketRef returns the currently wired IngestSocket (may be nil).
func (e *Engine) IngestSocketRef() *IngestSocket { return e.ingestSock }

// fileSourceConfigured reports whether a file/folder log source has been
// configured via detectors.conf.
func (e *Engine) fileSourceConfigured() bool {
	mode := strings.ToLower(strings.TrimSpace(e.cfg.Mode))
	if mode == "folder" {
		return strings.TrimSpace(e.cfg.LogDir) != ""
	}
	return strings.TrimSpace(e.cfg.LogPath) != ""
}

// ActiveLogSource returns the arbiter's current view: "socket" if the
// socket has received a line within SocketActiveWindow; otherwise "file" if
// a file/folder source is configured; otherwise "none".
//
// This is the same decision the RunOnce tight loop uses to gate file-tailer
// output, so CLI/HTTP consumers see exactly what the pipeline is doing.
func (e *Engine) ActiveLogSource() string {
	now := time.Now()
	if e.ingestSock != nil && e.ingestSock.Active(now) {
		return "socket"
	}
	if e.fileSourceConfigured() {
		return "file"
	}
	return "none"
}

// ConfiguredLogFile returns the log file path from detectors.conf, or ""
// when folder mode is used / nothing is configured. Used by the CLI.
func (e *Engine) ConfiguredLogFile() string {
	if strings.ToLower(strings.TrimSpace(e.cfg.Mode)) == "folder" {
		return ""
	}
	return strings.TrimSpace(e.cfg.LogPath)
}

// ── Source-transition debounce logging ───────────────────────────────────────

// noteActiveSource is called every time a line is actually accepted into the
// pipeline, tagged with "socket" or "file". On transition it logs a single
// INFO line; subsequent lines from the same source are silent.
func (e *Engine) noteActiveSource(src string) {
	e.activeSrcMu.Lock()
	changed := e.activeSrcName != src
	e.activeSrcName = src
	e.activeSrcMu.Unlock()
	if !changed {
		return
	}
	switch src {
	case "socket":
		logging.Logf("[webdetector] log source: socket active")
	case "file":
		logging.Logf("[webdetector] log source: file fallback")
	}
}

// ingestAlive is the last time a line came, or a socket began to take them: the daemon's, where LastReceived is one
// IngestSocket's, and begins anew with each reload.
var ingestAlive atomic.Int64

func noteIngest(now time.Time) { ingestAlive.Store(now.Unix()) }

// LastIngest is that time. Zero: nothing has listened yet.
func LastIngest() time.Time {
	if t := ingestAlive.Load(); t != 0 {
		return time.Unix(t, 0)
	}
	return time.Time{}
}

// PolicyWait is how long after the daemon's start the ingest socket waits for cfm-web's policies.
const PolicyWait = 10 * time.Second

var processStart = time.Now()

// WaitForClientPolicies returns when cfm-web's list of fingerprint and client policies is there, or is off, and most of `most`
// after the daemon's start. The edge gives the lines of the last 2 minutes as soon as the socket is there (cfm-edge
// NATIVE-LOG.md), and a client that a policy holds is not counted as a visitor (policyHoldsClient): without the list a farm that is held
// already would arm the challenge for everyone. The edge keeps its lines meanwhile.
func WaitForClientPolicies(ctx context.Context, most time.Duration) {
	for time.Since(processStart) < most {
		fpPolicies.mu.RLock()
		there := !fpPolicies.enabled || !fpPolicies.lastSet.IsZero()
		fpPolicies.mu.RUnlock()
		if there {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

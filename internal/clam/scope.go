package clam

import (
	"errors"
	"io"

	"cfm/internal/safefs"
)

// Scan-scope gate (CLAM_SCAN_SCOPE=archives): decide from a file's MAGIC BYTES
// whether it is a container/archive worth clamd's time. Extensions are
// forgeable (the multi-digit .phpNN bypass taught us that), so the gate never
// looks at names. v1 recognises leading-signature formats only — plain TAR
// (ustar magic at offset 257, no leading signature) is deliberately out: it is
// rare as a browser upload and .tar.gz presents as gzip anyway.
//
// Note the archive class includes ZIP-container document formats (docx/xlsx/
// odt/jar/apk) — correctly: they can carry macros/payloads, and they are the
// FP surface the sig-ignore layer (not scope) is responsible for.

const (
	ScanScopeArchives = "archives"
	ScanScopeAll      = "all"
)

// scopeMagicLen is the longest prefix any recognised signature needs.
const scopeMagicLen = 8

// isArchiveMagic reports whether head (the file's leading bytes) matches a
// recognised archive/container signature.
func isArchiveMagic(head []byte) bool {
	n := len(head)
	// ZIP: PK\x03\x04 (local header), PK\x05\x06 (empty), PK\x07\x08 (spanned).
	if n >= 4 && head[0] == 'P' && head[1] == 'K' {
		switch {
		case head[2] == 0x03 && head[3] == 0x04,
			head[2] == 0x05 && head[3] == 0x06,
			head[2] == 0x07 && head[3] == 0x08:
			return true
		}
	}
	// GZIP: \x1f\x8b
	if n >= 2 && head[0] == 0x1f && head[1] == 0x8b {
		return true
	}
	// BZIP2: "BZh" + block-size digit 1-9.
	if n >= 4 && head[0] == 'B' && head[1] == 'Z' && head[2] == 'h' &&
		head[3] >= '1' && head[3] <= '9' {
		return true
	}
	// RAR (v4 and v5 share this prefix): "Rar!\x1a\x07"
	if n >= 6 && head[0] == 'R' && head[1] == 'a' && head[2] == 'r' &&
		head[3] == '!' && head[4] == 0x1a && head[5] == 0x07 {
		return true
	}
	// 7-Zip: "7z\xbc\xaf\x27\x1c"
	if n >= 6 && head[0] == '7' && head[1] == 'z' && head[2] == 0xbc &&
		head[3] == 0xaf && head[4] == 0x27 && head[5] == 0x1c {
		return true
	}
	// XZ: "\xfd7zXZ\x00"
	if n >= 6 && head[0] == 0xfd && head[1] == '7' && head[2] == 'z' &&
		head[3] == 'X' && head[4] == 'Z' && head[5] == 0x00 {
		return true
	}
	return false
}

// isArchiveFile reports whether the spooled upload at path holds an archive.
//
// What the edge spools (cfm_clamav.lua: nginx's body file, or write_temp of
// the in-memory body) is the RAW multipart/form-data REQUEST BODY, not the
// uploaded file: it starts with the boundary line ("--…\r\nContent-
// Disposition: …"). From 2026-07-21 to 2026-12-02 this gate read only those
// leading bytes, never saw an archive magic, and skipped every upload on
// every node (no scan at all under CLAM_SCAN_SCOPE=archives).
//
// The gate does not parse the body. The request's boundary is not in the
// job, and guessing it from the first line is a bypass: a preamble, a decoy
// boundary, a part after the closing delimiter or a boundary longer than the
// guess window all reach PHP as a file while a parser keyed on the first
// line sees none. Nor is "after a blank line" enough: PHP's rfc1867.c reads
// header lines through a 5120-byte buffer and returns a full buffer with no
// LF as a partial line, so a header line of exactly 5120 bytes followed by
// "\n" ends the headers on a single LF (checked against PHP 8.3.6). What
// always holds is that PHP returns a line only up to an LF, so every part's
// content starts right after SOME "\n": an archive magic right after any
// "\n" puts the upload in scope, as does one at offset 0 (a file spooled as
// itself, e.g. `cfm clam scan`). A false positive costs one clamd scan (gzip's
// two-byte magic follows an LF about once per 64 KiB of random data); a miss
// costs the scan. A read error, or a body larger than maxScopeScan, is
// returned as an error: the caller scans it.
func isArchiveFile(path string) (bool, error) {
	f, err := safefs.OpenRegular(path) // pending is writable by the edge's user
	if err != nil {
		return false, err
	}
	defer f.Close()
	return readerHasArchive(f)
}

// maxScopeScan bounds how much of a spooled body the gate reads: past it,
// the upload is scanned (an error), never skipped.
const maxScopeScan = 512 << 20

// scopeCarry is what a chunk keeps of the previous one: the "\n" before a
// match plus the magic (scopeMagicLen).
const scopeCarry = 1 + scopeMagicLen

func readerHasArchive(r io.Reader) (bool, error) {
	buf := make([]byte, 0, 64<<10+scopeCarry)
	chunk := make([]byte, 64<<10)
	var total int64
	first := true
	for {
		n, rerr := r.Read(chunk)
		if n > 0 {
			total += int64(n)
			if total > maxScopeScan {
				return false, errScopeTooLarge
			}
			buf = append(buf, chunk[:n]...)
			if first && len(buf) >= scopeMagicLen {
				first = false
				if isArchiveMagic(buf[:scopeMagicLen]) {
					return true, nil
				}
			}
			// Positions whose magic window is complete are judged now; the
			// rest wait for the next chunk (or EOF).
			if hasMagicAfterLF(buf, false) {
				return true, nil
			}
			if keep := len(buf) - scopeCarry; keep > 0 {
				buf = append(buf[:0], buf[keep:]...)
			}
		}
		if rerr == io.EOF {
			if first && isArchiveMagic(buf) {
				return true, nil
			}
			return hasMagicAfterLF(buf, true), nil
		}
		if rerr != nil {
			return false, rerr
		}
	}
}

// hasMagicAfterLF reports whether an archive magic starts right after a "\n"
// in b. Unless final, a match whose magic window runs past b's end is left
// for the next call (it is still in the carried tail).
func hasMagicAfterLF(b []byte, final bool) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\n' {
			continue
		}
		start := i + 1
		end := start + scopeMagicLen
		if end > len(b) {
			if !final {
				continue
			}
			end = len(b)
		}
		if isArchiveMagic(b[start:end]) {
			return true
		}
	}
	return false
}

var errScopeTooLarge = errors.New("clam scope: body too large to judge")

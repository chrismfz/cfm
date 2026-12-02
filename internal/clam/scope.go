package clam

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"mime/multipart"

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
// every node (no scan at all under CLAM_SCAN_SCOPE=archives). So:
//   - a body whose first line is a multipart boundary is parsed, and it is
//     in scope as soon as ANY part's content starts with an archive magic
//     (every part, not only those with a filename: what PHP or the app
//     treats as a file is its business, and a payload hidden in a part with
//     no filename is the case to keep);
//   - anything else (a file spooled as itself, e.g. `cfm clam scan`) is
//     judged by its own leading bytes.
// A body that looks multipart but does not parse returns an error, so the
// caller fails toward coverage (scans it), as for an open/read error.
func isArchiveFile(path string) (bool, error) {
	f, err := safefs.OpenRegular(path) // pending is writable by the edge's user
	if err != nil {
		return false, err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 4096)
	head, perr := br.Peek(maxBoundaryLine)
	if perr != nil && perr != io.EOF && perr != bufio.ErrBufferFull {
		return false, perr
	}
	if boundary, ok := multipartBoundary(head); ok {
		return multipartHasArchive(br, boundary)
	}
	n := len(head)
	if n > scopeMagicLen {
		n = scopeMagicLen
	}
	return isArchiveMagic(head[:n]), nil
}

// maxBoundaryLine bounds the first line read when looking for a multipart
// boundary: RFC 2046 caps a boundary at 70 characters; the margin covers
// clients that exceed it.
const maxBoundaryLine = 512

// maxScopeParts bounds how many parts the gate walks before giving up and
// scanning (an error): a body of a million empty parts must not keep a
// worker busy, and an archive past that many parts is scanned anyway.
const maxScopeParts = 1000

// multipartBoundary returns the boundary when head starts with a multipart
// delimiter line ("--" + boundary + CRLF or LF).
func multipartBoundary(head []byte) (string, bool) {
	if len(head) < 3 || head[0] != '-' || head[1] != '-' {
		return "", false
	}
	end := bytes.IndexByte(head, '\n')
	if end < 0 {
		return "", false
	}
	line := bytes.TrimRight(bytes.TrimSuffix(head[2:end], []byte("\r")), " \t")
	if len(line) == 0 {
		return "", false
	}
	return string(line), true
}

// multipartHasArchive walks the parts and reports whether any part's content
// starts with an archive magic. A parse error, or more than maxScopeParts
// parts, is returned as an error (the caller scans).
func multipartHasArchive(r io.Reader, boundary string) (bool, error) {
	mr := multipart.NewReader(r, boundary)
	var buf [scopeMagicLen]byte
	for i := 0; ; i++ {
		if i >= maxScopeParts {
			return false, errTooManyParts
		}
		// NextRawPart: Content-Transfer-Encoding left alone, the bytes as
		// sent (what PHP stores for a file part).
		part, err := mr.NextRawPart()
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		n, rerr := io.ReadFull(part, buf[:])
		if rerr != nil && rerr != io.ErrUnexpectedEOF && rerr != io.EOF {
			return false, rerr
		}
		if isArchiveMagic(buf[:n]) {
			return true, nil
		}
	}
}

var errTooManyParts = errors.New("clam scope: too many multipart parts to judge")

package persistaudit

import (
	"fmt"
	"strings"
)

// Diff compares a scan with the previous one. It returns the changes and
// the snapshot to keep for the next diff: cur, except that a file cur could
// not read (or that sat under a directory cur could not list) keeps its
// entry from prev, so an unreadable file never reads as "everything in it
// removed", nor its content as new when it reads again.
func Diff(prev, cur *Snapshot) ([]Change, *Snapshot) {
	merged := *cur
	merged.SSHFiles = mergeKeyFiles(prev.SSHFiles, cur.SSHFiles, cur.UnreadDirs)
	merged.CronFiles = mergeCronFiles(prev.CronFiles, cur.CronFiles, cur.UnreadDirs)
	markSharedFresh(merged.SSHFiles)

	base := Change{At: cur.ScannedAt, Since: prev.ScannedAt}
	var out []Change

	pk := map[string]*KeyFile{}
	for i := range prev.SSHFiles {
		pk[prev.SSHFiles[i].Path] = &prev.SSHFiles[i]
	}
	ck := map[string]*KeyFile{}
	for i := range merged.SSHFiles {
		ck[merged.SSHFiles[i].Path] = &merged.SSHFiles[i]
	}
	for _, p := range unionPaths(pk, ck) {
		out = append(out, diffKeyFile(pk[p], ck[p], base)...)
	}

	pc := map[string]*CronFile{}
	for i := range prev.CronFiles {
		pc[prev.CronFiles[i].Path] = &prev.CronFiles[i]
	}
	cc := map[string]*CronFile{}
	for i := range merged.CronFiles {
		cc[merged.CronFiles[i].Path] = &merged.CronFiles[i]
	}
	for _, p := range unionPaths(pc, cc) {
		out = append(out, diffCronFile(pc[p], cc[p], base)...)
	}
	return out, &merged
}

func unionPaths[T any](a, b map[string]T) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]T{a, b} {
		for p := range m {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sortStrings(out)
	return out
}

func underAny(path string, dirs []string) bool {
	for _, d := range dirs {
		if strings.HasPrefix(path, strings.TrimRight(d, "/")+"/") {
			return true
		}
	}
	return false
}

func mergeKeyFiles(prev, cur []KeyFile, unread []string) []KeyFile {
	pm := map[string]KeyFile{}
	for _, f := range prev {
		pm[f.Path] = f
	}
	out := make([]KeyFile, 0, len(cur))
	have := map[string]bool{}
	for _, f := range cur {
		if p, ok := pm[f.Path]; ok && f.Error != "" {
			f = p
		}
		have[f.Path] = true
		out = append(out, f)
	}
	for _, f := range prev {
		if !have[f.Path] && underAny(f.Path, unread) {
			out = append(out, f)
		}
	}
	sortKeyFiles(out)
	return out
}

func mergeCronFiles(prev, cur []CronFile, unread []string) []CronFile {
	pm := map[string]CronFile{}
	for _, f := range prev {
		pm[f.Path] = f
	}
	out := make([]CronFile, 0, len(cur))
	have := map[string]bool{}
	for _, f := range cur {
		if p, ok := pm[f.Path]; ok && f.Error != "" {
			f = p
		}
		have[f.Path] = true
		out = append(out, f)
	}
	for _, f := range prev {
		if !have[f.Path] && underAny(f.Path, unread) {
			out = append(out, f)
		}
	}
	sortCronFiles(out)
	return out
}

// markSharedFresh recomputes the shared flag after a merge (a carried-over
// file's keys count too).
func markSharedFresh(files []KeyFile) {
	for i := range files {
		ks := make([]Key, len(files[i].Keys))
		for j, k := range files[i].Keys {
			k.SharedAccounts = 0
			k.Flags = without(k.Flags, "shared")
			ks[j] = k
		}
		files[i].Keys = ks
	}
	markShared(files)
}

func without(fl []string, x string) []string {
	var out []string
	for _, f := range fl {
		if f != x {
			out = append(out, f)
		}
	}
	return out
}

func readable(unread bool, errStr string) bool { return !unread && errStr == "" }

func fileDetail(mode string, owner int, symlink string) string {
	d := fmt.Sprintf("mode %s, owner uid %d", mode, owner)
	if symlink != "" {
		d = "symlink to " + symlink
	}
	return d
}

func fileChanges(pMode, cMode string, pOwner, cOwner int, pLink, cLink string) []string {
	var d []string
	if pLink != cLink {
		switch {
		case cLink == "":
			d = append(d, "no longer a symlink (was to "+pLink+")")
		case pLink == "":
			d = append(d, "now a symlink to "+cLink)
		default:
			d = append(d, "symlink "+pLink+" → "+cLink)
		}
	}
	if pMode != "" && cMode != "" && pMode != cMode {
		d = append(d, "mode "+pMode+" → "+cMode)
	}
	if pOwner >= 0 && cOwner >= 0 && pOwner != cOwner {
		d = append(d, fmt.Sprintf("owner uid %d → %d", pOwner, cOwner))
	}
	return d
}

func diffKeyFile(p, c *KeyFile, base Change) []Change {
	var out []Change
	ch := func(action, subject string, f *KeyFile) Change {
		x := base
		x.Action, x.Subject, x.Account, x.Path = action, subject, f.Account, f.Path
		if c != nil {
			x.FileMTime = c.MTime
		}
		return x
	}
	keyCh := func(action string, f *KeyFile, k Key, detail string) Change {
		x := ch(action, SubjectSSHKey, f)
		x.Fingerprint, x.KeyType, x.Comment, x.Options, x.Detail = k.Fingerprint, k.Type, k.Comment, k.Options, detail
		if action != ActionRemoved {
			x.Flags = append(append([]string{}, k.Flags...), f.Flags...)
		}
		return x
	}
	switch {
	case p == nil && c != nil:
		x := ch(ActionAdded, SubjectSSHFile, c)
		x.Detail, x.Flags = fileDetail(c.Mode, c.Owner, c.Symlink), c.Flags
		out = append(out, x)
		if readable(c.Unread, c.Error) {
			for _, k := range c.Keys {
				out = append(out, keyCh(ActionAdded, c, k, ""))
			}
		}
	case p != nil && c == nil:
		out = append(out, ch(ActionRemoved, SubjectSSHFile, p))
		if readable(p.Unread, p.Error) {
			for _, k := range p.Keys {
				out = append(out, keyCh(ActionRemoved, p, k, "the file was removed"))
			}
		}
	case p != nil && c != nil:
		if d := fileChanges(p.Mode, c.Mode, p.Owner, c.Owner, p.Symlink, c.Symlink); len(d) > 0 {
			x := ch(ActionModified, SubjectSSHFile, c)
			x.Detail, x.Flags = strings.Join(d, "; "), c.Flags
			if c.Unread && !p.Unread {
				x.Detail += "; its keys are not read"
			}
			out = append(out, x)
		}
		switch {
		case readable(p.Unread, p.Error) && readable(c.Unread, c.Error):
			out = append(out, diffKeys(p, c, keyCh)...)
		case !readable(p.Unread, p.Error) && readable(c.Unread, c.Error):
			for _, k := range c.Keys {
				out = append(out, keyCh(ActionAdded, c, k, "first read of this file"))
			}
		}
	}
	return out
}

func diffKeys(p, c *KeyFile, keyCh func(string, *KeyFile, Key, string) Change) []Change {
	pm := map[string][]Key{}
	for _, k := range p.Keys {
		pm[k.Fingerprint] = append(pm[k.Fingerprint], k)
	}
	cm := map[string][]Key{}
	for _, k := range c.Keys {
		cm[k.Fingerprint] = append(cm[k.Fingerprint], k)
	}
	var out []Change
	for _, fp := range unionPaths(pm, cm) {
		pk, ck := pm[fp], cm[fp]
		n := min(len(pk), len(ck))
		for i := 0; i < n; i++ {
			var d []string
			if pk[i].Options != ck[i].Options {
				d = append(d, fmt.Sprintf("options %q → %q", pk[i].Options, ck[i].Options))
			}
			if pk[i].Comment != ck[i].Comment {
				d = append(d, fmt.Sprintf("comment %q → %q", pk[i].Comment, ck[i].Comment))
			}
			if len(d) > 0 {
				out = append(out, keyCh(ActionModified, c, ck[i], strings.Join(d, "; ")))
			}
		}
		for _, k := range ck[n:] {
			out = append(out, keyCh(ActionAdded, c, k, ""))
		}
		for _, k := range pk[n:] {
			out = append(out, keyCh(ActionRemoved, c, k, ""))
		}
	}
	return out
}

func diffCronFile(p, c *CronFile, base Change) []Change {
	var out []Change
	ch := func(action, subject string, f *CronFile) Change {
		x := base
		x.Action, x.Subject, x.Account, x.Path = action, subject, f.Account, f.Path
		if c != nil {
			x.FileMTime = c.MTime
		}
		return x
	}
	entryCh := func(action string, f *CronFile, e CronEntry, detail string) Change {
		x := ch(action, SubjectCronEntry, f)
		x.Line, x.Detail = e.Line, detail
		if action == ActionAdded {
			x.Flags = append(append([]string{}, e.Flags...), f.Flags...)
		}
		return x
	}
	switch {
	case p == nil && c != nil:
		x := ch(ActionAdded, SubjectCronFile, c)
		x.Detail, x.Flags = fileDetail(c.Mode, c.Owner, c.Symlink), c.Flags
		out = append(out, x)
		if readable(c.Unread, c.Error) {
			for _, e := range c.Entries {
				out = append(out, entryCh(ActionAdded, c, e, ""))
			}
		}
	case p != nil && c == nil:
		out = append(out, ch(ActionRemoved, SubjectCronFile, p))
		if readable(p.Unread, p.Error) {
			for _, e := range p.Entries {
				out = append(out, entryCh(ActionRemoved, p, e, "the file was removed"))
			}
		}
	case p != nil && c != nil:
		if d := fileChanges(p.Mode, c.Mode, p.Owner, c.Owner, p.Symlink, c.Symlink); len(d) > 0 {
			x := ch(ActionModified, SubjectCronFile, c)
			x.Detail, x.Flags = strings.Join(d, "; "), c.Flags
			out = append(out, x)
		}
		switch {
		case readable(p.Unread, p.Error) && readable(c.Unread, c.Error):
			pm := map[string]int{}
			for _, e := range p.Entries {
				pm[e.Line]++
			}
			for _, e := range c.Entries {
				if pm[e.Line] > 0 {
					pm[e.Line]--
					continue
				}
				out = append(out, entryCh(ActionAdded, c, e, ""))
			}
			for _, e := range p.Entries {
				if pm[e.Line] > 0 {
					pm[e.Line]--
					out = append(out, entryCh(ActionRemoved, c, e, ""))
				}
			}
		case !readable(p.Unread, p.Error) && readable(c.Unread, c.Error):
			for _, e := range c.Entries {
				out = append(out, entryCh(ActionAdded, c, e, "first read of this file"))
			}
		}
	}
	return out
}

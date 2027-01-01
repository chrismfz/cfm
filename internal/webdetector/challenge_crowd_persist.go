package webdetector

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// The crowd challenge's memory of who loads files (challenge_crowd_gate.go)
// across a restart. Without it every restart stood the challenge down
// (no_visitors) until five people of the vhost had come back: read 2027-01-01
// on qualityweb, 15 minutes by day and up to 7 hours at night, 9 restarts in
// two days. Both halves are kept: the clean networks' people (24 h), and the
// clients that load files (1 h), or the visitor in the middle of a visit would
// be challenged right after a restart. The times are kept with them, so what is
// past its memory is forgotten however long the daemon was down. The crowd
// itself (distributed_vhost.go) is not kept: after a start each vhost is read
// for dvWarm, 15 minutes, before one can open.

const (
	// CrowdFilesSaveEvery is how often the daemon saves the store.
	CrowdFilesSaveEvery = 5 * time.Minute

	crowdSaveVers = 1
)

// CrowdFilesPath is the store (a var so the tests point it at a temp dir; set
// by the webdetector TestMain; saved only by the daemon).
var CrowdFilesPath = "/var/lib/cfm/crowd_files.json"

// crowdFilesLoaded: nothing is saved before the load, or a stop during the
// start would overwrite the file.
var crowdFilesLoaded atomic.Bool

// crowdHostSave is one vhost: [client, mask of files, at] and
// [client, 1 when it loaded files, at].
type crowdHostSave struct {
	Host    string      `json:"host"`
	Clients [][3]uint64 `json:"clients,omitempty"`
	People  [][3]uint64 `json:"people,omitempty"`
}

type crowdFilesSave struct {
	Version int             `json:"version"`
	Hosts   []crowdHostSave `json:"hosts"`
}

// snapshot copies what is within its memory, one vhost locked at a time: the
// decision path waits on mu.
func (s *crowdFilesT) snapshot(now int64) []crowdHostSave {
	s.mu.Lock()
	names := make([]string, 0, len(s.hosts))
	for n := range s.hosts {
		names = append(names, n)
	}
	s.mu.Unlock()
	out := make([]crowdHostSave, 0, len(names))
	for _, n := range names {
		v := crowdHostSave{Host: n}
		s.mu.Lock()
		if h := s.hosts[n]; h != nil {
			for c, x := range h.clients {
				if now-x.at < int64(crowdMemory/time.Second) {
					v.Clients = append(v.Clients, [3]uint64{c, x.mask, uint64(x.at)})
				}
			}
			for c, x := range h.people {
				if now-x.at < int64(crowdVisitorMemory/time.Second) {
					f := uint64(0)
					if x.files {
						f = 1
					}
					v.People = append(v.People, [3]uint64{c, f, uint64(x.at)})
				}
			}
		}
		s.mu.Unlock()
		if len(v.Clients)+len(v.People) > 0 {
			out = append(out, v)
		}
	}
	return out
}

// restore adds the saved clients and people that are within their memory and
// the store's bounds; what was booked since the start stays. A time ahead of
// the clock is dropped. It returns the vhosts kept.
func (s *crowdFilesT) restore(hosts []crowdHostSave, now int64) (n int) {
	within := func(at uint64, d time.Duration) bool {
		return at <= uint64(now) && now-int64(at) < int64(d/time.Second)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range hosts {
		if v.Host == "" || len(v.Host) > dvMaxHostLen {
			continue
		}
		h := s.hosts[v.Host]
		if h == nil {
			if len(s.hosts) >= crowdMaxHosts {
				continue
			}
			h = &crowdHost{clients: map[uint64]crowdClient{}, people: map[uint64]crowdPerson{}}
		}
		for _, x := range v.Clients {
			if _, known := h.clients[x[0]]; !known && within(x[2], crowdMemory) && len(h.clients) < crowdMaxClients && s.kept < crowdBudget {
				h.clients[x[0]] = crowdClient{mask: x[1], at: int64(x[2])}
				h.seen = max(h.seen, int64(x[2]))
				s.kept++
			}
		}
		for _, x := range v.People {
			if _, known := h.people[x[0]]; !known && within(x[2], crowdVisitorMemory) && len(h.people) < crowdMaxPeople {
				h.people[x[0]] = crowdPerson{files: x[1] == 1, at: int64(x[2])}
				h.seen = max(h.seen, int64(x[2]))
			}
		}
		if len(h.clients)+len(h.people) > 0 {
			s.hosts[strings.Clone(v.Host)] = h
			n++
		}
	}
	return n
}

// SaveCrowdFiles writes the store to CrowdFilesPath atomically: an empty one
// once the tick saw the crowd's reading off (flushCrowdFiles).
func SaveCrowdFiles() error {
	if !crowdFilesLoaded.Load() {
		return nil
	}
	b, err := json.Marshal(crowdFilesSave{Version: crowdSaveVers, Hosts: crowdFiles.snapshot(time.Now().Unix())})
	if err != nil {
		return err
	}
	return writeFileAtomic(CrowdFilesPath, ".crowd_files-*.json", b)
}

// LoadCrowdFiles restores the store (start, before the log tailers count
// anything) and reports the vhosts kept. A missing file is an empty store. A
// file that cannot be read leaves the store unsaved until the next start; a
// corrupt one is replaced by the first save.
func LoadCrowdFiles() (int, error) {
	removeStaleTemps(CrowdFilesPath, ".crowd_files-*.json")
	b, err := os.ReadFile(CrowdFilesPath)
	if os.IsNotExist(err) {
		crowdFilesLoaded.Store(true)
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer crowdFilesLoaded.Store(true)
	var f crowdFilesSave
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, fmt.Errorf("crowd_files: %w", err)
	}
	if f.Version != crowdSaveVers {
		return 0, fmt.Errorf("crowd_files version %d, want %d", f.Version, crowdSaveVers)
	}
	return crowdFiles.restore(f.Hosts, time.Now().Unix()), nil
}

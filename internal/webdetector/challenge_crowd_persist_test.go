package webdetector

import (
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"
)

func withCrowdFilesFile(t *testing.T) {
	t.Helper()
	old, oldLoaded := CrowdFilesPath, crowdFilesLoaded.Load()
	CrowdFilesPath = t.TempDir() + "/crowd_files.json"
	crowdFilesLoaded.Store(false)
	t.Cleanup(func() { CrowdFilesPath = old; crowdFilesLoaded.Store(oldLoaded) })
}

// With the crowd read again after a restart, its clients are challenged, and
// the visitor in the middle of a visit is not.
func TestCrowdFiles_SurviveARestart(t *testing.T) {
	r := newCrowdRig(t, crowdMinVisitors)
	withCrowdFilesFile(t)
	crowdLoad("198.51.100.7", crowdHst, crowdUA, crowdMinFiles, r.now.Add(-time.Minute))
	crowdLoad("198.51.100.8", crowdHst, crowdUA, crowdMinFiles-1, r.now.Add(-time.Minute))
	crowdLoad("2001:db8:1:2::7", crowdHst, crowdUA, crowdMinFiles, r.now.Add(-time.Minute))

	if err := SaveCrowdFiles(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(CrowdFilesPath); !os.IsNotExist(err) {
		t.Fatal("saved before the load")
	}
	if n, err := LoadCrowdFiles(); n != 0 || err != nil { // no file yet
		t.Fatal(n, err)
	}
	if err := SaveCrowdFiles(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(CrowdFilesPath); st == nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the file holds addresses: %v", st)
	}
	crowdFiles.sweep(r.now.Unix()) // the visitors' files of 2 hours ago: past their memory, not saved
	was, kept := crowdFiles.hosts, crowdFiles.kept
	crowdFiles = newCrowdFiles()
	if _, vh := r.decide("203.0.113.9"); vh == "challenge" {
		t.Fatal("nothing known, yet challenged")
	}
	if n, err := LoadCrowdFiles(); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if h := crowdFiles.hosts[crowdHst]; !reflect.DeepEqual(h.clients, was[crowdHst].clients) || !reflect.DeepEqual(h.people, was[crowdHst].people) || crowdFiles.kept != kept {
		t.Errorf("restored %+v, kept %d; was %+v, %d", h, crowdFiles.kept, was[crowdHst], kept)
	}
	// the running reading's tick keeps what was restored
	on := &Engine{}
	on.cfg.AbuseShadow = true
	on.flushCrowdFiles(r.now)
	for ip, want := range map[string]string{"203.0.113.10": "challenge", "198.51.100.7": "allow", "2001:db8:1:2::99": "allow", "198.51.100.8": "challenge"} {
		if _, vh := r.decide(ip); vh != want {
			t.Errorf("%s: %q, want %q", ip, vh, want)
		}
	}
	crowdLoad("198.51.100.8", crowdHst, crowdUA, crowdMinFiles-1, r.now)
	if _, vh := r.decide("198.51.100.8"); vh != "challenge" {
		t.Error("the files of before the restart were counted twice")
	}
	// off: the store is forgotten, in the file too
	(&Engine{}).flushCrowdFiles(r.now)
	if err := SaveCrowdFiles(); err != nil {
		t.Fatal(err)
	}
	crowdFiles = newCrowdFiles()
	if n, err := LoadCrowdFiles(); n != 0 || err != nil {
		t.Errorf("after off: %d %v", n, err)
	}
}

// A file's bit is the same in every process, or a restart counts it twice.
func TestCrowdFileBit_Stable(t *testing.T) {
	if a, b := crowdFileBit("/style.css"), crowdFileBit("/js/app.js"); a != 0x400 || b != 0x200000 {
		t.Errorf("%#x %#x", a, b)
	}
}

func TestCrowdFiles_Restore(t *testing.T) {
	now := time.Now().Unix()
	ago := func(d time.Duration) uint64 { return uint64(now - int64(d/time.Second)) }
	s := newCrowdFiles()
	s.hosts["a.gr"] = &crowdHost{clients: map[uint64]crowdClient{1: {mask: 1, at: now}}, people: map[uint64]crowdPerson{1: {at: now}}}
	s.kept = 1
	n := s.restore([]crowdHostSave{
		{Host: "a.gr", Clients: [][3]uint64{{1, 7, ago(time.Minute)}, {2, 7, ago(time.Minute)}, {3, 7, ago(crowdMemory)}, {4, 7, uint64(now + 5)}, {5, 7, 1 << 63}},
			People: [][3]uint64{{1, 1, ago(time.Hour)}, {2, 1, ago(23 * time.Hour)}, {3, 1, ago(crowdVisitorMemory)}, {4, 1, uint64(now + 5)}}},
		{Host: "old.gr", People: [][3]uint64{{1, 1, ago(25 * time.Hour)}}},
		{Host: ""},
	}, now)
	h := s.hosts["a.gr"]
	if n != 1 || len(s.hosts) != 1 || s.kept != 2 || len(h.clients) != 2 || h.clients[1].mask != 1 || len(h.people) != 2 || h.people[1].files || !h.people[2].files {
		t.Errorf("%d: %d vhosts, kept %d, %+v", n, len(s.hosts), s.kept, h)
	}
	// the store's own bounds
	var many [][3]uint64
	for i := 0; i < crowdMaxClients+10; i++ {
		many = append(many, [3]uint64{uint64(i), 1, uint64(now)})
	}
	var hosts []crowdHostSave
	for i := 0; i < crowdMaxHosts+10; i++ {
		hosts = append(hosts, crowdHostSave{Host: fmt.Sprintf("h%d.gr", i), People: [][3]uint64{{1, 1, uint64(now)}}})
	}
	s = newCrowdFiles()
	s.restore([]crowdHostSave{{Host: "b.gr", Clients: many, People: many}}, now)
	if h = s.hosts["b.gr"]; len(h.clients) != crowdMaxClients || s.kept != crowdMaxClients || len(h.people) != crowdMaxPeople {
		t.Errorf("%d clients, kept %d, %d people", len(h.clients), s.kept, len(h.people))
	}
	if s.restore(hosts, now); len(s.hosts) != crowdMaxHosts {
		t.Errorf("%d vhosts", len(s.hosts))
	}
	s = newCrowdFiles()
	s.kept = crowdBudget
	if s.restore([]crowdHostSave{{Host: "b.gr", Clients: many}}, now); s.kept != crowdBudget || len(s.hosts) != 0 {
		t.Errorf("over the budget: kept %d, %d vhosts", s.kept, len(s.hosts))
	}
}

// A corrupt file is replaced by the next save, an unreadable one is not.
func TestCrowdFiles_BadFile(t *testing.T) {
	newCrowdRig(t, 1)
	for _, b := range []string{"{", `{"version":99}`} {
		withCrowdFilesFile(t)
		_ = os.WriteFile(CrowdFilesPath, []byte(b), 0o600)
		if _, err := LoadCrowdFiles(); err == nil || !crowdFilesLoaded.Load() {
			t.Errorf("%q: err %v, loaded %v", b, err, crowdFilesLoaded.Load())
		}
	}
	withCrowdFilesFile(t)
	_ = os.Mkdir(CrowdFilesPath, 0o700)
	if _, err := LoadCrowdFiles(); err == nil || crowdFilesLoaded.Load() {
		t.Errorf("unreadable: err %v, loaded %v", err, crowdFilesLoaded.Load())
	}
}

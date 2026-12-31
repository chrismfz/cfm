package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// sharedAnswers lets identical requests share one answer: those that arrive
// while it is being made wait for it, those that arrive within its ttl get it
// as it is. For answers that are dear to make and polled by many pages at once.
//
// The KEY is the security boundary: it must hold everything the answer depends
// on, the caller's vhost scope first of all. Build it with answerKey.
//
// The zero value is ready to use.
type sharedAnswers struct {
	flight singleflight.Group

	mu    sync.Mutex
	kept  map[string]*sharedAnswer
	bytes int
}

type sharedAnswer struct {
	body  []byte
	until time.Time
}

// sharedAnswersMaxBytes caps what is kept: past it an answer is still shared by
// those who wait for it, only not kept.
const sharedAnswersMaxBytes = 16 << 20

// answerKey names an answer: what was asked (kind and params, as parsed, so an
// unknown query parameter makes no new answer), whose vhosts it covers and
// which state of the history it was read from. An admin's scope is nil and a
// scoped caller's a list, an empty one included: never the same key, whatever
// the list holds.
func answerKey(kind string, epoch int64, scope map[string]struct{}, params any) string {
	var hosts []string
	if scope != nil {
		hosts = make([]string, 0, len(scope))
		for h := range scope {
			hosts = append(hosts, h)
		}
		slices.Sort(hosts)
	}
	// %#v, not JSON: it quotes every byte, where JSON writes all invalid UTF-8
	// as the same character and two scopes could meet in one key. A nil list
	// and an empty one differ too. params must hold no pointer.
	return fmt.Sprintf("%q %d %#v %#v", kind, epoch, hosts, params)
}

// get returns the answer for key, making it if nobody has. An error is given
// to those who waited for it and not kept.
func (c *sharedAnswers) get(key string, ttl time.Duration, make func() ([]byte, error)) ([]byte, error) {
	if body, ok := c.lookup(key); ok {
		return body, nil
	}
	v, err, _ := c.flight.Do(key, func() (any, error) {
		// Again: the one before may have finished since the lookup above.
		if body, ok := c.lookup(key); ok {
			return body, nil
		}
		body, err := make()
		if err != nil {
			return nil, err
		}
		c.keep(key, body, ttl)
		return body, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]byte), nil
}

func (c *sharedAnswers) lookup(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.kept[key]
	if a == nil || !time.Now().Before(a.until) {
		return nil, false
	}
	return a.body, true
}

func (c *sharedAnswers) keep(key string, body []byte, ttl time.Duration) {
	size := len(key) + len(body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropLocked(key, c.kept[key])
	if c.bytes+size > sharedAnswersMaxBytes {
		return
	}
	if c.kept == nil {
		c.kept = map[string]*sharedAnswer{}
	}
	a := &sharedAnswer{body: body, until: time.Now().Add(ttl)}
	c.kept[key] = a
	c.bytes += size
	// It goes when it expires, not when the next one comes: an idle daemon
	// holds nothing.
	time.AfterFunc(ttl, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.dropLocked(key, a)
	})
}

// dropLocked forgets a, unless another answer has taken its place.
func (c *sharedAnswers) dropLocked(key string, a *sharedAnswer) {
	if a == nil || c.kept[key] != a {
		return
	}
	delete(c.kept, key)
	c.bytes -= len(key) + len(a.body)
}

// writeSharedJSON answers with what get returns, as writeJSON would.
func (c *sharedAnswers) writeSharedJSON(w http.ResponseWriter, key string, ttl time.Duration, make func() (any, error)) {
	body, err := c.get(key, ttl, func() ([]byte, error) {
		v, err := make()
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(v)
		return append(b, '\n'), err // json.Encoder ends with a newline too
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

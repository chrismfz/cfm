package dnat

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Turning the redirect on by hand never asked the edge anything: the failsafe
// took it off again seconds later. Since the edge has no certificate store
// behind its native one (docs/ssl-collector.md "Phase 4c"), a node whose store
// has nothing to serve yet (a new node before the daemon's first snapshot)
// would show every visitor the self-signed certificate for those seconds. So
// `cfm dnat on` and `cfm dnat cpanel on` ask first, and act on one answer
// only: /__ssl_debug's own 503 with its native_own= reason. Anything else, an
// edge that does not answer included, goes on as before (the failsafe's job).

var (
	// edgeStoreWait is how long an `on` waits for the store: after an edge
	// restart it is empty until a worker has loaded the snapshot.
	edgeStoreWait = 10 * time.Second
	edgeStorePoll = 500 * time.Millisecond
	// edgeStoreUnfit is why the edge's certificate store cannot serve this
	// node, by its own word, or "" (tests stub it).
	edgeStoreUnfit = readEdgeStoreUnfit
)

func readEdgeStoreUnfit(httpPort int) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", httpPort, edgeHealthPath), nil)
	if err != nil {
		return ""
	}
	resp, err := probeClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusServiceUnavailable {
		return ""
	}
	return nativeOwnReason(string(body))
}

// waitEdgeStore returns "" once the edge does not say that its store cannot
// serve, or its reason after edgeStoreWait.
func waitEdgeStore(httpPort int) string {
	deadline := time.Now().Add(edgeStoreWait)
	for {
		why := edgeStoreUnfit(httpPort)
		if why == "" || !time.Now().Before(deadline) {
			return why
		}
		time.Sleep(edgeStorePoll)
	}
}

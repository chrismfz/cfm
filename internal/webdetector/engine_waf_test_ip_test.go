package webdetector

import (
	"testing"
	"time"
)

// [webdetector] WAF_TEST_IPS: the engine ingests nothing of a test address.
// The edge writes every WAF 403 of a test run to its access log, which the
// engine tails; counted, a run of attack samples crossed IP403_COUNT (an nft
// ban, an alert) and fed the vhost-wide signals.
func TestWAFTestIP_EngineIngestsNothing(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, IP403Count: 5, IP404Count: 5})
	e.SetWAFTestFunc(func(ip string) bool { return ip == "203.0.113.7" })
	now := float64(time.Now().Unix())
	for i := 0; i < 50; i++ {
		for _, ip := range []string{"203.0.113.7", "203.0.113.8"} {
			e.ingest(LogRec{TS: now + float64(i)*0.001, IP: ip, Host: "shop.example", Method: "post",
				URI: "/upload.php", Status: 403, UpstreamName: "cfm_block"}, "raw")
			e.ingest(LogRec{TS: now + float64(i)*0.001, IP: ip, Host: "shop.example", Method: "get",
				URI: "/.env", Status: 404}, "raw")
		}
		e.InjectObserved("203.0.113.7", "shop.example", "/upload.php", "post", 403, "WAF_UPLOAD_FNAME", 401, "")
	}
	hs := e.hosts["shop.example"]
	if hs == nil {
		t.Fatalf("the other address's requests were not ingested at all")
	}
	var test403, test404, other403, total int
	for _, b := range hs.buckets {
		test403 += b.ips403["203.0.113.7"]
		test404 += b.ips404["203.0.113.7"]
		other403 += b.ips403["203.0.113.8"]
		total += b.total
	}
	if test403 != 0 || test404 != 0 {
		t.Fatalf("a WAF test address was counted: 403=%d 404=%d", test403, test404)
	}
	if other403 == 0 {
		t.Fatalf("the control address's 403s were not counted (test proves nothing)")
	}
	if total != 100 {
		t.Fatalf("vhost total = %d, want only the control address's 100 requests", total)
	}
}

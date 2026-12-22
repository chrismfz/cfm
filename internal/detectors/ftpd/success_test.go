package ftpd

import (
	"testing"
	"time"

	"cfm/internal/logins"
)

func TestParseSuccess(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	for _, tc := range []struct {
		line string
		want logins.Event
	}{
		{`Dec 22 01:45:14 srv pure-ftpd[3455463]: (?@203.0.113.5) [INFO] dev@shop.example.gr is now logged in`,
			logins.Event{At: time.Date(2026, 12, 22, 1, 45, 14, 0, time.Local), User: "dev@shop.example.gr", IP: "203.0.113.5"}},
		{`srv.example.net proftpd[46502]: 2026-12-20 05:00:00,680 srv.example.net proftpd[46502] 192.0.2.1 (203.0.113.5[203.0.113.5]): USER shop: Login successful.`,
			logins.Event{At: now, User: "shop", IP: "203.0.113.5"}},
		{`srv vsftpd[12]: [shop] OK LOGIN: Client "::ffff:203.0.113.5"`,
			logins.Event{At: now, User: "shop", IP: "203.0.113.5"}},
		{`srv pure-ftpd[3]: (dev@shop.example.gr@203.0.113.5) [NOTICE] /home/shop/www/a b (1)/x.PHP uploaded  (762 bytes, 136.19KB/sec)`,
			logins.Event{At: now, User: "dev@shop.example.gr", IP: "203.0.113.5", Upload: true, Ext: "php"}},
		{`srv pure-ftpd[3]: (shop@2001:db8::5) [NOTICE] /home/shop/www.d/README uploaded  (7 bytes, 1.19KB/sec)`,
			logins.Event{At: now, User: "shop", IP: "2001:db8::5", Upload: true}},
		{`Dec  2 01:45:14 srv pure-ftpd: (?@203.0.113.5) [INFO] shop is now logged in`,
			logins.Event{At: time.Date(2026, 12, 2, 1, 45, 14, 0, time.Local), User: "shop", IP: "203.0.113.5"}},
		// a path holding another line's words is still an upload
		{`srv pure-ftpd[3]: (shop@203.0.113.5) [NOTICE] /home/shop/a is now logged in/x.php uploaded  (7 bytes, 1KB/sec)`,
			logins.Event{At: now, User: "shop", IP: "203.0.113.5", Upload: true, Ext: "php"}},
		{`srv pure-ftpd[3]: (shop@203.0.113.5) [NOTICE] /home/shop/USER a: Login successful/x.php uploaded  (7 bytes, 1KB/sec)`,
			logins.Event{At: now, User: "shop", IP: "203.0.113.5", Upload: true, Ext: "php"}},
	} {
		tc.want.Service = logins.FTP
		got, ok := ParseSuccess(tc.line, now)
		if !ok || got != tc.want {
			t.Errorf("%q:\n got %+v %v\nwant %+v", tc.line, got, ok, tc.want)
		}
	}
	for _, bad := range []string{
		`srv pure-ftpd[1]: (?@203.0.113.5) [WARNING] Authentication failed for user [root is now logged in]`,
		`srv proftpd[1] 192.0.2.1 (203.0.113.5[203.0.113.5]): USER shop: no such user found from 203.0.113.5`,
		`srv proftpd[1] 192.0.2.1 (203.0.113.5[203.0.113.5]): USER x: Login successful.: no such user found`,
		`srv vsftpd[12]: [shop] FAIL LOGIN: Client "203.0.113.5"`,
		// a user name an attacker with no login tried
		`srv pure-ftpd[1]: (?@203.0.113.5) [WARNING] Authentication failed for user [[root] OK LOGIN: Client "198.51.100.9"]`,
		`srv vsftpd[12]: [x] OK LOGIN: Client "198.51.100.9"] FAIL LOGIN: Client "203.0.113.5"`,
		`srv vsftpd[12]: [x] FAIL LOGIN: Client "203.0.113.5" vsftpd[1]: [root] OK LOGIN: Client "198.51.100.9"`,
		`srv pure-ftpd[3]: (shop@203.0.113.5) [NOTICE] /home/shop/x.php downloaded  (762 bytes, 1KB/sec)`,
		`srv pure-ftpd[3]: (?@203.0.113.5) [INFO] New connection from 203.0.113.5`,
	} {
		if ev, ok := ParseSuccess(bad, now); ok {
			t.Errorf("%q parsed: %+v", bad, ev)
		}
	}
}

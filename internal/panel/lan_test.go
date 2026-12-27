package panel

import (
	"net/http/httptest"
	"testing"
)

func TestDirectLAN(t *testing.T) {
	const host = "192.168.2.1:17863"
	const rule = host + ",192.168.2.0/24,192.168.3.0/24"
	for _, c := range []struct {
		ip, h, v string
		want     bool
	}{
		{"192.168.2.4", "", "", true}, {"192.168.3.99", "Origin", "http://" + host, true}, {"192.168.4.1", "", "", false}, {"192.168.2.4", "Origin", "http://evil.test", false}, {"192.168.2.4", "Authorization", "Bearer wrong", false}, {"192.168.2.4", "X-Forwarded-For", "192.168.2.9", false}, {"192.168.2.4", "Sec-Fetch-Site", "cross-site", false}, {"192.168.2.4", "X-Panel-Request", "", false}, {"203.0.113.5", "X-Real-IP", "192.168.2.4", false},
	} {
		r := httptest.NewRequest("POST", "http://"+host+"/panel/api/config", nil)
		r.RemoteAddr = c.ip + ":3210"
		r.Header.Set("X-Panel-Request", "1")
		if c.h != "" {
			r.Header.Set(c.h, c.v)
		}
		if allowLAN(r, rule) != c.want || allowLAN(r, "") || allowLAN(r, rule+",bad") {
			t.Errorf("%+v", c)
		}
		r.Host = "evil.test"
		if allowLAN(r, rule) {
			t.Fatal("untrusted host")
		}
	}
}

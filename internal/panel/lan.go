package panel

import (
	"net/http"
	"net/netip"
	"strings"
)

// Only direct requests to the configured numeric address may skip the key.
func allowLAN(r *http.Request, rule string) bool {
	host, networks, ok := strings.Cut(rule, ",")
	dst, err := netip.ParseAddrPort(host)
	if !ok || err != nil || !dst.Addr().IsPrivate() || r.Host != host || r.Header.Get("X-Panel-Request") != "1" || len(r.Header.Values("Authorization")) != 0 {
		return false
	}
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Real-IP", "X-Forwarded-Host"} {
		if len(r.Header.Values(h)) != 0 {
			return false
		}
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+host {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	src, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !src.Addr().IsPrivate() {
		return false
	}
	matched := false
	for _, s := range strings.Split(networks, ",") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().IsPrivate() || p != p.Masked() {
			return false
		}
		matched = matched || p.Contains(src.Addr())
	}
	return matched
}

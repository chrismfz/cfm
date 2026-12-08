// Package selfip provides a goroutine-safe resolver that reports whether
// a given IP string belongs to the local machine.
//
// It is engine-neutral: both the nft (cli) and nftlib (netlink) backends
// use it so neither depends on the other to answer self-IP questions.
package selfip

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

// Resolver reports whether an IP belongs to the local host.
// It is safe for concurrent use. The IP set is lazily populated on the
// first Contains call and can be refreshed explicitly with Refresh.
type Resolver struct {
	mu   sync.RWMutex
	ips  map[string]struct{}
	once sync.Once
}

// New returns a ready Resolver.
func New() *Resolver {
	return &Resolver{ips: make(map[string]struct{})}
}

// Contains reports whether s is a local IP address: loopback, link-local
// unicast, or bound to an active network interface.
func (r *Resolver) Contains(s string) bool {
	r.once.Do(r.firstRefresh)
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	r.mu.RLock()
	_, ok := r.ips[ip.String()]
	r.mu.RUnlock()
	return ok
}

// Refresh re-enumerates local network interfaces and updates the cache.
// Safe to call from any goroutine; callers serialise externally if needed.
//
// A failed read is an error and leaves the cache as it was: read as "no
// addresses", it emptied self_v4/self_v6 and every never-ban-self guard, and
// the daemon re-reads the interfaces every minute (firewall.SelfSetSyncer).
func (r *Resolver) Refresh() error {
	fresh, err := collect()
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.ips = fresh
	r.mu.Unlock()
	return nil
}

func (r *Resolver) firstRefresh() { _ = r.Refresh() }

// LocalIPs returns a snapshot of the current non-loopback, non-link-local
// IP strings bound to active interfaces. IPv4 addresses are in dotted-quad
// form (4-byte canonical); IPv6 in compressed form.
func (r *Resolver) LocalIPs() []string {
	r.once.Do(r.firstRefresh)
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.ips))
	for ip := range r.ips {
		out = append(out, ip)
	}
	return out
}

// collect is collectLocalIPs; tests replace it.
var collect = collectLocalIPs

// collectLocalIPs enumerates all non-loopback IPs on active interfaces. A
// failed read of the interface list, or of an up interface's addresses, is
// an error, never a shorter list.
func collectLocalIPs() (map[string]struct{}, error) {
	m := make(map[string]struct{})
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("selfip: listing interfaces: %w", err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, fmt.Errorf("selfip: addresses of %s: %w", ifc.Name, err)
		}
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil || ip == nil || ip.IsLoopback() {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				m[v4.String()] = struct{}{}
			} else {
				m[ip.String()] = struct{}{}
			}
		}
	}
	return m, nil
}

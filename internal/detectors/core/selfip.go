package core

import (
	"net"
	"sync"
	"time"
)

var (
	selfMu      sync.RWMutex
	selfSet     map[string]struct{}
	selfRefresh time.Time
	interfaces  = net.Interfaces
	addresses   = func(ifc net.Interface) ([]net.Addr, error) { return ifc.Addrs() }
)

const selfIPRefreshInterval = 30 * time.Second

// SelfIPSet returns this node's own addresses, those of every interface, as
// canonical text. Read again after selfIPRefreshInterval; a failed read keeps
// the last list.
func SelfIPSet() map[string]struct{} {
	now := time.Now()
	selfMu.RLock()
	set, fresh := selfSet, now.Before(selfRefresh)
	selfMu.RUnlock()
	if fresh {
		return set
	}

	selfMu.Lock()
	defer selfMu.Unlock()
	if selfSet != nil && now.Before(selfRefresh) {
		return selfSet
	}
	set = make(map[string]struct{})
	ifaces, err := interfaces()
	if err != nil {
		if selfSet == nil {
			selfSet = make(map[string]struct{})
		}
		selfRefresh = now.Add(time.Second)
		return selfSet
	}
	for _, ifc := range ifaces {
		addrs, err := addresses(ifc)
		if err != nil {
			if selfSet == nil {
				selfSet = make(map[string]struct{})
			}
			selfRefresh = now.Add(time.Second)
			return selfSet
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				set[v4.String()] = struct{}{}
			} else {
				set[ip.String()] = struct{}{}
			}
		}
	}
	selfSet = set
	selfRefresh = now.Add(selfIPRefreshInterval)
	return selfSet
}

// IsSelfIP reports whether ipStr is one of this node's own addresses. The
// match is exact: a neighbour in an interface's subnet is not this node.
func IsSelfIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ipStr = v4.String()
	} else {
		ipStr = ip.String()
	}
	_, ok := SelfIPSet()[ipStr]
	return ok
}

// SetSelfAddrsForTest makes the given interface addresses (CIDR, as the kernel
// lists them) this node's only ones, for tests, and returns the undo. They go
// through SelfIPSet's own reading.
func SetSelfAddrsForTest(cidrs ...string) (restore func()) {
	addrs := make([]net.Addr, 0, len(cidrs))
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	selfMu.Lock()
	defer selfMu.Unlock()
	prevIfaces, prevAddrs := interfaces, addresses
	interfaces = func() ([]net.Interface, error) { return []net.Interface{{Index: 1}}, nil }
	addresses = func(net.Interface) ([]net.Addr, error) { return addrs, nil }
	selfSet, selfRefresh = nil, time.Time{}
	return func() {
		selfMu.Lock()
		defer selfMu.Unlock()
		interfaces, addresses = prevIfaces, prevAddrs
		selfSet, selfRefresh = nil, time.Time{}
	}
}

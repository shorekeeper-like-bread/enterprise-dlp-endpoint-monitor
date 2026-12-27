// Package guard đếm lần thử sai theo địa chỉ nguồn, để dò mã vừa vô ích vừa bị lộ.
package guard

import (
	"net/netip"
	"sync"
	"time"
)

const maxSources = 10_000 // chặn kẻ đổi địa chỉ liên tục làm phình bộ nhớ

type Guard struct {
	Max    int // số lần sai cho phép trong Window; chạm mức thì chặn thêm một Window
	Window time.Duration
	// Tripped được gọi mỗi khi một nguồn vừa bị chặn.
	Tripped func(source netip.Prefix)

	mu      sync.Mutex
	sources map[netip.Prefix]*tally
}

type tally struct {
	wrong, trying int
	until         time.Time
}

// source gom IPv6 theo /64, vì một máy tự đổi được địa chỉ trong dải đó.
func source(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip = ip.Unmap().WithZone(""); ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// Enter trả thời gian còn bị chặn; 0 là được thử, thử xong phải gọi Done. Lần đang thử cũng được tính,
// để gửi dồn dập nhiều lần cùng lúc không lọt quá mức.
func (g *Guard) Enter(ip netip.Addr) time.Duration {
	key, now := source(ip), time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.sources[key]
	if t == nil || now.After(t.until) {
		if t == nil {
			g.makeRoom(now)
		}
		t = &tally{until: now.Add(g.Window)}
		g.sources[key] = t
	}
	if t.wrong+t.trying >= g.Max {
		return t.until.Sub(now)
	}
	t.trying++
	return 0
}

// Done kết thúc một lần thử.
func (g *Guard) Done(ip netip.Addr, wrong bool) {
	key := source(ip)
	g.mu.Lock()
	t := g.sources[key]
	if t == nil {
		g.mu.Unlock()
		return
	}
	t.trying = max(0, t.trying-1)
	if wrong {
		t.wrong++
	}
	tripped := wrong && t.wrong == g.Max
	if tripped {
		t.until = time.Now().Add(g.Window)
	}
	g.mu.Unlock()
	if tripped && g.Tripped != nil {
		g.Tripped(key)
	}
}

func (g *Guard) makeRoom(now time.Time) {
	if g.sources == nil {
		g.sources = map[netip.Prefix]*tally{}
	}
	if len(g.sources) < maxSources {
		return
	}
	for k, t := range g.sources {
		if now.After(t.until) {
			delete(g.sources, k)
		}
	}
	for k := range g.sources { // vẫn đầy thì bỏ bừa một nguồn
		if len(g.sources) < maxSources {
			return
		}
		delete(g.sources, k)
	}
}

// IP đọc địa chỉ từ dạng "ip:cổng" của một kết nối.
func IP(remote string) netip.Addr {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.IPv6Unspecified()
	}
	return ap.Addr().Unmap().WithZone("")
}

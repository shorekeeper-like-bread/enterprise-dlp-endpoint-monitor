package guard

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGuard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var tripped []netip.Prefix
		g := &Guard{Max: 3, Window: time.Minute, Tripped: func(p netip.Prefix) { tripped = append(tripped, p) }}
		bad, good := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("203.0.113.8")
		try := func(ip netip.Addr, wrong bool) bool {
			if g.Enter(ip) > 0 {
				return false
			}
			g.Done(ip, wrong)
			return true
		}
		for range 100 {
			if !try(good, false) {
				t.Fatal("thử đúng không bao giờ bị chặn")
			}
		}
		for range 3 {
			try(bad, true)
		}
		if try(bad, false) || !try(good, false) || len(tripped) != 1 {
			t.Fatalf("chỉ nguồn sai bị chặn, báo một lần: %v", tripped)
		}
		time.Sleep(59 * time.Second)
		if try(bad, false) {
			t.Error("chưa hết hạn chặn")
		}
		time.Sleep(2 * time.Second)
		if !try(bad, false) {
			t.Error("hết hạn phải được thử lại")
		}
		// Một máy IPv6 đổi địa chỉ trong dải /64 vẫn là một nguồn.
		for _, a := range []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"} {
			try(netip.MustParseAddr(a), true)
		}
		if try(netip.MustParseAddr("2001:db8::4"), false) || !try(netip.MustParseAddr("2001:db8:0:1::1"), false) {
			t.Error("IPv6 phải gom theo /64")
		}
	})
}

func TestGuardUnderBurst(t *testing.T) {
	g := &Guard{Max: 10, Window: time.Minute}
	ip := netip.MustParseAddr("203.0.113.7")
	var passed atomic.Int32
	var wg sync.WaitGroup
	for range 500 {
		wg.Go(func() {
			if g.Enter(ip) == 0 {
				passed.Add(1)
				time.Sleep(time.Millisecond)
				g.Done(ip, true)
			}
		})
	}
	wg.Wait()
	if n := passed.Load(); n != 10 {
		t.Errorf("gửi dồn lọt %d lần, cần 10", n)
	}
	for i := range maxSources * 2 {
		g.Enter(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	if len(g.sources) > maxSources {
		t.Errorf("giữ %d nguồn", len(g.sources))
	}
}

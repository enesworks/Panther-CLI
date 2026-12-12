package engine

import (
	"context"
	"net"
	"sync"
)

// hopFilter sniffs (without diverting) the SYN-ACK of every HTTPS connection.
// Its TTL tells how many routers away the server is, which decides whether a
// low-TTL decoy can be sent safely: the decoy must expire before the server.
const hopFilter = "inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack"

const maxHopEntries = 8192

type hopTable struct {
	mu   sync.RWMutex
	hops map[[16]byte]int
}

func newHopTable() *hopTable {
	return &hopTable{hops: make(map[[16]byte]int)}
}

func ipKey(ip net.IP) [16]byte {
	var k [16]byte
	copy(k[:], ip.To16())
	return k
}

// get returns the hop distance to ip, or 0 if unknown.
func (t *hopTable) get(ip net.IP) int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.hops[ipKey(ip)]
}

func (t *hopTable) set(ip net.IP, hops int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.hops) >= maxHopEntries {
		t.hops = make(map[[16]byte]int)
	}
	t.hops[ipKey(ip)] = hops
}

// hopsFromTTL estimates the router count from a received TTL, assuming the sender
// started from one of the common initial values (64, 128, 255).
func hopsFromTTL(ttl int) int {
	switch {
	case ttl <= 64:
		return 64 - ttl + 1
	case ttl <= 128:
		return 128 - ttl + 1
	default:
		return 255 - ttl + 1
	}
}

// learnHop records the hop distance of the sender of a SYN-ACK packet.
func (t *hopTable) learnHop(raw []byte) {
	if len(raw) < 20 {
		return
	}
	switch raw[0] >> 4 {
	case 4:
		t.set(net.IP(raw[12:16]), hopsFromTTL(int(raw[8])))
	case 6:
		if len(raw) >= 40 {
			t.set(net.IP(raw[8:24]), hopsFromTTL(int(raw[7])))
		}
	}
}

func (e *Engine) hopLoop(ctx context.Context, handle Handle) {
	defer e.wg.Done()
	buf := make([]byte, 1500)
	var addr WinDivertAddress
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := DivertRecv(handle, buf, &addr)
		if err != nil {
			if !e.IsRunning() {
				return
			}
			continue
		}
		e.hops.learnHop(buf[:n])
	}
}

// decoyTTL decides whether a decoy may be sent to a server and with which TTL.
// Listed (known blocked) hosts always get a decoy; for any other host a decoy is
// only sent when the server is known to be far enough away for it to expire first.
func decoyTTL(cfg EngineConfig, listed bool, hops int) (ttl int, ok bool) {
	ttl = cfg.FakeTTL
	if ttl <= 0 {
		ttl = 4
	}
	if hops > 0 && hops <= ttl {
		// Server is closer than the decoy would travel: shorten it if possible.
		ttl = hops - 1
		if ttl < 2 {
			return 0, false
		}
	}
	if listed {
		return ttl, true
	}
	if !cfg.AutoFake || hops == 0 {
		return 0, false
	}
	// Keep one extra hop of margin for unlisted hosts.
	return ttl, hops >= ttl+2
}

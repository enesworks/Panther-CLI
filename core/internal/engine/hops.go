package engine

import (
	"context"
	"net"
	"sync"
	"time"
)

// hopFilter sniffs (without diverting) the SYN-ACK of every HTTPS connection.
// Its TTL tells how many routers away the server is, which decides whether a
// low-TTL decoy can be sent safely: the decoy must expire before the server.
const hopFilter = "inbound and tcp.SrcPort == 443 and tcp.Syn and tcp.Ack"

// signalFilter also sniffs resets and ServerHellos, which tell smart mode whether a
// bypass method got through. Falls back to hopFilter if the driver rejects it.
const signalFilter = "inbound and tcp.SrcPort == 443 and ((tcp.Syn and tcp.Ack) or tcp.Rst or " +
	"(tcp.PayloadLength > 5 and tcp.Payload[0] == 22 and tcp.Payload[5] == 2))"

// hopWait bounds how long a ClientHello waits for its own SYN-ACK to be measured: the
// SYN-ACK always arrives first, but the sniffer reads it on another goroutine.
const hopWait = 20 * time.Millisecond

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

// wait polls for the hop distance to ip for up to d.
func (t *hopTable) wait(ip net.IP, d time.Duration) int {
	deadline := time.Now().Add(d)
	for {
		if h := t.get(ip); h > 0 || !time.Now().Before(deadline) {
			return h
		}
		time.Sleep(time.Millisecond)
	}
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

func (e *Engine) hopLoop(ctx context.Context, handle Handle, signals bool) {
	defer e.wg.Done()
	buf := make([]byte, 65535)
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
		raw := buf[:n]
		if !signals {
			e.hops.learnHop(raw)
			continue
		}
		flags, payload, k, ok := inboundSignal(raw)
		switch {
		case !ok:
		case flags&0x04 != 0: // RST: the connection was refused or killed by DPI
			e.smart.result(k, false)
		case flags&0x12 == 0x12: // SYN-ACK
			e.hops.learnHop(raw)
		case payload: // ServerHello: the ClientHello got through
			e.smart.result(k, true)
		}
	}
}

// decoyTTL decides whether a decoy may be sent to a server and with which TTL.
// Listed (known blocked) hosts always get a decoy; for any other host a decoy is
// only sent when the server is known to be far enough away for it to expire first.
func decoyTTL(cfg EngineConfig, listed bool, hops int) (ttl int, ok bool) {
	if hops <= 0 {
		// Unknown distance: a decoy that reaches the server breaks the real handshake.
		return 0, false
	}
	ttl = cfg.FakeTTL
	if ttl <= 0 {
		ttl = 4
	}
	if hops <= ttl {
		// Server is closer than the decoy would travel: shorten it.
		ttl = hops - 1
	}
	if ttl < 2 {
		// Would expire at the first router, before any DPI box.
		return 0, false
	}
	if listed {
		return ttl, true
	}
	if !cfg.AutoFake {
		return 0, false
	}
	// Keep one extra hop of margin for unlisted hosts.
	return ttl, hops >= ttl+2
}

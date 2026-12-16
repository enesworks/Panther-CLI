package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// tcp4 builds an IPv4/TCP packet from 10.0.0.2:50000 to 162.159.137.232:443.
func tcp4(seq uint32, flags uint8, payload []byte) []byte {
	raw := make([]byte, 40+len(payload))
	raw[0] = 0x45
	binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
	raw[8], raw[9] = 128, 6
	copy(raw[12:16], []byte{10, 0, 0, 2})
	copy(raw[16:20], []byte{162, 159, 137, 232})
	binary.BigEndian.PutUint16(raw[20:22], 50000)
	binary.BigEndian.PutUint16(raw[22:24], 443)
	binary.BigEndian.PutUint32(raw[24:28], seq)
	raw[32] = 5 << 4
	raw[33] = flags
	copy(raw[40:], payload)
	return raw
}

// reply turns a client packet into the matching server->client packet.
func reply(raw []byte, flags uint8, payload []byte) []byte {
	r := tcp4(0, flags, payload)
	copy(r[12:16], raw[16:20])
	copy(r[16:20], raw[12:16])
	copy(r[20:22], raw[22:24])
	copy(r[22:24], raw[20:22])
	return r
}

func TestSmartLadder(t *testing.T) {
	s := newSmartTracker()
	k := flowKey{sport: 1}
	now := time.Now()
	fail := func(level int) {
		s.sent(k, "gateway.discord.gg", level, now)
		s.result(k, false)
	}

	fail(0)
	if got := s.level("discord.gg"); got != 1 {
		t.Fatalf("reset must move the site to the next method, got %d", got)
	}
	fail(0) // a parallel connection opened with the old method
	if got := s.level("discord.gg"); got != 1 {
		t.Fatalf("stale result moved the site, got %d", got)
	}
	s.sent(k, "discord.gg", 1, now)
	s.result(k, true)
	fail(1)
	if got := s.level("discord.gg"); got != 1 {
		t.Fatalf("a working method must survive one failure, got %d", got)
	}
	fail(1)
	if got := s.level("discord.gg"); got != 2 {
		t.Fatalf("two failures must move on, got %d", got)
	}

	s.sent(k, "discord.gg", 2, now)
	s.expire(now.Add(smartTimeout - time.Millisecond))
	if got := s.level("discord.gg"); got != 2 {
		t.Fatal("expired too early")
	}
	s.expire(now.Add(smartTimeout))
	if got := s.level("discord.gg"); got != 3 {
		t.Fatalf("silence must count as blocked, got %d", got)
	}

	for i := 3; i < len(smartLadder); i++ {
		fail(i)
	}
	if got := s.level("discord.gg"); got != 0 {
		t.Fatalf("ladder must wrap around, got %d", got)
	}
	if s.level("google.com") != 0 {
		t.Fatal("other sites must be unaffected")
	}
}

func TestSiteOf(t *testing.T) {
	for host, want := range map[string]string{
		"cdn.discordapp.com": "discordapp.com", "discord.com.": "discord.com", "localhost": "localhost",
	} {
		if got := siteOf(host); got != want {
			t.Errorf("siteOf(%q) = %q", host, got)
		}
	}
}

func TestInboundSignalMatchesOutboundFlow(t *testing.T) {
	out := tcp4(1000, 0x18, decoyClientHello())
	p, err := ParsePacket(out)
	if err != nil {
		t.Fatal(err)
	}
	flags, payload, k, ok := inboundSignal(reply(out, 0x14, nil))
	if !ok || flags&0x04 == 0 || payload || k != keyOf(p) {
		t.Fatalf("RST not matched to its flow: ok=%v flags=%#x payload=%v", ok, flags, payload)
	}
	if _, payload, _, _ := inboundSignal(reply(out, 0x18, []byte{22, 3, 3, 0, 1, 2})); !payload {
		t.Fatal("ServerHello payload not seen")
	}
}

func TestApplyLevel(t *testing.T) {
	base := DefaultConfig()
	if cfg, tiny := applyLevel(base, 0, 10); tiny || cfg.Strategy != base.Strategy || len(cfg.FakeDomains) == 0 {
		t.Fatal("level 0 must keep the configuration")
	}
	cfg, _ := applyLevel(base, 2, 10)
	if cfg.FakeTTL != 8 || cfg.Fooling != FoolTTL || cfg.FakeDomains != nil {
		t.Fatalf("deep TTL level: %+v", cfg)
	}
	if _, ok := decoyTTL(cfg, true, 10); !ok {
		t.Fatal("deep decoy refused")
	}
	if cfg, _ := applyLevel(base, 2, 3); func() bool { _, ok := decoyTTL(cfg, true, 3); return ok }() {
		t.Fatal("deep decoy to a 3-hop server")
	}
}

func TestNoDecoyKeepsDisorder(t *testing.T) {
	raw := tcp4(1000, 0x18, decoyClientHello())
	p, _ := ParsePacket(raw)
	info := ParseClientHello(p.Payload)
	frags, err := SplitTCPPacketMulti(p, FindSplitPoints(p.Payload, info, 0))
	if err != nil || len(frags) != 3 {
		t.Fatal("split failed")
	}
	cfg := DefaultConfig()
	out, nFake := buildSendSequence(p, info, cfg, frags, 0, 0) // hop distance unknown
	if nFake != 0 || len(out) != 3 || &out[0][0] != &frags[2][0] {
		t.Fatal("without a decoy the segments must still go in reverse order")
	}
	out, nFake = buildSendSequence(p, info, applyLevelCfg(cfg, 3), frags, 0, 0)
	if nFake != 2 || len(out) != 5 {
		t.Fatal("badseq decoy does not depend on hop distance")
	}
}

func applyLevelCfg(cfg EngineConfig, level int) EngineConfig {
	c, _ := applyLevel(cfg, level, 0)
	return c
}

func TestTinySplitPoints(t *testing.T) {
	p, _ := ParsePacket(tcp4(1, 0x18, decoyClientHello()))
	info := ParseClientHello(p.Payload)
	pts := tinySplitPoints(p.Payload, info)
	if pts[0] != 1 || len(pts) < 5 { // www.google.com: 14 bytes in 3-byte pieces
		t.Fatalf("points %v", pts)
	}
	frags, err := SplitTCPPacketMulti(p, pts)
	if err != nil || len(frags) != len(pts)+1 {
		t.Fatal("tiny split failed")
	}
}

func TestRetransmissionIsCutAgain(t *testing.T) {
	hello := decoyClientHello()
	raw := tcp4(5000, 0x18, hello)
	p, _ := ParsePacket(raw)
	info := ParseClientHello(p.Payload)
	pts := FindSplitPoints(p.Payload, info, 0)

	r := newHelloReassembler()
	if q, _ := r.retransmit(raw); q != nil {
		t.Fatal("nothing remembered yet")
	}
	r.remember(p, pts)
	q, got := r.retransmit(raw)
	if q == nil || len(got) != len(pts) || got[0] != pts[0] || got[1] != pts[1] {
		t.Fatalf("full retransmission: got %v want %v", got, pts)
	}
	// Retransmission starting at the hostname: only the cut inside it remains, rebased.
	from := info.SNIOffset
	q, got = r.retransmit(tcp4(5000+uint32(from), 0x18, hello[from:]))
	if q == nil || len(got) != 1 || got[0] != pts[1]-from {
		t.Fatalf("partial retransmission: got %v", got)
	}
	// Data after the hello and a new hello on a reused port are not retransmissions.
	if q, _ := r.retransmit(tcp4(5000+uint32(len(hello)), 0x18, []byte{23, 3, 3, 0, 1, 0})); q != nil {
		t.Fatal("application data treated as retransmission")
	}
	if q, _ := r.retransmit(tcp4(4000, 0x18, hello)); q != nil {
		t.Fatal("earlier sequence treated as retransmission")
	}
}

func TestHeldSegmentDuplicateIsSwallowed(t *testing.T) {
	hello := decoyClientHello()
	half := len(hello) / 2
	first := tcp4(7000, 0x10, hello[:half])
	p, _ := ParsePacket(first)
	r := newHelloReassembler()
	var addr WinDivertAddress
	r.start(p, &addr, len(hello))

	if consumed, done := r.feed(first); !consumed || done != nil {
		t.Fatal("retransmitted held segment must be swallowed, not start over")
	}
	consumed, done := r.feed(tcp4(7000+uint32(half), 0x18, hello[half:]))
	if !consumed || done == nil || len(done.payload) != len(hello) {
		t.Fatal("hello not completed after the duplicate")
	}
}

func TestLocateSNIPartial(t *testing.T) {
	hello := decoyClientHello()
	info := ParseClientHello(hello)
	for cut := 0; cut <= len(hello); cut++ {
		off, n := locateSNIPartial(hello[:cut])
		switch {
		case cut >= info.SNIOffset+info.SNILength:
			if off != info.SNIOffset || n != info.SNILength {
				t.Fatalf("cut %d: got %d,%d", cut, off, n)
			}
		case n > 0 && (off != info.SNIOffset || off+n != cut):
			t.Fatalf("cut %d: clipped hostname wrong: %d,%d", cut, off, n)
		}
	}
	if _, n := locateSNIPartial(append([]byte{23}, hello[1:]...)); n != 0 {
		t.Fatal("non-handshake record accepted")
	}
}

func TestHedgeFallsBack(t *testing.T) {
	try := func(ctx context.Context, ep string) ([]byte, error) {
		switch ep {
		case "down":
			return nil, errors.New("refused")
		case "slow":
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []byte(ep), nil
	}
	ctx := context.Background()

	start := time.Now()
	b, err := hedge(ctx, []string{"slow", "fast"}, 50*time.Millisecond, try)
	if err != nil || string(b) != "fast" || time.Since(start) > time.Second {
		t.Fatalf("slow endpoint not hedged: %q %v", b, err)
	}
	start = time.Now()
	b, err = hedge(ctx, []string{"down", "fast"}, time.Hour, try)
	if err != nil || string(b) != "fast" || time.Since(start) > time.Second {
		t.Fatalf("failed endpoint must hand over at once: %q %v", b, err)
	}
	if _, err := hedge(ctx, []string{"down", "down"}, time.Millisecond, try); err == nil {
		t.Fatal("all endpoints down must fail")
	}
	tctx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if _, err := hedge(tctx, []string{"slow", "slow"}, time.Millisecond, try); err == nil {
		t.Fatal("timeout must fail")
	}
}

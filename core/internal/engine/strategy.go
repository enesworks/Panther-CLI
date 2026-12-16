package engine

import (
	"encoding/binary"
)

// Bypass strategies for TLS ClientHello.
const (
	StrategySplit        = "split"         // in-order TCP segmentation (legacy)
	StrategyDisorder     = "disorder"      // segments sent in reverse order
	StrategyFake         = "fake"          // decoy ClientHello, then in-order segments
	StrategyFakeDisorder = "fake_disorder" // decoy ClientHello, then reverse-order segments
)

// Fooling methods make the decoy packet visible to DPI but rejected by the server.
const (
	FoolTTL    = "ttl"    // decoy expires in transit before reaching the server
	FoolBadSum = "badsum" // decoy carries an invalid TCP checksum
	FoolBadSeq = "badseq" // decoy uses an out-of-window sequence number
)

// DefaultFakeDomains lists the blocked services that get decoy packets.
var DefaultFakeDomains = []string{
	"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
	"discord.dev", "discord.new", "discord.gift", "discordcdn.com", "discordstatus.com", "dis.gd",
	"roblox.com", "rbxcdn.com", "rbx.com", "robloxlabs.com", "roblox.cn", "rbxinfra.com",
}

// buildFakePacket returns a copy of the ClientHello packet whose SNI is masked,
// "fooled" so the real server discards it.
func buildFakePacket(p *ParsedPacket, info *TLSInfo, fooling string, ttl int) []byte {
	payloadStart := p.IPHeaderLen + p.TCPHeaderLen
	fake := make([]byte, payloadStart+len(p.Payload))
	copy(fake, p.Raw[:payloadStart])
	copy(fake[payloadStart:], p.Payload)

	// Mask the SNI with an innocuous same-length hostname so lengths stay valid.
	if info != nil && info.SNIOffset > 0 && info.SNILength > 0 {
		const decoy = "www.google.com.www.google.com.www.google.com.www.google.com."
		sni := fake[payloadStart+info.SNIOffset : payloadStart+info.SNIOffset+info.SNILength]
		for i := range sni {
			sni[i] = decoy[i%len(decoy)]
		}
		if sni[len(sni)-1] == '.' {
			sni[len(sni)-1] = 'm'
		}
	}

	tcpStart := p.IPHeaderLen
	switch fooling {
	case FoolBadSeq:
		binary.BigEndian.PutUint32(fake[tcpStart+4:tcpStart+8], p.SeqNum-10000)
		binary.BigEndian.PutUint32(fake[tcpStart+8:tcpStart+12], p.AckNum-66000)
	}

	if ttl <= 0 {
		ttl = 4
	}
	if fooling == FoolTTL {
		if p.IsIPv6 {
			fake[7] = byte(ttl)
		} else {
			fake[8] = byte(ttl)
		}
	}

	recalcChecksums(fake, p.IsIPv6, p.IPHeaderLen, p.TCPHeaderLen)

	if fooling == FoolBadSum {
		fake[tcpStart+16] ^= 0x5A
		fake[tcpStart+17] ^= 0xA5
	}
	return fake
}

// buildSendSequence returns the packets to inject, in order, for a ClientHello.
// The first nFake packets are decoys.
func buildSendSequence(p *ParsedPacket, info *TLSInfo, cfg EngineConfig, fragments [][]byte, maxSeg int, hops int) (out [][]byte, nFake int) {
	strategy := cfg.Strategy
	if strategy == "" {
		strategy = StrategySplit
	}

	ordered := fragments
	if strategy == StrategyDisorder || strategy == StrategyFakeDisorder {
		ordered = make([][]byte, len(fragments))
		for i, f := range fragments {
			ordered[len(fragments)-1-i] = f
		}
	}

	if strategy != StrategyFake && strategy != StrategyFakeDisorder {
		return ordered, 0
	}

	// A decoy must never reach (and confuse) a real server. Listed blocked hosts always
	// get one; other hosts only when their hop distance proves the decoy expires first.
	listed := len(cfg.FakeDomains) == 0 || (info != nil && info.SNI != "" && CheckIfHostMatches(info.SNI, cfg.FakeDomains))
	ttl := cfg.FakeTTL
	if cfg.Fooling == FoolTTL {
		var ok bool
		if ttl, ok = decoyTTL(cfg, listed, hops); !ok {
			return ordered, 0 // no safe decoy: keep the segment order trick
		}
	} else if !listed {
		return ordered, 0
	}

	var fake []byte
	if maxSeg > 0 && len(p.Payload) > maxSeg {
		// Reassembled ClientHello is too big for one decoy packet: use a small complete one.
		fake = buildDecoyPacket(p, cfg.Fooling, ttl)
	} else {
		fake = buildFakePacket(p, info, cfg.Fooling, ttl)
	}
	out = make([][]byte, 0, len(ordered)+2)
	out = append(out, fake, fake)
	out = append(out, ordered...)
	return out, 2
}

package engine

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"
)

// Modern clients (Chromium/Discord, Go 1.24+) send a post-quantum key share, which makes
// the ClientHello larger than one TCP segment. DPI reassembles it, so we must too:
// the first segment is held until the rest of the ClientHello arrives, then the whole
// ClientHello is re-segmented with the configured bypass strategy.

const pendingTimeout = 300 * time.Millisecond

// A ClientHello the server did not acknowledge is retransmitted by the client in one
// piece. Each sent hello is remembered so its retransmissions get the same cuts instead
// of exposing the hostname to DPI.
const recentTimeout = 10 * time.Second

const maxRecentEntries = 4096

type sentHello struct {
	start, end uint32   // stream range of the ClientHello
	cuts       []uint32 // sequence numbers where it was cut
	deadline   time.Time
}

type flowKey struct {
	src, dst [16]byte
	sport    uint16
	dport    uint16
}

type pendingHello struct {
	first    *ParsedPacket // first segment (headers are reused for every fragment)
	payload  []byte        // ClientHello bytes collected so far
	nextSeq  uint32
	need     int // full TLS record length (5 + record length)
	maxSeg   int // payload size of the first segment, used as segment size limit
	addr     WinDivertAddress
	raws     [][]byte // original packets, flushed unchanged on timeout
	deadline time.Time
	mismatch []string // diagnostics: same-flow packets that did not continue the hello
}

type helloReassembler struct {
	mu      sync.Mutex
	pending map[flowKey]*pendingHello
	recent  map[flowKey]*sentHello

	lastExpired []string // diagnostics: most recent expired entries
}

func newHelloReassembler() *helloReassembler {
	return &helloReassembler{pending: make(map[flowKey]*pendingHello), recent: make(map[flowKey]*sentHello)}
}

func keyOf(p *ParsedPacket) flowKey {
	var k flowKey
	copy(k.src[:], p.SrcIP)
	copy(k.dst[:], p.DstIP)
	k.sport, k.dport = p.SrcPort, p.DstPort
	return k
}

// tlsRecordNeed returns the full length of the TLS record starting the payload.
func tlsRecordNeed(payload []byte) int {
	if len(payload) < 5 {
		return 0
	}
	return 5 + int(binary.BigEndian.Uint16(payload[3:5]))
}

func (r *helloReassembler) start(p *ParsedPacket, addr *WinDivertAddress, need int) {
	raw := append([]byte(nil), p.Raw...)
	first, err := ParsePacket(raw)
	if err != nil {
		return
	}
	r.mu.Lock()
	r.pending[keyOf(first)] = &pendingHello{
		first:    first,
		payload:  append([]byte(nil), first.Payload...),
		nextSeq:  first.SeqNum + uint32(len(first.Payload)),
		need:     need,
		maxSeg:   len(first.Payload),
		addr:     *addr,
		raws:     [][]byte{raw},
		deadline: time.Now().Add(pendingTimeout),
	}
	r.mu.Unlock()
}

// feed offers a packet to a pending ClientHello. It reports whether the packet was
// consumed, and returns the completed entry once the whole ClientHello is collected.
func (r *helloReassembler) feed(raw []byte) (consumed bool, done *pendingHello) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.pending) == 0 {
		return false, nil
	}
	p, err := ParsePacket(raw)
	if err != nil {
		return false, nil
	}
	k := keyOf(p)
	ph, ok := r.pending[k]
	if !ok {
		return false, nil
	}
	if p.SeqNum != ph.nextSeq {
		// Retransmission of a segment that is still held: the original goes out later.
		if rel := p.SeqNum - ph.first.SeqNum; int32(rel) >= 0 && rel+uint32(len(p.Payload)) <= ph.nextSeq-ph.first.SeqNum {
			return true, nil
		}
		// Data past the ClientHello means the held segment was only a retransmission
		// of a hello that already went out: release it on the next flush tick.
		if rel := int32(p.SeqNum - ph.first.SeqNum); rel >= int32(ph.need) {
			ph.deadline = time.Time{}
		}
		if len(ph.mismatch) < 4 {
			ph.mismatch = append(ph.mismatch, fmt.Sprintf("rel=%d len=%d fl=%#x", int64(int32(p.SeqNum-ph.first.SeqNum)), len(p.Payload), p.Flags))
		}
		return false, nil
	}
	ph.payload = append(ph.payload, p.Payload...)
	ph.nextSeq += uint32(len(p.Payload))
	ph.raws = append(ph.raws, append([]byte(nil), raw...))
	if len(ph.payload) < ph.need {
		return true, nil
	}
	delete(r.pending, k)
	return true, ph
}

// expired removes and returns entries whose continuation never arrived.
func (r *helloReassembler) expired(now time.Time) []*pendingHello {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*pendingHello
	for k, h := range r.recent {
		if now.After(h.deadline) {
			delete(r.recent, k)
		}
	}
	for k, ph := range r.pending {
		if now.After(ph.deadline) {
			// Never infer a hostname from an incomplete record.
			d := fmt.Sprintf("%s:%d got=%d need=%d segs=%d first=%d", ipString(k.dst), k.dport, len(ph.payload), ph.need, len(ph.raws), ph.maxSeg) + fmt.Sprintf(" mism=%v", ph.mismatch)
			r.lastExpired = append(r.lastExpired, d)
			if len(r.lastExpired) > 10 {
				r.lastExpired = r.lastExpired[1:]
			}
			out = append(out, ph)
			delete(r.pending, k)
		}
	}
	return out
}

// combined builds a single (oversized) packet view holding the full ClientHello.
func (ph *pendingHello) combined() *ParsedPacket {
	hdr := ph.first.IPHeaderLen + ph.first.TCPHeaderLen
	raw := make([]byte, hdr+len(ph.payload))
	copy(raw, ph.first.Raw[:hdr])
	copy(raw[hdr:], ph.payload)
	c := *ph.first
	c.Raw = raw
	c.Payload = raw[hdr:]
	c.TotalLen = len(raw)
	return &c
}

// limitSegments adds split points so no fragment exceeds maxSeg bytes.
func limitSegments(points []int, total, maxSeg int) []int {
	if maxSeg <= 0 {
		return points
	}
	var out []int
	last := 0
	add := func(to int) {
		for to-last > maxSeg {
			last += maxSeg
			out = append(out, last)
		}
		if to > last && to < total {
			out = append(out, to)
			last = to
		}
	}
	for _, p := range points {
		add(p)
	}
	add(total)
	return out
}

// decoyClientHello returns a complete, small TLS 1.3 ClientHello for www.google.com.
func decoyClientHello() []byte {
	sni := []byte("www.google.com")
	var ext []byte
	putExt := func(typ uint16, body []byte) {
		ext = binary.BigEndian.AppendUint16(ext, typ)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(body)))
		ext = append(ext, body...)
	}
	// server_name
	var sn []byte
	sn = binary.BigEndian.AppendUint16(sn, uint16(len(sni)+3))
	sn = append(sn, 0)
	sn = binary.BigEndian.AppendUint16(sn, uint16(len(sni)))
	sn = append(sn, sni...)
	putExt(0x0000, sn)
	putExt(0x000a, []byte{0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18})                           // supported_groups
	putExt(0x000d, []byte{0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03})               // signature_algorithms
	putExt(0x0010, []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}) // ALPN
	putExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})                                             // supported_versions
	ks := make([]byte, 32)
	_, _ = rand.Read(ks)
	putExt(0x0033, append([]byte{0x00, 0x24, 0x00, 0x1d, 0x00, 0x20}, ks...)) // key_share x25519

	var body []byte
	body = append(body, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body = append(body, 32)
	body = append(body, sid...)
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f) // cipher suites
	body = append(body, 0x01, 0x00)                                     // compression: null
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// buildDecoyPacket wraps a decoy ClientHello in the first segment's headers, fooled.
func buildDecoyPacket(p *ParsedPacket, fooling string, ttl int) []byte {
	payload := decoyClientHello()
	hdr := p.IPHeaderLen + p.TCPHeaderLen
	raw := make([]byte, hdr+len(payload))
	copy(raw, p.Raw[:hdr])
	copy(raw[hdr:], payload)
	updatePacketLengths(raw, p.IsIPv6, p.IPHeaderLen, p.TCPHeaderLen, len(payload))
	dp, err := ParsePacket(raw)
	if err != nil {
		return raw
	}
	return buildFakePacket(dp, nil, fooling, ttl)
}

func (r *helloReassembler) expiredLog() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lastExpired...)
}

func ipString(b [16]byte) string {
	allZero := true
	for _, x := range b[4:] {
		if x != 0 {
			allZero = false
		}
	}
	if allZero {
		return net.IP(b[:4]).String()
	}
	return net.IP(b[:]).String()
}

// remember records how a ClientHello was cut, for its retransmissions.
func (r *helloReassembler) remember(p *ParsedPacket, points []int) {
	h := &sentHello{start: p.SeqNum, end: p.SeqNum + uint32(len(p.Payload)), deadline: time.Now().Add(recentTimeout)}
	for _, pt := range points {
		h.cuts = append(h.cuts, p.SeqNum+uint32(pt))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.recent) >= maxRecentEntries {
		r.recent = make(map[flowKey]*sentHello)
	}
	r.recent[keyOf(p)] = h
}

// retransmit returns the packet and its cut points if raw resends part of a remembered
// ClientHello. The cut list is empty when no cut falls inside this segment.
func (r *helloReassembler) retransmit(raw []byte) (*ParsedPacket, []int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.recent) == 0 {
		return nil, nil
	}
	p, err := ParsePacket(raw)
	if err != nil {
		return nil, nil
	}
	h := r.recent[keyOf(p)]
	if h == nil || p.SeqNum-h.start >= h.end-h.start {
		return nil, nil
	}
	var pts []int
	for _, c := range h.cuts {
		if rel := int(int32(c - p.SeqNum)); rel > 0 && rel < len(p.Payload) {
			pts = append(pts, rel)
		}
	}
	return p, pts
}

// locateSNIPartial finds the hostname in the first segment of a ClientHello whose rest
// never arrived. It tolerates truncation and returns a length clipped to the segment.
func locateSNIPartial(b []byte) (off, n int) {
	o := 5 + 4 + 2 + 32 // record header, handshake header, version, random
	if len(b) < o+1 || b[0] != tlsContentTypeHandshake || b[5] != tlsHandshakeClientHello {
		return 0, 0
	}
	o += 1 + int(b[o]) // session id
	if len(b) < o+2 {
		return 0, 0
	}
	o += 2 + int(binary.BigEndian.Uint16(b[o:])) // cipher suites
	if len(b) < o+1 {
		return 0, 0
	}
	o += 1 + int(b[o]) + 2 // compression methods, extensions length
	for o+4 <= len(b) {
		typ := binary.BigEndian.Uint16(b[o:])
		l := int(binary.BigEndian.Uint16(b[o+2:]))
		o += 4
		if typ == tlsExtServerName {
			if o+5 > len(b) {
				return 0, 0
			}
			off, n = o+5, int(binary.BigEndian.Uint16(b[o+3:]))
			if off+n > len(b) {
				n = len(b) - off
			}
			return off, n
		}
		o += l
	}
	return 0, 0
}

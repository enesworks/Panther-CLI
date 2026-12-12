package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// ISP resolvers answer blocked domains with a block-page address, and plain DNS to
// public resolvers can be intercepted. Every outgoing DNS query is therefore answered
// over DNS-over-HTTPS instead; if DoH fails the original query is released unchanged.

const dnsFilter = "outbound and !loopback and udp.DstPort == 53"

// IP-literal endpoints: resolving the resolver must not loop through this proxy.
var dohEndpoints = []string{"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"}

var dohClient = &http.Client{
	Timeout: 4 * time.Second,
	Transport: &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	},
}

// dohExchange sends a wire-format DNS query (RFC 8484) and returns the wire-format answer.
func dohExchange(ctx context.Context, query []byte) ([]byte, error) {
	var lastErr error
	for _, ep := range dohEndpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(query))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := dohClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || len(body) < 12 {
			lastErr = err
			if lastErr == nil {
				lastErr = io.ErrUnexpectedEOF
			}
			continue
		}
		return body, nil
	}
	return nil, lastErr
}

// udpPayload returns the IP header length and UDP payload of a UDP packet.
func udpPayload(raw []byte) (ipHdr int, payload []byte, ok bool) {
	if len(raw) < 28 {
		return 0, nil, false
	}
	switch raw[0] >> 4 {
	case 4:
		ipHdr = int(raw[0]&0x0F) * 4
		if raw[9] != 17 {
			return 0, nil, false
		}
	case 6:
		ipHdr = 40
		if len(raw) < 48 || raw[6] != 17 {
			return 0, nil, false
		}
	default:
		return 0, nil, false
	}
	if len(raw) < ipHdr+8 {
		return 0, nil, false
	}
	udpLen := int(binary.BigEndian.Uint16(raw[ipHdr+4 : ipHdr+6]))
	if udpLen < 8 || ipHdr+udpLen > len(raw) {
		return 0, nil, false
	}
	return ipHdr, raw[ipHdr+8 : ipHdr+udpLen], true
}

// buildDNSReply turns an outgoing query packet into the matching incoming reply packet.
func buildDNSReply(query []byte, ipHdr int, answer []byte) []byte {
	out := make([]byte, ipHdr+8+len(answer))
	copy(out, query[:ipHdr+8])
	copy(out[ipHdr+8:], answer)
	if out[0]>>4 == 4 {
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[8] = 64
		copy(out[12:16], query[16:20])
		copy(out[16:20], query[12:16])
	} else {
		binary.BigEndian.PutUint16(out[4:6], uint16(8+len(answer)))
		out[7] = 64
		copy(out[8:24], query[24:40])
		copy(out[24:40], query[8:24])
	}
	copy(out[ipHdr:ipHdr+2], query[ipHdr+2:ipHdr+4])
	copy(out[ipHdr+2:ipHdr+4], query[ipHdr:ipHdr+2])
	binary.BigEndian.PutUint16(out[ipHdr+4:ipHdr+6], uint16(8+len(answer)))
	fillUDPChecksums(out, ipHdr)
	return out
}

func fillUDPChecksums(p []byte, ipHdr int) {
	isV6 := p[0]>>4 == 6
	if !isV6 {
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:12], computeChecksum(p[:ipHdr]))
	}
	p[ipHdr+6], p[ipHdr+7] = 0, 0
	udp := p[ipHdr:]
	var pseudo []byte
	if isV6 {
		pseudo = make([]byte, 40, 40+len(udp))
		copy(pseudo[0:16], p[8:24])
		copy(pseudo[16:32], p[24:40])
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(udp)))
		pseudo[39] = 17
	} else {
		pseudo = make([]byte, 12, 12+len(udp))
		copy(pseudo[0:4], p[12:16])
		copy(pseudo[4:8], p[16:20])
		pseudo[9] = 17
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udp)))
	}
	pseudo = append(pseudo, udp...)
	sum := computeChecksum(pseudo)
	if sum == 0 {
		sum = 0xFFFF
	}
	binary.BigEndian.PutUint16(p[ipHdr+6:ipHdr+8], sum)
}

func (e *Engine) dnsLoop(ctx context.Context, handle Handle) {
	defer e.wg.Done()
	sem := make(chan struct{}, 64)
	buf := make([]byte, 65535)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		var addr WinDivertAddress
		n, err := DivertRecv(handle, buf, &addr)
		if err != nil {
			if !e.IsRunning() {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		ipHdr, query, ok := udpPayload(pkt)
		if !ok || len(query) < 12 {
			DivertSend(handle, pkt, &addr)
			continue
		}
		select {
		case sem <- struct{}{}:
		default: // too many in flight: let this one go the normal way
			DivertSend(handle, pkt, &addr)
			continue
		}
		go func(addr WinDivertAddress) {
			defer func() { <-sem }()
			qctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			answer, err := dohExchange(qctx, query)
			cancel()
			if err != nil || len(answer) < 2 || !bytes.Equal(answer[:2], query[:2]) {
				atomic.AddUint64(&e.dnsFailed, 1)
				DivertSend(handle, pkt, &addr)
				return
			}
			reply := buildDNSReply(pkt, ipHdr, answer)
			in := addr
			in.SetOutbound(false)
			in.Flags |= 0x20 | 0x40 | 0x80 // checksums are valid
			if _, err := DivertSend(handle, reply, &in); err != nil {
				atomic.AddUint64(&e.dnsFailed, 1)
				DivertSend(handle, pkt, &addr)
				return
			}
			atomic.AddUint64(&e.dnsProxied, 1)
		}(addr)
	}
}

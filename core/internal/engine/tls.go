package engine

import (
	"encoding/binary"
	"net"
	"strings"
)

const (
	maxTLSPlaintext         = 1 << 14
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
)

// TLSInfo contains parsed information from a TLS ClientHello packet.
type TLSInfo struct {
	IsClientHello bool
	SNI           string
	SNIOffset     int // Offset of SNI within the TCP payload
	SNILength     int
}

// vector reads a length-prefixed field without crossing the enclosing boundary.
type tlsCursor []byte

func (c *tlsCursor) vector(width int) (tlsCursor, bool) {
	if len(*c) < width {
		return nil, false
	}
	n := 0
	for _, b := range (*c)[:width] {
		n = n<<8 | int(b)
	}
	if n > len(*c)-width {
		return nil, false
	}
	data := (*c)[width : width+n]
	*c = (*c)[width+n:]
	return data, true
}

// ParseClientHello only accepts a complete hello within the first TLS record.
func ParseClientHello(payload []byte) *TLSInfo {
	if len(payload) < 9 || payload[0] != tlsContentTypeHandshake || payload[1] != 3 || payload[2] > 3 {
		return nil
	}
	wire := tlsCursor(payload[3:])
	record, ok := wire.vector(2)
	if !ok || len(record) > maxTLSPlaintext || len(record) < 4 || record[0] != tlsHandshakeClientHello {
		return nil
	}
	record = record[1:]
	body, ok := record.vector(3)
	if !ok || len(body) < 34 || body[0] != 3 || body[1] > 3 {
		return nil
	}
	end := 9 + len(body)
	body = body[34:]
	if id, ok := body.vector(1); !ok || len(id) > 32 {
		return nil
	}
	if suites, ok := body.vector(2); !ok || len(suites) == 0 || len(suites)%2 != 0 {
		return nil
	}
	if methods, ok := body.vector(1); !ok || len(methods) == 0 {
		return nil
	}
	info := &TLSInfo{IsClientHello: true}
	if len(body) == 0 {
		return info
	}
	extensions, ok := body.vector(2)
	if !ok || len(body) != 0 {
		return nil
	}
	seen := make(map[uint16]bool)
	for len(extensions) > 0 {
		if len(extensions) < 4 {
			return nil
		}
		typ := binary.BigEndian.Uint16(extensions)
		if seen[typ] {
			return nil
		}
		seen[typ] = true
		extensions = extensions[2:]
		ext, ok := extensions.vector(2)
		if !ok {
			return nil
		}
		if typ != tlsExtServerName {
			continue
		}
		names, ok := ext.vector(2)
		if !ok || len(ext) != 0 || len(names) < 3 || names[0] != 0 {
			return nil
		}
		names = names[1:]
		name, ok := names.vector(2)
		if !ok || len(names) != 0 || !validHostname(string(name)) {
			return nil
		}
		info.SNI = strings.ToLower(string(name))
		info.SNILength = len(name)
		info.SNIOffset = end - len(extensions) - len(name)
	}
	return info
}

func validHostname(name string) bool {
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// FindSplitPoints calculates the optimal fragmentation split points for the TCP payload.
// Uses an Adaptive Global Multi-Split Strategy:
// 1. First split at 2 bytes: Hides the 0x16 0x03 signature from stateful TSPU/Sandvine DPI.
// 2. Second split in the middle of SNI: Breaks the host string.
func FindSplitPoints(payload []byte, info *TLSInfo, splitPos int) []int {
	if len(payload) <= 4 {
		return nil
	}

	// If explicit split position was set
	if splitPos > 0 && splitPos < len(payload) {
		return []int{splitPos}
	}

	var points []int

	// 1st split: 2 bytes (Zapret split2 technique - defeats Russia TSPU & Superonline)
	if len(payload) > 4 {
		points = append(points, 2)
	}

	// 2nd split: Middle of SNI
	if info != nil && info.SNIOffset > 0 && info.SNILength > 1 {
		sniSplit := info.SNIOffset + (info.SNILength / 2)
		if sniSplit > 4 && sniSplit < len(payload) {
			points = append(points, sniSplit)
		}
	} else if len(payload) > 30 {
		points = append(points, 30)
	}

	return points
}

// CheckIfHostMatches checks if a domain matches against bypass or block lists
func CheckIfHostMatches(host string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, p := range patterns {
		p = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(p)), ".")
		if p == "" {
			continue
		}
		if p == "*" || p == host || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

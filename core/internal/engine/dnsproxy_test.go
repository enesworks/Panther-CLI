package engine

import (
	"encoding/binary"
	"testing"
)

func TestBuildDNSReplyIPv4(t *testing.T) {
	query := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0}
	pkt := make([]byte, 28+len(query))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8], pkt[9] = 128, 17
	copy(pkt[12:16], []byte{192, 168, 0, 3})
	copy(pkt[16:20], []byte{10, 255, 255, 1})
	binary.BigEndian.PutUint16(pkt[20:22], 55555)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(query)))
	copy(pkt[28:], query)

	ipHdr, q, ok := udpPayload(pkt)
	if !ok || ipHdr != 20 || len(q) != len(query) {
		t.Fatalf("udpPayload failed: %v %d %d", ok, ipHdr, len(q))
	}
	answer := append([]byte{0xab, 0xcd, 0x81, 0x80}, make([]byte, 30)...)
	r := buildDNSReply(pkt, ipHdr, answer)

	if string(r[12:16]) != string(pkt[16:20]) || string(r[16:20]) != string(pkt[12:16]) {
		t.Fatal("IPs not swapped")
	}
	if binary.BigEndian.Uint16(r[20:22]) != 53 || binary.BigEndian.Uint16(r[22:24]) != 55555 {
		t.Fatal("ports not swapped")
	}
	if computeChecksum(r[:20]) != 0 {
		t.Fatal("bad IPv4 header checksum")
	}
	pseudo := append([]byte{}, r[12:20]...)
	pseudo = append(pseudo, 0, 17, 0, 0)
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(r)-20))
	pseudo = append(pseudo, r[20:]...)
	if computeChecksum(pseudo) != 0 {
		t.Fatal("bad UDP checksum")
	}
	if string(r[28:]) != string(answer) {
		t.Fatal("answer not copied")
	}
}

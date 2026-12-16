package engine

import (
	"encoding/binary"
	"strings"
	"sync"
	"time"
)

// Smart mode: DPI boxes differ per ISP and change over time, so no single bypass method
// works everywhere. Every ClientHello is watched: a ServerHello means the method worked,
// a reset or silence means it did not, and the next connection to that site uses the
// next method. The method that works is kept for the site.

// smartTimeout is how long a ClientHello may go unanswered before it counts as blocked.
const smartTimeout = 3 * time.Second

const maxSmartEntries = 4096

type smartLevel struct {
	strategy string // "" keeps the configured strategy
	fooling  string // "" keeps the configured fooling
	deepTTL  bool   // decoy travels as far as safely possible (hops-2)
	tiny     bool   // cut the hostname into small segments
}

var smartLadder = []smartLevel{
	{}, // the configured method
	{strategy: StrategyDisorder},
	{strategy: StrategyFakeDisorder, fooling: FoolTTL, deepTTL: true},
	{strategy: StrategyFakeDisorder, fooling: FoolBadSeq},
	{strategy: StrategyFakeDisorder, fooling: FoolBadSeq, tiny: true},
	{strategy: StrategyDisorder, tiny: true},
}

type smartFlow struct {
	site  string
	level int
	sent  time.Time
}

type smartSite struct {
	level int
	works bool // level has succeeded at least once
	fails int  // consecutive failures at level
}

type smartTracker struct {
	mu    sync.Mutex
	flows map[flowKey]*smartFlow // keyed by the client->server direction
	sites map[string]*smartSite
}

func newSmartTracker() *smartTracker {
	return &smartTracker{flows: make(map[flowKey]*smartFlow), sites: make(map[string]*smartSite)}
}

// siteOf groups hosts by their last two labels so cdn.discordapp.com and discordapp.com
// learn together. shortcut: wrong for multi-label suffixes like .com.tr, which only
// makes those sites learn per subdomain; upgrade to a public suffix list if that matters.
func siteOf(host string) string {
	host = strings.TrimSuffix(host, ".")
	i := strings.LastIndexByte(host, '.')
	if i <= 0 {
		return host
	}
	if j := strings.LastIndexByte(host[:i], '.'); j >= 0 {
		return host[j+1:]
	}
	return host
}

// level returns the ladder step to use for a new connection to host.
func (s *smartTracker) level(host string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.sites[siteOf(host)]; st != nil {
		return st.level
	}
	return 0
}

// sent records a ClientHello that went out with the given level.
func (s *smartTracker) sent(k flowKey, host string, level int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.flows) >= maxSmartEntries {
		s.flows = make(map[flowKey]*smartFlow)
	}
	s.flows[k] = &smartFlow{site: siteOf(host), level: level, sent: now}
}

// result reports the server's answer (ok) or a reset (!ok) for a tracked flow.
func (s *smartTracker) result(k flowKey, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.flows[k]
	if f == nil {
		return
	}
	delete(s.flows, k)
	s.record(f, ok)
}

// expire counts flows that got no answer within smartTimeout as blocked.
func (s *smartTracker) expire(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, f := range s.flows {
		if now.Sub(f.sent) >= smartTimeout {
			delete(s.flows, k)
			s.record(f, false)
		}
	}
}

func (s *smartTracker) record(f *smartFlow, ok bool) {
	st := s.sites[f.site]
	if st == nil {
		if len(s.sites) >= maxSmartEntries {
			s.sites = make(map[string]*smartSite)
		}
		st = &smartSite{}
		s.sites[f.site] = st
	}
	// Parallel connections opened with an older method must not move the site twice.
	if f.level != st.level {
		return
	}
	if ok {
		st.works, st.fails = true, 0
		return
	}
	st.fails++
	// A method that has worked before gets a second chance: one failure can be packet loss.
	if st.works && st.fails < 2 {
		return
	}
	st.level = (st.level + 1) % len(smartLadder)
	st.works, st.fails = false, 0
}

// applyLevel returns the configuration for a ladder step.
func applyLevel(cfg EngineConfig, level int, hops int) (EngineConfig, bool) {
	if level <= 0 || level >= len(smartLadder) {
		return cfg, false
	}
	l := smartLadder[level]
	cfg.Strategy = l.strategy
	if l.fooling != "" {
		cfg.Fooling = l.fooling
	}
	// The site has proven to be blocked, so it gets decoys like the listed services.
	cfg.FakeDomains = nil
	if l.deepTTL {
		cfg.FakeTTL = hops - 2 // hops unknown or too close: decoyTTL refuses the decoy
	}
	return cfg, l.tiny
}

// tinySplitPoints cuts the record header and then the hostname every 3 bytes.
func tinySplitPoints(payload []byte, info *TLSInfo) []int {
	if info == nil || info.SNIOffset <= 1 || info.SNILength < 2 {
		return FindSplitPoints(payload, info, 0)
	}
	points := []int{1}
	for p := info.SNIOffset; p < info.SNIOffset+info.SNILength && p < len(payload); p += 3 {
		if p > points[len(points)-1] {
			points = append(points, p)
		}
	}
	return points
}

// inboundSignal reads an inbound packet from a server and returns its TCP flags, whether
// it carries payload, and the flow key in the client->server direction.
func inboundSignal(raw []byte) (flags uint8, payload bool, k flowKey, ok bool) {
	if len(raw) < 20 {
		return 0, false, k, false
	}
	var ipHdr, total int
	switch raw[0] >> 4 {
	case 4:
		ipHdr = int(raw[0]&0x0F) * 4
		if raw[9] != 6 || ipHdr < 20 {
			return 0, false, k, false
		}
		total = int(binary.BigEndian.Uint16(raw[2:4]))
		copy(k.dst[:], raw[12:16])
		copy(k.src[:], raw[16:20])
	case 6:
		ipHdr = 40
		if len(raw) < 40 || raw[6] != 6 {
			return 0, false, k, false
		}
		total = 40 + int(binary.BigEndian.Uint16(raw[4:6]))
		copy(k.dst[:], raw[8:24])
		copy(k.src[:], raw[24:40])
	default:
		return 0, false, k, false
	}
	if total > len(raw) {
		total = len(raw)
	}
	if total < ipHdr+20 {
		return 0, false, k, false
	}
	t := raw[ipHdr:]
	k.dport = binary.BigEndian.Uint16(t[0:2])
	k.sport = binary.BigEndian.Uint16(t[2:4])
	tcpHdr := int(t[12]>>4) * 4
	return t[13], total > ipHdr+tcpHdr, k, true
}

package engine

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// EngineConfig holds configuration options for the DPI bypass engine.
type EngineConfig struct {
	Filter            string   `json:"filter"`
	SplitPosition     int      `json:"split_position"` // 0 = auto adaptive multi-split
	IncludeDomains    []string `json:"include_domains"` // Empty = all
	ExcludeDomains    []string `json:"exclude_domains"`
	AutoFragmentHTTPS bool     `json:"auto_fragment_https"`
	Strategy          string   `json:"strategy"` // split, disorder, fake, fake_disorder
	Fooling           string   `json:"fooling"`  // ttl, badsum, badseq (for fake strategies)
	FakeTTL           int      `json:"fake_ttl"`
	FakeDomains       []string `json:"fake_domains"` // hosts that get decoys; empty = all
	BlockQUIC         bool     `json:"block_quic"`   // drop HTTP/3 so browsers fall back to TCP
	AutoFake          bool     `json:"auto_fake"`    // decoys for unlisted hosts when hop distance is safe
	DNSProtect        bool     `json:"dns_protect"`  // answer all DNS queries over DNS-over-HTTPS
}

func DefaultConfig() EngineConfig {
	return EngineConfig{
		Filter:            "outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 0) or (tcp.DstPort == 80 and tcp.PayloadLength > 0) or (udp.DstPort == 443))",
		SplitPosition:     0, // Auto adaptive multi-split
		AutoFragmentHTTPS: true,
		Strategy:          StrategyFakeDisorder,
		Fooling:           FoolTTL,
		FakeTTL:           4,
		FakeDomains:       DefaultFakeDomains,
		BlockQUIC:         true,
		AutoFake:          true,
		DNSProtect:        true,
	}
}

// EngineStats records real-time metrics of the engine.
type EngineStats struct {
	IsRunning          bool      `json:"is_running"`
	KernelDriverActive bool      `json:"kernel_driver_active"`
	PacketsProcessed   uint64    `json:"packets_processed"`
	PacketsFragmented  uint64    `json:"packets_fragmented"`
	PacketsBypassed    uint64    `json:"packets_bypassed"`
	ErrorCount         uint64    `json:"error_count"`
	QUICDropped        uint64    `json:"quic_dropped"`
	HellosHeld         uint64    `json:"hellos_held"`
	HellosExpired      uint64    `json:"hellos_expired"`
	LastExpired        []string  `json:"last_expired,omitempty"`
	DNSProxied         uint64    `json:"dns_proxied"`
	DNSFailed          uint64    `json:"dns_failed"`
	StartTime          time.Time `json:"start_time,omitempty"`
	LastSNI            string    `json:"last_sni,omitempty"`
	StatusMessage      string    `json:"status_message,omitempty"`
}

// Engine manages the WinDivert lifecycle and packet processing loop.
type Engine struct {
	mu                 sync.RWMutex
	handle             Handle
	config             EngineConfig
	running            bool
	kernelDriverActive bool
	statusMessage      string
	cancel             context.CancelFunc
	wg                 sync.WaitGroup
	startTime          time.Time

	packetsProcessed  uint64
	packetsFragmented uint64
	packetsBypassed   uint64
	errorCount        uint64
	quicDropped       uint64
	hellosHeld        uint64
	hellosExpired     uint64
	dnsProxied        uint64
	dnsFailed         uint64

	lastSNIMu sync.RWMutex
	lastSNI   string

	rsm  *helloReassembler
	hops *hopTable

	hopHandle Handle
	dnsHandle Handle
}

func NewEngine(cfg EngineConfig) *Engine {
	return &Engine{
		config: cfg,
		rsm:    newHelloReassembler(),
		hops:   newHopTable(),
	}
}

func (e *Engine) IsRunning() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.running
}

func (e *Engine) GetConfig() EngineConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.config
}

func (e *Engine) SetConfig(cfg EngineConfig) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.config = cfg
}

func (e *Engine) GetStats() EngineStats {
	e.mu.RLock()
	running := e.running
	kActive := e.kernelDriverActive
	msg := e.statusMessage
	st := e.startTime
	e.mu.RUnlock()

	e.lastSNIMu.RLock()
	sni := e.lastSNI
	e.lastSNIMu.RUnlock()

	return EngineStats{
		IsRunning:          running,
		KernelDriverActive: kActive,
		PacketsProcessed:   atomic.LoadUint64(&e.packetsProcessed),
		PacketsFragmented:  atomic.LoadUint64(&e.packetsFragmented),
		PacketsBypassed:    atomic.LoadUint64(&e.packetsBypassed),
		ErrorCount:         atomic.LoadUint64(&e.errorCount),
		QUICDropped:        atomic.LoadUint64(&e.quicDropped),
		HellosHeld:         atomic.LoadUint64(&e.hellosHeld),
		HellosExpired:      atomic.LoadUint64(&e.hellosExpired),
		LastExpired:        e.rsm.expiredLog(),
		DNSProxied:         atomic.LoadUint64(&e.dnsProxied),
		DNSFailed:          atomic.LoadUint64(&e.dnsFailed),
		StartTime:          st,
		LastSNI:            sni,
		StatusMessage:      msg,
	}
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.running {
		return nil
	}

	filter := e.config.Filter
	if filter == "" {
		filter = "outbound and ((tcp.DstPort == 443 and tcp.PayloadLength > 0) or (tcp.DstPort == 80 and tcp.PayloadLength > 0) or (udp.DstPort == 443))"
	}

	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.running = true
	e.startTime = time.Now()

	handle, err := DivertOpen(filter, WINDIVERT_LAYER_NETWORK, 0, 0)
	if err != nil {
		log.Printf("[Engine] WinDivert driver could not be opened: %v", err)
		log.Println("[Engine] Continuing in User-Mode DoH Protected Mode. (Run as Administrator for Kernel TCP Fragmentation)")
		e.handle = InvalidHandle
		e.kernelDriverActive = false
		e.statusMessage = "DoH Korumasi Aktif (Kernel icin Yonetici Olarak Baslatin)"
		return nil
	}

	e.handle = handle
	e.kernelDriverActive = true
	e.statusMessage = "Global Adaptive Stealth Aktif"

	// A single worker keeps packets of one flow in order, which ClientHello
	// reassembly relies on (a split ClientHello's segments arrive back to back).
	numWorkers := 1

	log.Printf("[Engine] WinDivert Global Engine started with %d workers (filter: %s)", numWorkers, filter)

	for i := 0; i < numWorkers; i++ {
		e.wg.Add(1)
		go e.workerLoop(ctx, handle, i)
	}
	e.wg.Add(1)
	go e.flushLoop(ctx, handle)

	e.hopHandle = InvalidHandle
	if hh, err := DivertOpen(hopFilter, WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF); err == nil {
		e.hopHandle = hh
		e.wg.Add(1)
		go e.hopLoop(ctx, hh)
	} else {
		log.Printf("[Engine] Hop sniffer unavailable: %v", err)
	}

	e.dnsHandle = InvalidHandle
	if e.config.DNSProtect {
		if dh, err := DivertOpen(dnsFilter, WINDIVERT_LAYER_NETWORK, 0, 0); err == nil {
			e.dnsHandle = dh
			e.wg.Add(1)
			go e.dnsLoop(ctx, dh)
		} else {
			log.Printf("[Engine] DNS protection unavailable: %v", err)
		}
	}

	return nil
}

func (e *Engine) Stop() error {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return nil
	}

	e.running = false
	e.kernelDriverActive = false
	e.statusMessage = "Durduruldu"

	if e.cancel != nil {
		e.cancel()
	}
	handle := e.handle
	e.handle = InvalidHandle
	hopHandle := e.hopHandle
	e.hopHandle = InvalidHandle
	dnsHandle := e.dnsHandle
	e.dnsHandle = InvalidHandle
	e.mu.Unlock()

	if handle != InvalidHandle {
		DivertClose(handle)
	}
	if hopHandle != InvalidHandle {
		DivertClose(hopHandle)
	}
	if dnsHandle != InvalidHandle {
		DivertClose(dnsHandle)
	}

	e.wg.Wait()
	log.Println("[Engine] Stopped WinDivert engine")
	return nil
}

func (e *Engine) workerLoop(ctx context.Context, handle Handle, workerID int) {
	defer e.wg.Done()

	buffer := make([]byte, 65535)
	var addr WinDivertAddress

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, err := DivertRecv(handle, buffer, &addr)
		if err != nil {
			if !e.IsRunning() {
				return
			}
			atomic.AddUint64(&e.errorCount, 1)
			continue
		}

		atomic.AddUint64(&e.packetsProcessed, 1)
		packetRaw := buffer[:n]

		// 1. QUIC (HTTP/3 UDP 443) DROP:
		// Forces browsers to immediately connect over TCP 443 without 5-second timeout stalls
		if isOutboundQUIC(packetRaw) {
			e.mu.RLock()
			block := e.config.BlockQUIC
			e.mu.RUnlock()
			if block {
				atomic.AddUint64(&e.quicDropped, 1)
				continue // Drop QUIC packet!
			}
			DivertSend(handle, packetRaw, &addr)
			atomic.AddUint64(&e.packetsBypassed, 1)
			continue
		}

		// 2. HTTP Port 80 Obfuscation:
		if isHTTPPort80(packetRaw) {
			modified := obfuscateHTTPHost(packetRaw)
			DivertSend(handle, modified, &addr)
			atomic.AddUint64(&e.packetsFragmented, 1)
			continue
		}

		// 3. Continuation of a ClientHello that spans several TCP segments.
		if consumed, done := e.rsm.feed(packetRaw); consumed {
			if done != nil {
				e.sendHello(handle, done.combined(), &done.addr, done.maxSeg, done.raws)
			}
			continue
		}

		// 4. ULTRA-FAST PATH FOR HTTPS DATA:
		// If not TLS ClientHello, re-inject immediately with zero memory allocation!
		isClientHello, _ := isLikelyTLSClientHello(packetRaw)
		if !isClientHello {
			DivertSend(handle, packetRaw, &addr)
			atomic.AddUint64(&e.packetsBypassed, 1)
			continue
		}

		// 5. GLOBAL ADAPTIVE CLIENTHELLO FRAGMENTATION:
		e.processClientHello(handle, packetRaw, &addr)
	}
}

func (e *Engine) processClientHello(handle Handle, raw []byte, addr *WinDivertAddress) {
	parsed, err := ParsePacket(raw)
	if err != nil || len(parsed.Payload) == 0 {
		DivertSend(handle, raw, addr)
		atomic.AddUint64(&e.packetsBypassed, 1)
		return
	}

	// ClientHello larger than this segment: hold it until the rest arrives.
	if need := tlsRecordNeed(parsed.Payload); len(parsed.Payload) >= 6 && need <= 5+maxTLSPlaintext && need > len(parsed.Payload) && parsed.Payload[5] == tlsHandshakeClientHello {
		e.rsm.start(parsed, addr, need)
		atomic.AddUint64(&e.hellosHeld, 1)
		return
	}

	e.sendHello(handle, parsed, addr, 0, [][]byte{raw})
}

// flushLoop releases held ClientHello segments whose continuation never arrived.
func (e *Engine) flushLoop(ctx context.Context, handle Handle) {
	defer e.wg.Done()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			for _, ph := range e.rsm.expired(now) {
				for _, r := range ph.raws {
					DivertSend(handle, r, &ph.addr)
				}
				atomic.AddUint64(&e.hellosExpired, 1)
			}
		}
	}
}

// sendHello applies the bypass strategy to a complete ClientHello. maxSeg > 0 means the
// ClientHello was reassembled from several segments and fragments must not exceed maxSeg.
// originals are sent unchanged if the ClientHello cannot be processed.
func (e *Engine) sendHello(handle Handle, parsed *ParsedPacket, addr *WinDivertAddress, maxSeg int, originals [][]byte) {
	sendOriginals := func() {
		for _, r := range originals {
			DivertSend(handle, r, addr)
		}
		atomic.AddUint64(&e.packetsBypassed, 1)
	}

	tlsInfo := ParseClientHello(parsed.Payload)
	if tlsInfo == nil || !tlsInfo.IsClientHello {
		sendOriginals()
		return
	}

	if tlsInfo.SNI != "" {
		e.lastSNIMu.Lock()
		e.lastSNI = tlsInfo.SNI
		e.lastSNIMu.Unlock()
	}

	e.mu.RLock()
	cfg := e.config
	e.mu.RUnlock()

	if !CheckIfHostMatches(tlsInfo.SNI, cfg.IncludeDomains) ||
		(len(cfg.ExcludeDomains) > 0 && CheckIfHostMatches(tlsInfo.SNI, cfg.ExcludeDomains)) {
		sendOriginals()
		return
	}

	// Calculate Global Adaptive Split Points (2-byte micro split + SNI split)
	splitPoints := FindSplitPoints(parsed.Payload, tlsInfo, cfg.SplitPosition)
	if maxSeg > 0 {
		splitPoints = limitSegments(splitPoints, len(parsed.Payload), maxSeg)
	}
	if len(splitPoints) == 0 {
		sendOriginals()
		return
	}

	// Multi-fragment packet
	fragments, err := SplitTCPPacketMulti(parsed, splitPoints)
	if err != nil || len(fragments) < 2 {
		sendOriginals()
		return
	}

	packets, nFake := buildSendSequence(parsed, tlsInfo, cfg, fragments, maxSeg, e.hops.get(parsed.DstIP))
	// Decoys: mark checksums as already valid so WinDivert/NIC offload leaves them untouched.
	fakeAddr := *addr
	fakeAddr.Flags |= 0x20 | 0x40
	for i, frag := range packets {
		sendAddr := addr
		if i < nFake {
			sendAddr = &fakeAddr
		}
		_, err := DivertSend(handle, frag, sendAddr)
		if err != nil {
			atomic.AddUint64(&e.errorCount, 1)
		}
	}

	atomic.AddUint64(&e.packetsFragmented, 1)
}
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unsafe"

	"panter-core/internal/api"
	"panter-core/internal/dns"
	"panter-core/internal/engine"
)

func main() {
	port := flag.Int("port", 18231, "Port for local REST API")
	autoStart := flag.Bool("autostart", false, "Automatically start WinDivert engine on launch")
	dohProvider := flag.String("doh", "cloudflare", "DoH provider (cloudflare, google, quad9)")
	parentPid := flag.Int("parent-pid", 0, "Parent process PID to monitor")
	flag.Parse()

	// The parent sends a fresh 256-bit secret over the inherited stdin pipe.
	var secret [32]byte
	if _, err := io.ReadFull(os.Stdin, secret[:]); err != nil {
		log.Fatal("Missing API session secret")
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()

	// Initialize Engine
	cfg := engine.DefaultConfig()
	eng := engine.NewEngine(cfg)

	// Parent process watcher: automatically terminates if parent Electron process exits or crashes
	if *parentPid > 0 {
		go func() {
			kernel32 := syscall.NewLazyDLL("kernel32.dll")
			openProcess := kernel32.NewProc("OpenProcess")
			getExitCodeProcess := kernel32.NewProc("GetExitCodeProcess")
			closeHandle := kernel32.NewProc("CloseHandle")

			for {
				time.Sleep(1500 * time.Millisecond)
				// PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
				handle, _, _ := openProcess.Call(0x1000, 0, uintptr(*parentPid))
				if handle == 0 {
					log.Printf("[Panter Core] Parent PID %d gone. Terminating...", *parentPid)
					_ = eng.Stop()
					os.Exit(0)
				}
				var exitCode uint32
				res, _, _ := getExitCodeProcess.Call(handle, uintptr(unsafe.Pointer(&exitCode)))
				closeHandle.Call(handle)

				if res == 0 || exitCode != 259 {
					log.Printf("[Panter Core] Parent PID %d exited (%d). Terminating...", *parentPid, exitCode)
					_ = eng.Stop()
					os.Exit(0)
				}
			}
		}()
	}

	// Initialize DoH Client
	dnsClient := dns.NewClient(dns.Provider(*dohProvider))

	// If autostart requested
	if *autoStart {
		log.Println("[Panter Core] Auto-starting WinDivert packet engine...")
		if err := eng.Start(); err != nil {
			log.Printf("[Panter Core] Warning: Auto-start failed: %v", err)
		}
	}

	// Initialize API Server
	apiServer := api.NewServer(eng, dnsClient)
	httpServer := &http.Server{
		Handler:      apiServer.Router(secret),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}

	// Graceful shutdown channel
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		if _, err := fmt.Fprintln(os.Stdout, listener.Addr().(*net.TCPAddr).Port); err != nil {
			log.Fatal(err)
		}
		if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[Panter Core] HTTP server error: %v", err)
		}
	}()

	<-stopChan
	log.Println("[Panter Core] Shutting down...")

	// Stop Engine
	_ = eng.Stop()

	log.Println("[Panter Core] Shutdown complete.")
}

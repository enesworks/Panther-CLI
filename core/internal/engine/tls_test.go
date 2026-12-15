package engine

import (
	"bytes"
	"strings"
	"testing"
)

func TestHelloBoundaries(t *testing.T) {
	d := decoyClientHello()
	for i := 0; i < len(d); i++ {
		if ParseClientHello(d[:i]) != nil {
			t.Fatalf("accepted prefix %d", i)
		}
	}
	info := ParseClientHello(append(bytes.Clone(d), d...))
	if info == nil || string(d[info.SNIOffset:info.SNIOffset+info.SNILength]) != "www.google.com" {
		t.Fatal("SNI offset outside first hello")
	}
	// Derive nested field positions from the fixture layout.
	sid := 9 + 34
	suites := sid + 1 + int(d[sid])
	compression := suites + 2 + int(d[suites+1])
	extensions := compression + 1 + int(d[compression])
	sni := extensions + 2
	for name, pos := range map[string]int{"record": 4, "handshake": 8, "session": sid, "suites": suites + 1, "compression": compression, "extensions": extensions + 1, "extension": sni + 3, "list": sni + 5, "type": sni + 6, "name": sni + 8, "last extension": info.SNIOffset + info.SNILength + 3} {
		b := bytes.Clone(d)
		b[pos]--
		if ParseClientHello(b) != nil {
			t.Errorf("accepted malformed %s", name)
		}
	}
	for _, name := range []string{"", "bad..test", "-host.test", "x-.test", "a\x00b.test", "127.0.0.1", strings.Repeat("a", 64) + ".test"} {
		if validHostname(name) {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestHelloWithoutExtensions(t *testing.T) {
	// TLS 1.2 with one cipher suite, null compression and no extensions.
	b := append([]byte{22, 3, 3, 0, 45, 1, 0, 0, 41, 3, 3}, make([]byte, 32)...)
	b = append(b, 0, 0, 2, 0, 47, 1, 0)
	if info := ParseClientHello(b); info == nil || info.SNI != "" {
		t.Fatal("valid hello without SNI rejected")
	}
}

func TestHostRules(t *testing.T) {
	for host, want := range map[string]bool{"EXAMPLE.com.": true, "foo.example.com": true, "notexample.com": false, "example.com.test": false, "": false} {
		if CheckIfHostMatches(host, []string{" Example.COM "}) != want {
			t.Errorf("host %q", host)
		}
	}
	if !CheckIfHostMatches("test", nil) || !CheckIfHostMatches("test", []string{"*"}) {
		t.Fatal("wildcard semantics")
	}
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(decoyClientHello())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		info := ParseClientHello(b)
		if info == nil || info.SNI == "" {
			return
		}
		end := info.SNIOffset + info.SNILength
		if end > tlsRecordNeed(b) || strings.ToLower(string(b[info.SNIOffset:end])) != info.SNI {
			t.Fatal("invalid SNI range")
		}
	})
}

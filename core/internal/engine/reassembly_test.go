package engine

import (
	"reflect"
	"testing"
)

func TestLimitSegments(t *testing.T) {
	got := limitSegments([]int{2, 1500}, 1800, 1000)
	want := []int{2, 1002, 1500}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := 1; i < len(got); i++ {
		if got[i]-got[i-1] > 1000 {
			t.Fatalf("fragment too big: %v", got)
		}
	}
	if 1800-got[len(got)-1] > 1000 {
		t.Fatalf("last fragment too big: %v", got)
	}
}

func TestDecoyClientHelloParses(t *testing.T) {
	d := decoyClientHello()
	info := ParseClientHello(d)
	if info == nil || !info.IsClientHello || info.SNI != "www.google.com" {
		t.Fatalf("decoy not parsed: %+v", info)
	}
	if tlsRecordNeed(d) != len(d) {
		t.Fatalf("record length mismatch: %d vs %d", tlsRecordNeed(d), len(d))
	}
}

func TestDecoyTTL(t *testing.T) {
	cfg := EngineConfig{FakeTTL: 4, AutoFake: true}
	cases := []struct {
		listed bool
		hops   int
		ttl    int
		ok     bool
	}{
		{true, 0, 0, false},  // listed, distance unknown: never blind
		{true, 8, 4, true},   // listed, far
		{true, 4, 3, true},   // listed, close: shortened
		{true, 2, 0, false},  // listed, too close
		{false, 0, 0, false}, // unlisted, unknown: never
		{false, 5, 4, false}, // unlisted, no margin
		{false, 6, 4, true},  // unlisted, safe
	}
	if _, ok := decoyTTL(EngineConfig{FakeTTL: 1}, true, 9); ok {
		t.Error("TTL 1 decoy is useless")
	}
	for _, c := range cases {
		ttl, ok := decoyTTL(cfg, c.listed, c.hops)
		if ok != c.ok || (ok && ttl != c.ttl) {
			t.Errorf("listed=%v hops=%d: got ttl=%d ok=%v", c.listed, c.hops, ttl, ok)
		}
	}
	cfg.AutoFake = false
	if _, ok := decoyTTL(cfg, false, 10); ok {
		t.Error("AutoFake off must not send decoys to unlisted hosts")
	}
}

func TestHopsFromTTL(t *testing.T) {
	if hopsFromTTL(57) != 8 || hopsFromTTL(121) != 8 || hopsFromTTL(248) != 8 {
		t.Fatal("hop estimate wrong")
	}
}

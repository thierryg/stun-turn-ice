package fwkit

import (
	"net"
	"testing"
)

func TestStunCodecRoundTrip(t *testing.T) {
	_, txid := BuildBindingRequest()
	resp := BuildBindingSuccess(txid[:], net.ParseIP("203.0.113.7"), 40000)
	ip, port, ok := ParseBindingResponse(resp, txid)
	if !ok || ip.String() != "203.0.113.7" || port != 40000 {
		t.Fatalf("roundtrip failed: %v %d %v", ip, port, ok)
	}
}

func TestBeaconing(t *testing.T) {
	if !DetectBeaconing([]float64{0, 60, 120, 180, 240}, 0.25).IsBeacon {
		t.Fatal("expected beacon")
	}
	if DetectBeaconing([]float64{0, 3, 120, 121, 400}, 0.25).IsBeacon {
		t.Fatal("unexpected beacon")
	}
}

func TestEntropyAndVerdict(t *testing.T) {
	if ShannonEntropy("aaaa") != 0 {
		t.Fatal("entropy of constant should be 0")
	}
	if FirewallVerdict(1, 0, 5) == "" {
		t.Fatal("verdict")
	}
}

// Package fwkit provides reusable, dependency-free primitives for NAT/STUN
// handling and firewall-evasion *detection*. Defensive by design.
//
// It mirrors the Python fwkit SDK (src/python/fwkit). The STUN codec functions
// are pure and testable; DetectBeaconing / PortScanSources / FirewallVerdict and
// ShannonEntropy support the detectors.
package fwkit

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"net"
	"sort"
)

// ---- STUN codec (RFC 5389 Binding) ----

const (
	MagicCookie    = 0x2112A442
	BindingRequest = 0x0001
	BindingSuccess = 0x0101
	attrMapped     = 0x0001
	attrXorMapped  = 0x0020
	familyIPv4     = 0x01
)

// BuildBindingRequest returns a packet and its 12-byte transaction id.
func BuildBindingRequest() ([]byte, [12]byte) {
	var txid [12]byte
	_, _ = rand.Read(txid[:])
	buf := make([]byte, 20)
	binary.BigEndian.PutUint16(buf[0:], BindingRequest)
	binary.BigEndian.PutUint32(buf[4:], MagicCookie)
	copy(buf[8:], txid[:])
	return buf, txid
}

// EncodeMappedAttr encodes a (XOR-)MAPPED-ADDRESS attribute for IPv4.
func EncodeMappedAttr(attrType uint16, ip net.IP, port uint16) []byte {
	addr := binary.BigEndian.Uint32(ip.To4())
	p := port
	if attrType == attrXorMapped {
		p ^= MagicCookie >> 16
		addr ^= MagicCookie
	}
	val := make([]byte, 8)
	val[1] = familyIPv4
	binary.BigEndian.PutUint16(val[2:], p)
	binary.BigEndian.PutUint32(val[4:], addr)
	out := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(out[0:], attrType)
	binary.BigEndian.PutUint16(out[2:], uint16(len(val)))
	copy(out[4:], val)
	return out
}

// BuildBindingSuccess builds a response reflecting (ip, port).
func BuildBindingSuccess(txid []byte, ip net.IP, port uint16) []byte {
	attrs := append(EncodeMappedAttr(attrXorMapped, ip, port), EncodeMappedAttr(attrMapped, ip, port)...)
	msg := make([]byte, 20+len(attrs))
	binary.BigEndian.PutUint16(msg[0:], BindingSuccess)
	binary.BigEndian.PutUint16(msg[2:], uint16(len(attrs)))
	binary.BigEndian.PutUint32(msg[4:], MagicCookie)
	copy(msg[8:20], txid)
	copy(msg[20:], attrs)
	return msg
}

// ParseBindingResponse extracts the reflexive address from a Binding Success.
func ParseBindingResponse(pkt []byte, txid [12]byte) (net.IP, uint16, bool) {
	if len(pkt) < 20 || binary.BigEndian.Uint16(pkt[0:]) != BindingSuccess {
		return nil, 0, false
	}
	for i := 0; i < 12; i++ {
		if pkt[8+i] != txid[i] {
			return nil, 0, false
		}
	}
	mlen := int(binary.BigEndian.Uint16(pkt[2:]))
	off, end := 20, 20+mlen
	var ip net.IP
	var port uint16
	found := false
	for off+4 <= end && off+4 <= len(pkt) {
		atype := binary.BigEndian.Uint16(pkt[off:])
		alen := int(binary.BigEndian.Uint16(pkt[off+2:]))
		vend := off + 4 + alen
		if vend > len(pkt) {
			break
		}
		val := pkt[off+4 : vend]
		if atype == attrXorMapped && len(val) >= 8 {
			ip, port = decodeAddr(val, true)
			found = true
		} else if atype == attrMapped && !found && len(val) >= 8 {
			ip, port = decodeAddr(val, false)
			found = true
		}
		off += 4 + alen
		if pad := alen % 4; pad != 0 {
			off += 4 - pad
		}
	}
	return ip, port, found
}

func decodeAddr(v []byte, xor bool) (net.IP, uint16) {
	port := binary.BigEndian.Uint16(v[2:])
	addr := binary.BigEndian.Uint32(v[4:])
	if xor {
		port ^= MagicCookie >> 16
		addr ^= MagicCookie
	}
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, addr)
	return ip, port
}

// ---- Detection primitives ----

// ShannonEntropy returns bits/symbol of the string.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	for _, c := range s {
		freq[c]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range freq {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// BeaconResult describes timing-regularity analysis.
type BeaconResult struct {
	IsBeacon     bool
	MeanInterval float64
	CV           float64
}

// DetectBeaconing flags a regular beacon (low timing jitter) from timestamps.
func DetectBeaconing(ts []float64, jitterCV float64) BeaconResult {
	if len(ts) < 3 {
		return BeaconResult{false, 0, math.Inf(1)}
	}
	s := append([]float64(nil), ts...)
	sort.Float64s(s)
	iv := make([]float64, 0, len(s)-1)
	for i := 1; i < len(s); i++ {
		iv = append(iv, s[i]-s[i-1])
	}
	mean := 0.0
	for _, x := range iv {
		mean += x
	}
	mean /= float64(len(iv))
	if mean <= 0 {
		return BeaconResult{false, mean, math.Inf(1)}
	}
	varr := 0.0
	for _, x := range iv {
		varr += (x - mean) * (x - mean)
	}
	if len(iv) > 1 {
		varr /= float64(len(iv) - 1)
	}
	cv := math.Sqrt(varr) / mean
	return BeaconResult{cv <= jitterCV, mean, cv}
}

// PortScanSources returns src->distinctPorts above threshold (src, count pairs).
func PortScanSources(events map[string]map[int]struct{}, threshold int) map[string]int {
	out := map[string]int{}
	for src, ports := range events {
		if len(ports) >= threshold {
			out[src] = len(ports)
		}
	}
	return out
}

// FirewallVerdict infers firewall behavior from port-state counts.
func FirewallVerdict(open, closed, filtered int) string {
	switch {
	case filtered == 0 && closed > 0:
		return "no dropping firewall (closed ports return RST)"
	case filtered > 0 && closed == 0:
		return "DROP-policy firewall (non-open ports silently dropped)"
	case filtered > 0 && closed > 0:
		return "selective firewall (mix of RST and drops)"
	default:
		return "inconclusive"
	}
}

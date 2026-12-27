// stunclient — minimal STUN client + NAT mapping-behavior classifier (RFC 5389).
// Module 03/07. Learns the host's server-reflexive mapping and, given two STUN
// servers, decides endpoint-independent (EIM) vs address/port-dependent (APDM,
// "symmetric") mapping. Standard library only.
//
// Authorized use: STUN servers you operate (lab coturn) or are permitted to use.
//
// Build: go build ./cmd/stunclient
// Usage: stunclient -server host:port [-server host:port] [-timeout 2s] [-json]
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const (
	magicCookie    = 0x2112A442
	bindingRequest = 0x0001
	bindingSuccess = 0x0101
	attrMapped     = 0x0001
	attrXorMapped  = 0x0020
)

type mapping struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type serverFlags []string

func (s *serverFlags) String() string { return strings.Join(*s, ",") }
func (s *serverFlags) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func buildRequest() ([]byte, [12]byte) {
	var txid [12]byte
	_, _ = rand.Read(txid[:])
	buf := make([]byte, 20)
	binary.BigEndian.PutUint16(buf[0:], bindingRequest)
	binary.BigEndian.PutUint16(buf[2:], 0) // length
	binary.BigEndian.PutUint32(buf[4:], magicCookie)
	copy(buf[8:], txid[:])
	return buf, txid
}

func parse(resp []byte, txid [12]byte) (mapping, bool) {
	if len(resp) < 20 {
		return mapping{}, false
	}
	if binary.BigEndian.Uint16(resp[0:]) != bindingSuccess {
		return mapping{}, false
	}
	mlen := int(binary.BigEndian.Uint16(resp[2:]))
	for i := 0; i < 12; i++ {
		if resp[8+i] != txid[i] {
			return mapping{}, false
		}
	}
	off := 20
	end := 20 + mlen
	var out mapping
	found := false
	for off+4 <= end && off+4 <= len(resp) {
		atype := binary.BigEndian.Uint16(resp[off:])
		alen := int(binary.BigEndian.Uint16(resp[off+2:]))
		val := resp[off+4 : min(off+4+alen, len(resp))]
		if atype == attrXorMapped && len(val) >= 8 {
			out = decodeAddr(val, true, txid)
			found = true
		} else if atype == attrMapped && !found && len(val) >= 8 {
			out = decodeAddr(val, false, txid)
			found = true
		}
		off += 4 + alen
		if pad := alen % 4; pad != 0 {
			off += 4 - pad
		}
	}
	return out, found
}

func decodeAddr(v []byte, xor bool, txid [12]byte) mapping {
	port := int(binary.BigEndian.Uint16(v[2:]))
	if xor {
		port ^= magicCookie >> 16
	}
	fam := v[1]
	if fam == 0x01 { // IPv4
		raw := make([]byte, 4)
		copy(raw, v[4:8])
		if xor {
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], magicCookie)
			for i := range raw {
				raw[i] ^= cookie[i]
			}
		}
		return mapping{IP: net.IP(raw).String(), Port: port}
	}
	if fam == 0x02 && len(v) >= 20 { // IPv6
		raw := make([]byte, 16)
		copy(raw, v[4:20])
		if xor {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[:], magicCookie)
			copy(mask[4:], txid[:])
			for i := range raw {
				raw[i] ^= mask[i]
			}
		}
		return mapping{IP: net.IP(raw).String(), Port: port}
	}
	return mapping{}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func query(server string, timeout time.Duration, localPort int) (mapping, int, error) {
	laddr := &net.UDPAddr{Port: localPort}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return mapping{}, 0, err
	}
	defer conn.Close()
	raddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return mapping{}, 0, err
	}
	used := conn.LocalAddr().(*net.UDPAddr).Port
	req, txid := buildRequest()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.WriteToUDP(req, raddr); err != nil {
		return mapping{}, used, err
	}
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return mapping{}, used, err
	}
	m, ok := parse(buf[:n], txid)
	if !ok {
		return mapping{}, used, fmt.Errorf("unparseable STUN response")
	}
	return m, used, nil
}

type report struct {
	Servers   []string `json:"servers"`
	Reflexive *mapping `json:"reflexive,omitempty"`
	Reflexive2 *mapping `json:"reflexive_server2,omitempty"`
	Mapping   string   `json:"mapping_behavior"`
	UDPBlocked bool    `json:"udp_blocked"`
	Conclusion string  `json:"conclusion"`
}

func main() {
	var servers serverFlags
	flag.Var(&servers, "server", "STUN server host:port (repeatable; two enable mapping test)")
	timeout := flag.Duration("timeout", 2*time.Second, "per-query timeout")
	asJSON := flag.Bool("json", false, "emit JSON")
	flag.Parse()

	if len(servers) == 0 {
		fmt.Fprintln(os.Stderr, "error: provide at least one -server host:port (e.g. lab coturn)")
		flag.Usage()
		os.Exit(2)
	}

	rep := report{Servers: servers, Mapping: "unknown"}
	m1, lport, err := query(servers[0], *timeout, 0)
	if err != nil {
		rep.UDPBlocked = true
		rep.Conclusion = "No STUN response: UDP likely blocked outbound or server unreachable (" + err.Error() + ")"
		emit(rep, *asJSON)
		os.Exit(1)
	}
	rep.Reflexive = &m1

	if len(servers) >= 2 {
		m2, _, err2 := query(servers[1], *timeout, lport)
		if err2 == nil {
			rep.Reflexive2 = &m2
			if m1 == m2 {
				rep.Mapping = "endpoint-independent (EIM)"
			} else {
				rep.Mapping = "address/port-dependent (APDM / symmetric)"
			}
		}
	}

	switch {
	case strings.HasPrefix(rep.Mapping, "address/port"):
		rep.Conclusion = "Symmetric-like NAT: hole punching usually fails; ICE needs a TURN relay."
	case strings.HasPrefix(rep.Mapping, "endpoint-independent"):
		rep.Conclusion = "Cone-like NAT (EIM): UDP hole punching should work with an EIM peer."
	default:
		rep.Conclusion = "Reflexive mapping learned; provide a second -server to classify mapping behavior."
	}
	emit(rep, *asJSON)
}

func emit(r report, asJSON bool) {
	if asJSON {
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
		return
	}
	fmt.Println("== STUN NAT classification ==")
	fmt.Printf("  servers : %v\n", r.Servers)
	if r.Reflexive != nil {
		fmt.Printf("  reflexive: %s:%d\n", r.Reflexive.IP, r.Reflexive.Port)
	}
	if r.Reflexive2 != nil {
		fmt.Printf("  reflexive(server2): %s:%d\n", r.Reflexive2.IP, r.Reflexive2.Port)
	}
	fmt.Printf("  mapping : %s\n", r.Mapping)
	if r.UDPBlocked {
		fmt.Println("  udp_blocked: true")
	}
	fmt.Printf("\n  => %s\n", r.Conclusion)
}

// stunserver — minimal STUN server (RFC 5389 Binding), standard library only.
// Mirrors src/python/stun/stun_server.py. Replies to Binding Requests with a
// Binding Success carrying XOR-MAPPED-ADDRESS + MAPPED-ADDRESS (IPv4).
//
// Educational/lab use (no auth, no TURN).
// Build: go build ./cmd/stunserver
// Usage: stunserver -host 0.0.0.0 -port 3478 [-verbose]
package main

import (
	"encoding/binary"
	"flag"
	"log"
	"net"
)

const (
	magicCookie    = 0x2112A442
	bindingRequest = 0x0001
	bindingSuccess = 0x0101
	attrMapped     = 0x0001
	attrXorMapped  = 0x0020
	familyIPv4     = 0x01
)

func encodeMapped(attrType uint16, ip net.IP, port int) []byte {
	v4 := ip.To4()
	addr := binary.BigEndian.Uint32(v4)
	p := uint16(port)
	if attrType == attrXorMapped {
		p ^= magicCookie >> 16
		addr ^= magicCookie
	}
	val := make([]byte, 8)
	val[0] = 0
	val[1] = familyIPv4
	binary.BigEndian.PutUint16(val[2:], p)
	binary.BigEndian.PutUint32(val[4:], addr)
	out := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(out[0:], attrType)
	binary.BigEndian.PutUint16(out[2:], uint16(len(val)))
	copy(out[4:], val)
	return out
}

func buildSuccess(txid []byte, ip net.IP, port int) []byte {
	attrs := append(encodeMapped(attrXorMapped, ip, port), encodeMapped(attrMapped, ip, port)...)
	msg := make([]byte, 20+len(attrs))
	binary.BigEndian.PutUint16(msg[0:], bindingSuccess)
	binary.BigEndian.PutUint16(msg[2:], uint16(len(attrs)))
	binary.BigEndian.PutUint32(msg[4:], magicCookie)
	copy(msg[8:20], txid)
	copy(msg[20:], attrs)
	return msg
}

func isBindingRequest(b []byte) bool {
	return len(b) >= 20 &&
		binary.BigEndian.Uint16(b[0:]) == bindingRequest &&
		binary.BigEndian.Uint32(b[4:]) == magicCookie
}

func main() {
	host := flag.String("host", "0.0.0.0", "bind host")
	port := flag.Int("port", 3478, "bind UDP port")
	verbose := flag.Bool("verbose", false, "log each binding")
	flag.Parse()

	addr := &net.UDPAddr{IP: net.ParseIP(*host), Port: *port}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer conn.Close()
	log.Printf("STUN server listening on %s:%d (UDP). Ctrl-C to stop.", *host, *port)

	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		if !isBindingRequest(buf[:n]) {
			if *verbose {
				log.Printf("  ignore non-binding/%dB from %s", n, raddr)
			}
			continue
		}
		txid := make([]byte, 12)
		copy(txid, buf[8:20])
		resp := buildSuccess(txid, raddr.IP, raddr.Port)
		if _, err := conn.WriteToUDP(resp, raddr); err == nil && *verbose {
			log.Printf("  bound %s:%d -> replied XOR-MAPPED-ADDRESS", raddr.IP, raddr.Port)
		}
	}
}

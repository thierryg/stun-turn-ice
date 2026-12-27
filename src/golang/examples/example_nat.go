//go:build ignore
// Example: use fwkit to send a STUN Binding request and print the reflexive addr.
// Run: go run examples/example_nat.go <host:port>
package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"masterclass/pkg/fwkit"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: go run examples/example_nat.go host:port")
		os.Exit(2)
	}
	raddr, _ := net.ResolveUDPAddr("udp4", os.Args[1])
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		fmt.Println("dial:", err)
		os.Exit(1)
	}
	defer conn.Close()
	req, txid := fwkit.BuildBindingRequest()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	conn.Write(req)
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		fmt.Println("no response:", err)
		os.Exit(1)
	}
	ip, port, ok := fwkit.ParseBindingResponse(buf[:n], txid)
	if !ok {
		fmt.Println("parse failed")
		os.Exit(1)
	}
	fmt.Printf("server-reflexive: %s:%d\n", ip, port)
}

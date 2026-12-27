// fwscan — concurrent TCP connect scanner + firewall-type inference.
// Module 02/06. Classifies each port open/closed/filtered and infers whether a
// dropping firewall is present. Ordinary TCP connects only (no raw packets).
//
// Authorized use only: scan hosts you own or are permitted to test.
//
// Build: go build ./cmd/fwscan
// Usage: fwscan -target 10.30.0.10 -ports 1-1024 -timeout 800ms -workers 200 [-json]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func parsePorts(spec string) []int {
	set := map[int]struct{}{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '-'); i >= 0 {
			a, e1 := strconv.Atoi(part[:i])
			b, e2 := strconv.Atoi(part[i+1:])
			if e1 == nil && e2 == nil {
				for p := a; p <= b; p++ {
					if p > 0 && p < 65536 {
						set[p] = struct{}{}
					}
				}
			}
		} else if p, err := strconv.Atoi(part); err == nil && p > 0 && p < 65536 {
			set[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func probe(target string, port int, timeout time.Duration) string {
	addr := net.JoinHostPort(target, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err == nil {
		conn.Close()
		return "open"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return "closed"
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline") ||
		strings.Contains(msg, "i/o timeout"):
		return "filtered"
	case strings.Contains(msg, "no route") || strings.Contains(msg, "unreachable"):
		return "filtered"
	default:
		return "filtered"
	}
}

type result struct {
	Target   string `json:"target"`
	Open     []int  `json:"open"`
	Closed   []int  `json:"closed"`
	Filtered []int  `json:"filtered"`
	Verdict  string `json:"verdict"`
}

func main() {
	target := flag.String("target", "", "host/IP you are authorized to test")
	ports := flag.String("ports", "22,80,443,3389,8080", "e.g. 22,80,443 or 1-1024")
	timeout := flag.Duration("timeout", time.Second, "per-port timeout")
	workers := flag.Int("workers", 200, "concurrent probes")
	asJSON := flag.Bool("json", false, "emit JSON")
	flag.Parse()

	if *target == "" {
		fmt.Fprintln(os.Stderr, "error: -target is required")
		flag.Usage()
		os.Exit(2)
	}

	portList := parsePorts(*ports)
	if len(portList) == 0 {
		fmt.Fprintln(os.Stderr, "error: no valid ports")
		os.Exit(2)
	}

	jobs := make(chan int, len(portList))
	type pr struct {
		port  int
		state string
	}
	results := make(chan pr, len(portList))
	var wg sync.WaitGroup

	n := *workers
	if n > len(portList) {
		n = len(portList)
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				results <- pr{p, probe(*target, p, *timeout)}
			}
		}()
	}
	for _, p := range portList {
		jobs <- p
	}
	close(jobs)
	go func() { wg.Wait(); close(results) }()

	res := result{Target: *target}
	for r := range results {
		switch r.state {
		case "open":
			res.Open = append(res.Open, r.port)
		case "closed":
			res.Closed = append(res.Closed, r.port)
		default:
			res.Filtered = append(res.Filtered, r.port)
		}
	}
	sort.Ints(res.Open)
	sort.Ints(res.Closed)
	sort.Ints(res.Filtered)

	switch {
	case len(res.Filtered) == 0 && len(res.Closed) > 0:
		res.Verdict = "No dropping firewall evident: closed ports return RST."
	case len(res.Filtered) > 0 && len(res.Closed) == 0:
		res.Verdict = "DROP-policy firewall likely: non-open ports silently dropped."
	case len(res.Filtered) > 0 && len(res.Closed) > 0:
		res.Verdict = "Selective firewall: mix of RST (closed) and drops (filtered)."
	default:
		res.Verdict = "Inconclusive; scan more ports or raise timeout."
	}

	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("== fwscan: %s (%d ports) ==\n", res.Target, len(portList))
		fmt.Printf("  open    : %v\n", res.Open)
		fmt.Printf("  closed  : %v\n", res.Closed)
		fmt.Printf("  filtered: %v\n", res.Filtered)
		fmt.Printf("\n  => %s\n", res.Verdict)
	}
}

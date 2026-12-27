# Go — SDK, Tools, Examples

Requires Go 1.18+. Standard library only. Module: `masterclass`.

## SDK: `pkg/fwkit`
```go
import "masterclass/pkg/fwkit"

req, txid := fwkit.BuildBindingRequest()
resp := fwkit.BuildBindingSuccess(txid[:], net.ParseIP("203.0.113.7"), 40000)
ip, port, ok := fwkit.ParseBindingResponse(resp, txid)

fwkit.ShannonEntropy("abcd")
fwkit.DetectBeaconing([]float64{0,60,120,180}, 0.25)
fwkit.FirewallVerdict(1, 0, 5)
```

## Tools (`cmd/`)
| Build | Purpose |
|-------|---------|
| `go build ./cmd/stunclient` | STUN client + NAT mapping classifier |
| `go build ./cmd/stunserver` | RFC 5389 Binding server |
| `go build ./cmd/fwscan` | concurrent TCP firewall fingerprint |

## Build / test / example
```bash
cd src/golang
go build ./...                 # all tools into ./ (or -o bin/)
go test ./pkg/...              # SDK unit tests
go run examples/example_nat.go stun.l.google.com:19302
```

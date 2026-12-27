# Node.js — SDK, Tools, Examples

Requires Node.js 16+. Standard library only (no npm install needed).

## SDK: `lib/fwkit.js`
```js
const fwkit = require('./lib/fwkit');
const { buf, txid } = fwkit.buildBindingRequest();
const resp = fwkit.buildBindingSuccess(txid, '203.0.113.7', 40000);
const mapped = fwkit.parseBindingResponse(resp, txid);   // {ip, port} | null
fwkit.shannonEntropy('abcd');
fwkit.beaconing([0,60,120,180]);                         // {isBeacon, mean, cv}
fwkit.firewallVerdict(1, 0, 5);
```

## Tools
| File | Purpose |
|------|---------|
| `stun/stun_server.js` | RFC 5389 Binding server |
| `stun/stun_client.js` | RFC 5389 Binding client |
| `stun_nat_type.js` | NAT mapping classifier |
| `http_tunnel_detector.js` | HTTP(S)/domain-fronting/beacon detection (offline) |

## Run / test
```bash
node src/nodejs/stun/stun_server.js --port 3478 &
node src/nodejs/stun/stun_client.js --server 127.0.0.1:3478
node src/nodejs/test_fwkit.js
node src/nodejs/examples/example_fwkit.js
```

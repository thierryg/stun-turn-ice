#!/usr/bin/env node
// Example: use the fwkit Node library (codec round-trip + detection).
'use strict';
const fwkit = require('../lib/fwkit');

// STUN codec round-trip
const { buf, txid } = fwkit.buildBindingRequest();
const resp = fwkit.buildBindingSuccess(txid, '203.0.113.7', 40000);
const mapped = fwkit.parseBindingResponse(resp, txid);
console.log('codec round-trip  :', mapped.ip + ':' + mapped.port);

// Detection primitives
console.log('entropy(abcd)     :', fwkit.shannonEntropy('abcd').toFixed(2));
console.log('beacon(60s x10)   :', fwkit.beaconing(Array.from({length:10},(_,i)=>i*60)));
console.log('fw verdict(1,0,5) :', fwkit.firewallVerdict(1,0,5));

#!/usr/bin/env node
'use strict';
const assert = require('assert');
const fwkit = require('./lib/fwkit');
const { txid } = fwkit.buildBindingRequest();
const resp = fwkit.buildBindingSuccess(txid, '203.0.113.7', 40000);
const m = fwkit.parseBindingResponse(resp, txid);
assert.strictEqual(m.ip, '203.0.113.7'); assert.strictEqual(m.port, 40000);
assert.strictEqual(fwkit.shannonEntropy('aaaa'), 0);
assert(fwkit.shannonEntropy('abcd') > 1.9);
assert(fwkit.beaconing([0,60,120,180,240]).isBeacon);
assert(!fwkit.beaconing([0,3,120,121,400]).isBeacon);
assert(fwkit.firewallVerdict(1,0,5).includes('DROP'));
console.log('fwkit (node) tests: ALL PASS');

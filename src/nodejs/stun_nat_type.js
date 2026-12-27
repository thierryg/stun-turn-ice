#!/usr/bin/env node
/*
 * stun_nat_type.js — STUN client + NAT mapping-behavior classifier (RFC 5389).
 * Module 03/07. Uses only Node's built-in `dgram`/`crypto` modules.
 *
 * Learns the host's server-reflexive mapping and, with two STUN servers, decides
 * endpoint-independent (EIM) vs address/port-dependent (APDM / "symmetric").
 *
 * Authorized use: STUN servers you operate (lab coturn) or are permitted to use.
 *
 * Usage:
 *   node stun_nat_type.js --server host:port [--server host:port] [--timeout 2000] [--json]
 */
'use strict';
const dgram = require('dgram');
const crypto = require('crypto');

const MAGIC_COOKIE = 0x2112a442;
const BINDING_REQUEST = 0x0001;
const BINDING_SUCCESS = 0x0101;
const ATTR_MAPPED = 0x0001;
const ATTR_XOR_MAPPED = 0x0020;

function buildRequest() {
  const txid = crypto.randomBytes(12);
  const buf = Buffer.alloc(20);
  buf.writeUInt16BE(BINDING_REQUEST, 0);
  buf.writeUInt16BE(0, 2);
  buf.writeUInt32BE(MAGIC_COOKIE, 4);
  txid.copy(buf, 8);
  return { buf, txid };
}

function decodeAddr(val, xor, txid) {
  const family = val[1];
  let port = val.readUInt16BE(2);
  if (xor) port ^= (MAGIC_COOKIE >> 16) & 0xffff;
  if (family === 0x01) {
    const raw = Buffer.from(val.subarray(4, 8));
    if (xor) {
      const cookie = Buffer.alloc(4);
      cookie.writeUInt32BE(MAGIC_COOKIE, 0);
      for (let i = 0; i < 4; i++) raw[i] ^= cookie[i];
    }
    return { ip: `${raw[0]}.${raw[1]}.${raw[2]}.${raw[3]}`, port };
  }
  if (family === 0x02) {
    const raw = Buffer.from(val.subarray(4, 20));
    if (xor) {
      const mask = Buffer.concat([Buffer.alloc(4), txid]);
      mask.writeUInt32BE(MAGIC_COOKIE, 0);
      for (let i = 0; i < 16; i++) raw[i] ^= mask[i];
    }
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(raw.readUInt16BE(i).toString(16));
    return { ip: parts.join(':'), port };
  }
  return null;
}

function parseResponse(msg, txid) {
  if (msg.length < 20) return null;
  if (msg.readUInt16BE(0) !== BINDING_SUCCESS) return null;
  if (!msg.subarray(8, 20).equals(txid)) return null;
  const mlen = msg.readUInt16BE(2);
  let off = 20;
  const end = 20 + mlen;
  let mapped = null;
  while (off + 4 <= end && off + 4 <= msg.length) {
    const atype = msg.readUInt16BE(off);
    const alen = msg.readUInt16BE(off + 2);
    const val = msg.subarray(off + 4, off + 4 + alen);
    if (atype === ATTR_XOR_MAPPED && val.length >= 8) mapped = decodeAddr(val, true, txid);
    else if (atype === ATTR_MAPPED && !mapped && val.length >= 8) mapped = decodeAddr(val, false, txid);
    off += 4 + alen + ((4 - (alen % 4)) % 4);
  }
  return mapped;
}

function query(host, port, timeout, localPort) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const { buf, txid } = buildRequest();
    let done = false;
    const finish = (res) => {
      if (done) return;
      done = true;
      try { sock.close(); } catch (e) { /* ignore */ }
      resolve(res);
    };
    const timer = setTimeout(() => finish({ timeout: true }), timeout);
    sock.on('error', () => { clearTimeout(timer); finish({ error: true }); });
    sock.on('message', (msg) => {
      clearTimeout(timer);
      const mapped = parseResponse(msg, txid);
      const used = sock.address().port;
      finish(mapped ? { mapped, localPort: used } : { error: true });
    });
    sock.bind(localPort || 0, () => {
      const used = sock.address().port;
      sock.send(buf, port, host, (err) => {
        if (err) { clearTimeout(timer); finish({ error: true }); }
      });
      sock._usedPort = used;
    });
  });
}

function parseServer(spec) {
  const idx = spec.lastIndexOf(':');
  if (idx > 0 && spec.indexOf(':') === idx) {
    return { host: spec.slice(0, idx), port: parseInt(spec.slice(idx + 1), 10) };
  }
  return { host: spec, port: 3478 };
}

function parseArgs(argv) {
  const out = { servers: [], timeout: 2000, json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--server') out.servers.push(argv[++i]);
    else if (a === '--timeout') out.timeout = parseInt(argv[++i], 10);
    else if (a === '--json') out.json = true;
    else if (a === '-h' || a === '--help') out.help = true;
  }
  return out;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || args.servers.length === 0) {
    console.error('usage: node stun_nat_type.js --server host:port [--server host:port] [--timeout ms] [--json]');
    process.exit(args.help ? 0 : 2);
  }
  const servers = args.servers.map(parseServer);
  const report = { servers: args.servers, mapping_behavior: 'unknown' };

  const r1 = await query(servers[0].host, servers[0].port, args.timeout, 0);
  if (r1.timeout || r1.error || !r1.mapped) {
    report.udp_blocked = true;
    report.conclusion = 'No STUN response: UDP likely blocked outbound or server unreachable.';
    output(report, args.json);
    process.exit(1);
  }
  report.reflexive = r1.mapped;
  const lport = r1.localPort;

  if (servers.length >= 2) {
    const r2 = await query(servers[1].host, servers[1].port, args.timeout, lport);
    if (r2.mapped) {
      report.reflexive_server2 = r2.mapped;
      report.mapping_behavior =
        (r1.mapped.ip === r2.mapped.ip && r1.mapped.port === r2.mapped.port)
          ? 'endpoint-independent (EIM)'
          : 'address/port-dependent (APDM / symmetric)';
    }
  }

  if (report.mapping_behavior.startsWith('address/port')) {
    report.conclusion = 'Symmetric-like NAT: hole punching usually fails; ICE needs a TURN relay.';
  } else if (report.mapping_behavior.startsWith('endpoint-independent')) {
    report.conclusion = 'Cone-like NAT (EIM): UDP hole punching should work with an EIM peer.';
  } else {
    report.conclusion = 'Reflexive mapping learned; add a second --server to classify mapping behavior.';
  }
  output(report, args.json);
}

function output(report, json) {
  if (json) { console.log(JSON.stringify(report, null, 2)); return; }
  console.log('== STUN NAT classification ==');
  console.log(`  servers : ${report.servers.join(', ')}`);
  if (report.reflexive) console.log(`  reflexive: ${report.reflexive.ip}:${report.reflexive.port}`);
  if (report.reflexive_server2) console.log(`  reflexive(server2): ${report.reflexive_server2.ip}:${report.reflexive_server2.port}`);
  console.log(`  mapping : ${report.mapping_behavior}`);
  if (report.udp_blocked) console.log('  udp_blocked: true');
  console.log(`\n  => ${report.conclusion}`);
}

main();

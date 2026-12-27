#!/usr/bin/env node
/*
 * stun_server.js — minimal STUN server (RFC 5389 Binding), Node built-ins only.
 * Mirrors src/python/stun/stun_server.py. Replies to Binding Requests with a
 * Binding Success carrying XOR-MAPPED-ADDRESS + MAPPED-ADDRESS (IPv4).
 *
 * Educational/lab use (no auth, no TURN, not production-hardened).
 * Usage: node stun_server.js [--host 0.0.0.0] [--port 3478] [--verbose]
 */
'use strict';
const dgram = require('dgram');

const MAGIC_COOKIE = 0x2112a442;
const BINDING_REQUEST = 0x0001;
const BINDING_SUCCESS = 0x0101;
const ATTR_MAPPED = 0x0001;
const ATTR_XOR_MAPPED = 0x0020;
const FAMILY_IPV4 = 0x01;

function ipToInt(ip) {
  const p = ip.split('.').map((x) => parseInt(x, 10));
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function encodeMapped(attrType, ip, port) {
  let p = port;
  let a = ipToInt(ip);
  if (attrType === ATTR_XOR_MAPPED) {
    p ^= (MAGIC_COOKIE >> 16) & 0xffff;
    a = (a ^ MAGIC_COOKIE) >>> 0;
  }
  const val = Buffer.alloc(8);
  val.writeUInt8(0, 0);
  val.writeUInt8(FAMILY_IPV4, 1);
  val.writeUInt16BE(p & 0xffff, 2);
  val.writeUInt32BE(a, 4);
  const out = Buffer.alloc(4 + val.length);
  out.writeUInt16BE(attrType, 0);
  out.writeUInt16BE(val.length, 2);
  val.copy(out, 4);
  return out;
}

function buildSuccess(txid, ip, port) {
  const attrs = Buffer.concat([
    encodeMapped(ATTR_XOR_MAPPED, ip, port),
    encodeMapped(ATTR_MAPPED, ip, port),
  ]);
  const header = Buffer.alloc(20);
  header.writeUInt16BE(BINDING_SUCCESS, 0);
  header.writeUInt16BE(attrs.length, 2);
  header.writeUInt32BE(MAGIC_COOKIE, 4);
  txid.copy(header, 8);
  return Buffer.concat([header, attrs]);
}

function isBindingRequest(msg) {
  return msg.length >= 20 &&
    msg.readUInt16BE(0) === BINDING_REQUEST &&
    msg.readUInt32BE(4) === MAGIC_COOKIE;
}

function parseArgs(argv) {
  const o = { host: '0.0.0.0', port: 3478, verbose: false };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--host') o.host = argv[++i];
    else if (argv[i] === '--port') o.port = parseInt(argv[++i], 10);
    else if (argv[i] === '--verbose') o.verbose = true;
  }
  return o;
}

const opts = parseArgs(process.argv.slice(2));
const sock = dgram.createSocket('udp4');
sock.on('message', (msg, rinfo) => {
  if (!isBindingRequest(msg)) {
    if (opts.verbose) console.log(`  ignore non-binding/${msg.length}B from ${rinfo.address}:${rinfo.port}`);
    return;
  }
  const txid = msg.subarray(8, 20);
  const resp = buildSuccess(txid, rinfo.address, rinfo.port);
  sock.send(resp, rinfo.port, rinfo.address, () => {
    if (opts.verbose) console.log(`  bound ${rinfo.address}:${rinfo.port} -> replied XOR-MAPPED-ADDRESS`);
  });
});
sock.on('listening', () => {
  const a = sock.address();
  console.log(`STUN server listening on ${a.address}:${a.port} (UDP). Ctrl-C to stop.`);
});
sock.bind(opts.port, opts.host);

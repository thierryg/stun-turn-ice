#!/usr/bin/env node
/*
 * stun_client.js — minimal STUN client (RFC 5389 Binding), Node built-ins only.
 * Mirrors src/python/stun/stun_client.py. Sends a Binding Request and prints the
 * server-reflexive address from XOR-MAPPED-ADDRESS (fallback MAPPED-ADDRESS).
 *
 * Usage: node stun_client.js --server HOST:PORT [--timeout 500] [--retries 7]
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

function decodeMapped(val, xor) {
  if (val.length < 8 || val[1] !== 0x01) return null;
  let port = val.readUInt16BE(2);
  let addr = val.readUInt32BE(4);
  if (xor) {
    port ^= (MAGIC_COOKIE >> 16) & 0xffff;
    addr = (addr ^ MAGIC_COOKIE) >>> 0;
  }
  const ip = [(addr >>> 24) & 255, (addr >>> 16) & 255, (addr >>> 8) & 255, addr & 255].join('.');
  return { ip, port };
}

function parseResponse(msg, txid) {
  if (msg.length < 20 || msg.readUInt16BE(0) !== BINDING_SUCCESS) return null;
  if (!msg.subarray(8, 20).equals(txid)) return null;
  const mlen = msg.readUInt16BE(2);
  let off = 20;
  const end = 20 + mlen;
  let mapped = null;
  while (off + 4 <= end && off + 4 <= msg.length) {
    const atype = msg.readUInt16BE(off);
    const alen = msg.readUInt16BE(off + 2);
    const val = msg.subarray(off + 4, off + 4 + alen);
    if (atype === ATTR_XOR_MAPPED) mapped = decodeMapped(val, true);
    else if (atype === ATTR_MAPPED && !mapped) mapped = decodeMapped(val, false);
    off += 4 + alen + ((4 - (alen % 4)) % 4);
  }
  return mapped;
}

function parseServer(spec) {
  const parts = spec.split(':');
  return parts.length === 2 ? { host: parts[0], port: parseInt(parts[1], 10) }
                            : { host: spec, port: 3478 };
}

function parseArgs(argv) {
  const o = { timeout: 500, retries: 7 };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--server') o.server = argv[++i];
    else if (argv[i] === '--timeout') o.timeout = parseInt(argv[++i], 10);
    else if (argv[i] === '--retries') o.retries = parseInt(argv[++i], 10);
  }
  return o;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.server) {
    console.error('usage: node stun_client.js --server HOST:PORT [--timeout ms] [--retries n]');
    process.exit(2);
  }
  const { host, port } = parseServer(args.server);
  const sock = dgram.createSocket('udp4');
  const { buf, txid } = buildRequest();
  let attempt = 0;
  let rto = args.timeout;
  let timer = null;

  const done = (code) => { clearTimeout(timer); try { sock.close(); } catch (e) {} process.exit(code); };

  const send = () => {
    attempt++;
    if (attempt > args.retries) {
      console.error(`No STUN response from ${host}:${port} (UDP blocked or unreachable).`);
      done(1);
      return;
    }
    sock.send(buf); // socket is connected -> no port/host args
    timer = setTimeout(() => { rto = Math.min(rto * 2, 8000); send(); }, rto);
  };

  sock.on('message', (msg) => {
    const mapped = parseResponse(msg, txid);
    if (!mapped) return;
    clearTimeout(timer);
    const local = sock.address();
    console.log(`local address      : ${local.address}:${local.port}`);
    console.log(`server-reflexive   : ${mapped.ip}:${mapped.port}`);
    console.log(mapped.ip !== local.address
      ? '=> You appear to be behind NAT (reflexive IP != local IP).'
      : '=> No NAT detected (reflexive IP == local IP).');
    done(0);
  });
  sock.on('error', () => done(1));
  // connect to pin local address, then start sending
  sock.connect(port, host, () => send());
}

main();

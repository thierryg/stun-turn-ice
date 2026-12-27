/*
 * fwkit.js — reusable primitives for NAT/STUN and firewall-evasion detection.
 * Mirrors the Python/Go/Rust fwkit SDKs. Node built-ins only. Defensive by design.
 *
 *   const fwkit = require('./lib/fwkit');
 *   const { buf, txid } = fwkit.buildBindingRequest();
 *   const mapped = fwkit.parseBindingResponse(resp, txid);  // {ip, port} | null
 *   fwkit.shannonEntropy('abcd'); fwkit.beaconing([0,60,120]);
 */
'use strict';
const crypto = require('crypto');

const MAGIC_COOKIE = 0x2112a442;
const BINDING_REQUEST = 0x0001;
const BINDING_SUCCESS = 0x0101;
const ATTR_MAPPED = 0x0001;
const ATTR_XOR_MAPPED = 0x0020;
const FAMILY_IPV4 = 0x01;

function buildBindingRequest(txid) {
  txid = txid || crypto.randomBytes(12);
  const buf = Buffer.alloc(20);
  buf.writeUInt16BE(BINDING_REQUEST, 0);
  buf.writeUInt32BE(MAGIC_COOKIE, 4);
  txid.copy(buf, 8);
  return { buf, txid };
}

function ipToInt(ip) {
  const p = ip.split('.').map((x) => parseInt(x, 10));
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}
function intToIp(a) {
  return [(a >>> 24) & 255, (a >>> 16) & 255, (a >>> 8) & 255, a & 255].join('.');
}

function encodeMappedAttr(attrType, ip, port) {
  let p = port;
  let a = ipToInt(ip);
  if (attrType === ATTR_XOR_MAPPED) { p ^= (MAGIC_COOKIE >> 16) & 0xffff; a = (a ^ MAGIC_COOKIE) >>> 0; }
  const val = Buffer.alloc(8);
  val.writeUInt8(FAMILY_IPV4, 1);
  val.writeUInt16BE(p & 0xffff, 2);
  val.writeUInt32BE(a, 4);
  const out = Buffer.alloc(4 + val.length);
  out.writeUInt16BE(attrType, 0);
  out.writeUInt16BE(val.length, 2);
  val.copy(out, 4);
  return out;
}

function buildBindingSuccess(txid, ip, port) {
  const attrs = Buffer.concat([
    encodeMappedAttr(ATTR_XOR_MAPPED, ip, port),
    encodeMappedAttr(ATTR_MAPPED, ip, port),
  ]);
  const h = Buffer.alloc(20);
  h.writeUInt16BE(BINDING_SUCCESS, 0);
  h.writeUInt16BE(attrs.length, 2);
  h.writeUInt32BE(MAGIC_COOKIE, 4);
  txid.copy(h, 8);
  return Buffer.concat([h, attrs]);
}

function parseBindingResponse(msg, txid) {
  if (msg.length < 20 || msg.readUInt16BE(0) !== BINDING_SUCCESS) return null;
  if (!msg.subarray(8, 20).equals(txid)) return null;
  const mlen = msg.readUInt16BE(2);
  let off = 20;
  const end = 20 + mlen;
  let mapped = null;
  while (off + 4 <= end && off + 4 <= msg.length) {
    const atype = msg.readUInt16BE(off);
    const alen = msg.readUInt16BE(off + 2);
    const v = msg.subarray(off + 4, off + 4 + alen);
    if (v.length >= 8 && v[1] === FAMILY_IPV4) {
      const xor = atype === ATTR_XOR_MAPPED;
      if (atype === ATTR_XOR_MAPPED || (atype === ATTR_MAPPED && !mapped)) {
        let port = v.readUInt16BE(2);
        let addr = v.readUInt32BE(4);
        if (xor) { port ^= (MAGIC_COOKIE >> 16) & 0xffff; addr = (addr ^ MAGIC_COOKIE) >>> 0; }
        mapped = { ip: intToIp(addr), port };
      }
    }
    off += 4 + alen + ((4 - (alen % 4)) % 4);
  }
  return mapped;
}

function shannonEntropy(s) {
  if (!s || !s.length) return 0;
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  const n = s.length;
  let h = 0;
  for (const k in freq) { const p = freq[k] / n; h -= p * Math.log2(p); }
  return h;
}

function beaconing(timestamps, jitterCV = 0.25) {
  if (timestamps.length < 3) return { isBeacon: false, mean: 0, cv: Infinity };
  const t = timestamps.slice().sort((a, b) => a - b);
  const iv = [];
  for (let i = 1; i < t.length; i++) iv.push(t[i] - t[i - 1]);
  const mean = iv.reduce((s, x) => s + x, 0) / iv.length;
  if (mean <= 0) return { isBeacon: false, mean, cv: Infinity };
  const variance = iv.reduce((s, x) => s + (x - mean) ** 2, 0) / Math.max(iv.length - 1, 1);
  const cv = Math.sqrt(variance) / mean;
  return { isBeacon: cv <= jitterCV, mean, cv };
}

function firewallVerdict(open, closed, filtered) {
  if (filtered === 0 && closed > 0) return 'no dropping firewall (closed ports return RST)';
  if (filtered > 0 && closed === 0) return 'DROP-policy firewall (non-open ports silently dropped)';
  if (filtered > 0 && closed > 0) return 'selective firewall (mix of RST and drops)';
  return 'inconclusive';
}

module.exports = {
  MAGIC_COOKIE, BINDING_REQUEST, BINDING_SUCCESS,
  buildBindingRequest, encodeMappedAttr, buildBindingSuccess, parseBindingResponse,
  shannonEntropy, beaconing, firewallVerdict,
};

#!/usr/bin/env node
/*
 * http_tunnel_detector.js — flag HTTP(S) tunneling / covert channels (offline).
 * Module 08/09/17. Standard library only.
 *
 * Reads TLS/HTTP flow records (JSON Lines) and scores destinations that look like
 * a tunnel or C2 channel: SNI/Host mismatch (domain fronting), rare/low-reputation
 * SNI, long-lived high-volume "TLS" flows, JA3 that does not match the claimed
 * client, and regular beaconing.
 *
 * Input: one JSON object per line (JSONL). Recognized fields (all optional except
 * ts + dest_ip):
 *   { "ts": 1700000000, "src_ip": "...", "dest_ip": "...", "dest_port": 443,
 *     "sni": "cdn.example.com", "http_host": "hidden.example.net",
 *     "ja3": "e7d705a3...", "expected_ja3": ["<browser fp>", ...],
 *     "bytes_out": 1200, "bytes_in": 900, "duration": 3.2 }
 *
 * Produce such a file from Zeek/Suricata EVE with jq, or synthesize for the lab.
 *
 * Usage:
 *   node http_tunnel_detector.js flows.jsonl
 *   cat flows.jsonl | node http_tunnel_detector.js --json
 */
'use strict';
const fs = require('fs');

function readInput(path) {
  const data = path && path !== '-'
    ? fs.readFileSync(path, 'utf8')
    : fs.readFileSync(0, 'utf8');
  const recs = [];
  for (const line of data.split('\n')) {
    const s = line.trim();
    if (!s || s.startsWith('#')) continue;
    try { recs.push(JSON.parse(s)); } catch (e) { /* skip bad line */ }
  }
  return recs;
}

// Shannon entropy over the characters of a string (0..~5.x for hostnames).
function entropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  const n = str.length;
  let h = 0;
  for (const k in freq) { const p = freq[k] / n; h -= p * Math.log2(p); }
  return h;
}

function registrable(host) {
  if (!host) return '';
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  return labels.length >= 2 ? labels.slice(-2).join('.') : host.toLowerCase();
}

function analyze(recs, opts) {
  const byDest = new Map();
  for (const r of recs) {
    if (!r.dest_ip) continue;
    const key = `${r.src_ip || '?'} -> ${r.dest_ip}:${r.dest_port || 443}`;
    if (!byDest.has(key)) {
      byDest.set(key, { key, n: 0, times: [], bytesOut: 0, bytesIn: 0,
        snis: new Set(), mismatches: 0, badJa3: 0, highEntropySni: 0, maxDur: 0 });
    }
    const a = byDest.get(key);
    a.n++;
    if (typeof r.ts === 'number') a.times.push(r.ts);
    a.bytesOut += r.bytes_out || 0;
    a.bytesIn += r.bytes_in || 0;
    a.maxDur = Math.max(a.maxDur, r.duration || 0);
    if (r.sni) {
      a.snis.add(r.sni);
      if (entropy(r.sni.split('.')[0] || '') >= opts.entropy) a.highEntropySni++;
    }
    if (r.sni && r.http_host && registrable(r.sni) !== registrable(r.http_host)) {
      a.mismatches++; // domain fronting signal
    }
    if (r.ja3 && Array.isArray(r.expected_ja3) && r.expected_ja3.length &&
        !r.expected_ja3.includes(r.ja3)) {
      a.badJa3++;
    }
  }

  const findings = [];
  for (const a of byDest.values()) {
    const reasons = [];
    if (a.mismatches > 0) reasons.push(`SNI/Host mismatch x${a.mismatches} (domain fronting)`);
    if (a.badJa3 > 0) reasons.push(`JA3 does not match expected client x${a.badJa3}`);
    if (a.highEntropySni > 0) reasons.push(`high-entropy SNI label x${a.highEntropySni}`);
    if (a.maxDur >= opts.longFlow) reasons.push(`long-lived flow (${a.maxDur}s)`);
    if (a.bytesOut > 0 && a.bytesIn / a.bytesOut >= 10 && a.n >= opts.minEvents)
      reasons.push(`asymmetric bytes in/out=${(a.bytesIn / a.bytesOut).toFixed(1)}`);

    // beaconing
    if (a.times.length >= opts.minEvents) {
      const t = a.times.slice().sort((x, y) => x - y);
      const iv = [];
      for (let i = 1; i < t.length; i++) iv.push(t[i] - t[i - 1]);
      const mean = iv.reduce((s, x) => s + x, 0) / iv.length;
      const variance = iv.reduce((s, x) => s + (x - mean) ** 2, 0) / Math.max(iv.length - 1, 1);
      const cv = mean > 0 ? Math.sqrt(variance) / mean : Infinity;
      if (mean > 0 && cv <= opts.jitter)
        reasons.push(`regular beaconing ~${mean.toFixed(1)}s (CV=${cv.toFixed(2)})`);
    }

    if (reasons.length) {
      const score = Math.min(100, reasons.length * 25);
      findings.push({ flow: a.key, events: a.n, unique_sni: a.snis.size, score, reasons });
    }
  }
  findings.sort((x, y) => y.score - x.score);
  return findings;
}

function parseArgs(argv) {
  const o = { json: false, entropy: 3.5, longFlow: 1800, minEvents: 5, jitter: 0.25, path: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') o.json = true;
    else if (a === '--entropy') o.entropy = parseFloat(argv[++i]);
    else if (a === '--long-flow') o.longFlow = parseFloat(argv[++i]);
    else if (a === '--min-events') o.minEvents = parseInt(argv[++i], 10);
    else if (a === '--jitter') o.jitter = parseFloat(argv[++i]);
    else if (a === '-h' || a === '--help') o.help = true;
    else o.path = a;
  }
  return o;
}

function main() {
  const o = parseArgs(process.argv.slice(2));
  if (o.help) {
    console.error('usage: node http_tunnel_detector.js [--json] [--entropy H] [--long-flow S] [--min-events N] [--jitter R] [flows.jsonl]');
    process.exit(0);
  }
  const recs = readInput(o.path);
  const findings = analyze(recs, o);
  if (o.json) {
    console.log(JSON.stringify(findings, null, 2));
  } else if (!findings.length) {
    console.log(`No suspicious HTTP(S) flows among ${recs.length} records.`);
  } else {
    console.log(`Suspicious HTTP(S) flows (${findings.length}) from ${recs.length} records:\n`);
    for (const f of findings) {
      console.log(`[${String(f.score).padStart(3)}] ${f.flow}  (events=${f.events}, SNIs=${f.unique_sni})`);
      for (const r of f.reasons) console.log(`        - ${r}`);
    }
  }
  process.exit(findings.length ? 1 : 0);
}

main();

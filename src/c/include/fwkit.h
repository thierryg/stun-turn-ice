/*
 * fwkit.h — header-only library of reusable primitives for NAT/STUN and
 * firewall-evasion detection (C11). Mirrors the Python/Go/Rust/Node fwkit SDKs.
 * Defensive by design. Include this header; no separate .c needed.
 */
#ifndef FWKIT_H
#define FWKIT_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <math.h>
#include <arpa/inet.h>

#define FWKIT_MAGIC_COOKIE     0x2112A442u
#define FWKIT_BINDING_REQUEST  0x0001u
#define FWKIT_BINDING_SUCCESS  0x0101u
#define FWKIT_ATTR_MAPPED      0x0001u
#define FWKIT_ATTR_XOR_MAPPED  0x0020u

/* Build a 20-byte Binding Request into out[20]; caller provides 12-byte txid. */
static inline void fwkit_build_request(uint8_t out[20], const uint8_t txid[12]) {
    memset(out, 0, 20);
    uint16_t t = htons(FWKIT_BINDING_REQUEST); memcpy(out, &t, 2);
    uint32_t mc = htonl(FWKIT_MAGIC_COOKIE); memcpy(out + 4, &mc, 4);
    memcpy(out + 8, txid, 12);
}

/* Append a (XOR-)MAPPED-ADDRESS attr; returns new write pointer. */
static inline uint8_t *fwkit_put_mapped(uint8_t *p, uint16_t atype,
                                        uint32_t addr_h, uint16_t port_h) {
    uint16_t port = port_h; uint32_t addr = addr_h;
    if (atype == FWKIT_ATTR_XOR_MAPPED) { port ^= (FWKIT_MAGIC_COOKIE >> 16); addr ^= FWKIT_MAGIC_COOKIE; }
    uint16_t at = htons(atype), al = htons(8);
    memcpy(p, &at, 2); p += 2; memcpy(p, &al, 2); p += 2;
    *p++ = 0; *p++ = 0x01;
    uint16_t pn = htons(port); memcpy(p, &pn, 2); p += 2;
    uint32_t an = htonl(addr); memcpy(p, &an, 4); p += 4;
    return p;
}

/* Parse a Binding Success; on success fill addr_h and port_h (host order), ret 1. */
static inline int fwkit_parse_response(const uint8_t *pkt, size_t n,
                                       const uint8_t txid[12],
                                       uint32_t *addr_h, uint16_t *port_h) {
    if (n < 20) return 0;
    uint16_t mtype; memcpy(&mtype, pkt, 2); mtype = ntohs(mtype);
    if (mtype != FWKIT_BINDING_SUCCESS) return 0;
    if (memcmp(pkt + 8, txid, 12) != 0) return 0;
    uint16_t mlen; memcpy(&mlen, pkt + 2, 2); mlen = ntohs(mlen);
    size_t off = 20, end = 20 + mlen; int have = 0;
    while (off + 4 <= end && off + 4 <= n) {
        uint16_t atype, alen;
        memcpy(&atype, pkt + off, 2); atype = ntohs(atype);
        memcpy(&alen, pkt + off + 2, 2); alen = ntohs(alen);
        const uint8_t *v = pkt + off + 4;
        if (alen >= 8 && v[1] == 0x01 &&
            (atype == FWKIT_ATTR_XOR_MAPPED || (atype == FWKIT_ATTR_MAPPED && !have))) {
            uint16_t p; uint32_t a;
            memcpy(&p, v + 2, 2); p = ntohs(p);
            memcpy(&a, v + 4, 4); a = ntohl(a);
            if (atype == FWKIT_ATTR_XOR_MAPPED) { p ^= (FWKIT_MAGIC_COOKIE >> 16); a ^= FWKIT_MAGIC_COOKIE; }
            *port_h = p; *addr_h = a; have = 1;
        }
        off += 4 + alen + ((4 - alen % 4) % 4);
    }
    return have;
}

/* Shannon entropy (bits/symbol) over a byte buffer. */
static inline double fwkit_shannon_entropy(const uint8_t *data, size_t len) {
    if (!len) return 0.0;
    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) counts[data[i]]++;
    double h = 0.0, n = (double)len;
    for (int i = 0; i < 256; i++) if (counts[i]) {
        double p = counts[i] / n; h -= p * log2(p);
    }
    return h;
}

/* Firewall verdict from port-state counts. */
static inline const char *fwkit_firewall_verdict(int open, int closed, int filtered) {
    (void)open;
    if (filtered == 0 && closed > 0) return "no dropping firewall (closed ports return RST)";
    if (filtered > 0 && closed == 0) return "DROP-policy firewall (non-open ports silently dropped)";
    if (filtered > 0 && closed > 0) return "selective firewall (mix of RST and drops)";
    return "inconclusive";
}

#endif /* FWKIT_H */

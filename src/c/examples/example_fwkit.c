/* Example: use the header-only fwkit.h library (codec round-trip + detection).
 * Build: cc -std=c11 -O2 -Wall -Wextra -I../include -lm -o /tmp/ex example_fwkit.c
 *   (the repo Makefile builds this as bin/example_fwkit) */
#include "fwkit.h"
#include <stdio.h>

int main(void) {
    uint8_t txid[12];
    for (int i = 0; i < 12; i++) txid[i] = (uint8_t)(i + 1);

    /* Build a request, then a success reflecting 203.0.113.7:40000, parse it. */
    uint8_t req[20];
    fwkit_build_request(req, txid);

    uint8_t resp[64];
    uint16_t t = htons(FWKIT_BINDING_SUCCESS); memcpy(resp, &t, 2);
    uint32_t mc = htonl(FWKIT_MAGIC_COOKIE); memcpy(resp + 4, &mc, 4);
    memcpy(resp + 8, txid, 12);
    uint8_t *p = resp + 20;
    uint32_t ip = ntohl(inet_addr("203.0.113.7"));
    p = fwkit_put_mapped(p, FWKIT_ATTR_XOR_MAPPED, ip, 40000);
    p = fwkit_put_mapped(p, FWKIT_ATTR_MAPPED, ip, 40000);
    uint16_t al = htons((uint16_t)(p - (resp + 20))); memcpy(resp + 2, &al, 2);

    uint32_t addr; uint16_t port;
    if (fwkit_parse_response(resp, (size_t)(p - resp), txid, &addr, &port)) {
        struct in_addr a; a.s_addr = htonl(addr);
        printf("codec round-trip  : %s:%u\n", inet_ntoa(a), port);
    }

    const uint8_t low[] = "aaaaaaaa";
    const uint8_t hi[]  = "a1b2c3d4e5f6";
    printf("entropy(low)      : %.2f\n", fwkit_shannon_entropy(low, 8));
    printf("entropy(hi)       : %.2f\n", fwkit_shannon_entropy(hi, 12));
    printf("fw verdict(1,0,5) : %s\n", fwkit_firewall_verdict(1, 0, 5));
    return 0;
}

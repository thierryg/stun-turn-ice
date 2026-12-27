/*
 * stun_client.c — minimal STUN client (RFC 5389 Binding), C11, UDP sockets.
 * Mirrors src/python/stun/stun_client.py. Sends a Binding Request and prints the
 * server-reflexive address from XOR-MAPPED-ADDRESS (fallback MAPPED-ADDRESS),
 * with retransmission backoff.
 *
 * Build: make      (cc -std=c11 -O2 -Wall -Wextra -o bin/stun_client stun/stun_client.c)
 * Usage: ./bin/stun_client <host> <port> [timeout_ms=500] [retries=7]
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

#define MAGIC_COOKIE     0x2112A442u
#define BINDING_REQUEST  0x0001u
#define BINDING_SUCCESS  0x0101u
#define ATTR_MAPPED      0x0001u
#define ATTR_XOR_MAPPED  0x0020u

static int decode_mapped(const uint8_t *v, int len, int xor_, uint32_t *addr, uint16_t *port) {
    if (len < 8 || v[1] != 0x01) return 0;
    uint16_t p; uint32_t a;
    memcpy(&p, v + 2, 2); p = ntohs(p);
    memcpy(&a, v + 4, 4); a = ntohl(a);
    if (xor_) { p ^= (MAGIC_COOKIE >> 16); a ^= MAGIC_COOKIE; }
    *port = p; *addr = a;
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <host> <port> [timeout_ms=500] [retries=7]\n", argv[0]);
        return 2;
    }
    const char *host = argv[1];
    int port = atoi(argv[2]);
    int timeout_ms = argc > 3 ? atoi(argv[3]) : 500;
    int retries = argc > 4 ? atoi(argv[4]) : 7;

    struct sockaddr_in srv = {0};
    srv.sin_family = AF_INET;
    srv.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &srv.sin_addr) != 1) {
        fprintf(stderr, "error: invalid IPv4 host '%s'\n", host); return 2;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    if (connect(fd, (struct sockaddr *)&srv, sizeof srv) < 0) { perror("connect"); return 1; }

    struct sockaddr_in local; socklen_t ll = sizeof local;
    getsockname(fd, (struct sockaddr *)&local, &ll);

    /* Build Binding Request with a pseudo-random transaction id. */
    uint8_t req[20] = {0};
    uint16_t t = htons(BINDING_REQUEST); memcpy(req, &t, 2);
    uint32_t mc = htonl(MAGIC_COOKIE); memcpy(req + 4, &mc, 4);
    struct timeval seed; gettimeofday(&seed, NULL);
    srand((unsigned)(seed.tv_sec ^ seed.tv_usec ^ (long)getpid()));
    for (int i = 0; i < 12; i++) req[8 + i] = (uint8_t)(rand() & 0xff);

    int rto = timeout_ms;
    uint8_t buf[2048];
    for (int attempt = 0; attempt < retries; attempt++) {
        struct timeval tv = { rto / 1000, (rto % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (send(fd, req, sizeof req, 0) < 0) { perror("send"); break; }
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0) { rto = rto * 2 > 8000 ? 8000 : rto * 2; continue; }
        if (n < 20) continue;
        uint16_t mtype; memcpy(&mtype, buf, 2); mtype = ntohs(mtype);
        if (mtype != BINDING_SUCCESS) continue;
        if (memcmp(buf + 8, req + 8, 12) != 0) continue; /* txid match */
        uint16_t mlen; memcpy(&mlen, buf + 2, 2); mlen = ntohs(mlen);
        size_t off = 20, end = 20 + mlen;
        uint32_t addr = 0; uint16_t rport = 0; int have = 0;
        while (off + 4 <= end && off + 4 <= (size_t)n) {
            uint16_t atype, alen;
            memcpy(&atype, buf + off, 2); atype = ntohs(atype);
            memcpy(&alen, buf + off + 2, 2); alen = ntohs(alen);
            const uint8_t *val = buf + off + 4;
            if (atype == ATTR_XOR_MAPPED) have = decode_mapped(val, alen, 1, &addr, &rport);
            else if (atype == ATTR_MAPPED && !have) have = decode_mapped(val, alen, 0, &addr, &rport);
            off += 4 + alen + ((4 - alen % 4) % 4);
        }
        if (have) {
            struct in_addr ra; ra.s_addr = htonl(addr);
            char rip[INET_ADDRSTRLEN], lip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ra, rip, sizeof rip);
            inet_ntop(AF_INET, &local.sin_addr, lip, sizeof lip);
            printf("local address      : %s:%u\n", lip, ntohs(local.sin_port));
            printf("server-reflexive   : %s:%u\n", rip, rport);
            printf(strcmp(rip, lip) != 0
                   ? "=> You appear to be behind NAT (reflexive IP != local IP).\n"
                   : "=> No NAT detected (reflexive IP == local IP).\n");
            close(fd);
            return 0;
        }
    }
    fprintf(stderr, "No STUN response from %s:%d (UDP blocked or unreachable).\n", host, port);
    close(fd);
    return 1;
}

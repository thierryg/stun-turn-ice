/*
 * stun_server.c — minimal STUN server (RFC 5389 Binding), C11, UDP sockets.
 * Mirrors src/python/stun/stun_server.py. Replies to Binding Requests with a
 * Binding Success carrying XOR-MAPPED-ADDRESS + MAPPED-ADDRESS (IPv4).
 *
 * Educational/lab use (no auth, no TURN). No raw sockets -> no root required.
 * Build: make      (cc -std=c11 -O2 -Wall -Wextra -o bin/stun_server stun/stun_server.c)
 * Usage: ./bin/stun_server [port=3478] [-v]
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define MAGIC_COOKIE     0x2112A442u
#define BINDING_REQUEST  0x0001u
#define BINDING_SUCCESS  0x0101u
#define ATTR_MAPPED      0x0001u
#define ATTR_XOR_MAPPED  0x0020u
#define FAMILY_IPV4      0x01u

/* Append a (XOR-)MAPPED-ADDRESS attribute (IPv4) at *p; return new write ptr. */
static uint8_t *put_mapped(uint8_t *p, uint16_t atype, uint32_t addr_h, uint16_t port_h) {
    uint16_t port = port_h;
    uint32_t addr = addr_h;
    if (atype == ATTR_XOR_MAPPED) { port ^= (MAGIC_COOKIE >> 16); addr ^= MAGIC_COOKIE; }
    uint16_t at = htons(atype), al = htons(8);
    memcpy(p, &at, 2); p += 2;
    memcpy(p, &al, 2); p += 2;
    *p++ = 0; *p++ = FAMILY_IPV4;
    uint16_t pn = htons(port); memcpy(p, &pn, 2); p += 2;
    uint32_t an = htonl(addr); memcpy(p, &an, 4); p += 4;
    return p;
}

int main(int argc, char **argv) {
    int port = 3478, verbose = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) verbose = 1;
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stderr, "usage: %s [port=3478] [-v]\n", argv[0]); return 0;
        } else port = atoi(argv[i]);
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    int yes = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

    struct sockaddr_in me = {0};
    me.sin_family = AF_INET;
    me.sin_addr.s_addr = htonl(INADDR_ANY);
    me.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&me, sizeof me) < 0) { perror("bind"); close(fd); return 1; }
    printf("STUN server listening on 0.0.0.0:%d (UDP). Ctrl-C to stop.\n", port);
    fflush(stdout);

    uint8_t buf[2048];
    for (;;) {
        struct sockaddr_in cli; socklen_t cl = sizeof cli;
        ssize_t n = recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&cli, &cl);
        if (n < 20) continue;
        uint16_t mtype; uint32_t cookie;
        memcpy(&mtype, buf, 2); mtype = ntohs(mtype);
        memcpy(&cookie, buf + 4, 4); cookie = ntohl(cookie);
        if (mtype != BINDING_REQUEST || cookie != MAGIC_COOKIE) {
            if (verbose) printf("  ignore non-binding/%zdB\n", n);
            continue;
        }
        uint8_t resp[64];
        /* header */
        uint16_t t = htons(BINDING_SUCCESS); memcpy(resp, &t, 2);
        /* length filled after attrs */
        uint32_t mc = htonl(MAGIC_COOKIE); memcpy(resp + 4, &mc, 4);
        memcpy(resp + 8, buf + 8, 12); /* txid */
        uint8_t *p = resp + 20;
        uint32_t addr_h = ntohl(cli.sin_addr.s_addr);
        uint16_t port_h = ntohs(cli.sin_port);
        p = put_mapped(p, ATTR_XOR_MAPPED, addr_h, port_h);
        p = put_mapped(p, ATTR_MAPPED, addr_h, port_h);
        uint16_t attrs_len = (uint16_t)(p - (resp + 20));
        uint16_t al = htons(attrs_len); memcpy(resp + 2, &al, 2);
        sendto(fd, resp, (size_t)(p - resp), 0, (struct sockaddr *)&cli, cl);
        if (verbose) {
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &cli.sin_addr, ip, sizeof ip);
            printf("  bound %s:%u -> replied XOR-MAPPED-ADDRESS\n", ip, port_h);
            fflush(stdout);
        }
    }
    close(fd);
    return 0;
}

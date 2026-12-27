/*
 * ttl_probe.c — ICMP TTL/hop probe (traceroute-style) for firewall-path discovery.
 * Module 01/06. Sends ICMP echo requests with increasing TTL and reports where
 * replies stop, which reveals filtering points on the path to a target.
 *
 * Requires raw sockets: run as root or with CAP_NET_RAW. AUTHORIZED LAB/OWNED
 * TARGETS ONLY — this crafts and sends packets.
 *
 * Build:  make            (or: cc -std=c11 -O2 -Wall -Wextra -o bin/ttl_probe ttl_probe.c)
 * Usage:  sudo ./bin/ttl_probe <target-ip> [max_ttl] [timeout_ms]
 *         sudo ./bin/ttl_probe 10.30.0.10 20 1000
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>
#include <sys/time.h>

static uint16_t checksum(const void *buf, size_t len) {
    const uint16_t *p = buf;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(const uint8_t *)p;
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (uint16_t)~sum;
}

static long ms_since(struct timeval *a) {
    struct timeval now;
    gettimeofday(&now, NULL);
    return (now.tv_sec - a->tv_sec) * 1000 + (now.tv_usec - a->tv_usec) / 1000;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        fprintf(stderr,
            "ttl_probe — ICMP TTL/hop probe (raw sockets, root required)\n"
            "usage: %s <target-ip> [max_ttl=30] [timeout_ms=1000]\n"
            "AUTHORIZED/OWNED TARGETS ONLY.\n", argv[0]);
        return argc < 2 ? 2 : 0;
    }

    const char *target = argv[1];
    int max_ttl = argc > 2 ? atoi(argv[2]) : 30;
    int timeout_ms = argc > 3 ? atoi(argv[3]) : 1000;
    if (max_ttl < 1 || max_ttl > 64) max_ttl = 30;

    struct in_addr dst;
    if (inet_pton(AF_INET, target, &dst) != 1) {
        fprintf(stderr, "error: invalid IPv4 target '%s'\n", target);
        return 2;
    }

    int sfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sfd < 0) {
        fprintf(stderr, "socket(RAW): %s (need root/CAP_NET_RAW)\n", strerror(errno));
        return 1;
    }

    struct sockaddr_in to = {0};
    to.sin_family = AF_INET;
    to.sin_addr = dst;

    printf("TTL probe to %s (max %d hops, %dms timeout)\n", target, max_ttl, timeout_ms);
    pid_t id = getpid() & 0xffff;
    int reached = 0;

    for (int ttl = 1; ttl <= max_ttl && !reached; ttl++) {
        if (setsockopt(sfd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) < 0) {
            fprintf(stderr, "setsockopt(TTL): %s\n", strerror(errno));
            break;
        }
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        setsockopt(sfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

        struct icmphdr req = {0};
        req.type = ICMP_ECHO;
        req.un.echo.id = htons(id);
        req.un.echo.sequence = htons(ttl);
        req.checksum = checksum(&req, sizeof req);

        struct timeval sent; gettimeofday(&sent, NULL);
        if (sendto(sfd, &req, sizeof req, 0, (struct sockaddr *)&to, sizeof to) < 0) {
            fprintf(stderr, "%2d  send error: %s\n", ttl, strerror(errno));
            continue;
        }

        char buf[1500];
        struct sockaddr_in from; socklen_t fl = sizeof from;
        ssize_t n = recvfrom(sfd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n < 0) {
            printf("%2d  *  (no reply — filtered or timed out)\n", ttl);
            continue;
        }
        struct iphdr *ip = (struct iphdr *)buf;
        size_t ihl = (size_t)ip->ihl * 4;
        if ((size_t)n < ihl + sizeof(struct icmphdr)) continue;
        struct icmphdr *ic = (struct icmphdr *)(buf + ihl);
        char ipstr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &from.sin_addr, ipstr, sizeof ipstr);
        long rtt = ms_since(&sent);

        if (ic->type == ICMP_TIME_EXCEEDED) {
            printf("%2d  %-15s  %ldms  (hop)\n", ttl, ipstr, rtt);
        } else if (ic->type == ICMP_ECHOREPLY) {
            printf("%2d  %-15s  %ldms  (TARGET reached)\n", ttl, ipstr, rtt);
            reached = 1;
        } else if (ic->type == ICMP_DEST_UNREACH) {
            printf("%2d  %-15s  %ldms  (dest-unreachable code=%d — likely firewall)\n",
                   ttl, ipstr, rtt, ic->code);
            if (ic->code == ICMP_PKT_FILTERED) reached = 1;
        } else {
            printf("%2d  %-15s  %ldms  (icmp type=%d)\n", ttl, ipstr, rtt, ic->type);
        }
    }

    if (!reached)
        printf("Target not reached: path likely filtered before the host.\n");
    close(sfd);
    return 0;
}

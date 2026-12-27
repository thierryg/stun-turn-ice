// stun_client.cpp — minimal STUN client (RFC 5389 Binding), C++23 + POSIX sockets.
// Mirrors src/python/stun/stun_client.py. Sends a Binding Request and prints the
// server-reflexive address from XOR-MAPPED-ADDRESS (fallback MAPPED-ADDRESS) with
// retransmission backoff.
//
// Build: make   (g++ -std=c++23 -O2 -Wall -Wextra -o bin/stun_client stun/stun_client.cpp)
// Usage: ./bin/stun_client <host> <port> [timeout_ms=500] [retries=7]
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <optional>
#include <random>
#include <string>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

namespace {
constexpr uint32_t MAGIC_COOKIE = 0x2112A442u;
constexpr uint16_t BINDING_REQUEST = 0x0001;
constexpr uint16_t BINDING_SUCCESS = 0x0101;
constexpr uint16_t ATTR_MAPPED = 0x0001;
constexpr uint16_t ATTR_XOR_MAPPED = 0x0020;

struct Mapped { uint32_t addr; uint16_t port; };

std::optional<Mapped> decode(const uint8_t* v, int len, bool xorit) {
    if (len < 8 || v[1] != 0x01) return std::nullopt;
    uint16_t port = (v[2] << 8) | v[3];
    uint32_t addr = (uint32_t(v[4]) << 24) | (uint32_t(v[5]) << 16) |
                    (uint32_t(v[6]) << 8) | v[7];
    if (xorit) { port ^= (MAGIC_COOKIE >> 16); addr ^= MAGIC_COOKIE; }
    return Mapped{addr, port};
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: " << argv[0] << " <host> <port> [timeout_ms=500] [retries=7]\n";
        return 2;
    }
    std::string host = argv[1];
    int port = std::stoi(argv[2]);
    int timeout_ms = argc > 3 ? std::stoi(argv[3]) : 500;
    int retries = argc > 4 ? std::stoi(argv[4]) : 7;

    sockaddr_in srv{};
    srv.sin_family = AF_INET;
    srv.sin_port = htons(static_cast<uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &srv.sin_addr) != 1) {
        std::cerr << "error: invalid IPv4 host '" << host << "'\n";
        return 2;
    }

    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&srv), sizeof srv) < 0) { perror("connect"); return 1; }

    sockaddr_in local{}; socklen_t ll = sizeof local;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &ll);

    std::array<uint8_t, 20> req{};
    req[0] = BINDING_REQUEST >> 8; req[1] = BINDING_REQUEST & 0xff;
    req[4] = (MAGIC_COOKIE >> 24) & 0xff; req[5] = (MAGIC_COOKIE >> 16) & 0xff;
    req[6] = (MAGIC_COOKIE >> 8) & 0xff;  req[7] = MAGIC_COOKIE & 0xff;
    std::random_device rd; std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);
    for (int i = 0; i < 12; ++i) req[8 + i] = static_cast<uint8_t>(dist(gen));

    int rto = timeout_ms;
    std::array<uint8_t, 2048> buf{};
    for (int attempt = 0; attempt < retries; ++attempt) {
        timeval tv{rto / 1000, (rto % 1000) * 1000};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        if (::send(fd, req.data(), req.size(), 0) < 0) { perror("send"); break; }
        ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        if (n < 20) { rto = std::min(rto * 2, 8000); continue; }
        uint16_t mtype = (buf[0] << 8) | buf[1];
        if (mtype != BINDING_SUCCESS) continue;
        if (std::memcmp(buf.data() + 8, req.data() + 8, 12) != 0) continue;
        uint16_t mlen = (buf[2] << 8) | buf[3];
        size_t off = 20, end = 20 + mlen;
        std::optional<Mapped> mapped;
        while (off + 4 <= end && off + 4 <= static_cast<size_t>(n)) {
            uint16_t atype = (buf[off] << 8) | buf[off + 1];
            uint16_t alen = (buf[off + 2] << 8) | buf[off + 3];
            const uint8_t* val = buf.data() + off + 4;
            if (atype == ATTR_XOR_MAPPED) mapped = decode(val, alen, true);
            else if (atype == ATTR_MAPPED && !mapped) mapped = decode(val, alen, false);
            off += 4 + alen + ((4 - alen % 4) % 4);
        }
        if (mapped) {
            in_addr ra{}; ra.s_addr = htonl(mapped->addr);
            char rip[INET_ADDRSTRLEN], lip[INET_ADDRSTRLEN];
            ::inet_ntop(AF_INET, &ra, rip, sizeof rip);
            ::inet_ntop(AF_INET, &local.sin_addr, lip, sizeof lip);
            std::cout << "local address      : " << lip << ":" << ntohs(local.sin_port) << "\n";
            std::cout << "server-reflexive   : " << rip << ":" << mapped->port << "\n";
            std::cout << (std::strcmp(rip, lip) != 0
                ? "=> You appear to be behind NAT (reflexive IP != local IP).\n"
                : "=> No NAT detected (reflexive IP == local IP).\n");
            ::close(fd);
            return 0;
        }
    }
    std::cerr << "No STUN response from " << host << ":" << port << " (UDP blocked or unreachable).\n";
    ::close(fd);
    return 1;
}

// stun_server.cpp — minimal STUN server (RFC 5389 Binding), C++23 + POSIX sockets.
// Mirrors src/python/stun/stun_server.py. Replies to Binding Requests with a
// Binding Success carrying XOR-MAPPED-ADDRESS + MAPPED-ADDRESS (IPv4).
//
// Educational/lab use (no auth, no TURN). UDP only -> no root required.
// Build: make   (g++ -std=c++23 -O2 -Wall -Wextra -o bin/stun_server stun/stun_server.cpp)
// Usage: ./bin/stun_server [port=3478] [-v]
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
constexpr uint32_t MAGIC_COOKIE = 0x2112A442u;
constexpr uint16_t BINDING_REQUEST = 0x0001;
constexpr uint16_t BINDING_SUCCESS = 0x0101;
constexpr uint16_t ATTR_MAPPED = 0x0001;
constexpr uint16_t ATTR_XOR_MAPPED = 0x0020;
constexpr uint8_t FAMILY_IPV4 = 0x01;

void put16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x >> 8); v.push_back(x & 0xff); }
void put32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xff); v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);  v.push_back(x & 0xff);
}

void append_mapped(std::vector<uint8_t>& v, uint16_t atype, uint32_t addr, uint16_t port) {
    if (atype == ATTR_XOR_MAPPED) { port ^= (MAGIC_COOKIE >> 16); addr ^= MAGIC_COOKIE; }
    put16(v, atype);
    put16(v, 8);
    v.push_back(0);
    v.push_back(FAMILY_IPV4);
    put16(v, port);
    put32(v, addr);
}
} // namespace

int main(int argc, char** argv) {
    int port = 3478;
    bool verbose = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-v") verbose = true;
        else if (a == "-h" || a == "--help") { std::cerr << "usage: " << argv[0] << " [port=3478] [-v]\n"; return 0; }
        else port = std::stoi(a);
    }

    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { perror("socket"); return 1; }
    int yes = 1; ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);

    sockaddr_in me{};
    me.sin_family = AF_INET;
    me.sin_addr.s_addr = htonl(INADDR_ANY);
    me.sin_port = htons(static_cast<uint16_t>(port));
    if (::bind(fd, reinterpret_cast<sockaddr*>(&me), sizeof me) < 0) { perror("bind"); ::close(fd); return 1; }
    std::cout << "STUN server listening on 0.0.0.0:" << port << " (UDP). Ctrl-C to stop.\n" << std::flush;

    std::array<uint8_t, 2048> buf{};
    for (;;) {
        sockaddr_in cli{}; socklen_t cl = sizeof cli;
        ssize_t n = ::recvfrom(fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&cli), &cl);
        if (n < 20) continue;
        uint16_t mtype = (buf[0] << 8) | buf[1];
        uint32_t cookie = (uint32_t(buf[4]) << 24) | (uint32_t(buf[5]) << 16) |
                          (uint32_t(buf[6]) << 8) | buf[7];
        if (mtype != BINDING_REQUEST || cookie != MAGIC_COOKIE) {
            if (verbose) std::cout << "  ignore non-binding/" << n << "B\n" << std::flush;
            continue;
        }
        uint32_t addr = ntohl(cli.sin_addr.s_addr);
        uint16_t rport = ntohs(cli.sin_port);
        std::vector<uint8_t> attrs;
        append_mapped(attrs, ATTR_XOR_MAPPED, addr, rport);
        append_mapped(attrs, ATTR_MAPPED, addr, rport);

        std::vector<uint8_t> msg;
        put16(msg, BINDING_SUCCESS);
        put16(msg, static_cast<uint16_t>(attrs.size()));
        put32(msg, MAGIC_COOKIE);
        msg.insert(msg.end(), buf.begin() + 8, buf.begin() + 20); // txid
        msg.insert(msg.end(), attrs.begin(), attrs.end());

        ::sendto(fd, msg.data(), msg.size(), 0, reinterpret_cast<sockaddr*>(&cli), cl);
        if (verbose) {
            char ip[INET_ADDRSTRLEN];
            ::inet_ntop(AF_INET, &cli.sin_addr, ip, sizeof ip);
            std::cout << "  bound " << ip << ":" << rport << " -> replied XOR-MAPPED-ADDRESS\n" << std::flush;
        }
    }
}

// Example: use the header-only fwkit.hpp library (codec round-trip + detection).
#include "fwkit.hpp"
#include <array>
#include <cstdio>
#include <vector>

int main() {
    std::array<uint8_t, 12> txid{};
    for (int i = 0; i < 12; ++i) txid[i] = static_cast<uint8_t>(i + 1);

    uint32_t ip = (203u << 24) | (0u << 16) | (113u << 8) | 7u; // 203.0.113.7
    auto resp = fwkit::build_success(txid, ip, 40000);
    auto m = fwkit::parse_response(resp, txid);
    if (m) {
        std::printf("codec round-trip  : %u.%u.%u.%u:%u\n",
                    (m->addr >> 24) & 255, (m->addr >> 16) & 255,
                    (m->addr >> 8) & 255, m->addr & 255, m->port);
    }

    std::array<uint8_t, 8> low{'a','a','a','a','a','a','a','a'};
    std::array<uint8_t, 12> hi{'a','1','b','2','c','3','d','4','e','5','f','6'};
    std::printf("entropy(low)      : %.2f\n", fwkit::shannon_entropy(low));
    std::printf("entropy(hi)       : %.2f\n", fwkit::shannon_entropy(hi));

    std::vector<double> beacon;
    for (int i = 0; i < 10; ++i) beacon.push_back(i * 60.0);
    auto b = fwkit::beaconing(beacon);
    std::printf("beacon            : is=%d mean=%.1f cv=%.2f\n", b.is_beacon, b.mean, b.cv);
    std::printf("fw verdict(1,0,5) : %s\n", std::string(fwkit::firewall_verdict(1, 0, 5)).c_str());
    return 0;
}

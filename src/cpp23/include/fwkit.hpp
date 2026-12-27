// fwkit.hpp — header-only C++23 library of reusable primitives for NAT/STUN and
// firewall-evasion detection. Mirrors the Python/Go/Rust/Node fwkit SDKs.
// Defensive by design.
#ifndef FWKIT_HPP
#define FWKIT_HPP

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace fwkit {

inline constexpr uint32_t MAGIC_COOKIE = 0x2112A442u;
inline constexpr uint16_t BINDING_REQUEST = 0x0001;
inline constexpr uint16_t BINDING_SUCCESS = 0x0101;
inline constexpr uint16_t ATTR_MAPPED = 0x0001;
inline constexpr uint16_t ATTR_XOR_MAPPED = 0x0020;

struct Mapped { uint32_t addr; uint16_t port; };

namespace detail {
inline void put16(std::vector<uint8_t>& v, uint16_t x) { v.push_back(x >> 8); v.push_back(x & 0xff); }
inline void put32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xff); v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);  v.push_back(x & 0xff);
}
inline uint16_t rd16(std::span<const uint8_t> b, size_t o) { return (uint16_t(b[o]) << 8) | b[o + 1]; }
inline uint32_t rd32(std::span<const uint8_t> b, size_t o) {
    return (uint32_t(b[o]) << 24) | (uint32_t(b[o + 1]) << 16) | (uint32_t(b[o + 2]) << 8) | b[o + 3];
}
inline void append_mapped(std::vector<uint8_t>& v, uint16_t atype, uint32_t addr, uint16_t port) {
    if (atype == ATTR_XOR_MAPPED) { port ^= (MAGIC_COOKIE >> 16); addr ^= MAGIC_COOKIE; }
    put16(v, atype); put16(v, 8);
    v.push_back(0); v.push_back(0x01);
    put16(v, port); put32(v, addr);
}
} // namespace detail

inline std::vector<uint8_t> build_request(std::span<const uint8_t, 12> txid) {
    std::vector<uint8_t> m;
    detail::put16(m, BINDING_REQUEST);
    detail::put16(m, 0);
    detail::put32(m, MAGIC_COOKIE);
    m.insert(m.end(), txid.begin(), txid.end());
    return m;
}

inline std::vector<uint8_t> build_success(std::span<const uint8_t> txid, uint32_t addr, uint16_t port) {
    std::vector<uint8_t> attrs;
    detail::append_mapped(attrs, ATTR_XOR_MAPPED, addr, port);
    detail::append_mapped(attrs, ATTR_MAPPED, addr, port);
    std::vector<uint8_t> m;
    detail::put16(m, BINDING_SUCCESS);
    detail::put16(m, static_cast<uint16_t>(attrs.size()));
    detail::put32(m, MAGIC_COOKIE);
    m.insert(m.end(), txid.begin(), txid.begin() + 12);
    m.insert(m.end(), attrs.begin(), attrs.end());
    return m;
}

inline std::optional<Mapped> parse_response(std::span<const uint8_t> pkt, std::span<const uint8_t, 12> txid) {
    if (pkt.size() < 20 || detail::rd16(pkt, 0) != BINDING_SUCCESS) return std::nullopt;
    if (!std::equal(txid.begin(), txid.end(), pkt.begin() + 8)) return std::nullopt;
    size_t mlen = detail::rd16(pkt, 2);
    size_t off = 20, end = std::min(size_t(20 + mlen), pkt.size());
    std::optional<Mapped> found;
    while (off + 4 <= end) {
        uint16_t atype = detail::rd16(pkt, off);
        uint16_t alen = detail::rd16(pkt, off + 2);
        size_t vs = off + 4;
        if (vs + 8 <= pkt.size() && pkt[vs + 1] == 0x01 &&
            (atype == ATTR_XOR_MAPPED || (atype == ATTR_MAPPED && !found))) {
            uint16_t port = detail::rd16(pkt, vs + 2);
            uint32_t addr = detail::rd32(pkt, vs + 4);
            if (atype == ATTR_XOR_MAPPED) { port ^= (MAGIC_COOKIE >> 16); addr ^= MAGIC_COOKIE; }
            found = Mapped{addr, port};
        }
        off += 4 + alen + ((4 - alen % 4) % 4);
    }
    return found;
}

// ---- detection primitives ----

inline double shannon_entropy(std::span<const uint8_t> data) {
    if (data.empty()) return 0.0;
    std::array<size_t, 256> counts{};
    for (uint8_t b : data) counts[b]++;
    double h = 0.0, n = static_cast<double>(data.size());
    for (size_t c : counts) if (c) { double p = c / n; h -= p * std::log2(p); }
    return h;
}

struct Beacon { bool is_beacon; double mean; double cv; };

inline Beacon beaconing(std::span<const double> ts, double jitter_cv = 0.25) {
    if (ts.size() < 3) return {false, 0.0, std::numeric_limits<double>::infinity()};
    std::vector<double> s(ts.begin(), ts.end());
    std::sort(s.begin(), s.end());
    std::vector<double> iv;
    for (size_t i = 1; i < s.size(); ++i) iv.push_back(s[i] - s[i - 1]);
    double mean = 0; for (double x : iv) mean += x; mean /= iv.size();
    if (mean <= 0) return {false, mean, std::numeric_limits<double>::infinity()};
    double var = 0; for (double x : iv) var += (x - mean) * (x - mean);
    if (iv.size() > 1) var /= (iv.size() - 1);
    double cv = std::sqrt(var) / mean;
    return {cv <= jitter_cv, mean, cv};
}

inline std::string_view firewall_verdict(int open, int closed, int filtered) {
    (void)open;
    if (filtered == 0 && closed > 0) return "no dropping firewall (closed ports return RST)";
    if (filtered > 0 && closed == 0) return "DROP-policy firewall (non-open ports silently dropped)";
    if (filtered > 0 && closed > 0) return "selective firewall (mix of RST and drops)";
    return "inconclusive";
}

} // namespace fwkit

#endif // FWKIT_HPP

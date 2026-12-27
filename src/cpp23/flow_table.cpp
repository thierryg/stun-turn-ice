// flow_table.cpp — a conntrack-style stateful-inspection simulator (C++23).
// Module 04/05/06. Reads a stream of packet records and maintains a connection
// state table (NEW / ESTABLISHED / RELATED / INVALID), exactly the logic a
// stateful firewall uses. Demonstrates why FIN/NULL/XMAS/ACK scans are dropped:
// packets with no matching established flow are classified INVALID.
//
// Build:  make           (or: g++ -std=c++23 -O2 -Wall -Wextra -o bin/flow_table flow_table.cpp)
// Input:  CSV on stdin, one packet per line:
//           proto,src,sport,dst,dport,flags
//         proto in {tcp,udp,icmp}; flags like S, SA, A, FA, R, FPU (XMAS), 0 (NULL)
// Usage:  ./bin/flow_table < packets.csv
//         printf 'tcp,10.0.0.5,51000,10.0.0.9,443,S\n' | ./bin/flow_table
#include <cstdint>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <algorithm>

namespace {

enum class CtState { New, Established, Related, Invalid };

std::string_view to_sv(CtState s) {
    switch (s) {
        case CtState::New:         return "NEW";
        case CtState::Established: return "ESTABLISHED";
        case CtState::Related:     return "RELATED";
        case CtState::Invalid:     return "INVALID";
    }
    return "?";
}

struct Packet {
    std::string proto, src, dst, flags;
    uint16_t sport{}, dport{};
};

// Canonical, direction-independent key so both directions map to one flow.
std::string flow_key(const Packet& p) {
    auto a = p.src + ":" + std::to_string(p.sport);
    auto b = p.dst + ":" + std::to_string(p.dport);
    if (a > b) std::swap(a, b);
    return p.proto + "|" + a + "|" + b;
}

struct FlowEntry {
    enum class Tcp { SynSent, SynRecv, Established, FinWait, Closed } tcp{Tcp::SynSent};
    std::string initiator;   // src that sent the first packet
    bool is_tcp{};
};

bool has(const std::string& f, char c) { return f.find(c) != std::string::npos; }

// Classify a TCP packet against (optional) existing state; update state in place.
CtState classify_tcp(const Packet& p, std::optional<FlowEntry>& e) {
    const bool S = has(p.flags, 'S'), A = has(p.flags, 'A');
    const bool F = has(p.flags, 'F'), R = has(p.flags, 'R');
    const bool P = has(p.flags, 'P'), U = has(p.flags, 'U');
    const bool only_syn = S && !A && !F && !R;

    if (!e) {
        // No state yet. Only a bare SYN may legitimately open a flow.
        if (only_syn) {
            FlowEntry fe; fe.is_tcp = true; fe.tcp = FlowEntry::Tcp::SynSent;
            fe.initiator = p.src; e = fe;
            return CtState::New;
        }
        // ACK/FIN/RST/NULL/XMAS with no state => scan/stray => INVALID (dropped).
        return CtState::Invalid;
    }

    FlowEntry& fe = *e;
    const bool from_initiator = (p.src == fe.initiator);

    switch (fe.tcp) {
        case FlowEntry::Tcp::SynSent:
            if (!from_initiator && S && A) { fe.tcp = FlowEntry::Tcp::SynRecv; return CtState::Established; }
            if (from_initiator && only_syn) return CtState::New; // retransmit
            return CtState::Invalid;
        case FlowEntry::Tcp::SynRecv:
            if (from_initiator && A && !S) { fe.tcp = FlowEntry::Tcp::Established; return CtState::Established; }
            return CtState::Invalid;
        case FlowEntry::Tcp::Established:
            if (R) { fe.tcp = FlowEntry::Tcp::Closed; return CtState::Established; }
            if (F) { fe.tcp = FlowEntry::Tcp::FinWait;  return CtState::Established; }
            if (A || P || U) return CtState::Established;
            return CtState::Invalid;
        case FlowEntry::Tcp::FinWait:
            if (F || A) { fe.tcp = FlowEntry::Tcp::Closed; return CtState::Established; }
            if (R)      { fe.tcp = FlowEntry::Tcp::Closed; return CtState::Established; }
            return CtState::Invalid;
        case FlowEntry::Tcp::Closed:
            return CtState::Invalid;
    }
    return CtState::Invalid;
}

std::optional<Packet> parse(const std::string& line) {
    std::vector<std::string> f;
    std::stringstream ss(line);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        // trim spaces
        auto b = tok.find_first_not_of(" \t\r\n");
        auto e = tok.find_last_not_of(" \t\r\n");
        f.push_back(b == std::string::npos ? "" : tok.substr(b, e - b + 1));
    }
    if (f.size() < 5) return std::nullopt;
    Packet p;
    p.proto = f[0];
    std::transform(p.proto.begin(), p.proto.end(), p.proto.begin(), ::tolower);
    p.src = f[1];
    try { p.sport = static_cast<uint16_t>(std::stoi(f[2])); } catch (...) { return std::nullopt; }
    p.dst = f[3];
    try { p.dport = static_cast<uint16_t>(std::stoi(f[4])); } catch (...) { return std::nullopt; }
    p.flags = f.size() > 5 ? f[5] : "";
    std::transform(p.flags.begin(), p.flags.end(), p.flags.begin(), ::toupper);
    return p;
}

} // namespace

int main() {
    std::unordered_map<std::string, FlowEntry> table;
    std::string line;
    size_t idx = 0, n_new = 0, n_est = 0, n_rel = 0, n_inv = 0;

    std::cout << "stateful flow simulator (NEW/ESTABLISHED/RELATED/INVALID)\n";
    std::cout << "----------------------------------------------------------\n";

    while (std::getline(std::cin, line)) {
        if (line.empty() || line[0] == '#') continue;
        // allow a header line
        if (idx == 0 && line.find("proto") != std::string::npos &&
            line.find("sport") != std::string::npos) continue;
        auto pkt = parse(line);
        if (!pkt) { std::cerr << "skip (bad line): " << line << "\n"; continue; }
        ++idx;

        const std::string key = flow_key(*pkt);
        CtState st;

        if (pkt->proto == "tcp") {
            std::optional<FlowEntry> e;
            auto it = table.find(key);
            if (it != table.end()) e = it->second;
            st = classify_tcp(*pkt, e);
            if (e) table[key] = *e;           // write back created/updated state
        } else if (pkt->proto == "udp") {
            auto it = table.find(key);
            if (it == table.end()) {
                FlowEntry fe; fe.is_tcp = false; fe.initiator = pkt->src;
                table[key] = fe; st = CtState::New;
            } else {
                st = CtState::Established;     // reply/continuation within timeout
            }
        } else if (pkt->proto == "icmp") {
            // Model ICMP errors as RELATED when a flow exists, else NEW (echo).
            st = table.count(key) ? CtState::Related : CtState::New;
        } else {
            st = CtState::Invalid;
        }

        switch (st) {
            case CtState::New: ++n_new; break;
            case CtState::Established: ++n_est; break;
            case CtState::Related: ++n_rel; break;
            case CtState::Invalid: ++n_inv; break;
        }

        std::cout << "pkt " << idx << "  " << pkt->proto << " "
                  << pkt->src << ":" << pkt->sport << " -> "
                  << pkt->dst << ":" << pkt->dport
                  << " [" << (pkt->flags.empty() ? "." : pkt->flags) << "]  => "
                  << to_sv(st);
        if (st == CtState::Invalid)
            std::cout << "  (dropped by 'ct state invalid drop')";
        std::cout << "\n";
    }

    std::cout << "----------------------------------------------------------\n";
    std::cout << "flows=" << table.size()
              << "  NEW=" << n_new << "  ESTABLISHED=" << n_est
              << "  RELATED=" << n_rel << "  INVALID=" << n_inv << "\n";
    if (n_inv > 0)
        std::cout << "Note: INVALID packets (e.g., stray FIN/ACK/XMAS/NULL) are what a "
                     "stateful firewall drops — defeating flag scans (Module 05/06).\n";
    return 0;
}

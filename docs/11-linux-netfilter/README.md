# Module 11 — Linux Netfilter (iptables / nftables)

## Learning objectives

- Program **nftables** and read legacy **iptables**.
- Build a correct **stateful, default-deny** ruleset with NAT.
- Use **sets, maps, verdict maps, flowtables**, and **synproxy**.
- Inspect and debug with `conntrack`, `nft monitor`, and tracing.

## 1. nftables model (recap of chapter 04)

You define tables (address family `ip`/`ip6`/`inet`/`arp`/`bridge`), chains
attached to hooks with a type and priority, and rules with matches + a verdict.

```nft
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    ct state invalid drop
    ip protocol icmp icmp type { echo-request } limit rate 5/second accept
    ip6 nexthdr ipv6-icmp accept          # ICMPv6 is load-bearing
    tcp dport 22 ct state new limit rate 15/minute accept
    counter comment "dropped-input"
  }
  chain forward { type filter hook forward priority 0; policy drop;
    ct state established,related accept
    ct state invalid drop
  }
  chain output  { type filter hook output priority 0; policy accept; }
}
```

See full baselines in [`configs/nftables`](../../configs/nftables) and
[`configs/iptables`](../../configs/iptables).

## 2. NAT with nftables

```nft
table ip nat {
  chain prerouting  { type nat hook prerouting priority -100;
    # DNAT: publish an internal web server
    iif "wan0" tcp dport 443 dnat to 10.0.0.10:443
  }
  chain postrouting { type nat hook postrouting priority 100;
    oif "wan0" masquerade          # dynamic WAN
    # or: snat to 203.0.113.7       # static WAN
  }
}
```

Recall (chapter 04): DNAT in prerouting (before routing), SNAT/masquerade in
postrouting (after routing). You NAT only the first (`NEW`) packet; conntrack does
the rest.

## 3. Sets, maps, and verdict maps

```nft
# named set of blocked sources, updatable at runtime
set blocklist { type ipv4_addr; flags interval; }
add element inet filter blocklist { 192.0.2.0/24, 198.51.100.7 }
# use it:
# ip saddr @blocklist drop

# verdict map: port -> action, O(1) dispatch
map porthandler { type inet_service : verdict;
  elements = { 22 : jump ssh_in, 443 : accept } }
# tcp dport vmap @porthandler
```

Sets/maps replace long rule chains with O(1) lookups — essential at scale and for
dynamic blocklisting from your detectors.

## 4. Performance: flowtables & synproxy

- **Flowtables** offload established flows to a fast path (software/HW), bypassing
  the full chain traversal for known connections.
- **synproxy** answers SYNs with cookies so half-open floods never reach conntrack:

```nft
chain pre { type filter hook prerouting priority -300;
  tcp dport 443 tcp flags syn notrack }
chain syn { type filter hook input priority -299;
  tcp dport 443 ct state new,invalid synproxy mss 1460 wscale 7 timestamp sack-perm }
```

## 5. Debugging

```bash
sudo nft list ruleset                  # full policy
sudo nft monitor trace                 # live rule-match tracing (with 'meta nftrace set 1')
sudo conntrack -L ; sudo conntrack -E  # state table + events
sudo nft add rule inet filter input counter log prefix "FW-IN-DROP: "   # log drops
```

## 6. From detector to enforcement

The detectors in `src/` emit offending IPs; a small glue script adds them to the
nftables `blocklist` set for an automatic (and reversible, with timeouts) response.
See [`src/bash/firewall_identify.sh`](../../src/bash/firewall_identify.sh) and the
hardening workflow in chapter 16.

Next: [Module 12 — Enterprise firewalls](../12-enterprise-firewalls/README.md).

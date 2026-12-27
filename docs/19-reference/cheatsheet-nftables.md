# nftables Cheat Sheet

```bash
nft list ruleset                       # show everything
nft -f /etc/nftables.conf              # load a ruleset file
nft flush ruleset                      # wipe (careful!)
nft add table inet fw                  # create table (inet = v4+v6)
nft 'add chain inet fw input { type filter hook input priority 0; policy drop; }'
nft add rule inet fw input ct state established,related accept
nft add rule inet fw input ct state invalid drop
nft add rule inet fw input tcp dport 22 ct state new accept
nft add rule inet fw input counter log prefix "DROP " drop
nft list ruleset -a                    # with handles (for delete)
nft delete rule inet fw input handle 7
nft add set inet fw bad { type ipv4_addr\; flags timeout\; }
nft add element inet fw bad { 192.0.2.5 timeout 1h }
```

Stateful skeleton:
```nft
table inet fw {
  set bad { type ipv4_addr; flags interval,timeout; }
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ip saddr @bad drop
    ct state established,related accept
    ct state invalid drop
    ip6 nexthdr ipv6-icmp accept
    ip protocol icmp icmp type echo-request limit rate 5/second accept
    tcp dport { 22, 443 } ct state new accept
  }
  chain forward { type filter hook forward priority 0; policy drop;
    ct state established,related accept; ct state invalid drop; }
  chain output { type filter hook output priority 0; policy accept; }
}
```

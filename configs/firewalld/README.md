# firewalld hardened baseline (Module 16)

firewalld is a zone-based front-end over nftables. Apply a default-deny posture:

```bash
# Default zone = drop (deny inbound unless explicitly allowed)
sudo firewall-cmd --set-default-zone=drop

# Allow management on the internal zone, bound to an interface
sudo firewall-cmd --permanent --zone=internal --add-interface=eth1
sudo firewall-cmd --permanent --zone=internal --add-service=ssh
sudo firewall-cmd --permanent --zone=internal --add-service=dns

# Public zone: expose only what you must (example: https)
sudo firewall-cmd --permanent --zone=public --add-interface=eth0
sudo firewall-cmd --permanent --zone=public --add-service=https

# Rate-limit new SSH with a rich rule
sudo firewall-cmd --permanent --zone=internal --add-rich-rule=\
'rule service name=ssh limit value=15/m accept'

# Disable the SIP/FTP ALG helpers unless required (Module 05/14)
# (edit /etc/modprobe.d and /etc/firewalld/firewalld.conf AutomaticHelpers=no)

sudo firewall-cmd --reload
sudo firewall-cmd --list-all-zones
```

Key points: pick a **drop** default zone, bind zones to interfaces, expose the
minimum, rate-limit management, and disable automatic ALG helpers.

# Lab toolbox image: a small Debian with networking + capture + the course tools.
# Used by all lab nodes (client / firewall / server).
FROM debian:stable-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 iputils-ping nftables tcpdump netcat-openbsd \
    python3 dnsutils curl procps conntrack \
    && rm -rf /var/lib/apt/lists/*

# Ship the STUN tools + fwkit so labs can run them inside the netns.
COPY src/python/ /opt/fwkit/python/
COPY labs/01-network-topology/fw.nft /opt/lab/fw.nft
WORKDIR /opt/lab
CMD ["sleep", "infinity"]

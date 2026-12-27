//! fwkit — reusable primitives for NAT/STUN and firewall-evasion detection.
//! Mirrors the Python/Go fwkit SDKs. Defensive by design; std only.

pub mod stun {
    //! RFC 5389 STUN Binding codec (pure functions).
    pub const MAGIC_COOKIE: u32 = 0x2112_A442;
    pub const BINDING_REQUEST: u16 = 0x0001;
    pub const BINDING_SUCCESS: u16 = 0x0101;
    const ATTR_MAPPED: u16 = 0x0001;
    const ATTR_XOR_MAPPED: u16 = 0x0020;

    /// Build a Binding Request; returns (packet, txid).
    pub fn build_request(txid: [u8; 12]) -> Vec<u8> {
        let mut m = Vec::with_capacity(20);
        m.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        m.extend_from_slice(&0u16.to_be_bytes());
        m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        m.extend_from_slice(&txid);
        m
    }

    fn encode_mapped(attr: u16, ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut addr = u32::from_be_bytes(ip);
        let mut p = port;
        if attr == ATTR_XOR_MAPPED {
            p ^= (MAGIC_COOKIE >> 16) as u16;
            addr ^= MAGIC_COOKIE;
        }
        let mut val = vec![0u8, 0x01];
        val.extend_from_slice(&p.to_be_bytes());
        val.extend_from_slice(&addr.to_be_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&attr.to_be_bytes());
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(&val);
        out
    }

    /// Build a Binding Success reflecting (ip, port).
    pub fn build_success(txid: &[u8], ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut attrs = encode_mapped(ATTR_XOR_MAPPED, ip, port);
        attrs.extend(encode_mapped(ATTR_MAPPED, ip, port));
        let mut m = Vec::new();
        m.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        m.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        m.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        m.extend_from_slice(&txid[..12]);
        m.extend_from_slice(&attrs);
        m
    }

    /// Parse a Binding Success; returns (ipv4, port).
    pub fn parse_response(pkt: &[u8], txid: &[u8; 12]) -> Option<([u8; 4], u16)> {
        if pkt.len() < 20 || u16::from_be_bytes([pkt[0], pkt[1]]) != BINDING_SUCCESS {
            return None;
        }
        if &pkt[8..20] != txid {
            return None;
        }
        let mlen = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        let mut off = 20;
        let end = (20 + mlen).min(pkt.len());
        let mut found: Option<([u8; 4], u16)> = None;
        while off + 4 <= end {
            let atype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            let alen = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
            let vs = off + 4;
            let ve = (vs + alen).min(pkt.len());
            if ve - vs >= 8 && pkt[vs + 1] == 0x01 {
                let xor = atype == ATTR_XOR_MAPPED;
                if atype == ATTR_XOR_MAPPED || (atype == ATTR_MAPPED && found.is_none()) {
                    let mut port = u16::from_be_bytes([pkt[vs + 2], pkt[vs + 3]]);
                    let mut addr = u32::from_be_bytes([pkt[vs + 4], pkt[vs + 5], pkt[vs + 6], pkt[vs + 7]]);
                    if xor {
                        port ^= (MAGIC_COOKIE >> 16) as u16;
                        addr ^= MAGIC_COOKIE;
                    }
                    found = Some((addr.to_be_bytes(), port));
                }
            }
            off += 4 + alen + ((4 - alen % 4) % 4);
        }
        found
    }
}

pub mod detect {
    //! Detection primitives shared by the analyzers.

    /// Shannon entropy (bits/symbol) of a byte slice or string.
    pub fn shannon_entropy(s: &[u8]) -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        let mut counts = [0usize; 256];
        for &b in s {
            counts[b as usize] += 1;
        }
        let n = s.len() as f64;
        counts.iter().filter(|&&c| c > 0).map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        }).sum()
    }

    /// Returns (is_beacon, mean_interval, cv) for timestamps.
    pub fn beaconing(ts: &[f64], jitter_cv: f64) -> (bool, f64, f64) {
        if ts.len() < 3 {
            return (false, 0.0, f64::INFINITY);
        }
        let mut s = ts.to_vec();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let iv: Vec<f64> = s.windows(2).map(|w| w[1] - w[0]).collect();
        let mean = iv.iter().sum::<f64>() / iv.len() as f64;
        if mean <= 0.0 {
            return (false, mean, f64::INFINITY);
        }
        let var = if iv.len() > 1 {
            iv.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (iv.len() as f64 - 1.0)
        } else {
            0.0
        };
        let cv = var.sqrt() / mean;
        (cv <= jitter_cv, mean, cv)
    }

    /// Infer firewall behavior from port-state counts.
    pub fn firewall_verdict(open: usize, closed: usize, filtered: usize) -> &'static str {
        match (filtered, closed) {
            (0, c) if c > 0 => "no dropping firewall (closed ports return RST)",
            (f, 0) if f > 0 => "DROP-policy firewall (non-open ports silently dropped)",
            (f, c) if f > 0 && c > 0 => "selective firewall (mix of RST and drops)",
            _ => { let _ = open; "inconclusive" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stun_roundtrip() {
        let txid = [7u8; 12];
        let resp = stun::build_success(&txid, [203, 0, 113, 7], 40000);
        assert_eq!(stun::parse_response(&resp, &txid), Some(([203, 0, 113, 7], 40000)));
    }
    #[test]
    fn detect_basics() {
        assert_eq!(detect::shannon_entropy(b"aaaa"), 0.0);
        assert!(detect::shannon_entropy(b"abcd") > 1.9);
        assert!(detect::beaconing(&[0.0, 60.0, 120.0, 180.0, 240.0], 0.25).0);
        assert!(!detect::beaconing(&[0.0, 3.0, 120.0, 121.0, 400.0], 0.25).0);
        assert!(detect::firewall_verdict(1, 0, 5).contains("DROP"));
    }
}

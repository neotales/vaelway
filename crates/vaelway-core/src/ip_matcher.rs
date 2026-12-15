//! Canonical IP parsing and allocation-free, coalesced interval lookup.

use std::cmp::Ordering;
use std::net::IpAddr;

use ipnet::IpNet;

/// Immutable compiled IP matcher. Construction coalesces overlapping and adjacent networks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledIpList {
    ipv4: Vec<(u32, u32)>,
    ipv6: Vec<(u128, u128)>,
    count: usize,
}

impl CompiledIpList {
    /// Compiles accepted networks, normalizing IPv4-mapped IPv6 addresses to IPv4 and
    /// coalescing overlapping or adjacent intervals.
    pub fn new(cidrs: &[IpNet]) -> Self {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();

        for net in cidrs {
            match net {
                IpNet::V4(net) => ipv4.push((u32::from(net.network()), u32::from(net.broadcast()))),
                IpNet::V6(net) => {
                    if net.prefix_len() >= 96
                        && let Some(ip) = net.network().to_ipv4_mapped()
                    {
                        let start = u32::from(ip);
                        let mask = u32::MAX
                            .checked_shr(u32::from(net.prefix_len() - 96))
                            .unwrap_or(0);
                        ipv4.push((start, start | mask));
                    } else {
                        ipv6.push((u128::from(net.network()), u128::from(net.broadcast())));
                    }
                }
            }
        }

        Self {
            ipv4: coalesce_ranges(ipv4),
            ipv6: coalesce_ranges(ipv6),
            count: cidrs.len(),
        }
    }

    /// Tests a canonicalized address in `O(log N)` time with zero heap allocations.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let key = u32::from(v4);
                self.ipv4
                    .binary_search_by(|range| compare_range(range, &key))
                    .is_ok()
            }
            IpAddr::V6(v6) => {
                let key = u128::from(v6);
                self.ipv6
                    .binary_search_by(|range| compare_range(range, &key))
                    .is_ok()
            }
        }
    }

    /// Returns the original number of input CIDRs compiled into this list.
    pub fn len_cidrs(&self) -> usize {
        self.count
    }

    /// Returns the number of coalesced intervals across IPv4 and IPv6.
    pub fn len_ranges(&self) -> usize {
        self.ipv4.len() + self.ipv6.len()
    }

    /// Returns `true` if no CIDRs were compiled into this list.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

fn compare_range<T: Ord>(range: &(T, T), key: &T) -> Ordering {
    if range.1 < *key {
        Ordering::Less
    } else if range.0 > *key {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

trait RangeEndpoint: Ord + Copy {
    fn saturating_add_one(self) -> Self;
}

impl RangeEndpoint for u32 {
    fn saturating_add_one(self) -> Self {
        self.saturating_add(1)
    }
}

impl RangeEndpoint for u128 {
    fn saturating_add_one(self) -> Self {
        self.saturating_add(1)
    }
}

fn coalesce_ranges<T: RangeEndpoint>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = merged.last_mut()
            && range.0 <= last.1.saturating_add_one()
        {
            last.1 = last.1.max(range.1);
        } else {
            merged.push(range);
        }
    }
    merged
}

/// Parses one CIDR or bare IP address and canonicalizes host bits.
///
/// Rejects catch-all `/0` networks unless `allow_catch_all` is `true`.
pub fn parse_ip_entry(input: &str, allow_catch_all: bool) -> Result<IpNet, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty IP address or CIDR".to_owned());
    }
    let net = trimmed
        .parse::<IpNet>()
        .or_else(|_| trimmed.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| format!("invalid IP address or CIDR: {trimmed}"))?
        .trunc();
    if net.prefix_len() == 0 && !allow_catch_all {
        return Err("catch-all network (/0) requires allow_catch_all = true".to_owned());
    }
    Ok(net)
}

/// Parses plain newline-delimited CIDRs/IPs (with `#` and `;` comments) or a JSON array of strings.
///
/// Fails closed on malformed entries, `/0` networks without `allow_catch_all`, or exceeding
/// `max_entries`.
pub fn parse_ip_list_text(
    input: &str,
    max_entries: usize,
    allow_catch_all: bool,
) -> Result<Vec<IpNet>, String> {
    if input.trim_start().starts_with('[') {
        let items: Vec<String> =
            serde_json::from_str(input).map_err(|e| format!("invalid IP list JSON: {e}"))?;
        if items.len() > max_entries {
            return Err(format!(
                "IP list exceeds max_entries ({} > {max_entries})",
                items.len()
            ));
        }
        return items
            .iter()
            .map(|entry| parse_ip_entry(entry, allow_catch_all))
            .collect();
    }

    let mut parsed = Vec::new();
    for raw_line in input.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if parsed.len() >= max_entries {
            return Err(format!("IP list exceeds max_entries ({max_entries})"));
        }
        parsed.push(parse_ip_entry(line, allow_catch_all)?);
    }
    Ok(parsed)
}

/// Normalizes an [`IpNet`] by truncating host bits and converting IPv4-mapped IPv6 networks
/// (`/96..=/128`) into their canonical IPv4 [`IpNet`] equivalents.
pub fn normalize_ip_net(net: IpNet) -> IpNet {
    let net = net.trunc();
    match net {
        IpNet::V4(_) => net,
        IpNet::V6(v6) => {
            if v6.prefix_len() >= 96
                && let Some(v4) = v6.network().to_ipv4_mapped()
            {
                let prefix = v6.prefix_len() - 96;
                IpNet::V4(ipnet::Ipv4Net::new(v4, prefix).expect("valid mapped prefix"))
            } else {
                IpNet::V6(v6)
            }
        }
    }
}

/// Returns `true` if `ip` (after canonicalization) matches `net`.
pub fn ip_matches_net(net: &IpNet, ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    match (net, canonical) {
        (IpNet::V4(n), IpAddr::V4(addr)) => n.contains(&addr),
        (IpNet::V6(n), IpAddr::V6(addr)) => n.contains(&addr),
        (IpNet::V6(n), IpAddr::V4(addr)) => n.contains(&addr.to_ipv6_mapped()),
        (IpNet::V4(_), IpAddr::V6(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_adjacent_overlapping_and_mapped_intervals() {
        let nets = parse_ip_list_text(
            "192.0.2.0/25 # first half\n\
             192.0.2.128/25 ; second half\n\
             ::ffff:192.0.2.1/128\n\
             198.51.100.0/24\n\
             198.51.100.128/25\n\
             2001:db8::1\n\
             2001:db8::2\n",
            16,
            false,
        )
        .unwrap();
        let matcher = CompiledIpList::new(&nets);
        assert_eq!(matcher.len_cidrs(), 7);
        // 192.0.2.0/24 (1), 198.51.100.0/24 (1), 2001:db8::1..=2 (1) => 3 coalesced ranges.
        assert_eq!(matcher.len_ranges(), 3);
        assert!(matcher.contains("::ffff:192.0.2.255".parse().unwrap()));
        assert!(matcher.contains("192.0.2.0".parse().unwrap()));
        assert!(!matcher.contains("192.0.3.0".parse().unwrap()));
        assert!(matcher.contains("198.51.100.200".parse().unwrap()));
        assert!(matcher.contains("2001:db8::1".parse().unwrap()));
        assert!(matcher.contains("2001:db8::2".parse().unwrap()));
        assert!(!matcher.contains("2001:db8::3".parse().unwrap()));
    }

    #[test]
    fn handles_boundary_endpoints_without_overflow() {
        let nets: Vec<IpNet> = vec![
            "255.255.255.254/31".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"
                .parse()
                .unwrap(),
        ];
        let matcher = CompiledIpList::new(&nets);
        assert!(matcher.contains("255.255.255.255".parse().unwrap()));
        assert!(matcher.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!matcher.contains("0.0.0.0".parse().unwrap()));
    }

    #[test]
    fn parser_supports_json_and_fails_closed() {
        assert_eq!(
            parse_ip_list_text("[\"192.0.2.1\", \"2001:db8::/32\"]", 10, false)
                .unwrap()
                .len(),
            2
        );
        assert!(parse_ip_list_text("<html>oops</html>", 10, false).is_err());
        assert!(parse_ip_list_text("[\"0.0.0.0/0\"]", 10, false).is_err());
        assert!(parse_ip_list_text("0.0.0.0/0", 10, false).is_err());
        assert!(parse_ip_list_text("::/0", 10, false).is_err());
        assert!(parse_ip_list_text("::/0", 10, true).is_ok());
        assert!(parse_ip_list_text("0.0.0.0/0", 10, true).is_ok());
        assert!(parse_ip_list_text("192.0.2.1\n192.0.2.2", 1, false).is_err());
        assert!(parse_ip_list_text("[\"192.0.2.1\", \"192.0.2.2\"]", 1, false).is_err());
        assert!(parse_ip_list_text("[\"\"]", 10, false).is_err());
    }
}

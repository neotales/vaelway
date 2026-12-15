//! Canonical IP parsing and allocation-free, coalesced interval lookup.

use std::cmp::Ordering;
use std::net::IpAddr;

use ipnet::IpNet;

const IPV4_MAPPED_START: u128 = 0x0000_ffff_0000_0000;
const IPV4_MAPPED_END: u128 = 0x0000_ffff_ffff_ffff;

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
                        let start = u128::from(net.network());
                        let end = u128::from(net.broadcast());
                        if start <= IPV4_MAPPED_END && end >= IPV4_MAPPED_START {
                            let lo = start.max(IPV4_MAPPED_START) - IPV4_MAPPED_START;
                            let hi = end.min(IPV4_MAPPED_END) - IPV4_MAPPED_START;
                            if let (Ok(v4_start), Ok(v4_end)) =
                                (u32::try_from(lo), u32::try_from(hi))
                            {
                                ipv4.push((v4_start, v4_end));
                            }
                        }
                        ipv6.push((start, end));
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

    /// Returns `true` if the coalesced intervals cover the entire IPv4 or IPv6
    /// address space, including split-half CIDRs that coalesce to a catch-all
    /// (e.g. `0.0.0.0/1` + `128.0.0.0/1` or `::/1` + `8000::/1`).
    #[must_use]
    pub fn is_catch_all(&self) -> bool {
        self.ipv4 == [(0, u32::MAX)] || self.ipv6 == [(0, u128::MAX)]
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

/// Returns `true` for catch-all / effectively catch-all networks: `/0`, wide IPv6
/// networks covering the entire IPv4-mapped range, and wide unspecified IPv6
/// networks (`::/95` and wider).
pub fn is_catch_all_net(net: IpNet) -> bool {
    if normalize_ip_net(net).prefix_len() == 0 {
        return true;
    }
    match net.trunc() {
        IpNet::V6(v6) => {
            let start = u128::from(v6.network());
            let end = u128::from(v6.broadcast());
            (start <= IPV4_MAPPED_START && end >= IPV4_MAPPED_END)
                || (start == 0 && v6.prefix_len() <= 95)
        }
        IpNet::V4(_) => false,
    }
}

/// Parses one CIDR or bare IP address and canonicalizes host bits.
///
/// Rejects catch-all `/0` networks unless `allow_catch_all` is `true`.
///
/// # Errors
///
/// Returns `Err` when `input` is not a valid IP or CIDR, or is a catch-all network while `allow_catch_all` is `false`.
pub fn parse_ip_entry(input: &str, allow_catch_all: bool) -> Result<IpNet, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty IP address or CIDR".to_owned());
    }
    let net = normalize_ip_net(
        trimmed
            .parse::<IpNet>()
            .or_else(|_| trimmed.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| format!("invalid IP address or CIDR: {trimmed}"))?,
    );
    if is_catch_all_net(net) && !allow_catch_all {
        return Err("catch-all network (/0) requires allow_catch_all = true".to_owned());
    }
    Ok(net)
}

/// Parses plain newline-delimited CIDRs/IPs (with `#` and `;` comments) or a JSON array of strings.
///
/// Fails closed on malformed entries, `/0` networks without `allow_catch_all`, or exceeding
/// `max_entries`.
///
/// # Errors
///
/// Returns `Err` on the first invalid line, on exceeding `max_entries`, or on a forbidden catch-all network.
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

    #[test]
    fn parse_ip_entry_normalizes_and_rejects_mapped_catch_all() {
        assert!(parse_ip_entry("::ffff:0.0.0.0/96", false).is_err());
        assert_eq!(
            parse_ip_entry("::ffff:0.0.0.0/96", true).unwrap(),
            "0.0.0.0/0".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            parse_ip_entry("::ffff:192.0.2.9/120", false).unwrap(),
            "192.0.2.0/24".parse::<IpNet>().unwrap()
        );
    }

    #[test]
    fn wide_ipv6_catch_all_rejected_without_opt_in() {
        for net in ["::/95", "::ffff:0:0/95", "::/1", "::/0", "0.0.0.0/0"] {
            assert!(
                parse_ip_entry(net, false).is_err(),
                "{net} must be rejected"
            );
            assert!(
                parse_ip_entry(net, true).is_ok(),
                "{net} must be allowed with opt-in"
            );
            assert!(parse_ip_list_text(net, 10, false).is_err(), "{net} text");
            assert!(
                parse_ip_list_text(net, 10, true).is_ok(),
                "{net} text opt-in"
            );
            assert!(is_catch_all_net(net.parse().unwrap()), "{net}");
        }
        // Not catch-all: mapped subnet and ordinary wide-but-not-covering nets.
        for net in ["::ffff:192.0.2.0/120", "2001:db8::/32", "192.0.2.0/24"] {
            assert!(!is_catch_all_net(net.parse().unwrap()), "{net}");
        }
    }

    #[test]
    fn compiled_is_catch_all_detects_split_half_coalescing() {
        let v4_split: Vec<IpNet> =
            vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()];
        assert!(CompiledIpList::new(&v4_split).is_catch_all());
        let v6_split: Vec<IpNet> = vec!["::/1".parse().unwrap(), "8000::/1".parse().unwrap()];
        assert!(CompiledIpList::new(&v6_split).is_catch_all());
        assert!(CompiledIpList::new(&["0.0.0.0/0".parse().unwrap()]).is_catch_all());
        assert!(CompiledIpList::new(&["::/0".parse().unwrap()]).is_catch_all());
        // Half alone (IPv4) and ordinary nets are not catch-alls. `::/1`
        // alone spans the IPv4-mapped range, so it coalesces to an IPv4
        // catch-all on its own.
        assert!(!CompiledIpList::new(&v4_split[..1]).is_catch_all());
        assert!(CompiledIpList::new(&v6_split[..1]).is_catch_all());
        assert!(!CompiledIpList::new(&["192.0.2.0/24".parse().unwrap()]).is_catch_all());
        assert!(!CompiledIpList::default().is_catch_all());
    }

    #[test]
    fn wide_ipv6_spanning_mapped_range_matches_ipv4_consistently() {
        let all = CompiledIpList::new(&["::/0".parse().unwrap()]);
        assert!(all.contains("192.0.2.1".parse().unwrap()));
        assert!(all.contains("::ffff:192.0.2.1".parse().unwrap()));
        assert!(all.contains("2001:db8::1".parse().unwrap()));

        let wide_80 = CompiledIpList::new(&["::/80".parse().unwrap()]);
        assert!(wide_80.contains("198.51.100.42".parse().unwrap()));
        assert!(wide_80.contains("::ffff:198.51.100.42".parse().unwrap()));
        assert!(wide_80.contains("::1".parse().unwrap()));
        assert!(!wide_80.contains("2001:db8::1".parse().unwrap()));

        let v6_only = CompiledIpList::new(&["2001:db8::/32".parse().unwrap()]);
        assert!(!v6_only.contains("192.0.2.1".parse().unwrap()));
        assert!(v6_only.contains("2001:db8::42".parse().unwrap()));
    }
}

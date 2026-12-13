use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Errors returned while parsing a [`Cidr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrError {
    InvalidFormat,
    InvalidAddress,
    InvalidPrefixLength,
    NonZeroHostBits,
    AmbiguousMappedPrefix,
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => f.write_str("invalid CIDR format"),
            Self::InvalidAddress => f.write_str("invalid IP address in CIDR"),
            Self::InvalidPrefixLength => f.write_str("invalid CIDR prefix length"),
            Self::NonZeroHostBits => f.write_str("CIDR network address has non-zero host bits"),
            Self::AmbiguousMappedPrefix => {
                f.write_str("IPv4-mapped IPv6 CIDR must have prefix length >= 96")
            }
        }
    }
}

impl std::error::Error for CidrError {}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`.
#[must_use]
pub const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

#[must_use]
const fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

#[must_use]
const fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

/// Canonical, overflow-safe IPv4 or IPv6 CIDR block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cidr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl Cidr {
    /// Constructs an IPv4 CIDR directly from network bits and prefix length.
    pub const fn from_v4(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, CidrError> {
        if prefix_len > 32 {
            return Err(CidrError::InvalidPrefixLength);
        }
        let bits = u32::from_be_bytes(ip.octets());
        let mask = v4_mask(prefix_len);
        if (bits & !mask) != 0 {
            return Err(CidrError::NonZeroHostBits);
        }
        Ok(Self::V4 {
            network: bits,
            prefix_len,
        })
    }

    /// Constructs an IPv6 CIDR directly from network bits and prefix length.
    pub const fn from_v6(ip: Ipv6Addr, prefix_len: u8) -> Result<Self, CidrError> {
        if prefix_len > 128 {
            return Err(CidrError::InvalidPrefixLength);
        }
        let bits = u128::from_be_bytes(ip.octets());
        let mask = v6_mask(prefix_len);
        if (bits & !mask) != 0 {
            return Err(CidrError::NonZeroHostBits);
        }
        if let Some(v4) = ip.to_ipv4_mapped() {
            if prefix_len < 96 {
                return Err(CidrError::AmbiguousMappedPrefix);
            }
            return Self::from_v4(v4, prefix_len - 96);
        }
        Ok(Self::V6 {
            network: bits,
            prefix_len,
        })
    }

    /// Parses an IPv4/IPv6 CIDR string or single IP address (normalized to `/32` or `/128`).
    pub fn parse(raw: &str) -> Result<Self, CidrError> {
        if let Some((ip_str, prefix_str)) = raw.split_once('/') {
            if ip_str.is_empty() || prefix_str.is_empty() || prefix_str.contains('/') {
                return Err(CidrError::InvalidFormat);
            }
            let ip: IpAddr = ip_str.parse().map_err(|_| CidrError::InvalidAddress)?;
            let prefix_len: u8 = prefix_str
                .parse()
                .map_err(|_| CidrError::InvalidPrefixLength)?;
            match ip {
                IpAddr::V4(v4) => Self::from_v4(v4, prefix_len),
                IpAddr::V6(v6) => Self::from_v6(v6, prefix_len),
            }
        } else {
            let ip: IpAddr = raw.parse().map_err(|_| CidrError::InvalidAddress)?;
            match canonicalize_ip(ip) {
                IpAddr::V4(v4) => Self::from_v4(v4, 32),
                IpAddr::V6(v6) => Self::from_v6(v6, 128),
            }
        }
    }

    /// Returns `true` if `ip` (after IPv4-mapped canonicalization) falls inside this CIDR.
    #[must_use]
    pub const fn contains(&self, ip: IpAddr) -> bool {
        match (self, canonicalize_ip(ip)) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => {
                if *prefix_len > 32 {
                    return false;
                }
                let mask = v4_mask(*prefix_len);
                (u32::from_be_bytes(v4.octets()) & mask) == (*network & mask)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => {
                if *prefix_len > 128 {
                    return false;
                }
                let mask = v6_mask(*prefix_len);
                (u128::from_be_bytes(v6.octets()) & mask) == (*network & mask)
            }
            _ => false,
        }
    }

    /// Returns `true` when this CIDR matches every address in its family (`/0`).
    #[must_use]
    pub const fn is_unrestricted(&self) -> bool {
        match self {
            Self::V4 { prefix_len, .. } | Self::V6 { prefix_len, .. } => *prefix_len == 0,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(*network)),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(*network)),
        }
    }
}

/// Checks whether `ip` satisfies both optional identity CIDRs and optional key CIDRs.
///
/// Key CIDRs intersect identity CIDRs: they can only narrow access, never widen it.
#[must_use]
pub fn cidr_lists_allow(
    identity_cidrs: Option<&[Cidr]>,
    key_cidrs: Option<&[Cidr]>,
    ip: IpAddr,
) -> bool {
    let identity_ok = identity_cidrs.is_none_or(|cidrs| cidrs.iter().any(|c| c.contains(ip)));
    let key_ok = key_cidrs.is_none_or(|cidrs| cidrs.iter().any(|c| c.contains(ip)));
    identity_ok && key_ok
}

/// Resolves the effective client IP from TCP peer IP and optional `X-Forwarded-For` header.
///
/// Ignores `X-Forwarded-For` unless `trusted_proxies` contains `peer_ip`. When trusted,
/// walks `X-Forwarded-For` right-to-left and returns the rightmost IP not in `trusted_proxies`.
#[must_use]
pub fn resolve_client_ip(
    peer_ip: IpAddr,
    xff_header: Option<&str>,
    trusted_proxies: &[Cidr],
) -> IpAddr {
    let canon_peer = canonicalize_ip(peer_ip);
    let peer_is_trusted = trusted_proxies.iter().any(|c| c.contains(canon_peer));
    if !peer_is_trusted {
        return canon_peer;
    }

    let Some(xff) = xff_header else {
        return canon_peer;
    };

    let mut last_valid = canon_peer;
    for raw_hop in xff.rsplit(',') {
        let trimmed = raw_hop.trim();
        let Ok(parsed) = trimmed.parse::<IpAddr>() else {
            return last_valid;
        };
        let canon_hop = canonicalize_ip(parsed);
        if !trusted_proxies.iter().any(|c| c.contains(canon_hop)) {
            return canon_hop;
        }
        last_valid = canon_hop;
    }

    last_valid
}

//! The cage: temporary blocks that work at once, without an apply, and expire on their own.
//! Dropping happens before connection tracking and in both directions, so it also cuts
//! connections that are already open.

use crate::compile::{CAGE, CAGE_SETS};
use crate::encode::{self, abi::*};
use crate::netlink::{Batch, get, get_u64};
use crate::nft::{self, Counter};
use crate::sys;
use anyhow::{Context, Result, bail};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;

pub const DEFAULT: Duration = Duration::from_secs(600);
const MIN: Duration = Duration::from_secs(10);
const MAX: Duration = Duration::from_secs(30 * 86400);

/// What can be caged: one address, or its whole network (/24 for IPv4, /64 for IPv6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    /// For a network, the address with the host bits cleared
    addr: IpAddr,
    net: bool,
}

impl Target {
    pub fn ip(addr: IpAddr) -> Self {
        Target { addr: addr.to_canonical(), net: false }
    }

    pub fn network(addr: IpAddr) -> Self {
        let addr = match addr.to_canonical() {
            IpAddr::V4(a) => Ipv4Addr::from(u32::from(a) & 0xffff_ff00).into(),
            IpAddr::V6(a) => Ipv6Addr::from(u128::from(a) & !(u64::MAX as u128)).into(),
        };
        Target { addr, net: true }
    }

    pub fn addr(self) -> IpAddr {
        self.addr
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        self == if self.net { Target::network(ip) } else { Target::ip(ip) }
    }

    fn set(self) -> &'static str {
        CAGE_SETS.iter().find(|s| (s.1, s.2) == (self.addr.is_ipv6(), self.net)).expect("a set for every kind").0
    }

    fn key(self) -> Vec<u8> {
        match self.addr {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match (self.net, self.addr.is_ipv6()) {
            (false, _) => self.addr.to_string(),
            (true, false) => format!("{}/24", self.addr),
            (true, true) => format!("{}/64", self.addr),
        };
        f.pad(&s)
    }
}

impl FromStr for Target {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let (ip, bits) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
        let ip: IpAddr = ip.parse().with_context(|| format!("{s:?} is not an IP address"))?;
        match (bits, ip.is_ipv6()) {
            (None, _) | (Some("32"), false) | (Some("128"), true) => Ok(Target::ip(ip)),
            (Some("24"), false) | (Some("64"), true) => Ok(Target::network(ip)),
            _ => bail!("the cage takes single addresses, /24 (IPv4) or /64 (IPv6); use a drop rule for other sizes"),
        }
    }
}

/// `90s`, `10m`, `2h`, `1d`
pub fn parse_duration(s: &str) -> Result<Duration> {
    let split = s.len() - s.chars().last().map_or(0, char::len_utf8);
    let (n, unit) = s.split_at(split);
    let secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("invalid duration {s:?} (use 90s, 10m, 2h or 1d)"),
    };
    let n: u64 = n.parse().with_context(|| format!("invalid duration {s:?} (use 90s, 10m, 2h or 1d)"))?;
    let d = Duration::from_secs(n.saturating_mul(secs));
    if !(MIN..=MAX).contains(&d) {
        bail!("the cage holds for 10 seconds to 30 days");
    }
    Ok(d)
}

pub fn human_duration(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m {:02}s", s / 60, s % 60),
        3600..86400 => format!("{}h {:02}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d {}h", s / 86400, s % 86400 / 3600),
    }
}

#[derive(Clone, Debug)]
pub struct Caged {
    pub target: Target,
    pub left: Duration,
    /// Packets dropped, both directions
    pub dropped: Counter,
}

/// Everyone in the cage, longest stay first.
pub fn list() -> Result<Vec<Caged>> {
    let mut v = Vec::new();
    if !nft::loaded(CAGE)? {
        return Ok(v);
    }
    for (set, v6, net) in CAGE_SETS {
        for e in nft::elements(CAGE, set)? {
            let Some(key) = get(&e, ELEM_KEY).and_then(|k| get(k, DATA_VALUE)) else { continue };
            let addr: IpAddr = if v6 {
                let Ok(k) = <[u8; 16]>::try_from(key) else { continue };
                k.into()
            } else {
                let Ok(k) = <[u8; 4]>::try_from(key) else { continue };
                k.into()
            };
            v.push(Caged {
                target: Target { addr, net },
                left: Duration::from_millis(get_u64(&e, ELEM_EXPIRATION).unwrap_or(0)),
                dropped: get(&e, ELEM_EXPR).and_then(nft::counter_of).unwrap_or_default(),
            });
        }
    }
    v.sort_by_key(|c| (std::cmp::Reverse(c.left.as_secs()), c.target));
    Ok(v)
}

/// Cages a target, or restarts its time if it is already in. Refuses to lock you out.
pub fn add(t: Target, time: Duration) -> Result<()> {
    if let Some(why) = refusal(t, &protected()) {
        bail!("not caging {t}: {why}");
    }
    let mut b = Batch::default();
    if !nft::loaded(CAGE)? {
        encode::cage(&mut b);
    } else if list()?.iter().any(|c| c.target == t) {
        encode::cage_element(&mut b, t.set(), &t.key(), None);
    }
    encode::cage_element(&mut b, t.set(), &t.key(), Some(time.as_millis() as u64));
    b.commit().with_context(|| format!("caging {t}"))
}

/// Returns false if the target wasn't in the cage.
pub fn free(t: Target) -> Result<bool> {
    if !nft::loaded(CAGE)? {
        return Ok(false);
    }
    let mut b = Batch::default();
    encode::cage_element(&mut b, t.set(), &t.key(), None);
    match b.commit() {
        Ok(()) => Ok(true),
        Err(e) if e.errno == libc::ENOENT => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub fn free_all() -> Result<bool> {
    nft::delete_table(CAGE)
}

/// Addresses that must stay reachable, and what they are.
fn protected() -> Vec<(IpAddr, String)> {
    let mut v: Vec<(IpAddr, String)> = Vec::new();
    for i in sys::interfaces(&Default::default()).unwrap_or_default() {
        for a in &i.addrs {
            if let Some(ip) = a.split('/').next().and_then(|a| a.parse().ok()) {
                v.push((ip, format!("this machine ({})", i.name)));
            }
        }
    }
    for r in sys::routes(true).unwrap_or_default() {
        if let Some(ip) = r.gateway.and_then(|g| g.parse().ok()) {
            v.push((ip, "the default gateway".into()));
        }
    }
    v.extend(ssh_clients().into_iter().map(|ip| (ip, "someone logged in over SSH (maybe you)".into())));
    v
}

fn refusal(t: Target, protected: &[(IpAddr, String)]) -> Option<String> {
    let a = t.addr;
    let link_local = matches!(a, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80);
    if a.is_loopback() || a.is_multicast() || a.is_unspecified() || link_local {
        return Some("this address is needed by the local network".into());
    }
    let (ip, what) = protected.iter().find(|(ip, _)| t.contains(*ip))?;
    Some(if t.net { format!("that network includes {ip}, {what}") } else { format!("it is {what}") })
}

/// Client addresses of logged-in SSH sessions. Taken from session processes, which only exist
/// after a successful login, so someone guessing passwords doesn't count.
fn ssh_clients() -> Vec<IpAddr> {
    let mut v = Vec::new();
    for p in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(env) = std::fs::read(p.path().join("environ")) else { continue };
        for var in env.split(|b| *b == 0) {
            let Some(c) = var.strip_prefix(b"SSH_CONNECTION=") else { continue };
            let ip = String::from_utf8_lossy(c).split(' ').next().and_then(|a| a.split('%').next()?.parse::<IpAddr>().ok());
            v.extend(ip.map(|i| i.to_canonical()));
        }
    }
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Target {
        s.parse().unwrap()
    }

    #[test]
    fn targets() {
        assert_eq!(t("198.51.100.7/24").to_string(), "198.51.100.0/24");
        assert_eq!(t("198.51.100.7/32").to_string(), "198.51.100.7");
        assert_eq!(t("2001:db8:1:2:3::9/64").to_string(), "2001:db8:1:2::/64");
        assert_eq!(t("::ffff:1.2.3.4").to_string(), "1.2.3.4");
        assert!(t("198.51.100.0/24").contains("198.51.100.200".parse().unwrap()));
        assert!(!t("198.51.100.0/24").contains("198.51.101.1".parse().unwrap()));
        for bad in ["1.2.3.0/16", "1.2.3", "0.0.0.0/0", "::/0", "x"] {
            assert!(bad.parse::<Target>().is_err(), "{bad}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("10m").unwrap(), DEFAULT);
        assert_eq!(parse_duration("1d").unwrap().as_secs(), 86400);
        for bad in ["", "m", "10", "5s", "31d", "-1m", "99999999999999999999d", "10µ"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert_eq!(human_duration(Duration::from_secs(599)), "9m 59s");
    }

    #[test]
    fn never_locks_you_out() {
        let p = vec![("192.168.1.10".parse().unwrap(), "this machine (eth0)".to_string())];
        assert!(refusal(t("192.168.1.10"), &p).is_some());
        assert!(refusal(t("192.168.1.0/24"), &p).unwrap().contains("192.168.1.10"));
        assert!(refusal(t("192.168.1.50"), &p).is_none());
        for never in ["127.0.0.1", "::1", "fe80::1", "224.0.0.1", "0.0.0.0/24"] {
            assert!(refusal(t(never), &[]).is_some(), "{never}");
        }
    }
}

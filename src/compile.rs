//! Compiles a Config into nf_tables chains and rules.
//!
//! The result is structured data, used two ways: `encode` turns it into netlink messages for the
//! kernel, and `Display` renders it in nft syntax so `gelu show` is readable.
//!
//! Two tables, both private to gelu, so Docker/libvirt/ufw rules are never touched:
//! * `inet gelu_stats_v2` — accept-only counting chains + dynamic counter sets
//!   (per-port and per-interface-pair). Kept across applies so counters survive.
//! * `inet gelu` — filter chains (ordered rules, exceptions first) and NAT chains.
//!   Replaced atomically on every apply.

use crate::model::*;
use anyhow::{Result, bail};
use std::fmt::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TABLE: &str = "gelu";
pub const STATS: &str = "gelu_stats_v2";
pub const LEGACY_STATS: &str = "gelu_stats";
/// Temporary blocks. Separate from `gelu`, so applies and rollbacks never touch it.
pub const CAGE: &str = "gelu_cage";
/// Short-lived counters behind the Live screen.
pub const LIVE: &str = "gelu_live";

// Run after Docker's iptables-nft chains are registered at the standard priorities;
// lower number = earlier.
const FILTER_PRIO: i32 = -10;
const DNAT_PRIO: i32 = -110;
const SNAT_PRIO: i32 = 90;
// After conntrack (-200) so `ct direction` is known, before everything else.
const COUNT_PRIO: i32 = -190;
// Before conntrack (-200): caged packets must not cost a connection table entry, and the
// live counters must still see a flood when that table is full.
const CAGE_PRIO: i32 = -300;
const LIVE_PRIO: i32 = -299;

/// Interface names are fixed 16-byte fields in the kernel, including the final NUL.
pub const IFNAME_LEN: usize = 16;

/// A packet property that can be matched or used in a set key. `bool` = IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Iif,
    Oif,
    Saddr(bool),
    Daddr(bool),
    /// Address cut to its network: /24 for IPv4, /64 for IPv6
    SaddrNet(bool),
    DaddrNet(bool),
    L4proto,
    Sport,
    Dport,
    Icmpv6Type,
    CtDirection,
}

impl Field {
    pub fn len(self) -> usize {
        match self {
            Field::Iif | Field::Oif => IFNAME_LEN,
            Field::Saddr(v6) | Field::Daddr(v6) | Field::SaddrNet(v6) | Field::DaddrNet(v6) => if v6 { 16 } else { 4 },
            Field::Sport | Field::Dport => 2,
            Field::L4proto | Field::Icmpv6Type | Field::CtDirection => 1,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Field::Iif => "iifname",
            Field::Oif => "oifname",
            Field::Saddr(false) => "ip saddr",
            Field::Saddr(true) => "ip6 saddr",
            Field::Daddr(false) => "ip daddr",
            Field::Daddr(true) => "ip6 daddr",
            Field::SaddrNet(false) => "ip saddr & 255.255.255.0",
            Field::SaddrNet(true) => "ip6 saddr & ffff:ffff:ffff:ffff::",
            Field::DaddrNet(false) => "ip daddr & 255.255.255.0",
            Field::DaddrNet(true) => "ip6 daddr & ffff:ffff:ffff:ffff::",
            Field::L4proto => "meta l4proto",
            Field::Sport => "th sport",
            Field::Dport => "th dport",
            Field::Icmpv6Type => "icmpv6 type",
            Field::CtDirection => "ct direction",
        }
    }
}

/// One value of a match: the inclusive range `lo..=hi` of the field's bytes (network order).
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub text: String,
    pub lo: Vec<u8>,
    pub hi: Vec<u8>,
    /// Set for CIDRs and interface wildcards: number of leading bits that must match.
    pub prefix: Option<usize>,
}

impl Item {
    fn one(text: &str, v: &[u8]) -> Item {
        Item { text: text.into(), lo: v.to_vec(), hi: v.to_vec(), prefix: None }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// Field is (or with `neg`, is not) one of the items.
    Match { field: Field, neg: bool, items: Vec<Item> },
    /// Field is an element of a named set.
    InSet { field: Field, set: String },
    /// A TCP connection attempt: SYN without ACK.
    TcpSyn,
    CtEstablished,
    Counter,
    Log(String),
    Accept,
    Drop,
    Reject,
    Masquerade,
    Nat { dnat: bool, target: NatTarget },
    /// Count the packet in a named set under the given key.
    Update { set: String, key: Vec<Field> },
}

#[derive(Clone, Debug, PartialEq)]
pub struct NatTarget {
    pub v6: bool,
    pub text: String,
    pub addr: Option<(Vec<u8>, Vec<u8>)>,
    pub port: Option<(u16, u16)>,
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Expr::Match { field, neg, items } => {
                write!(f, "{} {}", field.as_str(), if *neg { "!= " } else { "" })?;
                let q = |i: &Item| if matches!(field, Field::Iif | Field::Oif) { format!("\"{}\"", i.text) } else { i.text.clone() };
                match items.as_slice() {
                    [i] => write!(f, "{}", q(i)),
                    _ => write!(f, "{{ {} }}", items.iter().map(q).collect::<Vec<_>>().join(", ")),
                }
            }
            Expr::InSet { field, set } => write!(f, "{} @{set}", field.as_str()),
            Expr::TcpSyn => write!(f, "tcp flags & (syn | ack) == syn"),
            Expr::CtEstablished => write!(f, "ct state established,related"),
            Expr::Counter => write!(f, "counter"),
            Expr::Log(p) => write!(f, "log prefix \"{p}\""),
            Expr::Accept => write!(f, "accept"),
            Expr::Drop => write!(f, "drop"),
            Expr::Reject => write!(f, "reject"),
            Expr::Masquerade => write!(f, "masquerade"),
            Expr::Nat { dnat, target: t } => {
                write!(f, "{} {} to {}", if *dnat { "dnat" } else { "snat" }, if t.v6 { "ip6" } else { "ip" }, t.text)
            }
            Expr::Update { set, key } => {
                let k: Vec<_> = key.iter().map(|k| k.as_str()).collect();
                write!(f, "update @{set} {{ {} counter }}", k.join(" . "))
            }
        }
    }
}

/// One kernel rule: expressions evaluated left to right.
#[derive(Clone, Debug)]
pub struct KRule {
    pub exprs: Vec<Expr>,
    pub comment: Option<String>,
}

impl fmt::Display for KRule {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let e: Vec<_> = self.exprs.iter().map(Expr::to_string).collect();
        write!(f, "{}", e.join(" "))?;
        match &self.comment {
            Some(c) => write!(f, " comment \"{c}\""),
            None => Ok(()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct KChain {
    pub name: &'static str,
    pub nat: bool,
    pub hook: &'static str,
    pub prio: i32,
    pub drop: bool,
    pub rules: Vec<KRule>,
}

impl fmt::Display for KChain {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let (kind, policy) = (if self.nat { "nat" } else { "filter" }, if self.drop { "drop" } else { "accept" });
        writeln!(f, "  chain {} {{\n    type {kind} hook {} priority {}; policy {policy};", self.name, self.hook, self.prio)?;
        for r in &self.rules {
            writeln!(f, "    {r}")?;
        }
        writeln!(f, "  }}")
    }
}

/// A named counter set of the stats table.
pub struct StatSet {
    pub name: &'static str,
    pub key: &'static [Field],
    pub size: u32,
    pub timeout_ms: Option<u64>,
}

const CONV_TIMEOUT: Option<u64> = Some(30 * 60 * 1000);
const CONV4: &[Field] = &[Field::Saddr(false), Field::Daddr(false), Field::L4proto, Field::Dport];
const CONV6: &[Field] = &[Field::Saddr(true), Field::Daddr(true), Field::L4proto, Field::Dport];
const PORT: &[Field] = &[Field::L4proto, Field::Dport];

const fn stat_set(name: &'static str, key: &'static [Field], size: u32, timeout_ms: Option<u64>) -> StatSet {
    StatSet { name, key, size, timeout_ms }
}

/// The layout must stay as is: the table outlives applies, and the kernel refuses to
/// re-add a set whose definition changed (use a new table name for that).
pub const STAT_SETS: [StatSet; 10] = [
    stat_set("port_in", PORT, 65535, None),
    stat_set("port_out", PORT, 65535, None),
    stat_set("port_fwd", PORT, 65535, None),
    stat_set("flows", &[Field::Iif, Field::Oif], 4096, None),
    // This host's own traffic per interface (no out-iface on input, no in-iface on output).
    stat_set("host_in", &[Field::Iif], 1024, None),
    stat_set("host_out", &[Field::Oif], 1024, None),
    // Conversations: client . server . proto . service port. "up" = client->server packets,
    // "down" = server->client. Idle entries expire after 30 minutes.
    stat_set("conv4_up", CONV4, 65535, CONV_TIMEOUT),
    stat_set("conv4_down", CONV4, 65535, CONV_TIMEOUT),
    stat_set("conv6_up", CONV6, 65535, CONV_TIMEOUT),
    stat_set("conv6_down", CONV6, 65535, CONV_TIMEOUT),
];

fn split_neg(s: &str) -> (bool, &str) {
    match s.trim().strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, s.trim()),
    }
}

fn ifname(name: &str) -> Vec<u8> {
    let mut v = name.as_bytes().to_vec();
    v.resize(IFNAME_LEN, 0);
    v
}

fn iface_match(field: Field, s: &str) -> Result<Expr> {
    let (neg, body) = split_neg(s);
    let mut items = Vec::new();
    for name in body.split(',').map(str::trim) {
        let wildcard = name.ends_with('*');
        let core = name.strip_suffix('*').unwrap_or(name);
        if name == "*" {
            bail!("interface \"*\" matches everything: leave the field unset instead");
        }
        if core.is_empty()
            || core.len() >= IFNAME_LEN
            || !core.chars().all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
        {
            bail!("invalid interface name {name:?}");
        }
        let pad = |fill: u8| {
            let mut v = core.as_bytes().to_vec();
            v.resize(IFNAME_LEN, fill);
            v
        };
        items.push(if wildcard {
            Item { text: name.into(), lo: pad(0), hi: pad(0xff), prefix: Some(core.len() * 8) }
        } else {
            Item::one(name, &pad(0))
        });
    }
    Ok(Expr::Match { field, neg, items })
}

fn ip_bytes(s: &str) -> Option<Vec<u8>> {
    match s.trim().parse().ok()? {
        IpAddr::V4(a) => Some(Ipv4Addr::octets(&a).to_vec()),
        IpAddr::V6(a) => Some(Ipv6Addr::octets(&a).to_vec()),
    }
}

fn addr_item(a: &str) -> Option<Item> {
    if let Some((ip, bits)) = a.split_once('/') {
        let (mut lo, bits) = (ip_bytes(ip)?, bits.parse::<usize>().ok()?);
        if bits > lo.len() * 8 {
            return None;
        }
        let mut hi = lo.clone();
        for (i, (l, h)) in lo.iter_mut().zip(&mut hi).enumerate() {
            let host = 0xffu8.checked_shr(bits.saturating_sub(i * 8) as u32).unwrap_or(0);
            *l &= !host;
            *h |= host;
        }
        return Some(Item { text: a.into(), lo, hi, prefix: Some(bits) });
    }
    let (lo, hi) = match a.split_once('-') {
        Some((l, h)) => (ip_bytes(l)?, ip_bytes(h)?),
        None => (ip_bytes(a)?, ip_bytes(a)?),
    };
    (lo.len() == hi.len() && lo <= hi).then(|| Item { text: a.into(), lo, hi, prefix: None })
}

/// `field` maps the address family (true = IPv6) to the source or destination field.
fn addr_match(field: fn(bool) -> Field, s: &str) -> Result<(bool, Expr)> {
    let (neg, body) = split_neg(s);
    let mut items = Vec::new();
    for a in body.split(',').map(str::trim) {
        match addr_item(a) {
            Some(i) => items.push(i),
            None => bail!("invalid address {a:?} (use IP, CIDR or range)"),
        }
    }
    let v6 = items[0].lo.len() == 16;
    if items.iter().any(|i| (i.lo.len() == 16) != v6) {
        bail!("cannot mix IPv4 and IPv6 in {s:?}");
    }
    Ok((v6, Expr::Match { field: field(v6), neg, items }))
}

fn port_range(p: &str) -> Option<(u16, u16)> {
    let (lo, hi) = p.split_once('-').unwrap_or((p, p));
    let (lo, hi) = (lo.parse().ok()?, hi.parse().ok()?);
    (lo <= hi).then_some((lo, hi))
}

fn port_match(field: Field, s: &str) -> Result<Expr> {
    let (neg, body) = split_neg(s);
    let mut items = Vec::new();
    for p in body.split(',').map(str::trim) {
        let Some((lo, hi)) = port_range(p) else { bail!("invalid port {p:?} (use 80, 80,443 or 8000-9000)") };
        items.push(Item { text: p.into(), lo: lo.to_be_bytes().to_vec(), hi: hi.to_be_bytes().to_vec(), prefix: None });
    }
    Ok(Expr::Match { field, neg, items })
}

fn l4proto(protos: &[(&str, u8)]) -> Expr {
    Expr::Match { field: Field::L4proto, neg: false, items: protos.iter().map(|(t, n)| Item::one(t, &[*n])).collect() }
}

const TCP: (&str, u8) = ("tcp", 6);
const UDP: (&str, u8) = ("udp", 17);
const ICMPV6: (&str, u8) = ("ipv6-icmp", 58);

/// Expressions for a match, plus the address family it is limited to, if any.
fn match_exprs(m: &Match) -> Result<(Vec<Expr>, Option<bool>)> {
    let mut p = Vec::new();
    let mut family = None;
    if let Some(v) = &m.iif {
        p.push(iface_match(Field::Iif, v)?);
    }
    if let Some(v) = &m.oif {
        p.push(iface_match(Field::Oif, v)?);
    }
    for (v, field) in [(&m.src, Field::Saddr as fn(bool) -> Field), (&m.dst, Field::Daddr)] {
        if let Some(v) = v {
            let (v6, e) = addr_match(field, v)?;
            if family.is_some_and(|f| f != v6) {
                bail!("source and destination must both be IPv4 or both IPv6");
            }
            family = Some(v6);
            p.push(e);
        }
    }
    let ports = m.sport.is_some() || m.dport.is_some();
    match m.proto {
        Some(Proto::Tcp) => p.push(l4proto(&[TCP])),
        Some(Proto::Udp) => p.push(l4proto(&[UDP])),
        Some(Proto::Icmp) | Some(Proto::Icmpv6) if ports => bail!("ports need tcp or udp"),
        Some(Proto::Icmp) => p.push(l4proto(&[("icmp", 1)])),
        Some(Proto::Icmpv6) => p.push(l4proto(&[ICMPV6])),
        None if ports => p.push(l4proto(&[TCP, UDP])),
        None => {}
    }
    if let Some(v) = &m.sport {
        p.push(port_match(Field::Sport, v)?);
    }
    if let Some(v) = &m.dport {
        p.push(port_match(Field::Dport, v)?);
    }
    Ok((p, family))
}

fn krule(mut exprs: Vec<Expr>, then: impl IntoIterator<Item = Expr>, tag: impl fmt::Display) -> KRule {
    exprs.extend(then);
    KRule { exprs, comment: Some(format!("gelu:{tag}")) }
}

/// Exceptions are emitted before their rule (recursively), so first match wins.
fn emit_rule(out: &mut Vec<KRule>, r: &Rule, parent: &Match) -> Result<()> {
    if !r.enabled {
        return Ok(());
    }
    let m = parent.merged(&r.m);
    for e in &r.exceptions {
        emit_rule(out, e, &m)?;
    }
    let (exprs, _) = match_exprs(&m).map_err(|e| anyhow::anyhow!("rule #{}: {e}", r.id))?;
    let mut then = vec![Expr::Counter];
    if r.log {
        then.push(Expr::Log(format!("gelu:{} ", r.id)));
    }
    then.push(match r.action {
        Action::Accept => Expr::Accept,
        Action::Drop => Expr::Drop,
        Action::Reject => Expr::Reject,
    });
    out.push(krule(exprs, then, r.id));
    Ok(())
}

/// `1.2.3.4`, `1.2.3.4-1.2.3.9`, `1.2.3.4:80`, `1.2.3.4:80-90`, `:80`, `fd00::1`, `[fd00::1]:80`
fn nat_target(to: &str) -> Option<NatTarget> {
    let (addr, port) = if to.starts_with('[') {
        let end = to.rfind(']')?;
        let rest = &to[end + 1..];
        let port = if rest.is_empty() { None } else { Some(rest.strip_prefix(':')?) };
        (&to[..=end], port)
    } else if to.matches(':').count() > 1 {
        (to, None)
    } else {
        match to.split_once(':') {
            Some((a, p)) => (a, Some(p)),
            None => (to, None),
        }
    };
    let port = match port {
        Some(p) => Some(port_range(p)?),
        None => None,
    };
    let addr = if addr.is_empty() {
        port?; // needs at least one of address and port
        None
    } else {
        let (lo, hi) = addr.split_once('-').unwrap_or((addr, addr));
        let ip = |s: &str| ip_bytes(s.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(s));
        let (lo, hi) = (ip(lo)?, ip(hi)?);
        if lo.len() != hi.len() || lo > hi {
            return None;
        }
        Some((lo, hi))
    };
    Some(NatTarget { v6: addr.as_ref().is_some_and(|a| a.0.len() == 16), text: to.into(), addr, port })
}

fn nat_rule(n: &Nat) -> Result<KRule> {
    let (exprs, family) = match_exprs(&n.m)?;
    let action = match (n.kind, &n.to) {
        (NatKind::Masquerade, _) => Expr::Masquerade,
        (k, None) => bail!("{} needs a --to target", k.as_str()),
        (k, Some(to)) => {
            let Some(target) = nat_target(to) else { bail!("invalid NAT target {to:?}") };
            if family.is_some_and(|f| f != target.v6) {
                bail!("NAT target {to:?} and the matched addresses must both be IPv4 or both IPv6");
            }
            let l4 = matches!(n.m.proto, Some(Proto::Tcp | Proto::Udp)) || n.m.sport.is_some() || n.m.dport.is_some();
            if target.port.is_some() && !l4 {
                bail!("a port in the NAT target needs --proto tcp/udp or a port match");
            }
            Expr::Nat { dnat: k == NatKind::Dnat, target }
        }
    };
    Ok(krule(exprs, [Expr::Counter, action], n.id))
}

/// Counting chains: they never drop anything.
pub fn stats_chains() -> Vec<KChain> {
    let update = |set: &str, key: &[Field]| Expr::Update { set: set.into(), key: key.to_vec() };
    // Key every packet by the connection's *service* port (the original dport),
    // so replies are counted against the same port instead of an ephemeral one.
    let by_port = |set: &str| {
        let mut rules = Vec::new();
        let mut add = |reply: bool, e: Expr| {
            let dir = Item::one(if reply { "reply" } else { "original" }, &[reply as u8]);
            let dir = Expr::Match { field: Field::CtDirection, neg: false, items: vec![dir] };
            rules.push(KRule { exprs: vec![l4proto(&[TCP, UDP]), dir, e], comment: None });
        };
        add(false, update(set, &[Field::L4proto, Field::Dport]));
        add(true, update(set, &[Field::L4proto, Field::Sport]));
        // Replies are stored under the same (client, server, port) key, addresses swapped.
        for (v6, v) in [(false, 4), (true, 6)] {
            let (s, d) = (Field::Saddr(v6), Field::Daddr(v6));
            add(false, update(&format!("conv{v}_up"), &[s, d, Field::L4proto, Field::Dport]));
            add(true, update(&format!("conv{v}_down"), &[d, s, Field::L4proto, Field::Sport]));
        }
        rules
    };
    let chain = |name, hook, set, iface_set, key: &[Field]| {
        let mut rules = by_port(set);
        rules.push(KRule { exprs: vec![update(iface_set, key)], comment: None });
        KChain { name, nat: false, hook, prio: COUNT_PRIO, drop: false, rules }
    };
    vec![
        chain("cnt_in", "input", "port_in", "host_in", &[Field::Iif]),
        chain("cnt_out", "output", "port_out", "host_out", &[Field::Oif]),
        chain("cnt_fwd", "forward", "port_fwd", "flows", &[Field::Iif, Field::Oif]),
    ]
}

/// Live screen counters. Entries vanish 20 s after the last packet, so a flood of forged
/// addresses can only fill these briefly; the rule counters stay exact regardless.
pub const LIVE_SETS: [StatSet; 6] = [
    stat_set("src4", &[Field::Saddr(false)], LIVE_SIZE, LIVE_TIMEOUT),
    stat_set("src6", &[Field::Saddr(true)], LIVE_SIZE, LIVE_TIMEOUT),
    stat_set("syn4", &[Field::Saddr(false)], LIVE_SIZE, LIVE_TIMEOUT),
    stat_set("syn6", &[Field::Saddr(true)], LIVE_SIZE, LIVE_TIMEOUT),
    stat_set("target", PORT, LIVE_SIZE, LIVE_TIMEOUT),
    stat_set("target_syn", PORT, LIVE_SIZE, LIVE_TIMEOUT),
];
/// The kernel re-walks a set from the start for every 32 KB it returns, so reading gets
/// slower with the square of the size. This keeps a full set quick to read every second.
pub const LIVE_SIZE: u32 = 16384;
const LIVE_TIMEOUT: Option<u64> = Some(20 * 1000);

/// Counts what arrives and gets past the cage. Never drops anything.
pub fn live_chains() -> Vec<KChain> {
    let update = |set: &str, key: &[Field]| Expr::Update { set: set.into(), key: key.to_vec() };
    let count = |exprs| KRule { exprs, comment: None };
    let syn = || vec![l4proto(&[TCP]), Expr::TcpSyn];
    let with = |mut v: Vec<Expr>, e| {
        v.push(e);
        v
    };
    let lo = Expr::Match { field: Field::Iif, neg: false, items: vec![Item::one("lo", &ifname("lo"))] };
    let rules = vec![
        count(vec![lo, Expr::Accept]),
        krule(vec![], [Expr::Counter], "in"),
        krule(syn(), [Expr::Counter], "syn"),
        count(vec![update("src4", &[Field::Saddr(false)])]),
        count(vec![update("src6", &[Field::Saddr(true)])]),
        count(vec![l4proto(&[TCP, UDP]), update("target", PORT)]),
        count(with(syn(), update("syn4", &[Field::Saddr(false)]))),
        count(with(syn(), update("syn6", &[Field::Saddr(true)]))),
        count(with(syn(), update("target_syn", PORT))),
    ];
    vec![KChain { name: "arriving", nat: false, hook: "prerouting", prio: LIVE_PRIO, drop: false, rules }]
}

/// (set, IPv6, whole network) for each kind of cage entry.
pub const CAGE_SETS: [(&str, bool, bool); 4] = [("ip4", false, false), ("net4", false, true), ("ip6", true, false), ("net6", true, true)];

/// Nothing gets in from a caged address, and nothing gets out to it.
pub fn cage_chains() -> Vec<KChain> {
    let drop = |field, set: &str, tag| krule(vec![Expr::InSet { field, set: set.into() }], [Expr::Counter, Expr::Drop], tag);
    let from = |(set, v6, net): (&str, bool, bool)| drop(if net { Field::SaddrNet(v6) } else { Field::Saddr(v6) }, set, "caged");
    let to = |(set, v6, net): (&str, bool, bool)| drop(if net { Field::DaddrNet(v6) } else { Field::Daddr(v6) }, set, "caged-out");
    let chain = |name, hook, rules| KChain { name, nat: false, hook, prio: CAGE_PRIO, drop: false, rules };
    vec![
        chain("arriving", "prerouting", CAGE_SETS.into_iter().map(from).chain(CAGE_SETS.into_iter().map(to)).collect()),
        chain("leaving", "output", CAGE_SETS.into_iter().map(to).collect()),
    ]
}

/// The filter and NAT chains. Fails on invalid values, so it doubles as config validation.
pub fn filter_chains(cfg: &Config) -> Result<Vec<KChain>> {
    let mut chains = Vec::new();
    for h in Hook::ALL {
        let c = cfg.chain(h);
        if c.policy == Action::Reject {
            bail!("{} policy must be accept or drop", h.as_str());
        }
        let mut rules = Vec::new();
        if cfg.stateful {
            rules.push(krule(vec![Expr::CtEstablished], [Expr::Counter, Expr::Accept], "established"));
        }
        if h == Hook::Input && c.policy == Action::Drop {
            rules.push(krule(vec![iface_match(Field::Iif, "lo")?], [Expr::Accept], "loopback"));
            let types = [("nd-neighbor-solicit", 135), ("nd-neighbor-advert", 136), ("nd-router-advert", 134)];
            let types = types.iter().map(|(t, n)| Item::one(t, &[*n])).collect();
            let nd = Expr::Match { field: Field::Icmpv6Type, neg: false, items: types };
            rules.push(krule(vec![l4proto(&[ICMPV6]), nd], [Expr::Accept], "ipv6-nd"));
        }
        for r in &c.rules {
            emit_rule(&mut rules, r, &Match::default())?;
        }
        chains.push(KChain { name: h.as_str(), nat: false, hook: h.as_str(), prio: FILTER_PRIO, drop: c.policy == Action::Drop, rules });
    }
    let (mut pre, mut post) = (Vec::new(), Vec::new());
    for n in cfg.nat.iter().filter(|n| n.enabled) {
        let r = nat_rule(n).map_err(|e| anyhow::anyhow!("nat #{}: {e}", n.id))?;
        if n.kind == NatKind::Dnat { &mut pre } else { &mut post }.push(r);
    }
    chains.push(KChain { name: "prerouting", nat: true, hook: "prerouting", prio: DNAT_PRIO, drop: false, rules: pre });
    chains.push(KChain { name: "postrouting", nat: true, hook: "postrouting", prio: SNAT_PRIO, drop: false, rules: post });
    Ok(chains)
}

fn table_text(name: &str, sets: &str, chains: &[KChain]) -> String {
    let mut s = format!("table inet {name} {{\n{sets}");
    for c in chains {
        let _ = write!(s, "{c}");
    }
    s + "}\n"
}

/// Everything `apply` loads, in nft syntax, for reading.
pub fn describe(cfg: &Config) -> Result<String> {
    let mut sets = String::new();
    for s in &STAT_SETS {
        let key: Vec<_> = s.key.iter().map(|f| match f {
            Field::Iif | Field::Oif => "ifname",
            Field::Saddr(false) | Field::Daddr(false) => "ipv4_addr",
            Field::Saddr(true) | Field::Daddr(true) => "ipv6_addr",
            Field::L4proto => "inet_proto",
            _ => "inet_service",
        }).collect();
        let t = if s.timeout_ms.is_some() { "flags dynamic,timeout; timeout 30m;" } else { "flags dynamic;" };
        let _ = writeln!(sets, "  set {} {{ type {}; {t} size {}; }}", s.name, key.join(" . "), s.size);
    }
    Ok(table_text(STATS, &sets, &stats_chains()) + &table_text(TABLE, "", &filter_chains(cfg)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: u32, action: Action, m: Match, exceptions: Vec<Rule>) -> Rule {
        Rule { id, action, m, log: false, enabled: true, comment: None, exceptions }
    }

    #[test]
    fn exceptions_come_first_and_inherit() {
        let mut cfg = Config::default();
        let parent = Match { iif: Some("br-a".into()), oif: Some("wlp0s20f3".into()), ..Default::default() };
        let exc = Match { proto: Some(Proto::Tcp), dport: Some("443".into()), dst: Some("10.0.0.5".into()), ..Default::default() };
        let exc2 = Match { src: Some("172.18.0.9".into()), ..Default::default() };
        cfg.forward.rules.push(rule(
            1,
            Action::Drop,
            parent,
            vec![rule(2, Action::Accept, exc, vec![rule(3, Action::Drop, exc2, vec![])])],
        ));
        let s = table_text(TABLE, "", &filter_chains(&cfg).unwrap());
        let i3 = s.find("gelu:3").unwrap();
        let i2 = s.find("gelu:2").unwrap();
        let i1 = s.find("gelu:1\"").unwrap();
        assert!(i3 < i2 && i2 < i1, "{s}");
        assert!(s.contains(
            "iifname \"br-a\" oifname \"wlp0s20f3\" ip saddr 172.18.0.9 ip daddr 10.0.0.5 meta l4proto tcp th dport 443 counter drop comment \"gelu:3\""
        ), "{s}");
    }

    #[test]
    fn rejects_injection() {
        let m = Match { iif: Some("eth0\" accept".into()), ..Default::default() };
        assert!(match_exprs(&m).is_err());
        let m = Match { iif: Some("*,eth0".into()), ..Default::default() };
        assert!(match_exprs(&m).is_err());
        let m = Match { dport: Some("22; flush ruleset".into()), ..Default::default() };
        assert!(match_exprs(&m).is_err());
    }

    #[test]
    fn lists_and_negation() {
        let m = Match { src: Some("!10.0.0.0/8,192.168.0.0/16".into()), dport: Some("80,443".into()), ..Default::default() };
        assert_eq!(
            match_exprs(&m).unwrap().0.iter().map(Expr::to_string).collect::<Vec<_>>().join(" "),
            "ip saddr != { 10.0.0.0/8, 192.168.0.0/16 } meta l4proto { tcp, udp } th dport { 80, 443 }"
        );
    }

    #[test]
    fn address_ranges() {
        let r = |s: &str| addr_item(s).map(|i| (i.lo, i.hi));
        assert_eq!(r("10.1.2.3/20"), Some((vec![10, 1, 0, 0], vec![10, 1, 15, 255])));
        assert_eq!(r("0.0.0.0/0"), Some((vec![0; 4], vec![255; 4])));
        assert_eq!(r("1.2.3.4/32"), Some((vec![1, 2, 3, 4], vec![1, 2, 3, 4])));
        assert_eq!(r("1.1.1.1-1.1.1.9"), Some((vec![1, 1, 1, 1], vec![1, 1, 1, 9])));
        for bad in ["1.2.3.4/33", "1.2.3", "1.1.1.9-1.1.1.1", "1.1.1.1-::1", ""] {
            assert!(r(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn nat_targets() {
        let t = |s: &str| nat_target(s).map(|t| (t.v6, t.addr.map(|a| a.1), t.port));
        assert_eq!(t("10.0.0.5:80"), Some((false, Some(vec![10, 0, 0, 5]), Some((80, 80)))));
        assert_eq!(t("10.0.0.5-10.0.0.9:80-90"), Some((false, Some(vec![10, 0, 0, 9]), Some((80, 90)))));
        assert_eq!(t(":8080"), Some((false, None, Some((8080, 8080)))));
        let one = Ipv6Addr::LOCALHOST.octets().to_vec();
        assert_eq!(t("[::1]:80"), Some((true, Some(one.clone()), Some((80, 80)))));
        assert_eq!(t("::1"), Some((true, Some(one), None)));
        for bad in ["", ":", "x", "1.2.3.4:", "[::1]80", "1.2.3.4:99999"] {
            assert!(t(bad).is_none(), "{bad}");
        }
    }
}

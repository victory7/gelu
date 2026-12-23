//! gelu's view of the kernel's nf_tables, spoken directly over netlink (no `nft` binary):
//! atomic apply, backup/restore, counter readout, and listing of everyone's base chains.

use crate::compile::{self, CAGE, Field, LEGACY_STATS, LIVE, LIVE_SETS, STAT_SETS, STATS, StatSet, TABLE};
use crate::encode::{self, ANON_SET, NFPROTO_INET, abi::*};
use crate::existing::BaseChain;
use crate::model::Config;
use crate::netlink::{Attrs, Batch, NLA_F_NESTED, NLM_F_APPEND, NLM_F_CREATE, NlError, cstr, dump, get, get_str, get_u32, get_u64, parse};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counter {
    pub packets: u64,
    pub bytes: u64,
}

impl std::ops::AddAssign for Counter {
    fn add_assign(&mut self, o: Counter) {
        self.packets += o.packets;
        self.bytes += o.bytes;
    }
}

/// The counter inside an expression ({name, data}), if it is one.
pub fn counter_of(expr: &[u8]) -> Option<Counter> {
    if get_str(expr, EXPR_NAME)? != "counter" {
        return None;
    }
    let d = get(expr, EXPR_DATA)?;
    Some(Counter { packets: get_u64(d, COUNTER_PACKETS)?, bytes: get_u64(d, COUNTER_BYTES)? })
}

/// Why the kernel can't run gelu's rules, if it can't. "Not root" doesn't count.
pub fn unsupported() -> Option<String> {
    match tables() {
        Err(e) if e.errno != libc::EPERM && e.errno != libc::EACCES => Some(format!("kernel nf_tables is not available ({e})")),
        _ => None,
    }
}

/// (family, name) of every table.
fn tables() -> Result<Vec<(u8, String)>, NlError> {
    let t = dump(GETTABLE, 0, "listing tables", &Attrs::default())?;
    Ok(t.iter().filter_map(|(f, a)| Some((*f, get_str(a, TABLE_NAME)?))).collect())
}

/// Is one of our tables loaded? Err if we can't ask (not root).
pub fn loaded(table: &str) -> Result<bool, NlError> {
    Ok(tables()?.iter().any(|(f, n)| *f == NFPROTO_INET && n == table))
}

/// (filter, stats) tables loaded? Err if we can't ask (not root).
pub fn loaded_tables() -> Result<(bool, bool)> {
    let t = tables()?;
    let has = |name: &str| t.iter().any(|(f, n)| *f == NFPROTO_INET && n == name);
    Ok((has(TABLE), has(STATS)))
}

/// Loads counters, filter and NAT in one transaction: all of it or nothing.
pub fn apply(cfg: &Config) -> Result<()> {
    let chains = compile::filter_chains(cfg)?;
    let mut b = Batch::default();
    encode::stats(&mut b);
    encode::reset_table(&mut b, TABLE);
    encode::chains(&mut b, TABLE, &chains);
    b.commit().context("the kernel rejected the ruleset")
}

/// The transaction that brings `inet gelu` back to an earlier state.
pub struct Backup(Batch);

impl Backup {
    pub fn restore(&self) -> Result<()> {
        self.0.commit().context("restoring the previous ruleset")
    }
}

/// Copies the listed attributes unchanged.
fn copy(to: &mut Attrs, from: &[u8], which: &[u16]) {
    for (t, d) in parse(from).filter(|(t, _)| which.contains(t)) {
        to.put(t, d);
    }
}

/// Snapshot of the loaded `inet gelu` (or of its absence), including rule counters.
/// Reads kernel objects rather than the config, so it also covers rulesets loaded by older versions.
pub fn backup() -> Result<Backup> {
    let mut b = Batch::default();
    if !loaded_tables()?.0 {
        encode::add_table(&mut b, TABLE);
        encode::del_table(&mut b, TABLE);
        return Ok(Backup(b));
    }
    encode::reset_table(&mut b, TABLE);
    let in_table = |t: u16| {
        let mut a = Attrs::default();
        a.str(t, TABLE);
        a
    };
    let ours = |name_attr: u16| move |(f, a): &(u8, Vec<u8>)| *f == NFPROTO_INET && get_str(a, name_attr).as_deref() == Some(TABLE);

    for (_, c) in dump(GETCHAIN, NFPROTO_INET, "reading chains", &Attrs::default())?.iter().filter(|c| ours(CHAIN_TABLE)(c)) {
        b.push(NEWCHAIN, NLM_F_CREATE, NFPROTO_INET, "restoring a chain", |a| {
            copy(a, c, &[CHAIN_TABLE, CHAIN_NAME, CHAIN_HOOK, CHAIN_POLICY, CHAIN_TYPE]);
        });
    }

    // The table only has anonymous sets. The kernel names those itself, so they get new ids here.
    let mut ids = HashMap::new();
    for (_, s) in dump(GETSET, NFPROTO_INET, "reading sets", &in_table(SET_TABLE))?.iter().filter(|s| ours(SET_TABLE)(s)) {
        let name = get_str(s, SET_NAME).unwrap_or_default();
        let id = b.new_set_id();
        b.push(NEWSET, NLM_F_CREATE, NFPROTO_INET, "restoring a match list", |a| {
            copy(a, s, &[SET_TABLE, SET_FLAGS, SET_KEY_TYPE, SET_KEY_LEN, SET_POLICY, SET_DESC, SET_USERDATA]);
            a.str(SET_NAME, ANON_SET);
            a.u32(SET_ID, id);
        });
        let elems: Vec<_> = elements(TABLE, &name)?
            .iter()
            .filter_map(|e| Some((get(get(e, ELEM_KEY)?, DATA_VALUE)?.to_vec(), get_u32(e, ELEM_FLAGS).unwrap_or(0))))
            .collect();
        encode::set_elements(&mut b, TABLE, id, &elems);
        ids.insert(name, id);
    }

    for (_, r) in dump(GETRULE, NFPROTO_INET, "reading rules", &in_table(RULE_TABLE))?.iter().filter(|r| ours(RULE_TABLE)(r)) {
        let mut list = Attrs::default();
        for (_, e) in parse(get(r, RULE_EXPRESSIONS).unwrap_or_default()) {
            let set = (get_str(e, EXPR_NAME).as_deref() == Some("lookup"))
                .then(|| get(e, EXPR_DATA))
                .flatten()
                .and_then(|d| Some((d, *ids.get(&get_str(d, LOOKUP_SET)?)?)));
            match set {
                None => list.put(LIST_ELEM | NLA_F_NESTED, e),
                Some((d, id)) => list.nest(LIST_ELEM, |x| {
                    x.str(EXPR_NAME, "lookup");
                    x.nest(EXPR_DATA, |x| {
                        for (t, v) in parse(d).filter(|(t, _)| *t != LOOKUP_SET) {
                            x.put(t, v);
                        }
                        x.str(LOOKUP_SET, ANON_SET);
                        x.u32(LOOKUP_SET_ID, id);
                    });
                }),
            }
        }
        b.push(NEWRULE, NLM_F_CREATE | NLM_F_APPEND, NFPROTO_INET, "restoring a rule", |a| {
            copy(a, r, &[RULE_TABLE, RULE_CHAIN, RULE_USERDATA]);
            a.nest(RULE_EXPRESSIONS, |l| *l = list);
        });
    }
    Ok(Backup(b))
}

/// Returns false if the table wasn't loaded.
pub fn delete_table(name: &str) -> Result<bool> {
    let mut b = Batch::default();
    encode::del_table(&mut b, name);
    match b.commit() {
        Ok(()) => Ok(true),
        Err(e) if e.errno == libc::ENOENT => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Every base chain of every tool, unsorted.
pub fn base_chains() -> Result<Vec<BaseChain>, NlError> {
    let all = dump(GETCHAIN, 0, "listing chains", &Attrs::default())?;
    Ok(all.iter().filter_map(|(family, a)| base_chain(*family, a)).collect())
}

fn base_chain(family: u8, a: &[u8]) -> Option<BaseChain> {
    let hook = get(a, CHAIN_HOOK)?; // regular chains have none
    let fam = match family {
        1 => "inet",
        2 => "ip",
        3 => "arp",
        5 => "netdev",
        7 => "bridge",
        10 => "ip6",
        _ => "?",
    };
    let hooks: &[&str] = match fam {
        "netdev" => &["ingress", "egress"],
        "arp" => &["input", "output", "forward"],
        _ => &["prerouting", "input", "forward", "output", "postrouting", "ingress"],
    };
    let table = get_str(a, CHAIN_TABLE)?;
    Some(BaseChain {
        ours: family == NFPROTO_INET && [TABLE, STATS, LEGACY_STATS, CAGE, LIVE].contains(&table.as_str()),
        family: fam.into(),
        table,
        name: get_str(a, CHAIN_NAME)?,
        kind: get_str(a, CHAIN_TYPE).unwrap_or_default(),
        hook: hooks.get(get_u32(hook, HOOK_NUM)? as usize).unwrap_or(&"?").to_string(),
        prio: get_u32(hook, HOOK_PRIORITY)? as i32 as i64,
        policy: if get_u32(a, CHAIN_POLICY) == Some(0) { "drop" } else { "accept" }.into(),
    })
}

/// Raw elements of a set.
pub fn elements(table: &str, set: &str) -> Result<Vec<Vec<u8>>, NlError> {
    let mut a = Attrs::default();
    a.str(ELEMS_TABLE, table);
    a.str(ELEMS_SET, set);
    let msgs = dump(GETSETELEM, NFPROTO_INET, &format!("reading set {set}"), &a)?;
    Ok(msgs.iter().flat_map(|(_, m)| parse(get(m, ELEMS_LIST).unwrap_or_default())).map(|(_, e)| e.to_vec()).collect())
}

/// Splits a set key into its fields, as text.
fn decode_key(fields: &[Field], mut key: &[u8]) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    for f in fields {
        let v = key.get(..f.len())?;
        parts.push(match f {
            Field::Iif | Field::Oif => cstr(v),
            Field::Saddr(false) | Field::Daddr(false) | Field::SaddrNet(false) | Field::DaddrNet(false) => Ipv4Addr::from(<[u8; 4]>::try_from(v).ok()?).to_string(),
            Field::Saddr(true) | Field::Daddr(true) | Field::SaddrNet(true) | Field::DaddrNet(true) => Ipv6Addr::from(<[u8; 16]>::try_from(v).ok()?).to_string(),
            Field::Sport | Field::Dport => u16::from_be_bytes(v.try_into().ok()?).to_string(),
            Field::L4proto => match v[0] {
                6 => "tcp".into(),
                17 => "udp".into(),
                n => n.to_string(),
            },
            Field::Icmpv6Type | Field::CtDirection => v[0].to_string(),
        });
        key = key.get(encode::padded(*f)..).unwrap_or_default();
    }
    Some(parts)
}

/// Elements of a counter set in the stats table: (key parts, counter).
pub fn set_elems(set: &str) -> Result<Vec<(Vec<String>, Counter)>> {
    let Some(def) = STAT_SETS.iter().find(|s| s.name == set) else { bail!("unknown counter set {set}") };
    counter_elems(STATS, def)
}

/// Counters behind the Live screen, by set name.
pub fn live_elems(set: &str) -> Result<Vec<(Vec<String>, Counter)>> {
    let Some(def) = LIVE_SETS.iter().find(|s| s.name == set) else { bail!("unknown live set {set}") };
    counter_elems(LIVE, def)
}

/// Starts counting for the Live screen. Returns false if it was already running.
pub fn start_live() -> Result<bool> {
    if loaded(LIVE)? {
        return Ok(false);
    }
    let mut b = Batch::default();
    encode::live(&mut b);
    b.commit().context("starting live counters")?;
    Ok(true)
}

fn counter_elems(table: &str, def: &StatSet) -> Result<Vec<(Vec<String>, Counter)>> {
    let elems = elements(table, def.name)?;
    Ok(elems
        .iter()
        .filter_map(|e| {
            let key = decode_key(def.key, get(get(e, ELEM_KEY)?, DATA_VALUE)?)?;
            Some((key, get(e, ELEM_EXPR).and_then(counter_of).unwrap_or_default()))
        })
        .collect())
}

/// Per-rule hit counters of one table, keyed by the comment text (`gelu:<id>`).
/// Rules sharing a comment are added up.
pub fn rule_counters(table: &str) -> Result<HashMap<String, Counter>> {
    if !loaded(table)? {
        bail!("table inet {table} is not loaded");
    }
    let mut filter = Attrs::default();
    filter.str(RULE_TABLE, table);
    let mut m: HashMap<String, Counter> = HashMap::new();
    for (family, r) in dump(GETRULE, NFPROTO_INET, "reading rule counters", &filter)? {
        // Older kernels ignore the filter.
        if family != NFPROTO_INET || get_str(&r, RULE_TABLE).as_deref() != Some(table) {
            continue;
        }
        let Some(comment) = get(&r, RULE_USERDATA).and_then(comment) else { continue };
        let c = parse(get(&r, RULE_EXPRESSIONS).unwrap_or_default()).find_map(|(_, e)| counter_of(e));
        *m.entry(comment).or_default() += c.unwrap_or_default();
    }
    Ok(m)
}

/// Rule user data is a list of (type u8, length u8, value).
fn comment(mut u: &[u8]) -> Option<String> {
    loop {
        let (t, len) = (*u.first()?, *u.get(1)? as usize);
        let v = u.get(2..2 + len)?;
        if t == UDATA_COMMENT {
            return Some(cstr(v));
        }
        u = &u[2 + len..];
    }
}

#[derive(Clone, Debug, Default)]
pub struct PortRow {
    pub proto: String,
    pub port: u16,
    pub input: Counter,
    pub output: Counter,
    pub forward: Counter,
}

pub fn ports() -> Result<Vec<PortRow>> {
    let mut map: HashMap<(String, u16), PortRow> = HashMap::new();
    for (set, which) in [("port_in", 0), ("port_out", 1), ("port_fwd", 2)] {
        for (key, c) in set_elems(set)? {
            if key.len() != 2 {
                continue;
            }
            let proto = key[0].clone();
            let Ok(port) = key[1].parse::<u16>() else { continue };
            let row = map.entry((proto.clone(), port)).or_insert_with(|| PortRow { proto, port, ..Default::default() });
            match which {
                0 => row.input = c,
                1 => row.output = c,
                _ => row.forward = c,
            }
        }
    }
    let mut v: Vec<PortRow> = map.into_values().collect();
    v.sort_by_key(|r| std::cmp::Reverse(r.input.packets + r.output.packets + r.forward.packets));
    Ok(v)
}

pub const THIS_HOST: &str = "this host";

/// Traffic per (in-interface, out-interface) pair: forwarded pairs plus
/// `iface -> this host` (input) and `this host -> iface` (output).
pub fn flows() -> Result<Vec<(String, String, Counter)>> {
    let mut v: Vec<_> = set_elems("flows")?
        .into_iter()
        .filter(|(k, _)| k.len() == 2)
        .map(|(k, c)| (k[0].clone(), k[1].clone(), c))
        .collect();
    // Older stats tables (before host_in/out existed) simply lack these sets.
    for (k, c) in set_elems("host_in").unwrap_or_default() {
        if let Some(i) = k.into_iter().next() {
            v.push((i, THIS_HOST.into(), c));
        }
    }
    for (k, c) in set_elems("host_out").unwrap_or_default() {
        if let Some(o) = k.into_iter().next() {
            v.push((THIS_HOST.into(), o, c));
        }
    }
    v.sort_by_key(|f| std::cmp::Reverse(f.2.bytes));
    Ok(v)
}

/// Kernel forwarding switches. Returns previous (ipv4, ipv6) values.
pub fn set_forwarding(on: bool) -> Result<(String, String)> {
    let v4 = "/proc/sys/net/ipv4/ip_forward";
    let v6 = "/proc/sys/net/ipv6/conf/all/forwarding";
    let prev = (
        std::fs::read_to_string(v4).unwrap_or_default().trim().to_string(),
        std::fs::read_to_string(v6).unwrap_or_default().trim().to_string(),
    );
    let val = if on { "1" } else { "0" };
    std::fs::write(v4, val).with_context(|| format!("writing {v4}"))?;
    let _ = std::fs::write(v6, val);
    Ok(prev)
}

pub fn restore_forwarding(prev: &(String, String)) {
    if !prev.0.is_empty() {
        let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", &prev.0);
    }
    if !prev.1.is_empty() {
        let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", &prev.1);
    }
}

/// One conversation: client -> server on a service port, both directions counted.
#[derive(Clone, Debug, Default)]
pub struct Conv {
    pub client: String,
    pub server: String,
    pub proto: String,
    pub port: u16,
    /// client -> server
    pub up: Counter,
    /// server -> client
    pub down: Counter,
}

pub fn conversations() -> Result<Vec<Conv>> {
    let mut map: HashMap<(String, String, String, u16), Conv> = HashMap::new();
    for (set, up) in [("conv4_up", true), ("conv4_down", false), ("conv6_up", true), ("conv6_down", false)] {
        for (k, c) in set_elems(set)? {
            if k.len() != 4 {
                continue;
            }
            let Ok(port) = k[3].parse::<u16>() else { continue };
            let proto = k[2].clone();
            let e = map.entry((k[0].clone(), k[1].clone(), proto.clone(), port)).or_insert_with(|| Conv {
                client: k[0].clone(),
                server: k[1].clone(),
                proto,
                port,
                ..Default::default()
            });
            if up {
                e.up += c;
            } else {
                e.down += c;
            }
        }
    }
    let mut v: Vec<Conv> = map.into_values().collect();
    v.sort_by_key(|c| std::cmp::Reverse(c.up.bytes + c.down.bytes));
    Ok(v)
}

/// Per-IP totals derived from conversations.
#[derive(Clone, Debug, Default)]
pub struct Host {
    pub ip: String,
    pub sent: Counter,
    pub recv: Counter,
    pub peers: usize,
}

pub fn hosts(convs: &[Conv]) -> Vec<Host> {
    let mut map: HashMap<&str, (Host, std::collections::HashSet<&str>)> = HashMap::new();
    for c in convs {
        for (ip, peer, sent, recv) in [(&c.client, &c.server, c.up, c.down), (&c.server, &c.client, c.down, c.up)] {
            let e = map.entry(ip).or_insert_with(|| (Host { ip: ip.clone(), ..Default::default() }, Default::default()));
            e.0.sent += sent;
            e.0.recv += recv;
            e.1.insert(peer);
        }
    }
    let mut v: Vec<Host> = map
        .into_values()
        .map(|(mut h, peers)| {
            h.peers = peers.len();
            h
        })
        .collect();
    v.sort_by_key(|h| std::cmp::Reverse(h.sent.bytes + h.recv.bytes));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_decode_with_padding() {
        let mut k = vec![10, 0, 0, 1, 10, 0, 0, 2, 17, 0, 0, 0, 0x14, 0xe9, 0, 0];
        let conv4 = STAT_SETS.iter().find(|s| s.name == "conv4_up").unwrap().key;
        assert_eq!(decode_key(conv4, &k).unwrap(), ["10.0.0.1", "10.0.0.2", "udp", "5353"]);
        k.truncate(12);
        assert!(decode_key(conv4, &k).is_none());
    }

    #[test]
    fn comment_among_other_user_data() {
        assert_eq!(comment(&[1, 1, 9, 0, 3, b'h', b'i', 0]).as_deref(), Some("hi"));
        assert_eq!(comment(&[0, 9, b'x']), None);
    }
}

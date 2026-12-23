//! Encodes compiled chains and rules as nf_tables netlink messages.
//! Numbers are from the kernel ABI, include/uapi/linux/netfilter/nf_tables.h.

use crate::compile::*;
use crate::netlink::{Attrs, Batch, NLM_F_APPEND, NLM_F_CREATE};

pub const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;

/// Message types and attribute numbers, shared with the readers in `nft`.
pub mod abi {
    pub const NEWTABLE: u16 = 0;
    pub const GETTABLE: u16 = 1;
    pub const DELTABLE: u16 = 2;
    pub const NEWCHAIN: u16 = 3;
    pub const GETCHAIN: u16 = 4;
    pub const NEWRULE: u16 = 6;
    pub const GETRULE: u16 = 7;
    pub const DELRULE: u16 = 8;
    pub const NEWSET: u16 = 9;
    pub const GETSET: u16 = 10;
    pub const NEWSETELEM: u16 = 12;
    pub const GETSETELEM: u16 = 13;
    pub const DELSETELEM: u16 = 14;

    pub const LIST_ELEM: u16 = 1;
    pub const TABLE_NAME: u16 = 1;

    pub const CHAIN_TABLE: u16 = 1;
    pub const CHAIN_NAME: u16 = 3;
    pub const CHAIN_HOOK: u16 = 4;
    pub const CHAIN_POLICY: u16 = 5;
    pub const CHAIN_TYPE: u16 = 7;
    pub const HOOK_NUM: u16 = 1;
    pub const HOOK_PRIORITY: u16 = 2;

    pub const RULE_TABLE: u16 = 1;
    pub const RULE_CHAIN: u16 = 2;
    pub const RULE_EXPRESSIONS: u16 = 4;
    pub const RULE_USERDATA: u16 = 7;
    pub const UDATA_COMMENT: u8 = 0;

    pub const EXPR_NAME: u16 = 1;
    pub const EXPR_DATA: u16 = 2;
    pub const DATA_VALUE: u16 = 1;
    pub const COUNTER_BYTES: u16 = 1;
    pub const COUNTER_PACKETS: u16 = 2;
    pub const LOOKUP_SET: u16 = 1;
    pub const LOOKUP_SET_ID: u16 = 4;

    pub const SET_TABLE: u16 = 1;
    pub const SET_NAME: u16 = 2;
    pub const SET_FLAGS: u16 = 3;
    pub const SET_KEY_TYPE: u16 = 4;
    pub const SET_KEY_LEN: u16 = 5;
    pub const SET_POLICY: u16 = 8;
    pub const SET_DESC: u16 = 9;
    pub const SET_ID: u16 = 10;
    pub const SET_TIMEOUT: u16 = 11;
    pub const SET_USERDATA: u16 = 13;
    pub const SET_EXPR: u16 = 17;

    pub const ELEMS_TABLE: u16 = 1;
    pub const ELEMS_SET: u16 = 2;
    pub const ELEMS_LIST: u16 = 3;
    pub const ELEMS_SET_ID: u16 = 4;
    pub const ELEM_KEY: u16 = 1;
    pub const ELEM_FLAGS: u16 = 3;
    pub const ELEM_TIMEOUT: u16 = 4;
    pub const ELEM_EXPIRATION: u16 = 5;
    pub const ELEM_EXPR: u16 = 7;
}
use abi::*;

const SET_F_ANONYMOUS: u32 = 0x1;
const SET_F_CONSTANT: u32 = 0x2;
const SET_F_INTERVAL: u32 = 0x4;
const SET_F_TIMEOUT: u32 = 0x10;
const SET_F_EVAL: u32 = 0x20;
const ELEM_F_INTERVAL_END: u32 = 1;
/// Template the kernel fills in; also never equals a real name, so rules bind by set id.
pub const ANON_SET: &str = "__set%d";

const EQ: u32 = 0;
const NEQ: u32 = 1;
/// First general-purpose 4-byte register; there are 16.
const REG: u32 = 8;

pub fn hook_num(hook: &str) -> u32 {
    ["prerouting", "input", "forward", "output", "postrouting"].iter().position(|h| *h == hook).expect("known hook") as u32
}

/// The `nft` tool's datatype ids. The kernel only stores them, but they let
/// `nft list ruleset` print our sets, and must not change for sets already loaded.
fn datatype(f: Field) -> u32 {
    match f {
        Field::Saddr(false) | Field::Daddr(false) | Field::SaddrNet(false) | Field::DaddrNet(false) => 7,
        Field::Saddr(true) | Field::Daddr(true) | Field::SaddrNet(true) | Field::DaddrNet(true) => 8,
        Field::L4proto => 12,
        Field::Sport | Field::Dport => 13,
        Field::CtDirection => 27,
        Field::Icmpv6Type => 29,
        Field::Iif | Field::Oif => 41,
    }
}

/// Fields of a concatenated key each start on a 4-byte boundary.
pub fn padded(f: Field) -> usize {
    f.len().next_multiple_of(4)
}

fn key_len(key: &[Field]) -> usize {
    if let [f] = key { f.len() } else { key.iter().map(|f| padded(*f)).sum() }
}

fn data(a: &mut Attrs, t: u16, v: &[u8]) {
    a.nest(t, |d| d.put(DATA_VALUE, v));
}

pub fn set_elements(b: &mut Batch, table: &str, set_id: u32, elems: &[(Vec<u8>, u32)]) {
    // An attribute holds at most 64 KiB, so long lists are split.
    for chunk in elems.chunks(500) {
        b.push(NEWSETELEM, NLM_F_CREATE, NFPROTO_INET, "adding match list values", |a| {
            a.str(ELEMS_TABLE, table);
            a.str(ELEMS_SET, ANON_SET);
            a.u32(ELEMS_SET_ID, set_id);
            a.nest(ELEMS_LIST, |l| {
                for (key, flags) in chunk {
                    l.nest(LIST_ELEM, |e| {
                        if *flags != 0 {
                            e.u32(ELEM_FLAGS, *flags);
                        }
                        data(e, ELEM_KEY, key);
                    });
                }
            });
        });
    }
}

/// Big-endian +1; None on overflow.
fn successor(v: &[u8]) -> Option<Vec<u8>> {
    let mut v = v.to_vec();
    for b in v.iter_mut().rev() {
        let (n, overflow) = b.overflowing_add(1);
        *b = n;
        if !overflow {
            return Some(v);
        }
    }
    None
}

/// Kernel interval sets hold each range as a start element and an end marker one past it.
/// Overlapping and adjacent ranges must be merged first.
fn intervals(items: &[Item]) -> Vec<(Vec<u8>, u32)> {
    let mut ranges: Vec<_> = items.iter().map(|i| (i.lo.clone(), i.hi.clone())).collect();
    ranges.sort();
    let mut merged: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (lo, hi) in ranges {
        match merged.last_mut() {
            Some(last) if successor(&last.1).is_none_or(|next| lo <= next) => last.1 = hi.max(last.1.clone()),
            _ => merged.push((lo, hi)),
        }
    }
    let mut elems = Vec::new();
    // Like nft: everything below the first range is explicitly "no match".
    if merged[0].0.iter().any(|b| *b != 0) {
        elems.push((vec![0; merged[0].0.len()], ELEM_F_INTERVAL_END));
    }
    for (lo, hi) in merged {
        elems.push((lo, 0));
        if let Some(end) = successor(&hi) {
            elems.push((end, ELEM_F_INTERVAL_END));
        }
    }
    elems
}

/// Expression list of one rule. Anonymous sets it needs are added to the batch on the way.
struct RuleEnc<'a> {
    batch: &'a mut Batch,
    table: &'a str,
    list: Attrs,
    family: Option<bool>,
}

impl RuleEnc<'_> {
    fn expr(&mut self, name: &str, f: impl FnOnce(&mut Attrs)) {
        self.list.nest(LIST_ELEM, |e| {
            e.str(EXPR_NAME, name);
            e.nest(EXPR_DATA, f);
        });
    }

    fn meta(&mut self, key: u32, reg: u32) {
        self.expr("meta", |a| {
            a.u32(1, reg);
            a.u32(2, key);
        });
    }

    fn payload(&mut self, base: u32, offset: u32, len: usize, reg: u32) {
        self.expr("payload", |a| {
            a.u32(1, reg);
            a.u32(2, base);
            a.u32(3, offset);
            a.u32(4, len as u32);
        });
    }

    fn cmp(&mut self, op: u32, value: &[u8]) {
        self.expr("cmp", |a| {
            a.u32(1, REG);
            a.u32(2, op);
            data(a, 3, value);
        });
    }

    fn mask(&mut self, mask: &[u8]) {
        self.expr("bitwise", |a| {
            a.u32(1, REG);
            a.u32(2, REG);
            a.u32(3, mask.len() as u32);
            data(a, 4, mask);
            data(a, 5, &vec![0; mask.len()]);
        });
    }

    fn immediate(&mut self, reg: u32, value: &[u8]) {
        self.expr("immediate", |a| {
            a.u32(1, reg);
            data(a, 2, value);
        });
    }

    fn verdict(&mut self, code: u32) {
        self.expr("immediate", |a| {
            a.u32(1, 0); // verdict register
            a.nest(2, |d| d.nest(2, |v| v.u32(1, code)));
        });
    }

    /// An inet table sees both families: check it before reading IP header offsets.
    fn require_family(&mut self, v6: bool) {
        if self.family != Some(v6) {
            self.family = Some(v6);
            self.meta(15, REG);
            self.cmp(EQ, &[if v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 }]);
        }
    }

    fn require_family_of(&mut self, f: Field) {
        if let Field::Saddr(v6) | Field::Daddr(v6) | Field::SaddrNet(v6) | Field::DaddrNet(v6) = f {
            self.require_family(v6);
        }
    }

    fn load(&mut self, f: Field, reg: u32) {
        const NETWORK: u32 = 1;
        const TRANSPORT: u32 = 2;
        match f {
            Field::Iif => self.meta(6, reg),
            Field::Oif => self.meta(7, reg),
            Field::L4proto => self.meta(16, reg),
            Field::Saddr(v6) => self.payload(NETWORK, if v6 { 8 } else { 12 }, f.len(), reg),
            Field::Daddr(v6) => self.payload(NETWORK, if v6 { 24 } else { 16 }, f.len(), reg),
            Field::SaddrNet(v6) | Field::DaddrNet(v6) => {
                assert_eq!(reg, REG, "networks are only used as single keys");
                self.load(if matches!(f, Field::SaddrNet(_)) { Field::Saddr(v6) } else { Field::Daddr(v6) }, reg);
                self.mask(&if v6 { [[0xff; 8], [0; 8]].concat() } else { vec![0xff, 0xff, 0xff, 0] });
            }
            Field::Sport | Field::Icmpv6Type => self.payload(TRANSPORT, 0, f.len(), reg),
            Field::Dport => self.payload(TRANSPORT, 2, f.len(), reg),
            Field::CtDirection => self.ct(1, reg),
        }
    }

    fn ct(&mut self, key: u32, reg: u32) {
        self.expr("ct", |a| {
            a.u32(1, reg);
            a.u32(2, key);
        });
    }

    fn matches(&mut self, field: Field, neg: bool, items: &[Item]) {
        self.require_family_of(field);
        self.load(field, REG);
        let op = if neg { NEQ } else { EQ };
        let iface = matches!(field, Field::Iif | Field::Oif);
        match items {
            [i] if i.lo == i.hi => self.cmp(op, &i.lo),
            // "br-*": compare only the leading bytes
            [Item { lo, prefix: Some(bits), .. }] if iface => self.cmp(op, &lo[..bits / 8]),
            [Item { lo, hi, prefix: Some(_), .. }] if !iface => {
                let mask: Vec<u8> = lo.iter().zip(hi).map(|(l, h)| !(l ^ h)).collect();
                self.mask(&mask);
                self.cmp(op, lo);
            }
            [i] => self.expr("range", |a| {
                a.u32(1, REG);
                a.u32(2, op);
                data(a, 3, &i.lo);
                data(a, 4, &i.hi);
            }),
            _ => {
                let id = self.anonymous_set(field, items);
                self.expr("lookup", |a| {
                    a.str(LOOKUP_SET, ANON_SET);
                    a.u32(2, REG);
                    a.u32(LOOKUP_SET_ID, id);
                    if neg {
                        a.u32(5, 1);
                    }
                });
            }
        }
    }

    fn anonymous_set(&mut self, field: Field, items: &[Item]) -> u32 {
        let interval = items.iter().any(|i| i.lo != i.hi);
        let elems = if interval {
            intervals(items)
        } else {
            let mut v: Vec<_> = items.iter().map(|i| (i.lo.clone(), 0)).collect();
            v.sort();
            v.dedup();
            v
        };
        let id = self.batch.new_set_id();
        let table = self.table;
        self.batch.push(NEWSET, NLM_F_CREATE, NFPROTO_INET, "creating a match list", |a| {
            a.str(SET_TABLE, table);
            a.str(SET_NAME, ANON_SET);
            a.u32(SET_FLAGS, SET_F_ANONYMOUS | SET_F_CONSTANT | if interval { SET_F_INTERVAL } else { 0 });
            a.u32(SET_KEY_TYPE, datatype(field));
            a.u32(SET_KEY_LEN, field.len() as u32);
            a.u32(SET_ID, id);
            a.nest(SET_DESC, |d| d.u32(1, elems.len() as u32));
            if !interval && matches!(field, Field::Iif | Field::Oif) {
                // Only for `nft list`: without this byte-order note it prints the names as "".
                a.put(SET_USERDATA, &[[0, 4].as_slice(), &1u32.to_ne_bytes()].concat());
            }
        });
        set_elements(self.batch, table, id, &elems);
        id
    }

    fn add(&mut self, e: &Expr) {
        match e {
            Expr::Match { field, neg, items } => self.matches(*field, *neg, items),
            Expr::InSet { field, set } => {
                self.require_family_of(*field);
                self.load(*field, REG);
                self.expr("lookup", |a| {
                    a.str(LOOKUP_SET, set);
                    a.u32(2, REG);
                });
            }
            Expr::TcpSyn => {
                const TRANSPORT: u32 = 2;
                self.payload(TRANSPORT, 13, 1, REG);
                self.mask(&[0x12]); // SYN 0x02 | ACK 0x10
                self.cmp(EQ, &[0x02]);
            }
            Expr::CtEstablished => {
                // State bits: established = 2, related = 4; a host-endian word.
                self.ct(0, REG);
                self.mask(&6u32.to_ne_bytes());
                self.cmp(NEQ, &[0; 4]);
            }
            Expr::Counter => self.expr("counter", |a| {
                a.u64(COUNTER_BYTES, 0);
                a.u64(COUNTER_PACKETS, 0);
            }),
            Expr::Log(prefix) => self.expr("log", |a| a.str(2, prefix)),
            Expr::Accept => self.verdict(1),
            Expr::Drop => self.verdict(0),
            Expr::Reject => self.expr("reject", |a| {
                a.u32(1, 2); // ICMP or ICMPv6, depending on the packet
                a.put(2, &[1]); // port unreachable
            }),
            Expr::Masquerade => self.expr("masq", |_| {}),
            Expr::Nat { dnat, target } => self.nat(*dnat, target),
            Expr::Update { set, key } => {
                for f in key {
                    self.require_family_of(*f);
                }
                let mut reg = REG;
                for f in key {
                    self.load(*f, reg);
                    reg += padded(*f) as u32 / 4;
                }
                self.expr("dynset", |a| {
                    a.str(1, set);
                    a.u32(3, 1); // update: add, or refresh the timeout
                    a.u32(4, REG);
                    a.nest(7, |x| {
                        x.str(EXPR_NAME, "counter");
                        x.nest(EXPR_DATA, |_| {});
                    });
                });
            }
        }
    }

    fn nat(&mut self, dnat: bool, t: &NatTarget) {
        // (attribute, register) of address min/max and port min/max
        let mut regs = Vec::new();
        if let Some((lo, hi)) = &t.addr {
            self.immediate(REG, lo);
            regs.push((3, REG));
            if lo != hi {
                self.immediate(REG + 4, hi);
                regs.push((4, REG + 4));
            }
        }
        if let Some((lo, hi)) = t.port {
            self.immediate(REG + 8, &lo.to_be_bytes());
            regs.push((5, REG + 8));
            if lo != hi {
                self.immediate(REG + 9, &hi.to_be_bytes());
                regs.push((6, REG + 9));
            }
        }
        self.expr("nat", |a| {
            a.u32(1, dnat as u32);
            a.u32(2, if t.v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 } as u32);
            for (attr, reg) in regs {
                a.u32(attr, reg);
            }
        });
    }
}

pub fn add_table(b: &mut Batch, name: &str) {
    b.push(NEWTABLE, NLM_F_CREATE, NFPROTO_INET, format!("creating table {name}"), |a| a.str(TABLE_NAME, name));
}

pub fn del_table(b: &mut Batch, name: &str) {
    b.push(DELTABLE, 0, NFPROTO_INET, format!("deleting table {name}"), |a| a.str(TABLE_NAME, name));
}

/// Leaves an empty table, whether or not it existed before.
pub fn reset_table(b: &mut Batch, name: &str) {
    add_table(b, name);
    del_table(b, name);
    add_table(b, name);
}

pub fn chains(b: &mut Batch, table: &str, chains: &[KChain]) {
    for c in chains {
        b.push(NEWCHAIN, NLM_F_CREATE, NFPROTO_INET, format!("creating chain {}", c.name), |a| {
            a.str(CHAIN_TABLE, table);
            a.str(CHAIN_NAME, c.name);
            a.nest(CHAIN_HOOK, |h| {
                h.u32(HOOK_NUM, hook_num(c.hook));
                h.u32(HOOK_PRIORITY, c.prio as u32);
            });
            a.u32(CHAIN_POLICY, !c.drop as u32);
            a.str(CHAIN_TYPE, if c.nat { "nat" } else { "filter" });
        });
        for r in &c.rules {
            let mut e = RuleEnc { batch: b, table, list: Attrs::default(), family: None };
            for x in &r.exprs {
                e.add(x);
            }
            let list = e.list;
            let what = format!("adding rule {} to {}", r.comment.as_deref().unwrap_or("(counting)"), c.name);
            b.push(NEWRULE, NLM_F_CREATE | NLM_F_APPEND, NFPROTO_INET, what, |a| {
                a.str(RULE_TABLE, table);
                a.str(RULE_CHAIN, c.name);
                a.nest(RULE_EXPRESSIONS, |l| *l = list);
                if let Some(c) = &r.comment {
                    let mut u = vec![UDATA_COMMENT, c.len() as u8 + 1];
                    u.extend(c.as_bytes());
                    u.push(0);
                    a.put(RULE_USERDATA, &u);
                }
            });
        }
    }
}

/// Creates a counting table, or refreshes its rules while keeping the counters.
fn counting_table(b: &mut Batch, table: &str, sets: &[StatSet], all: &[KChain]) {
    add_table(b, table);
    for s in sets {
        let id = b.new_set_id();
        b.push(NEWSET, NLM_F_CREATE, NFPROTO_INET, format!("creating counter set {}", s.name), |a| {
            a.str(SET_TABLE, table);
            a.str(SET_NAME, s.name);
            a.u32(SET_FLAGS, SET_F_EVAL | if s.timeout_ms.is_some() { SET_F_TIMEOUT } else { 0 });
            // Concatenated types are packed 6 bits each.
            a.u32(SET_KEY_TYPE, s.key.iter().fold(0, |t, f| t << 6 | datatype(*f)));
            a.u32(SET_KEY_LEN, key_len(s.key) as u32);
            a.u32(SET_ID, id);
            if let Some(ms) = s.timeout_ms {
                a.u64(SET_TIMEOUT, ms);
            }
            a.nest(SET_DESC, |d| d.u32(1, s.size));
        });
    }
    replace_rules(b, table, all);
}

/// Creates the chains if needed and swaps in their rules.
fn replace_rules(b: &mut Batch, table: &str, all: &[KChain]) {
    // Chains must exist before they can be flushed.
    let empty: Vec<_> = all.iter().map(|c| KChain { rules: vec![], ..c.clone() }).collect();
    chains(b, table, &empty);
    for c in all {
        b.push(DELRULE, 0, NFPROTO_INET, format!("flushing chain {}", c.name), |a| {
            a.str(RULE_TABLE, table);
            a.str(RULE_CHAIN, c.name);
        });
    }
    chains(b, table, all);
}

pub fn stats(b: &mut Batch) {
    // Earlier releases used `gelu_stats` with an incompatible layout: drop it.
    add_table(b, LEGACY_STATS);
    del_table(b, LEGACY_STATS);
    counting_table(b, STATS, &STAT_SETS, &stats_chains());
}

pub fn live(b: &mut Batch) {
    counting_table(b, LIVE, &LIVE_SETS, &live_chains());
}

/// The cage table: sets whose elements each have their own timeout and drop counter.
pub fn cage(b: &mut Batch) {
    add_table(b, CAGE);
    for (name, v6, _) in CAGE_SETS {
        let id = b.new_set_id();
        b.push(NEWSET, NLM_F_CREATE, NFPROTO_INET, format!("creating set {name}"), |a| {
            a.str(SET_TABLE, CAGE);
            a.str(SET_NAME, name);
            a.u32(SET_FLAGS, SET_F_TIMEOUT);
            a.u32(SET_KEY_TYPE, datatype(Field::Saddr(v6)));
            a.u32(SET_KEY_LEN, Field::Saddr(v6).len() as u32);
            a.u32(SET_ID, id);
            // Per-element counters; kernels before 5.7 ignore this and just don't count.
            a.nest(SET_EXPR, |x| {
                x.str(EXPR_NAME, "counter");
                x.nest(EXPR_DATA, |_| {});
            });
        });
    }
    replace_rules(b, CAGE, &cage_chains());
}

/// Adds an address to a cage set, or removes it.
pub fn cage_element(b: &mut Batch, set: &str, key: &[u8], timeout_ms: Option<u64>) {
    let (ty, flags) = if timeout_ms.is_some() { (NEWSETELEM, NLM_F_CREATE) } else { (DELSETELEM, 0) };
    b.push(ty, flags, NFPROTO_INET, "updating the cage", |a| {
        a.str(ELEMS_TABLE, CAGE);
        a.str(ELEMS_SET, set);
        a.nest(ELEMS_LIST, |l| {
            l.nest(LIST_ELEM, |e| {
                data(e, ELEM_KEY, key);
                if let Some(ms) = timeout_ms {
                    e.u64(ELEM_TIMEOUT, ms);
                }
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(lo: u8, hi: u8) -> Item {
        Item { text: String::new(), lo: vec![lo], hi: vec![hi], prefix: None }
    }

    #[test]
    fn intervals_merge_and_terminate() {
        // 5-7 and 8-9 are adjacent, 6 overlaps, 250-255 has no end marker.
        let got = intervals(&[item(250, 255), item(8, 9), item(5, 7), item(6, 6)]);
        assert_eq!(got, [(vec![0], 1), (vec![5], 0), (vec![10], 1), (vec![250], 0)]);
        assert_eq!(intervals(&[item(0, 255), item(3, 4)]), [(vec![0], 0)]);
    }

    #[test]
    fn successor_carries() {
        assert_eq!(successor(&[1, 255]), Some(vec![2, 0]));
        assert_eq!(successor(&[255, 255]), None);
    }
}

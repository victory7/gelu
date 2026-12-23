//! Firewall configuration model: ordered rules with nested exceptions, NAT, policies.
//! Stored as JSON (default /etc/gelu/gelu.json).

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Accept,
    Drop,
    Reject,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Accept => "accept",
            Action::Drop => "drop",
            Action::Reject => "reject",
        }
    }
    pub fn next(self) -> Self {
        match self {
            Action::Accept => Action::Drop,
            Action::Drop => Action::Reject,
            Action::Reject => Action::Accept,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Hook {
    Input,
    Forward,
    Output,
}

impl Hook {
    pub const ALL: [Hook; 3] = [Hook::Input, Hook::Forward, Hook::Output];
    pub fn as_str(self) -> &'static str {
        match self {
            Hook::Input => "input",
            Hook::Forward => "forward",
            Hook::Output => "output",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::Icmp => "icmp",
            Proto::Icmpv6 => "icmpv6",
        }
    }
}

/// Packet match. Every field is optional; unset means "any".
/// Values may be prefixed with `!` to negate, and may be comma lists (`80,443`).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Match {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iif: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oif: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<Proto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dport: Option<String>,
}

impl Match {
    /// An exception inherits its parent's match; fields set on the exception replace the parent's.
    pub fn merged(&self, child: &Match) -> Match {
        Match {
            iif: child.iif.clone().or_else(|| self.iif.clone()),
            oif: child.oif.clone().or_else(|| self.oif.clone()),
            src: child.src.clone().or_else(|| self.src.clone()),
            dst: child.dst.clone().or_else(|| self.dst.clone()),
            proto: child.proto.or(self.proto),
            sport: child.sport.clone().or_else(|| self.sport.clone()),
            dport: child.dport.clone().or_else(|| self.dport.clone()),
        }
    }

    pub fn summary(&self) -> String {
        let mut p = Vec::new();
        let kv = |p: &mut Vec<String>, k: &str, v: &Option<String>| {
            if let Some(v) = v {
                p.push(format!("{k}={v}"));
            }
        };
        kv(&mut p, "iif", &self.iif);
        kv(&mut p, "oif", &self.oif);
        kv(&mut p, "src", &self.src);
        kv(&mut p, "dst", &self.dst);
        if let Some(pr) = self.proto {
            p.push(pr.as_str().to_string());
        }
        kv(&mut p, "sport", &self.sport);
        kv(&mut p, "dport", &self.dport);
        if p.is_empty() { "any".into() } else { p.join(" ") }
    }
}

fn yes() -> bool {
    true
}
fn is_false(b: &bool) -> bool {
    !*b
}
fn one() -> u32 {
    1
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Rule {
    pub id: u32,
    pub action: Action,
    #[serde(flatten)]
    pub m: Match,
    #[serde(default, skip_serializing_if = "is_false")]
    pub log: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Ordered exceptions; evaluated before this rule, first match wins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Rule>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Chain {
    pub policy: Action,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl Default for Chain {
    fn default() -> Self {
        Chain { policy: Action::Accept, rules: Vec::new() }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum NatKind {
    Masquerade,
    Snat,
    Dnat,
}

impl NatKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NatKind::Masquerade => "masquerade",
            NatKind::Snat => "snat",
            NatKind::Dnat => "dnat",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Nat {
    pub id: u32,
    pub kind: NatKind,
    #[serde(flatten)]
    pub m: Match,
    /// Target for snat (`1.2.3.4`) / dnat (`10.0.0.5:80`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(default = "one")]
    pub next_id: u32,
    /// Accept established/related traffic at the top of every filter chain.
    #[serde(default = "yes")]
    pub stateful: bool,
    /// Set net.ipv4.ip_forward / ipv6 forwarding on apply (None = leave as is).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarding: Option<bool>,
    #[serde(default)]
    pub input: Chain,
    #[serde(default)]
    pub forward: Chain,
    #[serde(default)]
    pub output: Chain,
    #[serde(default)]
    pub nat: Vec<Nat>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            next_id: 1,
            stateful: true,
            forwarding: None,
            input: Chain::default(),
            forward: Chain::default(),
            output: Chain::default(),
            nat: Vec::new(),
        }
    }
}

fn locate_in(list: &mut Vec<Rule>, id: u32) -> Option<(&mut Vec<Rule>, usize)> {
    if let Some(i) = list.iter().position(|r| r.id == id) {
        return Some((list, i));
    }
    for r in list.iter_mut() {
        if let Some(x) = locate_in(&mut r.exceptions, id) {
            return Some(x);
        }
    }
    None
}

fn find_in(list: &[Rule], id: u32) -> Option<&Rule> {
    for r in list {
        if r.id == id {
            return Some(r);
        }
        if let Some(x) = find_in(&r.exceptions, id) {
            return Some(x);
        }
    }
    None
}

impl Config {
    pub fn load(p: &Path) -> Result<Self> {
        if !p.exists() {
            return Ok(Config::default());
        }
        let s = fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?;
        serde_json::from_str(&s).with_context(|| format!("parsing {}", p.display()))
    }

    pub fn save(&self, p: &Path) -> Result<()> {
        if let Some(dir) = p.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
            }
        }
        let tmp = p.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(self)? + "\n")
            .with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, p).with_context(|| format!("writing {}", p.display()))?;
        Ok(())
    }

    pub fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn chain(&self, h: Hook) -> &Chain {
        match h {
            Hook::Input => &self.input,
            Hook::Forward => &self.forward,
            Hook::Output => &self.output,
        }
    }

    pub fn chain_mut(&mut self, h: Hook) -> &mut Chain {
        match h {
            Hook::Input => &mut self.input,
            Hook::Forward => &mut self.forward,
            Hook::Output => &mut self.output,
        }
    }

    /// Sibling list containing rule `id` and its index there.
    pub fn locate(&mut self, id: u32) -> Option<(&mut Vec<Rule>, usize)> {
        let Config { input, forward, output, .. } = self;
        for c in [input, forward, output] {
            if let Some(x) = locate_in(&mut c.rules, id) {
                return Some(x);
            }
        }
        None
    }

    pub fn find(&self, id: u32) -> Option<&Rule> {
        Hook::ALL.iter().find_map(|h| find_in(&self.chain(*h).rules, id))
    }

    pub fn nat_index(&self, id: u32) -> Option<usize> {
        self.nat.iter().position(|n| n.id == id)
    }

    /// Delete a rule or NAT entry by id. Returns true if found.
    pub fn remove(&mut self, id: u32) -> bool {
        if let Some((v, i)) = self.locate(id) {
            v.remove(i);
            return true;
        }
        if let Some(i) = self.nat_index(id) {
            self.nat.remove(i);
            return true;
        }
        false
    }

    /// Move rule `id` by `delta` positions among its siblings. Returns false if not movable.
    pub fn shift(&mut self, id: u32, delta: isize) -> bool {
        if let Some((v, i)) = self.locate(id) {
            let j = i as isize + delta;
            if j < 0 || j >= v.len() as isize {
                return false;
            }
            v.swap(i, j as usize);
            return true;
        }
        if let Some(i) = self.nat_index(id) {
            let j = i as isize + delta;
            if j < 0 || j >= self.nat.len() as isize {
                return false;
            }
            self.nat.swap(i, j as usize);
            return true;
        }
        false
    }
}

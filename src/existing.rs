//! Reads the firewall state managed by *other* tools, so gelu can show it next to its own:
//! ufw, iptables (nft and legacy backends, IPv4 and IPv6) and every nftables base chain.
//! Read-only: nothing here changes the system.

use std::process::{Command, Stdio};

#[derive(Clone, Debug, Default)]
pub struct Ufw {
    /// None = ufw not installed
    pub installed: bool,
    pub active: bool,
    /// e.g. "deny (incoming), allow (outgoing), disabled (routed)"
    pub defaults: String,
    /// (to, action, from)
    pub rules: Vec<(String, String, String)>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct IptRule {
    pub packets: Option<u64>,
    pub bytes: Option<u64>,
    /// Rule spec after `-A CHAIN`
    pub spec: String,
}

#[derive(Clone, Debug, Default)]
pub struct IptChain {
    pub name: String,
    /// ACCEPT/DROP for built-in chains, None for user chains
    pub policy: Option<String>,
    pub rules: Vec<IptRule>,
}

#[derive(Clone, Debug, Default)]
pub struct IptTable {
    pub name: String,
    pub chains: Vec<IptChain>,
}

#[derive(Clone, Debug, Default)]
pub struct IptDump {
    /// e.g. "iptables-nft (IPv4)"
    pub source: String,
    pub tables: Vec<IptTable>,
}

impl IptDump {
    pub fn rule_count(&self) -> usize {
        self.tables.iter().flat_map(|t| &t.chains).map(|c| c.rules.len()).sum()
    }
}

#[derive(Clone, Debug)]
pub struct BaseChain {
    pub family: String,
    pub table: String,
    pub name: String,
    pub kind: String,
    pub hook: String,
    pub prio: i64,
    pub policy: String,
    pub ours: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Existing {
    pub ufw: Ufw,
    pub iptables: Vec<IptDump>,
    pub iptables_errors: Vec<String>,
    /// Every nftables base chain (all tools), sorted by hook then priority.
    pub base_chains: Vec<BaseChain>,
    pub nft_error: Option<String>,
    /// Things that change how gelu's rules behave.
    pub notes: Vec<String>,
}

fn run(cmd: &str, args: &[&str]) -> Option<Result<String, String>> {
    let out = Command::new(cmd).args(args).stdin(Stdio::null()).output().ok()?; // None = not installed
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Some(if out.status.success() { Ok(stdout) } else { Err(if stderr.is_empty() { stdout } else { stderr }) })
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or_default().trim().to_string()
}

pub fn parse_ufw(out: &str) -> Ufw {
    let mut u = Ufw { installed: true, ..Default::default() };
    let mut in_rules = false;
    for line in out.lines() {
        let l = line.trim_end();
        if let Some(s) = l.strip_prefix("Status:") {
            u.active = s.trim() == "active";
        } else if let Some(d) = l.strip_prefix("Default:") {
            u.defaults = d.trim().to_string();
        } else if l.starts_with("--") {
            in_rules = true;
        } else if in_rules && !l.trim().is_empty() {
            // Columns are separated by 2+ spaces: "22/tcp   ALLOW IN   Anywhere"
            let cols: Vec<&str> = l.split("  ").map(str::trim).filter(|c| !c.is_empty()).collect();
            match cols.as_slice() {
                [to, action, from, ..] => u.rules.push((to.to_string(), action.to_string(), from.to_string())),
                [to, action] => u.rules.push((to.to_string(), action.to_string(), String::new())),
                _ => {}
            }
        }
    }
    u
}

fn read_ufw() -> Ufw {
    match run("ufw", &["status", "verbose"]) {
        None => Ufw::default(),
        Some(Ok(out)) => parse_ufw(&out),
        Some(Err(e)) => Ufw { installed: true, error: Some(first_line(&e)), ..Default::default() },
    }
}

/// Parses `iptables-save -c` output.
pub fn parse_iptables_save(source: &str, out: &str) -> IptDump {
    let mut d = IptDump { source: source.into(), tables: vec![] };
    for raw in out.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line == "COMMIT" {
            continue;
        }
        if let Some(t) = line.strip_prefix('*') {
            d.tables.push(IptTable { name: t.to_string(), chains: vec![] });
            continue;
        }
        let Some(table) = d.tables.last_mut() else { continue };
        if let Some(c) = line.strip_prefix(':') {
            let mut it = c.split_whitespace();
            let name = it.next().unwrap_or_default().to_string();
            let policy = it.next().filter(|p| *p != "-").map(str::to_string);
            table.chains.push(IptChain { name, policy, rules: vec![] });
            continue;
        }
        // Optional "[packets:bytes] " prefix from -c
        let (counters, rest) = match line.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((c, rest)) => (c.split_once(':').map(|(p, b)| (p.parse().ok(), b.parse().ok())), rest.trim()),
            None => (None, line),
        };
        let Some(rule) = rest.strip_prefix("-A ") else { continue };
        let (chain, spec) = rule.split_once(' ').unwrap_or((rule, ""));
        let r = IptRule {
            packets: counters.and_then(|c| c.0),
            bytes: counters.and_then(|c| c.1),
            spec: spec.to_string(),
        };
        match table.chains.iter_mut().find(|c| c.name == chain) {
            Some(c) => c.rules.push(r),
            None => table.chains.push(IptChain { name: chain.to_string(), policy: None, rules: vec![r] }),
        }
    }
    d
}

fn read_iptables() -> (Vec<IptDump>, Vec<String>) {
    let sources = [
        ("iptables-nft (IPv4)", "iptables-nft-save"),
        ("ip6tables-nft (IPv6)", "ip6tables-nft-save"),
        ("iptables-legacy (IPv4)", "iptables-legacy-save"),
        ("ip6tables-legacy (IPv6)", "ip6tables-legacy-save"),
    ];
    let mut dumps = Vec::new();
    let mut errors = Vec::new();
    let mut found_any = false;
    for (label, cmd) in sources {
        match run(cmd, &["-c"]) {
            None => {}
            Some(Ok(out)) => {
                found_any = true;
                let d = parse_iptables_save(label, &out);
                if !d.tables.is_empty() {
                    dumps.push(d);
                }
            }
            Some(Err(e)) => {
                found_any = true;
                errors.push(format!("{cmd}: {}", first_line(&e)));
            }
        }
    }
    // Old distributions only ship plain iptables-save.
    if !found_any {
        for (label, cmd) in [("iptables (IPv4)", "iptables-save"), ("ip6tables (IPv6)", "ip6tables-save")] {
            match run(cmd, &["-c"]) {
                None => {}
                Some(Ok(out)) => {
                    let d = parse_iptables_save(label, &out);
                    if !d.tables.is_empty() {
                        dumps.push(d);
                    }
                }
                Some(Err(e)) => errors.push(format!("{cmd}: {}", first_line(&e))),
            }
        }
    }
    // Deduplicate identical permission errors into one hint.
    if !errors.is_empty() && errors.iter().all(|e| e.contains("ermission denied") || e.contains("must be root")) {
        errors = vec!["iptables: run gelu as root to read iptables rules".into()];
    }
    (dumps, errors)
}

/// Evaluation order: by hook, then priority.
fn sort_base_chains(c: &mut [BaseChain]) {
    let order = |h: &str| ["ingress", "prerouting", "input", "forward", "output", "postrouting"].iter().position(|x| *x == h).unwrap_or(9);
    c.sort_by(|a, b| (order(&a.hook), a.prio, &a.table).cmp(&(order(&b.hook), b.prio, &b.table)));
}

fn read_base_chains() -> Result<Vec<BaseChain>, String> {
    let mut c = crate::nft::base_chains().map_err(|e| {
        if e.errno == libc::EPERM { "run gelu as root to read nftables chains".into() } else { e.to_string() }
    })?;
    sort_base_chains(&mut c);
    Ok(c)
}

fn notes(e: &Existing) -> Vec<String> {
    let mut n = Vec::new();
    if e.ufw.active {
        n.push(format!(
            "ufw is active (default {}): its rules run alongside gelu's; a packet must be accepted by both",
            if e.ufw.defaults.is_empty() { "unknown" } else { &e.ufw.defaults }
        ));
    }
    for c in &e.base_chains {
        if !c.ours && c.kind == "filter" && c.policy == "drop" {
            n.push(format!(
                "{} {} {} drops by default on hook {} (prio {}): a gelu accept can't override it",
                c.family, c.table, c.name, c.hook, c.prio
            ));
        }
    }
    for d in &e.iptables {
        if d.source.contains("legacy") && d.rule_count() > 0 {
            n.push(format!("{}: {} rules in the legacy iptables backend - they run in addition to nftables", d.source, d.rule_count()));
        }
    }
    if e.iptables.iter().flat_map(|d| &d.tables).flat_map(|t| &t.chains).any(|c| c.name == "DOCKER" || c.name == "DOCKER-USER") {
        n.push("Docker manages iptables rules (DOCKER chains): container ports it publishes bypass ufw".into());
    }
    n
}

pub fn read() -> Existing {
    let mut e = Existing { ufw: read_ufw(), ..Default::default() };
    (e.iptables, e.iptables_errors) = read_iptables();
    match read_base_chains() {
        Ok(c) => e.base_chains = c,
        Err(err) => e.nft_error = Some(err),
    }
    e.notes = notes(&e);
    e
}

/// Plain-text report used by `gelu existing` and the TUI tab.
/// Each line: (indent level 0 = section header, text, emphasis).
pub fn report(e: &Existing) -> Vec<(u8, String, bool)> {
    let mut l: Vec<(u8, String, bool)> = Vec::new();
    l.push((0, "Notes".into(), false));
    let incomplete = e.ufw.error.is_some() || e.nft_error.is_some() || !e.iptables_errors.is_empty();
    if incomplete {
        l.push((1, "! could not read everything - run gelu as root for the full picture".into(), true));
    } else if e.notes.is_empty() {
        l.push((1, "nothing that conflicts with gelu was found".into(), false));
    }
    for n in &e.notes {
        l.push((1, format!("! {n}"), true));
    }

    l.push((0, "ufw".into(), false));
    let u = &e.ufw;
    if !u.installed {
        l.push((1, "not installed".into(), false));
    } else if let Some(err) = &u.error {
        l.push((1, format!("cannot read: {err}"), true));
    } else {
        l.push((1, format!("status: {}   default: {}", if u.active { "active" } else { "inactive" }, u.defaults), u.active));
        for (to, act, from) in &u.rules {
            l.push((2, format!("{to:<28} {act:<12} {from}"), false));
        }
        if u.active && u.rules.is_empty() {
            l.push((2, "(no rules)".into(), false));
        }
    }

    l.push((0, "nftables base chains, in evaluation order per hook (lower priority runs first)".into(), false));
    if let Some(err) = &e.nft_error {
        l.push((1, format!("cannot read: {err}"), true));
    }
    let mut last_hook = String::new();
    for c in &e.base_chains {
        if c.hook != last_hook {
            l.push((1, format!("hook {}", c.hook), false));
            last_hook = c.hook.clone();
        }
        let who = if c.ours { "  <- gelu" } else { "" };
        l.push((
            2,
            format!("prio {:>5}  {:<6} {:<22} {:<16} {:<7} policy {}{who}", c.prio, c.family, c.table, c.name, c.kind, c.policy),
            !c.ours && c.policy == "drop",
        ));
    }

    l.push((0, "iptables".into(), false));
    for err in &e.iptables_errors {
        l.push((1, format!("cannot read: {err}"), true));
    }
    if e.iptables.is_empty() && e.iptables_errors.is_empty() {
        l.push((1, "no iptables rules".into(), false));
    }
    for d in &e.iptables {
        l.push((1, format!("{} - {} rules", d.source, d.rule_count()), false));
        for t in &d.tables {
            let rules: usize = t.chains.iter().map(|c| c.rules.len()).sum();
            let custom_policy = t.chains.iter().any(|c| c.policy.as_deref().is_some_and(|p| p != "ACCEPT"));
            if rules == 0 && !custom_policy {
                l.push((2, format!("table {} (empty, all ACCEPT)", t.name), false));
                continue;
            }
            l.push((2, format!("table {}", t.name), false));
            for c in &t.chains {
                if c.rules.is_empty() && c.policy.as_deref().is_none_or(|p| p == "ACCEPT") {
                    continue;
                }
                let pol = c.policy.as_ref().map(|p| format!(" (policy {p})")).unwrap_or_default();
                l.push((3, format!("chain {}{pol}", c.name), c.policy.as_deref() == Some("DROP")));
                for (i, r) in c.rules.iter().enumerate() {
                    let cnt = match (r.packets, r.bytes) {
                        (Some(p), Some(b)) => format!("{:>9} pkts {:>9}  ", p, crate::sys::human_bytes(b as f64)),
                        _ => String::new(),
                    };
                    l.push((4, format!("{:>3}. {cnt}{}", i + 1, r.spec), false));
                }
            }
        }
    }
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ufw_status() {
        let out = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n80,443/tcp                 ALLOW IN    192.168.1.0/24\n22/tcp (v6)                ALLOW IN    Anywhere (v6)\n";
        let u = parse_ufw(out);
        assert!(u.active);
        assert_eq!(u.defaults, "deny (incoming), allow (outgoing), disabled (routed)");
        assert_eq!(u.rules.len(), 3);
        assert_eq!(u.rules[1], ("80,443/tcp".into(), "ALLOW IN".into(), "192.168.1.0/24".into()));
        assert!(!parse_ufw("Status: inactive\n").active);
    }

    #[test]
    fn iptables_save() {
        let out = "# Generated by iptables-nft-save v1.8.10\n*filter\n:INPUT ACCEPT [10:600]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [5:300]\n:DOCKER - [0:0]\n[12:720] -A FORWARD -j DOCKER-USER\n[3:180] -A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n[7:420] -A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE\nCOMMIT\n";
        let d = parse_iptables_save("iptables-nft (IPv4)", out);
        assert_eq!(d.tables.len(), 2);
        let f = &d.tables[0];
        assert_eq!(f.chains.iter().find(|c| c.name == "FORWARD").unwrap().policy.as_deref(), Some("DROP"));
        assert_eq!(f.chains.iter().find(|c| c.name == "DOCKER").unwrap().policy, None);
        let fwd = &f.chains.iter().find(|c| c.name == "FORWARD").unwrap().rules;
        assert_eq!(fwd.len(), 2);
        assert_eq!(fwd[0].packets, Some(12));
        assert_eq!(fwd[0].spec, "-j DOCKER-USER");
        // DOCKER-USER was referenced but never declared: still collected under its own name.
        assert_eq!(d.rule_count(), 4);
    }

    #[test]
    fn base_chains_and_notes() {
        let chain = |family: &str, table: &str, name: &str, hook: &str, prio, policy: &str| BaseChain {
            family: family.into(),
            table: table.into(),
            name: name.into(),
            kind: "filter".into(),
            hook: hook.into(),
            prio,
            policy: policy.into(),
            ours: table == "gelu",
        };
        let mut c = vec![
            chain("ip", "nat", "POSTROUTING", "postrouting", 100, "accept"),
            chain("ip", "filter", "FORWARD", "forward", 0, "drop"),
            chain("inet", "gelu", "forward", "forward", -10, "accept"),
        ];
        sort_base_chains(&mut c);
        assert!(c[0].ours && c[0].prio == -10);
        assert_eq!(c[1].name, "FORWARD");
        let e = Existing { base_chains: c, ..Default::default() };
        let n = notes(&e);
        assert_eq!(n.len(), 1);
        assert!(n[0].contains("ip filter FORWARD drops by default"));
    }
}

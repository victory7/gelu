mod cage;
mod compile;
mod encode;
mod existing;
mod live;
mod model;
mod netlink;
mod nft;
mod sys;
mod tui;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use model::*;
use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;
use sys::{human_bytes, human_count};

#[derive(Parser)]
#[command(name = "gelu", version, about = "Linux kernel firewall: monitor interfaces/traffic/ports, ordered rules with exceptions, NAT")]
struct Cli {
    /// Config file
    #[arg(long, global = true, env = "GELU_CONFIG", default_value = "/etc/gelu/gelu.json")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Overview: gateway, interfaces, loaded tables, rule counts
    Status,
    /// Network interfaces with addresses and counters
    Ifaces {
        /// Include veth (container) interfaces
        #[arg(short, long)]
        all: bool,
    },
    /// Default gateway(s)
    Gateway,
    /// Full routing table
    Routes,
    /// Forwarded traffic between interfaces (needs applied ruleset, root)
    Traffic,
    /// Packets in/out per service port (needs applied ruleset, root)
    Ports {
        #[arg(short = 'n', long, default_value_t = 30)]
        top: usize,
    },
    /// Conversations: client IP -> server IP:port with bytes each way (needs applied ruleset, root)
    Conns {
        #[arg(short = 'n', long, default_value_t = 40)]
        top: usize,
        /// Only rows containing this text (IP, port, network name...)
        #[arg(short, long)]
        filter: Option<String>,
    },
    /// Per-IP sent/received totals (needs applied ruleset, root)
    Hosts {
        #[arg(short = 'n', long, default_value_t = 40)]
        top: usize,
    },
    /// Show rules from other tools: ufw, iptables (nft + legacy), all nftables base chains
    Existing,
    /// Manage filter rules (ordered, first match wins)
    #[command(subcommand)]
    Rule(RuleCmd),
    /// Set a chain's default policy
    Policy { chain: Hook, policy: Action },
    /// Manage NAT / masquerade
    #[command(subcommand)]
    Nat(NatCmd),
    /// Turn kernel IP forwarding on/off when applying
    Forwarding { state: OnOff },
    /// Print the ruleset that `apply` would load, in nft syntax (dry run)
    Show,
    /// Apply config atomically; rolls back unless confirmed
    Apply {
        /// Seconds to wait for confirmation before rolling back
        #[arg(short, long, default_value_t = 30)]
        timeout: u64,
        /// Don't ask, keep immediately
        #[arg(short, long)]
        yes: bool,
    },
    /// Block addresses for a while, right now, without an apply
    #[command(subcommand)]
    Cage(CageCmd),
    /// Remove gelu's filter/NAT table and empty the cage (statistics table stays)
    Disable,
    /// Remove everything gelu loaded into the kernel
    Uninstall,
    /// Interactive terminal UI
    Tui {
        /// Refresh interval in milliseconds
        #[arg(short, long, default_value_t = 1000)]
        interval: u64,
    },
}

#[derive(Subcommand)]
enum CageCmd {
    /// Who is in the cage, for how long, and what was dropped
    List,
    /// Cage an address, a /24 or an IPv6 /64:  gelu cage add 203.0.113.9 --for 1h
    Add {
        target: cage::Target,
        /// 90s, 10m, 2h, 1d...
        #[arg(long = "for", default_value = "10m", value_parser = cage::parse_duration)]
        time: Duration,
    },
    /// Let an address out, or `all`
    Free { target: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOff {
    On,
    Off,
    Keep,
}

#[derive(Args, Clone, Default)]
struct MatchArgs {
    /// In-interface (supports `br-*`, `a,b`, `!eth0`)
    #[arg(long)]
    iif: Option<String>,
    /// Out-interface
    #[arg(long)]
    oif: Option<String>,
    /// Source IP/CIDR (comma list, `!` negates)
    #[arg(long)]
    src: Option<String>,
    /// Destination IP/CIDR
    #[arg(long)]
    dst: Option<String>,
    #[arg(long)]
    proto: Option<Proto>,
    /// Source port(s): 80 | 80,443 | 8000-9000
    #[arg(long)]
    sport: Option<String>,
    /// Destination port(s)
    #[arg(long)]
    dport: Option<String>,
}

impl From<MatchArgs> for Match {
    fn from(a: MatchArgs) -> Self {
        Match { iif: a.iif, oif: a.oif, src: a.src, dst: a.dst, proto: a.proto, sport: a.sport, dport: a.dport }
    }
}

#[derive(Args)]
struct RuleArgs {
    action: Action,
    #[command(flatten)]
    m: MatchArgs,
    /// Log matching packets (kernel log, prefix gelu:<id>)
    #[arg(long)]
    log: bool,
    #[arg(long)]
    comment: Option<String>,
    /// 1-based position among siblings (default: last)
    #[arg(long)]
    position: Option<usize>,
}

#[derive(Subcommand)]
enum RuleCmd {
    /// List rules in evaluation order with hit counters
    List,
    /// Add a rule:  gelu rule add drop --iif br-a --oif wlp0s20f3
    Add {
        /// Chain: forward = routed traffic between interfaces
        #[arg(long, default_value = "forward")]
        chain: Hook,
        #[command(flatten)]
        r: RuleArgs,
    },
    /// Add an exception to rule ID (evaluated before it; unset fields inherit):
    /// gelu rule except 1 accept --proto tcp --dport 443
    Except {
        parent: u32,
        #[command(flatten)]
        r: RuleArgs,
    },
    /// Delete a rule (and its exceptions)
    Del { id: u32 },
    /// Move a rule to a 1-based position among its siblings
    Move { id: u32, position: usize },
    Enable { id: u32 },
    Disable { id: u32 },
}

#[derive(Subcommand)]
enum NatCmd {
    List,
    /// Masquerade traffic leaving --oif:  gelu nat masq --oif wlp0s20f3 --src 10.10.0.0/24
    Masq {
        #[arg(long)]
        oif: String,
        #[arg(long)]
        src: Option<String>,
        #[arg(long)]
        dst: Option<String>,
        #[arg(long)]
        comment: Option<String>,
    },
    /// Static source NAT:  gelu nat snat --oif eth0 --src 10.0.0.0/24 --to 203.0.113.7
    Snat {
        #[arg(long)]
        oif: String,
        #[arg(long)]
        src: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        comment: Option<String>,
    },
    /// Port forward:  gelu nat dnat --iif wlp0s20f3 --proto tcp --dport 8080 --to 10.0.0.5:80
    Dnat {
        #[arg(long)]
        iif: Option<String>,
        #[arg(long, default_value = "tcp")]
        proto: Proto,
        #[arg(long)]
        dport: String,
        /// Only for packets addressed to this IP
        #[arg(long)]
        dst: Option<String>,
        #[arg(long)]
        to: String,
        #[arg(long)]
        comment: Option<String>,
    },
    Del { id: u32 },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let path = cli.config;
    match cli.cmd.unwrap_or(Cmd::Status) {
        Cmd::Status => status(&path),
        Cmd::Existing => {
            print_report(&existing::read());
            Ok(())
        }
        Cmd::Ifaces { all } => ifaces(all),
        Cmd::Gateway => gateway(),
        Cmd::Routes => routes(),
        Cmd::Traffic => traffic(),
        Cmd::Ports { top } => ports(top),
        Cmd::Conns { top, filter } => conns(top, filter),
        Cmd::Hosts { top } => hosts(top),
        Cmd::Rule(c) => rule_cmd(&path, c),
        Cmd::Policy { chain, policy } => {
            if policy == Action::Reject {
                bail!("policy must be accept or drop");
            }
            edit(&path, |c| {
                c.chain_mut(chain).policy = policy;
                Ok(())
            })?;
            println!("{} policy = {} (run `gelu apply`)", chain.as_str(), policy.as_str());
            Ok(())
        }
        Cmd::Nat(c) => nat_cmd(&path, c),
        Cmd::Forwarding { state } => {
            edit(&path, |c| {
                c.forwarding = match state {
                    OnOff::On => Some(true),
                    OnOff::Off => Some(false),
                    OnOff::Keep => None,
                };
                Ok(())
            })?;
            println!("forwarding setting saved (run `gelu apply`)");
            Ok(())
        }
        Cmd::Show => {
            print!("{}", compile::describe(&Config::load(&path)?)?);
            Ok(())
        }
        Cmd::Apply { timeout, yes } => apply(&Config::load(&path)?, timeout, yes),
        Cmd::Cage(c) => cage_cmd(c),
        Cmd::Disable => {
            let had = nft::delete_table(compile::TABLE)?;
            println!("{}", if had { "gelu filter/NAT table removed" } else { "gelu table was not loaded" });
            if cage::free_all()? {
                println!("cage opened: everyone is out");
            }
            Ok(())
        }
        Cmd::Uninstall => {
            nft::delete_table(compile::TABLE)?;
            nft::delete_table(compile::STATS)?;
            nft::delete_table(compile::LEGACY_STATS)?;
            nft::delete_table(compile::LIVE)?;
            cage::free_all()?;
            println!("gelu tables removed");
            Ok(())
        }
        Cmd::Tui { interval } => tui::run(path, Duration::from_millis(interval.max(200))),
    }
}

fn cage_cmd(c: CageCmd) -> Result<()> {
    match c {
        CageCmd::List => {
            let all = cage::list()?;
            if all.is_empty() {
                println!("the cage is empty");
                return Ok(());
            }
            println!("{:<44} {:<10} {:>12} {:>10}", "CAGED", "TIME LEFT", "DROPPED pkts", "DROPPED");
            for c in all {
                println!("{:<44} {:<10} {:>12} {:>10}", c.target, cage::human_duration(c.left), c.dropped.packets, human_bytes(c.dropped.bytes as f64));
            }
        }
        CageCmd::Add { target, time } => {
            cage::add(target, time)?;
            println!("caged {target} for {} (let it out with `gelu cage free {target}`)", cage::human_duration(time));
        }
        CageCmd::Free { target } if target == "all" => {
            println!("{}", if cage::free_all()? { "everyone is out" } else { "the cage is empty" });
        }
        CageCmd::Free { target } => {
            let t: cage::Target = target.parse()?;
            println!("{}", if cage::free(t)? { format!("{t} is out") } else { format!("{t} was not in the cage") });
        }
    }
    Ok(())
}

fn edit(path: &Path, f: impl FnOnce(&mut Config) -> Result<()>) -> Result<Config> {
    let mut cfg = Config::load(path)?;
    f(&mut cfg)?;
    // Validate before saving so a bad value never reaches the config file.
    compile::filter_chains(&cfg)?;
    cfg.save(path).map_err(|e| {
        if !sys::is_root() { anyhow!("{e:#}\n(hint: use sudo, or --config ./gelu.json)") } else { e }
    })?;
    Ok(cfg)
}

/// Apply + confirm-or-rollback. Also used by the TUI through `apply_now`.
pub fn apply_now(cfg: &Config) -> Result<(nft::Backup, Option<(String, String)>)> {
    let backup = nft::backup()?;
    nft::apply(cfg)?;
    let fwd = match cfg.forwarding {
        Some(on) => match nft::set_forwarding(on) {
            Ok(prev) => Some(prev),
            Err(e) => {
                let _ = backup.restore();
                return Err(e);
            }
        },
        None => None,
    };
    Ok((backup, fwd))
}

pub fn rollback(backup: &nft::Backup, fwd: Option<&(String, String)>) -> Result<()> {
    if let Some(p) = fwd {
        nft::restore_forwarding(p);
    }
    backup.restore()
}

fn apply(cfg: &Config, timeout: u64, yes: bool) -> Result<()> {
    let (backup, fwd) = apply_now(cfg)?;
    if yes {
        println!("applied.");
        return Ok(());
    }
    print!("applied. Type 'yes' within {timeout}s to keep it, anything else rolls back: ");
    io::stdout().flush()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = io::stdin().read_line(&mut s);
        let _ = tx.send(s);
    });
    match rx.recv_timeout(Duration::from_secs(timeout)) {
        Ok(s) if matches!(s.trim(), "yes" | "y") => {
            println!("kept.");
            Ok(())
        }
        other => {
            if other.is_err() {
                println!();
            }
            rollback(&backup, fwd.as_ref())?;
            println!("rolled back to the previous ruleset.");
            Ok(())
        }
    }
}

fn print_report(e: &existing::Existing) {
    for (level, text, warn) in existing::report(e) {
        if level == 0 {
            println!("\n== {text} ==");
        } else {
            let pad = "  ".repeat(level as usize - 1);
            println!("{pad}{}{text}", if warn && !text.starts_with('!') { "! " } else { "" });
        }
    }
}

fn status(path: &Path) -> Result<()> {
    if let Some(why) = nft::unsupported() {
        println!("WARNING: {why} - monitoring counters, rules and NAT need it\n");
    }
    gateway()?;
    let ifs = sys::interfaces(&sys::docker_networks())?;
    let up = ifs.iter().filter(|i| i.state == "up" || i.state == "unknown").count();
    let veth = ifs.iter().filter(|i| i.kind == "veth").count();
    let n = |g| ifs.iter().filter(|i| i.group == g).count();
    println!(
        "\ninterfaces: {} ({} up): {} hardware, {} software, {} docker ({} veth)  - `gelu ifaces`",
        ifs.len(),
        up,
        n(sys::Group::Hardware),
        n(sys::Group::Software),
        n(sys::Group::Docker),
        veth
    );
    match nft::loaded_tables() {
        Ok((f, s)) => println!(
            "kernel:     inet {} {} | inet {} {}",
            compile::TABLE,
            if f { "loaded" } else { "not loaded" },
            compile::STATS,
            if s { "loaded" } else { "not loaded" }
        ),
        Err(_) => println!("kernel:     (run as root to see loaded tables)"),
    }
    if let Ok(c) = cage::list() {
        println!("cage:       {}", if c.is_empty() { "empty".into() } else { format!("{} caged  - `gelu cage list`", c.len()) });
    }
    let cfg = Config::load(path)?;
    println!("config:     {}{}", path.display(), if path.exists() { "" } else { " (not created yet)" });
    for h in Hook::ALL {
        let c = cfg.chain(h);
        println!("  {:<8} policy {:<6} {} rule(s)", h.as_str(), c.policy.as_str(), count(&c.rules));
    }
    println!("  nat      {} entr(ies)   forwarding: {}", cfg.nat.len(), match cfg.forwarding {
        Some(true) => "on",
        Some(false) => "off",
        None => "unchanged",
    });
    let e = existing::read();
    println!("\nother firewalls: ufw {}, {} iptables rule(s){}  - `gelu existing`",
        if !e.ufw.installed { "not installed" } else if e.ufw.error.is_some() { "unreadable (need root)" } else if e.ufw.active { "ACTIVE" } else { "inactive" },
        e.iptables.iter().map(|d| d.rule_count()).sum::<usize>(),
        if e.iptables_errors.is_empty() { "" } else { " (need root to read)" });
    for n in &e.notes {
        println!("  ! {n}");
    }
    Ok(())
}

fn count(r: &[Rule]) -> usize {
    r.iter().map(|x| 1 + count(&x.exceptions)).sum()
}

fn ifaces(all: bool) -> Result<()> {
    let ifs = sys::interfaces(&sys::docker_networks())?;
    for g in sys::Group::ALL {
        let members: Vec<_> = ifs.iter().filter(|i| i.group == g).collect();
        if members.is_empty() {
            continue;
        }
        println!("\n== {} ({}) ==", g.title(), members.len());
        println!(
            "{:<18} {:<9} {:<8} {:<17} {:>5} {:<16} {:>10} {:>10} {:>10} {:>10} {:>8}  addresses / info",
            "NAME", "KIND", "STATE", "MAC", "MTU", "MASTER", "RX", "TX", "RX pkts", "TX pkts", "drop/err"
        );
        let mut hidden = 0;
        for i in members {
            if !all && i.kind == "veth" {
                hidden += 1;
                continue;
            }
            let mut info = i.addrs.join(" ");
            if let Some(n) = &i.note {
                info = if info.is_empty() { format!("[{n}]") } else { format!("{info}  [{n}]") };
            }
            println!(
                "{:<18} {:<9} {:<8} {:<17} {:>5} {:<16} {:>10} {:>10} {:>10} {:>10} {:>8}  {}",
                i.name,
                i.kind,
                i.state,
                i.mac,
                i.mtu,
                i.master.as_deref().unwrap_or("-"),
                human_bytes(i.rx_bytes as f64),
                human_bytes(i.tx_bytes as f64),
                human_count(i.rx_packets as f64),
                human_count(i.tx_packets as f64),
                i.rx_dropped + i.tx_dropped + i.rx_errors + i.tx_errors,
                info
            );
        }
        if hidden > 0 {
            println!("({hidden} veth interfaces hidden, use --all)");
        }
    }
    Ok(())
}

fn gateway() -> Result<()> {
    let gws = sys::routes(true)?;
    if gws.is_empty() {
        println!("no default gateway");
    }
    for r in gws {
        println!(
            "gateway {}: {} via {} ({}{}{})",
            r.family,
            r.gateway.as_deref().unwrap_or("-"),
            r.dev,
            r.proto,
            r.src.map(|s| format!(", src {s}")).unwrap_or_default(),
            r.metric.map(|m| format!(", metric {m}")).unwrap_or_default()
        );
    }
    Ok(())
}

fn routes() -> Result<()> {
    println!("{:<5} {:<28} {:<26} {:<16} {:<8} {:>7}  src", "FAM", "DESTINATION", "GATEWAY", "DEV", "PROTO", "METRIC");
    for r in sys::routes(false)? {
        println!(
            "{:<5} {:<28} {:<26} {:<16} {:<8} {:>7}  {}",
            r.family,
            r.dst,
            r.gateway.as_deref().unwrap_or("-"),
            r.dev,
            r.proto,
            r.metric.map(|m| m.to_string()).unwrap_or_default(),
            r.src.as_deref().unwrap_or("")
        );
    }
    Ok(())
}

fn traffic() -> Result<()> {
    let f = nft::flows().context("reading flow counters (apply the ruleset first)")?;
    let ifs = sys::interfaces(&sys::docker_networks())?;
    let convs = nft::conversations().unwrap_or_default();
    let gw = sys::routes(true).unwrap_or_default();
    let via = gw.first().map(|g| format!(" via {} (gateway {})", g.dev, g.gateway.as_deref().unwrap_or("-"))).unwrap_or_default();
    println!("== Internet{via} ==");
    println!("{:<28} {:>12} {:>10} {:>12} {:>10} {:>8}", "LOCAL SIDE", "UP pkts", "UP", "DOWN pkts", "DOWN", "REMOTES");
    let rows = sys::internet_rows(&convs, &ifs);
    for r in &rows {
        println!(
            "{:<28} {:>12} {:>10} {:>12} {:>10} {:>8}",
            r.local,
            r.up.packets,
            human_bytes(r.up.bytes as f64),
            r.down.packets,
            human_bytes(r.down.bytes as f64),
            r.remotes
        );
    }
    if rows.is_empty() {
        println!("(no internet traffic counted yet)");
    }
    println!("\n== Between interfaces ==");
    println!("{:<18}    {:<18} {:>12} {:>12}", "FROM", "TO", "PACKETS", "BYTES");
    for (i, o, c) in &f {
        println!("{:<18} -> {:<18} {:>12} {:>12}", i, o, c.packets, human_bytes(c.bytes as f64));
    }
    if f.is_empty() {
        println!("(no traffic counted yet)");
    }
    println!("\n(totals since apply; use the TUI for live rates)");
    Ok(())
}

fn ports(top: usize) -> Result<()> {
    let p = nft::ports().context("reading port counters (apply the ruleset first)")?;
    println!(
        "{:<5} {:>6} {:>12} {:>10} {:>12} {:>10} {:>12} {:>10}",
        "PROTO", "PORT", "IN pkts", "IN", "OUT pkts", "OUT", "FWD pkts", "FWD"
    );
    for r in p.iter().take(top) {
        println!(
            "{:<5} {:>6} {:>12} {:>10} {:>12} {:>10} {:>12} {:>10}",
            r.proto,
            r.port,
            r.input.packets,
            human_bytes(r.input.bytes as f64),
            r.output.packets,
            human_bytes(r.output.bytes as f64),
            r.forward.packets,
            human_bytes(r.forward.bytes as f64)
        );
    }
    println!("(port = the connection's service port; replies count toward it)");
    Ok(())
}

fn with_label(ip: &str, ifs: &[sys::Iface]) -> String {
    match sys::ip_label(ip, ifs) {
        Some(l) => format!("{ip} [{l}]"),
        None => ip.to_string(),
    }
}

fn conns(top: usize, filter: Option<String>) -> Result<()> {
    let ifs = sys::interfaces(&sys::docker_networks())?;
    let all = nft::conversations().context("reading conversation counters (apply the ruleset first)")?;
    println!(
        "{:<44} {:<44} {:<10} {:>10} {:>10} {:>10} {:>10}",
        "CLIENT", "SERVER", "SERVICE", "UP pkts", "UP", "DOWN pkts", "DOWN"
    );
    let f = filter.map(|f| f.to_lowercase());
    let mut shown = 0;
    for c in &all {
        let (cl, sv) = (with_label(&c.client, &ifs), with_label(&c.server, &ifs));
        let svc = format!("{}/{}", c.proto, c.port);
        if let Some(f) = &f {
            if ![&cl, &sv, &svc].iter().any(|x| x.to_lowercase().contains(f)) {
                continue;
            }
        }
        shown += 1;
        if shown > top {
            break;
        }
        println!(
            "{:<44} {:<44} {:<10} {:>10} {:>10} {:>10} {:>10}",
            cl,
            sv,
            svc,
            c.up.packets,
            human_bytes(c.up.bytes as f64),
            c.down.packets,
            human_bytes(c.down.bytes as f64)
        );
    }
    println!("({} conversations; UP = client->server, DOWN = server->client; idle ones expire after 30 min)", all.len());
    Ok(())
}

fn hosts(top: usize) -> Result<()> {
    let ifs = sys::interfaces(&sys::docker_networks())?;
    let convs = nft::conversations().context("reading conversation counters (apply the ruleset first)")?;
    println!("{:<40} {:<26} {:>10} {:>10} {:>10} {:>10} {:>6}", "IP", "WHERE", "SENT pkts", "SENT", "RECV pkts", "RECV", "PEERS");
    for h in nft::hosts(&convs).iter().take(top) {
        println!(
            "{:<40} {:<26} {:>10} {:>10} {:>10} {:>10} {:>6}",
            h.ip,
            sys::ip_label(&h.ip, &ifs).unwrap_or_else(|| "remote".into()),
            h.sent.packets,
            human_bytes(h.sent.bytes as f64),
            h.recv.packets,
            human_bytes(h.recv.bytes as f64),
            h.peers
        );
    }
    Ok(())
}

fn new_rule(cfg: &mut Config, a: &RuleArgs) -> Rule {
    Rule {
        id: cfg.alloc_id(),
        action: a.action,
        m: a.m.clone().into(),
        log: a.log,
        enabled: true,
        comment: a.comment.clone(),
        exceptions: Vec::new(),
    }
}

fn insert_at<T>(v: &mut Vec<T>, pos: Option<usize>, x: T) {
    let i = pos.map(|p| p.saturating_sub(1).min(v.len())).unwrap_or(v.len());
    v.insert(i, x);
}

fn rule_cmd(path: &Path, c: RuleCmd) -> Result<()> {
    match c {
        RuleCmd::List => {
            let cfg = Config::load(path)?;
            let hits = nft::rule_counters(compile::TABLE).ok();
            print_rules(&cfg, hits.as_ref());
            if hits.is_none() {
                println!("\n(hit counters need root and an applied ruleset)");
            }
            Ok(())
        }
        RuleCmd::Add { chain, r } => {
            let mut id = 0;
            edit(path, |cfg| {
                let rule = new_rule(cfg, &r);
                id = rule.id;
                insert_at(&mut cfg.chain_mut(chain).rules, r.position, rule);
                Ok(())
            })?;
            println!("added rule #{id} to {} (run `gelu apply`)", chain.as_str());
            Ok(())
        }
        RuleCmd::Except { parent, r } => {
            let mut id = 0;
            edit(path, |cfg| {
                let rule = new_rule(cfg, &r);
                id = rule.id;
                let (v, i) = cfg.locate(parent).ok_or_else(|| anyhow!("no rule #{parent}"))?;
                insert_at(&mut v[i].exceptions, r.position, rule);
                Ok(())
            })?;
            println!("added exception #{id} to rule #{parent} (run `gelu apply`)");
            Ok(())
        }
        RuleCmd::Del { id } => {
            edit(path, |cfg| {
                if cfg.locate(id).is_none() {
                    bail!("no rule #{id}");
                }
                cfg.remove(id);
                Ok(())
            })?;
            println!("deleted #{id}");
            Ok(())
        }
        RuleCmd::Move { id, position } => {
            edit(path, |cfg| {
                let (v, i) = cfg.locate(id).ok_or_else(|| anyhow!("no rule #{id}"))?;
                let r = v.remove(i);
                insert_at(v, Some(position), r);
                Ok(())
            })?;
            println!("moved #{id} to position {position}");
            Ok(())
        }
        RuleCmd::Enable { id } | RuleCmd::Disable { id } => {
            let on = matches!(c, RuleCmd::Enable { .. });
            edit(path, |cfg| {
                let (v, i) = cfg.locate(id).ok_or_else(|| anyhow!("no rule #{id}"))?;
                v[i].enabled = on;
                Ok(())
            })?;
            println!("#{id} {}", if on { "enabled" } else { "disabled" });
            Ok(())
        }
    }
}

fn hit_str(hits: Option<&HashMap<String, nft::Counter>>, id: u32) -> String {
    match hits.and_then(|h| h.get(&format!("gelu:{id}"))) {
        Some(c) => format!("{} pkts / {}", c.packets, human_bytes(c.bytes as f64)),
        None => "-".into(),
    }
}

fn print_tree(rules: &[Rule], depth: usize, hits: Option<&HashMap<String, nft::Counter>>) {
    for (n, r) in rules.iter().enumerate() {
        let lead = if depth == 0 { format!("{:>2}.", n + 1) } else { format!("{}└ except", "  ".repeat(depth)) };
        println!(
            "  {lead} #{:<4} {:<7} {:<55} {:>22}{}{}{}",
            r.id,
            r.action.as_str(),
            r.m.summary(),
            hit_str(hits, r.id),
            if r.enabled { "" } else { "  [disabled]" },
            if r.log { "  [log]" } else { "" },
            r.comment.as_ref().map(|c| format!("  # {c}")).unwrap_or_default()
        );
        print_tree(&r.exceptions, depth + 1, hits);
    }
}

fn print_rules(cfg: &Config, hits: Option<&HashMap<String, nft::Counter>>) {
    for h in Hook::ALL {
        let c = cfg.chain(h);
        println!("[{}] policy {}{}", h.as_str(), c.policy.as_str(), if cfg.stateful { ", established/related accepted first" } else { "" });
        print_tree(&c.rules, 0, hits);
    }
    println!("\nExceptions run before their rule and inherit its unset fields; first match wins.");
}

fn nat_cmd(path: &Path, c: NatCmd) -> Result<()> {
    let add = |kind: NatKind, m: Match, to: Option<String>, comment: Option<String>| -> Result<()> {
        let mut id = 0;
        edit(path, |cfg| {
            id = cfg.alloc_id();
            cfg.nat.push(Nat { id, kind, m, to, enabled: true, comment });
            Ok(())
        })?;
        println!("added {} #{id} (run `gelu apply`)", kind.as_str());
        Ok(())
    };
    match c {
        NatCmd::List => {
            let cfg = Config::load(path)?;
            let hits = nft::rule_counters(compile::TABLE).ok();
            for n in &cfg.nat {
                println!(
                    "#{:<4} {:<10} {:<50} {:<22} {:>22}{}",
                    n.id,
                    n.kind.as_str(),
                    n.m.summary(),
                    n.to.as_ref().map(|t| format!("-> {t}")).unwrap_or_default(),
                    hit_str(hits.as_ref(), n.id),
                    if n.enabled { "" } else { "  [disabled]" }
                );
            }
            if cfg.nat.is_empty() {
                println!("(no NAT rules)");
            }
            Ok(())
        }
        NatCmd::Masq { oif, src, dst, comment } => {
            add(NatKind::Masquerade, Match { oif: Some(oif), src, dst, ..Default::default() }, None, comment)
        }
        NatCmd::Snat { oif, src, to, comment } => {
            add(NatKind::Snat, Match { oif: Some(oif), src, ..Default::default() }, Some(to), comment)
        }
        NatCmd::Dnat { iif, proto, dport, dst, to, comment } => add(
            NatKind::Dnat,
            Match { iif, proto: Some(proto), dport: Some(dport), dst, ..Default::default() },
            Some(to),
            comment,
        ),
        NatCmd::Del { id } => {
            edit(path, |cfg| {
                let i = cfg.nat_index(id).ok_or_else(|| anyhow!("no NAT rule #{id}"))?;
                cfg.nat.remove(i);
                Ok(())
            })?;
            println!("deleted NAT #{id}");
            Ok(())
        }
    }
}

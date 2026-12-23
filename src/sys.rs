//! Interfaces, addresses and routes (no root needed).

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Where an interface comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    /// Backed by a real device (PCI/USB NIC, Wi-Fi card).
    Hardware,
    /// Kernel-virtual, not created by Docker (loopback, libvirt, VPN, tunnels...).
    #[default]
    Software,
    /// Docker bridges and the container veths attached to them.
    Docker,
}

impl Group {
    pub const ALL: [Group; 3] = [Group::Hardware, Group::Software, Group::Docker];
    pub fn title(self) -> &'static str {
        match self {
            Group::Hardware => "Hardware",
            Group::Software => "Software / virtual",
            Group::Docker => "Docker",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Iface {
    pub name: String,
    pub group: Group,
    pub kind: &'static str,
    /// Extra context: Docker network name, "libvirt", ...
    pub note: Option<String>,
    pub state: String,
    pub mac: String,
    pub mtu: u64,
    pub master: Option<String>,
    pub addrs: Vec<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

fn read(p: &Path) -> String {
    fs::read_to_string(p).map(|s| s.trim().to_string()).unwrap_or_default()
}
fn readn(p: &Path) -> u64 {
    read(p).parse().unwrap_or(0)
}

fn kind(dir: &Path, name: &str) -> &'static str {
    if name == "lo" {
        "loopback"
    } else if dir.join("wireless").exists() || dir.join("phy80211").exists() {
        "wifi"
    } else if dir.join("bridge").exists() {
        "bridge"
    } else if name.starts_with("veth") {
        "veth"
    } else if name.starts_with("wg") {
        "wireguard"
    } else if read(&dir.join("type")) == "65534" || name.starts_with("tun") || name.starts_with("tap") {
        "tunnel"
    } else if dir.join("device").exists() {
        "ethernet"
    } else {
        "virtual"
    }
}

/// Docker bridge interface name -> Docker network name. Empty if docker isn't reachable.
pub fn docker_networks() -> HashMap<String, String> {
    let mut m = HashMap::new();
    let Ok(out) = Command::new("docker")
        .args(["network", "ls", "--no-trunc", "--filter", "driver=bridge", "--format", "{{.ID}} {{.Name}}"])
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return m;
    };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((id, name)) = line.split_once(' ') else { continue };
        // The default network uses docker0; user networks use br-<first 12 chars of id>.
        let dev = if name == "bridge" { "docker0".to_string() } else { format!("br-{}", &id[..id.len().min(12)]) };
        m.insert(dev, name.to_string());
    }
    m
}

fn looks_docker_bridge(name: &str) -> bool {
    name == "docker0"
        || name.strip_prefix("br-").is_some_and(|h| h.len() == 12 && h.chars().all(|c| c.is_ascii_hexdigit()))
}

fn classify(dir: &Path, i: &mut Iface, docker: &HashMap<String, String>) {
    let virt = fs::canonicalize(dir).map(|p| p.to_string_lossy().contains("/devices/virtual/")).unwrap_or(true);
    let docker_br = |n: &str| docker.contains_key(n) || looks_docker_bridge(n);
    let net_name = |n: &str| docker.get(n).cloned();
    if !virt {
        i.group = Group::Hardware;
    } else if docker_br(&i.name) {
        i.group = Group::Docker;
        i.note = net_name(&i.name).or(Some("docker network".into()));
    } else if let Some(m) = i.master.clone().filter(|m| docker_br(m)) {
        i.group = Group::Docker;
        i.note = Some(format!("container on {}", net_name(&m).unwrap_or(m)));
    } else {
        i.group = Group::Software;
        if i.name.starts_with("virbr") || i.name.starts_with("vnet") {
            i.note = Some("libvirt".into());
        }
    }
}

pub fn kind_rank(k: &str) -> u8 {
    match k {
        "ethernet" | "wifi" => 0,
        "loopback" => 1,
        "bridge" => 2,
        "wireguard" | "tunnel" | "virtual" => 3,
        _ => 4,
    }
}

fn ip_json(args: &[&str]) -> Result<Value> {
    let out = Command::new("ip").args(args).output().context("running ip (iproute2)")?;
    if !out.status.success() {
        bail!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn addresses() -> HashMap<String, Vec<String>> {
    let mut m: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok(Value::Array(links)) = ip_json(&["-j", "addr"]) {
        for l in links {
            let name = l["ifname"].as_str().unwrap_or_default().to_string();
            for a in l["addr_info"].as_array().into_iter().flatten() {
                if let (Some(ip), Some(len)) = (a["local"].as_str(), a["prefixlen"].as_u64()) {
                    m.entry(name.clone()).or_default().push(format!("{ip}/{len}"));
                }
            }
        }
    }
    m
}

pub fn interfaces(docker: &HashMap<String, String>) -> Result<Vec<Iface>> {
    let mut addrs = addresses();
    let mut v = Vec::new();
    for e in fs::read_dir("/sys/class/net").context("reading /sys/class/net")? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        let d = e.path();
        let s = d.join("statistics");
        let mut i = Iface {
            kind: kind(&d, &name),
            state: read(&d.join("operstate")),
            mac: read(&d.join("address")),
            mtu: readn(&d.join("mtu")),
            master: fs::read_link(d.join("master"))
                .ok()
                .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned())),
            addrs: addrs.remove(&name).unwrap_or_default(),
            rx_bytes: readn(&s.join("rx_bytes")),
            tx_bytes: readn(&s.join("tx_bytes")),
            rx_packets: readn(&s.join("rx_packets")),
            tx_packets: readn(&s.join("tx_packets")),
            rx_dropped: readn(&s.join("rx_dropped")),
            tx_dropped: readn(&s.join("tx_dropped")),
            rx_errors: readn(&s.join("rx_errors")),
            tx_errors: readn(&s.join("tx_errors")),
            name,
            ..Default::default()
        };
        classify(&d, &mut i, docker);
        v.push(i);
    }
    v.sort_by(|a, b| (a.group, kind_rank(a.kind), &a.name).cmp(&(b.group, kind_rank(b.kind), &b.name)));
    Ok(v)
}

#[derive(Clone, Debug)]
pub struct Route {
    pub family: &'static str,
    pub dst: String,
    pub gateway: Option<String>,
    pub dev: String,
    pub proto: String,
    pub src: Option<String>,
    pub metric: Option<u64>,
}

pub fn routes(default_only: bool) -> Result<Vec<Route>> {
    let mut res = Vec::new();
    for (fam, flag) in [("ipv4", "-4"), ("ipv6", "-6")] {
        let mut args = vec!["-j", flag, "route", "show"];
        if default_only {
            args.push("default");
        }
        let Ok(Value::Array(rs)) = ip_json(&args) else { continue };
        for r in rs {
            let s = |k: &str| r[k].as_str().map(str::to_string);
            res.push(Route {
                family: fam,
                dst: s("dst").unwrap_or_default(),
                gateway: s("gateway"),
                dev: s("dev").unwrap_or_default(),
                proto: s("protocol").unwrap_or_default(),
                src: s("prefsrc"),
                metric: r["metric"].as_u64(),
            });
        }
    }
    Ok(res)
}

pub fn is_root() -> bool {
    // Effective uid from /proc avoids a libc dependency.
    read(Path::new("/proc/self/status"))
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
        .unwrap_or(false)
}

pub fn human_bytes(b: f64) -> String {
    const U: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{v:.0} {}", U[i]) } else { format!("{v:.1} {}", U[i]) }
}

pub fn human_count(n: f64) -> String {
    if n >= 1e9 {
        format!("{:.1}G", n / 1e9)
    } else if n >= 1e6 {
        format!("{:.1}M", n / 1e6)
    } else if n >= 1e4 {
        format!("{:.1}k", n / 1e3)
    } else {
        format!("{n:.0}")
    }
}

fn in_subnet(ip: std::net::IpAddr, cidr: &str) -> Option<bool> {
    use std::net::IpAddr;
    let (net, len) = cidr.split_once('/')?;
    let net: IpAddr = net.parse().ok()?;
    let len: u32 = len.parse().ok()?;
    Some(match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
            u32::from(a) & m == u32::from(b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = if len == 0 { 0 } else { u128::MAX << (128 - len.min(128)) };
            u128::from(a) & m == u128::from(b) & m
        }
        _ => false,
    })
}

/// Where an IP lives, from this machine's point of view:
/// "this host", the local network/interface it's on, or None (remote, via gateway).
pub fn ip_label(ip: &str, ifaces: &[Iface]) -> Option<String> {
    let addr: std::net::IpAddr = ip.parse().ok()?;
    if addr.is_loopback() {
        return Some("this host".into());
    }
    for i in ifaces {
        if i.addrs.iter().any(|a| a.split('/').next() == Some(ip)) {
            return Some(format!("this host, {}", i.name));
        }
    }
    // Most specific subnet wins (skip link-local /64s on every bridge).
    let mut best: Option<(u32, String)> = None;
    for i in ifaces {
        for a in &i.addrs {
            let len: u32 = a.split('/').nth(1).and_then(|l| l.parse().ok()).unwrap_or(0);
            if a.starts_with("fe80:") || in_subnet(addr, a) != Some(true) {
                continue;
            }
            if best.as_ref().is_none_or(|(l, _)| len > *l) {
                let name = i.note.clone().filter(|_| i.group == Group::Docker).unwrap_or_else(|| i.name.clone());
                best = Some((len, name));
            }
        }
    }
    best.map(|(_, n)| n)
}

/// True for a unicast address outside every local subnet, i.e. reached through a gateway.
pub fn is_internet(ip: &str, ifaces: &[Iface]) -> bool {
    use std::net::IpAddr;
    let Ok(a) = ip.parse::<IpAddr>() else { return false };
    let special = match a {
        IpAddr::V4(v) => v.is_loopback() || v.is_multicast() || v.is_broadcast() || v.is_link_local() || v.is_unspecified(),
        IpAddr::V6(v) => v.is_loopback() || v.is_multicast() || v.is_unspecified() || (v.segments()[0] & 0xffc0) == 0xfe80,
    };
    !special && ip_label(ip, ifaces).is_none()
}

/// Throughput between local endpoints and the internet, grouped by local side.
#[derive(Clone, Debug, Default)]
pub struct InetRow {
    /// "this host", a Docker network name, a LAN interface...
    pub local: String,
    /// local -> internet
    pub up: crate::nft::Counter,
    /// internet -> local
    pub down: crate::nft::Counter,
    pub remotes: usize,
}

pub fn internet_rows(convs: &[crate::nft::Conv], ifaces: &[Iface]) -> Vec<InetRow> {
    let mut map: HashMap<String, (InetRow, std::collections::HashSet<String>)> = HashMap::new();
    for c in convs {
        let (ci, si) = (is_internet(&c.client, ifaces), is_internet(&c.server, ifaces));
        // (local ip, remote ip, local->remote, remote->local)
        let (local, remote, up, down) = match (ci, si) {
            (false, true) => (&c.client, &c.server, c.up, c.down),
            (true, false) => (&c.server, &c.client, c.down, c.up),
            _ => continue,
        };
        let label = match ip_label(local, ifaces) {
            Some(l) if l.starts_with("this host") => "this host".to_string(),
            Some(l) => l,
            None => local.clone(),
        };
        let e = map.entry(label.clone()).or_insert_with(|| (InetRow { local: label, ..Default::default() }, Default::default()));
        e.0.up += up;
        e.0.down += down;
        e.1.insert(remote.clone());
    }
    let mut v: Vec<InetRow> = map
        .into_values()
        .map(|(mut r, rem)| {
            r.remotes = rem.len();
            r
        })
        .collect();
    v.sort_by_key(|r| std::cmp::Reverse(r.up.bytes + r.down.bytes));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_ips() {
        let ifs = vec![
            Iface { name: "wlp0s20f3".into(), group: Group::Hardware, addrs: vec!["192.168.1.107/24".into()], ..Default::default() },
            Iface {
                name: "br-a45fc709b36f".into(),
                group: Group::Docker,
                note: Some("n8n_default".into()),
                addrs: vec!["172.20.0.1/16".into(), "fe80::1/64".into()],
                ..Default::default()
            },
        ];
        assert_eq!(ip_label("192.168.1.107", &ifs).as_deref(), Some("this host, wlp0s20f3"));
        assert_eq!(ip_label("192.168.1.1", &ifs).as_deref(), Some("wlp0s20f3"));
        assert_eq!(ip_label("172.20.0.5", &ifs).as_deref(), Some("n8n_default"));
        assert_eq!(ip_label("8.8.8.8", &ifs), None);
        assert_eq!(ip_label("fe80::99", &ifs), None);
        assert!(is_internet("8.8.8.8", &ifs));
        assert!(!is_internet("172.20.0.5", &ifs));
        assert!(!is_internet("224.0.0.251", &ifs));
        assert!(!is_internet("255.255.255.255", &ifs));
        assert!(!is_internet("fe80::99", &ifs));
    }
}

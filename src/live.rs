//! The Live screen: who is sending what right now, and one key to put them in the cage.

use crate::cage::{self, Caged, Target, human_duration};
use crate::compile::{CAGE, LIVE, LIVE_SETS, LIVE_SIZE};
use crate::nft::{self, Counter};
use crate::sys::{human_bytes, human_count};
use crossterm::event::KeyCode;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, TableState},
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Pressing `c` on someone already caged moves them to the next step.
const STEPS: [Duration; 3] = [Duration::from_secs(3600), Duration::from_secs(86400), Duration::from_secs(7 * 86400)];
const HISTORY: usize = 300;
const MAX_ROWS: usize = 500;
/// Close enough to a sender set's size to call it full.
const FULL: usize = LIVE_SIZE as usize * 9 / 10;
/// From this many active senders, an internet network is shown as one row. Otherwise a flood
/// spread over a /24 hides as many tiny rows below ordinary visitors.
const CROWD: usize = 5;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Rates {
    bytes: f64,
    packets: f64,
    syns: f64,
}

impl std::ops::AddAssign for Rates {
    fn add_assign(&mut self, o: Rates) {
        self.bytes += o.bytes;
        self.packets += o.packets;
        self.syns += o.syns;
    }
}

impl Rates {
    /// The biggest part of the total on any measure: a SYN flood is tiny in bytes, a
    /// bandwidth flood is tiny in connections, and both must rise to the top.
    fn share(&self, total: &Rates) -> f64 {
        let part = |a: f64, b: f64| if b > 0.0 { a / b } else { 0.0 };
        // Below 20 attempts/s, connection counts say nothing about load.
        let syns = if total.syns >= 20.0 { part(self.syns, total.syns) } else { 0.0 };
        part(self.bytes, total.bytes).max(part(self.packets, total.packets)).max(syns).min(1.0)
    }
}

#[derive(Clone, Copy, Default)]
struct Sample {
    let_in: Rates,
    caged: f64,
}

struct Sender {
    target: Target,
    rates: Rates,
    share: f64,
    /// Active senders this row stands for
    count: usize,
}

struct Port {
    name: String,
    rates: Rates,
    share: f64,
}

/// A row is remembered by who it is, not where it is: the list re-sorts every second, and
/// a key press must never hit whoever just moved under the cursor.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Pick {
    Sender(Target),
    Caged(Target),
}

type Seen<K> = HashMap<K, (Counter, u64)>;

#[derive(Default)]
pub struct Live {
    /// This process loaded the counters, so it removes them on exit.
    started: bool,
    pub err: Option<String>,
    totals: Option<(Instant, Counter, u64, u64)>,
    detail: Option<(Instant, Seen<IpAddr>, Seen<(String, u16)>)>,
    now: Sample,
    history: VecDeque<Sample>,
    rates: Vec<(IpAddr, Rates)>,
    senders: Vec<Sender>,
    ports: Vec<Port>,
    full: bool,
    conntrack: Option<(u64, u64)>,
    caged: Vec<Caged>,
    /// Show every address instead of folding crowded networks
    unfold: bool,
    pick: Option<Pick>,
    /// (target, time it had left before the change; None = wasn't caged)
    undo: Vec<(Target, Option<Duration>)>,
}

/// Growth since last time. An entry that expired and came back starts again from zero.
fn grown(now: u64, before: u64) -> u64 {
    if now >= before { now - before } else { now }
}

fn rates_since<K: std::hash::Hash + Eq + Clone>(now: &Seen<K>, before: &Seen<K>, dt: f64) -> Vec<(K, Rates)> {
    now.iter()
        .map(|(k, (c, syn))| {
            let (pc, ps) = before.get(k).copied().unwrap_or_default();
            // The three counters restart together, so one going backwards means all did.
            let (pc, ps) = if c.packets < pc.packets { Default::default() } else { (pc, ps) };
            let r = Rates {
                bytes: grown(c.bytes, pc.bytes) as f64 / dt,
                packets: grown(c.packets, pc.packets) as f64 / dt,
                syns: grown(*syn, ps) as f64 / dt,
            };
            (k.clone(), r)
        })
        .collect()
}

/// Neighbour discovery and similar chatter that never leaves the wire.
fn local_only(ip: IpAddr) -> bool {
    ip.is_unspecified() || matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local()) || matches!(ip, IpAddr::V4(a) if a.is_link_local())
}

/// Containers and LAN machines are worth seeing one by one.
fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private(),
        IpAddr::V6(a) => a.is_unique_local(),
    }
}

fn read_number(p: &str) -> Option<u64> {
    std::fs::read_to_string(p).ok()?.trim().parse().ok()
}

impl Live {
    /// `detail`: also read senders and ports, which can be large. Only needed while on screen.
    pub fn poll(&mut self, detail: bool) {
        self.err = self.try_poll(detail).err().map(|e| format!("{e:#}"));
    }

    fn try_poll(&mut self, detail: bool) -> anyhow::Result<()> {
        if !nft::loaded(LIVE)? {
            // Don't start measuring just because some other tab is open.
            if !detail {
                return Ok(());
            }
            self.started |= nft::start_live()?;
            self.totals = None;
            self.detail = None;
        }
        let live = nft::rule_counters(LIVE)?;
        let caged = if nft::loaded(CAGE)? { nft::rule_counters(CAGE)?.get("gelu:caged").copied().unwrap_or_default() } else { Counter::default() };
        let get = |k: &str| live.get(k).copied().unwrap_or_default();
        let (all, syn) = (get("gelu:in"), get("gelu:syn").packets);
        let at = Instant::now();
        if let Some((t, c, s, k)) = self.totals {
            let dt = at.duration_since(t).as_secs_f64().max(0.05);
            let r = |now, before| grown(now, before) as f64 / dt;
            self.now = Sample {
                let_in: Rates { bytes: r(all.bytes, c.bytes), packets: r(all.packets, c.packets), syns: r(syn, s) },
                caged: r(caged.packets, k),
            };
            self.history.push_back(self.now);
            if self.history.len() > HISTORY {
                self.history.pop_front();
            }
        }
        self.totals = Some((at, all, syn, caged.packets));
        self.conntrack = read_number("/proc/sys/net/netfilter/nf_conntrack_count").zip(read_number("/proc/sys/net/netfilter/nf_conntrack_max"));

        if !detail {
            self.detail = None;
            return Ok(());
        }
        self.caged = cage::list()?;
        let mut from: Seen<IpAddr> = HashMap::new();
        let mut to: Seen<(String, u16)> = HashMap::new();
        self.full = false;
        for set in LIVE_SETS.iter().map(|s| s.name) {
            let elems = nft::live_elems(set)?;
            self.full |= set.starts_with("src") && elems.len() >= FULL;
            let syn = set.contains("syn");
            for (k, c) in elems {
                let e = match k.as_slice() {
                    [ip] => ip.parse().ok().filter(|ip| !local_only(*ip)).map(|ip| from.entry(ip).or_default()),
                    [proto, port] => port.parse().ok().map(|p| to.entry((proto.clone(), p)).or_default()),
                    _ => None,
                };
                match e {
                    Some(e) if syn => e.1 = c.packets,
                    Some(e) => e.0 = c,
                    None => {}
                }
            }
        }
        let at = Instant::now();
        if let Some((t, pf, pt)) = &self.detail {
            let dt = at.duration_since(*t).as_secs_f64().max(0.05);
            self.rates = rates_since(&from, pf, dt);
            self.ports = ports(rates_since(&to, pt, dt));
        } else {
            self.rates = from.keys().map(|k| (*k, Rates::default())).collect();
            self.ports.clear();
        }
        self.detail = Some((at, from, to));
        self.rank();
        Ok(())
    }

    /// Rebuilds the sender list from the last measurement.
    fn rank(&mut self) {
        let mut per_net: HashMap<Target, usize> = HashMap::new();
        for (ip, _) in &self.rates {
            *per_net.entry(Target::network(*ip)).or_default() += 1;
        }
        let caged: HashSet<Target> = self.caged.iter().map(|c| c.target).collect();
        let mut rows: HashMap<Target, (Rates, usize)> = HashMap::new();
        let mut total = Rates::default();
        for (ip, r) in &self.rates {
            let net = Target::network(*ip);
            // Already dealt with: its last packets linger in the counters for a while.
            if caged.contains(&net) || caged.contains(&Target::ip(*ip)) {
                continue;
            }
            total += *r;
            let fold = !self.unfold && per_net[&net] >= CROWD && !private(*ip);
            let row = rows.entry(if fold { net } else { Target::ip(*ip) }).or_default();
            row.0 += *r;
            row.1 += 1;
        }
        // Measure against everything that got in, not just the senders that fit in the list:
        // when forged addresses overflow it, the few listed visitors must not look like 100%.
        let all = self.now.let_in;
        let total = Rates { bytes: total.bytes.max(all.bytes), packets: total.packets.max(all.packets), syns: total.syns.max(all.syns) };
        let mut v: Vec<Sender> = rows
            .into_iter()
            .map(|(target, (rates, count))| Sender { target, rates, share: rates.share(&total), count })
            .collect();
        v.sort_by(|a, b| b.share.total_cmp(&a.share).then(a.target.cmp(&b.target)));
        // Never drop the row the cursor is on.
        let keep = match self.pick {
            Some(Pick::Sender(t)) => Some(t),
            _ => None,
        };
        let mut n = 0;
        v.retain(|s| {
            n += 1;
            n <= MAX_ROWS || Some(s.target) == keep
        });
        if let Some(t) = keep.filter(|t| !caged.contains(t) && !v.iter().any(|s| s.target == *t)) {
            // Quiet now, or folded or unfolded since it was picked: show what it really sends.
            let (mut rates, mut count) = (Rates::default(), 0);
            for (_, r) in self.rates.iter().filter(|(ip, _)| t.contains(*ip)) {
                rates += *r;
                count += 1;
            }
            v.push(Sender { target: t, rates, share: rates.share(&total), count });
        }
        self.senders = v;
        match self.pick {
            Some(p) if self.rows().contains(&p) => {}
            // The caged row under the cursor expired: go to nothing, not to a neighbour.
            Some(_) => self.pick = None,
            None => {}
        }
    }

    fn rows(&self) -> Vec<Pick> {
        let s = self.senders.iter().map(|s| Pick::Sender(s.target));
        s.chain(self.caged.iter().map(|c| Pick::Caged(c.target))).collect()
    }

    fn move_by(&mut self, d: isize) {
        let rows = self.rows();
        let at = self.pick.and_then(|p| rows.iter().position(|r| *r == p));
        let i = match at {
            Some(i) => (i as isize).saturating_add(d).clamp(0, rows.len() as isize - 1),
            None => 0,
        };
        self.pick = rows.get(i as usize).copied();
    }

    /// Handles a key. None = not a Live key; otherwise a message to show, if any.
    pub fn key(&mut self, k: KeyCode) -> Option<Option<String>> {
        let msg = match k {
            KeyCode::Down | KeyCode::Char('j') => return self.moved(1),
            KeyCode::Up | KeyCode::Char('k') => return self.moved(-1),
            KeyCode::PageDown => return self.moved(10),
            KeyCode::PageUp => return self.moved(-10),
            KeyCode::Home | KeyCode::Char('g') => return self.moved(-(MAX_ROWS as isize) * 4),
            KeyCode::End | KeyCode::Char('G') => return self.moved(MAX_ROWS as isize * 4),
            KeyCode::Char('v') => {
                self.unfold = !self.unfold;
                self.pick = None;
                self.rank();
                return Some(None);
            }
            KeyCode::Char('c') => match self.pick {
                Some(Pick::Sender(t)) => self.cage(t, cage::DEFAULT),
                Some(Pick::Caged(t)) => {
                    let left = self.left(t).unwrap_or_default();
                    // A minute of slack, so a fresh "1h" still counts as the 1 h step.
                    match STEPS.iter().find(|s| **s > left + Duration::from_secs(60)) {
                        Some(next) => self.cage(t, *next),
                        None => format!("{t} is already in for the longest time"),
                    }
                }
                None => "pick someone first (↑↓)".into(),
            },
            KeyCode::Char('C') => match self.pick {
                Some(Pick::Sender(t) | Pick::Caged(t)) => self.cage(Target::network(t.addr()), cage::DEFAULT),
                None => "pick someone first (↑↓)".into(),
            },
            KeyCode::Char('x') | KeyCode::Delete => match self.pick {
                Some(Pick::Caged(t)) => {
                    let left = self.left(t);
                    let msg = match cage::free(t) {
                        Ok(true) => {
                            self.undo.push((t, left));
                            format!("{t} is out of the cage (u = undo)")
                        }
                        Ok(false) => format!("{t} had already left the cage"),
                        Err(e) => format!("{e:#}"),
                    };
                    self.reload_cage();
                    msg
                }
                _ => "x lets someone out: pick a row in the cage".into(),
            },
            KeyCode::Char('u') => match self.undo.pop() {
                Some((t, before)) => {
                    let r = match before {
                        Some(left) => cage::add(t, left.max(Duration::from_secs(10))).map(|_| format!("undone: {t} is caged for {} again", human_duration(left))),
                        None => cage::free(t).map(|_| format!("undone: {t} is out of the cage")),
                    };
                    self.reload_cage();
                    r.unwrap_or_else(|e| format!("{e:#}"))
                }
                None => "nothing to undo".into(),
            },
            _ => return None,
        };
        Some(Some(msg))
    }

    fn moved(&mut self, d: isize) -> Option<Option<String>> {
        self.move_by(d);
        Some(None)
    }

    fn left(&self, t: Target) -> Option<Duration> {
        self.caged.iter().find(|c| c.target == t).map(|c| c.left)
    }

    fn cage(&mut self, t: Target, time: Duration) -> String {
        let before = self.left(t);
        if let Err(e) = cage::add(t, time) {
            return format!("{e:#}");
        }
        self.undo.push((t, before));
        self.reload_cage();
        // Follow it in, so a second press means "longer", not "the next one too".
        self.pick = Some(Pick::Caged(t));
        format!("CAGED {t} for {}   (c = longer, u = undo)", human_duration(time))
    }

    fn reload_cage(&mut self) {
        if let Ok(c) = cage::list() {
            self.caged = c;
        }
        self.rank();
    }

    /// Removes the counters again if this process loaded them. The cage stays.
    pub fn stop(&mut self) {
        if std::mem::take(&mut self.started) {
            let _ = nft::delete_table(LIVE);
        }
    }

    pub fn draw(&self, f: &mut Frame, area: Rect, label: impl Fn(&str) -> Option<String>) {
        let cage_height = if self.caged.is_empty() { 0 } else { self.caged.len().min(6) as u16 + 3 };
        let [graphs, facts, body, cage] =
            Layout::vertical([Constraint::Length(5), Constraint::Length(1), Constraint::Min(4), Constraint::Length(cage_height)]).areas(area);
        self.draw_graphs(f, graphs);
        f.render_widget(Paragraph::new(self.facts()), facts);
        let side = if area.width >= 130 { 50 } else { 0 };
        let [left, right] = Layout::horizontal([Constraint::Min(60), Constraint::Length(side)]).areas(body);
        self.draw_senders(f, left, label);
        if side > 0 {
            self.draw_ports(f, right);
        }
        if cage_height > 0 {
            self.draw_cage(f, cage);
        }
    }

    fn draw_graphs(&self, f: &mut Frame, area: Rect) {
        let n = self.now;
        let per_s = |v| format!("{}/s", human_count(v));
        type Of = fn(&Sample) -> f64;
        let graphs: [(&str, String, Color, Of); 4] = [
            ("Traffic getting in", format!("{}/s", human_bytes(n.let_in.bytes)), Color::Cyan, |s| s.let_in.bytes),
            ("Packets getting in", per_s(n.let_in.packets), Color::Blue, |s| s.let_in.packets),
            ("New TCP attempts", per_s(n.let_in.syns), Color::Yellow, |s| s.let_in.syns),
            ("Stopped by the cage", per_s(n.caged), Color::Red, |s| s.caged),
        ];
        let cells: [Rect; 4] = Layout::horizontal([Constraint::Ratio(1, 4); 4]).areas(area);
        for ((title, value, color, of), cell) in graphs.into_iter().zip(cells) {
            let block = Block::default().borders(Borders::ALL).title(Line::from(vec![
                Span::raw(format!(" {title} ")),
                Span::styled(format!("{value} "), Style::new().fg(color).add_modifier(Modifier::BOLD)),
            ]));
            let width = block.inner(cell).width as usize;
            let mut data = vec![0; width.saturating_sub(self.history.len())];
            data.extend(self.history.iter().skip(self.history.len().saturating_sub(width)).map(|s| of(s).round() as u64));
            f.render_widget(Sparkline::default().block(block).data(&data).style(Style::new().fg(color)), cell);
        }
    }

    fn facts(&self) -> Line<'static> {
        let mut l = vec![Span::raw(" ")];
        if let Some((n, max)) = self.conntrack.filter(|c| c.1 > 0) {
            let part = n as f64 / max as f64;
            let c = if part > 0.8 { Color::Red } else if part > 0.5 { Color::Yellow } else { Color::Green };
            l.push(Span::raw("connection table "));
            l.push(Span::styled(format!("{} {:.0}%", bar(part, 10), part * 100.0), Style::new().fg(c)));
            l.push(Span::raw(format!(" ({} of {})   ", human_count(n as f64), human_count(max as f64))));
        }
        if self.full {
            let s = Style::new().fg(Color::Red).add_modifier(Modifier::BOLD);
            l.push(Span::styled("too many senders to list: probably forged addresses or a big botnet, caging one by one won't help", s));
        } else {
            l.push(Span::raw(format!("{} senders in the last 20 s", self.rates.len())));
        }
        Line::from(l)
    }

    fn draw_senders(&self, f: &mut Frame, area: Rect, label: impl Fn(&str) -> Option<String>) {
        let rows = self.senders.iter().map(|s| {
            let place = label(&s.target.addr().to_string());
            let color = if place.is_some() { Color::Blue } else { Color::Yellow };
            let near = if s.count > 1 { format!("{} senders", s.count) } else { String::new() };
            Row::new(vec![
                Cell::from(format!("{} {:>3.0}%", bar(s.share, 8), s.share * 100.0)).style(Style::new().fg(heat(s.share, &s.rates))),
                Cell::from(s.target.to_string()),
                Cell::from(place.unwrap_or("internet".into())).style(Style::new().fg(color)),
                Cell::from(format!("{}/s", human_bytes(s.rates.bytes))),
                Cell::from(human_count(s.rates.packets)),
                Cell::from(human_count(s.rates.syns)),
                Cell::from(near).style(Style::new().fg(Color::DarkGray)),
            ])
        });
        let title = match &self.err {
            Some(e) => format!(" Live - unavailable: {e} "),
            None => format!(" Who is sending ({}) ", if self.unfold { "every address, v = fold crowded networks" } else { "crowded networks folded, v = every address" }),
        };
        use Constraint::*;
        let widths = [Length(13), Min(18), Max(20), Length(12), Length(8), Length(9), Length(12)];
        let header = ["Load", "Sender", "Where", "Traffic", "Pkts/s", "New TCP/s", ""];
        self.draw_table(f, area, title, &header, rows.collect(), widths.to_vec(), 0, self.senders.len());
    }

    fn draw_ports(&self, f: &mut Frame, area: Rect) {
        let rows = self.ports.iter().map(|p| {
            Row::new(vec![
                Cell::from(format!("{} {:>3.0}%", bar(p.share, 6), p.share * 100.0)).style(Style::new().fg(heat(p.share, &p.rates))),
                Cell::from(p.name.clone()),
                Cell::from(format!("{}/s", human_bytes(p.rates.bytes))),
                Cell::from(human_count(p.rates.syns)),
            ])
        });
        use Constraint::*;
        let widths = [Length(11), Min(9), Length(12), Length(9)];
        self.draw_table(f, area, " What they are hitting ".into(), &["Load", "Port", "Traffic", "New TCP/s"], rows.collect(), widths.to_vec(), 0, 0);
    }

    fn draw_cage(&self, f: &mut Frame, area: Rect) {
        let rows = self.caged.iter().map(|c| {
            Row::new(vec![
                Cell::from(c.target.to_string()),
                Cell::from(human_duration(c.left)).style(Style::new().fg(Color::Yellow)),
                Cell::from(format!("{} packets", human_count(c.dropped.packets as f64))),
                Cell::from(human_bytes(c.dropped.bytes as f64)),
            ])
        });
        use Constraint::*;
        let title = format!(" In the cage ({}) ", self.caged.len());
        let widths = vec![Min(18), Length(14), Length(18), Length(12)];
        self.draw_table(f, area, title, &["Caged", "Time left", "Dropped", ""], rows.collect(), widths, self.senders.len(), self.caged.len());
    }

    /// `first..first + count` are this table's places in `rows()`.
    #[allow(clippy::too_many_arguments)]
    fn draw_table(&self, f: &mut Frame, area: Rect, title: String, header: &[&str], rows: Vec<Row>, widths: Vec<Constraint>, first: usize, count: usize) {
        let at = self.pick.and_then(|p| self.rows().iter().position(|r| *r == p)).filter(|i| (first..first + count).contains(i));
        let head = Row::new(header.iter().map(|h| h.to_string())).style(Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let t = Table::new(rows, widths)
            .header(head)
            .block(Block::default().borders(Borders::ALL).title(title))
            .row_highlight_style(Style::new().bg(Color::DarkGray).add_modifier(Modifier::BOLD));
        f.render_stateful_widget(t, area, &mut TableState::default().with_selected(at.map(|i| i - first)));
    }
}

/// Ports by share. High ports nobody opens connections to are answers to our own requests.
fn ports(rates: Vec<((String, u16), Rates)>) -> Vec<Port> {
    let mut total = Rates::default();
    let mut m: HashMap<String, Rates> = HashMap::new();
    for ((proto, port), r) in rates {
        total += r;
        let name = if port >= 32768 && r.syns == 0.0 { format!("{proto} replies") } else { format!("{proto}/{port}") };
        *m.entry(name).or_default() += r;
    }
    let mut v: Vec<Port> = m.into_iter().map(|(name, rates)| Port { name, rates, share: rates.share(&total) }).collect();
    v.sort_by(|a, b| b.share.total_cmp(&a.share).then(a.name.cmp(&b.name)));
    v.truncate(100);
    v
}

fn bar(part: f64, width: usize) -> String {
    let n = (part.clamp(0.0, 1.0) * width as f64).round() as usize;
    format!("{}{}", "█".repeat(n), "░".repeat(width - n))
}

/// Someone always has the biggest share, so size alone is no alarm. Red is for a big share
/// that also opens connections at a pace normal clients don't.
fn heat(share: f64, r: &Rates) -> Color {
    if share > 0.2 && r.syns >= 200.0 {
        Color::Red
    } else if share > 0.5 {
        Color::Yellow
    } else {
        Color::Cyan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn r(bytes: f64, packets: f64, syns: f64) -> Rates {
        Rates { bytes, packets, syns }
    }

    #[test]
    fn cursor_stays_on_the_address_when_the_list_moves() {
        let (a, b) = (ip("198.51.100.1"), ip("203.0.113.1"));
        let mut l = Live { rates: vec![(a, r(100.0, 1.0, 0.0)), (b, r(10.0, 1.0, 0.0))], ..Default::default() };
        l.rank();
        assert!(l.pick.is_none(), "nothing is picked until the user picks");
        l.move_by(1);
        assert_eq!(l.pick, Some(Pick::Sender(Target::ip(a))));
        // b overtakes a
        l.rates[1].1.bytes = 9000.0;
        l.rank();
        assert_eq!(l.senders[0].target, Target::ip(b));
        assert_eq!(l.pick, Some(Pick::Sender(Target::ip(a))));
        // a goes silent and vanishes from the counters: still picked, shown as quiet
        l.rates.remove(0);
        l.rank();
        assert_eq!(l.pick, Some(Pick::Sender(Target::ip(a))));
        assert!(l.rows().contains(&l.pick.unwrap()));
    }

    #[test]
    fn small_packet_floods_rank_above_big_downloads() {
        let (flood, download) = (ip("198.51.100.1"), ip("203.0.113.1"));
        let mut l = Live { rates: vec![(flood, r(4e5, 7000.0, 7000.0)), (download, r(1e6, 800.0, 1.0))], ..Default::default() };
        l.rank();
        assert_eq!(l.senders[0].target, Target::ip(flood));
    }

    #[test]
    fn a_spread_out_flood_tops_the_list() {
        let mut rates: Vec<_> = (1..=150).map(|i| (ip(&format!("198.51.100.{i}")), r(1700.0, 42.0, 42.0))).collect();
        rates.push((ip("203.0.113.1"), r(14000.0, 80.0, 10.0)));
        rates.extend((1..=6).map(|i| (ip(&format!("172.18.0.{i}")), r(10.0, 1.0, 0.0))));
        let mut l = Live { rates, ..Default::default() };
        l.rank();
        assert_eq!((l.senders[0].target.to_string().as_str(), l.senders[0].count), ("198.51.100.0/24", 150));
        assert_eq!(l.senders.len(), 1 + 1 + 6, "the lone visitor and the containers stay separate");
        l.unfold = true;
        l.rank();
        assert_eq!(l.senders.len(), 157);
        // Caged senders leave the list.
        l.caged = vec![Caged { target: Target::network(ip("198.51.100.9")), left: cage::DEFAULT, dropped: Counter::default() }];
        l.rank();
        assert_eq!(l.senders.len(), 7);
    }

    #[test]
    fn picked_address_keeps_its_numbers_when_its_network_folds() {
        let mut l = Live { rates: vec![(ip("198.51.100.1"), r(5.0, 1.0, 0.0))], ..Default::default() };
        l.rank();
        l.move_by(1);
        l.rates.extend((2..9).map(|i| (ip(&format!("198.51.100.{i}")), r(5.0, 1.0, 0.0))));
        l.rank();
        let me = l.senders.iter().find(|s| s.target == Target::ip(ip("198.51.100.1"))).unwrap();
        assert_eq!((me.rates.bytes, me.count), (5.0, 1));
    }

    #[test]
    fn visitors_are_not_blamed_for_senders_that_did_not_fit() {
        let mut l = Live { rates: vec![(ip("203.0.113.1"), r(14e3, 90.0, 10.0))], ..Default::default() };
        l.now.let_in = r(480e3, 12_000.0, 12_000.0);
        l.rank();
        assert!(l.senders[0].share < 0.05);
    }

    #[test]
    fn restarted_counters_do_not_go_negative() {
        let seen = |p, b, s| HashMap::from([(1, (Counter { packets: p, bytes: b }, s))]);
        assert_eq!(rates_since(&seen(5, 500, 1), &seen(100, 400, 0), 1.0)[0].1, r(500.0, 5.0, 1.0));
        assert_eq!(rates_since(&seen(150, 900, 3), &seen(100, 400, 1), 2.0)[0].1, r(250.0, 25.0, 1.0));
    }
}

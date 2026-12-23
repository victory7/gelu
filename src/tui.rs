//! Terminal UI: live interfaces / inter-interface traffic / ports, rule & NAT editing, safe apply.

use crate::{model::*, nft, sys};
use anyhow::{Result, anyhow};
use clap::ValueEnum;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState, Tabs},
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use sys::{human_bytes, human_count};

/// In screen order. Each starts with its key; the tab's index is `key - 1`, and Live is last.
const TABS: [&str; 8] = ["0 Live", "1 Interfaces", "2 Traffic", "3 Ports", "4 Rules", "5 NAT", "6 Connections", "7 Existing"];
const LIVE: usize = 7;
const EXISTING: usize = 6;
const CONNS: usize = 5;
type ConvKey = (String, String, String, u16);
const CONFIRM_SECS: u64 = 30;
type Key2 = (String, String);

pub fn run(path: PathBuf, interval: Duration) -> Result<()> {
    let mut app = App::new(path)?;
    let mut term = ratatui::init();
    let res = app.run(&mut term, interval);
    ratatui::restore();
    app.live.stop();
    if let Some(p) = app.pending.take() {
        // Never leave an unconfirmed ruleset behind.
        crate::rollback(&p.backup, p.fwd.as_ref())?;
        eprintln!("unconfirmed ruleset rolled back");
    }
    res
}

struct Pending {
    deadline: Instant,
    backup: nft::Backup,
    fwd: Option<(String, String)>,
}

enum IfRow<'a> {
    /// group, shown, hidden veths
    Header(sys::Group, usize, usize),
    If(&'a sys::Iface),
}

#[derive(Clone, Copy)]
enum RuleRow {
    Header(Hook),
    /// `top` = index of the top-level ancestor in its chain.
    Rule { id: u32, depth: usize, pos: usize, hook: Hook, top: usize },
}

struct App {
    path: PathBuf,
    cfg: Config,
    dirty: bool,
    quit_armed: bool,
    tab: usize,
    states: [TableState; 8],
    live: crate::live::Live,
    /// Last time the counters behind tabs 2-6 were read
    stats_at: Option<Instant>,
    existing: crate::existing::Existing,
    show_veth: bool,
    root: bool,
    last: Instant,
    ifaces: Vec<sys::Iface>,
    docker: HashMap<String, String>,
    docker_at: Option<Instant>,
    prev_if: HashMap<String, [u64; 4]>,
    if_rate: HashMap<String, [f64; 4]>,
    gws: Vec<sys::Route>,
    flows: Vec<(String, String, nft::Counter)>,
    prev_flow: HashMap<Key2, nft::Counter>,
    flow_rate: HashMap<Key2, (f64, f64)>,
    ports: Vec<nft::PortRow>,
    prev_port: HashMap<(String, u16), (u64, u64)>,
    port_rate: HashMap<(String, u16), (f64, f64)>,
    hits: HashMap<String, nft::Counter>,
    convs: Vec<nft::Conv>,
    inet: Vec<sys::InetRow>,
    prev_inet: HashMap<String, (u64, u64)>,
    inet_rate: HashMap<String, (f64, f64)>,
    prev_conv: HashMap<ConvKey, (u64, u64)>,
    conv_rate: HashMap<ConvKey, (f64, f64)>,
    hosts_view: bool,
    filter: String,
    filter_edit: bool,
    nft_err: Option<String>,
    msg: String,
    pending: Option<Pending>,
    form: Option<Form>,
}

fn rate(now: u64, prev: u64, dt: f64) -> f64 {
    now.saturating_sub(prev) as f64 / dt
}

impl App {
    fn new(path: PathBuf) -> Result<Self> {
        let cfg = Config::load(&path)?;
        let root = sys::is_root();
        let existing = crate::existing::read();
        let mut app = App {
            path,
            cfg,
            dirty: false,
            quit_armed: false,
            tab: if root { LIVE } else { 0 },
            states: Default::default(),
            live: Default::default(),
            stats_at: None,
            show_veth: false,
            root,
            last: Instant::now(),
            ifaces: vec![],
            docker: HashMap::new(),
            docker_at: None,
            prev_if: HashMap::new(),
            if_rate: HashMap::new(),
            gws: vec![],
            flows: vec![],
            prev_flow: HashMap::new(),
            flow_rate: HashMap::new(),
            ports: vec![],
            prev_port: HashMap::new(),
            port_rate: HashMap::new(),
            hits: HashMap::new(),
            convs: vec![],
            inet: vec![],
            prev_inet: HashMap::new(),
            inet_rate: HashMap::new(),
            prev_conv: HashMap::new(),
            conv_rate: HashMap::new(),
            hosts_view: false,
            filter: String::new(),
            filter_edit: false,
            nft_err: None,
            msg: if let Some(why) = nft::unsupported() {
                format!("{why}: counters, rules and NAT unavailable - see tab 7 for ufw/iptables")
            } else if !root {
                "not root: traffic/ports/hit counters, apply and tab 7 need sudo".into()
            } else if !existing.notes.is_empty() {
                format!("{} note(s) about other firewalls on this machine - see tab 7", existing.notes.len())
            } else {
                String::new()
            },
            existing,
            pending: None,
            form: None,
        };
        app.refresh();
        for s in &mut app.states {
            s.select(Some(0));
        }
        Ok(app)
    }

    fn run(&mut self, term: &mut DefaultTerminal, interval: Duration) -> Result<()> {
        let mut next = Instant::now() + interval;
        loop {
            term.draw(|f| self.draw(f))?;
            let wait = next.saturating_duration_since(Instant::now());
            if event::poll(wait)? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press && self.on_key(k)? {
                        return Ok(());
                    }
                }
            }
            if Instant::now() >= next {
                self.refresh();
                next = Instant::now() + interval;
            }
            if self.pending.as_ref().is_some_and(|p| Instant::now() >= p.deadline) {
                self.do_rollback("not confirmed in time: rolled back");
            }
        }
    }

    fn refresh(&mut self) {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64().max(0.05);
        self.last = now;

        // `docker network ls` is slow-ish: refresh names every 30 s (or on `r`).
        if self.docker_at.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
            self.docker = sys::docker_networks();
            self.docker_at = Some(Instant::now());
        }
        if let Ok(ifs) = sys::interfaces(&self.docker) {
            for i in &ifs {
                let cur = [i.rx_bytes, i.tx_bytes, i.rx_packets, i.tx_packets];
                if let Some(p) = self.prev_if.get(&i.name) {
                    let r = std::array::from_fn(|k| rate(cur[k], p[k], dt));
                    self.if_rate.insert(i.name.clone(), r);
                }
                self.prev_if.insert(i.name.clone(), cur);
            }
            self.ifaces = ifs;
        }
        self.gws = sys::routes(true).unwrap_or_default();

        self.live.poll(self.tab == LIVE);
        // The other counters can be huge during a flood: keep Live fast by not reading them.
        if self.tab == LIVE {
            return;
        }
        let dt = self.stats_at.map_or(dt, |t| now.duration_since(t).as_secs_f64().max(0.05));
        self.stats_at = Some(now);

        match nft::flows() {
            Ok(f) => {
                for (i, o, c) in &f {
                    let k = (i.clone(), o.clone());
                    if let Some(p) = self.prev_flow.get(&k) {
                        self.flow_rate.insert(k.clone(), (rate(c.packets, p.packets, dt), rate(c.bytes, p.bytes, dt)));
                    }
                    self.prev_flow.insert(k, *c);
                }
                self.flows = f;
                self.nft_err = None;
            }
            Err(e) => {
                self.nft_err = Some(format!("{e}").lines().next().unwrap_or_default().to_string());
            }
        }
        if let Ok(p) = nft::ports() {
            for r in &p {
                let k = (r.proto.clone(), r.port);
                let cur = (r.input.packets, r.output.packets);
                if let Some(prev) = self.prev_port.get(&k) {
                    self.port_rate.insert(k.clone(), (rate(cur.0, prev.0, dt), rate(cur.1, prev.1, dt)));
                }
                self.prev_port.insert(k, cur);
            }
            self.ports = p;
        }
        if let Ok(cv) = nft::conversations() {
            for c in &cv {
                let k = (c.client.clone(), c.server.clone(), c.proto.clone(), c.port);
                let cur = (c.up.bytes, c.down.bytes);
                if let Some(p) = self.prev_conv.get(&k) {
                    self.conv_rate.insert(k.clone(), (rate(cur.0, p.0, dt), rate(cur.1, p.1, dt)));
                }
                self.prev_conv.insert(k, cur);
            }
            self.convs = cv;
            let mut rows = sys::internet_rows(&self.convs, &self.ifaces);
            if !rows.is_empty() {
                let mut total = sys::InetRow { local: "all".into(), ..Default::default() };
                for r in &rows {
                    total.up += r.up;
                    total.down += r.down;
                    total.remotes += r.remotes;
                }
                rows.insert(0, total);
            }
            for r in &rows {
                let cur = (r.up.bytes, r.down.bytes);
                if let Some(p) = self.prev_inet.get(&r.local) {
                    self.inet_rate.insert(r.local.clone(), (rate(cur.0, p.0, dt), rate(cur.1, p.1, dt)));
                }
                self.prev_inet.insert(r.local.clone(), cur);
            }
            self.inet = rows;
        }
        self.hits = nft::rule_counters(crate::compile::TABLE).unwrap_or_default();
    }

    fn iface_rows(&self) -> Vec<IfRow<'_>> {
        let mut rows = Vec::new();
        for g in sys::Group::ALL {
            let all: Vec<&sys::Iface> = self.ifaces.iter().filter(|i| i.group == g).collect();
            if all.is_empty() {
                continue;
            }
            let shown: Vec<&sys::Iface> = all.iter().copied().filter(|i| self.show_veth || i.kind != "veth").collect();
            rows.push(IfRow::Header(g, shown.len(), all.len() - shown.len()));
            rows.extend(shown.into_iter().map(IfRow::If));
        }
        rows
    }

    fn rule_rows(&self) -> Vec<RuleRow> {
        fn walk(rules: &[Rule], depth: usize, hook: Hook, top: Option<usize>, out: &mut Vec<RuleRow>) {
            for (i, r) in rules.iter().enumerate() {
                let top = top.unwrap_or(i);
                out.push(RuleRow::Rule { id: r.id, depth, pos: i + 1, hook, top });
                walk(&r.exceptions, depth + 1, hook, Some(top), out);
            }
        }
        let mut out = Vec::new();
        for h in Hook::ALL {
            out.push(RuleRow::Header(h));
            walk(&self.cfg.chain(h).rules, 0, h, None, &mut out);
        }
        out
    }

    fn row_count(&self) -> usize {
        match self.tab {
            0 => self.iface_rows().len(),
            1 => self.inet.len().max(1) + self.flows.len().max(1) + 2,
            2 => self.ports.len(),
            3 => self.rule_rows().len(),
            4 => self.cfg.nat.len(),
            EXISTING => crate::existing::report(&self.existing).len(),
            LIVE => 0,
            _ if self.hosts_view => self.host_rows().len(),
            _ => self.conv_rows().len(),
        }
    }

    fn label(&self, ip: &str) -> String {
        match sys::ip_label(ip, &self.ifaces) {
            Some(l) => format!("{ip} [{l}]"),
            None => ip.to_string(),
        }
    }

    fn conv_rows(&self) -> Vec<&nft::Conv> {
        let f = self.filter.to_lowercase();
        self.convs
            .iter()
            .filter(|c| {
                f.is_empty() || {
                    let svc = format!("{}/{}", c.proto, c.port);
                    [self.label(&c.client), self.label(&c.server), svc].iter().any(|x| x.to_lowercase().contains(&f))
                }
            })
            .collect()
    }

    fn host_rows(&self) -> Vec<nft::Host> {
        let convs: Vec<nft::Conv> = self.conv_rows().into_iter().cloned().collect();
        let f = self.filter.to_lowercase();
        nft::hosts(&convs).into_iter().filter(|h| f.is_empty() || self.label(&h.ip).to_lowercase().contains(&f)).collect()
    }

    fn sel(&self) -> usize {
        self.states[self.tab].selected().unwrap_or(0)
    }

    fn select(&mut self, i: isize) {
        let n = self.row_count() as isize;
        let i = if n == 0 { 0 } else { i.clamp(0, n - 1) };
        self.states[self.tab].select(Some(i as usize));
    }

    /// Id of the selected rule (Rules tab) or NAT entry (NAT tab).
    fn selected_id(&self) -> Option<u32> {
        match self.tab {
            3 => match self.rule_rows().get(self.sel()) {
                Some(RuleRow::Rule { id, .. }) => Some(*id),
                _ => None,
            },
            4 => self.cfg.nat.get(self.sel()).map(|n| n.id),
            _ => None,
        }
    }

    fn select_id(&mut self, id: u32) {
        let idx = match self.tab {
            3 => self.rule_rows().iter().position(|r| matches!(r, RuleRow::Rule { id: x, .. } if *x == id)),
            _ => self.cfg.nat_index(id),
        };
        if let Some(i) = idx {
            self.states[self.tab].select(Some(i));
        }
    }

    fn changed(&mut self, msg: impl Into<String>) {
        self.dirty = true;
        self.quit_armed = false;
        self.msg = msg.into();
    }

    fn save(&mut self) -> bool {
        if let Err(e) = crate::compile::filter_chains(&self.cfg) {
            self.msg = format!("invalid config: {e}");
            return false;
        }
        match self.cfg.save(&self.path) {
            Ok(()) => {
                self.dirty = false;
                self.msg = format!("saved {}", self.path.display());
                true
            }
            Err(e) => {
                self.msg = format!("save failed: {e:#}");
                false
            }
        }
    }

    fn apply(&mut self) {
        if self.pending.is_some() {
            self.msg = "confirm (y) or roll back (n) the previous apply first".into();
            return;
        }
        if !self.save() {
            return;
        }
        match crate::apply_now(&self.cfg) {
            Ok((backup, fwd)) => {
                self.pending = Some(Pending { deadline: Instant::now() + Duration::from_secs(CONFIRM_SECS), backup, fwd });
                self.msg = String::new();
                self.refresh();
            }
            Err(e) => self.msg = format!("apply failed: {}", format!("{e:#}").replace('\n', " ")),
        }
    }

    fn do_rollback(&mut self, why: &str) {
        if let Some(p) = self.pending.take() {
            self.msg = match crate::rollback(&p.backup, p.fwd.as_ref()) {
                Ok(()) => why.to_string(),
                Err(e) => format!("ROLLBACK FAILED: {e:#}"),
            };
            self.refresh();
        }
    }

    fn on_key(&mut self, k: KeyEvent) -> Result<bool> {
        let ctrl_c = k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL);
        if self.pending.is_some() && !ctrl_c {
            match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.pending = None;
                    self.msg = "ruleset kept".into();
                    return Ok(false);
                }
                KeyCode::Char('n') | KeyCode::Char('N') => {
                    self.do_rollback("rolled back");
                    return Ok(false);
                }
                _ => {}
            }
        }
        if ctrl_c {
            return Ok(true);
        }
        if self.form.is_some() {
            self.form_key(k);
            return Ok(false);
        }
        if self.filter_edit {
            match k.code {
                KeyCode::Enter => self.filter_edit = false,
                KeyCode::Esc => {
                    self.filter_edit = false;
                    self.filter.clear();
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            self.select(0);
            return Ok(false);
        }
        if self.tab == LIVE {
            if let Some(msg) = self.live.key(k.code) {
                self.msg = msg.unwrap_or_default();
                return Ok(false);
            }
        }
        let before = self.tab;
        match k.code {
            KeyCode::Char('n') if self.pending.is_none() => self.open_new(),
            KeyCode::Char('E') | KeyCode::Char('+') if self.tab == 3 && self.pending.is_none() => self.open_exception(),
            KeyCode::Enter if matches!(self.tab, 3 | 4) && self.pending.is_none() => self.open_edit(),
            KeyCode::Char('/') if self.tab == CONNS => {
                self.filter_edit = true;
                self.msg = "type to filter, Enter keep, Esc clear".into();
            }
            KeyCode::Char('h') if self.tab == CONNS => {
                self.hosts_view = !self.hosts_view;
                self.select(0);
            }
            KeyCode::Char('q') | KeyCode::Esc => {
                if self.dirty && !self.quit_armed {
                    self.quit_armed = true;
                    self.msg = "unsaved changes: q again quits without saving, s saves".into();
                    return Ok(false);
                }
                return Ok(true);
            }
            KeyCode::Tab | KeyCode::Right => self.tab = (self.tab + 1) % TABS.len(),
            KeyCode::BackTab | KeyCode::Left => self.tab = (self.tab + TABS.len() - 1) % TABS.len(),
            KeyCode::Char('0') => self.tab = LIVE,
            KeyCode::Char(c @ '1'..='7') => self.tab = c as usize - '1' as usize,
            KeyCode::Down | KeyCode::Char('j') => self.select(self.sel() as isize + 1),
            KeyCode::Up | KeyCode::Char('k') => self.select(self.sel() as isize - 1),
            KeyCode::PageDown => self.select(self.sel() as isize + 10),
            KeyCode::PageUp => self.select(self.sel() as isize - 10),
            KeyCode::Home | KeyCode::Char('g') => self.select(0),
            KeyCode::End | KeyCode::Char('G') => self.select(isize::MAX / 2),
            KeyCode::Char('v') => {
                self.show_veth = !self.show_veth;
                self.select(self.sel() as isize);
            }
            KeyCode::Char('r') => {
                self.existing = crate::existing::read();
                self.docker_at = None;
                self.refresh();
            }
            KeyCode::Char('s') => {
                self.save();
            }
            KeyCode::Char('a') => self.apply(),
            KeyCode::Char('K') | KeyCode::Char('J') if matches!(self.tab, 3 | 4) => {
                let d = if k.code == KeyCode::Char('K') { -1 } else { 1 };
                if let Some(id) = self.selected_id() {
                    if self.cfg.shift(id, d) {
                        self.select_id(id);
                        self.changed(format!("moved #{id}"));
                    }
                }
            }
            KeyCode::Char('t') if self.tab == 3 => match self.rule_rows().get(self.sel()).copied() {
                Some(RuleRow::Header(h)) => {
                    let c = self.cfg.chain_mut(h);
                    c.policy = if c.policy == Action::Accept { Action::Drop } else { Action::Accept };
                    let p = c.policy.as_str();
                    self.changed(format!("{} policy -> {p}", h.as_str()));
                }
                Some(RuleRow::Rule { id, .. }) => {
                    if let Some((v, i)) = self.cfg.locate(id) {
                        v[i].action = v[i].action.next();
                        let a = v[i].action.as_str();
                        self.changed(format!("#{id} -> {a}"));
                    }
                }
                None => {}
            },
            KeyCode::Char('e') if matches!(self.tab, 3 | 4) => {
                if let Some(id) = self.selected_id() {
                    let flag = if let Some((v, i)) = self.cfg.locate(id) {
                        v[i].enabled = !v[i].enabled;
                        v[i].enabled
                    } else if let Some(i) = self.cfg.nat_index(id) {
                        self.cfg.nat[i].enabled = !self.cfg.nat[i].enabled;
                        self.cfg.nat[i].enabled
                    } else {
                        return Ok(false);
                    };
                    self.changed(format!("#{id} {}", if flag { "enabled" } else { "disabled" }));
                }
            }
            KeyCode::Char('x') | KeyCode::Delete if matches!(self.tab, 3 | 4) => {
                if let Some(id) = self.selected_id() {
                    self.cfg.remove(id);
                    self.select(self.sel() as isize);
                    self.changed(format!("deleted #{id}"));
                }
            }
            _ => {}
        }
        if self.tab != before {
            self.refresh();
        }
        Ok(false)
    }

    // ---------- drawing ----------

    fn draw(&mut self, f: &mut Frame) {
        let [head, tabs, body, foot] =
            Layout::vertical([Constraint::Length(2), Constraint::Length(1), Constraint::Min(3), Constraint::Length(2)])
                .areas(f.area());

        let gw = if self.gws.is_empty() {
            "no default gateway".to_string()
        } else {
            self.gws
                .iter()
                .map(|r| format!("{} via {} ({})", r.gateway.as_deref().unwrap_or("-"), r.dev, r.family))
                .collect::<Vec<_>>()
                .join("   ")
        };
        let state = match (&self.nft_err, self.root) {
            (_, false) => Span::styled("not root (read-only view)", Style::new().fg(Color::Yellow)),
            _ if self.tab == LIVE => Span::raw(""),
            (Some(_), true) => Span::styled("stats table not loaded - press a to apply", Style::new().fg(Color::Yellow)),
            (None, true) => Span::styled("counters live", Style::new().fg(Color::Green)),
        };
        let header = vec![
            Line::from(vec![
                Span::styled(" gelu ", Style::new().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD)),
                Span::raw("  gateway: "),
                Span::styled(gw, Style::new().add_modifier(Modifier::BOLD)),
            ]),
            Line::from(vec![
                Span::raw(format!(" config: {}", self.path.display())),
                Span::styled(if self.dirty { " [modified]" } else { "" }, Style::new().fg(Color::Yellow)),
                Span::raw("   "),
                state,
            ]),
        ];
        f.render_widget(Paragraph::new(header), head);
        f.render_widget(
            Tabs::new(TABS).select((self.tab + 1) % TABS.len()).highlight_style(Style::new().fg(Color::Black).bg(Color::Cyan)),
            tabs,
        );

        if self.tab == LIVE {
            self.live.draw(f, body, |ip| sys::ip_label(ip, &self.ifaces));
        } else {
            self.draw_table(f, body);
        }

        let help = match self.tab {
            LIVE => "↑↓ pick  c cage 10 min (again: 1h, 1d, 7d)  C cage its whole network  x let out  u undo  v unfold  0-7 switch  q quit",
            0 => "v show/hide veth  j/k move  0-7/Tab switch  n new rule  r refresh  q quit",
            1 | 2 => "j/k move  0-7/Tab switch  r refresh  q quit",
            3 => "n new rule  E exception  Enter edit  J/K reorder  t action/policy  e enable  x delete  s save  a apply  q quit",
            4 => "n new  Enter edit  J/K reorder  e enable  x delete  s save  a apply  q quit",
            EXISTING => "read-only view of ufw / iptables / other nftables chains   j/k scroll  r re-read  q quit",
            _ => "h connections/hosts  / filter  n rule from selected row (block/allow)  j/k move  q quit",
        };
        let second = if self.filter_edit {
            Line::styled(format!(" filter: {}█", self.filter), Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        } else if let Some(p) = &self.pending {
            let left = p.deadline.saturating_duration_since(Instant::now()).as_secs();
            Line::styled(
                format!(" APPLIED - keep this ruleset? y = keep, n = roll back  (auto rollback in {left}s)"),
                Style::new().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD),
            )
        } else {
            Line::styled(format!(" {}", self.msg), Style::new().fg(Color::Yellow))
        };
        f.render_widget(Paragraph::new(vec![Line::styled(format!(" {help}"), Style::new().fg(Color::DarkGray)), second]), foot);
        if let Some(form) = &self.form {
            draw_form(f, form);
        }
    }

    fn draw_table(&mut self, f: &mut Frame, body: Rect) {
        let n = self.row_count();
        if self.sel() >= n && n > 0 {
            self.states[self.tab].select(Some(n - 1));
        }
        let table = match self.tab {
            0 => self.ifaces_table(),
            1 => self.traffic_table(),
            2 => self.ports_table(),
            3 => self.rules_table(),
            4 => self.nat_table(),
            EXISTING => self.existing_table(),
            _ if self.hosts_view => self.hosts_table(),
            _ => self.conns_table(),
        };
        f.render_stateful_widget(table, body, &mut self.states[self.tab]);
    }

    fn block(&self, title: String) -> Block<'static> {
        Block::default().borders(Borders::ALL).title(title)
    }

    fn table(&self, title: String, header: &[&str], widths: Vec<Constraint>, rows: Vec<Row<'static>>) -> Table<'static> {
        let h = Row::new(header.iter().map(|s| Cell::from(s.to_string())).collect::<Vec<_>>())
            .style(Style::new().add_modifier(Modifier::BOLD).fg(Color::Cyan));
        Table::new(rows, widths)
            .header(h)
            .block(self.block(title))
            .row_highlight_style(Style::new().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
    }

    fn ifaces_table(&self) -> Table<'static> {
        let group_color = |g: sys::Group| match g {
            sys::Group::Hardware => Color::Green,
            sys::Group::Software => Color::Magenta,
            sys::Group::Docker => Color::Blue,
        };
        let mut hidden = 0;
        let mut shown = 0;
        let rows = self
            .iface_rows()
            .into_iter()
            .map(|row| match row {
                IfRow::Header(g, n, h) => {
                    hidden += h;
                    let extra = if h > 0 { format!(", {h} veth hidden (v)") } else { String::new() };
                    Row::new(vec![Cell::from(format!("── {} ({n}{extra}) ", g.title()))])
                        .style(Style::new().fg(group_color(g)).add_modifier(Modifier::BOLD))
                }
                IfRow::If(i) => {
                    shown += 1;
                    let r = self.if_rate.get(&i.name);
                    let rt = |k: usize, bytes: bool| match r {
                        Some(r) if bytes => format!("{}/s", human_bytes(r[k])),
                        Some(r) => human_count(r[k]),
                        None => "-".into(),
                    };
                    let st = match i.state.as_str() {
                        "up" => Color::Green,
                        "down" => Color::Red,
                        _ => Color::Yellow,
                    };
                    let mut info = i.addrs.join(" ");
                    if let Some(n) = &i.note {
                        info = if info.is_empty() { format!("[{n}]") } else { format!("{info}  [{n}]") };
                    }
                    Row::new(vec![
                        Cell::from(format!("  {}", i.name)),
                        Cell::from(i.kind),
                        Cell::from(i.state.clone()).style(Style::new().fg(st)),
                        Cell::from(i.master.clone().unwrap_or_default()),
                        Cell::from(rt(0, true)),
                        Cell::from(rt(1, true)),
                        Cell::from(rt(2, false)),
                        Cell::from(rt(3, false)),
                        Cell::from(human_bytes(i.rx_bytes as f64)),
                        Cell::from(human_bytes(i.tx_bytes as f64)),
                        Cell::from((i.rx_dropped + i.tx_dropped + i.rx_errors + i.tx_errors).to_string()),
                        Cell::from(info),
                    ])
                }
            })
            .collect();
        let title = if hidden > 0 {
            format!(" Interfaces ({shown} shown, {hidden} veth hidden - v) ")
        } else {
            format!(" Interfaces ({shown}) ")
        };
        use Constraint::*;
        self.table(
            title,
            &["Name", "Kind", "State", "Master", "RX/s", "TX/s", "RX pps", "TX pps", "RX total", "TX total", "drop/err", "Addresses / info"],
            vec![Length(19), Length(9), Length(8), Length(16), Length(11), Length(11), Length(7), Length(7), Length(10), Length(10), Length(8), Min(20)],
            rows,
        )
    }

    fn traffic_table(&self) -> Table<'static> {
        let head = |cells: [&str; 8], color: Color| {
            Row::new(cells.iter().map(|c| Cell::from(c.to_string())).collect::<Vec<_>>())
                .style(Style::new().fg(color).add_modifier(Modifier::BOLD))
        };
        let bps = |v: Option<f64>| v.map(|v| format!("{}/s", human_bytes(v))).unwrap_or("-".into());
        let mut rows = Vec::new();

        let via = self
            .gws
            .first()
            .map(|g| format!(" via {} (gw {})", g.dev, g.gateway.as_deref().unwrap_or("-")))
            .unwrap_or_default();
        let inet_title = format!("── Internet{via}");
        rows.push(head([&inet_title, "", "", "UP/s", "DOWN/s", "UP total", "DOWN total", "remote IPs"], Color::Green));
        if self.inet.is_empty() {
            rows.push(Row::new(vec![Cell::from("   (no internet traffic counted yet)")]).style(Style::new().fg(Color::DarkGray)));
        }
        for r in &self.inet {
            let rt = self.inet_rate.get(&r.local);
            let style = if r.local == "all" { Style::new().add_modifier(Modifier::BOLD) } else { Style::new() };
            rows.push(
                Row::new(vec![
                    Cell::from(format!("   {}", r.local)),
                    Cell::from("⇄"),
                    Cell::from("Internet"),
                    Cell::from(bps(rt.map(|x| x.0))).style(Style::new().fg(Color::Yellow)),
                    Cell::from(bps(rt.map(|x| x.1))).style(Style::new().fg(Color::Cyan)),
                    Cell::from(human_bytes(r.up.bytes as f64)),
                    Cell::from(human_bytes(r.down.bytes as f64)),
                    Cell::from(r.remotes.to_string()),
                ])
                .style(style),
            );
        }

        rows.push(head(["── Between interfaces", "", "", "rate", "pps", "bytes", "packets", ""], Color::Cyan));
        if self.flows.is_empty() {
            rows.push(Row::new(vec![Cell::from("   (no traffic counted yet)")]).style(Style::new().fg(Color::DarkGray)));
        }
        for (i, o, c) in &self.flows {
            let r = self.flow_rate.get(&(i.clone(), o.clone()));
            let host = Style::new().fg(Color::Green);
            let cell = |n: &str| if n == nft::THIS_HOST { Cell::from(n.to_string()).style(host) } else { Cell::from(n.to_string()) };
            let from = Cell::from(format!("   {i}")).style(if i == nft::THIS_HOST { host } else { Style::new() });
            rows.push(Row::new(vec![
                from,
                Cell::from("→"),
                cell(o),
                Cell::from(bps(r.map(|r| r.1))),
                Cell::from(r.map(|r| human_count(r.0)).unwrap_or("-".into())),
                Cell::from(human_bytes(c.bytes as f64)),
                Cell::from(c.packets.to_string()),
                Cell::from(""),
            ]));
        }
        let title = match &self.nft_err {
            Some(e) => format!(" Traffic - unavailable: {e} "),
            None => " Traffic - Internet = addresses outside every local subnet; UP = towards the internet ".into(),
        };
        use Constraint::*;
        Table::new(rows, [Length(36), Length(2), Length(18), Length(12), Length(12), Length(12), Length(12), Length(10)])
            .block(self.block(title))
            .row_highlight_style(Style::new().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
    }

    fn ports_table(&self) -> Table<'static> {
        let rows: Vec<Row> = self
            .ports
            .iter()
            .map(|p| {
                let r = self.port_rate.get(&(p.proto.clone(), p.port));
                Row::new(vec![
                    Cell::from(p.proto.clone()),
                    Cell::from(p.port.to_string()),
                    Cell::from(p.input.packets.to_string()),
                    Cell::from(human_bytes(p.input.bytes as f64)),
                    Cell::from(r.map(|r| human_count(r.0)).unwrap_or("-".into())),
                    Cell::from(p.output.packets.to_string()),
                    Cell::from(human_bytes(p.output.bytes as f64)),
                    Cell::from(r.map(|r| human_count(r.1)).unwrap_or("-".into())),
                    Cell::from(p.forward.packets.to_string()),
                    Cell::from(human_bytes(p.forward.bytes as f64)),
                ])
            })
            .collect();
        let title = match &self.nft_err {
            Some(e) => format!(" Ports - unavailable: {e} "),
            None => format!(" Ports ({}) - by service port, replies included ", rows.len()),
        };
        use Constraint::*;
        self.table(
            title,
            &["Proto", "Port", "IN pkts", "IN bytes", "IN pps", "OUT pkts", "OUT bytes", "OUT pps", "FWD pkts", "FWD bytes"],
            vec![Length(5), Length(6), Length(12), Length(10), Length(8), Length(12), Length(10), Length(8), Length(12), Length(10)],
            rows,
        )
    }

    fn existing_table(&self) -> Table<'static> {
        let rows: Vec<Row> = crate::existing::report(&self.existing)
            .into_iter()
            .map(|(level, text, warn)| {
                let style = match (level, warn) {
                    (0, _) => Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                    (_, true) => Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                    (1, _) => Style::new().add_modifier(Modifier::BOLD),
                    _ => Style::new(),
                };
                let text = if level == 0 { format!("── {text}") } else { format!("{}{text}", "  ".repeat(level as usize)) };
                Row::new(vec![Cell::from(text)]).style(style)
            })
            .collect();
        Table::new(rows, [Constraint::Min(10)])
            .block(self.block(" Existing firewall rules (other tools - read at startup, r to re-read) ".into()))
            .row_highlight_style(Style::new().bg(Color::DarkGray))
    }

    fn conns_table(&self) -> Table<'static> {
        let rows: Vec<Row> = self
            .conv_rows()
            .into_iter()
            .map(|c| {
                let r = self.conv_rate.get(&(c.client.clone(), c.server.clone(), c.proto.clone(), c.port));
                let rt = |x: Option<f64>| x.map(|v| format!("{}/s", human_bytes(v))).unwrap_or("-".into());
                Row::new(vec![
                    Cell::from(self.label(&c.client)),
                    Cell::from(self.label(&c.server)),
                    Cell::from(format!("{}/{}", c.proto, c.port)),
                    Cell::from(c.up.packets.to_string()),
                    Cell::from(human_bytes(c.up.bytes as f64)),
                    Cell::from(rt(r.map(|r| r.0))),
                    Cell::from(c.down.packets.to_string()),
                    Cell::from(human_bytes(c.down.bytes as f64)),
                    Cell::from(rt(r.map(|r| r.1))),
                ])
            })
            .collect();
        let f = if self.filter.is_empty() { String::new() } else { format!(" filter \"{}\"", self.filter) };
        let title = match &self.nft_err {
            Some(e) => format!(" Connections - unavailable: {e} "),
            None => format!(" Connections ({}{f}) - client → server:port, UP = client→server, DOWN = server→client ", rows.len()),
        };
        use Constraint::*;
        self.table(
            title,
            &["Client", "Server", "Service", "UP pkts", "UP", "UP/s", "DOWN pkts", "DOWN", "DOWN/s"],
            vec![Min(28), Min(28), Length(10), Length(10), Length(10), Length(11), Length(10), Length(10), Length(11)],
            rows,
        )
    }

    fn hosts_table(&self) -> Table<'static> {
        let rows: Vec<Row> = self
            .host_rows()
            .into_iter()
            .map(|h| {
                let wher = sys::ip_label(&h.ip, &self.ifaces);
                let color = match &wher {
                    None => Color::Yellow,
                    Some(w) if w.starts_with("this host") => Color::Green,
                    Some(_) => Color::Blue,
                };
                Row::new(vec![
                    Cell::from(h.ip.clone()),
                    Cell::from(wher.unwrap_or_else(|| "remote (via gateway)".into())).style(Style::new().fg(color)),
                    Cell::from(h.sent.packets.to_string()),
                    Cell::from(human_bytes(h.sent.bytes as f64)),
                    Cell::from(h.recv.packets.to_string()),
                    Cell::from(human_bytes(h.recv.bytes as f64)),
                    Cell::from(h.peers.to_string()),
                ])
            })
            .collect();
        let f = if self.filter.is_empty() { String::new() } else { format!(" filter \"{}\"", self.filter) };
        let title = match &self.nft_err {
            Some(e) => format!(" Hosts - unavailable: {e} "),
            None => format!(" Hosts ({}{f}) - traffic per IP ", rows.len()),
        };
        use Constraint::*;
        self.table(
            title,
            &["IP", "Where", "SENT pkts", "SENT", "RECV pkts", "RECV", "Peers"],
            vec![Min(28), Min(26), Length(11), Length(10), Length(11), Length(10), Length(6)],
            rows,
        )
    }

    fn hit(&self, id: u32) -> (String, String) {
        match self.hits.get(&format!("gelu:{id}")) {
            Some(c) => (c.packets.to_string(), human_bytes(c.bytes as f64)),
            None => ("-".into(), "-".into()),
        }
    }

    fn rules_table(&self) -> Table<'static> {
        let act_color = |a: Action| match a {
            Action::Accept => Color::Green,
            Action::Drop => Color::Red,
            Action::Reject => Color::Magenta,
        };
        let rows = self
            .rule_rows()
            .into_iter()
            .map(|row| match row {
                RuleRow::Header(h) => {
                    let c = self.cfg.chain(h);
                    Row::new(vec![
                        Cell::from(format!("[{}]", h.as_str())),
                        Cell::from(format!("policy {}", c.policy.as_str())).style(Style::new().fg(act_color(c.policy))),
                        Cell::from(if self.cfg.stateful { "established/related accepted first" } else { "" }),
                    ])
                    .style(Style::new().add_modifier(Modifier::BOLD).fg(Color::Cyan))
                }
                RuleRow::Rule { id, depth, pos, .. } => {
                    let Some(r) = self.cfg.find(id) else { return Row::new(vec![Cell::from("?")]) };
                    let lead = if depth == 0 { format!("{pos:>3}. #{id}") } else { format!("{}└ #{id}", "  ".repeat(depth + 1)) };
                    let (p, b) = self.hit(id);
                    let mut flags = Vec::new();
                    if depth > 0 {
                        flags.push("exception".to_string());
                    }
                    if r.log {
                        flags.push("log".into());
                    }
                    if let Some(c) = &r.comment {
                        flags.push(format!("# {c}"));
                    }
                    let style = if r.enabled { Style::new() } else { Style::new().fg(Color::DarkGray).add_modifier(Modifier::CROSSED_OUT) };
                    Row::new(vec![
                        Cell::from(lead),
                        Cell::from(r.action.as_str()).style(Style::new().fg(act_color(r.action))),
                        Cell::from(r.m.summary()),
                        Cell::from(p),
                        Cell::from(b),
                        Cell::from(flags.join(" ")),
                    ])
                    .style(style)
                }
            })
            .collect();
        use Constraint::*;
        self.table(
            " Rules - first match wins; exceptions run before their rule and inherit unset fields ".into(),
            &["Rule", "Action", "Match", "hits", "bytes", ""],
            vec![Length(16), Length(14), Min(30), Length(10), Length(10), Length(28)],
            rows,
        )
    }

    fn nat_table(&self) -> Table<'static> {
        let rows = self
            .cfg
            .nat
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let (p, b) = self.hit(n.id);
                let style = if n.enabled { Style::new() } else { Style::new().fg(Color::DarkGray).add_modifier(Modifier::CROSSED_OUT) };
                Row::new(vec![
                    Cell::from(format!("{:>3}. #{}", i + 1, n.id)),
                    Cell::from(n.kind.as_str()),
                    Cell::from(n.m.summary()),
                    Cell::from(n.to.clone().map(|t| format!("→ {t}")).unwrap_or_default()),
                    Cell::from(p),
                    Cell::from(b),
                    Cell::from(n.comment.clone().unwrap_or_default()),
                ])
                .style(style)
            })
            .collect();
        let fwd = match self.cfg.forwarding {
            Some(true) => "on",
            Some(false) => "off",
            None => "unchanged",
        };
        use Constraint::*;
        self.table(
            format!(" NAT / masquerade (IP forwarding on apply: {fwd}) "),
            &["Rule", "Kind", "Match", "Target", "hits", "bytes", "comment"],
            vec![Length(10), Length(11), Min(30), Length(24), Length(10), Length(10), Length(20)],
            rows,
        )
    }
}

// ---------- add / edit form ----------

const CHAINS: &[&str] = &["input", "forward", "output"];
const ACTIONS: &[&str] = &["accept", "drop", "reject"];
const PROTOS: &[&str] = &["any", "tcp", "udp", "icmp", "icmpv6"];
const NATKINDS: &[&str] = &["masquerade", "snat", "dnat"];
const YESNO: &[&str] = &["no", "yes"];

struct Field {
    label: &'static str,
    choices: Option<&'static [&'static str]>,
    value: String,
    locked: bool,
    hint: &'static str,
    /// Interface field: Space/←/→ opens the interface picker; typing still allowed.
    picker: bool,
}

impl Field {
    fn text(label: &'static str, value: Option<String>, hint: &'static str) -> Self {
        Field { label, choices: None, value: value.unwrap_or_default(), locked: false, hint, picker: false }
    }
    fn iface(label: &'static str, value: Option<String>, hint: &'static str) -> Self {
        Field { picker: true, ..Field::text(label, value, hint) }
    }
    fn choice(label: &'static str, choices: &'static [&'static str], value: &str, hint: &'static str) -> Self {
        Field { label, choices: Some(choices), value: value.to_string(), locked: false, hint, picker: false }
    }
    fn locked(mut self, l: bool) -> Self {
        self.locked = l;
        self
    }
    fn cycle(&mut self, d: isize) {
        if let Some(c) = self.choices {
            let n = c.len() as isize;
            let i = c.iter().position(|x| *x == self.value).unwrap_or(0) as isize;
            self.value = c[((i + d) % n + n) as usize % c.len()].to_string();
        }
    }
}

enum Target {
    NewRule { hook: Hook, after: Option<usize> },
    NewException { parent: u32 },
    EditRule { id: u32 },
    NewNat { after: Option<usize> },
    EditNat { id: u32 },
}

struct PickItem {
    /// None = section header (not selectable)
    value: Option<String>,
    desc: String,
}

struct Picker {
    field: usize,
    items: Vec<PickItem>,
    filter: String,
    state: ListState,
}

impl Picker {
    /// Filtered items; a header is kept only if something under it matches.
    fn visible(&self) -> Vec<&PickItem> {
        let f = self.filter.to_lowercase();
        let hit = |it: &PickItem| {
            f.is_empty()
                || it.value.as_deref().is_some_and(|v| v.to_lowercase().contains(&f))
                || it.desc.to_lowercase().contains(&f)
        };
        let mut out: Vec<&PickItem> = Vec::new();
        let mut header: Option<&PickItem> = None;
        for it in &self.items {
            if it.value.is_none() {
                header = Some(it);
            } else if hit(it) {
                if let Some(h) = header.take() {
                    out.push(h);
                }
                out.push(it);
            }
        }
        out
    }
    fn selectable(&self) -> Vec<usize> {
        self.visible().iter().enumerate().filter(|(_, it)| it.value.is_some()).map(|(i, _)| i).collect()
    }
    fn chosen(&self) -> Option<String> {
        self.state.selected().and_then(|i| self.visible().get(i).and_then(|it| it.value.clone()))
    }
    /// Move by `d` selectable rows, skipping headers.
    fn move_by(&mut self, d: isize) {
        let sel = self.selectable();
        if sel.is_empty() {
            self.state.select(None);
            return;
        }
        let cur = self.state.selected().unwrap_or(0);
        let pos = sel.iter().position(|&i| i >= cur).unwrap_or(sel.len() - 1) as isize;
        let next = (pos + d).clamp(0, sel.len() as isize - 1) as usize;
        self.state.select(Some(sel[next]));
    }
    fn select_first(&mut self) {
        self.state.select(self.selectable().first().copied());
    }
}

struct Form {
    title: String,
    fields: Vec<Field>,
    cur: usize,
    target: Target,
    err: String,
    pick: Option<Picker>,
}

impl Form {
    fn new(title: String, fields: Vec<Field>, target: Target) -> Self {
        let cur = fields.iter().position(|f| !f.locked).unwrap_or(0);
        Form { title, fields, cur, target, err: String::new(), pick: None }
    }
    fn get(&self, label: &str) -> &str {
        self.fields.iter().find(|f| f.label == label).map(|f| f.value.trim()).unwrap_or("")
    }
    fn opt(&self, label: &str) -> Option<String> {
        let v = self.get(label);
        (!v.is_empty()).then(|| v.to_string())
    }
    fn step(&mut self, d: isize) {
        let n = self.fields.len() as isize;
        let mut i = self.cur as isize;
        for _ in 0..n {
            i = (i + d + n) % n;
            if !self.fields[i as usize].locked {
                break;
            }
        }
        self.cur = i as usize;
    }
    fn matcher(&self) -> Result<Match> {
        let proto = match self.get("Protocol") {
            "" | "any" => None,
            p => Some(Proto::from_str(p, true).map_err(|e| anyhow!(e))?),
        };
        Ok(Match {
            iif: self.opt("In iface"),
            oif: self.opt("Out iface"),
            src: self.opt("Source addr"),
            dst: self.opt("Dest addr"),
            proto,
            sport: self.opt("Source port"),
            dport: self.opt("Dest port"),
        })
    }
}

fn rule_fields(hook: Hook, r: Option<&Rule>, exception: bool, default_action: Action) -> Vec<Field> {
    let m = match r {
        Some(r) => r.m.clone(),
        None if exception => Match::default(),
        None => Match { proto: Some(Proto::Tcp), ..Default::default() },
    };
    let inherit = if exception { "empty/any = inherit from parent" } else { "" };
    let hint = |h: &'static str| if exception { inherit } else { h };
    vec![
        Field::choice("Chain", CHAINS, hook.as_str(), "input = to this host, forward = routed, output = from this host")
            .locked(exception || r.is_some()),
        Field::choice("Action", ACTIONS, r.map_or(default_action, |r| r.action).as_str(), ""),
        Field::choice("Protocol", PROTOS, m.proto.map_or("any", |p| p.as_str()), hint("any + port = tcp and udp")),
        Field::text("Dest port", m.dport, hint("22 | 80,443 | 8000-9000 | !22")),
        Field::text("Source port", m.sport, hint("usually empty")),
        Field::text("Source addr", m.src, hint("IP, CIDR or list; ! negates")),
        Field::text("Dest addr", m.dst, hint("IP, CIDR or list; ! negates")),
        Field::iface("In iface", m.iif, hint("Space: choose from list, or type (br-*, a,b, !x); not for output")),
        Field::iface("Out iface", m.oif, hint("Space: choose from list, or type; not for input")),
        Field::choice("Log", YESNO, if r.is_some_and(|r| r.log) { "yes" } else { "no" }, "log matches to the kernel log"),
        Field::text("Comment", r.and_then(|r| r.comment.clone()), ""),
    ]
}

fn nat_fields(n: Option<&Nat>) -> Vec<Field> {
    let m = n.map(|n| n.m.clone()).unwrap_or_default();
    vec![
        Field::choice("Kind", NATKINDS, n.map_or("masquerade", |n| n.kind.as_str()), "masquerade/snat: set Out iface; dnat: In iface + port"),
        Field::iface("Out iface", m.oif, "masquerade/snat: uplink. Space: choose from list"),
        Field::iface("In iface", m.iif, "dnat: where traffic arrives. Space: choose from list"),
        Field::choice("Protocol", PROTOS, m.proto.map_or(if n.is_none() { "tcp" } else { "any" }, |p| p.as_str()), "dnat needs tcp/udp"),
        Field::text("Dest port", m.dport, "dnat: public port, e.g. 8080"),
        Field::text("Source addr", m.src, "e.g. 10.10.0.0/24"),
        Field::text("Dest addr", m.dst, ""),
        Field::text("To", n.and_then(|n| n.to.clone()), "snat: 203.0.113.7   dnat: 10.0.0.5:80   masquerade: empty"),
        Field::text("Comment", n.and_then(|n| n.comment.clone()), ""),
    ]
}

impl App {
    /// New rule prefilled from the selected connection or host (Connections tab).
    fn open_from_traffic(&mut self) {
        let here = |ip: &str, ifs: &[sys::Iface]| sys::ip_label(ip, ifs).is_some_and(|l| l.starts_with("this host"));
        let (hook, src, dst, proto, port) = if self.hosts_view {
            let Some(h) = self.host_rows().get(self.sel()).cloned() else { return };
            let hook = if here(&h.ip, &self.ifaces) { Hook::Output } else { Hook::Input };
            (hook, Some(h.ip), None, None, None)
        } else {
            let Some(c) = self.conv_rows().get(self.sel()).map(|c| (*c).clone()) else { return };
            let hook = if here(&c.server, &self.ifaces) {
                Hook::Input
            } else if here(&c.client, &self.ifaces) {
                Hook::Output
            } else {
                Hook::Forward
            };
            (hook, Some(c.client), Some(c.server), Some(c.proto), Some(c.port.to_string()))
        };
        let mut fields = rule_fields(hook, None, false, Action::Drop);
        fields[0].locked = false;
        for f in &mut fields {
            match f.label {
                "Protocol" => f.value = proto.clone().unwrap_or("any".into()),
                "Dest port" => f.value = port.clone().unwrap_or_default(),
                "Source addr" => f.value = src.clone().unwrap_or_default(),
                "Dest addr" => f.value = dst.clone().unwrap_or_default(),
                _ => {}
            }
        }
        self.tab = 3;
        self.form = Some(Form::new(" New rule from traffic (edit fields, Enter to add) ".into(), fields, Target::NewRule { hook, after: None }));
    }

    fn open_new(&mut self) {
        if self.tab == CONNS {
            return self.open_from_traffic();
        }
        if self.tab == 4 {
            let after = (!self.cfg.nat.is_empty()).then(|| self.sel());
            self.form = Some(Form::new(" New NAT rule ".into(), nat_fields(None), Target::NewNat { after }));
            return;
        }
        let (hook, after) = match (self.tab, self.rule_rows().get(self.sel()).copied()) {
            (3, Some(RuleRow::Header(h))) => (h, None),
            (3, Some(RuleRow::Rule { hook, top, .. })) => (hook, Some(top)),
            _ => (Hook::Input, None),
        };
        self.tab = 3;
        let mut fields = rule_fields(hook, None, false, Action::Accept);
        fields[0].locked = false;
        self.form = Some(Form::new(" New rule ".into(), fields, Target::NewRule { hook, after }));
    }

    fn open_exception(&mut self) {
        let Some(RuleRow::Rule { id, hook, .. }) = self.rule_rows().get(self.sel()).copied() else {
            self.msg = "select a rule to add an exception to".into();
            return;
        };
        let Some(parent) = self.cfg.find(id) else { return };
        let opposite = if parent.action == Action::Accept { Action::Drop } else { Action::Accept };
        let title = format!(" Exception to #{id} ({} {}) ", parent.action.as_str(), parent.m.summary());
        self.form = Some(Form::new(title, rule_fields(hook, None, true, opposite), Target::NewException { parent: id }));
    }

    fn open_edit(&mut self) {
        if self.tab == 4 {
            if let Some(n) = self.cfg.nat.get(self.sel()) {
                let t = format!(" Edit NAT #{} ", n.id);
                self.form = Some(Form::new(t, nat_fields(Some(n)), Target::EditNat { id: n.id }));
            }
            return;
        }
        if let Some(RuleRow::Rule { id, hook, depth, .. }) = self.rule_rows().get(self.sel()).copied() {
            if let Some(r) = self.cfg.find(id) {
                let t = format!(" Edit {} #{id} ", if depth > 0 { "exception" } else { "rule" });
                let fields = rule_fields(hook, Some(r), depth > 0, r.action);
                self.form = Some(Form::new(t, fields, Target::EditRule { id }));
            }
        }
    }

    fn iface_items(&self) -> Vec<PickItem> {
        let item = |v: &str, d: String| PickItem { value: Some(v.to_string()), desc: d };
        let mut v = vec![item("", "(any interface)".into())];
        for g in sys::Group::ALL {
            let members: Vec<&sys::Iface> = self.ifaces.iter().filter(|i| i.group == g).collect();
            if members.is_empty() {
                continue;
            }
            v.push(PickItem { value: None, desc: format!("{} ({})", g.title(), members.len()) });
            if g == sys::Group::Docker {
                if members.iter().any(|i| i.name.starts_with("br-")) {
                    v.push(item("br-*", "wildcard   every Docker user network bridge".into()));
                }
                if members.iter().any(|i| i.kind == "veth") {
                    v.push(item("veth*", "wildcard   every container veth".into()));
                }
            }
            for i in members {
                let mut d = format!("{:<10} {:<8} {}", i.kind, i.state, i.addrs.join(" "));
                if let Some(n) = &i.note {
                    d.push_str(&format!("  [{n}]"));
                }
                v.push(item(&i.name, d));
            }
        }
        v
    }

    fn picker_key(&mut self, k: KeyEvent) {
        let Some(form) = self.form.as_mut() else { return };
        let Some(p) = form.pick.as_mut() else { return };
        match k.code {
            KeyCode::Esc => form.pick = None,
            KeyCode::Down => p.move_by(1),
            KeyCode::Up => p.move_by(-1),
            KeyCode::PageDown => p.move_by(10),
            KeyCode::PageUp => p.move_by(-10),
            KeyCode::Home => p.select_first(),
            KeyCode::End => p.move_by(isize::MAX / 2),
            KeyCode::Enter => {
                let chosen = p.chosen();
                let field = p.field;
                if let Some(v) = chosen {
                    form.fields[field].value = v;
                }
                form.pick = None;
            }
            KeyCode::Backspace => {
                p.filter.pop();
                p.select_first();
            }
            KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => {
                p.filter.push(c);
                p.select_first();
            }
            _ => {}
        }
    }

    fn form_key(&mut self, k: KeyEvent) {
        if self.form.as_ref().is_some_and(|f| f.pick.is_some()) {
            return self.picker_key(k);
        }
        let opens_picker = matches!(k.code, KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right)
            && self.form.as_ref().is_some_and(|f| f.fields[f.cur].picker);
        if opens_picker {
            let items = self.iface_items();
            let Some(form) = self.form.as_mut() else { return };
            let cur = form.fields[form.cur].value.trim().to_string();
            let sel = items.iter().position(|it| it.value.as_deref() == Some(cur.as_str())).unwrap_or(0);
            let mut state = ListState::default();
            state.select(Some(sel));
            form.pick = Some(Picker { field: form.cur, items, filter: String::new(), state });
            return;
        }
        let Some(form) = self.form.as_mut() else { return };
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let i = form.cur;
        let is_choice = form.fields[i].choices.is_some();
        match k.code {
            KeyCode::Esc => {
                self.form = None;
                self.msg = "cancelled".into();
            }
            KeyCode::Enter => self.submit_form(),
            KeyCode::Tab | KeyCode::Down => form.step(1),
            KeyCode::BackTab | KeyCode::Up => form.step(-1),
            KeyCode::Left if is_choice => form.fields[i].cycle(-1),
            KeyCode::Right | KeyCode::Char(' ') if is_choice => form.fields[i].cycle(1),
            KeyCode::Char('u') if ctrl => form.fields[i].value.clear(),
            KeyCode::Backspace if !is_choice => {
                form.fields[i].value.pop();
            }
            KeyCode::Char(c) if !is_choice && !ctrl => form.fields[i].value.push(c),
            _ => {}
        }
    }

    fn build(&self, form: &Form) -> Result<(Config, u32)> {
        let mut cfg = self.cfg.clone();
        let m = form.matcher()?;
        let comment = form.opt("Comment");
        let rule_parts = || -> Result<(Action, bool)> {
            Ok((Action::from_str(form.get("Action"), true).map_err(|e| anyhow!(e))?, form.get("Log") == "yes"))
        };
        let id = match &form.target {
            Target::NewRule { hook, after } => {
                let (action, log) = rule_parts()?;
                let chosen = Hook::from_str(form.get("Chain"), true).map_err(|e| anyhow!(e))?;
                let id = cfg.alloc_id();
                let rule = Rule { id, action, m, log, enabled: true, comment, exceptions: vec![] };
                let rules = &mut cfg.chain_mut(chosen).rules;
                let pos = match after {
                    Some(i) if chosen == *hook => (i + 1).min(rules.len()),
                    _ => rules.len(),
                };
                rules.insert(pos, rule);
                id
            }
            Target::NewException { parent } => {
                let (action, log) = rule_parts()?;
                let id = cfg.alloc_id();
                let (v, i) = cfg.locate(*parent).ok_or_else(|| anyhow!("rule #{parent} is gone"))?;
                v[i].exceptions.push(Rule { id, action, m, log, enabled: true, comment, exceptions: vec![] });
                id
            }
            Target::EditRule { id } => {
                let (action, log) = rule_parts()?;
                let (v, i) = cfg.locate(*id).ok_or_else(|| anyhow!("rule #{id} is gone"))?;
                let r = &mut v[i];
                (r.action, r.m, r.log, r.comment) = (action, m, log, comment);
                *id
            }
            Target::NewNat { after } => {
                let kind = NatKind::from_str(form.get("Kind"), true).map_err(|e| anyhow!(e))?;
                let id = cfg.alloc_id();
                let nat = Nat { id, kind, m, to: form.opt("To"), enabled: true, comment };
                let pos = after.map_or(cfg.nat.len(), |i| (i + 1).min(cfg.nat.len()));
                cfg.nat.insert(pos, nat);
                id
            }
            Target::EditNat { id } => {
                let kind = NatKind::from_str(form.get("Kind"), true).map_err(|e| anyhow!(e))?;
                let i = cfg.nat_index(*id).ok_or_else(|| anyhow!("NAT #{id} is gone"))?;
                let n = &mut cfg.nat[i];
                (n.kind, n.m, n.to, n.comment) = (kind, m, form.opt("To"), comment);
                *id
            }
        };
        // Same validation the CLI uses; the form stays open on error.
        crate::compile::filter_chains(&cfg)?;
        Ok((cfg, id))
    }

    fn submit_form(&mut self) {
        let Some(mut form) = self.form.take() else { return };
        match self.build(&form) {
            Ok((cfg, id)) => {
                let editing = matches!(form.target, Target::EditRule { .. } | Target::EditNat { .. });
                self.cfg = cfg;
                self.select_id(id);
                self.changed(format!("{} #{id} - press a to apply (s only saves)", if editing { "updated" } else { "added" }));
            }
            Err(e) => {
                form.err = format!("{e:#}");
                self.form = Some(form);
            }
        }
    }
}

fn draw_form(f: &mut Frame, form: &Form) {
    let area = f.area();
    let w = 92.min(area.width);
    let h = (form.fields.len() as u16 + 6).min(area.height);
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
    let mut lines: Vec<Line> = form
        .fields
        .iter()
        .enumerate()
        .map(|(i, fl)| {
            let cur = i == form.cur;
            let val = match (fl.choices.is_some(), cur) {
                (true, _) => format!("◀ {} ▶", fl.value),
                (false, true) if fl.picker => format!("{}█ ▾", fl.value),
                (false, false) if fl.picker && fl.value.is_empty() => "(any) ▾".into(),
                (false, true) => format!("{}█", fl.value),
                (false, false) if fl.value.is_empty() => "·".into(),
                _ => fl.value.clone(),
            };
            let style = if fl.locked {
                Style::new().fg(Color::DarkGray)
            } else if cur {
                Style::new().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            Line::from(vec![
                Span::styled(format!(" {:<12} ", fl.label), Style::new().fg(Color::Cyan)),
                Span::styled(format!(" {val} "), style),
                Span::styled(if cur && !fl.hint.is_empty() { format!("  {}", fl.hint) } else { String::new() }, Style::new().fg(Color::DarkGray)),
            ])
        })
        .collect();
    lines.push(Line::raw(""));
    lines.push(Line::styled(format!(" {}", form.err.replace('\n', " ")), Style::new().fg(Color::Red).add_modifier(Modifier::BOLD)));
    lines.push(Line::styled(" Tab/↑↓ field   ←→/Space change choice   Ctrl-U clear   Enter save   Esc cancel", Style::new().fg(Color::DarkGray)));
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(lines).block(Block::bordered().title(form.title.clone()).border_style(Style::new().fg(Color::Cyan))), r);
    if let Some(p) = &form.pick {
        draw_picker(f, form, p);
    }
}

fn draw_picker(f: &mut Frame, form: &Form, p: &Picker) {
    let area = f.area();
    let vis = p.visible();
    let w = 96.min(area.width);
    let h = (vis.len() as u16 + 3).clamp(6, area.height.saturating_sub(2).max(6)).min(area.height);
    let r = Rect { x: area.x + (area.width - w) / 2, y: area.y + (area.height - h) / 2, width: w, height: h };
    let items: Vec<ListItem> = vis
        .iter()
        .map(|it| match &it.value {
            None => ListItem::new(Line::styled(
                format!("── {} ", it.desc),
                Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            )),
            Some(v) => {
                let name = if v.is_empty() { "(any)".to_string() } else { v.clone() };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("   {name:<18} "), Style::new().add_modifier(Modifier::BOLD)),
                    Span::styled(it.desc.clone(), Style::new().fg(Color::Gray)),
                ]))
            }
        })
        .collect();
    let filter = if p.filter.is_empty() { "type to filter".to_string() } else { format!("filter: {}█", p.filter) };
    let title = format!(" {} - {filter} - ↑↓ select, Enter choose, Esc back ", form.fields[p.field].label);
    let list = List::new(items)
        .block(Block::bordered().title(title).border_style(Style::new().fg(Color::Yellow)))
        .highlight_style(Style::new().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD))
        .highlight_symbol("▶");
    let mut state = p.state.clone();
    f.render_widget(Clear, r);
    f.render_stateful_widget(list, r, &mut state);
}

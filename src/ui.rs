//! Rendering. Every screen is three panes that read left to right from the whole to the part,
//! all following one cursor:
//!
//! - Flows: flows › the selected flow's trail › the selected stage's entry.
//! - Map: the topology (processes › devices › next hops › remotes) › the selected node › its flows.
//! - Tables: the kernel's tables › one table's entries › the selected entry's fields.
//! - Packets: capture scopes (all, no socket, each flow) › the scope's packets › one packet's
//!   layers and bytes.
//! - Hosts and Probes: see `screens`.
//!
//! From 150 columns all three panes show; from 100, the focused pane and its neighbour; below
//! that, one pane at a time, with h/i (or Enter/Esc) one key away. `--layout` overrides.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::Local;
use palette::tui as p;
use ratatui::{
    buffer::Buffer,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph, Sparkline, Widget, Wrap},
    Frame,
};
use unicode_width::UnicodeWidthStr;

use crate::{
    app::{App, Dir, InputKind, Profile, Scope, Screen},
    capture::{self, Packet},
    collect::{Flow, FlowId, World},
    model::{ifname, Names, RouteKind},
    procfs::{Caps, Proc},
    sockets::Sock,
    trail::{Mark, Stage, Subject},
};

const THREE: u16 = 150;
const TWO: u16 = 100;

pub(crate) fn base() -> Style {
    Style::new().fg(p::fg()).bg(p::bg())
}

pub(crate) fn block(title: impl Into<String>, focused: bool) -> Block<'static> {
    Block::bordered()
        .border_style(Style::new().fg(if focused { p::accent() } else { p::muted() }))
        .title(Span::styled(format!(" {} ", title.into()), Style::new().fg(p::fg_bright()).add_modifier(Modifier::BOLD)))
        .style(base())
}

pub fn mark_glyph(m: Mark) -> (&'static str, Color) {
    match m {
        Mark::Match => ("●", p::ok()),
        Mark::Skip => ("·", p::muted()),
        Mark::Info => ("○", p::info()),
        Mark::Stop => ("■", p::error()),
        Mark::Mismatch => ("≠", p::warn()),
        Mark::Missing => ("?", p::warn()),
    }
}

pub(crate) fn trunc(s: &str, w: usize) -> String {
    if s.width() <= w {
        return s.to_string();
    }
    let mut out = String::new();
    for c in s.chars() {
        if out.width() + 1 >= w {
            break;
        }
        out.push(c);
    }
    out + "…"
}

pub(crate) fn pad(s: &str, w: usize) -> String {
    let t = trunc(s, w);
    let n = w.saturating_sub(t.width());
    t + &" ".repeat(n)
}

pub fn human_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", U[i]) }
}

/// How many panes fit, and which ones show.
pub(crate) fn panes(area: Rect, focus: usize, profile: Profile, pct: [u16; 3]) -> [Option<Rect>; 3] {
    let n = match profile {
        Profile::Small => 1,
        Profile::Large => 3,
        Profile::Auto if area.width >= THREE => 3,
        Profile::Auto if area.width >= TWO => 2,
        Profile::Auto => 1,
    };
    let mut out = [None; 3];
    match n {
        3 => {
            let r = Layout::horizontal(pct.map(Constraint::Percentage)).split(area);
            for i in 0..3 {
                out[i] = Some(r[i]);
            }
        }
        2 => {
            let first = focus.min(1);
            let r = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(area);
            out[first] = Some(r[0]);
            out[first + 1] = Some(r[1]);
        }
        _ => out[focus.min(2)] = Some(area),
    }
    out
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    Block::new().style(base()).render(area, f.buffer_mut());
    if app.telemetry {
        app.flow_view.render(f, area);
        return;
    }
    let [header, body, footer] = Layout::vertical([Constraint::Length(1), Constraint::Min(0), Constraint::Length(1)]).areas(area);
    draw_header(f, header, app);
    if app.world.is_none() {
        Paragraph::new("reading the kernel tables…").style(base().fg(p::muted())).render(body, f.buffer_mut());
    } else {
        match app.screen {
            Screen::Flows => draw_flows(f, body, app),
            Screen::Map => draw_map(f, body, app),
            Screen::Tables => draw_tables(f, body, app),
            Screen::Packets => draw_packets(f, body, app),
            Screen::Hosts => crate::screens::draw_hosts(f, body, app),
            Screen::Probes => crate::screens::draw_probes(f, body, app),
            Screen::Kernel => crate::screens::draw_kernel(f, body, app),
        }
    }
    draw_footer(f, footer, app);
}

/// One line: the screen tabs, the clock, where the cursor is, and short capture, capability
/// and probe states. Segments drop from the right of the priority order when the line is too
/// narrow; the details live in Tables › netpath (this process).
fn draw_header(f: &mut Frame, area: Rect, app: &App) {
    let width = area.width as usize;
    let sep = || Span::styled(" │ ", Style::new().fg(p::muted()));
    let crumb = match app.screen {
        Screen::Flows => {
            let names = app.world.as_ref().map(|w| w.snap.names()).unwrap_or_default();
            let sel = app.selected_flow().map(|fl| short_flow(fl, &names)).unwrap_or_default();
            format!("Flows › {sel}")
        }
        Screen::Map => "Map".into(),
        Screen::Tables => {
            let k = app.table_kinds();
            format!("Tables › {}", k.get(app.kind_cur.pos).map(|x| x.1.clone()).unwrap_or_default())
        }
        Screen::Packets => "Packets".into(),
        Screen::Hosts => format!("Hosts › {}", app.host_scopes().get(app.hscope_cur.pos).map(|s| s.1.clone()).unwrap_or_default()),
        Screen::Probes => format!("Probes › {}", app.sel_run.and_then(|id| app.active.with(id, |r| r.label())).unwrap_or_default()),
        Screen::Kernel => format!("Kernel › {}", app.sel_ktrace.and_then(|id| app.kernel.with_all(|ts| ts.iter().find(|t| t.id == id).map(|t| t.label.clone()))).unwrap_or_default()),
    };
    const TABS: [(&str, Screen, &str); 7] = [
        ("1", Screen::Flows, "Flows"),
        ("2", Screen::Map, "Map"),
        ("3", Screen::Tables, "Tables"),
        ("4", Screen::Packets, "Packets"),
        ("5", Screen::Hosts, "Hosts"),
        ("6", Screen::Probes, "Probes"),
        ("7", Screen::Kernel, "Kernel"),
    ];
    // Full tabs, or numbers with only the current screen named.
    let tabs = |full: bool| -> Vec<Span<'static>> {
        TABS.iter()
            .map(|(k, s, n)| {
                let on = app.screen == *s;
                let st = if on { Style::new().fg(p::bg()).bg(p::accent()) } else { Style::new().fg(p::subtle()) };
                Span::styled(if full || on { format!(" {k} {n} ") } else { format!(" {k} ") }, st)
            })
            .collect()
    };
    // Optional segments, most wanted first.
    let mut optional: Vec<Vec<Span<'static>>> = vec![];
    if let Ok(g) = app.capture.ring.lock() {
        let (text, c) = if g.running {
            (format!("capture on {} held", g.packets.len()), p::ok())
        } else if g.error.is_some() {
            ("capture failed".to_string(), p::warn())
        } else {
            (format!("capture off {} held", g.packets.len()), p::subtle())
        };
        optional.push(vec![Span::styled(text, Style::new().fg(c))]);
    }
    let running = app.active.running();
    if running > 0 {
        optional.push(vec![Span::styled(format!("sending {running}"), Style::new().fg(p::info()))]);
    }
    let tracing_n = app.kernel.running();
    if tracing_n > 0 {
        optional.push(vec![Span::styled(format!("tracing {tracing_n}"), Style::new().fg(p::info()))]);
    }
    if let Some(w) = &app.world {
        let missing = w.caps.missing();
        // Which ones: Tables › netpath (this process).
        let (text, c) = (format!("caps {}/5", 5 - missing.len()), if missing.is_empty() { p::subtle() } else { p::warn() });
        optional.push(vec![Span::styled(text, Style::new().fg(c))]);
    }
    let brand = Span::styled(" ◈ netpath", Style::new().fg(p::accent()).add_modifier(Modifier::BOLD));
    let clock = Span::raw(format!("{} ", Local::now().format("%H:%M:%S")));
    let w_of = |v: &[Span]| v.iter().map(|s| s.content.width()).sum::<usize>();
    let mut tab_spans = tabs(true);
    let fixed = |tabs: &[Span]| brand.content.width() + 3 + w_of(tabs) + 3 + clock.content.width();
    if fixed(&tab_spans) + 20 > width {
        tab_spans = tabs(false);
    }
    // Keep optional segments while the crumb still gets 20 columns.
    let mut used = fixed(&tab_spans) + 3;
    let mut kept = vec![];
    for seg in optional {
        let need = w_of(&seg) + 3;
        if used + need + 20 <= width {
            used += need;
            kept.push(seg);
        }
    }
    let room = width.saturating_sub(used);
    let mut spans = vec![brand, sep(), Span::raw(pad(&crumb, room))];
    for seg in kept {
        spans.push(sep());
        spans.extend(seg);
    }
    spans.push(sep());
    spans.extend(tab_spans);
    spans.push(sep());
    spans.push(clock);
    Paragraph::new(Line::from(spans)).style(base().bg(p::surface())).render(area, f.buffer_mut());
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App) {
    if let Some(inp) = &app.input {
        let label = match inp.kind {
            InputKind::Filter => " filter: ",
            InputKind::Query => " trace (ip route get words, e.g. 1.1.1.1 tcp dport 443 mark 0x80000): ",
            InputKind::Probe => " probe method (icmp | udp | udp PORT | tcp PORT, then optionally max TTL): ",
        };
        let line = Line::from(vec![Span::styled(label, Style::new().fg(p::accent())), Span::raw(inp.buf.clone()), Span::styled("▏", Style::new().fg(p::highlight()))]);
        Paragraph::new(line).style(base().bg(p::surface())).render(area, f.buffer_mut());
        return;
    }
    let key = |k: &str| Span::styled(format!(" {k} "), Style::new().fg(p::bg()).bg(p::subtle()));
    let lbl = |t: &str| Span::raw(format!(" {t}  "));
    let mut spans = vec![key("hnei"), lbl("move"), key("⏎/Esc"), lbl("in/out")];
    match app.screen {
        Screen::Flows => {
            spans.extend([key("t"), lbl("trace dst"), key("/"), lbl(if app.filter.is_empty() { "filter" } else { "filter*" })]);
            spans.extend([key("d"), lbl(if app.dir == Dir::Out { "dir:out" } else { "dir:in" }), key("s"), lbl(if app.hide_skipped { "skipped:hidden" } else { "skipped:shown" })]);
            spans.extend([key("a"), lbl(if app.show_listeners { "listeners:on" } else { "listeners:off" }), key("o"), lbl("open entry")]);
            spans.extend([key("p"), lbl("probe"), key("P"), lbl("probe with…")]);
            let traced = app.selected.is_some_and(|id| app.kernel.running_for(id).is_some());
            spans.extend([key("b"), lbl(if traced { "kernel trace:on" } else { "kernel trace:off" })]);
            if matches!(app.selected, Some(FlowId::Query(_))) {
                spans.extend([key("x"), lbl("drop query")]);
            }
        }
        Screen::Map => spans.extend([key("Tab"), lbl("pane"), key("x"), lbl(if app.map_all_edges { "edges:all" } else { "edges:selected" })]),
        Screen::Tables => {}
        Screen::Hosts => spans.extend([key("s"), lbl("sweep arp+ndp"), key("m"), lbl("mdns"), key("p"), lbl("probe"), key("P"), lbl("probe with…")]),
        Screen::Probes => spans.extend([key("p"), lbl("run again")]),
        Screen::Kernel => spans.extend([key("b"), lbl("stop / trace again")]),
        Screen::Packets => {
            spans.extend([key("w"), lbl("write pcap"), key("C"), lbl("clear")]);
            if !app.pkt_follow {
                spans.extend([key("G"), lbl("follow newest")]);
            }
        }
    }
    let running = app.capture.running();
    spans.extend([key("c"), lbl(if running { "capture:on" } else { "capture:off" }), key("r"), lbl("re-read"), key("T"), lbl("telemetry"), key("q"), lbl("quit")]);
    let status = app.notice.clone().map(|n| (n, p::warn())).or_else(|| {
        app.status.get().map(|s| (format!("{} {} {}", s.at.format("%H:%M:%S"), s.level, s.text), if s.level == tracing::Level::ERROR { p::error() } else { p::warn() }))
    });
    if let Some((text, c)) = status {
        spans.push(Span::styled(format!(" {text}"), Style::new().fg(c)));
    }
    Paragraph::new(Line::from(spans)).style(base().bg(p::surface())).render(area, f.buffer_mut());
}

// ---- Flows ----------------------------------------------------------------------------------

pub fn short_flow(f: &Flow, names: &Names) -> String {
    if let Some(l) = &f.label {
        return format!("trace {l}");
    }
    let Some(s) = &f.sock else { return String::new() };
    let who = f.proc_.as_ref().map(|p| p.comm.clone()).unwrap_or_else(|| format!("uid {}", s.uid));
    let dev = f.out.as_ref().and_then(|t| t.outcome.oif).map(|o| format!(" via {}", ifname(names, o))).unwrap_or_default();
    format!("{who} {} {} → {}{dev}", s.proto.name(), s.local, s.remote.map(|r| r.to_string()).unwrap_or_else(|| "*".into()))
}

fn via(f: &Flow, names: &Names) -> (String, String) {
    let Some(t) = &f.out else { return ("".into(), "".into()) };
    let o = &t.outcome;
    let dev = o.oif.map(|i| ifname(names, i)).unwrap_or_else(|| "-".into());
    let hop = if o.errno.is_some() {
        format!("errno {}", o.errno.unwrap_or(0))
    } else if o.kind == Some(RouteKind::Local) {
        "local".into()
    } else {
        o.gateway.map(|g| g.to_string()).unwrap_or_else(|| "on-link".into())
    };
    (dev, hop)
}

fn draw_flows(f: &mut Frame, area: Rect, app: &mut App) {
    let [a, b, c] = panes(area, app.flows_focus, app.profile, [46, 30, 24]);
    let names = app.world.as_ref().map(|w| w.snap.names()).unwrap_or_default();
    if let Some(r) = a {
        draw_flow_list(f, r, app, &names);
    }
    let stages = app.stages();
    if let Some(r) = b {
        draw_stage_list(f, r, app, &stages);
    }
    if let Some(r) = c {
        let st = stages.get(app.stage_cur.pos.min(stages.len().saturating_sub(1)));
        draw_stage_detail(f, r, app, st);
    }
}

fn draw_flow_list(f: &mut Frame, r: Rect, app: &mut App, names: &Names) {
    let flows: Vec<Flow> = app.visible_flows().into_iter().cloned().collect();
    let focused = app.flows_focus == 0;
    let title = format!("flows {}{}", flows.len(), if app.filter.is_empty() { String::new() } else { format!("  /{}", app.filter) });
    let blk = block(title, focused);
    let inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    if inner.height < 2 {
        return;
    }
    let w = inner.width as usize;
    // Columns: kernel agreement, proto, state, process, local, remote, device, next hop.
    let fixed = [2usize, 3, 6, 16, 0, 0, 10, 0];
    let rest = w.saturating_sub(fixed.iter().sum::<usize>() + 7);
    let local_w = (rest * 30 / 100).max(8);
    let remote_w = (rest * 42 / 100).max(10);
    let hop_w = rest.saturating_sub(local_w + remote_w).max(6);
    let widths = [2, 3, 6, 16, local_w, remote_w, 10, hop_w];
    let row = |cells: [String; 8]| -> String { cells.iter().zip(widths).map(|(c, w)| pad(c, w)).collect::<Vec<_>>().join(" ") };
    let hdr = row(["".into(), "pr".into(), "state".into(), "process".into(), "local".into(), "remote".into(), "dev".into(), "next hop".into()]);
    f.buffer_mut().set_string(inner.x, inner.y, trunc(&hdr, w), Style::new().fg(p::subtle()).add_modifier(Modifier::BOLD));
    let body = Rect { y: inner.y + 1, height: inner.height - 1, ..inner };
    let off = app.flows_cur.scroll(flows.len(), body.height as usize);
    for (i, fl) in flows.iter().enumerate().skip(off).take(body.height as usize) {
        let y = body.y + (i - off) as u16;
        let (dev, hop) = via(fl, names);
        let agree = fl.out.as_ref().and_then(|t| t.agrees);
        let (g, gc) = match agree {
            Some(true) => ("●", p::ok()),
            Some(false) => ("≠", p::warn()),
            None => ("○", p::muted()),
        };
        let cells = match &fl.sock {
            Some(s) => [
                g.into(),
                s.proto.name().into(),
                s.state.into(),
                fl.proc_.as_ref().map(|p| p.comm.clone()).unwrap_or_else(|| format!("uid {}", s.uid)),
                s.local.to_string(),
                s.remote.map(|r| r.to_string()).unwrap_or_else(|| "*".into()),
                dev,
                hop,
            ],
            None => [g.into(), "?".into(), "query".into(), fl.label.clone().unwrap_or_default(), "".into(), fl.out.as_ref().map(|t| t.query.dst.to_string()).unwrap_or_default(), dev, hop],
        };
        let sel = i == app.flows_cur.pos;
        let mut st = Style::new().fg(if fl.sock.is_none() { p::highlight() } else { p::fg() });
        if sel {
            st = st.bg(p::selection());
            if focused {
                st = st.add_modifier(Modifier::BOLD);
            }
        }
        let line = row(cells);
        f.buffer_mut().set_string(body.x, y, pad(&line, w), st);
        f.buffer_mut().set_string(body.x, y, g, st.fg(gc));
    }
    if flows.is_empty() {
        f.buffer_mut().set_string(body.x, body.y, "no flows match", Style::new().fg(p::muted()));
    }
}

fn draw_stage_list(f: &mut Frame, r: Rect, app: &mut App, stages: &[Stage]) {
    let focused = app.flows_focus == 1;
    let dir = if app.dir == Dir::Out { "out" } else { "in" };
    let hidden = if app.hide_skipped { format!("  {} skipped hidden", app.skipped_count()) } else { String::new() };
    let blk = block(format!("trail ({dir}){hidden}"), focused);
    let inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    if stages.is_empty() {
        let msg = match (app.selected_flow(), app.dir) {
            (Some(fl), Dir::In) if fl.inb.is_none() => "no inbound trail: the flow has no peer, or its replies arrive on lo",
            (Some(_), _) => "no trail: a listener has no destination",
            _ => "select a flow",
        };
        Paragraph::new(msg).style(base().fg(p::muted())).wrap(Wrap { trim: true }).render(inner, f.buffer_mut());
        return;
    }
    let off = app.stage_cur.scroll(stages.len(), inner.height as usize);
    let w = inner.width as usize;
    for (i, st) in stages.iter().enumerate().skip(off).take(inner.height as usize) {
        let y = inner.y + (i - off) as u16;
        let (g, gc) = mark_glyph(st.mark);
        let sel = i == app.stage_cur.pos;
        let fg = if st.mark == Mark::Skip { p::muted() } else { p::fg() };
        let mut style = Style::new().fg(fg);
        if sel {
            style = style.bg(p::selection());
        }
        let text = format!("  {} {}", pad(&st.title, 17), st.result);
        f.buffer_mut().set_string(inner.x, y, pad(&text, w), style);
        f.buffer_mut().set_string(inner.x, y, g, style.fg(gc));
    }
}

pub(crate) fn kv_lines(fields: &[(String, String)]) -> Vec<Line<'static>> {
    let kw = fields.iter().map(|(k, _)| k.width()).max().unwrap_or(0).min(28);
    fields
        .iter()
        .map(|(k, v)| Line::from(vec![Span::styled(format!("{} ", pad(k, kw)), Style::new().fg(p::subtle())), Span::raw(v.clone())]))
        .collect()
}

fn draw_stage_detail(f: &mut Frame, r: Rect, app: &mut App, st: Option<&Stage>) {
    let focused = app.flows_focus == 2;
    let blk = block(st.map(|s| s.title.clone()).unwrap_or_else(|| "stage".into()), focused);
    let mut inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    let Some(st) = st else { return };
    // Time: the device's or socket's rate history above the facts.
    let series = match &st.subject {
        Subject::Link(i) => app.hist.links.get(i).map(|s| ("rx", "tx", s.clone())),
        Subject::Socket(c) => app.hist.flows.get(&FlowId::Sock(*c)).map(|s| ("acked", "recv", s.clone())),
        _ => None,
    };
    if let Some((la, lb, s)) = series
        && inner.height > 12 && !s.is_empty() {
            let [top, rest] = Layout::vertical([Constraint::Length(4), Constraint::Min(0)]).areas(inner);
            draw_rates(f.buffer_mut(), top, la, lb, &s);
            inner = rest;
        }
    let (g, gc) = mark_glyph(st.mark);
    let mut lines = vec![Line::from(vec![Span::styled(format!("{g} "), Style::new().fg(gc)), Span::styled(st.result.clone(), Style::new().fg(p::fg_bright()))]), Line::raw("")];
    for raw in &st.raw {
        let c = if raw.starts_with('→') {
            p::ok()
        } else if raw.starts_with('×') {
            p::muted()
        } else {
            p::info()
        };
        lines.push(Line::styled(raw.clone(), Style::new().fg(c)));
    }
    if !st.raw.is_empty() {
        lines.push(Line::raw(""));
    }
    lines.extend(kv_lines(&st.fields));
    if !st.refs.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![Span::styled("read: ", Style::new().fg(p::subtle())), Span::styled(st.refs.join(" · "), Style::new().fg(p::accent()))]));
    }
    let max = lines.len().saturating_sub(1);
    app.detail_cur.pos = app.detail_cur.pos.min(max);
    Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((app.detail_cur.pos as u16, 0)).style(base()).render(inner, f.buffer_mut());
}

/// Two stacked rate sparklines on a shared time axis, newest at the right.
fn draw_rates(buf: &mut Buffer, area: Rect, la: &str, lb: &str, s: &std::collections::VecDeque<(u64, u64)>) {
    let [ra, rb] = Layout::vertical([Constraint::Length(2), Constraint::Length(2)]).areas(area);
    let w = area.width.saturating_sub(22) as usize;
    let tail = |sel: fn(&(u64, u64)) -> u64| -> Vec<u64> { s.iter().rev().take(w).rev().map(sel).collect() };
    for (r, label, data, color) in [(ra, la, tail(|x| x.0), p::info()), (rb, lb, tail(|x| x.1), p::accent())] {
        let now = data.last().copied().unwrap_or(0);
        let peak = data.iter().copied().max().unwrap_or(0);
        let [l, sp] = Layout::horizontal([Constraint::Length(22), Constraint::Min(0)]).areas(r);
        buf.set_string(l.x, l.y, format!("{label:<5} {}/s", human_bytes(now)), Style::new().fg(color));
        buf.set_string(l.x, l.y + 1, format!("      max {}/s", human_bytes(peak)), Style::new().fg(p::subtle()));
        Sparkline::default().data(&data).style(Style::new().fg(color)).render(sp, buf);
    }
}

/// Where conntrack sits in the trail: the entry tracking the socket's connection, as
/// ctnetlink reports it, or why there is none.
pub fn conntrack_stage(fl: &Flow, w: &World, dir: Dir) -> Stage {
    let hook = match dir {
        Dir::Out => "NF_INET_LOCAL_OUT, then NF_INET_POST_ROUTING (SNAT)",
        Dir::In => "NF_INET_PRE_ROUTING (DNAT), before the route lookup",
    };
    let refs = vec!["conntrack(8)", "net/netfilter/nf_conntrack_core.c", "Documentation/networking/nf_conntrack-sysctl.rst"];
    let mut st = Stage { kind: "conntrack", title: "conntrack".into(), result: String::new(), mark: Mark::Info, raw: vec![], fields: vec![("hook".into(), hook.into())], refs, subject: Subject::None };
    let tuple = fl.sock.as_ref().and_then(crate::collect::sock_tuple);
    match (&w.conntrack, fl.ct) {
        (Err(why), _) => {
            st.mark = Mark::Missing;
            st.result = why.clone();
        }
        (Ok(t), Some(i)) if i < t.entries.len() => {
            let e = &t.entries[i];
            let mut r = e.tcp_state_name().map(|s| format!("{s} ")).unwrap_or_default();
            r += &e.status_names().iter().filter(|n| matches!(**n, "SRC_NAT" | "DST_NAT" | "ASSURED" | "OFFLOAD")).copied().collect::<Vec<_>>().join(" ");
            if e.orig.reversed() != e.reply {
                r += &format!("  reply {} ≠ original reversed", e.reply.line());
            }
            st.result = r.trim().to_string();
            st.raw = vec![format!("→ {}", e.line())];
            st.fields.extend(e.fields());
            st.subject = Subject::Conntrack(e.orig);
        }
        (Ok(t), _) => {
            st.mark = Mark::Missing;
            st.result = format!("no entry with this tuple in either direction ({} entries)", t.entries.len());
            if let Some(tu) = tuple {
                st.fields.push(("looked for".into(), tu.line()));
            }
        }
    }
    st
}

/// The socket as the first stage of a trail: the facts sock_diag and /proc give.
pub fn socket_stage(s: &Sock, proc_: Option<&Proc>, caps: &Caps, names: &Names) -> Stage {
    let who = proc_.map(|p| format!("{} (pid {})", p.comm, p.pid)).unwrap_or_else(|| "owner not readable".into());
    let remote = s.remote.map(|r| r.to_string()).unwrap_or_else(|| "*".into());
    let users = proc_.map(|p| format!(" users:((\"{}\",pid={}))", p.comm, p.pid)).unwrap_or_default();
    let mut fields = vec![
        ("protocol".into(), s.proto.name().into()),
        ("state".into(), s.state.into()),
        ("local".into(), s.local.to_string()),
        ("remote".into(), remote.clone()),
        ("process".into(), who.clone()),
        ("uid".into(), s.uid.to_string()),
        ("inode".into(), s.inode.to_string()),
        ("cookie".into(), format!("{:#x}", s.cookie)),
        ("bound device".into(), if s.bound_if == 0 { "none".into() } else { ifname(names, s.bound_if) }),
        ("recv-q / send-q".into(), format!("{} / {}", s.recv_q, s.send_q)),
        (
            "mark (SO_MARK)".into(),
            match s.mark {
                Some(m) => format!("{m:#x}"),
                None if !caps.net_admin => "not reported: sock_diag sends it only to CAP_NET_ADMIN; the trail assumes 0".into(),
                None => "0".into(),
            },
        ),
        ("tos".into(), s.tos.map(|t| format!("{t:#x}")).unwrap_or_else(|| "n/a".into())),
    ];
    if s.remote.is_some_and(|r| matches!(r.ip(), std::net::IpAddr::V6(v) if v.to_ipv4_mapped().is_some())) {
        fields.push(("address family".into(), "IPv4-mapped IPv6 (::ffff:0:0/96) on a dual-stack socket: sent as IPv4, so the trail uses the IPv4 tables".into()));
    }
    if let Some(c) = &s.congestion {
        fields.push(("congestion control".into(), c.clone()));
    }
    if let Some(t) = &s.tcp {
        fields.extend([
            ("rtt / rttvar / min".into(), format!("{:.2} / {:.2} / {:.2} ms", t.rtt_us as f64 / 1000.0, t.rttvar_us as f64 / 1000.0, t.min_rtt_us as f64 / 1000.0)),
            ("cwnd / ssthresh".into(), format!("{} / {}", t.cwnd, t.ssthresh)),
            ("mss snd / rcv, pmtu".into(), format!("{} / {}, {}", t.snd_mss, t.rcv_mss, t.pmtu)),
            ("bytes acked / received".into(), format!("{} / {}", human_bytes(t.bytes_acked), human_bytes(t.bytes_received))),
            ("segs out / in".into(), format!("{} / {}", t.segs_out, t.segs_in)),
            ("unacked / lost / retrans".into(), format!("{} / {} / {} (total {})", t.unacked, t.lost, t.retrans, t.total_retrans)),
            ("delivery / pacing rate".into(), format!("{}/s / {}/s", human_bytes(t.delivery_rate), human_bytes(t.pacing_rate))),
            ("last data sent / recv".into(), format!("{} ms / {} ms ago", t.last_data_sent_ms, t.last_data_recv_ms)),
            ("ca_state".into(), t.ca_state.to_string()),
            ("wscale snd / rcv".into(), format!("{} / {}", t.wscale & 0x0f, t.wscale >> 4)),
            (
                "options (tcpi_options)".into(),
                [(1, "timestamps"), (2, "sack"), (4, "wscale"), (8, "ecn"), (16, "ecn_seen"), (32, "syn_data")]
                    .iter()
                    .filter(|(b, _)| t.options & b != 0)
                    .map(|(_, n)| *n)
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
        ]);
    }
    Stage {
        kind: "socket",
        title: "socket".into(),
        result: format!("{} {} {} → {remote}, {who}", s.proto.name(), s.state, s.local),
        mark: Mark::Info,
        raw: vec![format!("{} {} {} {} {remote}{users} uid:{} ino:{} sk:{:x}", s.proto.name(), s.state, s.recv_q, s.local, s.uid, s.inode, s.cookie)],
        fields,
        refs: vec!["ss(8)", "sock_diag(7)", if s.proto.name() == "tcp" { "tcp(7)" } else { "udp(7)" }, "ipv6(7) (IPV6_V6ONLY)"],
        subject: Subject::Socket(s.cookie),
    }
}

// ---- Map ------------------------------------------------------------------------------------

pub const MAP_COLUMNS: [&str; 4] = ["processes", "devices", "next hops", "remotes"];

#[derive(Clone, Debug)]
pub struct MapNode {
    pub key: String,
    pub flows: Vec<FlowId>,
    pub health: Color,
}

pub struct MapGraph {
    pub columns: [Vec<MapNode>; 4],
    /// (column, row) → (column + 1, row), with the flows on that edge.
    pub edges: BTreeMap<Edge, Vec<FlowId>>,
}

/// (column, row) → (column + 1, row).
pub type Edge = ((usize, usize), (usize, usize));

impl MapGraph {
    pub fn selected<'a>(&'a self, app: &App) -> Option<&'a MapNode> {
        self.columns[app.map_col].get(app.map_rows[app.map_col].pos)
    }
    pub fn selected_flows(&self, app: &App) -> Vec<FlowId> {
        self.selected(app).map(|n| n.flows.clone()).unwrap_or_default()
    }
}

/// The topology of the visible flows (same filter as the Flows screen).
pub fn map_graph(app: &App) -> MapGraph {
    let Some(w) = &app.world else { return MapGraph { columns: Default::default(), edges: BTreeMap::new() } };
    let names = w.snap.names();
    let mut cols: [BTreeMap<String, (Vec<FlowId>, Color)>; 4] = Default::default();
    let mut paths: Vec<(FlowId, [String; 4])> = vec![];
    for fl in app.visible_flows() {
        let Some(t) = &fl.out else { continue };
        let o = &t.outcome;
        let proc_ = match (&fl.proc_, &fl.sock) {
            (Some(p), _) => p.comm.clone(),
            (None, Some(s)) => format!("uid {}", s.uid),
            (None, None) => "trace query".into(),
        };
        let dev = o.oif.map(|i| ifname(&names, i)).unwrap_or_else(|| "none".into());
        let dev_health = o.oif.and_then(|i| w.snap.links.get(&i)).map(|l| if l.is_up() { p::ok() } else { p::error() }).unwrap_or(p::muted());
        let (hop, hop_health) = if let Some(e) = o.errno {
            (format!("errno {e}"), p::error())
        } else if o.kind == Some(RouteKind::Local) {
            ("local delivery".into(), p::info())
        } else {
            let target = o.nexthop.unwrap_or(t.query.dst);
            let state = w.snap.neighs.iter().find(|n| Some(n.ifindex) == o.oif && n.dst == target).map(|n| n.state);
            let health = match state {
                Some("REACHABLE" | "PERMANENT") => p::ok(),
                Some("STALE" | "DELAY" | "PROBE") => p::subtle(),
                Some("FAILED" | "INCOMPLETE") => p::error(),
                _ => p::info(),
            };
            let peer = w.tailnet.as_ref().ok().and_then(|tn| tn.owner(t.query.dst)).filter(|pe| !pe.is_self);
            match (o.gateway, peer) {
                (Some(g), _) => (format!("{g}"), health),
                // A tailnet peer is the next hop itself, over WireGuard: directly or via DERP.
                (None, Some(pe)) => (format!("tailnet {} {}", pe.host, pe.path()), if pe.online == Some(false) { p::warn() } else { p::ok() }),
                (None, None) => (format!("on-link {dev}"), health),
            }
        };
        let remote = t.query.dst.to_string();
        let keys = [proc_, dev, hop, remote];
        let healths = [p::fg(), dev_health, hop_health, if t.agrees == Some(false) { p::warn() } else { p::fg() }];
        for c in 0..4 {
            let e = cols[c].entry(keys[c].clone()).or_insert((vec![], healths[c]));
            e.0.push(fl.id);
        }
        paths.push((fl.id, keys));
    }
    let columns: [Vec<MapNode>; 4] = cols.map(|m| {
        let mut v: Vec<MapNode> = m.into_iter().map(|(key, (flows, health))| MapNode { key, flows, health }).collect();
        v.sort_by(|a, b| b.flows.len().cmp(&a.flows.len()).then(a.key.cmp(&b.key)));
        v
    });
    let index: Vec<HashMap<&str, usize>> = columns.iter().map(|c| c.iter().enumerate().map(|(i, n)| (n.key.as_str(), i)).collect()).collect();
    let mut edges: BTreeMap<Edge, Vec<FlowId>> = BTreeMap::new();
    for (id, keys) in &paths {
        for c in 0..3 {
            let a = index[c][keys[c].as_str()];
            let b = index[c + 1][keys[c + 1].as_str()];
            edges.entry(((c, a), (c + 1, b))).or_default().push(*id);
        }
    }
    MapGraph { columns, edges }
}

fn draw_map(f: &mut Frame, area: Rect, app: &mut App) {
    let g = map_graph(app);
    for c in 0..4 {
        app.map_rows[c].clamp(g.columns[c].len());
    }
    let [a, b, c] = panes(area, app.map_focus, app.profile, [56, 22, 22]);
    if let Some(r) = a {
        draw_graph(f, r, app, &g);
    }
    if let Some(r) = b {
        draw_node_detail(f, r, app, &g);
    }
    if let Some(r) = c {
        draw_node_flows(f, r, app, &g);
    }
}

const U: u8 = 1;
const D: u8 = 2;
const L: u8 = 4;
const R: u8 = 8;

fn box_char(m: u8) -> &'static str {
    match m {
        x if x == L | R || x == L || x == R => "─",
        x if x == U | D || x == U || x == D => "│",
        x if x == D | R => "┌",
        x if x == D | L => "┐",
        x if x == U | R => "└",
        x if x == U | L => "┘",
        x if x == U | D | R => "├",
        x if x == U | D | L => "┤",
        x if x == L | R | D => "┬",
        x if x == L | R | U => "┴",
        _ => "┼",
    }
}

fn draw_graph(f: &mut Frame, r: Rect, app: &mut App, g: &MapGraph) {
    let focused = app.map_focus == 0;
    let blk = block(format!("map  {} flows", g.columns[3].iter().map(|n| n.flows.len()).sum::<usize>()), focused);
    let inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    if inner.width < 40 || inner.height < 4 {
        return;
    }
    let gap: u16 = 5;
    let cw = (inner.width - gap * 3) / 4;
    let sel: BTreeSet<FlowId> = g.selected_flows(app).into_iter().collect();
    let related = |n: &MapNode| n.flows.iter().any(|f| sel.contains(f));
    let body_h = inner.height.saturating_sub(1) as usize;
    let offs: [usize; 4] = std::array::from_fn(|c| app.map_rows[c].scroll(g.columns[c].len(), body_h));
    let buf = f.buffer_mut();
    let x_of = |c: usize| inner.x + c as u16 * (cw + gap);
    for c in 0..4 {
        let title = format!("{} {}", MAP_COLUMNS[c], g.columns[c].len());
        let st = if c == app.map_col { Style::new().fg(p::accent()).add_modifier(Modifier::BOLD) } else { Style::new().fg(p::subtle()) };
        buf.set_string(x_of(c), inner.y, pad(&title, cw as usize), st);
        for (i, n) in g.columns[c].iter().enumerate().skip(offs[c]).take(body_h) {
            let y = inner.y + 1 + (i - offs[c]) as u16;
            let is_sel = c == app.map_col && i == app.map_rows[c].pos;
            let rel = related(n);
            let mut st = Style::new().fg(if rel { p::fg_bright() } else { p::muted() });
            if is_sel {
                st = st.bg(p::selection()).add_modifier(Modifier::BOLD);
            }
            let count = format!(" {}", n.flows.len());
            let label = pad(&n.key, (cw as usize).saturating_sub(2 + count.len()));
            buf.set_string(x_of(c), y, format!("● {label}{count}"), st);
            buf.set_string(x_of(c), y, "●", st.fg(n.health));
        }
    }
    // Edges between adjacent columns, routed through the gutter.
    let mut grid: BTreeMap<(u16, u16), (u8, bool)> = BTreeMap::new();
    let top = inner.y + 1;
    let bottom = inner.y + inner.height - 1;
    let row_y = |c: usize, row: usize| -> u16 {
        let y = top as i64 + row as i64 - offs[c] as i64;
        y.clamp(top as i64, bottom as i64) as u16
    };
    for (((ca, ra), (cb, rb)), flows) in &g.edges {
        let hot = flows.iter().any(|f| sel.contains(f));
        if !hot && !app.map_all_edges {
            continue;
        }
        let gx = x_of(*ca) + cw;
        let mid = gx + gap / 2;
        let end = gx + gap - 1;
        let (ya, yb) = (row_y(*ca, *ra), row_y(*cb, *rb));
        let mut put = |x: u16, y: u16, m: u8| {
            let e = grid.entry((x, y)).or_insert((0, false));
            e.0 |= m;
            e.1 |= hot;
        };
        for x in gx..=mid {
            put(x, ya, if x == gx { L | R } else if x == mid { L } else { L | R });
        }
        let (y0, y1) = (ya.min(yb), ya.max(yb));
        for y in y0..=y1 {
            let mut m = 0;
            if y > y0 {
                m |= U;
            }
            if y < y1 {
                m |= D;
            }
            if m != 0 {
                put(mid, y, m);
            }
        }
        for x in mid..=end {
            put(x, yb, if x == mid { R } else { L | R });
        }
    }
    for ((x, y), (m, hot)) in grid {
        buf.set_string(x, y, box_char(m), Style::new().fg(if hot { p::accent() } else { p::muted() }));
    }
}

fn draw_node_detail(f: &mut Frame, r: Rect, app: &mut App, g: &MapGraph) {
    let focused = app.map_focus == 1;
    let node = g.selected(app).cloned();
    let blk = block(node.as_ref().map(|n| format!("{}: {}", MAP_COLUMNS[app.map_col], n.key)).unwrap_or_else(|| "node".into()), focused);
    let mut inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    let (Some(n), Some(w)) = (node, app.world.clone()) else { return };
    let names = w.snap.names();
    let flows: Vec<&Flow> = w.flows.iter().filter(|f| n.flows.contains(&f.id)).collect();
    let mut fields: Vec<(String, String)> = vec![("flows".into(), flows.len().to_string())];
    let mut raw: Vec<String> = vec![];
    let mut states: BTreeMap<&str, usize> = BTreeMap::new();
    for fl in &flows {
        if let Some(s) = &fl.sock {
            *states.entry(s.state).or_default() += 1;
        }
    }
    if !states.is_empty() {
        fields.push(("states".into(), states.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ")));
    }
    match app.map_col {
        0 => {
            let pids: BTreeSet<u32> = flows.iter().filter_map(|f| f.proc_.as_ref().map(|p| p.pid)).collect();
            let uids: BTreeSet<u32> = flows.iter().filter_map(|f| f.sock.as_ref().map(|s| s.uid)).collect();
            fields.push(("pids".into(), pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")));
            fields.push(("uids".into(), uids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")));
            let marks: BTreeSet<String> = flows.iter().filter_map(|f| f.sock.as_ref()?.mark.map(|m| format!("{m:#x}"))).collect();
            if !marks.is_empty() {
                fields.push(("socket marks".into(), marks.into_iter().collect::<Vec<_>>().join(" ")));
            }
        }
        1 => {
            if let Some(l) = w.snap.link_by_name(&n.key) {
                raw.push(l.ip_line(&names));
                fields.extend(l.fields(&names));
                if let Some(s) = app.hist.links.get(&l.index)
                    && inner.height > 12 && !s.is_empty() {
                        let [top, rest] = Layout::vertical([Constraint::Length(4), Constraint::Min(0)]).areas(inner);
                        draw_rates(f.buffer_mut(), top, "rx", "tx", &s.clone());
                        inner = rest;
                    }
            }
        }
        2 => {
            let target: Option<std::net::IpAddr> = n.key.parse().ok();
            if let Some(t) = target {
                for x in w.snap.neighs.iter().filter(|x| x.dst == t) {
                    raw.push(x.ip_line(&names));
                    fields.extend(x.fields(&names));
                }
                if raw.is_empty() {
                    raw.push(format!("no neighbour entry for {t}"));
                }
            }
            if let Some(host) = n.key.strip_prefix("tailnet ").and_then(|k| k.split(' ').next())
                && let Ok(t) = &w.tailnet
                && let Some(pe) = t.peers.iter().find(|pe| pe.host == host)
            {
                raw.push(format!("tailscaled peer {} ({})", pe.host, pe.path()));
                fields.extend(pe.fields.iter().filter(|(k, _)| matches!(k.as_str(), "DNSName" | "TailscaleIPs" | "CurAddr" | "Relay" | "Online" | "Active" | "LastHandshake" | "RxBytes" | "TxBytes")).cloned());
            }
            let tables: BTreeSet<String> = flows.iter().filter_map(|f| f.out.as_ref()?.outcome.table.map(|t| w.snap.tables.name(t))).collect();
            fields.push(("routing tables".into(), tables.into_iter().collect::<Vec<_>>().join(" ")));
        }
        _ => {
            let ports: BTreeSet<String> = flows.iter().filter_map(|f| { let s = f.sock.as_ref()?; s.remote.map(|r| format!("{}/{}", r.port(), s.proto.name())) }).collect();
            fields.push(("ports".into(), ports.into_iter().collect::<Vec<_>>().join(" ")));
            let hops: BTreeSet<String> = flows.iter().map(|f| via(f, &names)).map(|(d, h)| format!("{h} dev {d}")).collect();
            fields.push(("reached via".into(), hops.into_iter().collect::<Vec<_>>().join(", ")));
            if w.snap.is_local(n.key.parse().unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]))) {
                fields.push(("address of this host".into(), "yes".into()));
            }
        }
    }
    let mut lines: Vec<Line> = raw.into_iter().map(|r| Line::styled(r, Style::new().fg(p::info()))).collect();
    if !lines.is_empty() {
        lines.push(Line::raw(""));
    }
    lines.extend(kv_lines(&fields));
    let max = lines.len().saturating_sub(1);
    app.map_detail_cur.pos = app.map_detail_cur.pos.min(max);
    Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((app.map_detail_cur.pos as u16, 0)).style(base()).render(inner, f.buffer_mut());
}

fn draw_node_flows(f: &mut Frame, r: Rect, app: &mut App, g: &MapGraph) {
    let focused = app.map_focus == 2;
    let ids = g.selected_flows(app);
    let blk = block(format!("flows through node {}", ids.len()), focused);
    let inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    let Some(w) = app.world.clone() else { return };
    let names = w.snap.names();
    let flows: Vec<&Flow> = ids.iter().filter_map(|id| w.flows.iter().find(|f| f.id == *id)).collect();
    let off = app.map_flows_cur.scroll(flows.len(), inner.height as usize);
    for (i, fl) in flows.iter().enumerate().skip(off).take(inner.height as usize) {
        let y = inner.y + (i - off) as u16;
        let mut st = Style::new().fg(p::fg());
        if i == app.map_flows_cur.pos {
            st = st.bg(p::selection());
        }
        f.buffer_mut().set_string(inner.x, y, pad(&short_flow(fl, &names), inner.width as usize), st);
    }
}

// ---- Packets --------------------------------------------------------------------------------

fn packet_time(p: &Packet) -> String {
    chrono::DateTime::<Local>::from(p.at).format("%H:%M:%S%.6f").to_string()
}

/// tcpdump -i any's line: time, interface, direction, then the decode.
fn packet_line(p: &Packet, names: &Names) -> String {
    format!("{} {} {:<3} {}", packet_time(p), ifname(names, p.ifindex), capture::pkttype_name(p.pkttype), capture::decode(p).summary)
}

fn draw_packets(f: &mut Frame, area: Rect, app: &mut App) {
    let [a, b, c] = panes(area, app.pkt_focus, app.profile, [26, 46, 28]);
    let names = app.world.as_ref().map(|w| w.snap.names()).unwrap_or_default();
    let ring = app.capture.ring.clone();
    let Ok(g) = ring.lock() else { return };
    let scopes = app.scopes();
    app.scope_cur.clamp(scopes.len());
    let scope = scopes.get(app.scope_cur.pos).copied().unwrap_or(Scope::All);
    // One pass: every packet's flow, for the counts and for the scope.
    let mut counts: HashMap<FlowId, usize> = HashMap::new();
    let mut unmatched = 0usize;
    let mut picked: Vec<&Packet> = vec![];
    for p in &g.packets {
        let fl = app.matcher.flows_of(p);
        for id in &fl {
            *counts.entry(*id).or_default() += 1;
        }
        if fl.is_empty() {
            unmatched += 1;
        }
        let keep = match scope {
            Scope::All => true,
            Scope::Unmatched => fl.is_empty(),
            Scope::Flow(id) => fl.contains(&id),
        };
        if keep {
            picked.push(p);
        }
    }
    if let Some(r) = a {
        let blk = block(format!("scopes {}", scopes.len()), app.pkt_focus == 0);
        let inner = blk.inner(r);
        blk.render(r, f.buffer_mut());
        let flows: HashMap<FlowId, &Flow> = app.world.as_ref().map(|w| w.flows.iter().map(|x| (x.id, x)).collect()).unwrap_or_default();
        let off = app.scope_cur.scroll(scopes.len(), inner.height as usize);
        let w = inner.width as usize;
        for (i, sc) in scopes.iter().enumerate().skip(off).take(inner.height as usize) {
            let y = inner.y + (i - off) as u16;
            let (label, n, fg) = match sc {
                Scope::All => ("all packets".to_string(), g.packets.len(), p::fg_bright()),
                Scope::Unmatched => ("no socket".to_string(), unmatched, p::fg_bright()),
                Scope::Flow(id) => (flows.get(id).map(|x| short_flow(x, &names)).unwrap_or_default(), counts.get(id).copied().unwrap_or(0), if counts.contains_key(id) { p::fg() } else { p::muted() }),
            };
            let n = format!(" {n}");
            let mut st = Style::new().fg(fg);
            if i == app.scope_cur.pos {
                st = st.bg(p::selection());
            }
            f.buffer_mut().set_string(inner.x, y, format!("{}{n}", pad(&label, w.saturating_sub(n.len()))), st);
        }
    }
    // Follow the newest packet, or stay on the selected one as the ring moves.
    let pos = match (app.pkt_follow, app.pkt_sel) {
        (false, Some(n)) => picked.binary_search_by_key(&n, |p| p.n).unwrap_or_else(|i| i.min(picked.len().saturating_sub(1))),
        _ => picked.len().saturating_sub(1),
    };
    app.pkt_cur.pos = pos;
    if let Some(r) = b {
        let follow = if app.pkt_follow { "  following" } else { "" };
        let blk = block(format!("packets {}{follow}", picked.len()), app.pkt_focus == 1);
        let inner = blk.inner(r);
        blk.render(r, f.buffer_mut());
        let off = app.pkt_cur.scroll(picked.len(), inner.height as usize);
        for (i, pk) in picked.iter().enumerate().skip(off).take(inner.height as usize) {
            let y = inner.y + (i - off) as u16;
            let fg = match pk.pkttype {
                4 => p::info(),
                0 => p::fg(),
                _ => p::subtle(),
            };
            let mut st = Style::new().fg(fg);
            if i == app.pkt_cur.pos {
                st = st.bg(p::selection());
            }
            f.buffer_mut().set_string(inner.x, y, pad(&packet_line(pk, &names), inner.width as usize), st);
        }
        if picked.is_empty() {
            let msg = if g.running { "no packets in this scope yet" } else { "capture is off: c starts it on every interface" };
            f.buffer_mut().set_string(inner.x, inner.y, trunc(msg, inner.width as usize), Style::new().fg(p::muted()));
        }
    }
    if let Some(r) = c {
        let pk = picked.get(app.pkt_cur.pos).copied();
        let blk = block(pk.map(|x| format!("packet #{}", x.n)).unwrap_or_else(|| "packet".into()), app.pkt_focus == 2);
        let inner = blk.inner(r);
        blk.render(r, f.buffer_mut());
        let Some(pk) = pk else { return };
        let d = capture::decode(pk);
        let colors = [p::info(), p::accent(), p::ok(), p::warn(), p::highlight()];
        let mut lines = vec![Line::styled(d.summary.clone(), Style::new().fg(p::fg_bright())), Line::raw("")];
        let owners = app.matcher.flows_of(pk);
        lines.extend(kv_lines(&[
            ("time".into(), chrono::DateTime::<Local>::from(pk.at).format("%Y-%m-%d %H:%M:%S%.9f").to_string()),
            ("interface".into(), format!("{} (ifindex {})", ifname(&names, pk.ifindex), pk.ifindex)),
            ("direction".into(), capture::pkttype_long(pk.pkttype).into()),
            ("captured".into(), format!("{} of {} bytes", pk.data.len(), pk.len)),
            (
                "flows".into(),
                if owners.is_empty() {
                    "none".into()
                } else {
                    owners.iter().filter_map(|id| app.world.as_ref()?.flows.iter().find(|x| x.id == *id)).map(|x| short_flow(x, &names)).collect::<Vec<_>>().join("; ")
                },
            ),
        ]));
        for (i, l) in d.layers.iter().enumerate() {
            lines.push(Line::raw(""));
            lines.push(Line::styled(format!("{}  bytes {}..{}", l.name, l.span.0, l.span.1), Style::new().fg(colors[i % colors.len()]).add_modifier(Modifier::BOLD)));
            lines.extend(kv_lines(&l.fields));
        }
        lines.push(Line::raw(""));
        // Raw form: the captured bytes, coloured by the layer they belong to.
        for (row, chunk) in pk.data.chunks(16).enumerate() {
            let mut spans = vec![Span::styled(format!("{:04x}  ", row * 16), Style::new().fg(p::subtle()))];
            for (j, byte) in chunk.iter().enumerate() {
                let at = row * 16 + j;
                let li = d.layers.iter().position(|l| at >= l.span.0 && at < l.span.1);
                let c = li.map(|i| colors[i % colors.len()]).unwrap_or(p::muted());
                spans.push(Span::styled(format!("{byte:02x} "), Style::new().fg(c)));
            }
            lines.push(Line::from(spans));
        }
        let max = lines.len().saturating_sub(1);
        app.pkt_detail_cur.pos = app.pkt_detail_cur.pos.min(max);
        Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((app.pkt_detail_cur.pos as u16, 0)).style(base()).render(inner, f.buffer_mut());
    }
}

// ---- Tables ---------------------------------------------------------------------------------

fn draw_tables(f: &mut Frame, area: Rect, app: &mut App) {
    let [a, b, c] = panes(area, app.tables_focus, app.profile, [18, 52, 30]);
    let kinds = app.table_kinds();
    app.kind_cur.clamp(kinds.len());
    if let Some(r) = a {
        let blk = block(format!("tables {}", kinds.len()), app.tables_focus == 0);
        let inner = blk.inner(r);
        blk.render(r, f.buffer_mut());
        let off = app.kind_cur.scroll(kinds.len(), inner.height as usize);
        for (i, (_, name, n)) in kinds.iter().enumerate().skip(off).take(inner.height as usize) {
            let y = inner.y + (i - off) as u16;
            let mut st = Style::new().fg(p::fg());
            if i == app.kind_cur.pos {
                st = st.bg(p::selection());
            }
            let count = format!(" {n}");
            f.buffer_mut().set_string(inner.x, y, format!("{}{count}", pad(name, (inner.width as usize).saturating_sub(count.len()))), st);
        }
    }
    let Some((kind, name, _)) = kinds.get(app.kind_cur.pos).cloned() else { return };
    let entries = app.table_entries(kind);
    app.entry_cur.clamp(entries.len());
    if let Some(r) = b {
        let blk = block(format!("{name} {}", entries.len()), app.tables_focus == 1);
        let inner = blk.inner(r);
        blk.render(r, f.buffer_mut());
        let off = app.entry_cur.scroll(entries.len(), inner.height as usize);
        for (i, (line, _, _)) in entries.iter().enumerate().skip(off).take(inner.height as usize) {
            let y = inner.y + (i - off) as u16;
            let mut st = Style::new().fg(p::fg());
            if i == app.entry_cur.pos {
                st = st.bg(p::selection());
            }
            f.buffer_mut().set_string(inner.x, y, pad(&line.replace('\t', " "), inner.width as usize), st);
        }
        if entries.is_empty() {
            f.buffer_mut().set_string(inner.x, inner.y, "empty", Style::new().fg(p::muted()));
        }
    }
    if let Some(r) = c {
        let blk = block("fields", app.tables_focus == 2);
        let inner = blk.inner(r);
        blk.render(r, f.buffer_mut());
        if let Some((line, fields, _)) = entries.get(app.entry_cur.pos) {
            let mut lines = vec![Line::styled(line.replace('\t', " "), Style::new().fg(p::info())), Line::raw("")];
            lines.extend(kv_lines(fields));
            let max = lines.len().saturating_sub(1);
            app.fields_cur.pos = app.fields_cur.pos.min(max);
            Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((app.fields_cur.pos as u16, 0)).style(base()).render(inner, f.buffer_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::SystemTime};

    use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    use ratatui::{backend::TestBackend, Terminal};

    use crate::{
        app::{App, Profile},
        collect::{Flow, FlowId, Msg, World},
        procfs::Caps,
        sockets::{Proto, Sock},
        telemetry::{topology, StatusSink},
        trail::{evaluate, tests::snap, Query},
    };

    fn world() -> World {
        let s = snap();
        let mk = |cookie: u64, dst: &str, port: u16| {
            let q = Query::to(dst.parse().unwrap());
            let sock = Sock {
                cookie,
                proto: Proto::Tcp,
                state: "ESTAB",
                local: "192.168.1.161:40000".parse().unwrap(),
                remote: Some(std::net::SocketAddr::new(dst.parse().unwrap(), port)),
                bound_if: 0,
                uid: 1000,
                inode: cookie as u32,
                recv_q: 0,
                send_q: 0,
                mark: None,
                tos: None,
                congestion: Some("cubic".into()),
                tcp: None,
            };
            Flow { id: FlowId::Sock(cookie), label: None, sock: Some(sock), proc_: None, out: Some(Arc::new(evaluate(&s, &q))), inb: None, ct: None }
        };
        World {
            flows: vec![mk(1, "1.1.1.1", 443), mk(2, "100.100.100.100", 53), mk(3, "192.168.1.161", 22)],
            snap: Arc::new(s),
            caps: Caps::default(),
            procs_unreadable: 0,
            procs_scanned: 0,
            taken: SystemTime::now(),
            cycle_ms: 1.0,
            link_stats: Default::default(),
            conntrack: Err("ctnetlink refused: EPERM (it needs cap_net_admin)".into()),
            // The test tables send only 100.100.100.100 through tailscale0, so the sample's
            // laptop holds it, to have a flow whose next hop is a tailnet peer.
            tailnet: crate::tailnet::parse(crate::tailnet::tests::SAMPLE)
                .map(|mut t| {
                    t.peers[0].ips.push("100.100.100.100".parse().unwrap());
                    t
                })
                .map(Arc::new),
            netns: Arc::new(crate::netns::Scan::default()),
        }
    }

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| super::draw(f, app)).unwrap();
        let b = t.backend().buffer();
        (0..b.area.height).map(|y| (0..b.area.width).map(|x| b[(x, y)].symbol()).collect::<String>() + "\n").collect()
    }

    fn key(app: &mut App, c: char) {
        app.on_event(Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)));
    }

    /// Every screen at a small, a two-pane and a three-pane size, with the cursor moved around.
    #[test]
    fn every_screen_renders_at_every_size() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let (_layer, flow) = flowmap::layer(&topology());
        let mut app = App::new(tx, StatusSink::default(), flow, Profile::Auto, 100);
        app.on_msg(Msg::World(Arc::new(world())));
        for (w, h) in [(60, 12), (120, 30), (200, 50)] {
            for scr in ['1', '2', '3', '4', '5', '6', '7'] {
                key(&mut app, scr);
                for k in ['n', 'i', 'n', 'i', 'e', 'h'] {
                    key(&mut app, k);
                    let out = screen(&mut app, w, h);
                    assert!(out.contains("netpath"), "{w}x{h} screen {scr} lost its header");
                }
            }
        }
        key(&mut app, '1');
        for k in ['h', 'h', 'g'] {
            key(&mut app, k);
        }
        let out = screen(&mut app, 200, 40);
        println!("{out}");
        for want in ["flows 3", "trail (out)", "rule 5270", "tailscale0", "on-link"] {
            assert!(out.contains(want), "missing {want:?}");
        }
        key(&mut app, '2');
        let out = screen(&mut app, 200, 30);
        println!("{out}");
        for want in ["processes", "devices", "next hops", "remotes", "192.168.1.254", "tailnet laptop", "tailscaled peer laptop (direct"] {
            assert!(out.contains(want), "map missing {want:?}");
        }
        // Hosts: the tailnet scope from tailscaled's status.
        key(&mut app, '5');
        for k in ['h', 'h', 'g', 'i'] {
            key(&mut app, k);
        }
        let out = screen(&mut app, 200, 30);
        println!("{out}");
        for want in ["scopes", "tailnet example.github", "laptop", "direct 192.168.1.20:41641", "relay ord", "BackendState"] {
            assert!(out.contains(want), "hosts missing {want:?}");
        }
        key(&mut app, '6');
        assert!(screen(&mut app, 200, 30).contains("nothing sent yet"));
        // Kernel: nothing traced, then a sample trace of the selected flow.
        key(&mut app, '7');
        assert!(screen(&mut app, 200, 30).contains("nothing traced yet"));
        key(&mut app, '1');
        let flow = app.selected;
        app.kernel.insert_sample(flow);
        key(&mut app, '7');
        for k in ['h', 'h', 'i', 'g'] {
            key(&mut app, k);
        }
        let out = screen(&mut app, 200, 40);
        println!("{out}");
        for want in ["traces 1", "input ip filter INPUT → accept", "rule 15 in INPUT: immediate jump nixos-fw", "rule 2 in nixos-fw-accept: immediate accept", "nft -a list chain ip filter INPUT"] {
            assert!(out.contains(want), "kernel screen missing {want:?}");
        }
        key(&mut app, 'G');
        let out = screen(&mut app, 200, 40);
        assert!(out.contains("→ stolen"), "kernel screen missing the stolen run");
        // The trail: the newest outbound packet's chain run and its drop.
        key(&mut app, '1');
        let out = screen(&mut app, 200, 40);
        println!("{out}");
        for want in ["nft input", "ip filter/INPUT → stolen", "dropped", "NETFILTER_DROP"] {
            assert!(out.contains(want), "trail missing {want:?}");
        }
    }
}

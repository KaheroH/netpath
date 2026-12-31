//! The Hosts and Probes screens, and the hop stages a probe adds to a flow's trail.
//!
//! - Hosts: scopes (each LAN device, the tailnet, the namespaces) › the scope's hosts › the
//!   selected host's facts from each source, the flows to it and the probes of it.
//! - Probes: every run netpath started (probes and sweeps), newest first › the run's facts and
//!   its hops or the hosts it found › the selected row's packets, sent and received, decoded
//!   over their bytes.
//! - Kernel: every kernel trace, newest first › its facts and events (nf_tables chain runs and
//!   drops, oldest first) › the selected event: its fields, the expressions it reached or its
//!   stack, and the packet as the program read it.

use chrono::Local;
use palette::tui as p;
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Paragraph, Widget, Wrap},
    Frame,
};

use crate::{
    active::{Form, Kind, Pkt, Run},
    app::{App, Dir},
    kernel::{KEvent, Trace},
    capture, dns,
    hosts::{Host, HostScope},
    model::ifname,
    trail::{Mark, Stage, Subject},
    ui::{block, kv_lines, pad, panes, short_flow, trunc},
};

fn hms(t: std::time::SystemTime) -> String {
    chrono::DateTime::<Local>::from(t).format("%H:%M:%S%.3f").to_string()
}

fn ms(d: Option<std::time::Duration>) -> String {
    d.map(|d| format!("{:.3} ms", d.as_secs_f64() * 1000.0)).unwrap_or_else(|| "-".into())
}

/// A stored packet's one-line form: the capture decoder's, or the DNS records.
pub fn pkt_summary(pk: &Pkt) -> String {
    match pk.form {
        Form::Ip | Form::Arp => pk.as_packet().map(|x| capture::decode(&x).summary).unwrap_or_else(|| pk.summary.clone()),
        Form::Dns => match dns::parse(&pk.bytes) {
            Some(m) if m.records.is_empty() => format!("{} {}", pk.summary, m.questions.iter().map(|(n, t)| format!("{n} {}", dns::type_name(*t))).collect::<Vec<_>>().join(", ")),
            Some(m) => format!("{} answers, {} records in all", m.records.iter().filter(|r| r.section == "answer").count(), m.records.len()),
            None => pk.summary.clone(),
        },
        Form::Raw => pk.summary.clone(),
    }
}

/// A packet decoded: summary, layers and fields, then its bytes coloured by layer.
pub fn packet_lines(pk: &Pkt) -> Vec<Line<'static>> {
    let colors = [p::info(), p::accent(), p::ok(), p::warn(), p::highlight()];
    let mut lines = vec![];
    let mut spans: Vec<(usize, usize)> = vec![];
    match pk.form {
        Form::Ip | Form::Arp => {
            if let Some(x) = pk.as_packet() {
                let d = capture::decode(&x);
                lines.push(Line::styled(d.summary.clone(), Style::new().fg(p::fg_bright())));
                // The link layer is netpath's own placeholder: these packets were built or read
                // above it, never captured on a device.
                for (i, l) in d.layers.iter().filter(|l| l.span != (0, 0)).enumerate() {
                    lines.push(Line::styled(format!("{}  bytes {}..{}", l.name, l.span.0, l.span.1), Style::new().fg(colors[i % colors.len()]).add_modifier(Modifier::BOLD)));
                    lines.extend(kv_lines(&l.fields));
                    spans.push(l.span);
                }
            }
        }
        Form::Dns => match dns::parse(&pk.bytes) {
            Some(m) => {
                lines.push(Line::styled(format!("DNS id {:#06x} flags {:#06x}", m.id, m.flags), Style::new().fg(p::fg_bright())));
                for (n, t) in &m.questions {
                    lines.push(Line::styled(format!(";{n} IN {}", dns::type_name(*t)), Style::new().fg(p::subtle())));
                }
                for r in &m.records {
                    lines.push(Line::styled(format!("{:<10} {}", r.section, r.line()), Style::new().fg(p::info())));
                }
            }
            None => lines.push(Line::styled("does not parse as DNS", Style::new().fg(p::warn()))),
        },
        Form::Raw => lines.push(Line::styled(pk.summary.clone(), Style::new().fg(p::fg_bright()))),
    }
    for (row, chunk) in pk.bytes.chunks(16).enumerate() {
        let mut s = vec![Span::styled(format!("{:04x}  ", row * 16), Style::new().fg(p::subtle()))];
        for (j, b) in chunk.iter().enumerate() {
            let at = row * 16 + j;
            let c = spans.iter().position(|(a, z)| at >= *a && at < *z).map(|i| colors[i % colors.len()]).unwrap_or(p::muted());
            s.push(Span::styled(format!("{b:02x} "), Style::new().fg(c)));
        }
        lines.push(Line::from(s));
    }
    lines
}

/// One trail stage per hop of a probe, after the device.
pub fn hop_stages(r: &Run) -> Vec<Stage> {
    r.hops()
        .iter()
        .map(|h| {
            let answered = h.tries.iter().any(|t| t.reply.is_some());
            let mark = if r.dest_ttl == Some(h.ttl) {
                Mark::Match
            } else if answered || r.finished.is_none() {
                Mark::Info
            } else {
                Mark::Missing
            };
            let line = r.hop_line(h);
            let mut raw = vec![];
            for t in &h.tries {
                if let Some(s) = r.sent.get(t.sent) {
                    raw.push(format!("sent {} {}", hms(s.at), pkt_summary(s)));
                }
                match t.reply.and_then(|i| r.got.get(i)) {
                    Some(g) => raw.push(format!("→ {} from {}{} {}", g.summary, g.peer, g.ttl.map(|t| format!(" ttl {t}")).unwrap_or_default(), ms(g.rtt))),
                    None => raw.push("× no reply".into()),
                }
            }
            let mut fields = vec![("run".to_string(), format!("{} {} ({})", r.id, r.label(), r.state()))];
            if h.ttl == 1 {
                fields.extend(r.facts.clone());
            }
            Stage {
                kind: "hop",
                title: format!("hop {}", h.ttl),
                result: line.get(3..).unwrap_or_default().trim().to_string(),
                mark,
                raw,
                fields,
                refs: vec!["traceroute(8)", "RFC 792", "RFC 4443", "raw(7)"],
                subject: Subject::Hop(r.id, h.ttl),
            }
        })
        .collect()
}

fn list(f: &mut Frame, r: Rect, title: String, focused: bool, rows: &[(String, ratatui::style::Color)], cur: &mut crate::app::Cursor) {
    let blk = block(title, focused);
    let inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    let off = cur.scroll(rows.len(), inner.height as usize);
    for (i, (text, fg)) in rows.iter().enumerate().skip(off).take(inner.height as usize) {
        let mut st = Style::new().fg(*fg);
        if i == cur.pos {
            st = st.patch(palette::tui::chrome::selected(true));
        }
        f.buffer_mut().set_string(inner.x, inner.y + (i - off) as u16, pad(text, inner.width as usize), st);
    }
}

fn scroll_text(f: &mut Frame, r: Rect, title: String, focused: bool, lines: Vec<Line<'static>>, cur: &mut crate::app::Cursor) {
    let blk = block(title, focused);
    let inner = blk.inner(r);
    blk.render(r, f.buffer_mut());
    cur.pos = cur.pos.min(lines.len().saturating_sub(1));
    Paragraph::new(lines).wrap(Wrap { trim: false }).scroll((cur.pos as u16, 0)).style(crate::ui::base()).render(inner, f.buffer_mut());
}

fn section(lines: &mut Vec<Line<'static>>, title: &str) {
    lines.push(Line::raw(""));
    lines.push(Line::styled(title.to_string(), Style::new().fg(p::accent()).add_modifier(Modifier::BOLD)));
}

// ---- Hosts ----------------------------------------------------------------------------------

fn host_row(scope: &HostScope, h: &Host, w: usize) -> String {
    let flows = format!(" {}", h.flows.len());
    let body = match scope {
        HostScope::Lan(_) => format!(
            "{} {} {} {}",
            pad(&h.addr.map(|a| a.to_string()).unwrap_or_default(), 26),
            pad(h.mac.as_deref().unwrap_or("-"), 17),
            pad(&h.names.first().cloned().unwrap_or_default(), 22),
            h.seen.join(", ")
        ),
        HostScope::Tailnet => format!("{} {} {}", pad(&h.names.first().cloned().unwrap_or_default(), 18), pad(&h.addr.map(|a| a.to_string()).unwrap_or_default(), 16), h.seen.join(", ")),
        HostScope::Namespaces => format!("{} {}", pad(&h.names.first().cloned().unwrap_or_default(), 40), h.seen.join("  ")),
    };
    format!("{}{flows}", pad(&body, w.saturating_sub(flows.len())))
}

fn host_lines(app: &App, scope: &HostScope, h: &Host) -> Vec<Line<'static>> {
    let Some(w) = app.world.clone() else { return vec![] };
    let names = w.snap.names();
    app.active.with_all(|runs| host_lines_with(&w, &names, runs, scope, h))
}

fn host_lines_with(w: &crate::collect::World, names: &crate::model::Names, runs: &[Run], scope: &HostScope, h: &Host) -> Vec<Line<'static>> {
    let mut lines = vec![];
    let mut kv: Vec<(String, String)> = vec![];
    if let Some(a) = h.addr {
        kv.push(("address".into(), a.to_string()));
    }
    if let Some(m) = &h.mac {
        kv.push(("mac".into(), m.clone()));
    }
    if !h.names.is_empty() {
        kv.push(("names".into(), h.names.join(", ")));
    }
    kv.push(("seen by".into(), h.seen.join(", ")));
    for s in &h.services {
        kv.push(("service".into(), s.clone()));
    }
    lines.extend(kv_lines(&kv));
    match scope {
        HostScope::Lan(ifindex) => {
            let neigh: Vec<String> = w.snap.neighs.iter().filter(|n| n.ifindex == *ifindex && Some(n.dst) == h.addr).map(|n| n.ip_line(names)).collect();
            if !neigh.is_empty() {
                section(&mut lines, "neighbour table (RTM_GETNEIGH)");
                lines.extend(neigh.into_iter().map(|l| Line::styled(l, Style::new().fg(p::info()))));
            }
            for r in runs.iter().filter(|r| r.kind.dev().is_some()) {
                let Some(found) = r.found.iter().find(|f| f.addr == h.addr) else { continue };
                section(&mut lines, &format!("run {} {} at {}", r.id, r.label(), hms(r.started)));
                for g in found.replies.iter().filter_map(|i| r.got.get(*i)) {
                    lines.push(Line::styled(format!("{} {} rtt {}", hms(g.at), pkt_summary(g), ms(g.rtt)), Style::new().fg(p::fg())));
                    if g.form == Form::Dns
                        && let Some(m) = dns::parse(&g.bytes)
                    {
                        lines.extend(m.records.iter().map(|x| Line::styled(format!("  {}", x.line()), Style::new().fg(p::info()))));
                    }
                }
            }
        }
        HostScope::Tailnet => {
            if let (Ok(t), Some(i)) = (&w.tailnet, h.peer) {
                let peer = if i == 0 { Some(&t.me) } else { t.peers.get(i - 1) };
                if let Some(pe) = peer {
                    section(&mut lines, &format!("tailscaled {} /localapi/v0/status", t.socket));
                    lines.extend(kv_lines(&[
                        ("BackendState".into(), t.backend.clone()),
                        ("Version".into(), t.version.clone()),
                        ("MagicDNSSuffix".into(), t.suffix.clone()),
                        ("Health".into(), if t.health.is_empty() { "[]".into() } else { t.health.join("; ") }),
                    ]));
                    lines.push(Line::raw(""));
                    lines.extend(kv_lines(&pe.fields));
                }
            }
        }
        HostScope::Namespaces => {
            if let Some(n) = w.netns.namespaces.iter().find(|n| Some(n.inode) == h.netns) {
                lines.extend(kv_lines(&n.fields()));
                section(&mut lines, "devices (/proc/<pid>/net/dev)");
                for i in &n.ifaces {
                    lines.push(Line::styled(
                        format!("{} index {} rx {} / {} pkts tx {} / {} pkts", i.name, i.index.map(|x| x.to_string()).unwrap_or_else(|| "?".into()), crate::ui::human_bytes(i.rx_bytes), i.rx_packets, crate::ui::human_bytes(i.tx_bytes), i.tx_packets),
                        Style::new().fg(p::info()),
                    ));
                }
                // The host side of each veth or other pair whose peer lives in this namespace.
                let pairs: Vec<String> = w
                    .snap
                    .links
                    .values()
                    .filter(|l| n.nsid.is_some() && l.link_netnsid == n.nsid)
                    .map(|l| {
                        let peer = l.link.and_then(|p| n.ifaces.iter().find(|i| i.index == Some(p))).map(|i| i.name.clone()).unwrap_or_else(|| "?".into());
                        format!("{} (index {}, {}) ↔ {peer} (ifindex {} in this namespace)", l.name, l.index, l.kind.clone().unwrap_or_else(|| "?".into()), l.link.unwrap_or(0))
                    })
                    .collect();
                if !pairs.is_empty() {
                    section(&mut lines, "joined to netpath's namespace by (IFLA_LINK_NETNSID)");
                    lines.extend(pairs.into_iter().map(|l| Line::styled(l, Style::new().fg(p::ok()))));
                }
                section(&mut lines, "addresses (fib_trie, if_inet6)");
                lines.extend(n.addrs.iter().map(|(d, a, l)| Line::styled(format!("{a}/{l} dev {d}"), Style::new().fg(p::info()))));
                section(&mut lines, "routes, main table (/proc/<pid>/net/route, ipv6_route)");
                lines.extend(n.routes.iter().map(|r| Line::styled(r.clone(), Style::new().fg(p::info()))));
                if !n.arp.is_empty() {
                    section(&mut lines, "ARP (/proc/<pid>/net/arp)");
                    lines.extend(n.arp.iter().map(|r| Line::styled(r.clone(), Style::new().fg(p::info()))));
                }
            }
        }
    }
    let probes: Vec<&Run> = runs.iter().filter(|r| r.target().is_some() && r.target() == h.addr).collect();
    for r in probes.iter().take(3) {
        section(&mut lines, &format!("run {} {} ({})", r.id, r.label(), r.state()));
        lines.extend(r.hops().iter().map(|hp| Line::styled(r.hop_line(hp), Style::new().fg(p::fg()))));
    }
    if !h.flows.is_empty() {
        section(&mut lines, "flows to it or through it");
        for id in &h.flows {
            if let Some(fl) = w.flows.iter().find(|x| x.id == *id) {
                lines.push(Line::raw(short_flow(fl, names)));
            }
        }
    }
    lines
}

pub fn draw_hosts(f: &mut Frame, area: Rect, app: &mut App) {
    let [a, b, c] = panes(area, app.hosts_focus, app.profile, [24, 46, 30]);
    let scopes = app.host_scopes();
    app.hscope_cur.clamp(scopes.len());
    if let Some(r) = a {
        let rows: Vec<(String, ratatui::style::Color)> = scopes.iter().map(|(_, l, n)| (format!("{l} {n}"), if *n > 0 { p::fg() } else { p::muted() })).collect();
        let w = r.width.saturating_sub(2) as usize;
        let rows: Vec<_> = rows.into_iter().map(|(t, c)| (trunc(&t, w), c)).collect();
        list(f, r, format!("scopes {}", scopes.len()), app.hosts_focus == 0, &rows, &mut app.hscope_cur);
    }
    let Some((scope, label, _)) = scopes.get(app.hscope_cur.pos).cloned() else { return };
    let hosts = app.hosts_in(&scope);
    app.host_cur.clamp(hosts.len());
    if let Some(r) = b {
        let w = r.width.saturating_sub(2) as usize;
        let rows: Vec<(String, ratatui::style::Color)> = hosts.iter().map(|h| (host_row(&scope, h, w), if h.flows.is_empty() { p::fg() } else { p::fg_bright() })).collect();
        let blk_title = format!("{label} · {} hosts", hosts.len());
        if rows.is_empty() {
            let blk = block(blk_title, app.hosts_focus == 1);
            let inner = blk.inner(r);
            blk.render(r, f.buffer_mut());
            let msg = match (&scope, app.world.as_ref().map(|w| &w.tailnet)) {
                (HostScope::Lan(_), _) => "no neighbours yet: s sweeps this link (ARP and NDP), m browses mDNS".to_string(),
                (HostScope::Tailnet, Some(Err(e))) => e.clone(),
                _ => "none".into(),
            };
            f.buffer_mut().set_string(inner.x, inner.y, trunc(&msg, inner.width as usize), Style::new().fg(p::muted()));
        } else {
            list(f, r, blk_title, app.hosts_focus == 1, &rows, &mut app.host_cur);
        }
    }
    if let Some(r) = c {
        let h = hosts.get(app.host_cur.pos).cloned();
        let title = h.as_ref().map(|h| h.addr.map(|a| a.to_string()).or(h.names.first().cloned()).unwrap_or_default()).unwrap_or_else(|| "host".into());
        let lines = h.map(|h| host_lines(app, &scope, &h)).unwrap_or_default();
        scroll_text(f, r, title, app.hosts_focus == 2, lines, &mut app.host_detail_cur);
    }
}

// ---- Probes ---------------------------------------------------------------------------------

fn run_row(r: &Run) -> String {
    let t = chrono::DateTime::<Local>::from(r.started).format("%H:%M:%S");
    let tail = match r.kind {
        Kind::Probe { .. } => match r.dest_ttl {
            Some(d) => format!("reached at hop {d}"),
            None if r.finished.is_some() => "destination silent".into(),
            None => String::new(),
        },
        _ => format!("{} found", r.found.len()),
    };
    format!("{t} #{} {}  {}  sent {} got {}  {tail}", r.id, r.label(), r.state(), r.sent.len(), r.got.len())
}

fn found_row(r: &Run, i: usize) -> String {
    let f = &r.found[i];
    format!(
        "{} {} {} {}",
        pad(&f.addr.map(|a| a.to_string()).unwrap_or_default(), 26),
        pad(f.mac.as_deref().unwrap_or("-"), 17),
        pad(&ms(f.rtt), 11),
        f.names.iter().chain(&f.services).cloned().collect::<Vec<_>>().join(", ")
    )
}

fn row_lines(r: &Run, pos: usize) -> Vec<Line<'static>> {
    let mut lines = vec![];
    match r.kind {
        Kind::Probe { .. } => {
            let hops = r.hops();
            let Some(h) = hops.get(pos) else { return lines };
            lines.push(Line::styled(r.hop_line(h), Style::new().fg(p::fg_bright())));
            for (k, t) in h.tries.iter().enumerate() {
                section(&mut lines, &format!("probe {} of TTL {}, sent", k + 1, h.ttl));
                if let Some(s) = r.sent.get(t.sent) {
                    lines.push(Line::styled(hms(s.at), Style::new().fg(p::subtle())));
                    lines.extend(packet_lines(s));
                }
                match t.reply.and_then(|i| r.got.get(i)) {
                    Some(g) => {
                        section(&mut lines, &format!("reply: {} from {} after {}", g.summary, g.peer, ms(g.rtt)));
                        if let Some(n) = r.names.get(&g.peer) {
                            lines.extend(kv_lines(&[("PTR".into(), match n {
                                Ok(n) => n.clone(),
                                Err(e) => format!("none ({e})"),
                            })]));
                        }
                        lines.push(Line::styled(hms(g.at), Style::new().fg(p::subtle())));
                        lines.extend(packet_lines(g));
                    }
                    None => lines.push(Line::styled("no reply", Style::new().fg(p::muted()))),
                }
            }
        }
        _ => {
            let Some(f) = r.found.get(pos) else { return lines };
            lines.push(Line::styled(found_row(r, pos), Style::new().fg(p::fg_bright())));
            for g in f.replies.iter().filter_map(|i| r.got.get(*i)) {
                section(&mut lines, &g.summary);
                lines.push(Line::styled(format!("{} rtt {}", hms(g.at), ms(g.rtt)), Style::new().fg(p::subtle())));
                lines.extend(packet_lines(g));
            }
        }
    }
    lines
}

pub fn draw_probes(f: &mut Frame, area: Rect, app: &mut App) {
    let active = app.active.clone();
    active.with_all(|runs| draw_probes_with(f, area, app, runs));
}

fn draw_probes_with(f: &mut Frame, area: Rect, app: &mut App, runs: &[Run]) {
    let [a, b, c] = panes(area, app.runs_focus, app.profile, [30, 40, 30]);
    let pos = app.run_pos(runs);
    if let Some(r) = a {
        let rows: Vec<(String, ratatui::style::Color)> = runs
            .iter()
            .map(|r| (run_row(r), if r.error.is_some() { p::warn() } else if r.finished.is_none() { p::info() } else { p::fg() }))
            .collect();
        if rows.is_empty() {
            let blk = block("runs 0", app.runs_focus == 0);
            let inner = blk.inner(r);
            blk.render(r, f.buffer_mut());
            let msg = "nothing sent yet: p probes a flow (Flows) or a host (Hosts), s and m sweep a LAN (Hosts)";
            Paragraph::new(msg).wrap(Wrap { trim: false }).style(Style::new().fg(p::muted())).render(inner, f.buffer_mut());
        } else {
            list(f, r, format!("runs {}", runs.len()), app.runs_focus == 0, &rows, &mut app.run_cur);
        }
    }
    let Some(run) = runs.get(pos) else { return };
    let rows = App::run_rows(run);
    app.hop_cur.clamp(rows);
    if let Some(r) = b {
        let mut facts = vec![("state".to_string(), run.state()), ("started".into(), hms(run.started)), ("trace id".into(), run.trace_id.clone())];
        if let Some(fl) = run.flow
            && let Some(w) = &app.world
            && let Some(x) = w.flows.iter().find(|x| x.id == fl)
        {
            facts.push(("flow".into(), short_flow(x, &w.snap.names())));
        }
        facts.extend(run.facts.clone());
        if let Some(d) = run.kind.dev() {
            facts.push(("device".into(), d.to_string()));
        }
        let fh = (facts.len() as u16 + 2).min(r.height / 2);
        let [top, rest] = Layout::vertical([Constraint::Length(fh), Constraint::Min(0)]).areas(r);
        let blk = block(format!("run {} {}", run.id, run.label()), false);
        let inner = blk.inner(top);
        blk.render(top, f.buffer_mut());
        Paragraph::new(kv_lines(&facts)).wrap(Wrap { trim: false }).style(crate::ui::base()).render(inner, f.buffer_mut());
        let w = rest.width.saturating_sub(2) as usize;
        let (title, lines): (String, Vec<(String, ratatui::style::Color)>) = match run.kind {
            Kind::Probe { .. } => (
                format!("hops {}", rows),
                run.hops()
                    .iter()
                    .map(|h| (trunc(&run.hop_line(h), w), if run.dest_ttl == Some(h.ttl) { p::ok() } else if h.tries.iter().all(|t| t.reply.is_none()) { p::muted() } else { p::fg() }))
                    .collect(),
            ),
            _ => (format!("found {}", rows), (0..rows).map(|i| (trunc(&found_row(run, i), w), p::fg())).collect()),
        };
        list(f, rest, title, app.runs_focus == 1, &lines, &mut app.hop_cur);
    }
    if let Some(r) = c {
        let lines = row_lines(run, app.hop_cur.pos);
        let names = app.world.as_ref().map(|w| w.snap.names()).unwrap_or_default();
        let title = match &run.kind {
            Kind::Probe { .. } => run.hops().get(app.hop_cur.pos).map(|h| format!("hop {}", h.ttl)).unwrap_or_else(|| "hop".into()),
            Kind::Arp { ifindex, .. } | Kind::Ndp { ifindex, .. } | Kind::Mdns { ifindex, .. } => format!("host on {}", ifname(&names, *ifindex)),
        };
        scroll_text(f, r, title, app.runs_focus == 2, lines, &mut app.hop_detail_cur);
    }
}

// ---- Kernel ---------------------------------------------------------------------------------

/// The stages a trace adds to a flow's trail: every event of the newest traced packet going
/// `dir` (one sk_buff, in the order the kernel ran them).
pub fn kernel_stages(t: &Trace, dir: Dir) -> Vec<Stage> {
    let want = if dir == Dir::Out { 0 } else { 1 };
    let Some(last) = t.events.iter().rev().find(|e| e.common().dir == want) else { return vec![] };
    let (skb, at) = (last.common().skb, last.common().at);
    let mut evs: Vec<&KEvent> = t
        .events
        .iter()
        .rev()
        .take(256)
        .filter(|e| e.common().skb == skb && e.common().dir == want && at.duration_since(e.common().at).is_ok_and(|d| d.as_secs() < 1))
        .collect();
    evs.reverse();
    evs.into_iter().map(|e| kernel_stage(t, e)).collect()
}

fn kernel_stage(t: &Trace, e: &KEvent) -> Stage {
    let n = e.common().n;
    match e {
        KEvent::Chain(c) => {
            let verdict = crate::kernel::verdict_name(c.verdict);
            let mark = if c.verdict & 0xff == 1 { Mark::Match } else { Mark::Stop };
            Stage {
                kind: "nft",
                title: format!("nft {}", crate::kernel::hook_name(c.pf, c.hook)),
                result: format!("{} {}/{} → {verdict}", crate::kernel::family_name(c.pf), c.table, c.chain),
                mark,
                raw: c.exprs.iter().map(|x| x.line()).collect(),
                fields: vec![
                    ("seen".into(), hms(c.c.at)),
                    ("base chain policy".into(), c.policy_name()),
                    ("expressions reached".into(), c.exprs.len().to_string()),
                    ("trace".into(), format!("{} (kernel, nft_do_chain)", t.id)),
                ],
                refs: vec!["nft(8)", "include/net/netfilter/nf_tables.h", "net/netfilter/nf_tables_core.c"],
                subject: Subject::Kernel(t.id, n),
            }
        }
        KEvent::Drop(d) => Stage {
            kind: "drop",
            title: "dropped".into(),
            result: format!("{} at {}", d.reason_name, d.location),
            mark: Mark::Stop,
            raw: d.stack.clone(),
            fields: vec![("seen".into(), hms(d.c.at)), ("reason".into(), format!("{} ({})", d.reason_name, d.reason)), ("trace".into(), format!("{} (kernel, skb:kfree_skb)", t.id))],
            refs: vec!["include/net/dropreason-core.h", "net/core/skbuff.c"],
            subject: Subject::Kernel(t.id, n),
        },
    }
}

fn kev_color(e: &KEvent) -> ratatui::style::Color {
    match e {
        KEvent::Drop(_) => p::error(),
        KEvent::Chain(c) if c.verdict & 0xff == 1 => p::fg(),
        KEvent::Chain(_) => p::warn(),
    }
}

fn kev_lines(e: &KEvent, names: &crate::model::Names) -> Vec<Line<'static>> {
    let c = e.common();
    let dev = |i: u32| if i == 0 { "-".to_string() } else { ifname(names, i) };
    let mut facts: Vec<(String, String)> = vec![("seen".into(), hms(c.at)), ("direction".into(), if c.dir == 0 { "out".into() } else { "in".into() })];
    let mut lines = vec![];
    match e {
        KEvent::Chain(x) => {
            facts.extend([
                ("hook".into(), crate::kernel::hook_name(x.pf, x.hook)),
                ("family".into(), format!("{} (NFPROTO {})", crate::kernel::family_name(x.pf), x.pf)),
                ("table".into(), x.table.clone()),
                ("base chain".into(), x.chain.clone()),
                ("returned".into(), format!("{} ({})", crate::kernel::verdict_name(x.verdict), x.verdict)),
                ("base chain policy".into(), x.policy_name()),
                ("in / out device".into(), format!("{} / {}", dev(x.in_if), dev(x.out_if))),
                ("nested in".into(), format!("{} other chain runs on this task", x.depth)),
                ("run".into(), format!("{:#x} (cpu << 48 | count)", x.seq)),
            ]);
        }
        KEvent::Drop(x) => {
            facts.extend([("reason".into(), format!("{} (enum skb_drop_reason {})", x.reason_name, x.reason)), ("dropped at".into(), x.location.clone())]);
        }
    }
    facts.extend([
        ("device (skb->dev)".into(), dev(c.ifindex)),
        ("length (skb->len)".into(), c.len.to_string()),
        ("cpu".into(), c.cpu.to_string()),
        ("task".into(), format!("pid {} tid {}", c.pid, c.tid)),
        ("sk_buff".into(), format!("{:#x}", c.skb)),
    ]);
    lines.extend(kv_lines(&facts));
    match e {
        KEvent::Chain(x) => {
            section(&mut lines, &format!("expressions reached {}", x.exprs.len()));
            if x.exprs.is_empty() {
                lines.push(Line::styled("none of the probed eval functions ran (inlined comparisons and payload loads aren't probed)", Style::new().fg(p::muted())));
            }
            for ex in &x.exprs {
                let fg = if ex.code.is_some() { p::fg_bright() } else { p::fg() };
                lines.push(Line::styled(ex.line(), Style::new().fg(fg)));
            }
            section(&mut lines, "rules");
            lines.push(Line::raw(format!("nft -a list chain {}", x.path())));
            for ch in x.exprs.iter().map(|e| e.chain.as_str()).filter(|c| !c.is_empty() && *c != x.chain) {
                let l = format!("nft -a list chain {} {} {ch}", crate::kernel::family_name(x.pf), x.table);
                if !lines.iter().any(|x| x.to_string() == l) {
                    lines.push(Line::raw(l));
                }
            }
        }
        KEvent::Drop(x) => {
            section(&mut lines, &format!("kernel stack {}", x.stack.len()));
            lines.extend(x.stack.iter().map(|f| Line::raw(f.clone())));
        }
    }
    section(&mut lines, &format!("packet ({} of {} bytes, from the network header)", c.pkt.bytes.len(), c.len));
    if c.pkt.bytes.is_empty() {
        lines.push(Line::styled("not read", Style::new().fg(p::muted())));
    } else {
        lines.extend(packet_lines(&c.pkt));
    }
    section(&mut lines, "sources");
    let refs: &[&str] = match e {
        KEvent::Chain(_) => &["kprobe and kretprobe on nft_do_chain, kprobes on the expression eval functions", "nft(8), include/net/netfilter/nf_tables.h, net/netfilter/nf_tables_core.c"],
        KEvent::Drop(_) => &["raw tracepoint skb:kfree_skb", "include/net/dropreason-core.h, net/core/skbuff.c"],
    };
    lines.extend(refs.iter().map(|r| Line::styled(r.to_string(), Style::new().fg(p::subtle()))));
    lines
}

pub fn draw_kernel(f: &mut Frame, area: Rect, app: &mut App) {
    let kernel = app.kernel.clone();
    // Before taking the lock: facts() takes it too, and std's Mutex isn't reentrant.
    let kfacts = kernel.facts();
    kernel.with_all(|ts| draw_kernel_with(f, area, app, ts, &kfacts));
}

fn draw_kernel_with(f: &mut Frame, area: Rect, app: &mut App, ts: &[Trace], kfacts: &[(String, String)]) {
    let [a, b, c] = panes(area, app.kern_focus, app.profile, [26, 44, 30]);
    let pos = app.ktrace_pos(ts);
    if let Some(r) = a {
        if ts.is_empty() {
            let blk = block("traces 0", app.kern_focus == 0);
            let inner = blk.inner(r);
            blk.render(r, f.buffer_mut());
            let mut msg = vec![Line::styled("nothing traced yet: b on a flow (Flows) traces its packets in the kernel", Style::new().fg(p::muted())), Line::raw("")];
            msg.extend(kv_lines(kfacts));
            Paragraph::new(msg).wrap(Wrap { trim: false }).render(inner, f.buffer_mut());
        } else {
            let rows: Vec<(String, ratatui::style::Color)> = ts.iter().map(|t| (t.row(), if t.running() { p::info() } else { p::fg() })).collect();
            list(f, r, format!("traces {}", ts.len()), app.kern_focus == 0, &rows, &mut app.ktrace_cur);
        }
    }
    let Some(t) = ts.get(pos) else { return };
    let epos = app.kev_pos(t);
    if let Some(r) = b {
        let mut facts = vec![
            ("state".to_string(), if t.running() { "tracing".to_string() } else { format!("stopped {}", t.stopped.map(hms).unwrap_or_default()) }),
            ("started".into(), hms(t.started)),
            ("trace id".into(), t.trace_id.clone()),
            ("events".into(), format!("{} ({} chain runs, {} drops; {} kept)", t.total, t.chains, t.drops, t.events.len())),
        ];
        for s in &t.slots {
            facts.push(("matches".into(), slot_text(s)));
        }
        facts.extend(kfacts.iter().cloned());
        let fh = (facts.len() as u16 + 2).min(r.height / 2);
        let [top, rest] = Layout::vertical([Constraint::Length(fh), Constraint::Min(0)]).areas(r);
        let blk = block(format!("trace {} {}", t.id, t.label), false);
        let inner = blk.inner(top);
        blk.render(top, f.buffer_mut());
        Paragraph::new(kv_lines(&facts)).wrap(Wrap { trim: false }).style(crate::ui::base()).render(inner, f.buffer_mut());
        let w = rest.width.saturating_sub(2) as usize;
        let rows: Vec<(String, ratatui::style::Color)> = t.events.iter().map(|e| (trunc(&e.line(), w), kev_color(e))).collect();
        let title = if app.sel_kev.is_none() { format!("events {} (following)", rows.len()) } else { format!("events {}", rows.len()) };
        list(f, rest, title, app.kern_focus == 1, &rows, &mut app.kev_cur);
    }
    if let Some(r) = c {
        let names = app.world.as_ref().map(|w| w.snap.names()).unwrap_or_default();
        let (title, lines) = match t.events.get(epos) {
            Some(e) => (format!("event {}", e.common().n), kev_lines(e, &names)),
            None => ("event".into(), vec![Line::styled(if t.running() { "waiting for a matching packet" } else { "no events" }, Style::new().fg(p::muted()))]),
        };
        scroll_text(f, r, title, app.kern_focus == 2, lines, &mut app.kev_detail_cur);
    }
}

fn slot_text(s: &netpath_common::Slot) -> String {
    let addr = |a: &[u8; 16], port: u16| {
        let ip = if *a == [0; 16] { "*".to_string() } else { std::net::Ipv6Addr::from(*a).to_canonical().to_string() };
        if port == 0 { ip } else { format!("{ip}:{port}") }
    };
    let proto = match s.proto {
        0 => "any".to_string(),
        6 => "tcp".into(),
        17 => "udp".into(),
        1 => "icmp".into(),
        58 => "icmpv6".into(),
        x => format!("proto {x}"),
    };
    format!("{proto} {} ↔ {} ({} as written)", addr(&s.src, s.sport), addr(&s.dst, s.dport), if s.dir == 0 { "out" } else { "in" })
}

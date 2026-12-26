//! netpath: follow traffic through this host's network stack, in the terminal.

mod active;
mod app;
mod capture;
mod collect;
mod conntrack;
mod discover;
mod dns;
mod hosts;
mod kernel;
mod model;
mod monitor;
mod netns;
mod probe;
mod procfs;
mod raw;
mod rtnl;
mod screens;
mod sockets;
mod tailnet;
mod telemetry;
mod trail;
mod ui;

use std::{io::Write as _, time::Duration};

use futures::StreamExt;

use color_eyre::eyre::{bail, eyre, Result};

const USAGE: &str = "usage: netpath [--layout auto|small|large] [--ring PACKETS]
       netpath capture [COUNT] [--write FILE.pcap]   (COUNT packets, default 20; needs cap_net_raw)
       netpath trail DST [from SRC] [iif DEV] [oif DEV] [mark N] [uid N] [tcp|udp|icmp] [sport N] [dport N] [tos N]
       netpath probe DST [icmp | udp [PORT] | tcp PORT] [max TTL]   (needs cap_net_raw)
       netpath sweep DEV        (ARP and NDP on a device's link; ARP needs cap_net_raw)
       netpath mdns DEV         (DNS-SD browse on a device's link)
       netpath hosts            (neighbours, tailnet peers and network namespaces)
       netpath trace [--for SECS] tcp|udp|icmp|icmpv6|any ADDR [PORT]   (drops and nf_tables verdicts; needs cap_bpf and cap_perfmon)
       netpath dump
       netpath screen WIDTHxHEIGHT [KEYS]   (render one frame headlessly)";

fn mark_glyph(m: trail::Mark) -> &'static str {
    match m {
        trail::Mark::Match => "●",
        trail::Mark::Skip => "·",
        trail::Mark::Info => "○",
        trail::Mark::Stop => "■",
        trail::Mark::Mismatch => "≠",
        trail::Mark::Missing => "?",
    }
}

fn main() -> Result<()> {
    color_eyre::install()?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("trail") => {
            let _tel = telemetry::init("netpath-cli")?;
            let mut rt = rtnl::Rtnl::open()?;
            let snap = rt.snapshot(1)?;
            let words: Vec<&str> = args[1..].iter().map(String::as_str).collect();
            let mut q = trail::parse_query(&words, &snap).map_err(|e| eyre!("{e}\n{USAGE}"))?;
            if !words.contains(&"uid") {
                q.uid = unsafe { libc::getuid() };
            }
            let names = snap.names();
            let span = tracing::info_span!("action", action = "trail", trace_id = %telemetry::new_trace_id());
            let t = span.in_scope(|| trail::trace(&snap, &mut rt, &q));
            let mut out = format!("{}\n", q.describe(&names));
            for st in &t.stages {
                out += &format!("{} {:<18} {}\n", mark_glyph(st.mark), st.title, st.result);
                for r in &st.raw {
                    out += &format!("      {r}\n");
                }
            }
            emit(&out);
            Ok(())
        }
        Some("dump") => {
            let _tel = telemetry::init("netpath-cli")?;
            let mut rt = rtnl::Rtnl::open()?;
            let s = rt.snapshot(1)?;
            let n = s.names();
            s.links.values().for_each(|l| println!("{}", l.ip_line(&n)));
            s.addrs.iter().for_each(|a| println!("{}", a.ip_line(&n)));
            s.rules.iter().for_each(|r| println!("{}", r.ip_line(&s.tables)));
            s.routes.iter().for_each(|r| println!("{}", r.ip_line(&n, &s.tables)));
            s.neighs.iter().for_each(|r| println!("{}", r.ip_line(&n)));
            s.qdiscs.iter().for_each(|r| println!("{}", r.ip_line(&n)));
            let mut sd = sockets::SockDiag::open()?;
            let owners = procfs::socket_owners();
            for k in sd.all()? {
                let who = owners.by_inode.get(&k.inode).map(|p| format!("{}({})", p.comm, p.pid)).unwrap_or_else(|| format!("uid {}", k.uid));
                println!("{} {:<11} {:<45} {:<45} mark={:?} {who}", k.proto.name(), k.state, k.local, k.remote.map(|r| r.to_string()).unwrap_or("*".into()), k.mark);
            }
            match conntrack::Conntrack::open() {
                Ok(mut c) => match c.dump() {
                    Ok(es) => es.iter().for_each(|e| println!("{}", e.line())),
                    Err(e) => println!("conntrack: {}", conntrack::unavailable_reason(&e)),
                },
                Err(e) => println!("conntrack: {e}"),
            }
            println!("caps: {}  procs unreadable: {}/{}", procfs::Caps::current().summary(), owners.unreadable, owners.scanned);
            Ok(())
        }
        Some("capture") => capture_cli(&args[1..]),
        Some("probe") => probe_cli(&args[1..]),
        Some("sweep") => sweep_cli(&args[1..], false),
        Some("mdns") => sweep_cli(&args[1..], true),
        Some("hosts") => hosts_cli(),
        Some("trace") => trace_cli(&args[1..]),
        Some("screen") => screen(&args[1..]),
        Some("-h") | Some("--help") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => tui(&args),
    }
}

/// Render one frame headlessly after replaying keys: `netpath screen 200x50 "2i n"`. Each
/// character is a key press; `⏎` is Enter, `⎋` Esc, `⇥` Tab, and `⏸` waits a second (one
/// collector cycle), for probes and sweeps to finish.
fn screen(args: &[String]) -> Result<()> {
    use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
    let size = args.first().map(String::as_str).unwrap_or("200x50");
    let (w, h) = size.split_once('x').ok_or_else(|| eyre!("size is WIDTHxHEIGHT"))?;
    let (w, h): (u16, u16) = (w.parse()?, h.parse()?);
    let keys = args.get(1).cloned().unwrap_or_default();
    let tel = telemetry::init("netpath-cli")?;
    let caps = procfs::Caps::current();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let (ui_tx, mut ui_rx) = tokio::sync::mpsc::unbounded_channel();
        let collector = collect::spawn(ui_tx.clone(), caps);
        let mut app = app::App::new(collector, tel.status.clone(), tel.flow.clone(), app::Profile::Auto, capture::DEFAULT_RING);
        // Two samples, so rates have a delta.
        for _ in 0..2 {
            app.tick();
            loop {
                let m = ui_rx.recv().await.ok_or_else(|| eyre!("collector stopped"))?;
                let world = matches!(m, collect::Msg::World(_));
                app.on_msg(m);
                if world {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        for c in keys.chars() {
            if c == '⏸' {
                tokio::time::sleep(Duration::from_millis(1000)).await;
                app.tick();
                tokio::time::sleep(Duration::from_millis(100)).await;
                while let Ok(m) = ui_rx.try_recv() {
                    app.on_msg(m);
                }
                continue;
            }
            let code = match c {
                '⏎' => KeyCode::Enter,
                '⎋' => KeyCode::Esc,
                '⇥' => KeyCode::Tab,
                c => KeyCode::Char(c),
            };
            app.on_event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
            while let Ok(m) = ui_rx.try_recv() {
                app.on_msg(m);
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        while let Ok(m) = ui_rx.try_recv() {
            app.on_msg(m);
        }
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h))?;
        term.draw(|f| ui::draw(f, &mut app))?;
        let buf = term.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out += buf[(x, y)].symbol();
            }
            out += "\n";
        }
        emit(&out);
        Ok::<_, color_eyre::Report>(())
    })
}

/// Print COUNT packets as they arrive, tcpdump style, and optionally save them as a pcap.
fn capture_cli(args: &[String]) -> Result<()> {
    let _tel = telemetry::init("netpath-cli")?;
    let (mut count, mut write) = (20usize, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--write" => write = Some(std::path::PathBuf::from(it.next().ok_or_else(|| eyre!("--write needs a file"))?)),
            n => count = n.parse().map_err(|_| eyre!("COUNT is a number, not {n:?}\n{USAGE}"))?,
        }
    }
    let names = rtnl::Rtnl::open()?.snapshot(1)?.names();
    // A full-size ring, so a burst between two reads can't push out packets not yet printed.
    let mut cap = capture::Capture::new(capture::DEFAULT_RING);
    cap.start().map_err(|e| eyre!(e))?;
    let mut printed = 0u64;
    while printed < count as u64 {
        std::thread::sleep(Duration::from_millis(50));
        let g = cap.ring.lock().map_err(|_| eyre!("capture ring poisoned"))?;
        if let Some(e) = &g.error {
            bail!("capture failed: {e}");
        }
        let from = printed;
        for p in g.packets.iter().filter(|p| p.n > from).take(count - printed as usize) {
            let at = chrono::DateTime::<chrono::Local>::from(p.at).format("%H:%M:%S%.6f");
            emit(&format!("{at} {} {:<3} {}\n", model::ifname(&names, p.ifindex), capture::pkttype_name(p.pkttype), capture::decode(p).summary));
            printed = p.n;
        }
    }
    cap.stop();
    if let Some(path) = write {
        let g = cap.ring.lock().map_err(|_| eyre!("capture ring poisoned"))?;
        let pk: Vec<&capture::Packet> = g.packets.iter().take(count).collect();
        capture::write_pcap(&path, &pk)?;
        eprintln!("wrote {} packets to {}", pk.len(), path.display());
    }
    Ok(())
}

/// Probe a destination and print the hops, traceroute style.
fn probe_cli(args: &[String]) -> Result<()> {
    let _tel = telemetry::init("netpath-cli")?;
    let dst = args.first().ok_or_else(|| eyre!("probe needs a destination\n{USAGE}"))?;
    let dst: std::net::IpAddr = match dst.parse() {
        Ok(a) => a,
        Err(_) => std::net::ToSocketAddrs::to_socket_addrs(&(dst.as_str(), 0))
            .map_err(|e| eyre!("resolving {dst}: {e}"))?
            .map(|s| s.ip())
            .min_by_key(|a| a.is_ipv6())
            .ok_or_else(|| eyre!("{dst} has no addresses"))?,
    };
    let words = if args.len() > 1 { args[1..].join(" ") } else { "icmp".into() };
    let (method, max_ttl) = active::Method::parse(&words).map_err(|e| eyre!("{e}\n{USAGE}"))?;
    let act = active::Active::default();
    let id = act.launch(active::Kind::Probe { dst, method, max_ttl, mark: 0, src: None }, None, telemetry::new_trace_id());
    let r = act.join(id).ok_or_else(|| eyre!("the probe run vanished"))?;
    emit(&format!("{}\n", r.label()));
    for (k, v) in &r.facts {
        emit(&format!("  {k}: {v}\n"));
    }
    for h in r.hops() {
        emit(&format!("{}\n", r.hop_line(&h)));
    }
    if let Some(e) = r.error {
        bail!(e);
    }
    Ok(())
}

/// Trace packets to or from one address in the kernel for a while, printing each event as it
/// arrives: nf_tables chain runs with their verdicts and the expressions reached, and drops.
fn trace_cli(args: &[String]) -> Result<()> {
    let _tel = telemetry::init("netpath-cli")?;
    let mut secs = 10u64;
    let mut words: Vec<&str> = vec![];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--for" {
            secs = it.next().and_then(|s| s.parse().ok()).ok_or_else(|| eyre!("--for needs a number of seconds\n{USAGE}"))?;
        } else {
            words.push(a);
        }
    }
    let proto = match words.first().copied() {
        Some("tcp") => 6,
        Some("udp") => 17,
        Some("icmp") => 1,
        Some("icmpv6") => 58,
        Some("any") => 0,
        _ => bail!("trace needs a protocol: tcp, udp, icmp, icmpv6 or any\n{USAGE}"),
    };
    let addr: std::net::IpAddr = words.get(1).ok_or_else(|| eyre!("trace needs an address\n{USAGE}"))?.parse().map_err(|e| eyre!("address: {e}"))?;
    let port: Option<u16> = words.get(2).map(|p| p.parse()).transpose().map_err(|e| eyre!("port: {e}"))?;
    let k = kernel::Kernel::default();
    let label = words.join(" ");
    let id = k.start(label.clone(), None, vec![kernel::slot(proto, None, None, Some(addr), port, 0)], telemetry::new_trace_id()).map_err(|e| eyre!(e))?;
    emit(&format!("tracing {label} for {secs} s\n"));
    for (key, v) in k.facts() {
        emit(&format!("  {key}: {v}\n"));
    }
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut last = 0;
    while std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let new: Vec<(u64, Vec<String>)> = k.with_all(|ts| {
            ts.iter().find(|t| t.id == id).map(|t| t.events.iter().filter(|e| e.common().n > last).map(|e| (e.common().n, e.text_lines())).collect()).unwrap_or_default()
        });
        for (n, lines) in new {
            last = n;
            for l in lines {
                emit(&format!("{l}\n"));
            }
        }
    }
    let (chains, drops) = k.with_all(|ts| ts.iter().find(|t| t.id == id).map(|t| (t.chains, t.drops)).unwrap_or_default());
    k.stop(id);
    emit(&format!("{chains} chain runs, {drops} drops\n"));
    Ok(())
}

/// Sweep (ARP + NDP) or browse (mDNS) one device's link and print what answered.
fn sweep_cli(args: &[String], mdns: bool) -> Result<()> {
    let _tel = telemetry::init("netpath-cli")?;
    let dev = args.first().ok_or_else(|| eyre!("which device?\n{USAGE}"))?;
    let snap = rtnl::Rtnl::open()?.snapshot(1)?;
    let link = snap.link_by_name(dev).ok_or_else(|| eyre!("no device {dev}"))?;
    let act = active::Active::default();
    let tid = telemetry::new_trace_id();
    let mut ids = vec![];
    let v4: Vec<(std::net::Ipv4Addr, u8)> = snap.addrs.iter().filter(|a| a.ifindex == link.index && a.scope == 0).filter_map(|a| if let std::net::IpAddr::V4(v) = a.prefix.addr { Some((v, a.prefix.len)) } else { None }).collect();
    if mdns {
        ids.push(act.launch(active::Kind::Mdns { dev: dev.clone(), ifindex: link.index }, None, tid));
    } else {
        let mac: Option<[u8; 6]> = link.mac.as_deref().and_then(|m| m.split(':').map(|x| u8::from_str_radix(x, 16).ok()).collect::<Option<Vec<u8>>>()).and_then(|v| v.try_into().ok());
        for (src, prefix) in v4 {
            if let Some(mac) = mac {
                ids.push(act.launch(active::Kind::Arp { dev: dev.clone(), ifindex: link.index, src, prefix, mac }, None, tid.clone()));
            }
        }
        if snap.addrs.iter().any(|a| a.ifindex == link.index && a.prefix.addr.is_ipv6()) {
            ids.push(act.launch(active::Kind::Ndp { dev: dev.clone(), ifindex: link.index }, None, tid.clone()));
        }
    }
    let mut failed = None;
    for id in ids {
        let Some(r) = act.join(id) else { continue };
        emit(&format!("{} ({}): sent {}, got {}\n", r.label(), r.state(), r.sent.len(), r.got.len()));
        for f in &r.found {
            let rtt = f.rtt.map(|d| format!("{:.3} ms", d.as_secs_f64() * 1000.0)).unwrap_or_default();
            emit(&format!("  {:<26} {:<17} {:>11}  {}\n", f.addr.map(|a| a.to_string()).unwrap_or_default(), f.mac.as_deref().unwrap_or("-"), rtt, f.names.iter().chain(&f.services).cloned().collect::<Vec<_>>().join(", ")));
        }
        if let Some(e) = r.error {
            failed = Some(e);
        }
    }
    if let Some(e) = failed {
        bail!(e);
    }
    Ok(())
}

fn hosts_cli() -> Result<()> {
    let _tel = telemetry::init("netpath-cli")?;
    let mut rt = rtnl::Rtnl::open()?;
    let s = rt.snapshot(1)?;
    let n = s.names();
    s.neighs.iter().for_each(|x| println!("{}", x.ip_line(&n)));
    match tailnet::status() {
        Ok(t) => {
            println!("tailnet {} ({}), via {}", t.tailnet, t.backend, t.socket);
            for p in std::iter::once(&t.me).chain(&t.peers) {
                let ips: Vec<String> = p.ips.iter().map(|i| i.to_string()).collect();
                println!("  {:<20} {:<40} {:<8} {}", p.host, ips.join(" "), match p.online { Some(true) => "online", Some(false) => "offline", None => "?" }, p.path());
            }
        }
        Err(e) => println!("tailnet: {e}"),
    }
    let scan = netns::scan(|pid| rt.nsid_of_pid(pid).ok().flatten());
    println!("network namespaces: {} (processes unreadable: {}/{})", scan.namespaces.len(), scan.unreadable, scan.scanned);
    for ns in &scan.namespaces {
        let devs: Vec<String> = ns.ifaces.iter().map(|i| i.name.clone()).collect();
        let addrs: Vec<String> = ns.addrs.iter().map(|(d, a, l)| format!("{a}/{l} {d}")).collect();
        println!("  net:[{}] nsid {:<4} {:<40} {:>4} procs  devs {}  {}", ns.inode, ns.nsid.map(|x| x.to_string()).unwrap_or_else(|| "-".into()), ns.title(), ns.pids.len(), devs.join(","), addrs.join(" "));
    }
    Ok(())
}

/// Print, ignoring a closed pipe (`netpath trail … | head`).
fn emit(s: &str) {
    let _ = std::io::stdout().lock().write_all(s.as_bytes());
}

fn tui(args: &[String]) -> Result<()> {
    let mut profile = app::Profile::Auto;
    let mut ring = capture::DEFAULT_RING;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--layout" => profile = it.next().ok_or_else(|| eyre!("--layout needs a value"))?.parse().map_err(|e: String| eyre!(e))?,
            "--ring" => ring = it.next().ok_or_else(|| eyre!("--ring needs a packet count"))?.parse().map_err(|_| eyre!("--ring takes a packet count"))?,
            o => bail!("unknown argument {o:?}\n{USAGE}"),
        }
    }
    let tel = telemetry::init("netpath")?;
    // Live theme reload; palette logs why if it cannot watch, and the theme stays as loaded.
    let _theme_watch = palette::watch().ok();
    let caps = procfs::Caps::current();
    tracing::info!(caps = %caps.summary(), ?profile, "starting the TUI");
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let mut terminal = ratatui::init();
    let r = rt.block_on(run(&mut terminal, tel, caps, profile, ring));
    ratatui::restore();
    match &r {
        Ok(()) => tracing::info!("netpath exited"),
        Err(e) => tracing::error!(error = ?e, "netpath exited with error"),
    }
    r
}

async fn run(terminal: &mut ratatui::DefaultTerminal, tel: telemetry::Telemetry, caps: procfs::Caps, profile: app::Profile, ring: usize) -> Result<()> {
    let (ui_tx, mut ui_rx) = tokio::sync::mpsc::unbounded_channel();
    let collector = collect::spawn(ui_tx.clone(), caps);
    monitor::spawn(ui_tx, collector.clone());
    let mut app = app::App::new(collector, tel.status.clone(), tel.flow.clone(), profile, ring);
    app.tick();
    let mut events = crossterm::event::EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.tick().await;
    // Redraw at least this often, so the telemetry view and clock move between samples.
    let mut frame = tokio::time::interval(Duration::from_millis(250));
    loop {
        terminal.draw(|f| ui::draw(f, &mut app))?;
        tokio::select! {
            ev = events.next() => match ev {
                Some(Ok(ev)) => app.on_event(ev),
                Some(Err(e)) => return Err(e.into()),
                None => break,
            },
            Some(m) = ui_rx.recv() => {
                app.on_msg(m);
                while let Ok(m) = ui_rx.try_recv() {
                    app.on_msg(m);
                }
            }
            _ = tick.tick() => app.tick(),
            _ = frame.tick() => {}
        }
        if app.quit {
            break;
        }
    }
    // Detach the eBPF programs before the logs close, so their teardown is logged.
    app.kernel.stop_all();
    drop(tel);
    Ok(())
}

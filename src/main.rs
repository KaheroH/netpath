//! netpath: follow traffic through this host's network stack, in the terminal.

mod app;
mod capture;
mod collect;
mod conntrack;
mod model;
mod monitor;
mod procfs;
mod rtnl;
mod sockets;
mod telemetry;
mod trail;
mod ui;

use std::{io::Write as _, time::Duration};

use futures::StreamExt;

use color_eyre::eyre::{bail, eyre, Result};

const USAGE: &str = "usage: netpath [--layout auto|small|large] [--ring PACKETS]
       netpath capture [COUNT] [--write FILE.pcap]   (COUNT packets, default 20; needs cap_net_raw)
       netpath trail DST [from SRC] [iif DEV] [oif DEV] [mark N] [uid N] [tcp|udp|icmp] [sport N] [dport N] [tos N]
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
        Some("screen") => screen(&args[1..]),
        Some("-h") | Some("--help") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => tui(&args),
    }
}

/// Render one frame headlessly after replaying keys: `netpath screen 200x50 "2i n"`. Each
/// character is a key press; `⏎` is Enter, `⎋` Esc, `⇥` Tab.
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
    drop(tel);
    Ok(())
}

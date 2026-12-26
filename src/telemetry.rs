//! Logging: JSON lines to a daily rolling file under `$XDG_STATE_HOME/netpath/logs`, never stdout
//! (the TUI owns the terminal), plus the in-process flowmap layer for the telemetry view.
//!
//! Every user action and every collector cycle runs in a span carrying a `trace_id`. The
//! collector thread receives the ID with each command and re-enters it, so one key press can be
//! followed from the UI loop through the collector to each kernel request.

use std::{
    fmt::Write as _,
    path::PathBuf,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Local};
use color_eyre::eyre::{Context as _, Result};
use tracing::{
    field::{Field, Visit},
    Event, Level, Subscriber,
};
use tracing_appender::{
    non_blocking::WorkerGuard,
    rolling::{RollingFileAppender, Rotation},
};
use tracing_subscriber::{layer::Context, prelude::*, registry::LookupSpan, EnvFilter, Layer};

pub fn new_trace_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..16].to_string()
}

/// The last WARN or ERROR netpath itself emitted, for the status bar.
#[derive(Clone, Debug)]
pub struct StatusLine {
    pub level: Level,
    pub at: DateTime<Local>,
    pub text: String,
}

#[derive(Clone, Default)]
pub struct StatusSink(Arc<Mutex<Option<StatusLine>>>);

impl StatusSink {
    pub fn get(&self) -> Option<StatusLine> {
        self.0.lock().ok().and_then(|g| g.clone())
    }
}

struct StatusLayer {
    sink: StatusSink,
}

#[derive(Default)]
struct FlatVisitor {
    message: String,
    fields: String,
}

impl Visit for FlatVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }
}

impl<S> Layer<S> for StatusLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() > Level::WARN || !meta.target().starts_with("netpath") {
            return;
        }
        let mut v = FlatVisitor::default();
        event.record(&mut v);
        if let Ok(mut g) = self.sink.0.lock() {
            *g = Some(StatusLine { level: *meta.level(), at: Local::now(), text: format!("{}{}", v.message, v.fields) });
        }
    }
}

pub fn log_dir() -> PathBuf {
    dirs::state_dir().unwrap_or_else(|| PathBuf::from("/tmp")).join("netpath").join("logs")
}

pub struct Telemetry {
    pub _guard: WorkerGuard,
    pub flow: flowmap::Flow,
    pub status: StatusSink,
}

const DEFAULT_FILTER: &str = "info,netpath=debug";

/// Filter from `NETPATH_LOG` (EnvFilter syntax), default `info,netpath=debug`. `prefix` names the
/// log file, so a headless `netpath trail` never interleaves with an open TUI.
pub fn init(prefix: &str) -> Result<Telemetry> {
    let dir = log_dir();
    std::fs::create_dir_all(&dir).wrap_err_with(|| format!("creating log dir {}", dir.display()))?;
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(prefix)
        .filename_suffix("jsonl")
        .max_log_files(14)
        .build(&dir)
        .wrap_err("building rolling file appender")?;
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter = || EnvFilter::try_from_env("NETPATH_LOG").unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER));
    let (flow_layer, flow) = flowmap::layer(&topology());
    let status = StatusSink::default();
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(true)
                .with_writer(writer)
                .with_filter(filter()),
        )
        .with(StatusLayer { sink: status.clone() })
        // Same directives as the file layer, so the flow view shows what the log file has.
        .with(flow_layer.with_filter(filter()))
        .with(tracing_error::ErrorLayer::default())
        .init();

    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        tracing::error!(panic = %info, "panic");
        prev(info);
    }));
    tracing::info!(log_dir = %dir.display(), version = env!("CARGO_PKG_VERSION"), "telemetry initialised");
    Ok(Telemetry { _guard: guard, flow, status })
}

/// netpath's components, left to right in the direction data flows: the UI sends commands to
/// the collector, the collector reads the kernel through the API clients, and every span with a
/// `peer` field (rtnetlink, sock_diag, ctnetlink, af_packet, procfs, theme_file, tailscaled,
/// network, lan, resolver, btf, bpf) lands in the externals column.
pub fn topology() -> flowmap::Topology {
    flowmap::Topology::new("netpath")
        .column("UI")
        .node("ui", "UI loop", &["netpath::app", "netpath::ui"])
        .node("main", "main", &["netpath"])
        .column("Collector")
        .node("collector", "collector", &["netpath::collect"])
        .node("monitor", "rtnl monitor", &["netpath::monitor"])
        .node("trail", "trail engine", &["netpath::trail"])
        // Loads ~/.config/theme/palette.toml and reloads it on change; its spans carry
        // peer = "theme_file".
        .node("palette", "theme", &["palette"])
        .column("Clients")
        .node("rtnl", "rtnetlink", &["netpath::rtnl"])
        .node("sockets", "sock_diag", &["netpath::sockets"])
        // Node ids must differ from peer names: flowmap matches a peer to a node by id.
        .node("proc-reader", "procfs", &["netpath::procfs"])
        // peer = "ctnetlink" and "af_packet" are the kernel ends of these two.
        .node("conntrack", "ctnetlink", &["netpath::conntrack"])
        .node("capture", "packet capture", &["netpath::capture"])
        // peer = "tailscaled": its local API over a Unix socket.
        .node("tailnet", "tailscale local API", &["netpath::tailnet"])
        .node("netns", "namespace scan", &["netpath::netns"])
        // Runs the user starts; peer = "network" (probes), "lan" (sweeps), "resolver" (PTR).
        .node("active", "active runs", &["netpath::active"])
        .node("probe", "TTL probes", &["netpath::probe"])
        .node("discover", "LAN sweeps", &["netpath::discover"])
        // eBPF tracing: peer = "btf" (reading /sys/kernel/btf) and "bpf" (load, attach and the
        // ring buffer reader).
        .node("kernel", "eBPF tracing", &["netpath::kernel"])
        .externals("Kernel")
}

//! Facts from /proc (proc(5)): which process holds each socket inode, and this process's own
//! capabilities. Reading another user's /proc/<pid>/fd needs ptrace access (CAP_SYS_PTRACE), so
//! the scan counts the processes it could not read rather than guessing.

use std::{collections::HashMap, fs, time::Instant};

use tracing::{debug, instrument};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub comm: String,
}

#[derive(Clone, Debug, Default)]
pub struct Owners {
    pub by_inode: HashMap<u32, Proc>,
    /// Processes whose fd directory was not readable.
    pub unreadable: usize,
    pub scanned: usize,
}

/// Map socket inodes to the process that holds them. A socket shared by several processes (a
/// pre-fork server) maps to the lowest pid.
#[instrument(level = "debug", fields(peer = "procfs", scanned = tracing::field::Empty, unreadable = tracing::field::Empty, sockets = tracing::field::Empty, ms = tracing::field::Empty))]
pub fn socket_owners() -> Owners {
    let started = Instant::now();
    let mut o = Owners::default();
    let Ok(dir) = fs::read_dir("/proc") else {
        return o;
    };
    let mut pids: Vec<u32> = dir.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    pids.sort_unstable();
    for pid in pids {
        o.scanned += 1;
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            o.unreadable += 1;
            continue;
        };
        let mut comm = None;
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else { continue };
            let t = target.to_string_lossy();
            let Some(inode) = t.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')).and_then(|n| n.parse().ok()) else {
                continue;
            };
            let comm = comm.get_or_insert_with(|| {
                fs::read_to_string(format!("/proc/{pid}/comm")).map(|s| s.trim().to_string()).unwrap_or_else(|_| "?".into())
            });
            o.by_inode.entry(inode).or_insert_with(|| Proc { pid, comm: comm.clone() });
        }
    }
    let span = tracing::Span::current();
    span.record("scanned", o.scanned);
    span.record("unreadable", o.unreadable);
    span.record("sockets", o.by_inode.len());
    span.record("ms", started.elapsed().as_secs_f64() * 1000.0);
    o
}

/// The capabilities netpath's features depend on, from `CapEff` in /proc/self/status.
#[derive(Clone, Copy, Debug, Default)]
pub struct Caps {
    pub net_admin: bool,
    pub net_raw: bool,
    pub sys_ptrace: bool,
    pub bpf: bool,
    pub perfmon: bool,
}

impl Caps {
    #[instrument(level = "debug", ret)]
    pub fn current() -> Self {
        let raw = fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_string())))
            .and_then(|hex| u64::from_str_radix(&hex, 16).ok())
            .unwrap_or(0);
        let bit = |n: u32| raw & (1u64 << n) != 0;
        let c = Self { net_admin: bit(12), net_raw: bit(13), sys_ptrace: bit(19), perfmon: bit(38), bpf: bit(39) };
        debug!(cap_eff = format!("{raw:#x}"), "effective capabilities read");
        c
    }

    fn all(&self) -> [(&'static str, bool); 5] {
        [("net_admin", self.net_admin), ("net_raw", self.net_raw), ("bpf", self.bpf), ("perfmon", self.perfmon), ("sys_ptrace", self.sys_ptrace)]
    }

    /// The capabilities netpath uses that this process doesn't hold.
    pub fn missing(&self) -> Vec<&'static str> {
        self.all().iter().filter(|(_, h)| !h).map(|(n, _)| *n).collect()
    }

    /// What each capability unlocks, for the Tables screen.
    pub fn fields(&self) -> Vec<(String, String)> {
        let what = |n: &str| match n {
            "net_admin" => "socket marks, conntrack, SO_MARK on probes",
            "net_raw" => "capture, probes, ARP sweeps, the mDNS tap",
            "bpf" => "loading eBPF programs",
            "perfmon" => "attaching them to tracepoints and kprobes",
            _ => "other users' /proc/<pid>/fd and /proc/<pid>/net",
        };
        self.all().iter().map(|(n, h)| (format!("cap_{n}"), format!("{} ({})", if *h { "held" } else { "missing" }, what(n)))).collect()
    }

    /// `name+` for held, `name-` for missing, in a fixed order.
    pub fn summary(&self) -> String {
        [
            ("net_admin", self.net_admin),
            ("net_raw", self.net_raw),
            ("bpf", self.bpf),
            ("perfmon", self.perfmon),
            ("sys_ptrace", self.sys_ptrace),
        ]
        .iter()
        .map(|(n, h)| format!("{n}{}", if *h { "+" } else { "-" }))
        .collect::<Vec<_>>()
        .join(" ")
    }
}

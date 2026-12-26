//! The tailnet as tailscaled sees it: `GET /localapi/v0/status` on its Unix socket, the same
//! call `tailscale status --json` makes. Nothing leaves the host. The socket is world-writable,
//! so no capability is needed.
//!
//! Each peer keeps every scalar field the API returned, under the API's own name, for the raw
//! view. Source: tailscale's `ipn/ipnstate` package (`Status`, `PeerStatus`).

use std::{
    io::{Read, Write},
    net::IpAddr,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

use serde_json::Value;
use tracing::{debug, instrument};

pub const SOCKETS: [&str; 2] = ["/run/tailscale/tailscaled.sock", "/var/run/tailscale/tailscaled.sock"];

#[derive(Clone, Debug, Default)]
pub struct Peer {
    pub host: String,
    pub dns: String,
    pub os: String,
    pub ips: Vec<IpAddr>,
    pub online: Option<bool>,
    pub active: bool,
    /// The endpoint WireGuard is talking to directly, empty when traffic goes through a relay.
    pub cur_addr: String,
    /// The DERP region the peer's home relay is in.
    pub relay: String,
    pub rx: u64,
    pub tx: u64,
    pub exit_node: bool,
    pub is_self: bool,
    /// Every field, as the API named it.
    pub fields: Vec<(String, String)>,
}

impl Peer {
    /// How traffic reaches the peer right now: `direct <addr>` or `relay <region>`.
    pub fn path(&self) -> String {
        if self.is_self {
            "this host".into()
        } else if !self.cur_addr.is_empty() {
            format!("direct {}", self.cur_addr)
        } else if !self.relay.is_empty() {
            format!("relay {}", self.relay)
        } else {
            "no path".into()
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Tailnet {
    pub backend: String,
    pub tailnet: String,
    pub suffix: String,
    pub version: String,
    pub health: Vec<String>,
    pub socket: String,
    pub me: Peer,
    pub peers: Vec<Peer>,
}

impl Tailnet {
    /// The peer (or this host) that holds a tailnet address.
    pub fn owner(&self, ip: IpAddr) -> Option<&Peer> {
        let ip = ip.to_canonical();
        std::iter::once(&self.me).chain(&self.peers).find(|p| p.ips.contains(&ip))
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Null => Some("null".into()),
        Value::Array(a) => Some(a.iter().map(|x| scalar(x).unwrap_or_else(|| x.to_string())).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => Some(format!("{{…}} {} keys", o.len())),
    }
}

fn peer(v: &Value, is_self: bool) -> Peer {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let fields = v.as_object().map(|o| o.iter().filter_map(|(k, x)| Some((k.clone(), scalar(x)?))).collect()).unwrap_or_default();
    Peer {
        host: s("HostName"),
        dns: s("DNSName"),
        os: s("OS"),
        ips: v.get("TailscaleIPs").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).collect()).unwrap_or_default(),
        online: v.get("Online").and_then(Value::as_bool),
        active: v.get("Active").and_then(Value::as_bool).unwrap_or(false),
        cur_addr: s("CurAddr"),
        relay: s("Relay"),
        rx: n("RxBytes"),
        tx: n("TxBytes"),
        exit_node: v.get("ExitNode").and_then(Value::as_bool).unwrap_or(false),
        is_self,
        fields,
    }
}

/// Parse a `/localapi/v0/status` body.
pub fn parse(body: &str) -> Result<Tailnet, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("status JSON: {e}"))?;
    let mut peers: Vec<Peer> = v.get("Peer").and_then(Value::as_object).map(|o| o.values().map(|p| peer(p, false)).collect()).unwrap_or_default();
    peers.sort_by(|a, b| a.host.cmp(&b.host));
    Ok(Tailnet {
        backend: v.get("BackendState").and_then(Value::as_str).unwrap_or_default().into(),
        tailnet: v.pointer("/CurrentTailnet/Name").and_then(Value::as_str).unwrap_or_default().into(),
        suffix: v.get("MagicDNSSuffix").and_then(Value::as_str).unwrap_or_default().into(),
        version: v.get("Version").and_then(Value::as_str).unwrap_or_default().into(),
        health: v.get("Health").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
        socket: String::new(),
        me: v.get("Self").map(|s| peer(s, true)).unwrap_or_default(),
        peers,
    })
}

/// Split an HTTP/1.x response into status code and body, undoing chunked encoding.
fn http_body(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no end of headers")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("no status code")?;
    let mut body = raw[split + 4..].to_vec();
    if head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked")) {
        let mut out = vec![];
        let mut rest = &body[..];
        while let Some(nl) = rest.windows(2).position(|w| w == b"\r\n") {
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[..nl]).split(';').next().unwrap_or("").trim(), 16).map_err(|e| format!("chunk size: {e}"))?;
            if size == 0 {
                break;
            }
            let start = nl + 2;
            out.extend(rest.get(start..start + size).ok_or("chunk past the end")?);
            rest = rest.get(start + size + 2..).unwrap_or_default();
        }
        body = out;
    }
    Ok((code, body))
}

/// Ask tailscaled for its status. Err says why there is none (no socket, not running, …).
#[instrument(level = "debug", fields(peer = "tailscaled", socket = tracing::field::Empty, peers = tracing::field::Empty, ms = tracing::field::Empty), err(level = "debug"))]
pub fn status() -> Result<Tailnet, String> {
    let started = Instant::now();
    let Some(path) = SOCKETS.iter().find(|p| std::path::Path::new(p).exists()) else {
        return Err(format!("no tailscaled socket at {}", SOCKETS.join(" or ")));
    };
    tracing::Span::current().record("socket", *path);
    let mut s = UnixStream::connect(path).map_err(|e| format!("connecting to {path}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
    // HTTP/1.0, so the reply ends when the connection closes. The Host header is what the
    // tailscale CLI sends; tailscaled checks it.
    s.write_all(b"GET /localapi/v0/status HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n").map_err(|e| format!("writing to {path}: {e}"))?;
    let mut raw = vec![];
    s.read_to_end(&mut raw).map_err(|e| format!("reading from {path}: {e}"))?;
    let (code, body) = http_body(&raw)?;
    if code != 200 {
        return Err(format!("tailscaled answered HTTP {code}: {}", String::from_utf8_lossy(&body).trim()));
    }
    let mut t = parse(&String::from_utf8_lossy(&body))?;
    t.socket = path.to_string();
    let span = tracing::Span::current();
    span.record("peers", t.peers.len());
    span.record("ms", started.elapsed().as_secs_f64() * 1000.0);
    debug!(backend = %t.backend, peers = t.peers.len(), bytes = body.len(), "tailscaled status read");
    Ok(t)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const SAMPLE: &str = r#"{"Version":"1.90.0","BackendState":"Running","MagicDNSSuffix":"tail0000.ts.net",
      "CurrentTailnet":{"Name":"example.github"},"Health":[],
      "Self":{"HostName":"box","DNSName":"box.tail0000.ts.net.","OS":"linux","TailscaleIPs":["100.64.0.1","fd7a:115c:a1e0::1"],"Online":true,"Relay":"ord","CurAddr":""},
      "Peer":{"nodekey:b":{"HostName":"phone","OS":"android","TailscaleIPs":["100.64.0.3"],"Online":false,"Relay":"ord","CurAddr":"","RxBytes":0},
              "nodekey:a":{"HostName":"laptop","OS":"linux","TailscaleIPs":["100.64.0.2"],"Online":true,"Active":true,"CurAddr":"192.168.1.20:41641","Relay":"ord","RxBytes":1200,"TxBytes":800,"CapMap":{"x":null}}}}"#;

    #[test]
    fn parses_status_and_finds_owners() {
        let t = parse(SAMPLE).unwrap();
        assert_eq!((t.backend.as_str(), t.tailnet.as_str(), t.peers.len()), ("Running", "example.github", 2));
        assert_eq!(t.peers[0].host, "laptop", "sorted by host name");
        assert_eq!(t.peers[0].path(), "direct 192.168.1.20:41641");
        assert_eq!(t.peers[1].path(), "relay ord");
        assert_eq!(t.owner("100.64.0.1".parse().unwrap()).map(|p| p.is_self), Some(true));
        assert_eq!(t.owner("100.64.0.3".parse().unwrap()).map(|p| p.host.as_str()), Some("phone"));
        assert!(t.peers[0].fields.iter().any(|(k, v)| k == "CapMap" && v == "{…} 1 keys"));
    }

    #[test]
    fn http_bodies_plain_and_chunked() {
        let (c, b) = http_body(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{}").unwrap();
        assert_eq!((c, b.as_slice()), (200, &b"{}"[..]));
        let (c, b) = http_body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n").unwrap();
        assert_eq!((c, String::from_utf8(b).unwrap()), (200, "{\"a\":1}".to_string()));
    }
}

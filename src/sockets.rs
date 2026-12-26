//! Sockets from sock_diag (sock_diag(7), the interface `ss(8)` uses): TCP and UDP over IPv4 and
//! IPv6, with tcp_info for TCP. The socket mark is only reported to a caller with CAP_NET_ADMIN.

use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use netlink_packet_core::{NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_sock_diag::{
    constants::*,
    inet::{nlas::Nla, ExtensionFlags, InetRequest, SocketId, StateFlags},
    SockDiagMessage,
};
use netlink_sys::{protocols::NETLINK_SOCK_DIAG, Socket, SocketAddr as NlAddr};
use tracing::{debug, instrument, warn};

use crate::rtnl::{errno_desc, NlError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// The subset of `struct tcp_info` netpath shows (see linux/tcp.h).
#[derive(Clone, Debug, Default)]
pub struct TcpStats {
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub min_rtt_us: u32,
    pub cwnd: u32,
    pub ssthresh: u32,
    pub snd_mss: u32,
    pub rcv_mss: u32,
    pub pmtu: u32,
    pub retrans: u32,
    pub total_retrans: u32,
    pub unacked: u32,
    pub lost: u32,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub segs_out: u32,
    pub segs_in: u32,
    pub delivery_rate: u64,
    pub pacing_rate: u64,
    pub last_data_sent_ms: u32,
    pub last_data_recv_ms: u32,
    pub ca_state: u8,
    pub wscale: u8,
    pub options: u8,
}

#[derive(Clone, Debug)]
pub struct Sock {
    /// The kernel's socket cookie: stable for the socket's lifetime, so it keys a flow across
    /// samples.
    pub cookie: u64,
    pub proto: Proto,
    pub state: &'static str,
    pub local: SocketAddr,
    /// None when the socket has no peer (listening, or unconnected UDP).
    pub remote: Option<SocketAddr>,
    /// `SO_BINDTODEVICE`, 0 when unbound.
    pub bound_if: u32,
    pub uid: u32,
    pub inode: u32,
    pub recv_q: u32,
    pub send_q: u32,
    pub mark: Option<u32>,
    pub tos: Option<u8>,
    pub congestion: Option<String>,
    pub tcp: Option<TcpStats>,
}

impl Sock {
    pub fn listening(&self) -> bool {
        self.state == "LISTEN" || (self.proto == Proto::Udp && self.remote.is_none())
    }
}

fn tcp_state(s: u8) -> &'static str {
    match s {
        1 => "ESTAB",
        2 => "SYN-SENT",
        3 => "SYN-RECV",
        4 => "FIN-WAIT-1",
        5 => "FIN-WAIT-2",
        6 => "TIME-WAIT",
        7 => "UNCONN",
        8 => "CLOSE-WAIT",
        9 => "LAST-ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW-SYN-RECV",
        _ => "UNKNOWN",
    }
}

pub struct SockDiag {
    sock: Socket,
    seq: u32,
}

impl SockDiag {
    #[instrument(level = "debug", fields(peer = "sock_diag"), err)]
    pub fn open() -> Result<Self, NlError> {
        let mut sock = Socket::new(NETLINK_SOCK_DIAG)?;
        sock.bind_auto()?;
        sock.connect(&NlAddr::new(0, 0))?;
        if let Err(e) = sock.set_rx_buf_sz(4 << 20) {
            warn!(error = %e, "could not raise the sock_diag receive buffer; keeping the default");
        }
        Ok(Self { sock, seq: 0 })
    }

    /// Every TCP and UDP socket in this network namespace.
    #[instrument(level = "debug", skip(self), fields(peer = "sock_diag", sockets = tracing::field::Empty, ms = tracing::field::Empty), err)]
    pub fn all(&mut self) -> Result<Vec<Sock>, NlError> {
        let started = Instant::now();
        let mut out = Vec::new();
        for (family, proto) in [(AF_INET, Proto::Tcp), (AF_INET6, Proto::Tcp), (AF_INET, Proto::Udp), (AF_INET6, Proto::Udp)] {
            out.extend(self.dump(family, proto)?);
        }
        let span = tracing::Span::current();
        span.record("sockets", out.len());
        span.record("ms", started.elapsed().as_secs_f64() * 1000.0);
        Ok(out)
    }

    fn dump(&mut self, family: u8, proto: Proto) -> Result<Vec<Sock>, NlError> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let mut hdr = NetlinkHeader::default();
        hdr.flags = NLM_F_REQUEST | NLM_F_DUMP;
        hdr.sequence_number = seq;
        let ext = if proto == Proto::Tcp {
            ExtensionFlags::INFO | ExtensionFlags::CONG | ExtensionFlags::TOS
        } else {
            ExtensionFlags::TOS
        };
        let mut packet = NetlinkMessage::new(
            hdr,
            SockDiagMessage::InetRequest(InetRequest {
                family,
                protocol: proto.number(),
                extensions: ext,
                states: StateFlags::all(),
                socket_id: if family == AF_INET { SocketId::new_v4() } else { SocketId::new_v6() },
            })
            .into(),
        );
        packet.finalize();
        let mut buf = vec![0u8; packet.buffer_len()];
        packet.serialize(&mut buf);
        self.sock.send(&buf, 0)?;

        let what = "sock_diag dump";
        let mut out = Vec::new();
        let mut rx = vec![0u8; 1 << 16];
        loop {
            let n = self.sock.recv(&mut &mut rx[..], 0)?;
            let mut off = 0;
            while off < n {
                let m = NetlinkMessage::<SockDiagMessage>::deserialize(&rx[off..n])
                    .map_err(|e| NlError::Decode { what, msg: e.to_string() })?;
                let len = m.header.length as usize;
                if len == 0 {
                    break;
                }
                off += (len + 3) & !3;
                if m.header.sequence_number != seq {
                    continue;
                }
                match m.payload {
                    NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(r)) => out.push(convert(*r, proto)),
                    NetlinkPayload::Done(_) => {
                        debug!(family, proto = proto.name(), sockets = out.len(), "sock_diag dump done");
                        return Ok(out);
                    }
                    NetlinkPayload::Error(e) if e.code.is_some() => {
                        let errno = -e.code.map_or(0, |c| c.get());
                        return Err(NlError::Kernel { what, errno, desc: errno_desc(errno) });
                    }
                    _ => {}
                }
            }
        }
    }
}

fn convert(r: netlink_packet_sock_diag::inet::InetResponse, proto: Proto) -> Sock {
    let h = &r.header;
    let id = &h.socket_id;
    let local = SocketAddr::new(id.source_address, id.source_port);
    let remote = (id.destination_port != 0 || !is_unspecified(id.destination_address))
        .then(|| SocketAddr::new(id.destination_address, id.destination_port));
    let mut s = Sock {
        cookie: u64::from_ne_bytes(id.cookie),
        proto,
        state: tcp_state(h.state),
        local,
        remote,
        bound_if: id.interface_id,
        uid: h.uid,
        inode: h.inode,
        recv_q: h.recv_queue,
        send_q: h.send_queue,
        mark: None,
        tos: None,
        congestion: None,
        tcp: None,
    };
    for nla in r.nlas.iter() {
        match nla {
            Nla::Mark(m) => s.mark = Some(*m),
            Nla::Tos(t) => s.tos = Some(*t),
            Nla::Congestion(c) => s.congestion = Some(c.clone()),
            Nla::TcpInfo(t) => {
                s.tcp = Some(TcpStats {
                    rtt_us: t.rtt,
                    rttvar_us: t.rttvar,
                    min_rtt_us: t.min_rtt,
                    cwnd: t.snd_cwnd,
                    ssthresh: t.snd_ssthresh,
                    snd_mss: t.snd_mss,
                    rcv_mss: t.rcv_mss,
                    pmtu: t.pmtu,
                    retrans: t.retrans,
                    total_retrans: t.total_retrans,
                    unacked: t.unacked,
                    lost: t.lost,
                    bytes_acked: t.bytes_acked,
                    bytes_received: t.bytes_received,
                    segs_out: t.segs_out,
                    segs_in: t.segs_in,
                    delivery_rate: t.delivery_rate,
                    pacing_rate: t.pacing_rate,
                    last_data_sent_ms: t.last_data_sent,
                    last_data_recv_ms: t.last_data_recv,
                    ca_state: t.ca_state,
                    wscale: t.wscale,
                    options: t.options,
                })
            }
            _ => {}
        }
    }
    s
}

fn is_unspecified(ip: IpAddr) -> bool {
    ip.is_unspecified()
}

//! Thin, checked wrappers over the socket calls probes and sweeps make (socket(2), bind(2),
//! sendto(2), recvfrom(2), poll(2)), plus the Internet checksum (RFC 1071).

use std::{
    io,
    mem::{size_of, zeroed},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Duration,
};

pub fn socket(domain: libc::c_int, ty: libc::c_int, proto: libc::c_int) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, proto) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn setsockopt<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, v: &T) -> io::Result<()> {
    let r = unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, v as *const T as *const libc::c_void, size_of::<T>() as libc::socklen_t) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn to_storage(a: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut s: libc::sockaddr_storage = unsafe { zeroed() };
    let len = match a {
        SocketAddr::V4(v) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from(*v.ip()).to_be() },
                sin_zero: [0; 8],
            };
            unsafe { std::ptr::write(&mut s as *mut _ as *mut libc::sockaddr_in, sin) };
            size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: v.ip().octets() },
                sin6_scope_id: v.scope_id(),
            };
            unsafe { std::ptr::write(&mut s as *mut _ as *mut libc::sockaddr_in6, sin6) };
            size_of::<libc::sockaddr_in6>()
        }
    };
    (s, len as libc::socklen_t)
}

pub fn from_storage(s: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match s.ss_family as libc::c_int {
        libc::AF_INET => {
            let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in) };
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)), u16::from_be(a.sin_port))))
        }
        libc::AF_INET6 => {
            let a = unsafe { &*(s as *const _ as *const libc::sockaddr_in6) };
            Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(a.sin6_addr.s6_addr), u16::from_be(a.sin6_port), 0, a.sin6_scope_id)))
        }
        _ => None,
    }
}

pub fn bind(fd: &OwnedFd, a: SocketAddr) -> io::Result<()> {
    let (s, len) = to_storage(a);
    let r = unsafe { libc::bind(fd.as_raw_fd(), &s as *const _ as *const libc::sockaddr, len) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn connect(fd: &OwnedFd, a: SocketAddr) -> io::Result<()> {
    let (s, len) = to_storage(a);
    let r = unsafe { libc::connect(fd.as_raw_fd(), &s as *const _ as *const libc::sockaddr, len) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn local_addr(fd: &OwnedFd) -> io::Result<SocketAddr> {
    let mut s: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let r = unsafe { libc::getsockname(fd.as_raw_fd(), &mut s as *mut _ as *mut libc::sockaddr, &mut len) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    from_storage(&s).ok_or_else(|| io::Error::other("getsockname: not an IP address"))
}

pub fn send_to(fd: &OwnedFd, buf: &[u8], to: SocketAddr) -> io::Result<usize> {
    let (s, len) = to_storage(to);
    let r = unsafe { libc::sendto(fd.as_raw_fd(), buf.as_ptr() as *const libc::c_void, buf.len(), 0, &s as *const _ as *const libc::sockaddr, len) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

/// One datagram, or None when nothing is waiting (the sockets are non-blocking).
pub fn recv_from(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
    let mut s: libc::sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let r = unsafe { libc::recvfrom(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0, &mut s as *mut _ as *mut libc::sockaddr, &mut len) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::EAGAIN | libc::EINTR) => Ok(None),
            _ => Err(e),
        };
    }
    let from = from_storage(&s).unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    Ok(Some((r as usize, from)))
}

/// Wait until any of `fds` is readable, or the timeout passes.
pub fn wait(fds: &[&OwnedFd], timeout: Duration) {
    let mut p: Vec<libc::pollfd> = fds.iter().map(|f| libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
    unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, timeout.as_millis().min(i32::MAX as u128) as libc::c_int) };
}

/// The one's-complement sum of 16-bit words, folded; `start` carries a pseudo-header's sum.
pub fn sum(data: &[u8], start: u32) -> u32 {
    let mut s = start;
    let (words, rest) = data.as_chunks::<2>();
    for w in words {
        s += u16::from_be_bytes(*w) as u32;
    }
    if let [b] = rest {
        s += (*b as u32) << 8;
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s
}

pub fn checksum(data: &[u8], start: u32) -> u16 {
    !(sum(data, start) as u16)
}

/// The IPv4 pseudo-header's sum (RFC 793 §3.1), for TCP and UDP checksums.
pub fn pseudo_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> u32 {
    let mut b = Vec::with_capacity(12);
    b.extend(src.octets());
    b.extend(dst.octets());
    b.extend([0, proto]);
    b.extend((len as u16).to_be_bytes());
    sum(&b, 0)
}

/// The IPv6 pseudo-header's sum (RFC 8200 §8.1).
pub fn pseudo_v6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, len: usize) -> u32 {
    let mut b = Vec::with_capacity(40);
    b.extend(src.octets());
    b.extend(dst.octets());
    b.extend((len as u32).to_be_bytes());
    b.extend([0, 0, 0, proto]);
    sum(&b, 0)
}

/// An IPv6 header, for showing a packet the kernel built from socket options (raw IPv6 sockets
/// never hand userspace the header). Flow label 0: the kernel may set its own.
pub fn ipv6_header(src: Ipv6Addr, dst: Ipv6Addr, next: u8, hop_limit: u8, payload: usize) -> Vec<u8> {
    let mut h = vec![0x60, 0, 0, 0];
    h.extend((payload as u16).to_be_bytes());
    h.extend([next, hop_limit]);
    h.extend(src.octets());
    h.extend(dst.octets());
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_a_known_ipv4_header_is_zero() {
        // RFC 1071's property: a header with its checksum in place sums to 0xffff.
        let h = [0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7];
        assert_eq!(checksum(&h, 0), 0);
        let mut z = h;
        z[10] = 0;
        z[11] = 0;
        assert_eq!(checksum(&z, 0), 0xb861);
    }

    #[test]
    fn sockaddrs_round_trip() {
        for a in ["192.0.2.1:80", "[2001:db8::1]:443"] {
            let a: SocketAddr = a.parse().unwrap();
            assert_eq!(from_storage(&to_storage(a).0), Some(a));
        }
    }
}

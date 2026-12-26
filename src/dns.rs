//! DNS wire format (RFC 1035 §4), enough for mDNS browsing (RFC 6762, RFC 6763): building
//! queries and reading every record of a reply, names decompressed. Record data is kept as text
//! in the form `dig` prints it.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const PTR: u16 = 12;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const SRV: u16 = 33;

pub fn type_name(t: u16) -> String {
    match t {
        A => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        PTR => "PTR".into(),
        13 => "HINFO".into(),
        TXT => "TXT".into(),
        AAAA => "AAAA".into(),
        SRV => "SRV".into(),
        47 => "NSEC".into(),
        255 => "ANY".into(),
        o => format!("TYPE{o}"),
    }
}

/// A query for each (name, type), class IN. `unicast` sets the QU bit (RFC 6762 §5.4).
pub fn query(id: u16, questions: &[(&str, u16)], unicast: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(64);
    b.extend(id.to_be_bytes());
    b.extend([0, 0]); // flags: a standard query
    b.extend((questions.len() as u16).to_be_bytes());
    b.extend([0, 0, 0, 0, 0, 0]);
    for (name, t) in questions {
        for label in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
            let l = &label.as_bytes()[..label.len().min(63)];
            b.push(l.len() as u8);
            b.extend(l);
        }
        b.push(0);
        b.extend(t.to_be_bytes());
        b.extend((if unicast { 0x8001u16 } else { 1u16 }).to_be_bytes());
    }
    b
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// answer, authority or additional.
    pub section: &'static str,
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    /// mDNS's cache-flush bit, the class's top bit (RFC 6762 §10.2).
    pub flush: bool,
    pub ttl: u32,
    pub data: Data,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
    Srv { priority: u16, weight: u16, port: u16, target: String },
    Txt(Vec<String>),
    Other(Vec<u8>),
}

impl Data {
    pub fn text(&self) -> String {
        match self {
            Data::A(a) => a.to_string(),
            Data::Aaaa(a) => a.to_string(),
            Data::Ptr(n) => n.clone(),
            Data::Srv { priority, weight, port, target } => format!("{priority} {weight} {port} {target}"),
            Data::Txt(t) => t.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>().join(" "),
            Data::Other(b) => format!("\\# {} {}", b.len(), b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
        }
    }
}

impl Record {
    /// As `dig` prints it: `name ttl IN TYPE data`.
    pub fn line(&self) -> String {
        let class = if self.class == 1 { "IN".to_string() } else { format!("CLASS{}", self.class) };
        let flush = if self.flush { " (cache-flush)" } else { "" };
        format!("{} {} {class} {} {}{flush}", self.name, self.ttl, type_name(self.rtype), self.data.text())
    }
}

#[derive(Debug, Default)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<(String, u16)>,
    pub records: Vec<Record>,
}

/// A name at `off`, following compression pointers; returns it and the offset just past it.
pub fn name(b: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *b.get(off)? as usize;
        match len {
            0 => {
                if out.is_empty() {
                    out.push('.');
                }
                return Some((out, end.unwrap_or(off + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let ptr = ((l & 0x3f) << 8) | *b.get(off + 1)? as usize;
                end.get_or_insert(off + 2);
                off = ptr;
            }
            l => {
                let label = b.get(off + 1..off + 1 + l)?;
                out.push_str(&String::from_utf8_lossy(label));
                out.push('.');
                off += 1 + l;
            }
        }
    }
    None
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

/// Every question and record in a message. A record that runs past the end stops the parse;
/// what came before it is kept.
pub fn parse(b: &[u8]) -> Option<Message> {
    let mut m = Message { id: u16_at(b, 0)?, flags: u16_at(b, 2)?, ..Default::default() };
    let counts = [u16_at(b, 4)?, u16_at(b, 6)?, u16_at(b, 8)?, u16_at(b, 10)?];
    let mut off = 12;
    for _ in 0..counts[0] {
        let (n, o) = name(b, off)?;
        m.questions.push((n, u16_at(b, o)?));
        off = o + 4;
    }
    for (section, count) in [("answer", counts[1]), ("authority", counts[2]), ("additional", counts[3])] {
        for _ in 0..count {
            let Some((n, o)) = name(b, off) else { return Some(m) };
            let (Some(rtype), Some(class), Some(ttl_hi), Some(ttl_lo), Some(rdlen)) = (u16_at(b, o), u16_at(b, o + 2), u16_at(b, o + 4), u16_at(b, o + 6), u16_at(b, o + 8)) else {
                return Some(m);
            };
            let start = o + 10;
            let Some(rd) = b.get(start..start + rdlen as usize) else { return Some(m) };
            let data = match rtype {
                A if rd.len() == 4 => Data::A(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
                AAAA if rd.len() == 16 => Data::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(rd).ok()?)),
                PTR | 5 => name(b, start).map(|(n, _)| Data::Ptr(n)).unwrap_or(Data::Other(rd.to_vec())),
                SRV if rd.len() >= 7 => match name(b, start + 6) {
                    Some((target, _)) => Data::Srv { priority: u16_at(rd, 0)?, weight: u16_at(rd, 2)?, port: u16_at(rd, 4)?, target },
                    None => Data::Other(rd.to_vec()),
                },
                TXT => {
                    let mut v = vec![];
                    let mut i = 0;
                    while i < rd.len() {
                        let l = rd[i] as usize;
                        v.push(String::from_utf8_lossy(rd.get(i + 1..(i + 1 + l).min(rd.len())).unwrap_or_default()).into_owned());
                        i += 1 + l;
                    }
                    Data::Txt(v)
                }
                _ => Data::Other(rd.to_vec()),
            };
            m.records.push(Record { section, name: n, rtype, class: class & 0x7fff, flush: class & 0x8000 != 0, ttl: ((ttl_hi as u32) << 16) | ttl_lo as u32, data });
            off = start + rdlen as usize;
        }
    }
    Some(m)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A response with a compressed PTR, SRV, TXT and A, the way Avahi answers a legacy query.
    pub fn sample_response() -> Vec<u8> {
        let mut b = vec![0x12, 0x34, 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 3];
        // Question: _ipp._tcp.local PTR (offset 12).
        b.extend([4]);
        b.extend(b"_ipp");
        b.extend([4]);
        b.extend(b"_tcp");
        b.extend([5]);
        b.extend(b"local");
        b.extend([0, 0, 12, 0, 1]);
        // Answer: _ipp._tcp.local PTR printer._ipp._tcp.local
        b.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 10, 7]);
        b.extend(b"printer");
        b.extend([0xc0, 12]);
        let inst = 12 + 17 + 4 + 12; // where "printer" starts: header, question, answer header
        // SRV printer… 0 0 631 printer-host.local
        b.extend([0xc0, inst as u8, 0, 33, 0x80, 1, 0, 0, 0, 120, 0, 21, 0, 0, 0, 0, 0x02, 0x77, 12]);
        b.extend(b"printer-host");
        b.extend([0xc0, 22]); // "local" at offset 22
        // TXT "rp=ipp/print" "ty=Test"
        b.extend([0xc0, inst as u8, 0, 16, 0x80, 1, 0, 0, 0x11, 0x94, 0, 21, 12]);
        b.extend(b"rp=ipp/print");
        b.extend([7]);
        b.extend(b"ty=Test");
        // A printer-host.local 192.168.1.50 (name: label then pointer to "local").
        b.extend([12]);
        b.extend(b"printer-host");
        b.extend([0xc0, 22, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 50]);
        b
    }

    #[test]
    fn query_round_trips_and_response_decompresses() {
        let q = query(7, &[("_services._dns-sd._udp.local", PTR)], true);
        let m = parse(&q).unwrap();
        assert_eq!(m.id, 7);
        assert_eq!(m.questions, vec![("_services._dns-sd._udp.local.".to_string(), PTR)]);
        assert_eq!(u16_at(&q, q.len() - 2), Some(0x8001), "QU bit set");

        let m = parse(&sample_response()).unwrap();
        let lines: Vec<String> = m.records.iter().map(|r| r.line()).collect();
        assert_eq!(
            lines,
            vec![
                "_ipp._tcp.local. 4500 IN PTR printer._ipp._tcp.local.",
                "printer._ipp._tcp.local. 120 IN SRV 0 0 631 printer-host.local. (cache-flush)",
                "printer._ipp._tcp.local. 4500 IN TXT \"rp=ipp/print\" \"ty=Test\" (cache-flush)",
                "printer-host.local. 120 IN A 192.168.1.50 (cache-flush)",
            ]
        );
        assert_eq!(m.records[1].section, "additional");
    }

    #[test]
    fn pointer_loops_and_truncation_do_not_panic() {
        assert!(name(&[0xc0, 0], 0).is_none());
        let r = sample_response();
        for n in 0..r.len() {
            let _ = parse(&r[..n]);
        }
    }
}

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use super::rawfd;
use super::rawip::{RawIp, Shape};

const COMMON: usize = 12;
const CHUNK: usize = 16;
pub const HDR: usize = COMMON + CHUNK;

const DATA: u8 = 0x00;

pub type Sctp = RawIp<SctpShape>;

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0x82f6_3b78 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

pub fn crc32c(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xffff_ffff
}

pub struct Ident {
    pub local_vtag: u32,
    pub peer_vtag: u32,
    pub local_port: u16,
    pub peer_port: u16,
}

pub fn ident(token: &[u8], dialer: bool) -> Ident {
    let k = blake3::derive_key("shabdiz-sctp-v1", token);
    let vt = |a: usize| {
        let v = u32::from_be_bytes([k[a], k[a + 1], k[a + 2], k[a + 3]]);
        if v == 0 {
            1
        } else {
            v
        }
    };
    let port = |a: usize| (u16::from_be_bytes([k[a], k[a + 1]]) | 0x4000) & 0x7fff;
    let (a_tag, b_tag, a_port, b_port) = (vt(0), vt(4), port(8), port(10));
    if dialer {
        Ident {
            local_vtag: a_tag,
            peer_vtag: b_tag,
            local_port: a_port,
            peer_port: b_port,
        }
    } else {
        Ident {
            local_vtag: b_tag,
            peer_vtag: a_tag,
            local_port: b_port,
            peer_port: a_port,
        }
    }
}

pub struct SctpShape {
    pub id: Ident,
    pub tsn: AtomicU32,
}

impl Shape for SctpShape {
    fn hdr(&self) -> usize {
        HDR
    }

    fn build(&self, datagram: &[u8], out: &mut [u8]) -> usize {
        let tsn = self.tsn.fetch_add(1, Relaxed);
        frame(&self.id, self.id.peer_vtag, tsn, datagram, out)
    }

    fn parse<'a>(&self, pkt: &'a [u8]) -> Option<&'a [u8]> {
        payload(pkt, &self.id)
    }
}

pub fn frame(id: &Ident, vtag: u32, tsn: u32, datagram: &[u8], out: &mut [u8]) -> usize {
    out[..2].copy_from_slice(&id.local_port.to_be_bytes());
    out[2..4].copy_from_slice(&id.peer_port.to_be_bytes());
    out[4..8].copy_from_slice(&vtag.to_be_bytes());
    out[8..12].copy_from_slice(&[0; 4]);
    let total = CHUNK + datagram.len();
    out[12] = DATA;
    out[13] = 0x03;
    out[14..16].copy_from_slice(&(total as u16).to_be_bytes());
    out[16..20].copy_from_slice(&tsn.to_be_bytes());
    out[20..22].copy_from_slice(&[0; 2]);
    out[22..24].copy_from_slice(&[0; 2]);
    out[24..28].copy_from_slice(&[0; 4]);
    let end = HDR + datagram.len();
    out[HDR..end].copy_from_slice(datagram);
    let crc = crc32c(&out[..end]);
    out[8..12].copy_from_slice(&crc.to_le_bytes());
    end
}

pub fn payload<'a>(pkt: &'a [u8], id: &Ident) -> Option<&'a [u8]> {
    let ihl = usize::from(*pkt.first()? & 0x0f) * 4;
    let b = pkt.get(ihl.max(20)..)?;
    after_ip(b, id)
}

pub fn after_ip<'a>(b: &'a [u8], id: &Ident) -> Option<&'a [u8]> {
    if b.len() <= HDR {
        return None;
    }
    if b[..2] != id.peer_port.to_be_bytes() || b[2..4] != id.local_port.to_be_bytes() {
        return None;
    }
    if b[4..8] != id.local_vtag.to_be_bytes() {
        return None;
    }
    if b[12] != DATA {
        return None;
    }
    Some(&b[HDR..])
}

pub fn open(peer: Ipv4Addr, id: Ident, mtu: usize) -> io::Result<Sctp> {
    RawIp::open(
        libc::IPPROTO_SCTP,
        "sctp",
        peer,
        SctpShape {
            id,
            tsn: AtomicU32::new(1),
        },
        mtu,
    )
}

pub fn open6(peer: Ipv6Addr, id: Ident, mtu: usize) -> io::Result<Sctp> {
    RawIp::open6(
        libc::IPPROTO_SCTP,
        "sctp6",
        peer,
        SctpShape {
            id,
            tsn: AtomicU32::new(1),
        },
        mtu,
    )
}

pub fn path_mtu(path: usize) -> usize {
    path.saturating_sub(20 + HDR)
}

pub fn path_mtu6(path: usize) -> usize {
    path.saturating_sub(40 + HDR)
}

pub fn is_path_error(e: &io::Error) -> bool {
    rawfd::is_path_error(e)
}

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use super::rawfd;
use super::rawip::{RawIp, Shape};

pub const DCCP_HDR: usize = 16;
pub const UDPLITE_HDR: usize = 8;

const DCCP_DATA: u8 = 2;

#[derive(Clone, Copy)]
pub enum Peer {
    V4(Ipv4Addr, Ipv4Addr),
    V6(Ipv6Addr, Ipv6Addr),
}

pub struct Ports {
    pub local: u16,
    pub peer: u16,
    pub proto: u8,
    pub ends: Peer,
}

pub fn ports(token: &[u8], context: &'static str, proto: u8, ends: Peer, dialer: bool) -> Ports {
    let k = blake3::derive_key(context, token);
    let port = |a: usize| (u16::from_be_bytes([k[a], k[a + 1]]) | 0x4000) & 0x7fff;
    let (a, b) = (port(0), port(2));
    let (local, peer) = if dialer { (a, b) } else { (b, a) };
    Ports {
        local,
        peer,
        proto,
        ends,
    }
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ones(data: &[u8], mut sum: u32) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

fn pseudo(ends: &Peer, proto: u8, l4_len: usize) -> u32 {
    let mut sum = 0u32;
    match ends {
        Peer::V4(local, peer) => {
            for ip in [local, peer] {
                let o = ip.octets();
                sum += u16::from_be_bytes([o[0], o[1]]) as u32;
                sum += u16::from_be_bytes([o[2], o[3]]) as u32;
            }
            sum += proto as u32;
            sum += l4_len as u32;
        }
        Peer::V6(local, peer) => {
            for ip in [local, peer] {
                let o = ip.octets();
                let mut i = 0;
                while i < 16 {
                    sum += u16::from_be_bytes([o[i], o[i + 1]]) as u32;
                    i += 2;
                }
            }
            sum += l4_len as u32;
            sum += proto as u32;
        }
    }
    sum
}

pub struct DccpShape {
    pub p: Ports,
    pub seq: AtomicU32,
}

impl Shape for DccpShape {
    fn hdr(&self) -> usize {
        DCCP_HDR
    }

    fn build(&self, datagram: &[u8], out: &mut [u8]) -> usize {
        let seq = self.seq.fetch_add(1, Relaxed) as u64;
        out[..2].copy_from_slice(&self.p.local.to_be_bytes());
        out[2..4].copy_from_slice(&self.p.peer.to_be_bytes());
        out[4] = (DCCP_HDR / 4) as u8;
        out[5] = 0x01;
        out[6..8].copy_from_slice(&[0, 0]);
        out[8] = ((DCCP_DATA & 0x0f) << 1) | 0x01;
        out[9] = (seq >> 40) as u8;
        out[10..16].copy_from_slice(&(seq & 0xffff_ffff_ffff).to_be_bytes()[2..]);
        let end = DCCP_HDR + datagram.len();
        out[DCCP_HDR..end].copy_from_slice(datagram);
        let sum = fold(ones(
            &out[..DCCP_HDR],
            pseudo(&self.p.ends, self.p.proto, end),
        ));
        out[6..8].copy_from_slice(&sum.to_be_bytes());
        end
    }

    fn parse<'a>(&self, pkt: &'a [u8]) -> Option<&'a [u8]> {
        let b = after_ip(pkt, &self.p.ends)?;
        if b.len() <= DCCP_HDR {
            return None;
        }
        if b[..2] != self.p.peer.to_be_bytes() || b[2..4] != self.p.local.to_be_bytes() {
            return None;
        }
        if (b[8] >> 1) & 0x0f != DCCP_DATA {
            return None;
        }
        Some(&b[DCCP_HDR..])
    }
}

pub struct UdpliteShape {
    pub p: Ports,
}

impl Shape for UdpliteShape {
    fn hdr(&self) -> usize {
        UDPLITE_HDR
    }

    fn build(&self, datagram: &[u8], out: &mut [u8]) -> usize {
        out[..2].copy_from_slice(&self.p.local.to_be_bytes());
        out[2..4].copy_from_slice(&self.p.peer.to_be_bytes());
        out[4..6].copy_from_slice(&(UDPLITE_HDR as u16).to_be_bytes());
        out[6..8].copy_from_slice(&[0, 0]);
        let end = UDPLITE_HDR + datagram.len();
        out[UDPLITE_HDR..end].copy_from_slice(datagram);
        let mut sum = fold(ones(
            &out[..UDPLITE_HDR],
            pseudo(&self.p.ends, self.p.proto, end),
        ));
        if sum == 0 {
            sum = 0xffff;
        }
        out[6..8].copy_from_slice(&sum.to_be_bytes());
        end
    }

    fn parse<'a>(&self, pkt: &'a [u8]) -> Option<&'a [u8]> {
        let b = after_ip(pkt, &self.p.ends)?;
        if b.len() <= UDPLITE_HDR {
            return None;
        }
        if b[..2] != self.p.peer.to_be_bytes() || b[2..4] != self.p.local.to_be_bytes() {
            return None;
        }
        Some(&b[UDPLITE_HDR..])
    }
}

fn after_ip<'a>(pkt: &'a [u8], ends: &Peer) -> Option<&'a [u8]> {
    match ends {
        Peer::V4(..) => {
            let ihl = usize::from(*pkt.first()? & 0x0f) * 4;
            pkt.get(ihl.max(20)..)
        }
        Peer::V6(..) => Some(pkt),
    }
}

pub type Dccp = RawIp<DccpShape>;
pub type Udplite = RawIp<UdpliteShape>;

pub fn open_dccp(peer: Ipv4Addr, p: Ports, mtu: usize) -> io::Result<Dccp> {
    RawIp::open(
        libc::IPPROTO_DCCP,
        "dccp",
        peer,
        DccpShape {
            p,
            seq: AtomicU32::new(1),
        },
        mtu,
    )
}

pub const IPPROTO_UDPLITE: libc::c_int = 136;

pub fn open_udplite(peer: Ipv4Addr, p: Ports, mtu: usize) -> io::Result<Udplite> {
    RawIp::open(IPPROTO_UDPLITE, "udplite", peer, UdpliteShape { p }, mtu)
}

pub fn dccp_path_mtu(path: usize) -> usize {
    path.saturating_sub(20 + DCCP_HDR)
}

pub fn udplite_path_mtu(path: usize) -> usize {
    path.saturating_sub(20 + UDPLITE_HDR)
}

pub fn is_path_error(e: &io::Error) -> bool {
    rawfd::is_path_error(e)
}

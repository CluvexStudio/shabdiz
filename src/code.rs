use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::gf;
use crate::wire::{CREP_HDR, CSRC_HDR, T_CREP, T_CSRC};

pub const LEN_PREFIX: usize = 2;
pub const MAX_GEN: usize = 32;
pub const GENS_HELD: usize = 16;
const MAX_SOLVE: usize = 24;
const MARGIN: f64 = 1.8;
const PROTECTED: u8 = 0x80;
const IDX_MASK: u8 = 0x7f;
const FLOOR: f64 = 0.002;
pub const HOLD: Duration = Duration::from_millis(250);

pub fn payload(datagram_payload: usize) -> usize {
    datagram_payload.saturating_sub(CREP_HDR + LEN_PREFIX)
}

pub fn is_coded(d: &[u8]) -> bool {
    matches!(d.first(), Some(&T_CSRC | &T_CREP))
}

fn add_symbol(body: &mut [u8], frame: &[u8], c: u8) {
    let len = (frame.len() as u16).to_be_bytes();
    gf::mul_add(&mut body[..LEN_PREFIX], &len, c);
    let end = LEN_PREFIX + frame.len();
    gf::mul_add(&mut body[LEN_PREFIX..end], frame, c);
}

fn frame_of(symbol: &[u8]) -> Option<Vec<u8>> {
    let len = u16::from_be_bytes([*symbol.first()?, *symbol.get(1)?]) as usize;
    if len == 0 || LEN_PREFIX + len > symbol.len() {
        return None;
    }
    Some(symbol[LEN_PREFIX..LEN_PREFIX + len].to_vec())
}

pub struct Encoder {
    generation: u32,
    cap: usize,
    window: Vec<Vec<u8>>,
    symbol: usize,
    loss: f64,
    seed: u32,
    opened: Option<Instant>,
    protected: bool,
    continuous: bool,
    pub sent: u64,
    pub repaired: u64,
}

impl Encoder {
    pub fn new(cap: usize) -> Encoder {
        Encoder {
            generation: 1,
            cap: cap.clamp(1, MAX_GEN),
            window: Vec::new(),
            symbol: 0,
            loss: 0.0,
            seed: 0x5bf0_3635,
            opened: None,
            protected: false,
            continuous: false,
            sent: 0,
            repaired: 0,
        }
    }

    pub fn set_loss(&mut self, ratio: f64) {
        self.loss = if ratio.is_finite() {
            ratio.clamp(0.0, 0.9)
        } else {
            0.0
        };
    }

    pub fn loss(&self) -> f64 {
        self.loss
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn open(&self) -> usize {
        self.window.len()
    }

    pub fn full(&self) -> bool {
        self.window.len() >= self.cap
    }

    pub fn due(&self, now: Instant, after: Duration) -> bool {
        self.opened
            .is_some_and(|t| now.saturating_duration_since(t) >= after)
    }

    pub fn set_continuous(&mut self, on: bool) {
        self.continuous = on;
    }

    pub fn repairs(&self) -> usize {
        let k = self.window.len();
        if k == 0 || !self.protected {
            return 0;
        }
        let want = (k as f64 * self.loss / (1.0 - self.loss) * MARGIN).ceil();
        (want as usize).clamp(1, k)
    }

    pub fn push(&mut self, frame: &[u8], now: Instant) -> Vec<u8> {
        if self.opened.is_none() {
            self.opened = Some(now);
            self.protected = self.continuous || self.loss > FLOOR;
        }
        let idx = self.window.len() as u8;
        let mut out = Vec::with_capacity(CSRC_HDR + frame.len());
        out.push(T_CSRC);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.push(if self.protected { idx | PROTECTED } else { idx });
        out.extend_from_slice(frame);
        if self.protected {
            self.window.push(frame.to_vec());
            self.symbol = self.symbol.max(LEN_PREFIX + frame.len());
        } else {
            self.window.push(Vec::new());
        }
        self.sent += 1;
        out
    }

    pub fn close(&mut self) -> Vec<Vec<u8>> {
        let k = self.window.len();
        if k == 0 {
            return Vec::new();
        }
        let n = self.repairs();
        let symbol = self.symbol;
        let mut coeff = vec![0u8; k];
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            self.seed = self
                .seed
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            gf::coefficients(self.seed, &mut coeff);
            let mut body = vec![0u8; symbol];
            for (j, frame) in self.window.iter().enumerate() {
                add_symbol(&mut body, frame, coeff[j]);
            }
            let mut d = Vec::with_capacity(CREP_HDR + symbol);
            d.push(T_CREP);
            d.extend_from_slice(&self.generation.to_be_bytes());
            d.push(k as u8);
            d.extend_from_slice(&self.seed.to_be_bytes());
            d.extend_from_slice(&(symbol as u16).to_be_bytes());
            d.extend_from_slice(&body);
            out.push(d);
        }
        self.repaired += n as u64;
        self.window.clear();
        self.symbol = 0;
        self.opened = None;
        self.protected = false;
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.generation = 1;
        }
        out
    }
}

struct Repair {
    seed: u32,
    symbol: usize,
    body: Vec<u8>,
}

struct Group {
    k: Option<usize>,
    source: BTreeMap<usize, Vec<u8>>,
    repairs: Vec<Repair>,
    seen: Instant,
    settled: bool,
}

impl Group {
    fn new(now: Instant) -> Group {
        Group {
            k: None,
            source: BTreeMap::new(),
            repairs: Vec::new(),
            seen: now,
            settled: false,
        }
    }

    fn missing(&self) -> Vec<usize> {
        match self.k {
            Some(k) => (0..k).filter(|i| !self.source.contains_key(i)).collect(),
            None => Vec::new(),
        }
    }

    fn complete(&self) -> bool {
        self.k.is_some_and(|k| self.source.len() >= k)
    }

    fn solve(&mut self) -> Vec<Vec<u8>> {
        let missing = self.missing();
        let Some(k) = self.k else {
            return Vec::new();
        };
        if missing.is_empty() {
            self.settled = true;
            return Vec::new();
        }
        if missing.len() > MAX_SOLVE || self.repairs.len() < missing.len() {
            return Vec::new();
        }
        let symbol = self.repairs[0].symbol;
        let m = missing.len();
        if self
            .source
            .iter()
            .any(|(idx, frame)| *idx >= k || LEN_PREFIX + frame.len() > symbol)
        {
            return Vec::new();
        }
        let mut coeff = vec![0u8; k];
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for r in self.repairs.iter().filter(|r| r.symbol == symbol) {
            gf::coefficients(r.seed, &mut coeff);
            let mut rhs = r.body.clone();
            for (idx, frame) in &self.source {
                add_symbol(&mut rhs, frame, coeff[*idx]);
            }
            rows.push((missing.iter().map(|i| coeff[*i]).collect(), rhs));
        }
        if rows.len() < m {
            return Vec::new();
        }
        let mut used = 0;
        for col in 0..m {
            let Some(p) = (used..rows.len()).find(|&r| rows[r].0[col] != 0) else {
                return Vec::new();
            };
            rows.swap(used, p);
            let factor = gf::inv(rows[used].0[col]);
            gf::scale(&mut rows[used].0, factor);
            gf::scale(&mut rows[used].1, factor);
            let (pivot_coeff, pivot_rhs) = (rows[used].0.clone(), rows[used].1.clone());
            for (i, row) in rows.iter_mut().enumerate() {
                if i == used {
                    continue;
                }
                let f = row.0[col];
                if f == 0 {
                    continue;
                }
                gf::mul_add(&mut row.0, &pivot_coeff, f);
                gf::mul_add(&mut row.1, &pivot_rhs, f);
            }
            used += 1;
        }
        let mut out = Vec::with_capacity(m);
        for (slot, idx) in missing.iter().enumerate() {
            if let Some(frame) = frame_of(&rows[slot].1) {
                self.source.insert(*idx, frame.clone());
                out.push(frame);
            }
        }
        self.settled = self.missing().is_empty();
        out
    }
}

#[derive(Default, Clone, Copy)]
pub struct Counters {
    pub source: u64,
    pub repairs: u64,
    pub recovered: u64,
    pub unrecovered: u64,
    pub duplicate: u64,
    pub dropped: u64,
}

pub struct Decoder {
    groups: BTreeMap<u32, Group>,
    pub counters: Counters,
}

impl Default for Decoder {
    fn default() -> Decoder {
        Decoder::new()
    }
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder {
            groups: BTreeMap::new(),
            counters: Counters::default(),
        }
    }

    pub fn held(&self) -> usize {
        self.groups.len()
    }

    pub fn push(&mut self, d: &[u8], now: Instant, out: &mut Vec<Vec<u8>>) {
        match d.first() {
            Some(&T_CSRC) if d.len() > CSRC_HDR => {
                let generation = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
                let idx = (d[5] & IDX_MASK) as usize;
                if idx >= MAX_GEN {
                    self.counters.dropped += 1;
                    return;
                }
                let frame = d[CSRC_HDR..].to_vec();
                self.counters.source += 1;
                if d[5] & PROTECTED == 0 {
                    out.push(frame);
                    return;
                }
                let group = self
                    .groups
                    .entry(generation)
                    .or_insert_with(|| Group::new(now));
                if group.settled || group.source.contains_key(&idx) {
                    self.counters.duplicate += 1;
                    return;
                }
                group.source.insert(idx, frame.clone());
                out.push(frame);
                if group.complete() {
                    group.settled = true;
                } else if group.k.is_some() {
                    let got = group.solve();
                    self.counters.recovered += got.len() as u64;
                    out.extend(got);
                }
            }
            Some(&T_CREP) if d.len() > CREP_HDR => {
                let generation = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
                let k = d[5] as usize;
                let seed = u32::from_be_bytes([d[6], d[7], d[8], d[9]]);
                let symbol = u16::from_be_bytes([d[10], d[11]]) as usize;
                if k == 0 || k > MAX_GEN || symbol != d.len() - CREP_HDR {
                    self.counters.dropped += 1;
                    return;
                }
                self.counters.repairs += 1;
                let group = self
                    .groups
                    .entry(generation)
                    .or_insert_with(|| Group::new(now));
                if group.settled {
                    return;
                }
                group.k = Some(k);
                if group.repairs.len() < MAX_GEN {
                    group.repairs.push(Repair {
                        seed,
                        symbol,
                        body: d[CREP_HDR..].to_vec(),
                    });
                }
                let got = group.solve();
                self.counters.recovered += got.len() as u64;
                out.extend(got);
            }
            _ => self.counters.dropped += 1,
        }
        self.trim();
    }

    fn trim(&mut self) {
        while self.groups.len() > GENS_HELD {
            let Some((&oldest, _)) = self.groups.iter().next() else {
                return;
            };
            self.retire(oldest);
        }
    }

    fn retire(&mut self, generation: u32) {
        if let Some(group) = self.groups.remove(&generation) {
            if !group.settled {
                self.counters.unrecovered += group.missing().len() as u64;
            }
        }
    }

    pub fn flush(&mut self, now: Instant, hold: Duration) {
        let stale: Vec<u32> = self
            .groups
            .iter()
            .filter(|(_, g)| now.saturating_duration_since(g.seen) >= hold)
            .map(|(k, _)| *k)
            .collect();
        for generation in stale {
            self.retire(generation);
        }
    }
}

use std::io;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::code::{self, Decoder, Encoder};
use crate::wire::{T_CREP, T_CSRC};

use super::{Carrier, Pacer};

const T_REPORT: u8 = 0x22;
const REPORT_EVERY: Duration = Duration::from_millis(100);
const PROBE_WEIGHT: u32 = 40;
const FULL_WEIGHT: u32 = 1000;
const WEIGHT_DOWN: f64 = 0.8;
const WEIGHT_UP: f64 = 0.25;
const DARK_AFTER: Duration = Duration::from_secs(3);

pub struct Door {
    pub carrier: Arc<dyn Carrier>,
    pub name: &'static str,
}

struct DoorState {
    carrier: Arc<dyn Carrier>,
    name: &'static str,
    sent: AtomicU64,
    recv: AtomicU64,
    weight: AtomicU64,
    credit: Mutex<f64>,
    last_recv: Mutex<Instant>,
}

impl DoorState {
    fn health(&self) -> f64 {
        self.weight.load(Relaxed) as f64 / FULL_WEIGHT as f64
    }
}

struct Tx {
    enc: Encoder,
    last_report: Vec<u64>,
    last_sent: Vec<u64>,
}

struct Rx {
    dec: Decoder,
    ready: std::collections::VecDeque<Vec<u8>>,
}

pub struct Braid {
    doors: Vec<DoorState>,
    tx: Mutex<Tx>,
    rx: tokio::sync::Mutex<Rx>,
    incoming: tokio::sync::Mutex<mpsc::Receiver<(usize, Vec<u8>)>>,
    mtu: usize,
}

fn reader(idx: usize, carrier: Arc<dyn Carrier>, tx: mpsc::Sender<(usize, Vec<u8>)>) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; carrier.mtu() + 128];
        loop {
            match carrier.recv(&mut buf).await {
                Ok(n) if n > 0 => {
                    if tx.send((idx, buf[..n].to_vec())).await.is_err() {
                        return;
                    }
                }
                Ok(_) => continue,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
    });
}

impl Braid {
    pub fn new(doors: Vec<Door>, cap: usize) -> Arc<Braid> {
        assert!(!doors.is_empty(), "braid needs at least one door");
        let mtu = code::payload(doors.iter().map(|d| d.carrier.mtu()).min().unwrap_or(0));
        let (tx_chan, rx_chan) = mpsc::channel(1024);
        let states: Vec<DoorState> = doors
            .into_iter()
            .enumerate()
            .map(|(i, d)| {
                reader(i, d.carrier.clone(), tx_chan.clone());
                DoorState {
                    carrier: d.carrier,
                    name: d.name,
                    sent: AtomicU64::new(0),
                    recv: AtomicU64::new(0),
                    weight: AtomicU64::new(FULL_WEIGHT as u64),
                    credit: Mutex::new(0.0),
                    last_recv: Mutex::new(Instant::now()),
                }
            })
            .collect();
        let n = states.len();
        let g = Arc::new(Braid {
            doors: states,
            tx: Mutex::new(Tx {
                enc: {
                    let mut e = Encoder::new(cap);
                    e.set_continuous(true);
                    e
                },
                last_report: vec![0; n],
                last_sent: vec![0; n],
            }),
            rx: tokio::sync::Mutex::new(Rx {
                dec: Decoder::new(),
                ready: std::collections::VecDeque::new(),
            }),
            incoming: tokio::sync::Mutex::new(rx_chan),
            mtu,
        });
        spawn_maintenance(g.clone());
        g
    }

    pub fn door_health(&self) -> Vec<(&'static str, f64)> {
        self.doors.iter().map(|d| (d.name, d.health())).collect()
    }

    fn pick(&self) -> usize {
        let mut total = 0.0;
        let mut best = 0;
        let mut best_credit = f64::MIN;
        for (i, d) in self.doors.iter().enumerate() {
            let w = d.weight.load(Relaxed).max(1) as f64;
            total += w;
            let mut c = d.credit.lock().unwrap();
            *c += w;
            if *c > best_credit {
                best_credit = *c;
                best = i;
            }
        }
        *self.doors[best].credit.lock().unwrap() -= total;
        best
    }

    async fn spray(&self, coded: &[u8]) -> io::Result<()> {
        let n = self.doors.len();
        for _ in 0..n {
            let i = self.pick();
            self.doors[i].sent.fetch_add(1, Relaxed);
            match self.doors[i].carrier.send(coded).await {
                Ok(()) => return Ok(()),
                Err(e) if crate::session::too_big(&e) => return Err(e),
                Err(_) => {
                    lower(&self.doors[i]);
                    continue;
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "every braid door refused the datagram",
        ))
    }

    fn take_report(&self, idx: usize, body: &[u8]) {
        if body.len() < 5 {
            return;
        }
        let loss_ppm = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let count = body[4] as usize;
        let mut tx = self.tx.lock().unwrap();
        tx.enc.set_loss(loss_ppm as f64 / 1_000_000.0);
        if body.len() < 5 + count * 8 {
            return;
        }
        for i in 0..count.min(self.doors.len()) {
            let o = 5 + i * 8;
            let delivered = u64::from_be_bytes(body[o..o + 8].try_into().unwrap());
            let prev_report = tx.last_report[i];
            let prev_sent = tx.last_sent[i];
            let sent_now = self.doors[i].sent.load(Relaxed);
            tx.last_report[i] = delivered;
            tx.last_sent[i] = sent_now;
            let got = delivered.saturating_sub(prev_report);
            let put = sent_now.saturating_sub(prev_sent);
            if put >= 4 {
                let ratio = got as f64 / put as f64;
                adjust(&self.doors[i], ratio);
            }
        }
        let _ = idx;
    }

    fn report_body(&self) -> Vec<u8> {
        let mut rx = self.rx.try_lock();
        let loss = rx.as_mut().map_or(0.0, |r| {
            let c = r.dec.counters;
            let seen = c.source + c.recovered + c.unrecovered;
            if seen == 0 {
                0.0
            } else {
                (c.recovered + c.unrecovered) as f64 / seen as f64
            }
        });
        let ppm = (loss * 1_000_000.0) as u32;
        let mut body = Vec::with_capacity(5 + self.doors.len() * 8);
        body.push(T_REPORT);
        body.extend_from_slice(&ppm.to_be_bytes());
        body.push(self.doors.len() as u8);
        for d in &self.doors {
            body.extend_from_slice(&d.recv.load(Relaxed).to_be_bytes());
        }
        body
    }
}

fn lower(d: &DoorState) {
    let w = d.weight.load(Relaxed);
    d.weight.store(((w as f64) * WEIGHT_DOWN) as u64, Relaxed);
}

fn adjust(d: &DoorState, delivery_ratio: f64) {
    let r = delivery_ratio.clamp(0.0, 1.0);
    let target = (PROBE_WEIGHT as f64).max(r * r * FULL_WEIGHT as f64);
    let w = d.weight.load(Relaxed) as f64;
    let rate = if target < w { WEIGHT_DOWN } else { WEIGHT_UP };
    let next = w + (target - w) * rate;
    d.weight.store(next.round().max(1.0) as u64, Relaxed);
}

fn spawn_maintenance(g: Arc<Braid>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(REPORT_EVERY);
        loop {
            tick.tick().await;
            if Arc::strong_count(&g) == 1 {
                return;
            }
            flush_due(&g).await;
            revive_dark(&g);
            let body = g.report_body();
            let best = (0..g.doors.len())
                .max_by_key(|&i| g.doors[i].weight.load(Relaxed))
                .unwrap_or(0);
            let _ = g.doors[best].carrier.send(&body).await;
        }
    });
}

async fn flush_due(g: &Arc<Braid>) {
    let repairs = {
        let mut tx = g.tx.lock().unwrap();
        if tx.enc.due(Instant::now(), code::HOLD) {
            tx.enc.close()
        } else {
            Vec::new()
        }
    };
    for r in repairs {
        let _ = g.spray(&r).await;
    }
}

fn revive_dark(g: &Arc<Braid>) {
    let now = Instant::now();
    for d in &g.doors {
        let last = *d.last_recv.lock().unwrap();
        if now.duration_since(last) > DARK_AFTER {
            let w = d.weight.load(Relaxed);
            if w < PROBE_WEIGHT as u64 {
                d.weight.store(PROBE_WEIGHT as u64, Relaxed);
            }
        }
    }
}

#[async_trait]
impl Carrier for Braid {
    async fn send(&self, datagram: &[u8]) -> io::Result<()> {
        let (source, repairs) = {
            let mut tx = self.tx.lock().unwrap();
            let now = Instant::now();
            let source = tx.enc.push(datagram, now);
            let repairs = if tx.enc.full() {
                tx.enc.close()
            } else {
                Vec::new()
            };
            (source, repairs)
        };
        self.spray(&source).await?;
        for r in repairs {
            self.spray(&r).await?;
        }
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            {
                let mut rx = self.rx.lock().await;
                if let Some(frame) = rx.ready.pop_front() {
                    let n = frame.len().min(buf.len());
                    buf[..n].copy_from_slice(&frame[..n]);
                    return Ok(n);
                }
            }
            let (idx, dg) = {
                let mut inbox = self.incoming.lock().await;
                match inbox.recv().await {
                    Some(v) => v,
                    None => return Err(io::ErrorKind::UnexpectedEof.into()),
                }
            };
            self.doors[idx].recv.fetch_add(1, Relaxed);
            *self.doors[idx].last_recv.lock().unwrap() = Instant::now();
            match dg.first() {
                Some(&T_REPORT) => self.take_report(idx, &dg[1..]),
                Some(&T_CSRC | &T_CREP) => {
                    let mut rx = self.rx.lock().await;
                    let now = Instant::now();
                    let mut out = Vec::new();
                    rx.dec.push(&dg, now, &mut out);
                    rx.dec.flush(now, code::HOLD);
                    for f in out {
                        rx.ready.push_back(f);
                    }
                }
                _ => {}
            }
        }
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn batch_size(&self) -> usize {
        1
    }

    fn pacer(&self) -> Option<&Pacer> {
        None
    }
}

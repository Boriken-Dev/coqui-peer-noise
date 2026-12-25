//! Sealing and opening a `Session`'s records, one key kept for the session. No framework: run with
//! `cargo bench --bench session`, and pass a number to change the rounds (default 3).
//!
//! Each line is one message length: MB/s of message bytes and the time per record, for `seal` and
//! for `open` of the records just sealed.

use std::hint::black_box;
use std::time::{Duration, Instant};

use coqui_peer::{Handshake, Method};
use coqui_peer_noise::{Identity, Noise, NoiseHandshake, Session, Trust};

/// Moves messages between the two sides until both finish.
fn exchange(a: &mut NoiseHandshake, b: &mut NoiseHandshake) {
    while !(a.is_complete() && b.is_complete()) {
        while let Some(message) = a.transmit().unwrap() {
            b.receive(&message).unwrap();
        }
        while let Some(message) = b.transmit().unwrap() {
            a.receive(&message).unwrap();
        }
    }
}

fn pair() -> (Session, Session) {
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let dialing = Noise::builder()
        .identity(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build()
        .unwrap();
    let listening = Noise::builder()
        .identity(server)
        .initiators(Trust::pinned([client.peer_id()]))
        .build()
        .unwrap();
    let (mut a, mut b) = (
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
    );
    exchange(&mut a, &mut b);
    (a.finish().unwrap().session, b.finish().unwrap().session)
}

/// Seals `count` messages of `length` bytes and opens them: the time of each half.
fn measure(length: usize, count: usize) -> (Duration, Duration) {
    let (mut near, mut far) = pair();
    let message = vec![0x5a; length];
    let mut records = Vec::with_capacity(count);
    let started = Instant::now();
    for _ in 0..count {
        records.push(near.seal(black_box(&message)).unwrap());
    }
    let sealing = started.elapsed();
    let started = Instant::now();
    for record in &records {
        black_box(far.open(black_box(record)).unwrap());
    }
    (sealing, started.elapsed())
}

fn main() {
    let rounds: usize = std::env::args()
        .skip(1)
        .find_map(|argument| argument.parse().ok())
        .unwrap_or(3);
    // About 64 MiB of messages per length, so that each length runs for a comparable time.
    let lengths = [(100, 1 << 16), (1024, 1 << 15), (65536, 1 << 10)];
    for round in 0..rounds {
        for (length, count) in lengths {
            let (sealing, opening) = measure(length, count);
            let rate = |spent: Duration| (length * count) as f64 / spent.as_secs_f64() / 1e6;
            let each = |spent: Duration| spent.as_nanos() as f64 / count as f64;
            println!(
                "round {round} {length:>6} B: seal {:>7.0} MB/s {:>9.0} ns, open {:>7.0} MB/s {:>9.0} ns",
                rate(sealing),
                each(sealing),
                rate(opening),
                each(opening),
            );
        }
    }
}

//! The time `--host-timeout` clocks are read with (`core::hosttimeout`).
//!
//! One monotonic epoch for the whole process, so a host's clock, started by
//! one phase and stopped by another, measures every interval against the same
//! origin. Monotonic, so an interval cannot come out negative, which a wall
//! clock stepped back between a start and a stop could make it (the divergence
//! `core::hosttimeout` notes).

use std::sync::OnceLock;
use std::time::Instant;

use nmap_core::engine::SendKind;
use nmap_core::hosttimeout::Timeval;

/// The epoch: the first time any clock was read.
fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Now, as a `timeval` since the epoch.
#[must_use]
pub fn now() -> Timeval {
    let micros = i64::try_from(epoch().elapsed().as_micros()).unwrap_or(i64::MAX);
    Timeval::from_micros(micros)
}

/// The time a pass of sends goes by, as 7.94's `USI->now`: read when a kind
/// of send begins its turn (`scan_engine.cc:2238`, `:2262`, `:2419`) and
/// after each send (`scan_engine_raw.cc:1430`,
/// `scan_engine_connect.cc:519`), not for each host offered one, which with
/// thousands of hosts was most of a scan's work (`scan-many-hosts-slow`).
pub(crate) struct PassClock {
    start: Instant,
    kind: Option<SendKind>,
    /// Microseconds since the scan's start.
    pub(crate) us: i64,
    /// The host timeouts' time ([`now`]).
    pub(crate) host: Timeval,
}

impl PassClock {
    /// A pass of the scan begun at `start`.
    pub(crate) fn new(start: Instant) -> Self {
        let mut clock = PassClock {
            start,
            kind: None,
            us: 0,
            host: Timeval::from_micros(0),
        };
        clock.read();
        clock
    }

    /// `kind` is offered: read the clock if its turn just began.
    pub(crate) fn turn(&mut self, kind: SendKind) {
        if self.kind != Some(kind) {
            self.kind = Some(kind);
            self.read();
        }
    }

    /// Read the clock: a probe was sent.
    pub(crate) fn read(&mut self) {
        self.us = i64::try_from(self.start.elapsed().as_micros()).unwrap_or(i64::MAX);
        self.host = now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_does_not_go_back() {
        let a = now();
        let b = now();
        assert!(b >= a);
    }

    #[test]
    fn a_pass_reads_its_clock_at_each_turn_and_send() {
        let wait = || std::thread::sleep(std::time::Duration::from_millis(2));
        let mut clock = PassClock::new(Instant::now());
        clock.turn(SendKind::Retransmit);
        let (us, host) = (clock.us, clock.host);
        wait();
        clock.turn(SendKind::Retransmit);
        assert_eq!((clock.us, clock.host), (us, host), "the same turn");
        clock.turn(SendKind::Fresh);
        assert!(clock.us > us && clock.host > host, "the next turn");
        let us = clock.us;
        wait();
        clock.read();
        assert!(clock.us > us, "a send");
    }
}

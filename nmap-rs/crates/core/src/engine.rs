//! Scan-engine scheduling — the pure decision core of nmap's `ultra_scan`
//! (`scan_engine.cc`), split from all I/O. This is the "brain" the async driver
//! (Milestone 2, `sys`) will call: given what has come back so far, it decides
//! **whether another probe may be launched now**, **which probe** that is, and
//! **when the host is finished** — driving the congestion window
//! ([`crate::congestion`]) and the RTT-timeout estimator ([`crate::timing`]).
//!
//! Three pieces, all pure:
//!   - [`HostScheduler`] — the per-host scheduler: the congestion gate
//!     `cwnd >= num_probes_active + 0.5` (nmap's `HostScanStats::sendOK`), the
//!     retransmission queue with 7.94's adaptive try limit (`allowedTryno`)
//!     and its bench, and the completion test.
//!   - [`GroupScheduler`] — the cross-host congestion window (`GroupScanStats`),
//!     bounding *total* probes in flight across a multi-host group.
//!   - [`RateLimiter`] — `--min-rate` / `--max-rate` pacing (`probeSent` +
//!     `sendOK`), expressed over integer-µs timestamps the driver supplies.
//!
//! Purity is the safety story: no sockets, no `Instant::now()`, so every
//! transition is a total function of (state, event) and is exhaustively testable.
//! The caller (the `sys` driver) owns the clock and feeds elapsed times in as
//! plain integers; this module never blocks or reaches for I/O.

use std::collections::VecDeque;

use crate::congestion::{PerfVars, TimingVals};
use crate::model::PortState;
use crate::timing::{TimeoutInfo, TimingParams, TimingTemplate};

/// One outstanding probe: a port and which attempt this is (`0` = first try).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub port: u16,
    /// Attempt number, 0-based. `tryno + 1 == max_tries` is the last attempt.
    pub tryno: u32,
}

/// Per-host probe scheduler — the port of the scheduling subset of
/// `HostScanStats`. Drives one host's ports through the congestion-controlled
/// send/retransmit loop.
#[derive(Clone, Debug)]
pub struct HostScheduler {
    perf: PerfVars,
    params: TimingParams,
    /// Host congestion window.
    timing: TimingVals,
    /// Host RTT / probe-timeout estimator.
    to: TimeoutInfo,
    /// Total attempts allowed per port (`1 + max_retransmissions`); the
    /// highest try number is one less (`perf.tryno_cap`).
    max_tries: u32,
    /// The highest try number that has been answered, raising the try
    /// limit (`HostScanStats::max_successful_tryno`).
    max_successful_tryno: u32,
    /// When the window last dropped, in the driver's µs (`last_drop`); only
    /// a probe sent after it can drop it again, one decrease per batch.
    last_drop_us: Option<i64>,
    /// Ports not yet tried (each enters at `tryno 0`).
    fresh: VecDeque<u16>,
    /// Probes that timed out and need another attempt.
    retransmit: VecDeque<Probe>,
    /// Timed-out probes at the try limit, waiting to learn whether it rises
    /// (`probe_bench`).
    bench: Vec<Probe>,
    /// Ports given up on since the driver last asked: resolved with no
    /// answer, their scan's default state theirs.
    given_up: Vec<u16>,
    /// Probes currently in flight (`num_probes_active`).
    active: u32,
    /// Ports that reached a definitive outcome (a reply, or exhausted retries).
    resolved: u32,
    /// Total ports to scan.
    total: u32,
}

impl HostScheduler {
    /// Build a scheduler for `ports` under a `-T` template. Congestion constants
    /// come from [`PerfVars::new`]; the per-port try cap and timeout bounds come
    /// from the template's [`TimingParams`].
    pub fn new(ports: &[u16], template: TimingTemplate) -> Self {
        let params = TimingParams::for_template(template);
        Self::with_params(ports, template, params, 0, 0)
    }

    /// Like [`new`](Self::new) but with explicit `--min-parallelism` /
    /// `--max-parallelism` (`0` = nmap default) feeding the congestion window.
    pub fn with_params(
        ports: &[u16],
        template: TimingTemplate,
        params: TimingParams,
        min_parallelism: u32,
        max_parallelism: u32,
    ) -> Self {
        let perf = PerfVars::new(template, min_parallelism, max_parallelism);
        let timing = TimingVals::new_host(&perf);
        let to = TimeoutInfo::new(&params);
        // At least one attempt; `max_retransmissions` additional tries.
        let max_tries = params.max_retransmissions.saturating_add(1);
        let total = u32::try_from(ports.len()).unwrap_or(u32::MAX);
        HostScheduler {
            perf,
            params,
            timing,
            to,
            max_tries,
            max_successful_tryno: 0,
            last_drop_us: None,
            fresh: ports.iter().copied().collect(),
            retransmit: VecDeque::new(),
            bench: Vec::new(),
            given_up: Vec::new(),
            active: 0,
            resolved: 0,
            total,
        }
    }

    /// Is there any probe waiting to be sent (fresh port or pending retransmit)?
    fn has_work(&self) -> bool {
        !self.fresh.is_empty() || !self.retransmit.is_empty()
    }

    /// May another probe be launched right now? The port of the congestion gate
    /// in `HostScanStats::sendOK`: the window must have room
    /// (`cwnd >= num_probes_active + 0.5`) **and** there must be work to do.
    /// (The wall-clock scan-delay / rate-limit gates are the driver's job.)
    pub fn may_send(&self) -> bool {
        self.timing.cwnd >= f64::from(self.active) + 0.5 && self.has_work()
    }

    /// Take the next probe to send, or `None` if the gate is closed or there is
    /// no work. Retransmits are preferred over fresh ports (as in nmap, pending
    /// retries drain before new ports open). Marks the probe in flight.
    pub fn next_probe(&mut self) -> Option<Probe> {
        if !self.may_send() {
            return None;
        }
        let probe = if let Some(p) = self.retransmit.pop_front() {
            p
        } else {
            // has_work() guaranteed a fresh port if the retransmit queue is empty.
            Probe {
                port: self.fresh.pop_front()?,
                tryno: 0,
            }
        };
        self.active = self.active.saturating_add(1);
        Some(probe)
    }

    /// Record a reply to an in-flight probe, sent at `sent_us` and seen at
    /// `now_us` (the driver's µs): the port is resolved and the RTT (`rtt_us`)
    /// folds into the timeout estimate (`ultrascan_adjust_timeouts`). Then
    /// `ultrascan_adjust_timing` (`scan_engine.cc:1607-1640`): an answer to a
    /// retransmission means an earlier try was lost, so the window drops,
    /// once per batch (only a probe sent after the last drop drops it); every
    /// answer then grows it. An answered try above any before raises the try
    /// limit (`max_successful_tryno`, `:2157-2160`).
    pub fn on_reply(&mut self, probe: Probe, rtt_us: i64, sent_us: i64, now_us: i64) {
        debug_assert!(self.active > 0, "reply with no probe in flight");
        // The drop sees this probe still active: 7.94 destroys it after
        // (`:2200`).
        let in_flight = self.active;
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        if probe.tryno > 0 && self.last_drop_us.is_none_or(|d| sent_us > d) {
            self.timing.drop(in_flight, &self.perf);
            self.last_drop_us = Some(now_us);
        }
        self.timing.ack(&self.perf, 1.0);
        self.to.adjust(rtt_us, &self.params);
        self.max_successful_tryno = self.max_successful_tryno.max(probe.tryno);
        self.resolved = self.resolved.saturating_add(1);
        self.settle();
    }

    /// Whether an answer in `state` to try `tryno` adjusts timing, or is
    /// taken with [`on_reply_untimed`](Self::on_reply_untimed): 7.94's
    /// `adjust_timing` (`scan_engine.cc:2102-2150`). A first try always
    /// does. A retry's does not when it says filtered, an ICMP error that
    /// may be rate limited or from another host, in a scan where silence is
    /// not open (`noresp_open_scan`, `:859-884`); nor when it says closed
    /// under `defeat_rst_ratelimit` (`--open`) in such a scan.
    pub fn adjusts_timing(&self, tryno: u32, state: PortState, noresp_open_scan: bool) -> bool {
        if tryno == 0 || noresp_open_scan {
            return true;
        }
        match state {
            PortState::Filtered => false,
            PortState::Closed => !self.params.defeat_rst_ratelimit,
            _ => true,
        }
    }

    /// Record an answer that resolves the port and folds its RTT into the
    /// timeout estimate (`ultrascan_adjust_timeouts`) but leaves the
    /// congestion window alone: an ICMP error answering a retransmission,
    /// which 7.94 does not let adjust timing, as such errors are often rate
    /// limited (RFC 1812; `scan_engine.cc:2107-2118`). Nor does it count
    /// toward the window's growth scale or raise the try limit: 7.94 does
    /// both only in the branch it skips here (`scan_engine.cc:1612-1616`,
    /// `:2154-2160`).
    pub fn on_reply_untimed(&mut self, _probe: Probe, rtt_us: i64) {
        debug_assert!(self.active > 0, "reply with no probe in flight");
        self.active = self.active.saturating_sub(1);
        self.to.adjust(rtt_us, &self.params);
        self.resolved = self.resolved.saturating_add(1);
        self.settle();
    }

    /// Record that an in-flight probe timed out (`markProbeTimedout`,
    /// `scan_engine.cc:1672-1681`). The window stays: 7.94 counts the
    /// expected reply toward the growth scale and takes no drop for a
    /// silent probe, only for an answered retransmission (`:1618-1633`).
    /// The port is tried again if its try number is under the limit
    /// ([`allowed_tryno`](Self::allowed_tryno)); otherwise it waits on the
    /// bench until the limit rises or is known never to.
    pub fn on_timeout(&mut self, probe: Probe) {
        debug_assert!(self.active > 0, "timeout with no probe in flight");
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.bench.push(probe);
        self.settle();
    }

    /// The highest try number a probe may be sent with
    /// (`HostScanStats::allowedTryno`, `scan_engine.cc:675-690`): one past
    /// the highest answered, at least 1, at most `--max-retries`. Also
    /// whether it sits at that cap.
    fn allowed_tryno(&self) -> (u32, bool) {
        let cap = self.max_tries.saturating_sub(1);
        let maxval = self.max_successful_tryno.saturating_add(1).max(1);
        if maxval > cap {
            (cap, true)
        } else {
            (maxval, false)
        }
    }

    /// The bench's fate, as `processData` decides it each pass
    /// (`scan_engine.cc:2607-2680`): a probe under the try limit goes back
    /// for another try (`retransmitBench`); one at it is given up once the
    /// limit can rise no further (`dismissBench`) — at the cap, or with
    /// nothing in flight or left to send that could raise it.
    fn settle(&mut self) {
        if self.bench.is_empty() {
            return;
        }
        let (maxval, capped) = self.allowed_tryno();
        let mut waiting = Vec::new();
        for p in std::mem::take(&mut self.bench) {
            if p.tryno < maxval {
                self.retransmit.push_back(Probe {
                    port: p.port,
                    tryno: p.tryno.saturating_add(1),
                });
            } else {
                waiting.push(p);
            }
        }
        let may_increase =
            !capped && (self.active > 0 || !self.fresh.is_empty() || !self.retransmit.is_empty());
        if may_increase {
            self.bench = waiting;
        } else {
            for p in waiting {
                self.resolved = self.resolved.saturating_add(1);
                self.given_up.push(p.port);
            }
        }
    }

    /// The ports given up on since the last call, each resolved with no
    /// answer: the driver gives them its scan's default state.
    pub fn take_given_up(&mut self) -> Vec<u16> {
        std::mem::take(&mut self.given_up)
    }

    /// The current per-probe timeout in microseconds (the estimator's `timeout`).
    pub fn probe_timeout_us(&self) -> i64 {
        self.to.timeout
    }

    /// Probes in flight right now.
    pub fn in_flight(&self) -> u32 {
        self.active
    }

    /// The current congestion window (probes).
    pub fn cwnd(&self) -> f64 {
        self.timing.cwnd
    }

    /// Ports that have reached a definitive outcome.
    pub fn resolved(&self) -> u32 {
        self.resolved
    }

    /// Is the host scan finished? Every port resolved and nothing left in flight
    /// or queued.
    pub fn is_done(&self) -> bool {
        self.active == 0 && !self.has_work() && self.bench.is_empty() && self.resolved >= self.total
    }
}

/// Cross-host congestion control — the port of the scheduling subset of nmap's
/// `GroupScanStats`. When more than one host is still being scanned, a shared
/// **group** congestion window bounds the *total* probes in flight across all
/// hosts, so a large host group can't collectively overrun the network even
/// though each host's own window is small. Pure — the driver owns the clock.
#[derive(Clone, Debug)]
pub struct GroupScheduler {
    perf: PerfVars,
    timing: TimingVals,
    /// Total probes in flight across all hosts in the group.
    active: u32,
    /// When the group window last dropped (`gstats->timing.last_drop`).
    last_drop_us: Option<i64>,
}

impl GroupScheduler {
    /// A fresh group window under a `-T` template (`cwnd = group_initial_cwnd`).
    pub fn new(template: TimingTemplate, min_parallelism: u32, max_parallelism: u32) -> Self {
        let perf = PerfVars::new(template, min_parallelism, max_parallelism);
        let timing = TimingVals::new_group(&perf);
        GroupScheduler {
            perf,
            timing,
            active: 0,
            last_drop_us: None,
        }
    }

    /// May the group admit another probe right now? Mirrors the group congestion
    /// gate in `GroupScanStats::sendOK`: with fewer than two hosts still
    /// incomplete, the group defers entirely to per-host control (returns
    /// `true`); otherwise the group window must have room
    /// (`cwnd >= active + 0.5`). The wall-clock rate/pacing gates are the
    /// driver's job (see [`RateLimiter`]).
    pub fn may_admit(&self, incomplete_hosts: usize) -> bool {
        if incomplete_hosts < 2 {
            return true;
        }
        self.timing.cwnd >= f64::from(self.active) + 0.5
    }

    /// Account a probe launched into the group.
    pub fn on_send(&mut self) {
        self.active = self.active.saturating_add(1);
    }

    /// A reply resolved a probe of try `tryno`, sent at `sent_us` and seen at
    /// `now_us`, somewhere in the group: free a slot; drop the window
    /// **gently** (`drop_group`, `cwnd /= 2`) if it answered a retransmission
    /// sent since the last drop; and grow it (`scan_engine.cc:1612-1640`).
    pub fn on_reply(&mut self, tryno: u32, sent_us: i64, now_us: i64) {
        let in_flight = self.active;
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        if tryno > 0 && self.last_drop_us.is_none_or(|d| sent_us > d) {
            self.timing.drop_group(in_flight, &self.perf);
            self.last_drop_us = Some(now_us);
        }
        self.timing.ack(&self.perf, 1.0);
    }

    /// An answer that frees its slot without growing the group window: an ICMP
    /// error answering a retransmission (`HostScheduler::on_reply_untimed`).
    pub fn on_reply_untimed(&mut self) {
        self.active = self.active.saturating_sub(1);
    }

    /// A probe in the group timed out: free the slot and count the reply
    /// expected; the window stays, as a silent probe is no drop in 7.94
    /// (`markProbeTimedout`, `scan_engine.cc:1618-1633`).
    pub fn on_timeout(&mut self) {
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
    }

    /// `n` probes in the group were cancelled, as `destroyOutstandingProbe`
    /// drops a timed-out host's (`scan_engine.cc:1552-1567`): free their slots
    /// and leave the window as it is, since a cancelled probe says nothing about
    /// the network.
    pub fn on_cancel(&mut self, n: u32) {
        self.active = self.active.saturating_sub(n);
    }

    /// Probes in flight across the group.
    pub fn in_flight(&self) -> u32 {
        self.active
    }

    /// The group congestion window (probes).
    pub fn cwnd(&self) -> f64 {
        self.timing.cwnd
    }
}

/// What the [`RateLimiter`] says about sending a probe at a given instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateVerdict {
    /// `--max-rate` says it's too soon; don't send until the returned time (µs
    /// since scan start).
    TooEarly(i64),
    /// `--min-rate` says we're behind schedule; send now regardless of the
    /// congestion window.
    MustSend,
    /// No rate constraint forces the decision; defer to congestion control.
    Ok,
}

/// Send-rate pacing — the port of the `--min-rate` / `--max-rate` bookkeeping in
/// `GroupScanStats::probeSent` + `sendOK`. Pure: all times are integer
/// microseconds relative to scan start; the driver supplies "now".
///
/// `--max-rate` spaces sends at least `1e6 / rate` µs apart (the threshold may
/// slip into the past so bursts can catch up). `--min-rate` forces a send once
/// the schedule falls behind. Absent either flag the corresponding path is inert.
#[derive(Clone, Copy, Debug)]
pub struct RateLimiter {
    /// Minimum µs between sends for `--max-rate` (`0` = no max-rate).
    max_rate_add: i64,
    /// Scheduling interval for `--min-rate` (`0` = no min-rate).
    min_rate_add: i64,
    /// Earliest next send (µs since start); only meaningful with `--max-rate`.
    send_no_earlier_than: i64,
    /// Latest next send (µs since start); only meaningful with `--min-rate`.
    send_no_later_than: i64,
}

impl RateLimiter {
    /// Build from optional `--min-rate` / `--max-rate` (probes per second). A
    /// non-positive or non-finite rate is treated as "unset".
    pub fn new(min_rate: Option<f64>, max_rate: Option<f64>) -> Self {
        RateLimiter {
            max_rate_add: rate_interval_us(max_rate),
            min_rate_add: rate_interval_us(min_rate),
            send_no_earlier_than: 0,
            send_no_later_than: 0,
        }
    }

    /// Whether any rate flag is active (else this limiter is a no-op).
    pub fn is_active(&self) -> bool {
        self.max_rate_add != 0 || self.min_rate_add != 0
    }

    /// Advance the schedule after a probe is sent at `now_us` — the port of
    /// `probeSent`.
    pub fn record_send(&mut self, now_us: i64) {
        if self.max_rate_add != 0 {
            // May slip into the past so the scheduler can catch up to max rate.
            self.send_no_earlier_than = self.send_no_earlier_than.saturating_add(self.max_rate_add);
        }
        if self.min_rate_add != 0 {
            // Pull a future deadline back to now so slack can't lower the rate.
            if self.send_no_later_than > now_us {
                self.send_no_later_than = now_us;
            }
            self.send_no_later_than = self.send_no_later_than.saturating_add(self.min_rate_add);
        }
    }

    /// The pacing verdict at `now_us` — the port of the rate branches of
    /// `sendOK`. `--max-rate` too-early wins over everything; then `--min-rate`
    /// behind-schedule forces a send; otherwise defer to congestion control.
    pub fn verdict(&self, now_us: i64) -> RateVerdict {
        if self.max_rate_add != 0 && self.send_no_earlier_than > now_us {
            return RateVerdict::TooEarly(self.send_no_earlier_than);
        }
        if self.min_rate_add != 0 && self.send_no_later_than <= now_us {
            return RateVerdict::MustSend;
        }
        RateVerdict::Ok
    }
}

/// `1e6 / rate` µs as an `i64`, or `0` for an unset / invalid rate. Bounded and
/// finite by construction, so no truncating cast can wrap.
fn rate_interval_us(rate: Option<f64>) -> i64 {
    match rate {
        Some(r) if r.is_finite() && r > 0.0 => {
            let us = (1_000_000.0 / r).round();
            if us >= i64::MAX as f64 {
                i64::MAX
            } else if us < 1.0 {
                // Sub-microsecond spacing: at least 1 µs so the interval is real.
                1
            } else {
                // In [1, i64::MAX) and finite — exact integer part, no wrap.
                #[allow(clippy::cast_possible_truncation)]
                let v = us as i64;
                v
            }
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(nports: u16) -> HostScheduler {
        let ports: Vec<u16> = (1..=nports).collect();
        HostScheduler::new(&ports, TimingTemplate::Normal)
    }

    #[test]
    fn gate_opens_up_to_cwnd_then_closes() {
        // Default host cwnd is 10 (box(1,300,10)); the gate allows floor(cwnd-0.5)
        // = 10 probes in flight before it closes.
        let mut s = sched(50);
        let mut sent = 0;
        while let Some(_p) = s.next_probe() {
            sent += 1;
            if sent > 100 {
                break;
            }
        }
        assert_eq!(sent, 10, "cwnd=10 gate should allow exactly 10 in flight");
        assert_eq!(s.in_flight(), 10);
        assert!(!s.may_send(), "gate closed at cwnd");
    }

    #[test]
    fn reply_frees_a_slot_and_grows_cwnd() {
        let mut s = sched(50);
        s.timing_expected_seed();
        let p = s.next_probe().unwrap();
        let before = s.cwnd();
        s.on_reply(p, 5_000, 0, 5_000);
        assert_eq!(s.in_flight(), 0);
        assert!(s.cwnd() > before, "ack grows cwnd in slow start");
        assert_eq!(s.resolved(), 1);
    }

    /// An untimed reply resolves the port, frees its slot and folds in its
    /// RTT, but leaves both congestion windows as they were
    /// (`scan_engine.cc:2107-2118`).
    #[test]
    fn untimed_reply_resolves_without_touching_cwnd() {
        let mut s = sched(50);
        s.timing_expected_seed();
        let p = s.next_probe().unwrap();
        let (cwnd, timeout) = (s.cwnd(), s.probe_timeout_us());
        let expected = s.timing.num_replies_expected;
        s.on_reply_untimed(p, 5_000);
        assert_eq!(
            s.timing.num_replies_expected, expected,
            "no growth-scale count, as ultrascan_adjust_timing is skipped"
        );
        assert_eq!(s.in_flight(), 0);
        assert_eq!(s.resolved(), 1);
        assert!((s.cwnd() - cwnd).abs() < f64::EPSILON, "cwnd unchanged");
        assert_ne!(s.probe_timeout_us(), timeout, "the RTT still counts");

        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        g.on_send();
        let (gcwnd, gexpected) = (g.cwnd(), g.timing.num_replies_expected);
        g.on_reply_untimed();
        assert_eq!(g.in_flight(), 0);
        assert_eq!(g.timing.num_replies_expected, gexpected);
        assert!(
            (g.cwnd() - gcwnd).abs() < f64::EPSILON,
            "group cwnd unchanged"
        );
    }

    /// A port that never answers gets two tries, not `--max-retries` + 1:
    /// with nothing answered past try 0, 7.94 allows try 1 and no more
    /// (`allowedTryno`, `scan_engine.cc:683`), and gives the port up once
    /// nothing could raise that (`dismissBench`).
    #[test]
    fn a_silent_port_gets_two_tries() {
        let mut s = HostScheduler::new(&[80], TimingTemplate::Normal);
        assert!(s.max_tries > 2, "-T3 allows ten retransmissions");
        let first = s.next_probe().unwrap();
        s.on_timeout(first);
        assert!(s.take_given_up().is_empty());
        let retry = s.next_probe().expect("a second try");
        assert_eq!(retry.tryno, 1);
        s.on_timeout(retry);
        assert_eq!(s.take_given_up(), vec![80], "given up after two tries");
        assert!(s.next_probe().is_none());
        assert_eq!(s.resolved(), 1);
        assert!(s.is_done());
    }

    /// A try at the limit waits on the bench while anything could still
    /// raise the limit, and goes out again once an answered retry does
    /// (`retransmitBench`, `scan_engine.cc:2616-2618`).
    #[test]
    fn an_answered_retry_raises_the_limit_and_frees_the_bench() {
        let mut s = HostScheduler::new(&[1, 2], TimingTemplate::Normal);
        let (a, b) = (s.next_probe().unwrap(), s.next_probe().unwrap());
        s.on_timeout(a);
        s.on_timeout(b);
        let (a1, b1) = (s.next_probe().unwrap(), s.next_probe().unwrap());
        assert_eq!((a1.tryno, b1.tryno), (1, 1));
        s.on_timeout(a1);
        assert!(s.take_given_up().is_empty(), "b1 in flight could raise it");
        assert!(!s.is_done());
        s.on_reply(b1, 1_000, 10, 1_010);
        assert!(s.take_given_up().is_empty());
        let a2 = s.next_probe().expect("port 1 tried a third time");
        assert_eq!((a2.port, a2.tryno), (1, 2));
        s.on_timeout(a2);
        assert_eq!(s.take_given_up(), vec![1]);
        assert!(s.is_done());
        assert_eq!(s.resolved(), 2);
    }

    /// However many tries are answered, a port gets no more than
    /// `--max-retries` + 1 (`perf.tryno_cap`, `scan_engine.cc:684-688`).
    #[test]
    fn the_limit_never_passes_max_retries() {
        let params = TimingParams {
            max_retransmissions: 1,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let mut s = HostScheduler::with_params(&[1, 2], TimingTemplate::Normal, params, 0, 0);
        let (a, b) = (s.next_probe().unwrap(), s.next_probe().unwrap());
        s.on_timeout(a);
        s.on_timeout(b);
        let (a1, b1) = (s.next_probe().unwrap(), s.next_probe().unwrap());
        s.on_reply(b1, 1_000, 10, 1_010);
        s.on_timeout(a1);
        assert_eq!(s.take_given_up(), vec![1], "capped at try 1");
        assert!(s.is_done());

        let params = TimingParams {
            max_retransmissions: 0,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let mut s = HostScheduler::with_params(&[1], TimingTemplate::Normal, params, 0, 0);
        let p = s.next_probe().unwrap();
        s.on_timeout(p);
        assert_eq!(s.take_given_up(), vec![1], "--max-retries 0: one try");
    }

    /// 7.94's `adjust_timing` rule (`scan_engine.cc:2107-2133`): a first
    /// try always adjusts; a retry's filtered answer does not, nor its
    /// closed one under `--open`, unless silence means open in the scan.
    #[test]
    fn which_answers_adjust_timing() {
        let s = sched(1);
        for state in [PortState::Open, PortState::Closed, PortState::Filtered] {
            assert!(s.adjusts_timing(0, state, false), "{state:?} on try 0");
            assert!(s.adjusts_timing(2, state, true), "{state:?}, noresp_open");
        }
        assert!(s.adjusts_timing(1, PortState::Open, false));
        assert!(s.adjusts_timing(1, PortState::Closed, false));
        assert!(!s.adjusts_timing(1, PortState::Filtered, false));
        let params = TimingParams {
            defeat_rst_ratelimit: true,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let s = HostScheduler::with_params(&[1], TimingTemplate::Normal, params, 0, 0);
        assert!(!s.adjusts_timing(1, PortState::Closed, false), "--open");
        assert!(s.adjusts_timing(1, PortState::Closed, true));
        assert!(s.adjusts_timing(1, PortState::Open, false));
    }

    /// An untimed answer to a retry does not raise the try limit, as 7.94
    /// raises `max_successful_tryno` only where it adjusts timing
    /// (`scan_engine.cc:2154-2160`): the silent port still gets two tries.
    #[test]
    fn an_untimed_answer_leaves_the_try_limit() {
        let mut s = HostScheduler::new(&[1, 2], TimingTemplate::Normal);
        let (a, b) = (s.next_probe().unwrap(), s.next_probe().unwrap());
        s.on_timeout(a);
        s.on_timeout(b);
        let (a1, b1) = (s.next_probe().unwrap(), s.next_probe().unwrap());
        s.on_timeout(a1);
        s.on_reply_untimed(b1, 1_000);
        assert_eq!(s.take_given_up(), vec![1], "no third try for port 1");
        assert!(s.next_probe().is_none());
        assert!(s.is_done());
    }

    /// A silent probe is no drop: the window stays as it was
    /// (`scan_engine.cc:1618-1633`), and only the growth scale counts it.
    #[test]
    fn a_timeout_leaves_the_window() {
        let mut s = sched(50);
        let mut probes = Vec::new();
        while let Some(p) = s.next_probe() {
            probes.push(p);
        }
        let expected = s.timing.num_replies_expected;
        s.on_timeout(probes[0]);
        assert_eq!(s.cwnd(), 10.0, "no drop for a timeout");
        assert_eq!(s.timing.num_replies_expected, expected.saturating_add(1));
        assert!(s.may_send(), "the slot is free again");
    }

    /// An answered retransmission is a drop: the window collapses to
    /// `low_cwnd` and ssthresh follows what was in flight, then the answer
    /// acks. Only a probe sent after that drop can drop it again
    /// (`last_drop`, `scan_engine.cc:1627-1631`).
    #[test]
    fn an_answered_retry_drops_once_per_batch() {
        let mut s = sched(50);
        s.timing_expected_seed();
        let mut probes = Vec::new();
        while let Some(p) = s.next_probe() {
            probes.push(p);
        }
        // Retries sent at 100 and 200; the first answer drops at 300.
        let r1 = Probe {
            tryno: 1,
            ..probes[0]
        };
        let r2 = Probe {
            tryno: 1,
            ..probes[1]
        };
        s.on_reply(r1, 200, 100, 300);
        // 10 in flight: ssthresh max(10 / 1.5, 2) = 6; cwnd 1, then one ack
        // in slow start (scale expected/received = 2/1).
        assert_eq!(s.timing.ssthresh, 6);
        assert_eq!(s.cwnd(), 3.0);
        let before = s.cwnd();
        s.on_reply(r2, 200, 200, 400);
        assert!(s.cwnd() > before, "sent before the drop: no second drop");
        assert_eq!(s.timing.ssthresh, 6);
        // A retry sent after the drop drops again.
        let r3 = Probe {
            tryno: 1,
            ..probes[2]
        };
        s.on_reply(r3, 100, 350, 450);
        assert!(s.cwnd() < before, "sent after the drop: drops");
        // A first try never drops.
        let mut t = sched(50);
        t.timing_expected_seed();
        let p = t.next_probe().unwrap();
        let c = t.cwnd();
        t.on_reply(p, 100, 0, 100);
        assert!(t.cwnd() > c);
    }

    #[test]
    fn full_scan_of_all_replies_resolves_every_port() {
        let mut s = sched(25);
        let mut guard = 0;
        while !s.is_done() {
            guard += 1;
            assert!(guard < 10_000, "scheduler failed to converge");
            if let Some(p) = s.next_probe() {
                s.on_reply(p, 4_000, 0, 4_000);
            }
        }
        assert_eq!(s.resolved(), 25);
        assert_eq!(s.in_flight(), 0);
    }

    #[test]
    fn mixed_replies_and_timeouts_still_converge() {
        // Every other probe times out (and retransmits) — must still finish with
        // every port resolved, no underflow/overflow, bounded steps.
        let mut s = sched(30);
        let mut i = 0u32;
        let mut guard = 0;
        while !s.is_done() {
            guard += 1;
            assert!(guard < 1_000_000, "did not converge");
            if let Some(p) = s.next_probe() {
                if i.is_multiple_of(2) {
                    s.on_timeout(p);
                } else {
                    s.on_reply(p, 3_000, 0, 3_000);
                }
                i = i.wrapping_add(1);
            }
        }
        assert_eq!(s.resolved(), 30);
        assert!(s.in_flight() == 0);
    }

    #[test]
    fn probe_timeout_starts_at_template_initial() {
        let s = sched(1);
        // -T3 initial RTT timeout is 1000 ms = 1_000_000 µs.
        assert_eq!(s.probe_timeout_us(), 1_000_000);
    }

    #[test]
    fn empty_port_set_is_immediately_done() {
        let s = HostScheduler::new(&[], TimingTemplate::Normal);
        assert!(s.is_done());
        assert_eq!(s.resolved(), 0);
    }

    // Test helper: seed a small expected count so cc_scale has a defined ratio.
    impl HostScheduler {
        fn timing_expected_seed(&mut self) {
            self.timing.num_replies_expected = 1;
        }
    }

    // ---- GroupScheduler ----

    #[test]
    fn group_defers_to_host_below_two_incomplete_hosts() {
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        // Saturate the group window well past cwnd.
        for _ in 0..100 {
            g.on_send();
        }
        // With 0 or 1 incomplete hosts, the group never blocks (host control runs).
        assert!(g.may_admit(0));
        assert!(g.may_admit(1));
        // With 2+, the (now overfull) window blocks.
        assert!(!g.may_admit(2));
    }

    #[test]
    fn group_gate_bounds_total_in_flight_at_cwnd() {
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0); // group cwnd 10
        let mut admitted = 0;
        while g.may_admit(5) {
            g.on_send();
            admitted += 1;
            if admitted > 100 {
                break;
            }
        }
        assert_eq!(admitted, 10, "group cwnd=10 bounds total in flight");
        assert_eq!(g.in_flight(), 10);
    }

    #[test]
    fn group_drop_is_gentle_not_a_reset() {
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        for _ in 0..10 {
            g.on_send();
        }
        g.timing.num_replies_expected = 1;
        // An answered retransmission: drop_group, cwnd 10 -> max(1, 10/2) = 5
        // and ssthresh max(10 / 1.5, 2) = 6, then one ack (scale 2/1) up to
        // ssthresh.
        g.on_reply(1, 100, 300);
        assert_eq!(g.cwnd(), 6.0);
        assert_eq!(g.timing.ssthresh, 6);
        assert_eq!(g.in_flight(), 9);
        // Sent before that drop: no second one, so the window grows on.
        g.on_reply(1, 200, 400);
        assert!(g.cwnd() > 6.0);
        assert_eq!(g.timing.ssthresh, 6);
        // A timeout frees its slot and leaves the window.
        let c = g.cwnd();
        g.on_timeout();
        assert!((g.cwnd() - c).abs() < f64::EPSILON);
        assert_eq!(g.in_flight(), 7);
    }

    /// A timed-out host's cancelled probes free their group slots and leave the
    /// window as it was (`destroyOutstandingProbe`): the other hosts can send
    /// again at once, and nothing is read as loss.
    #[test]
    fn cancelled_probes_free_slots_and_keep_the_window() {
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0); // group cwnd 10
        for _ in 0..10 {
            g.on_send();
        }
        assert!(!g.may_admit(2), "full");
        g.on_cancel(4);
        assert_eq!(g.in_flight(), 6);
        assert_eq!(g.cwnd(), 10.0, "a cancel is not a drop");
        assert!(g.may_admit(2), "room again");
        g.on_cancel(100);
        assert_eq!(g.in_flight(), 0, "saturates");
    }

    // ---- RateLimiter ----

    #[test]
    fn no_rate_flags_is_inert() {
        let r = RateLimiter::new(None, None);
        assert!(!r.is_active());
        assert_eq!(r.verdict(0), RateVerdict::Ok);
        assert_eq!(r.verdict(1_000_000), RateVerdict::Ok);
    }

    #[test]
    fn max_rate_spaces_sends_apart() {
        // 1000 probes/sec → 1000 µs spacing.
        let mut r = RateLimiter::new(None, Some(1000.0));
        assert!(r.is_active());
        // At start, sending is allowed.
        assert_eq!(r.verdict(0), RateVerdict::Ok);
        r.record_send(0); // next-earliest advances to 1000 µs
        match r.verdict(500) {
            RateVerdict::TooEarly(t) => assert_eq!(t, 1000),
            v => panic!("expected TooEarly, got {v:?}"),
        }
        // At/after the interval it's allowed again.
        assert_eq!(r.verdict(1000), RateVerdict::Ok);
    }

    #[test]
    fn min_rate_forces_a_send_when_behind() {
        // 100 probes/sec → 10_000 µs interval.
        let mut r = RateLimiter::new(Some(100.0), None);
        // send_no_later_than starts at 0; at now=0 it's <= now → MustSend.
        assert_eq!(r.verdict(0), RateVerdict::MustSend);
        r.record_send(0); // deadline pulled to 0 then +10_000 → 10_000
        assert_eq!(r.verdict(5_000), RateVerdict::Ok); // ahead of schedule
        assert_eq!(r.verdict(10_000), RateVerdict::MustSend); // deadline reached
    }

    #[test]
    fn max_rate_too_early_takes_precedence_over_min() {
        // A (nonsensical but valid) window where max spacing exceeds min interval.
        let mut r = RateLimiter::new(Some(100.0), Some(1000.0));
        r.record_send(0); // no_earlier=1000, no_later pulled to 0 then +10_000
                          // now=500: max says too-early (500 < 1000) → TooEarly wins over any min.
        assert_eq!(r.verdict(500), RateVerdict::TooEarly(1000));
    }

    #[test]
    fn rate_interval_handles_edges() {
        assert_eq!(rate_interval_us(None), 0);
        assert_eq!(rate_interval_us(Some(0.0)), 0);
        assert_eq!(rate_interval_us(Some(-5.0)), 0);
        assert_eq!(rate_interval_us(Some(f64::NAN)), 0);
        assert_eq!(rate_interval_us(Some(1000.0)), 1000);
        // Absurdly high rate → sub-µs spacing floored to 1 µs, never 0.
        assert_eq!(rate_interval_us(Some(1e12)), 1);
    }
}

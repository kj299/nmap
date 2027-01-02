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

use std::collections::{HashSet, VecDeque};

use crate::congestion::{PerfVars, TimingVals};
use crate::model::{PortState, Protocol};
use crate::timing::{TimeoutInfo, TimingParams, TimingTemplate};

/// One outstanding probe: a port and which attempt this is (`0` = first try).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub port: u16,
    /// Attempt number, 0-based. `tryno + 1 == max_tries` is the last attempt.
    pub tryno: u32,
}

/// The kinds of probe a host sends, in the order 7.94 offers them each
/// pass (`ultra_scan`, `scan_engine.cc:2788-2794`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendKind {
    /// A timed-out probe sent again (`doAnyOutstandingRetransmits`).
    Retransmit,
    /// A benched probe sent back (`doAnyRetryStackRetransmits`).
    RetryStack,
    /// A port not yet probed (`doAnyNewProbes`).
    Fresh,
}

impl SendKind {
    /// Every kind, in 7.94's order.
    pub const ALL: [SendKind; 3] = [SendKind::Retransmit, SendKind::RetryStack, SendKind::Fresh];
}

/// The order a pass offers sends to a group's hosts, as 7.94's
/// `ultra_scan` does (`scan_engine.cc:2788-2794`): first retransmissions,
/// in rounds from the first host, one a host a round, until a round sends
/// none (`doAnyOutstandingRetransmits`, `:2407-2490`); then benched probes,
/// then fresh ones, each going round the hosts one at a time from where the
/// last went round left off, until it has been all the way round without
/// a send (`doAnyRetryStackRetransmits`, `doAnyNewProbes`, `:2235-2280`,
/// with `nextIncompleteHost`, `:760-776`).
///
/// [`next_offer`](Self::next_offer) names the next host and kind to try. The driver
/// checks the group's gate (`GroupScanStats::sendOK`) and then reports
/// [`sent`](Self::sent), whether the host sent; or, with the gate shut,
/// [`close_phase`](Self::close_phase), which ends that kind's turn, as the
/// C's loops end. Its cursor carries from pass to pass:
/// [`cursor`](Self::cursor).
#[derive(Debug)]
pub struct SendOrder {
    by_addr: Vec<usize>,
    incomplete: Vec<usize>,
    hosts: usize,
    cursor: usize,
    phase: usize,
    pos: usize,
    round_sent: bool,
    unable: Option<usize>,
    pending: Option<usize>,
}

impl SendOrder {
    /// A pass over `incomplete`, the places of the hosts not yet done in
    /// the group's order, ascending, of `hosts` in all, its round starting
    /// at `cursor`, the last pass's [`cursor`](Self::cursor) (0 for the
    /// first). Here a host's place is its index; [`HostRound`] orders them
    /// by address, as 7.94 does.
    pub fn new(incomplete: Vec<usize>, hosts: usize, cursor: usize) -> Self {
        Self::ordered((0..hosts).collect(), incomplete, cursor)
    }

    /// As [`new`](Self::new), the host at place `p` being `by_addr[p]`.
    fn ordered(by_addr: Vec<usize>, incomplete: Vec<usize>, cursor: usize) -> Self {
        let hosts = by_addr.len();
        SendOrder {
            by_addr,
            incomplete,
            hosts,
            cursor,
            phase: 0,
            pos: 0,
            round_sent: false,
            unable: None,
            pending: None,
        }
    }

    /// Where the next pass's round starts.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// The next host (by index) and kind to try, or `None` when the pass
    /// is over.
    pub fn next_offer(&mut self) -> Option<(usize, SendKind)> {
        loop {
            match self.phase {
                0 => {
                    if self.pos == self.incomplete.len() {
                        if self.round_sent {
                            self.pos = 0;
                            self.round_sent = false;
                        } else {
                            self.start_round_robin();
                            continue;
                        }
                    }
                    if self.pos == self.incomplete.len() {
                        self.start_round_robin();
                        continue;
                    }
                    let idx = self.incomplete[self.pos];
                    self.pos = self.pos.saturating_add(1);
                    self.pending = Some(idx);
                    return Some((self.host(idx), SendKind::Retransmit));
                }
                1 | 2 => {
                    let Some(idx) = self.pending.take() else {
                        self.phase = self.phase.saturating_add(1);
                        if self.phase == 3 {
                            return None;
                        }
                        self.unable = None;
                        self.pending = self.next_incomplete();
                        continue;
                    };
                    if Some(idx) == self.unable {
                        self.phase = self.phase.saturating_add(1);
                        if self.phase == 3 {
                            return None;
                        }
                        self.unable = None;
                        self.pending = self.next_incomplete();
                        continue;
                    }
                    self.pending = Some(idx);
                    let kind = if self.phase == 1 {
                        SendKind::RetryStack
                    } else {
                        SendKind::Fresh
                    };
                    return Some((self.host(idx), kind));
                }
                _ => return None,
            }
        }
    }

    /// The host at place `place`.
    fn host(&self, place: usize) -> usize {
        self.by_addr.get(place).copied().unwrap_or(place)
    }

    /// Whether the host [`next_offer`](Self::next_offer) named sent.
    pub fn sent(&mut self, sent: bool) {
        let Some(idx) = self.pending.take() else {
            return;
        };
        if self.phase == 0 {
            self.round_sent |= sent;
            return;
        }
        if sent {
            self.unable = None;
        } else if self.unable.is_none() {
            self.unable = Some(idx);
        }
        self.pending = self.next_incomplete();
    }

    /// The group may not send: this kind's turn is over.
    pub fn close_phase(&mut self) {
        self.pending = None;
        if self.phase == 0 {
            self.start_round_robin();
        } else {
            // `next_offer` sees no host and moves on, fetching the next kind's
            // first, as the C fetches before it checks the gate.
            self.unable = None;
        }
    }

    fn start_round_robin(&mut self) {
        self.phase = 1;
        self.unable = None;
        self.pending = self.next_incomplete();
    }

    /// `nextIncompleteHost`: the first host not done at or past the cursor,
    /// going round, the cursor moved past it.
    fn next_incomplete(&mut self) -> Option<usize> {
        if self.hosts == 0 || self.incomplete.is_empty() {
            return None;
        }
        let start = self.cursor.checked_rem(self.hosts).unwrap_or(0);
        // The places ascend, so this is a binary search: from the front it
        // made a pass over many hosts take time growing with their square
        // (`scan-many-hosts-slow`).
        let at = self.incomplete.partition_point(|&i| i < start);
        let idx = self
            .incomplete
            .get(at)
            .copied()
            .unwrap_or(self.incomplete[0]);
        self.cursor = idx.saturating_add(1).checked_rem(self.hosts).unwrap_or(0);
        Some(idx)
    }
}

/// A group's hosts in 7.94's order and where its round stands, from pass
/// to pass. 7.94 keeps its incomplete hosts in a set ordered by address
/// (`HssPredicate`, `scan_engine.cc:101-106`, `sockaddr_storage_cmp`,
/// `nbase_misc.c:131-155`): IPv4 before IPv6; IPv4 addresses compared as
/// their `s_addr` read as a native integer, so, on the little-endian
/// machines the port targets, by their last byte first; IPv6 addresses
/// byte by byte. Hosts with the same address keep the order given.
#[derive(Debug)]
pub struct HostRound {
    by_addr: Vec<usize>,
    cursor: usize,
}

impl HostRound {
    /// The round of the hosts with addresses `addrs`, by index, starting at
    /// the first (`nextI = incompleteHosts.begin()`, `scan_engine.cc:936`).
    pub fn new(addrs: &[std::net::IpAddr]) -> Self {
        let mut by_addr: Vec<usize> = (0..addrs.len()).collect();
        by_addr.sort_by_key(|&i| host_order_key(addrs[i]));
        HostRound { by_addr, cursor: 0 }
    }

    /// The hosts by index, in 7.94's order.
    pub fn by_addr(&self) -> &[usize] {
        &self.by_addr
    }

    /// The order of a pass over the hosts `finished` does not say are done.
    pub fn pass(&self, finished: impl Fn(usize) -> bool) -> SendOrder {
        let incomplete = (0..self.by_addr.len())
            .filter(|&p| !finished(self.by_addr[p]))
            .collect();
        SendOrder::ordered(self.by_addr.clone(), incomplete, self.cursor)
    }

    /// Carry the round on from where `order`'s pass left it.
    pub fn end(&mut self, order: &SendOrder) {
        self.cursor = order.cursor();
    }
}

/// The key 7.94's host set sorts by ([`HostRound`]).
fn host_order_key(addr: std::net::IpAddr) -> (u8, u128) {
    match addr {
        std::net::IpAddr::V4(a) => (0, u128::from(u32::from_le_bytes(a.octets()))),
        std::net::IpAddr::V6(a) => (1, u128::from_be_bytes(a.octets())),
    }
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
    /// Benched probes sent back for another try once the limit rose
    /// (`retry_stack`, `retransmitBench`, `scan_engine.cc:1933-1945`), each
    /// already at its new try number. Last in, first out, and free of the
    /// rate-limit wait, as in 7.94 (`sendNextRetryStackProbe`, `:2212-2230`).
    retry_stack: Vec<Probe>,
    /// Timed-out probes at the try limit, waiting to learn whether it rises
    /// (`probe_bench`). Marked `true` once benched, when it has expired
    /// ([`on_expired`](Self::on_expired)): one the limit rises for before then
    /// goes to `retransmit`.
    bench: Vec<(Probe, bool)>,
    /// The last tries given up on since the driver last asked. A port with no
    /// answer to any other is resolved so, its scan's default state its own.
    given_up: Vec<Probe>,
    /// The ports answered or given up on, each counted once in `resolved`:
    /// two tries of one may both be answered, the first late.
    settled: HashSet<u16>,
    /// Whether the driver keeps timed-out probes for late answers, and so says
    /// when the bench is gone through ([`review_bench`](Self::review_bench)).
    late_answers: bool,
    /// Probes currently in flight (`num_probes_active`).
    active: u32,
    /// Ports that reached a definitive outcome (a reply, or exhausted retries).
    resolved: u32,
    /// Total ports to scan.
    total: u32,
    /// The `-T` level, for the send-delay thresholds.
    level: u8,
    /// Whether this is a UDP scan, whose first send delay is 50 ms, not 5.
    udp: bool,
    /// The send delay between this host's probes, in ms (`sdn.delayms`):
    /// `--scan-delay` at first, raised by [`boost_delay`](Self::boost_delay).
    delay_ms: i64,
    /// Its ceiling, `--max-scan-delay` for the scan's protocol
    /// (`sdn.maxdelay`).
    max_delay_ms: i64,
    /// When this host last sent a probe (`lastprobe_sent`). 7.94 starts it
    /// when the host's stats are built (`scan_engine.cc:456`), so the first
    /// probe waits out the send delay too; the drivers' clocks start then,
    /// at 0.
    last_sent_us: Option<i64>,
    /// When the delay last rose (`sdn.last_boost`), and the answers counted
    /// as dropped or good since (`droppedRespSinceDelayChanged`,
    /// `goodRespSinceDelayChanged`).
    last_boost_us: Option<i64>,
    dropped_since_boost: u32,
    good_since_boost: u32,
    /// Rate-limit detection (`rld`): the highest try number sent through it,
    /// and, while the host waits before sending a new one, until when.
    max_tryno_sent: u32,
    rld_until_us: Option<i64>,
    /// The host's timing ping probe, the port of its best-scored answer, and
    /// that score (`target->pingprobe`, `pingprobe_score`,
    /// `scan_engine.cc:1755-1818`): a probe of the scan's own kind, as
    /// those are all a port scan's answers can be.
    ping: Option<(u16, u32)>,
    /// Scan probes sent, retransmissions included, timing pings not
    /// (`numprobes_sent`, `scan_engine.cc:2196`, `:2216`, `:2396`).
    numprobes_sent: u32,
    /// When the host last answered (`lastrcvd`), and last sent a timing
    /// ping (`lastping_sent`), and its `numprobes_sent` then
    /// (`lastping_sent_numprobes`). All start with the host's stats, at
    /// the drivers' 0 (`scan_engine.cc:456-457`).
    lastrcvd_us: i64,
    lastping_sent_us: i64,
    lastping_sent_numprobes: u32,
}

/// How long a host waits before first sending a new try number, so a rate
/// limit has time to let up (`RLD_TIME_MS`, `scan_engine.cc:97`).
const RLD_TIME_US: i64 = 1_000_000;

/// The most probes 7.94 sends between waits for replies, unless
/// `--min-rate` is behind (`GroupScanStats::sendOK`, `scan_engine.cc:381`).
const SENDS_PER_WAIT: u64 = 50;

/// How long a host, or the whole group, goes unanswered before it is sent a
/// timing ping (`perf.pingtime`, `scan_engine.cc:126`).
pub const PING_TIME_US: i64 = 1_250_000;

/// An answered timing ping grows a window as this many answers would
/// (`perf.ping_magnifier`, `scan_engine.cc:125`).
const PING_MAGNIFIER: f64 = 3.0;

/// A host that has no ping probe takes the group's window once it has sent
/// this many probes (`getTiming`, `scan_engine.cc:1723`).
const OWN_TIMING_PROBES: u32 = 80;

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
        // A port given twice is one port: it is done with once.
        let mut seen = HashSet::new();
        let fresh: VecDeque<u16> = ports.iter().copied().filter(|p| seen.insert(*p)).collect();
        let total = u32::try_from(fresh.len()).unwrap_or(u32::MAX);
        let delay_ms = params.scan_delay_ms.max(0);
        let max_delay_ms = params.max_tcp_scan_delay_ms;
        HostScheduler {
            perf,
            params,
            timing,
            to,
            max_tries,
            max_successful_tryno: 0,
            last_drop_us: None,
            fresh,
            retransmit: VecDeque::new(),
            retry_stack: Vec::new(),
            bench: Vec::new(),
            given_up: Vec::new(),
            settled: HashSet::new(),
            late_answers: false,
            active: 0,
            resolved: 0,
            total,
            level: template.level(),
            udp: false,
            delay_ms,
            max_delay_ms,
            last_sent_us: Some(0),
            last_boost_us: None,
            dropped_since_boost: 0,
            good_since_boost: 0,
            max_tryno_sent: 0,
            rld_until_us: None,
            ping: None,
            numprobes_sent: 0,
            lastrcvd_us: 0,
            lastping_sent_us: 0,
            lastping_sent_numprobes: 0,
        }
    }

    /// Set the scan's protocol, which picks the send delay's ceiling
    /// (`--max-scan-delay`, per protocol) and its first step (`sdn.maxdelay`,
    /// `boostScanDelay`, `scan_engine.cc:468-470`, `:1904-1915`). TCP unless
    /// set.
    #[must_use]
    pub fn with_protocol(mut self, proto: Protocol) -> Self {
        self.udp = proto == Protocol::Udp;
        self.max_delay_ms = match proto {
            Protocol::Tcp => self.params.max_tcp_scan_delay_ms,
            Protocol::Udp => self.params.max_udp_scan_delay_ms,
            Protocol::Sctp => self.params.max_sctp_scan_delay_ms,
        };
        self
    }

    /// This host, for a driver that takes answers to timed-out probes: a raw
    /// scan's. A try is given up no sooner than
    /// [`review_bench`](Self::review_bench), so that the answers that come in the
    /// wait before it count.
    #[must_use]
    pub fn with_late_answers(mut self) -> Self {
        self.late_answers = true;
        self
    }

    /// Is there any probe waiting to be sent (fresh port or pending retransmit)?
    fn has_work(&self) -> bool {
        !self.fresh.is_empty() || !self.retransmit.is_empty() || !self.retry_stack.is_empty()
    }

    /// The congestion gate of `HostScanStats::sendOK`: the window has room
    /// (`cwnd >= num_probes_active + 0.5`) **and** there is work to do. The
    /// clock gates, the send delay and the rate-limit wait, are
    /// [`next_probe`](Self::next_probe)'s. The window is
    /// [`send_cwnd`](Self::send_cwnd)'s.
    pub fn may_send(&self, group: &GroupScheduler) -> bool {
        self.send_cwnd(group) >= f64::from(self.active) + 0.5 && self.has_work()
    }

    /// The window a send is held to (`getTiming`, `scan_engine.cc:1718-1737`):
    /// the host's own while it has a ping probe or has sent under 80 probes;
    /// after that, the group's once it has been updated more than once, and
    /// otherwise the initial one. A host nothing has answered so learns from
    /// the others.
    pub fn send_cwnd(&self, group: &GroupScheduler) -> f64 {
        if self.ping.is_some() || self.numprobes_sent < OWN_TIMING_PROBES {
            self.timing.cwnd
        } else if group.timing.num_updates > 1 {
            group.timing.cwnd
        } else {
            f64::from(self.perf.host_initial_cwnd)
        }
    }

    /// Whether the send delay holds the host at `now_us`: under that long
    /// since its last probe (`sendOK`, `scan_engine.cc:574-579`).
    fn delay_holds(&self, now_us: i64) -> bool {
        self.delay_ms > 0
            && self
                .last_sent_us
                .is_some_and(|l| now_us.saturating_sub(l) < self.delay_ms.saturating_mul(1000))
    }

    /// When this host's pacing next lets it send, if it is holding the host
    /// back: the end of a rate-limit wait, or of the send delay since its
    /// last probe (`sendOK`'s `when`, `scan_engine.cc:562-579`). The driver
    /// sleeps no later than this.
    pub fn send_wait_until(&self) -> Option<i64> {
        if let Some(until) = self.rld_until_us {
            return Some(until);
        }
        if self.delay_ms > 0 {
            return self
                .last_sent_us
                .map(|l| l.saturating_add(self.delay_ms.saturating_mul(1000)));
        }
        None
    }

    /// The send delay now in force, in ms (`sdn.delayms`).
    pub fn send_delay_ms(&self) -> i64 {
        self.delay_ms
    }

    /// Take the next probe to send at `now_us`, or `None` if the host may
    /// not send yet or has nothing to send; the probe is marked in flight.
    /// `HostScanStats::sendOK` (`scan_engine.cc:540-590`) in its order:
    /// - a rate-limit wait holds the host until it ends, and then the
    ///   waiting retransmission goes at once, past the delay and the window;
    /// - the send delay holds it until that long after its last probe;
    /// - the window must have room.
    ///
    /// Retransmissions go before benched probes sent back, and those before
    /// fresh ports (`ultra_scan`'s order, `:2788-2794`). The first time a
    /// retransmission would carry a try number above any sent yet, the host
    /// waits a second instead, in case the silence was a rate limit, when
    /// it has more than one port (`doAnyOutstandingRetransmits`,
    /// `:2466-2478`).
    pub fn next_probe(&mut self, now_us: i64, group: &GroupScheduler) -> Option<Probe> {
        SendKind::ALL
            .into_iter()
            .find_map(|kind| self.take(kind, now_us, false, group))
    }

    /// As [`next_probe`](Self::next_probe), for a send `--min-rate` forces:
    /// 7.94's `sendOK` lets it past the rate-limit wait, the send delay and
    /// the window (`scan_engine.cc:552-560`). A retransmission at a new try
    /// number still marks the wait and goes unsent; a benched or fresh probe
    /// goes instead, and with neither, the retransmission, as the next pass
    /// would send it, the wait marked (`doAnyOutstandingRetransmits`,
    /// `:2466-2478`).
    pub fn next_probe_forced(&mut self, now_us: i64, group: &GroupScheduler) -> Option<Probe> {
        SendKind::ALL
            .into_iter()
            .find_map(|kind| self.take(kind, now_us, true, group))
            .or_else(|| self.take(SendKind::Retransmit, now_us, true, group))
    }

    /// Take a probe of `kind` to send at `now_us`, or `None` if the host
    /// has none or may not send (`sendOK`, `scan_engine.cc:540-590`); the
    /// probe is marked in flight. `forced`: a send `--min-rate` forces,
    /// which passes every gate (`:552-560`). A retransmission at a try
    /// number above any sent yet marks the host's rate-limit wait and is
    /// not sent (`doAnyOutstandingRetransmits`, `:2466-2478`); once the wait
    /// ends, it goes past the delay and the window. The driver offers each
    /// kind to the hosts in 7.94's order ([`SendOrder`]).
    pub fn take(
        &mut self,
        kind: SendKind,
        now_us: i64,
        forced: bool,
        group: &GroupScheduler,
    ) -> Option<Probe> {
        let has = match kind {
            SendKind::Retransmit => !self.retransmit.is_empty(),
            SendKind::RetryStack => !self.retry_stack.is_empty(),
            SendKind::Fresh => !self.fresh.is_empty(),
        };
        if !has || !self.send_ok(now_us, forced, group) {
            return None;
        }
        let probe = match kind {
            SendKind::Retransmit => {
                let p = *self.retransmit.front()?;
                if p.tryno > self.max_tryno_sent && self.total > 1 {
                    self.max_tryno_sent = p.tryno;
                    self.rld_until_us = Some(now_us.saturating_add(RLD_TIME_US));
                    return None;
                }
                self.rld_until_us = None;
                self.retransmit.pop_front()?
            }
            SendKind::RetryStack => self.retry_stack.pop()?,
            SendKind::Fresh => Probe {
                port: self.fresh.pop_front()?,
                tryno: 0,
            },
        };
        Some(self.launch(probe, now_us))
    }

    /// `HostScanStats::sendOK`'s gates (`scan_engine.cc:552-589`), in its
    /// order: a forced send passes; a rate-limit wait holds the host until
    /// it ends, and then passes the delay and the window until the
    /// retransmission it held is sent; the send delay holds it that long
    /// after its last probe; and the window must have room, with work to
    /// do.
    fn send_ok(&self, now_us: i64, forced: bool, group: &GroupScheduler) -> bool {
        if forced {
            return true;
        }
        if let Some(until) = self.rld_until_us {
            return now_us >= until;
        }
        !self.delay_holds(now_us) && self.may_send(group)
    }

    /// Whether the host could send a probe at `now_us`, the group's gate
    /// aside: it has work to do and `HostScanStats::sendOK` passes
    /// (`scan_engine.cc:540-590`), as it always does for a send `--min-rate`
    /// forces (`forced`, `:552-560`). The drivers ask it when a wait for
    /// replies begins, as 7.94 asks `UltraScanInfo::sendOK` how long to wait
    /// (`:2552`, `:1026-1079`).
    pub fn ready_to_send(&self, now_us: i64, forced: bool, group: &GroupScheduler) -> bool {
        self.has_work() && self.send_ok(now_us, forced, group)
    }

    /// Mark `probe` in flight, sent at `now_us` (`probeSent`), and count it
    /// (`numprobes_sent`).
    fn launch(&mut self, probe: Probe, now_us: i64) -> Probe {
        self.active = self.active.saturating_add(1);
        self.last_sent_us = Some(now_us);
        self.numprobes_sent = self.numprobes_sent.saturating_add(1);
        probe
    }

    /// Take a timing ping to send at `now_us`, if one is due: the port of
    /// the host's ping probe, marked in flight. `doAnyPings`
    /// (`scan_engine.cc:2340-2351`): the host has a ping probe, waits out
    /// no rate limit, has sent ten probes since its last ping, and neither
    /// answered nor pinged for 1.25 s; and its `sendOK` passes, as for a
    /// probe ([`next_probe`](Self::next_probe)), or at once when
    /// `--min-rate` forces a send (`forced`). The group's gate is the
    /// driver's. A ping is no scan probe: it resolves no port and leaves
    /// the probe count (`sendPingProbe`, `:2285-2317`).
    pub fn take_ping(&mut self, now_us: i64, group: &GroupScheduler, forced: bool) -> Option<u16> {
        let (port, _) = self.ping?;
        if self.rld_until_us.is_some()
            || self.numprobes_sent < self.lastping_sent_numprobes.saturating_add(10)
            || now_us.saturating_sub(self.lastrcvd_us) <= PING_TIME_US
            || now_us.saturating_sub(self.lastping_sent_us) <= PING_TIME_US
        {
            return None;
        }
        if !forced && (self.delay_holds(now_us) || !self.may_send(group)) {
            return None;
        }
        self.active = self.active.saturating_add(1);
        self.last_sent_us = Some(now_us);
        self.lastping_sent_us = now_us;
        self.lastping_sent_numprobes = self.numprobes_sent;
        Some(port)
    }

    /// Record the answer to a timing ping seen at `now_us`
    /// (`ultrascan_ping_update`, `scan_engine.cc:1966-1974`): its RTT folds
    /// into the timeout estimate, and it grows the window as three answers
    /// would (`ping_magnifier`, `:1610`); it counts as a good answer toward
    /// the send delay.
    pub fn on_ping_reply(&mut self, rtt_us: i64, sent_us: i64, now_us: i64) {
        debug_assert!(self.active > 0, "ping reply with no probe in flight");
        self.active = self.active.saturating_sub(1);
        self.on_late_ping_reply(rtt_us, sent_us, now_us);
    }

    /// As [`on_ping_reply`](Self::on_ping_reply), for a ping that had timed
    /// out, and left the window then.
    pub fn on_late_ping_reply(&mut self, rtt_us: i64, sent_us: i64, now_us: i64) {
        self.to.adjust(rtt_us, &self.params);
        self.lastrcvd_us = now_us;
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        self.timing.ack(&self.perf, PING_MAGNIFIER);
        self.count_for_delay(false, true, sent_us, now_us);
        self.settle();
    }

    /// The group's global ping to this host, finished, was answered at
    /// `now_us` after `rtt_us`: the RTT folds into the host's own timeout
    /// estimate (`ultrascan_ping_update` → `ultrascan_adjust_timeouts`,
    /// `scan_engine.cc:1591-1601`, `:1966-1974`), which times the next
    /// global ping (`:2694-2711`). The host's windows are not read again.
    pub fn on_global_ping_reply(&mut self, rtt_us: i64, now_us: i64) {
        self.to.adjust(rtt_us, &self.params);
        self.lastrcvd_us = now_us;
    }

    /// Record that a timing ping sent at `sent_us` went unanswered: a drop
    /// (`ultrascan_adjust_timing`, `scan_engine.cc:1622-1631`), which
    /// collapses the window, once per batch, and counts toward the send
    /// delay. Taken as 7.94 marks it timed out (`markProbeTimedout`,
    /// `:1672-1681`), the probe already out of flight.
    pub fn on_ping_timeout(&mut self, sent_us: i64, now_us: i64) {
        debug_assert!(self.active > 0, "ping timeout with no probe in flight");
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        if self.last_drop_us.is_none_or(|d| sent_us > d) {
            self.timing.drop(self.active, &self.perf);
            self.last_drop_us = Some(now_us);
        }
        self.count_for_delay(true, false, sent_us, now_us);
        self.settle();
    }

    /// Whether an answer in `state` may make its probe the host's ping
    /// probe: 7.94's `adjust_ping` (`scan_engine.cc:2105-2151`). Not a
    /// filtered answer, an ICMP error that may be rate limited, nor a closed
    /// one under `defeat_rst_ratelimit` (`--open`), unless silence means
    /// open in the scan (`noresp_open_scan`). Whatever the try.
    pub fn adjusts_ping(&self, state: PortState, noresp_open_scan: bool) -> bool {
        if noresp_open_scan {
            return true;
        }
        match state {
            PortState::Filtered => false,
            PortState::Closed => !self.params.defeat_rst_ratelimit,
            _ => true,
        }
    }

    /// Offer an answered probe of `port`, scored `score` by its kind
    /// (`pingprobe_score`), as the host's ping probe: it becomes so if it
    /// scores above the one the host has, or the host has none
    /// (`pingprobe_is_better`, `scan_engine.cc:2174-2184`).
    pub fn offer_ping(&mut self, port: u16, score: u32) {
        if score > self.ping_score() {
            self.ping = Some((port, score));
        }
    }

    /// The port of the host's ping probe, if it has one.
    pub fn ping_port(&self) -> Option<u16> {
        self.ping.map(|p| p.0)
    }

    /// The score of the host's ping probe, 0 if it has none (`PS_NONE`).
    pub fn ping_score(&self) -> u32 {
        self.ping.map_or(0, |p| p.1)
    }

    /// Raise the send delay (`HostScanStats::boostScanDelay`,
    /// `scan_engine.cc:1904-1915`): from none to 5 ms (50 for UDP), else
    /// doubled, to at most a second, and never past `--max-scan-delay`; a
    /// delay already a second or more is left. The counts start over.
    fn boost_delay(&mut self, now_us: i64) {
        if self.delay_ms < 1000 {
            self.delay_ms = if self.delay_ms == 0 {
                if self.udp {
                    50
                } else {
                    5
                }
            } else {
                self.delay_ms.saturating_mul(2).min(1000)
            };
        }
        self.delay_ms = self.delay_ms.min(self.max_delay_ms);
        self.last_boost_us = Some(now_us);
        self.dropped_since_boost = 0;
        self.good_since_boost = 0;
    }

    /// Count an answer toward the send delay, and raise it if drops have
    /// grown too many (`ultrascan_adjust_timing`, `scan_engine.cc:1641-1667`):
    /// an answered retransmission sent since the last raise is a drop, any
    /// other answer good; so is an unanswered timing ping, and a drop sent
    /// before the last raise counts for nothing. Past ten drops making over
    /// 30% of the count (40% at `-T4` and up), the delay rises.
    fn count_for_delay(&mut self, is_drop: bool, answered: bool, sent_us: i64, now_us: i64) {
        if is_drop && self.last_boost_us.is_none_or(|b| sent_us > b) {
            self.dropped_since_boost = self.dropped_since_boost.saturating_add(1);
        } else if answered {
            self.good_since_boost = self.good_since_boost.saturating_add(1);
        }
        let bad = f64::from(self.dropped_since_boost);
        let good = f64::from(self.good_since_boost);
        let threshold = if self.level >= 4 { 0.40 } else { 0.30 };
        if self.dropped_since_boost > 10 && bad / (bad + good) > threshold {
            self.boost_delay(now_us);
        }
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
        self.answered(probe, rtt_us, sent_us, now_us, in_flight);
    }

    /// As [`on_reply`](Self::on_reply), for a probe already timed out, which
    /// 7.94 keeps in case its answer does come (`markProbeTimedout`,
    /// `scan_engine.cc:1672-1684`): it left the window then, and is not to be
    /// tried again now (`destroyOutstandingProbe`, `:1562-1565`). Another try
    /// of the port already sent stays in flight.
    pub fn on_late_reply(&mut self, probe: Probe, rtt_us: i64, sent_us: i64, now_us: i64) {
        self.call_off(probe);
        self.answered(probe, rtt_us, sent_us, now_us, self.active);
    }

    /// Take `probe`, timed out and now answered, from those waiting for
    /// another try.
    fn call_off(&mut self, probe: Probe) {
        let next = Probe {
            port: probe.port,
            tryno: probe.tryno.saturating_add(1),
        };
        self.retransmit.retain(|p| *p != next);
        self.bench.retain(|(p, _)| *p != probe);
    }

    /// What an answer does, `in_flight` probes being so as it came.
    fn answered(&mut self, probe: Probe, rtt_us: i64, sent_us: i64, now_us: i64, in_flight: u32) {
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        if probe.tryno > 0 && self.last_drop_us.is_none_or(|d| sent_us > d) {
            self.timing.drop(in_flight, &self.perf);
            self.last_drop_us = Some(now_us);
        }
        self.timing.ack(&self.perf, 1.0);
        self.count_for_delay(probe.tryno > 0, true, sent_us, now_us);
        self.to.adjust(rtt_us, &self.params);
        self.lastrcvd_us = now_us;
        // An answered try above any before raises the try limit; past try 3
        // (4 at `-T4` and up) it raises the send delay too (`:2157-2170`).
        if probe.tryno > self.max_successful_tryno {
            self.max_successful_tryno = probe.tryno;
            if self.max_successful_tryno > if self.level >= 4 { 4 } else { 3 } {
                self.boost_delay(now_us);
            }
        }
        self.resolve(probe.port);
        self.settle();
    }

    /// Count `port` as done with, once.
    fn resolve(&mut self, port: u16) {
        if self.settled.insert(port) {
            self.resolved = self.resolved.saturating_add(1);
        }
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

    /// Record an answer, seen at `now_us`, that resolves the port and folds
    /// its RTT into the timeout estimate (`ultrascan_adjust_timeouts`, which
    /// also marks the host answered, `lastrcvd`) but leaves the
    /// congestion window alone: an ICMP error answering a retransmission,
    /// which 7.94 does not let adjust timing, as such errors are often rate
    /// limited (RFC 1812; `scan_engine.cc:2107-2118`). Nor does it count
    /// toward the window's growth scale or raise the try limit: 7.94 does
    /// both only in the branch it skips here (`scan_engine.cc:1612-1616`,
    /// `:2154-2160`).
    pub fn on_reply_untimed(&mut self, probe: Probe, rtt_us: i64, now_us: i64) {
        debug_assert!(self.active > 0, "reply with no probe in flight");
        self.active = self.active.saturating_sub(1);
        self.answered_untimed(probe, rtt_us, now_us);
    }

    /// As [`on_reply_untimed`](Self::on_reply_untimed), for a probe already
    /// timed out ([`on_late_reply`](Self::on_late_reply)).
    pub fn on_late_reply_untimed(&mut self, probe: Probe, rtt_us: i64, now_us: i64) {
        self.call_off(probe);
        self.answered_untimed(probe, rtt_us, now_us);
    }

    fn answered_untimed(&mut self, probe: Probe, rtt_us: i64, now_us: i64) {
        self.to.adjust(rtt_us, &self.params);
        self.lastrcvd_us = now_us;
        self.resolve(probe.port);
        self.settle();
    }

    /// Record that an in-flight probe timed out (`markProbeTimedout`,
    /// `scan_engine.cc:1672-1681`). The window stays: 7.94 counts the
    /// expected reply toward the growth scale and takes no drop for a
    /// silent probe, only for an answered retransmission (`:1618-1633`).
    /// The port is tried again if its try number is under the limit
    /// ([`allowed_tryno`](Self::allowed_tryno)); otherwise it waits on the
    /// bench until the limit rises or is known never to. An answer may yet
    /// come ([`on_late_reply`](Self::on_late_reply)) until the driver says it
    /// has expired ([`on_expired`](Self::on_expired)).
    pub fn on_timeout_awaited(&mut self, probe: Probe) {
        debug_assert!(self.active > 0, "timeout with no probe in flight");
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        self.bench.push((probe, false));
        self.settle();
    }

    /// As [`on_timeout_awaited`](Self::on_timeout_awaited), for a probe that
    /// expires as it times out, as a connect does: its socket is closed, and no
    /// answer can come (`probeExpireTime`, `scan_engine.cc:527-529`).
    pub fn on_timeout(&mut self, probe: Probe) {
        self.on_timeout_awaited(probe);
        self.on_expired(probe);
    }

    /// Record that no answer to `probe`, timed out, is waited for any more
    /// (`probeExpireTime`, `scan_engine.cc:2671-2677`): at the try limit, it is
    /// benched. Whether it was: one still to be sent again is kept until it is.
    pub fn on_expired(&mut self, probe: Probe) -> bool {
        let held = self.bench.iter_mut().find(|(p, held)| !held && *p == probe);
        held.map(|b| b.1 = true).is_some()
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
    /// (`scan_engine.cc:2607-2680`), before it times out any more: a probe
    /// under the try limit goes back for another try (`retransmitBench`); one
    /// at it is given up once the limit can rise no further (`dismissBench`) —
    /// at the cap, or with nothing in flight or left to send that could raise
    /// it.
    pub fn review_bench(&mut self) {
        self.sort_bench(true);
    }

    /// Whether [`review_bench`](Self::review_bench) has a try to give up, for
    /// which 7.94 waits only to look for answers already in: to its `sendOK`
    /// the try is still one to send (`scan_engine.cc:584-589`).
    /// `forced` as in [`ready_to_send`](Self::ready_to_send).
    pub fn ready_to_give_up(&self, now_us: i64, forced: bool, group: &GroupScheduler) -> bool {
        if self.bench.is_empty() || self.limit_may_rise() {
            return false;
        }
        if let Some(until) = self.rld_until_us.filter(|_| !forced) {
            return now_us >= until;
        }
        forced || !self.delay_holds(now_us) && self.send_cwnd(group) >= f64::from(self.active) + 0.5
    }

    /// Whether the try limit may still rise (`allowedTryno`'s `mayincrease`,
    /// `scan_engine.cc:692-712`).
    fn limit_may_rise(&self) -> bool {
        !self.allowed_tryno().1 && (self.active > 0 || self.has_work())
    }

    /// After an answer or a timeout: what it means for the bench.
    fn settle(&mut self) {
        self.sort_bench(!self.late_answers);
    }

    /// Go through the bench. Unless `all`, only the probes not yet benched are
    /// sent back, and none is given up.
    fn sort_bench(&mut self, all: bool) {
        if self.bench.is_empty() {
            return;
        }
        let (maxval, _) = self.allowed_tryno();
        let mut waiting = Vec::new();
        for (p, held) in std::mem::take(&mut self.bench) {
            let next = Probe {
                port: p.port,
                tryno: p.tryno.saturating_add(1),
            };
            if p.tryno >= maxval || (held && !all) {
                waiting.push((p, held));
            } else if held {
                // A benched one goes back by the retry stack
                // (`retransmitBench`).
                self.retry_stack.push(next);
            } else {
                // A timeout under the limit is retransmitted
                // (`doAnyOutstandingRetransmits`).
                self.retransmit.push_back(next);
            }
        }
        if !all || self.limit_may_rise() {
            self.bench = waiting;
        } else {
            for (p, _) in waiting {
                self.resolve(p.port);
                self.given_up.push(p);
            }
        }
    }

    /// The last tries given up on since the last call: the driver gives each
    /// port that has had no answer its scan's default state.
    pub fn take_given_up(&mut self) -> Vec<Probe> {
        std::mem::take(&mut self.given_up)
    }

    /// The current per-probe timeout in microseconds (`probeTimeout`,
    /// `scan_engine.cc:507-518`): the host's estimate once it has an RTT
    /// sample, else the group's once that has one, else the host's initial
    /// timeout. A host that has not answered so waits as long as the others
    /// answer in.
    pub fn probe_timeout_us(&self, group: &GroupScheduler) -> i64 {
        if self.to.srtt > 0 {
            self.to.timeout
        } else if group.to.srtt > 0 {
            group.to.timeout
        } else {
            self.to.timeout
        }
    }

    /// What the answers so far say of how long the host takes, if one was timed.
    pub fn rtt(&self) -> Option<TimeoutInfo> {
        (self.to.srtt >= 0).then_some(self.to)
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
    params: TimingParams,
    timing: TimingVals,
    /// The group's RTT / timeout estimate, from every host's answers
    /// (`gstats->to`, `scan_engine.cc:1598`).
    to: TimeoutInfo,
    /// Total probes in flight across all hosts in the group.
    active: u32,
    /// When the group window last dropped (`gstats->timing.last_drop`).
    last_drop_us: Option<i64>,
    /// Probes sent by the group, timing pings included (`probes_sent`).
    probes_sent: u64,
    /// When any host last answered (`gstats->lastrcvd`), and the group last
    /// sent a global ping (`lastping_sent`), and its `probes_sent` then.
    lastrcvd_us: i64,
    lastping_sent_us: i64,
    lastping_sent_numprobes: u64,
    /// The finished host global pings go to, by the driver's index, and the
    /// score of its ping probe (`gstats->pinghost`).
    pinghost: Option<(usize, u32)>,
    /// Whether a global ping is in flight: the ping host's only probe, as
    /// it has finished (`pinghost->num_probes_active`).
    global_ping_out: bool,
    /// When the driver last waited for replies, and `probes_sent` when that
    /// wait began (`last_wait`, `probes_sent_at_last_wait`,
    /// `waitForResponses`, `scan_engine.cc:2543-2571`).
    last_wait_us: i64,
    probes_sent_at_last_wait: u64,
    /// The most sockets a connect scan holds open at once
    /// (`ConnectScanInfo::maxSocketsAllowed`); unbounded for other scans.
    max_sockets: usize,
}

impl GroupScheduler {
    /// A fresh group window under a `-T` template (`cwnd = group_initial_cwnd`).
    pub fn new(template: TimingTemplate, min_parallelism: u32, max_parallelism: u32) -> Self {
        Self::with_params(
            template,
            TimingParams::for_template(template),
            min_parallelism,
            max_parallelism,
        )
    }

    /// Like [`new`](Self::new) with the scan's resolved timing parameters,
    /// whose RTT-timeout bounds the group's timeout estimate keeps to.
    pub fn with_params(
        template: TimingTemplate,
        params: TimingParams,
        min_parallelism: u32,
        max_parallelism: u32,
    ) -> Self {
        let perf = PerfVars::new(template, min_parallelism, max_parallelism);
        let timing = TimingVals::new_group(&perf);
        GroupScheduler {
            perf,
            params,
            timing,
            to: TimeoutInfo::new(&params),
            active: 0,
            last_drop_us: None,
            probes_sent: 0,
            lastrcvd_us: 0,
            lastping_sent_us: 0,
            lastping_sent_numprobes: 0,
            pinghost: None,
            global_ping_out: false,
            last_wait_us: 0,
            probes_sent_at_last_wait: 0,
            max_sockets: usize::MAX,
        }
    }

    /// This group, a connect scan's, holding at most `max` sockets open at
    /// once (`ConnectScanInfo::maxSocketsAllowed`,
    /// `scan_engine_connect.cc:91-127`).
    pub fn with_socket_cap(mut self, max: usize) -> Self {
        self.max_sockets = max;
        self
    }

    /// Whether `open` sockets are as many as the group may hold, so it
    /// sends nothing until one closes; the first of the group's checks, not
    /// even `--min-rate` passing it (`ConnectScanInfo::sendOK`,
    /// `scan_engine_connect.cc:139-141`, from `GroupScanStats::sendOK`,
    /// `scan_engine.cc:330`).
    pub fn sockets_full(&self, open: usize) -> bool {
        open >= self.max_sockets
    }

    /// The driver begins to wait for replies at `now_us`: the sends since
    /// count from here (`waitForResponses`, `scan_engine.cc:2546-2548`).
    pub fn wait_begins(&mut self, now_us: i64) {
        self.last_wait_us = now_us;
        self.probes_sent_at_last_wait = self.probes_sent;
    }

    /// The driver's wait for replies ended at `now_us` (`scan_engine.cc:2570`).
    pub fn wait_ends(&mut self, now_us: i64) {
        self.last_wait_us = now_us;
    }

    /// Probes sent, timing pings included, since the driver last began to
    /// wait (`recentsends`, `scan_engine.cc:337`).
    fn recent_sends(&self) -> u64 {
        self.probes_sent
            .saturating_sub(self.probes_sent_at_last_wait)
    }

    /// Whether the group must stop sending until it next waits for replies,
    /// having sent since its last wait and gone on longer than three
    /// quarters of its smoothed RTT, and at least 50 ms, since then
    /// (`GroupScanStats::sendOK`, `scan_engine.cc:333-343`). 7.94 checks
    /// this for the connect scan, which learns no exact reply times, and
    /// where capture times are not to be trusted (`pcap_recv_timeval_valid`,
    /// `tcpip.cc:1461-1467`: on Windows); not even `--min-rate` passes it.
    pub fn waited_too_long_ago(&self, now_us: i64) -> bool {
        if self.recent_sends() == 0 {
            return false;
        }
        let to_ms = self
            .to
            .srtt
            .saturating_mul(3)
            .checked_div(4000)
            .unwrap_or(0)
            .max(50);
        now_us
            .saturating_sub(self.last_wait_us)
            .checked_div(1000)
            .unwrap_or(0)
            > to_ms
    }

    /// Whether the group has sent 50 probes since it last began to wait,
    /// the most 7.94 sends between waits, unless `--min-rate` is behind
    /// (`GroupScanStats::sendOK`, `scan_engine.cc:374-382`).
    pub fn sent_enough_for_one_wait(&self) -> bool {
        self.recent_sends() >= SENDS_PER_WAIT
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

    /// Account a probe launched into the group, a host's timing ping
    /// included (`probes_sent`, `scan_engine.cc:2197`, `:2316`).
    pub fn on_send(&mut self) {
        self.active = self.active.saturating_add(1);
        self.probes_sent = self.probes_sent.saturating_add(1);
    }

    /// A reply resolved a probe of try `tryno`, sent at `sent_us` and seen at
    /// `now_us` after `rtt_us`, somewhere in the group: its RTT folds into
    /// the group's timeout estimate (`ultrascan_adjust_timeouts`,
    /// `scan_engine.cc:1591-1601`); free a slot; drop the window
    /// **gently** (`drop_group`, `cwnd /= 2`) if it answered a retransmission
    /// sent since the last drop; and grow it (`scan_engine.cc:1612-1640`).
    pub fn on_reply(&mut self, tryno: u32, rtt_us: i64, sent_us: i64, now_us: i64) {
        let in_flight = self.active;
        self.active = self.active.saturating_sub(1);
        self.answered(tryno, rtt_us, sent_us, now_us, in_flight);
    }

    /// As [`on_reply`](Self::on_reply), for a probe already timed out, its
    /// slot freed then (`HostScheduler::on_late_reply`).
    pub fn on_late_reply(&mut self, tryno: u32, rtt_us: i64, sent_us: i64, now_us: i64) {
        self.answered(tryno, rtt_us, sent_us, now_us, self.active);
    }

    fn answered(&mut self, tryno: u32, rtt_us: i64, sent_us: i64, now_us: i64, in_flight: u32) {
        self.on_late_reply_untimed(rtt_us, now_us);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        if tryno > 0 && self.last_drop_us.is_none_or(|d| sent_us > d) {
            self.timing.drop_group(in_flight, &self.perf);
            self.last_drop_us = Some(now_us);
        }
        self.timing.ack(&self.perf, 1.0);
    }

    /// An answer, seen at `now_us` after `rtt_us`, that frees its slot and
    /// folds into the group's timeout estimate without growing the group
    /// window: an ICMP error answering a retransmission
    /// (`HostScheduler::on_reply_untimed`).
    pub fn on_reply_untimed(&mut self, rtt_us: i64, now_us: i64) {
        self.active = self.active.saturating_sub(1);
        self.on_late_reply_untimed(rtt_us, now_us);
    }

    /// As [`on_reply_untimed`](Self::on_reply_untimed), for a probe already
    /// timed out.
    pub fn on_late_reply_untimed(&mut self, rtt_us: i64, now_us: i64) {
        self.to.adjust(rtt_us, &self.params);
        self.lastrcvd_us = now_us;
    }

    /// A probe in the group timed out: free the slot and count the reply
    /// expected; the window stays, as a silent probe is no drop in 7.94
    /// (`markProbeTimedout`, `scan_engine.cc:1618-1633`).
    pub fn on_timeout(&mut self) {
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
    }

    /// A host's timing ping was answered at `now_us` after `rtt_us`
    /// (`ultrascan_ping_update`, `scan_engine.cc:1966-1974`): the RTT
    /// folds into the group's estimate, and the window grows as three
    /// answers would (`ping_magnifier`, `:1610`).
    pub fn on_ping_reply(&mut self, rtt_us: i64, now_us: i64) {
        self.active = self.active.saturating_sub(1);
        self.on_late_ping_reply(rtt_us, now_us);
    }

    /// As [`on_ping_reply`](Self::on_ping_reply), for a ping already timed
    /// out.
    pub fn on_late_ping_reply(&mut self, rtt_us: i64, now_us: i64) {
        self.on_late_reply_untimed(rtt_us, now_us);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        self.timing.ack(&self.perf, PING_MAGNIFIER);
    }

    /// A host's timing ping sent at `sent_us` went unanswered: a drop, which
    /// halves the group window once per batch (`ultrascan_adjust_timing`,
    /// `scan_engine.cc:1622-1631`), the probe already out of flight as
    /// `markProbeTimedout` leaves it (`:1672-1681`).
    pub fn on_ping_timeout(&mut self, sent_us: i64, now_us: i64) {
        self.active = self.active.saturating_sub(1);
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        if self.last_drop_us.is_none_or(|d| sent_us > d) {
            self.timing.drop_group(self.active, &self.perf);
            self.last_drop_us = Some(now_us);
        }
    }

    /// A host, by the driver's `idx`, has finished, its ping probe scored
    /// `ping_score` (0 for none): it becomes the ping host if there is none
    /// and it has a ping probe, or if the ping host has no global ping in
    /// flight and its probe scores no higher (`removeCompletedHosts`,
    /// `scan_engine.cc:1187-1196`).
    pub fn host_finished(&mut self, idx: usize, ping_score: u32) {
        if ping_score == 0 {
            return;
        }
        match self.pinghost {
            None => self.pinghost = Some((idx, ping_score)),
            Some((_, old)) if !self.global_ping_out && ping_score >= old => {
                self.pinghost = Some((idx, ping_score));
            }
            Some(_) => {}
        }
    }

    /// The ping host, by the driver's index.
    pub fn pinghost(&self) -> Option<usize> {
        self.pinghost.map(|p| p.0)
    }

    /// Take a global ping to send at `now_us`, if one is due, returning the
    /// ping host's index; the driver sends it the host's ping probe, the
    /// group's gate already passed. `doAnyPings` (`scan_engine.cc:2354-2365`):
    /// there is a ping host, with no global ping in flight; the group has
    /// sent twenty probes since the last; and no host has answered, nor has
    /// the group pinged, for 1.25 s. The ping is counted sent and in flight
    /// here: the driver does not also call [`on_send`](Self::on_send).
    pub fn take_global_ping(&mut self, now_us: i64) -> Option<usize> {
        let (idx, _) = self.pinghost?;
        if self.global_ping_out
            || self.probes_sent < self.lastping_sent_numprobes.saturating_add(20)
            || now_us.saturating_sub(self.lastrcvd_us) <= PING_TIME_US
            || now_us.saturating_sub(self.lastping_sent_us) <= PING_TIME_US
        {
            return None;
        }
        self.active = self.active.saturating_add(1);
        self.probes_sent = self.probes_sent.saturating_add(1);
        self.global_ping_out = true;
        self.lastping_sent_us = now_us;
        self.lastping_sent_numprobes = self.probes_sent;
        Some(idx)
    }

    /// The global ping was answered at `now_us` after `rtt_us`: as for a
    /// host's ping ([`on_ping_reply`](Self::on_ping_reply)). The ping
    /// host's own estimate takes the RTT too
    /// ([`HostScheduler::on_global_ping_reply`]).
    pub fn on_global_ping_reply(&mut self, rtt_us: i64, now_us: i64) {
        self.global_ping_out = false;
        self.on_ping_reply(rtt_us, now_us);
    }

    /// The global ping sent at `sent_us` outlived the ping host's timeout
    /// (`processData`, `scan_engine.cc:2694-2720`): a drop, taken with the
    /// ping still in flight, as `ultrascan_ping_update` destroys it after.
    pub fn on_global_ping_timeout(&mut self, sent_us: i64, now_us: i64) {
        self.global_ping_out = false;
        self.timing.num_replies_expected = self.timing.num_replies_expected.saturating_add(1);
        self.timing.num_updates = self.timing.num_updates.saturating_add(1);
        if self.last_drop_us.is_none_or(|d| sent_us > d) {
            self.timing.drop_group(self.active, &self.perf);
            self.last_drop_us = Some(now_us);
        }
        self.active = self.active.saturating_sub(1);
    }

    /// The group's probe timeout in microseconds, its estimate's.
    pub fn probe_timeout_us(&self) -> i64 {
        self.to.timeout
    }

    /// The longest a probe timeout may grow, `--max-rtt-timeout`, in
    /// microseconds.
    pub fn max_probe_timeout_us(&self) -> i64 {
        self.params.max_rtt_timeout_ms.saturating_mul(1000)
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
    /// rate that is not above 0 is treated as "unset"; an infinite one, like
    /// any above a million, is a probe a microsecond.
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

    /// When `--min-rate` next forces a send (µs since start), if it is set:
    /// the driver wakes no later than this, as 7.94's `UltraScanInfo::sendOK`
    /// cuts its wait to `send_no_later_than` (`scan_engine.cc:1065-1070`).
    pub fn must_send_at(&self) -> Option<i64> {
        (self.min_rate_add != 0).then_some(self.send_no_later_than)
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

/// `1e6 / rate` whole µs, the rest dropped as 7.94's `time_t` drops it
/// (`scan_engine.cc:297-300`), or `0` for an unset / invalid rate. Bounded by
/// construction, so no truncating cast can wrap.
fn rate_interval_us(rate: Option<f64>) -> i64 {
    match rate {
        Some(r) if r > 0.0 => {
            let us = (1_000_000.0 / r).trunc();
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

    /// A group with nothing in it: its window untouched, its estimate
    /// unsampled.
    fn lone() -> GroupScheduler {
        GroupScheduler::new(TimingTemplate::Normal, 0, 0)
    }

    /// The next probe, the clock stepped past any send delay or rate-limit
    /// wait: the tests here are about what is sent, not when.
    fn take(s: &mut HostScheduler) -> Option<Probe> {
        let now = s
            .send_wait_until()
            .unwrap_or_else(|| s.last_sent_us.unwrap_or(0));
        s.next_probe(now, &lone())
            .or_else(|| s.rld_until_us.and_then(|u| s.next_probe(u, &lone())))
    }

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
        while let Some(_p) = take(&mut s) {
            sent += 1;
            if sent > 100 {
                break;
            }
        }
        assert_eq!(sent, 10, "cwnd=10 gate should allow exactly 10 in flight");
        assert_eq!(s.in_flight(), 10);
        assert!(!s.may_send(&lone()), "gate closed at cwnd");
    }

    #[test]
    fn reply_frees_a_slot_and_grows_cwnd() {
        let mut s = sched(50);
        s.timing_expected_seed();
        let p = take(&mut s).unwrap();
        let before = s.cwnd();
        s.on_reply(p, 5_000, 0, 5_000);
        assert_eq!(s.in_flight(), 0);
        assert!(s.cwnd() > before, "ack grows cwnd in slow start");
        assert_eq!(s.resolved(), 1);
    }

    /// The ports given up on since the last call.
    fn given_up(s: &mut HostScheduler) -> Vec<u16> {
        s.take_given_up().iter().map(|p| p.port).collect()
    }

    /// A probe answered after it timed out is not sent again, takes no place in
    /// the window, and its time is learnt: the next is waited for that long
    /// (`scan_engine.cc:1562-1565`, `:1591-1601`).
    #[test]
    fn a_late_answer_calls_off_the_next_try_and_teaches_the_timeout() {
        let g = GroupScheduler::new(TimingTemplate::Aggressive, 0, 0);
        for timed in [true, false] {
            let mut s = HostScheduler::new(&[1, 2], TimingTemplate::Aggressive);
            let a = s.next_probe(0, &g).expect("a probe");
            let b = s.next_probe(0, &g).expect("another");
            assert_eq!(s.probe_timeout_us(&g), 500_000);
            s.on_timeout_awaited(a);
            assert_eq!(s.in_flight(), 1);
            if timed {
                s.on_late_reply(a, 600_000, 0, 600_000);
            } else {
                s.on_late_reply_untimed(a, 600_000, 600_000);
            }
            assert_eq!((s.in_flight(), s.resolved()), (1, 1), "b is still out");
            assert!(s.probe_timeout_us(&g) > 600_000);
            s.on_reply(b, 600_000, 0, 600_000);
            assert!(s.is_done(), "nothing of a is left to send");
            assert!(s.take_given_up().is_empty());
        }
    }

    /// An answer to a try already sent again: the later one stays out, and its
    /// answer counts the port no second time. Nor does giving the later up.
    #[test]
    fn two_answered_tries_are_one_port() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        for answered in [true, false] {
            let mut s = HostScheduler::new(&[1], TimingTemplate::Normal).with_late_answers();
            let p = s.next_probe(0, &g).expect("a probe");
            s.on_timeout_awaited(p);
            let again = s.next_probe(1_000_000, &g).expect("its next try");
            s.on_late_reply(p, 1_100_000, 0, 1_100_000);
            assert_eq!((s.in_flight(), s.resolved()), (1, 1));
            assert!(!s.is_done(), "7.94 waits for the later try");
            if answered {
                s.on_reply(again, 1_100_000, 1_000_000, 2_100_000);
            } else {
                s.on_timeout_awaited(again);
                assert!(!s.is_done(), "given up when the bench is gone through");
                assert!(s.ready_to_give_up(2_000_000, false, &g));
                s.review_bench();
                assert!(!s.ready_to_give_up(2_000_000, false, &g));
            }
            assert_eq!(s.resolved(), 1);
            assert!(s.is_done());
        }
    }

    /// A probe at the try limit is benched once it has expired. If the limit
    /// rises before that it is sent again as any timed-out probe, and after it by
    /// the retry stack (`scan_engine.cc:2671-2677`, `:1933-1945`); and a late
    /// answer takes it off the bench.
    #[test]
    fn a_probe_is_benched_when_it_expires() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        for expired in [false, true] {
            let mut s = HostScheduler::new(&[1, 2, 3], TimingTemplate::Normal).with_late_answers();
            let first: Vec<Probe> = (0..3).filter_map(|_| s.next_probe(0, &g)).collect();
            first.iter().for_each(|p| s.on_timeout_awaited(*p));
            assert!(!s.on_expired(first[0]), "still to be sent again");
            assert_eq!(s.next_probe(1_000_000, &g), None, "the rate-limit wait");
            let again: Vec<Probe> = (0..3).filter_map(|_| s.next_probe(2_000_000, &g)).collect();
            assert_eq!(again.len(), 3);
            s.on_timeout_awaited(again[0]);
            s.on_timeout_awaited(again[1]);
            s.review_bench();
            assert!(!s.ready_to_give_up(2_000_000, false, &g));
            assert!(
                s.take_given_up().is_empty(),
                "the third may raise the limit"
            );
            s.on_late_reply_untimed(again[1], 1_000, 2_001_000);
            if expired {
                assert!(s.on_expired(again[0]));
                assert!(!s.on_expired(again[0]), "once");
            }
            s.on_reply(again[2], 1_000, 2_000_000, 2_001_000);
            s.review_bench();
            let third = Probe {
                port: again[0].port,
                tryno: 2,
            };
            assert_eq!(s.retry_stack, if expired { vec![third] } else { vec![] });
            assert_eq!(s.retransmit.len(), usize::from(!expired));
        }
    }

    /// A port given twice is scanned once, and the scan ends.
    #[test]
    fn a_port_given_twice_is_scanned_once() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut s = HostScheduler::new(&[80, 81, 80], TimingTemplate::Normal);
        for port in [80, 81] {
            let p = s.next_probe(0, &g).expect("a probe");
            assert_eq!(p.port, port);
            s.on_reply(p, 1_000, 0, 1_000);
        }
        assert!(s.is_done());
    }

    /// Giving up waits for what a send would: the send delay, unless
    /// `--min-rate` forces one (`scan_engine.cc:552-579`), and room in the
    /// window.
    #[test]
    fn giving_up_waits_as_a_send_does() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let params = TimingParams {
            scan_delay_ms: 5_000,
            max_retransmissions: 0,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let mut s = HostScheduler::with_params(&[1, 2], TimingTemplate::Normal, params, 0, 1)
            .with_late_answers();
        let p = s.next_probe(5_000_000, &g).expect("a probe");
        s.on_timeout_awaited(p);
        assert!(!s.ready_to_give_up(6_000_000, false, &g));
        assert!(s.ready_to_give_up(6_000_000, true, &g));
        assert!(s.ready_to_give_up(10_000_000, false, &g));
        // One probe at a time, and the other is out.
        s.next_probe(10_000_000, &g).expect("the other");
        assert!(!s.ready_to_give_up(15_000_000, false, &g));
        assert!(s.ready_to_give_up(15_000_000, true, &g));
    }

    /// Late answers free no slot of the group's: their probes' went when they
    /// timed out.
    #[test]
    fn a_late_answer_leaves_the_groups_slots() {
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        g.on_send();
        let timeout = g.to.timeout;
        g.on_late_reply(0, 2_000_000, 0, 2_000_000);
        assert!(g.to.timeout > timeout);
        g.on_late_reply_untimed(2_000_000, 2_000_000);
        g.on_late_ping_reply(2_000_000, 2_000_000);
        assert_eq!(g.in_flight(), 1);
        let mut s = HostScheduler::new(&[1], TimingTemplate::Normal);
        s.next_probe(0, &g).expect("a probe");
        s.on_late_ping_reply(2_000_000, 0, 2_000_000);
        assert_eq!(s.in_flight(), 1);
    }

    /// An untimed reply resolves the port, frees its slot and folds in its
    /// RTT, but leaves both congestion windows as they were
    /// (`scan_engine.cc:2107-2118`).
    #[test]
    fn untimed_reply_resolves_without_touching_cwnd() {
        let mut s = sched(50);
        s.timing_expected_seed();
        let p = take(&mut s).unwrap();
        let (cwnd, timeout) = (s.cwnd(), s.probe_timeout_us(&lone()));
        let expected = s.timing.num_replies_expected;
        assert!(s.rtt().is_none(), "nothing has answered yet");
        s.on_reply_untimed(p, 5_000, 0);
        assert_eq!(
            s.timing.num_replies_expected, expected,
            "no growth-scale count, as ultrascan_adjust_timing is skipped"
        );
        assert_eq!(s.in_flight(), 0);
        assert_eq!(s.resolved(), 1);
        assert!((s.cwnd() - cwnd).abs() < f64::EPSILON, "cwnd unchanged");
        assert_ne!(s.probe_timeout_us(&lone()), timeout, "the RTT still counts");
        assert_eq!(s.rtt().map(|to| to.srtt), Some(5_000));

        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        g.on_send();
        let (gcwnd, gexpected) = (g.cwnd(), g.timing.num_replies_expected);
        g.on_reply_untimed(100, 0);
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
        let first = take(&mut s).unwrap();
        s.on_timeout(first);
        assert!(s.take_given_up().is_empty());
        let retry = take(&mut s).expect("a second try");
        assert_eq!(retry.tryno, 1);
        s.on_timeout(retry);
        assert_eq!(given_up(&mut s), vec![80], "given up after two tries");
        assert!(take(&mut s).is_none());
        assert_eq!(s.resolved(), 1);
        assert!(s.is_done());
    }

    /// A try at the limit waits on the bench while anything could still
    /// raise the limit, and goes out again once an answered retry does
    /// (`retransmitBench`, `scan_engine.cc:2616-2618`).
    #[test]
    fn an_answered_retry_raises_the_limit_and_frees_the_bench() {
        let mut s = HostScheduler::new(&[1, 2], TimingTemplate::Normal);
        let (a, b) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        s.on_timeout(a);
        s.on_timeout(b);
        let (a1, b1) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        assert_eq!((a1.tryno, b1.tryno), (1, 1));
        s.on_timeout(a1);
        assert!(s.take_given_up().is_empty(), "b1 in flight could raise it");
        assert!(!s.is_done());
        s.on_reply(b1, 1_000, 10, 1_010);
        assert!(s.take_given_up().is_empty());
        let a2 = take(&mut s).expect("port 1 tried a third time");
        assert_eq!((a2.port, a2.tryno), (1, 2));
        s.on_timeout(a2);
        assert_eq!(given_up(&mut s), vec![1]);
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
        let (a, b) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        s.on_timeout(a);
        s.on_timeout(b);
        let (a1, b1) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        s.on_reply(b1, 1_000, 10, 1_010);
        s.on_timeout(a1);
        assert_eq!(given_up(&mut s), vec![1], "capped at try 1");
        assert!(s.is_done());

        let params = TimingParams {
            max_retransmissions: 0,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let mut s = HostScheduler::with_params(&[1], TimingTemplate::Normal, params, 0, 0);
        let p = take(&mut s).unwrap();
        s.on_timeout(p);
        assert_eq!(given_up(&mut s), vec![1], "--max-retries 0: one try");
    }

    /// `--scan-delay` spaces a host's probes (`sendOK`,
    /// `scan_engine.cc:574-579`), and says when the host may send again.
    #[test]
    fn a_send_delay_spaces_a_hosts_probes() {
        let params = TimingParams {
            scan_delay_ms: 20,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let mut s = HostScheduler::with_params(&[1, 2], TimingTemplate::Normal, params, 0, 0);
        assert_eq!(
            s.send_wait_until(),
            Some(20_000),
            "the first probe waits too"
        );
        assert!(s.next_probe(19_999, &lone()).is_none());
        assert!(s.next_probe(20_000, &lone()).is_some());
        assert!(s.next_probe(39_999, &lone()).is_none(), "too soon");
        assert_eq!(s.send_wait_until(), Some(40_000));
        assert!(s.next_probe(40_000, &lone()).is_some());
    }

    /// The first time a host would retransmit at a try number above any it
    /// has sent, it waits a second instead, in case the silence was a rate
    /// limit; then that retransmission goes when the wait ends, and a second
    /// one at the same try number does not wait
    /// (`doAnyOutstandingRetransmits`, `scan_engine.cc:2466-2478`; `sendOK`,
    /// `:562-572`). A one-port host never waits.
    #[test]
    fn a_new_try_number_waits_a_second() {
        let params = TimingParams {
            scan_delay_ms: 2_000,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let mut s = HostScheduler::with_params(&[1, 2], TimingTemplate::Normal, params, 0, 0);
        let a = s.next_probe(2_000_000, &lone()).unwrap();
        let b = s.next_probe(4_000_000, &lone()).unwrap();
        s.on_timeout(a);
        s.on_timeout(b);
        assert!(s.next_probe(6_000_000, &lone()).is_none(), "waits instead");
        assert_eq!(s.send_wait_until(), Some(7_000_000));
        assert!(s.next_probe(6_999_999, &lone()).is_none());
        let a1 = s.next_probe(7_000_000, &lone()).expect("the wait is over");
        assert_eq!(a1.tryno, 1);
        assert!(
            s.next_probe(7_000_000, &lone()).is_none(),
            "the delay holds again"
        );
        let b1 = s
            .next_probe(9_000_000, &lone())
            .expect("no second wait for try 1");
        assert_eq!(b1.tryno, 1);

        let mut one = HostScheduler::new(&[1], TimingTemplate::Normal);
        let p = one.next_probe(0, &lone()).unwrap();
        one.on_timeout(p);
        assert_eq!(
            one.next_probe(1, &lone()).map(|p| p.tryno),
            Some(1),
            "one port: no wait"
        );
    }

    /// When the wait ends the retransmission goes even if the window has
    /// shrunk meanwhile (`sendOK` returns before its window test,
    /// `scan_engine.cc:562-572`).
    #[test]
    fn the_end_of_a_wait_passes_the_window() {
        let mut s = HostScheduler::new(&[1, 2, 3], TimingTemplate::Normal);
        let a = s.next_probe(0, &lone()).unwrap();
        let _b = s.next_probe(0, &lone()).unwrap();
        s.on_timeout(a);
        assert!(s.next_probe(10, &lone()).is_none(), "waits");
        // As a drop during the wait might leave it: full with b in flight.
        s.timing.cwnd = 1.0;
        let a1 = s
            .next_probe(1_000_010, &lone())
            .expect("sent past the window");
        assert_eq!((a1.port, a1.tryno), (a.port, 1));
        assert!(
            s.next_probe(1_000_010, &lone()).is_none(),
            "the window holds again"
        );
    }

    /// Drive a [`SendOrder`]: each named (host, kind) that `sends` says
    /// sends, reported sent; the gate shut after `open` sends.
    fn walk(
        order: &mut SendOrder,
        sends: &dyn Fn(usize, SendKind) -> bool,
        open: usize,
    ) -> Vec<(usize, SendKind, bool)> {
        let mut seen = Vec::new();
        let mut left = open;
        while let Some((idx, kind)) = order.next_offer() {
            if left == 0 {
                order.close_phase();
                continue;
            }
            let sent = sends(idx, kind);
            if sent {
                left = left.saturating_sub(1);
            }
            seen.push((idx, kind, sent));
            order.sent(sent);
        }
        seen
    }

    /// Retransmissions go in rounds from the first host, one a host a
    /// round, until a round sends none (`doAnyOutstandingRetransmits`,
    /// `scan_engine.cc:2407-2490`); benched and then fresh probes go round
    /// the hosts one at a time from the cursor, until a whole way round
    /// sends none (`doAnyRetryStackRetransmits`, `doAnyNewProbes`,
    /// `:2235-2280`), the cursor carried to the next pass
    /// (`nextIncompleteHost`, `:760-776`). A done host is passed over.
    #[test]
    fn sends_go_round_the_hosts() {
        use SendKind::{Fresh, Retransmit, RetryStack};
        // Host 0 has two retransmissions, host 2 one; host 1 is done.
        let left = std::cell::RefCell::new([2u32, 0, 1]);
        let fresh = std::cell::RefCell::new([2u32, 0, 3]);
        let sends = |i: usize, k: SendKind| match k {
            Retransmit => {
                let mut l = left.borrow_mut();
                let has = l[i] > 0;
                if has {
                    l[i] = l[i].saturating_sub(1);
                }
                has
            }
            RetryStack => false,
            Fresh => {
                let mut f = fresh.borrow_mut();
                let has = f[i] > 0;
                if has {
                    f[i] = f[i].saturating_sub(1);
                }
                has
            }
        };
        let mut order = SendOrder::new(vec![0, 2], 3, 2);
        let seen = walk(&mut order, &sends, usize::MAX);
        let want = vec![
            (0, Retransmit, true),
            (2, Retransmit, true),
            (0, Retransmit, true),
            (2, Retransmit, false),
            (0, Retransmit, false),
            (2, Retransmit, false),
            // Round the hosts from the cursor, host 2: no benched probes.
            // Back at host 2, the first that could not send, the turn ends
            // with the cursor past it.
            (2, RetryStack, false),
            (0, RetryStack, false),
            // Then fresh ones, from where that left off; the turn ends back
            // at the first host that could not send since the last send.
            (0, Fresh, true),
            (2, Fresh, true),
            (0, Fresh, true),
            (2, Fresh, true),
            (0, Fresh, false),
            (2, Fresh, true),
            (0, Fresh, false),
            (2, Fresh, false),
        ];
        assert_eq!(seen, want);
        assert_eq!(order.cursor(), 1, "past host 0, where the turn ended");
        // The next pass resumes there: host 2 is offered first.
        let mut next = SendOrder::new(vec![0, 2], 3, order.cursor());
        let seen = walk(&mut next, &|_, _| false, usize::MAX);
        assert_eq!(seen[2], (2, RetryStack, false));
    }

    /// A shut gate ends a kind's turn; each later kind still takes its
    /// first host from the cursor, as 7.94 fetches before it checks
    /// (`scan_engine.cc:2244-2245`, `:2268-2269`).
    #[test]
    fn a_shut_gate_still_moves_the_cursor() {
        let mut order = SendOrder::new(vec![0, 1, 2], 3, 0);
        let seen = walk(&mut order, &|_, _| true, 0);
        assert!(seen.is_empty());
        assert_eq!(
            order.cursor(),
            2,
            "one host each for the benched and fresh turns"
        );
        // With room for one send, it goes to the host the round has
        // reached, and the round moves on.
        let mut order = SendOrder::new(vec![0, 1, 2], 3, 1);
        let seen = walk(&mut order, &|_, k| k == SendKind::Fresh, 1);
        assert_eq!(seen.last(), Some(&(2, SendKind::Fresh, true)));
        assert_eq!(order.cursor(), 1, "past host 2's send, then host 0 fetched");
    }

    /// The round follows 7.94's host set: by address, IPv4 read as a
    /// native integer on a little-endian machine, so by its last byte
    /// first, and IPv6 byte by byte (`HssPredicate`,
    /// `scan_engine.cc:101-106`); the cursor counts places in that order.
    #[test]
    fn the_round_goes_by_address() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let round = HostRound::new(&[
            v4(127, 0, 0, 3),
            v4(127, 0, 0, 2),
            v4(9, 0, 0, 2),
            v4(10, 0, 0, 1),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
        assert_eq!(round.by_addr(), &[3, 2, 1, 0, 6, 5, 4]);
        // Host 3 (10.0.0.1) is done: the pass walks the rest in order, and
        // its first fresh offer goes to the second, the benched turn having
        // gone round from the first.
        let mut order = round.pass(|i| i == 3);
        let mut offered = Vec::new();
        while let Some((idx, kind)) = order.next_offer() {
            offered.push((idx, kind));
            order.sent(false);
        }
        let fresh: Vec<usize> = offered
            .iter()
            .filter(|(_, k)| *k == SendKind::Fresh)
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(fresh, [1, 0, 6, 5, 4, 2]);
    }

    /// A retransmission at a new try number marks the rate-limit wait and
    /// is not sent, even by a forced send; a forced send still takes a
    /// fresh probe in its turn, and the next forced offer of the
    /// retransmission sends it (`scan_engine.cc:2466-2477`).
    #[test]
    fn a_new_try_number_is_not_sent_even_forced() {
        let g = lone();
        let mut s = HostScheduler::new(&[1, 2, 3], TimingTemplate::Normal);
        let a = s.take(SendKind::Fresh, 0, false, &g).unwrap();
        s.on_timeout(a);
        assert_eq!(s.take(SendKind::Retransmit, 10, true, &g), None);
        assert_eq!(s.rld_until_us, Some(1_000_010));
        assert_eq!(
            s.take(SendKind::Fresh, 10, false, &g),
            None,
            "the wait holds"
        );
        let b = s
            .take(SendKind::Fresh, 10, true, &g)
            .expect("forced past it");
        assert_eq!((b.port, b.tryno), (2, 0));
        assert_eq!(
            s.take(SendKind::RetryStack, 10, true, &g),
            None,
            "none benched"
        );
        let a1 = s
            .take(SendKind::Retransmit, 20, true, &g)
            .expect("its next turn");
        assert_eq!((a1.port, a1.tryno), (a.port, 1));
        assert_eq!(s.rld_until_us, None);
    }

    /// A send `--min-rate` forces passes the send delay, the window and the
    /// rate-limit wait (`sendOK`, `scan_engine.cc:552-560`). A new try
    /// number still marks the wait, but the forced send goes to a fresh port
    /// instead, as 7.94's new probes do; the next forced send ends the wait,
    /// and with nothing else to send the retransmission goes at once.
    #[test]
    fn a_forced_send_passes_every_gate() {
        let params = TimingParams {
            scan_delay_ms: 1_000,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let mut s = HostScheduler::with_params(&[1, 2, 3], TimingTemplate::Normal, params, 0, 0);
        assert!(s.next_probe(0, &lone()).is_none(), "the delay holds");
        let a = s.next_probe_forced(0, &lone()).expect("past the delay");
        s.timing.cwnd = 0.0;
        let _b = s.next_probe_forced(1, &lone()).expect("past the window");
        s.on_timeout(a);
        let c = s
            .next_probe_forced(2, &lone())
            .expect("a fresh port instead");
        assert_eq!((c.port, c.tryno), (3, 0));
        assert_eq!(s.rld_until_us, Some(1_000_002), "the wait is marked");
        let a1 = s.next_probe_forced(3, &lone()).expect("past the wait");
        assert_eq!((a1.port, a1.tryno), (a.port, 1));
        assert_eq!(s.rld_until_us, None);

        // With nothing else to send, the retransmission goes at once.
        let mut t = HostScheduler::new(&[1, 2], TimingTemplate::Normal);
        let (p, _q) = (
            t.next_probe(0, &lone()).unwrap(),
            t.next_probe(0, &lone()).unwrap(),
        );
        t.on_timeout(p);
        assert!(t.retry_stack.is_empty() && t.fresh.is_empty());
        let p1 = t
            .next_probe_forced(1, &lone())
            .expect("no wait, nothing else to send");
        assert_eq!((p1.port, p1.tryno), (p.port, 1));
        assert_eq!((t.rld_until_us, t.max_tryno_sent), (None, 1));

        // A benched probe goes before a fresh port, and the wait the forced
        // send marked holds an unforced call (no send delay here).
        let mut u = HostScheduler::new(&[1, 2, 3], TimingTemplate::Normal);
        let (p, _q) = (
            u.next_probe(0, &lone()).unwrap(),
            u.next_probe(0, &lone()).unwrap(),
        );
        u.on_timeout(p);
        u.retry_stack.push(Probe { port: 9, tryno: 2 });
        let r = u
            .next_probe_forced(1, &lone())
            .expect("the benched probe instead");
        assert_eq!((r.port, r.tryno), (9, 2));
        assert_eq!(u.rld_until_us, Some(1_000_001));
        assert!(u.next_probe(2, &lone()).is_none(), "held by the wait");
        let f = u.next_probe_forced(2, &lone()).expect("forced past it");
        assert_eq!((f.port, f.tryno), (p.port, 1));
    }

    /// A probe sent back from the bench at a new try number does not wait:
    /// 7.94's retry stack skips rate-limit detection
    /// (`sendNextRetryStackProbe`, `scan_engine.cc:2212-2230`).
    #[test]
    fn a_benched_probe_skips_the_wait() {
        let mut s = HostScheduler::new(&[1, 2], TimingTemplate::Normal);
        let (a, b) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        s.on_timeout(a);
        s.on_timeout(b);
        let (a1, b1) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        s.on_timeout(a1);
        s.on_reply(b1, 1_000, 10, 1_010);
        let now = s.last_sent_us.unwrap();
        let a2 = s.next_probe(now, &lone()).expect("no wait for try 2");
        assert_eq!((a2.port, a2.tryno), (1, 2));
        assert_eq!(s.rld_until_us, None);
    }

    /// Answer `n` retransmissions sent at `sent_us`, each a drop for the send
    /// delay (`scan_engine.cc:1648-1649`).
    fn answer_retries(s: &mut HostScheduler, n: u32, sent_us: i64) {
        for _ in 0..n {
            let p = take(s).unwrap();
            s.on_reply(
                Probe { tryno: 1, ..p },
                100,
                sent_us,
                sent_us.saturating_add(100),
            );
        }
    }

    /// Past ten drops making over 30% of the answers since the delay last
    /// rose, it rises: from none to 5 ms, then doubled, never past
    /// `--max-scan-delay` (`scan_engine.cc:1655-1667`, `:1904-1915`). A drop
    /// sent before the last rise counts as good.
    #[test]
    fn drops_raise_the_send_delay() {
        let mut s = sched(200);
        answer_retries(&mut s, 10, 10);
        assert_eq!(s.send_delay_ms(), 0, "ten drops are not enough");
        answer_retries(&mut s, 1, 10);
        assert_eq!(s.send_delay_ms(), 5, "eleven are");
        // Sent before that rise: good answers, not drops.
        answer_retries(&mut s, 11, 5);
        assert_eq!(s.send_delay_ms(), 5);
        answer_retries(&mut s, 10, 1_000_000);
        assert_eq!(s.send_delay_ms(), 5, "ten drops of 21 are not enough");
        answer_retries(&mut s, 1, 1_000_000);
        assert_eq!(s.send_delay_ms(), 10, "eleven of 22 are: doubled");

        // -T4: 40%, not 30%; and a 10 ms ceiling.
        let ports: Vec<u16> = (1..=200).collect();
        let mut t = HostScheduler::new(&ports, TimingTemplate::Aggressive);
        for _ in 0..17 {
            let p = take(&mut t).unwrap();
            t.on_reply(p, 100, 10, 110);
        }
        answer_retries(&mut t, 11, 10);
        assert_eq!(t.send_delay_ms(), 0, "11 of 28 is under 40%");
        answer_retries(&mut t, 1, 10);
        assert_eq!(t.send_delay_ms(), 5, "12 of 29 is over");
        for _ in 0..2 {
            answer_retries(&mut t, 11, 1_000_000);
            t.last_boost_us = Some(0);
        }
        assert_eq!(t.send_delay_ms(), 10, "capped by --max-scan-delay");
    }

    /// UDP starts at 50 ms, and has its own ceiling (`scan_engine.cc:466-470`).
    #[test]
    fn udp_send_delay_starts_at_fifty() {
        let mut s = HostScheduler::new(&(1..=50).collect::<Vec<_>>(), TimingTemplate::Normal)
            .with_protocol(Protocol::Udp);
        answer_retries(&mut s, 11, 10);
        assert_eq!(s.send_delay_ms(), 50);

        let params = TimingParams {
            max_udp_scan_delay_ms: 60,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let ports: Vec<u16> = (1..=50).collect();
        for (proto, want) in [(Protocol::Udp, 60), (Protocol::Tcp, 10)] {
            let mut s = HostScheduler::with_params(&ports, TimingTemplate::Normal, params, 0, 0)
                .with_protocol(proto);
            answer_retries(&mut s, 11, 10);
            answer_retries(&mut s, 11, 1_000_000_000);
            assert_eq!(s.send_delay_ms(), want, "{proto:?}");
        }
    }

    /// The best-scored answer is the ping probe, strictly better replacing
    /// it (`pingprobe_is_better`, `scan_engine.cc:1813-1818`), under
    /// `adjust_ping`'s rule (`:2105-2151`).
    #[test]
    fn the_best_scored_answer_is_the_ping_probe() {
        let mut s = sched(3);
        assert_eq!((s.ping_port(), s.ping_score()), (None, 0));
        s.offer_ping(80, 30);
        assert_eq!(s.ping_port(), Some(80));
        s.offer_ping(81, 30);
        assert_eq!(s.ping_port(), Some(80), "a tie keeps the first");
        s.offer_ping(82, 60);
        assert_eq!((s.ping_port(), s.ping_score()), (Some(82), 60));
        s.offer_ping(83, 20);
        assert_eq!(s.ping_port(), Some(82), "a worse one is no change");
        // `adjust_ping`: no filtered answer, nor a closed one under `--open`,
        // where silence is not open; any answer where it is.
        assert!(s.adjusts_ping(PortState::Open, false));
        assert!(s.adjusts_ping(PortState::Closed, false));
        assert!(!s.adjusts_ping(PortState::Filtered, false));
        assert!(s.adjusts_ping(PortState::Filtered, true));
        let mut params = TimingParams::for_template(TimingTemplate::Normal);
        params.defeat_rst_ratelimit = true;
        let o = HostScheduler::with_params(&[1], TimingTemplate::Normal, params, 0, 0);
        assert!(!o.adjusts_ping(PortState::Closed, false));
        assert!(o.adjusts_ping(PortState::Closed, true));
        assert!(o.adjusts_ping(PortState::Open, false));
    }

    #[test]
    fn a_quiet_host_is_pinged() {
        let g = lone();
        let mut s = sched(40);
        // Answered at 1 ms, which makes port 1 its ping probe.
        let p = s.next_probe(0, &g).unwrap();
        s.on_reply(p, 1_000, 0, 1_000);
        s.offer_ping(p.port, 60);
        // Eight more probes, nine in all: one too few.
        for _ in 0..8 {
            s.next_probe(0, &g).unwrap();
        }
        assert_eq!(s.numprobes_sent, 9);
        assert_eq!(s.take_ping(5_000_000, &g, false), None, "nine are too few");
        s.next_probe(0, &g).unwrap();
        assert_eq!(
            s.take_ping(1_251_000, &g, false),
            None,
            "1.25 s, not past it"
        );
        let active = s.in_flight();
        assert_eq!(s.take_ping(1_251_001, &g, false), Some(1));
        assert_eq!(s.in_flight(), active + 1, "a ping is in flight");
        assert_eq!(s.numprobes_sent, 10, "and is no scan probe");
        // The next waits for ten more probes and another 1.25 s.
        s.numprobes_sent = 19;
        assert_eq!(s.take_ping(5_000_000, &g, false), None, "nine since");
        s.numprobes_sent = 20;
        assert_eq!(s.take_ping(2_501_001, &g, false), None, "pinged 1.25 s ago");
        assert_eq!(s.take_ping(2_501_002, &g, false), Some(1));
        // An answer restarts the quiet time. (The window cleared, as by the
        // answers to what is in flight.)
        s.numprobes_sent = 30;
        s.active = 0;
        let q = s.next_probe(3_000_000, &g).unwrap();
        s.on_reply(q, 1_000, 3_000_000, 3_001_000);
        assert_eq!(s.take_ping(4_251_000, &g, false), None);
        assert_eq!(s.take_ping(4_251_001, &g, false), Some(1));
        // A host with no ping probe is never pinged.
        let mut none = sched(40);
        none.numprobes_sent = 20;
        assert_eq!(none.take_ping(9_000_000, &g, false), None);
    }

    #[test]
    fn a_ping_passes_the_hosts_gates() {
        let g = lone();
        let quiet = |params: TimingParams| {
            let mut s = HostScheduler::with_params(
                &(1..=40).collect::<Vec<_>>(),
                TimingTemplate::Normal,
                params,
                0,
                0,
            );
            s.ping = Some((1, 60));
            s.numprobes_sent = 10;
            s
        };
        let normal = TimingParams::for_template(TimingTemplate::Normal);
        // The send delay holds a ping as a probe, and `--min-rate` forces it.
        let mut delayed = quiet(TimingParams {
            scan_delay_ms: 2_000,
            ..normal
        });
        delayed.last_sent_us = Some(1_000_000);
        assert_eq!(delayed.take_ping(2_000_000, &g, false), None);
        assert_eq!(delayed.take_ping(2_000_000, &g, true), Some(1));
        // A rate-limit wait holds it, forced or not.
        let mut waiting = quiet(normal);
        waiting.rld_until_us = Some(9_000_000);
        assert_eq!(waiting.take_ping(2_000_000, &g, true), None);
        // A full window, or no work left, holds it.
        let mut full = quiet(normal);
        full.active = 10;
        assert_eq!(full.take_ping(2_000_000, &g, false), None);
        let mut idle = quiet(normal);
        idle.fresh.clear();
        idle.active = 1;
        assert_eq!(idle.take_ping(2_000_000, &g, false), None);
        assert_eq!(quiet(normal).take_ping(2_000_000, &g, false), Some(1));
    }

    #[test]
    fn an_answered_ping_counts_three_times() {
        let mut g = lone();
        let mut s = sched(20);
        s.ping = Some((1, 60));
        s.numprobes_sent = 10;
        let before = s.cwnd();
        assert_eq!(s.take_ping(2_000_000, &g, false), Some(1));
        g.on_send();
        let gbefore = g.cwnd();
        s.on_ping_reply(4_000, 2_000_000, 2_004_000);
        g.on_ping_reply(4_000, 2_004_000);
        // Slow start, one answer of one expected: `slow_incr` (1), three times.
        assert!((s.cwnd() - (before + 3.0)).abs() < 1e-9, "{}", s.cwnd());
        assert!((g.cwnd() - (gbefore + 3.0)).abs() < 1e-9, "{}", g.cwnd());
        assert_eq!((s.in_flight(), g.in_flight()), (0, 0));
        assert_eq!(s.lastrcvd_us, 2_004_000);
        assert_eq!(g.lastrcvd_us, 2_004_000);
        assert_eq!(s.good_since_boost, 1);
        assert_eq!(s.resolved(), 0, "a ping resolves no port");
        assert!(s.to.srtt > 0 && g.to.srtt > 0, "its RTT counts");
    }

    #[test]
    fn an_unanswered_ping_is_a_drop() {
        let mut g = lone();
        let mut s = sched(20);
        for _ in 0..4 {
            let p = s.next_probe(0, &g).unwrap();
            g.on_send();
            s.on_reply(p, 100, 0, 100);
            g.on_reply(0, 100, 0, 100);
        }
        assert!(s.cwnd() > 10.0 && g.cwnd() > 10.0);
        let gcwnd = g.cwnd();
        s.ping = Some((1, 60));
        s.numprobes_sent = 10;
        assert_eq!(s.take_ping(2_000_000, &g, false), Some(1));
        g.on_send();
        s.on_ping_timeout(2_000_000, 3_000_000);
        g.on_ping_timeout(2_000_000, 3_000_000);
        assert!((s.cwnd() - 1.0).abs() < 1e-9, "the host's window collapses");
        assert!((g.cwnd() - gcwnd / 2.0).abs() < 1e-9, "the group's halves");
        assert_eq!(s.dropped_since_boost, 1, "a drop toward the send delay");
        assert_eq!(s.good_since_boost, 4);
        assert_eq!((s.in_flight(), g.in_flight()), (0, 0));
        // A ping sent before the last drop is no second drop: the windows
        // stay (`scan_engine.cc:1622-1631`).
        s.timing.cwnd = 5.0;
        let gcwnd = g.cwnd();
        s.active = 1;
        g.on_send();
        s.on_ping_timeout(2_500_000, 3_200_000);
        g.on_ping_timeout(2_500_000, 3_200_000);
        assert!((s.cwnd() - 5.0).abs() < 1e-9, "the host's window stays");
        assert!((g.cwnd() - gcwnd).abs() < 1e-9, "the group's stays");
        assert_eq!(s.dropped_since_boost, 2, "still a drop toward the delay");
        // A ping sent before the last raise counts for nothing.
        s.boost_delay(4_000_000);
        s.active = 1;
        s.on_ping_timeout(3_500_000, 5_000_000);
        assert_eq!((s.dropped_since_boost, s.good_since_boost), (0, 0));
    }

    #[test]
    fn a_host_with_no_ping_probe_takes_the_groups_window_after_eighty_probes() {
        let mut g = lone();
        let mut s = sched(200);
        // The group has not been updated twice: past 80 probes, the
        // initial window.
        s.timing.cwnd = 30.0;
        s.numprobes_sent = 79;
        assert!((s.send_cwnd(&g) - 30.0).abs() < 1e-9, "its own under 80");
        s.numprobes_sent = 80;
        assert!((s.send_cwnd(&g) - 10.0).abs() < 1e-9, "the initial window");
        g.on_send();
        g.on_timeout();
        assert!(
            (s.send_cwnd(&g) - 10.0).abs() < 1e-9,
            "one update is too few"
        );
        for _ in 0..3 {
            g.on_send();
            g.on_reply(0, 100, 0, 100);
        }
        assert!((s.send_cwnd(&g) - g.cwnd()).abs() < 1e-9, "the group's");
        assert!(g.cwnd() > 10.0);
        s.ping = Some((1, 60));
        assert!(
            (s.send_cwnd(&g) - 30.0).abs() < 1e-9,
            "with a ping, its own"
        );
        // And it gates the send.
        let mut t = sched(200);
        t.numprobes_sent = 80;
        t.active = 10;
        assert!(t.may_send(&g), "the group's window has room");
        assert!(!t.may_send(&lone()), "the initial one has not");
    }

    #[test]
    fn a_host_with_no_rtt_takes_the_groups_timeout() {
        let mut g = lone();
        let s = sched(5);
        assert_eq!(s.probe_timeout_us(&g), 1_000_000, "neither has a sample");
        g.on_send();
        g.on_reply(0, 50_000, 0, 50_000);
        let gto = g.probe_timeout_us();
        assert!(gto < 1_000_000);
        assert_eq!(s.probe_timeout_us(&g), gto, "the group's");
        g.on_send();
        g.on_reply_untimed(60_000, 60_000);
        assert_ne!(g.probe_timeout_us(), gto, "an untimed answer still counts");
        let mut t = sched(5);
        let p = t.next_probe(0, &g).unwrap();
        t.on_reply(p, 200_000, 0, 200_000);
        assert_eq!(
            t.probe_timeout_us(&g),
            t.to.timeout,
            "its own once it has one"
        );
        assert_ne!(t.probe_timeout_us(&g), g.probe_timeout_us());
    }

    /// The group sends at most 50 probes between waits for replies, a
    /// global ping counting as one, and a wait begun starts the count again
    /// (`GroupScanStats::sendOK`, `scan_engine.cc:337`, `:381`;
    /// `waitForResponses`, `:2546-2548`).
    #[test]
    fn fifty_sends_fill_a_wait() {
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        for _ in 0..49 {
            g.on_send();
        }
        assert!(!g.sent_enough_for_one_wait(), "49");
        g.on_send();
        assert!(g.sent_enough_for_one_wait(), "50");
        g.wait_ends(10);
        assert!(
            g.sent_enough_for_one_wait(),
            "a wait ending does not reset it"
        );
        g.wait_begins(10);
        assert!(!g.sent_enough_for_one_wait(), "a wait begun does");
        for _ in 0..49 {
            g.on_send();
        }
        g.pinghost = Some((0, 1));
        g.lastrcvd_us = -2_000_000;
        g.lastping_sent_us = -2_000_000;
        assert_eq!(g.take_global_ping(10), Some(0));
        assert!(g.sent_enough_for_one_wait(), "49 and a global ping");
    }

    /// Once it has sent since its last wait, the group sends nothing more
    /// longer than three quarters of its smoothed RTT, and at least 50 ms,
    /// after that wait (`scan_engine.cc:333-343`): at 50 ms it may, at 51
    /// it may not; with a 100 ms RTT, 75 ms. Unsent, it may whenever.
    #[test]
    fn a_long_pass_stops_until_the_next_wait() {
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        g.wait_ends(1_000_000);
        assert!(!g.waited_too_long_ago(9_000_000), "nothing sent since");
        g.on_send();
        assert!(!g.waited_too_long_ago(1_050_999));
        assert!(g.waited_too_long_ago(1_051_000));
        g.on_reply(0, 100_000, 1_000_000, 1_100_000);
        assert_eq!(g.to.srtt, 100_000);
        g.on_send();
        g.wait_ends(2_000_000);
        assert!(!g.waited_too_long_ago(2_075_999));
        assert!(g.waited_too_long_ago(2_076_000));
        g.wait_begins(2_076_000);
        assert!(
            !g.waited_too_long_ago(9_000_000),
            "a wait begun counts afresh"
        );
    }

    /// A connect scan's group holds no more sockets open than its cap
    /// (`ConnectScanInfo::sendOK`, `scan_engine_connect.cc:139-141`);
    /// other scans' are unbounded.
    #[test]
    fn the_socket_cap_holds() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        assert!(!g.sockets_full(usize::MAX - 1));
        let g = g.with_socket_cap(3);
        assert!(!g.sockets_full(2));
        assert!(g.sockets_full(3));
    }

    /// Every answer and every timeout, a ping's included, is an update of
    /// the group's window (`ultrascan_adjust_timing`,
    /// `scan_engine.cc:1612-1616`), which `getTiming` reads (`:1731`).
    #[test]
    fn every_answer_and_timeout_updates_the_group() {
        let mut g = lone();
        let mut n = 0;
        let mut step = |g: &mut GroupScheduler, f: &dyn Fn(&mut GroupScheduler), what: &str| {
            g.on_send();
            f(g);
            n += 1;
            assert_eq!(g.timing.num_updates, n, "{what}");
        };
        step(&mut g, &|g| g.on_reply(0, 100, 0, 100), "an answer");
        step(&mut g, &|g| g.on_timeout(), "a timeout");
        step(&mut g, &|g| g.on_ping_reply(100, 100), "a ping's answer");
        step(&mut g, &|g| g.on_ping_timeout(0, 100), "a ping's timeout");
        g.host_finished(0, 60);
        for _ in 0..20 {
            g.on_send();
            g.on_timeout();
            n += 1;
        }
        assert_eq!(g.take_global_ping(5_000_000), Some(0));
        g.on_global_ping_timeout(5_000_000, 6_000_000);
        assert_eq!(g.timing.num_updates, n + 1, "a global ping's timeout");
    }

    /// A global ping's answer folds into its finished host's own timeout
    /// estimate, which times the next global ping (`scan_engine.cc:1597`,
    /// `:2694-2711`).
    #[test]
    fn a_global_pings_answer_times_the_next() {
        let g = lone();
        let mut s = sched(1);
        let p = s.next_probe(0, &g).unwrap();
        s.on_reply(p, 2_000, 0, 2_000);
        let before = s.probe_timeout_us(&g);
        for _ in 0..8 {
            s.on_global_ping_reply(400_000, 3_000_000);
        }
        assert!(s.probe_timeout_us(&g) > before, "it learns the slower RTT");
        assert_eq!(s.lastrcvd_us, 3_000_000);
    }

    /// The group pings again only past 1.25 s since its last ping, however
    /// long since its last answer (`scan_engine.cc:2358-2361`).
    #[test]
    fn a_global_ping_waits_on_the_last() {
        let mut g = lone();
        g.host_finished(0, 60);
        for _ in 0..20 {
            g.on_send();
            g.on_timeout();
        }
        g.lastping_sent_us = 1_000_000;
        assert_eq!(g.take_global_ping(2_250_000), None, "1.25 s, not past it");
        assert_eq!(g.take_global_ping(2_250_001), Some(0));
    }

    #[test]
    fn the_group_pings_its_best_finished_host() {
        let mut g = lone();
        g.host_finished(0, 0);
        assert_eq!(g.pinghost(), None, "no ping probe, no ping host");
        g.host_finished(1, 30);
        assert_eq!(g.pinghost(), Some(1));
        g.host_finished(2, 20);
        assert_eq!(g.pinghost(), Some(1), "a worse probe is no change");
        g.host_finished(3, 30);
        assert_eq!(g.pinghost(), Some(3), "a probe as good takes over");
        // Twenty probes since the last, and 1.25 s of silence.
        for _ in 0..19 {
            g.on_send();
            g.on_timeout();
        }
        assert_eq!(g.take_global_ping(2_000_000), None, "nineteen are too few");
        g.on_send();
        g.on_timeout();
        assert_eq!(g.take_global_ping(1_250_000), None, "1.25 s, not past it");
        assert_eq!(g.take_global_ping(1_250_001), Some(3));
        assert_eq!(g.in_flight(), 1);
        // One at a time; and the ping host stays while one is out.
        for _ in 0..20 {
            g.on_send();
            g.on_timeout();
        }
        assert_eq!(g.take_global_ping(9_000_000), None, "one in flight");
        g.host_finished(4, 60);
        assert_eq!(g.pinghost(), Some(3));
        g.on_global_ping_reply(5_000, 1_255_001);
        assert_eq!(g.in_flight(), 0);
        g.host_finished(4, 60);
        assert_eq!(g.pinghost(), Some(4));
        assert_eq!(g.take_global_ping(9_000_000), Some(4));
        let cwnd = g.cwnd();
        g.on_global_ping_timeout(9_000_000, 10_000_000);
        assert!((g.cwnd() - cwnd / 2.0).abs() < 1e-9, "a drop");
        assert_eq!(g.in_flight(), 0);
        for _ in 0..19 {
            g.on_send();
            g.on_timeout();
        }
        assert_eq!(
            g.take_global_ping(20_000_000),
            None,
            "19 since, the ping not one"
        );
    }

    /// An answer to a try above 3 (4 at `-T4` and up), the highest yet,
    /// raises the send delay (`scan_engine.cc:2157-2170`).
    #[test]
    fn a_high_answered_try_raises_the_send_delay() {
        for (template, low, high) in [
            (TimingTemplate::Normal, 3, 4),
            (TimingTemplate::Aggressive, 4, 5),
        ] {
            let mut s = HostScheduler::new(&[1, 2, 3], template);
            let p = take(&mut s).unwrap();
            s.on_reply(Probe { tryno: low, ..p }, 100, 0, 100);
            assert_eq!(s.send_delay_ms(), 0, "{template:?}: try {low}");
            let p = take(&mut s).unwrap();
            s.on_reply(Probe { tryno: high, ..p }, 100, 0, 100);
            assert_eq!(s.send_delay_ms(), 5, "{template:?}: try {high}");
        }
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
        let (a, b) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        s.on_timeout(a);
        s.on_timeout(b);
        let (a1, b1) = (take(&mut s).unwrap(), take(&mut s).unwrap());
        s.on_timeout(a1);
        s.on_reply_untimed(b1, 1_000, 0);
        assert_eq!(given_up(&mut s), vec![1], "no third try for port 1");
        assert!(take(&mut s).is_none());
        assert!(s.is_done());
    }

    /// A silent probe is no drop: the window stays as it was
    /// (`scan_engine.cc:1618-1633`), and only the growth scale counts it.
    #[test]
    fn a_timeout_leaves_the_window() {
        let mut s = sched(50);
        let mut probes = Vec::new();
        while let Some(p) = take(&mut s) {
            probes.push(p);
        }
        let expected = s.timing.num_replies_expected;
        s.on_timeout(probes[0]);
        assert_eq!(s.cwnd(), 10.0, "no drop for a timeout");
        assert_eq!(s.timing.num_replies_expected, expected.saturating_add(1));
        assert!(s.may_send(&lone()), "the slot is free again");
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
        while let Some(p) = take(&mut s) {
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
        let p = take(&mut t).unwrap();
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
            if let Some(p) = take(&mut s) {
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
            if let Some(p) = take(&mut s) {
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
        assert_eq!(s.probe_timeout_us(&lone()), 1_000_000);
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
        g.on_reply(1, 100, 100, 300);
        assert_eq!(g.cwnd(), 6.0);
        assert_eq!(g.timing.ssthresh, 6);
        assert_eq!(g.in_flight(), 9);
        // Sent before that drop: no second one, so the window grows on.
        g.on_reply(1, 100, 200, 400);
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

    /// 1500 a second is 666 µs apart, not 667 (`scan_engine.cc:297-300`).
    #[test]
    fn a_rate_interval_drops_its_fraction() {
        let mut r = RateLimiter::new(None, Some(1500.0));
        r.record_send(0);
        assert_eq!(r.verdict(0), RateVerdict::TooEarly(666));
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
        assert_eq!(rate_interval_us(Some(f64::INFINITY)), 1);
    }

    /// A pass finds each next host without searching from the first: one
    /// over 60000 hosts that send nothing takes moments, where the search
    /// took time growing with their square (`scan-many-hosts-slow`). Every
    /// host is offered each kind once.
    #[test]
    fn a_pass_takes_time_linear_in_the_hosts() {
        // Miri, far slower, checks the offers over fewer hosts.
        let hosts = if cfg!(miri) { 200 } else { 60000 };
        let began = std::time::Instant::now();
        let mut order = SendOrder::new((0..hosts).collect(), hosts, 0);
        let mut offers = 0;
        while order.next_offer().is_some() {
            offers += 1;
            order.sent(false);
        }
        let took = began.elapsed();
        assert_eq!(offers, 3 * hosts);
        assert!(took < std::time::Duration::from_secs(2), "took {took:?}");
    }
}

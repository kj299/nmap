//! Multi-host group scan engine — scans a whole set of hosts through **one shared
//! capture**, demultiplexed by source address, over the pure scheduler
//! ([`nmap_core::engine::HostScheduler`] per host + a [`nmap_core::engine::GroupScheduler`]
//! bounding total probes in flight across the group). The port of nmap's `ultra_scan`
//! host-group model. **No `unsafe`**.
//!
//! Scan-type-specific behavior (how to build a probe, how to read a reply, the
//! no-response default) is factored behind the [`RawScanKind`] trait, so the SYN / UDP /
//! flag scans share this one loop instead of carrying near-identical per-host copies. A
//! captured reply is routed to the host that sent it by its **source IP** — every host can
//! share one encoded source-port range because the source address disambiguates them.
//!
//! Every raw scan runs on this one engine: [`SynKind`] (`-sS`), [`UdpKind`] (`-sU`), and
//! [`FlagKind`] (`-sA`/`-sW`/`-sM`/`-sF`/`-sN`/`-sX`). A single host is just a group of
//! one, so there is no separate per-host driver to keep in step.
//!
//! **Both IP families run on it** (IPv6 scans step d). nmap's `ultra_scan` is one loop
//! for IPv4 and IPv6: `sendIPScanProbe` builds either family's packet from the same
//! choices and `get_pcap_result` reads either family's reply. The engine is generic over
//! a [`ScanFamily`], implemented by the address type itself ([`Ipv4Addr`],
//! [`Ipv6Addr`]); a family supplies only what differs: its probe spec, its capture
//! filter ([`ScanFamily::reply_filter`]) and, through `core::ipfamily`, how its replies
//! are read. The kinds are written once for both.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::{Debug, Display};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use nmap_core::build::{BuildError, Ipv4Spec, Ipv6Spec, PacketOverrides, ProbeSpec};
use nmap_core::classify::{default_port_state, ScanType};
use nmap_core::engine::{
    GroupScheduler, HostRound, HostScheduler, Probe, RateLimiter, RateVerdict,
};
use nmap_core::flagscan::{build_flag_probe, flags_for, match_flag_response, FlagMatchCtx};
use nmap_core::hosttimeout::Timeval;
use nmap_core::ipfamily::IpFamily;
use nmap_core::model::{Host, HostState, Port, PortState, Protocol, Reason};
use nmap_core::payload::UdpPayloads;
use nmap_core::synscan::{build_syn_probe, match_syn_response, MatchCtx};
use nmap_core::timing::{TimingParams, TimingTemplate};
use nmap_core::udpscan::{build_udp_probe_with, match_udp_response, UdpMatchCtx};

use crate::capture::{AsyncCapture, CaptureFailed, PacketSource};
use crate::hostclock::PassClock;
use crate::rawio::RawSender;

const DEFAULT_TTL: u8 = 64;

/// How many try numbers past the scan's own a timing ping may carry, so that
/// its answer is told from a scan probe's and from an earlier ping's to the
/// same port: ping `n` carries `max_retries + 1 + n % PING_CODES`. 7.94 marks
/// a ping with a flag beside a 7-bit sequence number in the same field
/// (`tryno_t`, `scan_engine.h:142-148`).
pub const PING_CODES: u32 = 8;
const CAPTURE_CAPACITY: usize = 4096;
/// Bytes captured per frame, as 7.94's port scan asks for
/// (`scan_engine_raw.cc:869`): headers are all a reply is matched on, and a
/// short snap length keeps the kernel's capture ring from filling. At 65535
/// libpcap's default ring holds about 30 frames, and a burst of replies
/// overran it (`raw-scan-capture-snaplen`).
#[cfg(feature = "pcap")]
const SCAN_SNAPLEN: i32 = 256;
/// How long a wait with nothing due lasts, in microseconds.
const IDLE_WAIT_US: i64 = 50_000;

/// An IP family the engine scans, implemented by its address type ([`Ipv4Addr`],
/// [`Ipv6Addr`]). See the module docs.
pub trait ScanFamily: Copy + Eq + Hash + Debug + Display + Into<IpAddr> + Send + Sync {
    /// The address as the core matchers take it (`[u8; 4]`, `[u8; 16]`), which is what
    /// reads this family's replies (`core::ipfamily`).
    type Octets: IpFamily + Hash;
    /// The spec this family's probes are built from.
    type Spec: ProbeSpec;

    /// The address's bytes.
    fn octets(self) -> Self::Octets;

    /// The spec of one probe from `src` to `dst`: what the scan engine sends, then the
    /// operator's `overrides`. The one site where `--ttl`, `--badsum` and `-S` take
    /// effect. `ipid` is the IPv4 identification; IPv6 has none.
    fn probe_spec(src: Self, dst: Self, ipid: u16, overrides: PacketOverrides) -> Self::Spec;

    /// The `-S` source for this family, if the operator gave one. In C it becomes the
    /// scan's source for everything (`route_dst`'s `spoofss`, `targets.cc:437`): the
    /// probes, the capture filter (`scan_engine_raw.cc:917`), the replies and quotes
    /// it accepts, and the neighbor solicitation.
    fn spoofed(overrides: PacketOverrides) -> Option<Self>;

    /// The capture filter for replies to `src`: `proto` datagrams to our encoded source
    /// ports `base_port..=base_port + span`, and the family's ICMP errors (an error
    /// quoting our probe is addressed to our *address* and carries no port of ours in
    /// its own header, so a port-scoped filter alone would drop it and the port would
    /// fall back to the no-response default).
    fn reply_filter(src: Self, proto: Protocol, base_port: u16, span: u16) -> String;
}

/// libpcap's name for a scanned transport, and its IP protocol number.
fn transport(proto: Protocol) -> (&'static str, u8) {
    match proto {
        Protocol::Tcp => ("tcp", 6),
        Protocol::Udp => ("udp", 17),
        Protocol::Sctp => ("sctp", 132),
    }
}

impl ScanFamily for Ipv4Addr {
    type Octets = [u8; 4];
    type Spec = Ipv4Spec;

    fn octets(self) -> [u8; 4] {
        Ipv4Addr::octets(&self)
    }

    fn probe_spec(src: Self, dst: Self, ipid: u16, overrides: PacketOverrides) -> Ipv4Spec {
        Ipv4Spec::new(src.octets(), dst.octets(), DEFAULT_TTL, ipid).with_overrides(overrides)
    }

    fn spoofed(overrides: PacketOverrides) -> Option<Self> {
        overrides.spoof_src.map(Ipv4Addr::from)
    }

    fn reply_filter(src: Self, proto: Protocol, base_port: u16, span: u16) -> String {
        format!(
            "({} and dst host {} and dst portrange {}-{}) or (icmp and dst host {})",
            transport(proto).0,
            src,
            base_port,
            base_port.saturating_add(span),
            src
        )
    }
}

impl ScanFamily for Ipv6Addr {
    type Octets = [u8; 16];
    type Spec = Ipv6Spec;

    fn octets(self) -> [u8; 16] {
        Ipv6Addr::octets(&self)
    }

    fn probe_spec(src: Self, dst: Self, _ipid: u16, overrides: PacketOverrides) -> Ipv6Spec {
        Ipv6Spec::new(src.octets(), dst.octets()).with_overrides(overrides)
    }

    fn spoofed(overrides: PacketOverrides) -> Option<Self> {
        overrides.spoof_src6.map(Ipv6Addr::from)
    }

    /// Written over the fixed header's bytes rather than libpcap's `tcp`/`udp` and
    /// `portrange`, which see only the first next header (or a fragment header and
    /// then it) and read ports at offset 40. A reply whose first next header is our
    /// transport must be to one of our source ports, as for IPv4. Anything whose first
    /// next header is neither TCP nor UDP is let through: ICMPv6, and a reply behind
    /// extension headers, whose ports only the walk can find. The matchers validate
    /// and match every packet, so letting more through changes nothing they decide
    /// (`scan6-filter-admits-extension-headers`).
    fn reply_filter(src: Self, proto: Protocol, base_port: u16, span: u16) -> String {
        format!(
            "dst host {} and ((ip6[6:1] = {} and ip6[42:2] >= {} and ip6[42:2] <= {}) \
             or (ip6[6:1] != 6 and ip6[6:1] != 17))",
            src,
            transport(proto).1,
            base_port,
            base_port.saturating_add(span),
        )
    }
}

/// A captured reply matched to a probe, tagged with the host that sent it.
pub struct GroupReply<A = [u8; 4]> {
    /// Source address of the reply — identifies which host answered. For an ICMP error
    /// it is the quoted destination, so an error a router relays is still attributed to
    /// the host we probed.
    pub src_ip: A,
    /// The scanned port that answered.
    pub port: u16,
    /// Which attempt this reply answers.
    pub tryno: u32,
    /// The resolved port state and the reason to report.
    pub state: PortState,
    pub reason: Reason,
}

/// The per-scan constants every matcher needs, gathered so the trait method does not grow
/// a parameter per scan feature.
#[derive(Debug, Clone, Copy)]
pub struct MatchParams<A = [u8; 4]> {
    /// Our own source address — required to confirm that the packet quoted inside an ICMP
    /// error is one we actually sent.
    pub our_ip: A,
    /// Base source port; the attempt is `sport - base_port`.
    pub base_port: u16,
    /// Highest attempt number in flight.
    pub max_tryno: u32,
}

/// The scan-type-specific behavior the shared group loop needs. One impl per scan
/// technique, for both families; the loop itself is scan-agnostic.
pub trait RawScanKind {
    /// The transport protocol of the scanned ports (for the result model, and the
    /// capture filter).
    fn protocol(&self) -> Protocol;
    /// Build the packet(s) one logical probe of `(dport, tryno)` puts on the wire, in
    /// `spec`'s family.
    ///
    /// Usually exactly one. The UDP scan sends **several** — one per payload registered
    /// for the port, all sharing the encoded source port — which is why this returns a
    /// list rather than a single packet. An empty list is treated as a build failure.
    ///
    /// # Errors
    /// Propagates a [`BuildError`] from the underlying packet builder.
    fn build_probes<S: ProbeSpec>(
        &self,
        spec: &S,
        base_port: u16,
        dport: u16,
        tryno: u32,
    ) -> Result<Vec<Vec<u8>>, BuildError>;
    /// Match a captured frame to a probe, or `None` if it is not a reply for us. The
    /// family is `params`': an IPv4 scan reads IPv4 replies and ICMPv4 errors, an IPv6
    /// scan IPv6 replies and ICMPv6 errors.
    fn match_reply<A: IpFamily>(
        &self,
        frame: &[u8],
        eth_included: bool,
        params: &MatchParams<A>,
    ) -> Option<GroupReply<A>>;
    /// The `(state, reason)` for a port that never answered (this scan's default).
    fn default_final(&self) -> (PortState, Reason);
    /// How good a timing ping a probe of `dport` makes, having been answered
    /// with `state` (`pingprobe_score`, `scan_engine.cc:1755-1810`).
    fn ping_score(&self, dport: u16, state: PortState) -> u32;
}

/// `pingprobe_score` for a raw TCP probe with `flags` (`scan_engine.cc:1759-1771`):
/// one an ICMP error answered, 20; a SYN to an open port, 30, as answering it
/// risks a SYN flood; to a port often spoofed, 50; else 60.
fn tcp_ping_score(flags: u8, dport: u16, state: PortState) -> u32 {
    if state == PortState::Filtered {
        20
    } else if flags == nmap_core::headers::tcp::TH_SYN && state == PortState::Open {
        30
    } else if matches!(dport, 25 | 113 | 135 | 139 | 445) {
        50
    } else {
        60
    }
}

/// Per-host mutable state carried through the group loop.
struct HostCtx<A> {
    sched: HostScheduler,
    target: A,
    /// Each port's state so far, and why.
    finals: BTreeMap<u16, (PortState, Reason)>,
    /// Its probes out of time, whose answers may yet come.
    late: Late,
    /// The host's `--host-timeout` clock (`core::hosttimeout`), started at its
    /// first probe.
    clock: nmap_core::hosttimeout::HostClock,
    /// Whether it ran out of time: it sends nothing more, and its replies and
    /// results are dropped (decisions D3, D4).
    timed_out: bool,
    /// Whether the group has been told it finished, once, as 7.94 retires a
    /// host once (`removeCompletedHosts`).
    noted: bool,
}

/// What an outstanding entry is: a scan probe, a host's timing ping, or the
/// group's global ping to its ping host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Probe,
    Ping,
    GlobalPing,
}

/// A host's probes that have timed out. An answer to one still counts, as 7.94
/// keeps them "just in case they come really late" (`probeExpireTime`,
/// `scan_engine.cc:520-533`): a host slower than the first timeout would else have
/// no answer in time, and never be waited for longer.
#[derive(Debug, Default)]
struct Late {
    probes: HashMap<(u16, u32), LateProbe>,
    /// Their keys and when each was sent, the oldest first. One may have gone
    /// from `probes` since.
    oldest: VecDeque<(u16, u32, i64)>,
}

/// One of them.
#[derive(Clone, Copy, Debug)]
struct LateProbe {
    sent_us: i64,
    /// A timing ping.
    ping: bool,
    /// Another try of it may still be to send: kept until it is, or is not to be.
    waiting: bool,
    /// Whether it is in `oldest`: one still waiting when its time is up is not.
    queued: bool,
}

impl Late {
    /// How long after it was sent a probe is kept, its host's timeout being
    /// `timeout_us` (`probeExpireTime`, `scan_engine.cc:532`).
    fn lifetime_us(timeout_us: i64) -> i64 {
        timeout_us.min(1_000_000).saturating_mul(10)
    }

    /// Keep one that has just timed out.
    fn keep(&mut self, port: u16, tryno: u32, sent_us: i64, ping: bool) {
        let waiting = !ping;
        self.probes.insert(
            (port, tryno),
            LateProbe {
                sent_us,
                ping,
                waiting,
                queued: true,
            },
        );
        self.oldest.push_back((port, tryno, sent_us));
    }

    /// Try `tryno` of `port` goes out: the one before waits for it no more,
    /// and goes if its time is up at `now_us`.
    fn resent(&mut self, port: u16, tryno: u32, now_us: i64, timeout_us: i64) {
        let Some(key) = tryno.checked_sub(1).map(|t| (port, t)) else {
            return;
        };
        if let Some(p) = self.probes.get_mut(&key) {
            p.waiting = false;
            if now_us.saturating_sub(p.sent_us) > Self::lifetime_us(timeout_us) {
                self.probes.remove(&key);
            } else if !p.queued {
                // The timeout has grown since. It is older than those queued.
                p.queued = true;
                self.oldest.push_front((port, key.1, p.sent_us));
            }
        }
    }

    /// Let go of those whose time is up at `now_us` (`processData`,
    /// `scan_engine.cc:2671-2684`): `sched` benches one at the try limit, and one
    /// it has still to send again stays.
    fn expire(&mut self, sched: &mut HostScheduler, now_us: i64, timeout_us: i64) {
        let due = now_us.saturating_sub(Self::lifetime_us(timeout_us));
        while let Some(&(port, tryno, sent_us)) = self.oldest.front() {
            if sent_us >= due {
                break;
            }
            self.oldest.pop_front();
            let key = (port, tryno);
            // Gone, or another ping with its number.
            let Some(p) = self.probes.get_mut(&key).filter(|p| p.sent_us == sent_us) else {
                continue;
            };
            if p.waiting && !sched.on_expired(Probe { port, tryno }) {
                p.queued = false;
            } else {
                self.probes.remove(&key);
            }
        }
    }
}

/// When a probe host `idx` sent at `sent_us` times out: its host's
/// probe timeout now (`probeTimeout`, `scan_engine.cc:507-518`), the global
/// ping's its ping host's (`:2694-2700`).
fn expiry<A>(ctxs: &[HostCtx<A>], group: &GroupScheduler, idx: usize, sent_us: i64) -> i64 {
    let timeout = ctxs.get(idx).map_or(0, |c| c.sched.probe_timeout_us(group));
    sent_us.saturating_add(timeout)
}

/// The try number of a timing ping to `(idx, port)` that no ping still
/// outstanding there carries, if there is one: one that no late ping does
/// either, or else that one's, which is to be waited for no more if the ping goes.
fn free_ping_code(
    outstanding: &HashMap<(usize, u16, u32), (i64, Sent)>,
    max_tryno: u32,
    next: &mut u32,
    idx: usize,
    port: u16,
    late: &Late,
) -> Option<u32> {
    let mut taken_over = None;
    for _ in 0..PING_CODES {
        let code = max_tryno
            .saturating_add(1)
            .saturating_add(*next % PING_CODES);
        *next = next.wrapping_add(1);
        if outstanding.contains_key(&(idx, port, code)) {
            continue;
        }
        if !late.probes.contains_key(&(port, code)) {
            return Some(code);
        }
        taken_over = taken_over.or(Some(code));
    }
    taken_over
}

/// Run a group scan over `targets` that share one route (interface + source), driving
/// every host concurrently through the group congestion window over one capture.
/// Returns one [`Host`] per target, in order. The family is the addresses' (`src`'s):
/// `S` must put that family's packets on the wire, and `P` capture its replies.
#[allow(clippy::too_many_arguments)]
pub async fn group_scan<A, K, S, P>(
    src: A,
    targets: &[A],
    ports: &[u16],
    sender: S,
    source: P,
    kind: &K,
    template: TimingTemplate,
    params: TimingParams,
    max_parallelism: usize,
    base_port: u16,
    eth_included: bool,
    overrides: PacketOverrides,
) -> std::io::Result<Vec<Host>>
where
    A: ScanFamily,
    K: RawScanKind,
    S: RawSender,
    P: PacketSource,
{
    let max_par = u32::try_from(max_parallelism).unwrap_or(u32::MAX);
    // `params` arrives resolved (template + explicit --*-rtt-timeout /
    // --max-retries / --scan-delay). It used to be re-derived from the template
    // right here, which silently dropped every explicit knob.
    let max_tryno = params.max_retransmissions;
    // `--min-parallelism`; the CLI used to pass a hardcoded 0 here.
    let min_par = params.min_parallelism;
    // A reply may carry a timing ping's try number, past the scan's own.
    let match_params = MatchParams {
        our_ip: src.octets(),
        base_port,
        max_tryno: max_tryno.saturating_add(PING_CODES),
    };

    let mut ctxs: Vec<HostCtx<A>> = targets
        .iter()
        .map(|&t| HostCtx {
            sched: HostScheduler::with_params(ports, template, params, min_par, max_par)
                .with_protocol(kind.protocol())
                .with_late_answers(),
            target: t,
            finals: BTreeMap::new(),
            late: Late::default(),
            clock: nmap_core::hosttimeout::HostClock::new(
                u64::try_from(params.host_timeout_ms).unwrap_or(0),
            ),
            timed_out: false,
            noted: false,
        })
        .collect();
    // src IP -> host index, for O(1) reply demux.
    let by_ip: HashMap<A::Octets, usize> = ctxs
        .iter()
        .enumerate()
        .map(|(i, c)| (c.target.octets(), i))
        .collect();

    let mut group = GroupScheduler::with_params(template, params, min_par, max_par);
    let mut rate = RateLimiter::new(params.min_rate, params.max_rate);
    let mut capture = AsyncCapture::spawn(source, CAPTURE_CAPACITY);
    let start = Instant::now();
    // (host_idx, port, tryno) -> (send_us, deadline_us, what was sent).
    let mut outstanding: HashMap<(usize, u16, u32), (i64, Sent)> = HashMap::new();
    let mut wire = Wire {
        kind,
        sender,
        src,
        base_port,
        ipid: base_port,
        overrides,
    };
    // The next timing ping's sequence number, its try number's offset.
    let mut ping_seq: u32 = 0;
    // The hosts in 7.94's order, and where their round resumes
    // (`nextIncompleteHost`'s `nextI`).
    let addrs: Vec<IpAddr> = ctxs.iter().map(|c| c.target.into()).collect();
    let mut round = HostRound::new(&addrs);
    // Once the capture has ended, `recv` is ready at once with `None` forever:
    // polling it would spin this loop until the next probe deadline. A capture that
    // ended in an error ends the scan with it, as 7.94's `read_reply_pcap` exits
    // (`CaptureFailed`): its silence is not the targets'. One that simply closed (a
    // mock run dry) leaves the outstanding probes to time out.
    let mut capture_live = true;

    loop {
        // Each pass follows a wait for replies, and the group counts its
        // sends from the last (`waitForResponses`, `scan_engine.cc:2570`).
        group.wait_ends(now_us(start));
        // Then the probes out of time expire, as 7.94's `processData` expires
        // them after every wait (`scan_engine.cc:2596-2686`): every pass, not
        // only after a wait no frame cut short, or replies coming faster than
        // the shortest wait would hold them unexpired. Before the hosts are
        // retired, so that one these expiries finish is retired in the same
        // pass, as 7.94 retires again after them (`:2690`); a host already
        // out of time is left to that retiring, as 7.94 retires it first
        // (`:2592`).
        // One reading of the hosts' clocks serves both, as 7.94's one `now`
        // does (`:2586`).
        let clock_now = crate::hostclock::now();
        expire_due(
            &mut ctxs,
            &mut group,
            &mut outstanding,
            now_us(start),
            clock_now,
        );
        // Each pass retires the hosts out of time (`removeCompletedHosts`,
        // `scan_engine.cc:1151`): marked, their clocks stopped, their probes
        // dropped from the table so a late reply is ignored, and the group
        // slots those held freed (`destroyAllOutstandingProbes`). A host whose
        // last port resolved stops its clock (`:1202`).
        for (idx, ctx) in ctxs.iter_mut().enumerate() {
            if ctx.timed_out {
                continue;
            }
            if ctx.sched.is_done() {
                ctx.clock.stop(clock_now);
            } else if ctx.clock.timed_out(clock_now) {
                ctx.timed_out = true;
                ctx.clock.stop(clock_now);
                let before = outstanding.len();
                outstanding.retain(|&(i, _, _), _| i != idx);
                ctx.late = Late::default();
                group.on_cancel(
                    u32::try_from(before.saturating_sub(outstanding.len())).unwrap_or(u32::MAX),
                );
            }
            // A retired host may become the group's ping host
            // (`scan_engine.cc:1187-1196`).
            if ctx.finished() && !ctx.noted {
                ctx.noted = true;
                group.host_finished(idx, ctx.sched.ping_score());
            }
        }

        // The timing pings due go first, as in 7.94's main loop
        // (`scan_engine.cc:2789`).
        send_pings(
            &mut wire,
            &mut ctxs,
            &mut group,
            &mut rate,
            &mut outstanding,
            &mut ping_seq,
            max_tryno,
            start,
        );

        // Launch every probe the group window + each host's own window
        // permit, offered to the hosts in 7.94's order (`SendOrder`):
        // retransmissions in rounds from the first host, then benched and
        // fresh probes going round the hosts from where the last pass left
        // off, the hosts in address order ([`HostRound`]). A shut group
        // gate ([`raw_gate`]) ends that kind's turn.
        // The unfinished hosts are counted once a pass, not for each host
        // offered (`scan-many-hosts-slow`): 7.94's count changes only when
        // hosts are retired, between passes (`numIncompleteHosts`).
        let mut order = round.pass(|i| ctxs[i].finished());
        let incomplete = ctxs.iter().filter(|c| !c.finished()).count();
        let mut clock = PassClock::new(start);
        while let Some((idx, send_kind)) = order.next_offer() {
            clock.turn(send_kind);
            let (now_launch, clock_now) = (clock.us, clock.host);
            let Some(forced) = raw_gate(&group, &rate, incomplete, now_launch) else {
                order.close_phase();
                continue;
            };
            let ctx = &mut ctxs[idx];
            // A host out of time sends nothing more (`sendOK`,
            // `scan_engine.cc:546`); the next pass retires it. `take` applies
            // the host's pacing (its send delay, or a rate-limit wait) and
            // its window.
            let taken = if ctx.finished() || ctx.clock.timed_out(clock_now) {
                None
            } else {
                ctx.sched.take(send_kind, now_launch, forced, &group)
            };
            let Some(probe) = taken else {
                order.sent(false);
                continue;
            };
            let timeout_us = ctx.sched.probe_timeout_us(&group);
            ctx.late
                .resent(probe.port, probe.tryno, now_launch, timeout_us);
            // One logical probe, one outstanding entry, however many datagrams
            // it takes — a reply is matched by (port, tryno), and for UDP we
            // cannot tell which payload provoked it anyway.
            if wire.send(ctx.target, probe.port, probe.tryno, &mut rate, start) {
                // The host's clock starts with its first probe
                // (`ultrascan_host_timeout_init`, `scan_engine.cc:2247`).
                ctx.clock.start(clock_now);
                group.on_send();
                let now = now_us(start);
                outstanding.insert((idx, probe.port, probe.tryno), (now, Sent::Probe));
            } else {
                // A build error, or a kind that produced nothing to send: this
                // attempt cannot be made, so retire it as a timeout would.
                ctx.sched.on_timeout(probe);
            }
            clock.read();
            order.sent(true);
        }
        round.end(&order);

        // The ports given up on since the last pass, by a timeout, a probe
        // that could not be built, or an answer that ended the bench's wait,
        // take the scan's no-response default.
        let (st, rs) = kind.default_final();
        for ctx in ctxs.iter_mut() {
            for Probe { port, tryno } in ctx.sched.take_given_up() {
                // 7.94 is done with this try (`scan_engine.cc:2653-2669`). An
                // answer to an earlier one stands, or may yet come.
                ctx.late.probes.remove(&(port, tryno));
                ctx.finals.entry(port).or_insert((st, rs));
            }
        }

        // Every host finished: done, as 7.94 ends with no host incomplete
        // (`ultra_scan`, `scan_engine.cc:2784`). A finished host has nothing
        // in flight; a global ping still out is left unanswered.
        if ctxs.iter().all(HostCtx::finished) {
            break;
        }

        wait_for_replies(
            kind,
            &mut capture,
            &mut capture_live,
            eth_included,
            &match_params,
            &by_ip,
            &mut ctxs,
            &mut group,
            &rate,
            &mut outstanding,
            start,
        )
        .await?;
    }

    capture.stop();

    let proto = kind.protocol();
    let end = crate::hostclock::now();
    Ok(ctxs
        .into_iter()
        .map(|ctx| finish_host(ctx, proto, end))
        .collect())
}

/// One wait for replies (`waitForResponses`, `scan_engine.cc:2543-2571`):
/// it begins by clearing the count of sends since the last, then takes
/// replies, one a read, for as long as each read finds one and a probe is
/// still in flight (`:2549-2567`). So the probes are expired, the hosts
/// retired and the next sends offered once a wait, not once a frame
/// (`raw-scan-work-per-frame`). A capture that ended in an error ends the
/// scan with it; one that closed clears `capture_live`, and its waits sleep.
#[allow(clippy::too_many_arguments)]
async fn wait_for_replies<A: ScanFamily, K: RawScanKind>(
    kind: &K,
    capture: &mut AsyncCapture,
    capture_live: &mut bool,
    eth_included: bool,
    match_params: &MatchParams<A::Octets>,
    by_ip: &HashMap<A::Octets, usize>,
    ctxs: &mut [HostCtx<A>],
    group: &mut GroupScheduler,
    rate: &RateLimiter,
    outstanding: &mut HashMap<(usize, u16, u32), (i64, Sent)>,
    start: Instant,
) -> std::io::Result<()> {
    group.wait_begins(now_us(start));
    loop {
        // A reply already in is taken whatever time its read has, so that
        // time, which every host has a say in, is worked out only when
        // there is none (`scan-many-hosts-slow`). A frame that answers
        // nothing goes no further here: the read below has a time to end at.
        let took = capture_live
            .then(|| capture.try_recv())
            .flatten()
            .is_some_and(|f| {
                take_reply(
                    kind,
                    &f.data,
                    eth_included,
                    match_params,
                    by_ip,
                    ctxs,
                    group,
                    outstanding,
                    now_us(start),
                )
            });
        if took {
            if group.in_flight() > 0 {
                continue;
            }
            return Ok(());
        }
        // Each read runs until a probe may go, were no reply to come
        // (`UltraScanInfo::sendOK`, `:2552`, `:1026-1079`): at once when
        // one may already, or a host waits to be retired, so the read
        // only looks for replies already in.
        let now = now_us(start);
        let look =
            may_send_at_once(ctxs, group, rate, now) || awaits_retiring(ctxs, group, rate, now);
        let until = if look {
            now
        } else {
            next_wake(ctxs, group, rate, outstanding, now)
                .unwrap_or_else(|| now.saturating_add(IDLE_WAIT_US))
        };
        // One read (`get_pcap_result`, `scan_engine_raw.cc:1630-2133`):
        // frames that answer no probe are read past, until the time is up
        // with none come, or one comes more than `LATE_FRAME_GRACE_US` past
        // it (`:1637-1648`).
        let mut answered = false;
        loop {
            let left =
                micros_to_duration(until.saturating_sub(now_us(start))).max(MIN_CAPTURE_WAIT);
            let frame = if *capture_live {
                tokio::time::timeout(left, capture.recv()).await.ok()
            } else {
                // Polling an ended capture would spin; its time is slept.
                tokio::time::sleep(left).await;
                None
            };
            let Some(frame) = frame else {
                // No frame in that time (`:1637-1641`).
                if until < now_us(start) {
                    break;
                }
                continue;
            };
            let Some(f) = frame else {
                if let Some(e) = capture.error() {
                    capture.stop();
                    return Err(CaptureFailed(format!("during the scan: {e}")).into());
                }
                *capture_live = false;
                nmap_core::debug!(1, "packet capture ended: closed");
                continue;
            };
            let late = now_us(start).saturating_sub(until) > LATE_FRAME_GRACE_US;
            answered = take_reply(
                kind,
                &f.data,
                eth_included,
                match_params,
                by_ip,
                ctxs,
                group,
                outstanding,
                now_us(start),
            );
            if answered || late {
                break;
            }
        }
        if !(answered && group.in_flight() > 0) {
            return Ok(());
        }
    }
}

/// How far past its time a read still takes frames while they keep coming
/// (`get_pcap_result`, `scan_engine_raw.cc:1644-1648`): a fifth of a second.
const LATE_FRAME_GRACE_US: i64 = 200_000;

/// When a wait begun at `now` should end were no reply to come: the next
/// probe timeout, or the moment a host's pacing (its send delay, or a
/// rate-limit wait) lets it send again, whichever is first. Leaving the
/// pacing out would sleep for `IDLE_WAIT_US` with work ready, making a paced
/// scan slower than it was asked to be. A probe's timeout is its host's
/// now, not when it was sent, as 7.94 judges each pass (`processData`,
/// `scan_engine.cc:2620-2650`): one sent before the group learned its RTT
/// times out by what it learned. And no wait runs past a host's deadline,
/// so its work stops at its timeout (decision D4). Nor past the moment
/// `--max-rate` lets a probe go or `--min-rate` forces one (`sendOK`,
/// `:348-356`, `:1065-1070`).
fn next_wake<A>(
    ctxs: &[HostCtx<A>],
    group: &GroupScheduler,
    rate: &RateLimiter,
    outstanding: &HashMap<(usize, u16, u32), (i64, Sent)>,
    now: i64,
) -> Option<i64> {
    let clock_now = crate::hostclock::now();
    outstanding
        .iter()
        .map(|(&(i, _, _), &(sent, _))| expiry(ctxs, group, i, sent))
        .chain(
            ctxs.iter()
                .filter(|c| !c.finished())
                .filter_map(|c| c.sched.send_wait_until())
                .filter(|&t| t > now),
        )
        .chain(
            ctxs.iter()
                .filter(|c| !c.finished())
                .filter_map(move |c| c.clock.micros_until_timeout(clock_now))
                .map(move |w| now.saturating_add(w)),
        )
        .chain(rate.must_send_at().filter(|&t| t > now))
        .chain(match rate.verdict(now) {
            RateVerdict::TooEarly(t) => Some(t),
            _ => None,
        })
        .min()
}

/// Whether a host done or out of time at `now_us` has yet to be retired,
/// with the group's gate open: 7.94 then only looks for replies, as such a
/// host's `sendOK` gives now for its time (`scan_engine.cc:546-550`) and
/// the least of the hosts' times is the wait's (`:1049-1060`), so the next
/// pass retires it at once and its clock stops (`:1202`). With the gate
/// shut the wait is the probes' timeouts (`:1036-1047`).
fn awaits_retiring<A>(
    ctxs: &[HostCtx<A>],
    group: &GroupScheduler,
    rate: &RateLimiter,
    now_us: i64,
) -> bool {
    // Such a host is still among 7.94's incomplete ones (`:391`).
    let unretired = ctxs.iter().filter(|c| !c.noted).count();
    if raw_gate(group, rate, unretired, now_us).is_none() {
        return false;
    }
    let clock_now = crate::hostclock::now();
    ctxs.iter()
        .any(|c| !c.noted && (c.sched.is_done() || c.clock.timed_out(clock_now)))
}

/// Take one captured frame at `now`: whether it answered a probe in flight
/// (`get_pcap_result`'s `goodone`). The answer updates its host and the
/// group, and a port's result is kept; a timing ping's is timing only.
#[allow(clippy::too_many_arguments)]
fn take_reply<A: ScanFamily, K: RawScanKind>(
    kind: &K,
    data: &[u8],
    eth_included: bool,
    match_params: &MatchParams<A::Octets>,
    by_ip: &HashMap<A::Octets, usize>,
    ctxs: &mut [HostCtx<A>],
    group: &mut GroupScheduler,
    outstanding: &mut HashMap<(usize, u16, u32), (i64, Sent)>,
    now: i64,
) -> bool {
    let Some(reply) = kind.match_reply(data, eth_included, match_params) else {
        return false;
    };
    let Some(&idx) = by_ip.get(&reply.src_ip) else {
        return false;
    };
    let key = (reply.port, reply.tryno);
    let (send_us, what, late) = match outstanding.remove(&(idx, key.0, key.1)) {
        Some((sent, what)) => (sent, what, false),
        None => match ctxs[idx].late.probes.remove(&key) {
            Some(p) if p.ping => (p.sent_us, Sent::Ping, true),
            Some(p) => (p.sent_us, Sent::Probe, true),
            None => return false,
        },
    };
    let rtt = now.saturating_sub(send_us).max(1);
    // A timing ping's answer, whatever it says, is timing only
    // (`get_pcap_result`, `scan_engine_raw.cc:2140-2141`).
    match what {
        Sent::Ping => {
            if late {
                ctxs[idx].sched.on_late_ping_reply(rtt, send_us, now);
                group.on_late_ping_reply(rtt, now);
            } else {
                ctxs[idx].sched.on_ping_reply(rtt, send_us, now);
                group.on_ping_reply(rtt, now);
            }
            return true;
        }
        Sent::GlobalPing => {
            ctxs[idx].sched.on_global_ping_reply(rtt, now);
            group.on_global_ping_reply(rtt, now);
            return true;
        }
        Sent::Probe => {}
    }
    let probe = Probe {
        port: reply.port,
        tryno: reply.tryno,
    };
    // 7.94's `adjust_timing` (`scan_engine.cc:2107-2133`): a filtered answer
    // to a retry, or a closed one under `--open`, leaves the windows and the
    // try limit, unless silence means open here (`noresp_open_scan`,
    // `:859-884`), as it does exactly where no answer is not `filtered` for
    // the kinds here. (An SCTP COOKIE-ECHO kind would break that: its
    // default is open|filtered, but 7.94 does not count it, `:880-882`.)
    let noresp_open = kind.default_final().0 != PortState::Filtered;
    let sched = &mut ctxs[idx].sched;
    match (
        sched.adjusts_timing(reply.tryno, reply.state, noresp_open),
        late,
    ) {
        (true, false) => {
            sched.on_reply(probe, rtt, send_us, now);
            group.on_reply(reply.tryno, rtt, send_us, now);
        }
        (true, true) => {
            sched.on_late_reply(probe, rtt, send_us, now);
            group.on_late_reply(reply.tryno, rtt, send_us, now);
        }
        (false, false) => {
            sched.on_reply_untimed(probe, rtt, now);
            group.on_reply_untimed(rtt, now);
        }
        (false, true) => {
            sched.on_late_reply_untimed(probe, rtt, now);
            group.on_late_reply_untimed(rtt, now);
        }
    }
    // `adjust_ping` (`scan_engine.cc:2105-2151`, `:2174-2184`).
    if sched.adjusts_ping(reply.state, noresp_open) {
        sched.offer_ping(reply.port, kind.ping_score(reply.port, reply.state));
    }
    let state = match ctxs[idx].finals.get(&reply.port) {
        // The reason is the last answer's either way (`scan_engine_raw.cc:2149-2155`).
        Some(&(old, reason))
            if reason != Reason::NoResponse && !replaces(old, reply.state, noresp_open) =>
        {
            old
        }
        _ => reply.state,
    };
    ctxs[idx].finals.insert(reply.port, (state, reply.reason));
    true
}

/// Whether a second answer, to another try of a port, changes its state from
/// `old` to `new` (`ultrascan_port_pspec_update`, `scan_engine.cc:1859-1899`).
fn replaces(old: PortState, new: PortState, noresp_open_scan: bool) -> bool {
    match old {
        PortState::Open => noresp_open_scan,
        PortState::Closed => !noresp_open_scan && new != PortState::Filtered,
        PortState::Filtered => !(noresp_open_scan && new == PortState::Open),
        PortState::Unfiltered => matches!(new, PortState::Open | PortState::Closed),
        _ => true,
    }
}

/// The shortest a raw scan's wait reads its capture, as 7.94's
/// (`get_pcap_result`, `scan_engine_raw.cc:1633-1636`): a wait that only
/// looks for replies, when a probe may go at once, waits this long.
const MIN_CAPTURE_WAIT: Duration = Duration::from_millis(2);

/// Whether 7.94 does not trust its capture's reply times
/// (`pcap_recv_timeval_valid`, `tcpip.cc:1461-1467`): on Windows. Then a
/// raw scan stops sending a while after its last wait too, as a connect scan
/// does ([`GroupScheduler::waited_too_long_ago`]).
const CAPTURE_TIMES_UNTRUSTED: bool = cfg!(windows);

/// The group's gate before a raw send at `now_us`, with `incomplete` hosts
/// not yet done (`GroupScanStats::sendOK`, `scan_engine.cc:322-404`):
/// `None` a while after the last wait where capture times are untrusted,
/// when `--max-rate` says too early, or, `--min-rate` not behind, with 50
/// sent since the last wait or the group window full; else whether
/// `--min-rate` forces the send past the host's own gates (`:552-560`).
fn raw_gate(
    group: &GroupScheduler,
    rate: &RateLimiter,
    incomplete: usize,
    now_us: i64,
) -> Option<bool> {
    if CAPTURE_TIMES_UNTRUSTED && group.waited_too_long_ago(now_us) {
        return None;
    }
    match rate.verdict(now_us) {
        RateVerdict::TooEarly(_) => None,
        RateVerdict::MustSend => Some(true),
        RateVerdict::Ok => {
            (!group.sent_enough_for_one_wait() && group.may_admit(incomplete)).then_some(false)
        }
    }
}

/// What puts a raw scan's packets on the wire.
struct Wire<'a, A, K, S> {
    kind: &'a K,
    sender: S,
    src: A,
    base_port: u16,
    /// The last probe's IP ID; the next takes the one after.
    ipid: u16,
    overrides: PacketOverrides,
}

impl<A: ScanFamily, K: RawScanKind, S: RawSender> Wire<'_, A, K, S> {
    /// Send the probe, or timing ping, of `port` on `target` with try number
    /// `tryno`: whether it could be built and had anything to send. `rate`
    /// is told of each packet, as 7.94 calls `probeSent` for each of a UDP
    /// probe's payloads (`sendIPScanProbe`, `scan_engine_raw.cc:1255-1294`).
    fn send(
        &mut self,
        target: A,
        port: u16,
        tryno: u32,
        rate: &mut RateLimiter,
        start: Instant,
    ) -> bool {
        self.ipid = self.ipid.wrapping_add(1);
        // The one site where --ttl / --badsum / -S take effect. A default
        // `overrides` leaves these bytes exactly as before the options
        // existed, which is what makes the wiring safe to review.
        let spec = A::probe_spec(self.src, target, self.ipid, self.overrides);
        let built = self
            .kind
            .build_probes(&spec, self.base_port, port, tryno)
            .unwrap_or_default();
        for pkt in &built {
            rate.record_send(now_us(start));
            let _ = self.sender.send(pkt);
        }
        !built.is_empty()
    }
}

/// Send the timing pings due (`doAnyPings`, `scan_engine.cc:2333-2365`):
/// each unfinished host's, then the group's global ping to its ping host,
/// each past the group's gate first, and only while a host is unfinished, as
/// 7.94 pings only in its loop over them (`ultra_scan`, `:2783-2789`). Each
/// is sent before the next is offered, so the gate counts it.
#[allow(clippy::too_many_arguments)]
fn send_pings<A: ScanFamily, K: RawScanKind, S: RawSender>(
    wire: &mut Wire<'_, A, K, S>,
    ctxs: &mut [HostCtx<A>],
    group: &mut GroupScheduler,
    rate: &mut RateLimiter,
    outstanding: &mut HashMap<(usize, u16, u32), (i64, Sent)>,
    ping_seq: &mut u32,
    max_tryno: u32,
    start: Instant,
) {
    let incomplete = ctxs.iter().filter(|c| !c.finished()).count();
    if incomplete == 0 {
        return;
    }
    let now_ping = now_us(start);
    let clock_now = crate::hostclock::now();
    for (idx, ctx) in ctxs.iter_mut().enumerate() {
        let Some(forced) = raw_gate(group, rate, incomplete, now_us(start)) else {
            return;
        };
        if ctx.finished() || ctx.clock.timed_out(clock_now) {
            continue;
        }
        let Some(port) = ctx.sched.ping_port() else {
            continue;
        };
        let Some(code) = free_ping_code(outstanding, max_tryno, ping_seq, idx, port, &ctx.late)
        else {
            continue;
        };
        if ctx.sched.take_ping(now_ping, group, forced).is_none() {
            continue;
        }
        ctx.late.probes.remove(&(port, code));
        group.on_send();
        let now = now_us(start);
        if wire.send(ctx.target, port, code, rate, start) {
            outstanding.insert((idx, port, code), (now, Sent::Ping));
        } else {
            // A ping that cannot be built goes unanswered.
            ctx.sched.on_ping_timeout(now, now);
            group.on_ping_timeout(now, now);
        }
    }
    if raw_gate(group, rate, incomplete, now_us(start)).is_none() {
        return;
    }
    let Some(idx) = group.pinghost() else {
        return;
    };
    let Some(port) = ctxs[idx].sched.ping_port() else {
        return;
    };
    let Some(code) = free_ping_code(outstanding, max_tryno, ping_seq, idx, port, &ctxs[idx].late)
    else {
        return;
    };
    if group.take_global_ping(now_ping).is_none() {
        return;
    }
    ctxs[idx].late.probes.remove(&(port, code));
    let now = now_us(start);
    if wire.send(ctxs[idx].target, port, code, rate, start) {
        outstanding.insert((idx, port, code), (now, Sent::GlobalPing));
    } else {
        group.on_global_ping_timeout(now, now);
    }
}

/// Expire the probes in `outstanding` out of time at `now_us` (`processData`,
/// `scan_engine.cc:2596-2686`): a probe's host takes the timeout, and the
/// group with it; an unanswered ping is a drop (`:1622-1631`). A host out of
/// time at `clock_now` is left to the retiring after, which drops its probes
/// uncounted, as 7.94 retires such hosts before it expires anything
/// (`:2592`, `:1151`).
fn expire_due<A>(
    ctxs: &mut [HostCtx<A>],
    group: &mut GroupScheduler,
    outstanding: &mut HashMap<(usize, u16, u32), (i64, Sent)>,
    now_us: i64,
    clock_now: Timeval,
) {
    let retiring =
        |c: &HostCtx<A>| !c.timed_out && !c.sched.is_done() && c.clock.timed_out(clock_now);
    for ctx in ctxs.iter_mut().filter(|c| !c.finished()) {
        ctx.sched.review_bench();
        let timeout_us = ctx.sched.probe_timeout_us(group);
        ctx.late.expire(&mut ctx.sched, now_us, timeout_us);
    }
    let mut expired: Vec<(i64, (usize, u16, u32))> = outstanding
        .iter()
        .filter(|(&(i, _, _), &(sent, _))| {
            !ctxs.get(i).is_some_and(retiring) && expiry(ctxs, group, i, sent) <= now_us
        })
        .map(|(k, &(sent, _))| (sent, *k))
        .collect();
    // The oldest first, as 7.94 keeps them.
    expired.sort_unstable();
    for (_, key) in expired {
        let Some((send_us, what)) = outstanding.remove(&key) else {
            continue;
        };
        let (idx, port, tryno) = key;
        match what {
            Sent::Probe => {
                ctxs[idx].sched.on_timeout_awaited(Probe { port, tryno });
                ctxs[idx].late.keep(port, tryno, send_us, false);
                group.on_timeout();
            }
            Sent::Ping => {
                ctxs[idx].sched.on_ping_timeout(send_us, now_us);
                ctxs[idx].late.keep(port, tryno, send_us, true);
                group.on_ping_timeout(send_us, now_us);
            }
            Sent::GlobalPing => group.on_global_ping_timeout(send_us, now_us),
        }
    }
}

/// Whether a probe may go at `now_us`, a wait just begun: 7.94 begins
/// its wait for replies by clearing the group's count of sends since the
/// last (`waitForResponses`, `scan_engine.cc:2546-2548`), then waits only
/// until `UltraScanInfo::sendOK` lets a probe go (`:2552`, `:1026-1079`).
/// So a pass the 50-send cap stopped looks for replies already in and goes
/// on, where one a window stopped waits for a reply or a timeout.
/// One after which `--min-rate` is behind goes on too (`:1065-1068`).
fn may_send_at_once<A>(
    ctxs: &[HostCtx<A>],
    group: &GroupScheduler,
    rate: &RateLimiter,
    now_us: i64,
) -> bool {
    // A host done but not yet retired is still among 7.94's incomplete
    // ones (`scan_engine.cc:391`).
    let incomplete = ctxs.iter().filter(|c| !c.noted).count();
    let Some(forced) = raw_gate(group, rate, incomplete, now_us) else {
        return false;
    };
    let clock_now = crate::hostclock::now();
    ctxs.iter().any(|c| {
        !c.finished()
            && !c.clock.timed_out(clock_now)
            && (c.sched.ready_to_send(now_us, forced, group)
                || c.sched.ready_to_give_up(now_us, forced, group))
    })
}

/// A host as the scan leaves it at `end`. As at output in 7.94 (`nmap.cc:2296`):
/// a host is out of time on its total, whether it was retired in the loop or its
/// last result came in past the deadline. Its partial results are discarded (D3).
fn finish_host<A: Into<IpAddr>>(mut ctx: HostCtx<A>, proto: Protocol, end: Timeval) -> Host {
    ctx.clock.stop(end);
    let timed_out = ctx.timed_out || ctx.clock.timed_out(end);
    // Liveness from what answered, before the results are dropped: a host that
    // replied and then ran out of time is up and skipped, as in 7.94, not down.
    // One cut off before anything answered is down: with no discovery ping, its
    // ports are all there is to judge it by
    // (`host-timeout-before-any-answer-is-down`).
    let up = ctx
        .finals
        .values()
        .any(|(s, _)| !matches!(s, PortState::OpenFiltered | PortState::Filtered));
    // Kept for a timed-out host: why it is up (`Host::discarded_reason`).
    let discarded_reason = ctx
        .finals
        .values()
        .find(|(s, _)| !matches!(s, PortState::OpenFiltered | PortState::Filtered))
        .map(|f| f.1)
        .filter(|_| timed_out);
    if timed_out {
        ctx.finals.clear();
    }
    let mut host = Host::new(
        ctx.target.into(),
        if up { HostState::Up } else { HostState::Down },
    );
    host.discarded_reason = discarded_reason;
    for (port, (state, reason)) in ctx.finals {
        host.ports.push(Port::new(port, proto, state, reason));
    }
    host.ports.sort_by_key(|p| (p.protocol, p.number));
    host.clock = ctx.clock;
    host.rtt = ctx.sched.rtt();
    host.timed_out = timed_out;
    host
}

impl<A> HostCtx<A> {
    /// Done with this host: every port resolved, or its time ran out.
    fn finished(&self) -> bool {
        self.sched.is_done() || self.timed_out
    }
}

fn now_us(start: Instant) -> i64 {
    i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX)
}

fn micros_to_duration(us: i64) -> Duration {
    Duration::from_micros(u64::try_from(us).unwrap_or(0))
}

// ---- SYN scan kind ----------------------------------------------------------------

/// `-sS` SYN scan behavior for the group engine.
pub struct SynKind {
    /// Per-scan random sequence mask.
    pub seqmask: u32,
}

impl RawScanKind for SynKind {
    fn protocol(&self) -> Protocol {
        Protocol::Tcp
    }

    fn build_probes<S: ProbeSpec>(
        &self,
        spec: &S,
        base_port: u16,
        dport: u16,
        tryno: u32,
    ) -> Result<Vec<Vec<u8>>, BuildError> {
        Ok(vec![build_syn_probe(
            spec,
            base_port,
            dport,
            tryno,
            self.seqmask,
        )?])
    }

    fn match_reply<A: IpFamily>(
        &self,
        frame: &[u8],
        eth_included: bool,
        params: &MatchParams<A>,
    ) -> Option<GroupReply<A>> {
        let ctx = MatchCtx {
            our_ip: params.our_ip,
            base_port: params.base_port,
            seqmask: self.seqmask,
            max_tryno: params.max_tryno,
        };
        let r = match_syn_response(frame, eth_included, &ctx)?;
        Some(GroupReply {
            src_ip: r.src_ip,
            port: r.port,
            tryno: r.tryno,
            state: r.state.into(),
            // The matcher reports how it matched — `syn-ack`, `reset`, or the specific
            // ICMP unreachable code — rather than the driver guessing from the state.
            reason: r.reason,
        })
    }

    fn default_final(&self) -> (PortState, Reason) {
        (
            default_port_state(ScanType::Syn, false).into(),
            Reason::NoResponse,
        )
    }

    fn ping_score(&self, dport: u16, state: PortState) -> u32 {
        tcp_ping_score(nmap_core::headers::tcp::TH_SYN, dport, state)
    }
}

// ---- UDP scan kind ----------------------------------------------------------------

/// `-sU` UDP scan behavior for the group engine.
///
/// Three things differ from the TCP kinds: the capture filter must also admit **ICMP**
/// (an error is addressed to our source *address*, carrying no port of ours in its own
/// header), a port that never answers is `open|filtered` rather than `filtered`, and one
/// logical probe sends **one datagram per registered payload** for the port.
pub struct UdpKind {
    /// Protocol-specific probe payloads by port, derived from `nmap-service-probes`.
    /// [`UdpPayloads::empty`] reproduces the bare-datagram behavior.
    pub payloads: UdpPayloads,
}

impl UdpKind {
    /// A UDP scan sending protocol-specific payloads from `payloads`.
    #[must_use]
    pub fn new(payloads: UdpPayloads) -> Self {
        Self { payloads }
    }

    /// A UDP scan sending bare, zero-length datagrams.
    #[must_use]
    pub fn bare() -> Self {
        Self {
            payloads: UdpPayloads::empty(),
        }
    }
}

impl RawScanKind for UdpKind {
    fn protocol(&self) -> Protocol {
        Protocol::Udp
    }

    fn build_probes<S: ProbeSpec>(
        &self,
        spec: &S,
        base_port: u16,
        dport: u16,
        tryno: u32,
    ) -> Result<Vec<Vec<u8>>, BuildError> {
        // One datagram per payload, all from the same encoded source port — nmap's
        // `for (i < MAX(udp_payload_count(dport), 1))` loop. A port with no registered
        // payload still gets one empty datagram.
        //
        // A payload that cannot be built (only reachable if it would overflow the maximum
        // packet size) is skipped rather than suppressing its siblings; the probe fails
        // only if nothing at all could be built, which the caller retires as a timeout.
        let mut pkts = Vec::new();
        let mut last_err = None;
        for payload in self.payloads.probe_payloads(dport) {
            match build_udp_probe_with(spec, base_port, dport, tryno, payload) {
                Ok(pkt) => pkts.push(pkt),
                Err(e) => last_err = Some(e),
            }
        }
        match last_err {
            Some(e) if pkts.is_empty() => Err(e),
            _ => Ok(pkts),
        }
    }

    fn match_reply<A: IpFamily>(
        &self,
        frame: &[u8],
        eth_included: bool,
        params: &MatchParams<A>,
    ) -> Option<GroupReply<A>> {
        let ctx = UdpMatchCtx {
            our_ip: params.our_ip,
            base_port: params.base_port,
            max_tryno: params.max_tryno,
        };
        let r = match_udp_response(frame, eth_included, &ctx)?;
        // `src_ip` is the *quoted* destination for an ICMP error, so an error relayed by
        // a router is still attributed to the host we probed.
        Some(GroupReply {
            src_ip: r.src_ip,
            port: r.port,
            tryno: r.tryno,
            state: r.state.into(),
            reason: r.reason,
        })
    }

    fn default_final(&self) -> (PortState, Reason) {
        (
            default_port_state(ScanType::Udp, false).into(),
            Reason::NoResponse,
        )
    }

    /// 20, less one for each payload the port has past the first, as an
    /// answer to several cannot be put down to one (`scan_engine.cc:1792-1798`).
    /// The C's unsigned arithmetic wraps past twenty payloads, and so does
    /// this.
    fn ping_score(&self, dport: u16, _state: PortState) -> u32 {
        let n = u32::try_from(self.payloads.count(dport)).unwrap_or(u32::MAX);
        match 20u32.wrapping_sub(n) {
            19 => 20,
            score => score,
        }
    }
}

// ---- Stateless TCP flag scan kinds --------------------------------------------------

/// `-sA` / `-sW` / `-sM` / `-sF` / `-sN` / `-sX` behavior for the group engine — one
/// impl for all six, parametrized by the scan type (which fixes both the probe's flag
/// combination and how a RST-or-silence is read).
pub struct FlagKind {
    /// Which flag scan this is.
    pub scan: ScanType,
    /// Per-scan random sequence mask.
    pub seqmask: u32,
}

impl RawScanKind for FlagKind {
    fn protocol(&self) -> Protocol {
        Protocol::Tcp
    }

    fn build_probes<S: ProbeSpec>(
        &self,
        spec: &S,
        base_port: u16,
        dport: u16,
        tryno: u32,
    ) -> Result<Vec<Vec<u8>>, BuildError> {
        // A non-flag scan type would be a caller bug; an all-clear (Null-scan) probe is
        // the safe reading, never a panic on the scan path.
        let flags = flags_for(self.scan).unwrap_or(0);
        Ok(vec![build_flag_probe(
            spec,
            base_port,
            dport,
            tryno,
            self.seqmask,
            flags,
        )?])
    }

    fn match_reply<A: IpFamily>(
        &self,
        frame: &[u8],
        eth_included: bool,
        params: &MatchParams<A>,
    ) -> Option<GroupReply<A>> {
        let ctx = FlagMatchCtx {
            scan: self.scan,
            our_ip: params.our_ip,
            base_port: params.base_port,
            seqmask: self.seqmask,
            max_tryno: params.max_tryno,
        };
        let r = match_flag_response(frame, eth_included, &ctx)?;
        Some(GroupReply {
            src_ip: r.src_ip,
            port: r.port,
            tryno: r.tryno,
            state: r.state.into(),
            reason: r.reason,
        })
    }

    fn default_final(&self) -> (PortState, Reason) {
        (
            default_port_state(self.scan, false).into(),
            Reason::NoResponse,
        )
    }

    fn ping_score(&self, dport: u16, state: PortState) -> u32 {
        tcp_ping_score(flags_for(self.scan).unwrap_or(0), dport, state)
    }
}

/// Route + capture setup for a group scan: group the targets that share an egress route,
/// run each route-group through [`group_scan`] over one sender + capture, and return one
/// [`Host`] per input target, in order (feature `pcap`).
///
/// IPv4 goes out an `IP_HDRINCL` raw socket. IPv6 goes out at layer 2, framed for its
/// link (`scan_route_group6`): over a loopback with no neighbor to find, over Ethernet
/// to each target's next hop as neighbor discovery finds it, over a link with no
/// link-layer addresses as it is. A target that has no route is reported down, as for
/// IPv4.
///
/// # Errors
/// Propagates a raw-socket / capture-open error (notably `PermissionDenied`) and any
/// interface-enumeration error. `Unsupported` for an IPv6 route over a datalink nmap
/// does not send on, or over an Ethernet interface with no MAC.
#[cfg(feature = "pcap")]
pub async fn group_scan_targets<K: RawScanKind>(
    kind: &K,
    targets: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_parallelism: usize,
    overrides: PacketOverrides,
) -> std::io::Result<nmap_core::model::ScanResults> {
    use crate::route::{choose_route, choose_route6};
    let timing = (template, params, max_parallelism);
    // The interfaces are listed once, not again for each target
    // (`scan-many-hosts-slow`), as 7.94's `getinterfaces` keeps its list
    // (`libnetutil/netutil.cc`).
    let ifaces = crate::netif::interfaces()?;
    group_scan_targets_routed(
        kind,
        targets,
        ports,
        timing,
        overrides,
        |t| Ok(choose_route(&ifaces, t)),
        |t| Ok(choose_route6(&ifaces, t)),
    )
    .await
}

/// [`group_scan_targets`] with the routes given: `route4` and `route6` stand in for the
/// host's route table. For a privileged test of a link whose routes the kernel cannot
/// hold (an IPv6 neighbor on a TAP interface in a kernel without IPv6).
///
/// # Errors
/// As [`group_scan_targets`].
#[cfg(feature = "pcap")]
pub async fn group_scan_targets_routed<K: RawScanKind>(
    kind: &K,
    targets: &[IpAddr],
    ports: &[u16],
    (template, params, max_parallelism): (TimingTemplate, TimingParams, usize),
    overrides: PacketOverrides,
    route4: impl FnMut(Ipv4Addr) -> std::io::Result<Option<crate::route::Route>>,
    route6: impl FnMut(Ipv6Addr) -> std::io::Result<Option<crate::route::Route6>>,
) -> std::io::Result<nmap_core::model::ScanResults> {
    use crate::rawio::RawIpv4Sender;
    use nmap_core::model::ScanResults;

    // Probe raw-socket capability once; PermissionDenied here is the fallback signal.
    // The same privilege opens the IPv6 path's capture handle for sending.
    drop(RawIpv4Sender::new()?);

    // The try numbers a reply may carry: the scan's own, and its timing pings'.
    let span = u16::try_from(params.max_retransmissions.saturating_add(PING_CODES)).unwrap_or(16);

    // Unroutable targets become `Down` placeholders, keeping the output aligned with
    // the input.
    let buckets = bucket_targets(targets, route4, route6)?;
    let mut result_slot: Vec<Option<Host>> = vec![None; targets.len()];
    let run = RouteGroupRun {
        ports,
        template,
        params,
        max_parallelism,
        span,
        overrides,
    };
    for ((iface, src, _), group) in buckets.v4 {
        let sender = RawIpv4Sender::new()?;
        run.scan(kind, &iface, src, &group.members, sender, &mut result_slot)
            .await?;
        if group.loopback {
            mark_localhost(
                group.members.iter().map(|(slot, _)| *slot),
                &mut result_slot,
            );
        }
    }
    for ((iface, src, _), group) in buckets.v6 {
        scan_route_group6(&run, kind, &iface, src, &group, &mut result_slot).await?;
        if group.loopback {
            mark_localhost(group.members.iter().map(|m| m.slot), &mut result_slot);
        }
    }

    let mut results = ScanResults::new();
    for (slot, ip) in result_slot.into_iter().zip(targets.iter()) {
        results
            .hosts
            .push(slot.unwrap_or_else(|| Host::new(*ip, HostState::Down)));
    }
    Ok(results)
}

/// The address a route-group's scan sends from, solicits from and takes replies to,
/// and whether its capture is promiscuous. Under `-S` that is the spoofed address of
/// the group's family, for everything, as in C (`route_dst`'s `spoofss`,
/// `netutil.cc:2255`), and the capture is promiscuous (`scan_engine_raw.cc:869`):
/// replies go to whoever owns that address. Otherwise it is the route's own source.
#[cfg(any(feature = "pcap", test))]
fn scan_source<A: ScanFamily>(routed: A, overrides: PacketOverrides) -> (A, bool) {
    match A::spoofed(overrides) {
        Some(spoofed) => (spoofed, true),
        None => (routed, false),
    }
}

/// A target on a loopback route is up before any probe, `localhost-response`, as C
/// marks every `devt_loopback` target (`targets.cc:588`); the scan's ports cannot make
/// it down. Under `-Pn` C reports `user-set` instead, which `Host::settle_liveness`
/// applies.
#[cfg(feature = "pcap")]
fn mark_localhost(slots: impl Iterator<Item = usize>, result_slot: &mut [Option<Host>]) {
    for slot in slots {
        if let Some(Some(host)) = result_slot.get_mut(slot) {
            host.state = HostState::Up;
            host.reason = Some(Reason::Localhost);
        }
    }
}

/// A scan's targets by route: the route-groups of each family, keyed by (interface,
/// source, repeat), each member with its slot in the input. A target with no route is
/// in neither, and is reported down.
///
/// The third key is how many times the target's address came before it. The engine
/// finds a reply's host by its address, so two copies of one address in a group would
/// share every reply. C sends a repeated address to a later host group for the same
/// reason (`target_needs_new_hostgroup`, `targets.cc:306`), and so does this.
#[cfg(any(feature = "pcap", test))]
#[derive(Debug, Default)]
struct Buckets {
    v4: HashMap<(String, Ipv4Addr, usize), Group4>,
    v6: HashMap<(String, Ipv6Addr, usize), Group6>,
}

/// An IPv4 route-group: the targets that leave by one interface from one source.
#[cfg(any(feature = "pcap", test))]
#[derive(Debug, Default)]
struct Group4 {
    /// The route is a loopback: the targets are this host's own addresses.
    loopback: bool,
    members: Vec<(usize, Ipv4Addr)>,
}

/// An IPv6 route-group: the targets that leave by one interface from one source.
#[cfg(any(feature = "pcap", test))]
#[derive(Debug, Default)]
struct Group6 {
    /// The interface's MAC, which Ethernet (and Linux's loopback) framing needs.
    src_mac: Option<[u8; 6]>,
    /// The route is a loopback: the targets are this host's own addresses.
    loopback: bool,
    members: Vec<Member6>,
}

/// One IPv6 target of a route-group.
#[cfg(any(feature = "pcap", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Member6 {
    /// Its place in the scan's input.
    slot: usize,
    target: Ipv6Addr,
    /// The address whose MAC its frames go to: the target itself when on-link, the
    /// gateway otherwise.
    next_hop: Ipv6Addr,
    /// The next hop's MAC when the OS already knows it (a gateway's entry).
    next_hop_mac: Option<[u8; 6]>,
    /// On-link: neighbor discovery of the target itself decides whether it is up.
    directly_connected: bool,
}

/// Group `targets` by the routes `route4` and `route6` give them.
///
/// # Errors
/// A route lookup's error.
#[cfg(any(feature = "pcap", test))]
fn bucket_targets(
    targets: &[IpAddr],
    mut route4: impl FnMut(Ipv4Addr) -> std::io::Result<Option<crate::route::Route>>,
    mut route6: impl FnMut(Ipv6Addr) -> std::io::Result<Option<crate::route::Route6>>,
) -> std::io::Result<Buckets> {
    let mut b = Buckets::default();
    let mut seen: HashMap<IpAddr, usize> = HashMap::new();
    for (i, &ip) in targets.iter().enumerate() {
        let repeat = seen.entry(ip).or_insert(0);
        let n = *repeat;
        *repeat = repeat.saturating_add(1);
        match ip {
            IpAddr::V4(v4) => {
                if let Some(route) = route4(v4)? {
                    let group =
                        b.v4.entry((route.iface, route.src, n))
                            .or_insert_with(|| Group4 {
                                loopback: route.loopback,
                                members: Vec::new(),
                            });
                    group.members.push((i, v4));
                }
            }
            IpAddr::V6(v6) => {
                if let Some(route) = route6(v6)? {
                    let group =
                        b.v6.entry((route.iface, route.src, n))
                            .or_insert_with(|| Group6 {
                                src_mac: route.src_mac,
                                loopback: route.loopback,
                                members: Vec::new(),
                            });
                    group.members.push(Member6 {
                        slot: i,
                        target: v6,
                        next_hop: route.next_hop,
                        next_hop_mac: route.next_hop_mac,
                        directly_connected: route.directly_connected,
                    });
                }
            }
        }
    }
    Ok(b)
}

/// What neighbor discovery decided for an Ethernet route-group.
#[cfg(any(feature = "pcap", test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct NeighborPlan {
    /// Each scanned target's next-hop MAC, for [`crate::rawio::NeighborSender`].
    macs: HashMap<[u8; 16], [u8; 6]>,
    /// The targets to scan.
    scan: Vec<(usize, Ipv6Addr)>,
    /// On-link targets that advertised themselves: up, `nd-response`.
    advertised: Vec<usize>,
    /// On-link targets that never answered: down, `no-response`, and not scanned.
    silent: Vec<usize>,
    /// Off-link targets whose gateway never answered. They are scanned all the same,
    /// and their probes, which cannot be framed, go nowhere.
    behind_a_silent_gateway: Vec<Ipv6Addr>,
}

/// Decide each member's fate from the MACs neighbor discovery `found` (by next hop).
///
/// This is what 7.94 does on Unix, where its scan probes leave through a raw socket and
/// the kernel resolves the next hop. An on-link target is first put to the implicit ND
/// ping (`targets.cc`'s `arpping`, `PING_SCAN_ND`), even under `-Pn`: an
/// advertisement makes it up, `nd-response`, and silence makes it down, so it is not
/// scanned. `--disable-arp-ping` and `--send-ip` skip that ping, as does a link that
/// is not `DLT_EN10MB` (`targets.cc:559-565`); the port has neither option. An off-link target gets no such ping.
/// When its gateway cannot be resolved, the kernel drops every probe and the target's
/// ports take their no-response defaults, which is what happens here too.
#[cfg(any(feature = "pcap", test))]
fn plan_neighbors(members: &[Member6], found: &HashMap<[u8; 16], [u8; 6]>) -> NeighborPlan {
    let mut plan = NeighborPlan::default();
    for m in members {
        let mac = m
            .next_hop_mac
            .or_else(|| found.get(&m.next_hop.octets()).copied());
        match (mac, m.directly_connected) {
            (Some(mac), on_link) => {
                plan.macs.insert(m.target.octets(), mac);
                plan.scan.push((m.slot, m.target));
                if on_link {
                    plan.advertised.push(m.slot);
                }
            }
            (None, true) => plan.silent.push(m.slot),
            (None, false) => {
                plan.scan.push((m.slot, m.target));
                plan.behind_a_silent_gateway.push(m.target);
            }
        }
    }
    plan
}

/// What every route-group of one scan shares.
#[cfg(feature = "pcap")]
struct RouteGroupRun<'a> {
    ports: &'a [u16],
    template: TimingTemplate,
    params: TimingParams,
    max_parallelism: usize,
    span: u16,
    overrides: PacketOverrides,
}

#[cfg(feature = "pcap")]
impl RouteGroupRun<'_> {
    /// Scan the `members` routed out `iface` from `src` through `sender`, with a capture
    /// of their replies on `iface`, and put each host in its slot.
    async fn scan<A: ScanFamily, K: RawScanKind, S: RawSender>(
        &self,
        kind: &K,
        iface: &str,
        src: A,
        members: &[(usize, A)],
        sender: S,
        result_slot: &mut [Option<Host>],
    ) -> std::io::Result<()> {
        use crate::capture::pcap_source::PcapSource;
        use crate::route::random_scan_keys;

        let (src, promiscuous) = scan_source(src, self.overrides);
        let (_seqmask, base_port) = random_scan_keys();
        let group_targets: Vec<A> = members.iter().map(|(_, ip)| *ip).collect();
        let filter = A::reply_filter(src, kind.protocol(), base_port, self.span);
        let source = PcapSource::open_with(iface, SCAN_SNAPLEN, 100, Some(&filter), promiscuous)?;
        // Ethernet framing or not is the capture's datalink to say (FreeBSD's
        // lo0 is DLT_NULL).
        let eth = source.eth_included();
        let hosts = group_scan(
            src,
            &group_targets,
            self.ports,
            sender,
            source,
            kind,
            self.template,
            self.params,
            self.max_parallelism,
            base_port,
            eth,
            self.overrides,
        )
        .await?;
        for ((slot, _), host) in members.iter().zip(hosts) {
            if let Some(s) = result_slot.get_mut(*slot) {
                *s = Some(host);
            }
        }
        Ok(())
    }
}

/// Scan one IPv6 route-group, framed for its link. An IPv6 probe goes out at layer 2
/// through a capture handle on the interface ([`crate::rawio`]):
///
/// - over a loopback, framed as the loopback takes it, with no neighbor to find
///   ([`crate::rawio::LinkFraming::for_loopback`]);
/// - over Ethernet, to each target's next hop, whose MAC neighbor discovery finds for
///   the whole group at once ([`crate::ndp::resolve_many`]); [`plan_neighbors`] then
///   decides which targets are up, down or unreachable, as 7.94 does;
/// - over a link with no link-layer addresses (a raw-IP tunnel, a BSD `DLT_NULL`
///   tunnel), as it is.
///
/// # Errors
/// The capture handles' open errors; `Unsupported` for a datalink nmap does not send
/// on, or an Ethernet interface with no MAC to send from.
#[cfg(feature = "pcap")]
async fn scan_route_group6<K: RawScanKind>(
    run: &RouteGroupRun<'_>,
    kind: &K,
    iface: &str,
    src: Ipv6Addr,
    group: &Group6,
    result_slot: &mut [Option<Host>],
) -> std::io::Result<()> {
    use crate::capture::pcap_source::PcapSource;
    use crate::rawio::pcap_sender::PcapSender;
    use crate::rawio::{FramingSender, LinkFraming, NeighborSender};
    use std::io::{Error, ErrorKind};

    let all: Vec<(usize, Ipv6Addr)> = group.members.iter().map(|m| (m.slot, m.target)).collect();
    // The solicitation's source too is -S's, as doND's is the target's source address.
    let (nd_src, spoofed) = scan_source(src, run.overrides);
    let mut link = PcapSender::open(iface)?;
    let dlt = link.datalink();
    let unsupported = || {
        Error::new(
            ErrorKind::Unsupported,
            format!("{iface}: unsupported datalink {dlt} for sending"),
        )
    };
    if group.loopback {
        let framing = LinkFraming::for_loopback(dlt, group.src_mac).ok_or_else(unsupported)?;
        let sender = FramingSender::new(link, framing);
        return run.scan(kind, iface, src, &all, sender, result_slot).await;
    }
    if dlt != 1 {
        let framing = LinkFraming::for_datalink(dlt, || Err(Error::other("not Ethernet")))?
            .ok_or_else(unsupported)?;
        let sender = FramingSender::new(link, framing);
        return run.scan(kind, iface, src, &all, sender, result_slot).await;
    }

    let src_mac = group.src_mac.ok_or_else(|| {
        Error::new(
            ErrorKind::Unsupported,
            format!("{iface} has no MAC; cannot frame an IPv6 probe at layer 2"),
        )
    })?;
    // The next hops not yet known: on-link targets, put to the ND ping, and the
    // gateways of the rest, which only an advertised address resolves.
    let unknown = |on_link: bool| -> Vec<[u8; 16]> {
        group
            .members
            .iter()
            .filter(|m| m.next_hop_mac.is_none() && m.directly_connected == on_link)
            .map(|m| m.next_hop.octets())
            .collect()
    };
    let (targets, gateways) = (unknown(true), unknown(false));
    let found = if targets.is_empty() && gateways.is_empty() {
        HashMap::new()
    } else {
        // The ND ping's filter, not doND's: an advertisement to a multicast group
        // answers it too (`ndp::resolve_many`).
        let filter = crate::ndp::nd_ping_filter();
        // Promiscuous under -S, as C's sniffer is for its ND ping too.
        let nd_source = PcapSource::open_with(iface, 65535, 25, Some(&filter), spoofed)?;
        crate::ndp::resolve_many(
            &mut link,
            nd_source,
            src_mac,
            nd_src.octets(),
            &targets,
            &gateways,
        )
        .await?
    };
    let plan = plan_neighbors(&group.members, &found);
    for target in &plan.behind_a_silent_gateway {
        nmap_core::debug!(
            1,
            "no neighbor advertisement from the gateway to {target}; its probes cannot be sent"
        );
    }
    if !plan.scan.is_empty() {
        let sender = NeighborSender::new(link, src_mac, plan.macs.clone());
        run.scan(kind, iface, src, &plan.scan, sender, result_slot)
            .await?;
    }
    for &slot in &plan.advertised {
        if let Some(Some(host)) = result_slot.get_mut(slot) {
            host.state = HostState::Up;
            host.reason = Some(Reason::NdResponse);
        }
    }
    for &slot in &plan.silent {
        if let (Some(s), Some(m)) = (
            result_slot.get_mut(slot),
            group.members.iter().find(|m| m.slot == slot),
        ) {
            let mut host = Host::new(IpAddr::V6(m.target), HostState::Down);
            host.reason = Some(Reason::NoResponse);
            *s = Some(host);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nmap_core::build::{build_tcp_raw, build_tcp_raw_ipv6, build_udp_raw, build_udp_raw_ipv6};
    use nmap_core::synscan::{seq32_encode, sport_encode};
    use std::sync::{Arc, Mutex};

    const TH_SYN: u8 = 0x02;
    const TH_ACK: u8 = 0x10;
    const TH_RST: u8 = 0x04;

    /// Our address in every unit test; replies are addressed back to it.
    const US: [u8; 4] = [127, 0, 0, 1];

    struct MockSource {
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl PacketSource for MockSource {
        fn next_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            // The lock is let go before the sleep: held through it, a
            // sender pushing a reply waits on it, and every answer is late.
            let frame = self.frames.lock().unwrap().pop();
            if let Some(f) = frame {
                Ok(Some(f))
            } else {
                std::thread::sleep(Duration::from_micros(200));
                Ok(None)
            }
        }
    }

    /// A [`MockSource`] that hands over its frames only once something has
    /// been sent, as a target answers only a probe: with a send delay the
    /// first probe waits, and a reply read before it would go unmatched.
    struct GatedSource {
        inner: MockSource,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl PacketSource for GatedSource {
        fn next_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            if self.sent.lock().unwrap().is_empty() {
                std::thread::sleep(Duration::from_micros(200));
                return Ok(None);
            }
            self.inner.next_frame()
        }
    }

    #[derive(Default)]
    struct MockSender {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl RawSender for MockSender {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<usize> {
            self.sent.lock().unwrap().push(packet.to_vec());
            Ok(packet.len())
        }
    }

    /// Wrap an IP packet in a 14-byte Ethernet header (IPv4 ethertype).
    fn framed(ip: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 14];
        f[12] = 0x08;
        f.extend_from_slice(ip);
        f
    }

    /// A TCP reply from `from` back to us for `tryno == 0`, with arbitrary flags/window.
    fn tcp_reply(
        seqmask: u32,
        from: [u8; 4],
        scanned: u16,
        base: u16,
        flags: u8,
        window: u16,
    ) -> Vec<u8> {
        let our_seq = seq32_encode(seqmask, 0);
        let spec = Ipv4Spec::new(from, US, 64, 0x1);
        let seg = build_tcp_raw(
            &spec,
            scanned,
            sport_encode(base, 0),
            5,
            our_seq.wrapping_add(1),
            0,
            flags,
            window,
            0,
            &[],
            &[],
        )
        .unwrap();
        framed(&seg)
    }

    /// A SYN/ACK from `from` back to us for `tryno == 0`.
    fn synack(seqmask: u32, from: [u8; 4], scanned: u16, base: u16) -> Vec<u8> {
        tcp_reply(seqmask, from, scanned, base, TH_SYN | TH_ACK, 8192)
    }

    /// A UDP datagram from `from`'s `scanned` port back to our `tryno == 0` source port.
    fn udp_reply(from: [u8; 4], scanned: u16, base: u16) -> Vec<u8> {
        let spec = Ipv4Spec::new(from, US, 64, 0x1);
        framed(&build_udp_raw(&spec, scanned, sport_encode(base, 0), b"hi").unwrap())
    }

    /// An ICMP type/code error *sent by* `sender`, quoting the UDP probe we sent to
    /// `probed`'s `scanned` port. `sender == probed` is the ordinary case; a different
    /// sender models an intermediate router.
    fn icmp_error(
        sender: [u8; 4],
        probed: [u8; 4],
        icmp_type: u8,
        icmp_code: u8,
        scanned: u16,
        base: u16,
    ) -> Vec<u8> {
        let pspec = Ipv4Spec::new(US, probed, 64, 0x2);
        let probe = build_udp_raw(&pspec, sport_encode(base, 0), scanned, &[]).unwrap();
        let mut icmp = vec![icmp_type, icmp_code, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(&probe);
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, /* proto ICMP */
            0, 0, sender[0], sender[1], sender[2], sender[3], US[0], US[1], US[2], US[3],
        ];
        let total = u16::try_from(ip.len().saturating_add(icmp.len())).unwrap();
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&icmp);
        framed(&ip)
    }

    /// Drive `group_scan` over `targets` with scripted reply frames.
    async fn run<K: RawScanKind>(
        kind: &K,
        targets: &[Ipv4Addr],
        ports: &[u16],
        base: u16,
        frames: Vec<Vec<u8>>,
    ) -> Vec<Host> {
        group_scan(
            Ipv4Addr::from(US),
            targets,
            ports,
            MockSender::default(),
            MockSource {
                frames: Arc::new(Mutex::new(frames)),
            },
            kind,
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            base,
            true,
            Default::default(),
        )
        .await
        .expect("a mock capture does not fail")
    }

    /// `run` with timing of the test's own: a scan delay and a host timeout.
    async fn run_timed<K: RawScanKind>(
        kind: &K,
        targets: &[Ipv4Addr],
        ports: &[u16],
        base: u16,
        frames: Vec<Vec<u8>>,
        scan_delay_ms: i64,
        host_timeout_ms: i64,
    ) -> Vec<Host> {
        let mut params = TimingParams::for_template(TimingTemplate::Insane);
        params.scan_delay_ms = scan_delay_ms;
        params.host_timeout_ms = host_timeout_ms;
        run_params(kind, targets, ports, base, frames, params).await
    }

    /// `run` with the test's own timing parameters, from `-T5`'s.
    async fn run_params<K: RawScanKind>(
        kind: &K,
        targets: &[Ipv4Addr],
        ports: &[u16],
        base: u16,
        frames: Vec<Vec<u8>>,
        params: TimingParams,
    ) -> Vec<Host> {
        let sender = MockSender::default();
        let source = GatedSource {
            inner: MockSource {
                frames: Arc::new(Mutex::new(frames)),
            },
            sent: Arc::clone(&sender.sent),
        };
        group_scan(
            Ipv4Addr::from(US),
            targets,
            ports,
            sender,
            source,
            kind,
            TimingTemplate::Insane,
            params,
            0,
            base,
            true,
            Default::default(),
        )
        .await
        .expect("a mock capture does not fail")
    }

    /// A silent host slowed past its `--host-timeout` is retired at its
    /// deadline: marked, nothing reported (D3), and the scan ends then (D4),
    /// not after its 200 ports at 20 ms apart.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_silent_host_times_out_at_its_deadline() {
        // 200 ports at 20 ms apart is 4 s; the budget is 300 ms. Small enough
        // that a clock that never runs finishes, and fails, rather than hangs.
        let ports: Vec<u16> = (1..=200).collect();
        let started = Instant::now();
        let hosts = run_timed(
            &SynKind { seqmask: 1 },
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &ports,
            40000,
            Vec::new(),
            20,
            300,
        )
        .await;
        let took = started.elapsed();
        assert!(hosts[0].timed_out, "{:?}", hosts[0]);
        assert!(hosts[0].ports.is_empty());
        assert!(hosts[0].clock.used_ms(crate::hostclock::now()) > 300);
        assert!(
            took < Duration::from_secs(3),
            "ended at the deadline, took {took:?}"
        );
        assert!(took >= Duration::from_millis(300), "took {took:?}");
    }

    /// A host that answered and then ran out of time is up, as 7.94 reports it
    /// ("Host is up", "Skipping host"), with its results dropped.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_host_that_answered_and_timed_out_is_up_without_its_ports() {
        let seqmask = 0x5555_AAAA;
        let base = 40000u16;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let mut ports = vec![81];
        ports.extend(2000..=2200);
        let hosts = run_timed(
            &SynKind { seqmask },
            &[target],
            &ports,
            base,
            vec![tcp_reply(
                seqmask,
                target.octets(),
                81,
                base,
                TH_RST | TH_ACK,
                0,
            )],
            20,
            300,
        )
        .await;
        assert!(hosts[0].timed_out);
        assert_eq!(hosts[0].state, HostState::Up);
        assert!(hosts[0].ports.is_empty());
    }

    /// A budget the scan fits in changes nothing.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_host_within_its_budget_is_kept_whole() {
        let hosts = run_timed(
            &SynKind { seqmask: 1 },
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &[9, 10],
            40000,
            Vec::new(),
            0,
            60_000,
        )
        .await;
        assert!(!hosts[0].timed_out);
        assert_eq!(hosts[0].ports.len(), 2);
    }

    /// A host's clock stops when its last port resolves (`scan_engine.cc:1202`),
    /// not when the group ends: of two hosts, one answering at once and one
    /// silent, the first has spent a moment, not the silent host's wait.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_host_that_finishes_stops_its_clock() {
        let seqmask = 0x1357_9BDF;
        let base = 40000u16;
        let fast = Ipv4Addr::new(127, 0, 0, 2);
        let hosts = run_timed(
            &SynKind { seqmask },
            &[fast, Ipv4Addr::new(127, 0, 0, 3)],
            &[81],
            base,
            vec![tcp_reply(
                seqmask,
                fast.octets(),
                81,
                base,
                TH_RST | TH_ACK,
                0,
            )],
            0,
            60_000,
        )
        .await;
        let now = crate::hostclock::now();
        let (fast_ms, silent_ms) = (hosts[0].clock.used_ms(now), hosts[1].clock.used_ms(now));
        assert_eq!(hosts[0].ports.len(), 1, "{:?}", hosts[0]);
        assert!(!hosts[0].clock.is_running() && !hosts[1].clock.is_running());
        assert!(
            silent_ms >= 20,
            "the silent host waited out its probe: {silent_ms} ms"
        );
        assert!(
            fast_ms.saturating_mul(4) < silent_ms,
            "the answering host used {fast_ms} ms, the silent one {silent_ms} ms"
        );
    }

    /// A host that answered and then ran out of time keeps why it is up, the
    /// port that answered, when its ports are dropped (D3), so `--reason`
    /// without `-Pn` can still say it.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_timed_out_host_keeps_its_liveness_reason() {
        let seqmask = 0x5555_AAAA;
        let base = 40000u16;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let mut ports = vec![81];
        ports.extend(2000..=2200);
        let hosts = run_timed(
            &SynKind { seqmask },
            &[target],
            &ports,
            base,
            vec![tcp_reply(
                seqmask,
                target.octets(),
                81,
                base,
                TH_RST | TH_ACK,
                0,
            )],
            20,
            300,
        )
        .await;
        let mut h = hosts.into_iter().next().expect("one host");
        assert!(h.timed_out && h.ports.is_empty(), "{h:?}");
        assert_eq!(h.discarded_reason, Some(Reason::Reset));
        h.settle_liveness(false);
        assert_eq!(h.reason, Some(Reason::Reset));
    }

    /// D4 between probes: a silent host waiting out a `--scan-delay` longer than
    /// its budget is retired at its deadline, not when the delay ends or its
    /// probe times out. Its first probe waits the 2 s delay too, as in 7.94
    /// (`lastprobe_sent`, `scan_engine.cc:456`), and its clock starts then;
    /// the budget is 300 ms, the next send would be at 4 s and the probe's
    /// timeout at 22 s.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_long_scan_delay_does_not_outlast_the_budget() {
        let mut params = TimingParams::for_template(TimingTemplate::Insane);
        params.scan_delay_ms = 2_000;
        params.host_timeout_ms = 300;
        params.initial_rtt_timeout_ms = 20_000;
        params.max_rtt_timeout_ms = 20_000;
        let started = Instant::now();
        let hosts = run_params(
            &SynKind { seqmask: 1 },
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &[1, 2, 3],
            40000,
            Vec::new(),
            params,
        )
        .await;
        let took = started.elapsed();
        assert!(hosts[0].timed_out, "{:?}", hosts[0]);
        assert!(took < Duration::from_millis(3_500), "took {took:?}");
        assert!(took >= Duration::from_millis(2_300), "took {took:?}");
    }

    fn tv(sec: i64) -> Timeval {
        Timeval { sec, usec: 0 }
    }

    /// A host context as the loop leaves it, for `finish_host`.
    fn ended(budget_ms: u64, finals: Vec<(u16, PortState, Reason)>) -> HostCtx<Ipv4Addr> {
        let mut clock = nmap_core::hosttimeout::HostClock::new(budget_ms);
        clock.start(tv(100));
        clock.stop(tv(101));
        HostCtx {
            sched: HostScheduler::new(&[80], TimingTemplate::Normal),
            target: Ipv4Addr::new(127, 0, 0, 2),
            finals: finals.into_iter().map(|(p, s, r)| (p, (s, r))).collect(),
            late: Late::default(),
            clock,
            timed_out: false,
            noted: false,
        }
    }

    /// The verdict at the end is on the total (`nmap.cc:2296`): a host whose
    /// clock came to more than its budget is timed out though it finished in
    /// the loop, up from the port that answered, its ports dropped (D3) and
    /// that port's reason kept; within its budget it is kept whole.
    #[test]
    fn a_host_is_judged_at_the_end_on_its_total() {
        for (budget, out) in [(500, true), (5000, false)] {
            let c = ended(budget, vec![(80, PortState::Closed, Reason::Reset)]);
            let h = finish_host(c, Protocol::Tcp, tv(102));
            assert_eq!(h.timed_out, out, "budget {budget}");
            assert_eq!(h.state, HostState::Up);
            assert_eq!(h.ports.len(), usize::from(!out));
            assert_eq!(h.discarded_reason, out.then_some(Reason::Reset));
            assert_eq!(h.clock.used_ms(tv(103)), 1000, "stopped, not charged on");
        }
    }

    /// A host cut off before any port answered is down, with nothing to say
    /// why it would be up: without a discovery ping its ports are all the port
    /// judges it by (`host-timeout-before-any-answer-is-down`).
    #[test]
    fn a_host_cut_off_before_any_answer_is_down() {
        let mut c = ended(500, vec![(80, PortState::Filtered, Reason::NoResponse)]);
        c.timed_out = true;
        let h = finish_host(c, Protocol::Tcp, tv(102));
        assert!(h.timed_out);
        assert_eq!(h.state, HostState::Down);
        assert_eq!(h.discarded_reason, None);
        assert!(h.ports.is_empty());
    }

    /// Look up one port's resolved state on one host.
    fn port_of(hosts: &[Host], host_idx: usize, number: u16) -> &Port {
        hosts[host_idx]
            .ports
            .iter()
            .find(|p| p.number == number)
            .expect("port resolved")
    }

    // ---- SYN --------------------------------------------------------------------

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn two_hosts_demux_by_source_ip() {
        let seqmask = 0xABCD_1234;
        let base = 40000u16;
        // Host .2 answers port 80 open; host .3 answers port 80 open. Same port, same
        // encoded source port — only the source IP distinguishes them.
        let hosts = run(
            &SynKind { seqmask },
            &[Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)],
            &[80],
            base,
            vec![
                synack(seqmask, [127, 0, 0, 3], 80, base),
                synack(seqmask, [127, 0, 0, 2], 80, base),
            ],
        )
        .await;

        assert_eq!(hosts.len(), 2);
        for (h, want_ip) in hosts.iter().zip([[127, 0, 0, 2], [127, 0, 0, 3]]) {
            assert_eq!(h.address, IpAddr::V4(Ipv4Addr::from(want_ip)));
            let p = h.ports.iter().find(|p| p.number == 80).unwrap();
            assert_eq!(p.state, PortState::Open, "host {want_ip:?}");
            assert_eq!(p.reason, Reason::ConnAccept);
        }
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn syn_rst_resolves_closed() {
        let seqmask = 0x5555_AAAA;
        let base = 40000u16;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let hosts = run(
            &SynKind { seqmask },
            &[target],
            &[81],
            base,
            vec![tcp_reply(
                seqmask,
                target.octets(),
                81,
                base,
                TH_RST | TH_ACK,
                0,
            )],
        )
        .await;
        let p = port_of(&hosts, 0, 81);
        assert_eq!(p.state, PortState::Closed);
        assert_eq!(p.reason, Reason::Reset);
        assert_eq!(hosts[0].state, HostState::Up);
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn no_reply_resolves_filtered_across_hosts() {
        let hosts = run(
            &SynKind { seqmask: 1 },
            &[Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)],
            &[9],
            40000,
            Vec::new(),
        )
        .await;
        assert_eq!(hosts.len(), 2);
        for h in &hosts {
            let p = h.ports.iter().find(|p| p.number == 9).unwrap();
            assert_eq!(p.state, PortState::Filtered);
        }
    }

    /// A raw-scan port that never answers is sent twice, as 7.94's
    /// `allowedTryno` allows one retransmission while none has been
    /// answered (`scan_engine.cc:683`); `-T5`'s two retransmissions are a
    /// cap, not a quota. Each ends in the scan's no-response default.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_silent_raw_port_is_sent_twice() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sender = MockSender {
            sent: Arc::clone(&sent),
        };
        let params = TimingParams::for_template(TimingTemplate::Insane);
        assert!(params.max_retransmissions >= 2, "-T5 allows two");
        let hosts = group_scan(
            Ipv4Addr::from(US),
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &[9, 10, 11],
            sender,
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &SynKind { seqmask: 1 },
            TimingTemplate::Insane,
            params,
            0,
            40000,
            true,
            Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(sent.lock().unwrap().len(), 6, "two SYNs a port");
        assert_eq!(hosts[0].ports.len(), 3);
        for p in &hosts[0].ports {
            assert_eq!(
                (p.state, p.reason),
                (PortState::Filtered, Reason::NoResponse)
            );
        }
    }

    /// A capture that fails on its first read.
    struct FailingSource;
    impl PacketSource for FailingSource {
        fn next_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            Err(std::io::Error::other("the BPF device went away"))
        }
    }

    /// A capture that fails mid-scan fails the scan, promptly, as 7.94 exits
    /// (`read_reply_pcap`): its silence is not the targets', so no port may take its
    /// no-response default from it. (It once ended the scan as silence does.)
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_failed_capture_fails_the_scan() {
        let targets = [Ipv4Addr::new(127, 0, 0, 2)];
        let scan = group_scan(
            Ipv4Addr::from(US),
            &targets,
            &[9, 10],
            MockSender::default(),
            FailingSource,
            &SynKind { seqmask: 1 },
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            40000,
            true,
            Default::default(),
        );
        let err = tokio::time::timeout(Duration::from_secs(30), scan)
            .await
            .expect("the scan ends")
            .unwrap_err();
        assert!(crate::capture::is_capture_failure(&err), "{err}");
        assert!(
            err.to_string().contains("the BPF device went away"),
            "{err}"
        );
    }

    // ---- UDP --------------------------------------------------------------------

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn udp_datagram_resolves_open() {
        let base = 40000u16;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let hosts = run(
            &UdpKind::bare(),
            &[target],
            &[53],
            base,
            vec![udp_reply(target.octets(), 53, base)],
        )
        .await;
        let p = port_of(&hosts, 0, 53);
        assert_eq!(p.state, PortState::Open);
        assert_eq!(p.reason, Reason::UdpResponse);
        assert_eq!(p.protocol, Protocol::Udp);
    }

    /// Decode `(dest_port, payload)` out of a built IPv4/UDP datagram.
    fn udp_dport_and_payload(pkt: &[u8]) -> (u16, Vec<u8>) {
        let v = nmap_core::recv_validate::validate_packet(pkt).expect("valid IPv4 packet");
        let udp = &pkt[v.data_offset..];
        let dport = u16::from_be_bytes([udp[2], udp[3]]);
        (dport, udp[8..].to_vec())
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn udp_probe_sends_one_datagram_per_registered_payload() {
        use nmap_core::payload::UdpPayloads;
        use nmap_core::probedb::ProbeDb;

        // Port 53 has two payloads, port 161 one, port 9999 none.
        let db = ProbeDb::parse(concat!(
            "Probe UDP A q|\\x01\\x02\\x03|\nports 53\n",
            "Probe UDP B q|\\x04\\x05|\nports 53,161\n",
        ));
        let payloads = UdpPayloads::from_probe_db(&db);
        assert_eq!(payloads.count(53), 2, "test fixture sanity");

        let sent = Arc::new(Mutex::new(Vec::new()));
        let sender = MockSender {
            sent: Arc::clone(&sent),
        };
        // No replies: every port retransmits and then resolves open|filtered. We only
        // care about what went on the wire.
        let _ = group_scan(
            Ipv4Addr::from(US),
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &[53, 161, 9999],
            sender,
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &UdpKind::new(payloads),
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            40000,
            true,
            Default::default(),
        )
        .await;

        // Group the distinct payloads observed per destination port.
        let mut by_port: HashMap<u16, Vec<Vec<u8>>> = HashMap::new();
        for pkt in sent.lock().unwrap().iter() {
            let (dport, payload) = udp_dport_and_payload(pkt);
            let seen = by_port.entry(dport).or_default();
            if !seen.contains(&payload) {
                seen.push(payload);
            }
        }

        let mut p53 = by_port.remove(&53).expect("port 53 was probed");
        p53.sort();
        assert_eq!(
            p53,
            vec![vec![0x01, 0x02, 0x03], vec![0x04, 0x05]],
            "both registered payloads for 53 must reach the wire"
        );
        assert_eq!(
            by_port.remove(&161).expect("port 161 was probed"),
            vec![vec![0x04, 0x05]],
            "port 161's single payload"
        );
        assert_eq!(
            by_port.remove(&9999).expect("port 9999 was probed"),
            vec![Vec::<u8>::new()],
            "a port with no payload still gets one bare datagram"
        );
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn bare_udp_kind_sends_a_single_empty_datagram() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let _ = group_scan(
            Ipv4Addr::from(US),
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &[53],
            MockSender {
                sent: Arc::clone(&sent),
            },
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &UdpKind::bare(),
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            40000,
            true,
            Default::default(),
        )
        .await;
        // Every datagram is empty and addressed to 53 — no payload table, no extras.
        for pkt in sent.lock().unwrap().iter() {
            let (dport, payload) = udp_dport_and_payload(pkt);
            assert_eq!(dport, 53);
            assert!(payload.is_empty(), "bare kind must not attach a payload");
        }
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn udp_no_reply_is_open_filtered() {
        let hosts = run(
            &UdpKind::bare(),
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &[9999],
            40000,
            Vec::new(),
        )
        .await;
        let p = port_of(&hosts, 0, 9999);
        assert_eq!(p.state, PortState::OpenFiltered);
        assert_eq!(p.reason, Reason::NoResponse);
        // open|filtered alone is not proof of life.
        assert_eq!(hosts[0].state, HostState::Down);
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn udp_icmp_errors_demux_by_the_quoted_destination() {
        let base = 40000u16;
        let h2 = Ipv4Addr::new(127, 0, 0, 2);
        let h3 = Ipv4Addr::new(127, 0, 0, 3);
        // .2 answers its own probe with a port-unreachable → closed.
        // .3's probe is answered by a *router*, which is not proof the port is closed —
        // and the verdict must still land on .3, the host we probed, not on the router.
        let hosts = run(
            &UdpKind::bare(),
            &[h2, h3],
            &[53],
            base,
            vec![
                icmp_error([192, 168, 0, 1], h3.octets(), 3, 3, 53, base),
                icmp_error(h2.octets(), h2.octets(), 3, 3, 53, base),
            ],
        )
        .await;
        assert_eq!(port_of(&hosts, 0, 53).state, PortState::Closed);
        assert_eq!(port_of(&hosts, 0, 53).reason, Reason::PortUnreach);
        assert_eq!(port_of(&hosts, 1, 53).state, PortState::Filtered);
    }

    // ---- Stateless TCP flag scans ------------------------------------------------

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ack_scan_rst_resolves_unfiltered() {
        let base = 40000u16;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let hosts = run(
            &FlagKind {
                scan: ScanType::Ack,
                seqmask: 7,
            },
            &[target],
            &[80],
            base,
            vec![tcp_reply(7, target.octets(), 80, base, TH_RST | TH_ACK, 0)],
        )
        .await;
        let p = port_of(&hosts, 0, 80);
        assert_eq!(p.state, PortState::Unfiltered);
        assert_eq!(p.reason, Reason::Reset);
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn window_scan_reads_the_reply_window() {
        let base = 40000u16;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        // A non-zero window on the RST means open for `-sW`; zero means closed.
        for (window, want) in [(8192u16, PortState::Open), (0, PortState::Closed)] {
            let hosts = run(
                &FlagKind {
                    scan: ScanType::Window,
                    seqmask: 7,
                },
                &[target],
                &[80],
                base,
                vec![tcp_reply(
                    7,
                    target.octets(),
                    80,
                    base,
                    TH_RST | TH_ACK,
                    window,
                )],
            )
            .await;
            assert_eq!(port_of(&hosts, 0, 80).state, want, "window {window}");
        }
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn flag_scan_no_reply_defaults_are_per_scan_type() {
        // `-sA` treats silence as filtered; `-sF` cannot tell open from filtered.
        for (scan, want) in [
            (ScanType::Ack, PortState::Filtered),
            (ScanType::Fin, PortState::OpenFiltered),
        ] {
            let hosts = run(
                &FlagKind { scan, seqmask: 7 },
                &[Ipv4Addr::new(127, 0, 0, 2)],
                &[1234],
                40000,
                Vec::new(),
            )
            .await;
            let p = port_of(&hosts, 0, 1234);
            assert_eq!(p.state, want, "{scan:?}");
            assert_eq!(p.reason, Reason::NoResponse);
        }
    }

    /// An ICMP type/code error from `sender`, quoting the TCP probe we sent to `probed`'s
    /// `dport` as attempt 0 with `flags`.
    fn icmp_quoting_tcp(
        sender: [u8; 4],
        probed: [u8; 4],
        icmp: (u8, u8),
        dport: u16,
        base: u16,
        seqmask: u32,
        flags: u8,
    ) -> Vec<u8> {
        icmp_quoting_tcp_try(sender, probed, icmp, dport, base, seqmask, flags, 0)
    }

    /// [`icmp_quoting_tcp`] for the probe's try `tryno`.
    #[allow(clippy::too_many_arguments)]
    fn icmp_quoting_tcp_try(
        sender: [u8; 4],
        probed: [u8; 4],
        (icmp_type, icmp_code): (u8, u8),
        dport: u16,
        base: u16,
        seqmask: u32,
        flags: u8,
        tryno: u32,
    ) -> Vec<u8> {
        let spec = Ipv4Spec::new(US, probed, 64, 0x2);
        let probe = build_tcp_raw(
            &spec,
            sport_encode(base, tryno),
            dport,
            seq32_encode(seqmask, tryno),
            0,
            0,
            flags,
            1024,
            0,
            &[],
            &[],
        )
        .unwrap();
        let mut icmp = vec![icmp_type, icmp_code, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(&probe);
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, /* proto ICMP */
            0, 0, sender[0], sender[1], sender[2], sender[3], US[0], US[1], US[2], US[3],
        ];
        let total = u16::try_from(ip.len().saturating_add(icmp.len())).unwrap();
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&icmp);
        framed(&ip)
    }

    /// A sender that answers one probe: when the TCP probe from source port
    /// `sport` to `dport` goes out, `answer` joins the capture.
    struct AnsweringSender {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
        sport: u16,
        dport: u16,
        answer: Vec<u8>,
    }
    impl RawSender for AnsweringSender {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<usize> {
            self.sent.lock().unwrap().push(packet.to_vec());
            let ihl = usize::from(packet[0] & 0x0f).saturating_mul(4);
            let tcp = &packet[ihl..];
            let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
            if (sport, dport) == (self.sport, self.dport) {
                self.frames.lock().unwrap().push(self.answer.clone());
            }
            Ok(packet.len())
        }
    }

    /// A raw pass sends at most 50 probes, then looks for replies already
    /// in and goes on, as 7.94's wait clears the count and waits only until
    /// a probe may go (`GroupScanStats::sendOK`, `scan_engine.cc:381`;
    /// `waitForResponses`, `:2546-2552`): with nothing answering, the
    /// scan's first 300 ms, before any probe times out, fill the windows,
    /// held open to 100, rather than stopping at 50 until a timeout.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_raw_pass_sends_fifty_between_waits() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sender = MockSender {
            sent: Arc::clone(&sent),
        };
        let targets = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)];
        let ports: Vec<u16> = (1..=60).collect();
        let params = TimingParams {
            min_parallelism: 100,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let scan = group_scan(
            Ipv4Addr::from(US),
            &targets,
            &ports,
            sender,
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Normal,
            params,
            0,
            40000,
            true,
            Default::default(),
        );
        tokio::select! {
            _ = scan => panic!("the scan ended before its probes timed out"),
            () = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
        assert_eq!(sent.lock().unwrap().len(), 100);
    }

    /// One wait takes every reply ready, reading past a frame that answers
    /// nothing, and ends when no probe is left in flight (`waitForResponses`,
    /// `scan_engine.cc:2549-2567`; `get_pcap_result`,
    /// `scan_engine_raw.cc:2133`): a host's three probes out, so that no
    /// other may go and the wait is for their timeouts, their answers and a
    /// stranger's frame captured, one wait resolves all three and reads no
    /// further.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_raw_wait_takes_every_reply_ready() {
        one_wait_takes_three_answers(false).await;
    }

    /// The same with the frames coming one by one once the wait has begun,
    /// so each is waited for and none is found ready.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_raw_wait_takes_every_reply_that_comes() {
        one_wait_takes_three_answers(true).await;
    }

    async fn one_wait_takes_three_answers(come_later: bool) {
        let seqmask = 0x0BAD_F00D;
        let base = 40000u16;
        let host = Ipv4Addr::new(127, 0, 0, 2);
        let kind = SynKind { seqmask };
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut ctxs = vec![HostCtx {
            sched: HostScheduler::new(&[80, 81, 82], TimingTemplate::Normal),
            target: host,
            finals: BTreeMap::new(),
            late: Late::default(),
            clock: nmap_core::hosttimeout::HostClock::new(0),
            timed_out: false,
            noted: false,
        }];
        let start = Instant::now();
        let mut outstanding = HashMap::new();
        let mut frames = Vec::new();
        for _ in 0..3 {
            let p = ctxs[0].sched.next_probe_forced(0, &group).expect("a probe");
            group.on_send();
            outstanding.insert((0, p.port, p.tryno), (now_us(start), Sent::Probe));
            frames.push(tcp_reply(
                seqmask,
                host.octets(),
                p.port,
                base,
                TH_RST | TH_ACK,
                0,
            ));
        }
        // A stranger's frame among them, and one after them all (the source
        // hands over the last first).
        let stranger = tcp_reply(seqmask, [127, 0, 0, 9], 80, base, TH_RST | TH_ACK, 0);
        frames.insert(2, stranger.clone());
        frames.insert(0, stranger);
        let source = Arc::new(Mutex::new(Vec::new()));
        let mut capture = AsyncCapture::spawn(
            MockSource {
                frames: Arc::clone(&source),
            },
            CAPTURE_CAPACITY,
        );
        if come_later {
            tokio::spawn(async move {
                // The last answer and the stranger's after it come together.
                let last = frames.drain(..2).collect::<Vec<_>>();
                while let Some(frame) = frames.pop() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    source.lock().unwrap().push(frame);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                source.lock().unwrap().extend(last);
            });
        } else {
            *source.lock().unwrap() = frames;
            while !source.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        let by_ip: HashMap<[u8; 4], usize> = [(host.octets(), 0)].into_iter().collect();
        let mut capture_live = true;
        wait_for_replies(
            &kind,
            &mut capture,
            &mut capture_live,
            true,
            &MatchParams {
                our_ip: US,
                base_port: base,
                max_tryno: 10,
            },
            &by_ip,
            &mut ctxs,
            &mut group,
            &RateLimiter::new(None, None),
            &mut outstanding,
            start,
        )
        .await
        .unwrap();
        assert!(outstanding.is_empty(), "{outstanding:?}");
        assert_eq!(ctxs[0].finals.len(), 3, "{:?}", ctxs[0].finals);
        assert_eq!(group.in_flight(), 0);
        // With nothing left in flight the wait read no further: the frame
        // after the answers is still the capture's next.
        let next = tokio::time::timeout(Duration::from_secs(5), capture.recv()).await;
        assert!(matches!(next, Ok(Some(_))), "the wait read on");
    }

    /// A host out of time keeps its expired probes for the retiring, which
    /// drops them uncounted, as 7.94 retires it before it expires anything
    /// (`processData`, `scan_engine.cc:2592`, `:1151`); another host's
    /// expired probe times out.
    #[test]
    fn a_host_out_of_time_is_retired_not_expired() {
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut ctxs: Vec<HostCtx<Ipv4Addr>> = [(2u8, 500u64), (3, 0)]
            .into_iter()
            .map(|(last, budget)| {
                let mut clock = nmap_core::hosttimeout::HostClock::new(budget);
                clock.start(tv(100));
                HostCtx {
                    sched: HostScheduler::new(&[80, 81], TimingTemplate::Normal),
                    target: Ipv4Addr::new(127, 0, 0, last),
                    finals: BTreeMap::new(),
                    late: Late::default(),
                    clock,
                    timed_out: false,
                    noted: false,
                }
            })
            .collect();
        let mut outstanding = HashMap::new();
        for (idx, ctx) in ctxs.iter_mut().enumerate() {
            let p = ctx.sched.next_probe_forced(0, &group).expect("a probe");
            group.on_send();
            outstanding.insert((idx, p.port, p.tryno), (0, Sent::Probe));
        }
        expire_due(&mut ctxs, &mut group, &mut outstanding, 10_000_000, tv(101));
        assert!(outstanding.keys().any(|k| k.0 == 0), "{outstanding:?}");
        assert!(!outstanding.keys().any(|k| k.0 == 1), "{outstanding:?}");
        assert_eq!(ctxs[0].sched.in_flight(), 1);
        assert_eq!(ctxs[1].sched.in_flight(), 0);

        // A host already retired, out of time or done, is not left to the
        // retiring, which passes it by: a global ping to it expires, so the
        // group may send another.
        for done in [false, true] {
            let mut ctx = std::mem::replace(
                &mut ctxs[0],
                HostCtx {
                    sched: HostScheduler::new(&[80], TimingTemplate::Normal),
                    target: Ipv4Addr::new(127, 0, 0, 4),
                    finals: BTreeMap::new(),
                    late: Late::default(),
                    clock: nmap_core::hosttimeout::HostClock::new(500),
                    timed_out: false,
                    noted: false,
                },
            );
            ctx.timed_out = !done;
            if done {
                ctx.sched = HostScheduler::new(&[], TimingTemplate::Normal);
                assert!(ctx.sched.is_done());
            }
            ctx.clock = nmap_core::hosttimeout::HostClock::new(500);
            ctx.clock.start(tv(100));
            ctxs[0] = ctx;
            let mut table = HashMap::new();
            table.insert((0, 80, 7), (0, Sent::GlobalPing));
            expire_due(&mut ctxs, &mut group, &mut table, 10_000_000, tv(101));
            assert!(table.is_empty(), "done {done}: {table:?}");
        }
    }

    /// A capture handing over a frame nothing sent asks for every half
    /// millisecond, without end: a busy link.
    struct BusySource;
    impl PacketSource for BusySource {
        fn next_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            std::thread::sleep(Duration::from_micros(500));
            let spec = Ipv4Spec::new([127, 0, 0, 9], US, 64, 1);
            let seg =
                build_tcp_raw(&spec, 80, 5555, 5, 1, 0, TH_RST | TH_ACK, 0, 0, &[], &[]).unwrap();
            Ok(Some(framed(&seg)))
        }
    }

    /// Probes expire on a busy link too, as 7.94 expires them after every
    /// wait (`processData`, `scan_engine.cc:2596-2650`): frames coming
    /// faster than the shortest wait do not hold a silent host's probes
    /// past their timeouts, and the scan ends, its ports filtered.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn probes_expire_on_a_busy_link() {
        let targets = [Ipv4Addr::new(127, 0, 0, 2)];
        let params = TimingParams {
            max_retransmissions: 0,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let scan = group_scan(
            Ipv4Addr::from(US),
            &targets,
            &[1, 2, 3],
            MockSender {
                sent: Arc::new(Mutex::new(Vec::new())),
            },
            BusySource,
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Normal,
            params,
            0,
            40000,
            true,
            Default::default(),
        );
        let hosts = tokio::time::timeout(Duration::from_secs(10), scan)
            .await
            .expect("the scan finished")
            .unwrap();
        assert!(hosts[0]
            .ports
            .iter()
            .all(|p| p.state == PortState::Filtered));
        assert_eq!(hosts[0].ports.len(), 3);
    }

    /// The raw driver's first pass stops at 50 probes, though the windows,
    /// held open to 100, would take more (`scan_engine.cc:381`): the scan
    /// first yields, looking for replies, with 50 sent.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_raw_pass_stops_at_fifty() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sender = MockSender {
            sent: Arc::clone(&sent),
        };
        let targets = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)];
        let ports: Vec<u16> = (1..=60).collect();
        let params = TimingParams {
            min_parallelism: 100,
            ..TimingParams::for_template(TimingTemplate::Normal)
        };
        let scan = group_scan(
            Ipv4Addr::from(US),
            &targets,
            &ports,
            sender,
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Normal,
            params,
            0,
            40000,
            true,
            Default::default(),
        );
        let first = async {
            loop {
                let n = sent.lock().unwrap().len();
                if n > 0 {
                    return n;
                }
                tokio::task::yield_now().await;
            }
        };
        let seen = tokio::select! {
            biased;
            _ = scan => panic!("the scan ended before its probes timed out"),
            n = first => n,
        };
        assert_eq!(seen, 50);
    }

    /// A raw wait only looks for replies when a probe may go at once: with
    /// the count cleared and hosts with work, a full group window still
    /// means a real wait, for a reply or a timeout (`UltraScanInfo::sendOK`,
    /// `scan_engine.cc:1036-1046`).
    #[test]
    fn a_full_raw_window_waits() {
        let ctxs: Vec<HostCtx<Ipv4Addr>> = [2u8, 3]
            .into_iter()
            .map(|last| HostCtx {
                sched: HostScheduler::new(&[80, 81], TimingTemplate::Normal),
                target: Ipv4Addr::new(127, 0, 0, last),
                finals: BTreeMap::new(),
                late: Late::default(),
                clock: nmap_core::hosttimeout::HostClock::new(0),
                timed_out: false,
                noted: false,
            })
            .collect();
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        group.wait_begins(0);
        assert!(may_send_at_once(
            &ctxs,
            &group,
            &RateLimiter::new(None, None),
            0
        ));
        while group.may_admit(2) {
            group.on_send();
        }
        group.wait_begins(0);
        assert!(!may_send_at_once(
            &ctxs,
            &group,
            &RateLimiter::new(None, None),
            0
        ));
    }

    /// A host done or out of time but not yet retired makes the wait only a look, so the
    /// next pass retires it (`HostScanStats::sendOK`, `scan_engine.cc:546-550`;
    /// `UltraScanInfo::sendOK`, `:1049-1060`); not once it is retired, and
    /// not with the group's window full, when 7.94 waits for a reply or a
    /// timeout (`:1036-1047`).
    #[test]
    fn a_host_awaiting_retiring_makes_the_wait_a_look() {
        let mut ctxs: Vec<HostCtx<Ipv4Addr>> = [(2u8, &[][..]), (3, &[80u16, 81][..])]
            .into_iter()
            .map(|(last, ports)| HostCtx {
                sched: HostScheduler::new(ports, TimingTemplate::Normal),
                target: Ipv4Addr::new(127, 0, 0, last),
                finals: BTreeMap::new(),
                late: Late::default(),
                clock: nmap_core::hosttimeout::HostClock::new(0),
                timed_out: false,
                noted: false,
            })
            .collect();
        assert!(ctxs[0].sched.is_done());
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        group.wait_begins(0);
        assert!(awaits_retiring(
            &ctxs,
            &group,
            &RateLimiter::new(None, None),
            0
        ));
        // Not before `--max-rate` lets a probe go: the gate is shut.
        let mut max = RateLimiter::new(None, Some(100.0));
        max.record_send(0);
        assert!(!awaits_retiring(&ctxs, &group, &max, 0));
        ctxs[0].noted = true;
        assert!(!awaits_retiring(
            &ctxs,
            &group,
            &RateLimiter::new(None, None),
            0
        ));
        // So does one out of time, its ports unresolved.
        // (Started before the process's clock began, so it is long past.)
        ctxs[1].clock = nmap_core::hosttimeout::HostClock::new(1);
        ctxs[1].clock.start(tv(-10));
        assert!(awaits_retiring(
            &ctxs,
            &group,
            &RateLimiter::new(None, None),
            0
        ));
        ctxs[1].clock = nmap_core::hosttimeout::HostClock::new(0);
        ctxs[0].noted = false;
        while group.may_admit(2) {
            group.on_send();
        }
        group.wait_begins(0);
        assert!(!awaits_retiring(
            &ctxs,
            &group,
            &RateLimiter::new(None, None),
            0
        ));
    }

    /// The raw gate: shut once the group has sent 50 since its last wait,
    /// open again once a wait begins (`scan_engine.cc:381`, `:2546-2548`);
    /// the time since the last wait shuts it only where capture times are
    /// untrusted (`:333-343`, `tcpip.cc:1461-1467`).
    #[test]
    fn the_raw_gate_shuts_at_fifty() {
        let unrated = RateLimiter::new(None, None);
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 100, 0);
        for _ in 0..49 {
            group.on_send();
        }
        assert_eq!(raw_gate(&group, &unrated, 2, 0), Some(false));
        group.on_send();
        assert_eq!(raw_gate(&group, &unrated, 2, 0), None);
        group.wait_begins(0);
        assert_eq!(raw_gate(&group, &unrated, 2, 0), Some(false));
        group.on_send();
        // A second on: Windows stops; elsewhere capture times are trusted.
        assert_eq!(
            raw_gate(&group, &unrated, 2, 1_000_000).is_some(),
            !cfg!(windows)
        );
    }

    /// The rates at the raw gate (`GroupScanStats::sendOK`,
    /// `scan_engine.cc:348-372`): `--max-rate` shuts it until its time,
    /// even with `--min-rate` behind; `--min-rate` behind opens it past 50
    /// sends and a full window, forced, and on time leaves it to them.
    #[test]
    fn the_rates_rule_the_raw_gate() {
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        for _ in 0..50 {
            group.on_send();
        }
        assert!(!group.may_admit(2) && group.sent_enough_for_one_wait());
        let mut min = RateLimiter::new(Some(100.0), None);
        assert_eq!(raw_gate(&group, &min, 2, 0), Some(true));
        min.record_send(0);
        assert_eq!(raw_gate(&group, &min, 2, 9_999), None);
        assert_eq!(raw_gate(&group, &min, 2, 10_000), Some(true));

        let group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        assert_eq!(raw_gate(&group, &min, 2, 9_999), Some(false));
        let mut both = RateLimiter::new(Some(100.0), Some(100.0));
        both.record_send(0);
        both.record_send(0);
        assert_eq!(raw_gate(&group, &both, 2, 19_999), None);
        assert_eq!(raw_gate(&group, &both, 2, 20_000), Some(true));
    }

    /// The rates in a raw wait: it wakes when `--max-rate` lets a probe go
    /// or `--min-rate` forces one (`scan_engine.cc:348-356`, `:1065-1070`),
    /// and is only a look with `--min-rate` behind and a host with work,
    /// whatever its window.
    #[test]
    fn the_rates_cut_a_raw_wait_short() {
        let mut ctxs = vec![HostCtx {
            sched: HostScheduler::new(&[80, 81], TimingTemplate::Normal),
            target: Ipv4Addr::new(127, 0, 0, 2),
            finals: BTreeMap::new(),
            late: Late::default(),
            clock: nmap_core::hosttimeout::HostClock::new(0),
            timed_out: false,
            noted: false,
        }];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let nothing_out = HashMap::new();
        let wake = |ctxs: &[HostCtx<Ipv4Addr>], g: &GroupScheduler, r: &RateLimiter, now| {
            next_wake(ctxs, g, r, &nothing_out, now)
        };
        let unrated = RateLimiter::new(None, None);
        assert_eq!(wake(&ctxs, &group, &unrated, 0), None);
        let mut max = RateLimiter::new(None, Some(100.0));
        max.record_send(0);
        assert_eq!(wake(&ctxs, &group, &max, 0), Some(10_000));
        assert_eq!(wake(&ctxs, &group, &max, 10_000), None);
        assert!(!may_send_at_once(&ctxs, &group, &max, 9_999));
        assert!(may_send_at_once(&ctxs, &group, &max, 10_000));
        let mut min = RateLimiter::new(Some(100.0), None);
        min.record_send(0);
        assert_eq!(wake(&ctxs, &group, &min, 0), Some(10_000));
        assert_eq!(wake(&ctxs, &group, &min, 10_000), None);

        // A scan delay holds the host, though not from a forced send.
        let params = TimingParams {
            scan_delay_ms: 60_000,
            ..TimingParams::default()
        };
        ctxs[0].sched = HostScheduler::with_params(&[80, 81], TimingTemplate::Normal, params, 0, 0);
        group.wait_begins(0);
        assert!(!may_send_at_once(&ctxs, &group, &min, 9_999));
        assert!(may_send_at_once(&ctxs, &group, &min, 10_000));
    }

    /// A scan begun five seconds ago, its schedule with it.
    fn five_seconds_in() -> Instant {
        Instant::now()
            .checked_sub(Duration::from_secs(5))
            .expect("five seconds ago")
    }

    fn wire_of<K>(kind: &K, sender: MockSender) -> Wire<'_, Ipv4Addr, K, MockSender> {
        Wire {
            kind,
            sender,
            src: Ipv4Addr::from(US),
            base_port: 40000,
            ipid: 0,
            overrides: Default::default(),
        }
    }

    /// Builds `usize` packets for any probe.
    struct Packets(usize);
    impl RawScanKind for Packets {
        fn protocol(&self) -> Protocol {
            Protocol::Udp
        }
        fn build_probes<S: ProbeSpec>(
            &self,
            _: &S,
            _: u16,
            _: u16,
            _: u32,
        ) -> Result<Vec<Vec<u8>>, BuildError> {
            Ok(vec![vec![0]; self.0])
        }
        fn match_reply<A: IpFamily>(
            &self,
            _: &[u8],
            _: bool,
            _: &MatchParams<A>,
        ) -> Option<GroupReply<A>> {
            None
        }
        fn default_final(&self) -> (PortState, Reason) {
            (PortState::OpenFiltered, Reason::NoResponse)
        }
        fn ping_score(&self, _: u16, _: PortState) -> u32 {
            0
        }
    }

    /// The limiter is told of every packet of a probe, as 7.94 calls
    /// `probeSent` for each UDP payload (`scan_engine_raw.cc:1255-1294`), at
    /// the time it went, and of nothing for a probe with none to send.
    #[test]
    fn the_rates_count_every_packet() {
        let start = five_seconds_in();
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let mut rate = RateLimiter::new(Some(100.0), Some(100.0));
        let sender = MockSender::default();
        let sent = Arc::clone(&sender.sent);
        assert!(!wire_of(&Packets(0), sender).send(target, 1, 0, &mut rate, start));
        assert_eq!(rate.must_send_at(), Some(0));
        let sender = MockSender {
            sent: Arc::clone(&sent),
        };
        assert!(wire_of(&Packets(3), sender).send(target, 1, 0, &mut rate, start));
        assert_eq!(sent.lock().unwrap().len(), 3);
        assert_eq!(rate.verdict(0), RateVerdict::TooEarly(30_000));
        // Behind all along, so none is taken for early, as one counted at
        // the scan's start would be.
        assert_eq!(rate.must_send_at(), Some(30_000));
    }

    /// Two hosts of 20 ports, ten sent on each, with a ping probe, their
    /// next probe `scan_delay_ms` off, and their group, its windows wide.
    fn due_a_ping(scan_delay_ms: i64) -> (Vec<HostCtx<Ipv4Addr>>, GroupScheduler) {
        let params = TimingParams {
            scan_delay_ms,
            min_parallelism: 100,
            ..TimingParams::default()
        };
        let normal = TimingTemplate::Normal;
        let mut group = GroupScheduler::with_params(normal, params, 100, 0);
        let ports: Vec<u16> = (1..=20).collect();
        let ctxs = [2u8, 3]
            .into_iter()
            .map(|last| {
                let mut sched = HostScheduler::with_params(&ports, normal, params, 100, 0);
                for _ in 0..10 {
                    sched.next_probe_forced(0, &group).expect("a port left");
                    group.on_send();
                }
                sched.offer_ping(1, 60);
                HostCtx {
                    sched,
                    target: Ipv4Addr::new(127, 0, 0, last),
                    finals: BTreeMap::new(),
                    late: Late::default(),
                    clock: nmap_core::hosttimeout::HostClock::new(0),
                    timed_out: false,
                    noted: false,
                }
            })
            .collect();
        group.wait_begins(0);
        (ctxs, group)
    }

    /// The pings [`send_pings`] sends five seconds into a scan.
    fn pings_sent(
        ctxs: &mut [HostCtx<Ipv4Addr>],
        group: &mut GroupScheduler,
        rate: &mut RateLimiter,
    ) -> Vec<Sent> {
        let kind = SynKind { seqmask: 1 };
        let mut wire = wire_of(&kind, MockSender::default());
        let mut out = HashMap::new();
        send_pings(
            &mut wire,
            ctxs,
            group,
            rate,
            &mut out,
            &mut 0,
            10,
            five_seconds_in(),
        );
        assert_eq!(wire.sender.sent.lock().unwrap().len(), out.len());
        out.values().map(|v| v.1).collect()
    }

    /// Each probe takes the IP ID after the last one's.
    #[test]
    fn each_probe_takes_the_next_ip_id() {
        let kind = SynKind { seqmask: 1 };
        let mut wire = wire_of(&kind, MockSender::default());
        let mut rate = RateLimiter::new(None, None);
        for port in [80, 81] {
            let target = Ipv4Addr::new(127, 0, 0, 2);
            assert!(wire.send(target, port, 0, &mut rate, Instant::now()));
        }
        let sent = wire.sender.sent.lock().unwrap();
        let ids: Vec<_> = sent.iter().map(|p| (p[4], p[5])).collect();
        assert_eq!(ids, [(0, 1), (0, 2)]);
    }

    /// A ping that cannot be built goes unanswered: nothing of it is left
    /// outstanding or in flight, a host's or the group's.
    #[test]
    fn a_ping_not_built_is_given_up() {
        let (mut ctxs, mut group) = due_a_ping(0);
        ctxs[0].timed_out = true;
        group.host_finished(0, 60);
        let before = (group.in_flight(), ctxs[1].sched.in_flight());
        let mut wire = wire_of(&Packets(0), MockSender::default());
        let mut out = HashMap::new();
        send_pings(
            &mut wire,
            &mut ctxs,
            &mut group,
            &mut RateLimiter::new(None, None),
            &mut out,
            &mut 0,
            10,
            five_seconds_in(),
        );
        assert!(out.is_empty());
        assert_eq!((group.in_flight(), ctxs[1].sched.in_flight()), before);
        // Both were offered: neither is due again at once.
        assert_eq!(ctxs[1].sched.take_ping(5_000_001, &group, false), None);
        assert_eq!(group.take_global_ping(5_000_001), None);
    }

    /// The rates hold for the hosts' timing pings (`doAnyPings` passes
    /// `gstats->sendOK`, `scan_engine.cc:2340-2351`): with two due,
    /// `--max-rate` lets one go and counts it; `--min-rate` behind sends
    /// both past their scan delay.
    #[test]
    fn the_rates_hold_for_host_pings() {
        let (mut ctxs, mut group) = due_a_ping(0);
        let mut unrated = RateLimiter::new(None, None);
        let sent = pings_sent(&mut ctxs, &mut group, &mut unrated);
        assert_eq!(sent, [Sent::Ping, Sent::Ping]);

        let (mut ctxs, mut group) = due_a_ping(0);
        let mut max = RateLimiter::new(None, Some(0.01));
        let sent = pings_sent(&mut ctxs, &mut group, &mut max);
        assert_eq!(sent, [Sent::Ping]);

        let (mut ctxs, mut group) = due_a_ping(60_000);
        assert!(pings_sent(&mut ctxs, &mut group, &mut unrated).is_empty());
        let mut min = RateLimiter::new(Some(100.0), None);
        let sent = pings_sent(&mut ctxs, &mut group, &mut min);
        assert_eq!(sent, [Sent::Ping, Sent::Ping]);
    }

    /// And for the group's global ping (`:2354-2365`), behind a finished
    /// host: it goes after the other host's ping, but not once that has
    /// used up `--max-rate`; and it is counted itself.
    #[test]
    fn the_rates_hold_for_the_global_ping() {
        let after_a_host_ping = |rate: &mut RateLimiter| {
            let (mut ctxs, mut group) = due_a_ping(0);
            ctxs[0].timed_out = true;
            group.host_finished(0, 60);
            pings_sent(&mut ctxs, &mut group, rate)
        };
        let both = after_a_host_ping(&mut RateLimiter::new(None, None));
        assert_eq!(both.len(), 2);
        assert!(both.contains(&Sent::Ping) && both.contains(&Sent::GlobalPing));
        let one = after_a_host_ping(&mut RateLimiter::new(None, Some(0.01)));
        assert_eq!(one, [Sent::Ping]);

        // The other host's own ping held by its scan delay.
        let (mut ctxs, mut group) = due_a_ping(60_000);
        group.host_finished(0, 60);
        let mut max = RateLimiter::new(None, Some(0.01));
        let sent = pings_sent(&mut ctxs, &mut group, &mut max);
        assert_eq!(sent, [Sent::GlobalPing]);
        assert_eq!(max.verdict(0), RateVerdict::TooEarly(100_000_000));
    }

    /// Notes when each packet went.
    struct TimedSender(Arc<Mutex<Vec<Instant>>>);
    impl RawSender for TimedSender {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().push(Instant::now());
            Ok(packet.len())
        }
    }

    /// When each packet of a raw scan of `ports` silent ports on one host
    /// went, from before the scan began.
    async fn send_times(ports: u16, params: TimingParams) -> Vec<Duration> {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let ports: Vec<u16> = (1..=ports).collect();
        let began = Instant::now();
        group_scan(
            Ipv4Addr::from(US),
            &[Ipv4Addr::new(127, 0, 0, 2)],
            &ports,
            TimedSender(Arc::clone(&sent)),
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Insane,
            params,
            0,
            40000,
            true,
            Default::default(),
        )
        .await
        .unwrap();
        let sent = sent.lock().unwrap();
        sent.iter().map(|t| t.duration_since(began)).collect()
    }

    /// `--max-rate` holds a raw scan to its rate: at 100 a second, send `n`
    /// (from 0) goes no sooner than 10 ms times `n` into the scan, where the
    /// window alone would let many go at once.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn max_rate_paces_a_raw_scan() {
        let params = TimingParams {
            max_rate: Some(100.0),
            max_retransmissions: 0,
            ..TimingParams::for_template(TimingTemplate::Insane)
        };
        let times = send_times(20, params).await;
        assert_eq!(times.len(), 20);
        for (n, t) in (0u32..).zip(&times) {
            let due = Duration::from_millis(10).saturating_mul(n);
            assert!(*t >= due, "send {n} at {t:?}");
        }
    }

    /// A raw wait ends when `--max-rate` lets the next probe go
    /// (`scan_engine.cc:348-356`): with no probe timing out for a minute and
    /// nothing answering, all 20 still go.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_raw_wait_ends_when_max_rate_lets_go() {
        let sender = MockSender::default();
        let sent = Arc::clone(&sender.sent);
        let ports: Vec<u16> = (1..=20).collect();
        let params = TimingParams {
            max_rate: Some(100.0),
            min_parallelism: 100,
            min_rtt_timeout_ms: 60_000,
            max_rtt_timeout_ms: 60_000,
            initial_rtt_timeout_ms: 60_000,
            ..TimingParams::default()
        };
        let kind = SynKind { seqmask: 1 };
        let targets = [Ipv4Addr::new(127, 0, 0, 2)];
        let scan = group_scan(
            Ipv4Addr::from(US),
            &targets,
            &ports,
            sender,
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &kind,
            TimingTemplate::Normal,
            params,
            0,
            40000,
            true,
            Default::default(),
        );
        let all_sent = async {
            while sent.lock().unwrap().len() < 20 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            _ = scan => panic!("the scan ended with every probe out"),
            r = tokio::time::timeout(Duration::from_secs(5), all_sent) => {
                assert!(r.is_ok(), "sent {}", sent.lock().unwrap().len());
            }
        }
    }

    /// `--min-rate` drives a raw scan past its scan delay, but not faster
    /// than it asks: at 100 a second, five ports a minute apart by the delay
    /// go within seconds, and send `n` (from 0) no sooner than 10 ms times
    /// `n`.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn min_rate_drives_a_raw_scan() {
        let params = TimingParams {
            min_rate: Some(100.0),
            scan_delay_ms: 60_000,
            max_retransmissions: 0,
            ..TimingParams::for_template(TimingTemplate::Insane)
        };
        let scan = tokio::time::timeout(Duration::from_secs(5), send_times(5, params));
        let times = scan.await.expect("the rate forced the sends");
        assert_eq!(times.len(), 5);
        for (n, t) in (0u32..).zip(&times) {
            let due = Duration::from_millis(10).saturating_mul(n);
            assert!(*t >= due, "send {n} at {t:?}");
        }
    }

    /// Each wait for replies begun counts the sends afresh, so a raw scan
    /// of 120 ports, past the 50 a wait allows, finishes, every port closed
    /// (`waitForResponses`, `scan_engine.cc:2546-2548`).
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_raw_scan_past_fifty_sends_finishes() {
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let frames = Arc::new(Mutex::new(Vec::new()));
        let sender = ResetSender {
            sent: Arc::new(Mutex::new(Vec::new())),
            frames: Arc::clone(&frames),
            target: target.octets(),
        };
        let ports: Vec<u16> = (1..=120).collect();
        let targets = [target];
        let scan = group_scan(
            Ipv4Addr::from(US),
            &targets,
            &ports,
            sender,
            MockSource { frames },
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Normal,
            TimingParams::for_template(TimingTemplate::Normal),
            0,
            40000,
            true,
            Default::default(),
        );
        let hosts = tokio::time::timeout(Duration::from_secs(10), scan)
            .await
            .expect("the scan finished")
            .unwrap();
        assert_eq!(hosts[0].ports.len(), 120);
        assert!(hosts[0].ports.iter().all(|p| p.state == PortState::Closed));
    }

    /// The group's first sends go round its hosts one at a time, as 7.94's
    /// `doAnyNewProbes` does (`scan_engine.cc:2235-2256`), not ten to the
    /// first host: here five each, alternating, in the initial window of
    /// ten. They start at the second host in address order, 127.0.0.3,
    /// though it is given first: the round goes by address, as 7.94's host
    /// set does (`HssPredicate`, `scan_engine.cc:101-106`), and the
    /// benched-probe turn before them went round both, sending nothing,
    /// and stopped back at 127.0.0.2 with the round past it, as 7.94's
    /// first SYN goes to the second host too (measured with strace,
    /// `scan-engine-timing-pings`).
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn the_first_sends_go_round_the_hosts() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let sender = MockSender {
            sent: Arc::clone(&sent),
        };
        let targets = [Ipv4Addr::new(127, 0, 0, 3), Ipv4Addr::new(127, 0, 0, 2)];
        let ports: Vec<u16> = (1..=10).collect();
        group_scan(
            Ipv4Addr::from(US),
            &targets,
            &ports,
            sender,
            MockSource {
                frames: Arc::new(Mutex::new(Vec::new())),
            },
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Normal,
            TimingParams::for_template(TimingTemplate::Normal),
            0,
            40000,
            true,
            Default::default(),
        )
        .await
        .unwrap();
        let first: Vec<u8> = sent.lock().unwrap()[..10].iter().map(|p| p[19]).collect();
        assert_eq!(first, [3, 2, 3, 2, 3, 2, 3, 2, 3, 2]);
    }

    /// A target, `target`, that answers every SYN with a RST; any other is
    /// silent.
    struct ResetSender {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
        target: [u8; 4],
    }
    impl RawSender for ResetSender {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<usize> {
            self.sent.lock().unwrap().push(packet.to_vec());
            if packet[16..20] == self.target {
                let tcp = &packet[20..];
                let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
                let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
                let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
                let spec = Ipv4Spec::new(self.target, US, 64, 1);
                let seg = build_tcp_raw(
                    &spec,
                    dport,
                    sport,
                    5,
                    seq.wrapping_add(1),
                    0,
                    TH_RST | TH_ACK,
                    0,
                    0,
                    &[],
                    &[],
                )
                .unwrap();
                self.frames.lock().unwrap().push(framed(&seg));
            }
            Ok(packet.len())
        }
    }

    /// A silent host's probes time out by the group's estimate, learned
    /// from the host that answers (`probeTimeout`, `scan_engine.cc:507-518`):
    /// 127.0.0.3's 80 probes take some 2 s, where at its initial second each
    /// they would take some 9 s; and the host that answered, finished, is
    /// sent a global ping meanwhile.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_silent_raw_host_learns_from_the_group() {
        let base = 40000u16;
        let answers = Ipv4Addr::new(127, 0, 0, 2);
        let silent = Ipv4Addr::new(127, 0, 0, 3);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let frames = Arc::new(Mutex::new(Vec::new()));
        let sender = ResetSender {
            sent: Arc::clone(&sent),
            frames: Arc::clone(&frames),
            target: answers.octets(),
        };
        let ports: Vec<u16> = (1..=40).collect();
        let began = Instant::now();
        let hosts = group_scan(
            Ipv4Addr::from(US),
            &[answers, silent],
            &ports,
            sender,
            MockSource { frames },
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Normal,
            TimingParams::for_template(TimingTemplate::Normal),
            0,
            base,
            true,
            Default::default(),
        )
        .await
        .unwrap();
        let took = began.elapsed();
        assert_eq!(hosts[0].ports.len(), 40);
        assert_eq!(hosts[1].ports.len(), 40);
        // Once the group has been quiet 1.25 s, 127.0.0.2, finished with
        // ping probes, is sent a global ping (`scan_engine.cc:2354-2365`).
        let to_answers = sent
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p[16..20] == answers.octets())
            .count();
        assert!(to_answers > 40, "a global ping: {to_answers}");
        assert!(port_of(&hosts, 0, 7).state == PortState::Closed);
        assert!(port_of(&hosts, 1, 7).state == PortState::Filtered);
        assert!(
            took < Duration::from_secs(4),
            "the group's timeout: {took:?}"
        );
    }

    /// What a slow target does: `answers` says what comes back for a probe,
    /// and how long after it.
    struct SlowSender<F> {
        sent: Arc<Mutex<Vec<(u16, u32)>>>,
        frames: Timed,
        answers: F,
    }
    impl<F: FnMut(u16, u32) -> Option<(u64, u8)> + Send> RawSender for SlowSender<F> {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<usize> {
            let tcp = &packet[20..];
            let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let tryno = u32::from(sport.saturating_sub(40_000));
            self.sent.lock().unwrap().push((dport, tryno));
            if let Some((after_ms, flags)) = (self.answers)(dport, tryno) {
                let from: [u8; 4] = packet[16..20].try_into().unwrap();
                let spec = Ipv4Spec::new(from, US, 64, 1);
                let ack = seq.wrapping_add(1);
                let seg =
                    build_tcp_raw(&spec, dport, sport, 5, ack, 0, flags, 0, 0, &[], &[]).unwrap();
                let at = Instant::now()
                    .checked_add(Duration::from_millis(after_ms))
                    .unwrap();
                self.frames.lock().unwrap().push((at, framed(&seg)));
            }
            Ok(packet.len())
        }
    }
    struct SlowSource(Timed);
    /// Frames, and when each comes.
    type Timed = Arc<Mutex<Vec<(Instant, Vec<u8>)>>>;
    impl PacketSource for SlowSource {
        fn next_frame(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            let mut frames = self.0.lock().unwrap();
            if let Some(i) = frames.iter().position(|f| f.0 <= Instant::now()) {
                return Ok(Some(frames.remove(i).1));
            }
            drop(frames);
            std::thread::sleep(Duration::from_micros(200));
            Ok(None)
        }
    }

    /// A SYN scan of `ports` of a target that is waited for 100 ms at first:
    /// each port's state and reason, and the probes sent.
    async fn slow_scan(
        ports: &[u16],
        answers: impl FnMut(u16, u32) -> Option<(u64, u8)> + Send,
    ) -> (Vec<(u16, PortState, Reason)>, Vec<(u16, u32)>) {
        slow_scan_with(ports, 6, 100, answers).await
    }

    /// As [`slow_scan`], with at most `max_retries`, and waited for `initial_ms`.
    async fn slow_scan_with(
        ports: &[u16],
        max_retries: u32,
        initial_ms: i64,
        answers: impl FnMut(u16, u32) -> Option<(u64, u8)> + Send,
    ) -> (Vec<(u16, PortState, Reason)>, Vec<(u16, u32)>) {
        let (sent, frames) = <(Arc<Mutex<Vec<_>>>, Arc<_>)>::default();
        let params = TimingParams {
            initial_rtt_timeout_ms: initial_ms,
            // Once an answer has come: a busy machine has time for the others.
            min_rtt_timeout_ms: 1_000,
            max_retransmissions: max_retries,
            ..TimingParams::for_template(TimingTemplate::Aggressive)
        };
        let hosts = group_scan(
            Ipv4Addr::from(US),
            &[Ipv4Addr::new(127, 0, 0, 2)],
            ports,
            SlowSender {
                sent: Arc::clone(&sent),
                frames: Arc::clone(&frames),
                answers,
            },
            SlowSource(frames),
            &SynKind {
                seqmask: 0x0BAD_F00D,
            },
            TimingTemplate::Aggressive,
            params,
            0,
            40_000,
            true,
            Default::default(),
        )
        .await
        .unwrap();
        // OS detection goes by it.
        let rtt = hosts[0].rtt.map(|to| to.srtt > 0);
        let answered = |p: &Port| p.reason != Reason::NoResponse;
        assert_eq!(rtt, hosts[0].ports.iter().any(answered).then_some(true));
        let ports = hosts[0].ports.iter();
        let found = ports.map(|p| (p.number, p.state, p.reason)).collect();
        let sent = sent.lock().unwrap().clone();
        (found, sent)
    }

    /// A target slower than the first timeout has its ports found as they are,
    /// with no second try, and the ports after them are waited for as long as it
    /// takes (`probeExpireTime`, `scan_engine.cc:520-533`).
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_host_slower_than_the_first_timeout_is_scanned() {
        let ports: Vec<u16> = (1..=30).collect();
        let (found, sent) = slow_scan(&ports, |port, _| {
            let flags = if port % 2 == 0 {
                TH_RST | TH_ACK
            } else {
                TH_SYN | TH_ACK
            };
            Some((300, flags))
        })
        .await;
        assert_eq!(found.len(), 30);
        for (port, state, reason) in found {
            let want = if port % 2 == 0 {
                (PortState::Closed, Reason::Reset)
            } else {
                (PortState::Open, Reason::ConnAccept)
            };
            assert_eq!((state, reason), want, "{port}");
        }
        assert!(sent.iter().all(|p| p.1 == 0), "{sent:?}");
    }

    /// An answer to a try given another since still counts: with one port, the
    /// next try goes at once. And a later answer replaces an open state with no
    /// other (`scan_engine.cc:1865-1870`).
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_late_answer_to_an_earlier_try_counts() {
        // The second try goes at 300 ms, and is never answered.
        let (found, sent) = slow_scan_with(&[80], 6, 300, |_, t| {
            (t == 0).then_some((450, TH_SYN | TH_ACK))
        })
        .await;
        assert_eq!(found, [(80, PortState::Open, Reason::ConnAccept)]);
        assert!(sent.contains(&(80, 1)), "{sent:?}");

        // Or is, by a reset.
        let (found, _) = slow_scan_with(&[80], 6, 300, |_, t| match t {
            0 => Some((450, TH_SYN | TH_ACK)),
            _ => Some((600, TH_RST | TH_ACK)),
        })
        .await;
        assert_eq!(found[0].1, PortState::Open);
    }

    /// Nor is a last try given up while the answers to the ones before it come
    /// in: with `--max-retries 0`, ten ports time out, ten more go, and the wait
    /// for those takes the first ten's answers (`processData` gives up before it
    /// times out, `scan_engine.cc:2607-2669`).
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_last_try_is_given_up_a_wait_after_it_times_out() {
        let ports: Vec<u16> = (1..=20).collect();
        let answers = |_, _| Some((600, TH_RST | TH_ACK));
        let (found, sent) = slow_scan_with(&ports, 0, 400, answers).await;
        assert_eq!(sent.len(), 20);
        for (port, state, reason) in found {
            assert_eq!(
                (state, reason),
                (PortState::Closed, Reason::Reset),
                "{port}"
            );
        }
    }

    /// Which second answers change a port's state
    /// (`ultrascan_port_pspec_update`, `scan_engine.cc:1859-1899`).
    #[test]
    fn a_second_answer_changes_the_states_it_may() {
        use PortState::{Closed, Filtered, Open, OpenFiltered, Unfiltered};
        for (old, new, otherwise, silence_is_open) in [
            (Open, Closed, false, true),
            (Open, Filtered, false, true),
            (Closed, Open, true, false),
            (Closed, Filtered, false, false),
            (Filtered, Open, true, false),
            (Filtered, Closed, true, true),
            (Unfiltered, Filtered, false, false),
            (Unfiltered, Closed, true, true),
            (OpenFiltered, Closed, true, true),
        ] {
            assert_eq!(replaces(old, new, false), otherwise, "{old:?} {new:?}");
            assert_eq!(replaces(old, new, true), silence_is_open, "{old:?} {new:?}");
        }
    }

    /// A late probe is kept ten timeouts, of at most a second each, from when
    /// it was sent (`scan_engine.cc:532`); longer while it is still to be sent
    /// again, and then not past that.
    #[test]
    fn late_probes_are_kept_ten_timeouts() {
        assert_eq!(Late::lifetime_us(100_000), 1_000_000);
        assert_eq!(Late::lifetime_us(3_000_000), 10_000_000);
        let mut sched = HostScheduler::new(&[1, 2], TimingTemplate::Normal);
        let group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let p = sched.next_probe(0, &group).expect("a probe");
        sched.on_timeout_awaited(p);
        for resent_at in [None, Some(900_000), Some(1_100_000)] {
            let mut late = Late::default();
            late.keep(p.port, 0, 0, false);
            late.keep(p.port, 7, 50_000, true);
            if let Some(at) = resent_at {
                late.resent(p.port, 1, at, 100_000);
            }
            late.expire(&mut sched, 1_000_000, 100_000);
            let kept = late.probes.contains_key(&(p.port, 0));
            assert_eq!(kept, resent_at != Some(1_100_000), "{resent_at:?}");
            assert!(late.probes.contains_key(&(p.port, 7)));
            late.expire(&mut sched, 1_050_001, 100_000);
            let kept = late.probes.contains_key(&(p.port, 0));
            assert_eq!(kept, resent_at.is_none(), "{resent_at:?}");
            assert!(!late.probes.contains_key(&(p.port, 7)), "a ping's is up");
        }
        // One past its time while it waits, and sent again once the timeout has
        // grown, is let go at its new time.
        let mut late = Late::default();
        late.keep(p.port, 0, 0, false);
        late.expire(&mut sched, 2_000_000, 100_000);
        late.resent(p.port, 1, 3_000_000, 1_000_000);
        late.expire(&mut sched, 9_000_000, 1_000_000);
        assert_eq!(late.probes.len(), 1);
        late.expire(&mut sched, 10_000_001, 1_000_000);
        assert!(late.probes.is_empty());
    }

    /// A late ping's number is another's only when none is free.
    #[test]
    fn a_late_pings_number_is_taken_last() {
        let mut late = Late::default();
        let (out, mut next) = (HashMap::new(), 0);
        for sent in 0..8 {
            let code = free_ping_code(&out, 3, &mut next, 0, 80, &late).expect("free");
            assert!(!late.probes.contains_key(&(80, code)));
            late.keep(80, code, sent, true);
            next = 0;
        }
        assert_eq!(late.probes.len(), 8);
        let code = free_ping_code(&out, 3, &mut next, 0, 80, &late);
        assert_eq!(code, Some(4));
        assert!(late.probes.contains_key(&(80, 4)), "no ping has gone yet");

        // One is taken over as the ping that carries it goes, and not before.
        let (mut ctxs, mut group) = due_a_ping(0);
        let port = ctxs[0].sched.ping_port().expect("a ping probe");
        for code in 1..=PING_CODES {
            ctxs[0].late.keep(port, code, 0, true);
        }
        let kind = Packets(1);
        let mut wire = wire_of(&kind, MockSender::default());
        let mut rate = RateLimiter::new(None, None);
        let (mut out, mut next) = (HashMap::new(), 0);
        for _ in 0..2 {
            let start = five_seconds_in();
            send_pings(
                &mut wire, &mut ctxs, &mut group, &mut rate, &mut out, &mut next, 0, start,
            );
            assert_eq!(ctxs[0].late.probes.len(), 7, "the second is not due");
        }
    }

    /// Each kind scores its answers as ping probes as 7.94's
    /// `pingprobe_score` does (`scan_engine.cc:1755-1810`).
    #[test]
    fn ping_scores_follow_the_probe_kind() {
        use nmap_core::payload::UdpPayloads;
        use nmap_core::probedb::ProbeDb;
        let syn = SynKind { seqmask: 0 };
        assert_eq!(syn.ping_score(80, PortState::Open), 30, "SYN to open");
        assert_eq!(syn.ping_score(80, PortState::Closed), 60);
        assert_eq!(syn.ping_score(445, PortState::Closed), 50, "often spoofed");
        assert_eq!(syn.ping_score(25, PortState::Open), 30);
        assert_eq!(syn.ping_score(80, PortState::Filtered), 20, "ICMP");
        let ack = FlagKind {
            scan: ScanType::Ack,
            seqmask: 0,
        };
        assert_eq!(ack.ping_score(80, PortState::Unfiltered), 60);
        assert_eq!(ack.ping_score(113, PortState::Unfiltered), 50);
        let fin = FlagKind {
            scan: ScanType::Fin,
            seqmask: 0,
        };
        assert_eq!(fin.ping_score(80, PortState::Closed), 60);
        assert_eq!(fin.ping_score(80, PortState::Filtered), 20);
        // UDP: 20, less a payload past the first.
        let db = ProbeDb::parse(concat!(
            "Probe UDP A q|\\x01|\nports 53\n",
            "Probe UDP B q|\\x02|\nports 53,161\n",
            "Probe UDP C q|\\x03|\nports 53\n",
        ));
        let udp = UdpKind::new(UdpPayloads::from_probe_db(&db));
        assert_eq!(udp.payloads.count(53), 3, "fixture");
        assert_eq!(udp.ping_score(9999, PortState::Open), 20, "none");
        assert_eq!(udp.ping_score(161, PortState::Closed), 20, "one is fine");
        assert_eq!(udp.ping_score(53, PortState::Filtered), 17);
    }

    /// A target that answers every SYN to port 1 with a RST, for whichever
    /// try or ping it carries, and nothing else.
    struct PortOneSender {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
        target: [u8; 4],
    }
    impl RawSender for PortOneSender {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<usize> {
            self.sent.lock().unwrap().push(packet.to_vec());
            let ihl = usize::from(packet[0] & 0x0f).saturating_mul(4);
            let tcp = &packet[ihl..];
            let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            if dport == 1 {
                let spec = Ipv4Spec::new(self.target, US, 64, 1);
                let seg = build_tcp_raw(
                    &spec,
                    1,
                    sport,
                    5,
                    seq.wrapping_add(1),
                    0,
                    TH_RST | TH_ACK,
                    0,
                    0,
                    &[],
                    &[],
                )
                .unwrap();
                self.frames.lock().unwrap().push(framed(&seg));
            }
            Ok(packet.len())
        }
    }

    /// A host that answered once and then went quiet is sent timing pings
    /// to the port that answered (`doAnyPings`, `scan_engine.cc:2340-2351`):
    /// each a SYN to port 1 carrying a try number past the scan's own, its
    /// answer timing only, the port reported once.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn a_quiet_raw_host_is_pinged() {
        let base = 40000u16;
        let seqmask = 0x0BAD_F00D;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let frames = Arc::new(Mutex::new(Vec::new()));
        let sender = PortOneSender {
            sent: Arc::clone(&sent),
            frames: Arc::clone(&frames),
            target: target.octets(),
        };
        let params = TimingParams::for_template(TimingTemplate::Normal);
        let ports: Vec<u16> = (1..=40).collect();
        let hosts = group_scan(
            Ipv4Addr::from(US),
            &[target],
            &ports,
            sender,
            MockSource { frames },
            &SynKind { seqmask },
            TimingTemplate::Normal,
            params,
            0,
            base,
            true,
            Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(hosts[0].ports.len(), 40);
        let p = port_of(&hosts, 0, 1);
        assert_eq!((p.state, p.reason), (PortState::Closed, Reason::Reset));
        let to_port_one: Vec<u32> = sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|pkt| {
                let tcp = &pkt[20..];
                let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
                let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
                (dport == 1).then(|| u32::from(sport.wrapping_sub(base)))
            })
            .collect();
        let pings: Vec<u32> = to_port_one
            .iter()
            .copied()
            .filter(|&t| t > params.max_retransmissions)
            .collect();
        assert_eq!(to_port_one[0], 0, "the scan probe first");
        assert!(!pings.is_empty(), "pinged: {to_port_one:?}");
        assert!(
            pings
                .iter()
                .all(|&t| t <= params.max_retransmissions + PING_CODES),
            "{pings:?}"
        );
        assert_eq!(to_port_one.len(), pings.len() + 1, "{to_port_one:?}");
    }

    /// An ICMP error answering a SYN scan's retry leaves the try limit, as
    /// 7.94 skips `adjust_timing` for a filtered answer past try 0 in a
    /// scan where silence is not open (`scan_engine.cc:2107-2118`): port
    /// 443, answered only on try 1, does not earn the silent port 9 a third
    /// try.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn an_icmp_answer_to_a_raw_retry_leaves_the_try_limit() {
        let base = 40000u16;
        let seqmask = 0x0BAD_F00D;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let frames = Arc::new(Mutex::new(Vec::new()));
        let sender = AnsweringSender {
            sent: Arc::clone(&sent),
            frames: Arc::clone(&frames),
            sport: sport_encode(base, 1),
            dport: 443,
            answer: icmp_quoting_tcp_try(
                target.octets(),
                target.octets(),
                (3, 13),
                443,
                base,
                seqmask,
                TH_SYN,
                1,
            ),
        };
        let hosts = group_scan(
            Ipv4Addr::from(US),
            &[target],
            &[443, 9],
            sender,
            MockSource { frames },
            &SynKind { seqmask },
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            base,
            true,
            Default::default(),
        )
        .await
        .unwrap();
        let p = port_of(&hosts, 0, 443);
        assert_eq!(
            (p.state, p.reason),
            (PortState::Filtered, Reason::AdminProhibited)
        );
        let p = port_of(&hosts, 0, 9);
        assert_eq!(
            (p.state, p.reason),
            (PortState::Filtered, Reason::NoResponse)
        );
        assert_eq!(sent.lock().unwrap().len(), 4, "two SYNs a port");
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn icmp_error_resolves_a_syn_port_as_filtered() {
        let base = 40000u16;
        let seqmask = 0x0BAD_F00D;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let hosts = run(
            &SynKind { seqmask },
            &[target],
            &[443],
            base,
            vec![icmp_quoting_tcp(
                target.octets(),
                target.octets(),
                (3, 13),
                443,
                base,
                seqmask,
                TH_SYN,
            )],
        )
        .await;
        let p = port_of(&hosts, 0, 443);
        assert_eq!(p.state, PortState::Filtered);
        // The specific code is reported, not a generic "no-response".
        assert_eq!(p.reason, Reason::AdminProhibited);
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn icmp_error_upgrades_a_fin_scan_port_from_open_filtered() {
        // `-sF`'s no-response default is open|filtered; the ICMP error is the only way to
        // learn the port is actually filtered. This is the back-fill's whole point.
        let base = 40000u16;
        let seqmask = 0x0BAD_F00D;
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let kind = FlagKind {
            scan: ScanType::Fin,
            seqmask,
        };
        let flags = nmap_core::flagscan::flags_for(ScanType::Fin).unwrap();

        // Without the error the port is open|filtered ...
        let quiet = run(&kind, &[target], &[443], base, Vec::new()).await;
        assert_eq!(port_of(&quiet, 0, 443).state, PortState::OpenFiltered);

        // ... and with it, filtered.
        let hosts = run(
            &kind,
            &[target],
            &[443],
            base,
            vec![icmp_quoting_tcp(
                target.octets(),
                target.octets(),
                (3, 1),
                443,
                base,
                seqmask,
                flags,
            )],
        )
        .await;
        let p = port_of(&hosts, 0, 443);
        assert_eq!(p.state, PortState::Filtered);
        assert_eq!(p.reason, Reason::HostUnreach);
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn icmp_error_from_a_router_is_attributed_to_the_probed_host() {
        // A router relays the error for host .3; it must not land on .2.
        let base = 40000u16;
        let seqmask = 0x0BAD_F00D;
        let h2 = Ipv4Addr::new(127, 0, 0, 2);
        let h3 = Ipv4Addr::new(127, 0, 0, 3);
        let hosts = run(
            &SynKind { seqmask },
            &[h2, h3],
            &[443],
            base,
            vec![icmp_quoting_tcp(
                [192, 168, 0, 1],
                h3.octets(),
                (3, 0),
                443,
                base,
                seqmask,
                TH_SYN,
            )],
        )
        .await;
        // Both end up filtered (that is .2's default), but only .3 has an ICMP reason.
        assert_eq!(
            port_of(&hosts, 0, 443).reason,
            Reason::NoResponse,
            "host .2"
        );
        assert_eq!(
            port_of(&hosts, 1, 443).reason,
            Reason::NetUnreach,
            "host .3"
        );
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn flag_scan_demuxes_two_hosts() {
        let base = 40000u16;
        let h2 = Ipv4Addr::new(127, 0, 0, 2);
        let h3 = Ipv4Addr::new(127, 0, 0, 3);
        // Only .3 answers; .2's silence must not be filled in by .3's RST.
        let hosts = run(
            &FlagKind {
                scan: ScanType::Fin,
                seqmask: 7,
            },
            &[h2, h3],
            &[80],
            base,
            vec![tcp_reply(7, h3.octets(), 80, base, TH_RST | TH_ACK, 0)],
        )
        .await;
        assert_eq!(port_of(&hosts, 0, 80).state, PortState::OpenFiltered);
        assert_eq!(port_of(&hosts, 1, 80).state, PortState::Closed);
    }

    // ---- IPv6 (IPv6 scans step d) -----------------------------------------------

    /// Our address in the IPv6 tests: 2001:db8::1. The engine does not route, so
    /// any addresses do.
    const US6: [u8; 16] = v6(1);

    const fn v6(last: u8) -> [u8; 16] {
        [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last,
        ]
    }

    /// Wrap an IP packet in a 14-byte Ethernet header with the IPv6 type.
    fn framed6(ip: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x86, 0xDD]);
        f.extend_from_slice(ip);
        f
    }

    /// A bare IPv6 packet from `src` to `dst`: `first` names what follows the fixed
    /// header, `chain` is extension headers already encoded, then `payload`.
    fn ipv6(src: [u8; 16], dst: [u8; 16], first: u8, chain: &[u8], payload: &[u8]) -> Vec<u8> {
        let plen = u16::try_from(chain.len().saturating_add(payload.len())).unwrap();
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&plen.to_be_bytes());
        p.extend_from_slice(&[first, 64]);
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(chain);
        p.extend_from_slice(payload);
        p
    }

    /// `pkt` (an IPv6 packet with no extension headers) with a one-unit
    /// destination-options header put in front of its upper layer.
    fn behind_dstopts(pkt: &[u8]) -> Vec<u8> {
        let mut chain = vec![pkt[6], 0, 1, 4, 0, 0, 0, 0];
        chain.extend_from_slice(&pkt[40..]);
        let src: [u8; 16] = pkt[8..24].try_into().unwrap();
        let dst: [u8; 16] = pkt[24..40].try_into().unwrap();
        ipv6(src, dst, 60, &[], &chain)
    }

    /// The bare IPv6 TCP reply from `from` to our `tryno == 0` source port.
    fn tcp_reply6_bare(
        seqmask: u32,
        from: [u8; 16],
        scanned: u16,
        base: u16,
        flags: u8,
        window: u16,
    ) -> Vec<u8> {
        build_tcp_raw_ipv6(
            &Ipv6Spec::new(from, US6),
            scanned,
            sport_encode(base, 0),
            5,
            seq32_encode(seqmask, 0).wrapping_add(1),
            0,
            flags,
            window,
            0,
            &[],
            &[],
        )
        .unwrap()
    }

    fn tcp_reply6(
        seqmask: u32,
        from: [u8; 16],
        scanned: u16,
        base: u16,
        flags: u8,
        window: u16,
    ) -> Vec<u8> {
        framed6(&tcp_reply6_bare(
            seqmask, from, scanned, base, flags, window,
        ))
    }

    /// An ICMPv6 `icmp_type`/`icmp_code` error from `sender` to us, quoting `quoted`.
    fn icmp6_error(sender: [u8; 16], (icmp_type, icmp_code): (u8, u8), quoted: &[u8]) -> Vec<u8> {
        let mut msg = vec![icmp_type, icmp_code, 0, 0, 0, 0, 0, 0];
        msg.extend_from_slice(quoted);
        framed6(&ipv6(sender, US6, 58, &[], &msg))
    }

    /// Drive `group_scan` over IPv6 `targets` with scripted reply frames. Returns the
    /// hosts and every packet the engine sent.
    async fn run6<K: RawScanKind>(
        kind: &K,
        targets: &[Ipv6Addr],
        ports: &[u16],
        base: u16,
        frames: Vec<Vec<u8>>,
        overrides: PacketOverrides,
    ) -> (Vec<Host>, Vec<Vec<u8>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let hosts = group_scan(
            Ipv6Addr::from(US6),
            targets,
            ports,
            MockSender {
                sent: Arc::clone(&sent),
            },
            MockSource {
                frames: Arc::new(Mutex::new(frames)),
            },
            kind,
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            base,
            true,
            overrides,
        )
        .await
        .expect("a mock capture does not fail");
        let sent = sent.lock().unwrap().clone();
        (hosts, sent)
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ipv6_hosts_demux_by_source_address() {
        let seqmask = 0xABCD_1234;
        let base = 40000u16;
        let (h2, h3) = (Ipv6Addr::from(v6(2)), Ipv6Addr::from(v6(3)));
        // .2 is open, .3 closed, on the same port and encoded source port.
        let (hosts, _) = run6(
            &SynKind { seqmask },
            &[h2, h3],
            &[80],
            base,
            vec![
                tcp_reply6(seqmask, v6(3), 80, base, TH_RST | TH_ACK, 0),
                tcp_reply6(seqmask, v6(2), 80, base, TH_SYN | TH_ACK, 8192),
            ],
            PacketOverrides::default(),
        )
        .await;
        assert_eq!(hosts[0].address, IpAddr::V6(h2));
        assert_eq!(hosts[1].address, IpAddr::V6(h3));
        let (p2, p3) = (port_of(&hosts, 0, 80), port_of(&hosts, 1, 80));
        assert_eq!((p2.state, p2.reason), (PortState::Open, Reason::ConnAccept));
        assert_eq!((p3.state, p3.reason), (PortState::Closed, Reason::Reset));
        assert_eq!(hosts[0].state, HostState::Up);
    }

    /// What an IPv6 scan puts on the wire is step c's probe, for the right host:
    /// hop limit 255 unless `--ttl` says otherwise, and `--badsum` applied.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ipv6_probes_are_step_cs_with_the_operators_options() {
        let seqmask = 0x0102_0304;
        let base = 41000u16;
        let target = Ipv6Addr::from(v6(2));
        for (overrides, hop_limit) in [
            (PacketOverrides::default(), 255u8),
            (
                PacketOverrides {
                    ttl: Some(9),
                    bad_sum: true,
                    ..PacketOverrides::default()
                },
                9,
            ),
        ] {
            let (_, sent) = run6(
                &SynKind { seqmask },
                &[target],
                &[443],
                base,
                Vec::new(),
                overrides,
            )
            .await;
            assert!(!sent.is_empty());
            for (tryno, pkt) in (0u32..).zip(&sent) {
                let spec = Ipv6Spec::new(US6, v6(2)).with_overrides(overrides);
                let want = build_syn_probe(&spec, base, 443, tryno, seqmask).unwrap();
                assert_eq!(pkt, &want, "attempt {tryno}");
                assert_eq!(pkt[7], hop_limit);
                let v = nmap_core::recv_validate::validate_packet(pkt).unwrap();
                assert_eq!((v.version, v.proto), (6, 6));
            }
        }
    }

    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ipv6_udp_icmpv6_errors_by_sender_and_datagrams() {
        let base = 40000u16;
        let (h2, h3, h4) = (
            Ipv6Addr::from(v6(2)),
            Ipv6Addr::from(v6(3)),
            Ipv6Addr::from(v6(4)),
        );
        let probe = |to: [u8; 16]| {
            nmap_core::udpscan::build_udp_probe(&Ipv6Spec::new(US6, to), base, 53, 0).unwrap()
        };
        let reply = build_udp_raw_ipv6(&Ipv6Spec::new(v6(4), US6), 53, base, b"hi").unwrap();
        let (hosts, _) = run6(
            &UdpKind::bare(),
            &[h2, h3, h4],
            &[53],
            base,
            vec![
                // .3's probe is answered by a router: filtered, and on .3.
                icmp6_error(v6(0xfe), (1, 4), &probe(v6(3))),
                // .2 answers its own: port unreachable from the target is closed.
                icmp6_error(v6(2), (1, 4), &probe(v6(2))),
                // .4 sends a datagram back.
                framed6(&reply),
            ],
            PacketOverrides::default(),
        )
        .await;
        let p = |i| port_of(&hosts, i, 53);
        assert_eq!(
            (p(0).state, p(0).reason),
            (PortState::Closed, Reason::PortUnreach)
        );
        assert_eq!(
            (p(1).state, p(1).reason),
            (PortState::Filtered, Reason::PortUnreach)
        );
        assert_eq!(
            (p(2).state, p(2).reason),
            (PortState::Open, Reason::UdpResponse)
        );
    }

    /// D2: parameter problem code 0 on a TCP probe is filtered, not open.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ipv6_parameter_problem_is_filtered_and_no_route_is_its_own_reason() {
        let seqmask = 0x0BAD_F00D;
        let base = 40000u16;
        let probe = build_syn_probe(&Ipv6Spec::new(US6, v6(2)), base, 443, 0, seqmask).unwrap();
        for (err, reason) in [
            ((4, 0), Reason::ParamProblem),
            ((1, 0), Reason::NoRoute),
            ((1, 1), Reason::AdminProhibited),
        ] {
            let (hosts, _) = run6(
                &SynKind { seqmask },
                &[Ipv6Addr::from(v6(2))],
                &[443],
                base,
                vec![icmp6_error(v6(2), err, &probe)],
                PacketOverrides::default(),
            )
            .await;
            let p = port_of(&hosts, 0, 443);
            assert_eq!(
                (p.state, p.reason),
                (PortState::Filtered, reason),
                "{err:?}"
            );
        }
    }

    /// A reply behind an extension header reaches the matcher (the filter lets it
    /// through, `ipv6_filter_*`), which walks to it.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ipv6_a_reply_behind_destination_options_is_matched() {
        let base = 40000u16;
        let reply = tcp_reply6_bare(7, v6(2), 80, base, TH_RST | TH_ACK, 0);
        let (hosts, _) = run6(
            &FlagKind {
                scan: ScanType::Ack,
                seqmask: 7,
            },
            &[Ipv6Addr::from(v6(2))],
            &[80],
            base,
            vec![framed6(&behind_dstopts(&reply))],
            PacketOverrides::default(),
        )
        .await;
        let p = port_of(&hosts, 0, 80);
        assert_eq!((p.state, p.reason), (PortState::Unfiltered, Reason::Reset));
    }

    /// Each family's scan reads only its own family: an IPv4 reply from the
    /// IPv4-mapped form of the target answers nothing in an IPv6 scan, and the
    /// flag scans keep their own no-response defaults.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ipv6_scans_read_only_ipv6_replies() {
        let base = 40000u16;
        let mapped = Ipv6Addr::from(Ipv4Addr::new(127, 0, 0, 2).to_ipv6_mapped().octets());
        for (scan, want) in [
            (ScanType::Fin, PortState::OpenFiltered),
            (ScanType::Window, PortState::Filtered),
        ] {
            let (hosts, _) = run6(
                &FlagKind { scan, seqmask: 7 },
                &[mapped],
                &[80],
                base,
                vec![tcp_reply(7, [127, 0, 0, 2], 80, base, TH_RST | TH_ACK, 0)],
                PacketOverrides::default(),
            )
            .await;
            let p = port_of(&hosts, 0, 80);
            assert_eq!((p.state, p.reason), (want, Reason::NoResponse), "{scan:?}");
        }
    }

    /// Without a link header, as FreeBSD's `lo0` delivers once its `DLT_NULL`
    /// family is stripped.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn ipv6_replies_without_a_link_header() {
        let seqmask = 0x1111_2222;
        let base = 40000u16;
        let hosts = group_scan(
            Ipv6Addr::from(US6),
            &[Ipv6Addr::from(v6(2))],
            &[22],
            MockSender::default(),
            MockSource {
                frames: Arc::new(Mutex::new(vec![tcp_reply6_bare(
                    seqmask,
                    v6(2),
                    22,
                    base,
                    TH_SYN | TH_ACK,
                    1024,
                )])),
            },
            &SynKind { seqmask },
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            base,
            false,
            PacketOverrides::default(),
        )
        .await
        .expect("a mock capture does not fail");
        assert_eq!(port_of(&hosts, 0, 22).state, PortState::Open);
    }

    // ---- Routing a scan's targets -------------------------------------------------

    fn route6(iface: &str, src: [u8; 16], loopback: bool) -> crate::route::Route6 {
        crate::route::Route6 {
            iface: iface.into(),
            src: Ipv6Addr::from(src),
            src_mac: Some([0; 6]),
            next_hop: Ipv6Addr::from(v6(0xfe)),
            next_hop_mac: None,
            directly_connected: true,
            loopback,
        }
    }

    /// IPv6 targets join one route-group per (interface, source), each with what its
    /// route says about its next hop; an unroutable one is left out (down); the IPv4
    /// targets keep their own groups.
    #[test]
    fn targets_are_grouped_by_family_and_route() {
        let lo6 = Ipv6Addr::LOCALHOST;
        let own6 = Ipv6Addr::from(v6(0x10));
        let (near, far) = (
            Ipv6Addr::from(v6(0x20)),
            Ipv6Addr::from(0xfd00_u128 << 112 | 7),
        );
        let none6 = Ipv6Addr::from(v6(0x99));
        let v4 = Ipv4Addr::new(127, 0, 0, 2);
        let targets = [
            IpAddr::V6(lo6),
            IpAddr::V4(v4),
            IpAddr::V6(own6),
            IpAddr::V6(none6),
            IpAddr::V6(lo6),
            IpAddr::V6(near),
            IpAddr::V6(far),
        ];
        let b = bucket_targets(
            &targets,
            |t| {
                Ok(Some(crate::route::Route {
                    iface: "lo".into(),
                    src: t,
                    loopback: true,
                    direct: true,
                }))
            },
            |t| {
                Ok(if t == lo6 {
                    Some(route6("lo", lo6.octets(), true))
                } else if t == own6 {
                    // An address of our own goes over the loopback from itself.
                    Some(route6("lo", own6.octets(), true))
                } else if t == near {
                    Some(crate::route::Route6 {
                        next_hop: near,
                        ..route6("eth0", US6, false)
                    })
                } else if t == far {
                    Some(crate::route::Route6 {
                        next_hop_mac: Some([7; 6]),
                        directly_connected: false,
                        ..route6("eth0", US6, false)
                    })
                } else {
                    None
                })
            },
        )
        .unwrap();
        assert_eq!(b.v4.len(), 1);
        let g4 = &b.v4[&("lo".to_string(), v4, 0)];
        assert_eq!((g4.loopback, &g4.members), (true, &vec![(1, v4)]));
        // ::1 twice: the repeat goes to a later group, as C defers it to a later
        // host group, so the two copies never share a reply.
        assert_eq!(b.v6.len(), 4);
        let slots = |key: (&str, Ipv6Addr, usize)| -> Vec<usize> {
            b.v6[&(key.0.to_string(), key.1, key.2)]
                .members
                .iter()
                .map(|m| m.slot)
                .collect()
        };
        assert_eq!(slots(("lo", lo6, 0)), vec![0]);
        assert_eq!(slots(("lo", lo6, 1)), vec![4]);
        assert_eq!(slots(("lo", own6, 0)), vec![2]);
        let eth = &b.v6[&("eth0".to_string(), Ipv6Addr::from(US6), 0)];
        assert!(!eth.loopback && b.v6[&("lo".to_string(), lo6, 0)].loopback);
        assert_eq!(
            eth.members,
            vec![
                Member6 {
                    slot: 5,
                    target: near,
                    next_hop: near,
                    next_hop_mac: None,
                    directly_connected: true,
                },
                Member6 {
                    slot: 6,
                    target: far,
                    next_hop: Ipv6Addr::from(v6(0xfe)),
                    next_hop_mac: Some([7; 6]),
                    directly_connected: false,
                },
            ]
        );
    }

    /// `-S` names the source for its own family only.
    #[test]
    fn the_spoofed_source_is_the_families_own() {
        let o = PacketOverrides {
            spoof_src: Some([192, 0, 2, 9]),
            ..PacketOverrides::default()
        };
        assert_eq!(Ipv4Addr::spoofed(o), Some(Ipv4Addr::new(192, 0, 2, 9)));
        assert_eq!(Ipv6Addr::spoofed(o), None);
        let o6 = PacketOverrides {
            spoof_src6: Some(v6(9)),
            ..PacketOverrides::default()
        };
        assert_eq!(Ipv6Addr::spoofed(o6), Some(Ipv6Addr::from(v6(9))));
        assert_eq!(Ipv4Addr::spoofed(o6), None);
        assert_eq!(Ipv4Addr::spoofed(PacketOverrides::default()), None);
    }

    /// What a route-group's scan uses as its source: the spoofed address of its own
    /// family under `-S`, with a promiscuous capture, and the route's otherwise.
    #[test]
    fn a_route_groups_source_is_the_spoofed_one_under_s() {
        let routed4 = Ipv4Addr::new(10, 0, 0, 1);
        let routed6 = Ipv6Addr::from(US6);
        let none = PacketOverrides::default();
        assert_eq!(scan_source(routed4, none), (routed4, false));
        assert_eq!(scan_source(routed6, none), (routed6, false));
        let s4 = PacketOverrides {
            spoof_src: Some([192, 0, 2, 9]),
            ..none
        };
        assert_eq!(
            scan_source(routed4, s4),
            (Ipv4Addr::new(192, 0, 2, 9), true)
        );
        assert_eq!(scan_source(routed6, s4), (routed6, false), "an IPv4 -S");
        let s6 = PacketOverrides {
            spoof_src6: Some(v6(9)),
            ..none
        };
        assert_eq!(scan_source(routed6, s6), (Ipv6Addr::from(v6(9)), true));
        assert_eq!(scan_source(routed4, s6), (routed4, false), "an IPv6 -S");
    }

    /// Under -S the replies to the spoofed address are ours: the engine, given it as
    /// its source (as `RouteGroupRun::scan` does through `scan_source`), matches
    /// them.
    #[cfg_attr(
        miri,
        ignore = "spawns a capture thread; miri cannot run real threads/time"
    )]
    #[tokio::test]
    async fn replies_to_the_spoofed_source_are_matched() {
        let base = 40000u16;
        let spoof = v6(9);
        let o = PacketOverrides {
            spoof_src6: Some(spoof),
            ..PacketOverrides::default()
        };
        let src = Ipv6Addr::spoofed(o).unwrap_or(Ipv6Addr::from(US6));
        let synack = build_tcp_raw_ipv6(
            &Ipv6Spec::new(v6(2), spoof),
            80,
            sport_encode(base, 0),
            5,
            seq32_encode(7, 0).wrapping_add(1),
            0,
            TH_SYN | TH_ACK,
            8192,
            0,
            &[],
            &[],
        )
        .unwrap();
        let hosts = group_scan(
            src,
            &[Ipv6Addr::from(v6(2))],
            &[80],
            MockSender::default(),
            MockSource {
                frames: Arc::new(Mutex::new(vec![framed6(&synack)])),
            },
            &SynKind { seqmask: 7 },
            TimingTemplate::Insane,
            TimingParams::for_template(TimingTemplate::Insane),
            0,
            base,
            true,
            o,
        )
        .await
        .expect("a mock capture does not fail");
        assert_eq!(port_of(&hosts, 0, 80).state, PortState::Open);
    }

    #[test]
    fn a_route_lookup_error_is_the_scans_error() {
        let err = bucket_targets(
            &[IpAddr::V6(Ipv6Addr::from(v6(0x20)))],
            |_| Ok(None),
            |_| Err(std::io::Error::other("no interfaces")),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "no interfaces");
    }

    fn member(
        slot: usize,
        last: u8,
        next_hop: u8,
        known: Option<[u8; 6]>,
        on_link: bool,
    ) -> Member6 {
        Member6 {
            slot,
            target: Ipv6Addr::from(v6(last)),
            next_hop: Ipv6Addr::from(v6(next_hop)),
            next_hop_mac: known,
            directly_connected: on_link,
        }
    }

    /// 7.94 on Unix: an on-link target is up when it advertises itself and down (not
    /// scanned) when silent; an off-link one is scanned through its gateway, whose
    /// known MAC needs no solicitation, and is scanned even when the gateway is silent.
    #[test]
    fn neighbor_discovery_decides_who_is_up_and_where_frames_go() {
        let gw = 0xfe;
        let members = [
            member(0, 2, 2, None, true),                // on-link, advertised
            member(1, 3, 3, None, true),                // on-link, silent
            member(2, 0x40, gw, None, false),           // behind the gateway, which answered
            member(3, 0x41, gw, None, false),           // the same gateway
            member(4, 0x50, 0xfd, Some([5; 6]), false), // gateway MAC already known
            member(5, 0x60, 0xfc, None, false),         // behind a silent gateway
        ];
        let found = HashMap::from([(v6(2), [2; 6]), (v6(gw), [0xfe; 6])]);
        let plan = plan_neighbors(&members, &found);
        assert_eq!(plan.advertised, vec![0]);
        assert_eq!(plan.silent, vec![1]);
        let scanned: Vec<usize> = plan.scan.iter().map(|(s, _)| *s).collect();
        assert_eq!(scanned, vec![0, 2, 3, 4, 5]);
        assert_eq!(plan.behind_a_silent_gateway, vec![Ipv6Addr::from(v6(0x60))]);
        assert_eq!(
            plan.macs,
            HashMap::from([
                (v6(2), [2; 6]),
                (v6(0x40), [0xfe; 6]),
                (v6(0x41), [0xfe; 6]),
                (v6(0x50), [5; 6]),
            ]),
            "frames go to each target's own next hop; none for the silent gateway's"
        );
    }

    // ---- The capture filters, compiled and run by libpcap -----------------------

    #[cfg(feature = "pcap")]
    mod filters {
        use super::*;

        const TCP: u8 = 6;
        const UDP: u8 = 17;

        /// Whether `filter`, compiled by libpcap for datalink `dlt`, admits the IP
        /// packet `ip` framed for that link.
        fn admits(dlt: i32, filter: &str, ip: &[u8]) -> bool {
            let cap = pcap::Capture::dead(pcap::Linktype(dlt)).expect("a dead capture");
            let prog = cap.compile(filter, true).expect("the filter compiles");
            let six = ip[0] >> 4 == 6;
            let frame = match dlt {
                1 => {
                    let mut f = vec![0u8; 12];
                    f.extend_from_slice(if six { &[0x86, 0xDD] } else { &[0x08, 0x00] });
                    f.extend_from_slice(ip);
                    f
                }
                0 => {
                    // A live capture's filter checks for the platform's own
                    // AF_INET6 (libpcap's gencode), which on the BSDs is what
                    // lo0 carries (`NULL_AF_INET6`): 28 on FreeBSD.
                    let af = if six { socket2::Domain::IPV6.into() } else { 2 };
                    let mut f = i32::to_ne_bytes(af).to_vec();
                    f.extend_from_slice(ip);
                    f
                }
                other => panic!("datalink {other}"),
            };
            prog.filter(&frame)
        }

        /// An IPv6 packet from `src` to `dst` whose upper layer is `proto` with
        /// destination port `dport`.
        fn l4_6(src: [u8; 16], dst: [u8; 16], proto: u8, dport: u16) -> Vec<u8> {
            let spec = Ipv6Spec::new(src, dst);
            match proto {
                TCP => {
                    build_tcp_raw_ipv6(&spec, 80, dport, 1, 2, 0, TH_RST, 0, 0, &[], &[]).unwrap()
                }
                UDP => build_udp_raw_ipv6(&spec, 53, dport, b"x").unwrap(),
                _ => unreachable!(),
            }
        }

        #[test]
        #[cfg_attr(miri, ignore = "calls into libpcap")]
        fn ipv6_filter_admits_our_ports_icmpv6_and_extension_headers() {
            let us = Ipv6Addr::from(US6);
            let (base, span) = (40000u16, 10u16);
            for dlt in [1, 0] {
                for (proto, other) in [(Protocol::Tcp, UDP), (Protocol::Udp, TCP)] {
                    let mine = transport(proto).1;
                    let f = Ipv6Addr::reply_filter(us, proto, base, span);
                    let ok = |ip: &[u8]| admits(dlt, &f, ip);
                    let why = format!("{proto:?} on datalink {dlt}: {f}");
                    // Our transport, to each end of our source-port range.
                    assert!(ok(&l4_6(v6(2), US6, mine, base)), "{why}");
                    assert!(ok(&l4_6(v6(2), US6, mine, base + span)), "{why}");
                    // ... and not past either end, nor the other transport.
                    assert!(!ok(&l4_6(v6(2), US6, mine, base - 1)), "{why}");
                    assert!(!ok(&l4_6(v6(2), US6, mine, base + span + 1)), "{why}");
                    assert!(!ok(&l4_6(v6(2), US6, other, base)), "{why}");
                    // Nor to anyone but us (our own probe to the target).
                    assert!(!ok(&l4_6(US6, v6(2), mine, base)), "{why}");
                    // ICMPv6 to us.
                    let err = ipv6(v6(0xfe), US6, 58, &[], &[1, 4, 0, 0, 0, 0, 0, 0]);
                    assert!(ok(&err), "{why}");
                    // A reply behind an extension header, to any port: the walk
                    // decides. Destination options, hop-by-hop, a fragment header.
                    let deep = behind_dstopts(&l4_6(v6(2), US6, mine, 9));
                    assert!(ok(&deep), "{why}");
                    let mut hop = deep.clone();
                    hop[6] = 0;
                    assert!(ok(&hop), "{why}");
                    let mut frag = deep.clone();
                    frag[6] = 44;
                    assert!(ok(&frag), "{why}");
                    // Nothing of the other family, even to our ports.
                    let v4 = build_udp_raw(&Ipv4Spec::new([10, 0, 0, 2], US, 64, 1), 53, base, b"")
                        .unwrap();
                    assert!(!ok(&v4), "{why}");
                }
            }
        }

        /// The IPv4 filter is the one the engine always used.
        #[test]
        #[cfg_attr(miri, ignore = "calls into libpcap")]
        fn ipv4_filter_is_unchanged() {
            let us = Ipv4Addr::from(US);
            assert_eq!(
                Ipv4Addr::reply_filter(us, Protocol::Tcp, 40000, 16),
                "(tcp and dst host 127.0.0.1 and dst portrange 40000-40016) \
                 or (icmp and dst host 127.0.0.1)"
            );
            assert_eq!(
                Ipv4Addr::reply_filter(us, Protocol::Udp, 65530, 16),
                "(udp and dst host 127.0.0.1 and dst portrange 65530-65535) \
                 or (icmp and dst host 127.0.0.1)"
            );
            let f = Ipv4Addr::reply_filter(us, Protocol::Udp, 40000, 16);
            let spec = Ipv4Spec::new([127, 0, 0, 2], US, 64, 1);
            for dlt in [1, 0] {
                assert!(admits(
                    dlt,
                    &f,
                    &build_udp_raw(&spec, 53, 40001, b"").unwrap()
                ));
                assert!(!admits(
                    dlt,
                    &f,
                    &build_udp_raw(&spec, 53, 39999, b"").unwrap()
                ));
                // IPv6 is not admitted by an IPv4 scan's filter.
                assert!(!admits(dlt, &f, &l4_6(v6(2), US6, UDP, 40001)));
            }
        }
    }
}

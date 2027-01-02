//! The privileged OS-detection driver — the I/O half of `os_scan_ipv4`.
//!
//! Everything this module decides has already been ported as a pure function: the probes
//! come from [`nmap_core::osprobe::build`], replies are attributed by
//! [`nmap_core::osprobe::demux`], the fingerprint is assembled by
//! [`nmap_core::osprobe::assemble`], scored by [`nmap_core::osdb::score`], and the round
//! policy lives in [`nmap_core::osscan`]. What is left here is *sending and waiting*.
//! **No `unsafe`** — the raw socket and capture handles are already safe abstractions.
//!
//! ## Why this is not a [`crate::group::RawScanKind`]
//!
//! The M4 group engine looked like the obvious host, but it is *port-keyed* throughout:
//! its scheduler walks a port list, `next_probe()` yields a `(port, tryno)` pair,
//! outstanding probes are keyed by that pair, and a finished port produces a
//! `(PortState, Reason)`. OS detection matches none of that — it sends 23 **heterogeneous**
//! probes at one or two ports and produces replies for thirteen different extractors, not
//! port states.
//!
//! More decisively, the two want opposite pacing. A congestion window exists to send as
//! fast as the network allows; the six `SEQ` probes must instead be sent **no faster than
//! one per 100 ms** ([`SEQ_PROBE_DELAY`]), because `makeTSeqFP` derives the ISN rate and
//! timestamp frequency from the actual elapsed send times. Firing them as fast as a window
//! permitted would not merely be impolite — it would corrupt the fingerprint, and
//! [`nmap_core::osscan::submission_reason`] would then reject the result via
//! `max_timing_ratio`. So this driver reuses the layer below the engine — [`AsyncCapture`],
//! [`RawSender`] and the timeout math — with its own schedule.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use nmap_core::congestion::{PerfVars, TimingVals};
use nmap_core::headers::tcp::{TH_ACK, TH_RST, TH_SYN};
use nmap_core::ipid::get_ipid_sequence_16;
use nmap_core::osdb::model::{FingerPrint, FingerPrintDb, TestId};
use nmap_core::osdb::score::{match_fingerprint, MatchResults, GUESS_THRESHOLD};
use nmap_core::osprobe::assemble::{
    assemble, IeReplies, Observation, Responses, TcpProbeReply, NUM_T_PROBES,
};
use nmap_core::osprobe::build::{build_probe, OsProbe, ProbeParams, RoundNumbers, NUM_SEQ_SAMPLES};
use nmap_core::osprobe::demux::{demux, tcp_timestamp, Demuxed, ProbeReply};
use nmap_core::osprobe::icmpreply::U1Sent;
use nmap_core::osprobe::seq::{analyze_seq, estimate_uptime, SeqInputs, SeqReply, TsClass, Uptime};
use nmap_core::osprobe::tcpreply::ProbeContext;
use nmap_core::osscan::{
    best_round, rest_after, rounds_allowed, submission_reason, HostFacts, Round, SeqReport,
    SubmissionInputs,
};
use nmap_core::timing::{TimeoutInfo, TimingParams, TimingTemplate};

use crate::capture::{AsyncCapture, PacketSource};
use crate::rawio::RawSender;

/// Minimum spacing between the six `SEQ` probes, from the C's `OS_SEQ_PROBE_DELAY`.
///
/// This is a floor, not a target: `hostSeqSendOK` refuses to send before it elapses. The
/// ISN-rate and timestamp-frequency analysis is computed from the real send times, so
/// sending faster produces a *wrong* fingerprint rather than a faster one.
pub const SEQ_PROBE_DELAY: Duration = Duration::from_millis(100);
/// Minimum spacing between any two probes to a host, from the C's `OS_PROBE_DELAY`.
pub const PROBE_DELAY: Duration = Duration::from_millis(25);
/// The ideal total span of the six `SEQ` probes — five gaps of [`SEQ_PROBE_DELAY`].
/// `timingRatio` is the observed span divided by this.
pub const IDEAL_SEQ_SPAN: Duration = Duration::from_millis(500);

/// How often a probe after the `SEQ` six is sent again while it gets no answer
/// (`updateActiveTUIProbes`, `osscan2.cc:1511`).
const RESENDS: u8 = 3;
/// Capture backlog.
const CAPTURE_CAPACITY: usize = 2048;

/// One round's raw outcome, before it is turned into a fingerprint.
#[derive(Debug, Clone, Default)]
pub struct RoundCapture {
    /// Replies collected, keyed by the probe each answers.
    pub replies: HashMap<OsProbe, ProbeReply>,
    /// The IP ID of each of those replies.
    pub ip_ids: HashMap<OsProbe, u16>,
    /// What the timestamps of the `SEQ` replies come to so far.
    pub ts_class: TsClass,
    /// When each `SEQ` probe was sent, by its number, in microseconds since the scan of
    /// the host began. One the system refused is in too, as in the C
    /// (`osscan2.cc:1757`), so that the others keep their places.
    pub seq_send_times: Vec<u64>,
    /// Observed span of the six `SEQ` probes, for `timingRatio`.
    pub seq_span: Option<Duration>,
    /// Probes that could not be sent at all.
    pub unsent: Vec<OsProbe>,
    /// The scan delay the probes kept, in milliseconds. Past a second the `SEQ` analysis
    /// says nothing of the ISNs (`osscan2.cc:2333`).
    pub scan_delay_ms: u64,
    /// Whether the target is this machine, which is not to be told from the probes'
    /// source: under `-S` that can be any address, and `127.0.0.2` is ours too.
    pub is_localhost: bool,
}

/// How fast the probes to one host may go, and how long their answers are waited for: the
/// C's `sendDelayMs`, `lastProbeSent`, `to` and `timing`. One serves all the rounds, so
/// that the first probe of a round keeps its distance from the last one of the round
/// before, and what was learnt of the host is kept.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// `--scan-delay`, or that of `-T0` to `-T2`, in milliseconds.
    scan_delay_ms: u64,
    /// When the scan of the host began.
    began: Instant,
    /// When the last probe left; before the first, when the scan of the host began
    /// (`osscan2.cc:1001`).
    last_sent: Instant,
    /// The bounds on the time an answer may take.
    params: TimingParams,
    /// What the answers so far say of it, those to the port scan too.
    to: TimeoutInfo,
    /// How many probes may be out at once.
    perf: PerfVars,
    window: TimingVals,
    /// When the window was last cut for a probe that was lost.
    last_drop: Instant,
}

impl Pace {
    /// A pace that keeps `scan_delay_ms`, counted from now, and goes by the timing options
    /// and by what the port scan measured of the host, `rtt`.
    #[must_use]
    pub fn new(
        scan_delay_ms: u64,
        params: TimingParams,
        template: TimingTemplate,
        rtt: Option<TimeoutInfo>,
    ) -> Self {
        let now = Instant::now();
        let perf = PerfVars::new(template, params.min_parallelism, params.max_parallelism);
        Pace {
            scan_delay_ms,
            began: now,
            last_sent: now,
            params,
            to: rtt.unwrap_or_else(|| TimeoutInfo::new(&params)),
            perf,
            window: TimingVals::new_host(&perf),
            last_drop: now,
        }
    }

    /// The least time between `probe` and the one before it. A longer scan delay is kept
    /// even between the `SEQ` probes, though it spoils their analysis
    /// (`osscan2.cc:1616-1620`).
    fn gap(&self, probe: OsProbe) -> Duration {
        let least = if matches!(probe, OsProbe::Seq(_)) {
            SEQ_PROBE_DELAY
        } else {
            PROBE_DELAY
        };
        least.max(Duration::from_millis(self.scan_delay_ms))
    }

    /// How long an answer is waited for (`timeProbeTimeout`, `osscan2.cc:1669`), and never
    /// less than the scan delay: the next probe has to hold off for that long anyway, and
    /// the C reads until then.
    fn timeout(&self) -> Duration {
        Duration::from_micros(u64::try_from(self.to.timeout).unwrap_or(0))
            .max(Duration::from_millis(self.scan_delay_ms))
    }

    /// Whether another probe may go while `out` are unanswered (`osscan2.cc:1554`).
    fn has_room(&self, out: usize) -> bool {
        let out = u32::try_from(out).unwrap_or(u32::MAX);
        self.window.cwnd >= f64::from(out) + 0.5
    }

    /// The answer to `probe` has come just now.
    fn took(&mut self, probe: &InFlight) {
        let took = i64::try_from(probe.sent.elapsed().as_micros()).unwrap_or(i64::MAX);
        self.to.adjust(took, &self.params);
    }

    /// `probe` has been answered, with `out` of them unanswered until now
    /// (`HostOsScan::adjust_times`, `osscan2.cc:1286`).
    fn answered(&mut self, probe: &InFlight, out: usize) {
        self.took(probe);
        self.window.num_replies_expected = self.window.num_replies_expected.saturating_add(1);
        self.window.num_updates = self.window.num_updates.saturating_add(1);
        // That it took another try says that one was lost.
        if probe.resends > 0 && probe.sent > self.last_drop {
            let out = u32::try_from(out).unwrap_or(u32::MAX);
            self.window.drop(out, &self.perf);
            self.last_drop = Instant::now();
        }
        self.window.ack(&self.perf, 1.0);
    }
}

/// A probe that waits to be answered, or to be sent.
#[derive(Debug, Clone, Copy)]
struct InFlight {
    probe: OsProbe,
    /// How often it has been sent again.
    resends: u8,
    /// When it was last sent. Of no meaning before that.
    sent: Instant,
}

/// The probes of a round that are not done with: the C's `probesToSend` and `probesActive`.
#[derive(Debug, Default)]
struct Battery {
    to_send: VecDeque<InFlight>,
    out: Vec<InFlight>,
    /// Those no answer is waited for any more. One may come yet.
    given_up: Vec<InFlight>,
}

impl Battery {
    /// Put `probes` in line.
    fn add(&mut self, probes: impl IntoIterator<Item = OsProbe>) {
        let sent = Instant::now();
        self.to_send
            .extend(probes.into_iter().map(|probe| InFlight {
                probe,
                resends: 0,
                sent,
            }));
    }

    /// Give up on the answers that are overdue. But for the `SEQ` probes, which are of use
    /// only at their own time, the probes go to the end of the line to be sent again.
    fn expire(&mut self, timeout: Duration) {
        let (late, out) = self
            .out
            .iter()
            .partition::<Vec<InFlight>, _>(|p| p.sent.elapsed() > timeout);
        self.out = out;
        for mut p in late {
            if !matches!(p.probe, OsProbe::Seq(_)) && p.resends < RESENDS {
                p.resends = p.resends.saturating_add(1);
                self.to_send.push_back(p);
            } else {
                self.given_up.push(p);
            }
        }
    }

    /// File `frame` if it is an answer, and be done with the probes it serves for. The C
    /// goes on sending an `OPS` or `T1` that a late `SEQ` reply has served for in the
    /// meantime, to no use.
    fn receive(
        &mut self,
        frame: &[u8],
        eth_included: bool,
        params: &ProbeParams,
        pace: &mut Pace,
        round: &mut RoundCapture,
    ) {
        let known = record(round, frame, eth_included, params);
        if let Some(probe) = known {
            let is_it = |p: &&InFlight| p.probe == probe;
            if let Some(p) = self.out.iter().find(is_it) {
                pace.answered(p, self.out.len());
            } else if let Some(p) = self.given_up.iter().find(is_it) {
                // Too late for the C (`osscan2.cc:2000`), and so for us, unless there is
                // nothing else to go by: of the host discovery and the other hosts of a
                // group, which the C has too, we know nothing. Sent once, a `SEQ` probe
                // leaves no doubt which try this answers.
                if p.resends == 0 && pace.to.srtt < 0 {
                    pace.took(p);
                }
            }
            // By then other packets may have moved the counter on (`osscan2.cc:1983`).
            let mut all = self.out.iter().chain(&self.to_send).chain(&self.given_up);
            if matches!(probe, OsProbe::Ie(_)) && all.any(|p| is_it(&p) && p.resends > 0) {
                round.ip_ids.remove(&probe);
            }
            // The system may have refused a later try than the one answered.
            round.unsent.retain(|p| *p != probe);
        }
        self.drop_answered(round);
    }

    fn drop_answered(&mut self, round: &RoundCapture) {
        let open = |p: &InFlight| !round.replies.contains_key(&p.probe);
        self.out.retain(open);
        self.to_send.retain(open);
    }
}

impl RoundCapture {
    /// The IP IDs of the replies to `probes`, in that order, whatever order they came in.
    fn ip_ids_of(&self, probes: impl IntoIterator<Item = OsProbe>) -> Vec<u16> {
        probes
            .into_iter()
            .filter_map(|p| self.ip_ids.get(&p).copied())
            .collect()
    }

    /// The C's `timingRatio()`: how much longer the `SEQ` probes actually took than they
    /// should have. Far from 1.0 means the ISN analysis cannot be trusted.
    ///
    /// Returns 0.0 when the probes were never sent, matching the C's early return when
    /// there is no open TCP port.
    #[must_use]
    pub fn timing_ratio(&self) -> f64 {
        match self.seq_span {
            Some(span) => span.as_secs_f64() / IDEAL_SEQ_SPAN.as_secs_f64(),
            None => 0.0,
        }
    }
}

/// The `SEQ` analysis inputs for one round.
///
/// Shared by [`to_responses`] (which feeds the fingerprint) and [`seq_report`] (which
/// feeds the `-O` report), so the two can never disagree about what was observed.
#[must_use]
pub fn seq_inputs(capture: &RoundCapture) -> SeqInputs {
    // The SEQ samples, in probe order. A missing reply leaves a hole rather than shifting
    // the others, because the analysis reads the gaps between consecutive samples.
    let replies = (0..NUM_SEQ_SAMPLES)
        .map(|i| {
            let Some(ProbeReply::Tcp(t)) = capture.replies.get(&OsProbe::Seq(i)) else {
                return None;
            };
            Some(SeqReply {
                isn: t.seq,
                ip_id: 0,
                timestamp: tcp_timestamp(&t.segment).unwrap_or(0),
                sent_usec: capture.seq_send_times.get(usize::from(i)).copied()?,
            })
        })
        .collect();

    SeqInputs {
        replies,
        // Each counter is sampled by its own probes alone (`osscan2.cc:1921`, `:1964`,
        // `:1984`): stacks commonly keep different ones for open-port TCP, closed-port TCP
        // and ICMP, and comparing them is what `CI`, `II` and `SS` do.
        tcp_ipids: capture.ip_ids_of((0..NUM_SEQ_SAMPLES).map(OsProbe::Seq)),
        closed_tcp_ipids: capture.ip_ids_of((5..=7).map(OsProbe::T)),
        icmp_ipids: capture.ip_ids_of((0..2).map(OsProbe::Ie)),
        ts_class: capture.ts_class,
        // The target alone decides, as in the C (`osscan2.cc:2423`).
        is_localhost: capture.is_localhost,
        scan_delay_ms: capture.scan_delay_ms,
    }
}

/// The sequence-prediction facts `-O` reports, plus the uptime inferred from the
/// timestamp clock.
///
/// The C keeps these on the target (`currenths->seq`) as a side effect of building the
/// fingerprint; here they are derived explicitly from the same inputs.
///
/// `scan_epoch` is the wall-clock second the scan started, supplied by the caller. The
/// driver deliberately reads **no clock of its own**: `SystemTime::now()` is exactly the
/// impurity `estimate_uptime` takes a parameter to avoid, and calling it here made every
/// driver test unrunnable under Miri, whose isolation refuses a host clock. Passing it in
/// keeps the round deterministic and the tests real. The boot time is counted back from
/// when the first `SEQ` probe to get an answer left, as in the C (`osscan2.cc:2309-2315`,
/// `:2511`): with a scan delay that can be hours after the scan started.
#[must_use]
pub fn seq_report(capture: &RoundCapture, scan_epoch: Option<i64>) -> (SeqReport, Option<Uptime>) {
    let inputs = seq_inputs(capture);
    let analysis = analyze_seq(&inputs);
    let samples: Vec<&SeqReply> = inputs.replies.iter().flatten().collect();

    let report = SeqReport {
        // The C's `si.responses`: how many of the six SEQ probes were answered. Both
        // sequence gates and all three value lists are bounded by it.
        responses: analysis.responses,
        seqs: samples.iter().map(|r| r.isn).collect(),
        ipids: inputs.tcp_ipids.clone(),
        timestamps: samples.iter().map(|r| r.timestamp).collect(),
        // `si.index` is the same number the `SP` attribute hex-encodes.
        index: analysis.sp_index.unwrap_or(0),
        ipid_class: get_ipid_sequence_16(
            &inputs
                .tcp_ipids
                .iter()
                .map(|v| u32::from(*v))
                .collect::<Vec<u32>>(),
            inputs.is_localhost,
        ),
        ts_class: analysis.ts_sequence,
    };

    // Without a wall-clock anchor there is nothing to date a boot against.
    let uptime = scan_epoch.and_then(|epoch| {
        let waited = samples.first()?.sent_usec / 1_000_000;
        let first_probe = epoch.saturating_add(i64::try_from(waited).ok()?);
        estimate_uptime(&inputs, first_probe)
    });
    (report, uptime)
}

/// Turn a round's captured replies into the structure the assembler consumes.
#[must_use]
pub fn to_responses(capture: &RoundCapture, params: &ProbeParams, ctx: ProbeContext) -> Responses {
    let tcp_of = |probe: OsProbe| match capture.replies.get(&probe) {
        Some(ProbeReply::Tcp(t)) => Some(t.clone()),
        _ => None,
    };

    let ie = match (
        capture.replies.get(&OsProbe::Ie(0)),
        capture.replies.get(&OsProbe::Ie(1)),
    ) {
        // `DFI` and `CD` are comparisons, so one echo reply carries no `IE` evidence.
        (Some(ProbeReply::Echo(a)), Some(ProbeReply::Echo(b))) => Some(IeReplies {
            probe0: *a,
            probe1: *b,
            t_ttl: b.ttl,
        }),
        _ => None,
    };

    let u1 = match capture.replies.get(&OsProbe::U1) {
        Some(ProbeReply::UdpError(u)) => Some(u.clone()),
        _ => None,
    };

    Responses {
        seq: seq_inputs(capture),
        ops: (0..NUM_SEQ_SAMPLES)
            .map(|i| tcp_of(OsProbe::Ops(i)).map(|t| t.segment))
            .collect(),
        win: (0..NUM_SEQ_SAMPLES)
            .map(|i| tcp_of(OsProbe::Ops(i)).map(|t| t.window))
            .collect(),
        ecn: tcp_of(OsProbe::Ecn),
        t: (1..=u8::try_from(NUM_T_PROBES).unwrap_or(7))
            .map(|n| {
                tcp_of(OsProbe::T(n)).map(|reply| TcpProbeReply {
                    reply,
                    ctx: ProbeContext {
                        sent_seq: ctx.sent_seq,
                        sent_ack: ctx.sent_ack,
                    },
                })
            })
            .collect(),
        u1,
        u1_sent: Some(U1Sent {
            sport: params.udp_port_base,
            dport: params.closed_udp_port.unwrap_or(0),
            udp_checksum: udp_checksum_of_probe(params),
            ttl: params.udp_ttl,
        }),
        ie,
        open_tcp_port: params.open_tcp_port,
        closed_tcp_port: params.closed_tcp_port,
    }
}

/// The UDP checksum the `U1` probe actually carried.
///
/// `RUCK` compares the quoted checksum against *this exact value*, so it is read back out
/// of the packet we built rather than recomputed — a target that alters the datagram and
/// recomputes a fresh valid checksum must still be caught.
fn udp_checksum_of_probe(params: &ProbeParams) -> u16 {
    build_probe(OsProbe::U1, params)
        .ok()
        .and_then(|pkt| {
            let ihl = usize::from(*pkt.first()? & 0x0f).checked_mul(4)?;
            let off = ihl.checked_add(6)?;
            Some(u16::from_be_bytes([
                *pkt.get(off)?,
                *pkt.get(off.checked_add(1)?)?,
            ]))
        })
        .unwrap_or(0)
}

/// Run one round of the probe battery against a host and collect what comes back.
///
/// The `SEQ` probes go first, and their replies are waited for; then the rest, without the
/// `OPS` and `T1` those replies have served for (`buildTUIProbeList`). Of those, one that
/// gets no answer in time is sent again, up to [`RESENDS`] times, with the headers of
/// `fresh`. Each goes no sooner after the one before than `pace` allows. The round is over
/// when every probe has been answered or given up, whatever else the target sends: it could
/// hold the scan up for as long as it liked.
pub async fn run_round<S, P, R>(
    sender: &mut S,
    source: P,
    params: &ProbeParams,
    eth_included: bool,
    pace: &mut Pace,
    fresh: &mut R,
) -> RoundCapture
where
    S: RawSender,
    P: PacketSource,
    R: FnMut() -> RoundNumbers,
{
    let mut capture = AsyncCapture::spawn(source, CAPTURE_CAPACITY);
    let mut out = RoundCapture {
        scan_delay_ms: pace.scan_delay_ms,
        ..RoundCapture::default()
    };

    let mut first_seq = None;
    let mut last_seq = None::<Instant>;
    let mut capture_ended = false;
    let is_seq = |p: &OsProbe| matches!(p, OsProbe::Seq(_));
    let (seq, rest): (Vec<_>, Vec<_>) = OsProbe::all().into_iter().partition(is_seq);
    let mut battery = Battery::default();
    for part in [seq, rest] {
        battery.add(part);
        // What the `SEQ` replies left nothing to ask for.
        battery.drop_answered(&out);
        // One with no port to go to is not sent, so nothing waits for it.
        battery.to_send.retain(|p| {
            let can_go = build_probe(p.probe, params).is_ok();
            if !can_go {
                out.unsent.push(p.probe);
            }
            can_go
        });
        loop {
            // What has come counts, however late we get to it; but a target that sends
            // without end is not read without end.
            for _ in 0..CAPTURE_CAPACITY {
                let Some(frame) = capture.try_recv() else {
                    break;
                };
                battery.receive(&frame.data, eth_included, params, pace, &mut out);
            }
            battery.expire(pace.timeout());
            if capture_ended {
                // No answer can come, so none is waited for.
                battery.out.clear();
            }

            // Wait until the gap has passed *since the previous probe left*, not for the gap
            // on top of however long the work in between took. The C gates on exactly this
            // (`hostSeqSendOK`, `hostSendOK`: `now - lastProbeSent`). A flat sleep would make
            // every interval overshoot, which inflates `timingRatio` — and a ratio above 1.4
            // makes the run reject its own fingerprint as untrustworthy.
            //
            // Replies are read meanwhile, so that a long delay cannot lose them to a full
            // channel.
            let next = battery.to_send.front().copied();
            let next = next.filter(|_| pace.has_room(battery.out.len()));
            let remaining = if let Some(next) = next {
                let gap = pace.gap(next.probe);
                let remaining = gap.saturating_sub(pace.last_sent.elapsed());
                if remaining.is_zero() {
                    battery.to_send.pop_front();
                    let sent_at = Instant::now();
                    pace.last_sent = sent_at;
                    if is_seq(&next.probe) {
                        // Recorded because the ISN-rate analysis divides by the real elapsed
                        // intervals, not the intended ones.
                        let since = sent_at.duration_since(pace.began).as_micros();
                        out.seq_send_times
                            .push(u64::try_from(since).unwrap_or(u64::MAX));
                        first_seq.get_or_insert(sent_at);
                        last_seq = Some(sent_at);
                    }
                    // One the system refused counts as sent, as in the C, and is tried again.
                    out.unsent.retain(|p| *p != next.probe);
                    let headers = if next.resends > 0 {
                        fresh().headers
                    } else {
                        params.headers
                    };
                    let with = ProbeParams {
                        headers,
                        ..params.clone()
                    };
                    let sent = build_probe(next.probe, &with).map(|pkt| sender.send(&pkt));
                    if !matches!(sent, Ok(Ok(_))) {
                        out.unsent.push(next.probe);
                    }
                    battery.out.push(InFlight {
                        sent: sent_at,
                        ..next
                    });
                    continue;
                }
                remaining
            } else if let Some(first) = battery.out.iter().map(|p| p.sent).min() {
                // Past it, not up to it: an answer is overdue only then.
                let remaining = pace.timeout().saturating_sub(first.elapsed());
                remaining.saturating_add(Duration::from_millis(1))
            } else {
                break;
            };
            match tokio::time::timeout(remaining, capture.recv()).await {
                Ok(Some(frame)) => {
                    battery.receive(&frame.data, eth_included, params, pace, &mut out);
                }
                // There is nothing to read, but the gap still holds.
                Ok(None) => {
                    capture_ended = true;
                    if next.is_some() {
                        tokio::time::sleep(remaining).await;
                    }
                }
                Err(_) => {}
            }
        }
    }
    if let (Some(a), Some(b)) = (first_seq, last_seq) {
        out.seq_span = Some(b.duration_since(a));
    }
    capture.stop();
    out
}

/// Attribute one frame and file it under the probe it answers, and say which that is. The
/// first answer to each is filed, and no other.
fn record(
    out: &mut RoundCapture,
    frame: &[u8],
    eth_included: bool,
    params: &ProbeParams,
) -> Option<OsProbe> {
    let Demuxed {
        probe,
        reply,
        ip_id,
    } = demux(frame, eth_included, params)?;

    // Any reply to a `SEQ` probe, a reset too, serves for the `OPS` and `WIN` of its number,
    // and one to the first for `T1` (`osscan2.cc:1929-1935`).
    if let OsProbe::Seq(i) = probe {
        let first = (i == 0).then_some(OsProbe::T(1));
        for test in [Some(OsProbe::Ops(i)), first].into_iter().flatten() {
            out.replies.entry(test).or_insert_with(|| reply.clone());
        }
    }

    // Only a SYN/ACK answers a `SEQ` probe. The C passes over a reset (`processTSeqResp`),
    // so that a SYN/ACK behind it still counts.
    if let (OsProbe::Seq(_), ProbeReply::Tcp(t)) = (probe, &reply) {
        if t.flags & (TH_RST | TH_SYN | TH_ACK) != TH_SYN | TH_ACK {
            return None;
        }
    }

    // First reply wins: a retransmission or a duplicate must not overwrite the sample the
    // timing analysis was measured against, nor add a second one of a counter.
    if let Entry::Vacant(slot) = out.replies.entry(probe) {
        if let (OsProbe::Seq(_), ProbeReply::Tcp(t)) = (probe, &reply) {
            out.ts_class = out.ts_class.after(tcp_timestamp(&t.segment));
        }
        slot.insert(reply);
        out.ip_ids.insert(probe, ip_id);
        return Some(probe);
    }
    None
}

/// Run one round and assemble the observed fingerprint. `is_localhost` says that the
/// target is this machine.
pub async fn scan_host<S, P, R>(
    sender: &mut S,
    source: P,
    params: &ProbeParams,
    eth_included: bool,
    is_localhost: bool,
    pace: &mut Pace,
    fresh: &mut R,
) -> (Observation, RoundCapture)
where
    S: RawSender,
    P: PacketSource,
    R: FnMut() -> RoundNumbers,
{
    let capture = RoundCapture {
        is_localhost,
        ..run_round(sender, source, params, eth_included, pace, fresh).await
    };
    let ctx = ProbeContext {
        sent_seq: params.tcp_seq_base,
        sent_ack: params.tcp_ack,
    };
    let responses = to_responses(&capture, params, ctx);
    (assemble(&responses), capture)
}

/// Maximum OS-detection rounds, from the C's `o.maxOSTries()` default.
pub const MAX_OS_TRIES: usize = 5;

/// One host's finished OS detection.
#[derive(Debug, Clone)]
pub struct OsScanResult {
    /// The round whose matches are reported. The fingerprint is that of all rounds
    /// ([`nmap_core::osdb::model::merge_tests`]).
    pub best: usize,
    /// Every round's observation, in order.
    pub rounds: Vec<Observation>,
    /// Every round's match results, aligned with `rounds`.
    pub matches: Vec<MatchResults>,
    /// Every round's sequence-prediction facts, aligned with `rounds`.
    pub seq: Vec<SeqReport>,
    /// Every round's inferred uptime, aligned with `rounds`. `None` where the target's
    /// timestamps could not date a boot.
    pub uptime: Vec<Option<Uptime>>,
    /// What decides whether the fingerprint is fit to submit, after the last round.
    /// `incomplete` is left false: 7.94 sets it for IPv6 alone, so it must not cut the
    /// rounds short. The report adds it from `unsent`.
    pub submission: SubmissionInputs,
    /// Probes that could not be sent in the last round attempted.
    pub unsent: Vec<OsProbe>,
}

impl OsScanResult {
    /// The fingerprint of every round, which are reported as one
    /// ([`nmap_core::osdb::model::merge_tests`]).
    #[must_use]
    pub fn fingerprints(&self) -> Vec<&FingerPrint> {
        self.rounds.iter().map(|o| &o.fingerprint).collect()
    }
    /// The sequence-prediction facts to report: the last round's, whichever one matched best
    /// (`osscan2.cc:822`, `:864`).
    #[must_use]
    pub fn last_seq(&self) -> Option<&SeqReport> {
        self.seq.last()
    }
    /// The uptime to report, the last round's too.
    #[must_use]
    pub fn last_uptime(&self) -> Option<Uptime> {
        self.uptime.last().copied().flatten()
    }
    /// The reported round's match results.
    #[must_use]
    pub fn best_matches(&self) -> Option<&MatchResults> {
        self.matches.get(self.best)
    }
}

/// What an OS scan of one host goes by, beyond the probes themselves.
#[derive(Debug, Clone, Copy)]
pub struct OsScanRules {
    /// `--max-os-tries`.
    pub max_tries: usize,
    /// What is known before the first round of whether the fingerprint will be fit to
    /// submit: the timing options and the ports found. The rounds fill in the rest. Its
    /// scan delay is also the one the probes keep.
    pub submission: SubmissionInputs,
    /// The timing options, for how long an answer is waited for and how many probes may
    /// wait for one at once.
    pub timing: TimingParams,
    /// What the port scan measured of how long the host takes to answer
    /// ([`nmap_core::model::Host::rtt`]).
    pub rtt: Option<TimeoutInfo>,
    /// What we know of the host ourselves: its distance, and whether it is this machine,
    /// by which its IP IDs are read too.
    pub host: HostFacts,
    /// `--ttl`, for the TCP and ICMP probes; `U1` keeps its own. [`os_scan_host`] gives it to
    /// the probes, and [`scan_host_rounds`] takes them as they are.
    pub ttl: Option<u8>,
    /// `-S`: the source of every probe, and where the answers are looked for, in place of
    /// the address the target is routed from. For [`os_scan_host`] too.
    pub source: Option<Ipv4Addr>,
}

/// Run OS detection against one host, retrying until it matches or the tries run out.
///
/// Ports the loop in `os_scan_ipv4`: each round sends the battery afresh, because a
/// probe dropped in one round may be answered in the next. A round that scores a **perfect
/// match** ends the scan (`endRound`'s completion test), and a fingerprint not fit to
/// submit gets two rounds at most (`expireUnmatchedHosts`); otherwise the best round
/// across all attempts is reported (`findBestFPs`). These decisions live in
/// [`nmap_core::osscan`] and are called here rather than re-derived.
///
/// `params` are those of the first round, and every later one has ports and numbers of its
/// own, the latter from `fresh` ([`ProbeParams::next_round`]).
///
/// `open_source` is called once per round, with the round's parameters, to obtain a fresh
/// capture — a round consumes its capture, so it cannot be shared. Whether its frames carry an Ethernet header is the
/// capture's to say ([`PacketSource::eth_included`]): `lo0` on FreeBSD does not.
pub async fn scan_host_rounds<S, P, F, R>(
    sender: &mut S,
    mut open_source: F,
    mut params: ProbeParams,
    mut fresh: R,
    db: &FingerPrintDb,
    rules: &OsScanRules,
    scan_epoch: Option<i64>,
) -> OsScanResult
where
    S: RawSender,
    P: PacketSource,
    F: FnMut(&ProbeParams) -> std::io::Result<P>,
    R: FnMut() -> RoundNumbers,
{
    let mut rounds: Vec<Observation> = Vec::new();
    let mut matches: Vec<MatchResults> = Vec::new();
    let mut seq: Vec<SeqReport> = Vec::new();
    let mut uptime: Vec<Option<Uptime>> = Vec::new();
    let mut policy_rounds: Vec<Round> = Vec::new();
    let mut submission = rules.submission;
    let mut unsent = Vec::new();
    let template = TimingTemplate::from_level(rules.submission.timing_level);
    let template = template.unwrap_or(TimingTemplate::Normal);
    let mut pace = Pace::new(
        rules.submission.scan_delay_ms,
        rules.timing,
        template,
        rules.rtt,
    );

    loop {
        let Ok(source) = open_source(&params) else {
            break;
        };
        let eth_included = source.eth_included();
        let (observation, capture) = scan_host(
            sender,
            source,
            &params,
            eth_included,
            rules.host.is_localhost,
            &mut pace,
            &mut fresh,
        )
        .await;

        let u1 = observation.fingerprint.test(TestId::U1);
        submission.learn(
            rules.host,
            observation.distance,
            capture.timing_ratio(),
            u1.and_then(|t| t.get("R")) == Some("Y"),
        );
        unsent = capture.unsent.clone();

        let result = match_fingerprint(&observation.fingerprint, db, GUESS_THRESHOLD);
        let round = Round {
            fingerprint: observation.fingerprint.clone(),
            matches: result.clone(),
        };
        let conclusive = round.is_conclusive();

        let (round_seq, round_uptime) = seq_report(&capture, scan_epoch);
        seq.push(round_seq);
        uptime.push(round_uptime);

        rounds.push(observation);
        matches.push(result);
        policy_rounds.push(round);

        // A perfect match ends the scan; retrying could only find the same answer again.
        let unfit = submission_reason(&submission);
        if conclusive || rounds.len() >= rounds_allowed(rules.max_tries, unfit.as_deref()) {
            break;
        }
        tokio::time::sleep(rest_after(rounds.len())).await;
        params = params.next_round(fresh());
    }

    let best = best_round(&policy_rounds).unwrap_or(0);
    OsScanResult {
        best,
        rounds,
        matches,
        seq,
        uptime,
        submission,
        unsent,
    }
}

/// Run OS detection against one already-scanned host, end to end.
///
/// Resolves the route, picks the probe ports from the scan's own results, opens a fresh
/// capture per round, and returns the observations with everything
/// [`nmap_core::osscan::render`] needs. `rules.submission` need not say which ports were
/// found: that is filled in here.
///
/// # Errors
/// Returns `PermissionDenied` without raw-socket privilege, or another OS error if the
/// route cannot be resolved or the capture cannot be opened.
#[cfg(feature = "pcap")]
pub async fn os_scan_host(
    target: std::net::Ipv4Addr,
    ports: &[nmap_core::model::Port],
    db: &FingerPrintDb,
    mut rules: OsScanRules,
) -> std::io::Result<(OsScanResult, nmap_core::osscan::ProbePorts)> {
    use crate::capture::pcap_source::PcapSource;
    use crate::rawio::RawIpv4Sender;
    use crate::route::route_for;
    use nmap_core::osprobe::build::{port_base, udp_ttl_at, ProbeHeader};
    use nmap_core::osscan::select_probe_ports;

    let mut sender = RawIpv4Sender::new()?;
    let route = route_for(target)?.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no route to target")
    })?;

    // The probe ports come from what the scan actually found, not from a guess, wherever
    // the scan found anything usable.
    let selected = select_probe_ports(ports, rand_u32());
    rules.submission.found(&selected);
    let fresh = || RoundNumbers {
        tcp_seq_base: rand_u32(),
        tcp_ack: rand_u32(),
        icmp_echo_id: u16::try_from(rand_u32() & 0xffff).unwrap_or(0x1234),
        udp_ttl: udp_ttl_at(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        ),
        headers: std::array::from_fn(|_| ProbeHeader::draw(rand_u32(), rules.ttl)),
    };
    let first = fresh();
    let params = ProbeParams {
        src: rules.source.unwrap_or(route.src).octets(),
        dst: target.octets(),
        headers: first.headers,
        udp_ttl: first.udp_ttl,
        tcp_port_base: port_base(rand_u32()),
        udp_port_base: port_base(rand_u32()),
        tcp_seq_base: first.tcp_seq_base,
        tcp_ack: first.tcp_ack,
        icmp_echo_id: first.icmp_echo_id,
        icmp_echo_seq: nmap_core::osprobe::build::ICMP_ECHO_SEQ,
        open_tcp_port: selected.open_tcp,
        closed_tcp_port: selected.closed_tcp,
        closed_udp_port: selected.closed_udp,
    };

    let iface = route.iface.clone();
    // The one clock read on this path, taken here rather than inside the round so the
    // driver itself stays deterministic and Miri-testable.
    let scan_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok());
    let result = scan_host_rounds(
        &mut sender,
        // Promiscuous under `-S`, as in the C (`osscan2.cc:411`): the answers go to whoever
        // owns that address.
        |params: &ProbeParams| {
            let filter = bpf_filter(params);
            PcapSource::open_with(&iface, 65535, 100, Some(&filter), rules.source.is_some())
        },
        params,
        fresh,
        db,
        &rules,
        scan_epoch,
    )
    .await;
    Ok((result, selected))
}

/// A scan-scoped random value. The probe identifiers must be unpredictable to a target
/// that would otherwise recognise and special-case our battery.
#[cfg(feature = "pcap")]
fn rand_u32() -> u32 {
    crate::route::random_scan_keys().0
}

/// Convenience: the target address a [`ProbeParams`] points at.
#[must_use]
pub fn target_of(params: &ProbeParams) -> Ipv4Addr {
    Ipv4Addr::from(params.dst)
}

/// Which source ports the battery will use, for building a capture filter.
#[must_use]
pub fn bpf_filter(params: &ProbeParams) -> String {
    let src = Ipv4Addr::from(params.src);
    let dst = Ipv4Addr::from(params.dst);
    let lo = params.tcp_port_base;
    let hi = lo.wrapping_add(19);
    format!("src host {dst} and dst host {src} and (icmp or (tcp and dst portrange {lo}-{hi}))")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rawio::MockSender;
    use nmap_core::osdb::model::TestId;
    use nmap_core::osprobe::build::{ProbeHeader, ICMP_ECHO_SEQ, PROBE_COUNT};
    use std::io;
    use std::sync::{Arc, Mutex};

    fn params() -> ProbeParams {
        ProbeParams {
            src: [10, 0, 0, 1],
            dst: [10, 0, 0, 2],
            headers: [ProbeHeader {
                ttl: 64,
                ip_id: 0x1111,
            }; PROBE_COUNT],
            udp_ttl: 57,
            tcp_port_base: 40000,
            udp_port_base: 44444,
            tcp_seq_base: 0x1000_0000,
            tcp_ack: 0,
            icmp_echo_id: 0x1234,
            icmp_echo_seq: ICMP_ECHO_SEQ,
            open_tcp_port: Some(22),
            closed_tcp_port: Some(1),
            closed_udp_port: Some(65000),
        }
    }

    /// The numbers of every round after the first.
    fn numbers() -> RoundNumbers {
        RoundNumbers {
            tcp_seq_base: 0x2000_0000,
            tcp_ack: 5,
            icmp_echo_id: 0x4321,
            udp_ttl: 60,
            headers: [ProbeHeader {
                ttl: 41,
                ip_id: 0x2222,
            }; PROBE_COUNT],
        }
    }

    /// A pace with the default timing, but for an answer's being given `ms` at first.
    fn pace(ms: i64) -> Pace {
        Pace::new(0, patience(ms), TimingTemplate::Normal, None)
    }

    fn patience(ms: i64) -> TimingParams {
        TimingParams {
            initial_rtt_timeout_ms: ms,
            ..TimingParams::default()
        }
    }

    /// The probe a packet of ours is.
    fn probe_of(packet: &[u8], p: &ProbeParams) -> OsProbe {
        let at = |i: usize| u16::from_be_bytes(packet[i..][..2].try_into().expect("two bytes"));
        match packet[9] {
            1 => OsProbe::Ie(u8::from(at(24) != p.icmp_echo_id)),
            17 => OsProbe::U1,
            _ => *OsProbe::all()
                .iter()
                .filter(|q| !matches!(q, OsProbe::U1 | OsProbe::Ie(_)))
                .find(|q| nmap_core::osprobe::build::source_port(**q, p) == Some(at(20)))
                .expect("a probe"),
        }
    }

    /// The probes sent of 23 when none is answered: all but the `SEQ` six four times.
    const SILENT: usize = 6 + 17 * 4;

    /// A packet source that replays a scripted list of frames, then reports idle.
    struct Scripted {
        frames: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl PacketSource for Scripted {
        fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
            let mut f = self.frames.lock().unwrap_or_else(|e| e.into_inner());
            if f.is_empty() {
                // Idle: the driver's drain timeout ends the round.
                std::thread::sleep(Duration::from_millis(5));
                Ok(None)
            } else {
                Ok(Some(f.remove(0)))
            }
        }
    }

    fn ipv4(p: &ProbeParams, proto: u8, ttl: u8, ip_id: u16, df: bool, payload: &[u8]) -> Vec<u8> {
        let total = 20usize.saturating_add(payload.len());
        let mut v = vec![0u8; 20];
        v[0] = 0x45;
        v[2..4].copy_from_slice(&u16::try_from(total).unwrap_or(0).to_be_bytes());
        v[4..6].copy_from_slice(&ip_id.to_be_bytes());
        if df {
            v[6] = 0x40;
        }
        v[8] = ttl;
        v[9] = proto;
        v[12..16].copy_from_slice(&p.dst);
        v[16..20].copy_from_slice(&p.src);
        v.extend_from_slice(payload);
        v
    }

    fn tcp(dport: u16, seq: u32, ack: u32, flags: u8, window: u16) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&22u16.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&window.to_be_bytes());
        t
    }

    #[tokio::test]
    async fn the_whole_battery_goes_on_the_wire() {
        let p = params();
        let mut sender = MockSender::default();
        let source = Scripted {
            frames: Arc::new(Mutex::new(Vec::new())),
        };
        let capture = run_round(&mut sender, source, &p, false, &mut pace(50), &mut numbers).await;

        // All 23 probes, and nothing failed to build with every port available.
        let sent: Vec<OsProbe> = sender.sent.iter().map(|f| probe_of(f, &p)).collect();
        assert_eq!(sent.len(), SILENT);
        assert_eq!(sent[..16], OsProbe::all()[..16], "in their order");
        for probe in OsProbe::all() {
            let times = if matches!(probe, OsProbe::Seq(_)) {
                1
            } else {
                4
            };
            let of = || sent.iter().zip(&sender.sent).filter(|(q, _)| **q == probe);
            assert_eq!(of().count(), times, "{probe:?}");
            // Every try has a TTL and an IP ID of its own, but for those `U1` always has.
            let ids: Vec<&[u8]> = of().map(|(_, f)| &f[4..6]).collect();
            if probe != OsProbe::U1 {
                assert_eq!(ids[0], [0x11; 2]);
                assert!(ids[1..].iter().all(|id| *id == [0x22; 2]), "{probe:?}");
            }
        }
        assert!(capture.unsent.is_empty(), "unsent: {:?}", capture.unsent);
        assert_eq!(capture.seq_send_times.len(), usize::from(NUM_SEQ_SAMPLES));
    }

    /// `OPS` and `T1` go out for the `SEQ` probes that had no reply, and for no other; a
    /// reply is waited for, and a fingerprint made of it.
    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn only_what_the_seq_replies_left_open_is_asked_again() {
        let p = params();
        for (answered, sent) in [
            (vec![0, 1, 2, 3, 4, 5], 16),
            (vec![1, 2, 3, 4, 5], 18),
            (vec![0, 1, 2, 4, 5], 17),
            (vec![], 23),
        ] {
            let answer = |i: &u8| {
                let port = nmap_core::osprobe::build::source_port(OsProbe::Seq(*i), &p);
                let ack = p.tcp_seq_base + u32::from(*i) + 1;
                let segment = tcp(
                    port.expect("port"),
                    7,
                    ack,
                    TH_SYN | TH_ACK,
                    0x40 + u16::from(*i),
                );
                ipv4(&p, 6, 61, 50 + u16::from(*i), true, &segment)
            };
            let mut sender = MockSender::default();
            // The replies come after the last `SEQ` probe has gone.
            let source = Late {
                frames: answered.iter().map(answer).collect(),
                from: Instant::now() + Duration::from_millis(900),
            };
            // No longer, whatever the replies say: what has none is sent four times.
            let timing = TimingParams {
                max_rtt_timeout_ms: 700,
                ..patience(700)
            };
            let mut pace = Pace::new(0, timing, TimingTemplate::Normal, None);
            let (seen, capture) = scan_host(
                &mut sender,
                source,
                &p,
                false,
                false,
                &mut pace,
                &mut numbers,
            )
            .await;
            let mut kinds: Vec<OsProbe> = sender.sent.iter().map(|f| probe_of(f, &p)).collect();
            assert_eq!(kinds.len(), 6 + (sent - 6) * 4, "{answered:?}");
            kinds.sort_by_key(|k| format!("{k:?}"));
            kinds.dedup();
            assert_eq!(kinds.len(), sent, "{answered:?}");
            assert!(capture.unsent.is_empty());
            let ports: Vec<u16> = sender
                .sent
                .iter()
                .filter(|f| f[9] == 6)
                .map(|f| u16::from_be_bytes([f[20], f[21]]) - p.tcp_port_base)
                .collect();
            for i in 0..NUM_SEQ_SAMPLES {
                let again = ports.contains(&(u16::from(i) + 6));
                assert_eq!(again, !answered.contains(&i), "OPS {i} of {answered:?}");
            }
            assert_eq!(
                ports.contains(&13),
                !answered.contains(&0),
                "T1 of {answered:?}"
            );
            let test = |id| seen.fingerprint.test(id);
            let t1 = test(TestId::T1).and_then(|t| t.get("R"));
            assert_eq!(t1, Some(if answered.contains(&0) { "Y" } else { "N" }));
            let window = test(TestId::Win).and_then(|t| t.get("W6"));
            assert_eq!(window, (answered.len() == 6).then_some("45"));
            assert_eq!(test(TestId::Ops).is_some(), answered.len() == 6);
        }
    }

    /// The next probe keeps its distance from the last one, and a reply that comes before
    /// it goes still counts.
    #[test]
    fn a_long_scan_delay_gives_the_replies_as_long() {
        for (scan_delay_ms, wait) in [(0, 1000), (1000, 1000), (5000, 5000)] {
            let pace = Pace::new(scan_delay_ms, patience(1000), TimingTemplate::Normal, None);
            assert_eq!(pace.timeout(), Duration::from_millis(wait));
        }
    }

    /// What the probes of a round were and when they left, and what the target sends, which
    /// `Answering` makes up as they come.
    #[derive(Clone)]
    struct Wire(Arc<Mutex<Vec<(OsProbe, Instant)>>>, ProbeParams);

    impl RawSender for Wire {
        fn send(&mut self, packet: &[u8]) -> io::Result<usize> {
            let mut sent = self.0.lock().expect("lock");
            sent.push((probe_of(packet, &self.1), Instant::now()));
            Ok(packet.len())
        }
    }

    /// Answers `probe` once it has been sent `after` times. Meanwhile, and after that, it
    /// never stops sending, be it nonsense or the same answer.
    struct Answering {
        wire: Wire,
        probe: OsProbe,
        after: usize,
        answer: Vec<u8>,
    }

    impl PacketSource for Answering {
        fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
            std::thread::sleep(Duration::from_millis(2));
            let sent = self.wire.0.lock().expect("lock");
            let times = sent.iter().filter(|(q, _)| *q == self.probe).count();
            Ok(Some(if times >= self.after {
                self.answer.clone()
            } else {
                vec![0; 40]
            }))
        }
    }

    fn echo(p: &ProbeParams, n: u16) -> Vec<u8> {
        let mut e = vec![0u8; 8];
        e[4..6].copy_from_slice(&p.icmp_echo_id.wrapping_add(n).to_be_bytes());
        e[6..8].copy_from_slice(&p.icmp_echo_seq.wrapping_add(n).to_be_bytes());
        ipv4(p, 1, 61, 0x2b, false, &e)
    }

    /// Runs a round of the three probes that need no TCP port against a target that answers
    /// the first once it has come `after` times. What was sent, in order, and the outcome.
    async fn answered_after(after: usize, pace: &mut Pace) -> (Vec<OsProbe>, RoundCapture) {
        let mut p = params();
        p.open_tcp_port = None;
        p.closed_tcp_port = None;
        let mut wire = Wire(Arc::default(), p.clone());
        let source = Answering {
            wire: wire.clone(),
            probe: OsProbe::Ie(0),
            after,
            answer: echo(&p, 0),
        };
        let mut fresh = numbers;
        let round = run_round(&mut wire, source, &p, false, pace, &mut fresh);
        let out = tokio::time::timeout(Duration::from_secs(20), round).await;
        let out = out.expect("the round ends while the target keeps sending");
        let sent = wire.0.lock().expect("lock").iter().map(|s| s.0).collect();
        (sent, out)
    }

    /// A probe is sent again until it is answered, and no longer. That an echo reply
    /// answers a second try makes its IP ID useless, as other packets may have moved the
    /// counter on (`osscan2.cc:1983`).
    #[tokio::test]
    async fn a_probe_is_sent_again_until_it_is_answered() {
        for after in 1..=4 {
            // Long enough for a busy machine to answer in time.
            let timing = TimingParams {
                min_rtt_timeout_ms: 400,
                ..patience(400)
            };
            let mut pace = Pace::new(0, timing, TimingTemplate::Normal, None);
            let (sent, out) = answered_after(after, &mut pace).await;
            let times = |probe| sent.iter().filter(|q| **q == probe).count();
            assert_eq!(times(OsProbe::Ie(0)), after);
            assert_eq!(times(OsProbe::Ie(1)), 4);
            assert_eq!(times(OsProbe::U1), 4);
            assert!(out.replies.contains_key(&OsProbe::Ie(0)));
            assert_eq!(out.ip_ids.contains_key(&OsProbe::Ie(0)), after == 1);
            // Those that timed out line up behind those that have yet to go.
            assert_eq!(sent[..3], [OsProbe::Ie(0), OsProbe::Ie(1), OsProbe::U1]);
        }
    }

    /// One answer tells how long the next may take, here a tenth of what it was given.
    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn the_wait_is_learnt_from_the_answers() {
        let mut pace = pace(2000);
        let began = Instant::now();
        answered_after(1, &mut pace).await;
        // Otherwise the two others are waited for four times for two seconds.
        assert!(began.elapsed() < Duration::from_secs(4));
        assert!(pace.timeout() < Duration::from_secs(1));
        assert!(pace.to.srtt > 0);
    }

    /// What the port scan measured is gone by from the first probe on, and the answers to
    /// these are added to it.
    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn the_wait_starts_from_what_the_port_scan_measured() {
        let timing = patience(2000);
        let mut to = TimeoutInfo::new(&timing);
        to.adjust(20_000, &timing);
        let mut pace = Pace::new(0, timing, TimingTemplate::Normal, Some(to));
        let began = Instant::now();
        answered_after(usize::MAX, &mut pace).await;
        // Otherwise the three are waited for four times for two seconds.
        assert!(began.elapsed() < Duration::from_secs(4));

        let gone = |ms| Instant::now().checked_sub(Duration::from_millis(ms));
        pace.took(&InFlight {
            probe: OsProbe::U1,
            resends: 0,
            sent: gone(100).expect("a clock past its first second"),
        });
        assert!((30_000..90_000).contains(&pace.to.srtt), "{:?}", pace.to);
    }

    /// An answer that comes when none is waited for any more still tells how long they
    /// take, if it is to a probe sent once and nothing has told it before; and of an echo reply to a later try the IP ID
    /// is of no use then either.
    #[test]
    fn an_answer_that_is_too_late_still_tells_something() {
        let p = params();
        let gone = |probe, resends| InFlight {
            probe,
            resends,
            sent: Instant::now()
                .checked_sub(Duration::from_millis(600))
                .expect("a clock past its first second"),
        };
        let port = nmap_core::osprobe::build::source_port(OsProbe::Seq(0), &p).expect("port");
        let syn_ack = tcp(port, 7, p.tcp_seq_base + 1, TH_SYN | TH_ACK, 9);
        let reset = tcp(port, 7, p.tcp_seq_base + 1, TH_RST | TH_ACK, 9);
        let known = TimeoutInfo {
            srtt: 300_000,
            rttvar: 50_000,
            timeout: 500_000,
        };
        for (segment, rtt, learnt) in [
            (&syn_ack, None, true),
            (&syn_ack, Some(known), false),
            (&reset, None, false),
        ] {
            let mut pace = Pace::new(0, patience(500), TimingTemplate::Normal, rtt);
            let mut round = RoundCapture::default();
            let mut battery = Battery::default();
            battery.add([OsProbe::Ops(0), OsProbe::Ops(1)]);
            battery.out = vec![gone(OsProbe::Seq(0), 0), gone(OsProbe::Ie(0), RESENDS)];
            battery.expire(pace.timeout());
            assert!(battery.out.is_empty());
            let frame = ipv4(&p, 6, 61, 50, true, segment);
            battery.receive(&frame, false, &p, &mut pace, &mut round);
            assert_eq!(pace.timeout() > Duration::from_millis(600), learnt);
            // Either way it has served for the first `OPS`.
            assert_eq!(battery.to_send.len(), 1);

            let before = pace.timeout();
            round.unsent.push(OsProbe::Ie(0));
            battery.receive(&echo(&p, 0), false, &p, &mut pace, &mut round);
            assert!(round.replies.contains_key(&OsProbe::Ie(0)));
            assert!(round.unsent.is_empty(), "it was sent, and answered");
            assert!(!round.ip_ids.contains_key(&OsProbe::Ie(0)));
            assert_eq!(pace.timeout(), before);
        }
    }

    /// Answers that have come are read before any probe is found overdue, however late we
    /// get to them.
    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn answers_in_line_are_read_before_a_probe_is_given_up() {
        struct Stalling(Wire, bool);
        impl RawSender for Stalling {
            fn send(&mut self, packet: &[u8]) -> io::Result<usize> {
                let n = self.0.send(packet);
                // The last of the three: the machine has other things to do.
                if packet[9] == 17 && !self.1 {
                    self.1 = true;
                    std::thread::sleep(Duration::from_millis(600));
                }
                n
            }
        }
        let mut p = params();
        p.open_tcp_port = None;
        p.closed_tcp_port = None;
        let source = Late {
            frames: vec![vec![0; 40], echo(&p, 0), echo(&p, 1)],
            from: Instant::now() + Duration::from_millis(250),
        };
        let wire = Wire(Arc::default(), p.clone());
        let mut sender = Stalling(wire.clone(), false);
        let out = run_round(&mut sender, source, &p, false, &mut pace(400), &mut numbers).await;
        let sent: Vec<OsProbe> = wire.0.lock().expect("lock").iter().map(|s| s.0).collect();
        assert_eq!(sent[..3], [OsProbe::Ie(0), OsProbe::Ie(1), OsProbe::U1]);
        assert_eq!(sent[3..], [OsProbe::U1; 3], "the echoes were answered");
        assert_eq!(out.ip_ids.len(), 2);
    }

    /// No more go out than the window has room for, and a loss closes it to one.
    #[tokio::test]
    async fn no_more_are_out_than_there_is_room_for() {
        let one = TimingParams {
            max_parallelism: 1,
            ..patience(200)
        };
        let p = params();
        let mut wire = Wire(Arc::default(), p.clone());
        let source = Scripted {
            frames: Arc::default(),
        };
        let mut narrow = Pace::new(0, one, TimingTemplate::Normal, None);
        let (mut p3, mut n) = (p, numbers);
        p3.open_tcp_port = None;
        p3.closed_tcp_port = None;
        run_round(&mut wire, source, &p3, false, &mut narrow, &mut n).await;
        let sent = wire.0.lock().expect("lock").clone();
        assert_eq!(sent.len(), 12);
        for w in sent.windows(2) {
            let gap = w[1].1.duration_since(w[0].1);
            assert!(gap >= Duration::from_millis(195), "{gap:?}");
        }

        let mut pace = pace(1000);
        assert!(pace.has_room(9) && !pace.has_room(10));
        let mut probe = InFlight {
            probe: OsProbe::U1,
            resends: 0,
            sent: Instant::now(),
        };
        pace.answered(&probe, 5);
        assert!(pace.has_room(10) && !pace.has_room(11));
        probe.resends = 1;
        probe.sent = Instant::now();
        pace.answered(&probe, 5);
        assert!(pace.has_room(1) && !pace.has_room(3));
    }

    /// Hands out its frames from a moment on.
    struct Late {
        frames: Vec<Vec<u8>>,
        from: Instant,
    }

    impl PacketSource for Late {
        fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
            if self.frames.is_empty() || Instant::now() < self.from {
                std::thread::sleep(Duration::from_millis(5));
                return Ok(None);
            }
            Ok(Some(self.frames.remove(0)))
        }
    }

    /// An OS scan that nothing answers, of a host that did answer the port scan: it goes by
    /// that, not by the two seconds it would wait otherwise.
    async fn silent_scan(max_tries: usize, submission: SubmissionInputs) -> OsScanResult {
        let mut sender = MockSender::default();
        let silent = |_: &ProbeParams| {
            Ok(Scripted {
                frames: Arc::new(Mutex::new(Vec::new())),
            })
        };
        let timing = TimingParams {
            min_rtt_timeout_ms: 20,
            ..patience(2000)
        };
        let mut to = TimeoutInfo::new(&timing);
        to.adjust(1, &timing);
        let rules = OsScanRules {
            max_tries,
            submission,
            timing,
            rtt: Some(to),
            host: HostFacts::default(),
            ttl: None,
            source: None,
        };
        let db = FingerPrintDb::default();
        let began = Instant::now();
        let r = scan_host_rounds(&mut sender, silent, params(), numbers, &db, &rules, None).await;
        // Some 3.5 s a round with its rest, or else more than ten.
        let rounds = u32::try_from(r.rounds.len()).expect("a few");
        assert!(began.elapsed() < Duration::from_secs(7).saturating_mul(rounds));
        assert_eq!(sender.sent.len(), r.rounds.len().saturating_mul(SILENT));
        r
    }

    /// What the caller knows of the target's being this machine is what its IP IDs are read
    /// by: there, one of each two is that of the kernel's own RST (`identify_sequence`).
    #[tokio::test]
    async fn the_ip_ids_of_our_own_machine_are_read_as_such() {
        use nmap_core::ipid::IpidSequence;
        let db = FingerPrintDb::default();
        for (is_localhost, class) in [(true, IpidSequence::Incr), (false, IpidSequence::IncrBy2)] {
            let rules = OsScanRules {
                max_tries: 1,
                submission: SubmissionInputs::default(),
                timing: patience(50),
                rtt: None,
                host: HostFacts {
                    is_localhost,
                    has_mac_address: false,
                },
                ttl: None,
                source: None,
            };
            let answers = |p: &ProbeParams| {
                let answer = |i: u8| {
                    let to = nmap_core::osprobe::build::source_port(OsProbe::Seq(i), p);
                    let ack = p.tcp_seq_base.wrapping_add(u32::from(i)).wrapping_add(1);
                    let syn_ack = tcp(to.expect("port"), 1000, ack, TH_SYN | TH_ACK, 9);
                    // `Scripted`'s frames count as Ethernet's.
                    let mut frame = vec![0; 12];
                    frame.extend([8, 0]);
                    frame.extend(ipv4(p, 6, 64, 100 + 2 * u16::from(i), true, &syn_ack));
                    frame
                };
                Ok(Scripted {
                    frames: Arc::new(Mutex::new((0..NUM_SEQ_SAMPLES).map(answer).collect())),
                })
            };
            let mut sender = MockSender::default();
            let r =
                scan_host_rounds(&mut sender, answers, params(), numbers, &db, &rules, None).await;
            assert_eq!(r.last_seq().map(|s| s.ipid_class), Some(class));
        }
    }

    /// `-T5` makes a fingerprint unfit to submit, so two rounds are all it gets
    /// (`osscan2.cc:926-928`).
    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn an_unfit_fingerprint_is_not_tried_past_two_rounds() {
        let unfit = SubmissionInputs {
            timing_level: 5,
            ..SubmissionInputs::default()
        };
        assert_eq!(silent_scan(4, unfit).await.rounds.len(), 2);
    }

    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn one_try_is_one_round_even_when_unfit() {
        assert_eq!(
            silent_scan(1, SubmissionInputs::default())
                .await
                .rounds
                .len(),
            1
        );
    }

    /// Each round goes out from ports of its own, with numbers of its own, and its capture
    /// is opened for those.
    #[tokio::test]
    async fn every_round_has_ports_and_numbers_of_its_own() {
        let mut sender = MockSender::default();
        let mut captures = Vec::new();
        let rules = OsScanRules {
            max_tries: 2,
            submission: SubmissionInputs::default(),
            timing: TimingParams::default(),
            rtt: None,
            host: HostFacts::default(),
            ttl: None,
            source: None,
        };
        let open = |p: &ProbeParams| {
            captures.push(bpf_filter(p));
            Ok(Ended)
        };
        let db = FingerPrintDb::default();
        let result =
            scan_host_rounds(&mut sender, open, params(), numbers, &db, &rules, None).await;

        assert_eq!(sender.sent.len(), 46);
        let first = |round: usize| &sender.sent[round * 23];
        assert_eq!(first(0)[20..22], 40000u16.to_be_bytes());
        assert_eq!(first(1)[20..22], 40256u16.to_be_bytes());
        assert_eq!(result.fingerprints().len(), 2, "every round is reported");
        assert_eq!(first(0)[24..28], 0x1000_0000u32.to_be_bytes());
        assert_eq!(first(1)[24..28], 0x2000_0000u32.to_be_bytes());
        assert_eq!((first(0)[4..6].to_vec(), first(0)[8]), (vec![0x11; 2], 64));
        assert_eq!((first(1)[4..6].to_vec(), first(1)[8]), (vec![0x22; 2], 41));
        assert!(captures[0].contains("portrange 40000-40019"));
        assert!(captures[1].contains("portrange 40256-40275"));
    }

    /// No answer to `U1` counts against a fingerprint only if no closed UDP port was
    /// found, so this one, sent on time, is fit and gets every round. A machine too busy
    /// to send on time makes it unfit after all.
    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn a_fit_fingerprint_gets_every_round() {
        let fit = SubmissionInputs {
            timing_level: 3,
            have_open_tcp_port: true,
            have_closed_tcp_port: true,
            have_closed_udp_port: true,
            ..SubmissionInputs::default()
        };
        let r = silent_scan(3, fit).await;
        let ratio = r.submission.max_timing_ratio;
        assert!(r.rounds.len() == 3 || ratio > 1.4, "{ratio}");
    }

    #[tokio::test]
    async fn the_seq_probes_are_paced_not_blasted() {
        let p = params();
        let mut sender = MockSender::default();
        let source = Scripted {
            frames: Arc::new(Mutex::new(Vec::new())),
        };
        let started = Instant::now();
        let capture = run_round(&mut sender, source, &p, false, &mut pace(50), &mut numbers).await;
        let elapsed = started.elapsed();

        // Five gaps of 100 ms is the floor; sending faster would corrupt the ISN-rate and
        // timestamp-frequency analysis, not merely finish sooner.
        assert!(
            elapsed >= IDEAL_SEQ_SPAN,
            "battery finished in {elapsed:?}, faster than the 500 ms SEQ floor"
        );
        let span = capture.seq_span.expect("a span for six probes");
        assert!(span >= IDEAL_SEQ_SPAN, "SEQ span {span:?} below the floor");

        // timingRatio is the observed span over the ideal, so it must be at least ~1.
        let ratio = capture.timing_ratio();
        assert!(
            ratio >= 0.99,
            "timing ratio {ratio} implies impossible pacing"
        );
    }

    /// A sender that notes when each probe left, and may refuse them.
    #[derive(Default)]
    struct Timed {
        left: Vec<Instant>,
        refuse: bool,
    }

    impl RawSender for Timed {
        fn send(&mut self, packet: &[u8]) -> io::Result<usize> {
            self.left.push(Instant::now());
            if self.refuse {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(packet.len())
        }
    }

    impl Timed {
        /// The gaps before each probe but the first, a little widened: the driver reads
        /// its clock just before the probe is noted here, so one gap can come out short
        /// by the time that took.
        fn gaps(&self) -> Vec<Duration> {
            let slack = Duration::from_millis(5);
            self.left
                .windows(2)
                .map(|w| w[1].duration_since(w[0]).saturating_add(slack))
                .collect()
        }
    }

    /// A capture that ends at once.
    struct Ended;

    impl PacketSource for Ended {
        fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
            Err(io::Error::from(io::ErrorKind::UnexpectedEof))
        }
    }

    /// 7.94 leaves 25 ms between probes and 100 ms between the `SEQ` ones
    /// (`osscan2.h:89-98`), refused or not, and also when nothing can be captured.
    #[tokio::test]
    async fn every_probe_keeps_its_distance_without_a_scan_delay() {
        let mut pace = pace(1000);
        for refuse in [false, true] {
            let mut sender = Timed {
                refuse,
                ..Timed::default()
            };
            let out = run_round(
                &mut sender,
                Ended,
                &params(),
                false,
                &mut pace,
                &mut numbers,
            )
            .await;
            let gaps = sender.gaps();
            assert_eq!(gaps.len(), 22);
            assert!(gaps[..5].iter().all(|g| *g >= SEQ_PROBE_DELAY), "{gaps:?}");
            assert!(gaps[5..].iter().all(|g| *g >= PROBE_DELAY), "{gaps:?}");
            // A refused probe keeps its place among the send times.
            assert_eq!(out.seq_send_times.len(), 6);
            // They count from the start of the scan, not of the round.
            let first = Duration::from_micros(out.seq_send_times[0]);
            assert!(!refuse || first >= IDEAL_SEQ_SPAN, "{first:?}");
            assert_eq!(out.unsent.len(), if refuse { 23 } else { 0 });
        }
    }

    /// The scan delay holds between all probes, before the first and between two rounds.
    #[cfg_attr(
        miri,
        ignore = "bounds elapsed time; miri's clock counts the instructions it runs"
    )]
    #[tokio::test]
    async fn a_scan_delay_holds_between_probes_and_between_rounds() {
        // Only the three probes that need no TCP port, so that it is soon over.
        let mut p = params();
        p.open_tcp_port = None;
        p.closed_tcp_port = None;
        // Longer than the scan rests between the rounds.
        let delay = Duration::from_millis(1100);
        let rules = OsScanRules {
            max_tries: 2,
            submission: SubmissionInputs {
                scan_delay_ms: u64::try_from(delay.as_millis()).expect("small"),
                ..SubmissionInputs::default()
            },
            timing: TimingParams::default(),
            rtt: None,
            host: HostFacts::default(),
            ttl: None,
            source: None,
        };
        let mut sender = Timed::default();
        let db = FingerPrintDb::default();
        let began = Instant::now();
        let r = scan_host_rounds(&mut sender, |_| Ok(Ended), p, numbers, &db, &rules, None).await;
        assert_eq!(r.rounds.len(), 2);
        assert_eq!(sender.left.len(), 6);
        assert!(sender.left[0].duration_since(began) >= delay);
        let gaps = sender.gaps();
        assert!(gaps.iter().all(|g| *g >= delay), "{gaps:?}");
    }

    /// The scan rests before every round but the first, and longest before the fourth.
    #[tokio::test]
    async fn the_scan_rests_between_rounds() {
        // Three probes a round, and fit for every round as far as the caller knows.
        let mut p = params();
        p.open_tcp_port = None;
        p.closed_tcp_port = None;
        let rules = OsScanRules {
            max_tries: 4,
            submission: SubmissionInputs {
                timing_level: 3,
                have_open_tcp_port: true,
                have_closed_tcp_port: true,
                have_closed_udp_port: true,
                ..SubmissionInputs::default()
            },
            timing: TimingParams::default(),
            rtt: None,
            host: HostFacts::default(),
            ttl: None,
            source: None,
        };
        let mut sender = Timed::default();
        let db = FingerPrintDb::default();
        let began = Instant::now();
        scan_host_rounds(&mut sender, |_| Ok(Ended), p, numbers, &db, &rules, None).await;
        assert_eq!(sender.left.len(), 12);
        assert!(sender.left[0].duration_since(began) < Duration::from_secs(1));
        let gaps = sender.gaps();
        for (after, rest) in [(2, 1000), (5, 1000), (8, 2500)] {
            assert!(gaps[after] >= Duration::from_millis(rest), "{gaps:?}");
        }
    }

    /// 7.94 reports the last round's sequence facts, though the fingerprint may be another
    /// round's (`osscan2.cc:864`).
    #[test]
    fn the_sequence_facts_are_the_last_rounds() {
        let of = |responses| SeqReport {
            responses,
            ..SeqReport::default()
        };
        let boot = |lastboot| {
            Some(Uptime {
                seconds: 0,
                lastboot,
            })
        };
        let mut r = OsScanResult {
            best: 0,
            rounds: Vec::new(),
            matches: Vec::new(),
            seq: vec![of(6), of(5)],
            uptime: vec![boot(1), boot(2)],
            submission: SubmissionInputs::default(),
            unsent: Vec::new(),
        };
        assert_eq!(r.last_seq().map(|s| s.responses), Some(5));
        assert_eq!(r.last_uptime(), boot(2));
        r.uptime[1] = None;
        assert_eq!(r.last_uptime(), None);
    }

    /// A delay longer than the `SEQ` gap is kept there too, and shows in the ratio. One
    /// past a second leaves the ISNs unjudged, as in 7.94 (`osscan2.cc:2333`).
    #[test]
    fn a_scan_delay_stretches_the_seq_probes_and_reaches_their_analysis() {
        let pace = Pace::new(300, patience(1000), TimingTemplate::Normal, None);
        assert_eq!(pace.gap(OsProbe::Seq(1)), Duration::from_millis(300));
        assert_eq!(pace.gap(OsProbe::U1), Duration::from_millis(300));
        let pace = Pace::new(50, patience(1000), TimingTemplate::Normal, None);
        assert_eq!(pace.gap(OsProbe::Seq(1)), SEQ_PROBE_DELAY);
        assert_eq!(pace.gap(OsProbe::U1), Duration::from_millis(50));

        let mut capture = RoundCapture::default();
        for i in 0..NUM_SEQ_SAMPLES {
            let n = u32::from(i);
            capture.seq_send_times.push(u64::from(n) * 1_001_000);
            capture.replies.insert(
                OsProbe::Seq(i),
                ProbeReply::Tcp(seq_reply(1000 + n * n * 999, 0)),
            );
        }
        capture.scan_delay_ms = 1000;
        assert!(analyze_seq(&seq_inputs(&capture)).sp.is_some());
        capture.scan_delay_ms = 1001;
        assert!(analyze_seq(&seq_inputs(&capture)).sp.is_none());
    }

    #[tokio::test]
    async fn a_missing_open_port_leaves_those_probes_unsent_rather_than_silent() {
        // Without an open TCP port the SEQ/OPS/ECN/T1-T4 probes cannot be built. They must
        // be reported as unsent, so the assembler can tell "never asked" from "no answer".
        let mut p = params();
        p.open_tcp_port = None;
        let mut sender = MockSender::default();
        let source = Scripted {
            frames: Arc::new(Mutex::new(Vec::new())),
        };
        let capture = run_round(&mut sender, source, &p, false, &mut pace(50), &mut numbers).await;

        assert!(capture.unsent.contains(&OsProbe::Seq(0)));
        assert!(capture.unsent.contains(&OsProbe::Ecn));
        assert!(capture.unsent.contains(&OsProbe::T(1)));
        // T5-T7, IE and U1 need only the closed ports, so they still go out.
        assert!(!capture.unsent.contains(&OsProbe::T(5)));
        assert!(!capture.unsent.contains(&OsProbe::U1));
    }

    #[tokio::test]
    async fn replies_are_attributed_and_reach_the_fingerprint() {
        let p = params();
        // Answer T5 and one echo probe; leave the rest silent.
        let t5_port = nmap_core::osprobe::build::source_port(OsProbe::T(5), &p).expect("port");
        let mut echo = vec![0u8; 8];
        echo[4..6].copy_from_slice(&p.icmp_echo_id.to_be_bytes());
        echo[6..8].copy_from_slice(&p.icmp_echo_seq.to_be_bytes());

        let frames = vec![
            ipv4(
                &p,
                6,
                61,
                0x2a,
                true,
                &tcp(t5_port, 0, 0x1000_0001, 0x14, 0),
            ),
            ipv4(&p, 1, 61, 0x2b, false, &echo),
        ];
        let mut sender = MockSender::default();
        let source = Scripted {
            frames: Arc::new(Mutex::new(frames)),
        };
        let (observation, capture) = scan_host(
            &mut sender,
            source,
            &p,
            false,
            true,
            &mut pace(50),
            &mut numbers,
        )
        .await;

        assert!(
            capture.replies.contains_key(&OsProbe::T(5)),
            "T5 reply not attributed: {:?}",
            capture.replies.keys().collect::<Vec<_>>()
        );
        // T5 answers on the closed port, so its IP ID belongs to the closed-port counter.
        let inputs = seq_inputs(&capture);
        assert_eq!(inputs.closed_tcp_ipids, vec![0x2a]);
        assert_eq!(inputs.icmp_ipids, vec![0x2b]);
        // The target is ours, though the probes came from another address (`-S`).
        assert!(inputs.is_localhost && p.src != p.dst);

        // T5 answered, so the fingerprint records a response for it...
        let t5 = observation.fingerprint.test(TestId::T5).expect("T5 test");
        assert_eq!(t5.get("R"), Some("Y"));
        // ...while a probe that was sent and ignored is recorded as silent.
        let t6 = observation.fingerprint.test(TestId::T6).expect("T6 test");
        assert_eq!(t6.get("R"), Some("N"));
        // Only one echo reply arrived, and IE is a comparison of two, so it carries no
        // evidence and must fall back to silence rather than half an answer.
        let ie = observation.fingerprint.test(TestId::Ie).expect("IE test");
        assert_eq!(ie.get("R"), Some("N"));
    }

    /// A minimal SYN/ACK carrying a TCP timestamp option — enough for the SEQ analysis,
    /// which reads the ISN from the header and the timestamp out of the options.
    fn seq_reply(seq: u32, tsval: u32) -> nmap_core::osprobe::tcpreply::TcpReply {
        let mut segment = vec![0u8; 20];
        segment[4..8].copy_from_slice(&seq.to_be_bytes());
        // Data offset 8 words (20 header + 12 options); SYN|ACK.
        segment[12] = 8 << 4;
        segment[13] = 0x12;
        segment[14..16].copy_from_slice(&1024u16.to_be_bytes());
        // NOP, NOP, Timestamp(kind 8, len 10, tsval, tsecr).
        segment.extend_from_slice(&[0x01, 0x01, 0x08, 0x0a]);
        segment.extend_from_slice(&tsval.to_be_bytes());
        segment.extend_from_slice(&0u32.to_be_bytes());
        nmap_core::osprobe::tcpreply::TcpReply {
            df: false,
            ttl: 64,
            window: 1024,
            seq,
            ack: 0,
            flags: 0x12,
            reserved: 0,
            urgent_ptr: 0,
            segment,
        }
    }

    /// A host with one counter for all it sends answers the battery in the order it is
    /// sent, and `SS` says so. Only the `SEQ` probes sample the TCP counter, by their
    /// number.
    #[test]
    fn a_shared_ip_id_counter_is_seen_to_be_shared() {
        let mut capture = RoundCapture::default();
        for (n, probe) in OsProbe::all().into_iter().enumerate() {
            let n = u16::try_from(n).expect("small");
            capture.seq_send_times.push(u64::from(n) * 100_000);
            capture
                .replies
                .insert(probe, ProbeReply::Tcp(seq_reply(1000 + u32::from(n), 0)));
            capture.ip_ids.insert(probe, 500 + n);
        }
        let inputs = seq_inputs(&capture);
        assert_eq!(inputs.tcp_ipids, [500, 501, 502, 503, 504, 505]);
        assert_eq!(inputs.icmp_ipids, [506, 507]);
        assert_eq!(inputs.closed_tcp_ipids, [520, 521, 522]);
        assert_eq!(analyze_seq(&inputs).ss.as_deref(), Some("S"));
        assert_eq!(seq_report(&capture, None).0.ipids.len(), 6);
    }

    /// A reset in answer to a `SEQ` probe is no sample of anything, and does not keep out
    /// the SYN/ACK behind it.
    #[test]
    fn a_reset_does_not_answer_a_seq_probe() {
        let p = params();
        let mut capture = RoundCapture::default();
        let mut answer = |i: u8, flags: u8, id: u16| {
            let port = nmap_core::osprobe::build::source_port(OsProbe::Seq(i), &p).expect("port");
            let ack = p.tcp_seq_base + u32::from(i) + 1;
            let frame = ipv4(&p, 6, 61, id, true, &tcp(port, 7, ack, flags, 0));
            record(&mut capture, &frame, false, &p);
        };
        answer(0, TH_RST | TH_ACK, 50);
        answer(0, TH_SYN | TH_ACK, 51);
        answer(0, TH_SYN | TH_ACK, 52);
        answer(1, TH_RST | TH_ACK, 53);
        capture.seq_send_times = vec![0, 100_000];
        let inputs = seq_inputs(&capture);
        assert_eq!(inputs.tcp_ipids, [51]);
        assert_eq!(analyze_seq(&inputs).responses, 1);
        // It does serve for `OPS`, `WIN` and `T1`, the first to come before any other.
        for (test, flags) in [
            (OsProbe::Ops(0), TH_RST | TH_ACK),
            (OsProbe::T(1), TH_RST | TH_ACK),
            (OsProbe::Ops(1), TH_RST | TH_ACK),
        ] {
            let Some(ProbeReply::Tcp(t)) = capture.replies.get(&test) else {
                panic!("{test:?}: {:?}", capture.replies.keys());
            };
            assert_eq!(t.flags, flags, "{test:?}");
        }
        assert!(!capture.replies.contains_key(&OsProbe::Ops(2)));
    }

    /// The class goes by the order the replies came in, and only by those that count. A
    /// reply with malformed options is none.
    #[test]
    fn the_last_reply_to_arrive_decides_the_timestamp_class() {
        let p = params();
        let mut capture = RoundCapture::default();
        let mut answer = |i: u8, options: &[u8]| {
            let port = nmap_core::osprobe::build::source_port(OsProbe::Seq(i), &p).expect("port");
            let ack = p.tcp_seq_base + u32::from(i) + 1;
            let mut segment = tcp(port, 7, ack, TH_SYN | TH_ACK, 0);
            segment.truncate(20);
            segment.extend_from_slice(options);
            segment[12] = u8::try_from(segment.len() / 4).expect("small") << 4;
            let frame = ipv4(&p, 6, 61, 50 + u16::from(i), true, &segment);
            record(&mut capture, &frame, false, &p);
            let seq = |p: &&OsProbe| matches!(p, OsProbe::Seq(_));
            (capture.ts_class, capture.replies.keys().filter(seq).count())
        };
        let zero = [1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        let seven = [1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 0];
        assert_eq!(answer(2, &seven), (TsClass::Unknown, 1));
        assert_eq!(answer(1, &zero), (TsClass::Zero, 2));
        assert_eq!(answer(0, &[]), (TsClass::Unsupported, 3));
        assert_eq!(answer(1, &zero), (TsClass::Unsupported, 3), "a duplicate");
        let long = [8, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(answer(3, &long), (TsClass::Unsupported, 3), "malformed");
        assert_eq!(answer(3, &seven), (TsClass::Unsupported, 4));
        assert_eq!(seq_inputs(&capture).ts_class, TsClass::Unsupported);
    }

    // The uptime path, end to end through the driver, with a FIXED epoch — so it proves
    // determinism as well as correctness. Reading a clock here is what broke Miri.
    #[test]
    fn seq_report_is_a_deterministic_function_of_its_inputs() {
        let mut capture = RoundCapture::default();
        // Six SEQ replies whose timestamp advances 10 ticks per 100 ms = 100 Hz, with a
        // first value of 360_000 ticks — one hour of uptime.
        for i in 0..NUM_SEQ_SAMPLES {
            let n = u32::from(i);
            capture.seq_send_times.push(u64::from(n) * 100_000);
            capture.replies.insert(
                OsProbe::Seq(i),
                ProbeReply::Tcp(seq_reply(1000 + n, 360_000 + n * 10)),
            );
        }

        let epoch = 1_700_000_000i64;
        let (report, uptime) = seq_report(&capture, Some(epoch));

        assert_eq!(report.seqs.len(), usize::from(NUM_SEQ_SAMPLES));
        assert_eq!(report.timestamps.first().copied(), Some(360_000));
        let u = uptime.expect("a 100 Hz clock at 360000 ticks is one hour of uptime");
        assert_eq!(u.seconds, 3600);
        assert_eq!(u.lastboot, epoch - 3600);

        // A round that started six minutes into the scan dates the boot from there.
        let mut later = capture.clone();
        for t in &mut later.seq_send_times {
            *t += 360_000_000;
        }
        let u = seq_report(&later, Some(epoch)).1.expect("uptime");
        assert_eq!((u.seconds, u.lastboot), (3600, epoch + 360 - 3600));

        // Counted from the first probe answered, not from the first sent.
        let mut unanswered = later.clone();
        unanswered.replies.remove(&OsProbe::Seq(0));
        for t in unanswered.seq_send_times.iter_mut().skip(1) {
            *t += 10_000_000;
        }
        let u = seq_report(&unanswered, Some(epoch)).1;
        assert_eq!(u.expect("uptime").lastboot, epoch + 370 - 3600);

        // Same inputs, same answer — no hidden clock.
        assert_eq!(seq_report(&capture, Some(epoch)).1, uptime);
        // A reply without the option: no frequency, and no uptime to go by.
        let mut without = seq_reply(1002, 0);
        without.segment.truncate(20);
        without.segment[12] = 5 << 4;
        let mut some = capture.clone();
        some.replies
            .insert(OsProbe::Seq(2), ProbeReply::Tcp(without));
        some.ts_class = TsClass::Unsupported;
        assert_eq!(analyze_seq(&seq_inputs(&some)).ts.as_deref(), Some("U"));
        let (report3, none) = seq_report(&some, Some(epoch));
        assert_eq!(none, None);
        assert_eq!(report3.ts_class.as_str(), "none returned (unsupported)");
        assert_eq!(report.ts_class.as_str(), "100HZ");

        // No anchor, no boot time: the report still stands, the uptime does not.
        let (report2, none) = seq_report(&capture, None);
        assert_eq!(none, None);
        assert_eq!(report2.timestamps, report.timestamps);
    }

    #[tokio::test]
    async fn a_duplicate_reply_does_not_replace_the_first() {
        let p = params();
        let port = nmap_core::osprobe::build::source_port(OsProbe::T(5), &p).expect("port");
        let frames = vec![
            ipv4(&p, 6, 61, 1, true, &tcp(port, 0, 0x1000_0001, 0x14, 111)),
            // A retransmission with a different window must not overwrite the first.
            ipv4(&p, 6, 61, 2, true, &tcp(port, 0, 0x1000_0001, 0x14, 999)),
        ];
        let mut sender = MockSender::default();
        let source = Scripted {
            frames: Arc::new(Mutex::new(frames)),
        };
        let capture = run_round(&mut sender, source, &p, false, &mut pace(50), &mut numbers).await;
        assert_eq!(seq_inputs(&capture).closed_tcp_ipids, vec![1]);
        match capture.replies.get(&OsProbe::T(5)) {
            Some(ProbeReply::Tcp(t)) => {
                assert_eq!(t.window, 111, "a duplicate overwrote the first")
            }
            other => panic!("expected a T5 TCP reply, got {other:?}"),
        }
    }

    #[test]
    fn timing_ratio_reports_zero_when_nothing_was_sent() {
        // Matches the C's early return when there is no open TCP port.
        assert_eq!(RoundCapture::default().timing_ratio(), 0.0);
        let stretched = RoundCapture {
            seq_span: Some(Duration::from_millis(1000)),
            ..Default::default()
        };
        assert!((stretched.timing_ratio() - 2.0).abs() < 1e-9);
    }

    #[test]
    fn the_filter_scopes_capture_to_this_host_and_our_ports() {
        let f = bpf_filter(&params());
        assert!(f.contains("src host 10.0.0.2"), "{f}");
        assert!(f.contains("dst host 10.0.0.1"), "{f}");
        assert!(f.contains("40000-40019"), "{f}");
        assert!(f.contains("icmp"), "{f}");
    }
}

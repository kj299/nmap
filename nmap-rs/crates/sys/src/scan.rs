//! Connect-scan driver — the tokio event loop that turns the pure
//! [`nmap_core::engine`] decisions into real TCP connects. Every *decision*
//! (may I send? which probe? is the host done?) lives in `core` as a pure,
//! Miri-checked state machine; this module only performs the I/O those decisions
//! call for and feeds the outcomes back. Built on tokio's safe task API — **no
//! `unsafe`**.
//!
//! Milestone 2 drives a whole **host group** through a single event loop: each
//! host has its own [`HostScheduler`] (congestion window + adaptive timeout +
//! retransmission), while a shared [`GroupScheduler`] bounds the *total* probes
//! in flight across all hosts and an optional [`RateLimiter`] enforces
//! `--min-rate`/`--max-rate`. One [`JoinSet`] holds every in-flight probe; the
//! loop launches whatever the gates permit, then blocks on the next completion —
//! so it can never spin and, with work outstanding, always has a probe in flight
//! to wake it (the liveness argument the winlsof retrospective asks for).

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use std::collections::HashMap;

use nmap_core::engine::{
    GroupScheduler, HostRound, HostScheduler, Probe, RateLimiter, RateVerdict,
};
use nmap_core::hosttimeout::{HostClock, Timeval};
use nmap_core::model::{Host, HostState, Port, PortState, Protocol, Reason, ScanResults};
use nmap_core::timing::{TimingParams, TimingTemplate};
use tokio::task::{AbortHandle, Id, JoinSet};

use crate::hostclock::{self, PassClock};

use crate::net::{tcp_connect, ConnectResult};

/// What to scan and how aggressively — assembled by the CLI from the parsed ports
/// and the timing template.
#[derive(Clone, Debug)]
pub struct ConnectScanConfig {
    /// TCP ports to probe.
    pub ports: Vec<u16>,
    /// Timing template (`-T0..-T5`). Congestion control branches on the level
    /// itself (the CWND increment and the ssthresh divisor), so the template is
    /// carried alongside the resolved parameters rather than replaced by them.
    pub template: TimingTemplate,
    /// The resolved timing parameters: the template's values with the explicit
    /// `--*-rtt-timeout` / `--max-retries` / `--scan-delay` knobs folded in.
    ///
    /// This used to be re-derived here with `TimingParams::for_template`, which
    /// silently discarded every explicit knob — `--max-rtt-timeout 100` parsed,
    /// validated, and then did nothing. Passing the resolved set in is what
    /// makes those options real.
    pub params: TimingParams,
    /// `-S`: the address to connect from.
    pub source: Option<IpAddr>,
    /// Hard ceiling on concurrent connects per host (nmap's `--max-parallelism`;
    /// `0` = the template default). Caps each congestion window.
    pub max_parallelism: usize,
}

/// Per-host mutable state carried through the group event loop.
struct HostCtx {
    sched: HostScheduler,
    host: Host,
    /// Finalized port outcomes, recorded as each port resolves.
    finals: Vec<(u16, PortState, Reason)>,
    /// Whether the group has been told it finished, once, as 7.94 retires a
    /// host once (`removeCompletedHosts`).
    noted: bool,
}

impl HostCtx {
    /// Done with this host: every port resolved, or its time ran out.
    fn finished(&self) -> bool {
        self.sched.is_done() || self.host.timed_out
    }
}

/// The probes in flight, by task: the host each is for, the handle that
/// cancels it, what it is and when it was sent. Bounded by the probes in
/// flight, so by the windows.
type InFlight = HashMap<Id, (usize, AbortHandle, Sent, i64)>;

/// What a connect in flight is: a scan probe, or a timing ping, to a host's
/// ping probe port, for the host itself or, as a global ping to the
/// finished ping host, for the group (`sendPingProbe`,
/// `scan_engine.cc:2285-2331`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Probe(Probe),
    Ping,
    GlobalPing,
}

/// A finished connect: the host's index, what it was, when it was sent, and
/// its result.
type Done = (usize, Sent, i64, ConnectResult);

/// A connect scan's ping probe score: every answer is a `PS_CONNECTTCP`
/// probe, 10 (`pingprobe_score`, `scan_engine.cc:1802-1803`), so the first
/// port to answer is the ping probe.
const CONNECT_PING_SCORE: u32 = 10;

/// Run an unprivileged TCP connect scan over `targets` (already-resolved IPs) as a
/// single congestion-controlled host group, returning the populated
/// [`ScanResults`] in target order.
pub async fn connect_scan(targets: &[IpAddr], config: &ConnectScanConfig) -> ScanResults {
    let sockets = max_sockets_allowed(config.max_parallelism);
    let source = config.source;
    let connect = move |addr, timeout| tcp_connect(source, addr, timeout);
    connect_scan_with(targets, config, sockets, connect).await
}

/// [`connect_scan`] with the connect each probe makes given: `tcp_connect`, or in
/// a test one that answers as a port would without a socket (one that never
/// answers, say, which no loopback port can be made to be on every platform).
async fn connect_scan_with<C, F>(
    targets: &[IpAddr],
    config: &ConnectScanConfig,
    max_sockets: usize,
    connect: C,
) -> ScanResults
where
    C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
    F: Future<Output = ConnectResult> + Send + 'static,
{
    let max_par = u32::try_from(config.max_parallelism).unwrap_or(u32::MAX);
    // `--min-parallelism`. The scheduler has always taken a floor; the CLI was
    // passing a hardcoded 0, so the option parsed and then did nothing.
    let min_par = config.params.min_parallelism;
    let mut ctxs: Vec<HostCtx> = targets
        .iter()
        .map(|&ip| HostCtx {
            sched: HostScheduler::with_params(
                &config.ports,
                config.template,
                config.params,
                min_par,
                max_par,
            ),
            host: {
                let mut h = Host::new(ip, HostState::Down);
                // `--host-timeout`: 0 (none) unless the caller set one.
                h.clock = HostClock::new(u64::try_from(config.params.host_timeout_ms).unwrap_or(0));
                h
            },
            finals: Vec::new(),
            noted: false,
        })
        .collect();

    let mut group = GroupScheduler::with_params(config.template, config.params, min_par, max_par)
        .with_socket_cap(max_sockets);
    let mut rate = RateLimiter::new(config.params.min_rate, config.params.max_rate);

    run_group(&mut ctxs, &mut group, &mut rate, connect).await;

    let mut results = ScanResults::new();
    let end = hostclock::now();
    results
        .hosts
        .extend(ctxs.into_iter().map(|ctx| finish_host(ctx, end)));
    results
}

/// A host as the scan leaves it at `end`. One that finished in the loop has its
/// clock stopped there; one whose last result came in after its deadline is out
/// of time all the same, as 7.94 judges at output on the total (`nmap.cc:2296`).
/// A timed-out host's partial results are discarded (decision D3), and its
/// liveness reason kept: the first port that answered.
fn finish_host(mut ctx: HostCtx, end: Timeval) -> Host {
    ctx.host.clock.stop(end);
    if ctx.host.clock.timed_out(end) {
        ctx.host.timed_out = true;
    }
    if ctx.host.timed_out {
        ctx.host.discarded_reason = first_answer(&ctx.finals);
        ctx.finals.clear();
    }
    for (port, state, reason) in ctx.finals.drain(..) {
        ctx.host
            .ports
            .push(Port::new(port, Protocol::Tcp, state, reason));
    }
    ctx.host.ports.sort_by_key(|p| (p.protocol, p.number));
    ctx.host.rtt = ctx.sched.rtt();
    ctx.host
}

/// The reason of the first port in `finals` that answered (not one of the two
/// silence states), as `Host::settle_liveness` would take it from the ports.
fn first_answer(finals: &[(u16, PortState, Reason)]) -> Option<Reason> {
    let mut v: Vec<_> = finals.iter().collect();
    v.sort_by_key(|f| f.0);
    v.into_iter()
        .find(|f| !matches!(f.1, PortState::Filtered | PortState::OpenFiltered))
        .map(|f| f.2)
}

/// The group event loop: launch every probe the gates permit, then await the next
/// completion, until every host is done.
async fn run_group<C, F>(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    rate: &mut RateLimiter,
    connect: C,
) where
    C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
    F: Future<Output = ConnectResult> + Send + 'static,
{
    run_group_from(ctxs, group, rate, Instant::now(), connect).await;
}

/// [`run_group`] with its times told from `start`.
async fn run_group_from<C, F>(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    rate: &mut RateLimiter,
    start: Instant,
    connect: C,
) where
    C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
    F: Future<Output = ConnectResult> + Send + 'static,
{
    let mut set: JoinSet<Done> = JoinSet::new();
    let mut in_flight: InFlight = HashMap::new();
    // The hosts in 7.94's order, and where their round resumes
    // (`nextIncompleteHost`'s `nextI`).
    let mut round = round_of(ctxs);

    loop {
        // Each pass follows a wait for replies, and the group counts its
        // sends from the last (`waitForResponses`, `scan_engine.cc:2570`).
        group.wait_ends(now_us(start));
        // Each pass over the incomplete hosts retires those out of time
        // (`removeCompletedHosts`, `scan_engine.cc:1151`).
        retire_timed_out(ctxs, group, &mut in_flight);
        expire_in_flight(ctxs, group, &mut in_flight, now_us(start));
        // Every host finished: done, as 7.94 ends with no host incomplete
        // (`ultra_scan`, `scan_engine.cc:2784`). A finished host has nothing
        // in flight; a global ping still out is left unanswered.
        if all_done(ctxs) {
            for (_, (_, handle, _, _)) in in_flight.drain() {
                handle.abort();
            }
            break;
        }
        launch_ready(
            ctxs,
            group,
            rate,
            start,
            &mut set,
            &mut in_flight,
            &mut round,
            connect,
        );

        // The earliest host deadline: no wait below runs past it, so a host's
        // work stops at its timeout (decision D4). Nor past the moment a
        // host's pacing (its send delay, or a rate-limit wait) lets it send
        // again, so a waiting host is not left until some probe completes;
        // nor past the moment `--min-rate` forces a send, or `--max-rate`
        // lets one go (`UltraScanInfo::sendOK`, `scan_engine.cc:1036-1070`).
        // A forced send still due finds no host with work: a host with work
        // took one, and a retransmission that marked its wait went on
        // `launch_ready`'s second pass; only an event below can give one
        // some. (Unless `--min-rate` fell behind during an unforced first
        // pass whose gate was shut: then the second pass marks the wait and
        // the retransmission waits for that event; see
        // `connect-scan-host-order`.)
        let deadline = wait_deadline(ctxs, group, rate, &in_flight, now_us(start));
        // The wait below begins (`waitForResponses`, `scan_engine.cc:2546`),
        // and only looks for replies already in when a probe may go at once:
        // it takes one that has come, if any, as 7.94's `select` with a zero
        // timeout (`scan_engine_connect.cc:543-554`), without a timer, which
        // tokio would round up to its next millisecond.
        let now = now_us(start);
        group.wait_begins(now);
        let look = may_send_at_once(ctxs, group, rate, in_flight.len(), now);

        if set.is_empty() {
            // Nothing in flight. Either the whole group is finished, or the rate
            // limiter is holding us back.
            if all_done(ctxs) {
                break;
            }
            // With work left but nothing active, the *only* thing that can be
            // holding us is the rate limiter (a host with an unscanned port always
            // clears its own congestion window when its active count is 0, so
            // `launch_ready` would otherwise have dispatched). If it is holding,
            // sleep until it reopens; then loop back to launch.
            //
            // A previous version `break`ed when the verdict here was *not*
            // TooEarly — but that was reachable, and wrong: the rate interval can
            // elapse in the gap between `launch_ready`'s own rate check and this
            // one, so a "not too early" verdict here just means the ready work
            // should be launched on the next iteration, not that the scan is
            // stuck. Retrying (never breaking) classifies every port; it cannot
            // spin, because `launch_ready` dispatches whenever a host can send.
            //
            // A host's pacing (its send delay, or a rate-limit wait) can hold
            // every host back too, so the sleep is until whichever reopens
            // first; `deadline` carries it, and the hosts' own deadlines.
            // Missing it here would busy-loop instead of waiting.
            let now = now_us(start);
            let rate_wait = match rate.verdict(now) {
                RateVerdict::TooEarly(t) => Some(t.saturating_sub(now)),
                _ => None,
            };
            let wait = [rate_wait, deadline].into_iter().flatten().min();
            if look {
                tokio::task::yield_now().await;
            } else if let Some(w) = wait {
                tokio::time::sleep(micros_to_duration(w)).await;
            } else {
                // Nothing to wait for should mean the next pass sends, the
                // wait just begun having cleared the group's count; should a
                // gate still hold, yield rather than spin the thread.
                tokio::task::yield_now().await;
            }
            continue;
        }

        wait_for_connects(
            ctxs,
            group,
            rate,
            &mut set,
            &mut in_flight,
            start,
            deadline,
            look,
        )
        .await;
    }
}

/// The time to the first moment something is due with no connect done, in
/// microseconds at `now`: a host's deadline, a connect's expiry, a host's
/// pacing, or `--min-rate`'s or `--max-rate`'s next send.
fn wait_deadline(
    ctxs: &[HostCtx],
    group: &GroupScheduler,
    rate: &RateLimiter,
    in_flight: &InFlight,
    now: i64,
) -> Option<i64> {
    let min_rate_wait = rate
        .must_send_at()
        .map(|t| t.saturating_sub(now))
        .filter(|w| *w > 0);
    let max_rate_wait = match rate.verdict(now) {
        RateVerdict::TooEarly(t) => Some(t.saturating_sub(now)).filter(|w| *w > 0),
        _ => None,
    };
    [
        earliest_deadline(ctxs),
        earliest_expiry(ctxs, group, in_flight, now),
        pacing_wait(ctxs, now),
        min_rate_wait,
        max_rate_wait,
    ]
    .into_iter()
    .flatten()
    .min()
}

/// One wait for connects in flight, begun with `deadline` and `look` as
/// [`wait_deadline`] and [`may_send_at_once`] give them (`waitForResponses`,
/// `scan_engine.cc:2543-2571`): rounds, each taking every connect that is
/// done, as one `select` serves every socket ready
/// (`do_one_select_round`, `scan_engine_connect.cc:575-600`), for as long as
/// a round finds one and one is still in flight. So the pass over the hosts
/// is made once a wait, not once a connect (`scan-many-hosts-slow`). With
/// every host finished only a global ping can be left, and it is not waited
/// for.
#[allow(clippy::too_many_arguments)]
async fn wait_for_connects(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    rate: &RateLimiter,
    set: &mut JoinSet<Done>,
    in_flight: &mut InFlight,
    start: Instant,
    mut deadline: Option<i64>,
    mut look: bool,
) {
    let began_with = ctxs.iter().filter(|c| !c.finished()).count();
    loop {
        let mut joined = match deadline {
            _ if look => {
                let ready = set.try_join_next_with_id();
                if ready.is_none() {
                    tokio::task::yield_now().await;
                }
                ready
            }
            Some(w) => {
                tokio::select! {
                    j = set.join_next_with_id() => j,
                    // One done in the same moment still counts, as `select`
                    // gives every socket ready before any probe expires.
                    () = tokio::time::sleep(micros_to_duration(w)) => {
                        set.try_join_next_with_id()
                    }
                }
            }
            None => set.join_next_with_id().await,
        };
        let mut took = false;
        while let Some(done) = joined {
            // A cancelled probe's slot was freed when its host timed out, or
            // it timed out first; one that finished in the race with that is
            // dropped like the rest.
            if let Ok((id, (idx, sent, sent_us, res))) = done {
                if in_flight.remove(&id).is_some() {
                    take_result(ctxs, group, idx, sent, sent_us, &res, now_us(start));
                    took = true;
                }
            }
            joined = set.try_join_next_with_id();
        }
        if !took || in_flight.is_empty() || all_done(ctxs) {
            return;
        }
        let now = now_us(start);
        deadline = wait_deadline(ctxs, group, rate, in_flight, now);
        look = may_send_at_once(ctxs, group, rate, in_flight.len(), now)
            || retires_a_host(ctxs, group, rate, began_with, in_flight.len(), now);
    }
}

/// Whether a host has finished since a wait began with `began_with`
/// unfinished, with the group's gate open: 7.94 has yet to retire it, and
/// its `sendOK` gives now for its time (`scan_engine.cc:546-550`,
/// `:1049-1060`), so the wait only looks for replies already in and the next
/// pass goes on, with the timing pings due. Until retired it is still among
/// 7.94's incomplete hosts (`:391`).
fn retires_a_host(
    ctxs: &[HostCtx],
    group: &GroupScheduler,
    rate: &RateLimiter,
    began_with: usize,
    open: usize,
    now_us: i64,
) -> bool {
    ctxs.iter().filter(|c| !c.finished()).count() < began_with
        && group_gate(group, rate, began_with, open, now_us).is_some()
}

/// Take what became of one connect, of what `sent` says, sent to host `idx`
/// at `sent_us`, at `now`.
fn take_result(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    idx: usize,
    sent: Sent,
    sent_us: i64,
    res: &ConnectResult,
    now: i64,
) {
    let ctx = &mut ctxs[idx];
    // An answer, open, closed, or an ICMP-reported failure.
    let answered = matches!(res.state, PortState::Open | PortState::Closed)
        || (res.state == PortState::Filtered && res.reason != Reason::NoResponse);
    let probe = match sent {
        Sent::Probe(probe) => probe,
        // A timing ping's answer, whatever it says, is timing only
        // (`scan_engine_connect.cc:324-325`); its silence a drop. Either
        // may end the host: with the ping the last thing in flight, the
        // ports benched at the try limit are given up. A global ping goes to
        // the group and to its host's timeout estimate, its host finished.
        // A ping that reached itself counts as answered, as 7.94 sees to
        // pings before it looks for that (`ConnectFailure::SelfConnect`).
        Sent::Ping => {
            if answered || res.rtt.is_some() {
                ctx.sched.on_ping_reply(rtt_micros(res), sent_us, now);
                group.on_ping_reply(rtt_micros(res), now);
            } else {
                ctx.sched.on_ping_timeout(sent_us, now);
                group.on_ping_timeout(sent_us, now);
            }
            take_given_up(ctx);
            note_finished(ctx, idx, group);
            return;
        }
        Sent::GlobalPing => {
            if answered || res.rtt.is_some() {
                ctx.sched.on_global_ping_reply(rtt_micros(res), now);
                group.on_global_ping_reply(rtt_micros(res), now);
            } else {
                group.on_global_ping_timeout(sent_us, now);
            }
            return;
        }
    };
    // An answer: the port takes its state and is not probed again, as 7.94
    // updates it at once and marks only `no-response` timed out
    // (`scan_engine_connect.cc:321-322`). An ICMP failure does not make the
    // host up: 7.94 sets `HOST_DOWN`. Whether it adjusts timing is
    // `adjust_timing`'s rule: not for a filtered answer to a retry, nor a
    // closed one under `--open` (`scan_engine.cc:2107-2133`); the connect
    // scan is no `noresp_open_scan`. Whether it may become the host's ping
    // probe is `adjust_ping`'s (`:2105-2151`, `:2174-2184`).
    if answered {
        if ctx.sched.adjusts_timing(probe.tryno, res.state, false) {
            ctx.sched.on_reply(probe, rtt_micros(res), sent_us, now);
            group.on_reply(probe.tryno, rtt_micros(res), sent_us, now);
        } else {
            ctx.sched.on_reply_untimed(probe, rtt_micros(res), now);
            group.on_reply_untimed(rtt_micros(res), now);
        }
        if ctx.sched.adjusts_ping(res.state, false) {
            ctx.sched.offer_ping(probe.port, CONNECT_PING_SCORE);
        }
        ctx.finals.push((probe.port, res.state, res.reason));
        if res.state != PortState::Filtered {
            ctx.host.state = HostState::Up;
        }
    } else {
        if res.rtt.is_some() {
            nmap_core::debug!(1, "Detected likely self-connect on port {}", probe.port);
        }
        ctx.sched.on_timeout(probe);
        group.on_timeout();
    }
    take_given_up(ctx);
    note_finished(ctx, idx, group);
}

/// Any port given up on, a timed-out one or one waiting on the bench, is
/// filtered for want of an answer.
fn take_given_up(ctx: &mut HostCtx) {
    for Probe { port, .. } in ctx.sched.take_given_up() {
        ctx.finals
            .push((port, PortState::Filtered, Reason::NoResponse));
    }
}

/// When a connect host `idx` sent at `sent_us` times out: its host's probe
/// timeout now (`probeTimeout`, `scan_engine.cc:507-518`), not when it was
/// sent, as 7.94 judges each pass (`processData`, `:2620-2650`); so one
/// sent before the group learned its RTT times out by what it learned. A
/// global ping's is its ping host's (`:2694-2700`).
fn expiry(ctxs: &[HostCtx], group: &GroupScheduler, idx: usize, sent_us: i64) -> i64 {
    let timeout = ctxs.get(idx).map_or(0, |c| c.sched.probe_timeout_us(group));
    sent_us.saturating_add(timeout)
}

/// Time out every connect past its expiry at `now`: cancel it, and take it
/// as unanswered (`markProbeTimedout`, which closes its socket,
/// `scan_engine.cc:1683-1688`).
fn expire_in_flight(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    in_flight: &mut InFlight,
    now: i64,
) {
    let expired: Vec<Id> = in_flight
        .iter()
        .filter(|(_, (idx, _, _, sent_us))| expiry(ctxs, group, *idx, *sent_us) <= now)
        .map(|(id, _)| *id)
        .collect();
    let silent = ConnectResult {
        state: PortState::Filtered,
        reason: Reason::NoResponse,
        rtt: None,
    };
    for id in expired {
        if let Some((idx, handle, sent, sent_us)) = in_flight.remove(&id) {
            handle.abort();
            take_result(ctxs, group, idx, sent, sent_us, &silent, now);
        }
    }
}

/// The time to the first connect's expiry, in microseconds, if any is in
/// flight.
fn earliest_expiry(
    ctxs: &[HostCtx],
    group: &GroupScheduler,
    in_flight: &InFlight,
    now: i64,
) -> Option<i64> {
    in_flight
        .values()
        .map(|(idx, _, _, sent_us)| {
            expiry(ctxs, group, *idx, *sent_us)
                .saturating_sub(now)
                .max(0)
        })
        .min()
}

/// A host whose last port resolved, or whose last ping did, stops its clock
/// (`scan_engine.cc:1202`) and is offered to the group as its ping host
/// (`:1187-1196`).
fn note_finished(ctx: &mut HostCtx, idx: usize, group: &mut GroupScheduler) {
    if ctx.sched.is_done() && !ctx.noted {
        ctx.noted = true;
        ctx.host.clock.stop(hostclock::now());
        group.host_finished(idx, ctx.sched.ping_score());
    }
}

/// Retire every incomplete host that is out of time: mark it, stop its clock,
/// and cancel its probes in flight, freeing their group slots
/// (`destroyAllOutstandingProbes`). Its results are discarded at the end.
fn retire_timed_out(ctxs: &mut [HostCtx], group: &mut GroupScheduler, in_flight: &mut InFlight) {
    let now = hostclock::now();
    for (idx, ctx) in ctxs.iter_mut().enumerate() {
        if ctx.finished() || !ctx.host.clock.timed_out(now) {
            continue;
        }
        ctx.host.timed_out = true;
        ctx.host.clock.stop(now);
        // Retired with the finished (`removeCompletedHosts`,
        // `scan_engine.cc:1187-1196`).
        ctx.noted = true;
        group.host_finished(idx, ctx.sched.ping_score());
        let mine: Vec<Id> = in_flight
            .iter()
            .filter(|(_, (i, _, _, _))| *i == idx)
            .map(|(id, _)| *id)
            .collect();
        for id in &mine {
            if let Some((_, handle, _, _)) = in_flight.remove(id) {
                handle.abort();
            }
        }
        group.on_cancel(u32::try_from(mine.len()).unwrap_or(u32::MAX));
    }
}

/// The time to the first incomplete host's deadline, in microseconds, if any
/// host has one running.
fn earliest_deadline(ctxs: &[HostCtx]) -> Option<i64> {
    let now = hostclock::now();
    ctxs.iter()
        .filter(|c| !c.finished())
        .filter_map(|c| c.host.clock.micros_until_timeout(now))
        .min()
}

/// Launch as many probes as the rate limiter, the group window, and each host's
/// own congestion window currently permit, offered to the hosts in 7.94's
/// order ([`SendOrder`](nmap_core::engine::SendOrder)): retransmissions in
/// rounds from the first host, then benched and fresh probes going round
/// the hosts from where `round` left off, the hosts by address
/// ([`HostRound`]). The group's gate ([`group_gate`]) is checked before
/// each host: `--max-rate` too early, or the window full and `--min-rate`
/// not behind, ends that kind's turn; `--min-rate` behind forces the send
/// past the host's gates (`sendOK`, `scan_engine.cc:552-560`).
#[allow(clippy::too_many_arguments)]
fn launch_ready<C, F>(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    rate: &mut RateLimiter,
    start: Instant,
    set: &mut JoinSet<Done>,
    in_flight: &mut InFlight,
    round: &mut HostRound,
    connect: C,
) where
    C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
    F: Future<Output = ConnectResult> + Send + 'static,
{
    send_pings(ctxs, group, rate, start, set, in_flight, connect);
    // A pass after which `--min-rate` is still behind, a host having marked
    // its rate-limit wait (`scan_engine.cc:2466-2476`), is followed by
    // another at once: 7.94's wait for replies ends at once while a forced
    // send is due (`waitForResponses`, `:1065-1072`), and its next pass
    // sends the retransmission, its try number now recorded (`:2475-2477`).
    // Anything else the forced gates allow went in the first pass. The
    // driver's own wake skips a forced send already due.
    for _ in 0..2 {
        let mut order = round.pass(|i| ctxs[i].finished());
        let incomplete = ctxs.iter().filter(|c| !c.finished()).count();
        let mut clock = PassClock::new(start);
        while let Some((idx, kind)) = order.next_offer() {
            clock.turn(kind);
            let (now, clock_now) = (clock.us, clock.host);
            let gate = group_gate(group, rate, incomplete, in_flight.len(), now);
            let Some(forced) = gate else {
                order.close_phase();
                continue;
            };
            let ctx = &mut ctxs[idx];
            // A host out of time sends nothing more (`sendOK`,
            // `scan_engine.cc:546`); the next pass retires it. `take` applies
            // the host's own gates: its pacing (the send delay, a rate-limit
            // wait) and its window.
            let taken = if ctx.finished() || ctx.host.clock.timed_out(clock_now) {
                None
            } else {
                ctx.sched.take(kind, now, forced, group)
            };
            let Some(probe) = taken else {
                order.sent(false);
                continue;
            };
            // The host's clock starts with its first probe
            // (`ultrascan_host_timeout_init`, `scan_engine.cc:2247`).
            ctx.host.clock.start(clock_now);
            group.on_send();
            rate.record_send(now_us(start));
            let timeout = connect_timeout(&ctx.sched, group);
            let addr = SocketAddr::new(ctx.host.address, probe.port);
            spawn_connect(
                set,
                in_flight,
                connect,
                idx,
                Sent::Probe(probe),
                addr,
                timeout,
                start,
            );
            clock.read();
            order.sent(true);
        }
        round.end(&order);
        if !matches!(rate.verdict(now_us(start)), RateVerdict::MustSend) {
            break;
        }
    }
}

/// The round of `ctxs`' hosts, in 7.94's order ([`HostRound`]), from the
/// first.
fn round_of(ctxs: &[HostCtx]) -> HostRound {
    let addrs: Vec<IpAddr> = ctxs.iter().map(|c| c.host.address).collect();
    HostRound::new(&addrs)
}

/// The sockets `select` can watch, less those 7.94 keeps in reserve
/// (`ConnectScanInfo`, `scan_engine_connect.cc:95-105`): on Windows
/// `FD_SETSIZE` is Winsock's 64, of which 63 may be scan sockets; elsewhere
/// it is 1024, less 10 to keep descriptor numbers under it.
#[cfg(windows)]
const FD_SETSIZE_ROOM: usize = 64 - 1;
#[cfg(not(windows))]
const FD_SETSIZE_ROOM: usize = 1024 - 10;

/// The most sockets the connect scan holds open at once
/// (`ConnectScanInfo::maxSocketsAllowed`, `scan_engine_connect.cc:91-127`):
/// what `select` can watch, `--max-parallelism` if lower, and on Unix the
/// open-file limit, raised to its hard limit first, less 10 for the files
/// the scan keeps open, and at least 5.
fn max_sockets_allowed(max_parallelism: usize) -> usize {
    #[cfg(unix)]
    let files = open_file_room(max_sd());
    #[cfg(not(unix))]
    let files = usize::MAX;
    socket_cap(max_parallelism, files)
}

/// [`max_sockets_allowed`] with room for `files` more open files.
fn socket_cap(max_parallelism: usize, files: usize) -> usize {
    let mut cap = FD_SETSIZE_ROOM;
    if max_parallelism > 0 && max_parallelism < cap {
        cap = max_parallelism;
    }
    cap.min(files)
}

/// The sockets an open-file limit of `max_sd` leaves the scan: 10 fewer,
/// and at least 5 (`scan_engine_connect.cc:110-125`). No limit leaves room
/// for any number: 7.94 reads an unlimited limit as 0, and so allows 5
/// (`set_max_open_descriptors`, `netutil.cc:3813-3850`, `:3880-3882`), a difference
/// `scan-engine-sends-between-waits` records.
#[cfg(unix)]
fn open_file_room(max_sd: Option<u64>) -> usize {
    match max_sd {
        None => usize::MAX,
        Some(n) => usize::try_from(n.saturating_sub(10))
            .unwrap_or(usize::MAX)
            .max(5),
    }
}

/// The process's open-file limit, its soft limit first raised to its hard
/// limit, as 7.94's `max_sd` does (`set_max_open_descriptors(-1)`,
/// `netutil.cc:3813-3850`, `:3880-3882`); `None` for no limit. A raise the system refuses
/// leaves the limit as it was, which is read back.
#[cfg(unix)]
fn max_sd() -> Option<u64> {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    let now = getrlimit(Resource::Nofile);
    let soft = now.current?;
    if now.maximum.is_none_or(|hard| soft < hard) {
        let _ = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: now.maximum,
                maximum: now.maximum,
            },
        );
    }
    getrlimit(Resource::Nofile).current
}

/// The group's gate before a send at `now_us` (`GroupScanStats::sendOK`,
/// `scan_engine.cc:322-404`), with `incomplete` hosts not yet done and
/// `open` sockets: `None` when the sockets are all in use
/// (`ConnectScanInfo::sendOK`, `:330`), the group sent since its last wait
/// and that was too long ago (`:333-343`), `--max-rate` says too early, or,
/// `--min-rate` not behind, the group sent 50 probes since its last wait
/// (`:381`) or its window is full; else whether `--min-rate` forces the
/// send past the host's own gates (`sendOK`, `:552-560`).
fn group_gate(
    group: &GroupScheduler,
    rate: &RateLimiter,
    incomplete: usize,
    open: usize,
    now_us: i64,
) -> Option<bool> {
    if group.sockets_full(open) || group.waited_too_long_ago(now_us) {
        return None;
    }
    match rate.verdict(now_us) {
        RateVerdict::TooEarly(_) => None,
        RateVerdict::MustSend => Some(true),
        _ => (!group.sent_enough_for_one_wait() && group.may_admit(incomplete)).then_some(false),
    }
}

/// Whether a probe may go at `now_us`, a wait just begun: 7.94 begins
/// its wait for replies by clearing the group's count of sends since the
/// last (`waitForResponses`, `scan_engine.cc:2546-2548`), then waits only
/// until `UltraScanInfo::sendOK` lets a probe go (`:2552`, `:1026-1079`).
/// So a pass the 50-send cap or the time since the last wait stopped
/// looks for replies already in and goes on, as does one after which
/// `--min-rate` is behind (`:1065-1068`), where one a window stopped waits
/// for a reply or a timeout. With `open` sockets.
fn may_send_at_once(
    ctxs: &[HostCtx],
    group: &GroupScheduler,
    rate: &RateLimiter,
    open: usize,
    now_us: i64,
) -> bool {
    let incomplete = ctxs.iter().filter(|c| !c.finished()).count();
    let Some(forced) = group_gate(group, rate, incomplete, open, now_us) else {
        return false;
    };
    let clock_now = hostclock::now();
    ctxs.iter().any(|c| {
        !c.finished()
            && !c.host.clock.timed_out(clock_now)
            && c.sched.ready_to_send(now_us, forced, group)
    })
}

/// How long a connect task may wait for its own answer: the longest the
/// probe's timeout can grow to, `--max-rtt-timeout`, or its timeout now if
/// that is longer. The driver times it out sooner, by its host's timeout as
/// it stands ([`expire_in_flight`]); this only bounds a task left alone.
fn connect_timeout(sched: &HostScheduler, group: &GroupScheduler) -> i64 {
    sched
        .probe_timeout_us(group)
        .max(group.max_probe_timeout_us())
}

/// Spawn one connect to `addr`, of what `sent` says, for host `idx`, given
/// up on after `timeout_us`.
#[allow(clippy::too_many_arguments)]
fn spawn_connect<C, F>(
    set: &mut JoinSet<Done>,
    in_flight: &mut InFlight,
    connect: C,
    idx: usize,
    sent: Sent,
    addr: SocketAddr,
    timeout_us: i64,
    start: Instant,
) where
    C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
    F: Future<Output = ConnectResult> + Send + 'static,
{
    let timeout = micros_to_duration(timeout_us);
    let sent_us = now_us(start);
    let handle = set.spawn(async move { (idx, sent, sent_us, connect(addr, timeout).await) });
    in_flight.insert(handle.id(), (idx, handle, sent, sent_us));
}

/// Send the timing pings due, before any probe, as 7.94's main loop does
/// (`doAnyPings`, `scan_engine.cc:2333-2365`, `:2789`): each unfinished
/// host's own, then the group's global ping to its ping host. Each passes
/// the group's gate first (`gstats->sendOK`): `--max-rate`, then
/// `--min-rate` forcing it, else the group window.
#[allow(clippy::too_many_arguments)]
fn send_pings<C, F>(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    rate: &mut RateLimiter,
    start: Instant,
    set: &mut JoinSet<Done>,
    in_flight: &mut InFlight,
    connect: C,
) where
    C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
    F: Future<Output = ConnectResult> + Send + 'static,
{
    let incomplete = ctxs.iter().filter(|c| !c.finished()).count();
    let group_ok = |group: &GroupScheduler, rate: &RateLimiter, open: usize| {
        group_gate(group, rate, incomplete, open, now_us(start))
    };
    let clock_now = hostclock::now();
    for (idx, ctx) in ctxs.iter_mut().enumerate() {
        let Some(forced) = group_ok(group, rate, in_flight.len()) else {
            return;
        };
        if ctx.finished() || ctx.host.clock.timed_out(clock_now) {
            continue;
        }
        let Some(port) = ctx.sched.take_ping(now_us(start), group, forced) else {
            continue;
        };
        group.on_send();
        rate.record_send(now_us(start));
        let timeout = connect_timeout(&ctx.sched, group);
        let addr = SocketAddr::new(ctx.host.address, port);
        spawn_connect(
            set,
            in_flight,
            connect,
            idx,
            Sent::Ping,
            addr,
            timeout,
            start,
        );
    }
    if group_ok(group, rate, in_flight.len()).is_none() {
        return;
    }
    if let Some(idx) = group.take_global_ping(now_us(start)) {
        let ctx = &ctxs[idx];
        // A ping host always has a ping probe.
        if let Some(port) = ctx.sched.ping_port() {
            rate.record_send(now_us(start));
            let timeout = connect_timeout(&ctx.sched, group);
            let addr = SocketAddr::new(ctx.host.address, port);
            spawn_connect(
                set,
                in_flight,
                connect,
                idx,
                Sent::GlobalPing,
                addr,
                timeout,
                start,
            );
        }
    }
}

/// The time to the first moment an unfinished host's pacing lets it send,
/// in microseconds, if any host is held by it.
fn pacing_wait(ctxs: &[HostCtx], now: i64) -> Option<i64> {
    ctxs.iter()
        .filter(|c| !c.finished())
        .filter_map(|c| c.sched.send_wait_until())
        .map(|t| t.saturating_sub(now))
        .filter(|w| *w > 0)
        .min()
}

fn all_done(ctxs: &[HostCtx]) -> bool {
    ctxs.iter().all(HostCtx::finished)
}

/// Microseconds since the scan started, saturating into `i64` (a scan never runs
/// long enough to approach the `i64::MAX` µs ceiling, ~292,000 years).
fn now_us(start: Instant) -> i64 {
    i64::try_from(start.elapsed().as_micros()).unwrap_or(i64::MAX)
}

/// Convert a µs count into a `Duration`, clamping a non-positive value to zero.
fn micros_to_duration(us: i64) -> Duration {
    Duration::from_micros(u64::try_from(us).unwrap_or(0))
}

/// The round-trip time to report for an `ack`, in µs. `verdict` always attaches an
/// RTT for open/closed; fall back to a small positive value if it somehow didn't
/// (never zero — the estimator treats a tiny sample as 10 ms anyway).
fn rtt_micros(res: &ConnectResult) -> i64 {
    match res.rtt {
        Some(d) => i64::try_from(d.as_micros()).unwrap_or(i64::MAX),
        None => 1000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A scan's start that keeps its clock at 0: an hour from now, as
    /// [`now_us`] gives 0 until then. Nothing times out, and no pass goes on
    /// too long since a wait, however slow the machine, or Miri, whose clock
    /// goes by the code run.
    fn stopped_clock() -> Instant {
        Instant::now()
            .checked_add(Duration::from_secs(3600))
            .expect("an hour from now")
    }

    /// Long enough for a scan that does not stall, by Miri's clock too.
    const NO_STALL: Duration = Duration::from_secs(if cfg!(miri) { 600 } else { 10 });

    /// [`connect_scan_with`] with room for as many sockets as `select`
    /// watches, not what the system allows, which Miri cannot ask it.
    async fn scan_with<C, F>(
        targets: &[IpAddr],
        config: &ConnectScanConfig,
        connect: C,
    ) -> ScanResults
    where
        C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
        F: Future<Output = ConnectResult> + Send + 'static,
    {
        connect_scan_with(targets, config, FD_SETSIZE_ROOM, connect).await
    }

    fn cfg(ports: Vec<u16>) -> ConnectScanConfig {
        ConnectScanConfig {
            ports,
            template: TimingTemplate::Normal,
            params: TimingParams::default(),
            source: None,
            max_parallelism: 0,
        }
    }

    #[test]
    fn micros_to_duration_clamps_negative() {
        assert_eq!(micros_to_duration(-5), Duration::ZERO);
        assert_eq!(micros_to_duration(2000), Duration::from_micros(2000));
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn scans_open_and_closed_ports_on_localhost() {
        // One live listener (open) and one bound-then-freed port (closed).
        let open_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let open_port = open_listener.local_addr().unwrap().port();

        let closed_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let results = connect_scan(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &cfg(vec![open_port, closed_port]),
        )
        .await;

        assert_eq!(results.hosts.len(), 1);
        let host = &results.hosts[0];
        assert_eq!(host.state, HostState::Up);

        let open = host.ports.iter().find(|p| p.number == open_port).unwrap();
        assert_eq!(open.state, PortState::Open);
        assert_eq!(open.reason, Reason::ConnAccept);

        let closed = host.ports.iter().find(|p| p.number == closed_port).unwrap();
        assert_eq!(closed.state, PortState::Closed);
        assert_eq!(closed.reason, Reason::ConnRefused);
        // OS detection goes by it.
        assert!(host.rtt.is_some());

        let numbers: Vec<u16> = host.ports.iter().map(|p| p.number).collect();
        let mut sorted = numbers.clone();
        sorted.sort_unstable();
        assert_eq!(numbers, sorted);
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn scans_multiple_hosts_as_one_group() {
        // A listener on 127.0.0.1 only; scan it plus 127.0.0.2 (also loopback).
        // Both hosts must be scanned and every port classified — exercises the
        // shared group window across hosts.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();

        let closed = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let targets = [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ];
        let results = connect_scan(&targets, &cfg(vec![port, closed_port])).await;

        assert_eq!(results.hosts.len(), 2);
        // Every host classified both ports (2 ports each).
        for h in &results.hosts {
            assert_eq!(h.ports.len(), 2, "host {:?} missing ports", h.address);
        }
        // The listener's port is open on 127.0.0.1.
        let h1 = &results.hosts[0];
        assert_eq!(h1.address, targets[0]);
        assert_eq!(
            h1.ports.iter().find(|p| p.number == port).unwrap().state,
            PortState::Open
        );
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn congestion_window_bounds_a_large_closed_range() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = listener.local_addr().unwrap().port();
        drop(listener);

        let ports: Vec<u16> = (base..base.saturating_add(20)).collect();
        let mut c = cfg(ports.clone());
        c.max_parallelism = 4;
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        assert_eq!(results.hosts[0].ports.len(), ports.len());
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn group_scan_completes_on_a_multithread_runtime() {
        // Liveness/functional check: the whole group loop must run to completion
        // on a real multi-threaded runtime — no deadlock, no lost task, every port
        // classified (the winlsof-class hang is the risk this guards). Race-freedom
        // itself is structural, not checked here: all scheduler state is mutated by
        // the single driver task and probe tasks capture only Copy/owned data, so
        // `JoinSet::spawn`'s Send bound rejects shared mutable state at compile
        // time. (Full-program TSan of tokio's multi-thread scheduler reports
        // runtime-internal false positives, so it is not used as a gate.)
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = listener.local_addr().unwrap().port();
        drop(listener);

        let ports: Vec<u16> = (base..base.saturating_add(16)).collect();
        let targets = [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ];
        let results = connect_scan(&targets, &cfg(ports.clone())).await;
        assert_eq!(results.hosts.len(), 2);
        for h in &results.hosts {
            assert_eq!(h.ports.len(), ports.len());
        }
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn max_rate_paces_without_stalling() {
        // With a max-rate set, a small closed-port scan must still complete and
        // classify every port (the rate-limit sleep path must not hang).
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = listener.local_addr().unwrap().port();
        drop(listener);

        let ports: Vec<u16> = (base..base.saturating_add(8)).collect();
        let mut c = cfg(ports.clone());
        c.params.max_rate = Some(5000.0); // 200 µs spacing
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        assert_eq!(results.hosts[0].ports.len(), ports.len());
    }

    /// A host slowed by `--scan-delay` past its `--host-timeout` is marked timed
    /// out near its budget, its ports discarded (D3), and the scan ends then,
    /// not when the ports would have run out (D4): 3,000 ports at 20 ms apart
    /// is a minute; the budget is 300 ms.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_host_past_its_budget_times_out_at_the_deadline() {
        let mut c = cfg((1..=3000).collect());
        c.params.scan_delay_ms = 20;
        c.params.host_timeout_ms = 300;
        let started = Instant::now();
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        let took = started.elapsed();
        let h = &results.hosts[0];
        assert!(h.timed_out, "{h:?}");
        assert!(
            h.ports.is_empty(),
            "partial results discarded: {:?}",
            h.ports.len()
        );
        assert!(h.clock.used_ms(hostclock::now()) > 300);
        assert!(!h.clock.is_running(), "stopped when retired");
        assert!(
            took < Duration::from_secs(5),
            "ended at the deadline, took {took:?}"
        );
        assert!(
            took >= Duration::from_millis(300),
            "not before it, took {took:?}"
        );
    }

    /// A budget the scan fits in changes nothing.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_host_within_its_budget_is_reported_whole() {
        let mut c = cfg(vec![1, 2, 3]);
        c.params.host_timeout_ms = 60_000;
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        let h = &results.hosts[0];
        assert!(!h.timed_out);
        assert_eq!(h.ports.len(), 3);
        assert!(h.clock.used_ms(hostclock::now()) <= 60_000);
    }

    /// Q4: a host that finishes inside its budget is kept, however small the
    /// budget (7.94 keeps a one-port host under `--host-timeout 1ms`). Here
    /// 50 ms, so a loaded machine does not make the test flaky.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_small_budget_that_is_met_keeps_the_host() {
        let mut c = cfg(vec![1]);
        c.params.host_timeout_ms = 50;
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        let h = &results.hosts[0];
        assert!(!h.timed_out, "{h:?}");
        assert_eq!(h.ports.len(), 1);
    }

    /// With no budget (the default) a host never times out, and its clock has
    /// none.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn no_budget_no_timeout() {
        let mut c = cfg(vec![1, 2]);
        c.params.scan_delay_ms = 5;
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        let h = &results.hosts[0];
        assert!(!h.timed_out);
        assert_eq!(h.clock.budget_ms(), 0);
        assert_eq!(h.ports.len(), 2);
    }

    /// Each host has its own clock, started at its own first probe: of two
    /// hosts under the same budget and delay, both time out, and the group
    /// ends near one budget, not two.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn each_host_has_its_own_clock() {
        let mut c = cfg((1..=2000).collect());
        c.params.scan_delay_ms = 20;
        c.params.host_timeout_ms = 300;
        let started = Instant::now();
        let results = connect_scan(
            &[
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            ],
            &c,
        )
        .await;
        assert!(
            results.hosts.iter().all(|h| h.timed_out),
            "{:?}",
            results.hosts
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A host context for the group loop, with its own ports and budget.
    fn ctx(ip: Ipv4Addr, ports: &[u16], budget_ms: u64, max_par: u32) -> HostCtx {
        ctx_with_delay(ip, ports, budget_ms, max_par, 0)
    }

    /// [`ctx`] with a `--scan-delay` of `delay_ms`.
    fn ctx_with_delay(
        ip: Ipv4Addr,
        ports: &[u16],
        budget_ms: u64,
        max_par: u32,
        delay_ms: i64,
    ) -> HostCtx {
        let mut host = Host::new(IpAddr::V4(ip), HostState::Down);
        host.clock = HostClock::new(budget_ms);
        let params = TimingParams {
            scan_delay_ms: delay_ms,
            ..TimingParams::default()
        };
        HostCtx {
            sched: HostScheduler::with_params(ports, TimingTemplate::Normal, params, 0, max_par),
            host,
            finals: Vec::new(),
            noted: false,
        }
    }

    /// The driver sleeps until the soonest host may send again, skipping
    /// finished hosts and hosts free to send now.
    #[test]
    fn pacing_waits_for_the_soonest_host() {
        let slow = ctx_with_delay(Ipv4Addr::LOCALHOST, &[1, 2], 1_000, 0, 30);
        let fast = ctx_with_delay(Ipv4Addr::new(127, 0, 0, 2), &[1, 2], 1_000, 0, 10);
        let free = ctx_with_delay(Ipv4Addr::new(127, 0, 0, 3), &[1, 2], 1_000, 0, 0);
        let mut ctxs = vec![slow, fast, free];
        let lone = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        assert_eq!(pacing_wait(&ctxs, 0), Some(10_000), "first probes wait too");
        assert!(ctxs[0].sched.next_probe(30_000, &lone).is_some());
        assert!(ctxs[1].sched.next_probe(10_000, &lone).is_some());
        assert_eq!(pacing_wait(&ctxs, 14_000), Some(6_000));
        assert_eq!(
            pacing_wait(&ctxs, 20_000),
            Some(40_000),
            "the fast host may send"
        );
        assert_eq!(pacing_wait(&ctxs, 60_000), None);
        ctxs[1].host.timed_out = true;
        assert_eq!(
            pacing_wait(&ctxs, 14_000),
            Some(46_000),
            "a finished host is skipped"
        );
    }

    /// A host's clock stops when its last port resolves (`scan_engine.cc:1202`),
    /// not when its group ends: a one-port host sharing a group with a slow
    /// one has spent a moment, not the slow host's time, and is not out of a
    /// budget the slow host's scan alone would exceed.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_host_that_finishes_stops_its_clock() {
        let mut ctxs = vec![
            ctx(Ipv4Addr::LOCALHOST, &[1], 200, 0),
            ctx_with_delay(
                Ipv4Addr::new(127, 0, 0, 2),
                &(1..=2000).collect::<Vec<_>>(),
                600,
                0,
                20,
            ),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut rate = RateLimiter::new(None, None);
        run_group(&mut ctxs, &mut group, &mut rate, |a, t| {
            tcp_connect(None, a, t)
        })
        .await;
        let now = hostclock::now();
        let fast = &ctxs[0].host.clock;
        assert!(!fast.is_running());
        assert!(fast.used_ms(now) < 100, "used {} ms", fast.used_ms(now));
        assert!(!fast.timed_out(now));
        assert!(ctxs[1].host.timed_out, "the slow host ran out");
    }

    /// A host's clock starts at its own first probe
    /// (`ultrascan_host_timeout_init`, `scan_engine.cc:2247`), not with the
    /// group: with room for one socket, and nothing answering for an hour,
    /// one host's probe goes and the other waits, its time not yet running.
    #[tokio::test]
    async fn a_host_clock_starts_at_its_first_probe() {
        let (mut ctxs, group) = wide_open_with(TimingParams {
            min_rtt_timeout_ms: 3_600_000,
            max_rtt_timeout_ms: 3_600_000,
            initial_rtt_timeout_ms: 3_600_000,
            ..TimingParams::default()
        });
        let mut group = group.with_socket_cap(1);
        let mut rate = RateLimiter::new(None, None);
        let scan = run_group(&mut ctxs, &mut group, &mut rate, silent);
        let ended = tokio::time::timeout(Duration::from_millis(100), scan).await;
        assert!(ended.is_err(), "nothing answered, yet it ended");
        let now = hostclock::now();
        for c in &ctxs {
            let used = c.host.clock.used_ms(now);
            match c.sched.in_flight() {
                0 => assert_eq!(used, 0, "{}: not probed", c.host.address),
                _ => assert!(used > 0, "{}: probed", c.host.address),
            }
        }
        let probed = ctxs.iter().filter(|c| c.sched.in_flight() > 0).count();
        assert_eq!(probed, 1);
    }

    /// Retiring a host out of time cancels its probes in flight and frees the
    /// group slots they held (`destroyAllOutstandingProbes`), leaving other
    /// hosts' probes alone.
    #[tokio::test]
    async fn retiring_a_host_frees_its_slots() {
        let mut ctxs = vec![
            ctx(Ipv4Addr::LOCALHOST, &[1, 2, 3], 1, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 2), &[1], 0, 0),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut set: JoinSet<()> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        for idx in [0, 0, 1] {
            group.on_send();
            let h = set.spawn(std::future::pending());
            let probe = Probe { port: 1, tryno: 0 };
            in_flight.insert(h.id(), (idx, h, Sent::Probe(probe), 0));
        }
        ctxs[0].host.clock.start(hostclock::now());
        tokio::time::sleep(Duration::from_millis(10)).await;
        retire_timed_out(&mut ctxs, &mut group, &mut in_flight);
        assert!(ctxs[0].host.timed_out);
        assert!(!ctxs[1].host.timed_out);
        assert_eq!(
            group.in_flight(),
            1,
            "the retired host's two slots are freed"
        );
        assert_eq!(in_flight.len(), 1);
        assert!(in_flight.values().all(|(i, _, _, _)| *i == 1));
        let mut cancelled = 0;
        set.abort_all();
        while let Some(r) = set.join_next().await {
            if r.is_err_and(|e| e.is_cancelled()) {
                cancelled += 1;
            }
        }
        assert_eq!(cancelled, 3);
    }

    /// A timed-out host keeps why it is up, the first port that answered,
    /// when its ports are dropped (D3), so `--reason` without `-Pn` can say it.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_timed_out_host_keeps_its_liveness_reason() {
        let mut c = cfg((1..=3000).collect());
        c.params.scan_delay_ms = 20;
        c.params.host_timeout_ms = 300;
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        let mut h = results.hosts.into_iter().next().unwrap();
        assert!(h.timed_out && h.ports.is_empty());
        assert_eq!(h.discarded_reason, Some(Reason::ConnRefused));
        h.settle_liveness(false);
        assert_eq!(h.reason, Some(Reason::ConnRefused));
    }

    fn tv(sec: i64) -> Timeval {
        Timeval { sec, usec: 0 }
    }

    /// The verdict at the end is on the total (`nmap.cc:2296`): a host whose
    /// clock came to more than its budget is timed out though it finished in
    /// the loop, its ports dropped (D3) and its liveness reason kept; within
    /// its budget it is kept whole. Its clock is stopped either way.
    #[test]
    fn a_host_is_judged_at_the_end_on_its_total() {
        for (budget, out) in [(500, true), (5000, false)] {
            let mut c = ctx(Ipv4Addr::LOCALHOST, &[80], budget, 0);
            c.host.clock.start(tv(100));
            c.host.clock.stop(tv(101));
            c.host.state = HostState::Up;
            c.finals.push((80, PortState::Closed, Reason::ConnRefused));
            let h = finish_host(c, tv(102));
            assert_eq!(h.timed_out, out, "budget {budget}");
            assert_eq!(h.ports.len(), usize::from(!out));
            assert_eq!(h.discarded_reason, out.then_some(Reason::ConnRefused));
            assert_eq!(h.clock.used_ms(tv(103)), 1000, "stopped, not charged on");
        }
    }

    /// A clock still running at the end is stopped there and judged on it.
    #[test]
    fn a_running_clock_is_stopped_and_judged_at_the_end() {
        let mut c = ctx(Ipv4Addr::LOCALHOST, &[80], 500, 0);
        c.host.clock.start(tv(100));
        let h = finish_host(c, tv(101));
        assert!(h.timed_out);
        assert!(!h.clock.is_running());
        assert_eq!(h.clock.used_ms(tv(105)), 1000);
    }

    /// A connect to a port that never answers: it waits out its timeout and
    /// comes back filtered, as `tcp_connect` does for a dropped SYN. No socket,
    /// so the same on every platform, and under Miri.
    /// A ping that is the last thing in flight ends its host: the ports
    /// benched at the try limit while it was out are given up then, and
    /// reported filtered, not lost.
    #[test]
    fn a_ping_that_ends_a_host_gives_up_its_bench() {
        let ports: Vec<u16> = (1..=10).collect();
        let mut ctxs = vec![ctx(Ipv4Addr::new(127, 0, 0, 2), &ports, 0, 0)];
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let closed = ConnectResult {
            state: PortState::Closed,
            reason: Reason::ConnRefused,
            rtt: Some(Duration::from_millis(1)),
        };
        let silent = ConnectResult {
            state: PortState::Filtered,
            reason: Reason::NoResponse,
            rtt: None,
        };
        let mut sent = Vec::new();
        while let Some(p) = ctxs[0].sched.next_probe(0, &g) {
            g.on_send();
            sent.push(p);
        }
        assert_eq!(sent.len(), 10);
        for (i, p) in sent.into_iter().enumerate() {
            let res = if i == 0 { &closed } else { &silent };
            take_result(&mut ctxs, &mut g, 0, Sent::Probe(p), 0, res, 1_000);
        }
        // The nine silent ports go again at try 1, the limit, after the
        // second's wait a new try number marks.
        assert_eq!(ctxs[0].sched.next_probe(3_000_000, &g), None);
        let mut retries = Vec::new();
        while let Some(p) = ctxs[0].sched.next_probe(4_000_000, &g) {
            g.on_send();
            retries.push(p);
        }
        assert_eq!(retries.len(), 9);
        assert!(retries.iter().all(|p| p.tryno == 1));
        let ping = ctxs[0].sched.take_ping(5_500_000, &g, true);
        assert_eq!(ping, Some(1), "the closed port is the ping probe");
        g.on_send();
        for p in retries {
            take_result(
                &mut ctxs,
                &mut g,
                0,
                Sent::Probe(p),
                3_000_000,
                &silent,
                6_000_000,
            );
        }
        assert!(!ctxs[0].noted, "benched while the ping is out");
        take_result(
            &mut ctxs,
            &mut g,
            0,
            Sent::Ping,
            5_000_000,
            &closed,
            6_500_000,
        );
        assert!(ctxs[0].noted, "the ping's answer ends the host");
        assert_eq!(ctxs[0].finals.len(), 10, "{:?}", ctxs[0].finals);
    }

    /// Probes sent before the group learned its RTT time out by what it
    /// learned, as 7.94 judges each pass by the timeout as it stands
    /// (`processData`, `scan_engine.cc:2620-2650`): 127.0.0.3's five go at
    /// once beside 127.0.0.2's first five, which are answered at once, so
    /// they time out at some 0.1 s, not the initial second, and their
    /// retries, a second's wait later, end the scan by some 1.2 s, not 2.1.
    #[tokio::test]
    async fn probes_sent_before_the_group_learned_time_out_by_it() {
        let mut ctxs = vec![
            ctx(Ipv4Addr::new(127, 0, 0, 3), &[1, 2, 3, 4, 5], 0, 0),
            ctx(
                Ipv4Addr::new(127, 0, 0, 2),
                &(1..=40).collect::<Vec<_>>(),
                0,
                0,
            ),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut rate = RateLimiter::new(None, None);
        let began = Instant::now();
        run_group(&mut ctxs, &mut group, &mut rate, two_refuses_three_silent).await;
        let took = began.elapsed();
        assert_eq!(ctxs[0].finals.len(), 5);
        assert!(ctxs[0].finals.iter().all(|f| f.1 == PortState::Filtered));
        assert_eq!(ctxs[1].finals.len(), 40);
        // (Miri's clock goes by the code run, so it times nothing.)
        assert!(
            took < Duration::from_millis(1600) || cfg!(miri),
            "took {took:?}"
        );
    }

    /// 127.0.0.2 refuses every connect at once; any other host is silent.
    /// Counts nothing, so tests running beside one that counts leave its
    /// count alone.
    async fn two_refuses_three_silent(addr: SocketAddr, timeout: Duration) -> ConnectResult {
        if addr.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)) {
            ConnectResult {
                state: PortState::Closed,
                reason: Reason::ConnRefused,
                rtt: Some(Duration::from_millis(1)),
            }
        } else {
            silent(addr, timeout).await
        }
    }

    /// A global ping's answer folds into its finished host's own timeout
    /// estimate, which times the next global ping (`scan_engine.cc:1597`,
    /// `:2694-2711`).
    #[test]
    fn a_global_pings_answer_teaches_its_host() {
        let mut ctxs = vec![ctx(Ipv4Addr::new(127, 0, 0, 2), &[1], 0, 0)];
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let p = ctxs[0].sched.next_probe(0, &g).unwrap();
        g.on_send();
        let fast = ConnectResult {
            state: PortState::Closed,
            reason: Reason::ConnRefused,
            rtt: Some(Duration::from_millis(1)),
        };
        take_result(&mut ctxs, &mut g, 0, Sent::Probe(p), 0, &fast, 1_000);
        assert!(ctxs[0].noted);
        let before = ctxs[0].sched.probe_timeout_us(&g);
        let slow = ConnectResult {
            rtt: Some(Duration::from_millis(400)),
            ..fast
        };
        for _ in 0..8 {
            g.on_send();
            take_result(&mut ctxs, &mut g, 0, Sent::GlobalPing, 0, &slow, 400_000);
        }
        let after = ctxs[0].sched.probe_timeout_us(&g);
        assert!(after > before, "{before} -> {after}");
    }

    /// What `tcp_connect` gives for a connect that reached itself.
    const SELF_CONNECT: ConnectResult = ConnectResult {
        state: PortState::Filtered,
        reason: Reason::NoResponse,
        rtt: Some(Duration::from_millis(400)),
    };

    /// A port whose first connect reached itself is tried again, and is as
    /// the second finds it: closed, not open
    /// (`scan_engine_connect.cc:338-360`).
    #[tokio::test]
    async fn a_self_connected_port_is_tried_again() {
        static PROBES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        async fn itself_then_refused(addr: SocketAddr, timeout: Duration) -> ConnectResult {
            if PROBES.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                SELF_CONNECT
            } else {
                refused(addr, timeout).await
            }
        }
        let host = [IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))];
        let results = scan_with(&host, &cfg(vec![40000]), itself_then_refused).await;
        let ports = &results.hosts[0].ports;
        assert_eq!(ports.len(), 1);
        assert_eq!(
            (ports[0].state, ports[0].reason),
            (PortState::Closed, Reason::ConnRefused)
        );
        assert_eq!(PROBES.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// A timing ping that reached itself is answered, its RTT learned, as
    /// 7.94 sees to a ping before it looks for a self-connect
    /// (`scan_engine_connect.cc:324-325`).
    #[test]
    fn a_self_connected_ping_is_answered() {
        for ping in [Sent::Ping, Sent::GlobalPing] {
            let mut ctxs = vec![ctx(Ipv4Addr::new(127, 0, 0, 2), &[1, 2], 0, 0)];
            let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
            // The second port's probe stands in for the ping's slot.
            for port in [1, 2] {
                assert_eq!(ctxs[0].sched.next_probe(0, &g).unwrap().port, port);
                g.on_send();
            }
            let first = Probe { port: 1, tryno: 0 };
            let fast = ConnectResult {
                state: PortState::Closed,
                reason: Reason::ConnRefused,
                rtt: Some(Duration::from_millis(1)),
            };
            take_result(&mut ctxs, &mut g, 0, Sent::Probe(first), 0, &fast, 1_000);
            let before = ctxs[0].sched.probe_timeout_us(&g);
            take_result(&mut ctxs, &mut g, 0, ping, 0, &SELF_CONNECT, 400_000);
            let after = ctxs[0].sched.probe_timeout_us(&g);
            assert!(after > before, "{ping:?}: {before} -> {after}");
        }
    }

    /// A pass the group's gate keeps shut still moves the round: each kind
    /// after the retransmissions takes its first host from it, as 7.94
    /// fetches the host before it checks the gate (`scan_engine.cc:2244`,
    /// `:2268`). Window held to one send: the first pass sends to the
    /// second host; a shut pass moves the round two hosts on; and once the
    /// window opens the next send goes to the first host, not the second
    /// again.
    #[tokio::test]
    async fn a_shut_gate_still_moves_the_round() {
        let ports: Vec<u16> = (1..=10).collect();
        let mut ctxs = vec![
            ctx(Ipv4Addr::new(127, 0, 0, 2), &ports, 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 3), &ports, 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 4), &ports, 0, 0),
        ];
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 1);
        for pass in 0..3 {
            if pass == 2 {
                // A fresh group, its window open again.
                group = GroupScheduler::new(TimingTemplate::Normal, 0, 1);
            }
            let mut rate = RateLimiter::new(None, None);
            launch_ready(
                &mut ctxs,
                &mut group,
                &mut rate,
                Instant::now(),
                &mut set,
                &mut in_flight,
                &mut round,
                silent,
            );
        }
        let held: Vec<u32> = ctxs.iter().map(|c| c.sched.in_flight()).collect();
        assert_eq!(held, [1, 1, 0]);
        set.abort_all();
    }

    /// A send `--min-rate` forces that a host could only use for a
    /// retransmission at a new try number marks that host's wait and goes
    /// to the next host's probe (`scan_engine.cc:2466-2476`), not out at
    /// once.
    #[tokio::test]
    async fn a_forced_send_passes_a_host_marking_its_wait() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut ctxs = vec![
            ctx(Ipv4Addr::new(127, 0, 0, 2), &[1, 2], 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 3), &[1, 2], 0, 0),
        ];
        let a = ctxs[0].sched.next_probe(0, &g).unwrap();
        let _b = ctxs[0].sched.next_probe(0, &g).unwrap();
        ctxs[0].sched.on_timeout(a);
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 1);
        let mut rate = RateLimiter::new(Some(1.0), None);
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        launch_ready(
            &mut ctxs,
            &mut group,
            &mut rate,
            Instant::now(),
            &mut set,
            &mut in_flight,
            &mut round,
            silent,
        );
        assert_eq!(
            (ctxs[0].sched.in_flight(), ctxs[1].sched.in_flight()),
            (1, 1),
            "the forced send went to 127.0.0.3"
        );
        assert!(ctxs[0].sched.send_wait_until().is_some(), "127.0.0.2 waits");
        set.abort_all();
    }

    /// A send `--min-rate` forces whose only taker is a retransmission at a
    /// new try number marks the host's wait, and the pass after, at once,
    /// sends it, as 7.94's does (`scan_engine.cc:1065-1072`, `:2475-2477`),
    /// rather than leaving it to the end of the wait.
    #[tokio::test]
    async fn a_forced_retransmission_goes_on_the_next_pass() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut ctxs = vec![ctx(Ipv4Addr::new(127, 0, 0, 2), &[1, 2], 0, 0)];
        let a = ctxs[0].sched.next_probe(0, &g).unwrap();
        let _b = ctxs[0].sched.next_probe(0, &g).unwrap();
        ctxs[0].sched.on_timeout(a);
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut rate = RateLimiter::new(Some(1.0), None);
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        launch_ready(
            &mut ctxs,
            &mut group,
            &mut rate,
            Instant::now(),
            &mut set,
            &mut in_flight,
            &mut round,
            silent,
        );
        assert_eq!(ctxs[0].sched.in_flight(), 2, "the retransmission went");
        set.abort_all();
    }

    /// `--min-rate` still behind after a pass that sent sends the
    /// retransmission a host's wait held on the pass after, at once, as
    /// 7.94's next pass does (`scan_engine.cc:1065-1072`, `:2475-2477`):
    /// a second behind at 1000 a second, the first pass sends port 3 and
    /// marks port 1's wait, the second sends port 1 again.
    #[tokio::test]
    async fn a_pass_still_behind_is_followed() {
        let g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut ctxs = vec![ctx(Ipv4Addr::new(127, 0, 0, 2), &[1, 2, 3], 0, 0)];
        let a = ctxs[0].sched.next_probe(0, &g).unwrap();
        let _b = ctxs[0].sched.next_probe(0, &g).unwrap();
        ctxs[0].sched.on_timeout(a);
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut rate = RateLimiter::new(Some(1000.0), None);
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        let start = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("a second ago");
        // The driver's last wait ended just now.
        group.wait_ends(now_us(start));
        launch_ready(
            &mut ctxs,
            &mut group,
            &mut rate,
            start,
            &mut set,
            &mut in_flight,
            &mut round,
            silent,
        );
        assert_eq!(ctxs[0].sched.in_flight(), 3, "port 3, then port 1 again");
        set.abort_all();
    }

    /// Two hosts of 60 ports each whose windows, and the group's, are held
    /// open to 100, for the gates between waits to show.
    fn wide_open() -> (Vec<HostCtx>, GroupScheduler) {
        wide_open_with(TimingParams::default())
    }

    fn wide_open_with(params: TimingParams) -> (Vec<HostCtx>, GroupScheduler) {
        let ports: Vec<u16> = (1..=60).collect();
        let ctxs = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)]
            .into_iter()
            .map(|ip| {
                let mut c = ctx(ip, &ports, 0, 0);
                c.sched =
                    HostScheduler::with_params(&ports, TimingTemplate::Normal, params, 100, 0);
                c
            })
            .collect();
        (
            ctxs,
            GroupScheduler::with_params(TimingTemplate::Normal, params, 100, 0),
        )
    }

    /// Run one [`launch_ready`] over `ctxs` started at `start`, returning
    /// how many probes it left in flight.
    fn one_launch(
        ctxs: &mut [HostCtx],
        group: &mut GroupScheduler,
        rate: &mut RateLimiter,
        start: Instant,
    ) -> u32 {
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(ctxs);
        launch_ready(
            ctxs,
            group,
            rate,
            start,
            &mut set,
            &mut in_flight,
            &mut round,
            silent,
        );
        set.abort_all();
        ctxs.iter().map(|c| c.sched.in_flight()).sum()
    }

    /// A pass sends at most 50 probes between waits for replies, though
    /// the windows would take 100 (`GroupScanStats::sendOK`,
    /// `scan_engine.cc:381`); the next wait begun lets 50 more go.
    #[tokio::test]
    async fn a_pass_sends_fifty_between_waits() {
        let (mut ctxs, mut group) = wide_open();
        let mut rate = RateLimiter::new(None, None);
        let start = stopped_clock();
        assert_eq!(one_launch(&mut ctxs, &mut group, &mut rate, start), 50);
        group.wait_begins(now_us(start));
        group.wait_ends(now_us(start));
        assert_eq!(one_launch(&mut ctxs, &mut group, &mut rate, start), 100);
    }

    /// One wait takes the connects done as they come, 50 of them a
    /// millisecond apart here, for as long as one is in flight, so the pass
    /// over the hosts is made once for them all (`waitForResponses`,
    /// `scan_engine.cc:2549-2567`).
    #[tokio::test]
    async fn one_wait_takes_every_connect_that_is_done() {
        async fn staggered(addr: SocketAddr, timeout: Duration) -> ConnectResult {
            tokio::time::sleep(Duration::from_millis(u64::from(addr.port()))).await;
            refused(addr, timeout).await
        }
        // No probe times out, however slow the machine.
        let (mut ctxs, mut group) = wide_open_with(TimingParams {
            min_rtt_timeout_ms: 60_000,
            max_rtt_timeout_ms: 60_000,
            initial_rtt_timeout_ms: 60_000,
            ..TimingParams::default()
        });
        let mut rate = RateLimiter::new(None, None);
        let start = Instant::now();
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        // A slow launch stops for a wait before its 50; go on until then.
        while in_flight.len() < 50 {
            group.wait_begins(now_us(start));
            group.wait_ends(now_us(start));
            launch_ready(
                &mut ctxs,
                &mut group,
                &mut rate,
                start,
                &mut set,
                &mut in_flight,
                &mut round,
                staggered,
            );
        }
        let sent = in_flight.len();
        wait_for_connects(
            &mut ctxs,
            &mut group,
            &rate,
            &mut set,
            &mut in_flight,
            start,
            None,
            false,
        )
        .await;
        assert!(in_flight.is_empty(), "{} left", in_flight.len());
        assert_eq!(ctxs.iter().map(|c| c.finals.len()).sum::<usize>(), sent);
    }

    /// A wait in which a host finishes only looks from then on, with the
    /// group's gate open, so the next pass comes at once, as 7.94's does to
    /// retire it (`scan_engine.cc:546-550`, `:1049-1060`); with the gate
    /// shut it goes on.
    #[test]
    fn a_host_finishing_makes_the_wait_a_look() {
        let mut ctxs = vec![
            ctx(Ipv4Addr::new(127, 0, 0, 2), &[80], 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 3), &[80], 0, 0),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 100, 0);
        let rate = RateLimiter::new(None, None);
        assert!(!retires_a_host(&ctxs, &group, &rate, 2, 1, 0));
        let probe = ctxs[0].sched.next_probe_forced(0, &group).expect("a probe");
        ctxs[0].sched.on_reply(probe, 1000, 0, 1000);
        assert!(ctxs[0].finished());
        assert!(retires_a_host(&ctxs, &group, &rate, 2, 1, 0));
        assert!(
            !retires_a_host(&ctxs, &group, &rate, 1, 1, 0),
            "an earlier wait's"
        );
        for _ in 0..50 {
            group.on_send();
        }
        assert!(
            !retires_a_host(&ctxs, &group, &rate, 2, 1, 0),
            "the gate shut"
        );
    }

    /// Every connect refused at once.
    async fn refused(_: SocketAddr, _: Duration) -> ConnectResult {
        ConnectResult {
            state: PortState::Closed,
            reason: Reason::ConnRefused,
            rtt: Some(Duration::from_millis(1)),
        }
    }

    /// Each wait for replies begun counts the sends afresh, so a scan of
    /// 120 ports, past the 50 a wait allows, finishes, all of them closed
    /// (`waitForResponses`, `scan_engine.cc:2546-2548`).
    /// (On a thread of its own, so that a scan that spins without waiting
    /// still lets the timeout fire.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_scan_past_fifty_sends_finishes() {
        let scan = tokio::spawn(async {
            let (mut ctxs, mut group) = wide_open();
            let mut rate = RateLimiter::new(None, None);
            run_group_from(&mut ctxs, &mut group, &mut rate, stopped_clock(), refused).await;
            ctxs
        });
        let ctxs = tokio::time::timeout(NO_STALL, scan)
            .await
            .expect("the scan finished")
            .expect("the scan did not panic");
        let closed: usize = ctxs
            .iter()
            .map(|c| {
                c.finals
                    .iter()
                    .filter(|(_, st, _)| *st == PortState::Closed)
                    .count()
            })
            .sum();
        assert_eq!(closed, 120);
    }

    /// A wait the 50-send cap brings looks for replies already in and goes
    /// on, as 7.94's clears the count and waits only until a probe may go
    /// (`waitForResponses`, `scan_engine.cc:2546-2552`): with nothing
    /// answering, and the clock stopped so that no probe times out, it fills
    /// the windows, held open to 100, at once, rather than stopping at 50.
    /// One with every socket in use waits.
    #[tokio::test]
    async fn a_wait_after_fifty_sends_goes_on() {
        static CONNECTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        async fn counted(addr: SocketAddr, timeout: Duration) -> ConnectResult {
            CONNECTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            silent(addr, timeout).await
        }
        let scan = tokio::spawn(async {
            // Timeouts of an hour: a wait for one would be a stall.
            let (mut ctxs, mut group) = wide_open_with(TimingParams {
                min_rtt_timeout_ms: 3_600_000,
                max_rtt_timeout_ms: 3_600_000,
                initial_rtt_timeout_ms: 3_600_000,
                ..TimingParams::default()
            });
            let mut rate = RateLimiter::new(None, None);
            run_group_from(&mut ctxs, &mut group, &mut rate, stopped_clock(), counted).await;
        });
        let sent = || CONNECTS.load(std::sync::atomic::Ordering::SeqCst);
        let began = Instant::now();
        let filled = tokio::time::timeout(NO_STALL, async {
            while sent() < 100 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        assert!(filled.await.is_ok(), "stopped at {}", sent());
        let took = began.elapsed();
        // And soon. (Miri's clock goes by the code run, so it times nothing.)
        assert!(
            took < Duration::from_millis(350) || cfg!(miri),
            "took {took:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        scan.abort();
        assert_eq!(sent(), 100);

        let (ctxs, mut group) = wide_open();
        let rate = RateLimiter::new(None, None);
        for _ in 0..50 {
            group.on_send();
        }
        assert!(!may_send_at_once(&ctxs, &group, &rate, 50, 0));
        group.wait_begins(0);
        assert!(may_send_at_once(&ctxs, &group, &rate, 50, 0));
        assert!(!may_send_at_once(
            &ctxs,
            &group.with_socket_cap(50),
            &rate,
            50,
            0
        ));
    }

    /// A wait after which `--min-rate` is behind only looks for replies,
    /// though every window is full, as 7.94's `sendOK` passes a forced send
    /// whatever the window (`scan_engine.cc:552-560`, `:1065-1068`).
    #[test]
    fn a_wait_with_a_send_forced_goes_on() {
        let mut ctxs = vec![ctx(Ipv4Addr::new(127, 0, 0, 2), &[1, 2, 3], 0, 1)];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        assert!(ctxs[0].sched.next_probe_forced(0, &group).is_some());
        group.on_send();
        group.wait_begins(1_000_000);
        let unforced = RateLimiter::new(None, None);
        assert!(!may_send_at_once(&ctxs, &group, &unforced, 1, 1_000_000));
        let behind = RateLimiter::new(Some(1000.0), None);
        assert!(matches!(behind.verdict(1_000_000), RateVerdict::MustSend));
        assert!(may_send_at_once(&ctxs, &group, &behind, 1, 1_000_000));
    }

    /// A connect scan that has sent since its last wait sends nothing
    /// once 50 ms have passed since it, `--min-rate` behind or not
    /// (`scan_engine.cc:333-343`): its last wait a second gone, one probe
    /// goes and the pass stops.
    #[tokio::test]
    async fn a_pass_long_after_its_wait_stops() {
        let start = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("a second ago");
        for min_rate in [None, Some(1000.0)] {
            let (mut ctxs, mut group) = wide_open();
            let mut rate = RateLimiter::new(min_rate, None);
            assert_eq!(
                one_launch(&mut ctxs, &mut group, &mut rate, start),
                1,
                "--min-rate {min_rate:?}"
            );
        }
    }

    /// The connect scan holds no more sockets open than its cap, timing
    /// pings' included (`ConnectScanInfo::sendOK`,
    /// `scan_engine_connect.cc:139-141`), not even `--min-rate` passing it.
    #[tokio::test]
    async fn the_socket_cap_bounds_a_pass() {
        for min_rate in [None, Some(1000.0)] {
            let (mut ctxs, group) = wide_open();
            let mut group = group.with_socket_cap(3);
            let mut rate = RateLimiter::new(min_rate, None);
            // A second in, `--min-rate` is far behind and forces every send.
            let start = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("a second ago");
            // An answer a minute coming lets the pass go on for as long,
            // however slow the machine.
            group.on_send();
            group.on_reply(0, 60_000_000, 0, 60_000_000);
            group.wait_ends(now_us(start));
            assert_eq!(
                one_launch(&mut ctxs, &mut group, &mut rate, start),
                3,
                "--min-rate {min_rate:?}"
            );
        }
    }

    /// The socket cap: `select`'s room, `--max-parallelism` below it, and
    /// on Unix the open-file limit less 10, at least 5, none for no limit
    /// (`scan_engine_connect.cc:91-127`).
    #[test]
    fn the_socket_cap_follows_7_94() {
        assert_eq!(socket_cap(4, usize::MAX), 4);
        if !cfg!(miri) {
            assert_eq!(max_sockets_allowed(4), 4);
        }
        assert_eq!(socket_cap(0, usize::MAX), FD_SETSIZE_ROOM);
        assert_eq!(socket_cap(100_000, usize::MAX), FD_SETSIZE_ROOM);
        assert_eq!(socket_cap(0, 7), 7);
        assert_eq!(socket_cap(8, 7), 7);
        #[cfg(windows)]
        assert_eq!(FD_SETSIZE_ROOM, 63);
        #[cfg(unix)]
        {
            assert_eq!(FD_SETSIZE_ROOM, 1014);
            assert_eq!(open_file_room(Some(1024)), 1014);
            assert_eq!(open_file_room(Some(12)), 5);
            assert_eq!(open_file_room(Some(0)), 5);
            assert_eq!(open_file_room(None), usize::MAX);
        }
    }

    /// On Unix the cap raises the open-file limit to its hard limit first,
    /// as 7.94's `max_sd` does (`netutil.cc:3813-3850`, `:3880-3882`).
    /// (Linux and FreeBSD only: macOS refuses a soft limit above
    /// `OPEN_MAX`, so its limit is read back unraised, as in 7.94.)
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    #[cfg_attr(miri, ignore = "miri cannot make the rlimit system calls")]
    #[test]
    fn the_open_file_limit_is_raised_to_its_hard_limit() {
        use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
        // Lower the soft limit one below the hard, harmless to the tests
        // alongside, so that the raise shows.
        if let Some(hard) = getrlimit(Resource::Nofile).maximum {
            setrlimit(
                Resource::Nofile,
                Rlimit {
                    current: Some(hard.saturating_sub(1)),
                    maximum: Some(hard),
                },
            )
            .expect("a lower soft limit");
        }
        let read = max_sd();
        let now = getrlimit(Resource::Nofile);
        assert_eq!(read, now.current);
        if now.current.is_some() {
            assert_eq!(now.current, now.maximum);
        }
        // The scan's cap is no more than it leaves (which bounds the cap only
        // where the hard limit is below `select`'s room).
        let room = open_file_room(now.current);
        assert_eq!(max_sockets_allowed(0), FD_SETSIZE_ROOM.min(room));
        assert_eq!(max_sockets_allowed(4), 4);
    }

    /// The round goes by address, as 7.94's host set does (`HssPredicate`,
    /// `scan_engine.cc:101-106`), not by the order the targets were given:
    /// given 127.0.0.4, .2 and .3, with the group's window held to one
    /// send, the first goes to 127.0.0.3, the second by address (the
    /// benched-probe turn went round from 127.0.0.2), not to .4, the first
    /// given, nor to .2, the second given.
    #[tokio::test]
    async fn the_round_goes_by_address() {
        let ports: Vec<u16> = (1..=10).collect();
        let mut ctxs = vec![
            ctx(Ipv4Addr::new(127, 0, 0, 4), &ports, 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 2), &ports, 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 3), &ports, 0, 0),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 1);
        let mut rate = RateLimiter::new(None, None);
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        launch_ready(
            &mut ctxs,
            &mut group,
            &mut rate,
            Instant::now(),
            &mut set,
            &mut in_flight,
            &mut round,
            silent,
        );
        let held: Vec<u32> = ctxs.iter().map(|c| c.sched.in_flight()).collect();
        assert_eq!(held, [0, 0, 1]);
        set.abort_all();
    }

    /// The group's first sends go round its hosts one at a time, as 7.94's
    /// `doAnyNewProbes` does (`scan_engine.cc:2235-2256`), so the initial
    /// window of ten holds five of each host's, not ten of the first's.
    #[tokio::test]
    async fn the_first_sends_go_round_the_hosts() {
        let ports: Vec<u16> = (1..=10).collect();
        let mut ctxs = vec![
            ctx(Ipv4Addr::new(127, 0, 0, 2), &ports, 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 3), &ports, 0, 0),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut rate = RateLimiter::new(None, None);
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        launch_ready(
            &mut ctxs,
            &mut group,
            &mut rate,
            stopped_clock(),
            &mut set,
            &mut in_flight,
            &mut round,
            silent,
        );
        assert_eq!(
            (ctxs[0].sched.in_flight(), ctxs[1].sched.in_flight()),
            (5, 5)
        );
        set.abort_all();
    }

    /// Sends `--min-rate` forces go round the hosts too: with the group's
    /// window held to one, each pass sends only the one forced probe, and
    /// four passes give each of two hosts two, where offering every send to
    /// the first host first gave it all four.
    #[tokio::test]
    async fn forced_sends_go_round_the_hosts() {
        let ports: Vec<u16> = (1..=10).collect();
        let mut ctxs = vec![
            ctx(Ipv4Addr::new(127, 0, 0, 2), &ports, 0, 0),
            ctx(Ipv4Addr::new(127, 0, 0, 3), &ports, 0, 0),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 1);
        let mut set: JoinSet<Done> = JoinSet::new();
        let mut in_flight: InFlight = HashMap::new();
        let mut round = round_of(&ctxs);
        for _ in 0..4 {
            // A fresh limiter is behind at once: one forced send.
            let mut rate = RateLimiter::new(Some(1.0), None);
            launch_ready(
                &mut ctxs,
                &mut group,
                &mut rate,
                Instant::now(),
                &mut set,
                &mut in_flight,
                &mut round,
                silent,
            );
        }
        assert_eq!(
            (ctxs[0].sched.in_flight(), ctxs[1].sched.in_flight()),
            (2, 2)
        );
        set.abort_all();
    }

    async fn silent(_: SocketAddr, timeout: Duration) -> ConnectResult {
        tokio::time::sleep(timeout).await;
        ConnectResult {
            state: PortState::Filtered,
            reason: Reason::NoResponse,
            rtt: None,
        }
    }

    /// Probes made by `rejected`, the connect below.
    static REJECTED_PROBES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// A connect an ICMP host unreachable turns away at once.
    async fn rejected(_: SocketAddr, _: Duration) -> ConnectResult {
        REJECTED_PROBES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ConnectResult {
            state: PortState::Filtered,
            reason: Reason::HostUnreach,
            rtt: Some(Duration::from_millis(1)),
        }
    }

    /// An ICMP-reported failure is an answer: the port is filtered for that
    /// reason after one probe, not retried as a timeout would be, and the host
    /// is not made up by it (`scan_engine_connect.cc:282-286`, `:321-322`).
    #[tokio::test]
    async fn an_icmp_rejected_connect_is_an_answer_not_a_timeout() {
        let c = cfg(vec![80, 81]);
        let results = scan_with(&[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))], &c, rejected).await;
        let h = &results.hosts[0];
        assert_eq!(h.ports.len(), 2, "{h:?}");
        for p in &h.ports {
            assert_eq!(
                (p.state, p.reason),
                (PortState::Filtered, Reason::HostUnreach)
            );
        }
        assert_eq!(
            REJECTED_PROBES.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "one probe a port"
        );
        assert_eq!(h.state, HostState::Down);
    }

    /// Probes made by `unanswered`, the connect below.
    static SILENT_PROBES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// A connect nothing ever answers.
    async fn unanswered(_: SocketAddr, _: Duration) -> ConnectResult {
        SILENT_PROBES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ConnectResult {
            state: PortState::Filtered,
            reason: Reason::NoResponse,
            rtt: None,
        }
    }

    /// A port that never answers is tried twice, as 7.94's `allowedTryno`
    /// allows one retransmission while none has been answered
    /// (`scan_engine.cc:683`), not `--max-retries` + 1 times; each ends
    /// filtered for want of an answer.
    #[tokio::test]
    async fn a_silent_port_is_tried_twice() {
        let c = cfg(vec![80, 81, 82]);
        let results = scan_with(&[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))], &c, unanswered).await;
        let h = &results.hosts[0];
        assert_eq!(h.ports.len(), 3, "{h:?}");
        for p in &h.ports {
            assert_eq!(
                (p.state, p.reason),
                (PortState::Filtered, Reason::NoResponse)
            );
        }
        assert_eq!(
            SILENT_PROBES.load(std::sync::atomic::Ordering::SeqCst),
            6,
            "two probes a port"
        );
    }

    /// Connects made to port 1 by `port_one_answers`.
    static PORT_ONE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Port 1 refuses at once; every other port is silent.
    async fn port_one_answers(addr: SocketAddr, timeout: Duration) -> ConnectResult {
        if addr.port() == 1 {
            PORT_ONE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ConnectResult {
                state: PortState::Closed,
                reason: Reason::ConnRefused,
                rtt: Some(Duration::from_millis(1)),
            }
        } else {
            silent(addr, timeout).await
        }
    }

    /// A host that answered once and then went quiet is pinged: port 1,
    /// its ping probe, is connected to again once 1.25 s pass with no
    /// answer and ten probes sent (`doAnyPings`, `scan_engine.cc:2340-2351`);
    /// the answer is timing only, the port reported once.
    #[tokio::test]
    async fn a_quiet_host_is_pinged() {
        let c = cfg((1..=40).collect());
        let results = scan_with(
            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))],
            &c,
            port_one_answers,
        )
        .await;
        let h = &results.hosts[0];
        assert_eq!(h.ports.len(), 40, "{h:?}");
        let p1 = h.ports.iter().find(|p| p.number == 1).unwrap();
        assert_eq!(
            (p1.state, p1.reason),
            (PortState::Closed, Reason::ConnRefused)
        );
        assert!(
            PORT_ONE.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "the probe and a ping"
        );
    }

    /// Connects made to 127.0.0.2 by `two_answers_three_silent`.
    static TWO_ANSWERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// 127.0.0.2 refuses every port at once; 127.0.0.3 answers none.
    async fn two_answers_three_silent(addr: SocketAddr, timeout: Duration) -> ConnectResult {
        if addr.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)) {
            TWO_ANSWERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ConnectResult {
                state: PortState::Closed,
                reason: Reason::ConnRefused,
                rtt: Some(Duration::from_millis(1)),
            }
        } else {
            silent(addr, timeout).await
        }
    }

    /// A host that has not answered waits on its probes as long as the
    /// group's answers take, not the initial second (`probeTimeout`,
    /// `scan_engine.cc:507-518`); and once the group has been quiet for
    /// 1.25 s, the finished host that answered is sent a global ping
    /// (`doAnyPings`, `:2354-2365`). 127.0.0.3's 80 silent probes take some
    /// 2 s at 100 ms (min-rtt) each, ten at a time, and its retries' second's
    /// wait; at a second each, some 9 s.
    #[tokio::test]
    async fn a_silent_host_learns_from_the_group() {
        let c = cfg((1..=40).collect());
        let began = Instant::now();
        let results = scan_with(
            &[
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)),
            ],
            &c,
            two_answers_three_silent,
        )
        .await;
        assert_eq!(results.hosts[0].ports.len(), 40);
        assert_eq!(results.hosts[1].ports.len(), 40);
        let took = began.elapsed();
        assert!(
            took < Duration::from_secs(4) || cfg!(miri),
            "the group's timeout: {took:?}"
        );
        assert!(
            TWO_ANSWERS.load(std::sync::atomic::Ordering::SeqCst) > 40,
            "a global ping"
        );
    }

    /// Probes made by `closed_on_retry`, per port: index 0 for port 80,
    /// 1 for port 81.
    static CLOSED_RETRY_PROBES: [std::sync::atomic::AtomicUsize; 2] = [
        std::sync::atomic::AtomicUsize::new(0),
        std::sync::atomic::AtomicUsize::new(0),
    ];

    /// Port 80 is silent on its first try and refused on its second; port
    /// 81 is never answered.
    async fn closed_on_retry(addr: SocketAddr, _: Duration) -> ConnectResult {
        let i = usize::from(addr.port() == 81);
        let n = CLOSED_RETRY_PROBES[i].fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if addr.port() == 80 && n > 0 {
            ConnectResult {
                state: PortState::Closed,
                reason: Reason::ConnRefused,
                rtt: Some(Duration::from_millis(1)),
            }
        } else {
            ConnectResult {
                state: PortState::Filtered,
                reason: Reason::NoResponse,
                rtt: None,
            }
        }
    }

    /// Under `--open` (`defeat_rst_ratelimit`), a refusal answering a retry
    /// leaves the try limit, as 7.94 skips `adjust_timing` for a closed
    /// answer past try 0 (`scan_engine.cc:2127-2133`): the silent port gets
    /// two tries, not three.
    #[tokio::test]
    async fn under_open_a_refused_retry_leaves_the_try_limit() {
        let mut c = cfg(vec![80, 81]);
        c.params.defeat_rst_ratelimit = true;
        let results = scan_with(
            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))],
            &c,
            closed_on_retry,
        )
        .await;
        let h = &results.hosts[0];
        let p80 = h.ports.iter().find(|p| p.number == 80).unwrap();
        assert_eq!(p80.state, PortState::Closed);
        let p81 = h.ports.iter().find(|p| p.number == 81).unwrap();
        assert_eq!(
            (p81.state, p81.reason),
            (PortState::Filtered, Reason::NoResponse)
        );
        assert_eq!(
            CLOSED_RETRY_PROBES[1].load(std::sync::atomic::Ordering::SeqCst),
            2,
            "two tries for the silent port"
        );
    }

    /// Probes made by `rejected_on_retry`, the connect below.
    static RETRY_PROBES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// A connect that gets no answer the first time and an ICMP host
    /// unreachable the second.
    async fn rejected_on_retry(_: SocketAddr, _: Duration) -> ConnectResult {
        if RETRY_PROBES.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            ConnectResult {
                state: PortState::Filtered,
                reason: Reason::NoResponse,
                rtt: None,
            }
        } else {
            ConnectResult {
                state: PortState::Filtered,
                reason: Reason::HostUnreach,
                rtt: Some(Duration::from_millis(1)),
            }
        }
    }

    /// An ICMP error answering a retransmission resolves the port but adjusts
    /// no congestion window, as 7.94's `ultrascan_port_probe_update` refuses
    /// for a filtered answer to a probe past its first try
    /// (`scan_engine.cc:2107-2118`): the windows end as a timeout followed by
    /// an untimed answer leaves them, not as a timed one would.
    #[tokio::test]
    async fn an_icmp_answer_to_a_retry_adjusts_no_window() {
        let mut ctxs = vec![ctx(Ipv4Addr::new(127, 0, 0, 2), &[80], 0, 0)];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let mut rate = RateLimiter::new(None, None);
        run_group(&mut ctxs, &mut group, &mut rate, rejected_on_retry).await;
        assert_eq!(RETRY_PROBES.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            (ctxs[0].finals[0].1, ctxs[0].finals[0].2),
            (PortState::Filtered, Reason::HostUnreach)
        );
        // The same events by hand: a timeout, then an untimed answer.
        let mut host = ctx(Ipv4Addr::new(127, 0, 0, 2), &[80], 0, 0).sched;
        let mut g = GroupScheduler::new(TimingTemplate::Normal, 0, 0);
        let first = host.next_probe(0, &g).unwrap();
        g.on_send();
        host.on_timeout(first);
        g.on_timeout();
        let retry = host.next_probe(0, &g).unwrap();
        g.on_send();
        host.on_reply_untimed(retry, 1000, 1000);
        g.on_reply_untimed(1000, 1000);
        assert!((ctxs[0].sched.cwnd() - host.cwnd()).abs() < f64::EPSILON);
        assert!((group.cwnd() - g.cwnd()).abs() < f64::EPSILON);
    }

    /// D4 in flight: a probe still out at its host's deadline is cancelled
    /// then, not left to its own timeout (5 s here, on a port that never
    /// answers). Nothing answered before the deadline, so the host is down:
    /// with no discovery ping, its ports are all that could have found it up
    /// (`host-timeout-before-any-answer-is-down`).
    #[tokio::test]
    async fn a_probe_in_flight_at_the_deadline_is_cancelled() {
        let mut c = cfg(vec![80]);
        c.params.initial_rtt_timeout_ms = 5000;
        c.params.max_rtt_timeout_ms = 10_000;
        c.params.host_timeout_ms = 200;
        let started = Instant::now();
        let results = scan_with(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c, silent).await;
        let took = started.elapsed();
        let h = &results.hosts[0];
        assert!(h.timed_out, "{h:?}");
        assert!(took < Duration::from_secs(2), "took {took:?}");
        assert_eq!(h.state, HostState::Down);
        assert_eq!(h.discarded_reason, None);
        assert!(h.ports.is_empty());
    }

    /// A host cut off before any port answered is down at the end, with no
    /// reason kept (`host-timeout-before-any-answer-is-down`).
    #[test]
    fn a_host_cut_off_before_any_answer_is_down() {
        let mut c = ctx(Ipv4Addr::LOCALHOST, &[80], 500, 0);
        c.host.clock.start(tv(100));
        c.host.clock.stop(tv(101));
        c.host.timed_out = true;
        c.finals.push((80, PortState::Filtered, Reason::NoResponse));
        let h = finish_host(c, tv(102));
        assert!(h.timed_out);
        assert_eq!(h.state, HostState::Down);
        assert_eq!(h.discarded_reason, None);
        assert!(h.ports.is_empty());
    }

    /// `--min-rate` sends past a host's send delay (`sendOK`,
    /// `scan_engine.cc:552-560`), and the driver wakes when it falls due
    /// (`:1065-1070`): five closed ports a second apart take about 5 s
    /// alone, and some 50 ms at 100 probes a second.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn min_rate_passes_the_send_delay() {
        let mut c = cfg(vec![1, 2, 3, 4, 5]);
        c.params.scan_delay_ms = 1000;
        c.params.min_rate = Some(100.0);
        let started = Instant::now();
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        let took = started.elapsed();
        assert_eq!(results.hosts[0].ports.len(), 5, "{:?}", results.hosts[0]);
        assert!(took < Duration::from_millis(500), "took {took:?}");
    }

    /// D4 between probes: a host waiting out a `--scan-delay` longer than its
    /// budget is retired at its deadline, not when the delay ends: three
    /// closed ports 2 s apart, a 300 ms budget. The first probe waits the
    /// delay too, as in 7.94 (`lastprobe_sent`, `scan_engine.cc:456`), and
    /// the clock starts then; the next send would be at 4 s.
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_long_scan_delay_does_not_outlast_the_budget() {
        let mut c = cfg(vec![1, 2, 3]);
        c.params.scan_delay_ms = 2000;
        c.params.host_timeout_ms = 300;
        let started = Instant::now();
        let results = connect_scan(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c).await;
        let took = started.elapsed();
        assert!(results.hosts[0].timed_out, "{:?}", results.hosts[0]);
        assert!(took < Duration::from_millis(3_500), "took {took:?}");
        assert!(took >= Duration::from_millis(2_300), "took {took:?}");
    }

    #[test]
    fn first_answer_is_the_lowest_answering_port() {
        let finals = [
            (9, PortState::Closed, Reason::ConnRefused),
            (3, PortState::Filtered, Reason::NoResponse),
            (5, PortState::Open, Reason::ConnAccept),
        ];
        assert_eq!(first_answer(&finals), Some(Reason::ConnAccept));
        assert_eq!(first_answer(&finals[1..2]), None);
    }
}

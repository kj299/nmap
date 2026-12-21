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

use nmap_core::engine::{GroupScheduler, HostScheduler, Probe, RateLimiter, RateVerdict};
use nmap_core::hosttimeout::{HostClock, Timeval};
use nmap_core::model::{Host, HostState, Port, PortState, Protocol, Reason, ScanResults};
use nmap_core::timing::{TimingParams, TimingTemplate};
use tokio::task::{AbortHandle, Id, JoinSet};

use crate::hostclock;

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
    /// Hard ceiling on concurrent connects per host (nmap's `--max-parallelism`;
    /// `0` = the template default). Caps each congestion window.
    pub max_parallelism: usize,
    /// `--min-rate` (probes/sec); `None` = unset.
    pub min_rate: Option<f64>,
    /// `--max-rate` (probes/sec); `None` = unset.
    pub max_rate: Option<f64>,
}

/// Per-host mutable state carried through the group event loop.
struct HostCtx {
    sched: HostScheduler,
    host: Host,
    /// Finalized port outcomes, recorded as each port resolves.
    finals: Vec<(u16, PortState, Reason)>,
}

impl HostCtx {
    /// Done with this host: every port resolved, or its time ran out.
    fn finished(&self) -> bool {
        self.sched.is_done() || self.host.timed_out
    }
}

/// The probes in flight, by task, with the host each is for and the handle
/// that cancels it. Bounded by the probes in flight, so by the windows.
type InFlight = HashMap<Id, (usize, AbortHandle)>;

/// Run an unprivileged TCP connect scan over `targets` (already-resolved IPs) as a
/// single congestion-controlled host group, returning the populated
/// [`ScanResults`] in target order.
pub async fn connect_scan(targets: &[IpAddr], config: &ConnectScanConfig) -> ScanResults {
    connect_scan_with(targets, config, tcp_connect).await
}

/// [`connect_scan`] with the connect each probe makes given: `tcp_connect`, or in
/// a test one that answers as a port would without a socket (one that never
/// answers, say, which no loopback port can be made to be on every platform).
async fn connect_scan_with<C, F>(
    targets: &[IpAddr],
    config: &ConnectScanConfig,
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
        })
        .collect();

    let mut group = GroupScheduler::new(config.template, min_par, max_par);
    let mut rate = RateLimiter::new(config.min_rate, config.max_rate);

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
    let start = Instant::now();
    let mut set: JoinSet<(usize, Probe, i64, ConnectResult)> = JoinSet::new();
    let mut in_flight: InFlight = HashMap::new();

    loop {
        // Each pass over the incomplete hosts retires those out of time
        // (`removeCompletedHosts`, `scan_engine.cc:1151`).
        retire_timed_out(ctxs, group, &mut in_flight);
        launch_ready(ctxs, group, rate, start, &mut set, &mut in_flight, connect);

        // The earliest host deadline: no wait below runs past it, so a host's
        // work stops at its timeout (decision D4). Nor past the moment a
        // host's pacing (its send delay, or a rate-limit wait) lets it send
        // again, so a waiting host is not left until some probe completes;
        // nor past the moment `--min-rate` forces a send, or `--max-rate`
        // lets one go (`UltraScanInfo::sendOK`, `scan_engine.cc:1036-1070`).
        // A forced send already due finds no host with work (a host with
        // work takes it), and only an event below can give one some.
        let now = now_us(start);
        let min_rate_wait = rate
            .must_send_at()
            .map(|t| t.saturating_sub(now))
            .filter(|w| *w > 0);
        let max_rate_wait = match rate.verdict(now) {
            RateVerdict::TooEarly(t) => Some(t.saturating_sub(now)).filter(|w| *w > 0),
            _ => None,
        };
        let deadline = [
            earliest_deadline(ctxs),
            pacing_wait(ctxs, now),
            min_rate_wait,
            max_rate_wait,
        ]
        .into_iter()
        .flatten()
        .min();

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
            if let Some(w) = wait {
                tokio::time::sleep(micros_to_duration(w)).await;
            }
            continue;
        }

        let joined = match deadline {
            Some(w) => {
                tokio::select! {
                    j = set.join_next_with_id() => j,
                    () = tokio::time::sleep(micros_to_duration(w)) => continue,
                }
            }
            None => set.join_next_with_id().await,
        };
        let Some(Ok((id, (idx, probe, sent_us, res)))) = joined else {
            // A cancelled probe: its slot was freed when its host timed out.
            continue;
        };
        // A probe whose host has timed out was cancelled and its slot freed;
        // one that finished in the race is dropped like the rest.
        if in_flight.remove(&id).is_none() {
            continue;
        }
        let ctx = &mut ctxs[idx];
        // An answer, open, closed, or an ICMP-reported failure: the port takes
        // its state and is not probed again, as 7.94 updates it at once and
        // marks only `no-response` timed out (`scan_engine_connect.cc:321-322`).
        // An ICMP failure does not make the host up: 7.94 sets `HOST_DOWN`.
        // Whether it adjusts timing is `adjust_timing`'s rule: not for a
        // filtered answer to a retry, nor a closed one under `--open`
        // (`scan_engine.cc:2107-2133`); the connect scan is no
        // `noresp_open_scan`.
        let answered = matches!(res.state, PortState::Open | PortState::Closed)
            || (res.state == PortState::Filtered && res.reason != Reason::NoResponse);
        if answered {
            if ctx.sched.adjusts_timing(probe.tryno, res.state, false) {
                let now = now_us(start);
                ctx.sched.on_reply(probe, rtt_micros(&res), sent_us, now);
                group.on_reply(probe.tryno, sent_us, now);
            } else {
                ctx.sched.on_reply_untimed(probe, rtt_micros(&res));
                group.on_reply_untimed();
            }
            ctx.finals.push((probe.port, res.state, res.reason));
            if res.state != PortState::Filtered {
                ctx.host.state = HostState::Up;
            }
        } else {
            ctx.sched.on_timeout(probe);
            group.on_timeout();
        }
        // Any port given up on, this one or one waiting on the bench, is
        // filtered for want of an answer.
        for port in ctx.sched.take_given_up() {
            ctx.finals
                .push((port, PortState::Filtered, Reason::NoResponse));
        }
        // A host whose last port resolved stops its clock (`scan_engine.cc:1202`).
        if ctx.sched.is_done() {
            ctx.host.clock.stop(hostclock::now());
        }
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
        let mine: Vec<Id> = in_flight
            .iter()
            .filter(|(_, (i, _))| *i == idx)
            .map(|(id, _)| *id)
            .collect();
        for id in &mine {
            if let Some((_, handle)) = in_flight.remove(id) {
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
/// own congestion window currently permit.
#[allow(clippy::too_many_arguments)]
fn launch_ready<C, F>(
    ctxs: &mut [HostCtx],
    group: &mut GroupScheduler,
    rate: &mut RateLimiter,
    start: Instant,
    set: &mut JoinSet<(usize, Probe, i64, ConnectResult)>,
    in_flight: &mut InFlight,
    connect: C,
) where
    C: Fn(SocketAddr, Duration) -> F + Copy + Send + 'static,
    F: Future<Output = ConnectResult> + Send + 'static,
{
    loop {
        let incomplete = ctxs.iter().filter(|c| !c.finished()).count();
        let verdict = rate.verdict(now_us(start));
        if matches!(verdict, RateVerdict::TooEarly(_)) {
            return;
        }
        // `--min-rate` behind schedule forces a send past the congestion gate.
        let must_send = matches!(verdict, RateVerdict::MustSend);
        if !must_send && !group.may_admit(incomplete) {
            return;
        }

        // Find a host that can and wants to send. `next_probe` applies the host's
        // own congestion gate, so a host at its window is skipped.
        let mut launched = false;
        let now = now_us(start);
        let clock_now = hostclock::now();
        for (idx, ctx) in ctxs.iter_mut().enumerate() {
            if ctx.finished() {
                continue;
            }
            // A host out of time sends nothing more (`sendOK`,
            // `scan_engine.cc:546`); the next pass retires it.
            if ctx.host.clock.timed_out(clock_now) {
                continue;
            }
            // `next_probe` applies the host's pacing too: a host that sent too
            // recently, or waits out a rate limit, is skipped, not the group.
            // A send `--min-rate` forces passes those too (`sendOK`,
            // `scan_engine.cc:552-560`).
            let taken = if must_send {
                ctx.sched.next_probe_forced(now)
            } else {
                ctx.sched.next_probe(now)
            };
            if let Some(probe) = taken {
                // The host's clock starts with its first probe
                // (`ultrascan_host_timeout_init`, `scan_engine.cc:2247`).
                ctx.host.clock.start(clock_now);
                group.on_send();
                rate.record_send(now_us(start));
                let timeout = micros_to_duration(ctx.sched.probe_timeout_us());
                let addr = SocketAddr::new(ctx.host.address, probe.port);
                let sent_us = now_us(start);
                let handle =
                    set.spawn(async move { (idx, probe, sent_us, connect(addr, timeout).await) });
                in_flight.insert(handle.id(), (idx, handle));
                launched = true;
                break;
            }
        }
        if !launched {
            return;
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

    fn cfg(ports: Vec<u16>) -> ConnectScanConfig {
        ConnectScanConfig {
            ports,
            template: TimingTemplate::Normal,
            params: TimingParams::default(),
            max_parallelism: 0,
            min_rate: None,
            max_rate: None,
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
        c.max_rate = Some(5000.0); // 200 µs spacing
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
        assert_eq!(pacing_wait(&ctxs, 0), Some(10_000), "first probes wait too");
        assert!(ctxs[0].sched.next_probe(30_000).is_some());
        assert!(ctxs[1].sched.next_probe(10_000).is_some());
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
        run_group(&mut ctxs, &mut group, &mut rate, tcp_connect).await;
        let now = hostclock::now();
        let fast = &ctxs[0].host.clock;
        assert!(!fast.is_running());
        assert!(fast.used_ms(now) < 100, "used {} ms", fast.used_ms(now));
        assert!(!fast.timed_out(now));
        assert!(ctxs[1].host.timed_out, "the slow host ran out");
    }

    /// A host's clock starts at its own first probe (`scan_engine.cc:2247`),
    /// not when its group does. One probe in flight at a time, the first host
    /// sends all its ports before the second sends any, so the second has
    /// used a moment, not the first host's whole scan. (Milliseconds, as
    /// `start_time` is whole seconds, like 7.94's `StartTime`.)
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_host_clock_starts_at_its_first_probe() {
        let mut ctxs = vec![
            ctx(Ipv4Addr::LOCALHOST, &(1..=2000).collect::<Vec<_>>(), 0, 1),
            ctx(Ipv4Addr::new(127, 0, 0, 2), &[1], 0, 1),
        ];
        let mut group = GroupScheduler::new(TimingTemplate::Normal, 0, 1);
        let mut rate = RateLimiter::new(None, None);
        run_group(&mut ctxs, &mut group, &mut rate, tcp_connect).await;
        let now = hostclock::now();
        let (first, second) = (
            ctxs[0].host.clock.used_ms(now),
            ctxs[1].host.clock.used_ms(now),
        );
        assert!(first >= 10, "the first host's scan took {first} ms");
        assert!(
            second.saturating_mul(4) < first,
            "second used {second} ms, first {first} ms"
        );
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
            in_flight.insert(h.id(), (idx, h));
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
        assert!(in_flight.values().all(|(i, _)| *i == 1));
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
        let results =
            connect_scan_with(&[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))], &c, rejected).await;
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
        let results =
            connect_scan_with(&[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))], &c, unanswered).await;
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
        let results = connect_scan_with(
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
        let first = host.next_probe(0).unwrap();
        g.on_send();
        host.on_timeout(first);
        g.on_timeout();
        let retry = host.next_probe(0).unwrap();
        g.on_send();
        host.on_reply_untimed(retry, 1000);
        g.on_reply_untimed();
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
        let results = connect_scan_with(&[IpAddr::V4(Ipv4Addr::LOCALHOST)], &c, silent).await;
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
        c.min_rate = Some(100.0);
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

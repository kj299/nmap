//! OS-detection scan policy and reporting — the pure half of `os_scan_ipv4` plus
//! `printosscanoutput`.
//!
//! [`crate::osprobe`] turns replies into a fingerprint and [`crate::osdb::score`] matches
//! it against the database. What is left is the *policy* wrapped around those two, and it
//! is entirely a function of its inputs — no socket touches any of it:
//!
//! * **when a host is done** — a round that produced a perfect match completes the host;
//!   otherwise nmap retries, and the best match *across all rounds* is reported
//!   ([`best_round`], porting `findBestFPs`);
//! * **how far away the host is** — [`attribute_distance`], porting the priority ladder in
//!   `endRound`, which prefers facts we already know over anything the target told us;
//! * **whether the fingerprint is fit to submit** — [`submission_reason`], porting
//!   `OmitSubmissionFP`;
//! * **what gets printed** — [`render`], porting `printosscanoutput`'s plain-text output.

use crate::ipid::IpidSequence;
use crate::model::{Port, PortState, Protocol};
use crate::osdb::model::{merge_tests, FingerPrint};
use crate::osdb::score::{MatchResults, ScanOutcome};
use crate::osprobe::seq::TsSequence;

/// Perfect matches above this count are too many to name individually; the C prints a
/// "too many fingerprints match" line instead (unless debugging).
pub const MAX_NAMED_PERFECT_MATCHES: usize = 8;
/// Guesses are listed only while they stay within this much of the best accuracy.
pub const GUESS_ACCURACY_WINDOW: f64 = 0.10;
/// At most this many matches are listed when there is no perfect one.
pub const MAX_LISTED_GUESSES: usize = 10;
/// Beyond this many hops the fingerprint is not worth submitting.
pub const MAX_SUBMITTABLE_DISTANCE: u8 = 5;

/// The ports the probe battery needs, and how each was chosen.
///
/// Ports the selection at the top of `HostOsScan::initScanStats`. `ECN`/`T1`–`T4` need an
/// open TCP port, `T5`–`T7` a closed one, and `U1` a closed UDP port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbePorts {
    /// A port found open. Without one the `SEQ`/`OPS`/`WIN`/`ECN`/`T1`–`T4` probes cannot
    /// be sent at all.
    pub open_tcp: Option<u16>,
    /// A port believed closed, for `T5`–`T7`.
    pub closed_tcp: Option<u16>,
    /// A UDP port believed closed, for `U1`.
    pub closed_udp: Option<u16>,
    /// Whether `closed_tcp` was not seen to be closed: made up, or only unfiltered.
    pub closed_tcp_guessed: bool,
    /// Whether `closed_udp` was not seen to be closed: made up, or only unfiltered.
    pub closed_udp_guessed: bool,
}

/// The C's last-resort closed-port guess: `(get_random_uint() % 14781) + 30000`.
/// Taken as a parameter so selection stays a pure function of its inputs.
#[must_use]
pub fn guessed_closed_port(random: u32) -> u16 {
    // 30000..=44780. `%` and `+` cannot overflow a u16 for this range.
    let offset = random % 14781;
    u16::try_from(offset.saturating_add(30000)).unwrap_or(30000)
}

/// Choose the probe ports from a completed scan's results.
///
/// Follows the C's preference order exactly, including two quirks worth naming:
///
/// * **Port 0 is avoided when an alternative exists.** The C explicitly retries when its
///   first pick is port 0, because a probe to port 0 is not a normal conversation and
///   several stacks answer it differently — which would be recorded as the *stack's*
///   behaviour rather than an artefact of our choice.
/// * **A closed port is invented if none was seen.** With no closed port observed the C
///   picks a random high one and assumes it is closed. That assumption can be wrong, and
///   the resulting `T5`–`T7`/`U1` evidence is then meaningless — so the choice is recorded
///   in `closed_tcp_guessed`/`closed_udp_guessed` rather than being silently indistinguishable
///   from an observed one. The C keeps no such flag, but does not record such a port,
///   nor an unfiltered one, as the closed port it found.
#[must_use]
pub fn select_probe_ports(ports: &[Port], random: u32) -> ProbePorts {
    // First matching port, preferring a non-zero one — the C's "if it is zero, try another".
    let pick = |proto: Protocol, state: PortState| -> Option<u16> {
        let mut first = None;
        for p in ports
            .iter()
            .filter(|p| p.protocol == proto && p.state == state)
        {
            if p.number != 0 {
                return Some(p.number);
            }
            first.get_or_insert(p.number);
        }
        first
    };

    let open_tcp = pick(Protocol::Tcp, PortState::Open);

    let closed = pick(Protocol::Tcp, PortState::Closed);
    let closed_tcp_guessed = closed.is_none();
    let closed_tcp = closed
        .or_else(|| pick(Protocol::Tcp, PortState::Unfiltered))
        .or_else(|| Some(guessed_closed_port(random)));

    let closed = pick(Protocol::Udp, PortState::Closed);
    let closed_udp_guessed = closed.is_none();
    let closed_udp = closed
        .or_else(|| pick(Protocol::Udp, PortState::Unfiltered))
        .or_else(|| Some(guessed_closed_port(random)));

    ProbePorts {
        open_tcp,
        closed_tcp,
        closed_udp,
        closed_tcp_guessed,
        closed_udp_guessed,
    }
}

/// How the hop count to a host was arrived at. Ports the C's `dist_calc_method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistanceMethod {
    /// The host is this machine: zero hops, by definition.
    Localhost,
    /// We have the host's MAC address, so it is on our own segment: one hop.
    Direct,
    /// Derived from the TTL the target quoted back in the `U1` ICMP error.
    IcmpQuote,
    /// Nothing established it.
    None,
}

/// Facts about a host that the distance ladder consults before trusting the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostFacts {
    /// Whether the target address is this machine.
    pub is_localhost: bool,
    /// Whether we learned the host's MAC address (same broadcast domain).
    pub has_mac_address: bool,
}

/// Hop count plus how it was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distance {
    /// Hops, or `None` when unknown.
    pub hops: Option<u8>,
    /// Which rule produced it.
    pub method: DistanceMethod,
}

/// Decide how far away a host is, porting the ladder at the end of `endRound`.
///
/// The order matters and is not arbitrary: `measured` comes from the TTL a **hostile
/// target chose to quote back**, so it is consulted only after the two facts we
/// established ourselves. A directly-connected host therefore reports one hop no matter
/// what the target claims in its `U1` quote.
#[must_use]
pub fn attribute_distance(facts: HostFacts, measured: Option<u8>) -> Distance {
    if facts.is_localhost {
        Distance {
            hops: Some(0),
            method: DistanceMethod::Localhost,
        }
    } else if facts.has_mac_address {
        Distance {
            hops: Some(1),
            method: DistanceMethod::Direct,
        }
    } else if let Some(hops) = measured {
        Distance {
            hops: Some(hops),
            method: DistanceMethod::IcmpQuote,
        }
    } else {
        Distance {
            hops: None,
            method: DistanceMethod::None,
        }
    }
}

/// One retry round's result: the fingerprint observed and how it scored.
#[derive(Debug, Clone)]
pub struct Round {
    /// The fingerprint assembled from this round's replies.
    pub fingerprint: FingerPrint,
    /// How it scored against the reference database.
    pub matches: MatchResults,
}

impl Round {
    /// Whether this round identified the host outright, which ends the retry loop.
    #[must_use]
    pub fn is_conclusive(&self) -> bool {
        self.matches.outcome == Some(ScanOutcome::Success) && self.matches.num_perfect_matches > 0
    }
}

/// Pick the round whose matches to report, porting `findBestFPs`.
///
/// nmap retries OS detection several times; each round produces its own fingerprint,
/// because replies that were dropped in one round may arrive in the next. The round with
/// the highest top accuracy wins, and the search stops early at the first round that
/// matched perfectly.
///
/// Returns `None` only when there were no rounds at all — a run where every round scored
/// nothing still reports its first round. The fingerprint the user is asked to submit is
/// that of all rounds ([`merge_tests`]).
#[must_use]
pub fn best_round(rounds: &[Round]) -> Option<usize> {
    if rounds.is_empty() {
        return None;
    }
    let mut best_index = 0;
    let mut best_accuracy = 0.0f64;
    for (i, round) in rounds.iter().enumerate() {
        let usable = round.matches.outcome == Some(ScanOutcome::Success)
            && !round.matches.matches.is_empty();
        if !usable {
            continue;
        }
        let accuracy = round.matches.matches.first().map_or(0.0, |m| m.accuracy);
        if accuracy > best_accuracy {
            best_accuracy = accuracy;
            best_index = i;
            if round.matches.num_perfect_matches > 0 {
                break;
            }
        }
    }
    Some(best_index)
}

/// Conditions under which the observed fingerprint is not worth submitting.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct SubmissionInputs {
    /// `--scan-delay` in milliseconds; large delays distort the `SEQ` timing analysis.
    pub scan_delay_ms: u64,
    /// `-T` level; 5 (Insane) is too aggressive for a trustworthy fingerprint.
    pub timing_level: u8,
    /// Whether an open TCP port was found.
    pub have_open_tcp_port: bool,
    /// Whether a closed TCP port was found.
    pub have_closed_tcp_port: bool,
    /// Whether a closed UDP port was found (the `U1` probe's target).
    pub have_closed_udp_port: bool,
    /// Whether a UDP scan was requested at all.
    pub udp_scan_requested: bool,
    /// Hop count, if known.
    pub distance: Option<u8>,
    /// Worst observed ratio of actual to expected probe timing.
    pub max_timing_ratio: f64,
    /// Whether any probe failed to send.
    pub incomplete: bool,
}

/// Why this fingerprint should not be submitted, or `None` if it is fit to submit.
///
/// Ports `OmitSubmissionFP`. Every condition is a reason the *observation* is untrustworthy
/// rather than a reason the host is uninteresting: submitting a fingerprint taken under
/// bad conditions would poison the shared database for everyone.
///
/// The C's `distance < -1` branch ("host distance appears to be negative") has no
/// counterpart here: our hop count is an unsigned `Option<u8>`, so the state that branch
/// detects — a target quoting back a TTL higher than the one we sent — is unrepresentable.
/// It is rejected at the source in `osprobe::icmpreply` instead (`u1-distance-never-negative`).
#[must_use]
pub fn submission_reason(i: &SubmissionInputs) -> Option<String> {
    if i.scan_delay_ms > 500 {
        return Some(format!(
            "Scan delay ({}) is greater than 500",
            i.scan_delay_ms
        ));
    }
    if i.timing_level > 4 {
        return Some("Timing level 5 (Insane) used".to_owned());
    }
    if !i.have_open_tcp_port {
        return Some("Missing an open TCP port so results incomplete".to_owned());
    }
    if !i.have_closed_tcp_port {
        return Some("Missing a closed TCP port so results incomplete".to_owned());
    }
    if let Some(d) = i.distance {
        if d > MAX_SUBMITTABLE_DISTANCE {
            return Some(format!(
                "Host distance ({d} network hops) is greater than five"
            ));
        }
    }
    if i.max_timing_ratio > 1.4 {
        return Some(format!(
            "maxTimingRatio ({:e}) is greater than 1.4",
            i.max_timing_ratio
        ));
    }
    // A missing `U1` response only counts against us if we actually looked for a closed
    // UDP port; otherwise the silence says nothing about the stack.
    if !i.have_closed_udp_port && !i.udp_scan_requested {
        return Some("Didn't receive UDP response. Please try again with -sSU".to_owned());
    }
    if i.incomplete {
        return Some("Some probes failed to send so results incomplete".to_owned());
    }
    None
}

/// Rounds sent for a fingerprint that is not fit to submit, however many
/// `--max-os-tries` allows. The C's `STANDARD_OS2_TRIES` (`osscan2.h:85`).
pub const STANDARD_OS_TRIES: usize = 2;

/// How many rounds a host gets in all, given what [`submission_reason`] says of it
/// after the latest one. Ports `expireUnmatchedHosts` (`osscan2.cc:926-928`): the
/// further rounds are for a fingerprint someone might send in, and cost the target 23
/// probes each.
#[must_use]
pub fn rounds_allowed(max_tries: usize, unfit: Option<&str>) -> usize {
    match unfit {
        Some(_) => max_tries.min(STANDARD_OS_TRIES),
        None => max_tries,
    }
}

/// How long the scan of a host rests after `done` rounds, before the next one
/// (`osscan2.cc:3464-3467`): a second, so that what disturbed the last round may pass, and
/// longer before the fourth, "just in case it matters".
#[must_use]
pub fn rest_after(done: usize) -> std::time::Duration {
    std::time::Duration::from_millis(match done {
        0 => 0,
        3 => 2500,
        _ => 1000,
    })
}

impl SubmissionInputs {
    /// Take in which ports the scan found, as the C records them (`initScanStats`,
    /// `osscan2.cc:1056-1135`) and asks after them: a TCP port 0 counts as none
    /// (`<= 0`, `FingerPrintResults.cc:162-166`), a UDP one does not (`< 0`, `:187`).
    pub fn found(&mut self, ports: &ProbePorts) {
        self.have_open_tcp_port = ports.open_tcp.is_some_and(|p| p != 0);
        self.have_closed_tcp_port =
            !ports.closed_tcp_guessed && ports.closed_tcp.is_some_and(|p| p != 0);
        self.have_closed_udp_port = !ports.closed_udp_guessed && ports.closed_udp.is_some();
    }

    /// Take in what one more round showed, as the C keeps it on the target
    /// (`endRound`, `osscan2.cc:816-847`): the distance is the latest round's, the
    /// timing ratio the worst so far, and a UDP port once proven closed by a `U1`
    /// answer stays so (`processTUdpResp`, `osscan2.cc:2944`).
    pub fn learn(
        &mut self,
        host: HostFacts,
        measured: Option<u8>,
        timing_ratio: f64,
        u1_answered: bool,
    ) {
        self.distance = attribute_distance(host, measured).hops;
        self.max_timing_ratio = self.max_timing_ratio.max(timing_ratio);
        self.have_closed_udp_port |= u1_answered;
    }
}

/// How hard the host's ISN sequence is to predict, porting `seqidx2difficultystr`.
#[must_use]
pub fn difficulty_str(index: u32) -> &'static str {
    match index {
        0..=2 => "Trivial joke",
        3..=5 => "Easy",
        6..=10 => "Medium",
        11 => "Formidable",
        12..=15 => "Worthy challenge",
        _ => "Good luck!",
    }
}

/// Human-readable IP-ID sequence class, porting `ipidclass2ascii`.
#[must_use]
pub fn ipid_class_str(class: IpidSequence) -> &'static str {
    match class {
        IpidSequence::Constant => "Duplicated ipid (!)",
        IpidSequence::Incr => "Incremental",
        IpidSequence::IncrBy2 => "Incrementing by 2",
        IpidSequence::BrokenIncr => "Broken little-endian incremental",
        IpidSequence::Rd => "Randomized",
        IpidSequence::Rpi => "Random positive increments",
        IpidSequence::Zero => "All zeros",
        IpidSequence::Unknown => "Busy server or unknown class",
    }
}

/// A comma-separated list of uppercase hex values.
///
/// ## Divergence — `osscan-output-no-fatal-on-long-list`
///
/// The C formats these into a fixed 512-byte buffer and calls
/// **`fatal("STRANGE ERROR #3877")`** — aborting the entire scan, losing every result for
/// every host — if the list would overflow. Three separate call sites do this (sequence
/// numbers, IP IDs, timestamps). Growing a `String` cannot overflow, so the abort has no
/// counterpart here.
fn hex_list<T: std::fmt::UpperHex>(values: &[T]) -> String {
    values
        .iter()
        .map(|v| format!("{v:X}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The sequence-prediction facts `-O` reports alongside the OS guess.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeqReport {
    /// How many of the six `SEQ` probes were answered (the C's `seq.responses`).
    ///
    /// The C gates the sequence lines on **this**, not on the array lengths, and uses it
    /// as the bound when building the value lists — its arrays are fixed-size, so a
    /// shorter run leaves stale entries past `responses` that must not be printed. Here
    /// the vectors are exact, but taking the same bound keeps the two in step if the
    /// IP-ID vector is ever a different length from the ISN vector (they come from
    /// different collectors).
    pub responses: usize,
    /// ISNs observed, in probe order.
    pub seqs: Vec<u32>,
    /// IP IDs observed.
    pub ipids: Vec<u16>,
    /// TCP timestamps observed.
    pub timestamps: Vec<u32>,
    /// ISN predictability index.
    pub index: u32,
    /// How the IP-ID counter behaves.
    pub ipid_class: IpidSequence,
    /// How the timestamp clock behaves.
    pub ts_class: TsSequence,
}

/// The `Uptime guess:` line's inputs.
///
/// The C recomputes the elapsed time at *print* time (`difftime(now, lastboot)`)
/// rather than reusing the uptime it derived, so `seconds` is that recomputed value.
/// `since` is the formatted boot time; the C omits the `(since ...)` clause when
/// `n_ctime` fails, which `None` models exactly. Formatting a wall-clock string needs
/// a calendar and a clock, so both are supplied by the caller and this stays pure.
#[derive(Debug, Clone, PartialEq)]
pub struct UptimeLine {
    /// Seconds since the host booted, as of when the report is rendered.
    pub seconds: f64,
    /// Human-readable boot time, when the caller could format one.
    pub since: Option<String>,
}

/// Format an epoch second the way nmap's `Uptime guess: ... (since ...)` clause does.
///
/// Returns `None` outside a sane range, which the caller renders as the C's
/// `n_ctime`-failed form (the bare `Uptime guess: N days` line) — a shape the C already
/// produces, so nothing new is invented for the failure case.
///
/// **Divergence:** nmap calls `ctime`, which renders **local** time; this renders
/// **UTC** and says so, because resolving a local timezone needs a tz database and a
/// new dependency for one output line. The suffix makes the difference visible rather
/// than silently mislabeling a timestamp. Ledgered `uptime-boot-time-in-utc`.
/// Split a Unix timestamp into UTC civil fields: `(year, month, day, hour, minute,
/// second, weekday)` with month 1-12, day 1-31 and weekday 0 = Sunday.
///
/// Howard Hinnant's `civil_from_days`, shifted to a 1st-of-March-based year so the
/// leap day lands at the end of the year and the month-length table needs no special
/// case. Returns `None` outside 1970-01-01 .. 2999-12-31; bounding the input up front
/// is what makes every operation below provably non-overflowing.
///
/// **UTC, not local time.** The C's callers use `localtime()`; reproducing that needs
/// a timezone database, which is a dependency this crate does not carry for a handful
/// of output fields. The same choice was made for `-O`'s boot time and is ledgered
/// there as `uptime-boot-time-in-utc`; this keeps one convention across the port
/// rather than two.
#[must_use]
pub fn civil_from_epoch(epoch: i64) -> Option<(i64, i64, i64, i64, i64, i64, i64)> {
    if !(0..=32_503_680_000).contains(&epoch) {
        return None;
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "epoch is bounded to 0..=32_503_680_000 above, so every product, sum                   and difference below stays far inside i64"
    )]
    let (days, secs_of_day) = (epoch / 86_400, epoch % 86_400);
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "civil-from-days over a bounded day count; all intermediates are small"
    )]
    let out = {
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z - era * 146_097; // 0..=146096
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // 0..=399
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // 0..=365
        let mp = (5 * doy + 2) / 153; // 0..=11, March-based
        let d = doy - (153 * mp + 2) / 5 + 1; // 1..=31
        let m = if mp < 10 { mp + 3 } else { mp - 9 }; // 1..=12
        let y = if m <= 2 { y + 1 } else { y };
        // 1970-01-01 was a Thursday (index 4 with Sunday = 0).
        let wd = (days + 4).rem_euclid(7);
        (
            y,
            m,
            d,
            secs_of_day / 3600,
            (secs_of_day % 3600) / 60,
            secs_of_day % 60,
            wd,
        )
    };
    Some(out)
}

#[must_use]
pub fn format_boot_time(epoch: i64) -> Option<String> {
    let (year, month, day, hour, minute, second, weekday) = civil_from_epoch(epoch)?;

    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let wd = DAYS.get(usize::try_from(weekday).ok()?)?;
    let mo = MONTHS.get(usize::try_from(month).ok()?.checked_sub(1)?)?;
    // `ctime`'s layout: day-of-month is space-padded to two columns.
    Some(format!(
        "{wd} {mo} {day:2} {hour:02}:{minute:02}:{second:02} {year} UTC"
    ))
}

/// One `<osmatch>`: a matched record with the classifications nested under it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsMatchReport {
    /// The record's OS name.
    pub name: String,
    /// Accuracy as a whole percent. The C emits `(int)(accuracy * 100)`, truncating,
    /// so the percentage is stored already rounded the C's way rather than as a float
    /// — which also keeps the containing scan results comparable by value.
    pub accuracy_pct: u32,
    /// 1-based line the record starts on in `nmap-os-db` (the C's `match->line`).
    pub line: usize,
    /// `Class`/`CPE` classifications, emitted as nested `<osclass>` elements.
    pub classes: Vec<crate::osdb::model::OsClass>,
}

/// The `<uptime>` element's data.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UptimeReport {
    /// Seconds since boot. The C emits `%.0f`, so this is stored already rounded.
    pub seconds: i64,
    /// Formatted boot time; absent when it could not be formatted, in which case the C
    /// omits the `lastboot` attribute entirely.
    pub lastboot: Option<String>,
}

/// Everything the XML `<os>` block and the grepable OS fields need for one host.
///
/// Deliberately a *rendered-form* snapshot rather than a view over the scan state: the
/// numbers are stored in the shape the C emits them (whole-percent accuracy, whole-second
/// uptime), so the renderers do no arithmetic and the whole thing compares by value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostOsReport {
    /// The open TCP port the battery used, emitted as `<portused state="open">`.
    pub open_tcp_port: Option<u16>,
    /// The closed TCP port used.
    pub closed_tcp_port: Option<u16>,
    /// The closed UDP port used.
    pub closed_udp_port: Option<u16>,
    /// Matches to emit as `<osmatch>`, best first.
    pub matches: Vec<OsMatchReport>,
    /// The observed fingerprint, when it was fit to print (`<osfingerprint>`).
    pub fingerprint: Option<String>,
    /// Inferred uptime, when the timestamp clock dated a boot.
    pub uptime: Option<UptimeReport>,
    /// Hop distance, when known (`<distance value=...>`).
    pub distance: Option<i32>,
    /// Sequence-prediction facts behind `<tcpsequence>` / `<ipidsequence>`.
    pub seq: SeqReport,
}

/// Everything [`render`] needs to produce the `-O` block.
#[derive(Debug, Clone)]
pub struct Report<'a> {
    /// The chosen round's match results.
    pub matches: &'a MatchResults,
    /// The fingerprint of every round, printed as one ([`merge_tests`]) when it is fit to
    /// submit.
    pub fingerprints: Vec<&'a FingerPrint>,
    /// Why the fingerprint should not be submitted, if so.
    pub submission_reason: Option<&'a str>,
    /// Hop count and how it was found.
    pub distance: Distance,
    /// Sequence-prediction facts.
    pub seq: &'a SeqReport,
    /// Uptime, when the timestamp analysis produced a boot time.
    pub uptime: Option<UptimeLine>,
    /// Open TCP port used, if any.
    pub open_tcp_port: Option<u16>,
    /// Closed TCP port used, if any.
    pub closed_tcp_port: Option<u16>,
    /// Whether `--osscan-guess` was given.
    pub osscan_guess: bool,
    /// Whether we had both an open and a closed port (results are unreliable without).
    pub reliable: bool,
    /// Whether verbose output was requested.
    pub verbose: bool,
    /// Whether to print the raw observed fingerprint regardless of the verdict (`-d`, or
    /// `-vv`). The C gates every `write_merged_fpr` call on
    /// `suggest_submission || o.debugging || o.verbose > 1`, **including the perfect-match
    /// branch** — an operator asking to see the observation is making a different request
    /// from being invited to submit it, and that holds whether or not the host was
    /// identified.
    pub always_show_fingerprint: bool,
    /// `-d`: more than eight perfect matches are named all the same
    /// (`too_many_matches`). `-vv` does not do this; only `o.debugging` does.
    pub debugging: bool,
}

/// Render the plain-text `-O` block, porting `printosscanoutput`.
///
/// Only the human-readable stream is produced here; XML and grepable output are rendered
/// by [`crate::output`] from the same data.
#[must_use]
pub fn render(r: &Report) -> String {
    let mut out = String::new();
    let too_many = too_many_matches(r.matches, r.debugging);
    let tests = merge_tests(r.fingerprints.iter().copied());

    // Not when too many match: 7.94 gives no warning about results it does
    // not show (`output.cc:1866-1869`).
    if !r.reliable && !too_many {
        out.push_str(
            "Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port\n",
        );
    }

    let perfect = r.matches.num_perfect_matches;

    if too_many {
        out.push_str("Too many fingerprints match this host to give specific OS details\n");
        if r.always_show_fingerprint {
            out.push_str(&tests);
        }
    } else if r.matches.outcome == Some(ScanOutcome::Success) && perfect > 0 {
        // Perfect matches: name them all on one line.
        let names: Vec<&str> = r
            .matches
            .matches
            .iter()
            .take(perfect)
            .map(|m| m.os_name.as_str())
            .collect();
        out.push_str("OS details: ");
        out.push_str(&names.join(", "));
        out.push('\n');
        // A perfect match is not a submission request, but `-d`/`-vv` still shows the
        // observation the match was made from.
        if r.always_show_fingerprint {
            out.push_str(&tests);
        }
    } else if r.matches.outcome == Some(ScanOutcome::Success) {
        // Matches, but none perfect. Guesses are printed only when asked for, or when the
        // fingerprint is not submittable anyway — in which case a guess is more useful to
        // the user than a submission request.
        let listed = listed_guesses(r.matches, r.debugging);
        if (r.osscan_guess || r.submission_reason.is_some()) && !listed.is_empty() {
            let rendered: Vec<String> = listed
                .iter()
                .map(|m| format!("{} ({:.0}%)", m.os_name, (m.accuracy * 100.0).floor()))
                .collect();
            out.push_str("Aggressive OS guesses: ");
            out.push_str(&rendered.join(", "));
            out.push('\n');
        }
        match r.submission_reason {
            None => {
                out.push_str("No exact OS matches for host (If you know what OS is running on it, see https://nmap.org/submit/ ).\n");
                out.push_str(&tests);
            }
            Some(reason) => {
                if r.verbose {
                    out.push_str(&format!("OS fingerprint not ideal because: {reason}\n"));
                }
                out.push_str("No exact OS matches for host (test conditions non-ideal).\n");
                if r.always_show_fingerprint {
                    out.push_str(&tests);
                }
            }
        }
    } else {
        match r.submission_reason {
            None => {
                out.push_str("No OS matches for host (If you know what OS is running on it, see https://nmap.org/submit/ ).\n");
                out.push_str(&tests);
            }
            Some(reason) => {
                out.push_str(&format!("OS fingerprint not ideal because: {reason}\n"));
                out.push_str("No OS matches for host\n");
                if r.always_show_fingerprint {
                    out.push_str(&tests);
                }
            }
        }
    }

    // The C prints uptime between the OS block and the distance line, and only under
    // `-v` — though it emits the XML `<uptime>` element regardless of verbosity.
    if let Some(u) = &r.uptime {
        if r.verbose {
            let days = u.seconds / 86_400.0;
            match &u.since {
                Some(t) => out.push_str(&format!("Uptime guess: {days:.3} days (since {t})\n")),
                None => out.push_str(&format!("Uptime guess: {days:.3} days\n")),
            }
        }
    }

    if let Some(hops) = r.distance.hops {
        let plural = if hops == 1 { "" } else { "s" };
        out.push_str(&format!("Network Distance: {hops} hop{plural}\n"));
    }

    if r.verbose && r.seq.responses > 3 {
        out.push_str(&format!(
            "TCP Sequence Prediction: Difficulty={} ({})\n",
            r.seq.index,
            difficulty_str(r.seq.index)
        ));
    }
    if r.verbose && r.seq.responses > 2 {
        out.push_str(&format!(
            "IP ID Sequence Generation: {}\n",
            ipid_class_str(r.seq.ipid_class)
        ));
    }

    out
}

/// Whether too many fingerprints match to name any (`output.cc:1867-1868`,
/// `:1875-1876`, `:1948-1949`): the matcher said so, or more than eight match
/// perfectly and `debugging` (`-d`) is off. 7.94 then writes only "Too many
/// fingerprints match this host to give specific OS details": no match in any
/// format, and no warning about their reliability.
#[must_use]
pub fn too_many_matches(matches: &MatchResults, debugging: bool) -> bool {
    matches.outcome == Some(ScanOutcome::TooManyMatches)
        || (matches.num_perfect_matches > MAX_NAMED_PERFECT_MATCHES && !debugging)
}

/// The matches 7.94 lists as `<osmatch>` and in grepable `OS:`: every perfect
/// match when there are any, else the guesses, capped at ten and only those
/// close enough to the best.
/// None when too many match ([`too_many_matches`]): 7.94 writes no `<osmatch>`
/// and no grepable `OS:` field then (`output.cc:1875-1885`).
#[must_use]
pub fn listed_guesses(
    matches: &MatchResults,
    debugging: bool,
) -> Vec<&crate::osdb::score::OsMatch> {
    if too_many_matches(matches, debugging) {
        return Vec::new();
    }
    // With perfect matches 7.94 lists those, every one and nothing else
    // (`output.cc:1878-1883`): more than ten under `-d`, and no close
    // imperfect match beside them. The window and the cap of ten are for
    // guesses, when none is perfect (`:1910`).
    if matches.outcome == Some(ScanOutcome::Success) && matches.num_perfect_matches > 0 {
        return matches
            .matches
            .iter()
            .take(matches.num_perfect_matches)
            .collect();
    }
    let Some(best) = matches.matches.first() else {
        return Vec::new();
    };
    let floor = best.accuracy - GUESS_ACCURACY_WINDOW;
    matches
        .matches
        .iter()
        .take(MAX_LISTED_GUESSES)
        .take_while(|m| m.accuracy > floor)
        .collect()
}

/// The comma-separated hex lists `-O` reports for the sequence samples.
#[must_use]
pub fn seq_value_lists(seq: &SeqReport) -> (String, String, String) {
    // `.get(..n)` rather than indexing: a vector shorter than `responses` yields the
    // whole vector instead of panicking, where the C would read past its live entries.
    let take = |v: &[u32]| hex_list(v.get(..seq.responses).unwrap_or(v));
    (
        take(&seq.seqs),
        hex_list(seq.ipids.get(..seq.responses).unwrap_or(&seq.ipids)),
        take(&seq.timestamps),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osdb::score::OsMatch;

    fn os_match(name: &str, accuracy: f64) -> OsMatch {
        OsMatch {
            os_name: name.to_owned(),
            accuracy,
            index: 0,
        }
    }

    fn results(outcome: ScanOutcome, perfect: usize, matches: Vec<OsMatch>) -> MatchResults {
        MatchResults {
            matches,
            num_perfect_matches: perfect,
            outcome: Some(outcome),
        }
    }

    fn port(number: u16, protocol: Protocol, state: PortState) -> Port {
        Port::new(number, protocol, state, crate::model::Reason::Reset)
    }

    #[test]
    fn probe_ports_follow_the_c_preference_order() {
        let ports = vec![
            port(1, Protocol::Tcp, PortState::Closed),
            port(22, Protocol::Tcp, PortState::Open),
            port(80, Protocol::Tcp, PortState::Open),
            port(53, Protocol::Udp, PortState::Closed),
        ];
        let p = select_probe_ports(&ports, 0);
        assert_eq!(p.open_tcp, Some(22), "the first open port wins");
        assert_eq!(p.closed_tcp, Some(1));
        assert_eq!(p.closed_udp, Some(53));
        assert!(!p.closed_tcp_guessed && !p.closed_udp_guessed);
    }

    #[test]
    fn port_zero_is_avoided_when_an_alternative_exists() {
        // Port 0 is not a normal conversation and stacks answer it inconsistently, so
        // choosing it would record our own artefact as the target's behaviour.
        let ports = vec![
            port(0, Protocol::Tcp, PortState::Open),
            port(443, Protocol::Tcp, PortState::Open),
            port(0, Protocol::Tcp, PortState::Closed),
            port(1, Protocol::Tcp, PortState::Closed),
        ];
        let p = select_probe_ports(&ports, 0);
        assert_eq!(p.open_tcp, Some(443));
        assert_eq!(p.closed_tcp, Some(1));

        // But if port 0 is genuinely the only one, it is still used rather than guessing.
        let only_zero = vec![port(0, Protocol::Tcp, PortState::Open)];
        assert_eq!(select_probe_ports(&only_zero, 0).open_tcp, Some(0));
    }

    #[test]
    fn unfiltered_is_accepted_before_guessing() {
        let ports = vec![port(4444, Protocol::Tcp, PortState::Unfiltered)];
        let p = select_probe_ports(&ports, 0);
        assert_eq!(p.closed_tcp, Some(4444));
        // Probed, but the C does not record it as a closed port found
        // (`osscan2.cc:1104-1110`), so it is no surer than a guess.
        assert!(p.closed_tcp_guessed);
    }

    #[test]
    fn a_guessed_closed_port_is_flagged_as_such() {
        // With nothing observed the C invents a port and assumes it closed. That
        // assumption can be wrong, making the T5-T7/U1 evidence meaningless — so it is
        // recorded rather than left indistinguishable from an observed port.
        let p = select_probe_ports(&[], 0);
        assert!(p.closed_tcp_guessed && p.closed_udp_guessed);
        assert!(p.open_tcp.is_none(), "an open port is never invented");
        // The guess stays inside the C's range for every input.
        for r in [0u32, 1, 14780, 14781, u32::MAX] {
            let g = guessed_closed_port(r);
            assert!((30000..=44780).contains(&g), "{r} produced {g}");
        }
    }

    #[test]
    fn distance_prefers_what_we_know_over_what_the_target_claims() {
        // A hostile target quoting an absurd TTL cannot override either local fact.
        let lying = Some(200);
        assert_eq!(
            attribute_distance(
                HostFacts {
                    is_localhost: true,
                    has_mac_address: false
                },
                lying
            ),
            Distance {
                hops: Some(0),
                method: DistanceMethod::Localhost
            }
        );
        assert_eq!(
            attribute_distance(
                HostFacts {
                    is_localhost: false,
                    has_mac_address: true
                },
                lying
            ),
            Distance {
                hops: Some(1),
                method: DistanceMethod::Direct
            }
        );
        // With no local fact, the measured value is used.
        assert_eq!(
            attribute_distance(HostFacts::default(), Some(4)),
            Distance {
                hops: Some(4),
                method: DistanceMethod::IcmpQuote
            }
        );
        // And nothing at all stays unknown rather than defaulting to a number.
        assert_eq!(
            attribute_distance(HostFacts::default(), None),
            Distance {
                hops: None,
                method: DistanceMethod::None
            }
        );
    }

    #[test]
    fn best_round_takes_the_highest_and_stops_at_a_perfect_match() {
        let round = |outcome, perfect, acc: f64| Round {
            fingerprint: FingerPrint::default(),
            matches: results(outcome, perfect, vec![os_match("x", acc)]),
        };

        // Highest accuracy wins.
        let rounds = vec![
            round(ScanOutcome::Success, 0, 0.70),
            round(ScanOutcome::Success, 0, 0.92),
            round(ScanOutcome::Success, 0, 0.81),
        ];
        assert_eq!(best_round(&rounds), Some(1));

        // A perfect match short-circuits: later rounds are not consulted.
        let rounds = vec![
            round(ScanOutcome::Success, 0, 0.70),
            round(ScanOutcome::Success, 1, 0.95),
            round(ScanOutcome::Success, 0, 0.99),
        ];
        assert_eq!(best_round(&rounds), Some(1));

        // Rounds that did not succeed are skipped, but a run where nothing scored still
        // reports its first round — that is the fingerprint the user is asked to submit.
        let rounds = vec![
            round(ScanOutcome::NoMatches, 0, 0.0),
            round(ScanOutcome::NoMatches, 0, 0.0),
        ];
        assert_eq!(best_round(&rounds), Some(0));
        assert_eq!(best_round(&[]), None);
    }

    #[test]
    fn a_conclusive_round_needs_both_success_and_a_perfect_match() {
        let make = |outcome, perfect| Round {
            fingerprint: FingerPrint::default(),
            matches: results(outcome, perfect, vec![os_match("x", 1.0)]),
        };
        assert!(make(ScanOutcome::Success, 1).is_conclusive());
        assert!(!make(ScanOutcome::Success, 0).is_conclusive());
        assert!(!make(ScanOutcome::TooManyMatches, 5).is_conclusive());
        assert!(!make(ScanOutcome::NoMatches, 0).is_conclusive());
    }

    /// `osscan2.cc:926-928`; *measured* on loopback with 7.94, which sent 2 rounds
    /// with `-T5 --max-os-tries 8`, 1 with `--max-os-tries 1`, and 5 without `-T5`.
    #[test]
    fn an_unfit_fingerprint_gets_two_rounds_at_most() {
        assert_eq!(rounds_allowed(8, Some("unfit")), 2);
        assert_eq!(rounds_allowed(2, Some("unfit")), 2);
        assert_eq!(rounds_allowed(1, Some("unfit")), 1);
        assert_eq!(rounds_allowed(8, None), 8);
        assert_eq!(rounds_allowed(5, None), 5);
    }

    /// `osscan2.cc:3464-3467`.
    #[test]
    fn the_rest_before_the_fourth_round_is_longer() {
        let rests: Vec<u128> = (0..6).map(|n| rest_after(n).as_millis()).collect();
        assert_eq!(rests, [0, 1000, 1000, 2500, 1000, 1000]);
    }

    /// *Measured*: with 18022 open and port 0 closed, 7.94 sent 2 rounds, "Missing a
    /// closed TCP port so results incomplete".
    #[test]
    fn a_port_zero_or_unfiltered_is_not_one_found() {
        let found = |open_tcp, closed_tcp, closed_udp, guessed| {
            let mut i = SubmissionInputs::default();
            i.found(&ProbePorts {
                open_tcp,
                closed_tcp,
                closed_udp,
                closed_tcp_guessed: guessed,
                closed_udp_guessed: guessed,
            });
            (
                i.have_open_tcp_port,
                i.have_closed_tcp_port,
                i.have_closed_udp_port,
            )
        };
        let (a, b, c) = (Some(22), Some(1), Some(2));
        assert_eq!(found(a, b, c, false), (true, true, true));
        assert_eq!(found(a, b, c, true), (true, false, false));
        assert_eq!(found(None, b, c, false), (false, true, true));
        let zero = Some(0);
        assert_eq!(found(zero, zero, zero, false), (false, false, true));
        // An unfiltered port is probed, but is not known to be closed.
        let port = |protocol| {
            Port::new(
                7,
                protocol,
                PortState::Unfiltered,
                crate::model::Reason::Reset,
            )
        };
        let p = select_probe_ports(&[port(Protocol::Tcp), port(Protocol::Udp)], 0);
        assert_eq!((p.closed_tcp, p.closed_udp), (Some(7), Some(7)));
        assert!(p.closed_tcp_guessed && p.closed_udp_guessed);
    }

    #[test]
    fn what_each_round_showed_is_kept_as_the_c_keeps_it() {
        let mut i = SubmissionInputs {
            timing_level: 3,
            have_open_tcp_port: true,
            have_closed_tcp_port: true,
            ..SubmissionInputs::default()
        };
        let far = HostFacts::default();
        // Too far, late, and no `U1` answer.
        i.learn(far, Some(9), 1.6, false);
        assert_eq!((i.distance, i.have_closed_udp_port), (Some(9), false));
        // The next round is nearer and answered; the bad ratio is not forgotten.
        i.learn(far, Some(3), 1.0, true);
        assert_eq!((i.distance, i.have_closed_udp_port), (Some(3), true));
        assert!(submission_reason(&i).is_some_and(|r| r.contains("maxTimingRatio")));
        // Nor is the port that answered, when the next `U1` goes unanswered; the
        // distance is then unknown again.
        i.learn(far, None, 1.0, false);
        assert_eq!((i.distance, i.have_closed_udp_port), (None, true));
        // This machine is at no distance, whatever was quoted back.
        let here = HostFacts {
            is_localhost: true,
            ..HostFacts::default()
        };
        i.learn(here, Some(9), 1.0, false);
        assert_eq!(i.distance, Some(0));
    }

    #[test]
    fn submission_is_refused_for_each_untrustworthy_condition() {
        // A fingerprint taken under good conditions is submittable.
        let good = SubmissionInputs {
            scan_delay_ms: 0,
            timing_level: 3,
            have_open_tcp_port: true,
            have_closed_tcp_port: true,
            have_closed_udp_port: true,
            udp_scan_requested: false,
            distance: Some(3),
            max_timing_ratio: 1.0,
            incomplete: false,
        };
        assert_eq!(submission_reason(&good), None);

        let refused = |f: fn(&mut SubmissionInputs)| {
            let mut i = good;
            f(&mut i);
            submission_reason(&i).expect("should have been refused")
        };
        assert!(refused(|i| i.scan_delay_ms = 501).contains("Scan delay"));
        assert!(refused(|i| i.timing_level = 5).contains("Insane"));
        assert!(refused(|i| i.have_open_tcp_port = false).contains("open TCP port"));
        assert!(refused(|i| i.have_closed_tcp_port = false).contains("closed TCP port"));
        assert!(refused(|i| i.distance = Some(6)).contains("greater than five"));
        assert!(refused(|i| i.max_timing_ratio = 1.5).contains("maxTimingRatio"));
        assert!(refused(|i| i.incomplete = true).contains("failed to send"));

        // A missing U1 response only counts against us when we actually looked.
        let mut i = good;
        i.have_closed_udp_port = false;
        assert!(submission_reason(&i)
            .expect("refused")
            .contains("Didn't receive UDP response"));
        i.udp_scan_requested = true;
        assert_eq!(submission_reason(&i), None);

        // `-T0` and `-T1` have a delay of their own past 500; half a second is not.
        let mut i = good;
        i.scan_delay_ms = 500;
        assert_eq!(submission_reason(&i), None);

        // Exactly five hops is still submittable; the C's bound is `> 5`.
        let mut i = good;
        i.distance = Some(MAX_SUBMITTABLE_DISTANCE);
        assert_eq!(submission_reason(&i), None);
    }

    #[test]
    fn difficulty_and_ipid_strings_match_the_c_boundaries() {
        assert_eq!(difficulty_str(0), "Trivial joke");
        assert_eq!(difficulty_str(2), "Trivial joke");
        assert_eq!(difficulty_str(3), "Easy");
        assert_eq!(difficulty_str(5), "Easy");
        assert_eq!(difficulty_str(6), "Medium");
        assert_eq!(difficulty_str(10), "Medium");
        assert_eq!(difficulty_str(11), "Formidable");
        assert_eq!(difficulty_str(12), "Worthy challenge");
        assert_eq!(difficulty_str(15), "Worthy challenge");
        assert_eq!(difficulty_str(16), "Good luck!");
        assert_eq!(difficulty_str(u32::MAX), "Good luck!");

        assert_eq!(ipid_class_str(IpidSequence::Incr), "Incremental");
        assert_eq!(ipid_class_str(IpidSequence::Zero), "All zeros");
        assert_eq!(
            ipid_class_str(IpidSequence::Constant),
            "Duplicated ipid (!)"
        );
    }

    #[test]
    fn hex_lists_grow_instead_of_aborting_the_scan() {
        assert_eq!(hex_list::<u32>(&[]), "");
        assert_eq!(hex_list(&[0x1au32, 0xff, 0]), "1A,FF,0");
        // The C aborts the entire scan past 512 bytes; this simply produces a long string.
        let many: Vec<u32> = (0..500).map(|i| 0xdead_0000 + i).collect();
        let rendered = hex_list(&many);
        assert!(rendered.len() > 512);
        assert_eq!(rendered.matches(',').count(), 499);
    }

    #[test]
    fn guesses_are_capped_and_windowed() {
        let matches = results(
            ScanOutcome::Success,
            0,
            vec![
                os_match("a", 0.95),
                os_match("b", 0.90),
                os_match("c", 0.86),
                os_match("d", 0.84), // outside the 0.10 window
                os_match("e", 0.80),
            ],
        );
        let listed = listed_guesses(&matches, false);
        assert_eq!(
            listed
                .iter()
                .map(|m| m.os_name.as_str())
                .collect::<Vec<_>>(),
            ["a", "b", "c"],
            "the window must cut off at best - 0.10"
        );

        // The cap applies even when every entry is within the window.
        let many = results(
            ScanOutcome::Success,
            0,
            (0..20).map(|i| os_match(&format!("os{i}"), 0.99)).collect(),
        );
        assert_eq!(listed_guesses(&many, false).len(), MAX_LISTED_GUESSES);
        assert!(listed_guesses(&results(ScanOutcome::NoMatches, 0, vec![]), false).is_empty());
    }

    /// Too many matches lists none (`output.cc:1875-1885`, `:1948-1951`),
    /// whether the matcher said so or more than eight are perfect. *Measured:*
    /// `-sS -O -Pn -n -p 1-100 127.0.0.1` gives 7.94 no `<osmatch>` and no
    /// grepable `OS:` field; the port had written ten of each.
    #[test]
    fn too_many_matches_lists_none() {
        let perfect = |n: usize| {
            results(
                ScanOutcome::Success,
                n,
                (0..n).map(|i| os_match(&format!("os{i}"), 1.0)).collect(),
            )
        };
        assert_eq!(
            listed_guesses(&perfect(MAX_NAMED_PERFECT_MATCHES), false).len(),
            8
        );
        assert!(too_many_matches(
            &perfect(MAX_NAMED_PERFECT_MATCHES + 1),
            false
        ));
        assert!(listed_guesses(&perfect(MAX_NAMED_PERFECT_MATCHES + 1), false).is_empty());
        let said = results(
            ScanOutcome::TooManyMatches,
            0,
            vec![os_match("a", 0.95), os_match("b", 0.94)],
        );
        assert!(too_many_matches(&said, false));
        assert!(listed_guesses(&said, false).is_empty());
        // Under `-d` more than eight perfect matches are named all the same;
        // a matcher that says "too many" is believed either way.
        let nine = perfect(MAX_NAMED_PERFECT_MATCHES + 1);
        assert!(!too_many_matches(&nine, true));
        assert_eq!(listed_guesses(&nine, true).len(), 9);
        assert!(too_many_matches(&said, true));
        // Every perfect match under `-d`, past the cap of ten guesses.
        assert_eq!(listed_guesses(&perfect(12), true).len(), 12);
        // Perfect matches alone: not a close imperfect one beside them.
        let mixed = results(
            ScanOutcome::Success,
            2,
            vec![os_match("a", 1.0), os_match("b", 1.0), os_match("c", 0.94)],
        );
        let names: Vec<&str> = listed_guesses(&mixed, false)
            .iter()
            .map(|m| m.os_name.as_str())
            .collect();
        assert_eq!(names, ["a", "b"]);
    }

    fn report_for<'a>(
        matches: &'a MatchResults,
        fp: &'a FingerPrint,
        seq: &'a SeqReport,
        reason: Option<&'a str>,
    ) -> Report<'a> {
        Report {
            matches,
            fingerprints: vec![fp],
            submission_reason: reason,
            distance: Distance {
                hops: Some(3),
                method: DistanceMethod::IcmpQuote,
            },
            seq,
            uptime: None,
            open_tcp_port: Some(22),
            closed_tcp_port: Some(1),
            osscan_guess: false,
            reliable: true,
            verbose: false,
            always_show_fingerprint: false,
            debugging: false,
        }
    }

    #[test]
    fn perfect_matches_are_named_on_one_line() {
        let m = results(
            ScanOutcome::Success,
            2,
            vec![os_match("Linux 5.4", 1.0), os_match("Linux 5.5", 1.0)],
        );
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());
        let out = render(&report_for(&m, &fp, &seq, None));
        assert!(out.contains("OS details: Linux 5.4, Linux 5.5\n"), "{out}");
        assert!(out.contains("Network Distance: 3 hops\n"), "{out}");
        // A perfect match is not a submission request.
        assert!(!out.contains("nmap.org/submit"), "{out}");
    }

    /// `merge_fpr` has every round, not the best alone.
    #[test]
    fn the_report_has_the_tests_of_every_round() {
        use crate::osdb::model::{FingerTest, TestId};
        let print = |window: &str| {
            let mut ecn = FingerTest::new(TestId::Ecn);
            ecn.set("W", window);
            FingerPrint {
                tests: vec![ecn],
                ..FingerPrint::default()
            }
        };
        let (one, two, seq) = (print("4000"), print("2000"), SeqReport::default());
        let m = results(ScanOutcome::NoMatches, 0, vec![]);
        let mut r = report_for(&m, &one, &seq, None);
        r.fingerprints = vec![&one, &two, &one];
        let out = render(&r);
        assert!(out.contains("\nECN(W=2000)\nECN(W=4000)\nNetwork"), "{out}");
    }

    #[test]
    fn debug_shows_the_fingerprint_in_every_branch() {
        // The C gates every `write_merged_fpr` on `debugging || verbose > 1`, including
        // the perfect-match branch. Missing that branch made our `-d` output silently
        // differ from nmap's whenever the host was actually identified — which is exactly
        // when the on-wire differential has the most to compare.
        let mut fp = FingerPrint::default();
        let mut t1 = crate::osdb::model::FingerTest::new(crate::osdb::model::TestId::T1);
        t1.set("R", "Y");
        fp.tests.push(t1);
        let seq = SeqReport::default();

        let cases = [
            (
                "perfect match",
                results(ScanOutcome::Success, 1, vec![os_match("Linux", 1.0)]),
                None,
            ),
            (
                "no perfect match",
                results(ScanOutcome::Success, 0, vec![os_match("Linux", 0.9)]),
                Some("Timing level 5 (Insane) used"),
            ),
            (
                "no matches",
                results(ScanOutcome::NoMatches, 0, vec![]),
                Some("Timing level 5 (Insane) used"),
            ),
            (
                "too many",
                results(ScanOutcome::TooManyMatches, 0, vec![]),
                None,
            ),
        ];
        for (name, m, reason) in cases {
            let mut r = report_for(&m, &fp, &seq, reason);
            r.always_show_fingerprint = true;
            assert!(
                render(&r).contains("T1(R=Y)"),
                "{name}: -d must show the fingerprint\n{}",
                render(&r)
            );
            // And without the flag it stays out of the branches that withhold it.
            r.always_show_fingerprint = false;
            if reason.is_some() {
                assert!(
                    !render(&r).contains("T1(R=Y)"),
                    "{name}: leaked an unfit fingerprint"
                );
            }
        }
    }

    #[test]
    fn too_many_matches_suppresses_the_details_line() {
        let m = results(
            ScanOutcome::Success,
            MAX_NAMED_PERFECT_MATCHES + 1,
            (0..9).map(|i| os_match(&format!("os{i}"), 1.0)).collect(),
        );
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());
        let out = render(&report_for(&m, &fp, &seq, None));
        assert!(
            out.contains("Too many fingerprints match this host"),
            "{out}"
        );
        assert!(!out.contains("OS details:"), "{out}");

        // The explicit outcome does the same regardless of count.
        let m = results(ScanOutcome::TooManyMatches, 0, vec![]);
        let out = render(&report_for(&m, &fp, &seq, None));
        assert!(
            out.contains("Too many fingerprints match this host"),
            "{out}"
        );
    }

    /// The "may be unreliable" warning is given only for results 7.94 shows:
    /// not when too many match (`output.cc:1866-1869`). *Measured:* `-sS -O
    /// -Pn -n -p 1-100 127.0.0.1`, no open port, gives 7.94 the "Too many"
    /// line alone.
    #[test]
    fn too_many_matches_gives_no_reliability_warning() {
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());
        let warning = "Warning: OSScan results may be unreliable";
        let one = results(ScanOutcome::Success, 1, vec![os_match("a", 1.0)]);
        let mut r = report_for(&one, &fp, &seq, None);
        r.reliable = false;
        assert!(render(&r).contains(warning));
        for many in [
            results(ScanOutcome::TooManyMatches, 0, vec![]),
            results(
                ScanOutcome::Success,
                MAX_NAMED_PERFECT_MATCHES + 1,
                (0..9).map(|i| os_match(&format!("os{i}"), 1.0)).collect(),
            ),
        ] {
            let mut r = report_for(&many, &fp, &seq, None);
            r.reliable = false;
            let out = render(&r);
            assert!(!out.contains(warning), "{out}");
            assert!(
                out.contains("Too many fingerprints match this host"),
                "{out}"
            );
        }
    }

    /// Under `-d` more than eight perfect matches are named, and warned about
    /// like any shown result (`output.cc:1867-1868`, `:1875-1891`). *Measured*
    /// with a test OS database of nine perfect matches.
    #[test]
    fn debugging_names_more_than_eight_perfect_matches() {
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());
        let nine = results(
            ScanOutcome::Success,
            MAX_NAMED_PERFECT_MATCHES + 1,
            (0..9).map(|i| os_match(&format!("os{i}"), 1.0)).collect(),
        );
        let mut r = report_for(&nine, &fp, &seq, None);
        r.reliable = false;
        r.debugging = true;
        let out = render(&r);
        assert!(
            out.contains("Warning: OSScan results may be unreliable"),
            "{out}"
        );
        assert!(out.contains("OS details: os0, os1,"), "{out}");
        assert!(out.contains(", os8\n"), "{out}");
        assert!(!out.contains("Too many fingerprints"), "{out}");
    }

    #[test]
    fn an_unsubmittable_fingerprint_is_never_printed_for_submission() {
        // A submittable no-match prints the fingerprint and asks for it.
        let m = results(ScanOutcome::NoMatches, 0, vec![]);
        let mut fp = FingerPrint::default();
        fp.tests.push(crate::osdb::model::FingerTest::new(
            crate::osdb::model::TestId::T1,
        ));
        let seq = SeqReport::default();
        let out = render(&report_for(&m, &fp, &seq, None));
        assert!(out.contains("No OS matches for host (If you know"), "{out}");
        assert!(
            out.contains("T1("),
            "the fingerprint itself must be printed: {out}"
        );

        // An unsubmittable one says why and prints nothing to submit — pasting a
        // fingerprint taken under bad conditions would poison the shared database.
        let out = render(&report_for(
            &m,
            &fp,
            &seq,
            Some("Timing level 5 (Insane) used"),
        ));
        assert!(out.contains("not ideal because: Timing level 5"), "{out}");
        assert!(out.contains("No OS matches for host\n"), "{out}");
        assert!(
            !out.contains("T1("),
            "must not offer an unfit fingerprint: {out}"
        );
        assert!(!out.contains("nmap.org/submit"), "{out}");
    }

    #[test]
    fn guesses_appear_only_when_asked_for_or_when_submission_is_refused() {
        let m = results(
            ScanOutcome::Success,
            0,
            vec![os_match("Linux 4.x", 0.91), os_match("Linux 5.x", 0.88)],
        );
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());

        // Neither flag: no guess line, and the fingerprint is offered for submission.
        let out = render(&report_for(&m, &fp, &seq, None));
        assert!(!out.contains("Aggressive OS guesses"), "{out}");
        assert!(
            out.contains("No exact OS matches for host (If you know"),
            "{out}"
        );

        // --osscan-guess turns them on.
        let mut r = report_for(&m, &fp, &seq, None);
        r.osscan_guess = true;
        let out = render(&r);
        assert!(
            out.contains("Aggressive OS guesses: Linux 4.x (91%), Linux 5.x (88%)"),
            "{out}"
        );

        // So does an unsubmittable fingerprint: a guess beats a request we cannot honour.
        let out = render(&report_for(
            &m,
            &fp,
            &seq,
            Some("Timing level 5 (Insane) used"),
        ));
        assert!(out.contains("Aggressive OS guesses:"), "{out}");
        assert!(out.contains("test conditions non-ideal"), "{out}");
    }

    #[test]
    fn accuracy_percentages_round_down_like_the_c() {
        let m = results(ScanOutcome::Success, 0, vec![os_match("X", 0.9689)]);
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());
        let mut r = report_for(&m, &fp, &seq, None);
        r.osscan_guess = true;
        // The C uses floor(), so 96.89% prints as 96%, never 97%.
        assert!(render(&r).contains("X (96%)"), "{}", render(&r));
    }

    #[test]
    fn one_hop_is_singular() {
        let m = results(ScanOutcome::Success, 1, vec![os_match("X", 1.0)]);
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());
        let mut r = report_for(&m, &fp, &seq, None);
        r.distance = Distance {
            hops: Some(1),
            method: DistanceMethod::Direct,
        };
        assert!(render(&r).contains("Network Distance: 1 hop\n"));
        // Unknown distance prints no line at all.
        r.distance = Distance {
            hops: None,
            method: DistanceMethod::None,
        };
        assert!(!render(&r).contains("Network Distance"));
    }

    #[test]
    fn unreliable_scans_are_flagged() {
        let m = results(ScanOutcome::Success, 1, vec![os_match("X", 1.0)]);
        let (fp, seq) = (FingerPrint::default(), SeqReport::default());
        let mut r = report_for(&m, &fp, &seq, None);
        r.reliable = false;
        assert!(render(&r).contains("results may be unreliable"));
        r.reliable = true;
        assert!(!render(&r).contains("results may be unreliable"));
    }

    #[test]
    fn sequence_lines_need_enough_samples_and_verbosity() {
        let m = results(ScanOutcome::Success, 1, vec![os_match("X", 1.0)]);
        let fp = FingerPrint::default();
        let seq = SeqReport {
            // Four SEQ probes answered: enough for the TCP line (> 3) and the IP-ID
            // line (> 2). The C gates on this count, not on the vector lengths.
            responses: 4,
            seqs: vec![1, 2, 3, 4],
            ipids: vec![1, 2, 3, 4],
            timestamps: vec![9, 8, 7, 6],
            index: 7,
            ipid_class: IpidSequence::Incr,
            ts_class: TsSequence::Hz100,
        };
        let mut r = report_for(&m, &fp, &seq, None);
        // Quiet by default.
        assert!(!render(&r).contains("TCP Sequence Prediction"));
        r.verbose = true;
        let out = render(&r);
        assert!(
            out.contains("TCP Sequence Prediction: Difficulty=7 (Medium)"),
            "{out}"
        );
        assert!(
            out.contains("IP ID Sequence Generation: Incremental"),
            "{out}"
        );

        // Too few samples: the C requires > 3 sequence and > 2 IP-ID samples.
        let thin = SeqReport {
            seqs: vec![1, 2, 3],
            ipids: vec![1, 2],
            ..Default::default()
        };
        let mut r = report_for(&m, &fp, &thin, None);
        r.verbose = true;
        let out = render(&r);
        assert!(!out.contains("TCP Sequence Prediction"), "{out}");
        assert!(!out.contains("IP ID Sequence Generation"), "{out}");
    }
    // Ground truth from `date -u -d @<epoch> '+%a %b %e %H:%M:%S %Y'`.
    #[test]
    fn boot_time_matches_ctime_layout() {
        let cases = [
            (0i64, "Thu Jan  1 00:00:00 1970 UTC"),
            (1_000_000_000, "Sun Sep  9 01:46:40 2001 UTC"),
            (1_756_573_200, "Sat Aug 30 17:00:00 2025 UTC"),
            // A leap day, which the March-based civil calendar has to get right.
            (951_782_400, "Tue Feb 29 00:00:00 2000 UTC"),
            (32_503_679_999, "Tue Dec 31 23:59:59 2999 UTC"),
        ];
        for (epoch, want) in cases {
            assert_eq!(
                format_boot_time(epoch).as_deref(),
                Some(want),
                "epoch {epoch}"
            );
        }
    }

    #[test]
    fn boot_time_outside_the_supported_range_is_none() {
        assert_eq!(format_boot_time(-1), None);
        assert_eq!(format_boot_time(32_503_680_001), None);
        assert_eq!(format_boot_time(i64::MIN), None);
        assert_eq!(format_boot_time(i64::MAX), None);
    }

    #[test]
    fn uptime_line_is_verbose_only_and_takes_both_forms() {
        let (m, fp, seq) = (
            MatchResults::default(),
            FingerPrint::default(),
            SeqReport::default(),
        );
        let mut r = report_for(&m, &fp, &seq, None);
        r.uptime = Some(UptimeLine {
            seconds: 86_400.0 * 2.5,
            since: Some("Sat Aug 30 17:00:00 2025 UTC".to_owned()),
        });

        // The C gates the plain-text line on `o.verbose`.
        assert!(!render(&r).contains("Uptime guess"));

        r.verbose = true;
        let out = render(&r);
        assert!(
            out.contains("Uptime guess: 2.500 days (since Sat Aug 30 17:00:00 2025 UTC)"),
            "got: {out}"
        );
        // The C prints uptime before the distance line.
        let (u, d) = (
            out.find("Uptime guess").unwrap(),
            out.find("Network Distance").unwrap(),
        );
        assert!(u < d, "uptime must precede Network Distance");

        // `n_ctime` failing drops the parenthetical, exactly as the C does.
        r.uptime = Some(UptimeLine {
            seconds: 3600.0,
            since: None,
        });
        let out = render(&r);
        assert!(out.contains("Uptime guess: 0.042 days\n"), "got: {out}");
        assert!(!out.contains("(since"));
    }
}

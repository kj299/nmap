//! Output rendering — normal, grepable (`-oG`), and XML (`-oX`) — the Rust
//! analog of `output.cc` / `xml.cc`. Pure functions over [`ScanResults`]: no I/O
//! and no clock reads (time strings are injected by the caller, so rendering is
//! deterministic and unit-testable, and the differential harness can normalize
//! them).
//!
//! Milestone 1 covers the connect-scan surface: the per-host port table, the
//! "Not shown" summary of ignored states, and the corresponding grepable/XML
//! shapes. Latency, OS, traceroute, and script output arrive in later
//! milestones.

use std::fmt::Write as _;

use crate::argtext;
use crate::model::{Host, PortState, Protocol, Reason, ScanResults};
use crate::nse::results::{self, ScriptOutput};
use crate::osprobe::seq::TsSequence;
use crate::ports::ServiceTable;

/// Per-run metadata the renderers need. Times are pre-formatted strings so the
/// core stays clock-free; the CLI injects real values, tests inject fixed ones.
#[derive(Clone, Copy, Debug)]
pub struct ScanMeta<'a> {
    /// Scanner name, e.g. `"nmap-rs"`.
    pub scanner: &'a str,
    /// Scanner version, e.g. `"0.1.0"`.
    pub version: &'a str,
    /// The full command line, as [`join_quoted`] gives it, for the XML `args` attribute
    /// and the opening comments.
    pub args: &'a [u8],
    /// Human-readable start time for the banner (normalized in diffs).
    pub started: &'a str,
    /// Elapsed wall-clock seconds for the footer (normalized in diffs).
    pub elapsed_secs: f64,
    /// Whether `-sV` was requested — adds the VERSION column / `<service>` version
    /// attributes to the output, matching nmap.
    pub service_version: bool,
    /// `--open`: force every non-open state into the summary, and drop hosts
    /// with no open ports entirely.
    pub open_only: bool,
    /// `--reason`: add the REASON column and the host-liveness reason.
    pub reason: bool,
    /// `-v` / `-d` levels. They are here because nmap's decision about which
    /// ports to *list* rather than summarize scales with them
    /// (`portlist.cc:811`), so the renderer cannot make that call without them.
    pub verbose: u8,
    pub debugging: u8,
    /// `-Pn`: no ping was asked for. C's closing "Host seems down" note is about a
    /// ping that did not answer, so it is not printed then (`output.cc:2501`).
    pub assume_up: bool,
}

/// Assemble the human-readable VERSION column for a port from its `-sV` fields,
/// in nmap's order: `product version (extrainfo)`, with `ostype`/`devicetype`
/// appended when present. Empty string if nothing was determined.
fn version_display(svc: &crate::model::ServiceInfo) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(p) = &svc.product {
        parts.push(p.clone());
    }
    if let Some(v) = &svc.version {
        parts.push(v.clone());
    }
    let mut s = parts.join(" ");
    if let Some(info) = &svc.extra_info {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("({info})"));
    }
    s
}

/// Is this state summarized ("Not shown" / `<extraports>`) rather than listed?
///
/// A port of C's `PortList::isIgnoredState` (`portlist.cc:785`). **This used to
/// be `matches!(state, Open | OpenFiltered)`** — i.e. this port always behaved
/// as though `--open` had been given, summarizing every closed port however few
/// there were. C lists them until a state exceeds a threshold:
///
/// ```console
/// $ nmap    -sT -Pn -n -p 18080,18081,18443,19999 127.0.0.1
/// 18080/tcp open   unknown
/// 18081/tcp closed unknown          <- listed
/// 18443/tcp open   unknown
/// 19999/tcp closed dnp-sec          <- listed
///
/// $ nmap-rs (before M7.10)
/// Not shown: 2 closed tcp ports (conn-refused)     <- summarized
/// 18080/tcp open  unknown
/// 18443/tcp open  unknown
/// ```
///
/// The differential harness could not see it: `project.py` compares open ports
/// and closed/filtered *counts*, and both spellings carry the same counts. It
/// took implementing the flag that is *supposed* to cause this behaviour to
/// notice that the behaviour was already unconditional.
///
/// The threshold is 25, scaled by verbosity and debugging exactly as C scales
/// it; verified against the reference at 25 (listed) and 26 (summarized).
fn is_ignored_state(host: &Host, state: PortState, meta: &ScanMeta) -> bool {
    // `-d3` and above: nothing is ignored.
    if meta.debugging > 2 {
        return false;
    }
    // Open can never be ignored — which is what makes `--open` mean "only
    // open", rather than "nothing at all".
    if matches!(state, PortState::Open | PortState::Unknown) {
        return false;
    }
    if state == PortState::OpenFiltered && (meta.verbose > 2 || meta.debugging > 2) {
        return false;
    }
    let count = host.ports.iter().filter(|p| p.state == state).count();
    // `--open`: everything that is not at least possibly open is summarized,
    // however few there are.
    if meta.open_only
        && !matches!(state, PortState::OpenFiltered | PortState::Unfiltered)
        && count > 0
    {
        return true;
    }
    let mut max_per_state: usize = 25;
    if meta.verbose > 0 || meta.debugging > 0 {
        let scale = usize::from(meta.verbose)
            .saturating_add(1)
            .saturating_add(20usize.saturating_mul(usize::from(meta.debugging)));
        max_per_state = max_per_state.saturating_mul(scale);
    }
    count > max_per_state
}

/// The ports listed individually for a host, in the order they were discovered.
///
/// Each state is judged once: the judgement counts the host's ports, so
/// judging it again for every port took time growing with their square
/// (`scan-thousands-of-ports-slow`).
fn shown_ports<'a>(host: &'a Host, meta: &ScanMeta) -> Vec<&'a crate::model::Port> {
    let mut judged: Vec<(PortState, bool)> = Vec::new();
    host.ports
        .iter()
        .filter(|p| {
            let ignored = match judged.iter().find(|(s, _)| *s == p.state) {
                Some(&(_, ignored)) => ignored,
                None => {
                    let ignored = is_ignored_state(host, p.state, meta);
                    judged.push((p.state, ignored));
                    ignored
                }
            };
            !ignored
        })
        .collect()
}

/// `--open` drops a host with no open ports from the report entirely
/// (`nmap.cc:2312`), where "open" is `PortList::hasOpenPorts`'s: `open`,
/// `open|filtered` or `unfiltered` (`portlist.cc:856-860`), so a UDP, flag or
/// ACK scan's host is kept. A dropped host still counts as up in the footer —
/// it was found, it just has nothing the operator asked to see.
fn host_is_reportable(host: &Host, meta: &ScanMeta) -> bool {
    // A host found down is reported only under `-v`, and never under `--open`
    // (`nmap.cc:2152-2153`): 7.94 does not port-scan a down host, so it has no
    // port for `hasOpenPorts` to find, whatever ports the port's scan left on
    // it. Otherwise it shows only in the closing count, and in the note about it.
    if host.state == crate::model::HostState::Down {
        return meta.verbose > 0 && !meta.open_only;
    }
    // A list-scan host is up to 7.94 and reported whatever `--open` says
    // (`nmap.cc:2123-2125`): it has no ports to filter on.
    if host.state == crate::model::HostState::Unknown {
        return true;
    }
    // A timed-out host is reported whatever `--open` says: C tests `--open` only
    // on the hosts that did not time out (`nmap.cc:2296`, `:2312`).
    if timed_out(host) {
        return true;
    }
    !meta.open_only
        || host.ports.iter().any(|p| {
            matches!(
                p.state,
                PortState::Open | PortState::OpenFiltered | PortState::Unfiltered
            )
        })
}

/// Whether `host` is reported as timed out: an up host whose budget ran out
/// (`nmap.cc:2296`). A down or list-scan host is reported as it is.
fn timed_out(host: &Host) -> bool {
    host.timed_out && host.state == crate::model::HostState::Up
}

/// Service name for a port: the port's own info if present, else a lookup in the
/// `nmap-services` table, else the nmap placeholder `"unknown"`.
fn service_name<'a>(
    port: u16,
    proto: Protocol,
    stored: Option<&'a str>,
    services: Option<&'a ServiceTable>,
) -> &'a str {
    stored
        .or_else(|| services.and_then(|t| t.service_name(port, proto)))
        .unwrap_or("unknown")
}

/// What C's `getServiceDeductions` holds as the name (`sd.name`): the port's
/// own, else the table's stored name, which is none for a port `nmap-services`
/// does not list and for the entries it names `unknown`
/// ([`ServiceTable::stored_name`]).
fn deduced_name<'a>(
    port: u16,
    proto: Protocol,
    svc: &'a crate::model::ServiceInfo,
    services: Option<&'a ServiceTable>,
) -> Option<&'a str> {
    svc.name
        .as_deref()
        .or_else(|| services.and_then(|t| t.stored_name(port, proto)))
}

/// Whether XML and grepable output describe the port's service at all: C
/// prints a `<service>` element, and fills the grepable service field, only
/// when `sd.name || sd.service_fp || sd.service_tunnel` (`output.cc:755`,
/// `:783`). A port with no name — one `nmap-services` names `unknown`, or
/// does not list — gets neither, though normal output prints `unknown`.
fn has_service(
    port: u16,
    proto: Protocol,
    svc: &crate::model::ServiceInfo,
    services: Option<&ServiceTable>,
) -> bool {
    deduced_name(port, proto, svc, services).is_some() || svc.fingerprint.is_some()
}

/// The SERVICE column (`Port::getNmapServiceName`, `portlist.cc:137-173`),
/// which under `-sV` marks an *unconfirmed* name with `?`.
///
/// C distinguishes a name that a probe confirmed from one merely looked up in
/// `nmap-services`, and only under `-sV` — because only then was a probe even
/// attempted, so only then does its absence mean anything:
///
/// ```console
/// $ nmap -Pn -n -p 9100 127.0.0.1        # no -sV
/// 9100/tcp open  jetdirect
/// $ nmap -sV -Pn -n -p 9100 127.0.0.1    # -sV, but 9100 is Exclude'd
/// 9100/tcp open  jetdirect?
/// ```
///
/// The `?` is the operator's signal that nothing was verified. Reporting a bare
/// `jetdirect` for a port this scanner deliberately did not probe would claim a
/// confirmation it never made — the same class of overclaim as `-sL` inventing
/// host liveness. C's rule: under `-sV`, an *open* port whose name is not
/// `unknown` and that has no service record or one with confidence 5 or less
/// (a probe that matched nothing leaves the table's name at confidence 3).
fn service_column<'a>(
    port: u16,
    proto: Protocol,
    state: PortState,
    svc: &'a crate::model::ServiceInfo,
    services: Option<&'a ServiceTable>,
    service_version: bool,
) -> String {
    let name = service_name(port, proto, svc.name.as_deref(), services);
    if name != "unknown"
        && service_version
        && state == PortState::Open
        && svc.conf.is_none_or(|c| c <= 5)
    {
        format!("{name}?")
    } else {
        name.to_string()
    }
}

/// Ignored states (state → count), in nmap's display order, for a host: most
/// ports first, a tie to the lower state number (`PortList::nextIgnoredState`,
/// `portlist.cc:747-783`). Every state the ignore rule can summarise is a
/// candidate, `open|filtered` included: a UDP or FIN scan's silent ports.
fn ignored_states(host: &Host, meta: &ScanMeta) -> Vec<(PortState, usize)> {
    // In C's state-number order, so the stable sort below breaks ties as C does.
    const STATES: [PortState; 5] = [
        PortState::Closed,
        PortState::Filtered,
        PortState::Unfiltered,
        PortState::OpenFiltered,
        PortState::ClosedFiltered,
    ];
    let mut out: Vec<(PortState, usize)> = STATES
        .into_iter()
        // Only states the ignore rule actually ignores belong here. Listing a
        // state in "Not shown" while also printing its ports would double-count
        // them, and claiming ports are hidden when they are visible is the kind
        // of small lie an operator reasonably relies on.
        .filter(|&state| is_ignored_state(host, state, meta))
        .map(|state| {
            (
                state,
                host.ports.iter().filter(|p| p.state == state).count(),
            )
        })
        .filter(|&(_, n)| n > 0)
        .collect();
    out.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
    out
}

/// An ignored state's ports by why they are in it: one entry per (reason,
/// protocol), each with its ports in order, as `get_state_reason_summary`
/// builds them (`portreasons.cc:320-382`). Entries are made in port order,
/// TCP before UDP, then sorted most ports first; on a tie the later entry
/// comes first, as `reason_sort`'s merge takes the right-hand one when the
/// counts are equal (`portreasons.cc:295-300`, in `reason_sort`, 267-317).
fn reason_summary(host: &Host, state: PortState) -> Vec<(Reason, Protocol, Vec<u16>)> {
    let mut ports: Vec<&crate::model::Port> =
        host.ports.iter().filter(|p| p.state == state).collect();
    ports.sort_by_key(|p| (p.protocol, p.number));
    let mut entries: Vec<(Reason, Protocol, Vec<u16>)> = Vec::new();
    for p in ports {
        match entries
            .iter_mut()
            .find(|(r, proto, _)| *r == p.reason && *proto == p.protocol)
        {
            Some((_, _, list)) => list.push(p.number),
            None => entries.push((p.reason, p.protocol, vec![p.number])),
        }
    }
    entries.reverse();
    entries.sort_by_key(|(_, _, list)| std::cmp::Reverse(list.len()));
    entries
}

/// Ports as `output_rangelist_given_ports` writes them: runs of consecutive
/// numbers as `a-b`, separated by commas (`output.cc`).
fn port_ranges(ports: &[u16]) -> String {
    fn push(out: &mut String, (first, last): (u16, u16)) {
        if !out.is_empty() {
            out.push(',');
        }
        if first == last {
            let _ = write!(out, "{first}");
        } else {
            let _ = write!(out, "{first}-{last}");
        }
    }
    let mut out = String::new();
    let mut run: Option<(u16, u16)> = None;
    for &p in ports {
        run = match run {
            Some((first, last)) if last.checked_add(1) == Some(p) => Some((first, p)),
            Some(done) => {
                push(&mut out, done);
                Some((p, p))
            }
            None => Some((p, p)),
        };
    }
    if let Some(done) = run {
        push(&mut out, done);
    }
    out
}

/// One script result as normal output prints it: `formatScriptOutput`'s
/// lines, or, for a result with no text, the line nmap's `error()` writes to
/// the normal output in its place (`Bug in ...`, `nse_main.cc:534`).
fn script_normal(s: &ScriptOutput) -> String {
    if s.output.as_deref().unwrap_or(&[]).is_empty() {
        return format!("Bug in {}: no string output.\n", argtext::from_bytes(&s.id));
    }
    match s.normal() {
        Some(lines) => format!("{}\n", argtext::from_bytes(&lines)),
        None => String::new(),
    }
}

/// A pre- or post-scan block (`printscriptresults`).
fn script_block_normal(out: &mut String, title: &str, list: &[ScriptOutput]) {
    if list.is_empty() {
        return;
    }
    let _ = writeln!(out, "{title}");
    for s in list {
        out.push_str(&script_normal(s));
    }
}

/// A list of `<script>` elements inside `tag` (`<prescript>`, `<hostscript>`,
/// `<postscript>`), or nothing for an empty list.
fn script_block_xml(out: &mut String, tag: &str, list: &[ScriptOutput]) {
    if list.is_empty() {
        return;
    }
    let _ = writeln!(out, "<{tag}>");
    for s in list {
        let _ = writeln!(out, "{}", String::from_utf8_lossy(&s.xml()));
    }
    let _ = writeln!(out, "</{tag}>");
}

/// The order 7.94 reports hosts in: those host discovery found down first, as it
/// finds them (`nmap.cc:2151`, before the group is scanned), then the rest, after
/// the scan (`nmap.cc:2292`). With its index, for the host's script results.
///
/// 7.94 does this per host group: each group's down hosts, then its up ones. The
/// `*_group` renderers take one group at a time for that reason.
fn report_order(hosts: &[Host]) -> impl Iterator<Item = (usize, &Host)> {
    let down = |h: &&Host| h.state == crate::model::HostState::Down;
    let first = hosts.iter().enumerate().filter(move |(_, h)| down(h));
    let then = hosts.iter().enumerate().filter(move |(_, h)| !down(h));
    first.chain(then)
}

/// Render the full normal (default, human-readable) report, as `-oN` writes it.
///
/// The terminal gets [`render_normal_stdout`], which can hold one more line.
pub fn render_normal(
    results: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
) -> String {
    render_normal_to(results, meta, services, false)
}

/// The normal report as the terminal gets it: [`render_normal`], plus C's
/// `LOG_STDOUT`-only lines. That is the closing "Host seems down" note, which is
/// in no `-oN` file (`output.cc:2501`) and is not printed when stdout is silenced.
pub fn render_normal_stdout(
    results: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
) -> String {
    render_normal_to(results, meta, services, true)
}

fn render_normal_to(
    results: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
    terminal: bool,
) -> String {
    let mut out = normal_header(meta, &results.scripts.pre);
    out.push_str(&normal_group(results, meta, services));
    out.push_str(&normal_footer(
        &RunTotals::of(results),
        &results.scripts.post,
        meta,
        terminal,
    ));
    out
}

/// What a run's closing lines need from the hosts of every group, counted as
/// each group is written: nmap writes a group's hosts when the group is done
/// and the totals at the end (`nmap.cc:2293-2335`, `printfinaloutput`). It
/// holds counts only, so it does not grow with the run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunTotals {
    /// Every target of the run, reported or not.
    pub hosts: usize,
    /// Those found up, counted before `--open` hides any.
    pub up: usize,
    /// Those found down. With `up`, not always `hosts`: a list scan's are
    /// neither.
    pub down: usize,
}

impl RunTotals {
    /// The totals of one group, or of a run reported as one.
    #[must_use]
    pub fn of(group: &ScanResults) -> Self {
        let mut t = RunTotals::default();
        t.add(group);
        t
    }

    /// Count a group's hosts in.
    pub fn add(&mut self, group: &ScanResults) {
        let count = |state| group.hosts.iter().filter(|h| h.state == state).count();
        self.hosts = self.hosts.saturating_add(group.hosts.len());
        self.up = self.up.saturating_add(count(crate::model::HostState::Up));
        self.down = self
            .down
            .saturating_add(count(crate::model::HostState::Down));
    }
}

/// The normal report's opening: the "Starting" line and the pre-scan scripts'
/// results.
#[must_use]
pub fn normal_header(meta: &ScanMeta, pre: &[ScriptOutput]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Starting {} {} ( https://nmap.org/nmap-rs ) at {}",
        meta.scanner, meta.version, meta.started
    );
    script_block_normal(&mut out, "Pre-scan script results:", pre);
    out
}

/// One host group's hosts in the normal report, down hosts first
/// ([`report_order`]). `group.scripts.hosts` is keyed by index into
/// `group.hosts`; its pre- and post-scan lists are not read.
#[must_use]
pub fn normal_group(
    group: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
) -> String {
    let mut out = String::new();
    // C ends each scanned host's block with a blank line (`nmap.cc:2330`), the last
    // one's too, so one stands before whatever follows: the next host, post-scan
    // results, or "Nmap done". A down host's report line and a list-scan host's get
    // none (`nmap.cc:2127`, `nmap.cc:2155`).
    for (i, host) in report_order(&group.hosts) {
        if !host_is_reportable(host, meta) {
            continue;
        }
        render_host_normal(&mut out, host, group.scripts.hosts.get(&i), services, meta);
        // A timed-out host's block gets no blank line after it (`nmap.cc:2306`:
        // the closing `log_write("\n")` is in the other branch).
        if host.state == crate::model::HostState::Up && !timed_out(host) {
            out.push('\n');
        }
    }
    out
}

/// The normal report's closing: the post-scan scripts' results, the terminal's
/// "Host seems down" note, and "Nmap done".
///
/// The host still counts as up even when `--open` drops it from the report: it
/// WAS found, it just has nothing the operator asked to see. C counts it the same
/// way (`nmap.cc:2312` skips only the printing).
#[must_use]
pub fn normal_footer(
    totals: &RunTotals,
    post: &[ScriptOutput],
    meta: &ScanMeta,
    terminal: bool,
) -> String {
    let mut out = String::new();
    script_block_normal(&mut out, "Post-scan script results:", post);
    let (n, up) = (totals.hosts, totals.up);
    // C's note for a lone host its ping found down (`printfinaloutput`); not after
    // `-Pn`, which asked for no ping, nor after a list scan, which pings nothing.
    if terminal && n == 1 && up == 0 && !meta.assume_up && totals.down == 1 {
        let _ = writeln!(
            out,
            "Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn"
        );
    }
    let _ = writeln!(
        out,
        "Nmap done: {} IP address{} ({} host{} up) scanned in {:.2} seconds",
        n,
        if n == 1 { "" } else { "es" },
        up,
        if up == 1 { "" } else { "s" },
        meta.elapsed_secs
    );
    out
}

/// The most unmatched service fingerprints a host's report holds:
/// `printportoutput` saves one while it holds no more than eight.
pub const MAX_SERVICE_FPS_PER_HOST: usize = 9;

/// Every unmatched-but-submittable service fingerprint in the scan, in host then
/// port order.
#[must_use]
pub fn collect_service_fingerprints(results: &ScanResults) -> Vec<String> {
    let mut out = Vec::new();
    for host in &results.hosts {
        for port in &host.ports {
            if let Some(fp) = port.service.fingerprint.as_ref() {
                out.push(fp.clone());
            }
        }
    }
    out
}

/// The "N services unrecognized despite returning data" block.
///
/// Ports `output.cc:830-843`. Empty when there is nothing to submit, so callers can
/// append it unconditionally.
///
/// The separator between fingerprints appears **only when there is more than one**,
/// which is the C's behaviour and matters: it tells the operator that each block is
/// a separate submission rather than one long record.
#[must_use]
pub fn service_fingerprint_block(fingerprints: &[String]) -> String {
    if fingerprints.is_empty() {
        return String::new();
    }
    let n = fingerprints.len();
    let plural = if n > 1 { "s" } else { "" };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{n} service{plural} unrecognized despite returning data. \
If you know the service/version, please submit the following fingerprint{plural} at \
https://nmap.org/cgi-bin/submit.cgi?new-service :"
    );
    for fp in fingerprints {
        if n > 1 {
            let _ = writeln!(
                out,
                "==============NEXT SERVICE FINGERPRINT (SUBMIT INDIVIDUALLY)=============="
            );
        }
        let _ = writeln!(out, "{fp}");
    }
    out
}

fn render_host_normal(
    out: &mut String,
    host: &Host,
    scripts: Option<&crate::model::HostScripts>,
    services: Option<&ServiceTable>,
    meta: &ScanMeta,
) {
    let name = match &host.hostname {
        Some(h) => format!("{h} ({})", host.address),
        None => host.address.to_string(),
    };
    // The caller writes the blank line that ENDS a scanned host's block; nothing
    // prefixes one. C emits "Nmap scan report" immediately after the Starting
    // banner. A down host's report line and a list-scan host's are not blocks, so
    // get none:
    //
    //     Nmap scan report for 127.0.0.1
    //     Nmap scan report for 127.0.0.2     <- `-sL`, no separators

    // A down host, reported because of `-v`, is the report line alone, with why
    // under `--reason` (`write_host_header`): nothing was scanned on it.
    if host.state == crate::model::HostState::Down {
        match (meta.reason, host.reason) {
            (true, Some(r)) => {
                let _ = writeln!(
                    out,
                    "Nmap scan report for {name} [host down, received {}]",
                    r.as_str()
                );
            }
            _ => {
                let _ = writeln!(out, "Nmap scan report for {name} [host down]");
            }
        }
        return;
    }
    let _ = writeln!(out, "Nmap scan report for {name}");

    // A list scan (`-sL`) sends nothing, so it learns nothing about liveness.
    // C prints the report line alone for those hosts — no "Host is up", no port
    // table — and its grepable output calls the state `Unknown` rather than
    // guessing `Down`. Saying "Host seems down" about a host we never probed
    // would be inventing a result.
    if host.state == crate::model::HostState::Unknown {
        return;
    }
    // `--reason` says what established liveness: "Host is up, received syn-ack".
    // With `-Pn` C reports `user-set` — the operator asserted it, so the honest
    // answer is "because you said so" rather than a probe result.
    //
    // C also prints a latency here ("Host is up (0.000071s latency)"), which
    // this port does not measure; see DIVERGENCES.md.
    match (meta.reason, host.reason) {
        (true, Some(r)) => {
            let _ = writeln!(out, "Host is up, received {}.", r.as_str());
        }
        _ => {
            let _ = writeln!(out, "Host is up.");
        }
    }
    // A timed-out host is its header and this line: none of its results
    // (`nmap.cc:2306`, `NameIP`'s "name (address)" or the address).
    if timed_out(host) {
        let _ = writeln!(out, "Skipping host {name} due to host timeout");
        return;
    }

    // "Not shown" summary of ignored states. The protocol label follows the host's
    // ports (a `-sU` scan reports "udp ports"), defaulting to tcp.
    let ignored = ignored_states(host, meta);
    if !ignored.is_empty() {
        // Every port in an ignored state: C says so before the summary
        // (`output.cc:559-561`), naming the host as `NameIP` does.
        let hidden: usize = ignored.iter().map(|&(_, n)| n).sum();
        if hidden == host.ports.len() {
            let _ = writeln!(
                out,
                "All {hidden} scanned ports on {name} are in ignored states."
            );
        }
        // One part per (reason, protocol) in each ignored state
        // (`output.cc:582-602`). "port" for a state of one port, as C counts
        // the whole state, not the part (`output.cc:576`, `:598`); only
        // `--open` ignores so few.
        let parts: Vec<String> = ignored
            .iter()
            .flat_map(|(st, n)| {
                reason_summary(host, *st)
                    .into_iter()
                    .map(move |(reason, proto, ports)| {
                        format!(
                            "{} {} {} port{} ({})",
                            ports.len(),
                            st.as_str(),
                            proto.as_str(),
                            if *n == 1 { "" } else { "s" },
                            reason.as_str()
                        )
                    })
            })
            .collect();
        let _ = writeln!(out, "Not shown: {}", parts.join(", "));
    }

    let shown = shown_ports(host, meta);
    if !shown.is_empty() {
        render_port_table(out, &shown, scripts, services, meta);
        // The host's unmatched service fingerprints, after its table, at most
        // nine of the ports shown (`printportoutput`, `output.cc:723-724` and
        // `:831-842`).
        let fps: Vec<String> = shown
            .iter()
            .filter_map(|p| p.service.fingerprint.clone())
            .take(MAX_SERVICE_FPS_PER_HOST)
            .collect();
        out.push_str(&service_fingerprint_block(&fps));
    }
    // `printhostscriptresults`, after the port table.
    if let Some(list) = scripts.map(|s| s.host.as_slice()).filter(|l| !l.is_empty()) {
        out.push('\n');
        script_block_normal(out, "Host script results:", list);
    }
}

/// The port table, with each port's script results as full-width rows under
/// it (`printportoutput`). A full row does not widen a column, as in
/// `NmapOutputTable`. nmap writes a result's `Bug in` line while it builds
/// the table, so it comes out before it.
fn render_port_table(
    out: &mut String,
    shown: &[&crate::model::Port],
    scripts: Option<&crate::model::HostScripts>,
    services: Option<&ServiceTable>,
    meta: &ScanMeta,
) {
    let service_version = meta.service_version;
    let port_scripts = |p: &crate::model::Port| -> &[ScriptOutput] {
        scripts.map_or(&[], |s| s.port(p.protocol, p.number))
    };
    for p in shown {
        for s in port_scripts(p) {
            if s.output.as_deref().unwrap_or(&[]).is_empty() {
                out.push_str(&script_normal(s));
            }
        }
    }

    // Column-aligned table (nmap's NmapOutputTable shape). The columns are
    // PORT STATE SERVICE [REASON] [VERSION], in that order — REASON sits
    // *between* SERVICE and VERSION rather than being appended, which is where
    // C puts it:
    //
    //     PORT      STATE  SERVICE REASON       VERSION
    //
    // Built generically rather than as four hand-written branches, because the
    // two optional columns give four combinations and the widths have to be
    // computed over whichever are present.
    let mut headers: Vec<&str> = vec!["PORT", "STATE", "SERVICE"];
    if meta.reason {
        headers.push("REASON");
    }
    if service_version {
        headers.push("VERSION");
    }
    let rows: Vec<Vec<String>> = shown
        .iter()
        .map(|p| {
            let mut row = vec![
                format!("{}/{}", p.number, p.protocol.as_str()),
                p.state.as_str().to_string(),
                service_column(
                    p.number,
                    p.protocol,
                    p.state,
                    &p.service,
                    services,
                    service_version,
                ),
            ];
            if meta.reason {
                row.push(p.reason.as_str().to_string());
            }
            if service_version {
                row.push(version_display(&p.service));
            }
            row
        })
        .collect();

    // Every column is padded to its widest cell except the last, whose padding
    // would only produce trailing whitespace.
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            rows.iter()
                .filter_map(|r| r.get(i).map(String::len))
                .chain([h.len()])
                .max()
                .unwrap_or(h.len())
        })
        .collect();
    let emit = |cells: &[&str]| -> String {
        let last = cells.len().saturating_sub(1);
        let line: String = cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if i == last {
                    (*c).to_string()
                } else {
                    format!("{:w$} ", c, w = widths.get(i).copied().unwrap_or(0))
                }
            })
            .collect();
        line.trim_end().to_string()
    };
    let _ = writeln!(out, "{}", emit(&headers));
    for (row, p) in rows.iter().zip(shown) {
        let cells: Vec<&str> = row.iter().map(String::as_str).collect();
        let _ = writeln!(out, "{}", emit(&cells));
        for s in port_scripts(p) {
            if let Some(lines) = s.normal() {
                let _ = writeln!(out, "{}", argtext::from_bytes(&lines));
            }
        }
    }
}

/// Render grepable (`-oG`) output.
pub fn render_grepable(
    results: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
) -> String {
    let mut out = String::from_utf8_lossy(&grepable_header(meta)).into_owned();
    out.push_str(&grepable_group(results, meta, services));
    out.push_str(&grepable_footer(&RunTotals::of(results), meta));
    out
}

/// The grepable report's opening comment. The command line in it is as it was given, which
/// may not be UTF-8.
#[must_use]
pub fn grepable_header(meta: &ScanMeta) -> Vec<u8> {
    let mut out = format!("# {}", initiated(meta)).into_bytes();
    out.extend_from_slice(meta.args);
    out.push(b'\n');
    out
}

/// What is before the command line in each opening comment.
fn initiated(meta: &ScanMeta) -> String {
    format!(
        "{} {} scan initiated {} as: ",
        meta.scanner, meta.version, meta.started
    )
}

/// The grepable report's closing comment.
#[must_use]
pub fn grepable_footer(totals: &RunTotals, meta: &ScanMeta) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# {} done at {} -- {} IP address scanned",
        meta.scanner, meta.started, totals.hosts
    );
    out
}

/// One host group's hosts in the grepable report, down hosts first.
#[must_use]
pub fn grepable_group(
    results: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
) -> String {
    let mut out = String::new();
    for (_, host) in report_order(&results.hosts) {
        if !host_is_reportable(host, meta) {
            continue;
        }
        // The name in parentheses is C's `HostName()`, the reverse-DNS name
        // (`output.cc:514`, `:1464`; `nmap.cc:2308`), not the name the target
        // was given by, which only the normal and XML reports carry. The port
        // does no reverse lookup (the `-n` carve-out, `options`), so it is
        // empty, as 7.94's is under `-n` (`grepable-name-is-the-reverse-name`).
        let rdns = "";
        let status = match host.state {
            crate::model::HostState::Up => "Up",
            crate::model::HostState::Down => "Down",
            // C emits `Status: Unknown` for a list scan.
            crate::model::HostState::Unknown => "Unknown",
        };
        let _ = writeln!(out, "Host: {} ({})\tStatus: {}", host.address, rdns, status);
        // A down host is its status record alone (`write_host_status`): it was not
        // scanned, so has no `Ports:` record, even if a probe the scan sent before
        // finding it down left a port behind.
        if host.state == crate::model::HostState::Down {
            continue;
        }
        // A timed-out host is a second status record instead of its ports
        // (`nmap.cc:2308`).
        if timed_out(host) {
            let _ = writeln!(out, "Host: {} ({})\tStatus: Timeout", host.address, rdns);
            continue;
        }

        // A scanned host has a `Ports:` record, though every port is in an
        // ignored state and it lists none (`output.cc:514`, `:562`). It ends
        // with the ignored state, when there is just one: grepable has room
        // for no more (`output.cc:563-566`, `:812-817`).
        let shown = shown_ports(host, meta);
        if !host.ports.is_empty() {
            let ignored = match ignored_states(host, meta).as_slice() {
                [(state, n)] => format!("\tIgnored State: {} ({n})", state.as_str()),
                _ => String::new(),
            };
            let entries: Vec<String> = shown
                .iter()
                .map(|p| {
                    // portno/state/proto/owner/service/rpc/version. Without `-sV`
                    // the version field is empty (as nmap does); with `-sV` it
                    // carries the assembled product/version string.
                    let version = if meta.service_version {
                        // Grepable escapes `/` (the field separator) as it would
                        // corrupt the record; nmap uses a comma.
                        version_display(&p.service).replace('/', ",")
                    } else {
                        String::new()
                    };
                    // No name, fingerprint or tunnel: an empty field.
                    let service = if has_service(p.number, p.protocol, &p.service, services) {
                        service_column(
                            p.number,
                            p.protocol,
                            p.state,
                            &p.service,
                            services,
                            meta.service_version,
                        )
                        .replace('/', "|")
                    } else {
                        String::new()
                    };
                    format!(
                        "{}/{}/{}//{}//{}/",
                        p.number,
                        p.state.as_str(),
                        p.protocol.as_str(),
                        service,
                        version,
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "Host: {} ({})\tPorts: {}{}{}",
                host.address,
                rdns,
                entries.join(", "),
                ignored,
                host.os.as_ref().map(os_grepable).unwrap_or_default()
            );
        } else if let Some(os) = &host.os {
            // nmap appends the OS fields to the record it is already building, which is
            // the `Ports:` line. With no ports scanned there is no such line, so the
            // fields get their own record rather than being dropped.
            let _ = writeln!(out, "Host: {} ({}){}", host.address, rdns, os_grepable(os));
        }
    }
    out
}

/// Escape text for inclusion in XML attribute/character data (defends against
/// injection via hostnames / service names — the class `xml.cc` handles).
/// The XML `<os>` block plus the elements the C emits immediately after it —
/// `<uptime>`, `<distance>`, `<tcpsequence>`, `<ipidsequence>`, `<tcptssequence>`.
///
/// Ports the XML half of `printosscanoutput`. Element order, attribute order and the
/// emit conditions are the C's: `<portused>` only for a port actually used,
/// `<osclass>` nested inside its `<osmatch>`, `<cpe>` children only when the class has
/// them, `lastboot` omitted when the boot time could not be formatted, and the
/// sequence elements gated on the response count (`> 3` for TCP, `> 2` for IP ID) —
/// which is why the plain-text lines and these elements can never disagree.
fn os_xml(os: &crate::osscan::HostOsReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<os>");

    for (state, proto, port) in [
        ("open", "tcp", os.open_tcp_port),
        ("closed", "tcp", os.closed_tcp_port),
        ("closed", "udp", os.closed_udp_port),
    ] {
        // The C tests `> 0`, so port 0 is "no port used" rather than a used port zero.
        if let Some(p) = port.filter(|p| *p > 0) {
            let _ = writeln!(
                out,
                "<portused state=\"{state}\" proto=\"{proto}\" portid=\"{p}\"/>"
            );
        }
    }

    for m in &os.matches {
        let (name, acc, line) = (xml_escape(&m.name), m.accuracy_pct, m.line);
        if m.classes.is_empty() {
            let _ = writeln!(
                out,
                "<osmatch name=\"{name}\" accuracy=\"{acc}\" line=\"{line}\"/>"
            );
            continue;
        }
        let _ = writeln!(
            out,
            "<osmatch name=\"{name}\" accuracy=\"{acc}\" line=\"{line}\">"
        );
        for c in &m.classes {
            let mut attrs = format!(
                "type=\"{}\" vendor=\"{}\" osfamily=\"{}\"",
                xml_escape(&c.device_type),
                xml_escape(&c.vendor),
                xml_escape(&c.family),
            );
            // `osgen` is optional in the database and omitted, not blank, when absent.
            if let Some(gen) = &c.generation {
                let _ = write!(attrs, " osgen=\"{}\"", xml_escape(gen));
            }
            let _ = write!(attrs, " accuracy=\"{acc}\"");
            if c.cpe.is_empty() {
                let _ = writeln!(out, "<osclass {attrs}/>");
            } else {
                let _ = writeln!(out, "<osclass {attrs}>");
                for cpe in &c.cpe {
                    let _ = writeln!(out, "<cpe>{}</cpe>", xml_escape(cpe));
                }
                let _ = writeln!(out, "</osclass>");
            }
        }
        let _ = writeln!(out, "</osmatch>");
    }

    if let Some(fp) = &os.fingerprint {
        let _ = writeln!(out, "<osfingerprint fingerprint=\"{}\"/>", xml_escape(fp));
    }
    let _ = writeln!(out, "</os>");

    // The C emits <uptime> whenever a boot time exists — unlike the plain-text line,
    // which it gates on -v.
    if let Some(u) = &os.uptime {
        match &u.lastboot {
            Some(t) => {
                let _ = writeln!(
                    out,
                    "<uptime seconds=\"{}\" lastboot=\"{}\"/>",
                    u.seconds,
                    xml_escape(t)
                );
            }
            None => {
                let _ = writeln!(out, "<uptime seconds=\"{}\"/>", u.seconds);
            }
        }
    }
    if let Some(d) = os.distance {
        let _ = writeln!(out, "<distance value=\"{d}\"/>");
    }

    let (seqs, ipids, timestamps) = crate::osscan::seq_value_lists(&os.seq);
    if os.seq.responses > 3 {
        let _ = writeln!(
            out,
            "<tcpsequence index=\"{}\" difficulty=\"{}\" values=\"{}\"/>",
            os.seq.index,
            xml_escape(crate::osscan::difficulty_str(os.seq.index)),
            xml_escape(&seqs)
        );
    }
    if os.seq.responses > 2 {
        let _ = writeln!(
            out,
            "<ipidsequence class=\"{}\" values=\"{}\"/>",
            xml_escape(crate::osscan::ipid_class_str(os.seq.ipid_class)),
            xml_escape(&ipids)
        );
        // The C emits <tcptssequence> inside the same `responses > 2` block.
        // One that has no timestamps gets no values (`output.cc:2054-2057`).
        let _ = write!(out, "<tcptssequence class=\"{}\"", os.seq.ts_class.as_str());
        if os.seq.ts_class != TsSequence::Unsupported {
            let _ = write!(out, " values=\"{}\"", xml_escape(&timestamps));
        }
        let _ = writeln!(out, "/>");
    }
    out
}

/// The grepable OS fields nmap appends to a host's record: `OS:`, `Seq Index:` and
/// `IP ID Seq:` (the C's `LOG_MACHINE` writes in `printosscanoutput`).
///
/// Each is tab-prefixed because it extends an existing record rather than starting one.
/// `OS:` lists every match the C would print, `|`-separated. The two sequence fields
/// carry the same response-count gates as the plain text and the XML.
fn os_grepable(os: &crate::osscan::HostOsReport) -> String {
    let mut out = String::new();
    if !os.matches.is_empty() {
        let names: Vec<&str> = os.matches.iter().map(|m| m.name.as_str()).collect();
        // The field separator is `\t` and records are one per line, so a name carrying
        // either would corrupt the record; nmap does not escape here, and a database
        // name cannot contain them.
        let _ = write!(out, "\tOS: {}", names.join("|"));
    }
    if os.seq.responses > 3 {
        let _ = write!(out, "\tSeq Index: {}", os.seq.index);
    }
    if os.seq.responses > 2 {
        let _ = write!(
            out,
            "\tIP ID Seq: {}",
            crate::osscan::ipid_class_str(os.seq.ipid_class)
        );
    }
    out
}

/// The C's `escape` ([`results::xml_escape`]), whose result is always ASCII: a line break
/// written as it is would be a space to an XML reader.
fn xml_escape(s: &str) -> String {
    xml_escape_bytes(s.as_bytes())
}

fn xml_escape_bytes(s: &[u8]) -> String {
    results::xml_escape(s).into_iter().map(char::from).collect()
}

/// Render the `<service …/>` element for a port. Without `-sV` (or with no probe
/// result) it is the M1 table guess (`method="table" conf="3"`); with a `-sV`
/// result it carries the probed name plus whatever version fields were determined,
/// and `<cpe>` children.
fn service_xml(table_name: &str, svc: &crate::model::ServiceInfo, service_version: bool) -> String {
    // Prefer the probed name (svc.name) when present; else the table guess.
    let name = svc.name.as_deref().unwrap_or(table_name);
    let mut s = format!("<service name=\"{}\"", xml_escape(name));
    let mut attr = |key: &str, val: &Option<String>| {
        if let Some(v) = val {
            s.push_str(&format!(" {key}=\"{}\"", xml_escape(v)));
        }
    };
    if service_version {
        attr("product", &svc.product);
        attr("version", &svc.version);
        attr("extrainfo", &svc.extra_info);
        attr("ostype", &svc.ostype);
        attr("devicetype", &svc.devicetype);
        attr("hostname", &svc.hostname);
    }
    // Method/confidence are the probed values only under `-sV`; otherwise the
    // service name is just the port-table guess.
    let (method, conf) = if service_version {
        (
            svc.method.as_deref().unwrap_or("table"),
            svc.conf.unwrap_or(3),
        )
    } else {
        ("table", 3)
    };
    s.push_str(&format!(" method=\"{method}\" conf=\"{conf}\""));
    if service_version && !svc.cpe.is_empty() {
        s.push('>');
        for c in &svc.cpe {
            s.push_str(&format!("<cpe>{}</cpe>", xml_escape(c)));
        }
        s.push_str("</service>");
    } else {
        s.push_str("/>");
    }
    s
}

/// Render XML (`-oX`) output following nmap's DTD shape.
pub fn render_xml(
    results: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
) -> String {
    let mut out = xml_header(meta, &results.scripts.pre);
    out.push_str(&xml_group(results, meta, services));
    out.push_str(&xml_footer(
        &RunTotals::of(results),
        &results.scripts.post,
        meta,
    ));
    out
}

/// A command line as one string, the C's `join_quoted` (`output.cc:1191`): a backslash
/// before each quote and backslash, and quotes round an argument with white space. An
/// empty argument is nothing between two spaces, as in the C.
#[must_use]
pub fn join_quoted<S: AsRef<[u8]>>(args: &[S]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, arg) in args.iter().enumerate() {
        let arg = arg.as_ref();
        if i > 0 {
            out.push(b' ');
        }
        // `isspace`: a vertical tab too, which `is_ascii_whitespace` leaves out.
        let space = arg.iter().any(|b| matches!(b, b' ' | b'\t'..=b'\r'));
        if space {
            out.push(b'"');
        }
        for &b in arg {
            if matches!(b, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(b);
        }
        if space {
            out.push(b'"');
        }
    }
    out
}

/// The XML report's opening: the prolog, the comment with the command line, `<nmaprun>`
/// and `<prescript>`.
#[must_use]
pub fn xml_header(meta: &ScanMeta, pre: &[ScriptOutput]) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    // Escaped, it has no "--", which would end the comment.
    let mut comment = format!(" {}", initiated(meta)).into_bytes();
    comment.extend_from_slice(meta.args);
    comment.push(b' ');
    let _ = writeln!(out, "<!--{}-->", xml_escape_bytes(&comment));
    let _ = writeln!(
        out,
        "<nmaprun scanner=\"{}\" args=\"{}\" start=\"{}\" version=\"{}\">",
        xml_escape(meta.scanner),
        xml_escape_bytes(meta.args),
        xml_escape(meta.started),
        xml_escape(meta.version)
    );
    script_block_xml(&mut out, "prescript", pre);
    out
}

/// The XML report's closing: `<postscript>`, `<runstats>` and `</nmaprun>`.
/// Hosts are counted before any is skipped: `--open` hides a host, it does not
/// un-find it.
#[must_use]
pub fn xml_footer(totals: &RunTotals, post: &[ScriptOutput], meta: &ScanMeta) -> String {
    let mut out = String::new();
    script_block_xml(&mut out, "postscript", post);
    let _ = writeln!(
        out,
        "<runstats><finished time=\"{}\" elapsed=\"{:.2}\"/><hosts up=\"{}\" down=\"{}\" total=\"{}\"/></runstats>",
        xml_escape(meta.started),
        meta.elapsed_secs,
        totals.up,
        totals.hosts.saturating_sub(totals.up),
        totals.hosts
    );
    out.push_str("</nmaprun>\n");
    out
}

/// One host group's `<host>` elements, down hosts first.
#[must_use]
pub fn xml_group(
    results: &ScanResults,
    meta: &ScanMeta,
    services: Option<&ServiceTable>,
) -> String {
    let mut out = String::new();
    for (i, host) in report_order(&results.hosts) {
        let scripts = results.scripts.hosts.get(&i);
        if !host_is_reportable(host, meta) {
            continue;
        }
        // A timed-out host says so on its element (`nmap.cc:2300`).
        if timed_out(host) {
            let _ = writeln!(out, "<host timedout=\"true\">");
        } else {
            let _ = writeln!(out, "<host>");
        }
        let addrtype = if host.address.is_ipv6() {
            "ipv6"
        } else {
            "ipv4"
        };
        let _ = writeln!(
            out,
            "<status state=\"{}\"/>",
            match host.state {
                crate::model::HostState::Up => "up",
                crate::model::HostState::Down => "down",
                crate::model::HostState::Unknown => "unknown",
            }
        );
        let _ = writeln!(
            out,
            "<address addr=\"{}\" addrtype=\"{}\"/>",
            xml_escape(&host.address.to_string()),
            addrtype
        );
        if let Some(h) = &host.hostname {
            let _ = writeln!(
                out,
                "<hostnames><hostname name=\"{}\" type=\"user\"/></hostnames>",
                xml_escape(h)
            );
        }
        // A down host is its status, address and names alone (`nmap.cc:2155`): no
        // `<ports>`, OS or script elements. So is a timed-out one (`nmap.cc:2297-
        // 2305`: the header and `<times>`, which the port does not write), and a
        // list-scan host (`nmap.cc:2123-2134`: the header, MAC and times).
        if matches!(
            host.state,
            crate::model::HostState::Down | crate::model::HostState::Unknown
        ) || timed_out(host)
        {
            let _ = writeln!(out, "</host>");
            continue;
        }

        // No `<ports>` for a host with no ports scanned: `printportoutput`
        // returns before writing it (`output.cc:510`).
        if !host.ports.is_empty() {
            let _ = writeln!(out, "<ports>");
            // <extraports> for each ignored state, an <extrareasons> in it
            // for each (reason, protocol) (`output.cc:546-608`).
            for (st, count) in ignored_states(host, meta) {
                let _ = writeln!(
                    out,
                    "<extraports state=\"{}\" count=\"{}\">",
                    st.as_str(),
                    count
                );
                for (reason, proto, ports) in reason_summary(host, st) {
                    let _ = writeln!(
                        out,
                        "<extrareasons reason=\"{}\" count=\"{}\" proto=\"{}\" ports=\"{}\"/>",
                        reason.as_str(),
                        ports.len(),
                        proto.as_str(),
                        port_ranges(&ports)
                    );
                }
                let _ = writeln!(out, "</extraports>");
            }
            for p in shown_ports(host, meta) {
                let svc = service_name(p.number, p.protocol, p.service.name.as_deref(), services);
                let script_xml: String = scripts
                    .map_or(&[][..], |s| s.port(p.protocol, p.number))
                    .iter()
                    .map(|s| String::from_utf8_lossy(&s.xml()).into_owned())
                    .collect();
                // No `<service>` for a port with no name, fingerprint or tunnel.
                let service = if has_service(p.number, p.protocol, &p.service, services) {
                    service_xml(svc, &p.service, meta.service_version)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "<port protocol=\"{}\" portid=\"{}\"><state state=\"{}\" reason=\"{}\"/>{}{}</port>",
                    p.protocol.as_str(),
                    p.number,
                    p.state.as_str(),
                    p.reason.as_str(),
                    service,
                    script_xml,
                );
            }
            let _ = writeln!(out, "</ports>");
        }
        if let Some(os) = &host.os {
            out.push_str(&os_xml(os));
        }
        if let Some(s) = scripts {
            script_block_xml(&mut out, "hostscript", &s.host);
        }
        let _ = writeln!(out, "</host>");
    }
    out
}

#[cfg(test)]
mod tests {
    /// A list scan's hosts render as the report line ALONE — no "Host is up",
    /// no "Host seems down", no port table, and no blank lines between them.
    ///
    /// Verified against the reference: `nmap -sL -n 127.0.0.1-3` differs from
    /// this port's `-sL` only in the banner and elapsed time.
    #[test]
    fn a_list_scan_host_renders_as_one_line() {
        let mut results = ScanResults {
            hosts: Vec::new(),
            ..Default::default()
        };
        for last in 1u8..=3 {
            results.hosts.push(Host::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)),
                HostState::Unknown,
            ));
        }
        let out = render_normal(&results, &meta(), None);
        for last in 1..=3 {
            assert!(
                out.contains(&format!("Nmap scan report for 127.0.0.{last}")),
                "missing host {last}:\n{out}"
            );
        }
        // Nothing may be claimed about a host we never probed.
        assert!(!out.contains("Host is up"), "claimed liveness:\n{out}");
        assert!(!out.contains("Host seems down"), "guessed down:\n{out}");
        assert!(!out.contains("PORT"), "rendered a port table:\n{out}");
        // Three report lines, back to back, with no blank between them.
        assert!(
            out.contains(
                "Nmap scan report for 127.0.0.1\nNmap scan report for 127.0.0.2\nNmap scan report for 127.0.0.3"
            ),
            "expected no blank lines between list-scan hosts:\n{out}"
        );
        // And 0 hosts up, because nothing was probed.
        assert!(
            out.contains("(0 hosts up)"),
            "a list scan must report 0 up:\n{out}"
        );
    }

    /// The blank line separates host blocks; it does not prefix them. C emits
    /// "Nmap scan report" immediately after the Starting banner.
    #[test]
    fn the_first_host_has_no_blank_line_before_it() {
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        host.ports.push(Port::new(
            80,
            Protocol::Tcp,
            PortState::Closed,
            Reason::ConnRefused,
        ));
        let results = ScanResults {
            hosts: vec![host],
            ..Default::default()
        };
        let out = render_normal(&results, &meta(), None);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with("Starting "), "got: {:?}", lines[0]);
        assert!(
            lines[1].starts_with("Nmap scan report"),
            "expected the report line immediately after the banner, got: {:?}",
            lines[1]
        );
    }

    /// Grepable and XML must say `Unknown`/`unknown`, not collapse to Down.
    /// C's grepable prints `Status: Unknown` for a list scan.
    #[test]
    fn unknown_liveness_is_not_reported_as_down() {
        let results = ScanResults {
            hosts: vec![Host::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                HostState::Unknown,
            )],
            ..Default::default()
        };
        let g = render_grepable(&results, &meta(), None);
        assert!(g.contains("Status: Unknown"), "grepable:\n{g}");
        assert!(!g.contains("Status: Down"), "grepable claimed down:\n{g}");
        let x = render_xml(&results, &meta(), None);
        assert!(x.contains("<status state=\"unknown\"/>"), "xml:\n{x}");
        assert!(!x.contains("state=\"down\""), "xml claimed down:\n{x}");
        // Runstats counts it as DOWN, which looks inconsistent with the
        // per-host `state="unknown"` above — and is exactly what C does:
        //
        //     $ nmap -sL -n -oX - 127.0.0.1-2 | grep hosts
        //     <hosts up="0" down="2" total="2"/>
        //
        // So the inconsistency belongs to the reference, and mirroring it is
        // the correct behaviour. Asserted so nobody "fixes" it into a real
        // divergence later.
        assert!(
            x.contains("<hosts up=\"0\" down=\"1\" total=\"1\"/>"),
            "xml:\n{x}"
        );
    }

    use super::*;
    use crate::model::{Host, HostState, Port, Reason};
    use std::net::{IpAddr, Ipv4Addr};

    fn sample() -> ScanResults {
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), HostState::Up);
        host.ports.push(Port::new(
            22,
            Protocol::Tcp,
            PortState::Open,
            Reason::ConnAccept,
        ));
        host.ports.push(Port::new(
            80,
            Protocol::Tcp,
            PortState::Open,
            Reason::ConnAccept,
        ));
        // 998 "closed" ports collapsed to a couple for the test.
        host.ports.push(Port::new(
            81,
            Protocol::Tcp,
            PortState::Closed,
            Reason::ConnRefused,
        ));
        host.ports.push(Port::new(
            443,
            Protocol::Tcp,
            PortState::Closed,
            Reason::ConnRefused,
        ));
        let mut r = ScanResults::new();
        r.hosts.push(host);
        r
    }

    fn meta() -> ScanMeta<'static> {
        ScanMeta {
            scanner: "nmap-rs",
            version: "0.1.0",
            args: b"nmap-rs -sT 127.0.0.1",
            started: "TIME",
            elapsed_secs: 1.0,
            service_version: false,
            open_only: false,
            reason: false,
            verbose: 0,
            debugging: 0,
            assume_up: false,
        }
    }

    /// A host whose port 22 carries a full `-sV` result (OpenSSH 9.6).
    fn sample_sv() -> ScanResults {
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        let mut p = Port::new(22, Protocol::Tcp, PortState::Open, Reason::ConnAccept);
        p.service = crate::model::ServiceInfo {
            name: Some("ssh".into()),
            product: Some("OpenSSH".into()),
            version: Some("9.6".into()),
            extra_info: Some("protocol 2.0".into()),
            cpe: vec!["cpe:/a:openbsd:openssh:9.6".into()],
            method: Some("probed".into()),
            conf: Some(10),
            ..Default::default()
        };
        host.ports.push(p);
        let mut r = ScanResults::new();
        r.hosts.push(host);
        r
    }

    fn meta_sv() -> ScanMeta<'static> {
        ScanMeta {
            service_version: true,
            ..meta()
        }
    }

    #[test]
    fn normal_version_column_under_sv() {
        let out = render_normal(&sample_sv(), &meta_sv(), None);
        assert!(out.contains("SERVICE"));
        assert!(out.contains("VERSION"));
        // The assembled VERSION string: product version (extrainfo).
        assert!(
            out.contains("OpenSSH 9.6 (protocol 2.0)"),
            "missing version column:\n{out}"
        );
    }

    #[test]
    fn xml_service_carries_version_and_cpe_under_sv() {
        let out = render_xml(&sample_sv(), &meta_sv(), None);
        assert!(out.contains("name=\"ssh\""));
        assert!(out.contains("product=\"OpenSSH\""));
        assert!(out.contains("version=\"9.6\""));
        assert!(out.contains("extrainfo=\"protocol 2.0\""));
        assert!(out.contains("method=\"probed\" conf=\"10\""));
        assert!(out.contains("<cpe>cpe:/a:openbsd:openssh:9.6</cpe>"));
    }

    #[test]
    fn grepable_carries_version_under_sv() {
        let out = render_grepable(&sample_sv(), &meta_sv(), None);
        // portno/state/proto//service//version/
        assert!(
            out.contains("22/open/tcp//ssh//OpenSSH 9.6 (protocol 2.0)/"),
            "grep version field missing:\n{out}"
        );
    }

    #[test]
    fn no_version_column_without_sv() {
        // Same data, but -sV not requested → no VERSION column, table method.
        let out = render_normal(&sample_sv(), &meta(), None);
        assert!(!out.contains("VERSION"));
        let xml = render_xml(&sample_sv(), &meta(), None);
        assert!(xml.contains("method=\"table\""));
        assert!(!xml.contains("product="));
    }

    fn services() -> ServiceTable {
        ServiceTable::parse("ssh 22/tcp 0.18\nhttp 80/tcp 0.48\n")
    }

    /// A port with no service name — one `nmap-services` names `unknown`, or
    /// does not list — as 7.94 prints it (`-p 1,4,46023` over loopback, all
    /// closed): `unknown` in normal output, but no `<service>` element in XML
    /// and an empty grepable service field (`output.cc:755`, `:783`).
    ///
    /// Until the M6.6 review this test pinned `<service name="unknown"
    /// method="table" conf="3"/>` and `4/closed/tcp//unknown///`, which is
    /// what 7.94 does *not* print.
    #[test]
    fn a_port_with_no_service_name_has_no_xml_or_grepable_service() {
        let table = ServiceTable::parse(
            "tcpmux\t1/tcp\t0.001\nunknown\t4/tcp\t0.000477\nssh\t22/tcp\t0.18\n",
        );
        assert_eq!(table.stored_name(4, Protocol::Tcp), None);
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        for n in [1, 4, 46023] {
            host.ports.push(Port::new(
                n,
                Protocol::Tcp,
                PortState::Closed,
                Reason::ConnRefused,
            ));
        }
        let results = ScanResults {
            hosts: vec![host],
            ..Default::default()
        };
        let normal = render_normal(&results, &meta(), Some(&table));
        assert!(normal.contains("1/tcp     closed tcpmux"), "{normal}");
        assert!(normal.contains("4/tcp     closed unknown"), "{normal}");
        assert!(normal.contains("46023/tcp closed unknown"), "{normal}");
        let xml = render_xml(&results, &meta(), Some(&table));
        assert!(
            xml.contains(
                "<port protocol=\"tcp\" portid=\"1\"><state state=\"closed\" \
                 reason=\"conn-refused\"/><service name=\"tcpmux\" method=\"table\" conf=\"3\"/></port>"
            ),
            "{xml}"
        );
        for n in [4, 46023] {
            assert!(
                xml.contains(&format!(
                    "<port protocol=\"tcp\" portid=\"{n}\"><state state=\"closed\" \
                     reason=\"conn-refused\"/></port>"
                )),
                "{xml}"
            );
        }
        assert!(!xml.contains("unknown"), "{xml}");
        let grepable = render_grepable(&results, &meta(), Some(&table));
        assert!(
            grepable.contains(
                "Ports: 1/closed/tcp//tcpmux///, 4/closed/tcp/////, 46023/closed/tcp/////"
            ),
            "{grepable}"
        );
    }

    /// Under `-sV`, a probe that matched nothing leaves the table's name at
    /// confidence 3, as 7.94 does (`8081/tcp open blackice-icecap?`, a junk
    /// listener): the `?` goes on an open port with confidence 5 or less, never
    /// on a closed one or on `unknown`; a fingerprint keeps the `<service>`
    /// element of a port with no name, named `unknown`.
    #[test]
    fn sv_marks_unconfirmed_open_names_as_7_94_does() {
        let table = ServiceTable::parse(
            "unknown\t4/tcp\t0.000477\nblackice-icecap\t8081/tcp\t0.0005\nhttp\t80/tcp\t0.4\n",
        );
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        host.ports.push(Port::new(
            4,
            Protocol::Tcp,
            PortState::Closed,
            Reason::ConnRefused,
        ));
        let mut nomatch = Port::new(8081, Protocol::Tcp, PortState::Open, Reason::ConnAccept);
        nomatch.service.name = Some("blackice-icecap".into());
        nomatch.service.method = Some("table".into());
        nomatch.service.conf = Some(3);
        host.ports.push(nomatch);
        let mut unnamed = Port::new(46025, Protocol::Tcp, PortState::Open, Reason::ConnAccept);
        unnamed.service.method = Some("table".into());
        unnamed.service.conf = Some(3);
        unnamed.service.fingerprint = Some("SF-Port46025-TCP:V=x".into());
        host.ports.push(unnamed);
        let mut hard = Port::new(80, Protocol::Tcp, PortState::Open, Reason::ConnAccept);
        hard.service.name = Some("http".into());
        hard.service.method = Some("probed".into());
        hard.service.conf = Some(10);
        host.ports.push(hard);
        let results = ScanResults {
            hosts: vec![host],
            ..Default::default()
        };
        let mut m = meta();
        m.service_version = true;
        let normal = render_normal(&results, &m, Some(&table));
        for want in [
            "4/tcp ",
            "closed unknown\n",
            "8081/tcp  open   blackice-icecap?\n",
            "46025/tcp open   unknown\n",
        ] {
            assert!(normal.contains(want), "{want:?} in\n{normal}");
        }
        assert!(!normal.contains("unknown?"), "{normal}");
        assert!(!normal.contains("http?"), "{normal}");
        let grepable = render_grepable(&results, &m, Some(&table));
        assert!(
            grepable.contains(
                "4/closed/tcp/////, 8081/open/tcp//blackice-icecap?///, 46025/open/tcp//unknown///"
            ),
            "{grepable}"
        );
        let xml = render_xml(&results, &m, Some(&table));
        assert!(
            xml.contains("<service name=\"blackice-icecap\" method=\"table\" conf=\"3\"/>"),
            "{xml}"
        );
        assert!(
            xml.contains("<service name=\"unknown\" method=\"table\" conf=\"3\"/>"),
            "{xml}"
        );
        assert!(
            xml.contains("portid=\"4\"><state state=\"closed\" reason=\"conn-refused\"/></port>"),
            "{xml}"
        );
    }

    /// **These assertions were inverted until M7.10.** They required the two
    /// closed ports to be summarized, which is what this port did
    /// unconditionally — i.e. it always behaved as though `--open` had been
    /// given. C lists a state's ports until the state exceeds 25 of them, so
    /// with two closed ports it lists them. Verified against the reference.
    ///
    /// The old assertion is kept, inverted, rather than deleted: the previous
    /// behaviour is exactly what must not come back.
    #[test]
    fn normal_lists_a_small_number_of_closed_ports() {
        let out = render_normal(&sample(), &meta(), Some(&services()));
        assert!(out.contains("Nmap scan report for 127.0.0.1"));
        assert!(out.contains("Host is up."));
        assert!(out.contains("PORT    STATE  SERVICE"), "{out}");
        assert!(out.contains("22/tcp  open   ssh"), "{out}");
        assert!(out.contains("80/tcp  open   http"), "{out}");
        // Two closed ports are below the threshold, so they are LISTED …
        assert!(out.contains("443/tcp closed"), "{out}");
        // … and therefore must not also be claimed as hidden.
        assert!(
            !out.contains("Not shown:"),
            "a listed port must not also be summarized:\n{out}"
        );
        assert!(out.contains("Nmap done: 1 IP address (1 host up) scanned"));
    }

    /// The other side of the same threshold: past 25 ports in a state, C
    /// summarizes. Both sides are asserted because a rule with a boundary needs
    /// both of them — testing only one cannot tell a correct threshold from a
    /// missing one.
    #[test]
    fn normal_summarizes_a_large_number_of_closed_ports() {
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        for n in 1..=26u16 {
            host.ports.push(Port::new(
                n,
                Protocol::Tcp,
                PortState::Closed,
                Reason::ConnRefused,
            ));
        }
        let results = ScanResults {
            hosts: vec![host],
            ..Default::default()
        };
        let out = render_normal(&results, &meta(), None);
        assert!(
            out.contains("Not shown: 26 closed tcp ports (conn-refused)"),
            "{out}"
        );
        assert!(
            !out.contains("1/tcp"),
            "summarized ports must not be listed:\n{out}"
        );
    }

    /// `--open` forces the summary however few ports there are — that is the
    /// flag's whole job, and the behaviour this port used to have by default.
    #[test]
    fn open_only_summarizes_even_a_couple_of_closed_ports() {
        let m = ScanMeta {
            open_only: true,
            ..meta()
        };
        let out = render_normal(&sample(), &m, Some(&services()));
        assert!(
            out.contains("Not shown: 2 closed tcp ports (conn-refused)"),
            "{out}"
        );
        assert!(!out.contains("443/tcp"), "{out}");
        assert!(out.contains("22/tcp open  ssh"), "{out}");
    }

    /// `--open` drops a host with no open ports entirely, while still counting
    /// it as up: it was found, it just has nothing the operator asked to see.
    #[test]
    fn open_only_hides_a_host_with_nothing_open() {
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        host.ports.push(Port::new(
            80,
            Protocol::Tcp,
            PortState::Closed,
            Reason::ConnRefused,
        ));
        let results = ScanResults {
            hosts: vec![host],
            ..Default::default()
        };
        let m = ScanMeta {
            open_only: true,
            ..meta()
        };
        let out = render_normal(&results, &m, None);
        assert!(!out.contains("Nmap scan report"), "{out}");
        assert!(
            out.contains("(1 host up)"),
            "the host is hidden, not un-found:\n{out}"
        );
        // The same suppression applies to the machine-readable formats.
        assert!(!render_xml(&results, &m, None).contains("<address addr="));
        assert!(!render_grepable(&results, &m, None).contains("Host: 127.0.0.1"));
    }

    /// `--reason` adds the REASON column *between* SERVICE and VERSION, and
    /// names what established the host's liveness.
    #[test]
    fn reason_adds_a_column_and_a_host_reason() {
        let mut results = sample();
        results.hosts[0].reason = Some(Reason::UserSet);
        let m = ScanMeta {
            reason: true,
            ..meta()
        };
        let out = render_normal(&results, &m, Some(&services()));
        assert!(out.contains("Host is up, received user-set."), "{out}");
        assert!(out.contains("PORT    STATE  SERVICE REASON"), "{out}");
        assert!(out.contains("22/tcp  open   ssh     syn-ack"), "{out}");
        assert!(out.contains("443/tcp closed"), "{out}");
    }

    /// Without `--reason` the column is absent and the host line is bare, even
    /// when the reason data is present — the flag controls the rendering, not
    /// the collection.
    #[test]
    fn without_reason_the_column_is_absent() {
        let mut results = sample();
        results.hosts[0].reason = Some(Reason::UserSet);
        let out = render_normal(&results, &meta(), Some(&services()));
        assert!(!out.contains("REASON"), "{out}");
        assert!(out.contains("Host is up."), "{out}");
    }

    #[test]
    fn grepable_has_status_and_ports_lines() {
        let out = render_grepable(&sample(), &meta(), Some(&services()));
        assert!(out.contains("Host: 127.0.0.1 ()\tStatus: Up"));
        assert!(out.contains("22/open/tcp//ssh///"));
        assert!(out.contains("80/open/tcp//http///"));
    }

    #[test]
    fn xml_is_well_formed_shape_and_escapes() {
        let out = render_xml(&sample(), &meta(), Some(&services()));
        assert!(out.starts_with("<?xml version=\"1.0\""));
        assert!(out.contains("<address addr=\"127.0.0.1\" addrtype=\"ipv4\"/>"));
        // Two closed ports are below nmap's 25-per-state threshold, so the XML
        // lists them individually and emits no <extraports>. This assertion was
        // the other way round until M7.10; see
        // `normal_lists_a_small_number_of_closed_ports`.
        assert!(!out.contains("<extraports"), "{out}");
        assert!(out.contains("portid=\"443\""), "{out}");
        assert!(out.contains(
            "<port protocol=\"tcp\" portid=\"22\"><state state=\"open\" reason=\"syn-ack\"/><service name=\"ssh\""
        ));
        assert!(out.contains("<hosts up=\"1\" down=\"0\" total=\"1\"/>"));
        assert!(out.trim_end().ends_with("</nmaprun>"));
    }

    /// The XML carries NO stylesheet reference, and `options::ALREADY_SATISFIED`
    /// depends on that.
    ///
    /// C nmap emits an `<?xml-stylesheet?>` processing instruction by default and
    /// `--no-stylesheet` suppresses it. This port never emits one, which is why
    /// `--no-stylesheet` is accepted as a no-op (M7.3) — the option asks for what
    /// already happens. That carve-out's rule is that every reason must be a
    /// property of the code checkable today, so this is the check: start emitting
    /// a stylesheet and the carve-out's justification is false, and this test says
    /// so rather than leaving the CLI silently accepting an option it no longer
    /// satisfies.
    #[test]
    fn xml_emits_no_stylesheet_reference() {
        let out = render_xml(&sample(), &meta(), Some(&services()));
        assert!(
            !out.contains("xml-stylesheet"),
            "XML gained a stylesheet PI; options::ALREADY_SATISFIED's --no-stylesheet \
             entry is now false and must be removed:\n{out}"
        );
        // Between the declaration and <nmaprun> is the comment with the command line, and
        // no PI.
        let mut lines = out.lines();
        assert!(lines.next().is_some_and(|l| l.starts_with("<?xml ")));
        let comment = lines.next().unwrap_or_default();
        assert!(
            comment.starts_with("<!-- ") && comment.ends_with(" -->"),
            "expected the comment alone on its line, got: {comment}"
        );
        let root = lines.next().unwrap_or_default();
        assert!(
            root.starts_with("<nmaprun "),
            "expected <nmaprun> straight after the comment, got: {root}"
        );
    }

    #[test]
    fn xml_escaping_defends_against_injection() {
        let mut host = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        host.hostname = Some("evil\"><inject>".to_string());
        host.ports.push(Port::new(
            80,
            Protocol::Tcp,
            PortState::Open,
            Reason::ConnAccept,
        ));
        let mut r = ScanResults::new();
        r.hosts.push(host);
        let out = render_xml(&r, &meta(), None);
        assert!(out.contains("evil&quot;&gt;&lt;inject&gt;"));
        assert!(!out.contains("<inject>"));
    }
    // ---- OS detection: the XML <os> block and the grepable fields ----

    fn os_report() -> crate::osscan::HostOsReport {
        use crate::osdb::model::OsClass;
        crate::osscan::HostOsReport {
            open_tcp_port: Some(22),
            closed_tcp_port: Some(1),
            closed_udp_port: Some(42000),
            matches: vec![crate::osscan::OsMatchReport {
                name: "Linux 5.X".to_owned(),
                accuracy_pct: 100,
                line: 4242,
                classes: vec![OsClass {
                    vendor: "Linux".to_owned(),
                    family: "Linux".to_owned(),
                    generation: Some("5.X".to_owned()),
                    device_type: "general purpose".to_owned(),
                    cpe: vec!["cpe:/o:linux:linux_kernel:5".to_owned()],
                }],
            }],
            fingerprint: None,
            uptime: Some(crate::osscan::UptimeReport {
                seconds: 216_000,
                lastboot: Some("Sat Aug 30 17:00:00 2025 UTC".to_owned()),
            }),
            distance: Some(3),
            seq: crate::osscan::SeqReport {
                responses: 6,
                seqs: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                ipids: vec![1, 2, 3, 4, 5, 6],
                timestamps: vec![10, 20, 30, 40, 50, 60],
                index: 260,
                ipid_class: crate::ipid::IpidSequence::Incr,
                ts_class: TsSequence::Hz100,
            },
        }
    }

    fn host_with_os(os: crate::osscan::HostOsReport) -> ScanResults {
        let mut r = sample();
        r.hosts[0].os = Some(os);
        r
    }

    #[test]
    fn xml_os_block_carries_every_element_the_c_emits() {
        let out = render_xml(&host_with_os(os_report()), &meta(), None);
        for want in [
            "<os>",
            "<portused state=\"open\" proto=\"tcp\" portid=\"22\"/>",
            "<portused state=\"closed\" proto=\"tcp\" portid=\"1\"/>",
            "<portused state=\"closed\" proto=\"udp\" portid=\"42000\"/>",
            "<osmatch name=\"Linux 5.X\" accuracy=\"100\" line=\"4242\">",
            "<osclass type=\"general purpose\" vendor=\"Linux\" osfamily=\"Linux\" osgen=\"5.X\" accuracy=\"100\">",
            "<cpe>cpe:/o:linux:linux_kernel:5</cpe>",
            "</osclass>",
            "</osmatch>",
            "</os>",
            "<uptime seconds=\"216000\" lastboot=\"Sat Aug 30 17:00:00 2025 UTC\"/>",
            "<distance value=\"3\"/>",
            "<tcpsequence index=\"260\"",
            "<ipidsequence class=",
            "<tcptssequence class=\"100HZ\" values=\"A,14,",
        ] {
            assert!(out.contains(want), "missing {want}\n--- got ---\n{out}");
        }
        // The block sits inside <host>, after the ports.
        let (ports, os, host_end) = (
            out.find("</ports>").unwrap(),
            out.find("<os>").unwrap(),
            out.find("</host>").unwrap(),
        );
        assert!(ports < os && os < host_end, "os block is misplaced");
    }

    #[test]
    fn xml_omits_what_the_c_omits() {
        let mut os = os_report();
        // No port used, no <portused>. The C tests `> 0`, so zero means "none".
        os.open_tcp_port = None;
        os.closed_tcp_port = Some(0);
        // A class with no generation and no CPEs collapses to an empty element.
        os.matches[0].classes[0].generation = None;
        os.matches[0].classes[0].cpe.clear();
        // No boot time formatted: the C drops the attribute, not the element.
        os.uptime = Some(crate::osscan::UptimeReport {
            seconds: 60,
            lastboot: None,
        });
        os.distance = None;

        let out = render_xml(&host_with_os(os), &meta(), None);
        // Scoped to <portused>: `state="open"` also appears in the ports table.
        assert!(
            !out.contains("<portused state=\"open\""),
            "no open port was used"
        );
        assert!(!out.contains("portid=\"0\""), "port 0 means none");
        assert!(
            !out.contains("osgen="),
            "absent generation is omitted, not blank"
        );
        assert!(
            out.contains("accuracy=\"100\"/>"),
            "class collapses when it has no cpe"
        );
        assert!(out.contains("<uptime seconds=\"60\"/>"));
        assert!(!out.contains("<distance"));
    }

    // The C gates <tcpsequence> on responses > 3 and <ipidsequence> on responses > 2,
    // using the response count rather than the array lengths.
    #[test]
    fn xml_sequence_elements_follow_the_response_count() {
        for (responses, tcp, ipid) in [(6, true, true), (3, false, true), (2, false, false)] {
            let mut os = os_report();
            os.seq.responses = responses;
            let out = render_xml(&host_with_os(os), &meta(), None);
            assert_eq!(out.contains("<tcpsequence"), tcp, "responses={responses}");
            assert_eq!(out.contains("<ipidsequence"), ipid, "responses={responses}");
        }
    }

    #[test]
    fn a_host_without_timestamps_is_said_to_have_none() {
        let mut os = os_report();
        os.seq.ts_class = TsSequence::Unsupported;
        let out = render_xml(&host_with_os(os), &meta(), None);
        assert!(
            out.contains("<tcptssequence class=\"none returned (unsupported)\"/>\n"),
            "{out}"
        );
    }

    // The value lists are bounded by the response count, not by the vector length —
    // the C reads only the live entries of its fixed-size arrays.
    #[test]
    fn xml_value_lists_are_bounded_by_the_response_count() {
        let mut os = os_report();
        os.seq.responses = 4;
        let out = render_xml(&host_with_os(os), &meta(), None);
        let line = out
            .lines()
            .find(|l| l.starts_with("<tcpsequence"))
            .expect("a tcpsequence element");
        assert!(line.contains("values=\"AA,BB,CC,DD\""), "got: {line}");
        assert!(
            !line.contains("EE"),
            "entries past `responses` must not print"
        );
    }

    #[test]
    fn grepable_appends_the_os_fields_to_the_ports_record() {
        let out = render_grepable(&host_with_os(os_report()), &meta(), None);
        let line = out
            .lines()
            .find(|l| l.contains("Ports:"))
            .expect("a Ports record");
        assert!(line.contains("\tOS: Linux 5.X"), "got: {line}");
        assert!(line.contains("\tSeq Index: 260"), "got: {line}");
        assert!(line.contains("\tIP ID Seq: "), "got: {line}");
    }

    #[test]
    fn grepable_still_reports_os_when_no_ports_are_shown() {
        let mut r = host_with_os(os_report());
        r.hosts[0].ports.clear();
        let out = render_grepable(&r, &meta(), None);
        assert!(
            out.lines().any(|l| l.contains("OS: Linux 5.X")),
            "the OS fields must not vanish with the ports record\n{out}"
        );
    }

    /// As 7.94 writes them (*measured*), the empty argument included.
    #[test]
    fn a_command_line_is_quoted_as_the_c_quotes_it() {
        for (args, want) in [
            (&["nmap", "-sL", "a"][..], "nmap -sL a"),
            (&["my nmap", "a b\"c\\d"], r#""my nmap" "a b\"c\\d""#),
            (&["q\"", "b\\", "it's"], r#"q\" b\\ it's"#),
            (
                &["a\tb", "a\u{b}b", "\u{a0}"],
                "\"a\tb\" \"a\u{b}b\" \u{a0}",
            ),
            (&["a", "", "b", ""], "a  b "),
        ] {
            assert_eq!(String::from_utf8(join_quoted(args)).unwrap(), want);
        }
        assert_eq!(
            join_quoted(&[b"a \xff".as_slice(), b"\xa0"]),
            b"\"a \xff\" \xa0"
        );
        assert!(join_quoted::<&str>(&[]).is_empty());
    }

    /// The command line opens the XML as a comment, which nothing in it can end, and the
    /// grepable report.
    #[test]
    fn the_command_line_opens_the_xml_and_the_grepable_report() {
        let meta = ScanMeta {
            args: b"x --> <b> -",
            ..meta()
        };
        let xml = xml_header(&meta, &[]);
        assert!(
            xml.contains(
                "?>\n<!-- nmap-rs 0.1.0 scan initiated TIME as: x -&#45;&gt; &lt;b&gt; - -->\n<nmaprun "
            ),
            "{xml}"
        );
        assert_eq!(
            grepable_header(&meta),
            b"# nmap-rs 0.1.0 scan initiated TIME as: x --> <b> -\n"
        );
    }

    /// As `escape` (`xml.cc:216`) writes them, everywhere: an XML reader makes a space of a
    /// line break or a tab in an attribute.
    #[test]
    fn control_characters_dashes_and_non_ascii_are_escaped_in_every_attribute() {
        let mut os = os_report();
        os.fingerprint = Some("T1(R=N)\nT2(R=N)\n".to_owned());
        os.matches[0].name = "a\tb".to_owned();
        let meta = ScanMeta {
            args: b"-sL --open caf\xc3\xa9 \xff",
            ..meta()
        };
        let out = render_xml(&host_with_os(os), &meta, None);
        assert!(
            out.contains("<osfingerprint fingerprint=\"T1(R=N)&#xa;T2(R=N)&#xa;\"/>"),
            "{out}"
        );
        assert!(out.contains("<osmatch name=\"a&#x9;b\""), "{out}");
        assert!(
            out.contains("args=\"-sL -&#45;open caf&#xc3;&#xa9; &#xff;\""),
            "{out}"
        );
    }

    #[test]
    fn os_names_and_classes_are_xml_escaped() {
        let mut os = os_report();
        os.matches[0].name = "evil\"><inject>".to_owned();
        os.matches[0].classes[0].cpe = vec!["cpe:/o:<evil>".to_owned()];
        let out = render_xml(&host_with_os(os), &meta(), None);
        assert!(out.contains("evil&quot;&gt;&lt;inject&gt;"));
        assert!(!out.contains("<inject>"));
        assert!(out.contains("<cpe>cpe:/o:&lt;evil&gt;</cpe>"));
    }

    #[test]
    fn no_unmatched_fingerprints_renders_nothing_at_all() {
        // Not a header with an empty list: the block is appended unconditionally by
        // render_normal, so an empty one has to be genuinely empty.
        assert_eq!(service_fingerprint_block(&[]), "");
    }

    #[test]
    fn one_fingerprint_gets_no_separator() {
        // The C emits the separator only when there is more than one, and that is
        // load-bearing: it tells the operator each block is its own submission.
        let out = service_fingerprint_block(&["SF-Port22-TCP:V=7.94...;".to_owned()]);
        assert!(out.starts_with("1 service unrecognized despite returning data."));
        assert!(!out.contains("NEXT SERVICE FINGERPRINT"));
        assert!(out.contains("SF-Port22-TCP:V=7.94...;"));
        assert!(out.contains("submit.cgi?new-service"));
    }

    /// Each host's fingerprints follow its own port table, at most nine, as
    /// `printportoutput` prints them; none reaches the run's closing lines.
    #[test]
    fn fingerprints_follow_their_hosts_table_at_most_nine() {
        let host = |last: u8, fps: u16| {
            let mut h = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), HostState::Up);
            for n in 1..=fps {
                let mut p = Port::new(9000 + n, Protocol::Tcp, PortState::Open, Reason::ConnAccept);
                p.service.fingerprint = Some(format!("FP-{last}-{n};"));
                h.ports.push(p);
            }
            h
        };
        let results = ScanResults {
            hosts: vec![host(1, 1), host(2, 12)],
            ..Default::default()
        };
        let out = render_normal(&results, &meta(), None);
        let second = out
            .find("Nmap scan report for 127.0.0.2")
            .expect("second host");
        let (first, rest) = out.split_at(second);
        assert!(
            first.contains("1 service unrecognized despite returning data.")
                && first.contains("FP-1-1;"),
            "{out}"
        );
        assert!(
            rest.contains("9 services unrecognized despite returning data."),
            "{out}"
        );
        assert!(
            rest.contains("FP-2-9;") && !rest.contains("FP-2-10;"),
            "{out}"
        );
        assert!(!out.contains("2 services unrecognized"), "{out}");
        let tail = &out[out.find("FP-2-9;").unwrap()..];
        assert!(tail.lines().nth(1).is_some_and(str::is_empty), "{out}");
    }

    #[test]
    fn several_fingerprints_are_pluralised_and_separated() {
        let fps = vec!["FP-A;".to_owned(), "FP-B;".to_owned(), "FP-C;".to_owned()];
        let out = service_fingerprint_block(&fps);
        assert!(out.starts_with("3 services unrecognized despite returning data."));
        assert!(out.contains("fingerprints at"), "plural not applied: {out}");
        assert_eq!(out.matches("NEXT SERVICE FINGERPRINT").count(), 3);
        for fp in &fps {
            assert!(out.contains(fp.as_str()));
        }
    }

    #[test]
    fn collection_walks_hosts_and_ports_in_order_and_skips_matched_services() {
        use crate::model::{Host, HostState, Port, PortState, Protocol, Reason, ScanResults};
        let mut host = Host::new("10.0.0.1".parse().expect("addr"), HostState::Up);
        for (n, fp) in [(22u16, Some("FP-22;")), (80, None), (443, Some("FP-443;"))] {
            let mut p = Port::new(n, Protocol::Tcp, PortState::Open, Reason::ConnAccept);
            p.service.fingerprint = fp.map(str::to_owned);
            host.ports.push(p);
        }
        let results = ScanResults {
            hosts: vec![host],
            ..Default::default()
        };
        assert_eq!(
            collect_service_fingerprints(&results),
            vec!["FP-22;".to_owned(), "FP-443;".to_owned()]
        );
    }

    /// A host found down, as an on-link IPv6 neighbor that never answers is: C
    /// reports it only under `-v`, as the report line alone, and notes a lone down
    /// host at the end unless `-Pn` asked for no ping (`nmap.cc:2153`,
    /// `write_host_header`, `printfinaloutput`).
    #[test]
    fn a_down_host_is_reported_only_under_verbose() {
        let mut results = ScanResults::new();
        let mut host = Host::new(IpAddr::V6("fd00:6e7::3".parse().unwrap()), HostState::Down);
        host.reason = Some(Reason::NoResponse);
        results.hosts.push(host);
        let note =
            "Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn";

        let quiet = meta();
        let normal = render_normal_stdout(&results, &quiet, None);
        assert!(!normal.contains("Nmap scan report"), "{normal}");
        assert!(
            normal.contains(&format!("{note}\nNmap done: 1 IP address (0 hosts up)")),
            "{normal}"
        );
        // The note is `LOG_STDOUT`: the terminal's, never an `-oN` file's.
        let file = render_normal(&results, &quiet, None);
        assert!(!file.contains(note), "{file}");
        assert!(file.contains("Nmap done: 1 IP address (0 hosts up)"));
        let xml = render_xml(&results, &quiet, None);
        assert!(!xml.contains("<host>"), "{xml}");
        assert!(
            xml.contains("<hosts up=\"0\" down=\"1\" total=\"1\"/>"),
            "{xml}"
        );
        assert!(!render_grepable(&results, &quiet, None).contains("Host: "));

        let pn = ScanMeta {
            assume_up: true,
            ..meta()
        };
        assert!(
            !render_normal_stdout(&results, &pn, None).contains(note),
            "-Pn pinged nothing"
        );

        let verbose = ScanMeta {
            verbose: 1,
            ..meta()
        };
        let normal = render_normal_stdout(&results, &verbose, None);
        assert!(
            normal.contains("Nmap scan report for fd00:6e7::3 [host down]\n"),
            "{normal}"
        );
        assert!(!normal.contains("\nHost seems down.\n"), "{normal}");
        assert!(normal.contains(note), "the note, under -v too: {normal}");
        assert!(!render_normal(&results, &verbose, None).contains(note));
        assert!(render_xml(&results, &verbose, None).contains("<status state=\"down\"/>"));
        assert!(render_grepable(&results, &verbose, None)
            .contains("Host: fd00:6e7::3 ()\tStatus: Down\n"));
        let why = ScanMeta {
            reason: true,
            ..verbose
        };
        assert!(render_normal(&results, &why, None)
            .contains("Nmap scan report for fd00:6e7::3 [host down, received no-response]\n"));

        // One up host among two: no note, and the down one is still not listed.
        let mut two = results.clone();
        two.hosts
            .push(Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up));
        let normal = render_normal_stdout(&two, &quiet, None);
        assert!(
            !normal.contains(note) && !normal.contains("fd00:6e7::3"),
            "{normal}"
        );
    }

    /// A run written group by group is one report: one header and one footer
    /// in each format, every host once and in order, a host's fingerprint
    /// after its own table and before the next host; and it is the run the
    /// whole-run renderers write, when no group has a down host to move.
    #[test]
    fn a_run_written_by_group_is_the_run_written_whole() {
        let host = |last: u8, state: HostState| {
            let mut h = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), state);
            h.ports.push(Port::new(
                80,
                Protocol::Tcp,
                PortState::Open,
                Reason::ConnAccept,
            ));
            h.ports[0].service.fingerprint =
                (last == 3).then(|| format!("SF-Port80-TCP:V=7.94%I=7%D=1/1%Time=0%P=x%r({last})"));
            h
        };
        let all = ScanResults {
            hosts: (1..=5).map(|i| host(i, HostState::Up)).collect(),
            ..Default::default()
        };
        let groups: Vec<ScanResults> = all
            .hosts
            .chunks(2)
            .map(|c| ScanResults {
                hosts: c.to_vec(),
                ..Default::default()
            })
            .collect();
        let mut totals = RunTotals::default();
        for g in &groups {
            totals.add(g);
        }
        assert_eq!(totals, RunTotals::of(&all));
        let m = ScanMeta {
            verbose: 1,
            ..meta()
        };
        let by = |head: String, body: &dyn Fn(&ScanResults) -> String, foot: String| {
            head + &groups.iter().map(body).collect::<String>() + &foot
        };
        let normal = by(
            normal_header(&m, &[]),
            &|g| normal_group(g, &m, None),
            normal_footer(&totals, &[], &m, true),
        );
        let grepable = by(
            String::from_utf8(grepable_header(&m)).unwrap(),
            &|g| grepable_group(g, &m, None),
            grepable_footer(&totals, &m),
        );
        let xml = by(
            xml_header(&m, &[]),
            &|g| xml_group(g, &m, None),
            xml_footer(&totals, &[], &m),
        );
        // One report, whatever the grouping.
        assert_eq!(normal.matches("Starting ").count(), 1, "{normal}");
        assert_eq!(normal.matches("Nmap done:").count(), 1, "{normal}");
        assert!(
            normal.ends_with("Nmap done: 5 IP addresses (5 hosts up) scanned in 1.00 seconds\n")
        );
        assert_eq!(grepable.matches(" done at ").count(), 1, "{grepable}");
        assert_eq!(xml.matches("<nmaprun ").count(), 1, "{xml}");
        assert_eq!(xml.matches("</nmaprun>").count(), 1, "{xml}");
        assert!(
            xml.contains("<hosts up=\"5\" down=\"0\" total=\"5\"/>"),
            "{xml}"
        );
        // Every host once, in order, in each format.
        let order = |text: &str, before: &str| -> Vec<u8> {
            text.match_indices(before)
                .map(|(i, _)| {
                    let rest = &text[i + before.len()..];
                    let end = rest
                        .find(|c: char| !c.is_ascii_digit())
                        .unwrap_or(rest.len());
                    rest[..end].parse().unwrap()
                })
                .collect()
        };
        assert_eq!(
            order(&normal, "Nmap scan report for 127.0.0."),
            [1, 2, 3, 4, 5]
        );
        // Two lines a host, its status then its ports.
        assert_eq!(
            order(&grepable, "Host: 127.0.0."),
            [1, 1, 2, 2, 3, 3, 4, 4, 5, 5]
        );
        assert_eq!(order(&xml, "<address addr=\"127.0.0."), [1, 2, 3, 4, 5]);
        // Host 3's fingerprint sits between its table and host 4's report.
        let fp = normal.find("SF-Port80-TCP").expect("fingerprint printed");
        assert!(normal.find("Nmap scan report for 127.0.0.3").unwrap() < fp);
        assert!(fp < normal.find("Nmap scan report for 127.0.0.4").unwrap());
        assert_eq!(normal.matches("SF-Port80-TCP").count(), 1);
        // And the whole-run renderers write the same.
        assert_eq!(normal, render_normal_stdout(&all, &m, None));
        assert_eq!(grepable, render_grepable(&all, &m, None));
        assert_eq!(xml, render_xml(&all, &m, None));
    }

    /// Down hosts come first in their own group, as 7.94 reports them, and the
    /// totals still count every group.
    #[test]
    fn down_hosts_come_first_in_each_group() {
        let host = |last: u8, state: HostState| {
            Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), state)
        };
        let groups = [
            ScanResults {
                hosts: vec![host(1, HostState::Up), host(2, HostState::Down)],
                ..Default::default()
            },
            ScanResults {
                hosts: vec![host(3, HostState::Up), host(4, HostState::Down)],
                ..Default::default()
            },
        ];
        let m = ScanMeta {
            verbose: 1,
            ..meta()
        };
        let body: String = groups.iter().map(|g| normal_group(g, &m, None)).collect();
        let reports: Vec<&str> = body
            .lines()
            .filter_map(|l| l.strip_prefix("Nmap scan report for "))
            .collect();
        assert_eq!(
            reports,
            [
                "127.0.0.2 [host down]",
                "127.0.0.1",
                "127.0.0.4 [host down]",
                "127.0.0.3"
            ]
        );
        let mut totals = RunTotals::default();
        groups.iter().for_each(|g| totals.add(g));
        assert_eq!((totals.hosts, totals.up, totals.down), (4, 2, 2));
        assert!(xml_footer(&totals, &[], &m).contains("<hosts up=\"2\" down=\"2\" total=\"4\"/>"));
        assert!(normal_footer(&totals, &[], &m, true)
            .ends_with("Nmap done: 4 IP addresses (2 hosts up) scanned in 1.00 seconds\n"));
    }

    /// Down hosts as 7.94 lists them under `-v`: first, as host discovery found
    /// them (`nmap.cc:2155`), each its report line alone, with no blank line after
    /// it; then the scanned hosts, each block ending in one (`nmap.cc:2330`). And a
    /// down host is its status alone in every format, even with a port left on it.
    #[test]
    fn down_hosts_come_first_and_alone() {
        let up = |last: u8| {
            let mut h = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), HostState::Up);
            h.ports.push(Port::new(
                80,
                Protocol::Tcp,
                PortState::Closed,
                Reason::Reset,
            ));
            h
        };
        let mut down = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), HostState::Down);
        down.reason = Some(Reason::NoResponse);
        down.ports.push(Port::new(
            443,
            Protocol::Tcp,
            PortState::Filtered,
            Reason::NoResponse,
        ));
        let results = ScanResults {
            hosts: vec![up(1), down, up(3)],
            ..Default::default()
        };
        let verbose = ScanMeta {
            verbose: 1,
            ..meta()
        };

        let normal = render_normal(&results, &verbose, None);
        let body = normal.split_once('\n').unwrap().1;
        assert!(
            body.starts_with(
                "Nmap scan report for 127.0.0.2 [host down]\nNmap scan report for 127.0.0.1\nHost is up.\n"
            ),
            "{normal}"
        );
        assert!(
            normal.contains("80/tcp closed unknown\n\nNmap scan report for 127.0.0.3\n"),
            "{normal}"
        );
        assert!(
            !normal.contains("443"),
            "a down host's port shown: {normal}"
        );
        // The last block ends with its blank line too, before "Nmap done".
        assert!(
            normal.contains("80/tcp closed unknown\n\nNmap done: 3 IP addresses"),
            "{normal}"
        );

        let grep = render_grepable(&results, &verbose, None);
        let hosts: Vec<&str> = grep.lines().filter(|l| l.starts_with("Host: ")).collect();
        assert_eq!(
            hosts,
            [
                "Host: 127.0.0.2 ()\tStatus: Down",
                "Host: 127.0.0.1 ()\tStatus: Up",
                "Host: 127.0.0.1 ()\tPorts: 80/closed/tcp/////",
                "Host: 127.0.0.3 ()\tStatus: Up",
                "Host: 127.0.0.3 ()\tPorts: 80/closed/tcp/////",
            ],
            "{grep}"
        );

        let xml = render_xml(&results, &verbose, None);
        assert!(
            xml.contains(
                "<host>\n<status state=\"down\"/>\n<address addr=\"127.0.0.2\" addrtype=\"ipv4\"/>\n</host>\n<host>\n<status state=\"up\"/>\n<address addr=\"127.0.0.1\""
            ),
            "{xml}"
        );
        assert!(!xml.contains("portid=\"443\""), "{xml}");
        assert_eq!(xml.matches("<ports>").count(), 2, "{xml}");
        assert!(xml.contains("<hosts up=\"2\" down=\"1\" total=\"3\"/>"));
    }

    /// A host with `n` ports in each `(state, reason, n)`, from port 1 up.
    fn with_ports(last: u8, proto: Protocol, spec: &[(PortState, Reason, u16)]) -> Host {
        let mut h = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), HostState::Up);
        let mut number = 1u16;
        for &(state, reason, n) in spec {
            for _ in 0..n {
                h.ports.push(Port::new(number, proto, state, reason));
                number = number.saturating_add(1);
            }
        }
        h
    }

    /// Picking the ports to list judges each state once, not once a port:
    /// 60000 closed ports and an open one take moments, where judging every
    /// port's state again, counting all the ports each time, took seconds
    /// (`scan-thousands-of-ports-slow`). Only the open port is listed.
    #[cfg_attr(miri, ignore = "times a 60000-port host; too slow under miri")]
    #[test]
    fn listing_many_ports_takes_time_linear_in_them() {
        let h = with_ports(
            2,
            Protocol::Tcp,
            &[
                (PortState::Closed, Reason::ConnRefused, 60000),
                (PortState::Open, Reason::ConnAccept, 1),
            ],
        );
        let began = std::time::Instant::now();
        let shown = shown_ports(&h, &meta());
        let took = began.elapsed();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].state, PortState::Open);
        assert!(took < std::time::Duration::from_secs(2), "took {took:?}");
    }

    /// Every port in an ignored state, as 7.94 writes it (*measured*,
    /// `-sT -Pn -n -p 1-100 127.0.0.2`): "All N scanned ports on X are in
    /// ignored states." before the summary, naming the host as `NameIP` does
    /// (`output.cc:559-561`), and a grepable `Ports:` record that lists no port
    /// and ends with the ignored state (`output.cc:562-566`).
    #[test]
    fn all_ports_ignored_is_said_and_recorded() {
        let mut h = with_ports(
            2,
            Protocol::Tcp,
            &[(PortState::Closed, Reason::ConnRefused, 100)],
        );
        let results = ScanResults {
            hosts: vec![h.clone()],
            ..Default::default()
        };
        assert_eq!(
            normal_group(&results, &meta(), None),
            "Nmap scan report for 127.0.0.2\nHost is up.\n\
             All 100 scanned ports on 127.0.0.2 are in ignored states.\n\
             Not shown: 100 closed tcp ports (conn-refused)\n\n"
        );
        assert_eq!(
            grepable_group(&results, &meta(), None),
            "Host: 127.0.0.2 ()\tStatus: Up\nHost: 127.0.0.2 ()\tPorts: \tIgnored State: closed (100)\n"
        );
        h.hostname = Some("localhost".to_string());
        let named = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        assert!(normal_group(&named, &meta(), None)
            .contains("All 100 scanned ports on localhost (127.0.0.2) are in ignored states.\n"));
    }

    /// The grepable `Ports:` record ends with the ignored state when there is
    /// exactly one (`output.cc:812-817`), and with none when there are more;
    /// "Not shown" lists the ignored states most ports first, a tie to the
    /// lower state number (`nextIgnoredState`, `portlist.cc:747-783`), as does
    /// XML's `<extraports>`. None of these hosts has every port ignored.
    #[test]
    fn ignored_states_in_grepable_and_in_count_order() {
        let one = with_ports(
            1,
            Protocol::Tcp,
            &[
                (PortState::Open, Reason::ConnAccept, 1),
                (PortState::Closed, Reason::ConnRefused, 99),
            ],
        );
        let two = with_ports(
            2,
            Protocol::Tcp,
            &[
                (PortState::Open, Reason::ConnAccept, 1),
                (PortState::Closed, Reason::ConnRefused, 30),
                (PortState::Filtered, Reason::NoResponse, 40),
            ],
        );
        let tied = with_ports(
            3,
            Protocol::Tcp,
            &[
                (PortState::Open, Reason::ConnAccept, 1),
                (PortState::Filtered, Reason::NoResponse, 30),
                (PortState::Closed, Reason::ConnRefused, 30),
            ],
        );
        let results = ScanResults {
            hosts: vec![one, two, tied],
            ..Default::default()
        };
        let grepable = grepable_group(&results, &meta(), None);
        let ports: Vec<&str> = grepable
            .lines()
            .filter(|l| l.contains("\tPorts: "))
            .collect();
        assert_eq!(ports.len(), 3, "{grepable}");
        assert!(
            ports[0].ends_with("///\tIgnored State: closed (99)"),
            "{grepable}"
        );
        assert!(!ports[1].contains("Ignored State"), "{grepable}");
        assert!(!ports[2].contains("Ignored State"), "{grepable}");
        let normal = normal_group(&results, &meta(), None);
        assert!(!normal.contains("in ignored states"), "{normal}");
        assert!(normal.contains(
            "Not shown: 40 filtered tcp ports (no-response), 30 closed tcp ports (conn-refused)\n"
        ));
        assert!(normal.contains(
            "Not shown: 30 closed tcp ports (conn-refused), 30 filtered tcp ports (no-response)\n"
        ));
        let xml = xml_group(&results, &meta(), None);
        let filtered = xml
            .find("<extraports state=\"filtered\" count=\"40\"")
            .expect("filtered");
        let closed = xml
            .find("<extraports state=\"closed\" count=\"30\"")
            .expect("closed");
        assert!(filtered < closed, "{xml}");
    }

    /// Every port ignored across two states, a flag scan's usual result
    /// (*measured*, `-sX` over 50 silent and 60 closed ports): 7.94 still says
    /// "All N scanned ports", counting both, and its grepable `Ports:` record
    /// has no `Ignored State`, which holds only one.
    #[test]
    fn all_ports_ignored_across_two_states() {
        let h = with_ports(
            1,
            Protocol::Tcp,
            &[
                (PortState::OpenFiltered, Reason::NoResponse, 50),
                (PortState::Closed, Reason::Reset, 60),
            ],
        );
        let results = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        let normal = normal_group(&results, &meta(), None);
        assert!(
            normal.contains(
                "All 110 scanned ports on 127.0.0.1 are in ignored states.\n\
             Not shown: 60 closed tcp ports (reset), 50 open|filtered tcp ports (no-response)\n"
            ),
            "{normal}"
        );
        assert!(grepable_group(&results, &meta(), None).ends_with("\tPorts: \n"));
    }

    /// A host with no ports scanned, a list scan's, has no `Ports:` record:
    /// 7.94 writes a list-scan host's header and nothing more
    /// (`nmap.cc:2123-2134`), and `printportoutput` returns before the record
    /// for any other host with no ports (`output.cc:510`).
    #[test]
    fn a_host_without_ports_has_no_ports_record() {
        let results = ScanResults {
            hosts: vec![Host::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                HostState::Unknown,
            )],
            ..Default::default()
        };
        assert_eq!(
            grepable_group(&results, &meta(), None),
            "Host: 127.0.0.1 ()\tStatus: Unknown\n"
        );
    }

    /// The OS fields follow the ignored state on the `Ports:` record, as
    /// `printportoutput` writes before `printosscanoutput` does.
    #[test]
    fn os_fields_follow_the_ignored_state() {
        let mut h = with_ports(1, Protocol::Tcp, &[(PortState::Closed, Reason::Reset, 30)]);
        h.os = Some(os_report());
        let results = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        let grepable = grepable_group(&results, &meta(), None);
        let ignored = grepable
            .find("\tIgnored State: closed (30)")
            .expect("ignored");
        let os = grepable.find("\tOS: ").expect("os");
        assert!(ignored < os, "{grepable}");
    }

    /// `--open` keeps a host with any port `open`, `open|filtered` or
    /// `unfiltered` (`hasOpenPorts`, `portlist.cc:856-860`), and drops one with
    /// none. *Measured:* `--open -sF` over 50 silent and 10 closed ports, and
    /// `--open -sA`, keep the host under 7.94.
    #[test]
    fn open_only_keeps_a_possibly_open_host() {
        let open = ScanMeta {
            open_only: true,
            ..meta()
        };
        for (state, kept) in [
            (PortState::Open, true),
            (PortState::OpenFiltered, true),
            (PortState::Unfiltered, true),
            (PortState::Closed, false),
            (PortState::Filtered, false),
            (PortState::ClosedFiltered, false),
        ] {
            let h = with_ports(1, Protocol::Tcp, &[(state, Reason::NoResponse, 3)]);
            let results = ScanResults {
                hosts: vec![h],
                ..Default::default()
            };
            let normal = normal_group(&results, &open, None);
            assert_eq!(
                normal.contains("Nmap scan report"),
                kept,
                "{state:?}: {normal}"
            );
            assert_eq!(
                grepable_group(&results, &open, None).contains("Host: "),
                kept,
                "{state:?}"
            );
            assert_eq!(
                xml_group(&results, &open, None).contains("<host"),
                kept,
                "{state:?}"
            );
        }
        // A flag scan's host, every port in an ignored state: 7.94 keeps it,
        // and summarises the 50 `open|filtered` ports, past the 25 it lists.
        let flag = with_ports(
            1,
            Protocol::Tcp,
            &[
                (PortState::OpenFiltered, Reason::NoResponse, 50),
                (PortState::Closed, Reason::Reset, 10),
            ],
        );
        let results = ScanResults {
            hosts: vec![flag],
            ..Default::default()
        };
        let normal = normal_group(&results, &open, None);
        assert!(
            normal.contains("Nmap scan report for 127.0.0.1"),
            "{normal}"
        );
    }

    /// Under `--open` a down host is never reported, even under `-v` and even
    /// with `open|filtered` ports left by a scan that found it down
    /// (`nmap.cc:2152-2153`); a list-scan host always is (`nmap.cc:2123-2125`).
    /// *Measured:* `-n -sL --open 127.0.0.1` reports the host under 7.94.
    #[test]
    fn open_only_drops_down_hosts_and_keeps_list_scan_hosts() {
        let open_v = ScanMeta {
            open_only: true,
            verbose: 1,
            ..meta()
        };
        let mut down = with_ports(
            9,
            Protocol::Udp,
            &[(PortState::OpenFiltered, Reason::NoResponse, 3)],
        );
        down.state = HostState::Down;
        let listed = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Unknown);
        let results = ScanResults {
            hosts: vec![down.clone(), listed],
            ..Default::default()
        };
        let normal = normal_group(&results, &open_v, None);
        assert!(!normal.contains("127.0.0.9"), "{normal}");
        assert!(
            normal.contains("Nmap scan report for 127.0.0.1"),
            "{normal}"
        );
        let grepable = grepable_group(&results, &open_v, None);
        assert!(!grepable.contains("127.0.0.9"), "{grepable}");
        assert!(
            grepable.contains("Host: 127.0.0.1 ()\tStatus: Unknown"),
            "{grepable}"
        );
        assert!(!xml_group(&results, &open_v, None).contains("127.0.0.9"));
        // Without `--open`, `-v` still reports the down host.
        let verbose = ScanMeta {
            verbose: 1,
            ..meta()
        };
        let only_down = ScanResults {
            hosts: vec![down],
            ..Default::default()
        };
        assert!(normal_group(&only_down, &verbose, None).contains("127.0.0.9 [host down]"));
    }

    /// "Not shown" says "port" for a state of one port (`output.cc:576`,
    /// `:598`), which only `--open` ignores. *Measured:* `-sT --open -p
    /// 20001,20051` over one open and one closed port gives 7.94
    /// "Not shown: 1 closed tcp port (conn-refused)".
    #[test]
    fn not_shown_is_singular_for_one_port() {
        let open = ScanMeta {
            open_only: true,
            ..meta()
        };
        let h = with_ports(
            1,
            Protocol::Tcp,
            &[
                (PortState::Open, Reason::ConnAccept, 1),
                (PortState::Closed, Reason::ConnRefused, 1),
                (PortState::Filtered, Reason::NoResponse, 2),
            ],
        );
        let results = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        let normal = normal_group(&results, &open, None);
        assert!(
            normal.contains(
                "Not shown: 2 filtered tcp ports (no-response), 1 closed tcp port (conn-refused)\n"
            ),
            "{normal}"
        );
    }

    /// A list-scan host is its header alone in XML, with no `<ports>`
    /// (`nmap.cc:2123-2134`), and so is any host with no ports scanned
    /// (`output.cc:510`). *Measured:* `-sL -n 127.0.0.1 -oX -`.
    #[test]
    fn no_ports_element_without_ports() {
        // An OS report on it, which only a scanned host may write, would show
        // the list-scan host taken for one.
        let mut listed = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Unknown);
        listed.os = Some(os_report());
        let portless = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), HostState::Up);
        let results = ScanResults {
            hosts: vec![listed, portless],
            ..Default::default()
        };
        let xml = xml_group(&results, &meta(), None);
        assert!(xml.contains(
            "<status state=\"unknown\"/>\n<address addr=\"127.0.0.1\" addrtype=\"ipv4\"/>\n</host>\n"
        ), "{xml}");
        assert!(!xml.contains("<ports"), "{xml}");
        assert!(!xml.contains("<os>"), "{xml}");
    }

    /// An ignored state is summarised per (reason, protocol), as
    /// `get_state_reason_summary` builds it (`portreasons.cc:320-382`): one
    /// "Not shown" part and one `<extrareasons>` each, most ports first, a tie
    /// to the entry made later (`reason_sort`), with the state's whole count
    /// choosing "port" or "ports" and `<extraports>` holding them all.
    #[test]
    fn ignored_states_are_broken_down_by_reason() {
        let h = with_ports(
            1,
            Protocol::Tcp,
            &[
                (PortState::Filtered, Reason::NoResponse, 30),
                (PortState::Filtered, Reason::HostUnreach, 30),
                (PortState::Filtered, Reason::NetUnreach, 2),
                (PortState::Open, Reason::ConnAccept, 1),
            ],
        );
        let results = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        let normal = normal_group(&results, &meta(), None);
        assert!(
            normal.contains(
                "Not shown: 30 filtered tcp ports (host-unreach), 30 filtered tcp ports \
                 (no-response), 2 filtered tcp ports (net-unreach)\n"
            ),
            "{normal}"
        );
        let xml = xml_group(&results, &meta(), None);
        assert!(
            xml.contains(
                "<extraports state=\"filtered\" count=\"62\">\n\
                 <extrareasons reason=\"host-unreach\" count=\"30\" proto=\"tcp\" ports=\"31-60\"/>\n\
                 <extrareasons reason=\"no-response\" count=\"30\" proto=\"tcp\" ports=\"1-30\"/>\n\
                 <extrareasons reason=\"net-unreach\" count=\"2\" proto=\"tcp\" ports=\"61-62\"/>\n\
                 </extraports>\n"
            ),
            "{xml}"
        );
    }

    /// "ports" for a one-port reason in a larger state: the word follows the
    /// state's count, not the entry's (`output.cc:598`). *Measured:* `-sS`
    /// over 30 dropped ports and one rejected with host-unreach gives 7.94
    /// "30 filtered tcp ports (no-response), 1 filtered tcp ports
    /// (host-unreach)".
    #[test]
    fn a_one_port_reason_in_a_larger_state_says_ports() {
        let h = with_ports(
            1,
            Protocol::Tcp,
            &[
                (PortState::Filtered, Reason::NoResponse, 30),
                (PortState::Filtered, Reason::HostUnreach, 1),
                (PortState::Open, Reason::ConnAccept, 1),
            ],
        );
        let results = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        let normal = normal_group(&results, &meta(), None);
        assert!(
            normal.contains(
                "Not shown: 30 filtered tcp ports (no-response), 1 filtered tcp ports (host-unreach)\n"
            ),
            "{normal}"
        );
    }

    /// `output_rangelist_given_ports`: runs of consecutive ports as `a-b`.
    #[test]
    fn port_ranges_join_runs() {
        assert_eq!(port_ranges(&[1, 2, 3, 5, 7, 8]), "1-3,5,7-8");
        assert_eq!(port_ranges(&[80]), "80");
        assert_eq!(port_ranges(&[]), "");
        assert_eq!(port_ranges(&[65534, 65535]), "65534-65535");
    }

    /// A UDP scan's silent ports are `open|filtered`, which the ignore rule
    /// summarises like any other state (*measured*, `-sU -Pn -n` over 30
    /// silent loopback ports and 11 closed): "Not shown: 30 open|filtered udp
    /// ports (no-response)", and `Ignored State: open|filtered (30)`.
    #[test]
    fn open_filtered_ports_are_summarised() {
        let h = with_ports(
            2,
            Protocol::Udp,
            &[
                (PortState::OpenFiltered, Reason::NoResponse, 30),
                (PortState::Closed, Reason::PortUnreach, 11),
            ],
        );
        let results = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        let normal = normal_group(&results, &meta(), None);
        assert!(
            normal.contains("Not shown: 30 open|filtered udp ports (no-response)\n"),
            "{normal}"
        );
        assert_eq!(normal.matches("/udp closed").count(), 11, "{normal}");
        assert!(grepable_group(&results, &meta(), None)
            .contains("///\tIgnored State: open|filtered (30)\n"));
    }

    /// Grepable output names a host by its reverse-DNS name, C's `HostName()`
    /// (`output.cc:514`, `:1464`; `nmap.cc:2308`), which the port never looks
    /// up: `()`, as 7.94 writes under `-n`, though the target was given by
    /// name. The normal and XML reports name it as it was given.
    #[test]
    fn grepable_names_the_reverse_name_not_the_target() {
        let named = |state: HostState, timed_out: bool| {
            let mut h = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), state);
            h.hostname = Some("localhost".to_string());
            h.ports.push(Port::new(
                22,
                Protocol::Tcp,
                PortState::Closed,
                Reason::ConnRefused,
            ));
            h.timed_out = timed_out;
            h
        };
        let verbose = ScanMeta {
            verbose: 1,
            ..meta()
        };
        for (state, timed_out, records) in [
            (
                HostState::Up,
                false,
                ["Status: Up", "Ports: 22/closed/tcp//"].as_slice(),
            ),
            (
                HostState::Up,
                true,
                ["Status: Up", "Status: Timeout"].as_slice(),
            ),
            (HostState::Down, false, ["Status: Down"].as_slice()),
        ] {
            let results = ScanResults {
                hosts: vec![named(state, timed_out)],
                ..Default::default()
            };
            let grepable = grepable_group(&results, &verbose, None);
            let got: Vec<&str> = grepable.lines().collect();
            assert_eq!(got.len(), records.len(), "{grepable}");
            for (line, record) in got.iter().zip(records) {
                assert!(
                    line.starts_with(&format!("Host: 127.0.0.1 ()\t{record}")),
                    "{grepable}"
                );
            }
            assert!(
                normal_group(&results, &verbose, None)
                    .starts_with("Nmap scan report for localhost (127.0.0.1)"),
                "the normal report names it as given"
            );
        }
    }

    /// A host cut off before any port answered was never found up: without a
    /// discovery ping the port judges a host by its ports (IPv6 scans D1), so
    /// it is reported down, as any host is that nothing answered, and not as
    /// timed out (`host-timeout-before-any-answer-is-down`).
    #[test]
    fn a_timed_out_host_found_down_is_reported_down() {
        let mut h = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), HostState::Down);
        h.reason = Some(Reason::NoResponse);
        h.timed_out = true;
        let results = ScanResults {
            hosts: vec![h],
            ..Default::default()
        };
        let verbose = ScanMeta {
            verbose: 1,
            ..meta()
        };
        let normal = normal_group(&results, &verbose, None);
        assert_eq!(normal, "Nmap scan report for 127.0.0.2 [host down]\n");
        assert_eq!(
            grepable_group(&results, &verbose, None),
            "Host: 127.0.0.2 ()\tStatus: Down\n"
        );
        let xml = xml_group(&results, &verbose, None);
        assert!(!xml.contains("timedout"), "{xml}");
        assert!(xml.contains("<status state=\"down\""), "{xml}");
        let t = RunTotals::of(&results);
        assert_eq!((t.up, t.down), (0, 1));
    }

    /// A timed-out host in every format, as 7.94 writes one (`nmap.cc:2296-2310`;
    /// *measured*, `-sT -Pn -n -p 1-3000 --scan-delay 20ms --host-timeout 1s`):
    /// its header, then "Skipping host" with no blank line after it in normal
    /// output, a second `Status: Timeout` record in grepable, and
    /// `timedout="true"` with no `<ports>` in XML; its ports dropped, `--open`
    /// not applied to it, and still counted up. The port's own differences are
    /// the ledgered ones: no latency, and no `reason`, `<times>` or start and end
    /// times in XML.
    #[test]
    fn a_timed_out_host_is_its_header_and_the_timeout() {
        let timed = |last: u8| {
            let mut h = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), HostState::Up);
            // Closed, so `--open` would drop the host if it applied.
            h.ports.push(Port::new(
                80,
                Protocol::Tcp,
                PortState::Closed,
                Reason::ConnRefused,
            ));
            h.reason = Some(Reason::UserSet);
            h.timed_out = true;
            h
        };
        let mut done = Host::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), HostState::Up);
        done.ports.push(Port::new(
            22,
            Protocol::Tcp,
            PortState::Closed,
            Reason::ConnRefused,
        ));
        let results = ScanResults {
            hosts: vec![timed(1), timed(2), done],
            ..Default::default()
        };
        let m = meta();
        let normal = normal_group(&results, &m, None);
        assert_eq!(
            normal,
            "Nmap scan report for 127.0.0.1\nHost is up.\nSkipping host 127.0.0.1 due to host timeout\n\
             Nmap scan report for 127.0.0.2\nHost is up.\nSkipping host 127.0.0.2 due to host timeout\n\
             Nmap scan report for 127.0.0.3\nHost is up.\nPORT   STATE  SERVICE\n22/tcp closed unknown\n\n"
        );
        let grepable = grepable_group(&results, &m, None);
        assert!(
            grepable.starts_with(
                "Host: 127.0.0.1 ()\tStatus: Up\nHost: 127.0.0.1 ()\tStatus: Timeout\n\
             Host: 127.0.0.2 ()\tStatus: Up\nHost: 127.0.0.2 ()\tStatus: Timeout\n\
             Host: 127.0.0.3 ()\tStatus: Up\nHost: 127.0.0.3 ()\tPorts: 22/closed/tcp//"
            ),
            "{grepable}"
        );
        let xml = xml_group(&results, &m, None);
        assert!(
            xml.starts_with(
                "<host timedout=\"true\">\n<status state=\"up\"/>\n\
             <address addr=\"127.0.0.1\" addrtype=\"ipv4\"/>\n</host>\n"
            ),
            "{xml}"
        );
        assert_eq!(xml.matches("timedout").count(), 2, "{xml}");
        assert_eq!(
            xml.matches("<ports").count(),
            1,
            "only the host that finished: {xml}"
        );
        // `--open` does not drop a timed-out host, though it has no open port to
        // show; it drops the host that finished with none.
        let open = ScanMeta {
            open_only: true,
            ..meta()
        };
        let opened = normal_group(&results, &open, None);
        let reports = opened.matches("Nmap scan report").count();
        assert_eq!(reports, 2, "{opened}");
        // `--reason` keeps the header's reason.
        let why = ScanMeta {
            reason: true,
            ..meta()
        };
        assert!(normal_group(&results, &why, None).contains(
            "Host is up, received user-set.\nSkipping host 127.0.0.1 due to host timeout\n"
        ));
        // Counted up in every footer.
        let t = RunTotals::of(&results);
        assert_eq!((t.hosts, t.up, t.down), (3, 3, 0));
    }
}

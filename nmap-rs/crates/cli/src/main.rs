//! `nmap-rs` — the CLI binary. Thin by design: parse args, resolve targets and
//! ports, run the connect scan, render. All the real logic lives in `nmap-core`
//! (pure, testable) and `nmap-sys` (the async I/O). Milestone 1 wires the
//! unprivileged connect-scan MVP: `nmap-rs [-sT] [-p SPEC] [-6] [-Pn]
//! [-oN/-oX/-oG FILE|-] [-v|-d] TARGET...`.

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use nmap_core::argtext;
use nmap_core::build::PacketOverrides;
use nmap_core::matcher::CompiledDb;
use nmap_core::model::{HostState, PortState, ServiceInfo};
use nmap_core::nse::nmapdb::DataFile;
use nmap_core::nse::nmaplib::Phase;
use nmap_core::options::{is_stdout_dest, RunConfig, ScanKind};
use nmap_core::probedb::ProbeDb;
use nmap_core::servicescan::VersionResult;
use nmap_core::{
    exclude_specs, host_specs, parse_args, parse_port_spec, Added, ExcludeSet, ScanMeta,
    ScanResults, ServiceTable, TargetParseError, TimingParams, TimingTemplate,
};
/// `eprintln!` for this crate, which writes what it is given as [`argtext`] would: an
/// argument quoted in a message is the bytes that were typed, as in 7.94's. It hides the
/// standard one so that none of this crate's messages is left out.
macro_rules! eprintln {
    ($($arg:tt)*) => {
        $crate::to_stderr(&format!($($arg)*))
    };
}

mod nse;
mod targets;

use nmap_sys::datadir::{read_data_file as read_regular_file, DataDirs, DataRead, DATA_FILE_MAX};
use nmap_sys::osbytes::{self, arg_path};
use nmap_sys::{connect_scan, service_scan, ConnectScanConfig, ServiceScanConfig};

/// Default number of top TCP ports scanned when no `-p` is given (nmap's -F is
/// 100; the default is 1000 — we use 1000 when the services table is available).
const DEFAULT_TOP_PORTS: usize = 1000;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    // Not `std::env::args`, which panics on an argument that is not UTF-8.
    let command: Vec<Vec<u8>> = std::env::args_os().map(osbytes::bytes).collect();
    let args: Vec<String> = command
        .iter()
        .skip(1)
        .map(|a| argtext::from_bytes(a))
        .collect();
    let mut cfg = parse_args(&args);
    nmap_core::log::init(cfg.verbose, cfg.debugging);
    nmap_core::debug!(1, "parsed config: {cfg:?}");

    if cfg.show_version || cfg.show_help {
        // What 7.94 does as it reads the options before this one: it warns, and it
        // opens the `-iL` file.
        for msg in &cfg.warnings {
            eprintln!("{msg}");
        }
        if let Some(Err(e)) = cfg.input_file.as_deref().map(open_input_file) {
            eprintln!("nmap-rs: {e}");
            return ExitCode::FAILURE;
        }
        if cfg.show_help {
            print_usage();
        } else if !cfg.verbose_zero {
            // Not after `-v0`, which has sent the log's standard output away.
            println!("nmap-rs {}", env!("CARGO_PKG_VERSION"));
        }
        return ExitCode::SUCCESS;
    }
    if args.is_empty() {
        // `nmap.cc:1885-1888`.
        print_usage();
        return ExitCode::FAILURE;
    }
    // Refuse to scan on an option we do not implement.
    //
    // This used to warn and carry on, which is the wrong posture for a scanner
    // and diverged from the C. Two things went wrong at once:
    //
    //  * Most of the unimplemented options CONSTRAIN the scan — `--exclude`,
    //    `--scan-delay`, `-T`, `--max-retries`, `--top-ports`. Ignoring a
    //    constraint means scanning more hosts, or faster, than the operator
    //    asked for. "Warn and continue" turns every one of those into a
    //    silent widening.
    //  * An unimplemented option that takes a VALUE left its value in argv,
    //    where the positional handler collected it as a target. So
    //    `--exclude 10.0.0.5` did not merely fail to exclude 10.0.0.5 — it
    //    added it to the scan. Naming a host to protect it was the thing that
    //    got it scanned.
    //
    // C nmap does not do this: an unrecognised option reaches `case '?'` in
    // `nmap.cc:653`'s getopt loop, which calls `error()` and `exit(-1)` without
    // scanning anything. Failing closed here restores that behaviour and is
    // the safe direction besides.
    // A recognized option with an unusable argument. C `fatal()`s on each of
    // these; the message is C's, because an operator who hits it will be
    // searching for C's wording.
    if !cfg.invalid.is_empty() {
        for msg in &cfg.invalid {
            eprintln!("nmap-rs: {msg}");
        }
        return ExitCode::FAILURE;
    }
    if !cfg.unrecognized.is_empty() {
        for flag in &cfg.unrecognized {
            eprintln!("nmap-rs: unrecognized or unsupported option '{flag}'");
        }
        eprintln!(
            "nmap-rs: refusing to scan — an unimplemented option may widen the scan \
             beyond what you asked for, and the argument of an unknown one would be read \
             as a target."
        );
        eprintln!("See the output of nmap-rs -h for a summary of supported options.");
        return ExitCode::FAILURE;
    }
    // --min-hostgroup/--max-hostgroup bind the host groups (`core::hostgroup`);
    // a value C would quit on is refused as C refuses it.
    if let Some(msg) = cfg.hostgroup_error() {
        eprintln!("nmap-rs: {msg}");
        return ExitCode::FAILURE;
    }
    // Fail closed where the knob cannot yet be honoured. The port scans keep a
    // `--host-timeout` (M7 cutover step c); `-sV`, `-O` and the scripts do not
    // yet (steps d and e). Accepting it with them would be the M7.0 mistake in
    // a new place: a bound kept for one phase and run past in the next.
    // Refusing is noisy; silently exceeding an explicit limit is worse.
    // Tracked in docs/M7.3-CLI-PARITY.md.
    if cfg.host_timeout_ms.is_some_and(|ms| ms > 0) {
        let unbound: Vec<&str> = [
            (cfg.service_version, "-sV"),
            (cfg.os_detection, "-O"),
            (cfg.script, "scripts"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        if !unbound.is_empty() {
            eprintln!(
                "nmap-rs: --host-timeout is kept by the port scans but not yet by {}, \
                 so a host could run past the bound you set. Refusing rather than \
                 honouring it for part of the scan.",
                unbound.join(", ")
            );
            return ExitCode::FAILURE;
        }
    }
    // Not before the refusals above: some of these are of options after the one
    // that failed, which 7.94 never reaches.
    for msg in cfg.timing_warnings() {
        eprintln!("{msg}");
    }
    // Target specs from `-iL`, after the positional ones. That order is the C's:
    // `grab_next_host_spec` (libnetutil/netutil.cc:3786) returns argv entries
    // while `optind < argc` and only then reads the input file. The file is
    // opened now and read as targets are needed (`targets::prepare`).
    let input_list = match cfg.input_file.clone() {
        None => None,
        Some(path) => match open_input_file(&path) {
            Ok(r) => Some((path, r)),
            Err(e) => {
                eprintln!("nmap-rs: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    if cfg.targets.is_empty() && input_list.is_none() {
        eprintln!("nmap-rs: no targets specified");
        print_usage();
        return ExitCode::FAILURE;
    }

    // Exclusions from `--exclude` and `--excludefile`, which combine: C loads
    // both into one `exclude_group` (nmap.cc:2070-2074).
    let overrides = match packet_overrides(&cfg) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("nmap-rs: {e}");
            return ExitCode::FAILURE;
        }
    };
    // A connection can be made only from an address of this machine. 7.94 wants that of
    // `-S` in every run without `-e` (`nmap.cc:1734-1737`), which the port does not
    // have: a raw scan alone may use another (`spoof-source-receives-too`).
    let once = RunOnce {
        // One of the two, by the scan's family.
        source: (overrides.spoof_src.map(IpAddr::from)).or(overrides.spoof_src6.map(IpAddr::from)),
        ..RunOnce::default()
    };
    if once.source.is_some() && may_connect(&cfg) && !once.can_connect() {
        return ExitCode::FAILURE;
    }
    // Raw-only options with a scan that cannot send raw packets. C warns and
    // continues here (nmap.cc:1817) and so do we — these options shape packets
    // rather than constrain scope, so ignoring one does not scan more hosts or
    // faster, and the M7.0 fail-closed rule is not engaged. The message names
    // which options were dropped, which C's does not.
    if cfg.raw_scan_options && cfg.scan == ScanKind::Connect {
        let mut dropped: Vec<&str> = Vec::new();
        if cfg.ttl.is_some() {
            dropped.push("--ttl");
        }
        if cfg.bad_sum {
            dropped.push("--badsum");
        }
        // `-S` is honored: the scan's connections are made from it.
        if !dropped.is_empty() {
            eprintln!(
                "nmap-rs: {} {} raw socket access and will not be honored for TCP connect scan",
                dropped.join(", "),
                if dropped.len() == 1 {
                    "requires"
                } else {
                    "require"
                }
            );
        }
    }

    // One timestamp for the whole run: the banner, the XML, and every `%`
    // escape in an output filename all derive from it. Reading the clock twice
    // would let `-oA scan-%F` and the banner disagree across midnight.
    let start_epoch = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
    .unwrap_or(0);
    let started = format!("epoch+{start_epoch}s");
    // Every destination is opened before anything runs, as 7.94 opens its log
    // files while it applies the options (`nmap.cc:1534-1546`), before the
    // exclusions are read (`:1752`): a path that cannot be written ends the run
    // before a name is resolved, a script runs or a probe is sent.
    cfg.expand_output_names(start_epoch);
    let mut sinks = match Sinks::open(&cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("nmap-rs: {e}");
            return ExitCode::FAILURE;
        }
    };
    // "scanned in" counts from here, the data files, name resolution and the
    // pre-scan scripts included, as 7.94's `o.start` (taken at start-up,
    // `NmapOps.cc:291`) does.
    let clock = Instant::now();

    let excludes = match build_excludes(&cfg).await {
        Ok(set) => set,
        Err(e) => {
            eprintln!("nmap-rs: {e}");
            eprintln!(
                "nmap-rs: refusing to scan — an exclusion that cannot be applied would \
                 scan a host you asked to protect."
            );
            return ExitCode::FAILURE;
        }
    };

    // C: fatal("You cannot use -F (fast scan) or -p (explicit port selection)
    // when not doing a port scan") — nmap.cc:1584. Refusing rather than
    // ignoring matters for the same reason the rest of this CLI refuses: an
    // operator who wrote `-sL -p 80` has asked for two incompatible things, and
    // silently honouring one is a guess about which they meant.
    if cfg.scan == ScanKind::List && (cfg.port_spec.is_some() || cfg.fast_scan) {
        eprintln!(
            "nmap-rs: You cannot use -F (fast scan) or -p (explicit port selection) when not doing a port scan"
        );
        return ExitCode::FAILURE;
    }
    // C: nmap.cc:1587. The message names the way out, so it is reproduced in
    // full -- an operator who wanted "-F but only these ports" is being told
    // which option actually does that.
    if cfg.port_spec.is_some() && cfg.fast_scan {
        eprintln!(
            "nmap-rs: You cannot use -F (fast scan) with -p (explicit port selection) but see --top-ports and --port-ratio to fast scan a range of ports"
        );
        return ExitCode::FAILURE;
    }
    // The two checks C defers to `gettoppts` rather than doing at parse time,
    // reproduced at the same point and with the same wording. `--port-ratio 0`
    // passes the parse-time range test (`< 0 || >= 1`) and dies here.
    if let Some(level) = cfg.top_port_level {
        if level <= 0.0 {
            eprintln!(
                "nmap-rs: Argument to gettoppts ({}) should be a positive ratio below 1 or an integer of 1 or higher",
                nmap_core::options::g6(level)
            );
            return ExitCode::FAILURE;
        }
        if level > 65536.0 {
            eprintln!(
                "nmap-rs: Level argument to gettoppts ({}) is too large",
                nmap_core::options::g6(level)
            );
            return ExitCode::FAILURE;
        }
    }

    let _ = DATA.set(DataDirs::from_env(
        cfg.datadir.as_deref().map(arg_path).as_deref(),
    ));
    let services = load_services();
    if services.is_none() {
        nmap_core::verbose!(1, "nmap-services not found; service names limited");
    }

    // Ports to scan, for the scan's protocol: -p spec, else top-N, else a
    // small default range.
    let ports = match select_ports(&cfg, services.as_ref()) {
        Ok(p) => p,
        Err(e) => {
            // `Debug` spells out the characters that stand for bytes (`argtext`).
            let e = format!("{e:?}").replace("\\u{10ff", "\\x{");
            eprintln!("nmap-rs: bad -p specification: {e}");
            return ExitCode::FAILURE;
        }
    };
    let port_notes = port_warnings(&cfg, &ports);
    for w in &port_notes {
        eprintln!("{w}");
    }

    // Check every target expression and resolve every name, then draw the
    // targets from them lazily, less the excluded ones (`targets::TargetSource`).
    // The first is drawn now: a run with none ends here, before the script
    // engine starts.
    let ipv6 = cfg.ipv6;
    let positional = std::mem::take(&mut cfg.targets).into_iter().map(Ok);
    let listed = input_list
        .into_iter()
        .flat_map(|(path, r)| r.map(move |spec| spec.map_err(|e| (path.clone(), e))));
    let prepared = match targets::prepare(positional.chain(listed), ipv6).await {
        Ok(p) => p,
        Err((path, e)) => {
            eprintln!("nmap-rs: failed to read input file \"{path}\": {e}");
            return ExitCode::FAILURE;
        }
    };
    if prepared.seen == 0 {
        // An `-iL` file that held no specification at all.
        eprintln!("nmap-rs: no targets specified");
        print_usage();
        return ExitCode::FAILURE;
    }
    let mut source = targets::TargetSource::new(prepared.exprs, excludes);
    let Some(first) = source.next() else {
        // Distinguish "nothing resolved" from "you excluded everything". They
        // need opposite reactions from the operator, and reporting a successful
        // exclusion as a resolution failure would send them looking for a bug
        // that is not there.
        if source.drawn() > 0 {
            eprintln!("nmap-rs: no targets left to scan — every host matched an exclusion");
        } else {
            eprintln!("nmap-rs: no scannable targets (all failed to resolve or expand)");
        }
        return ExitCode::FAILURE;
    };

    // NSE (M6.4e): `open_nse`, then the pre-scan phase, before any scanning
    // (`nmap.cc:2084-2099`).
    let nse = if cfg.script {
        match tokio::task::block_in_place(|| {
            nse::Nse::start(nse_setup(&cfg, services.as_ref(), once.source))
        }) {
            Ok(n) => Some(n),
            Err(e) => {
                eprintln!("NSE: failed to initialize the script engine:\n{e}\n\nQUITTING!");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let mut scripts = nmap_core::model::ScriptReport::default();
    if let Some(n) = &nse {
        if let Some(r) = run_phase(n, Phase::PreScan, Vec::new()) {
            scripts.pre = r.run;
        }
    }

    // The scan engine derives its per-probe timeout adaptively from observed
    // RTTs and paces probes by the congestion window, so the CLI passes the
    // timing *template* rather than a fixed timeout. `-T` selects it; the
    // explicit knobs (--scan-delay, --max-rtt-timeout, …) are folded in by
    // `timing_params` in nmap's own order, so they win over -T regardless of
    // where they appeared on the command line.
    let mut timing = cfg.timing_params();
    // Only an explicit `--host-timeout` binds the engines here. `-T5`'s implied
    // 15 minutes (`nmap.cc:1392`) is recorded and not yet enforced: that is M7
    // cutover step f (decision D5), once every phase keeps the clock.
    timing.host_timeout_ms = cfg.host_timeout_ms.unwrap_or(0).max(0);
    let template = cfg.timing_template.unwrap_or(TimingTemplate::Normal);
    let max_par = timing.max_parallelism as usize;

    let mut recorded: Vec<&Vec<u8>> = command.first().into_iter().collect();
    recorded.extend(cfg.args_as_recorded(command.get(1..).unwrap_or_default()));
    let args_line = nmap_core::output::join_quoted(&recorded);
    let mut meta = ScanMeta {
        scanner: "nmap-rs",
        version: env!("CARGO_PKG_VERSION"),
        args: &args_line,
        started: &started,
        elapsed_secs: 0.0,
        service_version: cfg.service_version,
        open_only: cfg.open_only,
        reason: cfg.reason,
        verbose: cfg.verbose,
        debugging: cfg.debugging,
        assume_up: cfg.assume_up,
    };

    // Their opening lines, now the pre-scan results are known; each group's
    // hosts are written as the group is done (M7 cutover step b, D2).
    if let Err(e) = sinks.header(&meta, &scripts.pre, &port_notes) {
        eprintln!("nmap-rs: failed to write output: {e}");
        return ExitCode::FAILURE;
    }

    // The host groups 7.94 would form (`core::hostgroup`): sized by scan type,
    // port count and timing, held within --min/--max-hostgroup, and, when the
    // run routes its targets, homogeneous in route.
    // `-S` is every routed target's source, whatever the scan type, as in
    // 7.94 (`nmap.cc:2144-2147`); a connect scan's sockets are bound to it too.
    let router = if routes_targets(&cfg) {
        nmap_sys::route::GroupRouter::new(
            overrides.spoof_src.map(std::net::Ipv4Addr::from),
            overrides.spoof_src6.map(std::net::Ipv6Addr::from),
        )
        .ok()
    } else {
        None
    };
    let sizing = group_sizing(&cfg, &ports, template, &timing);
    let members =
        std::iter::once(first)
            .chain(source)
            .map(|(address, name)| nmap_core::hostgroup::Member {
                address,
                route: router.as_ref().map(|r| r.group_key(address)),
                item: name,
            });

    let mut totals = nmap_core::output::RunTotals::default();
    let mut os_block = String::new();
    for (k, group) in nmap_core::hostgroup::HostGroups::new(members, sizing).enumerate() {
        nmap_core::debug!(
            1,
            "host group {}: {} host(s)",
            k.saturating_add(1),
            group.len()
        );
        let (ips, names): (Vec<IpAddr>, Vec<Option<String>>) =
            group.into_iter().map(|m| (m.address, m.item)).unzip();
        let mut results = run_scan(
            &once, &cfg, &ips, &ports, template, timing, max_par, overrides,
        )
        .await;

        // Re-attach hostnames (connect_scan works purely by IP) and honor -Pn.
        for (host, name) in results.hosts.iter_mut().zip(names) {
            host.hostname = name;
            host.settle_liveness(cfg.assume_up);
        }

        // Milestone 3: `-sV` — probe each open TCP port and fill in service/version.
        if cfg.service_version {
            run_service_version(&once, &cfg, &mut results, services.as_ref()).await;
        }

        // Milestone 5: `-O` — OS detection. The probe battery is raw-socket work, so
        // this reports why it cannot run rather than silently producing nothing.
        if cfg.os_detection {
            #[cfg(feature = "pcap")]
            os_block.push_str(&run_os_detection(&once, &cfg, &mut results).await);
            #[cfg(not(feature = "pcap"))]
            os_block.push_str(&run_os_detection(&once, &cfg, &mut results));
        }

        // The scan phase over the group's hosts that are up (`nmap.cc:2288`).
        if let Some(n) = &nse {
            let up: Vec<usize> = (0..results.hosts.len())
                .filter(|&i| results.hosts[i].state == HostState::Up)
                .collect();
            let hosts = up
                .iter()
                .map(|&i| nse::script_host(&results.hosts[i]))
                .collect();
            if let Some(r) = run_phase(n, Phase::Scan, hosts) {
                for (i, h) in up.iter().zip(r.hosts) {
                    apply_port_states(&mut results.hosts[*i], &h.host);
                    results.scripts.hosts.insert(
                        *i,
                        nmap_core::model::HostScripts {
                            host: h.results,
                            ports: h.ports,
                        },
                    );
                }
            }
        }

        totals.add(&results);
        if let Err(e) = sinks.group(&results, &meta, services.as_ref()) {
            eprintln!("nmap-rs: failed to write output: {e}");
            return ExitCode::FAILURE;
        }
    }

    if once.sv_excluded.get() > 0 {
        // C says the same thing the other way round, when the override is on:
        // "Overriding exclude ports option! Some undesirable ports may be
        // version scanned!" Saying it in the quiet direction too means the
        // operator can tell a port was left alone on purpose.
        nmap_core::verbose!(
            1,
            "{} port(s) not version-scanned (nmap-service-probes Exclude); --allports overrides",
            once.sv_excluded.get()
        );
    }

    // Post-scan, after the last group (`nmap.cc:2349`).
    if let Some(n) = &nse {
        if let Some(r) = run_phase(n, Phase::PostScan, Vec::new()) {
            scripts.post = r.run;
        }
    }
    meta.elapsed_secs = clock.elapsed().as_secs_f64();
    if let Err(e) = sinks.footer(&totals, &scripts.post, &meta, &os_block) {
        eprintln!("nmap-rs: failed to write output: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Whether 7.94 would route this run's targets, and so form its host groups by
/// route (`target_needs_new_hostgroup`, `targets.cc:276`): as root, whenever
/// `RawScan()` holds (`NmapOps.cc:354`). That is every raw port scan, and a
/// connect scan with `-O`, or without `-Pn`, since root's default pings are
/// raw. "Root" here is what the port can do: open a raw socket. A build without
/// `pcap` sends nothing raw, so it routes nothing.
fn routes_targets(cfg: &RunConfig) -> bool {
    #[cfg(feature = "pcap")]
    {
        let raw = match cfg.scan {
            ScanKind::List => false,
            ScanKind::Connect => cfg.os_detection || !cfg.assume_up,
            _ => true,
        };
        raw && nmap_sys::rawio::RawIpv4Sender::new().is_ok()
    }
    #[cfg(not(feature = "pcap"))]
    {
        let _ = cfg;
        false
    }
}

/// Whether the run may make connections of its own: a connect scan, `-sV`, scripts, or
/// a raw scan that cannot be done here and so will be a connect scan.
fn may_connect(cfg: &RunConfig) -> bool {
    #[cfg(feature = "pcap")]
    let falls_back = || {
        nmap_sys::rawio::RawIpv4Sender::new()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
    };
    #[cfg(not(feature = "pcap"))]
    let falls_back = || true;
    cfg.service_version
        || cfg.script
        || match cfg.scan {
            ScanKind::List => false,
            ScanKind::Connect => true,
            _ => falls_back(),
        }
}

/// What `determineScanGroupSize` reads of the run (`scan_engine.cc:1218`).
fn group_sizing(
    cfg: &RunConfig,
    ports: &[u16],
    template: TimingTemplate,
    timing: &TimingParams,
) -> nmap_core::hostgroup::GroupSizing {
    let udp = cfg.scan == ScanKind::Udp;
    let tcp = !matches!(cfg.scan, ScanKind::Udp | ScanKind::List);
    nmap_core::hostgroup::GroupSizing {
        udp,
        tcp,
        tcp_ports: if tcp { ports.len() } else { 0 },
        timing_level: template.level(),
        min_hostgroup: timing.min_hostgroup,
        max_hostgroup: timing.max_hostgroup,
    }
}

/// Write a message to stderr. One that cannot be written is dropped, as the C drops it.
fn to_stderr(text: &str) {
    use std::io::Write;
    let mut line = argtext::to_bytes(text);
    line.push(b'\n');
    let _ = std::io::stderr().lock().write_all(&line);
}

/// The addresses of `name`. One that is not UTF-8 has none, and is not looked up: the
/// system's resolver fails it at once, as 7.94 shows (*measured*).
async fn resolve_host(name: &str) -> std::io::Result<Vec<IpAddr>> {
    if !argtext::is_plain(name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Name or service not known",
        ));
    }
    nmap_sys::net::resolve_host(name).await
}

/// One output destination: stdout, or a file written as the run goes.
enum Dest {
    Stdout,
    File(std::io::BufWriter<std::fs::File>),
}

impl Dest {
    fn open(dest: &str) -> std::io::Result<Dest> {
        if is_stdout_dest(dest) {
            return Ok(Dest::Stdout);
        }
        Ok(Dest::File(std::io::BufWriter::new(std::fs::File::create(
            arg_path(dest),
        )?)))
    }

    /// Write and flush: what a group's hosts are written as, is on disk before
    /// the next group is scanned.
    fn write(&mut self, text: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        match self {
            Dest::Stdout => {
                let mut out = std::io::stdout().lock();
                out.write_all(text)?;
                out.flush()
            }
            Dest::File(f) => {
                f.write_all(text)?;
                f.flush()
            }
        }
    }
}

/// The run's report destinations: the terminal and each `-o` format.
///
/// The normal output goes to stdout whatever files are also written, because
/// nmap's `LOG_PLAIN` is `LOG_NORMAL|LOG_SKID|LOG_STDOUT` (`output.h:84`);
/// only `-v0` or a `-` destination discards it ([`RunConfig::stdout_is_null`]).
/// The terminal's report can hold lines the `-oN` file's does not (C's
/// `LOG_STDOUT`).
struct Sinks {
    terminal: Option<Dest>,
    normal: Option<Dest>,
    xml: Option<Dest>,
    grep: Option<Dest>,
}

impl Sinks {
    /// Open every destination, in 7.94's order (`nmap.cc:1534-1546`): opening
    /// one empties it, so those after the first that cannot be opened are left
    /// as they were.
    ///
    /// # Errors
    /// 7.94's message for the first that cannot be opened (`output.cc:1072`).
    fn open(cfg: &RunConfig) -> Result<Sinks, String> {
        let open = |d: &Option<String>, kind: &str| {
            let Some(name) = d else { return Ok(None) };
            Dest::open(name)
                .map(Some)
                .map_err(|e| format!("Failed to open {kind} output file {name} for writing: {e}"))
        };
        Ok(Sinks {
            terminal: (!cfg.stdout_is_null()).then_some(Dest::Stdout),
            normal: open(&cfg.out_normal, "normal")?,
            grep: open(&cfg.out_grep, "machine")?,
            xml: open(&cfg.out_xml, "XML")?,
        })
    }

    /// The normal output may have a script's name in it, which is a file's and so is bytes
    /// ([`argtext`]).
    fn each(
        &mut self,
        terminal: &str,
        normal: &str,
        xml: &str,
        grep: &[u8],
    ) -> std::io::Result<()> {
        for (dest, text) in [
            (&mut self.terminal, argtext::to_bytes(terminal).as_slice()),
            (&mut self.normal, argtext::to_bytes(normal).as_slice()),
            (&mut self.xml, xml.as_bytes()),
            (&mut self.grep, grep),
        ] {
            if let Some(d) = dest {
                d.write(text)?;
            }
        }
        Ok(())
    }

    fn header(
        &mut self,
        meta: &ScanMeta,
        pre: &[nmap_core::nse::results::ScriptOutput],
        notes: &[String],
    ) -> std::io::Result<()> {
        use nmap_core::output::{grepable_header, normal_header, xml_header};
        let normal = normal_header(meta, pre);
        // The `-oN` file opens with the port warnings the terminal got on stderr.
        let mut file = String::new();
        for n in notes {
            file.push_str(n);
            file.push('\n');
        }
        file.push_str(&normal);
        self.each(
            &normal,
            &file,
            &xml_header(meta, pre),
            &grepable_header(meta),
        )
    }

    fn group(
        &mut self,
        group: &ScanResults,
        meta: &ScanMeta,
        services: Option<&ServiceTable>,
    ) -> std::io::Result<()> {
        use nmap_core::output::{grepable_group, normal_group, xml_group};
        let normal = normal_group(group, meta, services);
        self.each(
            &normal,
            &normal,
            &xml_group(group, meta, services),
            grepable_group(group, meta, services).as_bytes(),
        )
    }

    fn footer(
        &mut self,
        totals: &nmap_core::output::RunTotals,
        post: &[nmap_core::nse::results::ScriptOutput],
        meta: &ScanMeta,
        os_block: &str,
    ) -> std::io::Result<()> {
        use nmap_core::output::{grepable_footer, normal_footer, xml_footer};
        // The OS block follows "Nmap done", as it always has
        // (`nse-os-block-after-scripts`).
        let terminal = normal_footer(totals, post, meta, true) + os_block;
        let file = normal_footer(totals, post, meta, false) + os_block;
        self.each(
            &terminal,
            &file,
            &xml_footer(totals, post, meta),
            grepable_footer(totals, meta).as_bytes(),
        )
    }
}

/// What a run loads or decides once and every host group shares (M7 cutover
/// step b). nmap reads its data files once per run and, having found it cannot
/// send raw packets, does not try again for the next group.
#[derive(Default)]
struct RunOnce {
    /// `-S`.
    source: Option<IpAddr>,
    /// `-sV`'s probe database, parsed and compiled on first use. `None` inside
    /// when the file is missing: the warning is printed once.
    probes: std::cell::OnceCell<Option<(Arc<ProbeDb>, Arc<CompiledDb>)>>,
    /// `-sU`'s payloads, built from the probe file on first use.
    #[cfg(feature = "pcap")]
    udp: std::cell::OnceCell<nmap_core::payload::UdpPayloads>,
    /// `-O`'s fingerprint database, parsed on first use.
    #[cfg(feature = "pcap")]
    os_db: std::cell::OnceCell<Option<nmap_core::osdb::model::FingerPrintDb>>,
    /// Ports `-sV` left alone under `nmap-service-probes`' Exclude, over every
    /// group, reported once at the end.
    sv_excluded: std::cell::Cell<usize>,
    /// A raw scan fell back to a connect scan: later groups go straight to it,
    /// and the reason is not printed again.
    connect_fallback: std::cell::Cell<bool>,
    /// `-O` lacked privilege: later groups skip it without a second message.
    #[cfg(feature = "pcap")]
    os_denied: std::cell::Cell<bool>,
    /// `-O` cannot run in this build: said once.
    #[cfg(not(feature = "pcap"))]
    os_unavailable: std::cell::Cell<bool>,
}

impl RunOnce {
    /// Fall back to a connect scan, saying why the first time only. With a `-S` that
    /// it cannot be made from, the run ends: it would show the targets another address
    /// than the one asked for. [`may_connect`] has seen to the lack of privilege or of
    /// `pcap` before any output was opened, so this takes a raw scan that fails to
    /// start, and leaves the output files as `exit_if_capture_failed` does.
    fn fall_back(&self, why: &str) {
        if !self.connect_fallback.replace(true) {
            eprintln!("{why}");
            if !self.can_connect() {
                std::process::exit(1);
            }
        }
    }

    /// Whether connections can be made from `-S`, if it was given. Says so if not.
    fn can_connect(&self) -> bool {
        let Some(source) = self.source else {
            return true;
        };
        let checked = nmap_sys::net::check_source(source);
        if let Err(e) = &checked {
            eprintln!(
                "nmap-rs: cannot connect from {source} (-S): {e}. A connect scan, -sV and \
                 scripts need one of this machine's own addresses."
            );
        }
        checked.is_ok()
    }
}

/// Dispatch to the requested scan technique. The privileged raw scans fall back to a
/// connect scan when unavailable (no privilege, or a build without `pcap`).
// One over the limit with the run's shared state; see `flag_or_fallback`.
#[allow(clippy::too_many_arguments)]
async fn run_scan(
    once: &RunOnce,
    cfg: &RunConfig,
    ips: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    overrides: PacketOverrides,
) -> ScanResults {
    use nmap_core::classify::ScanType;
    match cfg.scan {
        // `-sL` sends nothing at all. C sets listscan + noportscan +
        // PINGTYPE_NONE (nmap.cc:1307), so the targets are expanded, reported
        // and that is the whole scan. Their liveness is `Unknown` rather than
        // `Down` because we never asked — see the renderers, and C's grepable
        // `Status: Unknown`.
        ScanKind::List => ScanResults {
            hosts: ips
                .iter()
                .map(|ip| nmap_core::model::Host::new(*ip, nmap_core::model::HostState::Unknown))
                .collect(),
            ..Default::default()
        },
        ScanKind::Connect => {
            let ccfg = connect_cfg(ports, template, params, max_par, once.source);
            connect_scan(ips, &ccfg).await
        }
        ScanKind::Syn => {
            syn_or_fallback(once, ips, ports, template, params, max_par, overrides).await
        }
        ScanKind::Udp => {
            udp_or_fallback(once, ips, ports, template, params, max_par, overrides).await
        }
        ScanKind::Ack => {
            flag_or_fallback(
                once,
                ips,
                ports,
                template,
                params,
                max_par,
                ScanType::Ack,
                overrides,
            )
            .await
        }
        ScanKind::Window => {
            flag_or_fallback(
                once,
                ips,
                ports,
                template,
                params,
                max_par,
                ScanType::Window,
                overrides,
            )
            .await
        }
        ScanKind::Maimon => {
            flag_or_fallback(
                once,
                ips,
                ports,
                template,
                params,
                max_par,
                ScanType::Maimon,
                overrides,
            )
            .await
        }
        ScanKind::Fin => {
            flag_or_fallback(
                once,
                ips,
                ports,
                template,
                params,
                max_par,
                ScanType::Fin,
                overrides,
            )
            .await
        }
        ScanKind::Null => {
            flag_or_fallback(
                once,
                ips,
                ports,
                template,
                params,
                max_par,
                ScanType::Null,
                overrides,
            )
            .await
        }
        ScanKind::Xmas => {
            flag_or_fallback(
                once,
                ips,
                ports,
                template,
                params,
                max_par,
                ScanType::Xmas,
                overrides,
            )
            .await
        }
    }
}

/// Assemble a connect-scan config from the resolved ports and timing.
fn connect_cfg(
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    source: Option<IpAddr>,
) -> ConnectScanConfig {
    ConnectScanConfig {
        ports: ports.to_vec(),
        template,
        // Passed in already resolved (template + the explicit knobs). The
        // engine used to re-derive this from the template alone, which
        // silently dropped --max-rtt-timeout, --max-retries and --scan-delay.
        params,
        source,
        max_parallelism: max_par,
    }
}

/// A capture that failed mid-scan ends the run, as 7.94's `netutil_fatal` does
/// (`read_reply_pcap`, `netutil.cc:3337`): the failing group is not reported and no
/// other scan is tried, since what the capture did not deliver says nothing about the
/// targets. Earlier groups are already on the terminal and in the output files, which
/// are left without their closing lines, as 7.94's are. Every other raw-scan error is
/// a setup failure, which falls back.
#[cfg(feature = "pcap")]
fn exit_if_capture_failed(e: &std::io::Error) {
    if nmap_sys::capture::is_capture_failure(e) {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        eprintln!("nmap-rs: {e}");
        std::process::exit(1);
    }
}

/// Run a `-sS` SYN scan, falling back to a connect scan on missing privilege or setup
/// failure (built with `pcap`).
#[cfg(feature = "pcap")]
#[allow(clippy::too_many_arguments)]
async fn syn_or_fallback(
    once: &RunOnce,
    ips: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    overrides: PacketOverrides,
) -> ScanResults {
    let ccfg = connect_cfg(ports, template, params, max_par, once.source);
    let connect = || connect_scan(ips, &ccfg);
    if once.connect_fallback.get() {
        return connect().await;
    }
    match nmap_sys::synscan::syn_scan_targets(ips, ports, template, params, max_par, overrides)
        .await
    {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            once.fall_back(
                "nmap-rs: -sS requires root/CAP_NET_RAW; falling back to a connect scan (-sT)",
            );
            connect().await
        }
        Err(e) => {
            exit_if_capture_failed(&e);
            once.fall_back(&format!(
                "nmap-rs: -sS setup failed ({e}); falling back to a connect scan (-sT)"
            ));
            connect().await
        }
    }
}

/// Without the `pcap` feature there is no raw-scan backend; `-sS` runs a connect scan.
#[cfg(not(feature = "pcap"))]
#[allow(clippy::too_many_arguments)]
async fn syn_or_fallback(
    once: &RunOnce,
    ips: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    // Signature parity with the pcap build; nothing here sends packets.
    _overrides: PacketOverrides,
) -> ScanResults {
    once.fall_back(
        "nmap-rs: this build lacks raw-scan support (rebuild with --features pcap); running a connect scan (-sT)",
    );
    connect_scan(
        ips,
        &connect_cfg(ports, template, params, max_par, once.source),
    )
    .await
}

/// Run a `-sU` UDP scan, falling back to a connect scan on missing privilege or setup
/// failure (built with `pcap`). A UDP scan reports UDP ports; the connect fallback can
/// only report TCP, so the fallback is a genuine degradation (noted to the user).
#[cfg(feature = "pcap")]
#[allow(clippy::too_many_arguments)]
async fn udp_or_fallback(
    once: &RunOnce,
    ips: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    overrides: PacketOverrides,
) -> ScanResults {
    let ccfg = connect_cfg(ports, template, params, max_par, once.source);
    let connect = || connect_scan(ips, &ccfg);
    if once.connect_fallback.get() {
        return connect().await;
    }
    match nmap_sys::udpscan::udp_scan_targets(
        ips,
        ports,
        template,
        params,
        max_par,
        once.udp.get_or_init(udp_payloads).clone(),
        overrides,
    )
    .await
    {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            once.fall_back(
                "nmap-rs: -sU requires root/CAP_NET_RAW; falling back to a TCP connect scan (-sT)",
            );
            connect().await
        }
        Err(e) => {
            exit_if_capture_failed(&e);
            once.fall_back(&format!(
                "nmap-rs: -sU setup failed ({e}); falling back to a TCP connect scan (-sT)"
            ));
            connect().await
        }
    }
}

/// Build the UDP probe-payload table from `nmap-service-probes` (nmap derives its
/// payloads from the same file rather than shipping a separate payload DB).
///
/// Degrades gracefully: if the file is missing or unreadable the scan proceeds with bare
/// datagrams — more ports read `open|filtered`, but the scan still runs. C nmap
/// `fatal()`s when it cannot load this file, even for `-sU`; refusing to scan over an
/// absent *optional* data file is a worse outcome than scanning with less detection.
#[cfg(feature = "pcap")]
fn udp_payloads() -> nmap_core::payload::UdpPayloads {
    use nmap_core::payload::{UdpPayloads, MAX_PAYLOADS_PER_PORT};

    let Some(text) = load_probe_db_text() else {
        eprintln!(
            "nmap-rs: nmap-service-probes not found; -sU will send bare datagrams \
             (more ports will read open|filtered)"
        );
        return UdpPayloads::empty();
    };
    let payloads = UdpPayloads::from_probe_db(&ProbeDb::parse(&text));
    for &port in payloads.capped_ports() {
        nmap_core::verbose!(
            1,
            "UDP port {} has more payloads than the {} limit; extras dropped",
            port,
            MAX_PAYLOADS_PER_PORT
        );
    }
    nmap_core::verbose!(
        2,
        "loaded UDP payloads for {} ports",
        payloads.ports_with_payloads()
    );
    payloads
}

/// Without the `pcap` feature there is no raw-scan backend; `-sU` runs a connect scan.
#[cfg(not(feature = "pcap"))]
#[allow(clippy::too_many_arguments)]
async fn udp_or_fallback(
    once: &RunOnce,
    ips: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    // Signature parity with the pcap build; nothing here sends packets.
    _overrides: PacketOverrides,
) -> ScanResults {
    once.fall_back(
        "nmap-rs: this build lacks raw-scan support (rebuild with --features pcap); running a TCP connect scan (-sT)",
    );
    connect_scan(
        ips,
        &connect_cfg(ports, template, params, max_par, once.source),
    )
    .await
}

/// Run a stateless TCP flag scan (`-sA`/`-sW`/`-sM`/`-sF`/`-sN`/`-sX`), falling back to
/// a connect scan on missing privilege or setup failure (built with `pcap`).
// One argument over the limit since the resolved `TimingParams` joined the
// template. Grouping them into a struct would only move the same fields behind
// a name that no other call site wants.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "pcap")]
async fn flag_or_fallback(
    once: &RunOnce,
    ips: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    scan: nmap_core::classify::ScanType,
    overrides: PacketOverrides,
) -> ScanResults {
    let ccfg = connect_cfg(ports, template, params, max_par, once.source);
    let connect = || connect_scan(ips, &ccfg);
    if once.connect_fallback.get() {
        return connect().await;
    }
    match nmap_sys::flagscan::flag_scan_targets(
        scan, ips, ports, template, params, max_par, overrides,
    )
    .await
    {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            once.fall_back(
                "nmap-rs: this scan requires root/CAP_NET_RAW; falling back to a connect scan (-sT)",
            );
            connect().await
        }
        Err(e) => {
            exit_if_capture_failed(&e);
            once.fall_back(&format!(
                "nmap-rs: raw scan setup failed ({e}); falling back to a connect scan (-sT)"
            ));
            connect().await
        }
    }
}

/// Without the `pcap` feature there is no raw-scan backend; the flag scans run a connect scan.
#[cfg(not(feature = "pcap"))]
#[allow(clippy::too_many_arguments)]
async fn flag_or_fallback(
    once: &RunOnce,
    ips: &[IpAddr],
    ports: &[u16],
    template: TimingTemplate,
    params: TimingParams,
    max_par: usize,
    _scan: nmap_core::classify::ScanType,
    // Signature parity with the pcap build; nothing here sends packets.
    _overrides: PacketOverrides,
) -> ScanResults {
    once.fall_back(
        "nmap-rs: this build lacks raw-scan support (rebuild with --features pcap); running a TCP connect scan (-sT)",
    );
    connect_scan(
        ips,
        &connect_cfg(ports, template, params, max_par, once.source),
    )
    .await
}

/// Run `-sV` over every open TCP port and merge the results back into `results`.
/// Degrades gracefully: if the probe DB can't be found or parses to nothing, the
/// scan proceeds without version info (a warning, never a failure).
/// `-O`: run the fingerprint battery against each up host and report what it found.
///
/// Needs a raw socket and a live capture, so a build without `pcap` or a run without
/// privilege says so plainly rather than printing nothing — silence would leave the user
/// unable to tell an unidentifiable host from a build that cannot look.
#[cfg(feature = "pcap")]
async fn run_os_detection(once: &RunOnce, cfg: &RunConfig, results: &mut ScanResults) -> String {
    use nmap_core::osdb::model::{merge_tests, FingerPrintDb};
    use nmap_core::osscan::{
        attribute_distance, render, submission_reason, HostFacts, Report, SubmissionInputs,
    };

    let mut out = String::new();
    if once.os_denied.get() {
        return out;
    }
    let db = once.os_db.get_or_init(|| {
        let Some(db_text) = load_os_db() else {
            eprintln!("nmap-rs: -O requires nmap-os-db; skipping OS detection");
            return None;
        };
        let db = FingerPrintDb::parse(&db_text);
        if db.prints.is_empty() {
            eprintln!("nmap-rs: nmap-os-db has no usable fingerprints; skipping OS detection");
            return None;
        }
        Some(db)
    });
    let Some(db) = db else {
        return out;
    };

    let known = cfg.os_submission_inputs();

    for host in &mut results.hosts {
        if host.state != HostState::Up {
            continue;
        }
        let v4 = match host.address {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => {
                // IPv6 OS detection is a different engine end to end: a different probe
                // battery, a different feature vector, and a trained classifier rather
                // than a fingerprint database.
                let source = match once.source {
                    Some(IpAddr::V6(s)) => Some(s),
                    _ => None,
                };
                out.push_str(&run_os_detection6(cfg, &*host, v6, source).await);
                continue;
            }
        };

        let has_open = host.ports.iter().any(|p| p.state == PortState::Open);
        let has_closed = host.ports.iter().any(|p| p.state == PortState::Closed);
        // nmap's own precondition: without one open and one closed TCP port most of the
        // fingerprint's signal is missing.
        if cfg.osscan_limit && !(has_open && has_closed) {
            eprintln!(
                "nmap-rs: skipping OS detection for {} (--osscan-limit: needs an open and a closed TCP port)",
                host.address
            );
            continue;
        }

        let facts = HostFacts {
            is_localhost: nmap_sys::route::is_localhost(v4),
            has_mac_address: false,
        };
        let outcome = nmap_sys::osscan::os_scan_host(
            v4,
            &host.ports,
            db,
            nmap_sys::osscan::OsScanRules {
                max_tries: cfg.max_os_tries.unwrap_or(nmap_sys::osscan::MAX_OS_TRIES),
                submission: known,
                timing: cfg.timing_params(),
                rtt: host.rtt,
                host: facts,
                ttl: cfg.ttl,
                source: match once.source {
                    Some(IpAddr::V4(s)) => Some(s),
                    _ => None,
                },
            },
        )
        .await;
        let (result, selected) = match outcome {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("nmap-rs: -O requires root/CAP_NET_RAW; skipping OS detection");
                once.os_denied.set(true);
                return out;
            }
            Err(e) => {
                eprintln!("nmap-rs: -O setup failed for {} ({e})", host.address);
                continue;
            }
        };

        let Some(matches) = result.best_matches() else {
            eprintln!("nmap-rs: -O produced no result for {}", host.address);
            continue;
        };

        let reason = submission_reason(&SubmissionInputs {
            incomplete: !result.unsent.is_empty(),
            ..result.submission
        });

        // The last round's, as in the C, and so the one `reason` speaks of.
        let distance = attribute_distance(facts, result.submission.distance);

        // The last round's, too.
        let seq = result.last_seq().cloned().unwrap_or_default();

        // `Uptime guess:` — the C recomputes the elapsed time at print time rather than
        // reusing the derived uptime, and omits the `(since ...)` clause when it cannot
        // format the boot time. Both are reproduced here; formatting needs a clock and a
        // calendar, which is why `core` takes them as data.
        let uptime = result.last_uptime().and_then(|u| {
            if u.lastboot == 0 {
                return None;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|d| i64::try_from(d.as_secs()).ok())?;
            Some(nmap_core::osscan::UptimeLine {
                // Clock skew or a clamped boot time can put `lastboot` ahead of now; a
                // negative age would render as a nonsense negative day count.
                seconds: f64::from(
                    i32::try_from(now.saturating_sub(u.lastboot).max(0)).unwrap_or(i32::MAX),
                ),
                since: nmap_core::osscan::format_boot_time(u.lastboot),
            })
        });

        let report = Report {
            matches,
            fingerprints: result.fingerprints(),
            submission_reason: reason.as_deref(),
            distance,
            seq: &seq,
            uptime,
            open_tcp_port: selected.open_tcp,
            closed_tcp_port: selected.closed_tcp,
            osscan_guess: cfg.osscan_guess,
            reliable: has_open && has_closed,
            verbose: cfg.verbose > 0,
            // `-d` or `-vv`: show the raw observation even when it is unfit to submit.
            // Asking to see it is not the same as being invited to send it in.
            always_show_fingerprint: cfg.debugging > 0 || cfg.verbose > 1,
            debugging: cfg.debugging > 0,
        };
        let text = render(&report);

        // The same facts, in the shape the XML and grepable renderers need. Built from
        // the *same* values the text just used, so the three outputs cannot disagree.
        host.os = Some(nmap_core::osscan::HostOsReport {
            open_tcp_port: selected.open_tcp,
            closed_tcp_port: selected.closed_tcp,
            closed_udp_port: selected.closed_udp,
            matches: nmap_core::osscan::listed_guesses(matches, cfg.debugging > 0)
                .into_iter()
                .map(|m| {
                    let record = db.prints.get(m.index);
                    nmap_core::osscan::OsMatchReport {
                        name: m.os_name.clone(),
                        // The C's `(int)(accuracy * 100)` — a C cast, so it TRUNCATES
                        // rather than rounds. Clamped first so a non-finite or
                        // out-of-range accuracy cannot produce an undefined cast.
                        #[allow(
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss,
                            reason = "truncation is the C's behaviour and the value is \
                                      clamped to 0..=100 immediately above"
                        )]
                        accuracy_pct: (m.accuracy * 100.0).clamp(0.0, 100.0) as u32,
                        line: record.map_or(0, |r| r.line),
                        classes: record.map(|r| r.classes.clone()).unwrap_or_default(),
                    }
                })
                .collect(),
            // The C writes <osfingerprint> "any time it would be printed to any other
            // output format", so the condition is literally "did the text include it".
            // Asking that directly — rather than sniffing for a header string, which
            // this renderer does not emit and which would have made this silently
            // always-false — keeps the two in step however the text branches change.
            fingerprint: {
                let fp = merge_tests(report.fingerprints.iter().copied());
                (!fp.is_empty() && text.contains(&fp)).then_some(fp)
            },
            uptime: report
                .uptime
                .as_ref()
                .map(|u| nmap_core::osscan::UptimeReport {
                    // The C emits `%.0f`, which ROUNDS — it does not truncate the
                    // way a cast would, so `.round()` comes first. Clamped so a wild
                    // value cannot make the conversion undefined.
                    #[allow(
                        clippy::cast_possible_truncation,
                        reason = "clamped to i32 range immediately above, so the i64 \
                                  conversion is exact"
                    )]
                    seconds: u
                        .seconds
                        .round()
                        .clamp(f64::from(i32::MIN), f64::from(i32::MAX))
                        as i64,
                    lastboot: u.since.clone(),
                }),
            distance: distance.hops.map(i32::from),
            seq: seq.clone(),
        });

        out.push_str(&text);
    }
    out
}

/// IPv6 OS detection for one host — the `-6 -O` branch.
///
/// Unlike IPv4 this is a classifier, not a database lookup: the battery is scored into a
/// 695-feature vector and run through nmap's trained model, so the output is the model's
/// ranked guesses rather than a fingerprint match.
#[cfg(feature = "pcap")]
async fn run_os_detection6(
    cfg: &RunConfig,
    host: &nmap_core::model::Host,
    v6: std::net::Ipv6Addr,
    source: Option<std::net::Ipv6Addr>,
) -> String {
    use nmap_core::fpmodel::FpModel;

    let mut out = String::new();
    let model = match FpModel::load() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("nmap-rs: -6 -O needs the IPv6 fingerprint model ({e:?}); skipping {v6}");
            return out;
        }
    };

    let outcome = nmap_sys::fpengine::os_scan_host6(v6, &host.ports, &model, cfg.ttl, source).await;
    let (observation, results, _params) = match outcome {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("nmap-rs: -6 -O requires root/CAP_NET_RAW; skipping {v6}");
            return out;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
            // No route, or the next hop never answered a neighbor solicitation. Without
            // its MAC no IPv6 probe can be framed — there is no L3 fallback on Linux.
            eprintln!("nmap-rs: -6 -O cannot reach {v6} ({e}); skipping");
            return out;
        }
        Err(e) => {
            eprintln!("nmap-rs: -6 -O setup failed for {v6} ({e})");
            return out;
        }
    };

    if results.matches.is_empty() {
        out.push_str("No OS matches for host (IPv6)\n");
    } else {
        out.push_str("OS guesses (IPv6):\n");
        for m in &results.matches {
            let pct = m.accuracy * 100.0;
            out.push_str(&format!("  {} ({pct:.0}%)\n", m.os_name));
        }
    }
    if cfg.debugging > 0 || cfg.verbose > 1 {
        // The verdict as 7.94 reaches it (`classify`, FPEngine.cc) and prints it
        // (`printosscanoutput`): a single class within 90% of the top, and below
        // the novelty threshold, is "OS details"; anything else "No OS matches".
        // The on-the-wire differential compares it.
        let verdict = match (results.success, results.matches.first()) {
            (true, Some(m)) => format!("OS details: {}", m.os_name),
            _ => "No OS matches for host".to_string(),
        };
        out.push_str(&format!("IPv6 verdict: {verdict}\n"));
        out.push_str(&format!(
            "IPv6 observation: distance {} ({:?})\n",
            observation.distance, observation.distance_method
        ));
    }
    out
}

/// Without the `pcap` feature there is no capture backend, so `-O` cannot run.
#[cfg(not(feature = "pcap"))]
fn run_os_detection(once: &RunOnce, _cfg: &RunConfig, _results: &mut ScanResults) -> String {
    // Said once per run, not once per host group.
    if !once.os_unavailable.replace(true) {
        eprintln!(
            "nmap-rs: -O requires a --features pcap build with raw-socket privilege; skipping OS detection"
        );
    }
    String::new()
}

async fn run_service_version(
    once: &RunOnce,
    cfg: &RunConfig,
    results: &mut ScanResults,
    services: Option<&ServiceTable>,
) {
    let loaded = once.probes.get_or_init(|| {
        let Some(db_text) = load_probe_db_text() else {
            eprintln!(
                "nmap-rs: -sV requested but nmap-service-probes not found; skipping version scan"
            );
            return None;
        };
        let db = ProbeDb::parse(&db_text);
        for w in db.warnings.iter().take(3) {
            nmap_core::verbose!(1, "nmap-service-probes line {}: {}", w.line, w.message);
        }
        let compiled = Arc::new(CompiledDb::compile(&db));
        Some((Arc::new(db), compiled))
    });
    let Some((db, compiled)) = loaded.as_ref().map(|(d, c)| (Arc::clone(d), Arc::clone(c))) else {
        return;
    };

    // Gather open TCP ports per host, in the host order `service_scan` expects,
    // minus the ports `nmap-service-probes` tells us not to probe.
    //
    // The probe file opens with `Exclude T:9100-9107` — the JetDirect printer
    // ports, where a version probe is not a read but a *print job*. C honours it
    // (`service_scan.cc:1447`), and `--allports` is the flag that overrides it.
    //
    // This port parsed the directive from M3 on, unit-tested it
    // (`probedb::is_excluded(9100, Tcp)`), and then called it from nowhere. So
    // `-sV` here behaved exactly like C's `-sV --allports`:
    //
    //     $ nmap    -sV -Pn -n -p 9100 127.0.0.1   ->  9100/tcp open  jetdirect?
    //     $ nmap-rs -sV -Pn -n -p 9100 127.0.0.1   ->  9100/tcp open  tcpwrapped
    //
    // `tcpwrapped` is a *probe result*: proof the probes went out. A test that
    // asserts the parser and never the behaviour is the shape of LESSONS #027,
    // and this is the sharpest instance of it in the port so far.
    let mut skipped_excluded = 0usize;
    let open: Vec<(IpAddr, Vec<u16>)> = results
        .hosts
        .iter()
        .map(|h| {
            let ports = h
                .ports
                .iter()
                .filter(|p| p.state == PortState::Open && p.protocol == nmap_core::Protocol::Tcp)
                .filter(|p| {
                    if cfg.allports || !db.is_excluded(p.number, nmap_core::Protocol::Tcp) {
                        return true;
                    }
                    skipped_excluded = skipped_excluded.saturating_add(1);
                    false
                })
                .map(|p| p.number)
                .collect();
            (h.address, ports)
        })
        .collect();
    // Counted over the run and reported once, after the last group.
    once.sv_excluded
        .set(once.sv_excluded.get().saturating_add(skipped_excluded));
    if open.iter().all(|(_, ports)| ports.is_empty()) {
        return; // nothing open to probe
    }

    // The C's fingerprint header carries NMAP_VERSION, NMAP_PLATFORM and the local
    // month/day from `localtime()`. `core::servicefp` reads none of that itself --
    // that purity is what lets its differential be byte-exact -- so the boundary
    // supplies it here. UTC rather than local time, matching `-O`'s boot-time line
    // (ledgered `uptime-boot-time-in-utc`): one convention across the port, and no
    // timezone-database dependency for two integers.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (month, day) = nmap_core::osscan::civil_from_epoch(i64::try_from(now_secs).unwrap_or(0))
        .map_or((0, 0), |(_, m, d, ..)| {
            (i32::try_from(m).unwrap_or(0), i32::try_from(d).unwrap_or(0))
        });

    let sv_cfg = ServiceScanConfig {
        intensity: cfg.version_intensity,
        source: once.source,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        header_month: month,
        header_day: day,
        header_time: i32::try_from(now_secs & 0x7fff_ffff).unwrap_or(0),
        ..ServiceScanConfig::default()
    };
    let host_versions = service_scan(&open, db, compiled, &sv_cfg).await;

    // Merge each per-port result into the matching port's ServiceInfo.
    for hv in &host_versions {
        let Some(host) = results.hosts.iter_mut().find(|h| h.address == hv.ip) else {
            continue;
        };
        for pv in &hv.ports {
            if let Some(port) = host.ports.iter_mut().find(|p| p.number == pv.port) {
                port.service = merge_version(&port.service, &pv.result, || {
                    services.and_then(|t| t.stored_name(port.number, port.protocol))
                });
            }
        }
    }
}

/// Fold a `-sV` [`VersionResult`] into a port's [`ServiceInfo`], converting the
/// byte-faithful version fields to display strings (non-printables escaped as the
/// C's `\xNN`), as `PortList::setServiceProbeResults` records them
/// (`portlist.cc:309-345`):
///
/// - a hard match: `method="probed"`, `conf=10`;
/// - a soft match or tcpwrapped: `method="probed"`, `conf=8`;
/// - nothing matched: the table's name (`table_name`, which is `s_name`: none
///   for a port `nmap-services` names `unknown` or does not list),
///   `method="table"`, `conf=3`. Scripts see that name, `service_dtype`
///   "table" and confidence 3, as 7.94's do.
fn merge_version<'a>(
    existing: &ServiceInfo,
    r: &VersionResult,
    table_name: impl FnOnce() -> Option<&'a str>,
) -> ServiceInfo {
    let mut svc = existing.clone();
    if let Some(name) = &r.service {
        svc.name = Some(name.clone()); // the probed name overrides the table guess
    }
    let esc = |b: &Option<Vec<u8>>| b.as_ref().map(|v| printable_escape(v));
    svc.product = esc(&r.product);
    svc.version = esc(&r.version);
    svc.extra_info = esc(&r.info);
    svc.ostype = esc(&r.ostype);
    svc.devicetype = esc(&r.devicetype);
    svc.hostname = esc(&r.hostname);
    svc.cpe = r.cpe.iter().map(|c| printable_escape(c)).collect();
    // Carried through verbatim: the builder already escaped it, and re-escaping
    // would double every backslash the transcript legitimately contains.
    svc.fingerprint = r.fingerprint.clone();
    match r.resolution {
        nmap_core::Resolution::HardMatched => {
            svc.method = Some("probed".into());
            svc.conf = Some(10);
        }
        _ if r.service.is_some() => {
            // Soft match / tcpwrapped: name known, no hard version.
            svc.method = Some("probed".into());
            svc.conf = Some(8);
        }
        _ => {
            // PROBESTATE_FINISHED_NOMATCH: "Just look up the service name".
            svc.name = table_name().map(str::to_owned);
            svc.method = Some("table".into());
            svc.conf = Some(3);
        }
    }
    svc
}

/// nmap's display escaping for a service field: keep printable ASCII (incl. space)
/// verbatim, render everything else as `\xNN`. Bounds the string to a sane length
/// so a hostile banner can't blow up the terminal.
fn printable_escape(bytes: &[u8]) -> String {
    const MAX: usize = 256;
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes.iter().take(MAX) {
        if b == b'\\' {
            out.push_str("\\\\");
        } else if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    if bytes.len() > MAX {
        out.push_str("...");
    }
    out
}

fn print_usage() {
    println!(
        "Usage: nmap-rs [-sT|-sS|-sU|-sA|-sW|-sM|-sF|-sN|-sX] [-sV [...]]\n              [-p <ports>] [-6] [-Pn] [-oN|-oX|-oG <file|->] [-v|-d] <target...>"
    );
    println!("  Scan types: -sT connect (default) | -sS SYN | -sU UDP | -sA ACK | -sW Window");
    println!("              | -sM Maimon | -sF FIN | -sN Null | -sX Xmas. The raw scans need");
    println!("              root + a --features pcap build; they fall back to -sT otherwise.");
    println!("  Plus -sV service/version detection and -O OS detection");
    println!("       (--osscan-guess to report near matches, --osscan-limit to skip");
    println!("        hosts without both an open and a closed port; -A implies -sV -O).");
}

/// Choose the TCP ports to scan — this port's `gettoppts` (`services.cc:390`).
///
/// The shape is C's, and the order of the three steps is what makes it correct:
///
///   1. **Candidates.** `-p` names them explicitly; otherwise every port is a
///      candidate.
///   2. **`--exclude-ports` removes from the candidates FIRST**, before the top-N
///      cut. C is explicit about this — "the specified ports are excluded first
///      and only then are the top N ports taken" — and the order is observable:
///      excluding afterwards would return fewer than N ports, while excluding
///      first backfills with the next most common ones. Getting it backwards
///      silently scans less than asked, which is the quieter failure but still
///      the scanner not doing what it was told.
///   3. **The level.** `>= 1` is a count, `(0, 1)` is a minimum ratio, absent is
///      1000 (or 100 under `-F`).
///
/// With `-p` and no explicit level, the port list is used as given and no
/// top-ports cut happens at all (`services.cc:416`).
fn select_ports(
    cfg: &RunConfig,
    services: Option<&ServiceTable>,
) -> Result<Vec<u16>, nmap_core::PortSpecError> {
    // The scan's own protocol's list: `-sU` scans the UDP ports of `-p` and
    // the top UDP ports, as nmap does, not the TCP ones.
    let proto = scan_protocol(cfg.scan);
    let pick = |l: nmap_core::ports::PortList| match proto {
        nmap_core::Protocol::Udp => l.udp,
        _ => l.tcp,
    };
    // The candidate set, before any top-N cut.
    let explicit: Option<Vec<u16>> = match &cfg.port_spec {
        Some(spec) => Some(pick(parse_port_spec(spec, services)?)),
        None => None,
    };

    // `--exclude-ports` applies to the candidates, whatever they are.
    let excluded: Option<Vec<u16>> = match &cfg.exclude_ports {
        Some(spec) => Some(pick(parse_port_spec(spec, services)?)),
        None => None,
    };
    let keep = |p: &u16| excluded.as_ref().is_none_or(|ex| !ex.contains(p));

    let Some(table) = services else {
        // No nmap-services: fall back to the historical 1-1024 sweep, which is
        // what C does for an old-style file without ratios (`services.cc:410`).
        let base: Vec<u16> = explicit.unwrap_or_else(|| (1u16..=1024).collect());
        return Ok(base.into_iter().filter(keep).collect());
    };

    // `-p` with no --top-ports/--port-ratio: use the list as given.
    if cfg.top_port_level.is_none() && !cfg.fast_scan {
        if let Some(list) = explicit {
            return Ok(list.into_iter().filter(keep).collect());
        }
    }

    let level = cfg.top_port_level.unwrap_or(if cfg.fast_scan {
        100.0
    } else {
        f64::from(u32::try_from(DEFAULT_TOP_PORTS).unwrap_or(1000))
    });

    // A ratio (0, 1) selects by frequency; 1 or more is a count.
    let ranked: Vec<u16> = if level < 1.0 {
        table.ports_above_ratio(proto, level)
    } else {
        // Take the whole ranking and cut after filtering, so that an excluded
        // port does not consume one of the N slots -- step 2 above.
        table.top_ports(proto, usize::MAX)
    };

    let mut out: Vec<u16> = ranked
        .into_iter()
        .filter(|p| explicit.as_ref().is_none_or(|list| list.contains(p)))
        .filter(keep)
        .collect();
    if level >= 1.0 {
        // Bounded above by the 65536 check the CLI already made, and `level`
        // is integral here because `--top-ports` rejects a non-integral value.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let n = usize::try_from(level as u64).unwrap_or(usize::MAX);
        out.truncate(n);
    }
    out.sort_unstable();
    if out.is_empty() && explicit.is_none() && cfg.exclude_ports.is_none() {
        return Ok((1u16..=1024).collect());
    }
    Ok(out)
}

/// The protocol a scan kind's ports come from: `-sU` is nmap's only UDP scan
/// type (`UDPScan()`); every other port scan here is a TCP one (`TCPScan()`).
fn scan_protocol(kind: ScanKind) -> nmap_core::Protocol {
    match kind {
        ScanKind::Udp => nmap_core::Protocol::Udp,
        _ => nmap_core::Protocol::Tcp,
    }
}

/// The warnings nmap gives about the port list before it scans, in its
/// order: a protocol prefix in `-p` whose scan type was not requested
/// (`nmap.cc:1596-1618`), then a requested scan type left with no ports
/// (`nmap.cc:1711-1716`). nmap writes them with `error()`, to standard error
/// and to the normal output file. `P:` is refused before this, and no scan
/// here is an SCTP one, so `S:` always warns.
fn port_warnings(cfg: &RunConfig, ports: &[u16]) -> Vec<String> {
    if cfg.scan == ScanKind::List {
        return Vec::new();
    }
    let udp = scan_protocol(cfg.scan) == nmap_core::Protocol::Udp;
    let mut out = Vec::new();
    if let Some(spec) = &cfg.port_spec {
        let b = spec.as_bytes();
        for (i, &c) in b.iter().enumerate() {
            if b.get(i.saturating_add(1)) != Some(&b':') {
                continue;
            }
            let msg = match c {
                b'T' if udp => {
                    "WARNING: Your ports include \"T:\" but you haven't specified any TCP scan type."
                }
                b'U' if !udp => {
                    "WARNING: Your ports include \"U:\" but you haven't specified UDP scan with -sU."
                }
                b'S' => {
                    "WARNING: Your ports include \"S:\" but you haven't specified any SCTP scan type."
                }
                _ => continue,
            };
            out.push(msg.to_string());
        }
    }
    if ports.is_empty() {
        out.push(
            if udp {
                "WARNING: UDP scan was requested, but no udp ports were specified.  Skipping this scan type."
            } else {
                "WARNING: a TCP scan type was requested, but no tcp ports were specified.  Skipping this scan type."
            }
            .to_string(),
        );
    }
    out
}

/// Build the IP-layer overrides (`--ttl`, `--badsum`, `-S`) from the parsed
/// options.
///
/// Only `-S` can fail, and it fails rather than falling back: an operator who
/// asked to send from a particular address and silently got the routed one has
/// been told something untrue about their own traffic. C resolves this argument
/// through `resolve()` in the scan's family (`nmap.cc:1463`), so a hostname
/// works there; here it must be a literal of that family (IPv6 with `-6`),
/// which is a narrow divergence recorded in `DIVERGENCES.md`.
fn packet_overrides(cfg: &RunConfig) -> Result<PacketOverrides, String> {
    let (mut spoof_src, mut spoof_src6) = (None, None);
    if let Some(a) = &cfg.spoof_source {
        let family = if cfg.ipv6 { "IPv6" } else { "IPv4" };
        let refuse =
            || format!("-S expects an {family} address, got \"{a}\" (names are not resolved here)");
        if cfg.ipv6 {
            let ip = a
                .trim()
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| refuse())?;
            spoof_src6 = Some(ip.octets());
        } else {
            let ip = a
                .trim()
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| refuse())?;
            spoof_src = Some(ip.octets());
        }
    }
    Ok(PacketOverrides {
        ttl: cfg.ttl,
        bad_sum: cfg.bad_sum,
        spoof_src,
        spoof_src6,
    })
}

/// Read an `--excludefile` list into host specifications, whole: an exclusion
/// must be known before the first target is drawn.
///
/// `-` is a file name here, not stdin: 7.94 `fopen`s the name as given
/// (`nmap.cc:1752`), so `--excludefile -` reads a file called `-`. Any read
/// failure is an error
/// the caller must refuse on: C `pfatal`s here, and the safe direction is the
/// same one — an exclusion list we could not read must never become "exclude
/// nothing".
fn read_host_list(path: &str) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(arg_path(path)).map_err(|e| e.to_string())?;
    match host_specs(&bytes) {
        Ok(specs) => Ok(specs.into_iter().map(str::to_string).collect()),
        Err(e) => Err(e.to_string()),
    }
}

/// Open a `-iL` list, to be read as targets are drawn (`targets::prepare`), as
/// 7.94 reads it (`grab_next_host_spec`). `-` means stdin. A read failure part
/// way is an error the run refuses on, as one at the start is: a target list
/// we could not read is not a shorter list.
fn open_host_list(
    path: &str,
) -> Result<nmap_core::HostSpecReader<Box<dyn std::io::BufRead>>, String> {
    let reader: Box<dyn std::io::BufRead> = if path == "-" {
        Box::new(std::io::BufReader::new(std::io::stdin()))
    } else {
        Box::new(std::io::BufReader::new(
            std::fs::File::open(arg_path(path)).map_err(|e| e.to_string())?,
        ))
    };
    Ok(nmap_core::HostSpecReader::new(reader))
}

/// [`open_host_list`] for `-iL`, whose failure is said in these words.
fn open_input_file(
    path: &str,
) -> Result<nmap_core::HostSpecReader<Box<dyn std::io::BufRead>>, String> {
    open_host_list(path).map_err(|e| format!("failed to read input file \"{path}\": {e}"))
}

/// Build the exclusion set from `--exclude` and `--excludefile` combined.
///
/// Every failure path refuses, and that is the whole point of this function.
/// An exclusion is the operator saying "not this host"; if we cannot parse it,
/// cannot read it, or cannot resolve it, the only safe answer is to stop. The
/// alternative — carrying on with a partial exclusion set — scans exactly the
/// host the operator took an explicit step to protect, which is the failure
/// M7.0 found and this milestone exists to close.
async fn build_excludes(cfg: &RunConfig) -> Result<ExcludeSet, String> {
    let mut set = ExcludeSet::new();
    let mut pending_names: Vec<(String, Option<u32>)> = Vec::new();

    let bad = |spec: &str, e: TargetParseError| match e {
        // The C's words (`nbase_addrset.c:650`).
        TargetParseError::IllegalNetmask => format!(
            "Illegal netmask in \"{spec}\". Must be between 0 and 32, or 128 for an IPv6 address."
        ),
        e => format!("bad exclusion \"{spec}\": {e:?}"),
    };
    let add = |set: &mut ExcludeSet, spec: &str, names: &mut Vec<_>| -> Result<(), String> {
        match set.add(spec, cfg.ipv6) {
            Ok(Added::Numeric) => Ok(()),
            Ok(Added::NeedsResolution { name, netmask_bits }) => {
                names.push((name, netmask_bits));
                Ok(())
            }
            Err(e) => Err(bad(spec, e)),
        }
    };

    if let Some(spec) = &cfg.exclude {
        for one in exclude_specs(spec) {
            add(&mut set, one, &mut pending_names)?;
        }
    }
    if let Some(path) = &cfg.exclude_file {
        let specs = read_host_list(path)
            .map_err(|e| format!("failed to read exclude file \"{path}\": {e}"))?;
        for one in &specs {
            add(&mut set, one, &mut pending_names)?;
        }
    }

    // A named exclusion has to become addresses before it can exclude anything.
    // C resolves these too (`load_exclude_file` runs them through
    // `nmap_mass_dns`). A name we cannot resolve is an error, not a warning.
    //
    // A netmask after the name is for addresses of the family being scanned, the
    // only ones the C looks up. Those of the other are excluded one by one.
    for (name, netmask_bits) in pending_names {
        match resolve_host(&name).await {
            Ok(ips) if !ips.is_empty() => {
                if netmask_bits.is_some() && !ips.iter().any(|ip| ip.is_ipv6() == cfg.ipv6) {
                    return Err(format!(
                        "excluded name \"{name}\" has no address its netmask is for"
                    ));
                }
                for ip in ips {
                    let bits = netmask_bits.filter(|_| ip.is_ipv6() == cfg.ipv6);
                    set.add_addr(ip, bits).map_err(|e| {
                        let bits = netmask_bits.map_or(String::new(), |b| format!("/{b}"));
                        bad(&format!("{name}{bits}"), e)
                    })?;
                }
            }
            Ok(_) => return Err(format!("excluded name \"{name}\" resolved to no addresses")),
            Err(e) => return Err(format!("could not resolve excluded name \"{name}\": {e}")),
        }
    }
    Ok(set)
}

/// What the script engine reads of the run (`open_nse`, `cnse`).
fn nse_setup(
    cfg: &RunConfig,
    services: Option<&ServiceTable>,
    source: Option<IpAddr>,
) -> nse::Setup {
    let timeout = cfg.script_timeout_secs();
    // The stall limit (`nse-stall-limit`): `--script-timeout` when one is in
    // force, else ten minutes. A limit below a second would stop a phase
    // between two scheduler passes, so it is one second at least.
    let stall = if timeout > 0.0 {
        std::time::Duration::from_secs_f64(timeout.max(1.0))
    } else {
        nse::DEFAULT_STALL
    };
    // The probe file's `Exclude` ports, which `nmap.port_is_excluded` reports
    // after `-sV` without `--allports`: scripts that check it stay off the
    // ports `-sV` itself avoids (JetDirect printers).
    let excluded_ports = (cfg.service_version && !cfg.allports)
        .then(load_probe_db_text)
        .flatten()
        .map(|t| ProbeDb::parse(&t))
        .filter(|db| db.excluded_seen)
        .map(|db| db.exclude);
    nse::Setup {
        data: data().clone(),
        rules: cfg
            .script_rules
            .iter()
            .map(|r| argtext::to_bytes(r))
            .collect(),
        script_args: argtext::to_bytes(cfg.script_args.as_deref().unwrap_or_default()),
        script_args_file: cfg.script_args_file.clone(),
        script_timeout: timeout,
        stall,
        verbose: i64::from(cfg.verbose),
        debugging: i64::from(cfg.debugging),
        stdout_null: cfg.stdout_is_null(),
        timing_level: i64::from(
            cfg.timing_template
                .unwrap_or(TimingTemplate::Normal)
                .level(),
        ),
        version_intensity: i64::from(cfg.version_intensity),
        ttl: cfg.ttl.map_or(-1, i64::from),
        ipv6: cfg.ipv6,
        source,
        min_parallelism: cfg.min_parallelism.map_or(0, i64::from),
        max_parallelism: cfg.max_parallelism.map_or(0, i64::from),
        services: services.cloned(),
        excluded_ports,
        read_data_file: read_data_bytes,
    }
}

/// `script_scan` for one phase. An engine error is reported as nmap reports
/// it, and what the scripts stored before it is kept.
fn run_phase(
    n: &nse::Nse,
    phase: Phase,
    hosts: Vec<nmap_core::nse::nmaplib::ScriptHost>,
) -> Option<nmap_core::nse::engine::PhaseResults> {
    let r = tokio::task::block_in_place(|| n.run(phase, hosts));
    match &r {
        None => eprintln!("NSE: the script engine stopped unexpectedly"),
        Some(r) => {
            if let Some(e) = &r.aborted {
                eprintln!(
                    "NSE: Script Engine Scan Aborted.\nAn error was thrown by the engine: {e}"
                );
            }
        }
    }
    r
}

/// Port states the scripts changed (`nmap.set_port_state`), back on the
/// scan's record of the host.
fn apply_port_states(
    host: &mut nmap_core::model::Host,
    scripted: &nmap_core::nse::nmaplib::ScriptHost,
) {
    for sp in &scripted.ports {
        if let Some(p) = host
            .ports
            .iter_mut()
            .find(|p| p.protocol == sp.protocol && p.number == sp.number)
        {
            p.state = sp.state;
        }
    }
}

/// The data-file search for this run, set once from `--datadir` before any
/// file is read: nmap's order, never the working directory
/// (`sys::datadir`).
static DATA: std::sync::OnceLock<DataDirs> = std::sync::OnceLock::new();

fn data() -> &'static DataDirs {
    DATA.get_or_init(|| DataDirs::from_env(None))
}

/// `nmap_fetchfile(name)`, then the file's bytes, for the loaders that read
/// bytes as C does: `nmapdb`'s `nmap-mac-prefixes` and `nmap-protocols`,
/// which the script engine reads the first time a script needs them.
fn read_data_bytes(name: &str) -> DataFile {
    match data().fetch(name) {
        Some(path) => data_file_at(name, &path),
        None => DataFile::NotFound,
    }
}

/// The file `nmap_fetchfile` found, as `mac_prefix_init` and
/// `nmap_protocols_init` see it:
/// - a directory is not found, since `nmap_fetchfile` returned 2 for it and
///   they test for 1;
/// - a file `fopen` cannot open is unreadable, with `strerror(errno)` and
///   `errno` as `gh_perror` prints them;
/// - a FIFO, device or other special file is refused, and so is one over
///   [`DATA_FILE_MAX`] bytes, where C would block on the FIFO or read on
///   for ever (`datafile-special-file-refused`, `datafile-size-cap`).
///
/// The path is printed as its bytes, as C prints it.
fn data_file_at(name: &str, path: &std::path::Path) -> DataFile {
    let shown = path.as_os_str().as_encoded_bytes().to_vec();
    let unreadable = |error: String| DataFile::Unreadable {
        path: shown.clone(),
        error: error.into_bytes(),
    };
    match read_regular_file(path, DATA_FILE_MAX) {
        DataRead::Bytes(bytes) => {
            nmap_core::debug!(1, "loaded {name} from {}", path.display());
            DataFile::Read { path: shown, bytes }
        }
        DataRead::Directory => DataFile::NotFound,
        DataRead::NotRegular => unreadable("Not a regular file".into()),
        DataRead::TooLarge => unreadable(format!("File is larger than {DATA_FILE_MAX} bytes")),
        DataRead::Io(e) => {
            let mut error = e.to_string();
            if let Some(i) = error.rfind(" (os error ") {
                error.truncate(i);
            }
            unreadable(match e.raw_os_error() {
                Some(errno) => format!("{error} ({errno})"),
                None => error,
            })
        }
    }
}

/// `nmap_fetchfile(name)`, read as text.
fn read_data_file(name: &str) -> Option<String> {
    let path = data().fetch(name)?;
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            nmap_core::debug!(1, "loaded {name} from {}", path.display());
            Some(text)
        }
        Err(_) => None,
    }
}

/// `nmap-os-db`. `None` if absent — `-O` then degrades to a warning rather
/// than a silent no-op.
#[cfg(feature = "pcap")]
fn load_os_db() -> Option<String> {
    read_data_file("nmap-os-db")
}

/// `nmap-services`. The port never fails if it is absent — it just loses
/// frequency-ranked default ports and service names.
fn load_services() -> Option<ServiceTable> {
    read_data_file("nmap-services").map(|t| ServiceTable::parse(&t))
}

/// Read the `nmap-service-probes` data file. `None` if absent — `-sV` then
/// degrades to a warning.
fn load_probe_db_text() -> Option<String> {
    read_data_file("nmap-service-probes")
}

// Skipped under Miri: every test here reads a golden file, and Miri's isolation
// blocks `open`. Miri is checking for UB in `unsafe`, of which this module has
// none, so nothing is lost -- but the guard has to be here, because the CI job
// runs `cargo miri test` over the WHOLE workspace while it is tempting to run
// it locally scoped to the crate you just changed. That is how this reached CI.
#[cfg(all(test, not(miri)))]
mod port_selection_tests {
    //! `select_ports` against C nmap itself.
    //!
    //! The golden files in `tests/differential/m7/topports/` are the exact port
    //! sets the installed `nmap` probes, captured with `--packet-trace` — the
    //! real binary, not a transcription of it.
    //!
    //! **They were generated with `--datadir` pointing at this repository**, and
    //! that is not a detail. `nmap` on this machine reads
    //! `/usr/share/nmap/nmap-services`, which is a *different file* from the
    //! one in the tree: `wsman` (5985/tcp) carries ratio 0.000076 in one and
    //! 0.000380 in the other. Comparing against the installed file produced four
    //! confident "divergences" at N=500 that were nothing but two databases
    //! disagreeing. A differential against a data-driven tool has to pin the
    //! data, not just the binary.
    use super::*;

    fn table() -> ServiceTable {
        let path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nmap-services");
        ServiceTable::parse(&std::fs::read_to_string(path).expect("nmap-services"))
    }

    fn golden(name: &str) -> Vec<u16> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/differential/m7/topports")
            .join(name);
        std::fs::read_to_string(path)
            .expect("golden")
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    fn selected(args: &[&str]) -> Vec<u16> {
        let cfg = parse_args(&args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());
        assert!(
            cfg.invalid.is_empty(),
            "{args:?} did not parse: {:?}",
            cfg.invalid
        );
        let t = table();
        let mut v = select_ports(&cfg, Some(&t)).expect("select_ports");
        v.sort_unstable();
        v
    }

    #[test]
    fn top_ports_matches_c_nmap() {
        for n in [1usize, 2, 5, 10, 20, 50, 100, 250, 500, 1000] {
            assert_eq!(
                selected(&["--top-ports", &n.to_string(), "127.0.0.1"]),
                golden(&format!("top-{n}.txt")),
                "--top-ports {n}"
            );
        }
    }

    /// `--port-ratio` selects by open-frequency instead of by count. The
    /// comparison is `>=`, so a port whose ratio exactly equals the level is in.
    #[test]
    fn port_ratio_matches_c_nmap() {
        for r in ["0.1", "0.05", "0.01", "0.005", "0.001"] {
            assert_eq!(
                selected(&["--port-ratio", r, "127.0.0.1"]),
                golden(&format!("ratio-{r}.txt")),
                "--port-ratio {r}"
            );
        }
    }

    /// `-sU` takes the top UDP ports, as nmap does. Until the M6.6 cleanup it
    /// took the top TCP ports and scanned them over UDP. The goldens are
    /// 7.94's `scaninfo` for `-sU --top-ports N` with `--datadir` this tree.
    #[test]
    fn udp_top_ports_match_c_nmap() {
        for n in [1usize, 10, 100, 1000] {
            assert_eq!(
                selected(&["-sU", "--top-ports", &n.to_string(), "127.0.0.1"]),
                golden(&format!("udp-top-{n}.txt")),
                "-sU --top-ports {n}"
            );
        }
        // `-p`'s prefixes pick the scan's protocol's list.
        assert_eq!(selected(&["-sU", "-p", "T:80,U:53", "127.0.0.1"]), vec![53]);
        assert_eq!(selected(&["-sT", "-p", "T:80,U:53", "127.0.0.1"]), vec![80]);
        assert_eq!(selected(&["-sU", "-p", "53", "127.0.0.1"]), vec![53]);
        assert!(selected(&["-sU", "-p", "T:80", "127.0.0.1"]).is_empty());
    }

    /// `-F` is exactly `--top-ports 100` — verified against the reference
    /// rather than assumed from `services.cc:421`.
    #[test]
    fn fast_scan_is_the_top_100() {
        assert_eq!(selected(&["-F", "127.0.0.1"]), golden("fastscan.txt"));
        assert_eq!(
            selected(&["-F", "127.0.0.1"]),
            selected(&["--top-ports", "100", "127.0.0.1"])
        );
    }

    /// THE ordering property. C excludes first and takes the top N second, so
    /// an excluded port does not consume one of the N slots — the list is
    /// backfilled with the next most common ports and still has N entries.
    ///
    /// Cutting first and excluding second would return N-2 here. That is the
    /// quieter failure (it scans less, not more), but it is still the scanner
    /// not doing what it was told, and nothing in the output would say so.
    #[test]
    fn exclude_ports_applies_before_the_top_n_cut() {
        let with = selected(&[
            "--top-ports",
            "20",
            "--exclude-ports",
            "80,443",
            "127.0.0.1",
        ]);
        assert_eq!(with.len(), 20, "the list must be backfilled, not shortened");
        assert!(!with.contains(&80) && !with.contains(&443));

        let plain = selected(&["--top-ports", "20", "127.0.0.1"]);
        let backfilled: Vec<u16> = with
            .iter()
            .copied()
            .filter(|p| !plain.contains(p))
            .collect();
        assert_eq!(
            backfilled.len(),
            2,
            "exactly the two excluded slots should be refilled, got {backfilled:?}"
        );
    }

    /// `-p` narrows the candidates; `--top-ports` then ranks within them.
    #[test]
    fn an_explicit_port_list_bounds_the_top_n() {
        assert_eq!(
            selected(&["-p", "1-200", "--top-ports", "5", "127.0.0.1"]),
            [21, 22, 23, 25, 80]
        );
    }

    /// `-p` with no level is used as given — no top-ports cut at all.
    #[test]
    fn an_explicit_port_list_alone_is_untouched() {
        assert_eq!(
            selected(&["-p", "20-25", "127.0.0.1"]),
            [20, 21, 22, 23, 24, 25]
        );
        assert_eq!(
            selected(&["-p", "20-30", "--exclude-ports", "22-25", "127.0.0.1"]),
            [20, 21, 26, 27, 28, 29, 30]
        );
    }
}

#[cfg(all(test, not(miri)))] // real files; Miri has no filesystem
mod data_file_tests {
    //! What `nmapdb`'s loaders are handed for each kind of file the data-file
    //! search can find (M6.6 review: fidelity D1/D2, security D2/D5/D6).
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nmap-rs-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn unreadable(f: DataFile) -> (Vec<u8>, String) {
        match f {
            DataFile::Unreadable { path, error } => {
                (path, String::from_utf8(error).expect("utf-8 reason"))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_regular_file_is_read_with_its_path_as_bytes() {
        let d = scratch("read");
        let f = d.join("nmap-protocols");
        std::fs::write(&f, "tcp 6\n").unwrap();
        assert_eq!(
            data_file_at("nmap-protocols", &f),
            DataFile::Read {
                path: f.as_os_str().as_encoded_bytes().to_vec(),
                bytes: b"tcp 6\n".to_vec()
            }
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 7.94: `Cannot find nmap-mac-prefixes: ...` for a directory, since
    /// `nmap_fetchfile` returns 2 and the loader tests for 1.
    #[test]
    fn a_directory_is_not_found() {
        let d = scratch("dir");
        assert_eq!(data_file_at("nmap-protocols", &d), DataFile::NotFound);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `datafile-special-file-refused` and `datafile-size-cap`: 7.94 blocks
    /// on a FIFO and reads `/dev/zero` for ever; here each is refused with a
    /// reason, and so is a file over the cap. No `(0)` where there is no OS
    /// error.
    #[cfg(unix)]
    #[test]
    fn a_fifo_a_device_and_an_oversize_file_are_refused() {
        let d = scratch("special");
        let fifo = d.join("fifo");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            let (path, error) = unreadable(data_file_at("nmap-protocols", &fifo));
            assert_eq!(path, fifo.as_os_str().as_encoded_bytes());
            assert_eq!(error, "Not a regular file");
        }
        let (_, error) = unreadable(data_file_at(
            "nmap-mac-prefixes",
            std::path::Path::new("/dev/zero"),
        ));
        assert_eq!(error, "Not a regular file");
        // Sparse: no disk is used.
        let big = d.join("big");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(DATA_FILE_MAX + 1).unwrap();
        drop(f);
        let (_, error) = unreadable(data_file_at("nmap-mac-prefixes", &big));
        assert_eq!(error, "File is larger than 67108864 bytes");
        assert!(!error.contains("(0)"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A socket opens with `ENXIO`, as `fopen` gets it in 7.94: `Unable to open
    /// F.  ... : No such device or address (6)`. FreeBSD's `open(2)` refuses
    /// a socket with `EOPNOTSUPP` instead, which 7.94's `fopen` gets there too
    /// (docs/FREEBSD-ANALYSIS.md).
    #[cfg(unix)]
    #[test]
    fn a_socket_is_unreadable_with_the_cs_reason() {
        let d = scratch("sock");
        let s = d.join("nmap-mac-prefixes");
        let _l = std::os::unix::net::UnixListener::bind(&s).unwrap();
        let (_, error) = unreadable(data_file_at("nmap-mac-prefixes", &s));
        let want = if cfg!(target_os = "freebsd") {
            "Operation not supported (45)"
        } else {
            "No such device or address (6)"
        };
        assert_eq!(error, want);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A non-UTF-8 path is printed as its bytes.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_path_keeps_its_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let d = scratch("bytes");
        let f = d.join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
        std::fs::create_dir_all(&f).unwrap();
        let missing = f.join("nmap-protocols");
        let (path, error) = unreadable(data_file_at("nmap-protocols", &missing));
        assert!(path.windows(4).any(|w| w == b"caf\xe9"), "{path:?}");
        assert_eq!(error, "No such file or directory (2)");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Fidelity D4: under `-sV`, a port no probe matched keeps the table's
    /// name with `method="table"`, `conf=3`, and that is what scripts see
    /// (7.94 with a junk listener on 8081: `service=blackice-icecap
    /// conf=3.0 dtype=table`; on 46025, not in `nmap-services`: nil).
    #[test]
    fn an_unmatched_port_keeps_the_table_name_for_scripts() {
        let table =
            ServiceTable::parse("blackice-icecap\t8081/tcp\t0.0005\nunknown\t4/tcp\t0.0004\n");
        let nomatch = VersionResult {
            fingerprint: Some("SF-Port8081-TCP:V=x".into()),
            ..VersionResult::default()
        };
        for (port, want) in [(8081, Some("blackice-icecap")), (4, None), (46025, None)] {
            let svc = merge_version(&ServiceInfo::default(), &nomatch, || {
                table.stored_name(port, nmap_core::model::Protocol::Tcp)
            });
            assert_eq!(svc.name.as_deref(), want, "{port}");
            assert_eq!(svc.method.as_deref(), Some("table"));
            assert_eq!(svc.conf, Some(3));
            let mut p = nmap_core::model::Port::new(
                port,
                nmap_core::model::Protocol::Tcp,
                PortState::Open,
                nmap_core::model::Reason::ConnAccept,
            );
            p.service = svc;
            let sp = nmap_core::nse::nmaplib::ScriptPort::from_model(&p);
            let sd = sp.service.expect("a record");
            assert_eq!(sd.name.as_deref(), want.map(str::as_bytes));
            assert_eq!(sd.name_confidence, 3);
            assert_eq!(sd.dtype, nmap_core::nse::nmaplib::DetectionType::Table);
        }
        // A hard match and a soft match are still probed.
        let hard = VersionResult {
            service: Some("http".into()),
            resolution: nmap_core::Resolution::HardMatched,
            ..VersionResult::default()
        };
        let svc = merge_version(&ServiceInfo::default(), &hard, || None);
        assert_eq!(
            (svc.name.as_deref(), svc.method.as_deref(), svc.conf),
            (Some("http"), Some("probed"), Some(10))
        );
        let soft = VersionResult {
            service: Some("ftp".into()),
            resolution: nmap_core::Resolution::SoftMatched,
            ..VersionResult::default()
        };
        let svc = merge_version(&ServiceInfo::default(), &soft, || Some("x"));
        assert_eq!(
            (svc.name.as_deref(), svc.method.as_deref(), svc.conf),
            (Some("ftp"), Some("probed"), Some(8))
        );
    }
}

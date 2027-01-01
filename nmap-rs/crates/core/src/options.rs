//! Run configuration parsed from the command line — the growing Rust analog of
//! nmap's global `NmapOps` (`o`). Pulled forward (before the scan modules) so
//! **verbosity/debugging** is available for troubleshooting from the first
//! module onward.
//!
//! Milestone 1 wires the subset needed now: `-v`/`-d` verbosity, `--version`,
//! `-h`/`--help`, and positional target expressions. The full option surface
//! (scan types, `-p`, `-oN/-oX`, timing, …) fills in as the `cli` module lands.
//!
//! Parsing is pure and total (never panics), so it is unit-testable without a
//! process; the thin `cli` binary calls [`parse_args`] then
//! [`crate::log::init`].

use crate::timing::{TimingParams, TimingTemplate};

/// nmap clamps verbosity/debugging to `box(0, 10, …)`.
const MAX_LEVEL: u8 = 10;

/// Parsed command-line configuration. Grows toward the full `NmapOps` surface.
/// Which scan technique to run. `-sT` connect (unprivileged, the default) or the
/// privileged raw scans `-sS` (SYN) / `-sU` (UDP), which fall back to connect when
/// the process lacks raw-socket capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ScanKind {
    /// `-sT`: unprivileged TCP connect scan.
    #[default]
    Connect,
    /// `-sS`: raw TCP SYN (half-open) scan.
    Syn,
    /// `-sU`: UDP scan.
    Udp,
    /// `-sA`: TCP ACK scan (firewall-rule mapping).
    Ack,
    /// `-sW`: TCP Window scan.
    Window,
    /// `-sM`: TCP Maimon scan.
    Maimon,
    /// `-sF`: TCP FIN scan.
    Fin,
    /// `-sN`: TCP Null scan.
    Null,
    /// `-sX`: TCP Xmas scan.
    Xmas,
    /// `-sL`: list scan — expand the targets, print them, send nothing.
    ///
    /// C sets `listscan`, `noportscan` **and** `PINGTYPE_NONE` (`nmap.cc:1307`),
    /// so it is the one scan type that puts no packet on the wire. That is what
    /// makes it the dry run: an operator can ask "what would you scan?" without
    /// touching anything.
    List,
}

// No `Eq`: `min_rate`/`max_rate` are `f64` (only `PartialEq`). Equality is used
// solely by tests via `assert_eq!`, which needs only `PartialEq`.
#[derive(Clone, Debug, PartialEq)]
pub struct RunConfig {
    /// Scan technique (`-sT`/`-sS`/`-sU`); defaults to connect.
    pub scan: ScanKind,
    /// Verbosity level (nmap `o.verbose`, 0..=10).
    pub verbose: u8,
    /// Debugging level (nmap `o.debugging`, 0..=10).
    pub debugging: u8,
    /// `--version` or `-V` was requested, and no option before it was refused. Those
    /// after it have not been read.
    pub show_version: bool,
    /// `-h` / `--help` was requested, as [`RunConfig::show_version`].
    pub show_help: bool,
    /// Positional target expressions, in order (parsed by `core::targets`).
    pub targets: Vec<String>,
    /// Where on the command line each of [`RunConfig::targets`] was, ascending.
    target_positions: Vec<usize>,
    /// `-p` port specification (parsed by `core::ports`); `None` ⇒ default ports.
    pub port_spec: Option<String>,
    /// `-6`: treat targets as IPv6.
    pub ipv6: bool,
    /// `-Pn`: skip host discovery (treat every target as up).
    pub assume_up: bool,
    /// `-sV`: probe open ports to determine service/version info.
    pub service_version: bool,
    /// `-O`: attempt OS detection via the fingerprint probe battery.
    pub os_detection: bool,
    /// `--osscan-guess` / `--fuzzy`: report near matches when nothing matches exactly.
    pub osscan_guess: bool,
    /// `--osscan-limit`: only fingerprint hosts with at least one open and one closed
    /// TCP port, where the result stands a chance of being meaningful.
    pub osscan_limit: bool,
    /// `--max-os-tries N`: how many OS-detection rounds to attempt per host before
    /// giving up. `None` leaves the driver's default (nmap's `MAX_OS_TRIES`).
    pub max_os_tries: Option<usize>,
    /// `--version-intensity <0..=9>` (default 7). `--version-light` = 2,
    /// `--version-all` = 9. Only meaningful when [`RunConfig::service_version`].
    pub version_intensity: u8,
    /// `-oN <file>` normal output destination (`"-"` = stdout).
    pub out_normal: Option<String>,
    /// `-oX <file>` XML output destination (`"-"` = stdout).
    pub out_xml: Option<String>,
    /// `-oG <file>` grepable output destination (`"-"` = stdout).
    pub out_grep: Option<String>,
    /// `-v0` was given. nmap then points `o.nmap_stdout` at the null device
    /// (`nmap.cc:1418-1421`), and nothing later points it back: `-v0 -v`
    /// scans at verbosity 1 with stdout still discarded.
    pub verbose_zero: bool,
    /// `--min-rate <n>`: floor on probes/sec (`None` ⇒ unset).
    pub min_rate: Option<f64>,
    /// `--max-rate <n>`: ceiling on probes/sec (`None` ⇒ unset).
    pub max_rate: Option<f64>,
    /// `--exclude <spec[,spec...]>`: hosts to leave out, as given. Parsed by
    /// `targets::exclude_specs`; combined with [`RunConfig::exclude_file`]
    /// exactly as C loads both into one `exclude_group`.
    pub exclude: Option<String>,
    /// `--excludefile <file>`: a list file of hosts to leave out.
    pub exclude_file: Option<String>,
    /// `-iL <file>`: read target specs from a file (`-` = stdin). One only.
    pub input_file: Option<String>,
    /// `--ttl N`: IP time-to-live for raw probes. C: `atoi`, then
    /// `fatal` unless 0..=255, so an out-of-range value is a refusal here too.
    pub ttl: Option<u8>,
    /// `--badsum`: send a deliberately wrong L4 checksum.
    pub bad_sum: bool,
    /// `-S <addr>`: claim this source address on raw probes, as given. One only.
    pub spoof_source: Option<String>,
    /// An option that only affects raw packets was given (`--ttl`, `--badsum`,
    /// `-S`). C tracks the same thing as `delayed_options.raw_scan_options` so it
    /// can tell the operator when the chosen scan cannot honour them.
    pub raw_scan_options: bool,
    /// `--top-ports N` / `--port-ratio X`: nmap keeps both in ONE field,
    /// `o.topportlevel`, so the last of the two on the command line wins and
    /// there is no way to combine them. A value `>= 1` is a count, a value in
    /// `(0, 1)` is a minimum open-frequency ratio. `None` is C's `-1` sentinel,
    /// meaning "no explicit level": the default 1000, or 100 under `-F`.
    pub top_port_level: Option<f64>,
    /// `-F`: fast scan — the top 100 ports. Empirically identical to
    /// `--top-ports 100` (`services.cc:421` sets `level = 100`).
    pub fast_scan: bool,
    /// `--exclude-ports <spec>`: ports to drop from the list, as given. One only.
    pub exclude_ports: Option<String>,
    /// `--open`: show only hosts and ports that are (or may be) open.
    ///
    /// Two effects in C, and the second is easy to miss: every non-open state
    /// is forced into the "Not shown" summary regardless of how few ports are
    /// in it (`portlist.cc:806`), AND a host with no open ports is omitted from
    /// the report entirely (`nmap.cc:2312`) while still counting as up.
    pub open_only: bool,
    /// `--reason`: add the REASON column to the normal port table, and say what
    /// established each host's liveness. XML and grepable already carry the
    /// reason unconditionally, so this flag does not touch them.
    pub reason: bool,
    /// `--allports`: version-scan every open port, including the ones
    /// `nmap-service-probes` names in its `Exclude` directive.
    ///
    /// C's flag is `override_excludeports`, and it is read only by the service
    /// scanner (`service_scan.cc:1447`, `:2813`) — it has nothing to do with
    /// `--exclude-ports`, which narrows the *port list*. The constraint it
    /// cancels is the probe file's own: `Exclude T:9100-9107`, the JetDirect
    /// printer ports, where sending version probes makes printers print.
    pub allports: bool,
    /// `--datadir <dir>`: searched first for data files, `nselib/` and
    /// `scripts/` (`nmap_fetchfile`; `sys::datadir`).
    pub datadir: Option<String>,
    /// NSE is on (C's `o.script`): `--script`, `-sC` or `-A`. With no rules
    /// given, the `default` category runs (`check_rules`).
    pub script: bool,
    /// `--script` rules, each argument split on every comma as
    /// `NmapOps::chooseScripts` splits it, in order, across repeated options.
    pub script_rules: Vec<String>,
    /// `--script-args`: the last one given, as `strdup(optarg)` keeps it.
    pub script_args: Option<String>,
    /// `--script-args-file`: the last one given.
    pub script_args_file: Option<String>,
    /// `--script-timeout`, in seconds, applied after the loop like C's
    /// `delayed_options.pre_scripttimeout`. `None` ⇒ the template's (`-T5`
    /// sets 600), else none.
    pub script_timeout: Option<f64>,
    /// `-T<0-5>` or `-T<name>`: the timing template. `None` ⇒ `-T3` (Normal),
    /// nmap's default.
    pub timing_template: Option<TimingTemplate>,
    /// `--min-rtt-timeout` / `--max-rtt-timeout` / `--initial-rtt-timeout`, in
    /// milliseconds. `None` ⇒ leave whatever the template chose.
    pub min_rtt_timeout_ms: Option<i64>,
    pub max_rtt_timeout_ms: Option<i64>,
    pub initial_rtt_timeout_ms: Option<i64>,
    /// `--scan-delay` / `--max-scan-delay`, in milliseconds.
    pub scan_delay_ms: Option<i64>,
    pub max_scan_delay_ms: Option<i64>,
    /// `--host-timeout`, in milliseconds. `0` is C's explicit "no timeout", and
    /// it overrides a template that set one — which is why this is an
    /// `Option<i64>` and not an `i64` defaulting to 0.
    pub host_timeout_ms: Option<i64>,
    /// `--max-retries`: cap on probe retransmissions.
    pub max_retries: Option<u32>,
    /// `--min-parallelism` / `--max-parallelism` (also spelled `-M`).
    pub min_parallelism: Option<u32>,
    pub max_parallelism: Option<u32>,
    /// `--min-hostgroup` / `--max-hostgroup`, as C's setters store them: the
    /// `int` from `atoi`, converted to `unsigned` (`NmapOps.cc:578-589`).
    pub min_hostgroup: Option<u32>,
    pub max_hostgroup: Option<u32>,
    /// The first of the two setters' fatal errors, in command-line order. C
    /// checks each value against the *other* value as it stands when the option
    /// is read, and quits at the first failure.
    pub hostgroup_fatal: Option<String>,
    /// Options we recognize but whose argument is unusable. Distinct from
    /// [`RunConfig::unrecognized`] because the two need different messages: one
    /// is "I do not know this option", the other is "I know it and your value
    /// is wrong". C `fatal()`s on each of these, and so does the CLI.
    pub invalid: Vec<String>,
    /// Non-fatal complaints — C's `error()` calls, which print and continue.
    pub warnings: Vec<String>,
    /// Flags we do not yet recognize — recorded, never silently dropped, so the
    /// CLI can warn instead of misparsing them.
    pub unrecognized: Vec<String>,
}

impl RunConfig {
    /// `args`, which this was parsed from (or their bytes), in the order 7.94 records them: the targets
    /// after every option. `getopt_long_only` (`nmap.cc:653`) moves them there in `argv`
    /// itself, before `join_quoted` reads it.
    #[must_use]
    pub fn args_as_recorded<'a, T>(&self, args: &'a [T]) -> Vec<&'a T> {
        let is_target = |i: &usize| self.target_positions.binary_search(i).is_ok();
        let (targets, options): (Vec<usize>, Vec<usize>) = (0..args.len()).partition(is_target);
        options
            .into_iter()
            .chain(targets)
            .filter_map(|i| args.get(i))
            .collect()
    }

    /// Whether the interactive output (`LOG_STDOUT`) is discarded. nmap
    /// discards it by pointing `o.nmap_stdout` at the null device, in two
    /// cases: after `-v0` (`nmap.cc:1418`), and when an output option writes
    /// to stdout (`-oX -`; `log_open`, `output.cc:1061-1063`), so that stdout
    /// carries only the format asked for. Otherwise the report goes to stdout
    /// whatever files `-oN`/`-oX`/`-oG` also write, since `LOG_PLAIN` includes
    /// `LOG_STDOUT` (`output.h:84`).
    pub fn stdout_is_null(&self) -> bool {
        self.verbose_zero
            || [&self.out_normal, &self.out_xml, &self.out_grep]
                .into_iter()
                .flatten()
                .any(|d| is_stdout_dest(d))
    }

    /// What the options say of whether an OS fingerprint will be fit to submit
    /// (`FingerPrintResults.cc:154-187`). `-T0` and `-T1` have a scan delay of their
    /// own.
    pub fn os_submission_inputs(&self) -> crate::osscan::SubmissionInputs {
        crate::osscan::SubmissionInputs {
            scan_delay_ms: u64::try_from(self.timing_params().scan_delay_ms).unwrap_or(0),
            timing_level: self
                .timing_template
                .unwrap_or(TimingTemplate::Normal)
                .level(),
            udp_scan_requested: self.scan == ScanKind::Udp,
            ..crate::osscan::SubmissionInputs::default()
        }
    }

    /// Expand the strftime escapes in the output names, as 7.94 does when it
    /// reads them (`logfilename`): a name that comes to `-` is then stdout to
    /// all that asks. Once for the run, against its start time, so
    /// `-oA scan-%F` and a `-oN scan-%F.txt` cannot disagree about the date,
    /// even across midnight.
    pub fn expand_output_names(&mut self, epoch: i64) {
        for name in [&mut self.out_normal, &mut self.out_xml, &mut self.out_grep]
            .into_iter()
            .flatten()
        {
            *name = crate::logfile::expand(name, epoch);
        }
    }

    /// Resolve `-T` and the explicit timing knobs into one set of parameters.
    ///
    /// The order is nmap's, from the block at `nmap.cc:1472-1500` that runs
    /// *after* the whole argument loop, under the comment "After the arguments
    /// are fully processed we now make any of the timing tweaks the user
    /// might've specified". Two consequences fall out of that, and both are
    /// observable:
    ///
    /// 1. **An explicit knob always beats `-T`, whichever came first on the
    ///    command line.** `-T4 --scan-delay 5` and `--scan-delay 5 -T4` are the
    ///    same scan. Applying them in argv order instead would make the second
    ///    form silently discard the operator's delay.
    /// 2. **The RTT setters run in the order initial, min, max** — and each one
    ///    drags its siblings (see [`TimingParams`]), so reordering them changes
    ///    the result. `--min-rtt-timeout 900 --max-rtt-timeout 100` ends at
    ///    min=100, max=100 because max runs last and pulls min down with it.
    pub fn timing_params(&self) -> TimingParams {
        let mut p =
            TimingParams::for_template(self.timing_template.unwrap_or(TimingTemplate::Normal));

        if let Some(v) = self.max_parallelism {
            p.max_parallelism = v;
        }
        if let Some(v) = self.min_parallelism {
            p.min_parallelism = v;
        }
        if let Some(v) = self.scan_delay_ms {
            p.scan_delay_ms = v;
            // A delay longer than the ceiling would be clamped away, so C
            // raises the ceiling to match rather than quietly ignoring the
            // operator's delay.
            p.max_tcp_scan_delay_ms = p.max_tcp_scan_delay_ms.max(v);
            p.max_udp_scan_delay_ms = p.max_udp_scan_delay_ms.max(v);
            p.max_sctp_scan_delay_ms = p.max_sctp_scan_delay_ms.max(v);
        }
        if let Some(v) = self.max_scan_delay_ms {
            p.max_tcp_scan_delay_ms = v;
            p.max_udp_scan_delay_ms = v;
            p.max_sctp_scan_delay_ms = v;
        }
        // Initial, then min, then max — C's order, which is not interchangeable.
        if let Some(v) = self.initial_rtt_timeout_ms {
            p.set_initial_rtt(v);
        }
        if let Some(v) = self.min_rtt_timeout_ms {
            p.set_min_rtt(v);
        }
        if let Some(v) = self.max_rtt_timeout_ms {
            p.set_max_rtt(v);
        }
        if let Some(v) = self.max_retries {
            p.max_retransmissions = v;
        }
        if let Some(v) = self.host_timeout_ms {
            p.host_timeout_ms = v;
        }
        if let Some(v) = self.min_hostgroup {
            p.min_hostgroup = v;
        }
        if let Some(v) = self.max_hostgroup {
            p.max_hostgroup = v;
        }
        // `--open` sets `defeat_rst_ratelimit` (`nmap.cc:717-719`).
        p.defeat_rst_ratelimit = self.open_only;
        p.min_rate = self.min_rate;
        p.max_rate = self.max_rate;
        p
    }

    /// `o.scripttimeout` after the loop: `--script-timeout` if given, else the
    /// 600 seconds `-T5` sets (`nmap.cc:1398`), else 0, no timeout.
    pub fn script_timeout_secs(&self) -> f64 {
        match (self.script_timeout, self.timing_template) {
            (Some(s), _) => s,
            (None, Some(TimingTemplate::Insane)) => 600.0,
            (None, _) => 0.0,
        }
    }

    /// Complaints that are not refusals: C's `error()` calls, which print and
    /// carry on, and one of the port's own. Those that can only be known after the whole command line is
    /// read live here rather than in the parse loop.
    pub fn timing_warnings(&self) -> Vec<String> {
        let mut out = self.warnings.clone();
        // 7.94 takes an empty list, and says nothing. The port warns: it is
        // likely a script's unset variable, and it also undoes an `--exclude`
        // given before it, the last one being used.
        if self.exclude.as_deref() == Some("") {
            out.push(EMPTY_EXCLUDE.to_string());
        }
        // nmap.cc:1483 — the pacing options do not compose, and C says so
        // rather than silently letting one win.
        if self.scan_delay_ms.is_some()
            && (self.max_parallelism.is_some() || self.min_parallelism.is_some())
        {
            out.push(
                "Warning: --min-parallelism and --max-parallelism are ignored with --scan-delay."
                    .to_string(),
            );
        }
        out
    }

    /// Why `--min-hostgroup`/`--max-hostgroup` cannot be used, if they cannot.
    ///
    /// First, the setters' own checks, made in command-line order as C makes
    /// them (`hostgroup_fatal`). Then one C does not make: a value that reads
    /// negative as a 32-bit `int` (`-1`, or 2^31 and above, which `atoi`
    /// truncates). C stores it unsigned, so it passes the setters, and reads it
    /// back signed, where `box` asserts `min <= max` and aborts the run
    /// (`utils.h:93`; *measured*: `--max-hostgroup -1` and `2147483648`). The
    /// port refuses it with a message (`hostgroup-bound-past-int-refused`).
    pub fn hostgroup_error(&self) -> Option<String> {
        if let Some(msg) = &self.hostgroup_fatal {
            return Some(msg.clone());
        }
        for (name, v) in [
            ("--min-hostgroup", self.min_hostgroup),
            ("--max-hostgroup", self.max_hostgroup),
        ] {
            if let Some(v) = v {
                if i32::try_from(v).is_err() {
                    return Some(format!(
                        "{name} {} is out of range: a host group holds at most {} hosts",
                        // How C's `int` reads it, which is what was typed for any
                        // value that fits.
                        v.cast_signed(),
                        i32::MAX
                    ));
                }
            }
        }
        None
    }
}

impl Default for RunConfig {
    fn default() -> RunConfig {
        RunConfig {
            scan: ScanKind::Connect,
            verbose: 0,
            debugging: 0,
            show_version: false,
            show_help: false,
            targets: Vec::new(),
            target_positions: Vec::new(),
            port_spec: None,
            ipv6: false,
            assume_up: false,
            service_version: false,
            os_detection: false,
            osscan_guess: false,
            osscan_limit: false,
            max_os_tries: None,
            // nmap's default `--version-intensity` (`o.version_intensity = 7`).
            version_intensity: crate::servicescan::DEFAULT_INTENSITY,
            out_normal: None,
            out_xml: None,
            out_grep: None,
            verbose_zero: false,
            min_rate: None,
            max_rate: None,
            ttl: None,
            bad_sum: false,
            spoof_source: None,
            raw_scan_options: false,
            exclude: None,
            exclude_file: None,
            input_file: None,
            top_port_level: None,
            fast_scan: false,
            exclude_ports: None,
            open_only: false,
            reason: false,
            allports: false,
            datadir: None,
            script: false,
            script_rules: Vec::new(),
            script_args: None,
            script_args_file: None,
            script_timeout: None,
            timing_template: None,
            min_rtt_timeout_ms: None,
            max_rtt_timeout_ms: None,
            initial_rtt_timeout_ms: None,
            scan_delay_ms: None,
            max_scan_delay_ms: None,
            host_timeout_ms: None,
            max_retries: None,
            min_parallelism: None,
            max_parallelism: None,
            min_hostgroup: None,
            max_hostgroup: None,
            hostgroup_fatal: None,
            invalid: Vec::new(),
            warnings: Vec::new(),
            unrecognized: Vec::new(),
        }
    }
}

/// Options accepted as no-ops because this port's *unconditional* behaviour
/// already satisfies them.
///
/// This is deliberately not a list of "flags it seems safe to ignore". The CLI
/// otherwise refuses anything it does not implement, because ignoring an option
/// that constrains a scan makes the scan broader than the operator asked for
/// (see `cli-fails-closed-on-unsupported-options` in `DIVERGENCES.md`). The
/// only sound exception is an option that asks for behaviour the port already
/// has with no way to turn it off — accepting one of those changes nothing, and
/// refusing it would reject a command whose intent is already honoured.
///
/// Each entry carries the reason it qualifies, and the reason has to be a
/// property of the code, checkable today — not an intention. An option whose
/// *opposite* would change behaviour does NOT belong here: `-n` qualifies
/// because no reverse lookup exists to suppress, while `-R` (always resolve)
/// does not, because this port cannot do what it asks.
///
/// Two of these qualify for a second reason worth stating separately: the C
/// itself does nothing with them. `--release-memory` and `--log-errors` are
/// no-ops in `nmap.cc`, kept only so existing scan scripts keep working. So
/// accepting them here is not a concession — it is exact parity, and refusing
/// them would have this port reject a command C nmap accepts and ignores.
const ALREADY_SATISFIED: &[(&str, &str)] = &[
    (
        "-n",
        "never do reverse DNS: this port performs no reverse lookup anywhere. \
         `Host::hostname` is only ever set from the user's own target expression \
         (see the CLI's target resolution), so there is nothing for -n to disable.",
    ),
    (
        "-r",
        "scan ports sequentially, do not randomise: this port never randomises \
         port order. Ports are emitted by `ports::parse_port_spec` in ascending \
         order and sorted by `(protocol, number)` before reporting \
         (`sys::scan` and `sys::group`), which `sys::scan`'s own test asserts. \
         There is no randomisation to turn off.",
    ),
    (
        "--release-memory",
        "release memory before exiting: a no-op in C nmap too — `nmap.cc` \
         handles it with the comment `/* No-op. We always release memory now. */`. \
         Accepting it is parity with the reference, not a concession.",
    ),
    (
        "--no-stylesheet",
        "do not reference an XSL stylesheet from the XML output: this port never \
         emits one. `output::xml` writes the XML declaration, a comment with the \
         command line and `<nmaprun>` (see `output.rs`), with no `<?xml-stylesheet?>` processing \
         instruction anywhere — so there is nothing to suppress. Its opposites, \
         `--stylesheet` and `--webxml`, stay refused: this port cannot emit the \
         reference they ask for.",
    ),
    (
        "--log-errors",
        "log errors to the normal output file: deprecated and always-on in C nmap, \
         whose handler says it is `left in so as to not break anybody's scanning \
         scripts`. This port likewise writes errors unconditionally, so there is \
         nothing to enable.",
    ),
];

/// A `--min-rate`/`--max-rate` value, as 7.94 reads one: `sscanf`'s `%f`, a
/// 32-bit float, which must be above 0 (`nmap.cc:989-995`). Like `sscanf`, it
/// reads the number at the head of a longer word, so `100/s` is 100 and `1O0`
/// is 1. `inf` is a rate too, as fast as can be.
///
/// `nan` is refused. 7.94's `<= 0.0` lets it by, and the interval it then
/// takes from it is undefined (`scan_engine.cc:297-300`).
fn parse_rate(s: &str) -> Option<f64> {
    let word = s
        .trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c'])
        .trim_start_matches(['+', '-'])
        .to_ascii_lowercase();
    // `sscanf` cannot back out of a started "infinity" as `strtod` does: `infi`
    // is no number to it (*measured*).
    if word.starts_with("infi") && !word.starts_with("infinity") {
        return None;
    }
    // Narrowed as C stores it: 1e-46 is 0, and refused.
    #[allow(clippy::cast_possible_truncation)]
    let rate = crate::timespec::strtod_value(s) as f32;
    (rate > 0.0).then_some(f64::from(rate))
}

/// One `--min-rate` or `--max-rate`, as spelled in `args[i]`: its rate, if it
/// is one, and how many further arguments it took. One that is not is
/// refused, with 7.94's message: dropping it would leave the scan without the
/// limit asked for.
fn rate_option(cfg: &mut RunConfig, args: &[String], i: usize, name: &str) -> (Option<f64>, usize) {
    let mut buf = String::new();
    let key = long_flag(&args[i], name, &mut buf).unwrap_or(name);
    let (v, adv) = long_opt_value(args, i, key);
    let rate = parse_rate(&v);
    if rate.is_none() {
        cfg.invalid.push(format!(
            "Argument to --{name} must be a positive floating-point number"
        ));
    }
    (rate, adv)
}

/// Increment a level toward the 0..=10 ceiling (nmap's `if (x < 10) x++`).
fn bump(level: u8) -> u8 {
    level.saturating_add(1).min(MAX_LEVEL)
}

/// If `rest` begins with a digit, its level: nmap's `isdigit(optarg[0])`, `atoi` into
/// an `int`, and `box(0, 10, i)`. Otherwise `None`.
fn leading_level(rest: &str) -> Option<u8> {
    if !rest.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    u8::try_from(c_int(atoi(rest)).clamp(0, i32::from(MAX_LEVEL))).ok()
}

/// A number's text less the space around it, or `0` if that leaves nothing:
/// what C's `atoi` makes of an empty value (`--ttl=`, *measured*).
fn empty_is_0(v: &str) -> &str {
    match v.trim() {
        "" => "0",
        t => t,
    }
}

/// Apply a `-v…` argument (the part after `-v`). `-vN` sets the level; `-v`,
/// `-vv`, `-vvv` increment once per `v` (plus one for the `-v` itself).
fn apply_v(cfg: &mut RunConfig, rest: &str) {
    if let Some(level) = leading_level(rest) {
        cfg.verbose = level;
        if level == 0 {
            cfg.verbose_zero = true;
        }
    } else if rest.bytes().all(|b| b == b'v') {
        cfg.verbose = bump(cfg.verbose);
        for _ in rest.bytes() {
            cfg.verbose = bump(cfg.verbose);
        }
    } else {
        cfg.invalid
            .push(format!("Invalid argument to -v: \"{rest}\"."));
    }
}

/// Apply a `-d…` argument. Like `-v`, but nmap bumps/sets **both** debugging
/// and verbose (`o.debugging = o.verbose = box(0,10,i)`), and turns on
/// `--reason`, even at `-d0` (`o.reason = true`, `nmap.cc:1060`).
fn apply_d(cfg: &mut RunConfig, rest: &str) {
    if let Some(level) = leading_level(rest) {
        cfg.debugging = level;
        cfg.verbose = level;
        cfg.reason = true;
    } else if rest.bytes().all(|b| b == b'd') {
        cfg.debugging = bump(cfg.debugging);
        cfg.verbose = bump(cfg.verbose);
        for _ in rest.bytes() {
            cfg.debugging = bump(cfg.debugging);
            cfg.verbose = bump(cfg.verbose);
        }
        cfg.reason = true;
    } else {
        cfg.invalid
            .push(format!("Invalid argument to -d: \"{rest}\"."));
    }
}

/// What getopt says of `arg`, an option given last without the value it takes
/// (*measured* against 7.94, which then quits: `case '?'`, `nmap.cc:653`).
/// `-oN` and `-iL` are long options to it.
fn missing_value(arg: &str) -> String {
    // The letter that wants one is the last of those behind the dash.
    match arg.chars().last().filter(|_| is_short(arg)) {
        Some(letter) => format!("option requires an argument -- '{letter}'"),
        None => format!("option '{arg}' requires an argument"),
    }
}

/// Does `arg` name the long option `name`, in any spelling `getopt_long_only`
/// accepts? That is one dash or two, with the value attached after `=` or given
/// as the next argument: `--exclude`, `-exclude`, `--exclude=h`, `-exclude=h`.
///
/// Returns the prefix actually used, so [`long_opt_value`] slices the right
/// number of bytes off the attached form.
fn long_flag<'a>(arg: &str, name: &str, buf: &'a mut String) -> Option<&'a str> {
    for dashes in ["--", "-"] {
        buf.clear();
        buf.push_str(dashes);
        buf.push_str(name);
        if arg == buf
            || arg
                .strip_prefix(buf.as_str())
                .is_some_and(|r| r.starts_with('='))
        {
            return Some(buf.as_str());
        }
    }
    None
}

/// Value of a **long** option, which `getopt_long_only` accepts in four forms:
/// `--name value`, `--name=value`, `-name value` and `-name=value`. Returns the value
/// and how many *extra* arguments it took (0 or 1). `args[i]` is `prefix`, with
/// nothing or `=` behind it ([`long_flag`]).
///
/// With no value there, it is empty and still counted, which puts the parser past the
/// last argument: how [`parse_args`] knows to refuse the option ([`missing_value`]).
fn long_opt_value(args: &[String], i: usize, prefix: &str) -> (String, usize) {
    let attached = args[i].strip_prefix(prefix).unwrap_or_default();
    if let Some(v) = attached.strip_prefix('=') {
        (v.to_string(), 0)
    } else {
        let next = args.get(i.saturating_add(1)).cloned();
        (next.unwrap_or_default(), 1)
    }
}

/// C's `%g` with the default precision of 6 significant digits.
///
/// Reproduced because an operator who hits one of the messages that uses it
/// will be searching for C's exact wording, numbers included — the "since April
/// 2010" time guards, the two `gettoppts` refusals and the crossed rates all
/// print a number this way.
pub fn g6(v: f64) -> String {
    crate::nse::stdlib::strformat::c_g(v, 6)
}

/// How C phrases the "since April 2010" guard for a given option. Each of the
/// four shapes below is a distinct `fatal()` string in `nmap.cc`, differing in
/// the unit it converts to and in the fix it suggests, so one generic message
/// would be wrong for three of them.
#[derive(Clone, Copy)]
enum GuardPhrasing {
    /// `--min/max/initial-rtt-timeout`: "... is N seconds. Use "Nms" for N milliseconds."
    SecondsUseMs,
    /// `--scan-delay`: "... is N minutes. Use "Nms" for N milliseconds."
    MinutesUseMs,
    /// `--max-scan-delay`: "... is N minutes. If this is what you want, use "Ns"."
    MinutesUseS,
    /// `--host-timeout`: "... is N hours. If this is what you want, use "Ns"."
    HoursUseS,
}

impl GuardPhrasing {
    fn message(self, name: &str, raw: &str, ms: i64) -> String {
        #[allow(clippy::cast_precision_loss)]
        let secs = ms as f64 / 1000.0;
        let head = format!(
            "Since April 2010, the default unit for {name} is seconds, so your time of \"{raw}\" is"
        );
        match self {
            GuardPhrasing::SecondsUseMs => format!(
                "{head} {} seconds. Use \"{raw}ms\" for {} milliseconds.",
                g6(secs),
                g6(secs)
            ),
            GuardPhrasing::MinutesUseMs => format!(
                "{head} {:.1} minutes. Use \"{raw}ms\" for {} milliseconds.",
                secs / 60.0,
                g6(secs)
            ),
            GuardPhrasing::MinutesUseS => format!(
                "{head} {:.1} minutes. If this is what you want, use \"{raw}s\".",
                secs / 60.0
            ),
            GuardPhrasing::HoursUseS => format!(
                "{head} {:.1} hours. If this is what you want, use \"{raw}s\".",
                secs / 60.0 / 60.0
            ),
        }
    }
}

/// One `tval2msecs`-backed timing option, with the two checks C wraps around
/// every one of them.
///
/// The order is C's and it is load-bearing: the floor check runs first, so an
/// unparseable value (which `tval2msecs` reports and C represents as `-1`)
/// trips the floor and produces the floor's message, not a separate "cannot
/// parse" one. `--max-rtt-timeout zzz` says "must be at least 5ms" in C, and
/// says it here too.
///
/// The second check is the "since April 2010" footgun guard. A bare number this
/// large is almost certainly an operator who meant milliseconds, so C refuses
/// it — but the *same value with an explicit unit* is honoured, which is the
/// only reason [`crate::timespec::tval_unit`] exists.
fn time_option(
    cfg: &mut RunConfig,
    name: &str,
    raw: &str,
    floor: i64,
    floor_msg: &str,
    guard_ms: i64,
    phrasing: GuardPhrasing,
) -> Option<i64> {
    let ms = crate::timespec::tval2msecs(raw).unwrap_or(-1);
    if ms < floor {
        cfg.invalid.push(floor_msg.to_string());
        return None;
    }
    if ms >= guard_ms && crate::timespec::tval_unit(raw).is_none() {
        cfg.invalid.push(phrasing.message(name, raw, ms));
        return None;
    }
    Some(ms)
}

/// What C's `atoi` returns on an LP64 system: `(int) strtol(s, NULL, 10)`.
/// `strtol` saturates at the `long` bounds and the cast keeps the low 32 bits,
/// so `4294967297` is 1 and `99999999999999999999` is -1 (*measured* against
/// 7.94 through `--max-hostgroup`). [`atoi`] saturates a negative overflow at
/// `-i64::MAX`, one short of `LONG_MIN`; that is corrected here, at the cost of
/// reading a typed `-9223372036854775807` as `LONG_MIN` too (0, where C has 1).
fn c_int(n: i64) -> i32 {
    let n = if n == -i64::MAX { i64::MIN } else { n };
    // Truncation is the point: this is the C cast.
    #[allow(clippy::cast_possible_truncation)]
    let v = n as i32;
    v
}

/// C's `atoi` for a count option: a leading integer, or 0 when there is no
/// leading integer at all. `atoi` does not report failure, so `--max-retries
/// banana` is zero retries in C rather than an error, and the bound checks that
/// follow are the only validation there is.
// The only arithmetic is negating a non-negative `i64` that came from parsing
// digits, which saturates at `i64::MAX` and so cannot overflow on negation.
#[allow(clippy::arithmetic_side_effects)]
fn atoi(raw: &str) -> i64 {
    let t = raw.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let digits: String = t.chars().take_while(char::is_ascii_digit).collect();
    let v: i64 = digits
        .parse()
        .unwrap_or(if digits.is_empty() { 0 } else { i64::MAX });
    if neg {
        -v
    } else {
        v
    }
}

/// `-T`: the timing template.
///
/// C accepts a digit `0`-`5` by looking at the **first character only**, so
/// `-T4abc` is Aggressive there, and it has an easter egg: `-T11` prints a
/// message and silently means `-T5` (Insane). That last one is a trap — it
/// turns a typo of `-T1`, the second most cautious template, into the most
/// aggressive one — and reaching it in C also reads past the end of a stack
/// array. This port accepts exactly the digits `0`-`5` and the six names, and
/// refuses everything else. See `DIVERGENCES.md`.
fn parse_timing_template(cfg: &mut RunConfig, raw: &str) {
    let t = TimingTemplate::from_name(raw).or_else(|| {
        let mut chars = raw.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => c
                .to_digit(10)
                .and_then(|d| u8::try_from(d).ok().and_then(TimingTemplate::from_level)),
            _ => None,
        }
    });
    match t {
        Some(t) => cfg.timing_template = Some(t),
        None => cfg.invalid.push(format!(
            "Unknown timing mode (-T argument \"{raw}\").  Use either \"Paranoid\", \"Sneaky\", \"Polite\", \"Normal\", \"Aggressive\", \"Insane\" or a number from 0 (Paranoid) to 5 (Insane)"
        )),
    }
}

/// The warning for an `--exclude` with nothing in it.
const EMPTY_EXCLUDE: &str = "Warning: --exclude was given an empty list, so it excludes nothing.";

/// One `-oN`/`-oX`/`-oG` argument: refuse it, or keep it for the CLI to expand.
///
/// The strftime escapes are expanded by the CLI, not here, because expanding
/// them needs a clock and this module is pure — the property that lets the
/// whole option surface be unit-tested without one. `parse_args` therefore
/// stores the *unexpanded* name and [`crate::logfile::expand`] runs once, at
/// the boundary, against the scan's start time.
///
/// A refusal is recorded and the destination left unset, so the CLI reports it
/// and exits rather than writing to a name the operator did not intend.
/// Whether an output destination is stdout: `-` and no other (`log_open`,
/// `output.cc:1061`). An empty one is a file that cannot be opened.
pub fn is_stdout_dest(dest: &str) -> bool {
    dest == "-"
}

fn output_file(invalid: &mut Vec<String>, raw: &str, option: &str) -> Option<String> {
    match crate::logfile::validate(raw, option) {
        Err(e) => {
            invalid.push(e.message());
            None
        }
        Ok(()) => Some(raw.to_string()),
    }
}

/// What getopt says of `arg` if it gives a value to an option that takes none:
/// `--reason=x`.
fn unwanted_value(arg: &str) -> Option<String> {
    ["allports", "open", "reason"].iter().find_map(|name| {
        let mut buf = String::new();
        let key = long_flag(arg, name, &mut buf)?;
        Some(format!("option '{key}' doesn't allow an argument"))
    })
}

/// Whether `arg` is the long option for the version. The short one is read by
/// [`read_shorts`].
fn asks_version(arg: &str) -> bool {
    arg == "--version" || arg == "-version"
}

/// Whether `arg` is the long option for help, in the spellings 7.94 takes
/// (*measured*). `-he` is `--help` cut short, as no other option starts so; `-h` and
/// what follows it is the short one, unless it is the start of a long name
/// ([`is_short`]).
fn asks_help(arg: &str) -> bool {
    matches!(arg, "--help" | "-help" | "-hel" | "-he")
}

/// 7.94's long options (`nmap.cc:525-630`), but for a joke one that no short option
/// shares a letter with. One the port does not have is here all the same: getopt takes
/// an argument with one dash for a long option first, and only if none starts so for
/// short ones, so `-ns` is `--nsock-engine` and not `-n -s`.
const LONG_OPTIONS: &[&str] = &[
    "version",
    "verbose",
    "datadir",
    "servicedb",
    "versiondb",
    "debug",
    "help",
    "iflist",
    "release-memory",
    "nogcc",
    "max-os-tries",
    "max-parallelism",
    "min-parallelism",
    "timing",
    "max-rtt-timeout",
    "min-rtt-timeout",
    "initial-rtt-timeout",
    "excludefile",
    "exclude",
    "max-hostgroup",
    "min-hostgroup",
    "open",
    "scanflags",
    "defeat-rst-ratelimit",
    "defeat-icmp-ratelimit",
    "host-timeout",
    "scan-delay",
    "max-scan-delay",
    "max-retries",
    "oA",
    "oN",
    "oM",
    "oG",
    "oS",
    "oH",
    "oX",
    "iL",
    "iR",
    "sI",
    "source-port",
    "randomize-hosts",
    "nsock-engine",
    "proxies",
    "proxy",
    "discovery-ignore-rst",
    "osscan-limit",
    "osscan-guess",
    "fuzzy",
    "packet-trace",
    "version-trace",
    "data",
    "data-string",
    "data-length",
    "send-eth",
    "send-ip",
    "stylesheet",
    "no-stylesheet",
    "webxml",
    "rH",
    "vv",
    "ff",
    "privileged",
    "unprivileged",
    "mtu",
    "append-output",
    "noninteractive",
    "spoof-mac",
    "thc",
    "badsum",
    "ttl",
    "traceroute",
    "reason",
    "allports",
    "version-intensity",
    "version-light",
    "version-all",
    "system-dns",
    "resolve-all",
    "unique",
    "log-errors",
    "deprecated-xml-osclass",
    "dns-servers",
    "port-ratio",
    "exclude-ports",
    "top-ports",
    "script",
    "script-trace",
    "script-updatedb",
    "script-args",
    "script-args-file",
    "script-help",
    "script-timeout",
    "ip-options",
    "min-rate",
    "max-rate",
    "adler32",
    "stats-every",
    "disable-arp-ping",
    "route-dst",
    "resume",
];

/// Whether a short option takes a value (7.94's option string, `nmap.cc:653`).
#[derive(Clone, Copy, PartialEq)]
enum Takes {
    Nothing,
    /// What is behind it in the same argument, if anything is.
    Attached,
    /// What is behind it, or else the next argument.
    Value,
}

fn short_option(letter: char) -> Option<Takes> {
    match letter {
        '4' | '6' | 'A' | 'F' | 'f' | 'h' | 'I' | 'n' | 'q' | 'R' | 'r' | 'V' => {
            Some(Takes::Nothing)
        }
        'd' | 'O' | 'P' | 's' | 'v' => Some(Takes::Attached),
        'b' | 'D' | 'e' | 'g' | 'i' | 'M' | 'm' | 'o' | 'p' | 'S' | 'T' => Some(Takes::Value),
        _ => None,
    }
}

/// Whether getopt reads `arg` as short options: one dash, a letter it knows, and not
/// the name of a long option or the start of one. `-p=80` is not: `p` starts several.
fn is_short(arg: &str) -> bool {
    let Some(word) = arg.strip_prefix('-') else {
        return false;
    };
    let name = word.split('=').next().unwrap_or_default();
    word.chars().next().and_then(short_option).is_some()
        && (word.len() == 1 || !LONG_OPTIONS.iter().any(|long| long.starts_with(name)))
}

/// What [`parse_args`] has to know of the short options given once it has read all.
#[derive(Default)]
struct Given {
    /// Every scan type, once each, in command-line order.
    scans: Vec<ScanKind>,
    /// `-O` itself, as against the OS scan `-A` turns on only as root.
    explicit_os: bool,
}

/// How [`read_shorts`] ended.
enum Shorts {
    /// With this many further arguments taken (0 or 1).
    Read(usize),
    /// At a `-V` or `-h`, which ends the run (`cfg.show_version`, `cfg.show_help`).
    Answer,
}

/// Read the short options in `arg` ([`is_short`]) as getopt does: each letter behind
/// the dash is one, up to the first that takes a value, whose value is all that is
/// left, or `next`. So `-nvv` is `-n -vv`, and `-nT4` is `-n -T4`.
///
/// None of the rest is ever looked up as a long option, and it must not be taken for
/// one: `-nscript=x` has the scan types `cript=x`, and runs no script.
///
/// Stops at the first option that cannot be used, as 7.94 does.
fn read_shorts(cfg: &mut RunConfig, given: &mut Given, arg: &str, next: Option<&String>) -> Shorts {
    let complaints = |cfg: &RunConfig| cfg.invalid.len().saturating_add(cfg.unrecognized.len());
    let before = complaints(cfg);
    let mut extra = 0;
    let mut letters = arg.strip_prefix('-').unwrap_or_default().chars();
    while let Some(letter) = letters.next() {
        let takes = short_option(letter);
        let attached = match takes {
            Some(Takes::Attached | Takes::Value) => {
                std::mem::replace(&mut letters, "".chars()).as_str()
            }
            _ => "",
        };
        let value = if takes == Some(Takes::Value) && attached.is_empty() {
            extra = 1;
            next.map_or("", String::as_str)
        } else {
            attached
        };
        match letter {
            'V' | 'h' => {
                // Given after an option that failed, it is not reached.
                if Failed::at(cfg).is_none() {
                    cfg.show_version = letter == 'V';
                    cfg.show_help = letter == 'h';
                }
                return Shorts::Answer;
            }
            '6' => cfg.ipv6 = true,
            // The aggressive set: OS and version detection, and scripts
            // (`delayed_options.advanced`, `nmap.cc:1452`). Traceroute is the part
            // not implemented.
            'A' => {
                cfg.os_detection = true;
                cfg.service_version = true;
                cfg.script = true;
            }
            'd' => apply_d(cfg, value),
            // Fast scan. C sets `o.fastscan`, which `gettoppts` turns into
            // `level = 100` when no explicit level was given.
            'F' => cfg.fast_scan = true,
            'M' => max_parallelism(cfg, value),
            // `nmap.cc:1120-1127`.
            'O' => match value.chars().next() {
                None | Some('2') => {
                    cfg.os_detection = true;
                    given.explicit_os = true;
                }
                Some('1') => cfg.invalid.push(
                    "First-generation OS detection (-O1) is no longer supported. Use -O instead."
                        .to_string(),
                ),
                Some(_) => cfg.invalid.push("Unknown argument to -O.".to_string()),
            },
            'P' if value == "n" => cfg.assume_up = true,
            'P' if value.len() > 1 && !value.starts_with(['S', 'T', 'A', 'U', 'Y', 'B', 'O']) => {
                cfg.invalid.push(format!("Unknown -P option -P{value}."));
            }
            'p' => only_once(
                &mut cfg.invalid,
                &mut cfg.port_spec,
                value.to_string(),
                "Only 1 -p option allowed, separate multiple ranges with commas.",
            ),
            'S' => {
                cfg.raw_scan_options = true;
                // 7.94 goes on to say how to give decoys, which the port has not.
                only_once(
                    &mut cfg.invalid,
                    &mut cfg.spoof_source,
                    value.to_string(),
                    "You can only use the source option once!",
                );
            }
            's' => read_scan_types(cfg, given, value, arg),
            'T' => parse_timing_template(cfg, value),
            'v' => apply_v(cfg, value),
            // The old `-i FILE`, which the port does not have. 7.94 reads `-iLhosts`
            // as it, and so the file `Lhosts`, if there is one.
            'i' if attached.starts_with('L') => cfg.invalid.push(format!(
                "You are using a deprecated option in a dangerous way. Did you mean: -iL {}",
                &attached[1..]
            )),
            // The old `-o FILE`, which the port does not have either. `-oNout` is it, with
            // the value `Nout`, and 7.94 refuses that (`test_file_name`,
            // `nmap.cc:501-509`).
            'o' => match crate::logfile::validate(value, "o") {
                Err(e @ crate::logfile::FileNameError::DeprecatedFormatLetter { .. }) => {
                    cfg.invalid.push(e.message());
                }
                _ => unsupported(cfg, letter, attached, arg),
            },
            _ if ALREADY_SATISFIED
                .iter()
                .any(|(o, _)| o.strip_prefix('-').is_some_and(|o| o.chars().eq([letter]))) => {}
            _ => unsupported(cfg, letter, attached, arg),
        }
        if complaints(cfg) > before {
            break;
        }
    }
    Shorts::Read(extra)
}

/// Record a short option the port does not have, and the argument it was in if it was
/// not all of it.
fn unsupported(cfg: &mut RunConfig, letter: char, value: &str, arg: &str) {
    let option = format!("-{letter}{value}");
    cfg.unrecognized.push(if option == arg {
        option
    } else {
        format!("{option} (in {arg})")
    });
}

/// The scan types behind an `-s`, one letter each (`nmap.cc:1279-1359`): `-sVC` is
/// `-sV -sC`. Stops at the first that cannot be used.
fn read_scan_types(cfg: &mut RunConfig, given: &mut Given, types: &str, arg: &str) {
    if types.is_empty() {
        cfg.invalid.push(
            "An option is required for -s, most common are -sT (tcp scan), -sS (SYN scan), \
             -sF (FIN scan), -sU (UDP scan) and -sn (Ping scan)"
                .to_string(),
        );
    }
    for letter in types.chars() {
        let kind = match letter {
            'T' => ScanKind::Connect,
            'S' => ScanKind::Syn,
            'U' => ScanKind::Udp,
            'A' => ScanKind::Ack,
            'W' => ScanKind::Window,
            'M' => ScanKind::Maimon,
            'F' => ScanKind::Fin,
            'N' => ScanKind::Null,
            'X' => ScanKind::Xmas,
            'L' => ScanKind::List,
            'V' => {
                cfg.service_version = true;
                continue;
            }
            // Scripts on; with no `--script`, the `default` category.
            'C' => {
                cfg.script = true;
                continue;
            }
            // 7.94's, which the port does not have.
            'n' | 'P' | 'B' | 'O' | 'R' | 'Y' | 'Z' => {
                return unsupported(cfg, 's', letter.encode_utf8(&mut [0; 4]), arg);
            }
            _ => {
                cfg.invalid.push(format!("Scantype {letter} not supported"));
                return;
            }
        };
        set_scan(cfg, &mut given.scans, kind);
    }
}

/// `-M`, or `--max-parallelism`.
fn max_parallelism(cfg: &mut RunConfig, v: &str) {
    let n = c_int(atoi(v));
    if n < 1 {
        cfg.invalid
            .push("Argument to -M must be at least 1!".to_string());
        return;
    }
    if n > 900 {
        cfg.warnings.push(
            "Warning: Your max-parallelism (-M) option is extraordinarily high, which can hurt reliability".to_string(),
        );
    }
    cfg.max_parallelism = u32::try_from(n).ok();
}

/// Whether `arg` starts with a dash that is not `-`, as an editor or a web page may
/// have made of one: U+2010 to U+2015, or the two dashes of Windows' code pages (bytes
/// 0x96 and 0x97, here as [`crate::argtext`] carries them). Read as a target it
/// would cost the run the option: `–exclude h` scanned `h`.
fn starts_with_another_dash(arg: &str) -> bool {
    matches!(
        arg.chars().next(),
        Some('\u{2010}'..='\u{2015}' | '\u{10FF96}' | '\u{10FF97}')
    )
}

/// Parse argv (without the program name) into a [`RunConfig`]. Total and
/// panic-free over any input.
// Index arithmetic is bounded by `args.len()` and only ever advances.
#[allow(clippy::arithmetic_side_effects)]
pub fn parse_args(args: &[String]) -> RunConfig {
    let mut cfg = RunConfig::default();
    let mut keybuf = String::new();
    let mut keybuf2 = String::new();
    let mut given = Given::default();
    // Before any option is read, as in 7.94 (`nmap.cc:632-649`).
    if let Some(i) = args.iter().position(|a| starts_with_another_dash(a)) {
        cfg.invalid.push(format!(
            "Unparseable option (dash, not '-') in argument {}",
            i + 1
        ));
        return cfg;
    }
    let mut i = 0;
    while i < args.len() {
        let s = args[i].as_str();
        let mut consumed_extra = 0;
        let complaints = cfg.invalid.len();
        let failed = Failed::at(&cfg);
        match s {
            // The end of the options: a target after it may start with a dash.
            "--" => {
                for (at, target) in args.iter().enumerate().skip(i + 1) {
                    cfg.targets.push(target.clone());
                    cfg.target_positions.push(at);
                }
                break;
            }
            // 7.94 prints and exits as it reads either (`nmap.cc:1079-1081`,
            // `:1404-1411`): what follows is not looked at, nor are the checks made
            // after every option. It does not get here past an option it refused.
            _ if asks_version(s) || asks_help(s) => {
                if failed.is_none() {
                    cfg.show_version = asks_version(s);
                    cfg.show_help = !cfg.show_version;
                    return cfg;
                }
            }
            _ if is_short(s) => {
                match read_shorts(&mut cfg, &mut given, s, args.get(i.saturating_add(1))) {
                    Shorts::Read(extra) => consumed_extra = extra,
                    Shorts::Answer if failed.is_none() => return cfg,
                    Shorts::Answer => {}
                }
            }
            "--verbose" => cfg.verbose = bump(cfg.verbose),
            // `{"debug", optional_argument, 0, 'd'}` (`nmap.cc:531`): `-d`.
            "--debug" => apply_d(&mut cfg, ""),
            // A long option of its own to getopt, which adds 2 (`nmap.cc:946-949`).
            "-vv" | "--vv" => apply_v(&mut cfg, "v"),
            // Accepted as a no-op: see ALREADY_SATISFIED.
            _ if ALREADY_SATISFIED.iter().any(|(opt, _)| *opt == s) => {}
            // `--allports` takes no argument. It only widens what `-sV`
            // probes; see the field docs for why it is not related to
            // `--exclude-ports` despite the name.
            "--allports" | "-allports" => cfg.allports = true,
            // `--open` also sets C's `defeat_rst_ratelimit`, with the comment
            // "If they only want open, don't spend extra time (potentially)
            // distinguishing closed from filtered": a closed answer to a
            // retransmission then adjusts no timing. `timing_params` carries
            // it to the scan engine (`TimingParams::defeat_rst_ratelimit`).
            "--open" | "-open" => cfg.open_only = true,
            "--reason" | "-reason" => cfg.reason = true,
            // ---- port selection (M7.8) ----------------------------------
            // `--top-ports` and `--port-ratio` write the SAME field in C
            // (`o.topportlevel`), so the last one wins. Mirrored exactly: two
            // separate fields would let both apply and silently invent a
            // combination nmap has no way to express.
            _ if long_flag(s, "top-ports", &mut keybuf).is_some() => {
                let key = long_flag(s, "top-ports", &mut keybuf2).unwrap_or("--top-ports");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // C: `strtod`, then reject anything below 1 or non-integral.
                // The tail is ignored, so `--top-ports 5abc` is five and
                // `--top-ports 0x10` is sixteen -- both confirmed against the
                // reference, both a consequence of using strtod at all.
                let level = crate::timespec::strtod_value(&v);
                if !level.is_finite() || level < 1.0 || level.trunc() != level {
                    cfg.invalid
                        .push("--top-ports should be an integer 1 or greater".to_string());
                } else {
                    cfg.top_port_level = Some(level);
                }
            }
            _ if long_flag(s, "port-ratio", &mut keybuf).is_some() => {
                let key = long_flag(s, "port-ratio", &mut keybuf2).unwrap_or("--port-ratio");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                let level = crate::timespec::strtod_value(&v);
                // C's range test is `< 0 || >= 1`, so zero passes HERE and is
                // caught later by gettoppts ("should be a positive ratio below
                // 1"). Both messages are reproduced, at the same two points.
                // C's test is `< 0 || >= 1`, i.e. the half-open range [0, 1).
                if !level.is_finite() || !(0.0..1.0).contains(&level) {
                    cfg.invalid
                        .push("--port-ratio should be between [0 and 1)".to_string());
                } else {
                    cfg.top_port_level = Some(level);
                }
            }
            _ if long_flag(s, "exclude-ports", &mut keybuf).is_some() => {
                let key = long_flag(s, "exclude-ports", &mut keybuf2).unwrap_or("--exclude-ports");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                only_once(
                    &mut cfg.invalid,
                    &mut cfg.exclude_ports,
                    v,
                    "Only 1 --exclude-ports option allowed, separate multiple ranges with commas.",
                );
            }

            // ---- the -T group (M7.7) ------------------------------------
            // `--max-rtt-timeout` before `--max-retries`? No: they share no
            // prefix. But `--max-scan-delay` and `--max-retries` do not either,
            // so these may be ordered freely — unlike --excludefile/--exclude.
            _ if long_flag(s, "max-rtt-timeout", &mut keybuf).is_some() => {
                let key =
                    long_flag(s, "max-rtt-timeout", &mut keybuf2).unwrap_or("--max-rtt-timeout");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // C checks `l < 5` BEFORE the unit guard, and warns below 20ms.
                cfg.max_rtt_timeout_ms = time_option(
                    &mut cfg,
                    "--max-rtt-timeout",
                    &v,
                    5,
                    "Bogus --max-rtt-timeout argument specified, must be at least 5ms",
                    50 * 1000,
                    GuardPhrasing::SecondsUseMs,
                );
                if let Some(ms) = cfg.max_rtt_timeout_ms {
                    if ms < 20 {
                        cfg.warnings.push(format!(
                            "WARNING: You specified a round-trip time timeout ({ms} ms) that is EXTRAORDINARILY SMALL.  Accuracy may suffer."
                        ));
                    }
                }
            }
            _ if long_flag(s, "min-rtt-timeout", &mut keybuf).is_some() => {
                let key =
                    long_flag(s, "min-rtt-timeout", &mut keybuf2).unwrap_or("--min-rtt-timeout");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.min_rtt_timeout_ms = time_option(
                    &mut cfg,
                    "--min-rtt-timeout",
                    &v,
                    0,
                    "Bogus --min-rtt-timeout argument specified",
                    50 * 1000,
                    GuardPhrasing::SecondsUseMs,
                );
            }
            _ if long_flag(s, "initial-rtt-timeout", &mut keybuf).is_some() => {
                let key = long_flag(s, "initial-rtt-timeout", &mut keybuf2)
                    .unwrap_or("--initial-rtt-timeout");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // C's floor here is `l <= 0`, not `l < 0`: an initial RTT of
                // zero is refused where a minimum of zero is allowed.
                cfg.initial_rtt_timeout_ms = time_option(
                    &mut cfg,
                    "--initial-rtt-timeout",
                    &v,
                    1,
                    "Bogus --initial-rtt-timeout argument specified.  Must be positive",
                    50 * 1000,
                    GuardPhrasing::SecondsUseMs,
                );
            }
            // BEFORE `--scan-delay`: `--max-scan-delay` would otherwise never
            // match, because `long_flag(s, "scan-delay")` does not match it —
            // but the reverse ordering trap is the same shape as
            // --excludefile/--exclude, so keep the specific one first as a rule.
            _ if long_flag(s, "max-scan-delay", &mut keybuf).is_some() => {
                let key =
                    long_flag(s, "max-scan-delay", &mut keybuf2).unwrap_or("--max-scan-delay");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.max_scan_delay_ms = time_option(
                    &mut cfg,
                    "--max-scan-delay",
                    &v,
                    0,
                    "Bogus --max-scan-delay argument specified.",
                    100 * 1000,
                    GuardPhrasing::MinutesUseS,
                );
            }
            _ if long_flag(s, "scan-delay", &mut keybuf).is_some() => {
                let key = long_flag(s, "scan-delay", &mut keybuf2).unwrap_or("--scan-delay");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.scan_delay_ms = time_option(
                    &mut cfg,
                    "--scan-delay",
                    &v,
                    0,
                    "Bogus --scan-delay argument specified.",
                    100 * 1000,
                    GuardPhrasing::MinutesUseMs,
                );
            }
            _ if long_flag(s, "host-timeout", &mut keybuf).is_some() => {
                let key = long_flag(s, "host-timeout", &mut keybuf2).unwrap_or("--host-timeout");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // The guard here is 10000 seconds, not 50 or 100: a host
                // timeout legitimately runs to hours.
                cfg.host_timeout_ms = time_option(
                    &mut cfg,
                    "--host-timeout",
                    &v,
                    0,
                    "Bogus --host-timeout argument specified",
                    10_000 * 1000,
                    GuardPhrasing::HoursUseS,
                );
            }
            _ if long_flag(s, "max-retries", &mut keybuf).is_some() => {
                let key = long_flag(s, "max-retries", &mut keybuf2).unwrap_or("--max-retries");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                let n = c_int(atoi(&v));
                if n < 0 {
                    cfg.invalid.push("max-retries must be positive".to_string());
                } else {
                    cfg.max_retries = u32::try_from(n).ok();
                }
            }
            _ if long_flag(s, "min-parallelism", &mut keybuf).is_some() => {
                let key =
                    long_flag(s, "min-parallelism", &mut keybuf2).unwrap_or("--min-parallelism");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                let n = c_int(atoi(&v));
                if n < 1 {
                    cfg.invalid
                        .push("Argument to --min-parallelism must be at least 1!".to_string());
                } else {
                    if n > 100 {
                        cfg.warnings.push(
                            "Warning: Your --min-parallelism option is pretty high!  This can hurt reliability.".to_string(),
                        );
                    }
                    cfg.min_parallelism = u32::try_from(n).ok();
                }
            }
            _ if long_flag(s, "max-parallelism", &mut keybuf).is_some() => {
                let key =
                    long_flag(s, "max-parallelism", &mut keybuf2).unwrap_or("--max-parallelism");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                max_parallelism(&mut cfg, &v);
            }
            _ if long_flag(s, "max-hostgroup", &mut keybuf).is_some() => {
                let key = long_flag(s, "max-hostgroup", &mut keybuf2).unwrap_or("--max-hostgroup");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // `o.setMaxHostGroupSz(atoi(optarg))` (`nmap.cc:710-711`;
                // `NmapOps.cc:584-589`). The `int` becomes the `unsigned` the
                // setter takes, and is compared unsigned.
                let sz = c_int(atoi(&v)).cast_unsigned();
                let min = cfg.min_hostgroup.unwrap_or(1);
                if cfg.hostgroup_fatal.is_none() {
                    if sz < min {
                        cfg.hostgroup_fatal = Some(format!(
                            "Maximum host group size may not be set to less than the minimum size (currently {})",
                            min.cast_signed()
                        ));
                    } else if sz == 0 {
                        // Reached only after `--min-hostgroup 0`.
                        cfg.hostgroup_fatal = Some("Max host size must be at least 1".to_string());
                    } else {
                        cfg.max_hostgroup = Some(sz);
                    }
                }
            }
            _ if long_flag(s, "min-hostgroup", &mut keybuf).is_some() => {
                let key = long_flag(s, "min-hostgroup", &mut keybuf2).unwrap_or("--min-hostgroup");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // `o.setMinHostGroupSz(atoi(optarg))`, then the warning
                // (`nmap.cc:712-715`; `NmapOps.cc:578-582`).
                let n = c_int(atoi(&v));
                let sz = n.cast_unsigned();
                let max = cfg.max_hostgroup.unwrap_or(100_000);
                if cfg.hostgroup_fatal.is_none() {
                    if sz > max {
                        cfg.hostgroup_fatal = Some(format!(
                            "Minimum host group size may not be set to greater than maximum size (currently {})",
                            max.cast_signed()
                        ));
                    } else {
                        cfg.min_hostgroup = Some(sz);
                        if n > 100 {
                            cfg.warnings.push(
                                "Warning: You specified a highly aggressive --min-hostgroup."
                                    .to_string(),
                            );
                        }
                    }
                }
            }
            // nmap accepts both spellings for the same behaviour.
            "--osscan-guess" | "--fuzzy" => cfg.osscan_guess = true,
            "--osscan-limit" => cfg.osscan_limit = true,
            _ if long_flag(s, "max-os-tries", &mut keybuf).is_some() => {
                let key = long_flag(s, "max-os-tries", &mut keybuf2).unwrap_or("--max-os-tries");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                match usize::try_from(c_int(atoi(&v))) {
                    Ok(n @ 1..=50) => cfg.max_os_tries = Some(n),
                    _ => cfg.invalid.push(
                        "Bogus --max-os-tries argument specified, must be between 1 and 50 \
                         (inclusive)"
                            .to_string(),
                    ),
                }
            }
            // ---- NSE (M6.4e) --------------------------------------------
            // Matched before any long option that is a prefix of another:
            // `--script` is a prefix of `--script-args`, so the longer names
            // come first.
            _ if long_flag(s, "script-args-file", &mut keybuf).is_some() => {
                let key =
                    long_flag(s, "script-args-file", &mut keybuf2).unwrap_or("--script-args-file");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.script_args_file = Some(v);
            }
            _ if long_flag(s, "script-args", &mut keybuf).is_some() => {
                let key = long_flag(s, "script-args", &mut keybuf2).unwrap_or("--script-args");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.script_args = Some(v);
            }
            _ if long_flag(s, "script-timeout", &mut keybuf).is_some() => {
                let key =
                    long_flag(s, "script-timeout", &mut keybuf2).unwrap_or("--script-timeout");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // `if (d < 0 || d > LONG_MAX) fatal(...)`; `tval2secs`'s -1
                // failure is caught by the first test.
                let d = crate::timespec::tval2secs(&v);
                #[allow(clippy::cast_precision_loss)]
                let too_big = d > i64::MAX as f64;
                if d.is_nan() || d < 0.0 || too_big {
                    cfg.invalid
                        .push("Bogus --script-timeout argument specified".to_string());
                } else {
                    cfg.script_timeout = Some(d);
                }
            }
            _ if long_flag(s, "script", &mut keybuf).is_some() => {
                let key = long_flag(s, "script", &mut keybuf2).unwrap_or("--script");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.script = true;
                cfg.script_rules.extend(
                    crate::nse::selection::split_arg(v.as_bytes())
                        .into_iter()
                        .map(|r| String::from_utf8_lossy(r).into_owned()),
                );
            }
            _ if long_flag(s, "datadir", &mut keybuf).is_some() => {
                let key = long_flag(s, "datadir", &mut keybuf2).unwrap_or("--datadir");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.datadir = Some(v);
            }
            "--version-light" => {
                cfg.service_version = true;
                cfg.version_intensity = 2; // nmap: light = intensity 2
            }
            "--version-all" => {
                cfg.service_version = true;
                cfg.version_intensity = 9; // nmap: all = intensity 9
            }
            "--version-trace" => {
                // Raises verbosity of the version scan; treat as a debug bump.
                cfg.service_version = true;
                cfg.debugging = bump(cfg.debugging);
            }
            _ if long_flag(s, "version-intensity", &mut keybuf).is_some() => {
                let key = long_flag(s, "version-intensity", &mut keybuf2)
                    .unwrap_or("--version-intensity");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                // As in C, junk reads as 0, the lightest scan.
                match u8::try_from(c_int(atoi(&v))) {
                    Ok(n @ 0..=9) => cfg.version_intensity = n,
                    _ => cfg
                        .invalid
                        .push("version-intensity must be between 0 and 9".to_string()),
                }
            }
            // Packet-shaping options (M7.5). These affect only raw probes; the
            // CLI warns when the chosen scan cannot honour them, as C does at
            // nmap.cc:1817. Each sets `raw_scan_options` for exactly that check.
            "--badsum" | "-badsum" => {
                cfg.bad_sum = true;
                cfg.raw_scan_options = true;
            }
            _ if long_flag(s, "ttl", &mut keybuf).is_some() => {
                let key = long_flag(s, "ttl", &mut keybuf2).unwrap_or("--ttl");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                cfg.raw_scan_options = true;
                // C: `o.ttl = atoi(optarg)` then fatal unless 0..=255. `atoi`
                // yields 0 for junk, which would silently become a valid TTL of
                // 0, and 5 for "5x" — so parse strictly and refuse the junk
                // rather than inventing a value the operator did not write.
                // The message is C's. So are refused a `-0`, and a value past
                // an `int`, which `atoi` cuts to one that may be in range.
                // An empty value is no junk but nothing, and 0 as in C.
                match empty_is_0(&v).parse::<u8>() {
                    Ok(n) => cfg.ttl = Some(n),
                    Err(_) => cfg.invalid.push(
                        "ttl option must be a number between 0 and 255 (inclusive)".to_string(),
                    ),
                }
            }
            // Scope options. These take a value, so they MUST consume it: an
            // unimplemented value-taking option used to leave its argument in
            // argv where the positional handler read it as a target, which is
            // how `--exclude H` got H scanned (M7.0). Now they are implemented,
            // and `long_opt_value` consumes the argument in either spelling.
            _ if long_flag(s, "excludefile", &mut keybuf).is_some() => {
                let key = long_flag(s, "excludefile", &mut keybuf2).unwrap_or("--excludefile");
                let (v, adv) = long_opt_value(args, i, key);
                cfg.exclude_file = Some(v);
                consumed_extra = adv;
            }
            // AFTER excludefile: `--exclude` is a prefix of it, and matching in
            // the other order would read `--excludefile x` as `--exclude` with
            // the attached value "file", silently excluding a host named "file"
            // and leaving the real list unread.
            _ if long_flag(s, "exclude", &mut keybuf).is_some() => {
                let key = long_flag(s, "exclude", &mut keybuf2).unwrap_or("--exclude");
                let (v, adv) = long_opt_value(args, i, key);
                cfg.exclude = Some(v);
                consumed_extra = adv;
            }
            // `-iL` and `--iL` both, as with the output flags: getopt_long_only
            // matches a long option after one dash or two.
            _ if long_flag(s, "iL", &mut keybuf).is_some() => {
                let key = long_flag(s, "iL", &mut keybuf2).unwrap_or("-iL");
                let (v, adv) = long_opt_value(args, i, key);
                only_once(
                    &mut cfg.invalid,
                    &mut cfg.input_file,
                    v,
                    "Only one input filename allowed",
                );
                consumed_extra = adv;
            }
            // Both spellings, because C nmap accepts both. `getopt_long_only`
            // (nmap.cc:653) matches a long option after a SINGLE dash, and the
            // table carries "oN"/"oX"/"oG" as long options — so `-oN f` and
            // `--oN f` are the same command there. This port matched only the
            // short spelling, so `--oN` was refused while `-oN` worked: a parity
            // gap in a feature that is fully implemented, and one found by
            // running the binary rather than reading it (as M7.0's was).
            // Each of these validates its argument and expands the
            // strftime-style escapes in it, exactly as C does for all four
            // (`nmap.cc:890-915`). Before M7.9 this port did neither, so
            // `-oN scan-%Y%m%d.txt` wrote a file literally called
            // `scan-%Y%m%d.txt` -- one file silently overwritten every night
            // where the operator asked for a dated series -- and `-oN -foo`
            // happily created a file whose name later shell commands read as a
            // flag.
            _ if long_flag(s, "oN", &mut keybuf).is_some() => {
                let key = long_flag(s, "oN", &mut keybuf2).unwrap_or("-oN");
                let (v, adv) = long_opt_value(args, i, key);
                cfg.out_normal = output_file(&mut cfg.invalid, &v, "oN");
                consumed_extra = adv;
            }
            _ if long_flag(s, "oX", &mut keybuf).is_some() => {
                let key = long_flag(s, "oX", &mut keybuf2).unwrap_or("-oX");
                let (v, adv) = long_opt_value(args, i, key);
                cfg.out_xml = output_file(&mut cfg.invalid, &v, "oX");
                consumed_extra = adv;
            }
            _ if long_flag(s, "oG", &mut keybuf).is_some() => {
                let key = long_flag(s, "oG", &mut keybuf2).unwrap_or("-oG");
                let (v, adv) = long_opt_value(args, i, key);
                cfg.out_grep = output_file(&mut cfg.invalid, &v, "oG");
                consumed_extra = adv;
            }
            // `-oA <base>`: all three formats at once, as <base>.nmap,
            // <base>.gnmap and <base>.xml. The suffixes are not the option
            // letters, and `-oA` does NOT imply `-oS`.
            //
            // It sets the same three fields the individual options do, so a
            // later `-oN` overrides just that one -- which is C's behaviour,
            // since they all assign to the same `delayed_options` members in
            // argument order.
            _ if long_flag(s, "oA", &mut keybuf).is_some() => {
                let key = long_flag(s, "oA", &mut keybuf2).unwrap_or("-oA");
                let (v, adv) = long_opt_value(args, i, key);
                consumed_extra = adv;
                match crate::logfile::validate(&v, "oA") {
                    Err(e) => cfg.invalid.push(e.message()),
                    Ok(()) => {
                        // The suffix is appended BEFORE expansion, which is
                        // safe because no suffix contains a '%': expanding
                        // "s-%Y" and then appending ".nmap" gives the same
                        // string as appending first and expanding after.
                        let (normal, grep, xml) = crate::logfile::all_formats(&v);
                        cfg.out_normal = Some(normal);
                        cfg.out_grep = Some(grep);
                        cfg.out_xml = Some(xml);
                    }
                }
            }
            _ if long_flag(s, "min-rate", &mut keybuf).is_some() => {
                (cfg.min_rate, consumed_extra) = rate_option(&mut cfg, args, i, "min-rate");
            }
            _ if long_flag(s, "max-rate", &mut keybuf).is_some() => {
                (cfg.max_rate, consumed_extra) = rate_option(&mut cfg, args, i, "max-rate");
            }
            // Known, and still not usable as spelled.
            _ if unwanted_value(s).is_some() => cfg.invalid.extend(unwanted_value(s)),
            // Any other dash-led token longer than "-" is an option we don't
            // parse yet — record it rather than misread it as a target.
            _ if s.starts_with('-') && s.len() > 1 => cfg.unrecognized.push(s.to_string()),
            // Everything else is a target expression.
            _ => {
                cfg.targets.push(s.to_string());
                cfg.target_positions.push(i);
            }
        }
        i += 1 + consumed_extra;
        // 7.94 quits at the first option it cannot use, so what a later one
        // got wrong is not said, unless it is the same kind of complaint.
        if let Some(first) = failed {
            first.keep_only(&mut cfg);
        }
        if i > args.len() {
            // This last option's value is missing: say that, not what its
            // handler made of an empty one, and leave it at that, as getopt
            // ends the run here. But an earlier option that 7.94 would have
            // quit at, for not knowing it or for a host group bound it could
            // not use, is what is said.
            cfg.invalid.truncate(complaints);
            if !matches!(failed, Some(Failed::Unrecognized)) {
                cfg.unrecognized.clear();
            }
            if matches!(failed, None | Some(Failed::Invalid)) {
                cfg.hostgroup_fatal = None;
                cfg.invalid.push(missing_value(s));
            }
        }
    }
    // After every option, as `nmap.cc:1550` does: verbosity 2 or more turns
    // on `--reason`, however it was reached (`-vv`, `-v -v`, `-v2`, `-d2`).
    if cfg.verbose > 1 {
        cfg.reason = true;
    }
    // The checks 7.94 makes after every option are not reached by a run that
    // has already failed.
    if Failed::at(&cfg).is_some() {
        return cfg;
    }
    if let Some(msg) = scan_types_error(&given.scans) {
        cfg.invalid.push(msg);
    } else if cfg.scan == ScanKind::List && given.explicit_os {
        // `-O` with no port scan: 7.94's `fatal` (`NmapOps.cc:486-487`); the
        // port had listed the hosts and dropped the OS scan. Without root 7.94
        // refuses `-O` earlier, for want of root (`NmapOps.cc:455`). `-A`
        // alone is let through: 7.94's `-A` turns the OS scan on only as root
        // (`nmap.cc:1457-1460`), so without root it lists the hosts, and the
        // port cannot tell root here (`one-scan-type-per-run`).
        cfg.invalid.push(
            "WARNING: OS Scan is unreliable without a port scan.  You need to use a scan \
             type along with it, such as -sS, -sT, -sF, etc instead of -sn"
                .to_string(),
        );
    }
    // `NmapOps.cc:522-524`.
    if let (Some(min), Some(max)) = (cfg.min_rate, cfg.max_rate) {
        if min > max {
            cfg.invalid.push(format!(
                "--min-rate={} must be less than or equal to --max-rate={}",
                g6(min),
                g6(max)
            ));
        }
    }
    cfg
}

/// Keep the value of an option that may be given once. A second is refused with
/// 7.94's words: to use either alone would scan, or leave out, something other than
/// was asked.
fn only_once(invalid: &mut Vec<String>, slot: &mut Option<String>, v: String, says: &str) {
    if slot.is_some() {
        invalid.push(says.to_string());
    } else {
        *slot = Some(v);
    }
}

/// Which kind of complaint the options so far have drawn. There is at most one,
/// that of the first option that failed ([`Failed::keep_only`]).
#[derive(Clone, Copy)]
enum Failed {
    /// `cfg.invalid`
    Invalid,
    /// `cfg.hostgroup_fatal`
    HostGroup,
    /// `cfg.unrecognized`
    Unrecognized,
}

impl Failed {
    fn at(cfg: &RunConfig) -> Option<Failed> {
        if !cfg.invalid.is_empty() {
            Some(Failed::Invalid)
        } else if cfg.hostgroup_fatal.is_some() {
            Some(Failed::HostGroup)
        } else if !cfg.unrecognized.is_empty() {
            Some(Failed::Unrecognized)
        } else {
            None
        }
    }

    /// Drop the complaints of any other kind.
    fn keep_only(self, cfg: &mut RunConfig) {
        if !matches!(self, Failed::Invalid) {
            cfg.invalid.clear();
        }
        if !matches!(self, Failed::HostGroup) {
            cfg.hostgroup_fatal = None;
        }
        if !matches!(self, Failed::Unrecognized) {
            cfg.unrecognized.clear();
        }
    }
}

/// Record a scan type. The last one given is the one `cfg.scan` names; every
/// one given is kept, so a combination the port cannot run is refused rather
/// than all but one being dropped (`scan_types_error`).
fn set_scan(cfg: &mut RunConfig, kinds: &mut Vec<ScanKind>, kind: ScanKind) {
    cfg.scan = kind;
    if !kinds.contains(&kind) {
        kinds.push(kind);
    }
}

/// Why the scan types given cannot be run together, if they cannot.
///
/// - `-sL` with any other: 7.94's `fatal`, "-sL and -sn (skip port scan) are
///   not valid with any other scan types" (*measured*, `-sL -sS`).
/// - Two TCP scan types: 7.94's `fatal` (`NmapOps.cc:464-465`).
/// - A TCP scan type with `-sU`: 7.94 runs both, each over its own ports. The
///   port runs one scan type per run, and used to keep the last and drop the
///   rest, warning that the dropped one was never given. It refuses instead:
///   a scan the operator asked for must not silently not happen
///   (`one-scan-type-per-run`).
///
/// The same scan type twice is one scan type, as in C, where each sets a flag.
fn scan_types_error(kinds: &[ScanKind]) -> Option<String> {
    if kinds.len() < 2 {
        return None;
    }
    if kinds.contains(&ScanKind::List) {
        return Some(
            "-sL and -sn (skip port scan) are not valid with any other scan types".to_string(),
        );
    }
    let tcp = kinds.iter().filter(|k| **k != ScanKind::Udp).count();
    if tcp > 1 {
        return Some(
            "You specified more than one type of TCP scan.  Please choose only one of -sA, -b, \
             -sT, -sF, -sI, -sM, -sN, -sS, -sW, and -sX"
                .to_string(),
        );
    }
    let tcp_flag = kinds
        .iter()
        .find(|k| **k != ScanKind::Udp)
        .map_or("a TCP scan type", |k| scan_flag(*k));
    Some(format!(
        "{tcp_flag} with -sU: nmap-rs runs one scan type per run, and will not drop one \
         of them. Run the TCP and the UDP scan separately."
    ))
}

/// The flag that selects `kind`.
fn scan_flag(kind: ScanKind) -> &'static str {
    match kind {
        ScanKind::Connect => "-sT",
        ScanKind::Syn => "-sS",
        ScanKind::Udp => "-sU",
        ScanKind::Ack => "-sA",
        ScanKind::Window => "-sW",
        ScanKind::Maimon => "-sM",
        ScanKind::Fin => "-sF",
        ScanKind::Null => "-sN",
        ScanKind::Xmas => "-sX",
        ScanKind::List => "-sL",
    }
}

#[cfg(test)]
mod timing_group_tests {
    use super::*;

    fn parse(args: &[&str]) -> RunConfig {
        parse_args(&args.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
    }

    /// The RTT setters run initial, then min, then max, and each drags its
    /// siblings. Reordering them changes the answer, so the order is pinned.
    ///
    /// `--min-rtt-timeout 900 --max-rtt-timeout 100` ends at min=100 because
    /// max runs last and `set_max_rtt` pulls min down to it. Applying them in
    /// argv order would give min=900, max=900 instead.
    #[test]
    fn the_rtt_setters_run_in_cs_order_not_argv_order() {
        let p =
            parse(&["--min-rtt-timeout", "900ms", "--max-rtt-timeout", "100ms"]).timing_params();
        assert_eq!(p.max_rtt_timeout_ms, 100);
        assert_eq!(
            p.min_rtt_timeout_ms, 100,
            "max ran last and pulled min down"
        );

        // Reversing the command line changes nothing, because argv order is not
        // what decides.
        let q =
            parse(&["--max-rtt-timeout", "100ms", "--min-rtt-timeout", "900ms"]).timing_params();
        assert_eq!(p, q);
    }

    /// An explicit knob beats `-T` from either side of it. C applies the
    /// explicit set after the whole argument loop, so position is irrelevant.
    #[test]
    fn an_explicit_knob_beats_the_template_from_either_side() {
        let before = parse(&["--scan-delay", "7ms", "-T0"]).timing_params();
        let after = parse(&["-T0", "--scan-delay", "7ms"]).timing_params();
        assert_eq!(before, after);
        assert_eq!(before.scan_delay_ms, 7, "-T0's 300000ms must not win");
    }

    /// A later `-T` does beat an earlier one, though: those are both handled in
    /// the loop, so the last one wins.
    #[test]
    fn the_last_template_wins() {
        assert_eq!(
            parse(&["-T0", "-T4"]).timing_template,
            Some(TimingTemplate::Aggressive)
        );
    }

    /// `--open` sets `defeat_rst_ratelimit` for the scan engine, as 7.94
    /// does (`nmap.cc:717-719`); without it the flag is off.
    #[test]
    fn open_defeats_the_rst_rate_limit() {
        assert!(parse(&["--open"]).timing_params().defeat_rst_ratelimit);
        assert!(!parse(&[]).timing_params().defeat_rst_ratelimit);
    }

    /// A scan delay longer than the ceiling would be clamped away, so C raises
    /// the ceiling to match rather than quietly ignoring the delay.
    #[test]
    fn a_scan_delay_raises_the_ceiling_it_would_otherwise_exceed() {
        let p = parse(&["--scan-delay", "3000ms"]).timing_params();
        assert_eq!(p.scan_delay_ms, 3000);
        assert!(
            p.max_tcp_scan_delay_ms >= 3000,
            "the 1000ms default ceiling would have clamped the delay away"
        );
    }

    /// `-T4` and `-T5` speed up TCP and SCTP but deliberately leave UDP's
    /// ceiling alone — C's comment is "No call to setMaxUDPScanDelay because of
    /// rate-limiting and unreliability".
    #[test]
    fn aggressive_templates_do_not_speed_up_udp() {
        let p = parse(&["-T4"]).timing_params();
        assert_eq!(p.max_tcp_scan_delay_ms, 10);
        assert_eq!(p.max_sctp_scan_delay_ms, 10);
        assert_eq!(
            p.max_udp_scan_delay_ms, 1000,
            "UDP keeps the default ceiling"
        );
    }

    /// Insane is the only template that sets a host timeout at all.
    #[test]
    fn only_insane_sets_a_host_timeout() {
        assert_eq!(parse(&["-T5"]).timing_params().host_timeout_ms, 900_000);
        for t in ["-T0", "-T1", "-T2", "-T3", "-T4"] {
            assert_eq!(parse(&[t]).timing_params().host_timeout_ms, 0, "{t}");
        }
    }

    /// `--host-timeout 0` is C's explicit "no timeout" and must override a
    /// template that set one — which is why the field is an `Option`, not an
    /// `i64` defaulting to zero.
    #[test]
    fn an_explicit_zero_host_timeout_overrides_the_template() {
        let p = parse(&["-T5", "--host-timeout", "0"]).timing_params();
        assert_eq!(p.host_timeout_ms, 0);
    }

    /// Every option in the group consumes its argument in all four spellings.
    /// One that did not would leave the value in argv for the positional
    /// handler to read as a target — the M7.0 bug.
    #[test]
    fn every_timing_option_consumes_its_argument() {
        for name in [
            "min-rtt-timeout",
            "max-rtt-timeout",
            "initial-rtt-timeout",
            "scan-delay",
            "max-scan-delay",
            "host-timeout",
            "max-retries",
            "min-parallelism",
            "max-parallelism",
            "min-hostgroup",
            "max-hostgroup",
        ] {
            for spelling in [
                vec![format!("--{name}"), "5".to_string()],
                vec![format!("--{name}=5")],
                vec![format!("-{name}"), "5".to_string()],
                vec![format!("-{name}=5")],
            ] {
                let mut argv: Vec<String> = spelling;
                argv.push("127.0.0.1".to_string());
                let cfg = parse_args(&argv);
                assert_eq!(
                    cfg.targets,
                    ["127.0.0.1"],
                    "--{name} ({argv:?}) leaked its argument into the target list"
                );
            }
        }
    }

    /// `-T` takes a required argument, so both spellings must work and neither
    /// may swallow the target.
    #[test]
    fn the_timing_template_parses_attached_and_separate() {
        for argv in [vec!["-T4", "127.0.0.1"], vec!["-T", "4", "127.0.0.1"]] {
            let cfg = parse(&argv);
            assert_eq!(
                cfg.timing_template,
                Some(TimingTemplate::Aggressive),
                "{argv:?}"
            );
            assert_eq!(cfg.targets, ["127.0.0.1"], "{argv:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(args: &[&str]) -> RunConfig {
        parse_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    /// `--min-hostgroup`/`--max-hostgroup` as 7.94's setters check them.
    #[test]
    fn hostgroup_bounds_are_checked_as_7_94s_setters_check_them() {
        let err = |args: &[&str]| cfg(args).hostgroup_error();
        let less = |n: i32| {
            format!(
                "Maximum host group size may not be set to less than the minimum size (currently {n})"
            )
        };
        let greater = |n: i32| {
            format!(
                "Minimum host group size may not be set to greater than maximum size (currently {n})"
            )
        };
        // Each line *measured* against 7.94.
        assert_eq!(err(&["--max-hostgroup", "0"]), Some(less(1)));
        assert_eq!(
            err(&["--min-hostgroup", "5", "--max-hostgroup", "3"]),
            Some(less(5))
        );
        assert_eq!(
            err(&["--max-hostgroup", "3", "--min-hostgroup", "5"]),
            Some(greater(3))
        );
        assert_eq!(err(&["--min-hostgroup", "-1"]), Some(greater(100_000)));
        assert_eq!(
            err(&["--max-hostgroup", "4294967296"]),
            Some(less(1)),
            "wraps to 0"
        );
        assert_eq!(
            err(&["--max-hostgroup", "abc"]),
            Some(less(1)),
            "atoi gives 0"
        );
        assert_eq!(err(&["--max-hostgroup", "4294967297"]), None, "wraps to 1");
        assert_eq!(
            cfg(&["--max-hostgroup", "4294967297"]).max_hostgroup,
            Some(1)
        );
        assert_eq!(cfg(&["--max-hostgroup", "2x"]).max_hostgroup, Some(2));
        assert_eq!(err(&["--min-hostgroup", "0"]), None);
        // Reached only through a minimum of 0.
        assert_eq!(
            err(&["--min-hostgroup", "0", "--max-hostgroup", "0"]),
            Some("Max host size must be at least 1".to_string())
        );
        // The first failure wins, as C quits at it.
        assert_eq!(
            err(&["--max-hostgroup", "0", "--min-hostgroup", "999999"]),
            Some(less(1))
        );
        // 7.94 aborts on these (an assertion in `box`); the port refuses them.
        for v in ["-1", "2147483648", "99999999999999999999"] {
            let e = err(&["--max-hostgroup", v]).expect(v);
            assert!(e.contains("out of range"), "{v}: {e}");
        }
        assert!(err(&["--max-hostgroup", "-1", "--min-hostgroup", "-5"])
            .is_some_and(|e| e.starts_with("--min-hostgroup -5 is out of range")));
        assert_eq!(err(&["--max-hostgroup", "2147483647"]), None);
        // The warning follows the value, and only one that was stored.
        assert!(cfg(&["--min-hostgroup", "101"])
            .warnings
            .iter()
            .any(|w| w.contains("highly aggressive")));
    }

    /// The NSE options as `nmap.cc:657-676` and `NmapOps::chooseScripts`
    /// read them (M6.4e).
    #[test]
    fn script_options_parse_as_nmap_reads_them() {
        let c = cfg(&[
            "--script",
            "a,b",
            "-script=c",
            "--script-args",
            "x=1",
            "--script-args=y=2",
            "--script-args-file",
            "f.txt",
            "--datadir=/d",
            "10.0.0.1",
        ]);
        assert!(c.script);
        assert_eq!(c.script_rules, ["a", "b", "c"]);
        assert_eq!(c.script_args.as_deref(), Some("y=2"));
        assert_eq!(c.script_args_file.as_deref(), Some("f.txt"));
        assert_eq!(c.datadir.as_deref(), Some("/d"));
        assert_eq!(c.targets, ["10.0.0.1"]);
        assert!(c.unrecognized.is_empty(), "{:?}", c.unrecognized);
        // -sC and -A turn scripts on with no rules: the default category.
        for flag in ["-sC", "-A"] {
            let c = cfg(&[flag, "h"]);
            assert!(c.script && c.script_rules.is_empty(), "{flag}");
        }
        // An empty --script is one empty rule, which selection skips.
        assert_eq!(cfg(&["--script", "", "h"]).script_rules, [""]);
    }

    /// `--script-timeout` takes `tval2secs`, refuses a negative or bogus value
    /// with C's message, and beats `-T5`'s 600 seconds from either side.
    #[test]
    fn script_timeout_is_tval2secs_and_beats_the_template() {
        assert_eq!(
            cfg(&["--script-timeout", "5m", "h"]).script_timeout_secs(),
            300.0
        );
        assert_eq!(
            cfg(&["--script-timeout=250ms", "h"]).script_timeout_secs(),
            0.25
        );
        assert_eq!(cfg(&["-T5", "h"]).script_timeout_secs(), 600.0);
        assert_eq!(cfg(&["-T4", "h"]).script_timeout_secs(), 0.0);
        assert_eq!(
            cfg(&["--script-timeout", "7", "-T5", "h"]).script_timeout_secs(),
            7.0
        );
        assert_eq!(
            cfg(&["-T5", "--script-timeout", "0", "h"]).script_timeout_secs(),
            0.0
        );
        for bad in ["-1", "abc", "5x"] {
            let c = cfg(&["--script-timeout", bad, "h"]);
            assert_eq!(
                c.invalid,
                ["Bogus --script-timeout argument specified"],
                "{bad}"
            );
            assert_eq!(c.targets, ["h"], "{bad} must consume its argument");
        }
    }

    #[test]
    fn verbose_increments_and_stacks() {
        assert_eq!(cfg(&["-v"]).verbose, 1);
        assert_eq!(cfg(&["-vv"]).verbose, 2);
        assert_eq!(cfg(&["-vvv"]).verbose, 3);
        assert_eq!(cfg(&["-v", "-v"]).verbose, 2);
        assert_eq!(cfg(&["--verbose"]).verbose, 1);
    }

    #[test]
    fn verbose_numeric_sets_and_clamps() {
        assert_eq!(cfg(&["-v3"]).verbose, 3);
        assert_eq!(cfg(&["-v0"]).verbose, 0);
        assert_eq!(cfg(&["-v12"]).verbose, 10); // clamp to 10
        assert_eq!(cfg(&["-v3x"]).verbose, 3); // atoi-style leading digits
    }

    #[test]
    fn stdout_is_null_after_v0_or_a_stdout_destination() {
        // The report goes to stdout alongside files (`LOG_PLAIN` includes
        // `LOG_STDOUT`).
        assert!(!cfg(&[]).stdout_is_null());
        assert!(!cfg(&["-oN", "n.txt", "-oX", "x.xml", "-oG", "g.txt"]).stdout_is_null());
        assert!(!cfg(&["-oA", "base"]).stdout_is_null());
        // A destination of `-` takes stdout over (`log_open`).
        assert!(cfg(&["-oX", "-"]).stdout_is_null());
        assert!(cfg(&["-oG=-"]).stdout_is_null());
        // So does a name that comes to `-`.
        let mut c = cfg(&["-oX", "%-", "-oN", "n-%Y"]);
        c.expand_output_names(0);
        assert!(c.stdout_is_null());
        assert_eq!(c.out_normal.as_deref(), Some("n-1970"));
        // An empty one does not: it names a file that cannot be opened.
        assert!(!cfg(&["-oX="]).stdout_is_null());
        assert!(cfg(&["-oN", "-", "-oX", "x.xml"]).stdout_is_null());
        // `-v0` discards it, and a later `-v` does not restore it; `-d0` and
        // a non-zero `-vN` do not discard it.
        assert!(cfg(&["-v0"]).stdout_is_null());
        assert!(cfg(&["-v00"]).stdout_is_null());
        let c = cfg(&["-v0", "-v"]);
        assert_eq!(c.verbose, 1);
        assert!(c.stdout_is_null());
        assert!(!cfg(&["-d0"]).stdout_is_null());
        assert!(!cfg(&["-v1"]).stdout_is_null());
        assert!(!cfg(&["-v", "0"]).stdout_is_null()); // `0` is a target here
    }

    #[test]
    fn verbosity_two_and_any_debug_turn_on_reason() {
        // nmap.cc:1060 (every -d, -d0 included) and nmap.cc:1550 (verbose > 1).
        for (args, want) in [
            (&["-v"][..], false),
            (&["-vv"][..], true),
            (&["-v", "-v"][..], true),
            (&["-v2"][..], true),
            (&["-v1"][..], false),
            (&["-d"][..], true),
            (&["-d0"][..], true),
            (&["-d1"][..], true),
            (&["--debug"][..], true),
            (&["--verbose"][..], false),
            (&["--verbose", "--verbose"][..], true),
            (&[][..], false),
        ] {
            let mut a: Vec<&str> = args.to_vec();
            a.push("127.0.0.1");
            assert_eq!(cfg(&a).reason, want, "{args:?}");
        }
    }

    #[test]
    fn debug_bumps_both_debugging_and_verbose() {
        let c = cfg(&["-d"]);
        assert_eq!((c.debugging, c.verbose), (1, 1));
        let c = cfg(&["-dd"]);
        assert_eq!((c.debugging, c.verbose), (2, 2));
        let c = cfg(&["-d3"]);
        assert_eq!((c.debugging, c.verbose), (3, 3));
        let c = cfg(&["--debug"]);
        assert_eq!((c.debugging, c.verbose), (1, 1));
    }

    /// 7.94 stops at the first of `--version`, `-h` and an option it refuses. Each case
    /// *measured*.
    #[test]
    fn version_and_help_are_read_in_order() {
        for bad in [
            &["--bogus"][..],
            &["--max-os-tries", "0"],
            &["-p", "1", "-p", "2"],
            &["--max-hostgroup", "1", "--min-hostgroup", "5"],
        ] {
            for ask in ["--version", "-V", "-h", "--help"] {
                let mut a = bad.to_vec();
                a.push(ask);
                let c = cfg(&a);
                assert!(!c.show_version && !c.show_help, "{a:?}");
                assert!(Failed::at(&c).is_some(), "{a:?}");
                let mut a = vec![ask];
                a.extend(bad);
                let c = cfg(&a);
                assert!(c.show_version || c.show_help, "{a:?}");
                assert!(Failed::at(&c).is_none(), "{a:?}");
            }
        }
        let c = cfg(&["-V", "-h"]);
        assert!(c.show_version && !c.show_help);
        let c = cfg(&["-h", "-V"]);
        assert!(c.show_help && !c.show_version);
        // The checks made after every option are not reached.
        assert!(cfg(&["-sT", "-sS", "-V"]).show_version);
        // An option's value is its value, and a missing one comes too late.
        let c = cfg(&["-p", "--version"]);
        assert!(!c.show_version);
        assert_eq!(c.port_spec.as_deref(), Some("--version"));
        let c = cfg(&["-h", "-oN"]);
        assert!(c.show_help && c.invalid.is_empty());
    }

    /// `nmap.cc:632-649`: looked for before any option is read.
    #[test]
    fn a_dash_that_is_not_one_is_refused() {
        for dash in [
            "\u{2010}",
            "\u{2013}",
            "\u{2014}",
            "\u{2015}",
            "\u{10FF96}",
            "\u{10FF97}",
        ] {
            let c = cfg(&["-V", "10.0.0.1", &format!("{dash}exclude"), "h"]);
            assert_eq!(
                c.invalid,
                ["Unparseable option (dash, not '-') in argument 3"],
                "{dash:?}"
            );
            assert!(!c.show_version && c.targets.is_empty(), "{dash:?}");
        }
        for not in ["\u{2016}", "\u{200F}", "a\u{2013}", "\u{10FF98}", ""] {
            assert!(cfg(&["-sL", not]).invalid.is_empty(), "{not:?}");
        }
    }

    #[test]
    fn version_help_and_targets() {
        for a in ["--version", "-version", "-V", "-Vv", "-V4", "-Vh", "-V=3"] {
            let c = cfg(&[a]);
            assert!(c.show_version && !c.show_help, "{a}");
        }
        for a in [
            "-h",
            "--help",
            "-help",
            "-he",
            "-hv",
            "-hV",
            "-hox",
            "-hosttime",
        ] {
            let c = cfg(&[a]);
            assert!(c.show_help && !c.show_version, "{a}");
        }
        // Each refused by 7.94, or `--host-timeout` to it.
        for a in [
            "--version=3",
            "-version=3",
            "--help=x",
            "-help=x",
            "-h=3",
            "-ho",
            "--V",
        ] {
            let c = cfg(&[a, "5"]);
            assert!(!c.show_version && !c.show_help, "{a}");
            assert!(!c.unrecognized.is_empty(), "{a}");
        }
        assert_eq!(cfg(&["-host-timeout=5"]).host_timeout_ms, Some(5000));
        let c = cfg(&["scanme.nmap.org", "10.0.0.0/24"]);
        assert_eq!(c.targets, vec!["scanme.nmap.org", "10.0.0.0/24"]);
    }

    #[test]
    fn version_scan_flags() {
        // Default: no -sV, intensity 7.
        let d = cfg(&["10.0.0.1"]);
        assert!(!d.service_version);
        assert_eq!(d.version_intensity, 7);

        assert!(cfg(&["-sV", "10.0.0.1"]).service_version);
        // OS detection and its modifiers.
        assert!(cfg(&["-O", "10.0.0.1"]).os_detection);
        assert!(!cfg(&["10.0.0.1"]).os_detection);
        assert!(cfg(&["-O", "--osscan-guess", "10.0.0.1"]).osscan_guess);
        assert!(cfg(&["-O", "--fuzzy", "10.0.0.1"]).osscan_guess);
        assert!(cfg(&["-O", "--osscan-limit", "10.0.0.1"]).osscan_limit);
    }

    #[test]
    fn max_os_tries_takes_a_positive_count_in_either_form() {
        assert_eq!(
            cfg(&["-O", "--max-os-tries", "3", "10.0.0.1"]).max_os_tries,
            Some(3)
        );
        assert_eq!(
            cfg(&["-O", "--max-os-tries=7", "10.0.0.1"]).max_os_tries,
            Some(7)
        );
        // Unset leaves the driver's default rather than forcing a value.
        assert_eq!(cfg(&["-O", "10.0.0.1"]).max_os_tries, None);
    }

    #[test]
    fn max_os_tries_rejects_a_count_that_would_scan_nothing() {
        // 1 to 50, as `atoi` reads it; each *measured* against 7.94
        // (`nmap.cc:678-682`).
        let says = "Bogus --max-os-tries argument specified, must be between 1 and 50 (inclusive)";
        for bad in ["0", "-1", "abc", "", "51", "60", "2147483648"] {
            for args in [
                &["--max-os-tries", bad][..],
                &[&format!("-max-os-tries={bad}")],
            ] {
                let c = cfg(args);
                assert_eq!(c.max_os_tries, None, "{args:?}");
                assert_eq!(c.invalid, [says], "{args:?}");
            }
        }
        for (v, n) in [
            ("1", 1),
            ("50", 50),
            ("3x", 3),
            (" +4", 4),
            ("4294967297", 1),
        ] {
            let c = cfg(&["-max-os-tries", v]);
            assert_eq!(c.max_os_tries, Some(n), "{v:?}");
            assert!(c.invalid.is_empty() && c.unrecognized.is_empty(), "{v:?}");
        }
    }

    #[test]
    fn a_turns_on_detection_and_the_modifiers_do_not() {
        // `-A` implies OS detection and version detection together.
        let a = cfg(&["-A", "10.0.0.1"]);
        assert!(a.os_detection && a.service_version);
        // The modifiers do not turn detection on by themselves, matching nmap.
        assert!(!cfg(&["--osscan-guess", "10.0.0.1"]).os_detection);

        let light = cfg(&["--version-light", "10.0.0.1"]);
        assert!(light.service_version);
        assert_eq!(light.version_intensity, 2);

        let all = cfg(&["--version-all", "10.0.0.1"]);
        assert!(all.service_version);
        assert_eq!(all.version_intensity, 9);
    }

    /// 0 to 9, as `atoi` reads it; each *measured* (`nmap.cc:771-774`).
    #[test]
    fn version_intensity_is_read_and_bounded_as_7_94_does() {
        assert_eq!(
            cfg(&["-sV", "--version-intensity", "3"]).version_intensity,
            3
        );
        assert_eq!(cfg(&["--version-intensity=0"]).version_intensity, 0);

        for bad in ["10", "12", "-1", "9999999999"] {
            let c = cfg(&["--version-intensity", bad]);
            assert_eq!(c.version_intensity, 7, "{bad}");
            assert_eq!(c.invalid, ["version-intensity must be between 0 and 9"]);
        }
        for (v, n) in [
            ("9", 9),
            ("5x", 5),
            ("+5", 5),
            ("abc", 0),
            ("4294967301", 5),
        ] {
            let c = cfg(&["-version-intensity", v]);
            assert_eq!(c.version_intensity, n, "{v:?}");
            assert!(c.invalid.is_empty() && c.unrecognized.is_empty(), "{v:?}");
        }
        // A longer name is another option, not this one with a value.
        for other in ["--version-intensityx", "--max-os-triesx"] {
            assert_eq!(cfg(&[other]).unrecognized, [other]);
        }
    }

    #[test]
    fn flags_and_targets_mix_in_any_order() {
        let c = cfg(&["-v", "10.0.0.1", "-d", "example.com"]);
        assert_eq!(c.verbose, 2); // -v then -d each bump verbose
        assert_eq!(c.debugging, 1);
        assert_eq!(c.targets, vec!["10.0.0.1", "example.com"]);
    }

    #[test]
    fn port_spec_and_output_flags_attached_and_separate() {
        assert_eq!(cfg(&["-p", "22,80"]).port_spec.as_deref(), Some("22,80"));
        assert_eq!(cfg(&["-p22,80"]).port_spec.as_deref(), Some("22,80"));
    }

    #[test]
    fn min_and_max_rate_reach_the_timing_params() {
        let p = cfg(&["--min-rate", "100", "--max-rate=5000"]).timing_params();
        assert_eq!((p.min_rate, p.max_rate), (Some(100.0), Some(5000.0)));
        let p = cfg(&["-T5"]).timing_params();
        assert_eq!((p.min_rate, p.max_rate), (None, None));
    }

    /// Each value *measured* against 7.94 with `--max-rate V -d`, but for
    /// `nan`, which 7.94 takes and the port refuses.
    #[test]
    fn a_rate_is_read_as_sscanf_reads_it() {
        let inf = f64::INFINITY;
        for (v, want) in [
            ("100", 100.0),
            ("5000", 5000.0),
            (".5", 0.5),
            ("5.", 5.0),
            ("+5", 5.0),
            (" 100", 100.0),
            ("1e3", 1000.0),
            ("0x10", 16.0),
            ("0x1p4", 16.0),
            ("100abc", 100.0),
            ("100/s", 100.0),
            ("1O0", 1.0),
            ("1,5", 1.0),
            ("1e", 1.0),
            ("1e+x", 1.0),
            ("inf", inf),
            ("INFx", inf),
            ("infinity", inf),
            ("1e39", inf),
            // Stored as a `float`.
            ("100.0000001", 100.0),
        ] {
            for name in ["--min-rate", "--max-rate"] {
                let c = cfg(&[name, v, "192.0.2.2"]);
                let got = if name == "--min-rate" {
                    c.min_rate
                } else {
                    c.max_rate
                };
                assert_eq!(got, Some(want), "{name} {v:?}");
                assert!(c.invalid.is_empty(), "{name} {v:?}: {:?}", c.invalid);
                assert_eq!(c.targets, ["192.0.2.2"]);
            }
        }
    }

    /// A rate that is no rate stops the run, with 7.94's message, rather than
    /// being dropped and the scan left without it.
    #[test]
    fn a_bad_rate_is_refused() {
        for v in [
            "abc", "", "0", "-0", "-5", ".", "-", "0x", "na", "in", "infi", "infinit", "-inf",
            "1e-46", "nan", "nan(1",
        ] {
            for name in ["--min-rate", "--max-rate"] {
                let says = format!("Argument to {name} must be a positive floating-point number");
                let attached = format!("{name}={v}");
                for args in [
                    &[name, v][..],
                    &[&attached],
                    &[&attached[1..]],
                    &[&name[1..], v],
                ] {
                    let c = cfg(args);
                    assert_eq!(c.invalid, [says.as_str()], "{args:?}");
                    assert_eq!((c.min_rate, c.max_rate), (None, None), "{args:?}");
                }
                // The first bad one ends it in C; a good one after does not mend it.
                assert_eq!(cfg(&[name, v, name, "5"]).invalid, [says.as_str()]);
            }
        }
    }

    /// Every option of the port's that takes a value is refused when given last without
    /// one, with getopt's message and no other; each *measured* against 7.94.
    #[test]
    fn an_option_missing_its_value_is_refused() {
        let refused = |arg: &str, says: String| {
            let c = cfg(&["192.0.2.2", arg]);
            assert_eq!(c.invalid, [says], "{arg}");
            assert!(c.unrecognized.is_empty(), "{arg}: {:?}", c.unrecognized);
            assert!(c.warnings.is_empty(), "{arg}: {:?}", c.warnings);
        };
        for name in [
            "datadir",
            "exclude",
            "exclude-ports",
            "excludefile",
            "host-timeout",
            "initial-rtt-timeout",
            "max-hostgroup",
            "max-os-tries",
            "max-parallelism",
            "max-rate",
            "max-retries",
            "max-rtt-timeout",
            "max-scan-delay",
            "min-hostgroup",
            "min-parallelism",
            "min-rate",
            "min-rtt-timeout",
            "port-ratio",
            "scan-delay",
            "script",
            "script-args",
            "script-args-file",
            "script-timeout",
            "top-ports",
            "ttl",
            "version-intensity",
            "iL",
            "oA",
            "oG",
            "oN",
            "oX",
        ] {
            let long = format!("--{name}");
            refused(&long, format!("option '{long}' requires an argument"));
            let one = &long[1..];
            refused(one, format!("option '{one}' requires an argument"));
        }
        for letter in ["M", "S", "T", "p"] {
            refused(
                &format!("-{letter}"),
                format!("option requires an argument -- '{letter}'"),
            );
        }
        // What an earlier option had wrong is what is said, or said first.
        let c = cfg(&["--bogus", "--ttl"]);
        assert_eq!((c.invalid.len(), c.unrecognized.len()), (0, 1));
        let c = cfg(&["--max-hostgroup", "1", "--min-hostgroup", "5", "--ttl"]);
        assert!(c.invalid.is_empty() && c.hostgroup_error().is_some());
        // The checks made after every option are not reached.
        assert_eq!(cfg(&["-sT", "-sS", "--ttl"]).invalid.len(), 1);
        let c = cfg(&["--max-rate", "abc", "--ttl"]);
        assert_eq!(c.invalid.len(), 2);
        assert_eq!(c.invalid[1], "option '--ttl' requires an argument");
    }

    #[test]
    fn an_os_fingerprint_is_judged_by_the_options_in_use() {
        let of = |args: &[&str]| {
            let i = cfg(args).os_submission_inputs();
            (i.scan_delay_ms, i.timing_level, i.udp_scan_requested)
        };
        assert_eq!(of(&["-O"]), (0, 3, false));
        assert_eq!(of(&["-O", "-T5"]), (0, 5, false));
        assert_eq!(of(&["-O", "-T1"]), (15_000, 1, false));
        assert_eq!(of(&["-O", "--scan-delay", "501ms", "-T1"]).0, 501);
        assert_eq!(of(&["-O", "-sU"]), (0, 3, true));
    }

    /// 7.94 quits at the first option it cannot use, so that is the one named,
    /// whatever kind of complaint a later one draws; each *measured*.
    #[test]
    fn the_first_option_that_fails_is_the_one_complained_of() {
        const BOGUS: &[&str] = &["--bogus"];
        const GROUP: &[&str] = &["--max-hostgroup", "1", "--min-hostgroup", "5"];
        const BAD: &[&str] = &["--max-os-tries", "0"];
        let kinds = |args: &[&[&str]]| {
            let c = cfg(&args.concat());
            (
                c.invalid.len(),
                usize::from(c.hostgroup_fatal.is_some()),
                c.unrecognized.len(),
            )
        };
        for last in [&["--ttl"][..], &["-sT"], &["-sT", "-sS"], &["-sL", "-O"]] {
            assert_eq!(kinds(&[BOGUS, BAD, GROUP, last]), (0, 0, 1), "{last:?}");
            assert_eq!(kinds(&[GROUP, BOGUS, BAD, last]), (0, 1, 0), "{last:?}");
        }
        assert_eq!(kinds(&[BAD, GROUP, BOGUS]), (1, 0, 0));
        // More of the same kind are all named, in order.
        assert_eq!(kinds(&[BOGUS, BAD, &["--bogus2"]]), (0, 0, 2));
        let c = cfg(&["--ttl", "300", "--bogus", "--max-os-tries", "0"]);
        assert!(c.invalid.len() == 2 && c.invalid[0].starts_with("ttl"));
        // Nor is a check made after every option.
        let crossed = ["--min-rate", "5", "--max-rate", "2"];
        assert_eq!(kinds(&[&crossed, BOGUS]), (0, 0, 1));
        assert_eq!(kinds(&[&crossed]), (1, 0, 0));
    }

    /// An empty value is `atoi`'s 0 to the options that read a number, and no
    /// exclusion to `--exclude`, which the port warns of; each *measured*.
    #[test]
    fn an_empty_value_is_read_as_7_94_reads_it() {
        for args in [&["--ttl="][..], &["--ttl", ""], &["--ttl", " "]] {
            let c = cfg(args);
            assert_eq!(c.ttl, Some(0), "{args:?}");
            assert!(c.unrecognized.is_empty(), "{args:?}");
        }
        for args in [&["--version-intensity="][..], &["--version-intensity", ""]] {
            let c = cfg(args);
            assert_eq!(c.version_intensity, 0, "{args:?}");
            assert!(c.unrecognized.is_empty(), "{args:?}");
        }
        let c = cfg(&["--exclude", "192.0.2.2", "--exclude="]);
        assert_eq!(c.exclude.as_deref(), Some(""));
        assert_eq!(c.timing_warnings(), [EMPTY_EXCLUDE]);
        // Not of one that a later list replaces.
        let c = cfg(&["--exclude=", "--exclude", "192.0.2.2"]);
        assert!(c.timing_warnings().is_empty());
    }

    /// An empty value is a value, and so is the next word, whatever it looks
    /// like (*measured*).
    #[test]
    fn an_empty_or_odd_value_is_not_a_missing_one() {
        for args in [
            &["--max-retries="][..],
            &["--max-retries", ""],
            &["--max-retries", "-h"],
            &["--script="],
            &["--datadir="],
        ] {
            let c = cfg(args);
            assert!(c.invalid.is_empty(), "{args:?}: {:?}", c.invalid);
            assert!(!c.show_help, "{args:?}");
        }
    }

    /// `NmapOps.cc:522-524`; each message *measured* against 7.94.
    #[test]
    fn a_min_rate_above_max_rate_is_refused() {
        let crossed = |min: &str, max: &str| cfg(&["--max-rate", max, "--min-rate", min]).invalid;
        for (min, max, says) in [
            (
                "200",
                "100",
                "--min-rate=200 must be less than or equal to --max-rate=100",
            ),
            (
                "1234567.8",
                "100000.4",
                "--min-rate=1.23457e+06 must be less than or equal to --max-rate=100000",
            ),
            (
                "0.00001",
                "0.000001",
                "--min-rate=1e-05 must be less than or equal to --max-rate=1e-06",
            ),
            (
                "inf",
                "5",
                "--min-rate=inf must be less than or equal to --max-rate=5",
            ),
        ] {
            assert_eq!(crossed(min, max), [says]);
        }
        assert!(crossed("100", "100").is_empty());
        // Equal as the floats C compares.
        assert!(crossed("100.0000001", "100").is_empty());
        assert!(crossed("5", "inf").is_empty());
    }

    /// The tables are the C's: a name missing from the first would have its start read
    /// as short options.
    #[test]
    fn the_option_tables_are_nmaps() {
        let c = String::from_utf8_lossy(include_bytes!("../../../../nmap.cc"));
        let table = c.split("struct option long_options[] = {").nth(1);
        let table = table.and_then(|t| t.split("{0, 0, 0, 0}").next());
        let names: Vec<&str> = table
            .expect("the table")
            .lines()
            .filter_map(|l| l.trim().strip_prefix("{\"")?.split('"').next())
            .collect();
        assert_eq!(names, LONG_OPTIONS);
        let call = c.split("getopt_long_only(argc, argv, \"").nth(1);
        let letters = call.and_then(|t| t.split('"').next()).expect("the letters");
        let mut ours = String::new();
        for l in ('!'..='~').filter(|l| *l != ':') {
            ours.push_str(match short_option(l) {
                Some(Takes::Nothing) => "",
                Some(Takes::Value) => ":",
                Some(Takes::Attached) => "::",
                None => continue,
            });
            ours.push(l);
        }
        // Each option with its colons, in any order.
        let split = |s: &str| {
            let mut v: Vec<String> = Vec::new();
            for l in s.chars() {
                match v.last_mut() {
                    Some(last) if l == ':' => last.push(l),
                    _ => v.push(l.to_string()),
                }
            }
            v.sort();
            v
        };
        // `ours` has an option's colons before it: reversed, they are behind.
        assert_eq!(
            split(letters),
            split(&ours.chars().rev().collect::<String>())
        );
    }

    /// Each *measured* against 7.94: as the same options given one by one.
    #[test]
    fn short_options_behind_one_dash_are_read_one_by_one() {
        for (together, apart) in [
            (&["-nr"][..], &["-n", "-r"][..]),
            (&["-nvv"], &["-v", "-v"]),
            (&["-nvvv"], &["-v3"]),
            (&["-nv0"], &["-v0"]),
            (&["-nd2"], &["-d2"]),
            (&["-nT4"], &["-T4"]),
            (&["-nT", "4"], &["-T4"]),
            (&["-nM5"], &["-M", "5"]),
            (&["-nPn"], &["-Pn"]),
            (&["-nFp80-"], &["-F", "-p80-"]),
            (&["-nS", "10.0.0.9", "h"], &["-S10.0.0.9", "h"]),
            (&["-6An"], &["-6", "-A"]),
            (&["-nO2"], &["-O"]),
            (&["-sVC"], &["-sV", "-sC"]),
            (&["-nsTCV"], &["-sT", "-sC", "-sV"]),
            (&["-sSS"], &["-sS"]),
            (&["-sTU"], &["-sT", "-sU"]),
            (&["-sLT"], &["-sL", "-sT"]),
            (&["-nV", "-oN"], &["-V"]),
            (&["-AFh", "-oN"], &["-A", "-F", "-h"]),
            (&["-vv"], &["-v", "-v"]),
            (&["--vv"], &["-v", "-v"]),
        ] {
            let (t, mut a) = (cfg(together), cfg(apart));
            a.target_positions.clone_from(&t.target_positions);
            assert_eq!(t, a, "{together:?}");
            assert!(t.unrecognized.is_empty(), "{together:?}");
        }
    }

    /// Each *measured* to be refused by 7.94, or not in the port.
    #[test]
    fn a_short_option_that_cannot_be_used_is_named() {
        for (arg, says) in [
            ("-nvn", "Invalid argument to -v: \"n\"."),
            ("-vV", "Invalid argument to -v: \"V\"."),
            ("-nversion", "Invalid argument to -v: \"ersion\"."),
            ("-ndebug", "Invalid argument to -d: \"ebug\"."),
            ("-nscript=x", "Scantype c not supported"),
            ("-sTqL", "Scantype q not supported"),
            ("-Pnn", "Unknown -P option -Pnn."),
            (
                "-O1V",
                "First-generation OS detection (-O1) is no longer supported. Use -O instead.",
            ),
            ("-On", "Unknown argument to -O."),
            (
                "-noNout",
                "You are using a deprecated option in a dangerous way. Did you mean: -oN out",
            ),
            (
                "-niLhosts",
                "You are using a deprecated option in a dangerous way. Did you mean: -iL hosts",
            ),
        ] {
            let c = cfg(&[arg]);
            assert_eq!(c.invalid, [says], "{arg}");
            assert!(c.unrecognized.is_empty() && !c.show_version, "{arg}");
            assert!(c.script_rules.is_empty() && !c.script, "{arg}");
        }
        let c = cfg(&["-s"]);
        assert!(c.invalid[0].starts_with("An option is required for -s"));
        for (arg, says) in [
            ("-nfV", "-f (in -nfV)"),
            ("-nfxV", "-f (in -nfxV)"),
            ("-nx", "-x (in -nx)"),
            ("-n-", "-- (in -n-)"),
            ("-nopen", "-open (in -nopen)"),
            ("-nreason", "-eason (in -nreason)"),
            ("-sTn", "-sn (in -sTn)"),
            ("-sP", "-sP"),
            ("-eth0", "-eth0"),
            // The start of a long option, and so none of these.
            ("-ns", "-ns"),
            ("-no", "-no"),
            ("-n=3", "-n=3"),
            ("-v=2", "-v=2"),
            ("-po=1", "-po=1"),
            ("-ver", "-ver"),
            ("-xn", "-xn"),
        ] {
            let c = cfg(&[arg]);
            assert_eq!(c.unrecognized, [says], "{arg}");
            assert!(c.invalid.is_empty() && !c.show_version, "{arg}");
            assert!(!c.open_only && !c.reason, "{arg}");
        }
        // The value of one the port does not have is no target.
        let c = cfg(&["-ne", "eth0", "h"]);
        assert_eq!(
            (c.unrecognized.len(), c.targets),
            (1, vec!["h".to_string()])
        );
        for arg in ["-nS", "-FT", "-np", "-ne", "-nvS"] {
            let c = cfg(&[arg]);
            let last = &arg[arg.len() - 1..];
            if arg == "-nvS" {
                assert_eq!(c.invalid, ["Invalid argument to -v: \"S\"."]);
                continue;
            }
            assert_eq!(
                c.invalid,
                [format!("option requires an argument -- '{last}'")],
                "{arg}"
            );
            assert!(c.unrecognized.is_empty(), "{arg}");
        }
        // What a failed option stopped is not answered.
        assert!(!cfg(&["--bogus", "-nV"]).show_version);
    }

    /// *Measured*. Before it `--` was refused.
    #[test]
    fn two_dashes_end_the_options() {
        let c = cfg(&["a", "-n", "--", "-V", "--", "--open", "b"]);
        assert_eq!(c.targets, ["a", "-V", "--", "--open", "b"]);
        assert_eq!(c.target_positions, [0, 3, 4, 5, 6]);
        assert!(!c.show_version && !c.open_only && c.unrecognized.is_empty());
        // Not where it is a value.
        let c = cfg(&["-p", "--", "-F"]);
        assert_eq!((c.port_spec.as_deref(), c.fast_scan), (Some("--"), true));
        // The checks made after every option still are.
        assert_eq!(cfg(&["-sS", "-sT", "--", "h"]).invalid.len(), 1);
        assert!(cfg(&["-vv", "--", "h"]).reason);
    }

    /// Each *measured* against 7.94, which refuses all of them; the port took the value,
    /// or dropped it.
    #[test]
    fn a_known_option_spelled_as_getopt_does_not_take_it_is_refused() {
        for (arg, says) in [
            ("-oNout", "Did you mean: -oN out"),
            ("-oXout", "Did you mean: -oX out"),
            ("-oGout", "Did you mean: -oG out"),
            ("-oAout", "Did you mean: -oA out"),
            ("-oX-", "Did you mean: -oX -"),
            ("-oN-x", "Did you mean: -oN -x"),
            ("-iLhosts", "Did you mean: -iL hosts"),
            ("--reason=x", "option '--reason' doesn't allow an argument"),
            ("-reason=", "option '-reason' doesn't allow an argument"),
            ("--open=x", "option '--open' doesn't allow an argument"),
            (
                "-allports=x",
                "option '-allports' doesn't allow an argument",
            ),
        ] {
            let c = cfg(&[arg, "10.0.0.1"]);
            assert!(
                c.invalid[..].iter().any(|m| m.ends_with(says)),
                "{arg}: {c:?}"
            );
            assert_eq!(c.invalid.len(), 1, "{arg}");
            assert!(!c.reason && !c.open_only && !c.allports, "{arg}");
            assert!(
                c.out_normal.is_none() && c.out_xml.is_none() && c.out_grep.is_none(),
                "{arg}"
            );
            assert!(c.input_file.is_none(), "{arg}");
        }
        for arg in [
            "--oNout",
            "--oAout",
            "--iLhosts",
            "-oS",
            "-oS=x",
            "-oMout",
            "-oout",
        ] {
            assert_eq!(cfg(&[arg]).unrecognized, [arg]);
        }
        for (arg, on) in [("-reason", true), ("--reason", true), ("-open", false)] {
            let c = cfg(&[arg]);
            assert_eq!((c.reason, c.open_only), (on, !on), "{arg}");
        }
        assert_eq!(cfg(&["-iL=hosts"]).input_file.as_deref(), Some("hosts"));
    }

    /// `atoi` into an `int`. Each *measured*.
    #[test]
    fn a_count_past_32_bits_is_read_as_atoi_reads_it() {
        for v in ["4294967295", "2147483648", "99999999999999999999"] {
            assert_eq!(
                cfg(&["--max-retries", v]).invalid,
                ["max-retries must be positive"],
                "{v}"
            );
        }
        for v in ["4294967295", "4294967296", "2147483648"] {
            assert_eq!(
                cfg(&["--min-parallelism", v]).invalid,
                ["Argument to --min-parallelism must be at least 1!"],
                "{v}"
            );
            for o in ["-M", "--max-parallelism"] {
                let c = cfg(&[o, v]);
                assert_eq!(c.invalid, ["Argument to -M must be at least 1!"], "{v}");
            }
        }
        // 99999999999 was past `u32`, and dropped.
        for (v, n) in [
            ("4294967296", 0),
            ("4294967297", 1),
            ("2147483647", 2_147_483_647),
            ("99999999999", 1_215_752_191),
            ("-99999999999999999999", 0),
        ] {
            let c = cfg(&["--max-retries", v]);
            assert_eq!((c.max_retries, c.invalid.len()), (Some(n), 0), "{v}");
        }
        for (v, n) in [
            ("4294967295", 0),
            ("4294967296", 0),
            ("2147483648", 0),
            ("99999999999999999999", 0),
            ("4294967297", 1),
            ("4294967299x", 3),
            ("2147483647", 10),
        ] {
            let c = cfg(&[&format!("-v{v}")]);
            assert_eq!((c.verbose, c.verbose_zero), (n, n == 0), "-v{v}");
            let d = cfg(&[&format!("-d{v}")]);
            assert_eq!((d.debugging, d.verbose, d.reason), (n, n, true), "-d{v}");
        }
        let c = cfg(&["-M", "4294967297", "--min-parallelism", "4294967297"]);
        assert_eq!((c.max_parallelism, c.min_parallelism), (Some(1), Some(1)));
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    }

    #[test]
    fn output_files_parse_separate_and_attached() {
        assert_eq!(cfg(&["-oX", "out.xml"]).out_xml.as_deref(), Some("out.xml"));
        assert_eq!(cfg(&["-oX=-"]).out_xml.as_deref(), Some("-"));
        assert_eq!(cfg(&["--oX=o"]).out_xml.as_deref(), Some("o"));
        let c = cfg(&["-oG", "-", "-oN", "n.txt"]);
        assert_eq!(c.out_grep.as_deref(), Some("-"));
        assert_eq!(c.out_normal.as_deref(), Some("n.txt"));
    }

    #[test]
    fn scan_flags_and_targets_together() {
        let c = cfg(&["-sT", "-Pn", "-6", "-p", "1-100", "scanme.nmap.org"]);
        assert!(c.assume_up);
        assert!(c.ipv6);
        assert_eq!(c.port_spec.as_deref(), Some("1-100"));
        assert_eq!(c.targets, vec!["scanme.nmap.org"]);
        assert!(c.unrecognized.is_empty());
    }

    #[test]
    fn scan_technique_selection() {
        assert_eq!(cfg(&["10.0.0.1"]).scan, ScanKind::Connect); // default
        assert_eq!(cfg(&["-sT", "10.0.0.1"]).scan, ScanKind::Connect);
        assert_eq!(cfg(&["-sS", "10.0.0.1"]).scan, ScanKind::Syn);
        assert_eq!(cfg(&["-sU", "10.0.0.1"]).scan, ScanKind::Udp);
        // The same technique twice is one technique.
        let twice = cfg(&["-sS", "-sS", "10.0.0.1"]);
        assert_eq!(twice.scan, ScanKind::Syn);
        assert!(twice.invalid.is_empty(), "{:?}", twice.invalid);
        // The stateless TCP flag scans.
        assert_eq!(cfg(&["-sA", "10.0.0.1"]).scan, ScanKind::Ack);
        assert_eq!(cfg(&["-sW", "10.0.0.1"]).scan, ScanKind::Window);
        assert_eq!(cfg(&["-sM", "10.0.0.1"]).scan, ScanKind::Maimon);
        assert_eq!(cfg(&["-sF", "10.0.0.1"]).scan, ScanKind::Fin);
        assert_eq!(cfg(&["-sN", "10.0.0.1"]).scan, ScanKind::Null);
        assert_eq!(cfg(&["-sX", "10.0.0.1"]).scan, ScanKind::Xmas);
    }

    /// As 7.94 records them (*measured*): an option's value stays with it, and `-` is a
    /// target.
    #[test]
    fn targets_are_recorded_after_the_options() {
        for (args, want) in [
            ("a -sL -n", "-sL -n a"),
            ("-sL a -n b -oX -", "-sL -n -oX - a b"),
            (
                "a --exclude c -sL -p 1-3 - b -n",
                "--exclude c -sL -p 1-3 -n a - b",
            ),
            ("-sL -n a b", "-sL -n a b"),
            ("-sL -n", "-sL -n"),
            ("", ""),
        ] {
            let args: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
            let cfg = parse_args(&args);
            assert!(cfg.unrecognized.is_empty(), "{args:?}");
            let recorded: Vec<&str> = cfg
                .args_as_recorded(&args)
                .into_iter()
                .map(String::as_str)
                .collect();
            assert_eq!(recorded.join(" "), want);
        }
    }

    #[test]
    fn unknown_flags_are_recorded_not_treated_as_targets() {
        let c = cfg(&["-Z", "--frobnicate", "10.0.0.1"]);
        assert_eq!(c.unrecognized, vec!["-Z", "--frobnicate"]);
        assert_eq!(c.targets, vec!["10.0.0.1"]);
    }

    /// `-n` is accepted rather than refused, because the port already never
    /// does a reverse lookup. Every case in the M1 differential matrix passes
    /// `-n`, so refusing it took the whole differential red.
    #[test]
    fn an_option_the_port_already_satisfies_is_accepted() {
        let c = cfg(&["-n", "-sT", "127.0.0.1"]);
        assert!(
            c.unrecognized.is_empty(),
            "-n should not be refused: {:?}",
            c.unrecognized
        );
        assert_eq!(c.targets, vec!["127.0.0.1"]);
    }

    /// The carve-out is narrow on purpose. An option whose *opposite* is what
    /// the port does — `-R`, always resolve — asks for behaviour this port
    /// cannot provide, so it must still be refused rather than quietly accepted.
    #[test]
    fn the_no_op_carve_out_does_not_leak_to_its_opposite() {
        assert_eq!(cfg(&["-R", "127.0.0.1"]).unrecognized, vec!["-R"]);
        // Same test, one entry per carve-out: the option that asks for the
        // OPPOSITE of what the port unconditionally does must still be refused,
        // because there the port cannot do what is asked.
        //   -n  (no reverse DNS)        <-> -R                (always resolve)
        //   -r  (sequential ports)      <-> --randomize-hosts (and its --rH alias)
        //   --no-stylesheet             <-> --stylesheet, --webxml
        // `--release-memory` and `--log-errors` have no opposite in C nmap's
        // grammar, so there is nothing to pair them with here.
        for opposite in [
            "-R",
            "--randomize-hosts",
            "--rH",
            "--stylesheet",
            "--webxml",
        ] {
            assert_eq!(
                cfg(&[opposite, "127.0.0.1"]).unrecognized,
                vec![opposite.to_string()],
                "{opposite} asks for behaviour this port does not have and must be refused"
            );
        }
        // And it does not accidentally swallow the constraint options that
        // motivated failing closed in the first place.
        //
        // This list keeps shrinking, which is the point: `--exclude` left in
        // M7.4; `--scan-delay`, `-T2` and `--max-retries` left in M7.7; and
        // `--top-ports`, `--exclude-ports` and `--port-ratio` left in M7.8.
        // Each departure is a flag that graduated from "refused" to
        // "implemented and honoured" — never to "quietly accepted". The
        // property that matters is unchanged: implementing one option must not
        // relax the rest.
        for flag in ["--source-port", "--data-length", "--spoof-mac"] {
            assert_eq!(
                cfg(&[flag, "127.0.0.1"]).unrecognized,
                vec![flag.to_string()],
                "{flag} must still be refused"
            );
        }
        // The graduated ones must now parse rather than land in `unrecognized`.
        // Asserting only the departures would leave the arrival unchecked,
        // which is how LESSONS #027 happened.
        for flag in [
            vec!["--scan-delay", "5ms"],
            vec!["-T2"],
            vec!["--max-retries", "3"],
            vec!["--top-ports", "5"],
            vec!["--exclude-ports", "80"],
            vec!["--port-ratio", "0.5"],
            vec!["-F"],
        ] {
            let mut argv = flag.clone();
            argv.push("127.0.0.1");
            let parsed = cfg(&argv);
            assert!(
                parsed.unrecognized.is_empty() && parsed.invalid.is_empty(),
                "{flag:?} is implemented now and must parse cleanly: {parsed:?}"
            );
        }
    }

    /// The four accepted no-ops are accepted, and each for its own stated reason.
    ///
    /// Pinned individually rather than by iterating the table: a loop over
    /// `ALREADY_SATISFIED` would pass no matter what the table contained, which is
    /// the opposite of what this is for.
    #[test]
    fn each_already_satisfied_option_is_accepted_and_scans() {
        for flag in [
            "-n",
            "-r",
            "--release-memory",
            "--log-errors",
            "--no-stylesheet",
        ] {
            let c = cfg(&[flag, "127.0.0.1"]);
            assert!(
                c.unrecognized.is_empty(),
                "{flag} should be accepted as a no-op, got {:?}",
                c.unrecognized
            );
            assert_eq!(
                c.targets,
                vec!["127.0.0.1"],
                "{flag} must not eat the target"
            );
        }
    }

    /// C nmap's `getopt_long_only` accepts a long option after one dash OR two,
    /// so `-oN f` and `--oN f` are the same command there. Both spellings must
    /// reach the same field here, attached or separate.
    #[test]
    fn output_flags_accept_both_the_short_and_long_spelling() {
        for (short, long) in [("-oN", "--oN"), ("-oX", "--oX"), ("-oG", "--oG")] {
            let sep_s = cfg(&[short, "out.txt", "127.0.0.1"]);
            let sep_l = cfg(&[long, "out.txt", "127.0.0.1"]);
            assert_eq!(sep_s, sep_l, "{short} and {long} must parse identically");
            assert!(sep_l.unrecognized.is_empty(), "{long} must not be refused");
            assert_eq!(
                sep_l.targets,
                vec!["127.0.0.1"],
                "{long} must not eat the target"
            );

            // Attached by `=`; run on to the name, neither is this option.
            let att_s = cfg(&[&format!("{short}=out.txt"), "127.0.0.1"]);
            let att_l = cfg(&[&format!("{long}=out.txt"), "127.0.0.1"]);
            assert!(att_l.unrecognized.is_empty(), "{long}= must not be refused");
            assert_eq!(
                att_s, att_l,
                "attached {short}/{long} must parse identically"
            );
        }
    }

    /// The three scope options parse in every spelling getopt_long_only takes,
    /// and — the part that matters — each CONSUMES its argument.
    ///
    /// This is the M7.0 bug's exact shape. An unimplemented value-taking option
    /// left its value in argv, where the positional handler collected it as a
    /// target: `--exclude 127.0.0.2 127.0.0.1` scanned *two* hosts, and naming a
    /// host to protect it was what got it scanned. So every assertion below
    /// checks the target list too, not just that the flag was recognised.
    #[test]
    fn scope_options_parse_in_every_spelling_and_eat_their_argument() {
        let one = |v: Vec<&str>| {
            let owned: Vec<String> = v.iter().map(|s| (*s).to_string()).collect();
            cfg(&owned.iter().map(String::as_str).collect::<Vec<_>>())
        };
        for (args, exclude) in [
            (vec!["--exclude", "10.0.0.2", "127.0.0.1"], "10.0.0.2"),
            (vec!["--exclude=10.0.0.2", "127.0.0.1"], "10.0.0.2"),
            (vec!["-exclude", "10.0.0.2", "127.0.0.1"], "10.0.0.2"),
        ] {
            let c = one(args.clone());
            assert_eq!(c.exclude.as_deref(), Some(exclude), "{args:?}");
            assert!(c.unrecognized.is_empty(), "{args:?} must not be refused");
            assert_eq!(
                c.targets,
                vec!["127.0.0.1"],
                "{args:?} must not scan the excluded host"
            );
        }
        for args in [
            vec!["--excludefile", "ex.txt", "127.0.0.1"],
            vec!["--excludefile=ex.txt", "127.0.0.1"],
        ] {
            let c = one(args.clone());
            assert_eq!(c.exclude_file.as_deref(), Some("ex.txt"), "{args:?}");
            assert_eq!(c.targets, vec!["127.0.0.1"], "{args:?}");
        }
        for args in [
            vec!["-iL", "hosts.txt"],
            vec!["--iL", "hosts.txt"],
            vec!["-iL=hosts.txt"],
            vec!["--iL=hosts.txt"],
        ] {
            let c = one(args.clone());
            assert_eq!(c.input_file.as_deref(), Some("hosts.txt"), "{args:?}");
            assert!(
                c.targets.is_empty(),
                "{args:?} must not treat the filename as a target"
            );
        }
    }

    /// `--exclude` is a prefix of `--excludefile`, so the match arms' ORDER is
    /// load-bearing. With `exclude` first, `--excludefile hosts.txt` would read
    /// as `--exclude` with the attached value "file": a host named "file" would
    /// be excluded, the real exclusion list would never be opened, and
    /// "hosts.txt" would fall through to the positional handler and be SCANNED.
    /// Silent, and in the dangerous direction — the M7.0 failure wearing a
    /// different hat.
    #[test]
    fn excludefile_is_not_swallowed_by_the_exclude_prefix() {
        for args in [
            vec!["--excludefile", "hosts.txt", "127.0.0.1"],
            vec!["-excludefile", "hosts.txt", "127.0.0.1"],
            vec!["--excludefile=hosts.txt", "127.0.0.1"],
        ] {
            let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            let c = cfg(&owned.iter().map(String::as_str).collect::<Vec<_>>());
            assert_eq!(c.exclude_file.as_deref(), Some("hosts.txt"), "{args:?}");
            assert_eq!(c.exclude, None, "{args:?} is not --exclude");
            assert_eq!(
                c.targets,
                vec!["127.0.0.1"],
                "{args:?} must not scan the list file"
            );
        }
    }

    /// `nmap.cc:924`, `:969`, `:1263`, `:1274`; each *measured*.
    #[test]
    fn an_option_for_one_use_is_refused_a_second() {
        for (option, says) in [
            ("-iL", "Only one input filename allowed"),
            ("-S", "You can only use the source option once!"),
            (
                "-p",
                "Only 1 -p option allowed, separate multiple ranges with commas.",
            ),
            (
                "--exclude-ports",
                "Only 1 --exclude-ports option allowed, separate multiple ranges with commas.",
            ),
        ] {
            assert!(cfg(&[option, "1"]).invalid.is_empty(), "{option}");
            assert_eq!(cfg(&[option, "1", option, "2"]).invalid, [says]);
            let c = cfg(&[option, "1", option, "2", "--bogus"]);
            assert!(c.unrecognized.is_empty(), "{option}");
            let c = cfg(&["--bogus", option, "1", option, "2"]);
            assert!(c.invalid.is_empty(), "{option}");
        }
    }

    /// A short option's attached form must NOT lose a leading `=`: `-S=h` is the
    /// source `=h` to C (which it cannot resolve) rather than `h`. `-p=80` is no
    /// option at all: several long ones start with a `p` (*measured*).
    #[test]
    fn stripping_equals_is_confined_to_long_options() {
        assert_eq!(
            cfg(&["-S=10.0.0.9"]).spoof_source.as_deref(),
            Some("=10.0.0.9")
        );
        let c = cfg(&["-p=80", "127.0.0.1"]);
        assert_eq!((c.port_spec, c.unrecognized.len()), (None, 1));
        assert_eq!(
            cfg(&["--exclude=10.0.0.2", "127.0.0.1"]).exclude.as_deref(),
            Some("10.0.0.2")
        );
        // Separate form: a leading `=` is part of the operand, not a separator.
        assert_eq!(
            cfg(&["--exclude", "=weird"]).exclude.as_deref(),
            Some("=weird")
        );
    }

    /// The three packet-shaping options, in every spelling, each consuming its
    /// argument and each flagging `raw_scan_options` so the CLI can tell the
    /// operator when the chosen scan cannot honour them.
    #[test]
    fn packet_shaping_options_parse_and_flag_raw() {
        let one = |v: Vec<&str>| {
            let owned: Vec<String> = v.iter().map(|s| (*s).to_string()).collect();
            cfg(&owned.iter().map(String::as_str).collect::<Vec<_>>())
        };
        for args in [
            vec!["--ttl", "7", "-sS", "127.0.0.1"],
            vec!["--ttl=7", "-sS", "127.0.0.1"],
            vec!["-ttl", "7", "-sS", "127.0.0.1"],
        ] {
            let c = one(args.clone());
            assert_eq!(c.ttl, Some(7), "{args:?}");
            assert!(c.raw_scan_options, "{args:?}");
            assert!(c.unrecognized.is_empty(), "{args:?}");
            assert_eq!(
                c.targets,
                vec!["127.0.0.1"],
                "{args:?} must not eat the target"
            );
        }
        for args in [
            vec!["-S", "192.0.2.9", "-sS", "127.0.0.1"],
            vec!["-S192.0.2.9", "-sS", "127.0.0.1"],
        ] {
            let c = one(args.clone());
            assert_eq!(c.spoof_source.as_deref(), Some("192.0.2.9"), "{args:?}");
            assert!(c.raw_scan_options);
            assert_eq!(c.targets, vec!["127.0.0.1"], "{args:?}");
        }
        let c = one(vec!["--badsum", "-sS", "127.0.0.1"]);
        assert!(c.bad_sum && c.raw_scan_options);
        assert_eq!(c.targets, vec!["127.0.0.1"]);
    }

    /// An out-of-range TTL is refused as in 7.94, and so, with its message, is
    /// one that `atoi` would make a valid TTL of: "abc" (0), "7x" (7), a value
    /// past an `int`. A TTL nobody wrote is never used.
    #[test]
    fn an_out_of_range_or_junk_ttl_is_refused_not_coerced() {
        for bad in ["256", "999", "-1", "abc", "7x", "4294967303", "-0"] {
            let c = cfg(&["--ttl", bad, "-sS", "127.0.0.1"]);
            assert_eq!(c.ttl, None, "--ttl {bad} must not produce a value");
            assert_eq!(
                c.invalid,
                ["ttl option must be a number between 0 and 255 (inclusive)"],
                "--ttl {bad} must be refused"
            );
            assert_eq!(
                c.targets,
                vec!["127.0.0.1"],
                "--ttl {bad} must still eat its argument"
            );
        }
        // The boundaries are accepted.
        assert_eq!(cfg(&["--ttl", "0", "-sS", "127.0.0.1"]).ttl, Some(0));
        assert_eq!(cfg(&["--ttl", "255", "-sS", "127.0.0.1"]).ttl, Some(255));
    }

    /// A scan that names none of them must not set the raw flag, or every
    /// ordinary invocation would draw the "will not be honored" warning.
    #[test]
    fn raw_scan_options_is_not_set_by_an_ordinary_scan() {
        for args in [
            &["-sT", "-p", "80", "127.0.0.1"][..],
            &["-sS", "-p", "80", "127.0.0.1"][..],
            &["--exclude", "10.0.0.1", "-sT", "127.0.0.1"][..],
        ] {
            assert!(!cfg(args).raw_scan_options, "{args:?}");
        }
    }

    /// Scan types the port cannot run together (`scan_types_error`): `-sL`
    /// with another, two TCP types (7.94's fatal errors), and a TCP type with
    /// `-sU` (7.94 runs both; the port cannot). Any one type, given once or
    /// twice, is fine.
    #[test]
    fn scan_types_that_cannot_run_together() {
        for ok in [
            &["-sS"][..],
            &["-sU", "-sU"],
            &["-sT", "-sT"],
            &["-sL"],
            &["-sL", "-sV"],
            &["-A", "-sL"],
        ] {
            let mut args = ok.to_vec();
            args.push("127.0.0.1");
            assert!(cfg(&args).invalid.is_empty(), "{args:?}");
        }
        for (bad, says) in [
            (
                &["-sS", "-sU"][..],
                "-sS with -sU: nmap-rs runs one scan type per run",
            ),
            (
                &["-sU", "-sX"],
                "-sX with -sU: nmap-rs runs one scan type per run",
            ),
            (&["-sS", "-sT"], "more than one type of TCP scan"),
            (&["-sA", "-sW", "-sU"], "more than one type of TCP scan"),
            (&["-sL", "-sU"], "not valid with any other scan types"),
            (&["-sT", "-sL"], "not valid with any other scan types"),
            (&["-sL", "-O"], "OS Scan is unreliable without a port scan"),
            (
                &["-sL", "-A", "-O"],
                "OS Scan is unreliable without a port scan",
            ),
        ] {
            let mut args = bad.to_vec();
            args.push("127.0.0.1");
            let c = cfg(&args);
            assert_eq!(c.invalid.len(), 1, "{args:?}: {:?}", c.invalid);
            assert!(c.invalid[0].contains(says), "{args:?}: {:?}", c.invalid);
        }
    }

    /// `-S` must not be confused with the lowercase scan-type flags.
    #[test]
    fn uppercase_s_does_not_collide_with_scan_types() {
        assert_eq!(cfg(&["-sS", "127.0.0.1"]).scan, ScanKind::Syn);
        assert_eq!(cfg(&["-sS", "127.0.0.1"]).spoof_source, None);
        let c = cfg(&["-S", "192.0.2.9", "-sS", "127.0.0.1"]);
        assert_eq!(c.scan, ScanKind::Syn);
        assert_eq!(c.spoof_source.as_deref(), Some("192.0.2.9"));
    }

    /// Every entry in the table has to carry a stated reason; an entry added
    /// without one is the failure mode this guards against.
    #[test]
    fn every_accepted_no_op_states_why_it_qualifies() {
        for (opt, why) in ALREADY_SATISFIED {
            assert!(opt.starts_with('-'), "{opt} is not an option");
            assert!(
                why.len() > 40,
                "{opt} needs a real justification, got {why:?}"
            );
        }
    }

    #[test]
    fn never_panics_on_hostile_args() {
        for a in [
            "",
            "-",
            "--",
            "-v",
            "-vvvvvvvvvvvvvvvv",
            "-v999999999999999999999",
            "-déjà",
            "-",
        ] {
            let _ = parse_args(&[a.to_string()]);
        }
        // Every two, behind a dash, with and without an argument to take.
        for a in "4AVhndOPsvTopSiLNx1=-:é\u{10FF80} ".chars() {
            for b in "nVdOPsvTopSiLNx1=-:é\u{10FF80}".chars() {
                let arg = format!("-{a}{b}");
                let _ = parse_args(std::slice::from_ref(&arg));
                let _ = parse_args(&[format!("-n{a}{b}"), arg]);
            }
        }
    }
}

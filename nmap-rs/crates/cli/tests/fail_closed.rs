//! The CLI must refuse to scan when handed an option it does not implement.
//!
//! This pins a bug found during the M7 cutover audit. `nmap-rs` used to print a
//! warning for an unimplemented option and scan anyway, which went wrong twice
//! over:
//!
//!   * Most unimplemented options *constrain* a scan — `--exclude`,
//!     `--scan-delay`, `-T`, `--max-retries`, `--top-ports`. Ignoring a
//!     constraint scans more hosts, or faster, than the operator asked for.
//!   * An unimplemented option that takes a value left that value in argv,
//!     where the positional handler collected it as a target. So
//!     `--exclude 127.0.0.2` did not merely fail to exclude that address — it
//!     *added* it to the scan. Naming a host in order to protect it was the
//!     thing that got it scanned.
//!
//! C nmap exits without scanning on an unrecognised option (`nmap.cc:653`,
//! `case '?'` → `error()` then `exit(-1)`), so the old behaviour was also an
//! unledgered divergence, in the dangerous direction.
//!
//! Skipped under Miri (spawns a process).
#![cfg(not(miri))]

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nmap-rs")
}

/// `(stdout, stderr, exit_ok)` from one invocation.
fn run(args: &[&str]) -> (String, String, bool) {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("nmap-rs runs");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

/// This example has now moved three times: `--exclude` until M7.4, then
/// `--scan-delay` until M7.7, then `--top-ports` until M7.8. Each time it moved
/// to a still-unimplemented value-taking option rather than being deleted,
/// because the property under test is not about any one flag — it is that an
/// option we cannot honour stops the scan instead of leaking its argument into
/// the target list.
///
/// `-oA` landed in M7.9 without needing this example moved again, because
/// `--source-port` is still unimplemented. The day no unimplemented
/// value-taking option is left is the day this test can go.
#[test]
fn an_unimplemented_option_refuses_to_scan() {
    let (stdout, stderr, ok) = run(&["--source-port", "53", "-sT", "-p", "80", "127.0.0.1"]);
    assert!(!ok, "must exit non-zero, like C nmap's `case '?'`");
    assert!(
        stderr.contains("--source-port"),
        "the offending option should be named: {stderr}"
    );
    assert!(
        !stdout.contains("Nmap scan report"),
        "nothing may be scanned: {stdout}"
    );
}

/// The sharp version of the bug: the excluded address must not be scanned.
///
/// Without `--exclude` this command scans exactly one host. The original bug
/// scanned two — 127.0.0.1 *and* the address named in `--exclude` — because the
/// unimplemented option left its value in argv for the positional handler.
///
/// This assertion has now held for three different reasons in three milestones,
/// which is why it is worth keeping exactly as written: before M7.0 it FAILED
/// (the address was scanned); from M7.0 it passed because the whole scan was
/// refused; from M7.4 it passes because `--exclude` is implemented and actually
/// excludes. The behaviour the operator cares about never changed.
#[test]
fn the_excluded_address_is_never_scanned() {
    let (stdout, _, ok) = run(&["--exclude", "127.0.0.2", "-sT", "-p", "80", "127.0.0.1"]);
    assert!(ok, "--exclude is implemented now; this must scan");
    assert!(
        !stdout.contains("127.0.0.2"),
        "the address named in --exclude was scanned: {stdout}"
    );
    assert!(
        stdout.contains("Nmap scan report for 127.0.0.1"),
        "the un-excluded target must still be scanned: {stdout}"
    );
}

/// Rate limits are constraints too: ignoring `-T2` or `--scan-delay` scans
/// harder than asked, which can take a fragile target down.
///
/// M7.7 implemented most of this list, so the test now asserts the *stronger*
/// half of the same property for those: a constraint we accept must actually
/// bind. The refusal half stays, aimed at the constraints this engine still
/// cannot honour. Both halves say the same thing — a limit the operator set is
/// never silently exceeded — and which half a flag belongs in is the only thing
/// that changes as the port fills in.
#[test]
fn a_constraint_we_cannot_honour_is_refused() {
    for args in [
        // The port scans keep a --host-timeout (M7 cutover step c), -sV does
        // not yet, so with -sV it would be a bound run straight past.
        &[
            "--host-timeout",
            "30s",
            "-sT",
            "-sV",
            "-p",
            "80",
            "127.0.0.1",
        ][..],
        // A value-taking option we do not implement at all.
        &["--source-port", "53", "-sT", "-p", "80", "127.0.0.1"][..],
    ] {
        let (stdout, _, ok) = run(args);
        assert!(!ok, "{args:?} should be refused");
        assert!(
            !stdout.contains("Nmap scan report"),
            "{args:?} scanned anyway"
        );
    }
}

/// The other half of the same property, for the constraints M7.7 implemented:
/// accepting them is only correct if they bind. `-T2` is a 400ms inter-probe
/// delay, so three ports cannot complete in under 800ms — if the option were
/// accepted and ignored, this scan would finish immediately and be far louder
/// than the operator asked for.
#[test]
fn a_constraint_we_do_accept_actually_binds() {
    let start = std::time::Instant::now();
    let (stdout, stderr, ok) = run(&["-T2", "-sT", "-Pn", "-n", "-p", "1-3", "127.0.0.1"]);
    assert!(ok, "-T2 is implemented now; this must scan: {stderr}");
    assert!(stdout.contains("Nmap scan report for 127.0.0.1"));
    assert!(
        start.elapsed().as_millis() >= 800,
        "-T2 finished in {:?}: its scan delay was accepted and then ignored",
        start.elapsed()
    );
}

/// The gate must not fire on a supported invocation.
#[test]
fn a_supported_invocation_still_scans() {
    let (stdout, stderr, ok) = run(&["-sT", "-p", "80", "127.0.0.1"]);
    assert!(ok, "supported flags must still work: {stderr}");
    assert!(
        stdout.contains("Nmap scan report for 127.0.0.1"),
        "expected a scan: {stdout}"
    );
}

/// `-h` and `--version` are answered as they are read: before an option this port
/// does not have, but not after one, as in 7.94 (`nmap.cc:1079-1081`, `:1404-1411`).
#[test]
fn help_and_version_are_answered_in_order() {
    for (flag, says) in [
        ("-h", "Usage: nmap-rs"),
        ("--help", "Usage: nmap-rs"),
        ("--version", "nmap-rs 0."),
        ("-V", "nmap-rs 0."),
    ] {
        for args in [
            &[flag][..],
            &[flag, "--bogus"],
            &[flag, "-iL", "/nonexistent"],
        ] {
            let (stdout, stderr, ok) = run(args);
            assert!(ok && stdout.starts_with(says), "{args:?}: {stdout}{stderr}");
            assert!(stderr.is_empty(), "{args:?}: {stderr}");
        }
        for (args, error) in [
            (&["--bogus", flag][..], "'--bogus'"),
            (&["--max-os-tries", "0", flag], "--max-os-tries"),
            (&["-iL", "/nonexistent", flag], "/nonexistent"),
        ] {
            let (stdout, stderr, ok) = run(args);
            assert!(!ok && stdout.is_empty(), "{args:?}: {stdout}");
            assert!(stderr.contains(error), "{args:?}: {stderr}");
        }
    }
    // A warning is given on the way there.
    let (stdout, stderr, ok) = run(&["--max-rtt-timeout", "6ms", "-V"]);
    assert!(ok && stdout.starts_with("nmap-rs 0."), "{stdout}");
    assert!(stderr.contains("EXTRAORDINARILY SMALL"), "{stderr}");
    // `-v0` sends the version away with the rest of the log, and not the help.
    assert_eq!(run(&["-v0", "-V"]), (String::new(), String::new(), true));
    assert!(run(&["-v0", "-h"]).0.starts_with("Usage"));
    // With nothing asked at all, the help is a failure's.
    let (stdout, _, ok) = run(&[]);
    assert!(!ok && stdout.starts_with("Usage"), "{stdout}");
}

/// A dash that an editor turned into another one. Read as a target, it took the
/// option with it: the host after `\u{2013}exclude` was scanned.
#[test]
fn a_dash_that_is_not_one_scans_nothing() {
    let args = ["-sL", "-n", "\u{2013}exclude", "127.0.0.2", "127.0.0.1-3"];
    let (stdout, stderr, ok) = run(&args);
    assert!(!ok && stdout.is_empty(), "{stdout}");
    assert!(
        stderr.contains("Unparseable option (dash, not '-') in argument 3"),
        "{stderr}"
    );
}

/// Two scan types the port cannot run together are refused, not one of them
/// dropped (`one-scan-type-per-run`). `-sS -sU` used to run only the UDP scan,
/// warning that no TCP scan type was given; 7.94 runs both. Two TCP scan
/// types and `-sL` with another are 7.94's own fatal errors.
#[test]
fn scan_types_that_cannot_run_together_are_refused() {
    for (types, says) in [
        (&["-sS", "-sU"][..], "one scan type per run"),
        (&["-sU", "-sT"][..], "one scan type per run"),
        (&["-sS", "-sT"][..], "more than one type of TCP scan"),
        (&["-sF", "-sA"][..], "more than one type of TCP scan"),
        (&["-sL", "-sS"][..], "not valid with any other scan types"),
    ] {
        let mut args = types.to_vec();
        args.extend_from_slice(&["-Pn", "-n", "-p", "1", "127.0.0.1"]);
        let (stdout, stderr, ok) = run(&args);
        assert!(!ok, "{args:?} must be refused");
        assert!(stderr.contains(says), "{args:?}: {stderr}");
        assert!(
            !stdout.contains("Nmap scan report"),
            "{args:?} scanned anyway:\n{stdout}"
        );
    }
}

/// A rate that cannot be kept stops the run: dropping it, as the port did,
/// scans with no limit (`nmap.cc:989-995`, `NmapOps.cc:522-524`).
#[test]
fn a_bad_rate_refuses_to_scan() {
    for (args, says) in [
        (
            &["--max-rate", "abc"][..],
            "Argument to --max-rate must be a positive floating-point number",
        ),
        (
            &["--min-rate=0"],
            "Argument to --min-rate must be a positive floating-point number",
        ),
        (
            &["--min-rate", "200", "--max-rate", "100"],
            "--min-rate=200 must be less than or equal to --max-rate=100",
        ),
        (&["--max-rate"], "option '--max-rate' requires an argument"),
    ] {
        let mut all = vec!["-n", "-Pn", "-sT", "-p", "1", "127.0.0.1"];
        all.extend(args);
        let (stdout, stderr, ok) = run(&all);
        assert!(!ok, "{args:?} must exit non-zero");
        assert!(stderr.contains(says), "{args:?}: {stderr}");
        assert!(!stdout.contains("scan report"), "{args:?}: {stdout}");
    }
}

/// An option given last without its value stops the run, as getopt stops
/// 7.94 (`nmap.cc:653`); the port had scanned with an empty one, so
/// `--max-retries` meant none.
#[test]
fn an_option_missing_its_value_refuses_to_scan() {
    for (arg, says) in [
        (
            "--max-retries",
            "option '--max-retries' requires an argument",
        ),
        ("--script", "option '--script' requires an argument"),
        ("-oX", "option '-oX' requires an argument"),
        ("-T", "option requires an argument -- 'T'"),
    ] {
        let (stdout, stderr, ok) = run(&["-n", "-Pn", "-sT", "-p", "1", "127.0.0.1", arg]);
        assert!(!ok, "{arg} must exit non-zero");
        assert!(stderr.contains(says), "{arg}: {stderr}");
        assert!(stdout.is_empty(), "{arg}: {stdout}");
    }
}

/// The first option that fails is the one named, before the port's own refusals
/// and with no warning of an option after it, which 7.94 never reaches.
/// *Measured*, but for the port's own message, which 7.94 has no part of.
#[test]
fn only_the_first_failed_option_is_spoken_of() {
    const GROUP: &str = "Minimum host group size may not be set to greater than maximum size";
    let group = ["--max-hostgroup", "1", "--min-hostgroup", "5"];
    let timeout = ["--host-timeout", "5", "-sV"];
    let parallel = ["--min-parallelism", "200"];
    for (args, says) in [
        ([&["--bogus"][..], &timeout].concat(), "'--bogus'"),
        ([&group[..], &timeout].concat(), GROUP),
        ([&group[..], &parallel].concat(), GROUP),
        ([&["--bogus"][..], &parallel].concat(), "'--bogus'"),
        (
            vec!["-p", "2", "--bogus"],
            "Only 1 -p option allowed, separate multiple ranges with commas.",
        ),
    ] {
        let all = [&["-n", "-Pn", "-sT", "-p", "1", "127.0.0.1"][..], &args].concat();
        let (stdout, stderr, ok) = run(&all);
        assert!(!ok, "{args:?} must exit non-zero");
        assert!(stderr.contains(says), "{args:?}: {stderr}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
        assert!(
            !stderr.contains("host-timeout") && !stderr.contains("Warning"),
            "{args:?}: {stderr}"
        );
    }
}

/// Options 7.94 refuses as they are spelled, or for their value. The port took
/// them: it wrote the file, scanned the list, or dropped the value.
#[test]
fn a_misspelled_option_scans_nothing_and_writes_nothing() {
    let dir = std::env::temp_dir().join(format!("nmap-rs-misspelled-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory");
    std::fs::write(dir.join("hosts"), "127.0.0.2\n").expect("a list");
    for (arg, says) in [
        ("-oNout", "Did you mean: -oN out"),
        ("-oXout", "Did you mean: -oX out"),
        ("-oAout", "Did you mean: -oA out"),
        ("-iLhosts", "Did you mean: -iL hosts"),
        ("--oNout", "'--oNout'"),
        ("--open=x", "option '--open' doesn't allow an argument"),
        ("--max-retries=4294967295", "max-retries must be positive"),
        ("-M4294967296", "Argument to -M must be at least 1!"),
    ] {
        let out = Command::new(bin())
            .current_dir(&dir)
            .args(["-sL", "-n", arg, "127.0.0.1"])
            .output()
            .expect("nmap-rs runs");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && out.stdout.is_empty(), "{arg}");
        assert!(err.contains(says), "{arg}: {err}");
    }
    let left: Vec<_> = std::fs::read_dir(&dir)
        .expect("the directory")
        .map(|e| e.expect("an entry").file_name())
        .collect();
    assert_eq!(left, ["hosts"]);
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// As 7.94 reads them: short options behind one dash, and `--`. The port refused both.
#[test]
fn short_options_run_together_are_taken_apart() {
    let run = |args: &[&str]| {
        let out = Command::new(bin())
            .args(args)
            .output()
            .expect("nmap-rs runs");
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (out.status.success(), text(&out.stdout), text(&out.stderr))
    };
    let (ok, out, err) = run(&["-nsL", "--", "127.0.0.1"]);
    assert!(ok && out.contains("scan report for 127.0.0.1"), "{err}");
    let (ok, out, err) = run(&["-nsL", "-osscan-guess", "--max-re", "2", "127.0.0.1"]);
    assert!(ok && out.contains("1 IP address"), "{out}{err}");
    let (ok, out, _) = run(&["-nV"]);
    assert!(ok && out.starts_with("nmap-rs "), "{out}");
    for (arg, says) in [
        ("-nsLf", "Scantype f not supported"),
        ("-nAf", "'-f (in -nAf)'"),
        ("-nscript=x", "Scantype c not supported"),
        ("--osscan", "option '--osscan' is ambiguous"),
        ("--script-h=x", "'--script-h=x (--script-help)'"),
    ] {
        let (ok, out, err) = run(&[arg, "127.0.0.1"]);
        assert!(!ok && out.is_empty() && err.contains(says), "{arg}: {err}");
    }
}

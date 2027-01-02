//! `--exclude`, `--excludefile` and `-iL` end to end.
//!
//! These are the first three options of M7.3's MUST tier, and they are first
//! because they are the ones the M7.0 audit found a hole in. Two properties are
//! worth stating before the tests, because every assertion below serves one of
//! them:
//!
//!   1. **An exclusion removes hosts.** Not "is accepted", not "is parsed" —
//!      the address named must not appear in the scan. The original bug parsed
//!      `--exclude` fine in the sense that it did not crash; it just scanned the
//!      host anyway.
//!   2. **An exclusion that cannot be applied stops the scan.** A missing file,
//!      an unparseable spec, an unresolvable name — none of these may degrade
//!      into "carry on without that exclusion", because the result is scanning
//!      exactly the host the operator took an explicit step to protect.
//!
//! The scans of more than one address are `-Pn`: which targets are scanned is
//! what is tested, and only Linux answers on all of 127/8. FreeBSD's `lo0` has
//! 127.0.0.1 alone, and the others would be left out as down.
//!
//! Skipped under Miri (spawns a process, reads files).
#![cfg(not(miri))]

use std::io::Write;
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

/// A temp file holding `body`, removed when the returned guard drops.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(name: &str, body: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!("nmap-rs-scope-{}-{}", std::process::id(), name));
        let mut f = std::fs::File::create(&p).expect("create temp file");
        f.write_all(body.as_bytes()).expect("write temp file");
        Self(p)
    }
    fn path(&self) -> &str {
        self.0.to_str().expect("utf-8 temp path")
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn hosts_in(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("Nmap scan report for "))
        .map(str::to_string)
        .collect()
}

// ---- property 1: an exclusion actually removes hosts ----------------------

#[test]
fn exclude_removes_an_address_from_an_expanded_range() {
    let (stdout, _, ok) = run(&[
        "--exclude",
        "127.0.0.2",
        "-sT",
        "-Pn",
        "-p",
        "80",
        "127.0.0.1-3",
    ]);
    assert!(ok, "should scan");
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.3"]);
}

#[test]
fn exclude_accepts_a_comma_separated_list() {
    let (stdout, _, ok) = run(&[
        "--exclude",
        "127.0.0.2,127.0.0.3",
        "-sT",
        "-Pn",
        "-p",
        "80",
        "127.0.0.1-4",
    ]);
    assert!(ok);
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.4"]);
}

#[test]
fn exclude_accepts_cidr_and_ranges() {
    let (stdout, _, ok) = run(&[
        "--exclude",
        "127.0.0.0/30",
        "-sT",
        "-Pn",
        "-p",
        "80",
        "127.0.0.1-5",
    ]);
    assert!(ok);
    // /30 covers .0-.3, so only .4 and .5 survive.
    assert_eq!(hosts_in(&stdout), ["127.0.0.4", "127.0.0.5"]);
}

#[test]
fn excludefile_removes_the_addresses_it_lists() {
    let ex = TempFile::new("ex.txt", "# hosts to leave alone\n127.0.0.2\n127.0.0.4\n");
    let (stdout, _, ok) = run(&[
        "--excludefile",
        ex.path(),
        "-sT",
        "-Pn",
        "-p",
        "80",
        "127.0.0.1-4",
    ]);
    assert!(ok);
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.3"]);
}

/// C loads `--exclude` and `--excludefile` into the SAME `exclude_group`
/// (`nmap.cc:2070-2074`), so giving both must union them, not let one win.
#[test]
fn exclude_and_excludefile_combine_rather_than_override() {
    let ex = TempFile::new("both.txt", "127.0.0.2\n");
    let (stdout, _, ok) = run(&[
        "--exclude",
        "127.0.0.4",
        "--excludefile",
        ex.path(),
        "-sT",
        "-Pn",
        "-p",
        "80",
        "127.0.0.1-4",
    ]);
    assert!(ok);
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.3"]);
}

#[test]
fn excluding_every_target_says_so_rather_than_blaming_resolution() {
    let (stdout, stderr, ok) = run(&["--exclude", "127.0.0.1", "-sT", "-p", "80", "127.0.0.1"]);
    assert!(!ok, "nothing to scan is a failure exit");
    assert!(hosts_in(&stdout).is_empty());
    // The operator needs to know the exclusion worked, not go hunting for a
    // resolution bug that does not exist.
    assert!(
        stderr.contains("matched an exclusion"),
        "expected an exclusion-specific message, got: {stderr}"
    );
}

// ---- -iL ------------------------------------------------------------------

#[test]
fn input_file_supplies_targets() {
    let list = TempFile::new("hosts.txt", "127.0.0.1\n127.0.0.3\n");
    let (stdout, _, ok) = run(&["-iL", list.path(), "-sT", "-Pn", "-p", "80"]);
    assert!(ok);
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.3"]);
}

/// The tokenizer is nmap's `read_host_from_file`, not "one host per line":
/// several specs may share a line, and `#` comments to end of line.
#[test]
fn input_file_takes_several_specs_per_line_and_comments() {
    let list = TempFile::new(
        "multi.txt",
        "# leading comment\n127.0.0.1 127.0.0.3\t127.0.0.4 # trailing\n",
    );
    let (stdout, _, ok) = run(&["-iL", list.path(), "-sT", "-Pn", "-p", "80"]);
    assert!(ok);
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.3", "127.0.0.4"]);
}

/// C's `grab_next_host_spec` returns argv entries while `optind < argc` and only
/// then reads the input file, so positional targets come first.
#[test]
fn positional_targets_come_before_the_input_file() {
    let list = TempFile::new("order.txt", "127.0.0.3\n");
    let (stdout, _, ok) = run(&["-iL", list.path(), "-sT", "-Pn", "-p", "80", "127.0.0.1"]);
    assert!(ok);
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.3"]);
}

#[test]
fn input_file_and_exclusions_compose() {
    let list = TempFile::new("compose.txt", "127.0.0.1\n127.0.0.2\n127.0.0.3\n");
    let (stdout, _, ok) = run(&[
        "-iL",
        list.path(),
        "--exclude",
        "127.0.0.2",
        "-sT",
        "-Pn",
        "-p",
        "80",
    ]);
    assert!(ok);
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.3"]);
}

// ---- property 2: an exclusion that cannot be applied stops the scan --------

/// Every one of these would, if it degraded to a warning, scan a host the
/// operator named in order to protect it. The target on the command line is one
/// that WOULD scan successfully, so a passing test means the refusal is doing
/// the work — not that the scan failed for some unrelated reason.
#[test]
fn an_exclusion_that_cannot_be_applied_refuses_to_scan() {
    let cases: [(&[&str], &str); 6] = [
        (
            &["--excludefile", "/nonexistent/nmap-rs/exclude.txt"],
            "failed to read exclude file",
        ),
        (&["--exclude", "10.0.0.0/x"], "bad exclusion"),
        (
            &["--exclude", "10.0.0.0/33"],
            "Illegal netmask in \"10.0.0.0/33\"",
        ),
        (
            &["--exclude", "10.0.0.9,10.0.0.1-2/40"],
            "Illegal netmask in \"10.0.0.1-2/40\"",
        ),
        (
            &["--exclude", "localhost/33"],
            "Illegal netmask in \"localhost/33\"",
        ),
        (
            &["--exclude", "no-such-host.invalid"],
            "could not resolve excluded name",
        ),
    ];
    for (flag, expect) in cases {
        let mut args = flag.to_vec();
        args.extend_from_slice(&["-sT", "-p", "80", "127.0.0.1"]);
        let (stdout, stderr, ok) = run(&args);
        assert!(!ok, "{flag:?} must refuse, got success");
        assert!(
            hosts_in(&stdout).is_empty(),
            "{flag:?} scanned anyway: {stdout}"
        );
        assert!(
            stderr.contains(expect),
            "{flag:?} should say why; got: {stderr}"
        );
        assert!(
            stderr.contains("refusing to scan"),
            "{flag:?} should name the refusal: {stderr}"
        );
    }
}

/// The same from a file, where one bad line in many is easy to miss.
#[test]
fn an_exclude_file_with_an_illegal_netmask_refuses_to_scan() {
    let f = TempFile::new("mask", "10.0.0.1\n10.0.0.0/33\n");
    let (stdout, stderr, ok) = run(&["-sL", "-n", "--excludefile", f.path(), "127.0.0.1"]);
    assert!(!ok && hosts_in(&stdout).is_empty(), "{stdout}");
    assert!(stderr.contains("Illegal netmask"), "{stderr}");
}

/// A name's netmask excludes the block, as in 7.94, and not the one address the
/// name has: the port had dropped the mask and scanned the rest.
#[test]
fn an_excluded_names_netmask_covers_its_block() {
    let args = ["-sL", "-n", "--exclude", "localhost/30", "127.0.0.0/29"];
    let (stdout, stderr, ok) = run(&args);
    assert!(ok, "{stderr}");
    let left = ["127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7"];
    assert_eq!(hosts_in(&stdout), left);
}

/// An unreadable `-iL` list is not an empty list. C `pfatal`s; so do we.
#[test]
fn an_unreadable_input_file_refuses_to_scan() {
    let (stdout, stderr, ok) = run(&["-iL", "/nonexistent/nmap-rs/hosts.txt", "-sT", "-p", "80"]);
    assert!(!ok);
    assert!(hosts_in(&stdout).is_empty());
    assert!(
        stderr.contains("failed to read input file"),
        "got: {stderr}"
    );
}

/// C: `fatal("Only one input filename allowed")`. Silently keeping one of the
/// two would scan a different set than the operator asked for.
#[test]
fn two_input_files_are_refused() {
    let a = TempFile::new("a.txt", "127.0.0.1\n");
    let b = TempFile::new("b.txt", "127.0.0.3\n");
    let (stdout, stderr, ok) = run(&["-iL", a.path(), "-iL", b.path(), "-sT", "-p", "80"]);
    assert!(!ok);
    assert!(hosts_in(&stdout).is_empty());
    assert!(
        stderr.contains("Only one input filename allowed"),
        "got: {stderr}"
    );
}

/// A spec longer than the C's 1024-byte buffer is `fatal` there. Truncating it
/// would scan an address nobody wrote.
#[test]
fn an_over_long_spec_in_a_list_refuses_to_scan() {
    let list = TempFile::new("long.txt", &format!("{}\n", "a".repeat(1024)));
    let (stdout, stderr, ok) = run(&["-iL", list.path(), "-sT", "-p", "80"]);
    assert!(!ok);
    assert!(hosts_in(&stdout).is_empty());
    assert!(
        stderr.contains("is too long (>= 1024 chars)"),
        "got: {stderr}"
    );
}

/// The 65,536-target cap is reported before the scan, and only when a target
/// lies past it: not at exactly the cap, and not for a specification past it
/// that is no target at all (which is reported as such). M7 cutover step b.
#[test]
fn the_target_cap_is_reported_only_when_a_target_lies_past_it() {
    const CUT: &str = "target list truncated at 65536 hosts";
    let (out, err, ok) = run(&["-sL", "-n", "127.0.0.0/16", "127.1.0.1"]);
    assert!(ok, "{err}");
    assert!(err.contains(CUT), "{err}");
    assert_eq!(out.matches("Nmap scan report").count(), 65_536);

    let (_, err, ok) = run(&["-sL", "-n", "127.0.0.0/16"]);
    assert!(ok, "{err}");
    assert!(!err.contains(CUT), "exactly the cap: {err}");

    let (_, err, ok) = run(&["-sL", "-n", "127.0.0.0/16", "10.0.0.1/abc"]);
    assert!(ok, "{err}");
    assert!(!err.contains(CUT), "{err}");
    assert!(err.contains("bad target \"10.0.0.1/abc\""), "{err}");

    // A name past the cap counts, unresolved.
    let (_, err, _) = run(&["-sL", "-n", "127.0.0.0/16", "no-such-name.invalid"]);
    assert!(err.contains(CUT), "{err}");
    assert!(!err.contains("failed to resolve"), "{err}");
}

/// A run that ends before writing anything never deletes an output path: a
/// file that was there stays (emptied, as 7.94 truncates it too), and so would
/// `/dev/null`. Here the script engine cannot start.
#[test]
fn an_early_failure_never_deletes_an_output_path() {
    let dir = std::env::temp_dir().join(format!("nmap-rs-scope-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let n = dir.join("kept.nmap");
    std::fs::write(&n, "earlier contents\n").unwrap();
    let (_, err, ok) = run(&[
        "-sT",
        "-Pn",
        "-n",
        "-p",
        "1",
        "--script",
        "no-such-script-anywhere",
        "-oN",
        n.to_str().unwrap(),
        "127.0.0.1",
    ]);
    assert!(!ok, "{err}");
    assert!(n.exists(), "the output path was deleted: {err}");
}

/// `--excludefile -` names a file called `-`, as 7.94's `fopen` reads it
/// (`nmap.cc:1752`), not stdin: with no such file the run is refused, whatever
/// stdin holds, and nothing is scanned.
#[test]
fn an_exclude_file_named_dash_is_a_file_not_stdin() {
    let dir = std::env::temp_dir().join(format!("nmap-rs-dash-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new(bin())
        .current_dir(&dir)
        .args(["-sL", "-n", "--excludefile", "-", "127.0.0.1-2"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"127.0.0.1\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("failed to read exclude file \"-\""), "{err}");
    assert!(hosts_in(&String::from_utf8_lossy(&out.stdout)).is_empty());

    // With a file of that name, it is the file that is read.
    std::fs::write(dir.join("-"), "127.0.0.2\n").unwrap();
    let out = Command::new(bin())
        .current_dir(&dir)
        .args(["-sL", "-n", "--excludefile", "-", "127.0.0.1-2"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(hosts_in(&stdout), vec!["127.0.0.1".to_string()], "{stdout}");
}

/// An unwritable output path ends the run before an exclusion name is
/// resolved, as 7.94 opens its logs first (`nmap.cc:1534-1546`).
#[test]
fn an_unwritable_output_is_reported_before_an_exclusion_is_resolved() {
    let (_, err, ok) = run(&[
        "-sT",
        "-Pn",
        "-p",
        "1",
        "--exclude",
        "nonexist.invalid",
        "-oX",
        "/nonexistent-dir/x.xml",
        "127.0.0.1",
    ]);
    assert!(!ok);
    assert!(err.contains("Failed to open "), "{err}");
    assert!(!err.contains("excluded name"), "{err}");
}

/// A list that cannot be read says why in words, not as a type's dump.
#[test]
fn an_unreadable_list_says_why() {
    let dir = std::env::temp_dir();
    let (_, err, ok) = run(&["-sL", "-n", "-iL", dir.to_str().unwrap()]);
    assert!(!ok, "{err}");
    assert!(err.contains("failed to read input file"), "{err}");
    assert!(!err.contains("Read(\""), "{err}");
}

/// `--exclude=` excludes nothing, as in 7.94 (*measured*), but says so; and a
/// comma after the last exclusion is let be.
#[test]
fn an_empty_exclusion_list_excludes_nothing_and_says_so() {
    let scan = ["-n", "-Pn", "-sT", "-p", "1", "127.0.0.1-2"];
    let mut args = vec!["--exclude="];
    args.extend(scan);
    let (stdout, stderr, ok) = run(&args);
    assert!(ok, "{stderr}");
    assert_eq!(hosts_in(&stdout), ["127.0.0.1", "127.0.0.2"]);
    assert_eq!(stderr.matches("excludes nothing").count(), 1, "{stderr}");

    let mut args = vec!["--exclude", "127.0.0.1,"];
    args.extend(scan);
    let (stdout, stderr, ok) = run(&args);
    assert!(ok, "{stderr}");
    assert_eq!(hosts_in(&stdout), ["127.0.0.2"]);
    assert!(!stderr.contains("excludes nothing"), "{stderr}");
}

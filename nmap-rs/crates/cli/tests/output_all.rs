//! `-oA`, and the filename handling all four output options share.
//!
//! Three properties:
//!
//!   1. **`-oA <base>` writes exactly three files**, `.nmap`, `.gnmap`, `.xml`
//!      — suffixes that are not the option letters, and no `-oS` file.
//!   2. **Every output filename has its strftime escapes expanded**, which this
//!      port did not do before M7.9. `-oN scan-%Y%m%d.txt` from cron wrote one
//!      file called `scan-%Y%m%d.txt` and silently overwrote it every night
//!      where the operator had asked for a dated series.
//!   3. **A name that would be a footgun is refused**, with C's wording. A file
//!      whose name starts with `-` is read as a flag by the next shell command
//!      that touches it, which is why C refuses it and names the `./` escape.
//!
//! Filenames and messages here were compared against the installed C nmap.
//!
//! Skipped under Miri (spawns a process, and reads and writes files).
#![cfg(not(miri))]

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nmap-rs")
}

fn datadir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// A scratch directory of our own, so the assertions can be about *exactly*
/// which files exist rather than about a needle in the repo tree.
fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nmap-rs-oa-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn run_in(dir: &std::path::Path, args: &[&str]) -> (String, bool) {
    let out = Command::new(bin())
        .current_dir(dir)
        .env("NMAP_RS_DATADIR", datadir())
        .args(args)
        .output()
        .expect("nmap-rs runs");
    (
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

fn listing(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("read scratch")
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned()))
        .collect();
    v.sort();
    v
}

#[test]
fn oa_writes_exactly_the_three_formats() {
    let dir = scratch("three");
    let (stderr, ok) = run_in(&dir, &["-sL", "-n", "-oA", "base", "127.0.0.1"]);
    assert!(ok, "{stderr}");
    assert_eq!(listing(&dir), ["base.gnmap", "base.nmap", "base.xml"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Each file must actually carry its own format, not three copies of one.
#[test]
fn each_of_the_three_carries_its_own_format() {
    let dir = scratch("formats");
    let (stderr, ok) = run_in(&dir, &["-sL", "-n", "-oA", "f", "127.0.0.1"]);
    assert!(ok, "{stderr}");
    let read = |n: &str| std::fs::read_to_string(dir.join(n)).expect(n);
    assert!(read("f.nmap").contains("Nmap scan report for 127.0.0.1"));
    assert!(read("f.xml").starts_with("<?xml"));
    assert!(read("f.gnmap").contains("Host: 127.0.0.1"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Property 2, and the regression this milestone exists for. Compared against
/// C nmap, which produces the same names from the same specs.
#[test]
fn strftime_escapes_are_expanded_in_every_output_option() {
    let dir = scratch("escapes");
    // %Y%m%d is a date; asserting the literal spec is absent is the point.
    let (stderr, ok) = run_in(
        &dir,
        &[
            "-sL",
            "-n",
            "-oA",
            "s-%Y%m%d",
            "-oN",
            "n-%F.txt",
            "127.0.0.1",
        ],
    );
    assert!(ok, "{stderr}");
    let files = listing(&dir);
    assert!(
        !files.iter().any(|f| f.contains('%')),
        "an escape survived unexpanded: {files:?}"
    );
    assert!(
        files
            .iter()
            .any(|f| f.starts_with("s-20") && f.ends_with(".xml")),
        "expected s-<date>.xml, got {files:?}"
    );
    assert!(
        files
            .iter()
            .any(|f| f.starts_with("n-20") && f.ends_with(".txt")),
        "expected n-<date>.txt, got {files:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `%%` is a literal `%`, and an unrecognised escape drops the `%` and keeps
/// the letter. Both verified against C.
#[test]
fn the_unusual_escape_rules_match_c() {
    let dir = scratch("odd");
    for (spec, want) in [("p%%l", "p%l"), ("u%Zx", "uZx"), ("t%", "t")] {
        let (stderr, ok) = run_in(&dir, &["-sL", "-n", "-oA", spec, "127.0.0.1"]);
        assert!(ok, "{spec}: {stderr}");
        assert!(
            dir.join(format!("{want}.nmap")).exists(),
            "{spec:?} should have produced {want}.nmap, got {:?}",
            listing(&dir)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Property 3, for all four options. C's wording, including the `./` hint.
#[test]
fn a_leading_dash_is_refused_for_every_output_option() {
    let dir = scratch("dash");
    for opt in ["-oA", "-oN", "-oX", "-oG"] {
        let (stderr, ok) = run_in(&dir, &["-sL", "-n", opt, "-foo", "127.0.0.1"]);
        assert!(!ok, "{opt} -foo must be refused");
        assert!(
            stderr.contains(&format!(
                "Output filename begins with '-'. Try '{opt} ./-foo' if you really want it to be named as such."
            )),
            "{opt}: {stderr}"
        );
    }
    assert!(listing(&dir).is_empty(), "a refusal must write nothing");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `-oA -` is its own refusal: three formats cannot share one stdout. Note the
/// leading-dash check runs first in C, so only a BARE `-` reaches this one.
#[test]
fn oa_to_stdout_is_refused() {
    let dir = scratch("stdout");
    let (stderr, ok) = run_in(&dir, &["-sL", "-n", "-oA", "-", "127.0.0.1"]);
    assert!(!ok);
    assert!(
        stderr.contains("Cannot display multiple output types to stdout."),
        "got: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The escape hatch C's own message recommends has to work.
#[test]
fn the_dot_slash_escape_hatch_works() {
    let dir = scratch("hatch");
    let (stderr, ok) = run_in(&dir, &["-sL", "-n", "-oA", "./-foo", "127.0.0.1"]);
    assert!(ok, "{stderr}");
    assert_eq!(listing(&dir), ["-foo.gnmap", "-foo.nmap", "-foo.xml"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `-` still means stdout for the single-format options, and must never be
/// expanded into a file named after the clock.
#[test]
fn a_single_format_can_still_go_to_stdout() {
    let dir = scratch("dash-ok");
    let (stderr, ok) = run_in(&dir, &["-sL", "-n", "-oX", "-", "127.0.0.1"]);
    assert!(ok, "{stderr}");
    assert!(listing(&dir).is_empty(), "stdout must not become a file");
    let _ = std::fs::remove_dir_all(&dir);
}

/// All four options share one timestamp, so a `-oA` and a `-oN` in the same
/// command cannot disagree about the date — even if the run straddles midnight.
#[test]
fn every_output_option_shares_one_timestamp() {
    let dir = scratch("stamp");
    let (stderr, ok) = run_in(
        &dir,
        &["-sL", "-n", "-oA", "a-%F", "-oN", "b-%F.txt", "127.0.0.1"],
    );
    assert!(ok, "{stderr}");
    let files = listing(&dir);
    let date_of = |prefix: &str| -> String {
        files
            .iter()
            .find(|f| f.starts_with(prefix))
            .map(|f| f[prefix.len()..prefix.len() + 10].to_string())
            .unwrap_or_default()
    };
    assert_eq!(date_of("a-"), date_of("b-"), "files: {files:?}");
    assert!(!date_of("a-").is_empty(), "files: {files:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Like [`run_in`], but returns stdout too.
fn run_out(dir: &std::path::Path, args: &[&str]) -> (String, String, bool) {
    let out = Command::new(bin())
        .current_dir(dir)
        .env("NMAP_RS_DATADIR", datadir())
        .args(args)
        .output()
        .expect("nmap-rs runs");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.success(),
    )
}

/// The report goes to stdout whatever files are also written: nmap's
/// `LOG_PLAIN` includes `LOG_STDOUT` (`output.h:84`). Until this was fixed,
/// any `-o` option silenced stdout, so `nmap-rs -oX scan.xml host` showed the
/// operator nothing. Compared against 7.94 for each option below.
#[test]
fn the_report_goes_to_stdout_alongside_output_files() {
    let dir = scratch("tee");
    for opts in [
        &["-oN", "n.txt"][..],
        &["-oX", "x.xml"],
        &["-oG", "g.txt"],
        &["-oA", "all"],
        &["-d0"],
    ] {
        let mut args = vec!["-sL", "-n"];
        args.extend_from_slice(opts);
        args.push("127.0.0.1");
        let (stdout, stderr, ok) = run_out(&dir, &args);
        assert!(ok, "{opts:?}: {stderr}");
        assert!(
            stdout.contains("Nmap scan report for 127.0.0.1"),
            "{opts:?}: stdout {stdout:?}"
        );
        assert!(!stdout.contains("<nmaprun"), "{opts:?}: stdout {stdout:?}");
    }
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    assert!(read("n.txt").contains("Nmap scan report for 127.0.0.1"));
    assert!(read("x.xml").contains("<nmaprun"));
    assert!(read("g.txt").contains("Host: 127.0.0.1"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The command line as 7.94 records it: the program as it was called, then the options,
/// then the targets, each quoted where it has white space (`join_quoted`,
/// `output.cc:1191`).
#[test]
fn the_command_line_is_recorded_with_the_program_and_quotes() {
    let dir = scratch("cmdline");
    let (_, stderr, ok) = run_out(
        &dir,
        &[
            "127.0.0.1",
            "-sL",
            "-n",
            "-oX",
            "my scan.xml",
            "-oG",
            "g.txt",
        ],
    );
    assert!(ok, "{stderr}");
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    // What is before the arguments must name the program; the rest of its path is the
    // build directory's, which may itself need quoting.
    let program = |line: &str, args: &str| {
        let (_, command) = line.split_once(" as: ").unwrap_or_default();
        command
            .strip_suffix(args)
            .is_some_and(|program| program.contains("nmap-rs"))
    };
    let grep = read("g.txt");
    assert!(
        program(
            grep.lines().next().unwrap_or_default(),
            " -sL -n -oX \"my scan.xml\" -oG g.txt 127.0.0.1"
        ),
        "{grep}"
    );
    // As `escape` (`xml.cc:216`) writes it, in the comment and in `args`.
    let want = " -sL -n -oX &quot;my scan.xml&quot; -oG g.txt 127.0.0.1";
    let xml = read("my scan.xml");
    let comment = xml.lines().nth(1).unwrap_or_default();
    assert!(program(comment, &format!("{want} -->")), "{xml}");
    assert!(xml.contains(&format!("{want}\" start=")), "{xml}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Each argument is its bytes, as in 7.94 (*measured*), where the port once panicked on
/// one that is not UTF-8: a file is that file, a script gets that argument, a message and
/// the recorded command line have those bytes. Not on macOS, whose files have UTF-8 names,
/// nor on Windows, whose arguments are not bytes.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn an_argument_need_not_be_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = scratch("bytes");
    let run = |args: &[&[u8]]| {
        let out = Command::new(bin())
            .current_dir(&dir)
            .env("NMAP_RS_DATADIR", datadir())
            .arg("-n")
            .args(args.iter().map(|a| OsStr::from_bytes(a)))
            .output()
            .expect("nmap-rs runs");
        (out.status.success(), out.stdout, out.stderr)
    };
    let has = |text: &[u8], part: &[u8]| text.windows(part.len()).any(|w| w == part);
    let path = |name: &[u8]| dir.join(OsStr::from_bytes(name));

    std::fs::write(path(b"l\xff"), "127.0.0.1\n127.0.0.2\n").expect("a target list");
    std::fs::write(path(b"e\xff"), "127.0.0.2\n").expect("an exclude file");
    let (ok, _, err) = run(&[
        b"-sL",
        b"-iL",
        b"l\xff",
        b"--excludefile",
        b"e\xff",
        b"-oG",
        b"g\xff",
        b"-oX",
        b"x\xff",
    ]);
    assert!(ok, "{}", String::from_utf8_lossy(&err));
    let grep = std::fs::read(path(b"g\xff")).expect("the -oG file");
    assert!(has(
        &grep,
        b" -iL l\xff --excludefile e\xff -oG g\xff -oX x\xff\n"
    ));
    assert!(has(&grep, b"Host: 127.0.0.1 ") && !has(&grep, b"Host: 127.0.0.2 "));
    let xml = std::fs::read(path(b"x\xff")).expect("the -oX file");
    assert!(has(&xml, b" -iL l&#xff; -&#45;excludefile e&#xff; "));

    // A target that is not a name is passed over, and the others are scanned.
    let (ok, out, err) = run(&[b"-sL", b"x\xff", b"127.0.0.1"]);
    assert!(ok && has(&out, b"Nmap scan report for 127.0.0.1"));
    assert!(has(&err, b"failed to resolve \"x\xff\""));
    // An exclusion that is not ends the run.
    let (ok, out, err) = run(&[b"-sL", b"--exclude", b"x\xff", b"127.0.0.1"]);
    assert!(!ok && out.is_empty() && has(&err, b"\"x\xff\""));
    let (ok, _, err) = run(&[b"-sL", b"--ex\xff", b"127.0.0.1"]);
    assert!(!ok && has(&err, b"option '--ex\xff'"));
    let (ok, _, err) = run(&[b"-sT", b"-Pn", b"-p", b"1\xff", b"127.0.0.1"]);
    assert!(!ok && has(&err, b"Malformed(\"\\x{ff}\")"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `-` destination takes stdout over, and `-v0` discards it; a later `-v`
/// does not bring it back (`log_open`, `output.cc:1061-1063`;
/// `nmap.cc:1418-1421`).
#[test]
fn a_stdout_destination_or_v0_replaces_the_report() {
    let dir = scratch("null");
    let run = |args: &[&str]| {
        let mut all = vec!["-sL", "-n"];
        all.extend_from_slice(args);
        all.push("127.0.0.1");
        let (stdout, stderr, ok) = run_out(&dir, &all);
        assert!(ok, "{args:?}: {stderr}");
        stdout
    };

    // Only the XML, so it parses.
    let xml = run(&["-oX", "-"]);
    assert!(xml.contains("<nmaprun"), "{xml:?}");
    assert!(!xml.contains("Nmap scan report"), "{xml:?}");
    let grep = run(&["-oG", "-"]);
    assert!(grep.contains("Host: 127.0.0.1"), "{grep:?}");
    assert!(!grep.contains("Nmap scan report"), "{grep:?}");
    // The normal output once, not twice.
    let normal = run(&["-oN", "-", "-oX", "x.xml"]);
    assert_eq!(normal.matches("Nmap scan report").count(), 1, "{normal:?}");
    assert!(std::fs::read_to_string(dir.join("x.xml"))
        .unwrap_or_default()
        .contains("<nmaprun"));

    for args in [&["-v0"][..], &["-v0", "-v"], &["-v0", "-oN", "n.txt"]] {
        assert_eq!(run(args), "", "{args:?}");
    }
    // `-v0` silences stdout, not the files.
    assert!(std::fs::read_to_string(dir.join("n.txt"))
        .unwrap_or_default()
        .contains("Nmap scan report for 127.0.0.1"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a script logs to stdout goes through the same stream: it reaches the
/// terminal normally, and is discarded under `-oX -` (where it would break
/// the XML) and `-v0`. It is `LOG_STDOUT` only, so `-oN` files never carry
/// it. 7.94 gives the same for this script.
#[test]
fn a_scripts_stdout_log_follows_the_report() {
    let dir = scratch("nselog");
    std::fs::write(
        dir.join("logmark.nse"),
        "categories = {'safe'}\nprerule = function() return true end\n\
         action = function() nmap.log_write('stdout', 'LOGMARK') return 'done' end\n",
    )
    .expect("script");
    let run = |args: &[&str]| {
        let mut all = vec!["-sT", "-Pn", "-n", "-p", "1", "--script", "./logmark.nse"];
        all.extend_from_slice(args);
        all.push("127.0.0.1");
        let (stdout, stderr, ok) = run_out(&dir, &all);
        assert!(ok, "{args:?}: {stderr}");
        stdout
    };
    let plain = run(&["-oN", "n.txt"]);
    assert!(plain.contains("NSE: LOGMARK"), "{plain:?}");
    assert!(plain.contains("|_logmark: done"), "{plain:?}");
    let n = std::fs::read_to_string(dir.join("n.txt")).unwrap_or_default();
    assert!(
        n.contains("|_logmark: done") && !n.contains("LOGMARK"),
        "{n:?}"
    );
    let xml = run(&["-oX", "-"]);
    assert!(xml.contains("<script id=\"logmark\""), "{xml:?}");
    assert!(!xml.contains("LOGMARK"), "{xml:?}");
    assert_eq!(run(&["-v0"]), "");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 7.94's closing "Host seems down" note is `LOG_STDOUT` (`output.cc:2501`): the
/// terminal's, never an `-oN` file's, and not printed at all under `-oN -`, which
/// silences the terminal's own copy. A lone host found down comes from an empty
/// network namespace (`unshare -rn`), where a connect to anything fails at once.
#[cfg(target_os = "linux")]
#[test]
fn the_seems_down_note_is_the_terminals_alone() {
    let netns = Command::new("unshare").args(["-rn", "true"]).status();
    if !netns.is_ok_and(|s| s.success()) {
        eprintln!("skipping: no unprivileged network namespace (unshare -rn)");
        return;
    }
    let note = "Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn";
    let dir = scratch("seemsdown");
    let run = |dest: &str| {
        let out = Command::new("unshare")
            .current_dir(&dir)
            .env("NMAP_RS_DATADIR", datadir())
            .args([
                "-rn",
                bin(),
                "-sT",
                "-n",
                "-p",
                "1",
                "-oN",
                dest,
                "192.0.2.1",
            ])
            .output()
            .expect("nmap-rs runs");
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let terminal = run("n.txt");
    assert!(
        terminal.contains(&format!("{note}\nNmap done: 1 IP address (0 hosts up)")),
        "{terminal}"
    );
    let file = std::fs::read_to_string(dir.join("n.txt")).expect("the -oN file");
    assert!(
        file.contains("(0 hosts up)") && !file.contains(note),
        "{file}"
    );
    let dash = run("-");
    assert!(
        dash.contains("(0 hosts up)") && !dash.contains(note),
        "{dash}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An empty destination is a file that cannot be opened, as in 7.94
/// (*measured*), and not stdout: a script's unset file name must not lose the
/// report it asked for.
#[test]
fn an_empty_destination_refuses_to_scan() {
    let dir = scratch("empty-dest");
    for (args, kind) in [
        (&["-oN="][..], "normal"),
        (&["--oX="], "XML"),
        (&["-oG", ""], "machine"),
    ] {
        let mut all = vec!["-n", "-Pn", "-sT", "-p", "1", "127.0.0.1"];
        all.extend(args);
        let (stdout, stderr, ok) = run_out(&dir, &all);
        assert!(!ok, "{args:?} must refuse");
        let says = format!("Failed to open {kind} output file  for writing");
        assert!(stderr.contains(&says), "{args:?}: {stderr}");
        assert!(stdout.is_empty(), "{args:?}: {stdout}");
    }
    assert!(listing(&dir).is_empty());

    // The files are opened normal, machine, XML, so an XML file from before
    // is not emptied by a run that stops at the machine one.
    std::fs::write(dir.join("old.xml"), "kept").unwrap();
    let args = ["-Pn", "-sT", "-p", "1", "127.0.0.1", "-oX", "old.xml"];
    let (_, stderr, ok) = run_out(&dir, &[&args[..], &["-oG="]].concat());
    assert!(!ok && stderr.contains("machine output file"), "{stderr}");
    let kept = std::fs::read_to_string(dir.join("old.xml")).unwrap();
    assert_eq!(kept, "kept");
}

/// A name whose escapes come to `-` is stdout, and takes it over, so the XML
/// has no report mixed into it (`log_open`, `output.cc:1061`).
#[test]
fn a_name_that_expands_to_a_dash_replaces_the_report() {
    let dir = scratch("dash-escape");
    let args = ["-n", "-Pn", "-sT", "-p", "1", "127.0.0.1", "-oX", "%-"];
    let (stdout, stderr, ok) = run_out(&dir, &args);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("<?xml"), "{stdout}");
    assert!(!stdout.contains("Nmap scan report"), "{stdout}");
    assert!(listing(&dir).is_empty());
}

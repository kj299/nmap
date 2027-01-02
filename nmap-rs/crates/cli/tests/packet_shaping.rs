//! `--ttl`, `--badsum` and `-S` end to end — the three evasion options M7.5
//! ported.
//!
//! The scope decision behind them is `THREAT-MODEL.md` §7. The short version:
//! these three were not "declined for three milestones", they were *already
//! built* — `Ipv4Spec` carried `ttl`, `bad_sum` and `src` with tests, because
//! the raw scan paths needed those fields regardless. Withholding them would
//! have meant leaving working, gated capability deliberately unreachable.
//!
//! What these tests hold down is the wiring, and one property in particular:
//! **a scan that names none of them behaves exactly as before.** The override
//! is applied at a single site (`group.rs`, per-probe `Ipv4Spec`) and its
//! default is a no-op, so the blast radius of this change is meant to be zero
//! for every existing invocation.
//!
//! Skipped under Miri (spawns a process).
#![cfg(not(miri))]

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nmap-rs")
}

/// The repository's data files, whatever is installed: nmap need not be.
fn datadir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn run(args: &[&str]) -> (String, String, bool) {
    let out = Command::new(bin())
        .env_remove("NMAPDIR")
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

/// The options parse, are accepted, and do not disturb an ordinary connect scan.
///
/// `--ttl` and `--badsum` cannot *take effect* here — a connect scan builds no IP
/// header — which is exactly why the warning below exists. What this asserts is that
/// accepting them did not break the scan.
#[test]
fn the_three_options_are_accepted_and_the_scan_still_runs() {
    for args in [
        &["--ttl", "7", "-sT", "-p", "80", "127.0.0.1"][..],
        &["--badsum", "-sT", "-p", "80", "127.0.0.1"][..],
        &["-S", "127.0.0.1", "-sT", "-p", "80", "127.0.0.1"][..],
        &[
            "--ttl",
            "7",
            "--badsum",
            "-S",
            "127.0.0.1",
            "-sT",
            "-p",
            "80",
            "127.0.0.1",
        ][..],
    ] {
        let (stdout, stderr, ok) = run(args);
        assert!(ok, "{args:?} should still scan: {stderr}");
        assert!(
            stdout.contains("Nmap scan report for 127.0.0.1"),
            "{args:?} did not scan: {stdout}"
        );
    }
}

/// C warns and continues when raw-only options meet a scan that cannot honour
/// them (`nmap.cc:1817`), and so do we. These options shape packets rather than
/// constrain scope, so ignoring one does not scan more hosts or faster — the
/// M7.0 fail-closed rule is not engaged and matching C is the right default.
///
/// Our message improves on C's in one way: it names which options were dropped.
#[test]
fn raw_only_options_warn_by_name_on_a_connect_scan() {
    let (_, stderr, ok) = run(&["--ttl", "7", "-sT", "-p", "80", "127.0.0.1"]);
    assert!(ok, "a warning, not a refusal");
    assert!(stderr.contains("--ttl"), "should name the option: {stderr}");
    assert!(
        stderr.contains("will not be honored"),
        "should say it was dropped: {stderr}"
    );

    let (_, stderr, _) = run(&[
        "--ttl",
        "7",
        "--badsum",
        "-S",
        "127.0.0.1",
        "-sT",
        "-p",
        "80",
        "127.0.0.1",
    ]);
    for opt in ["--ttl", "--badsum"] {
        assert!(stderr.contains(opt), "{opt} should be named: {stderr}");
    }
    assert!(!stderr.contains("-S"), "it is honored: {stderr}");
}

/// An ordinary scan must not draw the warning, or it becomes noise nobody reads.
#[test]
fn an_ordinary_scan_draws_no_warning() {
    let (_, stderr, ok) = run(&["-sT", "-p", "80", "127.0.0.1"]);
    assert!(ok);
    assert!(
        !stderr.contains("will not be honored"),
        "unexpected warning: {stderr}"
    );
}

/// C: `fatal("You can only use the source option once!")`. Two source addresses
/// is an ambiguous command, not a preference to resolve.
#[test]
fn a_second_source_address_is_refused() {
    let (stdout, stderr, ok) = run(&[
        "-S",
        "1.1.1.1",
        "-S",
        "2.2.2.2",
        "-sT",
        "-p",
        "80",
        "127.0.0.1",
    ]);
    assert!(!ok);
    assert!(
        !stdout.contains("Nmap scan report"),
        "must not scan: {stdout}"
    );
    assert!(
        stderr.contains("only use the source option"),
        "got: {stderr}"
    );
}

/// `-S` is where a run's own connections come from: a connect scan's, `-sV`'s and the
/// scripts', each *measured* against 7.94. It takes an address of this machine's
/// besides 127.0.0.1, which reaches 127.0.0.1 without leaving it.
#[cfg(target_os = "linux")]
#[test]
fn connections_come_from_the_source_address() {
    let ours = nmap_sys::netif::interfaces()
        .expect("interfaces")
        .into_iter()
        .filter(|i| i.is_up && !i.is_loopback)
        .find_map(|i| i.primary_ipv4());
    let Some(source) = ours else {
        eprintln!("skipping: no address but loopback's");
        return;
    };
    let dir = std::env::temp_dir().join(format!("nmap-rs-source-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let script = dir.join("source.nse");
    std::fs::write(
        &script,
        r#"local nmap = require "nmap"
description = "x" author = "x" license = "x" categories = {"safe"}
portrule = function(host, port) return port.state == "open" end
action = function(host, port)
  local tcp, udp = nmap.new_socket(), nmap.new_socket("udp")
  tcp:connect(host, port)
  udp:sendto(host, port, "x")
  tcp:close() udp:close()
  udp = nmap.new_socket("udp")
  udp:connect(host, port, "udp")
  udp:send("y")
  udp:close()
  tcp = nmap.new_socket()
  tcp:connect(host, port, "ssl")
  tcp:close()
  return "done"
end"#,
    )
    .expect("script");
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp");
    let port = tcp.local_addr().expect("addr").port();
    let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).expect("udp");
    udp.set_nonblocking(true).expect("nonblocking");
    let (tx, peers) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        while let Ok((_, from)) = tcp.accept() {
            let _ = tx.send(from.ip().to_string());
        }
    });
    let (source, port) = (source.to_string(), port.to_string());
    let (stdout, stderr, ok) = run(&[
        "-sT",
        "-Pn",
        "-n",
        "-sV",
        "--version-intensity=0",
        "--script",
        script.to_str().expect("utf-8"),
        "-S",
        &source,
        "-p",
        &port,
        "127.0.0.1",
    ]);
    assert!(ok && stdout.contains("open"), "{stdout}{stderr}");
    assert!(!stderr.contains("-S"), "{stderr}");
    std::thread::sleep(std::time::Duration::from_millis(100));
    // The scan's, `-sV`'s, and the script's two.
    let came: Vec<String> = peers.try_iter().collect();
    assert!(
        came.len() >= 4 && came.iter().all(|p| *p == source),
        "{came:?}"
    );
    for how in *b"xy" {
        let mut buf = [0; 9];
        let (_, from) = udp.recv_from(&mut buf).expect("the script's datagram");
        assert_eq!((buf[0], from.ip().to_string()), (how, source.clone()));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// From an address that is not this machine's, no connection can be made, and the run
/// does not go on from another, as 7.94 does not.
#[test]
fn a_source_that_is_not_ours_connects_to_nothing() {
    for how in [
        &["-sT"][..],
        &["-sT", "-Pn", "-sV"],
        &["-sS", "-sV"],
        &["-sS", "-sC"],
        &["-sS", "-A"],
    ] {
        let mut args = how.to_vec();
        args.extend(["-S", "192.0.2.50", "-p", "80", "127.0.0.1"]);
        let (stdout, stderr, ok) = run(&args);
        assert!(
            !ok && !stdout.contains("Nmap scan report"),
            "{args:?}: {stdout}"
        );
        assert!(
            stderr.contains("cannot connect from 192.0.2.50 (-S)"),
            "{args:?}: {stderr}"
        );
    }
}

/// `-O`'s probes come from `-S` as the port scan's do, every one, and the answers to it
/// are taken. Root only. Linux has all of 127/8 on the loopback, so nothing leaves it.
#[cfg(all(feature = "pcap", target_os = "linux"))]
#[test]
fn os_detection_probes_come_from_the_source_address() {
    use nmap_core::packet_parser::{parse_packet, Header};
    use nmap_sys::capture::{pcap_source::PcapSource, PacketSource};

    let open = std::net::TcpListener::bind("127.0.0.1:0").expect("open");
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("closed");
    let [open_port, closed_port] = [&open, &closed].map(|l| l.local_addr().expect("addr").port());
    drop(closed);
    // The probes: no kernel's RST, and `U1` by its 300 bytes of `C`.
    let filter = format!(
        "dst host 127.0.0.1 and (icmp[icmptype] = icmp-echo or (udp[4:2] = 308 and udp[8] = 67) \
         or (tcp[tcpflags] & tcp-rst = 0 and (dst port {open_port} or dst port {closed_port})))"
    );
    // Short frames, so that the capture's buffer holds all of the scan's: at 65535 bytes
    // each it has room for sixteen.
    let Ok(mut source) = PcapSource::open("lo", 256, 50, Some(&filter)) else {
        assert!(std::env::var_os("REQUIRE_ROOT").is_none(), "no capture");
        eprintln!("skipped: no privilege to capture");
        return;
    };
    let ports = format!("{open_port},{closed_port}");
    // The fingerprint database is the repository's, whatever is installed.
    let out = Command::new(bin())
        .env(
            "NMAP_RS_DATADIR",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."),
        )
        .args([
            "-sS",
            "-O",
            "--max-os-tries",
            "1",
            "-Pn",
            "-n",
            "-vv",
            "-S",
            "127.0.0.5",
            "-p",
            &ports,
            "127.0.0.1",
        ])
        .output()
        .expect("nmap-rs runs");
    let [stdout, stderr] = [&out.stdout, &out.stderr].map(|b| String::from_utf8_lossy(b));
    assert!(out.status.success(), "{stderr}");
    // The answers went to 127.0.0.5 and were taken: the open port's (`T1`), the closed
    // one's (`T5`), the echoes (`IE`) and the unreachable port's (`U1`).
    for answered in ["T1(R=Y", "T5(R=Y", "IE(R=Y", "U1(R=Y"] {
        let text = stdout.replace("\nOS:", "");
        assert!(text.contains(answered), "{answered}: {stdout}{stderr}");
    }
    let (mut tcp, mut udp, mut echoes) = (Vec::new(), 0, 0);
    let mut idle = 0;
    while idle < 20 {
        let Some(frame) = source.next_frame().expect("capture") else {
            idle += 1;
            std::thread::sleep(std::time::Duration::from_millis(5));
            continue;
        };
        let headers = parse_packet(&frame, source.eth_included());
        let from = headers.iter().find_map(|h| match h {
            Header::Ipv4(ip) => Some(ip.src),
            _ => None,
        });
        assert_eq!(from, Some([127, 0, 0, 5]), "{headers:?}");
        let ports = headers.iter().find_map(|h| match h {
            Header::Tcp(t) => Some((t.sport, t.dport)),
            _ => None,
        });
        if let Some(ports) = ports {
            tcp.push(ports);
        } else if headers.iter().any(|h| matches!(h, Header::Udp(_))) {
            udp += 1;
        } else {
            echoes += 1;
        }
    }
    // Two of the port scan's, and the battery's: thirteen, one and two. `OPS` and `T1`
    // would be seven more, and the `SEQ` replies serve for them. One may come twice. Linux
    // leaves `T2` and `T3` unanswered, so each is sent three times more; on a busy machine
    // an answer to another can be late, and that one is sent again too.
    let sent = tcp.len();
    tcp.sort_unstable();
    tcp.dedup();
    assert!(
        (15..=16).contains(&tcp.len()) && sent >= 21 && (1..=4).contains(&udp) && echoes >= 2,
        "{sent} TCP, {} of them different, {udp} UDP, {echoes} echoes",
        tcp.len()
    );
}

/// Nor does a raw scan that cannot be done here, and would be a connect scan: it is
/// refused before the output file is opened. Without privilege: as root, by `setpriv`.
#[cfg(target_os = "linux")]
#[test]
fn a_fallback_from_a_source_that_is_not_ours_is_refused_before_any_output() {
    let out = std::env::temp_dir().join(format!("nmap-rs-kept-{}", std::process::id()));
    std::fs::write(&out, "kept").expect("file");
    let args = ["-sS", "-Pn", "-n", "-p", "80", "-S", "192.0.2.50", "-oN"];
    let root = Command::new("id").arg("-u").output().expect("id").stdout == b"0\n";
    let mut cmd = Command::new(if root { "setpriv" } else { bin() });
    if root {
        cmd.args(["--bounding-set=-net_raw", "--inh-caps=-net_raw", bin()]);
    }
    let Ok(ran) = cmd.args(args).arg(&out).arg("127.0.0.1").output() else {
        eprintln!("skipped: root without setpriv");
        return;
    };
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert!(!ran.status.success(), "{stderr}");
    assert!(
        stderr.contains("cannot connect from 192.0.2.50 (-S)"),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&out).expect("file"), "kept");
    let _ = std::fs::remove_file(&out);
}

/// A `-S` that is not an address refuses rather than falling back to the routed
/// source. An operator who asked to send from a particular address and silently
/// got a different one has been told something untrue about their own traffic.
#[test]
fn a_non_address_source_refuses_rather_than_falling_back() {
    let (stdout, stderr, ok) = run(&["-S", "not-an-address", "-sT", "-p", "80", "127.0.0.1"]);
    assert!(!ok);
    assert!(
        !stdout.contains("Nmap scan report"),
        "must not scan: {stdout}"
    );
    assert!(stderr.contains("expects an IPv4 address"), "got: {stderr}");
}

/// An out-of-range TTL is refused, matching C's
/// `fatal("ttl option must be a number between 0 and 255")`. Notably `atoi`
/// would turn "abc" into a valid TTL of 0; we refuse instead.
#[test]
fn an_out_of_range_ttl_refuses_to_scan() {
    for bad in ["256", "999", "-1", "abc"] {
        let (stdout, stderr, ok) = run(&["--ttl", bad, "-sT", "-p", "80", "127.0.0.1"]);
        assert!(!ok, "--ttl {bad} should refuse");
        assert!(
            !stdout.contains("Nmap scan report"),
            "--ttl {bad} scanned: {stdout}"
        );
        assert!(
            stderr.contains("ttl option must be a number between 0 and 255"),
            "--ttl {bad} should be named: {stderr}"
        );
    }
    // The boundaries still work.
    for good in ["0", "255"] {
        let (_, stderr, ok) = run(&["--ttl", good, "-sT", "-p", "80", "127.0.0.1"]);
        assert!(ok, "--ttl {good} should be accepted: {stderr}");
    }
}

# Intentional divergences from the C original

Every place the Rust port **deliberately** behaves differently from the C. The
differential harness (`diff_run.py --ledger DIVERGENCES.md`) reads this file:
a case listed here as `- [x]` is a *known-intentional* divergence and is
suppressed (reported as `DIVERGE(ledgered)`, not a failure). Everything else that
diverges is an unexplained regression and fails CI.

**This file is a feature, not an apology.** The prime directive is that the C may
be buggy; where you fixed a C defect, the Rust *should* diverge — record it here
and ship it as a release note. Seed this from the Phase-0 C-flaw scan.

Format — one bullet per entry, ticked when reviewed and accepted (`[ ]` is
open or planned). The ID comes first, in backticks; the owner module and C
location may follow in parentheses; the reason follows a `:` or a `—`:

```
- [x] `<ledger-id>` (<owner module>, <C location>) — <why the Rust intentionally differs; CWE if a security fix>
```

`diff_run.py --ledger` takes the text before the first `:` of a `- [x]` line
as a case name, so it suppresses a differential-matrix case only when that
case's bullet is written `` - [x] `<case-name>`: <why> ``.

## Security fixes (C defect closed by the port)

### Milestone 1 (planned — from the Phase-0 `scan_c_flaws.py` triage; `nmap-rs/m1_cflaw.json`)
Unchecked `[ ]` = planned (Rust not yet written); ticked `[x]` when the owning
module lands and the fix is in the tree. These are *internal* hardenings — most
produce no observable output divergence (so no differential case), but each is a
C sink the port must not re-implement. Case names prefixed `sec-` for the ones
that could surface in a differential.

- [x] `sec-services-path` (`services.cc:134/140`, owner `core::ports`): C builds
      the fallback services-file path with `GetSystemDirectory(buf,480)` then
      `strcpy(buf+len, "\\drivers\\etc\\services")` — a latent CWE-120 overflow
      resting on a hardcoded `480` "be safe" assumption. Rust uses
      `PathBuf::join`, so the bound is structural and the overflow class is gone.
- [x] `sec-proto-name` (`output.cc:719`, owner `core::output`):
      `strcpy(protocol, IPPROTO2STR(...))` into a fixed buffer (CWE-120). Rust
      renders protocol names as `String`/`&str` with no fixed-size destination.
- [x] `sec-log-format` (`output.cc:923/928`, owner `core::output`):
      `vfprintf(fmt, …)` with a non-literal `fmt` (CWE-134 format-string). Rust's
      compile-time-checked `format!`/`write!` makes the whole class unexpressible.

> **Deferred (not M1):** `output.cc:1564/2003/2027/2048`
> (`strcat`/`sprintf` of OS-detect sequence/IP-ID/timestamp values, CWE-120) live
> on the osscan output path — logged here for **Milestone 5**, not ported in M1.

## Behavioral improvements (not security, but deliberate)

- [x] `services-parse-degrade` (`services.cc` `nmap_services_init`, owner
      `core::ports`): the C `fatal()`s and aborts the whole scan on a malformed
      `nmap-services` line (bad ratio, `/0` denominator). The Rust
      `ServiceTable::parse` **skips** the offending line and keeps going, so
      a corrupt or partially-edited data file degrades gracefully instead of
      taking the tool down (availability hardening). An **unknown protocol** is
      not among C's fatal errors: 7.94 skips that line too, and at `-d` prints
      `Unknown protocol (xyz) on line 2 of services file F.` (measured, M6.6
      review); the port skips it silently, so the difference there is only the
      debug message. Verified: real 3.9 MB `nmap-services` parses to 27,461
      entries; `top_ports(tcp,8)` matches nmap's canonical
      `[80,23,443,21,22,25,3389,110]`. Other lines the two read differently are
      listed under `services-name-field-differences`.

## Deferred `-p` syntax (rejected explicitly, never silently ignored)

`core::ports::parse_port_spec` returns `PortSpecError::Unsupported` for syntax
accepted by nmap but not yet ported — `[...]` top-ports brackets, `*`/`?`
wildcard service masks, and `P:` protocol scan. Numeric ranges/lists,
`T:`/`U:`/`S:` prefixes, open ranges, and exact service names are supported.
These land in a later slice; until then they error rather than mis-scan.

## M1 output-format abbreviation (confirmed by the differential oracle)

The M1 differential (`tests/differential/`) compares the **semantic** scan result
— host status + open-port state/reason + closed/filtered counts — via
`project.py`, and all matrix cases MATCH C nmap 7.94. The comparison deliberately
projects away the following **intentional MVP renderer abbreviations**, documented
here so the format-level differential planned for M2/M3 treats them as known and
not as regressions. None is a fidelity bug in *what was scanned*; each is a
narrower *rendering* of the same result.

- **Collapsed non-open ports.** ~~C nmap lists every scanned port individually
  (incl. `closed`/`filtered`) until a per-state count crosses its "Not shown"
  threshold; the MVP always collapses non-open ports into a single
  `<extraports>` / `Not shown` summary.~~ **CLOSED at M7.10.** The abbreviation
  outlived its justification: collapsing unconditionally is precisely what
  `--open` does, so this port behaved as though `--open` were always given, for
  nine milestones. The renderer now implements nmap's real threshold (25 per
  state, scaled by `-v`/`-d`; verified against the reference at 25 and 26), and
  `project.py` no longer canonicalizes the two representations — it compares
  each listed non-open port's identity and reason, and distinguishes listing
  from collapsing. The differential is strictly stronger for it.
- **No decorative XML preamble.** The MVP omits `<!DOCTYPE nmaprun>`,
  `<?xml-stylesheet?>`, `<scaninfo>`, `<verbose>`, `<debugging>`, `<hostnames>`,
  `<times>`, `<status>`'s `reason` and `reason_ttl`, and
  `startstr`/`xmloutputversion` attributes. These are
  non-load-bearing for the connect scan and land with the output-fidelity pass.
- ~~**Unknown-service labelling.** In `-oN` the MVP prints `unknown` in the SERVICE
  column (matching nmap); in `-oX`/`-oG` nmap emits an *empty* service field / no
  `<service>` element for an unknown port, whereas the MVP currently emits
  `name="unknown"`.~~ **Fixed in the M6.6 review** (`nmaplib-unknown-service-name`):
  a port with no name — named `unknown` in `nmap-services`, or not listed — has no
  `<service>` element and an empty grepable field, as in 7.94.
- **`# Nmap ...` file banners / done-line.** nmap's `-oN`/`-oX`/`-oG` file format
  wraps output in `# Nmap <ver> scan initiated ... as: ...` / `# Nmap done at ...`
  comments and omits the interactive `Starting Nmap` line; the MVP uses its own
  banner/`Nmap done:` line. (`-oX` and `-oG` have the opening line, with the
  command line, since `xml-args-not-as-typed`.) `project.py` and the format's comment convention make
  this invisible to the semantic diff.

- [x] `cli-stdout-silenced-by-output-files` (`cli`, owner `core::options`) —
      **a port defect, from M1; found by the M6.6 drift audit and fixed after
      step b.**
      - **In C.** The report is written with `LOG_PLAIN`, which is
        `LOG_NORMAL|LOG_SKID|LOG_STDOUT` (`output.h:84`), so it reaches the
        terminal whatever files `-oN`/`-oX`/`-oG`/`-oA` also write. Only two
        things discard it, both by pointing `o.nmap_stdout` at the null
        device: an output destination of `-` (`log_open`,
        `output.cc:1061-1063`), so that stdout carries only that format; and
        `-v0` (`nmap.cc:1418-1421`), which a later `-v` does not undo.
      - **Was here.** `emit_outputs` printed the report to stdout only when no
        `-o` option was given, so `nmap-rs -oX scan.xml host` showed nothing.
        The OS block and the scripts' `LOG_STDOUT` lines were printed whatever
        the destinations, so `-oX -` with `-O` or a script that logs gave XML
        with plain text in it; and `-v0` silenced nothing.
      - **Fix.** `RunConfig::stdout_is_null` is C's rule. The report and the
        OS block go to stdout unless it holds; the OS block also goes to the
        `-oN` destination now, as part of the normal output; and the NSE log
        sink drops stdout lines when it holds. Pinned against 7.94 by
        `crates/cli/tests/output_all.rs` (each `-o` option, `-` destinations,
        `-v0`, `-v0 -v`, `-d0`, and a script's `nmap.log_write("stdout")`).
- [x] `cli-verbosity-and-debug-imply-reason` (`cli`, owner `core::options`) —
      **a port defect, from M1; found in the lfs step and fixed there.**
      - **In C.** Every `-d` turns on `--reason`, `-d0` and `--debug`
        included (`o.reason = true`, `nmap.cc:1060`), and so does verbosity
        2 or more once all options are read (`nmap.cc:1550-1551`).
      - **Was here.** Only `--reason` set it, so `-vv` and `-d` printed no
        REASON column and no `received ...` on the host line.
      - **Fix.** `apply_d` sets it, `--debug` goes through `apply_d`, and
        `parse_args` ends with nmap's verbosity rule. Pinned by
        `options::tests::verbosity_two_and_any_debug_turn_on_reason` (12
        command lines); `-vv -p 1` against 7.94 then prints the same table and
        host line, latency apart (`host-line-latency`).
- [x] `cli-debug-equals-refused` (`core::options`; ports `nmap.cc:531`) —
      **`--debug=N` was refused.** It is `-dN` to nmap, whose `--debug` takes an
      optional value, and now to the port. *Measured*.
- [x] ~~`ipv6-raw-port-scans-unported`~~ — **resolved** at IPv6 scans step e. nmap's
      SYN, UDP, ACK, Window, Maimon, FIN, NULL and Xmas scans over IPv6, to any
      host, all run on the one engine (`sys::group`; `docs/IPV6-SCAN-ANALYSIS.md`):
      validation since step a, ICMPv6 classification and the matchers since step b,
      the probes since step c, this host's own addresses over a loopback since step
      d, and every other host over Ethernet, to its next hop, since step e. Until
      FreeBSD step e a raw IPv6 scan sent nothing and reported the host with no
      ports and no word of why; from then until step d every one connect-scanned
      instead and said so, and until step e every target beyond this host still
      did. No raw scan falls back for being IPv6 now; pinned by
      `cli/tests/ipv6_raw_scans.rs`.
- [x] `scan6-nd-ping-decides-on-link-hosts` (`sys::group::plan_neighbors`; ports
      `targets.cc`'s `arpping` and the block that calls it, `:556-581`): **a C
      behaviour, reproduced.** For a directly connected target on Ethernet, nmap runs
      an ND ping (`PING_SCAN_ND`) before the scan **even under `-Pn`**. It does so
      whenever `RawScan()` holds (`NmapOps.cc:354`), since only then is the target
      routed and known to be on the link (`targets.cc:409`): for every raw scan, and,
      as root, for `-sT` without `-Pn`, whose default pings are raw (`nmap.h:239`).
      `--disable-arp-ping` and `--send-ip` skip it, and so does a link that is not
      `DLT_EN10MB` (`targets.cc:559-565`); the port has neither option. The port puts
      its raw scans' targets to it; its `-sT` is a connect scan and does not
      (`privileged-connect-scan-no-implicit-verdicts`). An
      advertisement makes the host up with reason `nd-response`. Silence makes it
      down, `no-response`, so it is not scanned, and with `-Pn` the closing "Host
      seems down" note is not printed. The port's scan resolves the same on-link MACs
      for the whole group at once (`ndp::resolve_many`) and takes the same verdicts.
      It accepts what the ND ping accepts (`ndp::Rule::NdPing`): any advertisement
      about the address, whatever its Ethernet destination (C's filter,
      `scan_engine_raw.cc:905`), with or without a target link-layer address
      (`get_ns_result`, `scan_engine_raw.cc:1555`). Without one, the probes go to the
      advertisement's Ethernet source. It is stricter in one respect
      (`ndp-advert-hop-limit-255`). The schedule is `doND`'s (three solicitations, 800
      ms), not `ultra_scan`'s for the ND ping, which matters only for a neighbor slow
      to answer. An off-link target gets no ND ping. When its gateway cannot be
      resolved, 7.94's kernel drops every probe and the ports take their no-response
      defaults; here the probes cannot be framed and go nowhere, with the same result.
      Phase 0 had expected a silent neighbor to be down with `no-route` (D4). 7.94
      gives `no-route` only when it sends at layer 2 (`setTargetNextHopMAC`,
      `targets.cc:569-581`): under `--send-eth`, or `--spoof-mac`, which forces it
      (`nmap.cc:1685`). And then only to a host the ND ping left up: an off-link
      target behind a silent gateway, or any target with `--disable-arp-ping`. A
      silent neighbor is `no-response` there too. Pinned by
      `scan6_tap_e2e`, `plan_neighbors`' unit test and the resolver's
      (`a_batch_resolves_each_address_by_its_own_advertisement`); faced with 7.94 by
      the silent-neighbor gate (`SILENT=1`), in CI. The `MAC Address:` line 7.94
      prints for such a host is not ported (`on-link-mac-address-line-unported`).
      *(Introduced at IPv6 scans step e.)*
- [ ] `ipv4-implicit-arp-ping-unported` (`sys::group`; ports `targets.cc`'s
      `arpping` for IPv4) — the IPv4 half of the entry above. For a directly
      connected IPv4 target on Ethernet, 7.94 ARP-pings before a raw scan even under
      `-Pn`, and a silent address is down. The port has no ARP ping, so it reports
      the address up (`user-set`) with every port at its no-response default.
      Measured at IPv6 scans step e: `-sS -Pn` of 192.0.2.77, an unused address on
      this VM's own /24, gives `hosts up=0 down=1` under 7.94 and the host up with 3
      filtered ports here. No CI gate has an on-link IPv4 neighbor. The ping also
      tells 7.94 how long the host takes: if no port answers, the port scan and `-O` of
      the port wait for `--initial-rtt-timeout` at first.
- [ ] `on-link-mac-address-line-unported` (`core::output`) — for an on-link target,
      7.94 prints the MAC its ARP or ND ping found ("MAC Address: 02:00:00:00:00:02
      (Unknown)", with the vendor from `nmap-mac-prefixes`) and lists it in XML as
      an `addrtype="mac"` address. The port prints neither, for either family.
- [x] `output-down-host-verbose-only` (`core::output`; ports `nmap.cc:2153`,
      `write_host_header`, `printfinaloutput`): the port reported every down host,
      as "Nmap scan report for X" and "Host seems down.", and as a `<host>` element.
      7.94 reports a down host only under `-v`: as "Nmap scan report for X [host
      down]" (", received no-response" with `--reason`), and in XML and grepable
      output as its status alone. In XML that is `<status>`, `<address>` and any
      names, with no `<ports>`, OS or script elements; in grepable, `Status: Down`
      with no `Ports:` record. Otherwise the host is only counted. For a lone host
      found down without `-Pn`, 7.94 closes with "Note: Host seems down. If it is
      really up, but blocking our ping probes, try -Pn". That note is `LOG_STDOUT`
      only (`output.cc:2501`): never in an `-oN` file, and not printed when stdout is
      silenced (`-oN -`). The port now does all of this. A down host's reason is
      `no-response` whatever found it down (`Host::settle_liveness`), as C's ping
      gives it (`scan_engine.cc:2660`). Raw scans without `-Pn` have found hosts down
      since M4, by their ports' replies; no differential scenario had one, since the
      raw gates all pass `-Pn`. The silent neighbor is the first. Pinned by
      `a_down_host_is_reported_only_under_verbose`, `down_hosts_come_first_and_alone`
      and `model::tests::liveness_settles_as_c_does`. *(Found and fixed at IPv6 scans
      step e; the XML, grepable, note and reason halves found in its review.)*
- [x] `output-down-hosts-first` (`core::output::report_order`; ports `nmap.cc:2151`
      and `:2292`): 7.94 writes a down host as host discovery finds it, before its
      group is scanned, and the scanned hosts after. So under `-v` its down hosts come
      first, each as its report line alone, with no blank line after it; each scanned
      host's block ends with one (`nmap.cc:2330`). The port printed every host in
      target order, with a blank line between any two. It now prints the down hosts
      first, ends every scanned host's block with its blank line, the last one's
      too, and does this in all three formats. 7.94 does it per host group, and
      since M7 cutover step b so does the port: it forms 7.94's groups
      (`core::hostgroup`) and orders each one this way, so a later group's down
      hosts come after an earlier group's up ones, as in 7.94. The two still part
      where a down host takes a place in a group here and none in 7.94
      (`hostgroup-every-target-counts`), and where the two scan differently: with
      no scan type, as root, 7.94 SYN-scans and so routes its targets, where the
      port connect-scans and under `-Pn` does not
      (`default-scan-connect-even-privileged`). Pinned by
      `down_hosts_come_first_and_alone` and `down_hosts_come_first_in_each_group`.
      *(Found in review at IPv6 scans step e and fixed there; per group since
      step b.)*
- [x] `grepable-name-is-the-reverse-name` (`core::output::grepable_group`;
      ports `output.cc:514` and `:1464-1467`, `nmap.cc:2308`) — **the name in a
      grepable `Host:` record is the reverse-DNS name, not the target's.** 7.94
      writes `HostName()` there: the name its reverse lookup found, empty under
      `-n`. The port wrote the name the target was given by, so `localhost -n`
      gave `Host: 127.0.0.1 (localhost)` where 7.94 gives `Host: 127.0.0.1 ()`,
      in every record: `Status`, `Ports`, the OS record, and step c's
      `Status: Timeout`. The port does no reverse lookup (`-n` is accepted
      because there is none to suppress, `options::ALREADY_SATISFIED`), so the
      name is now always empty, as 7.94's is under `-n`. The normal and XML
      reports still name a target as it was given, as 7.94's do. Without `-n`
      7.94 writes the name its lookup found, and the port, which used to match
      it there by chance for a target given as `localhost`, now writes none:
      that is `reverse-dns-unported`. Pinned by
      `output::tests::grepable_names_the_reverse_name_not_the_target`.
      *(Found in review round 2 of M7 cutover step c; it dated from M1.)*
- [x] `ignored-states-output` (`core::output`; ports `output.cc:556-566`,
      `:812-817`, `portlist.cc:747-783`) — **the "All N scanned ports" line,
      the grepable `Ignored State`, and which ignored states "Not shown" lists
      and in what order, are now as 7.94 writes them.** Three differences, all
      from M1. What still differs around them is in the five entries after
      this one. When every
      port is in an ignored state, 7.94 says "All N scanned ports on X are in
      ignored states." before "Not shown:" (`output.cc:559-561`); the port did
      not. 7.94's grepable `Ports:` record ends with `Ignored State: STATE (N)`
      when exactly one state is ignored (`:812-817`), and is written, listing
      no port, when every port is (`:562-566`); the port wrote neither the
      field nor that record. And the port's "Not shown" never listed
      `open|filtered`: a UDP or flag scan's silent ports, hidden from the table
      by the same rule as any other state, were left out of the summary too;
      its states came in a fixed order where 7.94 puts the one with the most
      ports first, a tie to the lower state number (`nextIgnoredState`), in
      "Not shown" and in XML's `<extraports>`. *Measured* against 7.94 on
      loopback: `-sT -Pn -n -p 1-100 127.0.0.2`, the same with a listener on
      port 50, and `-sU -Pn -n` over 30 silent and 11 closed ports. The
      differential harness compares port states, not these lines, so it saw
      none of it. Pinned by `all_ports_ignored_is_said_and_recorded`,
      `ignored_states_in_grepable_and_in_count_order` and
      `open_filtered_ports_are_summarised`,
      `all_ports_ignored_across_two_states`,
      `a_host_without_ports_has_no_ports_record` and
      `os_fields_follow_the_ignored_state` in `output::tests`. *(Found in review
      round 7 of M7 cutover step c; it dated from M1.)*
- [x] `open-only-keeps-possibly-open-hosts` (`core::output::host_is_reportable`;
      ports `nmap.cc:2312`, `PortList::hasOpenPorts`, `portlist.cc:856-860`) —
      **under `--open` the port dropped a host whose ports are only possibly
      open.** 7.94 keeps a host with any port `open`, `open|filtered` or
      `unfiltered`; the port kept one only with an `open` port. *Measured in
      review round 8:* `--open -sF -Pn -n` over 50 silent and 10 closed
      loopback ports gave 7.94 the host's "All 60 scanned ports" line and
      summary, and the port nothing; `--open -sA` and `-sU --open` were the
      same. The port now asks what `hasOpenPorts` asks, of an up host only:
      a down host is never reported under `--open`, even under `-v`
      (`nmap.cc:2152-2153`; 7.94 never port-scans it, so it has no port to
      find), and a list-scan host always is (`nmap.cc:2123-2125`), where the
      port had dropped it: `-n -sL --open 127.0.0.1` reported nothing here.
      Pinned by `open_only_keeps_a_possibly_open_host` and
      `open_only_drops_down_hosts_and_keeps_list_scan_hosts` in
      `output::tests`. *(Found in review
      round 8 of the ignored-state output; it dated from M1's `--open`.)*
- [x] `not-shown-singular` (`core::output`; ports `output.cc:576`, `:598`) —
      **"Not shown" said "ports" for a state with one port.** 7.94 writes
      `1 closed tcp port (conn-refused)`; the port wrote `1 closed tcp ports`.
      Seen only under `--open`, the one case where a state of one port is
      ignored. *Measured in review round 8* of the ignored-state output; the
      port now chooses the word by the state's count, as C does. Pinned by
      `output::tests::not_shown_is_singular_for_one_port`.
- [ ] `one-scan-type-per-run` (`core::options::scan_types_error`) — **the
      port runs one scan type per run, so it refuses a TCP scan type with
      `-sU`, which 7.94 runs together.** It used to keep the last scan type on
      the command line and drop the rest: `-sS -sU -p T:1,U:1` ran only the
      UDP scan and warned "Your ports include "T:" but you haven't specified
      any TCP scan type", 7.94's warning for a run that truly has none, so a
      requested scan silently did not happen (measured on loopback). It now
      refuses the combination, naming it, and scans nothing; run the TCP and
      the UDP scan separately. The two combinations 7.94 itself refuses are
      refused with its words: two TCP scan types ("You specified more than
      one type of TCP scan…", `NmapOps.cc:464-465`) and `-sL` with another
      ("-sL and -sn (skip port scan) are not valid with any other scan
      types"); the port had run the last of those too. The same scan type
      twice is one, as in C. `-sL -O`, which the port had run as a list scan,
      dropping the OS scan, is refused with 7.94's words too ("WARNING: OS
      Scan is unreliable without a port scan…", `NmapOps.cc:486-487`);
      `-sL -sV` and `-sL -sC` list the hosts in both. What still differs:
      - A port list of one protocol: `-sS -sU -p U:1` makes 7.94 skip the TCP
        scan with a warning and run the UDP scan alone; the port refuses it.
        To run it, the port would also need 7.94's host groups, sized for UDP
        whatever remains (`-sU -sS -p T:1` groups by 128 in 7.94).
      - `-sL -A` lists the hosts in the port. 7.94's `-A` turns the OS scan on
        only as root (`nmap.cc:1457-1460`): without root it lists them too,
        and as root it refuses, as for `-sL -O`. The port cannot tell root
        when it reads its options.
      - The wording, where another of 7.94's checks comes first, both
        refusing. With `-sO` or `-sn` also given, 7.94 names those; the port,
        which has neither, names the combination when it refuses one
        (`-sS -sU -sO`), and otherwise calls them unsupported options
        (`-sS -sO`). Without root, 7.94 says the scan type needs root where
        the port names the combination, and for `-sL -O` says OS detection
        needs root (`NmapOps.cc:455`) where the port gives 7.94's message for
        root, "WARNING: OS Scan is unreliable without a port scan…". Open: running both is its own
      work. Pinned by
      `options::tests::scan_types_that_cannot_run_together` and
      `scan_types_that_cannot_run_together_are_refused` in
      `cli/tests/fail_closed.rs`. *(Found in the review of
      `not-shown-singular`; refused since 2026-12-20.)*
- [ ] `os-output-details` (`core::osscan`, `core::output`; ports
      `output.cc:1870-1946`, `printosclassificationoutput`, `write_merged_fpr`)
      — **the rest of the `-O` block differs from 7.94 in four ways.** With
      none perfect 7.94 writes no grepable `OS:` field; the port writes up to
      ten guesses. (With perfect matches the port had also listed close
      imperfect ones as `<osmatch>` and in `OS:`; it now lists the perfect
      ones alone, as 7.94 does, `output.cc:1878-1883`, pinned by
      `too_many_matches_lists_none`.) The "Device type:", "Running:" and "OS CPE:" lines are not
      ported. The fingerprint block has no "TCP/IP fingerprint:" header, no
      `SCAN(...)` line, no `OS:`-prefixed wrapping, and no blank line after
      it: 7.94 prints `"TCP/IP fingerprint:\n%s\n"` (`output.cc:1811-1813`)
      over a fingerprint whose every line already ends in a newline. And
      normal output has a blank line after the port table where 7.94 has
      none, a symptom of the OS block's placement after "Nmap done"
      (`os-block-held-for-the-run`, `nse-os-block-after-scripts`). Nor is the
      second caller of `mergeFPs` ported: from `-d2` on, 7.94 also writes "No
      OS matches for HOST by new os scan system." and the merged fingerprint,
      not wrapped, for a host with no perfect match (`printFP`,
      `osscan2.cc:890-910`; read, not measured). *Measured in the review of
      `os-too-many-matches-listed`,* with test OS databases on loopback. Open.
- [x] `xml-control-characters-unescaped` (`core::output::xml_escape`; ports
      `escape`, `xml.cc:216`) — **a line break in an XML attribute was written
      as it is, where 7.94 writes `&#xa;`.** An XML reader turns it into a
      space, so `<osfingerprint>` lost its lines. 7.94 escapes every control
      character so, every byte past ASCII (`&#xc3;&#xa9;` for an e acute), and
      the second of two dashes, so that `args` has `-&#45;open`. The port did
      all this for script output alone, and does now for every attribute and
      `<cpe>`. *Measured* with `args` holding each of them, and with
      `ipid_target.py` for the fingerprint. Found in review of
      `osscan-rounds-not-merged`. Test:
      `control_characters_dashes_and_non_ascii_are_escaped_in_every_attribute`.
- [x] `xml-args-not-as-typed` (`core::output::join_quoted`, `cli::main`;
      ports `join_quoted`, `output.cc:1191`) — **`args` in `<nmaprun>` had
      neither the program's name nor 7.94's quoting** (quotes round an
      argument with white space, a backslash before a quote or a backslash),
      so it did not say where one argument ends. It has both now, and the
      same line opens the XML as a comment (`nmap.cc:1979-1981`) and ends the
      first line of `-oG` (`nmap.cc:2009`), as in 7.94. The targets come after every
      option, wherever they were typed, as `getopt_long_only` leaves them in
      `argv` (`RunConfig::args_as_recorded`; found in review). Not ported:
      with `POSIXLY_CORRECT` set, 7.94 takes everything from the first target
      on as a target, and records it where it was typed. So a secret given in
      `--script-args` is in the grepable file too, as 7.94 writes it. An empty
      argument is nothing between two spaces, as in the C. *Measured.* Tests:
      `a_command_line_is_quoted_as_the_c_quotes_it`,
      `targets_are_recorded_after_the_options`,
      `the_command_line_opens_the_xml_and_the_grepable_report`,
      `the_command_line_is_recorded_with_the_program_and_quotes`.
- [x] `argument-not-utf8-panics` (`core::argtext`, `sys::osbytes`,
      `cli::main`) — **an argument that is not UTF-8 ended the run with a
      panic** (`std::env::args`), before any option was read. 7.94 takes each
      argument as bytes, and so does the port now: as the name of a file (the
      output files, `-iL`, `--excludefile`, `--datadir`,
      `--script-args-file`), of a script or a directory of them, in
      `--script-args`, in what a message quotes, and in the recorded command
      line. A target that is not UTF-8 fails to resolve and the others are
      scanned; such an exclusion ends the run. *Measured* against 7.94 for
      each, with no network. The option parser still reads text: a byte that
      is not UTF-8 goes through it as one of the characters U+10FF80 to
      U+10FFFF, so a file read as text that holds one of those (an `-iL`
      name) has it shown as that byte in a message, and as a target is not
      looked up. Not carried: the position in a script's own run-time error
      names its file with U+FFFD, and `-d`'s configuration line shows the
      stand-in. On Windows, where an
      argument is UTF-16, what has no UTF-8 is U+FFFD; 7.94 has its arguments
      in the system's code page there. Tests: `argtext::tests`,
      `an_argument_need_not_be_utf8`, `script_names_and_arguments_are_bytes`.
- [ ] `os-fingerprint-unsteady-on-loopback` (`sys::osscan`) — **the port's
      `-O` fingerprint of 127.0.0.1 is not the same from run to run; 7.94's
      is.** Against a test OS database with two perfect matches for the
      loopback fingerprint, `-sS -O -Pn -n -p 1-100,2024 127.0.0.1` gave 7.94
      "OS details" with the two, four runs of four, and the port the same in
      three runs and "Aggressive OS guesses" in the fourth, its fingerprint no
      longer perfect. The review that found it saw the UDP probe's test (`U1`)
      come back `R=N`, as if the probe went unanswered. Cause not yet traced.
      *(Measured in the reviews of `os-too-many-matches-listed`.)* Open.
- [x] `extrareasons-unported` (`core::output::reason_summary`; ports
      `portreasons.cc:320-382`, `output.cc:546-608`) — **an ignored state's
      reasons were not broken down.** 7.94 writes one "Not shown" part per
      (reason, protocol) in a state, and an `<extrareasons reason count proto
      ports>` element for each inside `<extraports>`; the port wrote one part
      per state, with its first port's reason, and no `<extrareasons>`.
      *Measured in review round 8* of the ignored-state output. The port now
      builds the summary as `get_state_reason_summary` does: entries in port
      order, TCP before UDP, sorted most ports first, a tie to the entry made
      later (`reason_sort`'s merge takes the right-hand entry on equal
      counts), the ports as `output_rangelist_given_ports` joins them, and
      the state's whole count choosing "port" or "ports". `-sT` and `-sS`
      over loopback ports, all closed or one open, now match 7.94's
      `<extrareasons>` and "Not shown" lines, and so do `-sS` and `-sU` over
      loopback ports rejected with three reasons in a three-way tie (checked
      in review with loopback-only firewall rules). Pinned by
      `ignored_states_are_broken_down_by_reason`, `port_ranges_join_runs` and
      `a_one_port_reason_in_a_larger_state_says_ports` in `output::tests`.
- [x] `connect-scan-filtered-reasons` (`sys::net::verdict`, `sys::scan`;
      ports `handleConnectResult`, `scan_engine_connect.cc:243-319`) — **the
      connect scan called every filtered port `no-response`.** 7.94's `-sT`
      names a port by the error its connect failed with: `EHOSTUNREACH` is
      `host-unreach`, `ENETUNREACH` `net-unreach`, `EACCES`
      `admin-prohibited`, `ENOPROTOOPT` `proto-unreach`, `ENONET`
      `dest-unreach`, and only `ETIMEDOUT` and `EHOSTDOWN` `no-response`; on
      Linux an ICMP admin-prohibited reject (codes 10 and 13) arrives as
      `EHOSTUNREACH`. Only a `no-response` probe is marked timed out and
      retried (`:321-322`); the others are answers. The port's `tcp_connect`
      mapped only a refused connect to closed and every other error to
      `no-response`, retried like a timeout. It now classifies the error as
      7.94 does (`ConnectFailure::of`, by `errno` where the standard library
      has no kind), and its scan loop takes an ICMP-reported failure as a
      filtered answer with that reason, one probe and no retry, the host not
      made up by it; answering a retransmission it adjusts no congestion
      window and counts nothing toward the window's growth scale, as 7.94
      skips `ultrascan_adjust_timing` for a filtered answer past the first
      try, ICMP errors being often rate limited (`scan_engine.cc:2107-2118`,
      `:1612-1616`); only the timeout estimate takes its RTT. `EPERM`,
      which `std` folds into `EACCES`'s kind, stays unnamed, as in 7.94. On
      Linux and the BSDs only: on Windows the fix cannot show, as a connect
      there ignores ICMP errors unless told otherwise
      (`connect-scan-windows-icmp`). *Measured:* with loopback-only rules rejecting TCP to
      127.0.0.2 with host-, net- and admin-prohibited unreachables,
      `-sT -Pn -n --reason` now matches 7.94's "Not shown" line and
      `<extrareasons>` exactly. Pinned by
      `net::tests::connect_errors_are_told_apart_as_7_94_does`,
      `verdict_covers_every_branch` and
      `scan::tests::an_icmp_rejected_connect_is_an_answer_not_a_timeout`,
      `an_icmp_answer_to_a_retry_adjusts_no_window` and
      `engine::tests::untimed_reply_resolves_without_touching_cwnd`. *(Found
      in the review of `extrareasons-unported`; its review measured one
      connect per rejected port with iptables counters, against the old
      build's eleven, and 7.94's one.)*
- [ ] `connect-scan-windows-icmp` (`sys::net::tcp_connect`; ports
      `init_socket`, `scan_engine_connect.cc:395-405`) — **on Windows the
      connect scan still calls an ICMP-rejected port `no-response`.** 7.94
      sets `TCP_FAIL_CONNECT_ON_ICMP_ERROR` on each socket there, since
      Windows otherwise ignores ICMP errors on connect; the port does not, so
      `connect-scan-filtered-reasons` holds on Linux and the BSDs only. Not
      run (no Windows host). Open.
- [x] `scan-engine-drop-accounting` (`core::engine::HostScheduler`,
      `GroupScheduler`, `sys::scan::run_group`, `sys::group`; ports
      `ultrascan_adjust_timing`, `scan_engine.cc:1607-1640`,
      `HostScanStats::allowedTryno`, `:675-690`, and the bench in
      `processData`, `:2607-2680`) — **the port scans counted losses where
      7.94 does not, and kept retrying where 7.94 stops.** *Fixed:* a
      timed-out probe now only counts toward the window's growth scale, as
      in 7.94 (`markProbeTimedout`, `:1672-1681`, reaches the `is_drop` test
      with no reply); a drop is an answered retransmission, once per batch
      (`last_drop`, host and group, `:1627-1631`). A port may be tried one
      past the highest answered try (so twice for a silent host), at most
      `--max-retries` + 1 times (`max_successful_tryno`, `:2157-2160`). Only
      an answer that adjusts timing raises the limit or drops a window: not
      a filtered answer to a retry where silence is not open, nor a closed
      one under `--open` (`defeat_rst_ratelimit`, `:2107-2133`), in either
      driver (`HostScheduler::adjusts_timing`). A
      timed-out try at that limit waits on a bench, sent again if the limit
      rises (`retransmitBench`) and given up once nothing in flight or left
      to send could raise it (`dismissBench`). The bench takes a raw
      probe once `probeExpireTime` is out (`scan-engine-bench-expire-time`). *Measured* on loopback, 40 ports
      silenced by an `-o lo -d 127.0.0.2` DROP rule (removed after): `-sU`
      sent 80 probes in 8.1 s, as 7.94 sent 80 in 7.3 s, where the old build sent 440 in
      432 s; `-sT` sent 80 SYNs in 8.0 s, as 7.94 sent 80 in 9.0 s, where
      the old build sent 455 in 432 s. Same output each time. Tests:
      `engine::tests::a_silent_port_gets_two_tries`,
      `an_answered_retry_raises_the_limit_and_frees_the_bench`,
      `the_limit_never_passes_max_retries`, `a_timeout_leaves_the_window`,
      `an_answered_retry_drops_once_per_batch`,
      `group_drop_is_gentle_not_a_reset`, `which_answers_adjust_timing`,
      `an_untimed_answer_leaves_the_try_limit`;
      `scan::tests::a_silent_port_is_tried_twice`,
      `under_open_a_refused_retry_leaves_the_try_limit`;
      `group::tests::a_silent_raw_port_is_sent_twice`,
      `an_icmp_answer_to_a_raw_retry_leaves_the_try_limit`;
      `options::timing_group_tests::open_defeats_the_rst_rate_limit`.
- [x] `scan-engine-send-delay` (`core::engine::HostScheduler`,
      `sys::scan::run_group`, `sys::group`; ports
      `HostScanStats::boostScanDelay`, `scan_engine.cc:1904-1915`, the
      send-delay update in `ultrascan_adjust_timing`, `:1642-1667`, the
      `max_successful_tryno` raise, `:2157-2170`, rate-limit detection,
      `:2466-2478`, and `sendOK`, `:540-590`) — **the port kept a fixed
      `--scan-delay`, sent a host's first probe without it, and sent a retry
      as soon as the window allowed.**
      *Fixed:* a host's send delay now rises as 7.94's does: past ten
      answered retransmissions sent since the last rise making over 30% of
      the answers (40% at `-T4` and up), or on an answer to a try above 3
      (4 at `-T4` and up) higher than any before; from none to 5 ms (50 for
      UDP), then doubled, to at most a second and never past
      `--max-scan-delay` for the scan's protocol. Only answers that adjust
      timing count (`scan-engine-drop-accounting`). The first time a host
      with more than one port would retransmit at a try number above any
      it has sent, it sends nothing for a second (`RLD_TIME_MS`), then
      sends that retransmission; probes sent back from the bench skip the
      wait, as 7.94's retry stack does. A host's first probe now waits out
      the send delay too, as 7.94 starts `lastprobe_sent` when it builds the
      host (`:456`): `--scan-delay 5s --host-timeout 300ms` on three
      loopback ports takes 5.3 s, where the port took 0.3 s and 7.94 takes
      10 s (it retires the host at its next send, the port at its deadline:
      D4). A send `--min-rate` forces passes the wait, the delay and the
      window, as in `sendOK` (`:552-560`), and the connect driver wakes
      when one falls due, or `--max-rate` lets one go (`:1036-1070`); the
      raw scans keep the rates since `raw-scan-ignores-rate`. A forced
      send that marks a host's rate-limit wait goes to another probe
      instead, as in 7.94, in the order `connect-scan-host-order` gives;
      while `--min-rate` is still behind, the connect driver's next pass,
      at once, sends the retransmission past the wait (`:2466-2477`). The
      drivers sleep until the soonest host may send. 7.94's `-v`
      line "Increasing send delay for … from … to …" is not printed: the
      port prints no scan-progress lines at `-v`.
      *Measured* on loopback, 300 closed ports behind an `-o lo -d
      127.0.0.2` rule passing 20 probes a second with a burst of 20 and
      dropping the rest (removed after): `-sU` sent 340 probes and found
      all 300 closed in 15.5 s, as 7.94 sent 340 in 15.3 s, both raising the
      delay once, to 50 ms, where the previous build sent 900 and reported
      one port `open|filtered`; `-sS` sent 390 and 425 in two runs, as 7.94
      sent 397, where the previous build sent 900 and reported one
      `filtered`. (Before `raw-scan-capture-snaplen`, lost replies counted
      as drops raised the `-sU` delay a second time and doubled the time.)
      40 silent ports took 9.1 s (`-sU`) and 9.0 s (`-sT`), with 7.94 at
      9.2 s and 9.0 s, where the previous build, with no rate-limit wait,
      took 8.1 s and 8.0 s. Tests:
      `engine::tests::a_send_delay_spaces_a_hosts_probes`,
      `a_new_try_number_waits_a_second`, `drops_raise_the_send_delay`,
      `udp_send_delay_starts_at_fifty`,
      `a_high_answered_try_raises_the_send_delay`,
      `the_end_of_a_wait_passes_the_window`, `a_benched_probe_skips_the_wait`,
      `a_forced_send_passes_every_gate`;
      `scan::tests::pacing_waits_for_the_soonest_host`,
      `min_rate_passes_the_send_delay`,
      `a_long_scan_delay_does_not_outlast_the_budget`;
      `group::tests::a_long_scan_delay_does_not_outlast_the_budget`.
- [x] `scan-engine-timing-pings` (`core::engine`, `sys::scan`,
      `sys::group`; ports `doAnyPings`, `scan_engine.cc:2333-2365`,
      `pingprobe_score`, `:1755-1818`, `ultrascan_ping_update`,
      `:1966-1974`, the global ping in `processData`, `:2692-2720`,
      `getTiming`, `:1715-1737`, and `probeTimeout`, `:507-518`) —
      **resolved: the port pings as 7.94 does, and times a host with no RTT
      of its own by the group's.** Each host keeps its best-scored answered
      probe as its ping probe (`pingprobe_score`, strictly better replaces,
      under `adjust_ping`'s rule, `:2105-2151`: a connect answer scores 10;
      a raw TCP one 20 if filtered, 30 for an open SYN, 50 for ports 25,
      113, 135, 139 and 445, else 60; a UDP one 20 less its payloads, 19
      raised to 20). A host that has sent ten probes since its last ping
      and been quiet for 1.25 s, since its last answer and its last ping,
      is sent its ping probe if the group and the host may send. A finished
      host with a ping probe becomes the group's ping host if there is none,
      or if it scores at least as well and no global ping is out
      (`removeCompletedHosts`, `:1187-1196`); the ping host is sent one
      global ping at a time after twenty group probes and 1.25 s of quiet,
      timed by its own estimate, which its answers keep learning
      (`:1597`, `:2694-2711`). A ping counts in
      the group's probes, not the host's. An answered ping, whatever it
      says, is timing only, and grows the windows three times
      (`ping_magnifier`, `:125`); an unanswered one is a drop for the host
      and group windows and for the send delay (`ultrascan_adjust_timing`,
      `:1607-1667`), which now counts an unanswered probe as no good. A
      host with no ping probe takes the group's window past 80 probes
      (`getTiming`), and one with no RTT sample takes the group's timeout,
      learned from every answer, timed or not (`:1598`). Both drivers now
      time a probe out by its host's timeout as it stands, not as it stood
      when the probe was sent (`processData`, `:2620-2650`), so probes
      sent before the group learned its RTT time out by what it learned;
      a connect's own wait is only a cap, `--max-rtt-timeout` or longer.
      The raw driver marks a ping by its try code, one of eight past the
      retry limit, so the capture's port range is eight wider; 7.94 uses a
      ping bit in its try number and 128 sequence numbers, so where 7.94
      would tell a very late answer to an old ping from a newer one's, the
      port may not, once eight pings have gone to the port. A late answer to a ping counts as one to a probe does
      (`synscan-late-reply-no-grace-window`); the ping probe starts empty
      (`scan-engine-discovery-ping-probe`), and a host retired by
      `--host-timeout` may become the ping host
      (`scan-engine-timed-out-ping-host`).
      *Measured* on loopback against 127.0.0.2 behind `-o lo -d 127.0.0.2`
      rules (removed after; 0 left). D, 300 ports passing 20 probes a
      burst then 1 a minute: 7.94 sent 617, 646 and 618 probes in 49.3 s,
      49.2 s and 55.7 s (`-sS`, `-sT`, `-sU`); the port sends 617, 617 and
      618 in 49.8 s, 49.8 s and 56.2 s, where the previous build sent 580
      in 3.1 s, calling the 280 unanswered ports filtered after the timing
      stopped learning. E, 100 ports dropped on 127.0.0.2 scanned with
      127.0.0.3's closed ports: 200 probes to 127.0.0.2 in 2.0 s and 1.9 s
      by 7.94, 2.9 s and 2.8 s by the port, which took 21.1 s for each
      before. The second left was `connect-scan-host-order`: the port
      filled 127.0.0.2's initial window first, so 127.0.0.3 waited on its
      timeouts; now 2.0 s and 1.9 s, as 7.94. A scan where one port
      answers and the rest are dropped
      measures nothing here: 7.94's `-d2` trace chose a ping probe and a
      ping host but sent no ping. Tests:
      `engine::tests::the_best_scored_answer_is_the_ping_probe`,
      `a_quiet_host_is_pinged`, `a_ping_passes_the_hosts_gates`,
      `an_answered_ping_counts_three_times`, `an_unanswered_ping_is_a_drop`,
      `a_host_with_no_ping_probe_takes_the_groups_window_after_eighty_probes`,
      `a_host_with_no_rtt_takes_the_groups_timeout`,
      `the_group_pings_its_best_finished_host`,
      `every_answer_and_timeout_updates_the_group`,
      `a_global_pings_answer_times_the_next`, `a_global_ping_waits_on_the_last`;
      `scan::tests::a_quiet_host_is_pinged`,
      `a_silent_host_learns_from_the_group`,
      `probes_sent_before_the_group_learned_time_out_by_it`,
      `a_ping_that_ends_a_host_gives_up_its_bench`,
      `a_global_pings_answer_teaches_its_host`;
      `group::tests::ping_scores_follow_the_probe_kind`,
      `a_quiet_raw_host_is_pinged`, `a_silent_raw_host_learns_from_the_group`.
      Sabotage entries 111-140 of `tests/differential/m7/sabotage_stepc.json`.
      Split from `scan-engine-send-delay`.
- [ ] `scan-engine-timed-out-ping-host` (`sys::scan`, `sys::group`; ports
      `removeCompletedHosts`, `scan_engine.cc:1118-1205`) — **a host retired
      by `--host-timeout` can become the group's ping host and be pinged;
      in 7.94 it never is.** 7.94 moves a timed-out host to the completed
      list with its probes still counted active, and as `processData` walks
      only incomplete hosts and the ping host is spared the purge of
      completed hosts' probes (`:1128-1130`), they stay so: if it becomes
      the ping host, no
      global ping goes to it (`:2357`), and none replaces it (`:1191`).
      The port cancels a retired host's probes, so it may be pinged and
      replaced like any finished host. Only a group with `--host-timeout`
      and a host that answered before it timed out. Found in review of
      `scan-engine-timing-pings`. Open.
- [ ] `scan-engine-discovery-ping-probe` (`core::engine`; ports
      `pingprobe_is_appropriate`, `scan_engine.cc:408-435`, and its use,
      `:474-478`) — **7.94 starts the port scan with the probe host
      discovery last had answered as a host's ping probe; the port starts
      with none.** The port's discovery keeps no such probe, so a host
      that answers none of the scan's probes is never pinged, where 7.94
      can ping it with, say, the SYN or ACK probe of discovery's `-PS` or
      `-PA` under `-sS`, or its connect probe under `-sT`
      (`pingprobe_is_appropriate` keeps no ICMP echo for a port scan,
      `:430-431`). Such a host's
      window then falls back to the group's past 80 probes (`getTiming`,
      `:1723`). Found porting `scan-engine-timing-pings`. Open.
- [x] `scan-engine-bench-expire-time` (`core::engine::HostScheduler`; ports
      the bench move in `processData`, `scan_engine.cc:2671-2677`, and
      `probeExpireTime`, `:525-533`) — **the port benched a timed-out raw
      probe at the try limit at once; it now waits until it expires, as
      7.94 does,** `10 * min(1 s, timeout)` after it was sent. If the limit
      rises before that it is sent again as any timed-out probe, which waits
      out the rate-limit second the first time that try number is sent, and
      only after it from the bench. A connect probe expires with its timeout,
      so there nothing changed. One difference is kept: 7.94's `allowedTryno`
      leaves the retry stack out of whether the limit may still rise
      (`:693-705`), where the port counts it, so the port may keep a bench a
      little longer. Found in review of `scan-engine-send-delay`.
- [ ] `scan-engine-ping-for-last-tries` (`core::engine::HostScheduler::take_ping`;
      ports `HostScanStats::sendOK`, `scan_engine.cc:584-589`) — **7.94 may
      ping a host whose last tries have just timed out, and wait for the
      answer; the port does not.** To 7.94 a try not yet given up is one
      still to send. No port's result changes, but 7.94's scan ends later by
      the answer's time. *Measured* (`slow_host.py`): 20 ports of a host whose
      answers take 1.2 s, `-sS -T4`, 28 probes in 5.3 s, where the port sends
      27 in 4.1 s. Open.
- [x] `raw-scan-capture-snaplen` (`sys::group`; ports the capture open in
      `ultra_scan`, `scan_engine_raw.cc:869`) — **the raw port scan lost
      replies that came in a burst.** It captured 65535 bytes a frame, where
      7.94 captures 256; with libpcap's default ring and immediate mode that
      leaves room for about 30 frames, and a burst of probes and replies on
      loopback overran it. A lost reply reads as a timeout, so the port was
      retried, or wrongly reported `filtered` or `open|filtered` once
      retries ran out. *Fixed:* the scan captures 256 bytes a frame
      (`SCAN_SNAPLEN`). Replies are matched on headers, the validator takes
      the shorter of the captured and IP lengths, and nothing on the receive
      path checks a checksum, so a truncated answer still matches: a
      1200-byte UDP answer still reads `open`. *Measured* on loopback, 300
      closed ports behind an `-o lo -d 127.0.0.2` rule passing 20 UDP
      probes a second with a burst of 20 (removed after): the kernel sent
      304 port-unreachables to the port's 304 accepted probes (counted in
      `/proc/net/snmp`), but the port matched only 300; it retried the 4
      ports and, with them counted as drops, raised its send delay twice,
      taking 28.3 s in every run. With 256 bytes it matched every answer,
      sent 340 probes (7.94: 340) and took 15.5 s (7.94: 15.3 s) in four
      runs of four. Older than `scan-engine-send-delay`, found measuring
      it. Not unit-tested: the mocks bypass libpcap. The OS-detection and
      neighbour-discovery captures are unchanged
      (`osscan-capture-snaplen`).
- [x] `connect-scan-host-order` (`sys::scan::launch_ready`,
      `sys::group`, `core::engine::SendOrder`, `core::engine::HostRound`;
      ports `ultra_scan`'s passes, `scan_engine.cc:2788-2794`, with
      `doAnyNewProbes` and `doAnyRetryStackRetransmits`, `:2235-2280`,
      `nextIncompleteHost`, `:760-776`, `doAnyOutstandingRetransmits`,
      `:2407-2490`, and the host set's order, `HssPredicate`, `:101-106`)
      — **the drivers offered each send to the first host that could take
      it, starting from the first host given every time; they now go round
      the hosts as 7.94 does.** The hosts go in 7.94's order, by address
      (`sockaddr_storage_cmp`, `nbase_misc.c:131-155`): IPv4 before IPv6,
      an IPv4 address compared as its `s_addr` read as a native integer,
      so, on the little-endian machines the port targets, by its last byte
      first, and IPv6 byte by byte. Each pass offers retransmissions in
      rounds from the first host, one a host a round, until a round sends
      none; then benched probes, then fresh ones, each going round the
      hosts one at a time from where the last went round left off, until
      it has been all the way round without a send. The group's gate is
      checked before each host (part of `GroupScanStats::sendOK`,
      `:322-404`, with the rest, `scan-engine-sends-between-waits`), and a
      shut gate ends that kind's turn; the round still moves past the host
      each later kind would start at, as the C fetches before it checks. A
      retransmission at a new try number marks the host's rate-limit wait
      and is not sent, even by a send `--min-rate` forces (`:2466-2476`):
      the send goes to the next probe offered, the host's own benched or
      fresh ones in their turns or another host's. A pass after which
      `--min-rate` is still behind is followed at once by another, as
      7.94's wait for replies ends at once while a forced send is due
      (`:1065-1072`), and that sends the retransmission, its try number
      now recorded (`:2475-2477`); 7.94 runs its pings again first, the
      port does not, though a ping can only fall due there after the first
      pass's sends. The port stops after two passes: should `--min-rate`
      fall behind during a first pass that was not forced and whose gate
      was shut before the retransmissions, the second only marks the wait,
      and the retransmission waits for the next answer or timeout, where
      7.94's third pass sends it at once. Otherwise the retransmission goes once the host's
      `sendOK` passes, which, once the wait ends, passes the delay and the
      window until it goes (`:552-572`). Pings still go in the order
      given (`scan-engine-ping-host-order`).
      *Measured* on loopback with 127.0.0.2's 100 ports dropped by an `-o
      lo -d 127.0.0.2` rule, scanned with closed ports on 127.0.0.3 (and
      127.0.0.4), twice each: 7.94 took 2.0 s (`-sS`) and 1.9 s (`-sT`)
      for `127.0.0.2 127.0.0.3`, `127.0.0.3 127.0.0.2` and the three
      hosts; the previous build took 2.9-3.3 s and 2.8 s whenever 127.0.0.2
      came first, and 2.0 s and 1.9 s when it came second; the port now
      takes 2.0 s and 1.9 s in every order. Under strace, given `127.0.0.3
      127.0.0.2`, 7.94's first ten SYNs and the port's alike go 3 2 3 2 3 2
      3 2 3 2. The connect scan launches its probes in that order too, but
      its `connect` calls follow as its tasks run
      (`connect-scan-syscall-order`).
      Tests: `engine::tests::sends_go_round_the_hosts`,
      `a_shut_gate_still_moves_the_cursor`, `the_round_goes_by_address`,
      `a_new_try_number_is_not_sent_even_forced`;
      `scan::tests::the_first_sends_go_round_the_hosts`,
      `forced_sends_go_round_the_hosts`, `the_round_goes_by_address`,
      `a_shut_gate_still_moves_the_round`,
      `a_forced_send_passes_a_host_marking_its_wait`,
      `a_forced_retransmission_goes_on_the_next_pass`,
      `a_pass_still_behind_is_followed`;
      `group::tests::the_first_sends_go_round_the_hosts`. Sabotage entries
      141-155 of `tests/differential/m7/sabotage_stepc.json`, with 102 and
      105-110 re-pointed at the new code. Older than
      `scan-engine-send-delay`, found in its review.
- [ ] `connect-scan-syscall-order` (`sys::scan::spawn_connect`; ports
      `sendConnectScanProbe`, `scan_engine_connect.cc:456`) — **the connect
      scan's `connect` calls go out in the order its tasks first run, not
      the order it launches them.** Each probe's connect is a task, and the
      runtime's worker threads start a burst of them in no fixed order;
      7.94 calls `connect` as it sends each probe. Under strace, given
      `127.0.0.3 127.0.0.2` with 127.0.0.2 dropped, 7.94's first ten went
      3 2 3 2 3 2 3 2 3 2 and the port's 3 2 2 2 2 3 3 3 3 2, the same
      five each, within the same millisecond; the scan's time and results
      match. Found in review of `connect-scan-host-order`. Open.
- [ ] `scan-engine-ping-host-order` (`sys::scan::send_pings`,
      `sys::group`; ports `doAnyPings`, `scan_engine.cc:2333-2365`) —
      **timing pings go to the hosts in the order given; 7.94 goes over
      its host set, by address (`:2339`, `HssPredicate`, `:101-106`).**
      Whenever two or more pings go in one pass they go in a different
      order, and with the group's gate shutting partway, different hosts'
      pings go. Not measured. Older than `connect-scan-host-order`, found
      in its review. Open.
- [ ] `scan-engine-retransmit-order` (`core::engine::HostScheduler::take`;
      ports `doAnyOutstandingRetransmits`, `scan_engine.cc:2455-2486`) —
      **a host retransmits its oldest timed-out probe first; 7.94 walks
      its outstanding probes from the newest, keeping its place from round
      to round within a pass.** So the ports retransmitted first differ,
      and within one pass 7.94 goes past a probe that has just marked the
      host's rate-limit wait, where a forced send in the port's next round
      sends it. Not measured. Older than `connect-scan-host-order`, found
      in its review. Open.
- [x] `scan-engine-sends-between-waits` (`core::engine::GroupScheduler`,
      `sys::scan::group_gate`, `sys::scan::max_sockets_allowed`,
      `sys::group::raw_gate`; ports `GroupScanStats::sendOK`,
      `scan_engine.cc:322-404`, `waitForResponses`, `:2543-2571`,
      `ConnectScanInfo`, `scan_engine_connect.cc:91-141`, and `max_sd`,
      `netutil.cc:3813-3850`, `:3880-3882`) — **the group's gate lacked three of 7.94's
      checks; it now has them, in 7.94's order.** A connect scan opens no
      more sockets than `maxSocketsAllowed`, timing pings' included, not
      even for a send `--min-rate` forces: 1014 (63 on Windows, Winsock's
      `FD_SETSIZE` less one), or `--max-parallelism` below that, or on Unix
      the open-file limit less 10, at least 5, the soft limit first raised
      to the hard one as 7.94's `max_sd` does (`rustix`'s safe `setrlimit`,
      no first-party `unsafe`). Once the group has sent since its last wait
      for replies, a connect scan (and a raw one on Windows, where 7.94
      does not trust capture times, `tcpip.cc:1461-1467`) sends nothing more
      after `max(srtt * 3/4, 50 ms)` has passed since it, forced or not.
      Unless `--min-rate` is behind, the group sends at most 50 probes
      between waits. Each wait begins by clearing that count, and, as 7.94
      waits only until `UltraScanInfo::sendOK` lets a probe go (`:2552`,
      `:1026-1079`), a wait that clearing alone ends, or after which
      `--min-rate` is behind (`:1065-1070`) with a host that has work and
      the group's gate open, only looks for replies already in: a connect
      scan takes one that has come, if any, with no timer, as 7.94's
      `select` with a zero timeout (`scan_engine_connect.cc:543-554`); a
      raw one reads its capture for
      2 ms, the least any of 7.94's raw waits reads it
      (`scan_engine_raw.cc:1633-1636`), and the port holds every raw wait
      to that least too (tokio's timer rounds each up to its next
      millisecond, so about 3 ms). The raw driver now expires probes after
      every wait, as 7.94's `processData` does (`:2596-2686`), not only
      after one no frame cut short, so a busy link cannot hold them past
      their timeouts; a host already out of time is retired first, its
      probes never expired (`:2592`), and one the expiries finish is
      retired in the same pass (`:2690`). (The port drops a retired host's
      probes at once, where 7.94 keeps them in flight for up to 120 s,
      `COMPL_HOST_LIFETIME_MS`, `:1120-1141`: `scan-engine-timed-out-ping-host`.) The port judges a reply late by
      when it takes the frame, not when the frame was captured, so one
      captured in time but queued behind a backlog longer than its timeout
      counts as a late one (`synscan-late-reply-no-grace-window`). Some differences
      remain. An unlimited open-file limit leaves the port only `select`'s
      cap, where 7.94 reads it as 0 (an unlimited hard limit as -1) and
      allows 5 sockets; so too on FreeBSD and DragonFly, whose signed
      `rlim_t` makes 7.94's test against `(rlim_t)-1` (`netutil.cc:3827`)
      always false, so it never raises the limit, reads 0 and allows 5
      sockets, where the port raises it as on Linux. 7.94 also holds off
      when a new socket's descriptor number reaches `FD_SETSIZE`
      (`scan_engine_connect.cc:149-158`); `select` does not watch the
      port's sockets, so it has no such check. A probe the port stops at
      its timeout leaves the count of open sockets at once, though its
      socket closes only when the runtime drops its task, so the sockets
      open can briefly pass the cap. 7.94 also raises the open-file limit
      at startup whenever `--max-parallelism` or `-T0`-`-T2` sets a
      parallelism, for every scan, and warns when it is under that
      (`nmap.cc:2023-2025`); the port raises it only for a connect scan,
      silently. 7.94 makes every wait only a look while `--min-rate` is
      behind (`:1065-1070`), whatever its gate and the hosts' work, so with
      its sockets all in use or no host having work it looks again and
      again until a reply comes, where the port waits for one.
      And each of a
      connect scan's waits takes one reply and goes back to sending,
      where 7.94 takes replies until none is ready (a raw scan's waits
      take them as 7.94's do: `raw-scan-work-per-frame`).
      And 7.94 counts the time since the last wait in its wall clock's
      milliseconds, truncating the microseconds of each second apart
      (`TIMEVAL_MSEC_SUBTRACT`, `nbase.h:191`), the port in whole
      milliseconds elapsed, so at the 50 ms edge one may stop a send the
      other allows, by up to a millisecond.
      *Measured* on loopback with 127.0.0.2's ports dropped by an `-o lo -d
      127.0.0.2` rule (removed after). `-sT -p1-300 --max-retries 0
      --min-parallelism 200`, three times each, traced with `strace`: 7.94
      sent 50 connects, looked for replies, and sent 50 more, four times
      (200 within 25 ms), then 100 at 1 s, in 2.1 s. The port sent 200
      within 40-70 ms and 100 at 1 s, in 2.02-2.05 s. A first cut that waited for
      a timeout after the first 50 stalled a second there (3.05 s); a test
      pins the look. Under `ulimit -n 30` (soft and hard),
      `-sT -p1-100 --max-retries 0 --min-parallelism 100` took 7.94 5.04 s
      and the port 5.03 s, twice each, 20 sockets at a time; the build
      before took 1.02 s. With the soft limit at 30 and the hard at 4096,
      both raised it and took 1.03 s and 1.02 s. `-sS` on the same 300
      dropped ports: 7.94 2.10-2.14 s, the port 2.05-2.09 s (2.06-2.09 s
      before). Pinned by the engine's, the connect driver's and the raw
      driver's tests and sabotage entries 156-183.
- [x] `scan-thousands-of-ports-slow` (`core::output::shown_ports`) —
      **a scan of many thousands of ports was far slower than 7.94's; the
      time was in writing the report, not in the scan.** Picking the
      ports to list judged each port's state afresh, as 7.94 asks
      `isIgnoredState` of each port (`output.cc:661`, `:714`), but each of
      the port's judgements counted all the host's ports
      (`is_ignored_state`, after `PortList::isIgnoredState`,
      `portlist.cc:788-823`), so each output format took time growing with
      the square of the ports. Each state is now judged once. *Measured*
      on loopback, `-n -Pn 127.0.0.1`, all closed but one, against 7.94
      (and the build before, where run): `-sT -p1-20000` 10-11 s, now 0.13 s (7.94 0.13
      s); `-sT -p-` 0.40 s (7.94 1.37 s); `-sS -p1-20000` 7.2 s, now 0.23 s
      (7.94 0.17 s); `-sS -p-` 88 s, now 0.60 s (7.94 0.33 s); `-sT -p-` on
      two hosts 0.75 s (7.94 0.72 s). The normal, XML and grepable output
      of the build before and after are the same at `-v`, `-vv`, `-d`,
      `--open` and `-sS`. The raw scan's remaining gap was
      `raw-scan-work-per-frame`'s.
      Pinned by
      `listing_many_ports_takes_time_linear_in_them` and sabotage entry
      184.
- [x] `raw-scan-work-per-frame` (`sys::group::wait_for_replies`,
      `sys::capture::pcap_source`; ports `waitForResponses`,
      `scan_engine.cc:2543-2571`, `get_pcap_result`,
      `scan_engine_raw.cc:1630-2133`, and `pcap_select`,
      `libnetutil/netutil.cc:985-1031`, `:3342-3347`) — **a raw scan of
      many ports took up to twice 7.94's time; two things were behind it,
      and both now go as 7.94's.** Each of the port's waits took one
      frame, then expired probes, retired hosts and found its next
      deadline over every probe in flight; a wait now takes replies, one a
      read, while each read finds one and a probe is in flight
      (`:2550-2567`), so probes are expired and hosts retired once a
      wait (the next deadline is found once a read, and since
      `scan-many-hosts-slow` only when no reply is already in). A read goes past
      frames that answer no probe until its time is up with none come, or
      one comes more than a fifth of a second past it
      (`scan_engine_raw.cc:1637-1648`), where any frame ended the port's
      wait and cleared its count of 50 sends. A read's time is now when a
      probe may go or, with the group's gate open, when a host done or
      out of time waits to be retired (`HostScanStats::sendOK`,
      `scan_engine.cc:546-550`, `:1049-1060`), so its clock stops at once.
      That work was most of the port's time under a profiler (2.24 thousand
      million instructions for `-sS -p-`, 0.61 after) but little of it
      outside one: the time went to the capture thread, which slept 200 µs
      whenever no packet was ready, so each batch of replies waited out a
      sleep. It now waits on the capture's descriptor, as 7.94's
      `pcap_select` does, where 7.94 trusts that (`pcap_selectable_fd_valid`:
      not Windows, macOS, OpenBSD or Solaris with BPF; the port leaves out
      iOS and all of Solaris and illumos too; there the sleep stays;
      `rustix`'s safe `poll`, no first-party `unsafe`). *Measured* on
      loopback, `-sS -n -Pn 127.0.0.1`, five runs each: all 65535 ports
      0.39-0.43 s (7.94 0.37-0.41 s; the build before 0.54-0.63 s); 20000
      ports 0.18-0.19 s (7.94 0.17-0.19 s; before 0.20-0.27 s). With
      127.0.0.2's ports dropped by an `-o lo -d 127.0.0.2` rule (removed
      after), `-sS -p1-300 --max-retries 0 --min-parallelism 200` took
      2.06-2.07 s (7.94 2.08-2.11 s) and 100 ports at the defaults 21.10 s
      (7.94 21.13 s). The output of the build before and after is the same
      for `-sS`, `-sA`, `-sF` and `-sU`. Differences that remain: the port
      takes a frame's time as when it reads it, not when it was captured;
      7.94's `readip_pcap` gives up a call after 50 frames that are not IP
      (`netutil.cc:3367-3368`), which the port does not count; 7.94 waits
      on the descriptor for all the time its read has left, the port a
      200 µs at a time, between reads that take what libpcap holds; and the
      port's wait with the gate shut has no cap of a second
      (`scan_engine.cc:326-327`), its probes' timeouts ending it. The
      descriptor wait is not pinned by a test (it changes timing only);
      the rest by `a_raw_wait_takes_every_reply_ready`,
      `a_raw_wait_takes_every_reply_that_comes`,
      `a_host_awaiting_retiring_makes_the_wait_a_look`,
      `a_host_that_finishes_stops_its_clock`,
      `probes_expire_on_a_busy_link` and sabotage entries 185-192.
- [x] `scan-many-hosts-slow` (`core::engine::SendOrder`,
      `sys::scan::wait_for_connects`, `sys::group::group_scan`,
      `sys::hostclock::PassClock`) — **a scan of many hosts in one group was
      far slower than 7.94's, in time growing with the square of the
      hosts.** Five things, each now as 7.94's or cheaper: the next host
      in the round was searched for from the first (now by halves; 7.94
      steps an iterator, `nextIncompleteHost`, `scan_engine.cc:760-776`);
      the raw driver counted the unfinished hosts for each host offered a
      send (now once a pass); the connect driver went over every host after
      each connect done (a wait now takes all that are, in rounds, as
      `do_one_select_round` and `waitForResponses` do,
      `scan_engine_connect.cc:575-612`, `scan_engine.cc:2549-2567`, and
      only looks once a host finishes, `:546-550`); both
      read the clock three times for each host offered (now when a kind of
      send begins its turn and after each send, as `USI->now`,
      `scan_engine.cc:2238`, `:2262`, `:2419`); and the raw scan listed
      the interfaces again for each target (now once a scan;
      `getinterfaces` keeps its list, `libnetutil/netutil.cc:1717-1729`).
      A raw read also takes a reply already in before working out how long
      it may wait, which it does not depend on. *Measured* on loopback,
      all ports closed, `-n -Pn --min-hostgroup 4096 --max-hostgroup
      4096`, two runs each: 4096 hosts, 12 ports, `-sS` 52 s, now
      0.79-0.87 s (7.94 0.70-0.73 s), `-sT` 0.88-0.95 s (7.94 0.82-0.85
      s); 1024 hosts, 50 ports, `-sS` 3.9-4.5 s, now 0.40-0.41 s (7.94
      0.32-0.33 s), `-sT` over 20 s, now 0.31-0.32 s (7.94 0.38 s); 256
      hosts, 200 ports, `-sS` 0.86 s, now 0.28-0.33 s (7.94 0.27-0.31 s).
      One and two hosts take no longer than before. Work for each pass and
      each wait still goes over every host, as 7.94's does. Pinned by
      `a_pass_takes_time_linear_in_the_hosts`,
      `one_wait_takes_every_connect_that_is_done`,
      `a_pass_reads_its_clock_at_each_turn_and_send`,
      `a_host_finishing_makes_the_wait_a_look` and sabotage entries
      193-197; the single listing of interfaces, the count and the order
      of a raw read change timing only and are not pinned.
- [x] `connect-scan-self-connect` (`sys::net::handshake`,
      `sys::scan::take_result`) — **a connect scan of this machine could
      report a port open that is not.** A connect to a closed local port in
      the ephemeral range can be given that same port as its source, and so
      connects to itself. 7.94 checks each open port's socket for this and
      calls the probe timed out, so the port is tried again
      (`scan_engine_connect.cc:338-360`); the port now does too, and says so
      in 7.94's words at `-d` (as a debug line of the port's, on standard
      error). A timing ping that reaches itself is an answer,
      as in 7.94, which sees to pings first (`:324-325`). *Measured*,
      `-sT --open -p1-65535 127.0.0.1`, twenty runs each: 7.94 listed the
      same three ports every time, and so does the port; the build before
      added one or two more, never the same ones, in twelve. A scan in which
      it happens takes a second longer for the retry, as 7.94's does (1.3-1.6
      s, 7.94 1.4-1.5 s). A difference that remains: should the socket not
      tell its own address, 7.94 leaves the probe to time out, where the port
      takes the finished handshake as open. IPv6 goes by the same code but
      was not measured (no IPv6 sockets where this ran). Pinned by
      `a_self_connect_is_not_an_open_port`,
      `a_socket_connected_to_itself_is_told`,
      `a_self_connected_port_is_tried_again`,
      `a_self_connected_ping_is_answered` and sabotage entries 198-203.
- [ ] `raw-scan-two-hosts-slower` (`sys::group::group_scan`) — **a raw
      scan of every port of two hosts takes about a third longer than
      7.94's.** *Measured* on loopback, `-sS -p- -n -Pn 127.0.0.2
      127.0.0.3`, three runs: 0.72-0.75 s, 7.94 0.55-0.57 s (one host is
      even: `raw-scan-work-per-frame`). The port spends more time in the
      kernel (0.85 s system time over its two threads, 7.94 0.30 s) for
      the same count of sends; the cause is not found. Found closing
      `raw-scan-work-per-frame`. Open.
- [ ] `output-script-lookup-quadratic` (`core::model::HostScripts::port`,
      `core::output`, `core::nse::engine`, `cli::main`) — **a host with
      thousands of ports that have script or version results is reported
      in time growing with the square of them.** `HostScripts::port`
      finds a port's script results by a search over every port that has
      any, once a listed port in each output format; building
      `HostScripts` (`nse/engine.rs`) and storing `-sV` results
      (`cli/src/main.rs`) each search the host's ports a result. 7.94
      keeps them on the port itself. Not measured; without scripts or
      `-sV` the lists are empty. Found in review of
      `scan-thousands-of-ports-slow`. Open.
- [ ] `osscan-capture-snaplen` (`sys::osscan`, `sys::fpengine`; ports
      `osscan2.cc:410`) — **OS detection captures 65535 bytes a frame;
      7.94 captures 8192.** The same small capture ring that lost port-scan
      replies (`raw-scan-capture-snaplen`) could lose OS-probe replies that
      come in a burst. Not measured. Found in review of
      `raw-scan-capture-snaplen`. Open.
- [x] `raw-scan-ignores-rate` (`sys::group`, `core::timing`, `cli::main`;
      ports `GroupScanStats::probeSent`, `scan_engine.cc:290-320`, and
      `sendOK`, `:346-372`, `:552-560`) — **`--min-rate` and `--max-rate`
      held only for the connect scan.** The raw driver had no rate limiter,
      and the CLI handed the rates to the connect scan's config alone, so
      `-sS`, `-sU` and the flag scans sent at their windows' pace whatever
      the rates said: `-sS -p1-200 --max-rate 100` on loopback took 0.1 s
      where 7.94 takes 2.1-2.4 s. Now the rates are among the timing
      parameters every port scan is given, and the raw driver keeps them as 7.94
      does: `--max-rate` shuts the group's gate until its time, for pings
      too; `--min-rate` behind passes the 50-send cap, the windows and the
      send delay (`raw_gate`); each packet of a UDP probe with several
      payloads is told to the schedule (`scan_engine_raw.cc:1255-1294`), so
      each takes its place under `--max-rate`, while under a `--min-rate`
      kept up with they count as about one (`:310-317`); and a wait ends when either rate next lets or makes a probe go
      (`:1065-1070`). The same scan now takes 2.1 s, and 20 ports with
      `--scan-delay 500ms --min-rate 100` 0.3 s, as in 7.94, where the port
      took 10 s. Each route's scan keeps its own schedule, as each
      `ultra_scan` does. Tests: `the_rates_rule_the_raw_gate`,
      `the_rates_cut_a_raw_wait_short`, `the_rates_count_every_packet`,
      `the_rates_hold_for_host_pings`, `the_rates_hold_for_the_global_ping`,
      `max_rate_paces_a_raw_scan`, `min_rate_drives_a_raw_scan`,
      `a_raw_wait_ends_when_max_rate_lets_go`,
      `min_and_max_rate_reach_the_timing_params`.
- [x] `empty-value-read-differently` (`core::options`,
      `core::targets::exclude_specs`, `cli::Sinks::open`; ports
      `output.cc:1051-1076`, `nmap.cc:747-752`, `:771-774`,
      `targets.cc:206-226`) — **An empty value, given as `--opt=` or `""`,
      was not always read as 7.94 reads it.** An empty name for `-oN`, `-oX`
      or `-oG` was standard output; it is now a file that cannot be opened,
      and ends the run before anything is scanned, with 7.94's message, which
      names the file (any that cannot be opened now does). The files are opened
      in 7.94's order, so an XML file from before is not emptied when the
      machine one cannot be opened, and a name that expands to `-` (`%-`)
      is stdout alone, where the report was printed too. `--ttl=` and
      `--version-intensity=` were refused and are now 0, as `atoi` reads
      them. `--exclude=` was refused and now excludes nothing, and a comma at
      the end of its list is let be; an empty exclusion before a comma is
      still refused, as in 7.94. One difference is kept on purpose: the port
      warns that an empty `--exclude` excludes nothing, where 7.94 is silent,
      since it is likely a script's unset variable and undoes an `--exclude`
      before it. *Measured* over every option the port has that takes a
      value. Tests: `an_empty_value_is_read_as_7_94_reads_it`,
      `an_empty_exclude_list_or_a_comma_at_its_end_is_no_spec`,
      `an_empty_destination_refuses_to_scan`,
      `a_name_that_expands_to_a_dash_replaces_the_report`,
      `an_empty_exclusion_list_excludes_nothing_and_says_so`.
- [x] `number-options-read-strictly` (`core::options`; ports
      `nmap.cc:678-682`, `:747-752`, `:771-774`) — **Three number options were
      not read or bounded as 7.94 does.** `--version-intensity 12` ran as 9
      and `--max-os-tries 60` was taken; both are now refused, with 7.94's
      messages (0 to 9, 1 to 50), as is what was called an unknown option
      (`--max-os-tries 0`). Both are read with `atoi`, so
      `--max-os-tries 3x` is 3 and `--version-intensity abc` is 0, and both
      are known after a single dash too. One difference is kept on purpose:
      `--ttl abc` and `--ttl 5x`, which `atoi` reads as 0 and 5, are refused,
      now with 7.94's message for a TTL out of range, since a TTL nobody
      wrote decides how far the probes go. So are `--ttl -0` and a value past
      an `int` (`4294967303`, 7 to `atoi`). *Measured* for each value in the
      tests. Tests: `max_os_tries_rejects_a_count_that_would_scan_nothing`,
      `version_intensity_is_read_and_bounded_as_7_94_does`,
      `an_out_of_range_or_junk_ttl_is_refused_not_coerced`.
- [x] `first-option-error-hidden` (`core::options::Failed`; ports
      `nmap.cc:653-1500`) — **An option error could hide an earlier one.** 7.94
      quits at the first option it cannot use. The port reads them all and
      printed its complaints by kind: bad values, then host group bounds, then
      unknown options. So `--bogus --min-rate x` spoke of the rate alone, and
      `number-options-read-strictly` had just moved three more options into
      the first kind. Nothing was scanned either way. Now the kind of the
      first complaint is kept and the others are dropped; more of the same
      kind are still all named, where 7.94 names one. The checks 7.94 makes
      after every option are not made once one has failed. A second `-iL`,
      `-S` or `--exclude-ports`, refused late before, is now such a failure
      too. A run refused at such an option, or for its host group bounds,
      prints no warning, where 7.94 prints those of the options before it.
      *Measured* for each pair of kinds. Tests:
      `the_first_option_that_fails_is_the_one_complained_of`,
      `an_option_for_one_use_is_refused_a_second`,
      `only_the_first_failed_option_is_spoken_of`.
- [x] `second-port-list-replaced-the-first` (`core::options`; ports
      `nmap.cc:1262-1263`) — **`-p 1 -p 2` scanned port 2 alone.** 7.94
      refuses a second `-p`, "Only 1 -p option allowed, separate multiple
      ranges with commas."; the port dropped the first list without a word.
      It now refuses as 7.94 does. *Measured*. Tests:
      `an_option_for_one_use_is_refused_a_second`,
      `only_the_first_failed_option_is_spoken_of`.
- [ ] `input-file-opened-after-options` (`cli::main`; `nmap.cc:922-933`) —
      **A missing `-iL` file is spoken of too late.** 7.94 opens it as it
      reads the option, so it is named before a bad option after it; the port
      opens it once every option is read, so `-iL missing --max-os-tries 0`
      speaks of the tries. Before a `-V` or `-h` it is an error, as in 7.94,
      but a warning of an option between them is given first. Nothing is
      scanned either way. *Measured*. Open.
- [x] `version-and-help-before-errors` (`core::options::parse_args`,
      `cli::main`; ports `nmap.cc:1079-1081`, `:1404-1411`) — **`--version` and
      `-h` won over an earlier error.** 7.94 takes the options in order, so
      `--bogus --version` is refused and `--version --bogus` prints the version;
      the port printed it in either order, and before `-h` even when `-h` came
      first. It now stops at the first of the two, or at an option it
      refuses, as 7.94 does; the warnings the port has for the options before
      it are given, and an `-iL` file that cannot be opened is an error. `-V` itself, the usual short form, was
      not known, nor were `-version`, `-help`, and `-V` or `-h` with more letters
      behind it. Without any argument the help is still printed, but the run now
      fails (`nmap.cc:1885-1888`). *Measured* on 117 command lines. What
      still differs is which options are refused, not the order: one the port
      does not have (`-f -V`) or reads more strictly (`-T4abc`, `--ttl 5x`),
      besides `attached-input-list-name`.
- [x] `dash-not-hyphen-read-as-target` (`core::options::starts_with_another_dash`;
      ports `nmap.cc:632-649`) — **An option whose dash an editor had changed was
      read as a target.** 7.94 looks for such a dash at the start of every argument
      before it reads any, and quits; the port took the word for a host name,
      failed to resolve it, and scanned the rest, so `–exclude 127.0.0.2
      127.0.0.1-3` scanned the host it was to leave out. It is now refused, with
      7.94's words. *Measured*.
- [x] `short-options-run-together-refused` (`core::options::read_shorts`; ports
      getopt's reading of `nmap.cc:525-653`) — **Short options behind one dash
      were not taken apart.** 7.94 reads `-nV` as `-n -V`, `-nT4` as `-n -T4`,
      `-sVC` as `-sV -sC`, `--vv` as `-vv`, and `--` as the end of the options;
      the port refused each as unknown. It now reads them as getopt does, which
      looks for a long option first: `-ns` is the start of `--nsock-engine`, and `-p=80` of
      several, so neither is read as letters (the port had taken `-p=80` as
      the ports `=80`). `-O2` is `-O`. What is behind the first letter is never
      a long option: `-nscript=x` is refused, and runs no script. `-sTU` is
      read, and refused for `one-scan-type-per-run`. *Measured*, 155 command
      lines.
- [ ] `deprecated-short-options-refused` (`core::options`) — **The old `-o FILE`,
      `-m FILE` and `-i FILE` are not known.** 7.94 takes them for `-oN`, `-oG`
      and `-iL`, with a warning at `-v`, so `-nopen` is `-n -o pen` there and
      writes the file `pen`; the port refuses them, and scans nothing.
      *Measured*. Open.
- [x] `ipv4-target-with-6-accepted` (`core::targets::parse_target`; ports
      `parse_expr_without_netmask`, `NetBlock.cc:216-250`) — **With `-6`, an IPv4
      address was still a target.** 7.94 reads it as a name, which has no IPv6
      address, and scans nothing for it; the port scanned it over IPv4, and
      every address of a block or range. It now does as 7.94, which looks a
      range (`10.0.0.1-5`) up as a name, in the DNS too. An IPv4 `--exclude`
      is still read with `-6`, in both. *Measured*, 46 command lines.
- [x] `exclusion-missed-mapped-address` (`core::targets::ExcludeSet::contains`) —
      **`--exclude 127.0.0.1` did not keep `::ffff:127.0.0.1` out of a scan.**
      That is the same host, and 7.94 excludes both forms; the port connected
      to it. An IPv4 exclusion now covers both. 7.94 misses it where the
      exclusion is a range (`127.0.0.1-5`), and the port does not. *Measured*.
- [ ] `ipv4-compatible-address-form` (the standard library's `Ipv6Addr`) —
      **`::127.0.0.1` is shown as `::7f00:1`.** The same address; 7.94 shows it
      as typed. *Measured*. Open.
- [x] `attached-output-name-accepted` (`core::options::read_shorts`; ports
      `nmap.cc:501-509`) — **`-oNout` was taken as `-oN out`.** `-oN` is a long
      option to getopt, whose value is never run on to its name, so 7.94 reads
      its old `-o` with the value `Nout` and quits; the port wrote the file. So
      for `-oX`, `-oG`, `-oA`, and `-oX-`. Each is now refused with 7.94's
      words, and `--oNout` as unknown. `-oN=out` is right in both. *Measured*.
- [x] `attached-input-list-name` (`core::options::read_shorts`; `nmap.cc:1091-1104`)
      — **`-iLhosts` is refused.** 7.94 reads its old `-i`, and so the file
      `Lhosts`; the port read `hosts`. It has no `-i`, so it now says
      what was likely meant, even where a file `Lhosts` exists, which 7.94
      would scan. *Measured*.
- [x] `value-of-a-plain-option-dropped` (`core::options::parse_args`) — **A
      value given to an option that takes none was dropped.** 7.94 refuses
      `--reason=x`, `--open=x` and `--allports=x`; the port took the option and
      not the value. It now refuses them in getopt's words. *Measured*.
- [x] `count-options-past-int-accepted` (`core::options`; ports
      `nmap.cc:732-738`, `:798-801`, `:1045-1048`, `:1105-1111`, `:1413-1416`)
      — **Counts past 32 bits were not read as `atoi` reads them.**
      `--max-retries 4294967295` is -1 to 7.94, and `--min-parallelism` or `-M`
      `4294967296` is 0: each is refused. The port used a large number, or,
      for `--max-retries` past `u32`, dropped the option and kept the default.
      `-v` and `-d` likewise: `-v4294967296` is `-v0`, which prints nothing,
      and was `-v10`. *Measured*.
- [ ] `input-list-with-targets` (`cli::main`; `grab_next_host_spec`) — **With
      `-iL`, the targets on the command line are scanned too.** 7.94 reads only
      the file, and says nothing of the others; the C tree here
      (`libnetutil/netutil.cc:3786`) scans both, as the port does. *Measured*:
      `-iL hosts 127.0.0.1`. Open, for the maintainer to decide.
- [x] `long-option-abbreviations-refused` (`core::options::long_option`; ports
      getopt's reading of `nmap.cc:525-653`) — **A long option cut short was not
      known, nor were some with one dash.** getopt takes one dash or two, and any
      start of a name that only one option has, so 7.94 reads `-verbose`,
      `--version-int 3` and `--max-os 3`; the port refused them. It now finds
      every long option as getopt does, but for 7.94's joke `--yoloscan`, and refuses a start that several have
      (`--osscan`) with getopt's list of them, a value for an option that takes
      none (`--webxml=x`), and a last one without its value, by its whole name.
      An option the port does not have takes its value too, which was read as a
      target (the run was refused). `--timing`, 7.94's long `-T`, is now known.
      *Measured*, 155 command lines.
- [x] `osscan-tries-not-capped` (`core::osscan::rounds_allowed`,
      `sys::osscan`, `cli`; ports `osscan2.cc:926-928`,
      `FingerPrintResults.cc:151-201`) — **The OS scan took more rounds than
      7.94's.** 7.94 stops at 2 (`STANDARD_OS2_TRIES`), or sooner if
      `--max-os-tries` says so, when the fingerprint is not fit to submit; the
      port went on to that number, or to 5, at up to 23 probes a round. It now
      asks after each round, as 7.94 does. It had also judged every
      fingerprint as if by `-T3` with no scan delay and no `-sU`, in the
      report too, so `-T5` was never the reason given; it now goes by the
      options used. A UDP port that answered in any round counts, not only
      in the one reported; a TCP port 0, or a port only unfiltered, does not
      count as found; and the distance is the last round's, all as in 7.94. *Measured* on loopback, rounds sent by 7.94, the
      port before, and now: `-T5` 2, 5, 2; `-T5 --max-os-tries 8` 2, 8, 2; no
      closed TCP port 2, 5, 2; port 0 the closed one 2, 5, 2;
      `--scan-delay 501ms` 2, 5, 2; none of these 5,
      5, 5. Probes that failed to send still
      make the port call a fingerprint unfit in the report
      (`osscan-unsent-is-not-unanswered`), but do not cut the rounds, since
      7.94 counts them for IPv6 alone. Tests: `osscan::tests::` in `core`,
      `an_unfit_fingerprint_gets_two_rounds_at_most`,
      `what_each_round_showed_is_kept_as_the_c_keeps_it` and
      `a_port_zero_or_unfiltered_is_not_one_found`;
      `options::tests::an_os_fingerprint_is_judged_by_the_options_in_use`; in `sys`,
      `an_unfit_fingerprint_is_not_tried_past_two_rounds` and
      `a_fit_fingerprint_gets_every_round`.
- [ ] `osscan-distance-not-all-known` (`cli::run_os_detection`,
      `core::osprobe::icmpreply`; `osscan2.cc:833-843`,
      `FingerPrintResults.cc:172-175`) — **Two hosts are judged at the wrong
      distance.** 7.94 puts a host whose MAC address it has at 1 hop; the port
      always takes the hops from the TTL quoted in the answer to `U1`, so a
      host on the same segment that quotes a low one is called more than five
      hops away and gets 2 rounds, not 5. And a TTL quoted at least 3 above
      the one sent makes 7.94's distance negative and the fingerprint unfit;
      the port has it unknown (`u1-distance-never-negative`), so it sends
      every round and may offer the fingerprint for submission. Both need a
      target that alters the TTL. Read, not measured. Open.
- [x] `osscan-ignores-scan-delay` (`sys::osscan::Pace`; ports
      `osscan2.cc:1000-1001`, `hostSendOK`, `hostSeqSendOK`) — **OS detection
      did not keep `--scan-delay`**, nor the delay `-T0` to `-T2` set: 17 of
      a round's 23 probes went out with no gap between them, the `SEQ` six
      100 ms apart. Each now leaves no sooner after the one before than the
      scan delay, or 25 ms (`SEQ`: 100 ms) if that is longer, across rounds
      and before the first, as in 7.94. A delay of 141 ms or more so makes
      the timing ratio unfit and stops the scan at two rounds, and one past
      a second leaves the ISNs unjudged (`:2333`; the port passed 0 there).
      *Measured* on loopback, smallest gap, 7.94 / port: no delay 25.0 /
      25.7 ms (0 before); `--scan-delay 300ms` 300.1 / 300.7, two rounds
      each; `1100ms` 1100.2 / 1100.6; `-T2` 400.2 / 401.0. `-6 -O` is not
      concerned: 7.94's `FPEngine.cc` does not look at the delay either.
      Two things that the longer rounds would have made worse went with it:
      the boot time is counted from when the round's first `SEQ` probe left
      (`:2511`), not from the start of the scan; and a `SEQ` probe the system
      refuses keeps its place among the send times (`:1757`), where those
      after it moved up one. Covered by
      `every_probe_keeps_its_distance_without_a_scan_delay`,
      `a_scan_delay_holds_between_probes_and_between_rounds`,
      `a_scan_delay_stretches_the_seq_probes_and_reaches_their_analysis` and
      `seq_report_is_a_deterministic_function_of_its_inputs`.
- [ ] `osscan-one-host-at-a-time` (`cli::run_os_detection`; ports
      `doSeqTests`, `doTUITests`) — **OS detection finishes one host before
      it starts the next.** 7.94 takes a group at once, each host with its
      own gap, so the waits overlap, and it rests once between two rounds of
      them all. The port's waits and rests add up: two rounds at `-T1 -O` are
      some 11.5 minutes a host. Arithmetic, not measured. And a
      host nothing was measured of is waited for as the others of the group
      answer (`stats->to`, `osscan2.cc:1674-1676`), where the port gives it
      `--initial-rtt-timeout`. Open.
- [x] `osscan-probe-order` (`core::osprobe::build::OsProbe::all`,
      `sys::osscan::seq_inputs`; ports `buildTUIProbeList`,
      `osscan2.cc:1921`, `:1964`, `:1984`, `:2447-2461`) — **a host with one
      IP ID counter for all it sends came out as having two** (`SS=O`, where
      7.94 has `SS=S`), and could so match a wrong system. `SS` asks whether
      the first ICMP reply's IP ID is less than three steps past the last
      `SEQ` reply's. The port sent the `IE` probes last, 14 probes later, and took
      the replies to `OPS`, `ECN` and `T1` to `T4` for samples of the TCP
      counter too, in the order they came in, duplicates included. It now
      sends `IE` and `U1` right after the `SEQ` six, as 7.94 does, and takes
      from each counter only the samples 7.94 takes, by probe number, the
      first reply to each. Only a SYN/ACK answers a `SEQ` probe; a reset ahead
      of it is passed over (`processTSeqResp`). *Measured*
      with `tests/differential/m5/ipid_target.py`, a host behind a TUN device
      in a network namespace of its own: `TI`, `CI`, `II`, `SS`, the
      `ipidsequence` and the order in which each kind of probe first arrives
      agree with 7.94 for one counter, for two, and with a reset ahead of
      each SYN/ACK. Covered by
      `the_echo_probes_follow_the_seq_ones_at_once`,
      `a_shared_ip_id_counter_is_seen_to_be_shared`,
      `a_reset_does_not_answer_a_seq_probe` and
      `a_duplicate_reply_does_not_replace_the_first`.
- [ ] `osscan-repeated-ipid-kept` (`sys::osscan::record`; ports
      `osscan2.cc:2609-2613`) — **a host that puts the same IP ID, not zero,
      in every packet gives 7.94 one `SEQ` reply, and the port six.** 7.94
      takes a `SEQ` reply with the IP ID of the one before for a duplicate
      and drops it, so it reports no `SP`, `GCD`, `ISR`, `TI` or `TS`, no
      uptime, and no `ipidsequence` or `tcptssequence`; the port reports them
      all. A reset ahead of the reply sets the IP ID compared with
      too. The database was gathered with 7.94's rule. *Measured* with
      `ipid_target.py` (`constant`). Open.
- [x] `osscan-no-timestamp-not-said` (`core::osprobe::seq::TsClass::after`,
      `TsSequence`, `core::osprobe::demux::tcp_timestamp`, `core::output`,
      `sys::osscan::record`; ports `osscan2.cc:2649-2655`, `:2482-2498`,
      `:2514-2560`, `output.cc:2041-2059`) — **a host without TCP
      timestamps got no `TS` at all, where 7.94 says `TS=U`, and an uptime
      7.94 does not report.** A missing timestamp was taken for zero and
      never said to be missing. Nor was `TS=0` ever given to a host that
      sends zero, and one that leaves the option out of some replies got a
      wrong frequency. One missing or zero timestamp now decides for the
      round, the last to arrive if there are both, as in 7.94. The XML
      `<tcptssequence>` had no `class`; it has 7.94's, and no `values` when
      there are no timestamps. *Measured* with `ipid_target.py`: `no-ts`,
      `some-ts`, `zero-ts`, `eol-ts` and `bad-ts` agree with 7.94 in `TS`,
      the uptime and `<tcptssequence>`. Behind an end-of-options marker 7.94
      looks no further, nor does the port; the later source in this tree
      does. Covered by `one_missing_or_zero_timestamp_decides_the_class`,
      `the_last_reply_to_arrive_decides_the_timestamp_class`,
      `the_reported_timestamp_class_is_the_c_one`,
      `a_host_without_timestamps_is_said_to_have_none`,
      `seq_report_is_a_deterministic_function_of_its_inputs` and the tests of
      `tcp_timestamp`.
- [x] `osscan-takes-malformed-replies` (`core::osprobe::demux::demux`; ports
      `readipv4_pcap(..., true)`, `osscan2.cc:562`, `:736`, and
      `validatepkt`, `tcpip.cc:1274`) — **a reply 7.94 drops as malformed
      was fingerprinted**, for one a SYN/ACK whose timestamp option is not
      ten bytes long. The IPv4 OS scan now drops what `validate_packet`
      refuses. *Measured* with `ipid_target.py` (`bad-ts`). Found in review
      of `osscan-no-timestamp-not-said`. Covered by
      `the_last_reply_to_arrive_decides_the_timestamp_class`.
- [x] `osscan-sequence-of-best-round` (`sys::osscan::OsScanResult::last_seq`,
      `last_uptime`, `seq_report`; ports `osscan2.cc:822`, `:864`,
      `:2309-2315`, `:2511`) — **the sequence lines, their XML and the uptime
      came from the round with the best match; 7.94 gives the last round's.**
      And the boot time was counted from the first `SEQ` probe sent, not the
      first answered, which a long scan delay sets apart. Found in the same
      review. Covered by `the_sequence_facts_are_the_last_rounds` and
      `seq_report_is_a_deterministic_function_of_its_inputs`.
- [x] `osscan-probe-ttl-and-ip-id-fixed` (`core::osprobe::build::ProbeHeader`,
      `core::build6::draw_hop_limits`; ports `build_ip_raw`,
      `tcpip.cc:532-535`, the `get_random_u16` of `tcpip.cc:690` and
      `osscan2.cc:2119`, and `get_hoplimit`, `FPEngine.cc:1588-1593`) — **the
      TCP and echo probes of IPv4 OS detection all went out with TTL 64 and IP
      ID 0x1042, those of IPv6 with hop limit 64, and `--ttl` reached
      neither.** 7.94 draws a TTL from 37 to 59 for each probe, and an IP ID
      over IPv4, and `--ttl` sets the TTL of them all. So does the port now.
      `U1` over IPv4 has a TTL of its own (51 to 64) and the ID 0x1042
      whatever `--ttl` says, in 7.94 too, and `NS` has hop limit 255.
      *Measured* for IPv4 with `ipid_target.py`, in every mode and with
      `--ttl 99` (`ttl`). IPv6 was read and is unit-tested, not measured: no
      IPv6 where this was done. Tests:
      `a_header_has_a_ttl_from_37_to_59_or_the_one_asked_for`,
      `every_tcp_and_icmp_probe_has_the_ttl_and_ip_id_drawn_for_it`,
      `every_hop_limit_is_drawn_from_37_to_59_or_is_the_one_asked_for`,
      `ns_uses_hop_limit_255_and_every_other_probe_its_own`.
- [x] `osscan-rounds-not-merged` (`core::osdb::model::merge_tests`; ports
      `mergeFPs` and `FingerTestCmp`, `osscan.cc:874` and `:835`, called by
      `output.cc:1641`) — **the fingerprint printed was the best round's
      alone; 7.94 prints the tests of all rounds**, each result once and those
      of one test on lines of their own, in the order of their values, in the
      text and in `<osfingerprint>`. So does the port now. Which matches are
      named is still up to the best round alone, as in 7.94. Two limits of the
      C are not ported: it ends the run with "Merged fingerprint too long"
      or "Wrapped result too long!" at about 10 kB, and writes "(Too many)" in place of the tests of more
      than 32 rounds (`--max-os-tries` goes to 50). *Measured* with
      `ipid_target.py` (`changed`: three rounds of a host that answers
      otherwise after the first). Tests:
      `merged_tests_are_each_result_once_in_the_c_order`,
      `the_report_has_the_tests_of_every_round`.
- [x] `osscan-battery-always-whole` (`sys::osscan::run_round`,
      `sys::osscan::record`; ports `buildTUIProbeList`, `osscan2.cc:1467-1487`)
      — **the `OPS` six and `T1` went out in every round**, where 7.94 sends
      them only for the `SEQ` probes that had no reply: seven probes a round
      more. A reply to a `SEQ` probe, a reset too, now serves for the `OPS`
      and `WIN` of its number, and one to the first for `T1`; what is missing
      when all six are answered, or are waited for no more, is asked again.
      So against a host that sends a reset before its SYN/ACK, `T1`, `OPS` and
      `WIN` are those of the reset, as in 7.94. *Measured* the same with
      `ipid_target.py`, in every mode, `lost`, `lost-1`, `lost-all` and `late`
      among them.
- [x] `osscan-seq-wait-fixed` (`core::model::Host::rtt`,
      `sys::osscan::Pace::new`; ports `timeProbeTimeout`, `osscan2.cc:1669`) —
      **what the port scan had measured of a host was not used to time its OS
      scan.** 7.94 keeps it on the host (`Target::to`) and waits by it from the
      first probe. The port started from `--initial-rtt-timeout`, a second by
      default. So a host that answered no probe was waited for longer, and one
      whose first answer took longer than the `SEQ` probes were waited for
      (1.5 s, or 1 s under `-T4`) was sent the others again too soon, which
      cost `II` and `SS`. Now either port scan hands it over with the host.
      An answer to a `SEQ` probe that is waited for no more tells 7.94 nothing
      (`osscan2.cc:2000`), nor the port any more, but for a host of which
      nothing at all was measured; there 7.94 mostly has the time of a ping.
      Pinned by `the_wait_starts_from_what_the_port_scan_measured`,
      `an_answer_that_is_too_late_still_tells_something`, and by
      `ipid_target.py` (`slower`, `later`, and the time of every mode).
- [x] `osscan-served-probe-sent-again` (`sys::osscan::Battery::drop_answered`;
      `osscan2.cc:1929-1945`, `:2671`, `:2693`) — **deliberate: a probe whose
      answer is there already is not sent again.** The answer to a `SEQ`
      probe also serves for the `OPS` probe of its number. If it comes when
      that one is in line already, or has gone, 7.94 sends it all the same, has
      no use for its own answer, does not count it as answered, and sends it
      three times more. The port is done with it. The tests are the same.
      *Measured* with `ipid_target.py` (`later`): the last two `OPS` probes
      four times each in 7.94; here one of them, once.
- [x] `osscan-no-rest-between-rounds` (`core::osscan::rest_after`,
      `sys::osscan::scan_host_rounds`; `osscan2.cc:3464-3467`) — **a retry
      round of an IPv4 OS scan started at once.** 7.94 rests a second before
      every round but the first, and another second and a half before the
      fourth. So the port was done sooner, but what disturbed one round (a rate
      limit, a passing loss) had less time to pass before the next. Now it
      rests as long. Pinned by `the_scan_rests_between_rounds`; *measured* with
      `ipid_target.py`, the same time, within half a second, in `half-open`
      (two rounds) and `changed` (three).
- [x] `osscan-drain-without-end` (`sys::osscan::run_round`,
      `sys::fpengine::run_round`; for IPv4 ports `doTUITests`,
      `osscan2.cc:627`) — **a target that kept sending held the scan up for as long as it did**, over
      IPv4 and IPv6. After the last probe of a round the port listened until
      nothing had come for 1.5 s, and each packet from the target that the
      capture let through started that again: one a second was enough. 7.94
      stops listening 0.2 s past its deadline. Over IPv6 only an answer
      starts it again now, and each probe is answered once, so a round ends
      1.5 s after the last of them; over IPv4 it ends when each probe has been
      answered or given up (`osscan-probes-not-sent-again`). Over IPv6 a target that sent a thousand or more packets a
      second could also hold up the `SEQ` probes, after each of which the port
      read on while there was something to read; it reads until the next is
      due. Over IPv6 a host that answers after more than 1.5 s can lose a late
      answer it did not before, where one in between was not needed; over IPv4
      an answer counts until the last probe is given up, as in 7.94, which for
      a host known to be quick can be 0.4 s after the first try. *Measured* for IPv4
      with `ipid_target.py` (`flood`).
- [x] `osscan-probes-not-sent-again` (`sys::osscan::run_round`; ports
      `updateActiveTUIProbes`, `osscan2.cc:1499`) — **a probe after the `SEQ`
      six that got no answer was sent once**, so that one lost packet was an
      `R=N` in the fingerprint. As in 7.94 it is now sent up to three times
      more, with a TTL and an IP ID of its own, when its answer is overdue by
      the round-trip times measured, and no more probes are out than the
      congestion window has room for. The IP ID of an echo reply to a later
      try is not used (`II`, `SS`). Two differences are kept: an `OPS` or `T1`
      that a late `SEQ` reply has served for is not sent again, which in 7.94
      it is to no use, and nor is a probe answered while it waits for its next
      try. *Measured* with `ipid_target.py` (`again`, `silent`): as many of
      each probe, and the same tests. IPv6 is another matter
      (`osscan6-ignores-max-os-tries`).
- [ ] `osscan6-ignores-max-os-tries` (`sys::fpengine::os_scan_host6`; ports
      `FPEngine.cc:2044`, `:2123`) — **`-6 -O` does not use
      `--max-os-tries`.** 7.94 sends a probe again up to that many times; the
      port's IPv6 OS scan is never given the number. Read, not measured. Open.
- [ ] `nd-ping-ignores-rate` (`sys::ndp::resolve_many`; ports
      `GroupScanStats::sendOK`, `scan_engine.cc:346-372`) — **`--max-rate`
      does not hold for IPv6 neighbor discovery.** 7.94's ND ping is an
      `ultra_scan`, so the rates pace it; the port solicits every on-link
      target at once, at each of its three deadlines, before the port scan
      that keeps the rate. From reading the code, not measured. Found in
      review of `raw-scan-ignores-rate`. Open.
- [x] `rate-options-not-refused` (`core::options`; ports `nmap.cc:989-995`,
      `NmapOps.cc:522-524`) — **A bad `--min-rate` or `--max-rate` was
      dropped, not refused**, so `--max-rate abc`, or one with no value after
      it, scanned with no limit at all, and a `--min-rate` above `--max-rate`
      kept to the lower. Each now stops the run with 7.94's message. A rate is
      read as `sscanf` reads a `float`: the number at the head of a longer
      word (`100/s` is 100, `1O0` is 1), hexadecimal, and `inf`, which was
      dropped and is now a probe a microsecond. The two are compared as
      floats, and printed as `%g` prints them: `g6` wrote 1.23457e6 for
      1.23457e+06. *Measured* the same as 7.94 for each value in the tests
      but `nan` and `nan(1`: 7.94 takes them, though the interval is then
      undefined (`scan_engine.cc:297-300`), and the port refuses them, on
      purpose. That conversion also overflows for a rate as small as 1e-13,
      where 7.94 scans at once and the port keeps the limit. A value within
      a `double`'s error of halfway between two floats may round to the
      other one, as the port rounds twice.
      Tests: `a_rate_is_read_as_sscanf_reads_it`, `a_bad_rate_is_refused`,
      `a_min_rate_above_max_rate_is_refused`, `a_bad_rate_refuses_to_scan`.
- [x] `missing-option-value-not-refused` (`core::options`; ports `nmap.cc:653`,
      getopt's `case '?'`) — **Some options given last, with no value, were
      taken with an empty one, and the scan ran**: `--max-retries` (then 0),
      `--min-hostgroup`, `--datadir`, `-oN`, `-oX`, `-oG`, `-oA` (then files
      named `.nmap`, `.gnmap` and `.xml`), `--script`, `--script-args` and
      `--script-args-file`. Others refused the empty value, but as a bad one.
      Now every such option the port has is refused without it, in one place
      in `parse_args`, with getopt's message ("option '--max-retries' requires
      an argument", "option requires an argument -- 'p'"), unless an earlier
      option already ends the run. `--max-retries=`, `--script=` and
      `--datadir=`, whose value is given but empty, still run, as in 7.94.
      *Measured*
      against 7.94 for each option in the test. Tests:
      `an_option_missing_its_value_is_refused`,
      `an_empty_or_odd_value_is_not_a_missing_one`,
      `an_option_missing_its_value_refuses_to_scan`.
- [ ] `reason-ttl-normal-output` (`core::output`; ports `output.cc:666-671`,
      `:731-735`, `:1457-1458`) — **`--reason` does not print the reply's
      TTL.** 7.94 prints "port-unreach ttl 64" in a port's REASON column,
      and "Host is up, … ttl 64", when it knows the TTL of the answer (a raw
      scan); the port prints the reason alone. Found while measuring
      `raw-scan-capture-snaplen`. Open.
- [ ] `open-rst-ratelimit-note` (`core::output`; ports `output.cc:822-824`)
      — **`--open` on a TCP scan with filtered ports does not print 7.94's
      "Some closed ports may be reported as filtered due to
      --defeat-rst-ratelimit".** 7.94 prints it in normal output whenever
      `defeat_rst_ratelimit` is set, the scan is TCP and a port is
      filtered; `--open` sets that flag (`nmap.cc:717-719`), which the port
      now carries to the engine (`TimingParams::defeat_rst_ratelimit`) but
      not to output. Older than `scan-engine-drop-accounting`, found in
      its review. Not run (a filtered loopback port needs a firewall rule).
      Open.
- [ ] `connect-scan-other-errors` (`sys::net::ConnectFailure`, `sys::scan`;
      ports `scan_engine_connect.cc:263-318`, `:515`) — **connect errors 7.94
      treats apart are a retried `no-response` here.** 7.94 ends the scan on
      `ENETDOWN`, `ENETRESET` and `ECONNABORTED` ("Strange SO_ERROR … bailing
      scan"), marks the host up on `EAGAIN` ("MIGHT actually be listening")
      and on Windows' `WSAENOTCONN`, prints "Strange read error" for any
      other unnamed error, and does not retry a connect that fails at once.
      The port gives each of these `no-response`, retried, with no message.
      Older than the connect-reasons fix; found in its review. Open.
- [x] `os-too-many-matches-listed` (`core::osscan::too_many_matches`,
      `listed_guesses`, `render`; ports `output.cc:1866-1869`, `:1875-1885`,
      `:1948-1951`) — **when too many fingerprints matched, the port still
      listed them.** 7.94 writes only "Too many fingerprints match this host to
      give specific OS details" then: no `OS:` field, no `<osmatch>`, and no
      "may be unreliable" warning. The port wrote the line, but also ten names,
      ten `<osmatch>` elements and the warning. *Measured in review round 8* of
      the ignored-state output, `-sS -O -Pn -n -p 1-100 127.0.0.1`. One
      predicate, `too_many_matches` (the matcher says so, or more than eight
      match perfectly), now decides the line, the warning and the list, so
      the three cannot disagree; the run now matches 7.94 in all three formats.
      Under `-d` more than eight perfect matches are not too many, in 7.94 and
      now in the port, which names every one in every format and warns as
      7.94 does (measured with test OS databases of nine and twelve perfect
      matches, with and without `-d`; XML and grepable had stopped at ten,
      the cap for guesses, until `listed_guesses` listed perfect matches
      apart). Pinned by `debugging_names_more_than_eight_perfect_matches` and `too_many_matches_lists_none` and
      `too_many_matches_gives_no_reliability_warning` in `osscan::tests`.
- [x] `list-scan-empty-ports-element` (`core::output::xml_group`; ports
      `nmap.cc:2123-2134`, `output.cc:510`) — **a host with no ports scanned,
      as under `-sL`, got an empty `<ports>` in XML.** 7.94 writes none: a
      list-scan host gets its header and nothing more (`nmap.cc:2123-2134`),
      and `printportoutput` returns before `<ports>` for any other host with
      no ports (`output.cc:510`). *Measured in review round 8* of the
      ignored-state output; the port now writes a list-scan host's status,
      address and names alone, and `<ports>` only for a host with ports, so
      `-sL -n 127.0.0.1 -oX -` differs from 7.94 only as the "No decorative XML
      preamble" note says: `<status>` without `reason` and `reason_ttl`, and
      the line breaks. Pinned by
      `output::tests::no_ports_element_without_ports`.
- [ ] `reverse-dns-unported` (`cli`, `core::output`, `cli::nse`; ports
      `targets.cc:604-605`, `nmap_dns.cc`'s `nmap_mass_rdns`) — **the port
      never looks up a host's name; 7.94 does unless `-n`.** 7.94 resolves a
      name for each host it found up (`targets.cc:604-605`; `nmap_dns.cc:165`
      skips the rest unless `-R`): from its own cache first, which holds
      `localhost` for 127.0.0.1 and `::1` and the hosts file's entries
      (`libnetutil/massdns.cc:1537-1546`, `:1617-1624`, `:653-656`), else by a
      PTR query. It writes that name wherever `Target::NameIP` names a host
      whose target was not given by name (`Target.cc:351-354`), the report
      line, "All N scanned ports on X are in ignored states."
      (`output.cc:560-561`) and the "Skipping host" line of a host out of time
      (`nmap.cc:2306-2307`) among them. It
      also writes an "rDNS record for IP: NAME" line when a given name differs
      from it (`output.cc:1408-1414`), a `type="PTR"` hostname in XML
      (`output.cc:1284-1289`) and the grepable `Host: IP (NAME)`
      (`output.cc:514`, `:1464-1467`); it hands it to scripts as `host.name`
      (`nse_nmaplib.cc:158`), and leaves out a "Service Info: Host:" equal to
      it (`output.cc:2093`). The port has no reverse lookup. It accepts `-n` as
      already satisfied (`options::ALREADY_SATISFIED`), refuses `-R`, and has
      no name to write or hand a script: grepable writes `()`
      (`grepable-name-is-the-reverse-name`), and `host.name` is empty
      (`cli::nse::script_host`). So a run without `-n` differs for a host found
      up that 7.94 can name, which on any machine includes 127.0.0.1:
      `-sT 127.0.0.1` reports `localhost (127.0.0.1)` under 7.94 and
      `127.0.0.1` here. A host found down is nameless in both. The
      differential cases pass `-n`, except the OS-detection runner
      (`m5/run_os_differential.sh`), which compares only the fingerprint and
      the network distance, so none sees it. Open: a resolver is its own work.
      *(Ledgered in review round 3 of M7 cutover step c; dates from M1.)*
- [x] `loopback-target-localhost-response` (`sys::group::mark_localhost`; ports
      `targets.cc:588-597`): 7.94 marks every target on a loopback route up before
      any probe, with reason `localhost-response`, or `user-set` under `-Pn`. That
      covers 127.0.0.1, `::1` and the host's own addresses, which `route_dst` sends
      over the loopback. No probe is sent for it, so this is not the host discovery
      D1 declined. The port had judged such a host by its ports, like any other: a
      FIN, NULL, Xmas or Maimon scan of a listener, or a UDP scan of a silent open
      port, left only `open|filtered`, so the host was down. Under `--reason` an up
      one gave its first port's reason. The port now marks a loopback route-group's
      members up, `localhost-response`, and `Host::settle_liveness` makes it
      `user-set` under `-Pn`. Pinned by `cli/tests/loopback_liveness.rs` (root; run in
      CI's privileged steps with `REQUIRE_RAW=1`) and `liveness_settles_as_c_does`.
      *(Found in review at IPv6 scans step e and fixed there; for IPv4 it dated from
      M4, and step d brought IPv6's loopback onto the engine.)*
- [ ] `privileged-connect-scan-no-implicit-verdicts` (`cli`, `sys::scan`; ports
      `targets.cc:409` and `:556-597`) — as root, 7.94's default pings are raw
      (`nmap.cc:377`, `nmap.h:239`), so for `-sT` without `-Pn` `RawScan()` holds
      (`NmapOps.cc:354`) and the target is routed. A loopback target is then up,
      `localhost-response` (`loopback-target-localhost-response`), and an on-link
      IPv6 one is put to the ND ping (`scan6-nd-ping-decides-on-link-hosts`). The
      port's `-sT` is a connect scan and does neither: it judges the host by its
      ports. So as root `-sT --reason -p 22 127.0.0.1` says "received syn-ack" where
      7.94 says "received localhost-response", and an on-link neighbor that answers
      ND but drops TCP is down here and up, `nd-response`, under 7.94. The port's
      connect scan sends no host-discovery pings (IPv6 scans D1; the port's one
      ping, the ND ping, belongs to its raw scans), so these verdicts belong with
      that work. For the same reason 7.94 splits such a scan's targets into host
      groups by route and holds a repeated address for a later group; whether the
      port's `-sT` gives `core::hostgroup` a route then is decided at M7 cutover
      step b (`hostgroup-every-target-counts`).
      *(Found in review at IPv6 scans step e.)*
- [x] `scan-repeated-target-deferred` (`sys::group::bucket_targets`; ports
      `target_needs_new_hostgroup`, `targets.cc:306-313`): a target named twice went
      into one route-group twice. The engine finds a reply's host by its address, so
      every reply went to the last copy, and the first reported every port at its
      no-response default. 7.94 scans a repeated address too (only `--unique` drops
      it, `targets.cc:510`), but moves it to a later host group, for the same reason.
      The port now keys a route-group by how many times the address came before, so
      each repeat is scanned in a group of its own. Pinned by
      `group::tests::targets_are_grouped_by_family_and_route`. *(Found in review at
      IPv6 scans step e and fixed there; it dated from M4's group engine.)*
- [ ] `raw-scan-unroutable-target-reported` (`cli`, `sys::group`; ports
      `targets.cc:409-413`) — whenever `RawScan()` holds (a raw scan, or as
      root a connect scan with `-O` or without `-Pn`, `NmapOps.cc:353-362`),
      7.94 skips a target it has no route to. It says "setup_target: failed to determine route to X" and writes `<target
      specification="X" status="skipped" reason="invalid"/>` to the XML
      (`log_bogus_target`, `output.cc:1305`). The port reports the target: down, or up
      under `-Pn`, with no ports. Both families. *(Found at IPv6 scans step e.)*
      Since M7 cutover step b such a target has a key of its own
      (`RouteKey::unroutable`) and is set aside as it is drawn, so it shapes no
      routed group, as 7.94's skipped target shapes none: it takes no batch or
      defer slot (`DEFER_LIMIT`), is not counted toward the quick first
      group (`o.numhosts_scanned`, `nmap.cc:2337`), and is handed out in groups
      of unroutable targets alone: before the next routed group, and before
      the group in progress only when that group runs out of placed targets
      while its own draw's fill is suspended (it is held while they go out);
      when the group completes, or meets a misfit, from what that fill placed,
      or the fill completes, those set aside come after it.
      Those groups 7.94 does not form. Before the ninth review of step b it had
      no key, which lifted the routing rule for any group it started and let
      it join any group; before the tenth it counted toward the quick group;
      before the eleventh it took defer slots, so 64 of them could end a
      routed batch early; before the twelfth a batch's worth (4,096) ended
      it. Now the batch fill is suspended while a batch's worth are handed
      out and then resumed, with its first target, addresses and count, and
      a group in progress is kept across it, so memory stays bounded by a
      batch of them and they end no batch and no group
      (`hostgroup-spans-a-suspended-fill`, resolved). Pinned in
      `core::hostgroup`'s unit tests; the end-to-end test over IPv6,
      `an_unroutable_target_groups_apart_from_routed_ones` (root), pins only
      that unroutable targets group apart, with three targets.

- [ ] `ipv6-loopback-routed-without-stack` (`sys::route::choose_route6`'s
      loopback branch) — **with no IPv6 stack, the port still routes and scans
      `::1` over `lo`; 7.94 skips it.** 7.94's `route_dst` finds no IPv6
      route, so `setup_target` drops `::1` like any unroutable target
      ("setup_target: failed to determine route to ::1", `status="skipped"`,
      `targets.cc:409-413`) and reports 0 hosts (*measured*: `-6 -sS -Pn -n
      -p 80 ::2 ::1 ::3` on a host without IPv6). The port takes the loopback
      interface for any loopback-scope target whenever `lo` is up, as the IPv6
      scans milestone chose (`docs/IPV6-SCAN-ANALYSIS.md`, "Live, without an
      IPv6 stack"), so it scans `::1` (80/tcp filtered) and reports 3 hosts up.
      Older than M7 step b; that step's
      `an_unroutable_target_groups_apart_from_routed_ones` relies on it.

- [x] `hostgroup-spans-a-suspended-fill` (`core::hostgroup`, M7 cutover step b)
      — **resolved in the same step.** For a while a routed group could end
      early when its batch's fill was suspended (a batch's worth,
      `max(4096, --min-hostgroup)`, of unroutable targets set aside at any
      point before the fill completed) and the group had used every target
      placed so far: it ended part way into that batch, and the routed
      targets that would have joined it started the next group (*measured*
      by the thirteenth review: `--max-hostgroup 1000` over 4,096 routed, 1
      routed, 4,096 unroutable, 2,000 routed gave groups ending
      1000 ×4, 97, 1000, 1000 where 7.94 gives 1000 ×6, 97). The group is now
      kept, at most a group as 7.94's `Targets` is, while the unroutable
      targets are handed out, then completed from the resumed fill. Pinned by
      `a_suspended_fill_resumes_where_it_was`, which also pins the resumed
      fill's first target, addresses and count.
- [ ] `default-scan-connect-even-privileged` (`cli`, owner `core::options`;
      `NmapOps::ValidateOptions`) — with no scan type, nmap SYN-scans when
      privileged (`isr00t`: root, or `--privileged`) and connect-scans
      otherwise; the port always connect-scans (`ScanKind`'s default). Port
      states and reasons agree on loopback (an open port is `syn-ack` either
      way), so the M1 matrix, run as root in the FreeBSD VM, did not show it.
      It showed through a fixture instead: the connect probe's reset fails
      `accept()` on FreeBSD (`ECONNABORTED`), which 7.94's SYN probe never
      reaches. Found in FreeBSD step d. Since M7 cutover step b it also changes
      the host groups and so the report order: 7.94's SYN scan makes
      `RawScan()` hold, so it routes its targets (`NmapOps.cc:354`,
      `targets.cc:276`), where the port's connect scan under `-Pn` routes none
      (`routes_targets`). *Measured* as root: `-Pn -n -p 1 127.0.0.1 127.0.0.1
      127.0.0.2` is reported 1, 2, 1 by 7.94 and 1, 1, 2 by the port; `-Pn -n
      -p 1 127.0.0.1 192.0.2.2 127.0.0.2` is two groups (the loopback pair,
      then 192.0.2.2) in 7.94 and one, in input order, in the port.
- [x] `no-op-dns-flag` (`cli`, owner `core::options`): nmap-rs accepts `-n`
      (never-do-DNS) but prints a `warning: ignoring unrecognized option '-n'` to
      stderr because forward resolution is only performed for hostname targets
      under `-Pn` anyway — so `-n` is a semantic no-op in M1, not silently honored.
      Stderr-only; does not affect scan output or the differential projection.

## Milestone 3 — service/version detection (`-sV`)

- [x] `probedb-parse-degrade` (`core::probedb`, ports the parse half of
      `service_scan.cc`): the C parser `fatal()`s (aborts the whole process) on the
      first malformed byte of `nmap-service-probes` — a bad protocol, a missing
      delimiter, an unsupported probe-string escape, an out-of-range
      `rarity`/`totalwaitms`/`tcpwrappedms`, an unknown directive, a second NULL
      probe (`assert`), a second `Exclude`, or an `Exclude` after a Probe. Because
      `--versiondb <file>` makes this file **untrusted-shaped input**, the port
      instead *localizes* every failure: the offending line (or probe) is skipped,
      a `ProbeWarning{line, message}` is recorded, and parsing continues. A hostile
      or corrupt database degrades to "fewer probes" rather than aborting the scan,
      and never panics (proved by the `services_probes_parse` fuzz target). This is
      the same deliberate, safer-than-C divergence M1 made for `nmap-services`
      (`services-parse-degrade`). On the *shipped, well-formed* file the behavior is
      identical to C — the corpus differential parses it with **zero warnings** and
      the exact C structural counts (186 non-NULL probes + 1 NULL, 12,171 match
      rules), so the divergence is observable only on malformed input.
- [x] `probedb-waitms-rarity-keep-default` (`core::probedb`): where the C aborts on
      an out-of-range `rarity` (not `1..=9`) or `totalwaitms`/`tcpwrappedms` (not
      `[100, 300000]`), the port keeps the field's **default** value and warns,
      rather than clamping (which would silently alter timing) or aborting. A
      sub-case of `probedb-parse-degrade`, called out because it changes a value
      rather than dropping a whole line.
- [x] `probedb-fallback-unresolved` (`core::probedb`): the C `compileFallbacks()`
      resolves each `fallback` name to a probe pointer at load time and `fatal()`s
      on an unknown name. The port stores fallback **names** (comma/space-split,
      capped at `MAXFALLBACKS`=20) and defers resolution to the probe scheduler
      (a later M3 module), so a probe DB naming a not-yet-defined fallback loads
      instead of aborting. Not a behavior change for the shipped file; a robustness
      improvement for hand-edited databases. Resolution + its own divergence entry
      land with the scheduling slice.
- [x] `pcre-syntax-translate` (`core::pcre_translate`): nmap compiles each pattern
      with PCRE2; the port compiles with Rust's `regex`/`fancy-regex`, whose syntax
      differs in a few spellings. Rather than reject those patterns, a pure,
      semantics-preserving preprocessor rewrites exactly three PCRE spellings into
      their Rust equivalents — `\0`→`\x00`, a bare literal `{`/`}`→`\{`/`\}`, and a
      literal `[` inside a character class→`\[` (Rust reads an unescaped `[` there
      as a nested-class opener). Verified against `regex::bytes`: over the 12,171
      shipped patterns this lifts linear-engine acceptance from 77.50% to **93.57%**
      with no pattern made worse. This changes *how a pattern is spelled to the
      engine*, never *what it matches* — so it is not a behavioral divergence in the
      scan result, but it is recorded here because the on-the-wire regex text sent to
      the engine differs from the C's. The un-rewritable remainder is handled by the
      backtracking fallback (`core::matcher`, ~6.4%) or ledgered per pattern below.
- [x] `pcre-unportable-residual` (`core::matcher`): **resolved to zero on the
      shipped file.** The spike (with its prototype translator) projected ~9
      patterns compiling in neither engine; the production `core::pcre_translate`
      adds the literal-`[`-in-class rewrite the prototype lacked, which fixes the
      leading-bracket-class patterns that made up most of that residual. With the
      bounded-backtracking fallback, `core::matcher` compiles **all 12,171** shipped
      rules (100% coverage, 0 dropped — pinned by `tests/matcher_corpus.rs`). The
      degrade path (drop-with-warning for a rule neither engine accepts) remains for
      hostile/custom `--versiondb` input; it just never fires on the shipped DB.
- [x] `matcher-empty-match-drop` (`core::matcher`): nmap `fatal()`s if a pattern can
      match the empty string (`PCRE2_INFO_MATCHEMPTY`, `service_scan.cc:440`) — such
      a rule would label every port. The port instead **drops** that rule with a
      warning and keeps the rest of the DB usable (degrade, not abort). No shipped
      rule matches empty, so this only fires on a malformed custom DB.
- [x] `matcher-backtrack-bound` (`core::matcher`): nmap bounds PCRE2 with
      `match_limit=50000`/`depth=1000` because a backtracking engine's cost can't be
      *proven*. The port runs ~93.6% of patterns on a **linear-time** engine
      (`regex::bytes`) where the hazard is *unexpressible*, and confines
      backtracking to `fancy-regex` with an explicit `backtrack_limit`; exceeding it
      yields "no match", never a hang. A banner that would ReDoS the C is safe here.
- [x] `matcher-fancy-latin1` (`core::matcher`): `fancy-regex` is `&str`-only, so a
      binary banner is matched through a latin-1 bijection (`byte b` ⇄ `char U+00b`)
      and captures are mapped back to bytes. Exact for the corpus (every
      backtracking pattern is ASCII); the only theoretical difference is that a
      Unicode class (`\w`/`\d`) in a *backtracking* pattern would range over
      U+0080–U+00FF letters rather than bytes — no such pattern exists in the shipped
      DB. Recorded for completeness.
- [x] `versioninfo-no-fixed-buffer` (`core::versioninfo`, ports `getVersionStr` /
      `dotmplsubst` / `substvar`): the C assembles each `-sV` field (`product`,
      `version`, CPE, …) into a **fixed stack buffer** (`SERVICE_FIELD_LEN`) with
      `memcpy`/`Snprintf`, and drops the whole field with a warning if the
      substitution overflows it — the same fixed-destination family behind the
      `strcat`/`sprintf` CWE-120 findings in `output.cc`. The port substitutes into
      a growing `Vec<u8>`, so **there is no fixed destination and no overflow
      class**, and an unusually long value is kept rather than silently truncated
      away. Both the banner (capture bytes) and the templates (a custom `--versiondb`)
      are untrusted, so substitution is fuzzed to be total (never panics). A template
      that references an absent capture group (`$5` with 3 groups) drops **that field**
      (`None`), matching the C's per-field failure — the service name still stands.
- [ ] `servicescan-connect-only` (`core::servicescan` + `sys::servicescan`, scope):
      this slice ports the **connect** `-sV` path — the NULL-probe banner grab and
      TCP probes in the C's exact rarity / intensity / soft-match order
      (`ServiceNFO::nextProbe`). Three C features are **deferred** to a follow-up and
      are *not yet* attempted (so no wrong result is produced — the affected service
      simply reports `unknown`/soft rather than a fabricated version): **SSL/STARTTLS
      tunnels** (probing through TLS; needs `rustls`), **UDP probes** (needs the M4
      raw/UDP path), and the **RPC grinder** (`nmap_ftp.cc` bounce is also out of
      scope). The state machine is structured so each slots in as an added phase
      without disturbing the connect core. Tracked, never silently dropped.
- [x] `servicescan-bounded-banner` (`sys::servicescan`): each probe's banner read is
      capped (`max_banner_bytes`, default 64 KiB) and time-bounded by the probe's
      `totalwaitms`. A chatty or hostile port can neither exhaust memory nor stall the
      scan — a bound the C's `nsock` read loop imposes only via the overall timeout.
- [x] `cli-sv-service-name-differential` (`cli` + `tests/differential`): the `-sV`
      differential vs C nmap projects the detected **service name** per open port
      (`service <port> <proto> <name>`, only for `method="probed"` findings), **not**
      the product/version strings. Those vary with each tool's `nmap-service-probes`
      version — comparing them would make the gate a data-file-version check, not a
      port-fidelity check. Verified: nmap-rs `-sV` and C nmap 7.94 both detect `ssh`
      on the loopback SSH-banner fixture (case `sv-ssh-banner`, MATCH). Product/
      version fidelity is unit-pinned in `versioninfo`/`output`, not the differential.
- [x] `cli-version-display-escape` (`cli`): `-sV` version fields are byte-faithful
      through `core` (`Vec<u8>`); the CLI escapes them for display as `\xNN` for
      non-printables (nmap's `nmap_printable`) and caps each field at 256 bytes, so a
      hostile banner cannot corrupt or flood the terminal. Display-only; the XML
      carries the same escaped text under `xml_escape`.

## Milestone 4 — raw-packet infrastructure (planned; from the Phase-0 read in `docs/M4-ANALYSIS.md`)

These are seeded from the Phase-0 flaw inventory (the heuristic `scan_c_flaws.py` was
low-signal for this layer; the real hazards are parse-side bounds on attacker-
controlled captured packets, found by reading the code). Each is a C defect the port
**fixes rather than re-implements**; `[ ]` = to be discharged when the owning module
lands, `[x]` = confirmed by that module's gates.

### Security fixes (C defect closed by the port)

- [x] `udp-checksum-no-fixed-buffer` (`core::headers::udp`, ports `UDPHeader::setSum`;
      **realized** — `UdpHeader::computed_checksum` sums a growing `Vec` whose length
      is its capacity, so the fixed-`aux[65527]`/`maxlen 65528` overflow class is gone;
      pinned by `max_size_datagram_checksum_does_not_overflow`, which exercises the
      exact 65528-byte datagram that overflows the C):
      the C sizes the checksum scratch buffer `u8 aux[65535-8]` = **65527 bytes**
      (`UDPHeader.cc:197`) but then calls `dumpToBinaryBuffer(aux, 65536-8)` passing
      **maxlen 65528** (`:209`); `dumpToBinaryBuffer` only aborts when a *single*
      element exceeds the remaining budget (`PacketElement.h:171`), so a UDP+payload
      chain whose total `getLen()` is 65528 writes one byte past the stack buffer — a
      real, reachable **1-byte stack overflow (CWE-121)**. (The TCP path uses the same
      constant for both and is correct; only UDP's two constants disagree.) The port
      computes the checksum over a `&[u8]`/growing `Vec` sized from a single source, so
      the overflow class does not exist. Fix, not re-port.
- [ ] `parse-no-fatal-on-hostile` (`core::headers::*`, `core::packet_parser`, ports
      `netutil.cc` `icmp_get_data`/`icmpv6_get_data` and the header `validate()`s): the
      C `netutil_fatal()`s (process abort) on an attacker-chosen inner ICMP type
      (`netutil.cc:848-878`) — a **remote DoS**: a single crafted ICMP error aborts the
      scan. In a `#![forbid(unsafe_code)]` core every parse path returns
      `Result::Err`/`None` and the scan continues (degrade, not abort). Proved by the
      packet-parser fuzz target (no panic/abort on any input).
- [ ] `idle-ipid-no-assert` (`core::ipid`, ports `idle_scan.cc`): the C
      `assert(newipid < 0xffff)` (`idle_scan.cc:698`) is reachable with an
      attacker-influenced IP-ID (a crafted or noisy zombie reply) → **panic-on-input**.
      The port returns a recoverable "zombie unusable" error. Fix, not re-port.
- [ ] `ethsend-surface-errors` (`sys::npcap`, reimplements `eth-win32.c` `eth_send`):
      the C ignores `PacketSendPacket`'s BOOL and unconditionally returns `len`
      (`eth-win32.c:104`), so a failed raw send looks successful. The port returns the
      real send result. Additive robustness (Windows-only path).
- [ ] `rawdata-no-signed-truncation` (`core::headers::raw`, ports `RawData::store`):
      the C compares `int length >= (int)len` with `len` a `size_t` (`RawData.cc:150`);
      `len > INT_MAX` casts negative and defeats the guard. The port carries lengths as
      `usize` with checked slicing; the truncation/underflow class is removed by
      construction. Bounded in practice today; hardened regardless.

### Behavioral / structural (not security, ledgered)

- [x] `parser-owned-return` (`core::packet_parser`): the C returns a **`static`
      `this_packet[MAX_HEADERS_IN_PACKET+1]`** array by pointer (`PacketParser.cc:126`) —
      non-reentrant, not thread-safe; a second call clobbers a live result. The port
      returns an owned `Vec<Header>` by value (reentrant, `Send`), and each element
      carries the fully-parsed typed header rather than the C's bare `(type, length)`
      pair, so callers read TCP flags / ICMP type / addresses without re-parsing. The
      differential compares the `(type, length, offset)` projection, which is identical.
      *(Realized at M4 `core::packet_parser`.)*
- [x] ~~`packet-parser-ported-subset-degrades-to-raw`~~ — **resolved** at M5.
      Introduced at M4: where the C walk descended into a header the port did not yet
      have — ICMPv6 (`next_header == 58`) and the IPv6 extension-header chain
      (`0`/`43`/`44`/`60`) — the port stopped sub-parsing and recorded the remainder as
      a single `Header::Raw`. `core::headers::icmpv6` and `core::headers::ipv6ext` close
      that gap: the walk now follows every chain the C walk can follow, and the
      differential corpus is no longer restricted to a subset. Protocols the C itself
      has no case for (SCTP, ESP, AH, …) still become `Raw` — on **both** sides, so
      that is agreement, not divergence. Gated by the packet differential over the
      hand-written corpus plus 4,000 generated IPv6 chains, all bit-exact against
      nmap's real `PacketParser::parse_packet`.
- [x] `ipv6ext-option-length-byte-must-exist` (`core::headers::ipv6ext`):
      `HopByHopHeader::validate()` walks the option TLVs through a raw
      `nping_ipv6_ext_hopbyhop_opt_t *` overlay and reads `curr_opt->len` **before**
      establishing that a length byte exists. With one option byte left (reachable
      with five `Pad1`s in an 8-byte header) that read lands one past the copied data,
      inside the 2050-byte packed struct — a read of **uninitialised memory** (CWE-457).
      Every arm reachable in that state rejects the header whatever the byte holds
      (`bytes_left < 2 + len` is unconditionally true at `bytes_left == 1`, and the
      fixed-length arms all fail their second check), so the C's *decision* is
      deterministic even though the read is not. The port rejects on the missing length
      byte directly: same verdict, nothing uninitialised read. Pinned by
      `a_single_trailing_option_byte_decides_by_type_alone` and by the differential's
      generated corpus. *(Realized at M5 `core::headers::ipv6ext`.)*
- [x] `ipv6ext-unknown-routing-type-is-minimal-only` (`core::headers::ipv6ext`):
      `RoutingHeader::storeRecvData`'s unknown-type arm reads its own length field
      *after* `reset()` has zeroed the struct that field lives in — `this->reset();
      this->length = (this->h.len + 1) * 8;` — so the stored length is always 8, and
      `validate()`'s `length != (h.len+1)*8` then rejects the header unless the real
      `Hdr Ext Len` is 0. (The type-0 arm gets this right, computing the length into a
      local before `reset()`.) The net rule is that nmap accepts an unrecognised
      routing type only as a minimal 8-byte header. The port **reproduces that
      decision** — it is the conservative one, since a hostile sender cannot get a
      deeper parse out of us than out of nmap by hiding a transport header behind an
      invented routing type — but states it as an explicit rule rather than leaving it
      to statement order. Pinned by
      `an_unknown_routing_type_is_accepted_only_at_the_minimum_length` and by the
      `ip_ipv6_route_unknown_type_long` differential vector.
      *(Realized at M5 `core::headers::ipv6ext`.)*
- [x] `build-no-static-myttl` (`core::build`): the C's "pure" `build_ip_raw` holds a
      function-local `static int myttl` (`tcpip.cc:524`) — a reentrancy landmine. The
      port threads TTL as an explicit parameter (as it does all `NmapOps o.*` reads the
      builders touch: `o.badsum` → `Ipv4Spec::bad_sum`, `o.ttl`, decoys). No retained
      state between calls. *(Realized at M4 `core::build`.)*
- [x] `build-explicit-fields-no-magic` (`core::build`): the C builders inject hidden
      randomness and silent defaults — `ttl == -1` → random TTL (`build_ip_raw`),
      `seq == 0 && SYN` → random ISN and `window == 0` → 1024 (`build_tcp`). Randomness
      at the construction layer is untestable and non-reproducible. The port takes
      concrete values only; the scan driver at the edge supplies any randomness. This
      matches nmap's own `libnetutil` header-class setters (the build differential's
      C oracle), so the ported builders agree with the class-level C byte-for-byte.
      *(Introduced at M4 `core::build`.)*
- [x] `build6-scan-hop-limit-255` (`core::build::Ipv6Spec`, ports
      `sendIPScanProbe`'s IPv6 arm, `scan_engine_raw.cc:1233`): **a C quirk, reproduced.**
      nmap's IPv4 probes carry a random TTL of 37–59 when `--ttl` is not given, and
      `build_ipv6_raw` has the same rule for a hop limit of -1. But the scan engine
      passes `o.ttl` (-1 when unset) to `build_tcp_raw_ipv6`'s and
      `build_udp_raw_ipv6`'s `u8 hoplimit`, where it arrives as 255, so 7.94's IPv6
      scan probes always carry hop limit 255. `Ipv6Spec::new` does the same
      (`SCAN_HOP_LIMIT`); `--ttl` sets it. Pinned by the scan-probe differential,
      whose oracle feeds -1 through the C's own `u8` parameter. Q1,
      `docs/IPV6-SCAN-ANALYSIS.md`. *(Introduced at IPv6 scans step c.)*
- [x] `build-badsum-host-order-decrement` (`core::build`, every `o.badsum` site in
      `tcpip.cc`): **a C quirk, reproduced.** `--badsum` runs `--sum` on the checksum
      as a host-order `u16`, though the field holds network-order bytes. On a
      little-endian host, which is where 7.94 runs, that takes one from the checksum's
      first byte on the wire, borrowing from the second: a valid 0x3260 goes out as
      0x3160. A UDP result of 0 ("no checksum") is sent as 0xFFFF. The port does what a
      little-endian host does, on every host, for TCP, UDP and ICMP, over IPv4 and IPv6.
      On a big-endian host the C would subtract one in network order, which is what the
      port did before IPv6 scans step c. Its IPv4 `--badsum` checksums were therefore
      bad in a different way from 7.94's, and it also lacked the UDP zero rule. One
      consequence is the C's too: a TCP checksum of 0x0000 becomes 0xFFFF, the other
      ones'-complement zero, so one `--badsum` probe in 65,536 still verifies. Pinned
      by the scan-probe differential and `core::build`'s unit tests.
      *(Introduced at IPv6 scans step c.)*
- [x] `scan-attempt-encoding-step-one` (`core::synscan::sport_encode`,
      `seq32_encode`; the engine's attempt numbers): nmap's `tryno_t` is a union of
      `isPing:1, seqnum:7` bit-fields with an `opaque` byte, and the encoders read
      `opaque`. With GCC's layout (measured), attempt N of a scan probe is opaque 2N.
      So 7.94 sends retransmission N from source port base+2N, with 2N in the encoded
      sequence. The port numbers attempts 0, 1, 2, …, so it sends from base+N. Both are
      injective and both are decoded by the scanner that sent them. No port state
      differs, only the source port and encoded sequence of a retransmission (the first
      probe is the same). The probe builders agree with the C byte for byte given the
      same attempt byte (the scan-probe differential feeds both the same `opaque`). Not
      changed: aligning it would move the capture filter's port range and the reply
      decode for both families. Kept when the engine took IPv6 (step d, decided
      2026-11-08): both families number attempts the port's way.
      *(Found at IPv6 scans step c.)*
- [x] `scan6-filter-admits-extension-headers` (`sys::group`,
      `ScanFamily::reply_filter` for `Ipv6Addr`; ports `begin_sniffer`,
      `scan_engine_raw.cc:916`): nmap's capture filter for a scan is
      `dst host <us> and (icmp or icmp6 or ((tcp or udp or sctp) and (src host …)))`.
      libpcap's `tcp`, `udp` and `icmp6` look only at the fixed header's next header
      (or a fragment header and then it), so a reply behind hop-by-hop,
      destination-options or routing headers is dropped by the kernel before
      `validatepkt`'s walk, which was written to find it, ever runs: its port takes
      the no-response default. The port's IPv6 filter is written over the fixed
      header's bytes: our transport straight after it must be to our source-port
      range (as the IPv4 filter's `portrange` does), and anything whose first next
      header is neither TCP nor UDP passes, so the walk and the matchers decide, as
      they do for the C's own IPv4 path. A reply with extension headers is rare
      (none on a loopback), so the wire differential cannot show it; the filter is
      tested by libpcap itself, compiling and running it over each case on Ethernet
      and `DLT_NULL` (`ipv6_filter_admits_our_ports_icmpv6_and_extension_headers`).
      Recorded as an engineering choice, `docs/IPV6-SCAN-ANALYSIS.md` §14.
      *(Introduced at IPv6 scans step d.)*
- [x] `cli-spoof-source-literal-only` (`cli::packet_overrides`, ports `nmap.cc:1463`):
      C resolves `-S` with `resolve()` in the scan's family, so a name works, and with
      `-6` it must give an IPv6 address ("Failed to resolve/decode supposed IPv6
      source address"). The port takes a literal of the scan's family only, IPv4, or
      IPv6 with `-6` (`PacketOverrides::spoof_src6`, since IPv6 scans step d), and
      refuses anything else rather than send from the routed address: "-S expects an
      IPv6 address, got … (names are not resolved here)". Before step d, `-6 -S` took
      only an IPv4 literal, which nothing IPv6 used. Pinned by
      `cli/tests/packet_shaping.rs` and `cli/tests/ipv6_raw_scans.rs`.
      *(Introduced at M7.5; extended at IPv6 scans step d.)*
- [x] `spoof-source-receives-too` (`sys::group`; ports `route_dst`'s `spoofss`,
      `netutil.cc:2255`, and the sniffer, `scan_engine_raw.cc:869-918`): with `-S` the
      port had changed only the probes' source. Its capture filter, the reply and
      quote checks and its neighbor solicitations kept the routed address, so a reply
      sent to the `-S` address never matched, and every port took its no-response
      default. In C the `-S` address is the target's source for everything: the
      sniffer takes `dst host <spoofed>`, replies and quoted errors must carry it, and
      the capture is opened promiscuous, its ND ping's too, since the replies go to
      whoever owns that address. The port now does the same, in both families: the
      spoofed address replaces the route's source (`group::scan_source`), and the
      scan's capture and its neighbor-discovery capture are promiscuous. Pinned by
      `group::tests::a_route_groups_source_is_the_spoofed_one_under_s` (the choice,
      both families, which both call sites take), and, end to end over IPv6, by
      `scan6_tap_e2e::under_a_spoofed_source_the_replies_to_it_are_taken` (root; CI's
      e2e step), whose link answers only what comes from the spoofed address. Two
      halves have no end-to-end test: the promiscuous capture, since the TAP link
      sends every reply to our own MAC, and IPv4, which has no scripted link. One
      difference remains: without `-e`, C picks the interface that holds the `-S`
      address, and refuses an address no interface holds ("Could not figure out what
      device to send the packet out on with the source address you gave me!",
      `nmap.cc:1734`). The port routes by the target and sends from the address
      whatever it is. *(Found in review at IPv6 scans
      step e and fixed there; the IPv4 half dated from M7.5, and step d's
      `spoof_src6` had carried it to IPv6.)* This is the port scans' half;
      OS detection's was `osscan-ignores-spoof-source`.
- [x] ~~`flagscan-ack-probe-attempt-in-sequence`~~ — **resolved** at IPv6 scans step c:
      nmap puts the encoded attempt in the **acknowledgment** of a probe carrying the
      ACK flag (`-sA`, `-sW`, `-sM`), with sequence 0, because a reply reflects our ack
      (`scan_engine_raw.cc:1205`). The port's flag probes had carried it in the
      sequence. It was never ledgered, since no port state depends on it: a RST is
      matched on its port, and the ICMP quote check compared against what was sent.
      `synscan::probe_seq_ack` now applies the C's rule for both families, and the
      quote check expects the C's sequence (0 for those probes). Found by the
      byte-identical scan-probe differential. *(Introduced at M4 `core::flagscan`.)*
- [x] `build-unknown-icmp-no-fatal` (`core::build`, ports `build_icmp_raw`): the C
      `fatal()`s (aborts the whole process) on an ICMP type/code it does not construct
      (`tcpip.cc`). The port returns `BuildError::UnknownIcmpType` — a library never
      aborts. *(Introduced at M4 `core::build`.)*
- [x] ~~`classify-ipv4-icmp-only-for-now`~~ — **resolved** at IPv6 scans step b:
      `classify_icmpv6` ports the C's ICMPv6 branch (`scan_engine_raw.cc:1933`), with
      the fix below, and the SYN, UDP and flag-scan matchers are generic over the
      address family (`core::ipfamily`), so an ICMPv6 error quoting one of our probes
      is matched as an ICMPv4 one is. The classify differential covers every code of
      the two ICMPv6 types the C reads (28,032 cases in all; 22 pinned as the fix).
      This is also a *structural* safety win over the C: nmap's nested `switch`es with
      fall-through and an unset `newstate` become total functions returning
      `Option<PortState>`, so an unhandled response is an explicit `None`, never an
      accidental stale state. *(Introduced at M4 `core::classify`.)*
- [x] `classify6-param-problem-field-filtered` (`core::classify::classify_icmpv6`,
      ports `scan_engine_raw.cc:2059`): the C reads an ICMPv6 Parameter Problem with
      code 0 ("erroneous header field encountered") quoting one of our probes as
      **open**, for every scan type, from any sender ("it was understood, just
      invalid"). That reading fits `-sO`; for a TCP or UDP probe it says only that
      some node objected to a field of our packet, nothing about the port, and any
      host on the path that can quote our probe can send it, the one forged ICMP
      that claims open. The port says **filtered**, as for the other ICMPv6 errors,
      and keeps open for `-sO` should it be ported. Decided D2 (b),
      `docs/IPV6-SCAN-ANALYSIS.md`. Pinned: the 22 cases in
      `classify_differential.rs`, and the matchers' unit tests.
      *(Introduced at IPv6 scans step b.)*
- [x] `classify6-unexpected-code-silent` (`core::classify::classify_icmpv6`): an
      ICMPv6 destination-unreachable or parameter-problem with a code the C does not
      expect (unreachable 7 and up, parameter problem 2 and up) changes nothing in
      either, but the C prints "Unexpected ICMPv6 type/code" and hexdumps the packet
      to stderr at any verbosity. The port prints nothing. (Q6; the `-d` log line
      comes with the IPv6 engine, step d.) *(Introduced at IPv6 scans step b.)*
- [x] ~~`recv-validate-ipv4-only-for-now`~~ — **resolved** at IPv6 scans step a:
      `validate_packet` validates IPv6 as `validatepkt` does, walking the
      extension-header chain as `ipv6_get_data` does (`recv_validate::ipv6_payload`),
      with the two fixes below. The differential compiles netutil.cc's own walk into
      the oracle: 50 hand vectors match the C and 5 are pinned where the port fixes
      it; of 4,000 random IPv6 packets, 2,903 match the C exactly and the rest fall in
      the two classes below, each checked against its rule. The IPv4 decision,
      including the security-critical `validateTCPhdr` option walk, still matches
      nmap byte for byte. The scan matchers pass only IPv4 replies to it until step b
      (`ipv6-raw-port-scans-unported`). *(Introduced at M4 `core::recv_validate`.)*
- [x] `recv-validate6-non-initial-fragment` (`core::recv_validate::ipv6_payload`,
      ports `ipv6_get_data_primitive`, `netutil.cc:689`): the C walks a fragment
      header like any extension, by `(p[1] + 1) * 8`, where `p[1]` is the fragment
      header's reserved byte, and never looks at the offset. So a later fragment's
      payload, mid-segment bytes, is validated (and, in the scan, matched) as a TCP
      or UDP header, and a fragment header with a nonzero reserved byte sends the
      walk into the next header's middle. The port takes a fragment header as its
      fixed 8 bytes and rejects one with a nonzero offset (`Reject::Fragment`), as the
      C's own IPv4 path rejects a nonzero `ip_off`. A first fragment (offset 0, with
      or without more to come) is walked, as before. The packet quoted in an ICMPv6
      error is walked the same way (`icmp_quote::parse_icmpv6_error`, step b), so a
      quoted later fragment matches no probe. Decided D3 (b),
      `docs/IPV6-SCAN-ANALYSIS.md`. Of the random corpus's 608 later fragments, the
      C accepted 331. Pinned: `v6_frag_later_tcp`, `v6_frag_later_udp`,
      `v6_frag_reserved_tcp` (`validate_differential.rs`). *(Introduced at IPv6 scans
      step a.)*
- [x] `recv-validate6-trailer-trim` (`core::recv_validate`, ports `validatepkt`,
      `tcpip.cc:1324`): the C trims a link-layer trailer by comparing the bytes after
      the extension headers with `ip6_plen`, which counts the extension headers too.
      With extension headers present it trims too little, or (when the trailer is
      shorter than they are) nothing. The port ends the packet at 40 + `ip6_plen`,
      which is where it ends. Without extension headers the two agree. Only the
      reported length differs, never accept/reject, since the C checks the transport
      header before it trims. Q4, `docs/IPV6-SCAN-ANALYSIS.md`. 489 of the random
      corpus. Pinned: `v6_hop_tcp_trailer_untrimmed`, `v6_hop_tcp_trailer_short`.
      *(Introduced at IPv6 scans step a.)*
- [x] `send-payload-no-silent-truncation` (`core::build`, ports `build_icmp_raw`/
      `build_igmp_raw`): the C copies an oversized data payload into fixed
      `pingpkt.data[1500]`/`igmp.data[1500]` buffers via `MIN(dlen,datalen)`
      (`tcpip.cc:940,1054`) — no overflow, but oversized payloads are **silently
      truncated**; separately `build_ip_raw` narrows `int packetlen` into the `u16` IP
      length, silently wrapping past 65535. The port sizes output to the payload (a
      growing `Vec`) and returns `BuildError::PayloadTooLarge` past 65535 rather than
      truncate or wrap; pinned by `oversized_payload_rejected_not_truncated`.
      *(Realized at M4 `core::build`. IGMP builder deferred with the SCTP/IGMP scans.)*
- [ ] `icmpv4-no-uninit-tail-read` (`core::headers::icmpv4`): the C's union-overlay
      getters read the zero-filled tail of a fixed buffer on a truncated inner ICMP
      (`ICMPv4Header.cc` getters via `is_response`) — not OOB, but returns bytes never
      on the wire. The port's parser only exposes fields actually present (length-
      checked), returning `None` otherwise. Observable only on truncated/hostile input.

## Milestone 4 — SYN scan driver (`-sS`)

The first raw scan type, wiring `core::build` (probe) + `sys::rawio` (send) +
`sys::capture` (receive) + `core::recv_validate` + `core::classify` into a
bounded-concurrency scan over the pure `core::engine::HostScheduler`. The port-state
*decisions* are the already-ledgered `core::classify` behavior; these entries cover
the driver-specific choices.

- [x] ~~`synscan-icmp-match-deferred`~~ — **resolved**: `match_syn_response` now matches
      an ICMP unreachable/time-exceeded quoting one of our SYNs and reports *filtered*
      with the specific ICMP reason. See the ICMP back-fill section below.
- [x] `synscan-late-reply-no-grace-window` (`sys::group`,
      `core::engine::HostScheduler`; ports `probeExpireTime`,
      `scan_engine.cc:520-533`, `destroyOutstandingProbe`, `:1550-1573`, and
      `processData`, `:2607-2684`) — **a raw scan dropped a reply that came
      after its probe's timeout; it now takes it, as 7.94 does.** It had been
      accepted as a simplification that could only call an open port
      `filtered`, but it did that to every port of a host slower than the
      first timeout, as no reply was ever in time to lengthen it. *Fixed:* a
      timed-out probe stays matchable until `10 * min(1 s, timeout)` after it
      was sent, and while it waits for another try. A late reply sets the
      port's state, counts for the timeout and the windows as one in time
      does, and calls off the next try if that has not gone. A later try
      that has gone is still waited for, and its reply changes the state only
      where 7.94's would (`ultrascan_port_pspec_update`, `:1859-1899`). A last
      try is given up a wait after it times out, not at once (`:2646-2652`).
      Late answers to timing pings count too. All the raw scans share this, IPv6
      ones included. A finished host's probes stay matchable to the scan's
      end, where 7.94 keeps them 120 s; one out of time has its dropped. *Measured* with
      `tests/differential/m4/slow_host.py`, thirteen scans (`-sS`, `-sA`,
      `-sF`, `-sU`, `-T3` to `-T5`, `--max-retries 0`, `--open`,
      `--scan-delay`) of an IPv4 host whose answers take up to 1.5 s: every
      port's state and reason the same as 7.94's, where the build before
      found none of the ports that took longer than the first timeout. 20000
      ports, 1 in 1000 or 1 in 2 answering, take as long as before.
- [x] `synscan-bpf-self-probe-filter` (`sys::synscan` + `core::synscan`): on loopback
      the scanner sees its **own** outgoing SYNs. nmap drops them with an ipid
      self-probe guard (`scan_engine_raw.cc:1675`); this port instead scopes the pcap
      BPF filter to `tcp and dst portrange base..base+max_tryno` — a reply's destination
      is our encoded source port (in range), our own probe's destination is the scanned
      service port (out of range) — so self-probes never reach the matcher. Behavioral
      shape, not output: replies delivered are identical.
- [x] ~~`synscan-single-host-first-slice`~~ — **resolved**: `-sS` runs on the shared
      multi-host group engine (`sys::group::SynKind`), driving a whole host group through
      one capture demultiplexed by source address, as nmap's `ultra_scan` does.

  Inherits `build-explicit-fields-no-magic` (the driver passes `window=1024` and the
  encoded `seq` explicitly, since `build_tcp_raw` carries no magic defaults) and
  `ipv6-raw-port-scans-unported` (the IPv6 receive path is in, since IPv6 scans step
  a; the IPv6 SYN scan awaits its matchers and driver).

- [x] `route-minimal-onlink-then-gateway` (`sys::route::choose_route`, minimal port of
      `nmap_route_dst`): source/interface selection tries loopback → one of the host's
      own addresses → an interface whose subnet contains the target → the first up
      interface with a default gateway, rather than a full longest-prefix routing-table
      lookup. Correct for the common single-subnet / default-route host; a full route
      table read is a later refinement. The own-address rule is `route_dst`'s and came
      in FreeBSD step d: such a target goes over the loopback with itself as the
      source, since the kernel delivers the probe and the reply there. Before it, a raw
      scan of the host's own address captured on that address's interface, saw no
      reply, and reported every port filtered, on Linux as on FreeBSD; `-O` also
      reported one hop where the C, by `islocalhost`, reports 0
      (`route::is_localhost`). IPv6 has the same rule since FreeBSD step e
      (`choose_route6`, `route::is_localhost6`). Whether the
      capture carries a link header is its datalink's to say (FreeBSD step c).
- [x] `route6-explicit-source-scope-selection` (`sys::route::choose_route6`, the IPv6
      counterpart of the entry above): nmap picks the source address by reading the OS
      route table, where each matched route already carries its own device address — so
      scope pairing falls out for free. This port selects the source itself, which means
      it must classify scope **explicitly**: a link-local destination is answered from a
      link-local source and a global destination from a global one, rather than from
      whatever address happens to sit first on the egress interface (an interface
      normally holds both). Two consequences worth recording. First, a link-local target
      matching no configured prefix yields **no route at all** rather than falling
      through to the default gateway — a link-local destination is unreachable through a
      router by definition, and pairing it with a global source would emit a packet that
      cannot be answered. Second, unique-local (`fc00::/7`) is classified `Global`,
      because it is routed like one. The whole decision is a pure function of the
      interface table (`choose_route6`), so it is tested against synthetic topologies
      instead of against whatever the CI host is configured with. `Route6` additionally
      reports the **next hop** and the source MAC, which the IPv4 `Route` does not need:
      the IPv6 send path is layer 2, so the driver frames its own Ethernet header.
      *(Introduced at M5 `sys::route` for item 12b-ii-b-2.)*
- [x] `raw-scan-pcap-feature-gated-fallback` (`cli`): `-sS` needs the `pcap` capture
      backend (a build-time libpcap/Npcap dependency) and `CAP_NET_RAW`. When the build
      lacks `pcap`, or the process lacks privilege, the CLI **prints a notice and falls
      back to the connect scan** rather than failing — the "degrade gracefully, never
      hard-fail" posture from the plan. nmap similarly needs libpcap and root for `-sS`.
      A capture that fails once the scan is under way is not a setup failure: the run
      ends, as 7.94's does (`ndp-exchange-bounded-and-fails-loudly`).
      Since M7 cutover step b the fallback is decided per host group and then
      kept: a setup failure in one group (an interface that will not open, a
      framing the sender lacks) makes that group and every later one a connect
      scan, while the groups before stayed raw. So one report can hold hosts
      scanned both ways (`syn-ack` beside `conn-refused`) under a single
      "falling back" notice that does not say which. Before the step the run was
      one scan and fell back whole. By reading; this host's interfaces all open.

## Milestone 4 — UDP scan driver (`-sU`)

- [x] ~~`udpscan-empty-payload`~~ — **resolved**: `core::payload` supplies nmap's
      protocol-specific UDP payloads (see the payload section below), so an open UDP port
      running a real service now resolves to `open` rather than `open|filtered`. Ports
      with no registered payload still get a bare datagram, as in the C.
- [x] `udpscan-icmp-embedded-match` (`core::udpscan`): the UDP matcher parses the
      **IPv4/UDP packet quoted inside an ICMP error** to tie a port-unreachable (→
      closed) or other unreachable/time-exceeded (→ filtered) back to the probe it
      answers — the embedded-probe match `synscan` deferred (`synscan-icmp-match-deferred`).
      Bounds-checked and fuzzed (the nested parse is a second untrusted-input surface).
      Generalized to TCP and shared with the SYN and flag scans in the ICMP back-fill
      section below (`core::icmp_quote`).
- [x] ~~`udpscan-single-host-first-slice`~~ — **resolved**: `-sU` now runs on the shared
      multi-host group engine (`sys::group::UdpKind`), so the single-host limit is gone.
- [x] `udpscan-icmp-attributed-to-quoted-destination` (`core::udpscan`): an ICMP error is
      attributed to the **destination of the probe it quotes** — the host we scanned —
      rather than to whichever address sent the ICMP, which is legitimately an
      intermediate router. `from_target` (the test that promotes a port-unreachable from
      *filtered* to *closed*) is correspondingly "the sender is the host the quoted probe
      was addressed to", computed from the packet alone. This makes the matcher a pure
      function of the frame — no ambient target to pass in, which is what lets one matcher
      serve a whole host group.

      **Structural only — this matches the C.** An earlier revision of this entry claimed
      the rule was *stricter* than the C; that was wrong, and is corrected here.
      `scan_engine_raw.cc` looks the host up by `encaps_hdr.dst` (the quoted destination)
      and then computes `from_target` against the outer ICMP source, which is exactly the
      rule above. No behavioral divergence.
- [x] `udpscan-tcp-port-list` (`cli`) — **a port defect, from M4; found in the
      M6.6 cleanup and fixed there.**
      - **In C.** A scan takes its own protocol's ports: `-sU` scans the
        `U:` (or unprefixed) ports of `-p`, and `--top-ports`, `--port-ratio`
        and `-F` rank `nmap-services` by UDP frequency (`gettoppts`).
      - **Was here.** `select_ports` read the TCP list and the TCP ranking for
        every scan. So `-sU` with no `-p` probed the top 1,000 *TCP* ports over
        UDP (7.94's top three UDP ports are 137, 161 and 631; TCP's are 80, 23
        and 443), `-sU -p T:80` probed UDP port 80, and `-sU -p U:53` probed
        nothing.
      - **Fix.** The list and the ranking follow the scan's protocol. Pinned
        by `udp_top_ports_match_c_nmap` against 7.94's `-sU --top-ports N`
        (`tests/differential/m7/topports/udp-top-*.txt`).
      - Alongside it, nmap's port-list warnings, which the port never gave:
        a `-p` prefix whose scan type was not requested (`nmap.cc:1596-1618`)
        and a requested scan type left with no ports (`nmap.cc:1711-1716`),
        to standard error and the top of the `-oN` file, as 7.94 writes them
        (`port_list_warnings_match_c`).

## Milestone 4 — TCP flag scans (`-sA`/`-sW`/`-sM`/`-sF`/`-sN`/`-sX`)

One generalized `core::flagscan` + `sys::flagscan`, parametrized by
`classify::ScanType`, covers all six stateless flag scans (the C spreads them across
`scan_engine_raw.cc`). The port-state decisions are the already-ledgered
`core::classify` behavior; these entries cover the shared driver's choices.

- [x] `flagscan-match-on-port-not-sequence` (`core::flagscan`): a flag-scan reply is an
      RST that (per RFC 793) takes its sequence from our *ack* field and carries no ack
      of its own, so — unlike a SYN/ACK — it cannot reflect our sequence. The matcher
      keys purely on the reply's destination port (= our per-attempt encoded source
      port); the pcap BPF filter scopes capture to that range, excluding our own
      outgoing probes. No behavioral divergence; a structural note on how matching
      differs from the SYN scan.
- [x] ~~`flagscan-icmp-match-deferred`~~ — **resolved**: all six flag scans match ICMP
      errors through the shared `match_tcp_icmp_error`. This matters most for
      `-sF`/`-sN`/`-sX`/`-sM`, whose no-response default is `open|filtered`: only the ICMP
      error can tell those apart from *filtered*. See the ICMP back-fill section below.
- [x] ~~`flagscan-single-host-first-slice`~~ — **resolved**: all six flag scans now run on
      the shared multi-host group engine (`sys::group::FlagKind`).

## Milestone 4 — multi-host group scan engine

- [x] `group-scan-shared-capture-demux-by-src` (`sys::group`): a whole host group is
      scanned through **one** raw sender + **one** pcap capture (nmap's `ultra_scan`
      host-group model), with a per-host `HostScheduler` and a `GroupScheduler` bounding
      total probes in flight. A captured reply is routed to the host that sent it by its
      **source IP**, so every host shares one encoded source-port range — the source
      address disambiguates them (`SynReply` now carries `src_ip`). Structural, not an
      output divergence; the per-host verdicts are identical to the single-host path.
- [x] `group-scan-per-route-bucketing` (`sys::group`): the CLI entry point buckets
      targets by egress route (interface + source) and runs one shared-capture group per
      bucket; targets reachable through different interfaces scan as separate groups
      rather than one. Matches nmap's per-interface capture; no output divergence.
- [x] `group-scan-one-engine-for-every-raw-scan` (`sys::group`): every raw scan — `-sS`,
      `-sU`, and the six flag scans — runs on **one** driver loop, with the scan-specific
      parts (probe build, reply match, no-response default, BPF filter) behind the
      `RawScanKind` trait. The three near-identical single-host drivers this replaces are
      deleted rather than left beside it; a single host is simply a group of one. The C
      spreads the equivalent logic across `scan_engine_raw.cc` per technique. Structural:
      one loop to audit, fuzz, and keep correct instead of four that can drift apart.
      Per-scan verdicts are unchanged (the retired drivers' unit tests were ported onto
      the engine, and the privileged on-the-wire differential + loopback e2e gates for
      each scan now exercise it directly).

## Milestone 4 — UDP probe payloads (`payload.cc`)

`payload.cc` has no data file of its own: `init_payloads()` **derives** the payload table
from `nmap-service-probes` — every `Probe UDP` line not flagged `no-payload` contributes
its probe string to each port in its `ports` directive (`probablePorts`, *not*
`sslports`). Our `core::payload` is the same derivation over the already-ported
`core::probedb`, so it introduces no new file format and no new untrusted-input parser.
Over the shipped file both implementations agree on all **33 205** (port, payload) pairs
across **33 110** ports (`payload_corpus.rs`, ground truth from an independent
derivation).

- [x] `payload-cap-warns-not-fatal` (`core::payload`): the C `fatal()`s — killing the
      whole scan — if one port accumulates more than `MAX_PAYLOADS_PER_PORT` (0xff)
      payloads, a limit that exists only because its count/index are `u8`. We keep the
      same ceiling so the payload *sequence* matches, but **truncate and report** the
      port via `capped_ports()` instead of aborting: an over-generous data file should
      cost a little detection depth, not the run. Unreachable with the shipped file
      (max observed is 4); asserted in the corpus gate and exercised by a unit test.
- [x] `payload-missing-db-degrades` (`cli`): C nmap `fatal()`s when it cannot load
      `nmap-service-probes`, so a `-sU` scan fails outright on a stripped install. We
      warn and scan with bare datagrams — more ports read `open|filtered`, but the scan
      still runs. Same posture as `-sV` (`probedb-parse-degrade`): an absent *optional*
      data file must not be fatal.
- [x] `payload-one-datagram-per-payload` (`sys::group`): a port with N registered
      payloads sends N datagrams per attempt, all from the same encoded source port —
      matching the C's `for (i < MAX(udp_payload_count(dport), 1))` loop. Because they
      share a source port, a reply cannot be attributed to a particular payload (the C
      notes this too), so the engine keeps **one** outstanding entry per `(port, tryno)`
      and matches replies by port. Consequence, ledgered: the group congestion window
      counts *logical probes*, not datagrams, so a port with several payloads puts more
      bytes on the wire per admitted probe than a SYN scan does. Not an output
      divergence; it makes `-sU` pacing slightly more permissive than the C's
      per-datagram accounting.

## Milestone 4 — ICMP back-fill for the TCP scans (`core::icmp_quote`)

An ICMP destination-unreachable (type 3) or time-exceeded (type 11) quotes the packet
that provoked it, so it can be matched back to the probe it answers. The UDP scan used
this from the start; `core::icmp_quote` generalizes the quote parser to TCP and shares it
with `-sS` and all six flag scans, closing `synscan-icmp-match-deferred` and
`flagscan-icmp-match-deferred`.

It matters most for `-sF`/`-sN`/`-sX`/`-sM`, whose no-response default is `open|filtered`:
without ICMP matching there is no way for those scans to report a port as *filtered* at
all. The three matchers also now carry the **reason** they matched on, so a filtered port
reports the specific code (`host-unreach`, `admin-prohibited`, `time-exceeded`, …) instead
of a generic `no-response`.

- [x] `icmp-quote-requires-our-source` (`core::icmp_quote`, **fixes a gap in our own
      earlier slice**): an ICMP error is only considered when the packet it quotes has
      **our** source address — the C's `if (sockaddr_storage_cmp(USI->SourceSockAddr(),
      &encaps_hdr.src) != 0) continue;`, *"If it didn't come from us, we don't care."* The
      UDP matcher shipped without this check (its port/attempt encoding limited the
      impact, but a crafted error quoting a third party's packet could be accepted). All
      three scans now enforce it, which is why every match context carries `our_ip`.
      Matches the C; no divergence in behavior, a hardening relative to what we shipped.
- [x] `icmp-quote-verifies-our-sequence` (`core::synscan`): for a TCP scan the quote
      contains our original packet, so — unlike a RST, which reflects no sequence of ours
      (`flagscan-match-on-port-not-sequence`) — the encoded sequence *is* present and is
      verified against `seq32_encode(seqmask, tryno)`. Ports the C's
      `ntohl(tcp.th_seq) != probe->tcpseq()` check. This makes a flag scan's ICMP path
      strictly better authenticated than its RST path.
- [x] `icmp-reason-fidelity` (`core::icmp_quote`, `core::model`): ports
      `portreasons.cc: icmp_to_reason`, adding the reasons nmap distinguishes —
      `proto-unreach`, `dest-unreach`, `net-prohibited`, `host-prohibited`,
      `admin-prohibited`, `time-exceeded`. Note codes 9/10/13 are **three different**
      reasons in nmap, not one "admin-prohibited". Previously an ICMP-derived *filtered*
      reported `no-response`, which was inaccurate; UDP's ICMP-filtered ports change
      reason string accordingly (the *state* is unchanged).
- [x] `icmp-bpf-widened-for-tcp-scans` (`sys::group`): the SYN and flag BPF filters now
      also admit `icmp and dst host <us>`. An ICMP error is addressed to our *address* and
      carries no port of ours in its own header, so a purely port-scoped filter dropped it
      at the kernel and the port fell back to the no-response default. Matches the UDP
      filter's existing shape.

## Milestone 5 — OS detection: the `nmap-os-db` expression matcher

`core::osdb::expr` ports `expr_match()` from `osscan.cc` — the matcher every OS
fingerprint attribute goes through. Both of its inputs are attacker-influenced: the
*expression* comes from `nmap-os-db`, which `--osscandb` lets a user point at any file,
and the *value* is derived from packets the scanned host sent back. It is verified
against a verbatim transcription of the C over **23,812** cases (23,200 comparable,
2,047 of them matches) drawn from the grammar's shapes, the shipped 5 MB database, and a
deterministic random cross-product.

### Security fix (C defect closed by the port)

- [x] `osdb-expr-unterminated-nest-no-abort` (`core::osdb::expr`): an expression
      containing `[` with no closing `]` makes the C's `assert(q1)` fire. Measured, not
      inferred — **612 of the 23,812 corpus cases abort the C outright**, which is a
      denial of service reachable from a malformed or hostile `nmap-os-db`. Release
      builds define `NDEBUG`, which compiles the assert out and instead evaluates
      `q1 - nest` and `q1 + 1` with `q1 == NULL` — undefined behavior. In practice the
      resulting `explen` is huge, so `p_end` wraps below `p` and the scan loops run zero
      times; five hand-built variants under ASan returned "no match" without an
      out-of-bounds read, so the observable release-build symptom is a wrong-ish answer
      rather than a crash. The port treats an unterminated `[` as **no match** and
      continues with the remaining alternatives — total on all input, proven by the
      `osdb_expr` fuzz target (3.0M runs) and asserted case-by-case in
      `expr_differential.rs`.

### Faithfully reproduced C quirks (deliberately *not* fixed)

Both look like bugs, but the shipped database was authored against them, so "fixing"
them would mis-match real fingerprints. Reproduced deliberately and pinned by the
differential:

- [x] `osdb-expr-vlen-persists-across-alternatives` (`core::osdb::expr`): the C declares
      `subval` inside the alternation loop (reset per alternative) but `vlen` is the
      function parameter, so stripping leading zeros while testing one alternative
      permanently shortens the value every later alternative sees. Our port keeps `vlen`
      outside the loop for exactly this reason.
- [x] `osdb-expr-nested-run-is-greedy` (`core::osdb::expr`): a `[...]` group is tested
      against the *entire* following hex run, not the minimum needed. Since `B` is a hex
      digit, `M[1-6]ST11` does **not** match `M5B4ST11` — the run is `5B4`.

## Milestone 5 — the `nmap-os-db` parser

`core::osdb::{model,parse}` port `parse_fingerprint_file()` and its helpers from
`osscan.cc`. `--osscandb <file>` makes the 5.1 MB database **attacker-supplyable**, and
it is parsed before any scanning happens — the same threat-model boundary
`nmap-service-probes` has. Verified against the shipped file: **6,108 fingerprints,
7,100 `Class` lines, 6,968 `CPE` lines, 79,404 record test lines, zero warnings**
(`osdb_corpus.rs`), and fuzzed (`osdb_parse`, 2.0M runs).

- [x] `osdb-parse-degrade` (`core::osdb::parse`): **no input aborts the parse.** The C
      `fatal()`s — killing the whole scan — on a second `MatchPoints` block, a
      `MatchPoints` attribute that is not a positive integer, a `Fingerprint` line with
      no terminator or an empty OS name, a `Class` line with fewer than four `|` fields,
      and a `CPE` line with no preceding `Class`. Each becomes a `DbWarning` here and
      parsing continues, so a corrupt or hostile database costs fingerprints rather than
      the run. The same deliberate divergence M1 made for `nmap-services`
      (`services-parse-degrade`) and M3 for `nmap-service-probes`
      (`probedb-parse-degrade`). On the shipped, well-formed file the behavior is
      identical to the C — the corpus gate parses it with zero warnings and the exact
      structural counts — so this is observable only on malformed input.
- [x] `osdb-parse-skips-only-the-bad-line` (`core::osdb::parse`): on a malformed test
      line the C executes `goto top`, abandoning the **rest of the current record** (its
      remaining lines are then reported as stray top-level parse errors, and the partial
      record stays in the database). This port drops just the offending line and keeps
      the record's other tests, which loses less detection capability for the same input.
      Unreachable on the shipped file.

## Milestone 5 — the fingerprint match scorer

`core::osdb::score` ports `AVal_match`, `compare_fingerprints` and `match_fingerprint`
from `osscan.cc`. Both inputs are attacker-influenced: the reference database comes from
`--osscandb`, and the observed fingerprint is assembled from probe responses the target
host chooses freely. Verified against the shipped database with a concrete Linux
observation — a perfect 1.0 on `Linux 3.2 - 4.14` with a coherent ranking behind it —
plus the early-exit invariant checked over all 6,108 records (`osdb_score_corpus.rs`),
and fuzzed (`osdb_score`, 3.5M runs).

- [x] `osdb-score-admits-zero-without-aborting` (`core::osdb::score`): the C inserts a
      new match by scanning its fixed 36-slot array for a slot whose accuracy is
      *strictly less* than the new score, and `fatal()`s — killing the process — if it
      finds none. A record scoring exactly `0.0` finds none, and is admitted whenever the
      threshold is `0.0` (since `0.0 >= 0.0` passes the entrance test). nmap's own callers
      all pass `OSSCAN_GUESS_THRESHOLD` (0.85), so this is not reachable from the C CLI
      today, but it is reachable through the function's own documented interface. This
      port appends instead, which is the same placement without the abort — exercised
      against the real database by `a_zero_threshold_admits_everything_without_aborting`.
- [x] `osdb-score-missing-matchpoints-degrades` (`core::osdb::score`): the C reaches
      `DB->MatchPoints->getTestDef()` with no null check, so scoring against a database
      whose `MatchPoints` block is missing or was rejected is a null-pointer dereference.
      Here an absent block scores as an all-zero weight table: every attribute is worth
      nothing, nothing clears the threshold, and the answer is `NoMatches`. Losing OS
      detection on a broken database is the right failure; crashing mid-scan is not.
- [x] `osdb-score-out-of-range-threshold-clamped` (`core::osdb::score`): the C asserts
      `0 <= threshold <= 1` in `match_fingerprint` but not in `compare_fingerprints`,
      which computes `unsigned long max_mismatch = (1.0 - threshold) * numprints`. A
      threshold above 1 makes that product negative, and converting a negative double to
      an unsigned integer type is undefined behaviour. Both entry points clamp here (and
      map `NaN` to `0.0`), so an out-of-range threshold is merely useless.
- [x] `osdb-score-negative-weights-unrepresentable` (`core::osdb::score`): `AVal_match`
      `fatal()`s on a negative point value. Our match-point weights are `u32`, so a
      negative weight cannot be represented and the check has nothing to catch — the
      parser rejects non-positive-integer point values at the source
      (`osdb-parse-degrade`).
- [x] `osdb-score-early-exit-is-not-a-lower-bound` (`core::osdb::score`): **not a
      divergence — a documented C property this port reproduces exactly**, recorded
      because it is easy to get wrong. `compare_fingerprints` stops once the lost weight
      exceeds `(1 - threshold) * num_points` and returns the partial ratio. That value is
      guaranteed strictly below `threshold`, but it is *not* the record's true accuracy
      and *not* a lower bound on it — abandoning the remaining tests discards their
      mismatches as well as their matches, so the partial ratio can land above the exact
      one (observed on the shipped database: 0.80530 returned where the exact score is
      0.80527). It is therefore only meaningful as "did not clear the bar", and two
      rejected records must never be ranked against each other by it. `match_fingerprint`
      is unaffected: every record it *keeps* was scored without the early exit firing, so
      the reported list is exact. The corpus gate asserts this over all 6,108 records.

## Milestone 5 — MAC vendor lookup

`core::macvendor` ports `MACLookup.cc`. `nmap-mac-prefixes` is loaded from the data-file
search path, so like the other databases it is untrusted-input-shaped. Verified against
the shipped file: **52,085 prefixes (38,930 MA-L + 6,262 MA-M + 6,893 MA-S), zero
warnings**, with every prefix's resolution cross-checked against an oracle built from the
raw text by string operations — including the **410 assignments shadowed by a longer
one** (`macvendor_corpus.rs`) — and fuzzed (`macvendor_parse`, 5.5M runs).

**Since M6.6 step a** the parser reads bytes, as the C does, and is used in production:
`nmapdb.mac2corp` answers scripts from it (Milestone 6.6 step a). What it does with a
line now follows `mac_prefix_init` (`MACLookup.cc:109-165`) in three places it did not:
the vendor ends at its first `\r` anywhere (it used to lose only a trailing one); a NUL
ends the line, as it ends C's string; and `\v`/`\f` count as whitespace after the
prefix. Vendor names are bytes, so `Latin\xe9 Corp` is returned as written. The three
departures below are kept, and since step a **scripts see them** through `mac2corp`; on
the shipped file none of them shows (`m66_nmapdb_golden.txt`: all 52,085 prefixes
resolve as under 7.94).

- [x] `macvendor-parse-degrade` (`core::macvendor`): **one bad line no longer discards the
      rest of the file.** The C prints an error and then `break`s out of its read loop on
      any unparseable line — a wrong digit count, a prefix not followed by whitespace, a
      leading byte that is not a hex digit. Since the loop is abandoned rather than
      continued, a single stray byte near the top of the file silently costs *all*
      remaining vendor entries, degrading MAC attribution across the whole scan with only
      one line of warning. A blank line does it too, since a blank line is "not a hex
      digit". Here each bad line becomes a `MacDbWarning` and parsing continues; blank
      lines are skipped silently, as they carry no information. Same shape as
      `services-parse-degrade`, `probedb-parse-degrade` and `osdb-parse-degrade`. On the
      shipped file the behaviour is identical — it parses with zero warnings. Since M6.6
      step a this reaches scripts through `nmapdb.mac2corp`, and each skipped line is
      reported, as `Parse error on line #N of FILE: REASON. Skipping it.`, where the C
      reports its one bad line with `Parse error on line #N of FILE. Giving up parsing.`
      — **twice** for a prefix of the wrong length or with a NUL in it, from
      `MACLookup.cc:145` and `:150` (measured on 7.94 for 5- and 8-digit prefixes, M6.6
      review), once otherwise.
      **Capped since the M6.6 review** (security D1): step a kept a formatted `String`
      per bad line for the whole run and printed every one, so 20 MiB of `x\n` cost
      1,002 MB peak and 10,485,760 stderr lines, where 7.94 used 17 MB and one line. Now
      a warning is a value (`MacDbProblem`, no allocation), the parser keeps the first
      ten (`KEPT_WARNINGS`) and counts the rest, the warnings are taken out before the
      table is stored, and `nmapdb` prints those ten and then one `... and M more parse
      errors in FILE` line. The same file now peaks at 43 MB (28 MB with the shipped
      files; debug build) and prints 11 lines. Pinned by
      `warnings_past_the_cap_are_counted_not_kept` and
      `a_file_of_bad_lines_is_reported_in_a_dozen_lines`.
- [x] `macvendor-empty-vendor-skipped` (`core::macvendor`): a line holding a valid prefix
      and no vendor name reaches an `assert(*endptr)` in the C. nmap's build never
      defines `NDEBUG` (neither `Makefile.in` nor `configure.ac` does), so the assert is
      live in every standard build. A data file with such a line kills the scan:
      measured on 7.94, SIGABRT, `MACLookup.cc:154: Assertion '*endptr' failed`
      (M6.6 Phase 0). Only an `NDEBUG` build would store an **empty** organisation
      name. Here the line is warned about and skipped, so no address can resolve to a
      blank registrant. Since M6.6 step a this reaches scripts through
      `nmapdb.mac2corp`: a prefix-only line costs that prefix (nil) where 7.94 dies,
      pinned by `a_prefix_only_line_is_skipped_where_7_94_aborts` and
      `mac2corp_looks_up_most_specific_first`.
- [x] `macvendor-no-fgets-truncation` (`core::macvendor`): the C reads lines into a
      128-byte `fgets` buffer, so a longer line is split: the head's vendor is cut at
      the buffer, and the tail is parsed as if it were a new line. Usually the tail
      fails the hex-digit check and (per `macvendor-parse-degrade`) abandons the file,
      but it can parse: the line `080028 ` + `Q`×120 + `ABCDEF Injected` makes 7.94 map
      `ABCDEF` to `Injected` (measured, M6.6 review), where the port gives nil, and
      `080028`'s vendor whole where 7.94 cuts it to 120 bytes. This port reads whole
      lines. The shipped file's longest line is 105 bytes, so the two agree on it
      today; the divergence only shows on a file with a long vendor name. Since M6.6
      step a it reaches scripts through `nmapdb.mac2corp`.
- [x] `macvendor-lookup-order-preserved` (`core::macvendor`): **not a divergence** —
      recorded because it is load-bearing and easy to lose. Prefix keys are tagged with
      their digit count in the high bits exactly as the C's `(len << 36)` does, so the
      three IEEE assignment sizes occupy disjoint key ranges and iterate MA-L, then MA-M,
      then MA-S. `find_prefix` (the `--spoof-mac <vendor>` path) returns the *first*
      match in that order, so the tagging decides which of several matching registrants is
      chosen. Lookup independently tries the most specific block first, so a host inside a
      36-bit assignment is attributed to that registrant rather than to the holder of the
      enclosing 24-bit block.

## Milestone 5 — the IPv4 OS-detection probes

`core::osprobe::build` ports the probe-construction half of `osscan2.cc`. Verified by a
**C-oracle differential**: all 23 packets are decoded by nmap's own
`IPv4Header`/`TCPHeader`/`UDPHeader`/`ICMPv4Header` classes and must project identically
under the Rust parsers, over a projection that includes every field the battery is
defined by — TOS, DF, IP ID, TTL, the exact TCP option bytes, the urgent pointer and the
reserved bits (`osprobe_differential.rs`, oracle mode `osprobe`). Fuzzed
(`osprobe_build`, 2.7M runs).

- [x] `osprobe-missing-port-is-an-error` (`core::osprobe::build`): each of the C's senders
      begins `if (hss->openTCPPort == -1) return;` (or the closed-port equivalent) and
      returns *success*, so the driver cannot distinguish "probe skipped, no suitable
      port" from "probe sent, no reply". Those mean different things to the fingerprint —
      an unanswered probe is evidence about the stack, an unsent one is evidence about
      nothing — and the C's `FingerPrint` records them identically. Here the missing port
      is a typed error (`NoOpenTcpPort`/`NoClosedTcpPort`/`NoClosedUdpPort`) and the
      caller decides.
- [x] `osprobe-index-out-of-range-is-an-error` (`core::osprobe::build`): `sendTSeqProbe`,
      `sendTOpsProbe`, `sendT1_7Probe` and `sendTIcmpProbe` each open with an `assert()`
      on the probe index, aborting the process in a debug build and running off the ends
      of `prbOpts[]`/`prbWindowSz[]` in a release build where the assert is compiled out.
      Every table lookup here is bounds-checked and an out-of-range index returns
      `UnknownProbe`.
- [x] `osprobe-params-are-explicit` (`core::osprobe::build`): the C reads the random
      bases, the target ports and `o.ttl` from global and per-host mutable state at send
      time, so a probe's bytes depend on when it is built. Everything is an input here,
      making construction a pure function — which is what allows the differential above
      to pin every byte, and the fuzz target to assert determinism. A continuation of the
      M4 entry `build-explicit-fields-no-magic`.
- [x] `osprobe-default-ttl-is-random` (`core::osprobe::build`): **this entry said
      that 7.94's OS probes go out with TTL 255; they do not.** `o.ttl` is `-1` without
      `--ttl`, and `build_ip_raw` turns that into a random TTL from 37 to 59
      (`tcpip.cc:532-535`), as *measured* on the wire. The driver draws them
      (`ProbeParams::headers`); see `osscan-probe-ttl-and-ip-id-fixed`.

### Response analysis — the TCP option summary

`core::osprobe::analyze::tcp_option_string` ports `get_tcpopt_string` and its
`tcpopt_tostring` callback, plus the `TCPOptions` walk that drives them. The value it
produces is the `OPS` test's `O1`–`O6` and the `O` attribute of `ECN` and `T1`–`T7`, so it
is matched against every database entry — getting it subtly wrong would not fail loudly,
it would identify the wrong operating system. Verified by a **C-oracle differential** over
**428 cases** (nmap's own `prbOpts[]` blocks, every option kind at valid and short
lengths, the malformed-length rejections, the data-offset clamp, and seeded
randomly-assembled well-formed sequences): **236 summaries and 192 rejections, all
matching**, against `tcpopt_string_ctx`/`tcpopt_tostring` copied verbatim into the oracle.
Fuzzed (`osprobe_tcpopt`, 87.8M runs).

- [x] `tcpopt-no-silent-truncation` (`core::osprobe::analyze`): the C writes the summary
      into a caller-supplied fixed buffer, checking for room before each write. When the
      room runs out its callback returns `false`, which **stops the option walk** — but
      `TCPOptions::foreachOpt` treats a `false` callback return as normal termination and
      returns `true`, and `valid` is never cleared, so `get_tcpopt_string` returns a
      **silently truncated** summary instead of the `-1` its own comment claims ("2. The
      option string is too long"). Worse, the truncation can land mid-option: the MSS case
      emits `'M'` *before* checking room for its four hex digits, so the result can end in
      a bare `M`. A truncated summary is not a noticed parse failure — it is a different
      fingerprint, matched against the database as if it were real. Building a `String`
      removes the failure mode by construction: there is no buffer to overrun, and the
      output is bounded anyway because options are capped at 40 bytes.
- [x] `tcpopt-eol-does-not-terminate` (`core::osprobe::analyze`): **not a divergence** —
      recorded because it looks like a bug and must not be "fixed". RFC 793 makes the
      end-of-list option terminate the option block, but the C emits `L` and **keeps
      walking**, so padding and any options after an EOL still contribute to the summary.
      Every fingerprint in the shipped `nmap-os-db` was generated with this behaviour, so
      correcting it would silently invalidate the database. Pinned by
      `end_of_list_does_not_stop_the_walk` and by the corpus cases in section 6 of
      `gen_tcpopt_cases.py`.

### Response analysis — the `SEQ` test

`core::osprobe::seq` ports `makeTSeqFP`: the ISN-predictability analysis (`SP`, `GCD`,
`ISR`), the three IP-ID classifications plus the shared-counter test (`TI`, `CI`, `II`,
`SS`), and the TCP-timestamp frequency buckets (`TS`). Verified by a **C-oracle
differential over 354 cases** whose oracle carries `gcd_n_uint`, the ISN rate/standard-
deviation block and the `TS` bucketing copied **verbatim** from `osscan2.cc` — 143 ISN
analyses and 215 timestamp analyses, all matching. IP-ID classification is covered by
`core::ipid`'s own M4 differential. Fuzzed (`osprobe_seq`, 10.4M runs).

- [x] `seq-isr-no-negative-cast` (`core::osprobe::seq`): the C computes the ISN rate as
      `seq_rate = log(rate)/log(2.0); (unsigned int)(seq_rate * 8 + 0.5)`. When the
      counter advances slower than once per second the logarithm is **negative**, and
      converting a negative `double` to an unsigned integer type is **undefined
      behaviour**; a zero rate makes it `-inf`, which is worse. In practice it wraps: the
      committed golden records `ISR=FFFFFFA2` for probes an hour apart with a one-step
      advance, i.e. a nonsense "4.29 billion" rate fed straight into fingerprint
      matching. This port saturates to `0`. **Reachable, not theoretical** — the
      differential corpus hits it, and the test asserts both that our value is `0` and
      that every other attribute on those lines still agrees exactly, so the divergence
      stays exactly this wide.
- [x] `seq-ss-divisor-guarded` (`core::osprobe::seq`): the shared-counter test divides by
      `good_tcp_ipid_num - 1`. That is only safe because the enclosing branch requires an
      incremental classification, which requires three samples — a coupling across ~60
      lines and two functions. The divisor is checked directly here instead of resting on
      it.
- [x] `seq-isn-zero-is-a-real-sample` (`core::osprobe::seq`): the C stores replies in an
      array where `seqs[i] == 0` means "no reply", so a host whose ISN is genuinely zero
      has that sample silently dropped from the ISN analysis — changing `GCD`, `SP` and
      `ISR`, and the response count with them. Replies are `Option`-shaped here, so
      absence and a zero ISN are distinct. Observable only against a host that returns
      ISN 0, which is a 1-in-2^32 accident per probe.
- [x] `seq-gcd-divide-only-when-large` (`core::osprobe::seq`): **not a divergence** —
      recorded because it looks like a bug and is easy to "simplify" away. The rate
      standard deviation is divided by the GCD **only when the GCD exceeds 9**. The C's
      own comment explains why: dividing always would produce an artificially low value
      "about 1/32 of the time if the responses all happen to be even", while never
      dividing would make a stack that deliberately steps by 64,000 look wildly
      unpredictable. `SP` is therefore not a pure function of the rate ratios, and the
      unit test `the_gcd_is_divided_out_only_when_it_is_large` pins both sides.

### Response analysis — per-reply TCP attributes

`core::osprobe::tcpreply` ports `processT1_7Resp`, `processTEcnResp`, `processTOpsResp`,
`processTWinResp` and the `T`/`TG` post-pass from `makeFP`. Fuzzed
(`osprobe_tcpreply`, 2.6M runs).

- [x] `tcpreply-t-and-tg-are-exclusive` (`core::osprobe::tcpreply`): **not a divergence** —
      recorded because the two-stage handling is easy to miss and silently wrong if you
      do. Per-reply extraction stores the **observed** TTL in `T`, which is *not* what the
      database holds. A post-pass then resolves it exactly one of two ways: with a known
      hop distance (from the `U1` probe's ICMP quote) `T` becomes
      `observed + distance - 1`, the reconstructed initial TTL; without one, `TG` gets the
      rounded guess (32/64/128/255) and **`T` is deleted**, because an uncorrected
      observed TTL would match entries for a completely different initial value. Porting
      only the extraction would leave every test carrying a raw observed TTL that
      essentially never matches. The fuzz target asserts the two stay mutually exclusive
      for every distance.
- [x] `tcpreply-empty-option-value-is-not-absent` (`core::osprobe::tcpreply`): where the
      option block cannot be summarised, the C sets the `O` attribute to the **empty
      string** rather than leaving it unset. The distinction is load-bearing for the
      scorer: an unset attribute is skipped (neither match nor mismatch), while an empty
      one is matched against the database's `O=` and can agree with it. Reproduced.
- [x] `tcpreply-flag-order-is-a-wire-contract` (`core::osprobe::tcpreply`): the `F`
      attribute lists flags in the fixed order `E U A P R S F`, which is not bit order.
      A different order would never match any database entry. Pinned by
      `flags_are_listed_in_the_c_order_not_bit_order`.
- [x] `tcpreply-zero-distance-does-not-underflow` (`core::osprobe::tcpreply`): the C
      computes `ttl + hss->distance - 1` where `distance` is an `int` the caller is
      trusted to have set above zero. The subtraction saturates here rather than resting
      on that.

### Response analysis — the `U1` and `IE` ICMP replies

`core::osprobe::icmpreply` ports `processTUdpResp` (the `U1` test) and `processTIcmpResp`
(the `IE` test). The `U1` quote is our own packet echoed back by the target, so it is
fully attacker-shaped; the C walks it with `memcpy` after two length checks, while this
port slices it defensively and returns `None` on any malformed quote. Fuzzed
(`osprobe_icmpreply`, 12M runs).

- [x] `u1-quote-parsed-defensively` (`core::osprobe::icmpreply`): the C dispatches into
      `processTUdpResp` after `assert`ing the ICMP type/code, then reads the quoted IP and
      UDP headers with `memcpy` guarded only by `icmplen < 8 + 20 + 8` and
      `ip2hlen < 20 || icmplen < 8 + ip2hlen + 8`. Those cover the fixed-size reads, but
      the port additionally bounds every field access, so a quote that passes the length
      gates but is internally inconsistent still cannot read out of range — it yields
      `None`. On a well-formed quote the two agree.
- [x] `u1-distance-never-negative` (`core::osprobe::icmpreply`): the hop count is
      `udpttl - quoted_ttl + 1`, computed as a C `int`. The quoted TTL is attacker-chosen,
      so a value above the TTL we sent drives the count negative — and that number then
      flows into **every** test through `finalize_ttl` (`T = observed + distance - 1`),
      corrupting the whole fingerprint from one hostile byte. Here an out-of-range count
      yields `None` (distance unknown), so the affected tests fall back to the `TG` guess
      rather than to a garbage reconstructed TTL. Reachable and covered by
      `a_lying_ttl_yields_no_distance_rather_than_a_negative_one`.
- [x] `u1-ruck-compares-the-sent-checksum` (`core::osprobe::icmpreply`): **not a
      divergence — a faithfulness note.** `RUCK` compares the quoted UDP checksum against
      the exact value the sender placed on the probe (threaded through `U1Sent`), as the C
      does (`udp.uh_sum == hss->upi.udpck`). Recomputing the "expected" checksum from the
      quote instead — an easy shortcut — would wrongly report `G` for a target that
      altered the datagram *and* recomputed a fresh valid checksum; comparing against the
      original value catches it, matching the C exactly.

### Assembling the observed fingerprint (`makeFP`) and rendering it

`core::osprobe::assemble` ports `makeFP`: it runs the three aggregate analyses, collects
the per-reply tests, defaults unanswered probes to `R=N`, and resolves every test's
`T`/`TG` once the `U1` quote has yielded the hop count. `FingerPrint::render_tests` ports
`fp2ascii`/`test2str`, the text nmap prints for an unrecognised host and asks users to
submit. Gated by a corpus test that renders **every one of the ~6,100 shipped
fingerprints** and parses the result back for an exact match, an end-to-end test that
assembles a synthesised Linux host and confirms it is identified as Linux against the real
database at nmap's own guess threshold, and fuzzing (`osprobe_assemble`).

- [x] `fp-render-no-truncation` (`core::osdb::model`): `fp2ascii` renders into a
      **2048-byte `static` buffer** and silently `break`s out of its loop when the buffer
      fills, returning a truncated fingerprint with no indication that anything was lost.
      That output is exactly what users are asked to paste into a submission, so a
      truncated one is a corrupt submission — and `static` also makes the function
      non-reentrant. This port returns an owned `String` that always contains the whole
      fingerprint. Round-tripped against every shipped record.
- [x] `fp-render-is-canonical` (`core::osdb::model`): tests are emitted in `TestID` order
      regardless of the order they were collected in, so two runs that observed the same
      things render byte-identical text. The C relies on `FP->tests[]` being index-ordered
      by construction; making the order explicit here means a future caller that appends
      tests out of order cannot silently change what gets submitted.
- [x] `fp-silence-only-for-probes-we-sent` (`core::osprobe::assemble`): **faithfulness
      note, and the subtlest part of `makeFP`.** An unanswered probe is recorded as `R=N`
      — silence is evidence — but only when the probe was actually sendable: `ECN`/`T1`–
      `T4` need an open TCP port and `T5`–`T7` a closed one (the C's index-range guards).
      With no such port the test is left **absent** instead. Recording `R=N` for a probe
      that was never sent would tell the database the host declined to answer something we
      never asked, shifting the match away from the correct OS. Covered by
      `silence_is_recorded_only_for_probes_we_could_send` and asserted over all inputs by
      the fuzz target.
- [x] `fp-ttl-resolved-once-per-test` (`core::osprobe::assemble`): the `T`/`TG` post-pass
      runs exactly once per test, after `U1` has been extracted, and the two attributes
      remain mutually exclusive — a test carrying both would be scored twice for one
      observation. The C achieves this ordering implicitly (reply processing sets
      `hss->distance` before `makeFP` runs); here `U1` is extracted in the first pass and
      applied in a second, so the dependency is explicit rather than incidental.

### Scan policy and `-O` reporting

`core::osscan` ports the pure half of `os_scan_ipv4` (`endRound`'s completion test and
distance ladder, `findBestFPs`), `OmitSubmissionFP`, and `printosscanoutput`'s plain-text
output. None of it touches a socket, so all of it is unit- and Miri-testable and directly
fuzzable — which matters because two of its inputs are attacker-influenced: OS names and
accuracies come from the reference database (`--osscandb` makes that attacker-supplyable),
and the sequence samples come off the wire from the target. Fuzzed (`osscan_policy`).

- [x] `osscan-output-no-fatal-on-long-list` (`core::osscan`): `printosscanoutput` formats
      the observed sequence numbers, IP IDs and timestamps into a fixed **512-byte** buffer
      and calls **`fatal("STRANGE ERROR #3877")`** — aborting the entire scan and losing
      every result for every host — if a list would overflow. Three call sites do this
      (`#3876`, `#3877`, `#3878`). The sample counts come from the target, so this is a
      remote input deciding whether the scan survives. Here the lists are grown `String`s,
      which cannot overflow, so the abort has no counterpart.
- [x] `osscan-negative-distance-unrepresentable` (`core::osscan`): `OmitSubmissionFP`
      carries a `distance < -1` branch whose comment reads "This can happen if the TTL in
      the response to the UDP probe is somehow greater than the TTL in the probe itself" —
      the C detecting, after the fact, exactly the hostile-quote case that
      `u1-distance-never-negative` rejects at the source. Our hop count is an unsigned
      `Option<u8>`, so that state is unrepresentable and the branch has no counterpart: the
      bug is excluded by the type rather than screened for downstream.
- [x] `osscan-unfit-fingerprint-is-never-offered` (`core::osscan`): **faithfulness note,
      and the invariant the fuzz target exists to protect.** When `submission_reason`
      judges the observation untrustworthy — bad timing, missing ports, too many hops —
      the fingerprint is never printed with a submission request. Submitting a fingerprint
      taken under bad conditions would poison the shared database for every nmap user, so
      "we could not measure this properly" must never render as "please send this in".
- [x] `osscan-no-static-reason-buffer` (`core::osscan`): `OmitSubmissionFP` returns a
      pointer into a `static char reason[128]`, so the string is overwritten by the next
      call and the function is not reentrant — the same shape as `fp2ascii`'s static
      buffer. This returns an owned `Option<String>`.

### The privileged OS-detection driver (`sys::osscan`) and reply demultiplexing

`core::osprobe::demux` attributes a captured frame to the probe that provoked it, and
`sys::osscan` sends the battery and collects the replies. The driver contains **no
`unsafe`** — the raw socket and capture handles are already safe abstractions from M4 —
so the whole path is testable with a mock sender and a scripted packet source, no
privilege required.

- [x] `osscan-demux-identity-not-proximity` (`core::osprobe::demux`): every probe is
      identified by something it actually put on the wire — TCP probes by the distinct
      **source** port each used (so a reply's destination port names the probe), the two
      `IE` probes by their ICMP identifier and sequence, and `U1` by the UDP source port
      **quoted back inside** the ICMP error. Nothing is matched by arrival order or
      proximity. This matters more than dropping a reply would: an attribute recorded
      against the wrong test yields a well-formed fingerprint that matches the wrong OS.
      Frames whose source address is not the host we probed are rejected outright.
- [x] `osscan-seq-pacing-is-a-correctness-constraint` (`sys::osscan`): the six `SEQ`
      probes are sent no faster than one per 100 ms (`OS_SEQ_PROBE_DELAY`), because
      `makeTSeqFP` derives the ISN rate and timestamp frequency from the **actual** send
      times. This is why the M4 group engine's `RawScanKind` is not used: that engine is
      port-keyed (its scheduler walks a port list and yields `(port, tryno)` pairs
      resolving to per-port states) and its congestion window exists to send as fast as
      the network allows — which here would corrupt the fingerprint rather than merely
      finish sooner. The driver reuses the layer below it (`AsyncCapture`, `RawSender`,
      the timeout math) with its own schedule. Covered by
      `the_seq_probes_are_paced_not_blasted`.
- [x] `osscan-first-reply-wins` (`sys::osscan`): a duplicate or retransmitted reply never
      replaces the first one recorded for a probe. The timing analysis was measured
      against the first sample, so letting a later copy overwrite it would silently
      decouple the recorded attributes from the send times they are divided by.
- [x] `osscan-unsent-is-not-unanswered` (`sys::osscan`): probes that could not be built
      (no open TCP port, no closed port) are recorded as **unsent** rather than being
      allowed to look like silence. The C's senders `return` early in that case, so its
      driver cannot tell the two apart — and they mean different things to the
      fingerprint, which is exactly what `fp-silence-only-for-probes-we-sent` turns on.
- [x] `osscan-cli-says-why-it-cannot-run` (`cli`): `-O` without a `--features pcap` build
      and raw-socket privilege reports that plainly, and flags a host lacking an open or
      closed TCP port, instead of printing nothing. Silence would leave the user unable to
      distinguish "unidentifiable host" from "this build cannot do OS detection".

### Completing `-O`: rounds, port selection, and the on-wire differential

`core::osscan::select_probe_ports` picks the ports the battery needs,
`sys::osscan::scan_host_rounds` drives the retry loop through the already-ported policy,
and `cli` renders the result. Gated by **the first on-wire differential in M5**
(`tests/differential/m5/run_os_differential.sh`): C nmap and nmap-rs fingerprint the same
loopback host and all thirteen tests must agree, after stripping only the fields that are
legitimately run-to-run variable.

- [x] `osscan-guessed-closed-port-is-recorded` (`core::osscan`): with no closed port
      observed, the C invents one — `(get_random_uint() % 14781) + 30000` — and assumes it
      is closed. If that assumption is wrong the resulting `T5`–`T7`/`U1` evidence is
      meaningless, but the C keeps no record that it guessed, so nothing downstream can
      weigh it. This port returns `closed_tcp_guessed`/`closed_udp_guessed` alongside the
      choice, and the CLI feeds them into `submission_reason`.
- [x] `osscan-u1-reply-proves-the-port-closed` (`cli`): **faithfulness note.** A guessed
      UDP port that answers with an ICMP port-unreachable is thereby *proven* closed, so
      it stops counting against submission. This is what the C does in `processTUdpResp`
      (`if (osscan_closedudpport == -1) osscan_closedudpport = upi.dport`). An earlier
      draft of this port treated any guessed port as permanently unproven, which wrongly
      suppressed submission for exactly the runs that worked; the C's behaviour is the
      correct one and is reproduced.
- [x] `osscan-port-zero-avoided` (`core::osscan`): **faithfulness note.** Port 0 is skipped
      when any alternative exists, as the C does. A probe to port 0 is not a normal
      conversation and stacks answer it inconsistently — choosing it would record an
      artefact of our own selection as the target's behaviour. When port 0 is genuinely
      the only candidate it is still used rather than guessing.
- [x] `osscan-debug-always-shows-the-fingerprint` (`core::osscan`, `cli`): `-d`/`-vv`
      prints the raw observed fingerprint in **every** branch, as the C does — it gates
      each `write_merged_fpr` call on `suggest_submission || o.debugging || o.verbose > 1`,
      *including* the perfect-match branch. Asking to see the observation is a different
      request from being invited to submit it, and that holds whether or not the host was
      identified. This is also what makes the on-wire differential meaningful: without it,
      either tool may withhold its fingerprint and two withheld fingerprints would "agree"
      vacuously. A first draft covered only the branches that judge the run *unfit*, so
      `-d` silently printed nothing whenever the host was actually identified — the case
      the differential has the most to compare. Caught by that gate in CI.
- [x] `osscan-seq-pacing-measured-from-the-last-send` (`sys::osscan`): the wait before each
      `SEQ` probe runs until `last_sent + 100 ms`, not for a flat 100 ms after the
      preceding work. The C gates on exactly this (`hostSeqSendOK` compares
      `now - lastProbeSent` against the delay). Sleeping a flat interval and *then*
      draining the capture makes every gap overshoot, inflating `timingRatio` — and a
      ratio above 1.4 makes the scan reject its own fingerprint as untrustworthy. The
      first draft of this port had that bug and rejected its own results intermittently.
- [x] `osscan-ipid-sample-presence-is-not-comparable` (differential harness): the
      *values* of `SEQ`'s `TI`/`CI`/`II` are properties of the target's IP-ID counters and
      are compared strictly. Their *presence* is not comparable between the two tools.
      Each needs at least two usable samples, and C nmap discards the sample from any
      probe it retransmitted (`osscan2.cc`: "Retransmitted ipid is useless"), so under
      packet loss it emits fewer of these than a clean run. This port sends the battery
      again per round rather than retransmitting individual probes, so its samples always
      come from first transmissions. Comparing presence would diff the two tools' luck
      rather than their fidelity — the CI runner produced exactly that, with C nmap
      omitting `II` after an `IE` retransmission while this port emitted `II=I`. The
      harness therefore skips an attribute only one side sampled, and still fails on any
      value both sides have and disagree on.
- [x] `osscan-output-follows-the-port-table` (`cli`): the OS block is rendered into a
      string and printed after the scan report rather than as it is computed, matching
      nmap's ordering. Printing during detection put the OS lines *before* the port table
      they describe.

## Milestone 5 — IPv6 OS detection: the classifier model

IPv6 detection does not match expressions against a database. nmap ships a **trained
logistic-regression model** — 101 OS classes over a 695-element feature vector — and
classifies observations against it. `core::fpmodel` ports that.

Gated by a differential that links **liblinear's own `predict_values`, verbatim, against
nmap's real model tables** and requires **bit-exact** agreement across 124 feature vectors
(695 scaled values + 101 decision values + 101 novelty distances each — ~111,000 `f64`
comparisons at zero tolerance). Exactness is the point: the accept rule downstream turns
on whether one class scores within 90% of the best, so an error in the last few bits can
change which OS is reported. Verified to catch a transposed weight layout, a wrong default
variance, and a wrong scaling formula.

- [x] `fp6-no-liblinear` (`core::fpmodel`): the C delegates prediction to **liblinear**, a
      bundled third-party C++ library, and compiles in a 2.8 MB generated model file. The
      only prediction entry point nmap uses is `predict_values`, and for this model — 
      linear, negative `bias` so no bias column, solver type 0 — that reduces to a dot
      product. Porting it directly removes the entire library from the trust boundary. The
      model *data* is copied verbatim into a little-endian `f64` blob
      (`tools/extract_fpmodel.py`), so predictions are bit-identical.
- [x] `fp6-scale-preserves-the-absent-sentinel` (`core::fpmodel`): **faithfulness fix, and
      a lesson about oracles.** nmap's `apply_scale` skips any negative value
      (`if (val < 0) continue;`), because `-1` is the "attribute absent" sentinel that
      `vectorize` initialises every feature to and leaves wherever a probe went unanswered
      or an option was missing. Scaling it would map "no data" onto an arbitrary in-range
      number the model reads as evidence — and since most real scans leave some probes
      unanswered, that corrupts nearly every classification rather than an edge case.
      The first version of this port scaled negatives, **and the differential did not
      catch it**: the oracle's copy of `apply_scale` was hand-written without the guard
      while its comment claimed to be verbatim, so the gate compared the port against a
      restatement of the C rather than against the C. Both are now fixed, and the corrected
      oracle rejects the old behaviour on the first case. The lesson generalises: a
      function an oracle claims to copy verbatim must actually be copied, not retyped.
- [x] `fp6-nan-score-is-no-evidence` (`core::fpmodel`): **found by fuzzing.** A NaN or
      infinite feature makes a decision value non-finite. The C feeds that into
      `1.0/(1.0+exp(-v))` and then into two places that cannot cope: `label_prob_cmp`
      orders with `>` and `<`, both false for NaN, so it reports "equal" for a NaN against
      everything while other elements keep a strict order — **not a strict weak ordering,
      making the `qsort` call undefined behaviour** — and the value then reaches the user
      as a printed accuracy percentage. Here a non-finite score is treated as *no
      evidence* (probability 0), the sort uses a total order, and a class the model gave
      no answer for can never be promoted. The first draft of this port propagated the NaN
      exactly as the C does; the fuzz target caught it.
- [x] `fp6-novelty-label-bound` (`core::fpmodel`): `novelty_of` guards its label with
      `assert(label < nr_feature)` — the wrong dimension. It then indexes `FPmean[label]`
      and `FPvariance[label]`, which have `nr_class` rows: **695 vs 101**, so labels
      101–694 pass the check and read out of bounds. Under `NDEBUG` the assert is gone
      altogether. Here the label indexes a bounds-checked slice and an out-of-range one
      returns `None`. Not reachable from the C's own call sites today, which pass labels
      below `nr_class` — a latent defect rather than a live one.
- [x] `fp6-model-blob-is-validated` (`core::fpmodel`): the embedded model carries a magic
      and version, and a truncated or degenerate blob is rejected at load. The C's tables
      are plain global arrays whose consistency with `nr_class`/`nr_feature` is assumed;
      a mismatch would read past them silently. Also: `FpModel`'s `Debug` is hand-written
      to print only the shape, because a derived one would dump ~210,000 floats into any
      log line that happened to include the model.
- [x] `fp6-vectorize-preserves-the-absent-sentinel` (`core::fp6`): `vectorize` builds the
      695-element feature vector nmap's model consumes, initialising every feature to the
      `-1` "attribute absent" sentinel and leaving it wherever a probe went unanswered or
      a field was missing — the value `apply_scale` skips (see `fp6-scale-preserves-the-
      absent-sentinel`). The port matches nmap's real `vectorize()` bit-for-bit over 1,500
      generated observations, including its deliberate quirks: `foreachOpt` treats an
      End-of-List option as one byte and keeps walking, and `tcpopt_vectorize` writes an
      option's opcode/length into the vector *before* the 16-option cap, so a 17th TCP
      option overwrites the first option's length slot and the walk then stops. Those are
      reproduced, not "fixed": every index they reach stays inside the vector (worst case
      685 < 695, proved by construction and by fuzzing), and the model was trained against
      vectors built exactly this way, so diverging would only make our classification
      disagree with nmap's. This is faithful reproduction of a benign quirk, distinct from
      the memory-unsafety quirks elsewhere that the port declines to reproduce.
- [x] `fp6-empty-response-no-abort` (`core::fp6`): nmap's `vectorize()` calls
      `PacketParser::split` on every stored response and `assert(pe != NULL)` — a
      zero-length response (which `split` maps to NULL) **aborts the whole scan**. nmap
      never stores one, so the assert is a latent abort on an invariant rather than a live
      bug, but the port removes the abort class entirely: there is no packet to parse, no
      header is found, and the probe's features simply stay at the `-1` sentinel. Strictly
      safer (an unexpected empty capture degrades to "no evidence" instead of killing the
      run) and outside the differential by nature — the C cannot be driven there without
      aborting — so it is pinned by the `a_zero_length_response_degrades_to_sentinel_not_a_panic`
      unit test and by the vectorize fuzz target instead.

## Milestone 5 — IPv6 OS detection: the driver

- [x] `fp6-distance-hoplimit-path-is-dead` (`sys::fpengine`, ports `FPHost6::finish`'s
      distance calculation): nmap computes a hop-limit distance from the `IE2` and `U1`
      responses via `get_encapsulated_hoplimit`, which needs an ICMPv6 **error** quoting an
      inner IPv6 datagram. But `is_response` never attributes an ICMPv6 error to a probe
      (the `dynamic_cast` bug ported as `fp6-match-icmp-error-never-matches`), and a normal
      `IE2` echo reply is informational (no encapsulated packet), so that computation yields
      `-1` on every path. The driver therefore sets the target distance from **locality
      alone** — `0`/localhost, `1`/directly-connected, `None`/remote — which is exactly the
      value nmap ends up with. Reproducing rather than "fixing" keeps the feature vector's
      hop-limit rounding (`vectorize_hlim`'s `DIST_METHOD_*` tolerance) in step with the
      trained model. *(Realized at M5 `sys::fpengine`.)*

## Milestone 5 — IPv6 OS detection: response matching

- [x] `fp6-match-icmp-error-never-matches` (`core::fp6_match`, ports the IPv6 path of
      `PacketParser::is_response`): nmap's `is_response` has extensive code to match an
      ICMPv6 **error** message by the datagram it quotes, but that code **never succeeds**.
      It searches for the quoted transport/ICMP header with
      `dynamic_cast<NetworkLayerElement *>(...)`, and `TCPHeader`/`UDPHeader` derive from
      `TransportLayerElement` while `ICMPv6Header` derives from `ICMPHeader` — none is a
      `NetworkLayerElement`, so the cast yields `NULL` and the function returns `false`. A
      differential against the real `is_response` confirms it: over the whole battery, nmap
      matches **every** direct reply and **not one** ICMPv6 error quote (51 matches / 195
      non-matches, 0 error quotes matched). The port reproduces this — a received ICMPv6
      error is never a match — rather than "fixing" it, for two reasons. First, fidelity:
      the IPv6 `fpmodel` was trained on fingerprints assembled from exactly the responses
      this matcher accepts, so matching an error would attribute a `U1` (or other) response
      nmap never would, desyncing our feature vector and classification from nmap's.
      Second, safety: an off-path attacker can forge an ICMPv6 error far more cheaply than a
      genuine transport reply, so declining to attribute one to a probe denies that
      injection. This is the rare case where reproducing a C bug is *both* the faithful and
      the safer choice. *(Realized at M5 `core::fp6_match`.)*
- [x] `fp6-match-only-battery-sent-types` (`core::fp6_match`): `is_response`'s `sent`
      argument is always a probe this scanner built — one of the `core::build6` battery:
      TCP, UDP, an ICMPv6 echo, or a Neighbor Solicitation. The port handles exactly those
      four sent upper-layer types and returns no-match for any other; a hostile host cannot
      make us *send* a different probe, so the omitted branches are unreachable, and the
      *received* packet is still handled in full generality (parsed totally, every field
      bounds-checked). A narrower, safer surface than porting `is_response`'s full
      sent-side switch (which also covers router advertisements, node-info queries, and a
      dozen other ICMPv6 types the OS battery never emits). *(Realized at M5
      `core::fp6_match`.)*

## Milestone 5 — completing IPv4 `-O`: uptime and sequence reporting

### Structural (no observable divergence)

- [x] `os-report-is-a-rendered-form-snapshot` (`core::osscan::HostOsReport`, carried on
      `model::Host.os`): nmap keeps the OS result as live state on the `Target` and each
      output format reaches into it, converting as it prints — `(int)(accuracy * 100)`
      here, `%.0f` there. This port stores the values **already in the shape they are
      emitted** (whole-percent accuracy, whole-second uptime, pre-formatted boot time),
      so the three renderers do no arithmetic and cannot round differently from each
      other. It also keeps `ScanResults` comparable by value (`Eq`), which the test
      suite relies on. The conversions happen once, at the point the report is built,
      each matching its C counterpart: accuracy **truncates** because the C casts, and
      uptime seconds **round** because the C uses `%.0f` — a distinction easy to lose,
      and one this port got wrong on the first attempt before clippy's truncation lint
      forced the question. *(Introduced at M5 `-O` XML/grepable output.)*
- [x] `seq-value-lists-bounded-by-response-count` (`core::osscan`): the C gates the
      sequence lines and elements on `seq.responses`, and uses that same count as the
      bound when building the `values` lists — its `seqs`/`ipids`/`timestamps` are
      fixed-size arrays, so entries past `responses` are stale and must not print. The
      port's vectors are exact, so the two agree in practice, but the gate and the bound
      are taken from `responses` regardless: nothing in the types guarantees that the
      IP-ID vector and the ISN vector are the same length. Where the C would read past its live entries, `get(..n)` yields the
      whole vector instead. Pinned by the `osscan_policy` fuzz target, which now chooses
      `responses` independently of the vector lengths so it explores counts both shorter
      and longer than what they hold.

### Faithfully reproduced C quirks (deliberately *not* fixed)

- [x] `uptime-implausible-claim-still-dates-a-boot` (`core::osprobe::seq::estimate_uptime`,
      ports the `si.lastboot` derivation at the end of `makeTSeqFP`): a target claiming
      more than **two years** of uptime is disbelieved — the C sets `uptime = 0` — but it
      then assigns `si.lastboot = seq_send_times[0].tv_sec - 0`, i.e. *now*. Since
      `printosscanoutput` prints the line whenever `lastboot` is non-zero, a host that
      claimed seven years is reported as `Uptime guess: 0.000 days` rather than as
      unknown. Reproduced: the rejection is a deliberate anti-lying measure and the
      resulting line is what nmap prints, so suppressing it would diverge from the C on
      an output an operator may be diffing. Worth knowing the clamp is **only reachable
      for slow clocks**: the timestamp is a `u32`, so at 100 Hz the largest expressible
      uptime is `u32::MAX/100` ≈ 1.36 years and at 1000 Hz ≈ 50 days — neither can trip a
      two-year threshold. It fires through the 2 Hz branch (up to ~68 years) and the low
      end of the fallback bucket. *(Realized at M5 `-O` completion.)*
- [x] `uptime-ladder-differs-from-the-ts-attribute-ladder` (`core::osprobe::seq`): the C
      grades `avg_ts_hz` **twice, differently**. The uptime derivation uses strict bounds
      and a `724..1448` bucket (divide by 1000); the `TS` fingerprint attribute uses
      `<=` bounds, a `150..350` bucket, and a base-2 logarithm fallback, with no 1000 Hz
      case at all. They are not a refactoring accident to be unified — the first picks a
      divisor, the second picks a fingerprint value — so both ladders are ported
      separately and verbatim.

### Security / robustness (divergence from the C, deliberately)

- [x] `uptime-boot-time-in-utc` (`core::osscan::format_boot_time`): nmap renders the boot
      time with `ctime`, which is **local** time. This port renders **UTC** and labels it
      `UTC` in the output. Resolving a local timezone correctly needs a tz database and a
      new dependency for a single output line, and a mislabeled local timestamp is worse
      than a labeled UTC one. Where the C's `n_ctime` fails it drops the `(since ...)`
      clause entirely; this port does the same for any epoch outside 1970–2999, so the
      failure path is a shape the C already produces. The formatter is pure and pinned by
      unit tests against `date -u` for the epoch, a leap day, and both range ends.
      *(Introduced at M5 `-O` completion.)*

## Milestone 5 — IPv6 OS detection: neighbor discovery (next-hop resolution)

### Security fixes (C defects closed by the port)

- [x] `ndp-advert-target-read-past-capture` (`core::ndp::parse_neighbor_advertisement`,
      ports `accept_ns` + `read_ns_reply_pcap` in `libnetutil/netutil.cc`): nmap reads
      **up to 20 bytes past the captured packet** when it validates a Neighbor
      Advertisement. `accept_ns()` admits any capture holding
      `offset + IP6_HDR_LEN + ICMPV6_HDR_LEN` (= offset+44) bytes; `read_ns_reply_pcap()`
      then executes
      `memcpy(&senderIP->sin6_addr.s6_addr, &na->icmpv6_target, 16)` reading
      `offset+48 .. offset+64` **unconditionally** — the `head->caplen >= ... +
      sizeof(struct icmpv6_msg_nd)` bounds test that *is* present guards only the option
      fields, and the target `memcpy` sits outside the `if` it protects. Any capture in
      `[offset+44, offset+64)` therefore reads whatever the pcap ring buffer holds next
      (an adjacent packet), and those bytes become the `senderIP` that `doND()` compares
      against the address it solicited, deciding whether to accept the reply. Reachable
      by **any host on the local link**: an unsolicited, truncated ICMPv6 type-136 code-0
      frame is enough, and it need not come from the target, because the address check
      happens *after* the out-of-bounds read. Confirmed under AddressSanitizer against
      nmap's verbatim code — `heap-buffer-overflow ... READ of size 16 ... 4 bytes after
      a 58-byte region` (witness: `tests/differential/m5/oracle/ndp_oob_demo.cc`, built
      by `build_ndp_oracle.sh --demo`). The port bounds every field: a frame too short to
      hold the target is simply not an advertisement. Because the C has no defined
      behavior in that window there is nothing for a differential to compare against, so
      the corpus deliberately stops at its edge and the window is covered instead by
      `ndp::tests::truncated_advertisement_is_never_read_past_the_end`, by
      `ndp_differential::rejects_every_capture_in_the_cs_out_of_bounds_gap`, and by the
      `ndp_advert` fuzz target (26.9M runs clean, seeded with every length across the
      gap). *(Found and fixed at M5 `core::ndp`.)*
- [x] `ndp-advert-accepted-without-link-layer-address` (`core::ndp::resolve_from_frame`;
      on the wire `sys::ndp::answer`, `Rule::DoNd`,
      ports `doND`): nmap accepts a Neighbor Advertisement that carries **no link-layer
      address** and then uses an **uninitialised MAC** as the next hop. The target
      link-layer address option is optional in an advertisement (RFC 4861 §4.4), and
      `read_ns_reply_pcap()` reports its absence through the `has_mac` out-parameter —
      which `doND()` passes in and **never reads** (`bool has_mac;` at
      `netutil.cc:3549`, written at 3505/3509, never tested). On such a reply `doND()`
      still sets `foundit = true`, leaving the caller's `u8 dstmac[6]` untouched, and
      `getNextHopMAC()` proceeds to `mac_cache_set(dstss, dstmac)` — caching
      uninitialised stack bytes as the link-layer destination for every subsequent frame
      to that host. Also reachable by any on-link host, and it silently corrupts the
      next-hop cache rather than failing. The port makes the outcome unrepresentable: the
      MAC is an `Option<[u8; 6]>` carried by value, so "advertisement seen" and "address
      resolved" are distinct results and only the latter can resolve a next hop. Pinned
      by `ndp::tests::advertisement_without_a_link_layer_address_resolves_nothing` and
      gated by the differential, which records the C's own `mac=none` verdict for exactly
      these frames. *(Found and fixed at M5 `core::ndp`.)* Since IPv6 scans step e the
      exchange holds `-6 -O`'s next hop and a scan's gateways to this rule in
      `sys::ndp::answer` (`Rule::DoNd`), pinned by `what_answers_a_solicitation` and
      `a_gateway_needs_its_link_layer_address`. An on-link target is held to the ND
      ping's rule instead (`scan6-nd-ping-decides-on-link-hosts`).
- [x] `ndp-advert-hop-limit-255` (`sys::ndp::answer`): **a hardening, deliberately
      unlike the C.** The port takes a Neighbor Advertisement only with hop limit 255,
      as RFC 4861 §7.1.2 requires, and only when the MAC it gives is unicast. Neither
      7.94's `doND` (`accept_ns`, `netutil.cc:3464`) nor its ND ping (`get_ns_result`,
      `scan_engine_raw.cc:1555`) checks either. In 7.94 that costs little: by default
      it sends its probes through the kernel (`PACKET_SEND_IP_WEAK`, `NmapOps.cc:437`),
      whose own neighbor discovery enforces the rule, so a forged advertisement cannot
      change where they go. The port frames every probe itself, to the MAC it learned
      (`ipv6-send-is-layer-2-only`), so without the check an advertisement forged off
      the link, or forwarded by a router, would choose where all of a group's probes
      go. A compliant neighbor always sends 255, so nothing changes on a real link.
      The cost: such a forgery can make 7.94's ND ping call an absent on-link host up,
      and cannot here. Pinned by `ndp::tests::what_answers_a_solicitation`. *(Found by
      the IPv6 scans step e review and fixed there.)*
- [x] `ndp-exchange-bounded-and-fails-loudly` (`sys::ndp`, both `resolve` and
      `resolve_many`; ports `doND`'s listen loop, `netutil.cc:3612`): two bugs, found
      in review at IPv6 scans step e and fixed there. First, once a deadline had
      passed, every frame that resolved nothing bought another 25 ms, so a steady
      stream of advertisement-shaped frames held the exchange, and the scan, open for
      as long as it lasted. `doND` gives a passed deadline one 25 ms listen and no more,
      and `read_reply_pcap` also gives up after 50 rejected frames (`netutil.cc:3367`).
      The port now takes one fixed window per round, so the exchange ends at most
      25 ms after its last deadline however many frames arrive. Second, a capture that
      failed mid-exchange read as silence, so every on-link host was reported down.
      7.94 exits (`netutil_fatal` in `read_reply_pcap`, `netutil.cc:3337`), and so does
      the port now: the exchange returns a `capture::CaptureFailed`, and the CLI
      prints it and exits 1 rather than fall back to a connect scan
      (`exit_if_capture_failed`). The scan engine's own capture is held to the same
      rule: since M4 a capture that failed mid-scan had let every pending probe expire
      into its port's no-response default, and the host could come out down, with no
      word unless `-d`. It now fails the scan. Pinned by
      `a_flood_of_wrong_answers_does_not_hold_the_exchange_open`,
      `a_failed_capture_is_an_error_not_silence` and
      `group::tests::a_failed_capture_fails_the_scan`.

### The wire path

- [x] `ipv6-send-is-layer-2-only` (`sys::rawio::EthFramingSender`, `sys::fpengine::os_scan_host6`):
      the IPv4 driver hands a fully-built packet to an `IP_HDRINCL` raw socket and lets
      the kernel route it. The IPv6 driver frames complete IPv6 packets (as
      `core::build6` emits them) and injects them at layer 2, which is why it must
      resolve the next hop's MAC by neighbor discovery before it can send anything at
      all. **Corrected at IPv6 scans step e:** this entry used to say there was no IPv6
      equivalent of `IP_HDRINCL`, and that nmap falls to the Ethernet path the same
      way. Both were wrong. On Linux an `AF_INET6` `IPPROTO_RAW` socket takes the
      caller's header (`acinclude.m4:90`, `HAVE_IPV6_IPPROTO_RAW`). 7.94's default send
      preference on Unix is `PACKET_SEND_IP_WEAK` (`NmapOps.cc:437`), so it sends IPv6
      probes through that socket, or on the BSDs through `sendmsg` with the kernel
      writing the header, and lets the kernel resolve the next hop. Layer 2 is its
      `--send-eth` path. The port's layer 2 is a choice: one path for Linux and the
      BSDs, framed for each link. On the wire it differs only in who solicits the
      next hop: the port does, where 7.94's kernel does, after nmap's own ND ping for
      an on-link target (`scan6-nd-ping-decides-on-link-hosts`). So the port must
      check the answer as the kernel would (`ndp-advert-hop-limit-255`). Since IPv6 scans
      step e the port scans use this path too. It is also why `os_scan_host6` can fail
      with `AddrNotAvailable` where the IPv4 path would simply send. The framing itself is a thin generic wrapper over any
      [`RawSender`], so it is exercised against a mock in CI and only the injection
      beneath it needs privilege. *(Introduced at M5 item 12b-ii-b-3.)*
      Since FreeBSD step e the frame follows the send handle's datalink, as
      `send_ip_packet_eth` does (`sys::rawio::LinkFraming`): Ethernet, `DLT_NULL`'s
      4-byte family (libpcap's `AF_INET6`: 28 on FreeBSD), or `DLT_RAW`'s bare packet;
      and a route over a loopback (`::1`, or the host's own address) needs no neighbor
      discovery. One difference from the C remains there: 7.94 sends to a loopback
      through a raw socket (`raw_socket_or_eth` forces it off Ethernet), where on the
      BSDs the kernel writes the IPv6 header and the flow label cannot be set, so its
      submission fingerprint says `EXTRA(FL=00000)`. The port frames on every link and
      sets the flow label; it prints no submission fingerprint, and the classifier
      does not read the label.
- [x] `route6-gateway-mac-not-borrowed` (`sys::route::choose_route6`): an off-link
      IPv6 target's frames went to the interface table's gateway MAC
      (`netif::Gateway::mac`), and its IPv6 gateway was never solicited. That MAC is
      one per interface, shared by the IPv4 and IPv6 gateway lists. On FreeBSD and
      macOS `netdev` fills it from the ARP table alone, and on Linux from whichever
      neighbor entry matches either gateway last. So it could be the IPv4 router's,
      and every probe to an off-link host would go there. 7.94 never uses one family's
      MAC for the other: by default the kernel resolves the next hop, and under
      `--send-eth` `getNextHopMAC` looks up that very address, else solicits it
      (`netutil.cc:522-556`). `Route6::next_hop_mac` is now `None` from
      `choose_route6`, so the IPv6 gateway is always solicited. It costs one
      solicitation per group, and `-6 -O`, which used the same value, pays it too.
      Pinned by `route::tests::off_link_target_goes_via_the_gateway`. *(Found in
      review at IPv6 scans step e and fixed there; `-6 -O` had used the value since
      M5.)*
- [x] `ipv6-os-detection-is-a-classifier-not-a-database` (`cli`, `-6 -O`): the IPv4 `-O`
      output is a fingerprint-database match, with a submission invitation, a distance
      attribution and a `SEQ` report. IPv6 `-O` is a different engine end to end — the
      battery is scored into a 695-feature vector and run through nmap's **trained
      model** — so the CLI reports the model's ranked guesses with their logistic
      accuracies instead. No fingerprint is offered for submission, because there is no
      database to submit one to. *(Introduced at M5 item 12b-ii-b-3.)* At `-d`, an
      `IPv6 verdict:` line gives 7.94's own conclusion (`OS details: <class>` or `No OS
      matches for host`), which `run_os6_differential.sh` compares on the wire
      (FreeBSD step e).

### Faithfully reproduced C quirks (deliberately *not* fixed)

- [x] `ndp-advert-single-fixed-option-slot` (`core::ndp`): the C inspects the option at
      one fixed offset rather than walking the advertisement's option list, so an
      advertisement whose *first* option is something other than a target link-layer
      address is treated as carrying no address at all. Copied as-is: it is not a safety
      issue (the frame is fully bounds-checked either way), it costs at most a
      retransmit, and diverging would decide differently from nmap on a well-formed
      packet. Recorded so the choice is visible rather than accidental.
- [x] `ndp-solicitation-zero-flow-label` (`core::ndp::build_neighbor_solicitation`):
      unlike the OS-detection battery, which stamps `FLOW_LABEL = 0x12345` on every
      probe, `doND()` builds its solicitation with traffic class **and** flow label 0
      (`ip6_pack_hdr(..., 0, 0, 32, 0x3a, 255, ...)`). Reproduced exactly — the
      byte-identity differential catches any drift, and a mutation setting the battery's
      flow label here is one of the six the corpus was verified to catch.

## Milestone 5 — IPv6 OS detection: the probe battery

- [x] `build6-no-random-inside-the-builder` (`core::build6`, ports
      `FPHost6::build_probe_list` + `make_tcp`): nmap's builder reads randomness
      (`get_random_u32()` per TCP ACK, `get_hoplimit()`'s random hop limit) and `NmapOps
      o` **inside** the construction, so the packets it builds are not a function of
      anything a test can pin. The port lifts every such value into [`Build6Params`], the
      way `core::osprobe::build` already does for IPv4, so `build_probes` is a total,
      deterministic function of its inputs — fuzzable, and byte-pinned by a differential.
      Not an observable divergence (the driver feeds it the same random bases nmap would),
      but a structural one worth recording. Gated by a **byte-exact** differential against
      nmap's real `build_probe_list` linked to libnetutil (400 cases, 5,919 probes,
      re-derived from the C on every CI run), 9 unit tests, a fuzz target (1.3M runs
      clean), and eight mutations each caught.
- [x] `build6-oracle-needs-real-checksums` (test infrastructure, not shipped code): the
      M4 parse oracles link a `stubs.cc` that inert-stubs `ipv6_pseudoheader_cksum`,
      `ipv4_pseudoheader_cksum` and `in_cksum` to **return 0**, which is harmless for a
      parser but would make a *builder* oracle emit zero checksums — a golden asserting a
      paraphrase of the C, the exact failure mode behind #70's `apply_scale` bug. The
      build6 oracle therefore links `checksums_real.cc` (verbatim copies of nmap's own
      `ipv6/ipv4_pseudoheader_cksum` and libdnet's `ip_cksum_add`) and a `build6_stubs.cc`
      that is the M4 stubs minus those three functions. Recorded because it is a
      reusable lesson for every future builder oracle, not just this one.

## Workstream S — the signature-bundle manifest (`core::sigstore::manifest`)

**This whole module is an intentional addition with no C counterpart.** nmap has no
in-tool way to update `nmap-os-db`, `nmap-service-probes` or `nmap-mac-prefixes`,
no version metadata to report (all three files carry an unexpanded SVN `$Id$` where
a version should be), and no way to collect the unmatched fingerprints it computes
and prints. There is therefore nothing to differential against: the gate here is
golden plus negative tests plus fuzz, and each decision below is recorded because
an addition that is never written down is indistinguishable from drift.

Background and the threat model are in `docs/S-ANALYSIS.md`.

- [x] `sigstore-manifest-is-fail-closed`: the sibling database parsers
      (`core::macvendor`, `core::osdb::parse`, `core::probedb`) follow nmap and
      collect warnings, skip the bad line and continue — right for a 116,000-line
      database where one malformed fingerprint should not cost the other 6,107. The
      manifest is the opposite kind of document: signed, small, and the thing that
      decides whether other bytes are trustworthy. It is parsed fail-closed, with
      one error type and no partial results. Divergence in *posture*, not in any C
      behaviour.
- [x] `sigstore-manifest-rejects-unknown-keys`: an unrecognised key is an error,
      not something to ignore. In a signed document an unknown field may be the
      signer expressing intent an older build would silently discard — the shape of
      a downgrade-by-omission attack. Forward compatibility is handled honestly by
      the `schema` number instead: a manifest declaring a schema this build does not
      implement is rejected with a message telling the operator to update, rather
      than leaving them to guess why a field had no effect.
- [x] `sigstore-manifest-rejects-duplicate-keys`: a repeated key is refused rather
      than resolved last-wins. Last-wins lets whoever controls the tail of a
      document choose the value, which in a signed file is exactly the wrong
      default.
- [x] `sigstore-manifest-orders-by-serial-not-date`: the downgrade decision is made
      on a monotonic `u64` bundle serial and nothing else. Dates invite timezone and
      format questions and semver invites precedence rules; both invite a parser.
      `released` is carried as display-only text and is never consulted for
      ordering, and the per-file `version` is informational — one rule, one
      comparison, no ambiguity about which field wins. A correctly signed bundle
      with an older serial reads as `VersionVerdict::Older`, because signature
      validity and freshness are separate questions.
- [x] `sigstore-manifest-name-allowlist-kills-traversal-at-parse-time`: file names
      are validated in the parser, not in the installer, so the guarantee holds for
      every consumer including ones not yet written, instead of resting on each of
      them remembering to check. The allowlist is `[A-Za-z0-9._-]`, which excludes
      both separators; a leading dot is rejected, which rules out `.`, `..`, `./x`
      and `.hidden`; and `..` is rejected anywhere so that the guarantee is legible
      at a glance rather than reconstructed from the interaction of two rules.
- [x] `sigstore-manifest-rejects-trailing-dot-for-win32`: a name ending in `.` is
      rejected. **Found by fuzzing**, which produced `nmap-os-..` — not a traversal
      as a single path component, and so not caught by the leading-dot rule. The
      Win32 path layer silently strips trailing dots, so `db`, `db.` and `db..` all
      name the same file on Windows. The manifest's duplicate-name check compares
      the declared strings, so without this rule a bundle could pass that check and
      still have its second record quietly overwrite the first on our
      `x86_64-pc-windows-msvc` target. (Trailing spaces are stripped by Win32 too;
      the byte allowlist already excludes them.)
- [x] `sigstore-manifest-rejects-windows-device-names`: `CON`, `PRN`, `AUX`, `NUL`,
      `COM1`-`COM9` and `LPT1`-`LPT9` are refused, with or without an extension and
      in any case. Opening one is not a filesystem operation: a write to `NUL` is
      silently discarded and a write to `COM1` can block on a serial port. A name in
      a bundle should never be able to reach a device.
- [x] `sigstore-manifest-bounds-everything-before-allocating`: total input, line
      length, name length, file count and per-file declared size all have ceilings
      enforced before any allocation proportional to input. The size ceiling exists
      so the installer can refuse a decompression bomb *before* writing a byte,
      rather than discovering it by filling the disk.
- [x] `sigstore-manifest-parses-bytes-not-str`: input is taken as `&[u8]`. A parser
      that walks a `&str` by character re-introduces the mid-codepoint panic class
      fuzzing found in `core::probedb` (kit LESSONS #12); bytes are validated as
      printable ASCII before any of them become a `String`.
- [x] `sigstore-manifest-escapes-control-bytes-in-errors`: error messages carry
      attacker-influenced names, and an error message reaches a terminal. Non-
      printable bytes are escaped as `\xNN` rather than emitted, so a hostile name
      cannot inject ANSI sequences into an operator's console.

**Not asserted by this module:** holding a `Manifest` is *not* evidence that
anything was verified. Signature verification runs over the raw bytes before this
parser and is S2's job; this type only asserts structural validity.

## Workstream S — the unmatched-fingerprint store (`core::fingerprint_store`)

**Another intentional addition with no C counterpart.** nmap computes an unmatched
OS fingerprint, prints it, tells the operator to paste it into a web form
(`output.cc:1901/1925/1938`), and throws it away. This is the missing half.

- [x] `fpstore-consent-is-structural`: there is no constructor that leaves consent
      unspecified — `FingerprintStore::{enabled,disabled}` — and `record` is the only
      way in. A disabled store accepts calls and keeps nothing, returning
      `RecordOutcome::NoConsent`. A caller therefore cannot *forget* to check
      consent, rather than being trusted to remember. The CLI default is disabled.
- [x] `fpstore-record-outcome-is-explicit`: `record` returns what actually happened
      (`Stored`/`NoConsent`/`Duplicate`/`Full`/`Rejected`) instead of a bool or
      nothing. Silently dropping an operator's data is the failure this module
      exists to fix, so "stored" and "dropped" are never indistinguishable.
- [x] `fpstore-submission-export-omits-host-identity`: `ExportScope::Submission`
      omits both the target and the timestamp; `ExportScope::Local` keeps them for
      the operator's own file. A fingerprint improves a shared database on its own —
      who was scanned, and when, is the operator's business. There is deliberately
      **no `Default`** for the scope: whether host identity leaves the machine is
      not a decision to make by omission.
- [x] `fpstore-export-escapes-attacker-controlled-text`: the fingerprint is built
      from bytes a scanned host chose and the target can come from DNS. The export is
      line-oriented, so newlines are escaped (a raw one would let a fingerprint forge
      its own `end`/`begin` lines and desynchronise any reader), control bytes are
      escaped (an export is read in a terminal), and backslash is escaped so the
      mapping stays reversible. Nothing here interpolates a fingerprint into a path,
      command, or URL.
- [x] `fpstore-label-truncation-is-on-a-char-boundary`: an over-long target is
      truncated by characters, not bytes. Slicing a `&str` mid-codepoint panics —
      the same class kit LESSONS #12 records from `core::probedb`.
- [x] `fpstore-takes-no-clock`: `recorded_at` is passed in by the caller and never
      read here. A `core` module that reads the time is one Miri cannot run and a
      test cannot pin; `SystemTime::now()` in the SEQ send loop is what turned #81's
      Miri job red, and the fix there was the same — take the anchor as a parameter.
- [x] `fpstore-bounds-entries-and-sizes`: entry count, fingerprint length and label
      length are all capped. A scan of a large network produces one fingerprint per
      host, so an unbounded store is a memory-exhaustion path driven by how many
      hosts the operator scanned.
- [x] `fpstore-deduplicates-on-host-and-kind`: `-O` retries its battery over several
      rounds, so the same fingerprint arrives repeatedly; it is kept once, with the
      **first** sighting's timestamp. The same fingerprint from a *different* host is
      a separate record, because two hosts sharing a fingerprint is exactly the
      signal a database submission wants.

**Not covered here:** the `Service` kind exists in the format but nothing produces
one yet. `service_scan.cc`'s `addServiceChar`/`addServiceString`/
`addToServiceFingerprint` (`:1663-1771`) were never ported in M3 — see the correction
in `docs/S-ANALYSIS.md`. That is slice S3b, and unlike the rest of this workstream it
has a real C oracle.

## Workstream S — the service-fingerprint builder (`core::servicefp`)

Unlike the rest of Workstream S this is a **port**, not an addition: it fills the
M3 gap where `service_scan.cc`'s `addServiceChar` / `addServiceString` /
`addToServiceFingerprint` / `getServiceFingerprint` (`:1663-1795`) were never
translated. It is therefore the one slice here with a real C oracle, and it is
gated by a **byte-exact** differential over 861 cases
(`tests/differential/s/`, re-derived from the C on every CI run).

### Security / robustness (divergence from the C, deliberately)

- [x] `servicefp-no-abort-on-buffer-exhaustion`: the C's `addServiceChar` calls
      `fatal()` when fewer than six bytes remain in its buffer
      (`service_scan.cc:1666`) — a process abort whose trigger is how much data a
      scanned host sent back, reached through a `safe_realloc` sizing computation
      (`spaceneeded = respused * 5 + strlen(probeName) + 128`) that has to be right
      for the abort not to fire. The port appends to a `String`, so there is no
      buffer to exhaust and no abort to reach; growth is bounded by the response and
      total ceilings instead.
- [x] `servicefp-empty-response-is-refused-not-asserted`: the C does
      `assert(resplen)` and `assert(probeName)`, aborting on an empty response.
      `add_response` returns `false`.
- [x] `servicefp-no-in-loop-assert`: the C asserts
      `servicefpalloc - servicefplen > 8` on **every byte** of the response, and
      `> 1` before writing its terminator. Both are aborts in a debug build driven
      by attacker-controlled length; neither has a counterpart here.
- [x] `servicefp-takes-no-clock-and-no-globals`: the C's header reads
      `NMAP_VERSION`, `NMAP_PLATFORM`, `o.version_intensity` and
      `localtime(time(NULL))`. All of it arrives in `FingerprintHeader` instead. That
      keeps `core` pure — and it is what makes the differential **byte-exact** rather
      than "equal after stripping the fields that move", which is what the M5 OS
      differential has to do because the C reads its clock inside the code under
      test.

### Faithfully reproduced C behaviour (deliberately *not* "improved")

- [x] `servicefp-wrap-counts-its-own-continuations`: the wrap is
      `servicefplen % (wrapat+1) == wrapat` over the **cumulative buffer length,
      including the four bytes of each `"\nSF:"` already inserted** — not the column
      of the current line. Visible line lengths are therefore not constant, and a
      continuation can land in the middle of a record: nmap's own output for a
      2000-byte response reads `%r(NULL\nSF:,7D0,"`. Reimplementing this as "wrap at
      column 74" produces different bytes, so the C's arithmetic is kept verbatim.
- [x] `servicefp-reports-total-length-when-truncated`: `%r(probe,LEN,"...")` carries
      the response's **total** length while escaping at most 900 bytes (1300 with
      `-d`), as the C's own comment says it should.
- [x] `servicefp-nul-lookahead-stops-at-the-truncation-window`: `\0` is spelled
      `\x00` when the next byte is an ASCII digit, because PCRE would otherwise read
      the pair as a different escape — but the C tests `srcidx + 1 >= respused`, so a
      digit **beyond the truncation cut** does not count. Reproduced exactly; a
      corpus case pins it.
- [x] `servicefp-escape-ladder-order`: `strchr("\\?\"[]().*+$^|")` is tested
      **before** `ispunct`, so a regex metacharacter is backslashed and every other
      punctuation byte is emitted literally. Swapping the two produces different
      output for `.`, `*`, `+`, `$`, `^`, `|`, `?`, `(`, `)`, `[`, `]`, `"` and `\`.
- [x] `servicefp-total-cap-is-strictly-greater`: the C's `if (servicefplen > 2200)
      return;` uses `>`, so a fingerprint sitting at exactly 2200 still accepts one
      more response. The first version of the corpus never landed on the exact value
      and a `>` → `>=` mutation survived the differential; a sweep of response sizes
      now guarantees some case hits it.
- [x] `servicefp-ascii-classification`: the C's `isalnum`/`ispunct` are
      locale-dependent in principle, but nmap never leaves the `"C"` locale —
      `main.cc:120` calls `setlocale(LC_CTYPE, NULL)`, which **queries** without
      setting, and nothing else calls `setlocale`. The port uses ASCII predicates,
      which is faithful rather than a divergence.
- [x] `servicefp-terminator-is-never-wrapped`: `getServiceFingerprint` writes its
      `;` directly rather than through `addServiceChar`, so it never triggers a
      continuation even when it lands exactly on the wrap boundary.

## Workstream S — making the service fingerprint reachable (`-sV` wiring)

S3b built the builder; this connects it, so an unmatched service now produces
something the operator can act on instead of nothing. Ports
`shouldWePrintFingerprint` (`service_scan.cc:2708`), the three
`addToServiceFingerprint` call sites (`:2583/2595/2605`) and the
"N services unrecognized" block (`output.cc:830-843`).

- [x] `servicefp-print-policy`: `should_print_fingerprint` is a hard match check
      plus an intensity floor of 7, exactly as the C has it. A **soft** match still
      prints — the service name is known but the version is not, which is precisely
      the case a submission improves.
- [x] `servicefp-single-accumulation-point`: the C guards each of its three
      `addToServiceFingerprint` calls with `if (readstrlen > 0)` because the callee
      does `assert(resplen)` and an empty response would abort the process. The port
      has no such guard: `add_response` refuses an empty response
      (`servicefp-empty-response-is-refused-not-asserted`), so a caller-side check
      would be a control that cannot fire. Mutation-testing it confirmed as much —
      removing it changed no observable behaviour — and a control nothing can
      distinguish is worse than none, because it reads as protection.
      The C's three sites collapse to one here anyway: `grab_banner` has already
      folded the read-nomatch, timeout and EOF paths into one result.
- [x] `servicefp-header-inputs-come-from-the-boundary`: `NMAP_VERSION`,
      `NMAP_PLATFORM` and `localtime()` are supplied by the CLI rather than read in
      `core`. That purity is what lets S3b's differential be byte-exact.
- [x] `servicefp-header-date-is-utc`: the date in the header is UTC, not local time,
      matching `-O`'s boot-time line (`uptime-boot-time-in-utc`). Reproducing
      `localtime()` needs a timezone database, which this crate does not carry for
      two integers; one convention across the port beats two.
      `osscan::civil_from_epoch` is now shared by both rather than duplicated.

## Workstream S — installing a verified database (`core::sigstore::digest`, `sys::sigstore`)

Additive; no C counterpart. nmap has no update path, so it never writes a detection
database and has nothing here to diverge from.

### The digest

- [x] `sigstore-sha256-in-tree`: SHA-256 is implemented in `core` rather than taken
      as a dependency. `core` carries two crates, both for the regex engine, and the
      code deciding whether downloaded bytes may be installed is the last place to
      grow that surface. The hash is an integrity check, not a MAC, so there is no
      secret-dependent timing to get wrong. Gated by the four NIST vectors **plus a
      669-case differential against the system `sha256sum`**, re-derived on every CI
      run — an independent oracle, not a self-consistency check. 15 mutations of the
      implementation were each caught by it. Swapping in RustCrypto's `sha2` is a
      one-line change behind the same interface if a reviewer prefers a vetted crate;
      the differential keeps guarding either way.
- [x] `sigstore-sha256-buffering-bug-found-by-its-own-tests`: the first draft reset
      the buffer length to zero whenever an `update` call was consumed entirely by
      topping up a partial block, which made `finish`'s padding loop spin forever.
      Found by the streaming tests before the differential ever ran. Recorded because
      it is the concrete argument for why a hand-rolled hash needs this much gating:
      the algorithm was right and the plumbing was not.

### The install

- [x] `sigstore-install-verifies-and-there-is-no-way-around-it`: `Installer::install`
      takes the manifest entry and the bytes and checks size and SHA-256 itself.
      There is no "install these, I already checked" entry point, because that is an
      invitation to a caller who did not. Holding a `Manifest` is not evidence of
      verification (S1 says so); neither is holding a `Vec<u8>`.
- [x] `sigstore-install-is-atomic`: the write goes to a temporary **in the
      destination directory**, is fsynced, then renamed over the target. A failed or
      interrupted install leaves the previous database intact and complete. The
      temporary is a sibling rather than a system temp file because `rename` is only
      atomic within one filesystem, and `/tmp` is very often a different one — a
      cross-device rename degrades to copy-then-delete, which is exactly the
      non-atomic behaviour being avoided.
- [x] `sigstore-install-never-touches-a-system-directory`: updates land in the
      per-user data directory (`~/.nmap`, `%APPDATA%\nmap`) — the same one nmap's
      `nmap_fetchfile_userdir` reads. The C's search path also covers `$NMAPDIR`, the
      executable's directory and `NMAPDATADIR`; resolving those here would let an
      update overwrite a distribution's files, so it does not.
- [x] `sigstore-no-archive-layer`: there is deliberately no archive unpacking. The
      manifest carries each file's name, size and digest, so a bundle can be a set of
      files rather than an archive — which removes the decompression-bomb class **by
      construction** instead of defending against it, and avoids an archive-format
      dependency. Whether bytes arrive as one archive or several downloads is the
      fetcher's business (S5); this module's contract is unchanged either way.

**Known coverage gap, stated rather than papered over:** the `fsync` before the
rename is **not covered by any test**. Durability across power loss cannot be
observed from inside the process — a mutation deleting that call passes every test in
the module. It is kept because it does real work; it is recorded here because an
untested control should be known to be untested. This is the opposite case from
`servicefp-single-accumulation-point`, where a guard that could *never* fire was
removed: that one was theatre, this one is unobservable.

## Milestone 4 — CLI scan-technique selection

- [x] `cli-scan-reason-from-port-not-hardcoded` (`core::output`): the "Not shown"
      ignored-state summary now takes its reason token from a real port of that state
      (a connect scan's closed ports carry `conn-refused`, a SYN scan's carry `reset`)
      instead of the M1 hardcoded `closed → conn-refused`. A fidelity fix — nmap prints
      the actual reason — observable as `Not shown: N closed tcp ports (reset)` under `-sS`.

## Platform / environment differences

- [ ] `datafiles-read-as-utf8` (`cli`, `read_data_file`) — `nmap-services`,
      `nmap-os-db` and `nmap-service-probes` are read with `read_to_string`
      (`crates/cli/src/main.rs`, `read_data_file`), so a single byte that is
      not valid UTF-8 loses the whole file, as if it were absent. The C reads
      bytes; measured in M6.6 Phase 0, a vendor of `"Latin\xe9 Corp"` is
      returned as-is. The shipped files are valid UTF-8, so only files an
      operator supplies are affected. M6.6 step a's loaders for
      `nmap-mac-prefixes` and `nmap-protocols` read bytes (`read_data_bytes`,
      and `core::macvendor` and `core::protocols` parse bytes).
- [ ] `datafiles-no-etc-fallback` (`cli`) — when `nmap-services` (or
      `nmap-protocols`) is not on the data path, the C falls back to
      `/etc/services` (`/etc/protocols`) or the Windows system directory
      (`services.cc:131-142`, `protocols.cc:101-108`). The port has no fallback
      (`crates/cli/src/main.rs`, `load_services`); it loses service names
      instead. Without `nmap-protocols`, `nmapdb` prints `Unable to find
      nmap-protocols!` once (the C's message without its second sentence,
      `Resorting to /etc/protocols`), and `getprotbynum` and `getprotbyname`
      give nil. Two more differences in when the message appears:
      - 7.94 loads `nmap-protocols` on every services init (it resolves the
        services file's protocol column through it,
        `services-protocols-hardcoded`), so it prints the message in any scan
        that loads services; the port prints it only when a script first calls
        `getprotbynum` or `getprotbyname`.
      - A **directory** named `nmap-protocols` (or `nmap-mac-prefixes`) is "not
        found" in both, since `nmap_fetchfile` returns 2 for it and the loaders
        test for 1: 7.94 then falls back to `/etc/protocols` (59 numbers
        resolve), the port prints `Unable to find nmap-protocols!` and gives nil
        (`data_file_at`, M6.6 review).

- [x] `rawio-safe-socket2-l3-plus-pcap-l2` (`sys::rawio`, ports the `send_ip_packet*` /
      `send_eth_packet` chokepoint): the send half of the raw path mirrors nmap's
      L3-vs-L2 choice (`send_ip_packet_eth_or_sd`) behind a `RawSender` seam. The
      **default L3 sender** is an `IP_HDRINCL` raw IPv4 socket via the safe `socket2`
      crate (**0 first-party `unsafe`**; the packet's own IPv4 dst field drives kernel
      routing); the **L2 sender** (feature `pcap`) injects via libpcap/Npcap
      `sendpacket` (audited-upstream FFI, still no first-party `unsafe`). Same
      safe-crate-first Option-C shape as `netif`/`capture`. Privileged runtime paths
      self-skip when unprivileged (CI), and are validated as root here — including a
      real loopback send and (feature-gated, `#[ignore]`) an end-to-end
      build→send→capture→parse round trip. *(Introduced at M4 `sys::rawio`.)*
- [x] `capture-blocking-thread-not-poll` (`sys::capture`, realizes spike S1): nmap runs
      its pcap handle **non-blocking and polls** it from the nsock event loop (Windows
      Npcap exposes no selectable fd, so `pcap_get_selectable_fd` is never used). This
      port uses a **dedicated blocking capture thread forwarding frames into a
      `tokio::mpsc` channel** the async driver awaits — the spike-measured design
      (~60 µs latency, 0 idle CPU, no readiness fd required, so it ports unchanged to
      Npcap). A behavioral-shape divergence, not an output one: the frames delivered are
      identical, only the delivery mechanism differs. The OS-agnostic plumbing holds
      **0 `unsafe`** and is tested on CI against a mock source (ordered delivery,
      backpressure, clean shutdown); the live libpcap/Npcap source is behind the
      off-by-default `pcap` feature (the `pcap` crate's FFI is audited upstream, so it
      too adds no first-party `unsafe`), validated on a privileged host.
      *(Introduced at M4 `sys::capture`.)*


- [x] `sys-osquery-safe-crate-default` (`sys::netif`, and the route/MTU needs it fills):
      the OS-query layer (interfaces, addresses+prefixes, MTU, MAC, default gateway) uses
      the vetted cross-platform `netdev` crate as its **default backend** rather than
      hand-rolled `getifaddrs`/`GetAdaptersAddresses`. This keeps the first-party
      OS-query code at **0 `unsafe`** on *both* Windows and Linux (netdev's own OS
      `unsafe` is audited upstream) and is more complete than a hand port — a *safer*
      choice than faithfully re-implementing libdnet's `intf-*.c`/`route-*.c`. `unsafe`
      is thereby reserved for Npcap, where no safe equivalent exists. An off-by-default
      `raw-ffi` feature keeps a direct `getifaddrs` backend (`interfaces_ffi`) as an
      audited escape hatch — cross-checked in CI to agree with `netdev` on the interface
      set — for any field `netdev` does not expose. Accepted supply-chain cost: netdev
      pulls the unmaintained-but-not-vulnerable `paste` proc-macro (RUSTSEC-2024-0436,
      ignored in `deny.toml` with justification). *(Introduced at M4 `sys::netif`;
      supersedes the hand-FFI-per-OS approach.)*


- [x] `version`: `nmap-rs --version` carries Rust build metadata and notes it is the
      port; the differential compares the semantic projection, which excludes the
      version banner entirely. (Confirmed at M1 CLI.)


- [x] `sigstore-verify-strict` (`core::sigstore::verify`, Workstream S2): signature
      verification calls `ed25519-dalek`'s **`verify_strict`**, never the permissive
      `Verifier::verify`, and refuses a public key that is small-order or
      non-canonical *before* it is ever used. Measured on this machine against four
      implementations: for a small-order public key (the all-zero encoding, which
      decompresses to a genuine order-4 point, and the order-8 points), OpenSSL,
      python-cryptography, RFC 8032's own reference implementation and dalek's
      non-strict `verify` **all accept forged signatures**; only `verify_strict`
      rejects. The same 4-to-1 split appears for `R` = identity, which is not a
      forgery but a *signature-uniqueness* break — the key holder can mint a second,
      different, equally valid signature over the same manifest — so no caller here
      may assume `(key, manifest)` yields unique signature bytes. The corpus carries
      that case (`small_order_r`) precisely because it is the one where a signature
      OpenSSL accepts is deliberately refused. A narrowing of compatibility, taken
      knowingly: for a single pinned publisher key the strict and permissive paths
      agree on every honestly produced signature, so the whole malleability class is
      removed for free. `ed25519-dalek`'s `legacy_compatibility` feature must never
      be enabled — it degrades the RFC 8032 `0 <= s < L` check to a top-three-bits
      test — and `crates/core/Cargo.toml` says so at the dependency line.

      The explicit `y < p` canonicality check on the injected key is **not**
      redundant with the small-order check, and the reason is recorded here because
      it is what a future maintainer will read before deleting it as duplicated
      work: `y = 2^255 - 1` aliases to `y = 18`, which is a **full-order** point.
      `VerifyingKey::from_bytes` accepts it, `is_weak()` returns false, and
      `verify_strict` will happily use it — the small-order check does not cover it.
      Nor does the obvious alternative: `VerifyingKey` stores the original bytes and
      returns them verbatim, so a `to_bytes() == input` round-trip detects no
      non-canonical encoding at all. The corpus carries
      `non_canonical_key_y_eq_p_plus_18` exactly so that removing the check fails a
      test rather than quietly widening what counts as a trusted key.
      *(Introduced at S2.)*

- [x] `sigstore-pure-ed25519-only` (`core::sigstore::verify`, Workstream S2): only
      minisign's **pure** mode (`Ed`) is accepted; the prehashed mode (`ED`,
      BLAKE2b-512 over the message) is refused with a typed error that names what
      was refused. The signed object is a manifest capped at 64 KiB and already in
      memory, so prehashing solves nothing here, while accepting it would pull
      BLAKE2b-512 into a `#![forbid(unsafe_code)]` crate that has three dependencies
      — `ed25519-dalek` brings `sha2`, but not `blake2`. Note also that minisign's
      prehash is *not* RFC 8032 Ed25519ph (which is SHA-512 with a dom2 prefix) but
      a project-local construction, so accepting it would mean adopting that
      construction rather than a standard. **Interoperability, measured rather than
      assumed:** the released `minisign` binaries verify our pure-mode fixtures with
      no special flag — 0.11 prints "Signature and comment signature verified" for a
      plain `minisign -V -p key.pub -m manifest.txt`. (The `allow_legacy` gate that
      would require `-l` exists only on minisign's master branch, not in a release;
      an earlier draft of this entry claimed the flag was needed, which was reading
      master and describing a release.) The converse does **not** hold: stock
      minisign accepts several things this parser refuses — trailing bytes after
      line 4, non-canonical base64, a rewritten untrusted comment — so "minisign
      says OK" is neither necessary nor sufficient evidence about an nmap-rs bundle,
      and the release runbook should say so. *(Introduced at S2.)*

- [x] `sigstore-canonical-container` (`core::sigstore::verify`, Workstream S2): the
      `.minisig` container is parsed far more strictly than stock minisign parses
      it, so a signature has exactly one byte representation — the same argument
      `manifest.rs` already makes for lowercase-only hex. Four narrowings, each
      measured against the C in `jedisct1/minisign`:
      **(a) Canonical base64 only.** `b64_to_bin` never masks the unused trailing
      bits of the final character, so stock minisign accepts 4 distinct spellings of
      any signature line and 16 of any global-signature line. Here padding is
      mandatory, the length is compared to a compile-time constant, the alphabet is
      standard-only (URL-safe `-`/`_` refused), whitespace is never skipped, and
      trailing bits must be zero.
      **(b) Exactly four lines.** Stock minisign performs four `fgets` calls and
      ignores everything after them, so bytes appended to a `.minisig` are accepted
      and invisible — two different files verify identically. Here trailing content
      is refused, so a mirror or CDN cannot append undetected.
      **(c) The trusted comment and global signature are REQUIRED, not optional.**
      OpenBSD `signify` has only two lines and no global signature; an
      implementation that treats lines 3 and 4 as optional silently degrades to
      those semantics, which would make the envelope binding skippable by anyone who
      can shorten a file.
      **(d) Printable ASCII plus tab on every line.** Stock minisign's
      `is_printable()` admits full UTF-8; homoglyph and bidi text displayed beside
      the word "verified" is a spoofing surface, and ASCII-only removes every
      encoding question downstream. *(Introduced at S2.)*

- [x] `sigstore-key-id-is-not-authentication` (`core::sigstore::verify`, Workstream
      S2): the 8-byte key id **orders** verification attempts and nothing more. No
      signature covers it — measured: Ed25519 over `alg || keyid || sig || tc` does
      not reproduce the global signature, so the id is outside both signed byte
      strings and an attacker rewrites it for free. Stock minisign's `verify()`
      calls `exit(1)` on a key-id mismatch *before* attempting any verification,
      which with a multi-key ring would hand an attacker a choice of which pinned
      key you are allowed to try — a downgrade lever during a rotation window. Here
      every key in the ring is tried regardless, the only failure is "no pinned key
      verified both signatures", and `VerifiedManifest::signing_key_id()` reports
      the id of the **trusted** key that succeeded, never the one the file claimed.
      *(Introduced at S2.)*

- [x] `sigstore-untrusted-comment-is-dropped` (`core::sigstore::verify`, Workstream
      S2): line 1 of a `.minisig` is signed by nothing, in any mode, ever. Its
      prefix is checked and its content is then discarded — never stored on the
      returned type, never rendered into an error, never logged. Stock minisign
      prints it, and is looser still: `pubkey_load_file` does not even require the
      prefix on a public-key file. An attacker-chosen string arriving at an
      operator's terminal next to the word "verified" is a phishing primitive; the
      only comment a human is ever shown here is the signed one. A unit test asserts
      a hostile line 1 reaches neither the success value nor the error text.
      *(Introduced at S2.)*

- [x] `sigstore-verified-manifest-newtype` (`core::sigstore::verify`, Workstream
      S2): `verify_manifest` is the only constructor of `VerifiedManifest`, and the
      update path accepts nothing else. `manifest.rs`'s own documentation already
      warned that "holding a `Manifest` is never evidence that anything was
      verified"; this turns that comment into a type the compiler checks. Parsing
      happens strictly *after* both signatures pass, so a malformed manifest is
      never parsed on an attacker's say-so — "verify before parse, never parse to
      decide whether to verify". The envelope's `serial` is cross-checked against
      the manifest's; that check is **redundant against an attacker** — the manifest
      is inside the signed bytes, so a forged serial fails the signature first — and
      the claim made for it is deliberately no larger than what it does catch:
      publisher tooling that signs an envelope disagreeing with its manifest, which
      it fails closed on. *(Introduced at S2.)*

- [x] `sigstore-ed25519-dependency` (`core::sigstore::verify`, Workstream S2):
      Ed25519 is taken as a **vetted dependency** (`ed25519-dalek =2.1.1`), not
      hand-rolled, which is the opposite of the call made one slice earlier for
      SHA-256 in `core::sigstore::digest`. The two are not the same kind of
      primitive: a hash is a fixed, exhaustively testable function with one right
      answer, while Ed25519 verification has genuinely contested semantics across
      implementations (see `sigstore-verify-strict`) and its failure modes —
      non-canonical encodings, cofactor handling, torsion components — are precisely
      the ones a differential built from valid signatures never exercises. The
      dependency cost is stated rather than hidden: `core` goes from two direct
      dependencies to three, and ~127 `unsafe` constructs enter its transitive tree
      (`generic-array` 58, `sha2` 29, `curve25519-dalek` 25, `cpufeatures` 9,
      `block-buffer` 4, `subtle` 2), even though `ed25519-dalek` itself contains
      zero and declares `forbid(unsafe_code)`. `nmap-core`'s own
      `#![forbid(unsafe_code)]` is unaffected and still enforced. All licences clear
      `deny.toml`'s allow-list unchanged, and `cargo deny check` passes with no
      policy edit. The version is pinned exactly because 2.2.0 requires rustc 1.81
      and 3.0.0 requires 1.85, both above the declared MSRV, and `resolver = "2"` is
      not MSRV-aware. *(Introduced at S2.)*

- [x] `sigstore-miri-tests-the-serial-backend` (`core::sigstore::verify`, Workstream
      S2) — **a known gap, recorded rather than papered over.** Under Miri,
      `is_x86_feature_detected!` reports no CPU features, so `curve25519-dalek`'s
      runtime dispatch falls through to its pure-Rust serial backend. The
      workspace-wide Miri job therefore gives **zero UB coverage of the AVX2/AVX512
      vector code** — about 23 of `curve25519-dalek`'s `unsafe` constructs — that
      actually executes in production on any modern x86_64 host. Miri reports green
      on code that does not ship. Measured alternative: building with
      `--cfg curve25519_dalek_backend="serial"` makes tested and shipped code
      identical and removes those `unsafe` blocks from the binary, at 61.2 vs
      56.2 µs per verification (9%, on an operation that runs once per invocation).
      That is not adopted here because its interaction with the fuzz and
      differential jobs is unvalidated, and changing a workspace-wide build flag is
      not this slice's business; it is the recommended follow-up, tracked in
      `BACKLOG.md`. *(Introduced at S2.)*

- [x] `nse-scriptdb-not-evaluated` (`core::nse::script`, M6.1) — **the script index
      is parsed as data; nmap runs it as a program.** `nse_main.lua:1310` reads
      `script.db` with `loadfile(path, "t", script_database)` and calls the
      resulting chunk. The environment it hands over is narrow — `Entry` and
      `chunk`, so no `io`, no `os`, no `load` — which makes this much less
      dangerous than it first looks, but the file is still *code*: loops,
      conditionals, rebinding and non-termination are all inside the grammar the
      C accepts, and a `while true do end` in an index that nmap re-reads on
      every run is a denial of service with no diagnostic. This port accepts the
      generated grammar only: a sequence of
      `Entry { filename = <string>, categories = { <string>… } }`, over the
      literal subset of Lua — every string form and escape the language has,
      table constructors, `ipairs` semantics including `{[2] = …}` — and nothing
      that computes. Measured cost against the differential corpus: four of 58
      cases, all of them arbitrary control flow
      (`loop_generates_entries`, `conditional_entry`, `entry_rebound`) or a
      statement that is not a record at all (`not_entry_call`, which the C
      silently loads as *zero* scripts — a quiet way to run nothing). Cost
      against the shipped index: none. `tests/nse_corpus.rs` parses the committed
      `scripts/script.db` and round-trips all 611 records byte for byte.
      *(Introduced at M6.1.)*

- [x] `nse-metadata-not-executed` (`core::nse::script`, M6.1) — **reading a
      script's metadata no longer runs the script.** This is the largest
      security divergence in the port so far, and it removes a code-execution
      path rather than papering over one. `Script.new` (`nse_main.lua:601-628`)
      wraps a `.nse` file in `return function (_ENV) return function (...)`,
      loads it, and resumes a coroutine over the whole top level with
      `setmetatable(env, {__index = _G})` — the complete Lua standard library,
      `io` and `os` included (`luaL_openlibs` at `nse_main.cc:593`,
      `liblua/linit.c:47-48`). Extracting `categories` therefore *executes the
      script*. `--script-updatedb` does it to every `.nse` in the scripts
      directory, and nmap runs that update by itself whenever `script.db` is
      missing (`nse_main.lua:1305-1307`). A file dropped into the scripts
      directory is executed, on a program usually run as root, with no script
      having been selected and no rule having fired. CWE-94.
      This port reads the metadata instead. It recognises top-level assignments
      to the ten names `Script.new` looks at, in every form the corpus uses:
      `name = <literal>`, the `function name() … end` sugar (32 scripts), Lua
      multiple assignment (`action, portrule, hostrule = …`, 8 scripts), and
      assignment inside a conditional (`scripts/banner.nse` picks its `portrule`
      that way). A `local` declaration is honoured as shadowing, so it never
      reaches the environment.
      **What it costs, measured.** A value the C would compute is reported as
      `Field::Indeterminate` rather than guessed: three of 31 differential cases
      (`computed_categories`, `categories_from_call`,
      `categories_via_table_insert`). Across the 611 shipped scripts the cost is
      zero for the fields that decide whether a script runs — all 611 declare
      `categories` literally — and one script for a field that does not:
      `scripts/clock-skew.nse` builds its `description` by concatenating its own
      `dependencies`, so both are indeterminate for it and neither is needed for
      selection. That exception is pinned by a test, so a second one is a
      decision rather than a drift. The proof that the reading is faithful is
      `tests/nse_corpus.rs`: re-deriving `script.db` from all 611 scripts with
      this parser reproduces the index nmap itself generated — by executing them
      — byte for byte, all 52,755 of them.
      *(Introduced at M6.1.)*

- [x] `nse-selection-depth-ceiling` (`core::nse::selection`, M6.2) — **the C
      refuses deeply nested `--script` expressions; this port evaluates them.**
      nmap parses selection rules with LPeg, which keeps pending ordered choices
      on a fixed 100-slot backtrack stack (`lpeg.c:52`, `MAXBACK`). When that
      stack runs out the match raises a Lua error — `too many pending
      calls/choices` — which propagates out of `script_database.Entry`,
      out of `get_chosen_scripts`, and aborts NSE. Because the stack is shared
      across constructs rather than counted per rule, the ceiling is different
      for each of them, measured against nmap's own LPeg: **15** nested
      parentheses, **19** chained `and`s, **31** chained `or`s. Those three
      numbers are an artifact of how many slots each construct happens to cost,
      not a property of the grammar, so reproducing them would mean emulating
      LPeg's stack accounting. This port applies one uniform bound instead
      ([`MAX_NESTING`], 256 recursion levels — roughly 127 nested parentheses),
      and every rule the C accepts is accepted here with the same verdict. The
      differential pins that direction explicitly: seven corpus cases
      (`nesting_15`, `nesting_16`, `nesting_40`, `and_chain_19`, `and_chain_25`,
      `or_chain_31`, `or_chain_40`) record the C erroring where this port
      answers, and `no_unledgered_divergence_exists` fails if an eighth appears.
      Note what the bound is *for*. The grammar's three alternatives all begin by
      parsing the same `value`, so a literal transcription re-parses it up to
      four times per level and costs `4^depth`; the C is shielded from that only
      by the low ceiling described above. This port folds the three rules into a
      single pass and memoises failed positions, which makes parsing linear, so
      the bound here guards the stack rather than the clock.
      *(Introduced at M6.2.)*

- [x] `nse-selection-rule-length` (`core::nse::selection`, M6.2) — **a rule
      longer than 64 KiB is refused rather than parsed.** The C imposes no
      length limit of its own: a rule reaches `get_chosen_scripts` from `argv`
      via `NmapOps::chooseScripts` (`NmapOps.cc:628`) and is bounded only by the
      operating system's argument size, typically ~2 MiB on Linux. This is the
      one place where the port is *stricter* than the C, so it is worth being
      precise about the cost: the longest rule in any nmap documentation,
      tutorial or shipped example is well under 100 bytes, the longest plausible
      hand-written rule is a few hundred, and [`MAX_RULE_LEN`] is 64 KiB —
      roughly a thousand times the largest realistic input. A refusal is
      reported as `SelectionError::TooLong` rather than silently selecting
      nothing, so the case is distinguishable by the caller.
      *(Introduced at M6.2.)*
- [x] `cli-fails-closed-on-unsupported-options` (`cli`, M7.0) — **an option this
      port does not implement stops the scan instead of being ignored.** This
      entry records a divergence being *removed*, and is kept because the old
      behaviour shipped.
      C nmap refuses an unrecognised option outright: it reaches `case '?'` in
      the `getopt_long_only` loop (`nmap.cc:653`), prints `See the output of
      nmap -h`, and calls `exit(-1)` without scanning. Until M7.0 this port
      warned and scanned anyway, which was an unledgered divergence in the
      dangerous direction — and worse than "the option had no effect", for two
      compounding reasons. Most of the 86 options not yet implemented
      *constrain* a scan (`--exclude`, `--excludefile`, `--scan-delay`, `-T`,
      `--max-retries`, `--max-parallelism`, `--host-timeout`, `--top-ports`), so
      ignoring one scans more hosts, or faster, than the operator asked. And an
      unimplemented option that takes a value left that value in `argv`, where
      the positional handler read it as a **target**. The two combined meant
      `nmap-rs --exclude 127.0.0.2 … 127.0.0.1` scanned *two* hosts where the
      same command without `--exclude` scanned one: naming a host in order to
      protect it was the thing that got it scanned.
      The port now names the offending options, refuses to scan and exits
      non-zero, matching the C. `crates/cli/tests/fail_closed.rs` pins it, and
      its three behavioural tests fail against the previous code.
      The residual divergence is only in the *message and exit code*: C exits
      `-1` (255) and this port exits 1, and the wording differs. Neither is
      load-bearing — no scanning happens in either case.
      One carve-out, narrow by construction: an option is accepted as a no-op
      only when this port's *unconditional* behaviour already satisfies it, so
      accepting it changes nothing. `-n` (never do reverse DNS) is the only
      current entry — no reverse lookup exists anywhere in the port to
      suppress. The table (`options::ALREADY_SATISFIED`) requires a stated,
      code-checkable reason per entry, and an option whose *opposite* would
      change behaviour is excluded: `-R` (always resolve) is still refused,
      because this port cannot do what it asks. Tests pin all three properties.
      This mattered immediately: every case in the M1 differential matrix
      passes `-n`, so the first version of this change took the whole
      differential red — 9 of 9 cases — before the carve-out existed.
      **M7.3 added three more entries**, each found by reading the C for the
      parity triage (`docs/M7.3-CLI-PARITY.md`). `-r` (scan ports sequentially,
      do not randomise) qualifies because this port never randomises — ports
      leave `parse_port_spec` ascending and are sorted by `(protocol, number)`
      before reporting, which `sys::scan`'s own test asserts. `--release-memory`
      and `--log-errors` qualify for a stronger reason still: **they are no-ops
      in C nmap too**, handled at `nmap.cc:730` with `/* No-op. We always
      release memory now. */` and at `nmap.cc:879` with a comment saying the
      option is "left in so as to not break anybody's scanning scripts".
      Accepting those two is exact parity rather than a concession — refusing
      them would have this port reject a command the reference accepts and
      ignores. A fourth, `--no-stylesheet`, joined them: C nmap emits an
      `<?xml-stylesheet?>` processing instruction by default and this option
      suppresses it, while `output::render_xml` has only a comment
      between the XML declaration and `<nmaprun>` and emits none — so there is nothing to
      suppress. `output::tests::xml_emits_no_stylesheet_reference` pins that,
      so the day the XML gains a stylesheet the carve-out fails loudly instead
      of quietly becoming false. The opposite-is-still-refused rule extends with
      all of them: `--randomize-hosts` and its `--rH` alias remain refused beside
      `-r`, and `--stylesheet`/`--webxml` beside `--no-stylesheet`, as `-R` does
      beside `-n`.
      *(Introduced at M7.0; extended at M7.3.)*

- [ ] `illegal-netmask-accepted-without-a-warning` (`core::targets`, M7.4) —
      **an out-of-range netmask is clamped to one host, as in C, but silently.**
      `NetBlock::parse_expr` (`libnetutil/NetBlock.cc:266`) checks `bits > 32`,
      prints `Illegal netmask in "..." Assuming /32 (one host)` and carries on.
      `parse_target` does the same clamping and prints nothing, so
      `10.0.0.0/33` and `10.0.0.0/999` are accepted as a single address with no
      diagnostic. The *behaviour* matches; only the warning is missing.
      Pinned as behaviour by `an_out_of_range_netmask_is_one_host_as_in_c`.
      For an *exclusion* 7.94 quits instead, and so does the port; see
      `exclude-netmask-clamped-or-dropped`.
      *(Open: needs a warning channel out of `parse_target`, which currently
      returns `Ok` with no way to say "accepted, but".)*

- [x] `osprobe-demux-accepted-tunnelled-replies` (`core::osprobe::demux`, M7.3) —
      **an OS-probe reply forged inside an IPv6 tunnel was attributed to the
      probed host.** A divergence being *removed*; recorded because the broken
      behaviour shipped from M5 until M7.3.
      `demux` located the reply's IPv4 header with `icmp_quote::ipv4_offset`,
      which returns the first IPv4 header found **anywhere** in the header
      chain. That is correct for its own caller — the quoted datagram inside an
      ICMP error genuinely is nested — and wrong for a frame arriving on the
      wire. An IPv6 packet whose next-header is 4 carries an IPv4 header at
      offset 40, so `ipv4_offset` returned 40 and the host filter
      (`src != params.dst -> None`) then validated that **inner** header, which
      is entirely attacker-authored. The outer source was never examined.
      Why it mattered rather than merely differing: spoofing a bare IPv4 source
      is blocked wherever ingress filtering (BCP 38) is deployed, while sending
      a legitimately-sourced IPv6 packet that encapsulates a forged IPv4 header
      is not. The filter could therefore be bypassed in exactly the deployments
      where it was supposed to hold, and a misattributed reply has no error
      path — it silently becomes part of the wrong host's fingerprint, which is
      a confidently wrong OS answer rather than a missing one.
      C nmap does not do this. `HostOsScan::processResp` (`osscan2.cc:1888`)
      does `memcpy(&ip, pkt, sizeof(ip))` directly on the pointer
      `readipv4_pcap` returns, which strips the datalink header and nothing
      else; the outermost header is the IPv4 header or the packet is not a
      reply. So this was an unledgered divergence in the dangerous direction.
      `demux` now uses its own `outer_ipv4_offset`, which skips link-layer
      headers only and refuses anything whose outermost network header is not
      IPv4. `icmp_quote::ipv4_offset` is unchanged — it is right for its job.
      **Found by fuzzing, and specifically by an invariant rather than a
      panic**: the `osprobe_demux` target added in M7.1 asserts that a matched
      frame's source is the probed host, checked against a second, independent
      address reader. A totality-only target would have run past this
      indefinitely. CI hit it after 618,868 executions on a shard; the local
      10-million-execution run in M7.1 had not.
      Pinned by `an_ipv4_reply_tunnelled_inside_ipv6_is_not_attributed`, which
      first asserts the inner packet *would* be attributed on its own so the
      test cannot pass vacuously, and which fails against the previous code.
      The crash input is kept as the fuzz seed
      `ipv4_reply_tunnelled_in_ipv6`.
      *(Introduced at M7.3.)*

- [x] `cli-long-spelling-of-output-flags` (`core::options`, M7.3) — **`--oN`,
      `--oX` and `--oG` were refused while `-oN`, `-oX` and `-oG` worked.**
      Another divergence being *removed*, recorded because the broken behaviour
      shipped. C nmap parses its command line with `getopt_long_only`
      (`nmap.cc:653`), which matches a long option after a **single** dash, and
      carries `oN`/`oX`/`oG` in the long-option table — so `-oN f` and `--oN f`
      are the same command there. This port matched on `s.starts_with("-oN")`,
      and `"--oN"` does not start with `"-oN"`, so three fully implemented
      output formats were unreachable by their documented long spelling.
      Before M7.0 this misparsed silently (the filename fell through to the
      positional handler and became a **target**); after M7.0 it became a
      refusal, which is how it was noticed at all — by running the binary
      rather than reading it, the same way the `--exclude` bug above was found.
      Both spellings now reach the same field, attached or separate, pinned by
      `options::tests::output_flags_accept_both_the_short_and_long_spelling`.
      *(Introduced at M7.3.)*

- [ ] `timespec-undefined-conversion` (`core::timespec`, M7.7) — **two command
      lines reach undefined behaviour in C's time parser, and this port refuses
      them instead.** `tval2msecs` (`nbase/nbase_misc.c:325`) guards its
      `double`→`long` conversion with

      ```c
      if (ms > LONG_MAX || ms < LONG_MIN)
          return -1;
      return (long) ms;
      ```

      which is wrong twice. Every comparison with NaN is false, so
      `--host-timeout nan` falls through to `(long) NaN`; and `LONG_MAX` is not
      representable as a `double`, converting to 2^63, so `ms == 2^63` is not
      *greater than* it and `--host-timeout 9223372036854775.808` falls through
      too. Both are undefined; on x86-64 both yield `LONG_MIN`. Confirmed by
      running the oracle rather than by reading the C:

      ```text
      $ printf '%s\0' nan 9223372036854775.808 | ./tval_oracle
      nan                     -9223372036854775808    (null)
      9223372036854776        -9223372036854775808    (null)
      ```

      This port returns `TimeSpecError::Unparseable` for both. **No observable
      behaviour differs**: all six callers reject a negative (`< 0`, `<= 0`, or
      `< 5`), so C's `LONG_MIN` and this port's error end as the same refusal
      with the same message. The divergence is in a value nothing can observe,
      and mirroring it would mean reproducing undefined behaviour to preserve
      it. Pinned by
      `timespec::tests::the_inputs_that_are_undefined_in_c_are_refused_here`.

- [ ] `timing-template-strict-argument` (`core::options`, M7.7) — **`-T` accepts
      only `0`–`5` and the six names here; C reads the first character and has
      an easter egg.** C's `-T` handler opens with a deliberately obfuscated
      line (`nmap.cc:1361`) whose only observable effect beyond "look at the
      first character" is that **`-T11` prints a message and means `-T5`**.
      Verified against the reference:

      ```console
      $ nmap -T11 -sL -n 127.0.0.1
      ok nigel
      Starting Nmap 7.94SVN ...
      ```

      So a typo of `-T1` — Sneaky, the second most cautious template — silently
      selects Insane, the most aggressive one. Reaching it in C also reads past
      the end of the stack array `k` (`nmap.cc:520`), which holds the packed
      message and carries no terminator within its 40 bytes.

      Under the fail-closed rule this port refuses anything that is not exactly
      a digit `0`–`5` or one of the six names, which also means refusing C's
      `-T4abc` (Aggressive there) and `-T44`. Nobody writes those deliberately;
      the operator who does write one gets a message naming every accepted
      spelling instead of a silently chosen template. Pinned by
      `a_malformed_timing_template_is_refused_rather_than_guessed`.

- [ ] `timing-knobs-not-yet-enforced` (`cli`, M7.7) — **`--host-timeout` is
      refused with `-sV`, `-O` or scripts, and `-T5`'s implied 15 minutes are
      not enforced.** Since M7 cutover step c the port scans keep a
      `--host-timeout` (connect and raw engines, `core::hosttimeout`), so it is
      accepted with them alone. `-sV`, `-O` and the scripts do not keep it yet
      (steps d and e), so with any of them it is refused, the message naming
      them: a bound kept for the port scan and run past in the next phase
      would be the M7.0 mistake in a new place. `-T5`'s implied host timeout
      (`nmap.cc:1392`) is recorded in `TimingParams::host_timeout_ms` and not
      passed to the engines until step f (decision D5). (`--min-hostgroup` and
      `--max-hostgroup` were refused here too until step b; they bind now,
      pinned by `cli/tests/hostgroups.rs`.) Pinned by
      `timing::options_the_engine_cannot_honour_are_refused_not_ignored`,
      `timing::a_host_timeout_binds_the_port_scan` and
      `fail_closed::a_constraint_we_cannot_honour_is_refused`.

- [x] `host-timeout-discards-the-host` (`core::output`, the engines; ports
      `nmap.cc:2296-2310`; decision D3) — **a host out of time is reported as
      skipped, its results dropped, as in 7.94.** Its header, then "Skipping
      host X due to host timeout" with no blank line after it in normal
      output; a second `Status: Timeout` record in grepable; `timedout="true"`
      and no `<ports>` in XML. A host found up still counts as up (one cut off
      before any port answered is down: `host-timeout-before-any-answer-is-down`),
      the exit status is 0, and `--open` is not applied to it. Its `--reason` survives the dropped ports:
      without `-Pn` it is that of the first port that answered
      (`Host::discarded_reason`), as for a host kept whole, so a connect scan's
      routed loopback target says `conn-refused` where 7.94 says
      `localhost-response`, as it does with no timeout
      (`privileged-connect-scan-no-implicit-verdicts`). Reproduced, not fixed: a report marking
      partial results would be friendlier, and is not what tools reading
      nmap's output expect. The port's XML leaves out `starttime`, `endtime`
      and `<times>` for every host (the XML preamble entry). Pinned by
      `output::tests::a_timed_out_host_is_its_header_and_the_timeout`, and
      `a_timed_out_host_keeps_its_liveness_reason` in `scan::tests` and
      `group::tests`, and end
      to end against 7.94 by `tests/differential/m7/host_timeout_diff.py`.

- [ ] `host-timeout-enforced-at-the-deadline` (`sys::scan`, `sys::group`;
      decision D4) — **a host's port scan stops at its deadline: its probes in
      flight are cancelled.** 7.94's `ultra_scan` stops sending to a host out
      of time (`sendOK`, `scan_engine.cc:546`) and retires it on its next pass
      (`:1151`), but leaves its outstanding probes counted against the group
      until the completed host is removed later (`:1136`). The port cancels
      them when it retires the host and frees their group slots without
      shrinking the window (`GroupScheduler::on_cancel`), and every wait in the
      engines is bounded by the earliest host deadline. The verdict is the same
      either way; what differs is how long a run with a slow host lasts, which
      is what the option bounds (*measured*: 1.05 s for 7.94 and 1.09 s for the
      port under `--host-timeout 1s` over 3,000 delayed ports). Deliberate.
      Pinned by `scan::tests::a_probe_in_flight_at_the_deadline_is_cancelled`
      and, in both engines, `a_long_scan_delay_does_not_outlast_the_budget`
      (a scan delay longer than the budget). Until review round 2 of step c no
      test covered the bound: every timing test's 20 ms scan delay woke the
      engines anyway.

- [ ] `host-timeout-verbose-lines` (`cli`; decision D6) — **under `-v` the
      port prints neither "X timed out during Connect Scan (N hosts left)" nor
      "Completed … (N hosts timed out)".** Both belong to the
      "Initiating"/"Completed" progress family (`scan_engine.cc:1159-1167`),
      which the port does not print at all; they go with it.

- [ ] `host-timeout-before-any-answer-is-down` (`sys::scan`, `sys::group`; IPv6
      scans D1) — **a host whose deadline comes before any of its ports answers
      is reported down, where 7.94 reports it up and skipped.** 7.94
      port-scans a host only once host discovery has found it up, and charges
      discovery nothing (`docs/M7-CUTOVER-ANALYSIS.md` §2.2), so every host it
      times out in a port scan is up: "Host is up", then "Skipping host X due
      to host timeout", counted up. The port sends no discovery pings (IPv6
      scans D1, `privileged-connect-scan-no-implicit-verdicts`): without `-Pn`
      a host is up only once one of its ports answers. One cut off before that
      has nothing to say it is up, and is reported as any host that nothing
      answered: down, `no-response`, its report line only under `-v`,
      `Status: Down`, and no `timedout` attribute; under `--open`, not at all,
      as for any down host (`open-only-keeps-possibly-open-hosts`), where 7.94
      reports it skipped. Calling it up would claim
      evidence the port does not have. This touches connect scans of any
      target, and raw scans of any target but two kinds that something besides
      the ports finds up: a loopback target, up before any probe
      (`loopback-target-localhost-response`), and an on-link IPv6 neighbor that
      answered the ND ping, up with `nd-response`
      (`scan6-nd-ping-decides-on-link-hosts`). Those are up and skipped, as in
      7.94, and so is any host under `-Pn`. *Measured in review round 2 of step c*, as root on loopback: a
      listener whose accept queue is full, so its SYNs go unanswered, and a
      closed port after it, scanned
      `-sT -n -r -p P,Q --max-parallelism 1 --host-timeout 500ms 127.0.0.1`.
      7.94 says "Host is up", skips the host and counts 1 up; the port counts
      0 up. Without the timeout both say up, as the closed port answers.
      `host_timeout_diff.py`'s routed case does not reach this, as loopback
      RSTs come back within microseconds. It goes with host discovery. Pinned
      by `a_host_cut_off_before_any_answer_is_down` in `scan::tests` and
      `group::tests`, `scan::tests::a_probe_in_flight_at_the_deadline_is_cancelled`
      (end to end, with a connect that never answers) and
      `output::tests::a_timed_out_host_found_down_is_reported_down`.

- [ ] `host-timeout-fallback-fresh-budget` (`cli`'s raw-scan fallbacks,
      `sys::group::group_scan_targets_routed`) — **a raw scan that fails to set
      up a later route group falls back to a connect scan of every target, each
      on a fresh clock, so a host already raw-scanned can spend its budget
      twice.** The port scans a host group's route groups in turn. An error
      opening a later one's sender or capture, or an IPv6 route it cannot frame
      for (`Unsupported`), comes back after the earlier ones ran.
      `syn_or_fallback`, `udp_or_fallback` and the flag-scan fallback then
      rescan the whole host group with `connect_scan`, discarding the raw
      results. 7.94 has no such fallback. The fallback predates step c; the
      budget it restarts is step c's. No gate reaches it: their targets are
      loopback ones, and a loopback route group does not fail to set up,
      however many a run has (a repeated target is given one of its own, and
      the host's own address leaves `lo` from another source). Open: the fix is for the routed scan to return the groups it
      finished with its error, and fall back for the rest only. *(Found in
      review round 2 of step c.)*

- [ ] `hostgroup-every-target-counts` (`core::hostgroup`, M7 cutover step a;
      ports `nmap.cc`'s main loop, `determineScanGroupSize`,
      `target_needs_new_hostgroup`, `refresh_hostbatch`) — **every target takes a
      place in a group here; in 7.94 a host found down takes none.** 7.94 draws a
      target and, if host discovery found it down, reports and frees it at once:
      it takes no place, and it is added to `o.numhosts_scanned`, which the
      quick-group rule reads (`nmap.cc`, the loop's `HOST_UP` test). The port
      has no verdict when it forms a group, so every target takes a place: it
      sends no IPv4 discovery probes (IPv6 scans D1), and its one discovery, the
      IPv6 ND ping, runs after grouping
      (`scan6-nd-ping-decides-on-link-hosts`).
      - The two agree when every target is up. That is what the golden measures:
        7.94 with `-Pn -n -v` over targets routed by the loopback
        (`tests/differential/m7/hostgroup_golden.txt`).
      - `-Pn` alone does not make them agree. 7.94 puts an on-link Ethernet
        target to its ARP or ND ping whatever the ping type
        (`ipv4-implicit-arp-ping-unported`, `scan6-nd-ping-decides-on-link-hosts`),
        and a silent one is down. *Measured in the review of step a,* in a
        network namespace with an interface nobody answers on:
        `-Pn -sS -p 1-1001` over four silent on-link addresses and then 70
        loopback ones gives 7.94 four down hosts and groups of 4, 64 and 2. The
        module, given the same 74 targets, forms 4, 60 and 10, with the four
        silent addresses as its quick group.
      - 7.94 routes a run's targets when it is root and `RawScan()` holds: every
        raw port scan, and a `-sT` scan with `-O` or `--traceroute`, or without
        `-Pn` (`privileged-connect-scan-no-implicit-verdicts`). The module takes
        that as its caller's `route: Some`. The golden holds a `-sT -O` case.
      - `--randomize-hosts`, which quadruples the batch, `-iR` and SCTP scans
        are not ported.

      Since step b the CLI scans the run group by group through this module.
      The port's one down verdict, the IPv6 ND ping's, still arrives after
      grouping, per route-group within a host group; 7.94's arrives per batch,
      before. So a silent IPv6 neighbor takes a place in a group here and none
      in 7.94, as a down IPv4 target does.

- [x] `hostgroup-bound-past-int-refused` (`core::options`, M7 cutover step b;
      ports `NmapOps::setMinHostGroupSz`/`setMaxHostGroupSz`, `NmapOps.cc:578-589`,
      and `box`, `utils.h:93`) — **a `--min-hostgroup` or `--max-hostgroup`
      that reads negative as a 32-bit `int` is refused; 7.94 aborts.** C takes
      `atoi`'s `int`, stores it `unsigned`, and reads it back as `int`. So `-1`,
      or anything from 2^31 to 2^32 - 1, passes the setters and then trips the
      assertion `bmin <= bmax` in `box` (*measured*: `--max-hostgroup -1`,
      `2147483648` and `99999999999999999999` each abort, exit 134). A negative
      maximum beside a smaller negative minimum passes both and runs. The port
      refuses any such value with a message naming it. One more value 7.94
      quits on, the port runs: a `--min-hostgroup` of 2^28 or more, with a
      maximum no smaller. 7.94 raises its batch to the minimum
      (`nmap.cc:2102-2103`) and allocates a pointer per slot
      (`targets.cc:328`), and `safe_zalloc` quits when the size reads
      negative as an `int` (`nbase/nbase_memalloc.c:110-111`): "Tried to
      malloc negative amount of memory!!! QUITTING!", exit 1, before any
      target (*measured*: 268435456 for both quits, 268435455 runs). The
      port's batch is bounded by the target cap, so it runs (59 MiB at a /16
      with 2^31 - 1 for both). Otherwise, everything is C's:
      the two setters' checks are made in command-line order, between
      themselves, with C's unsigned comparisons and messages, and `atoi`'s truncation is reproduced, so
      `4294967296` is 0 and refused as C refuses it, and `4294967297` is 1.
      Before this the port dropped a negative value silently and took 2^31 to
      2^32 - 1 as given. Pinned by
      `hostgroup_bounds_are_checked_as_7_94s_setters_check_them` and
      `an_impossible_hostgroup_bound_is_reported_as_c_reports_it`.

- [ ] `startup-errors-not-in-argv-order` (`cli`) — **of two start-up errors,
      7.94 reports the first on the command line; the port reports them by
      kind.** 7.94 quits inside its option loop at the first bad value
      (`nmap.cc:710-715` → `NmapOps.cc:578-589` for the host-group bounds). The
      port parses every option, then refuses in a fixed order: an unusable
      argument, `--host-timeout`, the host-group bounds, the rest. So
      `--max-hostgroup 0 -T9` prints `-T9`'s error, where 7.94 prints
      "Maximum host group size may not be set to less than the minimum size
      (currently 1)"; and `--min-hostgroup 101 --max-hostgroup 0` loses 7.94's
      "highly aggressive --min-hostgroup" warning, which the port prints only
      after the bounds pass (*measured*, the fifth review of step b). Either
      way the run is refused; only which message comes differs.

- [ ] `spoof-source-groups-by-route` (`sys::route::GroupRouter::key`, M7
      cutover step b) — **under `-S` without `-e`, the port groups by each
      target's own route; 7.94 sends every target out the device holding the
      `-S` address, so their groups differ in both directions.** 7.94 sets the
      device to the one holding `-S` (`ipaddr2devname`, `nmap.cc:1734-1737`),
      and `route_dst` then keeps only that device's routes and skips the
      loopback unless it is that device (`libnetutil/netutil.cc:2451`,
      `:2473-2475`). So with `-S 192.0.2.2` even loopback targets go out `eth0`,
      by the gateway, not direct (*measured* with `--route-dst`, which sends
      nothing: 192.0.2.2 `eth0 … direct`, 127.0.0.1 and 127.0.0.3 `eth0
      srcaddr 192.0.2.2 nexthop 192.0.2.1`). The port's key takes `-S`'s
      address as the source but the interface and directness its own routing
      picks per target, which is how its probes then go
      (`spoof-source-receives-too`): grouping follows the port's engine, not
      7.94's. Two ways it shows:
      - the port splits where 7.94 does not: `-sS -S 192.0.2.2 192.0.2.2
        192.0.2.5` is two groups (lo, as an own address, and eth0), one in
        7.94, since both go out eth0 direct;
      - 7.94 splits where the port does not: `-sS -S 192.0.2.2 127.0.0.1
        192.0.2.2 127.0.0.3` is one group of 3 over lo in the port (reported
        1, 2, 3, *measured*), and in 7.94, by its routes above, the loopback
        pair off-link and 192.0.2.2 direct, so two groups reported 1, 3, 2
        (*measured* by the twenty-fifth review of step b).
      With `-S 127.0.0.1` the two agree (*measured*, over 127.0.0.1,
      192.0.2.2 and 127.0.0.3: one group of 3 each, `-sS -Pn` and `-sT`
      without `-Pn` alike). All of this holds for a routed connect scan too:
      7.94 sets `-S` as every target's source whatever the scan
      (`nmap.cc:2144-2147`), and so does the port's key. (The twenty-second
      review of step b had dropped `-S` from a connect scan's key, reading
      `nmap.cc:1817`'s warning as 7.94 ignoring it; the twenty-third found
      that wrong, measured, and it was undone.) It goes when the engine
      forces `-S`'s device as C does.

- [x] `connect-scan-ignores-spoof-source` (`sys::net::connect_from`,
      `sys::nsenet`'s `local`; ports `scan_engine_connect.cc:436-443`,
      `service_scan.cc:2142`, `nse_nsock.cc:423-430`, `:547-555`) — **the
      run's own connections did not come from `-S`.** 7.94 binds to it the
      sockets of a connect scan, of `-sV` and of the scripts, unless a script
      binds its own. The port's came from the address the system chose: a
      connect scan said so, and `-sS -sV -S` and a script did not. All are now
      bound to it. Where the address is not this machine's, 7.94 without `-e`
      refuses the run (`nmap.cc:1734-1737`); so does the port now, if the run
      may make a connection, a raw scan that falls back to a connect scan
      too. A raw scan alone may use any address (`spoof-source-receives-too`).
      *Measured*, 30 command lines, IPv4; IPv6 was not (no IPv6 where this was
      done). As in 7.94, a script's socket still has the system's address where
      the script binds it to a port alone, or connects it to an address of the
      family `-S` is not.
- [x] `source-bind-failure-ends-the-probe` (`sys::net::connect_from`) — **a
      socket that cannot be bound to `-S` makes no connection.** 7.94 says so
      and goes on from the address the system picks (`bind_failed`, and
      nsock's `mksock_bind_addr`). The port has checked the address before the
      scan, so this takes one lost while scanning. A connect scan and `-sV` say
      so once and count the probe as unanswered; a script's `connect` or
      `sendto` fails, and the script is told. By choice: a target would see an
      address that was not asked for. An IPv6 link-local `-S`, which cannot be
      bound without its interface, is refused at the start.
- [x] `osscan-ignores-spoof-source` (`sys::osscan::os_scan_host`,
      `sys::fpengine::os_scan_host6`; ports `nmap.cc:2144-2147`) — **`-O`'s
      probes did not come from `-S`.** 7.94 makes it the target's source, for
      OS detection as for the port scan. The port sent the battery from the
      address it routes the target by, in both families. It now sends it from
      `-S`, looks for the answers there, and opens the IPv4 capture
      promiscuous, as 7.94 does (`osscan2.cc:411`); over IPv6 the
      next hop is solicited from it too. *Measured* over IPv4; the IPv6 half
      is tested over a scripted link, not against 7.94.
- [x] `osscan-localhost-by-source` (`sys::osscan::seq_inputs`) — **whether
      the target is this machine was told by its address being the probes'
      source.** 7.94 asks it of the target (`islocalhost`,
      `osscan2.cc:2423`), and reads the IP IDs by it. Under `-S`, and for
      127.0.0.2, the port had it wrong. Now as 7.94 does.
- [x] `loopback-route-takes-other-address` (`sys::route::local_source`;
      `RTA_PREFSRC`, `libnetutil/netutil.cc:2279`) — **raw probes to this
      machine's own addresses did not always come from the address 7.94's
      do.** 7.94 asks the kernel: on Linux, the first address given to the
      narrowest subnet that holds the target. The port took the loopback's
      first address outside 127/8 for 127.0.0.1, where it has one, and a
      second address of a subnet for itself. Now as 7.94 does.
      *Measured*, on Linux: 28 combinations of target and addresses, on `lo`
      and on another interface.
- [x] `loopback-subnet-routed-away` (`sys::route::choose_route`) — **with a
      whole subnet on the loopback (10.8.0.1/24), the rest of it
      (10.8.0.9) was routed as another machine.** Linux delivers it to
      itself, so 7.94 scans it there. The port sent the probes by the default
      gateway, or none without one. Now over the loopback, on Linux, unless another interface
      holds the target in a narrower subnet; elsewhere it is as before,
      unmeasured. *Measured* against 7.94, overlapping subnets and a /0 on
      `lo` included.
- [ ] `special-address-routes` (`sys::route::choose_route`, grouping since M7
      cutover step b) — **for 0.0.0.0, multicast and the limited broadcast,
      the port's route is not 7.94's, so a routed run groups them apart from
      where 7.94 does.** 7.94's `route_dst` takes the kernel's answer
      (*measured* with `--route-dst`, which sends nothing: 0.0.0.0 `lo srcaddr
      127.0.0.1 direct`; 224.0.0.1 and 255.255.255.255 `eth0 srcaddr
      192.0.2.2 direct`). The port's `choose_route` calls any address that is
      not loopback, not the host's own and not in an interface's subnet
      off-link by the default route, so all three key as 8.8.8.8 does (`eth0`,
      192.0.2.2, not direct; *measured* by a unit-level call). Grouping
      compares interface, source and directness (`targets.cc:291-305`), so
      `-sS -Pn 8.8.8.8 224.0.0.1 8.8.4.4` is two groups in 7.94 and one in
      the port, and `127.0.0.1 0.0.0.0 127.0.0.2` one in 7.94 and two in the
      port (by reading: running them would send packets off the machine). The
      routes are older than the step and are the ones the port's scan engine
      takes; the step made grouping read them.

- [ ] `target-cap-65536` (`cli::targets::MAX_TARGETS`) — **a run draws at most
      65,536 targets; 7.94 has no cap.** Kept from the MVP as a bound on a
      mistyped netmask. Past it the port prints "target list truncated at 65536
      hosts (MVP cap)" before the scan and scans the first 65,536 (*measured*:
      `-sL -n 10.0.0.0/15` lists 65,536 addresses, 7.94 131,072). Excluded
      targets count toward it, since the cap is applied as the list is
      expanded: `-sL -n 10.0.0.0/8 --exclude 10.0.0.0/9` stops inside the
      excluded half and scans nothing ("no targets left to scan"), where 7.94
      lists 8,388,608 addresses. Pinned by
      `the_target_cap_is_reported_only_when_a_target_lies_past_it`; lifting it
      is a cutover decision, since memory is now flat in the target count.

- [ ] `input-list-unreadable-refused` (`cli`) — **an `-iL` path that cannot be
      read ends the run; 7.94 warns and scans nothing.** Given a directory,
      7.94's `fopen` succeeds and its reads fail quietly, so it prints
      "WARNING: No targets were specified, so 0 hosts scanned." and exits 0
      (*measured*, `-iL /tmp`). The port says `failed to read input file
      "/tmp": Is a directory` and exits 1, as it did before step b; a read
      that fails part way is refused likewise rather than taken as the end of
      the list. Pinned by `an_unreadable_list_says_why`.

- [ ] `output-write-failure-fatal` (`cli`) — **a failed write to an output file
      ends the run with exit 1; 7.94 ignores it.** 7.94 checks `fwrite`
      (`output.cc:956-958`), which succeeds into stdio's buffer, and not the
      `fflush` that fails (`output.cc:1030`, `:1042`), so `-oN /dev/full`
      scans and exits 0 (*measured*). The port reports "failed to write output:
      No space left on device" and exits 1. Before step b that came after the
      scan; now the header is written first, so it comes before anything is
      scanned. Refusing is the safe direction: a report that silently was not
      written is the worse failure.

- [x] `output-streamed-per-group` (`cli`, M7 cutover step b, D2; ports the main
      loop of `nmap.cc:2104-2346`) — **the report is written host group by host
      group, as 7.94 writes it.** Before, the port scanned every target, then
      wrote every format once at the end, so a long scan printed nothing until
      it was over and held every result in memory. Now each group's hosts are
      written to the terminal and to every `-o` file, and flushed, when the
      group is done, and dropped; the totals come at the end. What moved with it:
      - every output file is opened before the exclusions are read, a name is
        resolved, the script engine starts or a probe is sent, as 7.94 opens
        its logs (`nmap.cc:1534-1546`) before the exclude file (`:1752`), so
        an unwritable path ends the run at once (*measured*: both fail within
        a few milliseconds ahead of a pre-scan script that sleeps, and ahead
        of an exclusion name that does not resolve); a run that fails mid-way
        leaves what it wrote: a capture that fails after a group is written
        leaves an `-oX` without its closing `<runstats>` and `</nmaprun>`, as
        7.94's does, since it ends in `netutil_fatal`, which writes only to
        stderr (`libnetutil/netutil.cc:3337`, `:153-167`), not in `fatal`; a
        write that fails ends the port's run there, where 7.94 goes on
        (`output-write-failure-fatal`). No output path is ever deleted, as
        7.94 deletes none. Any run that ends after the files are opened and before a group
        is written leaves them empty and exits 1, where before the step most
        such runs created no file. That covers every refusal from there on —
        an option pair C refuses (`-sL -p 80`, `-F -p 80`, `-p 70000`,
        `--port-ratio 0`, a second `--exclude-ports`), an exclude file that
        cannot be read, a bad `-iL` specification, a script engine that
        cannot start — and a run left with no target to scan (an `-iL` file
        with none, every target excluded, every name unresolved). 7.94's
        `fatal` writes its message into the files: `-oN` gets the error and
        "QUITTING!", `-oX` a closing `<runstats>` with `exit="error"` and the
        message (*measured*: `-sL -p 80` leaves 99 and 370 bytes against the
        port's 0 and 0). With no target, 7.94 warns "No targets were
        specified", writes a zero-host report and exits 0 (*measured*, 813 to
        853 bytes of XML). A run given no target at all on the command line
        prints the usage before opening any file;
      - "scanned in" counts from before the data files are read, names are
        resolved and the pre-scan scripts run; 7.94's `o.start` is taken at
        start-up (`NmapOps.cc:291`), a few option checks earlier (*measured*:
        a prerule that sleeps 2 s gives 2.06 s, 7.94 2.07 s; 20,000 names give
        0.70 s of a 0.72 s run). Before, it timed the port scan alone;
      - the "Starting" line is printed after the pre-scan scripts (7.94 prints
        it before them);
      - two formats sent to stdout (`-oN - -oX -`) interleave group by group,
        where the port wrote one whole and then the other. 7.94 interleaves
        them at each write, so its lines can mix mid-line (*measured*:
        "# # Nmap 7.94SVN scan initiated"); the port keeps each group of each
        format whole;
      - a script's own log lines to stdout can fall between groups;
      - the unmatched service fingerprints are printed after each host's port
        table, at most nine, as `printportoutput` prints them
        (`output.cc:723-724`, `:831-842`; *measured* with two hosts behind an
        unrecognised banner). Before, one block for the whole run followed the
        last host, uncapped;
      - `-sV`'s count of ports left alone under the probe file's Exclude is
        reported once, after the last group;
      - the port's own `-v` line "excluded N host(s)" (7.94 has none) comes
        when the target source runs dry, which can fall between groups or
        before the first; before, it came before the scan.
      Otherwise a run that forms one group writes each format's bytes as
      before. Still whole-run: the `-O` block after "Nmap done"
      (`nse-os-block-after-scripts`), which is held until then
      (`os-block-held-for-the-run`). Pinned by `cli/tests/hostgroups.rs` and
      `fingerprints_follow_their_hosts_table_at_most_nine`.

- [ ] `os-block-held-for-the-run` (`cli`, M7 cutover step b) — **with `-O`,
      every up host's OS text is kept until the run ends.** The OS block is
      written after "Nmap done" (`nse-os-block-after-scripts`), so each
      group's part of it is appended to one string and held: memory grows
      with the number of hosts `-O` reports on, a few hundred bytes each,
      where the rest of the report is dropped as each group is written. 7.94
      prints each host's OS lines in its report and holds none. Not measured;
      it goes when the OS block moves into the host's report.

- [x] `exclude-file-dash-is-a-file` (`cli`, M7 cutover step b) — **`--excludefile
      -` names a file called `-`.** 7.94 `fopen`s the name as given
      (`nmap.cc:1752`), so with no such file it fails ("Failed to open exclude
      file - for reading"). The port read stdin for it, and so scanned with an
      exclusion 7.94 would have refused to run without. Now it reads the file
      `-`, and refuses when there is none (*measured* both ways; a test).
      `-iL -` still reads stdin, as 7.94's does (`nmap.cc:1096-1097`).

- [x] `exclude-netmask-clamped-or-dropped` (`core::targets::ExcludeSet`,
      `cli::build_excludes`; ports `addrset_add_spec`) — **two netmasks the port
      got wrong, each time scanning hosts 7.94 leaves alone.** Fixed 2027-01-01.
      `--exclude 10.0.0.0/33` excluded one host; 7.94 says "Illegal netmask" and
      quits (`nbase_addrset.c:625,649,690`), and now the port refuses to scan.
      And a netmask after a name was dropped: `--exclude localhost/24` excluded
      127.0.0.1 alone, where 7.94 excludes the block. Now the block goes.
      An IPv6 block after a name is refused, as one after an address is: the set
      holds single IPv6 addresses. Each *measured* against 7.94 with `-sL`.
      Pinned by `an_exclusion_with_an_illegal_netmask_is_refused`,
      `a_resolved_names_netmask_is_applied_or_refused`,
      `an_exclusion_that_cannot_be_applied_refuses_to_scan` and
      `an_excluded_names_netmask_covers_its_block`.

- [x] `target-name-of-the-other-family` (`cli::targets::named`; ports
      `NetBlockHostname::resolve`) — **a name with no address of the family in
      use was scanned at the address it had.** `-6 -sL localhost`, where it is
      127.0.0.1 alone, listed 127.0.0.1; 7.94 says the name "resolves, but not
      to any IPv6 address" and lists nothing (*measured*). The port took the
      resolver's first address, whatever its family, so a name with both could
      also be scanned at the wrong one. Fixed 2027-01-01: the first address of
      the family in use, or the C's message and no target. Pinned by
      `a_name_is_scanned_as_its_netmask_says` and
      `a_name_is_never_scanned_at_the_other_family`.

- [x] `target-name-netmask-dropped` (`cli::targets`; ports
      `NetBlockHostname::resolve`) — **`localhost/30` as a target was one
      host.** 7.94 scans the block around the first address of the family in
      use, and only that address has the name (*measured* with `-sL`). The port
      parsed the netmask and dropped it, saying nothing. Fixed 2027-01-01; the
      cap counts the whole block. Pinned by
      `a_names_netmask_is_the_block_around_its_address`,
      `a_name_is_scanned_as_its_netmask_says` and
      `a_target_names_netmask_lists_its_block`.
      Still unlike 7.94: an IPv6 block after a name is refused, as one after an
      address is, where the port had scanned one address of it.

- [x] `target-list-file-read-whole` (`cli`, M7 cutover step b) — **`-iL`'s file
      is read as the target list is checked, and no further than the cap.** 7.94
      reads it as it draws (`grab_next_host_spec`). The port reads it a
      specification at a time (`core::targets::HostSpecReader`, the same rules
      as `host_specs`, pinned equal by a unit test and the `target_scope` fuzz
      target), keeps each numeric one as text and parses it again when it is
      drawn, and stops at the first target past `MAX_TARGETS`'s worth. Peak RSS
      is flat in the list's length: *measured*, 17 MiB at 256k, 1M and 4M lines,
      where 7.94 holds 16 MiB. Before step b the port read the file whole and
      held every line (102 MiB for a million); step b first parsed every line
      up front as well (1.2 GiB), and its reviews found both. Two differences
      remain, both from reading the list up to the cap before the first group
      where 7.94 reads it as it fills each batch (`grab_next_host_spec`,
      `libnetutil/netutil.cc:3786`, from the loop at `nmap.cc:2110`): the names
      up to the cap are resolved first; and a bad specification anywhere
      before the cap, or the first one past it, which is read to tell whether
      the list goes on (too long, not UTF-8, a read error), ends the run
      before anything is scanned, where 7.94 scans and reports the batches before it
      and then quits (*measured*: 5,000 addresses then a 1,100-byte token;
      7.94 lists 4,096 hosts, the port none, as it did before the step). A
      slow `-iL -` likewise starts no scan until it ends or reaches the cap.

- [ ] `connect-scan-quadratic-in-group-size` (`sys::scan::run_group`) — **the
      connect engine's time grows as the square of its group's size.** Each
      completion walks every host of the group to count the incomplete ones
      and relaunch (`launch_ready`, `all_done`), so a group of n hosts costs
      O(n²). *Measured*, `-sT -Pn -n -p 1` over one group of loopback hosts
      (`--min-hostgroup 65536`): 8.8 s, 34 s and 135 s at 16k, 32k and 64k
      hosts; 7.94 scans the 32k group in 5.3 s. Default groups hold at most
      1,024 hosts for this scan, so a run is linear since M7 cutover step b
      (0.7 s at 64k targets, 7.94 1.0 s); before it the whole run was one group
      and took 131 s. A large `--min-hostgroup` brings the quadratic back. The
      raw engine grows more gently over one group (2.7 s at 4k, 15 s at 16k
      hosts, `-sS`), not measured further. Found at step b; not fixed there,
      since the scheduler's launch order is the engine's behaviour to keep.

- [ ] `report-no-blank-line-before-port-table` (`core::output`; ports
      `printportoutput`, `output.cc`) — **the normal report has no blank line
      between "Host is up" and the port table.** 7.94 prints one, on the
      terminal and in `-oN` (*measured*: `-sT -Pn -n -p 1 127.0.0.1`), when no
      "Not shown:" line comes between them; after one, neither prints a blank
      line, and the two agree (*measured*: `-p 1-30,8081`). Found
      while comparing step b's multi-group output with 7.94; it predates step b
      (the build before it prints the same). Not fixed there: it is outside the
      step, and every normal-output golden would move with it.

- [ ] `timespec-decimal-subnormal` (`core::timespec`, M7.7) — **an exactly
      representable subnormal written in decimal would be refused here and
      accepted by C.** glibc raises the IEEE underflow signal (and so sets
      `ERANGE`, which nmap treats as unparseable) only when an underflowing
      result is also *inexact*; `0x1p-1030` is an exact subnormal and parses
      fine, while `1e-323` does not. The hex path tests exactness properly. The
      decimal path treats every nonzero subnormal as inexact, which is wrong
      only for a literal that is exactly a subnormal — and since `d * 10^-k` is
      a binary float only when `5^k` divides `d`, and a subnormal needs
      `k >= 308`, such a literal carries at least 216 significant digits. Not
      reachable by an operator, and not reachable by the fuzzer by chance.

- [x] `service-probe-exclude-directive` (`cli`, M7.8) — **`-sV` version-probed
      the ports `nmap-service-probes` tells it not to.** The probe file opens
      with `Exclude T:9100-9107` — the JetDirect printer ports, where a version
      probe is not a read but a *print job*. C honours it
      (`service_scan.cc:1447`); `--allports` is the flag that overrides it.

      This port parsed the directive from M3 on and unit-tested it
      (`probedb::is_excluded(9100, Tcp)` asserts true, and passes), and then
      called it from **nowhere**. So `-sV` here behaved exactly like C's
      `-sV --allports`:

      ```console
      $ nmap    -sV -Pn -n -p 9100 127.0.0.1   ->  9100/tcp open  jetdirect?
      $ nmap-rs -sV -Pn -n -p 9100 127.0.0.1   ->  9100/tcp open  tcpwrapped
      ```

      `tcpwrapped` is a probe *result* — proof the probes went out. Found by
      following `--allports` to what it actually overrides, not by reading the
      scan path. A parser test that never checks the behaviour is LESSONS #027's
      shape, and this is the sharpest instance of it in the port so far: the
      data was parsed, the predicate was correct, the test was green, and the
      scanner did the thing the data existed to prevent.

      Fixed: the `-sV` driver filters excluded ports unless `--allports`, and
      the renderer marks an unconfirmed service name with `?` as C does. All
      three cases (`-sV`, `-sV --allports`, no `-sV`) now match C exactly.
      Pinned by `service_probe_exclusions::*`.
      *(Introduced at M3; found and fixed at M7.8.)*

- [ ] `top-ports-strtod-arguments` (`core::options`, M7.8) — **`--top-ports
      0x10` scans sixteen ports and `--top-ports 5abc` scans five**, here as in
      C, because C parses both with `strtod` and then ignores the tail entirely
      (`nmap.cc:971`). Not a divergence — recorded because it looks like one.
      A reviewer meeting `--top-ports 5abc` in a test would reasonably assume
      the port is being sloppy; it is being faithful, and the reference was run
      to confirm it. The same `strtod` port from M7.7 (`timespec::strtod_value`)
      serves both, so the two option families cannot drift apart.

- [x] `output-filename-escapes-unexpanded` (`cli`, M7.9) — **`-oN`, `-oX` and
      `-oG` wrote the escape sequence instead of the date.** Every output
      filename in nmap passes through `logfilename` (`output.cc:853`), which
      expands eleven strftime conversions. This port passed the argument
      straight to `std::fs::write`:

      ```console
      $ nmap    -sL -n -oN 'c-%Y%m%d.txt' 127.0.0.1  ->  c-20260920.txt
      $ nmap-rs -sL -n -oN 'r-%Y%m%d.txt' 127.0.0.1  ->  r-%Y%m%d.txt
      ```

      The quiet version of this is the damaging one: an operator with
      `-oN scan-%Y%m%d.txt` in a nightly cron job got a single file overwritten
      every night, and would find out when they went looking for last week's
      scan. Found while implementing `-oA`, by checking what C does to the
      *argument* rather than only what `-oA` does with it.
      Fixed for all four options at once; pinned by
      `strftime_escapes_are_expanded_in_every_output_option` and by a 3204-vector
      differential against the C oracle.
      *(Introduced at M1; found and fixed at M7.9.)*

- [x] `output-filename-unvalidated` (`cli`, M7.9) — **`-oN -foo` created a file
      called `-foo`.** C's `test_file_name` refuses a name beginning with `-`
      and names the escape hatch ("Try '-oN ./-foo' if you really want it"),
      because a file whose name starts with a dash is read as a flag by the
      next command that touches it. This port had no validation at all. Fixed
      for all four options; all five refusal messages match C word for word.
      *(Introduced at M1; found and fixed at M7.9.)*

- [ ] `logfile-name-in-utc` (`core::logfile`, M7.9) — **`%F` and friends expand
      against UTC, where C uses local time.** C's callers pass `localtime()`;
      reproducing that needs a timezone database, a dependency this crate does
      not carry for a handful of output fields. The same choice was already made
      for `-O`'s boot time (`uptime-boot-time-in-utc`) and the scan-start
      banner, so this keeps one convention rather than adding a third.
      Observable and narrow: an operator west of Greenwich running
      `-oA scan-%F` late in the evening gets tomorrow's date in the filename.

- [ ] `host-line-latency` (`core::output`, M7.10) — **the "Host is up" line
      carries no latency.** C prints `Host is up (0.000071s latency).`, and with
      `--reason`, `Host is up, received user-set (0.000055s latency).` This port
      prints `Host is up.` and `Host is up, received user-set.` — the reason is
      reproduced, the latency is not, because nothing here measures per-host RTT
      for reporting. Pre-existing (M1); recorded now because M7.10 is the change
      that touches this exact line, and leaving it unrecorded while modifying it
      would be the easiest way for it to be forgotten. The differential does not
      see it: `project.py` reads XML, where the latency lives in `<times>`,
      which the MVP omits (already ledgered above).

## Milestone 6.0 — known defects in the vendored Lua VM

**These are not choices.** Every other entry in this file records a place the
port deliberately differs from the C. This section is the opposite: cases where
`crates/vendor/piccolo` disagrees with nmap's own Lua 5.4 and **should not**,
listed here because a defect nobody has written down is a defect nobody closes.
They are unticked (`- [ ]`) and stay that way until fixed.

They are enforced, not merely recorded. `crates/core/tests/lua_semantics_differential.rs`
holds the same list as `KNOWN_DIVERGENCES` and fails if a **new** divergence
appears *or* if a listed one is silently fixed — so this section cannot drift
from reality in either direction. Measured against
[`m60_semantics_golden.txt`](tests/differential/m6/m60_semantics_golden.txt),
133 cases evaluated by `liblua/` from this repository.

Count at M6.0: **3 of 99**, down from 16 when the VM was vendored, and the
corpus has grown by 31 cases over the same period rather than shrinking. **None
of the three can abort the process**; every defect that could is fixed. Now
**2 of 99**: the corpus runs with the first-party stdlib installed, as NSE
will, and `string.rep` closed `method_rep_literal`. Now **1 of 99**: M6.4a's
VM patch (`0008`) gave `error` its position and closed
`error_string_gets_position`. Entries
the port has closed are removed rather than ticked, because they are simply
correct now. Now **17 of 133**: the base-library port added 34 cases — 18
pins of the table borders vendored patch `0013` gives (each matching only
with its piece of the patch in place) and 16 of what is still open, each
ledgered under "the base and coroutine libraries" below
(`vm-table-border-is-not-luas` 3, `string-dump-absent`,
`vm-string-arith-hooks-ignored`, `vm-sort-is-not-luas-quicksort` 2,
`vm-sort-comparator-may-yield` 2, `vm-table-library-argument-checks` 3,
`vm-yield-from-a-main-thread`) or under `vm-base-library-argument-errors` 3.

Three further corpora sit beside this one and carry **no exemptions at all**:

- [`m60_arith_cases.txt`](tests/differential/m6/m60_arith_cases.txt), 2,955
  cases over the cross product of the operand values where 64-bit arithmetic
  actually goes wrong — the range edges, both signs, zero, the identity and its
  negation — for `% // + - * & | ~ << >>`, unary minus and bitwise not, plus
  float `% // /` over infinities, both zeroes and NaN.
- [`m60_floatfmt_cases.txt`](tests/differential/m6/m60_floatfmt_cases.txt),
  7,917 doubles given as raw IEEE-754 bit patterns — every power of two, every
  power of ten and its two nearest neighbours, the subnormal and `DBL_MAX`
  boundaries, both zeroes, both NaN signs, and a 3,000-pattern pseudo-random
  sweep — each compared through `tostring` **and** through `..`, which are
  separate paths in the VM.
- [`m60_coerce_cases.txt`](tests/differential/m6/m60_coerce_cases.txt), 1,975
  cases over numeral-ish strings crossed with every operator, plus `tonumber`,
  `math.type` and `math.tointeger`. Both halves of each verdict are checked —
  the value **and** the subtype — because the defect this closed was one where
  the value was right and `math.type` was not.

All three match nmap's own Lua **exactly**. An arithmetic, formatting or
coercion divergence is never something to carry, so none of them has a list to
add to.

### Wrong answers

- [ ] `max_int_vs_float` — `math.maxinteger + 0.0 == math.maxinteger` is `true`
      here and `false` in Lua. The float cannot represent `maxinteger` exactly,
      and Lua's comparison accounts for that; piccolo's converts and compares.
## Milestone 6 stdlib — `string.pack` / `unpack` / `packsize` (`core::nse::stdlib::strpack`)

A port of `liblua/lstrlib.c:1385-1830`, gated by
[`m6_strpack_cases.txt`](tests/differential/m6/m6_strpack_cases.txt): 4,804
cases run end to end through the VM, compared with `liblua/` on every returned
value and its subtype, **with no exemption list**. Everything below is either a
C behaviour kept on purpose or a place the port is stricter than the C; none of
it changes a value a script can compute.

### Faithfully reproduced C quirks (deliberately *not* fixed)

- [x] `strpack-format-is-a-c-string`: the format ends at its first NUL, so
      `pack("i4\0junk", 1)` packs one integer and never looks at `junk`. The C
      loops `while (*fmt != '\0')`; a script that builds a format by
      concatenation can hit this, and "fixing" it would turn a silently-ignored
      tail into an error.
- [x] `strpack-x-consumes-its-operand`: `X` takes its alignment from the next
      option and swallows it — `Xi4` packs nothing. This is documented Lua
      ("which is otherwise ignored"), not an accident, but it reads like one.
- [x] `strpack-count-spills-into-next-option`: `getnum` stops reading digits
      once the count passes `(INT_MAX - 9) / 10`, and the remaining digits are
      then parsed as the next option. `c99999999999` is therefore "invalid
      format option '9'" rather than a size error.
- [x] `strpack-native-sizes-are-the-host-abi`: `h`, `i`, `l`, `T` and `!`'s
      default alignment are the host C ABI's, computed from `c_short`, `c_int`,
      `c_long`, `usize` and a `repr(C)` layout probe rather than written down.
      `l` is 8 bytes on LP64 Linux and 4 on LLP64 Windows, exactly as it is for
      the C build of nmap on the same machine.

### Security / robustness (divergence from the C, deliberately)

- [x] `strpack-z-is-a-bounded-search`: `unpack`'s `z` calls `strlen(data +
      pos)`, which is safe in C only because every Lua string carries a hidden
      NUL one past its end. Here it is a search of the slice; "no NUL before the
      end" is exactly the case the C rejects, so the observable result is the
      same and nothing depends on an invariant of another allocator.
- [x] `strpack-allocation-failure-is-a-lua-error`: the output buffer grows with
      `try_reserve`, so an allocation the system refuses —
      `pack("c2000000000", "")` asks for two gigabytes — raises "not enough
      memory", which a script can `pcall`, rather than aborting the process as a
      plain `Vec` push would. That matches the class of error the C raises. It
      is not a memory budget: under Linux overcommit the reservation usually
      succeeds and the pages are touched later, and the interned result is
      allocated by the VM's own collector, whose allocation failure is outside
      this module. A per-script memory budget belongs to the NSE runtime.
- [x] `strpack-checked-arithmetic`: every size, offset and running total is
      computed with checked arithmetic. The C relies on arguments that each sum
      cannot overflow — several of them sound — and under this workspace's
      `overflow-checks = true` the Rust equivalent of a wrong argument would be a
      process abort that `pcall` cannot contain.
- [x] `strpack-f32-conversion-is-defined`: `pack("f", 1e300)` converts an
      out-of-range double to `float`, which ISO C leaves undefined. Every IEEE
      target nmap ships for yields infinity, and Rust's `as` defines exactly that,
      so the bytes agree; the difference is only that this port's answer is
      guaranteed.

### Differences in error *messages* only

The corpus compares whether a call raises, not what it says, for the reasons
below. Every error is still raised in the same cases as the C.

- [x] `strpack-result-limit-is-fixed`: the C checks `luaL_checkstack(L, 2,
      "too many results")` per option, which fails once the Lua stack would pass
      `LUAI_MAXSTACK` — a million slots **less whatever the caller already
      holds**, so the exact point depends on call depth. This port raises the
      same error at a fixed 1,000,000, the C's ceiling at an empty stack. Every
      result consumes at least one format byte, so the count is bounded by the
      format's length either way.
- [x] `strpack-missing-argument-wording`: `str_pack` pushes a `nil` sentinel
      and then a buffer placeholder onto the stack before reading its
      arguments, so in PUC-Lua the first missing value is reported as "got nil"
      and the second as "got light userdata". This port says "got no value",
      which is what `luaL_typeerror` means to say.
- [x] `strpack-method-call-argument-number`: `luaL_argerror` renumbers
      arguments when the function was called as a method, so
      `("i1"):pack(300)` reports "#1" in PUC-Lua and "#2" here. The VM does not
      expose how a callback was invoked.
- [x] `strpack-no-position-prefix`: PUC-Lua prefixes every error with the
      caller's `chunk:LINE:`. That is the VM-wide defect ledgered above as
      `stdlib-errors-have-no-position`, not something this module can supply.

## Milestone 6 stdlib — Lua patterns: `string.find` / `match` / `gmatch` / `gsub` (`core::nse::stdlib::pattern`)

A port of `liblua/lstrlib.c:347-947`, gated by
[`m6_pattern_cases.txt`](tests/differential/m6/m6_pattern_cases.txt): 11,408
cases run end to end through the VM, compared with `liblua/` on every returned
value and its subtype **and on every error message**, with no exemption list.
The corpus includes every pattern literal in the shipped `nselib/` and
`scripts/` sources, run through all four functions against sixteen realistic
subjects. Error messages are compared because for the matcher the message is
the behaviour; the two kinds of message difference that remain are VM-wide and
listed at the end.

### Faithfully reproduced C quirks (deliberately *not* fixed)

- [x] `pattern-errors-are-lazy`: a malformed piece of a pattern is diagnosed
      only when the matcher reaches it. `("a"):find("b[")` is `nil`, not an
      error, because `b` fails before `[` is parsed; `("b"):find("b[")` raises
      "malformed pattern (missing ']')". Validating patterns up front would turn
      working scripts into failing ones.
- [x] `pattern-subject-reads-a-hidden-nul`: the C reads one byte past the
      subject's end, where every Lua string keeps a NUL. A frontier there sees
      `\0` as the next character — `%f[%z]` matches at the end, `%f[%A]` too —
      and `%b` with a NUL opener compares against it. The port reads a `0` at
      that offset instead of past the slice; the answers are the C's.
- [x] `pattern-position-backreference-never-matches`: `()%1` compares against
      the capture's length, which for a position capture is `CAP_POSITION`
      (-2) read as `size_t` — longer than any subject. It never matches and is
      not an error.
- [x] `pattern-gmatch-caret-is-literal`: `^` anchors `find`, `match` and
      `gsub`, but `gmatch` passes the pattern to the matcher whole, so there it
      is an ordinary character: `("a^b"):gmatch("^b")` yields `"^b"`.
- [x] `pattern-close-paren-is-not-special-to-find`: `find` searches literally
      for a pattern containing none of `^$*+?.([%-`, and `)` is not in that set,
      so `find("a)", ")")` is `2, 2` while `match("a)", ")")` raises "invalid
      pattern capture".
- [x] `pattern-classes-are-the-c-locale`: `%a`, `%w`, `%s` and the rest are
      ASCII-only and no byte at or above `0x80` is in any of them, because nmap
      runs in the C locale: `main.cc:120` only *queries* `setlocale`, and nothing
      in nmap sets `LC_CTYPE`. `%s` includes the vertical tab, as C's `isspace`
      does and Rust's `is_ascii_whitespace` does not.
- [x] `pattern-deprecated-z-class`: `%z` (a NUL) is still accepted, as Lua 5.4
      still accepts it; NSE scripts written for 5.1 use it.
- [x] `pattern-recursion-limit-is-maxccalls`: the matcher recurses at most 200
      levels (`MAXCCALLS`) and the 201st raises "pattern too complex", which a
      script can `pcall`. 199 matching `a?` items succeed and 200 fail, in both.

### Security / robustness (divergence from the C, deliberately)

- [x] `pattern-gmatch-depth-budget-leaks`: **a memory-safety defect in Lua
      5.4.8, reproduced in nmap's own `liblua/` build.** `gmatch` keeps its
      `MatchState`, recursion budget included, alive between calls of the
      iterator. `match` decrements the budget on entry and restores it only on
      a normal return, so an error raised mid-match — `pcall`-caught, so the
      iterator can be called again — leaves it lowered for every later call.
      After "pattern too complex" it is left at `-1`, where the `== 0` test
      never fires again, and the next call recurses as deep as the pattern
      allows. With a 2 MB pattern of `a?` and a 1 MB subject, the second
      `pcall(it)` kills the oracle with **SIGSEGV** (exit 139, C stack
      overflow); with 300 items it merely succeeds where the first call failed.
      The port builds a fresh state for every call, so every call gets the full
      budget and raises the same catchable error. Reaching it takes a pattern a
      script chose, not a subject a host chose, so it is not remotely
      triggerable through any shipped script; it is closed because the threat
      model treats scripts as untrusted too.
- [x] `pattern-gsub-allocation-failure-is-a-lua-error` — the `gsub` result
      buffer asks the VM's memory budget before it grows, then grows with
      `try_reserve`, so a buffer past the budget, or one the system refuses,
      raises "not enough memory", which a script can `pcall`, rather than
      aborting. The finished buffer, and every capture `find`/`match`/`gmatch`
      return, becomes a Lua string through the VM's `intern`, which refuses
      past the budget too (`vm-allocation-failure-aborts`, closed in M6.4b).
- [x] `pattern-gsub-yields-to-the-host-between-matches`: `gsub` is a VM
      sequence that spends one unit of fuel per replacement and returns to the
      host when the fuel runs out, so a long substitution no longer holds the
      interpreter for its whole duration. A single match still runs to
      completion; see the next entry.
- [x] `pattern-worst-case-time-is-bounded` (was `pattern-worst-case-time-is-the-cs`,
      open until this closed it). The C matcher is a backtracking search whose
      worst case is exponential in the number of quantified items, over a
      subject a remote host controls, and since a C function cannot be
      interrupted, `--script-timeout` cannot stop a match in progress. The port
      keeps the C's search and adds an **exact** failure memo: once a call has
      done more than 4,096 + 16-per-subject-byte computations — which a scan
      that never backtracks does not — it records every `(subject offset,
      pattern offset)` state proven to fail, with how many frames deeper than
      its own the failure went, and replays each later visit as the same
      failure, or as "pattern too complex" where the visit is deep enough that
      the C's re-run would cross `MAXCCALLS`. The expansion loops record every
      later start in a run they prove fails. Patterns with back-references,
      whose outcome depends on capture contents, are never memoised. Why this
      changes no answer and no error is argued on `Memo` in `pattern.rs`; it is
      held to that by the 11,408-case corpus run a second time with the memo
      recording from the first computation, by the fuzz target comparing memo on
      and off on every input, and by a test built so that only a reused failure
      crosses the limit (a replay that ignored the depth, or a height recorded
      one frame short, both fail it).

      | input (nmap's Lua vs the port, same answers) | C | port |
      |---|---|---|
      | `a?`×26 `a`×26 on 25 `a`s | 72 s | 0.003 s |
      | `(.-)a(.-)b(.-)c` over 64 KB of `a` | > 120 s | 0.15 s |
      | `.*.*.*x` over 20 KB | > 120 s | 0.03 s |
      | `(.*)</html>` over 72 KB without one | 57 s | 0.13 s |
      | plain `find(s, "a%dx")` over 1 MB, ×3 | 0.05 s | 0.14 s |

      The last row is the price: the bookkeeping the memo needs costs a plain
      linear scan about three times the C's time.

### Differences that belong to the VM, not to this module

- [x] `pattern-gsub-callback-may-yield`: a `gsub` replacement function or
      `__index` metamethod that calls `coroutine.yield` raises "attempt to yield
      across a C-call boundary" in PUC-Lua; here the yield goes through, and the
      substitution resumes when the coroutine does. The vendored VM is stackless,
      so every Rust callback can be suspended. Nothing that works in the C
      behaves differently: the only programs affected are ones the C rejects.
- [x] `pattern-no-position-prefix`: `luaL_error` prefixes its message with the
      calling Lua function's `chunk:LINE:`; a call made by `pcall` directly has
      no such prefix in either. That is `stdlib-errors-have-no-position`. The
      differential compares every message caught inside a case byte for byte,
      and discounts only this prefix on an error that escapes one.
- [x] `pattern-bad-argument-naming`: `luaL_argerror` names the function from
      the call site — `'find'` for a direct call, `'string.find'` for a tail
      call or a `pcall`, and a shifted argument number for a method call — so a
      method call on a receiver of the wrong type reads "calling 'find' on bad
      self" there and "bad argument #1 to 'find'" here. The binding always says
      `'find'` and never shifts. Argument errors are compared by status.

Five further differences were found by the adversarial hunt run against this
port: about 605,000 probes over nine areas (classes, quantifiers, captures,
`%b`/`%f`, `gsub`, `gmatch`/`init`, error paths and the recursion limit,
mutated real NSE patterns, and robustness under large inputs and memory caps),
every finding re-checked against `lstrlib.c`. None is a wrong answer from the
matcher. Each is reachable *through* these functions but is a defect of the
vendored VM, equally reachable from plain Lua code, so it is recorded here and
not fixed in this module. Four are closed by M6.4b (below); one is open:

- [x] `vm-allocation-failure-aborts` (closed in M6.4b) — PUC-Lua allocates
      every string through `luaM_`, which raises a catchable "not enough
      memory" when the system refuses. The VM's `Context::intern` aborted the
      process instead, so under a memory cap `pcall(string.match, s,
      "^((.*).).")` on a 100 MB subject returned `false, "not enough memory"`
      in C and killed the port with exit 134 — as did `string.upper` and
      `table.concat` on the same input. The VM now has a memory budget that
      refuses before the allocator does; see Milestone 6.4b.
- [x] `vm-no-c-call-depth-limit` (closed in M6.4b) — PUC-Lua counts nested
      C-to-Lua calls and raises "C stack overflow" at `LUAI_MAXCCALLS` (200); a
      `gsub` callback that calls `gsub` again fails at depth 196. The stackless
      VM counted nothing, so a runaway recursion — `local function f(c) return
      (c:gsub(".", f)) end` — grew the heap until something else stopped it
      (about 1.4 GB in 1.6 s). It now fails at depth 196, as in C.
- [x] `vm-index-chain-unbounded` (closed in M6.4b) — `luaV_finishget` stops
      an `__index` chain after `MAXTAGLOOP` (2,000) hops with "'__index' chain
      too long; possible loop"; `meta_ops::index` counted no hops, so a cyclic
      chain hung (fuel still bounded it) and a 2,500-table chain succeeded.
- [x] `vm-index-non-table-is-called` (closed in M6.4b) — an `__index` that is
      neither a function nor a table (a string, say) is *indexed* by PUC-Lua,
      through that value's own metatable; `meta_ops::index` tried to *call*
      it and raised.
- [ ] `vm-hex-float-double-rounding` — `read_hex_float` rounds after every
      digit, so `"0x3.00000000000011"` converts to exactly 3 and is accepted as
      an integer argument (`find`'s `init`, `gsub`'s count) where `l_str2d`
      rounds once and rejects it. A string-to-number coercion defect the M6.0
      coercion corpus did not reach.

The same hunt found one defect in this module, fixed before merge: `find`'s
plain search compared a window at every offset rather than jumping to
candidates as the C's `memchr` does — the same answers, 57 times slower on a
10 MB body searched for `"\r\n\r\n"`. It is now `memchr::memmem::find`.

## Milestone 6 stdlib — `string.format` (`core::nse::stdlib::strformat`)

A port of `liblua/lstrlib.c:990-1376` — Lua's validation of each conversion
specification — together with the `printf` behaviour behind it, gated by
[`m6_format_cases.txt`](tests/differential/m6/m6_format_cases.txt): 6,037
cases, compared on every value **and every error message**, with no exemption
list, including every literal format string in `nselib/` and `scripts/`. The
`nse_format` fuzz target adds a second oracle: for every specification Lua
accepts, it calls glibc's own `snprintf` in-process and requires the same bytes
(7.3 million inputs in three minutes, clean).

### Faithfully reproduced C behaviour (deliberately *not* "improved")

- [x] `format-validation-is-luas`: what is accepted is Lua's rule, not
      `printf`'s — flags in any order and repeated, width and precision of at
      most two digits, a specification of 22 bytes or more is "invalid format
      (too long)", and each conversion takes only its own flags, so `%#d`,
      `%05s` and `%.2c` are errors although `printf` would take them.
- [x] `format-check-order`: each conversion checks its argument and its
      specification in the C's order — the integer first for `%d`, the
      specification first for `%c` — so a call wrong in both ways reports the
      same error.
- [x] `format-s-keeps-long-strings-whole`: `%s` with no modifiers copies the
      string whole, NUL bytes included; with modifiers it rejects NUL bytes
      ("string contains zeros") and copies a string of 100 bytes or more whole,
      ignoring the width, unless a precision is given.
- [x] `format-q-writes-hex-floats`: `%q` writes every float in hexadecimal
      (`2.0` is `0x1p+1`), `math.mininteger` as `0x8000000000000000`, the
      infinities as `1e9999`/`-1e9999` and NaN as `(0/0)`, and escapes a
      control byte as `\ddd` only when a digit follows it.
- [x] `format-nan-has-a-sign`: `0/0` is a NaN with its sign bit set on x86,
      and glibc prints `-nan` for it; so does the port.

### Platform

- [x] `format-printf-is-glibcs`: the oracle is nmap's Lua built on Linux,
      where `%a` and every other conversion go through glibc's `printf`, and
      the port reproduces that on every platform. A Windows build of C nmap
      differs in two ways: `luaconf.h` defines `LUA_USE_C89` for Windows, so
      `%a` uses Lua's own formatter, which raises "modifiers for format
      '%a'/'%A' not implemented" for `%.3a` and prints a subnormal as `0x1p-1074`
      rather than `0x0.0000000000001p-1022`; and the C runtime's `printf`
      prints NaN in its own way. No shipped script uses `%a`.

### Security / robustness (divergence from the C, deliberately)

- [x] `format-has-no-item-buffer`: the C formats each item into a fixed buffer
      whose size it argues from the specification (`MAX_ITEM`, `MAX_ITEMF`).
      Here each item is built in a `Vec` grown with `try_reserve`, so there is
      no bound to argue and a refused allocation is the catchable "not enough
      memory". The output buffer asks the VM's memory budget before it grows,
      and the finished string goes through the VM's `intern`, which refuses
      past it (`vm-allocation-failure-aborts`, closed in M6.4b).

### Differences that belong to the VM, not to this module

- [x] `format-bad-argument-naming`: as `pattern-bad-argument-naming` — the
      binding always says `'format'`, where PUC-Lua says `'string.format'`
      for a call made by `pcall` or in tail position. The corpus rewrites that
      one name inside its batches and compares the rest of each message.
- [x] `format-tostring-of-references`: `%s` uses the VM's own `tostring`.
      Until M6.4c2 a table printed as `<table 0x…>` where PUC-Lua prints
      `table: 0x…`; vendored patch `0011` now prints `type: 0x…` as
      `luaL_tolstring` does, for `%s` and `tostring` alike. Since M6.6 step b
      (patch `0012`, E7) a metatable's `__name`, when it is a string, names
      the kind as in PUC-Lua: `lpeg-pattern: 0x…`, `My.Type: 0x…` (pinned by
      `name_is_honoured_by_tostring_and_type_errors` and the LPeg corpus's
      `J.kind`). The name is printed as `%s` prints it, up to its first NUL
      and byte for byte (`meta_ops::name_metafield`; corrected after the step
      b review, which found the whole name copied: pinned by
      `name_is_read_as_the_c_reads_it` and rows `J.name.*`). The address
      differs between runs in both.
- [x] `format-tostring-may-yield`: a `__tostring` metamethod called by `%s`
      runs as a VM call, so it may yield, where PUC-Lua raises "attempt to
      yield across a C-call boundary" — as for `gsub` callbacks.

## Milestone 6 stdlib — the tail: `_G`, `rawequal`, `xpcall`, `load`, `coroutine.wrap`, `string.rep` (`core::nse::stdlib::base`, `::strrep`)

The last of the approved standard-library functions: bindings to the VM's own
call, resume and compile machinery, plus a port of `lstrlib.c`'s `str_rep`.
Gated by [`m6_tail_cases.txt`](tests/differential/m6/m6_tail_cases.txt): 1,019
cases (2,742 since the base-library port, below) compared with `liblua/` on
every value **and every error message**, with
no exemption list. The `nse_tail` fuzz target checks `string.rep` against a
naive concatenation and the C's size bound, and `chunk_id` against a
transliteration of `luaO_chunkid` into a 60-byte buffer (2.9 million inputs in
three minutes, clean).

The first probe of these bindings against the oracle found three defects in
them, fixed before the corpus was written: a reader function's error escaped
`load` instead of being returned as `nil, err`; a successful `load` returned a
trailing `nil`; and a reader returning a number was refused, where
`lua_isstring` accepts and converts it — and the C then reads forever if the
reader never stops, since a number is never the empty string.

### Security / robustness (divergence from the C, deliberately)

- [x] `load-never-loads-bytecode`: PUC-Lua's `load` accepts a precompiled chunk
      by default (mode `"bt"`), and `lundump.c` does not verify bytecode: a
      crafted binary chunk reads and writes outside the VM's own memory. This
      port refuses every chunk whose first byte is `ESC`, whatever the mode,
      returning `nil, "attempt to load a binary chunk (this VM loads only
      text)"`; the vendored VM has no bytecode loader in any case. A mode that
      excludes the chunk's kind gets the C's own message, byte for byte. No
      shipped script loads bytecode — `load` appears in two, both on text.
- [x] `strrep-empty-does-not-loop`: `string.rep("", math.maxinteger)` returns
      `""` immediately here. The C runs its copy loop `n` times regardless of
      the result's size — 2^63 iterations of copying nothing, a hang
      (measured: killed after 20 s). Same answer, without the loop.
- [x] `strrep-allocation-is-fallible`: the result's size is put to the VM's
      memory budget, then reserved with `try_reserve_exact`, before it is
      filled, so a result under the C's `MAXSIZE` bound that the budget or the
      system refuses is the catchable "not enough memory" — not a gigabyte
      buffer an overcommitting allocator grants and then cannot back
      (`vm-allocation-failure-aborts`, closed in M6.4b).

### Faithfully reproduced C behaviour (deliberately *not* "improved")

- [x] `strrep-size-bound-is-the-cs`: a result is refused with "resulting string
      too large" exactly when `l + lsep > MAXSIZE / n` (`MAXSIZE` = `INT_MAX`),
      which counts the separator once per copy — one more than the result
      holds. Unit-tested on both sides of the bound without building it.
- [x] `xpcall-handler-sees-its-own-errors`: an error raised *inside* the
      message handler goes back through the handler, and the first value any
      run of it returns is the message — so a handler that fails once and then
      succeeds yields the second run's answer, as in the C.
- [x] `load-chunk-names-are-the-cs`: a load error is named as `luaO_chunkid`
      names it — `=name` as `name`, `@file` as `file` or `...` and its last 56
      bytes, anything else as `[string "first line..."]` cut at 45 bytes — and
      the name is read as a C string, ending at its first NUL.

### Differences that belong to these bindings, observable only at the edges

- [x] `xpcall-handler-run-count` (matched since M6.4b): the C re-runs a
      failing handler, each run one C level above the error it handles, until
      the levels reach `LUAI_MAXCCALLS / 10 * 11` (220) — 214 runs from a chunk
      called by `pcall`, fewer when nested inside other `pcall`s — then
      reports "error in error handling". The port counted runs up to 220 at
      any depth; the VM now counts C levels, and calls the handler at the
      C's level, so a handler that counts its own runs sees the C's number.
- [x] `xpcall-handler-runs-after-unwind`: PUC-Lua calls the handler at the
      point of the error, before the stack unwinds, which is what lets
      `debug.traceback` in a handler show the failing frame. Here the handler
      runs after the protected call has unwound, so a handler that calls
      `debug.traceback` (provided since M6.4c1, `debug-is-introspection-only`)
      does not show the failing frame. No shipped script calls `xpcall`.

### Differences in error *messages* only

- [x] `load-syntax-error-wording`: a syntax error has the C's shape and prefix,
      `chunkid:line:`, compared exactly; the message after it is the vendored
      compiler's ("unexpected end of token stream", where `llex.c` says
      "unexpected symbol near <eof>"). The corpus compares the prefix.
- [x] `tail-bad-argument-naming`: as `pattern-bad-argument-naming` — the
      bindings say `'rep'`, `'char'`, `'wrap'`, `'status'`, `'insert'` and so
      on where PUC-Lua names a function called by `pcall` by its global path,
      `'string.rep'`, `'coroutine.status'`, `'table.insert'`; called by its
      field from Lua (`coroutine.status(5)`) the C says the short name too.
      The base library's own names are the same either way. `ipairs`'s
      iterator, which the C finds no name for, is `'?'`. The corpus rewrites
      the `string.`, `coroutine.` and `table.` prefixes inside its chunks and
      compares the rest.
- [x] `tail-no-position-prefix` — **closed by the base-library port.**
      `auxwrap` prefixes a string error leaving a `coroutine.wrap` function
      with the caller's `chunk:LINE:`, and `generic_reader`'s "reader
      function must return a string" carries the same prefix; both now do
      here (rows `wrap_many_values`, `co_wrap_*_positioned`,
      `load_reader_bad_*`).

### Differences that belong to the VM, not to these bindings

- [x] `wrap-keeps-the-caller-frame` — **avoided here, open in the VM.** When a
      callback resumes a coroutine with nothing left to run in the caller, the
      executor tail-calls the resume by dropping the caller's thread, and the
      coroutine becomes the bottom of the thread stack. Inside it,
      `coroutine.running()` then reports the main thread, and a `yield`
      suspends the whole executor — which the NSE runtime would take for a
      script waiting on I/O. `coroutine.wrap` always resumes with a
      pass-through continuation so that this cannot happen (pinned by the
      `wrap_tail_*` cases). The VM's own non-standard `coroutine.continue`
      still resumes that way; see `vm-nonstandard-coroutine-functions`.
- [ ] `vm-vararg-outside-vararg-function` — `function f() return ... end`
      compiles; PUC-Lua rejects it ("cannot use '...' outside a vararg
      function"). The VM accepts a program the C refuses.
- [x] `vm-nonstandard-coroutine-functions` — the VM's `coroutine` table has
      `continue` and `yieldto`, which Lua 5.4 does not, and `continue`
      resumes in the way `wrap-keeps-the-caller-frame` describes. **Closed
      in M6.4c2:** the NSE state removes both before any script runs, since
      a script resuming with `continue` would suspend the executor the
      scheduler drives. A test checks they are gone.

- [x] `stdlib-type-errors-ignore-name` — **closed in M6.6 step b.** The
      stdlib's type-error helper (`stdlib::type_error`) named a userdata
      `userdata`, where PUC-Lua's `luaL_typeerror` uses the metatable's
      `__name` and 7.94 says `got FILE*` (measured in M6.6 Phase 0). It now
      names a value as `luaL_typeerror` does: by the raw `__name` of the
      metatable of any value that has one — `got FILE*`, `got lpeg-pattern`,
      and every string `got Str` once the string metatable holds `__name =
      'Str'` — up to its first NUL and byte for byte (the stdlib's argument
      errors carry bytes since the step b review, which found the VM's
      `objtypename` used here: lossy, NUL kept, tables and userdata only),
      and the type for a `__name` that is not a string. `tostring` was fixed
      with it (`format-tostring-of-references`). Pinned by the LPeg corpus's
      `J.typeerr` and `J.name.te.*` rows, `name_is_read_as_the_c_reads_it`
      and `name_is_honoured_by_tostring_and_type_errors`; every M6 stdlib and
      io corpus still passes (`docs/M6.6-ANALYSIS.md`, E7). The VM's own
      errors ("attempt to call a X value") keep `luaT_objtypename`'s rule,
      tables and userdata only, as the C does; they still print a `__name`
      whole and as UTF-8 (lossily), where the C's `%s` stops at a NUL —
      open, and only a `__name` holding a NUL or a byte past ASCII shows it.

## Milestone 6 stdlib — the base and coroutine libraries (`core::nse::stdlib::base`) and table borders (vendored VM patch `0013`)

`lbaselib.c` and `lcorolib.c` ported first-party, replacing the vendored VM's
own base and coroutine functions, which no corpus had reached: `pcall`,
`rawlen`/`rawget`/`rawset`, `next`/`pairs`/`ipairs`, `select`, `type`,
`tostring`, `tonumber`, `getmetatable`/`setmetatable`, `collectgarbage`,
`assert`, `error`, `warn` (new), and `coroutine.create`/`resume`/`status`/
`running`/`isyieldable` (new)/`close` (new) beside the existing `rawequal`,
`xpcall`, `load` and `wrap`. With them `string.char`, the string metatable's
arithmetic metamethods (`lstrlib.c`'s `stringmetamethods`) and the argument
checks of `table.insert`, `table.remove` and `table.concat`. Every message
is the C's, positioned as `luaL_where(L, 1)` positions it. Left to others,
each for its reason: `print` (the `io` binding, `iolib`), `dofile` and
`loadfile` (absent, `require-searches-only-nselib`), the work of the three
table functions after their checks, `table.sort` and `coroutine.yield` (the
VM's, below).

Gated by [`m6_tail_cases.txt`](tests/differential/m6/m6_tail_cases.txt),
now 2,742 cases (1,723 added: sections G-J and two rows of `load`'s
reader), compared with `liblua/` on every
value and every message, escaped errors and their positions included, with no
exemption list; by in-module tests Miri runs; by `lua_semantics_differential`
for the VM's half; and by `base_differential` (since the M6.6 retrospective;
before, a one-off scratch measurement): the prerule probe
`oracle/m6_base_probe.nse`, run under nmap 7.94 (`regen_m6_base.sh`, live
in CI) and through the port's own NSE runtime, 67 rows and `warn`'s output
byte for byte, every line equal but 7, each pinned exactly to the port's
answer and still required to differ from 7.94's: the three `#t` rows of
stage 2 (`vm-table-border-is-not-luas`, below) and four errors of
functions `pcall` calls directly, which the C names from `package.loaded`
(`'string.char'`, `'coroutine.create'`, `'table.insert'`,
`'table.remove'`) and the port by their own names
(`stdlib-bad-argument-naming`). Fuzzed by `nse_tail` (`chunk_id`) and, since
the M6.6 retrospective, `nse_tonumber`: `tonumber(s, base)`'s `str2int`
against a transliteration of `lbaselib.c`'s `b_str2int`, and the VM's
`tonumber(s)` against one of `lobject.c`'s `l_str2int`.

### Behaviour now matched that the corpora pin

- [x] `vm-pcall-raises-for-a-non-callable` — `pcall(nil)` raised "attempt
      to call a nil value" where PUC-Lua returns `false` and the message, so
      a script holding a nil function died where nmap's goes on; `pcall()`
      is now `luaL_checkany`'s error. The call keeps its C level (patch
      `0009`'s counting holds: `limits_differential` passes). Rows
      `base_arg_pcall_*`, `base_pcall_*`.
- [x] `vm-pairs-returns-two-values` — `pairs` and `ipairs` returned two
      values; they return three (`next, t, nil`; `ipairsaux, t, 0`), a
      `__pairs`'s results are cut or padded to three, and `ipairs` reads
      through `__index` with its own iterator. Rows `base_arg_pairs_*`,
      `base_pairs_*`, `base_ipairs_*`.
- [x] `vm-raw-access-argument-checks` — `rawlen("abc")` raised (it is 3),
      `rawset(t, k)` and `rawget(t)` succeeded (the C requires the value and
      the key). Rows `base_rawlen_*`, `base_rawset_*`, `base_rawget_*`.
- [x] `vm-protected-metatable-ignored` — `getmetatable` ignored
      `__metatable` and `setmetatable` overwrote a protected metatable;
      "cannot change a protected metatable" now, and the field stands in for
      the metatable. Rows `base_getmt_*`, `base_setmt_*`.
- [x] `vm-collectgarbage-options-raise` — every option but `"count"`
      raised; each now answers what `lua_gc` answers: 0 for `"collect"`,
      `"stop"`, `"restart"`; the previous mode for `"generational"` and
      `"incremental"` (incremental to start with, as `luaL_newstate` leaves
      nmap's state; the standalone `lua` starts generational, so no corpus row
      shows the starting mode, and the 7.94 probe pins it); the previous
      value for `"setpause"`/`"setstepmul"`, kept as `setgcparam` keeps it, a
      quarter in a byte. Rows `base_cg_*`.
- [x] `vm-tostring-accepts-any-result` — a `__tostring` returning a table
      was returned; it is "'__tostring' must return a string", and a number
      it returns is converted. Rows `base_tostring_*`.
- [x] `vm-coroutine-normal-reported-running` — a coroutine that resumed
      another said "running" (C: "normal"). Rows `co_*`; `base_differential`'s
      `status_normal`.
- [x] `vm-coroutine-resume-messages` — resuming a dead or running coroutine
      gave "bad thread mode: …" (C: "cannot resume dead coroutine", "cannot
      resume non-suspended coroutine"). Rows `co_*`; `base_differential`'s
      `resume_dead`.
- [x] `vm-coroutine-create-accepts-callables` — `coroutine.create` took a
      callable table (C: "function expected"). Rows `co_*`;
      `base_differential`'s `create_table`.
- [x] `coroutine-close-and-isyieldable-missing` — both now exist. `close`
      returns `false` and the error for a coroutine that died of one (kept,
      weakly keyed, from its resume until it is closed, once) and refuses a
      running or normal one; `isyieldable` is whether the coroutine is not a
      main thread — true inside an NSE script, false at the top of a chunk —
      and a main thread is known by `coroutine.running`, which is the only way
      Lua code can hold one. Rows `co_close_*`, `co_isyieldable_*`.
- [x] `vm-string-metatable-has-no-arithmetic` — the string metatable held
      only `__index`; it has `lstrlib.c`'s eight arithmetic metamethods, which
      a script that looks one up and calls it gets: `getmetatable("").__add("3",
      4)` is 7, and with one argument the operation is on it twice, as
      `tonum`'s pushes leave the C's stack (`__add("3")` is 6). Rows `str_*`.
- [x] `vm-next-normalises-float-keys` — `next(t, 1.0)` went on from key 1;
      the C looks a float key up as a float, finds none, and raises "invalid
      key to 'next'". Row `base_next_float_key`.
- [x] `table-checks-the-vms` — `table.insert` with four arguments succeeded,
      and positions out of range, a bad separator and a value `concat`
      cannot join had the VM's words; the C's checks run first now. Rows
      `tab_*`.

### Differences, open and documented

- [ ] `vm-table-border-is-not-luas` — `#t` on a table with holes is one of
      its borders in both, and which one depends on the size of the array
      part. Patch `0013` (stage 1) searches as `luaH_getn` searches and sizes
      the array as PUC-Lua does wherever that is decided at once: a
      constructor's `SETLIST` (`{...}`, `{f()}`, `{1, nil, 3}`), `table.pack`,
      exact growth, `table.insert`'s doubling. On 1,500 random rows against
      the tree's Lua: B (dense, then holes) and D (constructors with nils)
      300/300, from 284 and 258; A (sparse assignment) 254/300 from 229, C
      (copying nil-holed lists) 268/300 from 241, E (integer keys among string
      keys) 228/300 from 204. What remains (stage 2) is the array size
      PUC-Lua reaches through the rehashes of its node vector — powers of
      two, filled by every new key, string keys included, and shrinking the
      array — and `luaH_getn`'s `alimit` hint, which a `#` changes for the
      next: `t[1],t[2],t[4],t[6],t[8]` is 8 there and 4 here, and two `#`s
      across a deletion give `7,6` there and `7,3` here. A model of
      `ltable.c` (the scoping report's `luatable.py`) matches the C on all
      1,500 integer-key rows, so the gap can be closed; it cannot be closed
      for a table whose string (or reference) keys were deleted, because
      there the C's own answer follows its string hash seed, which comes
      from the time and addresses (`lstate.c:71`): one such row gave 0 or 16
      across six oracle runs. No corpus row deletes string keys and then takes
      `#`. The shipped tree takes `#` of a list with nils in `rmi.lua`'s
      `dbg`/`doh` (`{...}`, fixed by stage 1), `stdnse.format_output_sub`,
      `redis.lua` and `mssql.lua`'s `list_of`. Pinned by `m60_semantics`:
      the 18 `border_*` rows that match (each needs one piece of stage 1),
      and `border_sparse_assign`, `border_len_twice`, `border_insert_holes`
      in `KNOWN_DIVERGENCES`; and by `base_differential`'s `border_sparse`,
      `border_len_twice` and `border_insert_holes`, each pinned to the
      port's answer beside nmap 7.94's (4, `7,3` and `x` at 5; 7.94: 8,
      `7,6` and `x` at 9).
- [ ] `string-dump-absent` — `string.dump` does not exist: the VM has no
      bytecode format, and `load` refuses binary chunks
      (`load-never-loads-bytecode`). No shipped script calls it. Pinned by
      `m60_semantics`'s `string_dump_absent`.
- [ ] `vm-string-arith-hooks-ignored` — the VM does arithmetic on strings
      itself, as the string metatable's metamethods would, and never calls
      them; so replacing `getmetatable("").__add` changes `"1" + 1` in C
      ("hooked") and not here (2). Making it take effect would put a lookup
      on every string operand's arithmetic. No shipped code touches the
      string metatable. Pinned by `string_arith_hook_ignored` (it puts the
      metamethod back).
- [ ] `vm-sort-is-not-luas-quicksort` — the VM's `table.sort` is a stable
      merge sort written in Lua (`table/sort.lua`), so elements its order
      function finds equal come out in their input order, where the C's
      quicksort permutes them (twelve records sorted on `i % 3`:
      `12,9,3,6,1,4,7,10,2,8,11,5` there, `12,9,6,3,10,7,4,1,11,8,5,2`
      here); an inconsistent order function never raises "invalid order
      function for sorting" (the C detects it only inside its partition
      loop); and the order function is called in another sequence. A script
      that sorts records with ties prints them in another order. Pinned by
      `sort_tie_order` and `sort_invalid_order`. Closing it is porting
      `ltablib.c`'s `auxsort` (its pivot is randomised past 100 elements,
      from the clock, so the C is not deterministic there either).
- [ ] `vm-sort-comparator-may-yield` — `table.sort` calls its order function
      from Lua, so a `coroutine.yield` in it yields, where PUC-Lua raises
      "attempt to yield across a C-call boundary", and `coroutine.isyieldable()`
      in it is true where the C's is false; as `pattern-gsub-callback-may-yield`
      is for `gsub` (where `isyieldable` is true here too). Only programs the
      C rejects behave differently. Pinned by `sort_comparator_yield` and
      `sort_comparator_isyieldable`.
- [ ] `vm-table-library-argument-checks` — what the first-party checks of
      `table.insert`, `table.remove` and `table.concat` cannot see ahead of
      the VM's own work, which they hand the call to: a table with `__len`
      (the bounds error of a position is the VM's "Invalid index passed to
      table.insert", and `__len` is called after the argument count is
      checked, not before), a `concat` over a table with `__index` (a value
      it cannot join is the VM's "attempt to concatenate a table value"), a
      non-table that has the metamethods to behave as one (the C accepts it,
      the VM raises its type error), and the other table functions'
      argument errors (`sort`, `unpack`, `move`), which are the VM's. Pinned
      by `insert_len_mt_bounds`, `remove_len_mt_bounds` and
      `concat_index_mt_value`.
- [ ] `vm-collectgarbage-drives-no-collector` — `collectgarbage` answers as
      `lua_gc` would, but the collector is the VM's, on its own schedule:
      `"collect"` and `"step"` collect nothing (`"step"` reports that no cycle
      finished, which in C depends on the heap), `"stop"` stops nothing (only
      `"isrunning"` reports it), and the pause and step multiplier are kept to
      be reported, not used. `"count"` is the VM's heap. nmap calls it twice,
      as hints (`nse_main.lua`, which the prelude stubs).
- [ ] `vm-yield-from-a-main-thread` — `coroutine.yield` (the VM's) in a main
      thread suspends the executor, handing the values to whoever steps it,
      where PUC-Lua raises "attempt to yield from outside a coroutine"; a
      chunk's `pcall(coroutine.yield, 1)` ends the chunk with 1. In the NSE
      runtime the only main thread is the engine's own, which does not
      yield; every script runs in a coroutine, where `yield` is the C's, and
      `coroutine.isyieldable()` says so (true; false only in a main thread).
      Found while porting `isyieldable`; not changed, because the executor's
      suspension is how the embedding drives the VM. Pinned by
      `yield_outside_coroutine`.

## Milestone 6.3 — the `nmap` module's non-I/O half (`core::nse::nmaplib`) and `--script-args` (`core::nse::scriptargs`)

Two gates, both against nmap itself:

- **`--script-args`**: [`m63_args_cases.txt`](tests/differential/m6/m63_args_cases.txt),
  20,517 inputs run through `nse_main.lua:1245-1291` — the joining of
  `--script-args-file` and `--script-args`, and the LPeg grammar — sliced
  verbatim and run on nmap's own Lua and LPeg. It includes every
  `--script-args` example in the shipped documentation and every string of up
  to four bytes over the grammar's alphabet. A sample of 417 was also checked
  against the nmap 7.94 binary. No exemption list.
- **The module**: [`m63_nmap_golden.txt`](tests/differential/m6/m63_nmap_golden.txt),
  written by running nmap 7.94 over loopback fixtures in ten scenarios
  (options, script arguments, `-sV` with and without `--allports`, UDP, IPv6,
  selection by name and by category). The IPv6 scenario needs IPv6 loopback,
  so the committed golden, generated without it, has nine. CI's differential
  job regenerates the golden live with all ten. In each, the probe
  [`m63_probe.nse`](tests/differential/m6/oracle/m63_probe.nse) prints about
  190 lines: the host table, every port reached through `get_ports` and
  `get_port_state`, and a battery of calls, mutations and error messages.
  The port runs the same probe against the same host and must print the same
  bytes and log the same lines. CI also regenerates the golden live. The oracle is the
  distribution's nmap 7.94, whose `nse_nmaplib.cc` differs from this
  repository's only inside `nmap.resolve`, an I/O function outside M6.3.

### Faithfully reproduced C behaviour (deliberately *not* "improved")

- [x] `nmaplib-get-ports-crosses-protocols`: `PortList::nextPort` falls through
      from TCP to UDP to SCTP once the current port's list runs out, whatever
      protocol was asked for. So a `get_ports(host, p, "tcp", "open")` loop
      continues into the open UDP ports. The `udp` scenario's chains show it.
- [x] `nmaplib-port-lookup-crosses-protocols`: `nseU_getport` walks the same
      chain comparing only numbers. A port table naming an unscanned TCP port
      therefore matches a scanned UDP port of the same number.
- [x] `nmaplib-integers-are-truncated`: a port table's `number` is cast to
      `int`, `port_is_excluded`'s port to `unsigned short`, and
      `get_random_bytes`' length to `int`. So `2^32 + 80` names port 80, and
      `2^32 + 3` random bytes is three.
- [x] `nmaplib-checks-happen-in-the-cs-order`:
      - `set_port_state` checks the new state only once the port is found, so a
        bad state for an unscanned port is no error;
      - `set_port_version` checks its probe state before anything else;
      - `get_ports` checks the protocol and state before the port table.
- [x] `nmaplib-strings-are-c-strings`: protocol names, log messages, new
      targets and every version field end at their first NUL. The version
      fields are then cut to the C's lengths (80, 256 or 32 bytes), with
      unprintable bytes replaced by `.` (`cstringSanityCheck`). A hard match
      never keeps a fingerprint.
- [x] `nmaplib-version-intensity-is-cached`: the first call outside a
      by-name selection fixes the answer for the rest of the run (a `static
      int` in the C). A script-intensity outside 0-9 is used anyway, with the
      C's warning.
- [x] `nmaplib-name-confidence-is-a-float`: `lua_pushnumber`, so
      `port.version.name_confidence` is `10.0`, not `10`.
- [x] `nmaplib-os-classes-are-the-overall-ones`: every entry of `host.os`
      carries the same `classes`, the overall classification, because that is
      what the C passes for each match. `host.os` exists only for one to eight
      perfect matches.
- [x] `nmaplib-add-targets-counts-oddly`: an empty target "succeeds" exactly
      when the queue is non-empty, because `NewTargets::push` returns the
      queue's length. A target already seen counts as added. The first
      failure stops the loop before later arguments are even type-checked.
- [x] `script-args-grammar-quirks`: the grammar has no end anchor, so
      `a=1},junk` is `{a="1"}`. An unquoted string can be empty, so `{}` is
      `{""}` and `a,,b` has three elements. A `--script-args-file` without
      `--script-args` gains a trailing `""`, because nmap defaults the
      latter to the empty string and still joins it. A backslash in quotes
      escapes only a backslash or the quote.

### Security / robustness (divergence from the C, deliberately)

- [x] `nmaplib-host-token-cannot-dangle`: the C stores a raw `Target *` in every
      host table's `_Target` field and trusts it on the way back in. A host
      table kept past its host group (in `nmap.registry`, say) and passed to
      `get_port_state` later dereferences a `Target` that may have been freed.
      Here `_Target` is an opaque userdata naming the host's group and index.
      A stale one is ignored, and the lookup falls back to the table's `ip`
      and `targetname`, as the C does when `_Target` is absent. Scripts see a
      `userdata` in both.
- [x] `nmaplib-set-port-version-option-overread` (found by the M6.4d
      retrospective): `l_set_port_version`'s probe-state list
      (`nse_nmaplib.cc:556`) has no terminating `NULL`, so for an unknown
      state `luaL_checkoption` reads past it. The index it returns then reads
      past the parallel `opversion` array (CWE-125). The port raises `invalid
      option`, as the list would if it ended properly. The M6.3 probe passed
      nmap an unknown state, so the golden recorded what that undefined
      behaviour happened to do. That case is gone from the probe, and a unit
      test (`an_unknown_probe_state_is_an_invalid_option`) pins the port's
      error instead.
- [x] `nse-script-args-depth-ceiling`: as `nse-selection-depth-ceiling`, nmap
      parses `--script-args` with LPeg on a 100-slot backtrack stack, and
      refuses nesting past 10 (keyed values), 12 (list siblings) or 14 (bare
      values) levels with "too many pending calls/choices". This port parses
      up to [`MAX_DEPTH`] (128) levels. The corpus's `depth_*` probes pin
      that direction, 30 of them past the C's ceiling, and any other case
      the oracle refuses that way fails the gate.
- [x] `script-args-whitespace-is-linear`: a long run of whitespace inside an
      unquoted string makes the grammar's predicate rescan the run from every
      position, which is quadratic in LPeg and in a literal port. Here the run
      is consumed whole when no delimiter follows it, giving the same answer in
      linear time.

### Differences that belong to the harness or the VM

- [x] `nmaplib-bad-argument-naming`: as `pattern-bad-argument-naming`, the
      binding says `'get_ports'` where PUC-Lua names a function called by
      `pcall` `'nmap.get_ports'`. The probe rewrites that one name and compares
      the rest.
- [x] `nmaplib-fields-read-raw`: host, port and version tables are read with
      raw access, where `lua_getfield` would consult an `__index` metamethod.
      This matters only for a proxy table passed in place of the tables NSE
      builds, which are plain.
- [x] `nmaplib-cpe-iteration-order`: `set_port_version` collects
      `version.cpe` in the VM's traversal order. For a sequence that is index
      order in both, while for other keys the two VMs may differ.
- [x] `nmaplib-io-half-later`: `new_socket`, `new_dnet`, `get_interface_info`,
      `mutex`, `condvar` and `resolve` exist but raise "not available before
      M6.4". So do the `nmap.socket` and `nmap.dnet` tables, which are absent.
      They need sockets or NSE's scheduler. This is staging, not a choice.

### What the differential does not reach

The loopback scenarios cannot produce OS results, traceroute hops or MAC
addresses, a post-scan phase, or a host table from an earlier host group. These
are covered by in-module tests that Miri runs. Some facts are compared by type
only, being system facts that differ between hosts: the interface list, the
DNS servers, `fetchfile`'s path, clocks and random bytes. A few host facts
have no source in `-oX`, so the golden takes them from the probe itself and
the comparison checks only how the port renders them: the interface and its
MTU, the source address, `directly_connected` and the timing estimates.

### Open, found later

- [x] `nmaplib-unknown-service-name` — **a port defect, found in M6.6 Phase 0;
      fixed in M6.6 step a.**
      - **In C.** `nmap-services` names 15,316 entries `unknown`, and C stores
        them with `s_name = NULL` (`services.cc:228-232`). So under 7.94 both
        `port.service` and `nmapdb.getservbyport` give nil for those ports.
      - **Was here.** `ServiceTable::service_name` returned `Some("unknown")`,
        and it reached scripts through `deductions` and `set_port_version`
        (`nmaplib.rs`). Measured on 4/tcp: 7.94's script saw
        `4=nil/nil/closed`; the port's saw `4=unknown/string/closed`.
      - **Fix.** Scripts read `ServiceTable::stored_name`, which is nil for
        those entries as C's `s_name` is; `port.version.name_confidence` stays
        3 and `service_dtype` stays `table`, and so does `set_port_version`'s
        fallback to the table (`portlist.cc:337-341`). The entries stay in the
        table, so `-p unknown` still selects them.
      - **Output, fixed in the M6.6 review.** Step a left XML and grepable
        output printing `<service name="unknown" method="table" conf="3"/>` and
        `4/closed/tcp//unknown///`, and a test pinned that; 7.94 prints neither
        (`output.cc:755`, `:783`: only when `sd.name || sd.service_fp ||
        sd.service_tunnel`). Now a port with no name — named `unknown`, or not
        in `nmap-services` at all — has no `<service>` element and an empty
        grepable service field, and normal output still prints `unknown`.
        Measured on 7.94 and the port, `-p 1,4,46023` over loopback, all three
        formats identical in what they say of the service.
      - **Gated** by the `service-names` scenario of `scripts_differential`
        (7.94 and the port both see `4/tcp closed service=nil/nil name=nil/nil
        conf=3.0 dtype=table nmapdb=nil`, and after `set_port_version(...,
        "incomplete")` `set 4/tcp name=nil/nil conf=3.0 dtype=table`), by
        `nmapdb_differential`'s 12,145 sweep lines, by
        `a_port_with_no_service_name_has_no_xml_or_grepable_service` and
        `sv_marks_unconfirmed_open_names_as_7_94_does` (`core::output`),
        `set_port_version_falls_back_to_the_stored_name` (`core::nse::nmaplib`)
        and `unknown_entries_have_no_stored_name_but_stay_in_the_table`
        (`core::ports`), and by sabotage: dropping the filter fails both
        differentials, using `service_name` in the `set_port_version` fallback
        fails the scenario and the unit test (M6.6 review S19), deleting the
        entries fails `-p unknown`, and an XML renderer that prints
        `name="unknown"` again fails the output test.

## Milestone 6.4a — errors the VM raises, and the numeric `for` (vendored VM patch `0008`)

Before scripts get sockets, the errors they catch have to be what nmap's Lua
gives them. They were not: an error the VM raised itself reached `pcall` as a
userdata whose text was "operator error", and `error('x')` came back without
its position. Patch `0008` (`crates/vendor/piccolo/patches/`) raises every
such error as a Lua string, in PUC-Lua's words. That covers `ldebug.c`'s type,
concatenation, operand and order errors, `lstrlib.c`'s string arithmetic,
`__name` type names, division by zero and table keys. Each carries the
failing instruction's `chunk:LINE:`. The patch also gives `error` its levels
and `assert` its position. The numeric `for` is rewritten to Lua 5.4's
`forprep`/`forloop`.

Gated by [`m64_errors_cases.txt`](tests/differential/m6/m64_errors_cases.txt):
12,438 chunks against `liblua/`, compared **with** positions. They are every
operator over operands of every type, `error` at every level, `assert`,
9,000-odd `for` loops over the integer extremes, floats, numeric strings and
wrong types, and errors on later lines. Two VM defects closed:

- `vm-runtime-errors-are-not-strings` (M6 tail), and
  `error_string_gets_position` (M6.0), by the patch described above. Closed
  entries are removed, so neither is listed any more.
- **A hang**: `for i = 1, 2, 0` looped forever (piccolo's loop was Lua 5.3's
  subtract-then-add scheme, which has no zero-step check); Lua 5.4 raises
  "'for' step is zero". Found by the first probe of this corpus.

### Open, and pinned

- [ ] `vm-error-varinfo` — PUC-Lua describes an error's culprit: `attempt to
      index a nil value (local 'x')`, `(global 'f')`, `(field 'k')`,
      `(method 'm')`, `(upvalue 'u')`, `(constant 's')`. It finds them with
      `getobjname`, a backwards walk of the bytecode against the function's
      local-variable debug information. The VM keeps no such information, so
      its messages end before the parenthesis. The corpus removes the
      description from nmap's message before comparing; 1,685 of its cases
      have one.
- [ ] `vm-error-line-is-the-statements` — the compiler records a line per
      statement, not per instruction, so an error inside a statement that
      spans lines is placed on the statement's first line where PUC-Lua names
      the line of the failing instruction. Two corpus cases pin it
      (`line_multi_call`, `line_multi_table`) and fail if it changes.
- [ ] `stdlib-errors-have-no-position` — `luaL_error` and `luaL_argerror`
      prefix their message with the position of the Lua function that called
      the C function (`luaL_where(L, 1)`), as `coroutine.wrap` does for an
      error it propagates. The first-party stdlib and the `nmap` module raise
      without it. `require` and, since M6.6, `nmapdb` raise with it, and so,
      since the base-library port, do the base and coroutine libraries,
      `coroutine.wrap`, `load`'s reader, `string.rep`, `string.char`, the
      string metatable's arithmetic and the table functions' checks
      (`core::nse::stdlib::base`; the tail corpus compares their escaped
      errors exactly). A call made by `pcall` directly has no Lua caller and no
      prefix in either, which is how the corpora compare those messages
      exactly; an escaped one is compared without nmap's prefix. The LPeg
      corpus gate (`lpeg_corpus_differential`) had a named class `position`
      for a row differing only in such a prefix, which no row ever needed;
      since the M6.6 retrospective each class is listed per row (`SCOPED`)
      and `position` for none, so such a row fails it. Pinned in
      `lpeg_callback_quirks` (`U07c`, `string.find`'s "unfinished capture"
      raised from `lpeg-utility.lua:153`, unpositioned here).

### Behaviour now matched that the corpus pins

- [x] `vm-tail-call-to-rust-keeps-the-frame`: a tail call to a Rust function
      runs as an ordinary call, as C runs a tail-called C function in a new
      frame above its Lua caller, so `error`'s levels and positions count that
      caller (`return error('x')` is positioned at the caller's line).
- [x] `vm-string-arith-errors-are-lstrlibs`: arithmetic on a non-numeric
      string fails in the string metatable's metamethod, with its message,
      `attempt to add a 'string' with a 'number'`. Integer division of numeric
      strings by zero fails inside that C function, unpositioned.

## Milestone 6.4b — the limits on a running state (vendored VM patch `0009`)

A stackless VM needs no call-depth limit to stay sound, and piccolo had none,
nor any bound on its heap. So a runaway script — recursion through `gsub`,
an `__index` that indexes itself, a function that calls itself, a loop that
fills a table — grew the heap until the system refused, and then the process
aborted, because Rust's allocator cannot fail softly. Patch `0009` gives the
VM PUC-Lua's limits and its "not enough memory":

- **`LUAI_MAXCCALLS` (200).** Every frame records the C calls it runs under,
  counted as `ccall` counts them. A level is taken by:
  - a call a Rust function makes, as a C function's `lua_call` would;
  - a metamethod (`luaT_callTMres`);
  - a generic `for` iterator (`OP_TFORCALL`);
  - a coroutine resume (`lua_resume`, one above its resumer, whatever depth
    it yielded at).

  No level is taken by a Lua call, `__call`, a chain of `__index` tables, or
  a Rust tail call. A call landing exactly on 200 raises "C stack overflow",
  with the caller's position when the caller is Lua. A message handler runs
  one level above the error it handles, as `luaG_errormsg` runs it, so it may
  go past 200 until 220, where every call raises "error in error handling",
  which no handler sees.
- **`LUAI_MAXSTACK` (1,000,000 slots)** for each thread, with "stack overflow";
  `table.unpack` and `string.byte` refuse results the stack has no room for, as
  `lua_checkstack` does ("too many results to unpack", "stack overflow (string
  slice too long)").
- **`MAXTAGLOOP` (2,000)**: `__index` and `__newindex` are followed as
  `luaV_finishget`/`luaV_finishset` follow them, in one go, a function called,
  anything else indexed in turn.
- **A memory budget** (`Lua::set_memory_limit`, unlimited by default). The
  gates set it to 256 MiB, but the command line sets none
  (`nse-cli-no-memory-budget`). It follows `luaM_malloc_`, which collects in full and
  tries again before it fails:
  - **A request that fits** beside what the last collection left live is
    granted. If the heap is then past the budget, a full collection runs
    before Lua goes on, and the code fails with "not enough memory" only if
    the heap is still past it.
  - **A request that cannot fit even then** is refused up front. This covers
    a string, a table's next array or map part, and a buffer the stdlib builds
    to a size a script chooses (`string.rep`, `gsub`, `format`, `pack`,
    `table.concat`, `..`, `load`'s reader).
  - **The error** is catchable, has no position, and `xpcall`'s handler never
    sees it (`LUA_ERRMEM`). Raised by `error` with that exact text, it is a
    memory error too, as `lua_error` makes it. A script that drops what it
    holds runs on.

Gated by two corpora, both compared on every value and every message, with no
exemption list:

- [`m64_limits_cases.txt`](tests/differential/m6/m64_limits_cases.txt): 335
  chunks against `liblua/`. Nineteen ways of recursing through C levels are
  each run from fourteen kinds of caller, message handlers among them,
  comparing how many levels each reached. It also covers runaway recursion,
  `__index` and `__newindex` chains either side of 2,000, and result counts.
- [`m64_memory_cases.txt`](tests/differential/m6/m64_memory_cases.txt): 41
  chunks, each run by `liblua/` in a process of its own under `ulimit -v`,
  and here in a fresh VM under a 32 MiB budget. They cover:
  - requests no limit allows;
  - allocations that grow until they fail, then recover;
  - memory errors inside coroutines, callbacks and metamethods;
  - memory errors and message handlers;
  - work well within any limit.

  No case depends on where exactly memory runs out.

Beyond the four VM entries above (`vm-allocation-failure-aborts`,
`vm-no-c-call-depth-limit`, `vm-index-chain-unbounded`,
`vm-index-non-table-is-called`), the corpora found:

- **Unbounded recursion stayed unbounded** after the stack limit was added.
  A frame here starts at its function's register, so `return 1 + f()` grows
  no stack at all; the limit now counts each frame's function slot, as
  PUC-Lua's stack holds it.
- **`table.unpack({}, 1, 1e15)`** pushed values until fuel ran out, and
  `string.byte` of a large string pushed every byte; both now refuse as the C
  does.
- **`string.rep('x', 2e9)` built a 2 GB buffer** before the VM refused the
  string made from it. An allocator that overcommits grants that and fails
  later; one that does not aborts.
- **`__concat` took two C levels** where the C takes one.

### Open, and documented

- [ ] `parser-nesting-limit-is-fixed` — PUC-Lua's parser counts its nesting
      as C levels on top of the caller's (`enterlevel`) and fails with "C stack
      overflow"; the vendored parser allows 200 nested constructs whatever the
      caller's depth and fails with `chunk:1: recursion limit reached`. Both
      are catchable `load` errors; the threshold and the wording differ.
- [ ] `table-sort-takes-no-c-level` — the vendored `table.sort` is written in
      Lua, so its comparator runs one C level lower than C's `sort`, which
      calls it with `lua_call`; a recursion through a comparator overflows one
      level later. `table.sort` is not one of the first-party stdlib functions.
- [ ] `stack-limit-counts-slots-differently` — frames are laid out
      differently, so runaway recursion stops within a few dozen slots of where
      PUC-Lua's does, and a result count within a few dozen of 1,000,000 may be
      accepted where the C refuses. The corpus compares only well inside and
      well past the limit.
- [ ] `memory-budget-is-not-the-system` — PUC-Lua runs out where the system's
      allocator does; the port runs out at its budget, which counts the VM's
      heap as `gc-arena` measures it plus the stdlib's buffers. The two are
      different numbers, so where a script runs out differs, while what it then
      observes is the same. A grant that fits beside the live heap can take the
      heap past the budget until the collection after it, by at most the
      budget itself, so a budget should be at most half of the memory the
      scanner may use.

### Behaviour now matched that the corpora pin

- `xpcall-handler-run-count` is ledgered in the M6 tail: 214 runs, as in C.
- [x] `vm-call-metamethod-is-free` — `__call` takes no C level, and a limit
      it reaches is raised from the Lua caller, with its position, as from
      `tryfuncTM` inside `luaD_precall`.
- [x] `memory-error-skips-handlers` — "not enough memory" goes past `xpcall`'s
      handler and `coroutine.wrap`'s position prefix, as `LUA_ERRMEM` does.

## Milestone 6.4c1 — the NSE runtime's state: `require`, `io`, `os`, `utf8`, `debug` (`core::nse::{package, runtime, fspolicy}`, `core::nse::stdlib::{iolib, oslib, osdate, utf8lib, debuglib}`, `sys::nsefs`, vendored VM patch `0010`)

The state every script runs in, built as `nse_main.cc` builds it. The order
is:

1. the base library, then the `string`, `io`, `os`, `utf8` and `debug`
   libraries;
2. `package` and `require`, with NSE's searcher (`nselib/X.lua` through
   `nmap.fetchfile`) ahead of `package.preload`;
3. the `nmap` module, set as a global and preloaded, with `nmap.socket` and
   `nmap.dnet` in `package.loaded`, and since M6.6 the `nmapdb` module, set
   the same way;
4. the parts of `nse_main.lua` that libraries rely on, run before anything
   else. These are `strict(_ENV)`, NSE's `coroutine.resume`/`wrap`,
   `stdnse.silent_require`, and the `print_verbose`/`print_debug` helpers.
   They are copied from `nse_main.lua` byte for byte (`prelude.lua`), and a
   test fails if a block stops appearing there verbatim.

Gated by three things:

- **Every library loads.** All 133 libraries in `nselib/` are required in a
  fresh state, and how each one ends, ok or the error, must match nmap 7.94
  run against this tree's `nselib/` (`m64_nselib_golden.txt`, regenerated
  live in CI).
  - 132 load as they do under nmap (121 before M6.5 step g, 116 before M6.6
    step e, 114 before step a).
  - 1 is pinned to fail, only because a C module it requires is not ported
    yet: `libssh2-utility`, on `libssh2` (11 more were pinned to `openssl`
    until M6.5 step g). A pin holds only
    if the module its library failed on, the last one no searcher found while
    it loaded, is the pinned one, and the error is what that module's absence
    causes (`missing()`).
  - **Changed in M6.6 step a.** `datafiles` and `rpc` load, now that `nmapdb`
    is ported. `libssh2-utility` was pinned to `openssl` and passed only
    because `missing()` accepted any `table:` detail. It fails on `libssh2`
    (`libssh2-utility.lua:15`, a `silent_require`): with `missing()`
    tightened, the old pin fails with `got error table: 0x…, modules not
    found ["libssh2"]`, and it is re-pinned to `libssh2`.
  - **Changed in M6.6 step e.** `coap`, `json`, `lpeg-utility`, `mobileme`
    and `re`, pinned to `lpeg`, load now that it is registered.
  - **Changed in M6.5 step g.** `bitcoin`, `bittorrent`, `iax2`, `iscsi`,
    `mongodb`, `pgsql`, `rsync`, `sip`, `ssh1`, `ssh2` and `tns`, pinned to
    `openssl`, load now that it is registered.
- **Every unit-test suite passes.** Each library's `test_suite` runs as
  nmap's `--script-args=unittest` runs it.
  - All 26 suites pass (24 before M6.5 step g). Since M6.6 step e each passes
    by its count: as many tests as nmap runs without the port's missing C
    modules (the golden's `unittest-emu` rows), which is nmap's own count for
    all but `http`, 75 of 105 (`nse-c-modules-pending`). `json` runs 69,
    `coap` 1,060, `mongodb` 160.
  - `mongodb` and `ssh2` were pinned to `openssl` until M6.5 step g (`coap`
    and `json` to `lpeg` until M6.6 step e).
  - `unittest.run_tests()` over every library `unittest.lua` lists, as the
    shipped `unittest.nse` runs it, fails on exactly the 3 libraries nmap
    fails on without those modules (`libssh2`, `libssh2-utility`, `zlib`),
    each on the same module (15 before M6.5 step g, 22 before M6.6 step e).
- **A stdlib corpus** (`m64_stdlib_cases.txt`): 2,012 chunks against nmap's
  own `liblua/` under `TZ=UTC`, covering all of `utf8`, `os.date`/`time`/
  `difftime`/`clock`, `io` over fixture files, and `debug.getinfo`/
  `traceback`. Every result and message is compared. The only allowances are
  argument naming in method calls (below) and a `chunk:N:` position nmap's
  message lacks.
- **A fuzz target** (`nse_utf8_date`) checks `utf8` decoding against a
  transliteration of `utf8_decode`, and checks `gmtime`, `timegm` and every
  `strftime` conversion against glibc in-process.

### Security / robustness (divergence from the C, deliberately)

- [x] `io-files-through-policy` — Decision 2 (`docs/M6-ANALYSIS.md`). nmap
      gives scripts the whole file system with nmap's privileges, usually
      root. Here every `io.open`/`io.lines`/`io.output` goes through
      `FsPolicy`:
      - **reading** is allowed beneath nmap's data directories, and of a file
        the operator named in an argument a shipped script reads as a local
        file;
      - **writing** is allowed to a file named in an argument a shipped
        script writes, or beneath an output directory the operator
        designated: since the lfs step, a directory named in an argument a
        shipped script documents as its output directory
        (`nse-output-dirs-documented-args`). Until then nothing designated
        one, and no script could write beneath a directory. Until D2 any
        value that named a local file was readable and writable
        (`nse-file-args-documented`); nothing writable may overlap a data
        directory (`nse-write-overlapping-data-dirs`).

      Paths are compared canonical, with `..` and symbolic links resolved, and
      the canonical path is what is opened. A refusal reads as the system's:
      `nil, "NAME: Permission denied", 13`. The checks are pinned by unit
      tests and sabotage: a data directory made writable fails them, and so
      does a `..` or symlink escape. One sabotage no test can catch is opening
      the path as given rather than the canonical one. That differs only when
      a link is swapped between check and open, and a script cannot make a
      link, so only an outside actor could race it. Since the lfs step a name
      that is a link leading nowhere is not written through, and the final
      name is opened with `O_NOFOLLOW` (`nse-write-through-dangling-link`),
      and paths resolve as the system calls resolve them
      (`nse-open-path-shapes-as-the-kernel`).
- [x] `os-is-the-clock` — `os` has `clock`, `date`, `time` and `difftime`
      only. `execute`, `exit`, `getenv`, `remove`, `rename`, `tmpname` and
      `setlocale` do not exist (Decision 2). None but `getenv` is called on a
      path a scan reaches.
- [x] `os-getenv-home-pending` — **closed in M6.4e** by
      `os-getenv-home-only` (Milestone 6.4e). `ssh1.parse_known_hosts_file`
      reads `$HOME/.ssh/config` and `$HOME/.ssh/known_hosts`. The command
      line now hands in `HOME`, and those two files are readable.
- [x] `io-no-process-or-stdin` — `io.popen`, `io.tmpfile`, `io.input`,
      `io.read` and `io.stdin`/`io.stderr` do not exist. `io.lines()` with no
      file name raises, rather than reading nmap's standard input.
- [x] `debug-is-introspection-only` — `debug` has `getinfo` and `traceback`
      only, read-only through patch `0010`. There is no `getlocal`/`setlocal`,
      `getupvalue`/`setupvalue`, `sethook`, `getregistry`, `getmetatable`/
      `setmetatable` or `upvalueid`. The shipped tree uses `getinfo` (in
      `strict.lua`) and `traceback`; the rest reach into other scripts' state.
- [x] `require-searches-only-nselib` — `require` finds a library through
      NSE's searcher or `package.preload`. `package.path` and `package.cpath`
      are never searched, `package.loadlib` does not exist, and no C library
      can be loaded. `loadfile` and `dofile` do not exist; `require` reads
      files only through the library source it was given.

### Differences, open and documented

- [ ] `os-local-time-is-utc` — there is no time-zone database here, so local
      time is UTC. `os.date` without `!`, `os.time` and `%Z` behave as PUC-Lua
      does under `TZ=UTC` (the corpus runs the oracle so). A DST flag of
      `true` is read as glibc reads it in a zone without DST: one hour
      earlier.
- [ ] `stdlib-bad-argument-naming` — the bindings number arguments from the
      receiver and always know their own name. PUC-Lua's `luaL_argerror` asks
      the calling instruction instead:
      - for a method call (`f:read("x")`) it numbers one lower, `bad argument
        #1 to 'read'` where the port says `#2`;
      - for a function reached some other way (`pcall(io.stdout.read, 5)`) it
        names it `'?'` where the port names it `'read'`.

      Ten cases are pinned (`METHOD_NAMING`), each required to differ from
      nmap only in that number and name. The LPeg corpus gate
      (`lpeg_corpus_differential`) accepts a row differing only in the name
      under its named class `argname` for the two rows its `SCOPED` table
      lists, `A.name.typeerr` and `X.name.rep` (`pcall(string.rep, P'a',
      …)`, which Lua names `'string.rep'` and the binding `'rep'`), and for
      no other: since the M6.6 retrospective a class tried on every row is
      gone (it reached 5,906 rows, and a port numbering an argument one too
      high passed), and a listed row that stops needing the class fails
      too. `base_differential` pins four more, exactly (`char`,
      `create_table`, `insert_pos`, `remove_pos`: `'string.char'`,
      `'coroutine.create'`, `'table.insert'`, `'table.remove'` in 7.94).
- [ ] `debug-traceback-names-approximate` — `traceback` names a function as
      PUC-Lua's `pushglobalfuncname` does, from `package.loaded`. Where PUC-Lua
      falls back on the calling instruction (`local 'f'`, `method 'm'`,
      `field 'x'`), the VM keeps no such record, and the frame reads
      `function <src:line>`. `getinfo`'s `name`/`namewhat` are always
      nil/"". No shipped code parses a traceback.
- [ ] `vm-close-attribute-unsupported` — the vendored parser rejects Lua
      5.4's `<close>` attribute, so `io` handles' `__close` is never reached
      from Lua. No shipped script or library uses `<close>`.
- [ ] `vm-gc-metamethods-never-run` — the vendored VM never calls a table's
      or a userdata's `__gc` metamethod: an object with one is collected like
      any other, and its finalizer never runs (piccolo finalizes only its own
      threads). PUC-Lua runs pending finalizers in a collection step, which
      an allocation can trigger inside a C function too: LPeg 0.12's
      backtrack-stack and capture-list growth (`doublestack`, `doublecap`)
      can run one mid-match, and a finalizer that calls `setmaxstack` changes
      the ceiling of the match that is running (the M6.6 step c review's
      `t5.lua` on the tree's oracle: 210 finalizer calls inside 300 matches,
      22 of them past a ceiling of 150). Here no Lua runs inside a match that
      calls none (`lpeg-backtrack-ceiling`). One shipped script sets `__gc`:
      `telnet-brute.nse:162` closes its connection's socket from it, which
      here happens only when the script closes it or its thread ends (a
      thread that ends has its sockets closed for it, `nse-socket-limit`),
      not when the connection object is collected. Pinned by
      `gc_metamethods_never_run` (`tests/lpeg_match_limits.rs`): 1,000 tables
      and 100 userdata with a `__gc`, collected in full collections, are never
      finalized, and the review's repro, with a full collection after every
      slice, sees no finalizer call and no match past the ceiling.
- [ ] `nse-c-modules-pending` — `libssh2` and `zlib` are not preloaded
      yet. The library above that needs one (`libssh2-utility`) fails to
      load, pinned so that its failure must be exactly the absence of its
      module. `nmapdb` was ported in M6.6 step a, `lpeg` (with `re`,
      `lpeg-utility`, `json`, `coap` and `mobileme` on it) registered in step
      e, a minimal `lfs` in the lfs step (`lfs-minimal`), and `openssl` in
      M6.5 step g. The http suite runs 75 of nmap's 105 tests: the 30 it adds
      only when it can require `zlib` (this entry said `openssl` until step g
      measured otherwise: with `openssl` registered it still runs 75). The
      suite gate holds it to the count nmap gives without the port's missing
      modules (`unittest-emu`). `unittest.run_tests()` over all of
      `unittest.lua`'s libraries fails on 3 (`libssh2`, `libssh2-utility`,
      `zlib`), each on the same module as under nmap without them (15 before
      step g, 16 with `lfs` before the lfs step).

      **Scripts:** the four ssh scripts that reach `libssh2` through
      `stdnse.silent_require` (`ssh-auth-methods`, `ssh-brute`,
      `ssh-publickey-acceptance`, `ssh-run`, in `intrusive` and `all`) are
      dropped quietly, where 7.94 loads them. The exit scenarios accept
      exactly these as the difference (`gen_m66_exit.py`, `MISSING_QUIET`,
      checked against 7.94 without the modules at generation), and
      `scriptload_differential` holds every script's load to 7.94's without
      them: 607 load, 4 quiet, none stops the run.

      Two C modules carry the unterminated option list behind
      `nse-condvar-option-overread` and
      `nmaplib-set-port-version-option-overread`: `nmapdb.getservbyport`'s
      protocol list (`nse_db.cc:50`), whose port uses a terminated one
      (`nmapdb-getservbyport-option-overread`), and `zlib`'s stream `flush`
      modes (`nse_zlib.cc:685`), which indexes a parallel array with the
      result. The port of `zlib` must use a terminated list.
- [ ] `nse-cli-no-memory-budget` — the command line builds the NSE state
      with `memory_limit: None` (`open` in `crates/cli/src/nse.rs`). Only the gates
      set a budget (256 MiB). With no budget, piccolo's `Budget::allows`
      always says yes (`crates/vendor/piccolo/src/budget.rs:35-69`).
      - **What is still caught.** Buffers built through `stdlib::reserve`
        still fail softly, because `try_reserve` reports the failure.
      - **What aborts.** Any other VM allocation the system refuses aborts
        the process. In nmap, Lua's allocator returns NULL and the script
        gets a catchable "not enough memory".

      Found in M6.5 Phase 0 (`docs/M6.5-ANALYSIS.md` §1.4). Whether the
      command line should set a default budget is a user-visible change,
      left to M7.
- [x] `nse-categories-abort-on-unported-modules` — **closed by M6.5 step g**
      (`openssl` registered): `vuln` (105), `exploit` (45), `intrusive` (217
      selected, 213 load, 4 quiet on `libssh2`) and `all` (611, 607, 4) load
      as 7.94 does without `libssh2` and `zlib`, rc 0, as exit `load` blocks
      run in a loopback-only namespace (`nse_exit_differential`). What this
      entry said until then: on the shipped
      `scripts/`, these categories stop at start-up with `could not load
      script` and `QUITTING!` (rc 1), before any scan: `vuln`, `intrusive`,
      `exploit` and `all`, each on
      `http-vuln-cve2014-3704.nse:8: module 'openssl' not found`.

      Measured on 7.94 with `openssl`, `libssh2` and `zlib` removed
      (`gen_m66_scriptload.py`'s emulation): it selects 56 (`vuln`), 82
      (`intrusive`), 29 (`exploit`) and 272 (`all`) scripts and stops on the
      same `file:line`, and so does the port, line for line (the exit
      scenarios' `abort` blocks, `nse_exit_differential`). Every nmap build
      registers these modules (`nse_main.cc:564-581`), so this matches no
      real nmap.

      **Retired:**
      - for `safe` by the lfs step (M6.6 D1 (c)). Until then `safe` and
        `all` stopped on `http-fetch.nse:4: module 'lfs' not found`, at 125
        and 192 selected. `safe` now selects 352 and loads 334, with 18
        dropped quietly (`nse-sc-openssl-quiet-drops`), as 7.94 without
        `openssl` does: an exit `load` block, run in a loopback-only
        network namespace because `safe` runs broadcast scripts.

      **Retired by:**
      - M6.5 (`openssl`) for `vuln` (105 load), `intrusive` (213 load, 4
        quiet) and `exploit` (45 load);
      - M6.5, for `all` (611 selected, 607 load, 4 quiet on `libssh2` and
        `zlib`).

      The scenario asserts each category's failing script and its
      `file:line`, and refuses to run a category whose module has left the
      port's missing set (it would scan): either way it fails, and this
      entry must change, when either module lands.
- [x] `nse-sc-openssl-quiet-drops` — **closed by M6.5 step g**: `-sC`,
      `default`, `-A` and `safe` load every script they select (127, 127,
      127 while `nse-sv-version-scripts-pending`, 352), and the tolerance went
      with this entry (`OPENSSL_QUIET`, now `MISSING_QUIET`, empty for them).
      What it said until then: six `default` scripts reach `openssl`
      through `stdnse.silent_require` and are dropped quietly, where 7.94,
      built with OpenSSL, loads them:
      - http-favicon (`http-favicon.nse:9`);
      - iscsi-info (`iscsi.lua:41`);
      - mongodb-databases and mongodb-info (`mongodb.lua:17`);
      - sip-methods (`sip.lua:40`);
      - ssh-hostkey (`ssh1.lua:18`).

      Each prints `NSE: Failed to load 'DATADIR/scripts/NAME.nse'.` at `-v`
      or `-d` (`nse_main.lua:632`, `prelude.lua:915`), after the require's
      traceback at `-d2`, and the run goes on. So `-sC` loads 121 of 127, and
      none of the six runs: no SSH host keys, favicon hashes, iSCSI, MongoDB
      or SIP results. Measured on 7.94 with `openssl` removed: exactly these
      six, in `script.db` order, for `-sC`, `--script default` and `-A`;
      none for `version`.

      **The harness tolerance is part of this entry** (LESSONS #031): the
      exit scenarios (`oracle/gen_m66_exit.py`, `OPENSSL_QUIET`) accept
      exactly these six as the difference between the port's `Loaded` lines
      and 7.94's, and require them as its only `Failed to load` lines.
      Generation checks the list against 7.94 with the port's missing
      modules removed, and fails if it differs. The tolerance matches by
      name, not reason (the step e review's F2): one of the six dropped
      quietly for another reason, a port defect reached through
      `silent_require`, would pass both this gate and `scriptload_differential`
      (which records no reason for a quiet drop); each of the six requires
      `openssl` first, so nothing later in its chain is reachable while
      `openssl` is missing.

      **`safe`, since the lfs step:** 18 scripts dropped quietly, the six
      and bitcoin-getaddr, bitcoin-info, bittorrent-discovery, duplicates,
      http-cakephp-version, http-php-version, http-virustotal,
      rsa-vuln-roca, rsync-list-modules, shodan-api, smb-ls and
      ssh2-enum-algos. `OPENSSL_QUIET` is per selection (`safe` 18, `-sC`,
      `default` and `-A` 6, `version` none). The 12 are attributed by
      measurement, not by reading each chain: with each missing module
      removed alone, `openssl` drops all 18 and `libssh2` and `zlib` none,
      and 7.94 with all three present loads all 352.

      **Retired by M6.5** (`openssl`): the lists must then be empty, and the
      tolerance goes with this entry.
- [ ] `nse-lpeg-utility-not-preloaded` — nmap's engine requires `lpeg` and
      `lpeg-utility` before any script loads (`nse_main.lua:150-151`), for
      its own selection and `--script-args` grammars. The port's engine has
      those grammars in Rust (M6.2, M6.3), so only `lpeg` is preloaded, as
      `luaL_requiref` leaves it (`runtime.rs`); `lpeg-utility` is loaded by
      the first script that requires it. Every script that requires it gets
      the same table either way. Only enumerating `package.loaded` before
      that, or a broken `lpeg-utility.lua` (which would stop nmap's engine at
      start-up, and here the first script that needs it), can tell.

### Differences closed since (kept for the record)

- [x] `nmap-socket-and-dnet-stubbed` — **closed in M6.4d.** Sockets,
      `resolve`, `mutex`, `condvar` and `get_interface_info` are ported (see
      Milestone 6.4d). What remains of `dnet` and of packet capture is ledgered
      there as `nse-dnet-send-pending` and `nse-no-pcap-sockets`.
- [x] `nse-sc-aborts-on-unported-modules` — **closed in M6.6 step e.** With
      `lpeg` registered, `-sC`, `-A`, `--script default` and `--script
      version` load the shipped scripts on the real data directory: `default`
      selects 127, loads 121 and drops six quietly for want of `openssl`
      (`nse-sc-openssl-quiet-drops`); `version` selects and loads 48. `-A`
      selects the `default` set only while `nse-sv-version-scripts-pending`
      is open (7.94 selects 158, `default` and `version`). Each ends rc 0
      with no `QUITTING!`. Gated by the exit scenarios of
      `nse_exit_differential` (`oracle/gen_m66_exit.py`), which read the
      `-d2` selection and load lines of both programs on `--datadir REPO`,
      require every script path under that directory's `scripts/`, and
      assert 127, 127, 48 and 158 `selected` lines on 7.94's side, so a
      fixture data directory cannot pass them (the blind spot below). The
      categories that still stop are `nse-categories-abort-on-unported-modules`.
      What this entry said until then:

      On the shipped `scripts/`, these stopped at start-up with `could not
      load script` and `QUITTING!` (measured):
      - `-sC` and `-A`;
      - `--script default`, `version`, `safe`, `vuln`, `intrusive`,
        `exploit` and `all`.

      **Why.** Before M6.6, nine `default` scripts hard-required `nmapdb` or
      `lpeg`. Since step a ported `nmapdb`, three remain, all on `lpeg`
      (`m66_scriptload_golden.txt`): bitcoinrpc-info (`json.lua:30`),
      ntp-info (`ntp-info.nse:9`) and snmp-info (`lpeg-utility.lua:10`).
      `nmap-rs --datadir REPO -Pn -n -p 1 -sC 127.0.0.1` now stops on
      `json.lua:30: module 'lpeg' not found`, loading bitcoinrpc-info, where
      it stopped on `datafiles.lua:19: module 'nmapdb' not found` (measured).
      Every nmap build registers both modules (`nse_main.cc:564-567`), so
      this matches no real nmap.

      **Why the gate missed it.** The `-sC` scenario in
      `nse_cli_differential` passes because it runs on a fixture datadir
      (`gen_m64_cli.py:10-14,59`).

      **Retired by M6.6** (`nmapdb` and `lpeg`) for `-sC`, `-A`, `default`
      and `version` only.
      - The other categories also contain scripts that hard-require `lfs`
        (http-fetch, `safe`) or `openssl` (http-vuln-cve2014-3704: `vuln`,
        `intrusive`, `exploit`). Measured on 7.94 with only those modules
        removed.
      - M6.6 replaces this entry with one for those categories, naming its
        retiring milestones (`docs/M6.6-ANALYSIS.md` §0, D1).

### Behaviour matched that the corpus pins

- [x] `os-time-sets-fields-before-failing` — `os.time` normalises the table's
      fields before reporting that the time cannot be represented, as C's
      `setallfields` runs before the error.
- [x] `os-time-seconds-carried-last` — **a port defect, found by the
      `nse_utf8_date` fuzz target in CI (the lfs step) and fixed there.**
      glibc's `mktime` clamps the seconds to 0..=59, finds the time the other
      fields name, and adds the seconds it set aside last
      (`LEAP_SECONDS_POSSIBLE`), so that intermediate time must break down
      too. The port summed every field at once, so fields whose seconds
      carried the result back from beyond `tm_year`'s range gave a time where
      timegm gives -1. `os.time` now fails there with "time result cannot be
      represented", as in C. Pinned by
      `osdate::tests::mktime_fails_where_the_time_before_the_seconds_cannot_break_down`
      and the seed `fuzz/seeds/nse_utf8_date/mktime_seconds_carry_past_int_min`.
- [x] `strftime-century-unpadded` — `%C` and `%F` print a small or negative
      year's century and year unpadded, as glibc does.
- [x] `io-read-negative-count` — `f:read(-1)` raises "not enough memory", as
      C's `(size_t)` conversion asks for a buffer no allocator grants.
- [x] `print-tostring-returning-nothing` — `print` of a value whose
      `__tostring` returns nothing raises `'__tostring' must return a string`.

## Milestone 6.4c2 — running scripts: the engine (`core::nse::{engine, results, choose}`, vendored VM patch `0011`)

NSE's engine is nmap's own Lua. `nse_main.lua`'s scheduler and its supporting
code run as nmap's code, copied block by block into `prelude.lua`:

- `Script.new`, which loads a script and checks its fields;
- the `Thread` and `Worker` classes;
- `run`, which starts threads up to the concurrency limit, resumes them,
  times them out and collects orphans;
- the runlevels from `dependencies`, `format_table` and `format_xml`;
- the per-phase thread iterators, and `main`.

A test fails if any of its 14 blocks stops appearing verbatim in
`nse_main.lua`. What nmap writes in C is ported:

- `nse_main.cc`'s `cnse` library, including the result setters and
  `ScriptResult`, in `core::nse::engine`;
- the output functions `formatScriptOutput`, `printscriptresults` and
  `printhostscriptresults`, with `escape_for_screen`, `protect_xml` and
  `xml.cc`'s `escape`, in `core::nse::results`;
- `get_chosen_scripts`' selection loop around M6.2's grammar, in
  `core::nse::choose`.

**Gated** by `scripts_differential`. nmap 7.94 runs 37 scenarios over
purpose-written fixture scripts with their own `script.db` (and the shipped
`unittest.nse` over 22 library suites), against loopback listeners. The
scenarios cover:

- every rule type, forced scripts and runlevels;
- worker threads;
- string, number, boolean, table, `__tostring` and `output_table` outputs,
  `(table, string)` pairs, and bytes needing escapes;
- errors in rules and actions, `nmap.new_try`, unexpected yields and
  `strict.lua`, at `-d` and `-d2` too;
- category expressions, globs, `-sC`, files, directories, and missing
  extensions;
- every load error `Script.new` raises, and the selection errors.

Every result's normal-output lines and `<script>` XML match byte for byte,
and each init error's message matches.

A fuzz target, `nse_results`, checks the output formatting against
transliterations of the C, and that what a script returns cannot put a
control byte on the terminal or break out of an XML attribute. It also
drives `choose` over arbitrary rules.

### Security / robustness (divergence from the C, deliberately)

- [x] `nse-port-output-on-unknown-port` — `port_set_output` dereferences
      the port `nseU_getport` returns without checking that one was found
      (CWE-476). A script that changes the port table
      `stdnse.gethostport()` hands it (its `number` or `protocol`) crashes
      nmap when its result is stored. Here it is an error, which ends the
      phase like any engine error.
- [x] `nse-phase-budget` — nmap steps nothing: a script in `while true do
      end` hangs the scan. The port steps the VM in slices and takes an
      optional fuel budget per call into the engine (`engine::Budget`). The
      phase then ends with `Script Engine Scan Aborted`, and the results
      stored so far are kept. The command line does not use the fuel budget;
      it bounds time through the watchdog instead (`nse-stall-limit`).

### Faithfully reproduced (deliberately *not* "fixed")

- [x] `nse-orphaned-workers-never-run` — a worker thread
      (`stdnse.new_thread`) still pending when the last script thread of a
      runlevel finishes is abandoned: `run` sees only workers left, prints
      `%d orphans left!` at `-d`, and stops. A worker whose parent does not
      wait for it never runs, in nmap and here (`workers` scenario).
- [x] `nse-error-hides-output-at-debug` — at `-d`, a script that raises
      prints a traceback and stores no result, where at `-d0` it stores
      `ERROR: Script execution failed (use -d to debug)`.

### Differences, open and documented

- [ ] `nse-results-sorted-by-id` — nmap keeps a container's results in a
      `std::multiset<ScriptResult *>`. That is ordered by the results'
      addresses, not by the `operator<` on script ids that `ScriptResult`
      defines, so the order is allocation order and varies run to run. The
      port orders them by script id, which is what that operator meant; the
      generator sorts nmap's to compare.
- [ ] `nse-chosen-order` — two orders the C leaves to chance are fixed:
      - rules that matched no indexed script are tried as files and
        directories in the order given (the C walks a Lua table in hash
        order);
      - a directory's scripts load in name order (the C takes `readdir`'s
        order).

      Thread start order inside a runlevel is still the VM's table order
      over coroutines, as in the C; results do not depend on it, since they
      are sorted.
- [ ] `nse-portrule-order` — `cnse.ports` hands out a host's ports as the
      keys of a Lua table, so portrule threads start in hash order in the
      C. Here the order is by state (open, open|filtered, unfiltered), then
      protocol, then number: `PortList::nextPort`'s order.
- [ ] `nse-progress-meter-silent` — the scheduler's progress lines (`NSE
      Timing: About ...% done`, `--stats-every`, the runtime-interaction keys)
      are not printed; `scan_progress_meter` checks its operations and does
      nothing.
- [ ] `nse-no-host-timeout` — `cnse.timedOut` is always false, and the
      host time-out clock does not run: `--host-timeout` is refused on the
      command line (M7.3). `--script-timeout` works as in nmap, through the
      verbatim `Thread:timed_out`. Like nmap, it applies only to threads
      waiting on I/O; `nse_net_differential`'s `script-timeout` scenario pins
      it.
- [ ] `nse-init-error-position` — an error that stops the engine starting
      has no traceback here. nmap writes `.../nse_main.lua:N: message` and a
      traceback. Here a load error raised by the verbatim `Script.new` reads
      `nse_main:N: message`, and a selection error, raised in Rust, is the
      bare message. The gate compares the message after the position.
- [ ] `nse-selection-warnings-first` — `Warning: Could not load '...'` for an
      indexed script whose file is missing is logged before any script
      loads, where the C logs it between loads.
- [x] `nse-empty-result-bug-line` — **closed in M6.4e**: normal output
      writes `Bug in ID: no string output.` where nmap's `-oN` file has it.
      See `nse-bug-line-on-stdout`.

## Milestone 6.4d — sockets, `resolve`, `mutex`, `condvar` (`core::nse::net`, `sys::nsenet`, `prelude.lua`)

`nse_nsock.cc`'s sockets, and `nse_nmaplib.cc`'s `resolve`, `mutex`,
`condvar` and `get_interface_info`, are ported. They are split three ways:

- **`core::nse::net`** checks each call's arguments as the C checks them and
  *starts* the operation, returning its id. It does no I/O and has no
  `unsafe`.
- **`prelude.lua`'s glue** yields the script's thread through the engine's
  own `_R[YIELD]`, as `nse_yield` does. The scheduler's `loop` collects
  completions and restores each waiting thread through
  `_R[WAITING_TO_RUNNING]`, as `nse_restore` does. The verbatim scheduler
  therefore sees the yields and restores nsock produces. The glue also has
  `receive_buf`, nsock's socket locks (`socket_lock`/`socket_unlock`), and
  `mutex` and `condvar`, which are ports of the C into Lua.
- **`sys::nsenet`** is the host: `ScriptNet` over a current-thread tokio
  runtime that runs only while the engine waits in `poll`.

**Gated** by `nse_net_differential`. nmap 7.94 runs fifteen fixture scripts
against loopback services: echo, a banner that closes, a silent peer, a
closed port, a server that sends in pieces, and UDP echo and silence. The
test runs the same services and scripts through the port. The scripts cover:

- TCP and UDP connect, send, `sendto` and the four reads;
- timeouts, refusal, end of file and close;
- `get_info`, `set_timeout` and `bind`;
- every argument error;
- sleep;
- 25 threads against the 20-socket limit;
- `mutex` (nesting, `trylock`, `running`, errors);
- `condvar`, including signal order with three waiters;
- `resolve`.

Two shipped scripts, `http-title` and `http-headers`, also run against a
fixture HTTP server, and a `--script-timeout` scenario times out a thread
that is waiting on I/O. Every result matches byte for byte. Sabotage of the
status strings, partial reads, timer completions, `socket_unlock`, signal
order, close's reset, the read cap and `receive_buf`'s clamps is caught.

### Security / robustness (divergence from the C, deliberately)

- [x] `nse-receive-buf-negative-index` — `receive_buf` with a delimiter
      function checks only `l <= r <= #buffer`. It then copies `l-1` bytes
      (or `r`, keeping the pattern) and keeps `buf+r`, both as `size_t`
      (`nse_nsock.cc:785-788`). A function returning indices before the
      buffer, such as `0, 0` or `-3, -1`, makes nmap read out of bounds
      (CWE-125). The port treats an index before the buffer as its start.
      There is no oracle for this; a test in `nse_net_differential` pins it.
- [x] `nse-condvar-option-overread` — `aux_condvar`'s option list
      (`nse_nmaplib.cc:383`) has no terminating `NULL`, so
      `luaL_checkoption` reads past it for an unknown option (CWE-125). The
      port raises `invalid option`, as the list would if it ended properly.
- [x] `nse-negative-timeout-message` — `set_timeout` reports a timeout
      below -1 with `luaL_error("Negative timeout: %f", timeout)`, passing an
      `int` where `%f` reads a `double`. That is undefined behaviour, and in
      practice it prints whatever is in a floating-point register. The port
      prints the value. The fixture compares only the message's prefix.
- [x] `nse-read-size-cap` — nsock buffers whatever a read brings, and a
      `receive_lines(n)` or `receive_bytes(n)` against a peer that never
      sends a newline grows without bound. Here one read returns at most
      `MAX_READ` (4 MiB) and succeeds with it. A script that wants more
      reads again, as it must anyway when a peer sends in pieces.

### Faithfully reproduced (deliberately *not* "fixed")

- [x] `nse-port-truncation` — a port number is cast to `uint16_t`, so
      `connect(host, 65616)` connects to port 80, as in nmap. Timeouts and
      `sleep`'s milliseconds are cast to `int` the same way.
- [x] `nse-socket-limit` — a thread may hold sockets only while fewer than
      `--max-parallelism` threads hold them, or `MAX_PARALLELISM` (20) when
      it is unset. Others wait in `connect` until a holder ends or closes all its
      sockets; a holder that ends has its sockets closed for it. Using a
      socket from a thread other than the one that opened it raises "Invalid
      reuse of a socket from one thread to another."
- [x] `nse-interface-info-literal-format` — `get_interface_info` for an
      unknown device raises `device %s not found or no address configured`
      with a literal `%s`, because the C passes the format to
      `luaL_argerror`, which does not format.
- [x] `nse-condvar-signal-lifo` — `signal` wakes the thread that waited
      last, and the destructor that every `condvar` call registers
      broadcasts when the calling thread ends, as in the C.

### Differences, open and documented

- [x] `nse-no-ssl` — **closed by M6.5 step g.** Until then
      `nmap.socket.parse_ssl_certificate` raised "SSL is not available" and
      `nmap.have_ssl()` was false, as in an nmap built without OpenSSL. Step
      f1 made TLS connections and step f2 gave `get_ssl_certificate` its
      table; step g puts `l_parse_ssl_certificate` in `nmap.socket` and makes
      `have_ssl` true. Gated: `cert-trail-parse` (now equal to 7.94) and the
      CLI scenario `auth` (`have_ssl: true`).
- [ ] `nse-no-pcap-sockets` — `pcap_open` raises `can't open pcap reader on
      <device>`, as nmap does when it cannot open the device, and
      `pcap_receive` raises `not a pcap socket`. Scripts that sniff
      (`broadcast-*`, `sniffer-detect`, ...) fail.
- [ ] `nse-dnet-send-pending` — `nmap.new_dnet()` returns a handle whose
      `ethernet_*` and `ip_*` methods raise "raw packet sending (nmap.dnet)
      is not available yet". Raw sends will go through `sys::rawio` (M4).
- [ ] `nse-no-script-trace` — `--script-trace` does not trace socket
      traffic. The command line refuses it, failing closed with every
      option it does not implement.
- [ ] `nse-ops-always-yield` — in nmap, nsock can complete an operation
      inside the call that starts it (`NU_ACTION_IMMEDIATE`), and the
      function then returns without yielding. Here every operation yields
      and completes in the next `loop`. nsock's `loop(50)` runs for its full
      50 ms; this one returns as soon as an operation completes. Both change
      only when threads run, not what they get. Thread order within a pass
      was already the VM's (`nse-chosen-order`).
- [ ] `nse-resolve-via-std` — `resolve` uses the standard library's
      `getaddrinfo` (`AF_UNSPEC`, stream sockets) and keeps the asked
      family's addresses, duplicates included, as nmap does. `resolve_all`
      asks for the family directly, with `AI_IDN`. When none of
      the family remain, nmap returns `true, {}` and the port returns
      `false, "Failed to resolve"`. Names in a script are ASCII in practice.
- [ ] `nse-closed-socket-ops-dropped` — closing a socket aborts its pending
      operations, which never complete. In nmap, nsock delivers them as
      cancelled. A thread can wait on its own socket only, so no thread is
      left waiting on one.

## Milestone 6.4e — `--script` on the command line (`cli::nse`, `sys::{datadir, nsehost}`, `core::output`)

The command line runs NSE as nmap does (`nmap.cc:2084-2356`):
- `open_nse` before the scan;
- the pre-scan phase;
- the scan phase over the hosts that are up, after `-sV` and `-O`;
- the post-scan phase.

The engine runs on a thread of its own. The options it takes are `--script`,
`--script-args`, `--script-args-file`, `--script-timeout`, `-sC`, `-A`'s
scripts and `--datadir`. Results print where nmap prints them:
- pre-scan, host and post-scan blocks;
- port results as full-width rows under their port;
- `<prescript>`, `<script>` in `<port>`, `<hostscript>` and `<postscript>`
  in XML.

**Gated** by `nse_cli_differential` (`nmap-cli`). `oracle/gen_m64_cli.py`
runs nmap 7.94 and then `nmap-rs`, each as a whole program, over the same
fifteen scenarios against loopback services. Both outputs are parsed by the
same code. The scenarios cover:
- every phase, and the Bug-in line;
- every output shape, script errors and worker threads;
- `-sC`, and script arguments from the command line, a file and both;
- scripts on the network, and shipped `http-title` and `http-headers`;
- `--script-timeout`;
- a port state a script sets;
- three start-up failures.

Each result's normal-output lines and canonical `<script>` element, each
port's state and each start-up error must match. Two tests have no oracle:
the stall limit, and the working directory never being searched. Sabotage
of ten points is caught:
- the Bug-in line and the block titles;
- port rows and XML containers;
- the args-file order and the default rule;
- `--script-timeout`;
- which hosts the scan phase gets, and the port states scripts set;
- the watchdog and the directory search.

### Security / robustness (divergence from the C, deliberately)

- [x] `datadir-no-working-directory` — the port's command line looked for
      `nmap-services`, `nmap-os-db` and `nmap-service-probes` in `.`, `..`
      and `../..`. nmap never searches the working directory, "for security
      and consistency reasons" (`nmap.cc:2744`), and for NSE that search
      would load and run Lua from wherever the operator stands.
      `sys::datadir` follows `nmap_fetchfile`'s order:
      - `--datadir`;
      - `$NMAPDIR`, then `$NMAP_RS_DATADIR`, this port's older name for it;
      - `~/.nmap`;
      - the executable's directory, then `../share/nmap` beside it;
      - `/usr/share/nmap`.

      It also prints nmap's warning when a `./` copy is passed over. A
      script the operator names (`--script ./mine.nse`) is still found as
      given, as `nse_fetchscript` finds it.
- [x] `nse-stall-limit` — in nmap a script that computes without yielding
      hangs the scan for good, and `--script-timeout` reaches only threads
      that are waiting. The engine runs a watchdog between slices of VM
      work. If the scheduler has made no pass, it stops the phase with
      nmap's `Script Engine Scan Aborted` report, keeping the results stored
      so far, and the scan carries on. The limit is `--script-timeout` when
      that is set (at least one second), else ten minutes. A script yields
      on every socket call, so a legitimate one does not compute for ten
      minutes without a pass. Each script's load and each scheduler resume of
      a script thread count as a pass, so the limit bounds one script's
      top-level code, or one resume, and not a whole load or a whole loop of
      the scheduler (`nse-stall-limit-times-a-pass`). Until the cleanup after M6.6 step b the whole load
      was timed, and `-sC --script-timeout 1` failed to start in 3 of 5 runs:
      the 124 `default` scripts take about a second to load in a debug
      build, where 7.94 takes 0.33 s.
- [x] `nse-script-db-required` — when `scripts/script.db` is missing or
      unreadable, nmap writes a new one into its data directory. The port
      does not write into a data directory unasked: it fails to start the
      engine and says how to point it at one. `--script-updatedb` is refused,
      like every unimplemented option.
- [x] `nse-chosen-scripts-readable` — Decision 2 lets scripts read beneath
      the data directories and the files named in their arguments. The
      scripts the operator chose are also readable, wherever they are, and
      never writable. Otherwise `--script ./mine.nse` could not load.
- [x] `os-getenv-home-only` — `os.getenv` answers `HOME` alone, with the
      home directory the host resolved; every other variable is unset. The
      one shipped call site is `ssh1.lua`, and it reads only `HOME`. The
      operator's `~/.ssh/config` and `~/.ssh/known_hosts` are readable for
      it, and never writable.

### Faithfully reproduced (deliberately *not* "fixed")

- [x] `nse-script-timeout-from-t5` — `-T5` sets a 600-second script
      timeout unless `--script-timeout` is given, from either side of it
      (`nmap.cc:1398`, `:1502`).
- [x] `nse-script-args-file-lookup` — `--script-args-file` is found as
      `fetchfile_absolute` finds it: an absolute path as given, else in the
      data directories. Its contents come before `--script-args`. A missing
      file fails with nmap's own message.
- [x] `nse-excluded-ports-after-sv` — after `-sV` without `--allports`,
      `nmap.port_is_excluded` reports the probe file's `Exclude` ports. So
      scripts that check it, such as `shortport.version_port_or_service`,
      stay off the JetDirect ports that `-sV` itself avoids.
- [x] `nse-scan-phase-up-hosts` — the scan phase gets only the hosts that
      are up, as nmap's `Targets` holds them.

### Differences, open and documented

- [ ] `nse-bug-line-on-stdout` — nmap writes `Bug in ID: no string output.`
      with `error()`: to standard error and to an `-oN` file, inside the
      block being written. The port renders normal output once for every
      destination, so the line is in normal output on the terminal too, and
      not repeated on standard error.
- [ ] `nse-sv-version-scripts-pending` — in nmap, `-sV` also opens NSE and
      runs the `version` category during the scan phase
      (`o.scriptversion`, `nmap.cc:2084`). The port's `-sV` does not run
      scripts yet, so its `-A` selects `default` alone, where 7.94's adds the
      `version` rule (`nmap.cc:2084-2085`, `nse_main.lua:708`): 158 scripts,
      17 in both.

      **Harness tolerance** (M6.6 step e, LESSONS #031): the `-A` exit
      scenario (`oracle/gen_m66_exit.py`, `SV_PENDING`, `SV_VERSION_ONLY`)
      holds the port's `-A` to 7.94's `-sC` lists (127 selected, 121 loaded,
      the six of `nse-sc-openssl-quiet-drops` quiet), and requires that none
      of the 31 `version`-only scripts 7.94's `-A` adds appears: allseeingeye-info,
      bacnet-info, cccam-version, db2-das-info, docker-version, drda-info,
      enip-info, fingerprint-strings, fox-info, http-server-header,
      http-trane-info, https-redirect, iax2-version, iec61850-mms,
      jdwp-version, mcafee-epo-agent, mqtt-subscribe, murmur-version,
      ndmp-version, netbus-version, omron-info, oracle-tns-version,
      ovs-agent-version, pptp-version, rfc868-time, rpc-grind, s7-info,
      skypev2-version, stun-version, teamspeak2-version and vmware-version.
      Generation checks that list against 7.94. The oracle for `-A` is
      7.94's `-sC -sV`, which selects the same 158 in the same order: 7.94
      cannot run `-A` on `--datadir REPO`, whose `nmap-os-db` is for 7.94.2
      and later (an assertion abort, `3be01efb1:osscan.cc:681`, rc 134). When this
      entry closes, `SV_PENDING` goes false and the port's `-A` is compared
      with all 158 (152 loaded, the same six quiet).
- [ ] `nse-host-os-pending` — `host.os` and `host.os_fp` are not given to
      scripts after `-O`. nmap derives them from its overall OS
      classification, which the port's report does not carry in that form.
- [ ] `nse-script-version-changes-not-reported` — a version a script sets
      (`nmap.set_port_version`) does not reach the report. A port state it
      sets does.
- [ ] `nse-new-targets-not-scanned` — `nmap.add_targets` queues targets,
      but the scan does not pick them up (nmap's `--script-args newtargets`).
      7.94 draws them after the command line's targets: once those are spent,
      its target source reads the queue (`next_expression`, `targets.cc`).
      From there they are batched, deferred and grouped like any other target.
      For example (*measured*, `-sT`): a prerule adding two loopback hosts to a
      run of one gives one group of three, and a hostrule adding them gives a
      group of one and then a group of two. `core::hostgroup` asks its source
      again whenever a group wants a target and the batch is spent, for that
      reason, so the queue can be the tail of the source
      (`a_source_that_resumes_adds_groups`).
- [ ] `nse-log-lines-terminal-only` — NSE's own log lines (`LOG_STDOUT`,
      `LOG_PLAIN`) go to the terminal as they happen, unless `-v0` or a `-`
      destination discards stdout (`cli-stdout-silenced-by-output-files`).
      nmap also copies `LOG_PLAIN` lines into an `-oN` file.
- [ ] `nse-env-subset` — what scripts read of the run is incomplete:
      - `nmap.is_privileged()` is false;
      - `-e`, `--dns-servers` and `--data-length` are not passed (the port
        has no such options yet);
      - `os.clock()` is the time since the engine started, not processor
        time.
- [ ] `datadir-home-from-environment` — `~/.nmap` is found through `$HOME`
      first. nmap reads the home directory from the password database, for
      the real and then the effective user.
- [ ] `nse-script-help-trace-updatedb-refused` — `--script-help`,
      `--script-trace` and `--script-updatedb` are refused, failing closed.
- [x] `nse-stall-limit-times-a-pass` — **a port defect, found while fixing
      the load-time limit; fixed after M6.6 step b.** The stall limit timed one
      pass of the scheduler's loop, and only its network poll marked
      progress. A pass creates up to 1,000 threads and resumes every running
      one before it polls, and a thread's first resume runs the script's
      top-level code and its rule, so many hosts, ports or scripts could keep
      a pass longer than a small `--script-timeout` with every thread
      behaving. Measured: five scripts each spending 0.3 s in their top-level
      code aborted the pre-scan phase under `--script-timeout 1`, where 7.94
      runs them in 1.6 s. Now each time the scheduler resumes a script thread
      counts as progress: the prelude's glue wraps the verbatim
      `Thread:resume` with a call to `cnse.progress`. A script's own
      coroutines resume through `coroutine.resume`, not there, so a thread
      that ping-pongs between two of them forever still ends its phase at the
      limit (`nse_cli_differential`, both cases).
- [ ] `nse-os-block-after-scripts` — with `-O`, the OS block is printed
      after the whole report, as before M6.4e, so it comes after `Host
      script results:` where nmap prints it before. Since
      `cli-stdout-silenced-by-output-files` it goes wherever the normal
      output goes, the `-oN` destination included, in that same place.

## Milestone 6.6 step a — `nmapdb` (`core::nse::nmapdb`, `core::protocols`, `core::macvendor`, `cli`)

`nmapdb` (`nse_db.cc`) is registered as nmap registers it, a global and in
`package.loaded`. Its four functions answer from three data files:
- `mac2corp` from `nmap-mac-prefixes` (`core::macvendor`);
- `getservbyport` from `nmap-services`, the table the scan already holds;
- `getprotbynum` and `getprotbyname` from `nmap-protocols`
  (`core::protocols`, new).

`nmap-mac-prefixes` and `nmap-protocols` are read the first time a script
needs them, once, as bytes, with the C's messages when they are missing.

**Gated** by `nmapdb_differential`. nmap 7.94 runs the prerule probe
`oracle/m66_probe_nmapdb.nse` over this tree's data files (`--datadir`), and
the port runs the same probe through its engine over the same files. All
115,064 lines must match, line for line, with no exemption list:
- the module's shape;
- `getservbyport` over every port of tcp, udp and sctp (12,145 names);
- `mac2corp` over every one of the 52,085 prefixes, at both ends of its
  range, and over 50,000 addresses, each as raw bytes, lower-case hex and
  upper-case hex with colons;
- every protocol name, as written and in upper case (300 lines);
- 513 argument and edge lines (`getprotbynum` over 0-256 and its argument
  edges, 257 + 23; `getprotbyname`'s, 33; `getservbyport`'s, 129 + 1;
  `mac2corp`'s, 70);
- 21 lines of shape, counts, file checks and the two functions as scripts
  reach them through `datafiles` (10, with `datafiles.lua:127:` positions).

Each kind of row has a floor (`MIN_ROWS` in `nmapdb_differential`), since the
probe is shared by oracle and port and a weakened probe regenerated in place
would otherwise pass on the total alone (M6.6 review, S32).

The calls 7.94 aborts or is undefined on are never made; they are listed
in `m66_nmapdb_quarantine.txt` with an id below, and each id is a pin that
every listed call is run against. Also gated: unit tests in each module,
which Miri runs; fuzz targets `nse_mac2corp` (the argument parser against a
model of its grammar), `nse_protocols` (totality, first-wins, and since the
M6.6 review the tables and warnings against an independent model of each
line, the number field's sign, digits, terminator and range included) and
`macvendor_parse` (totality, and since the review a generated valid line is
found with exactly its vendor); per-script loads (531 / 33 / 47, no pins,
`regen_m66_scriptload.sh --check` in CI); the CLI end to end
(`crates/cli/tests/nmapdb_cli.rs`, the CLI's own data-file reader); and eleven
sabotages, each caught, plus the review's 34, of which the 8 not caught then
are closed by gates added in the review.

### Security / robustness (divergence from the C, deliberately)

- [x] `nmapdb-getservbyport-option-overread` — `luaL_checkoption` is given
      `{"tcp", "udp", "sctp"}` with no terminating `NULL` (`nse_db.cc:49-52`).
      For any other protocol name it reads past the array (CWE-125, the
      scanner's hit; 7.94 survives only by its binary's layout), and it does
      so before the port is range-checked. Here the list is terminated: the
      answer is `luaL_checkoption`'s own `bad argument #2 to
      'nmapdb.getservbyport' (invalid option 'NAME')`, whatever the port.
      Pinned for the 30 quarantined calls (`nmapdb_differential`) and by
      `an_unknown_protocol_is_a_clean_invalid_option_error`.
- [x] `nmapdb-mac2corp-isxdigit-signed-char` — `l_mac2corp` passes a `char`
      to `isxdigit` (`nse_db.cc:31`), which for a byte of 128 or more is
      negative and, but for EOF, undefined in ISO C; glibc tolerates it.
      Here no such byte is a hex digit (`u8::is_ascii_hexdigit`), so such a
      string, unless it is 6 bytes long, raises `Expected a 6-byte MAC
      address`. Pinned for the quarantined calls and by
      `a_high_byte_is_never_a_hex_digit`.
- [x] `protocols-hu-wrap-rejected` — `nmap_protocols_init` reads a line with
      `sscanf("%127s %hu")` and skips what it cannot read, as here. But it
      *accepts* and misreads some lines, which are skipped here, with C's
      `Parse error in protocols file` message:
      - a number `%hu` wraps: `65542` and `-65530` are 6;
      - junk after the digits: `8abc` is 8, `0x9` is 0;
      - a name over 127 bytes, whose tail `%hu` reads as the number;
      - a line over 1,023 bytes, which `fgets` splits; the tail is read as a
        line of its own (here the whole line is one).

      This is a separate class from `services-parse-degrade`, where C refuses
      the line too. What C reads correctly is read the same: `+6`, `006`,
      `-0`, a comment straight after the number, `\v`/`\f` whitespace, a NUL
      ending the line. The shipped file has no such line. Pinned by
      `the_quirks_table` (`core::protocols`); fuzzed by `nse_protocols`.
- [x] `services-port-field-hu-wrap` — `nmap_services_init` reads the port
      with `%hu`, so `http 65616/tcp` names port 80, and so does `-65456/tcp`.
      `ServiceTable` skips such a line, as it skips any port out of range
      (verified: `a_port_field_c_would_wrap_is_skipped`); `+81` and `0082`
      are read as C reads them. Not every field `%hu` reads right is read the
      same: `zero -0/tcp` names port 0 in 7.94 and is skipped here (measured,
      M6.6 review; `services-name-field-differences`). The shipped file has
      none of these.
- [x] `nmapdb-protocols-failure-not-fatal` — a found but unreadable
      `nmap-protocols` is a `pfatal` in C, which ends the scan
      (`protocols.cc:105-107`). Here `nmapdb` prints `Unable to open FILE for
      reading protocol information: REASON` once and its protocol lookups
      give nil. An unreadable `nmap-mac-prefixes` is reported in the C's own
      `gh_perror` form, which does not end the scan in either.
      "Found but unreadable" is now what C means by it (M6.6 review, fidelity
      D1/D2): the search stops at the first name that exists and is readable
      to `stat` and `access` (`datadir-readable-without-access`), so a UNIX
      socket there is reported, `No such device or address (6)` from `open`,
      as 7.94 reports it, where step a passed over it silently to the next copy
      in the search path; and a directory there is "not found", with the
      missing-file message, as in 7.94, where step a said `Is a directory
      (21)`. Measured against 7.94 for both files and both kinds; pinned by
      `data_file_tests` (`cli`) and `nmapdb_reads_the_files_the_search_finds`.

- [x] `datafile-special-file-refused` — `nmapdb`'s data files are opened
      non-blocking (`O_NONBLOCK`) and only a regular file is read
      (`sys::datadir::read_data_file`, the CLI's `data_file_at`). A FIFO,
      a character or block device, or anything else that is not a regular
      file is refused, with `Unable to open FILE.  Ethernet vendor correlation
      will not be performed : Not a regular file` (or the protocols form), and
      every lookup in it is nil. 7.94 blocks for ever in `fopen` on a FIFO
      (measured: still hung at 20 s, `--script-timeout 2`, which cannot
      interrupt a C call; nor could the port's stall watchdog, which runs
      between Lua slices), reads `/dev/zero` as one bad line for the MAC file
      and loops for ever on it for the protocols file. A UNIX socket fails
      `open` with `ENXIO`, reported as 7.94 reports it. Pinned by
      `a_fifo_a_device_and_an_oversize_file_are_refused`,
      `a_socket_is_unreadable_with_the_cs_reason` (`cli`) and
      `the_search_stops_at_a_directory_and_at_a_fifo` (`sys::datadir`).
- [x] `datafile-size-cap` — a data file `nmapdb` reads is read only up to
      `DATA_FILE_MAX`, 64 MiB; a larger one is refused (`File is larger than
      67108864 bytes`), where step a's `std::fs::read` grew without bound (to
      2.07 GB under a 3 GB limit on `/dev/zero`, M6.6 review security D2) and
      C's `fgets` loop reads any size. The shipped `nmap-mac-prefixes` is under
      1 MiB. Pinned with a sparse 64 MiB + 1 file.
- [x] `protocols-parse-warning-cap` — C prints `Parse error in protocols file
      FILE line N` for every bad line, and so did step a, which also kept a
      24-byte warning per line for the whole run (20 MiB of bad lines: 288 MB
      peak against 7.94's 18 MB, M6.6 review security D3). Now the parser
      keeps the first ten and counts the rest, `nmapdb` prints those ten, then
      `... and M more parse errors in FILE`, and keeps no warning with the
      table. Same file: 43 MB peak with the MAC file of bad lines too, 11
      lines of stderr for each file. Pinned by
      `warnings_past_the_cap_are_counted_not_kept` (`core::protocols`) and
      `a_file_of_bad_lines_is_reported_in_a_dozen_lines`.
- [x] `datadir-readable-without-access` — `nmap_fetchfile` stops at the first
      name `file_is_readable` accepts: `stat`, then `access(R_OK)`, never
      opening it. `access` is not in `std`, and `nmap-sys` keeps its FFI behind
      `raw-ffi`, so `readable` decides without it and without opening anything
      that could block: a directory if it can be listed, a regular file if it
      can be opened (neither blocks), and a FIFO, socket or device counts as
      readable unopened, as `access(R_OK)` says of it to root. Step a opened
      every candidate, so a FIFO blocked the search itself and a socket was
      passed over (fidelity D2). Where this still differs from C: a non-root
      user, and a FIFO, socket or device without read permission, which C
      passes over and this stops at, then reports.

### Drift from 7.94, following this tree

- [x] `nmapdb-getprotbynum-255-oracle-abort` — 7.94 admits 255
      (`num > 0xff` is the range check) and then asserts `num < UCHAR_MAX`
      (`3be01efb1:protocols.cc:81,193`): rc 134. Its `protocol_table` has 255
      slots, so a data line `x 255` writes one past it. This tree's table
      has a slot for 255 (`efa0dc36f`); the port follows the tree
      (M6.5 D1(c)), and answers from the table: nil, since the shipped file
      names no protocol 255. The four quarantined spellings (`255`, `255.0`,
      `"255"`, `"0xff"`) are pinned to the constant `PROTOCOL_255` (`nil`) —
      not to the port's own parse of the file, which would agree with itself
      whatever it answered (M6.6 review, S33) — and
      `the_shipped_protocols_file_names_no_255` checks, without the port's
      parser, that the shipped file has no line for 255;
      `getprotbynum_255_answers_from_the_table` pins a file that does name
      255.

- [x] `osscan-rounds-reuse-ports` (`core::osprobe::build::ProbeParams::next_round`,
      `sys::osscan::scan_host_rounds`; ports `reInitScanSystem`,
      `osscan2.cc:1378-1397`) — **every round of IPv4 OS detection used the
      same source ports, sequence numbers and echo ID.** 7.94 draws new
      numbers for a round, and a new `U1` TTL, but keeps the ports
      (`3be01efb1:osscan2.cc:1380-1387`); 7.95 and this tree also move the
      ports on by 256. The port does as the tree. Its reason: to the target
      the old ports are connections still half open, and it answers a new SYN
      on one with the old numbers unless our system reset it, which "some
      (including Windows)" do not. *Measured* with `ipid_target.py`
      (`half-open`, a host that takes no notice of resets): the last round of
      7.94 has the first round's ISNs again, the port's has new ones, and the
      host never answers the port with old numbers. The capture filter names the ports, so
      each round has its own. An earlier version of this entry said that 7.94
      changes the ports too. Covered by
      `a_new_round_has_ports_and_numbers_of_its_own` and
      `every_round_has_ports_and_numbers_of_its_own`.

### Faithfully reproduced (deliberately *not* "fixed")

- [x] `nmapdb-mac2corp-six-bytes-are-raw` — a string of exactly six bytes is
      always the address itself (`nse_db.cc:20-23`), even `"000000"`, which
      looks like hex and resolves to nothing. Otherwise the argument is hex
      pairs, each optionally after one `:`, exactly six of them, the whole
      string used, so `0011:2233:4455` and `:00:11:22:33:44:55` are
      addresses and `00:11:22:33:44:55:` is not. Lookup tries MA-S, then
      MA-M, then MA-L. Pinned by `nmapdb_differential`'s `mac_arg` rows
      (`mac2corp(s:000000)` is nil).
- [x] `nmapdb-getservbyport-check-order` — the port must be an integer, then
      the protocol one of the list, then the port in range: `(70000, nil)`
      is a bad argument #2, and `(-1, "foo")` is an invalid option, not a
      port out of range. Pinned by `nmapdb_differential`'s `gsp_arg` rows.
- [x] `nmapdb-names-end-at-nul` — `getservbyport`'s protocol and
      `getprotbyname`'s name are C strings: `"tcp\0junk"` is `tcp`.
      `getprotbyname` compares with `strcmp`, so case matters, and a number
      is read as its string (`6` is `"6"`, `6.0` is `"6.0"`). Pinned by
      `nmapdb_differential`'s `gsp_arg` and `gpna_arg` rows.
- [x] `nmapdb-first-wins-duplicates` — in `nmap-protocols` the first line
      for a name wins, and a later line with that name is dropped whole, its
      number unclaimed; a number goes to the first line *with a new name*,
      and a later new name keeps its own lookup (`protocols.cc:131-148`). In
      `nmap-mac-prefixes` and `nmap-services`, the first entry for a key
      wins. Pinned by unit tests and fuzzed (`nse_protocols`).
- [x] `nmapdb-one-result` — every function returns exactly one value, nil
      included, and ignores extra arguments. Pinned by
      `nmapdb_differential`'s `nret` row.

### Differences in error *messages* only

- [x] `nmapdb-bad-argument-naming` — `luaL_argerror` names the function as
      `getfuncname` describes its call site. The port names it by one rule: a
      call from Lua code names the function by its **registered name**
      (`'getservbyport'`), whatever the code called it through, and a call
      from anything else (`pcall(nmapdb.getservbyport, ...)`) gets the name
      `pushglobalfuncname` finds, `'nmapdb.getservbyport'`
      (`nmapdb.rs`, `function_name`). The two agree with 7.94 on the direct
      call `nmapdb.X(...)` — the only shape in `nselib/` — and on `pcall`,
      tail calls, `coroutine.wrap`/`resume` of the function, `xpcall`,
      `__tostring` and `gsub` callbacks (the probe's lines, the unit tests).
      They differ on every other shape (36 of 66 shapes the review tried
      match; `stdlib-bad-argument-naming`). `X` is the function, `N` the
      argument:

      | call shape | 7.94 names it | port names it |
      |---|---|---|
      | method call `nmapdb:X()` | `calling 'X' on bad self (...)`; later arguments numbered one lower | `bad argument #N to 'X'` |
      | local alias `f` | `'f'` | `'X'` |
      | upvalue alias `upf` | `'upf'` | `'X'` |
      | global alias `G` | `'G'` | `'X'` |
      | field under another name `t.g` | `'g'` | `'X'` |
      | dynamic key `nmapdb[k]` | `'?'` | `'X'` |
      | integer key `a[1]` | `'integer index'` | `'X'` |
      | parameter `f` | `'f'` | `'X'` |
      | vararg, call result, `select` | `'nmapdb.X'` | `'X'` |
      | metamethods | `'index'`, `'newindex'`, `'add'`, `'concat'`, `'len'`, `'unm'`, `'eq'`, `'lt'` | `'X'` |
      | `__call` on a local `c` | `'c'` | `'X'` |
      | generic `for` | `'for iterator'` | `'X'` |
      | `table.sort` comparator | `bad argument #1 to 'nmapdb.X'`, no position | `[string "table/sort.lua"]:24: bad argument #1 to 'X'` |

      Errors carry `luaL_where(L, 1)`'s position, as in C.

### Differences, open and documented

- [ ] `services-protocols-hardcoded` — C resolves `nmap-services`' protocol
      column through `nmap-protocols` (`services.cc:194`), and loads
      `nmap-protocols` on every services init. `ServiceTable` knows `tcp`,
      `udp` and `sctp` by name and reads `nmap-protocols` only inside
      `nmapdb`. The shipped files agree; an operator's `nmap-protocols` does
      not (measured on 7.94, M6.6 review fidelity D3):

      | crafted `nmap-protocols` | 7.94 | port |
      |---|---|---|
      | no `tcp` line | no tcp names at all: `1/tcp closed unknown`, `getservbyport(22, "tcp")` nil | 6,483 tcp names, `tcpmux`, `ssh` |
      | `tcp 17` and `udp 6` | the tcp and udp tables swapped | unchanged |
      | a bad line, and a script calls only `getservbyport` | `Parse error in protocols file F line 5` | nothing |
      | missing | `Unable to find nmap-protocols!  Resorting to /etc/protocols` in any scan that loads services | the message only when a script calls `getprot*` |

      `nmapdb_reads_the_files_the_search_finds` (`cli`) keeps a `tcp 6` line in
      its marker file for this reason. The coupling predates M6.6
      (`docs/M6.6-ANALYSIS.md`).
- [ ] `nmapdb-no-duplicate-debug-messages` — at `-d2` 7.94 reports duplicate
      entries as it loads: `MAC prefix 000000 is duplicated in F; ignoring
      duplicates.` (`MACLookup.cc:162`), `Protocol 50 (dup) has duplicate
      number (51) in protocols file F` and `... duplicate name (other) ...`
      (`protocols.cc:136`, `:143`). The port prints none of them; the answers
      to lookups are the same (first wins, `nmapdb-first-wins-duplicates`).
- [ ] `nmapdb-errors-not-in-normal-output` — `nmapdb`'s `error()` lines
      (`Cannot find nmap-mac-prefixes: ...`, `Unable to find nmap-protocols!`,
      the parse errors) go to stderr and to the `-oN` file in 7.94
      (`nmap_error.cc:147-149`, `LOG_NORMAL|LOG_STDERR`). The CLI routes
      `LogTarget::Error` to stderr only (`crates/cli/src/nse.rs`), so the
      `-oN` file lacks them. `nse-log-lines-terminal-only` covers only
      `LOG_STDOUT`/`LOG_PLAIN`.
- [ ] `services-name-field-differences` — `ServiceTable::parse`
      (`core::ports`) reads some `nmap-services` lines differently from
      7.94's `sscanf` (M6.6 review fidelity D7, measured; now visible to
      scripts through `getservbyport`):

      | line | 7.94 | port |
      |---|---|---|
      | `zero -0/tcp` | port 0 named `zero` | skipped |
      | `ss\0h 23/tcp` | skipped | named `ss\x00h` |
      | a 128-byte name, `24/tcp` | skipped | kept |
      | `nulproto 40/tcp\0junk` | kept | skipped |
      | `nbsp\xc2\xa0x 25/tcp`, `ideo\xe3\x80\x80x 44/tcp` | the name kept whole | the line dropped (Rust splits on Unicode whitespace) |

      The shipped file has none of these lines.
- [ ] `nse-datafiles-not-reported` — nmap lists the data files it read
      lazily (`printdatafilepaths`, `output.cc:2583-2659`), `nmap-mac-prefixes`
      and `nmap-protocols` among them: at `-v`, one `Read data files from:
      DIR` line when they all came from one directory, and **at default
      verbosity** one `Read from DIR: FILES.` line per directory when they came
      from more than one (`output.cc:2650`; measured on 7.94, M6.6 review:
      `Read from /etc: protocols.` and `Read from D: nmap-mac-prefixes.`). The
      port prints neither, for any file. `nmapdb` records where it read each
      one (`Tables::loaded`, asserted by `mac2corp_looks_up_most_specific_first`
      and `getprotbynum_and_getprotbyname_answer_from_nmap_protocols`), for when
      it does.

### A port defect found and fixed in M6.6

- [x] `sv-nomatch-table-name` — **a port defect, predating M6.6, found in the
      M6.6 review (fidelity D4) and fixed there.** Under `-sV`, a port no probe
      matched was recorded `method="probed"` with no name, so scripts saw
      `service=nil name=nil conf=3.0 dtype=probed`, where 7.94's see the
      table's name (`s_name`) with `dtype=table`, conf 3
      (`PortList::setServiceProbeResults`, `portlist.cc:333-345`). Now
      `merge_version` records exactly that: the table's stored name (none for
      `unknown` or an unlisted port), `method="table"`, conf 3. The SERVICE
      column's `?` follows C's rule (`Port::getNmapServiceName`,
      `portlist.cc:159-162`): under `-sV`, an open port with a name other than
      `unknown` and no record or confidence 5 or less; so a closed port is no
      longer printed `unknown?`. Measured with a junk listener on 8081 and
      46025, `-sT -sV -p 4,8081,46025`: script output, normal (`8081/tcp open
      blackice-icecap?`, `46025/tcp open unknown`), the `<service>` elements'
      name, method and conf, and grepable all as 7.94's. Pinned by
      `an_unmatched_port_keeps_the_table_name_for_scripts` (`cli`) and
      `sv_marks_unconfirmed_open_names_as_7_94_does` (`core::output`). Still
      different there, and not new: the port's `<service>` has no `servicefp`
      attribute, and a soft match is recorded at confidence 8 where C gives 10.

## Milestone 6.6 step b — LPeg pattern trees (`core::nse::lpeg`, `core::nse::lpeg::tree`, `core::nse::stdlib`, vendored VM patch `0012`)

LPeg 0.12's pattern construction: every constructor and operator, the
grammar builder and its verifier, `type`, `version`, `setmaxstack`, `locale`,
the `ptree`/`pcode` stubs and the `lpeg-pattern` metatable. Nothing matches
yet — the compiler and matching machine are steps c and d — and the module was
not registered: only the test suites installed it (`lpeg::register_for_tests`),
until step e registered it as nmap does, a global and in `package.loaded`
(`lpeg::load_lpeg`; `runtime::tests::lpeg_is_registered_as_nmap_registers_it`).

**Gated** by `lpeg_tree_differential`: 5,710 constructions
(`tests/differential/m6/m66b_tree_cases.txt`, `oracle/gen_m66b_trees.py`;
131 of them the step b review's probes, `sec_review`),
each run by the same Lua (`oracle/m66b_tree_core.lua`) under the tree's
standalone Lua with `lpeg.c` and under the port, compared byte for byte —
results, identities (`rawequal`), the metatable and every error message, its
position prefix and function name included — with no exemption list. The one
masked class is the rule name four grammar errors take from table-traversal
order (`lpeg-grammar-error-rule-name-is-hash-ordered`), unmasked in the rows
noted `[exact]`. Each family has a floor. `regen_m66b_trees.sh --check`
regenerates both files and runs the generator and the oracle twice
(`LPEG_TREE_CASES`/`LPEG_TREE_GOLDEN` run an ad-hoc cases file instead). And
by `lpeg_corpus_differential`: every row of step 0b's corpus that
`m66_lpeg_steps.txt` maps to step b (12,641), run by step 0b's own runner
(`oracle/m66_lpeg_core.lua`) with the tree's `re.lua` and `lpeg-utility.lua`,
quarantined rows excluded, compared with `m66_lpeg_golden.txt` under the
hashorder mask; a row that differs passes only under a named class, each
ledgered — `position` (`stdlib-errors-have-no-position`), `argname`
(`stdlib-bad-argument-naming`: 2 rows, `pcall(string.rep, …)`) and `vmbase`
(`vm-base-library-argument-errors`: 2 rows, `pcall(setmetatable, P'a', {})`;
retired by the base-library port) — and the step is one constant, which
steps c and d raise. Also gated: unit
tests in `tree/tests.rs` against transliterations of the C's recursive
walkers on random trees and grammars, in step slices of one to seven, each
within a bound on its steps; `lpeg_tree_limits` (pre-emption, depth, sizes,
`setmaxstack`, `__name`, memory held between slices, callbacks that yield);
fuzz target `nse_lpeg_build`; Miri on the module's unit tests.

### Security / robustness (divergence from the C, deliberately)

- [x] `lpeg-tree-size-int-overflow` — every tree size is an `int` sum or
      product in the C — `numtree`'s `2*n-1` and `2*n`, `lp_star`'s
      `(n+1)*(size1+1)` and `n*(size1+3)-1`, the operators' `1+s1+s2`,
      `collectrules`' total over a grammar's rules (`lpeg.c:2368-2384`,
      `:2638-2660`, `:2960-2982`) — and `MAXPATTSIZE` is used nowhere.
      `newtree` asks Lua for `8*len+16` bytes in `size_t`. A signed `int`
      that overflows is undefined in C; the port follows the C's arithmetic
      modulo 2^32, as `-fwrapv` defines it (`tree::c_size`, measured on the
      tree's oracle built with `-fwrapv`). So, by what the `int` wraps to:
      to -3 or below, but not `INT_MIN`, the size is past `MAX_SIZE` and
      `luaM_toobig` raises "memory allocation error: block too big",
      unpositioned even from Lua code, before anything is written —
      `P(2^30+1)`, `P(2^31-1)`, `P(±1500000000)`, `P'a'^(2^30)`,
      `P''^(2^30)`, `P'a'^-(2^31-1)`, `(R'\33\126'+V'space')^(2^28)`
      (fingerprint-strings' `n` = 2^28), 300 grammar rules of one
      2^23-node pattern — and the port raises the same; to exactly
      `INT_MIN` — `P(-(2^30))`, `(#P'a')^(2^31-1)`, `P''^(2^30-1)` —
      `newtree`'s own `len - 1` wraps to `INT_MAX` and the C asks for
      16 GiB, which is `not enough memory` where it is refused (the tree
      corpus's oracle runs under a 4 GiB address-space cap, so it is
      refused on every host) and here, where the budget refuses it (until
      the M6.6 retrospective the port said "block too big" there, as the
      oracle built without `-fwrapv` does: gcc computed `INT_MIN - 1` in
      64 bits, and the golden had recorded what one compiler made of
      undefined code, LESSONS #033); to -2, -1 or a size short of the tree, the C allocates
      that (0, 8, 16 or `8*w+16` bytes) and writes past it — `P(2^31+1)`
      ends 7.94 in `malloc(): corrupted top size`, `P'a'^(2^31)` and
      `P'ab'^(2^31-1)` in SIGSEGV — which is `not enough memory` here, as is
      any size the memory budget refuses. Two checks come between the C's
      short allocation and its writes, and are reproduced: `p^n` (`n >= 0`)
      of a body that can match the empty string raises "loop body may accept
      empty string" (`P''^(2^31-1)`), and a grammar of more than `MAXRULES`
      rules "grammar has too many rules" (520 rules of a 2^23-node pattern).
      Both hold only where the C's short allocation succeeds: one of
      gigabytes (`8*w+16`, `w` up to `INT_MAX`) may fail there first with
      "not enough memory", which the port, allocating nothing, does not
      reproduce. Pinned by `sizes_are_judged_as_the_cs_wrapped_int`,
      `sizes_past_the_cs_int_are_its_errors` (also under a 64 MiB budget),
      the 14 corpus rows `A.size.*`, `F.size.*`, `D.size.*` (noted
      `[wrapv]`: `regen_m66b_trees.sh` records the whole tree golden from
      the `-fwrapv` oracle, and its UBSan pass, `oracle/ubsan_m66b_trees.py`,
      requires exactly those 14 rows to overflow, at `lpeg.c:2374`, `:2377`,
      `:2643`, `:2655` and `:2977`, and every other row to give the same
      answer with and without `-fwrapv`, so a new undefined row fails the
      regeneration), and fuzzed (`nse_lpeg_build`, adversarial integers
      under a budget). Before the step b review every such size was `not
      enough memory`. Since step e its quarantined rows are pinned too
      (`m66e_quarantine_pins.txt`): `A.Pbig.0` and `.3` with the tree's own
      answer, block too big (the same with `-fwrapv`: `2*n-1` wraps to -3),
      and `A.Pbig.1`, `.2` and `X.ub.starsize`, which crash it, with `not
      enough memory`.
- [x] `lpeg-pattern-string-size-overflow` — `getpatt`'s `2*(slen-1)+1` for a
      string pattern is computed in `size_t` and passed to `newtree` as an
      `int`: from 1 GiB + 1 bytes to 2 GiB - 1 it wraps to -3 or below and
      the C raises "memory allocation error: block too big", as the port
      does (`Tree::literal_size`); at 2 GiB (-1), and past 2 GiB where it
      wraps short again, the C's `newtree` allocates too little and
      `fillseq` writes past it (ASan, M6.6 Phase 0): `not enough memory`
      here. Pinned by `sizes_are_judged_as_the_cs_wrapped_int` on the sizes
      alone (a test string of a gigabyte is not made). Its corpus row,
      `X.ub.bigstr` (`P(string.rep('a', 2^31))`), never reaches LPeg:
      `string.rep` refuses a result past `MAXSIZE`, `INT_MAX`, in the C as
      here (`strrep-size-bound-is-the-cs`), so the tree answers it without
      crashing, "resulting string too large", and step e pins it with that
      answer (`m66e_quarantine_pins.txt`). Only concatenation makes a string
      of exactly 2 GiB, the size that reaches the C's overflow.
- [x] `lpeg-getfirst-unbounded-recursion` — a class, not one grammar: the
      verifier misses left calls of two kinds, and the C's `getfirst`
      (`lpeg.c:1175`) then recurses without bound when it compiles some uses
      of the grammar. `verifyrule` returns at `TBehind` ("look-behind cannot
      have calls"), so a call under a predicate in `B`'s body is never
      followed; and at a sub-grammar it answers the sub-grammar's own
      nullability, dropping a nullable context (`-`, `#`, `^n`). Measured
      over the step b review's 334 generated grammars (each grammar and use
      in its own oracle process): of the 322 with left calls through `B`,
      193 crash the C at the first match in every use tried, and 93 build
      and match in some uses — as `P(g)`, `"q" + P(g)`, `P(g) * "z"`: `P{"A",
      A = P"a" + B(#V"A" * "a")}` gives 2, 3 and nil on `"ab"` at 2, `"aab"`
      at 3 and `"b"`, on the tree and on 7.94 — and crash only as `P(g) +
      "q"`, `-P(g)`, `P(g)^-1`. Whether the C crashes depends on the use, so
      construction cannot decide it: matching terminates (a cycle through `B`
      looks behind at a strictly smaller position each turn), and only
      `getfirst` diverges, at compile time. Of the 12 sub-grammar cycles, 10
      hang (on subjects that reach the cycle at a position) or crash, and 2
      the C refuses too.
      **Here, at step b:** left calls through `B` are not followed either,
      and those grammars build, as in the C (corpus rows `D.lr.behind.*`;
      every analysis construction runs over the 322 finishes,
      `left_calls_through_behind_build_and_every_analysis_finishes`). A
      second pass of the verifier, after the C's checks have all passed and
      only over a tree with a sub-grammar in it, keeps a nullable context at
      a sub-grammar and refuses such a cycle: `rule 'A' may be left
      recursive` (`tree::VerifyGrammar`). It runs last, so every grammar the
      C refuses keeps the C's error and rule name. **Divergence:** it also
      refuses grammars the C accepts and matches with on subjects that avoid
      the cycle (`P{"A", A = P"q" + -P{P"x"} * V"A"}` matches `"q"` in the C,
      2, and hangs on `"x"`). Pinned by
      `left_recursion_past_a_sub_grammar_is_refused_and_through_behind_is_not`
      and the random grammars of `walkers_agree_with_the_c_on_random_grammars`
      (the C's verifier plus that pass, with sub-grammars under predicates).
      Until the step b review a third arm refused the cycles through `B` too.
      **Step c (done):** the compiler's `getfirst` is iterative, memoised per
      node in closed form (E10), and marks each node on its walk; re-entering
      one is where the C's recursion would not end, and the match that
      compiles such a use raises `rule 'A' may be left recursive`, naming the
      last rule on the cycle (`code::analysis`). That is exact, because the
      C's descent into a call does not depend on the follow set: the uses
      the C compiles finish, and the ones it recurses on are the ones that
      re-enter. Measured over the step b review's 334 grammars in six uses on
      four subjects (`oracle/m66c_behind.lua`; `m66c_behind_golden.txt`, from
      the tree's `lpeg.c` with its peephole and `Cc(nil)` defects fixed, by
      `oracle/gen_m66c_behind.py`, local only): of the 2,004 cases the C
      answers 537, and the port gives each answer; it crashes on 1,451, where
      the port raises at every match on 1,401 and refuses the other 50 at
      construction (the second verifier pass above); it runs on (3 s) on 16,
      where the port refuses 10 at construction and runs on, pre-emptibly, on
      6 — left calls through `B` coded as tail calls, which loop at one
      position (`P{"A", A = B(P"a" * #V"A")}`). Nothing is cached from a
      compile that fails (`lpeg-partial-program-not-cached`). Pinned by
      `a_left_call_through_behind_raises_at_compile` and
      `left_calls_through_behind_compile_where_the_c_does`; sabotage: the
      re-entry check removed fails both. Its quarantined construction row,
      `X.ub.getfirst` (`P{'A', A = B(P'a' - V'A')}`), is pinned since step e
      with the tree's own answer, a pattern (`m66e_quarantine_pins.txt`).
- [x] `lpeg-recursive-walkers-stack-overflow` (construction) — `finalfix`,
      `verifyrule`, `checkloops`, `checkaux` and `fixedlenx` recurse on the C
      stack with no bound. Here each is a loop over an explicit stack grown
      through the memory budget (`tree::walk`), and `correctkeys` and
      `hascaptures` are scans of the slots. Pinned at ten times the C's crash
      depths (Ct 61,590; P{} 76,990; `Cs`, `Cmt`, `-`, `#` and alternating
      choices 458,980) by `walkers_answer_at_ten_times_the_cs_crash_depths`,
      and through the VM by `deep_patterns_are_walked_without_recursion`
      (`P"a"^-458980` in a grammar, in `B`, in `ptree`). Sabotage: a
      recursive `finalfix` aborts both. **Step c:** the compiler's analyses
      (`getfirst`, `headfail`, `needfollow`), code generation, `correctcalls`
      and the peephole, the matching machine and capture evaluation, which
      recurse in the C, are loops over explicit stacks too: compiled, matched
      and evaluated at ten times the C's crash depths (`Ct` 61,590, `P{}`
      76,990, `-` 458,980) and `P"a"^-200000` on a 256 KiB thread
      (`deep_patterns_compile_match_and_capture_without_recursion`), and
      through the VM on a 1 MiB one (`deep_patterns_match_without_recursion`).
      `correctcalls` visits only the grammar's own open calls, where the C
      scans its whole code, nested grammars' included: quadratic in the
      nesting (76,990 nested grammars took 255 s to compile with the C's scan
      in a debug build, under 5 s without). Sabotage: a recursive walk in code
      generation aborts the deep tests. **Step d:** the captures that call
      Lua are frames of the same cursor (`functioncap`, `foldcap` and
      `querycap` stop for their calls and resume), a match-time capture's
      values are the cursor run from its open entry, and the tables a call's
      arguments hold are filled from a worklist, so nothing recurses:
      dynamic captures 2,000 deep, each level's match-time capture
      returning its inner ones' values (`no_slice_does_more_work_than_its_fuel_pays_for`).
- [x] `lpeg-ktable-key-16bit` (construction) — keys are 32 bits wide here
      (D4): a pattern of 70,000 constants builds (`C.join.70000`). The values
      read back at match time are step c's pins: `X.ktable.32768` and
      `X.ktable.65537` (quarantined: the C reads nil past 32,767 and aliases
      from 65,537) give every constant back, with a correct LPeg's answers
      (`m66c_quarantine_pins.txt`).
- [x] `lpeg-uservalue-type-confusion` — the constant table is a field of the
      pattern object (`lpeg::Pattern`), never a user value: there is nothing
      for `debug.setuservalue` to replace, whether or not it exists. Since
      nothing outside the module reads it (`ptree` prints it only in a debug
      build of LPeg, `LPEG_DEBUG`, which nmap's is not), its layout is the
      module's own: a grammar appends each distinct rule table once, where
      `mergektable` appends a copy per rule. Keys reach the same values
      either way; the difference is only size, which made 200 rules sharing
      one large table cost 200 copies (the step b review: 13.7 s in one
      slice for a 10^6-entry table, 8.4 s in the C). Pinned by
      `grammar_construction_is_pre_empted`.

### Faithfully reproduced (deliberately *not* "fixed")

- [x] `lpeg-integer-args-narrowed-to-int` — `P(n)`, `p^n`, `p/n` and
      `Carg(n)` read `n` as the C does — `lua_tointeger` or
      `luaL_checkinteger`, then truncated to a 32-bit `int`
      (`lpeg::narrow`, E11): `P(2^32+2)` is `P(2)`, `p^(2^32+1)` is `p^1`,
      `/(2^32+1)` is `/1`, `Carg(2^32+1)` is `Carg(1)`; `P(1.5)` and `P(2^63)`
      are `P(0)`, which always matches; `p^1.5` raises "number has no integer
      representation". Sizes derived from them are checked (above). Corpus
      rows A, C, F and G; the operator reaches it through
      `fingerprint-strings.n`.
- [x] `lpeg-v-without-argument-names-itself` — `lp_V` pushes its result
      before it checks argument 1, so `V()` passes the check and names the
      rule by the pattern itself: `P{"S", S = V()}` raises `rule '(a
      userdata)' undefined in given grammar`, while `V(nil)` is "non-nil value
      expected". Rows `Z.V.none`, `Z.A.V.1`.
- [x] `lpeg-grammar-key-converting-to-1-skipped` — a grammar key that
      `lua_tonumber` makes 1 (`1.0`, `"1"`, `" 0x1 "`, `"1.0"`) is skipped as
      the initial rule's slot, whatever its value, as is the initial rule's
      name. Corpus rows D.
- [x] `lpeg-grammar-error-rule-name-is-hash-ordered` — four grammar errors
      name the first rule at fault in the table's traversal order, salted per
      process in the C (`hashorder`, `docs/M6.6-ANALYSIS.md` §3): masked in
      the corpus, compared where one rule alone can be named.
- [x] `lpeg-ptree-pcode-stubs` — `ptree` converts its argument (a table is
      built as a grammar, verifier and all) and, given a true second
      argument, runs `finalfix` (`rule 'x' used outside a grammar`), then
      raises "function only implemented in debug mode"; `pcode` checks for a
      pattern, then raises the same (E5). Outside a grammar all `finalfix`
      can tell a script is the first open call it meets in pre-order, which
      is the order of a tree's slots; here a scan finds it, in slices,
      copying and changing nothing (`tree::FindOpenCall`). The C's
      `finalfix` also rotates sequences and choices in place, on a pattern
      every later compilation fixes again the same way. Corpus rows L.
- [x] `lpeg-setmaxstack-stores-its-argument` — `setmaxstack` checks its
      argument as `luaL_optinteger` does and stores it as given, in the
      state's registry: a string stays a string, none is nil, and opening the
      library stores `MAXBACK` as the float 100.0. nmap runs every script in
      one state, so the value is process-wide. A match reads it when it
      starts and again after each call it makes returns, and narrows and
      floors it as its stack grows (`lpeg-backtrack-ceiling`, steps c and
      d). Pinned by
      `setmaxstack_stores_its_argument_as_given`; corpus rows H.
- [x] `lpeg-locale-is-the-c-locale` — `locale` builds the C locale's classes
      (sizes 62/52/33/10/94/26/95/32/6/26/22, nothing at or above 128) and
      sets them with `lua_setfield`, which honours `__newindex`, in the C's
      order — each `__newindex` call a call into the VM, an error in it
      stopping the rest. Pinned by `the_c_locales_classes_have_the_cs_sizes`;
      corpus rows I. The classes' members are matched from step c: a class
      that takes bytes at or above 128 fails that test and three step c
      corpus rows (sabotage).
- [x] `lpeg-metatable-shape` — `__add __div __gc __index __len __mul __name
      __pow __sub __unm`, `__name` `lpeg-pattern`, `__index` the `lpeg` table,
      no `__metatable`. `__gc` checks its argument is a pattern and does
      nothing: there is no code to free, and a match never holds a borrow a
      collection could invalidate. Corpus rows J.
- [x] `lpeg-testpattern-leaves-metatables` — `testpattern` (`lpeg.c:2251`)
      pushes a userdata's metatable and the pattern metatable and pops them
      only when they are the same, so given a userdata of another kind
      (`io.stdout`) it leaves both on the stack, and the error that follows
      names what is at -2 then, that userdata's metatable: an initial rule
      that is such a userdata is `initial rule '(null)' is not a pattern`
      (`lua_tostring` of a table is NULL, and `%s` prints that), and another
      rule `rule '(a table)' is not a pattern` (`val2str`), whatever its
      key. Reproduced (`leaves_metatables`). Found by the step 0b corpus
      gate (row `D.initbad`); the second form is under the hashorder mask
      there, and both are measured on the tree's oracle.

### Differences, open and documented

- [ ] `lpeg-stall-limit-ends-finite-work` — construction can take time
      exponential in a grammar's depth (§1.1): the verifier, `B`'s
      `fixedlenx`, and `checkaux` for `^n` and `+`. Here each is resumable and
      burns fuel, so the VM — and the stall watchdog — see every slice (D3):
      the k = 26 chain `Rᵢ ← Rᵢ₊₁ + Rᵢ₊₁` builds in 8,054 slices of 10^5 fuel,
      and `B` and `^1` over it in 4,027 each (`lpeg_tree_limits`); the C's
      build takes 1.5 s. So a slow but finite construction that outlasts the
      stall limit ends the phase, where the C would finish it. Building a
      grammar — copying its rules' trees and tables, shifting their keys —
      goes a slice at a time too, and no slice runs more than a fixed amount
      past its fuel (`grammar_construction_is_pre_empted`, since the step b
      review; before it, one call). What a call does that cannot stop
      part-way — reading a grammar table, which the C reads at one instant,
      and a constructor's copy of its operands — is charged to the fuel in
      full once done. **Step c** adds `match`'s stages, each returning between
      slices: the compile (linear in a grammar's size where the C's
      `getfirst` is exponential, the nullable chain `Rᵢ ← Rᵢ₋₁ cᵢ^-1 / Rᵢ₋₁
      dᵢ^-1`), the machine (a unit per instruction, per byte a span scans and
      per entry a failure pops: `S <- 'a' S 'b' / 'a' S 'c' / ''` on
      `a¹⁶d`), and capture evaluation (`Cb` nested `k` deep, `2^k` values
      with no Lua call) — `every_stage_of_a_match_is_pre_empted`. So an
      exponential match, which the C runs to its end, ends the phase at the
      stall limit. Since the step c review, work in proportion to bytes —
      text copied into a capture's buffer, a value made a Lua string, two
      group names compared, the values a `C` moves, the compiler's copy of the
      tree and its memo tables — takes a unit of fuel per `BYTES_PER_FUEL`
      (4, measured) bytes, and a long copy goes on in the next slice; before,
      a unit each whatever its length, so a `/string` format of 2 MB took
      ≈140 s in slices of 182 ms. A string made whole (229 ms for 200 MiB) is
      one slice, charged in full past its fuel. Gated by counting the work
      apart from the fuel (`no_slice_does_more_work_than_its_fuel_pays_for`,
      `a_chain_of_jumps_is_walked_across_slices`). **Step d** adds the
      captures that call Lua: the callbacks are Lua, run by the VM under its
      own fuel; LPeg's part around each — the scan back for a match-time
      capture's open entry and for the first value a failure drops, a unit
      an entry; the capture's values evaluated when it closes; a call's
      arguments made Lua values and the tables among them filled, a unit a
      value or an entry and a unit per `BYTES_PER_FUEL` bytes of text; the
      results taken, a unit each — stops between slices like the rest
      (`every_stage_of_a_match_is_pre_empted`: 2^13 back-referenced values
      evaluated inside a match-time capture, and made a `/function`'s
      arguments; `no_slice_does_more_work_than_its_fuel_pays_for`: a fold of
      40,000 calls, a 1 MiB `/table` key, 100,000 values from one `Cmt`,
      50,000 dynamic captures in a table, dynamic captures 2,000 deep, a
      100,000-entry table and 100,000 arguments made for calls, each at most
      1.25 of its fuel's worth a slice). What a callback does in a slice is
      the VM's: a Lua function handed 8,192 arguments that walks them runs
      15,000 units past its slice, as `f(table.unpack(t))` does in plain Lua.
      **The step d review** (its F1) found work no fuel paid for: after every
      slice and every call a match accounted what it holds to the heap by
      walking the capture cursor's tables, strings and buffers, so `n` calls
      over `n` tables or strings took time in `n²` — `json.parse` of
      `'[' .. ('"",'):rep(n) .. '""]'` (each string a table handed to
      `table.concat`) took 3.5 s at 80,000, 106 s at 400,000 and 243 s at
      600,000 (1.8 MB, a slice of 103 ms) in a release build, where the C
      takes 0.02 to 0.17 s; `(Ct(C(1)) / f)^0` and `(Cs(C(1)) / f)^0` the
      same. The cursor (and the compiler, for its grammars' lists) now keep
      that count as it changes, so asking it is O(1): 0.09, 0.53 and 0.72 s,
      no slice past 9 ms (`the_work_of_a_match_that_calls_lua_is_linear_in_its_calls`:
      the work at `4n` within five times `n`'s, and each slice within its
      fuel's worth; `what_the_cursor_holds_is_counted_as_it_changes` and
      `what_nested_grammars_hold_is_counted_as_it_changes` hold the count
      to a walk at every step; `nse_lpeg_match` checks LPeg's work against
      each slice's fuel in its binding mode). **Step e** registers the module,
      and gates this end to end through the binary at `--script-timeout 2`
      (`nse_exit_differential`, fixtures `tests/differential/m6/nse_lpeg_dos/`):
      an exponential grammar built at a script's top level (the choice chain,
      K = 36) fails start-up at the limit, `loading scripts: no script thread
      yielded …` and `QUITTING!`, rc 1, nothing to keep (2.2 s, debug build);
      and in a prerule action after another script stored a result, one row
      per stage — the chain's build (n = 36), a 6-million-node compile (the
      port compiles in linear time what C compiles exponentially, E10, so
      that row's work is large rather than exponential: about 8 s here, 0.3 s
      in C), `S <- 'a' S 'b' / 'a' S 'c' / ''` on `a³⁴d`, and back-references
      nested 32 deep — each ends the phase at the limit in that stage (the
      fixture's last `m66dos:` marker), `Script Engine Scan Aborted`, the
      stored result kept, the scan reported, rc 0. 7.94 hangs in every row,
      in the same stage, `--script-timeout` never firing (measured: killed by
      `timeout 60`, rc 124, in each; at K = 32 and n = 32 it finishes the
      build within the minute and hangs in the compile after it). And the
      search behind D3 now counts the bytes a span examines, in the C and in
      the port's counters; its 600-second run per pattern found all 11
      network-facing patterns linear, and `lpeg_slowness_regression` holds
      each to 1.25 times its adversarial maximum, in the C's units
      (`tests/differential/m6/lpeg_search/README.md`).
- [ ] `lpeg-callback-may-yield` — the Lua LPeg calls runs as a VM call
      (`SequencePoll::Call`), so a `coroutine.yield` in it yields the
      coroutine, and the constructor or the match goes on where it was when
      that is resumed. The C calls it from C (`lua_call`, `lua_gettable`,
      `lua_setfield`) and raises "attempt to yield across a C-call
      boundary". Six paths: a grammar table's `__index`, read for its
      initial rule (`getfirstrule`), and `locale(t)`'s `__newindex` for each
      class (`createcat`), from step b; and from step d a match-time
      capture's function (`Cmt`, `P(function)`), a `/function`, a `Cf`'s
      function and a `/table`'s `__index` — as
      `pattern-gsub-callback-may-yield` and `format-tostring-may-yield` are
      for gsub and `%s`. A match suspended so keeps everything it holds (its
      program, its window of dynamic values, its capture cursor), and other
      code may run meanwhile: another match of the same pattern, a
      collection, the pattern's `__gc` — none of which changes it (E3) — or
      a `setmaxstack`, which it reads, as it does after every call it makes,
      when the callback returns (in the C no other script can run inside a
      match). Everything else about the calls is the C's: their order,
      their arguments, their error objects, one C level each. Pinned by
      `a_constructors_callbacks_may_yield`, `each_way_into_lua_may_yield`
      (each path yields, other code runs, and the match ends with the answer
      it would have had) and the step d brief's X08, X09, L07 and B03 in
      `lpeg_callback_quirks` (the port's answers under this class); no
      golden asserts the C's refusal (the step b review's `idx.yield`,
      `loc.yield`).
- [ ] `lpeg-memory-errors-depend-on-slicing` — what a call holds between
      slices of fuel (a grammar being built, `p^n`'s tree, a walker's stack)
      is counted against the memory budget while held (`lpeg::Held`, since
      the step b review; before it, uncounted until the pattern was made, so
      a construction could pass its budget unseen). But the budget compares
      a request with what the last full collection left live, and with a
      call pending, collections fall at slice boundaries; so near the budget
      whether a construction raises "not enough memory" can depend on how
      its work was sliced: `P{'A', A = (-P'x')^-262145}` under 16 MiB fails
      in slices of 1,000 fuel and builds in slices of 10^7. The C has no
      budget (and nmap's CLI none either, `nse-cli-no-memory-budget`). The
      fuzz target `nse_lpeg_build`, which runs each program in two slicings,
      takes "not enough memory" on either side as compatible with any answer
      on the other (seeds `vm_budget_slice_*`); pinned by
      `a_grammar_being_built_is_counted_while_it_is_built`. From step c a
      match holds its compiler, backtrack stack, capture list and evaluation
      state the same way, and a capture list, stack or string the budget
      refuses is "not enough memory" (`a_match_is_held_to_the_memory_budget`).
      Since the step c review a match accounts each growth to the heap as it
      grows, not only when the slice ends, and a growth that takes the heap
      past the budget ends the slice, so the collection that follows sees
      it: within a slice the heap passes the budget by at most that growth
      (`a_match_passes_the_memory_budget_by_at_most_one_growth`; before, the
      review's 256 back-references to a substitution of 8 MiB peaked at
      344 MB inside one slice under a 64 MiB budget, and peak at 59 MB now).
      From step d the arguments a call is given and the tables made for it
      grow the same way, and the values match-time captures keep are on the
      match's own Lua stack, which grows as Lua's does
      (`calls_pass_the_memory_budget_by_at_most_one_growth`: 400,000
      arguments, a 400,000-entry table for a call, 4 KB past an 8 MiB
      budget each; match-time captures keeping 1,000 values each, 3.9 MB,
      the stack's doubling from 2^18 values). The fuzz target
      `nse_lpeg_match` runs its binding mode under a budget, with the same
      tolerance. **The step d review** (its F2) found a match holding what
      the C lets go: a string a substitution or `/string` built stayed in
      the capture cursor until evaluation ended, after a call had taken it,
      so a group holding a substitution of 256 KiB referenced once for each
      of 500, 1,000 and 2,000 calls (`Cg(Cs(P'x'^0), 'k') * ((Cb'k' / f) *
      1)^0`) peaked at 131, 263 and 525 MB, where the C's stays near 4 MB,
      and failed "not enough memory" under a 64 MiB budget. Each string is
      now given back once used — made a Lua value (a call's argument, a
      query's key, an assignment, a result), copied into another buffer, or
      dropped by a capture that keeps one value of several (`/n`, `Cf`'s
      first, a query's, a named group's, `addonestring`'s), with a table so
      dropped and all it holds, the drop a unit a value across slices: 0.9
      to 1.1 MB at those counts, and the budget holds
      (`a_string_made_for_a_call_is_not_kept_after_it`,
      `a_string_built_for_a_call_is_given_back_once_used`).
- [ ] `lpeg-bad-argument-naming` — as `nmapdb-bad-argument-naming`: from Lua
      code a function is named by its registered name (`'P'`) and a
      metamethod by its event (`'mul'`), as an operator names it; otherwise
      `'lpeg.P'` and `'?'`, as `pushglobalfuncname` finds them. The two agree
      with the C on direct calls, operators and `pcall` — every row of the
      corpus — and differ on other call shapes: a local alias, a method call
      (`p:B()` numbers arguments from the receiver), a metamethod called as a
      field (`mt.__mul(a, b)`, `'__mul'` in the C), and an operator reached
      through a string's arithmetic metamethod, which the C calls from C
      (`'?'`, no position). From step d the corpus reaches the method call:
      `re.compile(nil)` runs `pattern:match(nil, 1, defs)` (`re.lua:269`),
      and the C, whose `luaL_argerror` takes one off the number of a call
      `lua_getinfo` names a "method", says `bad argument #1 to 'match'`
      where the port says `#2` (row `J.compile.nil`). So can a peer (the
      step d review's F5): lpeg-utility's `get_response`, on a fingerprint
      whose quoted response is not closed, gets nil from `getquote:match`
      and runs `unescape:match(nil)` (`lpeg-utility.lua:155`);
      `U.get_response('SF-Port80-TCP:V=7%r(NULL,5,"unterminated', 'NULL')`
      raises `bad argument #1 to 'match' (string expected, got nil)` in the
      C and `#2` here. Both raise; only the number differs (RF5 in
      `lpeg_callback_quirks`, the port's message pinned under this class).
      Telling a method call apart needs the calling instruction, which the
      VM does not show a Rust function. **Tolerated by a gate:**
      `lpeg_corpus_differential`'s named class `method`, which takes one off
      the port's argument numbers and nothing off the C's — that row alone,
      by id: since the M6.6 retrospective `SCOPED` lists `J.compile.nil` for
      `method` and no other row may use it (tried on every row, it let a
      port numbering `P()`'s argument #2 pass, as `A.Pnone` and `X.msg.0`
      showed), and the row fails if it stops needing it.
- [ ] `lpeg-grammar-stack-overflow-message` — `collectrules` checks the Lua
      stack for each rule (`luaL_checkstack`), so a grammar of about half a
      million rules or more fails with "stack overflow (grammar has too many
      rules)" in the C (measured at 600,000; 400,000 gives the argument
      error). The port's stack is not involved: past `MAXRULES` it is always
      `bad argument #n to 'P' (grammar has too many rules)`. Both refuse.
- [ ] `vm-base-library-argument-errors` — **found by this step's corpus, not
      LPeg's; shrunk by the base-library port.** The VM's own base library
      raised its argument errors in its own words ("type error, expected
      Table, found number" from `setmetatable`, `next`, `rawlen`, `rawget`;
      "Bad argument to 'select'"; `ipairs()` returning a function), and
      `string.char` its "type error, expected u8, found nil". Those are all
      first-party now, in the C's words and positioned
      (`core::nse::stdlib::base`, under "the base and coroutine libraries"):
      step 0b's rows `A.setmt` and `X.name.setmt`, and lpeg-utility's
      `string.char` of a bad `\xHH` escape that a peer's fingerprint can
      reach (`K.parse_fp.badesc`, the step d brief's U01: `…/lpeg-utility.lua:144:
      bad argument #1 to 'char' (number expected, got nil)`), are the C's
      byte for byte, and `lpeg_corpus_differential`'s named class `vmbase`
      that tolerated them is gone, as is U01's pin under this entry in
      `lpeg_callback_quirks`. **What remains** is the VM's string and math
      functions: `string.len`, `byte`, `sub`, `lower`, `upper` and `reverse`
      say "type error, expected i64, found table" where the C says "bad
      argument #2 to 'sub' (number expected, got table)", and the math
      library likewise ("type error, expected f64", "Bad argument to
      random", "value expected"). Two of the math functions differ in more
      than words: `math.fmod(1, 0)` with integers is NaN here and "bad
      argument #2 to 'fmod' (zero)" in C, and `math.tointeger()` is `nil`
      here and "bad argument #1 to 'tointeger' (value expected)" in C.
      Pinned by `m60_semantics`'s `string_sub_type_error`,
      `math_fmod_int_zero` and `math_tointeger_none`.

## Milestone 6.6 step c — LPeg's compiler, matching machine and the captures that call no Lua (`core::nse::lpeg`, `core::nse::lpeg::code`, `core::nse::lpeg::vm`)

`lpeg.match` and every capture that calls no Lua: the compiler
(`lpeg::code`: the analyses memoised per node, `getfirst` in closed form
(E10); code generation, `correctcalls` and the peephole, instruction for
instruction the C's), the matching machine (`lpeg::vm`: the backtrack stack an
explicit `Vec` with the C's ceilings, D2), capture evaluation
(`lpeg::vm::capture`: `C`, `Cc`, `Cp`, `Ct`, `Cg`, `Cb`, `Carg`, `Cs`,
`/string`, `/number`) and `match`'s arguments. Each stage is resumable and
burns fuel; a match takes a handle to its pattern's program when it starts
(E3), and a program is kept on the pattern only once it is whole (E13). The
module was still not registered (step e registered it).

**Gated** by `lpeg_corpus_differential` at step c: all 37,367 rows the step
map gives steps b and c, compared with the golden, accepted only as equal or
under a named class — `argname` 2 rows, `vmbase` 2 (retired since, by the
base-library port), and `cdepth` 1
(`H.stackcaps.999950`, `lpeg-capture-ceiling-is-the-embeddings`); and by
`every_quarantined_step_row_matches_its_pin`: the 119 quarantined rows step c
runs, each held to its pin in `m66c_quarantine_pins.txt` (149 rows: 142 the
answer of the tree's `lpeg.c` with its peephole and `Cc(nil)` defects fixed,
7 a correct LPeg's; the other 30 are step d's). Also gated: `lpeg_match_quirks`
(188 cases: 184 from the step's brief and its review, and step d's four
`QO1*`, against the tree's oracle);
`lpeg_match_limits` (the D2 ceilings, depth, the capture ceiling, pre-emption
of every stage, memory, and the left calls through `B` against
`m66c_behind_golden.txt`; and, since the review, work per slice counted
apart from the fuel charged for it (`no_slice_does_more_work_than_its_fuel_pays_for`),
the heap within a slice (`a_match_passes_the_memory_budget_by_at_most_one_growth`),
a table capture's list given back as it fills, two threads compiling one
pattern at once with a collection after every slice
(`concurrent_compiles_of_a_shared_pattern_agree`), and `__gc`
(`gc_metamethods_never_run`)); unit tests in `code/tests.rs` (the analyses
against transliterations of `lpeg.c`'s at every node of random trees, pcode
goldens, slicing invariance, a nullable chain in linear steps, a chain of
jumps walked across slices) and `vm/tests.rs` (slicing invariance, ceilings,
pre-emption, deep patterns on a 256 KiB thread); fuzz target
`nse_lpeg_match`, which checks compile, match and capture values against a
direct PEG interpreter of the tree, and, on an eighth of its inputs, the same
pattern through the binding in two slicings under a memory budget and a
small backtrack ceiling; Miri on the module's unit tests. Each of the plan's
18 step c sabotages fails at least one of these, and so does each of the
review fixes'.

### Security / robustness (divergence from the C, deliberately)

- [x] `lpeg-codegen-jump-out-of-code` — when `peephole` turns a jump to a
      commit into that commit (`lpeg.c:1846`), the C goes on from `i - 1`:
      the last slot of the instruction before, an offset or charset bytes,
      read as an instruction. From there the scan is misaligned; it "optimises"
      labels in words that are not labels and follows them out of the code
      (`finaltarget`, `:1508`). H06 (`-(S""*"a")+"c"`) and H07 (`P{P""}^-1`)
      crash 7.94 in some harnesses, and 33 corpus rows are quarantined with
      this id (ASan: SEGV, heap-buffer-overflow, heap-use-after-free). The new
      label is already final, so the port goes on after the rewritten
      instruction, as the C does wherever it stays aligned (`code::gen`).
      Pinned by quirks `Q01a`/`Q01b` (1 and 1, the answer of the C with that
      line removed), `the_peephole_stays_aligned`, the pcode goldens of
      `programs_are_the_cs`, and the 10 rows of this id that step c runs, each
      pinned with that build's answer (`oracle/gen_m66c_quarantine_pins.py`,
      local only), and the other 23, which call Lua, from step d. Sabotage:
      the `i--` restored fails all four.
- [x] `lpeg-cc-nil-without-ktable` — `Cc(nil)` adds no constant
      (`addtoktable` gives nil key 0), so a pattern with no other constant has
      no constant table, and `Cconst` reads entry 0 of the table that is not
      there: `lua_rawgeti` on nil, SIGSEGV (an API-check abort with
      `LUA_USE_APICHECK`). 105 corpus rows are quarantined with this id. Here
      key 0 is nil, so `Cc(nil)` captures nil, as LPeg means it to; where the
      pattern has a table the C reads its entry 0, nil too, so the answers
      agree wherever the C answers. Pinned by `cc_nil_reads_no_constant_table`
      and the 99 rows of this id that step c runs (pinned with the answer of
      the C whose `Cconst` pushes nil for key 0), and the other 6 from step
      d. Sabotage: reading the missing table fails both.
- [x] `lpeg-initposition-negation-overflow` — `initposition`
      (`lpeg.c:3191`) negates a non-positive `init` in a `lua_Integer`, which
      is undefined for `math.mininteger` (UBSan). As gcc compiles it the
      negation wraps, its `size_t` is 2^63, past any subject, and the match
      starts at the first byte; the port takes the magnitude unsigned and gives
      that answer with no undefined step. Pinned by quirk `Q04e` and the
      three rows of this id that step c runs (`X.init.minint`,
      `E.init.15.0`, `E.init.15.1`, with the C's answers), and from step d
      `X.cmt.res.minint`: a `Cmt` returning `math.mininteger`, whose
      `res - 1` (`lpeg.c:3439`) is undefined in the C; here the subtraction
      is checked and the position refused, "invalid position returned by
      match-time capture", as the C's wrapped value is (the brief's R13).
      Since the M6.6 retrospective the four pins come from defined code:
      `gen_m66c_quarantine_pins.py` builds its patched `lpeg.c` with
      `0 - (size_t)ii` for the negation and a checked `res - 1` (refused
      for `math.mininteger` before the subtraction), which runs clean under
      UBSan on those rows and gives the four answers the committed pins
      already held.
- [x] `lpeg-nested-capture-lua-stack-overflow` — `pushcapture` asks for 4
      free stack slots (`luaL_checkstack(L, 4, …)`) as it enters each
      capture, and a simple capture pushes its whole match after its nested
      captures' values, so captures nested `k` deep push `k` values on the
      space checked for 4: past what the C function was given
      (`L->top <= L->ci->top`, the API check), into the stack's slack and,
      deeper, past its allocation (300 nested `C` crash 7.94). Here the values
      live in the cursor's mirror of the Lua stack, checked against the
      stack's real ceiling at every capture (`lpeg-capture-ceiling`), so every
      depth answers, up to that ceiling: 300 nested `C` give 300 values.
      Pinned by the five rows of this id (`H.nestC.40` to `.299` and
      `X.ub.nestC`, with a correct LPeg's answers) and the deep tests.
- [x] `lpeg-partial-program-not-cached` — the C compiles a pattern at its
      first match into the pattern's own buffer, grown by `reallocprog`
      (`lpeg.c:1350`); if a growth fails ("not enough memory"), the buffer
      keeps the partial program, and the next match runs it, since `lp_match`
      compiles only when there is no code (`:3206`): a program with no `IEnd`,
      run past its end. The port keeps a program on the pattern only when it
      is whole (`Pattern::compiled`, E13); a compile that fails, for memory or
      at a left call through `B` (`lpeg-getfirst-unbounded-recursion`), leaves
      nothing, and the next match compiles again. Pinned by
      `a_failed_compile_caches_nothing`, which compiles under a budget that
      refuses, then matches with the budget raised.

### Faithfully reproduced (deliberately *not* "fixed")

- [x] `lpeg-backtrack-ceiling` — D2: the backtrack stack starts at
      `INITBACK` (100) entries and, when full, doubles up to the value
      `setmaxstack` stored, read as `lua_tointeger` and narrowed to an `int`;
      at or past it, "too many pending calls/choices". So any value under 100
      is 100, the floor: `setmaxstack(150)` passes 74 levels of
      `S <- 'a' S 'b' / ''` and fails at 75, and 5, `nil` or 2^31 pass 49 and
      fail at 50. A choice coded as a test takes no entry
      (`S <- '(' S ')' / 'x'`: 98 levels pass, 99 fail; 148 and 149 under
      `setmaxstack(150)`), and a call followed by a return is a jump
      (`S <- 'a' S / ''`, 100,000 deep, no entry). The C reads the stored
      value at each growth. The Lua that can run in between is a callback the
      match calls (step d) or a `__gc` finalizer, which a collection during
      the growth's allocation may run, and which may call `setmaxstack`
      (the step c review's `t5.lua`: 210 such calls mid-match and 22 matches
      past a ceiling of 150 in 300, on the tree's oracle); the port never runs
      a `__gc` metamethod (`vm-gc-metamethods-never-run`). So a match here
      reads the value when it starts and again after each call it makes
      returns — a `setmaxstack` in a `Cmt` reaches its own match, as in the
      C (`docs/M6.6-ANALYSIS.md` §1.3: `S <- 'a' S 'b' / ''` on a^200 b^200
      fails by default and matches, 401, after one,
      `a_setmaxstack_in_a_callback_reaches_its_own_match`) — and not when it
      only ran out of fuel, so another script's `setmaxstack` while a match
      is pre-empted does not reach it
      (`setmaxstack_does_not_reach_a_running_match`; one made while a
      callback has yielded does, `lpeg-callback-may-yield`). The stack grows through
      the memory budget: "not enough memory" before the ceiling where the
      budget refuses (`a_match_is_held_to_the_memory_budget`). Pinned by
      `the_backtrack_ceilings_are_the_cs` (two), corpus rows G and `X.limit.*`.
- [x] `lpeg-hascaptures-does-not-follow-calls` — 0.12's `hascaptures`
      (`lpeg.c:1046`) does not follow a call, so a capture or a predicate over
      a call to a rule with captures is coded as if it had none: `Ct(V"B")`,
      `B = C"x"`, is a full capture after the call and `B`'s capture escapes
      the table (`"x"` and an empty table); `#V"B"` keeps `B`'s captures,
      where `#C"x"` drops them; `C(V"B") * V"B"`, `B = Cc(1)`, gives
      `1, "", 1`. Reproduced (`code::analysis`). A capture `#V"B"` keeps can
      start past where the capture around it closes, and be the last entry
      when it does: the C's `ICloseCapture` tests `siz == 0` before it takes
      the length (`lpeg.c:3657`), so the close is a close entry like any
      other (`C(Cc(1) * #V"B")`, `B = 'x' * Cp()`, on `'x'` gives `"", 1, 2`).
      Until the step c review the port took the length first, and raised
      "lpeg: malformed program" there (found by `nse_lpeg_match`, its
      artefact now the seed `close_after_kept_capture`). Pinned by
      `hascaptures_does_not_follow_calls` and quirks `Q02` to `Q03b` and
      `QF1a` to `QF1j` (the last three the fuzz artefact's pattern).
- [x] `lpeg-capture-ceiling` — `pushcapture`'s `luaL_checkstack(L, 4, "too
      many captures")` against the Lua stack's limit (`LUAI_MAXSTACK`,
      1,000,000): `C(1)^0` gives at most 999,997 − U0 values, U0 the slots in
      use below the match, and past that "stack overflow (too many
      captures)"; values that fit but leave the caller no room for its next
      call fail there, with Lua's bare "stack overflow". The cursor mirrors
      the stack and checks the same sum at every capture, with U0 the slots in
      use when `match` is called, its arguments included, plus one: 5 below
      `table.unpack`'s ceiling in the same frame, the golden's
      `H.stackcaps.rel`. The ceiling relative to `table.unpack`'s is the C's
      where the match's values are returned (`pcall(L.match, …)`,
      `return L.match(…)` through frames: −8, −9 and −8 for `C(1)^0`,
      `C(1)^0 * (P(0) / 'q')` and `C(C(1)^0)` on both, measured by the step c
      review). Where they are passed straight into another call
      (`select('#', L.match(…))`, `table.pack(L.match(…))`) the C fails
      earlier, on the callee's own stack reservation, with a bare "stack
      overflow" (−2, −3, −3), and there the C depends on its history: in one
      process an `n` that had passed failed right after; the port raises
      "stack overflow (too many captures)" at −8, −9, −8. A table capture
      holds its values off the stack (1,200,000 in one `Ct`). Pinned by
      `the_capture_ceiling_is_the_cs`, `the_capture_ceiling_is_luas`.
- [x] `lpeg-maxstrcaps-skips-silently` — `/string` collects at most
      `MAXSTRCAPS` (10) captures, the whole match and nine nested; it skips
      the rest without a word, `%n` past those collected is "invalid capture
      index (n)", and a `%n` naming a capture with no values "no values in
      capture index n". Reproduced; corpus rows `X.maxstrcaps.*`, quirks.
- [x] `lpeg-subst-negative-length` — `Cs` adds the subject between its
      captures with `luaL_addlstring(b, curr, next - curr)`. Captures a
      predicate keeps (`#V"B"`, above) can end past where the next one
      starts, and the negative length, as a `size_t`, is "buffer too large"
      where the buffer already holds at least its magnitude and "not enough
      memory" otherwise (`luaL_prepbuffsize`, Lua 5.4). Reproduced
      (`vm::capture`); quirks `Qbuf1` to `Qbuf4`, measured on the tree's
      oracle.
- [x] `lpeg-coderep-opt-reaches-a-test-loop` — `coderep` codes a loop whose
      body fails at its head (or whose first set is disjoint from what
      follows) as `L1: test -> L2; <p>; jmp L1; L2:`, which pushes no
      choice of its own, and codes the body under the `opt` it was given
      (`lpeg.c:1656`). `opt` says a choice's frame is on top, to be
      committed partially: so where such a loop is coded under it — as the
      first alternative of `p^2 + ""`, which `codechoice` codes with `opt`
      when the second is empty — an optional `q + ""` in the body becomes
      `IPartialCommit; q` on the frame of the choice around the loop, and a
      `q` that fails ends that choice at the position the partial commit
      saved, where PEG semantics go on looping: `(P(1) * (P"xy" + ""))^2 +
      ""` on "abcd" is 4 in the C, not 5 (5 without the `+ ""`). The
      compiler is the C's instruction for instruction (D2), so the port
      gives the C's answers: quirks `QO1a` to `QO1d` in
      `lpeg_match_quirks`, measured on the tree's oracle. Found by
      `nse_lpeg_match` (artefact `crash-bd846150...`, left from step c's
      review round and kept as the seed `opt_partial_commit_in_a_test_loop`),
      whose PEG interpreter does not follow it: the fuzz target leaves
      programs with a partial commit to the next instruction inside a loop
      coded with a test out of that comparison, and still checks them for
      slicing. Whether a corpus row has the shape is not known; every row's
      answer is the C's either way.

### Differences, open and documented

- [ ] `lpeg-capture-ceiling-is-the-embeddings` — the absolute capture
      ceiling is a property of the embedding: how many stack slots the
      frames below the call use, 999,934 values under the standalone oracle
      and 999,945 under 7.94. Piccolo lays its frames out otherwise
      (`stack-limit-counts-slots-differently`), and the port's ceiling falls
      higher: 999,950 values fit, where the golden's `H.stackcaps.999950` is
      the error; in the step c review's harnesses, 2 to 10 Lua frames deeper
      than the corpus's, it was 41 to 51 values higher than the C's, growing
      about a slot a frame. The ceiling relative to `table.unpack`'s is the
      C's where the match's values are returned, and not where they are
      passed straight into another call, where the C fails earlier and
      depends on its history (`lpeg-capture-ceiling`). Nothing realistic
      reaches 999,9xx values. Tolerated by the corpus gate's `cdepth`
      class, which only rows tagged `cdepth` may use, and only with the
      golden's status and log: at step c, that one row (since the M6.6
      retrospective the gate lists the rows by id, exactly, `SCOPED`: the
      7 named below; the other 10 rows tagged `cdepth` must agree exactly,
      and a listed row that agrees fails; the 7.94 check's `DRIFT_794`
      lists its own 7, `H.reenter.195` to `.200` and `.250`). **Step d** adds the
      embedding's other two ceilings, each pinned at the port's own number
      beside the C's: the live dynamic values a match keeps, on its own Lua
      stack as the C keeps them (`Cmt(1, →true, 1)^0`, the brief's N17, and
      `#p`'s orphans, N15: 999,957 calls under the standalone oracle, then
      Lua's bare "stack overflow" as the next callback's frame is pushed;
      999,971 to 999,986 here, by what the process did before — how far the
      thread's stack had grown decides where its last growth falls: the
      step d review measured 999,974 and 999,973 in one process in two
      slicings and 999,971 in a fresh one, where `lpeg_callback_quirks`'
      order gives 999,986); and the C levels left to re-entry (`C stack overflow`
      after 195 levels of `Cmt`, `/function`, `/table` or `Cf` re-entry and
      196 of `gsub` in the brief's harness, which `lua.c` enters two C calls
      deep; 197 and 198 here, where an `Executor` enters none). Relative to
      `gsub` in the same harness each LPeg path is the C's, one level less
      (`each_way_into_lua_takes_one_c_level`, the six paths; `H.reenter.rel`
      at the golden's 0). The corpus's `cdepth` rows at step d:
      `H.stackcaps.999950` and `H.reenter.196` to `.200` and `.250`. In
      `lpeg_callback_quirks` X03 to X07 are pinned at the port's numbers
      under this class, and N15, N17 and the step d review's RF3a and RF3b
      (`lpeg-and-predicate-keeps-dynamic-captures`) as a range, 999,900 to
      1,000,000 calls, the error's text exact. **The step d review**
      measured the other relative ceilings, each the most `n` less
      `table.unpack`'s most in the same frame (C / port): `C(1)^0`, −11 /
      −10; live dynamic values until the callback's frame does not fit (N15
      and N17), −13 / −17; `n` values passed to a C function by
      `Cmt(C(1)^0, type)`, `C(1)^0 / type` and `Cf(…, rawequal)`, −32 / −14,
      −30 / −12 and −31 / −13; the results a `/function` returns (a Lua
      function's, `table.unpack`'s), −15 / −7 and −16 / −6. So the ceilings
      on a callback's arguments, its results and live dynamic values differ
      from the C's by up to 18 slots, in either direction: the C's
      `luaD_precall` reserves `LUA_MINSTACK` (20 slots) for a C callee, and
      piccolo lays its frames out otherwise. Since that review a callback's
      results count against `LUAI_MAXSTACK` with the values below them, as
      `pushcapture` counts captures (before, a match could return more than
      `LUAI_MAXSTACK` values): 600,000 values, then a `/function` returning
      600,000 more (the review's `s1_over_stack.lua`), is Lua's bare "stack
      overflow" here, where the C's callee, which has less room, fails
      first, in `table.unpack`: "too many results to unpack". Inside a table
      capture both fill a table of 1,200,000
      (`a_callbacks_results_count_against_the_lua_stack`).

## Milestone 6.6 step d — LPeg's captures that call Lua (`core::nse::lpeg`, `core::nse::lpeg::vm`)

The captures that call Lua: a match-time capture (`Cmt`, and a function
coerced as `P(f)`), called at `ICloseRunTime` with the subject, the position
and its values, its results decoded as `resdyncaptures` decodes them and its
extra values kept as dynamic captures; and `/function`, `Cf` (0.12's fold)
and `/table` (through `lua_gettable`, `__index` honoured), called from
capture evaluation. Every call is made through the VM (`SequencePoll::Call`,
one C level), from the match's `Sequence`: the capture cursor stops where the
C's `functioncap`, `foldcap` and `querycap` call and resumes with the results
(`vm::capture::Step::Call`, `CapCursor::returned`), and the machine stops at a
match-time capture's close (`VmPoll::RunTime`) until its results are decoded
(`Vm::runtime_kept`, `Vm::runtime_failed`). The values match-time captures
keep live where the C keeps them, on the Lua stack — the bottom of the
match's own stack, its window — so the thread traces them and they count
against `LUAI_MAXSTACK`; the machine counts them (`Vm::dyn_top`) and drops
those a failure drops (`removedyncap`); a call's arguments and results, and
the cursor's Lua values (`CapVal::Lua`), are traced with the job. A match
runs the program it took when it started (E3), and reads `setmaxstack`'s value
after each call it makes. The module was still not registered (step e
registered it).

**Gated** by `lpeg_corpus_differential` at step d: all 62,599 rows of step
0b's corpus — every family, J, K and Q through the tree's `re.lua` and
`lpeg-utility.lua` — compared with the golden, accepted only as equal or under
a named class (`argname` 2 rows, `method` 1 (`J.compile.nil`), `cdepth` 7;
`vmbase` 2 and `vmbase+position` 1 (`K.parse_fp.badesc`) until the
base-library port made those three the C's byte for byte and retired the
class; since the M6.6 retrospective each class is listed per row, exactly,
in the gate's `SCOPED` table); and by
`every_quarantined_step_row_matches_its_pin`: 157 quarantined rows, each held
to its pin — `m66c_quarantine_pins.txt`'s 149 and `m66d_quarantine_pins.txt`'s
8, the answers of the tree's `lpeg.c` with the doublecap over-read, the
16-bit runtime-capture index and the code `__gc` frees fixed as well
(`oracle/gen_m66d_quarantine_pins.py`, local only). Also gated:
`lpeg_callback_quirks` (the step d brief's 207 pins, the C's answers, the
port's own beside them under a named class for 14: `lpeg-callback-may-yield`
4, `lpeg-runtime-capture-index-16bit` 3, `lpeg-capture-ceiling-is-the-embeddings`
7; U01, under `vm-base-library-argument-errors` until the base-library port,
is the C's answer now); `lpeg_callback_limits` (the JSON
ceilings 34/32/32 through `json.lua`; each of the six ways into Lua one C
level below `gsub`, passing its error object on unchanged, and allowed to
yield; two threads sharing patterns whose callbacks collect and call
`__gc`, with a full collection after every slice); `lpeg_match_limits`
(`a_setmaxstack_in_a_callback_reaches_its_own_match`, the brief's X10; the
callback-heavy cases of `no_slice_does_more_work_than_its_fuel_pays_for`,
`every_stage_of_a_match_is_pre_empted` and
`calls_pass_the_memory_budget_by_at_most_one_growth`); unit tests in
`vm/tests.rs` (a mock binding: the window through backtracking and
and-predicates, the order of calls, slicing invariance with calls) and in the
module (the binding's calls through the VM, under Miri too); fuzz target
`nse_lpeg_match`, whose binding mode builds the captures that call Lua with
callbacks from a fixed set. Each of the step's sabotages fails a gate: `Cf`'s
arguments reversed (S03), a backward position accepted (S06), 3.5 taken as 3
(S07), dynamic values kept on backtrack (S08: the window test, N14, and the
corpus rows that catch it in the C, `X.dyncap.bt.1000000` and
`X.dyncap.bt.cs.1000000`, whose kept values overflow the window as they
overflow the C's stack), `/table` read raw (S09), `correctkeys` shifting
`Carg` (S16), a `/f` inside a `Cmt` not called at its close, the calls made
at the match's own C level, a callback's error made a string, `__gc` made
destructive with the code cache read again after a call, the window's values
held weakly while a callback runs, `setmaxstack` not read after a call or
read at every slice, an and-predicate's orphans dropped (N15), and a call's
results taken without fuel; `__gc` made destructive alone passes, the
match's own program protecting it. **Since the step d review**, also:
`lpeg_callback_limits`' `the_work_of_a_match_that_calls_lua_is_linear_in_its_calls`
(its F1, `lpeg-stall-limit-ends-finite-work`),
`a_string_made_for_a_call_is_not_kept_after_it` (F2,
`lpeg-memory-errors-depend-on-slicing`) and
`a_callbacks_results_count_against_the_lua_stack` (F3,
`lpeg-capture-ceiling-is-the-embeddings`); the shapes of F1 and of values
dropped across slices in `no_slice_does_more_work_than_its_fuel_pays_for`
and `every_stage_of_a_match_is_pre_empted`; unit tests holding the
cursor's and the compiler's running counts to a walk at every step, and
strings given back once used through the mock; the review's six pins
(`REVIEW` in `lpeg_callback_quirks`, its F3, F5 and F6); and
`nse_lpeg_match`'s binding mode with callbacks that yield (the match run in
a coroutine), collect, call `__gc` and return 300 values, and LPeg's work in
each slice held to its fuel. Each fix has a sabotage a gate catches: the
count not lowered when a table is freed, or a grammar's lists go; the walk
after every call put back (counted as work); a string kept after a call took
it, after a substitution copied it, or when dropped, and a dropped table
kept; values dropped in one step, charged past the slice or not charged; a
callback's results not counted against the stack; the fuzz target's
`coderep` exclusion off (`lpeg-coderep-opt-reaches-a-test-loop`); and, for
the pins, a match-time capture's stack check moved by 396 slots, the
runtime index wrapped at 32,768, `match`'s subject numbered `#1`, and a
match-time capture's body values not removed.

### Security / robustness (divergence from the C, deliberately)

- [x] `lpeg-runtime-capture-index-16bit` — D4: a runtime capture's index
      into the Lua stack is a `short` (`Capture.idx`, `lpeg.c:241`, set at
      `:3461`, read by `lua_pushvalue` at `:857-858`), so from the k-th live
      dynamic value, k ≥ 32,764 − (`match`'s arguments) — 32,762 for
      `match(p, s)` and for `json.parse` — it wraps and reads another live
      object. The wrapped index also drives what the C removes: a failure's
      `removedyncap` (`lua_settop(L, id - 1)`) and a match-time capture's
      `runtimecap` (its `lua_remove`s from `finddyncap`'s index), so past
      the threshold the C loses or corrupts live values on the stack, not
      only reads aliased ones (the step d review's F6, on script-built
      patterns: `Ct(Cmt(P'a', →true, 1)^0 * (Cmt(P'b', →true, 2) * 'z' +
      'b'))` on a³³⁰⁰⁰b fills 473 entries in the C, 33,000 here, RF6 in
      `lpeg_callback_quirks`, 32,000 on both below it, RF6s; and RF3b,
      `lpeg-and-predicate-keeps-dynamic-captures`, crashes it). A peer
      reaches it: `json.lua` decodes each `\uXXXX` escape with a `Cmt`
      (`json.lua:133`), so a JSON string of 33,000 escapes parses to a
      string wrong from its 32,762nd character on 7.94, and one of exactly
      32,762 fails ("invalid value (table) at index 32762 in table for
      'concat'"). Here the index is 32 bits wide: every value is the one
      returned. Pinned by the brief's J11 (33,000 escapes: the port's
      `true, 33000, true, nil` beside the C's `true, 33000, false, 32762`),
      J12 (32,762: `true, true`), J13 (32,761: the C's `true, true`, below
      the threshold) and N19 (33,000 values in a table: none wrong) in
      `lpeg_callback_quirks`, and the quarantined row `X.rtcap.33000`.
- [x] `lpeg-doublecap-stack-overread` — the capture list starts as a
      32-entry array on the C stack (`lp_match`); when a match-time
      capture's values take it past its size, `doublecap` copies `captop`
      entries out of it, `n + 1` more than it holds (`lpeg.c:3643-3645`,
      `:3394`): ASan's stack-buffer-overflow, and a crash natively from
      1,000 to 5,000 values (one `Cmt` returning them, or `Cmt(1, f)^0`
      returning one a call). Here the list is a `Vec`, and every value comes
      back: 5,000 from one `Cmt` (`X.cmt.res.many`), 100,000 (the brief's R26
      at 100), 499,000 dynamic captures (`H.dyncaps.499000`; 500,000 is
      "stack overflow (too many captures)" and 1,100,000 Lua's "stack
      overflow", as in the fixed C: `H.dyncaps.*`), and `R.16321`, each
      pinned with the answer of the tree's `lpeg.c` with the copy made to
      the entries the list holds.
- [x] `lpeg-code-freed-during-match` — `__gc` (`lp_gc`, `lpeg.c:3252`) frees
      a pattern's code, and a `Cmt` can call it on the pattern it runs in:
      the machine then reads freed memory (ASan: heap-use-after-free at
      `:3505`); the tree's oracle silently answers `nil` where the answer is
      `"ccc"` (step 0b's `gcuaf.lua`). Here `__gc` checks its argument and
      frees nothing, and a match runs the program it took when it started,
      never the pattern's cache again (E3), so nothing a callback does — a
      `__gc` call, a collection, another thread's match compiling the same
      pattern — changes the code it runs. Pinned by
      `a_collection_mid_match_changes_nothing` (`gcuaf.lua`'s pattern gives
      `"ccc"`, and two threads whose callbacks call `__gc` and
      `collectgarbage()`, run side by side with a full collection after every
      slice, give the C's answers), `X.ub.gc` (3, the fixed C's), the brief's
      X11 and X14, and `each_way_into_lua_may_yield` (a `__gc` and a
      collection while a callback has yielded).

### Faithfully reproduced (deliberately *not* "fixed")

- [x] `lpeg-and-predicate-keeps-dynamic-captures` — E14: `IBackCommit`
      (`lpeg.c:3605-3611`) restores the capture list but not the Lua stack,
      so the values a match-time capture inside `#p` returned stay live,
      orphans, until a failure below them drops them (`removedyncap`
      truncates the stack from the first runtime capture it drops, orphans
      above it included) or a match-time capture closing over them drops
      the orphans above the first live runtime value its body holds, with
      that value and those after it (`runtimecap`'s `lua_remove`s, from
      the index `finddyncap` found); orphans below it, or in a body that
      holds no live value, stay. A `(#Cmt(1, →true, 1) * 1)^0` loop over
      1.1 MB therefore fills the Lua stack and ends in Lua's bare "stack
      overflow" (the brief's N15: after 999,957 calls in the C, 999,971 to
      999,986 here, `lpeg-capture-ceiling-is-the-embeddings`), where the
      same loop returning only `true` matches (N16: 1,100,000 calls,
      1,100,001). So do these, from the step d review (its F3), each pinned
      in `lpeg_callback_quirks`: `(Cmt(#Cmt(1, →true, 1), →true) * 1)^0`,
      whose body holds only orphans, fills the stack (RF3a: 999,957 calls,
      "stack overflow"); `(Cmt(#Cmt(1, →true, 1) * Cmt(0, →true, 2),
      →true) * 1)^0`, whose orphan comes before the body's live value, too
      (RF3b: 999,955 calls in the tree's `lpeg.c` with its runtime index
      wide, "stack overflow (too many captures)", as the body's value is
      evaluated in the stack's last slots; the tree's own crashes, SIGSEGV,
      once the orphans take its 16-bit index past 32,767,
      `lpeg-runtime-capture-index-16bit`); and `(Cmt(Cmt(0, →true, 2) *
      #Cmt(1, →true, 1), →true) * 1)^0`, whose orphan comes after it, drops
      them and matches (RF3c: 1,100,000 calls, 1,100,001). Deterministic and
      crash-free here, and no corpus pattern has `#Cmt`: reproduced. The
      window keeps the orphans exactly as the C's stack does, so every count
      of dynamic values is the C's
      (`dynamic_values_go_with_their_captures_but_not_through_and_predicates`).
- [x] `lpeg-capture-callbacks-run-lazily` — capture evaluation is lazy and
      runs where the C runs it, so a callback runs zero times, once or many:
      a capture outside every match-time capture is evaluated only after the
      whole match succeeds (a failed match or a discarded alternative calls
      nothing, and an error there is never raised: the brief's F03, F05,
      F26); one inside a match-time capture is evaluated each time that
      capture closes, before its function, even if the match then fails, and
      never again after it (F02, F04, F06, F25, F27, Q15), so a `/f` inside
      nested `Cmt`s runs when its innermost encloser closes, after any inner
      one's function (F28: `b cmt-in a cmt-out post`); a named group is
      evaluated only through `Ct` or `Cb` (F24: never), each `Cb` evaluates
      its group again (F13: twice), `/0` evaluates nothing (F15), `/n` all
      its values (F14), and `/"%n"` only the captures `%n` names, once per
      reference (F16); a fold's value `k + 1` is evaluated after call `k`
      (F22). Reproduced; `lpeg_callback_quirks`.
- [x] `lpeg-matchtime-results-decoded-as-the-cs` — `resdyncaptures` and
      `adddyncaptures` (`lpeg.c:3430-3467`): `false`, `nil` or no result
      fail; `true` keeps the position and every further result, `nil`
      included, is a capture; anything else is a position read with
      `lua_tointeger` (`" 2 "`, `"0x3"`, `"3e0"`, `"2.0"` and `3.0` are
      positions; `3.5`, NaN, `2^63`, a table or `"x"` are 0), and one before
      the current position or past the subject's end, 0 and
      `math.mininteger` included, is "invalid position returned by
      match-time capture"; a capture whose function returns nothing besides
      its position or `true` leaves no entry, so a `Cf` does not see it as a
      capture without values and a
      `/f` around it gets the whole match (N23, N25, C14); its function gets
      the subject as `match` converted it, the position after its body from
      the subject's start, and its body's values or the whole match. And
      `Cf` is 0.12's: "no initial value for fold capture" when the body has
      no capture or its first gives no value (C02-C04, C12), the first
      value of the first capture the accumulator, one result kept. A
      callable table given to `/` is a query, not a call (F21). Reproduced;
      the brief's M, R, C and N pins in `lpeg_callback_quirks`, corpus
      rows C, F, X.
- [x] `lpeg-utility-probe-name-is-a-pattern` — an upstream bug in
      `nselib/lpeg-utility.lua`, run unmodified: `get_response(fp, probe)`
      finds the probe's entry with `string.find(fp, string.format("%s,%%x+,",
      probe))` (`lpeg-utility.lua:153`), so the probe name is a Lua pattern.
      A name with `-` misses its own response (`Get-Request` reads as `Ge`,
      any `t`s, `Request`) and can return another probe's; a name with `(`
      raises "unfinished capture". A shipped script reaches it:
      oracle-tns-version asks for `oracle-tns` (`oracle-tns-version.nse:72`),
      which never finds its own response, in 7.94 as here. Reproduced,
      through the port's own `string.find`: `lpeg_callback_quirks`' `U07a`
      and `U07d` (nil, `oracle-tns` itself) and `U07b` (another probe's
      response), the C's answers; `U07c`'s error is the C's text,
      unpositioned (`stdlib-errors-have-no-position`).
- [x] `lpeg-utility-split-sep-is-not-a-pattern` — an upstream bug in
      `nselib/lpeg-utility.lua`, run unmodified: `split(str, sep)` builds a
      grammar whose `sep` rule is the separator as given (`sep = sep`,
      `lpeg-utility.lua:61`), and LPeg 0.12 does not coerce a grammar rule,
      so with a string separator, the documented use, every call fails with
      "rule 'sep' is not a pattern" (`lpeg-utility.lua:58`); with a number
      it fails the same way. No shipped script calls `split`. Reproduced:
      tree corpus rows `D.U06` and `D.U06b` (the C's answer, exact) and
      `lpeg_callback_quirks`' `U06`.

## Milestone 6.6 step e — `lpeg` registered (`core::nse::runtime`, `core::nse::lpeg`)

`lpeg` is registered as `set_nmap_libraries` registers it,
`luaL_requiref(L, "lpeg", luaopen_lpeg, 1)` (`nse_main.cc:567,581`): one table,
a global and in `package.loaded`, after `nmapdb` (`lpeg::load_lpeg`). `re`,
`lpeg-utility`, `json`, `coap` and `mobileme` load from `nselib/` unmodified.
This closes `nse-sc-aborts-on-unported-modules` and opens
`nse-categories-abort-on-unported-modules`, `nse-sc-openssl-quiet-drops` and
`nse-lpeg-utility-not-preloaded` (all under Milestone 6.4c1 above, beside
the entry they replace).

**Gated** by:
- `runtime::tests::lpeg_is_registered_as_nmap_registers_it` and
  `the_registered_c_modules_are_exactly_the_ported_ones`: `require`, the
  global and `package.loaded` are one table; the pattern metatable is
  reachable, with no `__metatable`, its `__index` that table.
- `lpeg_corpus_differential`'s
  `every_row_through_the_registered_module_matches_the_trees_own_lpeg`: all
  62,599 rows of step 0b's corpus through step 0b's own 7.94 probe
  (`oracle/m66_lpeg_probe.nse`), run as a prerule by the port's engine,
  compared under the same named classes only (`argname` 2, `method` 1,
  `cdepth` 7, as through the test-only registration; the same rows by id,
  `SCOPED`, since the M6.6 retrospective); and the 164
  quarantined rows, every one now pinned, against their pins the same way.
- `nselib_differential`: the five libraries pinned to `lpeg` load; every
  suite passes by its count (`json` 69 tests, `coap` 1,060);
  `unittest.run_tests()` fails on the 16 libraries nmap fails on without the
  port's missing modules.
- `scriptload_differential`: 560 scripts load, 2 stop loudly (http-fetch on
  `lfs`, http-vuln-cve2014-3704 on `openssl`), 49 are dropped quietly, as
  under 7.94 without `openssl`, `lfs`, `libssh2` and `zlib`.
- `nse_exit_differential` (`oracle/gen_m66_exit.py`, against 7.94 on
  `--datadir REPO`): `-sC`, `--script default`, `--script version` and `-A`
  select, load and drop what 7.94 does, but for the two tolerances of
  `nse-sc-openssl-quiet-drops` and `nse-sv-version-scripts-pending`; the
  categories of `nse-categories-abort-on-unported-modules` stop where 7.94
  without those modules stops; address-info (`nmapdb`), riak-http-info and
  bitcoinrpc-info (`lpeg` through `json.lua`: `\uXXXX` escapes, and the
  backtrack ceiling end to end, 29 / 30 and 28 / 29) and http-affiliate-id
  (`re`) print 7.94's rows byte for byte; and the denial-of-service rows of
  `lpeg-stall-limit-ends-finite-work`.
- `lpeg_slowness_regression`: the adversarial-slowness gate (D3 condition 4)
  of `lpeg-stall-limit-ends-finite-work`.

## Milestone 6.5 step 0 — the spikes (`spikes/m65-tls-provider`, `spikes/m65-x509`; no code shipped)

Measured, not yet ported: the D3 spike (`docs/M6.5-ANALYSIS.md` §14) ran
rustls 0.23 with a first-party provider against nmap 7.94 on 61 loopback
fixtures. The differences below are properties of the client chosen in D3,
so they are opened now and land, pinned per fixture, with step f1
(`sys::tls`). Each cites the fixture in
`spikes/m65-tls-provider/fixtures/results/results.md`.

- [x] `nse-tls-modern-only` — rustls carries TLS 1.2 and 1.3 with ECDHE and
      AEAD suites only, by design (`rustls-0.23.46/src/manual/features.rs`).
      Where 7.94 reaches and the port will not: TLS 1.2 RSA key exchange
      (`tls12-rsa-kx-gcm`), CBC suites (`tls12-ecdhe-cbc`), DHE
      (`tls12-dhe2048`), DSA certificates (`dsa-dhe`), X448 and FFDHE groups
      in TLS 1.3 (`tls13-x448`, `tls13-ffdhe2048`), and STARTTLS servers with
      only such suites (`starttls-legacy`: 7.94 reconnects with AES128-SHA,
      the port gets `HandshakeFailure`). Where both fail: TLS 1.0 and 1.1
      only, a SHA-1-only signature algorithm, a secp256k1 certificate (neither
      ClientHello offers an ECDSA signature algorithm for that curve).
      **Retired by M6.7 step e** (docs/M6.7-ANALYSIS.md §19), with DSA
      certificates, the last of it: no row is pinned to it.
      Pinned by step f1 (`gen_m65_tls.py`, `PORT_PINS`): `tls12-rsa-kx-gcm`,
      `tls12-ecdhe-cbc`, `tls12-dhe2048`, `dsa-dhe`, `tls13-x448`,
      `tls13-ffdhe2048`, `starttls-legacy`, and `dual-tls12-clientpref` (the
      same RSA leaf as 7.94, over an ECDHE suite where 7.94 took DHE-RSA
      with CBC).
      - **M6.7 step a** (docs/M6.7-ANALYSIS.md §15) retires part of it:
        ECDHE and DHE-RSA with AES-CCM, AES-CCM-8 and ARIA-GCM, DHE-RSA with
        the RFC 7919 groups, and TLS 1.3 X448 and FFDHE now reach as 7.94
        does (`tls13-x448`, `tls13-ffdhe2048`, and seven `legacy-*` rows
        unpinned). DHE with the server's own group moved to
        `nse-tls-dhe-own-group`.
      - **M6.7 step d** retires CBC: AES, Camellia and SEED with HMAC-SHA1,
        -SHA256 and -SHA384, MAC-then-encrypt and encrypt-then-MAC (patch
        0003). `tls12-ecdhe-cbc`, `starttls-legacy` (the fixture gate and
        the M6.4 CLI scenario) and seven `legacy-*` CBC rows reach as 7.94
        does. Of this entry, only DSA certificates remain (`dsa-dhe`,
        `legacy-dhe-dss-gcm-ffdhe2048`), for step e.
      - **M6.7 step e** retires DSA certificates (`dsa_sha224` to
        `dsa_sha512`, verified first-party over public values, and the 13
        DHE-DSS suites): `dsa-dhe` and `legacy-dhe-dss-gcm-ffdhe2048` reach
        as 7.94 does.
      - **M6.7 step c** retires RSA key exchange with the AEAD suites
        (patch 0002 of the vendored rustls): `tls12-rsa-kx-gcm`,
        `cert-tls12-rsa-kx`, `legacy-rsa-kx-aes128-ccm` and
        `legacy-rsa-kx-aria128-gcm` reach as 7.94 does. With CBC it waits for
        step d.
      - **Since step g, a regression for legacy STARTTLS.** With `openssl`
        registered, sslcert retrieves a STARTTLS certificate as 7.94 does,
        by STARTTLS then `reconnect_ssl`, and the port's client cannot
        reach a server with only legacy suites: ssl-cert prints nothing
        where, before step g, it printed the certificate read by tls.lua's
        own handshake (PEM only). Pinned by the CLI scenario
        `starttls-legacy` (`gen_m64_cli.py`, `PORT_PINS`).
- [x] `nse-tls-dhe-own-group` — since M6.7 step a the port offers DHE-RSA
      suites, and rustls accepts only the RFC 7919 groups in a
      ServerKeyExchange (`client/tls12.rs`, the group found by
      `ffdhe_group()`): a server with a group of its own gets alert 47
      (illegal_parameter) after its flight, where 7.94 checks the group and
      goes on. Pinned: `tls12-dhe2048` (the server's 2,048-bit group),
      `legacy-dhe-rsa-gcm-own1024` (both fail, 7.94 with alert 40 at
      security level 2) and `dhe-own2048-serverpref`.
      - **A regression for one kind of server, until step e.** A server that
        prefers a DHE suite over every ECDHE suite the port offers (server
        cipher order) and has a group of its own: before step a the port
        offered no DHE and the server chose ECDHE; now the server chooses
        DHE and the handshake fails. `dhe-own2048-serverpref` measures it.
        Step e (the server's own group, with OpenSSL's checks) closes it;
        the RFC 7919 groups, and every server that prefers ECDHE or honours
        the client's order, are unaffected.
      - **Retired by M6.7 step e** (docs/M6.7-ANALYSIS.md §19). Patch 0004
        gives rustls a `CustomDhGroups` hook for a group that is not RFC
        7919's, and the provider applies OpenSSL's checks (an odd `p` of 512
        to 10,000 bits, 1 < g < p - 1, then security level 2: under 112 bits
        of security is handshake_failure). `tls12-dhe2048`,
        `dhe-own2048-serverpref`, `dual-tls12-clientpref` (7.94's exact suite
        order is back) and `legacy-dhe-rsa-gcm-own1024` (now alert 40 on
        both sides) reach as 7.94 does.
- [x] `nse-tls-table-ciphers` — the TLS provider's ARIA (`aria`, M6.7
      step a), Camellia (`camellia`, step d) and SEED (first-party,
      `sys::tls::seed`, step d) index their S-box tables with key- and
      data-dependent bytes, so they are not constant-time. That is what
      M6.5's rule kept DES and CAST5 out of the provider for. The rule is
      narrowed for these three with the user's agreement (2026-10-31;
      docs/M6.7-ANALYSIS.md §18), for three reasons:
      - each runs only when the server chose such a suite;
      - the TLS peer cannot use the leak, since it holds the session keys;
      - exploiting it needs an attacker running code on the scanning host.
      7.94's OpenSSL implements all three with tables too. AES (AES-NI or
      fixsliced), ChaCha20, the GHASH/POLYVAL MACs and HMAC are unaffected.
- [x] `nse-tls-cbc-lucky13` — with MAC-then-encrypt (the default unless
      the server acknowledges encrypt-then-MAC), how long the port's CBC
      record check takes depends on the padding length, through how much
      the MAC covers (Lucky 13, CVE-2013-0169). The padding and the MAC are
      themselves compared without branches (`sys::tls::cbc`). OpenSSL
      instead equalises the digest's work (`ssl3_cbc_digest_record`). The
      timing is visible only to the server, which holds the keys already
      (docs/M6.7-ANALYSIS.md §6). Encrypt-then-MAC, which OpenSSL servers
      negotiate by default, checks the MAC first and has no such leak.
- [x] `nse-tls-no-reneg-info-accepted` — 7.94 aborts the handshake (alert
      40) when the server sends no `renegotiation_info` extension (RFC 5746,
      OpenSSL without `SSL_OP_LEGACY_SERVER_CONNECT`); rustls only tolerates
      the extension (`client/hs.rs:747`) and continues (`fake-noreneg`: the
      spike sent ClientKeyExchange). The port reaches servers 7.94 refuses.
      nmap never renegotiates, so nothing downstream depends on it; a vendor
      patch of one check would restore the refusal if fidelity is wanted.
      Pinned by step f1: `fake-noreneg`.
      - **Retired by M6.7 step f** (docs/M6.7-ANALYSIS.md §20): patch 0005's
        `require_secure_renegotiation`, set by the port, refuses the server
        with alert 40 as 7.94 does (`fake-noreneg`, `cert-fake-noreneg`).
- [x] `nse-tls-handshake-64k` — rustls refuses a handshake message over
      65,535 bytes (`msgs/deframer/handshake.rs:376`); OpenSSL's certificate
      list limit is 102,400 (`SSL_MAX_CERT_LIST_DEFAULT`). A chain between
      the two reaches 7.94 and not the port (`chain-over64k`: 86
      certificates, 70,606 bytes, TLS 1.2 and 1.3); over 100 KiB both fail
      (`chain-over100k`). Pinned by step f1: `chain-over64k`,
      `chain13-over64k`.
      - **Retired by M6.7 step f** (§20): patch 0005 takes handshake
        messages and certificate lists up to OpenSSL's 102,400 bytes
        (`chain-over64k`, `chain13-over64k`, `cert-chain-over64k`; over
        100 KiB both still fail, `chain-over100k`).
- [x] `nse-tls-sni-rustls-names` — for a string target that is an IP
      literal, 7.94 sends it as SNI (`sni-ip-string`: `server_name` =
      `127.0.0.1` in the server's trace); rustls sends none for an IP
      address, and rejects names it cannot encode. A DNS name is sent by
      both (`sni-name`). A host table sends none in both. Step f1 measured
      the target-name shapes: 7.94 sends any bytes OpenSSL takes, and the
      port sends none for a name with a space (`sni-table-badname`) or a
      label over 63 bytes (`sni-table-255`), and drops a trailing dot
      (`sni-table-upper-dot`: `LocalHost.` is sent as `LocalHost`). Pinned
      by step f1: those three, `sni-ip-string` and `udp-ssl`.
      - **Retired by M6.7 step f** (§20): patch 0007's `raw_server_name`
        sends the target's name as it is (`sni-ip-string`, `udp-ssl`,
        `sni-table-badname`, `sni-table-255`, `sni-table-upper-dot`).
- [x] `nse-tls-alert-numbers` — where both sides reject, the alert the port
      sends can differ from 7.94's: a certificate entry with trailing bytes
      50 vs 42 (`fake-trail`), an undecodable certificate 42 vs 40
      (`fake-garbage`), a key type not matching the suite 47 vs 40
      (`fake-ecdsa-cert-rsa-suite`, `fake-ed25519-cert-rsa-suite`,
      `fake-x25519-cert`, `fake-dh-cert`), an unknown key algorithm 80 vs
      40 (`fake-unknownoid-cert`). The same alert for a bad
      ServerKeyExchange signature (51, `fake-badsig`) and a bad TLS 1.3
      CertificateVerify (`decrypt_error`, `bad13-corrupt-certverify`).
      Servers do not act on a client's alert number; scripts see
      `nil, "ERROR"` either way. Step f1's verifier sends 7.94's 47 for a key
      that does not fit the suite and for a key type TLS refuses (rustls
      sends 47 for a peer that misbehaved), which leaves two: a certificate
      entry with trailing bytes, 50 in 7.94 and 42 in the port, and a
      certificate with no usable key, 80 and 46 (no error a rustls verifier
      returns is sent as 50 or 80). Pinned: `fake-trail`,
      `fake-unknownoid-cert`.
      - **Retired by M6.7 step f** (§20): patch 0006 sends a verifier's
        `InvalidMessage` as 50 and its `Other` as 80, and the verifier
        returns those for a certificate entry with trailing bytes and a
        leaf with no usable key (`fake-trail`, `fake-unknownoid-cert`, and
        their `cert-` rows).
- [x] `nse-bignum-operand-cap` (resources) — the `openssl` module's bignums
      (M6.5 step b, `core::nse::openssl::bn`) refuse an operand over a per-operation cap with the
      memory budget's error: 8,192 bits for `is_prime` and `is_safe_prime`,
      16,384 bits for every operand of `mod_exp`, 1,048,576 bits for
      construction and the linear operations. nmap 7.94 computes up to
      OpenSSL's own cap of 536,870,848 bits (`bn_lib.c:270`) and above it
      silently returns 0 (`bignum_bin2bn` of 67,108,857 bytes prints `0`).
      Set by the step-0 spike (`spikes/m65-bignum`, `docs/M6.5-ANALYSIS.md`
      §14.3): at the sizes a peer can choose, one `mod_exp` or Miller-Rabin
      round runs for hours to years in C and in Rust alike, with no point at
      which the stall watchdog could stop it; the caps keep every single
      call under the 10-minute watchdog with about five times to spare.
      Visible where 7.94 would answer after minutes: `ssl-dh-params`'s
      `is_safe_prime` on a DH group over 8,192 bits (7.94: about four
      minutes at 16,384), ssh2's `mod_exp` with a `p` over 16,384 bits,
      conversions past 1,048,576 bits; no standardised group reaches any
      of them. The zero 7.94 returns would reach `mod_exp` or `div` as a
      zero modulus, which `num-bigint` panics on, so the refusal is an error.
      Since step b: no value is built over 1,048,576 bits (`bin2bn`,
      `dec2bn`, `hex2bn`, `rand`, `add`, `set_bit`), nor where the memory
      budget refuses its bytes, and the refusal is "not enough memory"
      without a position. Pinned at and one past each cap by
      `the_caps_hold_at_their_edges`, `the_decimal_cap_is_exact`,
      `over_a_cap_is_not_enough_memory` and
      `the_memory_budget_refuses_a_number`.

## Milestone 6.5 step a — the `openssl` oracle (`tests/differential/m6`, `deny.toml`; no port code)

The oracle steps b–e are measured against: 29,476 cases under nmap 7.94 and
under this tree's C, built standalone (`tests/differential/m6/README.md`,
"M6.5 step a"). It ships no port code, so nothing below is a divergence
yet. Each entry fixes what the port will be held to when its step lands,
and how the corpus pins it.

- [x] `nse-openssl-iv-length-uaf` (step d) — Phase 0's flaw
      (`docs/M6.5-ANALYSIS.md` §12), now measured on the corpus. A
      non-empty IV whose length is not the context's frees the cipher
      context, then reads it for the message (`nse_openssl.cc:438-441,
      499-502`). That covers any IV given to ECB, RC4 or another cipher
      without one, and any IV one byte long or short. The 1,688 rows that
      reach it are tagged `ub:iv-length-uaf` (`gen_m65_cases.py` `ub_iv`),
      including the 8 argument rows of Phase 0. Before the tag existed,
      7.94 crashed on more than 1,000 of them. No C runs them as written.
      The golden records `ub` and `Length of iv is N; should be M`, taken
      from the oracle's one named repair (`build_openssl_oracle.sh` reads the
      length before the free). `gen_m65.py golden` requires the repaired C
      to raise that message on exactly the tagged rows. The port raises it.
      Since step d: the 102 such rows on D4 ciphers in
      `openssl_cipher_differential`, and
      `cipher_arguments_are_read_as_the_c_reads_them`; the rest are on
      ciphers outside D4, which the port refuses by name first.
- [x] `nse-openssl-rc4-empty-key` (step d) — found by step a; Phase 0 had it
      as "inferred, unverified" (§12). `encrypt`/`decrypt` with `rc4` or
      `rc4-40` and a zero-length key reach libcrypto's `RC4_set_key` with
      length 0, which reads 256 bytes from the key pointer. That is an
      over-read of the Lua string (CWE-125; the script controls it). The
      output differs on every run: 3 of 3 in the tree's C, and between two
      7.94 runs. ASan does not see it, because libcrypto is not
      instrumented. It surfaced as an untagged row that changed between the
      golden's two runs. 2 rows, tagged `ub:rc4-empty-key`, with no golden.
      `rc4-hmac-md5` refuses the length itself ("invalid key length").
      Proposed for step d: the port refuses a zero-length RC4 key the same
      way. Other variable-length ciphers measured deterministic with an
      empty key: bf, cast5 and rc2 gave the same output in 3 of 3 runs.
      Whether their key setup reads past a zero-length key has not been
      established by reading OpenSSL. **Closed by D4(b) at step d:** the
      port offers no RC4 (nor bf, rc2), so both rows are `Unknown cipher
      algorithm` (`openssl-algorithm-subset`). The one variable-length
      cipher it offers, CAST5, sets an empty key as 16 zero bytes, as
      `CAST_set_key(len = 0)` does, reading nothing.
- [x] `nse-openssl-rand-alias-name` (step b) — `bignum_rand` and
      `bignum_pseudo_rand` are one C function under two names (`openssllib`,
      `nse_openssl.cc`). An argument error names whichever one
      `luaL_argerror`'s walk of `package.loaded` meets first, and Lua's
      per-state hash seed (`liblua/lstate.c:71`, from the time and ASLR)
      decides that order. The same row named either function between runs of
      the tree's C. The port names the function as called. The 20 argument
      rows are tagged `nondet:alias-name`, and the comparison treats the two
      names as equal on those rows only. Since step b:
      `bad_arguments_are_named_as_the_port_names_them`, and the same
      normalisation in `openssl_bn_differential`.
- Faithfully reproduced, and pinned by the corpus (the port must keep
  these):
  - GCM and 3DES key wrap with no IV encrypt under an IV libcrypto draws
    (357 rows, `nondet:random-iv`, compared on shape);
  - `rand_bytes(-1)` and `rand_pseudo_bytes(-1)` raise "Couldn't allocate
    memory." (`malloc(SIZE_MAX)`; the sanitizer screen runs with
    `allocator_may_return_null=1` so that ASan returns NULL as glibc does).
- **Ship no C** (§6). `deny.toml` bans `cc`, `cmake`, `ring`, `aws-lc-sys`,
  `aws-lc-rs` and `openssl-sys`. The one wrapper is `errno-dragonfly`, on
  the optional `pcap` feature's path (pcap → errno 0.2), which links
  libpcap/Npcap by design. The supply-chain job also requires
  `cargo tree -i cc -e all --target all` to find no `cc` in the default
  build. Removing the wrapper makes `cargo deny --all-features check bans`
  fail on `cc`.

## Milestone 6.5 step b — `BIGNUM` (`core::nse::openssl::{bn, rand}`; not registered)

The `openssl` module's `BIGNUM` half: the 19 `bignum_*` functions, the 11
methods and the shared userdata (`nse_openssl.cc:40-277,551-566,657-670`),
over `num-bigint` (E2), with the module's one randomness seam, the OS
CSPRNG (E3). The module is **not registered** before step g (D2(D)):
`runtime::tests::openssl_is_not_registered` holds `require "openssl"` failing
in the NSE state, and `only_tests_register_lpeg_and_openssl` holds the
test-only registration to tests and fuzz targets.

**Gated** by `openssl_bn_differential`: the 11,170 rows of the step-a corpus
tagged `b` and the `bnmeta` row, run by the oracle's own case runner
(`oracle/m65_core.lua`) through the port, all equal to nmap 7.94's golden.
The only exemptions are named:
- `q=N`, the stale-error count, is not compared (`nse-openssl-error-queue-stale`);
- random rows compare by shape (`nondet:random`);
- the two names of `l_bignum_rand` are equal on the 20 `nondet:alias-name`
  rows.

The golden itself agrees with Python ints on every row they can compute (step
a, `oracle/xref_m65.py`). Also gated:
- 24 unit tests in the module, which Miri runs (two heavy ones natively only);
- the fuzz target `nse_openssl_bignum`, against a machine-integer model and a
  deterministic 64-bit Miller-Rabin;
- 13 sabotages (`docs/M6.5-ANALYSIS.md`, §11 row b).

### Security / robustness (divergence from the C, deliberately)

- [x] `nse-openssl-bignum-gc-callable` — the C puts `__gc` in the methods
      table and sets `__index` to the metatable (`nse_openssl.cc:564,
      665-666`), so `bn:__gc()` runs `BN_clear_free` and every later use of
      the number reads freed memory (CWE-416; Phase 0 measured rc=139 under
      valgrind). Here `__gc` is present, so the metatable's shape is the
      C's, but inert: it checks its argument (`BIGNUM expected`) and does
      nothing. Pinned by `gc_is_present_and_inert`.
- [x] `openssl-random-failure-raises` — when the random source fails,
      `BN_check_prime` returns -1, which the C pushes as `true`
      (`nse_openssl.cc:189-199`), so a failed witness draw reports a
      composite as prime. Here the call raises `Failure in RAND_bytes.`,
      the words `rand_bytes` uses for the same failure. A failed
      `bignum_rand` gives 0, as the C's ignored `BN_rand` failure does. The
      source is the OS CSPRNG, which does not fail on the supported
      platforms. Pinned by `miller_rabin_runs_the_rounds_openssl_runs`
      (a broken source) and `rand_is_bounded_and_its_top_bit_is_free`.

### Faithfully reproduced (deliberately *not* "fixed")

- `bignum_div` by 0 gives `0, 0`, and `bignum_mod_exp` modulo 0 gives 0:
  OpenSSL refuses both and the C ignores the refusal
  (`nse_openssl.cc:105,127`). `num-bigint` would panic on both; the layer
  checks first.
- `mod_exp` ignores the signs of `p` and `m`, reduces the base into
  `[0, |m|)`, and gives 0 modulo ±1. Division truncates, the remainder taking
  the dividend's sign.
- The bit positions and `bignum_rand`'s bit count are the C's `int`, the low
  32 bits of the Lua integer: `set_bit(2^32 + 1)` sets bit 1. Negative
  positions change nothing and test false; a negative bit count gives 0.
- `bn2hex` is uppercase, two digits per byte, `0` for zero. `bn2mpi` keeps
  the sign in the top bit. `dec2bn` and `hex2bn` read an optional `-` and the
  longest run of digits, up to the first NUL, and give 0 for none.
- `is_prime` is `BN_check_prime`'s structure:
  - trial division by 64 to 2,048 primes by size;
  - then 64 Miller-Rabin rounds up to 2,048 bits and 128 above, with random
    witnesses.

  `bignum_rand`'s top bit is free (`BN_rand(…, -1, 0)`).
- `__tostring` is `bn2hex`; `__index` is the metatable itself; every script
  shares the one metatable.
- `nse-openssl-not-constant-time` — `mod_exp` and the Miller-Rabin rounds
  are not constant-time, as the C's `BN_mod_exp` without
  `BN_FLG_CONSTTIME` is not. Scripts use them on public values (DH and
  SSH group checks, `rsa-vuln-roca`). The TLS provider never uses this layer
  for anything secret (§6).

### Differences, open and documented

- [x] `nse-openssl-error-queue-stale` (its `BIGNUM` half) — the C's bignum
      functions ignore OpenSSL's errors and leave them queued
      (`nse_openssl.cc:89,105,127`). The next `OpenSSL error:` any function
      reports is the oldest queued one, so after `bignum_div(x, 0)` a bad-key
      `encrypt` says `bignum routines::div by zero` (§2). The port has no
      queue: each failure reports its own error. The corpus's `q=N` column
      is therefore not compared. The cipher half lands at step d (E4).
- [x] `openssl-bad-argument-naming` — as `nmapdb-bad-argument-naming`:
      - From Lua code, a function is named by the name it is registered
        under (`'bignum_add'`, `'tohex'`). 7.94 names it as `getfuncname`
        describes the call: the field, local, upvalue or global it was
        called through, and for a method call `calling 'tohex' on bad self`.
        The two agree on a direct field call such as `openssl.bignum_add(…)`
        or `bn.tohex(…)`.
      - Under `pcall`, and from `tostring`, the name is the library entry of
        the C function, as `pushglobalfuncname` finds it:
        `'openssl.bignum_bn2hex'` for `bn2hex`, `tohex` and `__tostring`.
        `__gc` is in no table it searches, so it is `'?'`.

      Every row of the corpus calls through `pcall` and agrees. Pinned by
      `bad_arguments_are_named_as_the_port_names_them`.
- [x] `nse-bignum-operand-cap` (above, step 0) applies from here.

## Milestone 6.5 step c — digests, HMAC, randomness (`core::nse::openssl::digest`; not registered)

`md4`, `md5`, `sha1`, `ripemd160`, `digest`, `hmac`, `rand_bytes` and
`rand_pseudo_bytes` (`nse_openssl.cc:279-366`), over RustCrypto's md4,
md-5, sha1, ripemd and sha2 (E1) and the step-b randomness seam (E3). Name
resolution and HMAC (RFC 2104) are first-party. Still **not registered**
(D2(D)); the test-only registration now holds 27 functions.

**Gated** by `openssl_digest_differential`: all 2,322 rows of the step-a
corpus tagged `c`, run by the oracle's runner through the port and equal to
nmap 7.94's golden. That covers `digest` over every `supported_digests` name
at the block edges of every digest, the names' aliases, case variants and
near misses, the four fixed-name digests at the same lengths, `hmac` around
each block size, the random functions, and every argument check. The only
exemptions are named:
- `q=N` is not compared;
- random rows compare by shape;
- 740 rows are pinned to `openssl-algorithm-subset` (below): 590 `digest`
  and 150 `hmac`, only where 7.94 succeeded.

Also gated:
- **The name table** (`m65_digest_names.txt`, `oracle/gen_m65_digest_names.py`).
  399 spellings, each classified by the oracle's digest of "abc" against
  published vectors: 160 resolve to the ten D4 algorithms, 66 to other
  digests, and 173 to nothing. They include:
  - every `supported_digests` name and alias, and every name the corpus passes;
  - case variants;
  - the OIDs, with padding, leading zeros and `OID.` prefixes;
  - a NUL with junk after it;
  - separators changed.

  The port resolves all 399 as recorded
  (`every_recorded_spelling_resolves_as_the_oracle_does`), and
  `regen_m65.sh --check` regenerates the table from the tree's C.
- **Unit tests:** the published vectors (RFC 1320, RFC 1321, FIPS 180-4,
  RIPEMD-160), RFC 2202 and RFC 4231 HMAC including keys longer than a
  block, and the binding's errors, lengths and budget. Miri runs them,
  except four that read the corpus, spawn processes or fill megabytes.
- **Fuzz:** `nse_openssl_digest` checks:
  - name resolution against case and NUL changes;
  - each digest against the crate's own hash fed in two pieces;
  - HMAC against a reference that takes the block size from the crate's
    trait.

  12,853,436 runs were clean.
- **Sabotage:** 10 port variants, each caught (`docs/M6.5-ANALYSIS.md`, §11
  row c).

The new crates add no C. `md4` and `ripemd` forbid `unsafe`. On x86_64,
`md-5` has one `unsafe` block (a slice cast) and `sha1` has three (a slice
cast and the SHA-NI path, selected at run time by `cpufeatures`), as the
registry ledger records for `aes` and `ed25519-dalek`.

### Security / robustness (divergence from the C, deliberately)

- [x] `openssl-algorithm-subset` (D4(b)) — the port offers md4, md5, sha1,
      ripemd160, sha224, sha256, sha384, sha512, sha512-224 and sha512-256,
      under every name OpenSSL 3.0.13 gives them. 7.94 also accepts SHA-3,
      SHAKE, BLAKE2, SM3, whirlpool and `MD5-SHA1`, under 66 spellings. The
      port refuses those as `Unknown digest algorithm: <name>`, the error
      7.94 gives a name it does not know. No script or library passes one
      (§3).
      - **UB in the C behind the pin:** `hmac` over SHAKE, an XOF, fails
        inside `HMAC()`. The C ignores the failure and pushes `digest_len`
        bytes, a variable never set (`nse_openssl.cc:352,362-364`,
        CWE-457). 7.94 returned `""` on all 18 such rows.
      - **Pinned by** the gate's 740 rewritten rows and by
        `names_resolve_case_insensitively_up_to_a_nul`.
      - **`supported_digests` and `supported_ciphers`** (step g) list what
        is accepted, as D4 decided: 7.94's names (56 digests, 170 ciphers,
        measured, in `OBJ_NAME_do_all_sorted`'s `strcmp` order and spelling)
        kept where the port resolves them, 35 and 16
        (`the_supported_list_is_sorted_and_accepted`).
- [x] `openssl-rand-length-over-int` — `RAND_bytes` and nbase's
      `get_random_bytes` take the length as an `int`, while the buffer is
      `malloc(len)` and the C pushes all `len` bytes
      (`nse_openssl.cc:279-303`).
      - A length of 2^32 or more whose low 32 bits are under 2^31 fills only
        those low bits' worth of bytes. The rest is uninitialised heap
        memory handed to the script (CWE-908).
      - `rand_pseudo_bytes` with a length in [2^31, 2^32) fills nothing.
      - The port fills every byte.
      - It keeps `rand_bytes`' `Failure in RAND_bytes.` for a length in
        [2^31, 2^32), since `RAND_bytes` refuses a negative `int`.
      - Only lengths of 2 GiB or more reach any of this, so it is argued
        here, not gated.
- [x] `openssl-random-bytes-budget` — the bytes come out of the memory
      budget before anything is drawn. A draw the budget cannot hold is
      refused with its `not enough memory`, as a bignum is (7.94 has no
      budget, and its `malloc` grants it). Pinned by
      `the_memory_budget_refuses_random_bytes` and
      `a_refused_draw_takes_no_randomness`.
- [x] `openssl-rand-pseudo-is-csprng` — the C's `rand_pseudo_bytes` is
      nbase's ARC4 stream (`nbase/nbase_rnd.c:112-196`), which is not
      cryptographic. The port draws from the OS CSPRNG, the source of every
      other random byte in the module (E3). Stronger, not weaker. A test
      checks that the source differs across processes
      (`draws_differ_across_processes`), so a generator seeded the same way
      in every build fails.
- [x] `openssl-random-failure-raises` (step b) now covers `rand_bytes` and
      `rand_pseudo_bytes`: a failed source raises `Failure in RAND_bytes.`
      for both. In the C, `get_random_bytes` cannot fail.

### Faithfully reproduced (deliberately *not* "fixed")

- **Name lookup:**
  - ASCII case-insensitive;
  - only up to the first NUL, and the error prints the name up to it;
  - a number is a name (`luaL_checkstring`), so `digest(42, s)` is
    `Unknown digest algorithm: 42`.
- **`md5(s)` is `digest("md5", s)`** with the name inserted below the
  arguments, so a bad message is argument #2 (`NSE_DECLARE_DIGEST`).
- **HMAC follows RFC 2104:** a key longer than the block is hashed first.
  The blocks are 64 bytes for MD4, MD5, SHA-1, RIPEMD-160, SHA-224 and
  SHA-256, and 128 for the SHA-512 family.
- **The random functions' errors:** a negative length is `size_t`-enormous,
  and `malloc` refuses it: `Couldn't allocate memory.`, with the caller's
  position. So does a length the allocator cannot grant (2^62).

### Differences, open and documented

- [x] `openssl-bad-argument-naming` (step b) applies: `'md5'` from Lua code,
      `'openssl.md5'` under `pcall`.

## Milestone 6.5 step d — ciphers (`core::nse::openssl::cipher`; not registered)

`encrypt`, `decrypt` and `DES_string_to_key` (`nse_openssl.cc:405-549`),
over RustCrypto's des, aes and cast5 block primitives (E1). Everything
OpenSSL's EVP layer makes observable is first-party:
- name resolution for D4(b)'s ten ciphers;
- the key-length rules;
- the IV checks;
- ECB and CBC;
- PKCS#7, off by default;
- the exact error strings.

Still **not registered** (D2(D)); the test-only registration now holds 30
functions.

**Gated** by `openssl_cipher_differential`: all 12,949 step-a corpus rows
tagged `d`, run by the oracle's runner through the port and equal to nmap
7.94's golden after three named adjustments, each counted by the gate:
- **11,749 rows pinned to `openssl-algorithm-subset`** (below): every row
  on a cipher outside D4. The C looks the name up before it reads any other
  argument (`nse_openssl.cc:407-409`), so on these rows the port's answer
  depends on the name alone. The pinned rows break down by 7.94's answer:
  6,336 succeeded, 3,825 raised an error, and 1,588 were tagged `ub:`.
- **30 `ivnul` drift rows held to the tree's C** (`openssl-iv-leading-nul`,
  below). Their answers are `m65_drift_tree.txt`, which `gen_m65.py drift`
  now writes for every drift row and `--check-tree` verifies.
- **102 `ub:iv-length-uaf` rows held to the message the C means**
  (`nse-openssl-iv-length-uaf`).

The other 1,068 rows, 214 of them `DES_string_to_key`, are compared with
7.94 directly.

Also gated:
- **The name table** (`m65_cipher_names.txt`,
  `oracle/gen_m65_cipher_names.py`): 643 spellings classified by what the
  tree's C encrypts them to. They include every cipher name, alias and
  lookup of `m65_algs.txt`, every name the corpus passes, case variants,
  OIDs, NULs, separators and near misses. 75 resolve to the ten D4
  ciphers, 358 are other ciphers, and 210 are unknown. The port resolves
  all 643 as recorded, and `regen_m65.sh --check` regenerates the table.
- **nettle** (`oracle/xref_m65.py`) recomputes every D4 row 7.94 answered,
  using nettle's DES, AES and CAST-128 blocks with ECB, CBC and PKCS#7
  written in Python: 292 calls, 133 round trips, and the 200
  `DES_string_to_key` rows from that function's own comment. It agrees
  with every one.
- **Unit tests:** the published vectors, which are FIPS-197 C.1–C.3, SP
  800-38A F.2.1, FIPS 81 and SP 500-20 (DES), and RFC 2144 B.1 (CAST5 at
  128, 80 and 40 bits). Also the key, IV and padding rules and the
  binding's argument order, errors and budget. Miri runs them on the soft
  backends.
- **Fuzz:** `nse_openssl_cipher` checks:
  - EVP's failure order;
  - round trips;
  - output lengths;
  - the first block of ECB and CBC against the crates' own block call, so
    the mode code is checked against the primitive;
  - `DES_string_to_key` against a bit-string reimplementation.

  25,018,008 runs were clean.
- **Sabotage:** 11 port variants, each caught (`docs/M6.5-ANALYSIS.md`, §11
  row d).

The new crates add no C. des and cast5 have no `unsafe`; cipher has 2
blocks and inout 22, for in-place buffers. aes has its AES-NI and ARMv8
intrinsics, chosen at run time by `cpufeatures`, with a constant-time
fixsliced software fallback.

### Security / robustness (divergence from the C, deliberately)

- [x] `openssl-algorithm-subset` (D4(b), step c) now covers ciphers. The
      port offers DES, AES-128/192/256 and CAST5 in ECB and CBC, under
      every name OpenSSL 3.0.13 gives them: the `des`, `aes128`, `cast` and
      `cast-cbc` aliases and the OIDs.
      - **What 7.94 also accepts:** 3DES, DESX, RC2, RC4, Blowfish,
        CAMELLIA, ARIA, SEED, SM4, ChaCha20 and ChaCha20-Poly1305, the AES
        and DES modes other than ECB and CBC (CFB, OFB, CTR, GCM, CCM, OCB,
        XTS, key wrap, SIV and the stitched CBC-HMAC), and CAST5's CFB and
        OFB. 358 spellings in all.
      - **How the port answers them:** `Unknown cipher algorithm: <name>`.
      - **Why:** no script or library passes one (§3). Several are broken
        in the C anyway: GCM encryption returns no tag and its decryption
        always fails; CCM, OCB and XTS fail; RC4 with an empty key over-reads
        (`nse-openssl-rc4-empty-key`).
- [x] `nse-openssl-iv-length-uaf` (step a) — the port raises `Length of iv
      is N; should be M`, after the key check, as the C means to.
- [x] `openssl-iv-leading-nul` (§2's `ivnul` family; D1 (c)) — 7.94 read
      the IV with `luaL_optstring`, so an IV whose first byte is NUL was no
      IV. It encrypted under zeros and skipped the length check
      (`3be01efb1:nse_openssl.cc:390-394`). This tree's C reads it with
      `luaL_optlstring`, and only `nil` or `""` is none
      (`nse_openssl.cc:413,416-417`). That is upstream's fix #2640
      (`3d99250c8`): in 7.94, `nping-brute.nse:101-103`'s 16 random bytes
      authenticated with the wrong IV one run in 256. The port follows the
      tree. Pinned by the 30 rows held to `m65_drift_tree.txt`.
- [x] `openssl-cipher-output-budget` — the output comes out of the memory
      budget before anything is computed. The budget is asked for what
      `l_encrypt` allocates, the data and 32 bytes more
      (`nse_openssl.cc:445`), for both directions; `l_decrypt` allocates
      the data's length (`:506`). A refusal is the budget's
      `not enough memory`, as for a bignum or random bytes. Pinned by
      `the_memory_budget_refuses_a_cipher_output`.

### Faithfully reproduced (deliberately *not* "fixed")

- **Argument order:** the cipher name is looked up before the key, IV and
  data are read, so a bad name hides a bad argument.
  - The key length is checked before the IV.
  - DES and AES take exactly their key length; anything else is `OpenSSL
    error: error:03000082:digital envelope routines::invalid key length`.
  - CAST5 takes any key from 0 bytes up: `CAST_set_key` uses the first 16,
    pads a shorter key with zeros, and runs 12 rounds for 10 bytes or
    fewer.
- **The IV:**
  - `nil` or `""` is none, which means a zero IV for CBC.
  - Any other IV must be the mode's length (0 for ECB), or the error is
    `Length of iv is N; should be M`, the lengths printed as `int`s.
- **Padding:**
  - PKCS#7, and only if the fifth argument is truthy (`lua_toboolean`:
    `0` and `""` turn it on).
  - Without padding, a partial final block is `error:1C80006B:Provider
    routines::wrong final block length`.
  - With it, decrypting no whole block gives the same error, and a bad pad
    is `error:1C800064:Provider routines::bad decrypt`.
- **`DES_string_to_key`:** exactly 7 bytes, or `String must have length of
  7 bytes.`.
  - The C reads `data[7]`, the Lua string's terminating NUL
    (`nse_openssl.cc:543`). Its one bit lands in key[7]'s low bit, which the
    C clears, so no byte there could change the key. The port reads 0. A
    sabotage reading `0xff` instead is an equivalent mutant, which is why
    the sabotage list leaves it out.
  - Parity is not set: `DES_set_odd_parity` is commented out in the C. DES
    ignores parity bits anyway.
- `nse-openssl-not-constant-time` (step b) extends to DES and CAST5, whose
  S-box tables index on key and data, as OpenSSL's do. AES's software
  fallback is fixsliced and constant-time.

### Differences, open and documented

- [x] `nse-openssl-error-queue-stale` (its cipher half, E4) — the C reports
      the *oldest* queued OpenSSL error, so an error left by an earlier
      call (a bignum's, step b) can stand in for the cipher's own. The port
      has no queue, and each failure reports its own first error, which is
      what the golden, drained after every case, records.
- [x] `openssl-bad-argument-naming` (step b) applies.

## Milestone 6.5 step e — X.509 (`core::nse::openssl::{asn1, x509, pubkey, ec, ext, text, objects, err, cert}`; not registered)

`parse_ssl_certificate`, the `SSL_CERT` object, `cert:digest` and the PEM
(`nse_ssl_cert.cc:160-722`), over a first-party X.509 reader (E5). Nothing
here links OpenSSL; everything OpenSSL decides is ported:
- `d2i_X509`'s template decoder (`tasn_dec.c`): BER lengths in every long
  form, indefinite lengths, constructed strings five deep, CHOICE and ANY
  DEFINED BY, the last SEQUENCE field never optional while data remains,
  trailing bytes ignored, and each failure's first error as OpenSSL
  raises it;
- `i2d_X509`'s re-encoding, which `pem` and `digest` are computed over;
- Name canonicalisation (`ASN1_STRING_to_UTF8`), which refuses a
  certificate whose Name holds a string it cannot convert;
- every key type OpenSSL 3.0.13 decodes (RSA, RSA-PSS, DSA, DH, DHX, EC
  with the 82 built-in curves and explicit parameters over prime and binary
  fields, SM2, X25519, X448, Ed25519, Ed448), with the C's checks;
- `X509V3_EXT_print` for every method of `standard_exts.h` (49 NIDs), and
  the text forms they print through: `ASN1_TIME_print`, `X509_NAME_oneline`,
  `X509_NAME_print_ex` one-line, `ASN1_STRING_print`, `i2s_ASN1_INTEGER`,
  `BIO_hex_string`, `BIO_dump`;
- OpenSSL's object table, curves and error strings, generated from its
  source (D11, `crates/vendor/openssl-data`).

Still **not registered** (D2(D)): `parse_ssl_certificate` belongs to the
`nmap` socket module, which step f gives TLS.

**Gated** by `openssl_cert_differential`: all 3,648 corpus rows tagged `e`,
run by the oracle's runner through the port and equal to nmap 7.94's golden
byte for byte, with no exemption. The rows:
- Phase 0's 2,876 certificates: 1,092 OIDs as subject attributes and as
  extensions, 11 string tags, time edge cases, 18 key types with 13
  well-formed extensions each, 143 truncations, 400 byte flips;
- E5's 144 BER rows;
- step e's 365 generated rows (`oracle/gen_m65_x509.py`): key types and
  their parameter shapes, every curve's generator in each point form,
  explicit parameters and each of their checks, Name values, extension
  framing, a tag-0 signature parameter, constructed strings six and seven
  levels deep;
- step e's 253 printer rows: each method on well-formed and malformed
  values, and the error each failure leaves for "Error parsing cert";
- the argument checks.

The 618 generated rows carry their expected outcome, written from the C by
hand (for a printer, the exact text), and `gen_m65_x509.py --check-golden`
holds 7.94's golden to it: all 618 agree. 7.94 corrected two of those
readings before the port was compared: `val_prn` prints the otherName
labels' own colon and its separator (`othername: UPN::user@x`), and
`asn1_collect` reads six nested constructed strings, not five.

Also gated:
- **The tables** (`crates/vendor/openssl-data/gen.py`): 1,248 NIDs, 82
  curves and 766 error strings, generated from OpenSSL 3.0.13's
  `objects.txt`, `obj_mac.num`, `ec_curve.c`, `ec_support.c`,
  `openssl.txt`, `err.c` and `err.h.in`. `--check` (in CI) refuses a hand
  edit; `--check-obj-dat` and `--check-libcrypto` compare every entry with
  OpenSSL's own generated `obj_dat.h` and with libcrypto 3.0.13.
- **Unit tests** under Miri: the reader's lengths, tags and errors; every
  curve's generator in each form; the printers' text forms (times,
  integers, hex, names, escapes); a certificate's bytes on the VM's books
  while it lives, and off them when it is collected.
- **Fuzz:** `nse_sslcert_der` (whole certificates: no panic at any nesting
  depth or OID length; the re-encoding decodes to the same certificate and
  re-encodes to itself; the PEM is its 64-column base64; each extension's
  text linear in its value; each error one OpenSSL names) and
  `nse_x509_ext_print` (each method on arbitrary values: no panic, linear,
  deterministic, named errors). Seeds include constructed strings nested 5
  and 6 deep, 10,000 nested indefinite lengths, OIDs of 587 and 5,000
  bytes, a SAN of 2,000 DirNames and a relative name of 1,000 entries.
  `nse_x509_ext_print` ran 762,529 inputs clean. `nse_sslcert_der` found
  one certificate whose re-encoding does not decode: a signature algorithm
  parameter of universal tag 0 in a constructed header (`20 00`), which
  `i2d_X509` writes primitive, as an EOC. 7.94's PEM of it has the same
  bytes, so the port is right; the property now excepts exactly that case,
  three `k-sigalg` rows pin it, and the target then ran 9,464,197 inputs
  clean.
- **Sabotage:** 7 port variants, each caught (`docs/M6.5-ANALYSIS.md`, §11
  row e). The first run missed two: the string-depth bound (no row
  nested constructed strings past the limit; the `k-nest` rows now do) and
  the heap accounting, which no corpus row can see and
  `certificates_are_accounted_to_the_heap` was written to catch.

### Security / robustness (divergence from the C, deliberately)

- [x] `nse-sslcert-gc-callable` (Phase 0) — `__gc` is present and inert, so
      a script that calls `getmetatable(cert).__gc(cert)` frees nothing and
      the certificate stays usable.
- [x] `nse-sslcert-obj-to-key-unbounded` (Phase 0) — a subject or issuer
      attribute whose OID `OBJ_obj2txt` refuses (content over 586 bytes)
      makes `obj_to_key` double its buffer for as long as the call returns
      -1, which it always does: 7.94 grows the heap until the allocator
      refuses, so no golden row runs one. The port raises `not enough
      memory`, the error that ends the C's loop, at once. Pinned by
      `an_unrenderable_subject_oid_is_not_enough_memory`.
- [x] `nse-sslcert-assert-on-lib-return`, `nse-sslcert-rsa-param-unchecked`,
      `nse-sslcert-rsa-pubkey-uaf-pre30` (Phase 0) — no path asserts or
      aborts; the key's numbers are the port's own values, never NULL and
      never freed under a script.
- [x] `nse-openssl-error-queue-stale` (its certificate half, E4) — the C
      prints the *oldest* queued error with "Error parsing cert", which can
      be one an earlier call left. The port reports the first error raised
      in the same call (by an extension's printing, else the key's decode
      error), which is what the golden, drained after every case, records.

### Faithfully reproduced (deliberately *not* "fixed")

- **What decodes.** Everything `d2i_X509` accepts and refuses, including
  its leniencies (trailing bytes, BER, the last field's optionality) and
  the Name canonicalisation that refuses a certificate over a malformed
  string. The key decoders keep OpenSSL's checks: an SM2-curve key is SM2
  under either OID, DSA needs all three parameters, explicit EC parameters
  are matched against the built-in curves with the seed ignored and the
  cofactor guessed.
- **The validity year** (`nse-sslcert-validity-year`, D1 (c)): the full
  year, as 7.94's `time_to_tm` gives it, not the tree's raw `tm_year`.
- **An extension name of 256 or more characters** is its first 255 and a
  NUL; an OID too long to render raises `memory allocation error: block
  too big` (`nse-sslcert-objname-length`'s Lua side; the port leaks no
  BIO). Pinned by the k rows.
- **The printers**, each exactly as 3.0.13 prints:
  - an extension OpenSSL has no method for, or whose value does not
    decode, is `error = true`; bytes after a value's item are ignored;
  - the OCSP nonce, archive cutoff, invalidity date and hold instruction
    printers begin with `BIO_printf("%*s", 0, "")`, which returns 0, so
    those extensions are always errors (once their value decodes);
  - `i2s` text stops at its first NUL (`%s`), and so does `%.*s`;
  - an email, DNS or URI name holding a NUL fails the list with "malloc
    failure" raised; an otherName of an unknown type with one raises it and
    prints `<unsupported>`;
  - `X509V3_EXT_val_prn` prints `name:value`, so the otherName names, which
    end in a colon, print two (`othername: UPN::user@x`);
  - a DirName in a list is `X509_NAME_oneline` in 255 bytes, stopping at
    the first entry that does not fit; elsewhere it is `X509_NAME_print_ex`'s
    RFC 2253 one-line form, quoting and escaping as OpenSSL does;
  - `ASN1_INTEGER_get` and `ASN1_ENUMERATED_get` raise "too large" or "too
    small" past 64 bits, and the printers carry on (`ASN1_ENUMERATED_get` is
    `0xffffffff` past eight octets, raising nothing);
  - the authority key identifier names its key id `keyid` only when an
    issuer or serial follows, and prints the serial's magnitude;
  - the admission printer names an OID OpenSSL does not know `undefined`;
  - a CT timestamp outside years 1900 to 9999 prints nothing.
- **"Error parsing cert"** reports the first error any extension's printing
  raised, from an extension that printed or one that failed, and the key's
  `decode error` only when none did.

### Differences, open and documented

- [x] `nse-sslcert-subject-order` — at `-vv`, `ssl-cert`'s `stringify_name`
      lists the subject's other attributes in `pairs` order
      (`scripts/ssl-cert.nse:244-254`). PUC-Lua seeds its string hashes per
      state from the time and ASLR (`liblua/lstate.c:71`), so 7.94's order is
      not reproducible: five runs of one table of 12 attribute names gave
      five orders. No golden row can pin it. The port's order is piccolo's,
      the same on every run. The structured output (`name_to_table`) sorts
      its keys and is unaffected.
- [x] `openssl-bad-argument-naming` (step b) applies.

## Milestone 6.5 step f1 — the TLS client (`sys::tls`, `sys::nsenet`, `core::nse::net`; `openssl` not registered)

`connect(..., "ssl")`, `reconnect_ssl` and `get_ssl_certificate`'s
raise/nil contract (`nse_nsock.cc:467-487,493-590,889-909` at
`3be01efb1`), over a TLS client of the port's own: rustls 0.23 with the
first-party `CryptoProvider` the step-0 spike measured (D3,
`docs/M6.5-ANALYSIS.md` §14.1), in `sys::tls` (D10), `forbid(unsafe_code)`:
- TLS 1.3 and 1.2, ECDHE with AES-GCM and ChaCha20-Poly1305 on X25519,
  P-256, P-521 and P-384, offered in 7.94's order (RSA-signed suites before
  ECDSA-signed ones at each strength, so a dual-certificate server honouring
  client preference gives 7.94's RSA leaf);
- no chain verification, but every check OpenSSL's client makes whatever
  the verify mode (§1.3): each certificate entry decoded by `core`'s
  `d2i_X509` and filling its entry exactly, the leaf's key present and of a
  type TLS takes, the ServerKeyExchange or CertificateVerify signature
  verified under it (RSA PKCS#1 and PSS first-party over num-bigint, ECDSA
  P-256/384/521 in strict DER, Ed25519 `verify_strict`), the key's family
  matching the scheme (and in TLS 1.3 its curve), with OpenSSL's alert 47
  for a key that does not fit;
- the server name from the connection's target name (the string itself, or
  a host table's `targetname`, cut at its first NUL), kept for
  `reconnect_ssl`; one time-out for the TCP connect and the handshake; no
  session reuse; a `close_notify` on close;
- reads that meet the end of a TLS connection as 7.94's nsock reads them
  (below); `ERROR` for every handshake failure.

The module stays **unregistered** (D2(D)): `nmap.have_ssl()` is false and
`require "openssl"` fails until step g. sslcert therefore keeps its
`_WITHOUT_RECONNECT` path, as §1.2 required: with TLS on and `openssl`
absent, `nselib_differential`, `scripts_differential`, `nse_cli_differential`
and every other gate of the workspace pass unchanged.

**Gated** by the step-a fixtures, now 86 (`tests/differential/m6/m65_tls/`,
`oracle/gen_m65_tls.py --check ... --nmap-rs ...`, CI's
differential job): each fixture server is run for 7.94 and again for the
port, whose CLI runs the same probe script, so the server sees the port's
whole NSE path; the golden records 7.94's result and what the server saw of
it (the server name, version, suite, group, signature algorithm, alerts, the
server's error). **65 rows equal 7.94's, and 21 differ, each pinned to the
entry below that explains it** (`PORT_PINS`; a pin that stops differing
fails). The leaf is compared too (its SHA-256, length and CN): at step f1,
while `get_ssl_certificate` returned nil, from an `m65_tlsprobe` example of
`nmap-sys` driving the port's socket host; since step f2, from the table
the probe script gets (below). Step f1 added 25 rows, recorded on 7.94 twice: how reads
meet the end of a TLS connection (12), the `get_ssl_certificate` contract,
UDP sockets (2), server names from a target name (7), a silent STARTTLS
server, and teardown mid-handshake (2).

Also gated: `sys::tls`'s unit tests (the verifier's refusals, OpenSSL's own
signatures as known answers, `testdata/vectors.txt`; fresh key shares; the
ClientHello's suite order; whole handshakes against a rustls server over
the same provider; record lengths) and `crates/sys/tests/nse_tls.rs` (every
rule above through the engine, in each `cargo test`, `ftp.auth` and
`comm.tryssl` included). **Fuzz:**
`nse_tls_server_flight` (arbitrary server bytes after the shipped client's
ClientHello: key shares, TLS 1.2 Certificate and ServerKeyExchange through
the verifier and the signature code, HelloRetryRequest, alerts; seeded with
the flights of 20 fixture servers) and `nse_tls_verifier` (the verifier and
signature checks on arbitrary certificates, schemes and signatures; an
accepted entry is exactly one certificate; seeded with every known answer),
4,952,396 and 3,921,911 runs clean (20 minutes each). **Sabotage**, 8 port
variants, each caught by a named test: SNI dropped
(`the_server_name_is_sent_where_rustls_can_send_it`), a strict verifier
refusing self-signed leaves (`any_decodable_certificate_with_a_tls_key_is_accepted`
and eight more), signature checks skipped
(`a_bad_handshake_signature_fails_the_handshake`), a handshake failure
mapped to `EOF` and one reported as success
(`get_ssl_certificate_raises_on_a_socket_that_is_not_ssl`), no raise on a
plain socket (`ftp_auth_upgrades_with_auth_tls`), a failed SSL connect that
raises, so `comm.tryssl` cannot fall back
(`tryssl_falls_back_to_plain_text_when_the_handshake_fails`), and a fixed
ephemeral key (`every_handshake_draws_a_fresh_key_share_and_random`). The
first `tryssl` variant, a failure reported as success, still fell back
(`opencon`'s first read fails), so the raising variant was added.

Found on the way:
- **nmap's connect scan resets its probe connections** (`SO_LINGER` 0,
  `scan_engine_connect.cc:379-392`); the port's closed them gracefully, so a
  service saw a FIN where nmap sends a RST (a TLS server logs "unexpected
  eof" for one and nothing for the other). Fixed in `sys::net::tcp_connect`
  and pinned by `an_open_port_probe_ends_in_a_reset`; no ledger entry, as
  the port now does what nmap does.
- **`s_server -trace` was losing output**: step a's generator stopped
  `s_server` with SIGTERM while its trace sat in stdio's block buffer, so
  some rows recorded too little (a ClientHello, a sent alert). The
  generator now runs it line-buffered (`stdbuf -oL`) and 7.94's golden
  gained what was missing: the alerts on four rows. Some fields stay
  timing: on the long-chain rows the server's ServerKeyExchange or
  CertificateVerify follows a Certificate of 70 or 100 KiB, and whether its
  trace precedes a refusing client's abort varies (the port showed both on
  one commit, in CI and locally), so their `group` and `sigalg` are written
  `*` for both programs (`TIMING_FIELDS`).

### Security / robustness (divergence from the C, deliberately)

- [x] `nse-ssl-sni-fatal` — a target name OpenSSL refuses as a server name
      (empty, or over 255 bytes) makes 7.94's `SSL_set_tlsext_host_name`
      fail inside nsock, which calls `fatal`: the whole run quits
      (`QUITTING!`, `nsock_core.c:380-382`), after the TCP connection is
      made. The port raises the same text as a Lua error in the script that
      connected (`SSL_set_tlsext_host_name failed: error:0A00013F:SSL
      routines::ssl3 ext invalid servername`), before connecting, from
      `connect(..., "ssl")` and from `reconnect_ssl` alike. A 255-byte name
      is taken. Pinned: `sni-table-empty`, `sni-table-256`.
- [x] `nse-tls-dependency-unsafe` (`sys::tls`, D3) — the TLS client is
      rustls with RustCrypto primitives, not hand-rolled crypto, as
      `sigstore-ed25519-dependency` argued for Ed25519: AEADs, ECDH and
      ECDSA have failure modes a differential from valid traffic never
      reaches. The cost, measured on the locked versions: 34 crates enter
      the build (`Cargo.lock` gains 47 entries; 13 are never built, below),
      with 124 `unsafe` keywords outside comments in their `src/`
      (`poly1305` 50, `chacha20` 23, `polyval` 23, `zeroize` 17,
      `base16ct` 4, `crypto-bigint` 4, `rustls` 1, `rustls-pki-types` 1,
      `universal-hash` 1; the rest, `rustls-webpki`, `x25519-dalek`,
      `p256`/`p384`/`p521`, `ecdsa` and `elliptic-curve` among them, have
      none). `sys::tls` itself is `forbid(unsafe_code)`. No C: `ring` and the
      `windows-*` 0.52 crates it brings are in `Cargo.lock` only because
      rustls names `ring` in its feature table; nothing turns it on, `cargo
      tree -i ring` and `-i cc` print no tree, and `cargo deny` (which bans
      both) passes. Licences: MIT, Apache-2.0, ISC.
- [x] `nse-reconnect-ssl-udp-abort` — `reconnect_ssl` on a UDP socket
      reaches `assert(nsi->lastproto != IPPROTO_UDP)`
      (`nsock_connect.c:527`) and aborts 7.94 (measured). The port raises
      `reconnect_ssl: not supported on a UDP socket`. Pinned:
      `udp-reconnect`.

### Faithfully reproduced (deliberately *not* "fixed")

- **The end of a TLS connection.** 7.94's nsock polls edge-triggered over
  OpenSSL's buffers, and measured on `m65_tls/eofsrv.py` (`io-*`, twelve
  rows, the same over two runs): a read that meets the end of the
  connection succeeds with what it has, or else is `EOF`; every later read
  is `ERROR` at once if the peer closed TCP without a `close_notify`, and
  waits out its whole time-out (`TIMEOUT`) if it sent one, TCP closed or
  not. The port reads so (`sys::nsenet::read_tls`). A TLS error is `ERROR`
  and loses what that read had collected, as `SSL_read`'s failure does.
- **`"ssl"` from a UDP socket** is TLS over TCP to the same port, as in
  7.94 (`nse_nsock.cc:564-567`; DTLS came later). Gated: `udp-ssl`.
- **`get_ssl_certificate`** raises `bad argument #1 to '?' (not a SSL
  socket)` on a socket that never started a handshake (new, TCP, closed),
  and does not raise on one that did, the handshake failed included: nsock
  creates its `SSL` once TCP connects. `ftp.lua`'s `is_ssl` probe relies
  on the raise. Gated: `contract`. What it returns is step f2's (below).
- **One time-out** covers the TCP connect and the handshake, and
  `reconnect_ssl`'s handshake (`starttls-silent`); a socket closed under a
  waiting handshake, or a thread killed by `--script-timeout`, drops the
  connection (`silent-closemid`, `silent-killed`).
- **No session reuse** (7.94's NSE never sets a session) and **no ALPN**.
- **Closing an SSL socket** sends a `close_notify` if the socket takes it at
  once, as `nsock_iod_delete`'s `SSL_shutdown` does.

### Differences, open and documented

- [x] `nse-tls-no-certificate-table` (interim; retired by step f2) —
      `get_ssl_certificate` returned nil on an SSL socket, where 7.94 returns
      the certificate's table. Step f2 returns it.
- [ ] `nse-tls-eof-coalesced` — when data and the end of the connection
      reach 7.94 in one read event, its `receive` returns the data and
      consumes the end, and the next read is `ERROR` (or `TIMEOUT` after a
      `close_notify`); when they arrive apart, the next read is `EOF`. Which
      one happens is timing (two 7.94 runs of the same fixture gave both).
      The port always answers the second way. The fixtures separate the two
      by 200 ms, and the rows hold that case.
- [x] The five entries of step 0 apply, now pinned per fixture:
      `nse-tls-modern-only` (and `dual-tls12-clientpref`: the same RSA leaf,
      an ECDHE suite where 7.94 took DHE-RSA-CBC), `nse-tls-handshake-64k`,
      `nse-tls-sni-rustls-names` (also a target name with a space, a 255-byte
      label, and a trailing dot, which rustls drops), `nse-tls-alert-numbers`
      (now two rows: 7.94's 47 is sent where a key does not fit) and
      `nse-tls-no-reneg-info-accepted`.

## Milestone 6.5 step f2 — the certificate on TLS sockets (`core::nse::net`, `sys::tls`, `sys::nsenet`; `openssl` not registered)

`get_ssl_certificate` returns what 7.94's does: `parse_ssl_cert` of the
peer's certificate (`nse_ssl_cert.cc:546-558`), here
`core::nse::openssl::cert`'s parse of the leaf's DER. The handshake decoded
that DER with the same reader and refused any entry it did not fill exactly,
so parsing it again gives the `X509` the handshake had. Which handshakes
leave a certificate is OpenSSL's rule, measured on 7.94:
`SSL_get_peer_certificate` has the leaf once its checks pass
(`tls_post_process_server_certificate`: it decodes, and its key is of a type
TLS takes and, in TLS 1.2, fits the suite), whatever happens to the
handshake afterwards. 7.94 returns the table after a bad ServerKeyExchange
signature, a bad TLS 1.3 CertificateVerify, or a server that goes away after
its flight, and nil when the certificate itself was refused. rustls keeps
the peer's certificates only once the signature verifies, so each
connection's verifier records the leaf itself (`sys::tls::PeerLeaf`): set
when the chain passes, cleared when a TLS 1.2 signature's scheme does not
fit the key (in TLS 1.2 rustls holds the scheme to the suite, so that is
OpenSSL's "wrong certificate type"). The socket keeps the slot through a
failed or timed-out handshake. `nmap.socket.parse_ssl_certificate` stays
"SSL is not available" until step g (`nse-no-ssl`).

The probe script now reads the table without `openssl`, which the port's
CLI has only from step g: the leaf's hash is the table's own `digest`. On
7.94 that equals `openssl.digest` of the DER on every row (the 86 rows
recorded before are unchanged), and the `m65_tlsprobe` example is gone.

**Gated** by the fixture gate, now 107 rows (`oracle/gen_m65_tls.py --check
... --nmap-rs ...`, CI's differential job; recorded on 7.94 twice): **80
equal 7.94's, 27 pinned**. Step f2's 21 rows render the whole table that
`get_ssl_certificate` returns, every field and `digest` result as
`oracle/m65_core.lua` renders a parsed certificate (the row holds its size
and FNV-1a 64; the probe prints the rendering for the logs):
- RSA-2048, P-256, P-384, P-521, Ed25519, RSA-512 and an MD5-signed
  certificate, and a chain whose table is its leaf's: equal;
- handshakes that fail after the certificate (`cert-fake-ok`,
  `cert-fake-badsig`, `cert-bad13-corrupt`): the table, equal;
- certificates refused (garbage, a key that does not fit the suite in TLS
  1.2, ECDSA and Ed25519; DH; no key): nil, equal;
- the leniency gap: trailing bytes after the leaf, which the handshake
  refuses (`cert-fake-trail`, nil; its alert pinned to
  `nse-tls-alert-numbers`) and `parse_ssl_certificate` takes
  (`cert-trail-parse`: 7.94's table renders as the socket's; pinned to
  `nse-no-ssl` until step g);
- the step-0 entries on the same servers: `cert-tls12-rsa-kx` (7.94's table
  after an RSA key exchange; `nse-tls-modern-only`), `cert-chain-over64k`
  (`nse-tls-handshake-64k`), `cert-fake-noreneg` (the port goes on and has
  the leaf; `nse-tls-no-reneg-info-accepted`),
  `cert-fake-unknownoid-cert` (`nse-tls-alert-numbers`).

Also gated: `crates/sys/tests/nse_tls.rs`
(`get_ssl_certificate_is_the_parsed_table_of_the_leaf`: the socket's table
renders as `parse_ssl_certificate`'s of the same leaf, and of the leaf with
bytes after it; `the_table_is_the_leafs_not_the_chains`;
`a_handshake_that_fails_after_the_certificate_keeps_the_leaf`;
`ftp_auth_upgrades_with_auth_tls` still upgrades) and `sys::tls`'s
`the_leaf_is_kept_once_its_checks_pass` (refused leaves are never kept; a
bad signature keeps it in either version; TLS 1.3's wrong signature type
keeps it; TLS 1.2's wrong certificate type drops it). **Sabotage**, 6 port
variants: the table never returned, a failed handshake giving no table, the
leaf kept before its checks, a TLS 1.2 key that does not fit the suite kept,
and an intermediate given as the table were each caught by a named test
above (the last only once `the_table_is_the_leafs_not_the_chains` was
added: no test server had sent a chain). The sixth, the stream's leaf taken
from rustls's `peer_certificates`, is equivalent: the stream exists only
after a successful handshake, when the two agree, and a failed one reads
the socket's slot. **Fuzz**, re-run on the changed verifier:
`nse_tls_verifier` and `nse_tls_server_flight`, 68,452,470 and 3,219,832
runs clean (10 minutes each).

Found on the way:
- **A fixture port held by someone else's connection.** The fixture ports
  (47301-47407) lie inside Linux's ephemeral range, so an outgoing
  connection elsewhere on the machine can hold one as its local port, and
  the fixture server's bind fails: CI's 7.94 regeneration hit it on 47380
  (and step f1's on 46032, in another generator). `gen_m65_tls.py` now starts
  a server that exits before listening again after a pause, up to five
  times, with its log emptied first; reproduced by holding 47380 for three
  seconds.
- **RUSTSEC-2026-0386** (tokio's `AsyncFd` constructors, published after
  step f1) failed `cargo deny`; tokio is updated to 1.53.3. Nothing here
  uses `AsyncFd`.
- **RUSTSEC-2026-0662** and **RUSTSEC-2026-0620** (published after this step)
  failed `cargo audit`; `p521` is updated to 0.14.1 (with `ecdsa` 0.17.1) and
  `curve25519-dalek` to 4.1.4. Neither reached the port: it signs nothing with
  P-521, and the AVX-512 code is built on nightly only. The `p521` fix did
  change verification: `tls::sigs` left-padded a short hash to the field's 66
  bytes, as the older `ecdsa` needed, and 0.17.1 reads 66 bytes as the
  leftmost 521 bits, so every P-521 signature failed
  (`signatures_verify_as_openssl_verifies_them` caught it). The hash now goes
  in at its own length, and the vectors hold every curve with every hash.

## Milestone 6.5 step g — registration (`core::nse::runtime`, `core::nse::openssl`, `core::nse::nmaplib`, `cli`)

`openssl` is registered as `set_nmap_libraries` registers it
(`nse_main.cc:569-571,581`): `luaL_requiref(L, "openssl", luaopen_openssl,
1)`, a global and in `package.loaded`, after `lpeg`, through
`openssl::load_openssl` (D2(D): last, once its every part and TLS were in).
With it:
- `supported_digests` and `supported_ciphers`, the two functions of
  `openssllib` steps c and d left out: what is accepted, as D4 decided
  (`openssl-algorithm-subset`);
- `nmap.socket.parse_ssl_certificate` is `l_parse_ssl_certificate`, no
  longer the "SSL is not available" of an nmap built without OpenSSL;
- `nmap.have_ssl()` is true on the command line;
- the libraries and scripts that wait for it load: 11 libraries, every
  suite to nmap's count but `http`'s 30 `zlib` tests, and all of `vuln`,
  `exploit`, `intrusive` and `all` but the four ssh scripts on `libssh2`.

Retired: `nse-no-ssl`, `nse-sc-openssl-quiet-drops`,
`nse-categories-abort-on-unported-modules`; narrowed: `nse-c-modules-pending`
(`libssh2`, `zlib`). E7's test that `openssl` cannot be required became the
registration test (`openssl_is_registered_as_nmap_registers_it`).

**Gated by:**
- `nselib_differential`: the 11 `openssl` pins removed, `libssh2-utility`
  still on `libssh2`, every suite by its test count;
  `unittest.run_tests()` fails on 3 libraries, as 7.94 without `libssh2`
  and `zlib` does (15 before);
- `scriptload_differential`, the per-script load differential: 7.94 loads
  all 611 scripts; without the port's missing modules, 607 load and 4 are
  dropped quietly (`ssh-auth-methods`, `ssh-brute`,
  `ssh-publickey-acceptance`, `ssh-run`), none stops the run, and the port
  loads each as that does (560 / 2 / 49 before);
- the exit scenarios (`nse_exit_differential`): `vuln`, `exploit`,
  `intrusive` and `all` are `load` blocks now, 105 / 45 / 217 / 611
  selected, rc 0, in a loopback-only namespace; `default`, `-sC`, `-A` and
  `safe` load all they select; the one tolerance left is the four ssh
  scripts (`MISSING_QUIET`, `nse-c-modules-pending`);
- the CLI scenarios (`nse_cli_differential`, against 7.94, 24): ssl-cert
  and http-title over HTTPS (`tls`); ssl-cert through SMTP STARTTLS, by
  STARTTLS and `reconnect_ssl` as 7.94 takes it with `openssl` loaded
  (`starttls`); the same against a server with only AES128-SHA, pinned
  (`starttls-legacy`, `nse-tls-modern-only`: the regression row g
  predicted); and `g-auth`, with the right password and a wrong one,
  through http.lua's digest authentication, pop3.lua's APOP and mysql.lua's
  `loginRequest`, and `nmap.have_ssl()` (`auth`). The fixture servers are
  `gen_m64_cli.py`'s (an HTTPS server, two STARTTLS servers on ports the
  data directory's `nmap-services` calls `smtp`, an RFC 2617 digest server,
  an APOP server, a MySQL server checking `mysql_native_password`);
- the TLS fixture gate: `cert-trail-parse` equals 7.94 now that
  `parse_ssl_certificate` is there (107 rows: 81 agree, 26 pinned);
- unit tests: `the_library_is_openssllib` (all 32 of `openssllib`),
  `the_supported_list_is_sorted_and_accepted` (both lists),
  `openssl_is_registered_as_nmap_registers_it`,
  `the_registered_c_modules_are_exactly_the_ported_ones`,
  `a_script_selected_by_name_is_told_one_more_verbosity`.

**Sabotage**, 8 port variants, each caught by a named test: `openssl` in
`package.loaded` only, `openssl` not registered, a listed digest the port
refuses, the cipher list out of `strcmp` order, `parse_ssl_certificate` left
the stub (the registration tests); the by-name hook ignored, one more
verbosity whatever the selection
(`a_script_selected_by_name_is_told_one_more_verbosity`); `have_ssl` left
false (the CLI scenario `auth`).

Found on the way:
- **`nmap.verbosity()` and `nmap.version_intensity()` ignored selection by
  name.** Both ask `nse_selectedbyname`, which calls the engine's
  `_R[SELECTED_BY_NAME]` for the running thread (`nse_main.cc:775-785`);
  the port read a flag that only its tests set, so a script named on the
  command line was told 7.94's verbosity less one and the default version
  intensity. ssl-cert over TLS showed it: the port printed the subject and
  validity only, where 7.94 printed the issuer, key and fingerprints too.
  The prelude now hands the runtime a function that calls that hook, and
  both ask it; the flag remains for the bare states the tests build. No
  ledger entry: the port now does what nmap does.
- **http's 30 conditional tests need `zlib`, not `openssl`** (measured:
  with `openssl` registered the suite still runs 75 of 105 without `zlib`).
  `nse-c-modules-pending` said `openssl`; it is corrected.
- **A fixture port held by this session's own connection.** Locally, an
  outgoing HTTPS connection of the environment held 47302 as its local port
  for the whole session, so the TLS gate could not serve its second row;
  `gen_m65_tls.py` takes `M65_TLS_BASE_PORT` to move the range (the golden
  records no port).

## The lfs step — a minimal `lfs` (`core::nse::lfs`, `core::nse::fspolicy`, `sys::nsefs`, `cli`)

M6.6 D1 (c): `get_path_separator` and `mkdir` through the file policy, which
`http-fetch` needs, so that `--script safe` loads. Phase 0, decisions and the
review: [`docs/LFS-ANALYSIS.md`](docs/LFS-ANALYSIS.md). `lfs` is registered as
`nse_main.cc:566,579-582` registers it: a global and in `package.loaded`,
between `nmapdb` and `lpeg`. This retires
`nse-categories-abort-on-unported-modules` for `safe`, and `all` now stops on
`openssl`. C citations in this section are against `bc4346dd8`, the last
commit to change the C this step reads.

**Gated** by:
- `nse_cli_differential` (`oracle/gen_m64_cli.py`, against 7.94, every run
  under umask 0, so modes are the ones asked for):
  - `lfs`: the fixture `l-lfs.nse`, 30 rows: every `mkdir` result and
    argument error, `io.open` on the same path shapes (`q/.`, `g/.`, `h/`,
    `g/`), a link loop, a path over `PATH_MAX`, `mkdir` of the destination
    itself, byte for byte, and the tree it leaves;
  - `fetch`, `fetch-short`, `fetch-path`: the shipped http-fetch mirroring a
    fixture site through `http-fetch.destination=`, `destination=` and
    `http-fetch.paths=`, including links whose `..` the URL library escapes
    (`..%252F..%252Fesc.html`, `..%255C..%255Cbs.html`). Script output and
    the tree must match: each path, type, mode, size and SHA-256, and each
    link's target; and nothing may appear outside the destination (`stray`).
    The one tolerance: the XML's download list is compared sorted in `fetch`
    and `fetch-short`, since 7.94's own order varies with its parallel crawl
    (5 runs, 4 orders; the review saw 6 in 8).
  - port alone: `only_documented_arguments_open_a_directory_to_scripts`
    (`url=`, `dir=`, `save=`, `path=`, nested and array values designate
    nothing; `destination=` does).
- `scriptload_differential`: 561 / 1 / 49, as 7.94 without `openssl`,
  `libssh2` and `zlib`;
- `nselib_differential`: `unittest.run_tests()` fails on 15 libraries;
- `nse_exit_differential`: `safe` as a `load` block, 352 / 334 / 18 quiet;
  `vuln`, `intrusive`, `exploit` and `all` stop on `openssl`. Every load and
  abort block runs in a network namespace whose only interface is checked
  to be `lo` (`unshare -rn`).
- unit tests in `lfs`, `fspolicy` and `nsefs` (among them
  `a_dangling_link_is_not_written_through` and
  `paths_resolve_as_the_system_calls_resolve_them`), and the
  `nse_scriptargs` fuzz target's output-directory properties.
- **Sabotage, each caught:**
  - `mkdir` without the policy check (nsefs);
  - `allows_mkdir` as `allows(.., true)`, so a named file could become a
    directory (fspolicy, nsefs);
  - the command line designating nothing (the `lfs`, `fetch` and
    `fetch-short` scenarios), or every argument that names a directory
    (`only_documented_arguments_open_a_directory_to_scripts`);
  - `dir` among the designating keys (fspolicy);
  - `mkdir` returning `errno` as a third value, as `io.open` does (the `lfs`
    scenario);
  - `mkdir`'s mode 0777 or 0755 (the `lfs`, `fetch` and `fetch-short`
    trees, under umask 0);
  - `allows_mkdir` refusing a designated directory itself (the `lfs`
    scenario's `base` row);
  - writes through a dangling link, with neither the check nor
    `O_NOFOLLOW` (nsefs).
- **The independent review** (LESSONS #041) ran 18 sabotages of its own: 14
  were caught, and the 4 that survived (both modes, the root, every value
  designating) are caught now. It found B1 below, which blocked the merge,
  and the rest of this section's fixes.

### Divergences from the C

- [x] `lfs-minimal` — `lfs` has `get_path_separator`, `mkdir`, `_COPYRIGHT`,
      `_DESCRIPTION` and `_VERSION`. `dir`, `link` and `rmdir` are absent:
      nil, where nmap has functions (`nse_fs.cc:286-293`). No shipped script
      or library calls them; `link` would void the sandbox's premise that
      scripts cannot create links (`THREAT-MODEL.md`). Pinned by
      `lfs::tests::the_separator_and_info_fields`.
- [x] `lfs-mkdir-through-policy` (security) — nmap's `mkdir` makes any
      directory nmap's privileges allow, usually as root. Here it makes one
      only beneath a designated output directory
      (`nse-output-dirs-documented-args`): the canonical parent joined with
      the name, so `..` and a planted symbolic link do not lead out, and a
      dangling link is `EEXIST`, not followed. Elsewhere it returns
      `nil, "Permission denied"`, the system's refusal, and a path that
      exists outside is refused rather than reported as existing. What does
      not resolve fails as `mkdir(2)` fails, whether or not the script may
      look: a missing parent `ENOENT`, a file on the way `ENOTDIR`, a loop
      `ELOOP`, `PATH_MAX` bytes or more `ENAMETOOLONG`
      (`nse-open-path-shapes-as-the-kernel`). The mode is the C's, 0775
      before the umask. Pinned by
      `nsefs::tests::directories_are_made_beneath_output_dirs_only`,
      `fspolicy::tests::directories_are_made_beneath_output_dirs_only` and the
      `lfs` scenario.
- [x] `nse-write-through-dangling-link` (security) — **found by the review
      (B1), blocking, and fixed in this step.** A name beneath a writable
      root that is a symbolic link leading nowhere: `fopen` creates the
      link's target, wherever it is. Until this step nothing was a writable
      directory, so only a named file could be one; designation made it
      reachable with no race. The review wrote a mirrored page into another
      directory's `authorized_keys` through one planted link. Here a write to
      such a name is refused (`EACCES`), a read finds nothing (`ENOENT`), and
      every file is opened with `O_NOFOLLOW`, so a link swapped in at the
      final name after the check is refused too. Anyone who could write the
      directory before the run could plant the link; scripts cannot. Pinned
      by `nsefs::tests::a_dangling_link_is_not_written_through` (`w`, `a`,
      `w+`, `a+`, `r+`, beneath an output directory and as a named file).
      A link swapped in at an *intermediate* component between the check and
      the open remains the residual risk `THREAT-MODEL.md` names
      (`openat2`'s `RESOLVE_BENEATH` would close it on Linux).
- [x] `nse-open-path-shapes-as-the-kernel` — **a port defect since M6.4c1,
      found by the review (S7), fixed here.** Rust's `Path` drops a trailing
      `.` and separators, and the policy's resolution replaced every lookup
      error with "the parent and the name". So `io.open("f/.", "w")`
      truncated the file `f`, `io.open("q/.", "w")` created `q`,
      `mkdir("nx/.")` created `nx`, a path over `PATH_MAX` that
      canonicalised short was made, and a loop or a file on the way read as
      `ENOENT`. Now a path resolves as `open(2)` and `mkdir(2)` resolve it:
      the lookup's own error (`ENOTDIR`, `ELOOP`, `ENAMETOOLONG`, `ENOENT`
      for `x/.`), `EISDIR` for a creating `fopen` of a name ending in a
      separator, and `ENAMETOOLONG` at `PATH_MAX` bytes, before any lookup.
      Each row was measured against the kernel and 7.94. Pinned by
      `nsefs::tests::paths_resolve_as_the_system_calls_resolve_them` and the
      `lfs` scenario's `dot_*`, `through_a_loop`, `too_long` and `open_*`
      rows.
- [x] `nse-output-dirs-documented-args` (security) — a directory is
      designated for script output only by the arguments the shipped scripts
      document as the folder they save into (`fspolicy::OUTPUT_DIR_ARGS`), by
      full key: `http-fetch.destination`, `http-config-backup.save`,
      `ms-sql-dump-hashes.dir`, `snmp-ios-config.tftproot`, `cics-enum.path`,
      `lu-enum.path`, `vtam-enum.path`, `domino-enum-users.path` and
      `http-domino-enum-passwords.idpath`; and by the short keys
      `stdnse.get_script_args` also accepts where no other shipped script
      reads them: `destination`, `tftproot` and `idpath`. `dir`, `save` and
      `path` are not: other scripts read them as a path on the target
      (`http-phpmyadmin-dir-traversal.dir`, `http-vlcstreamer-ls.dir`, 34
      keys ending in `.path`) or a file-name template (`stuxnet-detect.save`).
      So `ms-sql-dump-hashes.dir=/x` designates `/x`, and `dir=/x` does not:
      that script then cannot save, where nmap saves. Only top-level string
      values count; designation holds for every script in the run, as named
      files do, so `http-fetch.destination=/a,destination=/b` designates both.
      Decided in the lfs step's Phase 0, D1 (a); the five folder arguments
      were added after the review (S5) found the census short. Pinned by
      `fspolicy::tests::only_documented_output_arguments_designate_directories`,
      `only_documented_arguments_open_a_directory_to_scripts` and the
      `nse_scriptargs` fuzz target.
- [x] `nse-output-dir-must-exist` — **closed by D2's step.** At first a
      designated directory had to exist when the run started: nmap's
      http-fetch creates a missing destination, parents and all
      (`create_directory`, `http-fetch.nse:76-89`), and the port refused at
      its top, every save failed, and http-fetch still printed `Successfully
      Downloaded Everything At: DEST/...`. Now an output directory named
      before it exists is designated as its nearest existing ancestor,
      canonical, joined with the rest of the path (a `.` there is dropped, as
      the kernel drops it; a `..` refuses it, `nse-output-dir-dotdot-refused`);
      the missing directories above it may be made, each itself and nothing
      beside it (`FsPolicy::creatable`). Measured end to end against
      7.94 with a fresh `new/deeper/dest`: the same tree and output. Pinned by
      the `fetch-new` scenario,
      `nsefs::tests::an_output_dir_that_does_not_exist_yet_can_be_made`,
      `output_dirs_must_be_directories_or_plain_names_beneath_one` and
      `fspolicy::tests::the_missing_way_to_an_output_dir_is_creatable_and_no_more`.
- [x] `nse-named-values-grant-files` (security) — **closed by D2's step**
      (`docs/LFS-ANALYSIS.md` §8), by `nse-file-args-documented`. From M6.4c1
      to here every `--script-args` value that named a local file, at any
      depth, was readable and writable by every script in the run
      (`fspolicy::named_values`). Some arguments are paths on the target:
      given `http-phpmyadmin-dir-traversal.file=/etc/passwd`, the port handed
      this host's `/etc/passwd` to every script, writable. Found in the lfs
      step's Phase 0; decided D2 (a), fix next, in its own step.
- [x] `nse-file-args-documented` (security) — a value opens a file to
      scripts only under an argument the shipped scripts open as a local
      file, from a census of every argument read and every `io.open` and
      `io.lines` in the shipped tree: `fspolicy::READ_FILE_ARGS` (53 keys,
      readable: `userdb`, `passdb`, `brute.credfile`, `dns-brute.hostlist`,
      `jdwp-inject.filename`, `targets-xml.iX`, ...) and `WRITE_FILE_ARGS`
      (20 keys, readable and writable: the `*.outfile`s,
      `ajp-request.filename`, the `*.map_path`s, ...). By full key, and by
      the short key `stdnse.get_script_args` also accepts only where every
      shipped reader of that short key opens a local file as the table
      grants: never `file` (three scripts read it as a file on the target),
      and `filename` only to read, since `ajp-request.filename` writes:
      under nmap, `filename=/x` also makes ajp-request write `/x`; here
      ajp-request cannot. Only top-level string values count:
      `nested={userdb=/x}` and `{/x}` grant nothing. A read value may name
      any file but a directory (nmap reads `userdb=/dev/null`). A local path
      under an argument the census missed opens nothing, where nmap opens
      it; a value a script looks up with `nmap.fetchfile` alone is found
      beneath the data directories, readable already. A grant holds for
      every script in the run, as nmap's arguments do: binding a key to the
      scripts that read it, which the lfs review suggested, is not done.
      The census is `CENSUS` in `fspolicy`'s tests, each key with the line
      that reads it. Pinned by
      `fspolicy::tests::the_census_cites_the_lines_that_read_each_key`,
      `the_tables_are_the_census` (with a pinned list of target-path and
      template keys never to list),
      `every_reader_of_a_short_key_opens_a_local_file`,
      `only_local_file_arguments_name_files`, `the_tables_are_disjoint`, the
      CLI's `only_local_file_arguments_open_their_files` and the
      `nse_scriptargs` fuzz target. The D2 review found
      `jdwp-inject.filename` missing (M1), a device refused (L1), and the
      tables' contents unpinned (L2): fixed.
- [x] `nse-write-overlapping-data-dirs` (security) — the lfs review's
      hardening, done in D2's step and widened by D2's review (H2, M2).
      Nothing writable may overlap what nmap loads: an output directory, a
      missing directory on the way to one, or a file named for writing is
      refused when it overlaps
      - a data directory in the search (`--datadir`, `NMAPDIR`, `~/.nmap`,
        the executable's directory and `../share/nmap`, the install
        directory), **whether or not it exists**: an absent one is
        protected where it would be, as the next run loads it. So
        `destination=$HOME` is refused, and `destination=~/.nmap/nselib`;
      - what a link leads to, at a data directory's top or anywhere beneath
        its `nselib/` and `scripts/`, followed out, up to 65,536 entries;
      - a script this run loads (`--script ~/dev/mine.nse`);
      - on Unix, any of those files by device and inode, so a hard link to
        one is refused by any name.

      nmap has no such rule, so `http-fetch.destination=/usr/share/nmap/nselib`
      mirrors a server into the libraries there and saves nothing here. Each
      refusal, and each output directory that cannot be designated, is
      reported on standard error before the scan (`NSE: Warning: scripts may
      not write to P: it overlaps the data directory D.`, or `... it
      overlaps T, which L leads to.`), which nmap does not print. The set is
      worked out only when something writable was named. **Residual:** a
      hard link to a data file planted *beneath* an output directory
      (checked by name only for named files; with the kernel's
      `protected_hardlinks`, only someone who can already write the data
      file can make one); an absent data directory with `..` in its missing
      part; links past the 65,536-entry bound; hard links on Windows.
      Pinned by `nsefs::tests::nothing_writable_overlaps_a_data_directory`
      (a linked `nselib` too),
      `a_data_directory_that_does_not_exist_yet_is_protected`,
      `nested_links_hard_links_and_chosen_scripts_are_protected` and the
      CLI's `only_local_file_arguments_open_their_files` (`HOME` pointed at
      a scratch directory with no `~/.nmap`; a chosen script named in
      `outfile`); each fix sabotaged and caught.
- [ ] `nse-output-dir-dotdot-refused` — an output directory named before it
      exists, with `..` in its missing part (`DEST/new/../dest2`), or with a
      missing part that is a link leading nowhere, is not designated: what
      `..` means depends on what is created later, and a link leading
      nowhere could be pointed anywhere. With `..`, 7.94's http-fetch makes
      `DEST/new` and writes beneath `DEST/dest2` (a 21-entry tree, measured
      by D2's review), and the port saves nothing and says why on standard
      error. Through a link leading nowhere 7.94 saves nothing either (the
      same tree, measured by the review); the port adds the warning. A `.` there is dropped, as the kernel drops it, and matches
      7.94. Pinned by
      `nsefs::tests::output_dirs_must_be_directories_or_plain_names_beneath_one`.
- [ ] `nse-fetchfile-dotdot-refused` — `nmap.fetchfile("../../../etc/hostname")`
      resolves outside the data directories; 7.94 then reads the file, and
      the port refuses the open, since the policy reads beneath the data
      directories only. Older than D2; found by its review (O1).
- [ ] `nse-loadfile-file-args` — `mysql-audit.filename`,
      `http-devframework.fingerprintfile` and smb-psexec's `config` name a
      Lua file the script runs with `loadfile`, which scripts do not have
      here (`require-searches-only-nselib`), so those scripts fail on it
      whatever the policy says. If `loadfile` is ever ported, they become
      read keys in `fspolicy::READ_FILE_ARGS` (D2's review, O3).
- [ ] `nse-libssh2-key-file-args` — `ssh.privatekeys` and `ssh.publickeys`
      (table values, which the top-level string rule does not cover) and
      `ssh-run.privatekey` name local key files; they will need grants when
      `libssh2` is ported (D2's review, O2).
- [ ] `nse-supermicro-default-out-cwd` — without `out`, supermicro-ipmi-conf
      writes `<ip>_bmc.conf` into the working directory, which scripts may not
      write; nmap writes it. Older than D2; found by its review (O4), not
      verified end to end.
- [ ] `lfs-bad-argument-naming` — as `nmapdb-bad-argument-naming`: a bad
      argument names the function `'mkdir'` when Lua code called it and
      `'lfs.mkdir'` from a C function such as `pcall`. 7.94 names it as
      `getfuncname` describes the call, so they agree on a direct
      `lfs.mkdir(...)`, `pcall` and tail calls, and differ through an alias
      (`local m = lfs.mkdir; m()`: `'m'`), a field of another table (`'f'`),
      a global (`'MKD'`) and a method call (`lfs:mkdir()`: `calling 'mkdir'
      on bad self`). Measured by the review (S6).
- [ ] `nse-templated-output-paths` — `stuxnet-detect.save` is a file-name
      template (`%h`, `%v`) and `hostmap.prefix` a prefix; D2's census adds
      `ldap.savesearch` and `ldap.saveprefix` (ldap-search and ldap-brute
      append `_IP_PORT` and a suffix). None names the file the script
      writes, so none is a named file, and none of the four scripts can
      save; nmap saves. Older than this step; found by the review (S5).
- [ ] `nse-whois-ip-cache-in-datadir` — whois-ip keeps its cache beside
      `nmap-services` (`whois-ip.nse:1766-1767`), in a data directory, which
      is read-only to scripts, so it runs uncached. Older than this step;
      found by the review (S5).
- [ ] `nse-fs-windows-errno-text` — on Windows a failure's text and code are
      `FormatMessage`'s and Win32's (`Cannot create a file when that file
      already exists.`, 183), where nmap's CRT gives `strerror`'s and
      `errno`'s (`File exists`, 17), for `lfs.mkdir` and `io.open` alike.
      Unvalidated on Windows, as the port is (the review, S10).
- [ ] `nse-fs-windows-unc-canonicalize` (security) — on Windows a path is
      canonicalised before the policy decides, so a script-supplied
      `\\host\share\x` makes the system open an SMB session, which can leak
      the user's NTLM credentials, before the refusal. Older than this step
      (`io.open`); `mkdir` adds a way in. Fix: refuse UNC and device prefixes
      by their bytes, before touching the file system (the review, S10).

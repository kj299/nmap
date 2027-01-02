# M4 packet-parse differential oracle

Milestone 4's load-bearing `core` is **library-shaped** — packet parse (`PacketParser`
+ the per-protocol header classes) and response→port-state classification are
*functions*, not a CLI. So the M4 oracle is a **`cando`-style function-level
differential** (PLAYBOOK Phase 2 / synthesis Step 0.5), not the binary-stdout diff the
M1–M3 connect/`-sV` oracles used: feed the *same* packet bytes to a thin C harness that
links nmap's real `libnetutil` and to the Rust parser, and compare their **canonical
projections**.

This is the **unprivileged** half of the M4 oracle (the approved plan): it runs on the
Linux CI runner with no raw sockets, no Npcap, no Administrator — it exercises pure
parse/classify logic over a fixed byte corpus. The **privileged** half (live raw
send/capture vs C nmap) runs only in the Windows+Npcap real-run gate and is out of
scope here.

## Status

- ✅ **Corpus generator** (`gen_corpus.py`) — 18 vectors, dependency-free, weighted to
  the untrusted-input hazards (truncation, integer boundaries) plus the two Phase-0
  latent-bug triggers. Regenerate with `python3 gen_corpus.py`.
- ✅ **Oracle build de-risked** (see recipe below) — the parse path is nearly
  self-contained; it compiles with `nbase` configured + a minimal `pcap.h` stub.
- ✅ **C oracle harness built** (`oracle/`, `oracle/build.sh`) — links nmap's real
  `IPv4Header` and emits the projection; unused-method symbols inert-stubbed
  (`oracle/stubs.cc`) to avoid a libpcap/dnet link. Build needs `-DHAVE_CONFIG_H`
  (the one flag that makes `nbase.h` include its generated config), `nbase`
  configured, and the `pcap.h` stub.
- ✅ **IPv4 differential wired** — `ipv4_vectors/` (18 IPv4-layer inputs) run through
  the C oracle produce `ipv4_golden/`; the Rust parser's projection is asserted equal
  to that golden by `crates/core/tests/ipv4_differential.rs` (runs in normal
  `cargo test`, no C toolchain needed at test time — the C was run once to produce the
  golden, satisfying "validate every vector against the C first"). Regenerate the
  golden with `oracle/build.sh` when the format or reference changes.
- ✅ **Every header module wired the same way** — `tcp`, `udp`, `icmp`, `ip6`,
  `eth` and `arp` each have `*_vectors/` and a C-produced `*_golden/`. So do the
  packet builder (`build_*`), receive-side validation (`validate_*`), response
  classification (`classify_*`), IP-ID sequencing (`ipid_*`) and the whole-packet
  walk (`pkt_vectors/`, `pkt_random_*`, `pkt_golden/`). Each is asserted by a
  `crates/core/tests/*_differential.rs`. The leaf modules `core::bytes` /
  `core::checksum` needed no packet oracle (pure logic / RFC 1071 vectors).
- ✅ **The packet-walk golden is re-derived in CI** — `regen_pkt_golden.sh --check`
  rebuilds `oracle/parse_oracle`, regenerates the vectors and golden, and fails
  if the committed files differ, so a hand-edited golden cannot pass.
- ✅ **So is the receive-validation golden** (IPv6 scans step a) —
  `regen_validate_golden.sh --check` rebuilds `oracle/validate_oracle`, whose IPv6
  path compiles netutil.cc's own extension-header walk (copied out by name at
  build time, `oracle/build_validate_oracle.sh`), and regenerates `validate_*`
  and the 4,000-packet `validate_random_*` IPv6 corpus. Five hand vectors and two
  classes of the random corpus are where the port fixes the C
  (`recv-validate6-non-initial-fragment`, `recv-validate6-trailer-trim`); their
  golden stays the C's and `validate_differential.rs` pins the port's answer.

## Projection format (the canonical shape both sides emit)

One line per parsed header, in layer order, then a trailer. Only the *load-bearing*
semantic fields are projected — the same philosophy as the M1 `project.py`: enough to
catch a real regression (a mis-parsed field, a wrong length, a header the C accepted
that the port dropped or vice-versa), nothing so incidental that it manufactures
divergence.

```
hdr <index> <type> len=<header_bytes>
  ip4 src=<a.b.c.d> dst=<a.b.c.d> proto=<n> ihl=<n> totlen=<n>
  tcp sport=<n> dport=<n> flags=<hex> win=<n>
  udp sport=<n> dport=<n> ulen=<n>
  icmp type=<n> code=<n>
  ...
result <ok|err:<reason>>          # err = a parse that terminated early / rejected
```

A malformed/truncated input projects the headers parsed *up to* the failure plus
`result err:<reason>` — so "the C aborts here but the port degrades" shows up as a
difference in the trailer, not a crash. `result ok` means the whole packet parsed.
Product-of-DB-version fields do not exist at this layer, so (unlike `-sV`) the full
projection is compared.

## C oracle harness — build recipe (de-risked at Phase 0)

The parse path (`PacketParser.cc` + the header `.cc` files) is almost dependency-free.
What Phase-0 probing established it needs:

1. **`nbase` configured** — `nbase.h` includes the autotools-generated
   `nbase_config.h`. Generate it once: `( cd ../../../.. /nbase && ./configure )`
   (runs in <60 s on the CI image; no extra packages).
2. **Include paths:** `-I../../../../libnetutil -I../../../../nbase
   -I../../../../libdnet-stripped/include` plus a **stub `pcap.h`** on the path *before*
   the system/bundled one. `libnetutil/netutil.h` `#include <pcap.h>` only for the
   opaque `pcap_t` and `struct pcap_pkthdr` *declarations* — the parse path never
   *calls* libpcap — so `oracle/pcap_stub.h` (a ~10-line forward-decl shim) satisfies it
   without dragging in the real capture library and its header conflicts. The two
   residual declaration clashes Phase-0 hit (nbase's `gettimeofday` decl vs glibc; a
   `unistd` getopt path via `dnet/os.h`) are resolved with the stub + a
   `-D_GNU_SOURCE`/order fix, documented in `oracle/build.sh` when it lands.
3. **Link** `PacketParser.o` + the header-class `.o`s into `oracle/parse_oracle`; it
   reads a hex packet on stdin and writes the projection above on stdout.

`oracle/` holds the harnesses this recipe produced: `build.sh` and `parse_oracle.cc`,
plus `classify_oracle.cc`, `ipid_oracle.cc`, `validate_oracle.cc` and the vector
generators (`gen_*.py`).

## Wiring the differential (per module, once the harness exists)

For each `core::headers::*` / `core::packet_parser` slice, the Rust side grows a tiny
`--project-packet` mode (or a test binary) emitting the same projection, and:

```
for v in corpus/*.hex; do
  diff <(./oracle/parse_oracle < "$v") <(nmap-rs --project-packet < "$v") \
    || echo "DIVERGENCE: $v"   # triage: Rust bug -> fix, or C bug -> DIVERGENCES.md
done
```

Per the kit, **validate every vector against the C first** (a wrong vector that
"passes" teaches nothing): the C harness's projection is the golden output, captured and
versioned in the `*_golden/` directories (and `pkt_golden/`) beside each vector set; a **hidden acceptance set**
(vectors not in this committed corpus) guards against overfitting. The two bug-trigger
vectors are the exception that proves the rule — there the C and Rust projections
*must diverge* (the C overflows / aborts; the port degrades safely), and that divergence
is asserted, ledgered in `DIVERGENCES.md` (`udp-checksum-no-fixed-buffer`,
`parse-no-fatal-on-hostile`), not matched.

## Slow hosts

`slow_host.py PORT-BINARY` runs nmap 7.94 and the port against a host whose answers
take up to 1.5 s, most longer than the first timeout, and compares each port's state and reason, the
probes sent and the time taken. The host is the script itself, in a network namespace of
its own, so nothing leaves the machine. Needs root and `/dev/net/tun`.

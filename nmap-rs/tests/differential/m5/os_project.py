#!/usr/bin/env python3
"""Canonical projection of an nmap `-O` fingerprint, for the M5 differential.

Both C nmap and nmap-rs are asked to fingerprint the same loopback host. What must
agree is the *observed fingerprint* — the thirteen tests and their attributes — because
that is the entire input to OS matching. Everything else in the output is decoration.

Three classes of field are stripped, and each for a stated reason rather than to make the
diff pass:

  * The `SCAN(...)` line: scanner version, date, timestamp, and the ports/interface this
    particular run happened to choose. None of it describes the target's stack.
  * `SEQ`'s `SP`, `GCD` and `ISR`: these summarise the *randomness* of the target's ISN
    generator, sampled over six probes. Two runs against the same host legitimately differ
    here — that is the property being measured. `TI`/`CI`/`II`/`TS` are kept, because those
    classify the counter's behaviour and are stable.
  * `T`/`TG`: the reconstructed initial TTL depends on the measured hop count, which on
    loopback is 0 for both but is not guaranteed identical off-loopback.

Everything else — OPS, WIN, ECN, T1-T7, U1, IE, and SEQ's classification attributes —
must match exactly. Those are the fields that carry the identifying signal.
"""
import os
import re
import sys

# Attributes whose value is a sample of randomness rather than a property of the stack.
VOLATILE = {
    "SEQ": {"SP", "GCD", "ISR"},
}
# `SEQ`'s IP-ID classification attributes. Their *values* are properties of the target's
# counters and must agree. Their *presence* is not comparable between the two tools: each
# needs at least two usable IP-ID samples, and C nmap discards the sample from any probe it
# retransmitted ("Retransmitted ipid is useless", osscan2.cc) — so under packet loss it
# emits fewer of these than a run that lost nothing. This port re-sends the whole battery
# per round instead of retransmitting individual probes, so its samples always come from
# first transmissions. Comparing presence would therefore diff the two tools' luck rather
# than their fidelity. Compared when both sides have them; skipped when only one does.
PRESENCE_OPTIONAL = {("SEQ", "TI"), ("SEQ", "CI"), ("SEQ", "II")}

# `U1`'s *response* is run-dependent on loopback. The probe is a UDP datagram to a closed
# port; the response is an ICMP port-unreachable, and whether it is elicited and captured
# inside the scan window is a race that C nmap and nmap-rs — which run seconds apart — can
# lose independently. The same commit has produced a run where both tools saw the response
# and a run where only one did. So when the two sides disagree on whether `U1` got a
# response at all (`R=Y` vs `R=N`), that is sampling luck, not a fidelity divergence, and
# the test is skipped. When BOTH saw a response its attributes are still compared in full,
# and a `U1` test missing entirely from one side is still caught (a broken battery, not a
# race). Same spirit as PRESENCE_OPTIONAL.
RESPONSE_OPTIONAL_TESTS = {"U1"}

# `SEQ`'s `TS` is a *measured frequency*: the timestamp counter's rate, derived from how
# much it advanced across six probes spread over half a second. The two tools run
# seconds apart, so their measurement windows differ and the value can land one bucket
# either side — the same reason `ISR` is stripped. Its non-numeric forms are different in
# kind: `U` means the option was absent and `0` means the counter was zero, and both are
# stable properties of the stack rather than samples, so they are kept and compared.
STABLE_TS = {"U", "0"}
# Attributes stripped from every test.
VOLATILE_ANY = {"T", "TG"}
# `SEQ`'s `II` on a host whose IP IDs come from per-CPU counters. FreeBSD fills a
# datagram without DF from a counter per CPU, each started at random (`ip_fillid`,
# sys/netinet/ip_id.c, with net.inet.ip.random_id at its default 0). `II` classifies
# the two IE replies' IDs: from one CPU they step by one (`I`); from two the step is
# random (`RI`, or `BI`). Which it is samples the scheduler, run to run, like `SP`.
# What is not a sample is whether the IDs are a counter at all, so a counter class
# against `Z` or a constant is still a divergence. run_os_differential.sh turns this
# on for FreeBSD only, through OS_PROJECT_PER_CPU_IPID=1; Linux stays strict.
PER_CPU_IPID = os.environ.get("OS_PROJECT_PER_CPU_IPID") == "1"
COUNTER_CLASSES = {"I", "RI", "BI", "RD"}

# Tests to compare. SCAN is metadata about the run, not the target.
SKIP_TESTS = {"SCAN"}

TEST_RE = re.compile(r"([A-Z0-9]+)\(([^)]*)\)")


def extract(text):
    """Pull the fingerprint text out of either tool's output.

    C nmap wraps it in `OS:`-prefixed continuation lines; nmap-rs prints the tests one
    per line. Both reduce to the same `NAME(A=v%B=v)` soup.
    """
    joined = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("OS:"):
            joined.append(line[3:])
        elif TEST_RE.fullmatch(line):
            joined.append(line)
    return "".join(joined)


def project(text):
    """Canonical `TEST(ATTR=VAL%...)` lines, sorted, with volatile fields removed.

    Both tools print the tests of every round, a result that came back once only
    (`mergeFPs`), so a test has as many lines as it had results. All count: lines that
    differ in volatile fields alone become one here.
    """
    out = set()
    for name, body in TEST_RE.findall(extract(text)):
        if name in SKIP_TESTS:
            continue
        drop = VOLATILE.get(name, set()) | VOLATILE_ANY
        attrs = []
        for pair in body.split("%"):
            if not pair:
                continue
            key, _, value = pair.partition("=")
            if key in drop:
                continue
            if name == "SEQ" and key == "TS" and value not in STABLE_TS:
                continue
            attrs.append(pair)
        out.add(f"{name}({'%'.join(attrs)})")
    return "\n".join(sorted(out))


def self_test():
    c = (
        "OS:SCAN(V=7.94%D=8/23%OT=22%CT=1%CU=38291%TM=6A8A)SEQ(SP=101%GCD=1%ISR=109%TI=Z\n"
        "OS:%CI=Z%II=I%TS=21)T1(R=Y%DF=Y%T=40%S=O%A=S+%F=AS%RD=0%Q=)\n"
    )
    rs = "SEQ(SP=F7%GCD=2%ISR=FF%TI=Z%CI=Z%II=I%TS=21)\nT1(R=Y%DF=Y%T=40%S=O%A=S+%F=AS%RD=0%Q=)\n"
    a, b = project(c), project(rs)
    assert a == b, f"self-test failed:\n{a}\n---\n{b}"
    # A real disagreement must still be caught.
    bad = rs.replace("F=AS", "F=A")
    assert project(bad) != a, "self-test failed: a real divergence was masked"
    # And a volatile-only difference must not be.
    assert "SP=" not in a and "SCAN" not in a and "T=40" not in a
    # Every result of every round counts, and one seen twice counts once.
    multi = "T4(R=N)\nT4(R=Y%DF=Y)\n"
    assert project(multi + multi).count("T4(") == 2
    assert compare(multi, multi) == []
    assert compare("T4(R=Y%DF=Y)", multi) != [], "a round's own result was masked"
    assert compare(multi, "T4(R=Y%DF=Y)") != [], "a result of 7.94's was masked"
    # U1 unanswered in one round only, and by one tool only, is that race still.
    assert compare("U1(R=Y%DF=N)", "U1(R=N)\nU1(R=Y%DF=N)") == []
    assert compare("U1(R=Y%DF=N)", "U1(R=N)\nU1(R=Y%DF=Y)") != []
    # A numeric TS is a measurement and is dropped; U/0 are classifications and are kept.
    assert "TS=" not in project("SEQ(TI=Z%TS=21)")
    assert "TS=U" in project("SEQ(TI=Z%TS=U)")
    assert "TS=0" in project("SEQ(TI=Z%TS=0)")
    # Stripping TS must not blind the gate to the attributes that carry the signal.
    assert project("SEQ(TI=Z%TS=21)") != project("SEQ(TI=I%TS=21)")

    # An IP-ID attribute only one side sampled is sampling luck, not a divergence...
    assert compare("SEQ(TI=Z%CI=Z)", "SEQ(TI=Z%CI=Z%II=I)") == []
    # ...but a value both sides have and disagree on IS one.
    assert compare("SEQ(TI=Z%II=I)", "SEQ(TI=Z%II=RD)") != []
    assert compare("SEQ(TI=Z)", "SEQ(TI=I)") != []
    # And a non-optional attribute missing from one side is still caught.
    assert compare("T1(R=Y%DF=Y)", "T1(R=Y)") != []
    assert compare("T1(R=Y)", "T1(R=Y)") == []
    # A whole missing test is caught.
    assert compare("T1(R=Y)\nU1(R=Y)", "T1(R=Y)") != []
    # A U1 response seen by only one side (the loopback ICMP-unreachable race) is skipped...
    assert compare("U1(R=Y%DF=N%IPL=164%UN=0%RIPL=G)", "U1(R=N)") == []
    assert compare("U1(R=N)", "U1(R=Y%DF=N%IPL=164)") == []
    # ...both no response agree...
    assert compare("U1(R=N)", "U1(R=N)") == []
    # ...but when BOTH responded, the content is still compared, and a real divergence caught.
    assert compare("U1(R=Y%DF=N)", "U1(R=Y%DF=Y)") != []
    assert compare("U1(R=Y%DF=N%IPL=164)", "U1(R=Y%DF=N%IPL=164)") == []
    # The response-race tolerance is U1-only: a T-test response mismatch is still a divergence.
    assert compare("T4(R=Y%DF=Y)", "T4(R=N)") != []
    # Per-CPU IP-ID counters (FreeBSD): II's counter classes are a sample...
    assert compare("SEQ(II=RI)", "SEQ(II=I)", per_cpu_ipid=True) == []
    assert compare("SEQ(II=I)", "SEQ(II=BI)", per_cpu_ipid=True) == []
    # ...but a counter against zeros is still a divergence, and so is TI or CI...
    assert compare("SEQ(II=Z)", "SEQ(II=I)", per_cpu_ipid=True) != []
    assert compare("SEQ(TI=RI)", "SEQ(TI=I)", per_cpu_ipid=True) != []
    # ...and without the flag (Linux) II is compared exactly.
    assert compare("SEQ(II=RI)", "SEQ(II=I)", per_cpu_ipid=False) != []
    print("os_project.py self-test OK")


def parse(text):
    """`{test: [{attr: value}, ...]}` after stripping the volatile fields."""
    out = {}
    for line in project(text).splitlines():
        name, _, rest = line.partition("(")
        attrs = {}
        for pair in rest.rstrip(")").split("%"):
            if pair:
                k, _, v = pair.partition("=")
                attrs[k] = v
        out.setdefault(name, []).append(attrs)
    return out


def compare(c_text, rs_text, per_cpu_ipid=None):
    """Differences that represent a fidelity divergence. Empty list means agreement."""
    if per_cpu_ipid is None:
        per_cpu_ipid = PER_CPU_IPID
    c, rs = parse(c_text), parse(rs_text)
    problems = []

    for name in sorted(set(c) | set(rs)):
        if name not in c:
            problems.append(f"{name}: only nmap-rs emitted this test")
            continue
        if name not in rs:
            problems.append(f"{name}: only C nmap emitted this test")
            continue
        ours, theirs = rs[name], c[name]
        # A U1 response seen by only one side is a loopback race, not a divergence: an
        # unanswered U1 is set aside where there is an answered one to compare.
        if name in RESPONSE_OPTIONAL_TESTS:
            answered = [[t for t in side if t.get("R") != "N"] for side in (theirs, ours)]
            if not all(answered):
                continue
            theirs, ours = answered
        # Each result of either side must be one of the other's.
        for t in theirs:
            problems += min((differences(name, t, o, per_cpu_ipid) for o in ours), key=len)
        for o in ours:
            problems += min((differences(name, t, o, per_cpu_ipid) for t in theirs), key=len)
    return list(dict.fromkeys(problems))


def differences(name, c, rs, per_cpu_ipid):
    """How one result of a test differs between the tools."""
    problems = []
    for attr in sorted(set(c) | set(rs)):
        in_c, in_rs = attr in c, attr in rs
        if in_c and in_rs:
            if (
                per_cpu_ipid
                and (name, attr) == ("SEQ", "II")
                and {c[attr], rs[attr]} <= COUNTER_CLASSES
            ):
                continue  # which CPUs answered, not fidelity: see PER_CPU_IPID
            if c[attr] != rs[attr]:
                problems.append(f"{name}.{attr}: C nmap={c[attr]!r} nmap-rs={rs[attr]!r}")
        elif (name, attr) in PRESENCE_OPTIONAL:
            continue  # sampling luck, not fidelity — see PRESENCE_OPTIONAL
        else:
            who = "C nmap" if in_c else "nmap-rs"
            problems.append(f"{name}.{attr}: only {who} emitted this attribute")
    return problems


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        self_test()
    elif len(sys.argv) == 3:
        issues = compare(open(sys.argv[1]).read(), open(sys.argv[2]).read())
        for i in issues:
            print(i)
        sys.exit(1 if issues else 0)
    else:
        result = project(sys.stdin.read())
        # No trailing newline when empty: an empty projection must be detectably empty,
        # not a one-byte file that a `test -s` check would call non-empty.
        sys.stdout.write(result + "\n" if result else "")

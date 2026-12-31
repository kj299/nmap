#!/usr/bin/env python3
"""Differential harness — run the C oracle and the Rust rewrite over the same
input matrix, normalize both, and diff. Divergences are *triaged*, not blindly
failed: the C may itself be buggy (the prime directive), so a difference is a
question — "Rust bug, or intentional fix of a C defect?" — and the intentional
ones live in a ledger (DIVERGENCES.md) that suppresses them on future runs.

FIXTURES MUST BE STATELESS ACROSS CASES (LESSONS #028). Every case in a matrix
usually runs against one shared fixture — a listener, a server, a temp tree. If
that fixture holds anything with a bounded queue (a listen backlog, a thread
pool, a connection or file-handle limit), it must be drained or reset between
cases. Otherwise the fixture's meaning drifts as the matrix runs: nmap's
differential bound "open" ports with `listen(16)` and never accepted, so the
17th connection was dropped instead of answered, and the case with the tightest
retry budget reported a plainly-open port as `filtered` at case 14 of 16. It
reproduced on every run and looked exactly like a fidelity bug in the rewrite.

The diagnostic that saves the time: **a case that fails deterministically inside
the harness but will not reproduce against a hand-rolled fixture is pointing at
the harness's shared state, not at the code under test.** Deterministic is not
the same as caused-by-the-diff — a queue that fills at the same point every run
fails just as repeatably as a logic bug.

PIN THE DATA FILES, NOT JUST THE BINARY (LESSONS #029). A data-driven tool --
one that reads a services database, signature file, dictionary or ruleset --
gets most of its behaviour from those files, and the oracle binary will load
whatever copy it finds installed. If the rewrite reads the copy in the
repository, the two are comparing different inputs and every difference in the
data shows up as a difference in the code. Pass the tool's own flag (nmap's
`--datadir`) in the oracle wrapper, and regenerate goldens the same way.

The tell that saves the time: **a divergence that appears only past some
threshold -- the tail of a ranking, the longest inputs, the rarest branch -- is
more often a data mismatch than a logic bug.** Shared data files usually agree
on the common cases and drift at the margins, which is exactly the shape a
subtle algorithm bug also has. nmap's port ranking matched for the top 250
ports and diverged at 500, which read as a tie-break bug and was two versions
of nmap-services disagreeing about one port's ratio.

TOLERANCES ARE SCOPED, AND THEIR MEMBERSHIP IS PINNED (LESSONS #048). A rule that
makes a ledgered difference compare equal (`--tolerances FILE`, [[tolerance]]
entries; see normalize.py) applies only to the case ids it lists. A listed case
that now matches WITHOUT its tolerance fails as STALE-TOLERANCE: the port has
changed, so the ledger entry and the tolerance must be revisited, not left to
widen silently. nmap's LPeg corpus tried its tolerances on every differing row;
they reached 5,906 rows, and an argument-number regression passed on all of
them.

Two comparison modes:
  * same-binary-both-platforms: --oracle and --rust are real binaries.
  * oracle-substitution: when the reference can't run here, point --oracle at a
    wrapper that emits the captured golden output (see harnesses/golden).

Matrix (TOML or JSON): a list of cases, each with a name and argv, e.g.

  [[case]]
  name = "listen-sockets"
  args = ["-nP", "-iTCP"]
  # optional: stdin = "...", env = {FOO="bar"}, timeout = 10

A CASE THAT PRINTS NOTHING MATCHES ITSELF (LESSONS #061). When both sides are
silent only the exit code was compared, and under --ignore-exit nothing was.
That is also what a dead fixture, or a wrapper whose first command fails, looks
like. Such a case is SILENT, which fails, unless it says `silent = true`. One
that says so and prints is NOT-SILENT, which fails too: the key asserts.

Usage:
  diff_run.py --oracle PATH --rust PATH --matrix FILE [--ledger DIVERGENCES.md]
              [--tolerances FILE] [--sort] [--mask-numbers]
              [--fixture-check CMD] [--json]
  diff_run.py --self-test

  --fixture-check CMD  a shell command that exits 0 while whatever the cases
                       observe is up. Run before the first case and after the
                       last; either failing means nothing was compared

Exit: 0 = all match or all divergences are ledgered; 1 = unexplained divergence,
      a stale tolerance, or a SILENT or NOT-SILENT case; 2 = nothing was judged:
      usage, a binary or matrix that cannot be read, a dead fixture, a crash.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import subprocess
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import normalize as N  # noqa: E402


def run_cli(main):
    """Run `main` and exit with its status, or 2 when it could not judge: a
    refusal (`sys.exit("error: ...")`, which Python turns into 1) or a crash.
    Exit 1 means "I compared, and they differ" (LESSONS #061)."""
    try:
        rc = main()
    except SystemExit as e:
        if not isinstance(e.code, str):
            raise
        print(e.code, file=sys.stderr)
        rc = 2
    except Exception:  # noqa: BLE001 - the point is that no crash reads as a verdict
        traceback.print_exc()
        rc = 2
    sys.exit(rc)


def fixture_alive(cmd):
    """Does --fixture-check's command say the fixture is up?"""
    return subprocess.run(cmd, shell=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL).returncode == 0


def load_matrix(path):
    if path.endswith(".json"):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data["case"] if isinstance(data, dict) and "case" in data else data
    try:
        import tomllib
    except ModuleNotFoundError:
        sys.exit("error: TOML matrix needs Python 3.11+ (tomllib); use a .json matrix instead")
    with open(path, "rb") as f:
        data = tomllib.load(f)
    return data.get("case", data if isinstance(data, list) else [])


def load_ledger(path):
    """Case names marked as known-intentional divergences. The ledger is
    human-readable Markdown; we harvest lines like `- [x] case-name: reason`."""
    known = set()
    if path and os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            s = line.strip()
            if s.startswith(("- [x]", "* [x]")):
                body = s[5:].strip()
                name = body.split(":", 1)[0].strip().strip("`")
                if name:
                    known.add(name)
    return known


def run_one(binary, case, default_timeout=15):
    argv = [binary] + [str(a) for a in case.get("args", [])]
    env = dict(os.environ)
    env.update({k: str(v) for k, v in case.get("env", {}).items()})
    try:
        p = subprocess.run(
            argv,
            input=case.get("stdin", "").encode() if case.get("stdin") else None,
            capture_output=True,
            timeout=case.get("timeout", default_timeout),
            env=env,
        )
        return p.stdout.decode("utf-8", "replace"), p.returncode
    except subprocess.TimeoutExpired:
        return "<<TIMEOUT>>\n", 124
    except FileNotFoundError:
        sys.exit(f"error: binary not found: {binary}")
    except (IsADirectoryError, PermissionError) as e:
        # A directory has the +x bit set, so `-x` checks pass and it reaches
        # exec, which fails here. Without this a directory arg would surface as an
        # empty-output "divergence" downstream, not a clear error (LESSONS #11).
        sys.exit(f"error: not a runnable binary: {binary} ({e.__class__.__name__})")


def require_binary(path, label):
    """Fail fast with a clear message if `path` is not a regular executable file.
    A directory passes `os.access(_, X_OK)`, so check `isfile` explicitly."""
    if not os.path.isfile(path):
        sys.exit(f"error: --{label} is not a file: {path!r} "
                 f"(a directory or missing path, not a runnable binary)")
    if not os.access(path, os.X_OK):
        sys.exit(f"error: --{label} is not executable: {path!r}")


def compare(oracle_bin, rust_bin, matrix, ledger, sort, mask_numbers, ignore_exit=False,
            tolerances=()):
    known = load_ledger(ledger)
    results = []
    for case in matrix:
        name = case["name"]
        o_out, o_rc = run_one(oracle_bin, case)
        r_out, r_rc = run_one(rust_bin, case)
        norm = lambda t, tol=(): N.normalize_text(t, sort=sort, strip_blank=True,
                                                   mask_numbers=mask_numbers,
                                                   case_id=name, scoped=tol)
        o_n, r_n = norm(o_out, tolerances), norm(r_out, tolerances)
        used = [t[0] for t in tolerances if name in t[3]]
        # Fidelity is stdout AND exit code: a rewrite that prints the right thing
        # but returns the wrong status (lsof exits 1 on no-match; scripts branch
        # on it) is NOT a match. Exit-code drift was a real winlsof bug.
        # (LESSONS #4). `--ignore-exit` opts out for tools without stable codes.
        stdout_match = o_n == r_n
        exit_match = ignore_exit or (o_rc == r_rc)
        if stdout_match and exit_match and used and norm(o_out) == norm(r_out):
            # Pinned membership: a listed case that no longer needs its
            # tolerance means the port changed under the ledger entry.
            verdict = "STALE-TOLERANCE"
        elif stdout_match and exit_match:
            verdict = "MATCH(tolerated)" if used else "MATCH"
        elif name in known:
            verdict = "DIVERGE(ledgered)"
        else:
            verdict = "DIVERGE"
        note = "" if exit_match else f"exit code differs: oracle={o_rc} rust={r_rc}\n"
        body = "" if stdout_match else "".join(difflib.unified_diff(
            o_n.splitlines(keepends=True), r_n.splitlines(keepends=True),
            fromfile=f"oracle:{name}", tofile=f"rust:{name}"))
        if verdict == "STALE-TOLERANCE":
            body = (f"case matches without its tolerance(s) {', '.join(used)}: remove it "
                    "from their case lists and revisit the ledger entry\n")
        # Judged on what the tools printed, before any rule could empty it.
        quiet = not o_out.strip() and not r_out.strip()
        if verdict == "MATCH" and quiet and not case.get("silent", False):
            verdict = "SILENT"
            body = (f"neither side printed anything (exit {o_rc} and {r_rc}). Is what the case "
                    "observes up? If silence is the behavior, say `silent = true`.\n")
        elif verdict == "MATCH" and not quiet and case.get("silent", False):
            verdict = "NOT-SILENT"
            body = "the case says `silent = true`, and it prints: remove the key.\n"
        results.append({
            "name": name, "verdict": verdict, "tolerances": used,
            "oracle_rc": o_rc, "rust_rc": r_rc, "exit_match": exit_match,
            "diff": None if verdict.startswith("MATCH") else (note + body),
        })
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--oracle", help="path to the C reference binary (or golden-replay wrapper)")
    ap.add_argument("--rust", help="path to the Rust binary under test")
    ap.add_argument("--matrix", help="input matrix (.toml or .json)")
    ap.add_argument("--ledger", default="DIVERGENCES.md", help="known-intentional-divergence ledger")
    ap.add_argument("--tolerances", help="TOML/JSON [[tolerance]] scoped rules (see normalize.py)")
    ap.add_argument("--sort", action="store_true", help="order-independent compare")
    ap.add_argument("--mask-numbers", action="store_true", help="mask bare numbers (PIDs) too")
    ap.add_argument("--ignore-exit", action="store_true", help="don't treat an exit-code difference as a divergence")
    ap.add_argument("--fixture-check", metavar="CMD",
                    help="shell command that exits 0 while the cases' fixture is up")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)

    if args.self_test:
        return _self_test()
    if not (args.oracle and args.rust and args.matrix):
        ap.print_usage(sys.stderr)
        print("error: --oracle, --rust and --matrix are required", file=sys.stderr)
        return 2
    require_binary(args.oracle, "oracle")
    require_binary(args.rust, "rust")

    tolerances = N.load_tolerances(args.tolerances)
    names = {c["name"] for c in load_matrix(args.matrix)}
    for t in tolerances:
        missing = sorted(set(t[3]) - names)
        if missing:
            print(f"error: tolerance {t[0]!r} names cases not in the matrix: {', '.join(missing)}",
                  file=sys.stderr)
            return 2
    if args.fixture_check and not fixture_alive(args.fixture_check):
        sys.exit("error: --fixture-check failed before the first case: the fixture is not "
                 "up, so nothing was compared")
    results = compare(args.oracle, args.rust, load_matrix(args.matrix),
                      args.ledger, args.sort, args.mask_numbers, args.ignore_exit, tolerances)
    if args.fixture_check and not fixture_alive(args.fixture_check):
        sys.exit("error: --fixture-check failed after the last case: the fixture died during "
                 "the run, so no verdict is reported")
    failing = ("DIVERGE", "STALE-TOLERANCE", "SILENT", "NOT-SILENT")
    unexplained = [r for r in results if r["verdict"] in failing]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"[{r['verdict']:18}] {r['name']}")
            if r["verdict"] in failing and r["diff"]:
                sys.stdout.write(r["diff"])
        print(f"\n{len(results)} cases, {len(unexplained)} unexplained divergence(s) or undeclared silence(s)")
        if unexplained:
            print("Triage each: fix the Rust, OR record an intentional fix-of-C-defect in",
                  args.ledger, "as `- [x] <case>: <why>`.")
    return 1 if unexplained else 0


def _self_test():
    """Prove the harness detects both a match and an unexplained divergence,
    and that the ledger suppresses a known one — using /bin/echo as both sides."""
    import tempfile
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS" if cond else "FAIL") + f"  {name}")
        ok = ok and cond

    echo = "/bin/echo" if os.path.exists("/bin/echo") else "echo"
    same = [{"name": "identical", "args": ["hello"]}]
    res = compare(echo, echo, same, ledger=None, sort=False, mask_numbers=False)
    check("identical output → MATCH", res[0]["verdict"] == "MATCH")

    # echo vs printf genuinely diverge on a format-string arg:
    # echo "%s" "hi" → "%s hi"   ;   printf "%s" "hi" → "hi"
    printf = "/usr/bin/printf" if os.path.exists("/usr/bin/printf") else "printf"
    diff_case = [{"name": "diverging", "args": ["%s", "hi"]}]
    res = compare(echo, printf, diff_case, ledger=None, sort=False, mask_numbers=False)
    check("different output → DIVERGE", res[0]["verdict"] == "DIVERGE")

    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as f:
        f.write("- [x] diverging: printf drops the trailing newline; intentional\n")
        ledger_path = f.name
    res = compare(echo, printf, diff_case, ledger=ledger_path, sort=False, mask_numbers=False)
    check("ledgered divergence → suppressed", res[0]["verdict"] == "DIVERGE(ledgered)")
    os.unlink(ledger_path)

    # exit-code fidelity: same stdout, different exit status must DIVERGE.
    with tempfile.TemporaryDirectory() as d:
        o = os.path.join(d, "o.sh"); open(o, "w").write("#!/bin/sh\necho hi\n"); os.chmod(o, 0o755)
        r = os.path.join(d, "r.sh"); open(r, "w").write("#!/bin/sh\necho hi\nexit 3\n"); os.chmod(r, 0o755)
        ec = [{"name": "exitcode", "args": []}]
        res = compare(o, r, ec, ledger=None, sort=False, mask_numbers=False)
        check("same stdout + different exit code → DIVERGE", res[0]["verdict"] == "DIVERGE")
        check("divergence note names the exit codes", "exit code differs" in (res[0]["diff"] or ""))
        res = compare(o, r, ec, ledger=None, sort=False, mask_numbers=False, ignore_exit=True)
        check("--ignore-exit suppresses an exit-only divergence → MATCH", res[0]["verdict"] == "MATCH")

        # require_binary: a directory has +x, so it must be rejected explicitly
        # (LESSONS #11) rather than reaching exec and looking like empty output.
        def rejects(path):
            try:
                require_binary(path, "rust")
                return False
            except SystemExit:
                return True
        check("require_binary rejects a directory", rejects(d))
        check("require_binary rejects a missing path", rejects(os.path.join(d, "nope")))
        check("require_binary accepts a real executable", not rejects(o))

        # Scoped tolerances (LESSONS #048): one ledgered difference, absorbed on
        # its own case, still a divergence on any other, and stale once fixed.
        mk = lambda fn, body: (open(os.path.join(d, fn), "w").write("#!/bin/sh\n" + body),
                               os.chmod(os.path.join(d, fn), 0o755), os.path.join(d, fn))[2]
        c_bin = mk("c.sh", 'echo "bad argument #1 to $1"\n')
        port = mk("p.sh", 'echo "bad argument #2 to $1"\n')
        tol = [N.scoped_rule("argname", r"#\d+", "#N", ["typeerr"], ledger="x-argnum")]
        cases = [{"name": "typeerr", "args": ["P"]}, {"name": "other", "args": ["Q"]}]
        res = {r["name"]: r for r in compare(c_bin, port, cases, None, False, False, tolerances=tol)}
        check("a tolerance absorbs its ledgered difference on its own case",
              res["typeerr"]["verdict"] == "MATCH(tolerated)")
        check("the same difference on another case still DIVERGEs",
              res["other"]["verdict"] == "DIVERGE")
        res = compare(c_bin, c_bin, cases[:1], None, False, False, tolerances=tol)
        check("a listed case that no longer needs its tolerance fails as stale",
              res[0]["verdict"] == "STALE-TOLERANCE")

        # Silence (LESSONS #061).
        def verdict(a, b, **case):
            return compare(a, b, [{"name": "q", "args": [], **case}], None, False, False)[0]["verdict"]
        mute, loud = mk("mute.sh", "exit 0\n"), mk("loud.sh", "echo hi\n")
        check("neither side prints → SILENT, not MATCH", verdict(mute, mute) == "SILENT")
        check("...and `silent = true` declares it", verdict(mute, mute, silent=True) == "MATCH")
        check("a `silent` case that prints is NOT-SILENT", verdict(loud, loud, silent=True) == "NOT-SILENT")
        check("one silent side is still a divergence", verdict(mute, loud) == "DIVERGE"
              and verdict(mute, loud, silent=True) == "DIVERGE")

        # What could not be judged exits 2, never 1 (LESSONS #061).
        matrix, up = os.path.join(d, "m.json"), os.path.join(d, "up")
        json.dump([{"name": "a", "args": []}], open(matrix, "w"))
        open(up, "w").close()
        killer = mk("killer.sh", f"rm -f '{up}'; echo hi\n")

        def cli(o_bin, r_bin, *extra):
            return subprocess.run([sys.executable, os.path.abspath(__file__), "--oracle", o_bin,
                                   "--rust", r_bin, "--matrix", matrix, "--ledger", "", *extra],
                                  capture_output=True, text=True)
        alive = ("--fixture-check", f"test -e '{up}'")
        check("a live fixture and equal output exit 0", cli(loud, loud, *alive).returncode == 0)
        check("a difference exits 1", cli(loud, mute, *alive).returncode == 1)
        check("undeclared silence exits 1", cli(mute, mute).returncode == 1)
        check("a binary that is a directory exits 2", cli(loud, d).returncode == 2)
        p = cli(killer, loud, *alive)
        check("a fixture that dies during the run exits 2 and gives no verdict",
              p.returncode == 2 and "died during" in p.stderr and "MATCH" not in p.stdout)
        p = cli(loud, loud, *alive)
        check("...and one that is down at the start exits 2 before any case",
              p.returncode == 2 and "before the first case" in p.stderr)
        open(matrix, "w").write("{not json")
        check("a crash exits 2", cli(loud, loud).returncode == 2)

    print("\nself-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    run_cli(main)

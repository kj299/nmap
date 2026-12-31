#!/usr/bin/env python3
"""Scaling check — does the port's cost grow the way it was declared to grow?

Run a command at sizes n, 2n, 4n, ... and measure wall-clock time and peak
resident memory (per run, children included). Fit the growth exponent of each
(the slope of log cost against log n), and fail when it exceeds the bound the
port declared, or the C oracle's own exponent, by more than a tolerance.

Why this exists (LESSONS #040). That
port's every gate was green while `json.parse` of a 1.8 MB network body took
270 s against C's 0.17 s, and later while a scan was quadratic in the number of
hosts and, separately, in the number of ports. A differential compares answers;
nothing compared cost. Wall clock and RSS are the meters nobody can forget to
instrument. See RESOURCE-BOUNDS.md for the procedure.

One run scales ONE axis. A port has several (bytes, items, nesting, a count
given on the command line), and each needs its own run: the nmap port scaled
bytes, and hosts and ports stayed quadratic for months.

Placeholders in a command template:
  {n}       the size of this run
  {input}   a temp file written by --gen for this size (generation is untimed)

Usage:
  scale_check.py --cmd 'TEMPLATE' (--sizes A,B,C | --n N [--steps K])
                 [--gen 'TEMPLATE'] [--repeat R] [--floor-size F]
                 [--time-exp E] [--mem-exp E] [--tolerance T]
                 [--oracle-cmd 'TEMPLATE'] [--max-time-ratio X] [--max-mem-ratio X]
                 [--max-rss-mb M] [--min-time S] [--timeout S] [--measure] [--json]
  scale_check.py --self-test

  --n N --steps K     sizes N, 2N, ... 2^(K-1)N (default K=3: n, 2n, 4n)
  --repeat R          run each size R times; keep the fastest time and the
                      smallest peak (the least-noise estimate of each)
  --floor-size F      the size measured first as start-up (default 1): its time
                      is subtracted, and a run whose peak RSS it explains is not
                      fitted. Name another when size 1 is not a valid input
  --time-exp/--mem-exp  the declared bound (1 = linear); fail above E + T
  --oracle-cmd        run the C oracle at the same sizes; fail when the port's
                      exponent exceeds the oracle's by more than T
  --max-time-ratio/--max-mem-ratio  fail when port/oracle at the largest size
                      exceeds X (e.g. 10 for "within an order of magnitude")
  --min-time S        the least time the largest run must take for its exponent
                      to mean anything (default 0.05). A time bound judged on a
                      faster run fails as UNMEASURABLE: start-up is flat, so a
                      quadratic too small to see reads as n^0 and would pass. An
                      oracle too fast to fit is not compared by exponent, and
                      then --time-exp is required
  --measure           only measure: no bound is judged. Without it a run that
                      declares no bound is refused, not passed

Use a RELEASE build of the port, sizes that span 16x or more, and inputs shaped
by the threat model's worst case, not its typical one. Declare the bound
(--time-exp) even with an oracle: C can be quadratic too.

Until LESSONS #060 this harness fitted the DIFFERENCES between successive sizes, to
cancel start-up without measuring it. Three sizes leave two differences, and on
millisecond runs that read time that only doubled per doubling as n^2.00 and a
linear oracle as n^0.25: wrong in both directions. So start-up is measured.

Exit: 0 within every bound; 1 a bound exceeded, a run failed, or a cost
UNMEASURABLE at these sizes; 2 usage error.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

RSS_UNIT = 1 if sys.platform == "darwin" else 1024   # ru_maxrss: bytes on macOS, KiB on Linux


def measure(cmd, timeout=None):
    """Run one shell command. Return (wall_seconds, peak_rss_bytes, exit_code).
    The peak is this run's own (os.wait4), including any children it waited for;
    RUSAGE_CHILDREN would instead return the maximum over every earlier run."""
    start = time.perf_counter()
    p = subprocess.Popen(["/bin/sh", "-c", cmd], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    killed = []

    def kill():
        killed.append(True)
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    timer = threading.Timer(timeout, kill) if timeout else None
    if timer:
        timer.start()
    try:
        _pid, status, ru = os.wait4(p.pid, 0)
    finally:
        if timer:
            timer.cancel()
    wall = time.perf_counter() - start
    p.returncode = os.waitstatus_to_exitcode(status)
    rc = 124 if killed else p.returncode
    return wall, ru.ru_maxrss * RSS_UNIT, rc


def fit_exponent(sizes, values):
    """Least-squares slope of log(value) against log(size)."""
    pts = [(math.log(n), math.log(max(v, 1e-9))) for n, v in zip(sizes, values) if n > 0]
    if len(pts) < 2:
        return float("nan")
    mx = sum(x for x, _ in pts) / len(pts)
    my = sum(y for _, y in pts) / len(pts)
    den = sum((x - mx) ** 2 for x, _ in pts)
    return sum((x - mx) * (y - my) for x, y in pts) / den if den else float("nan")


def time_exponent(sizes, net, min_time):
    """Fit the sizes whose time above start-up is at least a tenth of
    `min_time`: below that it is scheduler noise, and one noisy small size moves
    a log-log slope more than any other. Returns (k, method); None for k when
    fewer than two sizes are left to fit."""
    seen = [(n, t) for n, t in zip(sizes, net) if t >= min_time / 10]
    if len(seen) < 2:
        return None, "nothing above start-up"
    return fit_exponent(*zip(*seen)), f"fit on {len(seen)} of {len(sizes)} sizes"


def rss_exponent(sizes, rss, floor):
    """Peak RSS is a high-water mark, so a size that needs less than start-up
    did shows start-up's peak (and on Linux the peak of the process that forked
    it, this Python's 16 MiB). Subtracting cannot recover what was hidden; those
    sizes are dropped instead. A largest run under twice the start-up peak has
    no exponent, and that is reported as what it is: a bound on the amount at
    that size, not a rate."""
    if rss[-1] < 2 * floor:
        return None, f"never above twice the start-up peak at n={sizes[-1]}"
    seen = [(n, m) for n, m in zip(sizes, rss) if m > 1.2 * floor]
    if len(seen) < 2:   # all of it appeared in the last step: judge that step
        seen = list(zip(sizes, rss))[-2:]
    return fit_exponent(*zip(*seen)), f"fit on {len(seen)} of {len(sizes)} sizes"


def step_exponents(sizes, values):
    """The exponent between each consecutive pair: where does growth bend?"""
    out = []
    for (n0, v0), (n1, v1) in zip(zip(sizes, values), zip(sizes[1:], values[1:])):
        if n0 > 0 and n1 > n0:
            out.append(math.log(max(v1, 1e-9) / max(v0, 1e-9)) / math.log(n1 / n0))
    return out


def run_series(template, sizes, gen=None, repeat=1, floor_size=1, timeout=None, min_time=0.05):
    """Measure TEMPLATE at each size. Returns a dict of per-size results."""
    with tempfile.TemporaryDirectory(prefix="scale_check-") as tmp:
        def fill(t, n):
            return t.replace("{n}", str(n)).replace("{input}", os.path.join(tmp, f"in-{n}"))

        def one(n):
            if gen:
                g = subprocess.run(["/bin/sh", "-c", fill(gen, n)], capture_output=True)
                if g.returncode != 0:
                    return {"n": n, "error": f"--gen exited {g.returncode}: "
                            + g.stderr.decode("utf-8", "replace")[-200:]}
            best_t, best_m, rc = None, None, 0
            for _ in range(max(1, repeat)):
                t, m, rc = measure(fill(template, n), timeout)
                if rc != 0:
                    return {"n": n, "error": "timed out" if rc == 124 else f"exited {rc}"}
                best_t = t if best_t is None else min(best_t, t)
                best_m = m if best_m is None else min(best_m, m)
            return {"n": n, "time": best_t, "rss": best_m}

        floor = one(floor_size)
        rows = []
        for n in sizes if "error" not in floor else []:
            rows.append(one(n))
            if "error" in rows[-1]:
                break   # a larger size will not do better, and a timeout costs the most
    errors = [r for r in rows + [floor] if "error" in r]
    res = {"sizes": sizes, "rows": rows, "floor": floor, "errors": errors}
    if errors:
        return res
    times = [max(r["time"] - floor["time"], 1e-6) for r in rows]
    rss = [r["rss"] for r in rows]
    (te, tm), (me, mm) = time_exponent(sizes, times, min_time), rss_exponent(sizes, rss, floor["rss"])
    res.update({
        "time_net": times, "time_exp": te, "rss_exp": me, "fit": {"time": tm, "rss": mm},
        "time_steps": step_exponents(sizes, times), "rss_steps": step_exponents(sizes, rss),
    })
    return res


def judge(port, oracle=None, time_exp=None, mem_exp=None, tol=0.35,
          max_time_ratio=None, max_mem_ratio=None, max_rss_mb=None, min_time=0.05):
    """Return a list of failure strings (empty = within every bound)."""
    fails = []
    if port["errors"]:
        return [f"port n={e['n']}: {e['error']}" for e in port["errors"]]
    # No exponent: too little time at the largest size, or all of it in one step.
    too_fast = lambda r: r["time_net"][-1] < min_time or r["time_exp"] is None  # noqa: E731
    timed, oracle_time = time_exp is not None or oracle is not None, True
    declared = time_exp is not None
    if timed and too_fast(port):
        fails.append(f"UNMEASURABLE: the largest run took {port['time_net'][-1]:.3f} s above "
                     f"start-up, and --min-time is {min_time:g}, so its exponent is noise. "
                     f"Raise the sizes")
        time_exp, oracle_time = None, False
    if time_exp is not None and port["time_exp"] > time_exp + tol:
        fails.append(f"time grows as n^{port['time_exp']:.2f}; declared n^{time_exp:g} (+{tol:g})")
    if mem_exp is not None and port["rss_exp"] is not None and port["rss_exp"] > mem_exp + tol:
        fails.append(f"peak memory grows as n^{port['rss_exp']:.2f}; declared n^{mem_exp:g} (+{tol:g})")
    if max_rss_mb is not None:
        worst = max(r["rss"] for r in port["rows"])
        if worst > max_rss_mb * 2 ** 20:
            fails.append(f"peak RSS {worst / 2 ** 20:.1f} MiB exceeds the ceiling {max_rss_mb:g} MiB")
    if oracle is not None:
        if oracle["errors"]:
            return fails + [f"oracle n={e['n']}: {e['error']}" for e in oracle["errors"]]
        # An oracle that finishes inside its own start-up has no exponent to hold
        # the port to. The declared bound still judges the port.
        fast = too_fast(oracle)
        if fast and not declared:
            fails.append(f"UNMEASURABLE: the oracle's largest run took "
                         f"{oracle['time_net'][-1]:.3f} s, too fast to fit an exponent. "
                         f"Declare --time-exp, or raise the sizes")
        for key, label in (("time_exp", "time"), ("rss_exp", "peak memory")):
            if key == "time_exp" and (fast or not oracle_time):
                continue
            if port[key] is None or oracle[key] is None:
                continue   # memory neither rate nor comparison: --max-mem-ratio judges it
            if port[key] > oracle[key] + tol:
                fails.append(f"{label} grows as n^{port[key]:.2f}, the oracle as n^{oracle[key]:.2f} (+{tol:g})")
        tr = port["rows"][-1]["time"] / max(oracle["rows"][-1]["time"], 1e-9)
        mr = port["rows"][-1]["rss"] / max(oracle["rows"][-1]["rss"], 1)
        port["time_ratio_at_max"], port["rss_ratio_at_max"] = tr, mr
        if max_time_ratio is not None and tr > max_time_ratio:
            fails.append(f"port takes {tr:.1f}x the oracle's time at n={port['sizes'][-1]} (max {max_time_ratio:g}x)")
        if max_mem_ratio is not None and mr > max_mem_ratio:
            fails.append(f"port peaks at {mr:.1f}x the oracle's memory at n={port['sizes'][-1]} (max {max_mem_ratio:g}x)")
    return fails


def render(label, res):
    lines = [f"{label}:"]
    if res["errors"]:
        return "\n".join(lines + [f"  n={e['n']}: {e['error']}" for e in res["errors"]])
    lines.append(f"  {'n':>12}  {'wall s':>9}  {'peak MiB':>9}")
    for r in res["rows"]:
        lines.append(f"  {r['n']:>12}  {r['time']:>9.3f}  {r['rss'] / 2 ** 20:>9.1f}")
    f = res["floor"]
    lines.append(f"  start-up (n={f['n']}): {f['time']:.3f} s, {f['rss'] / 2 ** 20:.1f} MiB")
    steps = lambda xs: ", ".join(f"{x:.2f}" for x in xs)
    for name, key in (("time  ", "time"), ("memory", "rss")):
        k = res[key + "_exp"]
        lines.append(f"  {name} " + (f"~ n^{k:.2f}" if k is not None else "not resolved")
                     + f"  ({res['fit'][key]}; per step: {steps(res[key + '_steps'])})")
    return "\n".join(lines)


def _sizes(args):
    if args.sizes:
        sizes = [int(s) for s in args.sizes.split(",") if s.strip()]
    elif args.n:
        sizes = [args.n * 2 ** k for k in range(args.steps)]
    else:
        return None
    # Three, so one bad reading is not the whole slope. Positive, because log(0)
    # drops the size, and a fit left with one point is NaN: above no bound.
    return sizes if len(sizes) >= 3 and sizes[0] > 0 and sizes == sorted(set(sizes)) else None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cmd", help="command template for the port, with {n} and/or {input}")
    ap.add_argument("--oracle-cmd", help="the same for the C oracle")
    ap.add_argument("--gen", help="untimed template that writes {input} for size {n}")
    ap.add_argument("--sizes", help="comma-separated, increasing")
    ap.add_argument("--n", type=int, help="first size; then 2n, 4n, ...")
    ap.add_argument("--steps", type=int, default=3)
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--floor-size", type=int, default=1)
    ap.add_argument("--time-exp", type=float)
    ap.add_argument("--mem-exp", type=float)
    ap.add_argument("--tolerance", type=float, default=0.35)
    ap.add_argument("--max-time-ratio", type=float)
    ap.add_argument("--max-mem-ratio", type=float)
    ap.add_argument("--max-rss-mb", type=float)
    ap.add_argument("--min-time", type=float, default=0.05)
    ap.add_argument("--timeout", type=float, default=600)
    ap.add_argument("--measure", action="store_true", help="measure only; judge no bound")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    if args.self_test:
        return _self_test()
    sizes = _sizes(args)
    if not args.cmd or not sizes:
        ap.print_usage(sys.stderr)
        print("error: --cmd and three or more positive, increasing --sizes (or --n) are required",
              file=sys.stderr)
        return 2
    bounded = any(b is not None for b in (args.time_exp, args.mem_exp, args.oracle_cmd,
                                          args.max_rss_mb))
    if bounded == args.measure:
        print("error: " + ("--measure judges nothing; drop the bounds or drop it" if bounded else
              "no bound declared (--time-exp/--mem-exp/--oracle-cmd/--max-rss-mb): a gate that "
              "judges nothing cannot pass. Declare one, or say --measure"), file=sys.stderr)
        return 2
    if not args.oracle_cmd and (args.max_time_ratio, args.max_mem_ratio) != (None, None):
        print("error: --max-time-ratio/--max-mem-ratio compare with --oracle-cmd; without it "
              "they would judge nothing", file=sys.stderr)
        return 2
    kw = dict(gen=args.gen, repeat=args.repeat, floor_size=args.floor_size, timeout=args.timeout,
              min_time=args.min_time)
    port = run_series(args.cmd, sizes, **kw)
    oracle = run_series(args.oracle_cmd, sizes, **kw) if args.oracle_cmd else None
    fails = judge(port, oracle, args.time_exp, args.mem_exp, args.tolerance,
                  args.max_time_ratio, args.max_mem_ratio, args.max_rss_mb, args.min_time)
    if args.json:
        print(json.dumps({"port": port, "oracle": oracle, "failures": fails,
                          "measurement_only": args.measure}, indent=2, default=str))
    else:
        print(render("port", port))
        if oracle:
            print(render("oracle", oracle))
            if "time_ratio_at_max" in port:
                print(f"port/oracle at n={sizes[-1]}: time {port['time_ratio_at_max']:.1f}x, "
                      f"peak memory {port['rss_ratio_at_max']:.1f}x")
        for f in fails:
            print("FAIL: " + f)
        if args.measure and not fails:
            print("measured only: no bound was judged")
            return 0
        print("OK" if not fails else f"{len(fails)} failure(s)")
    return 1 if fails else 0


def _self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("PASS" if cond else "FAIL") + f"  {name}")
        ok = ok and cond

    check("the fit recovers an exact exponent",
          abs(fit_exponent([1, 2, 4, 8], [3 * n ** 2 for n in (1, 2, 4, 8)]) - 2) < 1e-9)
    k, how = time_exponent([1, 2, 4], [0.004, 0.01, 0.04], 0.05)
    check("time is fitted on the sizes that rise above start-up noise",
          abs(k - 2) < 1e-9 and "2 of 3" in how)
    check("...and has no exponent when fewer than two do",
          time_exponent([1, 2, 4], [0.0, 0.001, 0.06], 0.05)[0] is None)
    k, how = rss_exponent([1, 2, 4, 8], [16, 16, 32, 64], 16)
    check("a size whose peak start-up explains is not fitted", abs(k - 1) < 1e-9 and "2 of 4" in how)
    k, _ = rss_exponent([1, 2, 4], [16, 16, 64], 16)
    check("growth that shows only at the last size is judged on that step", abs(k - 2) < 1e-9)
    k, how = rss_exponent([1, 2, 4], [14.60, 14.61, 14.90], 14.5)
    check("a flat peak has no exponent, and says what was shown instead",
          k is None and "twice the start-up peak at n=4" in how)
    check("per-doubling exponents show where growth bends",
          [round(e, 6) for e in step_exponents([1, 2, 4], [1, 2, 8])] == [1.0, 2.0])

    py = sys.executable
    sizes = [1, 2, 4]
    # Wall time: sleeps are deterministic where CPU loops are not, so the fit is
    # tested rather than the machine. sleep(1), not Python's: an interpreter's
    # start-up varies by more than the smallest sleep on a loaded machine.
    lin_t = run_series("sleep 0.$(printf %04d $(({n} * 750)))", sizes, repeat=2, floor_size=0)
    quad_t = run_series("sleep 0.$(printf %04d $(({n} * {n} * 300)))", sizes, repeat=2, floor_size=0)
    check("linear wall time fits n^1", abs(lin_t["time_exp"] - 1) < 0.3)
    check("quadratic wall time fits n^2", abs(quad_t["time_exp"] - 2) < 0.3)
    check("a linear command passes a declared linear time bound",
          judge(lin_t, time_exp=1) == [])
    check("a quadratic command fails a declared linear time bound",
          len(judge(quad_t, time_exp=1)) == 1)
    check("a quadratic command passes a declared quadratic time bound",
          judge(quad_t, time_exp=2) == [])

    # Peak memory: `b'x' * N` writes every byte, so it is resident. The
    # interpreter's own high-water mark hides the smallest.
    lin_m = run_series(py + ' -c "b = b\'x\' * ({n} * 32 * 2**20)"', sizes, repeat=1, floor_size=0)
    quad_m = run_series(py + ' -c "b = b\'x\' * ({n} * {n} * 8 * 2**20)"', sizes, repeat=1, floor_size=0)
    check("linear peak memory fits n^1", abs(lin_m["rss_exp"] - 1) < 0.3)
    # Under 2: the interpreter's own few MiB are in every value (rss_exponent).
    check("quadratic peak memory fits well above n^1", 1.5 < quad_m["rss_exp"] < 2.1)
    check("quadratic memory fails a declared linear memory bound",
          any("peak memory" in f for f in judge(quad_m, mem_exp=1)))
    check("an absolute RSS ceiling is enforced",
          any("ceiling" in f for f in judge(lin_m, max_rss_mb=64)))

    # Against an oracle: the port must not grow faster than C does.
    check("a quadratic port fails against a linear oracle",
          any("the oracle as" in f for f in judge(quad_t, oracle=lin_t)))
    check("a linear port passes against a linear oracle", judge(lin_t, oracle=lin_t) == [])
    check("the port/oracle ratio at the largest size is bounded",
          any("the oracle's time" in f for f in judge(quad_t, oracle=lin_t, max_time_ratio=0.5)))

    # {input} from an untimed generator, and a failing run is a failure.
    gen = run_series("wc -c < {input} >/dev/null", [100, 200],
                     gen=py + ' -c "open(\'{input}\', \'w\').write(\'a\' * {n})"', repeat=1)
    check("--gen writes {input} per size and the command reads it", not gen["errors"])
    bad = run_series(py + ' -c "import sys; sys.exit({n} and 3)"', [1, 2], repeat=1, floor_size=0)
    check("a run that exits non-zero fails the check",
          bad["errors"] and judge(bad, time_exp=1) == ["port n=1: exited 3"])
    slow = run_series(py + ' -c "import time; time.sleep(5 * {n})"', [1, 2], repeat=1, floor_size=0, timeout=0.3)
    check("a failing start-up run fails it too, and nothing larger is run",
          judge(run_series("exit 4", [1, 2], repeat=1)) == ["port n=1: exited 4"])
    check("a run past --timeout is killed and fails", judge(slow) == ["port n=1: timed out"])

    # What cannot be judged must not pass (LESSONS #060).
    quick = run_series("true", sizes, repeat=1)
    check("a run too fast to fit is UNMEASURABLE, not within the bound",
          any("UNMEASURABLE" in f for f in judge(quick, time_exp=1, min_time=0.05)))
    check("...and a memory-only bound does not ask for time",
          judge(quick, mem_exp=1) == [])
    check("an oracle too fast to fit needs a declared exponent",
          any("the oracle's largest run" in f for f in judge(lin_t, oracle=quick, min_time=0.05)))
    only_time = [f for f in judge(lin_t, oracle=quick, time_exp=1, min_time=0.05) if "time" in f]
    check("...and with one, its noise is not held against the port", only_time == [])

    import contextlib
    import io

    def cli(*argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--cmd", "sleep 0.0{n}", "--repeat", "1", *argv])
        return rc, out.getvalue() + err.getvalue()
    check("no bound declared is refused", cli("--sizes", "1,2,4")[0] == 2)
    rc, out = cli("--sizes", "1,2,4", "--measure")
    check("...unless --measure says so, and then it says nothing was judged",
          rc == 0 and "no bound was judged" in out)
    check("--measure with a bound is refused",
          cli("--sizes", "1,2,4", "--measure", "--time-exp", "1")[0] == 2)
    check("two sizes, or a zero one, are refused",
          cli("--sizes", "1,2", "--time-exp", "1")[0] == 2
          and cli("--sizes", "0,1,2", "--time-exp", "1")[0] == 2)
    check("a ratio with no oracle is refused",
          cli("--sizes", "1,2,4", "--time-exp", "1", "--max-time-ratio", "2")[0] == 2
          and cli("--sizes", "1,2,4", "--time-exp", "1", "--max-mem-ratio", "2")[0] == 2)
    rc, out = cli("--sizes", "1,2,4", "--time-exp", "1", "--min-time", "1")
    check("--min-time reaches the verdict, which exits 1", rc == 1 and "UNMEASURABLE" in out)
    rc, out = cli("--sizes", "2,4,8", "--time-exp", "1", "--tolerance", "1", "--min-time", "0.01")
    check("a run within its bound exits 0 and says OK", rc == 0 and out.rstrip().endswith("OK"))

    # Each decision of judge(), on made-up measurements: what a real run cannot
    # hold still (LESSONS #060).
    def made(net=0.4, te=1.0, me=1.0, mib=40, errors=()):
        rows = [{"n": n, "time": net * n / 4 + 0.01, "rss": mib * n // 4 * 2 ** 20} for n in (1, 2, 4)]
        return {"sizes": [1, 2, 4], "rows": rows, "errors": list(errors), "time_exp": te,
                "rss_exp": me, "time_net": [net * n / 4 for n in (1, 2, 4)]}

    def says(fails, *want):
        return len(fails) == len(want) and all(w in f for w, f in zip(want, fails))
    bad = [{"n": 4, "error": "exit 1"}]
    check("judge: a port inside every bound passes",
          says(judge(made(), made(), 1, 1, max_time_ratio=2, max_mem_ratio=2, max_rss_mb=50)))
    check("judge: too short to time is UNMEASURABLE, though it has an exponent",
          says(judge(made(net=0.01), time_exp=1), "UNMEASURABLE"))
    check("judge: ...and so is one with no exponent, held only to the oracle",
          says(judge(made(te=None), made()), "UNMEASURABLE"))
    check("judge: ...and its time is then not held to the oracle's",
          says(judge(made(net=0.01, te=3), made()), "UNMEASURABLE"))
    check("judge: a failed oracle run fails", says(judge(made(), made(errors=bad), 1), "oracle n=4"))
    check("judge: an oracle too fast to fit holds memory and not time",
          says(judge(made(te=1.0, me=2), made(net=0.01, te=0.2), 1), "peak memory grows"))
    check("judge: a memory exponent that either side lacks is not compared",
          says(judge(made(me=None), made(), 1)) and says(judge(made(me=3), made(me=None), 1)))
    check("judge: peak memory over the ratio fails",
          says(judge(made(mib=400), made(), 1, max_mem_ratio=2), "memory at n=4"))
    print("\nself-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

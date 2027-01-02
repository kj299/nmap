#!/usr/bin/env python3
"""OS detection of a host whose IP IDs we choose, by 7.94 and by the port.

The target is this script, behind a TUN device at 192.0.2.2 (TEST-NET-1), in a network
namespace of its own with no other interface up, so nothing can leave the machine. Linux loopback answers with an IP ID of zero, which tells nothing of
`SEQ`'s `TI`, `CI`, `II` and `SS`; here the counters are

  shared   one for every packet sent
  split    one for TCP and one, far ahead, for ICMP
  constant the same IP ID in every packet
  no-ts    as shared, and the host does not know TCP timestamps
  some-ts  as shared, and only every other SYN/ACK has one
  zero-ts  as shared, and the timestamps are zero
  eol-ts   as shared, and the timestamp comes after an end-of-options marker
  half-open  as shared, for two rounds; the host never takes a reset for an answer to its
           SYN/ACK, so it answers another SYN from the same port with the old numbers
  bad-ts   as shared, and the SYN/ACKs to OS probes have a timestamp of a wrong length
  reset    as shared, and a reset goes ahead of each SYN/ACK to a SEQ or OPS probe
  ttl      as shared, and the tools are given `--ttl 99`
  lost     as shared, but the third SEQ probe gets no answer
  lost-1   as shared, but the first gets none, which serves for T1
  lost-all as shared, but none of the six gets one
  late     as shared, but the answers to SYN probes take 0.3 s, and the tools are
           given `--min-rtt-timeout 1s`
  later    as late, but they take 0.25 s, and the tools are given no such option: nobody
           waits that long, and an answer that comes too late does not tell them to. Which OPS probes and T1
           go, and how often, is not compared (`osscan-served-probe-sent-again`), nor is
           T4, which comes behind them in line
  longer   as shared, but the answers to the port scan take 35 ms and those to the OS probes
           0.17 s: longer than they are waited for by the former, but less than it takes
           until the next SEQ probe has gone and it is seen that they are overdue
  slow     as shared, but every answer takes 0.6 s
  slower   as shared, but every answer takes 1.7 s, longer than the SEQ probes would be
           waited for had the port scan not told how long it takes
  flood    as shared, and once it has been sent an OS probe the host sends an echo
           reply nobody asked for, five times a second, for as long as it is there
  again    as shared, but of each probe after the SEQ six the first try gets no answer
  silent   as shared, but none of those gets one at all
  changed  as shared, for three rounds, and after the first the windows of the answers to
           ECN and from the closed port are others: the fingerprint has the tests of all
           rounds (in the text and in the XML)

The probes of both tools are compared too: the order in which each kind is first sent
(`SEQ`, `OPS` and `T1` are one kind here, "SYN"), and their TTLs and IP IDs; which of
the SYN ones were sent, by their number (0-5 `SEQ`, 6-11 `OPS`, 13 `T1`); how often each
probe was sent; the tests that come of them; and how long the run takes, give or take
half a second, if it is one round.

Usage, as root: ipid_target.py PORT_BINARY [NMAP_BINARY] [MODE...]
Exits 0 when both tools agree in every mode, but for what `half-open` shows of 7.94's
ports: there the port has to do as 7.95 (`HALF_OPEN`).
"""
import ctypes
import fcntl
import os
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

US, TARGET = "192.0.2.1", "192.0.2.2"
OPEN, CLOSED = 80, 81
TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000
SIOCSIFADDR, SIOCSIFNETMASK, SIOCGIFFLAGS, SIOCSIFFLAGS = 0x8916, 0x891C, 0x8913, 0x8914
# One database for both, and 7.94 cannot read the tree's own, which is newer.
DATA = os.environ.get("NMAPDIR", "/usr/share/nmap")


def checksum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Target(threading.Thread):
    """Answers as a plain TCP/IP stack would, and notes the probes it is sent."""

    def __init__(self, mode, iface="ostun0"):
        super().__init__(daemon=True)
        self.mode, self.kinds, self.stop = mode, [], False
        self.tcp_id, self.icmp_id = 1000, 30000
        self.answered, self.half_open, self.wire, self.heads, self.udp, self.ecn = 0, {}, [], [], [], 0
        self.syns, self.flooded, self.tries = [], 0, {}
        self.isn, self.began = 0x10000000, time.time()
        self.tun = os.open("/dev/net/tun", os.O_RDWR)
        name = iface.encode()
        fcntl.ioctl(self.tun, TUNSETIFF, struct.pack("16sH", name, IFF_TUN | IFF_NO_PI))
        ctl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for req, addr in (SIOCSIFADDR, US), (SIOCSIFNETMASK, "255.255.255.0"):
            sa = struct.pack("=HH4s8x", socket.AF_INET, 0, socket.inet_aton(addr))
            fcntl.ioctl(ctl, req, struct.pack("16s16s", name, sa))
        flags = struct.unpack("16sH", fcntl.ioctl(ctl, SIOCGIFFLAGS, struct.pack("16sH", name, 0)))[1]
        fcntl.ioctl(ctl, SIOCSIFFLAGS, struct.pack("16sH", name, flags | 1))
        ctl.close()

    def ip_id(self, proto):
        if self.mode == "constant":
            return 0x1234
        if self.mode == "split" and proto == 1:
            self.icmp_id += 1
            return self.icmp_id
        self.tcp_id += 1
        return self.tcp_id

    def send(self, dst, proto, body):
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), self.ip_id(proto), 0, 128,
                           proto, 0, socket.inet_aton(TARGET), dst)
        packet = head[:10] + struct.pack("!H", checksum(head)) + head[12:] + body
        if self.mode == "longer":
            threading.Timer(0.17 if hasattr(self, "base") else 0.035, self.write, (packet,)).start()
        elif self.mode in ("slow", "slower"):
            threading.Timer(0.6 if self.mode == "slow" else 1.7, self.write, (packet,)).start()
        else:
            self.write(packet)

    def write(self, packet):
        if not self.stop:
            os.write(self.tun, packet)

    def unanswered(self, probe):
        """Note a try of a probe, and whether it is to get no answer."""
        self.tries[probe] = self.tries.get(probe, 0) + 1
        if probe in range(6):
            return False
        return self.mode == "silent" or self.mode == "again" and self.tries[probe] == 1

    def tcp(self, ip, seg):
        sport, dport, seq, ack, off, flags = struct.unpack("!HHIIBB", seg[:14])
        if flags & 4:
            return
        opts = seg[20:(off >> 4) * 4]
        # The first probe with options is the first SEQ one.
        if len(opts) > 4:
            self.base = getattr(self, "base", sport)
            if self.unanswered(sport - self.base):
                if dport == OPEN and not flags & 0xD1 and flags & 2:
                    self.syns.append(sport)
                return
        if len(opts) > 4:
            self.heads.append((ip[8], ip[4:6]))
        reply = None
        if dport == OPEN and flags & 0x12 == 2:
            # A probe of the port scan has an MSS option at most.
            if len(opts) > 4:
                self.kinds.append("ECN" if flags & 0xC0 else "SF" if flags & 1 else "SYN")
                if not flags & 0xC1:
                    self.syns.append(sport)
                    lost = {"lost": [2], "lost-1": [0], "lost-all": range(6)}.get(self.mode, [])
                    if sport - self.syns[0] in lost:
                        return
            self.isn += 6400
            # 40 Hz: a slower clock, read every 100 ms, can come out as either of two values.
            ticks = int((time.time() - self.began) * 40) + 5000
            o = b"\x02\x04\x05\xb4\x01\x01\x08\x0a" + struct.pack("!II", ticks, 0)
            self.answered += 1
            if self.mode == "no-ts" or self.mode == "some-ts" and self.answered % 2:
                o = o[:4]
            elif self.mode == "zero-ts":
                o = o[:8] + b"\0" * 8
            elif self.mode == "bad-ts" and len(opts) > 4:
                o = o[:7] + b"\x0c" + o[8:]
            elif self.mode == "eol-ts":
                o = o[:4] + b"\x01\x00" + o[6:]
            if self.mode == "reset" and len(opts) > 4:
                self.reply(ip, dport, sport, 0, seq + 1, 0x14, 0, b"")
            reply = (self.isn, seq + 1, 0x12, 16384, o)
            if self.mode == "changed" and flags & 0xC0:
                self.ecn += 1
                reply = (*reply[:3], 16384 if self.ecn == 1 else 8192, o)
            if self.mode == "half-open":
                if len(opts) > 4 and not flags & 0xC1:
                    self.wire.append(("SYN", sport, ip[8], ip[4:6]))
                if sport in self.half_open:
                    self.wire.append(("old answer", sport))
                reply = self.half_open.setdefault(sport, reply)
        elif flags & 0x10:
            self.kinds.append("T-open" if dport == OPEN else "T-closed")
            reply = (ack, 0, 4, self.closed_window() if dport != OPEN else 0, b"")
        elif dport != OPEN:
            if len(opts) > 4:
                self.kinds.append("T-closed")
            reply = (0, seq + (flags >> 1 & 1) + (flags & 1), 0x14, self.closed_window(), b"")
        elif opts:
            self.kinds.append("T-open")
        if reply and self.mode in ("late", "later") and len(opts) > 4 and dport == OPEN and not flags & 0xC1:
            # `later`: half way between two probes, so that neither is a race.
            threading.Timer(0.3 if self.mode == "late" else 0.25, self.reply, (ip, dport, sport, *reply)).start()
        elif reply:
            self.reply(ip, dport, sport, *reply)

    def closed_window(self):
        # T5, T6 and T7 are the three of a round.
        return 512 if self.mode == "changed" and self.kinds.count("T-closed") > 3 else 0

    def reply(self, ip, sport, dport, seq, ack, flags, window, opts):
        t = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                        (20 + len(opts)) // 4 << 4, flags, window, 0, 0) + opts
        pseudo = socket.inet_aton(TARGET) + ip[12:16] + struct.pack("!BBH", 0, 6, len(t))
        t = t[:16] + struct.pack("!H", checksum(pseudo + t)) + t[18:]
        self.send(ip[12:16], 6, t)

    def run(self):
        while not self.stop:
            if self.mode == "flood" and self.syns and time.time() > self.flooded + 0.2:
                self.flooded = time.time()
                e = b"\0\0\0\0\xff\xff\xff\xff"
                e = e[:2] + struct.pack("!H", checksum(e)) + e[4:]
                # With an IP ID of its own, out of the way of the counter.
                head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(e), 7, 0, 128, 1, 0,
                                   socket.inet_aton(TARGET), socket.inet_aton(US))
                os.write(self.tun, head[:10] + struct.pack("!H", checksum(head)) + head[12:] + e)
            if not select.select([self.tun], [], [], 0.1)[0]:
                continue
            ip = os.read(self.tun, 65535)
            if len(ip) < 28 or ip[0] >> 4 != 4 or ip[16:20] != socket.inet_aton(TARGET):
                continue
            l4 = ip[(ip[0] & 15) * 4:]
            if ip[9] == 6 and len(l4) >= 20:
                self.tcp(ip, l4)
            elif ip[9] == 1 and l4[0] == 8:
                if self.unanswered("IE%d" % l4[1]):
                    continue
                self.kinds.append("IE")
                self.heads.append((ip[8], ip[4:6]))
                self.wire.append(("IE", l4[4:6], ip[8], ip[4:6]))
                e = b"\0" + l4[1:2] + b"\0\0" + l4[4:]
                self.send(ip[12:16], 1, e[:2] + struct.pack("!H", checksum(e)) + e[4:])
            elif ip[9] == 17:
                if self.unanswered("U1"):
                    continue
                self.kinds.append("U1")
                self.udp.append((ip[8], ip[4:6]))
                self.wire.append(("U1", l4[:2], 51 <= ip[8] <= 64))
                e = b"\x03\x03\0\0\0\0\0\0" + ip[:28]
                self.send(ip[12:16], 1, e[:2] + struct.pack("!H", checksum(e)) + e[4:])
        os.close(self.tun)


def scan(binary, mode, data):
    target = Target(mode)
    target.start()
    normal = os.path.join(data, os.path.basename(binary))
    cmd = [binary, "-n", "-Pn", "-sS", "-O", "-d", "-p", f"{OPEN},{CLOSED}", "--max-os-tries", {"half-open": "2", "changed": "3"}.get(mode, "1"), "-oX", "-", "-oN", normal, TARGET]
    cmd[1:1] = {"ttl": ["--ttl", "99"], "late": ["--min-rtt-timeout", "1s"]}.get(mode, [])
    began = time.time()
    run = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env={**os.environ, "NMAPDIR": DATA}, cwd=data)
    took = time.time() - began
    target.stop = True
    target.join()
    out = run.stdout.replace("&#xa;", "\n").replace("&#x25;", "%")
    joined = re.sub(r"\nOS:", "", out)
    seq = re.search(r"SEQ\(([^)]*)\)", joined)
    attrs = dict(a.split("=") for a in seq[1].split("%") if "=" in a) if seq else {}
    if not seq or not target.kinds:
        sys.exit(f"{binary} did not fingerprint the target:\n{out[-1500:]}{run.stderr[-1500:]}")
    ids = re.search(r'<ipidsequence class="([^"]*)" values="([^"]*)"', out)
    ts = re.search(r'<tcptssequence class="([^"]*)"(?: values="([^"]*)")?', out)
    xml = re.search(r'<osfingerprint fingerprint="([^"]*)"', out)
    first = list(dict.fromkeys(target.kinds))
    return {
        # The port does not rest between rounds (`osscan-no-rest-between-rounds`).
        **({"seconds": took} if mode not in ("half-open", "changed") else {}),
        "TI CI II SS": tuple(attrs.get(k) for k in ("TI", "CI", "II", "SS")),
        "TS": attrs.get("TS"),
        "uptime": "<uptime " in out,
        "tcptssequence": (ts[1], ts[2] and len(ts[2].split(","))) if ts else None,
        "ISN attributes": tuple(k in attrs for k in ("SP", "GCD", "ISR")),
        "ipidsequence": (ids[1], len(ids[2].split(","))) if ids else None,
        "probe order": first,
        "SYN probes": syn_probes(target.syns) if mode not in ("half-open", "changed", "later") else len(target.syns) if mode != "later" else "not compared",
        "times sent": sorted((t for t in target.tries.items() if mode != "later" or t[0] not in (*range(6, 12), 13, 16)), key=str) if mode not in ("half-open", "changed") else "not compared",
        "all tests": re.findall(r"(?:ECN|T[1-7]|U1|IE)\([^)]*\)", joined) if mode in ("again", "silent") else "not compared",
        "OPS WIN T1": re.findall(r"(?:OPS|WIN|T1)\([^)]*\)", joined) if mode != "half-open" else "not compared",
        "line breaks in the XML fingerprint": bool(re.search(r'<osfingerprint [^>]*\n', run.stdout)),
        "TTLs": ttls([h[0] for h in target.heads]),
        "a new IP ID for each probe": len({h[1] for h in target.heads}) > len(target.heads) // 2,
        "U1 TTL and IP ID": (all(51 <= u[0] <= 64 for u in target.udp), {u[1].hex() for u in target.udp}),
        **({"merged text": merged(open(normal).read()) or sys.exit("no fingerprint in the text"), "merged XML": merged(xml[1]) if xml else None} if mode == "changed" else {}),
        **(rounds(target.wire, out) if mode == "half-open" else {}),
    }, (target.kinds, "TTL, IP ID", [(h[0], h[1].hex()) for h in target.heads]), run.stderr


def syn_probes(ports):
    """The numbers of the SYN probes sent, in their order."""
    return [p - ports[0] for p in ports]


def ttls(seen):
    """Random from 37 to 59, or what they are."""
    return "random" if len(set(seen)) > 3 and all(37 <= t <= 59 for t in seen) else sorted(set(seen))


def merged(text):
    """The tests of a fingerprint in their order, without what ISNs are random for."""
    tests = re.findall(r"(?:SEQ|OPS|WIN|ECN|T[1-7]|U1|IE)\([^)]*\)", re.sub(r"\n(?:OS:)?", "", text))
    return list(dict.fromkeys(re.sub(r"(SP|GCD|ISR)=[^%)]*%?", "", t) for t in tests))


def rounds(wire, out):
    """What the rounds of a scan have of their own, and what became of the last one."""
    syn = [w for w in wire if w[0] == "SYN"]
    isns = re.search(r'<tcpsequence [^>]*values="([^"]*)"', out)
    return {
        "a port serves one SYN": len({w[1] for w in syn}) == len(syn),
        "U1 ports": len({w[1] for w in wire if w[0] == "U1"}),
        "echo IDs": len({w[1] for w in wire if w[0] == "IE"}),
        "U1 TTL in range": all(w[2] for w in wire if w[0] == "U1"),
        "last round's ISNs are new": isns and int(isns[1].split(",")[0], 16) > 0x10000000 + 6400 * 8,
        "answers with old numbers": sum(w[0] == "old answer" for w in wire),
    }


# 7.94 keeps its ports for every round, so such a host spoils its second. The port follows
# 7.95, which changed that; the rest is alike in both.
HALF_OPEN = {
    "a port serves one SYN": True,
    "U1 ports": 2,
    "last round's ISNs are new": True,
    "answers with old numbers": 0,
}


def main():
    # CLONE_NEWNET: from here on there is no way out of this process and its children.
    if ctypes.CDLL(None, use_errno=True).unshare(0x40000000):
        sys.exit(f"SKIP: no network namespace ({os.strerror(ctypes.get_errno())})")
    port = os.path.abspath(sys.argv[1])
    rest = sys.argv[2:]
    nmap = rest.pop(0) if rest and "/" in rest[0] else "/usr/bin/nmap"
    differ = 0
    with tempfile.TemporaryDirectory() as data:
        # Both have been run before one is timed.
        scan(nmap, "shared", data), scan(port, "shared", data)
        for mode in rest or ["shared", "split", "reset", "no-ts", "some-ts", "zero-ts", "eol-ts", "bad-ts", "half-open", "ttl", "lost", "lost-1", "lost-all", "late", "later", "longer", "slow", "slower", "flood", "again", "silent", "changed"]:
            (a, ka, _), (b, kb, eb) = scan(nmap, mode, data), scan(port, mode, data)
            for what in a:
                if mode == "half-open" and what in HALF_OPEN:
                    good = b[what] == HALF_OPEN[what]
                    differ += not good
                    print(f"{'ok  ' if good else 'DIFF'} {mode:8} {what}: 7.95 {HALF_OPEN[what]}  port {b[what]}  (7.94 {a[what]})")
                    continue
                same = a[what] == b[what] if what != "seconds" else abs(a[what] - b[what]) < 0.5
                differ += not same
                print(f"{'ok  ' if same else 'DIFF'} {mode:8} {what}: nmap {a[what]}" + ("" if same else f"  port {b[what]}"))
            if os.environ.get("V"):
                print(" nmap", ka, "\n port", kb, "\n", eb)
    print("MATCH" if not differ else f"{differ} differences")
    return bool(differ)


if __name__ == "__main__":
    sys.exit(main())

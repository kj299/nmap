#!/usr/bin/env python3
"""A raw port scan of a host slower than the first timeout, by 7.94 and by the port.

    slow_host.py PORT-BINARY [NMAP-BINARY]

The target is `ipid_target.py`'s: this script, behind a TUN device at 192.0.2.2
(TEST-NET-1), in a network namespace of its own with no other interface up, so nothing
can leave the machine. Each of its answers takes as long as the case says. Of its ports
every third is open, every third closed and every third silent. Each port's state and
reason must be the same from both tools; how many probes each sent and how long it took
are printed, and must be near each other. Needs root. Exits 1 if anything differs.
"""
import ctypes
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "m5"))
import ipid_target  # noqa: E402

# Options, the seconds an answer takes, and the ports scanned.
CASES = [
    (["-sS", "-T4"], 0.6, "80,81"),
    (["-sS", "-T4"], 0.6, "80"),
    (["-sS", "-T4"], 0.6, "1-60"),
    (["-sS", "-T4"], 1.2, "1-20"),
    (["-sS", "-T5"], 0.4, "1-60"),
    (["-sS"], 1.5, "1-20"),
    (["-sS", "-T4", "--max-retries", "0"], 0.6, "1-20"),
    (["-sS", "-T4", "--open"], 0.6, "1-20"),
    (["-sA", "-T4"], 0.6, "1-20"),
    (["-sF", "-T4"], 0.6, "1-20"),
    (["-sU", "-T4"], 0.6, "1-10"),
    (["-sS", "-T4", "--scan-delay", "2s", "--max-retries", "0"], 0.6, "1,2"),
    (["-sS", "-T4"], 0.05, "1-60"),
]


class SlowTarget(ipid_target.Target):
    """Answers each probe `delay` seconds after it, the silent ports' none."""

    def __init__(self, delay):
        super().__init__("shared")
        self.delay, self.probes, self.asked = delay, 0, {}

    def later(self, proto, ip, body):
        src = socket.inet_aton(ipid_target.TARGET)
        if proto == 6:
            pseudo = src + ip[12:16] + struct.pack("!BBH", 0, 6, len(body))
            body = body[:16] + struct.pack("!H", ipid_target.checksum(pseudo + body)) + body[18:]
        threading.Timer(self.delay, self.send, (ip[12:16], proto, body)).start()

    def tcp(self, ip, seg):
        sport, dport, seq, ack, _, flags = struct.unpack("!HHIIBB", seg[:14])
        if flags & 4:
            return
        self.probes += 1
        kind = dport % 3
        if kind == 1:
            return
        if kind == 2 and flags == 2:
            head = struct.pack("!HHIIBBHHH", dport, sport, 1, seq + 1, 0x50, 0x12, 1024, 0, 0)
        elif flags & 16:
            head = struct.pack("!HHIIBBHHH", dport, sport, ack, 0, 0x50, 4, 0, 0, 0)
        else:
            ack = seq + (1 if flags & 3 else 0)
            head = struct.pack("!HHIIBBHHH", dport, sport, 0, ack, 0x50, 0x14, 0, 0, 0)
        self.later(6, ip, head)

    def run(self):
        while not self.stop:
            packet = os.read(self.tun, 65535)
            if packet[0] >> 4 != 4 or packet[16:20] != socket.inet_aton(ipid_target.TARGET):
                continue
            if packet[9] == 6:
                self.tcp(packet, packet[20:])
            elif packet[9] == 17:
                self.probes += 1
                if packet[23] % 3 == 0:
                    body = struct.pack("!BBHI", 3, 3, 0, 0) + packet[:28]
                    body = body[:2] + struct.pack("!H", ipid_target.checksum(body)) + body[4:]
                    self.later(1, packet, body)


def states(binary, options, ports, target):
    """`{port: (state, reason)}`, from the XML, its `extrareasons` included."""
    target.probes, began = 0, time.time()
    out = subprocess.run(
        [binary, "-n", "-Pn", "-r", "-oX", "-", *options, "-p", ports, ipid_target.TARGET],
        capture_output=True, text=True, timeout=120)
    took, probes = time.time() - began, target.probes
    if out.returncode:
        sys.exit(f"{binary} {options}: {out.stderr}")
    found = {}
    for port, state, reason in re.findall(
            r'portid="(\d+)"><state state="([^"]+)" reason="([^"]+)"', out.stdout):
        found[int(port)] = state, reason
    extra = re.findall(r'<extraports state="([^"]+)" count="(\d+)">(.*?)</extraports>',
                       out.stdout, re.S)
    found["extra"] = [(s, n, sorted(re.findall(r'reason="([^"]+)" count="(\d+)"', r)))
                      for s, n, r in extra]
    return found, probes, took


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    tools = [sys.argv[2] if len(sys.argv) == 3 else "nmap", os.path.abspath(sys.argv[1])]
    if ctypes.CDLL(None, use_errno=True).unshare(0x40000000):  # CLONE_NEWNET
        sys.exit("cannot make a network namespace: root only")
    target, bad = SlowTarget(0), 0
    target.start()
    for options, delay, ports in CASES:
        target.delay = delay
        (theirs, n1, t1), (ours, n2, t2) = (states(t, options, ports, target) for t in tools)
        near = abs(n1 - n2) <= max(2, n1 // 10) and abs(t1 - t2) <= max(0.5, t1 / 4)
        same = theirs == ours
        bad += not (same and near)
        print(f"{'ok  ' if same and near else 'DIFF'} {' '.join(options)} -p {ports}, answers in "
              f"{delay} s: probes {n1}/{n2}, seconds {t1:.2f}/{t2:.2f}")
        if not same:
            for k in theirs.keys() | ours.keys():
                if theirs.get(k) != ours.get(k):
                    print(f"       {k}: nmap {theirs.get(k)}  port {ours.get(k)}")
        time.sleep(delay + 0.1)
    print("MATCH" if not bad else f"{bad} differences")
    target.stop = True
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()

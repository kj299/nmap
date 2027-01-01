#!/usr/bin/env python3
"""Smoke test: does the built program work at all on this operating system?

It starts its own servers on 127.0.0.1 and scans only them, so nothing leaves
the machine, and it needs no root, no packet capture and no C nmap. CI runs it
on Linux and on Windows (`smoke` in .github/workflows/nmap-rs-ci.yml). Parity
with nmap 7.94 is the differential gates' job, not this one's.

    python smoke.py --port PATH/TO/nmap-rs [--data DIR] [--runner CMD]

--data    the directory holding nmap-services, nselib/ and scripts/
          (default: this checkout's root)
--runner  a command to run the program under, such as `wine`

Exit: 0 every check passed; 1 one failed; 2 the program could not be started.
"""
import argparse
import os
import shlex
import socketserver
import subprocess
import sys
import tempfile
import threading
import traceback
import xml.etree.ElementTree as ET
from socket import AF_INET, SOCK_STREAM, socket

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
HOST = "127.0.0.1"
# One scan takes a second or two; a hang must fail the job, not hold it.
TIMEOUT = 90
# Windows retries a refused connection for a second or two before it reports the
# refusal. nmap's own time-outs on loopback are shorter, so a closed port would be
# called filtered there. Where refusals come at once, this costs nothing.
PATIENT = ("--initial-rtt-timeout", "5s", "--min-rtt-timeout", "5s")


class Ssh(socketserver.BaseRequestHandler):
    """Speaks first, as an SSH server does."""

    def handle(self):
        self.request.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        self.request.settimeout(5)
        try:
            self.request.recv(1024)
        except OSError:
            pass


class Http(socketserver.BaseRequestHandler):
    """Answers any request with one page."""

    def handle(self):
        self.request.settimeout(5)
        try:
            if not self.request.recv(4096):
                return
            body = b"<html><head><title>Smoke page</title></head></html>"
            self.request.sendall(
                b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n"
                b"Content-Type: text/html\r\nConnection: close\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body) + body
            )
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # a scan's connection may be reset at any point


def serve(handler):
    server = Server((HOST, 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


class Smoke:
    def __init__(self, command, data, work):
        self.command, self.data, self.work = command, data, work
        self.ssh, self.http = serve(Ssh), serve(Http)
        # Bound and never listening: nothing else can take the port, and a
        # connection to it is refused.
        self.held = socket(AF_INET, SOCK_STREAM)
        self.held.bind((HOST, 0))
        self.closed = self.held.getsockname()[1]

    def run(self, *args):
        """Run the program; its exit code, stdout and stderr (as text)."""
        r = subprocess.run(
            self.command + list(args),
            cwd=self.work,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT,
        )
        self.last = r
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")

    def scan(self, *args):
        """Scan 127.0.0.1, which must succeed; the XML report's host element."""
        rc, out, err = self.run("--datadir", self.data, "-sT", "-n", *PATIENT, "-oX", "scan.xml",
                                *args, HOST)
        check(rc == 0, f"exit code {rc}")
        check("panicked" not in err, "it panicked")
        self.out = out
        host = ET.parse(os.path.join(self.work, "scan.xml")).getroot().find("host")
        check(host is not None, "no host in the XML report")
        return host

    def ports(self, *numbers):
        return "-p" + ",".join(str(n) for n in numbers)

    # The checks, in order.

    def version(self):
        rc, out, _ = self.run("--version")
        check(rc == 0 and "nmap-rs" in out, "no version")

    def bad_option_is_refused(self):
        rc, _, err = self.run("--no-such-option", HOST)
        check(rc != 0 and "--no-such-option" in err, "it was accepted")

    def port_states(self):
        host = self.scan("-Pn", self.ports(self.ssh, self.http, self.closed))
        check(host.find("status").get("state") == "up", "the host is not up")
        states = {int(p.get("portid")): p.find("state").get("state") for p in host.iter("port")}
        want = {self.ssh: "open", self.http: "open", self.closed: "closed"}
        check(states == want, f"want {want}, have {states}")

    def host_discovery(self):
        # Without -Pn. The ping must not lose a host that is there.
        host = self.scan(self.ports(self.ssh))
        check(host.find("status").get("state") == "up", "the host is not up")

    def every_output_format(self):
        # A space and a letter outside ASCII, as in many a Windows user's folder.
        folder = os.path.join(self.work, "my sc\u00e4ns")
        os.mkdir(folder)
        self.scan("-Pn", self.ports(self.ssh), "-oN", os.path.join(folder, "a.nmap"),
                  "-oG", os.path.join(folder, "a.gnmap"))
        check(f"{self.ssh}/tcp" in self.out, "the port is not on the terminal")
        for name, text in (("a.nmap", f"{self.ssh}/tcp"), ("a.gnmap", f"{self.ssh}/open/tcp")):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                check(text in f.read(), f"the port is not in {name}")

    def service_names(self):
        # From nmap-services: a name that only the data file can give.
        host = self.scan("-Pn", "-p", "22")
        s = host.find(".//service")
        name = None if s is None else s.get("name")
        check(name == "ssh", f"port 22 is {name}")

    def service_versions(self):
        # From nmap-service-probes: one match on a banner, one on a reply.
        host = self.scan("-Pn", "-sV", self.ports(self.ssh, self.http))
        found = {int(p.get("portid")): p.find("service") for p in host.iter("port")}
        for port, name, product, version in (
            (self.ssh, "ssh", "OpenSSH", "9.6"),
            (self.http, "http", "nginx", "1.24.0"),
        ):
            s = found[port]
            check(s is not None, f"no service on {name}'s port")
            have = tuple(s.get(k) for k in ("name", "product", "version"))
            check(have == (name, product, version), f"want {(name, product, version)}, have {have}")

    def scripts(self):
        # scripts/ and nselib/: one raw socket script, one on the http library.
        host = self.scan("-Pn", "-sV", "--script", "banner,http-title", self.ports(self.ssh, self.http))
        found = {s.get("id"): s.get("output") for s in host.iter("script")}
        check("SSH-2.0-OpenSSH_9.6" in (found.get("banner") or ""), f"banner: {found}")
        check("Smoke page" in (found.get("http-title") or ""), f"http-title: {found}")

    CHECKS = (version, bad_option_is_refused, port_states, host_discovery,
              every_output_format, service_names, service_versions, scripts)


def check(ok, why):
    if not ok:
        raise AssertionError(why)


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--port", required=True, help="the nmap-rs program")
    p.add_argument("--data", default=ROOT, help="nmap's data directory")
    p.add_argument("--runner", default="", help="a command to run it under")
    a = p.parse_args()
    program = os.path.abspath(a.port)
    if not os.path.isfile(program):
        print(f"{program} is not a file", file=sys.stderr)
        return 2
    command = shlex.split(a.runner) + [program]
    failed = 0
    with tempfile.TemporaryDirectory() as work:
        smoke = Smoke(command, os.path.abspath(a.data), work)
        for run in Smoke.CHECKS:
            smoke.last = None
            try:
                run(smoke)
                print(f"ok    {run.__name__}", flush=True)
            except Exception as e:  # noqa: BLE001 - report it and go on
                failed += 1
                print(f"FAIL  {run.__name__}: {type(e).__name__}: {e}", flush=True)
                if not isinstance(e, AssertionError):
                    traceback.print_exc(file=sys.stdout)
                if smoke.last is not None:
                    for name, text in (("stdout", smoke.last.stdout), ("stderr", smoke.last.stderr)):
                        # Escaped: a Windows console may not have the characters.
                        for line in text.decode("utf-8", "backslashreplace").splitlines():
                            print(f"      {name}: {ascii(line)[1:-1]}")
    print(f"{len(Smoke.CHECKS) - failed} of {len(Smoke.CHECKS)} checks passed on {sys.platform}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

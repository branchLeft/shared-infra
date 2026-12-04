#!/usr/bin/python3 -I
"""The storage gateway's health and outside-reachability probe.

Run once a minute by a systemd timer, as root, on the gateway's own host. It writes one Prometheus
textfile that the host's node_exporter reads, and changes nothing else. It reads no secret: it
reads the host's addresses and listening sockets, asks the gateway's own readiness endpoint, and
counts the gateway's structured log lines for the last window.

What it reports (all gauges):

* ``up``: the readiness endpoint answered 200 on the private address.
* ``window_requests``, ``window_server_errors``, ``window_deadline_hits``: counts over the window.
* ``public_addresses``: global addresses on the host. A private-only host has none.
* ``outside_reachable``: 1 when a listener on the gateway's port is bound to anything but the
  private address, or the port answers on a global address of this host; 0 otherwise.
* ``spool_mounted``: the spool directory is a mount point of its own.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

METRIC_PREFIX = "branchleft_storage_gateway_"
# The ports the container can listen on. The admin port is never published by the unit, so a
# listener on it anywhere but loopback is as wrong as one on the tenant port.
WATCHED_PORTS = (8443, 8444)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
CONNECT_TIMEOUT_SECONDS = 2.0
READY_TIMEOUT_SECONDS = 5.0
COMMAND_TIMEOUT_SECONDS = 20


@dataclass(frozen=True)
class LogCounts:
    """What the gateway logged in the window."""

    requests: int
    server_errors: int
    deadline_hits: int


@dataclass(frozen=True)
class Exposure:
    """How far the gateway can be reached from beyond the private network."""

    public_addresses: int
    public_listeners: int
    public_answers: int

    @property
    def outside_reachable(self) -> int:
        """Return 1 when a listener or an answer on a global address was found."""
        return 1 if self.public_listeners > 0 or self.public_answers > 0 else 0


def global_addresses(ip_json: str) -> list[str]:
    """Return the global addresses of an ``ip -j address show`` document.

    Loopback, link-local, private, shared (carrier-grade NAT) and unique-local addresses are not
    global. Text that is not the expected document yields an empty list: the caller then reports
    no public address, and the listener test below does not depend on it.
    """
    try:
        document: object = json.loads(ip_json)
    except ValueError:
        return []
    found: list[str] = []
    if not isinstance(document, list):
        return found
    for interface in document:
        if not isinstance(interface, dict):
            continue
        infos = interface.get("addr_info")
        if not isinstance(infos, list):
            continue
        for info in infos:
            local = info.get("local") if isinstance(info, dict) else None
            if not isinstance(local, str):
                continue
            try:
                address = ipaddress.ip_address(local)
            except ValueError:
                continue
            if address.is_global:
                found.append(local)
    return found


def _split_local(field: str) -> tuple[str, int] | None:
    """Split an ``ss`` local address into its host and port."""
    host, separator, port_text = field.rpartition(":")
    if separator == "" or not port_text.isdigit():
        return None
    return host.strip("[]"), int(port_text)


def public_listeners(ss_output: str, private_address: str, ports: Iterable[int]) -> list[str]:
    """Return the listeners on a watched port that are not on the private address or loopback.

    The input is ``ss -H -ltn``. A listener bound to the unspecified address (``0.0.0.0``, ``*``,
    ``::``) is outside the private network's protection, and so is one bound to any other
    address. Each result is the ``host:port`` text of one such listener.
    """
    watched = set(ports)
    found: list[str] = []
    for line in ss_output.splitlines():
        columns = line.split()
        if len(columns) < 4:
            continue
        local = _split_local(columns[3])
        if local is None or local[1] not in watched:
            continue
        host = local[0]
        if host in LOOPBACK_HOSTS or host == private_address:
            continue
        found.append(f"{host}:{local[1]}")
    return found


def answering_addresses(
    addresses: Sequence[str],
    ports: Iterable[int],
    connect: Callable[[str, int], bool],
) -> list[str]:
    """Return each ``address:port`` of the addresses and ports that accepts a connection."""
    answered: list[str] = []
    for address in addresses:
        for port in ports:
            if connect(address, port):
                answered.append(f"{address}:{port}")
    return answered


def tcp_connect(address: str, port: int) -> bool:
    """Return True when a TCP connection to the address and port is accepted."""
    try:
        with socket.create_connection((address, port), timeout=CONNECT_TIMEOUT_SECONDS):
            return True
    except OSError:
        return False


def count_log_lines(lines: Iterable[str]) -> LogCounts:
    """Count requests, server errors and upstream deadline hits in the gateway's log lines.

    A line that is not one JSON object is skipped, as is a field of the wrong type: the log is
    the gateway's, but this reader never trusts its shape. A server error is a finished request
    whose status is 500 or more. A deadline hit is an upstream call whose outcome is ``timeout``.
    """
    requests = 0
    server_errors = 0
    deadline_hits = 0
    for line in lines:
        try:
            entry: object = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        event = entry.get("event")
        if event == "request":
            requests += 1
            status = entry.get("status")
            if isinstance(status, int) and not isinstance(status, bool) and status >= 500:
                server_errors += 1
        elif event == "upstream-call" and entry.get("outcome") == "timeout":
            deadline_hits += 1
    return LogCounts(requests=requests, server_errors=server_errors, deadline_hits=deadline_hits)


def render_metrics(
    *,
    now: float,
    up: bool,
    counts: LogCounts,
    exposure: Exposure,
    spool_mounted: bool,
) -> str:
    """Return the textfile body, with the exposition format's HELP and TYPE lines."""
    rows: list[tuple[str, str, int | float]] = [
        ("probe_timestamp_seconds", "Unix time of this probe run.", int(now)),
        ("up", "1 when the readiness endpoint answered 200 on the private address.", int(up)),
        ("window_requests", "Requests the gateway finished in the window.", counts.requests),
        (
            "window_server_errors",
            "Requests the gateway finished with a status of 500 or more in the window.",
            counts.server_errors,
        ),
        (
            "window_deadline_hits",
            "Upstream calls that ran into the gateway's deadline in the window.",
            counts.deadline_hits,
        ),
        (
            "public_addresses",
            "Global addresses on this host; a private-only host has none.",
            exposure.public_addresses,
        ),
        (
            "outside_reachable",
            "1 when a gateway port listens beyond the private address or answers publicly.",
            exposure.outside_reachable,
        ),
        (
            "spool_mounted",
            "1 when the spool directory is a mount point of its own.",
            int(spool_mounted),
        ),
    ]
    out: list[str] = []
    for name, help_text, value in rows:
        full = METRIC_PREFIX + name
        out.extend((f"# HELP {full} {help_text}", f"# TYPE {full} gauge", f"{full} {value}"))
    return "\n".join(out) + "\n"


def write_atomically(path: Path, text: str) -> None:
    """Write the file by renaming a finished temporary file over it, mode 0644."""
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".storage_gateway.", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        Path(temporary).chmod(0o644)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _run(command: Sequence[str]) -> str:
    """Run a command and return its output, or an empty string when it cannot be run."""
    try:
        done = subprocess.run(  # noqa: S603
            command,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout


def is_ready(address: str, port: int) -> bool:
    """Return True when the gateway's readiness endpoint answers 200 over TLS on the address.

    The certificate is not verified: the request goes to this host's own private address and
    carries no credential, and the certificate's name is the tenants' concern, not this probe's.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection(
        address, port, timeout=READY_TIMEOUT_SECONDS, context=context
    )
    try:
        connection.request("GET", "/readyz")
        return connection.getresponse().status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def is_mount_point(path: Path) -> bool:
    """Return True when the path is a directory that is a mount point."""
    return path.is_dir() and os.path.ismount(path)


def parse_arguments(argv: Sequence[str]) -> argparse.Namespace:
    """Read the command line: the private address and the paths, never a value."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--unit", required=True)
    parser.add_argument("--spool-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--window-seconds", type=int, default=300)
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    """Gather, render and write; return 0 whatever the gateway's state, so the timer stays quiet."""
    arguments = parse_arguments(argv)
    address = str(arguments.address)
    port = int(arguments.port)
    try:
        private = ipaddress.ip_address(address).is_private
    except ValueError:
        private = False
    if not private:
        # Never probe, or report on, an address that is not private: the unit's own input
        # check refuses it, so reaching here is a fault worth a failed run.
        sys.stderr.write("the probe's address is not a private address\n")
        return 2
    public = global_addresses(_run(["/usr/sbin/ip", "-j", "address", "show"]))
    listeners = public_listeners(
        _run(["/usr/bin/ss", "-H", "-ltn"]), address, set(WATCHED_PORTS) | {port}
    )
    answers = answering_addresses(public, sorted(set(WATCHED_PORTS) | {port}), tcp_connect)
    exposure = Exposure(
        public_addresses=len(public),
        public_listeners=len(listeners),
        public_answers=len(answers),
    )
    journal = _run(
        [
            "/usr/bin/journalctl",
            "--unit",
            str(arguments.unit),
            f"--since=-{int(arguments.window_seconds)}s",
            "--output=cat",
            "--no-pager",
        ]
    )
    text = render_metrics(
        now=time.time(),
        up=is_ready(address, port),
        counts=count_log_lines(journal.splitlines()),
        exposure=exposure,
        spool_mounted=is_mount_point(Path(arguments.spool_dir)),
    )
    write_atomically(Path(arguments.output), text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

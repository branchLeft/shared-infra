#!/usr/bin/python3 -I
# Carries each tenant's colour health into the portal, once a minute
# (branchleft-health-collect.timer). Installed root-owned, mode 0700, at
# /usr/local/sbin/branchleft-health-collect, on ops1. See
# branchleft-health-collect.md for why it is a native program, what it runs, how it
# learns its tenants from the portal's own placement record, and the one rule that a
# colour it could not ask is never written as healthy.
from __future__ import annotations

import dataclasses
import http.client
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

PROG = 'branchleft-health-collect'
DOCKER = '/usr/bin/docker'

# The one container the portal's collector runs in: the owner console's, which
# already holds the database URL the collector writes with.
PROJECT_LABEL = 'com.docker.compose.project'
SERVICE_LABEL = 'com.docker.compose.service'
PROJECT = 'control-plane'
SERVICE = 'console'
PS_FORMAT = '{{.ID}}'
CONTAINER_ID = re.compile(r'[0-9a-f]{12,64}')
COLLECTOR = ('node', 'dist/collector/healthMain.js')
# The step in the same container that prints the tenants the portal places, and where.
PLACEMENT = ('node', 'dist/collector/healthTargetsMain.js')

# What the children get: no inherited environment, so no DOCKER_HOST or the like.
CHILD_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}

# A tenant's app host claims three ports for it at onboarding and records the first,
# `app_host_port` (the tenant_entry program's claim line, `port_a=<p> port_b=<p+1>
# port_health=<p+2>`): colour a's Ghost there, colour b's one above, and the health
# router two above. A test holds these offsets to a copy of that claim line.
PORT_A_OFFSET = 0
PORT_B_OFFSET = 1
PORT_HEALTH_OFFSET = 2
COLOUR_OFFSETS = (PORT_A_OFFSET, PORT_B_OFFSET)
# The router answers `GET /healthz` and `GET /metrics`, and picks the colour from this
# header, whose value is the colour's own upstream, `<host address>:<colour port>`.
# `/healthz` is 200 for a colour that serves and 503 for any other state of it, drained or
# not ready, and carries no version. `/metrics` relays that colour's own sidecar text
# (200), which does: its drain flag, Ghost's reported version and whether it is the
# intended one. Any other path is 404.
HEALTH_PATH = '/healthz'
METRICS_PATH = '/metrics'
# The most text one colour's `/metrics` may be, in bytes: the portal's own limit on a
# scrape (`MAX_SCRAPE_CHARS`), which a test holds this equal to.
MAX_SCRAPE_BYTES = 16 * 1024
READ_CHUNK_BYTES = 1024
COLOUR_HEADER = 'X-Colour-Upstream'
SERVING = 'serving'
NOT_SERVING = 'not-serving'
MAX_CHILD_LOG_BYTES = 64 * 1024
USAGE_EXIT = 2

# The same shape a tenant name has (TENANT_NAME_PATTERN): a slug and nothing else.
SLUG = re.compile(r'[a-z][a-z0-9-]{1,24}[a-z0-9]')
# The same shape a placement host has (PLACEMENT_HOST_PATTERN): a short name.
HOST = re.compile(r'[a-z][a-z0-9-]{0,61}[a-z0-9]')
# A tenant's first claimed port: the register's own range (APP_HOST_PORT_MIN, _MAX).
PORT_MIN = 1024
PORT_MAX = 65535
MAX_PLACED_BYTES = 256 * 1024
MAX_PLACED = 500
HOSTS_ENV = 'HEALTH_HOSTS'


@dataclasses.dataclass(frozen=True)
class Config:
    docker: str = DOCKER
    # Each tenant host's private address, by the short name the portal places a tenant under.
    # These are facts about hosts, which the estate fixes, not about tenants.
    hosts: tuple[tuple[str, str], ...] = ()
    # The whole check of one colour, connect to the status line, so one slow colour cannot hold the minute.
    fetch_timeout_s: float = 5.0
    list_timeout_s: float = 30.0
    exec_timeout_s: float = 60.0


@dataclasses.dataclass(frozen=True)
class Target:
    # The host's private address and its health router's port, and the upstream the check names.
    host: str
    port: int
    upstream: str


@dataclasses.dataclass(frozen=True)
class Tenant:
    slug: str
    # One entry per colour, colour a first; None where the program has no address to ask.
    colours: tuple[Target | None, ...]


@dataclasses.dataclass(frozen=True)
class TenantRead:
    """What one run learned of one tenant: each colour's `/metrics` text (carries the
    version) when every colour's was read, otherwise each colour's health state."""

    # One state per colour, None where it could not be asked.
    colours: tuple[str | None, ...]
    # Each colour's `/metrics` text, only when both colours' health and text were read.
    scrapes: tuple[str, ...] | None
    # Whether every colour's health was asked.
    complete: bool


@dataclasses.dataclass(frozen=True)
class Placed:
    slug: str
    host: str
    # The first of the three ports the tenant's app host claimed for it (`app_host_port`).
    port: int


class UsageError(Exception):
    """An argument, or a host or port the environment names, that is not usable."""


class NotRead(Exception):
    """A colour that could not be read. The message is fixed text, never what the colour sent."""


def log(message: str) -> None:
    sys.stderr.write(f'{PROG}: {message}\n')


def health_target(address: str, port: int, colour_offset: int) -> Target | None:
    """The router on `port + PORT_HEALTH_OFFSET` at a private IPv4 address, asked about one colour.

    None where that port would be past the end of the range: not wrapped, not clipped."""
    health_port = port + PORT_HEALTH_OFFSET
    if not PORT_MIN <= port or health_port > PORT_MAX:
        return None
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise UsageError('a host address must be an IPv4 address, not a name') from None
    if not ip.is_private:
        raise UsageError('a host address must be a private address')
    return Target(str(ip), health_port, f'{ip}:{port + colour_offset}')


def parse_hosts(text: str) -> tuple[tuple[str, str], ...]:
    """`<host>=<private IPv4>` pairs, separated by spaces: the estate's tenant hosts, never a tenant."""
    pairs: list[tuple[str, str]] = []
    for item in text.split():
        name, separator, address = item.partition('=')
        if not separator or HOST.fullmatch(name) is None:
            raise UsageError(f'{HOSTS_ENV} is <host>=<private IPv4 address> pairs')
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            raise UsageError(f'{HOSTS_ENV} must give IPv4 addresses') from None
        if not ip.is_private:
            raise UsageError(f'{HOSTS_ENV} must give private addresses')
        pairs.append((name, str(ip)))
    if len({name for name, _ in pairs}) != len(pairs):
        raise UsageError(f'{HOSTS_ENV} names a host twice')
    return tuple(pairs)


def config_from_environment(environ: dict[str, str]) -> Config:
    return Config(hosts=parse_hosts(environ.get(HOSTS_ENV, '')))


def colour_target(cfg: Config, placed: Placed, colour_offset: int) -> Target | None:
    """The health check of one colour of a placed tenant, or None where its host has no address here."""
    address = dict(cfg.hosts).get(placed.host)
    if address is None:
        return None
    return health_target(address, placed.port, colour_offset)


def parse_placed(text: str) -> list[Placed]:
    """What the console container prints: `{"tenants":[{"tenant","host","port"}]}` and nothing else."""
    try:
        document = json.loads(text)
    except ValueError:
        raise NotRead('the placement was not JSON') from None
    if not isinstance(document, dict) or set(document) != {'tenants'} or not isinstance(document['tenants'], list):
        raise NotRead('the placement was not the contract')
    entries = document['tenants']
    if len(entries) > MAX_PLACED:
        raise NotRead('the placement had too many tenants')
    placed: list[Placed] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {'tenant', 'host', 'port'}:
            raise NotRead('a placed tenant was not the contract')
        slug, host, port = entry['tenant'], entry['host'], entry['port']
        if (
            not isinstance(slug, str) or SLUG.fullmatch(slug) is None
            or not isinstance(host, str) or HOST.fullmatch(host) is None
            or type(port) is not int or not PORT_MIN <= port <= PORT_MAX
        ):
            raise NotRead('a placed tenant was not the contract')
        placed.append(Placed(slug, host, port))
    if len({entry.slug for entry in placed}) != len(placed):
        raise NotRead('the placement named a tenant twice')
    return placed


def run(
    argv: list[str], timeout_s: float, stdin: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        argv,
        input=stdin,
        stdin=subprocess.DEVNULL if stdin is None else None,
        capture_output=True,
        timeout=timeout_s,
        check=False,
        env=CHILD_ENV,
    )


def fetch(cfg: Config, target: Target) -> str:
    """One colour's state, or NotRead. No redirect is followed and no proxy is used.

    The answer is its status alone: 200 is serving, 503 is not serving, and any other status
    is not an answer from the router. The body is never read. A router that is silent is
    cut off by the socket timeout, on the connect, the send and the status line each."""
    connection = http.client.HTTPConnection(target.host, target.port, timeout=cfg.fetch_timeout_s)
    try:
        connection.request('GET', HEALTH_PATH, headers={COLOUR_HEADER: target.upstream})
        response = connection.getresponse()
        status = response.status
    except (OSError, http.client.HTTPException) as exc:
        raise NotRead(f'the health router could not be asked: {type(exc).__name__}') from None
    finally:
        connection.close()
    if status == 200:
        return SERVING
    if status == 503:
        return NOT_SERVING
    raise NotRead(f'the health router answered {status}')


def fetch_metrics(cfg: Config, target: Target) -> str:
    """One colour's sidecar text through the router, or NotRead. No redirect is followed and
    no proxy is used.

    Only a 200 is an answer; the text is read to its end within MAX_SCRAPE_BYTES (a longer one
    is refused, not cut) and the whole read, not each receive, has the timeout, so a router
    that drips a byte at a time cannot hold the minute. It must be UTF-8. What the text means is
    not decided here: the portal parses it and writes `unknown` for a text that is not a sidecar's."""
    deadline = time.monotonic() + cfg.fetch_timeout_s
    connection = http.client.HTTPConnection(target.host, target.port, timeout=cfg.fetch_timeout_s)
    body = b''
    try:
        connection.request('GET', METRICS_PATH, headers={COLOUR_HEADER: target.upstream})
        response = connection.getresponse()
        status = response.status
        if status == 200:
            while len(body) <= MAX_SCRAPE_BYTES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('the metrics were not all read in time')
                if connection.sock is not None:
                    connection.sock.settimeout(remaining)
                chunk = response.read1(READ_CHUNK_BYTES)
                if not chunk:
                    break
                body += chunk
    except (OSError, http.client.HTTPException) as exc:
        raise NotRead(f'the health router could not be asked for metrics: {type(exc).__name__}') from None
    finally:
        connection.close()
    if status != 200:
        raise NotRead(f'the health router answered {status} for metrics')
    if len(body) > MAX_SCRAPE_BYTES:
        raise NotRead('the metrics are too long')
    try:
        return body.decode('utf-8')
    except UnicodeDecodeError:
        raise NotRead('the metrics are not UTF-8') from None


def find_collector_container(cfg: Config) -> str:
    """The id of the one running console container, or NotRead."""
    argv = [
        cfg.docker, 'ps', '--filter', 'status=running',
        '--filter', f'label={PROJECT_LABEL}={PROJECT}',
        '--filter', f'label={SERVICE_LABEL}={SERVICE}',
        '--format', PS_FORMAT,
    ]
    try:
        done = run(argv, cfg.list_timeout_s)
    except (OSError, subprocess.SubprocessError) as exc:
        raise NotRead(f'the console container could not be listed: {type(exc).__name__}') from None
    if done.returncode != 0:
        raise NotRead(f'docker ps exit {done.returncode}')
    ids = done.stdout.decode('utf-8', 'replace').split()
    if len(ids) != 1 or CONTAINER_ID.fullmatch(ids[0]) is None:
        raise NotRead(f'{len(ids)} running console containers, not one')
    return ids[0]


def list_placed(cfg: Config, container: str) -> list[Placed]:
    """The tenants the portal places on a host, read inside the console container; or NotRead."""
    argv = [cfg.docker, 'exec', container, *PLACEMENT]
    try:
        done = run(argv, cfg.exec_timeout_s)
    except (OSError, subprocess.SubprocessError) as exc:
        raise NotRead(f'the placement could not be read: {type(exc).__name__}') from None
    if done.returncode != 0:
        # The step's own line (an error name, never a connection detail) goes to the journal.
        sys.stderr.write(done.stderr[:MAX_CHILD_LOG_BYTES].decode('utf-8', 'replace'))
        raise NotRead(f'the placement step exited {done.returncode}')
    if len(done.stdout) > MAX_PLACED_BYTES:
        raise NotRead('the placement is too long')
    try:
        return parse_placed(done.stdout.decode('utf-8'))
    except UnicodeDecodeError:
        raise NotRead('the placement is not UTF-8') from None


def read_tenant(cfg: Config, tenant: Tenant) -> TenantRead:
    """One health state per colour, None where it was not asked; and, when every colour was
    asked, each colour's `/metrics` text if both could be read.

    The text is what carries the version, so it is preferred. A router that cannot give it
    (one not yet updated, or a sidecar that is down for it alone) leaves the health states,
    which read as healthy with no version: that is logged, and is not a failed run."""
    states: list[str | None] = []
    complete = True
    for colour, target in zip('ab', tenant.colours):
        try:
            if target is None:
                raise NotRead('no address for its host, or its ports are off the end of the range')
            states.append(fetch(cfg, target))
        except NotRead as exc:
            # The collector writes this tenant as unknown: the colour that did answer is
            # not enough to say that exactly one colour serves.
            log(f'{tenant.slug}: colour {colour} not read: {exc}')
            states.append(None)
            complete = False
    if not complete:
        return TenantRead(tuple(states), None, False)
    scrapes: list[str] = []
    for colour, target in zip('ab', tenant.colours):
        try:
            assert target is not None  # every colour was asked above
            scrapes.append(fetch_metrics(cfg, target))
        except NotRead as exc:
            log(f'{tenant.slug}: colour {colour} version not read: {exc}')
            return TenantRead(tuple(states), None, True)
    return TenantRead(tuple(states), tuple(scrapes), True)


def hand_over(cfg: Config, container: str, report: bytes) -> bool:
    """Pipes the report to the collector inside the console container. True when it exited 0."""
    argv = [cfg.docker, 'exec', '-i', container, *COLLECTOR]
    try:
        done = run(argv, cfg.exec_timeout_s, stdin=report)
    except (OSError, subprocess.SubprocessError) as exc:
        log(f'the collector did not run: {type(exc).__name__}')
        return False
    # The collector's own lines (one per tenant, no scrape, version or id) are the run log.
    sys.stderr.write(done.stderr[:MAX_CHILD_LOG_BYTES].decode('utf-8', 'replace'))
    if done.returncode != 0:
        log(f'the collector exited {done.returncode}')
        return False
    return True


def main(argv: list[str], cfg: Config | None = None) -> int:
    if argv:
        # Nothing per tenant is typed: the tenants are the portal's own record.
        log('usage: branchleft-health-collect (no arguments: the tenants are read from the portal)')
        return USAGE_EXIT
    if cfg is None:
        try:
            cfg = config_from_environment(dict(os.environ))
        except UsageError as exc:
            log(str(exc))
            return USAGE_EXIT

    # The console container is found first: the placement is read inside it, and so is the write.
    try:
        container = find_collector_container(cfg)
        placed = list_placed(cfg, container)
    except NotRead as exc:
        log(f'nothing written: {exc}')
        return 1
    if not placed:
        log('the portal places no tenant on a host: nothing to read')
        return 0

    # A colour that cannot be read is still reported, as null, so the portal's old reading
    # of that tenant is replaced with unknown rather than left to read as healthy.
    ok = True
    entries: list[dict[str, object]] = []
    for entry in placed:
        tenant = Tenant(entry.slug, tuple(colour_target(cfg, entry, offset) for offset in COLOUR_OFFSETS))
        read = read_tenant(cfg, tenant)
        ok = ok and read.complete
        entries.append(
            {'tenant': tenant.slug, 'scrapes': list(read.scrapes)}
            if read.scrapes is not None
            else {'tenant': tenant.slug, 'colours': list(read.colours)}
        )
    report = json.dumps({'tenants': entries}).encode('utf-8')
    return 0 if hand_over(cfg, container, report) and ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/python3 -I
# Hands the provisioning controller's placement report to the portal's recorder. Installed
# root-owned, mode 0700, at /usr/local/sbin/branchleft-placement-record, on ops1. See
# branchleft-placement-record.md for why it is a native program, what it checks and what the
# recorder it feeds may and may not do.
from __future__ import annotations

import dataclasses
import os
import pwd
import re
import stat
import subprocess
import sys

PROG = 'branchleft-placement-record'
DOCKER = '/usr/bin/docker'

# The report the controller writes (`--report-placement`), in its own state directory, and the
# account that owns that directory and the file. The report is data from that account, which the
# estate's app hosts answer: nothing in it is trusted until it has been read as data.
REPORT = '/var/lib/branchleft/provisioning-controller/placement.json'
ACCOUNT = 'provisioning-controller'
# The most the recorder reads: the same limit its own parser holds (`MAX_REPORT_BYTES`), which a
# test holds equal to it.
MAX_REPORT_BYTES = 64 * 1024

# The one container the recorder runs in: the owner console's, which already holds the database URL.
PROJECT_LABEL = 'com.docker.compose.project'
SERVICE_LABEL = 'com.docker.compose.service'
PROJECT = 'control-plane'
SERVICE = 'console'
PS_FORMAT = '{{.ID}}'
CONTAINER_ID = re.compile(r'[0-9a-f]{12,64}')
RECORDER = ('node', 'dist/placement/recordMain.js')

# What the children get: no inherited environment, so no DOCKER_HOST or the like.
CHILD_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}
MAX_CHILD_LOG_BYTES = 64 * 1024
USAGE_EXIT = 2

# Open for reading without following a link at the last component, without waiting for a peer (a
# named pipe would block until a writer came) and without leaking the descriptor to a child.
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
# No other user may reach the file or the directory it is in.
OTHERS = stat.S_IRWXG | stat.S_IRWXO
GROUP_OTHER_WRITE = stat.S_IWGRP | stat.S_IWOTH


@dataclasses.dataclass(frozen=True)
class Config:
    docker: str = DOCKER
    report: str = REPORT
    # The user id the report and its directory must belong to; None means the account's, looked up.
    owner_uid: int | None = None
    list_timeout_s: float = 30.0
    exec_timeout_s: float = 60.0


class Refused(Exception):
    """The report is not fit to hand over. The words carry no content of the report."""


def log(message: str) -> None:
    sys.stderr.write(f'{PROG}: {message}\n')


def expected_owner(cfg: Config) -> int:
    if cfg.owner_uid is not None:
        return cfg.owner_uid
    try:
        return pwd.getpwnam(ACCOUNT).pw_uid
    except KeyError:
        raise Refused('the controller account does not exist') from None


def read_report(cfg: Config) -> bytes | None:
    """The report's bytes, or None when there is no report yet, or Refused.

    The directory and then the opened file are judged, never the path: the file is opened without
    following a link, and its owner, type, mode, link count and size are read from that open
    descriptor, so nothing can be swapped between the check and the read."""
    owner = expected_owner(cfg)
    directory = os.path.dirname(cfg.report)
    try:
        parent = os.lstat(directory)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Refused(f'the report directory cannot be read: {type(exc).__name__}') from None
    if not stat.S_ISDIR(parent.st_mode):
        raise Refused('the report directory is not a directory')
    if parent.st_uid != owner:
        raise Refused('the report directory belongs to another user')
    if parent.st_mode & GROUP_OTHER_WRITE:
        raise Refused('the report directory can be changed by others')
    try:
        fd = os.open(cfg.report, READ_FLAGS)
    except FileNotFoundError:
        return None
    except OSError as exc:
        # ELOOP is a symbolic link; the rest cannot be opened.
        raise Refused(f'the report cannot be opened: {type(exc).__name__}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Refused('the report is not a regular file')
        if info.st_uid != owner:
            raise Refused('the report belongs to another user')
        if info.st_mode & OTHERS:
            raise Refused('the report can be reached by other users')
        if info.st_nlink != 1:
            raise Refused('the report has another name')
        if info.st_size == 0:
            raise Refused('the report is empty')
        if info.st_size > MAX_REPORT_BYTES:
            raise Refused('the report is longer than the recorder reads')
        data = b''
        while len(data) <= MAX_REPORT_BYTES:
            chunk = os.read(fd, MAX_REPORT_BYTES + 1 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) > MAX_REPORT_BYTES:
        raise Refused('the report is longer than the recorder reads')
    return data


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


def find_container(cfg: Config) -> str:
    """The id of the one running console container, or Refused."""
    argv = [
        cfg.docker, 'ps', '--filter', 'status=running',
        '--filter', f'label={PROJECT_LABEL}={PROJECT}',
        '--filter', f'label={SERVICE_LABEL}={SERVICE}',
        '--format', PS_FORMAT,
    ]
    try:
        done = run(argv, cfg.list_timeout_s)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(f'the console container could not be listed: {type(exc).__name__}') from None
    if done.returncode != 0:
        raise Refused(f'docker ps exit {done.returncode}')
    ids = done.stdout.decode('utf-8', 'replace').split()
    if len(ids) != 1 or CONTAINER_ID.fullmatch(ids[0]) is None:
        raise Refused(f'{len(ids)} running console containers, not one')
    return ids[0]


def hand_over(cfg: Config, container: str, report: bytes) -> bool:
    """Pipes the report's bytes to the recorder in the console container. True when it exited 0.

    The bytes go on standard input and nowhere else: no part of the report is an argument, an
    environment value, a path or a command."""
    argv = [cfg.docker, 'exec', '-i', container, *RECORDER]
    try:
        done = run(argv, cfg.exec_timeout_s, stdin=report)
    except (OSError, subprocess.SubprocessError) as exc:
        log(f'the recorder did not run: {type(exc).__name__}')
        return False
    # The recorder's own lines (counts and fixed codes, no id or number) are the run log.
    sys.stderr.write(done.stderr[:MAX_CHILD_LOG_BYTES].decode('utf-8', 'replace'))
    if done.returncode != 0:
        log(f'the recorder exited {done.returncode}')
        return False
    return True


def main(argv: list[str], cfg: Config | None = None) -> int:
    if argv:
        # Nothing is named to it: the file is the controller's, at the one path.
        log('usage: branchleft-placement-record (no arguments)')
        return USAGE_EXIT
    cfg = cfg or Config()
    try:
        report = read_report(cfg)
        if report is None:
            log('no report yet: nothing to record')
            return 0
        container = find_container(cfg)
    except Refused as exc:
        log(f'nothing recorded: {exc}')
        return 1
    return 0 if hand_over(cfg, container, report) else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

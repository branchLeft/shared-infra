#!/usr/bin/python3 -I
"""Apply one exact, verified commit of main to this host.

The role installs this file as the only root-owned program the CI key can run. The caller
gives a commit id (40 lowercase hex digits), and on the step key a step id and a typed word;
all else is root-owned config. Steps and exit codes: the role README.

Commits come from the ``remote`` source (main from a read-only remote, every host today) or
the ``bundle`` source (a git bundle on stdin, from a host that may not initiate connections,
admitted via a quarantine repo). Config, never the caller, picks it; the rest is the same code.
"""

import base64
import contextlib
import dataclasses
import enum
import fcntl
import hashlib
import http.client
import json
import math
import os
import re
import select
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import BinaryIO, ClassVar, Final, Literal, TextIO

DEFAULT_CONFIG: Final = Path("/etc/pull-trigger/config.json")
SEARCH_PATH: Final = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
COMMIT_PATTERN: Final = re.compile(r"[0-9a-f]{40}")
# The caller's only input. Everything about the repository layout is fixed here.
PLAYBOOK_PREFIX: Final = ("ansible", "playbooks")
ANSIBLE_DIRECTORY: Final = "ansible"
PATH_PART_PATTERN: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
MAIN_REF: Final = "refs/pull-trigger/main"
MAX_CONFIG_BYTES: Final = 1_000_000
# gpg connects to an agent through a socket under the keyring directory, and a socket path
# longer than about 104 characters fails. The keyring is made under the state directory.
MAX_STATE_DIR_LENGTH: Final = 60
GIT_TIMEOUT_SECONDS: Final = 600
TERMINATE_GRACE_SECONDS: Final = 30
POLL_SECONDS: Final = 0.2
# A trigger that finds the host lock held waits for it, up to ``lock_wait_seconds`` of the
# configuration (this when the key is absent), asking again at this interval. The default is well
# above the length of an ordinary apply, so a check or an apply sent while another runs queues on
# the host instead of being refused; a holder that outlasts it still ends the wait as ``busy``.
DEFAULT_LOCK_WAIT_SECONDS: Final = 1_200
LOCK_POLL_SECONDS: Final = 1.0
RECAP_TAIL_BYTES: Final = 262_144
FLOOR_NAME: Final = "last-applied"
CURRENT_NAME: Final = "current"
# ansible-playbook reads this file instead of any ansible.cfg in the checkout. It is empty, so
# nothing a commit carries can set a plugin path or any other option. The name needs the .cfg
# extension, which ansible requires of a configuration file.
ANSIBLE_CONFIG_NAME: Final = "ansible.cfg"

# The two sources a host can take its commit from (see the module docstring).
SOURCE_REMOTE: Final = "remote"
SOURCE_BUNDLE: Final = "bundle"
SOURCES: Final = (SOURCE_REMOTE, SOURCE_BUNDLE)
# The bundle source. A full-history bundle of this repository is a few MiB, so these are
# generous; they bound a hostile or broken sender, not an honest one. The spool and the
# quarantine live under the state directory and not under its scratch directory, because the
# sweep under the lock deletes the scratch directory and would delete a concurrent upload.
MAX_BUNDLE_BYTES: Final = 200 * 1024 * 1024
BUNDLE_DEADLINE_SECONDS: Final = 300
BUNDLE_READ_CHUNK: Final = 1024 * 1024
SPOOL_GRACE_SECONDS: Final = 60
# The spool as a whole. Each upload is held to MAX_BUNDLE_BYTES, but uploads arrive before the
# lock is taken, so several can sit in the spool at once. These bound how many, and how many
# bytes in all, so a sender that opens many sessions cannot fill the host's disk. When either
# is reached the next request is refused as `spool-full`, before it writes anything. The byte
# bound is its own number, not a multiple of MAX_BUNDLE_BYTES: the harness lowers that one.
MAX_SPOOL_FILES: Final = 4
MAX_SPOOL_BYTES: Final = 400 * 1024 * 1024
SPOOL_NAME: Final = "spool"
QUARANTINE_NAME: Final = "quarantine"
QUARANTINE_REF: Final = "refs/pull-trigger/head"
# The ref the pushing workflow puts in the bundle beside HEAD: the tip of ``main`` as its checkout
# knows it. The receiver unpacks it as ``MAIN_REF`` and asks the same question of it as the pull
# route asks of the fetched tip.
BUNDLE_MAIN_REF: Final = "refs/remotes/origin/main"
BUNDLE_HEADERS: Final = (b"# v2 git bundle\n", b"# v3 git bundle\n")
# What the pushing workflow may put in front of a bundle: one value that CI holds, for one file a
# role installs. The line is the prefix, a name from the closed list and the value's length; then
# the value, a newline and the bundle. It is held out of the spool, written to a root-only
# directory on a memory filesystem for the length of an apply, and never printed or logged.
DELIVERY_PREFIX: Final = b"# branchleft delivery v1 "
DELIVERY_HEADER: Final = re.compile(DELIVERY_PREFIX + rb"([a-z0-9-]{1,48}) ([1-9][0-9]{0,3})")
DELIVERY_NAMES: Final = frozenset({"demo1-dns-token"})
DELIVERY_VALUE: Final = re.compile(rb"[\x21-\x7e]+")
MAX_DELIVERY_HEADER: Final = 128
MAX_DELIVERY_BYTES: Final = 4096
DELIVERY_DIR: Final = Path("/run/pull-trigger-delivery")
BUNDLE_SUMMARY_PREFIX: Final = "push-receiver"
PULL_SUMMARY_PREFIX: Final = "pull-trigger"

# The records of the return route, beside the floor in the private state directory. Each is one
# short line, written by this program only, replaced whole by a rename, and read with no link
# followed (``read_state_record``). ``last-good`` is a commit (a return goes to it);
# ``present`` is the release now on the host (its commit, whether it was applied as returnable,
# whether a second pass of it came back clean); ``returned-from`` is the commit a return left.
LAST_GOOD_NAME: Final = "last-good"
PRESENT_NAME: Final = "present"
RETURNED_FROM_NAME: Final = "returned-from"
RETURNABLE_YES: Final = "returnable=yes"
RETURNABLE_NO: Final = "returnable=no"
COMMIT_RECORD: Final = re.compile(r"[0-9a-f]{40}\n")
PRESENT_RECORD: Final = re.compile(
    r"(?P<commit>[0-9a-f]{40}) returnable=(?P<returnable>yes|no) proven=(?P<proven>yes|no)\n"
)
MAX_RECORD_BYTES: Final = 128
CHECKOUT_NAME: Final = re.compile(r"(?P<commit>[0-9a-f]{40})\.[A-Za-z0-9_]+")
STALE_RECORD_TEMP: Final = re.compile(
    r"(last-applied|last-good|present|returned-from)\.[A-Za-z0-9_]+\.new"
)
LAST_GOOD_NOT_RECORDED: Final = "last-good=not-recorded"
LAST_GOOD_RECORDED: Final = "last-good=recorded"
# The release tag (docs/pull-signer-trust.md, T8). A release is an annotated tag whose own text
# names a commit of this history and a name of this fixed shape, signed by a release key. The tags
# are fetched into this private namespace, which is emptied first on the pull route, so a tag
# withdrawn at the source is gone on the next fetch. The refspec is never built from caller text.
RELEASE_REF_PREFIX: Final = "refs/pull-trigger/release/"
RELEASE_FETCH_SPEC: Final = f"+refs/tags/release/*:{RELEASE_REF_PREFIX}*"
RELEASE_NAME: Final = re.compile(r"release/[0-9]{8}\.[0-9]{1,4}")
# More candidates than this is a refusal of its own, not a silent cut: junk tags must not be able
# to crowd a real tag out unseen. Each candidate costs one signature check.
MAX_RELEASE_CANDIDATES: Final = 64
TAG_SIGNATURE_START: Final = re.compile(
    rb"^-----BEGIN (?P<kind>SSH|PGP) SIGNATURE-----$", re.MULTILINE
)
TAG_SIGNATURE_END: Final = {
    b"SSH": b"-----END SSH SIGNATURE-----",
    b"PGP": b"-----END PGP SIGNATURE-----",
}
# What ssh-keygen prints for a good signature checked without an allowed-signers file.
SSH_GOOD_SIGNATURE: Final = re.compile(
    r'Good "git" signature with (?P<algorithm>[A-Z0-9-]+) '
    r"key (?P<fingerprint>SHA256:[A-Za-z0-9+/]+)",
)
# gpg status words that end a verification as not good, whatever else was printed.
GPG_BAD_STATUS: Final = frozenset({"BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "ERRSIG"})

HTTPS_URL: Final = re.compile(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)+")
FILE_URL: Final = re.compile(r"file:///[A-Za-z0-9._~/-]+")
SSH_KEY: Final = re.compile(
    r"(?P<type>ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa"
    r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r" (?P<body>[A-Za-z0-9+/]+={0,2})(?: [ -~]*)?",
)
PGP_KEY: Final = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----\n[\n -~]+\n-----END PGP PUBLIC KEY BLOCK-----\n?",
)
RECAP_LINE: Final = re.compile(
    r"^\S+\s*:\s+ok=\d+\s+changed=(?P<changed>\d+)\s+unreachable=(?P<unreachable>\d+)"
    r"\s+failed=(?P<failed>\d+)",
    re.MULTILINE,
)
CONFIG_KEYS: Final = frozenset(
    {
        "remote_url",
        "signers",
        "playbooks",
        "playbook",
        "ansible_playbook",
        "state_dir",
        "log_dir",
        "timeout_seconds",
        "keep_runs",
    },
)
# Optional. An absent ``steps`` means no step may be requested, which is the safe direction. An
# absent ``source`` means ``remote``: the role writes ``source`` only for a host that takes
# bundles, so every other host keeps a configuration a program from before this key still parses.
# ``release_signers`` and ``require_release_tag`` are written only for a host that is moved to the
# release-tag route, so every other host keeps a configuration a program from before them parses.
# ``return_enabled`` is written only for a host that takes return requests (default false, so a
# host that is not told keeps a configuration byte for byte as it was).
OPTIONAL_CONFIG_KEYS: Final = frozenset(
    {
        "steps",
        "source",
        "release_signers",
        "require_release_tag",
        "lock_wait_seconds",
        "return_enabled",
        "health_report",
        "health_timeout_seconds",
    }
)

# The closed list of steps this program will ever run. A step is a routine, named task of a
# role that its playbook keeps behind the ``never`` tag. This is the only home of the list: the
# configuration may name a subset of it and can add nothing to it, and the tag that decides
# which tasks a step runs is fixed by the id (``STEP_TAG_PREFIX`` plus the id), so a way into
# a host that is not a routine step (break-glass access above all) cannot be put on the
# allow-list by editing the configuration, whether by a new id or by pointing a listed id at
# another step's tasks. A new step is a change to this root program, reviewed by the owner.
# Every name is checked by ``parse_config`` and none is checked by being on a list of names
# to refuse.
STEP_IDS: Final = frozenset({"migrate", "identity", "provision"})
STEP_ID_PATTERN: Final = re.compile(r"[a-z][a-z0-9_]{0,31}")
# A typing guard held in a public file, not a secret. The protection is the protected
# environment whose only reviewer is the owner.
WORD_PATTERN: Final = re.compile(r"[A-Z0-9-]{4,32}")
# Ansible's ``--tags`` takes a comma list and the specials ``all``, ``always``, ``never``,
# ``tagged`` and ``untagged``. The tag of a step is this prefix and the step's id, and
# nothing else is accepted: an id comes from the closed list above and is one plain name, so
# none of those specials can match, and one step's id cannot select another step's tasks.
STEP_TAG_PREFIX: Final = "control_plane_db_"
# The extra variable the program sets to the validated step id. It is a constant here.
STEP_VARIABLE: Final = "control_plane_db_step"
STEP_FIELDS: Final = frozenset({"id", "tag", "word"})

# The look: a fixed, closed set of read-only facts about this host, printed after a check run.
# A fact is declared in ``LOOK_PATH`` of the commit being checked, which is signed, on main and
# reviewed like any code; it can ask only for one of the kinds below and only with the fields the
# kind names. There is no command, no caller input and no free text: every value a line carries is
# a digest, a three-digit status or a word from a closed list written in this file, so nothing the
# host holds (a file's content, a service's body, an error) can reach the log. Adding a kind, or a
# directory a file fact may read, is a change to this root program, reviewed by the owner.
LOOK_PATH: Final = "ansible/tools/look/facts.json"
MAX_LOOK_BYTES: Final = 65_536
MAX_LOOK_FACTS: Final = 64
LOOK_TOTAL_SECONDS: Final = 120.0
LOOK_UNIT_SECONDS: Final = 10.0
LOOK_HTTP_SECONDS: Final = 5.0
LOOK_MAX_FILE_BYTES: Final = 64 * 1024 * 1024
LOOK_READ_CHUNK: Final = 1024 * 1024
# Where a file fact may read: the places the roles put programs and unit files, and the monitoring
# stack's directory (below, narrowed to its public copies). Never a place that holds a secret,
# because a digest of a short secret can be guessed; the one exception is named beside its root in
# LOOK_PUBLIC_FILES, with the reason.
LOOK_FILE_ROOTS: Final = (
    "/etc/systemd/system/",
    "/usr/local/bin/",
    "/usr/local/lib/",
    "/usr/local/sbin/",
    "/opt/branchleft/monitoring/",
    # The one place below /etc/branchleft that a file fact may reach: the drain token folder. Only
    # one exact name in it is readable (LOOK_PUBLIC_FILES), and that comment says why.
    "/etc/branchleft/mail-collector/drain-tokens/",
)
# A root that holds secrets beside public files reads only the exact files named here: the
# repository's own files, copied to the host byte for byte. The monitoring stack's directory also
# holds what its renderer writes from the secrets file (alertmanager/alertmanager.yml,
# ntfy/server.yml, prometheus/mx1-metrics-password, prometheus/demo_tls_probe.yml), so a file not
# named here is not readable, a file the renderer adds later included. Adding a name is a change to
# this program.
LOOK_PUBLIC_FILES: Final = {
    "/opt/branchleft/monitoring/": frozenset(
        {
            "/opt/branchleft/monitoring/alertmanager/alertmanager.yml.tmpl",
            "/opt/branchleft/monitoring/prometheus/alerts.yml",
            "/opt/branchleft/monitoring/prometheus/prometheus.yml",
        }
    ),
    # Unlike the names above, this file is a secret: the drain token of app-t1's mail spool. Only
    # its SHA-256 is printed, and that digest is made to be public: the spool holds the digest in
    # place of the token. What keeps a short, guessable token from being given away by its digest
    # is the shape check in LOOK_DIGEST_SHAPES: a digest is printed only for exactly the shape ops1
    # writes. Nothing else in this folder is readable, so the file's own name is the only one here.
    "/etc/branchleft/mail-collector/drain-tokens/": frozenset(
        {"/etc/branchleft/mail-collector/drain-tokens/appt1"}
    ),
}
# The shape a readable token file must have before its digest is printed, by exact path. The
# content is judged as the bytes that are hashed: exactly 64 lower-case hex characters with no line
# end (32 random bytes, written as hex). Any other content is refused as LOOK_SHAPE_REFUSED.
LOOK_SHAPE_REFUSED: Final = "not-token-shape"
LOOK_DIGEST_SHAPES: Final[dict[str, re.Pattern[str]]] = {
    "/etc/branchleft/mail-collector/drain-tokens/appt1": re.compile(r"[0-9a-f]{64}"),
}
LOOK_DIGEST_SHAPE_BYTES: Final = 64


LOOK_LOOPBACK: Final = "127.0.0.1"
# The declared services an http fact may name: the fact's ``name`` maps to the only loopback ports
# that fact may GET. A name not here, or a port not in its set, is refused before any request.
# Adding a service or a port is a change to this program, reviewed by the owner, as a new kind is.
LOOK_HTTP_PORTS: Final[dict[str, frozenset[int]]] = {
    # demo1's health routers: one loopback port per slot, from 10100 (health_router.py's base).
    **{f"demo1-router-{slot}": frozenset({10100 + slot}) for slot in range(7)},
    "demo1-slot0-port": frozenset({10100}),
}
LOOK_NAME_PATTERN: Final = re.compile(r"[a-z][a-z0-9-]{0,47}")
# The plan job withholds a host's output that matches the credential words of its scan, and that
# would fail the plan of every host. A name can never be the cause.
LOOK_SCAN_WORDS: Final = re.compile(
    r"passw|passphrase|secret|token|api-?key|private-?key|credential"
)
LOOK_FILE_PART: Final = re.compile(r"[A-Za-z0-9_@][A-Za-z0-9_@.+-]*")
LOOK_UNIT_PATTERN: Final = re.compile(
    r"[A-Za-z0-9_@][A-Za-z0-9_@.:-]{0,95}\.(?:service|timer|socket|target|path)"
)
LOOK_URL_PATH: Final = re.compile(r"/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?)?")
LOOK_HOST_NAME: Final = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
LOOK_MAX_PATH: Final = 200
LOOK_MAX_URL_PATH: Final = 128
LOOK_MAX_ISSUE: Final = 99_999_999
LOOK_UNIT_STATES: Final = frozenset(
    {"active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance"}
)
# The public key files an ssh_public_key fact may read: exactly these four paths, no glob and no
# directory. One is the provisioning controller's public key, which shared-infra delivers (mode
# 0444). The second is the public half of ops1's broker tunnel key, which ops1 makes on the host.
# The third is the host's own ed25519 host key, `.pub` only, which is how the delivery's strictly
# checked connection brings a host's key into the plan log so it can be committed to
# ansible/tools/look_known_hosts. The fourth is the public half of the key the mail spool's path
# account on app-t1 accepts. All are public by design, not secrets, and a private key's path is
# never on this list; a file beside one of these paths is not readable either. Adding a path is a
# change to this program, reviewed by the owner. Only the key type and the key of the first line
# are printed; the comment is dropped.
LOOK_SSH_PUBLIC_KEY_PATHS: Final = frozenset(
    {
        # The public half of a tunnel key made on ops1, for a tunnel to a private host.
        "/etc/branchleft/tunnel-keys/tenants-db/id_ed25519.pub",
        "/etc/branchleft/provisioning-controller/ssh.pub",
        "/etc/branchleft/broker-tunnel/id_ed25519.pub",
        "/etc/ssh/ssh_host_ed25519_key.pub",
        "/etc/branchleft/spool-paths/appt1.key.pub",
    }
)
# The one file a mysql_verifier fact may read: the check value of a database login made on ops1
# (ansible/roles/database_login_values). Exactly this path. The password beside it is never
# readable: its shape is not the check value's, so the look prints a word instead.
LOOK_MYSQL_VERIFIER_PATHS: Final = frozenset(
    {"/etc/branchleft/database-logins/tenants-db-dump/verifier"}
)
LOOK_MYSQL_VERIFIER_SHAPE: Final = re.compile(r"\$A\$005\$[./0-9A-Za-z]{20}[./0-9A-Za-z]{43}")
LOOK_MAX_VERIFIER_BYTES: Final = 256
# The one certificate file an x509_certificate fact may read: the public CA certificate of db-t1's
# database, in the data volume its container keeps. Exactly this path.
LOOK_X509_CERTIFICATE_PATHS: Final = frozenset(
    {"/var/lib/docker/volumes/dbt1_mysql-data/_data/ca.pem"}
)
LOOK_MAX_CERTIFICATE_BYTES: Final = 8192
# A file of exactly one CERTIFICATE block: lines of 64 base64 characters, a shorter last line, and
# nothing before the block or after it but one line end.
LOOK_CERTIFICATE_FILE: Final = re.compile(
    r"-----BEGIN CERTIFICATE-----\n"
    r"(?P<body>(?:[A-Za-z0-9+/]{64}\n)*[A-Za-z0-9+/=]{1,64})\n"
    r"-----END CERTIFICATE-----\n?"
)
LOOK_CERTIFICATE_BODY: Final = r"[A-Za-z0-9+/]{16,8192}={0,2}"
LOOK_SSH_KEY_TYPES: Final = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
)
LOOK_SSH_KEY_BLOB: Final = r"[A-Za-z0-9+/]{16,1024}={0,2}"
LOOK_MAX_KEY_BYTES: Final = 8192
LOOK_SSH_KEY_TYPE_PATTERN: Final = "|".join(re.escape(name) for name in LOOK_SSH_KEY_TYPES)
LOOK_SSH_KEY_TYPE_RE: Final = re.compile(LOOK_SSH_KEY_TYPE_PATTERN)
# The one report an uptime_90d fact may read: the 90-day report the status page's collector
# writes (ansible/roles/status_page). Exactly this path. Only one endpoint's uptime percentage and
# the report's generated-at time are printed; every other field of the report is dropped.
LOOK_UPTIME_REPORT_PATH: Final = "/var/lib/branchleft/status-uptime/report.json"
LOOK_MAX_REPORT_BYTES: Final = 1_048_576
LOOK_UPTIME_WINDOW_DAYS: Final = 90
# The most endpoints one report may hold for a line; more is refused as not-report.
LOOK_UPTIME_MAX_ENDPOINTS: Final = 64
# The directory the collector appends its probe samples to: one `<key>.tsv` per endpoint, each
# line `<unix time><TAB><1 or 0>`. The look counts these itself, without the collector's code, and
# prints a figure only when its count agrees with the report's; a file it cannot count gives a word.
LOOK_UPTIME_SAMPLES_DIR: Final = "/var/lib/branchleft/status-uptime/samples"
LOOK_UPTIME_SAMPLE_WINDOW_SECONDS: Final = LOOK_UPTIME_WINDOW_DAYS * 86_400
# The status page probes every 60 seconds, so a full window holds this many samples. The look
# states the number itself; a report that says otherwise is a count-mismatch.
LOOK_UPTIME_PROBE_INTERVAL_SECONDS: Final = 60
LOOK_UPTIME_EXPECTED_SAMPLES: Final = LOOK_UPTIME_SAMPLE_WINDOW_SECONDS // (
    LOOK_UPTIME_PROBE_INTERVAL_SECONDS
)
LOOK_MAX_SAMPLE_BYTES: Final = 16_777_216
LOOK_REPORT_KEY: Final = r"[a-z0-9_-]{1,64}"
LOOK_REPORT_KEY_RE: Final = re.compile(LOOK_REPORT_KEY)
LOOK_UPTIME_FIGURE: Final = r"[0-9]{1,3}\.[0-9]{4}"
LOOK_UPTIME_PAIR: Final = rf"{LOOK_REPORT_KEY}={LOOK_UPTIME_FIGURE}"
# uptime_coverage prints, per endpoint, the samples the look counted in the window over the
# samples a full window holds: `key=<counted>/<expected>`.
LOOK_COVERAGE_PAIR: Final = rf"{LOOK_REPORT_KEY}=[0-9]{{1,7}}/[0-9]{{1,7}}"
LOOK_UTC_TIME: Final = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
LOOK_UTC_TIME_RE: Final = re.compile(LOOK_UTC_TIME)
# The only shape a fact line may have. A line that does not match is never printed.
LOOK_LINE: Final = re.compile(
    r"look issue=[0-9]{1,8} name=[a-z][a-z0-9-]{0,47} "
    r"kind=(?:file_sha256|unit_active|http_status|ssh_public_key|uptime_90d|uptime_coverage"
    r"|mysql_verifier|x509_certificate) "
    rf"result=(?:[0-9a-f]{{64}}|[0-9]{{3}}|[a-z]+(?:-[a-z]+)*|(?:{LOOK_SSH_KEY_TYPE_PATTERN}) "
    rf"{LOOK_SSH_KEY_BLOB}|(?:{LOOK_UPTIME_PAIR} )*{LOOK_UTC_TIME}"
    rf"|(?:{LOOK_COVERAGE_PAIR} )*{LOOK_UTC_TIME}"
    rf"|{LOOK_MYSQL_VERIFIER_SHAPE.pattern}|{LOOK_CERTIFICATE_BODY})"
)

# The health report: after an apply that ended with success, and only when the configuration says
# so, the program asks the gate of the checkout it has just applied (ansible/tools/health_gate.py)
# whether the host is healthy, and writes the answer down. The answer changes nothing else: not
# the exit status, not the summary line, not the rollback floor or the return records.
HEALTH_GATE_PATH: Final = "ansible/tools/health_gate.py"
HEALTH_LIST_DIR: Final = "ansible/tools/health"
HEALTH_STATE_NAME: Final = "health"
# The gate's own deadline is 150 seconds (health_gate.py). This limit is above it, so a gate that
# finishes is never cut short.
HEALTH_GATE_TIMEOUT_SECONDS: Final = 170
# The report is not asked when more than this many seconds have passed since execute began (a
# monotonic clock, so the lock wait and the git commands count). The gate then starts by 3500
# seconds, and ends by 3500 + 170 + the gate's kill of 30 = 3700 seconds, inside the delivery's
# 3900-second cut. The cut is not held by this: a delivery can pass it without a report.
HEALTH_LATE_SECONDS: Final = 3500
HEALTH_POLL_SECONDS: Final = 0.2
# The valid answer is one line under 64 bytes; a gate that writes this many is malformed and killed.
HEALTH_ANSWER_LIMIT: Final = 64
EXPLAINED_NAME: Final = "explained.json"
HEALTH_HOST_NAME: Final = re.compile(r"[a-z][a-z0-9-]{0,31}")
HEALTH_ANSWER: Final = re.compile(
    r"health=(?P<word>green|red|known-red) count=(?P<count>[0-9]{1,6})\n"
)
# The exit status the gate gives for each word (health_gate.py, EXIT_FOR). An answer that disagrees
# with its status is not believed.
HEALTH_EXIT: Final[Mapping[str, int]] = {"green": 0, "known-red": 10, "red": 30}

Clock = Callable[[], datetime]


def _count_samples(key: str, now: int) -> tuple[int, int] | None:
    """Return the samples held for one endpoint in the window ending at `now`: (held, passed).

    The file is opened without following a link and read whole, up to a size cap. A line that is
    not `<unix time><TAB><1 or 0>`, a missing or unreadable file, or one over the cap gives None.
    Only a sample after `now - window` and up to and including `now` is counted.
    """
    if LOOK_REPORT_KEY_RE.fullmatch(key) is None:
        return None
    try:
        descriptor = os.open(
            f"{LOOK_UPTIME_SAMPLES_DIR}/{key}.tsv",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        )
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > LOOK_MAX_SAMPLE_BYTES:
            return None
        raw = os.read(descriptor, LOOK_MAX_SAMPLE_BYTES + 1)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    if len(raw) > LOOK_MAX_SAMPLE_BYTES:
        return None
    held = 0
    passed = 0
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    for line in text.splitlines():
        when, _, flag = line.partition("\t")
        if not when.isdigit() or flag not in {"0", "1"}:
            return None
        if now - LOOK_UPTIME_SAMPLE_WINDOW_SECONDS < int(when) <= now:
            held += 1
            passed += 1 if flag == "1" else 0
    return held, passed


@dataclasses.dataclass(frozen=True)
class _CountedEndpoint:
    """One endpoint of the uptime report, checked against the look's own count of its samples."""

    key: str
    figure: float
    held: int


class Exit(enum.IntEnum):
    """The exit status, which says what happened.

    0 and 10 and 11 mean the run completed; 20 and 21 mean the request was
    refused before any change; 40 means the program could not get as far as the
    playbook; 30 and 31 mean the playbook started and did not complete.
    """

    UNCHANGED = 0
    APPLIED = 10
    WOULD_CHANGE = 11
    REFUSED = 20
    BUSY = 21
    FAILED = 30
    TIMED_OUT = 31
    ERROR = 40


VERDICT_NAMES: Final[Mapping[Exit, str]] = {
    Exit.UNCHANGED: "unchanged",
    Exit.APPLIED: "applied",
    Exit.WOULD_CHANGE: "would-change",
    Exit.REFUSED: "refused",
    Exit.BUSY: "busy",
    Exit.FAILED: "failed",
    Exit.TIMED_OUT: "timed-out",
    Exit.ERROR: "error",
}


class Mode(enum.Enum):
    """What the request asks for."""

    APPLY = "apply"
    CHECK = "check"
    STEP = "step"
    RETURN = "return"


@dataclasses.dataclass(frozen=True)
class ModeRules:
    """What a mode does to the host's state. Every mode has exactly one row in ``MODE_RULES``.

    ``_run`` used to treat "not a check" as "changes the host", which would give a new mode a
    floor write by default. A mode is now an explicit row, and a test fails for a mode with none.
    """

    promotes: bool  # the checkout becomes ``current``
    raises_floor: bool  # the floor is moved up to the commit when the run starts
    checks_floor: bool  # a commit older than the floor is refused
    starts_release: bool  # a new release: last good is captured and the present record written
    may_prove: bool  # a run that ends unchanged proves the release (a second pass came back clean)
    runs_check: bool  # ansible-playbook is told ``--check``


MODE_RULES: Final[Mapping[Mode, ModeRules]] = {
    Mode.APPLY: ModeRules(True, True, True, True, True, False),
    Mode.CHECK: ModeRules(False, False, True, False, False, True),
    Mode.STEP: ModeRules(True, True, True, False, False, False),
    # The one exception to the floor. It is keyed on this mode and on nothing else: the check
    # that replaces it (the commit must equal the recorded last good) is ``_require_return_target``.
    Mode.RETURN: ModeRules(True, False, False, False, False, False),
}


class Why(enum.Enum):
    """Every sentence the program gives for a refusal or a fault, kept in one place.

    The wording is fixed so that a log line can be searched for and so that no
    text from the caller can reach a log or a message.
    """

    OPTION_UNKNOWN = "unknown option"
    MODE_MISSING = "--mode is required"
    OPTION_REPEATED = "an option was given twice"
    MODE_UNKNOWN = "--mode must be apply, check, step or return"
    CONFIG_OPTION_RELATIVE = "--config must be an absolute path"
    COMMIT_REPEATED = "the commit was given twice"
    COMMIT_COUNT = "exactly one commit is required"
    COMMIT_SHAPE = "the commit must be exactly 40 lowercase hex digits"
    REQUEST_WORDS = "a request is a commit, or a commit, a step id and a confirmation word"
    STEP_WORDS_SHAPE = "the step id or the confirmation word is malformed"
    STEP_REQUEST_SHAPE = "a step request is a commit, a step id and a confirmation word"
    STEP_MODE_ONLY = "a step is requested only with --mode step"
    STEP_NOT_LISTED = "the step is not on this host's allow-list"
    STEP_WORD_WRONG = "the confirmation word is not the one on the allow-list"
    COMMIT_UNKNOWN = "the commit is not in the history of main"
    COMMIT_NOT_ANCESTOR = "the commit is not an ancestor of the tip of main"
    MAIN_ABSENT = "there is no tip of main to compare the commit with"
    COMMIT_OLDER = "the commit is older than the last one applied here"
    SIGNATURE_ABSENT = "the commit carries no signature"
    SIGNATURE_BAD = "the signature does not verify, or its key is expired or revoked"
    SIGNER_NOT_LISTED = "the commit is not signed by an allowlisted key"
    PLAYBOOK_NOT_LISTED = "the host's playbook is not on the allowlist"
    PLAYBOOK_NOT_REGULAR = "the playbook is not a regular file in the commit"
    PLAYBOOK_ESCAPES = "the playbook resolves outside ansible/playbooks"
    PLAYBOOK_LINKED = "a part of the playbook path is a link in the checkout"
    LOCK_HELD = "another trigger is running"
    CONFIG_UNREADABLE = "the configuration file cannot be opened"
    CONFIG_NOT_REGULAR = "the configuration is not a regular file"
    CONFIG_TOO_LARGE = "the configuration file is too large"
    CONFIG_UNSAFE = "must belong to this user and not be writable by others"
    CONFIG_JSON = "the configuration is not valid JSON"
    CONFIG_KEY_SET = "the configuration has missing or unknown keys"
    CONFIG_URL = "remote_url must be an https or file URL"
    CONFIG_NO_SIGNERS = "signers must be a non-empty list"
    CONFIG_NO_PLAYBOOKS = "playbooks must be a non-empty list"
    CONFIG_PLAYBOOK_PATH = "every allowlisted playbook must be a plain path under ansible/playbooks"
    CONFIG_STEPS_LIST = "steps must be a list"
    CONFIG_STEP_FIELDS = "a step needs exactly an id, a tag and a word, all text"
    CONFIG_STEP_UNKNOWN = "a step id is not one of the steps this program can run"
    CONFIG_STEP_TAG = "a step tag must be control_plane_db_ followed by the step id"
    CONFIG_STEP_WORD = "a step confirmation word must be 4 to 32 of A-Z, 0-9 and hyphen"
    CONFIG_STEP_DUPLICATE = "two steps share an id"
    CONFIG_NOT_TEXT = "must be text"
    CONFIG_NOT_NUMBER = "must be a whole number in its range"
    CONFIG_NOT_PATH = "must be an absolute normalised path"
    CONFIG_PATH_LONG = "is too long for the GnuPG agent socket that lives beneath it"
    SIGNER_FIELDS = "a signer needs exactly a format and a key"
    SIGNER_KEY_TYPE = "a signer key must be text"
    SIGNER_FORMAT = "a signer format must be ssh or openpgp"
    SIGNER_SSH_SHAPE = "an ssh signer key is not a public key line"
    SIGNER_PGP_SHAPE = "an openpgp signer key is not an armoured public key block"
    SSH_KEY_REJECTED = "ssh-keygen did not accept a configured ssh signer key"
    PGP_KEY_REJECTED = "gpg did not accept a configured openpgp signer key"
    PGP_NO_FINGERPRINT = "gpg reported no fingerprint for a configured openpgp signer key"
    FLOOR_DAMAGED = "the record of the last applied commit is damaged"
    DIRECTORY_NOT_MADE = "a state directory cannot be created"
    DIRECTORY_NOT_PRIVATE = "a state directory is not private and owned by this user"
    TOOL_MISSING = "a program this one runs is not installed"
    COMMAND_INCOMPLETE = "a command could not run to completion"
    COMMAND_STATUS = "a git command failed"
    GIT_INIT = "git init failed"
    GIT_MERGE_BASE = "git merge-base failed"
    CONFIG_SOURCE = "source must be remote or bundle"
    BUNDLE_REQUEST_SHAPE = "a request is a mode, a commit and a playbook, as three words"
    BUNDLE_REQUEST_INPUT = "a bundle request comes only in the text of the SSH command"
    BUNDLE_MODE_WORD = "the mode word of a request is apply, check or return"
    BUNDLE_STEP_MODE = "a step is not requested of a host that takes bundles"
    MODE_MISMATCH = "the mode in the request is not the mode this key is fixed to"
    FLOOR_ABSENT = "this host has no record of a last applied commit, so it has no floor"
    BUNDLE_UNREADABLE = "standard input could not be read"
    BUNDLE_NOT_A_BUNDLE = "standard input is not a git bundle"
    BUNDLE_OVERSIZE = "the bundle is larger than the limit"
    BUNDLE_STALLED = "the bundle was not received in time"
    SPOOL_FULL_FILES = "the spool already holds as many uploads as it may"
    SPOOL_FULL_BYTES = "the spool would hold more bytes than it may"
    BUNDLE_UNVERIFIABLE = "the bundle does not verify"
    BUNDLE_UNPACK = "the bundle's objects could not be unpacked, or failed the object check"
    BUNDLE_FSCK = "the bundle's objects failed the object check"
    BUNDLE_HEAD = "the bundle's HEAD is not the requested commit"
    DELIVERY_SHAPE = "what is in front of the bundle is not a delivery this host accepts"
    DELIVERY_MODE = "only an apply may carry a delivery"
    CONFIG_RELEASE_FLAG = "require_release_tag must be true or false"
    CONFIG_RELEASE_SIGNERS = "release_signers must be a list, and not empty when a tag is required"
    RELEASE_TAG_ABSENT = "no release tag signed by a release key names this commit"
    RELEASE_TAG_FLOOD = "more release tags name this commit than the limit"
    CONFIG_RETURN_FLAG = "return_enabled must be true or false"
    CONFIG_HEALTH_FLAG = "health_report must be true or false"
    RETURNABLE_SHAPE = "the returnable word must be returnable=yes or returnable=no"
    RETURNABLE_APPLY_ONLY = "a returnable word is only for an apply request"
    RETURN_NOT_ENABLED = "this host does not take return requests"
    LAST_GOOD_ABSENT = "this host has no record of a last good release"
    RETURN_NOT_LAST_GOOD = "the commit is not this host's recorded last good release"
    NOT_RETURNABLE = "the release now on this host was not applied as returnable"
    RETURNED_FROM = "this commit was returned from and is not applied again until a newer one is"
    RECORD_DAMAGED = "a record the program keeps is not as it must be"


class LookKind(enum.Enum):
    """The closed list of facts a host can be asked for. A kind not here is refused."""

    FILE_SHA256 = "file_sha256"
    UNIT_ACTIVE = "unit_active"
    HTTP_STATUS = "http_status"
    SSH_PUBLIC_KEY = "ssh_public_key"
    UPTIME_90D = "uptime_90d"
    UPTIME_COVERAGE = "uptime_coverage"
    MYSQL_VERIFIER = "mysql_verifier"
    X509_CERTIFICATE = "x509_certificate"


class LookWhy(enum.Enum):
    """Every reason a look entry or the look file is refused, kept in one place.

    The words are fixed and none repeats text from the file, so a refusal line cannot carry what
    a bad entry held. None holds a word the plan job's secret scan reads.
    """

    FILE_NOT_JSON = "file-not-json"
    FILE_SHAPE = "file-shape"
    FILE_TOO_LARGE = "file-too-large"
    FILE_TOO_MANY = "file-too-many"
    FILE_NOT_REGULAR = "file-not-regular"
    FILE_UNREADABLE = "file-unreadable"
    ENTRY_SHAPE = "entry-shape"
    UNKNOWN_KIND = "unknown-kind"
    UNKNOWN_FIELD = "unknown-field"
    MISSING_FIELD = "missing-field"
    BAD_ISSUE = "bad-issue"
    BAD_NAME = "bad-name"
    DUPLICATE_NAME = "duplicate-name"
    BAD_PLAYBOOK = "bad-playbook"
    PATH_NOT_ALLOWED = "path-not-allowed"
    BAD_UNIT = "bad-unit"
    BAD_PORT = "bad-port"
    SERVICE_NOT_DECLARED = "service-not-declared"
    PORT_NOT_ALLOWED = "port-not-allowed"
    BAD_URL_PATH = "bad-url-path"
    BAD_HOST_NAME = "bad-host-name"
    LINE_SHAPE = "line-shape"
    LOOK_FAULT = "look-fault"


# The fields every entry has, and the fields each kind adds. ``host`` of an http fact is optional.
LOOK_COMMON_FIELDS: Final = frozenset({"issue", "name", "playbook", "kind"})
LOOK_KIND_FIELDS: Final[Mapping[LookKind, frozenset[str]]] = {
    LookKind.FILE_SHA256: frozenset({"path"}),
    LookKind.UNIT_ACTIVE: frozenset({"unit"}),
    LookKind.HTTP_STATUS: frozenset({"port", "url_path"}),
    LookKind.SSH_PUBLIC_KEY: frozenset({"path"}),
    LookKind.UPTIME_90D: frozenset({"path"}),
    LookKind.UPTIME_COVERAGE: frozenset({"path"}),
    LookKind.MYSQL_VERIFIER: frozenset({"path"}),
    LookKind.X509_CERTIFICATE: frozenset({"path"}),
}
LOOK_OPTIONAL_FIELDS: Final[Mapping[LookKind, frozenset[str]]] = {
    LookKind.UPTIME_90D: frozenset(),
    LookKind.UPTIME_COVERAGE: frozenset(),
    LookKind.MYSQL_VERIFIER: frozenset(),
    LookKind.X509_CERTIFICATE: frozenset(),
    LookKind.FILE_SHA256: frozenset(),
    LookKind.UNIT_ACTIVE: frozenset(),
    LookKind.HTTP_STATUS: frozenset({"host"}),
    LookKind.SSH_PUBLIC_KEY: frozenset(),
}


@dataclasses.dataclass(frozen=True)
class LookFact:
    """One declared fact. The fields a kind does not use stay at their empty value."""

    issue: int
    name: str
    playbook: str
    kind: LookKind
    path: str = ""
    unit: str = ""
    port: int = 0
    url_path: str = ""
    host: str = "localhost"


@dataclasses.dataclass(frozen=True)
class LookRefusal:
    """An entry that was refused: its place in the list (from 1) and the fixed reason."""

    entry: int
    why: LookWhy


@dataclasses.dataclass(frozen=True)
class LookDeclaration:
    """What the look file holds: the facts that passed, the entries refused, and the file's state.

    ``file`` is ``ok`` or the reason the whole file was refused, in which case it holds no fact.
    """

    facts: tuple[LookFact, ...] = ()
    refusals: tuple[LookRefusal, ...] = ()
    file: str = "ok"

    @property
    def declared(self) -> int:
        """The entries the file held, those refused included."""
        return len(self.facts) + len(self.refusals)


def refused_look_file(why: LookWhy) -> LookDeclaration:
    """Return the declaration of a file that is refused whole."""
    return LookDeclaration(file=why.value)


def _single_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build an object from its pairs and refuse a key given twice.

    Raises:
        ValueError: a key is given twice.
    """
    built: dict[str, object] = {}
    for key, value in pairs:
        if key in built:
            raise ValueError(key)
        built[key] = value
    return built


def _refuse_constant(_name: str) -> object:
    """Refuse NaN and the infinities, which JSON does not have.

    Raises:
        ValueError: always.
    """
    raise ValueError


def _whole_number(value: object, low: int, high: int) -> bool:
    """Say whether the value is a whole number in range; a JSON true or false is not."""
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _text_matching(value: object, pattern: re.Pattern[str], longest: int) -> bool:
    """Say whether the value is text, short enough, and entirely of the pattern's shape."""
    return isinstance(value, str) and len(value) <= longest and pattern.fullmatch(value) is not None


def _exact_path(value: object, allowed: frozenset[str]) -> bool:
    """Say whether the value is text and one of the exact paths allowed."""
    return isinstance(value, str) and value in allowed


def look_path_allowed(path: object, roots: Sequence[str]) -> bool:
    """Say whether a file fact may name this path.

    It must be absolute and already normalised (no ``.``, ``..``, doubled or trailing slash),
    made of plain name parts, and be a file below one of the roots, not the root itself.
    """
    if not isinstance(path, str) or len(path) > LOOK_MAX_PATH:
        return False
    pure = PurePosixPath(path)
    if not pure.is_absolute() or str(pure) != path:
        return False
    if not all(LOOK_FILE_PART.fullmatch(part) for part in pure.parts[1:]):
        return False
    return look_public_file(path) and any(
        path.startswith(root) and len(pure.parts) > len(PurePosixPath(root).parts) for root in roots
    )


def look_public_file(path: str) -> bool:
    """Say whether a path is readable: below a narrowed root, only if the file is named for it."""
    return all(path in names for root, names in LOOK_PUBLIC_FILES.items() if path.startswith(root))


def _read_at_most(descriptor: int, limit: int) -> bytes:
    """Read a file once, up to limit + 1 bytes or its end, whichever comes first. A result longer
    than limit is never a valid shape, so the caller refuses it without reading further."""
    data = b""
    while len(data) <= limit:
        chunk = os.read(descriptor, limit + 1 - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _field_problem(entry: Mapping[str, object], kind: LookKind) -> LookWhy | None:
    """Return the reason an entry has the wrong set of fields for its kind, or None."""
    required = LOOK_COMMON_FIELDS | LOOK_KIND_FIELDS[kind]
    keys = frozenset(entry)
    if keys - required - LOOK_OPTIONAL_FIELDS[kind]:
        return LookWhy.UNKNOWN_FIELD
    if required - keys:
        return LookWhy.MISSING_FIELD
    return None


def _kind_problem(  # noqa: PLR0911 - one answer per field of a kind
    entry: Mapping[str, object], kind: LookKind, roots: Sequence[str]
) -> LookWhy | None:
    """Return the reason a kind's own fields are refused, or None."""
    if kind is LookKind.FILE_SHA256 and not look_path_allowed(entry["path"], roots):
        return LookWhy.PATH_NOT_ALLOWED
    if kind is LookKind.SSH_PUBLIC_KEY and entry["path"] not in LOOK_SSH_PUBLIC_KEY_PATHS:
        return LookWhy.PATH_NOT_ALLOWED
    if kind is LookKind.MYSQL_VERIFIER and not _exact_path(
        entry["path"], LOOK_MYSQL_VERIFIER_PATHS
    ):
        return LookWhy.PATH_NOT_ALLOWED
    if kind is LookKind.X509_CERTIFICATE and not _exact_path(
        entry["path"], LOOK_X509_CERTIFICATE_PATHS
    ):
        return LookWhy.PATH_NOT_ALLOWED
    if kind in (LookKind.UPTIME_90D, LookKind.UPTIME_COVERAGE):
        if entry["path"] != LOOK_UPTIME_REPORT_PATH:
            return LookWhy.PATH_NOT_ALLOWED
    if kind is LookKind.UNIT_ACTIVE and not _text_matching(entry["unit"], LOOK_UNIT_PATTERN, 128):
        return LookWhy.BAD_UNIT
    if kind is LookKind.HTTP_STATUS:
        if not _whole_number(entry["port"], 1, 65_535):
            return LookWhy.BAD_PORT
        declared = LOOK_HTTP_PORTS.get(str(entry["name"]))
        if declared is None:
            return LookWhy.SERVICE_NOT_DECLARED
        if entry["port"] not in declared:
            return LookWhy.PORT_NOT_ALLOWED
        if not _text_matching(entry["url_path"], LOOK_URL_PATH, LOOK_MAX_URL_PATH):
            return LookWhy.BAD_URL_PATH
        parts = str(entry["url_path"]).split("/")
        if "." in parts or ".." in parts:
            return LookWhy.BAD_URL_PATH
        if "host" in entry and not _text_matching(entry["host"], LOOK_HOST_NAME, 253):
            return LookWhy.BAD_HOST_NAME
    return None


def _look_fact(  # noqa: PLR0911 - one answer per way an entry can be wrong
    entry: object, names: set[str], roots: Sequence[str]
) -> LookFact | LookWhy:
    """Check one entry against its kind and return the fact, or the reason it is refused."""
    if not isinstance(entry, dict):
        return LookWhy.ENTRY_SHAPE
    kind_text = entry.get("kind")
    kind = next((item for item in LookKind if item.value == kind_text), None)
    if kind is None:
        return LookWhy.UNKNOWN_KIND
    problem = _field_problem(entry, kind)
    if problem is not None:
        return problem
    issue, name, playbook = entry["issue"], entry["name"], entry["playbook"]
    if not (isinstance(issue, int) and _whole_number(issue, 1, LOOK_MAX_ISSUE)):
        return LookWhy.BAD_ISSUE
    if (
        not isinstance(name, str)
        or not _text_matching(name, LOOK_NAME_PATTERN, 48)
        or LOOK_SCAN_WORDS.search(name) is not None
    ):
        return LookWhy.BAD_NAME
    if name in names:
        return LookWhy.DUPLICATE_NAME
    if not isinstance(playbook, str) or canonical_playbook(playbook) is None:
        return LookWhy.BAD_PLAYBOOK
    problem = _kind_problem(entry, kind, roots)
    if problem is not None:
        return problem
    names.add(name)
    port = entry.get("port", 0)
    return LookFact(
        issue=issue,
        name=name,
        playbook=playbook,
        kind=kind,
        path=str(entry.get("path", "")),
        unit=str(entry.get("unit", "")),
        port=port if isinstance(port, int) else 0,
        url_path=str(entry.get("url_path", "")),
        host=str(entry.get("host", "localhost")),
    )


def parse_look(text: str, roots: Sequence[str] = LOOK_FILE_ROOTS) -> LookDeclaration:
    """Read the look file: ``{"facts": [entry, ...]}``.

    A file that is too large, is not JSON, repeats a key, or is not exactly that object is
    refused whole. An entry that is wrong in any way is refused by itself with a fixed reason and
    the others stand, so one bad entry hides no other issue's look. A declaration with any
    refusal fails the role's unit tests, so a refusal at a host is not expected to be merged.

    Returns:
        The facts that passed, the entries refused and the state of the file.
    """
    if len(text.encode("utf-8")) > MAX_LOOK_BYTES:
        return refused_look_file(LookWhy.FILE_TOO_LARGE)
    try:
        data = json.loads(text, object_pairs_hook=_single_keys, parse_constant=_refuse_constant)
    except (ValueError, RecursionError):
        return refused_look_file(LookWhy.FILE_NOT_JSON)
    if not isinstance(data, dict) or set(data) != {"facts"} or not isinstance(data["facts"], list):
        return refused_look_file(LookWhy.FILE_SHAPE)
    if len(data["facts"]) > MAX_LOOK_FACTS:
        return refused_look_file(LookWhy.FILE_TOO_MANY)
    facts: list[LookFact] = []
    refusals: list[LookRefusal] = []
    names: set[str] = set()
    for number, entry in enumerate(data["facts"], start=1):
        outcome = _look_fact(entry, names, roots)
        if isinstance(outcome, LookWhy):
            refusals.append(LookRefusal(number, outcome))
        else:
            facts.append(outcome)
    return LookDeclaration(tuple(facts), tuple(refusals))


class TriggerError(Exception):
    """Base of every error the program reports on purpose; it carries its verdict."""

    exit_code: ClassVar[Exit] = Exit.ERROR
    reason: ClassVar[str] = "error"

    def __init__(self, why: "Why | None" = None, subject: str = "") -> None:
        """Keep the detail, which is for the maintainer and never contains caller text.

        Args:
            why: The fixed sentence saying what went wrong.
            subject: A name this program chose (a configuration key, a file name).
        """
        detail = why.value if why is not None else self.reason
        self.detail = f"{detail}: {subject}" if subject else detail
        super().__init__(self.detail)


class RefusedError(TriggerError):
    """The request was understood and refused before any change."""

    exit_code = Exit.REFUSED
    reason = "refused"


class BadRequestError(RefusedError):
    """The caller's input is not exactly a mode and one 40-digit lowercase hex commit."""

    reason = "bad-request"


class StepModeOnlyError(RefusedError):
    """A step was asked for with a mode that is not ``--mode step``."""

    reason = "step-mode-only"


class StepNotAllowedError(RefusedError):
    """The step is not on this host's allow-list, which may be empty."""

    reason = "step-not-allowed"


class ConfirmMismatchError(RefusedError):
    """The confirmation word is not the one on the allow-list for that step."""

    reason = "confirm-mismatch"


class BusyError(RefusedError):
    """Another trigger held the lock for the whole of this one's wait, so this one is refused."""

    exit_code = Exit.BUSY
    reason = "busy"


class NotOnMainError(RefusedError):
    """The commit is not an ancestor of the fetched tip of main."""

    reason = "not-on-main"


class RollbackError(RefusedError):
    """The commit is older than the last one applied on this host."""

    reason = "rollback"


class ModeMismatchError(RefusedError):
    """The mode word in the request is not the mode the key is fixed to."""

    reason = "mode-mismatch"


class NoFloorError(RefusedError):
    """A host that takes bundles has no record of a last applied commit, so it applies nothing."""

    reason = "no-floor"


class BadBundleError(RefusedError):
    """Standard input is not a complete, well-formed bundle whose HEAD is the requested commit."""

    reason = "bad-bundle"


class ReleaseTagMissingError(RefusedError):
    """A release tag is required and none that names the commit is signed by a release key."""

    reason = "release-tag-missing"


class ReleaseTagFloodError(RefusedError):
    """More release tags name the commit than the limit, so none is believed unseen."""

    reason = "too-many-release-tags"


class SpoolFullError(RefusedError):
    """The spool holds as many uploads, or as many bytes, as it may; nothing was written."""

    reason = "spool-full"


class UnsignedError(RefusedError):
    """The commit carries no signature."""

    reason = "unsigned"


class BadSignatureError(RefusedError):
    """The commit's signature does not verify, or its key is expired or revoked."""

    reason = "bad-signature"


class SignerNotAllowedError(RefusedError):
    """The commit is signed, but not by a key on the allowlist."""

    reason = "signer-not-allowed"


class PlaybookNotAllowedError(RefusedError):
    """The playbook is not on the allowlist, or is not a regular file in the commit."""

    reason = "playbook-not-allowed"


class ReturnNotEnabledError(RefusedError):
    """A return was asked of a host the configuration does not enable it on."""

    reason = "return-not-enabled"


class NoLastGoodError(RefusedError):
    """A return was asked and the host has no record of a last good release."""

    reason = "no-last-good"


class ReturnNotLastGoodError(RefusedError):
    """A return named a commit that is not the host's recorded last good release."""

    reason = "return-not-last-good"


class NotReturnableError(RefusedError):
    """The release on the host was not applied as returnable, so it is not returned from."""

    reason = "not-returnable"


class ReturnedFromError(RefusedError):
    """The commit was returned from and no different newer commit has been applied since."""

    reason = "returned-from"


class ConfigError(TriggerError):
    """The configuration file is unsafe, unreadable or invalid."""

    reason = "config-invalid"


class StateError(TriggerError):
    """The program's own directories or files are not what they must be."""

    reason = "state-unsafe"


class ToolMissingError(TriggerError):
    """A program this one runs is not installed."""

    reason = "tool-missing"


class GitError(TriggerError):
    """A git, gpg or ssh-keygen command failed."""

    reason = "git-failed"


@dataclasses.dataclass(frozen=True)
class Verdict:
    """How a run ended."""

    exit_code: Exit
    reason: str
    changed: int | None = None

    @property
    def name(self) -> str:
        """The verdict word printed and logged."""
        return VERDICT_NAMES[self.exit_code]


@dataclasses.dataclass(frozen=True)
class Tools:
    """Absolute paths of the programs this one runs."""

    git: Path = Path("/usr/bin/git")
    gpg: Path = Path("/usr/bin/gpg")
    gpgconf: Path = Path("/usr/bin/gpgconf")
    ssh_keygen: Path = Path("/usr/bin/ssh-keygen")
    systemctl: Path = Path("/usr/bin/systemctl")


@dataclasses.dataclass(frozen=True)
class Signer:
    """One allowed signer: an SSH public key or an armoured OpenPGP public key."""

    key_format: Literal["ssh", "openpgp"]
    key: str


@dataclasses.dataclass(frozen=True)
class Step:
    """One entry of the step allow-list: a step id, the tag that selects its tasks and its word."""

    step_id: str
    tag: str
    word: str


@dataclasses.dataclass(frozen=True)
class Config:
    """The root-owned configuration. The caller can change none of it."""

    remote_url: str
    signers: tuple[Signer, ...]
    playbooks: tuple[str, ...]
    playbook: str
    ansible_playbook: Path
    state_dir: Path
    log_dir: Path
    timeout_seconds: int
    keep_runs: int
    steps: tuple[Step, ...] = ()
    source: Literal["remote", "bundle"] = "remote"
    release_signers: tuple[Signer, ...] = ()
    require_release_tag: bool = False
    lock_wait_seconds: int = DEFAULT_LOCK_WAIT_SECONDS
    return_enabled: bool = False
    health_report: bool = False
    health_timeout_seconds: int = HEALTH_GATE_TIMEOUT_SECONDS


@dataclasses.dataclass(frozen=True)
class Arguments:
    """What the program's own command line (set by root, not the caller) says."""

    mode: Mode
    config_path: Path
    positional: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class Request:
    """What the caller asked for: a commit, and for a step request a step id and a word.

    The step id and the word are caller text that matched a pattern. Neither is logged
    or printed until the step id has been found on the allow-list.
    """

    commit: str
    step: str | None = None
    word: str | None = None
    # ``returnable=yes|no`` after the commit of an apply request; None when the word is absent,
    # which means no. Only an apply may carry it.
    returnable: bool | None = None


@dataclasses.dataclass(frozen=True)
class BundleRequest:
    """What the caller asked of a host that takes bundles: a mode, a commit and a playbook.

    All three matched a pattern. The mode word is compared with the mode the key fixes, and the
    playbook with the configured one, before anything is read from standard input; neither
    is ever logged or printed (the line shows the key's mode and the configured playbook).
    """

    mode: Mode
    commit: str
    playbook: str
    returnable: bool | None = None


@dataclasses.dataclass(frozen=True)
class Receiving:
    """Where a bundle arrives from, and the limits on it. Tests give a short deadline."""

    descriptor: int = 0
    max_bytes: int = MAX_BUNDLE_BYTES
    deadline_seconds: float = BUNDLE_DEADLINE_SECONDS
    max_spool_files: int = MAX_SPOOL_FILES
    max_spool_bytes: int = MAX_SPOOL_BYTES
    delivery_dir: Path = DELIVERY_DIR


@dataclasses.dataclass(frozen=True)
class Delivery:
    """A value that arrived in front of a bundle. Its text form never holds the value."""

    name: str
    value: bytes = dataclasses.field(repr=False)


def utc_now() -> datetime:
    """Return the current time in UTC."""
    return datetime.now(UTC)


def stamp(moment: datetime) -> str:
    """Format a time the way the log writes it."""
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_arguments(argv: Sequence[str]) -> Arguments:
    """Read the options that root put on the command line.

    Only ``--mode apply|check|step`` (required, once) and ``--config PATH`` (once) are
    options. The caller cannot add to this line. Any other option is refused.

    Raises:
        BadRequestError: An option is unknown, repeated, or missing its value, or no mode is given.
    """
    values: dict[str, str] = {}
    positional: list[str] = []
    words = iter(argv)
    for word in words:
        if word in ("--mode", "--config"):
            if word in values:
                raise BadRequestError(Why.OPTION_REPEATED)
            values[word] = next(words, "")
        elif word.startswith("-"):
            raise BadRequestError(Why.OPTION_UNKNOWN)
        else:
            positional.append(word)
    return Arguments(
        _mode_from(values.get("--mode")),
        _config_path_from(values.get("--config")),
        tuple(positional),
    )


def _mode_from(value: str | None) -> Mode:
    """Return the mode named on the command line.

    Raises:
        BadRequestError: The mode is missing or is neither ``apply`` nor ``check``.
    """
    if value is None:
        raise BadRequestError(Why.MODE_MISSING)
    try:
        return Mode(value)
    except ValueError:
        raise BadRequestError(Why.MODE_UNKNOWN) from None


def _config_path_from(value: str | None) -> Path:
    """Return the configuration path named on the command line, or the default.

    Raises:
        BadRequestError: The path is not absolute.
    """
    if value is None:
        return DEFAULT_CONFIG
    if not value.startswith("/"):
        raise BadRequestError(Why.CONFIG_OPTION_RELATIVE)
    return Path(value)


def resolve_request(arguments: Arguments, environ: Mapping[str, str]) -> Request:
    """Return what the caller asked for, or refuse.

    The words come from ``SSH_ORIGINAL_COMMAND`` or the positional words; both, or neither,
    is refused. The mode, set by root, sets the shape: ``apply`` and ``check`` take one commit;
    ``step`` takes that commit, a step id and a confirmation word; the list is checked later.

    Raises:
        BadRequestError: The input does not have the shape the mode accepts.
        StepModeOnlyError: A step request arrived with a mode that is not ``step``.
    """
    original = environ.get("SSH_ORIGINAL_COMMAND")
    if original is not None:
        if arguments.positional:
            raise BadRequestError(Why.COMMIT_REPEATED)
        words = original.split(" ")
    else:
        words = list(arguments.positional)
        wanted = (3,) if arguments.mode is Mode.STEP else (1, 2)
        if len(words) not in wanted:
            raise BadRequestError(
                Why.STEP_REQUEST_SHAPE if arguments.mode is Mode.STEP else Why.COMMIT_COUNT
            )
    request = _request_from(words)
    require_mode_fits(arguments.mode, request)
    return request


def returnable_from(word: str) -> bool:
    """Return what a ``returnable=yes`` or ``returnable=no`` word says.

    Raises:
        BadRequestError: The word is neither of the two, in exactly that spelling.
    """
    if word == RETURNABLE_YES:
        return True
    if word == RETURNABLE_NO:
        return False
    raise BadRequestError(Why.RETURNABLE_SHAPE)


def _request_from(words: Sequence[str]) -> Request:
    """Return the request the words make, matching each against its pattern.

    Raises:
        BadRequestError: There are not one, two or three words, or a word is malformed.
    """
    if len(words) not in (1, 2, 3):
        raise BadRequestError(Why.REQUEST_WORDS)
    if COMMIT_PATTERN.fullmatch(words[0]) is None:
        raise BadRequestError(Why.COMMIT_SHAPE)
    if len(words) == 1:
        return Request(words[0])
    if len(words) == 2:  # noqa: PLR2004 - a commit and its returnable word
        return Request(words[0], returnable=returnable_from(words[1]))
    if STEP_ID_PATTERN.fullmatch(words[1]) is None or WORD_PATTERN.fullmatch(words[2]) is None:
        raise BadRequestError(Why.STEP_WORDS_SHAPE)
    return Request(words[0], words[1], words[2])


def require_mode_fits(mode: Mode, request: Request) -> None:
    """Refuse a step with a mode that is not ``step``, and a ``step`` mode with no step.

    This is what keeps the plain apply key and the check key from ever running a step:
    their forced commands fix the mode, and a step request under either is refused here.
    It is the one place the mode and the request are compared.

    Raises:
        StepModeOnlyError: The request names a step and the mode is not ``step``.
        BadRequestError: The mode is ``step`` and the request names no step.
    """
    if request.step is not None and mode is not Mode.STEP:
        raise StepModeOnlyError(Why.STEP_MODE_ONLY)
    if request.step is None and mode is Mode.STEP:
        raise BadRequestError(Why.STEP_REQUEST_SHAPE)
    if request.returnable is not None and mode is not Mode.APPLY:
        raise BadRequestError(Why.RETURNABLE_APPLY_ONLY)


def resolve_bundle_request(arguments: Arguments, environ: Mapping[str, str]) -> BundleRequest:
    """Return what the caller asked of a host that takes bundles, or refuse.

    The text is ``<mode> <commit> <playbook>`` in ``SSH_ORIGINAL_COMMAND`` and nowhere else; the
    bundle is read later. The key's mode must not be ``step``, and the word must be ``apply`` or
    ``check``. Agreement is checked once the commit is named (``mode-mismatch``).

    Raises:
        BadRequestError: The text is not three words of the right shapes, comes some other way,
            or the key's mode is ``step``.
    """
    if arguments.mode is Mode.STEP:
        raise BadRequestError(Why.BUNDLE_STEP_MODE)
    original = environ.get("SSH_ORIGINAL_COMMAND")
    if original is None or arguments.positional:
        raise BadRequestError(Why.BUNDLE_REQUEST_INPUT)
    words = original.split(" ")
    # A mode, a commit and a playbook; an apply may add a fourth word, ``returnable=yes|no``.
    if len(words) not in (3, 4):
        raise BadRequestError(Why.BUNDLE_REQUEST_SHAPE)
    word, commit, playbook = words[:3]
    if word not in (Mode.APPLY.value, Mode.CHECK.value, Mode.RETURN.value):
        raise BadRequestError(Why.BUNDLE_MODE_WORD)
    if COMMIT_PATTERN.fullmatch(commit) is None:
        raise BadRequestError(Why.COMMIT_SHAPE)
    if canonical_playbook(playbook) is None:
        raise BadRequestError(Why.CONFIG_PLAYBOOK_PATH)
    if len(words) == 4:  # noqa: PLR2004 - the optional returnable word
        if word != Mode.APPLY.value:
            raise BadRequestError(Why.RETURNABLE_APPLY_ONLY)
        return BundleRequest(Mode(word), commit, playbook, returnable_from(words[3]))
    return BundleRequest(Mode(word), commit, playbook)


def canonical_playbook(path: str) -> str | None:
    """Return ``path`` if it is a playbook path the allowlist may hold, else None.

    The path is relative, already normalised (no ``.``, no ``..``, no doubled or
    trailing slash), inside ``ansible/playbooks/``, made of plain name parts, and
    ends in ``.yml`` or ``.yaml``.

    Returns:
        The same path when acceptable, otherwise None.
    """
    pure = PurePosixPath(path)
    parts = pure.parts
    acceptable = (
        not pure.is_absolute()
        and str(pure) == path
        and len(parts) > len(PLAYBOOK_PREFIX)
        and parts[: len(PLAYBOOK_PREFIX)] == PLAYBOOK_PREFIX
        and all(PATH_PART_PATTERN.fullmatch(part) is not None for part in parts)
        and parts[-1].endswith((".yml", ".yaml"))
    )
    return path if acceptable else None


def _signer_from(value: object) -> Signer:
    """Validate one allowlist entry.

    Raises:
        ConfigError: The entry is not an SSH or OpenPGP public key in a recognised shape.
    """
    if not isinstance(value, dict) or set(value) != {"format", "key"}:
        raise ConfigError(Why.SIGNER_FIELDS)
    key_format, key = value["format"], value["key"]
    if not isinstance(key, str):
        raise ConfigError(Why.SIGNER_KEY_TYPE)
    if key_format == "ssh":
        match = SSH_KEY.fullmatch(key)
        if match is None:
            raise ConfigError(Why.SIGNER_SSH_SHAPE)
        return Signer("ssh", f"{match['type']} {match['body']}")
    if key_format == "openpgp":
        if PGP_KEY.fullmatch(key) is None:
            raise ConfigError(Why.SIGNER_PGP_SHAPE)
        return Signer("openpgp", key)
    raise ConfigError(Why.SIGNER_FORMAT)


def _step_from(value: object) -> Step:
    """Validate one entry of the step allow-list.

    The id must be in the closed ``STEP_IDS`` set. The tag must be ``STEP_TAG_PREFIX``
    plus that id, so an entry pairing an id with any other tag is refused.

    Raises:
        ConfigError: The entry has other fields than id, tag and word, an unknown id,
            a tag that is not the id's own, or a word of the wrong shape.
    """
    if not isinstance(value, dict) or set(value) != STEP_FIELDS:
        raise ConfigError(Why.CONFIG_STEP_FIELDS)
    step_id, tag, word = value["id"], value["tag"], value["word"]
    if not (isinstance(step_id, str) and isinstance(tag, str) and isinstance(word, str)):
        raise ConfigError(Why.CONFIG_STEP_FIELDS)
    if step_id not in STEP_IDS:
        raise ConfigError(Why.CONFIG_STEP_UNKNOWN)
    if tag != STEP_TAG_PREFIX + step_id:
        raise ConfigError(Why.CONFIG_STEP_TAG)
    if WORD_PATTERN.fullmatch(word) is None:
        raise ConfigError(Why.CONFIG_STEP_WORD)
    return Step(step_id, tag, word)


def _steps_from(data: Mapping[str, object]) -> tuple[Step, ...]:
    """Return the validated step allow-list; an absent ``steps`` key is an empty one.

    Raises:
        ConfigError: ``steps`` is not a list, an entry is invalid, or two share an id (and so,
            as a tag follows its id, a tag).
    """
    value = data.get("steps", [])
    if not isinstance(value, list):
        raise ConfigError(Why.CONFIG_STEPS_LIST)
    steps = tuple(_step_from(entry) for entry in value)
    if len({step.step_id for step in steps}) != len(steps):
        raise ConfigError(Why.CONFIG_STEP_DUPLICATE)
    return steps


def _text(data: Mapping[str, object], key: str) -> str:
    """Return a text value of the configuration.

    Raises:
        ConfigError: The value is not text.
    """
    value = data[key]
    if not isinstance(value, str):
        raise ConfigError(Why.CONFIG_NOT_TEXT, key)
    return value


def _whole(data: Mapping[str, object], key: str, low: int, high: int) -> int:
    """Return a whole-number value of the configuration within a range.

    Raises:
        ConfigError: The value is not a whole number in the range.
    """
    value = data[key]
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise ConfigError(Why.CONFIG_NOT_NUMBER, f"{key} ({low} to {high})")
    return value


def _absolute(data: Mapping[str, object], key: str, longest: int = 4096) -> Path:
    """Return an absolute, normalised path value of the configuration.

    Raises:
        ConfigError: The value is not an absolute normalised path, or is longer than allowed.
    """
    text = _text(data, key)
    if not text.startswith("/") or str(PurePosixPath(text)) != text or ".." in text.split("/"):
        raise ConfigError(Why.CONFIG_NOT_PATH, key)
    if len(text) > longest:
        raise ConfigError(Why.CONFIG_PATH_LONG, key)
    return Path(text)


def _release_signers_from(data: Mapping[str, object]) -> tuple[Signer, ...]:
    """Return the release keys, and refuse a requirement that no key could ever satisfy.

    The release keys are a list of their own. A key of ``signers`` is never read for a tag, and a
    key of this list is never read for a commit.

    Raises:
        ConfigError: the flag is not a boolean, the keys are not a list, or a tag is required
            and there is no key.
    """
    flag = data.get("require_release_tag", False)
    if not isinstance(flag, bool):
        raise ConfigError(Why.CONFIG_RELEASE_FLAG)
    value = data.get("release_signers", [])
    if not isinstance(value, list) or (flag and not value):
        raise ConfigError(Why.CONFIG_RELEASE_SIGNERS)
    return tuple(_signer_from(entry) for entry in value)


def parse_config(text: str) -> Config:
    """Turn the configuration text into a validated ``Config``.

    The allowlist entries must be well-formed playbook paths. The playbook the
    host runs is not checked here: whether it is on the allowlist is a refusal
    of the request, not a fault in the file. The step allow-list is checked
    entry by entry (see ``_step_from``).

    Raises:
        ConfigError: The text is not valid JSON, has unknown or missing keys, or a bad value.
    """
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise ConfigError(Why.CONFIG_JSON) from None
    if (
        not isinstance(data, dict)
        or not CONFIG_KEYS <= set(data)
        or not set(data) <= CONFIG_KEYS | OPTIONAL_CONFIG_KEYS
    ):
        raise ConfigError(Why.CONFIG_KEY_SET)
    url = _text(data, "remote_url")
    if HTTPS_URL.fullmatch(url) is None and (
        FILE_URL.fullmatch(url) is None or ".." in url.split("/")
    ):
        raise ConfigError(Why.CONFIG_URL)
    signers_value, playbooks_value = data["signers"], data["playbooks"]
    if not isinstance(signers_value, list) or not signers_value:
        raise ConfigError(Why.CONFIG_NO_SIGNERS)
    if not isinstance(playbooks_value, list) or not playbooks_value:
        raise ConfigError(Why.CONFIG_NO_PLAYBOOKS)
    playbooks: list[str] = []
    for entry in playbooks_value:
        if not isinstance(entry, str) or canonical_playbook(entry) is None:
            raise ConfigError(Why.CONFIG_PLAYBOOK_PATH)
        playbooks.append(entry)
    source = data.get("source", SOURCE_REMOTE)
    if source not in SOURCES:
        raise ConfigError(Why.CONFIG_SOURCE)
    release_signers = _release_signers_from(data)
    return_enabled = data.get("return_enabled", False)
    if not isinstance(return_enabled, bool):
        raise ConfigError(Why.CONFIG_RETURN_FLAG)
    health_report = data.get("health_report", False)
    if not isinstance(health_report, bool):
        raise ConfigError(Why.CONFIG_HEALTH_FLAG)
    health_timeout = (
        _whole(data, "health_timeout_seconds", 1, HEALTH_GATE_TIMEOUT_SECONDS)
        if "health_timeout_seconds" in data
        else HEALTH_GATE_TIMEOUT_SECONDS
    )
    return Config(
        remote_url=url,
        signers=tuple(_signer_from(entry) for entry in signers_value),
        playbooks=tuple(playbooks),
        playbook=_text(data, "playbook"),
        ansible_playbook=_absolute(data, "ansible_playbook"),
        state_dir=_absolute(data, "state_dir", MAX_STATE_DIR_LENGTH),
        log_dir=_absolute(data, "log_dir"),
        timeout_seconds=_whole(data, "timeout_seconds", 1, 86_400),
        keep_runs=_whole(data, "keep_runs", 1, 1_000),
        steps=_steps_from(data),
        source=SOURCE_BUNDLE if source == SOURCE_BUNDLE else SOURCE_REMOTE,
        release_signers=release_signers,
        require_release_tag=data.get("require_release_tag") is True,
        lock_wait_seconds=(
            _whole(data, "lock_wait_seconds", 0, 86_400)
            if "lock_wait_seconds" in data
            else DEFAULT_LOCK_WAIT_SECONDS
        ),
        return_enabled=return_enabled,
        health_report=health_report,
        health_timeout_seconds=health_timeout,
    )


def _check_not_writable_by_others(info: os.stat_result, name: str) -> None:
    """Refuse a file or directory another user could replace or edit.

    Raises:
        ConfigError: The owner is not this user, or group or others can write.
    """
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ConfigError(Why.CONFIG_UNSAFE, name)


def _vet_config_file(info: os.stat_result, parent: os.stat_result) -> None:
    """Check that the opened file is a regular file that only this user can change.

    Raises:
        ConfigError: It is not a regular file, or it or its directory is unsafe.
    """
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError(Why.CONFIG_NOT_REGULAR)
    _check_not_writable_by_others(info, "the configuration file")
    _check_not_writable_by_others(parent, "the configuration directory")


def load_config(path: Path) -> Config:
    """Read and validate the configuration file, which must be safe to trust.

    The file is opened without following a symlink, must be a regular file owned
    by the user running the program, and neither it nor its directory may be
    writable by group or others.

    Raises:
        ConfigError: The file is missing, unsafe or invalid.
    """
    try:
        parent = path.parent.lstat()
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise ConfigError(Why.CONFIG_UNREADABLE) from None
    try:
        _vet_config_file(os.fstat(descriptor), parent)
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read(MAX_CONFIG_BYTES + 1)
    if len(text) > MAX_CONFIG_BYTES:
        raise ConfigError(Why.CONFIG_TOO_LARGE)
    return parse_config(text)


def ensure_private_dir(path: Path) -> None:
    """Create ``path`` with mode 0700, or check that an existing one is private and ours.

    Args:
        path: The directory. Its parent must exist.

    Raises:
        StateError: The directory cannot be made, or is a symlink, or is not private to this user.
    """
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    except OSError:
        raise StateError(Why.DIRECTORY_NOT_MADE, path.name) from None
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise StateError(Why.DIRECTORY_NOT_PRIVATE, path.name)


def write_private_file(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` atomically, at mode 0600.

    The text goes to a uniquely named file beside ``path`` (made at mode 0600, never
    following a link), so two writers that start together cannot share a temporary
    file. Each renames its own, and the last rename wins whole.

    Args:
        path: The file, in a private directory.
        text: What to write.
    """
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".new")
    pending = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        pending.replace(path)
    except BaseException:
        pending.unlink(missing_ok=True)
        raise


def write_state_record(path: Path, text: str) -> None:
    """Replace a return-route record whole, and make the replacement durable.

    ``write_private_file`` renames a synced temporary file over the record, so a crash leaves the
    old record or the new one and never a torn one. The directory is synced afterwards so that a
    power loss is less likely to bring the old record back. (The floor's own write does not do
    this: that is named limit (e) in the README, and it is not changed here.)
    """
    write_private_file(path, text)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_state_record(path: Path, longest: int) -> str | None:
    """Return the text of a record this program keeps, or None when there is none.

    The record is opened with no link followed and judged by ``fstat`` of the open descriptor,
    not by its path, so what was checked is what is read. It must be a regular file of this
    user, with no group or other permission bits and no other name, and no longer than
    ``longest``. Each failed check is its own fixed word, so a test can name the mechanism.

    Raises:
        StateError: The record exists and is not exactly what the program writes.
    """
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError:
        raise StateError(Why.RECORD_DAMAGED, f"{path.name} link-or-unreadable") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise StateError(Why.RECORD_DAMAGED, f"{path.name} not-regular")
        if info.st_uid != os.geteuid():
            raise StateError(Why.RECORD_DAMAGED, f"{path.name} owner")
        if info.st_mode & 0o177:
            raise StateError(Why.RECORD_DAMAGED, f"{path.name} mode")
        if info.st_nlink != 1:
            raise StateError(Why.RECORD_DAMAGED, f"{path.name} links")
        if info.st_size > longest:
            raise StateError(Why.RECORD_DAMAGED, f"{path.name} size")
        data = os.read(descriptor, longest + 1)
    except OSError:
        raise StateError(Why.RECORD_DAMAGED, f"{path.name} unreadable") from None
    finally:
        os.close(descriptor)
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise StateError(Why.RECORD_DAMAGED, f"{path.name} content") from None


def read_commit_record(path: Path) -> str | None:
    """Return the commit a record holds (forty lowercase hex digits and one newline), or None.

    Raises:
        StateError: The record exists and is anything else.
    """
    text = read_state_record(path, MAX_RECORD_BYTES)
    if text is None:
        return None
    if COMMIT_RECORD.fullmatch(text) is None:
        raise StateError(Why.RECORD_DAMAGED, f"{path.name} content")
    return text[:40]


@dataclasses.dataclass(frozen=True)
class Present:
    """The release now on the host, as the program recorded it when the release started."""

    commit: str
    returnable: bool
    proven: bool

    def text(self) -> str:
        """Return the record's exact text."""
        returnable = "yes" if self.returnable else "no"
        proven = "yes" if self.proven else "no"
        return f"{self.commit} returnable={returnable} proven={proven}\n"


def read_present(path: Path) -> Present | None:
    """Return the present-release record, or None when there is none.

    Raises:
        StateError: The record exists and is not exactly the one line the program writes.
    """
    text = read_state_record(path, MAX_RECORD_BYTES)
    if text is None:
        return None
    match = PRESENT_RECORD.fullmatch(text)
    if match is None:
        raise StateError(Why.RECORD_DAMAGED, f"{path.name} content")
    return Present(match["commit"], match["returnable"] == "yes", match["proven"] == "yes")


def _record_or_none[Record](reader: Callable[[Path], Record | None], path: Path) -> Record | None:
    """Read a record for a run that must not stop on a damaged one: a damaged record is absent."""
    try:
        return reader(path)
    except StateError:
        return None


@contextlib.contextmanager
def single_flight(
    lock_path: Path,
    wait_seconds: float = 0,
    stop: threading.Event | None = None,
    on_wait: Callable[[], None] | None = None,
) -> Iterator[None]:
    """Hold the host-wide lock for the duration of a run, waiting a bounded time for it.

    The lock is ``flock`` on a file. The kernel drops it when the holder exits
    for any reason, including being killed, so a dead holder cannot wedge the
    host and no stale-lock cleanup is needed. The descriptor is not inherited
    by the playbook.

    With ``wait_seconds`` of 0 a held lock is refused at once. Otherwise the lock is asked for
    every ``LOCK_POLL_SECONDS`` until it is free, the wait runs out or ``stop`` is set.

    Args:
        lock_path: The lock file.
        wait_seconds: The longest to wait for a lock another trigger holds.
        stop: Set by a person's TERM or INT; it ends the wait.
        on_wait: Called each time the lock is found held and the wait goes on.

    Raises:
        BusyError: Another trigger held the lock for the whole of the wait.
    """
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if (stop is not None and stop.is_set()) or time.monotonic() >= deadline:
                    raise BusyError(Why.LOCK_HELD) from None
            if on_wait is not None:
                on_wait()
            if stop is None:
                time.sleep(LOCK_POLL_SECONDS)
            else:
                stop.wait(LOCK_POLL_SECONDS)
        yield
    finally:
        os.close(descriptor)


def run_command(
    argv: Sequence[str],
    environment: Mapping[str, str],
    timeout: float = GIT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    """Run one program, as an argument list with no shell, and capture its output.

    Returns:
        The completed process; the caller reads its return code.

    Raises:
        GitError: The program cannot be started or runs too long.
    """
    try:
        # The arguments are built from constants and from values validated
        # earlier (a 40-digit hex commit, paths this program made). No shell is used.
        return subprocess.run(  # noqa: S603
            list(argv),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise GitError(Why.COMMAND_INCOMPLETE, Path(argv[0]).name) from None


def last_line(text: str) -> str:
    """Return the last line of a tool's complaint, cut short and with only printable ASCII.

    It is added to a fault message for the maintainer. The tools it comes from
    (gpg, ssh-keygen) are given only public keys, so the line holds no secret.
    """
    for line in reversed(text.split("\n")):
        if line.strip():
            return "".join(ch if " " <= ch <= "~" else "?" for ch in line.strip())[:120]
    return ""


class Git:
    """Runs git against the cache with a fixed, clean environment."""

    def __init__(
        self, tools: Tools, git_dir: Path, home: Path, protocols: str = "https:file"
    ) -> None:
        """Remember the cache directory and build the environment git runs in.

        Args:
            tools: The programs this run may start.
            git_dir: The bare repository git works on.
            home: A private HOME for git and gpg.
            protocols: The transports git may use. The quarantine of a bundle allows ``file``
                alone, which git needs to read a bundle file, and so no network transport.
        """
        self._tools = tools
        self._git_dir = git_dir
        self.environment: dict[str, str] = {
            "PATH": SEARCH_PATH,
            "HOME": str(home),
            "LC_ALL": "C",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": protocols,
        }

    def attempt(
        self,
        *args: str,
        settings: Sequence[str] = (),
        extra_environment: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run ``git`` on the cache and return the process whatever its status."""
        argv = [str(self._tools.git), f"--git-dir={self._git_dir}"]
        for setting in (
            "core.hooksPath=/dev/null",
            "gc.auto=0",
            "transfer.fsckObjects=true",
            *settings,
        ):
            argv += ["-c", setting]
        environment = {**self.environment, **(extra_environment or {})}
        return run_command([*argv, *args], environment)

    def object_bytes(self, kind: Literal["tag"], name: str) -> bytes:
        """Return an object's exact bytes, which a signature is checked over.

        The text runner would translate line ends and replace bytes that are not UTF-8, so a
        signature over them would not verify.

        Raises:
            GitError: git cannot run or exits with a non-zero status.
        """
        argv = [str(self._tools.git), f"--git-dir={self._git_dir}", "cat-file", kind, name]
        try:
            done = subprocess.run(  # noqa: S603 - constants and an id this program read from git
                argv,
                capture_output=True,
                env=dict(self.environment),
                stdin=subprocess.DEVNULL,
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise GitError(Why.COMMAND_INCOMPLETE, "git") from None
        if done.returncode != 0:
            raise GitError(Why.COMMAND_STATUS, f"git cat-file exited {done.returncode}")
        return done.stdout

    def output(
        self,
        *args: str,
        settings: Sequence[str] = (),
        extra_environment: Mapping[str, str] | None = None,
    ) -> str:
        """Run ``git`` on the cache and return its output.

        Raises:
            GitError: git exits with a non-zero status.
        """
        done = self.attempt(*args, settings=settings, extra_environment=extra_environment)
        if done.returncode != 0:
            raise GitError(Why.COMMAND_STATUS, f"git {args[0]} exited {done.returncode}")
        return done.stdout

    def initialise(self) -> None:
        """Create the bare cache if it does not exist yet.

        Raises:
            GitError: git cannot create the repository.
        """
        if (self._git_dir / "HEAD").exists():
            return
        argv = [str(self._tools.git), "init", "--bare", "--quiet", str(self._git_dir)]
        if run_command(argv, self.environment).returncode != 0:
            raise GitError(Why.GIT_INIT)


class Repository:
    """A bare repository the commit is read from: what the signature and playbook checks ask of it.

    The two sources differ in how a commit gets into the repository (a fetch of ``main`` into
    the cache, or a bundle admitted into a quarantine) and in nothing after that. These are the
    questions the rest of the run asks, written once, so both sources use the same code.
    """

    def __init__(self, git: Git) -> None:
        """Remember the git runner, which is bound to this repository."""
        self._git = git

    @property
    def git(self) -> Git:
        """The git runner bound to this repository."""
        return self._git

    def has_commit(self, commit: str) -> bool:
        """Say whether the repository holds this commit object."""
        return self._git.attempt("cat-file", "-e", f"{commit}^{{commit}}").returncode == 0

    def is_ancestor(self, older: str, newer: str) -> bool:
        """Say whether ``older`` is ``newer`` or an ancestor of it.

        Raises:
            GitError: git cannot answer (for example ``older`` is not in the repository).
        """
        answer = self._git.attempt("merge-base", "--is-ancestor", older, newer)
        if answer.returncode not in (0, 1):
            raise GitError(Why.GIT_MERGE_BASE)
        return answer.returncode == 0

    def commit_is_signed(self, commit: str) -> bool:
        """Say whether the commit object carries a signature header."""
        header = self._git.output("cat-file", "commit", commit).split("\n\n", 1)[0]
        return any(line.startswith(("gpgsig ", "gpgsig-sha256 ")) for line in header.split("\n"))

    def regular_file_in_commit(self, commit: str, path: str) -> bool:
        """Say whether ``path`` is a regular (not symlink, not directory) file in the commit."""
        listing = self._git.output("ls-tree", "-z", commit, "--", path)
        return listing.startswith(("100644 blob ", "100755 blob "))

    def look_text(self, commit: str) -> str | LookWhy | None:
        """Return the look file of the commit as text, None if it has none, or why it is refused.

        The text is read from the commit object and not from the checkout, so a link cannot
        point it elsewhere. A fault of git here is a refusal of the file, never of the run.
        """
        try:
            listing = self._git.output("ls-tree", "-z", commit, "--", LOOK_PATH)
            if not listing:
                return None
            if not listing.startswith(("100644 blob ", "100755 blob ")):
                return LookWhy.FILE_NOT_REGULAR
            size = int(self._git.output("cat-file", "-s", f"{commit}:{LOOK_PATH}").strip())
            if size > MAX_LOOK_BYTES:
                return LookWhy.FILE_TOO_LARGE
            return self._git.output("cat-file", "blob", f"{commit}:{LOOK_PATH}")
        except (TriggerError, ValueError):
            return LookWhy.FILE_UNREADABLE

    def release_tags_naming(self, commit: str) -> list[str]:
        """Return the ids of the annotated release tags that name exactly this commit.

        Only what is under ``RELEASE_REF_PREFIX`` is read. A ref is dropped unless it is a tag
        object (so a lightweight tag is dropped), whose own text names this commit directly (so a
        tag of a tag is dropped) and has a name of the fixed shape in its own text, whatever the
        ref is called. The listing's dereferenced fields are only a first cut: newer gits peel a
        tag of a tag through to its commit, so the tag's own first header lines are read as well.
        Nothing here reads a signature.

        Raises:
            GitError: git cannot list the refs.
        """
        fields = "%(objectname)%00%(objecttype)%00%(tag)%00%(*objecttype)%00%(*objectname)"
        listing = self._git.output("for-each-ref", f"--format={fields}", RELEASE_REF_PREFIX)
        candidates: set[str] = set()
        for line in listing.split("\n"):
            parts = line.split("\x00")
            if len(parts) != len(fields.split("%00")):
                continue
            tag_id, kind, name, target_kind, target = parts
            if (
                kind == "tag"
                and target_kind == "commit"
                and target == commit
                and RELEASE_NAME.fullmatch(name) is not None
            ):
                candidates.add(tag_id)
        return sorted(tag for tag in candidates if self._tag_names_directly(tag, commit))

    def _tag_names_directly(self, tag_id: str, commit: str) -> bool:
        """Say whether the tag object's own ``object`` and ``type`` lines name this commit.

        Raises:
            GitError: git cannot read the object.
        """
        head = self._git.object_bytes("tag", tag_id).split(b"\n", 2)
        return head[:2] == [f"object {commit}".encode(), b"type commit"]

    def require_ancestor_of_main(self, commit: str) -> None:
        """Refuse a commit that is not an ancestor of the tip of main held under ``MAIN_REF``.

        Both sources ask this one question of the repository they read the commit from: the
        pull route of the tip it just fetched, the bundle route of the tip the bundle carried.
        The repository may still hold an object from an earlier fetch (for example a commit that
        main has since moved away from), so presence is not enough, and a repository with no tip
        of main refuses everything.

        Raises:
            NotOnMainError: The commit is unknown here, there is no tip of main, or the commit
                is not an ancestor of the tip.
            GitError: git fails for another reason.
        """
        if not self.has_commit(commit):
            raise NotOnMainError(Why.COMMIT_UNKNOWN)
        if not self.has_commit(MAIN_REF):
            raise NotOnMainError(Why.MAIN_ABSENT)
        if not self.is_ancestor(commit, MAIN_REF):
            raise NotOnMainError(Why.COMMIT_NOT_ANCESTOR)


class Cache(Repository):
    """A root-owned bare repository holding only what was fetched from main."""

    def __init__(self, git: Git, remote_url: str) -> None:
        """Remember the git runner and the read-only remote."""
        super().__init__(git)
        self._remote_url = remote_url

    def fetch_main(self, release_tags: bool = False) -> None:
        """Fetch ``main`` and nothing else, so a commit not on main is not even present.

        A host that requires a release tag also fetches the ``release/`` tags, into a namespace
        that is emptied first so a tag withdrawn at the remote is gone.

        Raises:
            GitError: the fetch fails.
        """
        self._git.initialise()
        if release_tags:
            self._empty_release_namespace()
        self._git.output(
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--force",
            "--quiet",
            "--",
            self._remote_url,
            f"+refs/heads/main:{MAIN_REF}",
            *([RELEASE_FETCH_SPEC] if release_tags else []),
        )

    def _empty_release_namespace(self) -> None:
        """Delete every ref under ``RELEASE_REF_PREFIX``.

        Raises:
            GitError: git cannot list or delete the refs.
        """
        listing = self._git.output("for-each-ref", "--format=%(refname)", RELEASE_REF_PREFIX)
        for ref in listing.split("\n"):
            if ref.startswith(RELEASE_REF_PREFIX):
                self._git.output("update-ref", "-d", ref)


class Quarantine(Repository):
    """A per-run bare repository that a bundle is unpacked into before anything trusts it.

    It is made for one request and removed when the request ends. Nothing in it is believed
    until ``admit`` has checked the bundle, and the signature of the commit is checked in it by
    the same ``Verifier`` that checks a commit in the cache. It is given a git that may use the
    ``file`` transport (which git needs to read a bundle file) and no network transport.
    """

    def has_bundle_header(self, bundle: Path) -> bool:
        """Say whether the file begins with a git bundle header (version 2 or 3)."""
        with bundle.open("rb") as handle:
            start = handle.read(max(len(header) for header in BUNDLE_HEADERS))
        return start.startswith(BUNDLE_HEADERS)

    def carries_main(self, bundle: Path) -> bool:
        """Say whether the bundle names the tip of main beside its HEAD."""
        listed = self._git.attempt("bundle", "list-heads", str(bundle), BUNDLE_MAIN_REF)
        return listed.returncode == 0 and listed.stdout.strip() != ""

    def admit(self, bundle: Path, commit: str, release_tags: bool = False) -> None:
        """Unpack the bundle here and require its HEAD to be the requested commit.

        The tip of main the bundle carries is unpacked too, as ``MAIN_REF``, when it has one.
        Whether the commit is on it is asked after, by ``require_ancestor_of_main``.

        The bundle needs a bundle header and must verify (a complete history). Its objects must
        unpack and pass git's object check, made by the fetch and by ``git fsck``, so the guard
        does not depend on the git version (older gits ignore ``transfer.fsckObjects`` here).
        A host that requires a release tag also takes the bundle's ``release/`` tags, into the
        namespace the signature check reads; the quarantine is new for each request.

        Raises:
            BadBundleError: Any of those fails; each has its own sentence.
            GitError: git cannot be run.
        """
        self._git.initialise()
        if not self.has_bundle_header(bundle):
            raise BadBundleError(Why.BUNDLE_NOT_A_BUNDLE)
        if self._git.attempt("bundle", "verify", str(bundle)).returncode != 0:
            raise BadBundleError(Why.BUNDLE_UNVERIFIABLE)
        fetched = self._git.attempt(
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--force",
            "--quiet",
            "--",
            str(bundle),
            f"+HEAD:{QUARANTINE_REF}",
            *([RELEASE_FETCH_SPEC] if release_tags else []),
        )
        if fetched.returncode != 0:
            raise BadBundleError(Why.BUNDLE_UNPACK)
        if self.carries_main(bundle):
            carried = self._git.attempt(
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--force",
                "--quiet",
                "--",
                str(bundle),
                f"+{BUNDLE_MAIN_REF}:{MAIN_REF}",
            )
            if carried.returncode != 0:
                raise BadBundleError(Why.BUNDLE_UNPACK)
        if self._git.attempt("fsck", "--strict", "--no-dangling", "--no-progress").returncode != 0:
            raise BadBundleError(Why.BUNDLE_FSCK)
        head = self._git.attempt("rev-parse", "--verify", "--quiet", f"{QUARANTINE_REF}^{{commit}}")
        if head.returncode != 0 or head.stdout.strip() != commit:
            raise BadBundleError(Why.BUNDLE_HEAD)


def judge_signature(
    signed: bool,
    status: str,
    fingerprints: Sequence[str],
    allowed: frozenset[str],
) -> None:
    """Decide from what git reported whether the signature is acceptable.

    git reports ``U`` (good, unknown validity) for a valid SSH signature by a key
    that is not on the list, so the key's fingerprint must be on the allowlist too.

    Raises:
        UnsignedError: The commit has no signature.
        BadSignatureError: The signature is bad, or made by an expired or revoked key.
        SignerNotAllowedError: The signature is not by an allowlisted key, or cannot be checked.
    """
    if not signed:
        raise UnsignedError(Why.SIGNATURE_ABSENT)
    if status in ("B", "X", "Y", "R"):
        raise BadSignatureError(Why.SIGNATURE_BAD)
    if status not in ("G", "U") or not any(item in allowed for item in fingerprints if item):
        raise SignerNotAllowedError(Why.SIGNER_NOT_LISTED)


class Verifier:
    """Checks a commit's signature against the allowlist, with a keyring made for the run."""

    def __init__(
        self, git: Git, repository: Repository, tools: Tools, signers: Sequence[Signer]
    ) -> None:
        """Remember what verification needs."""
        self._git = git
        self._repository = repository
        self._tools = tools
        self._signers = signers

    def verify(self, commit: str, scratch_root: Path) -> None:
        """Verify the commit, using a throwaway keyring and allowed-signers file.

        Only the allowlisted keys are in the keyring, so no key the host happens
        to hold can make a signature acceptable.

        Raises:
            GitError: the keyring cannot be built or git cannot run.
        """
        signed = self._repository.commit_is_signed(commit)
        with tempfile.TemporaryDirectory(dir=scratch_root, prefix="v-") as scratch:
            home = Path(scratch)
            try:
                allowed, settings = self._prepare(home)
                shown = self._git.output(
                    "show",
                    "-s",
                    "--format=%G?%x00%GF%x00%GP",
                    commit,
                    settings=settings,
                    extra_environment={"GNUPGHOME": str(home / "gnupg")},
                )
            finally:
                self._stop_agent(home / "gnupg")
        status, signing_key, primary_key = (shown.rstrip("\n").split("\x00") + ["", "", ""])[:3]
        judge_signature(signed, status, (signing_key, primary_key), allowed)

    def _stop_agent(self, gnupg: Path) -> None:
        """Stop the gpg-agent that gpg started for the throwaway keyring, so none outlives the run.

        A failure to stop it is not allowed to change the verdict on the signature, so
        the status is deliberately not read; the keyring directory is removed either way.
        """
        if gnupg.is_dir() and any(signer.key_format == "openpgp" for signer in self._signers):
            with contextlib.suppress(GitError):
                run_command(
                    [str(self._tools.gpgconf), "--homedir", str(gnupg), "--kill", "all"],
                    {**self._git.environment, "GNUPGHOME": str(gnupg)},
                )

    def _prepare(self, home: Path) -> tuple[frozenset[str], list[str]]:
        """Build the keyring and the allowed-signers file; return fingerprints and git settings.

        Raises:
            GitError: a configured key cannot be read by gpg or ssh-keygen.
        """
        fingerprints: set[str] = set()
        gnupg = home / "gnupg"
        gnupg.mkdir(mode=0o700)
        (gnupg / "gpg.conf").write_text(
            "no-auto-key-retrieve\nno-auto-key-locate\n", encoding="utf-8"
        )
        lines: list[str] = []
        for number, signer in enumerate(self._signers):
            if signer.key_format == "ssh":
                # Not the barrier: git verifies under ``-n git`` itself, and a signature made
                # under another namespace is refused with or without this option (a unit test
                # shows it). It only narrows what the listed key could ever be used for.
                lines.append(f'signer-{number} namespaces="git" {signer.key}')
                fingerprints.add(self._ssh_fingerprint(home, signer.key))
            else:
                fingerprints.update(self._import_pgp(gnupg, home, signer.key))
        allowed_file = home / "allowed_signers"
        allowed_file.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        settings = [
            f"gpg.program={self._tools.gpg}",
            f"gpg.ssh.program={self._tools.ssh_keygen}",
            f"gpg.ssh.allowedSignersFile={allowed_file}",
        ]
        return frozenset(fingerprints), settings

    def _ssh_fingerprint(self, home: Path, key: str) -> str:
        """Return the SHA256 fingerprint ssh-keygen prints for a public key.

        Raises:
            GitError: ssh-keygen does not accept the key.
        """
        key_file = home / "key.pub"
        key_file.write_text(f"{key}\n", encoding="utf-8")
        done = run_command(
            [str(self._tools.ssh_keygen), "-l", "-f", str(key_file)], self._git.environment
        )
        fields = done.stdout.split()
        if done.returncode != 0 or len(fields) < 2 or not fields[1].startswith("SHA256:"):
            raise GitError(Why.SSH_KEY_REJECTED, last_line(done.stderr))
        return fields[1]

    def _import_pgp(self, gnupg: Path, home: Path, armoured: str) -> set[str]:
        """Import one armoured key into the throwaway keyring; return its primary fingerprints.

        Raises:
            GitError: gpg does not accept the key or reports no fingerprint.
        """
        key_file = home / "key.asc"
        key_file.write_text(armoured, encoding="utf-8")
        environment = {**self._git.environment, "GNUPGHOME": str(gnupg)}
        base = [str(self._tools.gpg), "--batch", "--no-tty", "--homedir", str(gnupg)]
        imported = run_command([*base, "--import", str(key_file)], environment)
        if imported.returncode != 0:
            raise GitError(Why.PGP_KEY_REJECTED, last_line(imported.stderr))
        listing = run_command(
            [*base, "--list-keys", "--with-colons", "--fixed-list-mode"], environment
        )
        found: set[str] = set()
        previous = ""
        for line in listing.stdout.split("\n"):
            fields = line.split(":")
            if fields[0] == "fpr" and previous == "pub" and len(fields) > 9:
                found.add(fields[9])
            if fields[0] in ("pub", "sub"):
                previous = fields[0]
        if not found:
            raise GitError(Why.PGP_NO_FINGERPRINT)
        return found


def split_signed_tag(raw: bytes) -> tuple[bytes, bytes, Literal["ssh", "openpgp"]] | None:
    """Split a tag object into the bytes that were signed and its detached signature.

    The signature is the armoured block that runs to the end of the object, from the last line
    that opens one. Anything else (no block, a block that does not close on the last line) is
    not a signed tag and is None. A message that holds a decoy block moves the split and so
    makes the signature fail, which is the safe direction.
    """
    starts = list(TAG_SIGNATURE_START.finditer(raw))
    if not starts:
        return None
    start = starts[-1]
    block = raw[start.start() :]
    kind = start.group("kind")
    if not block.rstrip(b"\n").endswith(TAG_SIGNATURE_END[kind]):
        return None
    return raw[: start.start()], block, "ssh" if kind == b"SSH" else "openpgp"


class ReleaseVerifier(Verifier):
    """Checks that a tag is signed by one of the release keys, and by nothing else.

    It is built from the release keys alone. A key of the commit signer list is never put in its
    keyring or its fingerprints, so a commit signer cannot sign a release. The signature is read
    from the tag object's own bytes, never from the commit it names.
    """

    def signed_by_release_key(self, tag: str, scratch_root: Path) -> bool:
        """Say whether the tag object carries a good signature by a listed release key.

        Raises:
            GitError: the keyring cannot be built or git cannot run.
        """
        split = split_signed_tag(self._git.object_bytes("tag", tag))
        if split is None:
            return False
        payload, signature, key_format = split
        with tempfile.TemporaryDirectory(dir=scratch_root, prefix="v-") as scratch:
            home = Path(scratch)
            try:
                allowed, _settings = self._prepare(home)
                (home / "tag.sig").write_bytes(signature)
                if key_format == "ssh":
                    return self._ssh_good(home, payload, allowed)
                (home / "tag.payload").write_bytes(payload)
                return self._pgp_good(home, allowed)
            finally:
                self._stop_agent(home / "gnupg")

    def _ssh_good(self, home: Path, payload: bytes, allowed: frozenset[str]) -> bool:
        """Say whether ssh-keygen finds a good ``git``-namespace signature by an allowed key.

        Raises:
            GitError: ssh-keygen cannot run to completion.
        """
        try:
            done = subprocess.run(  # noqa: S603 - constants and paths this program made
                [
                    str(self._tools.ssh_keygen),
                    "-Y",
                    "check-novalidate",
                    "-n",
                    "git",
                    "-s",
                    str(home / "tag.sig"),
                ],
                capture_output=True,
                input=payload,
                env=dict(self._git.environment),
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise GitError(Why.COMMAND_INCOMPLETE, "ssh-keygen") from None
        if done.returncode != 0:
            return False
        for line in done.stdout.decode("utf-8", errors="replace").splitlines():
            good = SSH_GOOD_SIGNATURE.fullmatch(line.strip())
            if good is not None and good.group("fingerprint") in allowed:
                return True
        return False

    def _pgp_good(self, home: Path, allowed: frozenset[str]) -> bool:
        """Say whether gpg finds a good signature by an allowed key, from its status lines."""
        gnupg = home / "gnupg"
        environment = {**self._git.environment, "GNUPGHOME": str(gnupg)}
        done = run_command(
            [
                str(self._tools.gpg),
                "--batch",
                "--no-tty",
                "--homedir",
                str(gnupg),
                "--status-fd",
                "1",
                "--verify",
                str(home / "tag.sig"),
                str(home / "tag.payload"),
            ],
            environment,
        )
        words: set[str] = set()
        fingerprints: set[str] = set()
        for line in done.stdout.split("\n"):
            fields = line.split()
            if len(fields) < 2 or fields[0] != "[GNUPG:]":
                continue
            words.add(fields[1])
            if fields[1] == "VALIDSIG" and len(fields) >= 3:
                fingerprints.add(fields[2])
                fingerprints.add(fields[-1])
        return (
            done.returncode == 0
            and {"GOODSIG", "VALIDSIG"} <= words
            and not words & GPG_BAD_STATUS
            and any(item in allowed for item in fingerprints)
        )


class Workspace:
    """The program's private state: cache, work directories, floor, lock and the current link."""

    def __init__(self, state_dir: Path) -> None:
        """Name the paths under the state directory."""
        self.root = state_dir
        self.last_good = state_dir / LAST_GOOD_NAME
        self.present = state_dir / PRESENT_NAME
        self.returned_from = state_dir / RETURNED_FROM_NAME
        self.repo = state_dir / "repo.git"
        self.work = state_dir / "work"
        self.scratch = state_dir / "tmp"
        self.home = state_dir / "home"
        self.lock = state_dir / "lock"
        self.floor = state_dir / FLOOR_NAME
        self.current = state_dir / CURRENT_NAME
        self.spool = state_dir / SPOOL_NAME
        self.quarantine = state_dir / QUARANTINE_NAME

    def prepare(self) -> None:
        """Create the private directories, or check the existing ones."""
        for directory in (self.root, self.repo, self.work, self.scratch, self.home):
            ensure_private_dir(directory)
        write_private_file(self.home / ANSIBLE_CONFIG_NAME, "")

    def prepare_bundle(self) -> None:
        """Create the two directories only a host that takes bundles uses, or check them."""
        for directory in (self.spool, self.quarantine):
            ensure_private_dir(directory)

    def sweep(self) -> None:
        """Remove work directories and scratch left by a run that died (called under the lock)."""
        keep = self.current.resolve() if self.current.is_symlink() else None
        for stale in self.work.iterdir():
            if stale != keep:
                shutil.rmtree(stale, ignore_errors=True)
        for stale in self.scratch.iterdir():
            shutil.rmtree(stale, ignore_errors=True)
        # A record write that was killed between its temporary file and its rename leaves a
        # ``.new`` file. Only this program, under this lock, writes them, so any is stale.
        for leftover in self.root.iterdir():
            if STALE_RECORD_TEMP.fullmatch(leftover.name) and leftover.is_file():
                leftover.unlink(missing_ok=True)

    def current_commit(self) -> str | None:
        """Return the commit the ``current`` link's checkout was made from, or None.

        The name of the directory is the commit and a random suffix, made by this program inside
        the work directory. A link that points anywhere else, or at another name, is no release.
        """
        try:
            target = Path(os.readlink(self.current))
        except OSError:
            return None
        match = CHECKOUT_NAME.fullmatch(target.name)
        if match is None or target.parent != self.work:
            return None
        return match["commit"]

    def drop_last_good(self) -> None:
        """Remove the last-good record, so a return is refused rather than going further back.

        Raises:
            OSError: The record exists and cannot be removed.
        """
        self.last_good.unlink(missing_ok=True)

    def sweep_bundle(self, oldest: float) -> None:
        """Remove quarantines and old uploads that a run which died left (called under the lock).

        Every quarantine is removed: only the run holding the lock makes one. A spool file is
        removed only when it is older than ``oldest`` seconds, because another request may be
        part-way through uploading one while this run holds the lock, and the sweep of the
        scratch directory must not reach it.
        """
        for stale in self.quarantine.iterdir():
            shutil.rmtree(stale, ignore_errors=True)
        self.sweep_spool(oldest)

    def sweep_spool(self, oldest: float) -> None:
        """Remove spool files older than ``oldest`` seconds (safe without the lock).

        A young file may be an upload under way, so it is left. This runs before the spool's
        bound is checked, so uploads that a killed run left cannot fill the spool for good.
        """
        cutoff = time.time() - oldest
        for upload in self.spool.iterdir():
            with contextlib.suppress(FileNotFoundError):
                if upload.lstat().st_mtime < cutoff:
                    upload.unlink()

    def last_applied(self) -> str | None:
        """Return the commit last applied here, or None on a host that has none.

        Raises:
            StateError: the record does not hold exactly one commit id.
        """
        try:
            text = self.floor.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        recorded = text.strip()
        if COMMIT_PATTERN.fullmatch(recorded) is None:
            raise StateError(Why.FLOOR_DAMAGED)
        return recorded

    def record_applied(self, commit: str) -> None:
        """Record that an apply of this commit has started."""
        write_private_file(self.floor, f"{commit}\n")

    def new_checkout(self, git: Git, commit: str) -> Path:
        """Check out exactly this commit into a fresh directory and return it.

        The files are written with ``checkout-index`` from a private index, so the
        directory holds the commit's files and no ``.git`` of its own. On any
        failure the half-made directory is removed.

        Raises:
            GitError: git cannot check the commit out.
        """
        directory = Path(tempfile.mkdtemp(prefix=f"{commit}.", dir=self.work))
        try:
            with tempfile.TemporaryDirectory(dir=self.scratch, prefix="index-") as index_dir:
                index = {"GIT_INDEX_FILE": str(Path(index_dir) / "index")}
                git.output("read-tree", commit, extra_environment=index)
                git.output(
                    "checkout-index",
                    "--all",
                    extra_environment={**index, "GIT_WORK_TREE": str(directory)},
                )
        except GitError:
            shutil.rmtree(directory, ignore_errors=True)
            raise
        return directory

    def is_current(self, directory: Path) -> bool:
        """Say whether ``directory`` is what the ``current`` link points at."""
        return self.current.is_symlink() and self.current.resolve() == directory.resolve()

    def promote(self, directory: Path) -> None:
        """Make ``directory`` the current checkout and remove the one it replaces."""
        previous = self.current.resolve() if self.current.is_symlink() else None
        link = self.root / (CURRENT_NAME + ".new")
        link.unlink(missing_ok=True)
        link.symlink_to(directory)
        link.replace(self.current)
        if previous is not None and previous != directory and previous.parent == self.work:
            shutil.rmtree(previous, ignore_errors=True)


def describe(verdict: Verdict, mode: str, commit: str, playbook: str, step: str = "-") -> str:
    """Return the fields the log line and the summary share.

    Every value is a word this program made or a validated commit and path;
    nothing the caller typed is copied, so a line cannot be forged. A step id is
    shown only after it has been found on the root-owned allow-list, and then it is
    the allow-list's own text. The ``step`` field is added for ``mode=step`` and for no
    other mode, so the line of an apply and of a check is byte for byte what it was
    before steps existed, which the workflow that reads it still expects. A refusal
    prints ``changed=0`` (it ran no playbook); every other outcome with no recap keeps
    ``changed=-``. Only the refusal's count differs from the line before this change.
    """
    if verdict.changed is None and verdict.exit_code is Exit.REFUSED:
        # A refusal ran no playbook, so it changed nothing: a digit, so a reader whose pattern
        # needs a digit (the push judge's) can read the line. Other outcomes keep the dash.
        changed = "0"
    else:
        changed = "-" if verdict.changed is None else str(verdict.changed)
    fields = (
        f"verdict={verdict.name} exit={int(verdict.exit_code)} reason={verdict.reason} "
        f"mode={mode} commit={commit} playbook={playbook} changed={changed}"
    )
    return f"{fields} step={step}" if mode == Mode.STEP.value else fields


@dataclasses.dataclass(frozen=True)
class Entry:
    """What one run writes to the log."""

    verdict: Verdict
    mode: str
    commit: str
    playbook: str
    started: datetime
    finished: datetime
    step: str = "-"
    # A fixed word for the log line only (never the summary a workflow matches), such as
    # ``last-good=not-recorded``. Empty adds nothing.
    note: str = ""


class Journal:
    """The root-owned log: one line per run, and the playbook output of each run."""

    def __init__(self, log_dir: Path, keep_runs: int) -> None:
        """Remember where the log is and how many run outputs to keep."""
        self._dir = log_dir
        self._runs = log_dir / "runs"
        self._keep = keep_runs

    def prepare(self) -> None:
        """Create the log directories, or check the existing ones."""
        ensure_private_dir(self._dir)
        ensure_private_dir(self._runs)

    def run_log_path(self, moment: datetime, mode: Mode, commit: str) -> Path:
        """Return the path for one run's playbook output."""
        return self._runs / f"{moment.strftime('%Y%m%dT%H%M%S%fZ')}-{mode.value}-{commit[:12]}.log"

    def prune(self) -> None:
        """Keep the newest ``keep_runs`` run outputs and remove the rest."""
        names = sorted(path for path in self._runs.iterdir() if path.suffix == ".log")
        for old in names[: max(0, len(names) - self._keep)]:
            old.unlink(missing_ok=True)

    def record(self, entry: Entry) -> str:
        """Append one line to the log and return it.

        Every value is a word this program made or a validated commit and path;
        nothing the caller typed is copied, so a line cannot be forged.
        """
        fields = describe(entry.verdict, entry.mode, entry.commit, entry.playbook, entry.step)
        line = f"{fields} started={stamp(entry.started)} finished={stamp(entry.finished)}"
        if entry.note:
            line = f"{line} {entry.note}"
        self.append(line)
        return line

    def append(self, line: str) -> None:
        """Append one line to the log, which only this program writes, and never through a link."""
        descriptor = os.open(
            self._dir / "pull-trigger.log",
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")


@dataclasses.dataclass(frozen=True)
class PlaybookResult:
    """How a playbook run ended."""

    returncode: int
    timed_out: bool
    interrupted: bool


class PlaybookRunner:
    """Runs ansible-playbook against this host only and relays its output to the caller."""

    def __init__(
        self, ansible_playbook: Path, home: Path, caller: BinaryIO, stop: threading.Event
    ) -> None:
        """Remember the program, a private HOME, where the output goes and the stop signal."""
        self._program = ansible_playbook
        self._home = home
        self._caller = caller
        self._stop = stop
        self._caller_gone = False

    def run(
        self,
        checkout: Path,
        playbook: str,
        mode: Mode,
        log_path: Path,
        timeout: int,
        step: Step | None = None,
    ) -> PlaybookResult:
        """Run the playbook in the checkout and wait for it, killing it at the limit.

        Output goes to ``log_path`` (mode 0600) and is relayed as it appears. A caller
        that disconnects does not stop the run. For a step, the program adds ``--tags``
        and one variable from the validated step id; nothing else from the request
        reaches ansible.

        Returns:
            How the run ended.
        """
        argv = [str(self._program), "-i", "localhost,", "--connection", "local"]
        if mode is Mode.CHECK:
            argv += ["--check", "--diff"]
        if step is not None:
            argv += ["--tags", step.tag, "-e", f"{STEP_VARIABLE}={step.step_id}"]
        argv.append(str(checkout / playbook))
        environment = {
            "PATH": SEARCH_PATH,
            "HOME": str(self._home),
            "LC_ALL": "C.UTF-8",
            "TZ": "UTC",
            "ANSIBLE_CONFIG": str(self._home / ANSIBLE_CONFIG_NAME),
            "ANSIBLE_NOCOLOR": "1",
            "ANSIBLE_FORCE_COLOR": "0",
            "ANSIBLE_RETRY_FILES_ENABLED": "0",
            "PYTHONUNBUFFERED": "1",
        }
        descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            # The program and the playbook path come from the root-owned
            # configuration and this program's own checkout. No shell is used.
            process = subprocess.Popen(  # noqa: S603
                argv,
                cwd=checkout / ANSIBLE_DIRECTORY,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=descriptor,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            os.close(descriptor)
        with log_path.open("rb") as reader:
            return self._wait(process, reader, timeout)

    def _wait(
        self, process: subprocess.Popen[bytes], reader: BinaryIO, timeout: int
    ) -> PlaybookResult:
        """Relay output until the process ends, the time runs out or a stop is requested."""
        deadline = time.monotonic() + timeout
        timed_out = interrupted = False
        while True:
            try:
                returncode = process.wait(timeout=POLL_SECONDS)
            except subprocess.TimeoutExpired:
                self._relay(reader)
                timed_out = timed_out or time.monotonic() > deadline
                interrupted = interrupted or self._stop.is_set()
                if timed_out or interrupted:
                    returncode = self._terminate(process)
                else:
                    continue
            self._relay(reader)
            return PlaybookResult(returncode, timed_out, interrupted)

    def _relay(self, reader: BinaryIO) -> None:
        """Copy any new output to the caller; a caller that has gone is ignored."""
        chunk = reader.read()
        if chunk and not self._caller_gone:
            try:
                self._caller.write(chunk)
                self._caller.flush()
            except OSError:
                self._caller_gone = True

    @staticmethod
    def _terminate(process: subprocess.Popen[bytes]) -> int:
        """Stop the playbook's process group: TERM, then KILL after a grace period."""
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGTERM)
        try:
            return process.wait(timeout=TERMINATE_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            return process.wait()


def changed_count(log_path: Path) -> int | None:
    """Return the changed total from the play recap at the end of a run's output.

    Args:
        log_path: The run's output file.

    Returns:
        The total across hosts, or None if no recap line is present.
    """
    with log_path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        handle.seek(max(0, handle.tell() - RECAP_TAIL_BYTES))
        tail = handle.read().decode("utf-8", errors="replace")
    lines = list(RECAP_LINE.finditer(tail))
    if not lines:
        return None
    return sum(int(line["changed"]) for line in lines)


@dataclasses.dataclass(frozen=True)
class HealthAnswer:
    """What the health report writes down for one run: a word, a count, and a reason for none."""

    word: str
    count: int = 0
    reason: str = ""

    def line(self, commit: str) -> str:
        """Return the one line the log holds for the answer."""
        fields = f"health-report={self.word} count={self.count} commit={commit}"
        return f"{fields} reason={self.reason}" if self.word == "none" else fields


def none_answer(reason: str) -> HealthAnswer:
    """Return the answer that says no health answer was obtained, and why."""
    return HealthAnswer("none", 0, reason)


def read_health_answer(returncode: int, output: bytes) -> HealthAnswer:
    """Turn the gate's standard output and status into an answer; anything unclear is ``none``.

    The answer must be exactly one line of the gate's shape, and its status must be the one the
    gate gives for that word. Nothing else is believed.
    """
    try:
        text = output.decode("ascii")
    except UnicodeDecodeError:
        return none_answer("unreadable")
    match = HEALTH_ANSWER.fullmatch(text)
    if match is None:
        return none_answer("unreadable")
    word = match["word"]
    if returncode != HEALTH_EXIT[word]:
        return none_answer("crash")
    return HealthAnswer(word, int(match["count"]))


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    """Kill the gate's process group at once, and reap its leader.

    A group the leader has left still holds whatever it started; a group already gone is no error.
    """
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def _stop_gate(process: subprocess.Popen[bytes]) -> None:
    """Stop the gate's group: TERM to all of it, the leader given the grace, then KILL to the group.

    A process that left the group for a session of its own is out of reach of both signals.
    """
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=TERMINATE_GRACE_SECONDS)
    _kill_group(process)


def _inside(root: Path, path: Path) -> Path | None:
    """Return the resolved path if it is a regular file inside the resolved checkout, else None.

    A link anywhere on the way is followed to see where it goes; a target outside the checkout is
    refused, and so is anything that is not a regular file.
    """
    try:
        resolved = path.resolve(strict=True)
        base = root.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not resolved.is_relative_to(base) or not resolved.is_file():
        return None
    return resolved


def _read_gate_output(
    process: subprocess.Popen[bytes], stop: threading.Event, deadline: float
) -> tuple[bytes, str]:
    """Read the gate's standard output, at most HEALTH_ANSWER_LIMIT bytes, until the gate has ended.

    Returns the bytes read and why the read ended: ``""`` when the gate has exited (its output is
    all read), ``limit`` when it wrote more than the answer may be, ``timeout`` or ``interrupted``.
    The gate's exit ends the read, not the end of the pipe, so a grandchild that keeps the pipe
    open does not hold the answer. The stop and the deadline are looked at every poll.
    """
    buffer = bytearray()
    if process.stdout is None:
        return bytes(buffer), ""
    descriptor = process.stdout.fileno()
    eof = False
    with selectors.DefaultSelector() as selector:
        selector.register(descriptor, selectors.EVENT_READ)
        while True:
            if stop.is_set():
                return bytes(buffer), "interrupted"
            if time.monotonic() >= deadline:
                return bytes(buffer), "timeout"
            exited = process.poll() is not None
            if not eof and selector.select(0 if exited else HEALTH_POLL_SECONDS):
                chunk = os.read(descriptor, HEALTH_ANSWER_LIMIT - len(buffer))
                if not chunk:
                    eof = True
                buffer += chunk
                if len(buffer) >= HEALTH_ANSWER_LIMIT:
                    return bytes(buffer), "limit"
            elif exited:
                return bytes(buffer), ""
            elif eof:
                stop.wait(HEALTH_POLL_SECONDS)


def run_health_gate(
    checkout: Path,
    playbook: str,
    commit: str,
    state_dir: Path,
    timeout: int,
    stop: threading.Event | None = None,
) -> HealthAnswer:
    """Ask the gate of the checkout just applied, and return its answer.

    The gate is the one in the checkout (never a copy from elsewhere), resolved inside the checkout
    with its list and explained file, and run as an argument list with the host's own Python in
    isolated mode, in its own process group, with a clean environment and no standard input, and
    its standard error discarded. Its answer is read to a fixed size. It is stopped at ``timeout``
    or when ``stop`` is set, and killed at once if it writes more than an answer may be.

    Only the health report is caught here: any fault in it, of any class, is a ``none`` answer
    with the reason ``fault``, and no fault reaches the caller.
    """
    try:
        return _ask_gate(checkout, playbook, commit, state_dir, timeout, stop or threading.Event())
    except Exception:  # noqa: BLE001 - nothing the report does may change a verdict
        return none_answer("fault")


def _ask_gate(
    checkout: Path,
    playbook: str,
    commit: str,
    state_dir: Path,
    timeout: int,
    stop: threading.Event,
) -> HealthAnswer:
    """The health report itself; see run_health_gate."""
    gate = _inside(checkout, checkout / HEALTH_GATE_PATH)
    if gate is None:
        return none_answer("no-gate")
    host = PurePosixPath(playbook).stem
    if HEALTH_HOST_NAME.fullmatch(host) is None:
        return none_answer("no-list")
    manifest = _inside(checkout, checkout / HEALTH_LIST_DIR / f"{host}.json")
    explained = _inside(checkout, checkout / HEALTH_LIST_DIR / EXPLAINED_NAME)
    if manifest is None or explained is None:
        return none_answer("no-list")
    try:
        ensure_private_dir(state_dir)
        process = subprocess.Popen(  # noqa: S603 - constants, and paths this program resolved
            [
                sys.executable,
                "-I",
                str(gate),
                "--mode",
                "apply",
                "--commit",
                commit,
                "--manifest",
                str(manifest),
                "--state-dir",
                str(state_dir),
            ],
            cwd=checkout,
            env={"PATH": SEARCH_PATH, "LC_ALL": "C.UTF-8", "TZ": "UTC"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, StateError):
        return none_answer("crash")
    try:
        output, why = _read_gate_output(process, stop, time.monotonic() + timeout)
        if why == "":
            _kill_group(process)
            return read_health_answer(process.returncode, output)
        if why == "limit":
            return none_answer("unreadable")
        _stop_gate(process)
        return none_answer(why)
    finally:
        # Any fault after the start, or any normal end: the group is gone and the leader reaped.
        _kill_group(process)


def require_playbook_in_checkout(checkout: Path, playbook: str) -> None:
    """Refuse a playbook that is reached through a link, or that is not a file inside the checkout.

    Independent of the ``ls-tree`` test on the commit: it looks at the disk. The
    root is the checkout this program made, resolved once, so a link in the
    commit cannot move it. No part of the path may be a link, and the resolved
    playbook must lie under ``ansible/playbooks`` of that root.

    Raises:
        PlaybookNotAllowedError: a part of the path is a link, or the file is outside.
    """
    root = checkout.resolve()
    walked = root
    for part in PurePosixPath(playbook).parts:
        walked = walked / part
        if walked.is_symlink():
            raise PlaybookNotAllowedError(Why.PLAYBOOK_LINKED, part)
    resolved = (root / playbook).resolve()
    if not resolved.is_file() or not resolved.is_relative_to(root.joinpath(*PLAYBOOK_PREFIX)):
        raise PlaybookNotAllowedError(Why.PLAYBOOK_ESCAPES)


def mysql_verifier_text(raw: bytes) -> str | None:
    """Return the check value when the whole file is one check value and one line end, or None."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    body = text[:-1] if text.endswith("\n") else text
    if LOOK_MYSQL_VERIFIER_SHAPE.fullmatch(body) is None:
        return None
    return body


def certificate_body(raw: bytes) -> str | None:
    """Return the base64 body of a file that is exactly one certificate block, or None.

    The whole file must match the block's shape, so a second block, a private key, or any text
    beside the block refuses it. The body must decode as base64 and as a DER sequence.
    """
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    found = LOOK_CERTIFICATE_FILE.fullmatch(text)
    if found is None:
        return None
    body = found.group("body").replace("\n", "")
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError:
        return None
    if not der or der[0] != 0x30:
        return None
    return body


class Looker:
    """Looks at this host for the facts a declaration names, and only reads.

    Every result is a digest, a status number or a word from a closed list; a fact that cannot
    be read gives a word, never the error. Nothing is written, started, restarted or changed: a
    file is opened for reading, ``systemctl is-active`` is asked, and one GET goes to the
    loopback address. The look has a time of its own, and a stop request ends it.
    """

    def __init__(
        self,
        tools: Tools,
        stop: threading.Event,
        roots: Sequence[str] = LOOK_FILE_ROOTS,
        total_seconds: float = LOOK_TOTAL_SECONDS,
    ) -> None:
        """Remember the programs, the stop signal, the readable roots and the time allowed."""
        self._tools = tools
        self._stop = stop
        self._roots = tuple(roots)
        self._deadline = time.monotonic() + total_seconds

    def lines(self, declaration: LookDeclaration, playbook: str) -> list[str]:
        """Return the lines to print: one for each fact of this playbook, a refusal each, a summary.

        Facts for another playbook are not looked at here; they were still checked, so every host
        refuses the same entries.
        """
        here = [fact for fact in declaration.facts if fact.playbook == playbook]
        lines = [
            f"look-refused entry={item.entry} reason={item.why.value}"
            for item in declaration.refusals
        ]
        for fact in here:
            lines.append(self._line(fact))
        lines.append(
            f"look-summary declared={declaration.declared} here={len(here)} "
            f"refused={len(declaration.refusals)} file={declaration.file}"
        )
        return lines

    def _line(self, fact: LookFact) -> str:
        """Return the line of one fact, or a refusal if the line is not of the one shape."""
        if self._stop.is_set() or time.monotonic() > self._deadline:
            result = "skipped-time"
        else:
            result = self.result(fact)
        line = f"look issue={fact.issue} name={fact.name} kind={fact.kind.value} result={result}"
        if LOOK_LINE.fullmatch(line) is None:
            return f"look-refused entry=0 reason={LookWhy.LINE_SHAPE.value}"
        return line

    def result(self, fact: LookFact) -> str:
        """Look at one fact and return its result word."""
        if fact.kind is LookKind.FILE_SHA256:
            return self._file_digest(fact.path)
        if fact.kind is LookKind.UNIT_ACTIVE:
            return self._unit_state(fact.unit)
        if fact.kind is LookKind.SSH_PUBLIC_KEY:
            return self._ssh_public_key(fact.path)
        if fact.kind is LookKind.UPTIME_90D:
            return self._uptime_90d(fact.path)
        if fact.kind is LookKind.UPTIME_COVERAGE:
            return self._uptime_coverage(fact.path)
        if fact.kind is LookKind.MYSQL_VERIFIER:
            return self._mysql_verifier(fact.path)
        if fact.kind is LookKind.X509_CERTIFICATE:
            return self._x509_certificate(fact.path)
        return self._http_status(fact)

    @staticmethod
    def _read_exact_file(path: str, allowed: frozenset[str], limit: int) -> bytes | str:
        """Read one exact file, opened without following a link, or return the word why not."""
        if path not in allowed:
            return LookWhy.PATH_NOT_ALLOWED.value
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unreadable"
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return "not-regular"
            raw = _read_at_most(descriptor, limit)
        except OSError:
            return "unreadable"
        finally:
            os.close(descriptor)
        if len(raw) > limit:
            return "too-large"
        return raw

    @staticmethod
    def _mysql_verifier(path: str) -> str:
        """Return the database login's check value, or a word why the file is not one."""
        raw = Looker._read_exact_file(path, LOOK_MYSQL_VERIFIER_PATHS, LOOK_MAX_VERIFIER_BYTES)
        if isinstance(raw, str):
            return raw
        return mysql_verifier_text(raw) or "not-verifier"

    @staticmethod
    def _x509_certificate(path: str) -> str:
        """Return the base64 body of the one certificate in the file, or a word why not."""
        raw = Looker._read_exact_file(path, LOOK_X509_CERTIFICATE_PATHS, LOOK_MAX_CERTIFICATE_BYTES)
        if isinstance(raw, str):
            return raw
        return certificate_body(raw) or "not-certificate"

    @staticmethod
    def _read_uptime_report(path: str) -> tuple[str, list[_CountedEndpoint]] | str:
        """Read the one exact report and count each endpoint's samples.

        Return the report's time and the endpoints sorted by key, or the word that refuses it.
        Every endpoint's count must agree with the report's samples, successes, and expected
        samples, and with its percentage.
        """
        if path != LOOK_UPTIME_REPORT_PATH:
            return LookWhy.PATH_NOT_ALLOWED.value
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unreadable"
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                return "not-regular"
            if info.st_size > LOOK_MAX_REPORT_BYTES:
                return "too-large"
            raw = os.read(descriptor, LOOK_MAX_REPORT_BYTES + 1)
        except OSError:
            return "unreadable"
        finally:
            os.close(descriptor)
        if len(raw) > LOOK_MAX_REPORT_BYTES:
            return "too-large"
        try:
            report = json.loads(raw.decode("utf-8"), parse_constant=_refuse_constant)
        except (ValueError, RecursionError):
            return "not-report"
        if not isinstance(report, dict) or report.get("window_days") != LOOK_UPTIME_WINDOW_DAYS:
            return "not-report"
        generated = report.get("generated_at")
        endpoints = report.get("endpoints")
        if not isinstance(generated, str) or LOOK_UTC_TIME_RE.fullmatch(generated) is None:
            return "not-report"
        if not isinstance(endpoints, list):
            return "not-report"
        if len(endpoints) > LOOK_UPTIME_MAX_ENDPOINTS:
            return "not-report"
        generated_at = int(
            datetime.strptime(generated, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()
        )
        counted: dict[str, _CountedEndpoint] = {}
        for item in endpoints:
            if not isinstance(item, dict):
                return "not-report"
            key = item.get("endpoint_key")
            if not isinstance(key, str) or LOOK_REPORT_KEY_RE.fullmatch(key) is None:
                return "not-report"
            if key in counted:
                return "not-report"
            figure = item.get("uptime_percent")
            if isinstance(figure, bool) or not isinstance(figure, (int, float)):
                return "not-report"
            # A huge integer cannot become a float, so the range is checked before any float test;
            # a float must also be finite. The range test admits -0.0, which prints as 0.
            if isinstance(figure, float) and not math.isfinite(figure):
                return "not-report"
            if not 0 <= figure <= 100:
                return "not-report"
            found = _count_samples(key, generated_at)
            if found is None:
                return "not-counted"
            held, passed = found
            if held == 0 or held != item.get("samples") or passed != item.get("successes"):
                return "count-mismatch"
            if item.get("expected_samples") != LOOK_UPTIME_EXPECTED_SAMPLES:
                return "count-mismatch"
            if round(100 * passed / held, 4) != round(float(figure), 4):
                return "count-mismatch"
            counted[key] = _CountedEndpoint(key=key, figure=float(figure), held=held)
        return generated, [counted[key] for key in sorted(counted)]

    @staticmethod
    def _uptime_90d(path: str) -> str:
        """Return every endpoint's 90-day uptime as ``key=figure`` pairs and the report's time.

        Only each endpoint's key and percentage and the generated-at time are printed. Every other
        field is dropped, and a report that fails the shared checks gives its word.
        """
        counted = Looker._read_uptime_report(path)
        if isinstance(counted, str):
            return counted
        generated, endpoints = counted
        return " ".join([*(f"{item.key}={item.figure + 0.0:.4f}" for item in endpoints), generated])

    @staticmethod
    def _uptime_coverage(path: str) -> str:
        """Return each endpoint's counted samples over the expected count, and the report's time.

        The count is the look's own count of the sample file, already agreed with the report. A
        stretch with no sample lowers the first number and nothing else is printed.
        """
        counted = Looker._read_uptime_report(path)
        if isinstance(counted, str):
            return counted
        generated, endpoints = counted
        return " ".join(
            [
                *(f"{item.key}={item.held}/{LOOK_UPTIME_EXPECTED_SAMPLES}" for item in endpoints),
                generated,
            ]
        )

    @staticmethod
    def _ssh_public_key(path: str) -> str:
        """Return the key type and key of the first line of the public key file, or a word why not.

        The file is opened without following a link, and only its first line is read. The comment
        after the key is free text and is never printed.
        """
        if path not in LOOK_SSH_PUBLIC_KEY_PATHS:
            return LookWhy.PATH_NOT_ALLOWED.value
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unreadable"
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                return "not-regular"
            if info.st_size > LOOK_MAX_KEY_BYTES:
                return "too-large"
            raw = os.read(descriptor, LOOK_MAX_KEY_BYTES)
        except OSError:
            return "unreadable"
        finally:
            os.close(descriptor)
        try:
            fields = raw.decode("ascii").split("\n", 1)[0].split()
        except UnicodeDecodeError:
            return "not-ssh-key"
        if len(fields) < 2 or LOOK_SSH_KEY_TYPE_RE.fullmatch(fields[0]) is None:
            return "not-ssh-key"
        if re.fullmatch(LOOK_SSH_KEY_BLOB, fields[1]) is None:
            return "not-ssh-key"
        return f"{fields[0]} {fields[1]}"

    def _file_digest(self, path: str) -> str:
        """Return the SHA-256 of a regular file inside a root, or a word saying why not."""
        try:
            real = os.path.realpath(path)
        except (OSError, ValueError):
            return "unreadable"
        if not any(real.startswith(root) for root in self._roots) or not look_public_file(real):
            return "outside-root"
        try:
            descriptor = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unreadable"
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                return "not-regular"
            if info.st_size > LOOK_MAX_FILE_BYTES:
                return "too-large"
            if real in LOOK_DIGEST_SHAPES:
                # The one file whose digest needs a shape: the same bytes are judged and hashed.
                raw = _read_at_most(descriptor, LOOK_DIGEST_SHAPE_BYTES)
                if len(raw) > LOOK_DIGEST_SHAPE_BYTES or (
                    LOOK_DIGEST_SHAPES[real].fullmatch(raw.decode("latin-1")) is None
                ):
                    return LOOK_SHAPE_REFUSED
                return hashlib.sha256(raw).hexdigest()
            digest = hashlib.sha256()
            while chunk := os.read(descriptor, LOOK_READ_CHUNK):
                digest.update(chunk)
        except OSError:
            return "unreadable"
        finally:
            os.close(descriptor)
        return digest.hexdigest()

    def _unit_state(self, unit: str) -> str:
        """Return what ``systemctl is-active`` says of a unit, as one of a closed list of words."""
        argv = [str(self._tools.systemctl), "is-active", "--no-pager", "--", unit]
        try:
            done = run_command(argv, {"PATH": SEARCH_PATH, "LC_ALL": "C"}, LOOK_UNIT_SECONDS)
        except GitError:
            return "unknown"
        word = done.stdout.strip()
        return word if word in LOOK_UNIT_STATES else "unknown"

    @staticmethod
    def _http_status(fact: LookFact) -> str:
        """Return the status of one GET to the loopback address, or a word saying why not.

        Only the status is read: no body, no header, no redirect followed, and the connection is
        to the loopback address whatever name the entry gives for the ``Host`` header. A port the
        fact's service does not declare is refused here too, before any connection is made.
        """
        if fact.port not in LOOK_HTTP_PORTS.get(fact.name, frozenset()):
            return LookWhy.PORT_NOT_ALLOWED.value
        connection = http.client.HTTPConnection(LOOK_LOOPBACK, fact.port, timeout=LOOK_HTTP_SECONDS)
        try:
            connection.request(
                "GET",
                fact.url_path,
                headers={"Host": fact.host, "Connection": "close", "User-Agent": "pull-trigger"},
            )
            status = connection.getresponse().status
        except TimeoutError:
            return "timeout"
        except (OSError, http.client.HTTPException):
            return "unreachable"
        finally:
            connection.close()
        return f"{status:03d}" if 100 <= status <= 599 else "unreachable"  # noqa: PLR2004 - HTTP's range


def read_delivery(receiving: Receiving, deadline: float) -> tuple[Delivery | None, bytes]:
    """Take the delivery from the front of the stream, if one is there.

    Reading stops as soon as the bytes can no longer be the delivery's prefix, so a bundle
    alone is held back by no more than its first chunk.

    Returns:
        The delivery or None, and the bytes already read that belong to the bundle.

    Raises:
        BadBundleError: The stream starts a delivery that is not well formed, or stalls.
    """
    buffer = b""

    def more() -> bool:
        nonlocal buffer
        chunk = _read_before(receiving.descriptor, deadline)
        buffer += chunk
        return bool(chunk)

    while len(buffer) < len(DELIVERY_PREFIX) and DELIVERY_PREFIX.startswith(buffer):
        if not more():
            break
    if not buffer.startswith(DELIVERY_PREFIX):
        return None, buffer
    while b"\n" not in buffer and len(buffer) <= MAX_DELIVERY_HEADER and more():
        pass
    line, newline, buffer = buffer.partition(b"\n")
    header = DELIVERY_HEADER.fullmatch(line)
    if not newline or header is None:
        raise BadBundleError(Why.DELIVERY_SHAPE)
    name, length = header[1].decode("ascii"), int(header[2])
    if name not in DELIVERY_NAMES or length > MAX_DELIVERY_BYTES:
        raise BadBundleError(Why.DELIVERY_SHAPE)
    while len(buffer) <= length and more():
        pass
    value, rest = buffer[:length], buffer[length:]
    if len(value) != length or not rest.startswith(b"\n") or not DELIVERY_VALUE.fullmatch(value):
        raise BadBundleError(Why.DELIVERY_SHAPE)
    return Delivery(name, value), rest[1:]


def require_delivery_mode(delivery: Delivery | None, mode: Mode) -> None:
    """Refuse a delivery on any request but an apply, so a check key can place nothing.

    Raises:
        BadBundleError: A delivery came with another mode.
    """
    if delivery is not None and mode is not Mode.APPLY:
        raise BadBundleError(Why.DELIVERY_MODE)


@contextlib.contextmanager
def delivered(directory: Path, delivery: Delivery | None) -> Iterator[None]:
    """Hold the delivery as a root-only file in ``directory`` for the length of the block.

    Called under the host lock. What a killed run left is removed first, so a value is never
    taken from an earlier request, and the directory is removed on every way out.
    """
    shutil.rmtree(directory, ignore_errors=True)
    if delivery is None:
        yield
        return
    try:
        ensure_private_dir(directory)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(directory / delivery.name, flags, 0o600), "wb") as sink:
            sink.write(delivery.value)
        yield
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def spool_stream(spool_dir: Path, receiving: Receiving) -> tuple[Path, Delivery | None]:
    """Copy the descriptor to a new private file in ``spool_dir``.

    A delivery in front of the bundle is held in memory and never written to the file.

    The read is bounded in size and time: each wait is a ``select`` against one monotonic
    deadline for the whole upload, so a sender that stalls or trickles is given up on (a
    blocking read could not be cancelled). The file is removed if the read fails.

    Returns:
        The file's path, and the delivery or None.

    Raises:
        BadBundleError: More than the byte limit arrives, the deadline passes before the end of
            the stream, or the descriptor cannot be read.
        SpoolFullError: The spool holds as many files as it may, or this upload would take it
            past its byte bound.
    """
    deadline = time.monotonic() + receiving.deadline_seconds
    descriptor, name = tempfile.mkstemp(dir=spool_dir, prefix="in-", suffix=".bundle")
    path = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as sink:
            # Counted after the file exists, so two uploads that arrive together each see the
            # other and the bound holds; the worst case is that both are refused.
            _require_file_room(spool_dir, receiving.max_spool_files)
            delivery, head = read_delivery(receiving, deadline)
            _copy_bounded(receiving, deadline, sink, spool_dir, path, head)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path, delivery


def _require_file_room(spool_dir: Path, most: int) -> None:
    """Refuse when the spool, counting the new file, holds more than ``most`` files.

    Raises:
        SpoolFullError: There are too many.
    """
    if len(list(spool_dir.iterdir())) > most:
        raise SpoolFullError(Why.SPOOL_FULL_FILES)


def _others_bytes(spool_dir: Path, own: Path) -> int:
    """Return the bytes held by the spool files other than ``own``."""
    held = 0
    for entry in spool_dir.iterdir():
        if entry != own:
            with contextlib.suppress(FileNotFoundError):
                held += entry.lstat().st_size
    return held


def _copy_bounded(  # noqa: PLR0913 - the stream, its limits, its target and its first bytes
    receiving: Receiving,
    deadline: float,
    sink: BinaryIO,
    spool_dir: Path,
    own: Path,
    head: bytes,
) -> None:
    """Copy the descriptor to the sink until its end, within the limits and the deadline.

    Raises:
        BadBundleError: More than the limit arrives, or the deadline passes.
        SpoolFullError: With the other uploads, this one would pass the spool's byte bound.
    """
    total = 0
    chunk = head or _read_before(receiving.descriptor, deadline)
    while chunk:
        total += len(chunk)
        if total > receiving.max_bytes:
            raise BadBundleError(Why.BUNDLE_OVERSIZE)
        if total + _others_bytes(spool_dir, own) > receiving.max_spool_bytes:
            raise SpoolFullError(Why.SPOOL_FULL_BYTES)
        sink.write(chunk)
        sink.flush()
        chunk = _read_before(receiving.descriptor, deadline)


def _read_before(descriptor: int, deadline: float) -> bytes:
    """Read what is available on the descriptor, waiting no later than the monotonic deadline.

    Returns:
        Up to ``BUNDLE_READ_CHUNK`` bytes, or nothing at the end of the stream.

    Raises:
        BadBundleError: The deadline passes with nothing to read, or the descriptor is unusable.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise BadBundleError(Why.BUNDLE_STALLED)
    try:
        ready, _, _ = select.select([descriptor], [], [], remaining)
        if not ready:
            raise BadBundleError(Why.BUNDLE_STALLED)
        return os.read(descriptor, BUNDLE_READ_CHUNK)
    except (OSError, ValueError):
        raise BadBundleError(Why.BUNDLE_UNREADABLE) from None


def say(text: str) -> None:
    """Write a line to standard error, and go on if the caller has already gone.

    A caller that has closed its end of the connection must not stop the journal line from
    being written or the exit status from being returned.
    """
    with contextlib.suppress(OSError, ValueError):
        sys.stderr.write(text)


class Trigger:
    """One run from request to verdict."""

    def __init__(
        self,
        config: Config,
        tools: Tools,
        caller: BinaryIO,
        stop: threading.Event,
        clock: Clock = utc_now,
        receiving: Receiving | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        """Wire the pieces a run needs."""
        self._config = config
        self._tools = tools
        self._stop = stop
        self._caller = caller
        self._clock = clock
        self._monotonic = monotonic
        # When execute began, on the monotonic clock: the health report is late after a while.
        self._begun = monotonic()
        self._receiving = receiving or Receiving()
        self._workspace = Workspace(config.state_dir)
        self._journal = Journal(config.log_dir, config.keep_runs)
        self._step_label = "-"
        self._note = ""
        # Set when this run could not remove a last-good record it had to remove.
        self._last_good_stuck = False
        # The health report of this run, when one was asked for; written to the log after the run.
        self._health: HealthAnswer | None = None

    @property
    def playbook_label(self) -> str:
        """The playbook as the log and the summary name it: only a well-formed path."""
        return self._config.playbook if canonical_playbook(self._config.playbook) else "-"

    @property
    def step_label(self) -> str:
        """The step as the log and the summary name it.

        It is ``-`` until the request's step id has been found on the allow-list, and then it
        is the allow-list's own text, so nothing the caller typed can reach a line.
        """
        return self._step_label

    @property
    def takes_bundles(self) -> bool:
        """Say whether this host takes its commit from a bundle on standard input."""
        return self._config.source == SOURCE_BUNDLE

    def with_digit(self, verdict: Verdict) -> Verdict:
        """Return the verdict with a digit for ``changed`` if this host takes bundles.

        A host that takes bundles prints a digit on every outcome, 0 when nothing ran, because
        the workflow that reads its line needs a digit to match. Other hosts keep their ``-``.
        """
        if self.takes_bundles and verdict.changed is None:
            return dataclasses.replace(verdict, changed=0)
        return verdict

    def execute(self, mode: Mode, request: Request | BundleRequest | TriggerError) -> Verdict:
        """Run the request and record the outcome.

        Every failure ends as a verdict with a named reason: an expected one
        (a refusal, a git failure) and an unexpected one (a bug, a full disk)
        alike. Nothing the caller typed is copied into the log or the summary.

        Returns:
            The verdict.
        """
        started = self._clock()
        self._begun = self._monotonic()
        commit = request.commit if isinstance(request, (Request, BundleRequest)) else "-"
        try:
            self._workspace.prepare()
            self._journal.prepare()
            if isinstance(request, TriggerError):
                raise request
            if isinstance(request, BundleRequest):
                verdict = self._guarded_bundle(mode, request)
            else:
                verdict = self._guarded(mode, request)
        except TriggerError as error:
            verdict = Verdict(error.exit_code, error.reason)
            say(f"pull-trigger: {error.reason}: {error.detail}\n")
        except OSError as error:
            verdict = Verdict(Exit.ERROR, "io-error")
            say(f"pull-trigger: io-error: {error.strerror}\n")
        verdict = self.with_digit(verdict)
        try:
            self._journal.record(
                Entry(
                    verdict,
                    mode.value,
                    commit,
                    self.playbook_label,
                    started,
                    self._clock(),
                    self.step_label,
                    self._note,
                ),
            )
        except OSError as error:
            say(f"pull-trigger: the log could not be written: {error.strerror}\n")
        if self._health is not None:
            # Its own line, after the run's line. A fault in writing it, of any class, writes no
            # line and changes nothing else.
            with contextlib.suppress(Exception):
                self._journal.append(self._health.line(commit))
        return verdict

    def _guarded_bundle(self, mode: Mode, request: BundleRequest) -> Verdict:
        """Check the request against the key and the configuration, take the bundle, then run.

        Mode and playbook are checked before standard input is read (order: role README).

        Raises:
            ModeMismatchError: The request asks for a mode other than the key's.
            PlaybookNotAllowedError: The playbook is not the configured one, or not allowlisted.
            BadBundleError: The bundle cannot be received, or is not a good bundle.
        """
        if request.mode is not mode:
            raise ModeMismatchError(Why.MODE_MISMATCH)
        if (
            request.playbook != self._config.playbook
            or self._config.playbook not in self._config.playbooks
        ):
            raise PlaybookNotAllowedError(Why.PLAYBOOK_NOT_LISTED)
        self._workspace.prepare_bundle()
        self._workspace.sweep_spool(self._receiving.deadline_seconds + SPOOL_GRACE_SECONDS)
        spool, delivery = spool_stream(self._workspace.spool, self._receiving)
        try:
            require_delivery_mode(delivery, mode)
            with self._single_flight(spool):
                self._workspace.sweep()
                self._workspace.sweep_bundle(self._receiving.deadline_seconds + SPOOL_GRACE_SECONDS)
                with delivered(self._receiving.delivery_dir, delivery):
                    return self._admitted_bundle(mode, request.commit, spool, request.returnable)
        finally:
            spool.unlink(missing_ok=True)

    def _admitted_bundle(
        self, mode: Mode, commit: str, spool: Path, returnable: bool | None = None
    ) -> Verdict:
        """Admit the bundle into a quarantine, then verify and run as the pull route does.

        The commit must be an ancestor of the tip of main the bundle carries, then the signature
        is checked, then the floor; the role README gives the floor rules. A return is first
        compared with the host's own records (``_admit_by_record``), before the bundle is opened.

        Raises:
            BadBundleError: The bundle is refused by the quarantine.
            NotOnMainError: The bundle carries no tip of main, or the commit is not behind it.
            NoFloorError: The host has no floor.
            RollbackError: The commit does not equal or descend from the floor.
            PlaybookNotAllowedError: The playbook is not a regular file in the commit.
        """
        self._require_tools()
        leaving = self._admit_by_record(mode, commit)
        directory = Path(tempfile.mkdtemp(prefix="q-", dir=self._workspace.quarantine))
        try:
            git = Git(self._tools, directory, self._workspace.home, protocols="file")
            quarantine = Quarantine(git)
            quarantine.admit(spool, commit, release_tags=self._config.require_release_tag)
            quarantine.require_ancestor_of_main(commit)
            self._require_authority(git, quarantine, commit)
            floor = self._workspace.last_applied()
            if floor is None:
                raise NoFloorError(Why.FLOOR_ABSENT)
            if (
                MODE_RULES[mode].checks_floor
                and floor != commit
                and not (quarantine.has_commit(floor) and quarantine.is_ancestor(floor, commit))
            ):
                raise RollbackError(Why.COMMIT_OLDER)
            return self._checked_out_and_run(quarantine, mode, commit, None, returnable, leaving)
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    def _guarded(self, mode: Mode, request: Request) -> Verdict:
        """Check the playbook allowlist and the step, take the lock and run.

        The step checks run before the lock, so a refused step touches nothing.

        Raises:
            PlaybookNotAllowedError: the host's playbook is not on the allowlist.
            StepNotAllowedError: the step is not on the allow-list.
            ConfirmMismatchError: the confirmation word is not that step's word.
        """
        if self._config.playbook not in self._config.playbooks:
            raise PlaybookNotAllowedError(Why.PLAYBOOK_NOT_LISTED)
        step = self._admit_step(request)
        with self._single_flight():
            self._workspace.sweep()
            return self._admitted(mode, request.commit, step, request.returnable)

    def _single_flight(self, spool: Path | None = None) -> contextlib.AbstractContextManager[None]:
        """Take the host lock, waiting for it as long as the configuration allows.

        The first time the lock is found held, one line says so on standard error, so the log of
        a request that sits for minutes says why. A bundle's spool file is touched on every wait,
        so the sweep of the run that holds the lock, which removes spool files older than an
        upload can take, never removes the file of a request that is waiting.
        """
        announced = False

        def waiting() -> None:
            nonlocal announced
            if not announced:
                announced = True
                say("pull-trigger: waiting: another trigger holds the host lock\n")
            if spool is not None:
                with contextlib.suppress(OSError):
                    os.utime(spool)

        return single_flight(
            self._workspace.lock, self._config.lock_wait_seconds, self._stop, waiting
        )

    def _admit_step(self, request: Request) -> Step | None:
        """Return the allow-list entry the request names, or None for a request with no step.

        Raises:
            StepNotAllowedError: the step is not on the allow-list, which may be empty.
            ConfirmMismatchError: the confirmation word is not the one for that step.
        """
        if request.step is None:
            return None
        entry = next((item for item in self._config.steps if item.step_id == request.step), None)
        if entry is None:
            raise StepNotAllowedError(Why.STEP_NOT_LISTED)
        self._step_label = entry.step_id
        if request.word != entry.word:
            raise ConfirmMismatchError(Why.STEP_WORD_WRONG)
        return entry

    def _admitted(
        self, mode: Mode, commit: str, step: Step | None, returnable: bool | None = None
    ) -> Verdict:
        """Fetch, verify, check out and run, under the lock.

        The rollback floor is the same one a plain apply uses, for a step too: a step on a
        commit older than the floor is refused, and a step that has started raises the floor
        to its commit as an apply does (the README states what follows from that). A return is
        the one mode that skips the floor comparison, because it must equal the recorded last
        good instead (``_admit_by_record``, checked first, before anything is fetched).

        Raises:
            RollbackError: the commit is older than the last one applied here.
            PlaybookNotAllowedError: the playbook is not a regular file in the commit.
        """
        self._require_tools()
        leaving = self._admit_by_record(mode, commit)
        git = Git(self._tools, self._workspace.repo, self._workspace.home)
        cache = Cache(git, self._config.remote_url)
        cache.fetch_main(release_tags=self._config.require_release_tag)
        cache.require_ancestor_of_main(commit)
        floor = self._workspace.last_applied()
        if (
            MODE_RULES[mode].checks_floor
            and floor is not None
            and floor != commit
            and not cache.is_ancestor(floor, commit)
        ):
            raise RollbackError(Why.COMMIT_OLDER)
        self._require_authority(git, cache, commit)
        return self._checked_out_and_run(cache, mode, commit, step, returnable, leaving)

    def _admit_by_record(self, mode: Mode, commit: str) -> Present | None:
        """Judge the request against the host's own records, before anything is fetched.

        Both sources call this one method at the same point, so the return gate has one home.
        A return must equal the recorded last good and be of a returnable release; an apply or a
        step of the commit a return left is refused. Returns the present release a return leaves
        (None for every other mode).

        Raises:
            ReturnNotEnabledError: a return was asked of a host that does not take them.
            NoLastGoodError: a return was asked and there is no record of a last good release.
            ReturnNotLastGoodError: the commit is not the recorded last good release.
            NotReturnableError: the release now on the host was not applied as returnable.
            ReturnedFromError: the commit is the one a return left.
            StateError: a record that is read is not exactly what the program writes.
        """
        if mode is Mode.RETURN:
            return self._require_return_target(commit)
        if self._config.return_enabled and MODE_RULES[mode].raises_floor:
            self._require_not_returned_from(commit)
        return None

    def _require_return_target(self, commit: str) -> Present:
        """Require that a return names exactly the recorded last good, of a returnable release.

        Raises:
            ReturnNotEnabledError: this host's configuration does not enable returns.
            NoLastGoodError: there is no last-good record (never "no floor", never accept).
            ReturnNotLastGoodError: the commit is anything but the record, older or newer.
            NotReturnableError: there is no present-release record, it says not returnable, or
                it is not the release the floor names (a release was started since it was
                written, for example while this host did not enable returns).
            StateError: a record exists and is damaged.
        """
        if not self._config.return_enabled:
            raise ReturnNotEnabledError(Why.RETURN_NOT_ENABLED)
        good = read_commit_record(self._workspace.last_good)
        if good is None:
            raise NoLastGoodError(Why.LAST_GOOD_ABSENT)
        if commit != good:
            raise ReturnNotLastGoodError(Why.RETURN_NOT_LAST_GOOD)
        present = read_present(self._workspace.present)
        if present is None or not present.returnable:
            raise NotReturnableError(Why.NOT_RETURNABLE)
        # The floor is the one record every apply and step writes, with returns on or off, and
        # it is raised before the playbook runs. A record of the present release that does not
        # name the floor's commit was written before some later release was started, so it is
        # not the release now on the host. (``current`` cannot be the test: a return that
        # failed has already moved it, and that return may be asked for again.)
        if self._workspace.last_applied() != present.commit:
            raise NotReturnableError(Why.NOT_RETURNABLE)
        return present

    def _require_not_returned_from(self, commit: str) -> None:
        """Refuse an apply or step of the commit a return left, until another commit is applied.

        Raises:
            ReturnedFromError: the commit is the one the record names.
            StateError: the record exists and is damaged.
        """
        if read_commit_record(self._workspace.returned_from) == commit:
            raise ReturnedFromError(Why.RETURNED_FROM)

    def _require_authority(self, git: Git, repository: Repository, commit: str) -> None:
        """Require what makes this host run the commit: a commit signer, or a release tag.

        Both sources and every mode (apply, check, step) call this one method, before any playbook
        is chosen, so a mode added later is covered and never silently exempt. A host not told to
        require a release tag checks the commit's signature as before. A host that is told to
        requires an annotated tag that names the commit and is signed by a release key; it does not
        read the commit's own signature, so its trust does not rest on the hosting platform's key.

        Raises:
            ReleaseTagFloodError: more tags name the commit than ``MAX_RELEASE_CANDIDATES``.
            ReleaseTagMissingError: no tag that names the commit is signed by a release key.
        """
        if not self._config.require_release_tag:
            Verifier(git, repository, self._tools, self._config.signers).verify(
                commit, self._workspace.scratch
            )
            return
        candidates = repository.release_tags_naming(commit)
        if len(candidates) > MAX_RELEASE_CANDIDATES:
            raise ReleaseTagFloodError(Why.RELEASE_TAG_FLOOD)
        verifier = ReleaseVerifier(git, repository, self._tools, self._config.release_signers)
        if not any(
            verifier.signed_by_release_key(tag, self._workspace.scratch) for tag in candidates
        ):
            raise ReleaseTagMissingError(Why.RELEASE_TAG_ABSENT)

    def _checked_out_and_run(  # noqa: PLR0913 - what a run needs: where from, what, and what it leaves
        self,
        repository: Repository,
        mode: Mode,
        commit: str,
        step: Step | None,
        returnable: bool | None = None,
        leaving: Present | None = None,
    ) -> Verdict:
        """Check the commit out of its repository and run the playbook: the same for both sources.

        Raises:
            PlaybookNotAllowedError: the playbook is not a regular file in the commit.
        """
        if not repository.regular_file_in_commit(commit, self._config.playbook):
            raise PlaybookNotAllowedError(Why.PLAYBOOK_NOT_REGULAR)
        checkout = self._workspace.new_checkout(repository.git, commit)
        try:
            declaration = self._declared_look(repository, commit) if mode is Mode.CHECK else None
            return self._run(mode, commit, checkout, step, declaration, returnable, leaving)
        finally:
            # Only an apply that got as far as running keeps its checkout (as
            # ``current``); a check, a refusal and a failure before that leave nothing behind.
            if not self._workspace.is_current(checkout):
                shutil.rmtree(checkout, ignore_errors=True)

    @staticmethod
    def _declared_look(repository: Repository, commit: str) -> LookDeclaration | None:
        """Return what the commit's look file declares, or None when it has none.

        Nothing here can fail the run: a file that cannot be read is a refusal that the look
        prints, and the verdict and the exit status are what they would be without a look.
        """
        try:
            text = repository.look_text(commit)
            if text is None:
                return None
            if isinstance(text, LookWhy):
                return refused_look_file(text)
            return parse_look(text)
        except Exception:  # noqa: BLE001 - nothing the look does may change a verdict
            return refused_look_file(LookWhy.LOOK_FAULT)

    def _print_look(self, declaration: LookDeclaration) -> None:
        """Write the look lines to the caller after the playbook's output; a caller gone is fine."""
        try:
            looker = Looker(self._tools, self._stop)
            lines = looker.lines(declaration, self._config.playbook)
        except Exception:  # noqa: BLE001 - nothing the look does may change a verdict
            lines = [f"look-refused entry=0 reason={LookWhy.LOOK_FAULT.value}"]
        text = "".join(f"{line}\n" for line in lines)
        with contextlib.suppress(OSError, ValueError):
            self._caller.write(text.encode("ascii"))
            self._caller.flush()

    def _require_tools(self) -> None:
        """Check that every program this run will start is installed.

        Raises:
            ToolMissingError: git, ansible-playbook or a signer's verifier is missing.
        """
        needed = {self._tools.git, self._config.ansible_playbook}
        formats = {signer.key_format for signer in self._config.signers}
        if "openpgp" in formats:
            needed.update({self._tools.gpg, self._tools.gpgconf})
        if "ssh" in formats:
            needed.add(self._tools.ssh_keygen)
        for program in sorted(needed):
            if not (program.is_file() and os.access(program, os.X_OK)):
                raise ToolMissingError(Why.TOOL_MISSING, program.name)

    def _run(  # noqa: PLR0913 - what a run needs: the request, its checkout, and what it leaves
        self,
        mode: Mode,
        commit: str,
        checkout: Path,
        step: Step | None,
        declaration: LookDeclaration | None = None,
        returnable: bool | None = None,
        leaving: Present | None = None,
    ) -> Verdict:
        """Run the playbook in the checkout and turn its end into a verdict.

        A check run that has a look declaration prints the look after the playbook's own output,
        when the playbook ended by itself; the look never changes the verdict. What a mode does to
        the host's state is read from ``MODE_RULES``, never from "is it a check".

        Raises:
            PlaybookNotAllowedError: the playbook resolves outside ansible/playbooks.
        """
        require_playbook_in_checkout(checkout, self._config.playbook)
        if self._stop.is_set():
            return Verdict(Exit.FAILED, "interrupted")
        rules = MODE_RULES[mode]
        if rules.promotes:
            self._before_promotion(mode, commit, leaving)
            if rules.raises_floor:
                self._workspace.record_applied(commit)
            self._workspace.promote(checkout)
            self._after_promotion(mode, commit, returnable)
        started = self._clock()
        log_path = self._journal.run_log_path(started, mode, commit)
        runner = PlaybookRunner(
            self._config.ansible_playbook, self._workspace.home, self._caller, self._stop
        )
        result = runner.run(
            checkout, self._config.playbook, mode, log_path, self._config.timeout_seconds, step
        )
        self._journal.prune()
        if declaration is not None and not (result.timed_out or result.interrupted):
            self._print_look(declaration)
        verdict = self._verdict_of(result, mode, log_path)
        self._after_run(mode, commit, verdict)
        # After the records and the proven mark, and before the run's own log line. The program
        # holds the lock while the gate runs, so the checkout is not swept while it reads. A SIGKILL
        # during the gate loses the report, the run's log line and the summary line; the floor, the
        # proven mark and the return records are already written. A SIGTERM loses none of them.
        self._health = self._health_answer(mode, checkout, commit, verdict)
        return verdict

    def _health_answer(
        self, mode: Mode, checkout: Path, commit: str, verdict: Verdict
    ) -> HealthAnswer | None:
        """Ask the gate of the checkout, but only after an apply whose playbook ended with success.

        Never in check mode, never for a step or a return, never after a failure, a timeout or a
        stop. Not asked, and answered ``none`` with the reason ``late``, when more than
        HEALTH_LATE_SECONDS have passed since execute began. The answer is returned for the log
        only; the verdict is what it was before. Any fault here is ``none`` with the reason
        ``fault``, whatever its class.
        """
        try:
            if not self._config.health_report or mode is not Mode.APPLY:
                return None
            if verdict.exit_code not in (Exit.UNCHANGED, Exit.APPLIED):
                return None
            if self._monotonic() - self._begun > HEALTH_LATE_SECONDS:
                return none_answer("late")
            return run_health_gate(
                checkout,
                self._config.playbook,
                commit,
                self._workspace.root / HEALTH_STATE_NAME,
                self._config.health_timeout_seconds,
                self._stop,
            )
        except Exception:  # noqa: BLE001 - nothing the report does may change a verdict
            return none_answer("fault")

    @staticmethod
    def _verdict_of(result: PlaybookResult, mode: Mode, log_path: Path) -> Verdict:
        """Turn how the playbook ended into a verdict."""
        if result.timed_out:
            return Verdict(Exit.TIMED_OUT, "timed-out")
        if result.interrupted:
            return Verdict(Exit.FAILED, "interrupted")
        if result.returncode != 0:
            return Verdict(Exit.FAILED, "playbook-failed")
        changed = changed_count(log_path)
        if changed is None:
            return Verdict(Exit.FAILED, "no-recap")
        if changed == 0:
            return Verdict(Exit.UNCHANGED, "ok", 0)
        return Verdict(Exit.WOULD_CHANGE if mode is Mode.CHECK else Exit.APPLIED, "ok", changed)

    def _before_promotion(self, mode: Mode, commit: str, leaving: Present | None) -> None:
        """Do what the return route needs before the floor moves and the checkout is promoted.

        Nothing here runs on a host that does not enable returns. An apply captures the release
        now on the host as last good (or marks that it could not), and forgets the commit a
        return left; a step puts last good out of reach (a step changes data a return does not
        undo); a return records the commit it leaves, first, so that a return that fails half way
        still keeps that commit from being applied again.

        Raises:
            OSError: a return cannot record the commit it leaves, or a step cannot remove last
                good, so it does not start (before the floor moves).
        """
        if not self._config.return_enabled:
            return
        if mode is Mode.RETURN and leaving is not None:
            write_state_record(self._workspace.returned_from, f"{leaving.commit}\n")
        elif MODE_RULES[mode].starts_release:
            self._note = self._capture_last_good(commit)
            with contextlib.suppress(OSError):
                self._workspace.returned_from.unlink(missing_ok=True)
        elif mode is Mode.STEP:
            self._workspace.drop_last_good()

    def _after_promotion(self, mode: Mode, commit: str, returnable: bool | None) -> None:
        """Write the present-release record of a release that has just become ``current``.

        A fault here never stops the run: with no record the release is not returnable and is not
        proven, which only makes a later return refuse. A step is never returnable, and a repeat
        of the commit already present can lower its returnable flag and never raise it. A run
        that could not remove a stale last good writes its release as not returnable, so that
        no return can reach that stale record.
        """
        if not self._config.return_enabled or mode not in (Mode.APPLY, Mode.STEP):
            return
        flag = mode is Mode.APPLY and returnable is True and not self._last_good_stuck
        try:
            before = read_present(self._workspace.present)
            if mode is Mode.APPLY and before is not None and before.commit == commit:
                flag = flag and before.returnable
            write_state_record(self._workspace.present, Present(commit, flag, False).text())
        except (OSError, StateError):
            with contextlib.suppress(OSError):
                self._workspace.present.unlink(missing_ok=True)

    def _after_run(self, mode: Mode, commit: str, verdict: Verdict) -> None:
        """Record what a finished run proved.

        An apply that ends unchanged (its second pass came back clean) proves its release. A
        return that ended well leaves the host on a release that is no longer returnable from.
        A fault here never changes the verdict.
        """
        if not self._config.return_enabled:
            return
        ended = verdict.exit_code in (Exit.UNCHANGED, Exit.APPLIED)
        if MODE_RULES[mode].may_prove and verdict.exit_code is Exit.UNCHANGED:
            self._mark_proven(commit)
        if mode is Mode.RETURN and ended:
            self._mark_returned(commit)

    def _capture_last_good(self, commit: str) -> str:
        """At the start of an apply of a new commit, make the release now on the host last good.

        Only a release that proved itself (a second pass of it came back clean) and is not
        already last good is captured: its commit is written to the last-good record. A release
        that never proved itself leaves the older last good where it is. A fault anywhere does
        not stop the apply: the last-good record is removed so that a later return is refused
        rather than going two releases back, and the log line says so.

        Returns:
            Empty, or ``last-good=recorded`` or ``last-good=not-recorded`` for the log line.
        """
        workspace = self._workspace
        current = workspace.current_commit()
        if current is None or current == commit:
            return ""
        try:
            good = _record_or_none(read_commit_record, workspace.last_good)
            present = _record_or_none(read_present, workspace.present)
            if good == current:
                return ""
            known = present is not None and present.commit == current
            if known and present is not None and not present.proven:
                return ""
            self._remove_last_good_or_hold()
            if known:
                write_state_record(workspace.last_good, f"{current}\n")
                return LAST_GOOD_RECORDED
        except (OSError, StateError):
            self._remove_last_good_or_hold()
        say(f"pull-trigger: {LAST_GOOD_NOT_RECORDED}\n")
        return LAST_GOOD_NOT_RECORDED

    def _remove_last_good_or_hold(self) -> None:
        """Remove the last-good record; if that fails, hold every later return off.

        A record that cannot be removed stays, and could send a return two releases back. So
        this run writes its own release as not returnable (see ``_after_promotion``), which
        refuses a return until a later apply can remove the record.
        """
        try:
            self._workspace.drop_last_good()
        except OSError:
            self._last_good_stuck = True

    def _mark_proven(self, commit: str) -> None:
        """Mark the present release proven, if it is this commit and the floor still reads it."""
        try:
            present = read_present(self._workspace.present)
            if (
                present is not None
                and present.commit == commit
                and self._workspace.last_applied() == commit
            ):
                proven = dataclasses.replace(present, proven=True)
                write_state_record(self._workspace.present, proven.text())
        except (OSError, StateError):
            return

    def _mark_returned(self, commit: str) -> None:
        """After a return, the host is on its last good: not returnable from, already proven."""
        with contextlib.suppress(OSError):
            write_state_record(self._workspace.present, Present(commit, False, True).text())


def summary(
    verdict: Verdict,
    mode: str,
    commit: str,
    playbook: str,
    step: str = "-",
    prefix: str = PULL_SUMMARY_PREFIX,
) -> str:
    """Return the one line printed on stdout for the caller.

    The line of a host that takes bundles starts ``push-receiver`` where the pull route's
    starts ``pull-trigger``, so a reader can tell which route answered. The fields after it are
    the same ones.
    """
    return f"{prefix} {describe(verdict, mode, commit, playbook, step)}"


def write_summary(out: TextIO, line: str) -> None:
    """Print the summary line, and go on if the caller has already closed its end."""
    with contextlib.suppress(OSError, ValueError):
        out.write(line + "\n")
        out.flush()


def main(  # noqa: PLR0913 - the seams a test needs: tools, both outputs and the input
    argv: Sequence[str],
    environ: Mapping[str, str],
    stop: threading.Event,
    tools: Tools | None = None,
    stdout: TextIO | None = None,
    caller: BinaryIO | None = None,
    receiving: Receiving | None = None,
) -> int:
    """Run one request and return the exit status.

    Returns:
        An ``Exit`` value.
    """
    out = sys.stdout if stdout is None else stdout
    relay = sys.stderr.buffer if caller is None else caller
    try:
        arguments = parse_arguments(argv)
        config = load_config(arguments.config_path)
    except TriggerError as error:
        say(f"pull-trigger: {error.reason}: {error.detail}\n")
        write_summary(out, summary(Verdict(error.exit_code, error.reason), "-", "-", "-"))
        return int(error.exit_code)
    request: Request | BundleRequest | TriggerError
    try:
        if config.source == SOURCE_BUNDLE:
            request = resolve_bundle_request(arguments, environ)
        else:
            request = resolve_request(arguments, environ)
    except TriggerError as error:
        request = error
    trigger = Trigger(config, tools or Tools(), relay, stop, receiving=receiving)
    try:
        verdict = trigger.execute(arguments.mode, request)
    except Exception as error:  # noqa: BLE001 - nothing may leave as an unnamed status
        # Only the class name is printed: a message could carry text from a failed command.
        say(f"pull-trigger: internal-error: {type(error).__name__}\n")
        verdict = trigger.with_digit(Verdict(Exit.ERROR, "internal-error"))
    commit = request.commit if isinstance(request, (Request, BundleRequest)) else "-"
    prefix = BUNDLE_SUMMARY_PREFIX if trigger.takes_bundles else PULL_SUMMARY_PREFIX
    write_summary(
        out,
        summary(
            verdict,
            arguments.mode.value,
            commit,
            trigger.playbook_label,
            trigger.step_label,
            prefix,
        ),
    )
    return int(verdict.exit_code)


def run_as_program() -> int:
    """Run as the installed program: set the umask and the signal handlers, then ``main``.

    A dropped connection must not stop an apply half-way, so SIGHUP is ignored. A person's TERM
    or INT asks the playbook to stop and the stop is recorded. Python ignores SIGPIPE, so a
    caller that has closed its end shows up as an error on a write, which is dealt with where
    the write is made; standard output is then pointed at the null device so that the flush at
    interpreter exit does not turn a finished run into a failed one.
    """
    os.umask(0o022)
    stop = threading.Event()
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda _signal, _frame: stop.set())
    status = main(sys.argv[1:], os.environ, stop)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            with contextlib.suppress(OSError, ValueError):
                null = os.open(os.devnull, os.O_WRONLY)
                os.dup2(null, stream.fileno())
                os.close(null)
    return status


if __name__ == "__main__":
    sys.exit(run_as_program())

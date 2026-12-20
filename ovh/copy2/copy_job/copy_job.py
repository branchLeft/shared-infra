"""The copy-2 job: nightly copy of encrypted backups to OVHcloud London, the freshness check and the restore drill.

The job sends only files that are already encrypted (`.age` with the age header),
never deletes, records a sha256 with each copy, and reports every failure with a
non-zero exit. The writer credential needs put and list only; the drill credential
needs list and get only. Nothing here is scheduled: see README.md.

Credentials come from the environment and are never printed.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field

import pyrage
import pyrage.x25519 as x25519
from store import BotoStore, MemoryStore, Store, StoreError

ENCRYPTED_SUFFIX = ".age"
AGE_HEADER = b"age-encryption.org/v1\n"
SHA_META = "sha256"
FRESH_LIMIT = datetime.timedelta(hours=36)
DRILL_PREFIX = "drill/"


def sha256_hex(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def is_encrypted_backup(key: str, body: bytes) -> bool:
    """A backup file is an `.age` object whose bytes begin with the age header."""
    return key.endswith(ENCRYPTED_SUFFIX) and body.startswith(AGE_HEADER)


@dataclass
class CopyReport:
    copied: list[str] = field(default_factory=list)
    already_there: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.refused and not self.failed


def copy_new(source: Store, source_bucket: str, dest: Store, dest_bucket: str) -> CopyReport:
    """Copy each encrypted backup that copy two does not hold yet. Never deletes anything."""
    report = CopyReport()
    held = {info.key for info in dest.list_objects(dest_bucket)}
    for info in source.list_objects(source_bucket):
        if not info.key.endswith(ENCRYPTED_SUFFIX):
            report.skipped.append(info.key)
            continue
        if info.key in held:
            report.already_there.append(info.key)
            continue
        body, _ = source.get_object(source_bucket, info.key)
        if not is_encrypted_backup(info.key, body):
            report.refused.append(info.key)
            continue
        try:
            dest.put_object(dest_bucket, info.key, body, {SHA_META: sha256_hex(body)})
        except StoreError as exc:
            report.failed[info.key] = str(exc)
        else:
            report.copied.append(info.key)
    return report


def _newest(dest: Store, bucket: str) -> tuple[str, datetime.datetime] | None:
    backups = [
        i
        for i in dest.list_objects(bucket)
        if i.key.endswith(ENCRYPTED_SUFFIX) and not i.key.startswith(DRILL_PREFIX)
    ]
    if not backups:
        return None
    newest = max(backups, key=lambda i: i.last_modified)
    return newest.key, newest.last_modified


def freshness(
    dest: Store, bucket: str, now: datetime.datetime, limit: datetime.timedelta = FRESH_LIMIT
) -> tuple[bool, str]:
    newest = _newest(dest, bucket)
    if newest is None:
        return False, "copy two holds no encrypted backup"
    key, modified = newest
    age = now - modified
    if age > limit:
        return False, f"newest copy {key} is {age} old; limit is {limit}"
    return True, f"newest copy {key} is {age} old"


@dataclass(frozen=True)
class DrillResult:
    ok: bool
    key: str | None
    detail: str


def new_drill_identity() -> x25519.Identity:
    """The drill's age identity. Its secret half lives on the restore host only; CI holds the public half."""
    return x25519.Identity.generate()


def canary_bytes(now: datetime.datetime) -> bytes:
    """Made-up records, one JSON object per line: the data the drill makes, encrypts and must get back."""
    records = [
        {"id": index, "title": f"made-up post {index}", "at": now.isoformat()}
        for index in range(1, 4)
    ]
    return "".join(json.dumps(record, sort_keys=True) + "\n" for record in records).encode("utf-8")


def drill_put(
    writer: Store,
    bucket: str,
    plaintext: bytes,
    recipient: x25519.Recipient,
    now: datetime.datetime,
) -> str:
    """Encrypt the canary to the drill key and copy it out to copy two. Returns the key written."""
    ciphertext = pyrage.encrypt(plaintext, [recipient])
    key = f"{DRILL_PREFIX}{now:%Y%m%dT%H%M%SZ}{ENCRYPTED_SUFFIX}"
    writer.put_object(bucket, key, ciphertext, {})
    return key


def drill_fetch(
    reader: Store,
    bucket: str,
    key: str,
    identity: x25519.Identity,
    original: bytes,
) -> DrillResult:
    """Fetch the drill file from copy two, decrypt it, load it and compare it with the original content."""
    try:
        ciphertext, _ = reader.get_object(bucket, key)
    except StoreError as exc:
        return DrillResult(False, key, f"could not fetch the copy: {exc}")
    try:
        plaintext = pyrage.decrypt(ciphertext, [identity])
    except pyrage.DecryptError as exc:
        return DrillResult(False, key, f"decrypt failed: {exc}")
    if plaintext != original:
        return DrillResult(False, key, "restored content differs from the original")
    try:
        loaded = [json.loads(line) for line in plaintext.decode("utf-8").splitlines()]
    except ValueError:
        return DrillResult(False, key, "restored content does not load as records")
    expected = [json.loads(line) for line in original.decode("utf-8").splitlines()]
    if loaded != expected:
        return DrillResult(False, key, "loaded records differ from the original")
    return DrillResult(True, key, f"restored {len(loaded)} records and matched the original")


def run_drill(
    writer: Store,
    reader: Store,
    bucket: str,
    recipient: x25519.Recipient,
    identity: x25519.Identity,
    now: datetime.datetime,
) -> DrillResult:
    original = canary_bytes(now)
    key = drill_put(writer, bucket, original, recipient, now)
    return drill_fetch(reader, bucket, key, identity, original)


def run_copy(source: Store, source_bucket: str, dest: Store, dest_bucket: str) -> int:
    try:
        report = copy_new(source, source_bucket, dest, dest_bucket)
    except StoreError as exc:
        print(f"copy: FAILED listing or reading: {exc}")
        return 1
    for key in report.copied:
        print(f"copy: wrote {key}")
    for key in report.refused:
        print(f"copy: REFUSED {key}: not an encrypted backup")
    for key, reason in report.failed.items():
        print(f"copy: FAILED {key}: {reason}")
    print(
        f"copy: {len(report.copied)} written, {len(report.already_there)} already held, "
        f"{len(report.skipped)} not backup files"
    )
    return 0 if report.ok else 1


def selftest(now: datetime.datetime) -> int:
    """The whole job on made-up data, in memory: copy, check, and the round-trip drill."""
    source = MemoryStore()
    dest = MemoryStore(clock=lambda: now)
    made_up = AGE_HEADER + b"made-up backup, not a tenant's data\n"
    source.objects[("source", "selftest-made-up.age")] = (made_up, {}, now)
    code = run_copy(source, "source", dest, "copy-two")
    fresh, detail = freshness(dest, "copy-two", now)
    print(f"check: {'PASS' if fresh else 'FAIL'}: {detail}")
    identity = new_drill_identity()
    result = run_drill(dest, dest, "copy-two", identity.to_public(), identity, now)
    print(f"drill: {'PASS' if result.ok else 'FAIL'}: {result.detail}")
    return 0 if code == 0 and fresh and result.ok else 1


def _env_store(env: Mapping[str, str], prefix: str) -> tuple[Store, str]:
    store = BotoStore.connect(
        endpoint=env[f"{prefix}_ENDPOINT"],
        region=env[f"{prefix}_REGION"],
        access_key=env[f"{prefix}_ACCESS_KEY_ID"],
        secret_key=env[f"{prefix}_SECRET_ACCESS_KEY"],
    )
    return store, env[f"{prefix}_BUCKET"]


def main(argv: list[str], env: Mapping[str, str] | None = None) -> int:
    """Commands: copy (writer key), check and drill (drill key), selftest (no credentials)."""
    environ = os.environ if env is None else env
    command = argv[0] if argv else ""
    now = datetime.datetime.now(datetime.UTC)
    if command == "selftest":
        return selftest(now)
    if command == "copy":
        source, source_bucket = _env_store(environ, "COPY2_SOURCE")
        dest, dest_bucket = _env_store(environ, "COPY2_DEST")
        return run_copy(source, source_bucket, dest, dest_bucket)
    if command == "check":
        dest, dest_bucket = _env_store(environ, "COPY2_DRILL")
        fresh, detail = freshness(dest, dest_bucket, now)
        print(f"check: {'PASS' if fresh else 'FAIL'}: {detail}")
        return 0 if fresh else 2
    if command == "drill":
        writer, bucket = _env_store(environ, "COPY2_DEST")
        reader, _ = _env_store(environ, "COPY2_DRILL")
        identity = x25519.Identity.from_str(
            open(environ["COPY2_DRILL_IDENTITY_FILE"], encoding="utf-8").read().strip()
        )
        recipient = x25519.Recipient.from_str(environ["COPY2_DRILL_RECIPIENT"])
        result = run_drill(writer, reader, bucket, recipient, identity, now)
        print(f"drill: {'PASS' if result.ok else 'FAIL'}: {result.detail}")
        return 0 if result.ok else 1
    print("usage: copy_job.py copy|check|drill|selftest", file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Provisions branchLeft's own mailboxes on Stalwart.
See provision_mailboxes.comments.md, block 1.
"""
from __future__ import annotations

import argparse
import base64
import json
from dataclasses import dataclass
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from provision_collector_submission_credential import COLLECTOR_ACCOUNT_DOMAIN

BASE_URL = os.environ.get("STALWART_BASE_URL", "http://127.0.0.1:8080")
ADMIN_CREDENTIALS_PATH = os.environ.get(
    "STALWART_CREDENTIALS_PATH", "/root/.stalwart-admin-credentials"
)
MAILBOX_CREDENTIALS_PATH = os.environ.get(
    "MAILBOX_CREDENTIALS_PATH", "/root/.stalwart-mailbox-credentials"
)
MAIL_DOMAIN = os.environ.get("MAIL_DOMAIN", "branchleft.co.uk")

# Real mailboxes this script provisions. See provision_mailboxes.comments.md, block 2.
MAILBOXES = ("rob", "contact", "info", "sales", "complaints", "abuse", "blog", "acme", "alerts", "noreply", "psl", "dmarc")

# The return-path mailbox for delivery-outcome notices. The collector may send only as a domain in
# COLLECTOR_SENDING_DOMAINS, so the return path must sit on that domain: it is created there, from
# the same domain the collector's own account uses. It gets no copy-forward (not in ROLE_ADDRESSES).
RETURN_PATH_MAILBOX = "outcomes"
RETURN_PATH_DOMAINS = (COLLECTOR_ACCOUNT_DOMAIN, "sites.publicpress.co.uk")
RETURN_PATH_DOMAIN = RETURN_PATH_DOMAINS[0]
# A stranger can write to a return path, so its size is bounded: 200 MiB and 20000 messages.
# Set only on an account this program creates; an existing one is not updated.
RETURN_PATH_QUOTAS = {"maxDiskQuota": 209715200, "maxEmails": 20000}

# The ones that get a copy-forward to rob@ -- rob@ itself gets no script.
# Exactly one `redirect` each, never two: a second is dropped at delivery while
# the script still compiles and diffs clean. See
# mail/RUNBOOK-mx1-provision.md#mailbox-provisioning.
ROLE_ADDRESSES = ("contact", "info", "sales", "complaints", "abuse", "blog", "acme", "alerts", "noreply", "psl")

FORWARD_TARGET = f"rob@{MAIL_DOMAIN}"

# `--domain D --only L` creates exactly L@D only; D is a closed set.
# See provision_mailboxes.comments.md, block 3.
ALLOWED_DOMAINS = ("branchleft.co.uk", "blog.branchleft.co.uk", "robertandadele2026.co.uk")
# \Z, not $: `$` also matches before a trailing newline.
ONLY_LOCALPART_PATTERN = re.compile(r"[a-z][a-z0-9]{0,31}\Z")
SIEVE_SCRIPT_NAME = "forward-copy-to-rob"
SIEVE_CAPABILITIES = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:sieve"]
SIEVE_SCRIPT_SET = "SieveScript/set"


def sieve_script_contents(forward_target: str) -> str:
    """The exact Sieve script every role address gets (a `:copy` redirect).
    See provision_mailboxes.comments.md, block 4.
    """
    return f'require ["copy"];\nredirect :copy "{forward_target}";\n'


def validate_target(domain: str | None, only: str | None) -> str | None:
    """Pure check of the `--domain` / `--only` pair. Returns None when the
    pair is usable (both absent, or both present and valid), else the reason
    it is refused. Nothing is read or written before this passes.
    """
    if domain is None and only is None:
        return None
    if domain is None or only is None:
        return "--domain and --only must be given together"
    if domain not in ALLOWED_DOMAINS:
        return f"domain {domain!r} is not one of {', '.join(ALLOWED_DOMAINS)}"
    if ONLY_LOCALPART_PATTERN.match(only) is None:
        return f"local part {only!r} does not match {ONLY_LOCALPART_PATTERN.pattern}"
    return None


@dataclass(frozen=True)
class Run:
    """What one invocation asks for. A targeted pair and the return-path run never combine."""

    target: tuple[str, str] | None
    return_path_only: bool
    read_only: bool


def parse_run(argv: list[str]) -> Run:
    """Parses every flag. A refused combination exits 2 before any credential is read."""
    parser = argparse.ArgumentParser(
        prog="provision_mailboxes.py",
        description="With no flags, provisions branchLeft's own mailboxes. "
        "With --domain and --only, creates only that one mailbox. "
        "With --return-path-only, makes the delivery report mailboxes and prints one JSON answer.",
    )
    parser.add_argument("--domain", help="one of: " + ", ".join(ALLOWED_DOMAINS))
    parser.add_argument("--only", metavar="LOCALPART", help="the one local part to create")
    parser.add_argument("--return-path-only", action="store_true", help="make only the return-path mailboxes")
    parser.add_argument("--read-only", action="store_true", help="with --return-path-only: report, write nothing")
    args = parser.parse_args(argv)
    reason = validate_target(args.domain, args.only)
    if reason is None and args.return_path_only and (args.domain is not None or args.only is not None):
        reason = "--return-path-only is not used with --domain or --only"
    if reason is None and args.read_only and not args.return_path_only:
        reason = "--read-only is used only with --return-path-only"
    if reason is not None:
        print(f"provision_mailboxes: refused, nothing written: {reason}", file=sys.stderr)
        raise SystemExit(2)
    target = None if args.domain is None else (args.domain, args.only)
    return Run(target, args.return_path_only, args.read_only)


def parse_args(argv: list[str]) -> tuple[str, str] | None:
    """Returns (domain, local) for a targeted run, or None for the default run.
    The return-path flags are refused here: only parse_run and run_options handle them.
    """
    run = parse_run(argv)
    if run.return_path_only or run.read_only:
        print("provision_mailboxes: refused, nothing written: the return-path flags are not a targeted run", file=sys.stderr)
        raise SystemExit(2)
    return run.target


def recorded_secret_key(local: str, domain: str) -> str:
    """The key a mailbox's secret is recorded under in MAILBOX_CREDENTIALS_PATH.
    See provision_mailboxes.comments.md, block 5.
    """
    return local if domain == MAIL_DOMAIN else f"{local}@{domain}"


def forwards_to_rob(local: str, domain: str) -> bool:
    """Whether the mailbox gets the copy-forward to rob@.
    See provision_mailboxes.comments.md, block 6.
    """
    return local in ROLE_ADDRESSES if domain == MAIL_DOMAIN else True


def missing_mailboxes(mailboxes: tuple[str, ...], existing_names: set[str]) -> list[str]:
    """Pure diff: local-parts in `mailboxes` that don't have an Account
    under this domain yet, preserving MAILBOXES' order. Empty if all
    already exist.
    """
    return [local for local in mailboxes if local not in existing_names]


def build_account_create_args(local: str, domain_id: str, secret: str, quotas: dict[str, int] | None = None) -> dict[str, Any]:
    """The x:Account/set create object for one mailbox.
    See provision_mailboxes.comments.md, block 7.
    """
    args: dict[str, Any] = {
        "@type": "User",
        "name": local,
        "domainId": domain_id,
        "credentials": {"0": {"@type": "Password", "secret": secret}},
    }
    if quotas is not None:
        args["quotas"] = quotas
    return args


def quotas_for(local: str, domain: str) -> dict[str, int] | None:
    """The quota a new account gets: only the return path's, on its two domains."""
    if local == RETURN_PATH_MAILBOX and domain in RETURN_PATH_DOMAINS:
        return RETURN_PATH_QUOTAS
    return None


def plan_sieve_action(existing: dict[str, Any] | None, target_contents: str) -> str:
    """Pure diff for one role account's forwarding script: create, update, activate or none.
    See provision_mailboxes.comments.md, block 8.
    """
    if existing is None:
        return "create"
    if existing["contents"] != target_contents:
        return "update"
    if not existing["isActive"]:
        return "activate"
    return "none"


def _request(method: str, path: str, auth: tuple[str, str], body: bytes | None = None, content_type: str | None = None) -> Any:
    req = urllib.request.Request(f"{BASE_URL}{path}", data=body, method=method)
    token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    if content_type is not None:
        req.add_header("Content-Type", content_type)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read())


def _jmap_call(auth: tuple[str, str], method: str, args: dict[str, Any], using: list[str] | None = None) -> dict[str, Any]:
    body = json.dumps(
        {"using": using or ["urn:ietf:params:jmap:core"], "methodCalls": [[method, args, "0"]]}
    ).encode()
    response = _request("POST", "/jmap", auth, body, content_type="application/json")
    name, result, _ = response["methodResponses"][0]
    if name == "error":
        raise RuntimeError(f"{method} failed: {result}")
    return result


def _load_admin_credentials() -> tuple[str, str]:
    with open(ADMIN_CREDENTIALS_PATH, encoding="utf-8") as f:
        username, secret = f.read().strip().split(":", 1)
    return username, secret


def _load_recorded_secrets() -> dict[str, str]:
    if not os.path.exists(MAILBOX_CREDENTIALS_PATH):
        return {}
    recorded: dict[str, str] = {}
    with open(MAILBOX_CREDENTIALS_PATH, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            local, secret = line.split(":", 1)
            recorded[local] = secret
    return recorded


def resolve_mailbox_secret(local: str, recorded_secrets: dict[str, str], generate_secret: Callable[[], str]) -> str:
    """Reuses a recorded secret for `local`, else generates and records a fresh one.
    See provision_mailboxes.comments.md, block 9.
    """
    if local in recorded_secrets:
        return recorded_secrets[local]
    return generate_secret()


def _record_mailbox_secret(local: str, secret: str) -> None:
    # Append-only, and only for a secret not already on disk -- see
    # resolve_mailbox_secret. rotate_admin_credential.py's model (generate,
    # verify, only then persist) is for deliberate rotation, not this
    # reconciliation script.
    with open(MAILBOX_CREDENTIALS_PATH, "a", encoding="utf-8") as f:
        f.write(f"{local}:{secret}\n")
    os.chmod(MAILBOX_CREDENTIALS_PATH, 0o600)


class DomainAbsent(RuntimeError):
    """The named domain has no Domain object on the server yet."""


def _get_domain_id(auth: tuple[str, str], domain_name: str) -> str:
    domains = _jmap_call(auth, "x:Domain/get", {})["list"]
    for domain in domains:
        if domain["name"] == domain_name:
            return domain["id"]
    raise DomainAbsent(
        f"no Domain object named {domain_name!r} -- expected configure_stalwart.py's "
        "bootstrap/reconciliation to have already created it"
    )


def _get_existing_account_names(auth: tuple[str, str], domain_id: str) -> dict[str, str]:
    # Only "name"/"domainId" requested -- per JMAP Get semantics the server
    # returns just the requested properties (plus id), so this call never
    # touches the `credentials` field at all, let alone prints it.
    accounts = _jmap_call(auth, "x:Account/get", {"properties": ["name", "domainId"]})["list"]
    return {a["name"]: a["id"] for a in accounts if a.get("domainId") == domain_id}


def _create_account(auth: tuple[str, str], local: str, create_args: dict[str, Any]) -> str:
    result = _jmap_call(auth, "x:Account/set", {"create": {local: create_args}})
    if local not in result.get("created", {}):
        raise RuntimeError(f"x:Account/set did not create {local!r}: {result.get('notCreated')}")
    return result["created"][local]["id"]


def _get_sieve_script(auth: tuple[str, str], account_id: str, name: str) -> dict[str, Any] | None:
    result = _jmap_call(
        auth, "SieveScript/get", {"accountId": account_id, "ids": None}, using=SIEVE_CAPABILITIES
    )
    for script in result["list"]:
        if script["name"] == name:
            return script
    return None


def _download_blob(auth: tuple[str, str], account_id: str, blob_id: str, name: str) -> str:
    quoted_name = urllib.parse.quote(name)
    path = f"/jmap/download/{account_id}/{blob_id}/{quoted_name}?accept=application/sieve"
    req = urllib.request.Request(f"{BASE_URL}{path}", method="GET")
    token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read().decode("utf-8")


def _upload_blob(auth: tuple[str, str], account_id: str, contents: str) -> str:
    result = _request(
        "POST",
        f"/jmap/upload/{account_id}/",
        auth,
        body=contents.encode("utf-8"),
        content_type="application/sieve",
    )
    return result["blobId"]


def _create_sieve_script(auth: tuple[str, str], account_id: str, name: str, contents: str) -> None:
    blob_id = _upload_blob(auth, account_id, contents)
    result = _jmap_call(
        auth,
        SIEVE_SCRIPT_SET,
        {
            "accountId": account_id,
            "create": {"s": {"name": name, "blobId": blob_id}},
            "onSuccessActivateScript": "#s",
        },
        using=SIEVE_CAPABILITIES,
    )
    if "s" not in result.get("created", {}):
        raise RuntimeError(f"{SIEVE_SCRIPT_SET} did not create {name!r}: {result.get('notCreated')}")


def _update_sieve_script(auth: tuple[str, str], account_id: str, script_id: str, contents: str) -> None:
    blob_id = _upload_blob(auth, account_id, contents)
    result = _jmap_call(
        auth,
        SIEVE_SCRIPT_SET,
        {
            "accountId": account_id,
            "update": {script_id: {"blobId": blob_id}},
            "onSuccessActivateScript": script_id,
        },
        using=SIEVE_CAPABILITIES,
    )
    if script_id not in result.get("updated", {}):
        raise RuntimeError(f"{SIEVE_SCRIPT_SET} did not update {script_id!r}: {result.get('notUpdated')}")


def _activate_sieve_script(auth: tuple[str, str], account_id: str, script_id: str) -> None:
    result = _jmap_call(
        auth,
        SIEVE_SCRIPT_SET,
        {"accountId": account_id, "update": {script_id: {}}, "onSuccessActivateScript": script_id},
        using=SIEVE_CAPABILITIES,
    )
    if script_id not in result.get("updated", {}):
        raise RuntimeError(f"{SIEVE_SCRIPT_SET} did not activate {script_id!r}: {result.get('notUpdated')}")


def _reconcile_accounts(
    auth: tuple[str, str],
    domain_id: str,
    mailboxes: tuple[str, ...] | None = None,
    domain: str | None = None,
) -> dict[str, str]:
    """Returns {local_part: account_id} for the mailboxes, creating any missing ones.
    See provision_mailboxes.comments.md, block 10.
    """
    mailboxes = MAILBOXES if mailboxes is None else mailboxes
    domain = MAIL_DOMAIN if domain is None else domain
    existing = _get_existing_account_names(auth, domain_id)
    missing = missing_mailboxes(mailboxes, set(existing))
    recorded_secrets = _load_recorded_secrets()

    account_ids = dict(existing)
    for local in missing:
        key = recorded_secret_key(local, domain)
        secret = resolve_mailbox_secret(key, recorded_secrets, lambda: secrets.token_urlsafe(32))
        if key not in recorded_secrets:
            _record_mailbox_secret(key, secret)
        create_args = build_account_create_args(local, domain_id, secret, quotas_for(local, domain))
        account_id = _create_account(auth, local, create_args)
        account_ids[local] = account_id
        print(f"provision_mailboxes: created mailbox {local}@{domain} (id {account_id})")

    if not missing:
        print("provision_mailboxes: all mailboxes already exist, no-op")

    return account_ids


def _reconcile_role_sieve_script(
    auth: tuple[str, str], local: str, account_id: str, domain: str | None = None
) -> bool:
    domain = MAIL_DOMAIN if domain is None else domain
    target_contents = sieve_script_contents(FORWARD_TARGET)
    script = _get_sieve_script(auth, account_id, SIEVE_SCRIPT_NAME)

    existing = None
    if script is not None:
        contents = _download_blob(auth, account_id, script["blobId"], f"{SIEVE_SCRIPT_NAME}.siv")
        existing = {"id": script["id"], "isActive": script["isActive"], "contents": contents}

    action = plan_sieve_action(existing, target_contents)
    if action == "create":
        _create_sieve_script(auth, account_id, SIEVE_SCRIPT_NAME, target_contents)
        print(f"provision_mailboxes: created and activated the forwarding script for {local}@{domain}")
    elif action == "update":
        _update_sieve_script(auth, account_id, existing["id"], target_contents)
        print(f"provision_mailboxes: corrected the forwarding script's content for {local}@{domain}")
    elif action == "activate":
        _activate_sieve_script(auth, account_id, existing["id"])
        print(f"provision_mailboxes: reactivated the forwarding script for {local}@{domain}")
    else:
        print(f"provision_mailboxes: forwarding script for {local}@{domain} already up to date, no-op")
    return action != "none"


def _return_path_statuses(auth: tuple[str, str], read_only: bool) -> dict[str, str]:
    """One status per return-path address: present, created, would-create or domain-absent.
    Only a missing address on a present domain is created, and only when not read_only. The
    secret is recorded before its create, as _reconcile_accounts does, so a rejected create
    leaves the secret the next run reuses. No role address and no other mailbox is touched.
    """
    statuses: dict[str, str] = {}
    for domain in RETURN_PATH_DOMAINS:
        address = f"{RETURN_PATH_MAILBOX}@{domain}"
        try:
            domain_id = _get_domain_id(auth, domain)
        except DomainAbsent:
            statuses[address] = "domain-absent"
            continue
        if RETURN_PATH_MAILBOX in _get_existing_account_names(auth, domain_id):
            statuses[address] = "present"
            continue
        if read_only:
            statuses[address] = "would-create"
            continue
        key = recorded_secret_key(RETURN_PATH_MAILBOX, domain)
        recorded = _load_recorded_secrets()
        secret = resolve_mailbox_secret(key, recorded, lambda: secrets.token_urlsafe(32))
        if key not in recorded:
            _record_mailbox_secret(key, secret)
        create_args = build_account_create_args(RETURN_PATH_MAILBOX, domain_id, secret, quotas_for(RETURN_PATH_MAILBOX, domain))
        _create_account(auth, RETURN_PATH_MAILBOX, create_args)
        statuses[address] = "created"
    return statuses


def main_return_path(read_only: bool) -> int:
    """--return-path-only: prints one JSON object, address to status, and nothing else on stdout."""
    auth = _load_admin_credentials()
    print(json.dumps(_return_path_statuses(auth, read_only), sort_keys=True))
    return 0


def run_options(run: Run) -> int:
    """The one dispatch: the return-path run alone, or the whole step for a plain run.
    See provision_mailboxes.comments.md, block 11.
    """
    if run.return_path_only:
        return main_return_path(run.read_only)
    return main(run.target)


def main(target: tuple[str, str] | None = None) -> int:
    """`target` is (domain, local) for a targeted run (already validated by
    parse_args), None for the default run over MAILBOXES.
    """
    if target is not None:
        return _main_targeted(*target)
    auth = _load_admin_credentials()
    domain_id = _get_domain_id(auth, MAIL_DOMAIN)

    account_ids = _reconcile_accounts(auth, domain_id)

    # The return path's domain is created by provision_sending_domain.py, which is run by hand.
    # On a from-scratch host it is absent here: say so, create nothing there, and go on, so the
    # forwards and the later steps still run. Run this step again once the domain exists.
    try:
        return_path_domain_id = _get_domain_id(auth, RETURN_PATH_DOMAIN)
    except DomainAbsent:
        print(
            f"provision_mailboxes: skipped {RETURN_PATH_MAILBOX}@{RETURN_PATH_DOMAIN}: the domain "
            "does not exist yet (provision_sending_domain.py creates it); run this step again after it"
        )
    else:
        _reconcile_accounts(auth, return_path_domain_id, (RETURN_PATH_MAILBOX,), RETURN_PATH_DOMAIN)

    changed = False
    for local in ROLE_ADDRESSES:
        changed = _reconcile_role_sieve_script(auth, local, account_ids[local]) or changed

    if not changed:
        print("provision_mailboxes: nothing left to reconcile")

    return 0


def _main_targeted(domain: str, local: str) -> int:
    # Re-checked here so no caller can reach the Stalwart API with an
    # unvalidated pair, whatever it passed in.
    reason = validate_target(domain, local)
    if reason is not None:
        print(f"provision_mailboxes: refused, nothing written: {reason}", file=sys.stderr)
        return 2
    auth = _load_admin_credentials()
    domain_id = _get_domain_id(auth, domain)
    account_ids = _reconcile_accounts(auth, domain_id, (local,), domain)
    changed = False
    if forwards_to_rob(local, domain):
        changed = _reconcile_role_sieve_script(auth, local, account_ids[local], domain)
    if not changed:
        print("provision_mailboxes: nothing left to reconcile")
    return 0


if __name__ == "__main__":
    run = parse_run(sys.argv[1:])
    try:
        sys.exit(run_options(run))
    except urllib.error.HTTPError as exc:
        # Must come before URLError -- HTTPError is a URLError subclass.
        print(f"provision_mailboxes: HTTP {exc.code} from the Stalwart API: {exc.read().decode(errors='replace')}", file=sys.stderr)
        sys.exit(1)
    except urllib.error.URLError as exc:
        print(f"provision_mailboxes: could not reach the Stalwart API at {BASE_URL}: {exc}", file=sys.stderr)
        sys.exit(1)

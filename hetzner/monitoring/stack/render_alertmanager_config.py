#!/usr/bin/env python3
"""Writes the monitoring stack's secret-bearing files from the env files.

Writes alertmanager.yml, ntfy/server.yml and prometheus/mx1-metrics-password.
See render_alertmanager_config.md for why it is a plain string replace."""

from __future__ import annotations

import os
import pathlib
import re
import sys

# Maps the template's placeholder token to the environment variable it comes
# from. `RUNBOOK-monitoring.md` is the authority on where each value
# originates; this dict is only the wiring between the two names.
PLACEHOLDERS: dict[str, str] = {
    "__SMTP_USERNAME__": "SMTP_USERNAME",
    "__SMTP_PASSWORD__": "SMTP_PASSWORD",
    "__HEALTHCHECKS_PING_URL__": "HEALTHCHECKS_PING_URL",
    "__ALERT_RECIPIENT_EMAIL__": "ALERT_RECIPIENT_EMAIL",
    "__MAILHOST_PING_URL__": "MAILHOST_PING_URL",
}

# The pager's credentials are optional here: a missing or malformed one disables
# the pager with a warning and never stops the rest of monitoring, email
# included. See `ntfy_problems` and `render_alertmanager_config.md`.
NTFY_PLACEHOLDERS: dict[str, str] = {
    "__NTFY_PAGER_TOKEN__": "NTFY_PAGER_TOKEN",
    "__NTFY_WATCHER_TOKEN__": "NTFY_WATCHER_TOKEN",
    "__NTFY_OWNER_PASSWORD_HASH__": "NTFY_OWNER_PASSWORD_HASH",
    "__NTFY_MACHINE_PASSWORD_HASH__": "NTFY_MACHINE_PASSWORD_HASH",
}
NTFY_DISABLED_VALUE = "ntfy-not-configured"

# The mail host's publish-only token is optional, unlike the four above: an absent
# or unusable one leaves the pager and every other grant as they were and only
# removes the mail host's token line, so the host can publish nothing. See
# `mx1_token_problems`.
NTFY_MX1_PLACEHOLDER = "__NTFY_MX1_TOKEN__"
NTFY_MX1_VAR = "NTFY_MX1_TOKEN"

# ntfy refuses a token that is not `tk_` plus 29 lowercase alphanumerics, and a
# password slot holding anything but a bcrypt hash would put a plaintext
# password in the config. Checked here so the mistake fails at render, loudly,
# instead of as an ntfy that exits at start and takes the pager with it.
NTFY_TOKEN_VARS = ("NTFY_PAGER_TOKEN", "NTFY_WATCHER_TOKEN")
NTFY_TOKEN_PATTERN = re.compile(r"tk_[a-z0-9]{29}")
NTFY_HASH_VARS = ("NTFY_OWNER_PASSWORD_HASH", "NTFY_MACHINE_PASSWORD_HASH")
NTFY_HASH_PATTERN = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")

TEMPLATE_NAME = "alertmanager.yml.tmpl"
OUTPUT_NAME = "alertmanager.yml"
NTFY_TEMPLATE_NAME = "server.yml.tmpl"
NTFY_OUTPUT_NAME = "server.yml"

# Prometheus has no `{env.X}` either, and prometheus.yml is public, so the credential
# reaches it as a `basic_auth.password_file` written beside it. render.ts's
# STALWART_METRICS_PASSWORD_FILE must agree with this file's mount path.
PROMETHEUS_PASSWORD_VAR = "STALWART_PROMETHEUS_SECRET"
PROMETHEUS_PASSWORD_PATH = ("prometheus", "mx1-metrics-password")

# The mail-path heartbeat. One always-firing alert, routed alone to a receiver that mails a
# Healthchecks check's own address (a mail to it counts as a ping). If mail stops leaving mx1 the
# pings stop and Healthchecks tells the owner by its own route. The address is host-supplied, so
# the route, the receiver and the rule are added at render time only; unset, nothing is added and
# the committed files are used as they are. Its value is never logged and never committed.
MAIL_HEARTBEAT_VAR = "MAIL_HEARTBEAT_ADDRESS"
MAIL_HEARTBEAT_ALERT = "MailPathHeartbeat"
MAIL_HEARTBEAT_RECEIVER = "mail-heartbeat"
MAIL_HEARTBEAT_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@hc-ping\.com"
)
# Each anchor occurs exactly once in alertmanager.yml.tmpl; checked before anything is added.
MAIL_HEARTBEAT_ROUTE_ANCHOR = '    - matchers:\n        - alertname = "Watchdog"\n'
MAIL_HEARTBEAT_RECEIVER_ANCHOR = "  - name: heartbeat\n"
# No `continue`, and first in the routes: the heartbeat stops here and reaches no other receiver.
MAIL_HEARTBEAT_ROUTE = (
    "    - matchers:\n"
    f'        - alertname = "{MAIL_HEARTBEAT_ALERT}"\n'
    f"      receiver: {MAIL_HEARTBEAT_RECEIVER}\n"
    "      group_wait: 0s\n"
    "      group_interval: 1m\n"
    "      repeat_interval: 15m\n"
)
MAIL_HEARTBEAT_GROUP = (
    "  - name: mail_path\n"
    "    rules:\n"
    f"      - alert: {MAIL_HEARTBEAT_ALERT}\n"
    "        expr: vector(1)\n"
    "        labels:\n"
    "          severity: none\n"
    "          mail_path: heartbeat\n"
    "        annotations:\n"
    '          summary: "Heartbeat: the mail path from mx1 is alive."\n'
    "          description: >-\n"
    "            Always firing. Alertmanager mails it to the mail-heartbeat receiver, whose\n"
    "            address is a Healthchecks check. A late check means mail is not leaving mx1.\n"
)
RULES_DIR_REL_PATH = ("prometheus", "rules.d")
MAIL_HEARTBEAT_RULES_NAME = "mail-heartbeat.yml"


# The mail-host check (MAILHOST_PING_URL) is a Healthchecks check with two addresses: its failure
# address ends in /fail, and its success address is the same URL without it. Alertmanager's
# webhook sends one URL per receiver and no status, so the recovery ping needs its own receiver.
MAILHOST_RECOVER_PLACEHOLDER = "__MAILHOST_RECOVER_URL__"
MAILHOST_FAIL_SUFFIX = "/fail"


def mailhost_recover_url(ping_url: str) -> str:
    """The mail-host check's success address: its failure address without the /fail suffix.

    Raises:
        ValueError: when the address is not a failure address, so a recovery ping would
            send the check red.
    """
    if not ping_url.endswith(MAILHOST_FAIL_SUFFIX):
        raise ValueError(
            "MAILHOST_PING_URL must end in /fail, the check's failure address -- "
            "without it the recovery ping cannot be derived"
        )
    return ping_url[: -len(MAILHOST_FAIL_SUFFIX)]


def render(template: str, env: dict[str, str]) -> str:
    """Pure substitution -- no I/O, so this is what the unit tests exercise."""
    missing = [var for var in PLACEHOLDERS.values() if not env.get(var)]
    if missing:
        raise ValueError(
            "missing required environment variable(s): "
            + ", ".join(missing)
            + " -- set them in /etc/branchleft/monitoring.env"
        )
    problems = ntfy_problems(env)
    ntfy_values = (
        {ph: env[var] for ph, var in NTFY_PLACEHOLDERS.items()}
        if not problems
        else {ph: NTFY_DISABLED_VALUE for ph in NTFY_PLACEHOLDERS}
    )
    rendered = template
    for placeholder, var in PLACEHOLDERS.items():
        rendered = rendered.replace(placeholder, env[var])
    rendered = rendered.replace(
        MAILHOST_RECOVER_PLACEHOLDER, mailhost_recover_url(env["MAILHOST_PING_URL"])
    )
    for placeholder, value in ntfy_values.items():
        rendered = rendered.replace(placeholder, value)
    if not problems and env.get(NTFY_MX1_VAR) and not mx1_token_problems(env):
        rendered = rendered.replace(NTFY_MX1_PLACEHOLDER, env[NTFY_MX1_VAR])
    else:
        rendered = drop_mx1_token(rendered)
    return rendered


def mx1_token_problems(env: dict[str, str]) -> list[str]:
    """Why the mail host's publish token cannot be configured, or an empty list.

    An absent token is allowed. A present one must match ntfy's shape and differ from the other
    tokens, so a wrong paste fails here. Values are never echoed."""
    token = env.get(NTFY_MX1_VAR)
    if not token:
        return []
    problems: list[str] = []
    if not NTFY_TOKEN_PATTERN.fullmatch(token):
        problems.append(
            f"{NTFY_MX1_VAR} is malformed (a token is tk_ plus 29 lowercase letters or digits)"
        )
    for other in NTFY_TOKEN_VARS:
        if token == env.get(other):
            problems.append(f"{NTFY_MX1_VAR} and {other} must differ")
    return problems


def drop_mx1_token(text: str) -> str:
    """The text without the line that holds the mail host's token placeholder."""
    return "\n".join(line for line in text.split("\n") if NTFY_MX1_PLACEHOLDER not in line)


def ntfy_problems(env: dict[str, str]) -> list[str]:
    """Why the pager cannot be configured, or an empty list when it can.

    Values are never echoed: only the variable names and the rule broken.
    """
    problems = [
        f"{var} is not set"
        for var in NTFY_PLACEHOLDERS.values()
        if not env.get(var)
    ]
    if problems:
        return problems
    problems = [
        f"{v} is malformed (a token is tk_ plus 29 lowercase letters or digits)"
        for v in NTFY_TOKEN_VARS
        if not NTFY_TOKEN_PATTERN.fullmatch(env[v])
    ]
    problems += [
        f"{v} is malformed (it must be a bcrypt hash from `ntfy user hash`, never the password)"
        for v in NTFY_HASH_VARS
        if not NTFY_HASH_PATTERN.fullmatch(env[v])
    ]
    if env["NTFY_PAGER_TOKEN"] == env["NTFY_WATCHER_TOKEN"]:
        problems.append("NTFY_PAGER_TOKEN and NTFY_WATCHER_TOKEN must differ")
    if env["NTFY_OWNER_PASSWORD_HASH"] == env["NTFY_MACHINE_PASSWORD_HASH"]:
        problems.append("NTFY_OWNER_PASSWORD_HASH and NTFY_MACHINE_PASSWORD_HASH must differ")
    return problems


NTFY_AUTH_KEYS = ("auth-users:", "auth-access:", "auth-tokens:")


def lock_ntfy_config(template: str) -> str:
    """The template with every user, grant and token removed.

    What is left denies all access, so a pager with no credentials starts and answers 403: it fails closed.
    """
    kept: list[str] = []
    dropping = False
    for line in template.split("\n"):
        if line.startswith(NTFY_AUTH_KEYS):
            dropping = True
            continue
        if dropping and line.startswith((" ", "-")):
            continue
        dropping = False
        kept.append(line)
    return "\n".join(kept)


# The image runs as `nobody`; the rendered file moves to that uid rather than
# the mode widening. The reasoning is in `render_alertmanager_config.md`.
ALERTMANAGER_UID = int(os.environ.get("ALERTMANAGER_UID", "65534"))

# Same reasoning and, today, the same uid: prom/prometheus also runs as
# `nobody`. Kept as its own constant rather than reusing the one above,
# because the two images are pinned and upgraded independently and a shared
# constant would silently carry one image's uid onto the other.
PROMETHEUS_UID = int(os.environ.get("PROMETHEUS_UID", "65534"))


# The demo wildcard TLS probe. Its base is an owner-held value in monitoring.env,
# never in a committed file: the template holds a token, and this writes the
# scrape file Prometheus reads, beside it, on every start.
DEMO_TLS_TEMPLATE_NAME = "demo_tls_probe.yml.tmpl"
DEMO_TLS_OUTPUT_NAME = "demo_tls_probe.yml"
DEMO_TLS_BASE_VAR = "DEMO_WILDCARD_BASE"
DEMO_TLS_TOKEN = "__DEMO_WILDCARD_BASE__"
DEMO_TLS_DISABLED = "scrape_configs: []\n"
DEMO_TLS_BASE_PATTERN = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def render_demo_tls_probe(template: str, base: str | None) -> str:
    """The scrape file for the given base. Unset or empty writes no scrape config.

    Raises:
        ValueError: for a base that is not a lower-case domain of two or more labels.
    """
    if not base:
        return DEMO_TLS_DISABLED
    if DEMO_TLS_BASE_PATTERN.fullmatch(base) is None:
        raise ValueError(f"{DEMO_TLS_BASE_VAR} is not a lower-case domain of two or more labels")
    return template.replace(DEMO_TLS_TOKEN, base)


def write_demo_tls_probe(stack_dir: pathlib.Path, env: dict[str, str]) -> pathlib.Path:
    """Writes the demo probe's scrape file. Never fatal: a bad base disables it.

    A fatal error would stop the whole monitoring stack at start, so a bad base is left out.
    """
    prom_dir = stack_dir / "prometheus"
    template_path = prom_dir / DEMO_TLS_TEMPLATE_NAME
    output = prom_dir / DEMO_TLS_OUTPUT_NAME
    # The same guard as the mx1 password: an unrendered start leaves an empty
    # directory at this bind-mount source, and it must not stop the next start.
    if output.is_dir() and not output.is_symlink():
        output.rmdir()
    base = env.get(DEMO_TLS_BASE_VAR)
    try:
        rendered = render_demo_tls_probe(template_path.read_text(), base)
    except (OSError, ValueError) as exc:
        print(f"render_alertmanager_config: {exc} -- the demo probe is disabled", file=sys.stderr)
        rendered = DEMO_TLS_DISABLED
    try:
        output.write_text(rendered)
        output.chmod(0o644)
    except OSError as exc:
        print(f"render_alertmanager_config: could not write {output}: {exc}", file=sys.stderr)
        return output
    print(f"render_alertmanager_config: wrote {output}")
    return output


def write_prometheus_password(stack_dir: pathlib.Path, env: dict[str, str]) -> pathlib.Path | None:
    """Writes the mx1 scrape credential, or removes it when there is none.

    Deliberately not fatal when unset; see `render_alertmanager_config.md`.
    """
    path = stack_dir.joinpath(*PROMETHEUS_PASSWORD_PATH)
    # Docker creates an empty directory at a missing bind-mount source. Clearing it keeps a
    # hand-run `docker compose up` from breaking every later start (IsADirectoryError in
    # ExecStartPre), which would otherwise stop all alerting.
    if path.is_dir() and not path.is_symlink():
        try:
            path.rmdir()
        except OSError as exc:
            print(
                f"render_alertmanager_config: {path} is a non-empty directory "
                f"and was left alone ({exc}) -- the stalwart scrape will report "
                "down until it is removed by hand",
                file=sys.stderr,
            )
            return None

    secret = env.get(PROMETHEUS_PASSWORD_VAR)
    if not secret:
        path.unlink(missing_ok=True)
        print(
            f"render_alertmanager_config: {PROMETHEUS_PASSWORD_VAR} is unset -- "
            f"removed {path}; the stalwart scrape target will report down "
            "until it is set in /etc/branchleft/monitoring.env",
            file=sys.stderr,
        )
        return None

    # No trailing newline: Prometheus sends the file's bytes verbatim as the
    # password, so a newline here authenticates as a different string than the
    # one in monitoring.env and the endpoint answers 401.
    path.write_text(secret)
    path.chmod(0o600)
    if os.geteuid() == 0:
        os.chown(path, PROMETHEUS_UID, PROMETHEUS_UID)
    print(f"render_alertmanager_config: wrote {path}")
    return path


def mail_heartbeat_address(env: dict[str, str]) -> str | None:
    """The heartbeat's check address when it is set and well formed, else None.

    Unset or blank is simply off. A malformed value is off too; `mail_heartbeat_problem` says why,
    without echoing the value.
    """
    address = env.get(MAIL_HEARTBEAT_VAR)
    if not address or MAIL_HEARTBEAT_PATTERN.fullmatch(address) is None:
        return None
    return address


def mail_heartbeat_problem(env: dict[str, str]) -> str | None:
    """Why a set heartbeat address cannot be used, or None when it can or is unset."""
    if not env.get(MAIL_HEARTBEAT_VAR) or mail_heartbeat_address(env) is not None:
        return None
    return (
        f"{MAIL_HEARTBEAT_VAR} is not a Healthchecks mail address "
        "(a check's uuid at hc-ping.com) -- the mail heartbeat is disabled"
    )


def add_mail_heartbeat_route(rendered: str, address: str) -> str:
    """The alertmanager config with the heartbeat's route and receiver added.

    Raises:
        ValueError: when an anchor is not present exactly once, so the template has drifted.
    """
    if (
        rendered.count(MAIL_HEARTBEAT_ROUTE_ANCHOR) != 1
        or rendered.count(MAIL_HEARTBEAT_RECEIVER_ANCHOR) != 1
    ):
        raise ValueError("alertmanager template lacks the anchor for the mail heartbeat")
    receiver = (
        f"  - name: {MAIL_HEARTBEAT_RECEIVER}\n"
        "    email_configs:\n"
        f"      - to: '{address}'\n"
        "        send_resolved: false\n"
    )
    rendered = rendered.replace(
        MAIL_HEARTBEAT_ROUTE_ANCHOR, MAIL_HEARTBEAT_ROUTE + MAIL_HEARTBEAT_ROUTE_ANCHOR
    )
    return rendered.replace(
        MAIL_HEARTBEAT_RECEIVER_ANCHOR, receiver + MAIL_HEARTBEAT_RECEIVER_ANCHOR
    )


def render_alertmanager(template: str, env: dict[str, str]) -> str:
    """The alertmanager config: `render`, plus the heartbeat when its address is set."""
    rendered = render(template, env)
    address = mail_heartbeat_address(env)
    if address is None:
        return rendered
    return add_mail_heartbeat_route(rendered, address)


def mail_heartbeat_rules_file(enabled: bool) -> str | None:
    """The rule file that holds the heartbeat group, or None when the rule is off.

    It is a file of its own in prometheus/rules.d/, which the role never delivers, so the committed
    prometheus/alerts.yml stays byte-identical and a check-mode run reports nothing changed.
    """
    if not enabled:
        return None
    return "groups:\n" + MAIL_HEARTBEAT_GROUP


def write_mail_heartbeat_rules(stack_dir: pathlib.Path, env: dict[str, str]) -> pathlib.Path | None:
    """Writes or removes prometheus/rules.d/mail-heartbeat.yml. Never fatal.

    The rule has no address in it, so the file holds nothing private.
    """
    path = stack_dir.joinpath(*RULES_DIR_REL_PATH, MAIL_HEARTBEAT_RULES_NAME)
    content = mail_heartbeat_rules_file(mail_heartbeat_address(env) is not None)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if content is None:
            path.unlink(missing_ok=True)
            print(f"render_alertmanager_config: mail heartbeat rule absent ({path})")
            return None
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        print(
            f"render_alertmanager_config: could not set the mail heartbeat rule in {path}: {exc}",
            file=sys.stderr,
        )
        return None
    print(f"render_alertmanager_config: mail heartbeat rule present in {path}")
    return path


def main(argv: list[str]) -> int:
    del argv
    stack_dir = pathlib.Path(__file__).resolve().parent
    alertmanager_dir = stack_dir / "alertmanager"
    template_path = alertmanager_dir / TEMPLATE_NAME
    output_path = alertmanager_dir / OUTPUT_NAME

    try:
        rendered = render_alertmanager(template_path.read_text(), dict(os.environ))
    except ValueError as exc:
        print(f"render_alertmanager_config: {exc}", file=sys.stderr)
        return 1
    heartbeat_problem = mail_heartbeat_problem(dict(os.environ))
    if heartbeat_problem:
        print(f"render_alertmanager_config: WARNING {heartbeat_problem}", file=sys.stderr)

    # 0600: the output carries the SMTP password and the heartbeat URL in
    # plaintext, unlike the template beside it. The mode alone is not enough --
    # see ALERTMANAGER_UID.
    output_path.write_text(rendered)
    output_path.chmod(0o600)
    if os.geteuid() == 0:
        os.chown(output_path, ALERTMANAGER_UID, ALERTMANAGER_UID)
    print(f"render_alertmanager_config: wrote {output_path}")

    # ntfy runs as root inside its container, so a root-owned 0600 file is
    # readable by the one process it exists for and by nothing else: no chown.
    ntfy_dir = stack_dir / "ntfy"
    ntfy_template = (ntfy_dir / NTFY_TEMPLATE_NAME).read_text()
    problems = ntfy_problems(dict(os.environ))
    if problems:
        print(
            "render_alertmanager_config: WARNING the ntfy pager is DISABLED, so page alerts "
            "reach nobody (email and the rest of monitoring are unaffected): "
            + "; ".join(problems),
            file=sys.stderr,
        )
        ntfy_template = lock_ntfy_config(ntfy_template)
    if not problems:
        mx1_problems = mx1_token_problems(dict(os.environ))
        if mx1_problems:
            print(
                "render_alertmanager_config: WARNING the mail host's abuse-report grant is "
                "left without a token, so it can publish nothing (the pager is unaffected): "
                + "; ".join(mx1_problems),
                file=sys.stderr,
            )
    ntfy_rendered = render(ntfy_template, dict(os.environ))
    ntfy_output = ntfy_dir / NTFY_OUTPUT_NAME
    # An unrendered start leaves Docker's empty directory at a bind-mount
    # source; clear it so the next start self-heals instead of failing here.
    if ntfy_output.is_dir() and not ntfy_output.is_symlink():
        ntfy_output.rmdir()
    ntfy_output.write_text(ntfy_rendered)
    ntfy_output.chmod(0o600)
    print(f"render_alertmanager_config: wrote {ntfy_output}")

    write_prometheus_password(stack_dir, dict(os.environ))
    write_demo_tls_probe(stack_dir, dict(os.environ))
    write_mail_heartbeat_rules(stack_dir, dict(os.environ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

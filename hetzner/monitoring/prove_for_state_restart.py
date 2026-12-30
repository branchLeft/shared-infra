#!/usr/bin/env python3
"""Proves a Prometheus restart keeps each alert's pending time.

A monitoring redeploy recreates the `prometheus` container on the same named
volume. Prometheus restores an alert's pending state from the volume, but by
default `--rules.alert.for-grace-period=10m` discards the restored pending time
of any alert whose `for:` is shorter than that grace period. So a 5-minute page
restarts its clock on every redeploy. This script runs the pinned Prometheus
image from `compose.yml` against two always-true alerts (`for: 5m` and
`for: 10m`), restarts the container on the same volume, and fails if either
alert's `activeAt` changed.

The command line is read from the compose file, so the proof runs the flags
the stack really starts with. Sabotage: `--without-flag` drops a flag from that
command line and `--expect fail` makes the run pass only when it prints the
reset line `FAIL: pending time reset`. A crash (docker, restore timeout) exits
non-zero without that line, so it does not count as the red.

Needs a working `docker` and PyYAML (CI installs PyYAML before this step).
"""

from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import uuid

import yaml

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_COMPOSE = HERE / "stack" / "compose.yml"
PROM_PORT = 9090
PENDING_TIMEOUT_S = 180
# Time both alerts stay pending before the restart. A reset alert then moves its
# activeAt forward by about this much; a kept one moves only by the outage.
PENDING_SOAK_S = 30
# Restore moves a kept activeAt by part of the soak as well as the outage (observed
# about 8s over a 30s soak). Half the soak separates that from a reset (the whole soak).
SLACK_S = PENDING_SOAK_S / 2

PROMETHEUS_YML = """\
global:
  evaluation_interval: 2s
rule_files:
  - /etc/prometheus/rules.yml
"""

RULES_YML = """\
groups:
  - name: restart_proof
    rules:
      - alert: ShortFor
        expr: vector(1)
        for: 5m
      - alert: LongFor
        expr: vector(1)
        for: 10m
"""

ALERT_NAMES = ("ShortFor", "LongFor")


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=False
    )
    if check and done.returncode != 0:
        raise SystemExit(f"docker {' '.join(args)} failed: {done.stderr.strip()}")
    return done.stdout


def load_prometheus_service(compose: pathlib.Path) -> tuple[str, list[str]]:
    data = yaml.safe_load(compose.read_text())
    service = data["services"]["prometheus"]
    image = service["image"]
    command = service["command"]
    if not isinstance(command, list) or not all(isinstance(c, str) for c in command):
        raise SystemExit(f"{compose}: prometheus command is not a string list")
    return image, command


def read_alerts(container: str) -> dict[str, dict[str, str]]:
    raw = docker(
        "exec",
        container,
        "wget",
        "-qO-",
        f"http://127.0.0.1:{PROM_PORT}/api/v1/alerts",
        check=False,
    )
    if not raw.strip():
        return {}
    body = json.loads(raw)
    found: dict[str, dict[str, str]] = {}
    for alert in body.get("data", {}).get("alerts", []):
        name = alert.get("labels", {}).get("alertname", "")
        if name in ALERT_NAMES:
            found[name] = {"state": alert.get("state", ""), "activeAt": alert.get("activeAt", "")}
    return found


def wait_both_pending(container: str) -> dict[str, str]:
    deadline = time.monotonic() + PENDING_TIMEOUT_S
    while time.monotonic() < deadline:
        alerts = read_alerts(container)
        if all(alerts.get(n, {}).get("state") == "pending" for n in ALERT_NAMES):
            return {n: alerts[n]["activeAt"] for n in ALERT_NAMES}
        time.sleep(2)
    raise SystemExit(f"alerts never both pending within {PENDING_TIMEOUT_S}s: {read_alerts(container)}")


def epoch(rfc3339: str) -> float:
    # Prometheus writes nanoseconds; keep microseconds, which is all the comparison needs.
    head, _, rest = rfc3339.partition(".")
    frac = "".join(ch for ch in rest if ch.isdigit())[:6].ljust(6, "0")
    stamp = datetime.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S")
    return stamp.replace(tzinfo=datetime.timezone.utc).timestamp() + int(frac) / 1e6


def wait_restored(container: str) -> None:
    # Prometheus answers the API with fresh pending states before it restores the
    # saved ones, so a read taken early records the reset. The restore is logged at
    # debug level only, so the flag is added for this run; it does not touch timing.
    deadline = time.monotonic() + PENDING_TIMEOUT_S
    while time.monotonic() < deadline:
        # `docker logs` writes the container's stderr to our stderr, where Prometheus logs.
        done = subprocess.run(
            ["docker", "logs", container], capture_output=True, text=True, check=False
        )
        if "'for' state restoration completed" in done.stdout + done.stderr:
            return
        time.sleep(1)
    raise SystemExit(f"restore never completed within {PENDING_TIMEOUT_S}s")


def start(image: str, command: list[str], name: str, volume: str, config: pathlib.Path, rules: pathlib.Path) -> None:
    docker(
        "run",
        "-d",
        "--name",
        name,
        "-v",
        f"{volume}:/prometheus",
        "-v",
        f"{config}:/etc/prometheus/prometheus.yml:ro",
        "-v",
        f"{rules}:/etc/prometheus/rules.yml:ro",
        image,
        *command,
        "--log.level=debug",
    )


RESET_LINE = "FAIL: pending time reset"


def prove(image: str, command: list[str]) -> bool:
    """Runs the restart proof. Returns True when some alert's pending time was reset."""
    suffix = uuid.uuid4().hex[:10]
    name = f"prom-restart-proof-{suffix}"
    volume = f"prom-restart-proof-{suffix}"

    with tempfile.TemporaryDirectory() as tmp:
        config = pathlib.Path(tmp) / "prometheus.yml"
        rules = pathlib.Path(tmp) / "rules.yml"
        config.write_text(PROMETHEUS_YML)
        rules.write_text(RULES_YML)
        docker("volume", "create", volume)
        try:
            start(image, command, name, volume, config, rules)
            before = wait_both_pending(name)
            print(f"before restart: {json.dumps(before, sort_keys=True)}")
            time.sleep(PENDING_SOAK_S)

            # The redeploy: the container is stopped and removed, the named volume is kept.
            docker("stop", name)
            docker("rm", name)
            outage = time.time()
            start(image, command, name, volume, config, rules)
            outage = time.time() - outage
            wait_restored(name)
            after = wait_both_pending(name)
            print(f"after restart:  {json.dumps(after, sort_keys=True)}")
            print(f"outage_s={outage:.1f}")

            # A reset activeAt moves by the whole pending soak; a kept one by a fraction of it.
            limit = outage + SLACK_S
            moved = {n: epoch(after[n]) - epoch(before[n]) for n in ALERT_NAMES}
            print("moved_s: " + json.dumps({n: round(v, 1) for n, v in moved.items()}, sort_keys=True))
            kept = [n for n in ALERT_NAMES if moved[n] <= limit]
            lost = [n for n in ALERT_NAMES if moved[n] > limit]
            print(f"counts: kept={len(kept)} lost={len(lost)} lost_names={','.join(lost) or '-'}")
            if lost:
                print(f"{RESET_LINE} across restart for {', '.join(lost)}")
                return True
            print("PASS: both alerts keep their pre-restart activeAt")
            return False
        finally:
            docker("rm", "-f", name, check=False)
            docker("volume", "rm", "-f", volume, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--compose", type=pathlib.Path, default=DEFAULT_COMPOSE)
    parser.add_argument(
        "--without-flag",
        action="append",
        default=[],
        help="drop this exact flag from the prometheus command line (sabotage run)",
    )
    parser.add_argument(
        "--expect",
        choices=("pass", "fail"),
        default="pass",
        help="pass: exit 0 only when no alert resets. fail: exit 0 only when the reset line prints",
    )
    args = parser.parse_args()

    image, command = load_prometheus_service(args.compose)
    command = [c for c in command if c not in args.without_flag]
    reset = prove(image, command)
    if args.expect == "pass":
        return 1 if reset else 0
    if reset:
        print(f"red as expected: {RESET_LINE}")
        return 0
    print("expected the pending time to reset, but no reset line printed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

# ruff: noqa: TRY003, DOC501
"""Order a restore of many sites, Professional first, and drive it one site at a time.

Reads the tenant records and the dump listing as JSON, picks each site's newest dump inside the
restore window, and lists the sites Professional first. The restore window is a parameter.
It restores nothing itself: a run hands each site to an operator-named command.
The rules and the command line are in ansible/tools/README.md."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, NoReturn

# The window the restore promise runs on today; the owner may widen it for Professional.
DEFAULT_WINDOW_DAYS: Final = 7
MAX_WINDOW_DAYS: Final = 365
PROFESSIONAL: Final = "professional"
SLUG_PATTERN: Final = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
KEY_PATTERN: Final = re.compile(r"[A-Za-z0-9._/=-]{1,512}\Z")
SLUG_PLACEHOLDER: Final = "{slug}"
KEY_PLACEHOLDER: Final = "{dump_key}"
MAX_INPUT_BYTES: Final = 4_000_000


class RestoreOrderError(Exception):
    """An input the plan cannot be built from."""


@dataclass(frozen=True)
class Tenant:
    slug: str
    plan: str

    @property
    def professional(self) -> bool:
        return self.plan == PROFESSIONAL


@dataclass(frozen=True)
class Dump:
    slug: str
    key: str
    taken_at: datetime


@dataclass(frozen=True)
class Step:
    tenant: Tenant
    dump: Dump


@dataclass(frozen=True)
class Unrestorable:
    slug: str
    reason: str


@dataclass(frozen=True)
class Plan:
    window_days: int
    steps: tuple[Step, ...]
    unrestorable: tuple[Unrestorable, ...]


@dataclass(frozen=True)
class Outcome:
    slug: str
    ok: bool
    detail: str


def parse_window_days(value: object) -> int:
    """A whole number of days from 1 to MAX_WINDOW_DAYS; a bool or a float is refused."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise RestoreOrderError("window_days must be a whole number")
    if not 1 <= value <= MAX_WINDOW_DAYS:
        raise RestoreOrderError(f"window_days must be from 1 to {MAX_WINDOW_DAYS}")
    return value


def _rows(document: object, what: str) -> list[dict[str, object]]:
    if not isinstance(document, list):
        raise RestoreOrderError(f"{what} must be a JSON list")
    rows: list[dict[str, object]] = []
    for row in document:
        if not isinstance(row, dict):
            raise RestoreOrderError(f"every row of {what} must be an object")
        rows.append({str(name): value for name, value in row.items()})
    return rows


def _text(row: dict[str, object], name: str) -> str:
    value = row.get(name)
    if not isinstance(value, str) or not value:
        raise RestoreOrderError(f"a row is missing its {name}")
    return value


def _slug(row: dict[str, object]) -> str:
    slug = _text(row, "slug")
    if not SLUG_PATTERN.match(slug):
        raise RestoreOrderError("a slug is not a lower-case name")
    return slug


def parse_tenants(document: object) -> tuple[Tenant, ...]:
    """The tenant records. A plan is read as written; an unknown one restores after Professional."""
    tenants: list[Tenant] = []
    seen: set[str] = set()
    for row in _rows(document, "the tenant records"):
        slug = _slug(row)
        if slug in seen:
            raise RestoreOrderError("a tenant appears twice in the records")
        seen.add(slug)
        tenants.append(Tenant(slug=slug, plan=_text(row, "plan").strip().lower()))
    return tuple(tenants)


def parse_time(value: str) -> datetime:
    """An ISO 8601 time with a zone, as UTC."""
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError as error:
        raise RestoreOrderError("a time is not ISO 8601") from error
    if parsed.tzinfo is None:
        raise RestoreOrderError("a time carries no zone")
    return parsed.astimezone(UTC)


def parse_dumps(document: object) -> tuple[Dump, ...]:
    dumps: list[Dump] = []
    for row in _rows(document, "the dump listing"):
        key = _text(row, "key")
        if not KEY_PATTERN.match(key) or ".." in key or key.startswith(("/", "-")):
            raise RestoreOrderError("a dump key is not a plain object key")
        dumps.append(Dump(slug=_slug(row), key=key, taken_at=parse_time(_text(row, "taken_at"))))
    return tuple(dumps)


def build_plan(
    tenants: Sequence[Tenant],
    dumps: Sequence[Dump],
    now: datetime,
    window_days: int = DEFAULT_WINDOW_DAYS,
) -> Plan:
    """Professional sites first, then the rest, each group by slug.

    A site's dump is the newest one taken inside the window and not after `now`, a tie on the time
    going to the greater key. A site with none
    is listed as unrestorable, never dropped."""
    window = parse_window_days(window_days)
    oldest = now - timedelta(days=window)
    steps: list[Step] = []
    missing: list[Unrestorable] = []
    for tenant in tenants:
        usable = [d for d in dumps if d.slug == tenant.slug and oldest <= d.taken_at <= now]
        if not usable:
            missing.append(Unrestorable(tenant.slug, f"no dump in the last {window} days"))
            continue
        steps.append(Step(tenant, max(usable, key=lambda d: (d.taken_at, d.key))))
    steps.sort(key=lambda step: (not step.tenant.professional, step.tenant.slug))
    missing.sort(key=lambda row: row.slug)
    return Plan(window_days=window, steps=tuple(steps), unrestorable=tuple(missing))


def drive(plan: Plan, restore: Callable[[Step], None]) -> tuple[Outcome, ...]:
    """Restore each step in order. A site that fails does not stop the next one: in a loss every
    site still waiting is worth more than a pause on one."""
    outcomes: list[Outcome] = []
    for step in plan.steps:
        try:
            restore(step)
        except Exception as error:  # noqa: BLE001 - any failure of one site is recorded, then the next runs
            outcomes.append(Outcome(step.tenant.slug, False, type(error).__name__))
        else:
            outcomes.append(Outcome(step.tenant.slug, True, "restored"))
    return tuple(outcomes)


def command_for(template: Sequence[str], step: Step) -> list[str]:
    """The operator's command with the site's slug and dump key filled in, one word at a time."""
    return [
        word.replace(SLUG_PLACEHOLDER, step.tenant.slug).replace(KEY_PLACEHOLDER, step.dump.key)
        for word in template
    ]


def command_restorer(template: Sequence[str]) -> Callable[[Step], None]:
    def restore(step: Step) -> None:
        subprocess.run(command_for(template, step), check=True, shell=False)  # noqa: S603

    return restore


def render(plan: Plan) -> list[str]:
    lines = [f"restore window: {plan.window_days} days"]
    lines += [
        f"{number}. {step.tenant.slug} ({step.tenant.plan}) {step.dump.key}"
        for number, step in enumerate(plan.steps, start=1)
    ]
    lines += [f"unrestorable: {row.slug} ({row.reason})" for row in plan.unrestorable]
    return lines


def _load(path: str) -> object:
    file = Path(path)
    try:
        if file.stat().st_size > MAX_INPUT_BYTES:
            raise RestoreOrderError("an input file is too large")
        return json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RestoreOrderError("an input file cannot be read as JSON") from error


class QuietParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise RestoreOrderError("usage error")


def _parser() -> argparse.ArgumentParser:
    parser = QuietParser(description="Order a restore of many sites, Professional first.")
    parser.add_argument("action", choices=("plan", "run"))
    parser.add_argument("--tenants", required=True, help="JSON list of {slug, plan}")
    parser.add_argument("--dumps", required=True, help="JSON list of {slug, key, taken_at}")
    parser.add_argument("--window-days", type=int, default=DEFAULT_WINDOW_DAYS)
    parser.add_argument("--now", help="ISO 8601 time with a zone; default is the clock")
    parser.add_argument(
        "--command-json",
        help="run only: a JSON list of words, with {slug} and {dump_key}, run once per site",
    )
    parser.add_argument("--execute", action="store_true", help="run only: without it, print only")
    return parser


def _template(raw: str | None) -> list[str]:
    try:
        words = json.loads(raw) if raw else None
    except ValueError as error:
        raise RestoreOrderError("the command is not JSON") from error
    if not isinstance(words, list) or not words or not all(isinstance(w, str) and w for w in words):
        raise RestoreOrderError("run needs --command-json, a JSON list of words")
    return [str(word) for word in words]


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
        now = parse_time(args.now) if args.now else datetime.now(UTC)
        plan = build_plan(
            parse_tenants(_load(args.tenants)),
            parse_dumps(_load(args.dumps)),
            now,
            args.window_days,
        )
        print("\n".join(render(plan)))
        if args.action == "plan" or not args.execute:
            return 0 if not plan.unrestorable else 1
        template = _template(args.command_json)
        outcomes = drive(plan, command_restorer(template))
    except RestoreOrderError as error:
        print(f"restore_order: {error}", file=sys.stderr)
        return 2
    for outcome in outcomes:
        print(f"{outcome.slug}: {'ok' if outcome.ok else 'FAILED'} {outcome.detail}")
    failed = any(not outcome.ok for outcome in outcomes)
    return 1 if failed or plan.unrestorable else 0


if __name__ == "__main__":
    sys.exit(main())

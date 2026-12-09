# ruff: noqa: TRY003
"""Notification callback of the container round trip: what each failed task was, as data.

Ansible's default output names the failing task but not its module, and the round trip must know
the module to say whether a failed apply is the runner's trouble or the playbook's (see
host_roundtrip_guard.py). This plugin appends one JSON line per failed task to the file named by
HOST_ROUNDTRIP_FAILURES: the module as written and the few fields the classifier reads (message,
stderr, status code, return code, and the same of each failed loop item), never the task name. It
prints nothing, changes nothing and never fails the run: a task whose result cannot be read leaves
no line, and with a missing line the classifier says "playbook", never "runner". A task that hides
its output (`no_log`) leaves its module and no text, so it can never read as the runner's.

The plugin is loaded from the tool's own checkout (ANSIBLE_CALLBACK_PLUGINS). A directory of
callback plugins beside a playbook is searched first and can shadow it: one that records nothing
reads as the playbook's, but one that writes a record of its own can make a failure read as the
runner's. No such directory exists in this repository, and ansible/checks keeps it so.
"""

from __future__ import annotations

import json
import os
from typing import Final

from ansible.plugins.callback import CallbackBase  # type: ignore[import-untyped]

FILE_VARIABLE: Final = "HOST_ROUNDTRIP_FAILURES"
MAX_TEXT: Final = 600
MAX_ITEMS: Final = 50


def text(value: object) -> str:
    """Return a string field cut to MAX_TEXT, or an empty string for anything else."""
    return value[:MAX_TEXT] if isinstance(value, str) else ""


def number(value: object) -> int | None:
    """Return a whole number field, or None for anything else (a boolean is not a number)."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def fields(result: object) -> dict[str, object]:
    """The fields of one result the classifier reads, and nothing else of it."""
    found = result if isinstance(result, dict) else {}
    return {
        "msg": text(found.get("msg")),
        "stderr": text(found.get("stderr")),
        "status_code": number(found.get("status_code")),
        "rc": number(found.get("rc")),
    }


def items(result: object) -> list[dict[str, object]]:
    """The failed items of a loop's result, each as `fields`, at most MAX_ITEMS."""
    found = result.get("results") if isinstance(result, dict) else None
    if not isinstance(found, list):
        return []
    failed = [item for item in found if isinstance(item, dict) and item.get("failed")]
    return [fields(item) for item in failed[:MAX_ITEMS]]


class CallbackModule(CallbackBase):  # type: ignore[misc]
    """Append one line to the failure file for each task that failed and was not ignored."""

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "notification"
    CALLBACK_NAME = "roundtrip_failures"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self) -> None:
        super().__init__()
        # The failed items of a loop, kept by task until the task's own failure arrives.
        self.items_by_task: dict[str, list[dict[str, object]]] = {}

    def v2_runner_item_on_failed(self, result: object) -> None:
        """Keep one failed item of a loop; never raise."""
        try:
            task = getattr(result, "_task", None)
            kept = self.items_by_task.setdefault(str(getattr(task, "_uuid", "")), [])
            if len(kept) < MAX_ITEMS:
                hidden = bool(getattr(task, "no_log", False))
                kept.append(fields({} if hidden else getattr(result, "_result", None)))
        except Exception:  # noqa: BLE001, S110 - an item that cannot be kept reads as "playbook"
            return

    def v2_runner_on_failed(self, result: object, ignore_errors: bool = False) -> None:
        """Record a failed task; never raise, because nothing here may cost the run its result."""
        path = os.environ.get(FILE_VARIABLE, "")
        if not path:
            return
        try:
            task = getattr(result, "_task", None)
            body = getattr(result, "_result", None)
            kept = self.items_by_task.pop(str(getattr(task, "_uuid", "")), [])
            if ignore_errors:
                return
            hidden = bool(getattr(task, "no_log", False))
            record: dict[str, object] = {
                "action": text(getattr(task, "action", "")),
                "hidden": hidden,
                "items": [],
            }
            if not hidden:
                record |= fields(body)
                record["items"] = kept or items(body)
            with open(path, "a", encoding="utf-8") as handle:  # noqa: PTH123
                handle.write(json.dumps(record, sort_keys=True) + "\n")
        except Exception:  # noqa: BLE001, S110 - a record that cannot be made reads as "playbook"
            return

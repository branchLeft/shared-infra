# ruff: noqa: TRY003
"""Notification callback of the container round trip: stop a release just after a task that
notified a handler, before any handler runs.

The round trip's interrupted case applies the newer release and stops it at one fixed point: the
first task that reports a change and notifies a handler, once that task has finished. The stop
is a SIGKILL of the controller, so nothing after the task runs (no further task, no handler).
The pending handler names are written first, one JSON object to the file named by
HOST_ROUNDTRIP_INTERRUPT_FILE, so the tool can say what was left pending. Nothing else is written.

It acts only when HOST_ROUNDTRIP_INTERRUPT is `notify`, which the tool sets for the interrupted
step alone. With the variable unset it changes nothing and never raises. A task that notified and
changed nothing does not stop the run. A stop with no file named does not happen at all, so the
tool reads a run without a marker as "the stop point was not reached".
"""

from __future__ import annotations

import json
import os
import signal
from typing import Final

from ansible.plugins.callback import CallbackBase  # type: ignore[import-untyped]

MODE_VARIABLE: Final = "HOST_ROUNDTRIP_INTERRUPT"
FILE_VARIABLE: Final = "HOST_ROUNDTRIP_INTERRUPT_FILE"
MODE_NOTIFY: Final = "notify"


def pending_names(task: object) -> list[str]:
    """The handler names a task notifies, as strings, or none for anything else."""
    names = getattr(task, "notify", None)
    if not isinstance(names, list):
        return []
    return [name for name in names if isinstance(name, str)]


class CallbackModule(CallbackBase):  # type: ignore[misc]
    """Stop the controller after the first changed task that notifies a handler."""

    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "notification"
    CALLBACK_NAME = "roundtrip_interrupt"
    CALLBACK_NEEDS_ENABLED = True

    def v2_runner_on_ok(self, result: object) -> None:
        """Write the pending handlers and stop; never raise, and do nothing unless asked."""
        try:
            if os.environ.get(MODE_VARIABLE) != MODE_NOTIFY:
                return
            path = os.environ.get(FILE_VARIABLE, "")
            pending = pending_names(getattr(result, "_task", None))
            changed = getattr(result, "is_changed", lambda: False)()
            if not path or not pending or not changed:
                return
            with open(path, "w", encoding="utf-8") as handle:  # noqa: PTH123
                handle.write(json.dumps({"pending": pending}, sort_keys=True) + "\n")
            os.kill(os.getpid(), signal.SIGKILL)
        except Exception:  # noqa: BLE001, S110 - a stop that cannot be made is read as not reached
            return

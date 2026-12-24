"""Ansible's own templating for the unit tests of the demo lifecycle worker, in its own process.

Run as a program, it reads one JSON object per line, {"text": str, "values": {...}}, and answers
each with one line: {"value": ...}, or {"error": str}. The tests call `ansible_value`, which starts
the program once. Importing Ansible's templating into the test process would load the controller's
code, and from then on every module test in that process sends its warnings to the controller's
display and not to the module's answer (test_control_plane_preflight.py reads them there).
"""

import atexit
import json
import subprocess
import sys
from collections.abc import Mapping
from functools import cache
from pathlib import Path


@cache
def _child() -> subprocess.Popen[str]:
    child = subprocess.Popen(  # noqa: S603 - this interpreter and this file
        [sys.executable, str(Path(__file__).resolve())],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    atexit.register(_end, child)
    return child


def _end(child: subprocess.Popen[str]) -> None:
    child.communicate()


def ansible_value(text: str, values: Mapping[str, object]) -> object:
    """Template one string as a task would, and return its value.

    Raises:
        AssertionError: Ansible could not template the string, or the program ended.
    """
    child = _child()
    if child.stdin is None or child.stdout is None:
        message = "the templating program has no pipes"
        raise AssertionError(message)
    child.stdin.write(json.dumps({"text": text, "values": dict(values)}) + "\n")
    child.stdin.flush()
    line = child.stdout.readline()
    if not line:
        message = "the templating program ended without an answer"
        raise AssertionError(message)
    answer: dict[str, object] = json.loads(line)
    if "error" in answer:
        raise AssertionError(str(answer["error"]))
    return answer["value"]


def _serve() -> None:
    from ansible.parsing.dataloader import DataLoader  # noqa: PLC0415 - only in this process
    from ansible.plugins.loader import init_plugin_loader  # noqa: PLC0415
    from ansible.template import Templar, trust_as_template  # noqa: PLC0415

    init_plugin_loader()
    loader = DataLoader()
    loader.set_basedir(str(Path(__file__).resolve().parents[2]))
    for line in sys.stdin:
        request = json.loads(line)
        try:
            templar = Templar(loader=loader, variables=request["values"])
            answer = {"value": templar.template(trust_as_template(request["text"]))}
            text = json.dumps(answer)
        except Exception as error:  # noqa: BLE001 - every failure goes back to the test, which fails
            text = json.dumps({"error": f"{type(error).__name__}: {error}"})
        sys.stdout.write(text + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    _serve()

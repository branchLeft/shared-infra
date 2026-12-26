"""Render Ansible templates for the version-copy unit tests, one request at a time.

This program is the only place the controller side of ansible-core is loaded for those tests.
Loading it changes how module warnings are reported in the process that loads it, so the test
process does not import it. The test process starts this program once and writes one JSON object
per line to its stdin: {"template": str, "variables": {...}}. Each request gets one JSON line back:
{"text": str} with the rendered text, or {"error": str} with the failure's type and message.
"""

import json
import sys

from ansible.parsing.dataloader import DataLoader
from ansible.template import Templar, trust_as_template


def _answer(request: dict[str, object]) -> dict[str, str]:
    variables = request["variables"]
    if not isinstance(variables, dict):
        return {"error": "variables must be a JSON object"}
    try:
        templar = Templar(loader=DataLoader(), variables=dict(variables))
        text = templar.template(trust_as_template(str(request["template"])))
    except Exception as error:  # noqa: BLE001 (every failure goes back to the test, which fails with it)
        return {"error": f"{type(error).__name__}: {error}"}
    return {"text": str(text)}


def main() -> None:
    for line in sys.stdin:
        request = json.loads(line)
        sys.stdout.write(json.dumps(_answer(request)) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

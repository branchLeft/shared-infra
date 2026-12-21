"""The contract between the controller and the root program, checked from this side.

backup-enrol.golden.json is the same file, byte for byte, as ghost-platform's
services/provisioning-controller/test/contract/. Both repositories pin its SHA-256, so neither side
can change the shape alone. Here the root program reads the golden request and writes the golden
result for an enrolled tenant, with the enrolment's receipt the fake runner prints.
"""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from collections.abc import Callable

import branchleft_enrol_tenant_backup_entry as entry

GOLDEN = os.path.join(os.path.dirname(__file__), "backup-enrol.golden.json")
GOLDEN_SHA256 = "7e4870a623eec5bfa028f810410a2a2611416faf89274bdc7e33a8cd72d246a8"


class Contract(unittest.TestCase):
    def setUp(self) -> None:
        with open(GOLDEN, "rb") as handle:
            self.golden = json.loads(handle.read())

    def test_the_golden_file_is_the_one_both_repositories_pin(self) -> None:
        with open(GOLDEN, "rb") as handle:
            self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), GOLDEN_SHA256)

    def test_the_root_program_writes_the_golden_enrolled_result_for_golden_request(self) -> None:
        tree = Tree()
        self.addCleanup(tree.close)
        request = self.golden["request"]
        with open(
            os.path.join(tree.paths.requests, "demo-tenant.json"), "w", encoding="utf-8"
        ) as handle:
            json.dump(request, handle)
        enrolled = self.golden["results"]["enrolled"]
        receipt = {
            "tenant": "demo-tenant",
            "status": "enrolled",
            "recipient": enrolled["recipient"],
            "dump": enrolled["dump"],
        }
        tree.run(
            lambda argv: subprocess.CompletedProcess(
                argv, 0, "enrol_tenant_backup: receipt " + json.dumps(receipt) + "\n", ""
            )
        )
        with open(os.path.join(tree.paths.results, "demo-tenant.json"), encoding="utf-8") as handle:
            written = json.load(handle)
        self.assertEqual(written, enrolled)


class Tree:
    def __init__(self) -> None:
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="contract-"))
        self.uid = os.getuid()

        def p(*parts: str) -> str:
            return os.path.join(self.root, *parts)

        self.paths = entry.Paths(
            base=p("var/lib/branchleft/backup-enrol"),
            requests=p("var/lib/branchleft/backup-enrol/requests"),
            results=p("var/lib/branchleft/backup-enrol/results"),
            stack=p("var/lib/branchleft/provisioning-controller/inputs/stack.json"),
            candidate_dir=p("run/branchleft-enrol-tenant-backup"),
            script=p(
                "opt/branchleft/backup-worker/current/infra/provisioning/scripts/"
                "enrol_tenant_backup.py"
            ),
            python="/usr/bin/python3",
            anchor=self.root,
            root_uid=self.uid,
        )
        for d in (
            self.paths.base,
            self.paths.requests,
            self.paths.results,
            os.path.dirname(self.paths.stack),
            os.path.dirname(self.paths.candidate_dir),
            os.path.dirname(self.paths.script),
        ):
            os.makedirs(d, exist_ok=True)
            os.chmod(d, 0o700 if d == self.paths.requests else 0o755)
        with open(self.paths.stack, "w", encoding="utf-8") as handle:
            handle.write('{"slots": {}}')
        with open(self.paths.script, "w", encoding="utf-8") as handle:
            handle.write("# fake\n")
        os.chmod(self.paths.script, 0o755)  # noqa: S103 - a test tree's script, not a secret file

    def run(self, respond: Callable[[list[str]], subprocess.CompletedProcess[str]]) -> None:
        entry.process(
            self.paths,
            euid=self.uid,
            uid_of_controller=lambda: self.uid,
            runner=lambda argv, **kwargs: respond(argv),
            clock=lambda: 0.0,
        )

    def close(self) -> None:
        import shutil

        shutil.rmtree(self.root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

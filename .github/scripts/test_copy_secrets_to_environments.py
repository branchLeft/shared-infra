#!/usr/bin/env python3
"""Tests for copy_secrets_to_environments and the workflow that runs it.

The GitHub API is a fake held in memory and nothing reaches the network. The values are
synthetic sentinels. The cases are listed in .github/workflows/copy-secrets-to-environments.md.
"""

from __future__ import annotations

import base64
import contextlib
import http.server
import io
import json
import pathlib
import re
import threading
import unittest
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import ClassVar

import copy_secrets_to_environments as copier
from copy_secrets_to_environments import Placement, Response

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "copy-secrets-to-environments.yml"

# --- The plan this repository's script must match: the secret -> environment map ------------
# Each row is (source name, target name, environments). It is written out here a second time
# on purpose: a change to the script's map alone must fail until the plan is changed too.
_S3 = [
    "network-plan",
    "estate-plan",
    "tenants-plan",
    "dns-plan",
    "production-dns",
    "production",
    "production-free",
]
_NET = ["network-plan", "production", "production-free"]
_EST = ["estate-plan", "production", "production-free"]
_TEN = ["tenants-plan", "production"]
_ANS = ["ansible-plan", "ansible-hosts"]
PLAN: list[tuple[str, str, list[str]]] = [
    (
        "HCLOUD_TOKEN_ESTATE",
        "HCLOUD_TOKEN_ESTATE",
        ["network-plan", "estate-plan", "production", "production-free"],
    ),
    ("HCLOUD_TOKEN_TENANTS", "HCLOUD_TOKEN_TENANTS", _TEN),
    ("HETZNER_S3_ACCESS_KEY_ID", "HETZNER_S3_ACCESS_KEY_ID", _S3),
    ("HETZNER_S3_SECRET_ACCESS_KEY", "HETZNER_S3_SECRET_ACCESS_KEY", _S3),
    ("PULUMI_PASSPHRASE_HETZNER_NETWORK", "PULUMI_PASSPHRASE_HETZNER_NETWORK", _NET),
    ("PULUMI_SALT_HETZNER_NETWORK", "PULUMI_SALT_HETZNER_NETWORK", _NET),
    ("PULUMI_PASSPHRASE_HETZNER_ESTATE", "PULUMI_PASSPHRASE_HETZNER_ESTATE", _EST),
    ("PULUMI_SALT_HETZNER_ESTATE", "PULUMI_SALT_HETZNER_ESTATE", _EST),
    ("PULUMI_PASSPHRASE_HETZNER_TENANTS", "PULUMI_PASSPHRASE_HETZNER_TENANTS", _TEN),
    ("ANSIBLE_HOSTS", "SSH_HOSTS", _ANS),
    ("ANSIBLE_KNOWN_HOSTS", "SSH_KNOWN_HOSTS", _ANS),
    ("ANSIBLE_PUSH_HOSTS", "SSH_PUSH_HOSTS", _ANS),
    ("SSH_JUMP_HOST", "SSH_JUMP_HOST", _ANS),
    ("SSH_JUMP_KEY", "SSH_JUMP_KEY", _ANS),
    ("SSH_JUMP2_HOST", "SSH_JUMP2_HOST", _ANS),
    ("SSH_JUMP2_KEY", "SSH_JUMP2_KEY", _ANS),
    ("ANSIBLE_JUMP2_HOSTS", "SSH_JUMP2_HOSTS", _ANS),
    ("ANSIBLE_CHECK_KEY", "SSH_CHECK_KEY", ["ansible-plan"]),
    ("ANSIBLE_HOST_CHECK_KEYS", "SSH_HOST_CHECK_KEYS", ["ansible-plan"]),
]
PLAN_PLACEMENTS = 52
PLAN_ENVIRONMENTS = {
    "network-plan": 5,
    "estate-plan": 5,
    "tenants-plan": 4,
    "dns-plan": 2,
    "production-dns": 2,
    "production": 9,
    "production-free": 7,
    "ansible-plan": 10,
    "ansible-hosts": 8,
}
# GEMINI_API_KEY is a ghost-platform secret and the organisation secret is not a repository one.
EXCLUDED = {"GEMINI_API_KEY", "GH_PAT_GHOST_PLATFORM_READ", "SSH_APPLY_KEY", "SSH_HOST_APPLY_KEYS"}
REPOSITORY = "branchLeft/shared-infra"
# Names the cases below use: an environment holding two secrets, the first environment, and a
# secret whose sentinel is a multi-line key.
SMALL_ENV = "tenants-plan"
SECRET_A, SECRET_B = "HCLOUD_TOKEN_TENANTS", "PULUMI_PASSPHRASE_HETZNER_TENANTS"
SMALL_NAMES = (
    "HCLOUD_TOKEN_TENANTS, HETZNER_S3_ACCESS_KEY_ID, HETZNER_S3_SECRET_ACCESS_KEY, "
    "PULUMI_PASSPHRASE_HETZNER_TENANTS"
)
FIRST_ENV = "network-plan"
PEM_SOURCE = "SSH_JUMP_KEY"
# --- End of the per-repository part ----------------------------------------------------------

TOKEN = "SENTINEL-TOKEN-0123456789"
PEM = "-----BEGIN KEY-----\nSENTINEL-PEM-LINE-ONE-AAAA\nSENTINEL-PEM-LINE-TWO-BBBB\n-----END KEY-----"
RUN = {
    "GITHUB_REPOSITORY": REPOSITORY,
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "DRY_RUN": "false",
    "COPY_SECRETS_TOKEN": TOKEN,
}


def values_for_run() -> dict[str, str]:
    """Every source secret set to a distinct sentinel; the one PEM-shaped name is multi-line."""
    out = {src: f"SENTINEL-VALUE-{src}-9f3a" for src, _t, _e in PLAN}
    out[PEM_SOURCE] = PEM
    return out


def run_environ(**extra: str) -> dict[str, str]:
    return {**RUN, **values_for_run(), **extra}


@dataclass
class FakeEnvironment:
    policies: list[dict[str, str]] | None = None  # None: no custom branch policy at all
    rules: list[str] = field(default_factory=list)
    secrets: dict[str, str] = field(default_factory=dict)


def main_only() -> FakeEnvironment:
    return FakeEnvironment(policies=[{"name": "main", "type": "branch"}])


class FakeApi:
    """The slice of the GitHub API the script uses, with every call recorded."""

    def __init__(self, environments: Mapping[str, FakeEnvironment] | None = None) -> None:
        self.environments = dict(environments or {})
        self.calls: list[tuple[str, str, object]] = []

    def request(self, method: str, path: str, body: Mapping[str, object] | None = None) -> Response:
        self.calls.append((method, path, body))
        pattern = r"/repos/[^/]+/[^/]+/environments/([^/?]+)(/[^?]*)?(\?.*)?$"
        found = re.match(pattern, path)
        assert found, path
        name, rest = found.group(1), found.group(2) or ""
        env = self.environments.get(name)
        if method == "PUT" and rest == "":
            self.environments[name] = FakeEnvironment(policies=[])
            return Response(201, {})
        if env is None:
            return Response(404, {"message": "Not Found"})
        if method == "GET" and rest == "":
            policy = None if env.policies is None else {"custom_branch_policies": True}
            return Response(
                200,
                {
                    "deployment_branch_policy": policy,
                    "protection_rules": [{"type": rule} for rule in env.rules],
                },
            )
        if rest == "/deployment-branch-policies":
            if method == "POST":
                assert env.policies is not None and body is not None
                env.policies.append({"name": str(body["name"]), "type": str(body["type"])})
                return Response(201, {})
            return Response(200, {"branch_policies": env.policies or []})
        if method == "GET" and rest == "/secrets/public-key":
            return Response(200, {"key_id": "KEY-1", "key": "UFVCTElD"})
        if method == "GET" and rest == "/secrets":
            names = sorted(env.secrets)
            return Response(
                200,
                {"total_count": len(names), "secrets": [{"name": n} for n in names]},
            )
        if method == "PUT" and rest.startswith("/secrets/"):
            assert body is not None
            assert body["key_id"] == "KEY-1"
            env.secrets[rest.removeprefix("/secrets/")] = str(body["encrypted_value"])
            return Response(201, None)
        raise AssertionError((method, path))


def fake_seal(public_key: str, value: str) -> str:
    return "SEALED:" + base64.b64encode(value[::-1].encode()).decode()


def run_main(
    argv: list[str], environ: Mapping[str, str], api: FakeApi
) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    lines: list[str] = []

    def write(text: str) -> None:
        lines.append(text)
        print(text)

    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = copier.main(argv, environ, api=api, write=write, seal=fake_seal)
    assert "\n".join(lines) + ("\n" if lines else "") == out.getvalue()
    return code, out.getvalue() + err.getvalue()


def all_environments(**overrides: FakeEnvironment) -> FakeApi:
    envs = {name: main_only() for name in PLAN_ENVIRONMENTS}
    envs.update(overrides)
    return FakeApi(envs)


class MappingMatchesThePlan(unittest.TestCase):
    def test_every_placement_is_the_plans(self) -> None:
        got = [(p.source, p.target, list(p.environments)) for p in copier.PLACEMENTS]
        self.assertEqual(got, PLAN)

    def test_the_counts_match_the_plan(self) -> None:
        self.assertEqual(sum(len(p.environments) for p in copier.PLACEMENTS), PLAN_PLACEMENTS)
        for environment, count in PLAN_ENVIRONMENTS.items():
            self.assertEqual(len(copier.targets_in(copier.PLACEMENTS, environment)), count)
        self.assertEqual(set(copier.environments_of(copier.PLACEMENTS)), set(PLAN_ENVIRONMENTS))

    def test_excluded_secrets_are_not_mapped(self) -> None:
        names = {p.source for p in copier.PLACEMENTS} | {p.target for p in copier.PLACEMENTS}
        self.assertFalse(names & EXCLUDED)
        self.assertNotIn(copier.TOKEN_NAME, names)

    def test_no_target_is_set_twice_in_one_environment(self) -> None:
        for environment in copier.environments_of(copier.PLACEMENTS):
            targets = [p.target for p in copier.targets_in(copier.PLACEMENTS, environment)]
            self.assertEqual(len(targets), len(set(targets)), environment)


class WritesTheMappedSecrets(unittest.TestCase):
    def test_a_live_run_sets_every_mapped_name_sealed(self) -> None:
        api = all_environments()
        code, _ = run_main([], run_environ(), api)
        self.assertEqual(code, 0)
        for environment, count in PLAN_ENVIRONMENTS.items():
            self.assertEqual(len(api.environments[environment].secrets), count, environment)
        for src, target, environments in PLAN:
            for environment in environments:
                sealed = api.environments[environment].secrets[target]
                self.assertTrue(sealed.startswith("SEALED:"))
                self.assertNotIn(values_for_run()[src], sealed)

    def test_each_environment_asks_for_its_own_key_once(self) -> None:
        api = all_environments()
        run_main([], run_environ(), api)
        keys = [c for c in api.calls if c[1].endswith("/secrets/public-key")]
        self.assertEqual(len(keys), len(PLAN_ENVIRONMENTS))

    def test_the_value_sealed_is_the_sources_value(self) -> None:
        api = all_environments()
        run_main([], run_environ(), api)
        sealed = api.environments[SMALL_ENV].secrets[SECRET_A]
        decoded = base64.b64decode(sealed.removeprefix("SEALED:")).decode()[::-1]
        self.assertEqual(decoded, values_for_run()[SECRET_A])

    def test_the_real_sealed_box_round_trips(self) -> None:
        try:
            from nacl import public
        except ImportError:
            self.skipTest("PyNaCl is not installed here")
        private = public.PrivateKey.generate()
        key = base64.b64encode(bytes(private.public_key)).decode()
        sealed = copier.seal_secret(key, PEM)
        opened = public.SealedBox(private).decrypt(base64.b64decode(sealed)).decode()
        self.assertEqual(opened, PEM)

    def test_an_empty_secret_is_skipped_named_and_the_run_is_red(self) -> None:
        api = all_environments()
        code, out = run_main([], run_environ(**{SECRET_B: ""}), api)
        self.assertEqual(code, 1)
        self.assertIn(f"SKIPPED {SECRET_B}: empty in this run", out)
        self.assertNotIn(SECRET_B, api.environments[SMALL_ENV].secrets)
        self.assertIn(SECRET_A, api.environments[SMALL_ENV].secrets)


class DryRun(unittest.TestCase):
    def test_a_dry_run_writes_nothing(self) -> None:
        api = FakeApi({"production": FakeEnvironment(policies=[{"name": "main", "type": "branch"}], rules=["required_reviewers"])})
        code, out = run_main([], run_environ(DRY_RUN="true"), api)
        self.assertEqual(code, 0)
        self.assertEqual({c[0] for c in api.calls}, {"GET"})
        self.assertIn("would create, main only", out)
        self.assertIn("would set HCLOUD_TOKEN_ESTATE", out)
        self.assertIn("exists, main only", out)

    def test_dry_run_is_the_default(self) -> None:
        environ = run_environ()
        del environ["DRY_RUN"]
        api = all_environments()
        run_main([], environ, api)
        self.assertEqual({c[0] for c in api.calls}, {"GET"})

    def test_only_the_word_false_turns_writing_on(self) -> None:
        for word in ("", "False", "0", "no", "TRUE"):
            api = all_environments()
            run_main([], run_environ(DRY_RUN=word), api)
            self.assertEqual({c[0] for c in api.calls}, {"GET"}, word)

    def test_a_dry_run_names_an_empty_secret_and_fails(self) -> None:
        code, out = run_main([], run_environ(DRY_RUN="true", **{SECRET_A: ""}), all_environments())
        self.assertEqual(code, 1)
        self.assertIn(f"SKIPPED {SECRET_A}", out)


class CreatesAndNeverWeakens(unittest.TestCase):
    def test_a_missing_environment_is_created_with_a_main_only_policy(self) -> None:
        api = FakeApi({})
        code, out = run_main([], run_environ(), api)
        self.assertEqual(code, 0)
        puts = [c for c in api.calls if c[0] == "PUT" and "/secrets/" not in c[1]]
        self.assertEqual(len(puts), len(PLAN_ENVIRONMENTS))
        for _method, _path, body in puts:
            self.assertEqual(
                body,
                {"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
            )
        for env in api.environments.values():
            self.assertEqual(env.policies, [{"name": "main", "type": "branch"}])
        self.assertIn("created, main only", out)

    def test_an_existing_environment_is_never_put(self) -> None:
        api = all_environments(production=FakeEnvironment(policies=[{"name": "main", "type": "branch"}], rules=["required_reviewers"]))
        run_main([], run_environ(), api)
        for method, path, _body in api.calls:
            if method == "PUT":
                self.assertIn("/secrets/", path)
            self.assertNotIn(method, ("POST", "DELETE", "PATCH"), path)
        self.assertEqual(api.environments["production"].rules, ["required_reviewers"])

    def test_an_environment_with_no_branch_policy_is_refused_and_gets_no_secret(self) -> None:
        api = all_environments(production=FakeEnvironment(policies=None, rules=["required_reviewers"]))
        code, out = run_main([], run_environ(), api)
        self.assertEqual(code, 1)
        self.assertIn("environment production: REFUSED", out)
        self.assertEqual(api.environments["production"].secrets, {})
        self.assertEqual(api.environments["production"].rules, ["required_reviewers"])
        self.assertTrue(api.environments["production-free"].secrets)

    def test_a_policy_that_allows_more_than_main_is_refused(self) -> None:
        for policies in (
            [{"name": "main", "type": "branch"}, {"name": "release/*", "type": "branch"}],
            [{"name": "v*", "type": "tag"}],
            [{"name": "*", "type": "branch"}],
            [],
        ):
            api = all_environments(**{"production-free": FakeEnvironment(policies=policies)})
            code, out = run_main([], run_environ(), api)
            self.assertEqual(code, 1, policies)
            self.assertIn("environment production-free: REFUSED", out)
            self.assertEqual(api.environments["production-free"].secrets, {})

    def test_a_tag_policy_named_main_is_refused(self) -> None:
        # The name alone is not enough: a tag called main lets a tag, not the branch, deploy.
        api = all_environments(production=FakeEnvironment(policies=[{"name": "main", "type": "tag"}]))
        code, out = run_main([], run_environ(), api)
        self.assertEqual(code, 1)
        self.assertIn("environment production: REFUSED (branch policy allows more than main)", out)
        self.assertEqual(api.environments["production"].secrets, {})

    def test_no_call_other_than_a_get_touches_a_refused_environment(self) -> None:
        api = all_environments(production=FakeEnvironment(policies=None))
        run_main([], run_environ(), api)
        touched = [c for c in api.calls if "/environments/production/" in c[1] or c[1].endswith("/environments/production")]
        self.assertTrue(touched)
        self.assertEqual({c[0] for c in touched}, {"GET"})


class RefusesToRunOffMain(unittest.TestCase):
    def assert_refused(self, **change: str) -> None:
        api = all_environments()
        code, out = run_main([], run_environ(**change), api)
        self.assertEqual(code, 2, change)
        self.assertIn("refusing to run", out)
        self.assertEqual(api.calls, [], change)

    def test_a_branch_ref_other_than_main(self) -> None:
        self.assert_refused(GITHUB_REF="refs/heads/agent/some-branch")

    def test_a_tag_or_pull_request_ref(self) -> None:
        self.assert_refused(GITHUB_REF="refs/tags/main")
        self.assert_refused(GITHUB_REF="refs/pull/12/merge")
        self.assert_refused(GITHUB_REF="refs/heads/main2")

    def test_any_event_but_a_dispatch(self) -> None:
        self.assert_refused(GITHUB_EVENT_NAME="pull_request")
        self.assert_refused(GITHUB_EVENT_NAME="push")

    def test_another_repository(self) -> None:
        self.assert_refused(GITHUB_REPOSITORY="branchLeft/website")

    def test_an_empty_token(self) -> None:
        self.assert_refused(COPY_SECRETS_TOKEN="")

    def test_verify_refuses_off_main_too(self) -> None:
        api = all_environments()
        code, _ = run_main(["--verify"], run_environ(GITHUB_REF="refs/heads/x"), api)
        self.assertEqual(code, 2)
        self.assertEqual(api.calls, [])


class NoValueInAnyLog(unittest.TestCase):
    def all_sentinels(self) -> list[str]:
        return [TOKEN, *copier.guarded_fragments(list(values_for_run().values()))]

    def assert_clean(self, output: str) -> None:
        for sentinel in self.all_sentinels():
            self.assertNotIn(sentinel, output)

    def test_a_live_run_logs_no_value(self) -> None:
        _code, out = run_main([], run_environ(), all_environments())
        self.assert_clean(out)
        self.assertIn("set HCLOUD_TOKEN_ESTATE", out)

    def test_a_dry_run_and_a_verify_log_no_value(self) -> None:
        _code, out = run_main([], run_environ(DRY_RUN="true"), all_environments())
        self.assert_clean(out)
        _code, out = run_main(["--verify"], run_environ(), all_environments())
        self.assert_clean(out)

    def test_a_failing_run_logs_no_value(self) -> None:
        class Breaking(FakeApi):
            def request(self, method: str, path: str, body: Mapping[str, object] | None = None) -> Response:
                if method == "PUT" and "/secrets/" in path:
                    return Response(500, {"message": f"boom {body}"})
                return super().request(method, path, body)

        api = Breaking({name: main_only() for name in PLAN_ENVIRONMENTS})
        code, out = run_main([], run_environ(), api)
        self.assertEqual(code, 1)
        self.assertIn("stopped:", out)
        self.assert_clean(out)

    def test_an_unexpected_error_prints_its_type_only(self) -> None:
        def exploding_seal(public_key: str, value: str) -> str:
            raise ValueError(value)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = copier.main([], run_environ(), api=all_environments(), seal=exploding_seal)
        self.assertEqual(code, 1)
        self.assertIn("unexpected ValueError", out.getvalue())
        self.assert_clean(out.getvalue())

    def test_the_reporter_refuses_a_line_holding_a_value(self) -> None:
        lines: list[str] = []
        reporter = copier.Reporter(copier.guarded_fragments(["SENTINEL-VALUE-ABCDEF"]), lines.append)
        reporter.line("a harmless line")
        with self.assertRaises(copier.LeakError):
            reporter.line("oops SENTINEL-VALUE-ABCDEF oops")
        self.assertEqual(lines, ["a harmless line"])

    def test_the_reporter_refuses_one_line_of_a_multi_line_value(self) -> None:
        reporter = copier.Reporter(copier.guarded_fragments([PEM]), lambda text: None)
        with self.assertRaises(copier.LeakError):
            reporter.line("key line SENTINEL-PEM-LINE-TWO-BBBB")

    def test_a_leak_aborts_the_run_without_printing_the_line(self) -> None:
        # An environment whose NAME is a secret's value: the line naming it would print the value.
        poisoned = values_for_run()[SECRET_A]
        placements = (Placement(SECRET_A, SECRET_A, (poisoned,)),)
        lines: list[str] = []
        reporter = copier.Reporter(copier.guarded_fragments([poisoned]), lines.append)
        api = FakeApi({poisoned: main_only()})
        with self.assertRaises(copier.LeakError):
            copier.run_copy(api, REPOSITORY, placements, {SECRET_A: poisoned}, False, reporter, fake_seal)
        self.assertTrue(all(poisoned not in line for line in lines))
        self.assertEqual(api.environments[poisoned].secrets, {})


class VerifyStep(unittest.TestCase):
    def test_it_lists_names_and_passes_when_all_are_present(self) -> None:
        api = all_environments()
        run_main([], run_environ(), api)
        code, out = run_main(["--verify"], run_environ(), api)
        self.assertEqual(code, 0)
        self.assertIn(f"environment {SMALL_ENV}: {SMALL_NAMES}", out)
        self.assertIn("every mapped name is present", out)

    def test_it_fails_naming_a_missing_secret(self) -> None:
        api = all_environments()
        run_main([], run_environ(**{SECRET_B: ""}), api)
        code, out = run_main(["--verify"], run_environ(), api)
        self.assertEqual(code, 1)
        self.assertIn(f"missing: {SECRET_B}", out)

    def test_it_fails_for_an_environment_that_does_not_exist(self) -> None:
        code, out = run_main(["--verify"], run_environ(), FakeApi({}))
        self.assertEqual(code, 1)
        self.assertIn("does not exist", out)

    def test_in_a_dry_run_it_reports_but_does_not_fail(self) -> None:
        code, out = run_main(["--verify"], run_environ(DRY_RUN="true"), FakeApi({}))
        self.assertEqual(code, 0)
        self.assertIn("dry run:", out)

    def test_it_writes_nothing(self) -> None:
        api = all_environments()
        run_main(["--verify"], run_environ(), api)
        self.assertEqual({c[0] for c in api.calls}, {"GET"})

    def test_it_follows_pages(self) -> None:
        class Paged(FakeApi):
            def request(self, method: str, path: str, body: Mapping[str, object] | None = None) -> Response:
                if method == "GET" and "/secrets?" in path:
                    page = int(path.rsplit("page=", 1)[1])
                    names = [f"S{n:03d}" for n in range(150)]
                    chunk = names[(page - 1) * 100 : page * 100]
                    return Response(200, {"total_count": 150, "secrets": [{"name": n} for n in chunk]})
                return super().request(method, path, body)

        found = copier.secret_names(Paged(), REPOSITORY, FIRST_ENV)
        self.assertEqual(found and len(found), 150)


class Transport(unittest.TestCase):
    seen: ClassVar[list[tuple[str, str, str | None, bytes]]] = []

    def test_headers_status_and_body_over_a_loopback_server(self) -> None:
        seen = self.seen
        seen.clear()

        class Handler(http.server.BaseHTTPRequestHandler):
            def respond(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                seen.append((self.command, self.path, self.headers.get("Authorization"), self.rfile.read(length)))
                status = 404 if self.path.endswith("missing") else 201
                payload = b"" if status == 201 and self.command == "PUT" else b'{"message":"x"}'
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_PUT = respond  # noqa: N815

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            api = copier.UrllibApi("TOKEN-X", f"http://127.0.0.1:{server.server_port}")
            self.assertEqual(api.request("GET", "/a/missing").status, 404)
            put = api.request("PUT", "/a/b", {"k": "v"})
            self.assertEqual((put.status, put.data), (201, None))
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(seen[0][2], "Bearer TOKEN-X")
        self.assertEqual(json.loads(seen[1][3]), {"k": "v"})


class WorkflowFile(unittest.TestCase):
    text = WORKFLOW.read_text()

    def test_it_runs_on_dispatch_only(self) -> None:
        on = self.text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"^  ([a-z_]+):", on, re.M), ["workflow_dispatch"])
        self.assertRegex(on, r"dry_run:[\s\S]*?default: true")
        self.assertRegex(on, r"type: boolean")

    def test_no_token_permissions_and_a_main_only_job(self) -> None:
        self.assertRegex(self.text, r"(?m)^permissions: \{\}$")
        self.assertIn("    if: github.ref == 'refs/heads/main'\n", self.text)
        self.assertRegex(self.text, r"(?m)^    timeout-minutes: \d+$")
        self.assertNotRegex(self.text, r"(?m)^    environment:")
        self.assertEqual(len(re.findall(r"(?m)^  [a-z-]+:\n    name:", self.text)), 1)

    def test_every_action_is_pinned_by_sha(self) -> None:
        uses = re.findall(r"uses: (\S+)", self.text)
        self.assertTrue(uses)
        for ref in uses:
            self.assertRegex(ref, r"@[0-9a-f]{40}$")

    def test_the_secrets_passed_are_exactly_the_mapped_sources_and_the_token(self) -> None:
        passed = set(re.findall(r"\$\{\{ secrets\.([A-Z0-9_]+) \}\}", self.text))
        sources = {p.source for p in copier.PLACEMENTS}
        self.assertEqual(passed, sources | {copier.TOKEN_NAME})
        self.assertNotIn("secrets[", self.text)
        self.assertNotIn("toJSON(secrets", self.text)
        self.assertNotIn("secrets: inherit", self.text)

    def test_each_secret_is_passed_under_its_own_name(self) -> None:
        for name in re.findall(r"\$\{\{ secrets\.([A-Z0-9_]+) \}\}", self.text):
            self.assertIn(f"{name}: ${{{{ secrets.{name} }}}}", self.text)

    def test_the_secrets_reach_one_step_and_the_install_step_has_none(self) -> None:
        steps = re.split(r"(?m)^      - ", self.text)
        holders = [s for s in steps if re.search(r"secrets\.[A-Z]", s)]
        self.assertEqual(len(holders), 2)  # the copy step, and the verify step with the token only
        for step in steps:
            if "pip install" in step or "actions/checkout" in step:
                self.assertNotRegex(step, r"secrets\.[A-Z]")
        verify = [s for s in holders if "--verify" in s]
        self.assertEqual(len(verify), 1)
        self.assertEqual(re.findall(r"secrets\.([A-Z0-9_]+)", verify[0]), [copier.TOKEN_NAME])

    def test_nothing_is_written_to_a_summary_output_file_cache_or_artifact(self) -> None:
        for forbidden in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT", "GITHUB_ENV", "upload-artifact", "actions/cache", "set-output"):
            self.assertNotIn(forbidden, self.text)

    def test_the_dependency_install_is_pinned_and_hashed(self) -> None:
        self.assertIn("--require-hashes", self.text)
        requirements = (ROOT / ".github" / "scripts" / "copy-secrets-requirements.txt").read_text()
        self.assertRegex(requirements, r"(?m)^pynacl==\d+\.\d+\.\d+ \\$")
        for requirement in re.findall(r"(?m)^([a-z]\S*==\S+) \\$", requirements):
            block = requirements.split(requirement, 1)[1].split("\n\n", 1)[0]
            self.assertRegex(block, r"--hash=sha256:[0-9a-f]{64}")

    def test_the_script_is_run_from_main_checkout_with_dry_run_from_the_input(self) -> None:
        self.assertIn("DRY_RUN: ${{ inputs.dry_run }}", self.text)
        self.assertIn("python3 .github/scripts/copy_secrets_to_environments.py", self.text)


if __name__ == "__main__":
    unittest.main()

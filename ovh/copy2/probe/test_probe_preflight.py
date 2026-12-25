"""The OVHcloud role read before `up`, against a fake HTTP sender. No network."""

from __future__ import annotations

import json
import unittest
from collections.abc import Mapping
from pathlib import Path

from probe_preflight import PreflightError, check_role_read, read_stack_role

ENV: Mapping[str, str] = {
    "OVH_ENDPOINT": "ovh-eu",
    "OVH_CLOUD_PROJECT_SERVICE": "5dd5eda4165c48fa80428816500bc992",
    "OVH_CLIENT_ID": "client-id-value",
    "OVH_CLIENT_SECRET": "client-secret-value",
}
ROLE_URL = "https://eu.api.ovh.com/v1/cloud/project/5dd5eda4165c48fa80428816500bc992/role"
REQUIRED = "objectstore_operator"
# The role names the provider's v2.22.0 docs list (cloud_project_user, role_names).
PROVIDER_ROLES = [
    "administrator",
    "ai_training_operator",
    "ai_training_read",
    "authentication",
    "backup_operator",
    "compute_operator",
    "image_operator",
    "infrastructure_supervisor",
    "key-manager_operator",
    "key-manager_read",
    "load-balancer_operator",
    "network_operator",
    "network_security_operator",
    "objectstore_operator",
    "volume_operator",
]
STACK_TS = Path(__file__).resolve().parent.parent / "stack.ts"


def roles_answer(names: list[str]) -> str:
    """GET /cloud/project/{serviceName}/role answers cloud.role.Roles, per the published
    OVHcloud API (eu.api.ovh.com/1.0/cloud.json): an object, roles as objects with a name."""
    return json.dumps({"roles": [{"name": name} for name in names], "services": []})


class FakeSend:
    def __init__(
        self,
        token: int = 200,
        role: int = 200,
        token_body: str | None = None,
        roles: str | None = None,
    ) -> None:
        self.token = token
        self.role = role
        self.token_body = token_body
        self.roles = roles if roles is not None else roles_answer(PROVIDER_ROLES)
        self.calls: list[tuple[str, str, Mapping[str, str], bytes | None]] = []

    def __call__(self, method, url, headers, body):  # type: ignore[no-untyped-def]
        self.calls.append((method, url, headers, body))
        if method == "POST":
            if self.token_body is not None:
                return self.token, self.token_body
            return self.token, json.dumps({"access_token": "token-value-0001"})
        return self.role, self.roles


class RoleReadTests(unittest.TestCase):
    def test_a_token_then_a_role_read_with_it_passes(self) -> None:
        send = FakeSend()
        check_role_read(send, ENV, REQUIRED)
        self.assertEqual(["POST", "GET"], [c[0] for c in send.calls])
        self.assertEqual(ROLE_URL, send.calls[1][1])
        self.assertEqual("Bearer token-value-0001", send.calls[1][2]["Authorization"])
        self.assertIn(b"grant_type=client_credentials", send.calls[0][3] or b"")
        self.assertIn(b"scope=all", send.calls[0][3] or b"")

    def test_a_403_on_the_role_read_is_named_with_its_status(self) -> None:
        with self.assertRaises(PreflightError) as caught:
            check_role_read(FakeSend(role=403), ENV, REQUIRED)
        self.assertIn("this credential cannot read project roles: 403", str(caught.exception))

    def test_a_404_says_the_project_is_not_reachable(self) -> None:
        with self.assertRaises(PreflightError) as caught:
            check_role_read(FakeSend(role=404), ENV, REQUIRED)
        self.assertIn("cannot read project roles: 404", str(caught.exception))
        self.assertIn("not reachable", str(caught.exception))

    def test_a_refused_token_stops_before_the_role_read(self) -> None:
        send = FakeSend(token=401)
        with self.assertRaises(PreflightError) as caught:
            check_role_read(send, ENV, REQUIRED)
        self.assertIn("cannot get an access token: 401", str(caught.exception))
        self.assertEqual(["POST"], [c[0] for c in send.calls])

    def test_a_refused_token_names_the_oauth_error_code(self) -> None:
        with self.assertRaises(PreflightError) as caught:
            check_role_read(
                FakeSend(token=400, token_body='{"error":"invalid_client"}'), ENV, REQUIRED
            )
        self.assertIn("cannot get an access token: 400 (invalid_client)", str(caught.exception))

    def test_an_error_that_is_not_a_plain_code_is_not_repeated(self) -> None:
        for body in ('{"error":"Bad client-secret-value"}', "client-secret-value", "[]"):
            with self.assertRaises(PreflightError) as caught:
                check_role_read(FakeSend(token=400, token_body=body), ENV, REQUIRED)
            self.assertEqual("this credential cannot get an access token: 400", str(caught.exception))

    def test_a_token_answer_without_a_token_is_refused(self) -> None:
        with self.assertRaises(PreflightError):
            check_role_read(FakeSend(token_body="{}"), ENV, REQUIRED)

    def test_a_network_fault_is_named_by_type_and_carries_no_secret(self) -> None:
        def down(method, url, headers, body):  # type: ignore[no-untyped-def]
            raise ConnectionError("client-secret-value")

        with self.assertRaises(PreflightError) as caught:
            check_role_read(down, ENV, REQUIRED)
        text = str(caught.exception)
        self.assertIn("ConnectionError", text)
        self.assertNotIn("client-secret-value", text)

    def test_a_malformed_project_id_is_refused_before_any_request(self) -> None:
        send = FakeSend()
        env = {**ENV, "OVH_CLOUD_PROJECT_SERVICE": "../../x"}
        with self.assertRaises(PreflightError):
            check_role_read(send, env, REQUIRED)
        self.assertEqual([], send.calls)

    def test_an_unknown_endpoint_is_refused_before_any_request(self) -> None:
        send = FakeSend()
        with self.assertRaises(PreflightError):
            check_role_read(send, {**ENV, "OVH_ENDPOINT": "ovh-other"}, REQUIRED)
        self.assertEqual([], send.calls)

    def test_a_missing_client_secret_is_refused_before_any_request(self) -> None:
        send = FakeSend()
        with self.assertRaises(PreflightError):
            check_role_read(send, {**ENV, "OVH_CLIENT_SECRET": ""}, REQUIRED)
        self.assertEqual([], send.calls)

    def test_a_role_the_project_does_not_list_is_refused_and_the_listed_ones_are_named(self) -> None:
        send = FakeSend()
        with self.assertRaises(PreflightError) as caught:
            check_role_read(send, ENV, "objectstoreOperator")
        text = str(caught.exception)
        self.assertIn("'objectstoreOperator'", text)
        self.assertIn("objectstore_operator", text)
        self.assertEqual(["POST", "GET"], [c[0] for c in send.calls])

    def test_a_bare_list_answer_is_refused_and_names_its_shape_not_its_values(self) -> None:
        with self.assertRaises(PreflightError) as caught:
            check_role_read(FakeSend(roles=json.dumps(["objectstore_operator"])), ENV, REQUIRED)
        text = str(caught.exception)
        self.assertIn("list", text)
        self.assertNotIn("objectstore_operator", text)

    def test_an_object_without_a_roles_key_is_refused_and_names_its_keys(self) -> None:
        with self.assertRaises(PreflightError) as caught:
            check_role_read(FakeSend(roles='{"items": [{"name": "x"}]}'), ENV, REQUIRED)
        text = str(caught.exception)
        self.assertIn("'items'", text)
        self.assertNotIn("'x'", text)

    def test_a_roles_entry_without_a_name_is_refused(self) -> None:
        with self.assertRaises(PreflightError):
            check_role_read(FakeSend(roles='{"roles": [{"id": "1"}]}'), ENV, REQUIRED)

    def test_the_stack_role_is_read_from_its_one_declaration(self) -> None:
        self.assertEqual(REQUIRED, read_stack_role(STACK_TS))

    def test_the_stack_role_the_probe_sends_is_one_the_project_lists(self) -> None:
        self.assertIn(read_stack_role(STACK_TS), PROVIDER_ROLES)


if __name__ == "__main__":
    unittest.main()

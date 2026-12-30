"""Unit tests for the mail sink reader, this host's side.

The role puts a group, one account, a shared directory, a token's group and a static unit file on
the control-plane host. The controls in it are safety controls: who may read the sink's read token,
what the container may reach and publish, and when the unit may start. Each one is proven here by
sabotage, in the same run: the check is shown to pass on the files as shipped, then shown to fail,
naming its mechanism, on a copy of the files with that one mechanism broken.

A check that only passes proves nothing, so every sabotage below first asserts that the change it
makes landed in the text (a replacement that finds nothing would pass for the wrong reason).
"""

import re
import unittest
from collections.abc import Mapping

from sink_support import (
    HANDLERS,
    JOURNEY_DIR,
    MAIN_TASKS,
    READER,
    REFUSE_TASK,
    ROLE,
    SINK_DIR_TASK,
    SINK_GROUP,
    SINK_TASKS,
    TOKEN_PATH,
    VARS,
    DockerRun,
    Mount,
    _args,
    _changed,
    _common_findings,
    _environment,
    _flat,
    _items,
    _mapping,
    _named,
    _publish_findings,
    _resolved_vars,
    _tasks,
    _text,
    _truth,
    _Unit,
    _when,
    _written,
    handler_findings,
    mounts_of,
    parse_run,
)


def reader_findings(unit: str, values: Mapping[str, object]) -> list[str]:
    """Return every way the reader's unit breaks the contract; empty is a pass."""
    run = parse_run(_Unit(unit).exec_start())
    account = _mapping(values["control_plane_sink_reader_account"])
    user = f"{account['uid']}:{values['control_plane_sink_gid']}"
    findings = _common_findings(
        run, name="branchleft-sink-reader", user=user, pids="64", memory="96m"
    )
    findings += _publish_findings(
        run,
        address=str(values["control_plane_sink_reader_address"]),
        port=str(values["control_plane_sink_reader_port"]),
    )
    findings += _reader_mount_findings(run, values)
    if run.image != "${IMAGE}":
        findings.append(f"image is {run.image}")
    if run.command != ["node", "/app/services/broker/dist/testMailSinkMain.js"]:
        findings.append(f"command is {run.command}")
    return findings


def _reader_mount_findings(run: DockerRun, values: Mapping[str, object]) -> list[str]:
    """Return what is wrong with what the reader mounts and is told: the token and the sink only."""
    findings: list[str] = []
    wanted = [
        Mount(str(values["control_plane_sink_dir"]), "/var/lib/mail-sink", read_only=False),
        Mount(
            str(values["control_plane_journey_sink_token_file"]),
            "/run/journey/mail-sink-token",
            read_only=True,
        ),
    ]
    given = mounts_of(run)
    for mount in given:
        if mount not in wanted:
            findings.append(f"mounts {mount.source} to {mount.target}, which the reader may not")
    for mount in wanted:
        if mount not in given:
            findings.append(f"does not mount {mount.source} as {mount.target}")
    if len(given) != len(wanted):
        findings.append(f"mounts {len(given)} paths, not {len(wanted)}")
    if run.values("--env-file"):
        findings.append("reads an environment file")
    names = sorted(value.split("=", 1)[0] for value in run.values("--env"))
    allowed = [
        "SINK_DIR",
        "SINK_LISTEN_HOST",
        "SINK_PORT",
        "SINK_TOKEN_FILE",
        "SINK_WILDCARD_IN_CONTAINER",
    ]
    if names != allowed:
        findings.append(f"environment names are {names}, not {allowed}")
    for value in run.values("--env"):
        if re.search(r"DATABASE|SIGNING|SMTP|PASSWORD|LIFECYCLE", value):
            findings.append(f"environment {value.split('=', 1)[0]} names a worker secret")
    return findings


class TokenGuardTests(unittest.TestCase):
    """The read token is group-readable by the sink group alone, and its directory stays closed."""

    @staticmethod
    def findings(
        *, vars_text: str | None = None, main_text: str | None = None, sink_text: str | None = None
    ) -> list[str]:
        """Return every way the token or its directory is more open than the contract allows."""
        values = _resolved_vars(vars_text)
        found: list[str] = []
        tasks = _flat(_tasks(main_text or _text(MAIN_TASKS))) + _flat(
            _tasks(sink_text or _text(SINK_TASKS))
        )
        sink_group = str(values["control_plane_sink_group"])
        if sink_group != "mailsink" or values["control_plane_sink_gid"] != 10100:
            found.append(f"the sink group is {sink_group}:{values['control_plane_sink_gid']}")
        touched = 0
        for task in tasks:
            for module in ("file", "copy"):
                args = task.get(f"ansible.builtin.{module}")
                if not isinstance(args, Mapping):
                    continue
                path = args.get("path", args.get("dest"))
                if path == JOURNEY_DIR and (
                    args.get("owner"),
                    args.get("group"),
                    args.get("mode"),
                ) != ("root", "root", "0700"):
                    found.append(
                        "the journey directory is "
                        f"{args.get('owner')}:{args.get('group')} {args.get('mode')}, "
                        "not root:root 0700"
                    )
                if path != TOKEN_PATH:
                    continue
                touched += 1
                group = str(args.get("group"))
                mode = str(args.get("mode"))
                mode = str(values.get(mode.removeprefix("{{ ").removesuffix(" }}"), mode))
                group = str(values.get(group.removeprefix("{{ ").removesuffix(" }}"), group))
                if group not in {"root", sink_group}:
                    found.append(f"the token's group is {group}, not root or {sink_group}")
                if group == sink_group and mode != "0440":
                    found.append(f"the token's group may read it with mode {mode}, not 0440")
                if group == "root" and mode != "0400":
                    found.append(f"the token is root's with mode {mode}, not 0400")
                if args.get("owner") not in {"root", "{{ control_plane_sink_token_owner }}"}:
                    found.append(f"the token's owner is {args.get('owner')}, not root")
        if touched != 2:
            found.append(f"{touched} tasks set the token's attributes, not 2")
        return found

    def test_the_shipped_role_passes(self) -> None:
        self.assertEqual(self.findings(), [])

    def test_the_token_task_gives_the_sink_group_read_only_and_never_content(self) -> None:
        task = _named(_tasks(_text(SINK_TASKS)))[
            "Give the journey mail sink token to the sink group, read only"
        ]
        file = _args(task, "file")
        self.assertEqual(file["state"], "file")
        self.assertEqual(file["owner"], "{{ control_plane_sink_token_owner }}")
        self.assertEqual(file["group"], SINK_GROUP)
        self.assertEqual(file["mode"], "{{ control_plane_sink_token_mode }}")
        self.assertNotIn("content", file)
        self.assertEqual(_resolved_vars()["control_plane_sink_token_mode"], "0440")

    def test_the_directory_task_of_the_sink_is_root_and_the_group_and_setgid(self) -> None:
        task = _named(_tasks(_text(SINK_TASKS)))[SINK_DIR_TASK]
        file = _args(task, "file")
        self.assertEqual((file["owner"], file["group"]), ("root", SINK_GROUP))
        self.assertEqual(_resolved_vars()["control_plane_sink_dir_mode"], "2770")

    def test_the_sink_directory_is_made_with_no_journey_test_user(self) -> None:
        """The demo lifecycle worker is held off until this directory exists."""
        task = _named(_tasks(_text(SINK_TASKS)))[SINK_DIR_TASK]
        context: dict[str, object] = {
            "control_plane_journey_sink_token_wanted": False,
            "control_plane_sink_principals_present": True,
        }
        environment = _environment()
        self.assertTrue(all(_truth(environment, c, context) for c in _when(task)))

    def test_sabotage_the_token_group_is_another_group(self) -> None:
        red = self.findings(
            sink_text=_changed(
                _text(SINK_TASKS),
                "    owner: '{{ control_plane_sink_token_owner }}'\n"
                "    group: '{{ control_plane_sink_group }}'\n",
                "    owner: '{{ control_plane_sink_token_owner }}'\n    group: '1000'\n",
            )
        )
        self.assertTrue(any("the token's group is 1000" in finding for finding in red), red)

    def test_sabotage_the_token_mode_lets_others_read(self) -> None:
        for mode in ("0444", "0640", "0660", "0664"):
            with self.subTest(mode=mode):
                red = self.findings(
                    vars_text=_changed(
                        _text(VARS),
                        "control_plane_sink_token_mode: '0440'",
                        f"control_plane_sink_token_mode: '{mode}'",
                    )
                )
                self.assertTrue(any("not 0440" in finding for finding in red), red)

    def test_sabotage_the_sink_group_is_renamed(self) -> None:
        red = self.findings(
            vars_text=_changed(
                _text(VARS), "control_plane_sink_group: mailsink", "control_plane_sink_group: adm"
            )
        )
        self.assertTrue(any("the sink group is adm" in finding for finding in red), red)

    def test_sabotage_the_journey_directory_is_opened(self) -> None:
        text = _text(MAIN_TASKS)
        old = (
            "    path: '{{ control_plane_journey_dir }}'\n    state: directory\n    owner: root\n"
            "    group: root\n    mode: '0700'\n"
        )
        for mode in ("0750", "0755", "0710"):
            with self.subTest(mode=mode):
                red = self.findings(main_text=_changed(text, old, old.replace("0700", mode)))
                self.assertTrue(any("not root:root 0700" in finding for finding in red), red)

    def test_sabotage_a_task_loosens_the_token_a_second_time(self) -> None:
        text = _text(SINK_TASKS) + (
            "\n- name: Open the token\n  ansible.builtin.file:\n"
            "    path: '{{ control_plane_journey_sink_token_file }}'\n    state: file\n"
            "    owner: root\n    group: root\n    mode: '0444'\n"
        )
        red = self.findings(sink_text=text)
        self.assertTrue(any("tasks set the token's attributes" in finding for finding in red), red)
        self.assertTrue(any("root's with mode 0444" in finding for finding in red), red)


class ReaderPublishTests(unittest.TestCase):
    """The reader publishes one port on one private address, and never on every address."""

    def setUp(self) -> None:
        self.text = _text(READER)
        self.values = _resolved_vars()

    def publish(self, text: str) -> list[str]:
        """Return what is wrong with the reader's publish."""
        run = parse_run(_Unit(text).exec_start())
        return _publish_findings(
            run,
            address=str(self.values["control_plane_sink_reader_address"]),
            port=str(self.values["control_plane_sink_reader_port"]),
        )

    def test_the_shipped_unit_publishes_only_the_private_address(self) -> None:
        self.assertEqual(self.publish(self.text), [])
        run = parse_run(_Unit(self.text).exec_start())
        self.assertEqual(run.values("--publish"), ["10.20.1.50:8305:8305"])
        # The wildcard inside the container is the image's opt-in and is not a publish.
        self.assertIn("SINK_LISTEN_HOST=0.0.0.0", run.values("--env"))

    def test_the_address_and_port_are_the_ones_the_role_and_the_firewall_name(self) -> None:
        self.assertEqual(self.values["control_plane_sink_reader_address"], "10.20.1.50")
        self.assertEqual(self.values["control_plane_sink_reader_port"], 8305)
        policy = _text(
            ROLE.parent / "deploy_tooling" / "files" / "branchleft_docker_user_policy.py"
        )
        # The port itself is the firewall's own change, delivered first and held by its own tests
        # (the deploy_tooling role's); the address is the one thing this role must agree with.
        address = re.search(r'DEFAULT_PROTECTED_ADDRESS = "([^"]*)"', policy)
        self.assertIsNotNone(address)
        if address is not None:
            self.assertEqual(address.group(1), self.values["control_plane_sink_reader_address"])

    def test_sabotage_a_publish_on_every_address_is_caught(self) -> None:
        line = "    -p 10.20.1.50:8305:8305 \\\n"
        for name, spec in (
            ("no address", "8305:8305"),
            ("the wildcard", "0.0.0.0:8305:8305"),
            ("a short form", "8305"),
            ("loopback and not the private address", "127.0.0.1:8305:8305"),
        ):
            with self.subTest(sabotage=name):
                red = self.publish(_changed(self.text, line, f"    -p {spec} \\\n"))
                self.assertTrue(any("publish" in finding for finding in red), red)

    def test_sabotage_a_second_publish_is_caught(self) -> None:
        line = "    -p 10.20.1.50:8305:8305 \\\n"
        red = self.publish(_changed(self.text, line, line + "    -p 8306:8306 \\\n"))
        self.assertTrue(any("publish is" in finding for finding in red), red)

    def test_sabotage_publish_all_and_the_host_network_are_caught(self) -> None:
        line = "    -p 10.20.1.50:8305:8305 \\\n"
        red = self.publish(_changed(self.text, line, line + "    -P \\\n"))
        self.assertIn("publishes every exposed port", red)
        red = self.publish(_changed(self.text, line, line + "    --network host \\\n"))
        self.assertTrue(any("joins none" in finding for finding in red), red)


class ReaderMountTests(unittest.TestCase):
    """The reader mounts the token file and the sink directory and nothing else."""

    def setUp(self) -> None:
        self.text = _text(READER)
        self.values = _resolved_vars()

    def test_the_shipped_unit_passes_every_check_of_the_contract(self) -> None:
        self.assertEqual(reader_findings(self.text, self.values), [])

    def test_the_two_mounts_and_their_modes(self) -> None:
        mounts = mounts_of(parse_run(_Unit(self.text).exec_start()))
        self.assertEqual(
            sorted((m.source, m.target, m.read_only) for m in mounts),
            [
                (
                    "/var/lib/branchleft/control-plane/journey/mail-sink-token",
                    "/run/journey/mail-sink-token",
                    True,
                ),
                ("/var/lib/branchleft/mail-sink", "/var/lib/mail-sink", False),
            ],
        )

    def test_the_unit_is_gated_on_the_token_and_restarts_on_failure(self) -> None:
        unit = _Unit(self.text)
        self.assertEqual(
            unit.lines("ConditionPathExists"),
            [str(self.values["control_plane_journey_sink_token_file"])],
        )
        self.assertEqual(unit.lines("Restart"), ["on-failure"])
        self.assertEqual(unit.lines("Type"), ["simple"])

    def test_sabotage_a_worker_file_is_mounted_into_the_reader(self) -> None:
        anchor = "    --env SINK_LISTEN_HOST=0.0.0.0 \\\n"
        for name, mount in (
            (
                "the database address",
                "/etc/branchleft/control-plane/provisioner-database-url,target=/run/x/database-url,readonly",
            ),
            (
                "the signing key",
                "/etc/branchleft/demo-lifecycle/broker-signing-key,target=/run/x/key,readonly",
            ),
            (
                "the mail login",
                "/etc/branchleft/control-plane/portal-support/smtp-password,target=/run/x/pw,readonly",
            ),
            (
                "the whole journey directory",
                "/var/lib/branchleft/control-plane/journey,target=/run/j",
            ),
            ("the state directory", "/var/lib/branchleft/demo-lifecycle,target=/run/s"),
        ):
            with self.subTest(mounted=name):
                text = _changed(
                    self.text, anchor, f"    --mount type=bind,source={mount} \\\n" + anchor
                )
                red = reader_findings(text, self.values)
                self.assertTrue(any("which the reader may not" in finding for finding in red), red)

    def test_sabotage_the_token_is_mounted_writable(self) -> None:
        text = (
            _changed(self.text, "mail-sink-token,readonly", "mail-sink-token")
            if ("mail-sink-token,readonly" in self.text)
            else _changed(
                self.text,
                "/run/journey/mail-sink-token,readonly \\\n",
                "/run/journey/mail-sink-token \\\n",
            )
        )
        red = reader_findings(text, self.values)
        self.assertTrue(any("does not mount" in finding for finding in red), red)

    def test_sabotage_a_worker_setting_reaches_the_reader(self) -> None:
        anchor = "    --env SINK_LISTEN_HOST=0.0.0.0 \\\n"
        for setting in (
            "LIFECYCLE_DATABASE_URL_FILE=/run/x",
            "LIFECYCLE_BROKER_KEY_FILE=/run/x",
            "LIFECYCLE_SMTP_PASSWORD_FILE=/run/x",
        ):
            with self.subTest(setting=setting):
                red = reader_findings(
                    _changed(self.text, anchor, f"    --env {setting} \\\n" + anchor), self.values
                )
                self.assertTrue(any("worker secret" in finding for finding in red), red)

    def test_sabotage_an_environment_file_is_read(self) -> None:
        anchor = "    --env SINK_LISTEN_HOST=0.0.0.0 \\\n"
        red = reader_findings(
            _changed(
                self.text,
                anchor,
                "    --env-file /etc/branchleft/demo-lifecycle/lifecycle.env \\\n" + anchor,
            ),
            self.values,
        )
        self.assertIn("reads an environment file", red)

    def test_sabotage_the_container_gets_more_than_it_needs(self) -> None:
        anchor = "    --read-only --cap-drop ALL --security-opt no-new-privileges:true \\\n"
        for name, replacement in (
            ("read-write root", "    --cap-drop ALL --security-opt no-new-privileges:true \\\n"),
            ("every capability", "    --read-only --security-opt no-new-privileges:true \\\n"),
            ("new privileges", "    --read-only --cap-drop ALL \\\n"),
            ("a capability added", anchor + "    --cap-add NET_ADMIN \\\n"),
            ("the privileged flag", anchor + "    --privileged \\\n"),
        ):
            with self.subTest(sabotage=name):
                red = reader_findings(_changed(self.text, anchor, replacement), self.values)
                self.assertTrue(red, name)


class PullNeverTests(unittest.TestCase):
    """The unit may not fetch an image: the one it runs arrived with the deploy that pinned it."""

    def test_the_unit_refuses_to_pull_and_a_unit_without_it_is_red(self) -> None:
        values = _resolved_vars()
        text = _text(READER)
        self.assertEqual(reader_findings(text, values), [])
        for name, replacement in (("it is dropped", ""), ("it says always", "--pull always ")):
            with self.subTest(sabotage=name):
                red = reader_findings(
                    _changed(text, "--pull never --name", replacement + "--name"), values
                )
                self.assertTrue(any("--pull" in finding for finding in red), red)


class HealthCheckTests(unittest.TestCase):
    """The image's baked health check is switched off: this process does not serve its probe."""

    def test_the_unit_switches_the_health_check_off_and_a_unit_without_it_is_red(self) -> None:
        values = _resolved_vars()
        text = _text(READER)
        self.assertEqual(reader_findings(text, values), [])
        red = reader_findings(_changed(text, "--no-healthcheck ", ""), values)
        self.assertTrue(any("--no-healthcheck" in finding for finding in red), red)


def start_findings(text: str) -> list[str]:
    """Return each task that starts the reader on every run, not on the run that enabled it."""
    found: list[str] = []
    for task in _tasks(text):
        module = task.get("ansible.builtin.systemd_service")
        if isinstance(module, Mapping) and module.get("state") == "started":
            if "control_plane_sink_reader_enable is changed" not in _when(task):
                found.append(f"{task['name']} starts the reader on every run")
    return found


class CheckModeAndRepeatTests(unittest.TestCase):
    """A plan does not fail on a unit that is not there yet, and a second apply changes nothing."""

    def test_the_restart_handler_leaves_check_mode_alone_and_red_without_the_guard(self) -> None:
        text = _text(HANDLERS)
        self.assertEqual(handler_findings(text), [])
        anchor = "{{ control_plane_sink_reader_unit_name }}'\n    state: restarted\n  when:\n"
        red = handler_findings(_changed(text, anchor + "    - not ansible_check_mode\n", anchor))
        self.assertEqual(red, ["Restart the sink reader may run in check mode"])

    def test_the_reader_is_started_only_on_the_run_that_enabled_it_and_red_otherwise(self) -> None:
        text = _text(SINK_TASKS)
        self.assertEqual(start_findings(text), [])
        red = start_findings(
            _changed(text, "    - control_plane_sink_reader_enable is changed\n", "")
        )
        self.assertEqual(
            red, ["Start the sink reader on the run that enabled it starts the reader on every run"]
        )

    def test_the_enable_task_is_the_one_the_start_waits_on(self) -> None:
        tasks = _named(_tasks(_text(SINK_TASKS)))
        enable = tasks["Enable the sink reader when its token file is there"]
        self.assertEqual(enable["register"], "control_plane_sink_reader_enable")
        self.assertNotIn("state", _args(enable, "systemd_service"))


class StartConditionTests(unittest.TestCase):
    """The unit is skipped, not failed, on an image without the program, and follows the stack."""

    STACK = "branchleft-compose@control-plane.service"

    @staticmethod
    def findings(unit: str, values: Mapping[str, object]) -> list[str]:
        """Return every way the unit's start condition and its tie to the stack's unit are wrong."""
        parsed = _Unit(unit)
        found: list[str] = []
        entrypoint = str(values["control_plane_sink_reader_entrypoint"])
        conditions = parsed.lines("ExecCondition")
        if len(conditions) != 1:
            return [f"{len(conditions)} ExecCondition lines, not 1"]
        check = parse_run(parsed.exec_line("ExecCondition"))
        if check.image != "${IMAGE}":
            found.append(f"ExecCondition runs {check.image}, not the pinned image")
        if check.values("--entrypoint") != ["test"] or check.command != ["-f", entrypoint]:
            found.append(f"ExecCondition does not run test -f {entrypoint}")
        if check.values("--pull") != ["never"]:
            found.append("ExecCondition may pull an image")
        if check.values("--network") != ["none"]:
            found.append("ExecCondition has a network")
        if "--rm" not in check.flags:
            found.append("ExecCondition leaves its container behind (no --rm)")
        if check.values("--cap-drop") != ["ALL"]:
            found.append("ExecCondition keeps capabilities (no --cap-drop ALL)")
        for option in ("--mount", "--publish", "--env", "--env-file", "--volume"):
            if check.values(option):
                found.append(f"ExecCondition is given {option}")
        run = parse_run(parsed.exec_start())
        if run.command != ["node", entrypoint]:
            found.append(f"ExecStart runs {run.command}, not node {entrypoint}")
        if parsed.lines("PartOf") != [StartConditionTests.STACK]:
            found.append(f"PartOf is {parsed.lines('PartOf')}")
        if StartConditionTests.STACK not in " ".join(parsed.lines("After")).split():
            found.append("the unit does not start after the stack's unit")
        if parsed.lines("WantedBy") != [StartConditionTests.STACK]:
            found.append(f"WantedBy is {parsed.lines('WantedBy')}")
        return found

    def setUp(self) -> None:
        self.values = _resolved_vars()
        self.text = _text(READER)

    def test_the_shipped_unit_passes(self) -> None:
        self.assertEqual(self.findings(self.text, self.values), [])

    def test_the_program_the_condition_tests_is_the_one_the_unit_runs(self) -> None:
        self.assertEqual(
            self.values["control_plane_sink_reader_entrypoint"],
            "/app/services/broker/dist/testMailSinkMain.js",
        )

    def test_sabotage_the_condition_is_taken_out(self) -> None:
        line = next(
            line
            for line in self.text.splitlines(keepends=True)
            if line.startswith("ExecCondition=")
        )
        red = self.findings(_changed(self.text, line, ""), self.values)
        self.assertEqual(red, ["0 ExecCondition lines, not 1"])

    def test_sabotage_the_condition_tests_another_file_or_may_pull(self) -> None:
        for name, old, new in (
            ("another file", "-f /app/services/broker/dist/testMailSinkMain.js", "-f /app/x.js"),
            ("a pull", "--pull never --network none", "--network none"),
            ("a network", "--network none", "--network host"),
            ("no --rm", "--rm --pull never --network none", "--pull never --network none"),
            (
                "capabilities",
                "--network none --read-only --cap-drop ALL",
                "--network none --read-only",
            ),
        ):
            with self.subTest(sabotage=name):
                red = self.findings(_changed(self.text, old, new), self.values)
                self.assertTrue(any("ExecCondition" in finding for finding in red), red)

    def test_sabotage_the_unit_is_not_tied_to_the_stack(self) -> None:
        for name, old, new in (
            ("no PartOf", f"PartOf={self.STACK}\n", ""),
            ("no WantedBy", f"WantedBy={self.STACK}", "WantedBy=multi-user.target"),
            ("no ordering", f"After=docker.service {self.STACK}", "After=docker.service"),
        ):
            with self.subTest(sabotage=name):
                red = self.findings(_changed(self.text, old, new), self.values)
                self.assertTrue(red, name)


class UnitFileTests(unittest.TestCase):
    """The unit is a static file that agrees with the constants the role holds."""

    def test_the_unit_is_not_a_template_and_the_tasks_copy_it_from_files(self) -> None:
        text = _text(READER)
        self.assertNotIn("{{", text)
        self.assertNotIn("{%", text)
        tasks = _tasks(_text(SINK_TASKS))
        sources = [
            str(_args(task, "copy")["src"])
            for task in tasks
            if "ansible.builtin.copy" in task and "src" in _args(task, "copy")
        ]
        self.assertEqual(sources, ["branchleft-sink-reader.service"])
        self.assertFalse(any("ansible.builtin.template" in task for task in tasks))
        for task in tasks:
            if "src" in _mapping(task.get("ansible.builtin.copy", {})):
                copy = _args(task, "copy")
                self.assertEqual(
                    (copy["owner"], copy["group"], copy["mode"]), ("root", "root", "0644")
                )

    def test_the_unit_alone_has_its_diff_hidden(self) -> None:
        tasks = _tasks(_text(SINK_TASKS))
        hidden = {
            str(_args(task, "copy")["src"])
            for task in tasks
            if task.get("diff") is False and "src" in _mapping(task.get("ansible.builtin.copy", {}))
        }
        self.assertEqual(hidden, {"branchleft-sink-reader.service"})

    def test_the_ids_in_the_unit_are_the_roles_constants(self) -> None:
        values = _resolved_vars()
        account = _mapping(values["control_plane_sink_reader_account"])
        self.assertEqual((account["name"], account["uid"]), ("sink-reader", 10101))
        self.assertEqual(values["control_plane_sink_gid"], 10100)
        self.assertIn(f"--user {account['uid']}:{values['control_plane_sink_gid']}", _text(READER))

    def test_the_paths_and_the_address_in_the_unit_are_the_roles_constants(self) -> None:
        values = _resolved_vars()
        reader = _text(READER)
        for name in (
            "control_plane_journey_sink_token_file",
            "control_plane_sink_dir",
            "control_plane_sink_reader_address",
            "control_plane_sink_reader_entrypoint",
        ):
            self.assertIn(str(values[name]), reader, name)
        self.assertEqual(values["control_plane_sink_unit_dir"], "/etc/systemd/system")
        self.assertEqual(values["control_plane_sink_reader_unit_name"], READER.name)

    def test_the_unit_takes_the_image_the_deploy_wrapper_pinned(self) -> None:
        record = str(_resolved_vars()["control_plane_image_record"])
        self.assertEqual(_Unit(_text(READER)).lines("EnvironmentFile"), [record])
        self.assertEqual(parse_run(_Unit(_text(READER)).exec_start()).image, "${IMAGE}")

    def test_the_unit_names_a_line_the_plan_scan_would_withhold(self) -> None:
        pattern = re.compile(
            r"(passw(or)?d|passphrase|secret|token|api[_-]?key|private[_-]?key|credential)"
            r'[A-Za-z0-9_.-]*"?\s*[:=]\s*"?[^\s"]{4,}',
            re.IGNORECASE | re.ASCII,
        )
        self.assertTrue(any(pattern.search(line) for line in _text(READER).splitlines()))

    def test_the_check_reads_the_command_and_not_a_comment_about_the_wildcard(self) -> None:
        run = parse_run(_Unit(_text(READER)).exec_start())
        self.assertEqual(run.unknown, [])
        self.assertEqual(run.image, "${IMAGE}")


def _conditions(task: Mapping[str, object]) -> list[str]:
    """Return the conditions of an assert task, as the role writes them."""
    return [str(item) for item in _items(_args(task, "assert")["that"])]


class AccountTests(unittest.TestCase):
    """The group and the account are made at fixed ids, system, with no login and no home."""

    def setUp(self) -> None:
        self.tasks = _named(_tasks(_text(SINK_TASKS)))
        self.values = _resolved_vars()

    def test_the_group_and_the_account(self) -> None:
        group = _args(self.tasks["Create the sink group at its fixed id"], "group")
        self.assertEqual(group["name"], "{{ control_plane_sink_group }}")
        self.assertEqual(group["gid"], "{{ control_plane_sink_gid }}")
        self.assertIs(group["system"], True)
        user = _args(self.tasks["Create the reader's account at its fixed id"], "user")
        self.assertEqual(user["name"], "{{ control_plane_sink_reader_account.name }}")
        self.assertEqual(user["uid"], "{{ control_plane_sink_reader_account.uid }}")
        self.assertEqual(user["group"], "{{ control_plane_sink_group }}")
        self.assertIs(user["system"], True)
        self.assertIs(user["create_home"], False)
        self.assertEqual(user["shell"], "{{ control_plane_sink_shell }}")
        self.assertEqual(user["home"], "/nonexistent")
        self.assertNotIn("groups", user)
        self.assertNotIn("password", user)
        self.assertEqual(self.values["control_plane_sink_shell"], "/usr/sbin/nologin")

    def test_a_held_name_or_id_is_refused_and_the_right_one_is_not(self) -> None:
        refusal = self.tasks[REFUSE_TASK]
        environment = _environment()

        def passes(item: Mapping[str, object], entry: object) -> bool:
            context: dict[str, object] = {
                "item": item,
                "control_plane_sink_entry": entry,
                "control_plane_sink_gid": 10100,
                "control_plane_sink_shell": "/usr/sbin/nologin",
            }
            return all(_truth(environment, c, context) for c in _conditions(refusal))

        account = {"database": "passwd", "name": "sink-reader", "id": 10101}
        right = ["sink-reader", "10101", "10100", "", "/nonexistent", "/usr/sbin/nologin"]
        self.assertTrue(passes({"item": account}, None))
        self.assertTrue(passes({"item": account}, right))
        for name, entry in (
            ("another uid", [right[0], "999", *right[2:]]),
            ("another primary group", [*right[:2], "999", *right[3:]]),
            ("a login shell", [*right[:5], "/bin/bash"]),
        ):
            with self.subTest(held=name):
                self.assertFalse(passes({"item": account}, entry))
        group = {"database": "group", "name": "mailsink", "id": 10100}
        self.assertTrue(passes({"item": group}, ["mailsink", "10100", ""]))
        self.assertFalse(passes({"item": group}, ["mailsink", "999", ""]))

    def test_sabotage_the_id_check_is_taken_out(self) -> None:
        refusal = self.tasks[REFUSE_TASK]
        environment = _environment()
        weakened = [c for c in _conditions(refusal) if "item.item.id" not in c]
        self.assertEqual(len(weakened), len(_conditions(refusal)) - 1)
        context: dict[str, object] = {
            "item": {"item": {"database": "passwd", "name": "sink-reader", "id": 10101}},
            "control_plane_sink_entry": [
                "sink-reader",
                "999",
                "10100",
                "",
                "/nonexistent",
                "/usr/sbin/nologin",
            ],
            "control_plane_sink_gid": 10100,
            "control_plane_sink_shell": "/usr/sbin/nologin",
        }
        self.assertTrue(all(_truth(environment, c, context) for c in weakened))
        self.assertFalse(all(_truth(environment, c, context) for c in _conditions(refusal)))

    def test_the_lookup_and_the_refusal_come_before_anything_is_created(self) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(SINK_TASKS))]
        refusal = names.index(REFUSE_TASK)
        lookup = "Look up the sink group and the reader's account by name before either is made"
        self.assertLess(names.index(lookup), refusal)
        self.assertLess(refusal, names.index("Create the sink group at its fixed id"))
        self.assertLess(
            names.index("Create the sink group at its fixed id"),
            names.index("Create the reader's account at its fixed id"),
        )

    def test_the_refusal_names_the_account_and_the_ids_and_nothing_secret(self) -> None:
        message = _mapping(self.tasks[REFUSE_TASK]["ansible.builtin.assert"])["fail_msg"]
        self.assertIn("control_plane[sink-id-held]", str(message))
        self.assertNotIn("password", str(message).lower())


class OrderTests(unittest.TestCase):
    """Where the new tasks sit, and what restarts what."""

    IMPORT = "Put the mail sink reader on the host"

    def test_the_tasks_come_after_the_isolation_policy_and_before_the_nextcloud_comparison(
        self,
    ) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(MAIN_TASKS))]
        imported = names.index(self.IMPORT)
        self.assertLess(
            names.index("Apply the isolation policy when its reconciler or its unit changed"),
            imported,
        )
        self.assertLess(
            imported, names.index("Record Nextcloud after the deploy and fail if it changed")
        )
        task = _tasks(_text(MAIN_TASKS))[imported]
        self.assertEqual(task["ansible.builtin.import_tasks"], "_sink_reader.yml")

    def test_sabotage_the_tasks_before_the_policy_are_caught(self) -> None:
        text = _text(MAIN_TASKS)
        block = f"- name: {self.IMPORT}\n  ansible.builtin.import_tasks: _sink_reader.yml\n"
        moved = _changed(text, block, "").replace(
            "- name: Install the DOCKER-USER isolation reconciler\n",
            block + "- name: Install the DOCKER-USER isolation reconciler\n",
        )
        names = [str(task.get("name")) for task in _tasks(moved)]
        self.assertLess(
            names.index(self.IMPORT),
            names.index("Apply the isolation policy when its reconciler or its unit changed"),
        )

    def test_the_order_inside_the_file(self) -> None:
        names = [str(task.get("name")) for task in _tasks(_text(SINK_TASKS))]
        order = [
            "Create the reader's account at its fixed id",
            SINK_DIR_TASK,
            "Give the journey mail sink token to the sink group, read only",
            "Look at the journey mail sink token after its group is set",
            "Install the sink reader's unit, whose diff is not shown",
            "Load the unit before it is handled",
            "Enable the sink reader when its token file is there",
            "Start the sink reader on the run that enabled it",
        ]
        positions = [names.index(name) for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_the_reader_runs_where_the_token_is_and_not_elsewhere(self) -> None:
        tasks = _named(_tasks(_text(SINK_TASKS)))
        environment = _environment()
        start = tasks["Enable the sink reader when its token file is there"]
        first = tasks["Start the sink reader on the run that enabled it"]
        hold = tasks["Hold the sink reader stopped and disabled when its token file is not there"]
        for ready in (True, False):
            context: dict[str, object] = {
                "control_plane_start_units": True,
                "control_plane_sink_reader_unit_stat": {"stat": {"exists": True}},
                "control_plane_sink_reader_ready": ready,
                "control_plane_sink_reader_enable": {"changed": True},
            }
            self.assertEqual(all(_truth(environment, c, context) for c in _when(start)), ready)
            self.assertEqual(all(_truth(environment, c, context) for c in _when(first)), ready)
            self.assertEqual(all(_truth(environment, c, context) for c in _when(hold)), not ready)
        expression = str(_written("control_plane_sink_reader_ready"))
        for wanted, token, expected in (
            (True, True, "True"),
            (True, False, "False"),
            (False, True, "False"),
            (False, False, "False"),
        ):
            rendered = environment.from_string(expression).render(
                control_plane_journey_sink_token_wanted=wanted,
                control_plane_sink_token_final={"stat": {"exists": token}},
            )
            self.assertEqual(rendered.strip(), expected, (wanted, token))

    def test_every_systemd_task_waits_for_the_switch_that_leaves_systemd_alone(self) -> None:
        for task in [*_tasks(_text(SINK_TASKS)), *_tasks(_text(HANDLERS))]:
            if "ansible.builtin.systemd_service" in task and "daemon_reload" not in _args(
                task, "systemd_service"
            ):
                self.assertIn(
                    "control_plane_start_units | ansible.builtin.bool", _when(task), task["name"]
                )

    def test_the_unit_change_notifies_a_reload_and_the_restart(self) -> None:
        tasks = _named(_tasks(_text(SINK_TASKS)))
        self.assertEqual(
            tasks["Install the sink reader's unit, whose diff is not shown"]["notify"],
            ["Reload systemd manager", "Restart the sink reader"],
        )
        self.assertIn("Restart the sink reader", _named(_tasks(_text(HANDLERS))))

    def test_enabling_the_reader_is_the_only_thing_that_links_it_to_the_stack(self) -> None:
        tasks = _named(_tasks(_text(SINK_TASKS)))
        enable = _args(
            tasks["Enable the sink reader when its token file is there"], "systemd_service"
        )
        hold = _args(
            tasks["Hold the sink reader stopped and disabled when its token file is not there"],
            "systemd_service",
        )
        self.assertIs(enable["enabled"], True)
        self.assertIs(hold["enabled"], False)

    def test_no_task_runs_a_program_removes_a_file_or_reads_a_secret(self) -> None:
        forbidden = {"command", "shell", "script", "raw", "slurp", "lineinfile", "fetch"}
        for task in _tasks(_text(SINK_TASKS)):
            modules = {key.rsplit(".", 1)[-1] for key in task if key.startswith("ansible.builtin.")}
            self.assertEqual(modules & forbidden, set(), task["name"])
            file = task.get("ansible.builtin.file")
            if isinstance(file, Mapping):
                self.assertNotEqual(file.get("state"), "absent", task["name"])
        self.assertNotIn(
            "no_log",
            _text(SINK_TASKS).replace(
                "Nothing here runs a container, makes a secret or reads one", ""
            ),
        )


if __name__ == "__main__":
    unittest.main()

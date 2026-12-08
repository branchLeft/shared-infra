"""Converge one role at several commits in ONE container, snapshot after each, and compare.

Spike tool, not part of the harness. It reuses the harness's own refusals and environment
(local engine only, scenario limits, unique run id, pinned collections) and drives the same
Molecule commands the harness runs: create, prepare, converge, destroy. It adds only what the
harness does not do: converge more than once at different commits, and snapshot in between.

Usage (from the spike worktree, with the harness virtualenv's python):

    python scripts/rollback_spike/run_rollback_experiment.py \
        --experiment-tree <detached worktree of the repo> --role control_plane \
        --sequence A,B,A --fresh A --out <dir> [--extra-var NAME=VALUE ...]

A, B are commit ids. The experiment tree is checked out at each commit in turn, and Molecule runs
from the role directory inside it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Mapping
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "ansible" / "harness"))

import run_harness as harness

PROBE = HERE / "container_probe.py"
RECAP = re.compile(
    r"^\S+\s*:\s+ok=(\d+)\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)",
    re.MULTILINE,
)


def sh(
    argv: list[str], cwd: Path, env: Mapping[str, str], stdin: Path | None = None
) -> tuple[int, str]:
    """Run a command, return its exit status and combined output."""
    handle = stdin.open("rb") if stdin is not None else None
    try:
        done = subprocess.run(
            argv,
            cwd=cwd,
            env=dict(env),
            stdin=handle if handle is not None else subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    finally:
        if handle is not None:
            handle.close()
    return done.returncode, done.stdout.decode("utf-8", "replace") + done.stderr.decode(
        "utf-8", "replace"
    )


def checkout(tree: Path, commit: str, env: Mapping[str, str]) -> None:
    """Detach the experiment tree at a commit."""
    code, out = sh(
        ["git", "-C", str(tree), "checkout", "--detach", "--force", commit], tree, env
    )
    if code != 0:
        raise SystemExit(f"checkout {commit} failed: {out}")


def snapshot(container: str, env: Mapping[str, str], tree: Path) -> dict[str, object]:
    """Return the probe's snapshot of the running container."""
    code, out = sh(
        ["docker", "exec", "-i", container, "python3", "-"], tree, env, stdin=PROBE
    )
    if code != 0:
        raise SystemExit(f"probe failed: {out[-2000:]}")
    loaded: dict[str, object] = json.loads(out)
    return loaded


def drive(
    label: str,
    commits: list[str],
    tree: Path,
    role: str,
    tools: Path,
    work: Path,
    out: Path,
    extra: list[str],
) -> list[dict[str, object]]:
    """Create one container, converge it at each commit in turn, snapshot after each, destroy."""
    run_id = uuid.uuid4().hex[:12]
    base: Mapping[str, str] = dict(os.environ)
    env = harness.role_environment(base, work, tools, run_id)
    container = f"role-test-{run_id}"
    role_dir = tree / "ansible" / "roles" / role
    molecule = str(tools / "molecule")
    results: list[dict[str, object]] = []
    checkout(tree, commits[0], env)
    problems = harness.check_scenarios(role_dir)
    if problems:
        raise SystemExit("scenario-limits: " + "; ".join(problems))
    try:
        for step in (["create"], ["prepare"]):
            code, text = sh([molecule, *step, "-s", "default"], role_dir, env)
            (out / f"{label}-{step[0]}.log").write_text(text, encoding="utf-8")
            if code != 0:
                raise SystemExit(f"{label} {step[0]} failed, see log")
        for index, commit in enumerate(commits, start=1):
            checkout(tree, commit, env)
            args = [molecule, "converge", "-s", "default"]
            if extra:
                args += ["--", *[item for pair in extra for item in ("-e", pair)]]
            code, text = sh(args, role_dir, env)
            (out / f"{label}-converge-{index}-{commit[:8]}.log").write_text(
                text, encoding="utf-8"
            )
            recap = RECAP.findall(text)
            results.append(
                {
                    "label": label,
                    "step": index,
                    "commit": commit,
                    "converge_rc": code,
                    "recap_ok_changed_unreach_failed": recap[-1] if recap else None,
                }
            )
            if code != 0:
                break
            snap = snapshot(container, env, tree)
            (out / f"{label}-snap-{index}-{commit[:8]}.json").write_text(
                json.dumps(snap, sort_keys=True), encoding="utf-8"
            )
    finally:
        sh([molecule, "destroy", "-s", "default"], role_dir, env)
    return results


def main(argv: list[str]) -> int:
    """Run the sequence in one container and the fresh single-commit container."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--experiment-tree", type=Path, required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument(
        "--sequence", required=True, help="comma list of commits, one container"
    )
    parser.add_argument(
        "--fresh", default="", help="commit for a fresh container (empty: none)"
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--extra-var", action="append", default=[], help="NAME=VALUE passed as -e"
    )
    args = parser.parse_args(argv)
    refusal = harness.refuse_remote_engine(dict(os.environ))
    if refusal:
        print(f"refused: {refusal}")
        return 2
    tools = Path(sys.executable).parent
    args.out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="rollback-spike-"))
    tree = args.experiment_tree.resolve()
    env0 = harness.role_environment(dict(os.environ), work, tools, "collections")
    done, _ = harness.install_collections(tools, harness.run_command, env0)
    if done.returncode != 0:
        print(done.stdout + done.stderr)
        return 1
    summary: list[dict[str, object]] = []
    summary += drive(
        "seq",
        args.sequence.split(","),
        tree,
        args.role,
        tools,
        work,
        args.out,
        args.extra_var,
    )
    if args.fresh:
        summary += drive(
            "fresh",
            [args.fresh],
            tree,
            args.role,
            tools,
            work,
            args.out,
            args.extra_var,
        )
    (args.out / "summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

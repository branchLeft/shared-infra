#!/usr/bin/env python3
"""Record the Pulumi previews the nightly drift check judges, case by case, and assert each verdict.

Run only in CI (the pulumi-real-preview job of .github/workflows/ci.yml). It makes a throwaway project
in a temporary directory with a file backend under that directory, a made-up passphrase and a cleared
environment, and brings up a small stack and a stack it reads. For each case it runs the same commands
as .github/workflows/pulumi-drift-check.yml, in the same order, then the same two judging steps:
`pulumi_drift_verdict.py filter` and `plan-has-changes.py` (the pinned action's own script), and
`pulumi_drift_verdict.py check`. It asserts the verdict each case must get, and records the files.

It refuses to start if a cloud credential or a backend URL is set in the environment, and no
environment variable reaches Pulumi except the ones it sets here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

PULUMI_VERSION = "3.278.0"
TYPESCRIPT_VERSION = "7.0.2"
REFUSED_ENVIRONMENT = ("HCLOUD_TOKEN", "AWS_ACCESS_KEY_ID", "PULUMI_ACCESS_TOKEN", "PULUMI_BACKEND_URL")
PASSPHRASE = "scratch-passphrase-not-a-secret"
STACK = "production"
UPSTREAM = "upstream"
CONFIG_KEYS = ("valueA", "bName", "dropB", "extra", "message", "boom")
PLAN_SCRIPT = Path(".github", "actions", "plan-has-changes", "plan-has-changes.py")
PREVIEW_FILE = "preview.json"
FILTERED_FILE = "preview-no-refresh.json"
PLAN_FILE = "preview-plan.json"
# The drift check's preview commands (pulumi-drift-check.yml), as its run lines spell them. The unit
# tests find each one in that workflow, so the two cannot drift apart.
PREVIEW_COMMAND = f"pulumi preview --stack {STACK} --refresh --json > preview.json"
SAVE_PLAN_COMMAND = f"pulumi preview --stack {STACK} --refresh --save-plan preview-plan.json > /dev/null"
SAVE_PLAN_FALLBACK = f"|| pulumi preview --stack {STACK} --save-plan preview-plan.json > /dev/null"


class Abort(Exception):
    """The recording cannot run. The message names what failed, never a value."""


@dataclass(frozen=True)
class Case:
    name: str
    expected: str
    config: tuple[tuple[str, str | None], ...] = ()
    behind_back: str | None = None


CASES = (
    Case("unchanged", "CLEAN"),
    Case("update", "DRIFT", config=(("valueA", "beta"),)),
    Case("create", "DRIFT", config=(("extra", "true"),)),
    Case("delete", "DRIFT", config=(("dropB", "true"),)),
    Case("replace", "DRIFT", config=(("bName", "b2.txt"),)),
    # The recorded stack is read by no other stack, so only its outputs changing is CLEAN with a note.
    Case("output_only", "CLEAN", config=(("message", "bye"),)),
    Case("throws", "UNREADABLE", config=(("boom", "true"),)),
    Case("behind_back", "DRIFT", behind_back="tampered"),
)


@dataclass(frozen=True)
class Context:
    work: Path
    project: Path
    run: Path
    record: Path
    env: dict[str, str]
    verdict_script: Path
    plan_script: Path


def refused_variables(environ: Mapping[str, str]) -> list[str]:
    """The names, never the values, of refused variables that are set."""
    return [name for name in REFUSED_ENVIRONMENT if name in environ]


def scratch_env(work: Path, path: str) -> dict[str, str]:
    return {
        "PATH": path,
        "HOME": str(work / "home"),
        "PULUMI_HOME": str(work / "home" / ".pulumi"),
        "PULUMI_CONFIG_PASSPHRASE": PASSPHRASE,
        "PULUMI_SKIP_UPDATE_CHECK": "true",
        "PROBE_DIR": str(work / "probe"),
    }


def state_fingerprint(exported: str) -> str:
    """The sha256 of a state export as canonical JSON with its deployment manifest left out, as the
    drift check's `jq -S -c 'del(.deployment.manifest)'` makes it. Empty if the text is no export."""
    try:
        state = json.loads(exported)
    except ValueError:
        return ""
    if not isinstance(state, dict):
        return ""
    deployment = state.get("deployment")
    if isinstance(deployment, dict):
        deployment.pop("manifest", None)
    canonical = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def read_pairs(path: Path) -> dict[str, str]:
    """The `key=value` lines a step wrote to its GitHub output file, the first `=` splitting."""
    pairs: dict[str, str] = {}
    if not path.exists():
        return pairs
    for line in path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            pairs[key] = value
    return pairs


def cli(ctx: Context, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["pulumi", *args], cwd=ctx.project, env=ctx.env, capture_output=True, text=True, check=False
    )


def must(result: subprocess.CompletedProcess[str], what: str) -> None:
    """Stop with the failing command's last output, so the CI log shows the cause, not only the summary."""
    if result.returncode != 0:
        lines = (result.stdout + "\n" + result.stderr).strip().splitlines()
        print(f"::group::{what}: last output")
        print("\n".join(lines[-60:]))
        print("::endgroup::")
        raise Abort(f"{what} failed with exit {result.returncode}")


def fingerprint(ctx: Context) -> str:
    return state_fingerprint(cli(ctx, "stack", "export", "--stack", STACK).stdout)


def stack_name(ctx: Context, short: str) -> str:
    listing = cli(ctx, "stack", "ls", "--json")
    must(listing, "listing the stacks")
    try:
        stacks = json.loads(listing.stdout)
    except ValueError as error:
        raise Abort("the stack listing is not JSON") from error
    for entry in stacks if isinstance(stacks, list) else []:
        name = entry.get("name") if isinstance(entry, dict) else None
        if isinstance(name, str) and name.split("/")[-1] == short:
            return name
    raise Abort(f"the stack {short} is not in the listing")


def setup(ctx: Context, template: Path) -> None:
    """The throwaway project: the program compiled from the template, the pinned packages, a file backend."""
    ctx.project.mkdir(parents=True)
    ctx.run.mkdir(parents=True)
    (ctx.work / "probe").mkdir()
    (ctx.work / "home" / ".pulumi").mkdir(parents=True)
    (ctx.work / "state").mkdir()
    shutil.copyfile(template / "index.ts", ctx.project / "index.ts")
    (ctx.project / "package.json").write_text(
        json.dumps({"name": "drift-probe", "private": True, "main": "index.js"}), encoding="utf-8"
    )
    # `typescript: false`: the program is compiled to JavaScript below, and the runtime must not look for
    # a TypeScript loader in the project (typescript 7 has no compiler API for it).
    (ctx.project / "Pulumi.yaml").write_text(
        "name: drift-probe\n"
        "runtime:\n"
        "  name: nodejs\n"
        "  options:\n"
        "    typescript: false\n"
        "description: CI recording of real previews. Local file backend.\n",
        encoding="utf-8",
    )
    compiler = ctx.work / "compiler"
    compiler.mkdir()
    (compiler / "package.json").write_text(json.dumps({"name": "compiler", "private": True}), encoding="utf-8")
    # --legacy-peer-deps: @pulumi/pulumi declares an optional peer typescript below 7, which npm refuses
    # to resolve beside the pinned typescript 7; pnpm in the hetzner project accepts it the same way.
    install = subprocess.run(
        [
            "npm",
            "install",
            "--no-audit",
            "--no-fund",
            "--no-package-lock",
            "--legacy-peer-deps",
            "--save-exact",
            f"@pulumi/pulumi@{PULUMI_VERSION}",
        ],
        cwd=ctx.project,
        env=ctx.env,
        capture_output=True,
        text=True,
        check=False,
    )
    must(install, "npm install of the pinned Pulumi SDK")
    compiler_install = subprocess.run(
        ["npm", "install", "--no-audit", "--no-fund", "--no-package-lock", "--save-exact", f"typescript@{TYPESCRIPT_VERSION}"],
        cwd=compiler,
        env=ctx.env,
        capture_output=True,
        text=True,
        check=False,
    )
    must(compiler_install, "npm install of the pinned compiler")
    compile_ = subprocess.run(
        [
            str(compiler / "node_modules" / ".bin" / "tsc"),
            "--strict",
            "--module",
            "nodenext",
            "--target",
            "es2022",
            "--outDir",
            ".",
            "index.ts",
        ],
        cwd=ctx.project,
        env=ctx.env,
        capture_output=True,
        text=True,
        check=False,
    )
    must(compile_, "compiling the program")
    version = cli(ctx, "version")
    must(version, "pulumi version")
    if version.stdout.strip() != f"v{PULUMI_VERSION}":
        raise Abort(f"the Pulumi CLI is not v{PULUMI_VERSION}")
    must(cli(ctx, "login", f"file://{ctx.work / 'state'}"), "pulumi login to the file backend")
    must(cli(ctx, "stack", "init", UPSTREAM), "stack init upstream")
    must(cli(ctx, "stack", "init", STACK), "stack init production")
    must(cli(ctx, "up", "--stack", UPSTREAM, "--yes", "--skip-preview"), "pulumi up upstream")
    upstream_ref = stack_name(ctx, UPSTREAM)
    must(cli(ctx, "config", "set", "--stack", STACK, "upstreamRef", upstream_ref), "setting upstreamRef")
    must(cli(ctx, "up", "--stack", STACK, "--yes", "--skip-preview"), "pulumi up production")


def apply_case(ctx: Context, case: Case) -> None:
    for key, value in case.config:
        if value is None:
            cli(ctx, "config", "rm", "--stack", STACK, key)
        else:
            must(cli(ctx, "config", "set", "--stack", STACK, key, value), f"setting {key}")
    if case.behind_back is not None:
        (ctx.work / "probe" / "a.txt").write_text(case.behind_back, encoding="utf-8")


def reset_case(ctx: Context) -> None:
    for key in CONFIG_KEYS:
        cli(ctx, "config", "rm", "--stack", STACK, key)
    (ctx.work / "probe" / "a.txt").write_text("alpha", encoding="utf-8")


def run_tool(ctx: Context, name: str, script: Path, args: list[str], env: dict[str, str]) -> None:
    """One judging step, its output kept as `<name>.log` beside the files it reads, and shown when it
    fails to leave its answer (a missing answer is an error here, not a verdict)."""
    result = subprocess.run(
        [sys.executable, "-I", str(script), *args], cwd=ctx.run, env=env, capture_output=True, text=True, check=False
    )
    text = f"exit {result.returncode}\n--- stdout\n{result.stdout}\n--- stderr\n{result.stderr}\n"
    (ctx.run / f"{name}.log").write_text(text, encoding="utf-8")


def fresh_directory(path: Path) -> None:
    """An empty directory at `path`: nothing a case left behind (a plan answer, a summary) can answer for the next."""
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)


def judge(ctx: Context, case: Case) -> dict[str, str]:
    """One case's preview, as the drift check's steps record it, then its judgement."""
    apply_case(ctx, case)
    run = ctx.run
    fresh_directory(run)
    before = fingerprint(ctx)
    preview = cli(ctx, "preview", "--stack", STACK, "--refresh", "--json")
    outcome = "success" if preview.returncode == 0 else "failure"
    (run / PREVIEW_FILE).write_text(preview.stdout, encoding="utf-8")
    plan = str(run / PLAN_FILE)
    saved = cli(ctx, "preview", "--stack", STACK, "--refresh", "--save-plan", plan)
    if saved.returncode != 0:
        cli(ctx, "preview", "--stack", STACK, "--save-plan", plan)
    after = fingerprint(ctx)
    run_tool(
        ctx,
        "filter",
        ctx.verdict_script,
        ["filter", "--preview", str(run / PREVIEW_FILE), "--out", str(run / FILTERED_FILE)],
        ctx.env,
    )
    has_out = run / "has-changes.txt"
    summary = run / "plan-summary.md"
    run_tool(
        ctx,
        "plan",
        ctx.plan_script,
        [str(run / FILTERED_FILE), plan, "--github-output", str(has_out), "--github-summary", str(summary)],
        ctx.env,
    )
    has_changes = read_pairs(has_out).get("has_changes", "")
    verdict_out = run / "verdict-output.txt"
    verdict_out.write_text("", encoding="utf-8")
    verdict_env = ctx.env | {
        "PREVIEW_OUTCOME": outcome,
        "HAS_CHANGES": has_changes,
        "PLAN_SUMMARY": str(summary),
        "STATE_BEFORE": before,
        "STATE_AFTER": after,
    }
    run_tool(
        ctx,
        "check",
        ctx.verdict_script,
        [
            "check",
            "--stack",
            STACK,
            "--preview",
            str(run / PREVIEW_FILE),
            "--filtered",
            str(run / FILTERED_FILE),
            "--github-output",
            str(verdict_out),
            "--github-summary",
            str(run / "verdict-summary.md"),
        ],
        verdict_env,
    )
    verdict = read_pairs(verdict_out)
    result = {
        "case": case.name,
        "expected": case.expected,
        "verdict": verdict.get("verdict", "missing"),
        "counts": verdict.get("counts", ""),
        "reason": verdict.get("reason", ""),
        "detail": verdict.get("detail", ""),
        "preview_outcome": outcome,
        "has_changes": has_changes,
        "state_unchanged": str(before == after and before != ""),
    }
    case_dir = ctx.record / case.name
    case_dir.mkdir(parents=True, exist_ok=True)
    for name in (PREVIEW_FILE, FILTERED_FILE, PLAN_FILE, "filter.log", "plan.log", "check.log"):
        if (run / name).exists():
            shutil.copyfile(run / name, case_dir / name)
    if "verdict" not in verdict or not has_changes:
        for step in ("plan", "check"):
            text = (run / f"{step}.log").read_text(encoding="utf-8") if (run / f"{step}.log").exists() else ""
            print(f"::group::{case.name}: the {step} step left no answer")
            print("\n".join(text.splitlines()[-40:]))
            print("::endgroup::")
    (case_dir / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    reset_case(ctx)
    return result


def table(results: list[dict[str, str]]) -> str:
    lines = [
        "| Case | Expected | Verdict | Preview | Has changes | Changes by operation | Why |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in results:
        why = item["reason"] + (f": {item['detail']}" if item["detail"] else "")
        lines.append(
            f"| {item['case']} | {item['expected']} | {item['verdict']} | {item['preview_outcome']} "
            f"| {item['has_changes']} | {item['counts']} | {why} |"
        )
    return "\n".join(lines) + "\n"


def check_pinned_commands(workflow: Path) -> None:
    text = workflow.read_text(encoding="utf-8")
    for command in (PREVIEW_COMMAND, SAVE_PLAN_COMMAND, SAVE_PLAN_FALLBACK):
        if command not in text:
            raise Abort(f"{workflow.name} no longer has the command this recording repeats")


def record(args: argparse.Namespace) -> int:
    refused = refused_variables(os.environ)
    if refused:
        print("refusing to start: these variables are set: " + ", ".join(refused))
        return 2
    check_pinned_commands(args.workflow)
    # The judging steps run inside the per-run directory, so every path they take must be absolute.
    args.template = args.template.resolve()
    args.verdict_script = args.verdict_script.resolve()
    args.plan_checkout = args.plan_checkout.resolve()
    work = Path(args.work).resolve()
    ctx = Context(
        work=work,
        project=work / "project",
        run=work / "run",
        record=Path(args.record_dir).resolve(),
        env=scratch_env(work, os.environ.get("PATH", "")),
        verdict_script=args.verdict_script,
        plan_script=args.plan_checkout / PLAN_SCRIPT,
    )
    ctx.record.mkdir(parents=True, exist_ok=True)
    setup(ctx, args.template)
    results = [judge(ctx, case) for case in CASES]
    failures = [item for item in results if item["verdict"] != item["expected"]]
    text = table(results)
    (ctx.record / "summary.md").write_text(text, encoding="utf-8")
    (ctx.record / "summary.json").write_text(json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")
    print(text)
    for item in failures:
        print(f"::error::{item['case']}: expected {item['expected']}, got {item['verdict']}: {item['reason']}")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--work", required=True, help="an empty directory for the throwaway project")
    parser.add_argument("--record-dir", required=True)
    parser.add_argument("--template", type=Path, required=True, help="the directory holding index.ts")
    parser.add_argument("--verdict-script", type=Path, required=True)
    parser.add_argument(
        "--plan-checkout", type=Path, required=True, help="the github-workflows checkout at the pinned revision"
    )
    parser.add_argument("--workflow", type=Path, required=True, help="pulumi-drift-check.yml")
    args = parser.parse_args(argv)
    try:
        return record(args)
    except Abort as error:
        print(f"::error::{error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())

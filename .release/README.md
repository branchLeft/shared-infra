# Release fragments

A released surface in this repository that has no npm package records each change here, one fragment per pull request. The surfaces are listed in `scripts/release_changeset_gate.py` (`SURFACES`). Today that is the edge Caddy image, built from `hetzner/edge/Dockerfile`. The `hetzner-host` package has its own changeset setup under `hetzner-host/.changeset/`.

## Format

`.release/<slug>.md`, any slug not already taken:

```markdown
---
bump: patch
---

One line saying what changes for the edge host.
```

- `bump` is the only front matter key: `major`, `minor`, `patch` or `none`. `none` is the opt-out for a change that releases nothing a caller sees.
- The summary after the front matter is required.
- This README is not a fragment.

## What needs a fragment

A pull request that changes a listed surface path adds one valid fragment. The gate also refuses a malformed fragment in any pull request. It counts only a fragment the pull request adds; editing one already on `main` does not satisfy it.

The gate is `scripts/release_changeset_gate.py`, run in CI by the `release-changeset-gate` job. See `docs/RELEASING.md`.

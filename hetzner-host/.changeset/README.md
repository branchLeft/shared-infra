# hetzner-host changesets

Every pull request that changes anything under `hetzner-host/` adds one changeset file here.
The `hetzner-host changeset gate` CI check (`scripts/hetzner_host_changeset_gate.py`) refuses
it otherwise. An empty changeset is the no-release marker.

## Writing a changeset

Run from `hetzner-host/`, with the changesets CLI pinned to the version the release workflow
uses (3.2.0):

```bash
npx --yes @changesets/cli@3.2.0 add
```

or, for a change that releases nothing:

```bash
npx --yes @changesets/cli@3.2.0 add --empty
```

The CLI is not a dependency of this package, so `pnpm-lock.yaml` does not change. The file is
plain markdown with front matter, so it can also be written by hand:

```markdown
---
'@branchleft/hetzner-host': patch
---

One line for the changelog.
```

## What happens after merge

`hetzner-host-release.yml` keeps one "Version Packages" pull request open while changesets are
pending. Merging it consumes them and bumps `hetzner-host/package.json`. Its merge then cuts the
annotated tag `hetzner-host-vX.Y.Z` with the release App's token. That tag starts
`publish-hetzner-host.yml`, which publishes to GitHub Packages. No person pushes the tag.

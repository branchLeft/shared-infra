# Releasing

Two things in this repository are released. Each records its changes in a fragment that a pull request adds, and a CI gate refuses a pull request that changes the released thing without one.

| Released thing                               | Fragment                                                 | Gate                                                                        | Release                                                                                                                    |
| -------------------------------------------- | -------------------------------------------------------- | --------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `hetzner-host` package                       | `hetzner-host/.changeset/*.md` (Changesets front matter) | `scripts/hetzner_host_changeset_gate.py`, job `hetzner-host-changeset-gate` | `hetzner-host-release.yml` opens a "Version Packages" pull request; merging it cuts `hetzner-host-vX.Y.Z`, which publishes |
| Edge Caddy image (`hetzner/edge/Dockerfile`) | `.release/<slug>.md` (`bump:` and a summary)             | `scripts/release_changeset_gate.py`, job `release-changeset-gate`           | Started by hand from `main` (`publish-edge-caddy.yml`) with a revision; the tag is `caddy-<version>-<revision>`            |

## Adding a change

- `hetzner-host`: run `npx --yes @changesets/cli@3.2.0 add` (or `--empty`) in `hetzner-host/`. The format is in `hetzner-host/.changeset/README.md`.
- Edge Caddy image: add `.release/<slug>.md` with `bump: patch` (or `minor`, `major`, or `none` when a caller cannot see the change). The format is in `.release/README.md`.

The gates count only a fragment the pull request adds. Neither gate's release consumes fragments in CI; the `hetzner-host` release is the one that consumes its changesets.

## Proving a gate

Run the gate against a branch that changes the released surface with no fragment (it must fail), then with a fragment (it must pass):

```bash
python3 scripts/release_changeset_gate.py --base origin/main
python3 -m unittest scripts/test_release_changeset_gate.py
python3 scripts/release_changeset_gate.py --self-test
```

The `hetzner-host` gate is tested by `scripts/test_hetzner_host_changeset_gate.py`.

## Not in this repository's release path

`ansible/` is applied to hosts by the release workflow (`release.yml`). It is not a versioned package and has no fragment.

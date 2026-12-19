# Comments moved from `test_third_party_images.py`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `from __future__ import annotations`)

```text
Hold every third-party image a host runs to a register: delivered by push, checked by digest.

The owner's decision of 4 December 2026: a host gets third-party images by the same control-plane
push that delivers our own, holds no registry credential for them and has no Docker Hub account.
This test makes the decision a control in three parts.

1. Every digest-pinned reference to a third-party image that a host runs is listed in
   `third_party_images.yml`, with the hosts that run it. An image added without an entry is red.
2. Each entry says `route: push` and `check: digest`. Any other route, an exemption among them, is
   red, so no image is left out of the push or run unchecked on arrival.
3. Every place a host pulls an image itself is listed under `pull_sites` with what ends it. A new
   one is red, and the list may not grow past `PULL_SITE_CEILING`, so the count only falls.

A reference is third-party unless it is fully qualified under ghcr.io/branchleft/, so a bare name,
a Docker Hub name and a host-local label are all third-party. A third-party image named by tag
alone, in an image position, is red: it has no digest to check on arrival. The scan skips tests,
fixtures, Molecule, docs, workflows, `scripts/` proofs and `mail/`, which is the owner's.

A host pulls by `docker pull`, `image pull` and `compose pull`; by `docker run`, `create` and
`compose up`, `run` and `create`, which fetch a missing image; by `--pull` or `pull_policy` set to
always or missing; and by the `PULL_MODULES` Ansible modules. Each counts as a pull site unless it
says it never pulls: `--pull never` on the command, `pull: never` on the module, or a `docker_image`
`source` of build, load or local.
```

## Block 2 (above `return not reference.split("@", 1)[0].startswith(OWN_PREFIX)`)

```text
True unless the image is fully qualified under ghcr.io/branchleft/.

Our images are always written with their registry and organisation. A bare name (`nginx`), a
Docker Hub name and a host-local label all name something we did not publish.
```

## Block 3 (above `statements: list[str] = []`)

```text
Each command as one string, whatever way the file spreads it over lines.

A line continued by a backslash, a list or call left open across lines, and an argv written as
a block list of `- docker` then `- pull` each become one statement. A task's `name:` is prose
and is dropped.
```

## Block 4 (above `count = 0 if javascript else _module_pulls(lines)`)

```text
How many commands or module calls in the lines make a host pull an image.

In Python only an argv list (`[docker, "run"]`) or unit text (`ExecStart=docker ...`) is a
command; a docstring, a comment or a message that says "docker run" is not.
```

## Block 5 (above `rest = text[verb.end() :]`)

```text
True when the command says `--pull never` among its options, before the image.

A run or create ends its options at the first word that is not a flag or a flag's value, which
is the image; `--pull never` after the image is an argument to the container, not to docker.
```

# Comment narrative for `render_shim_env.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-7)

```text
Renders /etc/mailgun-shim/env for the shim image shim-compose.yml pins.

Run by the shim deploy step (63) on every deploy. The contract table, the two
kinds of secret and every refusal are explained in render_shim_env.md beside
this file. Never prints a secret, or any string containing it, to stdout or stderr.
```

## Block 2 (source lines 110-119)

```text
Pure. Scans SERVICE_CREDENTIALS_PATH's own 'label:secret' per-line
format for `label`, mirroring
provision_website_submission_credential.py's _load_recorded_secret --
same malformed-line failure mode (a disk-full mid-append or a
hand-edited file could leave a line with no ':' at all), reported the
same way rather than as a raw ValueError from an unpacking split().
Takes the file's text directly (not a path) so this stays testable
without touching the filesystem; `path` is only used to make a raised
error message point somewhere real.
```

## Block 3 (source lines 155-162)

```text
Appends 'label:secret\\n' to `path`, mirroring
provision_website_submission_credential.py's _record_secret: an append,
never a rewrite, so every other script's own line already in this file
is untouched. Creates the file at mode 600 if it doesn't exist yet --
this script may be the first thing to ever write to it on a fresh host,
unlike every 6x-provision-*.sh caller, which assumes the file (or
nothing) is already there.
```

## Block 4 (source lines 174-180)

```text
Returns `label`'s secret from `credentials_path` if one is already
recorded there; otherwise generates a fresh token, appends it, and
returns the new value. A missing file is treated as empty rather than
an error -- unlike every other secret this repo provisions, this one
has no upstream system that must run first. Used only by a contract
with mint=true.
```

## Block 5 (source lines 215-220)

```text
Pure. The exact contents of /etc/mailgun-shim/env for a contract -- one KEY=value
per line, no quoting or escaping beyond that (docker compose's
`env_file` parser doesn't expect shell-style quoting, and none of these
values contain characters that would need it -- every secret here is
url-safe by construction, see provision_mailboxes.py and generate_drain_token).
```

## Block 6 (source lines 226-232)

```text
Writes `contents` to `path` atomically at mode 600: a temp file in
the same directory (so the final os.replace is same-filesystem, hence
atomic), created via mkstemp -- which is already mode 600 from the
moment it exists, never briefly world-readable the way a plain write
followed by a later os.chmod would be -- explicitly re-asserted here
anyway so that guarantee doesn't silently depend on mkstemp's default.
```

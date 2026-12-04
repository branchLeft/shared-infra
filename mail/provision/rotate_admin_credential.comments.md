# Comment narrative for `rotate_admin_credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-12)

```text
Rotates the Stalwart admin password via x:AccountPassword/set and
verifies the swap (old credential dead, new one live) without ever
printing either value -- run this any time the admin credential in
STALWART_CREDENTIALS_PATH needs rotating (compromise, routine hygiene,
handover). Not part of the base run sequence: rotation is a deliberate one-off
action, not a state to reconcile towards on every re-run.

Usage: python3 rotate_admin_credential.py
Prints only a final ROTATED / FAILED status line -- never a secret value,
on success or failure.
```

## Block 2 (source lines 31-38)

```text
Writes `contents` to `path` atomically at mode 600, mirroring
render_shim_env.py's write_env_file_atomic: a temp file in the same
directory (so the final os.replace is same-filesystem, hence atomic),
created via mkstemp -- which is already mode 600 from the moment it
exists, never briefly at whatever mode `path` happened to carry before
-- explicitly re-asserted here anyway so that guarantee doesn't
silently depend on mkstemp's default.
```

## Block 3 (source lines 160-160)

```text
Stage the new secret durably before the server is asked to change it.
```

## Block 4 (source lines 163-163)

```text
`currentSecret` is required even though the caller is already authenticated via basic auth as this
same account -- Stalwart treats a password change as needing proof of the current password
regardless, not just a valid session (confirmed: omitting it returns a "forbidden"
x:AccountPassword/set response, not a silent no-op).
```

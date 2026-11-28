# Comment narrative for `verify-archive-passphrase.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 37-47)

```text
Pulumi's wording for the failures this script is built to tell apart, most
specific first. All three are matched against a captured stream that is
never printed, so a change in Pulumi's phrasing degrades to INCONCLUSIVE --
loud and unverified -- rather than to a false PASS.

`cipher: message authentication failed` is its own case rather than a
variant of "incorrect passphrase": it is what a ciphertext that does not
authenticate under the derived key produces, which happens either because
the passphrase is wrong or because the archive has been corrupted. Both
readings mean the archive does not open, so it fails closed -- but the
reported detail names both rather than asserting the passphrase is at fault.
```

## Block 2 (source lines 82-87)

```text
How many times `name` appears as a key anywhere in `obj`.

Same shape as the structural check recorded against the archive set, so
the two agree on what they are counting. It counts keys, never values --
a value is exactly what must not be read here.
```

## Block 3 (source lines 110-115)

```text
Read an archive's structure, without decrypting anything.

Raises `ArchiveError` for every shape that cannot be evidence for the
wind-down precondition, so those never reach the Pulumi stages and never
get reported as a passphrase verdict.
```

## Block 4 (source lines 175-189)

```text
Run `pulumi`, returning `(returncode, stdout, stderr)`.

stdout goes to `/dev/null` unless a caller explicitly asks for it. Only
`whoami` does, and its output is a username and a backend URL. Everything
that handles a deployment runs with stdout discarded, so no future edit to
a subcommand's flags can start a decrypted value on its way to a terminal.

stderr is always captured and is returned for *classification* only --
every caller matches it against known markers and none of them prints it.
With the correct passphrase, a corrupt archive makes Pulumi quote a
character of the decrypted plaintext in its error.

Seam for the unit tests, which stub this rather than invoking a real
binary.
```

## Block 5 (source lines 203-210)

```text
The environment every Pulumi invocation gets.

`PULUMI_CONFIG_PASSPHRASE` outranks `PULUMI_CONFIG_PASSPHRASE_FILE`, so an
operator who happens to have the plain variable exported would have the
whole verification silently run against that value instead of the escrowed
one -- and pass. It is removed and its absence asserted rather than
assumed.
```

## Block 6 (source lines 232-238)

```text
Name the kind of Pulumi failure a captured stderr describes.

Returns `passphrase`, `authentication`, `deployment` or `unknown`. The
caller decides what each means for the stage it is in, because the same
marker carries a different verdict at `stack init` (where only the salt is
in play) than at `stack import` (where the archive's own ciphertext is).
```

## Block 7 (source lines 246-254)

```text
Prove, from Pulumi rather than from this file, which backend it resolved.

`child_env` sets the backend, but an ambient `~/.pulumi/credentials.json`
login or a `backend.url` pinned in a project file are both ways for the
effective backend to differ from the one intended, and the failure mode is
a command addressing live state. `whoami --verbose` reports what Pulumi
actually resolved, and this refuses to continue unless it is the scratch
directory created moments ago.
```

## Block 8 (source lines 322-326)

```text
The URN identity check is meaningless in a throwaway backend,
and letting it fire would produce a non-zero exit that has to
be told apart from a decryption failure. Decryption happens
while the deployment is deserialised, which is before any URN
is compared, so forcing past that check cannot mask it.
```

## Block 9 (source lines 367-374)

```text
Reject an empty passphrase before anything is invoked.

An empty passphrase is a usage error, not a verdict. Reporting it as FAIL
would tell the operator their escrowed passphrase is wrong when what
actually happened is that nothing was supplied -- the same shape as the
zsh `read -rs -p` trap, where the prompt never appears and the variable is
left empty. The file itself is not modified; Pulumi reads it directly.
```

## Block 10 (source lines 381-386)

```text
Whitespace-only, not just zero-length: Pulumi strips a trailing newline
from this file, so a file written with `echo` and nothing else -- which
is what the zsh trap leaves behind -- is an *empty* passphrase to Pulumi.
It reports that as an incorrect passphrase, which would arrive here as
"your escrowed passphrase does not work" when nothing was supplied at
all.
```

## Block 11 (source lines 392-401)

```text
Prompt without echo and write the passphrase to a 0600 file.

A file rather than an environment value, matching the migration runbook,
and never an argument -- an argument is visible in the process table and
in shell history.

Entered once, not twice. A confirmation loop is right when a passphrase is
being *created* and a typo becomes permanent; here a typo must be allowed
to fail the check, which is the whole point.
```

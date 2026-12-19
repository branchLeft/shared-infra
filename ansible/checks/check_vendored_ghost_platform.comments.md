# Comment narrative for `check_vendored_ghost_platform.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-17)

```text
Check demo1's vendored files are the bytes ghost-platform has at the pinned commit.

demo1_build and demo1_egress_spool carry copies of ghost-platform files under
files/ghost-platform, at the paths they have upstream, and pin each copy's sha256 in this
repository. The role holds a file to its pin on the host, and test_demo1_no_github_fetch holds the
file list to the pins, but a file and its pin changed together pass both. This check closes that:
it reads each role's `<role>_source_sha`, fetches that commit of branchLeft/ghost-platform, and
fails, naming the file, when any vendored file differs from the same path at that commit by even
one byte, or when the commit has no such file.

The bytes are read with `git cat-file blob`, so no checkout filter (line endings, attributes)
can make a changed file look the same. A role with no vendored file fails too: a check that
compares nothing passes everything.

The fetch is the runner's, over HTTPS, of one public commit and no credential; demo1's own
allowlist is untouched. `--upstream ROLE=DIR` reads the commit from a local clone instead.
```

## Block 2 (source lines 46-50)

```text
    Stop the check with a message.

    Raises:
        VendoredCheckError: always, carrying the message.
```

## Block 3 (source lines 55-59)

```text
    Run git in ``repo`` and return the completed process, whatever its status.

    Raises:
        VendoredCheckError: git cannot be run or does not finish.
```

## Block 4 (source lines 77-81)

```text
    Return the commit ``<role>_source_sha`` names in the role's defaults or vars.

    A role whose defaults must hold only empty host inputs keeps its pin in vars. A file that is
    absent is not read; at least one of the two must exist, and the pin must be in exactly one
    place across both. See check_vendored_ghost_platform.comments.md, block 4.

    Raises:
        VendoredCheckError: neither file exists, one cannot be read, or the pin is not exactly one
            40-hex commit across both.
```

## Block 5 (source lines 127-131)

```text
    Fetch the one commit ``sha`` from ``url`` into a new repository in ``into`` and return it.

    Raises:
        VendoredCheckError: the commit cannot be fetched.
```

## Block 6 (source lines 158-162)

```text
    Parse ``ROLE=DIR`` arguments.

    Raises:
        VendoredCheckError: an argument is not ROLE=DIR for one of the two roles.
```

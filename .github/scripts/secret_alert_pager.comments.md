# Comment narrative for `secret_alert_pager.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-25)

```text
Page the owner once for each new open secret-scanning alert on a public repository.

Run by .github/workflows/secret-alert-pager.yml every five minutes. It lists the
organisation's open alerts with hide_secret=true, keeps those on public repositories, and
sends one ntfy page per alert it has not paged before. A page names the repository, the alert
number and the kind of secret, with a link to the alert, and never carries the secret.

The set of paged alerts is a JSON file the workflow keeps in an actions/cache entry. An alert
is identified by "<repository full name>:<number>", because numbers repeat across repositories.
The file being absent is the only cold-start signal: the run then pages alerts created in the
last fifteen minutes and records every older open alert without paging it. A file that is
present but unreadable stops the run, because treating it as cold would re-page.

Before the first page of a run, or before the cold-start backlog is written, the run tells the
workflow that the file will change, so the workflow saves the cache even if the run then dies.
For each alert the page is sent first and its key is written to the file straight after, so a
failed send is retried next run. An alert can be paged twice in three cases:
  - the process dies between a successful send and the write of its key;
  - the write raises after a successful send: the key is not recorded, the run fails loudly, and
    the next run pages that alert again;
  - the cache save fails after a changed run: the workflow's verification step turns the run red,
    and the next run restores the older cache entry, which lacks that run's alerts, and pages
    them again.
```

## Block 2 (source lines 146-150)

```text
        Return the response for any status.

        Raises:
            HttpTransportError: no response arrived (connection, TLS or timeout failure).
```

## Block 3 (source lines 180-185)

```text
    Read and check the environment once, at start.

    Raises:
        PagerConfigError: a variable is missing, empty, or not usable; the message names the
            variable and never shows a value.
```

## Block 4 (source lines 240-248)

```text
    Parse one page of the listing into alerts on public repositories.

    Returns the alerts and the number of items skipped because the repository is not
    confirmed public (private, or visibility missing or not a boolean).

    Raises:
        AlertPayloadError: the body is not a JSON array of well-formed alert objects. The
            message names the field and never shows any value.
```

## Block 5 (source lines 327-334)

```text
    List every open alert on a public repository of the organisation, newest first.

    Raises:
        AlertReadError: GitHub answered non-2xx (a 403 included), no answer came, a next link
            points anywhere but api.github.com over https or drops hide_secret=true, or the
            listing is longer than MAXIMUM_LISTING_PAGES pages.
        AlertPayloadError: a page is not the documented shape.
```

## Block 6 (source lines 472-477)

```text
    Refuse a page that contains the secret value, whatever put it there.

    Raises:
        MessageLeakError: the secret appears in the title, message, click link or the
            serialised body. The message never shows the value.
```

## Block 7 (source lines 488-493)

```text
    Send one page to ntfy with the publish token.

    Raises:
        PageDeliveryError: no answer came, or ntfy answered non-2xx. The message carries the
            status and the alert, never the token or the response body.
```

## Block 8 (source lines 516-521)

```text
        Return the paged keys, or None when the file does not exist.

        Raises:
            StateFileError: the path is a symlink, a FIFO, a directory or anything but a regular
                file, or the file cannot be read, decoded as UTF-8, parsed or recognised.
```

## Block 9 (source lines 573-578)

```text
        Write the set atomically: a new private file in the same directory, then a rename.

        Raises:
            StateFileError: the destination exists and is not a regular file, or the directory
                or file cannot be written.
```

## Block 10 (source lines 608-612)

```text
    Append one line to the workflow output file.

    Raises:
        StateFileError: the output file cannot be written.
```

## Block 11 (source lines 628-632)

```text
        Append state_changed=true to the output file when one is set.

        Raises:
            StateFileError: the output file cannot be written.
```

## Block 12 (source lines 640-649)

```text
    Tell the workflow whether the owner has set the pager's three Actions secrets yet.

    None set means the pager is not installed yet: the run skips every later step and ends
    green, with a notice naming the secrets. All set means it goes on. Some set and some not
    is a half-finished setup, which fails the run so it is seen. Only names are ever printed.

    Raises:
        PagerConfigError: some but not all of the secrets are set.
        StateFileError: the workflow output file cannot be written.
```

## Block 13 (source lines 684-691)

```text
    Page each new alert once and record it.

    Raises:
        PagerError: any subclass; the run stops at the first failure. A page is recorded in the
            state file straight after it is sent, so only a failure of that write leaves a sent
            page unrecorded. state_changed is announced before the first page or the backlog
            write of a run that will change the file.
```

## Block 14 (source lines 737-741)

```text
    Run once and return the exit status: 0 on success, 1 on any PagerError.

    Raises:
        SystemExit: the command line is wrong (argparse exits 2).
```

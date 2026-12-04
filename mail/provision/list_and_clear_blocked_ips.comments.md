# Comment narrative for `list_and_clear_blocked_ips.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-11)

```text
Lists IPs that Stalwart's built-in scan-ban has blocked, and clears them on request; reasoning is in list_and_clear_blocked_ips.md.
Usage:
    python3 list_and_clear_blocked_ips.py                    # list only
    python3 list_and_clear_blocked_ips.py --list-only         # same, explicit
    python3 list_and_clear_blocked_ips.py --ip 1.2.3.4        # clear one IP
    python3 list_and_clear_blocked_ips.py --ip 1.2.3.4 --ip 5.6.7.8
    python3 list_and_clear_blocked_ips.py --reason portScanning   # clear every entry with that reason
    python3 list_and_clear_blocked_ips.py --reason portScanning --ip 1.2.3.4   # union of both selectors
    python3 list_and_clear_blocked_ips.py --all               # clear every blocked IP
```

## Block 2 (source lines 34-42)

```text
Pure selection logic: which blocked-entry ids to destroy, given the
live blocked list and the caller's --ip/--reason/--all choice. Raises
ValueError if the request is ambiguous or unsafe rather than guessing --
no all-clear without `clear_all` explicitly set, no silent no-op for an
--ip that isn't actually blocked, and no silent no-op when a selection
matches nothing overall (a caller mistake -- e.g. a typo'd reason --
worth surfacing, not swallowing). --ip and --reason are a union: both
selectors may be used together, each contributing whatever it matches.
```

## Block 3 (source lines 171-175)

```text
One line for a failure of main(), by what it says about the server:
an HTTP error status (it answered), no answer at all (a restart is the
likely cause), or anything else an OSError can be (a local file or
binary, never blamed on the server).
```

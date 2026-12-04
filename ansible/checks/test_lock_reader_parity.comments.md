# Comment narrative for `test_lock_reader_parity.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 63-70)

```text
Return the pip version that pip-requirements.txt pins, the one this oracle was written for.

The file is read on every call, by check_pins, which also holds its shape: no copy of the
version lives in this file.

Raises:
    OracleUnavailable: The file is not exactly one pip pin.
```

## Block 2 (source lines 79-87)

```text
Return pip's req_file module, after checking that it is the pinned pip.

The version is compared first, before any pip internal is imported or probed, so a wrong pip
is reported by its version and not by the function it lacks.

Raises:
    OracleUnavailable: The pip is not the pinned one, or the module, or a function this
        file calls in it, is not there.
```

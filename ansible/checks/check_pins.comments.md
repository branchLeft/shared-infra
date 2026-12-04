# Comment narrative for `check_pins.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 30-34)

```text
    Load install_runtime.py by path under its own name and return the module.

    Raises:
        ImportError: The file cannot be loaded as a module.
```

## Block 2 (source lines 279-283)

```text
    Return the pip version a pin file pins, and a finding for each way it is not that alone.

    The file is exactly one requirement, `pip==X.Y.Z` with one sha256, and comments. The lock
    reader of the install program reads it, so a continuation or a second hash is read as pip does.
```

# Comment narrative for `typed_module_record.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 369-376)

```text
Refuse a value that has the right type and is still not acceptable.

    Raises:
        CountOutOfRangeError: when the count is outside the allowed range.
        NameNotAllowedError: when the name is not one plain word.
        ModeNotAllowedError: when the mode is not four octal digits.
        TokenEmptyError: when a token is given with no content.
```

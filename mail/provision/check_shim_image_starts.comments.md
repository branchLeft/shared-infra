# Comment narrative for `check_shim_image_starts.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-10)

```text
CI-only check: the env rendered for the digest pinned in shim-compose.yml
starts that exact image and answers the compose healthcheck. Why it exists,
how it is bounded and what it cannot show: check_shim_image_starts.md beside
this file. Never run it on a host (docker, no network, a placeholder secret).

    check_shim_image_starts.py                          # must start and be healthy
    check_shim_image_starts.py --expect-smtp-host-missing   # control: must fail,
                                                            # for that reason only
```

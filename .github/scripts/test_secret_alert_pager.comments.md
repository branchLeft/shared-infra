# Comment narrative for `test_secret_alert_pager.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-6)

```text
Tests for secret_alert_pager and the workflow that runs it.

Every pager case uses a fake transport and a fixed clock, so nothing reaches the network.
The one exception is the transport test, which talks to a server on the loopback address.
```

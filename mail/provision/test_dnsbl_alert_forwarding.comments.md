# Comment narrative for `test_dnsbl_alert_forwarding.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-7)

```text
Tests for check_dnsbl_blocklist.py's alert forwarding to a Healthchecks.io
check. The control cases run the real urllib network stack against a
throwaway HTTP server on 127.0.0.1 inside the test process -- nothing about
the HTTP layer is mocked -- and use the file's own fake-resolver seam for the
DNS side. Run with: python3 -m unittest discover -s mail/provision -p 'test_*.py' -v
```

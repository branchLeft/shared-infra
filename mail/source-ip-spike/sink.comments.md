# Comment narrative for `sink.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 4-6)

```text
It accepts every message and writes one JSON line per message to stdout: the TCP peer
address (the fact the spike measures), the EHLO name, MAIL FROM and RCPT TO. It speaks no
STARTTLS and checks nothing. It is a measuring instrument, not a mail server.
```

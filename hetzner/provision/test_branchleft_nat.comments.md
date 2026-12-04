# Comment narrative for `test_branchleft_nat.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-12)

```text
The suite was written for the bash program it replaced and is kept as its specification: every
case runs the program as a subprocess, with the same fakes and the same expectations.

The script writes forwarding rules on the host that terminates public traffic,
so the return-path rule and the refusal on a private default route are
asserted directly. Routing, netfilter and sysctl are faked on PATH; PATH omits
/usr/sbin, where the real iptables and ip live, so the missing-iptables case
is testable on any machine.
```

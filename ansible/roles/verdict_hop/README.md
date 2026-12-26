# verdict_hop

The machine's hop group, hop volume and one directory per slot in it (workspace#5941, workspace#5892).
Included by `tenant_onboarding` (plain apply and the guarded slot step, with `verdict_hop_uids` set)
and by `demo1` (no slots). One home for the gid, the volume name and the setgid mode.

Tested by `tests/unit/test_verdict_hop.py` and `tests/unit/test_wiring.py`.

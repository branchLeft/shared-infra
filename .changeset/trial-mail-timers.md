---
'branchleft-shared-infra': patch
---

control_plane: the demo host installs the trial reminder and the trial ended notice as timers, both off by default, so the host runs neither pass. The passes join no broker network, are given no broker key, and write no state directory.

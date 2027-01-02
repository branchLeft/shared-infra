---
'branchleft-shared-infra': patch
---

media-backup: the weekly media backup records its run's success time and its on/off switch on the host, and a new alert fires when an enabled backup has no success in 36 hours. Silent while the backup is off.

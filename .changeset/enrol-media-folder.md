---
'branchleft-shared-infra': patch
---

tenant_backup_enrol: the enrolment request may carry the tenant's media bucket and folder; the root program records the `slug bucket folder` line in the tenant-folders file the media backup reads, once, and refuses a different line or a folder another tenant holds. A request without them is handled as before.

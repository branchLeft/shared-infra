---
'branchleft-shared-infra': patch
---

tenant_backup_enrol: the enrolment request may carry the tenant's media bucket and folder; the root program records the `slug bucket folder` line in the tenant-folders file the media backup reads, once. A different line for the tenant, or a folder another tenant holds, is never written; the database enrolment still runs and the log says so. An unavailable folders file leaves the request incomplete, so the next run tries again. A request without them is handled as before.

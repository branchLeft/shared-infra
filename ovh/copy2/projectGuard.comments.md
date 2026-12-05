# Comments moved from `projectGuard.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/** The marker the stack file carries when no project id has been sup...`)

```text
Refuses any OVHcloud project but the one the stack's committed config allows.

OVHcloud addresses a Public Cloud project by an explicit id, and a resource
that omits `serviceName` silently falls back to the `OVH_CLOUD_PROJECT_SERVICE`
environment variable. So the project a run addresses is whatever that
variable holds, which the workflow sets and a stack file does not. The
allowed id is committed in the stack config; this guard compares the two
and returns the id every resource is then given explicitly.

There is no live read of the project as `hetzner/projectGuard.ts` does:
hcloud has no way to ask a token which project it is, whereas an OVHcloud
service account is confined to one project by its IAM policy and a wrong
project id fails at the API. What stays worth guarding is the id this
program is told to address.

Neither id is printed: a failed preview is the output that gets pasted into
an issue, and the message needs only to say which side is wrong.
```

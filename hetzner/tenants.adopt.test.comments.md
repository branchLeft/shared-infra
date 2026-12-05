# Comments moved from `tenants.adopt.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const FIREWALL_ATTACHMENT = 'hcloud:index/firewallAttachment:Firewall...`)

```text
The tenants program with edge-t, db-t1 and app-t1 adopted from servers the owner made by
hand. A separate file, because the program reads its config once, at import.

`ignoreChanges` and the import id are fields of the request the SDK sends the
engine, which the mocks do not hand to `newResource`, so they are read where the
request passes the monitor. A Pulumi preview against the real project is the
owner's; this is the offline half of it, and it is what goes red if adoption
could plan to replace a live server.
```

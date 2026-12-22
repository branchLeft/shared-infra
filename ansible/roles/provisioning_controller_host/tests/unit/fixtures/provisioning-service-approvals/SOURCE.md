# Where these three files come from

They are the provisioning service's own output, byte for byte: not typed by hand. Each is the
`approvals.json` the service writes (`writeApprovals` in ghost-platform's
`services/provisioning-controller/src/service/stateFile.ts`) after one step of one request's life,
produced by running the service's real store (`ProvisioningStore` in `service/store.ts`) at
ghost-platform commit `518be178727dad6e859afca5af33c997c810e5be` with a fixed clock and fixed ids.

| File                        | The store was told                                             | sha256                                                             |
| --------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------ |
| `1-approved.json`           | a request is made for one tenant and approved                  | `a13990b689f76dc4a1349afe8fe59670a4ee500f04f6e7a41ee60f6e8c391106` |
| `2-failed-and-cleared.json` | the approved run is marked failed, which clears its approval   | `5745b3bf05423fb300266710729abfd590107a5ddee7586225c97c943a1dfd7b` |
| `3-approved-afresh.json`    | the same request is approved again, which makes a new approval | `9dc7d3072d23c65418f0b6b93d3d6b5df12aab19a80b4e155bd59e9e80068e2e` |

`test_provisioning_controller_relay_contract.py` feeds them, in this order, to the relay and then
to the pass program's choice of what to run.

Make them again when the service changes what it writes: run the same three steps on the store,
call `writeApprovals` after each, copy the file, and update the commit and the checksums above. No
check compares these copies with the service yet; until one does, this file is the record.

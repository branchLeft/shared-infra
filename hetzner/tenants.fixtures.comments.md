# Comments moved from `tenants.fixtures.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface Created {`)

```text
The mocks the tenants program tests share: what the program registers is read
from the requests the SDK sends the engine, and nothing leaves the process.
The config is supplied in the shape the stack file carries, so a key the
program requires and the stack file lacks fails the test.
```

## Block 2 (above `export function installTenantsMocks(options: TenantsMockOptions = {})...`)

```text
Installs the config and the mocks, and returns the registrations the program
makes as it runs. Network and subnet ids are numeric strings, because the
program converts them with `Number`.
```

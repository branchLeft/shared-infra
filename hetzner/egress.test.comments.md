# Comments moved from `egress.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `return (resource as unknown as { readonly __protect?: boolean }).__pr...`)

```text
`protect` is a plain boolean the SDK resolves synchronously at
construction — inherited from `parent` when a resource's own options leave
it unset — and stored as a same-named private field. TypeScript's `private`
is compile-time only, so a cast through `unknown` reads the value Pulumi
actually resolved rather than the option literally passed in source, which
is the only way to catch a future edit that drops the explicit override and
lets inheritance take over again silently.
```

## Block 2 (above `describe('internetEgressRoute', () => {`)

```text
The route these arguments describe is the estate's only default route. A
gateway the provider accepts but nothing forwards is an estate whose
private hosts silently stop reaching the internet — including for security
updates — so the validation is asserted directly rather than left to a
preview that only ever sees the one committed value.
```

## Block 3 (above `describe('platform-internet-egress route, as Pulumi actually resolves...`)

```text
`network.ts` builds its resources at module scope, so the mock provider has
to be live before that module is ever loaded. A dynamic import inside
`beforeAll`, after `setMocks`, is what gives that ordering — a static
import at the top of this file would run before any hook does.
```

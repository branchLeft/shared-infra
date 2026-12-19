# Comments moved from `dns.guard.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `interface Registered {`)

```text
`dns.ts` under Pulumi's mock runtime, proving the project-marker guard is
wired into the *program*, not only true as a function. `dnsZone.test.ts`
proves `assertDnsOnlyProject`'s decision in isolation; this file proves the
decision actually reaches the engine -- a program that stopped calling the
guard, read the wrong data-source field, or dropped `getFirewalls` would
still pass every one of `dnsZone.test.ts`'s tests, and did: sabotaging
`verifyDnsOnlyProject`'s `.apply(...)` into `.apply(() => true)` left the
whole suite green (review cycle 1, finding 1).

Each scenario re-imports `dns.ts` fresh, with a distinct query string, so
Vite treats it as a new module and re-runs its top-level code (including
the `dnsOnlyProjectVerified` and `zone` assignments) against that
scenario's own mocks rather than the previous scenario's cached exports.
```

## Block 2 (above `function promiseOf<T>(value: pulumi.Output<T>): Promise<T> {`)

```text
The underlying promise every `Output` carries, cast past the public
`Output<T>` type (which does not declare it) because a rejected input must
be observable as a rejection here, not silently swallowed by `.apply`,
which never runs its callback against a rejected antecedent.
```

## Block 3 (above `async function drainRrsets(program: typeof import('./dns.js')): Promi...`)

```text
Every rrset takes `zone: zone.name` as an input, so a rejected guard
rejects every rrset of every zone too -- proving the point, but leaving their
promises unobserved otherwise, which Node reports as an unhandled
rejection per rrset. `allSettled` observes each one without caring which
way it settled; the actual assertion is `zone.urn` and the empty
`registered` list above.
```

## Block 4 (above `const GUARD_REJECTION =`)

```text
Every rrset resource carries several other property Outputs (`id`, `name`,
`type`, `ttl`, `records`) beyond `urn`, each with its own internal promise
derived from the same rejected registration; none of them is read by name
anywhere in this file. `drainRrsets` above observes `urn`, but that still
leaves the rest as unhandled rejections that would otherwise fail the
whole file (an unhandled rejection is a process-level event, not scoped to
one `it`). This absorbs exactly the guard's own two messages and nothing
else -- `afterEach` fails the test if anything unrelated turns up here,
so a real defect cannot hide behind this handler.
```

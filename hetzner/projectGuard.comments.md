# Comments moved from `projectGuard.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export interface ProjectView {`)

```text
Fails a preview whose token addresses a different project from the one the
program is written for.

hcloud has no fine-grained IAM: a token has full power over everything in
its project, and nothing in the API tells a caller which project it is
holding — there is no project endpoint to ask. So the guard reads what the
token can *see* and compares it with `projects.ts`:

- any other project's server or marker in view is a refusal;
- where the project is one of the new, initially empty ones, the project's
  own marker must also be in view. Without that, an empty tenants project
  and an empty demos project are indistinguishable, and a demos token in a
  tenants stack would plan a clean create of the tenant estate inside the
  demos project — every create succeeding.

The existing mail and org stacks keep the narrower, servers-only form below
(`verifyEstateProject`). Their state already names their resources by id, so
a wrong token there plans replacements, which no operator confirms by
accident; the silent case is only ever a stack whose state is still empty.

It has no bypass. `RUNBOOK-estate-project-move.md` sequenced the one
operation that needed one before this guard existed.
```

## Block 2 (above `export function foreignSightings(expected: ProjectName, view: Project...`)

```text
Everything in `view` that belongs to a project other than `expected`.
Exact, case-sensitive matches only: hcloud names are case-sensitive, and a
substring match would make `mx10` a sentinel for `mx1`.
```

## Block 3 (above `export function assertProject(`)

```text
Throws unless `view` is consistent with the token addressing `expected`.

The message names only the sentinels it matched, never the rest of what it
was shown: that is another project's inventory, and a failed preview is the
kind of output that gets pasted into an issue.
```

## Block 4 (above `export function checkServersResult(result: { servers: { name: string ...`)

```text
The assertion as the data source hands it over. Split out so the
shape-reading — which field holds the list, which field holds the name — is
covered by a test: getting it wrong reads as a guard that passes everything.
```

## Block 5 (above `export function verifyEstateProject(): pulumi.Output<boolean> {`)

```text
Exported as a stack output by both existing callers rather than left as a
loose `apply`: an output is awaited by construction and survives a refactor
that stops importing the module for its side effect. A constant `true`, so
it never adds a diff.
```

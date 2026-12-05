# Comments moved from `postmortems.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `/** Where the files live, relative to the repository root. */`)

```text
Post-mortems of the status page. A post-mortem is a markdown file in
`postmortems/`, written by a person and merged by pull request. The renderer
turns each one that is merged and resolved into an archived announcement
that links to it. Nothing here writes or edits a post-mortem. See render.md.
```

## Block 2 (above `export function loadPostmortems(repo: string, dir: string = POSTMORTE...`)

```text
The resolved post-mortems that are committed at `HEAD` of `repo`, newest
first. The committed tree is the one source: a file that is only in a working
tree, or on a branch that has not landed, is not read, so it cannot appear.
```

## Block 3 (above `export function renderAnnouncements(postmortems: readonly Postmortem[...`)

```text
The `announcements:` block of the Gatus config: one archived, resolved-type
announcement per post-mortem, stamped with when its incident resolved and
linking to the file. Empty when there is none, so the key is absent.
```

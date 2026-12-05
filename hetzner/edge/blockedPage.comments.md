# Comments moved from `blockedPage.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `export const BLOCKED_PAGE_PLACEHOLDERS = [`)

```text
The words on the page are the owner's. Each is an ALL_CAPS placeholder until
the owner supplies the copy; the pull request that ships this lists them. A
placeholder is plain text, so the page works, unfinished, as it stands.
```

## Block 2 (above `export const BLOCKED_PAGE_TIME_PLACEHOLDER = '{time.now.http}';`)

```text
The one runtime value on the page: the time the edge answered, in UTC. It is
what a person can quote and the owner can look up in `cscli alerts list` and
`cscli decisions list`, since the owner knows the address they were using. It
names neither the address nor the reason, so the page gives nothing to an
attacker that a bare 403 did not.
```

## Block 3 (above `<html lang="en">`)

```text
Why: a static page with no asset of any kind. Styling is inline `style`
attributes, never a `<style>` block: Caddy replaces every `{...}` in a
`respond` body with its placeholder value (empty when it names nothing), and
a CSS rule is written in braces. No `<script>`, `<link>`, `<img>`, font or
URL, so a person whose address is banned loads nothing from anywhere else,
and the policy below forbids it as well.
```

## Block 4 (above `export function blockedPageErrorBlock(options: { nosniff: boolean }):...`)

```text
The site-level `handle_errors` block of a site that carries a protection
chain. Caddy refuses `handle_errors` inside a `route`, and allows one per site,
so everything the site needs on an error it writes itself goes here.

It matches a Caddy error of status 403, which is what the CrowdSec bouncer
and AppSec raise once `enable_caddy_error` is set (`globalOptions`). A `respond
403` of the renderer's own (the Ghost setup and upload refusals) is not an
error and keeps its bare answer, and every other error keeps what it had.

Unindented: each caller nests it at its own depth. The heredoc body is at
column 0 whatever the depth, which is what Caddy reads.
```

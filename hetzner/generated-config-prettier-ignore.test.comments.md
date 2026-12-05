# Comments moved from `generated-config-prettier-ignore.test.ts`

The text of the long comment blocks in this file, moved here verbatim (CMT-3). The code keeps a one-line pointer to each block.

## Block 1 (above `const REPO_ROOT = path.resolve(__dirname, '..');`)

```text
`render.test.ts` in `edge/` and `monitoring/` proves the committed files
equal what their renderer emits today. It says nothing about whether a
repo-wide `pnpm run format` would rewrite them tomorrow -- that gap is what
let Prettier's YAML quote-style rewrite silently diverge from the renderer
once, and the two would fight over the same bytes on every future run
unless the formatter is kept off this list for good.
```

## Block 2 (above `it.each(GENERATED_FILES)('%s matches the generated-config-exclude anc...`)

```text
`.prettierignore` only reaches Prettier itself. `trailing-whitespace` and
`end-of-file-fixer` rewrite file content directly and never consult it,
so the same list has to reach them too -- but scoped to those two hooks
alone via the `&generated-config-exclude` anchor, not the file's
top-level `exclude`, which every hook inherits including
`hetzner-unit-tests`: excluding these paths there would silently stop it
running on a hand-edit to one of them, the exact drift it exists to catch.
```

# Changesets

Add a changeset in the same pull request as any change to shipped code (anything outside `docs/`, `.claude/`, `.github/` and `.changeset/`, and any non-Markdown file under those paths is judged the same way by the gate). From a checkout, run `npx @changesets/cli@3 add`, choose the bump (patch, minor or major) and write a short summary. A pull request with no changeset fails the `changeset gate` check. `npx @changesets/cli@3 add --empty` opts out for a change that should not release.

On push to main, `changeset-release.yml` keeps one "chore: version packages" pull request open. Merging it consumes the changesets, bumps `version` in `package.json` and writes `CHANGELOG.md`. The merge commit then gets the annotated tag `vX.Y.Z` cut by the release App. Nothing tags by hand.

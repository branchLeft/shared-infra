# Comment narrative for `test_codeowners.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-11)

```text
Tests that the owner's paths are the owner's in CODEOWNERS, and nothing else is.

This reads .github/CODEOWNERS the way GitHub does (the last matching line wins; the matcher is
codeowners_match.py). The owner reviews every file under .github/actions/ and .github/scripts/,
every workflow that is not ordinary (there is no /.github/ blanket, so ordinary workflows, the
Dependabot settings and the other files under .github have no owner), the trust roots (the
pull-signer allowlists and signer include, the image verifier and its trusted root), the values
sealed to a host's key (encrypted, so no reviewer can read what one holds), mail (all of /mail/,
with its mx1 playbook and variables), the DNS checkers, the scan and standards exemptions, every
CLAUDE.md and .claude/, and the documents aimed at people (README, the licences, the launch page
copy). The Markdown under /mail/, hetzner/dns/ and ansible/trust/ is released again, so
owning those directories adds no gate to what merged on the reviewer App before. Everything else
merges on the reviewer App's approval and green CI. The standards template's lines are the file's
final lines (SYNC-1).
```

## Block 2 (the workflow lists)

```text
Every file under .github/actions/ and .github/scripts/ is owned, by folder: they run inside jobs
that hold secrets, and telling which do from text proved unreliable.

A workflow is owned unless it is ordinary: it parses as YAML; names no secret but the default
token and no job has a `secrets` key; no job names an environment; it has a top-level
permissions block and no block grants more than read; it does not trigger on
pull_request_target or workflow_run; it calls only ordinary reusable workflows and no workflow
that is not ordinary calls it; and it runs no standards gate.

The standards gate "workflow owner scope" judges that and refuses a workflow that is not
ordinary and has no owner. The lists here do not judge anything; they hold the lines as they
are. A new ordinary workflow needs no entry.
```

# shared-infra

The infrastructure of PublicPress, branchLeft's hosting platform for independent journalism, written as code: servers, network, DNS, the web front door, mail and monitoring. Changes reach it through reviewed pull requests, and it runs on providers independent of the large American clouds.

[What is here and how it is applied](docs/operating.md) covers the stacks and merging.

## Run and test

Installing needs a GitHub token with `read:packages` in your user-level `~/.npmrc`, because the `@branchleft` packages come from GitHub Packages. Use the Node version in `.nvmrc`, pnpm and Python.

```sh
pnpm install --frozen-lockfile
pnpm exec tsc --noEmit
pnpm run format:check
(cd hetzner && pnpm install --frozen-lockfile && pnpm exec tsc --noEmit && pnpm run test)
python3 -m unittest discover -s scripts -p 'test_*.py'
```

These are commands CI runs; [ci.yml](.github/workflows/ci.yml) has the rest. None of them touches a server.

## Contributing

See [the contribution guide](https://github.com/branchLeft/.github/blob/main/CONTRIBUTING.md). Report a security problem privately, as the [security policy](https://github.com/branchLeft/.github/blob/main/SECURITY.md) describes; do not open a public issue.

Source-available under the [PolyForm Shield License 1.0.0](LICENSE).

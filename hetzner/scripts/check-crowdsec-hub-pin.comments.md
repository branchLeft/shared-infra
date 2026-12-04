# Comment narrative for `check-crowdsec-hub-pin.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 91-107)

```text
`semver.Compare` would: numeric release components, and a release
outranking a prerelease of the same X.Y.Z. Prerelease-vs-prerelease
ordering (an 'rc2' against an 'rc10') is this script's own natural,
digit-aware comparison -- not a verified match for
`golang.org/x/mod/semver`'s own algorithm, which this script does not
read. Neither CrowdSec's tag scheme nor this repository's pinned image
exercises that path today: compose.yml only ever pins a GA release, and
an upstream release candidate never becomes `version.crowdsec.net/latest`
while it is still a candidate.

Comparing the numeric release components as ints, not the tag as a
string, is load-bearing: 'v1.7.10' sorts before 'v1.7.8' as a string but
is the newer release. A release also outranks a prerelease of the same
X.Y.Z, matching semver precedence -- so a pinned pre-release build never
reads as "behind" the stable tag it precedes.
```

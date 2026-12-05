# Comment narrative for `test_demo1_no_github_fetch.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-23)

```text
demo1's roles reach neither GitHub nor its container registry, and hold their vendored files.

demo1's egress allowlist holds the package mirrors, and one more host: nodejs.org, for the
broker's Node runtime, pinned by its sha256. Its files arrive in the signed commit
the host checks out, so a role that applies to it must fetch nothing from
raw.githubusercontent.com or ghcr.io, and must not pull an image. Three properties, each read
from the tree:

* no task, handler, default, variable, argument spec or template of a role the demo1 playbook
applies names either host, or uses a module or command that fetches (get_url, a uri to an
address that is not the host's own, git, a Docker image or login module, docker pull,
compose pull, docker login), except the one download below;
* every file under files/ghost-platform of demo1_build and demo1_egress_spool is listed in the
role's pins, every pin has its file, and each file has its pinned sha256;
* each of the two roles checks its vendored files right after its inputs, before any other step.

The one download is broker_deploy's Node runtime (see download_problems). Any other get_url is
still a finding.

Not covered, and named: the vendored files themselves are not scanned (they are upstream's text,
held to their pins, and the host runs them), nothing here compares them with
branchLeft/ghost-platform, and the host's own firewall is not read. The README of each role says so.
```

## Block 2 (source lines 107-111)

```text
Stop the check with a message.

Raises:
DemoFetchError: always, carrying the message.
```

## Block 3 (source lines 199-206)

```text
Return one line for each way the broker's Node download is not the one permitted.

The download is permitted only when its arguments are the url, dest, checksum, owner, group
and mode and no others, its url is the exact shape under the role's base url, its checksum
is the role's table of pins, the role's default base url is exactly ALLOWED_DOWNLOAD_BASE,
every pin in the table is a sha256, and no file of the role other than its defaults sets
the base url. An empty list means permitted.
```

## Block 4 (source lines 248-252)

```text
Return the line of the one download a file may make, empty when none is permitted.

Only broker_deploy's tasks/main.yml is looked at, and only when it holds exactly one
get_url (of any collection) and that one is permitted by download_problems.
```

## Block 5 (source lines 296-300)

```text
Return the names of the roles the demo1 playbook applies.

Raises:
DemoFetchError: when the playbook is not one play with a role list.
```

## Block 6 (source lines 324-328)

```text
Return the path and sha256 of each file the role pins.

Raises:
DemoFetchError: when the role's defaults do not hold a list of path and sha256 pairs.
```

## Block 7 (source lines 366-370)

```text
Return the tasks files a role's main.yml includes, in order.

Raises:
DemoFetchError: when main.yml is not a list of tasks.
```

## Block 8 (source lines 416-420)

```text
Edit one file of a copy of broker_deploy and return the get_url findings that result.

Raises:
DemoFetchError: when the edit changes nothing, so the case would prove nothing.
```

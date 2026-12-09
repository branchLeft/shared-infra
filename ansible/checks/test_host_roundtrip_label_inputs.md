# test_host_roundtrip_label_inputs.py: keep the failure class honest

The container round trip gives a failed run a class (`ansible/tools/README.md`, "The runner
guard"). `infrastructure` is read from a failed task's module and the reply in its result. It is a
label on a red result and changes no verdict, but it is only a fair label while nothing in the tree
can make the reply a rule reads. This test fails the day something can.

## What it fails on

- A `callback_plugins` directory, or an `ansible.cfg`, anywhere under `ansible/` except
  `ansible/tools/host_roundtrip_callbacks/`. A plugin of that name beside a playbook is searched
  before the tool's own and can write a record of its own.
- In the shipped tree (`roles`, `patterns`, `playbooks`, `inventories`, `owner_vars`; not
  `molecule/`, `tests/` or markdown, which no apply reads), a line that sets a proxy (`Acquire::...::Proxy`,
  `http_proxy` and its kin, a `proxies` key, `proxy: scheme://`), an apt mirror or source (a
  `Types: deb` or `URIs:` file, a `deb` line, `apt_repository`, `deb822_repository`, a path in
  `sources.list`), or a Docker registry mirror or insecure registry. Comment lines do not count.
- A `get_url` or `uri` task whose URL names a loopback, private, link-local or carrier-grade
  literal address, either in the task or in a variable the URL names (resolved up to three
  levels through the variable files of the tree).

## The allow-list

`ALLOWED` in the test is the whole list, one row per file and rule, each with its reason. It was
found by running the scan on the tree: the three apt source files (Docker's own repository, MySQL's
own repository, and a pattern whose URI is a required input that nothing sets), the four files that
name the apt source directory, and three `uri` checks of a role's own service on loopback (not in
the rule table at all). A source row names its vendors, and the test fails when the file or a
variable it names reaches another host. A row that no longer matches anything fails too, so the
list cannot outlive what it excuses.

A new finding is a prompt to read the rules in `ansible/tools/host_roundtrip_guard.py`: add a row
with a reason only once the table is still true for it, or change the table.

## What it does not see

A URL built wholly from a variable it cannot resolve, a mirror set through a package module's own
argument, and a proxy set outside the tree (the runner's own environment) are not read.

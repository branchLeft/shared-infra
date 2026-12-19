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
  `molecule/`, `tests/` or markdown, which no apply reads), a line that sets a proxy
  (`Acquire::...::Proxy`, `http_proxy` and its kin, a `proxies` key, `proxy: scheme://`), an apt
  mirror or source (a `Types: deb` or `URIs:` file, a `deb` line, `apt_repository`,
  `deb822_repository`, a path in `sources.list`), or a Docker registry mirror or insecure registry
  (`registry-mirrors`, `registry_mirrors`, `registryMirrors`, containerd's `registry.mirrors`,
  `insecure-registries` and their spellings). Comment lines do not count.
- A `get_url` or `uri` task (also written `action: get_url ...` or `local_action:`) whose URL names a
  loopback, private, link-local or carrier-grade literal address, either in the task or in a
  variable the URL names (resolved up to three levels).
- An `apt` task whose `deb:` names a URL, directly or through a variable.

Variables are read from every YAML mapping file of the scanned tree, wherever it lives (a file a
play loads by `vars_files` or `include_vars` is seen), and from `vars:` and `set_fact` of plays and
tasks, however `set_fact` is spelled (`ansible.builtin.` and `ansible.legacy.` are stripped, as for
every module here). The arguments of a module are not variables.

A name is looked up in the role (or pattern) directory of the file that uses it, and in the
playbook, group, host and owner variable files (`playbooks`, `inventories`, `owner_vars`), never in
another role. In a Jinja expression an attribute (`item.url`), a filter and a quoted key
(`item['url']`) are not names: only `item` is.

## The allow-list

`ALLOWED` in the test is the whole list. A row is exact: it names one file, one rule and each
finding it excuses, as the matched line (or `module host` for an address), once per finding. A
finding no row names, or one more of the same, fails; a named finding the tree no longer has fails
too (stale), so the list cannot outlive what it excuses. Each row has its reason; the reason is free
text, only the findings are matched, so a reason can go stale without a failure. It was found by
running the scan on the tree: the three apt source files (Docker's own repository, MySQL's own
repository, and a pattern whose URI is a required input that nothing sets), the four files that
name the apt source directory, and three `uri` checks of a role's own service on loopback (not in
the rule table at all; a `get_url` there is a new finding). A source row also names its vendors, and
the test fails when the file or a variable it names, set anywhere in the tree, reaches another host.

A new finding is a prompt to read the rules in `ansible/tools/host_roundtrip_guard.py`: add a row
with a reason only once the table is still true for it, or change the table.

## What it does not see

Plainly, these are not read, and a role that does one of them is not caught here:

- A URL built wholly from a variable it cannot resolve, and a chain of variables longer than three.
- A variable of one role that is set in another role's files, `include_vars` of another role's file
  included. The lookup is limited to the role of the file that uses the name and the global
  variable files, so that a common name (`url`, `base`) set to a loopback value in one role cannot
  turn another role's task red. The cost: a prefixed variable overridden from another role is not
  seen; the override must sit in the role, or in a playbook, group, host or owner variable file.
- A variable set outside the scanned tree (the runner's own extra vars, the environment), and a
  variable file that is not YAML.
- A loopback or private host given by name (`broker.internal`) or as an integer (`2130706433`), and
  a hosts entry that maps a public name to one (a `lineinfile` on `/etc/hosts`).
- An `image:` of a private registry, and a registry set through `config_path` or `hosts.toml`.
- A proxy set by a shell flag (`curl --proxy ...`, `npm config set proxy ...`), and one written
  over several lines (`Acquire { http { Proxy ... } }`).
- A mirror set through a package module's own argument, and a proxy set outside the tree.
- Anything under `molecule/` or `tests/`, which no apply reads, and a file over 2 MB.

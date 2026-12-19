# The service register

`ansible/service_register.yml` lists each service the estate runs: where it runs, what kinds of
data it holds, and whether the owner has declared it live. `ansible/tools/service_register.py`
checks the file, and `ansible/tools/test_service_register.py` tests the checker and the file.
The owner owns both in `.github/CODEOWNERS`, because the file defines a barrier.

A service is **live** when the owner has declared it so. Live is a property of the service, not of
a host. All data belongs to one or more services and is protected through them. A host that
provides a live service needs the same protection as the service.

A live service still receives deploys and iterative delivery. Live means more care, not a freeze.

## The fields of a service

| Field                    | Meaning                                                                                                                                                     |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `id`                     | Lower-case words joined by hyphens. Unique.                                                                                                                 |
| `purpose`                | One line, at most 160 characters.                                                                                                                           |
| `hosts`                  | Logical host names, each one in the inventory or with a playbook. May be empty for a service that has no host.                                              |
| `data`                   | The kinds of data the service holds, from the list below. At least one.                                                                                     |
| `live`                   | `true` or `false`.                                                                                                                                          |
| `live_since`             | The date of the declaration. Present when `live` is true, absent when it is false.                                                                          |
| `declared_by`            | Who declared it: the one word `owner`. Present when `live` is true, absent when it is false.                                                                |
| `route`                  | `WORKFLOW-FILE:ENVIRONMENT`, the workflow and environment that deliver the service. The checker confirms the workflow exists and names the environment.     |
| `content_paths`          | Optional. Absolute paths, each a directory or file, that a read-only look must never open. Only for a service that holds `personal-content` and has a host. |
| `content_paths_verified` | Optional. Only `false`, beside a non-empty `content_paths`: the list is derived from the code and no look has seen it on its host yet.                      |

The data kinds are a closed list:

| Kind                   | What it covers                                                        |
| ---------------------- | --------------------------------------------------------------------- |
| `personal-content`     | What people made or said: mailboxes, files, messages, calls.          |
| `personal-identifiers` | Who people are: addresses, names, accounts, client addresses in logs. |
| `credentials`          | Secrets whose exposure grants access: keys, tokens, passwords.        |
| `operational`          | Logs, metrics and configuration about the estate itself.              |
| `public`               | Content that is published on purpose.                                 |

`content_paths` is filled only where the code names the data's location (a Compose volume, a
role's data directory). `service_register.py check` prints a note for each service with a host
that holds personal content and lists no path, or lists paths marked unverified. Leaving the list
empty says that the location is not yet read from the code; it does not say the service has no
content.

A service may have no host: it then adds no host protection and carries no path. The object
storage buckets are such a service. They hold tenant media, which is readable by public URL by
design, and signed release records.

The file holds no secret, no address and no tenant name. The checker refuses any value that holds
an IP address.

## What the register does not list

The mail host's only backup is the hosting provider's server backup, switched on in the mail
stack. It belongs to no service of the estate's own, so it has no entry. A restore from it is the
restore that going live asks for.

## What is computed, not stored

`service_register.py hosts` prints each host's protection. It is the strictest of the services on
the host:

- a host with any live service is live;
- a host with any service that holds `personal-content` is content-sensitive;
- the paths a look must refuse on the host are the `content_paths` of its content services.

## What live changes

This is the target behaviour. This change adds the register and its checker only; no pipeline or
tool reads the register yet, and each of the following is wired in a part of its own.

- A deploy that reaches a live service's host is released by the owner, unless that pipeline's
  assessment says otherwise.
- A read-only look of a host refuses the `content_paths` of the services on it that hold personal
  content. An agent may read the configuration, health and system details of such a host, and
  never the content itself (for example, never the text of a mailbox).
- Any login by hand to a host of a live service is an exception in the ledger.

## Going live

A service is proposed for going live only when each of these is true:

1. Its pipeline is the only way anything reaches it, and its drift check is green.
2. A restore from its backup has been done once.
3. A failure of it pages the owner.
4. Its data kinds are in the register.

Then the owner merges the one-line change that sets `live: true` with `live_since` and
`declared_by`. That merge is the declaration. Agents propose the change and never merge it.

## Running the checks

```text
python3 ansible/tools/service_register.py check
python3 ansible/tools/service_register.py hosts
python3 -m unittest discover -b -s ansible/tools -p "test_service_register.py"
```

CI runs the tests in the `Test the tools` step of `.github/workflows/ansible.yml`, which discovers
every `test_*.py` in `ansible/tools`.

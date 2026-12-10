# accepted_gaps.json: the hosts the return route does not cover

`accepted_gaps.json` lists each host that has no automatic return, with its own entry: the
`route` it is delivered by (it must equal the host's route in `delivered_hosts.json`), the `gap`,
what `covered` it instead, what can come `later`, and the `reason`. Every field is required and
none may be empty. A host without a complete entry is not on the list, and a file that gives a
key twice or holds any other field is refused.

Today the list holds one host.

- `demo1`: no automatic return; container apply and re-apply test only; a push-route return can be
  added later. The host never fetches its release: a bundle is pushed to it, and no return route
  exists for that route. Its round-trip scenario keeps running, as the apply and re-apply test.

## What holds the list

- `accepted_gaps.py` reads and checks the file (`read_gaps`, `route_problems`) and answers which
  delivered hosts may be counted as return-proven (`return_candidates`: every delivered host
  without an entry). `return_candidates` raises `GapsError` when an entry names a host that is not
  delivered or gives another route than the delivered one: a bad list is an error, never a
  shorter answer.
- `counted_problems(counted, gaps)` names each host in a set of hosts counted as return-proven
  that has an entry. Whatever counts hosts for the return sign-off passes its set through it, or
  reads `return_candidates`. No such counter exists yet; the one that will is the sign-off gate
  reader of the round-trip programme.
- `test_accepted_gaps.py` fails when the list differs from the set of hosts it pins, so a host
  added to the list needs the entry, the README line and an edit to the pin together, in a pull
  request the owner reads; when an entry's route is not the delivered route; when the README
  section "Accepted gaps" in `ansible/tools/README.md` is not exactly the opening paragraph held in
  `README_PREAMBLE` followed by each host's line as `canonical_line` renders its entry (a waiver
  appended, a negated lead or any other text in the section is red; only line wrapping is free); and when a host with an entry is counted as return-proven. Each check has a
  sabotage case that breaks its subject and reads the red.

The list says nothing about hosts that do have a return: it is the register of exceptions, and a
host leaves it only when its return is built and proven.

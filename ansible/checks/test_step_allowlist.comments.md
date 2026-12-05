# Comment narrative for `test_step_allowlist.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 1-13)

```text
ops1's step allow-list is the pull program's, not a copy of its rules.

owner_vars/ops1.yml holds pull_trigger_steps, the list of routine control_plane_db steps the
gated pull may be asked to run on ops1. Which ids exist, that a tag is the id's own and what a
word looks like are the program's rules alone (STEP_IDS, _step_from and WORD_PATTERN in
roles/pull_trigger/files/pull_trigger.py). Here the real file is fed through the program's own
parse_config, so a bad list is refused by the code that would refuse it on the host, and
check_enrolment keeps only the shape. The same file is held to the role: every listed id has a
tagged, never-run import in control_plane_db's tasks and is in the role's own list of ids.

Each sabotage case edits a copy of the data and expects the same function to refuse it, so a
test that accepted everything would fail here and not pass for a strict one.
```

## Block 2 (source lines 175-182)

```text
The image the steps run is the owner's value, held to the role's own rules.

    owner_vars/ops1.yml sets control_plane_db_apps_image, which the role's argument spec takes
    and every step refuses to run without. R10 reads only that it is text. Here the committed
    value is held to the role's digest pattern (read by its name from the role's constants, not
    copied), and the pattern is shown to refuse what a pin is not, so a pattern that accepted
    everything would fail here and not pass for a strict one.
```

## Block 3 (source lines 215-222)

```text
The control plane's image pin is the owner's value, held to the role's own rules.

    owner_vars/ops1.yml may set control_plane_app_image, which moves the image ops1 runs. R10 reads
    only that it is text and that the key is allowed. Here a committed value is held to the
    control_plane role's digest pattern (read by its name from that role's constants, not copied),
    and the pattern is shown to refuse what a pin is not. The key is optional, so the committed
    value is checked only when the file sets one.
```

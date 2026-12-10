# slot_image_textfile

Writes one gauge per tenant stack on an app host: the image digest the stack's pin file names.
A root timer runs a typed Python program every five minutes. It reads each
`/etc/branchleft/<stack>.image.env` that `branchleft_deploy.py` writes, and replaces one
`branchleft_slot_image.prom` atomically in the node_exporter textfile directory:

    branchleft_slot_image_info{stack="<stack>",digest="sha256:<hex>"} 1

## What it takes, changes and refuses

- Takes no input. Its paths are internal (`vars/`), and tests hold them equal to node_exporter's.
- Installs the program at `/usr/local/sbin/branchleft-slot-image-textfile`, a service and a timer
  under `/etc/systemd/system/`, and creates the textfile directory with node_exporter's owner and mode.
- A pin that is not exactly one `IMAGE=<name>@sha256:<64 hex>` line is refused: its stack gets no
  series, the refusal names the file and not the value, and the service exits 1. Valid stacks are
  still exported.
- Refuses a stack file name that does not match the deploy program's rule, a symlink, and a file
  over 4 KiB.

## What it removes when a release stops placing something

The role keeps a record of its own paths with the shared `owned_paths` module
(`ansible/patterns/owned_paths/README.md`, the one home of the rules). It records the program and the
two units, in `/var/lib/branchleft/owned_paths/slot_image_textfile.json`, root-only. A later release that no longer declares one of them removes that file on its next run, and
an older release that is applied after a newer one removes what the newer one added. The order of the
tasks is the pattern's: plan, stop and disable, apply, deliver, reload, start, record.

- Each of the two directories is a root only for names that start with `branchleft-slot-image-textfile`.
  The module acts on nothing else there and never scans for strangers: a file that no manifest lists
  stays, whatever its name.
- The first run on a host that has no record removes nothing. It records what the role places, with the
  hash each file has after delivery, so the first release is not returnable and the second is.
- A unit is stopped and disabled by the role before the module removes its file.
- A file whose hash changed since it was recorded is moved to
  `/var/lib/branchleft/owned_paths/quarantine/`, not removed. A path the module refuses (outside the
  roots, or a name the roots do not allow) is kept and named in the run's warnings.
- The textfile directory is node_exporter's and is not declared: this role never removes it.
- The one list is `slot_image_textfile_declared` in `vars/main.yml`. The delivery tasks read the same
  list, so a path cannot be placed without being recorded. A path taken out of the list is neither
  placed nor recorded, and the next run removes it.
- Nothing here is a secret or state. No path is marked `protect`.

## What it does not do

- It does not read the newest attested image or compare the two. The drift alert is a separate
  change.
- It does not run on a host by SSH from an agent. The timer on the host reads the files.
- Check mode does not enable a timer whose unit file is not on the host yet, because systemd cannot
  know it (a stated skip, ANS-10). A timer whose file is there is enabled in check mode as in a run.
- It does not return the textfile directory, an account, a package or anything that is not a path
  the role places: the module removes paths only.

## Tests

- `tests/unit/test_slot_image_textfile.py` runs the program on temporary directories and checks the
  refusal rule, the output shape, the atomic write, the 0644 mode, and that the unit, the program's
  defaults, this role's vars and node_exporter's vars name the same locations.
- `tests/unit/test_owned_paths_adoption.py` replays this role's task file on a temporary directory
  with the real module: the manifest bytes are frozen, the first run with no manifest removes
  nothing, a release that drops one path removes that file and no other, and a path outside the roots
  or with a name they do not allow is refused. `tests/unit/test_owned_paths.py` is the pattern's own
  suite, linked.
- `molecule/default` installs the role on a systemd container, writes one valid and one tag pin,
  runs the writer and asserts the gauge. It also proves the removal rules on systemd: strangers left
  in the two directories survive, dropping the timer stops and removes it alone, and a listed path
  outside the roots is refused and kept. `verify.yml` reads the manifest. Run through the harness only.

# demo1_image_settle

Names, on demo1, the images the broker has loaded from `ansible/images/carried_images.json`, so
that a slot can run them by name. It runs `carry_image.py settle-all` on a timer.

## What the role does

- Copies `carry_image.py` to `/usr/local/lib/branchleft/settle/` and the list to
  `/usr/local/lib/branchleft/images/` (the tool reads the list from there).
- Runs the tool once in the apply, before the roles that use the images by name (`demo1_build`, the gate
  and the edge), and says what each image came to. A refusal there does not stop the apply.
- Installs `branchleft-image-settle.service` (oneshot) and a ten-minute timer.
- Its tasks are one block gated on `demo1_image_settle_enabled`, so with the default demo1 is unchanged.
  The timer is enabled only when that is true.

## Results

`settle-all` prints one line per listed image. `not_loaded` is a wait (the load has not happened),
not a failure, and exits 0. Any other reason (a failed tag, a failed pin, a failed create probe)
exits 1, so the unit shows failed.

## Follow-up

- On by default (`demo1_image_settle_enabled: true`), so a load by the push is named on the next tick.

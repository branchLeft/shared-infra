# branchleft-shared-infra

## 0.1.1

### Patch Changes

- 851cb21: broker_deploy: refuse a broker port that is not loopback only, and fix the listener test's refusal pattern.
- fae1301: broker_tunnel_client: the drift check reports a drop-in change only when the file differs, and its drop-in hashes match on an identical file.
- 891b91c: control-plane: new sites start on the Ghost 6.85.2 site image, and the pin's commit names its builder.
- 96de3de: demo1: the front door waits two minutes before it asks for certificate validation, and the trial broker is 0.2.7.
- e704e7c: A demo1 plan judges the mail spool Compose file the apply will place, not the host's previous one.
- b5e5f16: control plane: the invitation resend switch is optional in owner_vars. The enrolment check and its tests accept an owner_vars file without it.
- 1ec6fff: control plane: new sites start on the Ghost 6.85.2 image, and the placement file's digest and checksum move with it.
- 9be49f6: Versioned root for the changeset release flow.
- b8d82e1: Tests: the fixtures and comments that named the estate's public addresses now use documentation addresses, except the monitoring alert-rule fixtures, which keep their values. The two checks that mirror a live value read it from the live config instead.
- 6a749e0: The trial broker is 0.3.0, and it is told which site image carries trial sign-in.
- a61e555: control_plane: with the break-glass switch on, the demo lifecycle worker reads the public key its sign-in links are checked with, and the estate lists the one image that has the break-glass adapter. Off, the worker's files and the estate are unchanged.

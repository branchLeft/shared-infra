# Comment narrative for `test_mx1_playbook.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 3-15)

```text
check_enrolment.py (R2, R9) holds a playbook to the host's list in host_roles/<host>.yml but
leaves the order after the pull roles free. For the mail host the order carries meaning, so this
file pins it, and pins what keeps the mail reconcilers' steps off:

  * host_inputs first, because it sets the optional publish token mx1_abuse_page takes;
  * host_baseline next, because mx1_stack needs the Docker it installs;
  * mx1_stack before mail_reconcilers, the order the mail host has always been provisioned in;
  * mx1_abuse_page before mail_reconcilers, because it reads the mailbox through the Stalwart that
    mx1_stack runs, and mail_reconcilers last, because its zone check refuses by design and a
    refusal must stop no other role;
  * the same five roles, in the same order, are mx1's file in host_roles/;
  * mx1_stack, mail_reconcilers and mx1_abuse_page are on no other host's row, because each is
    written for the mail host and nothing else;
  * the host's owner_vars file holds only the three mail_reconcilers switches, so no step
    allow-list can reach mail_reconcilers through the pull.
```

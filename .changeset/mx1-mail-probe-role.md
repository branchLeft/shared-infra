---
'branchleft-shared-infra': patch
---

ansible: a new role, mx1_mail_probe, default off. Once its config and password files are sealed on ops1, it sends one test message through mx1 every ten minutes, records when it reaches the outside mailbox, and pages the owner through Mx1MailProbeNotArrived when none has arrived for 30 minutes.

# Town 1 test tenant fixtures

`demos.json` is the demo register and `seed.json` the seed of promotion requests the provisioning
API reads (`PROVISIONING_SEED_FILE`). Both name one synthetic test tenant, the Town 1 test tenant,
and nothing else. Its tenant id is the same as in
`ansible/roles/provisioning_controller_host/files/register.json`; the check
`ansible/checks/check_test_tenant_register.py` refuses a change that makes them differ.

The control_plane role delivers both files when the provisioning API is enabled (root:root 0644).
The owner places nothing for the test tenant.

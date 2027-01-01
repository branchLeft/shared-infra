"""Check the host playbooks under the gated pull.

See check_enrolment.comments.md, block 1.
"""

from __future__ import annotations

import copy
import re
import sys
from pathlib import Path

import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
SIGNER_KEY = "pull_trigger_signers"
REMOTE_KEY = "pull_trigger_remote_url"
PLAYBOOK_KEY = "pull_trigger_playbook"
PLAYBOOKS_KEY = "pull_trigger_playbooks"
HOST_KEY = "enrolled_host"
CONFIG_VAR = "pull_trigger_config"
DERIVATION_KEYS = (REMOTE_KEY, PLAYBOOK_KEY, PLAYBOOKS_KEY)
PROTECTED_KEYS = frozenset((SIGNER_KEY, HOST_KEY, *DERIVATION_KEYS))
VARS_SUFFIXES = frozenset((".yml", ".yaml", ".json", ""))
LOADED_DIRS = frozenset(
    (
        "vars",
        "defaults",
        "group_vars",
        "host_vars",
        "tasks",
        "meta",
        "handlers",
        "playbooks",
        "trust",
        "owner_vars",
        "inventories",
    )
)
TASK_SUFFIXES = (".yml", ".yaml")
TREES = ("playbooks", "trust", "owner_vars")
TREE_RULES = {"playbooks": "R2", "trust": "R5", "owner_vars": "R10"}
OWNER_VARS_DIR = "owner_vars"
# The keys a host's owner_vars file holds, exactly. A host named nowhere here may have no file.
CI_LOGIN_VARS = frozenset(("ci_login_keys", "ci_login_manage_keys"))
# See check_enrolment.comments.md, block 2.
JUMP_VARS = frozenset(
    (
        "ci_jump_keys",
        "ci_jump_manage_keys",
        "ci_jump_own_address",
        "ci_jump_destinations",
    )
)
# The hosts that apply ci_jump, one entry each. check() requires this to equal the hosts whose
# file in host_roles/ lists the role, so a host cannot gain the role without its owner_vars
# keys, nor the keys without the role.
JUMP_HOSTS = frozenset(("edge1", "edget"))
JUMP_ROLE = "ci_jump"
# See check_enrolment.comments.md, block 3.
SPOOL_JUMP_VARS = frozenset(
    (
        "ci_jump_spool_keys",
        "ci_jump_spool_manage_keys",
        "ci_jump_spool_destinations",
        "ci_jump_spool_port",
    )
)
SPOOL_JUMP_HOSTS = frozenset(("edget",))
# The image the edge_stack role makes a host's first pin from. It is optional: without it a host
# with no pin is refused as before, and a host that has a pin is never touched by it. It is public
# text; the role holds the shape (vars/main.yml, edge_stack_first_image_pattern: the edge image by
# digest and no other), so only the type is read here, as for APPS_IMAGE_KEY. edget only: edge1 had
# its pin made by hand, and the role's input is the owner's per host.
EDGE_STACK_FIRST_IMAGE_KEY = "edge_stack_first_image"
EDGE_STACK_FIRST_IMAGE_HOSTS = frozenset(("edget",))
# The owner's switch for edge-t's edge stack: a bool the role reads. Required on edget, where the
# file ships it false; edge1 has no such key and its role applies as before (role default true).
EDGE_STACK_SWITCH_KEY = "edge_stack_enabled"
# The mailbox for the ACME_EMAIL the role generates into edge-t's secrets file (roles/edge_stack,
# "Generated secrets file"). Required on edget, where the file ships it empty until the owner writes
# it; text only, and the role refuses an empty or malformed value before it writes anything. edge1
# holds the same mailbox (owner_vars/edge1.yml), with its own generate-once opt-in in the playbook.
EDGE_STACK_ACME_EMAIL_KEY = "edge_stack_acme_email"
# The two inputs of the edge_entry role (the tenant edge's entry account and its forced-command key
# line). The switch is a bool the owner flips; the key is the controller's public key, one line of
# text whose shape the role holds (edge_entry_key_pattern), so only the type is read here. Both are
# required on edget, where the file ships the switch false.
EDGE_ENTRY_SWITCH_KEY = "edge_entry_enabled"
# mx1's four switches: the sites key on, the collector off until its own preconditions hold, the
# delivery report mailboxes on, and delivery status notices offered on port 587 on.
MX1_SITES_SWITCH_KEY = "mail_reconcilers_sites_key_enabled"
MX1_COLLECTOR_SWITCH_KEY = "mail_reconcilers_collector_enabled"
MX1_RETURN_PATH_SWITCH_KEY = "mail_reconcilers_return_path_enabled"
MX1_DSN_SWITCH_KEY = "mail_reconcilers_dsn_submission_enabled"
MX1_SWITCH_KEYS = frozenset(
    (
        MX1_SITES_SWITCH_KEY,
        MX1_COLLECTOR_SWITCH_KEY,
        MX1_RETURN_PATH_SWITCH_KEY,
        MX1_DSN_SWITCH_KEY,
    )
)
EDGE_ENTRY_KEY_KEY = "edge_entry_key"
APPS_IMAGE_KEY = "control_plane_db_apps_image"
# See check_enrolment.comments.md, block 4.
CONTROL_PLANE_IMAGE_KEY = "control_plane_app_image"
# The owner's switch for the provisioning API on ops1. It is a bool the control_plane role
# turns into the API's scale: absent or false keeps the API at scale 0. The role holds its default
# (false), so only the type is read here. It is optional, since the role's default is the off state.
CONTROL_PLANE_PROVISIONING_KEY = "control_plane_provisioning_enabled"
# The owner's switch for the control-plane backup's nightly timer on ops1. A bool the
# control_plane_backup role reads; absent keeps the timer off (the role's default). Optional.
CONTROL_PLANE_BACKUP_TIMER_KEY = "control_plane_backup_timer_enabled"
# The owner's switch for the backup worker's nightly timer on ops1: a bool the backup_worker role
# reads. Absent keeps the role's default (false, the timer off). Optional, ops1 alone.
BACKUP_WORKER_TIMER_KEY = "backup_worker_timer_enabled"
# The owner's switch for tenant backup enrolment on ops1. Its value is a template that is true only when both
# spare storage keys are sealed to ops1 and the restore drill's environment is enabled (owner_vars/ops1.yml). The
# checker reads only that it names both sealed values; the test beside it renders the template.
TENANT_BACKUP_ENROL_KEY = "tenant_backup_enrol_enabled"
TENANT_BACKUP_SEALED_KEY_ID_DEST = "/etc/branchleft/sealed/tenant-backup-spare-access-key-id"
TENANT_BACKUP_SEALED_SECRET_DEST = "/etc/branchleft/sealed/tenant-backup-spare-secret-access-key"
# The owner's switch for the front door on ops1: a bool the control_plane role reads and turns into
# the front door's scale. Absent or false keeps it held (scale 0). The role holds its default, so
# only the type is read here. Optional, ops1 alone.
FRONTDOOR_SWITCH_KEY = "control_plane_frontdoor_switch_on"
# The erasure waiting-count reader on ops1 (erasure_late_textfile role). Off by default; true only
# once the console image that carries dist/erasure/waitingMain.js is the one the stack runs.
ERASURE_LATE_TEXTFILE_KEY = "erasure_late_textfile_enabled"
# The host_age_identity role's two owner values: the switch that makes the host's own key pair, and
# the list of values sealed to that key. Both are optional, since the role's defaults are off and
# empty. HOST_AGE_IDENTITY_HOSTS is held equal to the hosts that list the role.
HOST_AGE_IDENTITY_KEY = "host_age_identity_enabled"
HOST_AGE_IDENTITY_SEALED_KEY = "host_age_identity_sealed"
HOST_AGE_IDENTITY_KEYS = frozenset((HOST_AGE_IDENTITY_KEY, HOST_AGE_IDENTITY_SEALED_KEY))
HOST_AGE_IDENTITY_ROLE = "host_age_identity"
HOST_AGE_IDENTITY_HOSTS = frozenset(("app1", "db1", "edge1", "micros1", "ops1"))
# micros1 only: a bool, optional, that lets the storage_gateway role replace a master secret already
# in place with a different one. Absent is false, the role's default: a replacement is never by
# accident.
STORAGE_GATEWAY_REPLACE_KEY = "storage_gateway_master_secret_replace"
STORAGE_GATEWAY_REPLACE_HOSTS = frozenset(("micros1",))
STORAGE_GATEWAY_REPLACE_KEYS = frozenset((STORAGE_GATEWAY_REPLACE_KEY,))
# micros1 only, both optional, the owner's in owner_vars/micros1.yml: the bool that turns on the
# safety service's local answer (absent is false), and the hash source's origin, which the role
# requires with it. The role holds the origin's shape, so only its type is read here.
SAFETY_LOCAL_ANSWER_KEY = "safety_service_local_answer_enabled"
SAFETY_HASH_SOURCE_KEY = "safety_service_arachnid_base_url"
SAFETY_LOCAL_ANSWER_HOSTS = frozenset(("micros1",))
SAFETY_LOCAL_ANSWER_KEYS = frozenset((SAFETY_LOCAL_ANSWER_KEY, SAFETY_HASH_SOURCE_KEY))
# The two inputs of the ring_controller_host role. Each is public text that is empty until the
# owner sets it, and an empty digest keeps the controller's timer off. The role holds the shapes
# (its vars/main.yml patterns), so only the type is read here, as for APPS_IMAGE_KEY.
RING_CONTROLLER_TEXT_KEYS = frozenset(
    (
        "ring_controller_host_bundle_sha256",
        "ring_controller_host_bundle_url",
    )
)
# The ring controller's ledger endpoint: the https address of the Object Storage the promotion
# ledger is published to. Public text, empty until the owner sets it, and optional, since an
# empty endpoint is the role's inert default (no publishing). The role holds the shape (its
# vars/main.yml pattern), so only the type is read here.
RING_CONTROLLER_OPTIONAL_TEXT_KEYS = frozenset(("ring_controller_host_ledger_endpoint",))
# The two inputs of the ci_step_login role, which only ops1 applies: the step key's public half
# and the source addresses it may connect from. The role holds the shapes (key type and length,
# an address or a /24 to /32 range), so only the types are read here.
STEP_LOGIN_KEY = "ci_step_login_key"
STEP_LOGIN_FROM = "ci_step_login_from"
STEP_LOGIN_VARS = frozenset((STEP_LOGIN_KEY, STEP_LOGIN_FROM))
# See check_enrolment.comments.md, block 5.
HOST_TLS_KEY = "host_tls_identity_peer_cert"
HOST_TLS_ROLE = "host_tls_identity"
HOST_TLS_HOSTS = frozenset(("demo1", "edge1"))
# The two host ports of the sweego_receiver role, whole numbers the owner names. The role holds the
# range and the difference between them (its _inputs.yml), so only the type is read here. edge1
# only: the role refuses any other host, and the playbook lists it there alone.
SWEEGO_RECEIVER_PORT_KEYS = frozenset(("sweego_receiver_port", "sweego_receiver_drain_port"))
# See check_enrolment.comments.md, block 6.
MAIL_COLLECTOR_TEXT_KEYS = frozenset(
    (
        "mail_collector_image",
        "mail_collector_smtp_host",
        "mail_collector_demo_mail_domain",
        "mail_collector_shim_scheme",
    )
)
MAIL_COLLECTOR_HOSTS_KEY = "mail_collector_hosts"
MAIL_COLLECTOR_PORT_KEYS = frozenset(("mail_collector_smtp_port", "mail_collector_shim_port"))
MAIL_COLLECTOR_SECURE_KEY = "mail_collector_smtp_secure"
MAIL_COLLECTOR_KEYS = (
    MAIL_COLLECTOR_TEXT_KEYS
    | MAIL_COLLECTOR_PORT_KEYS
    | frozenset((MAIL_COLLECTOR_HOSTS_KEY, MAIL_COLLECTOR_SECURE_KEY))
)
# The address the client also listens on so a container on ops1 can reach the forward. Public text,
# and optional: without it the forward stays on loopback. The role holds it to one private IPv4
# address.
BROKER_TUNNEL_CONTAINER_BIND_KEY = "broker_tunnel_client_container_bind_address"
# The digest of the site image a new trial starts on, public. Text only: the demo lifecycle role
# holds the shape (sha256 and 64 hex), and its timer stays off while the value is absent or empty.
DEMO_LIFECYCLE_IMAGE_DIGEST_KEY = "demo_lifecycle_image_digest"
# The digest of the demo gate image demo1 installs, public. Absent or empty means the gate is off.
# check_demo1_gate_pin.py compares a set value with the attestation; the shape is held here.
DEMO1_GATE_IMAGE_DIGEST_KEY = "demo1_gate_image_digest"
DEMO1_GATE_DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
# The SHA-256 of demo1's drain token, public. The role writes it as the one token line; empty skips
# the spool. The shape is 64 lower-case hex, checked here and by the role.
DEMO1_DRAIN_TOKEN_SHA256_KEY = "demo1_egress_spool_drain_token_sha256"  # noqa: S105 - a key name
DEMO1_DRAIN_TOKEN_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
# The storage gateway's admin origin and the public CA certificate its certificate chains to, for
# the provisioning_controller_host role. Both are public text, and optional: a file without them
# leaves the role's empty defaults, which keep the gateway off. The role holds their shapes and
# that both are set or neither.
PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS = frozenset(
    (
        "provisioning_controller_host_storage_gateway_url",
        "provisioning_controller_host_storage_gateway_ca_certificate",
    )
)
# The health_collector_host role's one input: the estate's tenant hosts and their private
# addresses, a list. It is optional, since an empty list is the role's inert default. The role holds
# what a name and an address may be (its argument_specs and vars), so only that it is a list is read
# here, as for MAIL_COLLECTOR_HOSTS_KEY.
HEALTH_COLLECTOR_HOSTS_KEY = "health_collector_host_hosts"
# The four public hostnames the control_plane_db identity step is configured with: a mapping of
# exactly console, portal, frontdoor and identity, each text (the role holds the hostname pattern).
IDENTITY_HOSTNAMES_KEY = "control_plane_db_identity_hostnames"
IDENTITY_HOSTNAME_NAMES = frozenset(("console", "portal", "frontdoor", "identity"))
# See check_enrolment.comments.md, block 11. The mail spool on app-t1 (appt1): the switch is a bool,
# the digest and the path account's two values are text, and all four are optional, since the role
# does nothing until its inputs are set. ops1 holds two more for its own path table.
SPOOL_SWITCH_KEY = "tenant_mail_spool_enabled"
SPOOL_TEXT_KEYS = frozenset(
    (
        "tenant_mail_spool_drain_token_sha256",
        "spool_path_account_public_key",
        "spool_path_account_from_address",
    )
)
SPOOL_APPT1_KEYS = frozenset((SPOOL_SWITCH_KEY,)) | SPOOL_TEXT_KEYS
# demo1 trusts ops1's spool key through its spool_path_account role: the public half of
# ops1's key and the address ops1 dials from. Both are text, and both or neither (the
# role refuses one alone). Only the type is read here.
SPOOL_DEMO1_KEYS = frozenset(("spool_path_account_public_key", "spool_path_account_from_address"))
SPOOL_PATHS_HOSTS_KEY = "spool_paths_hosts"
SPOOL_PATHS_ALIAS_KEY = "spool_paths_alias_block"
SPOOL_OPS1_KEYS = frozenset((SPOOL_PATHS_HOSTS_KEY, SPOOL_PATHS_ALIAS_KEY))
# The owner's switch for the identity reconciler in ops1's apply. A bool the control_plane role
# reads; absent keeps the reconciler off (the role's default). Optional.
IDENTITY_SWITCH_KEY = "control_plane_identity_enabled"
# The switch for the break-glass key that signs trial sign-in links, a bool the control_plane
# role reads. Absent keeps it off (the role's default). Optional.
BREAK_GLASS_SWITCH_KEY = "control_plane_break_glass_enabled"
# The address the demo lifecycle worker reaches the demo broker on, through the broker_tunnel_client
# forward. Text only: the demo lifecycle role holds the shape (a private IPv4 http URL), so only the
# type is read here.
DEMO_LIFECYCLE_BROKER_URL_KEY = "demo_lifecycle_broker_url"
# The identity step's front-door account list switch. The one value an owner file may hold is
# 'listed', which turns the list on: the sealed owner address becomes the list. Absent is off, the
# role's default. ops1 only and optional. The role holds the rest (its argument checks), so only
# the value is read here.
CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY = "control_plane_identity_accounts"
CONTROL_PLANE_IDENTITY_ACCOUNTS_VALUE = "listed"
_BASE_OPTIONAL_OWNER_KEYS: dict[str, frozenset[str]] = {
    "ops1": frozenset(
        (
            DEMO_LIFECYCLE_IMAGE_DIGEST_KEY,
            BROKER_TUNNEL_CONTAINER_BIND_KEY,
            CONTROL_PLANE_BACKUP_TIMER_KEY,
            BACKUP_WORKER_TIMER_KEY,
            TENANT_BACKUP_ENROL_KEY,
            CONTROL_PLANE_IMAGE_KEY,
            CONTROL_PLANE_PROVISIONING_KEY,
            FRONTDOOR_SWITCH_KEY,
            CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY,
            ERASURE_LATE_TEXTFILE_KEY,
            HEALTH_COLLECTOR_HOSTS_KEY,
            IDENTITY_SWITCH_KEY,
            BREAK_GLASS_SWITCH_KEY,
        )
    )
    | PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS
    | RING_CONTROLLER_OPTIONAL_TEXT_KEYS
    | MAIL_COLLECTOR_KEYS
    | SPOOL_OPS1_KEYS,
    "appt1": SPOOL_APPT1_KEYS,
    "demo1": frozenset((DEMO1_GATE_IMAGE_DIGEST_KEY, DEMO1_DRAIN_TOKEN_SHA256_KEY)),
    **{
        host: SPOOL_JUMP_VARS
        | (
            frozenset((EDGE_STACK_FIRST_IMAGE_KEY,))
            if host in EDGE_STACK_FIRST_IMAGE_HOSTS
            else frozenset()
        )
        for host in SPOOL_JUMP_HOSTS
    },
}
# Keys a host's file may omit, by host. Every other allowed key is required.
OPTIONAL_OWNER_KEYS: dict[str, frozenset[str]] = {
    host: _BASE_OPTIONAL_OWNER_KEYS.get(host, frozenset())
    | (HOST_AGE_IDENTITY_KEYS if host in HOST_AGE_IDENTITY_HOSTS else frozenset())
    | (STORAGE_GATEWAY_REPLACE_KEYS if host in STORAGE_GATEWAY_REPLACE_HOSTS else frozenset())
    | (SAFETY_LOCAL_ANSWER_KEYS if host in SAFETY_LOCAL_ANSWER_HOSTS else frozenset())
    for host in (*_BASE_OPTIONAL_OWNER_KEYS, *HOST_AGE_IDENTITY_HOSTS)
}
# micros1's public host key, which the tenants_paths role pins for its tenants-gateway row. Public
# text, empty until the host look prints it; the role holds the shape and checks an enabled row's.
TENANTS_PATHS_MICROS1_HOST_KEY_KEY = "tenants_paths_micros1_host_key"
# The names of the tenants_paths rows whose forward ops1 runs. The role refuses a name that is no
# row, so only the shape is read here.
TENANTS_PATHS_ENABLED_KEY = "tenants_paths_enabled"
# The eight inputs of the provisioning_controller_host role. Each is public text that is empty
# until the owner sets it; the role holds the shapes (its vars/main.yml patterns), so only the type
# is read here. The two jump account names are not among them: they are host inputs (the host_inputs
# row of ops1, names held out of the repository), so an owner_vars file that holds one is refused as
# an unknown key.
PROVISIONING_CONTROLLER_TEXT_KEYS = frozenset(
    (
        "provisioning_controller_host_bundle_sha256",
        "provisioning_controller_host_bundle_url",
        "provisioning_controller_host_edge1_host_key",
        "provisioning_controller_host_edget_host_key",
        "provisioning_controller_host_app_t1_host_key",
        "provisioning_controller_host_db_t1_host_key",
    )
)
# The broker tunnel's public values: demo1's address and host key for ops1's client, and the
# public half of ops1's key for demo1. Each is text, empty until it has been read off the host.
BROKER_TUNNEL_CLIENT_KEYS = frozenset(
    (
        "broker_tunnel_client_demo1_address",
        "broker_tunnel_client_demo1_host_key",
        BROKER_TUNNEL_CONTAINER_BIND_KEY,
    )
)
BROKER_TUNNEL_ACCOUNT_KEYS = frozenset(("demo1_build_tunnel_ops1_public_key",))
_BASE_OWNER_KEYS = {
    "appt1": SPOOL_APPT1_KEYS,
    "demo1": BROKER_TUNNEL_ACCOUNT_KEYS
    | SPOOL_DEMO1_KEYS
    | frozenset((DEMO1_GATE_IMAGE_DIGEST_KEY, DEMO1_DRAIN_TOKEN_SHA256_KEY)),
    "edge1": CI_LOGIN_VARS | SWEEGO_RECEIVER_PORT_KEYS | frozenset((EDGE_STACK_ACME_EMAIL_KEY,)),
    "mx1": MX1_SWITCH_KEYS,
    "edget": frozenset(
        (
            EDGE_STACK_FIRST_IMAGE_KEY,
            EDGE_STACK_SWITCH_KEY,
            EDGE_STACK_ACME_EMAIL_KEY,
            EDGE_ENTRY_SWITCH_KEY,
            EDGE_ENTRY_KEY_KEY,
        )
    ),
    "ops1": frozenset(
        (
            "pull_trigger_steps",
            TENANTS_PATHS_MICROS1_HOST_KEY_KEY,
            TENANTS_PATHS_ENABLED_KEY,
            APPS_IMAGE_KEY,
            CONTROL_PLANE_IMAGE_KEY,
            CONTROL_PLANE_PROVISIONING_KEY,
            CONTROL_PLANE_BACKUP_TIMER_KEY,
            BACKUP_WORKER_TIMER_KEY,
            TENANT_BACKUP_ENROL_KEY,
            FRONTDOOR_SWITCH_KEY,
            ERASURE_LATE_TEXTFILE_KEY,
            BREAK_GLASS_SWITCH_KEY,
        )
    )
    | STEP_LOGIN_VARS
    | RING_CONTROLLER_TEXT_KEYS
    | RING_CONTROLLER_OPTIONAL_TEXT_KEYS
    | PROVISIONING_CONTROLLER_TEXT_KEYS
    | PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS
    | BROKER_TUNNEL_CLIENT_KEYS
    | MAIL_COLLECTOR_KEYS
    | frozenset(
        (
            HEALTH_COLLECTOR_HOSTS_KEY,
            DEMO_LIFECYCLE_BROKER_URL_KEY,
            CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY,
            DEMO_LIFECYCLE_IMAGE_DIGEST_KEY,
            IDENTITY_HOSTNAMES_KEY,
            IDENTITY_SWITCH_KEY,
        )
    ),
}
OWNER_VARS_KEYS = {
    host: _BASE_OWNER_KEYS.get(host, frozenset())
    | (JUMP_VARS if host in JUMP_HOSTS else frozenset())
    | (SPOOL_JUMP_VARS if host in SPOOL_JUMP_HOSTS else frozenset())
    | (SPOOL_OPS1_KEYS if host == "ops1" else frozenset())
    | (frozenset((HOST_TLS_KEY,)) if host in HOST_TLS_HOSTS else frozenset())
    | (HOST_AGE_IDENTITY_KEYS if host in HOST_AGE_IDENTITY_HOSTS else frozenset())
    | (STORAGE_GATEWAY_REPLACE_KEYS if host in STORAGE_GATEWAY_REPLACE_HOSTS else frozenset())
    | (SAFETY_LOCAL_ANSWER_KEYS if host in SAFETY_LOCAL_ANSWER_HOSTS else frozenset())
    for host in (*_BASE_OWNER_KEYS, *JUMP_HOSTS, *HOST_TLS_HOSTS, *HOST_AGE_IDENTITY_HOSTS)
}
STEPS_KEY = "pull_trigger_steps"
# Only the shape of an allow-list entry. Which ids, tags and words are valid is the program's
# rule alone (pull_trigger.py: STEP_IDS, _step_from, WORD_PATTERN), and test_step_allowlist.py
# feeds the real file through the program's own parser, so none of it is copied here.
STEP_ENTRY = frozenset(("id", "tag", "word"))
OWNER_KEY_ENTRY = frozenset(("key", "mode"))
OWNER_KEY_MODES = frozenset(("apply", "check"))
# A ci_jump_keys entry is the public key and, if the key is to reach fewer hosts than the shared
# list names, the list of destinations that key alone has. The options of the written line are the
# role's, so no other field has a place.
JUMP_KEY_ENTRY = frozenset(("key",))
JUMP_KEY_ENTRY_FIELDS = frozenset(("key", "destinations"))
README_EXCEPTIONS = frozenset(("playbooks/README.md", "trust/README.md"))
INCLUDE_VARS = frozenset(
    ("include_vars", "ansible.builtin.include_vars", "ansible.legacy.include_vars")
)
TASK_FILE_LOADERS = frozenset(
    (
        "include",
        "include_tasks",
        "import_tasks",
        "import_playbook",
        "ansible.builtin.include",
        "ansible.builtin.include_tasks",
        "ansible.builtin.import_tasks",
        "ansible.builtin.import_playbook",
        "ansible.legacy.include_tasks",
        "ansible.legacy.import_tasks",
        "ansible.legacy.import_playbook",
    )
)
ROLE_LOADERS = frozenset(
    (
        "include_role",
        "import_role",
        "ansible.builtin.include_role",
        "ansible.builtin.import_role",
        "ansible.legacy.include_role",
        "ansible.legacy.import_role",
    )
)
LOADER_MODULES = INCLUDE_VARS | TASK_FILE_LOADERS | ROLE_LOADERS
ROLE_SUBFILE_KEYS = ("tasks_from", "vars_from", "defaults_from", "handlers_from")
ACTION_KEYS = ("action", "local_action")
ROLE_LISTS = frozenset(("roles", "dependencies"))
ENROLLED_ROLE = "pull_trigger"
SHARED_INCLUDES = ("pull_trigger_common.yml", "refuse_other_hosts.yml", "require_signers.yml")
COMMON_INCLUDE = "{{ playbook_dir }}/includes/pull_trigger_common.yml"
REFUSE_TASKS = "includes/refuse_other_hosts.yml"
SIGNER_TASKS = "includes/require_signers.yml"
DERIVED_PLAYBOOK = "ansible/playbooks/{{ enrolled_host }}.yml"
REMOTE_URL = "https://github.com/branchLeft/shared-infra.git"
SIGNERS_EXPR = "{{ pull_trigger_signers }}"
REMOTE_EXPR = "{{ pull_trigger_remote_url }}"
CONFIG_DEST = "{{ pull_trigger_config_path }}"
CONFIG_CONTENT = (
    "{{ pull_trigger_config | ansible.builtin.combine(pull_trigger_config_source)"
    " | ansible.builtin.to_nice_json }}\n"
)
CONFIG_MENTION = re.compile(r"pull_trigger_config(\b|_path\b)")
REFUSE_ASSERT = [
    "ansible_play_hosts_all | length == 1",
    "inventory_hostname in ['localhost', enrolled_host]",
]
SIGNER_ASSERT = ["pull_trigger_signers | length > 0"]
EXPECTED_ROLES = [
    {
        "role": "../roles/ansible_runtime",
        "vars": {"ansible_runtime_requirements_src": "{{ playbook_dir }}/../requirements.txt"},
    },
    {"role": "../roles/pull_trigger"},
]
# See check_enrolment.comments.md, block 7.
# The third-party image register: the rows the edge playbooks pass to deploy_tooling. Read here,
# so the playbooks' copies are held to the register by R2 and not to a second literal.
_THIRD_PARTY_REGISTER: list[object] = list(
    yaml.safe_load((ROOT / "ansible" / "checks" / "third_party_images.yml").read_text())["images"]
)
HOST_PLAY_VARS: dict[str, dict[str, object]] = {
    "edge1": {
        "deploy_tooling_host_class": "gateway",
        "deploy_tooling_third_party_register": _THIRD_PARTY_REGISTER,
        "egress_nat_gateway_enabled": True,
        "edge_firewall_nat_source": "10.20.1.0/24",
        "edge_firewall_enforce": False,
        "edge_stack_generate_env": True,
    },
    "edget": {
        "egress_nat_gateway_enabled": True,
        "deploy_tooling_third_party_register": _THIRD_PARTY_REGISTER,
        "deploy_tooling_host_class": "internal",
        "edge_stack_profile": "tenant",
        "edge_stack_generate_env": True,
        "host_baseline_journal_retention_days": 30,
        "node_exporter_tenant_public_reader_enabled": True,
    },
    "app1": {
        "deploy_tooling_host_class": "app",
        "deploy_tooling_policy_variant": "standard",
        "deploy_tooling_policy_db_host": "10.20.1.20",
    },
    "ops1": {"deploy_tooling_host_class": "internal"},
    "db1": {"deploy_tooling_host_class": "internal"},
    # The three tenant hosts keep their journal for 30 days, inside the 90 days the privacy
    # notice states for server logs; test_tenant_host_monitoring.py holds the figure and
    # the ceiling.
    "dbt1": {"deploy_tooling_host_class": "internal", "host_baseline_journal_retention_days": 30},
    "appt1": {
        "deploy_tooling_host_class": "app",
        "deploy_tooling_policy_variant": "standard",
        "deploy_tooling_policy_db_host": "10.20.1.200",
        "host_baseline_journal_retention_days": 30,
        "tenant_health_router_enabled": True,
        "node_exporter_tenant_mail_reader_enabled": True,
    },
    # mx1's jail has no ignoreip line (the opt-out of host_baseline). The pin is here, and the
    # playbook must carry the same value (R2 holds it exactly).
    "mx1": {"host_baseline_fail2ban_ignoreip_none": True},
    # micros1, the private storage gateway host: no policy program, not the gateway.
    "micros1": {"deploy_tooling_host_class": "internal"},
}
PLAY_KEYS = frozenset(("name", "hosts", "gather_facts", "vars", "vars_files", "pre_tasks", "roles"))
# R2: ops1 alone carries post_tasks, exactly one include of the file that ends its run red on the
# identity problem. The file holds one fail task, pinned below, so the ending is the same on every
# run.
ENDING_HOSTS = frozenset(("ops1",))
ENDING_PLAY_KEYS = PLAY_KEYS | {"post_tasks"}
ENDING_FILE = "fail_on_identity_problem.yml"
ENDING_INCLUDE = f"includes/{ENDING_FILE}"
ENDING_MODULES = ("ansible.builtin.fail", "fail")
ENDING_MSG = "{{ control_plane_identity_problem }}"
ENDING_WHEN = "control_plane_identity_problem | default('') | length > 0"
# R12: a bootstrap playbook, playbooks/bootstrap/HOST.yml, is the one entry for the owner's hand
# bootstrap that installs the pull and nothing else. It is never pulled (the pull runs only
# playbooks/HOST.yml, R3), so it is pinned here to the two pull roles, one level deeper than a host
# playbook, and a service role in it is a finding.
BOOTSTRAP_DIR = "bootstrap"
BOOTSTRAP_COMMON = "{{ playbook_dir }}/../includes/pull_trigger_common.yml"
BOOTSTRAP_REFUSE = "../includes/refuse_other_hosts.yml"
BOOTSTRAP_SIGNER = "../includes/require_signers.yml"
BOOTSTRAP_ROLES = [
    {
        "role": "../../roles/ansible_runtime",
        "vars": {"ansible_runtime_requirements_src": "{{ playbook_dir }}/../../requirements.txt"},
    },
    {"role": "../../roles/pull_trigger"},
]
# The one task a bootstrap play carries beside its roles: the seeding tool of the host's private
# inputs, copied from the checkout to a fixed root-only path. A plan runs in check mode, which
# never replaces the pull's current link, so the tool cannot come from a first apply.
SEED_TOOL_SRC = "{{ playbook_dir }}/../../tools/seed_host_inputs.py"
SEED_TOOL_DEST = "/usr/local/sbin/seed_host_inputs.py"
BOOTSTRAP_TASKS = [
    {
        "name": "Install the host-inputs seeding tool, root-only, at its one fixed path",
        "ansible.builtin.copy": {
            "src": SEED_TOOL_SRC,
            "dest": SEED_TOOL_DEST,
            "owner": "root",
            "group": "root",
            "mode": "0700",
        },
    }
]
BOOTSTRAP_KEYS = PLAY_KEYS | {"tasks"}
# One file per host, HOST.yml, each a list of role names: a pull request that gives one host a
# role touches that host's file and no other, so two such pull requests do not meet on a line.
HOST_ROLES_DIR = "checks/host_roles"
ROLE_PATH = "../roles/"
ROLE_NAME = re.compile(r"[a-z][a-z0-9_]*")
HOST_NAME = re.compile(r"[a-z][a-z0-9]*")
PULL_ROLES = frozenset(("ansible_runtime", "pull_trigger"))
LOADER_ROLE = "host_inputs"
EXPECTED_COMMON = {
    REMOTE_KEY: REMOTE_URL,
    PLAYBOOK_KEY: DERIVED_PLAYBOOK,
    PLAYBOOKS_KEY: ["{{ pull_trigger_playbook }}"],
}


# The one definition of the loader every read uses: libyaml's C parser where PyYAML was built
# with it (the pinned wheel is), else the pure-Python SafeLoader. Both build only plain data.
_BASE_LOADER: type[yaml.SafeLoader] = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


# PyYAML ships no type stubs and the lock has no types-PyYAML, so mypy sees SafeLoader as Any.
class _AnyTagLoader(_BASE_LOADER):  # type: ignore[misc]
    """SafeLoader with every tag accepted. Ansible's loader takes !unsafe and !vault, and a
    list that carries such a value still runs as plays, so the README play-list parse must
    not refuse to read one. Only the README play-list check uses it."""


def _construct_any_tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> object:
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_scalar(node)


_AnyTagLoader.add_multi_constructor("", _construct_any_tag)


# See check_enrolment.comments.md, block 8.
_PARSED: dict[tuple[type[yaml.SafeLoader], str], tuple[object, str | None]] = {}


def _load(
    path: Path, findings: list[str], label: str, loader: type[yaml.SafeLoader] = _BASE_LOADER
) -> object:
    """The one YAML reader, for every rule, for R6 and for the README play-list check. The

    See check_enrolment.comments.md, block 9.
    """
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        findings.append(f"{label}: cannot be read as YAML: {error}")
        return None
    parsed = _PARSED.get((loader, text))
    if parsed is None:
        try:
            # The loader is always a SafeLoader subclass whose only addition turns any tag into
            # a plain list, dict or string, so no Python object is built here.
            parsed = (yaml.load(text, Loader=loader), None)  # noqa: S506
        except (ValueError, yaml.YAMLError) as error:
            parsed = (None, str(error))
        _PARSED[(loader, text)] = parsed
    doc, error_text = parsed
    if error_text is not None:
        findings.append(f"{label}: cannot be read as YAML: {error_text}")
        return None
    # A copy, so a caller that changes what it was handed cannot change what the next caller
    # gets from the same cached parse.
    return copy.deepcopy(doc)


def _mapping(value: object) -> dict[str, object]:
    if isinstance(value, dict):
        return {str(key): item for key, item in value.items()}
    return {}


def _plays(doc: object) -> list[dict[str, object]]:
    if not isinstance(doc, list):
        return []
    return [_mapping(play) for play in doc if isinstance(play, dict)]


def _role_names(play: dict[str, object]) -> list[str]:
    roles = play.get("roles")
    if not isinstance(roles, list):
        return []
    names: list[str] = []
    for entry in roles:
        name: object = entry.get("role") if isinstance(entry, dict) else entry
        if isinstance(name, str):
            names.append(name)
    return names


def _enrolled(play: dict[str, object]) -> bool:
    return any(Path(name).name == ENROLLED_ROLE for name in _role_names(play))


def _exact_include(task: object, target: str) -> bool:
    """True when the task is a name and one include of the target, and nothing else."""
    if not isinstance(task, dict):
        return False
    for key in ("ansible.builtin.include_tasks", "include_tasks"):
        if key in task:
            return set(task) == {"name", key} and task[key] == target
    return False


def _plain_role(entry: object) -> str | None:
    """The role name of an entry that is exactly `role: ../roles/NAME` and no other key."""
    if not isinstance(entry, dict) or set(entry) != {"role"}:
        return None
    path = entry["role"]
    if not isinstance(path, str) or not path.startswith(ROLE_PATH):
        return None
    name = path[len(ROLE_PATH) :]
    return name if ROLE_NAME.fullmatch(name) else None


def _check_roles(label: str, stem: str, roles: object, listed: list[str], out: list[str]) -> None:
    """The two pull roles first, as pinned, then only plain entries from the host's own list."""
    pinned = len(EXPECTED_ROLES)
    if not isinstance(roles, list) or roles[:pinned] != EXPECTED_ROLES:
        out.append(f"{label}: roles must start with the runtime entry, then the bare trigger")
        return
    seen: list[str] = []
    for entry in roles[pinned:]:
        name = _plain_role(entry)
        if name is None:
            out.append(
                f"{label}: a role entry after the pull roles must be only `role: ../roles/NAME`"
            )
        elif name not in listed:
            out.append(
                f"{label}: role {name} is not on {stem}'s list in {HOST_ROLES_DIR}/{stem}.yml"
            )
        elif name in seen:
            out.append(f"{label}: role {name} is applied twice")
        else:
            seen.append(name)
    if LOADER_ROLE in seen and seen[0] != LOADER_ROLE:
        out.append(
            f"R11 {stem}.yml: role {LOADER_ROLE} must be the first role after the pull roles, "
            f"so no role runs before the host's inputs are loaded or refused"
        )


def _check_enrolled(
    stem: str,
    plays: list[dict[str, object]],
    listed: list[str],
    has_owner_vars: bool,
    findings: list[str],
) -> None:
    label = f"R2 {stem}.yml"
    if len(plays) != 1:
        findings.append(f"{label}: expected one play, found {len(plays)}")
        return
    play = plays[0]
    allowed = ENDING_PLAY_KEYS if stem in ENDING_HOSTS else PLAY_KEYS
    for key in sorted(set(play) - allowed):
        findings.append(f"{label}: play key {key} is not allowed, only {sorted(allowed)}")
    if play.get("hosts") != "all":
        findings.append(f"{label}: hosts must be all")
    expected_vars = {HOST_KEY: stem, **HOST_PLAY_VARS.get(stem, {})}
    if play.get("vars") != expected_vars:
        findings.append(f"{label}: vars must be exactly {expected_vars}")
    expected_files = [COMMON_INCLUDE, f"{{{{ playbook_dir }}}}/../trust/{stem}.yml"]
    if has_owner_vars:
        expected_files.append(f"{{{{ playbook_dir }}}}/../{OWNER_VARS_DIR}/{stem}.yml")
    if play.get("vars_files") != expected_files:
        findings.append(f"{label}: vars_files must be exactly {expected_files}")
    _check_roles(label, stem, play.get("roles"), listed, findings)
    pre_tasks = play.get("pre_tasks")
    expected_pre = [REFUSE_TASKS, SIGNER_TASKS]
    if not (
        isinstance(pre_tasks, list)
        and len(pre_tasks) == len(expected_pre)
        and all(
            _exact_include(task, target)
            for task, target in zip(pre_tasks, expected_pre, strict=True)
        )
    ):
        findings.append(f"{label}: pre_tasks must be exactly {REFUSE_TASKS}, then {SIGNER_TASKS}")
    if stem in ENDING_HOSTS:
        post_tasks = play.get("post_tasks")
        if not (
            isinstance(post_tasks, list)
            and len(post_tasks) == 1
            and _exact_include(post_tasks[0], ENDING_INCLUDE)
        ):
            findings.append(
                f"{label}: post_tasks must be exactly the one include of {ENDING_INCLUDE} "
                f"(the last task of the play, no other task before or after it, and no key "
                f"beside the include)"
            )


def _check_ending(includes: Path, findings: list[str]) -> None:
    """R2: the file post_tasks names holds exactly one task: its name, its fail with the identity
    problem as the message, and its when, and nothing else."""
    label = f"R2 playbooks/includes/{ENDING_FILE}"
    path = includes / ENDING_FILE
    if not path.is_file():
        findings.append(f"{label} is missing, and ops1's post_tasks names it")
        return
    doc = _load(path, findings, label)
    tasks = doc if isinstance(doc, list) else []
    if len(tasks) != 1 or not isinstance(tasks[0], dict):
        findings.append(f"{label}: must hold exactly one task")
        return
    task = _mapping(tasks[0])
    module = next((key for key in ENDING_MODULES if key in task), None)
    if module is None or set(task) != {"name", module, "when"}:
        findings.append(
            f"{label}: the one task must be a name, its fail and its when, nothing else"
        )
        return
    args = _mapping(task[module])
    if set(args) != {"msg"} or args["msg"] != ENDING_MSG:
        findings.append(f"{label}: fail must hold exactly msg: {ENDING_MSG!r}")
    if task["when"] != ENDING_WHEN:
        findings.append(f"{label}: when must be exactly {ENDING_WHEN!r}")


def _check_bootstrap(
    stem: str, plays: list[dict[str, object]], has_owner_vars: bool, findings: list[str]
) -> None:
    """R12: one bootstrap play for an enrolled host: its own vars and trust, the two pull roles and
    no other role, and the same two refusals first."""
    label = f"R12 bootstrap/{stem}.yml"
    if len(plays) != 1:
        findings.append(f"{label}: expected one play, found {len(plays)}")
        return
    play = plays[0]
    for key in sorted(set(play) - BOOTSTRAP_KEYS):
        findings.append(f"{label}: play key {key} is not allowed, only {sorted(BOOTSTRAP_KEYS)}")
    if play.get("hosts") != "all":
        findings.append(f"{label}: hosts must be all")
    if play.get("tasks") != BOOTSTRAP_TASKS:
        findings.append(
            f"{label}: tasks must be exactly the one copy of the seeding tool to {SEED_TOOL_DEST}"
        )
    if play.get("vars") != {HOST_KEY: stem}:
        findings.append(f"{label}: vars must be exactly {{{HOST_KEY!r}: {stem!r}}}")
    expected_files = [BOOTSTRAP_COMMON, f"{{{{ playbook_dir }}}}/../../trust/{stem}.yml"]
    if has_owner_vars:
        expected_files.append(f"{{{{ playbook_dir }}}}/../../{OWNER_VARS_DIR}/{stem}.yml")
    if play.get("vars_files") != expected_files:
        findings.append(f"{label}: vars_files must be exactly {expected_files}")
    if any(Path(name).name == LOADER_ROLE for name in _role_names(play)):
        findings.append(
            f"{label}: {LOADER_ROLE} must not be applied: a fresh host has no inputs file yet, "
            f"and the first gated apply is what stops at it"
        )
    if play.get("roles") != BOOTSTRAP_ROLES:
        findings.append(
            f"{label}: roles must be exactly the runtime entry then the bare trigger, "
            f"{sorted(PULL_ROLES)}, and no service role: {_role_names(play)}"
        )
    pre_tasks = play.get("pre_tasks")
    expected_pre = [BOOTSTRAP_REFUSE, BOOTSTRAP_SIGNER]
    if not (
        isinstance(pre_tasks, list)
        and len(pre_tasks) == len(expected_pre)
        and all(
            _exact_include(task, target)
            for task, target in zip(pre_tasks, expected_pre, strict=True)
        )
    ):
        findings.append(
            f"{label}: pre_tasks must be exactly {BOOTSTRAP_REFUSE}, then {BOOTSTRAP_SIGNER}"
        )


def read_host_roles_raw(ansible: Path) -> dict[str, object]:
    """Each host's list as parsed from checks/host_roles/HOST.yml, unjudged, for the tests that
    hold the list against something else. A missing directory gives no hosts."""
    directory = ansible / HOST_ROLES_DIR
    if not directory.is_dir():
        return {}
    return {
        path.stem: yaml.safe_load(path.read_text(encoding="utf-8"))
        for path in sorted(directory.glob("*.yml"))
    }


def _read_host_roles(ansible: Path, findings: list[str]) -> dict[str, list[str]]:
    """R9: the owner's list of roles per host, one file per host. A missing directory, or a host
    whose file is not a clean list of role names, gives that host no roles beyond the pull
    roles. A host with no file has none either."""
    label = f"R9 {HOST_ROLES_DIR}"
    directory = ansible / HOST_ROLES_DIR
    if not directory.is_dir():
        findings.append(f"{label}: is missing")
        return {}
    lists: dict[str, list[str]] = {}
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.suffix != ".yml":
            findings.append(f"{label}: {path.name} is not a HOST.yml file")
            continue
        host = path.stem
        roles = _load(path, findings, f"{label}/{path.name}")
        names = list(roles) if isinstance(roles, list) else []
        clean = (
            HOST_NAME.fullmatch(host) is not None
            and isinstance(roles, list)
            and all(isinstance(role, str) and ROLE_NAME.fullmatch(role) for role in names)
            and not PULL_ROLES.intersection(names)
            and len(set(names)) == len(names)
        )
        if clean:
            lists[host] = [str(role) for role in names]
        else:
            findings.append(
                f"{label}/{path.name}: must be a host name with a list of distinct role names, "
                f"without {sorted(PULL_ROLES)}"
            )
    return lists


def _check_gate(path: Path, that: list[str], findings: list[str]) -> None:
    """R0: an include holds one task, its assert, and that assert's keys and expressions."""
    label = f"R0 playbooks/includes/{path.name}"
    doc = _load(path, findings, label)
    tasks = doc if isinstance(doc, list) else []
    if len(tasks) != 1 or not isinstance(tasks[0], dict):
        findings.append(f"{label}: must hold exactly one task")
        return
    task = _mapping(tasks[0])
    module = next((key for key in ("ansible.builtin.assert", "assert") if key in task), None)
    if module is None or set(task) != {"name", module}:
        findings.append(f"{label}: the one task must be a name and its assert, nothing else")
        return
    if _mapping(task[module]).get("that") != that:
        findings.append(f"{label}: assert that must be exactly {that}")


def _check_gates(includes: Path, findings: list[str]) -> None:
    gates = {"refuse_other_hosts.yml": REFUSE_ASSERT, "require_signers.yml": SIGNER_ASSERT}
    for name, that in gates.items():
        if (includes / name).is_file():
            _check_gate(includes / name, that, findings)


def _check_derivation(includes: Path, findings: list[str]) -> None:
    common = _mapping(
        _load(includes / "pull_trigger_common.yml", findings, "R3 pull_trigger_common.yml")
    )
    if common != EXPECTED_COMMON:
        findings.append(
            f"R3 pull_trigger_common.yml: must hold exactly {REMOTE_KEY} {REMOTE_URL!r}, "
            f"and the playbook derivation from enrolled_host, and no other key"
        )


def _check_trust_file(path: Path, findings: list[str]) -> None:
    doc = _mapping(_load(path, findings, f"R5 trust/{path.name}"))
    if set(doc) != {SIGNER_KEY} or not isinstance(doc.get(SIGNER_KEY), list):
        findings.append(f"R5 trust/{path.name}: must hold exactly {SIGNER_KEY}, as a list")


def _names_config(node: object) -> bool:
    """True when a task mentions the config var or the config path anywhere in its text."""
    if isinstance(node, dict):
        return any(_names_config(key) or _names_config(value) for key, value in node.items())
    if isinstance(node, list):
        return any(_names_config(item) for item in node)
    return isinstance(node, str) and CONFIG_MENTION.search(node) is not None


def _check_writer(ansible: Path, findings: list[str]) -> None:
    """R8: exactly one task in the role writes the config, pinned to the shared values."""
    tasks_dir = ansible / "roles" / ENROLLED_ROLE / "tasks"
    writers: list[tuple[str, dict[str, object]]] = []
    for path in sorted(tasks_dir.rglob("*")):
        if not path.is_file() or path.suffix not in TASK_SUFFIXES:
            continue
        where = f"ansible/{path.relative_to(ansible).as_posix()}"
        doc = _load(path, findings, f"R8 {where}")
        for task in doc if isinstance(doc, list) else []:
            if _names_config(task):
                writers.append((where, _mapping(task)))
    if len(writers) != 1:
        findings.append(
            f"R8 roles/{ENROLLED_ROLE}/tasks: found {len(writers)} config writers, want 1"
        )
        return
    where, task = writers[0]
    module = next((key for key in ("ansible.builtin.copy", "copy") if key in task), None)
    args = _mapping(task.get(module)) if module else {}
    config = _mapping(_mapping(task.get("vars")).get(CONFIG_VAR))
    if module is None or args.get("dest") != CONFIG_DEST or args.get("content") != CONFIG_CONTENT:
        findings.append(
            f"R8 {where}: the config writer must copy {CONFIG_CONTENT!r} to {CONFIG_DEST}"
        )
    if config.get("signers") != SIGNERS_EXPR or config.get("remote_url") != REMOTE_EXPR:
        findings.append(
            f"R8 {where}: the config writer's signers and remote_url must be "
            f"{SIGNERS_EXPR} and {REMOTE_EXPR}, not a literal"
        )


def _allowed_in(relative: str) -> frozenset[str]:
    """Return the protected keys a file may set, by its path under ansible/."""
    if relative.startswith("trust/"):
        return frozenset((SIGNER_KEY,))
    if relative == "playbooks/includes/pull_trigger_common.yml":
        return frozenset(DERIVATION_KEYS)
    return frozenset()


ROLE_ROOTS = ("roles", "patterns")


def _is_scanned(relative: Path) -> bool:
    """A role's or pattern's molecule scenarios and argument specs are fixtures, not config."""
    parts = relative.parts
    if len(parts) < 3 or parts[0] not in ROLE_ROOTS:
        return True
    if parts[2] == "molecule":
        return False
    return parts[2:] != ("meta", "argument_specs.yml") or len(parts) != 4


def _inside(path: Path, ansible: Path) -> Path | None:
    try:
        return path.relative_to(ansible)
    except ValueError:
        return None


def _literal(value: object) -> bool:
    return isinstance(value, str) and "{{" not in value and "{%" not in value


def _task_target_ok(value: object, base: Path, ansible: Path) -> bool:
    """A task-loaded file must be a literal .yml path that R6 reads."""
    if not _literal(value):
        return False
    candidate = (base / str(value)).resolve()
    relative = _inside(candidate, ansible)
    return (
        relative is not None
        and candidate.suffix in TASK_SUFFIXES
        and candidate.is_file()
        and _is_scanned(relative)
    )


def _role_ok(value: object, base: Path, ansible: Path) -> bool:
    """A role must be a literal path under ansible/ that holds no molecule scenario."""
    if not _literal(value) or not isinstance(value, str):
        return False
    candidate = (base / value if "/" in value else ansible / "roles" / value).resolve()
    relative = _inside(candidate, ansible)
    return relative is not None and "molecule" not in relative.parts


def _action_module(value: object) -> str:
    """The module an action or local_action names, in its string or mapping form."""
    if isinstance(value, str):
        words = value.split()
        return words[0] if words else ""
    if isinstance(value, dict):
        return str(value.get("module", ""))
    return ""


def _assigns_protected(text: str) -> str | None:
    """A protected key assigned inside a string argument, as in set_fact 'key=value'."""
    for key in sorted(PROTECTED_KEYS):
        if re.search(rf"(?<![\w.]){re.escape(key)}\s*=", text):
            return key
    return None


def _scan(
    node: object,
    base: Path,
    ansible: Path,
    where: str,
    allowed: frozenset[str],
    out: list[str],
) -> None:
    """Record each protected key and each loader R6 cannot read, anywhere in the document."""
    if isinstance(node, list):
        for item in node:
            _scan(item, base, ansible, where, allowed, out)
        return
    if isinstance(node, str):
        key = _assigns_protected(node)
        if key is not None and key not in allowed:
            out.append(f"R6 {where}: sets {key} in a string argument, which R6 cannot read")
        return
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        name = str(key)
        if "{{" in name or "{%" in name:
            out.append(f"R6 {where}: has a templated key, which R6 cannot read")
        elif name in PROTECTED_KEYS and name not in allowed:
            out.append(f"R6 {where}: sets {name}, which only its owner's file may set")
        elif name in INCLUDE_VARS:
            out.append(f"R6 {where}: loads variables with {name}, which R6 cannot read")
        elif name == "vars_files":
            out.append(f"R6 {where}: loads variables with vars_files outside an enrolled play")
        elif name in TASK_FILE_LOADERS and not _task_target_ok(value, base, ansible):
            out.append(f"R6 {where}: {name} loads {value!r}, which R6 cannot read")
        elif name in ROLE_LOADERS:
            args = _mapping(value)
            if not _role_ok(args.get("name"), base, ansible) or any(
                sub in args for sub in ROLE_SUBFILE_KEYS
            ):
                out.append(f"R6 {where}: {name} names a role or a file R6 cannot read")
        elif name in ACTION_KEYS and _action_module(value) in LOADER_MODULES:
            out.append(f"R6 {where}: {name} runs {_action_module(value)}, which R6 cannot read")
        elif name in ROLE_LISTS and isinstance(value, list):
            for entry in value:
                target = _mapping(entry).get("role") if isinstance(entry, dict) else entry
                if not _role_ok(target, base, ansible):
                    out.append(f"R6 {where}: {name} names {target!r}, which R6 cannot read")
        _scan(value, base, ansible, where, allowed, out)


def _scan_playbook(doc: object, path: Path, ansible: Path, where: str, out: list[str]) -> None:
    """A top-level playbook may set enrolled_host in a play's vars, and only an enrolled
    play may load vars_files, and that is pinned by R2 rather than read here."""
    if doc is None:
        return
    if not isinstance(doc, list):
        out.append(f"R6 {where}: is not a list of plays, so R6 cannot read it")
        return
    for play in doc:
        if not isinstance(play, dict):
            out.append(f"R6 {where}: holds an entry that is not a play, so R6 cannot read it")
            continue
        body = _mapping(play)
        enrolled = _enrolled(body)
        if enrolled:
            body.pop("vars_files", None)
        play_vars = body.pop("vars", None)
        if isinstance(play_vars, dict) and HOST_KEY in play_vars:
            if not enrolled:
                out.append(f"R6 {where}: sets {HOST_KEY} outside an enrolled playbook's vars")
            play_vars = {key: item for key, item in play_vars.items() if key != HOST_KEY}
        _scan({"vars": play_vars, **body}, path.parent, ansible, where, frozenset(), out)


def _is_vars_candidate(relative: Path) -> bool:
    """True when R6 reads the file as vars: a file with a vars suffix, or with no suffix."""
    return relative.suffix in VARS_SUFFIXES


def _is_tool_artefact(relative: Path) -> bool:
    """True for a file with no suffix under a hidden path part (.ruff_cache/0.17.0/<hash>, or a
    cache's .gitignore) outside every loaded directory. Such a file is a tool's own artefact, not
    a vars file Ansible loads from a loaded directory. It is still read, so one that parses and
    sets a signer is refused; one that does not parse is no vars file, so it is not a finding."""
    return (
        relative.suffix == ""
        and any(part.startswith(".") for part in relative.parts)
        and not LOADED_DIRS.intersection(relative.parts)
    )


def _check_no_other_definition(ansible: Path, findings: list[str]) -> None:
    resolved = ansible.resolve()
    for path in sorted(ansible.rglob("*")):
        relative = path.relative_to(ansible)
        where = f"ansible/{relative.as_posix()}"
        if not _is_scanned(relative):
            continue
        loaded = LOADED_DIRS.intersection(relative.parts)
        if path.is_symlink() and loaded and _inside(path.resolve(), resolved) is None:
            findings.append(f"R6 {where}: links out of ansible/ where Ansible loads files")
            continue
        if not path.is_file() or not _is_vars_candidate(relative):
            continue
        parse_findings = [] if _is_tool_artefact(relative) else findings
        doc = _load(path, parse_findings, f"R6 {where}")
        if relative.parent in {Path("playbooks"), Path("playbooks") / BOOTSTRAP_DIR} and (
            path.suffix in TASK_SUFFIXES
        ):
            _scan_playbook(doc, path, resolved, where, findings)
        else:
            allowed = _allowed_in(relative.as_posix())
            _scan(doc, path.parent.resolve(), resolved, where, allowed, findings)


def _is_play_list(path: Path) -> bool:
    """True when the file parses as a YAML list, which ansible-playbook would run as plays. It
    reads through _load with _AnyTagLoader, so a list that holds a tagged value (!unsafe,
    !vault) still parses as a list. A file that does not parse as YAML is not a playbook, so
    it is not a finding here; _load's error goes to a list nobody reads."""
    return isinstance(_load(path, [], "README", _AnyTagLoader), list)


def _in_place(tree: str, inside: tuple[str, ...]) -> bool:
    """A .yml sits where Ansible reads it: at the top of its tree, or in playbooks/includes/ or
    playbooks/bootstrap/ (R12)."""
    if len(inside) == 1:
        return True
    return tree == "playbooks" and inside[:-1] in {("includes",), (BOOTSTRAP_DIR,)}


def _check_names(ansible: Path, findings: list[str]) -> None:
    """Shared by R2, R4, R5 and R10: the one name rule for playbooks/, trust/ and owner_vars/.

    See check_enrolment.comments.md, block 10.
    """
    for tree in TREES:
        rule = TREE_RULES[tree]
        base = ansible / tree
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            inside = path.relative_to(base)
            label = f"{rule} {inside.as_posix()}"
            if path.is_symlink():
                findings.append(f"{label}: is a link, which the check does not follow")
            elif path.is_dir():
                continue
            elif f"{tree}/{inside.as_posix()}" in README_EXCEPTIONS:
                if _is_play_list(path):
                    findings.append(f"{label}: a README that parses as a YAML list is refused")
            elif path.suffix != ".yml":
                findings.append(f"{label}: must be an exact .yml, as Ansible reads it")
            elif not _in_place(tree, inside.parts):
                where = (
                    "or in playbooks/includes/ or playbooks/bootstrap/"
                    if tree == "playbooks"
                    else ""
                )
                findings.append(f"{label}: a .yml must sit at the top of {tree}/ {where}".rstrip())


def _yml_files(directory: Path) -> list[Path]:
    """The top-level .yml files of a tree. _check_names has already refused every other name."""
    if not directory.is_dir():
        return []
    return sorted(path for path in directory.iterdir() if path.is_file() and path.suffix == ".yml")


def _step_shape_problems(steps: object) -> list[str]:
    """The shape of pull_trigger_steps: a list of mappings with exactly id, tag and word, all
    text. Whether an id is on the program's closed list, a tag is the id's own and a word is
    well formed is judged by the program (see STEP_ENTRY), not here."""
    if not isinstance(steps, list):
        return [f"{STEPS_KEY} must be a list of {sorted(STEP_ENTRY)} entries"]
    problems: list[str] = []
    for entry in steps:
        if not isinstance(entry, dict) or set(entry) != STEP_ENTRY:
            problems.append(f"a {STEPS_KEY} entry must hold exactly {sorted(STEP_ENTRY)}")
        elif not all(isinstance(value, str) for value in entry.values()):
            problems.append(f"a {STEPS_KEY} entry needs a text id, tag and word")
    return problems


def _jump_key_problems(doc: dict[str, object]) -> list[str]:
    """The shape of the ci_jump values. What a destination or a key may look like is the role's
    rule alone (library/ci_jump_authorized_keys.py), so only the types are read here."""
    problems: list[str] = []
    if "ci_jump_manage_keys" in doc and not isinstance(doc["ci_jump_manage_keys"], bool):
        problems.append("ci_jump_manage_keys must be a bool")
    if "ci_jump_own_address" in doc and not isinstance(doc["ci_jump_own_address"], str):
        problems.append("ci_jump_own_address must be text")
    destinations = doc.get("ci_jump_destinations", [])
    if not isinstance(destinations, list) or not all(
        isinstance(item, str) for item in destinations
    ):
        problems.append("ci_jump_destinations must be a list of text entries")
    problems.extend(_jump_list_problems(doc, "ci_jump_keys"))
    return problems


def _jump_list_problems(doc: dict[str, object], name: str) -> list[str]:
    """The shape of one list of {key} entries, the first account's or the second's."""
    problems: list[str] = []
    keys = doc.get(name, [])
    if not isinstance(keys, list):
        problems.append(f"{name} must be a list of {{key}} or {{key, destinations}} entries")
        return problems
    for entry in keys:
        if (
            not isinstance(entry, dict)
            or not JUMP_KEY_ENTRY <= set(entry)
            or set(entry) - JUMP_KEY_ENTRY_FIELDS
        ):
            problems.append(
                f"a {name} entry must hold exactly {sorted(JUMP_KEY_ENTRY)} and, at most,"
                " destinations"
            )
        elif not isinstance(entry["key"], str):
            problems.append(f"a {name} entry needs a text key")
        elif "destinations" in entry and (
            not isinstance(entry["destinations"], list)
            or not entry["destinations"]
            or not all(isinstance(item, str) for item in entry["destinations"])
        ):
            problems.append(
                f"a {name} entry's destinations must be a non-empty list of text entries"
            )
    return problems


def _spool_key_problems(doc: dict[str, object]) -> list[str]:
    """The shape of the second jump account's values. Which destinations and keys are acceptable
    is the role's rule alone (library/ci_jump_authorized_keys.py), so only the types are read."""
    problems: list[str] = []
    if "ci_jump_spool_manage_keys" in doc and not isinstance(
        doc["ci_jump_spool_manage_keys"], bool
    ):
        problems.append("ci_jump_spool_manage_keys must be a bool")
    destinations = doc.get("ci_jump_spool_destinations", [])
    if not isinstance(destinations, list) or not all(
        isinstance(item, str) for item in destinations
    ):
        problems.append("ci_jump_spool_destinations must be a list of text entries")
    # A bool is an int in Python, so it is refused by name: true would read as port 1.
    port = doc.get("ci_jump_spool_port", 22)
    if isinstance(port, bool) or not isinstance(port, int):
        problems.append("ci_jump_spool_port must be a whole number")
    problems.extend(_jump_list_problems(doc, "ci_jump_spool_keys"))
    return problems


def _spool_owner_problems(doc: dict[str, object]) -> list[str]:
    """The types of the mail spool's values. The role holds their shapes (a digest, a key, an
    address), so only the types are read here."""
    problems: list[str] = []
    if SPOOL_SWITCH_KEY in doc and not isinstance(doc[SPOOL_SWITCH_KEY], bool):
        problems.append(f"{SPOOL_SWITCH_KEY} must be a bool")
    problems.extend(
        f"{key} must be text"
        for key in sorted(SPOOL_TEXT_KEYS)
        if key in doc and not isinstance(doc[key], str)
    )
    if SPOOL_PATHS_HOSTS_KEY in doc and not isinstance(doc[SPOOL_PATHS_HOSTS_KEY], list):
        problems.append(f"{SPOOL_PATHS_HOSTS_KEY} must be a list")
    if SPOOL_PATHS_ALIAS_KEY in doc and not isinstance(doc[SPOOL_PATHS_ALIAS_KEY], str):
        problems.append(f"{SPOOL_PATHS_ALIAS_KEY} must be text")
    return problems


def _step_login_problems(doc: dict[str, object]) -> list[str]:
    """The types of the ci_step_login values. What a key or an address may look like is the
    role's rule alone (vars/main.yml), so only the types are read here."""
    problems: list[str] = []
    if STEP_LOGIN_KEY in doc and not isinstance(doc[STEP_LOGIN_KEY], str):
        problems.append(f"{STEP_LOGIN_KEY} must be text")
    if STEP_LOGIN_FROM in doc:
        addresses = doc[STEP_LOGIN_FROM]
        if not isinstance(addresses, list) or not all(isinstance(item, str) for item in addresses):
            problems.append(f"{STEP_LOGIN_FROM} must be a list of text entries")
    return problems


def _mail_collector_problems(doc: dict[str, object]) -> list[str]:
    """The types of the mail_collector values, by key. What a value may look like is the role's
    rule alone (its argument_specs and vars), so a list's entries are not read here."""
    problems = [
        f"{key} must be text"
        for key in sorted(MAIL_COLLECTOR_TEXT_KEYS)
        if key in doc and not isinstance(doc[key], str)
    ]
    if MAIL_COLLECTOR_HOSTS_KEY in doc and not isinstance(doc[MAIL_COLLECTOR_HOSTS_KEY], list):
        problems.append(f"{MAIL_COLLECTOR_HOSTS_KEY} must be a list")
    # A bool is an int in Python, so it is refused by name: true would read as port 1.
    problems.extend(
        f"{key} must be a whole number"
        for key in sorted(MAIL_COLLECTOR_PORT_KEYS)
        if key in doc and (isinstance(doc[key], bool) or not isinstance(doc[key], int))
    )
    if MAIL_COLLECTOR_SECURE_KEY in doc and not isinstance(doc[MAIL_COLLECTOR_SECURE_KEY], bool):
        problems.append(f"{MAIL_COLLECTOR_SECURE_KEY} must be a bool")
    return problems


def _age_identity_problems(doc: dict[str, object]) -> list[str]:
    """The age identity's two keys: a bool, and a list that needs the bool to be true. The role
    skips the list while the switch is off, so the values would be missing with nothing said."""
    problems: list[str] = []
    switch = doc.get(HOST_AGE_IDENTITY_KEY, False)
    if not isinstance(switch, bool):
        problems.append(f"{HOST_AGE_IDENTITY_KEY} must be a bool")
    sealed = doc.get(HOST_AGE_IDENTITY_SEALED_KEY, [])
    if not isinstance(sealed, list):
        problems.append(f"{HOST_AGE_IDENTITY_SEALED_KEY} must be a list")
    elif sealed and switch is not True:
        problems.append(f"{HOST_AGE_IDENTITY_SEALED_KEY} needs {HOST_AGE_IDENTITY_KEY}: true")
    return problems


def _is_gated_tenant_backup_switch(value: object) -> bool:
    """True for a bool, or for the template that the tenant backup switch is: one {{ }} expression
    naming both sealed storage keys. Any other text is refused."""
    if isinstance(value, bool):
        return True
    return (
        isinstance(value, str)
        and value.startswith("{{")
        and value.endswith("}}")
        and TENANT_BACKUP_SEALED_KEY_ID_DEST in value
        and TENANT_BACKUP_SEALED_SECRET_DEST in value
    )


def _owner_key_problems(doc: dict[str, object]) -> list[str]:
    """What is wrong with the values of an owner_vars file, by key. A missing key is reported
    by the caller, which compares the key set."""
    problems: list[str] = []
    replace = STORAGE_GATEWAY_REPLACE_KEY
    if replace in doc and not isinstance(doc[replace], bool):
        problems.append(f"{replace} must be a bool")
    if SAFETY_LOCAL_ANSWER_KEY in doc and not isinstance(doc[SAFETY_LOCAL_ANSWER_KEY], bool):
        problems.append(f"{SAFETY_LOCAL_ANSWER_KEY} must be a bool")
    if SAFETY_HASH_SOURCE_KEY in doc and not isinstance(doc[SAFETY_HASH_SOURCE_KEY], str):
        problems.append(f"{SAFETY_HASH_SOURCE_KEY} must be text")
    if STEPS_KEY in doc:
        problems.extend(_step_shape_problems(doc[STEPS_KEY]))
    # Only that it is text. That it is NAME@sha256: and 64 hex digits is the role's pattern
    # (control_plane_db_image_pattern), which test_step_allowlist.py reads by name.
    if APPS_IMAGE_KEY in doc and not isinstance(doc[APPS_IMAGE_KEY], str):
        problems.append(f"{APPS_IMAGE_KEY} must be text")
    if CONTROL_PLANE_IMAGE_KEY in doc and not isinstance(doc[CONTROL_PLANE_IMAGE_KEY], str):
        problems.append(f"{CONTROL_PLANE_IMAGE_KEY} must be text")
    if EDGE_STACK_FIRST_IMAGE_KEY in doc and not isinstance(doc[EDGE_STACK_FIRST_IMAGE_KEY], str):
        problems.append(f"{EDGE_STACK_FIRST_IMAGE_KEY} must be text")
    if EDGE_STACK_ACME_EMAIL_KEY in doc and not isinstance(doc[EDGE_STACK_ACME_EMAIL_KEY], str):
        problems.append(f"{EDGE_STACK_ACME_EMAIL_KEY} must be text")
    # A bool is an int in Python, but the role reads this one as a switch: only true or false.
    if EDGE_STACK_SWITCH_KEY in doc and not isinstance(doc[EDGE_STACK_SWITCH_KEY], bool):
        problems.append(f"{EDGE_STACK_SWITCH_KEY} must be a bool")
    if EDGE_ENTRY_SWITCH_KEY in doc and not isinstance(doc[EDGE_ENTRY_SWITCH_KEY], bool):
        problems.append(f"{EDGE_ENTRY_SWITCH_KEY} must be a bool")
    for key in sorted(MX1_SWITCH_KEYS & set(doc)):
        if not isinstance(doc[key], bool):
            problems.append(f"{key} must be a bool")
    if EDGE_ENTRY_KEY_KEY in doc and not isinstance(doc[EDGE_ENTRY_KEY_KEY], str):
        problems.append(f"{EDGE_ENTRY_KEY_KEY} must be text")
    if ERASURE_LATE_TEXTFILE_KEY in doc and not isinstance(doc[ERASURE_LATE_TEXTFILE_KEY], bool):
        problems.append(f"{ERASURE_LATE_TEXTFILE_KEY} must be a bool")
    if CONTROL_PLANE_PROVISIONING_KEY in doc and not isinstance(
        doc[CONTROL_PLANE_PROVISIONING_KEY], bool
    ):
        problems.append(f"{CONTROL_PLANE_PROVISIONING_KEY} must be a bool")
    if FRONTDOOR_SWITCH_KEY in doc and not isinstance(doc[FRONTDOOR_SWITCH_KEY], bool):
        problems.append(f"{FRONTDOOR_SWITCH_KEY} must be a bool")
    if BACKUP_WORKER_TIMER_KEY in doc and not isinstance(doc[BACKUP_WORKER_TIMER_KEY], bool):
        problems.append(f"{BACKUP_WORKER_TIMER_KEY} must be a bool")
    if TENANT_BACKUP_ENROL_KEY in doc and not _is_gated_tenant_backup_switch(doc[TENANT_BACKUP_ENROL_KEY]):
        problems.append(
            f"{TENANT_BACKUP_ENROL_KEY} must be a bool, or the template that names both sealed storage keys"
        )
    problems.extend(
        f"{key} must be text"
        for key in sorted(
            RING_CONTROLLER_TEXT_KEYS
            | RING_CONTROLLER_OPTIONAL_TEXT_KEYS
            | PROVISIONING_CONTROLLER_TEXT_KEYS
            | PROVISIONING_CONTROLLER_OPTIONAL_TEXT_KEYS
            | BROKER_TUNNEL_CLIENT_KEYS
            | BROKER_TUNNEL_ACCOUNT_KEYS
            | frozenset((TENANTS_PATHS_MICROS1_HOST_KEY_KEY,))
        )
        if key in doc and not isinstance(doc[key], str)
    )
    # A bool is an int in Python, so it is refused by name: true would read as port 1.
    problems.extend(
        f"{key} must be a whole number"
        for key in sorted(SWEEGO_RECEIVER_PORT_KEYS)
        if key in doc and (isinstance(doc[key], bool) or not isinstance(doc[key], int))
    )
    if HOST_TLS_KEY in doc and not isinstance(doc[HOST_TLS_KEY], str):
        problems.append(f"{HOST_TLS_KEY} must be text")
    if DEMO_LIFECYCLE_BROKER_URL_KEY in doc and not isinstance(
        doc[DEMO_LIFECYCLE_BROKER_URL_KEY], str
    ):
        problems.append(f"{DEMO_LIFECYCLE_BROKER_URL_KEY} must be text")
    if DEMO_LIFECYCLE_IMAGE_DIGEST_KEY in doc and not isinstance(
        doc[DEMO_LIFECYCLE_IMAGE_DIGEST_KEY], str
    ):
        problems.append(f"{DEMO_LIFECYCLE_IMAGE_DIGEST_KEY} must be text")
    # Empty is off, as the role's default is; any other value must be a sha256 digest.
    if DEMO1_GATE_IMAGE_DIGEST_KEY in doc:
        gate_digest = doc[DEMO1_GATE_IMAGE_DIGEST_KEY]
        if not isinstance(gate_digest, str):
            problems.append(f"{DEMO1_GATE_IMAGE_DIGEST_KEY} must be text")
        elif gate_digest and not DEMO1_GATE_DIGEST_PATTERN.fullmatch(gate_digest):
            problems.append(f"{DEMO1_GATE_IMAGE_DIGEST_KEY} must be sha256:<64 hex>, or empty")
    if DEMO1_DRAIN_TOKEN_SHA256_KEY in doc:
        token_hash = doc[DEMO1_DRAIN_TOKEN_SHA256_KEY]
        if not isinstance(token_hash, str):
            problems.append(f"{DEMO1_DRAIN_TOKEN_SHA256_KEY} must be text")
        elif token_hash and not DEMO1_DRAIN_TOKEN_SHA256_PATTERN.fullmatch(token_hash):
            problems.append(f"{DEMO1_DRAIN_TOKEN_SHA256_KEY} must be 64 lower-case hex, or empty")
    # Only the one value: any other, empty included, is refused, so a typo never reads as a list.
    if CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY in doc and (
        doc[CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY] != CONTROL_PLANE_IDENTITY_ACCOUNTS_VALUE
    ):
        problems.append(
            f"{CONTROL_PLANE_IDENTITY_ACCOUNTS_KEY} must be "
            f"'{CONTROL_PLANE_IDENTITY_ACCOUNTS_VALUE}'"
        )
    problems.extend(_mail_collector_problems(doc))
    problems.extend(_age_identity_problems(doc))
    if IDENTITY_SWITCH_KEY in doc and not isinstance(doc[IDENTITY_SWITCH_KEY], bool):
        problems.append(f"{IDENTITY_SWITCH_KEY} must be a bool")
    if BREAK_GLASS_SWITCH_KEY in doc and not isinstance(doc[BREAK_GLASS_SWITCH_KEY], bool):
        problems.append(f"{BREAK_GLASS_SWITCH_KEY} must be a bool")
    if HEALTH_COLLECTOR_HOSTS_KEY in doc and not isinstance(doc[HEALTH_COLLECTOR_HOSTS_KEY], list):
        problems.append(f"{HEALTH_COLLECTOR_HOSTS_KEY} must be a list")
    if TENANTS_PATHS_ENABLED_KEY in doc:
        rows = doc[TENANTS_PATHS_ENABLED_KEY]
        if not isinstance(rows, list) or not all(isinstance(row, str) for row in rows):
            problems.append(f"{TENANTS_PATHS_ENABLED_KEY} must be a list of text entries")
    if IDENTITY_HOSTNAMES_KEY in doc:
        hostnames = doc[IDENTITY_HOSTNAMES_KEY]
        if not isinstance(hostnames, dict) or set(hostnames) != IDENTITY_HOSTNAME_NAMES:
            problems.append(
                f"{IDENTITY_HOSTNAMES_KEY} must hold exactly {sorted(IDENTITY_HOSTNAME_NAMES)}"
            )
        elif not all(isinstance(hostnames[name], str) for name in IDENTITY_HOSTNAME_NAMES):
            problems.append(f"{IDENTITY_HOSTNAMES_KEY} values must be text")
    problems.extend(_spool_owner_problems(doc))
    problems.extend(_step_login_problems(doc))
    problems.extend(_jump_key_problems(doc))
    problems.extend(_spool_key_problems(doc))
    if "ci_login_manage_keys" in doc and not isinstance(doc["ci_login_manage_keys"], bool):
        problems.append("ci_login_manage_keys must be a bool")
    keys = doc.get("ci_login_keys", [])
    if not isinstance(keys, list):
        problems.append("ci_login_keys must be a list of {key, mode} entries")
        return problems
    for entry in keys:
        if not isinstance(entry, dict) or set(entry) != OWNER_KEY_ENTRY:
            problems.append(f"a ci_login_keys entry must hold exactly {sorted(OWNER_KEY_ENTRY)}")
            continue
        mode = entry["mode"]
        if not isinstance(entry["key"], str) or not isinstance(mode, str):
            problems.append("a ci_login_keys entry needs a text key and a text mode")
        elif mode not in OWNER_KEY_MODES:
            problems.append(f"a ci_login_keys mode must be one of {sorted(OWNER_KEY_MODES)}")
    return problems


def _check_owner_vars(directory: Path, enrolled: set[str], findings: list[str]) -> None:
    """R10: an owner_vars file exists only for an enrolled host, and holds exactly the keys its
    host is allowed (OWNER_VARS_KEYS), with values of the right shape. The name rule is shared
    (_check_names). A protected key in one of these files is refused by R6, whose allowed set
    for this tree is empty."""
    for path in _yml_files(directory):
        label = f"R10 {OWNER_VARS_DIR}/{path.name}"
        if path.stem not in enrolled:
            findings.append(f"{label}: has no enrolled playbook")
            continue
        allowed = OWNER_VARS_KEYS.get(path.stem)
        if allowed is None:
            findings.append(f"{label}: this host has no owner_vars keys, so it may have no file")
            continue
        doc = _mapping(_load(path, findings, label))
        optional = OPTIONAL_OWNER_KEYS.get(path.stem, frozenset())
        required = allowed - optional
        if not required <= set(doc) or not set(doc) <= allowed:
            may = f", and may hold {sorted(optional)}" if optional else ""
            findings.append(f"{label}: must hold exactly {sorted(required)}{may}")
        findings.extend(f"{label}: {problem}" for problem in _owner_key_problems(doc))


def _check_jump_hosts(host_roles: dict[str, list[str]], findings: list[str]) -> None:
    """R10: the hosts that list the ci_jump role are exactly JUMP_HOSTS, the hosts whose
    owner_vars file may carry the jump account's variables. Each such host has its own jump
    account, address, destinations and keys, so the rule is the same for every one of them."""
    applying = {host for host, roles in host_roles.items() if JUMP_ROLE in roles}
    findings.extend(
        f"R10 {HOST_ROLES_DIR}/{host}.yml: {host} lists {JUMP_ROLE} but is not in JUMP_HOSTS"
        for host in sorted(applying - JUMP_HOSTS)
    )
    findings.extend(
        f"R10 {HOST_ROLES_DIR}/{host}.yml: {host} is in JUMP_HOSTS but does not list {JUMP_ROLE}"
        for host in sorted(JUMP_HOSTS - applying)
    )
    findings.extend(
        f"R10 {host} is in SPOOL_JUMP_HOSTS but is not in JUMP_HOSTS"
        for host in sorted(SPOOL_JUMP_HOSTS - JUMP_HOSTS)
    )


def _check_host_tls_hosts(host_roles: dict[str, list[str]], findings: list[str]) -> None:
    """R10: the hosts that list the host_tls_identity role are exactly HOST_TLS_HOSTS, the hosts
    whose owner_vars file holds the peer's certificate it pins."""
    applying = {host for host, roles in host_roles.items() if HOST_TLS_ROLE in roles}
    findings.extend(
        f"R10 {HOST_ROLES_DIR}/{host}.yml: {host} lists {HOST_TLS_ROLE} "
        "but is not in HOST_TLS_HOSTS"
        for host in sorted(applying - HOST_TLS_HOSTS)
    )
    findings.extend(
        f"R10 {HOST_ROLES_DIR}/{host}.yml: {host} is in HOST_TLS_HOSTS "
        f"but does not list {HOST_TLS_ROLE}"
        for host in sorted(HOST_TLS_HOSTS - applying)
    )


def _check_age_identity_hosts(host_roles: dict[str, list[str]], findings: list[str]) -> None:
    """R10: the hosts that list the host_age_identity role are exactly HOST_AGE_IDENTITY_HOSTS, the
    hosts whose owner_vars file may switch it on and list values sealed to it."""
    applying = {host for host, roles in host_roles.items() if HOST_AGE_IDENTITY_ROLE in roles}
    findings.extend(
        f"R10 {HOST_ROLES_DIR}/{host}.yml: {host} lists {HOST_AGE_IDENTITY_ROLE} "
        "but is not in HOST_AGE_IDENTITY_HOSTS"
        for host in sorted(applying - HOST_AGE_IDENTITY_HOSTS)
    )
    findings.extend(
        f"R10 {HOST_ROLES_DIR}/{host}.yml: {host} is in HOST_AGE_IDENTITY_HOSTS "
        f"but does not list {HOST_AGE_IDENTITY_ROLE}"
        for host in sorted(HOST_AGE_IDENTITY_HOSTS - applying)
    )


def check(root: Path) -> list[str]:
    """Return one finding per broken rule, or an empty list when the tree passes."""
    findings: list[str] = []
    ansible = root / "ansible"
    playbooks = ansible / "playbooks"
    includes = playbooks / "includes"
    trust = ansible / "trust"

    for name in SHARED_INCLUDES:
        if not (includes / name).is_file():
            findings.append(f"R0 playbooks/includes/{name} is missing")
    _check_gates(includes, findings)
    _check_ending(includes, findings)
    _check_names(ansible, findings)

    enrolled: dict[str, list[dict[str, object]]] = {}
    for path in _yml_files(playbooks):
        plays = _plays(_load(path, findings, f"R2 {path.name}"))
        if any(_enrolled(play) for play in plays):
            enrolled[path.stem] = plays
            continue
        text = path.read_text(encoding="utf-8")
        for marker in (ENROLLED_ROLE, "trust/"):
            if marker in text:
                findings.append(f"R7 {path.name}: not enrolled, but names '{marker}'")

    if not enrolled:
        findings.append("R1 no top-level playbook applies the pull_trigger role")
    host_roles = _read_host_roles(ansible, findings)
    owner_vars = ansible / OWNER_VARS_DIR
    owner_stems = {path.stem for path in _yml_files(owner_vars)}
    for stem, plays in sorted(enrolled.items()):
        _check_enrolled(stem, plays, host_roles.get(stem, []), stem in owner_stems, findings)
    for path in _yml_files(playbooks / BOOTSTRAP_DIR):
        if path.stem not in enrolled:
            findings.append(f"R12 bootstrap/{path.name}: no enrolled playbook {path.stem}.yml")
            continue
        plays = _plays(_load(path, findings, f"R12 bootstrap/{path.name}"))
        _check_bootstrap(path.stem, plays, path.stem in owner_stems, findings)
    _check_derivation(includes, findings)
    _check_owner_vars(owner_vars, set(enrolled), findings)
    _check_jump_hosts(host_roles, findings)
    _check_host_tls_hosts(host_roles, findings)
    _check_age_identity_hosts(host_roles, findings)

    trust_files = _yml_files(trust)
    trust_stems = {path.stem for path in trust_files}
    for stem in sorted(set(enrolled) - trust_stems):
        findings.append(f"R4 {stem}.yml is enrolled but has no trust/{stem}.yml")
    for stem in sorted(trust_stems - set(enrolled)):
        findings.append(f"R4 trust/{stem}.yml has no enrolled playbook")
    for path in trust_files:
        _check_trust_file(path, findings)

    _check_writer(ansible, findings)
    _check_no_other_definition(ansible, findings)
    return findings


def main() -> int:
    findings = check(ROOT)
    for finding in findings:
        print(finding, file=sys.stderr)
    if findings:
        return 1
    print("check_enrolment: every enrolled playbook names its own host and trust file")
    return 0


if __name__ == "__main__":
    sys.exit(main())

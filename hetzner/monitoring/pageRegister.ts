/** See pageRegister.comments.md, block 1. */

export type PageRegisterDeliveryPath =
  'alertmanager' | 'healthchecks' | 'ntfy_direct' | 'github-workflow';

export interface PageRegisterEntry {
  /** Stable slug -- the identity a future change argues about, never renamed. */
  readonly id: string;
  /** One line, for a runbook or portal reader. */
  readonly name: string;
  /** The component that raises it, and why it cannot wait for the digest. */
  readonly reason: string;
  /** See pageRegister.comments.md, block 2. */
  readonly alertName: string | null;
  /** See pageRegister.comments.md, block 3. */
  readonly deliveryPath: PageRegisterDeliveryPath;
  /** See pageRegister.comments.md, block 4. */
  readonly dormant: boolean;
  /** See pageRegister.comments.md, block 5. */
  readonly tenantScoped: boolean;
  /** See pageRegister.comments.md, block 6. */
  readonly ruleExemption?: string;
}

export const PAGE_REGISTER: readonly PageRegisterEntry[] = [
  {
    id: 'tier2-safety-match',
    name: 'A tier-two safety match',
    reason:
      'A tier-two safety match is the class of finding the digest is too slow for -- LLD-7. ' +
      'The rule TierTwoSafetyMatch pages when a match has its reporting clock running for ' +
      'more than 72000 seconds with no report recorded. A site writes that clock metric once ' +
      'it runs an upload adapter version that has it.',
    alertName: 'TierTwoSafetyMatch',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: true,
  },
  {
    id: 'tenant-failed-unsafe',
    name: 'A tenant in failed-unsafe',
    reason: 'A tenant stuck in failed-unsafe is blocked on a human, not on a retry -- LLD-4.',
    alertName: 'TenantFailedUnsafe',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: true,
    ruleExemption:
      'No producer exists yet: nothing raises TenantFailedUnsafe today. The platform is ' +
      'planned to raise it when a tenant enters failed-unsafe, not through a Prometheus ' +
      "rule: that state is the platform's own, and this stack scrapes no metric for it, " +
      'so the rendered rules carry no rule for it.',
  },
  {
    id: 'appeal-latency-breach',
    name: 'Appeal latency past its target',
    reason:
      'Dormant: no target is set yet for how long an appeal may wait. Flip `dormant` to ' +
      'false in the same change that sets one.',
    alertName: 'AppealLatencyBreach',
    deliveryPath: 'alertmanager',
    dormant: true,
    tenantScoped: true,
  },
  {
    id: 'readers-cannot-read',
    name: 'Readers cannot read',
    reason: "The reader-facing probe this entry's page route exists for is already live.",
    alertName: 'ReadersCannotRead',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: true,
    ruleExemption:
      'No producer exists yet: nothing raises ReadersCannotRead today. The external ' +
      'reader-facing probe is planned to raise it per tenant, not through a Prometheus ' +
      "rule: this stack's blackbox probes carry an instance label and no tenant label, so no " +
      'rule here can raise a tenant-labelled page. Until that producer exists, a failing ' +
      'probe reaches the phone through BlackboxProbeFailed at critical severity.',
  },
  {
    id: 'edge-ban',
    name: 'The edge banned an address',
    reason:
      'Dormant: the owner ruled on 26 Nov that a CrowdSec ban never pages a phone. ' +
      'EdgeBanIssued is a warning now, so each ban reaches the on-host mailbox by email. ' +
      'Flip `dormant` to false only in a change that puts a page back, with the ruling.',
    alertName: 'EdgeBanIssued',
    deliveryPath: 'alertmanager',
    dormant: true,
    tenantScoped: false,
  },
  {
    id: 'edge-ban-owner-stale',
    name: 'The edge ban classifier is stale',
    reason:
      "The classifier that tells a ban of the owner's own address from any other has " +
      'stopped reporting, so every ban pages until it runs again; the owner has to know ' +
      'it is down, and why the pages have multiplied, before the next ban.',
    alertName: 'EdgeBanOwnerStale',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'drain-worker-stopped',
    name: 'A stopped drain worker',
    reason:
      "Pages through its own Healthchecks.io dead-man's switch, never through this " +
      "stack's Alertmanager -- recorded here so the register still names every path " +
      'that can reach a phone.',
    alertName: null,
    deliveryPath: 'healthchecks',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'abuse-report',
    name: 'A report reached abuse@',
    reason:
      'A report of abusive or harmful material is a notice that is never to be read ' +
      'days late. The mail host posts straight to the pager, with a publish-only grant ' +
      'on its own topic (`NTFY_ABUSE_TOPIC`), when abuse@ receives a message; the page ' +
      'says only that a report arrived, with no sender, no message text and no tenant. ' +
      'It never becomes an Alertmanager alert.',
    alertName: null,
    deliveryPath: 'ntfy_direct',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'stopped-demo-reaper',
    name: 'A stopped demo reaper',
    reason:
      'Dormant: the demo reaper that ends a demo at the close of its lease does not ' +
      'exist yet, and neither does the threshold for how long it may stay silent. A ' +
      'silently stopped reaper leaves demos running past their lease. Flip `dormant` to ' +
      'false in the same change that builds the reaper and the alert rule that raises it.',
    alertName: 'StoppedDemoReaper',
    deliveryPath: 'alertmanager',
    dormant: true,
    tenantScoped: false,
  },
  {
    id: 'incomplete-freeze',
    name: 'A refused file not fully taken out of public view',
    reason:
      'A copy of a refused file still served from a place the adapter cannot reach is live ' +
      'exposure, so it cannot wait for a digest. The page names only the tenant.',
    alertName: 'ScannerFreezeIncomplete',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: true,
  },
  {
    id: 'safety-hash-source-down',
    name: 'The picture-safety service is not judging uploads',
    reason:
      'With no answer from its hash source, or with the service stopped or running without ' +
      'its gauge, the picture-safety service cannot judge a new upload, so every upload is ' +
      'held. The owner has to know before the held queue grows; the page resolves when it is back.',
    alertName: 'SafetyHashSourceDown',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'secret-scanning-alert',
    name: 'A secret-scanning alert',
    reason:
      'A credential pushed to a public repository is exposed the moment it lands, so it ' +
      "cannot wait for a digest. A scheduled workflow polls the organisation's open " +
      'secret-scanning alerts on public repositories and sends one ntfy page per new alert; ' +
      'the page never carries the secret.',
    alertName: null,
    deliveryPath: 'github-workflow',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'ghost-release-held',
    name: 'A Ghost release held back',
    reason:
      'A held Ghost release is a tenant rollout stopped on a refused candidate, and the ' +
      'old version keeps serving, so the first sighting cannot wait for a digest. ' +
      'GhostReleaseHeldNew is severity page and fires only in the 45 minutes after the hold is ' +
      'first recorded, so its own route sends one page per held version; the hold after ' +
      'that is a daily email from the warning GhostReleaseHeld.',
    alertName: 'GhostReleaseHeldNew',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'sweego-newsletter-wait-28-days',
    name: 'A Sweego newsletter has waited 28 days behind the cap',
    reason:
      'A newsletter held behind the Sweego account cap is given up at 35 days. At 28 days only ' +
      'the owner can raise the cap or accept the loss, and that takes the week that is left.',
    alertName: 'SweegoNewsletterWaitOver28Days',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'rollout-stopped',
    name: 'A Ghost site rollout stopped',
    reason:
      'A site rollout the provisioning controller stopped: the sites keep their version and ' +
      'nothing moves, so nobody else would know. RolloutStoppedNew is severity page and fires ' +
      'only in the 45 minutes after the stop is first seen, so its own route sends one page per ' +
      'stop; the stop after that is a daily email from the warning RolloutStopped.',
    alertName: 'RolloutStoppedNew',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'scanner-not-configured-page',
    name: 'An upload scanner with no verdict source',
    reason:
      'A scanner with no verdict source refuses every new upload. The owner is paged as well as ' +
      'emailed (owner ruling 29 Dec 2026), so the page names only the condition.',
    alertName: 'ScannerNotConfiguredPage',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'scanner-uploads-refused-page',
    name: 'An upload refused for want of a verdict source',
    reason:
      'A person was refused an upload because no verdict source is configured. The owner is paged ' +
      'as well as emailed (owner ruling 29 Dec 2026).',
    alertName: 'ScannerUploadsRefusedPage',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
  {
    id: 'secret-alert-pager-stale',
    name: 'The secret-alert pager has stopped running',
    reason:
      'The pager that pages the owner when a secret-scanning alert lands on a public repository ' +
      'has had no successful run for 15 minutes, so a new exposed credential would go unpaged. ' +
      'The monitoring Prometheus on edge1 watches the pager on ops1 from another host, so a dead ' +
      'timer cannot silence its own check.',
    alertName: 'PagerRunStale',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: false,
  },
] as const;

/** The receiver Alertmanager route-tree tests and CI's `amtool` step verify
 * against: the self-hosted ntfy instance in this stack. */
export const PAGE_RECEIVER_NAME = 'ntfy-page';

/** The receiver for GhostReleaseHeldNew alone: the same phone topic, but no
 * resolved push. Its recovery, 45 minutes on, would be a second page for one
 * held release. */
export const PAGE_NO_RESOLVE_RECEIVER_NAME = 'ntfy-page-no-resolve';

/** The alerts that page once from the no-resolve receiver and have their own route in the
 * render: a held release and a stopped site rollout. Each is a 45-minute page, and its recovery
 * would be a second page for the same stop. */
export const NO_RESOLVE_PAGE_ALERT_NAMES: readonly string[] = [
  'GhostReleaseHeldNew',
  'RolloutStoppedNew',
];

/** The one topic pages are published to. Not a secret: the instance denies
 * all access by default, so knowing the name grants nothing -- only the
 * publisher token and the owner's login can write or read it. */
export const NTFY_PAGE_TOPIC = 'branchleft-pages';

/** The public status page. Tapping a page opens it, and the one action
 * button below opens it too. It is a public address and carries no secret,
 * so it costs no new credential; Alertmanager and Prometheus have no address
 * a phone can reach, so there is nothing more specific to link. */
export const NTFY_PAGE_CLICK_URL = 'https://status.branchleft.co.uk';

/** ntfy's `actions` value: one `view` button that opens the status page. No
 * action calls Alertmanager (an acknowledge or silence button): that API has
 * no address a phone can reach and a call to it would need a credential. */
export const NTFY_PAGE_ACTIONS = `view,Status page,${NTFY_PAGE_CLICK_URL}`;

/** The topic the mail host publishes an abuse-report page to, and the only
 * topic its grant covers: write-only for the `mx1` machine user, read-only for
 * the owner's login. Not a secret, for the reason `NTFY_PAGE_TOPIC` is not. */
export const NTFY_ABUSE_TOPIC = 'branchleft-abuse';

/** See pageRegister.comments.md, block 7. */
export const NTFY_PAGE_URL =
  `http://ntfy:80/${NTFY_PAGE_TOPIC}?template=alertmanager&priority=5&tags=rotating_light` +
  `&click=${NTFY_PAGE_CLICK_URL}&actions=${NTFY_PAGE_ACTIONS.replace(/ /g, '%20')}`;

/** See pageRegister.comments.md, block 8. */
export const PAGE_GROUP_WAIT = '10s';
export const PAGE_GROUP_INTERVAL = '1m';
export const PAGE_REPEAT_INTERVAL = '30m';

/** The three timing keys as route lines at `indent` spaces, for a route node
 * that sends to the page receiver. One home, so the critical route and the
 * page route cannot drift apart. */
export function renderPageTimingLines(indent: number): string[] {
  const pad = ' '.repeat(indent);
  return [
    `${pad}group_wait: ${PAGE_GROUP_WAIT}`,
    `${pad}group_interval: ${PAGE_GROUP_INTERVAL}`,
    `${pad}repeat_interval: ${PAGE_REPEAT_INTERVAL}`,
  ];
}

/** The placeholder `render_alertmanager_config.py` fills with the
 * publisher's access token on the host. */
export const NTFY_PAGER_TOKEN_PLACEHOLDER = '__NTFY_PAGER_TOKEN__';

/** See pageRegister.comments.md, block 9. */
export function pageAlertNames(register: readonly PageRegisterEntry[]): string[] {
  return register
    .filter((entry) => entry.deliveryPath === 'alertmanager' && !entry.dormant)
    .map((entry) => entry.alertName)
    .filter((name): name is string => name !== null);
}

/** See pageRegister.comments.md, block 10. */
export function renderPageRoute(register: readonly PageRegisterEntry[]): string {
  const names = pageAlertNames(register).filter(
    (name) =>
      !UNRESOLVED_PAGE_ALERT_NAMES.includes(name) && !NO_RESOLVE_PAGE_ALERT_NAMES.includes(name)
  );
  if (names.length === 0) return '';
  return [
    '    - matchers:',
    '        - severity = "page"',
    `        - alertname =~ "^(${names.join('|')})$"`,
    `      receiver: ${PAGE_RECEIVER_NAME}`,
    "      group_by: ['tenant']",
    ...renderPageTimingLines(6),
  ].join('\n');
}

/** The alert whose owned bans get their own child route, before the generic
 * page route. */
const OWNED_EDGE_BAN_ALERT_NAME = 'EdgeBanIssued';

/** See pageRegister.comments.md, block 11. */
export function renderOwnedEdgeBanRoute(register: readonly PageRegisterEntry[]): string {
  if (!pageAlertNames(register).includes(OWNED_EDGE_BAN_ALERT_NAME)) return '';
  return [
    '    - matchers:',
    '        - severity = "page"',
    `        - alertname = "${OWNED_EDGE_BAN_ALERT_NAME}"`,
    `      receiver: ${PAGE_RECEIVER_NAME}`,
    "      group_by: ['alertname', 'reason']",
    '      group_wait: 30s',
    '      group_interval: 5m',
  ].join('\n');
}

/** The content-safety alert that is re-sent at most once a day. The gauge changes only when an upload is
 * looked up, so with no uploads its page would repeat every half hour and say nothing new. See
 * pageRegister.comments.md. */
export const SAFETY_HASH_SOURCE_ALERT_NAME = 'SafetyHashSourceDown';
export const SAFETY_HASH_SOURCE_REPEAT_INTERVAL = '24h';

/** The child route for SafetyHashSourceDown alone, before the generic page route. It has no `continue`,
 * so the alert takes this route and the generic route's 30-minute repeat never applies to it. */
export function renderSafetyHashSourceRoute(register: readonly PageRegisterEntry[]): string {
  if (!pageAlertNames(register).includes(SAFETY_HASH_SOURCE_ALERT_NAME)) return '';
  return [
    '    - matchers:',
    '        - severity = "page"',
    `        - alertname = "${SAFETY_HASH_SOURCE_ALERT_NAME}"`,
    `      receiver: ${PAGE_RECEIVER_NAME}`,
    "      group_by: ['tenant']",
    `      group_wait: ${PAGE_GROUP_WAIT}`,
    `      group_interval: ${PAGE_GROUP_INTERVAL}`,
    `      repeat_interval: ${SAFETY_HASH_SOURCE_REPEAT_INTERVAL}`,
  ].join('\n');
}

/** The receiver an alert is sent to when it must reach no one: declared with
 * no integrations, so a route to it notifies nothing. */
export const DISCARD_RECEIVER_NAME = 'discard';

const EDGE_BAN_OWNER_STALE_ENTRY_ID = 'edge-ban-owner-stale';
const EDGE_BAN_OWNER_STALE_ALERT_NAME = 'EdgeBanOwnerStale';

/** See pageRegister.comments.md, block 12. */
export function holdEdgeBanOwnerStale(register: readonly PageRegisterEntry[]): PageRegisterEntry[] {
  return register.map((entry) =>
    entry.id === EDGE_BAN_OWNER_STALE_ENTRY_ID ? { ...entry, dormant: true } : entry
  );
}

/** See pageRegister.comments.md, block 13. */
export function renderEdgeBanOwnerStaleDiscardRoute(
  register: readonly PageRegisterEntry[]
): string {
  if (!pageAlertNames(register).includes(EDGE_BAN_OWNER_STALE_ALERT_NAME)) return '';
  return [
    '    - matchers:',
    '        - severity = "page"',
    `        - alertname = "${EDGE_BAN_OWNER_STALE_ALERT_NAME}"`,
    `      receiver: ${DISCARD_RECEIVER_NAME}`,
  ].join('\n');
}

/** The discard receiver: a name and nothing else. */
export function renderDiscardReceiverBlock(): string {
  return `  - name: ${DISCARD_RECEIVER_NAME}`;
}

/** See pageRegister.comments.md, block 14. */
export function renderPageReceiverBlock(
  name: string = PAGE_RECEIVER_NAME,
  sendResolved = true
): string {
  return renderNtfyPageReceiver(name, sendResolved);
}

/**
 * Pages whose clearing is never sent. A resolved notice reads "Alert resolved"
 * on the phone, which is false while a copy is still served: the alert stops
 * firing 15 minutes after its rise, but the copy stays where it is. Each of these
 * alerts routes to its own receiver with `send_resolved: false`, so the phone
 * shows the page once and never a clearing message.
 */
export const UNRESOLVED_PAGE_RECEIVER_NAME = 'ntfy-page-unresolved';
export const UNRESOLVED_PAGE_ALERT_NAMES: readonly string[] = ['ScannerFreezeIncomplete'];

/** See pageRegister.comments.md, block 14. */
export function renderUnresolvedPageReceiverBlock(): string {
  return renderNtfyPageReceiver(UNRESOLVED_PAGE_RECEIVER_NAME, false);
}

function renderNtfyPageReceiver(name: string, sendResolved: boolean): string {
  return [
    `  - name: ${name}`,
    '    webhook_configs:',
    `      - url: '${NTFY_PAGE_URL}'`,
    `        send_resolved: ${sendResolved}`,
    '        http_config:',
    '          authorization:',
    '            type: Bearer',
    `            credentials: '${NTFY_PAGER_TOKEN_PLACEHOLDER}'`,
  ].join('\n');
}

/** The route for the unresolved pages: the same matchers and timing as the page route, and its own receiver. */
export function renderUnresolvedPageRoute(register: readonly PageRegisterEntry[]): string {
  const names = pageAlertNames(register).filter((name) =>
    UNRESOLVED_PAGE_ALERT_NAMES.includes(name)
  );
  if (names.length === 0) return '';
  return [
    '    - matchers:',
    '        - severity = "page"',
    `        - alertname =~ "^(${names.join('|')})$"`,
    `      receiver: ${UNRESOLVED_PAGE_RECEIVER_NAME}`,
    "      group_by: ['tenant']",
    ...renderPageTimingLines(6),
  ].join('\n');
}

/**
 * Every `alert:` block carrying `severity: page` must name an alertname the
 * register covers. The reasoning is in `pageRegister.md`.
 */
export function findUnregisteredPageSeverityAlerts(
  rulesYamlText: string,
  register: readonly PageRegisterEntry[]
): string[] {
  const registered = new Set(pageAlertNames(register));
  return pageSeverityAlertNames(rulesYamlText).filter((name) => !registered.has(name));
}

/** See pageRegister.comments.md, block 15. */
export function findLiveEntriesWithoutPageRule(
  rulesYamlText: string,
  register: readonly PageRegisterEntry[]
): string[] {
  const raised = new Set(pageSeverityAlertNames(rulesYamlText));
  return register
    .filter(
      (entry) =>
        entry.deliveryPath === 'alertmanager' &&
        !entry.dormant &&
        entry.alertName !== null &&
        (entry.ruleExemption ?? '').trim() === '' &&
        !raised.has(entry.alertName)
    )
    .map((entry) => entry.alertName)
    .filter((name): name is string => name !== null);
}

/** Every alertname in `rulesYamlText` whose `alert:` block carries
 * `severity: page`, in the order the rules appear. */
function pageSeverityAlertNames(rulesYamlText: string): string[] {
  const lines = rulesYamlText.split('\n');
  const names: string[] = [];
  let currentAlert: string | null = null;
  for (const line of lines) {
    const alertMatch = /^\s*-\s*alert:\s*(\S+)/.exec(line);
    if (alertMatch) {
      currentAlert = alertMatch[1];
      continue;
    }
    const severityMatch = /^\s*severity:\s*(\S+)/.exec(line);
    if (severityMatch && currentAlert !== null) {
      const severity = severityMatch[1].replace(/^["']|["']$/g, '');
      if (severity === 'page') names.push(currentAlert);
    }
  }
  return names;
}

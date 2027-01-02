import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  NTFY_PAGE_ACTIONS,
  NTFY_PAGE_CLICK_URL,
  DISCARD_RECEIVER_NAME,
  NTFY_ABUSE_TOPIC,
  NTFY_PAGE_TOPIC,
  NTFY_PAGE_URL,
  NTFY_PAGER_TOKEN_PLACEHOLDER,
  PAGE_GROUP_INTERVAL,
  PAGE_REGISTER,
  NO_RESOLVE_PAGE_ALERT_NAMES,
  PAGE_NO_RESOLVE_RECEIVER_NAME,
  PAGE_RECEIVER_NAME,
  findLiveEntriesWithoutPageRule,
  findUnregisteredPageSeverityAlerts,
  holdEdgeBanOwnerStale,
  pageAlertNames,
  renderDiscardReceiverBlock,
  renderEdgeBanOwnerStaleDiscardRoute,
  renderOwnedEdgeBanRoute,
  renderPageReceiverBlock,
  renderPageRoute,
  renderPageTimingLines,
  renderUnresolvedPageReceiverBlock,
  UNRESOLVED_PAGE_ALERT_NAMES,
  UNRESOLVED_PAGE_RECEIVER_NAME,
  renderSafetyHashSourceRoute,
  type PageRegisterEntry,
} from './pageRegister';
import { renderAlertmanagerTemplate, renderAlertRules } from './render';

/** See pageRegister.test.comments.md, block 1. */
const EDGE_BAN_PAGING: readonly PageRegisterEntry[] = PAGE_REGISTER.map((entry) =>
  entry.id === 'edge-ban' ? { ...entry, dormant: false } : entry
);

describe('PAGE_REGISTER', () => {
  it('has exactly eighteen entries -- the Alertmanager ones, the drain worker and the abuse report outside them, and the secret-scanning page sent by a workflow', () => {
    expect(PAGE_REGISTER).toHaveLength(18);
    expect(PAGE_REGISTER.map((entry) => entry.id)).toEqual([
      'tier2-safety-match',
      'tenant-failed-unsafe',
      'appeal-latency-breach',
      'readers-cannot-read',
      'edge-ban',
      'edge-ban-owner-stale',
      'drain-worker-stopped',
      'abuse-report',
      'stopped-demo-reaper',
      'incomplete-freeze',
      'safety-hash-source-down',
      'secret-scanning-alert',
      'ghost-release-held',
      'sweego-newsletter-wait-28-days',
      'rollout-stopped',
      'scanner-not-configured-page',
      'scanner-uploads-refused-page',
      'secret-alert-pager-stale',
    ]);
  });

  it('routes fifteen entries through Alertmanager, the drain worker through Healthchecks.io, the abuse report straight to ntfy and the secret-scanning page through a workflow', () => {
    const byPath = (path: PageRegisterEntry['deliveryPath']) =>
      PAGE_REGISTER.filter((entry) => entry.deliveryPath === path).map((entry) => entry.id);
    expect(byPath('alertmanager')).toEqual([
      'tier2-safety-match',
      'tenant-failed-unsafe',
      'appeal-latency-breach',
      'readers-cannot-read',
      'edge-ban',
      'edge-ban-owner-stale',
      'stopped-demo-reaper',
      'incomplete-freeze',
      'safety-hash-source-down',
      'ghost-release-held',
      'sweego-newsletter-wait-28-days',
      'rollout-stopped',
      'scanner-not-configured-page',
      'scanner-uploads-refused-page',
      'secret-alert-pager-stale',
    ]);
    expect(byPath('healthchecks')).toEqual(['drain-worker-stopped']);
    expect(byPath('ntfy_direct')).toEqual(['abuse-report']);
    expect(byPath('github-workflow')).toEqual(['secret-scanning-alert']);
  });

  it('carries no Alertmanager alertname for the drain worker -- it never becomes an alert here', () => {
    const drainWorker = PAGE_REGISTER.find((entry) => entry.id === 'drain-worker-stopped');
    expect(drainWorker?.alertName).toBeNull();
  });

  it('marks exactly appeal-latency-breach, edge-ban and stopped-demo-reaper dormant', () => {
    const dormant = PAGE_REGISTER.filter((entry) => entry.dormant).map((entry) => entry.id);
    expect(dormant).toEqual(['appeal-latency-breach', 'edge-ban', 'stopped-demo-reaper']);
  });
});

/** See pageRegister.test.comments.md, block 2. */
describe('the stopped-demo-reaper entry', () => {
  const reaper = PAGE_REGISTER.find((entry) => entry.id === 'stopped-demo-reaper');

  it('is registered through Alertmanager, not tenant-scoped, and dormant', () => {
    expect(reaper).toBeDefined();
    expect(reaper?.alertName).toBe('StoppedDemoReaper');
    expect(reaper?.deliveryPath).toBe('alertmanager');
    expect(reaper?.tenantScoped).toBe(false);
    expect(reaper?.dormant).toBe(true);
  });

  it('is left out of the alertnames the page route matches', () => {
    expect(pageAlertNames(PAGE_REGISTER)).not.toContain('StoppedDemoReaper');
  });

  it('does not appear in the rendered page route or the rendered Alertmanager config', () => {
    expect(renderPageRoute(PAGE_REGISTER)).not.toContain('StoppedDemoReaper');
    expect(renderAlertmanagerTemplate()).not.toContain('StoppedDemoReaper');
  });

  it('would page if it were switched on -- dormancy alone is what keeps it off the route', () => {
    const live = PAGE_REGISTER.map((entry) =>
      entry.id === 'stopped-demo-reaper' ? { ...entry, dormant: false } : entry
    );
    expect(pageAlertNames(live)).toContain('StoppedDemoReaper');
    expect(renderPageRoute(live)).toContain('StoppedDemoReaper');
    expect(renderAlertmanagerTemplate(live)).toContain('StoppedDemoReaper');
  });

  it('refuses a severity: page rule under its alertname while it is dormant', () => {
    // A rule that raised this page today would reach no phone, so the
    // register's own check reports it rather than letting it ship.
    const rules = [
      'groups:',
      '  - name: g',
      '    rules:',
      '      - alert: StoppedDemoReaper',
      '        expr: vector(1)',
      '        labels:',
      '          severity: page',
      '',
    ].join('\n');
    expect(findUnregisteredPageSeverityAlerts(rules, PAGE_REGISTER)).toEqual(['StoppedDemoReaper']);
  });

  it('carries no work-item reference in its shipped text', () => {
    expect(`${reaper?.name} ${reaper?.reason}`).not.toMatch(/#\d|workspace/i);
  });
});

/** See pageRegister.test.comments.md, block 3. */
describe('the secret-scanning-alert entry', () => {
  const SECRET_ENTRY_ID = 'secret-scanning-alert';
  const withoutSecretEntry = PAGE_REGISTER.filter((entry) => entry.id !== SECRET_ENTRY_ID);
  const secretEntries = PAGE_REGISTER.filter((entry) => entry.id === SECRET_ENTRY_ID);
  const alertmanagerRouteMatcher =
    'alertname =~ "^(TierTwoSafetyMatch|ReadersCannotRead|SafetyHashSourceDown|SweegoNewsletterWaitOver28Days|ScannerNotConfiguredPage|ScannerUploadsRefusedPage|PagerRunStale)$"';

  it('is delivered by a workflow, with no Alertmanager alertname, live and not tenant-scoped', () => {
    const entry = PAGE_REGISTER.find((candidate) => candidate.id === SECRET_ENTRY_ID);
    expect(entry?.deliveryPath).toBe('github-workflow');
    expect(entry?.alertName).toBeNull();
    expect(entry?.dormant).toBe(false);
    expect(entry?.tenantScoped).toBe(false);
  });

  it('renders a page route byte-identical to the one the register renders without it', () => {
    expect(renderPageRoute(PAGE_REGISTER)).toBe(renderPageRoute(withoutSecretEntry));
  });

  it('renders the same alertname matcher the committed Alertmanager template carries', () => {
    const template = readFileSync(
      join(__dirname, 'stack', 'alertmanager', 'alertmanager.yml.tmpl'),
      'utf8'
    );
    expect(renderPageRoute(holdEdgeBanOwnerStale(PAGE_REGISTER))).toContain(
      alertmanagerRouteMatcher
    );
    expect(template).toContain(alertmanagerRouteMatcher);
  });

  it('puts no secret-related word into the rendered page route', () => {
    expect(renderPageRoute(PAGE_REGISTER)).not.toMatch(/secret/i);
  });

  it('is left out of pageAlertNames, which equals the list without it', () => {
    expect(pageAlertNames(PAGE_REGISTER)).toEqual(pageAlertNames(withoutSecretEntry));
    expect(pageAlertNames(PAGE_REGISTER)).not.toContain(SECRET_ENTRY_ID);
    expect(pageAlertNames(PAGE_REGISTER).some((name) => /secret/i.test(name))).toBe(false);
  });

  it('is not reported by findLiveEntriesWithoutPageRule, even with no rules at all', () => {
    expect(findLiveEntriesWithoutPageRule('groups: []\n', secretEntries)).toEqual([]);
  });

  it('is still reported when an Alertmanager entry beside it has no rule -- the check can fail', () => {
    const unraised: PageRegisterEntry = {
      id: 'fixture-only',
      name: 'fixture only',
      reason: 'exists only to prove the rule check still bites',
      alertName: 'FixtureOnlyPageAlert',
      deliveryPath: 'alertmanager',
      dormant: false,
      tenantScoped: true,
    };
    expect(findLiveEntriesWithoutPageRule('groups: []\n', [...secretEntries, unraised])).toEqual([
      'FixtureOnlyPageAlert',
    ]);
  });
});

describe('pageAlertNames', () => {
  it('names every non-dormant Alertmanager entry, in register order, and nothing else', () => {
    expect(pageAlertNames(PAGE_REGISTER)).toEqual([
      'TierTwoSafetyMatch',
      'TenantFailedUnsafe',
      'ReadersCannotRead',
      'EdgeBanOwnerStale',
      'ScannerFreezeIncomplete',
      'SafetyHashSourceDown',
      'GhostReleaseHeldNew',
      'SweegoNewsletterWaitOver28Days',
      'RolloutStoppedNew',
      'ScannerNotConfiguredPage',
      'ScannerUploadsRefusedPage',
      'PagerRunStale',
    ]);
  });

  it('excludes a dormant entry even when it names an alertname', () => {
    const register: PageRegisterEntry[] = [
      {
        id: 'x',
        name: 'x',
        reason: 'x',
        alertName: 'X',
        deliveryPath: 'alertmanager',
        dormant: true,
        tenantScoped: true,
      },
    ];
    expect(pageAlertNames(register)).toEqual([]);
  });

  it('excludes a Healthchecks-delivered entry even if it somehow named an alertname', () => {
    const register: PageRegisterEntry[] = [
      {
        id: 'x',
        name: 'x',
        reason: 'x',
        alertName: 'X',
        deliveryPath: 'healthchecks',
        dormant: false,
        tenantScoped: true,
      },
    ];
    expect(pageAlertNames(register)).toEqual([]);
  });
});

describe('renderPageRoute', () => {
  it('renders exactly the five live Alertmanager entries into the matcher, from the register and nothing else', () => {
    const route = renderPageRoute(PAGE_REGISTER);
    expect(route).toContain('severity = "page"');
    expect(route).toContain(
      'alertname =~ "^(TierTwoSafetyMatch|ReadersCannotRead|EdgeBanOwnerStale|SafetyHashSourceDown|SweegoNewsletterWaitOver28Days|ScannerNotConfiguredPage|ScannerUploadsRefusedPage|PagerRunStale)$"'
    );
    // An edge ban is a warning now (owner ruling 26 Nov): no page route names it.
    expect(route).not.toContain('EdgeBanIssued');
    // Not present: the dormant entry, and the Healthchecks-delivered one.
    expect(route).not.toContain('AppealLatencyBreach');
    expect(route).not.toContain('drain-worker-stopped');
  });

  it('routes to the placeholder receiver and groups on tenant, not on alertname -- the cause, not the entry', () => {
    const route = renderPageRoute(PAGE_REGISTER);
    expect(route).toContain(`receiver: ${PAGE_RECEIVER_NAME}`);
    expect(route).toContain("group_by: ['tenant']");
  });

  it('renders no route at all once every Alertmanager entry is dormant', () => {
    const allDormant = PAGE_REGISTER.map((entry) =>
      entry.deliveryPath === 'alertmanager' ? { ...entry, dormant: true } : entry
    );
    expect(renderPageRoute(allDormant)).toBe('');
  });

  it('is derived from its argument, not from a hardcoded copy of PAGE_REGISTER', () => {
    // The wiring proof: a single custom entry, unrelated to the real
    // register, must show up verbatim. An implementation that ignored
    // `register` and re-read the module-level PAGE_REGISTER instead would
    // fail this on the alertname alone.
    const custom: readonly PageRegisterEntry[] = [
      {
        id: 'fixture-only',
        name: 'fixture only',
        reason: 'exists only to prove renderPageRoute reads its argument',
        alertName: 'FixtureOnlyPageAlert',
        deliveryPath: 'alertmanager',
        dormant: false,
        tenantScoped: true,
      },
    ];
    const route = renderPageRoute(custom);
    expect(route).toContain('alertname =~ "^(FixtureOnlyPageAlert)$"');
    expect(route).not.toContain('TierTwoSafetyMatch');
  });
});

describe('the edge-ban entries', () => {
  const entry = (id: string) => PAGE_REGISTER.find((candidate) => candidate.id === id);

  it('says a ban never pages, and is a warning, held dormant by the owner ruling of 26 Nov', () => {
    expect(entry('edge-ban')?.reason).toMatch(/never pages/);
    expect(entry('edge-ban')?.reason).toMatch(/is a warning now/);
    expect(entry('edge-ban')?.dormant).toBe(true);
  });

  it('registers the classifier staleness page as a live, untenanted Alertmanager entry with a rule', () => {
    const stale = entry('edge-ban-owner-stale');
    expect(stale?.alertName).toBe('EdgeBanOwnerStale');
    expect(stale?.deliveryPath).toBe('alertmanager');
    expect(stale?.dormant).toBe(false);
    expect(stale?.tenantScoped).toBe(false);
    expect(stale?.ruleExemption).toBeUndefined();
  });

  it('names no work item in its shipped text', () => {
    for (const id of ['edge-ban', 'edge-ban-owner-stale']) {
      expect(`${entry(id)?.name} ${entry(id)?.reason}`).not.toMatch(/#\d|workspace/i);
    }
  });
});

describe('the edge-ban rules', () => {
  const rules = renderAlertRules();
  const ruleText = (name: string): string =>
    (rules.split('- alert: ').find((rule) => rule.startsWith(`${name}\n`)) ?? '').split('\n\n')[0];
  const staleExpression =
    '(max(time() - edge_ban_owner_last_run_timestamp_seconds) > 900) or absent(edge_ban_owner_last_run_timestamp_seconds)';
  const heldExpression =
    '(max(time() - edge_ban_owner_last_run_timestamp_seconds) > 900) or absent_over_time(edge_ban_owner_last_run_timestamp_seconds[10m])';

  it('raises EdgeBanIssued for each owned ban by its decision id, or for every ban while the classifier is stale, as a warning and never a page', () => {
    const rule = ruleText('EdgeBanIssued');
    expect(rule).toContain('sum by (reason, decision_id) (edge_ban_owned{owned="true"}) > 0');
    expect(rule).toContain('severity: warning');
    expect(rule).not.toContain('severity: page');
  });

  it('holds the page-everything fallback for ten minutes of absence, and only the fallback', () => {
    const rule = ruleText('EdgeBanIssued');
    expect(rule).toContain(`and on() (${heldExpression})`);
    expect(rule).not.toContain(`and on() (${staleExpression})`);
  });

  it('keeps EdgeBanUnowned off the page severity and sends it to the owner by email', () => {
    const rule = ruleText('EdgeBanUnowned');
    expect(rule).toContain('edge_ban_owned{owned="false"}');
    expect(rule).toContain('severity: warning');
    expect(rule).toContain('owner_action: "true"');
    expect(rule).not.toContain('severity: page');
  });

  it('raises EdgeBanOwnerStale at once on absence, not held like the fallback', () => {
    const rule = ruleText('EdgeBanOwnerStale');
    expect(rule).toContain(`expr: ${staleExpression}`);
    expect(rule).toContain('for: 5m');
    expect(rule).toContain('severity: page');
  });

  it('never names an address: no label, annotation or example carries an IP literal', () => {
    for (const name of ['EdgeBanIssued', 'EdgeBanUnowned', 'EdgeBanOwnerStale']) {
      expect(ruleText(name)).not.toMatch(/\b\d{1,3}(\.\d{1,3}){3}\b/);
      expect(ruleText(name)).not.toMatch(/\b[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,}\b/i);
    }
  });
});

describe('renderOwnedEdgeBanRoute', () => {
  it('matches the page severity and the one alertname, and pages the ntfy receiver', () => {
    const route = renderOwnedEdgeBanRoute(EDGE_BAN_PAGING);
    expect(route).toContain('severity = "page"');
    expect(route).toContain('alertname = "EdgeBanIssued"');
    expect(route).toContain(`receiver: ${PAGE_RECEIVER_NAME}`);
  });

  it('groups on the scenario and renotifies a changed group within five minutes', () => {
    const route = renderOwnedEdgeBanRoute(EDGE_BAN_PAGING);
    expect(route).toContain("group_by: ['alertname', 'reason']");
    expect(route).toContain('group_wait: 30s');
    expect(route).toContain('group_interval: 5m');
  });

  it('never continues, so an owned ban is not delivered a second time by the generic route', () => {
    expect(renderOwnedEdgeBanRoute(EDGE_BAN_PAGING)).not.toContain('continue');
  });

  it('renders nothing once the edge-ban entry is dormant', () => {
    const dormant = EDGE_BAN_PAGING.map((candidate) =>
      candidate.id === 'edge-ban' ? { ...candidate, dormant: true } : candidate
    );
    expect(renderOwnedEdgeBanRoute(dormant)).toBe('');
  });

  it('renders no owned-ban route from the committed register, which holds the entry dormant', () => {
    expect(renderOwnedEdgeBanRoute(PAGE_REGISTER)).toBe('');
  });

  it('renders nothing for a register that does not name the alert', () => {
    expect(renderOwnedEdgeBanRoute([])).toBe('');
  });

  it('sits in the template immediately before the generic page route, in either mode', () => {
    // Between the owned-ban route and the generic page route sits only the
    // SafetyHashSourceDown child route, when the register names it.
    for (const installed of [true, false]) {
      const rendered = renderAlertmanagerTemplate(EDGE_BAN_PAGING, installed);
      const routed = installed ? EDGE_BAN_PAGING : holdEdgeBanOwnerStale(EDGE_BAN_PAGING);
      const owned = rendered.indexOf(renderOwnedEdgeBanRoute(routed));
      const generic = rendered.indexOf(renderPageRoute(routed));
      const safety = renderSafetyHashSourceRoute(routed);
      expect(owned).toBeGreaterThan(-1);
      expect(generic).toBeGreaterThan(owned);
      const between = rendered.slice(owned, generic);
      expect(between.match(/- matchers:/g)).toHaveLength(safety === '' ? 1 : 2);
      if (safety !== '') expect(between).toContain(safety);
    }
  });

  it('leaves the generic page route grouped on tenant', () => {
    expect(renderPageRoute(EDGE_BAN_PAGING)).toContain("group_by: ['tenant']");
  });
});

describe('renderPageReceiverBlock', () => {
  it('is a webhook to the stack-internal ntfy, never the public hostname', () => {
    const block = renderPageReceiverBlock();
    expect(block).toContain(`name: ${PAGE_RECEIVER_NAME}`);
    expect(block).toContain('webhook_configs:');
    expect(block).toContain(`url: '${NTFY_PAGE_URL}'`);
    expect(NTFY_PAGE_URL.startsWith('http://ntfy:80/')).toBe(true);
    expect(NTFY_PAGE_URL).toContain(`/${NTFY_PAGE_TOPIC}?`);
    expect(NTFY_PAGE_URL).toContain('template=alertmanager');
    expect(NTFY_PAGE_URL).toContain('priority=5');
  });

  it('authenticates with the publisher token placeholder and carries no literal credential', () => {
    const block = renderPageReceiverBlock();
    expect(block).toContain('type: Bearer');
    expect(block).toContain(`credentials: '${NTFY_PAGER_TOKEN_PLACEHOLDER}'`);
    expect(block).not.toMatch(/tk_[a-z0-9]{29}/);
  });

  it('sends the resolved notice to the phone, so a cleared page reads as cleared', () => {
    expect(renderPageReceiverBlock()).toContain('send_resolved: true');
    expect(renderPageReceiverBlock()).not.toContain('send_resolved: false');
  });

  it('is no longer the placeholder receiver', () => {
    expect(PAGE_RECEIVER_NAME).not.toMatch(/TBD/);
    expect(renderAlertmanagerTemplate()).not.toContain('PAGE_RECEIVER_TBD');
  });
});

describe('the ntfy server config', () => {
  const template = readFileSync(join(__dirname, 'stack', 'ntfy', 'server.yml.tmpl'), 'utf8');
  const active = template
    .split('\n')
    .filter((line) => !line.trimStart().startsWith('#'))
    .join('\n');

  it('denies all access by default and has signup off', () => {
    expect(active).toMatch(/^auth-default-access: deny-all$/m);
    expect(active).toMatch(/^enable-signup: false$/m);
    expect(active).toMatch(/^auth-file: /m);
  });

  it('never sets upstream-base-url, so no message is relayed to a third-party server', () => {
    expect(active).not.toMatch(/upstream-base-url/);
  });

  it('grants the two publishers write-only and the owner read-only, on the page topic', () => {
    expect(active).toContain(`'alertmanager:${NTFY_PAGE_TOPIC}:write-only'`);
    expect(active).toContain(`'watcher:${NTFY_PAGE_TOPIC}:write-only'`);
    expect(active).toContain(`'owner:${NTFY_PAGE_TOPIC}:read-only'`);
  });

  it('gives the mail host one grant, write-only on the abuse topic, and nothing on the page topic', () => {
    expect(active).toContain(`'mx1:${NTFY_ABUSE_TOPIC}:write-only'`);
    expect(active).toContain(`'owner:${NTFY_ABUSE_TOPIC}:read-only'`);
    const grants =
      active.match(/^\s+- '[a-z0-9]+:[^:']+:(read-only|write-only|read-write)'$/gm) ?? [];
    expect(grants).toHaveLength(5);
    const mx1 = grants.filter((line) => line.includes("'mx1:"));
    expect(mx1).toHaveLength(1);
    expect(mx1[0]).not.toContain(NTFY_PAGE_TOPIC);
    expect(mx1[0]).toContain('write-only');
  });

  it('commits only placeholders for every secret', () => {
    expect(active).not.toMatch(/tk_[a-z0-9]{29}/);
    expect(active).not.toMatch(/\$2[aby]\$/);
    for (const token of [
      '__NTFY_PAGER_TOKEN__',
      '__NTFY_WATCHER_TOKEN__',
      '__NTFY_OWNER_PASSWORD_HASH__',
      '__NTFY_MACHINE_PASSWORD_HASH__',
      '__NTFY_MX1_TOKEN__',
    ]) {
      expect(active).toContain(token);
    }
  });

  it('serves behind the edge on the public hostname the registry names', () => {
    expect(active).toMatch(/^base-url: https:\/\/ntfy\.branchleft\.co\.uk$/m);
    expect(active).toMatch(/^behind-proxy: true$/m);
  });
});

describe('every critical alert pages the phone', () => {
  const rendered = renderAlertmanagerTemplate();
  const criticalRoute =
    '        - severity = "critical"\n      receiver: ntfy-page\n' +
    `${renderPageTimingLines(6).join('\n')}\n      continue: true`;

  it('routes severity=critical to ntfy-page and continues to the later routes', () => {
    expect(rendered).toContain(criticalRoute);
  });

  it('keeps the off-host email for criticals, but never for the mail pair or on-host alerts', () => {
    expect(rendered).toContain(
      '        - severity = "critical"\n' +
        '        - alertname !~ "^(MailHostDown|AlertEmailDeliveryFailing)$"\n' +
        '        - notify != "on-host"\n' +
        '      receiver: email'
    );
  });

  it('puts the critical route after Watchdog and before every route that stops the walk', () => {
    const at = (needle: string) => rendered.indexOf(needle);
    expect(at('alertname = "Watchdog"')).toBeLessThan(at(criticalRoute));
    expect(at(criticalRoute)).toBeLessThan(at('notify = "on-host"'));
    expect(at(criticalRoute)).toBeLessThan(at('receiver: mailhost-deadman'));
  });

  it('does not page for warnings', () => {
    expect(rendered).not.toContain('severity = "warning"\n      receiver: ntfy-page');
  });
});

/** One route node as written in the rendered template, with the three timings
 * it sends on: its own where it sets them, the root route's where it does not
 * (Alertmanager's inheritance). */
interface RouteTiming {
  readonly receiver: string;
  readonly matchers: readonly string[];
  readonly groupWaitSeconds: number;
  readonly groupIntervalSeconds: number;
  readonly repeatIntervalSeconds: number;
}

function seconds(duration: string): number {
  const match = /^(\d+)(s|m|h)$/.exec(duration);
  if (match === null) throw new Error(`not a duration: ${duration}`);
  return Number(match[1]) * { s: 1, m: 60, h: 3600 }[match[2] as 's' | 'm' | 'h'];
}

/** Reads the route tree's timings from the rendered template, resolving what a
 * child inherits from the root. A small reader over the shape the renderer
 * produces, as `pageSeverityAlertNames` is; `amtool` cannot do this, since it
 * prints receivers and matchers only. */
function routeTimings(template: string): RouteTiming[] {
  const routeSection = template.slice(
    template.indexOf('\nroute:\n'),
    template.indexOf('\ninhibit_rules:')
  );
  const [rootText, ...nodeTexts] = routeSection.split('\n    - matchers:\n');
  const root = (key: string): string => {
    const found = new RegExp(`^  ${key}: (\\S+)$`, 'm').exec(rootText);
    if (found === null) throw new Error(`root route sets no ${key}`);
    return found[1];
  };
  return nodeTexts.map((text) => {
    const own = (key: string, fallback: string): number => {
      const found = new RegExp(`^      ${key}: (\\S+)$`, 'm').exec(text);
      return seconds(found === null ? fallback : found[1]);
    };
    return {
      receiver: /^      receiver: (\S+)$/m.exec(text)?.[1] ?? '',
      matchers: [...text.matchAll(/^ {8}- (.+)$/gm)].map((m) => m[1]),
      groupWaitSeconds: own('group_wait', root('group_wait')),
      groupIntervalSeconds: own('group_interval', root('group_interval')),
      repeatIntervalSeconds: own('repeat_interval', root('repeat_interval')),
    };
  });
}

describe('the page routes deliver fast and re-page inside the hour', () => {
  const rendered = renderAlertmanagerTemplate(EDGE_BAN_PAGING);
  // Both phone receivers, so the held-release node is held to the same bounds.
  const phoneReceivers = [PAGE_RECEIVER_NAME, PAGE_NO_RESOLVE_RECEIVER_NAME];
  const pageNodes = routeTimings(rendered).filter((node) => phoneReceivers.includes(node.receiver));

  // The owned-ban child route (EdgeBanIssued) is its own phone-sending node
  // under the owned-ban model; its timings are main's, checked below.
  const ownedNodes = pageNodes.filter((node) =>
    node.matchers.includes('alertname = "EdgeBanIssued"')
  );
  // The SafetyHashSourceDown child route is the deliberate daily-repeat exception
  // (see pageRegister.ts, SAFETY_HASH_SOURCE_REPEAT_INTERVAL); it is checked on its own below.
  const safetyNodes = pageNodes.filter((node) =>
    node.matchers.includes('alertname = "SafetyHashSourceDown"')
  );
  const fastNodes = pageNodes.filter(
    (node) => !ownedNodes.includes(node) && !safetyNodes.includes(node)
  );

  it('has exactly seven route nodes that send to the phone: the held-release one, the rollout-stopped one, the failed-unsafe one, the critical one, the owned-ban one, the safety-hash one, and the page one', () => {
    expect(pageNodes.map((node) => node.matchers[0])).toEqual([
      'alertname = "GhostReleaseHeldNew"',
      'alertname = "RolloutStoppedNew"',
      'alertname = "TenantFailedUnsafe"',
      'severity = "critical"',
      'severity = "page"',
      'severity = "page"',
      'severity = "page"',
    ]);
    expect(ownedNodes).toHaveLength(1);
    expect(safetyNodes).toHaveLength(1);
  });

  it('repeats the SafetyHashSourceDown page once a day, the one page exempt from the hour', () => {
    expect(safetyNodes[0].repeatIntervalSeconds).toBe(86400);
  });

  it('routes ScannerFreezeIncomplete to a receiver that never sends a resolved notice', () => {
    // A resolved notice would read "Alert resolved" while the copy is still served.
    const unresolved = routeTimings(rendered).filter(
      (node) => node.receiver === UNRESOLVED_PAGE_RECEIVER_NAME
    );
    expect(unresolved.map((node) => node.matchers.join(' '))).toEqual([
      'severity = "page" alertname =~ "^(ScannerFreezeIncomplete)$"',
    ]);
    expect(renderUnresolvedPageReceiverBlock()).toContain('send_resolved: false');
    expect(renderUnresolvedPageReceiverBlock()).not.toContain('send_resolved: true');
    expect(renderPageReceiverBlock()).toContain('send_resolved: true');
    expect(renderPageRoute(PAGE_REGISTER)).not.toContain('ScannerFreezeIncomplete');
    expect(
      receiversReached(rendered, { alertname: 'ScannerFreezeIncomplete', severity: 'page' })
    ).toEqual([UNRESOLVED_PAGE_RECEIVER_NAME]);
  });

  it("notifies about a new or resolved alert within about a minute, not the root route's hour", () => {
    // A further ban inside the hour, and a recovery notice, both wait for the
    // group interval.
    for (const node of fastNodes) {
      expect(node.groupIntervalSeconds, node.matchers.join(' ')).toBeLessThanOrEqual(120);
      expect(node.groupWaitSeconds, node.matchers.join(' ')).toBeLessThanOrEqual(30);
    }
  });

  it('keeps the owned-ban node on its own group timings: a new scenario in 30 seconds, a changed group in five minutes', () => {
    for (const node of ownedNodes) {
      expect(node.groupWaitSeconds).toBe(30);
      expect(node.groupIntervalSeconds).toBe(300);
    }
  });

  it('re-pages a page that is still firing inside the hour, not the next day', () => {
    // The root route repeats every 24 hours, for email. An owned ban is a
    // new decision id per ban, so a repeat ban pages as its own alert
    // (main's model); the owned node is not held to the page-route repeat.
    for (const node of fastNodes) {
      expect(node.repeatIntervalSeconds, node.matchers.join(' ')).toBeLessThanOrEqual(3600);
      expect(node.repeatIntervalSeconds, node.matchers.join(' ')).toBeGreaterThanOrEqual(
        node.groupIntervalSeconds
      );
    }
  });

  it("leaves the email routes on the root route's slow intervals", () => {
    // Making the page route fast must not make the email noisier: email
    // repeats spent the mail host's sending reputation.
    const emailNodes = routeTimings(rendered).filter((node) => node.receiver.startsWith('email'));
    expect(emailNodes.length).toBeGreaterThan(0);
    for (const node of emailNodes) {
      expect(node.groupIntervalSeconds, node.matchers.join(' ')).toBe(3600);
      expect(node.repeatIntervalSeconds, node.matchers.join(' ')).toBe(86400);
    }
  });

  it('sends the resolved notice from the page receiver in the whole template', () => {
    // The page receiver ends where the unresolved one begins: that one sends no
    // resolved notice on purpose, and it is pinned by its own test above.
    const receiver = rendered.slice(
      rendered.indexOf('  - name: ntfy-page\n'),
      rendered.indexOf(`  - name: ${PAGE_NO_RESOLVE_RECEIVER_NAME}\n`)
    );
    expect(receiver).toContain('send_resolved: true');
    expect(receiver).not.toContain('send_resolved: false');
  });

  it('sends no resolved push for GhostReleaseHeldNew, so the held release pages exactly once', () => {
    const route = rendered.match(/- alertname = "GhostReleaseHeldNew"\n\s+receiver: (\S+)/);
    expect(route).not.toBeNull();
    const receiverName = route![1];
    expect(receiverName).toBe(PAGE_NO_RESOLVE_RECEIVER_NAME);
    const start = rendered.indexOf(`  - name: ${receiverName}\n`);
    const block = rendered.slice(start, rendered.indexOf('\n  - name: ', start + 1));
    expect(block).toContain('send_resolved: false');
    expect(block).not.toContain('send_resolved: true');
  });

  it('sends no resolved push for RolloutStoppedNew, so a stopped rollout pages exactly once', () => {
    const route = rendered.match(/- alertname = "RolloutStoppedNew"\n\s+receiver: (\S+)/);
    expect(route).not.toBeNull();
    expect(route![1]).toBe(PAGE_NO_RESOLVE_RECEIVER_NAME);
  });

  it('fires only on the gauge and its first-seen time together, so an absent gauge cannot fire', () => {
    // The gauge is not produced by anything yet on a host without the ring controller, so the rule
    // must be an and-join of the two series: with no series, the join is empty and nothing pages.
    const rule = renderAlertRules().split('- alert: TenantFailedUnsafe')[1]?.split('\n      - alert:')[0] ?? '';
    expect(rule).toContain('ring_controller_tenant_failed_unsafe == 1');
    expect(rule).toContain('and on(instance, ring)');
    expect(rule).toContain('ring_controller_tenant_failed_unsafe_first_timestamp_seconds) < 2700');
    expect(rule).not.toMatch(/absent\(/);
  });

  it('sends no resolved push for TenantFailedUnsafe, so a failed-unsafe tenant pages exactly once', () => {
    const route = rendered.match(/- alertname = "TenantFailedUnsafe"\n\s+receiver: (\S+)/);
    expect(route).not.toBeNull();
    expect(route![1]).toBe(PAGE_NO_RESOLVE_RECEIVER_NAME);
  });

  it('the reader itself sees a fast and a slow node as different, so a pass is not a blind one', () => {
    const slow = routeTimings(
      rendered.replaceAll(`group_interval: ${PAGE_GROUP_INTERVAL}`, 'group_interval: 1h')
    ).filter((node) => node.receiver === PAGE_RECEIVER_NAME);
    expect(slow.some((node) => node.groupIntervalSeconds === 3600)).toBe(true);
  });
});

describe('the page link and button', () => {
  it('open the public status page, which needs no credential', () => {
    expect(NTFY_PAGE_URL).toContain(`click=${NTFY_PAGE_CLICK_URL}`);
    expect(NTFY_PAGE_URL).toContain('actions=view,Status%20page,');
    expect(NTFY_PAGE_CLICK_URL).toBe('https://status.branchleft.co.uk');
    expect(NTFY_PAGE_URL).not.toMatch(/tk_|token|password/i);
  });

  it('are a view button only: no action calls Alertmanager, which no phone can reach', () => {
    expect(NTFY_PAGE_ACTIONS.startsWith('view,')).toBe(true);
    expect(NTFY_PAGE_ACTIONS).not.toMatch(/\bhttp,|\bbroadcast,|9093/);
  });
});

describe('the amtool routing cases (OBS-3)', () => {
  const workflow = readFileSync(
    join(__dirname, '..', '..', '.github', 'workflows', 'ci-config-validate.yml'),
    'utf8'
  );

  it('has a case for every live page entry, which must reach the phone receiver', () => {
    // The classifier's staleness entry is held dormant while the role ships
    // disabled, so it routes to the discard receiver, not the phone, and has
    // no phone case until the role is switched on. A page that never sends a
    // resolved notice reaches its own receiver, which is also a phone receiver.
    for (const name of pageAlertNames(holdEdgeBanOwnerStale(PAGE_REGISTER))) {
      const receiver = UNRESOLVED_PAGE_ALERT_NAMES.includes(name)
        ? UNRESOLVED_PAGE_RECEIVER_NAME
        : NO_RESOLVE_PAGE_ALERT_NAMES.includes(name)
          ? PAGE_NO_RESOLVE_RECEIVER_NAME
          : PAGE_RECEIVER_NAME;
      expect(workflow, `no amtool case for ${name}`).toMatch(
        new RegExp(`route ${receiver} alertname=${name} severity=page`)
      );
    }
  });

  it('has a case showing a ban is a warning on the on-host mailbox, and never the page receiver', () => {
    expect(workflow).toContain(
      'route email-on-host alertname=EdgeBanIssued severity=warning reason='
    );
    expect(workflow).not.toMatch(new RegExp(`route ${PAGE_RECEIVER_NAME} alertname=EdgeBanIssued`));
  });
});

describe('renderAlertmanagerTemplate wired to the page register', () => {
  it('renders every live register entry into the page route while the classifier is installed', () => {
    const rendered = renderAlertmanagerTemplate(PAGE_REGISTER, true);
    expect(rendered).toContain(
      'alertname =~ "^(TierTwoSafetyMatch|ReadersCannotRead|EdgeBanOwnerStale|SafetyHashSourceDown|SweegoNewsletterWaitOver28Days|ScannerNotConfiguredPage|ScannerUploadsRefusedPage|PagerRunStale)$"'
    );
    expect(rendered).toContain(`name: ${PAGE_RECEIVER_NAME}`);
  });

  it("changes the rendered route when handed a different register -- proof the template's page route is not a hardcoded duplicate", () => {
    const custom: readonly PageRegisterEntry[] = [
      {
        id: 'fixture-only',
        name: 'fixture only',
        reason: 'wiring proof',
        alertName: 'FixtureOnlyPageAlert',
        deliveryPath: 'alertmanager',
        dormant: false,
        tenantScoped: true,
      },
    ];
    const rendered = renderAlertmanagerTemplate(custom);
    expect(rendered).toContain('alertname =~ "^(FixtureOnlyPageAlert)$"');
    expect(rendered).not.toContain('TierTwoSafetyMatch');
  });

  it('renders no page route section at all when the register has nothing left to page on', () => {
    const rendered = renderAlertmanagerTemplate([]);
    expect(rendered).not.toContain('severity = "page"');
    // The rest of the template (Watchdog, on-host, mailhost-deadman) must
    // still be there -- an empty register must not blank the whole file.
    expect(rendered).toContain('alertname = "Watchdog"');
  });
});

/** See pageRegister.test.comments.md, block 4. */
describe('findUnregisteredPageSeverityAlerts', () => {
  it('says nothing about a properly registered page-severity alert', () => {
    const rules = [
      'groups:',
      '  - name: g',
      '    rules:',
      '      - alert: TierTwoSafetyMatch',
      '        expr: vector(1)',
      '        labels:',
      '          severity: page',
      '',
    ].join('\n');
    expect(findUnregisteredPageSeverityAlerts(rules, PAGE_REGISTER)).toEqual([]);
  });

  it('goes red on a page-severity alert the register has never heard of', () => {
    // The sabotage, reproduced mechanically: a producer starts raising
    // severity: page under a brand new alertname, forgetting the register
    // entry that is supposed to accompany it.
    const rules = [
      'groups:',
      '  - name: g',
      '    rules:',
      '      - alert: SomeNewPagingAlert',
      '        expr: vector(1)',
      '        labels:',
      '          severity: page',
      '',
    ].join('\n');
    expect(findUnregisteredPageSeverityAlerts(rules, PAGE_REGISTER)).toEqual([
      'SomeNewPagingAlert',
    ]);
  });

  it('does not flag a non-page severity, however unfamiliar the alertname', () => {
    const rules = [
      'groups:',
      '  - name: g',
      '    rules:',
      '      - alert: SomeUnrelatedWarning',
      '        expr: vector(1)',
      '        labels:',
      '          severity: warning',
      '',
    ].join('\n');
    expect(findUnregisteredPageSeverityAlerts(rules, PAGE_REGISTER)).toEqual([]);
  });

  it('attributes severity to the nearest preceding alert, not to a sibling rule', () => {
    const rules = [
      'groups:',
      '  - name: g',
      '    rules:',
      '      - alert: TierTwoSafetyMatch',
      '        expr: vector(1)',
      '        labels:',
      '          severity: page',
      '      - alert: SomeOtherAlert',
      '        expr: vector(1)',
      '        labels:',
      '          severity: warning',
      '',
    ].join('\n');
    expect(findUnregisteredPageSeverityAlerts(rules, PAGE_REGISTER)).toEqual([]);
  });

  it('is real, and currently silent, against the actual rendered alert rules', () => {
    // Not a fixture: today's alerts.yml carries no severity: page label at
    // all -- entries 1-4's producers land with their own epics -- so this
    // is a true negative against production, not an assertion that the
    // checker was never run for real.
    expect(findUnregisteredPageSeverityAlerts(renderAlertRules(), PAGE_REGISTER)).toEqual([]);
  });
});

/** See pageRegister.test.comments.md, block 5. */
describe('findLiveEntriesWithoutPageRule', () => {
  const rulesRaising = (alertName: string) =>
    [
      'groups:',
      '  - name: g',
      '    rules:',
      `      - alert: ${alertName}`,
      '        expr: vector(1)',
      '        labels:',
      '          severity: page',
      '',
    ].join('\n');
  const live = (overrides: Partial<PageRegisterEntry> = {}): PageRegisterEntry => ({
    id: 'fixture-only',
    name: 'fixture only',
    reason: 'exists only to prove the rule check',
    alertName: 'FixtureOnlyPageAlert',
    deliveryPath: 'alertmanager',
    dormant: false,
    tenantScoped: true,
    ...overrides,
  });

  it('refuses a live Alertmanager entry no severity: page rule raises and that names no exemption', () => {
    expect(findLiveEntriesWithoutPageRule(rulesRaising('SomethingElse'), [live()])).toEqual([
      'FixtureOnlyPageAlert',
    ]);
  });

  it('accepts a live entry whose alertname a severity: page rule raises', () => {
    expect(findLiveEntriesWithoutPageRule(rulesRaising('FixtureOnlyPageAlert'), [live()])).toEqual(
      []
    );
  });

  it('does not accept a rule at another severity as the page rule', () => {
    const warning = rulesRaising('FixtureOnlyPageAlert').replace(
      'severity: page',
      'severity: warning'
    );
    expect(findLiveEntriesWithoutPageRule(warning, [live()])).toEqual(['FixtureOnlyPageAlert']);
  });

  it('accepts a live entry with a named exemption and no rule', () => {
    const exempt = live({ ruleExemption: 'Raised by an external sender, not a Prometheus rule.' });
    expect(findLiveEntriesWithoutPageRule('groups: []\n', [exempt])).toEqual([]);
  });

  it('does not accept a blank exemption as a reason', () => {
    expect(findLiveEntriesWithoutPageRule('groups: []\n', [live({ ruleExemption: '  ' })])).toEqual(
      ['FixtureOnlyPageAlert']
    );
  });

  it('leaves a dormant entry and a Healthchecks-delivered entry alone', () => {
    const register = [
      live({ id: 'a', alertName: 'DormantOne', dormant: true }),
      live({ id: 'b', alertName: null, deliveryPath: 'healthchecks' }),
    ];
    expect(findLiveEntriesWithoutPageRule('groups: []\n', register)).toEqual([]);
  });

  it('leaves a GitHub-workflow entry alone even with an alertname, and still reports an Alertmanager one', () => {
    const register = [
      live({
        id: 'workflow',
        alertName: 'SyntheticWorkflowAlert',
        deliveryPath: 'github-workflow',
      }),
      live({ id: 'control', alertName: 'SyntheticAlertmanagerAlert' }),
    ];
    expect(findLiveEntriesWithoutPageRule('groups: []\n', register)).toEqual([
      'SyntheticAlertmanagerAlert',
    ]);
  });

  it('reports every offender, in register order', () => {
    const register = [
      live({ id: 'a', alertName: 'First' }),
      live({ id: 'b', alertName: 'Second', ruleExemption: 'Raised elsewhere.' }),
      live({ id: 'c', alertName: 'Third' }),
    ];
    expect(findLiveEntriesWithoutPageRule('groups: []\n', register)).toEqual(['First', 'Third']);
  });

  it('goes red when the dormant reaper entry is flipped live with no rule and no exemption', () => {
    // The sabotage the register's own text asks for: `dormant: false` in the
    // same change that adds no rule.
    const flipped = PAGE_REGISTER.map((entry) =>
      entry.id === 'stopped-demo-reaper' ? { ...entry, dormant: false } : entry
    );
    expect(findLiveEntriesWithoutPageRule(renderAlertRules(), flipped)).toEqual([
      'StoppedDemoReaper',
    ]);
  });

  it('holds for the register as it stands, against the actual rendered alert rules', () => {
    expect(findLiveEntriesWithoutPageRule(renderAlertRules(), PAGE_REGISTER)).toEqual([]);
  });

  it('gives the two live entries with no rule a named exemption, and the tier-two entry none', () => {
    const exempt = PAGE_REGISTER.filter((entry) => entry.ruleExemption !== undefined).map(
      (entry) => entry.alertName
    );
    expect(exempt).toEqual(['ReadersCannotRead']);
    expect(
      PAGE_REGISTER.find((entry) => entry.id === 'tier2-safety-match')?.ruleExemption
    ).toBeUndefined();
    for (const entry of PAGE_REGISTER) {
      expect(entry.ruleExemption ?? 'none').not.toMatch(/#\d|workspace/i);
    }
  });
});

/** An unparseable line in the rendered route tree: the walker below cannot judge it. */
class UnparseableRouteError extends Error {
  public constructor(line: string) {
    super(`unparseable route text: ${line}`);
    this.name = 'UnparseableRouteError';
  }
}

interface RouteDelivery {
  readonly receiver: string;
  readonly groupBy: readonly string[];
  readonly groupWaitSeconds: number;
  readonly groupIntervalSeconds: number;
  readonly groupKey: readonly string[];
}

const SECONDS_PER_UNIT: Readonly<Record<string, number>> = { s: 1, m: 60, h: 3600 };

function durationSeconds(text: string): number {
  const parsed = /^(\d+)([smh])$/.exec(text);
  if (parsed === null) throw new UnparseableRouteError(text);
  return Number(parsed[1]) * SECONDS_PER_UNIT[parsed[2]];
}

function routeSetting(text: string, key: string, indent: string): string | undefined {
  return new RegExp(`^${indent}${key}: (.+)$`, 'm').exec(text)?.[1];
}

function routeGroupBy(text: string, indent: string): string[] | undefined {
  const raw = routeSetting(text, 'group_by', indent);
  return raw === undefined ? undefined : [...raw.matchAll(/'([^']+)'/g)].map((match) => match[1]);
}

function matcherHolds(matcher: string, labels: Readonly<Record<string, string>>): boolean {
  const parsed = /^(\w+) (=~|!~|!=|=) "(.*)"$/.exec(matcher);
  if (parsed === null) throw new UnparseableRouteError(matcher);
  const [, name, operator, expected] = parsed;
  const actual = labels[name] ?? '';
  if (operator === '=') return actual === expected;
  if (operator === '!=') return actual !== expected;
  const matched = new RegExp(`^(?:${expected})$`).test(actual);
  return operator === '=~' ? matched : !matched;
}

/** Each direct child of the root `routes:` list, as one text block. */
function childRoutes(template: string): string[] {
  const route = template.slice(
    template.indexOf('\nroute:\n'),
    template.indexOf('\ninhibit_rules:')
  );
  const blocks: string[] = [];
  for (const line of route.split('\n')) {
    if (line.startsWith('    - ')) blocks.push(`${line}\n`);
    else if (blocks.length > 0 && line.startsWith('      '))
      blocks[blocks.length - 1] += `${line}\n`;
  }
  return blocks;
}

/** See pageRegister.test.comments.md, block 6. */
function walkRoutes(template: string, labels: Readonly<Record<string, string>>): RouteDelivery[] {
  const root = template.slice(template.indexOf('\nroute:\n'), template.indexOf('\n  routes:\n'));
  const rootGroupBy = routeGroupBy(root, '  ') ?? [];
  const rootWait = routeSetting(root, 'group_wait', '  ') ?? '';
  const rootInterval = routeSetting(root, 'group_interval', '  ') ?? '';
  const rootReceiver = routeSetting(root, 'receiver', '  ') ?? '';

  const delivery = (receiver: string, block: string): RouteDelivery => {
    const groupBy = routeGroupBy(block, '      ') ?? rootGroupBy;
    return {
      receiver,
      groupBy,
      groupWaitSeconds: durationSeconds(routeSetting(block, 'group_wait', '      ') ?? rootWait),
      groupIntervalSeconds: durationSeconds(
        routeSetting(block, 'group_interval', '      ') ?? rootInterval
      ),
      groupKey: groupBy.map((name) => `${name}=${labels[name] ?? ''}`),
    };
  };

  const reached: RouteDelivery[] = [];
  for (const block of childRoutes(template)) {
    const matchers = [...block.matchAll(/^ {8}- (.+)$/gm)].map((match) => match[1]);
    if (!matchers.every((matcher) => matcherHolds(matcher, labels))) continue;
    reached.push(delivery(routeSetting(block, 'receiver', '      ') ?? '', block));
    if (routeSetting(block, 'continue', '      ') !== 'true') return reached;
  }
  return reached.length > 0 ? reached : [delivery(rootReceiver, '')];
}

const receiversReached = (template: string, labels: Readonly<Record<string, string>>): string[] =>
  walkRoutes(template, labels).map((step) => step.receiver);

const OWNED_BAN_SECONDS_BOUND = 300;
const ownedBan = (decisionId: string, reason = 'crowdsecurity/http-probing') => ({
  alertname: 'EdgeBanIssued',
  severity: 'page',
  reason,
  decision_id: decisionId,
});
/** An owned ban as the rule raises it now: a warning, by the owner ruling of 26 Nov. */
const warnedBan = (decisionId: string) => ({
  alertname: 'EdgeBanIssued',
  severity: 'warning',
  reason: 'crowdsecurity/http-probing',
  decision_id: decisionId,
});
const unownedBan = {
  alertname: 'EdgeBanUnowned',
  severity: 'warning',
  owner_action: 'true',
  reason: 'crowdsecurity/http-probing',
};
const staleClassifier = { alertname: 'EdgeBanOwnerStale', severity: 'page' };

describe('the route walker', () => {
  const template = renderAlertmanagerTemplate(PAGE_REGISTER, true);

  it('is not vacuous: a page for an alert no route names reaches email only', () => {
    expect(
      receiversReached(template, { alertname: 'SomeUnregisteredPagingAlert', severity: 'page' })
    ).toEqual(['email']);
  });

  it('honours continue: a critical alert reaches the phone and both mailboxes', () => {
    expect(
      receiversReached(template, { alertname: 'SomeCriticalAlert', severity: 'critical' })
    ).toEqual(['ntfy-page', 'email', 'email-on-host']);
  });
});

describe('who is paged for an edge ban when the classifier is installed', () => {
  const template = renderAlertmanagerTemplate(PAGE_REGISTER, true);

  it('sends an owned ban to the on-host mailbox and never to the phone', () => {
    expect(receiversReached(template, warnedBan('101'))).toEqual(['email-on-host']);
  });

  it('sends an unowned ban to both mailboxes and never to the phone', () => {
    const reached = receiversReached(template, unownedBan);
    expect(reached).toContain('email');
    expect(reached).toContain('email-on-host');
    expect(reached).not.toContain(PAGE_RECEIVER_NAME);
  });

  it('pages the phone for a stale classifier', () => {
    expect(receiversReached(template, staleClassifier)).toEqual([PAGE_RECEIVER_NAME]);
  });

  it('has no discard receiver or route at all', () => {
    expect(template).not.toContain(DISCARD_RECEIVER_NAME);
  });

  it('has no owned-ban route at all, so a ban meets no page route', () => {
    const routes = childRoutes(template);
    expect(routes.findIndex((block) => block.includes('alertname = "EdgeBanIssued"'))).toBe(-1);
  });
});

describe('the owned-ban route, were a ban ever to page again', () => {
  const template = renderAlertmanagerTemplate(EDGE_BAN_PAGING, true);

  it('groups owned bans by scenario and notifies a new group within the bound', () => {
    const [step] = walkRoutes(template, ownedBan('101'));
    expect(step.groupBy).toEqual(['alertname', 'reason']);
    expect(step.groupWaitSeconds).toBeLessThanOrEqual(30);
    expect(step.groupIntervalSeconds).toBeLessThanOrEqual(OWNED_BAN_SECONDS_BOUND);
  });

  it('puts a second ban of the same scenario in the same group, notified within the bound', () => {
    const [first] = walkRoutes(template, ownedBan('101'));
    const [second] = walkRoutes(template, ownedBan('102'));
    expect(second.groupKey).toEqual(first.groupKey);
    expect(second.groupIntervalSeconds).toBeLessThanOrEqual(OWNED_BAN_SECONDS_BOUND);
  });

  it('puts a ban of another scenario in its own group', () => {
    const [first] = walkRoutes(template, ownedBan('101'));
    const [other] = walkRoutes(
      template,
      ownedBan('201', 'branchleft/ghost-admin-login-bruteforce')
    );
    expect(other.groupKey).not.toEqual(first.groupKey);
  });

  it('keeps tenant-scoped pages grouped on tenant, paced at the page route interval (60s, was 3600s before the page-route timings)', () => {
    // Changed from 3600s by the page-route timings: every node that sends to
    // the phone is paced at one minute or less, and a tenant-scoped page on
    // the page route is one of those nodes.
    const [step] = walkRoutes(template, {
      alertname: 'TierTwoSafetyMatch',
      severity: 'page',
      tenant: 'acme',
    });
    expect(step.receiver).toBe(PAGE_RECEIVER_NAME);
    expect(step.groupBy).toEqual(['tenant']);
    expect(step.groupIntervalSeconds).toBe(60);
  });
});

describe('who is paged for an edge ban while the classifier is not installed', () => {
  const template = renderAlertmanagerTemplate(PAGE_REGISTER, false);

  it('discards the staleness alert and pages no one for it', () => {
    expect(receiversReached(template, staleClassifier)).toEqual([DISCARD_RECEIVER_NAME]);
  });

  it('sends a ban to the on-host mailbox, not the phone, when the classifier is not installed', () => {
    expect(receiversReached(template, warnedBan('101'))).toEqual(['email-on-host']);
    expect(
      receiversReached(template, {
        alertname: 'EdgeBanIssued',
        severity: 'warning',
        reason: 'crowdsecurity/http-probing',
      })
    ).toEqual(['email-on-host']);
  });

  it('leaves an unowned ban and a tenant-scoped page as they are in the other mode', () => {
    const installed = renderAlertmanagerTemplate(PAGE_REGISTER, true);
    const tenant = { alertname: 'ReadersCannotRead', severity: 'page', tenant: 'acme' };
    for (const labels of [unownedBan, tenant]) {
      expect(walkRoutes(template, labels)).toEqual(walkRoutes(installed, labels));
    }
  });

  it('puts the discard route before the page routes', () => {
    const routes = childRoutes(template);
    const discard = routes.findIndex((block) =>
      block.includes(`receiver: ${DISCARD_RECEIVER_NAME}`)
    );
    const generic = routes.findIndex((block) => block.includes('alertname =~ "^(TierTwoSafety'));
    expect(discard).toBeGreaterThan(-1);
    expect(discard).toBeLessThan(generic);
    expect(routes[discard]).not.toContain('continue');
  });

  it('declares the discard receiver with no integration to send through', () => {
    const receivers = template.slice(template.indexOf('\nreceivers:\n'));
    const block = receivers
      .split('\n  - name: ')
      .find((part) => part.startsWith(`${DISCARD_RECEIVER_NAME}`));
    expect(block?.trim()).toBe(DISCARD_RECEIVER_NAME);
  });

  it('keeps the staleness alertname out of the generic page route', () => {
    const generic = childRoutes(template).find((block) =>
      block.includes('alertname =~ "^(TierTwo')
    );
    expect(generic).not.toContain('EdgeBanIssued');
    expect(generic).not.toContain('EdgeBanOwnerStale');
  });
});

describe('the classifier gate in the page register helpers', () => {
  it('holds only the staleness entry dormant and leaves the committed register alone', () => {
    const held = holdEdgeBanOwnerStale(PAGE_REGISTER);
    expect(held.filter((entry) => entry.dormant).map((entry) => entry.id)).toEqual([
      'appeal-latency-breach',
      'edge-ban',
      'edge-ban-owner-stale',
      'stopped-demo-reaper',
    ]);
    expect(pageAlertNames(held)).not.toContain('EdgeBanOwnerStale');
    expect(pageAlertNames(held)).not.toContain('EdgeBanIssued');
    expect(pageAlertNames(PAGE_REGISTER)).toContain('EdgeBanOwnerStale');
  });

  it('renders the discard route only while a live entry names the staleness alert', () => {
    expect(renderEdgeBanOwnerStaleDiscardRoute(PAGE_REGISTER)).toContain(
      'alertname = "EdgeBanOwnerStale"'
    );
    expect(renderEdgeBanOwnerStaleDiscardRoute(holdEdgeBanOwnerStale(PAGE_REGISTER))).toBe('');
    expect(renderEdgeBanOwnerStaleDiscardRoute([])).toBe('');
  });

  it('declares a receiver that is only a name', () => {
    expect(renderDiscardReceiverBlock()).toBe(`  - name: ${DISCARD_RECEIVER_NAME}`);
  });
});

describe('the once-a-day route for SafetyHashSourceDown', () => {
  // The content-safety gauge changes only when an upload is looked up, so a page that repeats every
  // half hour while no uploads come in says nothing new. This alert has its own route, a day apart.
  const rendered = renderAlertmanagerTemplate();
  const ownStart = rendered.indexOf('alertname = "SafetyHashSourceDown"');

  it('sends the alert to the page receiver with its own repeat of 24 hours', () => {
    expect(ownStart).toBeGreaterThan(-1);
    const next = rendered.indexOf('\n    - matchers:', ownStart);
    const node = rendered.slice(ownStart, next === -1 ? undefined : next);
    expect(node).toContain(`receiver: ${PAGE_RECEIVER_NAME}`);
    expect(node).toContain('repeat_interval: 24h');
  });

  it('is matched before the generic page route, so the 30-minute repeat never applies to it', () => {
    const generic = rendered.search(/- severity = "page"\n {8}- alertname =~ "\^\(/);
    expect(generic).toBeGreaterThan(-1);
    expect(ownStart).toBeLessThan(generic);
  });
});

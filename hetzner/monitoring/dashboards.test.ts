import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  DASHBOARD_DIR,
  DASHBOARD_EXTERNAL_METRICS,
  DATASOURCE_FILE,
  PROVIDER_FILE,
  allPanels,
  dashboardExprs,
  extractRuleEmittedSeries,
  findPanelsOffDatasource,
  queriedByDashboards,
  readDashboards,
  type Dashboard,
} from './dashboards';
import {
  EXTERNAL_METRICS,
  emittedMetricsUnder,
  extractQueriedMetrics,
  findUncoveredMetricNames,
  findUnemittedLabelKeys,
} from './metricCrosscheck';
import { renderAlertRules } from './render';

const ANSIBLE_ROLES = join(__dirname, '..', '..', 'ansible', 'roles');

/** The series the collectors this repo owns emit, with the label keys each writes. */
function collectorSeries(): Map<string, Set<string>> {
  const emitted = emittedMetricsUnder(__dirname);
  for (const [name, keys] of emittedMetricsUnder(ANSIBLE_ROLES)) emitted.set(name, keys);
  return emitted;
}

/** Every series a rule or a collector this repo can see emits. A rule's series
 * (`ALERTS`) carries the rule's own labels, so only a collector's label keys are checked. */
function knownSeries(): Map<string, Set<string>> {
  const known = collectorSeries();
  for (const name of extractRuleEmittedSeries(renderAlertRules())) known.set(name, new Set());
  return known;
}

const EXTERNAL: Readonly<Record<string, string>> = {
  ...EXTERNAL_METRICS,
  ...DASHBOARD_EXTERNAL_METRICS,
};

function dashboardWith(expr: string): Dashboard {
  return { uid: 'x', title: 'x', panels: [{ id: 1, title: 'p', targets: [{ expr }] }] };
}

describe('dashboardExprs', () => {
  it('reads every target of a panel, and the panels nested in a row', () => {
    const dashboard: Dashboard = {
      panels: [
        { targets: [{ expr: 'up' }, { expr: 'node_load1' }] },
        { type: 'row', panels: [{ targets: [{ expr: 'probe_success' }] }] },
      ],
    };
    expect(dashboardExprs(dashboard)).toEqual(['up', 'node_load1', 'probe_success']);
  });

  it('reads a label_values template variable as an expression, without its label argument', () => {
    const dashboard: Dashboard = {
      templating: { list: [{ query: 'label_values(node_load1{job="node"}, host)' }] },
    };
    expect(dashboardExprs(dashboard)).toEqual(['node_load1{job="node"}']);
  });

  it('skips a target with no expression', () => {
    expect(dashboardExprs({ panels: [{ targets: [{}] }, { targets: [{ expr: ' ' }] }] })).toEqual(
      []
    );
  });
});

describe('extractRuleEmittedSeries', () => {
  it('names ALERTS and ALERTS_FOR_STATE when the rules hold an alert', () => {
    expect(extractRuleEmittedSeries('rules:\n  - alert: Foo\n    expr: up == 0\n')).toEqual(
      new Set(['ALERTS', 'ALERTS_FOR_STATE'])
    );
  });

  it('names a recording rule, and nothing when the rules hold neither', () => {
    expect(extractRuleEmittedSeries('rules:\n  - record: job:up:sum\n    expr: sum(up)\n')).toEqual(
      new Set(['job:up:sum'])
    );
    expect(extractRuleEmittedSeries('groups: []\n')).toEqual(new Set());
  });
});

/**
 * The join this module exists for, shown red: a panel that queries a series no
 * rule or exporter emits is reported, and one that queries a real series is not.
 */
describe('a query naming a series nothing emits goes red', () => {
  const known = knownSeries();

  it('reports a made-up series', () => {
    const queried = queriedByDashboards(
      new Map([['x.json', dashboardWith('sum(rate(made_up_series_total{job="node"}[5m]))')]])
    );
    expect(findUncoveredMetricNames(queried, known, EXTERNAL)).toEqual(['made_up_series_total']);
  });

  it('reports a collector series renamed on the dashboard side only', () => {
    const queried = queriedByDashboards(
      new Map([['x.json', dashboardWith('snds_complaint_rate_renamed')]])
    );
    expect(findUncoveredMetricNames(queried, known, EXTERNAL)).toEqual([
      'snds_complaint_rate_renamed',
    ]);
  });

  it('passes a series an exporter, a collector and a rule each emit', () => {
    const queried = queriedByDashboards(
      new Map([
        [
          'x.json',
          dashboardWith(
            'up{job="node"} + snds_complaint_rate + count(ALERTS{alertstate="firing"}) + node_load1'
          ),
        ],
      ])
    );
    expect(findUncoveredMetricNames(queried, known, EXTERNAL)).toEqual([]);
  });

  it('reports a label key a locally owned collector never emits', () => {
    const queried = queriedByDashboards(
      new Map([['x.json', dashboardWith('snds_complaint_rate{nonexistent_label="a"}')]])
    );
    expect(findUnemittedLabelKeys(queried, collectorSeries())).toEqual([
      'snds_complaint_rate{nonexistent_label=...}',
    ]);
  });
});

describe('the committed dashboards', () => {
  const dashboards = readDashboards();
  const known = knownSeries();
  const queried = queriedByDashboards(dashboards);

  it('are the five the estate view needs', () => {
    expect([...dashboards.values()].map((d) => d.title).sort()).toEqual([
      'Backups',
      'Host health',
      'Mail queue',
      'Support access',
      'Tenant health',
    ]);
  });

  it('each have a unique uid and a title, and run at least one query', () => {
    const uids = [...dashboards.values()].map((d) => d.uid);
    expect(new Set(uids).size).toBe(uids.length);
    for (const [file, dashboard] of dashboards) {
      expect(dashboard.uid, file).toMatch(/^branchleft-[a-z-]+$/);
      expect(dashboard.title, file).toBeTruthy();
      expect(dashboardExprs(dashboard).length, file).toBeGreaterThan(0);
    }
  });

  it('give every panel an id that is unique within its dashboard and a title', () => {
    for (const [file, dashboard] of dashboards) {
      const panels = allPanels(dashboard);
      const ids = panels.map((p) => p.id);
      expect(new Set(ids).size, file).toBe(ids.length);
      for (const panel of panels) expect(panel.title, file).toBeTruthy();
    }
  });

  it('query only series a rule or an exporter emits, or that an external list names an owner for', () => {
    expect(queried.size).toBeGreaterThan(0);
    expect(findUncoveredMetricNames(queried, known, EXTERNAL)).toEqual([]);
  });

  it('never select on a label key a locally owned collector does not emit for that series', () => {
    expect(findUnemittedLabelKeys(queried, collectorSeries())).toEqual([]);
  });

  it('never list a dashboard-external series that a local collector or the alert external list already covers', () => {
    const shadowed = Object.keys(DASHBOARD_EXTERNAL_METRICS).filter(
      (name) => known.has(name) || name in EXTERNAL_METRICS
    );
    expect(shadowed).toEqual([]);
  });

  it('keep the always-firing heartbeat out of every firing-alert count and list', () => {
    const firing = [...dashboards.values()]
      .flatMap((d) => dashboardExprs(d))
      .filter((expr) => expr.includes('alertstate="firing"'));
    expect(firing.length).toBeGreaterThanOrEqual(2);
    for (const expr of firing) {
      expect(expr, expr).toContain('MailPathHeartbeat');
    }
  });

  it('name the provisioned datasource, by uid, on every panel and target', () => {
    const uid = /^\s*uid:\s*(\S+)\s*$/m.exec(readFileSync(DATASOURCE_FILE, 'utf8'))?.[1];
    expect(uid).toBe('prometheus');
    expect(findPanelsOffDatasource(dashboards, uid as string)).toEqual([]);
  });
});

describe('the dashboards provider', () => {
  const provider = readFileSync(PROVIDER_FILE, 'utf8');

  it('points at the container path of the directory the dashboards are committed in', () => {
    const path = /^\s*path:\s*(\S+)\s*$/m.exec(provider)?.[1];
    const compose = readFileSync(join(__dirname, 'stack', 'compose.yml'), 'utf8');
    // The mount is ./grafana/provisioning -> /etc/grafana/provisioning.
    expect(compose).toContain('./grafana/provisioning:/etc/grafana/provisioning:ro');
    expect(path).toBe('/etc/grafana/provisioning/dashboard-json');
    expect(existsSync(DASHBOARD_DIR)).toBe(true);
    expect(DASHBOARD_DIR.endsWith('/grafana/provisioning/dashboard-json')).toBe(true);
  });

  it('makes the files the one copy: not editable or deletable from the UI', () => {
    expect(provider).toMatch(/^\s*allowUiUpdates:\s*false\s*$/m);
    expect(provider).toMatch(/^\s*disableDeletion:\s*true\s*$/m);
  });
});

/**
 * The host health count of firing alerts. Watchdog and MailHostHeartbeat fire
 * by design, so neither may count as a problem.
 */
describe('the host health alert count leaves out the heartbeats', () => {
  it('excludes Watchdog and MailHostHeartbeat from the firing count', () => {
    const host = readDashboards().get('host-health.json') as Dashboard;
    const count = allPanels(host).find((p) => p.title === 'Alerts firing');
    const expr = count?.targets?.[0]?.expr ?? '';
    expect(expr).toContain('alertname!="Watchdog"');
    expect(expr).toContain('alertname!="MailHostHeartbeat"');
  });
});

/**
 * The mail queue page, read as the owner sees it. mx1 down, a missing counter,
 * and the outage time each show a plain reading or none, never a made-up zero
 * or a date from 1970.
 */
describe('the mail queue page reads no reading, not zero, when mx1 or a counter is missing', () => {
  const mail = readDashboards().get('mail-queue.json');
  const panels = allPanels(mail as Dashboard);
  const countPanels = panels.filter((p) => p.id !== undefined && p.id >= 12 && p.id <= 19);
  const exprOf = (id: number): string => {
    const panel = panels.find((p) => p.id === id);
    return panel?.targets?.[0]?.expr ?? '';
  };

  it('a counter that is missing altogether is no reading, never a zero', () => {
    for (const panel of countPanels) {
      expect(exprOf(panel.id as number), panel.title).not.toMatch(/or vector\(0\)/);
    }
  });

  it('mx1 down is no reading: each count needs up to be 1, not merely present', () => {
    for (const panel of countPanels) {
      expect(exprOf(panel.id as number), panel.title).toMatch(
        /and on\(\) up\{job="stalwart"\} == 1$/
      );
    }
  });

  it('a counter never raised adds zero only while mx1 delivery counters exist, so one absent term still reads a number', () => {
    const anchored = (counter: string, window: string): string =>
      `(sum(increase(${counter}[${window}])) or sum(increase(delivery_completed[${window}])) * 0)`;
    expect(exprOf(14)).toContain(anchored('delivery_dsn_perm_fail', '24h'));
    expect(exprOf(14)).toContain(anchored('delivery_rcpt_to_rejected', '24h'));
    expect(exprOf(13)).toContain(anchored('delivery_dsn_temp_fail', '24h'));
    expect(exprOf(13)).toContain(anchored('queue_rescheduled', '24h'));
    expect(exprOf(18)).toContain(anchored('delivery_dsn_perm_fail', '7d'));
    expect(exprOf(17)).toContain(anchored('queue_rescheduled', '7d'));
    expect(exprOf(6)).toContain(anchored('delivery_rcpt_to_rejected', '6h'));
    expect(exprOf(6)).toContain(anchored('delivery_dsn_perm_fail', '6h'));
  });

  it('the outage time is in milliseconds, the unit its panel reads', () => {
    expect(exprOf(20)).toMatch(/\[7d:1m\]\) \* 1000$/);
  });

  it('says on each count panel how a restart of mx1 can hide its first refusals', () => {
    for (const panel of countPanels) {
      expect(panel.description ?? '', panel.title).toMatch(/restart of mx1 can hide/);
    }
  });
});

/**
 * The counters each count panel of the mail queue page sums. `delivery_completed`
 * is also the `or ... * 0` term that keeps a counter never raised at zero, so
 * it is allowed in every panel. Read the same way alerts.yml and lane_metrics.py read them.
 */
const COUNTERS_BY_PANEL: Readonly<Record<string, readonly string[]>> = {
  'Delivered, last 24 hours': ['delivery_completed'],
  'Delivered, last 7 days': ['delivery_completed'],
  'Put off, last 24 hours': ['delivery_dsn_temp_fail', 'queue_rescheduled'],
  'Put off, last 7 days': ['delivery_dsn_temp_fail', 'queue_rescheduled'],
  'Refused, last 24 hours': ['delivery_dsn_perm_fail', 'delivery_rcpt_to_rejected'],
  'Refused, last 7 days': ['delivery_dsn_perm_fail', 'delivery_rcpt_to_rejected'],
};

describe('the mail queue count panels sum the counters their label names', () => {
  const mail = readDashboards().get('mail-queue.json') as Dashboard;
  const panels = allPanels(mail);
  const alertsText = readFileSync(join(__dirname, 'stack', 'prometheus', 'alerts.yml'), 'utf8');
  const laneText = readFileSync(
    join(__dirname, '..', '..', 'mail', 'provision', 'lane_metrics.py'),
    'utf8'
  );

  const metricsOf = (title: string): string[] => {
    const matches = panels.filter((p) => p.title === title);
    expect(matches.length, title).toBe(1);
    const exprs = (matches[0].targets ?? []).map((t) => t.expr ?? '');
    const names = exprs.flatMap((expr) => extractQueriedMetrics(expr).map((m) => m.name));
    return [...new Set(names)].filter((name) => name !== 'up').sort();
  };

  for (const [title, counters] of Object.entries(COUNTERS_BY_PANEL)) {
    it(`"${title}" reads ${counters.join(' and ')}, and no other counter`, () => {
      const expected = [...new Set([...counters, 'delivery_completed'])].sort();
      expect(metricsOf(title)).toEqual(expected);
    });
  }

  it('each counter a count panel sums is one the alert rules or lane_metrics.py read', () => {
    const counters = new Set(Object.values(COUNTERS_BY_PANEL).flat());
    for (const counter of counters) {
      const word = new RegExp(`\\b${counter}\\b`);
      expect(word.test(alertsText) || word.test(laneText), counter).toBe(true);
    }
  });

  it('says on the page what it cannot show: accepted mail, the oldest wait, and log-in mail apart from newsletters', () => {
    const note = panels.find((p) => p.title === 'Not measured on this page');
    const content = note?.options?.content ?? '';
    expect(content).toMatch(/accepted/);
    expect(content).toMatch(/oldest message still waiting/);
    expect(content).toMatch(/log-in mail apart from newsletters/);
  });
});

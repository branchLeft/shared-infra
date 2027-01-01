import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { sites } from '../../sites/sites';
import type { EdgeSite } from '../../sites/siteTypes';
import {
  blackboxTargets,
  BINLOG_PULL_GAP_FOR,
  BINLOG_PULL_STALE_SECONDS,
  CONTROL_PLANE_BACKUP_STALE_SECONDS,
  DB_BINLOG_ABSENT_FOR,
  DB_BINLOG_STALE_SECONDS,
  DB_DUMP_ABSENT_FOR,
  DB_DUMP_STALE_SECONDS,
  EDGE_BAN_OWNER_ENABLED,
  PICTURE_CHECK_ENABLED,
  ALERTMANAGER_PORT,
  BLACKBOX_EXPORTER_PORT,
  CADDY_METRICS_PORT,
  CADVISOR_PORT,
  CROWDSEC_METRICS_PORT,
  DEMO1_METRICS_SERVER_NAME,
  DEMO1_METRICS_TLS_DIR,
  DEMO1_PUBLIC_IPV4,
  MONITORED_MYSQLD_HOST,
  MYSQLD_EXPORTER_PORT,
  PROMETHEUS_PORT,
  WEBSITE_METRICS_PORT,
  MONITORED_NODE_HOSTS,
  MONITORED_REPLICA_HOST,
  NODE_EXPORTER_PORT,
  REPLICA_TUNNEL_DEADLINE,
  REPLICA_TUNNEL_JOB,
  replicaDeadlineEpoch,
  REPLICA_TUNNEL_METRICS_PORT,
  RELEASE_WATCHER_HOST,
  RELEASE_WATCHER_METRICS_PATH,
  TENANT_IMAGE_EXEMPT_STACKS,
  TENANT_IMAGE_METRICS_PATH,
  renderAlertmanagerEmailTemplate,
  renderAlertmanagerTemplate,
  renderAlertRules,
  renderAlertRulesWithDeadline,
  renderPrometheusConfig,
} from './render';
import { EDGE_RULES, HOST_IPS, INTERNAL_RULES, TENANTS_HOST_IPS } from '@branchleft/hetzner-host';
import { PAGE_REGISTER } from './pageRegister';

/** See render.test.comments.md, block 1. */

const site = (overrides: Partial<EdgeSite> = {}): EdgeSite => ({
  name: 'example',
  hostnames: ['example.test'],
  cloudRunService: 'example-service',
  ...overrides,
});

describe('blackboxTargets', () => {
  it('derives one https:// target per hostname in the registry, in order', () => {
    const entries = [
      site({ hostnames: ['a.test', 'b.test'] }),
      site({ name: 'other', hostnames: ['c.test'] }),
    ];
    expect(blackboxTargets(entries)).toEqual([
      'https://a.test',
      'https://b.test',
      'https://c.test',
    ]);
  });

  it("probes a site's own probePath on each hostname, because its root is refused by design", () => {
    const listed = site({
      hostnames: ['a.test', 'b.test'],
      probePath: '/.well-known/openid-configuration',
    });
    expect(blackboxTargets([listed])).toEqual([
      'https://a.test/.well-known/openid-configuration',
      'https://b.test/.well-known/openid-configuration',
    ]);
  });

  it('includes a redirect source, not only a servable site', () => {
    // Unlike the edge renderer, a probe target has nothing to do with which
    // backend currently serves a hostname -- www.example.test redirecting to
    // example.test is still a live public endpoint someone can hit, and the
    // GCP uptime check this replaces watched it too.
    const pending = site({ hostnames: ['pending.test'] });
    expect(blackboxTargets([pending])).toEqual(['https://pending.test']);
  });

  it('leaves the real registry renderable whatever it currently declares', () => {
    expect(() => renderPrometheusConfig(sites)).not.toThrow();
    const targets = blackboxTargets(sites);
    for (const hostname of sites.flatMap((entry) => entry.hostnames)) {
      expect(targets.some((target) => new URL(target).hostname === hostname)).toBe(true);
    }
  });
});

describe("the front door's probe", () => {
  // Signed out, the front door's root answers 401, which a probe that wants a status below 300
  // reads as down for good. Its health path answers 200 to anyone, by design.
  it('is the health path, on the external probe and on the status page alike', () => {
    expect(blackboxTargets(sites)).toContain('https://start.publicpress.co.uk/healthz');
    expect(blackboxTargets(sites)).not.toContain('https://start.publicpress.co.uk');
    expect(renderPrometheusConfig(sites)).toContain('https://start.publicpress.co.uk/healthz');
  });
});

describe("the pager's own liveness", () => {
  it('is probed from outside by the same external probe every public hostname gets', () => {
    expect(blackboxTargets(sites)).toContain('https://ntfy.branchleft.co.uk');
    expect(renderPrometheusConfig(sites)).toContain('https://ntfy.branchleft.co.uk');
  });

  it('pages by another path when it is dead: BlackboxProbeFailed is critical and routes to email, not to ntfy', () => {
    const rules = renderAlertRules();
    expect(rules).toMatch(
      /alert: BlackboxProbeFailed\n\s+expr: probe_success\{job!~"blackbox_mail\|blackbox_object_storage"\} == 0/
    );
    expect(rules).toMatch(/alert: BlackboxProbeFailed[\s\S]*?severity: critical/);
  });
});

describe('the rendered Prometheus config', () => {
  it('names every estate host membership, address-plan-derived rather than typed twice', () => {
    expect(MONITORED_NODE_HOSTS.map((host) => host.name)).toEqual([
      'edge1',
      'app1',
      'db1',
      'ops1',
      'db-t1',
      'app-t1',
      'edge-t',
      'micros1',
      'demo1',
    ]);
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'edge1')?.address).toBe('10.20.1.10');
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'app1')?.address).toBe('10.20.1.100');
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'db1')?.address).toBe('10.20.1.20');
    // Asserted against the live export, not a repeated literal, so a future
    // address-plan change breaks this test rather than leaving a stale
    // '10.20.1.50' matching for the wrong reason.
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'ops1')?.address).toBe(HOST_IPS.ops1);
  });

  it("marks every estate host's node_exporter expected up", () => {
    // ops1 is `true` because RUNBOOK-monitoring.md's ops1 section read its
    // exporter back answering live before this flag flipped. app1 flips with
    // the node_exporter role joining its playbook; it pages only once the gated
    // apply has delivered the exporter.
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'edge1')?.expectedUp).toBe(true);
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'app1')?.expectedUp).toBe(true);
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'db1')?.expectedUp).toBe(true);
    expect(MONITORED_NODE_HOSTS.find((host) => host.name === 'ops1')?.expectedUp).toBe(true);
  });

  it("renders db1's node target expected up, on its private address only, so the nightly dump's textfile gauges are scraped and watched", () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain(
      `targets: ['${HOST_IPS.db1}:${NODE_EXPORTER_PORT}']\n        labels: {host: db1, expected_up: 'true'}`
    );
    expect(rendered).not.toContain(`0.0.0.0:${NODE_EXPORTER_PORT}`);
  });

  it('marks the db1 mysqld_exporter expected up, because it is live', () => {
    expect(MONITORED_MYSQLD_HOST.expectedUp).toBe(true);
  });

  it('excludes reserved-but-unallocated estate members', () => {
    // mon1's address is reserved for the eventual split (doc 14 §3.1) and
    // app2/app3 are scale-out rungs -- none of the three has a host behind
    // it, so none is a scrape target.
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).not.toContain('10.20.1.30');
    expect(rendered).not.toContain('10.20.1.101');
    expect(rendered).not.toContain('10.20.1.102');
  });

  it("reaches edge1's own node_exporter by Compose service name, not by address", () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain("targets: ['node-exporter:9100']");
    expect(rendered).not.toContain('10.20.1.10:9100');
  });

  it('reaches app1, db1 and ops1 node_exporter by their fixed private address', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain("targets: ['10.20.1.100:9100']");
    expect(rendered).toContain("targets: ['10.20.1.20:9100']");
    expect(rendered).toContain(`targets: ['${HOST_IPS.ops1}:${NODE_EXPORTER_PORT}']`);
  });

  it("labels ops1's node target 'ops1', matching the address plan's own name for this host", () => {
    const rendered = renderPrometheusConfig(sites);
    // The exact string nodeTarget() renders: address from the address plan,
    // label from MonitoredHost.name. Constructed from the live exports
    // rather than retyped, so a future rename of either does not leave this
    // assertion silently checking the wrong thing.
    expect(rendered).toContain(
      `targets: ['${HOST_IPS.ops1}:${NODE_EXPORTER_PORT}']\n        labels: {host: ops1, expected_up: 'true'}`
    );
    expect(rendered).not.toContain('host: nextcloud1');
  });

  it('scrapes the db1 mysqld_exporter and expects it to answer', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain("targets: ['10.20.1.20:9104']");
    expect(rendered).toContain("labels: {host: db1, expected_up: 'true'}");
    // That the label puts this target inside the set the two scoped rules
    // actually select over is proved in alert_rules_test.yml, against the
    // rendered rules themselves -- a string assertion here would pass just as
    // well with the rules scoped somewhere else entirely.
  });

  it("scrapes Caddy's and CrowdSec's metrics on edge1's private address, not a public one", () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain("targets: ['10.20.1.10:9091']");
    expect(rendered).toContain("targets: ['10.20.1.10:6060']");
  });

  it("scrapes the website's contact-form metric on app1's private address, not through Caddy", () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain('job_name: website');
    expect(rendered).toContain("targets: ['10.20.1.100:9092']");
  });

  it('scrapes itself and Alertmanager', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain("targets: ['localhost:9090']");
    expect(rendered).toContain("targets: ['alertmanager:9093']");
    expect(rendered).toContain("- targets: ['alertmanager:9093']\n");
  });

  it('probes over HTTP via the blackbox multi-target pattern, one static target list from the registry', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain('job_name: blackbox_http');
    expect(rendered).toContain('metrics_path: /probe');
    expect(rendered).toContain("module: ['http_2xx']");
    expect(rendered).toContain('target_label: __param_target');
    expect(rendered).toContain("replacement: 'blackbox-exporter:9115'");
    for (const hostname of sites.flatMap((entry) => entry.hostnames)) {
      expect(rendered).toContain(`- https://${hostname}`);
    }
  });

  it('names the Alertmanager rule file it loads', () => {
    expect(renderPrometheusConfig(sites)).toContain('/etc/prometheus/alerts.yml');
  });

  /** See render.test.comments.md, block 2. */
  function jobsMissingExpectedUp(rendered: string, exempt: readonly string[]): string[] {
    const jobSections = rendered
      .split(/\n(?=  - job_name: )/)
      .filter((section) => /job_name: /.test(section));
    return jobSections.flatMap((section) => {
      const jobName = section.match(/job_name: (\S+)/)?.[1];
      if (!jobName || exempt.includes(jobName)) return [];
      return /expected_up: '(true|false)'/.test(section) ? [] : [jobName];
    });
  }

  // See render.test.comments.md, block 3.
  const JOBS_WITHOUT_EXPECTED_UP: readonly string[] = [
    'release_watcher',
    'release_held',
    'tenant_image',
  ];

  it('gives every scrape job an expected_up label, so HostOrServiceDown can see it, unless the job is named in the exemption list above', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain('job_name: blackbox_http'); // guards against the regex above silently matching nothing
    expect(jobsMissingExpectedUp(rendered, JOBS_WITHOUT_EXPECTED_UP)).toEqual([]);
  });

  it('an exemption suppresses the check only for the job it names, not for every job', () => {
    const twoUnlabelledJobs = [
      '  - job_name: unlabelled_example',
      '    static_configs:',
      "      - targets: ['example:1234']",
      '',
      '  - job_name: also_unlabelled',
      '    static_configs:',
      "      - targets: ['example:5678']",
    ].join('\n');
    expect(jobsMissingExpectedUp(twoUnlabelledJobs, [])).toEqual([
      'unlabelled_example',
      'also_unlabelled',
    ]);
    expect(jobsMissingExpectedUp(twoUnlabelledJobs, ['unlabelled_example'])).toEqual([
      'also_unlabelled',
    ]);
  });

  it('marks crowdsec and caddy expected up on edge1 -- a down WAF or reverse proxy is the outage this fix exists for', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain(
      "targets: ['10.20.1.10:9091']\n        labels: {host: edge1, expected_up: 'true'}"
    );
    expect(rendered).toContain(
      "targets: ['10.20.1.10:6060']\n        labels: {host: edge1, expected_up: 'true'}"
    );
  });

  it('marks the website contact-form metrics target expected up -- it is live on app1', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain(
      "targets: ['10.20.1.100:9092']\n        labels: {host: app1, expected_up: 'true'}"
    );
  });

  it('marks cadvisor, prometheus and alertmanager expected up -- all three already run on edge1', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain(
      "targets: ['cadvisor:8080']\n        labels: {host: edge1, expected_up: 'true'}"
    );
    expect(rendered).toContain(
      "targets: ['localhost:9090']\n        labels: {host: edge1, expected_up: 'true'}"
    );
    expect(rendered).toContain(
      "targets: ['alertmanager:9093']\n        labels: {host: edge1, expected_up: 'true'}"
    );
  });

  it('marks blackbox_http expected up -- BlackboxProbeFailed fires on probe_success == 0, which never exists if the exporter itself is down and no probe ever ran', () => {
    const rendered = renderPrometheusConfig(sites);
    const blackboxSection = rendered.slice(rendered.indexOf('  - job_name: blackbox_http'));
    expect(blackboxSection).toContain("labels: {host: edge1, expected_up: 'true'}");
  });

  describe('the release watcher gauge, read from the state branch of a public repository', () => {
    const section = (rendered: string) =>
      rendered.slice(
        rendered.indexOf('  - job_name: release_watcher'),
        rendered.indexOf('\n\n', rendered.indexOf('  - job_name: release_watcher'))
      );

    it('scrapes the raw file over HTTPS from the state/release-watcher branch, holding no credential', () => {
      const job = section(renderPrometheusConfig(sites));
      expect(job).toContain('scheme: https');
      expect(job).toContain(`metrics_path: ${RELEASE_WATCHER_METRICS_PATH}`);
      expect(job).toContain(`targets: ['${RELEASE_WATCHER_HOST}:443']`);
      expect(RELEASE_WATCHER_METRICS_PATH).toBe(
        '/branchLeft/ghost-platform/state/release-watcher/release-watcher.prom'
      );
      expect(job).not.toMatch(/basic_auth|authorization|password|token/i);
    });

    it('scrapes every two minutes, inside the five-minute lookback and no faster than the host caches', () => {
      expect(section(renderPrometheusConfig(sites))).toContain('scrape_interval: 2m');
    });

    it('carries no expected_up label, so a raw-host outage never pages', () => {
      expect(section(renderPrometheusConfig(sites))).not.toContain('expected_up');
    });
  });

  describe('the mx1 Stalwart exporter, which is what the liveness probe cannot see', () => {
    const stalwartSection = (rendered: string) =>
      rendered.slice(rendered.indexOf('  - job_name: stalwart'));

    it('scrapes it over HTTPS on the existing public listener, needing no new firewall rule', () => {
      const section = stalwartSection(renderPrometheusConfig(sites));
      expect(section).toContain('scheme: https');
      expect(section).toContain('metrics_path: /metrics/prometheus');
    });

    it('targets the IPv4 address rather than the hostname, because the AAAA record is refused', () => {
      // See render.test.comments.md, block 4.
      const section = stalwartSection(renderPrometheusConfig(sites));
      expect(section).toContain("targets: ['167.233.252.240:443']");
      expect(section).not.toContain("targets: ['mx1.branchleft.co.uk:443']");
    });

    it('still verifies the certificate against the hostname, and labels the target by it', () => {
      // Without server_name the scrape would check the certificate against an
      // IP literal that is not in it and fail closed on a healthy server --
      // trading one failure mode for another rather than fixing anything.
      const section = stalwartSection(renderPrometheusConfig(sites));
      expect(section).toContain('server_name: mx1.branchleft.co.uk');
      expect(section).toContain("replacement: 'mx1.branchleft.co.uk:443'");
    });

    it('reads the credential from a file, never from this config', () => {
      // stack/prometheus/prometheus.yml is committed to a public repository.
      const rendered = renderPrometheusConfig(sites);
      expect(stalwartSection(rendered)).toContain(
        'password_file: /etc/prometheus/mx1-metrics-password'
      );
      expect(rendered).not.toContain('password:');
    });

    it('marks mx1 expected up, so a missing credential file pages rather than going quiet', () => {
      // The whole failure mode of a password_file that was never written:
      // Prometheus starts fine, this one scrape fails, and without this label
      // nothing would ever say so.
      const section = stalwartSection(renderPrometheusConfig(sites));
      expect(section).toContain("labels: {host: mx1, expected_up: 'true'}");
    });
  });

  describe('the mx1 mail liveness probe', () => {
    it("probes mx1 by hostname, on the four mail ports and the shim's TLS port the mail firewall opens", () => {
      const rendered = renderPrometheusConfig(sites);
      expect(rendered).toContain('job_name: blackbox_mail');
      expect(rendered).toContain('- mx1.branchleft.co.uk:25');
      expect(rendered).toContain('- mx1.branchleft.co.uk:587');
      expect(rendered).toContain('- mx1.branchleft.co.uk:465');
      expect(rendered).toContain('- mx1.branchleft.co.uk:993');
      expect(rendered).toContain('- mx1.branchleft.co.uk:8443');
      // No IP literal for mx1 anywhere in this repo -- it is outside the
      // estate address plan projectGuard.ts polices.
      expect(rendered).not.toMatch(/\d+\.\d+\.\d+\.\d+.*mx1/);
    });

    it('reads the SMTP banner on 25 and 587, and only completes a TLS handshake on 465, 993 and 8443', () => {
      const rendered = renderPrometheusConfig(sites);
      const mailSection = rendered.slice(rendered.indexOf('  - job_name: blackbox_mail'));
      expect(mailSection).toContain(
        "targets:\n          - mx1.branchleft.co.uk:25\n          - mx1.branchleft.co.uk:587\n        labels: {host: mx1, expected_up: 'true', __param_module: smtp_banner}"
      );
      expect(mailSection).toContain(
        "targets:\n          - mx1.branchleft.co.uk:465\n          - mx1.branchleft.co.uk:993\n          - mx1.branchleft.co.uk:8443\n        labels: {host: mx1, expected_up: 'true', __param_module: tls_connect}"
      );
    });

    it('scrapes gently -- probing mail ports on a schedule is exactly what scan-ban watches for', () => {
      const rendered = renderPrometheusConfig(sites);
      const mailSection = rendered.slice(rendered.indexOf('  - job_name: blackbox_mail'));
      expect(mailSection).toContain('scrape_interval: 60s');
    });

    it('reuses the blackbox relabel pattern -- __param_target then instance, address rewritten to the exporter', () => {
      const rendered = renderPrometheusConfig(sites);
      const mailSection = rendered.slice(rendered.indexOf('  - job_name: blackbox_mail'));
      expect(mailSection).toContain('target_label: __param_target');
      expect(mailSection).toContain('target_label: instance');
      expect(mailSection).toContain("replacement: 'blackbox-exporter:9115'");
    });

    it('marks mx1 expected up, so a dead blackbox_mail target pages', () => {
      const rendered = renderPrometheusConfig(sites);
      const mailSection = rendered.slice(rendered.indexOf('  - job_name: blackbox_mail'));
      expect(mailSection).toContain("host: mx1, expected_up: 'true'");
    });
  });
});

describe('the rendered alert rules', () => {
  const rendered = renderAlertRules();

  it('always fires the Watchdog, so silence itself is the signal', () => {
    expect(rendered).toContain('alert: Watchdog');
    expect(rendered).toContain('expr: vector(1)');
  });

  it('scopes the host/service-down alert to expected targets only', () => {
    expect(rendered).toContain('alert: HostOrServiceDown');
    expect(rendered).toContain('expr: up{expected_up="true"} == 0');
  });

  // The selector/target label join is explained in render.md#selector-and-target-label-join.
  it("the selector's label key/value, pulled from HostOrServiceDown's own rendered expr, is exactly what ops1's node target renders now that it is expected up -- catching a typo on either side that a hand-typed promtool series cannot", () => {
    const promConfig = renderPrometheusConfig(sites);
    const opsHost = MONITORED_NODE_HOSTS.find((host) => host.name === 'ops1');
    expect(opsHost).toBeDefined();

    // Captured from the rule's own text, not retyped -- if a future edit
    // changes the key HostOrServiceDown selects on, this capture moves with
    // it instead of silently comparing against a stale copy.
    const selectorMatch = rendered.match(/expr: up\{(\w+)="(\w+)"\} == 0/);
    expect(selectorMatch).not.toBeNull();
    const [, selectorKey, selectorTrueValue] = selectorMatch!;

    // Built from the selector's own captured key/value, never a hand-typed
    // 'expected_up'/'true' -- two independently mistyped literals could
    // agree with each other by luck, this cannot.
    const labelIfFlipped = `labels: {host: ops1, ${selectorKey}: '${selectorTrueValue}'}`;
    const opsTargetPrefix = `targets: ['${opsHost!.address}:${NODE_EXPORTER_PORT}']\n        `;

    // See render.test.comments.md, block 5.
    expect(opsHost!.expectedUp).toBe(true);
    expect(promConfig).toContain(opsTargetPrefix + labelIfFlipped);
    expect(promConfig).not.toContain(
      opsTargetPrefix + labelIfFlipped.replace(`'${selectorTrueValue}'`, "'false'")
    );
  });

  it('adds a flap detector alongside HostOrServiceDown, scoped the same way -- see alert_rules_test.yml for the promtool proof that it catches a flap HostOrServiceDown misses and ignores a single clean restart', () => {
    expect(rendered).toContain('alert: ServiceFlapping');
    expect(rendered).toContain('expr: changes(up{expected_up="true"}[15m]) > 4');
  });

  it('alerts when an expected_up="false" target answers anyway, the mirror gap HostOrServiceDown/ServiceFlapping leave -- see alert_rules_test.yml for the promtool proof it fires on both a crash loop and a clean start, and stays silent on a target that has never answered', () => {
    expect(rendered).toContain('alert: ExpectedDownTargetAnswering');
    expect(rendered).toContain('expr: max_over_time(up{expected_up="false"}[15m]) == 1');
    expect(rendered).toContain('for: 5m');
  });

  it('alerts on MySQL being unreadable, which no up-based rule can see -- see alert_rules_test.yml for the promtool proof that it fires while up stays 1', () => {
    expect(rendered).toContain('alert: MySQLUnreachable');
    // db1's job only, so the replica's exporter never raises an alert that names db1.
    expect(rendered).toContain('expr: mysql_up{job="mysqld"} == 0');
    // Deliberately not scoped by expected_up: the metric only exists at all
    // when the exporter is answering, so the target is up by construction.
    expect(rendered).not.toContain('mysql_up{expected_up="true"} == 0');
  });

  it('carries doc 14 §4’s named scale-out thresholds exactly', () => {
    expect(rendered).toContain('> 0.75');
    expect(rendered).toContain('for: 24h');
    expect(rendered).toContain('> 0.70');
    expect(rendered).toContain('threads_connected');
  });

  it('alerts on a failed public probe, excluding the mail job so it is not double-alerted with MailHostDown', () => {
    expect(rendered).toContain('alert: BlackboxProbeFailed');
    expect(rendered).toContain(
      'expr: probe_success{job!~"blackbox_mail|blackbox_object_storage"} == 0'
    );
  });

  it('probes the object storage endpoint through its own module, and pages on it at 15 minutes', () => {
    const rendered = renderPrometheusConfig(sites);
    const section = rendered.slice(rendered.indexOf('  - job_name: blackbox_object_storage'));
    expect(section).toContain("module: ['http_object_storage']");
    expect(section).toContain('- https://hel1.your-objectstorage.com');
    expect(section).toContain("labels: {host: edge1, expected_up: 'true'}");
    const alerts = renderAlertRules();
    expect(alerts).toContain('alert: ObjectStorageProbeFailed');
    expect(alerts).toContain(
      'expr: probe_success{job="blackbox_object_storage"} == 0\n        for: 15m'
    );
  });

  it('warns when an unmarked target has read down for 24 hours, and leaves expected_up="false" targets out', () => {
    const alerts = renderAlertRules();
    expect(alerts).toContain('alert: TargetDownUnmarked');
    expect(alerts).toContain('expr: up{expected_up!="false"} == 0\n        for: 24h');
  });

  it('warns when a public HTTPS certificate is within 14 days of expiry, before the probe itself fails', () => {
    expect(rendered).toContain('alert: TLSCertificateExpiringSoon');
    expect(rendered).toContain(
      'expr: probe_ssl_earliest_cert_expiry{job="blackbox_http"} - time() < 14*86400'
    );
  });

  it('warns when the mx1 mail certificate is within 14 days of expiry (MailCertificateExpiringSoon)', () => {
    expect(rendered).toContain('alert: MailCertificateExpiringSoon');
    expect(rendered).toContain(
      'expr: probe_ssl_earliest_cert_expiry{job="blackbox_mail"} - time() < 14*86400'
    );
  });

  it('alerts on a failed mail liveness probe, scoped to the mail job so the alertname names the path', () => {
    expect(rendered).toContain('alert: MailHostDown');
    expect(rendered).toContain('expr: probe_success{job="blackbox_mail"} == 0');
  });

  it('alerts on Caddy declining rate-limited requests from a non-bridge key for 30 minutes running -- see alert_rules_test.yml for the promtool proof that a scanner burst stays silent, that sustained declines fire, and of both exclusions', () => {
    expect(rendered).toContain('alert: RateLimitDeclinesSustained');
    // The retired name said "real clients" and fired on one decline.
    expect(rendered).not.toContain('RateLimitDecliningRealClients');
    // The `for:` is the whole change: without it one scanner burst, which
    // CrowdSec bans within minutes, fires the alert.
    expect(rendered).toContain(
      'expr: increase(caddy_rate_limit_declined_requests_total{key!~"172\\\\.(1[6-9]|2\\\\d|3[01])\\\\..*", key!=""}[10m]) > 0\n        for: 30m'
    );
    // Not scoped to zone -- posture.ts's rateLimit is 'enforcing', and the
    // expression must cover the general zones as well as the magic-link one.
    expect(rendered).not.toContain('members_magic_link_per_ip');
    // A warning that routes to the on-host mailbox only: no owner_action and
    // no page severity, so the off-host mailbox and the pager never see it.
    const block = rendered
      .split('      - alert: RateLimitDeclinesSustained')[1]
      .split('\n      - alert: ')[0];
    expect(block).toContain('severity: warning');
    expect(block).not.toContain('owner_action');
    expect(block).not.toContain('severity: page');
  });

  it('alerts when the edge lets requests through because its AppSec checker is down, reading the bouncer failure counter -- see alert_rules_test.yml for the promtool proof it fires above the rate and stays silent on a quiet five minutes', () => {
    expect(rendered).toContain('alert: AppSecFailingOpen');
    const block = rendered
      .split('      - alert: AppSecFailingOpen')[1]
      .split('\n      - alert: ')[0];
    // The rate and its hold are the whole rule: dropping the `for:` pages on a
    // CrowdSec restart, and a wider threshold misses a checker that is down.
    expect(block).toContain(
      'expr: increase(crowdsec_appsec_lapi_requests_failures_total[5m]) > 5\n        for: 10m'
    );
    // Owner-routed warning: the off-host mailbox, never the pager. The edge
    // is serving and its other protections still hold.
    expect(block).toContain('severity: warning');
    expect(block).toContain('owner_action: "true"');
    expect(block).not.toContain('severity: page');
  });

  it('alerts on Alertmanager failing to deliver an email notification -- see alert_rules_test.yml for the promtool proof it is scoped to the email integration', () => {
    expect(rendered).toContain('alert: AlertEmailDeliveryFailing');
    expect(rendered).toContain(
      'expr: increase(alertmanager_notifications_failed_total{integration="email"}[30m]) > 0'
    );
  });

  it('alerts on a stale per-tenant backup age, warning severity so it never pages -- see alert_rules_test.yml for the promtool proof one stale tenant fires while a fresh sibling stays silent', () => {
    expect(rendered).toContain('alert: TenantBackupAgeHigh');
    const start = rendered.indexOf('alert: TenantBackupAgeHigh');
    const end = rendered.indexOf('- alert:', start + 1);
    const block = rendered.slice(start, end === -1 ? undefined : end);
    expect(block).toContain('time() - backup_worker_last_success_timestamp_seconds > 129600');
    expect(block).toContain('severity: warning');
    expect(block).not.toContain('notify: on-host');
  });

  it("also fires TenantBackupAgeHigh when the whole metric family is absent -- exporter down or textfile deleted -- which no single tenant's staleness can represent, and carries no tenant label when it does -- see alert_rules_test.yml for the promtool proof", () => {
    const start = rendered.indexOf('alert: TenantBackupAgeHigh');
    const end = rendered.indexOf('- alert:', start + 1);
    const block = rendered.slice(start, end === -1 ? undefined : end);
    expect(block).toContain(
      'or label_replace(absent(backup_worker_last_success_timestamp_seconds), "scope", "family", "", "")'
    );
    expect(block).toContain('{{ if eq $labels.scope "family" }}');
  });

  it('also fires TenantBackupAgeHigh for a tenant set up for backup that has never had one -- see alert_rules_test.yml for the promtool proof beside a healthy tenant', () => {
    const start = rendered.indexOf('alert: TenantBackupAgeHigh');
    const end = rendered.indexOf('- alert:', start + 1);
    const block = rendered.slice(start, end === -1 ? undefined : end);
    expect(block).toContain(
      'or label_replace(backup_worker_tenant_configured unless on(tenant) backup_worker_last_success_timestamp_seconds, "scope", "never", "", "")'
    );
    expect(block).toContain('{{ else if eq $labels.scope "never" }}');
  });

  it('alerts when the release watcher has not polled for 24 hours, or its gauge is absent, as a warning that never pages -- see alert_rules_test.yml for the promtool proof', () => {
    const start = rendered.indexOf('- alert: ReleaseWatcherStale');
    expect(start).toBeGreaterThan(-1);
    const end = rendered.indexOf('- alert:', start + 1);
    const block = rendered.slice(start, end === -1 ? undefined : end);
    expect(block).toContain(
      'time() - ghost_release_watcher_last_success_timestamp_seconds > 86400'
    );
    expect(block).toContain('or absent(ghost_release_watcher_last_success_timestamp_seconds)');
    expect(block).toContain('for: 30m');
    expect(block).toContain('severity: warning');
    expect(block).not.toContain('notify: on-host');
    expect(block).not.toContain('severity: critical');
  });

  it('reads the newest-image gauge from the state/tenant-image branch of the same public host, with no expected_up label', () => {
    expect(TENANT_IMAGE_METRICS_PATH).toBe(
      '/branchLeft/ghost-platform/state/tenant-image/tenant-image.prom'
    );
    const start = renderPrometheusConfig(sites).indexOf('  - job_name: tenant_image');
    expect(start).toBeGreaterThan(-1);
    const job = renderPrometheusConfig(sites).slice(start, start + 260);
    expect(job).toContain(`metrics_path: ${TENANT_IMAGE_METRICS_PATH}`);
    expect(job).toContain('scrape_interval: 2m');
    expect(job).not.toContain('expected_up');
  });

  it('alerts on a slot behind the newest image for 48 hours, leaving out only the exempt stacks, and on any absent gauge', () => {
    expect(TENANT_IMAGE_EXEMPT_STACKS).toEqual(['blog']);
    const behind = rendered.slice(
      rendered.indexOf('- alert: TenantImageBehind'),
      rendered.indexOf('- alert: TenantImageMetricAbsent')
    );
    expect(behind).toContain('for: 48h');
    expect(behind).toContain('stack!~"blog"');
    expect(behind).toContain('unless on(digest) ghost_platform_tenant_image_info');
    expect(behind).toContain('and on() ghost_platform_tenant_image_info');
    expect(behind).toContain('severity: warning');
    expect(behind).not.toContain('notify');
    const absent = rendered.slice(rendered.indexOf('- alert: TenantImageMetricAbsent'));
    expect(absent).toContain(
      'absent(branchleft_slot_image_info) or absent(ghost_platform_tenant_image_info)'
    );
    expect(absent).toContain('for: 30m');
    expect(absent).toContain('severity: warning');
  });

  // The five rules that read db1's own dump and binlog shipping. promtool
  // proves their behaviour in alert_rules_test.yml; these pin the rendered
  // shape, so a threshold or a selector cannot move without a failing test.
  const ruleBlock = (name: string): string => {
    const start = rendered.indexOf(`- alert: ${name}`);
    expect(start).toBeGreaterThan(-1);
    const end = rendered.indexOf('- alert:', start + 1);
    return rendered.slice(start, end === -1 ? undefined : end);
  };
  const dbRules = [
    'DbNightlyDumpStale',
    'DbNightlyDumpFailed',
    'DbNightlyDumpMetricAbsent',
    'DbBinlogShipStale',
    'DbBinlogShipMetricAbsent',
  ];

  it("watches db1's own dump and binlog shipping inside the backup group, as warnings that never page", () => {
    const group = rendered.slice(
      rendered.indexOf('- name: backup'),
      rendered.indexOf('- name: probes')
    );
    for (const name of dbRules) {
      expect(group).toContain(`- alert: ${name}`);
      const block = ruleBlock(name);
      expect(block).toContain('severity: warning');
      expect(block).not.toContain('notify: on-host');
      expect(block).not.toContain('owner_action');
    }
  });

  it("selects every db1 backup series on the host label db1's node target carries", () => {
    const promConfig = renderPrometheusConfig(sites);
    expect(promConfig).toContain(`labels: {host: db1, expected_up: 'true'}`);
    for (const name of dbRules) {
      expect(ruleBlock(name)).toContain('{host="db1"}');
    }
  });

  it("alerts when db1's own dump is older than its schedule plus a margin, with no for: since the gauge is flat between nights", () => {
    const block = ruleBlock('DbNightlyDumpStale');
    expect(DB_DUMP_STALE_SECONDS).toBe(108000);
    expect(block).toContain(
      'time() - db_nightly_dump_last_success_timestamp_seconds{host="db1"} > 108000'
    );
    expect(block).not.toContain('for:');
    // The longest healthy gap is 24h35m (03:00 timer, 5m random delay, 30m
    // unit timeout); the threshold must clear it.
    expect(DB_DUMP_STALE_SECONDS).toBeGreaterThan(24 * 3600 + 35 * 60);
  });

  it('alerts on the first failed dump run, not only after the 30h margin', () => {
    const block = ruleBlock('DbNightlyDumpFailed');
    expect(block).toContain('expr: db_nightly_dump_last_run_success{host="db1"} == 0');
    expect(block).not.toContain('for:');
  });

  it('covers the series being absent for as long as the stale threshold, so a rule deployed before its script stays quiet', () => {
    const dump = ruleBlock('DbNightlyDumpMetricAbsent');
    expect(dump).toContain('absent(db_nightly_dump_last_success_timestamp_seconds{host="db1"})');
    expect(DB_DUMP_ABSENT_FOR).toBe(`${DB_DUMP_STALE_SECONDS / 3600}h`);
    expect(dump).toContain(`for: ${DB_DUMP_ABSENT_FOR}`);
    const binlog = ruleBlock('DbBinlogShipMetricAbsent');
    expect(binlog).toContain('absent(db_binlog_ship_last_success_timestamp_seconds{host="db1"})');
    expect(DB_BINLOG_ABSENT_FOR).toBe(`${DB_BINLOG_STALE_SECONDS / 3600}h`);
    expect(binlog).toContain(`for: ${DB_BINLOG_ABSENT_FOR}`);
  });

  it("alerts when db1's binlog shipping is older than its 15 minute timer plus a margin", () => {
    const block = ruleBlock('DbBinlogShipStale');
    expect(DB_BINLOG_STALE_SECONDS).toBe(3600);
    expect(block).toContain(
      'time() - db_binlog_ship_last_success_timestamp_seconds{host="db1"} > 3600'
    );
    expect(block).not.toContain('for:');
    // One healthy gap is the 15m period plus the 10m unit timeout.
    expect(DB_BINLOG_STALE_SECONDS).toBeGreaterThan(25 * 60);
  });

  it("watches the control plane's own backup from ops1 as two warnings that never page", () => {
    for (const name of ['ControlPlaneBackupStale', 'ControlPlaneBackupRunFailed']) {
      const block = ruleBlock(name);
      expect(block).toContain('severity: warning');
      expect(block).toContain('{host="ops1"');
      expect(block).not.toContain('for:');
      expect(block).not.toContain('notify: on-host');
      expect(block).not.toContain('owner_action');
      expect(block).not.toContain('absent(');
    }
  });

  it('alerts when the control-plane backup is over 36 hours old, well inside the 10 days copy 1 keeps it', () => {
    const block = ruleBlock('ControlPlaneBackupStale');
    expect(CONTROL_PLANE_BACKUP_STALE_SECONDS).toBe(129600);
    expect(block).toContain(
      'time() - control_plane_backup_last_success_timestamp_seconds{host="ops1"} > 129600'
    );
    // The longest healthy gap is 26h05m (02:40 timer, 5m random delay, 2h unit timeout); the bound
    // must clear it, and must fire long before backup copy 1 expires its last object at 10 days.
    expect(CONTROL_PLANE_BACKUP_STALE_SECONDS).toBeGreaterThan(26 * 3600 + 5 * 60);
    expect(CONTROL_PLANE_BACKUP_STALE_SECONDS).toBeLessThan(5 * 24 * 3600);
  });

  it('alerts when the timer is on and no success has come in for the stale bound, and is silent while it is off', () => {
    const block = ruleBlock('ControlPlaneBackupNoRecentSuccess');
    expect(block).toContain('severity: warning');
    expect(block).not.toContain('for:');
    // The switch the role writes: 1 only while the timer is asked on, read over the same window.
    expect(block).toContain(
      'min_over_time(control_plane_backup_enabled{host="ops1"}[129600s]) == 1'
    );
    // No success in the window, or the newest one older than the bound ControlPlaneBackupStale uses.
    expect(block).toContain(
      'absent_over_time(control_plane_backup_last_success_timestamp_seconds{host="ops1"}[129600s])'
    );
    expect(block).toContain(
      'time() - control_plane_backup_last_success_timestamp_seconds{host="ops1"} > 129600'
    );
  });

  it('clears the failure only when a copy was shipped after it, never on a restore alone', () => {
    const block = ruleBlock('ControlPlaneBackupRunFailed');
    expect(block).toContain('control_plane_backup_last_failure_timestamp_seconds{host="ops1"}');
    expect(block).toContain('unless on(instance)');
    expect(block).toContain(
      'control_plane_backup_last_success_timestamp_seconds{host="ops1", stage="shipped_offsite"} > on(instance)'
    );
  });

  it('reports a refused sealed value as one warning that never pages, named by host and value', () => {
    const block = ruleBlock('SealedValueRefused');
    expect(block).toContain('expr: >-');
    expect(block).toContain('branchleft_sealed_value_refused == 1');
    // One rule for every host: no list of servers, and the host and value come from the labels.
    expect(block).not.toMatch(/host="/);
    expect(block).toContain('for: 5m');
    expect(block).toContain('severity: warning');
    expect(block).not.toContain('notify: on-host');
    expect(block).not.toContain('owner_action');
    expect(block).not.toContain('absent(');
    expect(block).toContain(
      'summary: "{{ $labels.host }} refused the sealed value {{ $labels.name }}."'
    );
    // The description names the state, the older value that may still be in use, that a green
    // delivery proves nothing, and the two steps the owner or an agent takes.
    expect(block).toContain('{{ $labels.state }}');
    expect(block).toContain('older value');
    expect(block).toContain('The delivery can be green all the same');
    expect(block).toContain('host-look check host-age-key');
    expect(block).toContain('seal the value again to that server');
  });

  it('watches the tenant database host binary-log pull from ops1 as two warnings that never page', () => {
    for (const name of ['BinlogPullGap', 'BinlogPullStale']) {
      const block = ruleBlock(name);
      expect(block).toContain('severity: warning');
      expect(block).toContain('{host="ops1"}');
      expect(block).not.toContain('notify: on-host');
      expect(block).not.toContain('owner_action');
      expect(block).not.toContain('absent(');
    }
  });

  it('fires the gap alert on a hole or an unshipped log held for two pull periods', () => {
    const block = ruleBlock('BinlogPullGap');
    expect(BINLOG_PULL_GAP_FOR).toBe('30m');
    expect(block).toContain(
      'binlog_pull_gap_logs{host="ops1"} > 0 or binlog_pull_unshipped_logs{host="ops1"} > 0'
    );
    expect(block).toContain('for: 30m');
  });

  it('calls the pull stale after three missed 15 minute runs, clear of one healthy gap', () => {
    const block = ruleBlock('BinlogPullStale');
    expect(BINLOG_PULL_STALE_SECONDS).toBe(3600);
    expect(block).toContain(
      'time() - binlog_pull_last_success_timestamp_seconds{host="ops1"} > 3600'
    );
    expect(block).not.toContain('for:');
    // One healthy gap is the 15m period plus the 10m unit timeout.
    expect(BINLOG_PULL_STALE_SECONDS).toBeGreaterThan(25 * 60);
  });

  it('keeps the existing worker-copy alert untouched beside them', () => {
    const block = ruleBlock('TenantBackupAgeHigh');
    expect(block).toContain('time() - backup_worker_last_success_timestamp_seconds > 129600');
    expect(block).not.toContain('db_nightly_dump');
  });
});

describe('the replica tunnel', () => {
  const rules = renderAlertRules();
  const promConfig = renderPrometheusConfig(sites);
  const group = rules.slice(
    rules.indexOf('- name: replica-tunnel'),
    rules.indexOf('- name: backup')
  );
  const exprs = [...group.matchAll(/expr: (?:>-\n)?([\s\S]*?)\n {8}for:/g)].map((m) => m[1]);

  it("scrapes db-t1's exporter on db1's private address, quiet until the tunnel is installed", () => {
    expect(MONITORED_REPLICA_HOST.address).toBe(HOST_IPS.db1);
    expect(MONITORED_REPLICA_HOST.expectedUp).toBe(false);
    expect(promConfig).toContain(
      `  - job_name: ${REPLICA_TUNNEL_JOB}\n    static_configs:\n` +
        `      - targets: ['${HOST_IPS.db1}:${REPLICA_TUNNEL_METRICS_PORT}']\n` +
        "        labels: {host: db-t1, expected_up: 'false'}"
    );
  });

  it("scrapes the port db1's tunnel unit actually forwards, read from the unit itself", () => {
    const unit = readFileSync(
      join(__dirname, '..', 'provision', 'branchleft-db-tunnel.service'),
      'utf8'
    );
    const forward = unit.match(/-L \$\{DB_TUNNEL_SOURCE_ADDRESS\}:(\d+):127\.0\.0\.1:\d+/);
    expect(forward).not.toBeNull();
    expect(Number(forward![1])).toBe(REPLICA_TUNNEL_METRICS_PORT);
  });

  it('names five rules, each selecting only the replica job and only once it is expected up', () => {
    expect([...group.matchAll(/- alert: (\w+)/g)].map((m) => m[1])).toEqual([
      'ReplicaTunnelDown',
      'ReplicaNotReplicating',
      'ReplicaLagHigh',
      'ReplicaStatusMissing',
      'ReplicaTunnelPastDeadline',
    ]);
    expect(exprs).toHaveLength(5);
    for (const expr of exprs) {
      const selectors = [...expr.matchAll(/\{([^}]*)\}/g)].map((m) => m[1]);
      expect(selectors.length).toBeGreaterThan(0);
      for (const selector of selectors) {
        expect(selector).toBe(`job="${REPLICA_TUNNEL_JOB}", expected_up="true"`);
      }
    }
  });

  it('renders the deadline as epoch seconds into the past-deadline rule', () => {
    expect(replicaDeadlineEpoch('2026-11-01T00:00:00Z')).toBe(1793491200);
    expect(renderAlertRulesWithDeadline('2030-01-01T00:00:00Z')).toContain(
      'and on() (vector(time()) > 1893456000)'
    );
    expect(rules).toContain(`vector(time()) > ${replicaDeadlineEpoch(REPLICA_TUNNEL_DEADLINE)}`);
  });

  it.each([
    ['absent', undefined],
    ['null', null],
    ['empty', ''],
    ['a number', 1793491200],
    ['a date without a zone', '2026-11-01T00:00:00'],
    ['an offset instead of Z', '2026-11-01T00:00:00+01:00'],
    ['a date only', '2026-11-01'],
    ['an impossible date', '2026-02-31T00:00:00Z'],
    ['text', 'soon'],
  ])('refuses to render when the deadline is %s', (_label, value) => {
    expect(() => renderAlertRulesWithDeadline(value)).toThrow(/REPLICA_TUNNEL_DEADLINE/);
  });

  it('keeps db1-named MySQL rules off the replica job', () => {
    expect(rules).toContain(
      'expr: mysql_global_status_threads_connected{job="mysqld"} / mysql_global_variables_max_connections{job="mysqld"} > 0.70'
    );
    expect(rules).not.toMatch(/expr: mysql_up == 0/);
  });

  it('lets a tunnel outage stand in for the generic down alerts on the same target', () => {
    const template = renderAlertmanagerTemplate();
    expect(template).toContain(
      '      - alertname = "ReplicaTunnelDown"\n    target_matchers:\n' +
        '      - alertname =~ "^(HostOrServiceDown|ServiceFlapping)$"\n' +
        "    equal: ['instance']"
    );
  });
});

describe('the mail-delivery alert rules', () => {
  const rendered = renderAlertRules();

  it('measures failures as a ratio, never as a raw count', () => {
    // A raw-count threshold fires on volume: it pages on a busy healthy day
    // and stays silent through a quiet poisoned one, which is the opposite of
    // what a reputation signal has to do.
    expect(rendered).toContain('alert: MailDeliveryFailureRatioHigh');
    expect(rendered).toContain('/ sum(increase(delivery_completed[6h])) > 0.10');
  });

  it('defaults both failure counters to zero, because an unfired counter is absent rather than zero -- see alert_rules_test.yml for the promtool proof that it fires with only one of the two present', () => {
    expect(rendered).toContain('(sum(increase(delivery_dsn_perm_fail[6h])) or vector(0))');
    expect(rendered).toContain('(sum(increase(delivery_rcpt_to_rejected[6h])) or vector(0))');
  });

  it('watches for its own denominator disappearing, since a rule with no input reads exactly like a healthy mail host', () => {
    expect(rendered).toContain('alert: MailDeliveryMetricsMissing');
    expect(rendered).toContain(
      'expr: absent(delivery_completed) and on() (up{job="stalwart"} == 1)'
    );
  });

  it('carries a volume ceiling alongside the ratio, which is the only one of the two that moves inside the hour', () => {
    expect(rendered).toContain('alert: MailDeliveryVolumeSpike');
    expect(rendered).toContain('expr: sum(increase(delivery_completed[1h])) > 200');
  });
});

describe('the SNDS complaint-rate alert rules', () => {
  const rendered = renderAlertRules();

  it('gates the complaint-rate alert on a volume floor, with a fallback that fires if the floor metric is not being published at all', () => {
    expect(rendered).toContain('alert: SNDSComplaintRateHigh');
    expect(rendered).toContain('(snds_complaint_rate > 0.001 and snds_message_volume > 50)');
    // Matched per IP (`unless on(ip)`), not a blanket `on()` -- a global match
    // would let one IP's real, present volume satisfy the floor for a
    // different IP that has none. See alert_rules_test.yml's two-IP case for
    // the promtool proof.
    expect(rendered).toContain('(snds_complaint_rate > 0.001 unless on(ip) snds_message_volume)');
  });

  it("alerts on Microsoft's own red filter-result status, independent of the computed complaint rate", () => {
    expect(rendered).toContain('alert: SNDSReputationRed');
    expect(rendered).toContain('expr: snds_reputation_status{status="red"} == 1');
  });

  it('watches its own collector for staleness, since an absent or stuck gauge reads exactly like a clean reputation -- see alert_rules_test.yml for the promtool proof of both the stale and the never-succeeded case', () => {
    expect(rendered).toContain('alert: SNDSCollectorStale');
    expect(rendered).toContain('time() - snds_collector_last_success_timestamp_seconds > 129600');
    expect(rendered).toContain('or absent(snds_collector_last_success_timestamp_seconds)');
  });

  it('reads collector failure off a gauge every run rewrites, so a break is visible within the hour rather than after the 36h staleness window -- see alert_rules_test.yml for the promtool proof that it rides out one transient failure', () => {
    expect(rendered).toContain('alert: SNDSCollectorFailing');
    expect(rendered).toContain('expr: snds_collector_last_run_success == 0');
    // Without the duration a single failed 6h run pages; the promtool case
    // at 30m is what proves the duration is load-bearing rather than decorative.
    expect(rendered).toContain('for: 1h');
  });

  it('alerts on the collector not running at all, separately from it running and failing -- the one case where last_run_success is frozen at whatever the last good run wrote', () => {
    expect(rendered).toContain('alert: SNDSCollectorNotRunning');
    expect(rendered).toContain('time() - snds_collector_last_attempt_timestamp_seconds > 43200');
  });

  it("warns before the automated-access link's 30-day expiry rather than after it, which is the only alert in this group that fires ahead of an outage", () => {
    expect(rendered).toContain('alert: SNDSAccessLinkExpiringSoon');
    expect(rendered).toContain('time() - snds_access_link_first_seen_timestamp_seconds > 2160000');
  });

  it('annotates every SNDS alert with the daily-snapshot caveat, since this data is never live', () => {
    for (const alertname of ['SNDSComplaintRateHigh', 'SNDSReputationRed']) {
      const start = rendered.indexOf(`alert: ${alertname}`);
      const end = rendered.indexOf('- alert:', start + 1);
      const block = rendered.slice(start, end === -1 ? undefined : end);
      expect(block.toLowerCase()).toMatch(/daily|yesterday/);
    }
  });
});

describe('the notify="on-host" label', () => {
  // Exact set, both directions: a missing label sends expected or
  // deferral-time mail off-host; a stray one strands an alert whose whole
  // point is reaching someone when mx1 cannot (MailHostDown) on mx1.
  it('is carried by every SNDS rule and both deferral rules, and nothing else', () => {
    const onHost = renderAlertRules()
      .split('- alert: ')
      .slice(1)
      .filter((rule) => /\n\s+notify: on-host(\n|$)/.test(rule.split(/\n\s+annotations:/)[0]))
      .map((rule) => rule.split('\n')[0]);
    expect(onHost).toEqual([
      'MailDeliveryDeferred',
      'MailDelayNotified',
      'SNDSComplaintRateHigh',
      'SNDSReputationRed',
      'SNDSCollectorStale',
      'SNDSCollectorFailing',
      'SNDSCollectorNotRunning',
      'SNDSLinkAgeUnmeasurable',
      'SNDSAccessLinkExpiringSoon',
    ]);
  });
});

describe('HostCPUSaturated', () => {
  // Scope: no job or host filter, so it covers every instance node_exporter
  // scrapes, the same as HostMemoryPressure. Warning, never page: a sustained
  // CPU ceiling is a sizing signal, not an outage.
  it('watches busy and stolen CPU on every host, warning severity, for 30 minutes', () => {
    const rule = renderAlertRules()
      .split('- alert: ')
      .find((r) => r.startsWith('HostCPUSaturated'));
    expect(rule).toBeDefined();
    expect(rule).toContain('node_cpu_seconds_total{mode="idle"}');
    expect(rule).toContain('node_cpu_seconds_total{mode="steal"}');
    expect(rule).toContain('for: 30m');
    expect(rule).toContain('severity: warning');
    expect(rule).not.toMatch(/\bjob=|\bhost=/);
  });
});

describe('the owner_action="true" label', () => {
  // Exact set, both directions: a missing label leaves an owner-only chore in
  // a mailbox the owner does not read; a stray one sends routine mail off-host.
  it('is carried by the rules whose fix needs the owner, and nothing else', () => {
    const labelled = renderAlertRules()
      .split('- alert: ')
      .slice(1)
      .filter((rule) => /\n\s+owner_action: "true"(\n|$)/.test(rule.split(/\n\s+annotations:/)[0]))
      .map((rule) => rule.split('\n')[0]);
    expect(labelled).toEqual([
      'EdgeBanUnowned',
      'AppSecFailingOpen',
      'HostMemoryPressure',
      'HostCPUSaturated',
      'HostDiskSpaceLow',
      'MySQLConnectionsHigh',
      'ScannerNotConfigured',
      'ScannerUploadsRefused',
      'TLSCertificateExpiringSoon',
      'MailCertificateExpiringSoon',
      'NtfyPagerDisabled',
      'SNDSAccessLinkExpiringSoon',
    ]);
  });

  it('is never set on a critical rule, which the route excludes', () => {
    const critical = renderAlertRules()
      .split('- alert: ')
      .slice(1)
      .filter((rule) => rule.split(/\n\s+annotations:/)[0].includes('owner_action'))
      .filter((rule) => rule.split(/\n\s+annotations:/)[0].includes('severity: critical'));
    expect(critical).toEqual([]);
  });

  it('routes it to the off-host receiver with continue, ahead of the on-host and warning routes', () => {
    const routeSection = renderAlertmanagerTemplate().split('receivers:')[0];
    const route = routeSection
      .split('    - matchers:')
      .find((r) => r.includes('owner_action = "true"'));
    expect(route).toContain('severity != "critical"');
    expect(route).toContain('receiver: email\n');
    expect(route).toContain('continue: true');
    const at = routeSection.indexOf('owner_action = "true"');
    expect(at).toBeGreaterThan(routeSection.indexOf('notify != "on-host"'));
    expect(at).toBeLessThan(routeSection.indexOf('notify = "on-host"'));
    expect(at).toBeLessThan(routeSection.indexOf('severity = "warning"'));
  });
});

describe('the Alertmanager template', () => {
  const rendered = renderAlertmanagerTemplate();

  it('routes through mx1 over STARTTLS, matching the pattern the rest of the platform uses', () => {
    expect(rendered).toContain("smtp_smarthost: 'mx1.branchleft.co.uk:587'");
    expect(rendered).toContain('smtp_require_tls: true');
  });

  it('carries placeholder tokens rather than a literal credential', () => {
    expect(rendered).toContain('__SMTP_USERNAME__');
    expect(rendered).toContain('__SMTP_PASSWORD__');
    expect(rendered).toContain('__HEALTHCHECKS_PING_URL__');
    expect(rendered).toContain('__ALERT_RECIPIENT_EMAIL__');
    expect(rendered).toContain('__MAILHOST_PING_URL__');
  });

  it('routes the Watchdog alert to the heartbeat receiver and nothing else there', () => {
    const routeSection = rendered.split('receivers:')[0];
    expect(routeSection).toContain('alertname = "Watchdog"');
    expect(routeSection).toContain('receiver: heartbeat');
  });

  it('pings a receiver that is not mx1 -- the whole point of the switch (doc 14 §9.2)', () => {
    expect(rendered).toContain('name: heartbeat');
    expect(rendered).toContain('webhook_configs');
  });

  it('routes MailHostDown and AlertEmailDeliveryFailing to the mx1-independent receiver in addition to email, not instead of it', () => {
    // See render.test.comments.md, block 6.
    const routeSection = rendered.split('receivers:')[0];
    const matcherLine = 'alertname =~ "^(MailHostDown|AlertEmailDeliveryFailing)$"';
    const matches = routeSection.split(matcherLine).length - 1;
    expect(matches).toBe(2);
    expect(routeSection).toContain('receiver: mailhost-deadman');
    expect(routeSection).toContain('continue: true');
    // The mailhost-deadman sibling comes first: continue: true has to sit
    // on it for the second (email) sibling to ever be reached.
    expect(routeSection.indexOf('receiver: mailhost-deadman')).toBeLessThan(
      routeSection.lastIndexOf('receiver: email')
    );
  });

  it('gives the mailhost-deadman route its own short timings, so a relapse soon after a recovery sends /fail again', () => {
    // Without its own timings the route inherits the root's 1h group and 24h repeat:
    // a second outage inside a day would not re-send the failure ping.
    const routeSection = rendered.split('receivers:')[0];
    const deadmanRoute = routeSection
      .slice(routeSection.indexOf('receiver: mailhost-deadman'))
      .split('- matchers:')[0];
    expect(deadmanRoute).toContain('group_wait: 0s');
    expect(deadmanRoute).toContain('group_interval: 1m');
    expect(deadmanRoute).toContain('repeat_interval: 1m');
  });

  it('keeps notify="on-host" alerts on mx1: a local recipient, and no continue into the off-host root receiver', () => {
    // CI's `amtool config routes test` step proves the walk itself; this pins
    // the two properties that make the receiver it lands on local.
    const routeSection = rendered.split('receivers:')[0];
    const onHostRoute = routeSection.slice(routeSection.indexOf('notify = "on-host"'));
    expect(onHostRoute.split('- matchers:')[0]).not.toContain('continue');
    const receiver = rendered.slice(rendered.indexOf('name: email-on-host'));
    const recipient = /to: '([^']+)'/.exec(receiver)?.[1];
    expect(recipient).toMatch(/@branchleft\.co\.uk$/);
  });

  it('keeps off-host email rare: slow repeats, no resolved notices, warnings kept on mx1', () => {
    const routeSection = rendered.split('receivers:')[0];
    expect(routeSection).toContain('group_interval: 1h');
    expect(routeSection).toContain('repeat_interval: 24h');
    expect(routeSection).not.toMatch(/repeat_interval: 3h/);
    const emailReceiver = rendered.slice(
      rendered.indexOf('  - name: email\n'),
      rendered.indexOf('  - name: email-on-host')
    );
    expect(emailReceiver).toContain('send_resolved: false');
    expect(emailReceiver).not.toContain('send_resolved: true');
    const warningRoute = routeSection.slice(routeSection.indexOf('severity = "warning"'));
    expect(warningRoute.split('- matchers:')[0]).toContain('receiver: email-on-host');
  });

  it('emails every ordinary critical alert to the owner-read mailbox as well as the off-host one', () => {
    const routeSection = rendered.split('receivers:')[0];
    const criticalRoutes = routeSection
      .split('    - matchers:')
      .filter((r) => r.includes('severity = "critical"'));
    const emailRoute = criticalRoutes.find((r) => r.includes('receiver: email\n'));
    const onHostRoute = criticalRoutes.find((r) => r.includes('receiver: email-on-host'));
    expect(emailRoute).toContain('continue: true');
    expect(onHostRoute).toContain('notify != "on-host"');
    expect(onHostRoute).toContain('alertname !~ "^(MailHostDown|AlertEmailDeliveryFailing)$"');
  });

  it('sends a body with no link: neither Alertmanager nor Prometheus has a reachable URL', () => {
    const body = renderAlertmanagerEmailTemplate();
    expect(body).not.toMatch(/https?:|href|ExternalURL|GeneratorURL/);
    expect(rendered).toContain("- '/etc/alertmanager/templates/*.gotmpl'");
    const html = `html: '{{ template "branchleft.email.html" . }}'`;
    expect(rendered.split(html).length - 1).toBe(2);
  });

  it('inhibits alerts whose cause is already firing', () => {
    const section = rendered.slice(
      rendered.indexOf('inhibit_rules:'),
      rendered.indexOf('receivers:')
    );
    expect(section).toContain('alertname = "HostOrServiceDown"');
    expect(section).toContain('alertname = "ServiceFlapping"');
    expect(section).toContain('alertname = "MySQLUnreachable"');
    expect(section).toContain('alertname = "MailHostDown"');
    expect(section).toContain('alertname = "ReplicaTunnelDown"');
    const rules = section.split('  - source_matchers:').slice(1);
    expect(rules).toHaveLength(4);
    expect(rules[0]).toContain("equal: ['instance']");
    expect(rules[1]).toContain("equal: ['instance']");
    expect(rules[2]).toContain("equal: ['instance']");
    expect(rules[3]).not.toContain('equal:');
  });

  it('does not send a resolved notification to the mailhost-deadman receiver', () => {
    // The URL is the Healthchecks.io check's /fail endpoint -- there is no
    // "/fail but resolved" semantic on the receiving end, so a resolved
    // notification here would just hit /fail again.
    const receiverSection = rendered.slice(rendered.indexOf('name: mailhost-deadman'));
    expect(receiverSection).toContain("url: '__MAILHOST_PING_URL__'");
    expect(receiverSection).toContain('send_resolved: false');
  });
});

describe('the demo wildcard TLS probe hand-off', () => {
  it('names the file the host renders into the Prometheus scrape config', () => {
    const rendered = renderPrometheusConfig(sites);
    expect(rendered).toContain('scrape_config_files:\n  - /etc/prometheus/demo_tls_probe.yml');
    // The probe is not a static target: its name never appears in the committed config.
    expect(rendered).not.toContain('blackbox_demo_tls');
  });
});

describe('the edge ban classifier toggle', () => {
  const defaultsPath = join(
    __dirname,
    '..',
    '..',
    'ansible',
    'roles',
    'edge_ban_owner',
    'defaults',
    'main.yml'
  );

  it('equals edge_ban_owner_enabled in the role defaults', () => {
    const found = /^edge_ban_owner_enabled:[ \t]*(true|false)[ \t]*(?:#.*)?$/m.exec(
      readFileSync(defaultsPath, 'utf8')
    );
    expect(
      found,
      'ansible/roles/edge_ban_owner/defaults/main.yml must set edge_ban_owner_enabled to true or false'
    ).not.toBeNull();
    expect(
      EDGE_BAN_OWNER_ENABLED,
      'EDGE_BAN_OWNER_ENABLED in hetzner/monitoring/render.ts must equal ' +
        `edge_ban_owner_enabled in ansible/roles/edge_ban_owner/defaults/main.yml (${found?.[1]})`
    ).toBe(found?.[1] === 'true');
  });

  it('is the mode the committed template is rendered in', () => {
    expect(renderAlertmanagerTemplate()).toBe(
      renderAlertmanagerTemplate(PAGE_REGISTER, EDGE_BAN_OWNER_ENABLED)
    );
  });

  it('changes the template: the discard route and receiver exist only while the classifier is off', () => {
    expect(renderAlertmanagerTemplate(PAGE_REGISTER, false)).toContain('receiver: discard');
    expect(renderAlertmanagerTemplate(PAGE_REGISTER, true)).not.toContain('discard');
  });
});

describe('the picture check toggle', () => {
  const ansible = join(__dirname, '..', '..', 'ansible');
  const setting = /^\s*storage_gateway_picture_check:[ \t]*(\S+)/gm;
  const settingsIn = (...path: string[]): string[] =>
    [...readFileSync(join(ansible, ...path), 'utf8').matchAll(setting)].map((match) => match[1]);
  const noReading = 'or absent(branchleft_storage_gateway_picture_check{';

  it('equals the switch in the gateway role defaults, which no micros1 file overrides', () => {
    expect(settingsIn('roles', 'storage_gateway', 'defaults', 'main.yml')).toEqual([
      String(PICTURE_CHECK_ENABLED),
    ]);
    expect(settingsIn('owner_vars', 'micros1.yml')).toEqual([]);
    expect(settingsIn('trust', 'micros1.yml')).toEqual([]);
    expect(settingsIn('playbooks', 'micros1.yml')).toEqual([]);
  });

  it('counts a missing reading as off in both scanner rules only while the check is off', () => {
    const rules = (enabled: boolean): string =>
      renderAlertRulesWithDeadline(REPLICA_TUNNEL_DEADLINE, enabled);
    expect(rules(false).split(noReading)).toHaveLength(3);
    expect(rules(true)).not.toContain(noReading);
  });
});

describe('the committed stack directory', () => {
  it('is what this renderer produces from the registry', async () => {
    await expect(renderPrometheusConfig(sites)).toMatchFileSnapshot(
      './stack/prometheus/prometheus.yml'
    );
    await expect(renderPrometheusConfig(sites, { demo1Scrape: true })).toMatchFileSnapshot(
      './stack/prometheus/prometheus.demo1.yml'
    );
    await expect(renderAlertRules()).toMatchFileSnapshot('./stack/prometheus/alerts.yml');
    await expect(renderAlertmanagerEmailTemplate()).toMatchFileSnapshot(
      './stack/alertmanager/email.gotmpl'
    );
    await expect(renderAlertmanagerTemplate()).toMatchFileSnapshot(
      './stack/alertmanager/alertmanager.yml.tmpl'
    );
  });
});

describe('the tenant hosts', () => {
  // micros1 is held at expectedUp false until its exporter is seen read through
  // the tunnel; its flip is one reviewed change (RUNBOOK-monitoring.md).
  const tenantHosts = [
    { name: 'db-t1', address: TENANTS_HOST_IPS.dbT1, expectedUp: true },
    { name: 'app-t1', address: TENANTS_HOST_IPS.appT1, expectedUp: true },
    { name: 'edge-t', address: TENANTS_HOST_IPS.edgeT, expectedUp: true },
    { name: 'micros1', address: TENANTS_HOST_IPS.micros1, expectedUp: false },
  ];
  const promConfig = renderPrometheusConfig(sites);
  const rules = renderAlertRules();
  // The memory cases are their own file (a 24h `for` needs a coarser evaluation
  // interval), so a host's cases are read across both.
  const promtoolCases = [
    'alert_rules_test.yml',
    'alert_rules_memory_test.yml',
    'alert_rules_secret_pager_test.yml',
  ]
    .map((file) => readFileSync(join(__dirname, file), 'utf8'))
    .join('\n');

  it("reads each one's node_exporter through edge1's tunnel, relabelled to its tenants-network address, at its expected-up state", () => {
    for (const { name, address, expectedUp } of tenantHosts) {
      const host = MONITORED_NODE_HOSTS.find((candidate) => candidate.name === name);
      expect(host?.address, `${name} address`).toBe(address);
      expect(host?.expectedUp, `${name} expectedUp`).toBe(expectedUp);
      // edge1 cannot reach the tenants network, so the tunnel's local port stands in for a direct row.
      expect(promConfig).not.toContain(`targets: ['${address}:${NODE_EXPORTER_PORT}']`);
      expect(promConfig).toContain(`labels: {host: ${name}, expected_up: '${expectedUp}'}`);
      expect(promConfig).toContain(`replacement: '${address}:${NODE_EXPORTER_PORT}'`);
    }
  });

  it('lists the three enrolled tenant hosts as expected up, and micros1 held at false until its exporter is seen', () => {
    // Each host's expected-up flip is one reviewed change, made once its tunnel
    // row is live (RUNBOOK-monitoring.md); this holds the four rows together.
    expect(
      MONITORED_NODE_HOSTS.filter((host) => tenantHosts.some((t) => t.name === host.name)).map(
        (host) => host.expectedUp
      )
    ).toEqual([true, true, true, false]);
  });

  it('evaluates the disk and memory rules for every host, because neither rule selects on a host or on expected_up', () => {
    for (const alert of ['HostDiskSpaceLow', 'HostMemoryPressure']) {
      const start = rules.indexOf(`- alert: ${alert}`);
      expect(start, alert).toBeGreaterThan(-1);
      const rule = rules.slice(start, rules.indexOf('labels:', start));
      expect(rule, `${alert} expr`).not.toMatch(/host\s*=|expected_up|job\s*=|instance\s*=/);
    }
  });

  it("holds a promtool case for each host's disk, memory and host-down alert", () => {
    for (const { name, address } of tenantHosts) {
      const instance = `instance="${address}:${NODE_EXPORTER_PORT}", host="${name}"`;
      for (const metric of [
        'node_filesystem_avail_bytes',
        'node_filesystem_size_bytes',
        'node_memory_MemAvailable_bytes',
        'node_memory_MemTotal_bytes',
        'up',
      ]) {
        expect(promtoolCases, `${name} ${metric}`).toContain(`${metric}{job="node", ${instance}`);
      }
      expect(
        new RegExp(`alertname="HostDiskSpaceLow"[^\\n]*${instance.replace(/[.]/g, '\\.')}`).test(
          promtoolCases
        ),
        `${name} disk alert`
      ).toBe(true);
      expect(
        new RegExp(`alertname="HostMemoryPressure"[^\\n]*${instance.replace(/[.]/g, '\\.')}`).test(
          promtoolCases
        ),
        `${name} memory alert`
      ).toBe(true);
      expect(
        new RegExp(`alertname="HostOrServiceDown"[^\\n]*${instance.replace(/[.]/g, '\\.')}`).test(
          promtoolCases
        ),
        `${name} host-down alert`
      ).toBe(true);
    }
  });

  it('opens no metrics port in any firewall rule the hosts can be given', () => {
    const metricsPorts = [
      NODE_EXPORTER_PORT,
      MYSQLD_EXPORTER_PORT,
      REPLICA_TUNNEL_METRICS_PORT,
      CADVISOR_PORT,
      BLACKBOX_EXPORTER_PORT,
      ALERTMANAGER_PORT,
      PROMETHEUS_PORT,
      CADDY_METRICS_PORT,
      CROWDSEC_METRICS_PORT,
      WEBSITE_METRICS_PORT,
    ];
    // A rule's port is one number or a range ('9100-9200'); both are read.
    const covers = (rulePort: string, port: number): boolean => {
      const [low, high = low] = rulePort.split('-').map(Number);
      return port >= low! && port <= high!;
    };
    for (const [name, ruleSet] of [
      ['EDGE_RULES', EDGE_RULES],
      ['INTERNAL_RULES', INTERNAL_RULES],
    ] as const) {
      const opened = ruleSet
        .filter((rule) => rule.port !== undefined)
        .flatMap((rule) =>
          metricsPorts.filter((port) => covers(String(rule.port), port)).map((port) => `${port}`)
        );
      expect(opened, name).toEqual([]);
    }
  });
});

describe('demo1, scraped over its public address with a verified client certificate', () => {
  const demo1 = MONITORED_NODE_HOSTS.find((host) => host.name === 'demo1');
  // The rendering that names demo1's files. The default one names none (see the
  // describe below), so every assertion about the scrape reads this one.
  const promConfig = renderPrometheusConfig(sites, { demo1Scrape: true });
  const rules = renderAlertRules();
  const compose = readFileSync(join(__dirname, 'stack', 'compose.yml'), 'utf8');
  const promtoolCases = [
    'alert_rules_test.yml',
    'alert_rules_memory_test.yml',
    'alert_rules_secret_pager_test.yml',
  ]
    .map((file) => readFileSync(join(__dirname, file), 'utf8'))
    .join('\n');

  it('is the last node target, on its public address, expected down until its exporter is read back answering', () => {
    expect(MONITORED_NODE_HOSTS.at(-1)?.name).toBe('demo1');
    expect(demo1?.address).toBe(DEMO1_PUBLIC_IPV4);
    expect(demo1?.expectedUp).toBe(false);
    expect(promConfig).toContain(
      `targets: ['${DEMO1_PUBLIC_IPV4}:${NODE_EXPORTER_PORT}']\n        labels: {host: demo1, expected_up: 'false', __scheme__: https}`
    );
  });

  it("holds demo1's address equal to the one the jump destinations already carry, so two homes cannot drift apart unseen", () => {
    const ownerVars = readFileSync(
      join(__dirname, '..', '..', 'ansible', 'owner_vars', 'edge1.yml'),
      'utf8'
    );
    expect(ownerVars).toContain(`  - '${DEMO1_PUBLIC_IPV4}'\n`);
  });

  it('is the only node target scraped over https; every private-network target stays plain', () => {
    const nodeJob = promConfig.slice(promConfig.indexOf('  - job_name: node\n'));
    const nodeSection = nodeJob.slice(0, nodeJob.indexOf('  - job_name: mysqld'));
    expect(nodeSection.match(/__scheme__/g)).toHaveLength(1);
    expect(
      MONITORED_NODE_HOSTS.filter((host) => host.publicTls === true).map((h) => h.name)
    ).toEqual(['demo1']);
  });

  it('verifies the exporter against the monitoring CA and presents a client certificate, all by file path', () => {
    expect(promConfig).toContain(
      [
        '    tls_config:',
        `      ca_file: ${DEMO1_METRICS_TLS_DIR}/ca.crt`,
        `      cert_file: ${DEMO1_METRICS_TLS_DIR}/client.crt`,
        `      key_file: ${DEMO1_METRICS_TLS_DIR}/client.key`,
        `      server_name: ${DEMO1_METRICS_SERVER_NAME}`,
      ].join('\n')
    );
    // Verification must never be switched off for the public scrape.
    expect(promConfig).not.toMatch(/insecure_skip_verify:\s*true/);
  });

  it('carries no key material, only the paths that name it', () => {
    expect(promConfig).not.toMatch(/BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)/);
    expect(promConfig).not.toMatch(/\n\s+(cert|key|ca):\s/);
  });

  it('mounts the certificate directory read-only from a host path the repository does not ship', () => {
    expect(compose).toContain(`- /etc/branchleft/demo1-metrics-tls:${DEMO1_METRICS_TLS_DIR}:ro`);
  });

  it('evaluates the disk and memory rules for it with no change, because neither selects on host or expected_up', () => {
    for (const alert of ['HostDiskSpaceLow', 'HostMemoryPressure']) {
      const start = rules.indexOf(`- alert: ${alert}`);
      expect(start, alert).toBeGreaterThan(-1);
      expect(rules.slice(start, rules.indexOf('labels:', start)), alert).not.toMatch(
        /host\s*=|expected_up|job\s*=|instance\s*=/
      );
    }
  });

  it("holds a promtool case for demo1's disk, memory and host-down alert", () => {
    const instance = `instance="${DEMO1_PUBLIC_IPV4}:${NODE_EXPORTER_PORT}", host="demo1"`;
    for (const metric of [
      'node_filesystem_avail_bytes',
      'node_filesystem_size_bytes',
      'node_memory_MemAvailable_bytes',
      'node_memory_MemTotal_bytes',
      'up',
    ]) {
      expect(promtoolCases, metric).toContain(`${metric}{job="node", ${instance}`);
    }
    for (const alert of ['HostDiskSpaceLow', 'HostMemoryPressure', 'HostOrServiceDown']) {
      expect(
        new RegExp(`alertname="${alert}"[^\\n]*${instance.replace(/[.]/g, '\\.')}`).test(
          promtoolCases
        ),
        alert
      ).toBe(true);
    }
  });
});

describe("the config Prometheus loads before the owner has supplied demo1's certificate", () => {
  // edge1 reads every file a tls_config names when Prometheus loads its configuration, and the pin
  // (ca.crt) exists only once host_tls_identity_peer_cert is set. The default rendering must
  // therefore name none of demo1's files; the demo1 rendering is a second file the host takes
  // only when that value is set (ansible/roles/monitoring_stack).
  const withoutDemo1 = renderPrometheusConfig(sites);
  const withDemo1 = renderPrometheusConfig(sites, { demo1Scrape: true });

  it('names no TLS file, no https target and not demo1', () => {
    // mx1's own scrape keeps its `server_name`; no job names a file Prometheus must read.
    expect(withoutDemo1).not.toMatch(/ca_file|cert_file|key_file/);
    expect(withoutDemo1).not.toContain(`server_name: ${DEMO1_METRICS_SERVER_NAME}`);
    expect(withoutDemo1).not.toContain(DEMO1_METRICS_TLS_DIR);
    expect(withoutDemo1).not.toContain(DEMO1_PUBLIC_IPV4);
    expect(withoutDemo1).not.toContain('__scheme__');
    expect(withoutDemo1).not.toContain('host: demo1');
  });

  it('is the demo1 rendering with the demo1 target, its job-level TLS settings and its banner taken out, and nothing else', () => {
    const stripped = withDemo1
      .replace(/ {6}- targets: \['[^']+'\]\n {8}labels: \{[^}]*__scheme__: https\}\n/, '')
      .replace(/ {4}tls_config:\n {6}ca_file:.*\n(?: {6}\S.*\n)+/, '')
      .replace(/^# This variant scrapes demo1\..*\n# host_tls_identity_peer_cert.*\n/m, '');
    expect(stripped).toBe(withoutDemo1);
  });

  it('keeps every other node target, the tenant tunnel rows included', () => {
    for (const name of ['edge1', 'app1', 'db1', 'ops1', 'db-t1', 'app-t1', 'edge-t', 'micros1']) {
      expect(withoutDemo1, name).toContain(`host: ${name},`);
    }
  });

  it('is the one the container mounts as prometheus.yml, and the demo1 rendering is not mounted under its own name', () => {
    const compose = readFileSync(join(__dirname, 'stack', 'compose.yml'), 'utf8');
    expect(compose).toContain('./prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro');
    expect(compose).not.toContain('prometheus.demo1.yml');
  });

  it('is the committed prometheus.yml, and the demo1 rendering is the committed prometheus.demo1.yml', () => {
    const dir = join(__dirname, 'stack', 'prometheus');
    expect(readFileSync(join(dir, 'prometheus.yml'), 'utf8')).toBe(withoutDemo1);
    expect(readFileSync(join(dir, 'prometheus.demo1.yml'), 'utf8')).toBe(withDemo1);
  });
});

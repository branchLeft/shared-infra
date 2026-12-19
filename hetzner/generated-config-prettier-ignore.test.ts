import { readFileSync } from 'node:fs';
import path from 'node:path';

import prettier from 'prettier';
import { describe, expect, it } from 'vitest';

/** See generated-config-prettier-ignore.test.comments.md, block 1. */
const REPO_ROOT = path.resolve(__dirname, '..');
const PRETTIERIGNORE = path.join(REPO_ROOT, '.prettierignore');
const PRE_COMMIT_CONFIG = path.join(REPO_ROOT, '.pre-commit-config.yaml');

const GENERATED_FILES = [
  'hetzner/monitoring/stack/prometheus/prometheus.yml',
  'hetzner/monitoring/stack/prometheus/prometheus.demo1.yml',
  'hetzner/monitoring/stack/prometheus/alerts.yml',
  'hetzner/monitoring/stack/alertmanager/alertmanager.yml.tmpl',
  'hetzner/edge/stack/caddy/Caddyfile',
  'hetzner/edge/stack/crowdsec/acquis.d/appsec.yaml',
  'hetzner/edge/stack/crowdsec/acquis.d/caddy.yaml',
  'hetzner/edge/validation/Caddyfile.enforcing',
  'hetzner/edge/validation/Caddyfile.authoring',
  'hetzner/edge/validation/Caddyfile.webhook',
  'hetzner/edge-t/stack/caddy/Caddyfile',
  'hetzner/edge-t/stack/crowdsec/acquis.d/appsec.yaml',
  'hetzner/edge-t/stack/crowdsec/acquis.d/caddy.yaml',
  'hetzner/edge/validation/Caddyfile.state-gateway',
  'hetzner/edge-t/stack/caddy/Caddyfile',
  'hetzner/edge-t/stack/crowdsec/acquis.d/appsec.yaml',
  'hetzner/edge-t/stack/crowdsec/acquis.d/caddy.yaml',
];

describe('generated config stays off Prettier and the pre-commit whitespace hooks', () => {
  it.each(GENERATED_FILES)('%s is ignored by .prettierignore', async (relPath) => {
    const info = await prettier.getFileInfo(path.join(REPO_ROOT, relPath), {
      ignorePath: [PRETTIERIGNORE],
    });
    expect(info.ignored).toBe(true);
  });

  // See generated-config-prettier-ignore.test.comments.md, block 2.
  it.each(GENERATED_FILES)('%s matches the generated-config-exclude anchor', (relPath) => {
    const config = readFileSync(PRE_COMMIT_CONFIG, 'utf8');
    const anchor = config.match(/exclude:\s*&generated-config-exclude\s+(\S.*)$/m);
    expect(anchor, '.pre-commit-config.yaml defines &generated-config-exclude').not.toBeNull();
    const pattern = new RegExp(anchor![1].trim());
    expect(pattern.test(relPath)).toBe(true);
  });

  it('both trailing-whitespace and end-of-file-fixer carry the exclusion', () => {
    const config = readFileSync(PRE_COMMIT_CONFIG, 'utf8');
    // One definition (`&generated-config-exclude`) plus one alias reference
    // (`*generated-config-exclude`) is the minimum for both hooks to be
    // covered; fewer means a hook lost its reference silently.
    const occurrences = config.match(/generated-config-exclude/g) ?? [];
    expect(occurrences.length).toBeGreaterThanOrEqual(2);
  });
});

import { describe, expect, it } from 'vitest';

import { hostRedirects, sites, staticSites } from '../../sites';
import type { EdgeSite } from '../../siteTypes';
import type { EdgePosture } from './posture';
import { renderCaddyfile } from './render';

// Why: the owner's ruling on workspace#6254 (2026-12-31): the old blog address
// redirects, path kept, to the new blog's sites address. The redirect is
// switched on only by the move, so until the new address is a site this edge
// serves, the live blog keeps answering exactly as it does now.

const ENFORCING: EdgePosture = {
  crowdsec: 'enforcing',
  rateLimit: 'enforcing',
  membersMagicLinkRateLimit: 'enforcing',
};

const OLD_BLOG = 'blog.branchleft.co.uk';
const NEW_BLOG = 'branchleft.sites.publicpress.co.uk';

const blog = sites.find((entry) => entry.name === 'blog') as EdgeSite;

/** The new blog, as the move will declare it: a site of its own, on its own upstream. */
const newBlog: EdgeSite = {
  ...blog,
  name: 'blog-move-target',
  hostnames: [NEW_BLOG],
  privateUpstream: { host: 'app2', port: 8199 },
};

/** The text of the top-level block whose address line is exactly `address`. */
function blockOf(rendered: string, address: string): string {
  const start = rendered.indexOf(`\n${address} {`);
  if (start < 0) {
    return '';
  }
  return rendered.slice(start, rendered.indexOf('\n}\n', start));
}

describe('the old blog address on the move', () => {
  it('is declared to redirect to the new blog address, in the registry', () => {
    expect(hostRedirects).toContainEqual({ from: OLD_BLOG, to: NEW_BLOG });
  });

  it('stays a served blog, unchanged, while the new address is not yet a site', () => {
    const rendered = renderCaddyfile(sites, hostRedirects, ENFORCING, staticSites);
    expect(rendered).not.toContain(`redir https://${NEW_BLOG}`);
    expect(blockOf(rendered, OLD_BLOG)).toContain('reverse_proxy');
  });

  it('becomes a permanent redirect that keeps the path once the new address is a site', () => {
    const rendered = renderCaddyfile(
      [...sites, newBlog],
      hostRedirects,
      ENFORCING,
      staticSites
    );
    const block = blockOf(rendered, OLD_BLOG);
    expect(block).toContain(`redir https://${NEW_BLOG}{uri} permanent`);
    expect(block).not.toContain('reverse_proxy');
  });
});

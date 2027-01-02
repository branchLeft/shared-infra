import { describe, expect, it } from 'vitest';

import { hostRedirects, sites, staticSites } from '../../sites/sites';
import type { HostRedirect } from '../../sites/siteTypes';
import type { EdgePosture } from './posture';
import { renderCaddyfile } from './render';

// Why: the owner's ruling on workspace#6254 (2026-12-31): the old blog address
// redirects, path kept, to the new blog's sites address, as a temporary redirect
// (the real address comes back later). The redirect is switched on only by the
// move, so until then the live blog keeps answering exactly as it does now. The
// target is served by edge-t, so switching on does not need it in `sites` here.

const ENFORCING: EdgePosture = {
  crowdsec: 'enforcing',
  rateLimit: 'enforcing',
  membersMagicLinkRateLimit: 'enforcing',
};

const OLD_BLOG = 'blog.branchleft.co.uk';
const NEW_BLOG = 'branchleft.sites.publicpress.co.uk';

/** The registry with the old blog address switched on, as the move will set it. */
const switchedOn: HostRedirect[] = hostRedirects.map((redirect) =>
  redirect.from === OLD_BLOG ? { ...redirect, switchedOn: true } : redirect
);

/** The text of the top-level block whose address line is exactly `address`. */
function blockOf(rendered: string, address: string): string {
  const start = rendered.indexOf(`\n${address} {`);
  if (start < 0) {
    return '';
  }
  return rendered.slice(start, rendered.indexOf('\n}\n', start));
}

describe('the old blog address on the move', () => {
  it('is declared in the registry as a temporary redirect to the new blog address, off', () => {
    expect(hostRedirects).toContainEqual({
      from: OLD_BLOG,
      to: NEW_BLOG,
      temporary: true,
      switchedOn: false,
    });
  });

  it('stays a served blog, unchanged, while switched off', () => {
    const rendered = renderCaddyfile(sites, hostRedirects, ENFORCING, staticSites);
    expect(rendered).not.toContain(`redir https://${NEW_BLOG}`);
    expect(blockOf(rendered, OLD_BLOG)).toContain('reverse_proxy');
  });

  it('becomes a temporary redirect that keeps the path when switched on, with no site for the target here', () => {
    const rendered = renderCaddyfile(sites, switchedOn, ENFORCING, staticSites);
    const block = blockOf(rendered, OLD_BLOG);
    expect(block).toContain(`redir https://${NEW_BLOG}{uri} temporary`);
    expect(block).not.toContain('permanent');
    expect(block).not.toContain('reverse_proxy');
  });

  // Why: step 5 of workspace#6254 removes the old set-up. A switched-on redirect
  // renders only while its source is a served site, so removing the site would
  // drop the redirect with no error. The render refuses instead, naming the address.
  it('refuses to render when switched on and its old address is no longer a served site', () => {
    const withoutBlog = sites.filter((site) => !site.hostnames.includes(OLD_BLOG));
    expect(() => renderCaddyfile(withoutBlog, switchedOn, ENFORCING, staticSites)).toThrow(
      OLD_BLOG
    );
  });

  it('refuses to render when switched on and its old address has lost its upstream', () => {
    const withoutUpstream = sites.map((site) =>
      site.hostnames.includes(OLD_BLOG) ? { ...site, privateUpstream: undefined } : site
    );
    expect(() => renderCaddyfile(withoutUpstream, switchedOn, ENFORCING, staticSites)).toThrow(
      OLD_BLOG
    );
  });

  it('renders without error when switched off and the old site is removed', () => {
    const withoutBlog = sites.filter((site) => !site.hostnames.includes(OLD_BLOG));
    expect(() => renderCaddyfile(withoutBlog, hostRedirects, ENFORCING, staticSites)).not.toThrow();
  });
});

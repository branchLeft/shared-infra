// The look and the policy of every page this edge answers with itself: the refusal
// page (`blockedPage.ts`) and the plain-HTTP answer for a name with no site
// (`edge-t/noSitePage.ts`). One place for both, so the two cannot drift apart.
// Why each piece is as it is: `render.md`, "Our pages".

/** The inline style of the page's body. Styling is `style` attributes only: no stylesheet. */
export const PAGE_BODY_STYLE =
  'font-family: system-ui, sans-serif; font-size: 1.125rem; line-height: 1.55; max-width: 36rem; margin: 4rem auto; padding: 0 1.25rem';

/** The inline style of the page's heading, with the rule under it. */
export const PAGE_HEADING_STYLE =
  'font-size: 1.75rem; line-height: 1.2; margin: 0 0 1.25rem; padding-bottom: 0.9rem; border-bottom: 2px solid';

// Why: nothing may load. `default-src 'none'` forbids every fetch the page could
// make; the inline style attributes need `style-src 'unsafe-inline'`, which is
// safe on a page that runs no script and echoes nothing from the request.
/** The content policy every page of ours is sent with. */
export const PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/**
 * The four headers every page of ours is sent with, unindented. The caller nests them
 * inside the block that answers, so they reach that answer and no other.
 */
export function ourPageHeaderLines(): string[] {
  return [
    'header Content-Type "text/html; charset=utf-8"',
    // A ban is temporary, and a no-site answer can be a site not yet made: a cached page would outlive either.
    'header Cache-Control "no-store"',
    'header X-Robots-Tag "noindex"',
    `header Content-Security-Policy "${PAGE_CSP}"`,
  ];
}

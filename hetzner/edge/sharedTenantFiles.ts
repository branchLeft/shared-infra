/** See sharedTenantFiles.comments.md, block 1. */

export interface StaticTextFile {
  /** Literal request path, starting with `/`. */
  path: string;
  /** Served as this media type. */
  contentType: string;
  /** The body as served. May span lines; the renderer emits it as a Caddy heredoc. */
  body: string;
}

/** The abuse role mailbox named as the `security.txt` contact. */
export const SHARED_TENANT_ABUSE_CONTACT = 'abuse@branchleft.co.uk';

const TEXT_CONTENT_TYPE = 'text/plain; charset=utf-8';

/** The hosting notice, the same at the top of both files. */
const HOSTING_NOTICE = [
  '# This site is hosted by PublicPress. PublicPress provides the hosting only.',
  '# Each site on this domain is written and published by its own publisher,',
  '# who is responsible for its content. PublicPress is not its author or publisher.',
  `# To report a problem with a site on this domain, write to ${SHARED_TENANT_ABUSE_CONTACT}`,
].join('\n');

/**
 * Expiry for `security.txt` (RFC 9116 requires it, and a client must not trust
 * an expired file). A year from when this was written; renew before it passes.
 */
const SECURITY_TXT_EXPIRES = '2027-11-07T00:00:00.000Z';

export const SHARED_TENANT_FILES: Record<string, StaticTextFile[]> = {
  'sites-tenant-signals': [
    {
      // A comment-only robots.txt sets no crawl rule at all, so it states no
      // crawl policy; the AI-crawler default stays an open editorial question.
      path: '/robots.txt',
      contentType: TEXT_CONTENT_TYPE,
      body: `${HOSTING_NOTICE}\n`,
    },
    {
      path: '/.well-known/security.txt',
      contentType: TEXT_CONTENT_TYPE,
      body: [
        HOSTING_NOTICE,
        `Contact: mailto:${SHARED_TENANT_ABUSE_CONTACT}`,
        `Expires: ${SECURITY_TXT_EXPIRES}`,
        '',
      ].join('\n'),
    },
  ],
};

// The page a person sees when the edge refuses them with a 403: an address
// CrowdSec has banned, or a request AppSec refuses in-band. Why it exists, where
// it sits and what it deliberately leaves out: `render.md`, "Blocked page".

import { PAGE_BODY_STYLE, PAGE_HEADING_STYLE, ourPageHeaderLines } from './ourPages';

/** The status the page answers with: the status of the refusal it replaces. */
export const BLOCKED_PAGE_STATUS = 403;

/** See blockedPage.comments.md, block 2. */
export const BLOCKED_PAGE_TIME_PLACEHOLDER = '{time.now.http}';

// Why: the heredoc marker the page is closed by. The body has no line equal to it,
// and a test holds that. Same device as `SHARED_TENANT_FILE_EOF` in render.ts.
const BLOCKED_PAGE_HEREDOC = 'EDGE_BLOCKED_PAGE_EOF';

/** The matcher that picks a 403 out of every error Caddy routes to `handle_errors`. */
const BLOCKED_MATCHER = '@refused';

// See blockedPage.comments.md, block 3.
const BLOCKED_PAGE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>Request refused</title>
</head>
<body style="${PAGE_BODY_STYLE}">
<h1 style="${PAGE_HEADING_STYLE}">That request was refused.</h1>
<p>This site&#39;s protection stopped it. That happens when a request looks like an attack, or after several such requests from one connection.</p>
<p>If you were only reading, wait and try again. A block lifts by itself, in four hours at most.</p>
<p>If it keeps happening, tell the site&#39;s host: email info@branchleft.co.uk and give the time below.</p>
<p style="font-family: ui-monospace, monospace; font-size: 0.875rem; margin-top: 2.5rem">Time of this refusal: ${BLOCKED_PAGE_TIME_PLACEHOLDER}</p>
</body>
</html>
`;

/** The body of the page, ending in a newline so its heredoc closes on its own line. */
export function blockedPageHtml(): string {
  return BLOCKED_PAGE_HTML;
}

/** See blockedPage.comments.md, block 4. */
export function blockedPageErrorBlock(options: { nosniff: boolean }): string[] {
  return [
    'handle_errors {',
    // Deferred, so it replaces any copy already set, as on the route (`nosniffDirective`).
    ...(options.nosniff ? ['\theader >X-Content-Type-Options "nosniff"'] : []),
    `\t${BLOCKED_MATCHER} expression \`{http.error.status_code} == ${BLOCKED_PAGE_STATUS}\``,
    `\thandle ${BLOCKED_MATCHER} {`,
    // The page's headers: type, no cache, not indexed, the content policy (`ourPages.ts`).
    ...ourPageHeaderLines().map((line) => `\t\t${line}`),
    `\t\trespond <<${BLOCKED_PAGE_HEREDOC}\n${BLOCKED_PAGE_HTML}${BLOCKED_PAGE_HEREDOC} ${BLOCKED_PAGE_STATUS}`,
    '\t}',
    '}',
  ];
}

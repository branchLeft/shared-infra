// The answer, over HTTP and HTTPS, for a name this edge has no site for: one never made, one
// still being made, one removed, or a trial after its trial has ended. Its look and
// its content policy are the refusal page's (`edge/ourPages.ts`); its words are the
// approved copy. Why it is answered in its own `handle`: `render.md`, "Our pages".

import { PAGE_BODY_STYLE, PAGE_HEADING_STYLE, ourPageHeaderLines } from '../edge/ourPages';

/** The status the answer carries: the one this edge gives a name it has no site for. */
export const NO_SITE_STATUS = 503;

/** The heredoc the page is closed by. The body has no line equal to it, and a test holds that. */
export const NO_SITE_PAGE_HEREDOC = 'EDGE_NO_SITE_PAGE_EOF';

// The body is at column 0 whatever the depth it is nested at, as Caddy reads it.
const NO_SITE_PAGE_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>No site here</title>
</head>
<body style="${PAGE_BODY_STYLE}">
<h1 style="${PAGE_HEADING_STYLE}">No site at this address.</h1>
<p>It may not be ready yet, or it may have closed. Check the address, or try again later.</p>
</body>
</html>
`;

/** The body of the page, ending in a newline so its heredoc closes on its own line. */
export function noSitePageHtml(): string {
  return NO_SITE_PAGE_HTML;
}

/**
 * The answer to a name with no site, unindented. Its headers and
 * its body sit in their own `handle`: a site-level header would reach every proxied
 * tenant response too.
 */
export function noSiteAnswerLines(): string[] {
  return [
    'handle {',
    ...ourPageHeaderLines().map((line) => `\t${line}`),
    `\trespond <<${NO_SITE_PAGE_HEREDOC}\n${NO_SITE_PAGE_HTML}${NO_SITE_PAGE_HEREDOC} ${NO_SITE_STATUS}`,
    '}',
  ];
}

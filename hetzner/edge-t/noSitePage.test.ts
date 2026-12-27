import { describe, expect, it } from 'vitest';

import { PAGE_CSP } from '../edge/ourPages';
import {
  NO_SITE_PAGE_HEREDOC,
  NO_SITE_STATUS,
  noSiteAnswerLines,
  noSitePageHtml,
} from './noSitePage';

describe('the no-site page', () => {
  const page = noSitePageHtml();
  const answer = noSiteAnswerLines().join('\n');

  it('carries the approved title and both approved sentences', () => {
    expect(page).toContain('<title>No site here</title>');
    expect(page).toContain('No site at this address.');
    expect(page).toContain(
      'It may not be ready yet, or it may have closed. Check the address, or try again later.'
    );
  });

  it('has no placeholder name and no Caddy placeholder', () => {
    expect(page).not.toMatch(/[A-Z]+_[A-Z_]+/);
    expect(page).not.toMatch(/\{[^}]*\}/);
  });

  it('ends in a newline and has no line equal to its heredoc marker', () => {
    expect(page.endsWith('\n')).toBe(true);
    expect(page.split('\n')).not.toContain(NO_SITE_PAGE_HEREDOC);
  });

  it('answers 503 in its own handle, with the refusal page headers and policy', () => {
    expect(NO_SITE_STATUS).toBe(503);
    expect(noSiteAnswerLines()[0]).toBe('handle {');
    expect(answer).toContain('\theader Content-Type "text/html; charset=utf-8"');
    expect(answer).toContain('\theader Cache-Control "no-store"');
    expect(answer).toContain('\theader X-Robots-Tag "noindex"');
    expect(answer).toContain(`\theader Content-Security-Policy "${PAGE_CSP}"`);
    expect(answer).toContain(`\trespond <<${NO_SITE_PAGE_HEREDOC}\n`);
    expect(answer).toContain(`${NO_SITE_PAGE_HEREDOC} ${NO_SITE_STATUS}`);
  });
});

/**
 * Members, carried exactly. The bundle's members CSV is Ghost's export dialect (the columns
 * #1526 writes). Ghost's import reads a different dialect: `subscribed`, `complimentary_plan`
 * and `import_tier`. This module translates the one into the other, records what every member
 * must look like afterwards, and lets the runner compare that with the database.
 *
 * What the import cannot carry is refused by name, before anything is written:
 *   - a paid member (a tier without complimentary status): Ghost needs a Stripe customer for it;
 *   - a member on more than one tier: Ghost's import takes one tier per member.
 *
 * Newsletters: the import cannot set them (Ghost's CSV reads no newsletter column), so each member's
 * own newsletters are written after the import, by the site's id for each newsletter's slug. This
 * module names each member's newsletters by slug, from the bundle's own subscriptions.
 *
 * Suppressed members (`subscribed_to_emails` false: bounced, complained, or unsubscribed) are on no
 * newsletter, so they are not mailable, and are counted in the report.
 */
import { parseCsv } from './bundleReader.js';
import { SiteImportError } from './siteImportGuard.js';
/** The columns the import reads from the source's members CSV. The others are optional. */
const REQUIRED_SOURCE_COLUMNS = [
    'email',
    'subscribed_to_emails',
    'complimentary_plan',
    'tiers',
];
const IMPORT_COLUMNS = [
    'email',
    'name',
    'note',
    'subscribed',
    'complimentary_plan',
    'import_tier',
    'labels',
    'created_at',
];
/** Each member's newsletter ids, from the members list the export wrote (members.json). */
function newsletterIdsOf(row) {
    const subscriptions = Array.isArray(row.subscriptions) ? row.subscriptions : [];
    return subscriptions.flatMap((sub) => {
        const newsletter = sub.newsletter;
        return typeof newsletter?.id === 'string' ? [newsletter.id] : [];
    });
}
function cell(value) {
    return /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}
/**
 * Translates the source members CSV, refusing by name what the import cannot carry. `members` is the
 * members list the export wrote, and `slugOf` maps each source newsletter id to its slug.
 */
export function importMembersFrom(membersCsv, members, slugOf) {
    const [header = [], ...records] = parseCsv(membersCsv.toString('utf8'));
    const column = new Map(header.map((name, index) => [name, index]));
    const missing = REQUIRED_SOURCE_COLUMNS.find((name) => !column.has(name));
    if (missing !== undefined) {
        throw new SiteImportError('import-members', `the members CSV has no ${missing} column`);
    }
    const read = (row, name) => row[column.get(name) ?? -1] ?? '';
    const newslettersByEmail = new Map();
    for (const member of members) {
        const email = typeof member.email === 'string' ? member.email.trim().toLowerCase() : '';
        const slugs = newsletterIdsOf(member).map((id) => {
            const slug = slugOf.get(id);
            if (slug === undefined) {
                throw new SiteImportError('import-members', 'a member is on a newsletter the bundle does not carry');
            }
            return slug;
        });
        newslettersByEmail.set(email, [...new Set(slugs)].sort());
    }
    const expected = [];
    const lines = [IMPORT_COLUMNS.join(',')];
    let suppressed = 0;
    for (const row of records) {
        const tiers = read(row, 'tiers')
            .split(',')
            .filter((tier) => tier !== '');
        const comped = read(row, 'complimentary_plan') === 'true';
        const subscribed = read(row, 'subscribed_to_emails') === 'true';
        if (tiers.length > 1) {
            throw new SiteImportError('import-members', 'a member is on more than one tier, and the import carries one');
        }
        if (tiers.length === 1 && !comped) {
            throw new SiteImportError('import-members', 'a paid member cannot be carried by the import (it needs a payment customer)');
        }
        const tier = tiers[0] ?? null;
        const email = read(row, 'email');
        if (!subscribed)
            suppressed += 1;
        const newsletters = subscribed ? (newslettersByEmail.get(email.toLowerCase()) ?? []) : [];
        expected.push({ email, comped, tier, newsletters });
        // Ghost reads any `subscribed` cell other than 'false' as subscribed, so write both values.
        lines.push([
            email,
            read(row, 'name'),
            read(row, 'note'),
            subscribed ? 'true' : 'false',
            comped ? 'true' : '',
            tier ?? '',
            read(row, 'labels'),
            read(row, 'created_at'),
        ]
            .map(cell)
            .join(','));
    }
    return {
        csv: Buffer.from(`${lines.join('\n')}\n`, 'utf8'),
        expected,
        suppressed,
    };
}
/**
 * The differences between what the import must leave and what the database holds, as short
 * phrases with counts. An empty list means every member arrived exactly as they left.
 */
export function membersNotCarried(expected, actual) {
    const byEmail = new Map(actual.map((member) => [member.email, member]));
    let missing = 0;
    let comped = 0;
    let tier = 0;
    let newsletters = 0;
    const seen = new Set();
    for (const want of expected) {
        seen.add(want.email);
        const got = byEmail.get(want.email);
        if (got === undefined) {
            missing += 1;
            continue;
        }
        if (got.comped !== want.comped)
            comped += 1;
        if (want.tier !== null && !got.tiers.includes(want.tier))
            tier += 1;
        const have = [...new Set(got.newsletters)].sort();
        if (have.join('\n') !== [...want.newsletters].join('\n'))
            newsletters += 1;
    }
    const extra = actual.filter((member) => !seen.has(member.email)).length;
    const parts = [];
    if (missing > 0)
        parts.push(`${String(missing)} missing`);
    if (extra > 0)
        parts.push(`${String(extra)} not in the bundle`);
    if (comped > 0)
        parts.push(`${String(comped)} complimentary status`);
    if (tier > 0)
        parts.push(`${String(tier)} tier`);
    if (newsletters > 0)
        parts.push(`${String(newsletters)} newsletters`);
    return parts;
}

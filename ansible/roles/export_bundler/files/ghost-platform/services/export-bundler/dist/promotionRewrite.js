/**
 * The rewrite half of a promotion: a demo's content export, before Ghost's own
 * import, with its links pointed at the tenant's media address, its staff
 * removed and the settings the tenant owns left to the tenant. Pure: it takes
 * the parsed export and returns a new one; nothing here reads a file, a
 * network or a key. The rules follow the probe's rewrite_export in
 * adapters/scanning-storage/probe/probe_model.py, so the two agree on every
 * link; the title and tagline rule is this module's own.
 */
import { demoOriginForms, replaceDemoOrigins } from './demoOrigin.js';
export const PLACEHOLDER = '__GHOST_URL__';
/** Settings the tenant owns: dropped from the export so Ghost keeps the tenant's own values. */
export const TENANT_OWNED_SETTINGS = [
    'accent_color',
    'active_theme',
    'codeinjection_foot',
    'codeinjection_head',
    'locale',
    'timezone',
];
/** The title a trial opens with until its editor writes one (the broker's own placeholder). */
export const TRIAL_TITLE_PLACEHOLDER = 'ALL_CAPS_PLACEHOLDER_SITE_TITLE';
/** Ghost's own default tagline, which a trial holds when nothing has blanked it. */
export const GHOST_DEFAULT_TAGLINE = 'Thoughts, stories and ideas';
/**
 * The site's title and tagline come over from the trial, where the editor may have written them.
 * One the editor never wrote (blank, the trial's placeholder title, or Ghost's default tagline)
 * is dropped, so the words the customer gave at sign-up, already on the new site, stay.
 */
function isUnwrittenSiteWord(row) {
    const unwritten = row.key === 'title'
        ? TRIAL_TITLE_PLACEHOLDER
        : row.key === 'description'
            ? GHOST_DEFAULT_TAGLINE
            : undefined;
    if (unwritten === undefined)
        return false;
    const value = typeof row.value === 'string' ? row.value.trim() : '';
    return value === '' || value === unwritten;
}
/*
 * Every text field of every table is rewritten, not a list of known link fields. Ghost keeps
 * links in fields the list would miss (secondary_navigation, a card's JSON, an author's bio), and
 * a list goes stale when Ghost adds one. The rewrite replaces exact text only, so a field with no
 * link is unchanged. `leaveOut` (`table.column`) is the one exception, for the control case.
 */
/** A content path left unanswered: the placeholder form, up to a quote, angle bracket or backslash. */
const UNANSWERED = /__GHOST_URL__\/content\/[^"'<>\\]*/g;
/** The input is not a Ghost content export of the shape this rewrite reads. */
export class ExportShapeError extends Error {
    constructor(detail) {
        super(`not a Ghost content export: ${detail}`);
        this.name = 'ExportShapeError';
    }
}
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function dataOf(root) {
    const first = Array.isArray(root.db) ? root.db[0] : undefined;
    if (!isRecord(first))
        throw new ExportShapeError('db[0] is missing');
    const data = first.data;
    if (!isRecord(data))
        throw new ExportShapeError('db[0].data is missing');
    return data;
}
function includesKey(keys, value) {
    return typeof value === 'string' && keys.includes(value);
}
function rowsOf(data, table) {
    const raw = data[table];
    return Array.isArray(raw) ? raw.filter(isRecord) : [];
}
/** Percent-encoding that also escapes the characters encodeURIComponent leaves alone. */
function strictEncode(segment) {
    return encodeURIComponent(segment).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}
/** Every spelling an upload's path can take in the demo's export: raw, and percent-encoded two ways. */
function spellings(path) {
    const segments = path.split('/');
    return [
        ...new Set([
            path,
            segments.map((s) => encodeURIComponent(s)).join('/'),
            segments.map(strictEncode).join('/'),
        ]),
    ];
}
function longestFirst(pairs) {
    return pairs.sort((a, b) => b[0].length - a[0].length);
}
function uploadPairs(uploads, origins) {
    const pairs = [];
    const prefixes = [PLACEHOLDER, ...origins].map((origin) => `${origin}/content/`);
    for (const [path, url] of uploads) {
        for (const spelling of spellings(path)) {
            for (const prefix of prefixes)
                pairs.push([prefix + spelling, url]);
        }
    }
    return longestFirst(pairs);
}
/** Exact text replacement, one pair at a time, never a pattern. */
function replaceExact(text, pairs) {
    return pairs.reduce((out, [from, to]) => out.split(from).join(to), text);
}
/**
 * The demo's export, rewritten for a JSON import into the tenant. Every demo
 * spelling of an uploaded file's content path becomes the URL the tenant
 * answered for it; the demo's origin, in any spelling, becomes the placeholder;
 * the demo's users and their role rows go; every post's creator and author is
 * the tenant's owner, one author per post; the settings the tenant owns are
 * dropped, and so is a title or tagline the trial's editor never wrote. The
 * input is not changed.
 */
export function rewriteExport(exported, options) {
    if (options.ownerId.trim() === '')
        throw new TypeError('the tenant owner id is empty');
    demoOriginForms(options.demoAddress);
    if (!isRecord(exported))
        throw new ExportShapeError('the root is not an object');
    const root = structuredClone(exported);
    const data = dataOf(root);
    const removed = new Set(rowsOf(data, 'users').map((u) => u.id));
    delete data.users;
    for (const table of ['roles_users', 'permissions_users']) {
        if (Array.isArray(data[table])) {
            data[table] = rowsOf(data, table).filter((r) => !removed.has(r.user_id));
        }
    }
    for (const post of rowsOf(data, 'posts')) {
        for (const column of ['created_by', 'updated_by']) {
            if (removed.has(post[column]))
                post[column] = options.ownerId;
        }
    }
    if (Array.isArray(data.posts_authors)) {
        const seenPosts = new Set();
        data.posts_authors = rowsOf(data, 'posts_authors').flatMap((link) => {
            if (seenPosts.has(link.post_id))
                return [];
            seenPosts.add(link.post_id);
            return [{ ...link, author_id: options.ownerId }];
        });
    }
    if (Array.isArray(data.settings)) {
        data.settings = rowsOf(data, 'settings').filter((r) => !includesKey(TENANT_OWNED_SETTINGS, r.key) && !isUnwrittenSiteWord(r));
    }
    const origins = demoOriginForms(options.demoAddress);
    const uploads = uploadPairs(options.uploads, origins);
    const leftOut = new Set(options.leaveOut ?? []);
    const unanswered = new Set();
    for (const [table, rows] of Object.entries(data)) {
        if (!Array.isArray(rows))
            continue;
        for (const row of rows.filter(isRecord)) {
            for (const column of Object.keys(row)) {
                if (leftOut.has(`${table}.${column}`))
                    continue;
                const value = row[column];
                if (typeof value !== 'string')
                    continue;
                const rewritten = replaceDemoOrigins(replaceExact(value, uploads), origins, PLACEHOLDER);
                row[column] = rewritten;
                for (const match of rewritten.matchAll(UNANSWERED))
                    unanswered.add(match[0].trimEnd());
            }
        }
    }
    return { export: root, unanswered: [...unanswered].sort() };
}

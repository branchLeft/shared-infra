/**
 * The promotion's import, run inside the new site's own container: one bundle goes into the site
 * through the site's own Ghost, once. It joins the pieces already built in this package, in the
 * order the guard requires:
 *
 *   state -> marker check -> marker write (exclusive, synced) -> upload the carried media through
 *   Ghost's upload routes -> rewrite the content -> Ghost's content import -> Ghost's members
 *   import -> read back through the database -> the final check (counts, read-back, addresses).
 *
 * Every effect is injected. This module never reads the migration key: the caller builds the
 * HTTP client from it and hands over only that client. A failure throws a SiteImportError naming
 * the step; the report carries counts and the upload map and nothing else.
 */
import { openBundle, readTar, readTarFile } from './bundleReader.js';
import { MEDIA_ENTRY_PREFIX } from './entryNames.js';
import { ScannerRefusedError, uploadPromotionMedia } from './promotionUpload.js';
import { referencedMedia } from './mediaTree.js';
import { rewriteExport } from './promotionRewrite.js';
import { importMembersFrom, membersNotCarried, } from './siteImportMembers.js';
import { newMarker, } from './siteImportMarker.js';
import { FRESH_SITE, reportFor, runSiteImportGuard, SiteImportError, } from './siteImportGuard.js';
const COUNT_FIELDS = ['posts', 'pages', 'members'];
function assertCounts(counts) {
    for (const field of COUNT_FIELDS) {
        const value = counts[field];
        if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
            throw new SiteImportError('counts', `the bundle's ${field} count is not a whole number`);
        }
    }
}
function stepError(step, error) {
    if (error instanceof SiteImportError)
        return error;
    return new SiteImportError(step, error instanceof Error ? error.name : 'unknown failure');
}
/**
 * Ghost's background imports run in the site's own process: a members import above 500 takes
 * minutes. The default waits up to fifteen minutes before the guard judges what it found.
 */
function membersOf(bundle, slugOf) {
    try {
        return importMembersFrom(bundle.membersCsv, bundle.members, slugOf);
    }
    catch (error) {
        throw stepError('import-members', error);
    }
}
/** The members add up or the run fails: every member in the bundle is in the site, or left out on purpose. */
export function membersAddUp(report) {
    return report.in === report.out + report.leftOut;
}
const DEFAULT_SETTLE = { timeoutMs: 900_000, intervalMs: 2_000 };
/** The slugs of the posts and pages whose content refers to one of the missing files, in content order. */
function postsReferring(contentText, rels) {
    if (rels.length === 0)
        return [];
    const parsed = JSON.parse(contentText);
    const posts = Array.isArray(parsed.db?.[0]?.data?.posts)
        ? parsed.db?.[0]?.data?.posts
        : [];
    const slugs = [];
    for (const post of posts) {
        const text = JSON.stringify(post);
        if (rels.some((rel) => text.includes(`__GHOST_URL__/content/${rel}`))) {
            const slug = typeof post.slug === 'string' ? post.slug : String(post.id);
            if (!slugs.includes(slug))
                slugs.push(slug);
        }
    }
    return slugs;
}
function matches(actual, expected) {
    return COUNT_FIELDS.every((field) => actual[field] === expected[field]);
}
/** Reads the counts until they match what the bundle says, or the time runs out; the guard judges the last read. */
async function settledCounts(read, expected, settle) {
    const { timeoutMs, intervalMs } = settle ?? DEFAULT_SETTLE;
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        const actual = await read();
        if (matches(actual, expected) || Date.now() >= deadline)
            return actual;
        await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
}
/**
 * Reads the members until every bundle member is in the site or the time runs out: Ghost's members
 * import is a background job above 500 members, so the members land after the HTTP answer.
 */
async function settledMembers(read, emails, settle) {
    const { timeoutMs, intervalMs } = settle ?? DEFAULT_SETTLE;
    const deadline = Date.now() + timeoutMs;
    const wanted = new Set(emails.map((e) => e.toLowerCase()));
    for (;;) {
        const actual = await read();
        const have = new Set(actual.map((m) => m.email.toLowerCase()));
        const all = [...wanted].every((e) => have.has(e));
        if (all || Date.now() >= deadline)
            return actual;
        await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
}
/** Runs the whole import. Resolves only when the guard's final check passed. */
export async function runSiteImport(options) {
    const stopped = () => {
        if (options.signal?.aborted === true) {
            throw new SiteImportError('stopped', 'the run was told to stop before the next write');
        }
    };
    const tar = Buffer.isBuffer(options.bundle)
        ? { files: readTar(options.bundle), media: [] }
        : await readTarFile(options.bundle.file);
    const bundle = openBundle(tar.files, tar.media);
    assertCounts(bundle.counts);
    // Members are translated before anything is written, so a member the import cannot carry refuses
    // the run with no content in the site.
    const slugOf = new Map(bundle.newsletters.map((n) => [n.id, n.slug]));
    const members = membersOf(bundle, slugOf);
    const contentText = bundle.contentJson.toString('utf8');
    const carriedRels = new Set(bundle.mediaFiles.map((file) => file.path.slice(MEDIA_ENTRY_PREFIX.length)));
    // A file the source did not hold at export is the one case the import goes on without: it is named
    // and counted. Any other referenced file that is not carried refuses the run at the upload step.
    const danglingRels = new Set(bundle.danglingReferences.map((p) => p.slice(MEDIA_ENTRY_PREFIX.length)));
    const referenced = referencedMedia(contentText);
    const missingRels = referenced.filter((rel) => danglingRels.has(rel) && !carriedRels.has(rel));
    const missingMedia = {
        count: missingRels.length,
        posts: postsReferring(contentText, missingRels),
    };
    const uploadRels = referenced.filter((rel) => !missingRels.includes(rel));
    const expected = {
        posts: FRESH_SITE.posts + bundle.counts.posts,
        pages: FRESH_SITE.pages + bundle.counts.pages,
        members: bundle.counts.members,
    };
    let mediaKeys = [];
    let uploads = new Map();
    let counts;
    let importedMembers;
    const expectedSlugs = bundle.newsletters.map((n) => n.slug);
    await runSiteImportGuard({
        state: () => options.db.siteState(),
        markerExists: () => options.marker.exists(),
        writeMarker: async () => {
            const rows = await options.db.rowBaseline();
            return options.marker.writeExclusive(newMarker(options.identity ?? { promotion: null }, {
                ...rows,
                files: [],
            }));
        },
        importAll: async () => {
            // Upload: every referenced carried file, through the site's own upload routes.
            const carried = bundle.mediaFiles.map((file) => ({
                rel: file.path.slice(MEDIA_ENTRY_PREFIX.length),
                size: file.size,
                open: file.open,
            }));
            let upload;
            try {
                upload = await uploadPromotionMedia({
                    referenced: uploadRels,
                    files: carried,
                    recorded: new Map(),
                    uploader: options.http.uploader,
                    answersAt: () => Promise.resolve(false),
                });
            }
            catch (error) {
                if (error instanceof ScannerRefusedError) {
                    throw new SiteImportError('upload', `refused by the scanner: ${error.rel} answered ${String(error.status)}`);
                }
                throw stepError('upload', error);
            }
            if (upload.failed.length > 0) {
                throw new SiteImportError('upload', `${String(upload.failed.length)} referenced files did not upload`);
            }
            uploads = new Map(upload.uploads);
            const prefix = `${options.mediaBase}/`;
            mediaKeys = [...uploads.values()].map((url) => {
                if (!url.startsWith(prefix)) {
                    throw new SiteImportError('upload', 'an uploaded address is outside the media base');
                }
                return url.slice(prefix.length);
            });
            // Rewrite: the demo's links, and its own owner, are replaced before anything is written. A
            // missing file's reference is pointed at the address it would have had, so it is not left unresolved.
            let rewritten;
            let rewriteUnanswered = [];
            const rewriteTo = new Map(uploads);
            for (const rel of missingRels)
                rewriteTo.set(rel, `${prefix}${rel}`);
            stopped();
            try {
                const ownerId = await options.db.ownerId();
                const result = rewriteExport(JSON.parse(contentText), {
                    uploads: rewriteTo,
                    demoAddress: options.demoAddress,
                    ownerId,
                });
                rewritten = JSON.stringify(result.export);
                rewriteUnanswered = [...result.unanswered];
            }
            catch (error) {
                throw stepError('rewrite', error);
            }
            if (rewriteUnanswered.length > 0) {
                throw new SiteImportError('rewrite', `${String(rewriteUnanswered.length)} content references have no upload`);
            }
            stopped();
            try {
                await options.http.importContent(Buffer.from(rewritten, 'utf8'));
            }
            catch (error) {
                throw stepError('import-content', error);
            }
            // The members import reads no content and writes none, but Ghost runs the content import in
            // the background: members started before it finishes race it for the same site. So the
            // content is read to its end first.
            const contentDone = await settledCounts(() => options.db.counts(), {
                posts: FRESH_SITE.posts + bundle.counts.posts,
                pages: FRESH_SITE.pages + bundle.counts.pages,
                members: FRESH_SITE.members,
            }, options.settle);
            if (contentDone.posts !== FRESH_SITE.posts + bundle.counts.posts ||
                contentDone.pages !== FRESH_SITE.pages + bundle.counts.pages) {
                throw new SiteImportError('import-content', 'the content did not finish importing');
            }
            // The newsletters are created by the content import. Members are given their own choices by id.
            const siteNewsletters = await stepOf('import-content', () => options.db.newsletterRows());
            const idOf = new Map(siteNewsletters.map((n) => [n.slug, n.id]));
            const absent = expectedSlugs.filter((slug) => !idOf.has(slug));
            if (absent.length > 0) {
                throw new SiteImportError('import-content', `newsletters did not arrive: ${absent.join(', ')}`);
            }
            let siteMembers;
            stopped();
            try {
                await options.http.importMembersCsv(members.csv);
            }
            catch (error) {
                throw stepError('import-members', error);
            }
            siteMembers = await stepOf('import-members', () => settledMembers(() => options.db.memberStates(), members.expected.map((m) => m.email), options.settle));
            const memberIdOf = new Map(siteMembers.map((m) => [m.email.toLowerCase(), m.id]));
            const assignments = members.expected.map((want) => {
                const memberId = memberIdOf.get(want.email.toLowerCase());
                if (memberId === undefined) {
                    throw new SiteImportError('import-members', 'a member did not arrive');
                }
                return { memberId, newsletterIds: want.newsletters.map((slug) => idOf.get(slug) ?? '') };
            });
            stopped();
            await stepOf('import-members', () => options.db.setMemberNewsletters(assignments));
            importedMembers = members;
        },
        countsAfter: async () => {
            counts = await settledCounts(() => options.db.counts(), expected, options.settle);
            if (!matches(counts, expected) || importedMembers === undefined)
                return counts;
            // Counts alone cannot show complimentary status, tiers or newsletters: read each member.
            const differences = membersNotCarried(importedMembers.expected, await options.db.memberStates());
            if (differences.length > 0) {
                throw new SiteImportError('import-members', `members not carried exactly: ${differences.join(', ')}`);
            }
            return counts;
        },
        expected,
        readBack: () => options.db.readBack(),
        get expectedMediaKeys() {
            return mediaKeys;
        },
        mediaBase: options.mediaBase,
        demoAddress: options.demoAddress,
    });
    if (counts === undefined)
        throw new SiteImportError('counts', 'the counts were not read');
    const passed = counts;
    await stepOf('import', () => options.marker.markPassed(passed));
    const memberReport = {
        in: bundle.counts.members,
        out: counts.members,
        suppressed: importedMembers?.suppressed ?? 0,
        leftOut: 0,
    };
    if (!membersAddUp(memberReport)) {
        throw new SiteImportError('counts', 'the members in, out and left out do not add up');
    }
    return { ...reportFor({ counts, uploads }), members: memberReport, missingMedia };
}
/** Runs one step against the site and names the step if it throws; a refusal passes through. */
async function stepOf(step, run) {
    try {
        return await run();
    }
    catch (error) {
        throw stepError(step, error);
    }
}

import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open as openFile, stat } from 'node:fs/promises';
import { Readable } from 'node:stream';
import { isMediaEntryName, isSafeEntryName } from './entryNames.js';
import { MEMBERS_CSV_ENTRY, MEMBERS_ENTRY } from './extensions.js';
/**
 * The read side of `archive.ts`: the plaintext tar an export produced, after
 * the tenant's own key has opened it, read back into its named entries and
 * checked before anything is imported from it. Nothing here touches disk,
 * a key or a network.
 */
export class BundleReadError extends Error {
    constructor(message) {
        super(message);
        this.name = 'BundleReadError';
    }
}
/** The bundle cannot be imported as it stands; nothing has been copied. */
export class BundleRefusedError extends Error {
    constructor(message) {
        super(message);
        this.name = 'BundleRefusedError';
    }
}
export const CONTENT_ENTRY = 'content_and_settings.json';
export const MANIFEST_ENTRY = 'manifest.json';
const BLOCK = 512;
function isZeroBlock(block) {
    for (const byte of block)
        if (byte !== 0)
            return false;
    return true;
}
function cString(buffer, offset, width) {
    const end = buffer.indexOf(0, offset);
    return buffer.toString('ascii', offset, end === -1 || end > offset + width ? offset + width : end);
}
function octal(header, offset, width, what) {
    const text = cString(header, offset, width).trim();
    if (!/^[0-7]+$/.test(text))
        throw new BundleReadError(`tar header has no readable ${what}`);
    return Number.parseInt(text, 8);
}
function checksumOk(header) {
    const stored = octal(header, 148, 8, 'checksum');
    let sum = 0;
    for (let i = 0; i < BLOCK; i += 1)
        sum += i >= 148 && i < 156 ? 0x20 : header[i];
    return sum === stored;
}
/** One tar header, checked: the entry's name and size, or `undefined` for the zero block that ends the archive. */
function parseHeader(header, seen) {
    if (isZeroBlock(header))
        return undefined;
    if (!checksumOk(header))
        throw new BundleReadError('tar header checksum does not match');
    const prefix = cString(header, 345, 155);
    const name = prefix === '' ? cString(header, 0, 100) : `${prefix}/${cString(header, 0, 100)}`;
    // One check for the flat names and the media paths alike: anything that
    // could leave the bundle, or that this package would never have written.
    if (!isSafeEntryName(name)) {
        throw new BundleReadError(`unsafe tar entry name: ${JSON.stringify(name)}`);
    }
    const kind = String.fromCharCode(header[156]);
    if (kind !== '0' && kind !== '\0') {
        throw new BundleReadError(`tar entry ${name} is not a regular file`);
    }
    if (seen.has(name))
        throw new BundleReadError(`duplicate tar entry: ${name}`);
    seen.add(name);
    return { name, size: octal(header, 124, 12, 'size') };
}
/**
 * Reads exactly what `buildTar` writes: plain ustar, regular files, names
 * from the safe set (flat, or a media path split across ustar's prefix). Anything else is refused rather than skipped, so a
 * crafted or damaged archive cannot hide an entry or reach outside the bundle.
 */
export function readTar(tar) {
    const files = [];
    const seen = new Set();
    let offset = 0;
    for (;;) {
        if (offset + BLOCK > tar.length)
            throw new BundleReadError('tar ends before its terminator');
        const header = tar.subarray(offset, offset + BLOCK);
        offset += BLOCK;
        const entryHeader = parseHeader(header, seen);
        if (entryHeader === undefined) {
            if (offset + BLOCK > tar.length || !isZeroBlock(tar.subarray(offset, offset + BLOCK))) {
                throw new BundleReadError('tar terminator is incomplete');
            }
            return files;
        }
        const { name, size } = entryHeader;
        if (offset + size > tar.length)
            throw new BundleReadError(`tar entry ${name} is truncated`);
        files.push({ name, data: Buffer.from(tar.subarray(offset, offset + size)) });
        offset += Math.ceil(size / BLOCK) * BLOCK;
    }
}
function entryStream(path, start, size) {
    return size === 0 ? Readable.from([]) : createReadStream(path, { start, end: start + size - 1 });
}
async function sha256Of(stream) {
    const hash = createHash('sha256');
    for await (const chunk of stream)
        hash.update(chunk);
    return hash.digest('hex');
}
/**
 * Reads the same tar as `readTar`, from a file, with the same checks, without holding it whole: a
 * media entry is hashed as a stream and left on disk, and every other entry is read into memory.
 * The bundle's size is no longer the program's memory; only its largest non-media entry is.
 */
export async function readTarFile(path) {
    const total = (await stat(path)).size;
    const handle = await openFile(path, 'r');
    const files = [];
    const media = [];
    const seen = new Set();
    try {
        const readAt = async (offset, length) => {
            const buffer = Buffer.alloc(length);
            const { bytesRead } = await handle.read(buffer, 0, length, offset);
            return buffer.subarray(0, bytesRead);
        };
        let offset = 0;
        for (;;) {
            if (offset + BLOCK > total)
                throw new BundleReadError('tar ends before its terminator');
            const header = await readAt(offset, BLOCK);
            offset += BLOCK;
            const entryHeader = parseHeader(header, seen);
            if (entryHeader === undefined) {
                if (offset + BLOCK > total || !isZeroBlock(await readAt(offset, BLOCK))) {
                    throw new BundleReadError('tar terminator is incomplete');
                }
                return { files, media };
            }
            const { name, size } = entryHeader;
            if (offset + size > total)
                throw new BundleReadError(`tar entry ${name} is truncated`);
            if (isMediaEntryName(name)) {
                const start = offset;
                media.push({
                    name,
                    size,
                    sha256: await sha256Of(entryStream(path, start, size)),
                    open: () => entryStream(path, start, size),
                });
            }
            else {
                files.push({ name, data: await readAt(offset, size) });
            }
            offset += Math.ceil(size / BLOCK) * BLOCK;
        }
    }
    finally {
        await handle.close();
    }
}
export function parseCsv(text) {
    const rows = [];
    let row = [];
    let field = '';
    let quoted = false;
    let touched = false;
    const endField = () => {
        row.push(field);
        field = '';
    };
    const endRow = () => {
        endField();
        if (!(row.length === 1 && row[0] === ''))
            rows.push(row);
        row = [];
        touched = false;
    };
    for (let i = 0; i < text.length; i += 1) {
        const ch = text[i];
        touched = true;
        if (quoted) {
            if (ch === '"' && text[i + 1] === '"') {
                field += '"';
                i += 1;
            }
            else if (ch === '"')
                quoted = false;
            else
                field += ch;
        }
        else if (ch === '"' && field === '')
            quoted = true;
        else if (ch === ',')
            endField();
        else if (ch === '\n')
            endRow();
        else if (ch === '\r' && text[i + 1] === '\n')
            continue;
        else
            field += ch;
    }
    if (quoted)
        throw new BundleReadError('members.csv ends inside a quoted field');
    if (touched)
        endRow();
    return rows;
}
function entry(files, name) {
    const found = files.find((f) => f.name === name);
    if (found === undefined)
        throw new BundleRefusedError(`the bundle has no ${name}`);
    return typeof found.data === 'string' ? Buffer.from(found.data, 'utf8') : found.data;
}
function parseJson(buffer, name) {
    try {
        return JSON.parse(buffer.toString('utf8'));
    }
    catch {
        throw new BundleRefusedError(`${name} is not JSON`);
    }
}
function newslettersOf(contentJson) {
    const parsed = parseJson(contentJson, CONTENT_ENTRY);
    const rows = parsed?.db?.[0]?.data?.newsletters;
    if (rows === undefined)
        return [];
    if (!Array.isArray(rows))
        throw new BundleRefusedError(`${CONTENT_ENTRY} holds no newsletter list`);
    return rows.map((row) => {
        if (typeof row.id !== 'string' || typeof row.slug !== 'string') {
            throw new BundleRefusedError(`${CONTENT_ENTRY} has a newsletter with no id or slug`);
        }
        return { id: row.id, slug: row.slug };
    });
}
function contentRows(contentJson) {
    const parsed = parseJson(contentJson, CONTENT_ENTRY);
    const rows = parsed?.db?.[0]?.data?.posts;
    if (!Array.isArray(rows))
        throw new BundleRefusedError(`${CONTENT_ENTRY} holds no posts list`);
    let pages = 0;
    for (const row of rows)
        if (row.type === 'page')
            pages += 1;
    return { posts: rows.length - pages, pages };
}
function memberRows(membersJson) {
    const parsed = parseJson(membersJson, MEMBERS_ENTRY);
    if (!Array.isArray(parsed?.members)) {
        throw new BundleRefusedError(`${MEMBERS_ENTRY} holds no members list`);
    }
    return parsed.members;
}
function emailOf(row) {
    return typeof row.email === 'string' ? row.email.trim().toLowerCase() : '';
}
function csvEmails(csv) {
    let rows;
    try {
        rows = parseCsv(csv.toString('utf8').replace(/^\uFEFF/u, ''));
    }
    catch (err) {
        throw new BundleRefusedError(err instanceof Error ? err.message : 'members.csv is unreadable');
    }
    const [header, ...records] = rows;
    const column = header?.map((h) => h.trim().toLowerCase()).indexOf('email') ?? -1;
    if (column === -1)
        throw new BundleRefusedError(`${MEMBERS_CSV_ENTRY} has no email column`);
    return records.map((r) => (r[column] ?? '').trim().toLowerCase());
}
function sameSet(a, b) {
    const left = new Set(a);
    return left.size === new Set(b).size && b.every((x) => left.has(x));
}
function tierSlugsOf(row) {
    if (!Array.isArray(row.tiers))
        return [];
    return row.tiers.flatMap((t) => (typeof t.slug === 'string' ? [t.slug] : []));
}
/**
 * The media entries of the tar and the manifest's list of them must be the same
 * files: every carried entry is listed with its own size and checksum, and every
 * listed carried file is there. A bundle that disagrees is refused before
 * anything is imported.
 */
export function verifyMediaEntries(files, manifest, streamed = []) {
    const listed = Array.isArray(manifest.mediaFiles?.files)
        ? manifest.mediaFiles.files
        : [];
    const carriedListed = new Map(listed.filter((f) => f.status === 'carried').map((f) => [f.path, f]));
    const entries = [...streamed];
    for (const file of files) {
        if (!isMediaEntryName(file.name))
            continue;
        const data = typeof file.data === 'string' ? Buffer.from(file.data, 'utf8') : file.data;
        entries.push({
            name: file.name,
            size: data.length,
            sha256: createHash('sha256').update(data).digest('hex'),
            open: () => Readable.from([data]),
        });
    }
    const out = [];
    for (const entry of entries) {
        const expected = carriedListed.get(entry.name);
        if (expected === undefined ||
            expected.size !== entry.size ||
            expected.sha256 !== entry.sha256) {
            throw new BundleRefusedError(`media entry ${entry.name} is not in the manifest, or is not the file it lists`);
        }
        carriedListed.delete(entry.name);
        out.push({ ...expected, open: entry.open });
    }
    if (carriedListed.size > 0) {
        throw new BundleRefusedError(`the manifest lists ${carriedListed.size} carried media files the bundle does not hold`);
    }
    return out;
}
/**
 * Takes the bundle's entries and works out what it holds, refusing a bundle
 * that does not agree with itself: the members the import will copy (the CSV)
 * must be the members the export read (members.json), and the manifest must
 * say members were read in full. Comments do not make a bundle unimportable; media entries must
 * match the manifest's list of them. Refusal happens before anything is copied.
 */
export function openBundle(files, streamed = []) {
    const contentJson = entry(files, CONTENT_ENTRY);
    const membersCsv = entry(files, MEMBERS_CSV_ENTRY);
    const members = memberRows(entry(files, MEMBERS_ENTRY));
    const manifest = parseJson(entry(files, MANIFEST_ENTRY), MANIFEST_ENTRY);
    const report = manifest?.extensions?.find((e) => e.name === 'members_and_subscriptions');
    if (report === undefined ||
        report.status !== 'complete' ||
        report.expected !== members.length ||
        report.present !== members.length) {
        throw new BundleRefusedError('the manifest does not say members were read in full and matching the members list');
    }
    const jsonEmails = members.map(emailOf);
    if (jsonEmails.some((e) => e === '') || new Set(jsonEmails).size !== jsonEmails.length) {
        throw new BundleRefusedError(`${MEMBERS_ENTRY} has a member with no email or a repeated one`);
    }
    const csv = csvEmails(membersCsv);
    if (csv.length !== members.length || !sameSet(csv, jsonEmails)) {
        throw new BundleRefusedError(`${MEMBERS_CSV_ENTRY} holds ${csv.length} members and ${MEMBERS_ENTRY} holds ${members.length}, or they are not the same people`);
    }
    const memberTiers = members.flatMap((m) => {
        const tierSlugs = tierSlugsOf(m);
        return tierSlugs.length === 0
            ? []
            : [{ sourceId: typeof m.id === 'string' ? m.id : '', email: emailOf(m), tierSlugs }];
    });
    const dangling = manifest.mediaFiles
        ?.danglingReferences;
    return {
        contentJson,
        membersCsv,
        counts: { ...contentRows(contentJson), members: members.length },
        memberTiers,
        mediaFiles: verifyMediaEntries(files, manifest, streamed),
        members,
        newsletters: newslettersOf(contentJson),
        danglingReferences: Array.isArray(dangling)
            ? dangling.filter((d) => typeof d === 'string')
            : [],
    };
}

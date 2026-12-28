/**
 * The files the import touches inside the container: the start marker, and the site's media folders.
 * The marker is created exclusively and synced, and rewritten atomically (a temporary file, synced,
 * then renamed over it), so a kill leaves the old marker or the new one and never half of either.
 */
import { open, readdir, readFile, rename, rm, stat } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { parseMarker } from './siteImportMarker.js';
/** The folders Ghost's upload routes write into, under the site's content folder. */
export const MEDIA_FOLDERS = ['images', 'media', 'files'];
async function writeSynced(path, text, flag) {
    const handle = await open(path, flag);
    try {
        await handle.writeFile(text, 'utf8');
        await handle.sync();
    }
    finally {
        await handle.close();
    }
}
async function syncDirectory(path) {
    const handle = await open(dirname(path), 'r');
    try {
        await handle.sync();
    }
    finally {
        await handle.close();
    }
}
/** Every file under the media folders, as a path relative to the content folder, in a fixed order. */
export async function listMedia(contentDir) {
    const out = [];
    const walk = async (relative) => {
        let entries;
        try {
            entries = await readdir(join(contentDir, relative), { withFileTypes: true });
        }
        catch (error) {
            if (error.code === 'ENOENT')
                return;
            throw error;
        }
        for (const entry of entries) {
            const next = `${relative}/${entry.name}`;
            if (entry.isDirectory())
                await walk(next);
            else
                out.push(next);
        }
    };
    for (const folder of MEDIA_FOLDERS)
        await walk(folder);
    return out.sort();
}
/** Deletes every media file the baseline does not name; folders are left in place. */
export async function removeMediaNotIn(contentDir, keep) {
    const kept = new Set(keep);
    for (const relative of await listMedia(contentDir)) {
        if (!kept.has(relative))
            await rm(join(contentDir, relative), { force: true });
    }
}
export function markerFile(path, contentDir) {
    return {
        async exists() {
            try {
                await stat(path);
                return true;
            }
            catch (error) {
                if (error.code === 'ENOENT')
                    return false;
                throw error;
            }
        },
        async read() {
            try {
                return parseMarker(await readFile(path, 'utf8'));
            }
            catch (error) {
                if (error.code === 'ENOENT')
                    return undefined;
                throw error;
            }
        },
        async writeExclusive(record) {
            const full = {
                ...record,
                baseline: { ...record.baseline, files: await listMedia(contentDir) },
            };
            try {
                await writeSynced(path, JSON.stringify(full), 'wx');
                await syncDirectory(path);
                return true;
            }
            catch (error) {
                if (error.code === 'EEXIST')
                    return false;
                throw error;
            }
        },
        async replace(record) {
            const temporary = `${path}.next`;
            await writeSynced(temporary, JSON.stringify(record), 'w');
            await rename(temporary, path);
            await syncDirectory(path);
        },
        async markPassed(counts) {
            const record = await this.read();
            if (record === undefined)
                throw new Error('the marker is gone');
            await this.replace({ ...record, passed: counts });
        },
        async remove() {
            await rm(path, { force: true });
            await syncDirectory(path);
        },
    };
}

/**
 * The one place the decrypted bundle may touch the container's disk, when the host pipes it in on
 * standard input. The folder is this program's alone, and a file in it is named for the process that
 * made it, so a start of any verb can tell a file whose maker is gone (a kill -9, which nothing can
 * catch) from one whose maker is still copying. The file is made 0600 in a 0700 folder and removed on
 * every way out the process can take, and by the next start if it could take none.
 */
import { randomBytes } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { pipeline } from 'node:stream/promises';
export const SPOOL_DIR = '/tmp/site-import-spool';
/** True when a process with this id exists (a process of another user still counts as there). */
export function processAlive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    }
    catch (error) {
        return error.code === 'EPERM';
    }
}
/** Where this process's copy goes. Chosen before the copy begins, so a stop can remove it at any moment. */
export function spoolTarget(dir, pid = process.pid) {
    return join(dir, `${String(pid)}-${randomBytes(8).toString('hex')}.tar`);
}
/** Removes every file in the folder whose maker is gone. A name that is not ours is removed too. */
export async function sweepSpool(dir, alive = processAlive) {
    let names;
    try {
        names = await readdir(dir);
    }
    catch (error) {
        if (error.code === 'ENOENT')
            return;
        throw error;
    }
    for (const name of names) {
        const pid = /^(\d+)-[0-9a-f]+\.tar$/.exec(name)?.[1];
        if (pid !== undefined && alive(Number(pid)))
            continue;
        await rm(join(dir, name), { force: true });
    }
}
/** Copies the source into the target once. A copy that fails part way is removed before the failure is raised. */
export async function spoolInto(source, target, dir) {
    await mkdir(dir, { recursive: true, mode: 0o700 });
    try {
        await pipeline(createReadStream(source), createWriteStream(target, { mode: 0o600 }));
    }
    catch (error) {
        await rm(target, { force: true });
        throw error;
    }
}

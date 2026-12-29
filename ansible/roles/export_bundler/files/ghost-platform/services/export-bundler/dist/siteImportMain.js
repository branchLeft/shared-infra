/**
 * What the site entry point does, given its argument list and a way to reach Ghost's own database
 * connection. The entry point (`siteImportCli.ts`) only supplies the real connection and the exit.
 * Output is counts and the upload map only; a failure names the step, never a secret.
 */
import { rmSync } from 'node:fs';
import { rm, stat } from 'node:fs/promises';
import { markerFile, removeMediaNotIn } from './siteImportFiles.js';
import { SPOOL_DIR, spoolInto, spoolTarget, sweepSpool } from './siteImportSpool.js';
import { resetImport, ResetRefusedError } from './siteImportReset.js';
import { stateLine } from './siteImportState.js';
import { deleteRowsNotIn } from './siteImportRows.js';
import { finishRun } from './siteImportCleanup.js';
import { runSiteImport } from './siteImportRunner.js';
import { SiteImportError } from './siteImportGuard.js';
import { adminToken, ghostSiteHttp } from './siteImportHttp.js';
import { databaseOf } from './siteImportDatabase.js';
import { args, modeOf, need, settleOf } from './siteImportArgs.js';
export const CORE = '/var/lib/ghost/current/core/server';
export const CONTENT_DIR = '/var/lib/ghost/content';
export const DEFAULT_MARKER = `${CONTENT_DIR}/data/site-import.marker`;
const MIGRATION_KEY_SLUG = 'self-serve-migration';
/** The rows the import writes, with the tables a reset empties: every member, and what the baseline does not name. */
const BASELINE_TABLES = ['posts', 'tags', 'newsletters', 'labels'];
/** `--reset --promotion ID`: empties the earlier import of this site; exit 0 when the site waits for an import again. */
async function resetMain(connect, values) {
    const knex = connect();
    const marker = markerFile(values.get('marker') ?? DEFAULT_MARKER, CONTENT_DIR);
    try {
        const db = databaseOf(knex.client.database(), (run) => knex.transaction(run), knex, CONTENT_DIR);
        await resetImport(need(values, 'promotion'), {
            readMarker: () => marker.read(),
            writeMarker: (record) => marker.replace(record),
            removeMarker: () => marker.remove(),
            siteState: () => db.siteState(),
            counts: () => db.counts(),
            removeRows: async (baseline) => {
                const schema = knex.client.database();
                await knex.transaction(async (trx) => {
                    const rows = trx;
                    await deleteRowsNotIn(rows, schema, 'members', []);
                    for (const name of BASELINE_TABLES) {
                        await deleteRowsNotIn(rows, schema, name, baseline[name]);
                    }
                });
            },
            removeFiles: (baseline) => removeMediaNotIn(CONTENT_DIR, baseline.files),
        });
    }
    finally {
        await knex.destroy();
    }
}
/** `--site-state`: the counts and newest change time the host compares with the import's record. */
async function stateMain(connect) {
    const knex = connect();
    try {
        const db = databaseOf(knex.client.database(), (run) => knex.transaction(run), knex, CONTENT_DIR);
        return stateLine(await db.counts(), await db.newestChange(), await db.tableHashes());
    }
    finally {
        await knex.destroy();
    }
}
/** `--site-private`: `private` while nothing has used the site (its owner has never signed in), else `public`. */
async function privateMain(connect) {
    const knex = connect();
    try {
        const db = databaseOf(knex.client.database(), (run) => knex.transaction(run), knex, CONTENT_DIR);
        return (await db.siteState()).ownerSignedIn ? 'public\n' : 'private\n';
    }
    finally {
        await knex.destroy();
    }
}
/** The import: reads a bundle (a file, or streamed into the spool), runs it, and reports the counts. */
async function importMain(connect, values) {
    const siteUrl = need(values, 'site-url');
    const markerPath = need(values, 'marker');
    const given = need(values, 'bundle');
    // The file this run owns is chosen, and a stop made able to remove it, before a byte is copied.
    const regular = (await stat(given)).isFile();
    const bundlePath = regular ? given : spoolTarget(SPOOL_DIR);
    // A stop ends the process at once: the copy is removed first, and nothing further is written.
    const stopNow = () => {
        try {
            rmSync(bundlePath, { force: true });
        }
        finally {
            process.kill(process.pid, 'SIGKILL');
        }
    };
    process.once('SIGTERM', stopNow);
    process.once('SIGINT', stopNow);
    const knex = connect();
    try {
        if (!regular)
            await spoolInto(given, bundlePath, SPOOL_DIR);
        const keyRow = await knex('api_keys as k')
            .join('integrations as i', 'i.id', 'k.integration_id')
            .where({ 'i.slug': MIGRATION_KEY_SLUG, 'k.type': 'admin' })
            .first('k.id as id', 'k.secret as secret');
        if (typeof keyRow?.id !== 'string' || typeof keyRow.secret !== 'string') {
            throw new Error('the migration key is not in the site');
        }
        // Signed per request: a token lives five minutes, and a run may take longer.
        const keyId = keyRow.id;
        const keySecret = keyRow.secret;
        const sign = () => adminToken(keyId, keySecret, Math.floor(Date.now() / 1000));
        const marker = markerFile(markerPath, CONTENT_DIR);
        const report = await runSiteImport({
            bundle: { file: bundlePath },
            db: databaseOf(knex.client.database(), (run) => knex.transaction(run), knex, CONTENT_DIR),
            http: ghostSiteHttp({ siteUrl, sign }),
            marker,
            identity: { promotion: values.get('promotion') ?? null },
            mediaBase: need(values, 'media-base'),
            demoAddress: need(values, 'demo-address'),
            ...settleOf(values.get('settle-seconds')),
        });
        return `${JSON.stringify(report)}\n`;
    }
    finally {
        // The plaintext bundle does not outlive the run, on success or failure.
        await finishRun(
        // Only a file this run owns is removed: the host's `/dev/stdin` is never the path.
        () => rm(bundlePath, { force: true }), () => knex.destroy());
    }
}
/**
 * Runs one call: the mode its first flag names (or the import), with its output written to stdout.
 * Resolves on success; rejects with the failure, which `failureOf` turns into a message and exit code.
 */
export async function runCli(argv, connect, write = (text) => process.stdout.write(text)) {
    const { mode, rest } = modeOf(argv);
    const values = args(rest);
    // First, whatever a process that could not clean up after itself left behind.
    await sweepSpool(SPOOL_DIR);
    const run = {
        reset: async () => {
            await resetMain(connect, values);
            return undefined;
        },
        state: () => stateMain(connect),
        private: () => privateMain(connect),
        import: () => importMain(connect, values),
    };
    const out = await run[mode]();
    if (out !== undefined)
        write(out);
}
/** What a failure prints to stderr, and the exit code it ends the process with. */
export function failureOf(error) {
    if (error instanceof ResetRefusedError) {
        return { message: `refused: ${error.reason}\n`, exitCode: 2 };
    }
    if (error instanceof SiteImportError) {
        return {
            message: `site import refused at ${error.step}: ${error.reason}\n`,
            exitCode: 1,
        };
    }
    const name = error instanceof Error ? error.name : 'unknown failure';
    return { message: `site import failed: ${name}\n`, exitCode: 1 };
}

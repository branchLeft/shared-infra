#!/usr/bin/env node
import { rmSync } from 'node:fs';
import { approvalFromArgv } from './containerExport/approval.js';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runApprovedExport } from './containerExport/approvedExport.js';
import { createFileDrainFlag } from './drainFlag.js';
import { createDrainFlagStore, flagPathFor } from './drainFlagStore.js';
import { createDockerContainerRunner, GHOST_CONTENT_DIR, startup, } from './containerRunner.js';
import { createContainerMediaSource } from './mediaSource.js';
import { DEFAULT_UPLOAD_CEILING_BYTES } from './mediaTree.js';
import { createHttpMediaProbe } from './mediaManifest.js';
import { createHttpGhostExportClient } from './ghostExportClient.js';
import { createHttpGhostProbe } from './ghostProbe.js';
import { createFileAuditLog } from './auditLog.js';
import { cleanupErrorsOf, describeCleanupErrors, ExportCleanupError, runExport, } from './exportRunner.js';
import { createPromptedTokenSource } from './operatorToken.js';
import { createDockerStatusProbe } from './supportAccountProbe.js';
import { parseSupportGrant } from './supportGrant.js';
import { processCleanup } from './cleanup.js';
import { createMysqlScratch, createSqliteScratch, databaseTargetOf } from './scratchDatabase.js';
import { isolateExportColour } from './colourIsolation.js';
import { bindTenant, loadComposeConfig, mediaBaseUrlOf, parseComposeConfig, parseDescriptorFacts, TenantConfigError, } from './tenantConfig.js';
const RETIRED_FLAGS = [
    '--env',
    '--tenant-id',
    '--image',
    '--volume',
    '--mount-path',
    '--break-glass-identity',
];
function flagValue(argv, name) {
    const idx = argv.indexOf(`--${name}`);
    return idx >= 0 ? argv[idx + 1] : undefined;
}
function requireFlag(argv, name) {
    const value = flagValue(argv, name);
    if (!value)
        throw new Error(`missing required flag --${name}`);
    return value;
}
function parseCeiling(value) {
    if (value === undefined)
        return DEFAULT_UPLOAD_CEILING_BYTES;
    if (!/^[1-9][0-9]{0,15}$/.test(value)) {
        throw new Error('--upload-ceiling-bytes must be a positive whole number');
    }
    return Number(value);
}
export function parseArgs(argv) {
    // First, so a missing grant is refused before any other flag is read.
    const grant = parseSupportGrant(flagValue(argv, 'grant-lane'), flagValue(argv, 'grant-reference'));
    const retired = RETIRED_FLAGS.find((flag) => argv.includes(flag));
    if (retired) {
        throw new TenantConfigError(`${retired} is not accepted: the tenant's environment, image, volumes and support ` +
            `identity come from its own rendered stack`);
    }
    // A flag with no value is refused, never read as absent: absent would fall
    // back to the descriptor's own recipient.
    const promotionRecipient = flagValue(argv, 'promotion-recipient');
    if (argv.includes('--promotion-recipient') &&
        (promotionRecipient === undefined || promotionRecipient.startsWith('--'))) {
        throw new TenantConfigError('--promotion-recipient has no value');
    }
    const approval = approvalFromArgv(argv, flagValue);
    const ageRecipient = requireFlag(argv, 'age-recipient');
    const liveColour = flagValue(argv, 'live-colour');
    const liveHostname = flagValue(argv, 'live-hostname');
    if (approval !== undefined && liveColour !== 'a' && liveColour !== 'b')
        throw new TenantConfigError('an approved export needs --live-colour a or b');
    if (approval !== undefined && (liveHostname === undefined || liveHostname === ''))
        throw new TenantConfigError('an approved export needs --live-hostname');
    if (approval !== undefined) {
        // An approved export is encrypted only to the approval's recipient, under a consented grant.
        if (grant.lane !== 'consented')
            throw new TenantConfigError('an approved export needs a consented grant');
        if (ageRecipient !== approval.recipientKey)
            throw new TenantConfigError('--age-recipient is not the approved recipient');
        if (promotionRecipient !== undefined && promotionRecipient !== approval.recipientKey)
            throw new TenantConfigError('--promotion-recipient is not the approved recipient');
    }
    return {
        grant,
        ...(approval === undefined ? {} : { approval }),
        ...(liveColour === undefined ? {} : { liveColour }),
        ...(liveHostname === undefined ? {} : { liveHostname }),
        descriptorPath: requireFlag(argv, 'descriptor'),
        stackDir: flagValue(argv, 'stack-dir'),
        secretsEnv: flagValue(argv, 'secrets-env'),
        imageEnv: flagValue(argv, 'image-env'),
        ageRecipient,
        promotionRecipient,
        requestedBy: requireFlag(argv, 'requested-by'),
        deliveredTo: requireFlag(argv, 'delivered-to'),
        destDir: requireFlag(argv, 'dest-dir'),
        flagDir: requireFlag(argv, 'flag-dir'),
        auditLogPath: requireFlag(argv, 'audit-log'),
        loopbackPort: Number(requireFlag(argv, 'loopback-port')),
        erasureDate: requireFlag(argv, 'erasure-date'),
        carryMediaFiles: argv.includes('--carry-media-files'),
        uploadCeilingBytes: parseCeiling(flagValue(argv, 'upload-ceiling-bytes')),
    };
}
export async function main(argv, deps = {}) {
    const dockerCommand = deps.dockerCommand ?? 'docker';
    // First, before anything that can create a resource: a Ctrl-C at any later
    // point removes whatever the run has created (colour, scratch copy, network,
    // env files) before the process exits, and a Docker engine older than 28 is
    // refused. test/unit/cli.test.ts proves this call is made and made first.
    await startup({ dockerCommand, signalTarget: deps.signalTarget });
    const opts = parseArgs(argv);
    if (opts.approval !== undefined) {
        // The approved route: the demo's own container, never the break-glass client below.
        const program = await readFile(deps.programPath ?? fileURLToPath(new URL('./containerExport/program.js', import.meta.url)), 'utf8');
        const result = await runApprovedExport({
            dockerCommand,
            program,
            mediaProbe: createHttpMediaProbe(10_000),
            auditLog: createFileAuditLog(opts.auditLogPath),
            nowIso: () => new Date().toISOString(),
        }, {
            approval: opts.approval,
            grant: opts.grant,
            requestedBy: opts.requestedBy,
            deliveredTo: opts.deliveredTo,
            destDir: opts.destDir,
            erasureDate: opts.erasureDate,
            carryMediaFiles: opts.carryMediaFiles,
            uploadCeilingBytes: opts.uploadCeilingBytes,
            live: {
                port: opts.loopbackPort,
                colour: opts.liveColour ?? '',
                hostname: opts.liveHostname ?? '',
            },
        });
        reportExport(result, (line) => console.log(line));
        return;
    }
    let descriptorJson;
    try {
        descriptorJson = JSON.parse(await readFile(opts.descriptorPath, 'utf8'));
    }
    catch {
        throw new TenantConfigError(`the descriptor at ${opts.descriptorPath} is not readable JSON`);
    }
    const descriptor = parseDescriptorFacts(descriptorJson);
    const slug = descriptor.slug;
    const runtime = parseComposeConfig(await loadComposeConfig({
        composeFile: join(opts.stackDir ?? `/opt/branchleft/${slug}`, 'compose.yml'),
        envFiles: [
            opts.secretsEnv ?? `/etc/branchleft/${slug}.env`,
            opts.imageEnv ?? `/etc/branchleft/${slug}.image.env`,
        ],
    }, dockerCommand));
    const ageRecipient = bindTenant(descriptor, runtime, opts.ageRecipient, opts.promotionRecipient === undefined
        ? null
        : { recipient: opts.promotionRecipient, grantLane: opts.grant.lane });
    const colourId = `${slug}-export-${process.pid}`;
    // runExport clears the flag itself on every normal exit; this covers a signal.
    processCleanup.register(`drain flag ${colourId}`, () => rmSync(flagPathFor(opts.flagDir, colourId), { force: true }));
    const volumes = runtime.volumes.map((v) => ({
        volume: v.source,
        mountPath: v.target,
        readOnly: v.readOnly,
    }));
    const liveDatabase = databaseTargetOf(runtime.env);
    const scratch = liveDatabase.kind === 'mysql'
        ? createMysqlScratch({
            runId: colourId,
            live: liveDatabase,
            liveUser: runtime.env.database__connection__user ?? '',
            livePassword: runtime.env.database__connection__password ?? '',
            liveUsesTls: Object.keys(runtime.env).some((k) => k.startsWith('database__connection__ssl')),
        }, { dockerCommand })
        : createSqliteScratch({
            runId: colourId,
            image: runtime.image,
            tenantVolumes: volumes,
            live: liveDatabase,
            owner: runtime.user,
        }, { dockerCommand });
    const container = { user: runtime.user, volumes };
    let mediaTree;
    if (opts.carryMediaFiles) {
        const content = volumes.find((v) => v.mountPath === GHOST_CONTENT_DIR);
        if (content === undefined) {
            throw new TenantConfigError(`the rendered stack mounts no volume at ${GHOST_CONTENT_DIR}`);
        }
        mediaTree = {
            source: createContainerMediaSource({ runId: colourId, image: runtime.image, user: runtime.user, volume: content.volume }, { dockerCommand }),
            uploadCeilingBytes: opts.uploadCeilingBytes,
        };
    }
    const result = await runExport({
        drainFlags: createDrainFlagStore(opts.flagDir),
        readDrainFlag: (id) => createFileDrainFlag(flagPathFor(opts.flagDir, id)),
        supportAccount: createDockerStatusProbe({ ...container, image: runtime.image }, runtime.env, dockerCommand),
        scratch,
        containerRunner: createDockerContainerRunner({
            ...container,
            containerName: colourId,
            image: runtime.image,
            loopbackPort: opts.loopbackPort,
            network: null,
        }, dockerCommand),
        probe: createHttpGhostProbe(2000),
        exportClient: createHttpGhostExportClient(createPromptedTokenSource(process.stdin, process.stderr, `export-bundler: the export colour is up. Mint a break-glass token now for tenant ` +
            `"${slug}", identity ${runtime.supportIdentity}, lifetime 600s or less, ` +
            `and paste it on one line:`), 10_000),
        mediaProbe: createHttpMediaProbe(10_000),
        auditLog: createFileAuditLog(opts.auditLogPath),
        nowIso: () => new Date().toISOString(),
        healthTimeoutMs: 60_000,
        healthPollIntervalMs: 500,
    }, {
        tenantId: slug,
        requestedBy: opts.requestedBy,
        deliveredTo: opts.deliveredTo,
        colourId,
        destDir: opts.destDir,
        grant: opts.grant,
        supportIdentity: runtime.supportIdentity,
        ageRecipient,
        colourBaseEnv: isolateExportColour(runtime.env),
        liveDatabase,
        media: {
            baseUrl: mediaBaseUrlOf(runtime.env),
            erasureDate: opts.erasureDate,
        },
        ...(mediaTree === undefined ? {} : { mediaTree }),
    });
    reportExport(result, (line) => console.log(line));
}
/** Exit code when the export succeeded but a teardown step failed; the code a failed signal cleanup uses. */
export const EXIT_CLEANUP_FAILED = 70;
/**
 * Prints the result, then refuses to call the run clean. The archive, its
 * sha256 and the manifest are printed first, because they exist and are
 * audited whatever teardown did; a teardown failure then raises
 * ExportCleanupError so the process exits non-zero with the leftover named.
 */
export function reportExport(result, out) {
    out(`export-bundler: wrote ${result.archivePath}`);
    out(`export-bundler: sha256 ${result.archiveSha256}`);
    out(`export-bundler: manifest ${result.manifestPath}`);
    out(`export-bundler: complete ${String(result.manifest.complete)}`);
    if (result.cleanupErrors !== undefined && result.cleanupErrors.length > 0) {
        throw new ExportCleanupError(result, result.cleanupErrors);
    }
}
/** The lines written to stderr for a run that did not end clean: the error, then any teardown failures. */
export function failureLines(err) {
    const error = err;
    const lines = [`export-bundler: ${error.name}: ${error.message}`];
    // ExportCleanupError already names its failures in its own message.
    if (!(err instanceof ExportCleanupError)) {
        const attached = cleanupErrorsOf(err);
        if (attached.length > 0) {
            lines.push(`export-bundler: and then ${describeCleanupErrors(attached)}`);
        }
    }
    return lines;
}
export function exitCodeFor(err) {
    return err instanceof ExportCleanupError ? EXIT_CLEANUP_FAILED : 1;
}
if (import.meta.url === `file://${process.argv[1]}`) {
    main(process.argv.slice(2)).catch((err) => {
        for (const line of failureLines(err))
            console.error(line);
        process.exitCode = exitCodeFor(err);
    });
}

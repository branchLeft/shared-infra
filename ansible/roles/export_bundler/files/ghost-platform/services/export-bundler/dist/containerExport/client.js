import { spawn } from 'node:child_process';
import { parseSupportGrant } from '../supportGrant.js';
/** No approval, or a grant that does not parse: nothing was read. */
export class ContainerExportConsentError extends Error {
    constructor(reason) {
        super(`refused: ${reason}; nothing was read from the container`);
        this.name = 'ContainerExportConsentError';
    }
}
/** The envelope's rows do not match the count the database holds: a part is incomplete. */
export class ContainerExportIncompleteError extends Error {
    part;
    read;
    expected;
    constructor(part, read, expected) {
        super(`${part}: read ${read} rows of ${expected} the database holds; the export is incomplete`);
        this.part = part;
        this.read = read;
        this.expected = expected;
        this.name = 'ContainerExportIncompleteError';
    }
}
/**
 * `docker exec -i <container> node ... -`: the program is read from standard input; the gate travels
 * as a base64 argument, checked by the program against the container's own identity.
 */
export function dockerExecRunner(container) {
    return (program, gate) => new Promise((resolve, reject) => {
        const encoded = Buffer.from(JSON.stringify(gate), 'utf8').toString('base64');
        const child = spawn('docker', [
            'exec',
            '-i',
            container,
            'node',
            '--input-type=module',
            '-',
            '--container-export',
            '--gate',
            encoded,
        ], { stdio: ['pipe', 'pipe', 'pipe'] });
        let stdout = '';
        let stderr = '';
        child.stdout.setEncoding('utf8').on('data', (chunk) => (stdout += chunk));
        child.stderr.setEncoding('utf8').on('data', (chunk) => (stderr += chunk));
        child.on('error', reject);
        child.on('close', (code) => {
            if (code === 0)
                resolve(stdout);
            else
                reject(new Error(`container export exited ${code}: ${stderr.trim().slice(0, 300)}`));
        });
        child.stdin.end(program);
    });
}
/**
 * The members report, checked before any part is written: the counts must add up. Every member read
 * is carried or left out on purpose, and the suppressed ones are a part of those carried.
 *
 * Raises:
 *   ContainerExportIncompleteError: the report is absent, or its counts do not add up.
 */
export function checkMembersReport(report, read) {
    const r = report;
    const numbers = r &&
        ['read', 'carried', 'suppressed', 'leftOut'].every((k) => typeof r[k] === 'number');
    if (!numbers)
        throw new ContainerExportIncompleteError('members-report', 0, read);
    const counts = r;
    const { read: reported, carried, suppressed, leftOut } = counts;
    if (reported !== read || carried + leftOut !== reported || suppressed > carried)
        throw new ContainerExportIncompleteError('members-report', carried + leftOut, reported);
}
function parseEnvelope(text) {
    const parsed = JSON.parse(text);
    for (const key of [
        'contentJson',
        'membersCsv',
        'membersJson',
        'commentsJson',
        'commentReportsJson',
        'postAnalyticsCsv',
    ]) {
        if (typeof parsed[key] !== 'string')
            throw new Error(`container envelope has no ${key}`);
    }
    for (const key of ['membersTotal', 'commentsTotal', 'commentReportsTotal']) {
        if (typeof parsed[key] !== 'number')
            throw new Error(`container envelope has no ${key}`);
    }
    checkMembersReport(parsed.membersReport, parsed.membersTotal ?? -1);
    return parsed;
}
function fileOf(filename, contentType, body) {
    return { filename, contentType, body: Buffer.from(body, 'utf8') };
}
function collectionOf(part, items, total) {
    if (!Array.isArray(items))
        throw new Error(`container envelope: ${part} is not a list`);
    if (items.length !== total)
        throw new ContainerExportIncompleteError(part, items.length, total);
    return { items: items, total };
}
/**
 * The GhostExportClient the demo's export uses. The envelope is read once; each
 * fetch answers from it, and a part whose rows fall short of the database's own
 * count is refused, never handed on as complete.
 */
export function createContainerExportClient(options) {
    if (options.grant === undefined) {
        throw new ContainerExportConsentError('no support grant is in force');
    }
    try {
        parseSupportGrant(options.grant.lane, options.grant.reference);
    }
    catch (err) {
        throw new ContainerExportConsentError(err instanceof Error ? err.message : 'the grant is malformed');
    }
    if (options.approval === undefined) {
        throw new ContainerExportConsentError('no approval gate is wired; the owner approval is not verified');
    }
    const approval = options.approval;
    let envelope;
    // Checked before the first read, and once per export: a gate that throws stops the export.
    const read = () => {
        envelope ??= approval
            .verify(options.binding)
            .then(() => options.run(options.program, {
            slug: options.binding.demoSlot,
            demoId: options.binding.demoId,
            promotionId: options.binding.promotionId,
            attemptId: options.binding.attemptId,
            recipient: options.binding.recipientKey,
        }))
            .then(parseEnvelope)
            .catch((err) => {
            // A run that failed keeps nothing: the next call starts again, from nothing read.
            envelope = undefined;
            throw err;
        });
        return envelope;
    };
    return {
        fetchContentAndSettings: async () => fileOf('ghost.json', 'application/json', (await read()).contentJson),
        fetchPostAnalytics: async () => fileOf('ghost.analytics.csv', 'text/csv', (await read()).postAnalyticsCsv),
        fetchMembersCsv: async () => fileOf('members.csv', 'text/csv', (await read()).membersCsv),
        fetchMembers: async () => {
            const e = await read();
            const members = JSON.parse(e.membersJson).members;
            return collectionOf('members', members, e.membersTotal);
        },
        fetchComments: async () => {
            const e = await read();
            const comments = JSON.parse(e.commentsJson).comments;
            return collectionOf('comments', comments, e.commentsTotal);
        },
        fetchCommentReports: async (_baseUrl, commentId) => {
            const e = await read();
            const reports = JSON.parse(e.commentReportsJson)
                .reports;
            const mine = (reports ?? []).filter((r) => String(r.comment_id) === commentId);
            return { items: mine, total: mine.length };
        },
    };
}

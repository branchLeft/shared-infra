/**
 * The upload half of a promotion: every media file a demo's exported content
 * references goes once through the tenant's own Ghost upload routes (images to
 * the images route, everything else to the files route), so each one passes
 * the tenant's scanner. The answers come back as an UploadMap, the shape
 * `rewriteExport` takes.
 *
 * Restart: the caller passes in the answers a previous run recorded. A file
 * already recorded whose address still answers is skipped; anything else is
 * uploaded. The caller keeps the returned map as its record between runs.
 *
 * Pure with respect to I/O: the uploader and the address check are injected,
 * and nothing here reads or writes a file (a file's bytes are only streamed by the uploader).
 */
/**
 * The scanner refused a file. The run stops at once. `uploads` holds the
 * answers gathered before the refusal, so the caller can record them.
 */
export class ScannerRefusedError extends Error {
    rel;
    status;
    detail;
    uploads;
    constructor(rel, status, detail, uploads) {
        super(`refused by the scanner: ${JSON.stringify(rel)} answered ${String(status)}: ${detail}`);
        this.name = 'ScannerRefusedError';
        this.rel = rel;
        this.status = status;
        this.detail = detail;
        this.uploads = uploads;
    }
}
/** Images to the images route, video and audio to the media route, every other file to the files route. */
function routeOf(rel) {
    if (rel.startsWith('images/'))
        return 'images';
    if (rel.startsWith('media/'))
        return 'media';
    return 'files';
}
function filenameOf(rel) {
    return rel.slice(rel.lastIndexOf('/') + 1);
}
export async function uploadPromotionMedia(options) {
    const referenced = new Set(options.referenced);
    const byRel = new Map(options.files.map((file) => [file.rel, file]));
    const uploads = new Map(options.recorded);
    const failed = [];
    let uploaded = 0;
    let skipped = 0;
    for (const rel of [...referenced].sort()) {
        const recordedUrl = uploads.get(rel);
        if (recordedUrl !== undefined && (await options.answersAt(recordedUrl))) {
            skipped += 1;
            continue;
        }
        const file = byRel.get(rel);
        if (file === undefined) {
            failed.push({ rel, reason: 'referenced by the export but not in the carried media' });
            continue;
        }
        const answer = await options.uploader({
            route: routeOf(rel),
            rel,
            filename: filenameOf(rel),
            size: file.size,
            open: file.open,
        });
        if (answer.ok === false) {
            if (answer.refusedByScanner) {
                throw new ScannerRefusedError(rel, answer.status, answer.detail, new Map(uploads));
            }
            failed.push({ rel, reason: `upload answered ${String(answer.status)}: ${answer.detail}` });
            continue;
        }
        uploads.set(rel, answer.url);
        uploaded += 1;
    }
    const unreferenced = options.files.filter((file) => !referenced.has(file.rel)).length;
    return { uploads, failed, uploaded, skipped, unreferenced };
}

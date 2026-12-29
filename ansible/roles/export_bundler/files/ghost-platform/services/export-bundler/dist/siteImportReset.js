import { FRESH_SITE } from './siteImportGuard.js';
export class ResetRefusedError extends Error {
    reason;
    constructor(reason) {
        super(reason);
        this.name = 'ResetRefusedError';
        this.reason = reason;
    }
}
function sameCounts(a, b) {
    return a.posts === b.posts && a.pages === b.pages && a.members === b.members;
}
/** Empties the earlier import of the site. Resolves when the site waits for an import again. */
export async function resetImport(promotion, ports) {
    const marker = await ports.readMarker();
    if (marker === undefined)
        throw new ResetRefusedError('no-earlier-import');
    // Whoever is resuming, the owner must still not have signed in: a reset begun before the owner
    // signed in must not delete what the owner has since made.
    const before = await ports.siteState();
    if (marker.resetting !== null) {
        // A reset already begun is finished, for the request that began it only.
        if (marker.resetting.promotion !== promotion)
            throw new ResetRefusedError('other-request');
        if (before.ownerSignedIn !== false)
            throw new ResetRefusedError('site-published');
    }
    else {
        if (marker.passed === null)
            throw new ResetRefusedError('no-earlier-import');
        if (marker.promotion !== null && marker.promotion !== promotion) {
            throw new ResetRefusedError('other-request');
        }
        const counts = await ports.counts();
        if (before.ownerSignedIn !== false || !sameCounts(counts, marker.passed)) {
            throw new ResetRefusedError('site-published');
        }
        await ports.writeMarker({ ...marker, resetting: { promotion } });
    }
    await ports.removeRows(marker.baseline);
    await ports.removeFiles(marker.baseline);
    const after = await ports.counts();
    const state = await ports.siteState();
    if (after.posts !== FRESH_SITE.posts ||
        after.pages !== FRESH_SITE.pages ||
        after.members !== FRESH_SITE.members ||
        state.ownerSignedIn !== false) {
        throw new Error('the site did not read back as fresh');
    }
    await ports.removeMarker();
}

const EMPTY_BASELINE = {
    posts: [],
    tags: [],
    newsletters: [],
    labels: [],
    files: [],
};
export function newMarker(identity, baseline) {
    return { version: 1, ...identity, baseline, passed: null, resetting: null };
}
function strings(value) {
    return Array.isArray(value) ? value.filter((v) => typeof v === 'string') : [];
}
function textOrNull(value) {
    return typeof value === 'string' && value !== '' ? value : null;
}
/** The record a marker file holds, or `undefined` for a file that holds none (an empty or foreign marker). */
export function parseMarker(text) {
    let parsed;
    try {
        parsed = JSON.parse(text);
    }
    catch {
        return undefined;
    }
    if (typeof parsed !== 'object' || parsed === null)
        return undefined;
    const row = parsed;
    if (row.version !== 1)
        return undefined;
    const base = (row.baseline ?? EMPTY_BASELINE);
    const passed = row.passed;
    const resetting = row.resetting;
    return {
        version: 1,
        promotion: textOrNull(row.promotion),
        baseline: {
            posts: strings(base.posts),
            tags: strings(base.tags),
            newsletters: strings(base.newsletters),
            labels: strings(base.labels),
            files: strings(base.files),
        },
        passed: passed !== null &&
            passed !== undefined &&
            typeof passed.posts === 'number' &&
            typeof passed.pages === 'number' &&
            typeof passed.members === 'number'
            ? { posts: passed.posts, pages: passed.pages, members: passed.members }
            : null,
        resetting: resetting !== null && resetting !== undefined && typeof resetting.promotion === 'string'
            ? { promotion: resetting.promotion }
            : null,
    };
}

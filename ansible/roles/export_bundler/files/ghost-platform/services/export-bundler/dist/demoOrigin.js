/**
 * The one matcher for a demo's own origin. The rewrite replaces an origin with the placeholder,
 * and the final check looks for any origin it would have left: both use the same origin list and
 * the same pattern here, so they cannot disagree.
 */
/** Ghost listens on this port inside its container, and writes it into some fields. */
const GHOST_INTERNAL_PORT = 2368;
/**
 * Every spelling of the demo's own origin, from the demo's address: http and https, with the
 * port the address names, without a port, and with Ghost's internal port. Refuses an empty address, a non-http(s) one, and
 * one with a path other than `/`. Longest first where spellings overlap.
 */
export function demoOriginForms(demoAddress) {
    if (demoAddress.trim() === '')
        throw new TypeError('the demo address is empty');
    let url;
    try {
        url = new URL(demoAddress.trim());
    }
    catch {
        throw new TypeError('the demo address is not a URL');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        throw new TypeError('the demo address must be http or https');
    }
    if (url.pathname !== '/' || url.search !== '' || url.hash !== '') {
        throw new TypeError('the demo address must be an origin, with at most a trailing slash');
    }
    // Ghost writes its own internal port (2368, as the container listens) into some fields, so
    // that spelling is rewritten whatever the demo's public address names.
    const hosts = new Set([url.host, url.hostname, `${url.hostname}:${GHOST_INTERNAL_PORT}`]);
    const forms = [...hosts].flatMap((host) => [`https://${host}`, `http://${host}`, `//${host}`]);
    return forms.sort((a, b) => b.length - a.length);
}
/** What may follow an origin: the end, a path, query, fragment, port, quote, bracket, space or escape, or a sentence's punctuation. */
const ORIGIN_END = String.raw `(?=$|[/?#"'\s\[\]()<>\\&,;!]|:[0-9]|\.(?![A-Za-z0-9]))`;
/**
 * Matches a demo origin only where its host ends: nothing before it may extend the host to the
 * left, and nothing after it may extend the host to the right. Case-insensitive, not global.
 */
export function demoOriginPattern(origins) {
    const alternatives = origins.map((origin) => origin.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    return new RegExp(`(?<![A-Za-z0-9.-])(?:${alternatives.join('|')})${ORIGIN_END}`, 'i');
}
/** Replaces every demo origin the pattern matches. */
export function replaceDemoOrigins(text, origins, to) {
    if (origins.length === 0)
        return text;
    const pattern = demoOriginPattern(origins);
    return text.replace(new RegExp(pattern.source, 'gi'), to);
}

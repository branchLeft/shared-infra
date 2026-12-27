/**
 * The command line of the site importer: which mode a call asks for, its `--name value` pairs, and
 * the settle time. Pure, so the entry point can stay a bootstrap.
 */
/** The mode a call asks for: the host's verbs are flags, and a call with none is the import. */
export const MODES = {
    '--reset': 'reset',
    '--site-state': 'state',
    '--site-private': 'private',
};
export const USAGE = 'usage: [--reset --promotion ID | --site-state | --site-private] | --site-url --media-base --demo-address --bundle --marker [--promotion ID] [--settle-seconds]';
export function modeOf(argv) {
    const first = argv[0];
    return first !== undefined && first in MODES
        ? { mode: MODES[first], rest: argv.slice(1) }
        : { mode: 'import', rest: argv };
}
/** Parses `--name value` pairs; anything else is a usage error. */
export function args(argv) {
    const out = new Map();
    for (let i = 0; i < argv.length; i += 2) {
        const name = argv[i];
        const value = argv[i + 1];
        if (!name?.startsWith('--') || value === undefined) {
            throw new Error(USAGE);
        }
        out.set(name.slice(2), value);
    }
    return out;
}
export function need(values, name) {
    const value = values.get(name);
    if (value === undefined || value === '')
        throw new Error(`missing --${name}`);
    return value;
}
/** The time Ghost's background imports are given: 15 minutes unless the caller names fewer seconds. */
export function settleOf(seconds) {
    if (seconds === undefined)
        return {};
    const n = Number(seconds);
    if (!Number.isInteger(n) || n < 1)
        throw new Error('--settle-seconds is not a whole number');
    return { settle: { timeoutMs: n * 1000, intervalMs: 1000 } };
}

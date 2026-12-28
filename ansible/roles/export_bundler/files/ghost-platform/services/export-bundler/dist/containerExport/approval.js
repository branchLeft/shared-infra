/**
 * The approval the host passes the bundler: one definition of its fields, used by the CLI to read
 * the flags and by the container client to build the gate the program checks. The host's side
 * (shared-infra export_entry.py) sends these same flags, in this same spelling.
 */
/** The gate's fields, in the order the program names them. */
export const GATE_FIELD_NAMES = [
    'slug',
    'demoId',
    'promotionId',
    'attemptId',
    'recipient',
];
/** The flag each gate field is read from. */
export const APPROVAL_FLAGS = {
    slug: 'approval-slug',
    demoId: 'approval-demo-id',
    promotionId: 'approval-promotion',
    attemptId: 'approval-attempt',
    recipient: 'approval-recipient',
};
/**
 * The approval from the argument list, or undefined when no approval flag is given. A flag given
 * with no value, or an empty one, or only some of them, is refused.
 *
 * Raises:
 *   Error: a flag is missing, empty, or looks like another flag.
 */
export function approvalFromArgv(argv, flagValue) {
    const present = GATE_FIELD_NAMES.filter((field) => argv.includes(`--${APPROVAL_FLAGS[field]}`));
    if (present.length === 0)
        return undefined;
    const values = {};
    for (const field of GATE_FIELD_NAMES) {
        const value = flagValue(argv, APPROVAL_FLAGS[field]);
        if (value === undefined || value.trim() === '' || value.startsWith('--')) {
            throw new Error(`--${APPROVAL_FLAGS[field]} is missing or empty; the approval needs every field`);
        }
        values[field] = value;
    }
    return {
        demoSlot: values.slug ?? '',
        demoId: values.demoId ?? '',
        promotionId: values.promotionId ?? '',
        attemptId: values.attemptId ?? '',
        recipientKey: values.recipient ?? '',
    };
}

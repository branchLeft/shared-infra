const CHUNK = 500;
function chunks(items) {
    const out = [];
    for (let i = 0; i < items.length; i += CHUNK)
        out.push(items.slice(i, i + CHUNK));
    return out;
}
/** The tables whose rows hold a key to this table that the database would refuse to leave dangling. */
async function blockingChildren(db, schema, parent, cache) {
    const known = cache.get(parent);
    if (known !== undefined)
        return known;
    const rules = await db('information_schema.REFERENTIAL_CONSTRAINTS')
        .where({ CONSTRAINT_SCHEMA: schema, REFERENCED_TABLE_NAME: parent })
        .whereIn('DELETE_RULE', ['RESTRICT', 'NO ACTION'])
        .select('CONSTRAINT_NAME', 'TABLE_NAME');
    const names = new Set(rules.map((r) => `${String(r.TABLE_NAME)}/${String(r.CONSTRAINT_NAME)}`));
    const columns = await db('information_schema.KEY_COLUMN_USAGE')
        .where({ TABLE_SCHEMA: schema, REFERENCED_TABLE_NAME: parent })
        .select('CONSTRAINT_NAME', 'TABLE_NAME', 'COLUMN_NAME');
    const children = columns
        .filter((c) => names.has(`${String(c.TABLE_NAME)}/${String(c.CONSTRAINT_NAME)}`))
        .map((c) => ({ table: String(c.TABLE_NAME), column: String(c.COLUMN_NAME) }));
    cache.set(parent, children);
    return children;
}
/** Deletes these rows of `table` (by id), after the rows that block it. */
export async function deleteRowsById(db, schema, table, ids, cache = new Map()) {
    if (ids.length === 0)
        return;
    for (const child of await blockingChildren(db, schema, table, cache)) {
        for (const part of chunks(ids)) {
            const rows = await db(child.table).whereIn(child.column, part).select('id');
            await deleteRowsById(db, schema, child.table, rows.map((r) => String(r.id)), cache);
        }
    }
    for (const part of chunks(ids))
        await db(table).whereIn('id', part).del();
}
/** Deletes every row of `table` whose id the keep list does not name. */
export async function deleteRowsNotIn(db, schema, table, keep) {
    const all = (await db(table).select('id')).map((r) => String(r.id));
    const kept = new Set(keep);
    await deleteRowsById(db, schema, table, all.filter((id) => !kept.has(id)));
}

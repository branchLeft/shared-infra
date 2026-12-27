/**
 * The site's own database, as the importer reads and writes it: Ghost's connection, through the
 * query builder only (no SQL text). Each method is one question the runner or a host verb asks.
 */
import { randomBytes } from 'node:crypto';
import { changeTimes, fileTimes, tableHashes } from './siteImportState.js';
async function idsOf(table, name) {
    return (await table(name).select('id')).map((row) => String(row.id));
}
export function databaseOf(schema, inTransaction, table, contentDir) {
    return {
        async newestChange() {
            return [...(await changeTimes(table, schema)), ...(await fileTimes(contentDir))];
        },
        async tableHashes() {
            return tableHashes(table, schema);
        },
        async rowBaseline() {
            return {
                posts: await idsOf(table, 'posts'),
                tags: await idsOf(table, 'tags'),
                newsletters: await idsOf(table, 'newsletters'),
                labels: await idsOf(table, 'labels'),
            };
        },
        async setMemberNewsletters(assignments) {
            await inTransaction(async (trx) => {
                const members = assignments.map((a) => a.memberId);
                for (let i = 0; i < members.length; i += 500) {
                    await trx('members_newsletters')
                        .whereIn('member_id', members.slice(i, i + 500))
                        .del();
                }
                const rows = assignments.flatMap((a) => a.newsletterIds.map((newsletter) => ({
                    id: randomBytes(12).toString('hex'),
                    member_id: a.memberId,
                    newsletter_id: newsletter,
                })));
                for (let i = 0; i < rows.length; i += 500) {
                    await trx('members_newsletters').insert(rows.slice(i, i + 500));
                }
            });
        },
        async siteState() {
            const total = async (where) => {
                const query = table(where === undefined ? 'members' : 'posts');
                const found = await (where === undefined ? query : query.where(where)).count('* as n');
                return Number(found[0]?.n);
            };
            const members = await total(undefined);
            const posts = await total({ type: 'post' });
            const pages = await total({ type: 'page' });
            const owner = await table('users as u')
                .join('roles_users as ru', 'ru.user_id', 'u.id')
                .join('roles as r', 'r.id', 'ru.role_id')
                .where({ 'r.name': 'Owner' })
                .first('u.last_seen as seen');
            // No owner row, or one never seen, is refused by the guard: it is "not known".
            const ownerSignedIn = owner === undefined ? true : owner.seen !== null;
            return { members, posts, pages, ownerSignedIn };
        },
        async memberStates() {
            const members = await table('members').select('id', 'email', 'status');
            const newsletterSlugs = new Map((await table('newsletters').select('id', 'slug')).map((row) => [
                String(row.id),
                String(row.slug),
            ]));
            const newsletters = new Map();
            for (const row of await table('members_newsletters').select('member_id', 'newsletter_id')) {
                const id = String(row.member_id);
                const slug = newsletterSlugs.get(String(row.newsletter_id));
                if (slug !== undefined)
                    newsletters.set(id, [...(newsletters.get(id) ?? []), slug]);
            }
            const tiers = new Map();
            for (const row of await table('members_products as mp')
                .join('products as p', 'p.id', 'mp.product_id')
                .select('mp.member_id as member_id', 'p.name as name')) {
                const id = String(row.member_id);
                tiers.set(id, [...(tiers.get(id) ?? []), String(row.name)]);
            }
            return members.map((row) => {
                const id = String(row.id);
                return {
                    id,
                    email: String(row.email),
                    comped: row.status === 'comped',
                    tiers: tiers.get(id) ?? [],
                    newsletters: newsletters.get(id) ?? [],
                };
            });
        },
        async newsletterRows() {
            return (await table('newsletters').select('id', 'slug')).map((row) => ({
                id: String(row.id),
                slug: String(row.slug),
            }));
        },
        async ownerId() {
            const owner = await table('users as u')
                .join('roles_users as ru', 'ru.user_id', 'u.id')
                .join('roles as r', 'r.id', 'ru.role_id')
                .where({ 'r.name': 'Owner' })
                .first('u.id as id');
            if (typeof owner?.id !== 'string')
                throw new Error('no owner');
            return owner.id;
        },
        async counts() {
            const state = await this.siteState();
            return { posts: state.posts, pages: state.pages, members: state.members };
        },
        async readBack() {
            return JSON.stringify({
                db: [
                    {
                        data: {
                            posts: await table('posts').select('*'),
                            tags: await table('tags').select('*'),
                            settings: await table('settings').select('*'),
                        },
                    },
                ],
            });
        },
    };
}

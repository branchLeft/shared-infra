/**
 * The entry point run inside a promoted site's container (`node site-import.cjs ...`). It only
 * supplies Ghost's own database connection and the process exit; what a call does is in
 * `siteImportMain.ts`, which is tested directly.
 */
import { createRequire } from 'node:module';
import { CORE, failureOf, runCli } from './siteImportMain.js';
const connect = () => createRequire(`${CORE}/index.js`)('./data/db/connection.js');
runCli(process.argv.slice(2), connect).catch((error) => {
    const failure = failureOf(error);
    process.stderr.write(failure.message);
    process.exitCode = failure.exitCode;
});

/**
 * What the runner does on every exit: remove the plaintext bundle, then close Ghost's database
 * connection. The connection is closed even when the bundle cannot be removed. Left open, its pool's
 * reaper timer keeps the process alive after the failure is raised, so the run never ends and the
 * caller waits for ever with no word on why. A failure to remove the bundle still fails the run.
 */
export async function finishRun(removeBundle, closeDatabase) {
    try {
        await removeBundle();
    }
    finally {
        await closeDatabase();
    }
}

/** See projectGuard.comments.md, block 1. */

/** The marker the stack file carries when no project id has been supplied. */
export const UNSET_MARKER = 'UNSET';

/** A Public Cloud project id: 32 lower-case hex characters. */
const PROJECT_ID = /^[0-9a-f]{32}$/;

export const PROJECT_ENV = 'OVH_CLOUD_PROJECT_SERVICE';

/**
 * Throws unless `addressed` is exactly `allowed`, and `allowed` is a real id.
 * Returns the allowed id for the caller to pass as every `serviceName`.
 */
export function assertProject(allowed: string, addressed: string | undefined): string {
  if (allowed === UNSET_MARKER) {
    throw new Error(
      `allowedProjectId is not set: the stack config carries ${UNSET_MARKER}. ` +
        'The project id is supplied by the owner and committed in the stack file; nothing is created until it is.'
    );
  }
  if (!PROJECT_ID.test(allowed)) {
    throw new Error(
      'allowedProjectId must be a 32-character lower-case hex project id; the stack config holds something else.'
    );
  }
  if (addressed === undefined || addressed === '') {
    throw new Error(
      `${PROJECT_ENV} is not set, so nothing says which project this run addresses. ` +
        'The workflow must set it to the allowed project id.'
    );
  }
  if (addressed !== allowed) {
    throw new Error(
      `the project in ${PROJECT_ENV} is not the allowed project in the stack config. ` +
        'Applying would create resources in the wrong project; fix the variable and re-run.'
    );
  }
  return allowed;
}

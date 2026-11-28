# Comment narrative for `test_provision_website_submission_credential.py`

The source keeps a pointer to each block here.

## Block 1 (source lines 2-9)

```text
Unit tests for provision_website_submission_credential.py. Pure diff
functions get full coverage (no network access, no live server needed); the
orchestration in main() is exercised against a mocked JMAP layer, same split
as test_provision_mailboxes.py's ReconcileAccountsOrderingTests.
EnvironmentParameterizationTests covers SEND_AS_LOCAL/CREDENTIAL_LABEL/
APP_PASSWORD_DESCRIPTION themselves being environment-variable-driven -- the
mechanism that lets this one script provision both the website's and the
blog's submission credentials.
```

## Block 2 (source lines 83-89)

```text
SEND_AS_LOCAL/CREDENTIAL_LABEL/APP_PASSWORD_DESCRIPTION are read via
os.environ.get at import time (same pattern this module already uses for
BASE_URL/MAIL_DOMAIN/etc), so overriding them requires reimporting the
module under the patched environment -- mock.patch.object on the already
-imported module wouldn't exercise the os.environ.get call itself.
Reloads back to the unpatched environment in a finally so these don't
leak a blog-flavoured module into every other test in this file.
```

# Individual access and shared accounts

Development gate only. Do not apply to a live installation until the recovery, key custody and isolated Range gates have passed.

## What changes

New users default to Individual. Initially they can open the Guide and sign out. Administrator → Analyst accounts → Edit access lets an administrator choose a person and a Network Scope. All group selections are finite lists. New rights, scopes and future account versions need explicit grants. Grant all in this section and Clear section change the draft only. A template replaces the selections in all groups. Confirm the preview and give a reason before applying. Previous sessions end immediately on a grant change. Administrative accounts cannot be edited here.

Legacy roles retain their existing permissions across scopes. Conversion replaces the broad role with the first explicit grant. Add other scopes individually. A scope can require independent batch publication for all users including administrators. When this rule is off, legacy administrators and analysts retain existing behavior. Individual users need publish plus explicit self-approval to publish their own result. The recorded job creator determines ownership.

Restricted views expose only scoped summaries. Map overview groups the visible page by matching saved network. The catalog lists dates and source types. The regular combined views, shared retirement, uploads and identity changes remain inaccessible to individual users. Granting originals allows saving the complete file, which may itself mention other addresses.

## Deployment prerequisites

- Upgrade only with a recovery runtime qualified for schema 17. Rehearse populated upgrade, sign-in, restart and explicit restore. To roll back, restore the same pre-update backup and original image together. Older images must refuse the newer database.
- Use local named accounts and HTTPS. Keep the previous browser-encrypted vault intact. Enroll each shared account explicitly against a fixed address, reviewed scope, approved device boundary and a current profile with no custom commands. Keep credential enrollment, assignment by an administrator, use, and batch publication separate.
- Supply an independently protected random 32-byte key through NCT_VAULT_KEY_FILE outside the data directory. Use a read-only mount with owner-only permissions. Preserve a separate protected recovery copy. Provision an independently verified read-only SSH host trust file at /etc/nct/managed_known_hosts. No first-use acceptance. The current deployment has no automatic provisioning for either file.
- Preserve the private .nct-device-vault directory alongside its corresponding data snapshot. A separate encrypted object is prepared before a database transaction activates its exact digest, changes the revision, locks sessions and records the action. An interrupted or superseded object has no active reference. Retain objects for paired backups. Never copy a key into the package, evidence, diagnostics or notes.
- Confirm correct, wrong and missing key behavior, trusted and unknown hosts, sign-in failure suspension, concurrent edits, previously enrolled entries, pending results and rollback using synthetic records first. A missing or wrong key must leave credential use unavailable. A restored or restarted process requires new session verification.
- Each explicit plan expires in five minutes and can start once. A reviewed batch accepts at most 20 named profiles, with one account per device. A stopped device halts subsequent work. No schedule, automatic retry, alternate account or neighbor discovery can use an interactive confirmation.

## Test evidence

Run tests/test_individual_access.py in isolated Linux. For the browser checks run node tests/access_browser.cjs with the isolated Python executable and PYTHONPATH including the project and tests. The browser talks only to the synthetic fixture over a local pipe. See the NCT Hub report for results and pending release gates.

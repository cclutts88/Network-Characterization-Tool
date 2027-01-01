# Individual access and shared accounts

Local Range VM 301 passed the Accounts update to eda659b on 27 December 2026. Recovery and key custody checks are required for each deployment. The separate key copy on 301 cannot protect against loss of that VM. Device trust remains empty. Mission use requires independent device verification and an approved recovery arrangement outside the VM.

## What changes

New users default to Individual. Initially they can open the Guide and sign out. Account and settings → Accounts → Edit access lets an administrator choose a person and a Network Scope. All group selections are finite lists. New rights, scopes and future account versions need explicit grants. Grant all in this section and Clear section change the draft only. A template replaces the selections in all groups. Confirm the preview and give a reason before applying. Previous sessions end immediately on a grant change. Administrative accounts cannot be edited here.

Legacy roles retain their existing permissions across scopes. Conversion replaces the broad role across all scopes with the explicit choices in the review. A scope can require independent batch publication for all users including administrators. When this rule is off, legacy administrators and analysts retain existing behavior. Individual users need publish plus explicit self-approval to publish their own result. The recorded job creator determines ownership.

Restricted views expose only scoped summaries. Map overview groups the visible page by matching saved network. The catalog lists dates and source types. The regular combined views, shared retirement, uploads and identity changes remain inaccessible to individual users. Granting originals allows saving the complete file, which may itself mention other addresses.

## Receipt protection

Select Arkime under Visible pages in the chosen scope. Grant **Protect an Arkime receipt** and **Release protection** independently. Existing templates include neither. Administrators have both by default. A person needs both at release time to release their own hold. A different person only needs the release right and Arkime access.

Saving grants alone changes no receipts and authorizes neither downloads nor retirement. An administrator must [review the installation and enable protection](RECEIPT_PROTECTION.md#administrator-review) before either action is available. Each action requires its own reason. A protected receipt requires explicit release and a new review before retirement. This setup does not change scan permissions.

## Review one person across scopes

The account list, editor and assigned workspace use NCT navigation, Theme Workshop and the contextual Operator Guide. Individual users see only assigned views and Help. Their display choices stay in the browser. Use the Account administration tutorial or hover over a choice for its effect. Permissions appears once a non-administrator exists.

Access opens the current collection scope if permitted. Otherwise it opens the first available scope. This selection cannot change collection authorization. In Permissions, start with one scope's choices, then select **All active scopes** from the **Network scope** dropdown to replace the person's permissions in the listed scopes. Selecting the starting scope again keeps your draft for that scope only. Reset draft restores the starting choices. Check additions and removals in each scope. A single reason goes into the history of each changed scope. A stale review or failed write leaves the full set unchanged. Inactive and future scopes receive no changes.

Keep **Use assigned accounts** to retain each scope's existing assignments. Clearing it requires confirmation before assignments are removed. Saved passwords are untouched. A bulk collection permission without an eligible assigned account cannot start a collection. Assign accounts separately in each scope. Scope-wide independent review rules stay in place and can override self-approval.

## Restricted downloads

Approved hostnames includes addresses in the selected scope even without a confirmed name. A row marked “No approved hostname” has no accepted name. Host Inventory and Approved hostnames have separate permissions. Export this page checks that the current page still matches the list you saw. If it changed, refresh and review before saving again.

For an Arkime original, match the receipt ID as well as the capture window. Download exact source includes the ID in the filename. If the source was retired or cannot be verified, refresh or ask an administrator to check it. The server rechecks access before returning the file. Removing access cannot recall copies already delivered.

## Deployment prerequisites

- Upgrade only with a recovery runtime qualified for schema 17. Rehearse populated upgrade, sign-in, restart and explicit restore. To roll back, restore the same pre-update backup and original image together. Older images must refuse the newer database.
- Use local named accounts and HTTPS. Keep the previous browser-encrypted vault intact. Enroll each shared account explicitly against a fixed address, reviewed scope, approved device boundary and a current profile with no custom commands. Keep credential enrollment, assignment by an administrator, use, and batch publication separate.
- Supply an independently protected random 32-byte key through NCT_VAULT_KEY_FILE outside the data directory. Use a read-only mount with owner-only permissions. Preserve a separate protected recovery copy. Provision an independently verified read-only SSH host trust file at /etc/nct/managed_known_hosts. No first-use acceptance. The current deployment has no automatic provisioning for either file.
- Preserve the private .nct-device-vault directory alongside its corresponding data snapshot. A separate encrypted object is prepared before a database transaction activates its exact digest, changes the revision, locks sessions and records the action. An interrupted or superseded object has no active reference. Retain objects for paired backups. Never copy a key into the package, evidence, diagnostics or notes.
- Confirm correct, wrong and missing key behavior, trusted and unknown hosts, sign-in failure suspension, concurrent edits, previously enrolled entries, pending results and rollback using synthetic records first. A missing or wrong key must leave credential use unavailable. A restored or restarted process requires new session verification.
- Each explicit plan expires in five minutes and can start once. A reviewed batch accepts at most 20 named profiles, with one account per device. A stopped device halts subsequent work. No schedule, automatic retry, alternate account or neighbor discovery can use an interactive confirmation.

## Test evidence

Run tests/test_individual_access.py and tests/test_assigned_reads.py in isolated Linux. Set NCT_READS_ONLY=1 for the signed-in download walkthrough. Unset it for the regular Accounts checks. For the browser checks run node tests/access_browser.cjs with the isolated Python executable and PYTHONPATH including the project and tests. The browser talks only to the synthetic fixture over a local pipe. See the NCT Hub report for results and pending release gates.

## Recovery and protected device trust

For a qualified single-host deployment the Recovery administrator can set
`managed_vault_dir` in the private host configuration. Use an absolute,
root-owned private directory outside the evidence, guard and Recovery state
directories. No symlinks or shared writes are allowed in the path. The directory
contains three private, root-owned files with no extra hard links.

- `approved-image` contains the exact image ID returned by Docker on the
  deployment host for the verified, tagless release. The package's
  `image_config_id` can differ. Verify the archive checksum and build, then
  export the loaded image by ID and hash its configuration bytes. They must
  match `image_config_id` before approving the runtime ID. Stop on any
  discrepancy. Never approve a tag or a build label alone.
- `vault.key` contains exactly 32 independently generated random bytes.
- `managed_known_hosts` contains individually verified OpenSSH host keys.
  Use one numeric address per line, with [address]:port for a nonstandard
  port. Do not include wildcards or duplicate entries. An empty list blocks
  managed contact. Verify a replacement identity independently before trusting it.

Only the last two files mount read-only into the approved replacement. The
original runtime keeps its own configuration on rollback. Changing either file
between validation and installation requires a new validation. Before a later
upgrade update the host's image approval, retaining the settings required by
any outstanding Recovery operation. Never rotate or overwrite an existing key
when recovering. Recover the matching protected copy. A second protected copy
on the same machine does not cover machine loss.

For a replacement machine, keep the verified data backup and the separately
protected key available through independent recovery arrangements. Restore the
paired private vault with the data. Check that the operator still has the same
assignment, reverify device identities independently, then verify the operator
session and review a fresh plan. A recovered account alone grants no authority
to contact a device. The [offline rehearsal](../tests/test_replacement_vault.py)
uses generated values, two temporary roots and a simulated process change.
It cannot certify custody of a live key or the identity of a physical device.

The managed workflow checks the complete target list before starting. OpenSSH
checks the actual identity again before any password is sent. Device approval,
account assignment, collection permission and explicit start remain separate.

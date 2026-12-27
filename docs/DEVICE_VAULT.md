# Device boundary and shared vault

Sign in as an administrator over HTTPS. Open **Collect → Device collections → Credential vault**. The admin panel opens automatically. For a walkthrough, use **Account and settings → Guided Setup & Tutorials → Manage the Credential Vault**. Use a trusted workstation. Expanding this panel reads NCT data only.

## Check which accounts are saved

In **Credential assignment → Accounts**, check the username, device address, port and scope together. **No password saved** means the profile can fill connection settings only. A password used for one collection is never saved automatically. **Unassigned** means a saved account has no device yet. A saved password can also be blocked, suspended or due for review. Refresh review to check current status.

For an existing eligible profile, select it under **Device and account** and use **Add credential** directly. The entry passphrase protects the stored copy. You choose it when saving and need it again when unlocking. If you only need one collection, use the device password at the prompt instead.

## Set a boundary

1. Check the active Network Scope and Global No-Strike review in Mission Environment.
2. In **New Collection**, choose **Review collection boundary** when the boundary is off. You can also open **Credential Vault → Edit device boundary**. Check the displayed scope. Enable the limit and enter one authorized IPv4 address or aligned subnet per line. Use an exact IP if only one device is approved.
3. Choose **Preview boundary**. Check the proposed scope and addresses, any overlap with Global No-Strike and the list of eligible or blocked profiles. This list covers active saved profiles. The rule affects all device pulls, including devices without profiles. Choose **Discard changes** to keep the saved rule. Editing the list requires a fresh preview.
4. If the rule matches your authorization, choose **Save boundary** and confirm. Review neighbor planning decisions again after a change.
5. Confirm the saved summary. The restriction applies to all operators on this NCT server. An enabled empty list blocks every device pull. Changing scope requires reviewing the boundary again. Global No-Strike exclusions still take precedence. Scans use separate controls.

The additional restriction starts disabled so existing manual plans continue to work. With the restriction disabled, vault use is blocked. With a boundary enabled, enter a fixed IPv4 address for the browser preview. At server certification, any plan using a hostname must pass the address checks for all returned IPv4 addresses. Re-preview after a boundary change. A change cannot recall information already sent to a device.

## Review a device and its neighbors

Analysts can open **Account and settings → Guided Setup & Tutorials → New Collection · Device to Neighbor**. Open the Operator Guide for help with the current control.

1. In **Collect → Device collections → New collection**, check the scope. For your first device, choose **Enter device manually**. The plan opens beside the queue or fills the workspace on narrower screens. **Back to queue** returns to your filtered list and keeps your draft on this page. Reloading can lose unsaved fields. Use an authorized address and a known account. Check the vendor and role. If you want to reuse these settings, select the named scope and save a profile under **Reusable collection profiles**.
2. For a known device, find the IP in the table. Compare its name, platform, roles, assigned usernames and last pull. **Planning** shows whether you can use this row for a new plan. Open **Details** to check the original evidence, interface and recent results. A detected platform is a suggestion. An unknown platform may have a collection label that you can inspect separately.
3. For a reported neighbor, check the IP against your authorization and inspect the evidence before choosing **Approve IP for planning**. The decision belongs to this scope, evidence and profile set. It permits no network action. Withdraw it from the same row. If the boundary is off or the IP is blocked, consult the administrator. If no account matches, review the profile with the administrator.
4. Click a known or approved IP. Confirm before replacing a draft. Check the suggested device name, vendor, roles and scope. Choose an assigned username at the top of the panel and confirm the port and profile version. Its saved settings replace the suggestions. You can also enter an authorized username manually. A listed username alone does not indicate a stored password. If verification fails, go back, refresh and recheck the IP. Use **Plan**, **Preview** and **Result** to move between sections. Check the capture interface, select **Generate command set** and read the preview. **Start SSH and collect** contacts the device. Enter the requested response manually or, for an administrator at a recognized password prompt, unlock the matching entry. Never submit a device password as a verification code. If you cancel at the password prompt, the plan stays locked while NCT verifies the stop. Use **Check stop status** to check again. If the status is unavailable, review the exact run in **Collection History**.
5. Check the result and the retained evidence status. Inspect the queue after the result. Use **Reported neighbors** and check the reporter before selecting another IP. A missing neighbor report leaves this question open. The queue shows up to ten recent outcomes for an address among the latest 1,000 terminal configuration pulls. Use Collection history for older runs.

The review considers up to 300 recent stable Map records, with a per-report limit of 8 MiB, a total read budget of 48 MiB and a display limit of 5,000 observations. Missing, conflicting, retired and unassigned data can limit coverage. Approval is separate from existing manual plan safety checks.

## Manage a saved profile

Save a profile with one fixed IPv4 address, account, platform and port. Explicitly select the named scope. The automatic scope suggestion is insufficient. Review the saved profile list. **Review reported neighbors** reads first-hop topology reports in that scope. Missing or ambiguous evidence may leave the list empty. New peers require independent review. Reviewing a peer never starts a connection or assigns a credential.

## Add and use an entry

- To store an account before selecting a device, choose **Add account** in the vault. Enter the username and password, choose a separate passphrase and confirm it. Later, select the unassigned username. **Device and account** shows eligible profiles with that exact username and scope revision. Select the intended device even if only one appears. If none appear, check the username, named scope, address and exclusions. Choose **Manage saved profiles** in the username list to return to direct credential management. Use **Assign selected account**. Check the target and any replacement warning. Unlock to move the entry. The original unassigned entry is consumed. Adding another account to the same device requires another explicitly scoped profile.
- An unsuccessful saved authentication or timeout suspends that revision. Verify the account before replacing the entry. NCT never cycles through credentials.
- To save directly, select the exact saved profile and choose **Add credential**. Check the account and destination. Enter the device password and a distinct, strong entry passphrase of at least 16 characters. Keep the passphrase in a separate approved location. Only share it with authorized administrators.
- The encrypted entry is available on other administrator workstations through the same server. Review the profile and command preview as usual. At the matching password prompt, explicitly unlock the entry once. One-time manual password entry remains available. An unlock does not authorize another device, a retry or a background job.
- Replacing the profile or changing its scope version can invalidate an entry. Review the binding before replacing it. Use **Refresh review** if a save response is lost. Review recent actions in **Vault activity**. Release records describe encrypted entry retrieval. A use record alone does not prove successful authentication.
- A lost passphrase requires replacement. Removal does not rotate the password on the device or erase prior backups. Rotate device credentials separately after suspected disclosure. Check access policies and entries after a restore.

## Storage and limits

The browser uses Web Crypto with PBKDF2-HMAC-SHA256 (600,000 iterations and a random 16-byte salt) and AES-256-GCM with a fresh 12-byte IV. See [OWASP guidance on work factors](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and [MDN on GCM parameters](https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams). Unassigned entries bind the account ID, username, scope and scope version. Assignment re-encrypts in the browser. For assigned entries, authenticated data includes the entry revision and a digest of the profile, version, scope, scope version, address, SSH port, username and vendor.

The server stores ciphertext and event metadata in `.nct-device-vault/vault.sqlite3` beside the application database. Protect the data directory and all backups. A full restore can bring back earlier entries and boundaries. The passphrase stays in the browser. The unlocked device password is submitted over HTTPS to the waiting NCT session. Both the application server and administrator browser must be trusted. This feature cannot protect against a compromised application or workstation.

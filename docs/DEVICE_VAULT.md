# Device boundary and shared vault

Sign in as an administrator over HTTPS. Open **Collect → Device collections → New collection**. Under **Build a collection plan**, expand **Device boundary and shared vault**. Use a trusted workstation. Expanding this panel reads NCT data only.

## Set a boundary

1. Check the active Network Scope and Global No-Strike review in Mission Environment.
2. Open **Edit device boundary**. Enable the limit and enter one IPv4 address or aligned subnet per line. Review the scope and addresses before saving.
3. Confirm the saved summary. The restriction applies to all operators on this NCT server. An enabled empty list blocks every device pull. Changing scope requires reviewing the boundary again. Global No-Strike exclusions still take precedence. Scans use separate controls.

The additional restriction starts disabled so existing manual plans continue to work. With the restriction disabled, vault use is blocked. With a boundary enabled, enter a fixed IPv4 address for the browser preview. At server certification, any plan using a hostname must pass the address checks for all returned IPv4 addresses. Re-preview after a boundary change. A change cannot recall information already sent to a device.

## Review a device and its neighbors

Save a profile with one fixed IPv4 address, account, platform and port. Explicitly select the named scope. The automatic scope suggestion is insufficient. Review the saved profile list. **Review reported neighbors** reads first-hop topology reports in that scope. Missing or ambiguous evidence may leave the list empty. New peers require independent review. Reviewing a peer never starts a connection or assigns a credential.

## Add and use an entry

- Select the exact saved profile and choose **Add credential**. Check the account and destination. Enter the device password and a distinct, strong entry passphrase of at least 16 characters. Keep the passphrase in a separate approved location. Only share it with authorized administrators.
- The encrypted entry is available on other administrator workstations through the same server. Review the profile and command preview as usual. At the matching password prompt, explicitly unlock the entry once. One-time manual password entry remains available. An unlock does not authorize another device, a retry or a background job.
- Replacing the profile or changing its scope version can invalidate an entry. Review the binding before replacing it. Use **Refresh review** if a save response is lost. Review recent actions in **Vault activity**. Release records describe encrypted entry retrieval. A use record alone does not prove successful authentication.
- A lost passphrase requires replacement. Removal does not rotate the password on the device or erase prior backups. Rotate device credentials separately after suspected disclosure. Check access policies and entries after a restore.

## Storage and limits

The browser uses Web Crypto with PBKDF2-HMAC-SHA256 (600,000 iterations and a random 16-byte salt) and AES-256-GCM with a fresh 12-byte IV. See [OWASP guidance on work factors](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) and [MDN on GCM parameters](https://developer.mozilla.org/en-US/docs/Web/API/AesGcmParams). Authenticated data includes the entry revision and a digest of the profile, version, scope, scope version, address, SSH port, username and vendor.

The server stores ciphertext and event metadata in `.nct-device-vault/vault.sqlite3` beside the application database. Protect the data directory and all backups. A full restore can bring back earlier entries and boundaries. The passphrase stays in the browser. The unlocked device password is submitted over HTTPS to the waiting NCT session. Both the application server and administrator browser must be trusted. This feature cannot protect against a compromised application or workstation.

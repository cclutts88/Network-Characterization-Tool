# Device review and connection details on Range VM 301

On 18 December 2026, NCT Recovery operation `9c0ef0bb` installed
`0.16.0-local-r9-queue-b56ab29` from `d6a1bf1`. The application commit is
`b56ab299783bb0c55c837eb2ae4f3de9a55e12cd`. The package SHA-256 is
`90ce76efa9dbdfc1034394baa3d18b87dca0a3d52dd48477fb8215c3abb072e0`.

## Saved connection

Select the firewall-to-router link in Standard or Technical, open its
details and expand **Connection review**. Both views started with the
section closed and omitted the confirmation caption from the line.
Opening it showed **Analyst confirmed · physical** and both interface
names and addresses. Closing it hid the status again. The solid orange
line matched the Standard legend. The saved decision remained at revision
1 and the underlying transit evidence remained inferred.

## Device collections

**New collection** showed two Range rows, two reports, two history
entries and no warnings. The reported platforms were VyOS and pfSense.
There were no additional neighbor rows. With the device boundary off,
both rows were blocked for planning approval. The separate administrator
**Credential vault** tab showed a locked vault with no current credentials.
The browser checked filtering, the report link target and the return to
manual entry without starting a collection.

Browser-only fixtures supplied a neighbor, approval and withdrawal, a
matching profile, and an encrypted test account. Both guided tutorials
ran through all steps, 19 for **New Collection · Device to Neighbor**
and five for **Manage the Credential Vault**. The first simulation
timed out because the copied test selector had an extra character.
Restoring the selector from the original browser test fixed the check.
The complete rerun passed without a change to the installed application.

No device was contacted. No live account, boundary, profile or approval
was changed. The queue suggests platforms from saved evidence. Selecting
a profile still requires an operator to review and start a single plan.
It does not try credentials automatically. See the [device collection
guide](DEVICE_VAULT.md) for the workflow and its limits.

## Verification

- All 176 application files matched the candidate. A disposable upgrade
  and restore passed, along with 24 tests against the packaged image.
  The Recovery helper and console were unchanged.
- Recovery verified a separately restored backup, retained evidence and
  administrator sign-in. Its ten completion times were in order, with
  735 seconds from upload completion to restart completion. NCT was
  healthy and idle after release. Seven scope and assignment checks
  matched. Saved layouts, ownership and passive comparisons matched.
- The restricted browser relay read installed pages and report data.
  The rerun recorded zero page errors and zero unexpected write attempts.
  Both layouts, VLAN Focus, evidence links and exports passed. The two
  downloaded offline maps each reopened with 30 objects and 12 links,
  with no network requests. Review state changes for export checks were
  confined to browser memory.

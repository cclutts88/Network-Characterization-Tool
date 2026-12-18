# Device collection controls and VLAN evidence on Range VM 301

On 18 December 2026, NCT Recovery operation `c735964c` installed
`0.16.0-local-r9-vlan-d6a1bf1` from `6b853c5`. The application commit is
`d6a1bf1d12f2383100b68a427e094d05b74b55ab`. The update package SHA-256 is
`5d0e2583b31dc592bf53f18d988c8feeb8272084b192cd9ab0835627535f91bf`.

## Range findings

Standard and Technical VLAN Focus showed the same five VLAN IDs across
two devices in the saved Range scope. Four came from explicit VyOS VIF
addresses. On VLANs 10, 20, 101 and 105, each map showed one configured
connection per VLAN. VLAN 5 was reported locally without a matching
connection. Verified only showed no verified path for these IDs.
A local tag alone cannot establish forwarding at both ends.

The downloaded Detailed Spider web HTML offered the four linked VLANs.
Basic Hierarchy omitted VLAN detail. Each file reopened from disk with
30 objects and 12 links and made zero network requests. Saved layouts,
role labels, transit evidence, passive comparisons and ownership checks
passed. The installed administrator panel showed the Range scope, no
additional boundary and a locked vault with zero current credentials.

## Verification and limits

- A disposable install and restore passed. Eleven synthetic tests passed
  against the packaged image. All 174 packaged application files matched
  the candidate. The host helper and Recovery console were unchanged.
- Recovery verified a separate backup extraction, retained evidence and
  sign-in. The sign-in response returned HTTP 503 during restart. The
  completion receipt confirmed success without repeating confirmation.
  All ten timestamps were ordered. NCT was healthy and idle after release.
  Seven checks matched the saved scope and assignment history.
- Browser checks used the installed pages through a restricted relay.
  A first simulation reused an already open panel and timed out. Running
  the simulation from a fresh page passed with zero page errors.
  Browser-only fixtures exercised save, pending dismissal, reload,
  wrong passphrase, matching prompt, removal and analyst visibility.
  Boundary changes and vault writes were tested only with synthetic data.
- No device was contacted. No live credentials were stored, no profile
  was changed and no boundary was enabled. Existing command sets were
  retained. Switchport and aggregation parsing used local fixtures.
  Full platform coverage and live configuration collection remain unverified.

See the [administrator guide](DEVICE_VAULT.md) for boundary setup,
profile binding, passphrase handling and the limits of neighbor review.

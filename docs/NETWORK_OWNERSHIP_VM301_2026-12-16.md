# Network ownership on VM 301

16 December 2026 · Local Proxmox Range · Foundation branch

## Deployment

NCT Recovery operation `e029caa2` installed `0.16.0-local-r9-ownership-9269cea`
over `0.16.0-local-r9-quick-ed04c50`. The package SHA-256 was
`a543efd86e89c38fab60609abba583d5de4c5ee9fb9ca29c89be96103c097b52`.
All 163 application files matched commit
`9269cea388424f0ce73408c55f6d9db182bfe2a6`. A disposable rehearsal
verified installation, retained evidence and account access, then restored
the preceding build from backup with the existing helper and console.

On VM 301, the source build, workload and evidence checks passed again
immediately before Apply. Recovery archived one older installer.
All ten checklist completion times were ordered, spanning 14 minutes and
50 seconds. Recovery compared a separate restore of the backup with the
original, verified evidence and administrator access, and restarted NCT.
The operation completed. Health and readiness passed after Recovery closed.
No maintenance pause or pending work appeared at the final check.

## Live checks

Chrome at 1920 × 903 used the existing NCT session. No live ownership
decision, assignment, import, collection or layout save was made.

| View | Result |
| --- | --- |
| Mission Environment | Zero ownership reviews. All four Range networks showed Unknown. Review locked the correct scope and CIDR for blue net. Classify a network started with no scope selected. Both forms were closed without saving. |
| Standard Map | The blue net card showed Unknown, seven endpoints and one device. Full details included network ownership. |
| Technical Map | Range showed three network devices, nine groups and 18 endpoints. Basic showed no ownership labels. Detailed showed nine. Clearing and restoring Network ownership under Fields for sharing hid and restored all nine. |
| Device details | The firewall had six separate address explanations in Technical and again after Show in Standard. |
| Communications | From the firewall, six saved windows showed four peers and 25 records to the selected IP. All four peers appeared as Unknown by ownership and In saved ranges by range. Opening the group showed all four addresses. |

Read-only API checks before and after Chrome matched all six shared
network rows across scopes and checked 41 Range address entries across
Map nodes including two multi-address nodes. Each of the four peers
matched Map. Peer direction and counts were identical across both groupings.
Chrome reported no console errors in the validation tab.

The Library identity and association digest matched the previous installation.
Counts held at 33 Library records, 22 ingestion records, 46 jobs, 46 results
and five version groups. Six snapshots matched for scope history and device
assignments. Three layouts and Map preferences matched. The five workload
counters were zero at the idle checks.

## Limits and follow-up

One device collection needed scope assignment. The completed Range
assessment reported zero supported interface addresses and flagged 187
address-related lines as unsupported. Multiple lines can refer to a
single interface. The existing scope-specific extractor was unchanged
in this release. The Map can draw topology from additional configuration
sources. Those links do not establish network ownership.

The live dataset did not exercise positive ownership labels. The packaged
application used temporary synthetic data to check Internal, External,
Unknown, corrections, withdrawal, history, stale review detection and
the same IP in two scopes. Likely internal was covered by isolated
interface fixtures. Investigate the unsupported lines and compare the
scope-specific extractor with the Map parsers before extending inference.
Preserve source, routing context and scope boundaries.

The offline Python suite passed 3,191 tests with 25 skipped before the
last paging and wording change. On the final candidate 224 focused Python
tests, 26 JavaScript checks and four integrated browser configurations
passed. Operator, backend and independent reviews cleared this local
Range checkpoint. No promotion to main.

# Scope assignment and history on VM 301

16 December 2026 · Local Proxmox Range · Foundation branch

## Installation

Recovery operation `8a4e4a45` updated `0.16.0-local-r9-scopes-7b7245a`
to `0.16.0-local-r9-assignments-ba3c2a4`. The package SHA-256 was
`ab7186eba97c5c2ba71f0f6e8e0531ea0466c141949906c8f7dbb3d8e7ba560a`.
All 160 application files matched Git commit
`ba3c2a4d4782d4062501461d90b27000d86f87b5`. The host helper and Recovery
console stayed unchanged. A disposable installation and backup restore
passed before the live update.

The pinned source and idle checks passed before upload and again before
apply. Recovery archived one earlier installer. All ten checklist times
were ordered. Backup comparison, evidence verification, administrator
verification, restart, health and readiness passed. Recovery closed and
the maintenance pause cleared. No live rollback was needed.

## Live checks

| Workflow | Observed result |
| --- | --- |
| Map → Files & Export | WAN Transit showed **1 retained node · 0 links**. |
| Map → Hunt → Network Evidence | The sidebar carried the same scope. Hunt displayed **WAN Transit · No findings in this view** with 0 matching host groups. The Range scope still accounted for all 97 findings in 23 groups. |
| Evidence Library → Review unknown / unassigned | Two records matched. **Assign scope** opened the exact VyOS Core Router collection. The recorded collection plan suggested Range. The current scope stayed unassigned after Cancel. The other record was a pfSense state file retained for Map NAT comparison and had no assignment link. |
| Evidence Library → Next → Review scope | The second page opened the exact pfSense Firewall collection. It showed Range and revision 1. The correction picker started blank and offered Home and WAN Transit. Cancel preserved the decision. |
| Mission Environment | Switching quickly through Home, Range and WAN Transit ended with the WAN Transit name and matching creation event. Selecting Range showed its own event. Clear reset the editor and history. |
| Import & Investigate | The XML page showed zero manual uploads and a link to the Library for older uploads. |

Certificate-pinned API checks also matched both Library links to the
collection IDs, verified the correction chain, rejected unavailable
record IDs and checked the empty linked scope against the registry.
A missing scope returned no rows in Inventory, Hunt or the filtered CSV.
The Chrome validation tab reported no console errors.

## Preservation and limits

The before and after snapshots matched through the final browser check.
Comparisons covered Library identities and scope associations, three
registry histories with one event each, the two configuration assignment
states, three saved layouts and Map preferences. Counts stayed at
33 Library records, 22 ingestion records, 46 jobs, 46 results and five
version groups. All five workload counters were zero at the final check.

No live scan, device contact, test import, assignment, correction or
scope edit was made. The isolated tests covered successful writes, delayed
responses, failures, renames and XML drafts displaced by 50 newer uploads.
The tested application and test sources passed 3,178 Python tests with
25 skipped and four deprecation warnings, all 26 JavaScript checks and
four browser configurations. Local Range validation does not promote
the branch to main or certify a mission release.

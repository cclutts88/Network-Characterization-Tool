# Technical Map and IP quick access on VM 301

16 December 2026 · Local Proxmox Range · Foundation branch

## Installation and preservation

Recovery operation `6caf3d33` installed `0.16.0-local-r9-quick-ed04c50`
over `0.16.0-local-r9-assignments-ba3c2a4`. SHA-256 of the package was
`0bac1fbf7b8e14bb3a15fc5406f6be730285522a2ad3ccbb1c655f23eb5f7c78`.
All 161 application files matched commit
`ed04c509e9f41f60612ec92c44982e0bba19dde7`. The disposable install and
restore rehearsal passed with the unchanged host helper and Recovery console.

The first Recovery launch acknowledged startup but refused the client
connection before upload. The original build remained healthy. A second
launch succeeded after checking the pinned source, prior receipt, unchanged
baseline and idle workload again. Recovery archived one older installer.
Immediately before Apply, the source and evidence checks still matched.
The administrator verification request returned HTTP 503 during restart.
Reading the existing receipt confirmed the sign-in without submitting it
again. The receipt showed ten ordered checklist times and successful backup,
evidence and account verification. Recovery closed. The installed build
passed health and readiness with no remaining maintenance pause.

Snapshots through the final Chrome check matched for 33 Library records,
22 ingestion records, 46 jobs, 46 results and five version groups. The
Library identity and association digest, three scope histories, two device
assignment states, three layouts and Map preferences matched. At each idle
check all five workload counters were zero. No live collection, reassignment,
test import or layout save was requested.

## Chrome and retained evidence checks

At 1920 × 903, Technical from All showed an empty selection, disabled
Open and three named choices. Cancel left Standard in All. Choosing Range
showed three network devices, nine groups and 18 endpoints. From a Map
already scoped to Range, Technical opened directly in Range.

Enter on a firewall address in Technical details opened all six actions.
The following results refer to one address in Range.

| Action | Observed result |
| --- | --- |
| Map | One highlighted match with the selected firewall and Range in the summary. |
| Analyze | One matching inventory row. |
| Hunt | One host group with eight matching rows. |
| CVEs | One host group with four matching rows and the saved-candidate disclaimer. These are not four verified vulnerabilities. |
| Latest Nmap | The exact host opened in the prepared result dated 2026-12-15 12:23:08 UTC. Independently checking completed history confirmed the newest matching group. |
| Communications | One destination port result across six saved windows. |

The same address returned zero inventory and Hunt rows and no prepared
scan in WAN Transit. An unresolved scope was refused. A passive address
with records offered **Check older scans** after 12 groups. Continuing
showed no completed, prepared match. The source stayed in Range. Chrome
reported no console errors on the six validation tabs.

Releasing a long right press in place left no menu open. A short right
click opened the existing Standard Map context controls. Pointing at an
action while holding and releasing to navigate was tested in isolated
Chromium. Live navigation used the menu buttons. The offline suite passed
3,181 Python tests with 25 skips and four deprecation warnings, 26
JavaScript checks and four Chromium configurations.

## Follow-up

Reproduce the first-launch refusal after a long idle period and check
whether console auto-stop can overlap startup. Investigate the sign-in
503 during restart separately. The precise causes remain unconfirmed.
Keep receipt checks in place before any repeated action. Operator, backend and independent
reviews cleared local Range acceptance only.

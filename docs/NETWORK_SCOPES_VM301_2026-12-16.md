# Network Scopes on Range VM 301

16 December 2026 · Local Proxmox Range · Foundation branch

## Update receipt

Recovery operation `f8b55f5b` installed `0.16.0-local-r9-scopes-7b7245a`
over `0.16.0-local-r9-camera-cc062df`. The application package SHA-256 was
`20b997cab641ffc1fa3e64d6320fd10e7fb2a5ff578fbec8226a3eaffbddc4f1`.
All 160 packaged application files matched commit
`7b7245ad36c1a79cbe4e1a0a10075844b61c1165`. The host helper and Recovery
console stayed unchanged. A disposable update and restore rehearsal passed
before the live installation.

The first Recovery connection was refused before upload. NCT remained
healthy. A second launch rechecked the certificate, source build, idle
workload, baseline and previous completed receipt before uploading once.
Recovery archived one prior installer and recorded all ten checks in order.
Backup verification, evidence verification, administrator sign-in, restart,
health and readiness passed. Recovery closed and the pause cleared.
There was no live rollback. The first refusal's cause is unconfirmed.

## What an operator can verify

| Surface | Live result |
| --- | --- |
| Hunt → Host Inventory | Range showed 23 Hunt host groups. The sidebar carried Range to 24 inventory entries. Reload preserved the selection. These counts describe different views. |
| Hunt scope and CSV | The live API returned 97 findings in Range including two configuration findings. Every CSV row matched the selected scope. The scope totals accounted for all 97 findings. A scoped request to the full JSON endpoint was refused. |
| Map → Files & export | Range displayed 47 retained nodes and 63 links. WAN Transit displayed one node and zero links. Back restored the Range export and Forward restored the WAN Transit board. All scopes disabled the single-scope button. The full-map confirmation was dismissed. |
| Missing evidence | The WAN Transit link from Map to Hunt showed zero host groups. A synthetic unavailable ID against the live read APIs produced empty Inventory, Hunt and CSV results. |
| Evidence Library | All scopes showed 33 records, 25 on the first page. Review unknown / unassigned showed exactly two device encounters. Clear filters returned to 33. Neither record was assigned. |
| Passive Inventory | The retained window catalog offered two scopes. No session upload or pull was performed. |

The live checks used Chrome and certificate-pinned requests against existing
records. Browser console checks reported no errors in the validation tab.
The installed graph projection was also applied in memory to the live
topology and checked for scope and link consistency. The live CSV was
parsed in memory. Actual Map download contents, exclusion of hidden
metadata and overlapping IPs were checked with synthetic fixtures.
No live full-map or full-Hunt file was downloaded. Scoped Map JSON includes
hidden retained nodes in the selected scope. Review exported labels and
content before sharing.

## Preservation and limits

Snapshot hashes matched before installation, after restart, during API
validation and after browser use. Checks covered evidence identifiers and
scope associations, three saved layouts and Map preferences. Counts stayed
at 33 evidence records, 22 ingestion records, 46 jobs, 46 results and five
version groups. All five workload counters were zero at the final check.
No new scan, device contact, reassignment or manual layout save was used.

All 26 JavaScript checks passed. Four offline browser configurations passed
on the same application and test sources as the packaged commit. The full offline
Python suite ran from a Git archive of the exact packaged commit. It
passed 3,174 tests with 25 skipped and one dependency deprecation warning.
Only Range had Hunt findings on this VM. The repeated-IP regression used
two populated synthetic scopes.

Two wording issues remain. Map uses “1 retained nodes” in the singular case.
Hunt says “Scope unavailable in this source” without naming the originating
scope when it has no findings. The scope stayed constrained in this case.
Direct source assignment links, history and draft fixes, and choosing a
Technical Map scope from All remain separate work.

This is local Range validation. It does not promote the branch to main or
certify a mission release.

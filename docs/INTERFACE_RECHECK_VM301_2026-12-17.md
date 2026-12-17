# Saved pfSense interface recheck on VM 301

17 December 2026 · Local Proxmox Range · Foundation branch

## Installation

Recovery installed `0.16.0-local-r9-interfaces-2cc5c09` over
`0.16.0-local-r9-ownership-9269cea`. All 165 packaged application files
matched commit `2cc5c090bd8a13f94cac11ae7f70d4caf7413605`. The package SHA-256
was `9148e32a648673902c480ef458d9f7781760100e6b143fafd334867c865f2e8a`.

A disposable rehearsal used the existing helper and console to install the
package, verify evidence and sign-in, and restore the preceding build. A
separate offline check exercised the packaged parser with both section
orders, a private WAN, and a corroborated LAN. The shared classifier also
passed correction, withdrawal, history, scope isolation and stale-read tests.

The first connection to Recovery on port 8446 was refused after launch
acknowledgment and before upload. The old application was healthy.
Reopening through NCT after checking the baseline again succeeded.
The cause remains undetermined. Recovery archived one older installer.
Immediately before Apply, the evidence, idle workload, layouts and scope
decisions matched the baseline.

Operation `4f68d77d` completed all ten ordered checklist steps in
13 minutes 29 seconds from the upload timestamp through restart.
Recovery compared an independently extracted backup with the retained
evidence, verified the new build and administrator access, and closed.
Health and readiness passed. All five workload counters were zero and
no maintenance pause remained.

## Operator and evidence checks

The installed pages ran in isolated Chromium at 1920 × 903. An authenticated
relay supplied VM 301 page and API responses over certificate-pinned HTTPS.
The browser had no direct network access. Only selected GET requests were
forwarded. Workspace notes and achievements were excluded. The checks used a
separate test browser, independent of the operator's Chrome tabs.
Both browser passes completed with zero page errors and no attempted writes.

1. The old Range assessment in Collection History still showed zero
   addresses after installation. **Recheck saved interfaces** was available.
   The assignment, source identity, original assessment and 187 previously
   flagged address lines matched the source build. The older parser had
   counted XML references to other addresses.
2. The authenticated NCT recheck endpoint received the exact original
   assessment ID. It added one linked result at 04:17:01 UTC using the saved
   file. No new device contact, scan, assignment or ownership review was
   requested. The separate VyOS collection remained unassigned.
3. Collection History showed six receipts, each with a matching configuration
   line. The original zero remained visible and the recheck button disappeared.
   The new parser excluded 225 generic XML address lines and flagged zero
   unsupported address lines. The old and new counts measure different things.
4. Repeated reads matched the original source and assessment and returned the
   same new result. All ten scope and assignment snapshots matched.

| View | Verified outcome |
| --- | --- |
| Mission Environment | Range showed four Likely internal and four Unknown networks. Across all scopes there were ten rows, including two other Unknown networks. No manual ownership reviews. |
| Standard and Technical maps | Both displayed three Likely internal subnet cards. The fourth network was the OPT3 /30 transit link between devices. All ten shared network rows matched Mission Environment. |
| Firewall details | Six addresses matched. OPT2, OPT3, OPT4 and OPT5 supported tentative hints. WAN and OPT6 stayed Unknown. |
| Technical sharing | Basic omitted ownership. Detailed showed it. Switching Network ownership off and back on hid and restored the three labels. |
| Communications | Six saved windows still yielded four peers and 25 records. All four peers matched Map and appeared under Likely internal. The saved-range grouping and direction counts were unchanged. The selected address matched one new interface receipt. |

The 33 Library items, 22 ingestion records, 46 jobs, three layouts and Map
preferences were preserved. Result count rose from 46 to 47 and version
groups from five to six. The saved assessment, assignment and source were
unchanged. This verifies the local Range workflow only.

## Reporting limitation

System Health reports the new `scoped_interface_recheck` calculation family
as `UNKNOWN`. Its generic status reader recognizes fixed calculation
contracts. The supplement uses assessment, assignment and scope identifiers
as parameters. Its own reader verified the linked result. The generic status
needs a separate contract check for this family. It must retain Unknown for
unreadable or ambiguous metadata. This status is separate from the ownership
classification of any interface.

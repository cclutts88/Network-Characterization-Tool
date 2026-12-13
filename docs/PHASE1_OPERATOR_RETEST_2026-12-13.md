# Phase 1 operator retest · VM 301 · 13 December 2026

**Build `cb133a5` in Chrome at 1920 × 903.** This was a guided inspection
with the existing administrator account. I opened all 46 non-Map
destinations listed in the [original walkthrough](NOVICE_OPERATOR_REVIEW_2026-12-13.md#coverage-and-limits)
with the Operator Guide enabled. Each showed its workspace and Guide.
The checks below used saved records. No new scans, imports, device
collections, policy changes or report generation were needed. I restored
the Guide to off, checked that preference and returned to Network Scope.

## First-priority findings

| Check | Observed outcome |
| --- | --- |
| Report coverage | Home Default showed Current and No paths evaluated before opening. The open report explained that there were no observed target services, exposure remained unknown and the 25-candidate warning covered the wider inventory. A network with no report had its own label. |
| Stale report and filters | The blue net report retained its out-of-date warning. Selecting Internet and Expected Blocked showed 0 of 75 with instructions for clearing filters. Restoring both selectors to All returned 75 of 75. |
| Count explanations | Host Inventory explained its pre-filter counts. Review Hostnames explained distinct addresses in one scope. Scan History, Evidence Library and System Health explained their different inclusion rules. Both new How NCT Works sections opened. |
| One collection | Opening the older device record showed “One collection open. No comparison has run.” Compare stayed disabled with an explanation. The selection and message survived Interfaces And Routes, Policy, NAT And Objects and Device Configurations. |
| Two collections | **Open issue.** The later retained pfSense state upload and earlier configuration share an address. The picker enabled Compare and announced two selections. The comparison then rejected the state file and directed the user to Map NAT comparison. No live compatible pair was available in these two records. The compatible-pair and clear-after-comparison paths passed in offline Chromium only. Map was left unopened. |

## Count reconciliation and evidence handoff

- Host Inventory showed 23 hosts or devices, 89 findings, five latest
  scan groups and one named scope. Scan History showed six historical
  groups. Review Hostnames showed 28 IPs in Range. The library showed 22
  active encounters. Intake showed 12 supported records. These totals
  alone cannot identify which IPs refer to the same physical device.
- With Guide on and off, a center click on the wrapped blue net link
  returned eight rows. Exact address search narrowed that to one. The
  source opened as prepared saved analysis. Back restored the exact filter
  and one row. The focused Guide still omits the equals-sign shortcut.
- The blue net second scan in Evidence Library and Scan History led to the
  same 60,472-byte XML with eight hosts. Both SHA-256 values were
  `c92160fd75606e5b5263c3fbba514a11d7ab25e6d8ee8446ece8964a63c47a75`.
- Scan Comparisons showed the same local earlier and later times in the
  selectors and preview. Selecting the oldest later scan disabled Compare.
  Both Guide settings showed seven Coverage Windows rows with both actions.

## Follow-up for the next usability pass

1. **Device selection.** Indicate why state-only files cannot be compared
   with configuration records before offering Compare. Keep the source
   accessible. Retest with incompatible and eligible pairs.
2. **Repeated CIDR.** Nine of ten Nmap encounter rows printed one CIDR
   twice in Network. One printed it once. The catalog query in
   [evidence_library.py](../app/evidence_library.py) concatenates the
   saved network name and CIDR with the recorded targets. The UI displays
   the combined field as supplied. Render one copy of identical CIDRs
   per encounter while preserving names, distinct targets, separate
   records and source metadata. Test saved, manual and mixed targets.
3. **Visible next action.** The reopened Recovery receipt showed all ten
   local timestamps. The completed checklist occupied 970 px inside an
   869 px scroll area. Its final steps and Return shortcut needed scrolling.
   Keep the next action visible. The existing shortcut worked.
4. **Guide and layout.** The report Guide gave the correct opening advice,
   then read the clicked summary as joined text. Use a brief explanation
   specific to report rows. With Guide on, Mission coverage needed 1,180
   px in 1,103 px. Three Sessions And API Pulls tables needed 1,120 px in
   1,103 px. A Retained Summaries table also measured 1,120 px in 1,118 px.
   Mission and Sessions fit with Guide off.

The live pass verifies this deployment and these operator paths. Independent
novice testing, overlapping scopes and stable release qualification remain open.

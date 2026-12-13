# NCT novice walkthrough · VM 301 · 13 December 2026

**Build `8a1e6c5`, Chrome, 1920 × 903.** I used the full browser width
and the existing administrator account. I approached the exercise as a
first-time analyst. This is a guided usability inspection, not a study
with an independent novice. The new Recovery change was tested separately
in an isolated browser. Map is deferred.

## What an analyst can establish

I started at Network Scope, found Range as the active collection context,
and followed saved coverage into inventory. The Range link opened eight
matching rows. An exact address search led to a verified, dated eight-host
scan. One Back action restored the one-row filter. I could identify the
source without collecting more data.

The inventory showed 23 hosts or devices across five latest scan groups
and one named scope. Review Hostnames showed 28 observed IPs in Range.
The Evidence Library listed 22 active encounters. Each count answers a
different question. The screens did not establish why every extra address
was present, whether those addresses are still in use, or which records
describe the same equipment.

**Example handoff from the exercise.** In Range, the selected subnet had
eight matching inventory rows. Its retained source was dated 20 November
2026 at 12:42 PM in browser local time. An earlier matching baseline was
available at 10:37 AM. No live availability check was made. For Home
Default, the saved report evaluated no paths. Exposure remains unknown
from that report. Review dated source coverage before drawing a conclusion.

## Prioritized findings and retest instructions

### First priority · conclusions that could mislead an analyst

1. **A current report can contain no assessment.** Open Reach → Exposure
   Reports → Home Default. The row reads “Current”. The panel showed five
   sources, zero observed target services, zero evaluated paths and zero
   candidates. A warning also said one query reached a 25-candidate limit.
   The introductory text correctly explains freshness. The collapsed row
   still invites a false all-clear. Add “No paths evaluated” beside the
   freshness label, explain the missing input, and identify which evidence
   the limit applies to. Confirm the warning's origin before changing the
   calculation. Retest with a zero-input report, an ordinary report, a
   filtered-to-zero view and a stale report.
2. **Different counts lack a shared explanation.** Follow the three
   views above, then compare Scan History's six recorded groups with
   Inventory's five latest groups and System Health's 12 supported intake
   encounters. Avoid treating the differences as missing records. Show
   each total's unit, scope, time basis and inclusion rules near the count.
   Link to the records included and explain excluded records where the
   data supports that explanation. Test with an analyst who must explain
   the difference without opening the manual.
3. **A single device result can sound like a completed comparison.**
   In Device Overview, open the older of the two retained collections.
   Continue through Interfaces And Routes, Policy, NAT And Objects, then
   Device Configurations. The selection survived and Compare stayed
   disabled. “Device analysis complete” remained alongside “No comparison”.
   Say “One collection open. No comparison has run.” Keep the reason
   there is no earlier baseline. Test again with a compatible pair.

### Second priority · following the evidence without losing context

4. **Mission coverage still scrolls sideways.** With Guide on, Networks,
   Devices And Visibility needed 1,180 px in a 1,103 px region. No
   horizontal scrolling instruction appeared. The final evidence column
   can be partly off screen. Sessions And API Pulls had three 1,120 px
   tables in 1,103 px regions. Those four regions fit with Guide off.
   Use the responsive layout already working in Coverage Windows. Check
   the rightmost date or action, long source names and the first and last
   rows with the Guide open. Keep these distinct from Coverage Windows,
   whose seven rows fit with both actions.
5. **Traffic Patterns introduces the expression field too early.**
   Direct entry now links to Coverage Windows. Following that link and
   choosing Analyze traffic opened the saved window. The populated view
   still began with instructions to select a window followed by the
   expression controls and syntax. Put a short summary of the selected
   source, observation point, scope and local interval before filters.
   Offer a plain-language first step and keep the expression reference
   available. Check that the selected source stays visible after filtering.
6. **Exact address search works, but the Guide omits the shortcut.**
   A partial address ending in .1 returned .1 and .10. Prefixing the
   value with an equals sign returned only .1. The explanation appeared
   by the export area. The focused Guide described searchable fields
   without explaining exact matching. Put the example beside the search
   input and repeat it in the Guide. Check that Back preserves the exact
   value and one matching row.
7. **Two routes to a saved scan emphasize different tasks.** Scan
   History → Analyze and Host Inventory → Open source analysis both
   reached retained evidence. The settled heading and Guide identified
   the saved result. The page introduction still described uploading XML.
   Make the introduction reflect the active task and keep the return link
   near the result. Test both direct entry and a saved-result deep link.

### Third priority · guidance, keyboard access and handoff

8. **Some Guide entries describe controls without explaining the task.**
   Expanding Scan Details from Mission Environment produced generic
   activation advice and retained the Mission context. Accounts opened
   with “How This Workspace Fits Together”. Explain when to choose Saved
   Networks versus Scan Profiles and give Accounts its own short role
   explanation. Verify both mouse and keyboard focus.
9. **Tutorial dismissal loses keyboard focus.** Guided Setup & Tutorials
   opened at scroll position 0 in a 758 px panel and recommended Find
   and Open Retained Evidence. Escape closed it but focus returned to
   the document body. Return focus to Account and settings when the menu
   closes. Retest the next Tab key and preserve existing tutorial progress.
10. **Evidence review and retirement share the same action stack.**
    In Evidence Library, open Files and context on a retained device row.
    The inline details worked. Open analysis and Retire from ordinary use
    are still adjacent in the Open column. Group retirement with management
    options and label its consequences before confirmation. The library
    labels dates UTC while Scan History uses local time. Offer both on
    the source detail for handoffs. No retirement was attempted.

## Coverage and limits

I opened the following 46 destinations with the Guide enabled, checked
the opening instructions and available actions, and followed the saved
evidence paths described above. The Guide was restored to its original
off setting and verified after reload.

| Area | Screens visited |
| --- | --- |
| Mission | Network Scope, No-Strike, Available Tools And Access, Networks, Devices And Visibility, Special Device Roles |
| Device collection | New Collection, Upload Configuration, WAN Designation, Collection History |
| Scan workspaces | Saved Networks, Scan Profiles, New Scan, Active Scans, Schedules, Scan History, Import & Investigate |
| Arkime | Coverage Windows, Traffic Patterns, Communication History, Sessions And API Pulls, Communication Summaries, Retained Summaries |
| Identity | Evidence Overview, DHCP And DNS Evidence, Arkime DNS Answers, Scoped Hostname Review, Hostname Upload, Review Hostnames |
| Analysis | Host Inventory, LFA, Device Overview, Interfaces And Routes, Policy, NAT And Objects |
| Comparison | Scan Comparisons, Device Configurations |
| Hunt and Reach | Network Evidence, Offline Exploit References, Device Command History And Changes, Path Assessment, Proposed Changes, Exposure Reports |
| Support | Accounts, Evidence Library, System Health & Storage, Updates & Recovery, How NCT Works |

The review used existing evidence. It did not submit imports, start scans,
contact devices, generate reports, change policies or accounts, or alter
retained evidence. I did not start or reset the user's tutorials. The
administrator view cannot establish what an analyst or viewer can access.
The [earlier acceptance exercise](NOVICE_OPERATOR_REVIEW_2026-12-12.md#a-short-acceptance-exercise)
still needs an independent operator, a disposable data set with overlapping
addresses and a recorded handoff. This pass does not qualify a release.

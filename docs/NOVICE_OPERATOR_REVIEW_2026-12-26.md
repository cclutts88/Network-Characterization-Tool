# First-time characterization review · 26 December 2026

**Decision recommended for discussion** · Remember what the analyst is viewing across pages. Keep the scope stamped on a report, the interfaces a device connects to, and the rules for collecting new evidence independent. Protect unfinished reviews before changing navigation.

**Overall experience** · A beginner can establish a useful picture from saved reports with guidance. Following one record back to its source is easier than staying inside one scope across several workspaces. An analyst working alone could reasonably report an all-scope count as a Range count, miss a review button, or repeat a completed pull.

## What was actually exercised

- Local Proxmox VM 301, installed build `324905e`. A novice-role reviewer used Chrome and the existing signed-in session with saved data. This was a read-only characterization walkthrough. No new live collection, publication, approval, connector change or deployment was requested from the browser during the review.
- Isolated Ubuntu copy of `324905e`. Real rendered pages with simulated responses for inventory arrival, exclusions, errors and delays. For Arkime, a fresh reviewer received visible page and tutorial text in stages and chose actions. The primary drove a disposable browser with the application and temporary database, simulated admin identity, and sample responses in place of external Arkime. No Range secrets were needed.
- The incoming review covered Host Inventory. We separately reproduced its five issues and investigated a delayed response. Only the items explicitly described below were exercised. This is an assessment of usability, not certification of every page, role, backend process or a fresh live network characterization.

## How the work felt on 301

| Stage | What helped | Where an analyst can lose the thread |
| --- | --- | --- |
| Mission and visibility | Review an Existing Network gives a safe starting sequence. Range was active. Coverage distinguished eight addresses on the Blue network and partial visibility. | Likely internal, Unknown and evidence totals sit beside authorization information. Explicitly say what has been observed, what is missing and what is permitted. |
| Inventory and names | Scope labels and unnamed addresses are useful. A filtered device led to the dated original through Device identity, Evidence Library and Device Analysis. | General navigation opened All scopes, showing 24 inventory rows across six scan groups. That is a different population from Blue coverage. Pending beside an enabled-device /32 requirement reads like an instruction. Explain who, if anyone, needs to act. |
| Devices | Collection History separates completed from cancelled work and explains that reviewing it makes no contact. | A row opens details. Make Open saved analysis obvious alongside the completion message. Distinguish where the report was collected from the networks attached to each interface. |
| Comparing and investigating | Choosing the evidence to compare is a sensible check. | Compare asks again and Hunt opened All scopes. An analyst has to remember what each page is showing. Always display the scope and interval beside a proposed comparison. |
| Passive evidence | Communication History explains that a gap in retained windows does not prove a sensor outage. A paused definition and a completed manual request can coexist. | Coverage opens across active and historical scopes. Explain why a window is not comparable and link to the qualifying stream or the missing prerequisite. |
| Map and handoff | The map showed three devices, twelve subnets and eighteen hosts. These describe topology and need not equal inventory rows. | At 52% zoom the labels were small and remote groups appeared far apart. Offer a clear focus on the selected scope with adjacent infrastructure identified separately. Provide a route back to the dated evidence and a short handoff example. |

## Scope proposal for analyst review

**Example when starting in Range** · Viewing **Range** ▾ · **Show all scopes** · **Unassigned evidence**. At the point of a decision show **Recorded in Range** and, only where relevant, **New collection uses Range**. A view selector changes only the records being viewed.

1. Start from the active scope for ordinary analysis when there is no explicit selection. Keep the analyst's choice in that tab, including a deliberate All scopes choice. Carry the view, search, page and selected row through a round trip. If a page cannot honor it, explain the limit instead of silently widening. Show the filtered count first and label the separate overall count.
2. An original evidence link opens the exact saved record. If its scope differs, show the difference and a return link to the prior view. Never relabel old evidence, inherit approval across interfaces or merge overlapping addresses. Infrastructure spanning scopes can be visible as context with each interface labeled.
3. For an ambiguous sensor, an unmatched network or conflicting records, leave the assignment unresolved and explain what needs review. Avoid repeated prompts for a known, unchanged context. A view choice cannot approve new collection or override exclusions. Keep historical, archived and unassigned evidence discoverable.
4. On a mixed-scope comparison, require an intentional choice of both sides. Keep each label on screen. A useful acceptance test follows two records with the same address from different scopes through Inventory, Arkime, Map and Back in two independent tabs. Test a missing scope and a changed active collection context too.

**Direct links versus detours** · The guide describes a handoff between Inventory, Hunt and Standard Map. In Linux, direct Hunt and Map links included the chosen scope and cleared it for All scopes. The novice encountered All scopes on reaching Hunt during the broader journey. There is no evidence that every direct link is broken. The issue is that taking a detour can lose the choice without a clear explanation. Hunt labels filtered CSV separately from full JSON. Repeat the included scope beside each download. Reach distinguished an empty service report from a missing one and explained that the report does not prove current reachability.

**Observed navigation test** · With Training selected, Host Inventory → Arkime → Sessions And API Pulls → Host Inventory through the sidebar reset the filter to All scopes at both widths. Clicking the current Inventory entry while already there kept the selection. This is loss of viewing context. No evidence reassignment was observed.

## Host Inventory issues to fix

1. **High · Unsaved work disappears.** Open a pending mass result. Change a role, type a reason and acknowledge unknown hardware. Refresh inventory closed it without warning. The reopened review lost the reason and role. We also delayed a refresh, started editing while waiting, then let the earlier reply finish. The draft disappeared at both widths. No publish or review write occurred. Hold redraws while editing, warn on intentional discard and require fresh review when the underlying evidence changes.
2. **High · Old rows still look usable.** A simulated temporary failure displayed a red error and kept both rows and the preceding Updated time. The error cleared on success. Keep the rows but say “Refresh failed. Showing the last successful read at …” and distinguish this time from Last observed. Show when refresh is paused and why.
3. **Medium · Four controls got generic help.** Replace “This activates …” with the effect and the next visible result. Review host checks the name and scope. Device identity compares original reports. Review result inspects a pending mass result. Only Approve and publish releases that result. Refresh inventory rereads saved data. Scannable is a separate flag and starts no contact.
4. **Medium · Review host falls outside the visible area.** With the Guide open at 1366 pixels, only four of six headings fit. The table needed 1020 pixels and had 636. All six fit at 1920. Keep the review state and action by the address and separate the joined “Not recordedNo direct link” text.
5. **Training gap** · The analyst tutorial list lacked a dedicated Host Inventory exercise. Walk through a new row, read time versus observation date, an exclusion, the original source, conflicting roles and unknown equipment. Show how to leave a result pending, recover from a failed refresh and return to the same scope. A matching profile cannot establish software compatibility.

**What worked** · A second sample appeared after about 30 seconds at both widths with its exclusion visible. The automatic refresh check held while a review was open or search had focus. Summary counts cover the unfiltered population and a dual-source host can appear under both sources. Existing copy explains this, but labels on the numbers would help.

## First-time Arkime setup

The fresh reviewer picked Sessions And API Pulls unaided, then tried Available Tools And Access. That page records a description of access. It cannot configure a connection. Step 1 of Save and Review an Arkime Pull directed the reviewer to an administrator even while signed in as an NCT administrator. The reviewer correctly stopped.

- Add a direct route to the [deployment guide](ARKIME_CONNECTOR_RANGE_SETUP.md). Explain the separate NCT administrator, server administrator and Arkime administrator roles, who supplies the trusted viewer and reader, how to request setup and what the analyst can do meanwhile. Never ask for secrets in notes. Show “Configured” separately from the last successful request. Opening the page performs no connection test.
- Following a simulated installer handoff, the reviewer chose a one-hour Training definition, kept scheduling paused, requested one window and confirmed two sample sessions. After application restart, the original response opened and both receipts remained available. The result was complete for the query. Capture coverage remained unknown.
- **Refresh pull status** showed Complete while Retained Arkime Imports still showed no entries. Reopening showed the saved receipt. A repeat test held the list at two entries until **Refresh retained imports** showed three. Link directly to the receipt, and explain the separate refresh in the meantime. Do not request the same data again to refresh the list.
- **Next fixed window** was ten seconds earlier than both bounds of the first manual request. The scheduled window and the manual request use different clocks. Label the scheduled window as such and show the actual manual interval in the attempt.
- **Use saved session on Map** brought the source link into the placement form. With only session evidence, no topology or reviewed placements existed. The source scope was not visible in the expanded form. Show the source scope, observation point and time next to the link, without guessing attachment or coverage.

### A completed pull can still fail coverage comparison

**High priority** · On 301, Coverage Windows briefly indicated no available automatic stream. After returning and waiting, the reviewer saw a stream and a separate warning about disagreement between the retained import and pull record. Verify the loading sequence before classifying that initial state. Keep any genuine continuity gaps visible.

In Linux, all three new sample pulls showed the disagreement warning. The coverage comparison tested timestamp text. The saved import included zero milliseconds, while the pull expressed the same UTC instant in whole seconds. Those two time fields were the only differences checked by that comparison. Representing equivalent instants identically in a temporary comparison made all three pass that check. Different scopes and genuinely different times still failed. No stored records were rewritten. The cause for 301's records remains unconfirmed.

Before any fix is accepted, test equivalent times, genuine millisecond differences, invalid times, scope versions, overlapping addresses and source mismatches. Preserve original times and source links. Keep ambiguous windows out of continuity calculations. Verify status, receipt and coverage together on a disposable installation.

## Practical end to the tutorial

Ask the analyst to explain one conclusion with the scope, time of observation, original report, corroboration, unresolved gap and next review action. Example for this Range exercise — “Blue has eight addresses in the coverage view. The inventory total spans more networks. Passive visibility is partial. Attach the dated report and the relevant window before making a claim about a host. Leave uncertain names unverified.”

## Verification limits

The Linux cross-workspace, intake-progress and inventory browser checks passed. The main browser matrix included 1024, 1440 and 1920 pixels. The targeted checks used 1366 Graphite SOC and 1920 Amber CRT with Guide open. 58 focused tests passed with one library deprecation warning. These tests do not establish usability on their own. No live provisioning, new traffic, live backend load study, real novice user study, exhaustive feature certification or fix acceptance was performed. The observed problems remain open for corrective work.

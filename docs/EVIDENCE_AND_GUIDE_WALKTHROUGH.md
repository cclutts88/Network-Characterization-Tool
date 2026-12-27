# Evidence dates, comparison counts and first-use walkthrough

27 December 2026 · Foundation development · application tree `c1740e32ddc46bc9eb987cc8e3ca2f64e0dbb07a`

Follow-up to [the 2751316 characterization retest](CHARACTERIZATION_RETEST_2751316.md). The local Range check used a disposable copy. The installed 2751316 service remained in place.

## What an analyst can check

- **Host Inventory → Evidence and history.** Read the completion date next to each report. The latest activity for the host can be newer. Missing times read **Not recorded**. A MAC address with several possible source files no longer points to an arbitrary first file. The original reports remain available for inspection.
- **Scan Comparisons.** Check the coverage warning, then open an address under **Incomplete port coverage only**. A missing row alone contributes no changed address. A missing path stays separate too. If there is a reported difference at the same address, the address counts once and its gaps remain visible. A reported change from open to filtered does not by itself establish that a service disappeared.
- **Build network change view.** Check each scope name even if the address ranges match. The totals cover loaded groups. A refresh clears the previous figures before loading and ignores delayed replies from older requests.
- **Device reports.** Recorded scope is collection context. An Evidence Library entry can still lack a reviewed assignment for the whole report. No assignments, permissions or source records changed.

## Walkthrough and corrections

An authenticated Linux browser followed the 45 sidebar destinations plus Evidence Library, account administration, scope safety, system health, updates, How NCT Works, login and the standalone Map traffic view. This covered navigation and first-use screens. The scope safety link redirects. Login is outside the Guide. The traffic view with no selection returned its expected missing-context error. The separate Recovery application and full deployment were outside this pass.

The survey compared visible paragraphs, notices, hints and list items longer than 64 characters outside tables, navigation and side panels. Across the first 50 routes at 1366 pixels with the Guide closed, the count of blocks over 220 characters fell from 70 to 2. The remaining two were the shared collection-readiness warning in New Scan and Schedules. This measure includes repeated page visits and empty states. It is not a count of all text or evidence rows.

- **Mission and collection.** Kept shared effects, authorization, contact, partial results and the warning about secrets visible. Moved examples, formats, version history and interpretation to expandable Guide entries.
- **Arkime and hostnames.** Kept the next action on the page. The tutorial now tells the analyst to choose Analyze traffic on the saved window. Detailed coverage, empty export and interpretation notes are available in the Guide.
- **Inventory, devices and comparison.** Kept the evidence, dates, limits and scope choices visible. The Guide explains what the reports establish. No new collection, processing or storage path was added.
- **Hunt, Reach and Map.** Preserved export scope, simulation limits and review actions. Remeasured protocol, port and address fields after correcting clipping with the Guide open. A page-width check alone had missed this.
- **Health, library and recovery entry.** Start with current status or the file to inspect. Expand details for interpretation, recovery prerequisites and measurements.

The existing seven tutorial topics now hold 29 walkthroughs for administrators and 27 for analysts. The novice reviewer checked all 25 targets in the eight additions. Changing Guide topics now returns to the start without resetting the same explanation as it is read.

## Verification and limits

- Isolated Ubuntu, 850 focused Python checks, six additional route tests and 25 JavaScript runtime scripts passed. A duplicate test selection first ran account setup twice and hit its duplicate-name guard. The same failure reproduced on the unchanged base. Rerunning unique tests passed without weakening the guard.
- The authenticated browser exercised a generated comparison for two scopes sharing the same range in Graphite at 1366 and Amber at 1024. One scope showed no changed addresses, the other one, with four missing port results in each. Separate checks covered stale replies, failed refreshes, role visibility, keyboard access, progress, original dates and absent timestamps. The novice reviewer verified Reach at 900, 1024 and 1366.
- Disposable local Proxmox VM 301 ran this application from a verified read-only copy on the installed runtime with networking disabled and synthetic records in temporary memory. Four omitted results in either direction yielded zero changed addresses. A mixed example kept the actual difference. Two scopes sharing the same addresses yielded one changed address and eight gaps. Source dates, missing dates, scan-only links, response limits, authenticated Guide access, analyst restrictions, original DNS bytes and tutorial progress across restart passed. The check compared live service identity and start time before and after. The temporary mount and uploaded media were removed.
- This establishes development and local Range acceptance for these changes. It does not qualify an update, certify every populated or destructive workflow, or establish mission readiness. Live installation, promotion and publication are separate decisions.

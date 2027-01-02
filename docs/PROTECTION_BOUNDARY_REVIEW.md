# Protection boundary review

22 December 2026 · Design under review · Local baseline `169d20c`

## Operator decisions

1. **Which devices should be available?** On 30 December 2026 Chris chose analyst selection independent of the scan ranges. Show all devices the analyst may see. A management interface can be outside the scan subnet. Allow a deliberate login attempt or skip the pull. Identifying a device, viewing a scope or finding a route must never initiate contact. Keep overlapping addresses distinct, retain the evidence context and check permissions, account assignment, device trust and Global No-Strike independently. The earlier proposal to nest device targets inside scan ranges is superseded. Existing device-specific limits and approvals remain in force.
2. **What should an upgrade do with existing work?** On 30 December 2026 Chris chose administrator review before upgrade. Preview the proposed limits against each queued job and schedule. Recheck at upgrade and dispatch. Matching work keeps its existing state, including independent holds. Require explicit resume for work that no longer qualifies. Missing proof cannot qualify. Keep historical evidence readable and preserve existing permissions. The upgrade workflow is under isolated qualification. No live limits have been applied.

## Choosing a management address · 1 January 2027

In New Collection, open Details on a device and select Choose management address when another eligible address is available. Check the source scope and the active management scope before picking an address. The same IP in another scope can belong to a different device. These choices are available plans, not proof of identity. Return to the evidence to compare, or skip the row for this review. Undo or refresh shows it again. Skipping does not cancel a job or withdraw an approval.

The selected plan is checked again before filling the editor. A fixed address on Global No-Strike blocks preview even when optional device limits are off. Preview does not resolve hostnames. NCT checks resolved addresses before contact. Restricted users still need their own grants and assigned accounts. A scan range grants no device access, and choosing a management address grants no scan rights.

## Administrator preview · 30 December 2026

Mission Environment → Preview scan limits before upgrade compares proposed allowed IPv4 ranges in each selected scope. Comparing is read-only. The administrator can try another proposal without saving anything. The preview does not inspect a separate upgrade package or set policy.

**Save comparison only** rechecks the proposal and saved work before adding a dated record. The signed-in administrator, previous review, active scope versions, saved plans, unfinished portions, linked network ranges and assignments, and collection setup must still match. Another save or a changed comparison requires a fresh preview. A damaged record needs review. An unreadable collection setup can prevent saving. Nothing here clears a pause or changes the originals.

**Check latest saved review** compares the saved proposal again. Expand the result for its reviewer, date, proposed ranges and exceptions. Expand an exception for its reason, available targets and record ID. The result describes the last check. A matching review does not authorize contact.

**Approve for upgrade** · In Mission Environment open **Preview scan limits**, save the comparison and select **Review approval and exceptions**. Check the listed ranges and exceptions. Unlisted scopes will be blocked for scans. Approve the review for the next compatible upgrade and give a reason. If the saved work changes, withdraw the pending approval and compare again. The active ranges stay in effect until the update succeeds.

**During the upgrade** · Both versions must understand the approved plan. Recovery checks the stopped installation again before taking the backup. An active lease, signs of a started scan or uncertain work still block the upgrade. Recovery applies limits after sign-in while collection remains paused. The original plans, queue order, permissions and evidence stay intact. A scan that fits can proceed when its other requirements are met, even when a held scan is ahead of it.

**Resume an exception** · Return to **Review approval and exceptions**. Check the record ID and reason against the active limits. Clear the mismatch first. Even a later expansion of the ranges leaves the exception held. With no approval pending, choose **Resume** on that specific item and give a reason. A schedule and a previously prepared run can have separate holds. Eligible work may start immediately. Other pauses and checks remain in force.

**Recovery limits** · Before first adoption, older installations need a compatible application and Recovery helper. A compatible restore reapplies a committed decision under pause. Recovery refuses to replay a changed queue or run software that cannot enforce the active limits. Qualify the packaged upgrade and fallback on the installation before rollout.

- A schedule and a run already prepared from it can have different targets. Check each separately. Prepared runs use only unfinished portions of their saved plan. A queued scan can also appear individually. Counts refer to records, not unique contacts.
- Full coverage within one scope is required. A changed or inactive scope, a moved Saved Network, missing original review or inconsistent plan requires review. Existing pauses and independent holds remain in place.
- An address match alone cannot authorize work. Permissions, current safety reviews, Global No-Strike and operational holds still apply. The upgrade must repeat the check against confirmed limits, retain qualifying work and require explicit resume after mismatches are resolved. That transition is still open. Device pulls remain separate.

## Existing controls and gaps

| Decision point | Existing behavior | Required protection |
|---|---|---|
| Mission Environment | `collection_safety_setup.py` binds the active scope version, review and No-Strike revision. `mission_environment.resolve_collection_mission_review` distinguishes unknown from prohibited. | Store explicit destination approval separately from evidence identity. An empty exclusion list cannot grant permission. |
| Roles | `auth.ROLES` contains admin, analyst and viewer. | Restrict maximum-area edits to admins. Define how an admin delegates a scope-specific crew lead before implementing that permission. No implicit elevation of analysts. |
| Manual or queued scans | `poc.certify_scan_contact_phase` checks the saved review and recomputes exclusions. | Check full target containment before admission and each contact phase. Block mixed requests with an explanation. Preserve all stricter exclusions. |
| Scheduled work | `scheduled_work.prepare_occurrence` checks the definition and Global No-Strike revision in a write transaction. | A schedule cannot carry old authority forward. Bind each occurrence to reviewed revisions and recheck at dispatch. |
| Device plans | `device_boundary.enforce` requires an enabled boundary for vault use. The manual path currently allows a disabled boundary. `device_configs.certify_device_collection_plan` checks all returned IPv4 addresses. | Apply the approved restrictions equally to both paths. Require a single unambiguous reviewed destination and recheck the same identity before contact. |
| Evidence and reports | History distinguishes the reviewed contact scope from subsequent evidence assignment. | Preserve both. Keep imports, saved analysis and reporting available during suspension. A discovered neighbor stays review-only. |

## Live Host Inventory decisions

[Open the offline design preview](host-inventory-preview.html). It uses fictional observations and a manual clock. It makes no network requests, records no live permissions and does not persist changes.

1. **Identify.** Reuse Current network → Host inventory. A new in-bounds address has a target in the corner of the IP cell. Keep the existing IP details action distinct. Show a reason instead of a target for a No-Strike match, out-of-area address, unresolved scope or changed identity. A repeat IP in a different scope is a separate host.
2. **Approve.** All analysts in the active scope may click once to mark that eligible host **Scannable**. Show the address and a withdrawal action immediately. This is separate from approving a scan plan, device access, credential use or assigning evidence. Prior scan history alone grants no permission.
3. **Review a batch.** The operator chose Mass Scan as the repeat-check event. The preview lists every eligible host, including previously approved hosts, and explains each hold. It replays sample results only. New IPs stay unapproved. Existing device reports remain evidence, independent of permission to scan.
4. **Inspect the result.** Preserve the original observation and its source immediately. Display the last verified name alongside the proposed result. Analysts may confirm the evidence scope, give the device a name, mark it good or keep it pending. An evidence assignment cannot extend operating permission.
5. **Wait one hour.** Only a complete, unchanged result for a previously verified identity can be accepted automatically. New, changed, conflicting, incomplete, withdrawn or held records require review. A hold must survive later observations. The hour starts when the result is ready for review. It never expires or renews permission. Record manual and automatic decisions separately.

### Limits of the demonstration

The sample compares scope, IP, verified name, type, OS and services. It uses a fixed conflict example. A live decision would also need trustworthy identity evidence and an unchanged approval revision. Never infer identity solely from reuse of an address. Keep uncertain matches pending. Preserve source IDs, collection times and original observations independently of the analyst's display name. Do not publish a pending suggestion as a verified label in Map or exports.

### Integrated development workflow, 22 December

Open Analysis → Host Inventory. The existing Current Network page requests review metadata on visible page copies from `network_inventory.page_network_inventory`. It checks for changes every 30 seconds while visible. Open details, review dialogs and focused controls pause automatic replacement. Filters and page selection remain in effect. The target is an advisory flag only. The demo clock and sample batch controls are absent.

1. Check the evidence scope and source. Resolve missing assignments at the source. The target requires a reviewed active scope, an enabled exact /32 entry, no Global No-Strike match and no reported identity conflict. A wider device subnet alone does not qualify.
2. Select the target to mark one address Scannable. Select Withdraw approval to remove the marker. Only authenticated analysts and administrators can write. There is no scope-membership list beyond the installation's active reviewed scope.
3. Choose Review host to compare prior verified fields and current evidence. Confirm the evidence scope and enter a display name. Keep pending pauses verification only. Mark verified records a manual decision. The label is local to Host Inventory. Neither action changes the source, shared identities, maps or exports.
4. Review stale approvals again. A changed host snapshot, policy revision or retirement lineage invalidates a match. A lineage change hides the prior summary even when an unrelated host was retired in those source families. This conservative behavior trades extra review for avoiding retired details.

`inventory_review.record` appends scoped revisions to `app_settings` using the shared database connection. It compares the source revision before obtaining the writer lock and checks the same connection's SQLite data version under lock. Review tokens bind evidence, safety state and the prior decision. Shared evidence and assignment paths never consume these flags.

The isolated VM tests used a synthetic evidence model, source adapter and session identities. The protected retirement authority and SQLite writes were real. Browser checks used intercepted responses. Before a live upgrade, check the complete session-to-browser flow with populated retained inputs, revision capture under representative write load, restart and upgrade/restore on an isolated copy. Automatic acceptance remains on hold until a qualifying result and its review-ready timestamp can be established. No acceptance timer runs on merged rows.

## Proposed workflow and acceptance

For scans, show the maximum area, narrower limits, exclusions, reviewer and current revision in Mission Environment. A crew lead can narrow or suspend within the delegated scope. Approval remains valid until revoked or invalidated. A reminder never renews approval or resumes paused work. Record actor, reason, time and old and new revisions. Warn about affected work before saving. On restart, retain restrictions and preserve existing holds. Apply the upgrade decision above to existing work.

Use isolated fixtures with a recorded contact count. Require **zero contacts** for missing approval, disabled restrictions, stale versions, cross-scope plans, ambiguous targets, a partially outside subnet, exclusions, revocation and suspended or unconfirmed restart. Cover concurrent edits between preview and dispatch. Check that cancellation belongs to the same run and that earlier evidence remains readable. A positive control should admit only the approved fixture.

The [review tests](../tests/test_collection_safety_setup.py) cover reopen, scope identity, edits, scope switches and exclusion revisions. The [preview tests](../tests/test_scan_limit_preview.py) cover address containment, scheduled portions, conflicting selections, lost reviews and unchanged work. These checks do not qualify enforcement during upgrade, restart or dispatch. No new policy has been deployed.

## Local fixture constraint

The Rachael inventory found ten active bridges. Seven had no configured uplink or host address, including VM 301's bridge. Guest routing could still connect them. Establish isolation independently before adding a fixture. Keep existing exercise infrastructure, the two approved addresses and VM 301 settings unchanged.

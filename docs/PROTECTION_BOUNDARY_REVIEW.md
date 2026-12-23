# Protection boundary review

22 December 2026 · Design under review · Local baseline `169d20c`

## Decisions for the operator

1. **How should the two address limits relate?** Recommend one administrator-approved area per Network Scope and a narrower device list inside it. Approving a scan subnet cannot expand device access. If VyOS or pfSense falls outside the area, preserve its profile and block contact pending review. Independent lists would accommodate a separate management network, but an operator could no longer rely on a single outer limit.
2. **What should an upgrade do with existing work?** Recommend keeping existing evidence readable, holding new contacts and showing the administrator which queued or scheduled items need review. Pre-staging a proposed boundary before an upgrade can shorten that interruption. Neither option should infer permission from prior success or restart old jobs automatically.

## Existing controls and gaps

| Decision point | Existing behavior | Required protection |
|---|---|---|
| Mission Environment | `collection_safety_setup.py` binds the active scope version, review and No-Strike revision. `mission_environment.resolve_collection_mission_review` distinguishes unknown from prohibited. | Store explicit destination approval separately from evidence identity. An empty exclusion list cannot grant permission. |
| Roles | `auth.ROLES` contains admin, analyst and viewer. | Restrict maximum-area edits to admins. Define how an admin delegates a scope-specific crew lead before implementing that permission. No implicit elevation of analysts. |
| Manual or queued scans | `poc.certify_scan_contact_phase` checks the saved review and recomputes exclusions. | Check full target containment before admission and each contact phase. Block mixed requests with an explanation. Preserve all stricter exclusions. |
| Scheduled work | `scheduled_work.prepare_occurrence` checks the definition and Global No-Strike revision in a write transaction. | A schedule cannot carry old authority forward. Bind each occurrence to reviewed revisions and recheck at dispatch. |
| Device plans | `device_boundary.enforce` requires an enabled boundary for vault use. The manual path currently allows a disabled boundary. `device_configs.certify_device_collection_plan` checks all returned IPv4 addresses. | Apply the approved restrictions equally to both paths. Require a single unambiguous reviewed destination and recheck the same identity before contact. |
| Evidence and reports | History distinguishes the reviewed contact scope from subsequent evidence assignment. | Preserve both. Keep imports, saved analysis and reporting available during suspension. A discovered neighbor stays review-only. |

## Proposed workflow and acceptance

Show the maximum area, narrower limits, exclusions, reviewer and current revision in Mission Environment. A crew lead can narrow or suspend within the delegated scope. Approval remains valid until revoked or invalidated. A reminder never renews approval or resumes paused work. Record actor, reason, time and old and new revisions. Warn about affected work before saving. On restart, retain restrictions and require explicit confirmation before resuming.

Use isolated fixtures with a recorded contact count. Require **zero contacts** for missing approval, disabled restrictions, stale versions, cross-scope plans, ambiguous targets, a partially outside subnet, exclusions, revocation and suspended or unconfirmed restart. Cover concurrent edits between preview and dispatch. Check that cancellation belongs to the same run and that earlier evidence remains readable. A positive control should admit only the approved fixture.

The local SQLite tests cover the existing review prerequisites only. They exercise reopen, scope identity, edits, scope switches and exclusion revision changes. They do not establish address containment or service restart behavior. No new policy has been deployed.

## Local fixture constraint

The Rachael inventory found ten active bridges. Seven had no configured uplink or host address, including VM 301's bridge. Guest routing could still connect them. Establish isolation independently before adding a fixture. Keep existing exercise infrastructure, the two approved addresses and VM 301 settings unchanged.

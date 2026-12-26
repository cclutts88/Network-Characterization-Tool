# Identify the device before choosing a collection plan

22 December 2026 · Operator review of foundation 7e89223 · No application changes

[Try the nine fictional cases](device-identification-review.html) · [Original brief](DAYBREAK_BLUE_DEVICE_IDENTIFICATION.md) · [Current manual workflow](DEVICE_VAULT.md)

**Recommendation.** Use a device's reported platform and independently supported operational roles to recommend one compatible plan. Parse results to check that conclusion. A successful command only shows that the session accepted it. Failure may reflect permissions or incomplete output. Neither outcome establishes a device type. Avoid a broad command trial.

## Compare saved device identity · 26 December 2026

In **Host Inventory**, an analyst or administrator can open **Device identity**
below a unique address in the active scope. The inline view reads retained
reports on demand and pauses the normal refresh while open. Close and reopen
to compare the latest evidence. No Scannable flag or device contact is needed.

- Follow a dated collection or assigned upload to the Evidence Library. Each
  report keeps its own hardware make, model, software platform and configured
  roles. Hardware requires explicit evidence. The date for an upload is its
  activation time in NCT, not when the configuration was observed.
- Open **Other direct reports** to compare historical claims for that address.
  Never fill missing hardware from an older report. **Needs review** can
  indicate a changed configuration or a replacement device. It is not proof
  of either. Unknown means the source did not establish a value.
- **Neighbor reports** and **Saved profile labels** provide context only.
  An analyst decision is shown separately from the original indicators when
  its source and review are still current. A new scope assignment supersedes
  its predecessor. An upload requires an explicit matching local interface
  in the default routing context and an active assignment.
- The shared reader considers up to 300 records, 8 MiB per file and 48 MiB in
  total. Limited coverage is disclosed. A missing match does not prove that
  the device is absent. Unresolved and duplicate inventory rows remain outside
  the comparison until their scope and evidence are resolved.

The comparison uses the existing inventory revision, scope checks, device
review, source verification and retirement rules. Its read-only response
does not alter classification, publication, Map, Hunt, profile selection
or command execution. Keep the separate device review and mass result
approval actions for their original purposes.

## Desktop integration checkpoint · 22 December 2026

The walkthrough below is the original proposal. Chris narrowed approval to results
from the mass device method. Individual collections and manual configuration uploads
continue to take effect after their ordinary checks. An inventory flag, host
verification and approval of a result are separate decisions.

In Host Inventory, use **Review result** under the matching device address.
Check the scope, batch, original report and supported roles in the expanded row.
Explain any role change and acknowledge unknown hardware. **Approve and publish**
releases only that attempt. Closing the row, pausing updates or restarting NCT
leaves the decision pending. Failed attempts are viewable under **Attempt only**.
No timer, automatic retry, second table or visit to Collection History is required.

Only an internally marked mass result can enter this path. Its original record is
kept separately from the analyst decision. The published collection uses the
existing verification and analysis path. Only a single matching row in the original
active scope can display a result. Missing or ambiguous rows do not release evidence.
Scope and IP locate the row and cannot establish physical identity on their own.

This checkpoint covers retained synthetic results. The live batch producer,
independent identity binding and command-plan handoff are still outstanding.
No new live connection or automatic credential use is enabled.

## Operator decisions

1. **Review one host.** Show its scope, address, hardware make, model, software platform, active roles and any uncertainty. Distinguish a physical manufacturer from an adapter vendor. Keep unknown values explicit. A role may be observed, declared by an analyst or reported by a neighbor. Do not collapse those labels.
2. **Review the plan once.** For a verified match show the identity evidence, authorized account reference, intended identification and collection actions, exact expanded commands, purpose, scope, exclusions and accountability interface. One explicit approval covers one unchanged plan and one attempt for that device. A Scannable marker is separate. Recheck authorization, identity and plan before contact and before any transition to collection. A changed plan needs fresh approval. No credential trials, other hosts, retries or replay on restart.
3. **Stop on uncertainty.** Unknown make or model may stay Unknown when identity, software and roles are independently supported. Require analyst confirmation for that preview. If the platform or role remains ambiguous, show the missing proof. Do not infer a command set from a brand or extend authority to fill gaps. Any future identification-only contact needs its own reviewed plan when the collection plan cannot be specified up front. No such method is approved by this document.
4. **Log the attempt immediately.** Preserve the original result, raw evidence and accountability receipt independently of the inventory decision. Show whether each planned step passed, failed, was skipped or has an uncertain outcome. A connection success cannot stand in for command success. Unavailable command history stays unavailable.
5. **Review mass results before publication.** An analyst can correct the proposed device type or roles, then explicitly commit or leave the result pending. Keep original observations, actor, time, previous and revised values and the decision reason. A correction affects classification only. It never retries contact, rewrites command history or converts failure into success. If a correction would require different evidence, flag the gap. This decision does not authorize a new pull. No timed acceptance.

## Walkthrough

| Selected inventory row | What the evidence supports | New collection and preview |
| --- | --- | --- |
| Edge East, Training East | E17 identifies VyOS. Asset A12 independently establishes make and model. R08 supports routing. P03 is a matching approved profile, not evidence of routing. | Review the existing router plan for the verified device. Only an exact, current plan can receive the single approval. Compare returned observations before commit. |
| Gateway East, Training East | E22 supports pfSense. R09 and F14 independently support routing and filtering. Hardware is unknown. | Confirm Unknown. Preview the compatible combined plan without dropping a role. |
| Access West, reported by Edge East | A neighbor claims a Cisco switch. The reporter remains a separate VyOS device. | Show the originating report and the reported subject. No command recommendation from the claim. |
| Unclassified host | Generic Linux and an adapter vendor. A similarly addressed host in another scope is unrelated. | No platform selection or generated preview. Explain the gap and retain the existing safeguarded manual path. |
| Conflicting, excluded or retired | A profile disagrees, the chassis changed, policy blocks contact or a source is unavailable. | Clear stale suggestions and approvals. Withhold unavailable content and links. Show a specific reason to authorized reviewers. |

These examples are fictional. The prior VyOS and pfSense pulls used manually chosen platforms. Their success does not establish automatic identification. The handoff reports an operating scope without an evidence assignment. Keep those concepts distinct.

## What already exists

- [Host Inventory](../app/analysis_ui.py) renders retained page copies. [Inventory review](../app/inventory_review.py) stores scoped annotations. There is no verified device-to-plan handoff here today. Reuse the existing page and an on-demand host detail view. Never parse all reports on its 30-second refresh.
- [Device review](../app/device_review.py) separates local sections and neighbor claims in `identify`. `reports` checks retained artifacts, retirement and scope, falls back to collection scope when assignment is absent, and skips older readable reports by address. Its direct roles come from collection settings. `build` pools claims and profiles. A single surviving hint does not prove continuity. Reassignment, a competing identity, missing coverage or a stale source must prevent an automatic match.
- [Review queue](../app/device_review_ui.py) uses `prefill` and `stillEligible`. It can mix declared labels, peers and profiles. A profile may replace the draft. Reuse its source link to the Evidence Library by run ID with current access checks. Each suggested field needs its subject, reporter, source kind, timestamp, scope basis, evidence section and verified artifact identity. Keep restricted details and account information out of inventory responses.
- [New collection](../app/device_ui.py) uses `copyCollectionSettings`, `payload` and `generate`. [Plan validation and preview](../app/device_configs.py) resolve versioned profiles, validate roles and build the command set. [Profiles](../app/device_collection_profiles.py) have a separate compatibility map. Five families and thirteen single-role combinations currently agree. Router plus firewall is supported. Switch plus another role is rejected. Preserve every observed role even when no template fits. Reuse the existing catalog and preview. A collapsed family such as Cisco cannot prove software compatibility.
- Use one shared, access-checked result for the selected host, queue and preview. No parallel registry, separate scanner, worker or polling loop is proposed. No profile, inventory row or Map label is changed by this design.

## Accountability gates before implementation

**All partner-facing traffic is in scope.** Include preliminary lookups, identification, authentication, collection and teardown, even on failure or cancellation. Reviewing saved evidence must produce zero partner traffic. Refuse contact if target, active scope, device boundary, Global No-Strike, operator authority, approved identity, accountable interface or recording readiness cannot be established. Default first-seen SSH trust is insufficient for an unattended match.

- Reuse the signed-in actor, [device run and attempt history](../app/device_contact_work.py), single-use ownership, cancellation and publication checks. Bind the approved plan and revisions to one run. Record scope, policy versions, target identity, account reference, purpose, plan version and digest, times, interface, capture receipt, outcome and failure reason. Never record secrets or unredacted command output in the activity log. Restrict access to raw evidence.
- Record a refusal before traffic separately from an attempt or uncertain contact. Confirm capture before any partner traffic and monitor through closure. On loss, stop further work, retain diagnostic evidence and block publication. Require clean shutdown, valid complete records, coverage of the intended traffic and loss checks. A structurally valid capture alone does not prove coverage.
- [Device capture](../app/device_configs.py) currently uses a size check in `capture_is_valid`. [Nmap capture](../app/poc.py) inspects packet records and shutdown when requested. It also has a capture-not-requested state. Neither path alone establishes mandatory coverage for every contact. In isolated function checks, both a 64-byte invalid file and a truncated packet passed the device size check and failed the scan inspector. Missing and header-only files failed both. A complete synthetic record passed both. Do not extend the weaker check.
- [Device finalization](../app/device_configs.py) currently activates [collection authority](../app/device_collection_authority.py) and can queue analysis. A hidden button alone cannot delay ingestion. Preserve restricted evidence immediately and enforce a durable pending state before any downstream publication, including history-derived suggestions, cached views, jobs, Map, Hunt, reports, APIs and exports. Recheck permissions, source integrity, retirement and review version atomically before publishing once. Recover pending work without recontact. Design and test this lifecycle change independently before implementation.

## Review checklist

Open the offline sample. In Known router, review the sources and sample plan, simulate approval, change Router to Router + Firewall and commit. The original stays Router. In Virtual firewall, confirm Unknown and check that a plan appears without approval. In Capture interrupted, verify that failure remains visible and no commit is offered. Switch cases to clear the draft. No credentials, network calls or persistent writes are involved.

Implementation still requires operator review, independent clearance of the identity, capture and publication boundaries, negative tests for cross-scope reuse, stale edits, failure, retirement and crash recovery, built-in guide and tutorial changes, signed-in browser and backend tests, Linux regression and disposable Proxmox qualification. This document grants no deployment or operational clearance.

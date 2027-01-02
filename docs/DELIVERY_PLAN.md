# NCT delivery plan

**Adopted 29 December 2026 · Assessment baseline df7b891 · Local Range at adoption d106929**

[Phase 1 stabilization checklist](../ROADMAP.md#phase-1-stabilization-checklist) · [VM 301 installation of 6f5a3f1](PHASE1_STABILIZATION.md#vm-301-installation-and-planned-restart)

[Current work and decisions](../ROADMAP.md#current-work-and-adopted-delivery-order) · [Detailed requirements](../ROADMAP.md#implementation-phases) · [Acceptance rules](NCT_PROJECT_OPERATING_RULES.md)

**Delivery order** — After [Phase 1 approval](PHASE1_STABILIZATION.md#stable-demonstration-decision), start with E1 and verify evidence reuse and coverage one source at a time. Then give analysts one dependable way to take a scoped observation from a saved source to an external filter and into a report. Use the same selection for a timeline and a saved investigation. Build the dashboard when those answers are fast, reproducible and safe to share.

Chris approved this sequence for the existing requirements. The Phase 1 freeze ended on 30 December 2026. The review and acceptance gates in the [governing roadmap](../ROADMAP.md) still apply. No change of scope, collection authority, release status or exercise restrictions follows from this plan.

## How to read this plan

The first two columns describe today's product. The last two describe the work left and how to prove it. **Delivered** applies only to the named behavior. **Partial** means a usable path exists with specific missing work. **Planned** means the common workflow is absent or lacks demonstrable implementation. **Deferred** records a deliberate timing choice. A supported workflow can be delivered locally and still need field proof. No percentage is inferred from checked boxes.

Every row has an ID. In the third column, **Independent** means the work can proceed using the existing foundation once the applicable gates clear. Other IDs name the inputs a particular improvement needs. They do not require every item in the earlier phase to finish. The original phase numbers and workstreams A–E remain searchable in the last section.

## What is already working

Keep these behaviors. The broader features below can be partial even when specific parts have passed. These are bounded results from the [delivery records](../ROADMAP.md#architecture-and-delivery-history), not a fresh retest of every feature.

| Verified behavior | Still to integrate or prove |
|---|---|
| Recovery includes update, rollback, progress and pause visibility. The [blocked update](WORK_RECOVERY_2026-12-15.md#disposable-range-result) preserved both waiting jobs. | R1–R3 cover root cause, storage completion, contention and the complete demonstration. |
| Accounts supports scoped permissions, reusable roles, future-scope inheritance and guided review. | E3–E4 cover additional delegated operations, authority boundaries and independent key recovery. |
| Individual imports, reviewed batch results, historical outcomes, cancelled evidence and hostname history are available. | C1–C3 and C6 carry incomplete coverage forward. One-hour automation remains on hold. |
| Arkime sessions link to DNS evidence. Sensor placements and translation evidence can be reviewed on Map. | C4–C5 measure what can be established when only passive sources are present. |
| Hunt, Reach and Map have working evidence links, saved views or individual exports. Map handles scoped traffic, discard and genuine pending edits. | P1–P3 unify selections and exports. M1 verifies remaining path and layout cases. |

## What an analyst should be able to do

1. Pick a viewing scope, a host and a time window. See the evidence for that exact scope, even if another scope uses the same IP.
2. Check which sensors could see it, when they were collecting and which facts are missing. Open the original source from a result.
3. Send the selection to Hunt, Map or Reach. Preview a time-bounded Arkime or Kibana filter, then copy it. Opening a view never authorizes new collection.
4. Save the investigation, arrange observations in time and pin a finding with its supporting records. A colleague can follow the reasoning within their own permissions.
5. Present a reviewed snapshot to a partner. Later evidence can prompt a refresh review without silently rewriting the original handoff.

Supported records expose recorded scope, time windows, source links and known limits. Sensor visibility and whole-Map coverage are still partial. Step 3 has individual routes. The shared filter, investigation and report experience in steps 3–5 is the main integration gap.

## 1. Prove the current installation is dependable

Accepted on the local Range on 30 December 2026. Continue to track unexplained failures separately from verified repairs.

| Capability | Available today | Dependency and remaining work | Exit check |
|---|---|---|---|
| R1 · Recovery and queue | [Interrupted work](WORK_RECOVERY_2026-12-15.md#disposable-range-result) blocked replacement. [39e4f8a](PHASE1_STABILIZATION.md#revised-build-39e4f8a) passed both routes and controlled failure checks. | A bounded wait passed isolated retry, stop and hold tests. [Native migration](PHASE1_STABILIZATION.md#native-recovery-migration-rehearsal) passed both isolated platforms. [Combined restore](PHASE1_STABILIZATION.md#combined-retirement-history) exposed different retirement locations. [7766eb7 and f013c18](PHASE1_STABILIZATION.md#replacement-build-7766eb7) passed combined Linux restore. [Reviewed confirmation and migration](PHASE1_STABILIZATION.md#reviewed-recovery-6f5a3f1) passed on Linux and [disposable Proxmox](PHASE1_STABILIZATION.md#disposable-range-verification). [Archive on 301](PHASE1_STABILIZATION.md#vm-301-archive-and-console-identity) passed. The [4530211 console](PHASE1_STABILIZATION.md#matching-the-recovery-console-on-vm-301) passed isolated upgrade and rollback. | [Automatic startup and signed-in return](PHASE1_STABILIZATION.md#automatic-startup-and-signed-in-return) passed on VM 301. Record time to browser availability and preserve diagnostics for any lost worker. |
| R2 · Concurrent operators | [Storage completion and paired decisions](PHASE1_STABILIZATION.md#rehearsal-evidence) passed on Linux and disposable Proxmox. | The unavailable response did not recur. Its cause is unknown. | One saved decision, clear conflict for the other reviewer and no duplicate work. Repeat on affected builds. |
| R3 · Stable demonstration | [39e4f8a](PHASE1_STABILIZATION.md#revised-build-39e4f8a) passed fresh and populated paths, restore, saved layouts, health, disk and queue. The [first-use exercises](PHASE1_STABILIZATION.md#first-use) were on 86b3776. A novice verified recovery cancellation on 6f5a3f1. A new administrator checked Recovery guidance on 39e4f8a. | R1, R2. [Older Docker](RANGE_COMPATIBILITY_MATRIX.md) covered fresh setup and restart only. VM 301 advanced from [45ee6c6](PHASE1_WORKSTATIONS.md#batch-approval-update-qualification-on-30-december-2026) to [6f5a3f1](PHASE1_STABILIZATION.md#vm-301-installation-and-planned-restart). | The planned boot passed. Chris accepted 6f5a3f1 for demonstrations. |

## 2. Make evidence reliable across views

**Current · E2** · [Host coverage](../ROADMAP.md) passed isolated Linux and disposable Proxmox checks. Addresses confirmed in just one of the two reports stay out of added and removed counts. Hostname Evidence now separates observations by scope and source time. Current Network and Hunt now check the supporting scans before carrying a reviewed name into an observation. Mixed service evidence stays visible with its sources in newly assembled results. Saved Reach now checks each reviewed name against the exact service and capture before use. [Split observations](../tests/test_scoped_hostname_inventory.py) retain service links and withhold disputed device details. Older reports without sufficient support stay in storage and require regeneration for active use. The [download check](../tests/exposure_report_ui_runtime.mjs) stops stale exports. Isolated Linux and disposable Proxmox verified these paths. Map separates observation and registration times and links imported observations to the original XML. Hunt withholds disputed hardware and older operating-system labels. A conflict on one address does not remove valid evidence from another interface. [Scoped DNS review](../tests/test_hostname_network_evidence.py) now checks the full capture window against the supporting lease or scan. A conflicting hardware address can require renewed review even when the scan supplied no name. [Hostname inventory and decision history](../app/scoped_hostnames.py) return to page one with the current filters when saved evidence or decisions change between pages. Retired links are withheld without changing the decision. Changes outside the selected scope can also restart the list. [Unscoped legacy names](../tests/test_hostname_workspace.py) separate source dates from local receipt times and require individual review where competing names have no clear order. A bulk save requires a current preview. Reload older open pages before using it. Isolated Linux and disposable Proxmox verified these paths. [Operating-system review](../tests/test_identity_overrides.py) passed isolated Linux and disposable Proxmox checks for stale edits, original-file verification and exports. Earlier decisions without a scope stay in history when processing later identifies a scope. A disputed file cannot establish a match even after retiring one of its copies. The shared-hardware policy remains open.

**Current · E3** · [Upload assignment and correction](../tests/test_nmap_assignment_routes.py) now require the reviewed scope version. Conflicts reload the decision with its history. [Upload progress](../tests/novice_review_browser.cjs) keeps the correction field and Guide topic steady during automatic refresh. [Viewing checks](../tests/test_scoped_nmap.py) confirm that changing a restricted user's view leaves collection rights unchanged. Linux and disposable Proxmox verified these paths. [Device Review](../tests/test_device_boundary_vault.py) now shows evidence from other active scopes separately without carrying over approvals or accounts. Linux and disposable Proxmox verified the read-only view within the existing 300-report window. The [administrator preview](../tests/test_scan_limit_preview.py) compares proposed ranges with saved schedules, unfinished runs and pending scans. An administrator can save a dated comparison and recheck it for changes. This records the proposal and its exceptions without setting policy. [Analyst device selection](PROTECTION_BOUNDARY_REVIEW.md) remains separate from scan ranges. Explicit administrator approval stages limits for a compatible upgrade. Recovery and dispatch recheck the work. Only exceptions require explicit resume. Packaged upgrade and fallback qualification remain open.

**E1 · Combined checks** · On 30 December both isolated Linux and disposable Proxmox passed 364 checks and the restart exercises. Verified observations survived incomplete scans. [Reach and Compare](../tests/test_historical_phase_coverage.py) now require host and protocol coverage for negative conclusions about a port. Older analyses can require a single local refresh. [Tutorial checks](../tests/novice_review_browser.cjs) verified the refresh interval remained readable.

**Current · E4** · [Restricted evidence checks](../tests/test_assigned_reads.py) cover matching addresses across scopes, separate view and download rights, original verification and access withdrawn while preparing a file. [Signed-in browser checks](../tests/access_browser.cjs) cover changed host lists, receipt selection and unavailable downloads. Existing grants are unchanged. [Replacement-host rehearsal](../tests/test_replacement_vault.py) uses two isolated data locations, a cold backup and a separately held synthetic key. Old unlocks, stale plans, missing trust and incorrect keys cannot start a pull. [Recovery](NCT_UPDATES_AND_RECOVERY.md#file-times-during-a-restore) now checks regular file modification times before replacement. Older backups retain the precision recorded. Independent live trust, custody outside the machine and release qualification remain open.

**Current · E5** · [Arkime Sessions preview](../app/retention_preview.py) lets a signed-in administrator review active manual and API receipts across all scopes. Age starts when NCT received each file. The operator assessment remains separate from row counts and capture coverage. The [checks](../tests/test_retention_preview.py) cover dates, repeated originals, retirement and access changes. Page sizes include verified files at or beyond the cutoff once per displayed digest. They cannot be added across pages. Guaranteed savings are zero. Remaining work includes other sources, mission filters, coverage impact, combined estimates, enforcing protection at retirement, restoration and failure checks.

**E5 · Retention decisions** · In System Health & Storage, preview retention by source, age or mission. Chris chose NCT receipt time for age on 30 December 2026. Show observation time separately. Hold records with uncertain receipt times for review. The preview should show affected receipts, coverage gaps, protections and estimated space without counting shared content twice. Protecting evidence and releasing protection require separate permissions. A protected receipt cannot be retired until a person with release permission explicitly removes protection. Administrators have both rights by default. Others need explicit grants. A person with both rights may release their own hold. Record a reason and actor for each action and keep the history across recovery. Automatic removal stays disabled.

**E5 · Recovery before protection** · On 1 January 2027 Chris required a verified protection-aware fallback before the first hold. After that, refuse incompatible rollback permanently, including after the last release. Restoring an older backup into a compatible build must preserve newer decisions. See [the activation checks](RECEIPT_PROTECTION.md).

**E1 · Registration** · Older Nmap registration, [reuse](../tests/test_scan_analysis_derived_results.py) and [scope separation](../tests/test_historical_phase_coverage.py) passed isolated Linux and disposable Proxmox checks on 30 December. Administrators can register older files explicitly and see which files need review. Scan History can prepare verified local results without contacting the network. Until registration, older scans may still require repeated analysis.

**Change and retirement checks** · [Device selection](../tests/test_device_analysis_cache.py) now ignores the historical count, keeps the active records and checks them again after file verification. [Arkime histories](../tests/test_arkime_history.py) stayed separate across scopes. The [scan and Map checks](../tests/test_scan_analysis_derived_results.py) verified reuse for unchanged evidence and separate eligibility for identical files. A combined view may refresh when one of its inputs changes.

[Observation time and coverage](../tests/test_evidence_time.py) passed in isolated Linux and on disposable Proxmox. Dates are ordered by the instant shown in the source. Ambiguous comparisons remain unassessed. The artifact registry and existing source lookups supply dates without rewriting originals. First and last observations describe the available source history, never continuous network coverage.

[Map history by device and scope](../tests/test_map_configuration_versions.py) passed in isolated Linux and on disposable Proxmox. Map considers the full set together to preserve relationships across devices, including the 305-device test. It uses the newest usable report per scoped device first and groups earlier matching inputs by their file hashes and collection details. A return to a previous version retains the intervening change. Retirement affects the individual receipt. No original was removed. Separate files still require verification and the Device Review list retains its own limit.

[Saved Reach reports](../tests/test_reach_retirement.py) passed in isolated Linux and on disposable Proxmox. Each new assessment records the sources used for observations, coverage and path decisions. Verified unrelated retirements preserve the saved result. A retired dependency or uncertain history keeps it out of active use. Older reports may need regeneration because they did not track indirect sources. The test preserved both saved rows and every original across a restart.

Only close a path for the sources that have passed it. An unknown port, uncovered period or unassessed result must remain visible as such.

| Capability | Available today | Dependency and remaining work | Exit check |
|---|---|---|---|
| E1 · Evidence and processing | Validated for the sources and workflows above. [Artifact registry](../app/artifacts.py), distinct encounters, SQLite, versioned results and [jobs](../app/derived_jobs.py) support current sources. | Independent. Qualify additional historical sources individually. Repeat dependency, freshness, first/last seen and scale checks for new paths against the [benchmark corpus](PHASE0_BENCHMARK_CORPUS.md). | Reopen without parsing again. A changed input updates only affected results. Show stale results, contributing sources and unknown coverage. |
| E2 · Time, changes and identity | Partial. [Comparison](../app/comparison.py), [hostname review](../app/scoped_hostnames.py), dated identity review, manual history, DNS, DHCP and ARP links exist. Disputed names are held for review without erasing earlier decisions. | E1. Preserve raw dates. Record local actions using system time. Carry clock uncertainty, conflicts and evidence retirement through every view. Treat names and MACs as evidence, never sole identity. | Reused addresses stay separate by scope and time. Losing coverage is distinguishable from losing a host. Retiring a source updates dependent claims. |
| E3 · Mission setup and boundaries | Partial. [Mission Environment](../app/mission_environment.py), viewing scopes, network ranges, No-Strike, per-interface context and tool availability exist. | Independent. Close [authority decisions](PROTECTION_BOUNDARY_REVIEW.md), review ambiguous boundaries, overlaps and blind spots. Decide optional single-scope mode and administrator source settings. | Switching views, selecting all scopes, routing or NAT cannot expand collection rights. Conflicting scope claims remain reviewable. |
| E4 · Access and vault | Partial. [Custom roles](../app/custom_roles.py), [individual grants](INDIVIDUAL_ACCESS.md), one-session vault use, trust and access history exist. | E3. Verify each delegated operation at the server, including withdrawal, exports and shared data. Prove independent device trust and key recovery after VM loss. | A limited user sees only allowed scopes and actions through UI and direct requests. No secrets enter evidence, reports or notebooks. |
| E5 · Retention | Partial. [Storage health](../app/storage_health.py), exact-copy compaction, retirement and guarded restore exist. | E1, E4. Add retention by source, age or mission, estimates, pinned evidence exceptions and reviewed aggregation. Keep staged upload housekeeping separate. | Preview impact, honor pins and retirement through restore, report lost coverage and exercise failure recovery before destructive use. |

## 3. Close collection gaps and measure passive coverage

These streams can move independently. An analyst must still be able to use retained files without a connected tool, stored credentials or an active scan.

| Capability | Available today | Dependency and remaining work | Exit check |
|---|---|---|---|
| C1 · Historical scan accuracy | Delivered. [Per-phase coverage](../app/nmap_phase_evidence.py) and [cancelled evidence links](../app/cancelled_scan_evidence.py) reached local 301. | E1. Keep unverified historical UDP coverage unknown and unverified captures withheld. Carry those limits into every downstream output. | A cancelled run stays cancelled, partial coverage is labeled and no missing observation is silently counted as a change. |
| C2 · Collection and file intake | Partial. Saved networks, profiles, schedules, [limited scope operations](../app/scoped_nmap.py), manual uploads and historical imports exist. | E3, E4. Verify each supported source, partial files, duplicate uploads, cancellation, offline imports, permission changes and resume boundaries. | One authorized action yields one attributable record. Incomplete files are distinguished from complete ones and do not initiate automatic retries. |
| C3 · Device characterization | Partial. [Identity review](DEVICE_IDENTIFICATION_REVIEW.md), interface scope, profile comparison, single pulls and reviewed [batch publishing](../app/device_publication.py) exist. | E2, E3, E4. Validate device trust after routing changes, vendor and switch coverage, management address, VLAN and role uncertainty. Keep analyst approval inline for mass results. | Verify roles against original reports. No transferred approval across interfaces. Singles and uploads retain existing behavior. Keep automatic one-hour acceptance off until provenance is reliable. |
| C4 · Passive sources | Partial. [Arkime imports](ARKIME_MANUAL_INGESTION.md), bounded API retrieval, scheduling, exclusions, session DNS, [coverage](../app/arkime_coverage.py), aggregate views and Map handoff exist. | E1, E2, E3, E4. Verify native export variants against real samples, historical gaps, sensor visibility, duplicates and retention. Keep optional Kibana ingestion independent of filter copying. | A novice can configure a reader, save a bounded window and open both source links. Distinguish quiet time, collection failure and missing sensor coverage. |
| C5 · Silent hunt | Planned. Passive Inventory and Traffic Patterns supply inputs. No whole-Map coverage result is assumed. | C4. Run in Phase 3 before advanced Timeline acceptance. Start empty with no prior enrichment. Use known sensor placement and a separately held reference inventory. | Independently verify zero contact with monitored hosts. Separate management traffic. Score correct, wrong, missing and unobservable hosts, names, roles, services, interfaces and paths over time. |
| C6 · Complete remaining coverage | Planned. The current record can identify partial work. | R1, R3, C1, C2. After stabilization and retained-data acceptance, offer a separately authorized, linked continuation only where the exact unfinished coverage is provable. | Preserve both originals. If the remainder is uncertain, show Not assessed and offer a full retry. Never derive the remainder from a percentage. |

## 4. Take a finding from NCT to another tool or a partner

**First feature after stabilization.** Start with one saved observation supported by E1, E2, E3, E4. Reuse that selection for two different outputs. A filter recreates a search elsewhere. An export records exactly what an analyst saw and chose to share. Neither needs a dashboard, a live tool connection or every type of input to be finished.

| Capability | Available today | Dependency and remaining work | Exit check |
|---|---|---|---|
| P1 · Shared selection | Partial. [Hunt and Reach](HUNT_REACH_VM301_2026-12-16.md), Map, service groups and comparisons already offer local filters and evidence links. | E1, E2, E3, E4 for the selected source. Carry scope, entity, interface, direction, protocol, time zone, time range, source IDs, coverage and exclusions across views. Retain the path back. | Move a scoped observation between Hunt, Map and its record without retyping, widening the time window, switching identity or including another scope's matching IP. |
| P2 · Arkime and Kibana filters | Planned. Existing Arkime retrieval and declared tool availability do not provide a common filter builder. | P1. Preview Minimal, Narrow and Exact where supported. Include time bounds, per-environment field mappings and unsupported conditions. Allow explicit copy. Kibana ingestion is separate. | Compare both previews with known saved examples. If precision, scope or a field cannot translate, say so before copy. Never silently widen or run a query. |
| P3 · Export Manager | Planned. [Hunt](../app/hunting_ui.py) and Reach have individual downloads. Hunt CSV follows filters. Hunt and Reach JSON can include the complete source. | P1, E4 and E5 retention rules. Pin one result with selected rows, source versions, time, filters, notes and limitations. Preview selected versus full. Start with CSV and JSON. | Reopen a frozen selection after new data arrives. Show differences before refresh. Recheck access at export, flag retired sources and prevent sharing another scope or private notes. |
| P4 · Service enrichment | Partial. Local SearchSploit enrichment and service comparisons exist. | E1, E2. Keep product, version, matching basis and database age traceable. Refresh only affected matches. Feed P1 and H1. | A candidate CVE remains a lead, never a confirmed exposure based on a service name alone. Review stale, conflicting and unmatched cases. |

**First demonstration** — Choose one service on an address reused in two scopes. Carry the time window to both filter previews. Pin the finding, export the selected rows, then change the available evidence and revoke the viewer's access. The original snapshot must remain identifiable, updates must be explicit and the revoked user must lose access within NCT.

## 5. Reconstruct events and continue an investigation

| Capability | Available today | Dependency and remaining work | Exit check |
|---|---|---|---|
| T1 · Hunt Timeline | Planned. [Passive summaries](../app/arkime_analytics.py), last-seen observations and comparison history are inputs. | P1, E2, E5, C4, C5 and Gate 2 for advanced validation. Build time buckets, zoom, categories, active and passive layers, source links, first and last observations, gaps and clock uncertainty. | Use passive-only and mixed data. A quiet period, a missing feed and an unassessed interval look different. Totals reconcile to sources without counting duplicate observations twice. |
| T2 · Saved investigations | Planned. [Workspace state](../app/workspaces.py) and Map layouts cover individual views. | P1, E4. Save the investigation definition privately, including scope, time, categories and filters. Add T1 ranges and P3 snapshot references as available. Separate shared copies from live views. | Reopen the same question, distinguish updated answers from a fixed finding and share with selected analysts without widening permissions. |
| T3 · Notebook and crew | Partial. [Investigation notes](../app/investigation_notes.py) and permission roles exist. | T2, E4 and Gate 3 for crew use. Link context, mentions, tasks, handoffs and lead review. Preserve accountable identity behind callsigns. Add optional Markdown and Obsidian exchange without requiring a vault. | A second analyst resumes an assigned investigation from sources, sees allowed shared context and cannot see private scratch work. Audit identity survives name changes. |

## 6. Explain paths, decisions and findings

Keep improving supported Map and Reach behavior during stabilization. The new dashboard and report paths can progress independently of recommendation work.

| Capability | Available today | Dependency and remaining work | Exit check |
|---|---|---|---|
| M1 · Map and Reach | Partial. [Saved layouts](MAP_LAYOUTS_VM301_RETEST_2026-12-13.md), Technical scopes, link reviews, sensor and NAT evidence, service views, path analysis and change previews exist. | E2, E3, P1 for common selections. Recheck old clipping reports against current fit behavior. Test a fresh scoped Reach report on Range. Close gaps in unmapped hosts, VLAN, switching, grouping, cross-user layout protection, performance and Visio export. | Compare populated and empty views. Test overlap, SPAN and TAP, unknown ports, external segments and source links. Distinguish observed traffic from a modeled path. Preserve real edits when navigating. |
| H1 · Hardening | Planned. Existing Reach simulations and P4 leads supply evidence. | M1, E2, E4 and T3 with Gate 3 for crew approvals. Group duplicate suggestions. Tie each to evidence, impact, exceptions, owner and review status. Compare proposed changes with the original path and send approved findings to P3. | Reproduce a submitted finding, assess connectivity impact, return it for revision, reject or approve it and export the reasoning. A simulation never changes a device. |
| D1 · Dashboard | Planned. Individual summaries exist. The shared dashboard is still a destination to build. | T1, T2, Gates 2 and 4. Start with coverage, host and service trends, traffic pairs and active/passive differences. Add Reach, baseline changes, shared layouts and pins. | Filtering one widget updates related views from prepared results. Open the source, return to the same view and confirm access restrictions and load times with populated data. |
| D2 · Report Composer | Planned. Reuse specific downloads and [offline Map output](OFFLINE_MAP_VM301_2026-12-18.md). | P3. Add sections, ordering, narrative, reviewed refresh, redaction and attribution. Add T1, D1 and H1 pins when available. Support TXT, Markdown, HTML and PDF alongside data exports where appropriate. | Produce a partner-readable offline report. Check totals, source references, permissions, missing evidence, redactions and print layout. Preserve the prior edition. |

## 7. Keep specialist needs separate

These are parallel or optional tracks. Reserve stable record identities and revision history early. Do not make a single-site analyst wait for multi-site deployment.

| Capability | Available today | Dependency and remaining work | Exit check |
|---|---|---|---|
| S1 · Deployment options | Partial. Offline Docker and [single-replica Kubernetes](KUBERNETES_SINGLE_REPLICA.md) have different support limits. | Independent. Keep Kubernetes within its documented analysis limits. Verify disk persistence, recovery and failure modes. Keep standalone SQLite. Implement and qualify the selected [PostgreSQL and immutable S3-compatible storage profile](SHARED_STORAGE_ARCHITECTURE.md) before adding replicas. | Prove restart, backup, rollback and ownership on each supported platform. Publish a compatibility matrix with explicit unsupported modes. |
| S2 · Offline mission exchange | Planned. A backup, report or offline viewer cannot reconcile two sites. | E1, E4, E5 and Gate 5. Design site and analyst identity, peer trust, revisions, deletion history and conflict review. Verify a full import first. Then introduce acknowledged changes per destination. | Test hostile media, interrupted import, replay, incompatible versions, clock drift and long-disconnected sites. Converge without resurrecting retired data or transporting secrets. |
| S3 · Physical Map | Deferred. Optional design approved for late delivery. Existing logical interfaces can suggest labels only. | M1 and D1 after core hardening. Add site, room, numbered rack position, front and rear, patching, power, UPS, PDU, PoE and passive equipment. Use permitted manufacturer uploads or generic faces. No site photos required. | Analysts confirm placements, aligned ports and cables. Trace network and power separately. Export through D2 only with appropriate rights. The rest of NCT works without physical inventory. |

## Follow-ups that should stay with their parent feature

| Owner | What to keep or reconcile | Next action |
|---|---|---|
| R1, R2 | [Saved results](../ROADMAP.md#recovery-saved-result) now distinguish earlier success from current health in development. [Recovery host 88a8273](PHASE1_WORKSTATIONS.md) shipped with 846240a. | [Isolated results](../ROADMAP.md#ssh-package-rehearsal) cover the console update and restore. [Packaged failure cases](PHASE1_STABILIZATION.md#revised-build-39e4f8a) passed on 39e4f8a. [The planned boot passed](PHASE1_STABILIZATION.md#automatic-startup-and-signed-in-return). Keep the original worker-loss investigation separate. |
| E3, E4 | Viewing scope, authority and advisory targets are separate. The approved direction lets a lead narrow the administrator's boundary. | Confirm suspension, restart, review reminders and resumption. Check individual-user restrictions on uploads, hostname approval, retirement, full Map, mixed views and delegated account assignment before enabling each. |
| C3 | Live Host Inventory refreshes saved data every 30 seconds. Scannable is a target decision only. | Require an immutable result ID and review-ready time before reconsidering one-hour acceptance of previously verified, unchanged complete records. New, changed and ambiguous records require review. Keep time advance in the offline example only. |
| C3, M1 | Device profiles and mapped ports rely on the same original reports. | Verify management identity after routing changes. Check switch modes, permitted versus forwarding VLANs, spanning tree, aggregated links and member roles. Never fill unknowns from proximity. |
| E2, C4 | Scoped role evidence can grow with the number of matching declarations. | Measure response sizes and verify each declaration keeps its source links. Treat additional hostname sources such as LDAP as an evaluation, subject to evidence and access review. |
| M1 | Preserve the current per-scope Unmapped hosts card and analyst layouts. | Test expansion at 1920 × 959, locking, presets, shared boards and both Visio layouts. Add optional placement, grouping, direction, density, badge, label and zoom preferences separately. Hidden hosts must remain countable and recoverable. |
| R3, C3 | Guide and access checks recur across every phase. | [SSH and Help checks](../ROADMAP.md#ssh-instructions-and-help) cover manual challenges, cancellation and assigned work. Repeat these checks when prompts or permissions change. Keep Recovery guidance usable without the main application. |

## How the pieces fit

```mermaid
flowchart TD
    A["Stable demonstration approved"] --> B["Supported evidence, access and time"]
    B --> C["Shared selection P1"]
    C --> F["Arkime and Kibana filters P2"]
    C --> X["Export Manager P3"]
    X --> R["Report Composer D2"]
    B --> V["Passive coverage and retention"]
    B --> E["Evidence protection E5"]
    E --> X
    E --> V
    K -->|Crew approval| H
    V --> Q["Passive-only exercise C5"]
    Q --> T["Timeline T1"]
    C --> T
    C --> L["Saved investigations T2"]
    T --> D["Dashboard D1"]
    L --> D
    L --> K["Notebook and crew T3"]
    D -. optional pins .-> R
    B --> M["Map and Reach M1"]
    M --> H["Hardening H1"]
    H -. reviewed findings .-> R
    M --> P["Optional Physical Map S3"]
    D --> P
```

Arrows describe the adopted integration path. Existing functions stay available throughout. Dashed arrows add later content. Specialist deployment and multi-site exchange have their own acceptance paths.

## Where the previous plan went

| Original work | New home | What changes |
|---|---|---|
| 0 · Protection and benchmarks / 1 · Persistence | R1–R3, E1–E5, S1 | Keep protection and performance checks on every release. Apply Gate 1 before increasing passive volume. |
| 2 · Existing characterization / 3 · Mission Environment / 4 · Manual intake | E2, E3, E4, C1–C3, C6, P4, M1 | Close specific gaps instead of rebuilding working screens. Keep offline intake independent. |
| 5 · Universal query / 6 · Passive evidence | P1–P2, C4–C5, E5 | Reuse existing Arkime work. Distinguish copying filters from ingesting records. Older Phase 5 Range transfer entries describe packaging only. |
| 7 · Timeline and lenses / 8 · Crew | T1–T3 | Preserve passive and collaboration gates. Private investigations can precede full team workflows. |
| 9 · Reach and Map / 10 · Hardening / 11 · Dashboard | M1, H1, D1, S3 | Verify existing functionality now. Dashboard depends on prepared evidence and investigations. Physical Map remains late. |
| A · Reports / B · Retention / C · Notebook | P3, D2 / E5 / T3 | Deliver export selection early. Add report composition and team sharing in stages. |
| D · Deployment / E · Multi-site | R1–R3, S1 / S2 | Maintain the single-site installation independently. Preserve the detailed portability sequence and Gate 5. |

## Rules for changing status

- Use the [gates](../ROADMAP.md#13-development-gates), [original workstreams](../ROADMAP.md#cross-cutting-workstreams) and [dated decisions](../ROADMAP.md#architecture-and-delivery-history) for the detailed requirements. If this summary omits a requirement, it remains in force.
- For every change, record the work ID, owner, start and end, exact build, evidence of the exit check, open limitations and next action. Distinguish local development, exact-build Range acceptance, mission approval and release to main. A successful update proves only the workflows tested.
- Include the [Operator Guide](EVIDENCE_AND_GUIDE_WALKTHROUGH.md) and category tutorial with each workflow. Test the full journey, guide open and closed, both themes, 900 and 1024 px plus a normal desktop, keyboard navigation and retained drafts. Keep detailed instruction out of the working pane.
- Use isolated Linux regression, separate novice and backend checks, stability and independent review, then representative local Proxmox acceptance. Qualify update and rollback before deployment. Maintain the project hub, handoff and Graphify alongside the governing roadmap.
- **Adopted order** — pair P2 and P3 in the first feature delivery after stabilization on a verified source. Complete C5 before advanced Timeline validation. No automatic collection, unattended approval, retention policy change or platform migration is authorized.

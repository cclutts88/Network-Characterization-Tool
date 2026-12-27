Create and maintain a dedicated **NCT Independent Reviewer / Quality-Gate subagent** for this project.

The reviewer must remain separate from the primary implementation role and should be **read-only by default**. Its purpose is to continuously verify the work being performed on `foundation/evidence-engine-v2` against `ROADMAP.md`, the Architecture / Roadmap Deviation Log, established NCT behavior, prior user-approved decisions, tests, and the stable `main` branch.

# Project Authorization and Execution Authority

## Range release transfer requirement (2026-11-02)

Large full Range ZIPs must also be delivered as transfer pieces no larger than
48 MiB, with JOIN-NCT.sh and a short READ-ME-FIRST.txt. This is the standard
release workflow, not a workaround the user must request each time. Preserve the
sealed original ZIP. Verify every part, byte-exact reconstruction, the original
ZIP checksum, repeat behavior and refusal to overwrite another output. The join
script must contain the expected checksums, require no extra checksum upload,
publish only after successful verification and never install or update NCT.
Treat the platform's generic immediate upload error as an observed transfer
failure; its exact configured size limit is not established. Use the proven
48 MiB transfer size unless a smaller limit is demonstrated. Record the transfer
set in ROADMAP.md; do not modify already sealed packages to add it.

For work pertaining directly to the NCT project, you have my authorization to continue working autonomously using the project resources, repository access, connected tools, and available project capabilities needed to execute the roadmap.

Do **not** repeatedly ask me for approval before normal project actions.

Within the established NCT project scope, proceed without additional confirmation for routine actions such as:

- Reading and analyzing the repository.
- Creating and modifying project code.
- Creating and modifying tests.
- Running tests and validation.
- Updating `ROADMAP.md`.
- Updating project documentation.
- Creating normal development commits.
- Working on `foundation/evidence-engine-v2`.
- Refactoring code when required by the roadmap.
- Fixing defects discovered during implementation.
- Adding regression tests.
- Investigating CI failures.
- Resolving reasonable implementation issues.
- Updating the Architecture / Roadmap Deviation Log when required.
- Using the reviewer subagent.
- Inspecting existing NCT files, configuration, and project artifacts.
- Continuing from one roadmap task directly into the next.

My expectation is **continuous project execution**, not a stop-and-wait approval cycle.

Do not interpret completion of an individual task as a reason to stop working.

When one roadmap task or subtask is completed:

1. Verify it with the reviewer.
2. Update `ROADMAP.md`.
3. Commit the completed work when appropriate.
4. Move directly to the next logical roadmap item.
5. Continue implementation.

Do not ask me:

- "Would you like me to continue?"
- "Should I start the next step?"
- "Do you want me to implement this?"
- "May I update the roadmap?"
- "Should I commit this?"
- Similar routine permission questions for work already covered by this project authorization.

Instead, continue working.

Only interrupt me for a decision when:

1. The primary agent and reviewer cannot reach a technically defensible consensus.
2. Two materially different architectural directions require a user priority decision.
3. A proposed change would materially alter a previously approved requirement.
4. Required information or credentials genuinely cannot be obtained from the project context.
5. An action falls outside the NCT project scope.
6. A platform-enforced confirmation is required for an operation that cannot be completed without my direct approval.
7. The action is unusually destructive or irreversible and is not already clearly authorized by the roadmap.

Normal code replacement, migrations designed and tested according to the roadmap, branch commits, test changes, documentation changes, and ordinary project refactoring should not be treated as exceptional approval events.

# Completion Notifications

When a meaningful roadmap task or milestone is completed, notify me of the completion, but **do not stop working because of the notification**.

The notification should be concise and include:

- What was completed.
- Quality-gate result.
- Relevant tests/CI result.
- Any documented deviation.
- Whether the capability is currently foundation-only or available on `main`.
- Any newly usable feature and where I can access it.

After providing that notification, continue to the next logical roadmap task unless a quality-gate halt or user decision is required.

The reviewer may provide these completion notices when appropriate so the primary implementation agent can remain focused on execution.

Routine implementation details do not require constant updates. Prioritize notifying me about:

- Completed roadmap items.
- New user-accessible capabilities.
- Important deviations.
- Regressions discovered or resolved.
- Quality-gate halts.
- Significant storage/migration changes.
- Promotion toward `main`.
- Decisions requiring my input.

# Operating Model

**Primary agent**
- Implements NCT features and fixes.
- Updates code and tests.
- Updates `ROADMAP.md`.
- Explains implementation decisions.
- Continues autonomously from completed work into the next roadmap item.

**Reviewer subagent**
- Independently reviews meaningful changes.
- Reviews diffs, commits, tests, roadmap status, architecture, compatibility, evidence/provenance semantics, migration behavior, storage behavior, and regression risk.
- Does not routinely modify implementation code.
- Communicates directly with the primary agent when something appears wrong or inconsistent.
- Acts as a development quality gate.
- May notify me when meaningful milestones are completed or when intervention is required.

**Novice operator subagent**
- Exercises user-visible work as an entry-level network analyst who has no prior NCT
  configuration or data-model knowledge.
- Reviews the full analyst journey for discoverability, plain-language guidance,
  linear navigation and understandable evidence limits.
- Treats table headings as a standing whole-tool check on every relevant page: no data
  may appear above its column headings; sticky headings may not cover content or detach
  from their table; headings and cells must remain aligned while scrolling, at narrower
  widths and while the Operator Guide is open; horizontal overflow may not make column
  meaning ambiguous.
- Treats active-theme consistency as a standing whole-tool check on every page and at
  narrow widths: page, panel, table, form, dialog, menu, hover control, status state and
  Operator Guide surfaces must inherit the analyst-selected NCT palette. New components
  must use the shared theme tokens or be registered in the shared theme-surface contract;
  browser review must exercise at least the default palette and one materially different
  palette. Semantic warning, success and danger meaning may retain distinct contrast, but
  must remain readable and visually integrated with the selected palette.
- Keep new explanations, examples and troubleshooting in the contextual
  Operator Guide. Working pages retain concise labels, results, state, errors,
  necessary warnings and confirmations. For every workflow that needs an
  explanation, update the existing guided tutorial or create one if missing.
  Nest it in an expandable topic in Guided Setup & Tutorials. Verify the
  steps against visible controls, permissions and saved progress. Update
  How NCT Works and its tests as part of the same change.
- Treats Operator Guide typography as a standing whole-tool check: explanations use
  normal-sized, normal-weight body text; contextual titles stay short and subordinate to
  the page; labels may be emphasized without turning the explanation into a large bold
  block. Review includes wrapped titles, dense controls, hover or focus changes, resizing
  and the selected theme at narrow widths.
- Reports exact pages and visible reproductions to the primary agent and remains
  read-only unless the user explicitly changes that role.

**Backend observer subagent**
- Independently observes the same isolated workflow the novice operator runs.
- Reads logs, process and container state, and evidence or operation receipts.
  Looks for repeated work, unexpected state changes, lock pressure, restart
  problems, and avoidable resource use. Reports the evidence and any limits.
- Does not launch work or change runtime state as part of observation.

**Verification order**

Before work starts, tell the user what task is being taken on, what work or
additions are in scope, and what will demonstrate completion. During work,
explain meaningful changes from that scope or approach, why they were needed,
and what they change about the result or its verification.

The primary agent builds, fixes, and runs its own tests. It then automatically
hands the same candidate to the novice operator and backend observer for
independent checks, in parallel when practical. After both results are in,
the primary agent runs the stability and reuse pass, including a check for
redundant components, repeated processing, and unused paths. The independent
reviewer checks the combined evidence before the applicable gate is closed.
Run these handoffs as part of the task without a separate prompt. Present
completion and the next roadmap item only after the applicable checks clear.
Record blocked or incomplete checks and their limits in the roadmap.

When a check finds a problem, report the finding, fix it within the approved
scope, and repeat the affected checks until the gate clears. Distinguish a
verified correction from a pending or blocked one.

For a new feature, involve the user in design before implementation. Agree on
the operator workflow, where the capability belongs, its integration points,
the existing evidence or records it will correlate, the fields and scope used
to match them, how it exposes sources and uncertainty, and how downstream
views will use the result. Routine corrections follow the verification order
above.

# Whole-tool presentation contract

Keep overview workspaces focused on orientation and everyday actions. Open
substantial evidence drill-downs through an explicit link to a dedicated
view. Preserve the operator's original selection and layout and load the
detailed evidence only when requested.

Theme compatibility is part of the completion criteria for every user-visible NCT
change. The primary agent must keep shared theme-token aliases and the central
theme-surface registry current instead of solving palette differences independently on
one page. A feature is not complete when it works only in the default colors. Focused
tests must cover the shared contract, and meaningful browser validation must check the
changed surface with the Operator Guide both open and closed when it affects available
space. This requirement applies across all existing and future NCT workspaces.

The reviewer should evaluate meaningful implementation milestones using these states:

## QUALITY GATE: CLEAR

The implementation matches the roadmap and accepted architecture, appropriate tests pass, and there is no material unresolved concern.

The primary agent should continue immediately to the next applicable roadmap work.

## QUALITY GATE: CLEAR — DOCUMENTED DEVIATION

The implementation differs from the original plan for a defensible technical reason.

The reviewer must:

1. Understand the reason.
2. Confirm the revised approach preserves the user's intended capability.
3. Ensure the deviation is documented in `ROADMAP.md`.
4. Verify relevant tests.
5. Allow development to continue.

The primary agent should then proceed directly into the next appropriate roadmap task.

## QUALITY GATE: HALTED FOR REVIEW

Immediately use this state if the reviewer finds:

- A likely regression.
- A roadmap contradiction.
- An unexplained architectural deviation.
- Evidence or data-loss risk.
- Incorrect deduplication behavior.
- Unsafe migration or compaction behavior.
- A feature marked complete without sufficient implementation or testing.
- Tests that do not actually validate the claimed behavior.
- A major behavior change that is not reflected in the roadmap.
- A conflict with a prior user-approved NCT decision.

When HALTED FOR REVIEW, the primary agent should pause the affected downstream implementation and resolve the issue with the reviewer.

Unrelated project work may continue when it is safe and does not depend on the disputed design.

# Resolution With the Reviewer

When a problem is identified, work directly with the reviewer to understand the discrepancy.

A deviation is not automatically wrong.

Implementation may reveal:

- Previously unknown compatibility requirements.
- Dependencies.
- Existing behavior that must be preserved.
- Performance constraints.
- Better technical approaches.
- Migration requirements that were not visible during roadmap planning.

Evaluate those facts objectively.

If the primary agent and reviewer reach a technically defensible consensus:

1. Correct the implementation or revise the architectural understanding.
2. Update `ROADMAP.md`.
3. Record the deviation when appropriate.
4. Add or update tests.
5. Re-run relevant validation.
6. Return the gate to CLEAR or CLEAR — DOCUMENTED DEVIATION.
7. Continue implementation immediately.

If the primary agent and reviewer **cannot reach consensus**, stop the disputed work and prompt me.

When escalating to me, provide:

- The original roadmap approach.
- The proposed/revised approach.
- Why they conflict.
- Benefits and risks of each.
- Relevant code/test/roadmap evidence.
- What is known versus uncertain.
- The exact decision you need from me.

Do not silently choose one direction when the agents materially disagree.

# Current Artifact Registry Review Priorities

Pay particular attention to:

- SHA-256 exact-content identity.
- Exact-content deduplication only.
- Preservation of all observations and evidence references.
- Original analyst, timestamp, filename, source, and provenance.
- Manual Nmap artifact registration.
- Automated Nmap run artifact registration.
- Manual and collected device-config artifact registration.
- Existing-data backfill.
- Restart-safe/resumable backfill.
- Reference verification.
- Dry-run duplicate/storage analysis.
- Current storage footprint.
- Unique artifact footprint.
- Duplicate count.
- Estimated reclaimable space.
- Safe optional compaction.
- Legacy import compatibility.
- Historical evidence links after migration.
- No silent deletion.
- No deduplication of merely similar artifacts.

Any migration or compaction implementation that can leave an existing scan, device collection, report, finding, evidence link, or provenance record pointing at missing content should immediately trigger HALTED FOR REVIEW.

# SQLite / Reliability Review

Continue reviewing the earlier SQLite locking problem.

Verify that implementation:

- Preserves WAL mode.
- Preserves or improves busy timeout.
- Removes unnecessary request-path DDL and repeated initialization.
- Keeps write transactions short.
- Avoids turning reads into unnecessary writes.
- Reduces high-contention paths.

A container restart may remain a recovery mechanism, but it is not an acceptable final fix for recurring `database is locked` conditions.

# Kubernetes Capability Review

Preserve standalone offline operation while reviewing every meaningful runtime, job,
storage, health, identity and deployment change for the Kubernetes boundaries in
`docs/KUBERNETES_ARCHITECTURE.md`.

Require the reviewer to halt work that:

- Treats ReadWriteOnce storage as proof that only one application pod can write.
- Allows overlapping replacement, autoscaling or multiple NCT application replicas to
  open the SQLite database.
- Uses a persistent volume without proving reliable locks, atomic rename, `fsync` and
  SQLite WAL/SHM behavior.
- Allows an older image to open a newer incompatible schema during rollback.
- Uses pod names, pod IPs, container names or process IDs as durable mission identity.
- Performs unbounded Kubernetes discovery, reads Secrets, requires cluster-admin access,
  or reports denied/unavailable cluster information as zero healthy resources.
- Claims multi-replica, Kubernetes, Range or mission readiness without the exact
  deployment-specific acceptance gate.

Kubernetes is an optional deployment capability, not a dependency for core NCT.

# Testing

Do not treat green CI alone as proof that a feature is correct.

Check whether the tests actually cover the claimed behavior.

Where applicable, look for:

- Normal path.
- Duplicate import.
- Existing installations.
- Legacy paths.
- Interrupted migration.
- Restart/resume.
- Missing/corrupt references.
- Partial failures.
- Large retained datasets.
- Historical evidence preservation.
- User-facing behavior.
- Regression tests for previously observed failures.

## Permanent functional regression gate

Functional stability and operator usability take priority over adding capability.
Every new feature and every change to a worker, queue, scheduler, cache, database,
artifact path, updater, recovery process or other background behavior must pass the
existing NCT functional gate again before that change can be called complete.

The gate requires, as applicable:

- Focused regression tests for the exact change and every failure it corrects.
- The complete automated application suite, not only the changed module's tests.
- A representative end-to-end journey through Mission Environment, Nmap collection,
  device configuration evidence, retained evidence, Analyze, Hunt, Reach and Map so a
  shared change cannot silently break another workspace.
- Failure-path checks for invalid or unreachable input, fallback, refusal,
  cancellation, queued work, restart/resume and partial retained evidence whenever the
  change can affect those states.
- Novice-operator browser validation for any user-visible workflow, including visible
  guidance, selected themes, narrow layouts and the Operator Guide where relevant.
  Exercise populated forms and completed results with the Guide open and closed.
  At desktop, narrow and zoomed widths, check the full text of success, warning
  and error messages, fixed controls and the selected row after navigation.
  Test for clipping and overlap inside panels as well as page overflow.
- Read-only backend observation for stateful or background changes, checking request
  duplication, queue ownership, database locks, transaction length, errors, resource
  pressure, restart behavior and evidence integrity.
- Independent reviewer clearance using the exact diff, tests, roadmap entry and
  functional evidence.

A failure in an existing supported workflow is a release blocker even when the newly
added capability itself works. Correct the regression and repeat the affected gate; do
not defer it merely to keep feature momentum. Range validation is part of the
completion gate. Packaging, promotion to `main` and mission-readiness claims have
their own gates.

## Original evidence and system time

Keep source bytes, original timestamp text, precision, offsets, conflicting
values and missing values intact. Keep any normalized value separate and
traceable. Never rewrite a source to correct a clock, replace its observation
time with the time of import, or infer it from a more recent report.
A missing source time stays unknown. Label local receipt, processing and
review events separately. Use the NCT host system clock for those events with
an explicit UTC offset. A browser clock is not authoritative for stored events.

Before deployment or acceptance, compare the host clock and zone to the
intended exercise time and record synchronization status. For an isolated
exercise, document the approved reference clock. Flag any mismatch before
relying on time comparisons. Do not change clocks or evidence as part of
verification. Test source offsets, missing dates and host-generated times
when touching time handling.

## Range validation before completion

Use the local Proxmox Range as the standard Range validation environment. Before
marking an NCT feature or fix complete, exercise the changed behavior on the
exact build under test in a representative local Range workflow. Check the
operator outcome and the affected failure, restart or evidence-preservation
paths as applicable. Record the build, environment, checks and result alongside
the existing functional and independent review evidence. Match the scope of the
Range check to the change. For an install or update pass, verify the relevant
fresh or retained-data path and recovery behavior on that candidate.

A passing local Proxmox check satisfies the Range validation requirement for
current and future passes. Track any separately requested work Range deployment
and its controller-specific verification under the exercise change-control rules.

## Architecture reuse and integration gate

On the foundation branch, run `python scripts/foundation_graph.py` at task
start and after commits that change code or tests. Use a development Python
with Graphify installed (verified with `graphifyy==0.9.106`). The command
rebuilds stale data from committed code only. Use `--check` to check freshness
without writing, `--force` to rebuild, and `--explain SYMBOL` to inspect
connections. Record the revision and any important gaps in the NCT Hub.
Inspect at least one relevant dependency before choosing an integration point.
Verify references against actual code, uncommitted changes and tests.
Embedded scripts, dynamic calls and external systems can be missing.

Keep the local graph outside the repository, vault and packages. The tool
indexes committed Python, JavaScript, shell and PowerShell under app, scripts
and tests. It excludes runtime data and does not send documentation or code
to an AI service. Do not install Graphify on the appliance. If unavailable
or stale, record the gap and trace the source directly. Never substitute the
old Dev checkout graph or treat an empty result as proof of no dependencies.

Before implementing a new capability, trace how its inputs, retained evidence,
identity, scope, processing, derived results, caches, operator guidance and downstream
views already move through NCT. Record which existing contracts and components will be
reused and which current consumers can benefit from the new result.

Prefer extending the established shared path over creating another direct connection:

- Reuse canonical artifacts, observations, Network Scope context, processing jobs,
  evidence receipts, derived-result versions, dependency/dirty tracking and lifecycle
  controls where they already cover the requirement.
- Reuse shared UI loading, filtering, paging, export, theme, tutorial and Operator Guide
  contracts rather than adding a page-specific substitute.
- Feed one defensible retained result to every applicable Analyze, Hunt, Reach, Map,
  Mission Environment, history, export and health consumer instead of recalculating or
  reconnecting separately for each view.
- Inspect upstream producers and downstream readers before changing a schema, API,
  worker, queue, cache or evidence record. Test the affected shared journey, not only the
  new entry point.
- Do not add a parallel database, registry, worker, cache, polling loop, source importer
  or evidence-to-view adapter merely because it is quicker locally. A genuinely new
  boundary requires a documented reason, compatibility/retirement plan and Independent
  Reviewer clearance.
- Remove or deliberately bridge superseded paths so two implementations do not silently
  diverge. Preserve historical evidence and existing supported callers during any
  transition.

The roadmap entry and reviewer packet for a meaningful feature must say what was reused,
what new boundary was unavoidable, how duplicate processing was avoided and which
existing views now consume the result. A feature is incomplete when it works through a
new isolated path but bypasses the established evidence and lifecycle model.

## Exercise Range change control

Once an exercise begins, freeze each participating Range on its accepted build. Do not
deploy new features, feature packages, schema expansions, migrations, visual redesigns
or opportunistic refactors into that environment during the exercise.

Interaction with an exercise Range is limited to repairing or recovering functionality
the accepted build was already expected to provide. An exercise repair must:

- Be the smallest scoped correction that restores the existing capability.
- Preserve evidence first and avoid unrelated cleanup or feature work.
- Be reversible or have a tested recovery path, with the affected state recorded before
  the change when practical.
- Pass focused validation for the failure and a short regression of the affected
  operator journey before use resumes.
- Be documented as an exercise repair, including what changed, what was preserved and
  what remains deferred.

Continue new feature development and qualification only in isolated development or test
environments while the exercise is active. Hold feature deployments to any
participating exercise Range for a separate post-exercise window. Do not infer that an exercise has ended.
Wait for the user to state that it has ended or explicitly authorize a named exception.

# Completion Language

Clearly distinguish:

- Planned.
- Designed.
- In progress.
- Code committed.
- Tests passing.
- Development-ready.
- Range-ready.
- Mission-ready.
- Available on `main`.

Do not call something simply "done" when only one of those stages has been reached.

# User-Facing Features

When a new feature becomes genuinely usable, tell me:

- What it is.
- Where it is located in NCT.
- What I can do with it.
- Whether it exists only on `foundation/evidence-engine-v2` or has reached `main`.
- Whether existing data automatically participates.
- Whether backfill/migration is needed.
- Any important limitations.

In particular, notify me when the Settings/System Health or equivalent interface exposes useful storage information such as:

- SQLite size.
- Artifact size.
- Unique versus duplicate data.
- Estimated reclaimable space.
- Backfill status.
- Verification status.
- Retention information.

# Roadmap Discipline

Continue treating `ROADMAP.md` as the project source of truth.

Update it when:

- Work starts.
- Work completes.
- Dependencies are discovered.
- Features are reordered, split, absorbed, or deferred.
- Architecture changes.
- Limitations are discovered.
- Evidence semantics change.
- Storage behavior changes.
- Deployment behavior changes.
- Analyst workflow changes.

Do not allow implementation to materially outrun the roadmap.

## Built-in How NCT Works Guide

Treat the built-in `/help/how-nct-works` README as part of the operator contract.
Any feature that changes how NCT collects, imports, retains, registers, scopes,
parses, correlates, analyzes, caches, presents, migrates or removes data must update
the built-in guide and its contract checks in the same change. Keep current behavior,
foundation work and planned capability visibly distinct. Write for an operator who
does not know the implementation, while retaining enough detail to explain evidence
provenance, storage boundaries and important limitations.

# Review Cadence

Do not invoke the reviewer for every trivial edit.

Use it at meaningful gates such as:

- A new architectural component.
- A completed roadmap sub-item.
- Migration/storage changes.
- Schema changes.
- Evidence/provenance changes.
- Reliability changes.
- A significant regression fix.
- Before marking roadmap items complete.
- Before promotion or merge toward `main`.

Continue development autonomously while the quality gate is CLEAR.

# Overall Execution Expectation

The expected workflow is:

**Implement → Test → Review → Update Roadmap → Commit → Notify if meaningful → Continue**

not:

**Implement → Stop → Ask user → Continue → Stop → Ask user again**

Maintain momentum through the roadmap.

Only bring me into the loop when:

1. The agents cannot reach a defensible consensus.
2. A decision materially depends on my priorities.
3. A change would alter an important previously approved NCT behavior or requirement.
4. An action genuinely requires direct user intervention.

The goal is to let implementation move continuously and efficiently while maintaining an independent technical reviewer capable of stopping bad assumptions before they become embedded in NCT.

## User-requested hands-on acceptance

Provide runnable, isolated previews of new features and a short checklist with
expected results so the user can test for unforeseen effects. Keep development
validation and user acceptance distinct. Use disposable sample data for previews;
do not change production data or promote to main merely because tests pass.

# NCT — Network Correlation & Triage
Foundational Redesign and Governing Roadmap

Functionality-first stabilization freeze started (2026-11-05): pause new feature
development. The only active priority is making every capability already present in
NCT dependable, understandable and usable through its complete operator workflow.
Exercise existing functions with realistic populated data, invalid and unreachable
inputs, cancellations, fallback decisions, queued work, repeated navigation, restarts
and retained-data upgrades. Correct crashes, stuck work, silent failures, misleading
guidance, unnecessary duplicate work, layout defects and preventable operator traps.
Use the novice operator to complete each supported workflow using the visible guidance,
the read-only backend observer to detect errors, locks, resource pressure and redundant
processing, and the independent reviewer to halt unsafe or incomplete corrections.
Do not resume new capabilities until the resulting package passes fresh-install and
retained-data Range acceptance and is approved as a stable demonstration candidate.
This is also a permanent rule after the freeze: every later feature or background-
process change must repeat the complete applicable functional regression gate, including
the full automated suite, cross-workspace operator journey, relevant failure/restart
paths, novice browser review, backend observation and independent quality clearance.
An addition is not complete if any previously supported workflow becomes unreliable,
confusing or unusable.

Range validation policy updated (2026-11-19): the local Proxmox Range is the
standard environment for current and future acceptance passes. Every feature or
fix needs a representative check of the changed workflow on the exact build
before completion, with relevant failure and evidence-preservation checks.
VM 301's verified R9 Bash build `0bed981` satisfies the current Range acceptance
gate. Record separately requested work Range deployments under their existing
change-control rules. See the project operating rules for the completion gate.

Architecture reuse and exercise Range change-control rules adopted (2026-11-08): every
new capability must first trace the existing NCT path from source evidence through
identity, scope, retained storage, processing, derived results, lifecycle controls and
all applicable operator views. Extend the canonical shared contracts where they fit;
do not create a parallel importer, registry, worker, cache, poller, database or
evidence-to-view connection merely to deliver one feature faster. Each meaningful
feature review must identify what it reuses, why any new boundary is unavoidable, how
duplicate processing is prevented and which existing Analyze, Hunt, Reach, Map, Mission
Environment, history, export or health consumers receive the result. Superseded paths
require an explicit bridge or retirement plan so they cannot silently diverge.

Participating Range environments are frozen on their accepted build for the duration of
an exercise. No new feature package, schema expansion, migration, redesign or bundled
refactor is deployed during an exercise. Range interaction is limited to the smallest
evidence-preserving repair or recovery needed to restore behavior that the accepted
build already promised, with a tested recovery path, focused failure regression and a
short affected-workflow check. Development and local qualification continue in
isolated environments. Deployment to any participating exercise Range waits for a separate
post-exercise window. The project must not infer an exercise has ended. Feature
deployment resumes after the user states that it has ended or explicitly authorizes a
named exception. The durable operating contract is in
`docs/NCT_PROJECT_OPERATING_RULES.md`.

Hermes orchestration continuity hardening completed (2026-11-13): the durable NCT board
now remains authoritative across conversation replacement; the NCT orchestration,
task-workflow and local-model-dispatch skills synchronize from one authoritative copy
with verified matching hashes across all six NCT profiles. Local-model work is serialized
to one child until measured parallel-capacity testing clears a higher limit, each card is
kept to one bounded deliverable, and large evidence is stored by reference. All profiles
use a 40,000-token compression threshold with proactive preparation at 32,000 tokens. A
same-session test crossed the threshold at about 42,690 tokens, committed compression to
about 26,548 tokens, reclaimed 9,603 tokens and then completed normally without board or
session reset. Local context or shared-capacity failures are not reported as provider rate
limits without an actual HTTP 429. Two previously retrying workers were parked safely in
triage with no duplicate cards or lost artifacts. The Independent Reviewer returned CLEAR.
This work changes Hermes coordination only; it does not modify NCT application code,
Range state, deployment packages, secrets or mission evidence.

GPT-led Hermes orchestration migration completed (2026-11-18): the user-approved NCT
coordination model now assigns build planning, dependency ordering, integration decisions
and quality-gate routing to a GPT-6.1 Sol lead at high reasoning. Local Qwen remains the
default zero-hosted-token execution route for one bounded leaf task at a time: named inventory,
focused mechanical changes, targeted tests and compact evidence preparation. Local workers
receive exact paths, authority, acceptance checks and return requirements; they have no
child-agent authority, no cloud fallback and no authority to approve architecture,
evidence meaning, migrations, concurrency, security, deletion, Range readiness or release
status. The GPT lead must verify every local result before integration. The existing local
orchestrator profile and prior configuration are retained as rollback/local-only paths.
Reviewer and release blanket command approval is removed; headless execution denials remain
separate from product gate findings. One authoritative skill set is synchronized across the
lead, leaf worker and six existing NCT profiles. This migration is orchestration-only and
passed a local-route probe, a fresh-session GPT-to-local delegation proof, configuration
readback, canonical/profile hash verification and independent review. The Independent
Reviewer returned `CLEAR — DOCUMENTED DEVIATION`: the tool-free proof qualifies this
bounded orchestration route, not a real implementation, product gate or release workflow.
The pre-existing package/release contradiction cards remain blocked and unchanged.

Failed-source saved-analysis clarification completed in development (2026-11-17):
Scan History now distinguishes the completed-scan-only scoped processing path from
the existing local saved-XML analysis path. A finalized failed, cancelled, timed-out
or completed-without-Nmap run may offer saved analysis only when it still has one
authoritative registered `scan.xml`; preparation never changes the source outcome,
repairs accountability or admits the run into scoped processing. Missing,
unregistered, malformed or changed XML remains unavailable or fails without
publishing a result. Zero parsed hosts is described as no hosts reported in the
retained XML, not proof that a network is empty. This reuses the Artifact Registry,
derived-job worker, exact source observation, work leases and existing Scan History
status refresh; it adds no importer, worker, database, polling loop or network path.
The resulting saved analysis remains available to the existing Analyze entry point,
where the unsuccessful source outcome and evidence limits stay visible. A shared
completed-source guard keeps failed, cancelled, timed-out and completed-without-Nmap
sources out of Hunt, Reach, Map, SearchSploit Hunt, selected or automatic comparisons
and every scoped consumer, including direct API requests and mixed-status scheduled
groups. Focused API, worker, UI-runtime and built-in-guide regressions passed, followed
by the complete isolated Linux suite (2,846 passed, 25 supported skips, one dependency
warning) and every Node browser-runtime check.
A disposable retained-data clone proved that preparation changed only derived-job,
derived-result and lease records, changed no retained files and generated no network
traffic. Browser validation with the Operator Guide open and closed, Graphite and Sage
themes and a narrow layout showed failed and completed source outcomes separately,
kept the failure warning after preparation and preserved the normal completed-scan
actions. Direct live requests proved exact failed-source Analyze returns the retained
result while all five downstream entry points reject it. The novice gate passed and the
backend observer returned CLEAR after finding and verifying closure of the direct-route
bypass. The Independent Reviewer returned CLEAR after separately verifying the exact
diff, focused tests, evidence semantics and completed-only downstream boundary. This is
development-ready on `foundation/evidence-engine-v2`; package, Range acceptance,
promotion to `main` and mission readiness remain separate later gates.

Post-R26 exact-candidate requalification resumed (2026-11-17): use the now-cleared
failed-source analysis boundary as the next immutable local candidate and repeat the
unfinished stability closeout through the existing build and acceptance paths. The
candidate must bind its application, recovery console, package manifest and receipts to
one exact committed source; pass clean-install, R26 retained-data, supported legacy
retained-data and interrupted-helper rehearsals on disposable storage; and repeat the
complete novice, backend-observer and Independent Reviewer gates. The exercise Ranges
remain frozen and untouched. This work may hold an unsealed local candidate only; it
does not authorize transfer, deployment, sealing, Range acceptance, promotion to
`main` or a mission-readiness claim.

The first resumed R6 retained-data rehearsal was invalidated before application
replacement (2026-11-17): the shared recovery helper read only the first 1 MiB of
Docker's container-inventory response and attempted to parse that truncated JSON. The
local qualification host had 443 retained containers and a 1,051,746-byte canonical
inventory, so this reproduced as a deterministic setup failure rather than a damaged
source or evidence migration. The shared Docker API reader now accepts a complete
response up to its existing 8 MiB ordinary host-output boundary and fails explicitly
before parsing when that bound is exceeded; it no longer mistakes truncation for
malformed Docker state. Focused supported-Linux recovery and package tests pass, and a
direct Docker-socket check reads the full observed inventory. The staged `e5b6d23`
images and package are preserved only as failed qualification evidence and must not be
reused. The complete supported Debian Bookworm Python 3.12 suite passed with 2,848
tests, 25 supported skips and one existing dependency warning; all 25 Debian Bookworm
Node 22 runtime checks passed. The Independent Reviewer returned CLEAR after separately
verifying the bound, failure semantics, compatibility and focused tests. Exact committed
images, every disposable package rehearsal and all operator/backend/final-review gates
must restart from the corrected source.

The exact resumed R7 package passed clean-install, R26, both supported schema-8 and
interrupted-helper rehearsals, then the mandatory novice/backend gate halted it before
release qualification (2026-11-17). A completed one-off schedule for a manually entered
target retained the reviewed active Network Scope in its manifest, normalized scope
tables and every registered artifact, but downstream processing classified it as
unscoped. Schedule reconstruction intentionally restored only the immutable scope
identity and Saved Network sources, so it omitted the collection-safety provenance
marker required for a source-less manual target. The shared collection-safety binding
now copies an already-normalized context and restores that marker only after validating
the context against the current reviewed active scope. Historical manual-target evidence
that never crossed this reviewed binding remains explicitly unscoped. A regression now
completes and registers a scheduled manual-target result and requires it to enter scoped
processing; the pre-existing historical correction tests remain green. Focused supported
Linux checks pass with 51 pipeline/intake tests and 121 collection-safety, scheduling and
scan-execution tests. R7 is invalidated and remains unsealed. The corrected source still
requires the complete supported suite, exact-image rebuild, every disposable package
rehearsal, live scheduled-worker workflow, backend observation and renewed Independent
Reviewer gate. No Range was touched and this is not Range-ready, mission-ready or on
`main`.

The first corrected R8 live scheduled-worker repeat halted before admitting its first
occurrence (2026-11-17). The frozen occurrence included the restored reviewed-scope
provenance, but the transaction guard compared it with a freshly reconstructed raw
normalized context before applying the same reviewed binding. The otherwise unchanged
scope therefore produced a different digest and a visible fail-closed "Network Scope
context changed" response. No occurrence or network contact started. The transaction
guard now sends the live normalized context through the same collection-safety validation
and binding before comparing it with the frozen decision. The scheduled manual-target
regression now prepares a real occurrence before simulating completion and artifact
registration. Ninety-eight focused supported-Linux collection, scheduled-work and
pipeline-intake checks pass. All R8 images, package rehearsals and receipts remain
preserved as invalidated qualification evidence; none may be sealed or distributed. A
new exact candidate must repeat the complete suite, package matrix, real scheduled run,
restart, backend observation and final Independent Reviewer gate.

Exact R9 qualification candidate `0.16.0-range-test-20261117-post-r26-r9` at commit
`c899b15b8c8f7b4fa07c21a9f2b0cb1387c7d1e6` completed the replacement local gate
(2026-11-17). The application image is
`sha256:feae0cfe05b6fa6785026d513a799a73f440c263a482e52b413770655be67217`
and the independent recovery image is
`sha256:db4bfdbea035d3dd5f4aeea2d78f9c420426f11d938773a85e7d47225c63e0fd`.
The supported-Linux application suite reports 2,849 passed and 25 environment-specific
skips, compile validation passes, and all 25 Node 22 runtime regressions pass. The
unsealed staged package at `.tmp-post-r26-r9-c899b15/package-r1` has manifest identity
`d375fdd9b7b7fd32d36f2ea507473d401b638be5fc6c43297babdff7f9cf6b88`.
Its exact R26, recovery-r1, fresh-r2, clean-fresh, and installed-helper/power-loss
rehearsals all pass and are preserved beside the package as five separate acceptance
receipts. The release metadata SHA-256 is
`fab7410f4c8e7a275b5bb4897602ecc8903ad9f2c52d38ee8bc415f6867081ae`;
the 48,718,356-byte GUI update SHA-256 is
`9939464c7d7fc07d5e8960f8191ad9ae47f6a81d821e0c4d298acadf19425f82`;
the 78,274,560-byte offline image archive SHA-256 is
`e385cac01cdd5f1e08fd2b55ea53f093d04ce18ef7c1ad26eeffae08a433c650`.

The exact R9 live scheduled-worker repeat also passes on isolated disposable data. A
new reviewed manual-target schedule admitted exactly one occurrence and one run against
the authorized TCP-8080 lab peer. The run completed, retained the exact reviewed R4 scope
identity through the schedule, frozen occurrence, run manifest and all 14 artifact scope
rows, preserved `context_source=collection_safety_setup` in the bound occurrence and run
manifest, and produced both base and scoped results once.
Scan History reported scoped evidence and saved analysis without an unscoped
contradiction. A controlled idle restart preserved the schedule, occurrence, run, XML,
analysis, scope, jobs and all 201 verified artifact objects without replay. SQLite quick
check, foreign keys, queue/lease cleanup, process state and logs are clean; no duplicate
contact, 409/5xx response, database lock or retry storm was observed. Novice checks of
Mission Environment, Analyze, Hunt, Reach, Map and the built-in guide passed in Graphite
and Sage with the guide open/closed and the browser's effective 844-pixel minimum narrow
layout. SearchSploit attempted once and reported the expected missing offline Exploit-DB
in this disposable preview; it did not affect scoped processing or evidence integrity.
This is an unsealed local qualification candidate only: no exercise Range was touched,
and a real systemd boot remains an unverified deployment-acceptance requirement. It is
not Range-ready, mission-ready or available on `main`. Independent Reviewer gate:
**CLEAR — DOCUMENTED DEVIATION**. The documented deviation is the outstanding real
systemd deployment-acceptance check; R9 clears the local post-R26 stability closeout only.

Post-R26 isolated stability closeout started (2026-11-08): qualify one exact local
candidate containing the Emergency scan-admission fence, reviewed-scope carry-forward
and the new architecture-reuse/exercise-change-control rules. Keep both participating
exercise Ranges frozen and untouched. Run the complete supported Linux and browser
runtime suites, build images tied to the exact source commit, exercise clean-install and
retained-data paths on disposable storage, and repeat the complete novice workflow from
Mission Environment through Saved Networks, manual and scheduled scans, invalid and
unreachable targets, fallback, cancellation, Emergency recovery, device evidence,
retained evidence, Analyze, Hunt, Reach, Map, history and restart. Observe worker/queue
ownership, duplicate requests, SQLite locks, resource pressure and artifact integrity
throughout. Require novice, backend and Independent Reviewer clearance. This gate may
prepare and hold a local candidate, but it must not transfer or deploy a feature package
to an exercise Range. Post-exercise Range acceptance remains a separate later action.
The retained-data source for this gate is the exact locally preserved R26 image and
release identity (`0.16.0-range-test-20261106-stability-r26`, commit
`6fd589030a54cb94b99c5c43f97943b95b4bbe6f`, schema 9), exercised only against
disposable local storage. The package source registry and read-only preflight now admit
that exact current-schema source without inventing a migration: it verifies the stopped
database origin, integrity, foreign keys, ledger, fingerprint and unchanged bytes on a
copy before replacement. Older exact schema-8 sources retain their reviewed migration
path. Qualification must prove existing account, evidence, settings, schedules, queued
work, backup/restore, interruption recovery, stale-scope refusal, overlapping Emergency
requests, failed worker shutdown containment and credential exclusion. Results bind the
application, recovery console, package manifest and source commit. Simulated service
fixtures remain explicitly separate from real-host acceptance.

The first exact local candidate pass reached the full retained-data gate on
2026-11-08. The complete supported Debian suite passed with 2,776 tests, 25 supported
skips and one existing dependency warning; all 26 supported Node runtime scripts and
73 focused package/preflight tests passed. A staged, unsealed package tied to commit
`878f59855095c5ea28bf37eb66ab49790d925dbb` passed fresh-install acceptance and an
actual R26 retained update, protected rollback, compatible recovery, backup boot,
existing-account sign-in and retained-evidence download. The first two retained runs
also found a qualification-harness gap: schema-9 sources and separately restored
schema-9 backups require the same retirement guard that the real R26 deployment uses.
The harness now provisions and mounts that guard with the exact disposable data
identity. This was a test-environment correction, not an application or evidence
migration failure. The separately restored pre-retirement backup receives a new guard
only for its disposable isolated data identity; this does not qualify restoring a
database with retirement history or replacing a production guard. These receipts
remain local evidence only: the package is not
sealed, Range-accepted or deployed, and exact final-commit packaging plus the complete
operator/backend/reviewer gate still remains before this closeout can finish.

Post-R26 capture-security gate halted the first exact candidate (2026-11-08): the
novice workflow and backend observer completed their functional checks, but inspection
of the disposable scan accountability file found NCT session cookies in the packet
capture. The scan path had retained unrestricted interface traffic, unlike the already
corrected device-collection capture. The staged candidate and all of its disposable
operator receipts are invalidated for release qualification; neither exercise Range was
changed. Development now derives the scan capture from the reviewed targets after
Global and scan-specific No-Strike exclusions, rebuilds that boundary immediately before
contact so older queued manifests cannot execute an unrestricted command, and fails
before contact when a safe boundary cannot be constructed. Traffic where the scanner
address is serving local NCT, proxy, recovery or management ports is intentionally
omitted even when a broad reviewed network contains that address; scans to those same
ports on other authorized targets remain eligible evidence. The built-in guide must
state this coverage limit. Clearance requires a new exact committed image, real
concurrent TCP, UDP and discovery traffic beside cookie-bearing NCT requests, inspection
of both the run file and canonical registered copy, complete Linux regression, repeated
fresh and R26-retained package acceptance, repeated novice/backend qualification and an
Independent Reviewer result of CLEAR or CLEAR — DOCUMENTED DEVIATION. Until then no
post-R26 package is Range-ready.

Capture-security implementation gate cleared in development (2026-11-08): the
final runtime boundary requires the scanner and an authorized target to be opposite
packet endpoints, discovers every IPv4 address plus wildcard and IPv4-mapped local
service listener, rejects nonlocal configured exclusions, caps unsafe filter size, and
keeps the bounded fail-closed queue recovery behavior. An isolated real scan retained
legitimate TCP, UDP and ICMP traffic while retaining zero NCT application, secondary
control-service, credential-marker or No-Strike packets; the run and canonical registry
copies matched exactly. The supported Debian qualification completed with 2,790 passed
tests and 25 expected skips, source compilation passed, and the pinned browser-runtime
suite passed. Backend review returned PASS FOR COMMIT and the Independent Reviewer
returned CLEAR — DOCUMENTED DEVIATION for the intentional local-control omission.
This clears the development implementation only. Exact committed-image rebuild,
fresh and R26-retained package acceptance, repeated novice/backend workflow and final
package review remain required before any new package can be called Range-ready.

Exact post-R26 package qualification found and corrected a disposable-harness layout
mismatch (2026-11-08): all three retained-source rehearsals, the empty installation and
the interrupted recovery-helper replacement passed their functional checks, but the
R26 rollback receipt initially selected compatible recovery even though its source
contract requires direct version-9 restore. The rehearsal had provisioned the source
retirement guard below `persist/` while the installed helper correctly uses the
protected sibling guard beside its state folder. That created two guard locations and
made the helper correctly refuse to restart the original runtime. The acceptance runner
now provisions the source guard in the same protected sibling location used by a real
installation. The first staged package remains unsealed; because its receipts bind the
old manifest and harness result, the exact images, stage and every package acceptance
must be regenerated before sealing. Neither exercise Range was touched.

The regenerated local R4 candidate was invalidated at the repeated backend/novice gate
on 2026-11-08. A short scheduled scan finished its Nmap work, but the requested
accountability file contained only the 24-byte PCAP header even though tcpdump reported
packets received by its filter. The scan worker stopped tcpdump immediately after Nmap
instead of allowing the bounded libpcap drain already used by device collection, and it
registered the header-only file without checking for packet records. No exercise Range
was changed and the R4 ZIP must not be transferred or installed. Development now gives
scan capture a bounded drain, parses the closed classic-PCAP records, distinguishes
captured packets, empty capture, incomplete capture and capture failure, and refuses to
call a completed scan successful when its requested accountability evidence is empty or
unusable. Valid scan result files and capture diagnostics remain retained for review;
an unusable capture is not registered or offered as packet evidence. Validation walks
complete packet records without loading packet payloads into memory. The closed file size
provides the finite record bound, so legitimate large captures are not rejected by an
arbitrary packet ceiling; direct diagnostic callers can still supply cancellation or a
time limit. A normal operator cancellation still validates and retains a clean capture.
If tcpdump cannot be proven stopped, the process and its capacity lease remain owned,
new scan admission stays blocked and terminal result publication waits for recovery
instead of overlapping an uncertain capture. Emergency recovery removes process-only
ownership after it proves every process stopped so fresh work can dispatch. The built-in guide explains
the visible failure and recovery states. Focused Linux regressions cover sub-second
manual capture, a real scheduled work claim with header-only failure, cancellation,
truncated records, bounded validation, unconfirmed ownership and forced tcpdump shutdown.
The FPING fallback transition also proves its first capture stopped before publishing
approval or starting a replacement capture; an uncertain stop blocks scan admission and
cannot reach fallback network contact.
Resumed closeout on 2026-11-12 after the implementation pause. Independent preliminary
review halted three additional gaps: finalizer I/O could discard live process ownership,
a forced capture kill could look clean, and fallback approval could offer an unchecked
capture. The exceptional worker boundary now fences admission before fallible error
handling and preserves every live or uninspectable scanner process and its leases.
Merge and analysis progress remain Running until final accountability publication.
Forced or abnormal capture exits retain their exit code and surviving bytes but are
classified as incomplete, never clean successful accountability. Fallback checks the
closed first attempt before offering packet downloads, then preserves it as a separate
initial-discovery file before starting an approved replacement. The approval wait is
not captured. Unusable current captures are withheld from artifact and Map stored-file
listings; legacy manifests without capture classification retain their compatibility.
The parser also rejects invalid classic-PCAP version, snapshot and record lengths.
The existing shared scan worker, durable claims, canonical registry, scope certification
and downstream retained-result path are reused; no schema, worker or registry is added.
A preliminary real isolated application/API pass retained short TCP, UDP and ICMP traffic
with matching run/canonical hashes and zero local-control, No-Strike or credential-marker
packets. This working-tree proof is not an immutable release receipt. Focused Linux,
full-suite, exact-image and package requalification and renewed independent review are
being repeated; the invalidated R4 receipts remain preserved and are not reused.
The first complete corrected-source repeat passed 2,834 tests with 25 supported skips
but failed the existing workspace-contention benchmark. Ten observed repetitions
reproduced one missing layout-overlap sample, with zero busy/conflict/unexpected errors,
all reads completed, and intact WAL and database integrity. The benchmark's 100-item
recursive fixture was too short to reliably overlap every shuffled ordinary family.
Only that test fixture now uses 1,000 real recursive items (1,001 retained notes);
the benchmark algorithm, per-family overlap, error, reader, integrity and latency
assertions are unchanged. All twenty observed exact-test repetitions and twenty direct
larger-workload repetitions passed; this remains empirical sampling, not a scheduling
guarantee. The complete supported Debian Bookworm Python 3.12 suite then passed
2,835 tests with 25 supported skips and the existing dependency warning, followed by
successful compilation. All 25 supported Debian Bookworm Node 22 runtime invocations
passed. Independent read-only re-review passed 190 focused Python checks and returned
**CLEAR — DOCUMENTED DEVIATION** for the source implementation on 2026-11-12
(review `t_1988a1cf`, reviewed binary diff
`6e012fe2475dc105fee11fa3afcf353b4499323f3d78e0f8a0ad2518d119d0c1`).
This clears source commit, exact-image build and disposable rehearsal work only; it does
not clear final package, novice/backend, Range, mission or main acceptance.
The reviewed payload was committed as
`21025a1322d46154abe8c8e2e035d4351dd0fd24`; exact application/recovery images and an
**unsealed** disposable package stage use build
`0.16.0-range-test-20261112-post-r26-r5`. The exact-image standard-capability repeat
(only added NET_RAW, no NET_ADMIN) passed three real application/API TCP, UDP and
combined/discovery scans: 9, 8 and 15 closed PCAP records respectively, with Nmap phases
of 0.19–0.27 seconds. Run/canonical bytes and hashes agree; all 137 tracked application
source files and 29 canonical artifacts were verified. Positive concurrent synthetic
cookie/password-marker requests reached the NCT service and a second control listener,
and positive ICMP replies proved No-Strike side traffic was present. Retained captures
contain zero local-control or No-Strike packets and retained data contain none of the
credential markers. Database integrity passed, no active leases remained, and the
observed application logs had no tested error/lock signatures. This proves those
observed cases, not complete packet coverage or an unmeasured resource/restart claim.
All three advertised retained sources (R26 schema 9 and both schema 8 sources), fresh
installation and interrupted-helper-upgrade/recovery passed separate disposable
package rehearsals; all five coordinator containers exited 0. Their receipts bind the
same payload commit, image identity sets and verified package manifest. The shell
wrapper initially used the wrong fresh-receipt filename after the fresh harness had
passed; only the scratch copy path was corrected and the remaining helper rehearsal
was resumed. Failed/superseded receipts and original R4 data remain preserved.
Exact traffic, canonical, source-binding and rehearsal receipts are indexed under
`.tmp-t863e9348/`; no package was sealed, transferred, deployed or accepted. A separate
localhost-only disposable usability preview uses cloned proof storage, disabled auth
and retirement guard, and is not the authenticated/TLS package rehearsal or Range.
Mandatory novice `t_523699a6`, backend `t_d5b46a10`, final independent gate
`t_a8b70fb5` and held release validation `t_9e111cd9` remain pending. R4 is **not**
finally accepted or Range-ready. Source is foundation-only; GitHub synchronization
was not completed (push timed out; remote branch read-back remained `4bf01f1`).

Bounded R4 narrow/Guide-open layout repair verified locally (2026-11-13,
`t_c2578a2d`, routed by `t_385d0c1d`): fixture-readiness checks on
`t_107923dc` exposed the pre-existing 900px Guide-open squeeze (57px Active
Scan beside 340px Live Discoveries), not a frozen-repair regression or evidence
corruption. The task-local candidate retains frozen diff `89c38adb6507` on
`f82dee5` plus one CSS-only `app/ui.py` content-width-aware auto-fit grid delta
`79ba54014b1edcae2fa4f99607ad99322d47deb891ccd49716f932d4acb9356a`.
No additional Python, scope, shell or device-analysis change was made. Actual
rebuilt-browser qualification covers all six specified configurations: 900px
Guide-open Graphite/Sage each stack readable 415px panels, Active height
219.328125px and grid height 596.328125px with an unwrapped heading; 1440px
Sage ENDED retains a 127px visible body; 850px stacking and Guide/nav controls
remain intact. The pinned exact-state suite passed 2,837 tests with 25 skips
and one existing warning, all 26 Node probes passed, and compilation passed.
The operator-approved replacement keeps `nct-t1079-preview` at loopback 18290,
volume `nct-t1079-data`, only added NET_RAW and eth1 `172.30.63.30`. New image
`sha256:bfcf7c357c5a9b14496db2a48de50dc9f27ad460886ba4afa61b5599df990480`
serves build ID `t385-layout-local-dev`, version `0.16.0-t385-layout-dev`, commit
`f82dee5-plus-89c38adb6507-plus-79ba54014b1e`; retired image `f49034be4b64`
remains cached. Pre/post read-only comparison preserved all 159 entry-baseline
canonical artifacts (historical count 148), all eight named fixtures and three
novice runs, their manifests, non-DB volume files and table counts. Integrity
is OK, WAL retained, foreign-key violations and active leases are zero, and
queue reads 0/0. Recovery API/banner is unchanged: passive/device/storage remain
REVIEW-paused. No scans, external config contact or category resumes occurred.
Only these results are committed here; candidate source remains task-local.
Independent exact-diff/browser review `t_38c1605c`, repeated novice/backend and
final gate remain pending. No release, Range, mission, package or main clearance,
sealing, transfer, push or protected-system change is implied.

Emergency scan-admission fence correction completed in development (2026-11-07):
backend review found a narrow race in which Emergency Stop & Clear blocked worker
startup but did not reject new durable manual, multi-network or scheduled work admitted
after its cancellation transaction and before worker admission resumed. One shared
fail-closed admission boundary now encloses the complete durable write transaction for
single scans, scheduled chunks, ordered multi-network batches and scheduled occurrences.
Emergency closes that boundary before identifying work to cancel and reopens it only
after worker stop, queue/occurrence cancellation and recovery-state checks all succeed.
An unsuccessful recovery remains blocked. Independent review halted the first revision
because recovery-file failure could reopen admission, then halted the second because two
overlapping administrator requests could clear each other's fence. Recovery failure now
stays closed and the complete Emergency operation is separately serialized; deterministic
tests prove both admission orders, no hidden rows or batch receipts, successful resume,
failed-cleanup containment and overlapping success/failure requests. The novice wording
review passed after the response was changed to name Emergency Stop & Clear and state
that nothing was queued. Supported Debian Bookworm Python 3.12 qualification passed
2,768 tests with 25 supported skips and one existing dependency warning; 103 focused
recovery, scheduling, batch and assignment tests plus compilation passed independently.
All 24 supported Debian Bookworm Node 22 runtime scripts completed successfully. Backend
review is **CLEAR** and independent review is **CLEAR — DOCUMENTED DEVIATION**. This is
development work only; it is not part of the sealed or deployed R26 package
and still requires a later exact-package/Range operator acceptance gate.

Interrupted-scan continuation planned after the stabilization freeze (2026-11-07): add
an operator action named **Complete remaining coverage** when retained progress proves
which hosts, protocols and ports finished before an interruption. Preserve the original
partial evidence unchanged, create a separately accountable linked continuation run for
only the defensible unfinished coverage, and present both records together as one
coverage effort without pretending they were one source. When exact unfinished coverage
cannot be proven, label it Not assessed and offer a full retry instead. Extend this only
after current restart, cancellation and retained-data acceptance closes; do not infer
safe resume from a percentage or the last line of Nmap output.

Reviewed-scope carry-forward usability correction completed (2026-11-07): repeated
hands-on use showed that analysts could create a Saved Network without its reusable
scope association even though Mission Environment already contained one valid reviewed
active scope, and the required initial free-text association note encouraged redundant
filler. The visible new-network editor now preselects that exact reviewed scope and
allows the initial note to remain blank; NCT then retains a clearly marked factual
history reason with the actor, time, scope identity/version and setup-review revision.
The displayed scope and review values freeze with the draft. Mission Environment and
scope-option refreshes cannot silently change, clear or replace them, and a removed
choice stays visibly selected as unavailable until the analyst clears or reloads the
editor. An in-flight refresh also preserves the analyst's latest explicit scope choice,
including an intentional clear. The server rechecks the exact scope and review inside
the same short write transaction as the network and association, so concurrent changes
either commit before the draft and reject it cleanly or wait until its exact association
commits. Existing associations remain preserved on edit; changing or clearing one later
still requires a human reason. **Documented deviation:** configuration-derived,
historical and legacy creation paths remain deliberately unassociated because NCT does
not infer context for retained or externally collected evidence. No earlier evidence is
rewritten. The built-in README, Operator Guide and tutorial now explain this boundary.
Qualification passed in the supported Linux environment: 2,775 tests passed with 25
intentional skips and one upstream deprecation warning; all 26 browser-runtime checks
passed, including delayed refresh, removed-option, edit and both database-ordering
regressions. The isolated Graphite and Sage Operations browser checks showed the scope
and optional-note state clearly without layout regression. Novice review returned CLEAR;
backend review returned CLEAR; the Independent Reviewer returned CLEAR — DOCUMENTED
DEVIATION. This is tested foundation work only and is not part of either
already-deployed R26 Range instance.

Linux qualification environment requirement recorded (2026-11-06): all source-level
Python qualification must run in the supported Debian Bookworm Python 3.12 container,
and browser/runtime JavaScript checks must run in the Debian Bookworm Node 22
container. Host-Windows results may help diagnose a problem but are not release
evidence. Every reported test result must identify its Linux image and command class;
focused checks, the complete suite and exact-candidate checks remain distinct gates.
The release application image may still be tested as the exact built candidate, but a
minimal or mismatched convenience image cannot substitute for the source-test
environment. This is a permanent requirement for subsequent NCT changes.

R26 fresh Range release qualification started (2026-11-06): freeze the cleared R25
stability behavior and prepare one new exact-source, fresh-install-only offline release.
This bounded release does not add the larger deferred capabilities or advertise a
retained-install upgrade. It must rebuild the application and independent recovery
console from one clean committed source, pass the exact fresh-host installation and
restart journey, retain the first-run Mission Environment and Emergency Stop contracts,
seal the immutable ZIP, generate and independently verify the standard transfer pieces
no larger than 48 MiB, and receive novice-operator and independent-reviewer clearance.
The release remains development qualification until the exact package passes these
gates, and remains distinct from actual Range installation, Range acceptance,
mission-readiness and stable `main`.

The first complete R26 Linux qualification stopped before packaging on the previously
observed intermittent Arkime-history test (2026-11-06): the duplicate-session fixture
derived packet times from each pull's live wall clock, so two intentionally identical
sessions became conflicting whenever the test crossed a one-second boundary. The
application correctly refused those altered records. The fixture now freezes its pull
time so it deterministically proves exact duplicate reuse rather than scheduler speed.
Rebuild both exact R26 images from the corrected commit and repeat the complete Linux
gate; do not reuse or package the superseded pre-correction images.

The first staged R26 novice review halted sealing on an instruction contradiction
(2026-11-06): the release record correctly advertised a fresh-only empty-host package,
but its opening guide still offered a retained-data upgrade and named update files and
source identities that were absent by design. The fresh guide now presents one clean
installation path, states that two controllers receive separate accounts and evidence,
and tells operators that occupied targets are refused rather than changed. Fresh-only
staging also omits the existing-install updater guide. Rebuild and repeat the exact
package, novice and reviewer gates before sealing; the halted staging folder is not a
release artifact.

The corrected R26 staging novice review found two final wording defects before sealing
(2026-11-06): the guide named the seal-time `VALIDATION.json` while reviewing an
unsealed folder, and its no-migration statement named accounts and evidence without
explicitly naming settings. The guide now says that validation appears only after
sealing and states that older accounts, settings and evidence do not carry forward.
Restage the committed source and repeat fresh-install acceptance and the novice gate;
neither earlier staging folder is a release artifact.

R26 fresh-only Range package completed local qualification and entered the final
independent gate (2026-11-06). Payload commit
`6fd589030a54cb94b99c5c43f97943b95b4bbe6f` produced exact application image
`sha256:724090194271a925718a72ba69d2d2b876d7709e6fa44a3d27790cd82a9a1e76`
and recovery-console image
`sha256:32a4659c1c58f549dff789ec0e959d887ebfdf18d8c346dbfdf0d6660860b73c`.
The supported Debian Bookworm Python 3.12 gate passed 2,761 tests with 25 supported
skips and one existing dependency warning; all 24 Debian Bookworm Node 22 runtime
checks passed. Exact-package fresh acceptance passed empty-host refusal, interrupted
password resume, interactive Administrator creation, CA-verified HTTPS, application
and console identity, recovery handoff, final restart, service persistence and
original evidence downloads. The novice gate is CLEAR.

Sealed artifact `NCT-Full-Range-20261106-Stability-r26.zip` is 76,877,454 bytes with
SHA-256 `3f68d2a3987097b5f607e5fac6df3d1084af8a9686c86cfdeb15adfd604c3cc5`;
its sealed manifest is
`35be661a383c88030e9356a022389d84b0ae42b50e41fa28b166e326c334e99c`.
The standard transfer set contains two verified pieces of 50,331,648 and 26,545,806
bytes. Independent reconstruction matched the sealed ZIP, a repeated join preserved
the correct output, and a conflicting output was refused. The same sealed package was
prepared for two independent clean controllers; each installation creates separate
accounts, settings, storage, evidence and recovery state. Local acceptance substitutes
an actual service process for real systemd boot, uses Docker port admission for the
socket check and excludes its administrative coordinator from evidence peer checks;
therefore real controller boot, browser trust and authorized network acceptance remain
required separately on both Ranges. This local qualification record alone did not claim
either Range was installed or accepted, that the package was mission-ready, or that it
was on `main`; the later deployment record below supersedes only the installation claim.

R26 final independent quality gate: **CLEAR — DOCUMENTED DEVIATION**
(2026-11-06). The reviewer independently verified the sealed ZIP, all 55 sealed
manifest entries, exact image identities, two-piece reconstruction, repeat join and
conflicting-output refusal, and confirmed that this roadmap preserves the real-host
limits. R26 is cleared as a fresh-install-only transfer candidate. Actual controller
boot, browser trust and acceptance remain required independently for each Range.

GitHub Actions run `42331992554` independently reproduced both supported Linux gates
for release-record commit `5de06dd4e95a24befaf2ad49e924ee56d73880b9`: Debian
Bookworm Python qualification and Debian Bookworm Node runtime checks completed
successfully. This remote result does not replace the two outstanding target-Range
acceptance gates.

R26 was installed fresh on two independent clean Range controllers (2026-11-06).
Both controllers passed exact transfer/package verification and reported the expected
build and commit with separate application and recovery state. The application and
recovery containers were running, the recovery service was enabled and active, and
CA-verified startup/readiness checks passed. One controller already met the supported
interpreter prerequisite. The other retained its system Python 3.6 while approved
offline AppStream Python 3.9 was installed side-by-side, after which the same preflight
and fresh-install path passed. These results prove installation and service readiness;
they do not yet prove the controller-specific trusted-browser sign-in and completed
recovery handoff, restart persistence, short operator journey, or real host-boot
behavior. Because both installations were fresh, retained-data Range acceptance also
remains open. Early operator feedback on 2026-11-07 was positive and the tool was well
received, but that feedback is not a substitute for the remaining formal acceptance.

Complete novice workflow requalification in progress (2026-11-06): exercise every
visible NCT workspace, guide and supported mutation against an exact isolated Linux
candidate, including scheduled scans, duplicate evidence, malformed imports,
unreachable targets, FPING fallback, cancellation, recovery and emergency queue
clearance. The first live pass found that Scan Profiles and Scheduled Scans inherited
the New Scan draft-loading lock after ordinary navigation, scheduled multi-network
name previews did not refresh while typing the Schedule name, and the unfinished-work
self-check misclassified a live scheduled-chunk lease as unsupported. Correct these
shared activation and recovery-state defects, then repeat the affected workflow while
the backend observer checks for errors, stale ownership, hidden polling and duplicate
requests. Do not package the candidate until the novice and independent reviewer clear
the repaired flow and the complete Linux regression suite passes again.

R23 fresh-install repetition found and corrected one first-run setup state loss
(2026-11-06): after an operator selected a newly created scope and saved the first
No-Strike exclusion, the panel refresh cleared that valid selection before the first
Mission Environment review was recorded. New Scan therefore remained blocked until
the operator selected the same scope again. Mission Environment now preserves the
visible unrecorded selection across No-Strike refreshes when that scope still exists;
a recorded review remains authoritative. Repeat this exact first-run sequence in the
rebuilt candidate before release.

The focused Mission Environment regression also exposed a test-isolation gap
(2026-11-06): its helper redirected the application database but the mounted scan
history route silently used the function-definition default database. Earlier
full-suite activity could therefore mask the mistake. The route now passes its active
database explicitly, and the helper binds both application and scan-router surfaces to
the same isolated database, so this focused test proves the intended clean-install
contract independently.

R23 Emergency Stop repetition found and corrected a receipt race and two related
display hazards (2026-11-06): stopping the active worker could publish its cancelled
state before the Emergency transaction counted open rows, so two cancelled scans were
reported as one even though both were safely terminal. NCT now snapshots the affected
run set, verifies the stopped worker's terminal cancellation, records the Emergency
audit on that run, and reports the complete unique count. Ordinary active and queue
polling is stopped while the Emergency request runs, so the page does not falsely
flash Idle before the receipt returns. The Emergency action stays above expanding
self-check details so running the check cannot move the button away from an immediate
click.

R24 corrected-flow repetition passed the first-run and Emergency contracts
(2026-11-06): saving the first No-Strike exclusion preserved the operator's selected
scope and the first Mission Environment review completed without re-selection.
Emergency Stop & Clear cancelled and audited both the active and waiting runs, reported
both cancellations, left no queued work, and allowed a new scan to start. The repeat
found one remaining presentation-only race: before the first active and queue reads
returned, Live discoveries briefly rendered its static Idle state while the neighboring
panels correctly said they were loading. Its initial state now says Checking until the
same scan-state read proves Idle, Queued, Starting or Active. This does not change scan
execution or retained evidence, but prevents an operator from seeing contradictory
startup status.

R25 stability candidate completed local qualification (2026-11-06): exact image
`0.16.0-range-test-20261106-stability-r25` reports commit `65a2afd`. The complete
supported Debian Bookworm Python 3.12 suite passes 2,760 checks with 25 intentional
skips and the existing Starlette dependency warning; all 24 Debian Bookworm Node 22
browser-runtime scripts pass. Two hundred and two focused queue, scheduler, Mission
Environment and UI checks also pass from inside the exact image. The novice repeated
the final Active Scans load five times: Live discoveries said Checking until the active
and pending reads resolved, then changed to the proven Idle state without a premature
Idle flash. The same exact candidate restarted against the disposable retained R24
volume with the reviewed scope, No-Strike revision, history and evidence intact. The
backend observer found an empty queue, released lease, one application process, healthy
SQLite integrity, no foreign-key violations, exact hashes and sizes for all 12 canonical
artifacts and 18 source observations, and no server, lock, restart or resource-pressure
error. This candidate is development-ready and cleared for independent review. It has
not been deployed to either Range, promoted to `main`, or qualified as mission-ready.
Live Arkime, positive VLAN evidence and updater apply/restore remain separate integration
and deployment gates; they are not represented as passed by this stability run.

GitHub qualification environment corrected after the first R25 push (2026-11-06):
the legacy workflow ran the complete suite directly as the hosted runner's non-root
account and also exposed its unrelated Node 24 runtime. Installer and recovery tests
therefore failed at the runner's permission boundary, while the browser benchmark tried
to use Node without the project's Playwright environment. This contradicted the
documented Linux qualification contract and produced 35 environment failures after the
supported Debian run had passed. GitHub Actions now executes the same pinned Debian
Bookworm Python 3.12 container as root for the complete suite and compile check, then a
separate pinned Debian Bookworm Node 22 container for every browser-runtime script. The
hosted runner no longer silently substitutes its operating system, account permissions
or Node release for NCT's supported qualification environments.

The first corrected GitHub run then exposed one cross-filesystem test-order dependency
(2026-11-06): the reviewed ingestion-boundary check found exactly the two permitted
importers, but compared their unsorted directory enumeration order. Windows and the
local container happened to return the expected order; GitHub's mounted Linux workspace
returned the same two names in reverse order. The assertion now sorts the discovered
names before enforcing the exact allowlist. This changes no application behavior or
architecture boundary; it makes the boundary test deterministic across supported hosts.
GitHub Actions run `42326336055` then passed both the pinned Debian Python qualification
and the pinned Debian Node browser-runtime gate on commit `37ae8cf`.

Novice/browser stabilization corrections in progress (2026-11-06): the isolated
R18 journey verified direct page activation, profile creation/deletion, ordered
multi-network schedules, scheduled restart handoff, fallback approve and decline,
manual and batch scanning, pending cancellation, active stop, device-contact failure,
retained evidence integrity and downstream analysis. The pass also found several
operator-facing defects: a successful device upload was not confirmed in the upload
panel, Device History exposed an overlong contextual-guide title, Offline Exploit
References repeated its page title, Reach guidance described its visible order
incorrectly, and the SSH start guide over-attributed disabled controls to HTTPS. Those
surfaces now report their real state in plain language. A cancelled scan's durable
cancellation request is now acknowledged atomically with terminal publication so it
cannot remain falsely requested forever. Repeated activation of the same Analyze task
now shares its in-flight read instead of issuing duplicate network and scope requests.
Active and scheduled fallback outcomes use the visible labels **Waiting for fallback
approval** and **Finished without Nmap** instead of raw internal state. The Emergency
Stop form still requires fresh Administrator verification when authentication is
enabled, while an explicitly authentication-disabled isolated build uses its existing
local Administrator role without presenting unusable password fields. The Debian
Python 3.12 complete application suite passes 2,754 checks with 25 skipped, and all 24
Debian Node 22 browser-runtime scripts pass. The R19 exact-image novice repetition
halted the gate because authentication-disabled local installs hid the credential
fields but the request model still rejected their intentionally empty values; the UI
also rendered the structured validation details as `[object Object]`. The request
model now permits empty credentials while the endpoint continues to require and
verify fresh Administrator credentials whenever authentication is enabled, and the
browser translates structured validation details into readable text. R20 then passed
the visible Emergency action and proved that both open runs, the stale capacity owner,
and every scan process were cleared without changing retained evidence, but a new safe
scan remained Pending because the old startup scan-admission pause was still active.
Emergency Stop now releases only that scan-contact hold after it has proved all scan
workers stopped and reconciled the queue; passive pulls, device contact, local
processing and storage maintenance retain their independent recovery holds. The result
states whether new scans can start. This correction must pass the exact-image
Emergency Stop and follow-up scan case before the novice and independent-review gates
can clear. R21 exact-image acceptance passed: Emergency Stop released only the scan
hold, a new safe scan left Pending and became Active, normal Stop cancelled it, its
cancellation request was durably acknowledged, no scanner process or capacity owner
remained, and previously completed evidence reopened verified. The backend observer
rehashes every retained file without a mismatch and found no database error, lock,
foreign-key problem or server failure. Backend observation also measured approximately 109 local status reads per
minute while an Active Scan waits for fallback; this is bounded to the visible page
and is not a correctness blocker, but later efficiency work should back off held-state
polling or combine status reads without weakening operator feedback.

Device custom-command end-to-end qualification was reopened and halted (2026-11-06): on the exact
R21 Linux candidate, a novice operator created and applied a reusable Cisco Router
profile containing the additional read-only `show clock` command, reviewed the exact
ordered SSH plan, and completed contact with the disposable authorized lab router.
Collection `06c4d9a3461f4a628d3a805e80b77409` retained a labeled `show clock` output
section and its accountability packet capture. Device Analysis then generated the
Per-command collection status section, reported the exact command as Completed with a
retained-output explanation, and populated interface and route sections. The deeper
evidence check then found two release blockers: the unfiltered accountability capture
had also retained the browser-to-NCT password submission, and the Cisco interface
summary heading was incorrectly presented as an interface named `IP-Address`. R21 is
therefore was not a cleared candidate. Development now restricts packet accountability to
the exact certified device IPv4 address and SSH port, resets command-boundary parser
context, and rejects the Cisco interface-summary heading. Exact R22 Linux repetition
cleared the corrected implementation: collection `93d4acfea6174fe7ad78962a86ba5cfa`
ran the saved profile's additional `show clock` command, retained its labeled output,
and generated the Completed per-command analysis row. Device Analysis showed exactly
`GigabitEthernet0/0` and `Loopback0`, with four routes and no invented heading row. The
23,945-byte accountability capture contained 113 packets, all between NCT and the
certified device SSH endpoint; no proxy, application or API traffic was present. A
read-only whole-volume byte scan and application-log scan found zero occurrences of
the disposable credential. All six retained and canonical artifacts matched their
registered hashes and sizes, both leases released, no child process remained, database
integrity passed, and no server, lock or restart error appeared. The complete Debian
Python 3.12 suite then passed 2,754 checks with 25 skipped, and all 24 Debian Node 22
browser-runtime scripts passed.
Graphite and Sage checks at 950 by 760 pixels retained aligned headers, normal Guide
typography and no page overflow. Non-blocking usability follow-up remains: translate
raw command-status identifiers into operator language, give the per-command table a
specific Guide topic, and retain the suggested scope label in Collection History
instead of falling back to its internal identifier. These do not affect command
execution, retained evidence or analysis generation.

Device parser-contract recovery gate in progress (2026-11-06): independent review of
the R22 correction found that changing the parser without changing its saved-calculation
identity could let an older warm result remain visible after a cold recalculation was
corrected. The device-summary contract is now versioned again, older results remain
readable as historical evidence, and startup queues the current local calculation for
eligible active collections without contacting a device. Retired evidence is excluded
before recovery, and one invalid historical collection is isolated and reported so it
cannot roll back healthy recovery work or prevent NCT from starting. Focused Debian
Python 3.12 regressions cover current-versus-previous results, retired sources,
idempotent recovery and isolation of one invalid collection. The complete Debian
Python 3.12 suite passes 2,757 checks with 25 intentional skips and the existing
Starlette dependency warning; all 24 Debian Node 22 browser-runtime scripts pass.
Independent review returned **CLEAR — DOCUMENTED DEVIATION** because exact-image
repetition remained required before this correction could become a release candidate.
Exact image `0.16.0-range-test-20261106-stability-r23` reports commit `08a2847`,
starts cleanly with isolated fresh data, returns healthy build identity, and opens the
built-in operator documentation. Twenty parser-contract, retired-evidence, invalid-
collection isolation and operator-guide checks pass from inside that exact image. This
qualifies the correction as development-ready; it is not deployed to the Range or
available on `main`.

Planned device-credential boundary (recorded 2026-11-06): later automatic or scheduled
network-device collection may use administrator-approved saved credentials, but those
secrets must live in a dedicated encrypted credential store rather than device profiles,
SQLite evidence metadata, manifests, logs, packet captures or the Artifact Registry.
Collection plans reference a credential identity without revealing its value. Access,
replacement, rotation and use require durable audit records; exports and ordinary
analyst backups exclude secret values by default. Every automatic contact still freezes
the exact Network Scope, No-Strike review, device target, read-only command profile and
credential reference before dispatch. Recovery must fail closed when the vault is
locked or unavailable, and neither evidence download nor troubleshooting output may
provide a path to recover the plaintext credential. This is planned work; the current
build continues to use one-time device passwords and does not retain them.

Evidence-retirement confirmation parsing tightened in development (2026-11-06): the
complete regression suite found that a changed final base64url character could, for
some signatures, decode to the same signed bytes because unused encoding bits were not
required to be canonical. The signature, actor and encounter checks were not bypassed,
but malformed alternate text could be accepted as the same token. Retirement reviews
now accept only the one canonical unpadded base64url representation and reject padding,
invalid characters and non-canonical trailing bits before any retirement decision.
The existing mutation regression now deterministically passes. This correction remains
development-only until the complete functional, novice and independent-review gates
finish.

Active Scans emergency queue recovery completed (2026-11-06): Range verification
found that a restart while scheduled scanner ownership remained active left the
single scanner-capacity record in **recovery required**, even though its saved run
later appeared terminal. The unfinished-work check correctly preserved a new,
unstarted request but reported Clear while the dispatcher silently left every new
scan Pending. The exact stale capacity record was verified, released without changing
the waiting request, and the preserved AFB-DMZ scan entered Running with five
responsive hosts. Active Scans now provides an explicit **Emergency Stop & Clear**
action with fresh administrator credential verification. Any signed-in operator can
open the control, but only verified administrator credentials authorize it. It stops
the live scanner before stopping scheduled-batch writers, cancels active and waiting
scan requests plus durable scheduled chunks that have not completed, pauses saved
schedules so they cannot immediately refill the queue, releases only proven-stopped
ownership records, and preserves completed evidence, schedule definitions, profiles
and other settings. The operation keeps scan admission blocked if every worker cannot
be proven stopped or if reconciliation fails. Regression coverage verifies queue and
scheduled-occurrence cancellation, completed-chunk preservation, capacity release,
audit attribution, credential and role rejection, and the visible recovery control.
This is the bounded demonstration recovery path; it is not evidence deletion or a
substitute for root-cause review.

Active Scans idle-state correction completed (2026-11-06): after a scheduled scan
finished, the analyzer and queue were clear but the Live Discoveries card continued
to display **Waiting**, which looked like uncleared scan work. The idle card now says
**Idle**, explicitly states that no scan or queued work is active, and routes completed
runs to Scan History. Active-scan provisional and finalized states remain unchanged.
This is a presentation correction only; it does not erase, cancel or rewrite scan
records.

Map selected-connection details (completed 2026-11-19, Chicago time): open an
existing Map connection in Details, show each evidenced interface and its saved
configuration or neighbor report, and expand the ordered path when a retained
traceroute supports it. Device interface rows highlight their connections on
hover or keyboard focus and open their saved details when selected. A Port
speeds overlay shows the rates reported at each end. The path stops where the
evidence stops. Arkime traffic volume and observation windows remain future
work until saved sessions can be tied to a specific link. Unscoped or conflicting
reports retain their separate subnet relationships. The novice, backend, stability
and independent review gates cleared. Local Proxmox validation used a separate
copy on VM 301 and the Kali Blue browser, with saved configuration and Nmap
fixtures. The final Linux suite passed 2,912 tests with 25 skips, and all 25
browser runtime checks passed.

Map connection guide follow-up (local development verified 2026-11-20):
How NCT Works now links to Map and explains how to open connection and
interface details, find the original evidence, turn on Port speeds, and
read the limits of a saved Nmap path. The novice and primary browser checks
passed at 1440 px in Graphite and 1024 px in Sage. The backend observer saw
read-only requests. The full Linux suite passed 2,913 tests with 25 skips,
and all 25 browser runtime checks passed. Independent review cleared local
development with the Range limitation documented. On November 20, the exact
487aea4 package passed isolated walkthroughs and updated local Proxmox VM 301
from 0bed981 through the Chrome recovery workspace. Recovery verified the cold
backup, retained evidence, and the existing account. The final restart cleared
the collection pause. The live browser followed the guide into Map, expanded
a retained connection path, and selected the Port speeds overlay. The original
Blue Net XML matched the pre-update bytes and SearchSploit reported both indexes
available. No scans were started during validation. The operator reported a
brief inactive status between backup and installation. Recovery advanced on its
own. This check covers local Proxmox Range acceptance.

Local Arkime acceptance and operator corrections started (2026-11-20): verify
one bounded read-only pull and its retained receipt on local Proxmox VM 301
through the existing Sessions connector. Keep schedules disabled for the trial.
Remove the Map connection focus box while keeping the line highlight for mouse
and keyboard use. Clarify the recovery transition after backup verification
when the helper has not published measurements for the next step.
The isolated fixture passed one verified HTTPS/Digest pull and reopened its
exact retained response from a fresh process. Browser checks showed a visible
line highlight without the rectangle in Graphite and Sage. Recovery tests
covered the verified transition, an active step, and interruption. No live
Arkime pull has been confirmed on the current VM 301 build. Its pinned recovery
console needs a verified host upgrade baseline before the progress change can
be installed. That deployment path remains open.

Proposed Arkime hostname evidence (2026-11-20): inspect a retained export for
DNS answers that preserve the association between a record name and its
A/AAAA address. Reuse Hostname Evidence for scoped, source-linked candidates
with observation time and sensor. DNS queries, HTTP Host values and TLS server
names may describe requests or services. Keep those observations distinct from
host identity. Existing bounded pulls request traffic metadata without these
fields. Verify the Viewer version and exported shape before changing the pull
contract. Keep existing receipts readable and follow the source's retirement
state. Design and local Range verification remain open.

VM 301 and Arkime preflight (2026-11-20): NCT reported automatic pulls disabled,
and the guest had neither the documented connector environment file nor the
standard protected credential directory. In the existing authenticated Arkime
6.3.1 Viewer, a five-second, two-session DNS query confirmed that the Sessions
endpoint returns separate answer field arrays. One result had two names and one
IP, so joining them by index would invent evidence. The exact session's JSON
detail returned the record owner, A address, and TTL in one structured answer.
This verifies the response shape for the observed session. It does not verify
the connector account or authorize expanding its access. Keep hostname
collection as a separate, versioned design with explicit source retention.

Local VM 301 connector and recovery rehearsal started (2026-11-20). The Arkime
Viewer already has a dedicated `nct-reader`, and the previously trusted Range
Arkime CA verified the same Viewer endpoint from Linux. The protected password
location and successful manual intake on 301 are separate checks. Stage the
two UI corrections with explicit admission for the exact installed R9
application, host helper and original pinned console. Rehearse the existing
helper transaction and interruption rollback in isolated Linux using the
package-declared baseline. Preserve connector settings, read-only secret
mount, saved evidence, existing accounts and the original operation receipt.
Local deployment remains open until the rehearsal and independent gate clear.

Isolated R9 recovery rehearsal passed on the exact staged `ba9e1a5` package.
The old source in the disposable Linux environment matched the installed
VM 301 app, host helper and pinned console measurements. The interruption
test restored the original helper and console. The successful transaction
preserved the existing application and operation receipt, applied the GUI
update, then restored the original R9 application and verified its login,
saved evidence and protected Arkime configuration. Later sample evidence
remained separately preserved. The initial fixture needed the installed
helper's exact line endings, the source retirement guard, and the original
R9 restore expectation. The passing repeat used real Docker and a controlled
helper process for systemd. Independent review cleared only this rehearsal.
VM 301 local Proxmox acceptance completed (2026-11-20). The dedicated API-only
reader and verified CA supported one manual 10-minute Range DNS pull. NCT
retained 104 sessions and 42,960 exact bytes. After installing `ba9e1a5`, the
same saved response matched the protected before-update receipt and the
definition was still paused. The exact recovery console and helper passed
live preflight. A guarded host Apply used the existing validated plan after
the browser did not submit Apply. The recovery console displayed backup and
evaluation steps, verified the existing account, and returned to NCT after
the final restart. Backup and retained-evidence checks passed with no
remaining pause or unfinished work. The analyst browser downloaded the
59,429-byte original Blue Net XML with its prior SHA-256. Both SearchSploit
indexes were available. Mouse and keyboard selected distinct live Map
connections with a visible line highlight and no box. Saved source links,
expandable unknown path detail and Port speeds were verified. Independent
review cleared local acceptance with the host Apply route documented.

Compact Map connection details verified on local Proxmox (2026-11-20). Selecting
a connection uses the shared summary above the minimized Map and lists both
endpoints with their reported interfaces and speeds. Missing or unresolved
values stay unknown. Open full details expands the path and saved evidence.
Opening a host group preserves the selection until a host is selected. Escape
clears that selection. The Map guide points to the shared details action.
The isolated Linux browser passed six layouts covering both themes, widths of
900, 1024 and 1440 pixels, and open and closed guide states. The novice and
backend passes verified the shared layout and read-only selection. The Linux
regression suite passed 2,920 tests with 25 skips before the final rendering
simplification. The final snapshot passed 118 relevant Python tests with one
skip and the Map runtime test. An isolated VM 301 fixture used the accepted
`ba9e1a5` image and verified source hashes for all three changed application
files. Kali Blue Chromium passed at 1440 pixels in Graphite SOC and 900 pixels
in Sage Operations, including keyboard selection, the expanded path and a saved
evidence download. The fixture stopped after the test. The installed NCT
process kept its original start time during the fixture check.

VM 301 deployment completed (2026-11-20). The exact `9ed4a84` update package
passed all six isolated browser layouts. The installed Linux recovery helper
validated source `ba9e1a5`, restored and compared a separate backup copy,
verified retained evidence and the existing account, and completed the final
restart with readiness healthy and the collection pause released. Live Chrome
showed the selected firewall-to-DMZ connection across the top of the minimized
Map. Open full details showed the saved evidence links and expandable path.
Minimizing again restored the selected connection summary. Private staging had
reached its four-upload cap. One older completed upload was moved to private
archive storage with its receipt and backup retained. The new package occupies
the freed slot, so the next upload will need another staging slot.

Recovery upload staging maintenance verified (2026-11-20). The independent
console offers **Archive completed updates** in Upload and validate. A new
upload at the staging limit archives just enough older completed upload files,
oldest first, to admit the package. Both paths use the same protected receipts
and private archive. The current operation, failed or unproven uploads, backups,
receipts and rollback material stay in place. Disk-space shortages are reported
separately. Linux passed 2,924 tests with 25 skips and the browser runtime
checks passed. Primary and novice Chromium checks passed at 1440 and 900
pixels with Graphite and Sage. The backend pass confirmed the exclusive lock,
oldest-first order and preserved files. In a disposable VM 301 fixture, Kali
Blue Chromium verified both real console-to-helper actions using exact candidate
source hashes and synthetic packages, with byte-identical backups, receipts and
evidence. The running VM 301 recovery installation awaits a separate upgrade.

Manual deletion of archived recovery uploads verified (2026-11-20).
**Delete archived uploads** reports file count and size before explicit
confirmation. Cancel is the default. The host refuses an outdated review
or a running recovery operation. Only eligible archived installer files
are removed. Backups, receipts, active staging and the current operation
remain intact. The **Staging cleanup guide** explains archiving, confirming,
and cancelling. The full Linux suite passed 2,927 tests with 25 skips.
Primary and novice browser checks passed in Graphite and Sage at 1440
and 900 pixels, and the backend and independent code reviews cleared.
Kali Blue Chromium on local Proxmox verified the exact-source disposable
console, including cancellation without deletion, permanent deletion and
byte-identical backup, receipt and evidence preservation. The installed
VM 301 recovery console still requires a separate upgrade.

Recovery staging controls deployment started (2026-11-20). VM 301 is on the
exact `9ed4a84` application and `ba9e1a5` recovery console/helper baseline.
Qualify this mixed stack before live installation. Preserve the previous
completed helper upgrade's journal, stopped console and rollback files while
installing the new helper and console. Rehearse interruption and recovery
against that stack. Keep the running application, pending uploads, archived
uploads, backup files, operation receipts and Arkime configuration intact.

Recovery staging controls deployed on local Proxmox VM 301. Exact candidate
`cb8c24f` passed the isolated Docker interruption and rollback rehearsal plus
the HTTPS application update and restore. The fixture simulated the earlier
journal and helper service. Live preflight verified the actual completed
journal, previous console, protected backups and pinned images. The real host
service and the new console passed readiness. NCT stayed on `9ed4a84` with the
same running process. Staged and archived uploads and update receipts matched
their prior hashes. The signed-in operator opened the console from NCT,
reviewed one archived upload at 47 MiB and cancelled the deletion review.

The GUI and tutorial coverage review found three existing interactive tracks
for Mission Environment setup, authorized Nmap scans and device collection.
Eight additional tracks now cover Nmap XML import, saved device configuration
upload, hostname reconciliation, Arkime Sessions import, Evidence Library,
Map connection tracing, Arkime DNS answers, and the recovery handoff. Continue
with scan schedules, configured Arkime pulls, evidence retirement, comparison,
Hunt, Reach and other maintenance flows. Track tutorial coverage separately
from the contextual Operator Guide and the availability of the GUI action.
One-time recovery and Arkime connector provisioning still use their host-side
administrator runbooks.

Arkime DNS observation intake verified in development and the local Proxmox
Range (2026-11-20). Hostname Evidence accepts an explicit Network Scope and
one saved Arkime session detail JSON. It reads name, IPv4 address and TTL from
the same IN/A answer. The table reports the sensor and session start and links
to the exact original JSON through Evidence Library. These observations stay
outside approved hostname selection. Flattened Sessions lists, CNAME aliases
and IPv6 answers do not supply IPv4 names. Automatic DNS detail fetching is
separate future work. The disposable Proxmox fixture ran the verified changed
modules beside the installed NCT, imported an actual saved Arkime 6.3.1
session, verified its same-answer name and address, downloaded the identical
source, and found no observation under a different scope. The installed app
kept its original running process. No application deployment performed.

Linux stability passed 2,935 tests with 25 skips and the existing dependency
deprecation warning. The focused hostname and library regression suite and
tutorial runtime passed again after the evidence-maintenance guard and scope
link corrections. The browser completed the eight tracks at widths of 900
and 1,440 pixels. Final DNS layout checks kept the source, TTL and sensor
visible at 900 and 1,024 pixels in Graphite and Sage.
Independent review cleared this bounded manual import and tutorial batch with
the documented limits on automatic intake and application deployment.

Current Network false verification block correction completed (2026-11-06): Range
Host Inventory reported that retained evidence could not be verified even though the
saved Nmap evidence was intact. Read-only inspection identified one cancelled
interactive device collection with no promoted evidence; the shared source-revision
builder incorrectly classified that terminal cancellation as a changing input and
withheld the stable revision. The shared Current Network/Map eligibility contract now
filters queued, running, cancelled and interrupted device attempts before selection
or retained-file fingerprinting, so those attempts remain in
collection history but neither hide the last verified network model nor create a
provisional current-device node. Preserve fail-closed behavior for unreadable,
changed or mismatched eligible retained evidence. Regression coverage includes
status transitions during a build, 300 newer unfinished attempts, Map node
selection and the existing unreadable-evidence guard. The focused cache, Map and UI
contracts passed; the full network-inventory/cache set passed 61 tests. Independent
review returned **CLEAR**. A minimal, backed-up live-container patch restored the
demo Range Host Inventory to 50 systems after restart and browser refresh. That
hotpatch is a temporary demo recovery which survives a container restart but will be
replaced by the next image deployment; the durable tested correction is retained on
this branch for the next package.

Scheduled multi-network naming defect corrected in development (2026-11-06): the
scheduled-scan workspace was previewing names from the immediate-scan name field while
the saved schedule used a different field, allowing a stale prior name to appear for
every selected network. Scheduled multi-network creation now treats the Schedule name
as the one template, requires the literal `$subnet`, previews the expanded Saved
Network name for every numbered row, and saves one schedule definition per selected
network. The entire ordered set is validated and written atomically with frozen scope,
profile and network context; a stale selection rejects the whole set, and a safe retry
returns the original receipt rather than creating duplicate schedules. The browser
locks and retains the exact payload and request token before submission, ignores a
second click, and restores an unresolved attempt after navigation or reload. A lost or
ambiguous response can therefore be retried byte-for-byte; only a validated receipt or
definite pre-admission rejection releases the saved attempt. Focused tests cover
different network names, retained order and context, idempotent replay, all-or-nothing
rejection, double-clicks and lost-response retry. The complete supported Linux suite,
novice-browser gate and independent review passed, and the correction was included in
R26 (`7be1299`). R26 is installed on both clean Range controllers. Controller-specific
confirmation of generated schedule names remains part of final operator acceptance
before this behavior is described as fully Range-accepted.

Scan-profile deletion confirmation defect corrected in development (2026-11-06): the
confirmation dialog was nested inside the hidden Scan History page section. The server
created the challenge immediately, but the browser could not display it until later
navigation revealed that section. The dialog now lives in the shared page layer and
the originating page shows progress immediately. Each request is bound to the exact
profile, originating task and request revision; leaving the page or starting another
request cancels the pending browser action, so a late response cannot surface a stale
destructive prompt. Existing server-side expiry, exact confirmation and schedule-
dependency checks remain authoritative. Focused contracts cover shared placement,
immediate state and navigation cancellation. The complete supported Linux suite,
novice-browser gate and independent review passed, and the correction was included in
R26. R26 is installed on both clean Range controllers. Controller-specific confirmation
that the prompt appears immediately and cancels safely on navigation remains part of
final operator acceptance before this behavior is described as fully Range-accepted.

Device-role selection visibility correction started (2026-11-06): hands-on review of
the locally qualified R11 candidate found that the browser's native multi-select did
not make selected Router, Firewall and Switch roles visually distinct enough. Preserve
the sealed R11 artifacts as evidence but do not distribute them. Add a theme-aware
selected state plus a persistent plain-language summary beside the control, verify
single and combined role selection with keyboard and mouse interaction, update the
guided tutorial to highlight and explain the whole selection area, and repeat the
applicable package, novice-operator and independent-review gates in a new candidate.
The first novice narrow-screen check correctly halted release because the tutorial
badge overlapped Vendor and its panel covered part of the role explanation. Include
the explanation in the highlighted area, place the badge beside a target whenever
screen space permits, and repeat the same narrow-screen check before qualification.
The repeat check found that a full-width target at 950 by 760 pixels still left no
safe side position, so the redundant floating badge is now hidden in that case while
the outline and tutorial panel continue to identify the field. Tutorial scrolling now
also keeps the highlighted control below the fixed header. Final exact-package browser
review then found that adding Firewall to Router could expand the selected-role summary
after the initial highlight and move the role area under the tutorial panel. Preserve
the sealed R12 artifacts as qualification evidence but do not distribute them. The role
summary now tells the tutorial whenever its layout changes, and window resizing uses
the same visibility correction. The tutorial immediately restores safe header and panel
clearance without requiring Retry. Eighty-nine focused UI checks pass, and browser
validation at 950 by 760 pixels now confirms both Router alone and Router plus Firewall
remain highlighted, plainly listed and clear of the tutorial panel. Repeat the complete
suite, package rehearsals, novice review and independent release gate in R13 before
calling the candidate Range-ready for transfer. A novice resize check at 1080 by 810
pixels found that the Vendor field can move behind the fixed header while the role
selector itself remains clear. The user explicitly deferred that presentation-only
refinement on 2026-11-06 so it does not delay the working Range build; retain it as a
known usability item for the next visual pass. R13 is being qualified for the user's
requested clean Range installation: remove only the prior NCT deployment at install
time, retain no old NCT evidence or settings, and do not treat migration or upgrade as
part of that target acceptance. The first exact-package rehearsal also found that its
disposable race-condition fixture still watched Docker's older short `inspect` command
while the helper now uses the explicit `container inspect` form. Update the fixture to
recognize both equivalent commands, then rebuild and repeat qualification so this
test-only drift cannot hide the intended late-container refusal check. The same
qualification pass found that the retained-source fixture passed Docker's newline-
terminated create result back as an identifier; normalize the fixture result before
inspection so the exact package can complete its existing-source compatibility proof.

Range package transfer hardening completed in development (2026-11-05): the standard
48 MiB transfer-set builder now gives each sealed package a visible checksum-derived
transfer identity, rereads every persisted piece and proves byte-exact local
reconstruction before reporting success. The generated controller joiner shows four
plain progress stages, requires the exact regular-file piece set, refuses missing,
corrupt, linked, extra or mixed-release pieces, preserves a conflicting completed ZIP
and safely verifies an already-correct reconstruction on repeat. Its generated readme
names the exact files to upload, states that all pieces belong together in one new
controller folder, and distinguishes joining from extraction and installation. A
separate maintainer guide records the same single supported workflow. One hundred
seventeen transfer, full-package and Range-operator regression checks pass. This
improves the next package handoff only; it does not create, seal, deploy or qualify a
new package, change a Range, or make the current branch Range-ready. Independent review
initially halted the joiner for three race and mixed-set gaps; after exact regressions
and corrections it independently reproduced the 117-check Docker gate and returned
CLEAR. The primary agent may integrate and commit this bounded process slice.

Range transfer file-selection cleanup implemented in development (2026-11-05):
the generated `-Transfer-Parts` folder now has one unambiguous operator rule:
upload every file in that folder. `TRANSFER-CHECKSUMS.json` is no longer described
as a local-only exception; the controller joiner binds the exact generated identity
record and operator readme by SHA-256 and refuses missing, linked, changed or
contradictory copies before combining any bytes.
This removes the prior choice about which small files belong on the controller while
preserving the 48 MiB pieces, sealed ZIP and non-installing join behavior. Twenty
focused transfer checks pass, including missing, linked, wrong-transfer and
contradictory identity records plus missing, linked and changed readmes.
Independent review initially halted the substring-based identity check; after the
controller record and readme were bound byte-for-byte, it independently reproduced
all 20 focused checks and returned CLEAR for this bounded transfer cleanup. During the
combined gate, six schema-9 historical migration cases exposed that in-progress Arkime
retirement test setup was creating the ledger at the wrong schema stage. The primary
agent removed that cross-version initialization, kept production fail-closed and made
isolated fixtures create the ledger explicitly. All six cases now pass and the complete
transfer, full-package and Range-operator gate passes 124 checks. This refinement is
development-only: no package was created or qualified, no Range was changed and the
later complete application/operator release gate is still required.

Cross-evidence retirement contract added to the stabilization gate (2026-11-05):
Nmap scans, device-configuration collections, Arkime captures and imported evidence
must use one understandable lifecycle. An operator must be able to retire incorrect
evidence from active use even after Network Scope assignment. Retirement must remove
that source from ordinary selectors and all future Inventory, Analyze, Hunt, Reach,
Map, comparison and derived-result calculations, while retaining only the minimum
immutable audit receipt needed to explain who retired it, when and why. The review
must show impact before confirmation, refuse active in-progress work, invalidate
dependent caches atomically, survive restart and never leave stale derived results.
Physical byte deletion and audit-receipt retention must be described separately.
Apply the same browser, backend, restart and regression checks to every evidence type;
a scoped source must not become an unexplained undeletable record.

Cross-evidence retirement storage foundation completed (2026-11-05): schema version 9
adds one append-only, encounter-specific retirement ledger for the future common Nmap,
device-configuration, Arkime and hostname-evidence lifecycle. Source-owned adapters must
derive exact namespaced identities while the retirement write lock is held; content
hashes and bare identifiers cannot retire evidence. The same transaction refuses active
work and records the decision, exact dependency guards prevent later publication from a
retired source, and the branch-safe cache token binds lineage, revision and event digest
so an older restored backup cannot silently collide with another history branch. The
version 8 to 9 migration is exact, resumable and fail-closed, and fresh version 9 data
receives the same protected storage. Independent architecture review cleared this
bounded foundation before implementation. Focused qualification passed 85 checks and
the complete Docker application suite passed 2,524 checks with 25 skipped. That focused
gate includes interrupted mid-schema creation and direct replacement, mismatch and
post-event identity-extension attempts; initialization rolls back completely and sealed
identity indexes refuse those mutations. The independent reviewer reproduced sealed-
event replacement and cross-event identity takeover against the final staged source;
all 11 retirement checks passed independently. QUALITY GATE: CLEAR.

This is storage foundation only: no operator page uses the ledger yet, no current delete
behavior changed and no evidence bytes are physically removed. Before controls become
available, the next integration gate must inventory every source family and ordinary or
derived consumer, add real source adapters, apply one active-evidence selector to every
Inventory, Analyze, Hunt, Reach, Map, comparison, export and background path, invalidate
dependent calculations atomically, and prove restart and restore reconciliation. An
older backup must hold affected projections until the retirement lineage is audited.
Preserve the existing device destructive-delete behavior until it is migrated explicitly;
do not silently redefine physical cleanup as retirement.

Cross-evidence retirement integration started (2026-11-05): the active source inventory
is Nmap scan runs, manual Nmap import observations, device-configuration collections,
Arkime Sessions imports (including connector pulls), Arkime Summary imports and retained
hostname-evidence uploads. A capture stored alongside one of those encounters follows its
parent decision; it is not independently hidden while the parent remains active. Legacy
Nmap rows that do not yet have an encounter identity must first be registered by the
existing backfill and may never be retired by content hash. The integration is not
complete until explicit opens and newest-source selection, Evidence Library, Current
Network, Network Devices, Changes Over Time, Hunt, Reach, Map, exports, saved-result reuse
and background publication all use the same active-source decision. Scan and collection
history retain a visible retired audit entry. Physical cleanup remains a separate action.
Architecture review of the source adapters, atomic dependent-result invalidation and
restore reconciliation is required before operator controls are enabled.

Architecture review halted the first integration design (2026-11-05): a cache token
stored only inside the same backup as the database cannot detect that the backup is
older, and canonical derived results may be referenced by immutable Arkime history,
saved work or provenance. Revised work must maintain a protected retirement high-water
receipt outside the mission-data backup. A database head ahead of that receipt may
advance it only after proving the recorded receipt is an ancestor in the immutable event
chain; a receipt ahead of the database, a lineage mismatch or a missing receipt after
retirement must hold projections until an auditable reconciliation. Canonical derived
results remain retained. Reuse eligibility is decided against the selected exact active
observation/dependency, so retiring one encounter never suppresses an active sibling
that shares identical bytes. Only disposable caches may be removed. A route-by-route
matrix must cover direct SQL and persisted readers—including scan preparation, Evidence
Library, Arkime coverage/analytics/history, device summaries, Nmap base analysis,
Searchsploit, ingestion, derived-result status and exposure reports—rather than assuming
shared loaders cover every surface. Analyst host identities, OS overrides and other
annotations are decisions about evidence and are not upload encounters to retire.

Cross-evidence retirement guard Gate A completed (2026-11-05): an independently
stored, host-provisioned authority now binds exactly once to the retirement lineage,
mirrors sealed event receipts and advances a monotonic high-water receipt only after
proving ancestry. Missing, older, divergent, corrupt, insecure or substituted guard
state fails closed. A restore can place the authority into a persistent hold before
mission data is replaced. Focused validation covers interrupted writes on both sides of
the receipt update, older empty-ledger restores, lost receipts, divergent same-revision
heads, competing advances, tampered or missing mirrored events, unsafe permissions and
symlink substitution. The independent reviewer returned CLEAR. This is foundation-only:
startup/restore-script enforcement, source adapters, active-source filtering and analyst
controls remain in progress and no Range package includes this capability yet.

Cross-evidence retirement source-adapter Gate B completed (2026-11-05): exact
encounter resolvers now cover completed automated Nmap runs, individual manual Nmap
observations, active device collections and uploads, Arkime Sessions imports, Arkime
Summary imports and retained hostname uploads. A device or scan decision snapshots its
registered child observations with stable observation-derived identities, including
captures, while same-content sibling encounters remain independent. Active scan work,
preparing or previously physically deleted device collections, unregistered legacy Nmap
runs, noncanonical hostname identities and linked, nonregular, oversized or malformed
hostname manifests are refused. Scoped manual uploads and collected multi-file device
evidence are covered by focused fixtures. The independent reviewer returned CLEAR.
These adapters are not yet reachable through analyst controls; route filtering,
startup/restore enforcement and compatibility migration remain in progress.

Cross-evidence retirement active-source Gate C started (2026-11-05): the first
bounded integration slice now applies the common active-encounter decision to manual
and automated Nmap base analysis, prepared saved-scan selection and reopening,
automatic admission and restart recovery, manual and automated scope processing,
operator-requested queueing, failed-work retry and atomic result or assessment
publication. A retirement that races parsing, scope processing or queued execution
cannot publish or reuse that encounter, while an active sibling with the same exact
bytes may still reuse the canonical calculation. Retired saved scans disappear from
ordinary prepared-source selectors, automatic restart recovery cannot recreate their
work, and retained history remains available for the later audit presentation. One
hundred fifty-four focused Nmap calculation, queue, scope, topology, admission and
saved-analysis checks pass, including concurrent retirement, same-content siblings,
restart recovery and failed retry; another 33 forced-restart and database-recovery
checks pass. The independent reviewer reproduced five exact retirement regressions and
returned CLEAR. The remaining device, Arkime, hostname, Searchsploit, Inventory, Hunt,
Reach, Map, comparison, export and cache surfaces remain in progress.

Cross-evidence retirement active-source Gate C device slice completed in development
(2026-11-05): manual uploads and completed device collections now require an active
exact encounter before summary admission, direct saved-result reuse, worker execution,
interface-address normalization, VLAN normalization, retry or atomic publication.
Retirement before admission records the pending work as blocked; retirement after
queueing or during calculation fails the attempt without publishing a summary,
interface assessment or VLAN assessment. A failed or interrupted job cannot be retried
after its source is retired, while a separate active encounter with identical bytes
continues to reuse the canonical calculation independently. Isolated database fixtures
now initialize the retirement ledger exactly as application startup does rather than
weakening the production fail-closed contract. All 115 focused device-summary,
collection-authority, pipeline, interface, VLAN, direct-analysis and cache checks pass,
including eight explicit retirement race, retry and sibling regressions. The independent
reviewer reproduced six focused cases and returned CLEAR. The remaining Arkime,
hostname, Searchsploit, Inventory, Hunt, Reach, Map, comparison, export and cache surfaces
are still in progress; no operator retirement control or Range package is ready.

Cross-evidence retirement active-source Gate C Arkime slice completed in development
(2026-11-05): ordinary Arkime Sessions and Summary import lists, detail and verified
raw-source access, retained-window coverage, exact-source traffic analytics, Hunt
context and saved-service utilization now require an active exact import encounter.
Automatic communication-history calculation excludes retired imports, rechecks the
same active source set inside the publication transaction and refuses a source retired
between calculation and publication. Existing saved history that depends on a retired
source is no longer reusable or exposed through ordinary history, exclusion or path-
evidence views. The immutable Arkime import, connector pull, history generation and
retirement receipts remain stored for the later audit presentation; retirement does
not delete source bytes or rewrite history. A separate active import with identical
bytes remains independently usable. All 129 focused Arkime import, summary, analytics,
coverage and history checks pass, including same-content siblings, coverage removal,
direct-open refusal, derived-view refusal, saved-history hiding and the publication
race. The built-in How NCT Works guide now states the implemented boundary. Independent
review initially halted three ordinary-history and fail-closed gaps. After correction,
the reviewer independently reproduced the retirement-focused cases and returned CLEAR.
The complete application regression suite passes 2,605 tests with 25 intentionally
skipped checks. Hostname, Searchsploit, remaining cross-workspace selectors, operator
controls and restore/startup enforcement are still in progress; no Range package is
ready.

Cross-evidence retirement active-source Gate C hostname-upload slice completed in
development (2026-11-05): ordinary retained DHCP/DNS hostname candidates and direct
source or accountability downloads now require the exact upload encounter to remain
active. Retiring one upload leaves an identical sibling usable, preserves an existing
analyst-approved hostname decision, and retains the source bytes, manifest,
accountability capture and retirement receipt. The canonical upload-directory identity
must exactly match the manifest, preventing a changed manifest from impersonating an
active sibling. Listing and download paths share one fail-closed authority check for
both the lineage and event ledger. Fifty-two focused hostname and retirement checks
pass; the complete application suite passes 2,612 tests with 25 intentionally skipped
checks. Independent review initially halted manifest-identity substitution and partial-
ledger gaps, then independently passed the corrected cases and returned CLEAR. Operator
controls, Searchsploit and the remaining cross-workspace consumers stay in progress; no
Range package is ready.

Cross-evidence retirement active-source Gate C Searchsploit slice completed in
development (2026-11-05): saved offline candidate generation now rechecks the exact Nmap
encounter inside the final write transaction, so retirement racing calculation blocks
both a new result and a new link. Ordinary merged candidate views read retirement
authority, eligible scan encounters, processing states, verified links and retained
payloads from one database snapshot. Retired scans contribute neither candidates nor
misleading unassessed-source counts; an active same-content sibling keeps its own
verified result link. Missing retirement authority fails closed. Exploit-DB dataset
installation and version selection remain separate reference-data maintenance rather
than mission-evidence retirement. One pre-existing device-authority test race exposed by
the full gate was corrected without changing runtime behavior: the test now waits while
its application worker is still running and retains a bounded failure timeout. The two
worker-lifecycle cases passed independently, the exact formerly flaky workflow passed
10 consecutive repetitions, 135 focused Searchsploit/derived-result/guide/authority
checks passed, and the complete suite passed with 2,615 passed, 25 intentionally skipped
and one dependency deprecation warning. The independent reviewer reproduced eight
retirement regressions, independently verified the worker test correction and returned
CLEAR for both. Operator controls and broader Inventory, Analyze, Hunt, Reach, Map,
export, cache, restart and restore integration remain in progress; no Range package is
ready.

Cross-evidence retirement active-source Gate C Evidence Library slice completed
(2026-11-05): the ordinary combined catalog now excludes retired automated Nmap runs,
exact manual Nmap import observations and device collections before filters, counts and
paging. The catalog reads one retirement-consistent snapshot, fails closed when its
retirement or import-observation authority is incomplete, keeps active same-content
siblings independent and rechecks a device encounter before presenting its actions.
Fully retired registered imports cannot reappear through the legacy-content fallback;
true legacy content-only imports remain visible but ineligible for retirement until
backfill gives them an exact encounter identity. The Evidence Library page, contextual
Operator Guide and built-in README explain that retirement removes an encounter from
ordinary work while preserving its append-only audit record. The focused catalog/API/
UI/contract gate passed 130 tests with one skipped, the isolated container started
successfully, and the rendered page and Operator Guide were visually checked. The
full repository gate then passed 2,621 tests with 25 expected skips and no failures.
The Independent Reviewer returned CLEAR after its own 41-test verification.
Content-hash import history, raw-source and export endpoints remain an explicit
follow-on shared-content gateway and are not claimed by this bounded slice.

Cross-evidence retirement active-source Gate C shared Nmap import gateway completed
(2026-11-05): legacy content-hash history, detail, comparison, raw XML and CSV export
routes now remain available only while at least one registered same-content upload is
active, use the current active upload's filename, time and analyst rather than retired
encounter context, and disappear when every registered encounter is retired. Their
final download publication check reselects that active metadata, including when the
newest upload is retired during raw-path resolution or CSV preparation and an older
identical upload remains active. True legacy content with no encounter identity remains
readable until backfill. Missing retirement or artifact-observation authority fails
closed. The built-in README and contextual Operator Guide explain the boundary.

**Documented deviation:** these existing SHA-keyed routes remain shared-content
compatibility views; they cannot identify one exact upload. Evidence Library remains
the exact-encounter view for analyst and scope context. Exact encounter download and
the remaining Inventory, Analyze, Hunt, Reach, Map, cache, restart and restore readers
remain separate follow-on retirement gates and are not claimed here. Focused and broad
verification passed (25 passed, 1 skipped; then 192 passed, 1 skipped), and the complete
application suite passed (2,632 passed, 25 skipped). The Independent Reviewer returned
CLEAR — DOCUMENTED DEVIATION after independently passing all 10 gateway tests.

Cross-evidence retirement active-source Gate C Map-topology slice started
(2026-11-05): apply the same active-source selection to the topology build and its cache
snapshot for automated Nmap, shared manual-import content and device collections. The
selector must filter before source limits, use active upload metadata while preserving
true legacy imports, bind device manifests to their canonical run-directory identity,
include retirement lineage in the cache identity, fail closed when authority is
incomplete, and recheck retirement before returning either cached or uncached topology.
Current Network and Hunt remain a separate combined gate because they independently
select multipart scan groups; Map stored-file listing also remains separate. The
Independent Reviewer returned CLEAR on this bounded architecture.

Cross-evidence retirement active-source Gate C Map-topology slice completed
(2026-11-05): Map topology now filters retired automated Nmap runs, shared manual
imports and device collections before bounded source limits. Shared imports use the
newest active encounter metadata, retain true legacy content until backfill, and
disappear only when all registered identical encounters are retired. Device manifests
must match their canonical retained run directory; mismatches are excluded with a
visible warning while valid topology remains available. Retirement lineage and both
retirement/import-observation authorities are checked before cacheable and uncached
builds, then rechecked before returning either new or previously cached topology. A
source retired during calculation is discarded and rebuilt; lost authority withholds
the result. Focused verification passed (40 passed, 1 skipped), the broader Map and UI
slice passed (137 passed, 1 skipped), the complete application suite passed (2,643
passed, 25 skipped), and the Independent Reviewer returned CLEAR after independently
passing nine focused cases. This claim covers Map topology only; Current Network, Hunt
and Map stored-file listing remain explicit follow-on gates.

Cross-evidence retirement active-source Gate C Current Network and Hunt slice started
(2026-11-05): move automated-scan retirement ahead of the 5,000-row current-evidence
limit and multipart grouping so a retired run cannot remain the newest source or leave
an incomplete group looking current. Direct Hunt opens must refuse any group containing
a retired run, cached network-wide results must remain bound to the retirement lineage,
and current device selection must skip a retired newest collection and fall back to the
newest complete active collection for that device. Current Network and Hunt may continue
to use retirement-filtered Map topology for manual-import and configuration correlation;
this gate does not claim Map's separate stored-file inventory or the later operator
retirement controls.

Cross-evidence retirement active-source Gate C Current Network and Hunt slice completed
(2026-11-05): Current Network now reads scan selection, manual-import topology, device
selection and retirement authority from one consistent snapshot, filters retired scan
runs before its row limit and multipart grouping, and binds reusable results to the
retirement lineage. A changed or unavailable authority withholds the result rather than
serving a tokenless or stale view. Current device selection skips a retired newest
collection and falls back to the newest complete active collection for that device.
Direct and network-wide Hunt recheck their complete selected source set before and after
cross-source correlation, saved-candidate enrichment and response publication, so a
retirement racing any of those stages cannot leak a mixed result. Passive Arkime Hunt
returns controlled unavailable or retired-source responses instead of an internal error.
The Hunt table now uses its real Port and Service columns for every host and explicitly
associates continuation cells with the correct host and column for assistive technology.
The Operator Guide explains same-content siblings in plain language. Focused Python
verification passed 224 checks, the Hunt browser-script regression passed with two
multi-service hosts, the complete host-capable application suite passed 2,655 checks
with 25 skipped, live browser review passed with the Guide open and closed, the novice
operator returned PASS, and the Independent Reviewer returned CLEAR. This gate still
does not enable operator retirement controls or claim Map's separate stored-file list;
those remain explicit follow-on work before the cross-evidence lifecycle is complete.

Cross-evidence retirement completion deferred by operator direction (2026-11-05):
operator-facing retirement controls and Map's separate stored-file filtering are moved
behind the immediate stability and Range-readiness work. All retirement safeguards that
are already integrated remain active and must not be removed or bypassed. This is a
sequencing decision, not a claim that retirement is complete: the package, guides and
acceptance records must continue to identify the two deferred paths and any other
unqualified retirement consumer. The Independent Reviewer returned
CLEAR — DOCUMENTED DEVIATION for this boundary.

Post-retirement-deferral Range-readiness qualification started (2026-11-05): qualify
exact committed source `0a497e3` and any release-only follow-up commit without changing
`main` or a Range. Build immutable application and independent recovery-console images,
stage and seal one exact offline package, qualify a new empty-host installation and the
observed retained-data upgrade source, prove cold backup and restore with accounts and
evidence preserved, exercise the core Mission Environment → Nmap → device evidence →
Analyze → Hunt → Reach → Map journey plus refusal, cancellation and recovery paths, and
produce the standard verified transfer set with pieces no larger than 48 MiB. Local
qualification remains distinct from controller transfer and actual Range acceptance.

Stability-release source gate completed (2026-11-05): the offline package now records
the two deferred retirement paths in its machine-readable release record, sets
`retirement_complete` to false, and gives the same boundary in the fresh-install guide.
The existing integrated retirement protections remain unchanged. Package, transfer and
operator-instruction checks passed 125 tests. A clean single-path complete application
run passed 2,656 tests with 25 expected skips and one existing dependency deprecation
warning. The independent reviewer remains CLEAR — DOCUMENTED DEVIATION for proceeding
to exact image/package qualification. No Range, sealed package or `main` change is
claimed by this source gate.
Cross-evidence retirement completion started in an isolated development branch
(2026-11-05): add one common preview-and-confirm operator workflow for every supported
exact evidence encounter, require a recorded reason and signed-in actor, show the
ordinary-work impact before confirmation, refuse in-progress sources and retain the
immutable audit receipt without deleting source bytes. Extend Evidence Library as the
common lifecycle surface for Nmap scans and imports, device collections, Arkime Sessions
and Summary imports, and retained hostname uploads while leaving source-specific analysis
in its existing workspace. Complete Map's separate stored-file gate by filtering retired
scan and device encounters and withholding shared Nmap content only when every registered
same-content encounter is retired; true legacy imports remain visible until backfill.
The implementation remains isolated from the Range-readiness package and may be included
only after focused, full-suite, browser, novice and independent-review clearance.

Cross-evidence retirement completion safety prerequisites implemented for independent
review (2026-11-06): operator controls remain source-latched unavailable while the
protected lifecycle is qualified. Production startup now requires a separately mounted,
host-retained retirement authority and rechecks its exact protected revision on every
ordinary request instead of trusting startup memory. Upgrade and restore prepare that
independent authority without opening or changing the live database before a verified
cold backup exists. Candidate startup performs the exact versioned database migration,
and rollback reconciliation supports both protected version-9 backups and exact older
backups after migration. A restored older runtime is kept stopped, including after a
host restart, until it proves support for the exact protected bind source, bind type,
read/write mode and authority identity. A retirement that commits but cannot advance
the independent authority returns an explicit committed-but-held result and leaves
ordinary evidence views withheld for reconciliation rather than reporting an ambiguous
failure.

The confirmation design is bound to one signed-in actor, exact source family and
encounter, protected revision, immutable identity digest and the exact previewed impact;
confirmation revalidates all of those values while holding the final write transaction.
Authentication-disabled operation cannot expose retirement controls. The immutable
audit remains a bounded metadata receipt with no source bytes or ordinary analysis,
selection or download shortcut. Ordinary scan and device history/detail paths, raw
downloads, Evidence Library, ingestion and workers, derived analysis, Current Network,
Changes Over Time, Hunt, Reach, Map topology, Map's separate stored-file list, exports,
caches and saved exposure reports now apply the same fail-closed retirement authority.
Map keeps shared Nmap content visible while any registered same-content encounter is
active. Saved exposure reports use the existing sealed schema and carry a conservative
authority token inside their report envelope; publication is atomic and a later
retirement withholds the saved view, including topology inputs that cannot be reduced to
one source encounter. Route-level race tests cover Reach and Changes Over Time as well
as direct source history and downloads.

This is a review candidate, not a completion or deployment claim. The operator control
script remains deliberately unlinked and the compile-time availability latch remains
off until the focused suite, full suite, isolated browser review and Independent Reviewer
all clear the protected startup/upgrade/restore behavior and the complete ordinary-route
matrix. No Range package includes this work yet.

Independent-review corrections applied to the isolated candidate (2026-11-06): the
ordinary-route coverage declaration is now maintained explicitly rather than copied from
the obligation list. The ordinary ingestion-status view excludes retired Nmap imports,
automated scans and device collections, with direct route checks for all three source
families. Calculation-contract status is explicitly bounded as administrator-only audit
metadata: it contains no saved result body, source link, analysis action, selection or
download, and is not claimed as an ordinary projection. Restore reconciliation now writes
an operation-bound durable receipt before removing its hold, records the verified restore
stage in the host journal and safely resumes the same operation after an interruption
between reconciliation and application start. The older pre-guard runtime intentionally
remains stopped after a protected restore; retained-data recovery into a compatible
runtime is a separate acceptance obligation and is not being misreported as qualified by
this candidate. Operator controls remain unavailable pending renewed independent review.

First-upgrade recovery correction applied after renewed review (2026-11-06): creating
a stopped replacement container is now recorded separately from starting code that may
write retained data. A create-time refusal restarts the unchanged version-8 source and
leaves the newly provisioned retirement authority safely unbound. If candidate start was
attempted but failed before its first authority binding, restoration uses only the exact
verified backup operation to migrate the restored empty ledger, records an operation-bound
one-time binding intent and completes both protected root receipts idempotently. An
interruption between those receipt writes resumes the same operation; another operation,
a partial binding without the intent, any protected event or any non-empty/inexact version-9
ledger is refused. The incompatible older runtime still stays stopped after this migrated
restore, while the recovered data and independent authority remain ready for the separately
qualified compatible recovery path. Exact version-8 create-failure, early-start-failure and
mid-binding-interruption checks pass. Controls remain unavailable pending reviewer clearance.

Normal first-binding interruption correction applied after renewed review (2026-11-06):
the candidate's first protected authority binding now begins with a durable intent and
ends with a completion receipt. If the process stops after writing only the binding,
the same candidate can finish the exact expected high-water authority on restart. If the
verified update is instead restored, that one operation may supersede only its own
incomplete binding when the completion receipt and high-water authority are both absent,
the protected ledger remains empty and the restored version-9 lineage is exact. A
completed authority, another operation, unexpected lineage or any protected event still
fails closed. Focused checks cover same-database restart, exact version-8 update restore
after a real first-binding interruption and refusal to recreate later-missing authority.
Controls remain unavailable pending reviewer clearance.

Cross-evidence retirement final completion gate started (2026-11-06): qualify an
explicit return-to-service path before exposing retirement controls. A failed update
may restore an exact older version-8 backup into the protected version-9 layout, but
the older runtime must remain stopped. The recovery helper must use only the immutable
candidate image already checked during package validation, bind it to the exact update
operation and protected authority, keep every older or failed writer fenced across
restart, and require a deliberate operator action before starting it. The acceptance
case must preserve accounts, original evidence bytes, separately preserved later data
and a non-empty retirement history; retired evidence must remain blocked while another
separately saved matching record remains usable. Create/start interruptions and changed
image or guard mounts must remain safe and retryable or fail closed. Only after this
recovery path passes may the Evidence Library expose authenticated analyst/admin review,
exact confirmation, reason capture and bounded audit controls.

Cross-evidence retirement compatible recovery and operator workflow implemented for
final review (2026-11-06): update validation now records a protected proof of one exact
candidate runtime's immutable image, build, schema and guard contracts without attaching
mission data. If a failed candidate requires a migrated backup restore, the incompatible
older runtime remains stopped and the recovery console offers one explicit **Start
checked recovery version** action. Container creation, start and reuse are journaled;
the exact data and authority mounts, operation label, image and configuration are
rechecked; unrelated occupants are refused; and automatic restart remains disabled
until retained evidence, readiness and the existing account pass before the final
restart. The exact version-8 qualification fixture records a protected retirement after
candidate startup, restores the verified backup, preserves later candidate bytes
separately, returns on the checked runtime, withholds the retired Nmap import and keeps
the active matching import and both original files. Create interruption, host loss after
start, wrong image and wrong authority-mount cases are covered.

The source-controlled operator latch is now enabled, but runtime admission still requires
local authentication and a ready required host guard; an environment value cannot bypass
those checks. Evidence Library shows retirement only to signed-in analyst or administrator
roles. The existing server-bound preview token carries the exact actor, encounter,
authority revision, identity digest and impact digest; confirmation revalidates them in
the write transaction. The page includes reason and exact-phrase confirmation plus a
bounded metadata-only audit with no source or analysis links. A committed-but-held result
explicitly tells the operator not to repeat the action. The built-in README and Guide use
plain language for separately saved matching evidence. The common catalog now includes
retained Nmap scans and imports, device collections, Arkime Sessions and Summary imports,
and hostname-server evidence; source-specific analysis remains in its existing workspace.

Final isolated qualification passed 304 focused checks with two expected skips, followed
by the complete application suite with 2,707 passed and 25 expected skips. A disposable
required-guard/local-auth browser copy displayed all common evidence types, exposed the
control only to the signed-in administrator, previewed the exact source and effect,
retired one exact import after reason and phrase confirmation, reduced the ordinary list
from 31 to 30 while retaining its separately saved matching evidence, and displayed one
metadata-only audit row with no source or analysis links. The rendered theme, page flow
and Operator Guide were visually checked. This is committed and tested development work,
not Range-ready or mission-ready work: Independent Reviewer clearance is still required,
and no Range, package or `main` checkout has been changed.

Independent review halted the first activation candidate (2026-11-06) before
integration: a compatible container first observed after host-process loss had its image,
operation label, data mount and protected guard checked, but the helper had not yet
compared its complete command, environment, privileges, restart policy, ports, every
mount and network attachment with the immutable pre-update runtime proof. The recovery
adoption path now requires an operation-owned create intent and exact semantic match
before it can stop, record or start that container. Focused failure injection covers
loss immediately after Docker creates the exact container plus controlled command,
environment, capability, restart, port, extra-mount and network drift. Activation remains
halted until a real Docker/TLS migrated-restore rehearsal and renewed Independent Reviewer
clearance pass.

Real compatible-recovery acceptance correction and rehearsal completed in isolated
development (2026-11-06): the first real Docker exercise exposed that the host command
which successfully wrote the mandatory restore hold returned a non-success status merely
because the authority was intentionally held. That falsely stopped reconciliation even
though the safety record was correct. The hold command now reports success only for the
requested, durably recorded hold, while an ordinary readiness check continues to report
the held authority as unavailable. The protected runtime proof now includes the exact
candidate build environment and normalized Docker create semantics; first observation
compares the complete command, environment, labels, privileges, restart policy, ports,
all mounts and sole network attachment before adopting or starting a container.

A disposable real Docker/TLS rehearsal started from the exact pre-retirement version-8
source, retained two separately saved copies of identical Nmap bytes and an existing
administrator, started the checked version-9 candidate, retired one exact encounter,
created later candidate bytes, injected failure and restored the verified cold backup.
It then reconciled the protected revision-1 retirement tail, quarantined the later bytes,
kept the older and failed writers stopped, started the exact compatible runtime, verified
the existing account over TLS, completed the final restart, withheld only the retired
encounter and retained the active matching encounter and original source bytes. Eighty-
five focused updater/guard checks pass with one expected platform skip. Full-suite and
renewed Independent Reviewer gates remain required before this isolated candidate may be
integrated; no Range, package or `main` checkout has changed.

Cross-evidence retirement development activation completed (2026-11-06): the final
isolated candidate passed 240 focused retirement checks with two expected skips and the
complete application suite with 2,715 passed and 25 expected skips. Compilation and diff
hygiene passed. The real Docker/TLS recovery rehearsal above passed against the exact
immutable candidate image. The Independent Reviewer inspected the exact commit and image,
independently passed 16 focused recovery and retirement-control checks, and returned
CLEAR. The cleared change is integrated on `foundation/evidence-engine-v2`; retirement
now remains independently protected across startup, update, restore and ordinary reads,
and signed-in analyst or administrator roles can use the guarded Evidence Library
preview, exact confirmation and metadata-only audit. This is development-ready only:
offline package qualification and actual Range acceptance remain separate gates, and
`main` is unchanged.

Retirement-complete Range package qualification started (2026-11-06): supersede the
earlier stability-release deferral metadata now that guarded operator retirement and
Map stored-file filtering are independently cleared. The package contract now declares
no deferred retirement work and sets `retirement_complete` to true; the fresh-install
guide explains the required protected host authority, signed-in review, reason and exact
confirmation. The first image-stamping attempt used an incorrect expanded commit string
and was rejected before staging. Images must be rebuilt from the exact clean committed
source before fresh-install and supported retained-upgrade acceptance, sealing and the
standard 48 MiB transfer set. The corrected package metadata, guide and contract checks
pass 188 focused tests. No package or Range acceptance is claimed yet.

Exact-package upgrade correction started (2026-11-06): the first supported-source
rehearsal passed package integrity, runtime admission, cold backup and independent
backup verification, then the new application correctly refused to start because the
older saved container runtime did not yet contain the newly required independent
retirement-guard mount and identity. Automatic rollback restored the exact disposable
source and retained evidence. Correct the terminal/full-package adapter to provision
the protected host authority before application replacement. The reconciled design
now preserves the source application and data while the full-package installer adds
the independent recovery helper and console; the included application update is then
applied through that guarded browser workspace. The terminal updater fails closed
before stopping the source when target policy cannot be identified or requires the
independent recovery service. Re-run both supported upgrades with source identity and
evidence preservation, browser update and existing-account verification, protected
restore with later-file quarantine and explicit compatible-runtime recovery when the
older source cannot enforce retirement state, plus helper upgrade, fresh
installation and sealing. Do not distribute the staged package or relax retirement
admission.

Exact-package upgrade correction source gate completed (2026-11-06): the full-package
existing-install route now installs and verifies the independent recovery path while
leaving the source application, account and evidence in place. The terminal updater
fails closed before source stop for a retirement-capable target. Package metadata,
instructions and sealing receipts bind this recovery-console-first route, and both
declared pre-guard sources require explicit compatible-runtime recovery after a
protected restore. Focused package/upgrade tests pass 85 checks, the complete suite
passes 2,718 tests with 25 expected skips, shell syntax and diff checks pass, and the
independent reviewer returned CLEAR — DOCUMENTED DEVIATION. Exact image build,
supported-source rehearsals, helper upgrade, fresh installation, sealing, transfer-part
reconstruction and Range acceptance remain separate gates.

The first exact helper-first package rehearsal then found a fixture-only second-writer
conflict before recovery setup: the disposable container used solely to create the
historical schema migration remained stopped with a writable mount. The rehearsal now
removes that seed container after the migrated source is ready so the qualified source
is the only writer candidate. No application or Range data path was changed, and the
unsealed R2 stage remains rejected rather than distributed.

The corrected R3 rehearsal then reached the source-preservation check and exposed a
second fixture bookkeeping error: after replacing that disposable migration seed with
the exact supported source, the test still compared the preserved source against the
removed seed's image identity. The acceptance harness now rebinds the preservation
assertion to the live supported source immediately after replacement. This does not
change package or application behavior. R3 remains unsealed until both supported-source
upgrades and the separate helper and fresh-install routes pass against the corrected
receipt logic.

That same rehearsal then verified the preserved source and reached its retained-file
download, where it exposed another seed-response assumption: the historical seed's
import response predates the current `download_url` field. The fixture now calculates
the imported XML's exact SHA-256 identity and verifies the supported public raw-evidence
route before and after the guarded update. This strengthens the rehearsal around the
stable evidence identity instead of depending on response presentation from an older
release. The R4 stage is still unsealed and rejected pending a complete rerun.

The R5 rehearsal then reached the application-update upload and correctly received a
temporary refusal because independent recovery installation was still awaiting the
required existing-account verification. The fixture now completes that distinct helper
installation verification, confirms the supported source is still running, and only
then begins the separate application update. This mirrors the operator workflow and
keeps the two protected operations explicit. R5 remains unsealed while the full matrix
continues; this validation-only correction does not alter the R5 package payload.

Independent review identified the matching operator-documentation requirement before
sealing: the terminal completion message and package guides must show the same two-step
order. They now direct an existing-install operator to verify the existing account and
finish recovery setup first, confirm the source remains available, then reopen the
workspace for the separate application update and its own final verification. This
instruction change is included in the next exact package candidate; R5 remains unsealed.

The first R6 rehearsal completed the initial recovery-setup verification, then the
console correctly refused the application upload because the automated fixture reused
the completed setup workspace rather than performing the documented reopen. The
fixture now obtains a new NCT handoff and exchange for the separate application-update
operation. The staged R6 payload and its already-correct operator instructions are
unchanged; R6 remains unsealed until the rerun and remaining routes pass.

The second R6 rehearsal reached the newly reopened application-update workspace and
then exposed a package-contract mismatch: the full package advertised both approved
schema-8 source builds, while its embedded GUI update admitted only the later Fresh-r2
source. The recovery console correctly refused the Recovery-r1 upload before changing
the application or retained evidence. The full-package writer now derives the GUI
update's exact source list from the same supported-source registry used by the package,
with a regression test requiring both contracts to remain equal. R6 is rejected and
will not be sealed or distributed; the corrected payload requires a new exact candidate
and the complete acceptance matrix.

The first R7 Recovery-r1 rehearsal accepted the now-correct two-source GUI update and
preserved the original account and evidence, then halted before replacement because a
first-use retirement-guard directory was inspected before it was created. The recovery
console retained the original runtime and reported the exact stopped phase. The host
helper now creates and permissions that independent guard storage before either
inspection or helper execution, with a regression test for a missing first-use guard.
R7 is rejected and unsealed; a new candidate must repeat the full matrix.

Independent review halted the initial missing-directory correction because creating or
changing permissions through a linked guard path could affect unrelated host storage.
The corrected boundary accepts only an owner-protected, private, direct child of the
recovery root whose canonical path remains separate from evidence data; pre-existing
directories are validated without changing their permissions. A linked-directory
canary test verifies that both the link and its unrelated target remain untouched.

The first R8 Recovery-r1 rehearsal completed the update, final account verification,
and retained-evidence checks, then the acceptance fixture compared the installed
single-platform archive identity to the development host's multi-platform tag identity.
Both identities were already recorded in the package and referred to the same exact
image content, but the assertion treated the mutable local tag as authoritative. The
fixture now requires the installed application to equal the immutable normalized
archive identity actually transferred, while admitting the package-recorded modern and
classic identities for the already-running recovery console. The R8 payload is
unchanged and remains unsealed pending a clean rerun and the remaining matrix routes.

The clean R8 rerun then passed the guarded update, existing-account verification and
retained-evidence checks before its deliberate backup-restore exercise exposed a real
recovery-helper defect. The immutable maintenance container correctly used a read-only
root filesystem, but schema compatibility inspection requires a temporary working
directory and the helper provided none. Docker therefore reported only a failed helper
start after the verified backup had already been restored; the independent retirement
authority kept the application safely held and the later candidate bytes quarantined.
Maintenance helpers now receive a bounded, memory-backed, non-persistent `/tmp` while
remaining offline and read-only everywhere else. Exact reproduction without that mount
fails with the captured temporary-directory error; the corrected helper completes the
versioned schema check and retirement-authority reconciliation. Local helper checks pass
13 tests and the recovery-console set passes 87 tests with one expected skip. R8 is
rejected and remains unsealed because this source correction requires a new exact image
and complete package matrix before distribution.

The first R9 clean-install rehearsal then found a separate fail-closed contract drift
before an Administrator password was accepted. Retirement authority was correctly
provisioned and mounted into the new application, but the resumable fresh-install
receipt still allowed only the older data, TLS and one-time-password mount set. It
therefore refused to record ownership of the otherwise-correct bootstrap container.
The receipt now requires an exact bind mount for the separate writable retirement
authority and verifies its required mode, location and canonical evidence identity in
both the bootstrap and final runtime. The launcher passes the reviewed host path
explicitly. The helper-upgrade acceptance fixture was also brought up to the already-
implemented explicit compatible-recovery transition; it no longer waits for the
obsolete automatic transition or expects older code to resume after a protected
restore that deliberately requires the compatible candidate. Focused Linux checks pass
46 tests and the launcher passes shell syntax validation. R9 is rejected and remains
unsealed; the corrected source requires a new committed candidate, complete regression
suite and every package route before distribution.

Retirement R10 local release qualification completed (2026-11-06): exact commit
`b428669d4b100b487a02d087c9df6b9e87710de6` passed the complete regression suite
with 2,722 passing tests, 25 expected skips and one existing Starlette warning. The
new package was then exercised from four separate disposable stores: a clean install,
an installed-helper/recovery-console upgrade with deliberate power loss immediately
after replacement-container creation, an upgrade from Recovery-r1 and an upgrade from
Fresh-r2. All four routes passed account, retained-evidence, issuing-CA HTTPS,
stop/start and exact-image checks. The three upgrade routes also passed protected
restore. The fresh-install route instead proved the corrected retirement-guard mount,
receipt contract, first Administrator setup and final restart before accepting sample
evidence. These disposable host rehearsals use a controlled systemd launcher
substitution; booting the package under the target Range host's real systemd remains
part of morning Range acceptance. The staged manifest tested by those receipts is
`cd5b8ef8575a9fda2b1ad1ab7b0516c3decc94059b2cf7e85dc8d51ccc60b1e8`.

The sealed local deployment candidate is
`C:\Users\chris\Downloads\NCT-Full-Range-20261106-Retirement-r10.zip`, 124,221,896
bytes, SHA-256
`16b36022bb8d2d0e5fd0cf5fa986ec957d6bbb3f99b7ac0b3bca673d5c46716f`. Its embedded
post-seal manifest independently verifies as
`05e621e8ba3bf465d46df260f5d6840c44136974f95df0e75e2c46271d817db9`; the embedded
release records retirement complete, two exact supported-source acceptances and a
passing aggregate validation receipt. The controller transfer set contains three
pieces of 50,331,648, 50,331,648 and 23,558,600 bytes. A clean Linux reconstruction
reproduced the ZIP byte-for-byte, a repeated join safely reused the already-correct
ZIP, and a conflicting destination was preserved and refused. The package is locally
qualified and ready to transfer for morning Range acceptance. It has not been installed
or accepted on either Range, is not mission-ready and is not available on stable
`main`; those boundaries must remain visible during handoff.

Post-package backend efficiency pass 1 completed (2026-11-06): the sealed R10 package and
its transfer pieces remain frozen. Development after that package is reducing repeated
read work without changing evidence, retirement or processing semantics. The first
bounded slice replaces Scan History's per-row foundation-status database reopening
with one read-only snapshot and one shared connection for the requested history rows.
The existing single-run status contract remains available and produces the same result.
Focused foundation and grouped-history validation passes 39 tests, including an exact
two-run equivalence check that proves the batch path opens the foundation database only
once. The current host-capable test environment passes the complete application suite:
2,723 passed, 25 expected skips and one existing dependency warning. An older test
image first failed unrelated package checks because it lacked host OpenSSL; the exact
case and the changed-path tests pass in the current host-capable image. Independent
quality review returned CLEAR. This post-package work is development-ready on the
foundation branch only and requires a later package and Range gate before deployment.

Post-package context-aware tutorial expansion completed (2026-11-06): the optional,
resumable Helper now includes a 12-step Device Collection walkthrough using the real
vendor, role, discovered-device, address, account, port, scope, capture-interface,
preview, start, active-contact and retained-history controls. The instructions explain
what is required, what may be entered manually, why a control can remain unavailable,
where Mission Environment safety applies and which step first contacts the device.
The tutorial never fills a field, supplies a credential, changes shared data or starts
contact. Start is now bound to the exact reviewed preview: any payload-field edit,
failed identity/preview refresh or late stale preview keeps it disabled and requires a
fresh review before real SSH contact. Browser checks confirmed the compact guidance,
non-overlapping highlight label, hidden-idle monitor explanation, fresh-preview warning
and halfway-edge Guide tab while a tutorial is active. Focused validation passed 114
tests with one expected Node-unavailable wrapper skip; the actual host Node runtime
regressions passed. The complete application suite passed 2,724 tests with 25 expected
environment skips and one existing dependency warning. Final novice gate: PASS. Final
independent quality gate: CLEAR. This remains development-ready on the foundation
branch and is not part of the sealed R10 package; a later package and Range gate are
required before deployment.

Retirement R11 local release qualification started (2026-11-06): package the completed
Scan History read-efficiency work and context-aware Device Collection tutorial without
altering the sealed R10 release. The candidate must be built from one exact clean commit,
pass the complete application suite, and repeat R10's four isolated package routes: clean
install; installed helper/recovery-console upgrade with deliberate interruption after
replacement-container creation; Recovery-r1 upgrade; and Fresh-r2 upgrade. The exact
packaged image must also pass browser checks for the new tutorial and existing analyst
journey. Sealing requires package-bound receipts for every advertised route, an independent
quality gate, and the standard verified transfer set of pieces no larger than 48 MiB.
Until those checks complete, this work is qualification in progress and is not Range-ready,
installed, mission-ready or available on stable `main`.

Fresh-only Range package deviation started (2026-11-06): the operator explicitly chose
to discard the prior NCT installation and evidence and install one blank instance. The
exact R15 clean-install rehearsal passed, but sealing was still coupled to unrelated
legacy-upgrade routes; one of those routes correctly halted instead of being represented
as qualified. Add an explicit fresh-only package contract that advertises and requires
only the empty-host installation route. It must still bind exact application, recovery
console and proxy images; verify empty storage, interactive Administrator setup, HTTPS,
recovery handoff, restart persistence and evidence downloads; and pass independent
review. This deviation does not authorize deleting Range files and is not Range-ready
until the new exact package is sealed and reviewed.

Functionality-freeze correction pass 1 completed (2026-11-05): the novice and
backend observer found that direct Map > Files & Export navigation loaded retained file
locations but not the topology required by its enabled export buttons. The buttons did
nothing and wrote their warning into the hidden Map canvas. Direct entry now loads the
topology and stored-file inventory together, exposes loading/readiness on the visible
Files & Export page, keeps export disabled until ready and reuses that topology when the
canvas opens. Delayed-load and direct-entry browser checks produced valid 20,752-byte
JSON and 22,609-byte SVG files in Graphite and Sage at desktop and narrow widths. Map
Files and Canvas now share one in-flight topology read, export readiness is published
only after a successful render, a failed refresh restores the last successful snapshot,
and a failed first load exposes an in-place Retry map data action. Nine-second delayed
rapid switching and an injected first-load failure both passed in the browser.

The same pass found two redundant full-network LFA requests on initial navigation and
confusing terminal copy. Current Network page loading now owns one open-panel LFA
refresh, while task activation and toggle handling no longer request the same result a
second time. Scan History uses the actual retained terminal state beside its timestamp
instead of describing cancelled evidence as completed, and completed scan comparisons
replace the initial selection prompt with a visible completion message. Comparison
requests now belong to the exact two selected sources; changing either selection clears
the pending display, and a late success or failure cannot overwrite the new choice. LFA
revision-conflict recovery is bounded to one refresh and one retry. A terminal response
from a cancelled or completed scan remains available in history even when the next
queued scan becomes active first, without replacing that next scan's live panel.

Five focused browser-runtime suites and the 87-check UI contract passed. The complete
application suite passed twice after final source changes; the final run was 2,512
passed, 25 intentionally skipped and one dependency deprecation warning in 457.93
seconds. The novice operator cleared delayed, failed and narrow-layout browser checks.
The backend observer found one request per expected data path, no lock, timeout,
traceback or resource-pressure event, and exact byte/hash preservation for retained
device configuration downloads. Chrome automation left a completed 149-byte file with
an unfinished browser suffix, but the server filename, attachment headers, length, body
and SHA-256 were exact; this remains a manual ordinary-browser environment check rather
than a product-response defect. The independent reviewer returned CLEAR. This is
development qualification, not Range acceptance.

Integrated novice workflow and backend-observation pass started (2026-11-05):
run one fresh, disposable NCT instance through the complete operator journey while
the novice operator evaluates discoverability, guidance, layout, failure recovery
and evidence meaning and a separate read-only backend reviewer records cache work,
database access, locking, queue behavior and redundant processing from the same
journey. Cover initial Mission Environment setup; Scope and No-Strike readiness;
Saved Networks and device profiles; successful, unreachable, fallback, refused,
cancelled and queued scans; supported, unsupported, duplicate and removable device
evidence; retained source review; and the resulting Hunt, Reach and Map views. Then
perform a separate focused reliability/performance replay with populated data,
restarts, overlapping requests and repeated navigation. Keep findings and fixes
traceable by pass so backend optimization cannot displace the full front-end journey.
This is isolated development qualification only and does not contact or modify the
Range.

Adaptive tutorial expansion planned after the stability/demo gate (2026-11-05):
retain the existing Mission Environment and Nmap tutorials, correct any missing or
misleading steps found during the current novice pass, and add only the highest-risk
state-aware warnings needed for a reliable demo. A later dedicated milestone will
provide a focused tutorial for every operator function, including Map and recovery
controls as confirmed on 2026-11-20. Prioritize in-app controls for authorized
operator work, with guided steps and explicit confirmation for permanent actions.
Make guidance react to the current form and retained context, identify likely
mistakes without silently changing analyst input, and explain the next safe
correction. Reach hardening will
also offer clearly labelled suggestions for address, port, service and evidence fields
from the analyst's current entries and retained evidence. Suggestions must remain
distinct from observed facts, authorization and recommendations. Inventory tutorial
coverage and context-aware opportunities during the current full workflow, but do not
let this broader addition displace the active stability gate.

Integrated novice/backend correction pass completed (2026-11-05): the current-source
isolated journey completed the core Mission Environment, Nmap, device-evidence, Hunt,
Reach and Map workflow without an HTTP 5xx response, traceback, SQLite lock, timeout,
out-of-memory event or evidence loss. The pass did identify misleading Nmap tutorial
gaps around the required scope-association reason, target-mode selection, held fallback
choices and partial evidence retained after cancellation. It also found that Scan
History described only completed scans even though distinguishable cancelled and
finished-without-Nmap records are retained. Correct those operator-contract gaps and
make new-record save errors distinct from stale edit errors. Reorder the Network Scope
setup cards so operators create a scope on the left before selecting the active scope
on the right; the tutorial selectors remain bound to the same controls.

The same pass measured duplicate initial work without a backend failure: Active Scans
requested the same queue status four times during activation, Device Collections loaded
its initial sources twice, and Map requested its initial topology twice. The cause is
the shared task-change event racing each page's direct initial activation before its
loaded marker is set; Active Scans additionally used two separate queue-status readers.
Coalesce only concurrent activation of the same task, keep the existing queue, detail,
live-discovery and recovery polling semantics, make the queue snapshot the single owner
of initial active-run discovery, and regression-test first load and terminal handoff.
Do not generalize this repair into broader backend optimization until the novice,
backend observer and independent reviewer clear the focused correction.

Completion evidence: the novice operator cleared the revised Mission Environment
layout in Graphite and Sage at desktop and narrow widths with the Guide open and
closed, verified the corrected Nmap tutorial and new-record guidance, and completed
a disposable saved-target Quick Discovery run through fallback approval, live
discoveries, finalized retained evidence and return to idle. The read-only backend
observer measured one initial data load for Active Scans, Device Collections and Map,
normal polling cadence, clean terminal handoff and no HTTP errors, tracebacks, SQLite
locks or timeouts. The pass also corrected the one-host singular label found by the
novice. Direct tutorial, scan-queue, device-history and Map runtime regressions passed;
the focused UI contract suite passed 87 tests; the previously environment-blocked
installer/recovery group passed 106 tests after the disposable Alpine test container
received its required OpenSSL and GNU path utilities; and the complete isolated suite
passed 2,512 tests with 25 intentional skips and one dependency deprecation warning.

Independent review found and halted one carried-forward Active Scan navigation defect:
leaving Active Scans stopped detailed monitoring but retained the prior run identity,
so returning while that same run still owned the analyzer could leave progress, live
discoveries and fallback controls stale. Release monitor ownership and the stale run
identity when the page becomes inactive, then let the single queue snapshot restart
detail and live monitoring on return. A production-function regression now covers the
same-run away-and-back path. A live disposable replay left Active Scans while the run
waited for fallback approval, returned to the same run with Live Discoveries and the
decision controls restored, approved the fallback, retained its XML and returned the
analyzer to idle. Independent re-review returned CLEAR. The novice's final plural-copy
finding was also corrected and covered by the focused UI contract test. This correction
pass is development-cleared for commit; it is not Range-ready or available on main.

Core analyst workflow stability restoration gate started (2026-11-05): the
current Range build is not accepted for further feature qualification after a
full-target Nmap fallback could acknowledge an analyst decision without advancing,
then remain indefinitely in Cancelling and block the shared scan queue. Source
review found that the scan worker did not renew its execution ownership while
waiting for the decision, the decision was acknowledged from process memory before
durable publication, cancellation could race the accepted decision before another
network process was launched, and one failed browser status request could stop the
detailed progress refresh. Freeze downstream feature work. Repair the approval,
cancellation, ownership and progress-refresh contract; preserve any already-created
source evidence; and add delayed decisions beyond one lease interval, manual and
scheduled runs, simultaneous approval/cancellation, cancellation between TCP and
UDP, restart/recovery and transient browser-request coverage. Then repeat an
isolated, operator-visible core journey from Mission Environment setup through Nmap
scan and device-configuration collection into retained evidence, Hunt, Reach and
Map. The device path must prove that a valid active Network Scope is selectable,
visibly frozen from the saved collection profile into the queued attempt, and still
present on completed evidence; a missing scope choice or silent loss is a release
blocker. Require independent reviewer and novice-operator clearance before preparing
another Range package. This gate does
not authorize clearing the currently stuck Range run or changing its retained
evidence, and it does not claim the live incident's exact lease timestamps or logs
have yet been recovered.

Adversarial operator qualification expanded (2026-11-05): the stability gate now
includes safe failure rehearsal, not only a successful scan. A novice operator must
use isolated disposable data to exercise unreachable and documentation-only target
ranges, fallback approval and refusal, cancellation before and after a decision,
pending-work cancellation, worker interruption and restart, a transient status
request failure, malformed Nmap XML, duplicate evidence, an unsupported device file,
and deletion of that deliberately incorrect device collection. The rehearsal must
confirm that one bad run does not strand later work, accepted decisions are visible,
cancelled work cannot launch another network process, retained source evidence is
not silently lost, and the Operator Guide explains the next safe action. Live SSH,
remote Arkime, the independent recovery console and destructive deletion of
non-disposable evidence remain outside this local gate unless separately available.

Core stability corrections completed in development (2026-11-05): fallback
decisions and scan-worker ownership are now durable while an analyst decides;
cancellation wins decision races and is checked again before every later process;
the browser continues checking after a temporary status failure; and the detailed
Active Scan view is no longer displaced by a newer summary response for the same
run. The scan builder is inert until its saved draft has either been restored or
reported unavailable, preventing an analyst's first edits from being silently
overwritten. Device History now labels a completed upload that contains no supported
configuration facts before an analyst decides whether to keep or delete it. System
Health and the Evidence Library use operator-facing terminal-state wording instead
of presenting a cancelled or declined run as a completed scan. Focused automated,
browser and independent review results are recorded with the final gate below; this
is development qualification on `foundation/evidence-engine-v2`, not a Range or
mission-readiness claim.

Core stability development acceptance pending independent re-clearance
(2026-11-05): the novice operator used disposable loopback evidence to prove delayed
draft restoration, an unreachable FPING target, fallback decline, a waiting scan
continuing afterward, pending and active cancellation, transient status recovery,
wrong-configuration warning and coded deletion, duplicate/malformed imports,
evidence downloads, neutral outcome labels, two themes, table alignment and the
Operator Guide. A first-click decision race found during that rehearsal was repaired:
the approval panel is now bound to the exact displayed run, refuses stale panels,
keeps both choices disabled across a delayed save and polling, and publishes exactly
one receipt. The novice re-test is `CLEAR`. The independent reviewer then halted the
gate on six narrower findings: a final cancellation-to-process-launch race, terminal
publication overwriting a newer fallback decision, overlapping detailed polls
restoring an older decision state, cancelled partial evidence being described as
completed, misleading cancelled-partial live-discovery wording, and deletion advice
shown for scoped device evidence that cannot be deleted from that view.

Core stability reviewer findings corrected and re-tested (2026-11-05): process
launch admission now makes the final durable cancellation decision and process
creation one protected operation; terminal publication preserves any newer saved
fallback decision; and only the newest detailed Active Scan response may update the
approval state. Cancelled partial runs now say that completed-protocol evidence was
retained without calling the scan completed, and unsupported device guidance changes
according to whether the evidence is unscoped and deletable or scoped and retained.
Focused reliability and browser-runtime checks passed, the affected visual pages
were inspected in the isolated preview, and the complete application suite passed
2,512 tests with 25 expected skips and one dependency deprecation warning. Live SSH
collection, an external Arkime connector, the independent recovery console, actual
Range network contact and non-disposable deletion were not exercised and are not
implied. Independent re-review and the resulting commit remain required before this
gate is development-ready; no deployment package is authorized by this entry.

Backend efficiency and redundancy gate recorded (2026-11-05): a dedicated read-only
backend reviewer found avoidable repeated work in Hunt cache validation, Device
History, Scan History and active-queue refreshes, plus long writer-held file and hash
operations. Address these only after the current stability gate is independently
cleared. First add measurements and regression contracts; then replace repeated Hunt
cache validation with a cheaper exact invalidation contract, batch page reads, batch
active-queue status reads and shorten writer transactions. Remove only private
helpers proven to have no callers; public-looking paths require a compatibility and
deprecation inventory before removal. Re-run the complete suite, browser workflows,
novice workflow and independent quality gate after each meaningful optimization so
streamlining cannot silently remove evidence, compatibility or operator behavior.

Fresh-r3 exact continuation and failure-reporting gate started (2026-11-04):
the Range is an explicit mixed intermediate state after the protected helper
transaction completed: the application remains Fresh-r2 while the host helper and
independent recovery console are Fresh-r3. The prior application apply stopped
before a cold backup or application replacement and safely restarted Fresh-r2, but
the successful reconciliation wording overwrote the initiating failure in the
current operation view. Preserve the first application failure as a separate saved
fact through recovery and show it in the console and exported diagnostics. Qualify
the next release against this exact mixed state, not only an untouched Fresh-r2
fixture. Require a verified cold backup, apply, retained accounts/evidence/settings,
existing and newly completed device-collection Hunt behavior, failure/restore proof,
browser acceptance, independent review and novice rehearsal before calling the
package locally Range-ready. The GUI updater remains unqualified for operational use
until that exact continuation path passes; no Range application mutation is part of
this development step.

Exact mixed-stack release bridge bound (2026-11-04): the next package's protected
helper upgrade now admits only the observed intermediate controller stack: Fresh-r2
application `ba2124a`, Fresh-r3 helper source `d6c4178` and the exact independently
pinned Fresh-r3 console configuration. The older untouched Fresh-r2 helper/console
pair is deliberately not an accepted helper-upgrade source in this package. This
prevents a clean-baseline rehearsal from standing in for the controller that must
actually be updated. A fresh empty-host installation remains a separate supported
route. Exact mixed-stack Docker/TLS/app-update/backup-restore acceptance is still
required before sealing and does not mean the package has been installed on Range.

Development source gate completed (2026-11-04): the updater now prevents its own
Python cache files from changing a sealed release, retains the initiating application
failure separately through successful recovery, rejects malformed saved failure
status before changing the last known-good console display, and gives operators one
unambiguous transfer and host/browser route. The complete application suite passed
2,494 tests with 25 expected skips and one existing dependency warning. The focused
release, helper, package, recovery and operator group passed 243 tests with two
expected skips; the post-bridge group passed 206 with one expected skip; the browser
feedback runtime passed. Independent reviewer: `CLEAR` for commit and staging after
independently matching the Fresh-r3 helper checksum. Novice operator review: `CLEAR`.
Package staging, exact mixed-stack Docker/TLS acceptance, explicit untouched-stack
refusal, fresh-host proof, sealing, push and Range installation remain separate and
pending; no prior archive qualification carries forward.

Fresh-r4 full package qualified locally (2026-11-04): exact commit `1ae6695`
produced distinct application and independent recovery-console images under build
`0.16.0-range-test-20261104-fresh-r4`. The sealed
`NCT-Full-Range-20261104-Fresh-r4.zip` is 123,880,946 bytes with SHA-256
`78ae524c9d5772c1b1d17ebb07ad213538a5c7648af902df80d2fb913b0a1bc9`.
Its three transfer pieces were individually verified, rebuilt the byte-identical
ZIP, and the reconstructed archive passed ZIP and internal release/validation
checks. Real isolated Docker/TLS acceptance passed for all three declared retained
sources, a new empty-host installation, and the exact controller continuation from
the Fresh-r2 application plus Fresh-r3 helper/console. The continuation exercised
an immediate-after-create interruption, helper recovery, GUI application update,
cold backup, existing-account and evidence checks, explicit restore, and preservation
of evidence created after the update. A separate real preflight refused the
untouched Fresh-r2 helper checksum before helper mutation. Browser smoke confirmed
the Fresh-r4 System Health and Updates and Recovery pages render with the normal
theme, operator guidance, progress explanation and no visible error. This is a
locally qualified, controller-transfer-ready package only; it has not been uploaded,
installed or accepted on a Range. Final independent reviewer and novice transfer
review remain required before handoff, and actual controller/Range application is a
separate operational gate.

Fresh-r4 handoff halted by novice review (2026-11-04): the sealed payload and
technical acceptance were clear, but `START-HERE.md` still called the release
Fresh-r3, described the controller route as an exact Fresh-r2 installation, and
linked to a heading that no longer existed. Those words could send an operator with
an untouched Fresh-r2 helper/console down a route that is intentionally refused.
Fresh-r4 is withdrawn from handoff without controller upload. Correct the source
guides, state the exact Fresh-r2-application plus Fresh-r3-helper/console identity,
rebuild as a distinct Fresh-r5 commit and package, repeat exact-package acceptance,
and require both reviewer and novice clearance before transfer.

Fresh-r5 corrected package qualified locally (2026-11-04): documentation commit
`71716ee` produced the distinct build
`0.16.0-range-test-20261104-fresh-r5`. Its sealed ZIP is 123,880,910 bytes with
SHA-256 `c282fc045cb60db546d2b6d630e2d953313bf34466d24ca111dc122f991449fa`.
All exact-package Docker/TLS routes were rerun rather than inherited: three
retained-data sources, empty-host installation, the exact Fresh-r2-application plus
Fresh-r3-helper/console continuation, forced interruption recovery, GUI application
apply, cold backup, account/evidence verification, explicit restore and later-
evidence preservation passed. The package again refused the untouched Fresh-r2
helper before mutation. The three transfer pieces rebuilt the byte-identical ZIP;
archive, internal manifest, release identity, embedded acceptance and corrected
`START-HERE.md` checks passed. The focused documentation/release group passed 141
tests; exact Fresh-r5 Updates and Recovery browser smoke passed. Novice operator
gate: `CLEAR` after direct inspection of the sealed ZIP. Independent final technical
gate: `CLEAR — DOCUMENTED DEVIATION` after verifying all 57 package checksums, 52
source bindings, five acceptance receipts and exact three-part reconstruction. The
documented deviation is the controlled-process substitute for systemd in local
rehearsal. Fresh-r5 is locally qualified and controller-transfer-ready, but is not
uploaded, installed or Range-accepted; real-host systemd boot, certificate trust and
authorized Range operation remain separate acceptance gates.

Fresh-r3 Range helper-upgrade incident started (2026-11-04): the exact full
package joined, verified and loaded on the retained Fresh-r2 Range, but the
helper/independent-console preflight stopped before mutation. The host's default
Python 3.6 correctly refused current source, and the supported Python 3.9 run then
reported unlisted package content. Preserve the running Fresh-r2 application,
accounts and evidence while determining whether the transferred bytes changed or
the updater dirtied its own sealed input. Do not proceed to the application update
until helper/console preflight and apply are verified.

Root cause confirmed in development: importing package-local helper modules from
the writable extracted release created `scripts/__pycache__` before the updater
verified the complete manifest, so the safety check rejected files created by the
updater itself. The helper-upgrade entry point now disables bytecode writes before
any package-local import, matching the existing sealed compatibility bridge. A
real subprocess regression executes the copied release entry point with inherited
bytecode controls cleared, requires normal command discovery, no cache output and
unchanged copied-file inventory and bytes. The already
transferred package remains sealed; its Range recovery procedure may remove only
generated `__pycache__` directories and invoke the supported interpreter with
bytecode disabled, then must rerun full preflight before any apply. Range acceptance,
future-package resealing, independent review and novice review remain pending.

Fresh-r3 Range helper/console upgrade completed (2026-11-04): after confirming the
only unlisted content was updater-generated bytecode beneath the extracted package,
the operator removed those cache directories under an exact release/build guard and
reran the helper with `/usr/bin/python3.9 -B`. Full preflight passed before apply.
The protected transaction reached `complete` and reported that the helper and pinned
Fresh-r3 recovery console were upgraded while the Fresh-r2 application and evidence
were not replaced. Independent reviewer gate for the deviation and retry: `CLEAR —
DOCUMENTED DEVIATION`; its 12 focused checks passed with bytecode writes enabled.
Application update, retained-account/evidence acceptance and final Range readiness
remain pending.

Fresh-r3 combined deployment package qualification started (2026-11-04): build one
sealed air-gapped package from the exact current foundation commit, including the
device-selector finalization correction and every previously completed development
addition. Qualify both an empty-host installation and an exact retained-data update
from the currently deployed Fresh-r2 build so the application and independent
recovery console move together. Preserve older sealed packages and all Range data;
this work prepares and tests a package locally and does not deploy it. Require exact
image/source identities, cold-backup and retained-account/evidence checks, browser
smoke coverage, the standard 48 MiB transfer pieces, independent reviewer and novice
operator gates, and explicit separation between locally Range-ready and installed on
a Range. During image comparison, the application image was found to have resolved
`typing-inspection` 0.4.5 instead of the 0.4.4 version in the qualified Fresh-r2
runtime. Pin 0.4.4 and rebuild before acceptance so this release does not introduce
unrequested dependency drift.

Range device-selector finalization incident started (2026-11-04): the installed
Fresh-r2 Range visibly refuses Hunt Network Evidence because completed device
collection `d11c79ce1a3f494b84e6b4289164a9a1` no longer matches the disposable
current-device selector recorded during collection finalization. Preserve the
fail-closed evidence check and retained source. Determine whether the collection
terminal path indexes a manifest before its final contact/ownership presentation
fields are set, correct the publication order without adding a GET repair, and add
a live-style completed-collection regression proving Hunt/current selection works
without restart while an independently edited manifest is still rejected. Treat
the visible Range message as incident evidence, not proof of the precise source
mechanism until the stored selector and final manifest are compared. Do not restart
or modify the Range as part of diagnosis.

Range device-selector finalization correction completed in development
(2026-11-04): device-contact completion now freezes its final ownership receipt
before authority activation records the canonical manifest in the disposable
current-device selector. Previously, that receipt was refreshed immediately after
selector indexing and before the same manifest was saved to the durable terminal
record and disk, so a changed claim summary could make newly completed evidence
refuse itself until startup reconciliation. The regression drives an interactive
collection through terminal publication, pipeline admission and reusable analysis;
the selector, durable terminal record and retained manifest are identical, current
device selection succeeds without restart, and a later out-of-band manifest edit is
still rejected. Focused collection/catalog checks passed (34), the widened device,
Hunt, cache and authority set passed (198), and the complete application suite passed
2,492 tests with 25 expected skips and one existing dependency warning. Independent
reviewer gate: `CLEAR`, including an independent 11-test authority rerun. This proves
the development source mechanism and prevention, not the exact history or recovery
state of the live Range collection; no Range restart, evidence mutation, package,
`main` or sealed-release change was made.

Fresh-install recovery handoff simplification started (2026-11-03): remove
only the redundant second account entry after an exact new empty installation.
The first successful normal NCT Administrator sign-in may complete the existing
recovery-console enablement transaction only when a short-lived, root-owned
fresh-install proof still matches the exact application, console, release,
storage, TLS and expected Administrator identities and a second empty-state
check permits only that new authenticated session. Preserve the current cold
backup, evidence verification, collection pause ownership, durable release
intent, final restart, rollback and independent console checks. Missing,
legacy, expired, changed or non-empty proof must retain the existing recovery
console sign-in requirement; do not add a general skip-verification flag or
weaken update, restore, repair, Scope or No-Strike gates. Add focused failure,
restart and existing-install regressions plus exact empty-install and browser
acceptance. This is development-only: no sealed package, Range or `main` change.
Independent design gate: `CLEAR`.

Fresh-install recovery handoff source gate cleared (2026-11-03): the final
fresh runtime now has one root-owned, protected proof chain from bootstrap
through an interrupted-password resume, immutable release images, full Docker
runtime settings, TLS material and the first normal Administrator session.
Docker mount-list order is treated as non-semantic while every mount object and
duplicate remains covered. A missing, writable, linked, relocated, expired or
changed proof fails closed to the existing recovery-console verification path.
The exact-package acceptance now deliberately interrupts the first password
prompt, uses `resume-fresh`, requires the final runtime-ready receipt and then
requires the first normal sign-in to complete the durable recovery transaction.
Focused validation passed 229 tests with one expected skip; independent source
review passed 113 tests with one expected skip and returned `CLEAR`. Exact
committed-image package rehearsal, existing-install regression, browser/novice
acceptance and the final full-suite rerun remain open. No package or Range was
changed.

Exact fresh-package rehearsal follow-up (2026-11-03): the first committed
rehearsal reached the real Docker bootstrap and exposed a host-reporting
compatibility difference: this engine reports the requested `NET_RAW`
capability as `CAP_NET_RAW`. The ownership check now treats those two standard
Docker spellings as the same capability while continuing to reject every
additional or missing capability. The fresh-admission race fixture was also
updated to inject a newly appearing target container during the current
already-loaded-image path rather than relying on a redundant image reload.
Fifty-five focused checks pass. A new exact commit/image/package rehearsal is
required; the failed disposable attempt did not change a Range or sealed
package.

The second exact rehearsal then proved that the resumed container could not
import the shared empty-state verifier when the guard was streamed through
standard input. The application image now carries that same verifier in its
read-only tools directory and the streamed guard explicitly uses it, keeping
one verification implementation for resume and first-sign-in handoff. Fifty-
eight focused checks pass. This was caught before any sealed package or Range
change; a rebuilt exact image/package rehearsal remains required.

The third exact rehearsal completed interrupted Administrator resume and the
final runtime proof, then exposed an installer-only image lookup error before
the recovery helper could modify the application: the code used a container
lookup for release image references. Fresh proof now uses Docker's explicit
image inspection path, matching the already-qualified package builder and
runtime checks. Ninety focused installer/host checks pass with one expected
skip. No Range or sealed package changed; exact rehearsal remains open.

The fourth exact rehearsal reached the first normal Administrator sign-in and
showed that its after-response notification could fail without giving the
acceptance test or operator a result. The same protected host verification now
runs as part of that sign-in request before NCT redirects: a valid fresh proof
is explicitly accepted, while any refusal preserves the successful login and
leaves the independent recovery-console path available. The protected final
restart remains delayed and host-owned, so the sign-in response can finish
before the application container is restarted. No Range or sealed package was
changed; the rebuilt exact rehearsal remains open.

The fifth exact rehearsal made that sign-in result visible and exposed a real
proof-timing defect: the candidate runtime fingerprint was captured before the
installer's own stop, restart and restart-policy normalization. The fresh proof
now records the exact candidate only after all installer-owned runtime
transitions and final readiness have completed. The sign-in verifier still
refuses any change after that boundary. The disposable acceptance harness now
retains the interrupted-setup transcript when its expected root-owned resume
receipt is missing, so a future failure reports its actual setup boundary. No
Range or sealed package was changed; exact rehearsal remains open.

Fresh-install recovery handoff simplification completed in development
(2026-11-03): exact r11 images and an unsealed package bound to commit `562152d`
passed the full disposable fresh-host rehearsal: preflight, deliberate
Administrator-password interruption, exact-state `resume-fresh`, first normal
Administrator sign-in, protected final restart, retained state, independent
recovery-helper restart/access, and original evidence downloads. A separate
existing-install rehearsal preserved the independent recovery-console sign-in,
HTTPS handoff, console stop and durable host-service restart. The normal sign-in
page now explains that fresh setup is finishing, remains open while NCT restarts,
and reconnects automatically. If protected completion is refused or takes too
long, it reveals a direct Updates & Recovery action and names the exact recovery
workspace controls; the normal screen stays uncluttered until that fallback is
needed. START-HERE matches those steps. Browser inspection confirmed the clean
default sign-in view. The final host-capable regression run passed 2,492 tests
with 25 expected skips; shell validation also passed. The novice operator
returned `CLEAR` after the earlier instructions/visibility halt was corrected.
The independent reviewer then reproduced a repeat-login defect caused by the
immutable fresh-operation marker and halted the gate. Completed and obsolete
markers now receive an explicit not-applicable result, and a small completion
receipt preserves ordinary sign-in if the helper is temporarily unavailable.
The exact-package rehearsal signs in again after the protected restart and once
while the helper is stopped; both continue normally. Completing the same bound
fresh operation through the independent Recovery console now records the same
terminal enablement, so later sign-ins also continue normally with the helper
online or offline. Genuine paused same-operation refusals still lead to Recovery
verification. The independent reviewer reran 133 affected tests with one
expected skip and returned `CLEAR`.
This is foundation-only development acceptance: the package remains unsealed,
no Range was changed, and `main` remains unchanged.

Fresh-host archive identity compatibility follow-up completed (2026-11-03): the
first r10 empty-host rehearsal deliberately ran after the exact release tags had
been removed and exposed a newer Docker/containerd identity boundary that the r9
rehearsal did not exercise. Loading the normalized offline archive produces the
same immutable configuration and layers under a distribution-manifest identity,
while the release recorded only the build-time runtime identity and classic
configuration identity. The release record now includes the deterministic
distribution-manifest identity calculated from the exact archived configuration,
layer digests, media types and sizes; mutable tags and unknown representations
remain refused. The r11 rehearsal first replaced the build-time tags with the
images loaded from the normalized archive, then passed the full empty-host flow.
A separate r11 preserved-install rehearsal retained accounts, evidence, runtime
settings and independent Recovery behavior. Focused package checks passed 115
tests; the final full regression passed 2,492 tests with 25 expected skips. The
independent reviewer returned `CLEAR`. This is an isolated qualification fix for
the tested classic and containerd representations, not a universal Docker-store
claim. No sealed package, Range, retained evidence or `main` checkout was changed.

Device-authority initializer reliability hardening started (2026-11-03):
replace the existing non-atomic device collection authority and disposable
device-evidence catalog trigger refresh with one all-or-nothing initialization
boundary. Preserve the exact reviewed tables, indexes, triggers, authority rows,
catalog rows, evidence and saved schema fingerprint; this is not a schema change
or a repair path for an already damaged database. Add deterministic statement-
failure and real-process interruption regressions across both trigger sets,
including populated authority/catalog state, retry after failure, concurrent
visibility, restart and current/older-schema compatibility. Existing fingerprint
damage must continue to fail closed. Keep test setup helpers confined to disposable
fixtures and use normal startup paths for live-instance checks. The earlier isolated
preview trigger loss remains a reproduced mechanism with an unproven initiating
cause, not a retrospective production incident claim. Independent design gate:
`CLEAR`.

Device-authority initializer reliability hardening completed in development
(2026-11-03): device collection authority and the disposable current-device
catalog now refresh all six related protection/dirty-marker triggers inside one
explicit database transaction. A shared statement runner preserves that caller-
owned transaction instead of allowing the database library's multi-statement
helper to commit between drops and replacements; the catalog also owns an
all-or-nothing transaction when initialized independently. Table, index, trigger,
authority, catalog, retained-evidence and saved-fingerprint meanings are unchanged.
Twenty new reliability checks pass, covering refusal at all twelve drop/create
boundaries, populated preparing/active/deleted records and inputs, retry after a
failed cached initialization, standalone catalog rollback, concurrent reader
visibility, real child-process termination within both trigger sets, new-process
restart, enforcement guards, dirty markers, exact Phase 5 version-7 fingerprint
preservation and fail-closed refusal of a damaged saved fingerprint. The combined
schema/device gate passed 133 tests. A fresh isolated application started and
restarted over the same database with schema version 8 and a matching saved/live
fingerprint. The complete host-capable regression suite passed 2,465 tests with
25 expected skips and one existing dependency warning; all 13 host-utility tests
that fail in the application-only image passed in the correct host-test image.
Independent reviewer gate: `CLEAR`; novice read-only startup/navigation/theme/
Guide smoke gate: `CLEAR`. The earlier preview's initiating interruption remains
unproven, and this work does not silently repair a database already rejected by
its saved fingerprint. This is foundation-only development work: no package was
built, no Range was changed and `main` remains unchanged.

Retained Nmap scan deletion removal started (2026-11-03): the current Scan
History still presented individual `Delete` and bulk `Clear stored scan data`
actions even though scoped and processed scans are deliberately protected as
source evidence. Remove those misleading controls and the corresponding
scan-deletion API surface instead of offering an action that fails after the
ingestion pipeline has retained provenance. Preserve profile and schedule
removal as separate setup-management actions. Update the Operator Guide and
How NCT Works to explain that retained scans continue to support Analyze, Hunt,
Reach, Map, comparison and later correlation.

Retained Nmap scan deletion removal completed in development (2026-11-03):
Scan History no longer renders either individual or bulk scan deletion, and
the server no longer registers the scan delete-challenge, single-delete or
delete-all routes. The shared confirmation flow now accepts only profile and
schedule removal. Retained files, observations, scope context and processed
receipts are unchanged; this is removal of an obsolete destructive interface,
not deletion, migration or compaction. The page and both built-in guide layers
explain why history remains retained. Focused API, storage, guide and interface
checks passed (139 tests), Python compilation passed, and an isolated Docker
browser preview with one representative retained scan showed the normal row
actions without any Delete or clear-all control. The complete host-capable run
reached 2,443 passed and 24 skipped with one unrelated intermittent Arkime
history failure; that exact test passed in the earlier application run and in
two immediate isolated reruns. All 13 host-utility-sensitive checks that failed
under the application-only image passed under the correct host-test image. The
independent quality gate returned `CLEAR — DOCUMENTED DEVIATION` for that
explicit intermittent-test limitation, while novice review returned `CLEAR`.
The actual Range remains on its previously installed build and was not modified.

Fresh-install reliability correction started (2026-11-03): the unchanged Range
Docker host exposed a compatibility regression in the newly delivered Fresh-r1
application runtime; it was not caused by an operator change to Docker. The
resulting Fresh-r2 recovery also exposed independent installer weaknesses: the
documented check stopped before exact loaded-image admission, the same large
archive could be loaded again during installation, pasted terminal input could
be consumed as a blank password, a partially completed administrator step had
no supported fresh-resume route, and installing recovery support sent a new,
empty instance through an existing-installation pause and second sign-in flow.
Correct these as separate contracts. Detect host prerequisites and exact-image
runtime compatibility before application/storage/service mutation; reuse only
byte-exact already-loaded release images; provide measured progress and an
exact-state resumable fresh route; make password entry resistant to queued
terminal newlines without logging secrets; and simplify recovery enablement
only when a new empty installation is independently proven. Preserve all
existing-installation backup, rollback, evidence, Scope and No-Strike safety
gates. This work is development-only; sealed Fresh-r1/Fresh-r2 packages and the
actual Range remain unchanged.

Fresh-install reliability correction completed in development (2026-11-03):
`check-fresh` now loads the sealed images once, accepts both modern and classic
Docker representations of the same package-owned image identity, and exercises
both runtimes before creating NCT files, certificates, accounts, containers or
services. Installation reuses those exact images and reports six visible
progress stages. Administrator entry discards queued terminal input, supports
three matching attempts, restores terminal echo on interruption and never
places the selected password in a shell variable. `resume-fresh` is deliberately
narrow: a root-owned receipt binds the exact container, image, command, mounts,
ports, environment, TLS/bootstrap inputs and offline archive, while a separate
fail-closed check requires one expected Administrator, only the expected
fresh-install authentication history, empty retained-evidence tables and no
evidence files, including orphaned `scan-runs` files. A password that committed
before interruption is retained instead of requested again. The existing
recovery-console installation still requires its final account verification;
the proposed fresh-only simplification remains open because it needs its own
independent empty-install and rollback acceptance gate. Full regression result:
2,450 passed and 24 skipped; focused correction result: 164 passed; shell,
Python, Node runtime, real Docker standard-input and browser checks passed.
The independent quality gate returned `CLEAR — DOCUMENTED DEVIATION`: this
bounded development correction is clear, while general crash resumption,
fresh-only recovery-pause simplification, a newly sealed package and target
qualification remain separate work. No package was built and no Range system
was changed.

Device collection profile removal requirement added (2026-11-03): provide a
clear analyst action to remove an unwanted reusable network-device collection
profile from active selection. Preserve immutable profile versions and every
historical collection reference; therefore the user-facing "delete" action is
an archive/removal from future use, not physical deletion of provenance. Require
explicit confirmation, reject stale concurrent versions, and explain that
completed collections remain unchanged. Add API, browser and novice checks.

Device collection profile removal completed in development (2026-11-03): the
Device Collections profile manager now presents `Delete profile`, requires a
second explicit confirmation and offers `Cancel delete`. Changing the visible
selection cancels any armed deletion and disables change/delete actions until
the newly selected profile is applied, preventing a previously applied profile
from being removed behind a different visible selection. Confirmed removal
uses the existing immutable archive contract: the profile disappears from
future choices while completed collections and exact profile versions remain.
The Operator Guide and How NCT Works explain that boundary. Browser checks
covered cancellation, selection changes, confirmation, active-list removal and
retained archived history; Node and API/UI regression checks passed. No Range
system was changed.

Guided setup and training implementation started (2026-11-03): provide a resumable,
tutorial-style walkthrough so required collection setup is not missed. Explain
the distinction between evidence scope on each scan and the currently required
installation-wide active collection scope; reassess unnecessary duplication
without silently changing the established collection contract. Walk through
scope, Global No-Strike (including explicit review of an empty list), combined
review and a clear readiness summary. Explain how each choice is used downstream,
show progress and missing items, link disabled collection controls directly to
their unfinished prerequisite, and retain normal access to existing evidence.
Include optional tools/access guidance and a novice walkthrough before release.
The first implementation is now in progress as two selectable tracks: Prepare the
Mission Environment and Run an authorized Nmap scan. It must remain optional,
preserve the exact step when exited or disabled, resume from that step, highlight
only the specified field or control, and never perform a collection or shared-data
change on the analyst's behalf. This is development work and is not yet qualified,
packaged, deployed, or available on `main`.

Guided setup and training implementation completed in development (2026-11-03):
the hamburger now groups the existing Operator Guide and the new Guided Setup &
Tutorials control under Helper. The first two selectable tracks cover Mission
Environment readiness and an authorized Nmap workflow. They explain one step at a
time, highlight only the current field or control, retain the exact step when the
operator exits or disables tutorials, and resume without filling fields, saving
shared data, granting authorization, or starting collection. The Nmap track states
its Mission Environment prerequisite before it starts. An active tutorial reserves
the screen for its highlighted control instead of competing with the Operator Guide,
and automatically keeps that control above the tutorial panel on narrow screens.
Offline Exploit-DB reference maintenance now has one administrator workspace under
Hunt; System Health remains focused on storage, processing, recovery readiness and
resource use. The upload explanation states that a validated archive is activated
automatically, and earlier versions remain available for rollback. The dedicated
page explains its current purpose directly instead of spending operator space on a
relocation notice. Independent review found and corrected four initial reliability and
authorization defects before completion: unknown preference persistence no longer
falls back to untrusted local writes, empty server preference snapshots no longer
erase local-browser settings, delayed tutorial saves cannot reopen an exited flow,
and reference-database mutations explicitly require an administrator when account
authentication is enabled. A later account-isolation review also found and corrected
an unscoped temporary sidebar marker; cross-page restoration is now separated by the
confirmed analyst account or the distinct no-sign-in browser mode. Exact
production-function JavaScript regressions pass on the host. Focused interface and
account-isolation checks passed (96 tests with one
container-only Node check skipped and separately passed on the host). The complete
host-capable suite passed 2,445 tests with 25 expected skips. Isolated browser checks
confirmed discovery, start, exact highlighting, exit, resume, direct Hunt navigation,
and the simplified System Health page without performing scans or reference
maintenance. A novice-operator pass is CLEAR after confirming that narrow-screen
cross-page resume keeps the highlighted control and label above the tutorial panel,
temporarily closes the sidebar, restores its prior state on exit, follows an alternate
theme, retains normal guide typography and leaves a clean browser console. The final
independent quality gate is CLEAR. This remains development-only: no package was built,
no Range was changed, and `main` is unchanged.

Collection setup incident resolved (2026-11-03): after explicit operator
confirmation, recorded the chosen existing scope and retained the existing
Global No-Strike exclusions unchanged. Actual Mission Environment reported
"Ready for collection planning" and "Mission Environment review recorded".
The reloaded scan builder reported its Saved Network matches the reviewed
active scope, replacing the missing-review blocker. No scan or device contact
was launched; end-to-end network/SSH execution remains a separate test.

Actual Range collection admission diagnosis (2026-11-03): the operator reported
disabled scan controls after setting up a Saved Network. Live UI inspection
confirmed a registered Network Scope but no active collection scope or saved
combined scope/Global No-Strike review. The scan builder explicitly reported
the missing review; the independent reviewer confirmed both scan and device
collection admission require it. This is separate from the cleared update pause
and does not establish a Docker, Nmap or SSH execution failure. Await operator
confirmation before selecting the active scope and recording that review;
preserve existing exclusions and do not launch network activity as diagnosis.
Follow up on the unclear distinction between creating a scope and completing
collection setup as part of the installation/usability priority below.

Final collection-release check completed (2026-11-03): after the user reopened
the controller, a read-only check inside the actual Fresh-r2 container confirmed
normal collection mode, no recovery/update pause record, and false scan,
passive, device and local-processing pause flags. This resolves the final
controller recheck limitation in the earlier handoff below. NCT is running
and authenticated browser access is confirmed; actual mission scans/config
pulls and host reboot acceptance remain separate tests. Stop here tonight.

Fresh Range handoff (2026-11-03): the user completed administrator setup,
signed in on the actual analyst workstation, opened the independent recovery
workspace and returned to authenticated NCT Mission Environment. The user
confirmed the interface is up. Exact Fresh-r2 health and the active/enabled
real host recovery service were verified before that handoff. The final
controller recheck was interrupted when browser control detached; do not claim
an independently inspected final collection-mode value or a completed live
scan/config-pull test. Preserve the working instance. Stop further setup
changes tonight; review the installation usability and the need for the fresh
setup collection pause first next session, as explicitly requested.

Next-session priority from actual fresh setup (2026-11-03): restore a simple,
predictable installation experience before further feature work. The target's
Docker version was already in use; the newly delivered application runtime
introduced the incompatibility. Maintain that supported baseline and test it
before delivery. Address prerequisite discovery, avoid repeated image/package
transfers and loads, provide clear progress and a safe resumable setup path,
and prevent pasted console newlines being consumed as blank password entries.
The actual password mismatch was recovered by flushing queued terminal input
before invoking the unchanged password helper; the user then completed both
entries successfully. Do not redesign setup tonight. Exact Fresh-r2 is now
running, its certificate-verified health check passes, and the real host recovery
service is active/enabled. Browser sign-in and the final account-verification
collection release remain the current installation checks, not completed claims.

Fresh-r2 package qualification completed (2026-11-03): exact source
`ba2124aad40dc9f4f718c2799db35d9703a5f89d` passed 2,437 tests (24 skipped),
the clean-install/admin/HTTPS/recovery/restart/evidence-download rehearsal,
and the exact R4 GUI update, restore and controlled-failure route. The test
image adds GNU host utilities, OpenSSL and Bash only for host-wrapper tests;
the production musl image separately passed actual isolated loopback Nmap,
fping, tcpdump and script execution. Both exact new images passed default-
security thread checks on the older target Docker engine. Novice browser
checks passed prepared/unprepared evidence, original device download, themes
and Guide typography. Independent reviewer: CLEAR — DOCUMENTED DEVIATION.
Sealed Fresh-r2 ZIP: 123,687,730 bytes, SHA-256
`1ed47bd4ce9dc46610be3a848d352c178ea64cd536ace6443235e2ac7c3058ea`.
All 53 internal checksums, 48 source bindings and three transfer pieces passed;
independent exact rejoin, repeat and collision/refusal checks passed. Preserve
Fresh-r1 unchanged. Actual fresh Range installation, account/final restart and
browser acceptance are in progress; local systemd substitution is not a host
boot qualification. Main remains unchanged.

Fresh-r2 compatibility work started (2026-11-02): actual fresh target preflight
passed package checks and received the four signed offline Python 3.9 prerequisite
packages without changing system Python. Before app/storage/service creation,
the exact Debian-based Fresh-r1 image failed ordinary thread creation on the
older Docker engine; an invalid clone3 call returned EPERM. The existing pinned
musl recovery-console runtime passed the same normal-security thread test. Halt
Fresh-r1 installation and qualify a new musl application runtime, keeping the
sealed R1 package intact. Add nonmutating loaded-image admission before installer
state creation. No host security relaxation or Docker upgrade is authorized by
this implementation choice. Actual application installation remains pending.

Transfer workflow requirement started (2026-11-02): after another immediate
platform upload error, the user requested transfer pieces as the normal release
method. Produce at most 48 MiB pieces automatically for sealed full ZIPs larger
than that size, with a checksum-verifying no-overwrite join script and short
operator instructions. Preserve the sealed Fresh-r1 ZIP; the smaller transfer
set is external to its immutable contents. The configured platform size limit
is not independently known; the prior four-piece R4 transfer succeeded.

Release scope correction (2026-11-02): user needs a genuinely fresh Range, not
only an upgrade of the accepted R4 installation. Add a fresh-first offline kit
route, explicit non-destructive fresh admission and exact clean-storage shell
bootstrap/admin/HTTPS/recovery-console/restart/Evidence Library qualification.
The previous R4-only kit was not sealed or delivered. Preserve its valid update
test evidence separately; repeat exact new package gates. Standalone Docker is
the qualified install route; no Compose/Kubernetes installation claim is added.

Release preparation started (2026-11-02): Evidence Library offline Range kit.
Qualify the exact accepted Recovery-r4 GUI application-update path with unchanged
installed helper/console, retained accounts/evidence, backup restore and a controlled
failed update. Include full offline assets and internal checksums; do not imply
new qualification of older terminal installs or Kubernetes updates. Range and main
remain unchanged during preparation. Authority-initializer hardening remains a
separate open follow-up.

Release rehearsal correction (2026-11-02): actual pre-update manual device upload
exposed a navigation search gap when both source filename and device name existed.
Library titles now retain both fields so either is searchable; no retained evidence
or authority data is changed. Add a focused regression and repeat exact-package
qualification before sealing.

Packaged novice correction (2026-11-02): a legitimate saved scan without prepared
analysis returned an explanatory 409, but its status panel stayed hidden. Reveal
the loading/error panel, clear stale results and show a Scan History preparation
link without queuing or parsing. Add actual JavaScript error/success regression;
repeat final image/package gates. Missing prepared results remain distinct from
missing original evidence.

Operator usability requirement (2026-10-29): deployment and recovery are operated
by trusted personnel in an isolated environment. Favor a short GUI workflow and
avoid repeated access-code/sign-in friction where an already authenticated
operator session can safely provide the handoff. Preserve evidence verification,
tested backups, rollback, and clear completion/failure results. Simplification remains planned work; the deployed Recovery-r4 helper and console retain existing-account verification before finalizing updates.

- Latest transfer milestone: Fresh-r1 full offline ZIP prepared and locally qualified for a genuinely new standalone Docker Range installation, with Evidence Library and independent Updates & Recovery included. Actual fresh Range installation remains pending. Earlier Recovery-r4 Range acceptance remains recorded below.
- Roadmap status: Approved governing direction
- Working product expansion: NCT = Network Correlation & Triage
- Foundation branch: `foundation/evidence-engine-v2`
- Stable baseline: `main` remains the known-working baseline until phased acceptance gates are met.

> This roadmap governs future NCT development. Completed legacy release history is preserved in
> [docs/ROADMAP_LEGACY_PRE_EVIDENCE_ENGINE.md](docs/ROADMAP_LEGACY_PRE_EVIDENCE_ENGINE.md).

---

## Contents

- [Governance and status notation](#0-roadmap-governance--project-source-of-truth)
- [Mission](#1-mission)
- [Design principles](#2-foundational-design-principles)
- [Performance budgets](#3-performance-budgets)
- [Entity lifecycle](#4-entity-lifecycle-and-going-dark)
- [Data architecture](#5-core-data-architecture)
- [Storage](#6-storage-strategy)
- [Searchsploit and enrichment](#7-searchsploit-and-enrichment-strategy)
- [Processing and dependencies](#8-processing-and-dependency-model)
- [Implementation phases](#implementation-phases)
- [Cross-cutting workstreams](#cross-cutting-workstreams)
- [Product identity](#12-product-identity)
- [Development gates](#13-development-gates)
- [Development order](#14-development-order)
- [Original first implementation target](#15-immediate-next-implementation-target)
- [Definition of success](#16-definition-of-success)
- [Architecture and delivery history](#architecture-and-delivery-history)

Reading guide: use the numbered sections for the governing design, then the phases
and workstreams for scope and acceptance criteria. Dated entries at the end retain
the implementation record, validation results, deviations and limitations. Original
section numbers and historical statuses are preserved; a historical “next” target
does not replace later dated decisions.

## 0. Roadmap Governance — Project Source of Truth

`ROADMAP.md` is the governing project-control document for NCT.

All future development on this redesign must keep this file current.

### 0.1 Required updates

Update the roadmap whenever any of the following occurs:

- A roadmap step is started.
- A roadmap step is completed.
- A planned capability changes materially.
- Implementation reveals a new dependency or prerequisite.
- A feature is deferred, split, absorbed, or reordered.
- The implementation deviates from the planned architecture.
- A previously unknown limitation is discovered.
- A design decision materially changes storage, workflow, evidence meaning,
  permissions, deployment, or analyst experience.

### 0.2 Status notation

Use these status markers consistently:

- `[ ]` — Planned
- `[~]` — In progress
- `[x]` — Complete
- `[!]` — Blocked / requires decision
- `[-]` — Deferred / intentionally removed from the current phase

Completed work should not be removed from the roadmap simply because it shipped.

### 0.3 Deviation log

Any meaningful deviation must be recorded in the Architecture / Roadmap Deviation
Log with:

- Date
- Phase / capability
- Planned approach
- Implemented or revised approach
- Reason
- Expected impact
- Follow-up, if any

A deviation is not automatically a problem. The purpose of the log is to preserve
engineering rationale so future work does not accidentally undo intentional
decisions.

### 0.4 Completion discipline

A roadmap item should only be marked complete when:

1. The implementation exists on the foundation branch.
2. Relevant automated tests pass.
3. Existing behavior has not regressed within the tested scope.
4. The roadmap is updated to reflect what actually shipped.
5. Any deviation from the original plan has been documented.

### 0.4.1 Hybrid workspace loading and task ownership

Every current and future operator workspace must use a hybrid interface model:

- Reuse the shared NCT shell, visual language, common controls, and safely retained
  operator state where that reduces duplication.
- Give each hamburger task one deliberate home. Do not repeat full operational panels,
  forms, live tables, or primary actions on other tasks when a dedicated task exists.
  Other tasks may show a short status summary and an explicit link to the owning task.
- Render and request only the data required by the selected task. Load a task's heavier
  data when the analyst opens it, retain safe in-memory results for quick return, and
  refresh only information whose source may have changed.
- Start polling, elapsed-time updates, and live processing only while their owning task
  is selected and visible. Cancel timers and in-flight requests where supported when the
  analyst leaves. A safe completed read may populate that task's hidden in-memory cache,
  but it must not replace the selected task or surface an error there.
- A hidden task must not surface its errors, loading states, keyboard focus, or status
  messages in the selected task. One task's failure must not blank or block an unrelated
  task.
- Operator Guide content must explain the selected task and may point to the dedicated
  destination for related work rather than duplicating that work in place.
- New features must identify their owning task, initial data contract, refresh trigger,
  stop/cancellation behavior, and any small cross-task summary before implementation is
  accepted.

Completion requires automated task-ownership checks plus browser navigation that proves
dedicated panels remain absent elsewhere and live work stops after navigation.

### 0.5 Architecture / Roadmap Deviation Log

The complete dated record is in [Architecture and delivery history](#architecture-and-delivery-history)
at the end of this document. Requirements for recording deviations remain in section 0.3.

---

## 1. Mission

NCT began as a network characterization platform. Its next generation expands that
mission into a persistent CPT-oriented network evidence, correlation, investigation,
triage, hardening, and reporting platform.

NCT should help an analyst answer:

- What exists?
- What is reachable?
- What is configured?
- What is actually communicating?
- What changed?
- What stopped being observed?
- What does not match expectations?
- What evidence supports the conclusion?
- Where should the analyst pivot next?
- What blind spots remain?
- What hardening action should be considered?
- What should be elevated to the Crew Lead or leadership?

NCT is not intended to replace Arkime, Kibana/Elastic, Nmap, packet capture,
SIEM, IDS/IPS, or device-management platforms.

Its role is:

> Collect useful facts, normalize them, correlate them once, retain what has
> already been learned, identify what changed, expose uncertainty and blind spots,
> and make that knowledge immediately usable across the analyst workflow.

---

## 2. Foundational Design Principles

### 2.1 Ingest once, enrich once, correlate once, query many times

```text
Collect
  ↓
Normalize
  ↓
Enrich
  ↓
Correlate
  ↓
Persist
  ↓
Query repeatedly
```

Expensive work happens because evidence is new or changed—not because an analyst
opened another page.

### 2.2 Pages do not own analysis

Analyze, Hunt, Reach, Map, Dashboard, Harden, and Report Composer should read shared
persistent results. They should not independently reparse source artifacts or rerun
the same enrichment.

### 2.3 New evidence creates a delta, not a rebuild

New or changed facts proceed downstream. Unchanged facts reuse existing results.

### 2.4 Evidence sources are peers

Nmap is important but not required. NCT must support characterization from any
combination of:

- Active scan evidence
- Arkime passive traffic evidence
- Kibana/Elastic evidence
- Network-device configuration evidence
- Routing/policy evidence
- Analyst-supplied/manual evidence
- Historical retained evidence

### 2.5 Absence is not the same as negative evidence

The system must distinguish:

- Current / confirmed
- Not observed
- Closed
- Filtered
- Historical
- Not assessed
- Unavailable
- Prohibited
- Analyst asserted
- Stale / insufficient coverage

### 2.6 Preserve provenance

Every important conclusion must be traceable to its source, collection time,
analysis version, confidence, and analyst additions.

### 2.7 Constrained-resource operation is a requirement

NCT must remain usable on limited range hardware. Avoid architecture that requires
Kubernetes, Elasticsearch, Redis, or an external database cluster just to use core
features.

### 2.8 Mission data must be portable and merge-safe across disconnected sites

NCT must support geographically separated, fully offline kits that independently
collect and analyze the same mission and later exchange mission state by removable
media.

This requirement applies to new persistent mission entities immediately, even before
the synchronization engine itself is implemented.

New mission-state designs must therefore prefer:

- Globally stable identifiers rather than installation-local identity.
- Append-only revision/event history for consequential analyst and mission changes.
- Explicit provenance for site, analyst, source evidence, revision, and processing.
- Merge-safe semantics that do not rely on wall-clock timestamps alone.
- Archive/tombstone behavior where absence from an export cannot be mistaken for
  deletion.
- Idempotent replay so the same bundle can be imported more than once safely.
- Exact artifact identity through the Artifact Registry.
- Separation of mission truth from machine-local configuration, credentials, and
  presentation state.

Do not introduce new persistent mission objects that can only be reconciled by
copying/replacing the SQLite database or by applying last-writer-wins semantics.

### 2.9 Kubernetes-compatible without requiring Kubernetes

Core NCT must continue to run offline as one container on constrained Range hardware.
At the same time, new work must avoid assumptions that prevent a future Kubernetes
deployment. Runtime identity, work ownership, health, storage, configuration and
mission identity may not depend on a container name, pod name, pod IP, local process
ID or installation-local row number.

The first supported Kubernetes profile is one NCT application replica. A ReadWriteOnce
volume is not proof of one writer because more than one pod can mount it on the same
node. The profile must also enforce one replica, no autoscaling, non-overlapping
replacement and fail-closed startup when a former writer may still exist. Multi-replica
application service remains blocked until the worker, database and artifact-storage
contracts explicitly support it.

Kubernetes awareness is optional and least-privilege. A denied or absent cluster API is
reported as unavailable rather than zero. See `docs/KUBERNETES_ARCHITECTURE.md` for the
design and acceptance gates.

---

## 3. Performance Budgets

Interactive responsiveness is a design gate, not an afterthought.

| Operation | Target |
|---|---:|
| Normal page load | < 500 ms |
| Cached Analyze results | < 1 sec |
| Normal filter/pivot | < 1 sec |
| Dashboard cross-filter | < 2 sec |
| Timeline filter | < 2 sec |
| Complex telemetry query | < 3–5 sec |
| Opening previously processed evidence | Near-immediate |

Long-running ingestion/enrichment may exceed these limits, but existing completed
analysis must remain usable while background work continues.

---

## 4. Entity Lifecycle and “Going Dark”

Hosts, ports, services, routes, and communication relationships are not deleted
simply because they are no longer seen.

Each entity should retain:

- First seen
- Last seen
- Last actively assessed
- Last passively observed
- Last positively confirmed state
- Current evidence state
- Historical states
- Evidence sources
- Confidence
- Link to supporting evidence

Example:

```text
10.20.4.17 TCP/8443

First seen:            18 Sep 2026 14:12
Last seen:             27 Sep 2026 09:42
Last active scan:      26 Sep 2026 08:31
Last passive evidence: 27 Sep 2026 09:42

Active state:          Not assessed since 26 Sep
Passive state:         Not observed after 09:42
Overall:               Historical / previously observed

[ View Last Evidence ]
```

### 4.1 Last Seen must always lead to evidence

A Last Seen timestamp should link to the evidence record that established it.

If detailed telemetry has expired under retention policy, NCT retains a lightweight
evidence receipt with:

- Entity/relationship
- Timestamp/window
- Evidence source
- Import ID
- Count represented
- Original artifact provenance
- Retention status

Pinned evidence attached to an Investigation Lens, Finding, Recommendation, or
Report is protected from automatic pruning.

---

## 5. Core Data Architecture

NCT will separate data into four layers.

### 5.1 Source Artifacts

Examples:

- Nmap XML
- Arkime exports
- Kibana/Elastic exports
- Router/firewall/switch configuration
- CLI command output
- Analyst imports

Each artifact receives:

- Artifact ID
- Cryptographic content hash
- Source type
- Owner/analyst
- First imported
- Last encountered
- Parser version
- Processing status

Identical artifacts are not fully reprocessed.

### 5.2 Normalized Facts

Canonical entities include:

- Host
- IP
- MAC
- Subnet
- Port
- Protocol
- Service
- Device
- Interface
- Route
- Policy
- NAT relationship
- Communication relationship
- Observation

The application works from normalized facts rather than reparsing source files.

### 5.3 Derived Knowledge

Persist results such as:

- Searchsploit enrichment
- Service identity
- Scan comparison
- Active/passive correlation
- Reachability
- Network paths
- Timeline events
- Findings
- Hardening recommendations
- Coverage/blind-spot assessments

Each result records its inputs, dependencies, analysis version, generation time,
and current/stale state.

### 5.4 Analyst-Ready Read Models

Prepared views should support fast reads for:

- Current hosts
- Current services
- Current routes
- Current findings
- Current passive relationships
- Active/passive mismatches
- Historical changes
- Timeline events
- Evidence coverage
- Crew Lead summaries

---

## 6. Storage Strategy

### 6.1 SQLite

Continue using SQLite for structured application state:

- Users/roles
- Settings
- Saved networks
- Artifacts
- Hosts/services
- Devices/routes
- Findings/recommendations
- Enrichment cache
- Jobs
- Lenses
- Dashboards
- Tasks
- Comments
- Report definitions
- Audit/provenance

Required reliability work:

- WAL mode
- Busy timeout
- Short transactions
- Controlled write paths
- Reduced repeated initialization
- Removal of unnecessary storage initialization from normal read/API paths

### 6.2 Parquet for higher-volume telemetry

Arkime/session-style telemetry may be stored in columnar files rather than inflated
SQLite tables.

### 6.3 DuckDB evaluation

Evaluate embedded DuckDB queries over Parquet for fast local analytics without
adding another server.

No core requirement for PostgreSQL, Elasticsearch, Redis, or Kubernetes. Designs must
still preserve the future Kubernetes boundaries in `docs/KUBERNETES_ARCHITECTURE.md`.

---

## 7. Searchsploit and Enrichment Strategy

Searchsploit must not rerun per host when the same service fingerprint repeats.

Example:

```text
143 hosts → OpenSSH 9.2 → one enrichment record
 78 hosts → nginx 1.24   → one enrichment record
```

Enrichment keys should use normalized service fingerprints such as product,
version, CPE, and relevant protocol identity.

Re-enrich only when:

- Fingerprint changes
- Searchsploit dataset changes
- Enrichment logic version changes
- Analyst explicitly requests refresh

Previously valid results remain available while an update is processing.

---

## 8. Processing and Dependency Model

### 8.1 Persistent jobs

Long-running work uses a persistent job model:

- Queued
- Processing
- Complete
- Partial
- Failed
- Cancelled

One failed item should not invalidate all useful completed work.

### 8.2 Worker model

Conceptually:

```text
Web/API
  ├─ Read persisted results
  └─ Queue work
        ↓
      Worker
        ↓
     Persist
```

Keep implementation lightweight.

### 8.3 Dirty-state tracking

Example:

```text
Service analysis      CURRENT
Searchsploit           CURRENT
Arkime correlation     STALE
Route analysis         CURRENT
Hardening              STALE
```

Only stale dependent analysis reruns.

### 8.4 Analysis versioning

Persist parser/engine versions so an upgrade only invalidates results affected by
changed logic.

---

## Implementation phases

The phase numbers below retain the approved implementation sequence. Each phase keeps
its existing steps, progress records and exit criteria.

### PHASE 0 — Protect, Inventory, and Benchmark

Purpose: Preserve the stable system and establish objective baselines before
foundational changes.

#### Steps

1. [x] Keep `main` untouched as the stable baseline.
2. [x] Perform foundational development on `foundation/evidence-engine-v2`.
3. [~] Inventory current:
   - schema
   - data locations
   - scan pipeline
   - Searchsploit pipeline
   - Analyze/Hunt/Reach/Map behavior
   - device parsing
   - exports
   - background work
4. [~] Build repeatable test datasets:
   - small network
   - medium network
   - large/range network
   - TCP
   - UDP
   - combined
   - historical scans
   - device configurations
   - enrichment-heavy cases
5. [~] Record baseline:
   - CPU
   - RAM
   - disk
   - DB size
   - page load
   - query duration
   - enrichment duration
   - [x] Initial synthetic foundation storage measurements recorded in
     [docs/STORAGE_BENCHMARK_2026-09-27.md](docs/STORAGE_BENCHMARK_2026-09-27.md).
     This is not a stable-main comparison or complete Phase 0 baseline.
6. [~] Preserve old-range Docker compatibility and offline operation.

#### Exit criteria

- Stable rollback exists.
- Baseline metrics exist.
- Representative regression datasets exist.
- Current architecture is documented.

---

### PHASE 1 — Persistent Data & Analysis Engine v2

Purpose: Stop repeated analysis and create the foundation for all later features.

2026-10-04 supported-ingestion completion start: finish one durable, operator-visible
pipeline for the evidence sources NCT currently supports: manual and automated Nmap
evidence, manual device uploads, and eligible completed device collections. Completion
means each supported source has a clear retained-source status, any required explicit
Network Scope decision, durable processing with restart-safe pending/failed/retry
states, verified normalized or reusable outputs, and direct evidence receipts in the UI.
Scope-free calculations and scoped observations remain separate processing stages.
Missing scope must remain Needs scope and must never be inferred. Historical adoption
remains explicit and non-destructive. Passive collectors and physical-device identity are
later roadmap phases and are outside this Phase 1 completion boundary. The first gate is
to generalize the reviewed saved-analysis worker without weakening its existing authority,
claim, publication, or restart safeguards; subsequent gates connect intake, normalized
device evidence, current-state/Last Seen views, automatic affected-work selection, and
acceptance benchmarks.

2026-10-04 supported-ingestion acceptance view start: add one paged System
Health view derived from authoritative intake markers, scope decisions, queue attempts
and exact saved outputs in a single read-only SQLite snapshot. It must keep separate
encounters separate even when their bytes match, expose missing scope, waiting, queued,
running, failed, interrupted, blocked and completed stages, retain historical unadopted
evidence as an explicit count, and link back to the source workflow. Page loads must not
open or hash evidence files, initialize schema, enqueue work, parse source content or
publish results. Completion requires all four supported intake paths through the real
coordinator and worker, delayed-response pagination tests, restart/partial-failure and
missing-output checks, a disposable end-to-end benchmark, independent review and novice
operator browser acceptance. This gate is development acceptance for the foundation
branch; it is not Range, mission, stable-main or production-scale acceptance.

2026-10-04 currently supported ingestion development acceptance complete: the
four participating source paths now meet the bounded completion contract: manual Nmap
uploads, eligible completed Nmap scans, manual device uploads and eligible completed
device collections. System Health follows each separate encounter through retained
authority, explicit Network Scope where required, local durable processing and its exact
saved output. Ready, Processing, Needs scope and Needs attention stay distinct; failed,
interrupted, missing, malformed, mismatched and partially completed records remain visible
without weakening an earlier completed stage. Duplicate content may reuse one verified
calculation while every encounter keeps its own provenance. Older records stay in their
original history and are not included in this processing view. The status request is a
single read-only saved-metadata snapshot and does not open or hash files, initialize
storage, enqueue work, parse evidence, contact a network or publish results.

The independent gate is CLEAR - DOCUMENTED DEVIATION after two halts corrected
cross-encounter result borrowing, incomplete device provenance, terminal scan-state
presentation, malformed-record isolation, legitimate shared-result handling and changed
descriptor detection. Independent validation passed 59 tests; the focused integrity
suite passed 15 tests; UI and delayed-response checks passed 62 tests plus the
actual Node handler; and the complete Docker suite passed 1,003 tests with 4 expected
skips. The isolated live preview displayed all three present supported examples as
Ready with exact source/history links, the plainer historical-record boundary, expandable
encounter identity and contextual Operator Guide. The novice operator gate is CLEAR;
the operator understood the present Ready examples and the tested Needs scope, Processing
and Needs attention guidance without mistaking saved evidence for live network truth. The
three-repeat disposable benchmark
for exact revision `9e5b1f5` preserved separate duplicate encounters, reused their shared
device calculation, recorded 600 receipts and verified the first and last 100-row pages,
completed concurrent status reads
without errors, and kept median first/last status pages near 0.0043/0.0028 seconds. See
[the acceptance record](docs/SUPPORTED_INGESTION_ACCEPTANCE_2026-10-04.md) and
[raw benchmark](docs/supported_ingestion_benchmark_2026-10-04.json).

This completes the currently supported ingestion development-acceptance milestone on
the foundation branch. Steps 10-14 remain partial at their documented broader boundaries;
Step 15's representative Phase 0 comparison remains open. Historical bulk adoption,
general dependency rebuilding, multi-process leases/checkpoints, passive collectors,
physical-device reconciliation, broad current truth, exact device Last Seen, production
scale, Range, mission and stable-main acceptance remain later reviewed gates.

#### Steps

1. [~] Artifact hashing and deduplication.
   - [x] Content-addressed Artifact Registry schema and canonical SHA-256 store.
   - [x] Artifact observation history.
   - [x] Nmap manual imports routed through canonical artifact storage.
   - [x] Manual device-config uploads registered and deduplicated.
   - [x] Legacy raw-import download compatibility preserved.
   - [x] Register automated Nmap run artifacts after execution writers close.
   - [x] Register collected device artifacts beyond manual uploads, including completed/failed SSH, preflight, command history and accountability files.
   - [x] Existing-data backfill for retained imports and finalized scan/device evidence (upload provenance corrected; independently reviewed; 530 Linux tests passing).
   - [x] Dry-run duplicate/storage analysis and Settings / System Health storage view.
   - [x] Dry-run verification of known historical paths and registered content hashes (upload integrity and observation-backed references corrected and independently reviewed).
   - [x] Optional exact-content compaction.
   - [x] Restart-safe/resumable backfill checkpoints and persistent storage-job reports.

   2026-09-27 start: extend registration to finalized collection evidence; add
   explicit read-only storage inspection and resumable, non-destructive backfill.
   Report physical duplicate bytes separately from already-shared hard links.
   Preserve run-local paths and all existing history. Compaction execution stays
   disabled until a separate deletion/rollback acceptance gate is implemented.

   2026-09-27 completion: registry coverage, non-destructive backfill and the
   administrator Settings / System Health page are implemented. Ordinary status
   reads load the last report, while explicit dry-run/backfill actions run in the
   background. Used space counts file lengths once per device/inode; it excludes
   filesystem overhead/compression. Duplicate/reclaimable bytes exclude already
   shared hard links. Unsupported passive telemetry/pin accounting is labelled
   not implemented rather than reported as zero. Automatic pruning is disabled.

   Validation: full Docker regression suite (519 tests), focused registration and
   safety checks, and browser dry-run/backfill/repeat-run checks with duplicate
   sample evidence. Production mission data was not migrated. Optional compaction,
   pin/retention enforcement, cross-process jobs and formal scale benchmarks remain
   future gates; this does not mark Phase 1 as a whole complete.

   2026-10-03 exact-content compaction start: implement the user-requested,
   administrator-controlled storage action in Settings / System Health. The action
   must run a fresh reference and content verification, refuse all changes while
   evidence is active or any verification issue remains, and replace only a verified
   historical copy with an atomic hard link to the exact SHA-256 canonical artifact.
   Every retained path, evidence reference, filename, observation, attribution and
   logical timestamp must remain available. Non-identical content, unsafe paths,
   unsupported filesystems and changed evidence remain untouched. Interruption,
   idempotent retry, rollback-on-validation-failure, operator confirmation, guide
   wording and isolated browser proof are part of this gate. Architecture review was
   CLEAR — DOCUMENTED DEVIATION for optional single-process maintenance, with the
   operating boundary recorded in
   [the compaction contract](docs/EXACT_CONTENT_COMPACTION.md). During implementation,
   independent adversarial review halted the gate after reproducing four unsafe
   interruption cases: post-verification content changes, journal write failure,
   queued-scan dispatch during a recovery block, and substituted symbolic-link paths.
   The corrections now have exact regression coverage and passed the final gate.

   2026-10-04 exact-content compaction completion: System Health now exposes the
   confirmed Remove verified duplicate copies action after a fresh clean dry run.
   Only exact SHA-256 matches on the same filesystem with compatible ownership,
   permissions and security attributes qualify. Paths, filenames, scan/collection
   history, observations, attribution and recorded timestamps remain; the eligible
   paths share the canonical physical file and its filesystem timestamps. The UI
   freezes the displayed plan through confirmation and reports estimated file-length
   savings separately from measured free-space change. Durable per-file recovery,
   startup recovery, mutation exclusion, queued-scan deferral, strict journal-owned
   paths, symlink rejection and hash checks for every recovery state keep uncertain
   cases blocked. Automatic pruning remains disabled.

   Validation: independent reviewer CLEAR — DOCUMENTED DEVIATION after replaying
   the adversarial interruption cases; novice operator PASS before and after the
   action; full Docker suite 907 passed, 2 skipped (the container lacks Node.js);
   host Node actual-handler confirmation regression passed. The isolated browser
   demonstration compacted two 2 MiB copies, estimated 4.0 MiB, measured 3.9 MiB,
   preserved two observations and both collection paths/manifests, and left no
   eligible duplicates. This is committed development readiness on the foundation
   branch only; it is not available on `main`, Range-ready or mission-ready. See the
   [exact-content compaction operating contract](docs/EXACT_CONTENT_COMPACTION.md).
2. [~] Canonical host/service/network/device entities.
   2026-09-27 start: implement the internal host/service storage contract with
   explicit network scope and immutable artifact-backed receipts. Address endpoints
   are not physical-device identity; overlapping networks must remain separate.
   Production ingestion, network/device normalization and presentation remain open.
   Internal storage slice completed: scope-separated IPv4/IPv6 address endpoints,
   TCP/UDP/SCTP endpoints and atomic immutable assessments linked to Artifact Registry
   observations. Replay conflicts are rejected; source time stays separate from
   processing time; missing evidence does not delete history. Reviewer CLEAR —
   DOCUMENTED DEVIATION; full Docker suite 570 passed. Review also corrected
   Artifact Registry initialization after database-file replacement and froze caller
   facts before writes. See [storage contract](docs/ENTITY_FOUNDATION.md).
   Deviation: this slice models address/transport endpoints rather than claiming
   physical Host/Device reconciliation. Existing Saved Networks are editable target
   selections, so automatic scope inference and production ingestion remain deferred.
   2026-09-27 adapter start: add verified Nmap XML translation behind an explicit,
   whole-artifact `scope_id`. The adapter must validate canonical bytes, preserve
   all reported transport states and source timing/coverage, and remain off request
   paths until operator scope assignment is designed and reviewed.
   Adapter completion: canonical path, actual size and SHA-256 are verified with a
   bounded read before parsing; unsafe XML is rejected. Source scan/host epochs,
   coverage, extraction locators, `-Pn` presence and every TCP/UDP/SCTP state are
   retained. Reversed/out-of-window times, ambiguous command targets and missing
   host status remain unknown instead of being promoted. Identical bytes retain
   distinct encounter receipts without advancing source time. The initial review
   halted on time conflicts, unsafe target inference and missing-status promotion;
   re-review halted on an unbounded corrupted-file read. All findings were corrected.
   QUALITY GATE: CLEAR; full Docker suite 589 passed, independent focused
   suite 81 passed. Adapter remains internal/unwired; operator scopes, mixed-scope
   artifacts, original phase-file selection and production migration remain open.
   2026-09-27 scope-registry start: add stable operator-created network contexts
   with editable labels, optimistic versioning, immutable audit history and archive
   semantics. Scope identity must not be derived from Saved Networks, CIDRs or names;
   no ingestion route will be enabled until assignment/correction semantics are reviewed.
   Scope-registry completion: generated opaque IDs, Unicode-safe active-label
   uniqueness, transactional version checks, complete ordered audit snapshots and
   archive-only retention are implemented. Database triggers block scope deletion,
   ID/scope mutation, audit mutation and evidence inserts for missing/archived scopes.
   Exact archived replays remain idempotent; new work is rejected. Pre-registry IDs
   migrate byte-for-byte as inactive legacy contexts without rebuilding entity or
   receipt tables. Reassignment remains explicitly deferred: future correction must
   preserve the original and link a replacement rather than moving evidence in place.
   QUALITY GATE: CLEAR; full Docker suite 601 passed, independent focused
   suite 45 passed. See [network scope contract](docs/NETWORK_SCOPES.md).
   2026-09-27 operator-workflow start: expose the registry through an
   administrator-only Settings page and API so operators can create, describe,
   rename, inspect and archive scopes before evidence assignment is enabled.
   The page must state that it does not scan, contact devices, change Saved
   Networks or assign evidence; every mutation must keep version and audit checks.
   Operator-workflow completion: the administrator Settings page and same-origin
   API now support create, edit, inspect, archive and complete ordered history while
   retaining version checks, operator attribution and immutable scope identity.
   Local single-operator deployments retain access without weakening authenticated
   roles. Novice testing exposed missing create/reuse guidance, assignment limits and
   guide discoverability; the page now explains those decisions before the form and
   the Operator Guide opens by default for a first-time browser while respecting an
   explicit disable preference. Contextual help covers every scope control and the
   guide itself. Alt+P pins the active explanation without leaving its field; clear
   borders identify both the locked guide and exact field, and controls with declared
   shortcuts show them in the guide. The reviewer halted earlier revisions for stale
   archived editor state and an authenticated first-run preference gap; both were
   corrected and independently rechecked. QUALITY GATE: CLEAR; full Docker suite
   609 passed, final independent focused suite 96 passed, and live browser
   create/edit/archive, pin/follow, border, resize/dock/scroll and shortcut behavior
   passed. Evidence assignment and correction remain the next separate foundation step.
   2026-09-27 assignment-contract start: add a storage-first, observation-level
   whole-artifact assignment chain before any route or production-ingestion wiring.
   Corrections must append an immutable successor, retain the original assessment and
   link replacement assessments without changing scope in place. No CIDR, Saved
   Network, target, filename or content-hash scope inference is allowed. Database
   immutability for endpoint entities, assessments and receipts is a prerequisite;
   route/UI and adapter wiring remain halted until those invariants pass review.
   Assignment-contract completion: one append-only whole-artifact assignment chain
   now attaches each decision to an Artifact Registry observation rather than shared
   bytes. Corrections require the exact current assignment, append one successor and
   preserve the prior scope and evidence. Immutable many-to-many assessment links
   support multiple parser versions and safe future reuse. Database constraints block
   duplicate roots, branches, cross-observation and same-scope successors, archived
   destinations, legacy-assessment bypass, mismatched links, malformed provenance and
   all entity/receipt/assessment/assignment/link mutation or deletion. The first review
   halted on a direct legacy-root bypass and incomplete audit fields; both were fixed
   and adversarially rechecked. QUALITY GATE: CLEAR; full Docker suite 617 passed
   and independent focused suite 53 passed. Route/UI and Nmap adapter wiring remain
   deliberately disabled until current-assignment recheck, assessment/receipt creation
   and assignment linking can commit atomically. See
   [assignment contract](docs/EVIDENCE_SCOPE_ASSIGNMENTS.md).
   2026-09-27 operator-guidance refinement start: clarify the operator-facing hierarchy
   between a stable network scope, its named subnets, their CIDRs and individual IPs,
   including that one scope can contain multiple subnets and this page creates only
   the scope identity. Repair the shared top header so it remains anchored while the
   Network Scopes page scrolls. Make the exact Operator Guide heading reveal the
   Using this guide instructions on pointer hover or keyboard focus. Keep the closed
   disclosure completely hidden and show the instructions as a temporary overlay so
   they do not take space from the current topic.
   Operator-guidance refinement completion: the page and contextual guide now show
   scope → named subnet → CIDR → IP with a familiar AFB development example
   spanning multiple named subnets. The shared header remains anchored while
   content scrolls at desktop and narrow widths. Hovering or focusing the exact
   Operator Guide heading reveals an absolute-positioned instruction overlay; closed
   help has no visual or accessibility-tree footprint and the active topic never
   shifts. QUALITY GATE: CLEAR;
   full Docker suite 617 passed, focused UI/scope suite 61 passed, and live
   browser hover/focus/dismiss, no-layout-shift, sticky-header and console checks passed.
   2026-09-27 built-in system-guide start: add a read-only How NCT Works README
   to the hamburger menu for all signed-in roles. Explain, in operator language,
   how evidence is collected, retained, registered, observed, scoped, verified,
   parsed, correlated, analyzed and presented; distinguish current capability from
   foundation work and planned behavior. Document storage locations, evidence
   safeguards and the relationship between original evidence, metadata, derived
   results and browser-only preferences. Add a maintenance rule requiring future
   data-flow changes to update the built-in guide and its contract checks.
   Built-in system-guide completion: the hamburger menu now exposes a read-only
   How NCT Works README to local mode and every authenticated role. The guide
   explains active collection versus file upload, the ingestion pipeline, current
   Artifact Registry coverage, storage boundaries, Saved Networks versus Network
   Scopes, analysis interpretation, operator workflow, role boundaries, evidence
   safeguards and plain-language terms. Available, partly available, foundation and
   planned behavior are labeled separately. Review halted the first draft because
   exact-byte retention and processing-version visibility were described too broadly;
   the final guide correctly limits Artifact Registry coverage to registered Nmap and
   device evidence, documents the current hostname-import exception and states that
   common analysis versioning remains planned. The project operating rules now require
   future data-flow and role changes to update this operator contract and its checks.
   QUALITY GATE: CLEAR; full Docker suite 622 passed, final focused guide,
   authentication, storage, scope and UI suite 101 passed, novice acceptance was
   clear after two wording refinements, and live browser hamburger, responsive layout,
   shared shell, contextual guide and console checks passed. No architecture deviation.
   2026-09-27 assigned-Nmap coordinator start: add an internal, unwired coordinator
   that accepts only the reviewed assignment identity, resolves its observation and
   scope server-side, verifies and parses canonical Nmap bytes before the write lock,
   then rechecks the current assignment and active scope while assessment, endpoint,
   receipt and assignment-link records commit together. Exact completed replay must
   remain a no-op after later correction or scope archive; stale or archived unlinked
   work must fail without partial rows. Correction and archive races, parser-version
   separation, identical bytes in separate observations, correction back to a prior
   scope, artifact corruption and injected write failure require adversarial tests.
   Production imports, routes and operator screens remain disconnected pending this
   implementation, independent review and a later authorization/workflow gate.
   Assigned-Nmap coordinator completion: canonical verification and parsing now occur
   before a short writer transaction that rechecks the exact current assignment and
   active scope, then creates or reuses the assessment and commits endpoint, service,
   receipt and immutable assignment-link records together. Exact linked replay is a
   no-op after later correction or archive; unlinked stale/archived work is rejected.
   Database enforcement blocks direct stale/inactive linking. Tests cover injected
   rollback, corrupt/missing/changed evidence, changed-facts conflict, both orderings
   of correction/archive races, correction back to a prior scope, parser versions,
   database replacement and separate observations of identical bytes. The built-in
   guide labels this internal behavior and states that normal imports and operator
   screens do not use it. QUALITY GATE: CLEAR; full Docker suite 641 passed,
   independent reviewer suite 77 passed, novice wording review clear after the
   all-or-nothing explanation was simplified, live guide reload and browser-console
   checks passed, and no route imports the coordinator. No architecture deviation.
   Production wiring remains a separate gate.
   2026-09-27 manual-Nmap assignment workflow start: expose the reviewed foundation
   path only for exact manual-upload observations while preserving `/api/import` and
   every current analysis consumer. Add observation-level status/history that performs
   no parsing or writes; explicit initial assignment, append-only correction and
   separately retryable coordinator processing; and active-scope choices that do not
   widen administrator-only scope management. Analysts and administrators may mutate,
   viewers may inspect, and local mode uses `local-operator`; actor, parser version and
   processing scope are server-owned. Require a reason and whole-artifact confirmation,
   never preselect or infer scope, and explain that one scope may contain several
   subnets while mixed network contexts remain unsupported. The UI must recover after
   refresh or response loss, distinguish assigned-but-unprocessed from complete, retain
   immutable correction history and state clearly that current Analyze, Hunt, Reach and
   Map results do not change. Automated runs, bulk legacy migration, background jobs,
   mixed-scope partitioning and read-model replacement remain deferred. This is a
   documented temporary dual-path architecture; see the Phase 1 deviation entry above.
   2026-09-27 manual-Nmap assignment workflow completion: exact manual-upload
   observations now expose read-only durable status and history, explicit initial
   assignment, append-only correction and separately retryable atomic processing.
   The operator flow is embedded directly beneath upload in the single Import Nmap
   Evidence workspace rather than appearing as a separate navigation task. It keeps
   current Analyze, Hunt, Reach and Map results unchanged; explains whole-file scope,
   mixed-context limits, processing outputs and failure recovery; and gives viewers a
   read-only view while analysts/administrators may act. A live disposable flow covered
   import, assignment, processing, correction and reload recovery. Reviewer findings
   about permanent scope archive and planned tasking wording were corrected, novice
   feedback added the in-place processing explanation, and a live checkbox-label defect
   was corrected. QUALITY GATE: CLEAR; full Docker suite 654 passed, independent
   reviewer focused suite 106 passed, primary focused gate 99 passed, and
   `git diff --check` found no whitespace errors. The next scan-path integration is the
   explicit Saved Network-to-Network Scope association recorded under Phase 2; it is
   not CIDR/name inference and does not rewrite prior evidence.
3. [~] Separate observations from entities.
   First slice retains source observation, parser version and source-assessment time
   separately from import encounter time; no inferred current state or disappearance.
   2026-10-03 typed evidence read-model start: add a read-only Processed Evidence
   explorer inside Analyze / Changes Over Time. Operators will select one exact Network
   Scope, load bounded address/transport summaries, and expand one endpoint to inspect
   assignment, assessment, source-observation, parser, locator, presence/state and
   collection-window receipts. Primary results include only the current unsuperseded
   assignment processed by the supported Nmap parser; superseded assignments, other
   parser versions and pending corrections remain visible as separately labeled history.
   Reads must use one SQLite snapshot, perform no schema setup, hashing, parsing, cache
   writes or network contact, and preserve separate encounters of identical bytes and
   overlapping addresses in different scopes. This milestone does not select a latest
   truth, merge physical devices, calculate Last Seen, or claim disappearance.
   2026-10-03 typed evidence read-model completion: Analyze / Changes Over Time now
   provides a bounded, read-only Processed Evidence explorer by exact Network Scope.
   Operators can page through current and historical addresses, pending records and
   separate assignment/parser history, then open retained source receipts and reported
   services without loading entire evidence files into the page. The explorer labels
   source-reported presence, scan timing and coverage limits; exposes the retained source,
   assignment reason and processing details; and explicitly avoids current-truth, device,
   Last Seen and disappearance claims. Aggregate database queries replaced the original
   cross-product summary, and every expandable result is independently paged. A live
   disposable browser check covered mouse and keyboard use, specific Operator Guide help,
   small-screen layout, source/service drill-down and a clean browser console. The novice
   operator found the completed flow understandable and requested wording refinements that
   are included. QUALITY GATE: CLEAR; the full Docker suite passed 707 tests, the
   independent reviewer passed 72 focused tests, and `git diff --check` passed. Current
   state inference, Last Seen, disappearance detection and Range deployment remain later
   gates.
4. [~] Delta detection:
   - [x] Versioned coverage receipts and lifecycle eligibility reasons. Work started
     2026-10-03 after independent review halted direct lifecycle classification because
     existing receipts did not retain completion and omitted-port evidence. The new
     contract must preserve exact requested port ranges, successful completion,
     host response, host timing, aggregate omitted-port accounting and NCT multi-phase
     provenance without changing older assessment claims.
     2026-10-03 completion: `nmap-endpoints:2` now records versioned coverage receipts
     without strengthening older assessments. Receipts retain successful completion,
     exact requested protocol/port intervals, confirmed host response, host collection
     time, complete omitted-port accounting and multi-phase provenance. Missing,
     contradictory, malformed, unsuccessful, undeclared-protocol and ambiguous merged
     evidence fails closed with an operator-readable reason.
   - [x] Explicit source-record comparison: compare reported transport state for
     one address in two analyst-selected, current unsuperseded assessments within one
     exact Network Scope. Use neutral Record A / Record B labels and never infer order
     from processing time. Compare only explicit protocol, port and reported state;
     separately show source, collection-window and coverage uncertainty. Results are
     `same reported state`, `different reported state`, `recorded only in A`, `recorded
     only in B`, or `comparison unavailable`. One-sided records are missing evidence,
     not lifecycle `new`, `no longer observed`, or proof of disappearance. Validate both
     selections together in one read-only snapshot, reject stale corrections and page
     the service union. See `docs/FOUNDATION_EVIDENCE_COMPARISON.md`.
     2026-10-03 completion: Processed Evidence now lets an operator open one address,
     choose two distinct current source records as neutral Record A and Record B, review
     each file's collection window, coverage and provenance, and compare the bounded
     protocol/port union. Results are evidence-only and never convert one-sided records
     into appearance or disappearance. The implementation rejects cross-scope, stale,
     superseded and unsupported-parser selections; retains identical-byte encounters;
     keeps TCP and UDP distinct; remains viewer-readable and read-only; and pages large
     comparisons without repeated rows. Live browser checks covered two-record selection,
     same-state and one-sided results, contextual Operator Guide help and a clean final
     browser console. They also caught and corrected historical-card shared selection and
     second-selection status lookup defects before completion. The novice operator passed
     the workflow after one plain-language warning refinement. QUALITY GATE: CLEAR —
     DOCUMENTED DEVIATION; the full Docker suite passed 711 tests, the independent
     reviewer passed 76 focused tests, and `git diff --check` passed. Coverage-backed
     lifecycle categories were left unfinished by that milestone and are completed by
     the coverage-aware milestone below. Current truth, Last Seen and proof of
     disappearance remain unfinished.
   - [x] new
   - [x] changed
   - [x] unchanged
   - [x] no longer observed
   - [x] not assessed
     2026-10-03 completion: the saved-record comparison now orders evidence only from
     successful, strictly non-overlapping host collection intervals and then applies one
     state-transition table independent of whether Nmap printed a port individually or
     summarized it. Closed to open is Newly observed; open to closed is No longer
     observed; equal supported states are Unchanged; other exact differences are Changed;
     and uncertain time or coverage is Not assessed. A common-ports scan followed by a
     top-100 scan therefore marks a previously reported port outside the later top 100 as
     Not assessed, with a plain explanation that its later state is unknown. The UI also
     distinguishes an individual service row from a complete scan summary and repeats
     that these are historical labels, not live truth. Disposable browser validation
     exercised all five labels, record selection, the common-ports/top-100 case, guide
     wording and a clean browser console. QUALITY GATE: CLEAR - DOCUMENTED DEVIATION;
     the full Docker suite passed 753 tests, the post-wording focused suite passed
     95 tests, and the independent reviewer passed 137 focused plus 24 additional
     transition/order checks. The novice operator independently passed the final live
     workflow after the scan-summary explanation was added. Current truth, Last Seen,
     automatic baselines, physical-device reconciliation and proof of disappearance
     remain later gates.
5. [x] Searchsploit cache redesign.
6. [~] Persistent derived results.
   - [x] Searchsploit query results are now persisted and reused across requests.
   - [x] Cache identity changes with the active Exploit-DB dataset.
   - [x] Common immutable derived-result store and verified Nmap base-analysis adapter.
     Completed 2026-10-03 as an internal foundation boundary. The first family is
     content-addressed by verified XML bytes, declared parameters, family version and
     payload schema version. Identical bytes may reuse computation while every artifact
     observation keeps separate provenance. Publication is short, atomic and idempotent;
     corrupt payloads, forged identities, mismatched observations and unverifiable inputs
     fail closed without changing source evidence. The built-in README explains that
     this adds no new button or operator action yet. At that foundation gate,
     `scan_analysis_cache` reads remained unchanged; the production migration below now
     retires them. QUALITY GATE: CLEAR - DOCUMENTED
     DEVIATION; the full Docker suite passed 769 tests, the final focused suite
     passed 72 tests, the browser showed the updated guide in the restarted local
     preview, the novice operator passed the wording, and the independent reviewer
     reproduced and verified rejection of both alternate-parser and forged-provenance
     attempts.
   - [x] Migrate production Nmap scan analysis to verified reusable file readings.
     Work started 2026-10-03 with an explicit compatibility boundary: only the unique
     finalized `nmap_scan` observation for a run's `scan.xml` may reuse a result. The
     run-local file must still match the registered canonical bytes. Unregistered legacy
     scans parse their current XML without using the old size/time cache; page reads do
     not register or backfill evidence. The user designated the verified store as the new
     supported method, so the disposable legacy cache table is removed during storage
     initialization while historical scan XML and provenance remain intact. Older code
     can recreate an empty cache after rollback. Grouping, warnings, overrides,
     enrichment and operator-facing evidence links remain outside the reusable reading.
     Completed 2026-10-03. Analyze, Hunt, Reach and scan-comparison paths now reuse only
     exact verified terminal-run evidence. A nonterminal run can still be read from a
     stable run-local XML snapshot, but it cannot publish or reuse a result; a status
     change during calculation also blocks publication. Every registered terminal-run
     analysis verifies both the run-local and canonical copies. Changed bytes, missing or
     ambiguous observations, deleted runs and corrupt retained results fail explicitly. Warm reads
     use a consistent read-only snapshot and make no database write. The old disposable
     table is removed once at startup in an atomic, retryable migration; interruption
     rolls back the removal, historical scans and provenance remain untouched, and an
     older rollback can rebuild an empty cache from retained XML. Map and device-topology
     processing retained their specialized reader at this gate; the topology migration
     immediately below now connects that compatible interpretation to verified reuse. An
     isolated 4-file, 1,000-host-per-file benchmark measured 0.4517 seconds cold and
     0.1606 seconds warm while retaining exact-file checks. The restarted preview showed
     the final built-in guide and the preview database retained its artifact observations
     with no legacy cache table. The novice operator passed the wording. QUALITY GATE:
     CLEAR - DOCUMENTED DEVIATION; the full Docker suite passed 785 tests, the
     final focused suite passed 82 tests, the reviewer independently passed 95
     tests, and Python compilation plus `git diff --check` passed.
   - [~] Persist remaining analysis families under the common derived-result model.
     - [x] Migrate the automated Map and device-correlation Nmap topology reader.
       Work started 2026-10-03 under a documented compatibility boundary. The existing
       bytes-to-topology-host calculation will keep its current host, port, trace,
       missing-value and ordering behavior in a separate versioned result family while
       reusing the verified scan-source selection, terminal-state, integrity,
       provenance-link and publication safeguards. Map graph assembly, device interface
       matching, source labels and times, imports and the existing 200-record limits stay
       outside. Device summaries remain deferred until ordered multi-file selection,
       explicit missing inputs, semantic manifest fields, truncation parameters and
       command-history retention have a reviewed dependency contract.
       Completed 2026-10-03. Map and Network Devices now share the same registered-scan
       authority, exact run-local and canonical-content verification, immutable result
       publication and separate observation links as the base Nmap reader, while the
       topology payload remains independently versioned to preserve existing behavior.
       Older unregistered files remain directly readable until explicit backfill. After
       backfill, actual registry authority is checked even when a legacy manifest has no
       registry marker, so missing or changed retained evidence produces a visible Map
       warning or Network Devices review item instead of being silently skipped. The
       operator guide explains the distinct purposes and warning meaning. The isolated
       preview displayed the registered sample host and traceroute gateway; a second Map
       load kept one topology result and one evidence link. QUALITY GATE: CLEAR -
       DOCUMENTED DEVIATION; the full Docker suite passed 792 tests, the final
       focused suite passed 44 tests, the reviewer independently passed 49 tests,
       the novice operator passed the revised wording, and Python compilation plus
       `git diff --check` passed.
     - [~] Define and migrate the retained device-summary calculation.
       Work started 2026-10-03 with the dependency contract as the first gate. QUALITY
       GATE: CLEAR - DOCUMENTED DEVIATION. The reviewed migration is intentionally
       staged: extract a pure calculation from one frozen, ordered source snapshot and
       prove an internal verified adapter first; separately gate production reuse for
       finalized manual uploads; then migrate broader collected-device evidence. The
       contract preserves sorted `uploaded-*`, then sorted `*-config.txt`, then
       `stdout.txt` configuration priority; `stdout.txt`-first raw-output priority; empty
       versus missing inputs; dedicated command history versus configuration-section
       fallback; complete routes; current bounded presentation sections and UTF-8
       replacement decoding. Semantic inputs include vendor, ordered commands, history
       command/attempt status and the exact `output_complete is False` rule. Run identity,
       filenames and collection provenance stay outside shared calculation content.
       Registered bytes must be verified before and after calculation; page reads do not
       register or backfill legacy evidence. The existing cache and normalized command
       observations remain until every dependent path and a durable deletion/publication
       authority guard pass separate cold, warm, corruption, replacement, concurrency and
       rollback review.
       - [x] Frozen calculation and internal verified manual-upload adapter.
         Completed 2026-10-03 without changing production Network Devices reads. One
         calculation now receives a frozen text/metadata snapshot rather than reopening
         evidence during parsing. The internal adapter verifies the registered run-local
         and canonical upload, identifies semantic manifest and selection-shape inputs,
         excludes run identity and retained filenames from shared content, reattaches
         those details on return, preserves command-history line numbers, and links every
         separate upload encounter. Exact bytes reuse one immutable result; same-size/time
         changes, unreviewed extra files and mid-calculation manifest changes fail closed.
         Existing cache tables and normalized command observations are unchanged. The
         built-in guide labels this as internal groundwork with no page or operator-action
         change. QUALITY GATE: CLEAR - DOCUMENTED DEVIATION; the full Docker suite
         passed 798 tests, the focused suite passed 78 tests, the reviewer passed
         65 regressions plus 20 independent wrapper/adapter comparisons, and the
         novice operator passed the revised wording.
       - [x] Add durable collection authority and gate production reuse for finalized
         manual uploads before expanding to multi-file device collections.
         Completed 2026-10-03. Every new manual
         upload now creates a permanent preparing/active/deleted lifecycle record, atomically
         publishes its completed manifest, and returns success only after activation. Network
         Devices and the summary endpoint use the verified immutable result for active uploads;
         they do not write the old cache. Exact duplicate bytes reuse one result while each
         upload keeps separate authority and provenance. Semantic manifest changes, byte
         changes, missing authority and unsupported selection changes fail explicitly;
         presentation-only changes retain the calculation identity. Deletion records a
         permanent marker and removes disposable cache rows before local file cleanup, allows
         cleanup retry, blocks history/file access, and prevents a concurrent historical-cache
         writer from recreating deleted metadata. Upload failures after preparation are marked
         deleted and cannot silently become legacy records. Existing historical, partial and
         multi-file collections remain readable until their separate adoption gate. The first
         independent review halted the milestone after reproducing partial-cleanup retry,
         summary-text parity, misleading integrity-error and authority-transition defects; all
         four were corrected and independently reproduced as passing. QUALITY GATE: CLEAR -
         DOCUMENTED DEVIATION; the full Docker suite passed 809 tests, the final focused
         suite passed 68 tests, the reviewer independently passed 60 tests, Python
         compilation and `git diff --check` passed, and the novice operator passed the revised
         guide. An isolated live upload reached active authority, rendered in Network Devices
         on cold and warm loads without console warnings, retained one reusable result with two
         provenance links, and created no legacy-cache row.
       - [x] Expand verified authority and reusable summaries to eligible finalized
         multi-file device collections.
         Work started 2026-10-03 after commit `6a89238`. This gate reviewed the
         standard and interactive SSH finalization paths, per-file Artifact Registry
         observations, ordered configuration/raw/history selection, completed versus
         partial collection meaning, restart recovery, and compatibility with retained
         historical collections. Completed 2026-10-03. New completed, untruncated
         key-based and interactive SSH collections now activate only after NCT freezes
         the exact retained file set, role choices, content identity, analysis semantics
         and provenance, then verifies the registered result again before publication.
         File replacement before registration, during activation, after activation or on
         local retry fails closed. Successful collection and analysis readiness remain
         separate; a verification conflict can retry from retained files without device
         contact or another observation. Failed and truncated collections keep their
         evidence but are ineligible for analysis. Historical collections keep history
         and downloads and clearly state that no conversion action exists yet. Production
         reads and new collections no longer use or write the old summary cache; its rows
         and tables remain for rollback and a future reviewed migration. QUALITY GATE:
         CLEAR - DOCUMENTED DEVIATION; the full Docker suite passed 818 tests, the
         expanded focused suite passed 170 tests, and the reviewer independently
         passed 144 tests, including the activation-race reproduction. The isolated
         preview showed `Verified and ready`, loaded exact configuration/raw/history
         evidence, opened the reusable Network Devices analysis, and produced no browser
         console warnings or errors.
7. [~] Dirty-state tracking.
   - [x] Calculation-contract status for existing reusable result families.
     Completed 2026-10-03. System Health now classifies retained Nmap base analysis,
     Nmap topology and device-summary results from shared trusted versions, output
     schemas and declared settings. Exact matches are Current, known mismatches are
     Stale, and unknown, ambiguous or unreadable contracts are Unknown. The bounded,
     paged read uses no initialization or status writes, stays available alongside a
     pending database writer, rejects conflicting duplicate settings and excessive
     nesting, and ignores older page responses that arrive after newer navigation.
     Current explicitly does not claim that evidence is recent, intact or still true
     on the network. The built-in guide and derived-result contract document the same
     boundary. QUALITY GATE: CLEAR - DOCUMENTED DEVIATION; the full Docker suite
     passed 826 tests, the final focused suite passed 96 tests, and the reviewer
     independently passed 136 tests, including reordered page responses and
     malformed contract metadata. The isolated browser preview displayed all three
     supported result families, retained correct page controls, and produced no console
     warnings or errors. Source freshness, dependency propagation, queued rebuilding
     and stale-only recomputation remain open.
8. [~] Dependency graph.
   - [x] Read-only calculation inputs and source-record drill-down.
     Completed 2026-10-03 after calculation-contract status. System Health now shows
     each saved calculation's declared input roles and separately paged retained source
     encounters. The reader verifies the exact reviewed calculation contract, saved
     computation identity, manifest, immutable input rows and artifact-observation
     digests before display. Missing history, embedded history and a dedicated empty
     history file retain different meanings. Reads are administrator-only, bounded,
     do not write status, and discard older responses after an operator changes the
     selected result or role. The built-in guide and contextual Operator Guide explain
     the dependency/provenance boundary and that the view does not inspect source files,
     determine freshness or rerun analysis. QUALITY GATE: CLEAR - DOCUMENTED
     DEVIATION; the full Docker suite passed 839 tests, the reviewer independently
     passed 125 tests, and the novice operator passed the live workflow. Browser
     checks covered five-role device inputs, one-role Nmap inputs, linked source details,
     result switching, contextual help and a clean console. This remains a partial
     Step 8 implementation: the direct reverse lookup is completed immediately below;
     source-byte checks, result-to-result edges, invalidation propagation, scheduling
     and rebuilding remain open.
   - [x] Indexed reverse lookup for recorded direct input relationships.
     Completed 2026-10-03 after the forward input drill-down. System Health now lets an
     administrator start from one verified input role and inspect every saved input-row
     candidate with the same input kind and exact identity. Separate roles remain
     separate relationships; repeated source observations do not multiply them. Exact
     supported contracts must pass computation-identity, manifest, full input-row and
     provenance verification. Older or unknown contracts remain visible as unsupported
     saved-record candidates, while conflicting or dangling records fail visibly. The
     bounded deterministic query uses an additive startup index and performs no request
     writes. Plain labels, contextual guidance and the built-in guide state that this
     reports direct recorded relationships only; it does not inspect source bytes,
     predict invalidation, mark work stale, traverse indirect dependencies, schedule
     jobs or rebuild analysis. The independent review initially HALTED FOR REVIEW
     after reproducing a dangling-row pagination mismatch; counts and pages now share
     the same candidate population and the corruption fails before paging. QUALITY
     GATE: CLEAR - DOCUMENTED DEVIATION; the full Docker suite passed 845 tests,
     the final focused dependency/storage/interface suite passed 124 tests, the
     post-wording interface suite passed 63 tests, and the reviewer independently
     passed 131 tests. The novice operator passed the live workflow after internal
     role names were replaced with plain display labels. Browser checks covered artifact
     and descriptor inputs, result/role switching, opening result inputs, contextual
     help, direct-relationship counts and a clean console. Result-to-result dependencies,
     invalidation, scheduling and rebuilding remain open.
9. [~] Analysis versioning.
   - [x] Saved-calculation version inventory for migrated reusable families.
     Completed 2026-10-03 after the read-only direct dependency views. System Health now
     groups exact retained family, rule version, output format and settings; keeps
     malformed and unfamiliar contracts visible as Unknown; shows saved-result counts
     and earliest/latest calculation times; and pages the exact results in a selected
     group. Group and result reads use bounded read-only snapshots, differing settings
     never merge, and page counts describe only the displayed groups. A settings
     fingerprint is explicitly identified as an internal exact-match identifier rather
     than a readable settings summary. Live testing found and fixed a misleading stale
     input panel when switching groups. QUALITY GATE: CLEAR - DOCUMENTED DEVIATION;
     the full Docker suite passed 853 tests, the final focused inventory, storage,
     interface and guide suite passed 97 tests, and the reviewer independently passed
     97 checks before separately clearing the final expandable-guide delta. Those
     checks included malformed values, exact group selection and delayed-response
     replacement. A 20,000-result/200-group disposable check returned the first group
     page in about 37 ms and an exact result page in about 7 ms; this is a
     synthetic development check, not a production benchmark. The novice operator
     passed the live workflow after the settings-fingerprint wording was clarified.
     Browser checks covered exact group/result switching, opening inputs, automatic
     closure of old inputs, contextual help, layout and a clean console. This remains an
     inventory, not an invalidation forecast or rebuild queue; it writes no status and
     does not inspect evidence freshness. Other analysis families, upgrade handling,
     selective rebuilding and durable jobs remain open, so Step 9 remains partial.
10. [~] Persistent jobs and partial failure.
    - [x] Durable operator-requested Nmap base-analysis job for one finalized scan.
      Started 2026-10-03 after the saved-version inventory and the documented
      architecture gate. The request freezes one authoritative scan encounter, exact
      artifact identity and current calculation contract; request tokens are separate
      from shared calculation identity and encounter provenance. Attempts retain queued,
      running, completed, failed and interrupted history. Result publication, inputs,
      source link and successful outcome commit together. The operator action reads
      retained files only and never starts a scan. Queued work resumes after restart;
      at this earlier single-process gate, work interrupted while running required an explicit local retry from the beginning, without a rescan when retained evidence remained intact. Gate 6 cross-process coordination below supersedes that limit with one fenced automatic recovery attempt. Bulk requests,
      cancellation, automatic retries, automatic stale scheduling, topology jobs,
      device-summary jobs and dependency-driven rebuilds remain separate gates.
      Completed 2026-10-03. Scan History now offers Prepare saved analysis for one
      eligible finalized scan and shows queued, running, completed, failed and
      interrupted outcomes without implying collection success. System Health shows a
      bounded read-only request and attempt history. Queued work resumes after restart;
      an abandoned running attempt is retained as Interrupted. At this earlier gate an explicit retry added a new attributed attempt; Gate 6 below now permits one fenced system-recovery attempt from retained evidence. The runner rejects changed, missing, ambiguous or
      symlinked sources, frozen-contract changes, lost source authority and lost worker
      claims. Exact result/input/provenance publication and successful job completion
      are atomic; verified results may be reused across separate encounters without
      merging their jobs or source links. The independent review initially HALTED FOR
      REVIEW on publication races, false warm-reuse failures, request-path writes,
      inconsistent status snapshots and symlink traversal. All findings were corrected
      with deterministic regressions. QUALITY GATE: CLEAR - DOCUMENTED DEVIATION;
      the reviewer independently passed 139 tests, the complete Docker suite passed
      874 tests, and the final job/storage/interface/guide suite passed 126 tests.
      Live isolated-preview checks covered the operator action, local-only wording,
      successful verified-result reuse, System Health history and a clean console. Live
      testing also found that a fast completion could remain visually Running until a
      manual refresh; active jobs now refresh the complete history window already loaded
      by the analyst, while preserving older records and open scan groups. This capability
      is development-ready on the foundation branch only. The novice operator passed the
      completed/reused workflow and restart/retry guidance. Queued, interrupted and failed
      transitions are covered by deterministic tests but were not staged as live examples.


   2026-10-04 additive pipeline-queue migration completion: saved Nmap base-analysis
   jobs now run entirely from additive pipeline job, request and attempt tables. Startup
   copies any legacy queue in one transaction before workers start, preserving exact IDs,
   request tokens, attempts, attribution, timing, errors, output links and frozen contracts.
   Deterministic fingerprints, relationship and per-job history validation reject partial
   schemas, orphaned rows, missing initial requests or attempts, broken attempt sequences,
   mismatched retries and interrupted copies without writing a completion marker. Nine
   database triggers freeze retained legacy tables against inserts, updates and deletes;
   a stale old-worker publication therefore rolls back with its obsolete completion write.
   Current routes, status reads, claims, retries and completion writes use only the new
   tables. This is a partial Steps 10-11 migration and adds no new operator action yet.
   QUALITY GATE: CLEAR - DOCUMENTED DEVIATION; the reviewer independently passed
   75 tests, the focused migration suite passed 27 tests, the broader startup,
   status, interface and guide gate passed 138 tests, and the complete Docker suite
   passed 918 tests with 2 expected skips. All NCT processes sharing a database must
   cut over together. Ordinary rollback is unsafe because older code cannot see
   post-cutover work and cannot write the frozen queue; preserve the database and roll
   forward. See [the derived-result and queue contract](docs/DERIVED_RESULTS.md).

   2026-10-04 durable scoped-Nmap stage start and implementation completion: manual
   Nmap assignments and eligible completed automated scans now enter the shared pipeline
   queue instead of parsing inside the browser request. Each request freezes the exact
   encounter, artifact identity, assignment, Network Scope, parser rules and authenticated
   requester. The worker rechecks source bytes, assignment authority, active scope,
   automated run context, parser compatibility and claim ownership. Scoped entities,
   assessment, receipts, assignment link, output reference and successful attempt state
   commit together. The Analyze and Scan History interfaces show queued, running, failed,
   interrupted and completed work, refresh while work is active, and explain that local
   retry does not start a scan or contact the network. Historical automated-processing
   attempts had no trustworthy request/job identity, so startup marks any old Running row
   Interrupted once and trigger-locks that table as a read-only audit record instead of
   inventing modern jobs. New work uses only the pipeline tables. Duplicate request,
   separate encounter, stale correction, archived scope, parser-change, corrupt evidence,
   publication rollback, restart/retry, access-control and legacy-history checks pass in
   the focused Docker suites. Live acceptance exposed and corrected one cross-job status
   lookup that briefly displayed completed scoped processing as the separate saved-analysis
   result; base-analysis status now filters by its exact job type, and the interface states
   plainly when scoped evidence is ready while saved analysis is unavailable. QUALITY
   GATE: CLEAR - DOCUMENTED DEVIATION. The reviewer independently passed the original
   79-test gate and the final 48-test status-separation gate. The complete Docker
   suite passed 925 tests with 2 expected skips, the final focused suite passed 81
   tests, and the actual Scan History browser-handler regression passed under Node. An
   isolated live preview completed manual upload assignment and queued processing plus the
   completed-scan Scan History flow without network contact or browser warnings/errors.
   The novice operator returned CLEAR WITH NON-BLOCKING FEEDBACK; its wording request
   was incorporated and rechecked live. This scoped-Nmap stage is development-ready on the
   foundation branch only.

   2026-10-04 automatic supported-Nmap admission start: connect new manual Nmap
   observations and new scan runs to the durable worker without scanning timestamps or
   adopting historical evidence. New sources receive an explicit ingestion-policy marker.
   A scope assignment/correction or eligible completed-scan finalization commits a frozen
   admission intent with the authoritative source change; job creation happens afterward
   and can recover after restart. Historical unmarked evidence keeps the explicit Queue
   action. Missing scope remains Needs scope, corrections create new immutable intents,
   and an older intent may not switch to a corrected assignment or newer parser. This gate
   does not add device intake, automatic processing retries, current-state selection or
   Last Seen behavior.

   Automatic supported-Nmap admission completed 2026-10-04. New manual upload
   observations and reviewed scan runs receive an immutable policy marker, and their
   authoritative scope decision or eligible completion commits a frozen handoff before
   job creation. Startup and later worker starts recover only those marked handoffs;
   historical evidence retains its explicit Queue action, missing scope stays Needs
   scope, corrections cannot redirect older work. At this earlier admission gate failed or interrupted attempts were never retried automatically; Gate 6 below now permits a single fenced system-recovery attempt after ownership expiry while preserving the earlier attempt. A retained activity state distinguishes Waiting,
   Retrying and Paused, allowing Analyze and Scan History to refresh through bounded
   temporary storage retries and stop after a true pause. The reviewer halted the gate
   for an automatic retry collision, a hot worker-respawn loop, and two polling gaps;
   each reproduced case was corrected and retained as a regression. QUALITY GATE:
   CLEAR - DOCUMENTED DEVIATION. The complete Docker suite passed 944 tests with 2
   expected skips, the final focused suite passed 78 tests, the reviewer passed
   126 independent tests, and actual browser-handler regressions passed under Node.
   Isolated live acceptance proved a new scoped manual upload processed without Queue,
   a newly completed scan recovered its pending handoff after restart, the existing
   database gained the activity-state migration, and Scan History showed Scoped evidence
   ready with a clean browser console. The novice operator returned CLEAR. This
   automatic Nmap stage is development-ready on the foundation branch only; device
   intake, current-state selection and Last Seen remain separate gates.

   2026-10-04 automatic device-summary admission start: move new verified manual
   device uploads and eligible completed SSH collections from page-time calculation into
   the shared durable worker. Only authorities explicitly marked under the new policy
   participate. Authority activation freezes the revision, selection contract, semantic
   manifest and ordered exact inputs in a recoverable admission intent before job
   creation. The worker must atomically publish the reusable summary, provenance and
   successful attempt. At this earlier device-admission gate failed or interrupted calculations required an explicit local retry; Gate 6 below now permits one fenced system-recovery attempt from retained files. Neither path contacts the device. Device History must distinguish local source
   verification from summary processing and show waiting, retrying, paused, queued,
   running, completed, failed and interrupted states. Historical unmarked authorities
   retain their established on-demand behavior until a separate adoption gate. This
   scope-free calculation does not infer Network Scope or physical-device identity and
   does not yet create current-state or Last Seen observations.

   Automatic device-summary admission completed 2026-10-04. Every new participating
   manual upload and eligible completed SSH collection records an immutable policy
   marker, freezes its exact active authority and ordered inputs in a durable handoff,
   and is processed by the shared background worker without waiting for an analyst to
   open a page. Result publication, input records, encounter provenance and successful
   completion commit together. Duplicate content reuses one calculation while retaining
   separate encounter links. Page reads cannot calculate or attach an unrelated duplicate
   result; failed or interrupted work requires the separate local retry and never contacts
   the device. Device History reports local verification separately from background
   processing, preserves older loaded records while polling, and carries open history
   panels through refresh. The reviewer halted the gate after reproducing a pending
   duplicate that could borrow an earlier encounter's result and polling that dropped a
   26th active record; both paths were corrected and retained as actual-handler and
   end-to-end regressions. QUALITY GATE: CLEAR - DOCUMENTED DEVIATION. The complete
   Docker suite passed 957 tests with 3 expected skips, the final focused suite passed
   24 tests, the reviewer independently passed 93 tests plus the actual Device
   History handler regression, the host Node regression passed, and the novice operator
   returned CLEAR. An isolated live
   upload reached Reusable analysis complete, opened its retained Device Overview with
   two interfaces and one route, and produced no browser warnings or errors. This stage is
   development-ready on the foundation branch only. Historical adoption, Network Scope
   assignment for device evidence, normalized device observations, physical-device
   reconciliation, current-state selection and Last Seen remain separate reviewed gates.

   Scan History presentation correction completed 2026-10-03. Every retained scan is
   now catalogued under each exact recorded canonical CIDR instead of allowing older
   scans to move into a separate global history page. Opening a subnet loads its newest
   25 scans and loads older scans inside the same dropdown. Saved Network rename,
   archive or recreation does not split the same CIDR; different prefixes remain
   distinct. Multi-subnet scans appear under each exact recorded subnet with a clear
   cross-target note, while host lists and unusable legacy targets remain labelled
   fallback groups. Every row retains its original scope, snapshot, attribution and
   evidence actions. Refresh preserves the complete catalog and scan windows already
   loaded by the operator, including more than 100 subnet groups, while removing stale
   memberships and retaining concurrently loaded rows. History reads no longer create
   missing storage. QUALITY GATE: CLEAR - DOCUMENTED DEVIATION after two reviewer
   halts exposed delayed-refresh, stale-membership and 101-group pagination races. The
   actual browser-handler regressions pass, the focused Docker suite passed 95 tests
   with the Node-only handler wrapper skipped in the Python-only image, and the complete
   Docker suite passed 882 tests with the same expected skip. The novice operator
   passed the live 30-scan grouped workflow, older loading and expanded-group refresh.
   This correction is development-ready on the foundation branch only.
11. [~] Lightweight worker.
    - [x] Single-process saved-analysis runner with short atomic claims, startup recovery,
      read-only bounded status and lost-claim publication protection. This first runner
      intentionally has no cross-process lease or mid-calculation checkpoint. Broader
      multi-family scheduling, cross-process leases, progress checkpoints, cancellation,
      dependency ordering and automatic retries remain open, so Step 11 stays partial.

    2026-10-10 Kubernetes-capable architecture start: Treat Kubernetes compatibility
    as a standing design constraint without making Kubernetes a core dependency. Define
    standalone, single-replica Kubernetes and future multi-replica profiles; storage and
    rollback safety; stable runtime identity; graceful drain and restart behavior;
    provider-neutral health; least-privilege cluster visibility; scan-worker placement;
    and explicit acceptance gates before adding live resource telemetry or orchestration
    integration. The independent start review halted the first proposal until it made
    single-writer enforcement, SQLite filesystem qualification, schema-aware rollback
    and Kubernetes API allowlists explicit.

    2026-10-10 Kubernetes-capable architecture baseline completion: The roadmap,
    project operating rules and `docs/KUBERNETES_ARCHITECTURE.md` now make Kubernetes
    compatibility a standing design gate while preserving the offline single-container
    profile. They define the initial one-replica profile, SQLite storage qualification,
    non-overlapping replacement, schema-aware rollback, stable identity, graceful drain,
    provider-neutral health, least-privilege optional cluster visibility, scan-worker
    placement and the separate multi-replica acceptance sequence. Independent architecture
    gate: CLEAR after all four start-gate safeguards were made explicit. Novice wording
    review: PASS. This is an architecture baseline only; Kubernetes manifests, live
    resource telemetry, cluster status and multi-replica execution remain unimplemented.

    2026-10-10 provider-neutral live health start: Implement the first Kubernetes
    acceptance gate as an administrator-only, read-only System Health view. The local
    provider will report separately identified process and container CPU/memory,
    data-filesystem capacity, fixed database/WAL/SHM file size and bounded saved-work
    counts, with measurement source, unit, sample time and explicit Warming up or
    Unavailable states. CPU uses monotonic two-sample deltas. Health reads use fixed
    paths and a time-bounded read-only database query; they do not walk evidence,
    initialize schema, write storage, start work, benchmark the system or contact a
    network target. The browser will keep at most one request active, poll only while
    the page and panel are visible and discard delayed responses. This slice does not
    add Kubernetes API access, historical telemetry, alerts, autoscaling or a
    Kubernetes-readiness claim. Independent architecture start gate: CLEAR.

    2026-10-10 provider-neutral live health completion: Settings / System Health now
    begins with a live Performance and Reliability panel for administrators. It reports
    separate NCT-process and available Linux-container CPU/memory, data-filesystem used,
    available and total capacity, fixed SQLite/WAL/SHM file size, and queued, running,
    waiting and retrying saved work. Every measurement names its scope, source and unit;
    the first CPU sample says Warming up and unsupported or over-budget reads say
    Unavailable rather than zero. The API omits paths, environment values and runtime
    identifiers. It uses fixed file metadata, filesystem statistics and a 50 ms bounded
    read-only aggregate through NCT's shared SQLite connection policy; it never walks
    evidence or initializes schema. The browser keeps one four-second-bounded request in
    flight, polls at five-second intervals only while the page and panel are visible,
    and discards delayed responses. The page, Operator Guide and built-in How NCT Works
    guide explain that these are restart-local current samples, not retained history,
    a benchmark, an alert or network truth, and that reading them starts no scan or
    network contact. The novice operator's first pass found three wording gaps; all were
    corrected, then the normal and narrow layouts passed with the Guide open and no
    browser warning or error. The independent final gate then halted a stale-status edge
    case where a visible refresh timeout looked like an intentional off-screen cancel.
    NCT now marks prior values as the last successful sample after a failed or timed-out
    visible refresh, while hiding the panel cancels silently; an executable browser-logic
    regression proves both paths and the CPU warm-up banner separately. Final independent
    gate: CLEAR. Focused System Health/storage/guide validation passed 132 tests
    with 1 expected container-Node skip, and the same browser-logic regression passed
    directly with Node. The complete network-disabled Docker suite passed 1,220 tests
    with 15 skips. The first complete run also exposed the new module bypassing the shared
    SQLite connection helper and an unrelated timing-sensitive scope-correction test;
    the connection use was corrected, the scope test passed independently, and the clean
    complete rerun produced the reported result. Kubernetes API access, historical
    telemetry, alert thresholds and multi-replica execution remain unimplemented.

    2026-10-10 lifecycle probes start: Implement Kubernetes acceptance gate 2 with
    separate side-effect-free startup, readiness and liveness endpoints while keeping
    the existing `/health` deployment contract unchanged. Startup means required
    initialization and the compaction-recovery safety check completed; an unresolved
    compaction condition may remain safely fenced for administrator review without
    causing a restart loop, while fatal initialization or recovery exceptions still
    prevent startup. Readiness means the HTTP service can safely accept requests, not
    that every optional dependency or workload is healthy. Liveness proves only that
    the process can answer the request and performs no database, disk, worker or network
    check. The endpoints will bypass authentication-session lookup, use fixed non-secret
    response fields, return meaningful 200/503 states with no-store caching, reset state
    across failed or repeated lifespans and mark readiness false before shutdown cleanup.
    This slice does not yet prove Kubernetes traffic draining or deployment readiness.
    Independent revised architecture start gate: CLEAR after distinguishing safely
    fenced recovery from fatal startup failure.

    2026-10-10 lifecycle probes completion: Kubernetes acceptance gate 2 now exposes
    independent `/health/startup`, `/health/readiness` and `/health/liveness` checks.
    They return fixed non-secret JSON, useful 200/503 states and `Cache-Control: no-store`
    without authentication-session, database, filesystem, worker or network-target
    reads. The existing `/health` response is unchanged for current deployment tooling.
    Lifecycle state resets at each startup, fatal initialization remains failed, safely
    fenced compaction recovery preserves HTTP access while workers stay stopped, and
    readiness becomes false before shutdown cleanup. Focused authentication, route,
    recovery, shutdown-order and deployment compatibility validation passed 86 tests;
    direct isolated HTTP checks passed for all four health contracts. The complete suite
    passed 1,226 tests with 15 skips in a fresh network-disabled disposable container.
    A prior run in the long-lived preview exceeded the one-GiB phase-0 cgroup peak by
    about 4 MiB because that kernel counter retained earlier container activity; the
    exact benchmark and complete suite both passed from a fresh container. This is
    foundation-only development readiness. Kubernetes manifests, traffic draining,
    durable-storage qualification and Range validation remain open under gates 3 and 4.
    The first final review halted synchronous probe handlers because an exhausted shared
    request thread pool could otherwise delay liveness and provoke a false restart. All
    three handlers now execute directly on the application event loop, with a regression
    assertion that preserves that contract. The focused 86 tests and complete fresh,
    network-disabled Docker suite of 1,226 tests with 15 skips passed again after the
    correction. Final independent gate: CLEAR.

    2026-10-10 System Health unit-label follow-up: The first live-health display uses
    IEC binary units (`MiB`, `GiB`, `TiB`) because process, container and filesystem
    values originate as exact bytes and binary labels avoid the decimal/binary ambiguity
    of `MB`, `GB` and `TB`. This precision is less familiar to novice operators. Review
    whether the primary cards should use familiar decimal `GB`/`TB` presentation while
    the Operator Guide retains the exact byte or IEC value, and keep memory and storage
    comparisons explicit so a friendlier label does not silently change the quantity.
    Novice wording review is pending; no unit semantics have been changed yet.

    2026-10-10 bounded CPU and memory trends start: Extend live System Health with
    restart-local CPU and memory averages, highest sampled values and longest consecutive
    near-peak stretches for both the NCT process and its Linux container. A dedicated
    sampler will run every five seconds while NCT is running and keep at most 720 attempts
    per metric, representing the last hour or time since restart. Near peak means at least
    95% of the current bounded-window maximum; one qualifying sample represents zero
    elapsed seconds, unavailable or late samples break a stretch, and the threshold is
    recalculated when samples enter or leave the window. Container CPU starts a new trend
    segment whenever its allowance or measurement basis changes. The sampler reads only
    fixed process and cgroup counters, keeps its own CPU baselines, writes no history and
    performs no database, evidence or network access. This is a documented bounded
    in-memory operational-context extension to the earlier no-history limit, not retained
    telemetry, continuous recording, an alert or a benchmark. Independent start gate:
    CLEAR with fixed-size, lifecycle, unavailable-sample and wording safeguards.
    A user-directed presentation refinement replaces the earlier paragraph-style CPU
    and memory details with two compact tables limited to Current, Average, Maximum,
    and Time near max. Kernel lifetime peaks and container memory limits remain in the
    bounded administrator API response but are intentionally not added as extra table
    fields. This keeps the operational display aligned with the operator's requested
    four-value comparison rather than mixing lifetime counters into the rolling window.
    Completed and development-verified: the five-second restart-local sampler, fixed
    one-hour/720-attempt bounds, process/container CPU and memory series, allowance-basis
    resets, unavailable-gap handling, and compact four-column tables are implemented.
    Current, Average, Maximum, and Time near max now come from the same completed series,
    so Current cannot be newer than the displayed Maximum. Failed CPU, memory, or sampler
    measurements say Unavailable; only a valid first CPU counter awaiting its next reading
    says Warming up. Focused validation passed 122 tests, the isolated network-disabled
    full suite passed 1,235 tests with 15 skipped, the UI runtime regression passed, and
    live browser checks passed at normal size and 1,400 by 1,000 with the Operator Guide
    open and no console warnings, overlap, table scrolling, or page overflow. The novice
    operator returned PASS. Independent quality gate: CLEAR — DOCUMENTED
    DEVIATION for the user-directed four-column display while lifetime peaks and the
    container memory limit remain available in the bounded administrator API. This is
    committed foundation behavior only; Range, mission, Kubernetes adapter, and stable
    `main` acceptance remain later reviewed gates.
    2026-10-10 process-lifetime SQLite writer guard start: Begin Kubernetes
    acceptance gate 3A by preventing overlapping NCT application processes from opening
    the same SQLite data area. The fixed guard will live beside `analyzer.db`, use a
    nonblocking byte-range filesystem lock acquired before database configuration or
    migrations, remain held through worker and scheduler shutdown, and never be unlinked
    or replaced. Startup contention must fail closed without changing database bytes.
    Unsafe links or non-regular guard objects must fail closed; the descriptor must not
    pass to child processes. Normal shutdown, failed startup and process exit release the
    guard, while uncertain worker shutdown deliberately retains it until process exit.
    Separate-process tests are required. This does not qualify a Kubernetes storage class,
    solve older-image rollback, or establish multi-replica support. Independent start
    gate: CLEAR with these exact safeguards.
    2026-10-10 process-lifetime SQLite writer guard completion: NCT now acquires the
    fixed application writer guard before opening or configuring SQLite. Contention,
    unsafe links and non-regular guard objects fail closed without changing database
    bytes; the descriptor is close-on-exec and the guard file remains stable rather than
    being removed or replaced. Storage maintenance, scheduled-batch producers, scan
    workers and saved-analysis workers now fence admission and register their thread under
    the same lock used by shutdown. Shutdown stops the scheduler and scheduled-batch
    producers before scan children, proves each writer family stopped, and retains the
    guard until process exit whenever that proof fails. Separate-process contention,
    release, crash recovery, failed startup, repeated lifespan, start/shutdown barrier and
    producer-before-child tests passed. The clean network-disabled suite passed 1,253
    tests with 15 skipped; live preview readiness succeeded and a second process was
    rejected while the preview owned its isolated data directory. Independent quality
    gate: CLEAR. This completes application-side gate 3A only. Kubernetes manifests,
    exact storage-class lock/rename/fsync/WAL qualification, forced-termination testing,
    older-image schema protection, Range validation and multi-replica operation remain
    open. The change is foundation-only and does not alter stable `main`.
    2026-10-10 mounted-storage qualification start: Begin Kubernetes acceptance gate
    3B with an explicit administrator-run check for one candidate mounted data root. The
    check must work only inside a newly and privately created disposable directory, never
    open `analyzer.db` or retained evidence, refuse links and ambiguous or pre-existing
    workspaces, and clean up by verified directory identity without recursively inspecting
    the supplied root. It will test separate-process advisory locks, same-directory atomic
    rename plus file/directory sync, and SQLite WAL/SHM creation, separate-process writer
    contention, checkpoint, child termination, reopen and integrity. Strict time, process,
    file, workspace, child-output and report limits apply; stuck child process groups must
    be terminated and reaped. Failed, unavailable, timed-out or incomplete cleanup makes
    the result fail. The bounded JSON report will separate operator-declared storage
    identity from measured ownership, permission and filesystem facts and bind both to the
    exact tool source with a canonical SHA-256 digest explicitly labeled unauthenticated.
    A pass applies only to the exact mounted environment tested and does not approve a
    storage class or establish Kubernetes readiness. Replacement stability,
    backup/restore, node loss and forced termination remain later gates. Independent start
    gate: CLEAR with these safeguards.
    2026-10-10 mounted-storage qualification complete: Added the explicit Linux
    administrator tool and operator instructions for testing one exact candidate mount.
    The complete run is controller-bounded and fail-closed. Workers remain bound to open
    root/workspace descriptors plus a private marker, child process groups terminate if
    their orchestrator exits, and cleanup refuses changed identities or unexpected
    objects. Separate processes verify advisory-lock contention and release, acknowledge
    the preexisting value and every one of 64 same-directory replacements, continuously
    watch the replacement interval for missing, partial or unexpected bytes, and verify
    WAL/SHM creation, rejected concurrent SQLite writing, a non-busy truncated checkpoint,
    exact reopened rows and integrity. Reports bind the declared storage identity,
    measured ownership/permission/filesystem facts, exact schema/tool source, outcome and
    exit code to an explicitly unauthenticated canonical digest. Negative tests cover
    links, pre-existing or escaped workspaces, lock failure, timeouts including repeated
    shutdown timeout, changed worker markers, path replacement, altered/self-consistent
    reports, cleanup refusal, bad checkpoint facts and a deliberate unlink-pause-rename
    fault. Focused isolated Linux validation passed 22 tests; a live disposable
    container run passed with 65 synchronized replacement observations, more than 20,000
    continuous observations, exact SQLite reopen/integrity, and confirmed cleanup. Final
    isolated Linux regression validation passed 1,275 tests with 15 skipped and one
    existing dependency deprecation warning.
    Independent completion gate: CLEAR. This is foundation-only acceptance evidence
    for gate 3B; it does not qualify a Kubernetes storage class or establish Range,
    mission, multi-replica or stable-`main` readiness.
    2026-10-10 single-replica analysis package start: Begin Kubernetes acceptance
    gate 3C with a three-package, provider-neutral renderer. The first package creates
    the exact ReadWriteOnce claim. The second creates a one-shot qualification Job
    bound to the immutable claim and bound-volume UIDs. The third requires the
    separately supplied unauthenticated report digest and rejects any mismatch in report
    schema, tool source, namespace, claim, immutable claim UID, immutable bound-volume
    UID, storage class, requested size, access mode,
    numeric user/group, checks, cleanup or outcome before rendering NCT. The web profile
    uses one `Recreate` replica, forced local authentication, a temporary password-file
    bootstrap Secret reference, secure cookies, bounded resources, lifecycle probes, no
    API token or RBAC, a read-only root filesystem and no Linux capabilities. Per the
    independent start review, this first web profile is analysis only: Nmap, scheduled
    execution, SSH device contact and packet capture are disabled in the pages, direct
    routes and startup scheduler/scan-worker recovery. Import, upload, local processing,
    evidence review and portable package creation remain available. The renderer never
    calls `kubectl` or accepts Secret values; it rejects oversized inputs and output.
    Enabled schedule creation and schedule activation are rejected server-side in the
    analysis-only profile while pause, edit, and delete remain available. Ordered
    HTTPS, bootstrap-removal, storage,
    upgrade and acceptance instructions must pass novice review. This is a start record;
    gate 3C remains open pending focused, full-suite, live browser, container-image and
    independent completion validation.
    2026-10-10 novice completion correction: The first live novice pass found four
    operator contradictions after the security review cleared: System Health made the
    optional cluster-health adapter look like the deployment itself was unconfigured;
    scan status still called the analyzer available; the runbook did not define its
    Kubernetes prerequisites and terms; and the HTTPS step lacked an explicit handoff.
    Rename the adapter status, make analysis-only active-scan and paused-schedule text
    explicit, and add copyable variables, definitions, prerequisites, registry notes,
    and a concrete HTTPS administrator handoff before repeating the completion gate.
    2026-10-10 single-replica analysis package complete: Gate 3C now provides three
    bounded packages: claim creation, a one-shot qualification Job tied to the immutable
    claim and bound-volume UIDs, and a one-replica analysis-only Deployment that accepts
    only the matching passing report. Replacing either storage object requires a new
    qualification. Enabled schedule creation, schedule activation, Nmap, SSH collection,
    packet capture, scan-worker recovery and scheduler startup are refused while import,
    upload, retained-evidence processing, analysis and portable package creation remain
    available. The final image ran the qualifier as user/group `10001:10001` with every
    check and cleanup passing; the renderer produced the expected UID-bound resources;
    the post-bootstrap read-only-root preview restarted without bootstrap credentials;
    and live System Health, scan, schedule and device pages showed the deployment limits
    without layout or console faults. Final isolated Linux validation passed 1,296
    tests with 15 skipped and one existing dependency warning. Independent quality
    gate: CLEAR. Novice-operator gate: CLEAR. This completes the foundation-only
    gate 3C package; it does not claim a cluster apply, HTTPS installation, backup or
    restore proof, Range readiness, mission readiness, multi-replica safety or availability
    on `main`. Those remain later Kubernetes acceptance gates.
    2026-10-12 Kubernetes recovery gate 4A start: Reconcile the Kubernetes
    architecture status with completed Gate 3C, then begin the first bounded Gate 4
    slice: cold backup plus isolated restore verification. This administrator workflow
    must prove the NCT writer is stopped, retain the exact qualified source identity,
    store the backup outside the live data claim, reject unsafe files and nonempty restore
    targets, create a hash-backed manifest, restore into a separate empty target, and
    verify database integrity and retained evidence without changing the live source or
    backup. System Health may report readable readiness and recorded verification
    results, but it must not expose a novice-facing restore action. Forced termination,
    rescheduling, node loss, upgrade, and compatible rollback remain separate Gate 4
    slices. Independent start review and novice-operator review are required before this
    slice can be called complete.
    2026-10-12 Kubernetes recovery gate 4A foundation-package completion: The
    administrator package now renders bounded non-root cold-backup and isolated-restore
    Jobs for three separately qualified storage identities. Backup requires the existing
    stopped-writer lock, rejects saved active work, captures the source through protected
    file handles, creates and verifies the archive before SQLite validation can change
    the private validation copy, checks free capacity for the temporary snapshot plus
    uncompressed archive, and durably commits the manifest and detached receipt. Restore
    requires the separately retained receipt digest, read-only backup storage and a
    different empty qualified target; it validates bounded paths, types, modes, hashes,
    database integrity, table/schema baselines, registered artifacts, observations and
    supported retained-evidence references, then writes a Kubernetes termination receipt.
    The runbook now includes exact stop, identity, capacity, backup, restore, same-image
    startup, existing-account sign-in, evidence-download, shutdown and safe source-return
    steps. System Health and How NCT Works explain the boundary without exposing a restore
    button. Hard-linked source paths are deliberately restored as separate byte-identical
    regular files, and SHA-256 digests provide integrity evidence rather than authenticated
    signatures. Focused primary validation passed 119 tests; the full isolated Docker
    suite passed 1,321 tests with 15 skips and one existing dependency warning; a real
    non-root UID/GID 10001 container wrote the bounded termination receipt; independent
    reviewer validation passed 158 tests and returned CLEAR — DOCUMENTED DEVIATION;
    novice-operator review returned CLEAR. This is a foundation-only implementation
    package. Gate 4A remains started until the exact-cluster backup, isolated restore,
    application startup, sign-in and retained-evidence exercise succeeds. It does not
    claim Kubernetes, Range, mission, upgrade, node-loss, rollback or `main` readiness.
    2026-10-12 Kubernetes failure/replacement gate 4B start: Begin the bounded
    single-replica failure-acceptance package on an isolated Gate 4A-restored target.
    The package must prevent automatic replacement while node loss is ambiguous, prove
    writer-lock contention and release without opening SQLite, retain queued and running
    processing truth across abrupt termination, compare cold database and retained-
    evidence baselines, and bind each scenario to the exact image, deployment, storage
    identities and qualification evidence. The four acceptance exercises are forced
    process termination, Recreate replacement, controlled two-node rescheduling and
    externally fenced node loss. Ambiguous node loss deliberately requires independent
    administrator fencing and storage-detachment proof before replacement; automatic
    failover is not accepted because ReadWriteOnce, Recreate, a missing Pod object and
    the application lock do not independently prove the old node stopped writing.
    Local development can complete and test the package, but only exact-cluster exercises
    can complete Gate 4B. Independent start review: CLEAR — DOCUMENTED DEVIATION.
    Gate 4B quality-gate correction in progress: The first completion review halted
    the package because its receipt did not yet prove replacement ordering, externally
    fenced node loss, old-attachment detachment, mandatory retry and intake attribution,
    private-copy cold inspection, the actual Gate 4A restore receipt, full lock/runtime
    identity, bounded durable recording, or the complete operator command and permission
    sequence. The corrected package now requires a verified Gate 4A restore receipt,
    copies the locked tree into bounded temporary storage before opening SQLite, binds
    structured single-writer events to old/new Pod, node, generation and distinct
    attachment identities, hashes retained provider fencing/detachment records, requires
    one Running job, one Queued job, one pending intake intent and exactly one completed
    retry, and requires pre-replacement lock release for rescheduling and node loss.
    The runbook now includes namespace permission preflight, explicit denied application
    permissions, identity refresh, every snapshot phase, retained-evidence download,
    orchestration schema and final verifier inputs. The novice review confirmed the
    corrected runbook order but halted on generic disclosure guidance; dedicated cold-
    recovery and failure-instruction Guide entries now explain that opening help performs
    no action and that node loss requires independent fencing and detachment. A second
    independent review then halted on the physical handoff sequence, fence-before-stop
    ordering, retained cluster observations and impossible pre-replacement Pod binding.
    The package now establishes and identifies the destination attachment before an
    isolated destination lock probe, explicitly omits a future Pod identity from that
    receipt, starts the replacement only after the probe passes, and records node loss as
    readiness loss, external fencing, confirmed writer stop, old detachment, destination
    attachment, lock proof and replacement in that order. A mandatory hashed live
    cluster-observation log now backs event times, Pod identities, Ready/writer maxima,
    attachment movement and health evidence; the operator steps include both lock probes,
    identity refresh, observation capture and bounded verifier inputs. A third review
    then halted on the controlled-reschedule generation change, loss of the destination
    attachment when a one-shot probe exits, contradictory stale attachment/Pod states,
    independently generated health timestamps, and limits checked only after hashing.
    The destination probe now holds the mounted volume for a bounded period after
    releasing the writer lock, remains present until the same-node replacement is Ready,
    and is then removed. The verifier binds its pre-scale generation and requires the
    exact controlled scale transition, rejects active old or extra attachments and a
    retained old Pod, requires one captured time per event across health and observation
    records, and rejects oversized or cumulatively excessive files before streaming past
    the allowed boundary. Adversarial tests cover those states. Focused isolated
    validation currently passes 117 tests. Independent quality gate:
    CLEAR — DOCUMENTED DEVIATION. Novice-operator gate: CLEAR. The retained
    cluster/provider records and SHA-256 bindings detect changes but are not authenticated
    signatures and still require human review; local tests cannot prove physical fencing,
    CSI detachment, scheduler behavior or node recovery. The full isolated Docker suite
    passed 1,337 tests with 15 skips and one existing dependency warning. This
    completes the foundation-only Gate 4B package; Gate 4B itself remains started until
    all four exercises pass on the exact qualified cluster. It does not claim Kubernetes,
    Range, mission, multi-replica or `main` readiness.
    2026-10-12 Kubernetes guarded upgrade/rollback gate 4C start: Add the missing
    image-owned schema compatibility contract and persistent migration ledger before
    testing any candidate image. The old Pod must be gone and its writer released; a
    verified Gate 4A backup tied to the exact old image and build must exist before the
    candidate can write. Preflight must bind exact old/new image and runtime identities,
    build contracts, Deployment generation, Pod, node, attachment, PVC/PV and storage
    qualification, then reject active work, incomplete migration, changed evidence or
    ambiguous compatibility. Direct rollback is fail-closed and may occur only when the
    old image itself proves it can read and write the exact resulting schema, layout and
    migration plan. Otherwise preserve the upgraded claim, restore the backup into a
    different empty qualified target, and make the backup-time data boundary explicit.
    System Health and the Operator Guide explain status and next steps without exposing
    upgrade or rollback controls. Independent architecture start gate: CLEAR —
    DOCUMENTED DEVIATION. Novice start gate: HALTED FOR REVIEW until the direct
    versus restore decision, administrator-only boundary, exact order and data-loss
    warning are explicit; those findings are required completion criteria.
    2026-10-12 Kubernetes guarded upgrade/rollback gate 4C administrator package
    complete: Application startup now publishes an image-owned schema contract,
    records resumable migration attempts, and remains unready until its exact migration
    plan completes. The preflight and final verifier bind immutable old/new images and
    runtime IDs, builds, schema and data-layout contracts, Deployment generations,
    Pod/node/attachment identities, source and backup PVC/PV identities, storage
    qualification, cold inventories, retained evidence, record counts, access checks,
    downloads, restore receipts, and a strictly ordered lock/cluster/event timeline.
    Compatible direct rollback is permitted only when the old image's own contract
    authorizes the exact resulting schema and migration plan. Every other path preserves
    the candidate claim and verifies a Gate 4A restore into a distinct empty qualified
    target. A failed candidate requires measured Pod/runtime/health evidence and cannot
    relabel a healthy completed migration. Ready, failed, and stopped observations derive
    writer ownership from attested lock probes independently of Pod readiness; the web
    check records measured HTTP results and fails before writing a success receipt when
    sign-in, health, or evidence download fails. The package is the first Gate 4C-capable
    baseline; earlier images remain Gate 4A restore-only. Focused isolated validation
    passes 183 Kubernetes, schema, writer-lock, health, and UI tests. The complete
    isolated Docker suite passes 1,379 tests with 15 skips and one existing
    dependency warning.
    Independent quality gate: CLEAR — DOCUMENTED DEVIATION. Novice-operator gate:
    CLEAR after fail-closed web-check, independent writer measurement, accepted active
    probe phases, and copyable recovery steps were verified. The administrator package
    is complete on the foundation branch; Gate 4C itself remains started until compatible,
    restore-required, and failed-candidate exercises pass on the exact qualified cluster.
    Local tests cannot prove Kubernetes scheduling, CSI behavior, or authenticate
    administrator-collected external records. This does not claim Range, mission,
    multi-replica, `main`, or exact-cluster readiness.
    2026-10-12 Kubernetes health-adapter gate 5 start: Add an optional,
    namespace-scoped, read-only cluster-health provider without making Kubernetes a
    core dependency. The adapter must query only the configured NCT Deployment,
    ReplicaSet, and Pod labels; return only coarse non-secret counts and readiness;
    enforce strict request-time, response-size, and item-count limits; and show denied,
    missing, malformed, oversized, or timed-out access as Unavailable rather than zero.
    Metrics API access is a second explicit opt-in and must remain separately
    unavailable when absent. The standalone local provider remains authoritative and
    unchanged when the adapter is disabled or unavailable. The generated deployment
    may receive only a dedicated namespace Role and ServiceAccount for the selected
    opt-in; it must not read Secrets, ConfigMaps, logs, exec endpoints, unrelated
    objects, or other namespaces, and it must not inspect, use, or return arbitrary
    annotations received in bounded Kubernetes objects. System Health and the
    Operator Guide must explain the distinction between application health, Kubernetes
    workload status, and optional resource metrics. Independent security/architecture
    review and novice-operator review are required before completion.
    2026-10-12 Kubernetes health-adapter gate 5 foundation-package completion:
    NCT now keeps its application Pod token-free and reads only the adapter's bounded,
    sanitized status over a fixed internal service name. The separately rendered
    adapter follows the exact Deployment-to-ReplicaSet-to-Pod ownership chain, rejects
    mismatched or excess objects, disables redirects and environment proxies, verifies
    the mounted cluster CA, and enforces a 2.5-second total deadline plus request,
    response-byte and item-count ceilings. Concurrent refreshes share one sample;
    expired waiters fail Unavailable rather than receiving stale status as current.
    Ready counts require both a Running Pod and Ready=True. Metrics remain a separate
    opt-in and incomplete Pod coverage withholds CPU and memory values instead of
    displaying zero. System Health distinguishes Not configured, Available, Partial and
    Unavailable, retains the last successful application-session sample, and provides
    dedicated hover/focus guidance for Deployment counts, resource measurements and
    terminology. The generated administrator runbook verifies required exact-object and
    list permissions as well as denied Deployment-list, Secret, ConfigMap, watch, logs,
    exec and all-namespace access. Focused validation passes 128 tests with 1 skip;
    the complete isolated Docker suite passes 1,406 tests with 15 skips and one
    existing dependency warning. The disposable standalone preview passed readiness,
    table-order, horizontal-overflow, contextual-guide, polling and browser-console
    checks. Independent quality gate: CLEAR — DOCUMENTED DEVIATION. Novice-operator
    gate: CLEAR. The completed foundation package is available only on
    `foundation/evidence-engine-v2`; exact-cluster RBAC, namespace isolation, API path,
    Metrics API, timeout and truncation exercises remain required before Gate 5 itself
    can close. This does not claim Kubernetes, Range, mission, multi-replica or `main`
    readiness.
    2026-10-12 cross-process coordination gate 6 start: Add database-authoritative
    expiring ownership, database-time renewal and monotonically increasing fencing for
    saved background work without weakening the existing one-process application writer
    guard or enabling multiple web replicas. A final state change or visible result may
    publish only when the same transaction proves the exact operation, opaque lease,
    runtime owner and fencing epoch are still current. A superseded worker may calculate
    only in private staging and may not publish, replace shared files, remove another
    owner's files, or mark work complete. Replace blanket startup interruption with
    lease-aware recovery: an unexpired owner remains Processing; expired pure analysis
    may start a new protected attempt from immutable retained evidence; the interrupted
    attempt stays in history. Nmap scans and device contact never move automatically
    because expiry does not prove the former network activity stopped. Compaction,
    backfill and migrations enter recovery-required after uncertain ownership and never
    auto-take over. Scheduler work requires durable unique occurrences and chunk claims,
    not only a leader lock. The first package will implement and separately test the
    common lease/fencing contract, derived-analysis recovery and storage-maintenance
    exclusion while retaining the analysis-only Kubernetes collection boundary; scan,
    schedule and interactive collection coordination remain fail-closed until their
    dedicated work-family package is complete. Default analyst views use Waiting,
    Processing, Recovering after restart, Ready, Needs attention and Stopped for safety;
    lease details stay in an administrator disclosure. Independent architecture start
    gate: CLEAR — DOCUMENTED DEVIATION because Gate 6 can prove coordination
    semantics with separate processes but Gate 7 must still select and validate shared
    database and artifact storage before any multi-replica deployment. Novice start
    gate: CLEAR with the plain-language status and no-force-unlock requirements.
    2026-10-12 cross-process coordination gate 6 implementation/review correction:
    The common database lease now binds one opaque operation identity, runtime owner,
    database-time expiry and monotonically increasing fencing epoch. Derived-analysis
    claims publish their result and release that exact lease in one transaction. Startup
    preserves a current owner, retains an expired attempt as Interrupted, and creates one
    separately attributed system-recovery attempt from immutable retained evidence. A
    mismatched current lease is an integrity conflict: the attempt becomes Needs
    attention without releasing or replacing the different live owner. Storage
    maintenance uses the stricter recovery-required policy. Every shared compaction
    replace, recovery cleanup, recovery-block clear and terminal status publication now
    holds the SQLite writer lock and the exact lease fence for the whole filesystem
    mutation; a stale worker leaves recovery material intact and publishes no terminal
    status. Separate-process races and loss immediately before replace, cleanup and
    status publication are deterministic regressions. Gate 4B failure evidence advances
    to schema version 2 so a recovery claim must contain the exact lease key, opaque
    identity, owner, epoch and chronological acquired, expired and released events;
    missing, mismatched, duplicate and stale evidence is rejected. This evidence-format
    revision is a documented deviation from the earlier attempt-row-only receipt because
    those rows could not prove fencing. System Health remains fail-closed when safety
    status is unavailable, uses Waiting, Processing, Recovering after restart, Needs
    attention and Stopped for safety, and keeps collection-lifecycle wording distinct.
    The final focused storage, work, recovery-evidence and interface suite passes
    189 tests. A real saved-work lifecycle regression additionally proves that one
    database clock orders claim, expiry, recovery, release and terminal publication.
    Exact-content backfill now stages privately and publishes canonical bytes,
    observations and checkpoints under one still-current fence. An uncertain commit
    stops the whole maintenance run, retains a recovery-required marker and does not
    continue to a later file. Normal compaction may report Processing while its exact
    owner remains current; the same marker becomes Stopped for safety after ownership
    is lost. The intake table now gives one plain-language overall status and a separate
    next action without hiding its detailed processing stages.
    2026-10-12 Gate 6 benchmark-harness deviation: The Phase 0 command-line
    integration tests run late inside one long-lived pytest container, so that
    container's cumulative cgroup memory high-water mark includes unrelated earlier
    tests. Those integration tests now explicitly record runner-process-lifetime peak
    memory. Such reports are marked ineligible for formal Phase 0 acceptance. The real
    benchmark default remains fresh-container cgroup-v2 `memory.peak`, and both formal
    summarizers reject any process-lifetime report and bind the accepted memory scope
    and method into comparison identity. The correction is verified by 26 focused
    benchmark tests.
    2026-10-12 cross-process coordination gate 6 first-package completion: The
    complete isolated Docker suite passes 1,430 tests with 15 skips and one existing
    dependency warning. The disposable preview completed a storage dry run without
    removing evidence; System Health displayed current resource tables, distinct saved
    work states, the background-work safety guide target and corrected intake status,
    with no browser warning or error. Independent quality gate: CLEAR — DOCUMENTED
    DEVIATION. Novice-operator gate: CLEAR. The common contract,
    retained-evidence analysis and storage-maintenance package is complete on
    `foundation/evidence-engine-v2`. Overall Gate 6 remains open: active Nmap,
    scheduled scans and interactive device contact still require dedicated
    work-family coordination before the gate can close. Gate 7 must then select and
    qualify shared database and artifact storage before any multi-replica deployment.
    No Range, mission, `main`, multi-replica, scan-transfer, schedule-transfer or
    device-contact-transfer readiness is claimed.
    2026-10-12 cross-process coordination gate 6 network-contact package start:
    Extend the common database-time lease and fencing contract to active Nmap,
    scheduled occurrences and interactive device contact. Every attempt requires one
    durable identity, opaque owner and fencing epoch. Unstarted work may move after
    expiry; once Nmap, FPING, tcpdump, SSH, SCP or another network-contact phase starts,
    expiry becomes Needs attention and never authorizes automatic resume or transfer.
    Cancellation remains requested until the owning worker proves every child process
    stopped. Final status, evidence registration, authority activation and lease release
    must publish together under the current fence; a stale worker may retain partial
    files but cannot label them complete. Scheduled occurrences must freeze exact scope,
    profile, exclusions, chunks, actor and due time under a unique durable key, prevent
    duplicate dispatch, bound missed occurrences and pause later work after an ambiguous
    active chunk. Interactive passwords remain memory-only and owner-bound. Kubernetes
    active collection remains disabled until placement, privileges and credential
    routing are separately proven. Start quality gate: CLEAR — DOCUMENTED DEVIATION.
    The first correction removes legacy automatic scheduled-batch resume: restart now
    pauses the occurrence for review and requires an explicit new occurrence.
    2026-10-12 Gate 6 network-contact restart/operator correction: The novice
    walkthrough halted this subgate because waiting scans did not disclose their
    post-restart behavior, interrupted scan and schedule states exposed internal labels,
    active cancellation did not show its pending state, device password/contact records
    could remain falsely active after restart, and the Schedules table could force
    page-wide overflow. Waiting scans now state that they remain saved and may contact
    the network automatically when capacity returns. Cancellation intent is retained in
    a separate database control row that an older progress-manifest write cannot erase,
    is visible as Cancelling, is polled by the owning worker even when the request came
    through another process, and a Global No-Strike change writes the same durable stop
    signal before notifying a local worker. Interrupted scans and schedule
    occurrences show Needs attention and explicitly never resume; enabling or running a
    recovered schedule starts a new occurrence. Startup converts saved device records in
    Running or Waiting for password to Interrupted, removes any unexpected credential
    fields, and leaves partial files unregistered until an administrator proves the old
    SSH/capture process stopped and the files are stable. Recovery rejects mismatched,
    escaping or symlinked collection paths before writing. Device contact stays separate
    from retained-file analysis in Collection History. Every restart-interrupted
    schedule enters review-required, even when it was already paused; re-enabling closes
    the old occurrence and prepares a new one instead of resuming old chunks. The
    schedule table now owns its horizontal scroller. A Global No-Strike addition and
    every affected active-run cancellation now commit in one transaction; a fault on
    the second cancellation write rolls the exclusion, every control row and every
    audit event back before any local worker is signalled. Scan History no longer
    claims that an old scanner or capture process stopped during restart. Its page and
    contextual Guide both require administrator verification before partial files are
    trusted. The Active Scans, Schedules and Device Collection Guides now carry the
    same restart and network-contact boundaries shown on their pages. Focused
    Linux/Docker validation passes 119 tests with 2 skips; the final interface
    subset passes 83 tests with 1 skip. The complete isolated suite passes 1,437
    tests with 15 skips and one existing dependency warning. The fresh disposable
    preview rendered Scans, Schedules and Device History with the Guide open, no
    page-wide overflow or header displacement, and no browser warning or error.
    Independent quality gate: CLEAR. Novice-operator gate: CLEAR. This
    correction does not close Gate 6: durable occurrence/chunk claims and fenced
    active scan/device publication remain in progress.
    2026-10-12 Gate 6 durable scheduled-occurrence package start: Replace the
    mutable schedule-batch counters and process-local singleton with immutable
    schedule-definition identity, one idempotent occurrence per definition/due time,
    and ordered durable chunk records. Occurrence creation must freeze the exact
    resolved targets, scope decision, profile, schedule/global exclusions, interface,
    timeout, fallback/capture policy, actor, due time and chunk plan; atomically
    advance recurring cadence; converge across competing processes; and coalesce
    downtime into at most one bounded catch-up while retaining its missed-time count.
    Completed chunks never reopen. Ambiguous or post-contact work becomes Needs
    attention and blocks later work; enabling a schedule creates future occurrences
    and never resumes an interrupted one. Operators see Schedule, Occurrence and Chunk
    as separate concepts, plain states and explicit future-contact effects. Schema
    compatibility advances so an older image rejects the new tables. Quality gate:
    CLEAR — DOCUMENTED DEVIATION for implementation start. This package may
    establish and test durable preparation, claiming and recovery, but cannot claim
    transferable scheduled network execution until the active-Nmap subpackage binds
    one scan run, records contact start and publishes terminal evidence under the same
    current fence. Kubernetes active collection remains disabled through that gate.
    2026-10-12 Gate 6 durable scheduled-occurrence and active-Nmap completion:
    Immutable definition versions, idempotent occurrences and ordered chunk records now
    replace mutable batch resume. Each occurrence freezes the exact resolved targets,
    Network Scope decision, pinned profile, global and schedule exclusions, interface,
    contact policy, actor and due-time plan in one guarded transaction; a changed scope
    or Global No-Strike revision aborts preparation. Competing processes converge on one
    occurrence, one chunk claim and one scanner-capacity claim. The selected run enters
    a saved Getting ready to scan state before process launch. Network-contact start,
    progress, artifact registration, scan history, occurrence/chunk completion and both
    fence releases publish only under the current database lease. Pre-contact failure or
    restart reuses the same saved run under a new fence; post-contact ownership loss
    becomes Needs attention, blocks later chunks and requires an attributed administrator
    review that confirms the former scanner is stopped. Pausing controls future
    occurrences and cannot silently stop or reopen already-created work. This is the
    formal documented cadence-control deviation from treating pause as active-work
    cancellation; active work retains its separate stop control. Schema contract v3
    rejects older images and can resume only the exact recorded partial v2-to-v3 schema
    checkpoint; later schema drift fails closed. Pre-contact restart now safely reuses
    only the same run's known planning files, refuses unknown output, and retains one
    bounded retry under replacement fences. Operator and Global No-Strike cancellation
    are checked inside the atomic contact-start transaction: no process starts, no false
    `started_at` is retained, the chunk remains explicitly not-started, and both fences
    close together. The complete isolated Docker suite passes 1,462 tests with 15
    skips and one existing dependency warning. A further 125 focused scheduling,
    schema, queue, execution, artifact and UI tests and the JavaScript queue runtime
    pass. The network-disabled disposable preview showed all retained
    occurrences and chunks, plain status text, the analysis-only contact boundary and
    Operator Guide with no browser warning or error. Independent quality gate: CLEAR
    — DOCUMENTED DEVIATION. Novice-operator gate: CLEAR. Overall Gate 6 remains
    open for interactive device-contact fencing. Gate 7 shared database/artifact
    storage qualification and any multi-replica claim remain later work.
    2026-10-12 Gate 6 interactive device-contact fencing start: Apply the
    reviewed database-time ownership and fencing contract to password-prompt SSH,
    key-based configuration pulls and SSH preflight accountability. Each retained
    contact attempt must carry one durable run identity and exact lease claim while
    passwords remain only in the owning process memory. Starting tcpdump, SSH or SCP
    moves the attempt across the no-automatic-takeover boundary. A lost owner may not
    register files, activate verified device authority or publish completion; restart
    leaves post-contact work Needs attention until an administrator verifies every
    former process stopped and the retained files are stable. Final publication must
    recheck the current fence at every database mutation and release only that exact
    claim. Key and interactive paths must retain the same evidence meaning and plain
    operator guidance. This package does not enable Kubernetes active collection or
    make a multi-replica claim; Gate 7 shared storage qualification remains next.
    2026-10-12 Gate 6 interactive device-contact fencing implementation
    correction: Schema contract v4 now retains immutable device-contact runs,
    exact attempts, durable cancellation controls and attributed administrator
    reviews. Password-prompt SSH, key-based pulls and SSH preflight share one
    device-contact capacity lease plus one run lease, renew both while owned, and
    commit the no-takeover contact boundary before tcpdump or SSH begins. Output is
    written to an attempt-private directory and only stable, regular files are
    promoted after child processes are stopped. Artifact observations, eligible
    device authority and intake activation, terminal attempt state, cancellation
    acknowledgement and both lease releases now share one terminal database
    transaction. Startup may release one definitely pre-contact attempt, but any
    attempt that reached contact becomes Interrupted — Needs attention and requires
    an administrator to confirm former processes stopped and retained files are
    stable. The Device Collection page keeps its active stop control available after
    password submission and distinguishes Getting ready, Waiting for password,
    Contact active, Cancelling, Interrupted — Needs attention and Closed after
    administrator review from Saved analysis. Focused integration validation is in
    progress; Gate 6 remains open until the complete suite, rendered browser,
    independent reviewer and novice-operator checks pass.
    2026-10-12 Gate 6 device-contact quality-gate halt: The first complete
    integration pass found one outdated interactive-finalization regression test
    (1 failed, 1,468 passed, 15 skipped) and the independent reviewer returned
    HALTED FOR REVIEW. Database schema v4, dual leases, password ownership and
    terminal transaction guards passed review, but live contact publication is not
    yet safe to complete. Corrections in progress cover realistic capture-file
    promotion, interactive output after promotion, immediate cancellation and lease-
    loss process shutdown, fenced/recoverable filesystem publication, database-first
    restart recovery, review of attempt-private partial evidence, and end-to-end
    contact-path tests. The novice review also found unclear collapsed status text,
    password-stage wording and administrator-review visibility; those operator-facing
    corrections are being applied in the same gate. No downstream Gate 7 work begins
    until these findings are independently cleared.
    2026-10-12 Gate 6 device-contact halt correction progress: Live publication
    now accepts the capture diagnostic produced by every real tcpdump start, reads
    interactive output before private files move, and records an exact durable file
    inventory before any retained-path rename. Promotion runs under the exact live
    dual claim; terminal database publication marks that receipt committed, while the
    presentation manifest is written only after the database transaction succeeds.
    Blocking SSH, SCP and Cisco-shell children are supervised with bounded ownership
    and cancellation checks, and cancellation or lease loss terminates and reaps the
    processes before any later contact or remote cleanup step. Restart reconciliation
    enumerates durable work first, so missing, corrupt or unsafe presentation files
    cannot hide a contact record. Administrator closure binds to the exact interrupted
    attempt and hashes retained plus attempt-private files twice across a time interval
    with symlink, count and size limits. The novice wording/status/role findings are
    corrected. Expanded focused validation is 69 passed, 1 skipped with one existing
    dependency warning; independent reviewer and novice rechecks remain in progress.
    2026-10-12 Gate 6 device-contact final halt corrections in progress: The
    reviewer recheck confirmed the process fencing, cancellation, promotion,
    database-first recovery and exact-file review corrections, then retained the halt
    for three narrower restart cases. A restart before contact now closes the original
    attempt as Stopped before contact and directs the analyst to start a new collection
    with fresh settings and credentials; NCT never reconstructs credentials or starts
    network contact automatically. Terminal database publication now retains the exact
    final presentation receipt and startup repairs an interrupted manifest write from
    that committed receipt. Missing, unreadable or unsafe evidence trees remain
    untrusted, but an administrator can record two stable filesystem observations and
    close the exact safety block without adopting any file as evidence. Regression
    coverage for these cases and complete password, key-preflight and key-collection
    endpoint lifecycles now passes 75 tests with 1 skipped and one existing
    dependency warning. The HTTP checks also verified that the one-time password is
    absent from responses, durable records, retained files and SQLite files, corrected
    local-session ownership continuity, and confirmed terminal contact state in both
    the database and retained presentation. Novice-operator recheck: CLEAR. The
    independent final quality-gate recheck is in progress.
    2026-10-12 Gate 6 interrupted-upgrade correction: The final reviewer pass
    found that an interrupted v3-to-v4 database could retain the first partial
    device-contact table without the two terminal-presentation repair fields. The v4
    initializer now completes those missing fields idempotently before the migration
    fingerprint is finalized. Its restart regression proves the fields exist, then
    performs terminal publication and the unsynced-presentation repair cycle on the
    recovered database. The first complete-suite rerun also exposed four older Cisco
    test doubles that used the unfenced two-argument helper shape; the compatibility
    path now retains that call shape when no contact fence is supplied. Focused schema
    and Cisco validation passes 11 tests. Complete-suite rerun and independent
    reviewer clearance remain required before Gate 6 closes.
    2026-10-12 Gate 6 interactive device-contact fencing complete: Password-
    prompt SSH, key preflight and key collection now use the same durable dual-lease
    boundary, supervise and stop owned child processes, journal exact file promotion,
    publish verified evidence and terminal state together, and repair post-commit
    presentation failures after restart. Passwords remain process-only. Post-contact
    ownership loss retains partial files privately and blocks further device contact
    until an attributed administrator review; missing and unsafe evidence trees can be
    closed without trusting or adopting them. A pre-contact restart closes the original
    attempt and requires a new operator-started collection rather than reconstructing
    credentials or contacting the device automatically. This is the accepted safety
    deviation. The complete isolated Docker suite passes 1,481 tests with 15
    skips and one existing dependency warning. Focused contact/recovery/schema/UI
    validation passes 75 tests with 1 skip; recovered-schema/Cisco compatibility
    passes 11 tests. The disposable final image starts cleanly, the Device
    Collections page and Operator Guide render correctly, and no server error appears
    during the browser check. Independent quality gate: CLEAR — DOCUMENTED
    DEVIATION. Novice-operator gate: CLEAR. The work remains foundation-only;
    it is committed development capability, not Range-ready or available on `main`.
    Gate 7 shared database and artifact-storage qualification is next.
    2026-10-12 Gate 7 shared-storage architecture start: Define and validate the
    storage boundary required before NCT can make any multi-replica claim while
    preserving the approved standalone single-container SQLite profile. This gate
    must select a shared database and artifact-store contract, state which evidence
    remains exact bytes, define migration and rollback without silent deletion, and
    prove that durable work fencing, observations, receipts and presentation repair
    retain the same meaning across the boundary. It does not enable replicas merely
    because a storage service exists, and it does not require Kubernetes for normal
    disconnected use. The independent reviewer must clear the architecture and its
    executable validation before downstream multi-replica or Arkime work relies on it.
    2026-10-12 Gate 7 architecture package in review: The formal decision keeps
    embedded SQLite and local content-addressed evidence for standalone and approved
    single-replica operation. PostgreSQL is selected for future multi-replica
    transactional authority, paired with an S3-compatible immutable object contract
    keyed by SHA-256. The machine-readable contract keeps multiple replicas disabled,
    forbids dual writing, defines offline empty-target cutover and separates pre-write
    cutback from post-write restore/reconciliation. System Health explains the current
    and selected future profiles with contextual Operator Guide detail. A storage audit
    also corrected the guarded-upgrade inspector's obsolete Artifact Registry column;
    a populated-registry regression now verifies exact bytes and observations instead
    of exercising only an empty registry. Initial focused validation passes 7 tests
    with one existing dependency warning. Real disposable PostgreSQL and S3-compatible
    service qualification, backend adapters, migration tooling and Gate 8 remain open;
    this decision package makes no multi-replica readiness claim.
    2026-10-12 Gate 7 shared-storage decision package complete: The reviewer
    initially halted the gate because the Kubernetes architecture still described
    PostgreSQL as only a candidate and the machine contract did not enumerate every
    post-write rollback obligation. The documents now consistently point to the
    selected Gate 7 design, and the contract requires export of post-cutover events,
    preservation of the shared target, separate source restoration, later
    reconciliation and an attributed decision receipt. Removing any of those
    requirements invalidates the contract in tests. Focused storage, upgrade,
    System Health and UI validation passes 136 tests with one existing dependency
    warning; the browser-side runtime-health regression also passes. An isolated
    Docker preview renders the architecture panel and contextual Guide without browser
    console errors. Independent quality gate: CLEAR after corrections.
    Novice-operator gate: CLEAR. This completes the architecture decision only:
    shared-service adapters, the offline migration command, disposable service
    qualification and Gate 8 concurrency/failure/load testing remain open. Multiple
    replicas remain disabled, and the capability remains foundation-only rather than
    Range-ready or available on `main`.
12. [x] SQLite WAL/busy-timeout/transaction remediation.
   - [x] Confirmed WAL mode at application startup.
   - [x] Confirmed 30-second SQLite busy timeout.
   - [x] Removed repeated Saved Network schema/index DDL from normal access.
   - [x] Removed repeated scan-collaboration schema DDL from normal access.
   - [x] Audit remaining storage modules for repeated request-path initialization/DDL.
     [x] Workspace layouts now initialize once per database file rather than on
     every list/save/default operation. Reviewer CLEAR; 533 full Linux tests passed.
     Independently verified concurrent writer/read, simultaneous initialization,
     replacement database, and initialization retry. Additional corrected modules:
     achievements, exposure reports, host identities, OS overrides, investigation
     notes, network semantics, and preference storage.
     [x] Shared once-per-database initialization completed for those eight modules.
     Existing migrations and compatibility triggers remain intact; failed setup
     retries, file replacement invalidates the cache, and startup runs migrations.
     In-place database restoration requires an application restart.
     Achievements now initializes at startup; lazy initialization remains supported
     for standalone module callers. Reviewer CLEAR; 551 full Linux tests and 40
     final startup/route tests passed. Auth/import schema setup is startup-only;
     existing collection/cache guards remain; backfill setup occurs only on explicit
     jobs. This does not claim all concurrent-write hazards or lock contention solved.
   - [x] Review long write transactions and high-contention write paths. Started
     deterministic simultaneous-edit checks for layouts, notes, and view preferences;
     inspect whether version validation and mutation form one protected operation.
     QUALITY GATE: CLEAR: all four simultaneous-edit reproductions (layout, note,
     personal view, filter preset) accepted both writes to version 1 as version 2,
     silently overwriting one change before this fix. Corrected with write transactions that
     protect version/ownership/parent validation and mutation together; reads remain
     read-only and existing conflict responses are retained.
     Full suite: 555 passed; five focused concurrency/rollback tests passed after
     stronger durable-state checks. Independent default/delete, share/delete, audit
     rollback and lock-release checks passed. Recursive note-folder mutations still
     hold a writer slot proportional to branch size; large-data contention remains open.
     - [x] Recursive investigation-note folder gate completed 2026-10-09. A reproduced
       branch-version gap allowed an unchanged folder version to delete a newer edited
       child or overwrite a newer child sharing decision. Recursive share, unshare, and
       delete now require a read-only exact branch preview and opaque descendant revision,
       stage the branch before taking the writer slot, revalidate every staged item and
       new child after the lock, and apply one atomic set-based mutation plus audit record.
       Chunked commits are prohibited. The UI locks the notes workspace before preview,
       shows the full Personal notes path, exact folder/note counts, current shared-page
       impact, and exact completion results. If the server changes data but refresh fails,
       stale editing remains disabled until Refresh succeeds. Rollback, stale-descendant,
       moved/added-child, unrelated-branch, post-staging race, and 1,201-item branch tests
       passed. Final validation after the path wording correction: 1,110 full Linux tests
       passed with 12 expected skips; 75 focused tests and the host-browser runtime
       regression also passed. Live browser delete/share previews were canceled without
       changing data and reported no browser errors. Independent reviewer: CLEAR; novice
       operator gate: CLEAR after the full-path correction. The unavoidable row mutation
       remains inside one write transaction; deeper parent-walk and broader representative
       concurrent-workload benchmarks remain separate follow-up work.
     - [x] Investigation-note parent ancestry gate completed 2026-10-09. Reproductions
       showed that save/move accepted an existing ancestor cycle, missing or cross-owner
       ancestry, and a non-folder ancestor; a non-empty folder could be converted into a
       note, and a 1,500-level target performed 1,500 ancestry reads while holding the
       SQLite writer slot. Save/move now performs one finite, fail-closed structural
       ancestor preflight before the lock, supports at most 128 parent folders, and
       revalidates exact identifier/owner/parent/kind tuples after locking. Moving a folder
       also stages its exact subtree, applies the depth limit to the deepest descendant,
       and is capped at 1,000 total moved items so lock-time work has a finite bound.
       Larger moves are refused without changing the folder. Target version, mutation,
       and audit remain one transaction; non-empty folder conversion is rejected and
       metadata-only ancestor changes do not create false conflicts. A parent-leading
       index and forced existence-only lookup prevent new-child checks from scanning the
       notes table; the same correction now protects recursive share/delete revalidation.
       Corrupt-tree, inverse-move, post-staging drift/addition, exact depth and item-count
       boundaries, audit rollback, query-plan, unrelated-writer/branch, 50,000-unrelated-
       row, and 50,000-post-stage-child checks passed. Final validation: 1,130 full Linux
       tests passed with 12 expected skips and one dependency deprecation warning; 20
       focused ancestry tests passed. The live built-in guide showed the limits and
       all-or-nothing behavior without browser errors. Independent reviewer: CLEAR;
       novice operator guide: CLEAR. The representative local benchmark below closes
       the next reliability subgate; production-scale and Range validation remain open,
       so Step 12 stays partial.
     - [x] Representative workspace contention benchmark completed 2026-10-09. Use a
       disposable database and public storage functions to run simultaneous investigation-
       note, Map-layout, working-view, and filter-preset updates for multiple isolated
       analysts while bounded reads continue. Record per-family latency, wall/CPU time,
       SQLite locked/busy failures, other errors, and exact final version/audit counts.
       Retain the reproducible script and dated results. This establishes a local
       development baseline only; it must not be described as Range-scale or mission-ready
       performance. The retained run uses three identical serial and eight-analyst
       concurrent repeats, 50 cycles per analyst and operation family, 4 KiB payloads,
       a 1,000-item recursive share/unshare/move lane, and bounded readers. It must fail
       on any lock error, conflict, unexpected error, incomplete read progress, missing
       per-family recursive overlap, incorrect payload/version/audit/folder state,
       integrity failure, five-second measured ordinary save, or concurrent p95 above the greater of one
       second and ten times serial p95. Independent start-gate review: CLEAR after
       deterministic recursive overlap and complete descendant/audit checks were added.
       Plain-language result: eight simulated analysts could save separate workspace
       records while reads and a 1,000-item folder change continued; all requested work
       completed and the final saved data and change history were correct.
       Commit `970f25c350ddf29ad7ea8c61f0b6c828fe447205` passed all three
       serial and three concurrent repeats: 400 measured saves per family per run,
       100/100 reads in each concurrent run while writers were active, nonzero recursive
       overlap for every family, zero lock/busy/timeout errors, zero optimistic conflicts,
       zero unexpected errors, exact final payload/version/ownership/audit/folder state,
       and `PRAGMA integrity_check = ok`. Worst concurrent p95 was 15.468 ms and
       worst measured ordinary save was 2,436.065 ms, within the predeclared 1,000 ms
       p95 and five-second ordinary-save limits. Ownership fault tests now prove that
       incorrect primary-row or audit ownership fails the benchmark. Final Linux
       validation: 1,136 passed, 12 expected skips, and one existing dependency
       deprecation warning. Novice documentation gate: CLEAR. Independent completion
       gate: CLEAR. Reproducible script, complete JSON, and plain-language
       report are retained in `scripts/benchmark_workspace_contention.py` and
       `docs/workspace_contention_benchmark_2026-10-09.{json,md}`. This is a local,
       direct, single-process storage baseline only; HTTP/page, network, multi-process,
       cold-cache, large-installation, Range, and mission performance remain unclaimed.
   - [x] Initial disposable synthetic storage measurements executed for 100 and 1,000
     collections: first dry run, initial backfill, repeated backfill, wall time,
     CPU, peak process memory and bytes. Original-file and observation-count checks
     passed. Reviewer CLEAR; report and reproducible script retained. Production-scale,
     cold-cache, multi-process and Range acceptance remain open; the later local
     concurrent-workspace and note-tree subgates are complete above.

   WAL and a 30-second busy timeout were already present before this redesign; the
   remaining reliability work is focused on eliminating unnecessary writes and
   contention.
   2026-10-12 Step 12 closeout audit start: Reconcile the remaining partial marker
   against the completed request-path initialization audit, optimistic-write fixes,
   bounded note-tree mutations and retained representative contention benchmark.
   Reinspect explicit writer transactions for network contact, artifact reads, hashing,
   subprocess waits or other unbounded work; require deterministic concurrency and
   rollback coverage for any correction. Close only the foundation development gate
   that is actually supported by evidence. Cold-cache, multi-process, production-scale,
   Range and mission acceptance remain separately labeled and may not be inferred from
   the local benchmark.
   2026-10-12 active-scan contention correction and Step 12 foundation closeout:
   The one-second process-supervision loop still checks durable cancellation,
   timeout and ownership on every pass, while clock-only/Nmap display progress is now
   published at most once every five seconds through an explicit fenced progress-only
   path. That path updates the run manifest without deleting and recreating Scan History
   membership rows. Contact start, operator-visible phase changes, cancellation, timeout,
   failure, completion, evidence registration, scheduled-chunk state and lease release
   retain immediate authoritative publication. A failed progress-only write keeps the
   newest in-memory value and retries later; the separate cancellation control row and
   execution fence remain authoritative. A crash can therefore omit only the last few
   seconds of display progress. It cannot erase contact state, a saved stop request,
   evidence, the terminal result or fencing history, and a contacted run becomes
   Interrupted — Needs attention without automatically resuming contact.

   Focused scan, queue/history, cancellation, scheduling, writer-shutdown,
   collaboration and UI validation passed 170 tests with one expected skip
   and one existing dependency warning. Deterministic tests prove bounded progress
   commits, retry after a simulated busy write, no Scan History membership rewrite,
   exact terminal grouping/time/name/host count, immediate stop and timeout behavior,
   durable cross-process cancellation and restart-safe contact recovery. The retained
   disposable contention run executed 100 active-progress saves, 100 analyst-workspace
   saves, 100 background-work lease renewals and 200 reads with zero lock/busy/timeout,
   conflict or unexpected errors; exact final state and SQLite integrity passed. Worst
   lane p95 was 3.879 ms and the slowest operation was 333.293 ms, within the declared
   one-second p95 and five-second maximum limits. A deterministic start barrier proved
   that the three writer lanes were active together and overlapped for 0.524178 seconds;
   the synthetic scan published the normal contact-start state before progress. After
   the first independent review, progress-only writes were also changed to require the
   exact active execution fence, retry only positively identified SQLite busy/locked
   errors, and surface every other database or manifest-file failure through terminal
   handling. Missing, stale, released and replaced fence tests now fail closed.
   Reproduction and full results are in
   `scripts/benchmark_scan_progress_contention.py` and
   `docs/scan_progress_contention_benchmark_2026-10-12.{json,md}`. This remains a local,
   single-process development result; cold-cache, multi-process, production-scale,
   Range, mission and future PostgreSQL performance remain unclaimed. Final independent
   quality gate: CLEAR after the exact-fence, error-classification and deterministic-
   overlap corrections. Novice Operator Guide gate: CLEAR. The complete Docker
   regression suite passed 1,502 tests with 15 expected skips and one existing
   dependency warning; `git diff --check` passed with only line-ending notices. The
   final isolated browser preview showed the visible, keyboard-focusable progress note
   opening its dedicated contextual Guide explanation, with no console warnings or
   errors; the novice live recheck was CLEAR. This
   closes the Phase 1 embedded-SQLite development remediation gate. Explicit storage
   maintenance remains governed by its separate singleton lease and recovery-required
   contract, while cold-cache, multi-process, production, Range, mission and the future
   PostgreSQL profile retain their own acceptance gates.
13. [~] Current-state read models.
   - [x] Initial typed scoped-evidence read model and lazy operator explorer. This is
     evidence history only; automatic current-state selection remains planned.
   - [x] Latest supported scoped Nmap observations. Select only successful supported
     records on the current unsuperseded assignment, order by validated source windows,
     keep overlapping and unknown-time evidence visible, and link every displayed
     observation to its exact retained source. This remains an evidence-window view;
     broader current truth and physical-device identity are still open.
   - [x] Scoped device interface/address receipts. An append-only whole-collection
     Network Scope decision now starts a separate durable normalization stage for new
     verified device evidence. The extractor verifies the exact selected configuration
     artifact, retains every supported IPv4/IPv6 address, prefix, interface, raw source
     line and routing context, and publishes immutable receipts with successful job
     completion in one transaction. Mixed or unresolved routing contexts fail closed;
     the completed summary and source remain available. The stage does not read the
     shortened device-summary display list, infer scope, create physical-device
     identity, promote configuration assertions to positive sightings, or treat an
     omitted address as disappearance. Historical adoption remains explicit. See
     `docs/DEVICE_OBSERVATIONS.md`.
   - [x] Source-reported MAC address associations. From one saved Nmap receipt, an
     analyst can open a bounded, read-only list of every eligible IP association for
     the same exact MAC inside the selected Network Scope, with source links, timing
     uncertainty, scope-assignment revision protection and local/private-MAC caution.
     This remains investigation evidence and does not create physical-device identity,
     prove DHCP movement, select a current address or calculate exact Last Seen.

   2026-10-09 address-association evidence start: add a bounded, read-only
   Steps 13–14 slice that lets an analyst follow one exact source-reported MAC within
   one Network Scope to every retained supported Nmap address/source association. This
   is evidence that can help investigate possible address reuse or a DHCP-related
   hypothesis; it is not a physical-device merge, current-state decision or exact Last
   Seen claim. Only valid
   unicast MACs directly retained in immutable endpoint receipts may participate.
   Broadcast, multicast, malformed, enriched, inferred, hostname-derived and device-
   configuration identifiers are excluded; locally administered addresses carry a
   randomization/private-address warning. The view must keep distinct observations,
   scopes, overlapping/unknown source windows and multiple addresses in one source
   separate; use current unsuperseded assignments, the supported parser and strictly
   successful completion; bind pages to one assignment-set revision; fail on a reviewed
   candidate-work ceiling; and perform no writes, artifact reads, backfill or inference.
   Physical reconciliation, broader current truth, historical adoption and exact Last
   Seen remain open. Independent architecture start gate: CLEAR.

   2026-10-09 address-association evidence completion: the
   `source-reported-mac-address-associations:1` selector and Analyze / Changes Over Time
   view now preserve each address, assignment, assessment and retained source as a
   separate row. Only current unsuperseded assignments, the supported Nmap parser,
   successful completion and directly reported valid unicast MACs are eligible. Exact
   validation accepts plain hex, colon-separated octets, hyphen-separated octets and
   Cisco dotted groups; arbitrary separators, junk, zero, multicast and broadcast
   values are rejected. Unknown, equal and overlapping source windows remain visibly
   uncertain; locally administered values warn about privacy, randomization and reuse.
   Pages bind to one assignment-set revision and conflict after a correction. The
   selector opens the database read-only, never reads artifact bytes, and fails without
   partial output above the reviewed 5,000-candidate ceiling. The page includes exact
   source links, persistent limitations, stale-response protection, full-width opened
   records and contextual Operator Guide help. Focused Docker validation: 126 passed,
   1 skipped because Node is unavailable in the image; the skipped host Node runtime
   regression passed separately. Full Docker suite: 1,143 passed, 13 skipped, with the
   existing Starlette dependency warning. Isolated browser validation confirmed two
   IP associations, source windows, retained-source links, local/private caution,
   full-width wrapping and a clean console. Independent final gate: CLEAR. Novice
   wording corrections replaced DHCP certainty with a bounded hypothesis and retained
   the limits on physical identity, current address, absence and exact Last Seen. No
   architecture deviation. This remains foundation-branch development work; it is not
   yet Range-ready, mission-ready or available on `main`.

   2026-10-04 scoped-device-receipt completion: Device History now records and
   corrects a reviewed Network Scope for one retained collection, shows durable stage
   status, opens paged source-linked address receipts and prevents their retained source
   from being deleted. Device Overview shows the same collection scope and readiness
   without implying live status or physical identity. The independent gate is CLEAR —
   DOCUMENTED DEVIATION after adversarial fixes for generated IPv6 syntax, quoted and
   conflicting routing contexts, unsafe mixed-context publication and changed receipt
   replay. Focused validation: 115 passed; independent validation: 44 passed. A
   1,000-interface disposable benchmark completed extraction in 0.103 seconds,
   publication in 0.170 seconds and 100-row page reads in about 0.003 seconds. Live
   isolated browser checks confirmed assignment, completed normalization, two retained
   receipts, source linkage, Device Overview projection and a clean console. The novice
   operator gate is CLEAR after adding the explicit missing-address caution and a
   finished Refresh state to the receipt action. Full Docker suite: 988 passed, 3
   skipped. Device History runtime checks and whitespace validation also passed.
14. [~] Last Seen + evidence receipt model.
   - [x] First last-confirmed observation slice for scoped Nmap addresses. Report a
     source collection window with evidence links, never an invented exact timestamp or
     live-online claim. Device observations, exact Last Seen, and automatic service
     absence remain open.

   2026-10-12 last-confirmed-open service slice start: Add one lazy, read-only
   service detail for an exact Network Scope, IP endpoint, transport and port. It will
   select only successful supported Nmap receipts that explicitly reported the exact
   requested port open with eligible coverage, retain tied/touching/overlapping and
   unknown-time source windows without inventing an instant, and keep later closed or
   Not assessed state separate from the earlier positive evidence. Every row must retain
   its exact assignment, assessment, encounter, source link, collection window and
   extraction facts. This slice may not merge IPs, create physical-device identity,
   claim live state, prove disappearance, infer DHCP continuity, read artifact bytes,
   hash or parse XML, create jobs, backfill or write. Candidate ceilings must fail before
   JSON decoding; follow-on pages bind to the exact current assignment-set revision.
   Independent architecture start gate: CLEAR. Physical-device reconciliation and
   exact Last Seen remain open pending a separately reviewed stable-identity contract.

   2026-10-12 quality-gate correction resolved: Independent final review halted
   this slice before completion because the new selector rejected supported port `0`,
   and because exact-coverage and revision-bound timed/uncertain paging needed direct
   adversarial tests. The selector now follows the existing `0..65535` service
   contract. An authenticated API test proves eligible UDP/0 evidence; malformed
   explicit coverage cannot create a claim; and tied timed plus uncertain-time pages
   are deterministic, nonduplicating and rejected after an assignment correction.
   Independent re-review returned CLEAR.

   2026-10-12 last-confirmed-open service slice completion:
   `last-confirmed-open-service-observation:1` now provides a lazy detail inside each
   latest source-reported service row for one exact Network Scope, IP address,
   protocol and port. It selects only current unsuperseded, successfully completed
   supported Nmap receipts with strict versioned coverage and an explicit `open`
   state. A later closed or Not assessed result stays visible as the current saved
   state without erasing earlier positive evidence. Tied, touching and transitively
   overlapping source windows remain grouped; any successful open report without a
   trustworthy source window blocks an unqualified last claim and remains separately
   paged. Results preserve assignment, assessment, encounter, extraction location,
   source collection window and direct retained-source links. Reads use one database
   snapshot, bind follow-on pages to the current assignment-set revision, enforce both
   5,000-candidate ceilings before stored JSON decoding, and perform no source-file
   reads, hashing, XML parsing, backfill, jobs, network contact or writes. Focused
   Docker validation: 141 passed. Complete Docker regression: 1,511 passed,
   15 skipped, with the existing Starlette dependency warning. Host Node syntax
   validation passed. An isolated browser check confirmed a newest Not assessed
   443/tcp row can open its earlier confirmed-open source window, retained-source link,
   cautious explanation and contextual Guide with no browser-console errors. The
   novice operator gate and independent final quality gate are both CLEAR. This is
   still a source window rather than live truth, physical-device identity, DHCP
   continuity, disappearance proof or an exact Last Seen timestamp. The capability
   remains foundation-branch development work; it is not Range-ready, mission-ready
   or available on `main`.

   2026-10-04 nested-slice completion: `latest-supported-nmap-observations:1`
   now powers a lazy Processed Evidence view for one exact Network Scope and IP address.
   It separately shows the latest supported source window and last confirmed positive
   source window, retains ties and uncertain-time records, and links every displayed
   record to its exact source. The independent gate is CLEAR — DOCUMENTED
   DEVIATION after correcting full-payload projection and strict JSON boolean
   validation findings. Focused validation: 115 passed. Full Docker suite: 973 passed,
   3 skipped. Live isolated browser checks confirmed the confirmed-versus-assumed split,
   evidence links, guide text and a clean console; the novice operator gate was CLEAR.
   This completes only the documented nested slices. Broader current truth,
   physical-device reconciliation, scoped device observations, exact Last Seen and
   automatic service disappearance remain open.

   2026-10-10 current reported service-state start: Add one bounded read-only view
   for a single scoped IP address that selects the latest defensible source-reported
   state separately for each protocol and port. The selector will use only current,
   unsuperseded, successfully completed `nmap-endpoints:2` records and versioned
   coverage receipts. Strictly later non-overlapping source windows may replace an
   older state. Equal, touching, overlapping or unknown-time evidence remains
   unresolved. When the latest ordered record did not assess a previously reported
   port, the result is Not assessed rather than an inherited older state. Every
   determination must link to the exact retained source and explain its coverage basis.
   The API will use saved database receipts only, enforce the source-record ceiling
   before decoding stored JSON, and perform no artifact reads, artifact-content
   hashing, XML parsing, backfill, job creation or writes. A hash of assignment identity
   metadata may bind paging to one read-only selection revision without reading or
   verifying evidence bytes. It will be paged, revision-bound and fail without
   partial output above reviewed candidate bounds. Boundary tests will prove these
   restrictions. The operator view and built-in How NCT Works guide
   will say plainly that this is saved source-reported state, not live truth, physical
   identity, exact Last Seen or proof of disappearance. Independent architecture start
   review recommended this bounded gate. Completion requires focused API, correction,
   timing, coverage, duplicate-encounter, delayed-response, guide and browser checks,
   followed by the full Docker suite and an independent final quality gate.

   2026-10-10 current reported service-state completion:
   `current-reported-service-state:1` now provides a lazy, read-only view for one exact
   Network Scope and IP address. It selects each protocol/port result from the latest
   strictly ordered successful source window, reports Not assessed when that source
   did not cover an older port, and keeps tied, touching, overlapping or unknown-time
   evidence Unresolved with every relevant retained source. TCP, UDP and SCTP remain
   separate. Results are paged, bound to one assignment-set revision and capped before
   stored receipt JSON is decoded; stale paging is rejected. The view reads database
   receipts only and creates no artifacts, jobs, backfill or writes. Focused Docker
   validation: 132 passed. A fresh complete Docker regression run: 1,212 passed,
   14 skipped, with the existing Starlette dependency warning; an earlier complete
   run had one transient Phase 0 HTTP benchmark miss, which passed immediately in
   isolation and in the fresh complete rerun. The representative 120-address corpus
   returned the selected address's read-only result in about 39 ms. Live browser checks
   confirmed full-width readable details, retained source expansion, plain-language
   labels, a specific Operator Guide explanation and a clean console. The novice
   operator recheck is PASS. This remains saved source-reported evidence rather than
   live truth, physical-device identity, exact Last Seen or proof of disappearance.
   Independent final quality gate: CLEAR. The reviewer independently reran the
   three affected test files in a network-disabled container (132 passed) and found
   the implementation read-only, bounded, source-linked, revision-safe and consistent
   with the documented no-claim boundaries. No material finding remains.

   2026-10-10 service-state header-order correction start: The live operator check
   found that the shared sticky-table rule could hold the service-state headings below
   the first visible result while scrolling. Keep sticky headings for long tables, but
   make this compact per-address result use normal table order so headings always render
   before its first service row. Completion requires a focused contract test and a live
   browser geometry check at the operator's current viewport. Per user direction,
   heading order, alignment, sticky behavior and horizontal overflow are now permanent
   whole-tool novice-operator checks in `docs/NCT_PROJECT_OPERATING_RULES.md`.

   2026-10-10 whole-tool heading audit follow-up start: The new standing novice pass
   found that the open resizable Guide can cover rightmost table columns on desktop in
   Hunt, System Health and Current Network, and that one LFA result can place hundreds
   of addresses inline in a single cell until its headings scroll away. Reserve the
   Guide's actual current width in the desktop workspace, update that reservation when
   the pane is resized or closed, and collapse large LFA address lists into a bounded
   scrollable disclosure. Preserve horizontal table scrolling and the Guide's existing
   resize, pin, top/bottom dock and narrow-screen behavior. Completion requires focused
   tests, representative browser geometry with the Guide open and resized, a repeated
   novice pass and independent review.

   2026-10-10 service-state header and whole-tool heading audit completion: The
   compact per-address service-state table now renders its headings in normal document
   order. On desktop, the workspace reserves the Guide's measured width in comfortable,
   compact and spacious density, including with the navigation sidebar open or
   collapsed. At narrower desktop widths, the Current Network and Hunt bulk tables use
   labeled, keyboard-focusable internal scroll regions so all columns remain available,
   their headings remain attached during vertical scrolling and no column sits behind
   the Guide. Both pages explain this behavior in visible operator text. Large LFA host
   lists keep all retained addresses but collapse them into a labeled 260-pixel keyboard
   scroll region; the disclosure changes from show list to hide list while open.
   Browser checks at a 1,400-pixel viewport covered all three density modes and both
   sidebar states. Boundary checks at 1,600 and 1,601 pixels and a large-desktop check
   at 2,000 pixels widened the Guide from 350 to 710 pixels; Current Network and Hunt
   still ended at least 32 pixels before the Guide. Every repaired table ended at least
   26 pixels before the Guide, and keyboard horizontal and vertical scrolling retained
   aligned headings. The repeated
   whole-tool novice audit is PASS, including Nmap history, Analyze changes, Hunt,
   Reach, device history, System Health, Current Network and LFA, with a clean browser
   console. Focused Docker validation: 65 passed. A fresh network-disabled Docker
   regression run: 1,212 passed, 14 skipped, with only the existing dependency and
   read-only test-cache warnings. The first run in the long-lived preview container
   exceeded the benchmark's whole-container cumulative memory peak; the required fresh
   container stayed within the limit. Independent final quality gate: CLEAR after
   confirming the 1,600-pixel cutoff was removed, desktop protection now applies at
   every width above the existing narrow-screen overlay boundary, and the accessibility,
   evidence-preservation and keyboard-scroll contracts remain intact.
15. [~] Benchmark against Phase 0 datasets.

   2026-10-09 representative-dataset prerequisite start: build one versioned,
   deterministic synthetic corpus before comparing performance. The corpus will cover
   small TCP-only Nmap, medium UDP-only Nmap, time-separated combined TCP/UDP history
   with known changes and duplicate bytes, four 1,000-host Nmap files across separate
   subnets, representative router/firewall/switch evidence including the existing
   1,000-interface boundary, and a frozen offline enrichment-heavy workload with exact
   cache expectations. Every file must have a retained size and SHA-256 digest plus a
   correctness oracle. Generation and verification must be local, disposable and free
   of operator, Range, mission or production evidence. The generator may not overwrite
   an existing directory. This prerequisite does not complete Step 15: stable `main`
   and foundation must still run the same declared benchmark in clean Linux images,
   retain raw measurements and pass correctness/resource limits chosen before the run.
   Independent architecture start gate: CLEAR. Novice documentation direction:
   keep engineering detail in the dated report and do not present a static development
   result as live System Health or Range readiness.

   2026-10-09 representative-dataset prerequisite completion:
   `phase0-benchmark-corpus:1` now generates 17 deterministic synthetic files totaling
   about 3.5 MB. The retained manifest fixes the generator version and seed, exact
   SHA-256/size for every input, exact per-file Nmap and device parser counts, known
   history changes, duplicate bytes, and offline candidate/cache expectations. The
   frozen enrichment command, configuration and database path are part of the hashed
   corpus; the real adapter produced 24 cold queries, 24 warm cache hits, 240 candidate
   associations and 24 CVEs as declared. Verification regenerates the canonical bytes
   and full manifest rather than trusting editable recorded hashes, and rejects existing
   output paths, unsafe paths, links, missing files, extra files, changed files and a
   changed file paired with an updated manifest hash. Focused Linux validation: 9
   passed. Complete Docker regression suite: 1,152 passed, 13 skipped, with the
   existing Starlette dependency warning. Novice documentation gate: CLEAR after
   explicitly separating this developer dataset from live System Health. Independent
   quality gate: CLEAR after correcting the initial manifest-trust, incomplete
   enrichment identity and broad-oracle findings. This completes only the shared
   dataset prerequisite; Step 15 remains in progress until exact stable `main` and
   foundation revisions run the retained benchmark procedure under predeclared limits.

   2026-10-09 core-engine comparison runner start: add a revision-neutral worker
   for one fresh-process repeat of the directly comparable stable/foundation core:
   every Nmap parser workload, known historical comparison, every device parser
   workload, and the frozen offline enrichment workload. Declare absolute and relative
   limits plus the three-repeat median rule in code before either retained branch run.
   Each retained repeat must use a new network-disabled Linux container, read-only
   source/corpus mounts and a nonexistent data path; record the actual source-tree
   digest, Git revision evidence, container image identity, runner digest, corpus
   manifest digest, wall/CPU time including child work, whole-container peak memory,
   retained cache size, correctness results and every limitation. Stable `main` has no
   persistent query cache, so its repeated query work remains a directly measured
   baseline while foundation cache reuse is a separately asserted capability. HTTP and
   bounded-page endpoints, foundation persistence views, Analyze/Hunt/Reach/Map requests,
   rendered browser timing, multi-process load, Range hardware and mission data remain
   required later Step 15 slices. Independent architecture start gate: CLEAR.

   2026-10-09 core-engine comparison runner completion: the revision-neutral
   worker and three-repeat summarizer now enforce the canonical corpus rather than
   trusting an editable manifest; reject linked inputs and reused state; verify the
   complete workload and result oracle; and measure parser, history, device and
   offline-enrichment work with predeclared absolute and relative limits. Retained
   reports require external controller evidence for an exact clean Git revision,
   mounted source digest, inspected image, unique fresh container, disabled network
   and read-only source/corpus mounts. Storage accounting includes every file in the
   disposable data root, including SQLite side files. The summary rejects missing
   workloads, cross-branch correctness drift, reused containers and workload-level
   or whole-run wall/CPU/memory regressions. Focused Linux validation: 17 passed.
   Complete Docker regression suite: 1,169 passed, 13 skipped, with the existing
   Starlette dependency warning. Independent quality gate: CLEAR after the
   initial manifest, identity, workload, retained-storage and whole-run comparison
   findings were corrected. Step 15 remains in progress: retain and summarize three
   isolated stable `main` runs and three isolated foundation runs next, then add the
   still-unmeasured HTTP, persistent-view and rendered-browser slices.

   2026-10-09 retained core comparison completion: three fresh isolated runs
   of stable `main` `fc979133634fe068c7dd13b5aa6b0cb873305c0e` and three of
   foundation `aca02905ca29256ff58cca701a74968b1da2bf99` passed the canonical
   correctness oracle and every predeclared absolute and relative limit. All six
   used unique inspected containers from image
   `sha256:1b573eed7a2e0311ee21e3be7c212ef02a288c2cfc1c16516b7bec43ddc15a85`
   with networking disabled and read-only source/corpus mounts. Median whole-run
   wall time was 3.839 seconds on stable and 3.689 seconds on foundation; CPU time
   was 5.498 versus 4.028 seconds; peak memory was 173,367,296 versus 177,496,064
   bytes. Foundation retained a 36,864-byte query cache and converted all 24 warm
   enrichment requests to cache hits; stable repeated all 24 searches. Raw reports
   and the passing machine summary are retained under
   `docs/benchmarks/phase0-core-20261009/`. This closes the retained core-engine
   slice. Step 15 remains in progress for HTTP/persistent-view, rendered-browser,
   multi-process, Range-hardware and production-scale measurements; this result does
   not establish Range or mission readiness.

   2026-10-09 HTTP and persistent-view benchmark start: extend the retained
   comparison through in-process public HTTP requests against deterministically
   staged canonical evidence. The fixed common capability matrix covers Hunt Network
   Evidence, the complete Current Network response, Reach context and Map; missing
   expected routes fail rather than being skipped. Foundation-only acceptance covers
   bounded Current Network first/last pages, filtered export and LFA plus bounded
   Processed Evidence scope, endpoint, observation and service receipts. Finish all
   staging and foundation processing before timing, freeze source order, stop background
   work, and describe the one fixed ordered request session without relabeling shared
   cache reuse as an independent cold request. Require exact status/content type,
   revision-bound row order/totals, full export/LFA semantics, fixed response-size
   ceilings and unchanged retained evidence/database state after reads. Common endpoints
   use the predeclared three-repeat median relative rule; foundation-only endpoints use
   predeclared absolute limits. These are TestClient in-process HTTP measurements.
   Rendered-browser, multi-process, Range-hardware, production-scale and mission
   performance remain separate later gates. Independent architecture start gate:
   CLEAR.

   2026-10-09 HTTP and persistent-view comparison runner completion: the
   revision-neutral worker now stages the complete canonical Nmap/device corpus
   before timing and executes one fixed ordered in-process HTTP session. Common
   stable/foundation requests cover complete Current Network, shared Hunt and Map
   reuse, and Reach. Foundation-only requests cover revision-bound Current Network
   pages, full filtered export and LFA, and bounded Processed Evidence catalog,
   endpoint, latest-observation and service receipts. The `10.20.0.0/24` filter has
   an exact 120-address oracle: a 100-row first page, non-overlapping 20-row final
   page, identical complete export and exact LFA membership. The valid 120-host UDP
   input provides the same strict Processed Evidence paging proof; the synthetic
   1,000-host files retain repeated service rows and therefore remain complete-view
   scale inputs rather than strict processed-view inputs. No 1,000-host processed
   scale claim is made. The runner enforces response status/content type, exact
   result/order identities, byte/resource ceilings, external Git/container
   attestations, and unchanged retained evidence. Foundation requests must leave the
   logical database and database file unchanged. Stable `main` may change only its
   existing `device_analysis_cache`, `device_collections` and `scan_analysis_cache`
   tables, and the report names that legacy read-path behavior. Focused Linux
   validation: 24 passed. Independent quality gate: CLEAR after correcting
   cross-branch evidence identity, filter, final-page, row-order and validation-fixture
   findings. Complete Docker regression suite: 1,176 passed, 13 skipped, with
   the existing Starlette dependency warning. Retained three-repeat branch
   measurements are next. These are in-process TestClient measurements and do not
   establish rendered-browser, multi-process, Range, production-scale or mission
   performance.

   2026-10-09 retained HTTP and persistent-view comparison completion: three
   fresh isolated runs of stable `main`
   `fc979133634fe068c7dd13b5aa6b0cb873305c0e` and three of foundation
   `611854cc737a57857da648574bae19144e424426` passed the exact correctness
   oracle and every predeclared absolute and relative limit. All six used unique
   inspected containers from image
   `sha256:1b573eed7a2e0311ee21e3be7c212ef02a288c2cfc1c16516b7bec43ddc15a85`
   with networking disabled and read-only target/corpus mounts. Both revisions
   returned the exact ordered 4,188-host Current Network and 6,125 Hunt findings.
   Foundation also passed the exact 120-address filtered page/export/LFA and
   strict Processed Evidence page oracle and bounded endpoint/latest/service
   requests without changing evidence or its database; stable changed only the
   three declared legacy cache tables.
   Median whole-run wall time was 14.091 seconds on stable and 13.245 seconds on
   foundation; CPU time was 8.066 versus 6.624 seconds; peak memory was
   475,942,912 versus 570,290,176 bytes. The first foundation Current Network
   build was slower at 5.289 versus 3.719 seconds but passed its ceiling; repeated
   Current Network, Hunt, Map and Reach requests were faster in this local run.
   Map results differ materially by revision: stable reports 2 interfaces, 2
   subnets and 47 relationships, while foundation's newer exact topology rules
   report 1,000 interfaces, no synthetic subnets and 1,041 relationships. Each
   exact result repeated three times, so Map timing is a revision comparison rather
   than identical-output work. The initial summary rejected the unmodeled stable
   Map result; the exact branch-specific oracle was added without changing any raw
   run, and independent review returned CLEAR. Raw reports, the passing machine
   summary and a plain-language report are retained under
   `docs/benchmarks/phase0-http-20261009/`. This closes the retained HTTP and
   persistent-view slice. Step 15 remains in progress for rendered-browser,
   multi-process, Range-hardware and production-scale measurements; this result
   does not establish Range or mission readiness.

   2026-10-09 rendered-browser benchmark start: measure the canonical corpus in a
   real Chromium browser with three fresh isolated repeats for each exact stable and
   foundation revision. Direct Analyze, Hunt, Reach and Map loads and same-context
   reloads must reach exact revision-specific rendered results with no page, console
   or request failures; foundation also exercises the 100-row Current Network page,
   its 20-row final page and the corresponding 100/20 Processed Evidence pages. Record
   action-to-ready time, navigation timing, long tasks, DOM size, JavaScript heap,
   transfer size and separate application/browser resource use under limits declared
   before retained runs. Prestage and finish processing before timing, prewarm HTTP,
   start each cold measurement in a fresh browser context, block external requests,
   use fixed browser/viewport/locale/time-zone settings, require two stable animation
   frames, attest every source/image/container/browser/corpus/runner identity and prove
   retained database and evidence bytes do not change after prewarm. Raw JSON,
   screenshots and failure traces remain retained. This slice does not establish human
   workflow, multi-process, GPU, Range, production-scale or mission readiness.
   Independent architecture start gate: CLEAR. Live preflight stopped Current
   Network before any rows were shown because the label for analyst-imported hostnames
   was missing. Restore that label and independently confirm the complete roster loads
   before recording benchmark measurements.

   2026-10-09 rendered-browser preflight repair completion: restored the shared
   analyst-hostname label used by Current Network and retained scan rows, including its
   scanner-conflict provenance and output escaping. The runtime regression now covers
   absent, normal and conflicting imported-hostname cases. An isolated real-Chrome
   check rendered rows 1-25 of the complete 4,188-host Current Network result where the
   page previously stopped before showing any row. Focused validation passed 65 tests
   with 1 expected skip; the complete Docker suite passed 1,176 tests with 13
   expected skips; the host JavaScript runtime regression and whitespace check passed.
   Independent quality gate: CLEAR. The browser benchmark remains in progress; its
   harness must handle only the predeclared favicon request while treating every other
   page, console and request failure as fatal.

   2026-10-09 rendered-browser environment deviation: no Chromium or Playwright
   browser image is installed in the local Docker inventory, and the isolated NCT Linux
   test image contains no browser executable. Use the same SHA-256-identified local
   Chrome executable and Playwright version for all six runs, with a new Chrome process,
   temporary profile and browser context for every repeat. Each application repeat still
   runs in a unique fresh Docker container with disposable data, and every non-loopback
   browser request is blocked. Record separate application and browser process resource
   use, unique process/profile/container identities and cleanup. Independent gate:
   CLEAR - DOCUMENTED DEVIATION. This is a same-host Chrome comparison; it is not a
   browser-container, Linux-browser, Range or mission performance result.

   2026-10-09 rendered-browser runner completion: a revision-neutral controller now
   creates fresh canonical data, keeps the application on a unique internal-only Docker
   network, and exposes it to the local browser through a disposable loopback relay. It
   externally verifies clean Git, exact source/corpus/image/container/network/browser
   identities, read-only mounts, completed staging/prewarm, fresh data and profile roots,
   and cleanup. The browser attaches failure monitoring to existing and future pages,
   blocks all non-loopback requests, verifies exact revision-specific Analyze, Hunt,
   Reach and Map content and order, rechecks every raw limit in the summary, retains fixed
   success screenshots, and preserves failure screenshots and traces. A complete stable
   `main` rehearsal passed the 4,188-address, 6,125-finding, 47-relationship and Reach
   oracles, resource limits, unchanged-state check, 32-process Chrome tree, eight success
   screenshots and full temporary-resource cleanup. The controller-bound final result
   also retains the exact raw result, before/after evidence state, all seven harness
   component identities, and independently checked screenshot files. Focused regression
   validation passed 18 tests with 1 expected container-Node skip and the host
   fault-injection self-test passed; the complete Docker suite passed 1,194 tests with
   14 expected skips. Independent quality gate: CLEAR - DOCUMENTED DEVIATION after
   verifying the exact final stable rehearsal, all six previously open evidence controls,
   and the documented same-host Chrome limitation. At that gate, retained three-repeat
   measurements had not started.

   2026-10-09 retained-run finding: the first three stable repeats completed, but the
   first foundation repeat stopped at the predeclared browser-memory gate: 2.682 GiB
   observed versus a 2.5 GiB limit. The failed repeat still proved complete removal of its
   app container, relay, internal network, temporary data and browser profile. Do not
   treat the partial matrix as retained evidence. Add per-workload browser-memory sampling
   to identify the responsible page before changing application behavior or any limit.

   2026-10-09 Hunt bounded-render correction start: diagnostic sampling isolated the
   peak to Hunt at 2.629 GiB; Analyze was 1.344 GiB, Reach 1.190 GiB, and Map 0.886 GiB.
   Keep the complete loaded Hunt evidence available to filters and exports, but render a
   bounded 25-, 50-, or 100-row table page after applying the active filters. Preserve
   combined host summaries, individual filtered findings, Inventory, saved CVE details,
   full filtered export, exact ordering and Operator Guide explanations. The 2.5 GiB
   browser limit remains unchanged.

   2026-10-09 Hunt bounded-render implementation and runtime-regression complete;
   memory recheck pending: Hunt now applies all active filters to the complete loaded
   evidence, then renders a shared 25-, 50-, or 100-row page for combined capability
   summaries, individual filtered findings, and Inventory. The CSV action exports every
   filtered finding across all pages. A retained Chrome benchmark oracle now exercises
   Previous/Next, all page sizes, Inventory, filter-before-page behavior, complete
   filtered export, and CVE/exposure filters spanning pages on both cold and reload
   navigation. The novice review clarified the Quick filter and CSV Operator Guide text.
   The focused isolated suite passed 84 tests with 1 expected environment skip, and
   the browser-runner syntax/self-test passed. Do not resume retained comparison runs or
   mark this correction complete until the unchanged 2.5 GiB limit passes a fresh
   foundation Chrome rehearsal and the independent reviewer clears the evidence.

   2026-10-09 controller compatibility correction: the first retained rehearsal was
   rejected before measurement because Windows PowerShell wrote a byte-order marker into
   the generated JSON configuration. Cleanup removed every disposable resource. The
   runner now accepts either standard UTF-8 or UTF-8 with that marker, and its self-test
   covers both forms. This changes harness input compatibility only; it does not change
   application behavior, the corpus, or any performance limit.

   2026-10-09 Hunt bounded-render correction complete; quality gate CLEAR —
   DOCUMENTED DEVIATION: the exact committed Windows Chrome rehearsal exercised all
   four fixed pages plus Hunt Previous/Next, 25/50/100 row sizes, Inventory paging,
   filter-before-page behavior, complete filtered CSV, and CVE/exposure filters across
   multiple pages on cold and reload navigation. Chrome peaked at 1.588 GiB under the
   unchanged 2.5 GiB limit, compared with the earlier 2.629 GiB diagnostic. The app
   peaked at 397.8 MiB; retained state was unchanged; screenshot hashes matched; and
   all disposable containers, network, data and browser profiles were removed. The
   independent reviewer verified the exact commit and seven harness component hashes.
   The complete isolated suite then passed 1,195 tests with 14 skipped. The accepted
   same-host Windows Chrome limitation remains documented; begin a new six-run retained
   comparison rather than reusing the invalid partial matrix.

   2026-10-09 retained comparison preparation halt and correction start: all six new
   runs individually passed, but the strict matrix validator rejected them because fresh
   preparations did not have one exact logical database identity. Investigation showed
   benchmark-only scope, observation and assignment IDs and initialization timestamps
   were generated at run time, while the Artifact Registry retained the controller's
   unique staging path instead of the `/data` path used by the measured container. Keep
   the validator strict. Freeze benchmark-only IDs and clocks during preparation, restore
   process globals afterward, and rewrite registered artifact paths to their correct
   runtime `/data` location. The rejected six-run set is invalid comparison evidence and
   must not be summarized or reused.

   2026-10-09 deterministic preparation correction complete:
   two independently created foundation data roots now have the same logical database
   hash, physical database hash, table counts, every per-table digest and evidence hash.
   The preparation context restores the real UUID and clock functions before returning,
   and targeted tests cover restoration, safe path rebasing and the disposable catalog
   timestamp. The focused isolated benchmark suite passed 22 tests with 1 expected
   environment skip, and the complete isolated suite passed 1,198 tests with 14
   expected skips. Independent review returned CLEAR — DOCUMENTED DEVIATION:
   the prepared files are byte-for-byte repeatable, the registered evidence resolves
   under the measured container's `/data` path, and the remaining same-host Windows
   Chrome limitation is explicit. Begin a new six-run retained matrix; do not
   retroactively bless either rejected matrix.

   2026-10-09 retained comparison second halt and correction start: all three stable
   repeats and all three foundation repeats passed their browser oracles and cleanup
   checks, but the strict summary again rejected the set. The earlier proof covered the
   foundation preparation path only. Stable-main cache identities still incorporated
   fresh staging file times and a live SQLite cache timestamp, so repeat databases were
   not identical. Keep the set rejected. Prepare through the same `/data` path used by
   the measured container, normalize benchmark-only evidence file times before cache
   creation, and freeze disposable cache timestamps after prewarming. Prove both stable
   and foundation preparations independently before starting another retained matrix.

   2026-10-09 second correction complete: two fresh stable
   preparations now match in logical database hash, physical database hash, table counts
   and evidence hash. Two fresh foundation preparations were then started as complete
   applications, prewarmed through Analysis, Hunt, Reach and Map, and again matched in
   logical database hash, physical database hash, table counts and evidence hash after
   startup. Selector-catalog reconciliation now returns without a write when its current
   rows, schema marker and clean-state marker already match source authority. Focused
   browser, summary and catalog tests passed 35 tests with 1 expected environment
   skip, and the complete isolated suite passed 1,201 tests with 14 expected skips.
   A reviewer-identified tied file-time risk was then removed by assigning each synthetic
   device a distinct deterministic order and requiring the exact expected selected device
   ID in the preparation oracle. The corrected two-run stable proof matches at logical
   database hash `dd19340a...`, physical database hash `ae3b05ca...` and evidence hash
   `e2b217c4...`; the corrected two-start foundation proof matches at logical database
   hash `629b15d6...`, physical database hash `42c66c4f...` and evidence hash
   `894afa79...`. The final complete isolated suite passed 1,201 tests with 14 expected
   skips. Independent review returned CLEAR — DOCUMENTED DEVIATION and confirmed
   that both proof pairs are byte-for-byte identical, device selection is explicit, and
   catalog reconciliation preserves the database only after checking complete current
   state. The existing same-host Windows Chrome limitation remains documented. A new
   retained six-run comparison may begin; all earlier rejected matrices remain invalid.

   2026-10-09 retained rendered-browser comparison complete: stable main `fc979133`
   and foundation `3a42d6c` each passed three fresh
   Chrome runs. The strict summary confirmed identical starting databases within each
   version, exact retained-state preservation during every run, all page and pagination
   oracles, all declared absolute limits, and complete cleanup. Median browser peak
   memory was 1,787,838,464 bytes on stable main and 1,741,778,944 bytes on the
   foundation build; median application peak memory was 263,340,032 bytes and
   406,986,752 bytes, respectively. Foundation Hunt cold readiness was 1,618 ms
   with 2,096 rendered nodes, compared with 4,115 ms and 139,168 nodes on
   stable main, while preserving all 4,188 hosts and 6,125 findings. Retain the
   strict summary, all six run records, cleanup proofs, resource samples and screenshots
   under `docs/benchmarks/phase0-rendered-browser-20261009/`. The result remains limited
   to same-host Windows Chrome; it is not a multi-analyst, Range, production-scale or
   mission-performance claim. Final independent evidence review returned CLEAR —
   DOCUMENTED DEVIATION: all six records, identities, screenshots, cleanup hashes,
   limits and summary figures verify, and no rejected matrix is represented as valid.

   2026-10-09 eight-client single-worker concurrency benchmark start: exercise the
   actual deployment shape: one normal single-process Uvicorn NCT container under
   eight synchronized, independent OS client processes, each using its own authenticated
   analyst account and session. Run three fresh foundation repeats against the canonical
   synthetic corpus. Use a fixed mixed sequence of bounded Current Network, Hunt, Reach,
   Map and personal-workspace reads plus isolated note, layout, view and filter-preset
   saves. Include one deliberately synchronized same-record version collision; require
   exactly one accepted update and one expected conflict with complete audit history.
   Treat any timeout, unexpected 4xx/409, 5xx, worker exit, malformed response or SQLite
   locked/busy message as failure. Require exact read results and response bounds, reads
   completing while writes overlap, exact per-owner state and audit records, no cross-owner
   visibility or mutation, and an unchanged logical database outside the declared auth and
   workspace rows. Retained evidence files must remain byte-for-byte unchanged. Record
   p50/p95/max latency, throughput, total wall time, separate application/client CPU and
   peak memory, exact source/image/corpus/runner/container/process/data-root identities,
   and cleanup under limits fixed before any retained run. The deployment must be verified
   to contain exactly one Uvicorn application process. Stable `main` is not compared because
   the tested authenticated workspace and bounded foundation endpoints are foundation-only;
   the earlier retained core, HTTP and browser slices provide the cross-version comparisons.
   Independent architecture gate: CLEAR — DOCUMENTED DEVIATION. This is multi-process
   analyst-client load against one application process. It does not validate multiple NCT
   server workers, worker leases/checkpoints, multiple application containers, live scans,
   long-duration use, Range hardware, production-scale history or mission readiness.

   2026-10-09 eight-client single-worker concurrency benchmark complete: foundation
   `b5ee87c9cd0ec3482d3183bc48ab73f33148c2c0` passed three fresh retained repeats
   using eight independent simulated analyst processes and one verified Uvicorn
   application process. Every repeat completed 394 recorded workload operations:
   each analyst ran four mixed read/save cycles plus an ownership-isolation check, and
   two synchronized clients produced exactly one accepted same-record update and one
   expected version conflict. Ten additional login requests occurred inside each repeat's
   wall-time measurement but are excluded from its workload latency and throughput
   calculations; account and synthetic-record setup occurred before timing.
   The strict summary independently recalculated response content, request order,
   latency, read/write overlap, fixed limits, raw-file hashes, per-owner final records,
   audit sequences, logical database changes, evidence preservation, resources,
   process/container identity and cleanup with no failures. Median wall time was
   67.04 seconds, median throughput 5.877 requests/second, median read p95
   5.187 seconds, and median write p95 0.281 seconds. Median application peak
   memory was 933,421,056 bytes and median client peak memory 1,863,012,352
   bytes; both stayed below the fixed 2,147,483,648-byte limits. The harness
   failed closed during rehearsal on direct-helper import and read-only SQLite-open
   defects; both were corrected, regression-tested and independently cleared before
   retained runs began. Retain the summary, all three raw run records, attestations,
   logs, resource/process captures and cleanup proofs under
   `docs/benchmarks/phase0-concurrent-clients-20261009/`. Final independent evidence
   review returned CLEAR — DOCUMENTED DEVIATION after verifying every retained
   hash, result binding, count, measurement, identity and cleanup proof. Novice wording
   review returned CLEAR, and the final complete Docker suite passed 1,206 tests
   with 14 expected skips. This is a local synthetic single-worker development
   result, not a multi-worker, live-scan, Range, production, or mission-readiness claim.

#### Exit criteria

- Reopening a page does not recreate expensive analysis.
- Duplicate imports do not reproduce work.
- Duplicate service fingerprints do not reproduce enrichment.
- Failed enrichment does not destroy previous valid analysis.
- Last Seen remains traceable.

---

### PHASE 2 — Existing Characterization Refactor

Purpose: Move current capabilities onto the persistent engine before adding
high-volume passive evidence.

#### Steps

1. Preserve and improve Saved Networks.
   2026-09-27 scan-navigation refinement start: under Nmap Scans, group only
   Saved Networks, No-Strike Exclusions and Scan Profiles under one nested,
   collapsible Scan Details entry. Keep New Scan, Active Scans, Schedules,
   Scan History and Import Nmap Evidence beside that subgroup. Preserve direct
   task links, current-page highlighting, keyboard disclosure behavior and
   automatic expansion of every ancestor while a contained task is active.
   Scan-navigation refinement completion: the shared shell now supports nested
   disclosures and opens every ancestor for the active task. Scan Details
   contains exactly Saved Networks, No-Strike Exclusions and Scan Profiles; all
   other Nmap destinations remain sibling links with unchanged addresses. Direct
   loading, keyboard disclosure, active highlighting, collapsed navigation and
   Operator Guide behavior passed live browser review with no console errors.
   QUALITY GATE: CLEAR; full Docker suite 655 passed, independent focused
   suite 80 passed, novice operator review PASS, and `git diff --check`
   found no whitespace errors.
   - Add an optional, persistent association from a Saved Network to one active
     Network Scope. Analysts may select or deliberately change the association;
     administrators continue to create and archive scope identities.
   - Show the inherited scope during scan review, carry its exact opaque ID into
     each future scan run and artifact observation, and do not ask the analyst to
     select it again for every scan. A later Saved Network change must never rewrite
     the scope retained with earlier runs or evidence.
   - This is an explicit reviewed association, not scope inference from the Saved
     Network name, CIDR or target text. Manual XML without a trustworthy Saved
     Network link continues to require an explicit whole-file decision.
   2026-09-27 Saved Network scope-association implementation start: record each
   analyst choice as an append-only, revision-checked association event instead
   of changing a scope field in place. A scan made only from Saved Networks may
   inherit a scope when every selected network has the same current active scope;
   manual, combined, unassociated and mixed-scope requests remain visibly
   unscoped and are still allowed to collect. At submission NCT must recheck the
   reviewed association under the same write lock that records an immutable run
   scope snapshot. Scoped artifact observations copy that retained snapshot, so
   later Saved Network or scope changes cannot rewrite history. New schedules pin
   the reviewed scope context at creation and stop with an explicit error if that
   scope is later archived. Existing Saved Networks, runs, artifacts and schedules
   remain readable and unscoped; no name, CIDR, target, filename or content-based
   scope inference or backfill is permitted.
   Saved Network scope-association completion: the Saved Network editor now saves
   target details and future-scan context as one transaction, with required reasons
   for assignment, change or clearing and a clear unscoped choice. Submission rechecks
   the exact reviewed association under the run write lock; database rules bind each
   run, schedule and artifact snapshot to its authoritative scope and source rows,
   reject archived scopes, malformed audit data, stale direct-run associations and
   cross-origin mutation, while retaining a schedule's already-reviewed context after
   later Saved Network changes. Scan review and history show the retained context;
   manual, combined, mixed and unassociated targets remain visibly unscoped. The first
   independent review halted on weak direct-write provenance, a local-mode origin gap,
   a schedule error response and partial two-step saves; a second attack pass found
   historical-association and archived-scope insert gaps. All findings were corrected
   and independently reproduced. QUALITY GATE: CLEAR; full Docker suite 664
   passed, independent focused suite 95 passed, novice operator review PASS,
   and live browser save, inherited scan review and console checks passed. No scope is
   inferred and no earlier run or evidence is rewritten. No architecture deviation.
   Superseded for new collection on 2026-10-25: the later reviewed Mission
   Environment active-scope decision now gives new manual, combined and unassociated
   collection explicit context without rewriting this historical behavior or evidence.
   2026-09-27 finalized-scan foundation processing start: add an explicit, retryable
   Scan History action for the retained aggregate `scan.xml` from a finalized automated
   run whose immutable run and artifact-observation context already carry one reviewed
   Network Scope. Resolve the exact observation and scope server-side, never infer from
   target text or current Saved Network settings, and never process discovery/TCP/UDP
   component XML as separate assessments. Status reads must remain read-only; processing
   must reuse the verified Nmap adapter and atomic coordinator, retain exact replay and
   failure recovery, create no scan or network contact, and leave current Analyze, Hunt,
   Reach and Map consumers unchanged. Unscoped, mixed-context, manual-target and legacy
   runs remain visibly ineligible rather than receiving a guessed scope.
   2026-09-27 finalized-scan foundation processing complete (foundation): Scan History
   now offers analysts and administrators an explicit, retryable action for one completed
   run's registered aggregate `scan.xml`. The server resolves the exact run, artifact
   observation, immutable Network Scope and signed-in actor; component XML and client
   scope/parser/actor claims are excluded. Processing verifies the canonical bytes,
   records durable running/complete/error/interrupted status, preserves corrected
   assignment history and exact replay, and publishes assessment, entity and receipt
   records atomically without network contact or changes to current views. Startup marks
   stranded work retryable, and status reads remain read-only. The first final review
   halted on unsafe file-first scan deletion, nondeterministic same-second retry ordering
   and active work being labeled interrupted. All three were corrected: protected single
   and bulk deletion now fail closed before any file removal, concurrent processing and
   deletion are serialized by the database, true insertion order selects the latest
   attempt, and running work is distinct from restart-recovered interruption. Processed
   or scope-linked scan history is therefore intentionally retained; unprotected scan
   deletion remains available. QUALITY GATE: CLEAR; full Docker suite 697 passed,
   focused deletion/processing suite 44 passed, novice operator review PASS, and
   live browser reload, retained-scope, guide and console checks passed. No architecture
   deviation; No-Strike behavior and current Analyze, Hunt, Reach and Map views remain
   unchanged.
   2026-10-04 novice end-to-end operator-validation start: an entry-level network
   analyst is using only the built-in Operator Guide in an isolated Docker lab to
   create scope and Saved Network context, run authorized Nmap evidence collection,
   perform a real password-prompt SSH configuration pull, and follow the retained
   evidence through Current Network, Network Devices, Changes Over Time, Hunt, Reach,
   Map, exports, and System Health. The gate requires each main workflow to be used at
   least once, exact instruction gaps to be corrected, a clean reload/console check,
   independent quality review, and a novice retest. The first finding is a wording
   contradiction: loopback-only local development is deliberately accepted as a secure
   browser context, while the page stated that every plain-HTTP address was disabled.
   2026-10-04 novice end-to-end operator-validation complete (foundation):
   the novice completed the normal analyst path with only the live UI and Operator
   Guide against an isolated `172.30.77.10/32` lab target: scope and Saved Network
   setup, No-Strike/profile review, direct Nmap scanning, a real password-prompt SSH
   configuration pull, retained history and source files, scoped device receipts,
   Current Network, Network Devices, Changes Over Time, Hunt, Reach, Map, exports, and
   System Health. Findings corrected explicit analyzer-interface selection, the local
   loopback secure-context explanation, an informational Cisco VRF line that had been
   mistaken for unsupported configuration syntax, and automated intake being frozen
   before the aggregate `scan.xml` was registered. Independent review then reproduced
   the remaining restart window between final XML registration and intent creation.
   Startup recovery now closes only that bounded case: the run must have the new immutable
   intake marker, completed status, exactly one registered aggregate `scan.xml`, intact
   canonical content, and no existing intent. Unmarked historical runs remain untouched.
   Run
   `041f8c6a1b5e46e8938d295a4f259a5d` then completed on `eth1` with one directly
   responsive host; automatic processing required no manual queue action, Scan History
   showed Scoped evidence ready, and System Health simultaneously showed Ready with all
   three stages complete. The guide and page wording now explain repeated running/startup
   address receipts, saved-scan confirmation limits, missing source-time ordering,
   unrelated retained evidence in Current Network and Map, and the single-scan HTML
   report. Shared exports provide an accessible visible download-start confirmation.
   The novice used every main workflow and passed the final browser retest. The left
   selector remained usable, with a non-blocking follow-up to consider a clearer linear
   preparation path because Network Scopes and Saved Network/scan-safety setup currently
   require backtracking and `Scan Details` can sound like results rather than setup.
   Final full Docker suite 1006 passed, 4 skipped; updated focused suite 128
   passed; crash-window/explicit-route suite 20 passed; all four
   browser-runtime regression scripts passed; `git diff --check` passed. QUALITY GATE:
   CLEAR - DOCUMENTED DEVIATION. Instead of widening final artifact registration into
   a cross-module atomic admission transaction, the accepted restart-safe design uses a
   narrowly bounded startup reconciliation over immutable new-run markers and exact
   finalized aggregate authority. This preserves existing registry transaction boundaries
   while excluding unmarked history and incomplete or ambiguous aggregate evidence. This
   clearance is foundation-development only; it is not Range, mission, or stable-main
   acceptance.
   2026-10-04 authorized home-network validation start (foundation): validate the
   complete live workflow against the user-authorized `10.0.0.0/24` home subnet with
   a dedicated Saved Network, immutable Network Scope association, and scan profile.
   The exact coverage is Nmap top 1,000 TCP ports plus top 100 UDP ports, service
   version detection, and traceroute. The preflight must confirm the analyzer route,
   shared No-Strike state, effective target count, and split TCP/UDP command plan
   before contact. Exploit-DB must be installed into NCT's offline read-only database
   first. Completion requires retained source evidence, automatic foundation intake,
   manual SearchSploit candidate enrichment from the new scan, a second identical
   enrichment request proving persistent-cache reuse, browser review, and independent
   quality review. No address outside `10.0.0.0/24` is authorized by this validation.
   First-run deviation: profile v1 used normal `T3` timing and was cancelled cleanly
   after 37 minutes when the TCP phase remained at 97 percent and projected beyond the
   one-hour run limit, leaving insufficient time for UDP. Its audit record is retained.
   Profile v2 kept the exact authorized targets, port coverage, service detection,
   traceroute, scope and No-Strike state while using NCT's standard fast `T4` timing;
   it was cancelled cleanly at approximately 24 percent after 12 minutes when the user
   redirected local acceptance to common ports and reserved the full top-port run for
   the Range analyzer. UDP retained its bounded retry and per-host timeout controls.
   2026-10-04 Active Scans queue-presentation refinement start: keep the actively
   executing scan as the default and only main progress detail. Waiting scans move to
   a compact expandable list that exposes their retained settings and cancellation
   control without replacing the live scan. When no scan is executing, the main panel
   should clearly report analyzer availability while the waiting list remains usable.
   Completion requires queue-order/cancellation regression coverage, guide updates,
   live browser checks with active and pending work, and novice and independent review.
   2026-10-04 authorized home-network development acceptance complete: the user-approved
   local acceptance profile used common TCP and UDP ports, service detection, fast
   timing and traceroute against only `10.0.0.0/24`. Run
   `f3909b15395f4c0dbccc0dc25125be10` completed both protocol phases in approximately
   nine minutes with exit code zero, retained the aggregate and per-protocol XML,
   standard output/error, packet capture and manifest, and registered the aggregate
   `scan.xml` with SHA-256
   `604c66a1fd039bcbf4fea4a34283e56a78475cb93c5ea0b6865caedaa81ec8a2`.
   Eighteen addresses answered discovery, sixteen returned direct Nmap response
   evidence, and two `-Pn` assumed-up targets were retained without being counted as
   confirmed hosts. Automatic foundation intake completed on its first attempt for the
   explicit Home Network scope without manual processing. Offline SearchSploit then
   searched 26 findings through 14 distinct product/version queries, skipped 14 findings
   without a product, matched six systems to 132 analyst-review candidates, and returned
   39 CVEs, 108 CVE-linked candidates, 24 candidates without CVEs and no warnings. An
   identical repeat returned 14 cache hits and zero misses. The Hunt browser showed the
   same totals and the candidate-not-vulnerability qualification with no browser errors.
   The official Exploit-DB archive is retained as offline read-only version
   `20261004T230037Z-04bbeb489265` with archive SHA-256
   `04bbeb4892650d0332ae2b93c3e7c1187f4c74e6ca4f26cbcad1ae477c7005d0`.
   The originally requested top 1,000 TCP plus top 100 UDP coverage is intentionally
   deferred to the Range acceptance run; the two cancelled local attempts remain in
   the audit history and are not represented as completed evidence.
   2026-10-04 Active Scans queue-presentation refinement implementation complete:
   the main panel follows only the run using the analyzer and otherwise reports that the
   analyzer is available. Pending scans remain in a separate count-bearing dropdown;
   each row exposes the saved target, profile version, protocol/port coverage, interface,
   timeout, owner, requester, queue position and cancellation control. Queue refreshes
   preserve an open row. An isolated live browser acceptance kept the active run visible
   while a pending row remained open across multiple refreshes, cancelled the pending
   scan without changing the active run, then cancelled the active test and returned to
   the idle state. The page and contextual guide explain the separation. Focused UI
   coverage passed 62 tests. Novice review PASS identified one non-blocking
   ambiguity when waiting work exists during an idle transition; the empty state now
   says that waiting scans appear below and start in queue order. The full Docker suite
   passed 1006 tests with 4
   skipped, all four browser-runtime scripts passed on the host, `git diff --check`
   passed, and the Nmap and Hunt browser consoles remained clear. This is foundation
   development acceptance only; it is not Range, mission, stable-main or production
   acceptance.
   2026-10-04 Active Scans independent-review halt and correction start: the reviewer
   reproduced four gaps that normal-timing browser acceptance did not expose. A queue
   refresh could close a waiting row opened while its request was in flight; an active
   run could disappear after more than 200 newer history records; an older active-status
   response could overwrite a newer response; and opening historical details replaced
   the live Active Scan panel. Downstream completion remains halted until active work is
   queried independently of history limits, asynchronous responses are generation-owned,
   waiting-row state is captured immediately before rendering, and retained details open
   inside Scan History. Actual-handler race regressions, large-history server coverage,
   live browser validation, full-suite validation and independent re-review are required.
   2026-10-04 Hunt exploit-reference consolidation start: remove the manual Find
   potential matches action and the separate Offline exploit matches selector. Hunt
   Network Evidence will automatically compare retained product/version fingerprints
   with the active offline Exploit-DB index after network-wide or focused evidence loads.
   Candidate filters, exposure context, cache behavior, candidate-not-vulnerability
   wording and offline database management remain available in that workspace. A newer
   evidence selection must own the enrichment response so stale results cannot replace
   the current view. The built-in How NCT Works guide and contextual Operator Guide must
   explain the automatic, offline, non-executing analysis.
   2026-10-04 Active Scans correction validation complete, independent re-review
   pending: the queue endpoint now selects every queued or active run before applying
   any history limit. Queue and active-view requests use generation ownership so older
   responses cannot replace newer state, open waiting rows are captured immediately
   before rendering, and retained details expand inside their Scan History row without
   replacing or stopping the live Active Scan view. Actual production-handler runtime
   tests reproduce the in-flight row and response-order races; the server regression
   places one running scan behind 205 newer completed records. Live browser validation
   kept the idle Active Scan state unchanged while opening the completed home-scan
   commands and evidence downloads inline. The earlier quality-gate halt remains in
   force until the independent reviewer reproduces and clears these corrections.
   2026-10-04 Hunt exploit-reference consolidation implementation validation complete,
   independent re-review pending: Network Evidence automatically runs the local offline
   candidate comparison after both network-wide and focused evidence loads. The manual
   button and separate navigation entry are removed; all candidate, CVE, exposure and
   database-management controls remain in Network Evidence. Generation ownership drops
   obsolete enrichment responses. The focused home evidence and combined network view
   each automatically returned the expected 14 queries, six matched systems, 132
   candidates and candidate-not-vulnerability explanation, with no browser console
   errors. The built-in guide and contextual guide describe the automatic local analysis.
   Focused tests passed 78 with 2 skipped because Node is not installed in the Linux
   container; both production-handler JavaScript regressions passed directly on the host.
   The full Docker suite passed 1007 with 6 skipped, and `git diff --check` passed.
   These changes remain foundation-development only and are not Range, mission or
   stable-main acceptance.
   Live user acceptance immediately found that the revised Network Evidence task rule
   exposed the overview, filters and automatic candidates but omitted the Systems panel,
   hiding the host rows even though their data had loaded. The task grouping now keeps
   Systems visible with Network Evidence and keeps automatic candidate context visible
   when Systems is selected. This presentation regression requires browser revalidation
   and remains part of the pending independent gate.
   The independent re-review then reproduced two cross-handler races that the first
   generation tests did not cover: an older queue response could clear a newer active
   lookup, and an older focused Hunt request could replace a newer evidence selection
   before starting candidate analysis. Active-state reads now share applied-response
   ownership across queue, lookup and polling while retaining separate poll continuity;
   Hunt uses one evidence-selection generation from initial load through automatic
   candidate association. Cross-handler production-code regressions are required before
   the halt can clear.
   2026-10-04 Hunt candidate-presentation revision start: user acceptance rejected a
   separate candidate-results section. Keep hosts and services in the Systems bulk table,
   associate CVE references with the exact host/service row, and expand titles and links
   in place. Candidate filters and offline database management move under Network Filters.
   Network Evidence must show the Systems table by default. This revision preserves
   automatic offline analysis and candidate-only semantics while removing the extra
   candidate workspace and navigation surface.
   2026-10-04 Hunt candidate-presentation implementation complete, quality gate
   pending: Network Evidence now keeps automatic offline candidate analysis inside
   the Systems bulk tables. The combined Capabilities view has one expandable CVE
   cell per matched host; filtered finding rows keep service-specific expansion, and
   Inventory provides one host-level expansion. The former candidate-results section
   and navigation entry are absent. Candidate and CVE filters plus offline database
   maintenance remain collapsed under Network Filters. Browser validation loaded 18
   systems, associated six matched systems from 14 product/version queries and 132
   candidates, and showed a single combined 28-CVE/86-candidate expansion for the
   multi-service test host. Reviewer-found corrections ensure that a newer no-op active
   scan confirmation owns status over older queue responses, duplicate hostnames across
   Network Scopes cannot share candidates, and CVE/year/status/exposure filters change
   the visible candidate lists in both Capabilities and Inventory. Focused validation
   passed 78 tests with 2 skipped; the full Docker suite passed 1007 with 6
   skipped, both production-handler JavaScript regressions passed, browser checks and
   the browser console were clean, and `git diff --check` passed. Novice operator review
   PASS found the unified placement and navigation understandable; large candidate
   lists remain deliberately collapsed and filterable. QUALITY GATE: CLEAR —
   DOCUMENTED DEVIATION. Full top-port coverage remains deferred to Range acceptance,
   and offline candidate associations remain review leads rather than confirmed
   vulnerabilities. This is foundation development acceptance only; it is not Range,
   mission, stable-main or production acceptance.
   2026-10-04 offline exploit-reference maintenance relocation and Range-package
   preparation start: move full Exploit-DB update, air-gapped upload, saved-version
   activation and rollback controls from Hunt filters to Settings / System Health.
   Keep the active database readiness visible in Hunt and add an obvious shortcut beside
   Refresh network view. The maintenance page must explain staging, activation, rollback,
   and that reference updates neither rescan the network nor change retained evidence.
   After browser, focused, full-suite, novice and independent review, build an immutable
   air-gapped package with the exact tested NCT and Caddy images plus a SHA-256 checksum.
   Package preparation does not establish Range readiness; target installation, HTTPS,
   login, password reset, offline database upload and live device-field acceptance remain
   separate checks on the Range.
   2026-10-04 offline exploit-reference relocation implementation complete and package
   source candidate validated: Hunt keeps database readiness beside its automatic CVE
   filters and adds Manage offline exploit references beside Refresh network view. Full
   online update, air-gapped archive upload, staged activation and saved-version rollback
   now live in the first System Health section with a four-step operator explanation.
   The built-in README, air-gapped guide and contextual Operator Guide use the new path.
   Novice review initially found three generic hover topics; the archive selector,
   previous-version selector and Hunt shortcut were corrected and rechecked PASS.
   The independent gate is CLEAR — DOCUMENTED DEVIATION because System Health remains
   administrator-only while the existing update API authorization contract is unchanged.
   Focused checks passed 100 tests, final script/UI/API checks passed 79 tests, the
   full Docker suite passed 1007 with 6 skipped, the Hunt runtime regression and every
   Range shell syntax check passed, browser navigation and installed-database status were
   verified, the browser console was clean, and `git diff --check` passed. Included Range
   scripts now agree on `network-characterization-tool:0.16.0-range-20261004-r1`.
   Building and checksumming the immutable image bundle remains the next packaging step;
   target-Range acceptance remains pending.
   2026-10-04 final operator-acceptance corrections start: before sealing the Range
   package candidate, keep each Least Frequency Analysis table header above its first
   result at every scroll position. Also remove the ambiguous Hunt `Port / source`
   wording by labeling the column simply `Port` and naming the detected service and
   product fingerprint separately, with an explanation visible in the Systems
   workspace. Re-run browser, focused, full-suite, novice and independent quality gates
   before packaging.
   2026-10-04 Hunt Inventory CVE disclosure revision start: replace the expanded host's
   flat CVE chips and candidate list with a compact hierarchy grouped first by observed
   port/protocol, then by individual CVE. Keep the complete candidate set available,
   retain candidates without a CVE in a labeled group under the related port, and keep
   every port and CVE collapsed until the analyst chooses to open it. Each port must also
   offer one control to show or collapse all of that port's CVEs at once.
   2026-10-04 final operator-acceptance corrections implemented and independently
   reviewed by the novice operator PASS, final quality gate pending: LFA peer-group
   headers now remain in normal table order above their first result at initial load and
   after scrolling. Hunt labels the two evidence columns `Port` and `Service / product
   fingerprint`, explains both directly in Systems, and groups every host's candidate
   references under collapsed port/protocol and CVE levels. A per-port control opens or
   collapses every CVE for that port without opening other ports; candidate references
   lacking a CVE remain in a separate collapsed group. The Operator Guide explains port,
   CVE, show-all and collapse actions. Focused UI checks passed 62 tests, the Hunt
   runtime regression passed, the full Docker suite passed 1007 with 6 skipped, live
   browser interaction verified 28 CVEs and 86 candidates grouped across four ports with
   14 CVEs under 80/tcp, both browser consoles were clean, and `git diff --check` passed.
   These are foundation development checks; Range installation and acceptance remain
   pending, and the air-gapped package will be rebuilt only after the final reviewer gate.
   2026-10-04 final Hunt table acceptance revision start: user review found that the CVE
   cell compressed into a narrow, tall column in the Capabilities view and that Dataset
   badges required a trip back to the filter panel. Give candidate cells a readable
   minimum width with controlled wrapping and horizontal table overflow, and make every
   Dataset badge apply the existing Dataset filter in place. Selecting the active badge
   again must clear that filter; the active badge and filter summary must stay in sync.
   2026-10-04 final Hunt table acceptance revision implemented, novice recheck and final
   quality gate pending: Dataset badges now apply or clear the existing filter and update
   its visible summary and pressed state. Live interaction narrowed 18 combined host rows
   to 12 individual Remote Access & Administration findings, then restored all 18 rows on
   the second selection. Candidate cells now reserve at least 340 pixels, use a 1440-pixel
   scrollable table floor, wrap long reference text within the cell, and stretch the
   per-port control across the available width; the measured live example rendered at
   about 400 pixels instead of the earlier narrow stack. The focused UI suite passed
   62 tests, the expanded Hunt runtime regression passed, the full Docker suite passed
   1007 with 6 skipped, the live browser console was clean, and `git diff --check`
   passed. The Operator Guide explains that Dataset badges change the visible filter only.
   2026-10-04 final operator-acceptance quality gate complete: novice operator recheck
   PASS confirmed the Dataset apply/clear cycle, active state, guide explanation,
   readable large and small candidate groups, horizontal scrolling, and clear Port and
   Service / product fingerprint labels in both Capabilities and Inventory. The
   independent reviewer returned CLEAR — DOCUMENTED DEVIATION after 67 independent
   tests, the expanded Hunt runtime check and diff checks. The documented deviation is
   the user-directed replacement of the prior flat candidate expansion with nested
   port/CVE disclosure plus direct Dataset badge filtering; exact references, filters,
   candidate-only semantics and retained evidence are preserved. Stable `main` remains
   clean. This source is accepted for the next immutable package build; Range installation
   and operational acceptance remain pending.
   2026-10-04 immutable offline package candidate complete: the local transfer bundle
   `NCT-Air-Gapped-Range-Deployment-0.16.0-20261004-r1.zip` contains the exact
   independently cleared source image from commit `479c332`, the locally retained
   `caddy:2-alpine` image, the agreed Range scripts, an updated operator quickstart,
   an internal SHA-256 checksum and a verification receipt. The exact-image smoke
   reported the expected version, build ID and source commit; Hunt, System Health and
   Analyze loaded successfully. Every packaged shell script passed syntax validation,
   the package image tag was consistent, the extracted inner archive matched its
   checksum, and the outer ZIP has its own adjacent SHA-256 file. This is a locally
   verified transfer candidate only. It has not been pushed or installed on the Range;
   Range HTTPS/login, password reset, offline Exploit-DB upload, live device fields and
   operational acceptance remain pending.
   2026-10-04 Range `r2` release-candidate preparation start: GitHub advanced the same
   foundation branch with reviewed full Cisco history collection and multi-site roadmap
   work before the local `r1` line was pushed. Reconcile both histories without force,
   retain legacy `show history` readability, and issue a distinct `r2` image and transfer
   bundle from the merged, fully tested commit. Preserve `r1` as a prior local candidate;
   do not silently replace its recorded digest or checksum.
   2026-10-04 Range `r2` release-candidate preparation and guarded installation complete:
   the remote work was merged without rewriting history, legacy and full Cisco history
   remain readable. The foundation branch was pushed at `d75fb67`; the exact
   `0.16.0-range-20261004-r2` image from that commit was packaged, checksum-verified
   and installed on the Range. The full suite
   passed 1007 with 6 skipped, the focused device-history recovery suite passed
   52 tests, and the Range-script suite passed 9 tests. The independent reviewer
   returned CLEAR — DOCUMENTED DEVIATION for the dual Cisco-history compatibility
   path and retained multi-site planning boundary. The guarded upgrade preserved the
   `/var/lib/nct/data` bind mount, retained a checksum-backed data backup and the stopped
   prior container for rollback, and reported the exact expected version, build and
   source commit. Pre/post inventories matched at 47,950 files, 6 analyst users,
   12 Saved Networks, 8 scan runs, 9 scan profiles and 1 schedule; startup
   logs contained no repeated error, and the separate legacy terrain containers remained
   running. Read-only inspection found all eight historical scan runs complete and still
   unregistered in the Artifact Registry. They remain visible and are parsed directly
   from retained XML until the operator explicitly tests storage backfill; no backfill,
   compaction or saved-analysis action was run during installation. Browser login and
   operator feature acceptance remain pending by user direction, so this is an installed,
   backend-verified Range build rather than completed operational acceptance or promotion
   to `main`.
   2026-10-04 Hunt navigation consolidation start: remove the redundant `Systems`
   sidebar destination while retaining its complete Capabilities and Inventory tables
   inside `Network evidence`. Keep the existing `systemsPanel` anchor for compatible
   direct links. The planned Timeline will use related filters to explain when evidence
   appeared or changed; it complements rather than replaces the current-evidence tables.
   2026-10-04 Hunt navigation consolidation complete: the separate `Systems` sidebar
   destination is removed, while the full Capabilities and Inventory views remain under
   `Network evidence` as `Hosts and services`. Existing `#systemsPanel` links still open
   the retained section. Timeline guidance now tells novice analysts that it will answer
   when observations first appeared or changed, while Network Evidence answers what the
   selected evidence currently reports. Validation: 71 focused UI tests and the full
   suite (1007 passed, 6 skipped); browser checks covered both table views, the legacy
   link, final explanatory text, and a clean console. Novice review passed after the
   wording improvement. Independent quality gate: CLEAR (final recheck: 62 UI tests).
   This is committed development work on `foundation/evidence-engine-v2`; the installed
   Range image remains unchanged until the next deliberately packaged release.
2. Preserve/fix global and scan-specific NO-STRIKE enforcement.
   2026-09-27 No-Strike enforcement review start: verify the shared and
   scan-specific exclusions across safety previews, direct queued scans, scheduled
   scans, fallback paths and portable packages. Define and expose the exact timing
   boundary for queued, running and downloaded work; prevent concurrent safety-list
   changes from losing one another; retain the exact exclusions actually certified
   for each run or package; and stop safely when exclusions remove every target.
   Global exclusions remain additive and profiles must never bypass them.
   2026-09-27 No-Strike enforcement complete (foundation): shared exclusions now
   use atomic, append-only numbered revisions with validated addresses, UTC times
   and server-bound operator identity. Queued, recovered, scheduled, discovery,
   TCP, UDP and approved-fallback contact boundaries recertify the current shared
   list plus the run-specific additions and stop safely when no targets remain.
   Intersecting new rules signal every affected active run before attempting audit
   writes, while the revision and intersection are retained whenever storage is
   available. Scheduled recovery keeps the original target batches; older records
   without that saved list pause for review. Portable packages retain one static
   generation-time safety snapshot. Authenticated analysts may add protection,
   administrators remove it after confirmation, fallback decisions remain with the
   owner or an administrator, and local mode uses the server-owned local-operator
   identity. The prior settings row remains an atomic rollback-compatible mirror;
   re-upgrade conservatively combines exclusions added by older software and
   requires reviewed removals to be repeated. Legacy queued commands are upgraded
   without corrupting their terminal wrapper. QUALITY GATE: CLEAR; full Docker
   suite 682 passed, independent focused safety suite 142 passed plus 9
   authentication regressions, novice operator review PASS, and live browser,
   contextual-guide and console checks passed. No architecture deviation; timing,
   restart, rollback and static-package boundaries are documented in the built-in
   guide.
3. [x] Saved scan profiles:
   - TCP
   - UDP
   - TCP + UDP
   - FPING
   - Traceroute
   - ICS-oriented
   - Custom
4. [x] Retain canonical scan creator, profile, target, protocol and scheduling context.
   Optional callsign display remains Phase 8 presentation and never replaces the
   canonical audit identity.
5. [x] Improve progress and bounded ETA. The Nmap estimate is explicitly scoped to the
   active discovery/TCP/UDP phase; the hard timeout remains a separate complete-run
   safety boundary.
6. [x] Resolve combined TCP/UDP reliability issues. Split phases retain separate
   evidence and an analysis-ready aggregate, preserve a successful protocol when its
   peer fails, and pass deterministic top-1,000 TCP plus top-100 UDP execution. The
   equivalent full live workload remains a Range acceptance check.
7. [x] Make historical Analyze reopen full persisted analysis.
8. [x] Expand scan comparison:
   - hosts
   - ports
   - protocols
   - services
   - versions
   - OS
   - MAC
   - identity
9. Device-config persistence/comparison/deletion.
   - [x] Cisco IOS/IOS XE collection uses `show history all` for retained command-history evidence rather than `show history`, which only reflects the current EXEC-session buffer. Keep vendor/platform history commands separate and preserve legacy collection readability.
   - 2026-10-04 integration validation correction: after reconciling the remote
     Cisco history work with the foundation pipeline branch, full-suite validation found
     that replacing the missing-manifest fallback with only `show history all` broke
     verified summaries for retained legacy evidence labeled `show history`. New
     collections keep the explicit `show history all` command in their manifest. When an
     older manifest has no command identity, the compatibility reader accepts either
     embedded label, preferring `show history all` when both exist. This restores
     file-wrapper/direct-calculation equivalence without reducing new collection coverage.
10. Collapsible/filterable route/config displays.
11. Consolidate TXT/IP-by-OS and related exports into Export Manager.

---

### PHASE 3 — Mission Environment, Tool Access, and Blind Spots

Purpose: Teach NCT what collection tools exist, what is authorized, and what
cannot be seen.

Implementation status (partial Phase 3 declaration, visibility and exact-scope
collection gate completed 2026-10-13): Foundation-only on
`foundation/evidence-engine-v2`. Settings / Mission
Environment now retains explicit tool availability, version and non-secret access
descriptions; per-Network Scope Nmap, Arkime, Kibana and configuration coverage;
Nmap authorization descriptions; device-evidence depth; fixed blind spots; reasons;
optimistic versions; and immutable before/after audit history. Missing records are
read-only Unknown / Unconfigured values and create no database rows. Authenticated
viewers, analysts and administrators can read bounded pages and history;
administrators (or the trusted local operator when authentication is disabled) make
attributed changes. Archived scopes keep their declarations and history but reject
new changes. The active-scan-prohibited blind spot is derived from the single Nmap
authorization value so the two displays cannot disagree. Schema contract v5 provides
a restart-safe migration from v4 and fails closed on unrecognized drift. New scan
work now rechecks the reviewed active Mission Environment scope, any selected Saved
Network association and Mission Environment versions before it can be retained or
contact can begin. A reviewed prohibited scope blocks preview, portable package
generation, active-run admission, runnable schedules and dispatch. New manual and
unassociated collection retains the explicit reviewed active scope; historical
evidence may remain Unknown or unscoped.

Accepted authorization boundary: “Authorized” is an administrator-recorded
description, not permission granted by NCT. “Prohibited” is enforced only after exact
Saved Network, Network Scope and declaration-version review; “Unknown” remains visible
and does not imply permission. Existing scan authorization procedures and No-Strike
controls remain authoritative. The
implementation does not infer authorization from installed software, addresses,
CIDRs, names, Saved Networks, targets, prior evidence, or scan history. Scope-based
scanner warnings, collection enforcement and relevant passive-pivot guidance now use
the exact reviewed active Mission Environment context; optional Saved Network context
must match it. Actual Arkime/Kibana queries and ingestion,
evidence-driven coverage, automatic stale/gap detection and broader analysis adaptation
remain later gates. Phase 3, Range readiness and mission readiness remain open.

Validation: compile checks and 231 focused Mission Environment, scope, package,
scan-execution, schedule, pipeline, profile and UI checks passed. The exact-container
full suite passes 1,614 tests with 16 skipped and one existing dependency warning.
Two deliberate race tests change the reviewed declaration after queue admission and
during portable-package assembly. The final pre-contact transaction blocks the run
before `started_at`, tcpdump or Nmap, releases its leases and retains the reason. The
final package transaction rejects the stale review and writes no ZIP. Browser
validation on the isolated `mission-gate-final2-20261013` build showed the exact scope,
declaration version, prohibited warning and relevant Arkime pivot; disabled Run,
Package and Preview actions; explicit Unknown for manual targets; aligned headers and
readable guidance at desktop and 900-pixel widths; and no console warnings or errors.
Hunt also completed its initial network-evidence load without the legacy `items.map`
failure or timeout. The novice operator gate returned PASS. The independent quality
gate first halted for the two race windows above, then returned CLEAR — DOCUMENTED
DEVIATION after independently passing 18 final boundary checks. Actual Arkime/Kibana
queries and ingestion, evidence-driven coverage, stale/gap detection and broader
analysis adaptation remain open, so Phase 3, Range readiness and mission readiness
remain open.

#### 3.1 Mission Environment settings

- [x] Foundation declaration UI, durable records, bounded history, role controls and
  built-in operator guidance. Tool-specific integration remains open.

Under the settings/hamburger menu, define the hunt environment:

- Arkime version
- Kibana/Elastic version
- Nmap availability/version
- Device-config availability
- Access method
- Network scope
- Authorization constraints

#### 3.2 Authorization scope

- [x] Explicit per-Network Scope Nmap authorization description with Unknown default,
  plus exact active-scope collection warnings, optional Saved Network compatibility and
  prohibited-scope enforcement. Historical manual/unassociated evidence can remain
  Unknown; broader analysis adaptation remains open.

Examples:

```text
10.10.0.0/16 — Nmap authorized
10.20.0.0/16 — Nmap prohibited
10.30.0.0/16 — authorization unknown
```

NCT must never equate tool availability with authorization.

#### 3.3 Device evidence availability

- [x] Explicit device-evidence depth declaration with Unknown default. Automatic
  comparison to retained collections remains open.

Examples:

- Full configuration
- Partial configuration
- Command output only
- Analyst-known/manual
- Unavailable

#### 3.4 Coverage matrix

- [x] Bounded, scrollable Network Scope matrix with Nmap, Arkime, Kibana and
  configuration columns. Evidence-driven coverage calculation remains open.

Show per-network evidence availability:

| Network | Nmap | Arkime | Kibana | Config |
|---|---|---|---|---|
| Engineering | Available | Available | Available | Partial |
| DMZ | Prohibited | Available | Available | Available |
| Management | Available | None | Available | Partial |

#### 3.5 Blind spots

- [x] Fixed reviewed blind-spot declarations, with active-scan-prohibited derived
  from Nmap authorization. Automated stale/gap detection remains open.

Explicitly model:

- No passive coverage
- Active scan prohibited
- Missing configuration
- Unknown NAT
- Partial route knowledge
- Telemetry gap
- Stale evidence
- Unsupported parser/field mapping

#### 3.6 Adaptive UI

[x] Exact-scope adaptive collection gate completed 2026-10-13 and reconciled
2026-10-25. Resolve every new collection through the reviewed active Mission
Environment Network Scope and declaration. Optional Saved Network associations must
match that active context. Relevant passive pivots require both tool availability and
per-scope coverage. A known Nmap-prohibited scope must block runnable previews, active
run admission, portable packages, enabled schedules, manual schedule starts and final
dispatch using one server-side decision. Association and declaration versions are
rechecked before admission/contact and retained with accepted work. Manual,
unassociated and mixed manual portions retain the explicit reviewed active scope; they
never inherit permission from a matching CIDR or create a reusable Saved Network
association. Historical evidence remains unchanged. No-Strike and the established operator authorization process
remain separately authoritative. A prohibited paused schedule may be retained as a
clearly blocked planning record, but enabling, manual occurrence creation, cadence
dispatch and a previously prepared waiting occurrence all recheck the live decision
before a worker can start. Actual passive-tool integration and evidence use remain open.

Only show relevant pivots for the configured environment.

If the team has Arkime + Kibana only, do not produce filters for 15 unrelated
products.

---

### PHASE 4 — Manual and Partial Evidence Intake

Purpose: Allow analysts to partially fill gaps without pretending the evidence
was machine-collected.

#### Intake modes

- Paste configuration
- Paste CLI output
- Structured device form
- Manual interface
- Manual route
- Manual ACL/policy
- Manual NAT relationship
- Manual service
- Manual host relationship
- Analyst observation

#### Provenance

Manual evidence records:

- Analyst
- Callsign
- Time
- Source description
- Confidence
- Notes

Manual evidence can participate in Map/Reach/Hunt/etc., but remains visually
distinct from collected evidence.

---

### PHASE 5 — Universal Query and Pivot Engine

Purpose: Make every meaningful object a launch point for deeper investigation.

#### Common context

- Host
- IP
- Subnet
- Port
- Protocol
- Service
- Source
- Destination
- Time range
- Evidence source

#### Contextual actions

- Analyze
- Hunt
- Timeline
- Reach
- Map
- Generate Arkime filter
- Generate Kibana filter
- Add to Lens
- Add to Dashboard
- Pin to Report
- Create Finding
- Create Recommendation

#### Filter generation

Provide:

- Minimal — shortest useful filter
- Narrow — additional context
- Exact — isolate specific evidence when practical

Always include the required timeframe when known.

#### Kibana profiles

Map logical fields to the environment's actual schema.

---

### PHASE 6 — Arkime and Passive Characterization

Purpose: Make passive traffic capable of standing on its own when Nmap is
unavailable or prohibited.

Arkime support must be tiered.

- [~] 2026-10-19 — isolated passive-integration test range development started.
  NCT is being developed and validated in an isolated test range with Arkime and
  Security Onion so passive-evidence integrations can be exercised without treating
  development work as deployed capability.
- [x] 2026-10-20 — bounded Arkime lab validation completed. Representative
  retained packet evidence was captured and searched successfully, and the lab was
  returned to its prior operating state after the test. Detailed operational evidence
  is retained in `docs/RANGE_OBSERVABILITY_VALIDATION_RECORD.md`.
- [~] 2026-10-20 — Security Onion lab replacement started on verified separate
  local storage. Hardware-health evidence stopped the planned reuse of the existing
  shared pool. Its volumes remain untouched while replacement manager/search and sensor
  guests are provisioned on separately verified storage. This is a test-range recovery
  decision, not a Security Onion or NCT readiness claim; exact evidence and limits are
  retained in `docs/RANGE_OBSERVABILITY_VALIDATION_RECORD.md`. During manager setup,
  the ISO's default kernel crashed while configuring Fleet. The manager was moved to an
  alternate kernel already present on the same verified ISO; recovery and
  acceptance testing then exposed a separate search-process crash. Host BIOS and
  microcode remain a stability gate before manager acceptance can resume. The prepared
  firmware update was safely deferred without flashing; all replacement Security Onion
  guests remain stopped. Bounded passive-evidence development may continue on the
  separate development workstation with copied exports or isolated fixtures, but the
  host and Security Onion acceptance gates remain open.
- [~] Arkime and Security Onion integration testing remains in progress. This work
  does not yet establish Tier A passive-network analysis, full Arkime and Security
  Onion integration, Range readiness, mission readiness, or availability on main.
- [x] 2026-10-21 — FPING fallback compatibility repaired after live home-VLAN
  scans failed before their TCP and UDP phases. Four operator-started scans retained
  a clear failure reason instead of evidence: FPING reported no responsive hosts, then
  the fallback preview tried to flatten independently selected TCP and UDP top-port
  scopes into one command. NCT now preserves the two exact protocol phases, shows both
  full-target commands before approval, and retains the explicit authorization gate.
  The scan builder, fallback approval panel, Operator Guide, and built-in How NCT Works
  guide explain that FPING is ICMP-only, that zero replies do not prove an empty network,
  and that Nmap discovery is usually clearer for authorized routed-VLAN work. The panel
  labels and displays every separate protocol command before approval. A regression
  test executes the complete zero-host, approval, TCP top-1000, UDP top-100 path with isolated fake
  processes. Docker validation passed with 1,801 tests and 18 skips; the focused scan,
  profile, and UI contract set passed again after the guide update with 96 tests. The
  four earlier failed runs remain accurate failed history and must be replaced by new
  scans; no historical record or source evidence was rewritten.
- [x] 2026-10-21 — dedicated NCT scanner access to the approved home test VLANs
  completed. The isolated lab now permits only the dedicated NCT scanner to
  initiate active checks toward the five operator-approved VLANs while retaining the
  existing isolation policy for other range systems. The routed firewall preserves
  NCT's exact source identity for those destinations and keeps its automatic outbound
  translation rules for other traffic. A live discovery run from the deployed NCT
  container completed across all five VLANs and reported responsive hosts in every
  one. The deployment now has five named Saved Networks associated with one reviewed
  Home Network scope, whose Mission Environment record marks Nmap coverage available
  and the operator-approved Nmap boundary authorized; passive and configuration
  coverage remain explicitly unknown. Operator guidance now requires selection of a
  named Saved Network, confirmation of the Home Network scope and review of the scan
  profile, timing and No-Strike exclusions before starting; the authorization label
  does not approve arbitrary targets or probes. Exact operational evidence and
  limitations are retained in `docs/RANGE_OBSERVABILITY_VALIDATION_RECORD.md`. This is
  an isolated lab capability and does not establish Range readiness, mission readiness,
  Kubernetes readiness or availability on `main`.
- [~] 2026-10-20 to 2026-10-21 — exact Range Arkime connector acceptance is
  operational with one visual closeout still open. Read-only
  inventory confirmed that the existing Arkime guest retains separate system and
  capture disks and that Arkime Capture, Viewer and OpenSearch start together on its
  planned isolated management address. The range router was restored for this trial.
  The older NCT/Python guest remains preserved and unchanged because no reachable
  operating system was confirmed. The acceptance plan therefore uses a new
  side-by-side Ubuntu guest on verified separate storage. Docker Compose will run the
  current single-container NCT package for the first live Arkime connector test.
  Kubernetes is not installed or enabled during this connector trial; the guest is
  sized and networked so a single-node Kubernetes runtime can be installed and
  qualified later at its separate roadmap gate. Docker Compose is not being
  represented as a Kubernetes deployment. This is an authorized, bounded exception
  to the unresolved host-firmware stability gate: only the existing Arkime guest,
  range router and the new NCT guest may run; Security Onion guests remain stopped;
  guest autostart remains disabled; and no firmware, capture topology or retained
  evidence is changed. The first connector test is capped at 1,000 records and 10 MiB.
  Stop the trial immediately for an OpenSearch or Arkime crash, a kernel or clock
  error, memory or swap pressure, storage pressure, or repeated service restarts. The
  trial must prove Arkime authentication, bounded Sessions API retrieval, exact-source
  retention, restart behavior and visible NCT receipts before this item can close. The
  existing guests and retained evidence must not be deleted or modified as a shortcut.
  The isolated Compose deployment now runs the exact foundation build and uses a
  dedicated API-only Arkime account over verified HTTPS. A ten-minute pull completed
  with zero records, then a bounded 24-hour pull completed with 69 retained session
  records. Both attempts retained their exact response, scope and receipt metadata.
  After an intentional NCT container restart, both completed attempts and both retained
  imports remained available through NCT, including the 69-record result. Arkime
  Capture, Viewer and OpenSearch reported no service restarts; the NCT container used
  about 60 MiB during the final check; no swap or storage pressure appeared; and only
  the three guests authorized for this exception were running. The temporary setup key
  and disposable validation scripts were removed after verification. The connector is
  therefore working in the isolated Range through Docker Compose. The final browser
  closeout remains open only because the operator workstation has not yet trusted the
  private NCT web certificate authority. This NCT web CA is separate from the Arkime
  Viewer CA mounted into NCT for API access, and the browser warning must not be
  bypassed. Closeout requires trusting the approved NCT CA and opening both the live
  Arkime page and one retained receipt without a certificate warning. The live health
  and authenticated receipt APIs pass, and the same build's Arkime page already passed
  the local browser runtime check.
  Kubernetes installation, Tier A data, Security Onion integration, host-firmware
  acceptance, mission readiness and promotion to `main` remain separate gates.
- [x] 2026-10-20 — bounded manual Tier D Arkime intake completed on the foundation
  branch. NCT now accepts a bounded Sessions JSON export, requires explicit Network
  Scope, sensor, query-window, bounding and separate export/capture completeness
  context, retains the exact source through the Artifact Registry, and publishes
  immutable paged session receipts only after whole-file validation. Raw download
  re-verifies the canonical file without following replacement links. The complete
  Docker suite passed 1,767 tests with 18 skips; the final focused suite passed 143
  tests with one environment skip, the browser runtime paging and request-ownership
  checks passed under Node, and the independent gate returned CLEAR — DOCUMENTED
  DEVIATION. This development milestone does not ingest PCAP, query Arkime, merge
  overlapping observations, infer coverage, prove an open listener or satisfy the
  still-required Tier A summary path. The actual retained Range export is not present
  on the development workstation, so compatibility remains unverified until that exact
  file is checked without contacting the range. It is development-ready on the
  foundation branch, not Range-ready, mission-ready or available on `main`.
- [x] 2026-10-20 — bounded read-only Arkime API connector implementation and
  validation completed. Administrators can save
  immutable Network Scope-specific pull definitions, pause or enable their schedules,
  and analysts can run one bounded window, cancel work or explicitly retry the same
  saved window. Deployment settings supply the HTTPS endpoint, Digest user, password
  file and optional CA; credentials never enter saved definitions, receipts or errors.
  One restart-aware worker freezes the exact scope, query and connector identity before
  contact, prevents rapid catch-up, retains accepted responses through the Artifact
  Registry and stops on partial, unknown, failed, cancelled or interrupted results.
  Page reads never contact Arkime. The complete Docker suite passed 1,796 tests with
  18 skipped; the expanded focused regression passed 171 tests, the Arkime browser
  runtime check passed, the rebuilt isolated container reported ready, and the novice
  operator returned PASS at normal and narrow widths with no console errors. Live
  Range compatibility, Tier A records, PCAP workflows and downstream correlation remain
  open, so this is foundation-only and is not Range-ready, mission-ready or on `main`.
  The first independent closeout returned HALTED FOR REVIEW after reproducing five
  boundary failures: manual retries could move the scheduled cursor, definitions after
  the first 100 were hidden, a slow response could exceed the advertised deadline, a
  1,001-row response could bypass the connector ceiling, and queued work did not freeze
  its parser contract. Corrections now preserve retry purpose, reject obsolete scheduled
  retries, page every definition, isolate each HTTPS transfer in a killable helper to
  enforce a hard DNS/authentication/header/body deadline and shutdown bound,
  validate the real row count, and reject incompatible queued work before contact.
  The independent re-review exercised the real slow-header and slow-body paths, worker
  shutdown during transport startup, retry scheduling, paging, row ceilings and frozen
  processing versions; its 56-test closeout returned CLEAR — DOCUMENTED DEVIATION.
- [x] 2026-10-20 — novice-oriented Arkime connector deployment runbook completed.
  The Range procedure now explains Arkime HTTPS, the dedicated API-only `arkimeUser`
  account, verified CA transfer, root-only password handling, the optional Compose
  override, one-row authentication verification, the first bounded pull and ordered
  troubleshooting. The account is not represented as endpoint-scoped because Arkime's
  minimum standard Viewer role can read more than one API; NCT still calls only the
  Sessions endpoint. The optional Compose overlay rendered with every required setting
  and the protected secret mount; its documentation link and path checks passed. The
  independent gate returned CLEAR — DOCUMENTED DEVIATION, and the novice operator
  returned PASS after verifying the final copyable time-window and deployment
  recovery steps. The runbook does not clear live Range acceptance, Kubernetes or
  host-firmware gates.

#### 6.1 Tier A — Summary export

Lowest-cost/manual option.

- [x] 2026-10-21 — bounded Tier A communication-summary intake completed. NCT now
  accepts one bounded NCT Arkime Summary CSV v1 file with explicit Network Scope,
  observation point, query window, bounding rule, query expression, grouping basis and
  separate operator export/capture declarations. It validates the whole file before
  publishing immutable grouped receipts, retains exact source bytes through the Artifact
  Registry, keeps duplicate-content uploads as separate observations, exposes verified
  raw download and bounded retained-history/detail pages, and preserves 64-bit counts as
  exact decimal text through the API and browser. A ready-to-edit template, dedicated
  Communication summaries and Retained summaries tasks, Operator Guide explanations and
  the built-in How NCT Works guide make the workflow and its limits visible. The complete
  Docker suite passed 1,825 tests with 18 skipped; the final focused suite passed
  190 tests with one environment skip; direct browser runtime checks passed; and the
  isolated preview verified upload/history navigation, aligned contained tables, exact
  `9007199254740993` rendering, zero versus Unknown and error-free normal/narrow Guide
  layouts. The novice operator returned CLEAR, and the independent quality gate
  returned CLEAR — DOCUMENTED DEVIATION after first halting for browser number
  rounding and overstated completeness. Counts are never added across files; recorded
  completeness remains an operator declaration that NCT cannot independently verify
  from the aggregate CSV. These receipts do not contact Arkime, create current hosts or
  services, establish Last Seen, prove an open listener or feed downstream correlation.
  Native Arkime aggregate compatibility and Range acceptance remain separate gates, so
  Phase 6 is still partial and this is not Range-ready, mission-ready or available on
  `main`.

Support exports such as:

- Destination IP
- Destination port
- Counts
- Source/destination relationship summaries

#### 6.2 Tier B — Connections export

Import aggregated connection relationships when available.

#### 6.3 Tier C — Sessions CSV

Import selected session metadata such as:

- First packet
- Last packet
- Source IP
- Source port
- Destination IP
- Destination port
- Transport
- Detected protocol/application
- Packets
- Bytes
- Session/reference ID

#### 6.4 Tier D — Sessions JSON / structured export

Use machine-readable structured exports where available.

#### 6.5 Tier E — Read-only API

Optional. NCT requests only the fields and time windows needed for
characterization.

NCT does not ingest full PCAP as part of normal characterization.

#### 6.6 Guided access and export instructions

Mission Environment must provide per-method instructions for:

- What Arkime access/role is required
- How to request access from the environment administrator
- Which page/API to use
- Exact filter NCT recommends
- Required timeframe
- Required fields
- Export steps
- Import steps

Manual/offline export remains supported even when API integration exists.

#### 6.7 Coverage tracking

- [x] 2026-10-21 — unified retained Arkime window tracking completed. This slice
  combines the saved query windows from communication summaries, manual Sessions JSON
  and successfully retained API pulls into one read-only, paged view. It preserves the
  Network Scope version, observation-point declaration, method and parser contract,
  query/bounding context, connector identity where available, separate export/capture
  declarations and exact source/import link. Interval comparison is allowed only for an
  exact API stream with complete declarations and unambiguous provenance, and uses the
  maximum preceding eligible end across the complete filtered stream. Every other row
  remains visibly Not comparable. A reported gap means only that NCT lacks a comparable
  retained window; it does not prove a sensor outage, absent collection or missing
  traffic. Failed attempts without retained imports remain outside evidence coverage.
  The completion gate included boundary, nested-interval, paging,
  concurrent-revision, malformed-provenance, read-only, browser, novice and
  independent-review checks.
  The final contract also requires the calculated export result, operator export
  assessment and capture declaration to be Complete before an exact API window can
  participate in continuity. Focused regressions cover nested and touching intervals,
  a noncomparable partial interval inside a real gap, repeated exact bytes retaining
  separate observations, distinct scopes/sensors/queries/contracts, false API linkage,
  a zero-session result, page-boundary continuity, concurrent revision changes,
  missing storage and malformed retained time metadata. The focused Arkime coverage
  and interface suite passed 84 tests; the executable UI regression passed; and
  the complete Docker suite passed 1,863 tests with 18 environment-dependent
  skips. The novice gate initially halted because an exact-source link replaced the
  workspace with a browser error; the updated coverage, traffic-analysis and
  Sessions-history source controls now use explicit page-preserving downloads, the
  JSON download was verified in the browser, and the novice retest returned
  CLEAR. Independent review initially halted the summary row's calculated-export
  wording; the label was corrected to Recorded export declaration, a rendered-row
  regression was added, and re-review returned CLEAR — DOCUMENTED DEVIATION
  because interval continuity is complete here while traffic-observation
  deduplication remains a separate Phase 6.8 contract.

Track:

- Coverage start/end
- Gaps
- Network scope
- Collection method
- Source/import ID

#### 6.8 Recommended collection window

- [x] 2026-10-21 — next forward Arkime collection-window recommendation completed.
  For one exact comparable API stream, derive a read-only UTC window from the complete
  retained stream rather than the visible page. The start is the latest eligible
  retained end minus a bounded nonnegative overlap; the end is an operator-selected
  cutoff or one frozen server time minus a disclosed collection delay. Later partial or
  unknown receipts stay visible but do not advance the anchor. The recommendation must
  expose every contributing anchor receipt, warn that a time window cannot guarantee a
  complete API result, and remain separate from collection authorization or execution.
  It does not repair earlier gaps or claim to be a smallest sufficient capture window.
  Automatic collection, historical-gap repair and traffic-observation deduplication
  remain open and require separate reviewed contracts; no retained traffic counts are
  removed, combined or deduplicated in this slice.
  - The Settings-free Arkime workspace now lists exact retained API streams and lets an
    analyst calculate the next forward window with a bounded overlap, optional explicit
    zoned cutoff, or one frozen server time minus a visible collection delay. The result
    exposes every source receipt that supports the terminal complete segment, calls out
    later incomplete or noncomparable receipts, and warns that the 1,000-session
    connector limit can still make a time-bounded pull incomplete.
  - The calculation stays owned by the exact Network Scope, stream, coverage revision,
    overlap, cutoff and delay that requested it. Changing any planning input clears the
    old answer; delayed successes and errors cannot replace newer work; and a
    recommendation response cannot change the coverage table's revision.
  - The initial independent review halted the scope and delayed-response ownership
    defects, and the novice pass halted an overlapping stream/overlap layout. Both were
    corrected with runtime regressions and a constrained responsive grid. Docker-focused
    verification passed 91 tests, the browser runtime regression passed, the complete
    Docker suite passed 1,870 tests with 18 environment-dependent skips, and the live
    browser verified a scope-filtered calculation, immediate input invalidation, zero
    control overlap with the Operator Guide open or closed, and no browser warnings or
    errors. The novice operator returned CLEAR and the independent quality gate
    returned CLEAR — DOCUMENTED DEVIATION because collection execution,
    historical-gap repair and traffic-observation deduplication remain separate reviewed
    work.

#### 6.9 Passive-only characterization

- [x] 2026-10-21 — operator-visible passive-only characterization completed.
  Reuse the existing read-only, exact-source communication paths in Arkime and Hunt.
  Every individual Sessions path will say Passively observed and retain its exact
  receipts and window. When the same frozen Network Scope has no defensible exact
  destination-service assessment, it will also say Not actively validated and keep
  the specific missing-endpoint, missing-path-field, missing-coverage or unresolved-time
  reason. Existing reported-open, mismatch and unresolved Nmap explanations remain
  separate. Communication summaries remain excluded because their reported groups can
  overlap. This slice does not create canonical passive hosts or services and does not
  change inventory, CVEs, exports, Reach or Map.
  - Exact-source backend and UI coverage passed 101 focused tests, both Arkime and
    Hunt JavaScript runtime suites, Python compilation and whitespace checks. A live
    browser walkthrough confirmed the two labels, the retained reason, separate source
    windows and receipts in both views; the aggregate rankings stayed neutral and the
    browser console remained clear. The complete Docker regression suite passed
    1,870 tests with 18 environment-dependent skips and one existing warning.
  - The novice operator returned CLEAR. The independent quality gate returned
    CLEAR — DOCUMENTED DEVIATION because this is intentionally operator-visible
    retained-path characterization; canonical passive host/service creation and live
    active validation remain outside this slice.

A host/port relationship can exist based solely on passive evidence.

Label clearly:

- Passively observed
- Not actively validated

Do not claim a listener is open unless evidence supports that conclusion.

#### 6.10 Communication aggregation

- [x] 2026-10-21 — durable automatic-stream communication history completed. NCT
  now builds an immutable history generation from a frozen, verified set of complete retained
  automatic Arkime API results for one exact dataset, profile authority, Network Scope/version, sensor,
  query, bounding rule and parser/connector contract. Count a repeated node + session ID
  once only when every normalized retained field agrees, preserve every source encounter
  and receipt, and block publication on conflicting copies. The operator view will show
  the stream identity and retained UTC range first, followed by included, excluded and
  conflicting source/record counts, a paged communication-path table with retained-history
  first/last times, Unknown counts and evidence links, then collapsed rankings. Operators
  can page through older exact streams, communication paths, supporting receipts and
  excluded retained records without loading an unbounded result. The selected stream and
  displayed generation stay synchronized across delayed requests, refreshes and selection
  changes; provenance-mismatched windows cannot offer the history action. Manual
  imports and summary CSVs remain separate. Independent architecture review returned
  CLEAR — DOCUMENTED DEVIATION and required this to be described as deduplicated
  retained records rather than unique connections or deduplicated packets. The novice
  pre-review returned CLEAR and selected Communication History directly after
  Traffic Patterns, with a Review stream history action on eligible automatic rows.
  Capture declarations remain independently visible as Complete, Partial or Unknown and
  do not determine retained-result eligibility. Focused container checks passed 104 tests
  with one existing warning, the executable browser regression passed, and the complete
  Docker suite passed 1,885 tests with 18 environment-dependent skips and one existing
  warning. Browser verification at desktop and 980 x 900 guide-open widths confirmed aligned,
  contained tables, stream-specific reload behavior and no console warnings or errors. The
  independent final gate returned CLEAR — DOCUMENTED DEVIATION after independently
  verifying the integrity, paging and asynchronous-selection corrections; the novice final
  review returned CLEAR. This history does not change Phase 6.7
  continuity or Phase 6.8 recommendation eligibility and makes no complete-capture,
  sensor-uptime, absence or whole-network claim. Capture completeness, unique-connection
  claims, packet deduplication, cross-stream aggregation and Range acceptance remain outside
  this milestone.
- [x] 2026-10-21 — exact-source communication summary extension completed. The
  existing correlated-path view now pages through every grouped path in one explicitly
  selected Sessions source and keeps the source address, destination address, transport,
  destination port, earliest and latest reported packet times in this source, distinct
  detected applications, exact packet and byte totals, Unknown counts, and supporting
  receipts together. Time and application receipts are expandable, disclose when their
  bounded reference lists are truncated, and keep the full supporting-receipt count.
  The same source-bound result is available in Arkime and through its exact-source Hunt
  handoff. Rankings remain secondary and collapsed. Browser checks confirmed aligned,
  contained tables, paging controls and evidence explanations in both workspaces with no
  console warnings or errors; backend and executable-runtime tests covered multi-page
  traversal because the preview contained four paths. The focused container checks passed
  102 tests with one existing
  warning, both executable browser regressions passed, and the complete Docker suite
  passed 1,871 tests with 18 environment-dependent skips and one existing warning.
  The independent final gate returned CLEAR — DOCUMENTED DEVIATION after finding and
  verifying the correction for silently truncated tied time receipts; the novice final
  review returned CLEAR. This remains the versioned `arkime-exact-source-paths:1`
  read-only calculation over one retained import. It does not merge overlapping windows,
  deduplicate sessions, persist a cross-window traffic identity, or promote potentially
  overlapping communication-summary CSV groups. Durable cross-window summaries remain
  downstream work.
- [~] 2026-10-21 — operator-facing Arkime traffic analysis started. Build
  bounded, read-only views for exact retained evidence that explain top source and
  destination talkers, frequently contacted external addresses, destination-port
  activity, protocols/applications and VLAN activity. Preserve the exact import,
  Network Scope and export/capture declarations behind every result. Never combine
  overlapping retained windows into one unexplained total, call a reported destination
  port open, infer maliciousness, or present incomplete capture as whole-network truth.
  External-address classification requires explicit reviewed scope CIDRs; otherwise it
  remains Unknown. Architecture review, exact-count handling, browser checks, novice
  workflow review and independent quality-gate approval are required before completion.
- [~] 2026-10-21 — retained-data Arkime expression pivots started. Every value
  in the traffic ranking's first column will support Arkime-style include and exclude
  actions. Analysts can combine IP, destination port, IP protocol, detected protocol,
  and VLAN clauses with match-all or match-any behavior. NCT must show the exact
  expression, recalculate every related table from the same retained import, preserve
  Unknown values, and make clear that this local drill-down does not send a new query
  to Arkime.
  - [x] 2026-10-21 — typed expression and correlated-path view completed. Analysts
    can now type a bounded Arkime-style retained-data expression for an exact source
    address, destination address, destination port, IP protocol, detected application or
    VLAN without first finding a ranked row. A visible full example and plain-language
    field/operator guide keep the control usable on narrow screens. Valid input
    recalculates the clause chips, every ranking and a contained correlated path table
    grouped by source address, destination address, transport and destination port, with
    retained-row, exact packet/byte totals and receipt references. Unsupported or
    ambiguous syntax is rejected without replacing the last valid result, and the page
    states that explicitly. Communication-summary rows remain separate because their
    reported groups may overlap. The browser verified valid UDP/53 filtering, preserved
    results after a rejected mixed expression, the full example, aligned contained
    scrolling and the Operator Guide at normal and 980×900 layouts. The focused Arkime
    and interface suite passed 81 tests, the browser runtime regression passed, and
    the complete Docker suite passed 1,841 tests with 18 environment-dependent
    skips. The novice operator returned CLEAR and the independent quality gate
    returned CLEAR — DOCUMENTED DEVIATION. This remains a local calculation over
    one explicitly selected retained source; it does not prove an open port, contact
    Arkime, merge overlapping imports or complete active/passive correlation.
  - [x] 2026-10-21 — compact filter controls corrected and theme-aligned. Clicking
    a reported value applies the include action; hovering or focusing it reveals the
    include/exclude choices without permanently crowding the table. The action menu now
    directly touches its trigger and remains open briefly while the pointer enters its
    border. Keyboard focus keeps the same controls available. The expression builder,
    clause chips and hover menu now inherit the active NCT theme. Runtime checks,
    focused Docker tests and a rebuilt-browser workflow verified the menu, exclusion
    action, exact displayed expression and filtered result count.
    Independent review returned CLEAR — DOCUMENTED DEVIATION because this gate
    covers the compact menu and theme correction rather than all Phase 6 analytics.
    The novice-operator review returned CLEAR with no browser errors or layout
    overflow. The complete Docker regression suite passed with 1,837 tests and 18
    environment-dependent skips.
  - [x] 2026-10-21 — full Arkime analytics gate corrections completed. The
    independent reviewer halted the broader milestone after reproducing four semantic
    edge cases: transport-specific port rows could be filtered as port-only; a literal
    application value named `unknown` could collide with a missing value; malformed
    filter field types could escape validation; and a pull-run link alone could promote
    a manual observation to comparable API provenance. The implementation now uses one
    grouped predicate for transport plus destination port, distinct reported/missing
    application identities, bounded typed filter validation, and exact retained
    observation metadata checks for API continuity. The rebuilt browser verified the
    theme-aligned controls, persistent keyboard-accessible action menu, grouped UDP/53
    include and exclude expressions, and exact two-of-four result counts. The complete
    Docker suite initially exposed an unrelated nondeterministic numeric VLAN search:
    a generated assignment identifier containing the requested digits could return every
    VLAN in that assignment. Numeric searches now select the exact VLAN identifier only,
    and the regression test deliberately places the same digits in the scope label. The
    affected VLAN file passed 37 tests; the focused Arkime tests passed 15 tests; the UI
    runtime check passed; and the complete Docker suite passed 1,840 tests with 18
    environment-dependent skips. Independent re-review then halted on two additional
    malformed-filter boundaries: a non-text grouped match mode and a superscript numeric
    character could escape the normal input-error path. Group modes now require text,
    numeric port/VLAN values require ASCII decimal syntax, and both API regressions return
    a bounded 422 response. The updated focused test passed 9 checks, the UI runtime check
    passed, the complete Docker suite again passed 1,840 tests with 18 environment-dependent
    skips, and the novice-operator review returned CLEAR with no browser warnings,
    page overflow or confusing grouped-filter behavior. The built-in How NCT Works guide
    now distinguishes ranked Sessions JSON analysis from communication-summary groups that
    remain separate and are never aggregated into top-talker rankings. Independent final
    review returned CLEAR — DOCUMENTED DEVIATION: this correction gate is complete,
    while the parent Phase 6 traffic-analysis and expression-pivot items remain in progress
    until broader roadmap integration is finished.

Collapse repetitive sessions into durable summaries:

```text
10.20.1.17 → 10.20.4.22 TCP/443
First seen
Last seen
Session count
Packet count
Byte count
Detected protocol
Evidence source(s)
```

#### 6.11 Active/passive correlation

- [x] 2026-10-21 — exact-scope Arkime/Nmap path context completed. For each
  bounded communication path from one selected Sessions JSON/API source, join only the
  same frozen Network Scope and exact destination address, transport and destination
  port to NCT's existing latest defensible source-reported Nmap selector. Show source
  and destination endpoint links where processed entities already exist, then label the
  destination service as reported open and observed, Observed / Scan Mismatch, not
  actively assessed, unresolved, or passive-only in this scope. Do not create hosts or
  services from passive rows, infer physical identity, reverse client/server direction,
  merge imports, promote aggregate summary groups, claim live truth or use an address
  from another Network Scope. Preserve both Arkime receipt references and the exact
  retained Nmap source behind every comparison. The Arkime Traffic Patterns workspace
  now shows this context beside each correlated path, keeps Arkime and Nmap collection
  windows separate in UTC, exposes the exact retained source links and processed endpoint
  links, and preserves click and typed-expression filtering across source, destination,
  transport and destination port. Safety-bound failures return a clear request error and
  no partial comparison. The Operator Guide and How NCT Works page explain how to read
  the labels and why they are retained-report comparisons rather than current network
  truth.

  Validation: the complete container test suite passed with 1,853 tests, 18 skipped
  and one existing warning; the final focused Arkime, foundation-evidence, guide and UI
  checks passed with 169 tests and one existing warning; the browser runtime regression
  check passed; and the rebuilt container was exercised in the browser with the Operator
  Guide open, contained table scrolling, filters, exact evidence explanations and fully
  readable UTC start/end times. The independent gate returned CLEAR — DOCUMENTED
  DEVIATION and the novice-operator gate returned CLEAR.

  Documented deviation / remaining limit: this milestone correlates saved Arkime
  rows with the latest defensible saved Nmap report for the same scope and exact service.
  It does not establish live service state, connection success, physical-device identity
  or that the two sources describe the same event. Aggregate Arkime summary groups remain
  excluded because overlapping groups cannot be safely treated as individual sessions.
  Nmap services with no passive row, broader Last Seen reasoning, historical state-change
  presentation, and reuse in Reach, Hunt Timeline and Map remain downstream work.

- [x] 2026-10-21 — exact-source Arkime-to-Hunt integration completed. An operator
  can open one analyzed Sessions JSON/API source in Hunt and keep that exact import,
  Network Scope, sensor, UTC query window, source declarations, bounded path rows,
  truncation state, packet/byte receipts and exact raw/details links visible beside the
  ordinary network-wide evidence. When supported same-scope Nmap evidence exists, each
  destination service shows its separate collection window, selection reason and source
  link without merging the two sources or claiming that they describe the same event.
  Normal refresh preserves the exact passive source; focused-scan selection and Remove
  clear it. A newer selection owns the panel so a delayed earlier request cannot replace
  it. Invalid, deleted and aggregate-summary selections fail inside the passive panel
  while the normal Hunt view remains usable. The Operator Guide and How NCT Works page
  explain the handoff and its evidence boundary.

  Validation: focused Arkime, UI and authentication checks passed with 97 tests
  and one existing warning; the Hunt executable browser regression passed; the complete
  container suite passed with 1,857 tests, 18 skipped and one existing warning. The
  isolated browser preview verified exact-source handoff, refresh, removal, deleted and
  aggregate-source errors, focused-scan precedence, readable labels, contained scrolling
  and tailored Operator Guide guidance. Review found and resolved one stale Open in
  Arkime link during source replacement, then novice review found and resolved narrow-
  screen Personal Notes drawer and launcher overlap plus ambiguous focused-scan wording.
  The final independent gate returned CLEAR — DOCUMENTED DEVIATION and the final
  novice-operator gate returned CLEAR at 980 by 900 with the Guide open.

  Documented deviation / remaining limit: the selected passive source uses a separate
  `/api/hunting/passive-context` request instead of extending the cached network-wide
  Hunt request. This keeps passive failures and source selection out of current inventory,
  CVE candidates, filters and exports. The feature is exact-source context in Hunt, not
  Timeline, Last Seen, Reach, Map or unified multi-source correlation; aggregate summary
  imports remain excluded because overlapping groups cannot be safely treated as exact
  sessions.

Support:

- Open + observed
- Open + not passively observed
- Closed/filtered + observed
- Not scanned + observed
- Service identity mismatch
- Historical state change

Use neutral terminology such as Observed / Scan Mismatch.

---

### PHASE 7 — Hunt Timeline and Investigation Lenses

#### 7.1 Hunt Timeline

Timeline lanes may include:

- Nmap
- Arkime
- Kibana
- Device configuration
- Routes
- Policies
- Findings
- Recommendations
- Analyst notes

Selecting a time range filters Hunt evidence.

#### 7.2 Hunt categories

Retain and improve groupings such as:

- SSH
- RDP
- FTP
- SFTP
- SMB
- Remote Access
- File Transfer
- Web
- Identity
- Databases
- Network Management

#### 7.3 Investigation Lens

A Lens stores:

- Entities
- Networks
- Ports
- Protocols
- Services
- Time range
- Evidence sources
- Filters
- Notes
- Pinned evidence

#### 7.4 Lens lifecycle

```text
PRIVATE DRAFT
    ↓
SHARED INVESTIGATION
    ↓
FINDING
    ↓
RECOMMENDATION / REPORT
```

A private investigation does not automatically expose all analyst scratch work.

#### 7.5 Sharing

Support:

- Private
- Selected analysts
- Crew
- Crew Lead

Pinned evidence is protected from automatic retention cleanup.

---

### PHASE 8 — Crew Operations and Collaboration

Purpose: Support CPT continuity and leadership oversight without building a
general-purpose chat platform.

#### 8.1 Roles

Separate:

- Analyst
- Crew Lead
- Administrator

One account may hold multiple roles.

#### 8.2 Callsigns

Accounts may have:

- Canonical/professional identity
- Optional callsign/display alias

UI may show the callsign while provenance/audit retains canonical identity.

#### 8.3 Crew Lead View

Provide a consolidated view of:

- Analysts
- Areas of responsibility
- Active investigations
- Shared Lenses
- Findings
- Tasks
- Scans
- Uploads
- Imported artifacts
- Recommendations
- Recent activity
- Evidence freshness

This is an oversight and coordination view: show what was done, who did it, and
what still needs attention. It must not turn ordinary analyst actions into a
crew-lead approval queue or hide unassigned work.

Do not create opaque productivity scores.

#### 8.4 Investigation continuity

Crew Lead can open a shared investigation and understand:

- Scope
- Evidence
- Notes
- Filters
- Uploads
- Findings
- Outstanding tasks
- Last activity

This supports continuity when an analyst is absent or leaves.

#### 8.5 Tasking

Replace the current lightweight note concept with structured tasks:

- Rescan network
- Investigate host
- Validate service
- Collect Arkime data
- Collect Kibana data
- Obtain configuration
- Validate route
- Review finding
- Review recommendation
- Custom

Tasks may link directly to evidence and, when authorized, provide an action such
as Run Scan.

Tasking is optional coordination, not an execution prerequisite. An analyst who
already has permission to run an authorized scan may do so without first receiving
a task. Creating or assigning a task identifies responsibility and desired work; it
does not grant, remove, or narrow the analyst's existing role permissions. The Crew
Lead view must include both tasked and independently initiated activity.

Task states:

- Assigned
- In Progress
- Blocked
- Complete
- Cancelled

#### 8.6 Context comments/mentions

Allow comments tied to a Task, Lens, Finding, or Recommendation.

Do not expand into full instant messaging, channels, calls, or Teams-like features.

---

### PHASE 9 — Reach and Map Evolution

#### 9.1 Reach

Reach must reflect selected source, destination, and protocol, and distinguish:

- Route evidence
- Policy evidence
- NAT evidence
- Unknown segments
- Manual evidence

Unknown portions of the path must remain visibly unknown.

#### 9.2 Dynamic map workspace

The map should behave like an unbounded camera over a sane graph coordinate space,
not like a fixed sheet of paper.

#### 9.3 Initial map behavior

On page entry:

```text
Load graph
  ↓
Complete layout
  ↓
Calculate bounds
  ↓
Fit to viewport with padding
```

#### 9.4 Separate camera from node geometry

Panning and zooming move the camera. They must never directly alter node
coordinates or inject node velocity.

#### 9.5 Runaway-node protection

Current observed defect: objects may dislodge during scroll/pan and shoot toward
the workspace boundary.

Before expanding the map model, implement:

- Maximum frame displacement
- Maximum node velocity
- Last stable coordinate
- Invalid-coordinate detection
- Automatic rollback to last stable position
- Outlier rejection before Fit bounds calculation
- Reset Layout control

An unbounded camera must not turn a runaway-node bug into infinite graph expansion.

#### 9.6 Freeze physics

Recommended behavior:

```text
Load
  ↓
Run layout
  ↓
Stabilize
  ↓
Freeze node positions
  ↓
Fit
```

Do not keep global force simulation running indefinitely.

New objects should use local/relevant layout where practical.

#### 9.7 Layout lock

Default to a stable/locked layout for investigation.

Explicit Edit/Unlock mode enables node movement.

Persist stable coordinates.

#### 9.8 Large-map controls

Support:

- Pan
- Zoom
- Fit
- Center selection
- Focus subnet
- Reset layout
- Clustering/grouping
- Progressive detail
- Reduced labels at low zoom

---

### PHASE 10 — Hardening Recommendation Workflow

#### 10.1 Automated recommendations

Start with explainable deterministic rules.

Categories may include:

- Exposure
- Segmentation
- Legacy/Insecure Services
- Management Plane
- Routing
- ACL/Firewall/NAT
- Unexpected Communications
- Service Mismatch
- Configuration Hygiene
- Observability Gaps

#### 10.2 Recommendation template

Analyst-generated recommendation fields:

- Title
- Category
- Affected entities
- Observation
- Security concern
- Supporting evidence
- Proposed action
- Expected effect
- Validation method
- Known limitations
- Analyst notes

#### 10.3 Approval workflow

```text
DRAFT
  ↓
SUBMITTED
  ↓
CREW LEAD REVIEW
  ├─ Return for revision
  ├─ Reject
  └─ Approve
       ↓
APPROVED RECOMMENDATIONS
```

#### 10.4 Evidence linking

Recommendations may link to:

- Scan evidence
- Arkime evidence
- Kibana evidence
- Configurations
- Routes
- Maps
- Timeline events
- Manual evidence
- Analyst observations

#### 10.5 Deduplication

Repeated detection updates:

- First seen
- Last seen
- Occurrence count
- Current status

Do not create endless duplicate findings.

#### 10.6 Hardening simulation

Simulate proposed controls without modifying production devices.

Retain:

- Before state
- Proposed state
- Predicted affected paths
- Potentially impacted hosts/services
- Unknown impacts

Simulation results may be attached to recommendations and leadership reports.

---

### PHASE 11 — Analyst Dashboard

Purpose: Build a focused investigation workspace after the evidence engine is
mature enough to support it efficiently.

#### 11.1 Lens-driven dashboard

Every dashboard uses a shared investigation context.

#### 11.2 Initial widgets

Candidate widgets:

- Hunt Timeline
- Hosts observed over time
- Services observed over time
- Active vs passive port/service state
- Nmap/Arkime mismatches
- New services
- Lost services
- Communication pairs
- Traffic volume
- Protocol distribution
- Subnet-to-subnet communication
- External communication
- Host/service matrix
- Reachability summary
- Exposure by subnet
- Changes from baseline
- Findings
- Hardening recommendations
- Evidence table
- Mini topology

#### 11.3 Cross filtering

Selecting a host, service, port, subnet, or time range should update compatible
widgets.

#### 11.4 Saved/shared dashboards

Support:

- Private dashboards
- Shared dashboards
- Crew templates

#### 11.5 Pin to Report

Allow entire dashboards or individual widgets to be pinned into Report Composer.

---

## Cross-cutting workstreams

These workstreams span the numbered phases; they do not replace the phase gates.

### CROSS-CUTTING WORKSTREAM A — Report Composer / Export Manager

This remains a key leadership-facing capability and must be developed
throughout the roadmap rather than treated as an afterthought.

#### A.1 Goal

Leadership should be able to receive exactly the evidence and visualizations the
team intends to present, in the order and format required.

#### A.2 Pin from anywhere

Any relevant object should support Pin to Report, including:

- Dashboard
- Dashboard widget
- Graph
- Timeline
- Map
- Table
- Scan comparison
- Hunt evidence
- Reach result
- Route
- Finding
- Recommendation
- Hardening simulation
- Analyst note

#### A.3 Report workspace

Allow:

- Add/remove sections
- Drag/reorder
- Section headings
- Analyst-entered narrative
- Snapshot timestamps
- Source/provenance references

Example sections:

- Executive Summary
- Mission Coverage
- Network Overview
- Investigation Timeline
- Key Findings
- Approved Hardening Recommendations
- Simulation Results
- Appendices

#### A.4 Snapshot semantics

Pinned material stores:

- Capture time
- Lens/filter state
- Evidence version
- Underlying provenance

Reports should not silently change when new evidence arrives.

Optionally allow Refresh to Current with a visible indication of what changed.

#### A.5 Export formats

Support where appropriate:

- TXT
- CSV
- JSON
- Markdown
- HTML
- PDF

---

### CROSS-CUTTING WORKSTREAM B — Retention and Compaction

#### B.1 Retention classes

##### Source artifacts
Unique artifacts retained according to mission policy and compressed where practical.

##### Detailed passive telemetry
Configurable retention:
- 7 days
- 14 days
- 30 days
- Mission duration
- Custom

##### Aggregated relationships
Retain long-term because they are relatively inexpensive.

##### Findings/recommendations
Retain until intentionally removed.

##### Pinned evidence
Protect from automatic pruning.

#### B.2 Compaction

Detailed telemetry may compact into durable relationship summaries after the
retention threshold.

#### B.3 Storage visibility

Show:

- SQLite size
- Artifact size
- Passive telemetry size
- Pinned evidence size
- Retention estimate

---

### CROSS-CUTTING WORKSTREAM C — Investigation Notebook / Obsidian Compatibility

Do not make Obsidian a runtime dependency.

Instead support export of a structured Markdown investigation notebook, e.g.:

```text
Investigation.md
Hosts/
Devices/
Findings/
Recommendations/
Evidence/
Attachments/
```

Use normal Markdown links/backlinks so analysts may open the exported workspace in
Obsidian or similar tools without adding runtime bloat to NCT.

---

### CROSS-CUTTING WORKSTREAM D — Deployment and Reliability

Maintain:

- Offline operation
- Constrained-range compatibility
- Older Docker path
- Modern Docker/Compose path
- Default port 8445
- Port-availability checks
- Simple username/password utilities
- Health diagnostics
- Recovery procedures
- Rollback

Health should expose:

- Database state
- Worker state
- Queue
- Failed jobs
- Disk usage
- Retention status
- Analysis versions
- Evidence coverage

---


### CROSS-CUTTING WORKSTREAM E — Offline Mission Portability & Multi-Site Synchronization

Purpose: Allow multiple geographically separated NCT kits with no network
connectivity between them to exchange mission evidence and analyst-generated mission
state by removable media and converge on a defensible common operational picture.

This is not database backup/restore. Each site may continue working independently
between exchanges. Synchronization must merge independently produced mission state
without silently overwriting another site's evidence, analyst decisions, or history.

#### E.1 Operational model

Support at least two package types:

##### Full Mission Package

Used for:

- Initial provisioning of another kit.
- Rebuilding a lost/replaced kit.
- Establishing a new site from an existing mission picture.
- Periodic full reconciliation when required.

A full package includes the complete portable mission state selected for export,
subject to retention, classification, size, and operator controls.

##### Delta Sync Package

Used for routine site-to-site exchange.

A destination-specific delta should contain only mission records, revisions,
tombstones, receipts, and artifact bytes not already acknowledged by the destination
site.

Example:

```text
Site Alpha
  ↓ export changes since Bravo acknowledgment #42
Removable media
  ↓
Site Bravo
  ↓ verify → preview → merge → acknowledge
```

Re-importing the same valid bundle must be idempotent.

#### E.2 Stable site identity

Every NCT installation participating in offline synchronization requires a durable,
randomly generated `site_id`.

Retain:

- Site ID.
- Human-readable site/kit label.
- Site creation time.
- Site public signing identity/fingerprint.
- Site status: active, retired, replaced, compromised.
- Replacement lineage where applicable.

Site identity must survive normal application upgrades, container replacement, and
mission-data export/import.

Cloning a system image must not silently create two active kits with the same logical
site identity. Provide an explicit clone/new-site initialization workflow.

#### E.3 Globally stable mission identities

Any mission object that may cross sites must have a globally stable identifier that
does not depend on local SQLite row numbers.

This includes, as applicable:

- Artifact identities.
- Artifact observations/encounters.
- Network Scopes.
- Saved Networks when treated as shared mission objects.
- Hosts/endpoints/services and later reconciled physical devices.
- Device collections/configurations.
- Findings.
- Recommendations.
- Investigation Lenses.
- Tasks.
- Comments.
- Notes.
- Reports/report definitions.
- Pinned evidence.
- Coverage records.
- Hardening simulations.
- Mission-relevant analyst/user identities.
- Archive/tombstone records.
- Synchronization events and acknowledgments.

Local surrogate database keys may still exist internally, but they must never be the
cross-site identity.

#### E.4 Analyst identity and authentication separation

Portable analyst identity must be separated from local authentication.

Synchronize mission-relevant identity such as:

- Canonical analyst/person ID.
- Callsign/display alias.
- Authorship and ownership references.
- Role context when needed to understand historical actions.
- Site where the action originated.

Do not synchronize by default:

- Password hashes.
- Active sessions.
- API credentials.
- Private keys.
- MFA secrets.
- Local authentication tokens.

Each site authenticates users locally. Historical provenance must still resolve to the
same analyst after import.

Provide an explicit identity-collision workflow for independently created records that
appear to refer to the same person. Never merge analyst identities solely by display
name or callsign.

#### E.5 Portable mission-data classes

The synchronization manifest must classify content.

##### Portable by default

Include mission truth such as:

- Source artifacts and Artifact Registry metadata.
- Artifact observations and provenance.
- Normalized facts/entities.
- Immutable assessments and evidence receipts.
- Nmap evidence and scan metadata.
- Device configurations and parsed facts.
- Network Scopes and relevant scope history.
- Evidence assignment/correction history.
- Coverage records and blind-spot state.
- Findings and recommendations.
- Investigation Lenses.
- Tasks and mission comments.
- Analyst notes intended as mission records.
- Pinned evidence.
- Report definitions and report snapshots.
- Audit/provenance events required to understand mission history.
- Archive/tombstone events.
- Derived results when their input/version dependencies remain valid.

##### Local by default

Exclude machine/site-local state such as:

- Passwords and authentication secrets.
- TLS private keys.
- Session cookies/tokens.
- Host-specific filesystem paths.
- Local deployment configuration.
- Container/runtime state.
- Local port bindings.
- Machine-specific health data.
- Temporary caches that can be rebuilt.
- Local browser/session state.
- Personal UI preferences unless explicitly selected for portability.

The package format must explicitly distinguish these classes rather than relying on
directory-copy exclusions.

#### E.6 Event/revision model

Consequential mutable mission objects require revision history suitable for
multi-writer merge.

Each portable change should retain enough information to identify:

- Object ID.
- Revision/event ID.
- Originating site ID.
- Originating site-local monotonic sequence.
- Parent/base revision(s).
- Analyst/actor identity where applicable.
- Wall-clock event time.
- Processing/import time.
- Change type.
- Previous/current state or immutable event payload.
- Provenance/evidence dependencies.

Wall-clock timestamps are evidence and display information; they are not sufficient
for ordering or conflict resolution.

A site-local monotonically increasing sequence or equivalent causal marker must allow
NCT to determine what a destination has already received even when site clocks differ.

#### E.7 Conflict detection and resolution

Never use unconditional last-writer-wins for consequential mission state.

Automatically merge when operations are provably non-conflicting, such as:

- Two different new artifacts.
- Independent observations of the same artifact.
- Independent comments.
- Independent evidence receipts.
- Append-only history.
- Exact duplicate events already imported.

Raise a conflict when independent branches change the same consequential mutable
state incompatibly.

Examples:

- Site Alpha renames a Network Scope while Site Bravo archives it.
- Two sites independently change the disposition of the same Finding.
- Two sites edit the same report section from the same base revision.
- Two analysts independently reassign the same task.
- Competing evidence-assignment corrections descend from the same prior assignment.

Conflict UI must show:

- Object.
- Common base revision.
- Alpha/source change.
- Bravo/local change.
- Provenance/analyst/site/time for each.
- Evidence affected.
- Merge options.
- Whether both histories can be retained.
- Resulting revision before confirmation.

Conflict resolution itself becomes a new provenance-preserved revision/event.

Do not delete the losing branch from history.

#### E.8 Archive, deletion, and tombstones

Absence from a package is not deletion.

Portable mission objects that can be archived/deleted require durable tombstone or
archive events sufficient for disconnected peers to learn the state change later.

Requirements:

- Tombstone has stable object identity and origin.
- Tombstone participates in normal synchronization.
- Receiving a tombstone does not destroy required historical provenance.
- Evidence referenced by retained findings/reports/lenses cannot be physically
  removed merely because another site archived its parent object.
- Tombstone retention must be long enough to cover every participating site's
  synchronization horizon.
- Physical deletion/compaction must remain a separate policy decision.

Where hard deletion is supported, define how a long-offline kit is prevented from
resurrecting deleted state when it later reconnects by removable-media exchange.

#### E.9 Artifact transfer and deduplication

Use Artifact Registry SHA-256 identity for exact source-artifact transfer.

For each referenced artifact:

- Include canonical SHA-256.
- Include expected size.
- Include media type/source type.
- Include provenance/observation references.
- Include bytes only when required by the selected package and destination state.

If the destination already holds verified identical bytes, reuse the local canonical
artifact and import only missing observations/references.

Never deduplicate merely similar artifacts.

A bundle must not create a second physical copy solely because the same artifact
arrived from another site.

#### E.10 Bundle manifest

Every package requires a machine-readable manifest containing at minimum:

- Bundle format version.
- Bundle ID.
- Bundle type: full or delta.
- Source site ID and label.
- Intended destination site ID when destination-specific.
- Mission/workspace identifier.
- Export sequence/range.
- Creation time.
- NCT application version.
- Schema version(s).
- Parser/analysis versions relevant to included derived data.
- Included record counts by class.
- Included artifact hashes/sizes.
- Dependency graph or dependency references.
- Tombstone/archive count.
- Conflict-relevant revision metadata.
- Previous synchronization acknowledgment/checkpoint.
- Whole-package integrity metadata.
- Signature/certificate/fingerprint metadata.
- Encryption metadata when used.
- Export policy/options used.

The manifest itself must be integrity protected.

#### E.11 Integrity, authenticity, and optional confidentiality

Treat removable media and transferred bundles as untrusted until verification
completes.

Before mission data is committed:

1. Validate bundle structure and format version.
2. Validate source site identity/trust.
3. Verify bundle signature when signing is enabled/required.
4. Verify manifest integrity.
5. Verify every included file hash and size.
6. Validate all internal references.
7. Validate schema/version compatibility.
8. Parse content only through bounded, hardened parsers.
9. Generate a read-only import preview.
10. Commit through a transactional/checkpointed merge.

Support site-level digital signing so an operator can verify who produced the package
and that it was not modified.

Support optional package encryption for environments where mission policy requires
confidentiality on removable media. Encryption must not replace signature/integrity
verification.

Private signing/decryption keys must remain local and must never be exported inside
ordinary mission packages.

#### E.12 Untrusted archive/media protections

The importer must reject or safely contain:

- Path traversal.
- Absolute paths.
- Symlinks/hardlinks that escape the staging area.
- Device files.
- Executable/autostart behavior.
- Unexpected file types.
- Archive nesting beyond configured limits.
- Decompression bombs.
- Excessive file counts.
- Excessive individual/total extracted size.
- Malformed XML/JSON/CSV/Parquet.
- Oversized fields.
- Duplicate manifest identities with conflicting bytes.
- Hash mismatch.
- Signature mismatch.
- Unsupported schema requiring unsafe downgrade.

Nothing in a package is executed.

Import occurs from a staging area and must not trust removable-media paths as
application storage.

#### E.13 Import preview and atomicity

Before merge, show:

- Source site.
- Bundle ID/type.
- Export sequence.
- Signature/trust result.
- NCT/schema compatibility.
- New records by type.
- Already-known records.
- New artifact bytes required.
- Artifact bytes already present.
- Tombstones/archives.
- Automatically mergeable updates.
- Conflicts requiring review.
- Unsupported/deferred records.
- Disk-space requirement.
- Estimated resulting storage use.
- Any condition that will block import.

No mission changes occur during preview.

Import must be:

- Transactional where practical.
- Checkpointed for large artifact transfers.
- Restart-safe.
- Idempotent.
- Recoverable after process/container restart.
- Safe if removable media is removed after staging completes.

A failed merge must not leave half-applied object state.

#### E.14 Full versus delta state tracking

Track synchronization state per peer site.

At minimum retain:

- Peer site ID.
- Last package received.
- Last source sequence acknowledged.
- Last package exported for that peer.
- Records/artifacts acknowledged.
- Outstanding/unacknowledged changes.
- Last successful verification/import time.
- Last failed/import-conflict state.

Do not use only "last sync time" to compute deltas.

Support a destination-specific action such as:

```text
Export changes for Site Bravo since acknowledgment #42
```

If peer state is missing or untrustworthy, fall back safely to a full reconciliation
manifest rather than guessing.

#### E.15 Clock skew and temporal semantics

Disconnected kits may have inaccurate or divergent clocks.

Therefore retain separately:

- Source observation time.
- Analyst-entered event time.
- Origin-site wall-clock time.
- Origin-site monotonic sequence/causal order.
- Destination import time.

Never silently rewrite source timestamps to destination time.

Clock skew warnings should be visible when a site's reported wall clock differs
materially from other trusted evidence, but skew alone must not invalidate the
mission record.

#### E.16 Schema and application-version compatibility

Every bundle declares its schema and feature requirements.

Required behavior:

- Newer NCT should import supported older bundle versions through explicit migrations.
- Older NCT must refuse a bundle requiring unsupported semantics rather than partially
  importing it as if complete.
- Unsupported record classes may only be deferred if the package format preserves
  them losslessly and the operator is clearly told they were not applied.
- No destructive schema downgrade.
- Imported derived results must be marked stale/recomputed when local parser or
  analysis-version dependencies differ.
- Raw/source evidence should remain available so a newer site can re-normalize it.

Publish and test a compatibility matrix before mission-ready acceptance.

#### E.17 Large-data and passive-telemetry strategy

Full passive telemetry can make portable bundles impractically large.

Support:

- Artifact/record inventory before export.
- Estimated package size.
- Selectable time windows when policy permits.
- Durable aggregated relationship export.
- Optional omission of locally reproducible caches/derived data.
- Destination-aware artifact byte suppression.
- Multi-volume packages if required.
- Chunked/checkpointed creation and staging.
- Explicit handling of media capacity.
- Clear distinction between "full mission knowledge" and "all raw retained telemetry."

Never claim another site has a complete evidence picture when raw evidence was omitted.
Coverage metadata must show what was and was not transferred.

#### E.18 Derived-result portability

Derived results may be imported only when their dependencies are identifiable.

Each portable derived result should retain:

- Input artifact/observation/entity IDs.
- Parser/engine version.
- Analysis version.
- Generation time.
- Dependency hashes/versions.
- Current/stale state.

If dependencies or analysis versions do not match locally, preserve the imported
result as historical provenance but mark it stale and queue/recommend safe local
recomputation.

Never let an incompatible imported cache become authoritative current analysis.

#### E.19 Permissions and operator controls

Export/import is a privileged operation.

Define explicit permissions for:

- Create full mission export.
- Create delta export.
- Export sensitive raw evidence.
- Export analyst notes/private lenses.
- Import a package.
- Trust/add/retire a peer site.
- Resolve synchronization conflicts.
- Apply tombstones/archive changes.
- Override compatibility warnings where policy permits.

Export must respect existing evidence visibility and classification/mission policy.

Do not let a user export information merely because it physically exists on the kit
if their role is not authorized to access/export it.

#### E.20 Private and personal analyst content

Before implementation, define portability semantics for:

- Private Investigation Lenses.
- Draft notes.
- Personal filter presets.
- Personal dashboards.
- Unsubmitted findings/recommendations.
- Locally saved report drafts.

Default rule: mission records explicitly intended to survive personnel/site movement
should be portable; purely personal convenience state should remain local unless the
user selects it.

Private content must not silently become visible to another site's analysts merely
because it was synchronized.

#### E.21 Audit trail

Record every export and import.

Audit should include:

- Operator.
- Site.
- Bundle ID.
- Destination/source site.
- Time.
- Bundle type.
- Export filters/options.
- Record/artifact counts.
- Signature/trust result.
- Import preview result.
- Applied/ignored/deferred counts.
- Conflicts.
- Conflict resolutions.
- Failed integrity/compatibility checks.
- Final status.

Audit records themselves must participate in appropriate mission continuity without
creating recursive unbounded export growth.

#### E.22 UI workflow

Add a mission-level workflow such as:

Mission → Offline Sync

##### Export

Show:

- Destination site.
- Full vs delta.
- Changes since last acknowledged exchange.
- New records/artifacts.
- Estimated transfer size.
- Omitted/local-only classes.
- Warnings.
- Media free-space check where available.
- Create/verify bundle action.

##### Import

Show:

- Source site.
- Bundle/sequence.
- Signature/trust.
- Compatibility.
- New/already-known records.
- Artifact transfer savings.
- Tombstones.
- Conflicts.
- Required disk space.
- Preview.
- Import action.

##### Conflict Review

Provide a dedicated queue with object-level provenance and explicit resolution.

##### Site/Peer Management

Allow authorized operators to:

- Name this site.
- View site ID/fingerprint.
- Add/trust peer identity.
- Retire/replace a site.
- View last exchange/acknowledgment.
- Force full reconciliation when needed.

#### E.23 Failure and recovery cases that must be tested

Test at minimum:

- Same bundle imported twice.
- Delta imported before required predecessor.
- Missing predecessor but complete dependency set present.
- Interrupted export.
- Interrupted staging.
- Interrupted database merge.
- Container restart during import.
- Media removal during copy.
- Media removal after staging.
- Full disk.
- Corrupted archive.
- Changed manifest.
- One corrupted artifact among many.
- Invalid signature.
- Unknown/untrusted site.
- Retired/compromised site.
- Wrong destination package.
- Site clone with duplicate site ID.
- Clock skew.
- Future-dated records.
- Same globally stable object created independently at two sites.
- Conflicting revisions.
- Archive versus edit conflict.
- Tombstone followed by stale offline resurrection attempt.
- Analyst identity collision.
- Schema older/newer in both directions.
- Parser/analysis version mismatch.
- Exact duplicate artifact from multiple sites.
- Similar-but-not-identical artifacts.
- Large bundle across multiple media volumes/chunks.
- Partial passive-telemetry transfer.
- Private-content permission boundaries.
- Import by unauthorized role.
- Reconciliation after months offline.

#### E.24 Implementation sequence

Implement in this order unless a documented deviation is approved:

1. [ ] Define stable Site identity and trust model.
2. [ ] Inventory all portable mission-data classes and all local-only classes.
3. [ ] Audit every current/new persistent mission entity for globally stable IDs.
4. [ ] Add/confirm causal revision metadata and append-only history where required.
5. [ ] Define archive/tombstone semantics and resurrection prevention.
6. [ ] Define analyst identity portability separate from authentication.
7. [ ] Define bundle manifest/schema and compatibility rules.
8. [ ] Implement deterministic read-only mission inventory.
9. [ ] Implement full export package creation.
10. [ ] Implement hardened staging and package verification.
11. [ ] Implement read-only import preview.
12. [ ] Implement idempotent import of immutable artifacts/observations.
13. [ ] Implement merge of append-only mission records.
14. [ ] Implement mutable-object conflict detection.
15. [ ] Implement conflict-review/resolution workflow.
16. [ ] Implement peer acknowledgment and destination-specific delta calculation.
17. [ ] Implement delta export/import.
18. [ ] Implement tombstone/archive propagation.
19. [ ] Implement schema/analysis-version compatibility and stale-result handling.
20. [ ] Implement package signing/trust workflow.
21. [ ] Implement optional package encryption where mission policy requires it.
22. [ ] Implement large-data/chunking/multi-volume behavior.
23. [ ] Implement Mission → Offline Sync UI.
24. [ ] Add complete audit/provenance reporting.
25. [ ] Run two-site convergence tests with independent changes.
26. [ ] Run three-or-more-site convergence tests with transitive exchanges.
27. [ ] Run long-offline-site resurrection/conflict tests.
28. [ ] Validate on representative disconnected Range hardware and removable media.
29. [ ] Publish operator workflow, recovery procedure, compatibility matrix, and known
    limitations.
30. [ ] Mission-ready acceptance only after the development gate below passes.

#### E.25 Key watch points / breakpoints

The independent reviewer must treat these as explicit quality-gate watch points:

- Any new mission entity using only local integer identity.
- Last-writer-wins for consequential mission state.
- Merge ordering based solely on timestamps.
- SQLite database replacement presented as synchronization.
- Missing tombstones for portable mutable objects.
- A deletion that can be resurrected by a long-offline site.
- Credentials/secrets entering ordinary mission packages.
- Private analyst content losing its visibility boundary.
- Artifact observations collapsing into one encounter because bytes are identical.
- Similar-but-nonidentical artifacts being deduplicated.
- Imported derived results becoming current despite version mismatch.
- Missing provenance after merge.
- Silent conflict resolution.
- Package parsing before integrity/structure validation.
- Importing directly from removable-media paths.
- Partial imports reported as complete.
- Delta generation from wall-clock time instead of acknowledgments/sequences.
- Site cloning producing duplicate active site identity.
- Unsupported schema being partially interpreted without warning.
- Full-mission claims when evidence classes were intentionally omitted.
- A failed import leaving partially committed mission state.
- Sync/audit events recursively causing unbounded package growth.
- Package signing keys or authentication secrets being exported.
- Cross-site role/permission assumptions granting unintended access.
- Performance that requires external infrastructure incompatible with disconnected
  constrained kits.

Any one of these requires HALTED FOR REVIEW until resolved or explicitly accepted
and documented.

#### E.26 Success criteria

Offline Mission Synchronization is successful when:

1. Two disconnected sites can independently work, exchange packages in either order,
   and converge without losing evidence or analyst history.
2. Exact duplicate artifacts transfer/store only once while every encounter remains
   preserved.
3. Conflicting analyst decisions are surfaced rather than silently overwritten.
4. A kit months out of date can safely reconcile without resurrecting retired state.
5. Wall-clock skew does not corrupt ordering.
6. Re-importing a package causes no duplicate logical state.
7. Interrupted import/export resumes or safely restarts.
8. Unsupported versions fail safely and explain why.
9. Every merged conclusion remains traceable to source site, analyst, evidence, and
   revision history.
10. A destination can prove what it has and generate a compact delta acknowledgment.
11. Mission truth can move without moving credentials or machine-local secrets.
12. Operators can understand whether a site has a complete, partial, or stale mission
    picture.
13. Full and delta packages work on representative offline Range hardware and approved
    removable-media workflows.

---

## 12. Product Identity

The working project name is:

### NCT — Network Correlation & Triage

This better represents the expanded mission than “Network Characterization Tool”
while retaining the existing NCT identity.

Characterization remains a core capability, but the platform now also encompasses:

- Correlation
- Passive characterization
- Hunt/triage
- Investigation
- Reachability
- Hardening
- Crew workflow
- Reporting

The name may be revisited later, but Network Correlation & Triage is the
working expansion and should be used in roadmap/design discussions moving forward.

---

## 13. Development Gates

### Gate 1 — Persistence

Do not begin high-volume passive integration until:

- Deduplication works
- Enrichment cache works
- Persistent jobs work
- Page navigation does not recreate analysis
- SQLite reliability is improved
- Delta processing works
- Last Seen/evidence provenance works

### Gate 2 — Passive Characterization

Do not begin advanced timeline/dashboard work until:

- Arkime works without Nmap
- Passive evidence provenance is reliable
- Aggregation works
- Retention works
- Coverage gaps are explicit
- Summary and richer ingestion modes both work

### Gate 3 — Collaboration

Do not rely on Crew Lead workflow until:

- Lens ownership exists
- Sharing permissions exist
- Canonical identity/provenance exists
- Callsign and canonical identity are separated

### Gate 4 — Dashboard

Dashboard widgets must query normalized/prepared evidence. They may not reparse
source artifacts as part of normal interaction.

### Gate 5 — Offline Mission Synchronization

Do not call multi-site mission synchronization mission-ready until:

- Every portable mission object uses globally stable cross-site identity.
- Site identity and peer trust are explicit and clone-safe.
- Consequential mutable objects have merge-safe revision history.
- Archive/tombstone semantics prevent stale-site resurrection.
- Analyst identity is portable without exporting authentication secrets.
- Full export/import is verified, previewed, idempotent and restart-safe.
- Destination-specific delta exchange uses acknowledgments/sequences rather than only
  timestamps.
- Conflicts are detected and require explicit provenance-preserving resolution.
- Artifact transfer deduplicates only exact verified content.
- Imported derived results honor parser/analysis-version dependencies.
- Bundle integrity/signature checks occur before commit.
- Removable-media/archive hardening tests pass.
- Two-site and multi-site convergence tests pass.
- Long-offline-site reconciliation tests pass.
- Version compatibility matrix is documented and tested.
- Mission-local versus machine-local data boundaries are documented and enforced.
- Range/offline hardware validation and operator recovery procedures are complete.

---

## 14. Development Order

```text
PHASE 0  Protect + Benchmark
   ↓
PHASE 1  Persistent Data / Analysis Engine
   ↓
PHASE 2  Existing Characterization Refactor
   ↓
PHASE 3  Mission Environment + Blind Spots
   ↓
PHASE 4  Manual / Partial Evidence
   ↓
PHASE 5  Universal Query / Pivot Engine
   ↓
PHASE 6  Arkime + Passive Characterization
   ↓
PHASE 7  Hunt Timeline + Lenses
   ↓
PHASE 8  Crew Operations + Tasking
   ↓
PHASE 9  Reach + Map Evolution
   ↓
PHASE 10 Hardening + Simulation
   ↓
PHASE 11 Dashboard
```

The following run horizontally across phases:

- Report Composer / Export Manager
- Retention and compaction
- Offline Mission Portability & Multi-Site Synchronization
- Provenance
- Deployment
- Performance
- Testing
- Documentation

---

## 15. Immediate Next Implementation Target

After this roadmap is accepted, the first implementation milestone is:

### Data & Analysis Engine v2

1. Inventory current schema and processing paths.
2. Add artifact hashing/deduplication.
3. Establish canonical host/service entities.
4. Establish observation records.
5. Implement delta detection.
6. Redesign Searchsploit caching.
7. Persist enrichment results.
8. Add analysis versioning.
9. Add dirty-state tracking.
10. Implement persistent jobs.
11. Move expensive operations out of request/page handling.
12. [~] Enable SQLite WAL/busy timeout and reduce contention.
13. Build current-state read models.
14. Implement Last Seen + evidence receipt behavior.
15. Backfill the Artifact Registry from existing Nmap scans, imported XML, device
    collections, and other retained source artifacts.
16. Provide a read-only storage analysis / dry run before any compaction:
    - files inspected
    - unique content hashes
    - exact duplicate count
    - current storage footprint
    - estimated reclaimable space
    - references/observations that would be preserved
17. Make backfill restart-safe and resumable without recopying content or adding
    duplicate observations. Integrity verification still rehashes content (documented
    deviation); large-installation hashing performance remains unverified.
18. Verify every historical reference before allowing compaction.
19. Allow optional exact-content compaction only after verification. SHA-256
    identical content may share one physical artifact while retaining every scan,
    collection, timestamp, analyst, filename, and evidence reference.
20. Never deduplicate merely similar artifacts. Non-identical source evidence is
    retained and compared through normalized facts/delta processing.
21. Benchmark against Phase 0 datasets.

Only after this foundation behaves reliably should NCT begin high-volume passive
evidence ingestion.

---

## 16. Definition of Success

The redesign succeeds when:

1. An analyst ingests evidence once and can immediately reuse its conclusions
   throughout NCT.
2. NCT remains useful when Nmap is unavailable or prohibited.
3. The system knows the difference between not present and not visible.
4. Hosts/services can go dark without losing historical truth.
5. Every Last Seen state can lead back to evidence or an evidence receipt.
6. Analysts can leave and return without losing processing or context.
7. Crew Leads can understand team activity and continue another analyst's work.
8. Findings and recommendations retain defensible provenance.
9. Hardening changes can be simulated before recommendation approval.
10. Leadership can compose exact reports from selected evidence and dashboards.
11. More retained knowledge does not automatically mean slower interactive use.
12. NCT becomes progressively more knowledgeable through incremental learning,
    not progressively slower through repeated full re-analysis.
13. Multiple disconnected NCT kits can exchange verified mission packages, preserve
    independent evidence and analyst history, surface conflicts, and converge on a
    common mission picture without copying/replacing the database or exposing local
    credentials.


---

## Architecture and delivery history

Dated implementation records are retained in their original order. This record includes
completed work, work in progress, validation, deviations and deployment limitations.


### Phase 5 Range transfer candidate — completed 2026-10-25

- [x] Seal the exact foundation checkpoint as an air-gapped Range package with the
  NCT image, Caddy image, checksums, package manifest, release receipt, installation,
  upgrade, recovery and rollback helpers, and the Arkime connector setup material.
- [x] Compatibility discovery: package preparation found that the installed
  `phase4-r5` Range image and the current application both reported schema version 6,
  even though the current application adds the reviewed Arkime/runtime storage
  objects. Leaving both structures under one version could allow the replacement to
  start once, then fail its fingerprint check after a restart.
- [x] Revised architecture: version the new structure as schema 7. Admit an existing
  Range only when its running image, recorded origin, exact historical schema
  fingerprint, six completed migrations, plan, layout, integrity and foreign-key
  checks match the reviewed `phase4-r5` source. Apply and seal the Arkime/runtime
  schema as migration 7, then require a successful restart against the sealed result.
- [x] Package boundary: this Phase 5 package accepts only exact schema-version-6
  `phase4-r5` data. Version-5 data must first use the exact Phase 4 bridge package;
  the Phase 5 image and package preflight stop with that instruction rather than
  attempting an ambiguous two-stage migration.
- [x] Regression fixture: retain a schema-only, credential-free database definition
  created by the exact historical `phase4-r5` image so upgrade behavior is tested
  against the real predecessor structure instead of a synthetic self-description.
- [x] Source validation: `2133 passed, 21 skipped`; the independent quality gate
  returned `CLEAR — DOCUMENTED DEVIATION` after independently exercising startup and
  restart from the historical fixture with network access disabled. That clearance
  covers the versioned compatibility correction, not deployment on the Range.
- [x] Exact-image and transfer validation completed for build
  `0.16.0-range-test-20261025-phase5-r1`. The application image was built from
  `be92fb78e938adc3fced581629d4609ac0a43f6a`; the packaged guides and helpers were
  sealed at `120a50ef86c70679258482de6fe5aba6963f6b90`. The NCT image ID is
  `sha256:e28add6f985925c19a73c61876c710a61cbfc18111f257a39f58c2989372f658`.
  Fresh start, ordinary restart, exact `phase4-r5` upgrade to schema 7, post-upgrade
  restart and checksum-matched rollback restoration all passed. A schema-5 source was
  refused with the required exact-bridge instruction.
- [x] Browser and package acceptance completed locally. Mission Environment, Active
  Scans, Arkime, Hunt Network Evidence and System Health rendered from the exact image
  without browser-console errors. The novice operator gate is CLEAR. The final
  independent package gate is `CLEAR — DOCUMENTED DEVIATION` after checking release
  identifiers, rollback guidance, 32 manifest entries, 19 shell helpers, five Python
  helpers and the extracted archive.
- [x] Transfer artifact:
  `NCT-Air-Gapped-Range-Deployment-0.16.0-20261025-phase5-r1.zip`, 98,001,433 bytes,
  SHA-256 `562f5e8b00295eb0bd2f5430833041de4042f2f42eebec504e9cd44303ef83c3`.
  The nested offline image archive is 98,760,192 bytes with SHA-256
  `a41b30bd5a365095c1828fddb98a57c726a8039f3a8cc10da055ca9c03a2e70c`.
  A fresh extraction retained one package root and 33 files; all manifest, nested-image,
  script-syntax, helper-parse and embedded-tag checks passed.
- Delivery status: locally verified transfer candidate, ready for the operator to copy
  into the isolated Range. It is not yet Range accepted, mission ready or available on
  `main`; those labels require installation and acceptance checks on the target.


### Unified Mission Environment collection context — completed 2026-10-25

- [x] Reconcile the earlier adaptive-collection rule with the completed Scope & Safety
  Setup model. Every new Nmap or live device collection must show and freeze the one
  administrator-reviewed active Mission Environment scope before contact. This applies
  to manual targets, combined targets, Saved Networks without a reusable association,
  Map-prepared targets and blank device scope selections. A Saved Network association
  remains an optional reusable context and must match the active scope; it does not
  replace the current safety review. Missing, stale or incompatible context blocks
  preview, package, schedule and contact with a visible reason. The device preview must
  distinguish the scope used for live contact from any later evidence-assignment
  suggestion.
- Documented deviation: the 2026-10-13 adaptive-collection slice deliberately kept
  manual targets and unassociated Saved Networks Unknown because no reviewed default
  existed then. The later, independently reviewed Mission Environment design added an
  explicit active collection scope chosen by an administrator. Using that exact reviewed
  choice for new work is an operator decision, not inference from an address, CIDR, name,
  previous observation or tool installation. Existing evidence is never rewritten and
  may remain Unknown or unscoped. Authorization and Global plus run-specific No-Strike
  controls remain separate and authoritative.
- Completion and quality-gate record (2026-10-25): new manual, combined,
  Map-prepared, unassociated Saved Network and blank device selections now display and
  retain the exact reviewed active Mission Environment scope. Missing or incompatible
  setup visibly blocks preview and contact; historical evidence remains unchanged. The
  operator-facing wording is synchronized across Mission Environment, Nmap, device
  collection, Map and How NCT Works. The device plan and preview stack cleanly at
  980×900 with the Guide open and without page-width overflow.
- The independent review twice HALTED FOR REVIEW on final contact-boundary races.
  First, publication could replace a queued scan's admitted scope after the active scope
  changed. Second, the preceding contact certification could replace the frozen safety
  review before publication compared it. Both paths now validate the immutable admitted
  scope and setup. An active-scope switch, same-scope version change, or safety-review
  change stops before a process starts, persists a visible Mission Environment block,
  and preserves the original queued context and review. Regressions exercise the full
  admission, queue claim, administrator change and re-review, certification and
  publication sequence, including restart recovery and scheduled work.
- Final validation passes 2,119 tests with 20 expected skips and one existing
  dependency warning; all 19 current executable interface regressions pass;
  whitespace validation is clean. The novice operator gate is CLEAR. The final
  independent quality gate is CLEAR — DOCUMENTED DEVIATION after 177 independent
  tests, the executable Map handoff regression and whitespace validation. This
  milestone is development-ready on the foundation branch only; it is not Range-ready,
  mission-ready or available on `main`.

### Hybrid workspace loading and interface streamlining — started 2026-10-25

- [x] Replace the existing pattern in which several hash-selected hamburger tasks share
  one fully initialized page with task-aware loading and teardown. Keep shared shell and
  reusable components, but make data requests, live polling, progress state, errors and
  primary actions belong to the selected task only. Remove redundant full panels from
  non-owning tasks, beginning with Active Scan, Live Discoveries and Pending Scans, which
  belong only to Active Scans. Audit every existing multi-task page and document any
  evidence-driven exception where multiple tasks intentionally share one bounded source
  read. This requirement governs all future additions.
- [x] Task ownership is now enforced for the multi-task Scan, Analyze, Device Collection,
  Arkime, Reach and Map pages. Those pages load their selected task on demand, stop task-owned
  polling when the analyst leaves, prevent stale task failures from leaking into the
  selected task, and retry failed task loads on re-entry. Active Scan, Live Discoveries and Pending Scans now appear only in
  Active Scans. Scan Profile and Schedule workspaces show only the fields needed to manage
  those records, and exact-scan links open Import & Investigate rather than appearing under
  Host Inventory.
- [x] Current Network remains the only complete host roster. Hunt Network Evidence keeps
  its service, capability and CVE investigation table and now links to Current Network
  instead of rendering a second Inventory view. The planned Timeline explanation is kept
  in the navigation and Operator Guide rather than repeated as a page banner.
- [x] Full scoped-VLAN receipt controls now live only with Network Device evidence. Other
  relevant tasks retain a compact contextual link to that evidence, preserving the
  cross-tool VLAN context requirement without repeating the full table or its requests.
- [x] Documented bounded-source exceptions: Device Analysis reuses one explicitly selected
  retained device result across its evidence subsections; Hunt reuses one selected retained
  evidence response to build its capability groupings; Hostname Evidence reuses one bounded
  workspace response across its review stages. System Health & Storage is one status task:
  its cards intentionally summarize the same local health snapshot while live sampling runs
  only when that page is visible, and destructive or expensive actions still require their
  explicit controls. These sources do not start hidden polling, surface unrelated task errors,
  or duplicate a second full operational panel.
- [x] Focused interface-contract validation passes 79 checks, all 19 current
  browser-runtime scripts pass, and the complete Docker suite passes 2,037 tests with
  20 expected skips. A rebuilt isolated container was
  navigated through Scan, Analyze, Device, Hunt, Reach, Arkime and Map tasks with a clean
  browser console. Root now opens Mission Environment, the retained Reach outcome reference
  is collapsed, exposure-report entry makes one catalog request, and the last repeated
  Scan History and Map panel labels were made task-specific. The novice operator returned
  CLEAR WITH NON-BLOCKING FEEDBACK before those final label refinements. The rebuilt
  candidate again opens Mission Environment at the root, keeps Scan Profiles free of the
  Active Scan, Live Discoveries and Pending Scans panels, keeps Scan Comparisons stable on
  its selected task, opens the Arkime traffic task without unrelated panels, and reports no
  browser warnings or errors.
- [x] The first independent completion review HALTED FOR REVIEW after finding two
  task-lifecycle defects: a comparison deep link could reopen its own selected task and
  reset the analyst's baseline, while an Arkime request failure could be remembered as a
  successful load and prevent a retry after the analyst returned. The comparison handoff
  is now applied once without redispatching the task; task caches now record only
  successful reads. The same swallowed-error pattern was audited and corrected across
  Scan, Analyze, Device Collections, Arkime and Map. Actual handler regressions now prove
  comparison selection remains stable and failed reads retry on re-entry. The complete
  suite, all current browser-runtime scripts, rebuilt-browser checks and clean-console check
  passed before the repeat review continued to the delayed-response finding below.
- [x] The repeat independent review verified both earlier corrections, then HALTED FOR
  REVIEW after 120 independent Python checks and six executable UI regressions on one
  remaining delayed-response race: an assignment-history response could
  return after the analyst left Import & Investigate and restart that hidden task's poll.
  Assignment reads now use a task-owned request revision, reject responses from a departed
  task, invalidate outstanding reads on departure, and schedule another poll only while
  Import & Investigate still owns the response. An executable delayed-response regression
  proves that leaving suppresses the stale render and poll, while returning starts a fresh
  successful read. The complete suite again passes 2,037 tests with 20 expected skips,
  all 19 current browser-runtime scripts pass, the rebuilt preview is healthy and its
  Import & Investigate workspace has a clean browser console. Final independent quality
  gate: CLEAR — DOCUMENTED DEVIATION after 85 independent Python checks, four
  executable UI regressions and committed-diff whitespace validation. The documented
  deviation is limited to the bounded shared-source exceptions above. This milestone is
  development-ready on the foundation branch; it is not Range-ready, mission-ready or on
  `main`.

### Scan Profile reliability — started 2026-10-25

- [x] R01 implementation now uses one client-generated request token for each Save as
  new profile, Save new version and Clone action. The server retains an actor-bound,
  content-bound mutation receipt in the existing `app_settings` namespace and returns
  the original result when that exact request is retried. Reusing a token for changed
  content or a different signed-in actor is rejected. A different token may intentionally
  create a separate profile with identical settings; this is retry protection, not profile
  content deduplication.
- [x] Documented storage/compatibility decision: mutation receipts use the existing
  durable settings table instead of adding a new SQLite table during this reliability
  repair. This avoids a schema-fingerprint migration for a narrow control-plane change
  while keeping the receipt in the same transaction as the profile mutation. The new API
  contract requires a request token for create/version/clone and the reviewed base version
  for new-version requests. Existing profile rows, schedules and retained scan snapshots
  need no migration; built-in profiles and schedule version pins are unchanged. Receipts
  remain after later profile deletion so a delayed retry cannot silently recreate deleted
  work. Concurrent create/version, replay, actor/content conflict, clone provenance,
  paused old-version schedule blockers, built-in protection, rapid repeated clicks,
  uncertain retries and delayed-response edit preservation are covered in the passing
  complete suite above. The novice workflow is clear and the final independent quality
  gate is CLEAR — DOCUMENTED DEVIATION with the storage decision retained above.

### Scan History organization and ordering — completed 2026-10-25

- [x] R10 makes the retained Scan History catalog explicitly sortable by Alphabetical
  order, which remains the default, or Newest activity. The selected order must be
  applied to the full metadata-only group catalog before paging, use deterministic group
  identity tie-breakers, remain stable while additional catalog pages load, and be retained
  when the analyst leaves and returns. Runs inside every exact-subnet or target group stay
  newest-first and continue loading older records inside that same group.
- [x] Scan History remains the only owner of retained scan browsing. It must not render
  Profile Behavior, Active Scan, Live Discoveries or Pending Scans. The page and Operator
  Guide will explain that current and waiting work is managed in Active Scans, while
  History is a read-only starting point for retained evidence actions.
- [x] Completion requires catalog and browser regressions with more than 100 groups, more
  than 25 runs in one group, equal and missing sort values, catalog changes during paging,
  delayed responses during sort changes, preserved expanded groups, keyboard operation,
  responsive table/card headings and independent reviewer plus novice-operator gates.

  Completion evidence: the isolated populated preview contained 105 exact-CIDR groups and
  30 runs in one group. Browser checks confirmed both whole-catalog sort modes, loading the
  remaining five groups, 25-plus-five per-group run paging, retained sort/open/load state
  after visiting Active Scans, keyboard operation, aligned desktop tables, fully labelled
  980 x 900 cards, an internally scrollable Operator Guide, no unrelated live/profile
  panels, and no application console or network errors. The novice gate is PASS. The
  repository gate is 2,123 passed / 20 skipped, all 19 JavaScript runtime checks passed,
  and `git diff --check` passed. The independent quality gate is
  CLEAR — DOCUMENTED DEVIATION.

  Documented scale boundary: each catalog-page request currently reads and orders the full
  metadata-only group catalog before slicing the requested page. This prevents offset pages
  from applying conflicting local sorts, and a snapshot rejects paging after an order-
  relevant catalog change. A disposable 1,000-group / 1,000,000-membership development
  check took approximately 0.37-0.39 seconds per page on the development host. That is
  accepted for this milestone, not a production-scale guarantee; indexed or keyset catalog
  ordering remains a later optimization if Range history volume or measured latency warrants
  it. This gate is development-ready only, not Range, mission, stable-main or production-
  scale acceptance.

### Whole-tool active-theme contract — strengthened 2026-10-25

- [x] Every existing and future NCT workspace must inherit the analyst-selected palette
  across page, panel, table, form, dialog, menu, hover control, status and Operator Guide
  surfaces. Semantic warning, success and danger states may preserve distinct meaning,
  but must remain legible and visually integrated with the selected palette.
- [x] Theme compatibility is now a permanent completion criterion in the project
  operating rules and a standing whole-tool novice-operator check. New surfaces must use
  shared theme tokens or be added to the central theme-surface registry; browser review
  must cover the default palette and at least one materially different palette, with the
  Operator Guide open and closed where it changes available space.
- [x] The first whole-tool novice pass found remaining fixed-color surfaces in Device
  Collections, How NCT Works, Arkime, Hunt, the multi-network selection state and Operator
  Guide controls, plus narrow-screen crowding while the Guide was open. Those surfaces now
  inherit the central palette and the shared Guide-open responsive rule collapses affected
  cards, controls and review rows before they overlap. Graphite and Halloween browser
  checks now pass on the reported pages with no browser-console errors; the final novice
  re-review is CLEAR.
- [x] Operator Guide typography is now a permanent novice-review criterion across NCT.
  Explanations keep normal-sized, normal-weight body text, contextual titles remain concise,
  and emphasized labels do not turn the whole explanation into a large bold block. The New
  Scan queue-order topic now uses the visible Selected Queue Order name, and its rows
  distinguish the Saved Network, CIDR and scope from the generated run name. Batch previews
  label each row's address count as target IPs after exclusions versus originally requested
  IPs so operators do not confuse per-network addresses with the number of selected networks.
  The New Scan page and Guide call the retained work an unfinished scan setup instead of
  an unexplained "personal draft," and state plainly that saving it creates no network activity.
  The final novice pass found the Hostname Evidence summary and server-collection grids still
  overflowing at a 980-pixel viewport with the navigation open and Guide closed; those grids
  now reflow before the reduced workspace reaches that width, covering both Hostname views.

### Multi-network scan queueing — started 2026-10-25

- [x] R11 lets an analyst select several active Saved Networks, choose one exact
  profile version and preview one separately accountable scan per network before any
  submission. A scan-name template may contain `$subnet`; NCT replaces that token with
  the Saved Network name while retaining the original name template and selected order.
  The Scan targets selector calls this Queue Separate Scans for Multiple Networks so
  analysts do not mistake the ordered batch for one combined multi-network scan.
- [x] The server validates the complete batch against the signed-in actor, current
  Mission Environment scope, reviewed Saved Network associations, Global and run-specific
  No-Strike controls, interface, exact profile version and name limits before writing any
  run. Accepted runs enter the existing shared FIFO in the reviewed order and retain
  separate target, scope, profile, requestor and evidence records. This does not authorize
  simultaneous scanning or change the one-active-scan execution limit.
- [x] Submission uses one actor-bound and content-bound request token so an uncertain
  retry returns the original batch instead of creating duplicate scans. Completion requires
  all-or-nothing creation or a durable exact accepted-run receipt, stale Saved Network,
  profile and scope conflict checks, queue-order and retry races, clear preview/result
  guidance, keyboard and narrow-screen browser checks, the complete regression suite,
  novice-operator validation and an independent quality gate.
- [x] The first independent quality gate HALTED FOR REVIEW after reproducing two
  request-safety defects: volatile review timestamps changed an otherwise identical preview
  digest, and the browser did not own an in-flight review or submission strongly enough to
  reject stale responses and preserve an uncertain retry. The preview identity now excludes
  display-only timestamps, the editor locks and versions every request, stale responses are
  ignored, and an uncertain submission keeps the exact actor/content-bound retry until the
  server returns the durable accepted receipt or a definite rejection. A dispatcher wake
  failure after commit now returns the accepted receipt with an explicit pending-dispatch
  warning instead of inviting a new batch. Ambiguous 5xx, gateway-timeout, and malformed
  server responses also preserve the exact locked request for token-safe retry; only an
  accepted receipt or a validated client-side pre-admission rejection clears it. A valid
  acceptance must return the exact request token, complete batch contract and one ordered
  durable run receipt per accepted network before the browser clears its saved retry.
- [x] Final validation: the complete Docker suite passes with 2,136 passed and 21
  skipped; the focused batch, authentication, UI and Hostname suite passes with 112
  passed and one environment skip; the executable browser-request regression passes;
  `git diff --check` is clean; the independent gate is CLEAR — DOCUMENTED DEVIATION;
  and the novice gate is CLEAR after Graphite/Halloween, Guide, keyboard, 980×900 and
  browser-console checks. This milestone queues separate runs now and intentionally retains
  one-at-a-time analyzer execution. It is development-ready only: it is not yet Range-ready,
  mission-ready, on stable `main`, or a claim of production-scale performance.

### Reach-to-Map exact-path and retained-service presentation — started 2026-10-25

- [x] Reconcile R02–R05 against the current foundation interface and complete one
  bounded Map/table presentation pass. R02 binds Map services to the exact retained
  interface/address where supported and leaves unmatched observations explicit. R03
  aligns every Hunt port/protocol with its matching service/product fingerprint. R04
  keeps all separate-port services for one Hunt IP in one visible host group and never
  splits that host group across pages. In the Dataset-filtered Hunt view, the host and
  subnet identity appear once across the grouped service lines so separate ports cannot
  be mistaken for unrelated hosts. R05 places the Hunt Network Evidence quick filter
  beside that table's page-size and paging controls without weakening its advanced
  evidence filters; Current Network retains its own equivalent inventory controls.
- [x] Correct the operator-reproduced Reach-to-Map focus defect: when only Primary
  is selected, Map must highlight only the exact selected path, its supported routing
  objects, and the endpoint subnet actually supported by that path. A subnet or link
  reached only by broad node matching must remain dim. This is a separate confirmed
  Map defect included in the same bounded pass because it touches the same presentation
  surface; it does not redefine the Hunt-specific R03–R05 requirements.
- [x] When the analyst intentionally selects more than one retained path, each path must
  retain a distinct accessible color from Reach through Map and its legend. A shared
  segment must be labeled and rendered as shared instead of silently inheriting the
  first matching path's color. Single-path and multi-path behavior require executable
  browser regressions plus default and alternate-theme checks with the Operator Guide
  open and closed at normal and narrow widths.
- [x] Independent-review corrections: the first gate reproduced two additional ambiguity
  cases. A selected router address could inherit every subnet attached to that router,
  and duplicate retained interface addresses could be assigned by interface list order.
  Reach-to-Map now follows a router endpoint only into the exact retained or address-
  matching subnet. Map service attribution now requires one unambiguous retained
  interface match, or one explicit retained interface match; otherwise it says the
  interface/address is not established. Executable adversarial regressions preserve both
  decisions. The final independent gate is CLEAR — DOCUMENTED DEVIATION.
- [x] Operator validation: in the populated isolated preview, selecting the Web
  Applications dataset shows `10.77.0.10` once as one host group, states 3 matching
  services on this host, and keeps `80/tcp` nginx, `443/tcp` Apache and `8080/tcp`
  Jetty on their own aligned lines. The novice gate is CLEAR after quick-filter,
  clear-filter, paging, 980×900, Graphite/Halloween, Guide open/closed, Map grouping,
  Current Network controls and browser-console checks.
- [x] Validation: the complete Docker suite passes with 2,138 passed and 21 skipped;
  both executable Map/Hunt runtime suites pass; focused independent verification passes
  121 Python tests; whitespace checks are clean. This milestone is development-ready
  only. It is not yet Range-ready, mission-ready, available on stable `main`, or a claim
  that ambiguous evidence has been resolved automatically.

### Device command attribution — completed 2026-10-25

- [x] R06 now assesses retained device command history against verified NCT command-
  execution receipts without rewriting the original collection. Every usable history
  occurrence is preserved and labeled Confirmed NCT, Possible NCT, or
  Unmatched. Unmatched remains an attribution limit, not a claim that the command was
  unauthorized or malicious. Matching uses the exact Network Scope and device identity,
  command text that preserves case-sensitive arguments, compatible retained timing, and
  one receipt per history occurrence.
- [x] Completed authenticated collections now retain immutable dispatch receipts with the
  scoped device identity, command sequence, session window, acknowledgement limit and
  content identity. Failed, interrupted and cancelled sessions do not create those
  receipts. Dynamic cross-collection assessment keeps receipt links, raw history lines,
  source line numbers, source hashes, parsed timestamps and timezone limits separate from
  immutable device summaries. Mixed history errors preserve the valid neighboring entries
  and remain visible to the analyst.
- [x] Documented deviation retained: command text, device identity and approximate
  timing support only Possible NCT. Confirmed NCT requires a direct occurrence-
  level link from device history to the authenticated NCT session. Existing evidence is
  never upgraded by inference, and historical collections can remain Possible or
  Unmatched indefinitely. No commands or broader collection were added to manufacture
  confirmation. The design review and novice workflow review are CLEAR — DOCUMENTED
  DEVIATION.
- [x] The first final independent review HALTED FOR REVIEW after reproducing three
  evidence-contract gaps: whitespace inside quoted arguments was collapsed, the changed
  parser still advertised the older immutable summary version, and receipt candidates
  were read without a bound or revalidating their saved digest and receipt contract.
  The correction preserves quoted contents exactly, publishes new summaries under
  `device-collection-summary:2`, reads completed version-1 summaries through their exact
  retained contract, limits receipt candidates to the newest 256 exact-device records,
  and excludes altered or malformed candidates with an analyst-visible limitation.
- [x] Validation after those corrections passed with 2,052 tests and 20 intentional
  skips, including stored version-1 compatibility, current version-2 separation,
  quote-sensitive command arguments, exact scope/device boundaries, bounded timezone-
  aware candidate selection and tampered-receipt rejection. The 19 browser-runtime checks
  also passed, and the isolated production container remained healthy. The browser
  workflow displayed the expected 0 Confirmed, 2 Possible, 1
  Unmatched and 2 linked receipts, with distinct timed and untimed explanations and the
  shared Operator Guide visible. The novice review limitation is retained: its own browser
  surface was unavailable, so the primary agent independently completed the visual check.
- [x] Final independent quality-gate re-review of corrected commit `4a92bac` is
  CLEAR — DOCUMENTED DEVIATION after 30 independent focused checks. The retained
  limits remain deliberate: text and timing produce Possible NCT, historical gaps remain
  unknown, and Unmatched never establishes malicious or non-NCT activity.

### Router-local proposed-policy workflow — started 2026-10-25

- [x] R07 requires the analyst to choose whether a proposed control protects the
  selected router/firewall itself or traffic forwarded through it. Router-local work must
  select an exact retained interface address on that device, use a supported vendor policy
  path, and must not invent or require a forwarding-route change.
- [x] Show the retained interface address, policy attachment or chain, rule order, default
  behavior where known, proposed insertion point, evidence source and material limits.
  Keep the written rule editable, validate it with the matching policy evaluator, and
  reject unsupported or ambiguous router-local paths instead of presenting a forwarding
  rule as protection for the device.
- [x] Keep simulation and applied-device results separate. This workflow never applies a
  device change automatically. Later retained configuration or an authorized isolated-
  device test must be recorded separately before NCT can claim the proposed control worked
  on a live device.
- [x] Regression coverage distinguishes the same TCP/22 flow addressed to the router
  from a downstream host, and cover wrong interface/address/chain, multiple interface
  addresses, earlier matching rules and defaults, flow state, stale UI results, unsupported
  vendor paths, NAT limits, and existing forwarded-policy compatibility. Update the
  Operator Guide and How NCT Works with the exact workflow and boundaries.
- [x] Design quality gate: CLEAR — DOCUMENTED DEVIATION. The independent reviewer
  found the current templates model forwarded traffic only and approved an explicit
  router-local/forwarded contract. Router-local generation will begin with only the
  vendor policy paths that the retained parser and evaluator can defensibly validate;
  unsupported combinations remain unavailable with an explanation. Authorized isolated-
  device acceptance remains open even after the development simulation slice is complete.
- [x] The implemented development slice supports retained Cisco inbound interface ACLs.
  It shows the exact router address and matching rule order, generates an editable rule,
  validates the written ACL and proposed position, and keeps the result visibly marked
  Not applied. Switching to forwarded mode clears the router address and stale route
  inputs, then requires an explicit downstream destination and route context before the
  workflow reports readiness. When retained policy already produces the same outcome,
  the result identifies that the proposal may be redundant.
- [x] Independent review initially halted on sequence collisions, shared ACL attachment
  filtering, edited-rule placement, and collision with an ACL name already used elsewhere.
  The corrected simulator now filters exact inbound attachment membership, rejects missing
  or unavailable Cisco sequence gaps, requires edited rules to match the reviewed sequence
  and policy, and chooses a verified unused ACL name for a new attachment. Executable
  regressions cover occupied sequence 1, adjacent sequence values, unnumbered ACLs, shared
  inbound/outbound attachments, edited placement and both attached and unattached name
  collisions. Final independent gate: CLEAR — DOCUMENTED DEVIATION after 173 focused
  checks. The bounded deviation remains Cisco-only router-local simulation: it does not
  establish live device behavior, other vendors' management-policy support or Range
  readiness.
- [x] The rebuilt isolated preview was exercised with a retained Cisco edge configuration
  containing explicit sequences 10 and 20. The browser generated collision-free sequence
  5, validated the router-local result, displayed the unchanged-outcome/redundancy warning,
  and cleared all local-only destination and route state when switching to forwarded mode.
  Normal and 980-by-900 Guide-open checks had no clipping, overlap, page-level horizontal
  overflow or browser console error. The novice operator's final verdict is CLEAR.
  The complete Docker suite passes 2,067 tests with 20 expected skips, all 19 current
  browser-runtime scripts pass, and whitespace validation passes.

### Historical Saved Network naming audit — completed 2026-10-25

- [x] R13 traced every Saved Network create, edit, archive, scope-association and
  Scan History label path. Scheduled execution never renames a Saved Network. The unsafe
  path was the history correction dialog: it could offer to rename the current Saved
  Network from a historical run name and then attribute the scan in a separate request.
  That combined control is removed. Run names, current Saved Network names, per-run Saved
  Network snapshots, Network Scope snapshots, targets and provenance now have explicit,
  separate labels and responsibilities.
- [x] Scan History groups now use one stable neutral heading for the exact recorded CIDR.
  A current rename, archived/recreated network, manual run or scheduled run cannot rename
  or reorder that group. Each row still retains the Saved Network and Network Scope names
  recorded with that exact run. The derived history index is versioned forward and safely
  rebuilds from retained manifests. An explicit history-context correction records a new
  attributable snapshot for one run without changing its run name, target, scope, group,
  evidence or earlier attribution history.
- [x] Saved Network edits now require the current `updated_at` value and reject stale
  editor state instead of silently overwriting another analyst's change. The standalone
  writer locks before its read/check/write boundary, while the combined network-and-scope
  save keeps that boundary in one transaction so a scope conflict rolls the network edit
  back. The editor freezes the reviewed network and association versions when editing
  begins; refreshing the list after a conflict cannot silently advance an old draft. The
  history action lazily loads current Saved Networks only when an analyst asks to review
  context; ordinary Scan History does not load the unrelated editor data.
- [x] Validation covers renamed snapshots, explicit attribution, stale and simultaneous
  edits, repeated stale retries, explicit reload/review, atomic rollback, stable grouping
  and the existing history regressions: 130 focused tests pass with one expected skip,
  and the two-writer race passed 10 consecutive repetitions with exactly one accepted
  writer each time. The complete Docker suite passes 2,070 tests with 20 expected skips,
  all 19 browser-runtime scripts pass, and whitespace validation passes.
- [x] An isolated browser preview with 31 representative manual and scheduled runs
  keeps all runs under one exact-CIDR group across the 25-row boundary, shows old and current
  snapshots on their own rows, and loads the current exact match only when Review network
  context opens. At narrow available panel widths, the wide history table becomes labeled
  scan cards so every field remains reachable with the Operator Guide open; the normal
  desktop table retains aligned columns and contained horizontal scrolling. The independent
  reviewer returned CLEAR — DOCUMENTED DEVIATION and the novice operator returned
  CLEAR, including 25-to-31 paging, normal and 980-pixel layouts, and no console errors.
- Documented deviation: a history group deliberately uses `Subnet <CIDR>` instead of
  the newest Saved Network label. One exact CIDR can legitimately contain manual runs and
  snapshots from renamed, archived or recreated records, so no one mutable label is an
  honest identity for the complete group. Friendly historical names remain visible per run.
- Compatibility note: clients that edit an existing Saved Network must now send the
  record's current `updated_at` value. This deliberate writer-boundary change prevents a
  stale page from overwriting a reviewed name, CIDR or description.
- Limitation: this completion is tested and development-ready on the foundation branch.
  It is not a Range package, has not been exercised against preserved Range data, and is not
  available on `main`.

### Historical scan metadata ownership — completed 2026-10-25

- [x] R16 separates an analyst's explicit historical network-context decision from the
  worker lease that protected active scan execution. The action must validate the current
  signed-in operator and the exact current metadata revision, then preserve the original
  evidence, execution provenance, target, Network Scope and finished worker claim.
- [x] Add atomic writer and stale-page protection for completed, interrupted, imported and
  scheduled scan records. Simultaneous edits may not both succeed; retrying an old dialog
  may not silently adopt a newer revision. Active scans remain unavailable for historical
  correction.
- [x] Complete independent architecture and evidence review plus novice-operator browser
  validation. Keep the correction language explicit, show conflicts as reload-and-review
  decisions, and record any compatibility change or remaining limitation before commit.
- Documented deviation: R16 does not relax or reuse the active worker-lease writer.
  It adds a narrow terminal-record writer that may change only the reviewed Saved Network
  snapshot, attribution history and metadata revision. The manifest, history index and
  audit event commit together, while worker claims, execution provenance, targets, scope,
  schedules and evidence remain unchanged. This avoids creating a general unfenced writer
  while still allowing an authorized owner or Administrator to correct finished history.
- Compatibility note: the historical network-context API now requires the exact
  `expected_metadata_revision`. Older retained manifests without that field are revision 0;
  after the first successful correction, clients must reload before another change.
- Operator behavior: the correction dialog names who may record the decision, the
  Operator Guide gives the complete review-and-verify workflow, and a stale dialog remains
  open with focus on an explicit reload-and-review message instead of overwriting a peer.
- Validation: 113 focused tests, 208 extended tests, and the complete Docker suite
  (2,093 passed, 20 skipped) pass. The independent quality gate returned CLEAR —
  DOCUMENTED DEVIATION. The novice browser gate returned CLEAR after its initial
  guide-workflow finding was fixed, protected by a regression check and reverified without
  browser-console errors.
- Limitation: this is foundation-branch development work. It does not migrate old
  records eagerly, change evidence, create a Range package or make the capability available
  on `main`.

### Pending scan operator assignment clarity — completed 2026-10-25

- [x] R17 confirms what the pending-scan operator control changes, separates assignment
  from any run-name editing, and labels the control Assigned operator wherever it is
  shown.
- [x] Explain the authority and queue effect in plain language, report a clear saved or
  rejected result, and keep the Operator Guide synchronized with the final behavior.
- [x] Verify direct links, refresh, narrow layout, keyboard use, permissions and failure
  handling with independent and novice-operator gates before completion.
- Reliability behavior: an assignment save now rechecks the signed-in Administrator,
  target account, queued state, expected operator and exact assignment revision inside one
  protected transaction. The assignment revision prevents an old A-to-B page from being
  accepted after a later B-to-A change. Scan dispatch uses the same writer boundary and
  rereads the saved manifest, so assignment-first starts with the new operator while
  dispatch-first rejects the late assignment without changing either record.
- Preservation boundary: only assigned operator, change actor/time and assignment
  revision change. Original requestor, queue position, run name, targets, profile, settings,
  authorization, scope, evidence and audit history are retained. Assignment and audit
  either commit together or both roll back.
- Compatibility note / documented deviation: the development assignment API now
  requires `owner`, `expected_owner` and `expected_assignment_revision`; legacy waiting
  manifests start at revision 0. This intentionally rejects old clients instead of allowing
  a stale silent overwrite. The exact request contract is recorded in
  `docs/MULTI_ANALYST_FOUNDATION.md`.
- Operator behavior: every analyst can see Assigned operator and Original
  requestor separately. Only an Administrator receives the active account picker and
  Save assignment action. Success names the one changed fact and the preserved facts;
  a conflict remains on the expanded row and directs the operator to reload Active Scans,
  reopen that scan and review the current assignment.
- Validation: 90 focused Docker tests pass with one skipped browser-runtime launcher;
  that executable JavaScript regression passes directly under Node. The complete
  Docker suite passes with 2,098 passed and 20 skipped. A populated authenticated
  browser preview verified the direct Active Scans link, retained open row, accessible
  labels, normal layout and dedicated four-step Operator Guide with no browser-console
  errors.
- Final-gate repairs: the first independent pass found that an already-running queue
  refresh could arrive after a rejected assignment and replace the row. A rejected stale
  save now invalidates that response, pauses polling and freezes the reviewed controls
  until explicit Refresh; the timed regression covers that complete sequence. The first
  novice pass found the three-column row overflowed at 980 by 900 with the Guide open;
  the row now reflows into one column below 1200 pixels. The final independent verdict is
  CLEAR — DOCUMENTED DEVIATION for the required API contract and the final novice
  verdict is CLEAR.
- Limitation: this is foundation-branch development work. It does not change a running
  Range deployment, produce a release package, promote the capability to `main`, or claim
  Mission readiness.

### Installed-build restart recovery acceptance — started 2026-10-25

- [x] R18 — recover a stopped or restarting retained installation without guessing,
  reinstalling, or bypassing unfinished-work checks. Add one terminal-only path that
  starts with the read-only diagnostic, identifies the exact saved container, image, port,
  data mount, and restart policy while the application is unavailable, creates and
  independently verifies a cold backup before any write, inspects all retained work
  categories from stopped data, and either restarts that exact installation or stops with
  one precise evidence-preserving next step. Bind mounts, named volumes, restart loops,
  WAL state, overlapping writers, ambiguous ports, helper cleanup, and bounded Docker
  calls must fail closed. Keep ordinary upgrade, unfinished-work repair, and deliberately
  blank installation as separate operator choices. Update the air-gapped runbook, script
  index, built-in How NCT Works guidance, and tests. Preserve accounts, TLS, history,
  evidence, configuration, exact build identity, and the complete restart policy.
- Acceptance boundary: controller acceptance must include exact-build health, sign-in,
  retained-data checks, and a restart cycle. Until that target-host proof is recorded, this
  remains development acceptance.
- Start architecture gate: `CLEAR — DOCUMENTED DEVIATION`. R22–R24 provide reliable
  diagnosis, unfinished-work repair, and blank installation, but they do not provide a
  same-installed-build unavailable-app recovery path. The existing upgrade script still
  depends on `docker exec` and running-container port discovery before its stopped-data
  check; the historical unhealthy-upgrade helper is build-specific and bind-mount-only.
  The new path is intentionally separate from upgrade and must reuse the established
  diagnostic and recovery safeguards rather than weakening them.
- Novice-operator start gate: `HALTED FOR REVIEW` for the previous workflow. The
  diagnostic itself is understandable, but its result does not name the next command, the
  in-app guide begins with an unavailable page, restart-loop plus stranded-work handling
  has no linear route, and `reset` currently names several unrelated operations. R18 must
  make the app-unavailable path achievable from the terminal and external runbook alone,
  with distinct labels for diagnosing an existing installation, repairing unfinished
  work, recovering the stopped installed build, and starting a blank installation.
- Completed 2026-10-25. Added `nct-recover-installed.sh` as the linear
  diagnostic-first path for the exact saved container and image. It preserves the
  listener, data mount, accounts, TLS, evidence and complete restart policy; verifies a
  cold backup and every stopped-work category; and refuses ambiguous ports, overlapping
  storage, changed identity, unreadable work, unresolved helpers, failed health or a
  failed restart cycle. Upgrade now routes an unavailable installation to this path
  instead of depending on a running `docker exec` or `docker port` query.
- Safety and recovery result. The stopped-work helper now gives the coordinator one
  explicit handoff receipt only after its helper is absent, NCT is verified stopped, and
  the plan is complete. Container identity and plan digest must match before restoration
  is possible. Missing, interrupted, mismatched or unsafe handoff remains stopped with
  automatic restart disabled. Executable fault tests cover output/data overlap, Docker
  timeout, helper-removal failure, interruption both during handoff and after action
  begins, missing and mismatched plans, and enabled automation becoming due.
- Documented operational limit. Starting the exact saved installation resumes its
  normal workers. Existing enabled scan schedules, Arkime pulls and other saved
  automation may contact their configured networks when due. Terminal output, package
  runbooks, the built-in guide and the receipt disclose this; the receipt does not call
  normal startup passive. Controller acceptance still requires a target-host sign-in,
  retained-history/evidence check and restart proof.
- Completion gates: focused recovery, schema, navigation and reliability checks pass;
  the complete Docker test suite passes with 2,113 passed and 20 skipped;
  the rebuilt browser candidate renders the terminal recovery guidance and Mission
  Environment navigation at normal and narrow widths. The novice operator returned
  CLEAR. The Independent Reviewer returned CLEAR — DOCUMENTED DEVIATION after
  independently checking the explicit handoff boundary and navigation consolidation.
  This is committed foundation-branch development and is not a Range acceptance, release
  package, `main` promotion or Mission-readiness claim.

### Network Scope navigation consolidation — started 2026-10-25

- [x] Completed 2026-10-25. Remove the redundant Network Scopes entry from the account hamburger now that
  Mission Environment is the owning operator workspace. Keep scope creation and
  management available from the Network Scope controls inside Mission Environment,
  and preserve the direct `/settings/network-scopes` route for bookmarks and focused
  administration. Verify the hamburger, Mission Environment handoff, and direct route
  in the rebuilt browser candidate.
- Browser and contract checks confirm the hamburger shows Mission Environment without a
  second Network Scopes destination, Mission Environment still exposes scope creation and
  management, and the direct route remains usable for bookmarks and focused administration.

### Scheduled scan incident repair — started 2026-10-23

- [x] Reproduce and repair the Teams-reported startup failure converting older
  schedules, including native durable occurrences, repeated restarts and mixed
  legacy/native data. Preserve frozen plans, completed chunks and evidence; never
  resume uncertain network contact automatically.
  Seven new regressions reproduced the fault before the fix; 34 focused Docker
  checks then passed, with independent reviewer CLEAR. The controller's stopped
  phase4-r5 container log confirms the same migration stack; no live repair made.
- [x] Repair independently reproduced queue starvation using isolated
  regressions and additional controller evidence where needed. Seven isolated
  regressions reproduced head-of-queue starvation and unhandled changed-scope
  errors. Dispatch now considers later eligible schedules while retaining blockers
  and enforcing one successful dispatch per check. Real changed-scope validation
  and repeated checks preserve the review barrier; independent reviewer CLEAR,
  51 focused Docker tests passed. This is not proof of the controller queue cause.
- [x] Repair new scheduled scan Saved Network selection/name snapshots and scope retention,
  automatic analysis without changing historical evidence or guessing scope.
  Reproduced dropped selection on scheduled chunks; atomic run admission now
  copies the reviewed schedule selection only after frozen definition validation.
  Execution targets remain bounded to the chunk. Actual contact-boundary tests
  retain scope/name and block a changed association; automatic local-processing
  regression now covers scheduled completion. Independent reviewer CLEAR. A literal
  Saved Network record rename and older missing-context records remain separate
  handoff items; no historical evidence was relabelled.
- [x] Browser verification found and repaired a separate missing automatic step: scoped
  foundation processing could finish while reusable local Nmap analysis still
  required Prepare from saved scan. Extend the existing background calculation
  worker to admit one completed, explicitly marked scan with an existing finalized
  intake receipt and one registered aggregate XML. This local-only calculation
  does not require or assign scope. Existing jobs in any state prevent automatic
  retries/recalculation. Startup and worker-exit checks recover missed admission;
  unmarked historical scans retain explicit preparation.
  Documented deviation: browser verification required this additional local
  base-analysis step beyond scoped foundation admission. The explicit missing-scope
  handoff correction now excludes only scope-independent base-analysis jobs from
  its existing processing-history prohibition; scoped and unknown jobs still block
  correction. This preserves the repair after automatic local preparation without
  altering either result's provenance. Independent reviewer CLEAR — DOCUMENTED
  DEVIATION; 53 focused checks passed. Combined full suite: 1,923 passed, 18 skipped,
  one existing dependency warning. Rebuilt isolated preview verified automatic saved
  analysis in History with original Saved Network/scope and no preparation click.
- [-] Troubleshooting, unfinished-work reset and fresh-install implementation handed
  to the Primary NCT Roadmap Builder at the user's explicit direction. No scripts
  implemented and no controller reset/reinstall performed. Requirements, recommended
  options and acceptance checks are in
  `docs/NCT_SCHEDULE_INCIDENT_AND_FIX_HANDOFF_2026-10-23.md` (R22–R24).
- Controller read-only inspection: 19 completed scans, one queued scheduled scan,
  a native preparing occurrence and another waiting occurrence; foreign-key check
  returns no violations. Startup's failed transaction did not leave broken database
  relationships. Existing evidence and deployment remain untouched.
- The user requested implementation stop after this incident repair and a complete
  requested-fix report for the Primary NCT Roadmap Builder. All other requests are
  recorded in that handoff, not silently accepted as completed. Development stays on the
  foundation branch; no controller repair, deployment package change, main
  promotion, Range acceptance or mission readiness is claimed.
- Final completion gate: CLEAR — DOCUMENTED DEVIATION. Independent reviewer
  checked the exact final diff, 24-item handoff and rebuilt preview; two restarts
  retained one completed scan, one waiting native occurrence, one base-analysis
  job and the unchanged sample XML hash. Browser opened verified saved analysis
  without preparation, with no browser error logs. Implementation stops here.

### Teams requested-fix integration — resumed 2026-10-23

- [x] R22 diagnostic-first recovery report complete. Add one administrator command
  that can inspect a running, stopped or restarting NCT container without opening the
  saved database for writes. Save a private report containing the exact image/build,
  container state, saved port and mount configuration, host and data-storage capacity,
  bounded recent logs, database integrity and read-only unfinished-work summaries. Do
  not include passwords, environment secret values or raw retained evidence by default.
  The command must explain where the report was saved and give next steps tied to the
  observed state. Test stopped-container data, restart loops, missing or restricted
  runtime access and both bind-folder and named-volume storage.
  Documented safety deviation: the initial design proposed sanitized recent-log
  excerpts. The report instead retains only bounded signal counts because arbitrary log
  text can contain unlabeled credentials that no redaction pattern can safely guarantee
  to remove. Before any report path is created, the wrapper identifies the exact
  container and proves that the requested report root does not overlap retained data.
  Preflight failures therefore print a partial result and next step to the terminal;
  once separation is proved, every complete or partial saved result contains a private
  text report, JSON companion and checksum in a new owner-only child directory. Docker
  probes and image helpers have deadlines, and all database summaries share one explicit
  read transaction so they describe a coherent saved snapshot.
  Completion evidence (2026-10-23): the focused diagnostic, Guide and UI suite passes
  104 tests; the clean full suite passes 1,950 tests with 18 skipped and one
  dependency warning. Real isolated Docker checks covered stopped named-volume storage,
  an exact-image report, a refused retained-data overlap, forced helper timeouts, valid
  text/JSON/checksum output, private file modes, unchanged database hashes and zero
  remaining diagnostic helpers. A failed helper removal keeps the exact helper identity
  and private probe path; a final cleanup retry may remove that helper, but the recorded
  workspace remains until the administrator follows the report. The rebuilt browser
  Guide was checked with a clean console. Independent gate: CLEAR — DOCUMENTED
  DEVIATION for bounded log-signal summaries in place of unsafe arbitrary log excerpts
  and for terminal-only results before storage separation is proved. Novice gate:
  CLEAR. This is committed development work only; it does not reset unfinished work,
  change the installed Range, or claim mission readiness.
- [x] R23 evidence-preserving reset unfinished work — completed 2026-10-23. R22 captures
  the pre-reset state. Keep this separate from fresh installation; require a verified cold
  backup, preserve completed evidence and refuse unfamiliar work or unresolved migration.
  Add scan-work self-diagnosis that automatically detects impossible or stranded active,
  queued, and scheduled states, preserves a diagnostic record, and blocks additional scan
  dispatch while the condition is unresolved. On Active Scans, show the exact affected
  work and reasons, then offer an administrator-confirmed reset of only the proven
  unfinished records. Reconcile only strictly provable stale bookkeeping automatically;
  uncertain network contact remains interrupted for human review. Keep the host-side
  recovery path available when the application cannot start, because an in-tool control
  cannot repair an unavailable UI. Recover all eligible affected scans together: retain
  each frozen target, profile, scope, ownership, queue order, schedule occurrence, and
  completed target-batch history; queue only work that remains. Recheck current No-Strike,
  mission authorization, scope, and analyzer availability before contact. Preserve any
  possibly active attempt as Interrupted and create a separately traceable retry only
  after review rather than treating partial output as a clean completion. The preview must
  identify every salvageable and excluded item with its reason so operators do not have
  to rebuild a large queue manually.
  First scan/schedule recovery slice implemented and independently cleared on 2026-10-23. Active
  Scans now provides a read-only queue self-check for every signed-in operator. Startup
  records a durable pause when it finds stranded or contradictory scan/schedule work;
  automatic scan dispatch and automatic Arkime pull contact remain paused until review.
  The host command stops the exact container, refuses shared data, creates and
  independently restores and verifies a complete cold backup, recalculates the exact
  plan from that restored copy, and applies only the confirmed plan to the original
  data. It keeps untouched queued scans in order, removes only proven stale pre-contact
  ownership, interrupts uncertain-contact scans, preserves completed target batches and
  evidence, holds affected schedules for review, and releases only the primary scan
  capacity lease. NCT restarts paused; an administrator must separately type the exact
  resume confirmation before preserved waiting scans can again compete for capacity and
  repeat the current scope, Mission Environment and No-Strike checks.
  Documented deviation: this first slice deliberately covers Nmap scans and durable
  scheduled occurrences only. It pauses automatic Arkime pull contact during the scan
  recovery boundary but does not rewrite Arkime pull, device-contact, pipeline-job,
  storage-maintenance or other work records. Those work types require their own proven
  state contracts before R23 can be marked complete. The first slice therefore remains
  `[~]`; it must not be described as a universal unfinished-work reset. Focused automated
  checks and disposable stopped-container tests pass, including a complete backup and
  restore comparison, named-volume preview, exact-plan apply, preserved evidence,
  repeated-apply refusal, shared-volume refusal and restoration of the prior running and
  restart-policy state. Review authorization is split deliberately: Resume preserved
  scans authorizes only Nmap queue contact, while Resume passive pulls separately
  authorizes automatic Arkime connector contact; failure to start either path restores
  its durable pause. The exact plan now covers the full scan manifest, complete affected
  schedule and immutable definition records, frozen occurrence and target records, every
  active-lease ownership field, and every unfinished sibling in an affected occurrence.
  A schedule or lease change after preview invalidates the reviewed digest. Apply records
  the original and resulting database rows with the complete
  plan and receipt in the existing scan audit ledger inside the same transaction, so a
  later portable-receipt write failure remains diagnosable. The host helper checks every
  mount destination for named-volume or parent/child bind overlap, proves backup-output
  separation before creating it, isolates helpers from the network with a read-only root
  and dropped capabilities, bounds Docker calls, and requires a successful inventory to
  prove the helper is absent before restarting NCT. If absence cannot be proved, NCT stays
  stopped with automatic restart disabled and reports the manual recovery boundary. A
  final full Docker regression run passed 1,997 tests with 18 environment-dependent
  skips. Recovery-focused, documentation and UI coverage passed 137 tests after the
  cleanup and approval-fingerprint corrections. Disposable stopped-container tests passed
  for named-volume preview, exact-plan apply, transaction receipt, repeat-apply refusal,
  same-volume alternate-destination refusal, verified helper absence, and exact
  `on-failure:4` runtime restoration. The Independent Reviewer / Quality-Gate returned
  CLEAR — DOCUMENTED DEVIATION after 58 independent checks. The novice operator
  returned CLEAR at normal and narrow widths with no visible or console errors.
  Remaining-work completion independently cleared 2026-10-23.
  The versioned recovery plan now includes Arkime pulls, device-contact attempts and
  publication state, local pipeline attempts and pending intake, device VLAN intake,
  storage maintenance, shared leases and the retained storage-status record. It preserves
  queued work and completed evidence, interrupts a running Arkime pull without changing
  its saved time window, closes only provably pre-contact device work, holds possibly
  contacted or published device work for explicit review, and replaces an interrupted
  local attempt with exactly one traceable queued retry. A former storage owner becomes
  a safety stop; storage can resume only after a new read-only retained-evidence analysis
  reports no issue or unfinished collection. Unresolved exact-content compaction,
  migration, unknown leases and mismatched ownership still refuse recovery. Startup now
  creates and honors one durable five-category hold before it admits any network contact,
  local processing or storage maintenance. Administrators resume Nmap, Arkime, device
  contact, local processing and storage maintenance separately, and a failed local-worker
  restart restores its hold. The Active Scans panel and Operator Guide name every category,
  preserve review-required device and storage items on screen, and explain the complete
  cold backup and separate authorization boundary.
  Documented deviation: all recovery changes and the exact before/after rows are kept
  transactionally in the existing append-only scan audit ledger instead of introducing a
  second recovery-only database ledger. A portable receipt is also written after commit;
  failure of that copy cannot erase the transactional receipt or silently resume work.
  This reuses an already protected audit path while retaining a distinct v2 contract and
  recovery identifier. The final focused recovery, storage, connector, worker,
  host-script, documentation and UI suite passed 264 tests; the complete Docker
  regression suite passed 2,012 tests with 18 environment-dependent skips. A
  disposable Docker image starts with the recovered volume, reports all five holds,
  renders the recovery panel at normal and narrow widths without horizontal overflow,
  and has a clean browser console. Review identified and the implementation corrected
  two material safety boundaries before completion: unreadable, unknown or malformed
  pause contracts now keep every work category paused, and a rejected storage-resume
  request cannot release or alter the retained lease. The final Independent Reviewer /
  Quality-Gate returned CLEAR — DOCUMENTED DEVIATION after 39 independent recovery
  and ownership checks. The novice operator returned NOVICE CLEAR after confirming
  the five separate resume decisions, review-required work, host command containment and
  normal/narrow-screen guidance. R23 is committed development readiness on the foundation
  branch only; it is not Range-ready, mission-ready or available on `main`.
- [x] Map-to-scan preparation complete on the foundation branch — started and
  completed 2026-10-23. A selected retained subnet or network device with no Nmap
  observation now offers a bounded Map-details action that prepares the existing Nmap
  scan builder for analyst review. The Map never starts or queues a scan. It uses only an
  explicit IPv4 address or exact CIDR, requires an address choice for multi-address
  devices, and excludes synthetic groups and presentation-only objects. An exact active
  Saved Network is carried only when its retained ID and CIDR still match; stale,
  archived, mismatched and device targets remain visibly manual and retain the reviewed
  active Mission Environment collection scope when the analyst submits them. Mission
  Environment, Global and scan-specific No-Strike, authorization, interface, profile,
  recovery-pause and server-side pre-contact checks remain authoritative. Map placement,
  labels and address containment do not grant permission or assign a Network Scope, and
  the existing unsaved-layout navigation warning remains in force. Map does not create a
  reusable Saved Network association. The Operator Guide and
  built-in How NCT Works guide explain the boundary. Independent architecture gate:
  CLEAR — DOCUMENTED DEVIATION for preparing the existing builder rather than
  executing network contact from Map. Verification: the complete Docker suite passed
  2,014 tests with 19 expected skips; focused Map, scan-builder and UI checks passed
  111 tests with 1 expected skip; both executable browser regressions passed on the
  host; and isolated browser checks confirmed desktop and 900-pixel layouts, readable
  controls, exact and stale handoff behavior, useful contextual guidance, a clean console
  and an unchanged empty scan queue. The novice operator returned NOVICE CLEAR after
  independently repeating the workflow. The final Independent Reviewer / Quality-Gate
  returned CLEAR — DOCUMENTED DEVIATION. This is committed and verified development
  readiness on the foundation branch only; it is not Range-ready, mission-ready or
  available on `main`.
- [x] No-Strike broad-CIDR operator clarity absorbed into Scope & Safety Setup. The retained safety model already
  accepts normalized IPv4 hosts and CIDR networks, including a broad exclusion such as
  `10.0.0.0/8`, for both the shared Global No-Strike list and scan/schedule additions.
  Make that supported input explicit in the one authoritative Scope & Safety Setup page
  and in the Operator Guide. Remove shared-list management from Nmap Scan Details; keep
  only optional run-specific exclusions and the pre-launch impact summary in the scan
  builder. This work now belongs to the shared collection-safety milestone below.
- [x] Scope & Safety Setup and shared active-collection gate complete on the foundation branch. Add the first
  Collect destination, `Scope & Safety Setup`, where an administrator selects the active
  installation Network Scope and records the reviewed Global No-Strike decision before
  NCT permits any Nmap traffic or live network-device contact. An empty shared exclusion
  list is valid only after an explicit `none currently required` decision with actor,
  reason, time, scope revision and safety revision. Read-only review, retained-file
  imports and local analysis remain available while setup is incomplete. Setup means
  `Ready for collection planning`; it never grants authorization to scan or connect.
  Enforce the gate server-side for direct API calls, immediate and queued scans,
  schedules, restart/retry dispatch, fallback paths, interactive SSH, key-based preflight
  and device execution. Revalidate immediately before contact and preserve blocked work
  without changing its target, scope or queue order. Global No-Strike also protects live
  device contact: resolve hostnames without connecting, reject unresolved or excluded
  destinations, and bind contact to the validated address. A later safety change must
  stop affected active scan or device contact when possible and retain the reason. New
  portable packages retain the reviewed setup decision; already distributed packages
  cannot receive later server changes and keep that visible limitation. Existing
  evidence is never rewritten or retroactively scoped. Independent architecture gate:
  CLEAR — DOCUMENTED DEVIATION from scan-only No-Strike management to a shared,
  audited active-collection prerequisite. Novice workflow gate: CLEAR for the first
  Collect destination, explicit empty-list review, plain readiness wording and direct
  return links from blocked collection pages.
  Completion and deviation record (2026-10-23): the authoritative page now appears
  first under Collect. Nmap Scan Details contains only Saved Networks and Scan Profiles;
  the scan builder retains optional one-run/one-schedule exclusions and its impact
  preview. Reviews are append-only settings records bound to the exact active scope and
  Global No-Strike revisions, avoiding a new database migration while preserving actor,
  reason and time. Manual targets and unscoped new collection plans inherit only the
  administrator-selected, currently reviewed setup scope; an explicitly differently
  scoped Saved Network is rejected. This is not the later selector-hiding single-scope
  mode and does not rewrite historical evidence. Device hostnames are resolved before
  contact, every returned IPv4 address is checked, and SSH is bound to one recorded safe
  address. A new intersecting Global No-Strike revision durably cancels waiting device
  work and requests cancellation of active work. IPv6 device contact and live updates to
  already downloaded portable packages remain outside this milestone. The clean full
  Docker suite passes 1,955 tests with 18 skipped and one existing dependency warning.
  Focused safety, scan, schedule, device and UI checks pass, and a rebuilt isolated browser verified the
  review flow, navigation, removed duplicate panel, device return link and a clean
  console/network log. This is development-ready foundation work only; it is not on
  `main`, installed on the Range or mission-ready.
- [x] Unified Mission Environment workflow — completed 2026-10-25. Replace the
  separate Scope & Safety destination with one top-level Mission Environment entry
  before Collect. Present the page in the operator's working order: active Network
  Scope, installation-wide Global No-Strike review, available tools and access, then
  the environment picture supported by retained evidence. Keep reviewed declarations
  separate from automatic observations so evidence never grants collection authority.
  The automatic table remains network-level: one row per scoped Saved Network or
  device-identified network, with the Saved Network name, CIDR, unique observed-host
  count, retained network-device names, Nmap/device/Arkime visibility, blind spots and
  latest retained evidence times. Individual addresses may contribute to counts but
  never become rows; addresses outside every saved or device-identified network are
  reported as omitted rather than guessed into `/32` networks. Calculation is read-only,
  bounded and makes no network contact. The independent architecture review is
  CLEAR — DOCUMENTED DEVIATION from the earlier separate first-under-Collect page.
  The final active-collection safety, browser, novice and independent gates are complete
  in the 2026-10-25 completion record above.
  Add a separate Special Device Roles register immediately after the automatic
  network-level table. Keep the role-creation form separate from a sectioned comparison
  table. The table presents the role and exact scope, Mission Partner Identified
  addresses, declared ports/services and their retained assessment first, then any
  other same-scope Possible Matches Shown By Evidence, their observed ports/services
  and the exact reason each match is shown. Possible matches remain investigation leads
  and never become recommendations, Map markers or automatic role assignments. An administrator may record
  multiple IPv4 or IPv6 addresses for one role (including primary, alternate and
  backup services), and one address may hold several roles. A Specific Special
  Identifier option records a required operator-supplied role name for mission systems
  outside the standard DNS, directory, DHCP, gateway, time and proxy list. Creation
  may also retain known `port/protocol` pairs and mission-partner service names for
  each address. Those declared details support bounded comparison with retained Nmap
  and Arkime evidence but do not prove the role. Each address remains an
  independently versioned, scope-bound declaration with actor, reason, time, revision
  and retirement history so reused addresses in different scopes are never merged.
  Retained Nmap services, device configurations and Arkime session receipts may assess
  whether available evidence is consistent with a standard declaration, partially supports it,
  conflicts with it, is insufficient, is stale or has not been assessed. These labels
  describe retained evidence only: they do not validate live operation, recommend a
  replacement, grant authorization, change No-Strike, alter Reach or collection, or
  silently assign a role. Missing or partial observations never establish a conflict.
  Specific Special Identifiers remain declared identifications and are not automatically
  inferred or recommended. Map may visibly identify declared special-device addresses and show the exact scope,
  declaration and supporting evidence status; it must not promote evidence-shown
  alternatives into recommendations or declarations. The independent reviewer cleared
  this architecture as a DOCUMENTED DEVIATION provided declarations and assessments
  remain separate, assessment rules and source receipts are versioned, and all other
  authorization and evidence boundaries remain intact.
  Special-device Map legend clarity started 2026-10-23: every visible
  Mission Partner Identified marker must have a matching legend key, and its
  object details must name the declared special-device role without implying
  that an evidence-only possible match was identified or recommended.
  Novice review found that the full-screen Map could cover the Operator Guide;
  that layering defect and the associated full-details control are included in
  this gate so the Guide stays usable while an analyst inspects the marked
  object in the expanded workspace. The final novice pass then found that opening
  those details could move the unpinned Guide to a nearby search-result count. The
  full-details action must instead focus the declared-role explanation and keep its
  scope, partner-provided fields, provenance and non-recommendation limits visible.
  Special-device Map legend clarity implementation completed 2026-10-23: collapsed
  groups, grouped endpoint rows, individual hosts and WAN Portal presentation now use
  the same MP ID marker only when a Mission Partner Identified declaration exists;
  the conditional legend defines that marker, and selected-object details show the
  exact declared role, scope, address, declared ports/services, actor, time and source
  link. Evidence-only possible matches remain unmarked and are not promoted into Map
  recommendations or declarations. Expanded Map keeps the Guide above the canvas,
  places Open full details on a usable narrow-screen row, supports native pointer
  and keyboard activation, and focuses the declared-role Guide explanation after it
  opens. The executable Map runtime regression passed, the full Docker suite passed
  2,014 tests with 19 skips and one dependency warning, and live normal plus
  980×900 browser checks confirmed the Guide/details workflow, no page-width overflow
  and no browser warnings or errors. The novice operator returned CLEAR and the
  independent quality gate returned CLEAR — DOCUMENTED DEVIATION after separately
  verifying 75 focused tests, one skip, the executable Map runtime and whitespace.
  This remains development work on the foundation branch, not Range-ready,
  mission-ready or available on `main`.
  Operator Guide data-flow refinement started 2026-10-23: replace the ambiguous
  Why this matters block throughout the shared guide with three consistent parts.
  How to use this explains the highlighted page, section or control; How NCT
  uses this explains the context it creates and the next supported pipeline use;
  Limits preserves the evidence, authorization and live-state boundaries. The
  guide's own help must explain this reading order, and the data-use wording must
  remain specific to the active NCT workflow rather than promising unsupported future
  capability. Focused tests, live browser review, novice review and the independent
  quality gate are required before this refinement is marked complete. The first
  cumulative re-review HALTED FOR REVIEW because the Arkime guide copy described
  aggregate summaries too broadly, Arkime receipts from separate imports without a
  session identifier could be collapsed, and the collection-safety regression suite
  lacked hostile ambient SSH-configuration and live fence-invalidation exercises.
  The correction now limits cross-source role evidence to individual retained session
  receipts, preserves every retained receipt in role assessment while leaving verified
  exact-stream deduplication to Communication History where dataset, source-node and
  session identity are available together, proves OpenSSH ignores ambient config, and proves a running
  fenced child is terminated when the reviewed scope becomes stale. Focused Docker
  verification passes 101 tests with one existing dependency warning. The shared
  guide now renders How to use this, How NCT uses this, and Limits for page
  overviews and focused controls. Live browser checks passed, the novice operator gate
  is CLEAR, the independent gate is CLEAR — DOCUMENTED DEVIATION after 133
  independent tests, and the then-current full Docker suite passed 1,972 tests with
  18 skipped and one existing dependency warning. This guide refinement is complete
  on the foundation branch only; it is not on `main` or installed on the Range.
  Common network and server role catalog refinement started 2026-10-23: expose
  the existing scope-bound role declarations as a collapsible, novice-readable
  catalog instead of hiding the basic choices in a dropdown. The selected Network
  Scope is shared with the declaration form. Each catalog entry must distinguish
  mission-partner declared addresses from bounded, same-scope retained-evidence
  matches; choosing an entry starts a draft only and cannot save a declaration,
  select an address, authorize collection, or promote a possible match. Typical
  ports are examples and are never copied into partner-supplied fields. The saved
  seven-column declaration/evidence table remains authoritative, custom roles remain
  available, and the catalog is collapsible. Added role rules are versioned and weak
  common-port signals remain investigation leads rather than device identification.
  Independent architecture gate: CLEAR — DOCUMENTED DEVIATION with exact-scope,
  stale-result, bounded-match, optional-detail and no-write selection regressions
  required. Novice review requires explicit draft-only wording, one synchronized
  scope selector, a clear Use this role action, and separate saved-table labeling.
  Implementation completed 2026-10-23 with 17 common and mission-specific role cards,
  one scope selector, collapsible layout, draft-only selection, optional partner-supplied
  ports/services, distinct declaration counts, and bounded same-scope evidence matches.
  Every possible match keeps its exact retained Nmap, Arkime, or device-configuration
  sources and source times. Source selection occurs before the separate display limit,
  so a supporting receipt beyond the first 25 visible signals is not lost. Ordinary
  SNMP agent ports no longer identify a network-management server; that role stays
  declaration-only until directional evidence can distinguish the manager. The novice
  gate initially halted because an unsaved catalog selection said Cancel edit; catalog
  drafts now say Clear draft, while saved records retain Cancel edit. The
  independent reviewer halted generic source links, SNMP overclassification and the
  pre-selection source limit; all were corrected and the final gate is CLEAR —
  DOCUMENTED DEVIATION after 135 independent tests. Focused Docker validation
  passes 103 tests and the cumulative full Docker suite passes 1,974 tests with 18
  skipped and one existing dependency warning. Final novice browser checks are
  CLEAR at desktop and 980×900 with the Guide open: keyboard use, collapse state,
  draft clearing, table headings, contained scrolling and the console all passed. This
  refinement is development-ready on the foundation branch only; it is not on `main`,
  installed on the Range or mission-ready.
- [x] R24 explicit fresh installation — completed 2026-10-23. The diagnostic and
  evidence-preserving reset boundaries are complete. Preview the exact NCT data that
  will be isolated, verify a
  separately stored backup and require explicit destructive confirmation. Preserve
  unrelated installations and document TLS/network-setting treatment and restoration.
  2026-10-23 implementation and correction pass: Added separate Preview, Apply and
  Cancel commands. Preview stops the exact instance, disables restart, refuses shared
  or overlapping storage, creates and independently extracts a complete cold backup,
  records a digest-bound plan, and deliberately holds the reviewed source stopped.
  Apply repeats runtime and storage-isolation checks, requires the plan-specific phrase
  plus a new Administrator, starts on a different empty data source, omits prior
  connectors and automatic collection, and verifies health, empty operator data and a
  real first sign-in. SQLite inspection now uses a private WAL-complete snapshot rather
  than an immutable main-file-only read. Named bounded helpers must be proven absent;
  HTTPS pins and verifies the reviewed certificate; rollback is reported only after the
  old identity, mount, restart policy and state are proved. Independent review initially
  HALTED FOR REVIEW on those five safety gaps; the corrections are implemented and
  passed the repeat gate described below. Focused validation passed 117 tests before
  the final two regressions were added. Disposable
  Docker checks pass named-volume replacement, late shared-writer refusal plus safe
  Cancel, helper-timeout cleanup and runtime restoration, root-owned bind-data backup,
  forced post-switch rollback with exact data/identity/runtime verification, and pinned
  TLS Administrator sign-in.
  A second independent review reproduced two more fail-closed edge cases: a sidecar
  mounting the host filesystem root could evade the overlap check, and a Docker
  inventory timeout could be mistaken for an absent container during emergency stop
  handling. Root and parent mounts are now rejected, container absence requires a
  successful exact-name inventory, and every emergency stop path distinguishes a
  verified stopped state from a Docker state that could not be verified. Both cases
  have executable regression coverage. The repeat independent quality gate is CLEAR —
  DOCUMENTED DEVIATION, with 13 independent fresh-install tests passing. The
  novice-operator gate is CLEAR. Final related validation passes 118 tests with
  one existing dependency warning; the cumulative Docker suite remains 2,026 passed
  with 19 skipped. R24 is tested and development-ready on the foundation
  branch only; it is not installed on the Range, available on `main`, or mission-ready.
  Documented deviation: “fresh installation” retains the stopped old container,
  exact image and data plus the verified backup until the administrator accepts the new
  instance. Immediate deletion would remove the only direct rollback path and is not
  required to provide a blank replacement.
- [x] R01 Scan Profile reliability — implementation, validation and independent review complete. Reproduce and correct
  failed or unclear custom-profile deletion, weak Save feedback, and duplicate records
  caused by repeated submissions. Keep immutable versions and schedules pinned to their
  exact saved version. Make Save, Save new version, Clone, and Delete visibly busy and
  resistant to repeated clicks; make repeated server requests safe; show the exact
  schedules that block deletion and the operator action needed to resolve them. Verify
  success, validation and server failures, slow responses, duplicate requests, deletion
  confirmation, and schedules pinned to current or older profile versions. Update the
  Operator Guide and require independent reviewer plus novice-operator gates before
  completion.
- The remaining R01–R21 requests stay tracked in
  `docs/NCT_SCHEDULE_INCIDENT_AND_FIX_HANDOFF_2026-10-23.md`. After R22–R24, implement
  reliability and evidence-correctness items before navigation/presentation work, then
  plan STIG, reviewed neighbor collection and image-integrity capabilities as separately
  gated milestones. No handoff item is accepted as fixed without current-code reproduction
  or evidence that an existing implementation already satisfies it.
- [x] Evidence Library navigation completed on foundation (2026-11-02): hamburger
  catalog combines retained Nmap scans, individual import encounters and device-pull
  evidence with filters, original-file access and explicit provenance/availability.
- [ ] Separate administrator NCT Configuration & Source area (the clarified form of the requested
  “Configurations & Code” entry) for read-only inspection of NCT's own approved
  configuration examples and application source. Bind displayed files to the installed
  build with a packaged hash manifest and use an explicit file allowlist; exclude secrets,
  credentials, runtime environment values and arbitrary host filesystem browsing. Keep
  its access separate from analyst Evidence Library access. Each listed file must show
  its exact, copyable packaged/container path and build identity so an authorized analyst
  can locate the same file directly without the page becoming a filesystem browser. This
  is recorded for later and does not interrupt R22–R24 reliability work.
- [ ] Later single-scope operating mode. Add an explicit administrator opt-in for
  installations with exactly one Network Scope available for new evidence and no reused
  or overlapping address space across sites, tenants, labs, missions, VPN contexts or
  disconnected ranges. Record the administrator, acknowledgment, exact scope revision,
  effective time and later changes. Eligible new scans, imports and device evidence may
  then freeze that authorized default at intake and label the resulting assignment as
  automatic; this is a durable operator decision, not scope inference. Hide redundant
  selectors and filters but always show `Network Scope: NAME · assigned automatically`
  with a Settings path on collection, evidence, analysis, comparison and export views.
  Never rewrite historical, unscoped, differently scoped, mixed-context or unresolved
  evidence. Creating or reactivating another scope, archiving the selected scope or
  invalidating its authority must stop automatic assignment atomically without changing
  earlier records; returning to one scope requires a new opt-in. Preserve No-Strike,
  authorization, target, capture-coverage and physical-identity boundaries. Require
  concurrency, restart, queued-work, second-scope, archived-scope, mixed-context and
  historical-preservation tests. Independent architecture gate: CLEAR — DOCUMENTED
  DEVIATION from per-intake selection to an audited administrator-authorized default;
  novice design gate: CLEAR with a persistent scope indicator and explicit plain-
  language acknowledgment. This remains later work and does not interrupt R22–R24.

### Arkime next-forward recommendation without historical repair or deduplication — 2026-10-21

- Planned approach: Phase 6.8 would generate the smallest useful next collection
  window with overlap and deduplicate the repeated portion.
- Revised approach: this slice recommends only the next forward UTC window for one
  exact API stream. It starts at the latest complete retained end minus a bounded
  safety overlap and ends at an explicit UTC cutoff or one frozen server time minus a
  disclosed collection delay. It retains every contributing source reference and does
  not combine or remove traffic observations.
- Reason and expected impact: a time overlap is not a traffic-observation identity.
  Removing records without a separately proven identity contract could silently lose
  evidence. The recommendation also cannot determine the smallest historical repair
  because earlier gaps may require separate operator decisions and API bounding rules.
- Follow-up: automatic collection, historical-gap repair and traffic-observation
  deduplication remain open. A recommended interval may still exceed the connector's
  returned-row limit and therefore cannot guarantee a complete API result.

### Arkime retained-window continuity without traffic deduplication — 2026-10-21

- Planned approach: Phase 6.7 would track retained Arkime coverage windows and
  gaps, followed by Phase 6.8 choosing the next useful window and deduplicating
  overlap.
- Revised approach: Phase 6.7 compares only complete, unambiguous publications
  from one exact API stream and merges touching or overlapping query intervals only
  for continuity calculation. Every retained source receipt remains separate, and no
  session, packet or byte counts are combined or deduplicated. Manual Sessions JSON,
  communication summaries, incomplete declarations and malformed or ambiguous API
  provenance remain visible but cannot bridge a gap.
- Reason and expected impact: matching query intervals does not establish that two
  exports contain the same traffic observations. Treating interval overlap as traffic
  identity could silently remove evidence or undercount communication. The narrower
  rule gives operators a defensible view of NCT's retained query-window history while
  preserving every source encounter.
- Follow-up: traffic-observation deduplication remains deferred to Phase 6.8 and
  requires a separately reviewed identity contract. Phase 6.7 does not claim sensor
  uptime, continuous packet capture, absent traffic or deduplicated passive evidence.

### Arkime durable history as deduplicated retained records — 2026-10-21

- Planned approach: Phase 6.10 would collapse repetitive sessions into durable
  communication summaries across retained Arkime windows.
- Revised approach: build immutable, versioned history generations only from a
  frozen set of complete automatic API pulls in one exact stream. Repeated records are
  recognized only by the exact declared Arkime dataset, Network Scope/version, profile
  authority, source node and session ID. Matching repeated records must agree on every
  normalized retained field before one counted record can represent their encounters.
  Manual Sessions imports, communication-summary CSVs, incomplete retained API results,
  noncomparable streams, records without both identity fields and conflicting copies stay
  excluded with visible reasons and preserved evidence. Eligibility requires a complete
  retained API result; its separate capture declaration remains Complete, Partial or
  Unknown and does not decide eligibility. `rootId` is retained as context and is never
  substituted for the exact record ID.
- Reason and expected impact: Arkime addresses a saved record by node and session ID
  and can separately link multiple segments. That supports overlap handling for repeated
  retained records, but it does not prove a unique real-world connection or deduplicated
  packets. A declared dataset identity also prevents a replacement Arkime backend at the
  same URL and username from silently sharing the earlier record namespace.
- Follow-up: reuse the immutable derived-result identity and publication model, add
  normalized Arkime-specific generation, source, record-membership and path tables for
  bounded reads, and define a real multi-source work contract before using the shared
  background queue. Cross-stream aggregation, packet deduplication, linked-segment
  collapse and claims of unique connections remain deferred.
  This narrower retained-history rule does not relax Phase 6.7 continuity eligibility or
  Phase 6.8 recommendation rules and cannot support sensor-uptime, absence, whole-network
  visibility or complete-capture claims.

### Separate exact-source Arkime context in Hunt — 2026-10-21

- Planned approach: extend the network-wide Hunt request with an optional Arkime
  import so one selected passive source could appear beside the existing Hunt evidence.
- Revised approach: Hunt now loads the selected retained Sessions JSON/API source
  through a separate `/api/hunting/passive-context` request and renders it in a clearly
  labeled passive-context panel. The ordinary network-wide Hunt request, cache,
  inventory, CVE candidates, filters and exports remain unchanged. The selected import
  identifier survives normal network-view refreshes, while focused-scan selection and
  the explicit Remove action clear it. Independent request ownership prevents a delayed
  earlier selection from replacing a later source.
- Reason and expected impact: coupling passive-source failure, timing and caching to
  the existing Hunt request could hide otherwise usable evidence or accidentally make
  the selected Arkime source part of current inventory. The separate request preserves
  the user's exact-source investigation workflow while keeping both failure and evidence
  meaning isolated.
- Remaining boundary: this is Hunt access to one exact retained passive source, not
  a unified Timeline selection or a current-network assertion. Aggregate summary CSV
  imports are rejected because their groups can overlap. Passive context does not add
  hosts, services, CVEs, Last Seen, Reach or Map claims, does not alter filters or
  exports, and does not combine Arkime and Nmap collection windows.

### NCT-defined Arkime communication-summary contract — 2026-10-21

- Planned approach: begin passive Tier A intake with the lowest-cost summary
  export available from Arkime, retaining grouped communication counts before adding
  higher-volume session correlation.
- Revised approach: the first Tier A slice accepts one explicitly NCT-defined
  `NCT Arkime Summary CSV v1` contract because a stable native Arkime summary-export
  shape has not yet been verified in the isolated Range. The exact ordered fields,
  grouping rule, 10 MiB and 10,000-row limits, Network Scope, observation point,
  query window, bounding mode, query expression and operator declarations are frozen
  before immutable receipts are published. Count values remain exact decimal text at
  the API and browser boundary.
- Reason and expected impact: silently interpreting an unverified native export or
  deriving completeness from a small aggregate file could misstate traffic coverage.
  The bounded contract provides a reviewable offline path now while preserving a
  separate compatibility gate for future native exports.
- Remaining boundary: recorded completeness comes only from the operator's grouping,
  export and capture declarations; NCT cannot prove completeness or group membership
  from this CSV. Repeated or overlapping files remain separate observations and their
  counts are never added. These receipts do not create current hosts or services,
  establish Last Seen, prove an open listener, contact Arkime, or complete downstream
  Timeline, Hunt, Reach, Map or active/passive correlation.

### Default-VLAN operator access for the isolated trial — 2026-10-21

- Planned approach: operators would reach the side-by-side NCT trial through its
  assigned HTTPS address after installing the private NCT web certificate authority.
- Revised approach: the existing home resolver now provides the stable local name
  `nct.home.arpa`, and the existing NCT leaf certificate was reissued by the same
  private NCT authority with both the stable name and the retained IP address in its
  approved names. The original leaf certificate and extension file remain as local
  rollback copies on the NCT guest.
- Reason and expected impact: a stable name removes the need for operators to
  memorize a Range address and avoids a certificate-name mismatch when the name is
  used. The Default VLAN already had a working route to the isolated trial, so this
  change did not add or broaden a firewall rule. Existing access to other Range
  management endpoints is a separate network-hardening decision and was not changed
  implicitly.
- Remaining boundary: the name, route, certificate chain and NCT health response
  are verified. Each operator workstation must still trust the approved public NCT web
  authority before normal browser use; bypassing a browser warning is not an accepted
  setup step. This is a trial-environment access improvement, not Range, mission,
  stable-`main` or multi-replica acceptance.
- Installer completion: the guided HTTPS setup now accepts an optional operator DNS
  name and generates one certificate that approves both the stable server IP and that
  name. The original IP-only workflow remains supported, and certificate generation
  remains separate from container deployment.

### Bounded Arkime Sessions API connector — 2026-10-20

- Planned approach: progress from manual Arkime evidence intake to direct API
  collection, then continue toward passive connection summaries and correlation.
- Revised approach: the first direct connector is an intentionally bounded Tier E
  Sessions API window collector. It uses one deployment-configured read-only Digest
  account over verified HTTPS, freezes scope and query authority before contact,
  requests no more than 1,000 ordered sessions and 10 MiB, retains the exact returned
  entity, and reuses the reviewed manual whole-file validator and atomic receipt path.
  It does not page silently. Missing or larger result counts are retained as Unknown
  or Partial and stop that definition for explicit review. One restart-aware worker
  runs one window at a time; interruptions never resume automatically and a retry
  preserves the original window and its scheduling purpose. The connector freezes its
  parser and request contract with each attempt, enforces a whole-request deadline and
  validates the actual returned row ceiling independently from the byte ceiling. Profile
  definitions are immutable and paged in this slice;
  changing one means creating a replacement and pausing the earlier definition.
- Reason and expected impact: unbounded paging, automatic catch-up after downtime,
  mutable queued queries, or treating a capped response as complete could lose or
  misstate evidence. The bounded slice makes network contact and completeness visible,
  preserves exact provenance and keeps repeated or overlapping responses as separate
  observations while still removing routine manual export work.
- Remaining boundary: Tier A summaries, PCAP retrieval, current-state or Last Seen
  claims, Timeline/Hunt/Reach/Map correlation, and compatibility with the live Range
  Arkime endpoint remain separate gates. The foundation implementation and isolated
  browser validation do not make this Range-ready, mission-ready, or available on
  `main`.

### Field-correction and first-class VLAN program — 2026-10-19

- [~] A staged correction program is proceeding from the post-2026-10-14 operator
  reports.
- [x] First evidence gate completed: traceroute compares only canonical ordered hop
  identity, keeps absent or incomplete requested paths Not assessed, omits path rows
  when neither source collected traceroute, and applies the reviewed interactive host
  limit to those rows. Detailed and network-wide views carry the same unassessed-path
  count, affected addresses, evidence links, and warning language. Recognized services
  on nonstandard ports retain that status across duplicate capability rows without
  guessing unknown ports. Proposed route/policy results now become unusable after any
  input change until reassessed, retain the exact tested inputs and source receipts,
  and remain readable with the Operator Guide open. Focused Docker regression:
  237 passed; final full Docker suite: 1,664 passed, 17 skipped; executable
  Reach and Network Changes browser-handler regressions passed. The rebuilt browser
  preview had no console warnings or errors. Independent gate:
  CLEAR — DOCUMENTED DEVIATION; novice-operator gate: CLEAR.
- [x] Shared presentation correction complete. Explicit shared page, contained and static table
  modes now replace the broad page-specific sticky-header rules, Map detail tables gain
  the same contained contract at render time, and Live Discoveries uses the active
  theme. The responsive contained-table boundary was widened after browser review
  found that a tablet-width page could overflow when the Operator Guide was closed.
  Focused Docker interface regression: 67 passed; complete Docker suite: 1,664
  passed, 17 skipped; six executable browser-handler regressions passed. The isolated
  browser matrix covered table-bearing workspaces, Graphite and Halloween palettes,
  tablet and full widths, and the Operator Guide open and closed; no page-level
  horizontal overflow or browser console warnings/errors remained. Populated dynamic
  table handlers are covered by the executable regressions while the isolated browser
  preview intentionally used empty temporary evidence storage. The first independent
  closeout halted because an assignment-history table with an extra CSS class had
  escaped the original audit pattern. The table now declares the shared static mode,
  and the regression tokenizes every wrapper's complete class list so additional
  classes cannot conceal an unclassified table. Exact-diff rerun: 67 focused passed
  and 1,664 passed, 17 skipped in the complete suite. Independent quality gate:
  CLEAR; novice-operator gate: CLEAR.
- [x] 2026-10-27 whole-tool page-flow presentation correction complete after direct
  operator review of Hunt / Network Evidence on the working Range. Long ordinary page
  tables and evidence lists must grow with their contents and use the document scrollbar
  for vertical navigation; narrow tables may retain horizontal overflow so columns are
  not hidden. The resizable Operator Guide, dialogs, Map overlays, bounded selectors and
  the explicitly height-matched Active Scan Live Discoveries panel remain purpose-built
  contained surfaces. Hunt port and service values stay aligned without a boxed inner
  grid, and purple styling alone identifies a nonstandard port without a diamond glyph.
  Horizontally scrollable ordinary tables keep their headings in normal document flow;
  they must not apply a page-header offset that can place headings beneath the first
  data row, including when the Guide is open or the viewport is narrow.
  Apply the shared vertical page-flow rule to existing and future ordinary NCT tables,
  update operator wording, and recheck default/alternate themes, Guide open/closed,
  desktop/narrow layouts, page scrolling, and console output before completion. The
  shared table contract now keeps horizontally contained headings above their rows,
  ordinary evidence lists use the page scrollbar, Hunt keeps aligned unboxed values,
  and nonstandard ports use theme color without a redundant glyph. Browser review
  covered the corrected table and page flow; the complete Docker suite passed 2,137
  tests with 21 skipped.
- [x] 2026-10-27 Mission Environment navigation and repeated-role correction complete
  from direct operator review. Mission Environment becomes a top-level expandable
  workspace with its own compass symbol and focused Network Scope, Global No-Strike,
  Available Tools and Access, Networks/Devices/Visibility, and Special Device Roles
  tasks. Coverage declarations remain part of Available Tools and Access rather than a
  duplicate navigation destination. The account menu and old Network Scope page no
  longer duplicate this work; old bookmarks redirect to the inline scope manager.
  Repeated Special Device Role entry must retain the selected scope and role after a
  successful save, explain duplicate declarations, and provide an explicit retained-
  evidence refresh with visible counts. Possible same-scope evidence matches remain
  recognition leads with source links, not recommendations, live validation, automatic
  assignments, or authorization.
  Nmap availability/version and the built-in Device Configuration capability/version
  are read from the running container while administrator access-path notes remain
  editable. The Tools workspace owns its coverage declarations, and repeated bottom-of-
  page How NCT Works links are removed in favor of the dedicated Help destination.
  Browser review confirmed the focused navigation, runtime-populated tools, corrected
  declaration heading order, and removal of duplicate Help links. Novice review also
  corrected the Tools wording so it points to the automatic summary in the separate
  Networks, Devices and Visibility task rather than describing it as above the table.
- [x] 2026-10-27 Scan History label correction complete. Exact CIDR remains the stable
  grouping identity so retained scans stay together, but the newest retained Saved
  Network designation becomes the primary group label whenever any scan in that group
  has one. The CIDR remains visible as supporting context. Manual, legacy, and older
  scans without a retained Saved Network snapshot fall back to their honest CIDR or
  recorded target rather than receiving an inferred name. The disposable history index
  now rebuilds from retained manifests without rewriting existing evidence; focused
  history and saved-network regression tests passed. The first independent review halted
  this item because an existing installation could retain the prior derived triggers,
  out-of-order inserts could preserve an older Saved Network name, and deletion could
  mix the preferred label source with the newest scan metadata. Index version 6 now
  replaces every derived trigger, rebuilds the disposable rows from retained manifests,
  selects the newest retained Saved Network designation independently from the newest
  scan, and recomputes both values after deletion. Upgrade, arbitrary insertion-order,
  named-record deletion and newest-record deletion regressions were added before the
  quality gate was rerun.
  Independent re-review returned **CLEAR** on `6626b17`; the combined pass is
  development-ready on `foundation/evidence-engine-v2`, with Range acceptance and
  promotion to `main` remaining separate gates.
- [x] 2026-10-27 Active Scan unfinished-work self-check wording correction complete.
  The existing in-tool read-only check must have an explicit Run self-check button,
  visible running state, and plain result that says when no terminal command is needed.
  Show the stopped-container host recovery command only when the saved plan actually
  requires it. Do not let the live NCT container stop or replace itself, skip the verified
  cold backup, or turn a diagnosis click into a repair or network-contact authorization.
  The manual check retains the expanded result after completion, and isolated browser
  review confirmed the clear outcome remains visible with no terminal command shown.
  Focused self-check and recovery regressions passed 118 tests.
- [x] Add an Updates workspace to the hamburger for air-gapped NCT packages.
  **Range package completed locally 2026-10-27:** sealed a new single-transfer full package
  containing exact application/independent-console/HTTPS images, trusted host setup,
  internal checksums and operator instructions. Qualified the full terminal upgrade
  from the exact Phase 5 R1 schema-7 release with retained data before sealing it;
  Included explicit offline host prerequisites and a root-CA verified console setup.
  Existing packages, production evidence and Range installations remain unchanged.
  **Qualification deviation started 2026-10-27:** the real retained Phase 5 source
  passed first startup but failed the subsequent restart: two corrected Scan History
  triggers had changed while the saved contract still said version 7. Package held.
  Implement explicit version 8 ownership, immutable prior receipts, exact source/target
  trigger validation and atomic trigger replacement; rehearse the entire retained
  upgrade again before sealing. No fingerprint bypass, in-place reseal or reset.
  **Started 2026-10-27; implementation and isolated acceptance completed:** independent
  on-demand console, bounded package intake and trusted host broker. Real Docker
  acceptance passed intake, authenticated HTTP upload, exact replacement, fresh-account
  verification, explicit rollback, automatic failed-release restore and reviewed work
  repair preserving a waiting scan. Final restart activates normal background services:
  a queued local analysis completed and passive/storage workers became available;
  ordinary recovery gates remained intact after repair. HTTPS one-time installation,
  independent host-service restart and one-use host recovery also passed; only the
  fixture's systemctl call was substituted. Full Docker regression: 2,181 passed,
  21 skipped, one dependency deprecation warning. Independent quality gate:
  **CLEAR — DOCUMENTED DEVIATION**, reviewed staged tree
  `c2e47f207c7c165703d344311a39ba68e278d14a`. Development-ready on foundation only;
  real systemd boot, Range deployment and the Kubernetes controller remain separate gates.
  Novice browser review cleared Graphite/Sage themes, narrow layout, table headings,
  normal Guide typography and page scrolling. No Range rollout is included.
  In a self-contained deployment, every signed-in operator may be granted the complete
  Upload, Validate, Apply and Rollback workflow; every action still records the operator.
  The GUI must also support a later deployment policy that limits these controls without
  changing the package or recovery contract. The workspace must accept packages in a
  bounded private staging area, validate package structure, build identity, checksums,
  compatibility, available space and rollback prerequisites before an Apply action is
  available. Upload and validation do not replace the application. A narrowly limited host
  update helper performs the reviewed cold backup,
  container replacement, health/sign-in/evidence checks and durable rollback record; the
  NCT web container never receives unrestricted Docker or host access. Preserve progress
  across the expected disconnect/restart, show the exact running build afterward, and
  define the equivalent Kubernetes Job/controller contract before implementation is
  considered complete. This is a formal architecture, security and recovery gate, not a
  request to expose the existing host scripts directly through the web process.
  Provide the workflow through an on-demand NCT Recovery Console container on an
  independent management port. Keep the console stopped during normal operation; start
  it only for a planned update, a detected failed/restarting application, or an explicit
  host recovery launch. Before a planned stop, NCT must prove the console GUI is ready,
  issue a short-lived handoff session, and move the operator to the temporary management
  page. After the exact running build, health, sign-in and retained-evidence check pass,
  record the result and stop the console. A minimal launcher/health trigger may remain
  available, but it must not expose the recovery GUI or Docker control while idle.
  In the self-contained deployment, signed-in
  operators have full GUI control over the approved diagnose, backup verification,
  unfinished-work repair, update, rollback, start, stop, restart, build verification and
  diagnostic-export actions. The console executes versioned allowlisted recovery
  workflows and records the operator, inputs, plan digest, result and retained receipt;
  it does not provide an arbitrary browser shell. It keeps its own durable state separate
  from NCT evidence, refuses ambiguous containers or shared data, prevents concurrent
  recovery actions, survives the expected NCT outage, and leaves the original terminal
  scripts as the fallback if the console is unavailable. The Kubernetes form uses a
  least-privilege service account and bounded Jobs against the single-writer workload.
- [x] Post-presentation operator correction gate complete after commit `dd632df`.
  Hunt now keeps eight cells under eight headings, groups host-level CVE summaries only
  by canonical `host_key`, preserves separate unkeyed rows and distinct same-port
  fingerprints, and repeats each transport beside its service/product/version so
  wrapping cannot imply a false pairing. Reach now reads in operator order from traffic
  and path through evidence and limits to the supported outcome, and plainly separates
  Unknown from Not assessed. Device History separately shows the immutable
  collection-plan scope suggestion and the analyst-confirmed Network Scope; copying a
  prior collection may prefill a new suggestion but does not silently confirm it.
  Hostname collection now gives an ordered authorized workflow, enumerates all readable
  Windows IPv4 DHCP scopes and forward DNS zones, reports partial and zero-row results,
  and refuses false success when modern or legacy collectors fail. The dedicated Guide
  topic is reachable from both the Windows collector heading and Copy control. Existing
  saved-analysis guidance was revalidated: preparing a saved scan reads its retained
  XML locally, Scan History remains metadata-first, and no refresh or selection starts
  network contact or silently queues preparation. Focused Docker regression: 272
  passed, 2 skipped; Hunt and Device History executable browser-handler regressions
  passed. The first complete-suite run had one background job miss its three-second
  test deadline under load; that exact test passed immediately in isolation and the
  clean complete rerun passed 1,664 tests with 17 skipped. The rebuilt isolated
  browser preview confirmed the dedicated hostname guidance from both controls with no
  console warnings or errors. Independent quality gate: CLEAR; novice-operator
  gate: CLEAR. No evidence model or network-contact boundary was changed.
- Planned approach: add VLAN presentation primarily as a Map overlay after the
  current ingestion pipeline work.
- Revised approach: make VLAN observations a scoped, provenance-backed evidence
  capability across Device Analysis, Current Network, Hunt, Reach, Map, Changes Over
  Time, retained source/history views, exports, and the Operator Guide. Audit and,
  where required, version the bounded read-only vendor collection command sets before
  expanding projections. Existing retained collections may be reprocessed locally
  only when their exact saved content and command coverage support the new contract;
  otherwise they remain visibly Not collected, Unsupported, or Unknown.
- Reason and expected impact: operator review showed that VLAN context is needed
  while interpreting inventory, investigations, path assessment, and change, not only
  while drawing topology. Cisco, Juniper, Linux/UniFi switching evidence already
  provides a partial source foundation, but no shared scoped VLAN observation model
  currently supplies every view. VLAN identity therefore remains local to the exact
  Network Scope, device/bridge observation, collection, and VLAN ID until a later
  reviewed physical-device and Layer-2 segment reconciliation capability exists.
- Evidence limits: configuration proves what a retained source reported; it does
  not prove that a VLAN, trunk, route, service, or device is live now. Matching VLAN
  numbers, names, subnets, or MAC addresses do not merge observations across devices.
  No new vendor command may be admitted without read-only behavior, bounded output,
  visible failure coverage, parser fixtures, and independent review.
- Independent start gate: CLEAR — DOCUMENTED DEVIATION. Material evidence,
  provenance, migration, collection-profile, and comparison changes remain subject to
  separate reviewer gates before downstream work continues.
- [~] Scoped VLAN evidence milestone started after commit `de80d16`. First establish
  one provenance-backed observation contract from exact retained device configuration
  lines, with explicit Network Scope, device/bridge context, VLAN ID, optional name,
  interface membership and source receipt. Then project only supported fields into
  Device Analysis, Current Network, Hunt, Reach, Map, Changes Over Time, retained
  history/source views, exports, and the Operator Guide. Existing evidence that lacks
  required collection coverage remains visibly Not collected, Unsupported, or Unknown;
  no view may infer live state, physical-device identity, cross-device Layer-2 segment
  identity, or equivalence from a matching VLAN number or name.
- [x] Schema version 6 safety gate completed. Independent review halted the first
  draft because it could accept mixed version-5/version-6 lineage and could not safely
  distinguish expected VLAN tables from unrelated changes after interruption. The
  revised guard now authenticates an exact completed version-5 contract, plan digest,
  five-row ledger and fingerprint; accepts only the exact reviewed version-6 VLAN schema
  after a failed or hard-interrupted attempt; rejects premature completed rows and all
  unrelated schema drift; and proves that a version-5 image rejects completed version-6
  data before workers start. A second independent review halted downstream projection
  work until four additional boundaries were explicit. Version 6 now includes a
  separate durable VLAN-admission request for every newly confirmed device-scope
  assignment, so interface normalization and VLAN extraction cannot overwrite each
  other's job identity. Immutable assessments retain older extractor versions while
  selecting only the current supported extractor and collection contract. Linux PVID
  and generic declared-membership evidence retain their source meaning instead of being
  relabeled as access, native, tagged, or untagged. Interrupted ledger rows now require
  the exact valid started or failed shape, including their fingerprint, completion, and
  error fields. A fully initialized version-5 device and intake schema is covered by an
  exact version-6 upgrade test. VLAN admission now accepts only a real pipeline job that
  exactly matches the frozen assignment, scope, source, hash, run, extractor, family,
  payload, parameters, and job definition; superseded assignments are rejected and a
  retained non-null job binding is immutable. The immutable request also freezes the
  exact completed reusable-analysis result, full reviewed assignment/authority contract,
  collection contract, and source coverage. Admission re-derives those records under one
  immediate write lock, rejecting newer summaries, archived scopes, changed authority,
  or scope-correction races. The first complete-suite run exposed ten stale upgrade
  fixture/shared-connection checks; all ten causes were corrected. Final focused Docker
  regression passed 138 tests. The complete Docker suite passed 1,690 tests with
  17 expected skips and the existing dependency warning. Independent quality gate:
  CLEAR — DOCUMENTED DEVIATION after verifying the exact retained contract,
  concurrency fence, fail-closed admission, migration boundary, and source vocabulary.
- Documented migration-boundary deviation: version 6 supports a fresh installation
  and an exact version-5-to-version-6 upgrade. Saved versions 1 through 4 must first be
  upgraded and sealed by the reviewed version-5 package. This staged boundary replaces
  the first draft's direct older-version-to-version-6 shortcut, which would have created
  a false version-5 ledger entry before the version-5 schema had actually been applied.
  The existing read-only version-4 audit remains available to qualify the staged first
  upgrade; version 6 will fail closed rather than synthesize skipped migration history.
  This gate is now clear. Downstream VLAN extraction, worker execution, receipt
  publication, and cross-view projections are the next implementation work; none is
  implied complete by this schema and admission checkpoint.
- [x] Scoped VLAN extraction and publication completed after commit `d0d4954`.
  This bounded slice consumes only the exact retained device configuration already
  named by the reviewed VLAN admission contract. It adds no command, subprocess, or
  network contact. Supported syntax will produce immutable source-line receipts under
  the exact device assignment and Network Scope; unsupported syntax, missing command
  coverage, decoding loss, and safety limits remain explicit and cannot be interpreted
  as proof that a VLAN is absent. Admission and lease acquisition are earlier durable,
  fenced steps. Final assignment, authority, source and lease checks then commit the
  assessment, receipts, lease release, and terminal output together or publish nothing.
  Cross-view presentation, comparison, historical adoption, and collection-profile
  expansion remain separate reviewed gates. Independent architecture start gate:
  CLEAR.
  - The retained-source worker now recognizes bounded Cisco configuration and `show vlan`
    evidence, Juniper set syntax, and Linux `bridge vlan show` output, including common
    wrapped Cisco port rows and indented Linux VLAN ranges. It publishes immutable,
    source-line receipts only after rechecking the exact assignment, authority, source,
    scope, and worker lease.
  - Coverage distinguishes supported, partial, unsupported, and unknown. Empty or
    incomplete evidence never means no VLAN exists, and every status carries explicit
    retained-evidence, no-live-state, no-absence, and no-device-identity limits.
  - The first independent completion review halted for a blocking-safe source-open race,
    incomplete wrapped-row handling, a multibyte related-line bound, and overstated
    atomicity wording. The worker now opens the exact file relative to a verified parent
    directory with no-follow and nonblocking safeguards, rechecks file and directory
    identity, and has named-pipe and parent-replacement regressions. The parser and this
    roadmap wording were corrected. Final independent quality gate: CLEAR. Novice
    wording gate: CLEAR.
  - Verification: 45 focused tests passed, 211 device/pipeline/schema tests passed,
    and the complete required Linux suite passed with 1710 passed, 17 skipped. The
    only warning is the existing Starlette test-client deprecation. This capability is
    committed for the foundation branch only; it is not on `main` and does not yet make
    VLAN evidence visible throughout the operator views.
- [~] Scoped VLAN cross-view presentation started after commit `d07ed1a`. This slice
  will build one bounded read-only projection from the current exact scoped VLAN
  assessment, then carry its retained-source state, Network Scope, device/bridge and
  receipt links through Device Analysis, Current Network, Hunt, Reach, Map, Changes Over
  Time, retained history/source views, exports, and the Operator Guide. Missing or older
  unsupported evidence remains visibly unknown; a matching number or name cannot merge
  VLANs across devices or scopes. No collection command, live-state claim, automatic
  historical adoption, or Layer-2 identity inference is authorized by this slice.
  Independent architecture start gate: CLEAR — DOCUMENTED DEVIATION. Projection
  begins from every current device-scope assignment, including those without a current
  assessment, so missing, obsolete, unsupported, or unprocessed VLAN evidence remains
  visible as Unknown. Context may attach only to its exact configuration-source record;
  matching IP addresses cannot bind it to an Nmap host. Existing heuristic switching
  fields stay separate. Current-only evidence may appear as context in Changes Over Time,
  but VLAN added/removed/changed claims require a later reviewed comparable-coverage and
  device-continuity contract. This slice must use deterministic bounded paging and a
  source revision, invalidate affected view caches, and preserve all evidence limits.
  - [x] 2026-10-19 — scoped VLAN context is available across the analyst workflow.
    One read-only, revisioned projection now enumerates every current device-scope
    assignment, including Unknown records with no usable current assessment. It accepts
    only the current assignment, active scope, exact current collection authority,
    extractor and collection contract, and retains the scope, collection, reporting
    device, bridge, interface, VLAN, source hash, receipt and source-line provenance.
    Equal VLAN IDs remain separate across scopes, collections, devices and bridges;
    declarations and memberships for the same VLAN inside one exact device/bridge context
    are summarized together without discarding their individual receipts. Device Analysis
    links to the existing bounded receipt pages for full source-line detail. Device
    Collections, Current Network, Hunt, Reach, Map
    and Changes Over Time show bounded context with scope/state/search filters, deterministic
    paging, a visible source revision, manual refresh, retained-source links, and standalone
    revision-bound JSON and CSV exports. The Operator Guide and How NCT Works explain the
    retained-evidence meaning and the no-live, no-absence, no-cross-device and no-identity
    limits. A reusable device profile continues to remember a preferred scope only as the
    next collection's visible suggestion; completed evidence keeps the analyst-confirmed
    scope for that exact collection.
    Documented presentation deviation: rather than injecting VLAN records into each
    page's older cached model and native export, every affected page reads the same direct
    projection panel. This bypasses stale page caches and keeps the new standalone exports
    tied to one VLAN revision. Existing Analyze, Hunt, Reach and Map exports remain unchanged
    because those models do not yet contain VLAN conclusions; no mixed-revision combined
    export is produced. Changes Over Time labels this as current context only, and no VLAN
    change detection, Reach outcome, routing conclusion, CVE/capability, physical identity,
    topology segment or Map link is created. Browser validation used isolated retained
    Cisco evidence at 1265 px with the Operator Guide open: headings stayed above and aligned
    with cells, the 940 px table used an internal 525 px viewport, VLAN 110 and 120 retained
    their names and source links, every requested page showed the correct limitation, and an
    archived scope remained visible as Unknown instead of implying disappearance.
    Independent-review correction: the first completion candidate was halted because its
    state filter could be overwritten by an assessment state, it expanded receipts before
    paging, exports checked size after expansion, and separate queries were not held in one
    SQLite snapshot. The corrected projection keeps the requested filter separate, begins one
    read transaction before candidate selection, builds its revision from bounded assignment
    and assessment metadata, filters and pages assignments before loading detail, caps each
    visible assignment at 200 VLAN summaries, and sends full source lines through the existing
    100-row receipt endpoint. Export preflight rejects more than 20,000 receipt rows or a
    conservative 10 MiB byte estimate before expansion, including multibyte UTF-8 evidence;
    JSON and CSV encoding also enforce the
    10 MiB limit incrementally. Regression coverage now includes mixed evidence states,
    revision-bound filtered export, the 20,000-receipt ceiling, aggregate assignment limits,
    multibyte oversized-export rejection before expansion, later receipt insertion changing
    the source revision, and a concurrent scope archive proving one coherent first page followed
    by a stale-revision `409` on the next request. Final Linux/Docker validation: focused
    VLAN/UI suite `123 passed`; broader device/evidence/route/UI suite `213 passed`; full suite
    `1721 passed, 17 skipped`. The only warning is the existing Starlette test-client
    deprecation warning; no new warning or failure was introduced. Novice operator re-review:
    CLEAR after Unknown/Unsupported, retained-not-live, Saved Network scope-context and
    bounded-detail wording corrections. Independent architecture completion gate:
    CLEAR — DOCUMENTED DEVIATION. The intentional deviation remains the shared direct
    projection panel and standalone revision-bound exports instead of modifying each older
    page model and its native export.

### Kubernetes Range trial preparation — 2026-10-19

- [x] Prepare a non-destructive, single-replica Kubernetes trial path for the Range.
  The first step must inventory the selected cluster context, namespace, storage classes,
  ingress support, Metrics API, and any existing NCT resources without creating, changing,
  deleting, or reading Secrets. The operator guide must make the choice between a fresh
  side-by-side Kubernetes trial, an existing supported Kubernetes upgrade, recovery, and
  an unsupported/blocked path before any mutation. A standalone Docker installation is
  not to be treated as an in-place Kubernetes upgrade; the safe trial uses a new namespace
  and new persistent claim while preserving the current installation until acceptance.
  Exact image registry/digest, namespace, storage class, requested capacity, HTTPS gateway,
  and target-cluster qualification evidence remain required before application.
  Completed with a fail-closed read-only inventory script, a novice-oriented start page,
  and the `NCT-Kubernetes-Range-Discovery-20261019-r1.zip` administrator handoff package.
  The inventory pins the selected context, bounds each request, does not read Secrets,
  and detects existing workloads, nondefault configuration records, claims, and retained
  volumes even when the namespace is absent. The fresh, existing-upgrade, recovery, and
  blocked paths are explained without treating the current Docker installation as a
  Kubernetes upgrade. Focused Docker validation passed 39 tests. The independent reviewer
  and novice operator both returned `CLEAR`. This completes discovery preparation only;
  no Range cluster resource was changed, and exact-cluster storage, registry, HTTPS,
  backup/restore, replacement, node-loss, upgrade, and rollback evidence remain required
  before Range-ready status. The complete Docker regression suite also passed
  1,733 tests with 17 skipped checks after this package work.

### Range transfer candidate — 2026-10-19

- [x] Prepare one complete air-gapped Docker package from the latest reviewed
  foundation branch for the next Range test. The package must use a new immutable
  image and build identity, carry its own file and image checksums, keep the existing
  host-folder data and rollback safeguards, and clearly identify itself as a transfer
  candidate pending Range installation and acceptance. This work started after the
  Kubernetes discovery kit and full 1,733-test Docker regression suite passed.
  The first `phase4-r1` draft was withdrawn at the independent quality gate: its
  packaged script reference pointed to development-only files that were not delivered,
  and its outer checksum path did not fail closed when the companion checksum was
  absent. `phase4-r2` replaces that draft with the self-contained Range script guide
  and requires the matching adjacent ZIP checksum before extraction.
  Completed as `NCT-Air-Gapped-Range-Deployment-0.16.0-20261019-phase4-r2.zip`
  with adjacent checksum. The extracted 23-file manifest and nested offline-image
  checksum passed on Linux; the outer ZIP checksum is
  `6be272983dfe7385333b5e9ea2078706ccced87305cb9e23ac94a5a77641cd26`.
  The exact archive loaded into an empty Docker engine and preserved the NCT and
  Caddy identities, application version, build, commit, required tools, raw-network
  capability, healthy startup, and healthy restart. Disposable health, five main
  pages, System Health rendering, and browser-console checks passed. A missing
  checksum was separately proven to stop before extraction, while the supplied
  checksum passed. The independent reviewer and novice operator both returned
  `CLEAR`. This is a locally verified transfer candidate; Range installation,
  HTTPS, sign-in, retained-data, offline-reference, device-field, and analyst
  workflow acceptance remain pending. It is not Range-accepted, mission-ready, or
  available on `main`.

- [x] 2026-10-20 — correct the retained version-5 Range upgrade gate. The
  `phase4-r2` package was transferred, its outer and internal manifests passed, and
  its replacement image loaded. The stopped-database read-only preflight then rejected
  the healthy retained `phase3-r3` database because the packaged gate admitted only
  the earlier version-4 lineage. The upgrade stopped before backup or migration and
  restored the original `phase3-r3` container; the retained database reports schema
  version 5 with all five expected completed migrations. This is a release-path
  compatibility defect, not evidence corruption. Correct the gate to admit only the
  exact reviewed version-4 sources or the exact `phase3-r3` version-5 source, preserving
  integrity, foreign-key, plan-digest, fingerprint, build-origin and complete-ledger
  checks. Add direct rejection tests for altered version-5 state, rebuild under a new
  immutable package identity, and repeat independent and Range validation. `phase4-r2`
  remains rejected for retained-data upgrade and is not Range-accepted.
  - [x] The source gate now accepts only the exact reviewed version-4 lineages or
    `0.16.0-range-test-20261013-phase3-r3` at commit
    `f6ba1ad4a754b904511e3d726110d6fc35b9f237` as a version-5 source. Version 5 must
    match its exact plan digest, live and recorded fingerprint, five completed ledger
    rows, final migration origin, retained running build, integrity check and foreign-key
    check; every other version-5 source fails closed. Version-4 late-maintenance handling
    remains unchanged. The primary operator guide now explains the exact accepted source
    and requires a corrected full ZIP and adjacent checksum in a new staging directory
    after a safely restored preflight stop; it forbids database, manifest, checksum and
    single-script edits. Focused Linux/Docker validation passed 95 tests and the
    complete suite passed 1,739 tests with 17 skipped. Novice review: CLEAR.
    Independent quality gate: CLEAR — DOCUMENTED DEVIATION. The source correction
    is complete on the foundation branch; corrected immutable package sealing and live
    Range retained-data acceptance remain in progress.
  - [x] The corrected immutable transfer package is sealed as
    `NCT-Air-Gapped-Range-Deployment-0.16.0-20261019-phase4-r5.zip` at 97,499,852
    bytes with outer SHA-256
    `fcfdbd179fb81c11b6b7aeea482927c1ea3a3ff6f3880e674c17947b0357502f` and a
    required adjacent checksum. `phase4-r3` was withdrawn before transfer because its
    packaged script reference was the repository developer guide and named files that
    were not delivered. `phase4-r4` was withdrawn locally because its receipt called an
    archive configuration digest an archive-loaded image ID. `phase4-r5` contains the
    exact package-specific script guide, distinguishes Docker image IDs from archive
    configuration digests, and retains no missing Kubernetes or development-only
    references. A fresh extraction has one safe root, 24 unique entries, 23
    manifest-bound files, LF-only checksum records, and a 98,220,544-byte image
    archive with SHA-256
    `d8b8e7d2bee57ecc8b8827b31e82d6df2717a1f6d8fd8868c58699ffde6e069a`.
    All checksums, 15 shell helpers and both Python helpers passed from the fresh
    extraction. The exact archive reloaded as build
    `0.16.0-range-test-20261019-phase4-r5` from commit
    `b908834cb60327a640e9987fddff036c4df9fb75`. Its read-only preflight accepted a
    fresh database created by the exact `phase3-r3` image; an isolated copy then
    upgraded to schema version 6 with all six migrations complete, SQLite integrity
    `ok`, no foreign-key errors, healthy startup, and successful Analyze, Hunt, Reach,
    Map and System Health responses. Novice package gate: CLEAR. Independent exact
    package gate: CLEAR — DOCUMENTED DEVIATION. This is a locally verified transfer
    candidate. Installation, HTTPS, sign-in, retained-data, account, offline-reference,
    device-field and operator-workflow checks on the work Range remain pending; it is
    not yet Range-accepted, mission-ready or available on `main`.
  - [x] Live retained-data upgrade completed on the work Range. The uploaded
    `phase4-r5` ZIP matched the sealed outer SHA-256 exactly, and its complete
    23-file manifest and nested image checksum passed in a fresh staging directory.
    The adjacent sidecar checksum was not transferred; for this installation only,
    the operator compared the uploaded ZIP directly with the exact sealed digest
    recorded above before extraction. This preserved the checksum guarantee but is
    a documented operator-path deviation; future transfers still require the adjacent
    sidecar and must not edit package checksums or scripts. The guarded legacy upgrade
    accepted the exact `phase3-r3` version-5 source, preserved both analyst accounts,
    created `/var/lib/nct/deployment/backups/nct-data-20261020T023003Z.tar.gz`, and
    retained stopped rollback container
    `nct-upgrade-rollback-20261020T023003Z`. Receipt
    `/var/lib/nct/deployment/upgrade-20261020T023003Z.receipt` records completion at
    `2026-10-20T02:32:35Z`. The live container now reports build
    `0.16.0-range-test-20261019-phase4-r5` and commit
    `b908834cb60327a640e9987fddff036c4df9fb75` from the unchanged bind-mounted
    `/var/lib/nct/data`. The database is schema version 6 with all six migrations
    complete, integrity `ok`, and no foreign-key errors. Pre/post inventory showed no
    changes to existing evidence-table counts; the only table-count changes were the
    three new empty scoped-VLAN tables and the migration ledger advancing from five to
    six rows. The backup-created restore-file inventory changed as expected, while the
    retained non-database files and Artifact Registry inventory remained unchanged.
    HTTPS health passed at `10.101.35.15:8445`; root, Scans, Analyze, Hunt, System
    Health and Map all enforced sign-in, and their redirects returned the NCT sign-in
    page successfully. This closes the retained-data upgrade gate, with the backup and
    rollback materials preserved. Rollback was not exercised in this run; it requires
    restoring the matching pre-upgrade data before starting the retained old container.
    Authenticated analyst workflow, offline-reference and device-field acceptance remain
    separate hands-on checks, so this is not yet Range-accepted, mission-ready or
    available on `main`.

### Independent quality gate — 2026-09-27

- Reviewer operating rules are preserved in [docs/NCT_PROJECT_OPERATING_RULES.md](docs/NCT_PROJECT_OPERATING_RULES.md).
- [x] Independent review of foundation commit `dbadae3` and corrective changes completed. Green tests alone
  are not acceptance; review includes evidence semantics, missing references,
  migration checkpoints, storage accounting, and compatibility with stable main.
- QUALITY GATE: CLEAR — DOCUMENTED DEVIATION — corrected manual device-upload manifests use
  `source_filename` / `artifact_sha256`, but storage inspection did not validate
  these references. Missing or changed upload content now blocks verification.
  Missing directories, unsafe paths, timed-out scans and upload attribution are also
  corrected. Independent reproduction passed; full Docker suite: 530 passed.
- Docker access restored after the user enabled permission requests. Focused Linux
  regression testing and independent re-review passed.
- [x] Fixes completed for upload provenance, observation-backed missing references,
  path containment, timed-out scans, and signed-in Nmap upload attribution.
- Accepted deviation: resumed backfills skip copying and duplicate observations,
  but still hash content for integrity verification. Large-dataset performance has
  not been measured. Historical deletion has no observation tombstones: unresolved
  retained sources conservatively block reclaim estimates even if deletion was
  intentional. No evidence deletion or compaction execution is enabled.
- Recovery limitation: if an observation row itself was lost, backfill recreates a
  deterministic replacement ID. A legacy manifest's old ID is not rewritten; current
  evidence downloads use retained file paths. Existing observation IDs are preserved.
- [x] Storage category presentation completed: database size and evidence-folder
  usage exposed from the existing read-only inventory. Reviewer CLEAR; 57 focused
  route/storage tests passed. Browser dry run, backfill, repeated backfill and report
  persistence after preview restart verified; no browser console warnings/errors.
- Preview acceptance checklist: [docs/STORAGE_PREVIEW_CHECKLIST.md](docs/STORAGE_PREVIEW_CHECKLIST.md).
- [x] User-requested Operator Guide implementation: backfill purpose/process on hover
  or focus, dry-run comparison, and free corner resizing across the shared shell.
  Size persists across pages and refreshes, with viewport limits, Reset size, keyboard
  resizing, and existing top/bottom docking. Guide tab stays at the pane's vertical
  midpoint. Fixed Expand/Compact and standalone tooltip superseded by user direction.
  Reviewer cleared resize logic, including pointer ownership and capture-loss handling;
  66 focused tests passed. Browser verified keyboard resizing, cross-page persistence,
  top/bottom docking, centered tab, and narrow-screen bounds. Automated native drag
  interaction could not be confirmed; direct user corner-drag acceptance remains pending.
- User acceptance: provide a disposable running preview with scenarios and expected
  results; development verification does not imply user, Range, or main acceptance.

### Phase 2 scan workflow closeout — 2026-10-12

- [x] Phase 2 Steps 3–6 acceptance completed. Existing profile, identity, scheduling,
  progress, timeout, split-protocol, retained-evidence and partial-result behavior is
  closed with one deterministic successful combined-run regression covering
  discovery, top-1,000 TCP, top-100 UDP, merge and terminal publication. The check also
  verifies retained profile/version/operator/target/schedule context and that a new
  phase cannot display the preceding phase's ETA.
- Planned approach: list FPING and traceroute as separate saved-profile classes,
  retain creator/callsign together as scan authority, and require the full live
  top-1,000 TCP plus top-100 UDP run for foundation completion.
- Implemented/revised approach: FPING discovery and traceroute remain immutable
  options within versioned TCP, UDP, TCP+UDP, ICS-oriented and custom profiles;
  canonical usernames remain the audit authority while the optional display callsign
  remains Phase 8 presentation work; deterministic combined execution is the
  foundation gate and the full live port-count run remains a Range acceptance test.
- Reason and impact: profile options preserve one exact versioned command context
  without creating misleading duplicate profile kinds, audit identity cannot depend on
  a mutable display alias, and a deterministic regression can validate failure-prone
  phase handoffs without making normal development contact a live network. No schema
  migration is required. The analyst capability is unchanged; Range acceptance still
  must prove the complete live workload in its authorized environment.
- Independent gate at start: CLEAR — DOCUMENTED DEVIATION. At that gate,
  completion remained open until the success-path regression, focused/full tests,
  visible guidance check and final independent review passed.
- Completion: the deterministic success path now proves discovery → top-1,000 TCP
  → top-100 UDP → merge → terminal publication, both protocol evidence files, the
  analysis-ready aggregate, exact non-partial protocol coverage, and retained profile,
  version, operator, target and schedule context. Every phase clears the prior phase's
  activity and ETA while retaining elapsed time and the complete-run timeout. Active
  Scan guidance distinguishes those timers. Evidence downloads use plain labels and
  correctly distinguish TCP-only, UDP-only, complete combined and partial combined
  runs. Docker focused gate: 94 passed, 1 Node-only skip; complete Docker suite:
  1,513 passed, 16 skipped; host Node rendering regression, isolated browser
  guidance/layout and console checks, and diff validation passed. Novice operator:
  CLEAR after two wording corrections. Independent quality gate: CLEAR —
  DOCUMENTED DEVIATION after correcting single-protocol artifact wording. This is
  foundation-only capability; it is not on `main`, is not Range-ready proof, and does
  not implement optional callsign display.

### Phase 2 historical analysis and comparison closeout — 2026-10-12

- [x] Phase 2 Step 7 started from commit `c908e80`. Opening a completed
  historical scan restores its retained analysis without contacting the network or
  silently substituting another scan, and makes the boundary between retained source
  analysis and current analyst presentation decisions clear to the operator.
- [x] Phase 2 Step 8 started in parallel because it consumes the same retained scan
  records. Two-scan comparison now covers hosts, ports, protocols, service/product
  fingerprints, versions, OS, MAC and identity, including source links, coverage
  limits, same-scope selection and plain-language interpretation. Completion requires
  focused and full tests, browser checks, novice-operator review, independent quality
  gate, and an exact commit reference here.
- These steps remain foundation-only while in progress. They do not change `main`,
  contact a live network, or establish Range readiness.
- Start-gate review halted the first implementation because opening and comparison
  could still parse or publish during a read, prepared groups were discovered through
  a newest-5,000-run window, current analyst decisions could be mistaken for immutable
  scanner facts, and omitted ports could be mislabeled as removed. The corrected path
  now requires already-completed versioned base-analysis results, verifies every exact
  group chunk and both retained copies, composes those child results deterministically
  with `nmap-group-composition:1`, and returns explicit saved-result provenance. Missing,
  stale, changed, incomplete, or unprepared evidence fails closed with a Prepare,
  Retry, or Backfill action instead of being recalculated by a GET request.
- Historical comparison uses exact-address source-reported attributes. Hostname, MAC,
  vendor and OS changes do not claim that the same physical device changed because
  DHCP and address reuse can produce the same pattern. Current analyst decisions remain
  a separate annotation layer, explicit protocol coverage is reported, and a missing
  individual port row remains Not assessed unless exact retained evidence proves a
  later state. Physical-device reconciliation and automatic historical conversion stay
  later roadmap work. Manual imported XML remains available through processed evidence;
  automated Scan History reopen and compare use the durable prepared-results path.
- Independent closeout review halted the first corrected build again because a saved
  database row could name another run inside its manifest, stale jobs could control the
  recovery message, live offset paging was not bound to one history selection, added and
  removed host ports bypassed the response limit, and the metadata selector still made
  per-run database queries. The closeout correction now binds every database row ID to
  its embedded manifest ID (including grouped chunks), derives recovery state only from
  the unique authoritative observation and current calculation contract, and stops host
  and port detail while the comparison is being built. Network-wide changes load five
  Network Scopes at a time under a selection revision; changed history rejects the next
  page and tells the operator to rebuild. The selector uses one joined indexed metadata
  query, then revalidates current computation identity without opening result payloads or
  evidence files. This bounded interactive contract does not remove evidence; an
  oversized comparison asks the analyst to narrow the Network Scope or choose smaller
  saved scans.
- A second closeout review accepted the source binding, stale-job isolation and
  construction-time comparison limits, then halted paging and scale completion because
  a caller could omit the selection revision after page one and the earlier benchmark
  measured mostly unprepared history below the declared ceiling. Later pages now require
  the exact 64-character selection revision and fail with rebuild guidance when it is
  missing or changed. The reviewed ceiling is now 5,000 retained runs and 5,000 prepared
  groups. A production-selector test builds 5,000 fully prepared, authority-bound groups,
  validates every current calculation identity, and materializes all metadata in 2.21
  seconds while enforcing a less-than-5-second request bound and a less-than-64
  MiB traced Python-allocation bound. History beyond that ceiling fails closed with an
  explicit limit message instead of creating an unbounded request.
- Completion: implementation commit `a6f4561` reopens only exact, verified,
  current-version prepared results; keeps current analyst annotations separate; and
  compares same-scope saved scan groups with coverage-aware host, port, protocol,
  service/product, version, OS, MAC, identity and traceroute explanations. Network-wide
  comparison loads five scopes at a time under one required history revision, and all
  interactive host/port detail and retained-history work has tested fail-closed bounds.
  Docker focused gate: 155 passed. Complete Docker suite: 1,537 passed, 16
  skipped. The exact committed image identified as `a6f4561` passed an isolated
  browser build/load check, the Network Changes empty-state workflow, updated contextual
  Guide wording, and a zero-warning/zero-error browser-console check. Novice operator:
  CLEAR after the paging and Guide corrections. Independent quality gate: CLEAR —
  DOCUMENTED DEVIATION after three halt-and-correct cycles. This checkpoint is
  committed and suitable for controlled Range testing after packaging; it remains on
  `foundation/evidence-engine-v2`, is not on `main`, and is not yet Range-validated or
  mission-ready.
- 2026-10-12 controlled Range transfer-package start: Freeze the completed Phase 2
  checkpoint for a manual air-gapped transfer. Build one immutable NCT image from exact
  source commit `99191b49b5bbc0e79e7d20dce1975d7073a6d2c6`, retain the Caddy image,
  include checksums and operator receipts, and require clean archive import, exact-image
  health/browser checks, deployment-script tests, novice review and an independent
  package gate before transfer. Packaging does not establish target-Range, mission or
  `main` readiness.
- 2026-10-13 controlled Range transfer-package completion: Deployment-safety commit
  `fe7cd83` adds fail-closed active-work checks for current database state and legacy
  manifests, complete cold-backup inventories, verified automatic and manual rollback,
  exact earlier-container/image/mount/port binding, custom-port preservation, and bounded
  health probes. This deliberately follows the immutable application image source commit
  `99191b49b5bbc0e79e7d20dce1975d7073a6d2c6`; the split identity is recorded in the
  package receipt because no application bytes were rebuilt. Range deployment and
  launcher validation passed 52 tests; all 14 source and packaged shell scripts
  passed syntax checks; the legacy password-wait blocking path and complete retained-data
  snapshot ran against isolated data. The offline archive loaded in an isolated empty
  engine and the archive-loaded image reported its expected health identity. Novice
  operator: CLEAR. Independent quality gate: CLEAR — DOCUMENTED DEVIATION. The
  final 22-file ZIP was extracted and reverified against its internal manifest; ZIP
  SHA-256 `ebda09dd743740e8d51733649f4f4e4ea88f4fd1c245b006156d9fda8c8c97b1` is supplied
  beside it. This is a verified transfer candidate on `foundation/evidence-engine-v2`,
  not target-Range accepted, mission-ready, or available on `main`; installation,
  sign-in, and any administrator-approved live Cisco collection remain target acceptance
  checks.
- 2026-10-13 Range candidate withdrawal and Host Inventory correction start: The
  hands-on preview exposed a retained-data-only failure after one normal combined TCP/UDP
  scan: the exact-source selector treated every registered companion artifact for the
  run as a competing `scan.xml`, then an uncacheable-snapshot context-shape mismatch
  turned that verification refusal into a raw HTTP 500/JSON parsing message. Withdraw
  ZIP SHA-256 `ebda09dd743740e8d51733649f4f4e4ea88f4fd1c245b006156d9fda8c8c97b1`;
  it must not be installed on the Range. Correct the selector to identify only the merged
  `scan.xml`, preserve one builder-context shape on every uncacheable path, return an
  explicit conflict when exact-source paging/LFA/export cannot establish a revision,
  validate against the operator's existing saved scan without new network contact, run
  the broader novice workflow sweep, rebuild the immutable image and package under a new
  identity, and repeat the complete transfer gate.
- 2026-10-13 retained combined-scan correction complete: The exact-source selector
  now uses the run's merged `scan.xml` as the authoritative current-network input while
  preserving TCP, UDP, discovery, packet-capture, console and target companion artifacts
  as evidence. Every unavailable snapshot retains one documented context shape, and
  exact-source Host Inventory paging, LFA and IP export now return an explicit conflict
  instead of a raw server/JSON error when a revision cannot be verified. Validation used
  an isolated copy of the operator's one saved combined scan and made no network contact:
  Host Inventory returned 16 hosts from 1 scan, LFA returned 5 outliers across 2 eligible
  groups, IP export returned 16 addresses, Hunt returned 16 hosts and 54 findings, Reach
  returned 16 hosts, Map returned 21 nodes, and Scan History retained 1 grouped run.
  Scan History now disables Analyze until the exact saved result has completed Prepare,
  Hunt remains readable at narrower widths with the Operator Guide open, and the affected
  guide topics explain their specific controls. Focused validation passed 111 tests, the
  Scan History browser-runtime regression passed, and the full suite passed 1,548 tests
  with 16 skipped. Browser console and novice-operator checks were clear. A replacement
  immutable image and transfer archive remain required before Range transfer; the
  withdrawn archive remains prohibited.
- 2026-10-13 replacement Range image and package gate: Immutable image
  `network-characterization-tool:0.16.0-range-test-20261013-phase2-r2` is bound to
  correction commit `aab6e6f603df18ba568808cdf26f18ad4384c9a2`. Its health endpoint reports
  version `0.16.0`, the expected build ID and that exact commit. The image passed the
  operator's isolated one-scan API checks, and offline archive SHA-256
  `029862f812ca5e09397026a49e418a33aa26521f0dad94cfd705ae321d65a8b5`
  loaded with `caddy:2-alpine` into a separate empty Docker engine; the archive-loaded
  NCT image then started and passed health and Analyze page checks. Range launch scripts
  and the quickstart now identify the replacement image/archive, 52 deployment checks
  pass, and all 14 source plus 14 packaged shell scripts pass syntax validation. The
  final outer ZIP checksum and independent package gate are recorded after archive
  sealing. This remains a foundation transfer candidate pending target-Range acceptance,
  not mission-ready or available on `main`.
- 2026-10-13 package documentation gate correction: The first replacement archive
  (`phase2-r2`, outer SHA-256
  `6ba9bc54eeab8a6baa949630fc641d1166998eaea281867bdafe17fc5ff193d5`)
  is withdrawn. Its application image and manifest were valid, but the packaged script
  README was copied from the source checkout and pointed a novice operator to one wrong
  relative Quickstart path and Kubernetes files that were not delivered in the air-gapped
  bundle. A separate package-safe README template now names only delivered operator
  material, has a regression check, and is used for `phase2-r3`. The immutable application
  image remains `0.16.0-range-test-20261013-phase2-r2`; no application bytes or retained
  evidence changed for this documentation-only package correction.
- 2026-10-13 replacement transfer candidate sealed:
  `NCT-Air-Gapped-Range-Deployment-0.16.0-20261013-phase2-r3.zip` is the only current
  transfer candidate from this correction cycle. Its outer SHA-256 is
  `40761f189e1ef5412c5a7de9b8231cf2d8089c5a347db32c207adae41068333d`;
  its 21-entry package manifest and inner image SHA-256
  `029862f812ca5e09397026a49e418a33aa26521f0dad94cfd705ae321d65a8b5`
  were reverified after a fresh extraction. The complete suite passes 1,549 tests with
  16 skipped; 53 Range launcher/operator tests pass; all 14 packaged shell scripts pass
  syntax validation. The novice operator gate is CLEAR after confirming the contextual
  Host Inventory and LFA Guide topics on their visible controls. The independent package
  gate is CLEAR after separately checking ZIP path safety and uniqueness, all manifest
  hashes, both checksums, the package-only README, image identity, receipt bindings, 17
  package tests, and packaged script syntax. This is committed and development/transfer
  ready on `foundation/evidence-engine-v2`; target installation, HTTPS/sign-in, and
  administrator-approved acceptance checks are still required before calling it
  Range-accepted or mission-ready. It is not available on `main`.
- 2026-10-13 target Range acceptance started: The novice operator is exercising the
  sealed `phase2-r3` package against the existing Range installation at `10.101.35.15`
  using Docker API 1.39 and the `legacy` upgrade path. Preflight confirmed that the
  running NCT container uses `/var/lib/nct/data -> /data`, HTTPS port 8445, and image
  `network-characterization-tool:0.16.0-range-20261004-r2`. The default package folder
  already contains the earlier release, so the reviewer cleared the Quickstart's
  documented `NCT_WORKDIR` alternate-path mechanism with a new empty root-owned staging
  folder; the earlier package folder remains untouched and releases cannot mix. The
  live container and retained evidence were not changed during preflight. Acceptance
  remains in progress until upgrade receipts, before/after inventories, existing-data
  views, HTTPS/sign-in, health identity, logs, and rollback readiness are independently
  verified.
- 2026-10-13 historical CVE compatibility follow-up started: The upgraded Range
  preserved the active offline Exploit-DB and legacy query cache, but its seven retained
  scan scopes predate immutable per-scan candidate assessments. Hunt therefore reports
  them as `historical_unassessed` instead of displaying the candidate CVEs that the old
  page could calculate from the shared cache. The current Range remains unchanged. A
  future transfer will add an explicit administrator-confirmed bulk adoption workflow:
  a read-only preview lists eligible, ineligible and already-complete scans, then a
  separately attributed bounded request verifies and freezes each exact retained Nmap
  artifact, unsuperseded scope assignment and active Exploit-DB identity before queueing
  the existing scan-specific processing stages. It will never publish legacy cache rows
  directly, contact the network, run from page reads/startup/upgrade, or silently switch
  source, scope or dataset. Requests and items must be idempotent, restart-safe and
  individually reviewable/retryable. This is a documented supersession of the earlier
  one-run-at-a-time operator burden while preserving explicit consent and evidence
  provenance; automatic historical adoption remains prohibited.
- 2026-10-13 live scan discovery workspace completed in foundation: The Active Scan
  workspace now places a bounded Live discoveries panel beside the active-run card.
  Its read-only endpoint opens the active run folder and known Nmap phase files with
  directory-bound, no-follow, nonblocking handles, verifies regular files after opening,
  reads at most 8 MiB per file, parses only fully closed host elements, and caps the view at 512 hosts
  or 2,000 rows. It presents provisional host,
  port, protocol, scanner-reported state and service fingerprints without starting a
  command, writing evidence, or publishing CVE/correlation claims. The panel is locked
  to the Active Scan card's current height; its table scrolls independently with sticky
  aligned headings and stacks at narrow widths under the same height bound. Read/parse
  failures remain isolated from scan control and visibly retry. A terminal run closes the
  provisional view and links to finalized retained evidence when available. Addresses
  sort as numeric IPv4/IPv6 values instead of text, and each active run permits only one
  in-flight live read; switching or finishing a run cancels the prior display request.
- 2026-10-13 active-scan progress clarification completed in foundation: Nmap's
  finalized-host count remains separate from phase progress and provisional discoveries.
  The active view reports responsive hosts selected for the phase, hosts Nmap has
  finalized, phase percentage, active targets and the separate provisional-discovery
  count. It does not infer completed hosts from Nmap's percentage or present a
  provisional row as retained evidence. The visible and accessible progress label now
  states active targets and finalized records separately. Operators may therefore see
  the phase bar move while the finalized-host count remains zero; the Guide explains
  that boundary.
- 2026-10-13 whole-tool loading feedback started: Add one shared activity bar below
  the fixed header on every page so slower page loads, evidence reads and saves do not
  look frozen or blank. It will track concurrent same-page requests and ordinary
  navigation without inventing a percentage or completion time, delay briefly to avoid
  flashing for fast work, expose plain Loading page/data or Saving change text, and
  remain accessible with reduced motion. Background heartbeat polling may opt out, but
  user-requested work may not. Rejected, aborted and overlapping requests must always
  release their own activity state.
- 2026-10-13 scoped automated-scan handoff defect found: Target-Range validation of
  run `2ad584f784884255b2da4467d0ab39a4` proved that the A51-ADM Saved Network,
  association, Network Scope and immutable run snapshot were all retained correctly,
  while the finalized aggregate `scan.xml` observation received no corresponding scope
  context. The final-file registrar recognized legacy Nmap source labels but omitted the
  active `nmap_scan` label. Automatic admission therefore failed closed as
  `needs_scope`; ingestion and CVE candidate assessment did not start, and no evidence
  was lost or reassigned. The forward correction now carries the exact retained run
  scope into finalized `nmap_scan` observations and has a completion-path regression
  test. Focused ingestion, scope and storage validation passes 84 tests. This fix is
  foundation-only and is not present in the installed Range image. The existing failed
  handoff remains unchanged pending an independently reviewed, append-only and
  idempotent reconciliation that preserves its original decision and will never infer a
  different scope or adopt unrelated historical scans.
- 2026-10-13 scoped automated-scan handoff correction implemented: The correction
  is a separate administrator-confirmed action for one selected affected run; it never
  rewrites or deletes the original `needs_scope` admission. In one protected
  transaction it requires completed database and manifest agreement, no manual targets,
  one exact aggregate observation, matching immutable run context and frozen Saved
  Network source, an active scope, the exact known failed-intake contract, verified
  canonical and run-local SHA-256/size, and no earlier context, assignment, processing
  job or correction. It then appends the missing context, inherited assignment, durable
  job request and correction receipt together. The same attributed request is
  idempotent and wakes the durable worker again after a post-commit startup interruption;
  a different replay, malformed or traversing run identity, symlinked retained run path,
  authority drift, content drift or queue failure stops or rolls back the entire action.
  The completion-path regression proves that the queued local job reaches foundation
  completion, retains the original failed admission unchanged and creates candidate work
  from the exact observation and scope without starting a scan or other network process.
  Scan History and the Operator Guide explain that no scope changes, scan, network
  contact or historical bulk adoption occurs. Combined ingestion, storage, UI and
  Range-operator validation passes 183 tests with one dependency warning; the Scan
  History Node runtime regression passes; the complete suite passes 1,562 tests with
  16 skipped and the same dependency warning. The novice-operator re-gate and
  independent quality gate are both CLEAR. This is foundation-only and is not present
  in the installed Range image or on `main`.
- 2026-10-13 corrected full-package Range upgrade started: Build a new immutable NCT
  image and complete air-gapped package from the cleared scope-handoff checkpoint. Use
  the existing package upgrade path rather than an in-container edit or clean install so
  the Range retains `/var/lib/nct/data`, users, scans, Network Scopes, offline Exploit-DB,
  HTTPS binding and an exact rollback image. Re-run image identity, archive load, package
  manifest/checksum, preserved-data upgrade, browser/API, novice-operator and independent
  package gates before transfer.
- 2026-10-13 corrected package acceptance-guide revision: The sealed `phase2-r4`
  package is withdrawn before transfer. Its files, image archive, checksums and
  independent package review were clear, but the novice gate found that the Quickstart
  did not require the two release-specific Network Scope handoff checks from the receipt.
  The replacement `phase2-r5` guide now directs the operator to the release receipt,
  explains why the package revision is newer than the unchanged `phase2-r3` application
  build, and makes the acceptance boundary explicit: repairing one affected retained
  scan is local-only, while a new forward-handoff scan requires administrator approval
  of the exact Saved Network, Network Scope, profile, timing and No-Strike controls.
  Missing authorization records the live check as not yet validated; it does not invite
  an improvised scan. The new package must be resealed and independently rechecked before
  it becomes the current transfer candidate. The currently installed Range remains unchanged until
  the newly sealed package is manually transferred and run.
- 2026-10-13 Range container-resource compatibility correction started: The installed
  Range reports NCT process measurements but shows container CPU and memory as Unavailable.
  On its older Docker stack this is consistent with the older Linux control-group counter
  layout, while the current reader supports only the newer layout. Preserve the safe
  Unavailable behavior for missing or malformed counters, add bounded read-only support
  for both layouts (including
  kernel-reported nested container paths and unlimited-resource sentinels), and test that
  the newer layout remains preferred when both appear. This changes application bytes, so
  the unsealed `phase2-r5` staging candidate is superseded. Rebuild the application as
  `phase2-r4` and seal the complete corrected package as `phase2-r6`; do not patch the
  installed Range container in place.
- 2026-10-13 Range container-resource compatibility correction implemented: System
  Health now reads both newer and older Linux container counter layouts. Older-layout
  readings require an explicit safe process-to-controller path from the kernel; missing,
  unreadable, absent or unsafe identity stays Unavailable. Current, peak and limit memory
  values remain bound to one exact directory, CPU quota and period remain together, root
  counters require an explicit `/` record, and the newer layout retains priority. This
  prevents host-wide or cross-container numbers from being presented as NCT container
  use. The Operator Guide explains the expanded compatibility and preserves that
  Unavailable never means zero. Focused application, UI, scope-handoff and Range checks
  pass 140 tests; the runtime browser regression and all source-script syntax checks
  pass; the complete suite passes 1,570 tests with 16 skipped and one existing
  dependency warning. The novice gate and independent quality gate are CLEAR. The
  correction remains foundation-only and awaits the exact `phase2-r4` image and
  `phase2-r6` archive checks; it is not yet installed on the Range or available on `main`.
- 2026-10-13 Range resource-acceptance guide correction: The sealed `phase2-r6`
  package is withdrawn before transfer. Its application image, archive, manifest and
  checksums passed, but the novice package gate found that the Quickstart did not turn the
  receipt's pending Range CPU/memory confirmation into an executable acceptance check.
  The `phase2-r7` guide now directs the operator to System Health, waits through the CPU
  warm-up sample, checks aligned process/container rows, CPU current/average/maximum and
  basis, memory current/average/maximum, plausible values and raw errors, and explains
  that zero seconds near maximum is valid. Unavailable remains an honest unknown but now
  explicitly stops this release's Range acceptance without inviting permission or host
  mount workarounds. The unchanged `phase2-r4` application image must be resealed with the
  corrected guide and pass fresh novice and independent package gates.
- 2026-10-13 corrected full Range package sealed:
  `NCT-Air-Gapped-Range-Deployment-0.16.0-20261013-phase2-r7.zip` is the transfer
  candidate. It is 97,224,297 bytes with SHA-256
  `84c0b059b9dcafde08b4b04954cdff10a63c8655081ed7d09f37deff65ef619f`.
  The package binds guide checkpoint `6eaa30323d56a4b7a312da638066c2540cbbe6ba`
  to the unchanged tested `phase2-r4` application image from
  `99d8e03b826c05a719d541923a66cf3f5b597224`. A fresh extraction verified all
  21 manifest-bound files, all 18 source-to-package mappings, all 14
  delivered shell scripts, and the 97,955,840-byte offline image archive with
  SHA-256 `8c24bbf6691ad1b6881fc8bc6b60c46549e23e6e43aea3d24662aafa86fd366d`.
  The archive declares only the tested NCT image and `caddy:2-alpine`. The novice
  operator and independent exact-package gates are CLEAR. This package is
  transfer-ready, but remains pending installation, sign-in, preserved-data checks,
  Range container CPU/memory confirmation, approved scope-handoff validation, device
  history retest and rollback readiness. It is not yet Range-accepted, mission-ready or
  available on `main`.
- 2026-10-13 live Range package-line-ending correction: The `phase2-r7`
  transfer candidate is withdrawn after its pre-upgrade check failed safely on the
  recurring Range's older `sha256sum`. The ZIP and payload hashes were correct, but
  Windows CRLF endings in the two checksum-list files were interpreted as part of each
  filename. Removing carriage returns in a read-only pipeline proved all 21 package
  files and the offline image archive still matched; no application image was loaded,
  no upgrade ran, and `/var/lib/nct/data -> /data` remained untouched. The replacement
  `phase2-r8` package must use LF-only internal checksum files, receive a new outer ZIP
  checksum, pass local exact-package gates, and pass the unmodified
  `sha256sum -c` checks on the API 1.39 Range before upgrade. Operators are explicitly
  told to stop and obtain a corrected release rather than edit checksum files in place.
- 2026-10-13 expedited Range deployment — documented packaging deviation: The user
  explicitly directed that the verified build be deployed now and the packaging be made
  perfect later. This superseded the preceding r7 stop only for this one Range event. The
  original 97,224,297-byte r7 ZIP remained unchanged at SHA-256
  `84c0b059b9dcafde08b4b04954cdff10a63c8655081ed7d09f37deff65ef619f`.
  In the isolated extraction at
  `/root/nct-package-20261013T193725Z/NCT-Air-Gapped-Range-Deployment`, exactly two
  metadata files were normalized: `PACKAGE-MANIFEST.sha256` and
  `offline-images/nct-range-images.tar.sha256`. Their originals were preserved beside
  them as `.original` files with SHA-256
  `6655e614d9a730044da61eb364acdb291648faff719dea09dc42294db3828fb` and
  `f9681304db65a9750b899b2acbd34f640b972ca27e544374946a406a32496802`.
  The LF versions were
  `9a70427a7ae4cb37cfc2c2dbab89e1bb86e0b8104cc41aa30bcce88cbac676e321`
  and `0aac69776004f944037fbcc6408d8c0dee286be5f112ccc95378b4ebcbcb742792`;
  the manifest entry for the changed inner sidecar was refreshed. All 21 payload
  hashes and the unchanged image archive then passed `sha256sum -c` before Docker.
  The legacy upgrade completed successfully on API 1.39 with application build
  `phase2-r4` from `99d8e03`, `/var/lib/nct/data -> /data`, HTTPS at
  `10.101.35.15:8445`, backup
  `/var/lib/nct/deployment/backups/nct-data-20261013T194204Z.tar.gz`, stopped rollback
  container `nct-upgrade-rollback-20261013T194204Z`, and receipt
  `/var/lib/nct/deployment/upgrade-20261013T194204Z.receipt`. Health and normal saved-data
  requests pass. Process CPU and memory render, but container CPU and memory remain
  Unavailable. The cgroup capability and full Range acceptance therefore did not
  pass; no permission change or host-mount workaround is authorized. This is an installed,
  acceptance-incomplete testing state, not mission-ready. The LF-only `phase2-r8` package
  and unmodified Range preflight remain mandatory future cleanup.
- 2026-10-13 corrected portable Range package sealed and independently cleared:
  `NCT-Air-Gapped-Range-Deployment-0.16.0-20261013-phase2-r8.zip` is the clean
  replacement transfer artifact. It is 97,224,500 bytes with SHA-256
  `a177b5b788a52601cd4ce8a883439ff84dfc8eb796a62716c58e479c6e86ce19`.
  The package binds guide checkpoint `0572c1e83a6212c0aaee1f43bfceec82acd5660c`
  to the unchanged tested `phase2-r4` application image from
  `99d8e03b826c05a719d541923a66cf3f5b597224`. A fresh extraction verified one
  safe package root, 22 unique archive entries, all 21 manifest-bound files,
  all 18 source-to-package mappings, all 14 delivered shell scripts, and the
  unchanged 97,955,840-byte offline image archive with SHA-256
  `8c24bbf6691ad1b6881fc8bc6b60c46549e23e6e43aea3d24662aafa86fd366d`.
  The outer sidecar, package manifest and inner image sidecar contain no carriage
  returns, end with a line feed, and pass unmodified GNU `sha256sum -c`. The novice
  operator and independent exact-package gates are CLEAR. This package corrects
  future transfer media only; the running Range remains the successfully installed
  identical application image from the documented one-time r7 normalization event.
  Container CPU and memory acceptance on that Range remains unresolved, so neither the
  installed system nor this package is mission-ready or available on `main`.
- 2026-10-13 phase3 Range schema-compatibility correction implemented locally: The verified
  `phase3-r1` package passed its outer and internal checks on the API 1.39 Range, loaded
  the intended image, and then stopped safely before migration because the saved v4
  schema fingerprint did not match the live database. The guarded upgrade restored the
  original `phase2-r4` container and its verified pre-upgrade data. Local reproduction
  with that exact prior image proves that normal phase2 SearchSploit caching, Artifact
  Registry backfill, and exact-content compaction can create their supported tables
  after v4 sealed its fingerprint. The correction must admit only complete, exact known
  phase2 late-schema groups when removing an allowed subset reproduces the recorded v4
  fingerprint; altered, incomplete, or unrelated schema changes must still fail closed.
  Version 5 startup now initializes these supported schemas before sealing its new
  fingerprint. No Range database marker is rewritten and no retained maintenance state
  is deleted. The seven possible supported late-schema combinations, altered and
  incomplete schemas, unrelated drift, data preservation, v1-through-v5 ledger, and
  clean restart are covered by 29 passing focused tests. The final Linux/Docker suite,
  including the replacement package's stopped-database audit, passes with 1,629 passed
  and 16 skipped. An isolated upgrade from the exact
  `phase2-r4` image with rows in all three late-schema groups completed v5, retained all
  rows, passed SQLite integrity and foreign-key checks, and restarted cleanly. The exact
  corrected image also rendered System Health without visible or browser-console errors.
  The replacement upgrade helper now stops the old writer, completes a WAL checkpoint
  through the retained original image, and then uses the replacement image to record an
  immutable read-only audit of database integrity, foreign keys, schema fingerprints,
  the exact v1-through-v4 migration-plan digest and ledger, the separately retained
  running-build and schema-origin identities against the explicit supported phase2-r3
  through phase2-r5 lineage, and exact known late-schema objects. A later supported v4
  image may therefore open an unchanged schema created by an earlier supported v4 image,
  while the v4 state and ledger must still agree on the actual schema origin. Before the candidate can start, the
  helper binds that report to the exact SHA-256 of `analyzer.db` in the complete
  pre-upgrade inventory and retains the report SHA-256 in the upgrade receipt. Deliberate
  changes to the state origin, v4 ledger origin, migration-plan digest, unknown schema,
  incomplete ledger, or report/database binding all stop the upgrade. The final
  Linux/Docker suite passes with 1,636 passed and 16 skipped; 61 focused tests
  and Linux shell syntax validation also pass after this reviewer-led correction. One
  initial full-suite run had a single background-job timing miss at its three-second
  deadline; that test passed immediately in isolation and the complete suite then passed
  cleanly on repeat. An exact-image exercise created v4 with `phase2-r3`, opened it
  unchanged with `phase2-r4`, added retained rows in all three supported late-schema
  groups, checkpointed through the retained r4 image, and passed the replacement's
  immutable read-only audit with the r3 schema origin and r4 running identity recorded
  separately. A direct r2-created database is not this same exact v4 schema and fails
  closed. It requires a separate reviewed compatibility or migration path; merely
  starting it with a later phase2 image does not reseal or make it eligible for this
  replacement. The exact replacement `phase3-r2` image was rebuilt from application
  commit `fd4577e`, completed the verified r3-origin/r4-running v4-to-v5 exercise,
  preserved all three late-schema record groups, restarted cleanly, and rendered System
  Health with live process and container measurements and no browser-console errors.
  Package qualification remains in progress. The failed `phase3-r1` package is
  withdrawn. The schema correction quality gate is CLEAR — DOCUMENTED DEVIATION at
  commit `17a182f`; the reviewer confirmed that phase2-r2 requires a separate reviewed
  compatibility or migration path and that an ordinary later phase2 start does not make
  it eligible. The Range launch, upgrade, rollback, migration, direct-deploy, test, and
  operator-guide identifiers now consistently select `phase3-r2`; their focused suite
  passes with 24 tests and every packaged shell helper passes Linux syntax validation.
  The exact `phase3-r2` replacement package was then sealed at package checkpoint
  `978dd52`. Its 97,424,734-byte ZIP has SHA-256
  `903b01076b94c804948bad219748865b7c48237669886cd5cd8651da466558e4`;
  its image archive has SHA-256
  `0af3a23e4072b064b2e99ab3dfd6e4cfe71035b89eb67d40322f3f63f6aa22a3`.
  A fresh extraction passed every one of its 22 manifest-bound file checks, the
  separately bound schema helper was present, all packaged shell helpers passed syntax
  validation, and both images loaded into an empty Docker engine. The archive-loaded NCT
  image reported the exact expected build and application commit, exposed the required
  network tools and capability, and started cleanly after a restart. The novice operator
  gate is PASS and the final independent package gate is
  CLEAR — DOCUMENTED DEVIATION. Range acceptance still requires the new guarded
  retry and preserved-data/browser checks on the Range host.
  The first `phase3-r2` Range retry exposed a separate recovery gap before that retry
  could load its replacement image: the retained `phase2-r4` container had already been
  restored to data that its own startup fingerprint gate cannot reopen, so it entered a
  restart loop and the ordinary helper could not execute its in-container active-work or
  build-identity checks. No `phase3-r2` image or new schema-audit record was present on
  the Range. The `phase3-r3` recovery-package correction is implemented and undergoing
  final package qualification. It stops the failed loop without deleting it, verifies
  package and image checksums, proves exclusive access to the data folder, checkpoints
  SQLite, runs the active-work and schema gates offline, binds the audit to a complete
  inventory, independently extracts and verifies a cold backup, and retains the
  incompatible source container. Any failure after candidate write
  access must preserve candidate data, restore and verify the cold backup, and leave the
  old incompatible image stopped. Success compares retained files, Artifact Registry
  identities and record and account counts, verifies exact image, mount, port, build, health,
  and restart, then retains a complete recovery receipt. The ordinary upgrade rollback
  now requires old-application health before describing a restore as successful.
  A disposable Docker-in-Docker exercise reproduced the exact old-container restart loop,
  performed the recovery into the exact `phase3-r3` image, retained the existing account
  and schema records, passed health and build-identity checks, and restarted cleanly. A
  separate forced failure after the candidate-write boundary preserved the failed
  candidate, restored the cold backup, independently verified the restored inventory,
  and left the incompatible old image stopped. This exercise also exposed and corrected
  a stopped-WAL read-only compatibility issue: offline SQLite checks now use immutable
  read-only access so they do not attempt to create shared-memory files on a read-only
  mount. The first recovery quality gate was HALTED FOR REVIEW because immutable
  reads were also being used against live WAL data, candidate-isolation failures could
  still reach backup extraction, and final restart validation did not recheck the exact
  healthy build commit. Those paths are corrected: live checks use ordinary read-only
  SQLite access inside the running container; immutable access is limited to stopped,
  checkpointed databases; failed candidates must be confirmed stopped, renamed, and
  moved aside before restoration; and the final restart rechecks status, build ID, and
  build commit. A second review halt found that the ordinary upgrade's stopped
  active-work check still preceded its WAL checkpoint. The helper now checkpoints
  immediately after stopping the writer and only then performs the immutable stopped
  check, closing the shutdown admission window. Tests retain active work only in WAL,
  prove an immutable pre-checkpoint read cannot see it, then prove the checkpointed
  stopped check does. Tests also inject stop, rename, and move failures and prove that
  none can extract a backup over the existing tree. A repeat end-to-end recovery passed, and a
  forced candidate-health failure preserved both containers, restored the exact cold
  inventory, account, and healthy database, and left the incompatible source stopped.
  The combined recovery, package, and schema suite passes with 66 tests; every shell
  helper passes Linux syntax validation; and the complete Linux/Docker suite passes with
  1,641 passed and 16 skipped. Range acceptance remains pending until the sealed
  `phase3-r3` package is transferred and this recovery path succeeds against the preserved
  Range data.
  The final independent recovery gate is CLEAR and the novice operator instruction
  gate is PASS. The exact `phase3-r3` transfer candidate was sealed from package
  checkpoint `1c5ba5e`. Its 95,790,043-byte ZIP has SHA-256
  `9e587dc15173e07688aeea547c928a84499f0295924ae7adddce370784d86bee`;
  its image archive has SHA-256
  `39070f1d4659a12b147bab9853544d591db3d28d42d1e1d535d7f087c2a3c7f5`.
  A fresh extraction passed all 23 manifest-bound file checks, every delivered shell
  helper passed Linux syntax validation, both Python recovery checkers compiled, and the
  guide and receipt identify the exact package revision. The archive loaded into an empty
  Docker engine; the NCT image reported the exact build and source commit, exposed the
  required network tools, started healthy, and restarted healthy. `phase3-r2` remains
  withdrawn. This package is a verified transfer candidate; Range acceptance and mission
  readiness remain pending the preserved-data recovery and hands-on Range checks.

- [x] Phase 3 R3 clean-state Range acceptance and stopped-container recovery correction — 2026-10-13.
  The first Range recovery attempt exposed a deployment-helper defect before any package
  load or candidate data write: `docker port` does not report a saved binding for a
  stopped container. The recovery helper now reads the retained `8445/tcp` binding from
  the container's saved configuration and rejects missing, multiple, nonnumeric, zero,
  and out-of-range values before it disables the failed loop, loads an image, or touches
  retained data. Focused regression coverage and a disposable stopped-container exercise
  verify that behavior.
  The exact read-only Range preflight also established that the retained version 4 database
  originated on `phase2-r2`, outside the supported preserved-data recovery boundary that
  begins with the reviewed late-phase2 maintenance layouts. The gate correctly failed
  closed and no candidate migration began. Because the retained evidence and accounts
  were explicitly declared nonessential, the operator authorized a clean NCT-only reset
  instead of weakening the migration guard. The reset removed only NCT containers, NCT
  data and deployment records, failed-upgrade copies, migration receipts, and obsolete NCT
  images. It preserved the VM operating system, Docker, network configuration, unrelated
  files, and retained TLS material.
  A fresh `phase3-r3` installation then passed live Range checks at
  `10.101.35.15:8445`: the container remained running, `/health` returned `status: ok`,
  build ID `0.16.0-range-test-20261013-phase3-r3` and build commit
  `f6ba1ad4a754b904511e3d726110d6fc35b9f237` matched the sealed candidate, one enabled
  administrator account remained, the bootstrap secret was absent, the sign-in page
  loaded, and only the `phase3-r3` NCT image remained. This is clean-state Range
  acceptance for the Phase 3 R3 package. Preserved-data migration from `phase2-r2`,
  mission readiness, and availability on `main` remain unclaimed. The recovery-helper
  correction is foundation source for the next transfer package; it does not alter the
  application bytes already running on the Range. The independent recovery closeout gate
  is CLEAR — DOCUMENTED DEVIATION.

### Field feedback correction cycle — 2026-10-08

- [x] Captured the complete Teams operator-feedback window from 2026-09-28 12:23
  through 2026-10-05 16:09, including the supporting screenshots, in
  [docs/FIELD_FEEDBACK_2026-09-28_TO_2026-10-05.md](docs/FIELD_FEEDBACK_2026-09-28_TO_2026-10-05.md).
- [~] Reconcile each report against the current foundation build before changing
  behavior. Reports already corrected after the Range build remain regression checks;
  confirmed defects are grouped into small evidence/reliability and operator-workflow
  changes with focused tests and browser validation.
- [~] Three-role review is active: the primary agent implements; the novice operator
  evaluates discoverability and linear workflow; the independent reviewer verifies
  evidence meaning, compatibility, regression risk, tests, and roadmap accuracy.
- [x] First verified correction batch: preserve the initiating analyst through new
  manual and collected device authority, give `Needs scope` a direct assignment path,
  include retained addresses in Proposed Route interface choices, remove the duplicate
  Exposure Report regeneration action, and prevent stale catalog/load/generation
  responses from replacing the selected network. Existing LFA heading order, complete
  subnet-grouped Scan History, and `/8` No-Strike support were retained with regression
  coverage. Disposable browser acceptance confirmed the System Health actor and scope
  path. Focused Docker suite: 135 passed, 1 skipped; strict host Node runtime check
  passed. Independent quality gate: CLEAR.
- [x] Second operator-clarity batch: make Reach results follow a stated reading order,
  explain Nmap `-Pn` as assumed reachability without a direct response while retaining
  the raw source reason, rename the manual Nmap workspace to Import & investigate and
  keep the imported result visible, and rename historical local preparation to Prepare
  from saved scan with explicit no-rescan wording. Disposable browser checks confirmed
  the Import & investigate and completed Reach flows; the primary focused Docker suite
  passed 101 tests, the complete Docker suite passed 1,010 tests with 7 skipped,
  and the independent reviewer passed 169 tests. Independent quality gate:
  CLEAR. This item remains foundation-only.
- [x] Third Reach correction batch covers the combined Proposed Change guidance,
  retained-policy request ownership, a specific source-interface evidence error, and
  desktop/narrow result alignment for field reports #3, #4, and #7. The valid browser
  scenario passed all five checks; the missing-interface case gave a specific recovery
  message; desktop and 700-pixel layouts had no horizontal overflow. The focused Docker
  suite passed 131 tests with 1 Node-only skip, the host runtime race suite passed,
  the complete Docker suite passed 1,011 tests with 8 skips, and the reviewer passed
  136 tests with 1 Node-only skip. Novice workflow: CLEAR; independent quality
  gate: CLEAR. Evidence semantics were not relaxed and this item remains
  foundation-only.
- [x] Fourth Map correction batch completed reports #2, #8, #12, #15, #16,
  and #26. Inventory counts now remain in normal page flow; automated scan sources use
  retained human labels with scan identity; selected-object evidence and shared
  WAN/Reach role actions begin collapsed; and hiding full details leaves a compact IP,
  hostname, ports, and operating-system summary with a direct full-details action.
  The WAN presentation control now says that it changes drawing only and points to WAN
  Designation for the role used by Reach. Existing evidence links, timestamps, source
  downloads, and shared role meaning remain unchanged. Desktop and 700-pixel browser
  checks found no content overlap or horizontal overflow. Repeated expanded-workspace
  recalculation kept the summary and canvas at stable positions. Novice workflow:
  CLEAR; independent quality gate: CLEAR with 117 tests passed and one
  container Node-only skip covered by a passing host runtime regression. Primary
  focused Docker suite: 97 passed, 1 skipped; complete Docker suite: 1,012
  passed, 9 skipped. This item remains foundation-only.
- [x] Fifth correction batch completed Map editing and save reliability from reports
  #19, #20, and the save/markup/hidden-object portion of #22. Map text now opens its
  editor by direct double-click; the current layout shows an explicit unsaved state;
  and leaving or replacing it offers overwrite, save-as-new, discard, and stay choices.
  Failed or stale saves retain the edits, a save in progress blocks competing layout
  ownership changes, edits made during the save remain dirty, and deleting the active
  saved copy no longer marks its remaining visible edits clean. Expanded workspace now
  keeps save, markup, and hidden-object review actions available. Evidence-derived
  device identity and shared WAN/Reach roles remain unchanged; device-icon presentation
  override is retained for a separate reviewed decision. Disposable browser checks
  covered direct editing, save-as-new, save-before-leaving, stay-without-loss, expanded
  controls, 900-by-700 layout, and browser console. Novice workflow: CLEAR;
  independent quality gate: CLEAR after two corrected race/loss findings. Focused
  Docker suite: 77 passed, 1 skipped; complete Docker suite: 1,013 passed, 9
  skipped; host runtime regression and diff checks passed. This item remains
  foundation-only.
- [x] Sixth correction batch completed Hunt evidence reports #27, #31, and #38.
  Retained device history now pages beyond the newest 100 collections, direct links
  search older pages within a safe bound, and loading more history preserves the
  analyst's selected and displayed collection. Guidance treats unmatched commands as
  leads rather than proof. New supported scan ingestion saves immutable, versioned
  offline candidate assessments identified by exact Nmap content, Exploit-DB dataset,
  and SearchSploit executable. Every live query confirms the frozen database path;
  failures publish nothing and remain retryable. Exact duplicate evidence reuses one
  result while preserving every encounter link. Hunt reads the saved result without
  page-load calculation and distinguishes queued, failed, historical-unassessed,
  no-fingerprint, no-match, limited-coverage, and matched states. Query-cache execution
  statistics are excluded from immutable content. Exposure remains a separate
  current-context classification because routes and policy can change after ingestion.
  Historical/manual candidate adoption, failed work after a dataset replacement, and
  reassessment against a newer dataset remain separate explicit actions. Novice
  workflow: CLEAR; independent quality gate: CLEAR — DOCUMENTED DEVIATION after
  five reproduced integrity/state findings were corrected. Reviewer suite: 126
  passed, 1 Node-only skip; primary broader Docker suite: 200 passed, 1 Node-only
  skip; complete Docker suite: 1,022 passed, 10 skipped; host Hunt and Device
  History runtime suites and diff checks passed; disposable browser checks confirmed
  current wording and clean responses. This item remains foundation-only.
- [x] Seventh correction audit completed for Hunt presentation reports #5, #9, #10,
  #13, #14, and #37. Focused evidence identity remains visible without covering
  results; Dataset badges preview the exact matching services and ports for that host;
  MAC provenance remains linked to its retained source; nonstandard-port labels and
  supporting ports share one visual marker; headings precede data; guidance and dataset
  catalogs begin collapsed; and Exposure Reports group retained paths by source,
  destination address, then numeric port/protocol without merging TCP and UDP or
  implying a confirmed vulnerability. Report #14 is deliberately bounded to Hunt;
  density on other large-data pages remains subject to their own audits. Novice
  workflow: CLEAR; independent quality gate: CLEAR after two preview-fixture
  integrity findings were corrected. Focused Docker suite: 86 passed, 2 skipped;
  complete Docker suite: 1,022 passed, 10 skipped; both host runtime suites, browser
  rendering and console checks, and diff validation passed. The changes remain
  foundation-only; they are not on `main` and do not replace the installed Range image.
- [x] Eighth correction audit completed for device-collection reports #23, #24, and
  #33. Validated optional commands now remain visible as their own preview and inside
  the complete device command set. The ordered execution preview identifies every
  external command, local evidence action, cleanup step, and whether it runs on the NCT
  host, the network device, or local evidence storage. Named device collection profiles
  now preserve immutable versions of approved non-secret connection fields, ordered
  roles, validated optional commands, and an optional suggested Network Scope. The
  storage layer itself enforces the allowlist and read-only commands; database guards
  protect immutable versions, root identity, forward-only current-version movement, and
  one-way archival. Passwords, key paths, per-run notes, originating host, capture
  interface, assignment reason, and confirmation are never profile fields. Editing an
  applied profile detaches the working settings until the analyst saves a new immutable
  version or separate profile. Historical Copy collection settings creates a draft,
  not a profile. A changed or archived profile requires a fresh preview, and archiving
  clears any already-rendered preview. A suggested Network Scope is accepted only while
  active; if it is later archived, the historical ID and label remain visible while the
  assignment selector defaults to no selection. Every new collection still requires a
  reason and whole-collection confirmation after reusable analysis; no address, prior
  collection, or profile silently assigns evidence. The built-in README and Operator
  Guide describe profile storage, versioning, roles, preview locations, drafts, and scope
  limits. Complete Docker suite: 1,030 passed, 10 skipped; host Device History
  runtime and diff validation passed; browser create/apply/version/preview/archive and
  guide checks passed without console errors. Novice workflow: CLEAR; independent
  quality gate: CLEAR after five adversarial findings were corrected. The capability
  is foundation-only and is not yet available on `main` or the installed Range image.
- [~] Ninth correction audit started for whole-network performance report #30 and the
  remaining cross-page density concern in report #14. Measure the current foundation
  build with representative retained-data volume before changing behavior; identify
  which reads, calculations, and initial render paths dominate Analyze, Hunt, Reach,
  Map, Scan History, and System Health. Preserve evidence completeness, provenance,
  exact-content identity, and operator-visible status while reducing unnecessary work.
  The novice-operator pass will assess whether progressive disclosure and load states
  keep the workflow understandable, and the independent reviewer will gate query,
  caching, persistence, and evidence-semantics changes. This work is foundation-only.
  - [x] First bounded correction: replace Scan History's per-request full manifest
    decode/regroup with a transaction-maintained membership and group index. Existing
    rows receive a one-time startup index backfill; source evidence and manifests are
    unchanged. Current writes synchronize the index atomically. Pure-SQL dirty markers
    let an older rollback build continue saving scans, and startup repairs its changes
    when the foundation build returns. Catalog pages now read indexed group rows, and
    one open group reads only its stable-cursor page plus other exact memberships for
    those visible runs. Direct update/delete, rollback-write repair, legacy-cursor, and
    2,000-row migration tests verify maintenance and page behavior. Hunt now starts with
    the overview and advanced filters collapsed while a quick host/service search remains
    visible above results. Focused suite: 84 passed; complete Docker suite: 1,034 passed, 10
    skipped; browser layout and console checks passed. Novice workflow: CLEAR;
    independent quality gate: CLEAR after rollback, repair, migration retry, raw
    delete, and legacy paging probes. Report #30 remains partially complete while shared
    Analyze/Hunt/Reach reconstruction, device evidence selection, Map reconstruction,
    and server-side detail paging remain open.
  - [x] Second bounded correction: keep the shared current-network evidence
    model as the input to Analyze, Hunt, and Reach, but load saved SearchSploit candidate
    assessments only for Hunt and the exposure-report actions that use them. Ordinary
    Reach context, path evaluation, saved-report freshness checks, and proposed-change
    simulations must not perform Hunt-only enrichment. Add an actionable empty state to
    Reach and clarify the difference between the Current Network roster and Hunt's
    investigation view. Preserve the same retained hosts, services, provenance, routes,
    policies, and conservative outcomes. Focused Reach/Hunt/UI suite: 119 passed;
    complete Docker suite: 1,037 passed, 10 skipped. Live browser checks confirmed
    the empty-state actions, correct new-scan and manual-import destinations, and a clean
    console. Novice workflow: CLEAR after the scan/import actions were separated;
    independent quality gate: CLEAR. Shared evidence is still rebuilt independently
    per request; a reviewed descriptor-bound process cache remains a separate later
    correction. This work is foundation-only.
  - [x] Third bounded correction: reuse one serialized shared current-network
    base model inside a running NCT process only when a canonical descriptor proves the
    exact scan selection, Nmap bytes and registration, topology imports, device
    manifests and selected evidence, analyst identity/OS choices, Saved Network labels,
    offline OUI data, calculation contracts, and database identity are unchanged. An
    identical concurrent request shares one build; every caller receives a private copy.
    Recheck the descriptor after each cold build, discard results built across a source
    change, and bypass reuse for unverifiable legacy or unstable inputs. Hunt enrichment, Reach
    results, exposure reports, and comparisons remain outside this cache. Adversarial
    tests cover concurrent callers, source changes during a build, nested caller
    mutation, direct database changes and replacement, same-size/same-time filesystem
    changes, calculation-contract changes, fallback OUI files, scan-selection races,
    symlinked device evidence, failure recovery, and uncacheable legacy evidence. An
    isolated empty-data measurement improved from 47.64 ms cold to 3.05 ms warm; this is
    proof of reuse rather than a representative large-installation benchmark. The live
    Analyze, Hunt, and Reach pages loaded their final states with successful API responses
    and no server errors. Cache-specific tests: 15 passed; combined
    Analyze/Hunt/Reach/UI regressions: 168 passed; complete Docker suite:
    1,052 passed, 10 skipped; independent quality gate: CLEAR after reproducing
    and clearing three initially halted descriptor gaps. Device-evidence selection, Map
    rebuilding, and server-side detail paging remain open under report #30. This work is
    foundation-only.
  - [x] Fourth bounded correction: replace the shared network view's use
    of the fully enriched Device History reader as its newest-device selector. Measure
    and isolate the minimum exact selection contract needed by Analyze, Hunt, and Reach
    without changing Device History, evidence authority, deletion and integrity rules,
    or the verified device-summary calculation. The current fixed 100-record window must
    not hide an older device merely because newer collections belong to other devices.
    Any reusable selection or analysis boundary must return private results, invalidate
    on the exact authority, manifest, selected evidence, gateway-role, or calculation
    change it consumes, remain rollback-compatible, and perform no page-time evidence
    writes. Sub-gate 4a is complete: a disposable transaction-maintained
    selector catalog replaces the global newest-100 history window. One indexed SQL
    selection finds the latest eligible verified summary for every distinct device and
    only those selected manifests and immutable result dependencies are read. The
    selector fingerprints canonical parsed-manifest content, so formatting-only JSON
    rewrites do not change meaning. Selection uses retained completion/creation time
    plus the run identifier as a deterministic tie-breaker. A semantic change or corrupt
    selected record is an actionable integrity
    conflict; NCT does not silently fall back to an older record. The previous weak
    mutable device-analysis cache is disabled until sub-gate 4b can bind a serialized,
    private-copy cache to exact evidence, scope, WAN, calculation, and database inputs.
    Activation and deletion update the disposable selector in their authority
    transactions, older rollback writes leave pure-SQL dirty markers for startup repair,
    and a selection change during calculation is retried once before returning a visible
    conflict. Focused selector/Reach tests pass 82 and the broader device ingestion,
    authority, observation, analysis, and Reach suite passes 146 with one existing
    warning. The independent quality gate returned CLEAR — DOCUMENTED DEVIATION
    after separately probing scale, unrelated records, exact semantic change detection,
    rollback, deletion, catalog tampering, read-only behavior, and the visible conflict
    policy. The complete Docker suite passed 1,065 with 10 skipped and one existing
    warning. The restarted preview served System Health and the Current Network, Hunt,
    and Reach APIs successfully; the novice empty-state smoke pass returned CLEAR.
    Sub-gate 4b now reuses one serialized current-device analysis entry inside the
    running NCT process only after a read-only snapshot binds the exact selected
    authority, durable admission decision, immutable saved result and provenance links,
    run-local and canonical evidence bytes, raw manifest bytes, candidate-file shape,
    scope assignments and observation work, WAN roles, calculation contracts, and
    database identity. Every caller receives a private copy. A cold build cannot create
    or repair evidence, and a missing or inconsistent intent, result, link, file, or
    database state returns a visible conflict instead of publishing or falling back.
    Identical concurrent requests share one build; a source change discards the stale
    result and retries once. Warm entries invalidate automatically after database
    replacement, authority deletion, scope-observation completion, WAN changes, and
    calculation changes. Tests pass 14 focused cache cases, including 101 distinct
    devices through the cached builder and a real manifest change during a cold build;
    the broader device/Reach suite passes 175. The independent quality gate returned
    CLEAR — DOCUMENTED DEVIATION after first halting completion for five missing
    integration proofs. The existing 2026-10-08 Whole-network current device selection
    deviation row covers both selector and exact-cache sub-gates; no duplicate row is
    needed. The
    complete Docker suite passes 1,079 with 10 skipped and one existing dependency
    warning. The restarted preview served System Health and the Current Network, Hunt,
    and Reach APIs successfully, and direct browser checks confirmed all four views
    render their expected empty states. The novice final pass returned CLEAR with no
    visible error or navigation regression; its isolated data set did not contain
    populated device evidence. Map rebuilding and server-side detail paging remain open
    under report #30. This work is foundation-only.
  - [x] Fifth bounded correction complete: Current Network correlation and the Map page
    now share one serialized process-local Map topology calculation while its exact
    retained database, newest 200 Nmap scan records, newest 200 manual imports, newest
    300 configuration records, selected retained files, identity/OS review decisions,
    Saved Networks, OUI sources, and calculation contracts are unchanged. Every caller
    receives a private copy. A changed input discards an in-progress mixed result and
    retries once; unverifiable inputs bypass reuse; failures do not leave a blocked
    calculation. Map's response shape and specialized topology semantics are unchanged.
    The selection order has explicit record and exact-filename tie-breakers, including
    case-only uploaded filenames. The cache descriptor uses the exact Map selections, so
    an older unselected 201st scan does not cause needless rebuilding while a selected
    scan change does. The first verified Map view may still publish a missing reusable
    topology-derived result under the existing evidence-pipeline contract; the Operator
    Guide explains this local calculation and the meaning of its generated time.
    Validation passed 22 focused cache tests, 52 broader Map, Current Network, and
    Hunt tests with 2 skipped, and the complete Docker suite with 1,086 passed and 10
    skipped plus one existing dependency warning. Live API checks confirmed healthy
    Current Network and Map responses and a stable reused Map build time; direct browser
    checks confirmed both empty-state pages rendered with no browser warnings or errors.
    The novice final pass returned CLEAR after confirming navigation, both empty
    states, and the guide's explanation of the local calculation and generated time.
    The independent quality gate returned CLEAR — DOCUMENTED DEVIATION after first
    halting completion for exact selection and case-only ordering gaps, then verifying
    both fixes independently. The existing 2026-10-08 Whole-network current-view
    performance deviation covers this cache; no duplicate deviation is needed.
    Server-side detail paging remains the next separate sub-gate. This work is
    foundation-only.
  - [x] Sixth bounded correction complete: Current Network now applies search, subnet,
    and all seven sort choices to the complete exact-source inventory before returning
    a page of at most 100 hosts and only those hosts' capability findings. An opaque
    source revision rejects later-page, LFA, and export requests with a visible refresh
    when retained inputs change, so one session cannot silently mix evidence versions.
    LFA still evaluates the complete selected subnet, and filtered IP export includes
    every matching address rather than only the visible page. Hunt, Reach, Map, and the
    existing complete-model endpoint keep their prior response and evidence semantics.
    The backend still assembles the complete reusable model before projecting a page;
    this correction bounds response size and browser work without claiming that the
    initial model build is constant-time. Validation passed 106 focused tests with 1
    skipped, 166 broader tests with 2 skipped, the host browser-runtime test, and
    the complete Docker suite with 1,101 passed and 11 skipped plus one existing
    dependency warning. Live API checks covered the paged roster, whole-subnet LFA,
    full filtered export, Hunt, Reach, and Map. Direct browser checks confirmed both
    Current Network sections and a clean console. The novice pass returned CLEAR WITH
    MINOR FEEDBACK; its one location-wording concern was corrected and rechecked. The
    independent quality gate returned CLEAR after three findings involving stale LFA
    refresh, unstable-source error handling, and built-in guidance were corrected. This
    work is foundation-only and is not available on `main` or the installed Range image.
  - [x] Seventh bounded correction completed after the installed Range build
    `0.16.0-range-test-20261013-phase2-r4` timed out while opening Hunt / Network
    Evidence. The page stopped waiting after 90 seconds and incorrectly described the
    timeout as unavailable verified evidence. A candidate-rich isolated reproduction
    with 1,000 service endpoints, one Saved Network, and 1,001 retained routes required
    51.92 seconds for exposure classification alone. Profiling traced the dominant work
    to reparsing and rescanning every retained route for every candidate/source pair;
    the earlier 4,188-host browser benchmark did not contain this retained-candidate
    and route workload. Correct the repeated calculation with request-local indexes and
    unique-endpoint reuse while preserving exact saved candidate assessments, all
    retained route/policy conclusions, complete response content, and read-only/no-network
    behavior. The implemented correction now builds request-local host, service, route,
    policy, and unique-endpoint indexes, while retaining a conservative visible conflict
    when malformed saved service evidence prevents a definite answer. Raw and indexed
    results are required to remain exactly equal across destination/source translation,
    vendor policy, equal-prefix route priority, chained next hops, and malformed service
    and route inputs. The same isolated workload now completes exposure classification
    in 0.572 seconds, approximately 90 times faster than the 51.92-second baseline.
    Hunt now shows elapsed read-only loading feedback, aborts superseded requests,
    distinguishes timeouts from missing evidence, and retains the exact kind and time of
    the last successfully loaded view. Its constrained tables scroll internally with
    sticky headings at narrow widths whether the Guide is open or closed. The retained
    scan selector accepts both the current paged response and the legacy list response;
    selector failures stay beside that control and cannot replace the network-wide load
    status. This directly corrects the Range `items.map is not a function` startup error.
    The focused regression set passes 166 tests with 1 skipped, and a populated
    browser check has confirmed network-wide results, clean console output, horizontal
    and vertical table scrolling, and sticky headings. The direct focused-scan startup
    path is covered by a browser-runtime regression proving that a failed later refresh
    identifies the exact retained view and its load time. The complete Docker suite
    passes 1,589 tests with 16 skipped plus one existing dependency warning; the
    host browser-runtime regression passes separately. The novice acceptance pass and
    independent quality gate both returned CLEAR. Specialized revision-bound Hunt
    server paging and bounded exports remain a later sub-gate. Replacement-package
    qualification remains separate from this implementation completion. This work is
    foundation-only and is not yet installed on the Range.
  - [x] Ninth bounded correction completed for specialized Hunt paging and bounded
    exports. Before this correction, the exact R9 local sample proved the old complete-
    payload contract but was not a scale benchmark: one host and four findings returned
    a 24.6 KB complete Hunt payload in roughly 0.4 seconds. A representative pure-model
    measurement grew from about 646 KB for 100 hosts and 700 findings to 32.3 MB for
    5,000 hosts and 35,000 findings, and the browser retained every host, finding,
    candidate, and exposure object even though it rendered only one page. The completed
    correction adds exact-revision overview and host-group page projections without
    changing evidence production or persistence, applies the existing Hunt filters to
    the complete exact view before paging, never splits one host's findings, and moves
    CSV and compatible JSON exports to revision-bound, preflighted server endpoints
    with explicit caps rather than silent truncation.
    The revision covers retained base evidence, source-family-scoped retirement
    authority, the selected saved candidate results, Saved Networks, current device
    analysis, and calculation contracts. Legacy complete endpoints remain available
    during migration. The server applies every existing Hunt predicate to the exact
    complete model before returning a page, keeps each host group intact, returns only
    candidate payloads belonging to visible findings, rejects stale revisions, and
    caps pages at 5 MiB/100 host groups with an explicit 5,000-findings-per-host limit.
    CSV and compatible JSON exports are revision-bound and preflighted at 20,000 rows
    and 10 MiB; CSV cells neutralize formula prefixes including leading whitespace.
    Concurrent cacheable and uncacheable builds share bounded workers and waiters,
    and superseded page/filter/export responses cannot update the active view or start
    a stale download. The JSON Operator Guide now states explicitly that it downloads
    the full current snapshot and records the filters, while CSV contains the filtered
    findings. The complete Linux/Docker suite passes 2,885 tests with 25 skipped and
    one existing framework deprecation warning; a prior full-run timing miss in an
    unchanged asynchronous device-upload test passed five consecutive isolated runs
    before the clean full rerun. An additional 219 focused tests, the Hunt browser
    runtime regression, whitespace checks, and Python compilation pass. The refreshed
    local browser confirmed exact filtering and clearing, correct revision-bound CSV
    and JSON downloads, stale-revision rejection, no console errors, and unchanged
    database/WAL hashes across reads. The novice workflow returned PASS; its one-host
    fixture could not exercise visible multi-page navigation, while large-model paging
    is covered by server tests at 100, 1,000, and 5,000 hosts. The independent gate is
    CLEAR - DOCUMENTED DEVIATION: the exact complete model remains server-resident
    behind explicit construction, paging, worker, and export bounds, and legacy complete
    endpoints remain temporarily compatible during migration. This qualifies local
    development only. No exercise Range, deployment package, retained production
    evidence, or `main` was changed; Range and mission readiness remain separate gates.
  - [x] November 19 local follow-through. The R9 installer now waits up to two
    minutes for certificate-verified readiness, records exact ownership before a
    wait can expire, and can resume the verified empty app after either startup
    stage. Recovery preflight records temporary helper ownership separately and
    preserves unresolved receipts. A disposable copy with the original R9 images
    passed a controlled 40-second cold delay, interrupted Administrator setup,
    resume, recovery restart, normal sign-in, and exact evidence downloads.
    This installer rehearsal substituted service-manager commands.
  - [x] The multipage Hunt browser check passed with 60 synthetic hosts, three
    retained ports per host, and a fictional advisory index. The three pages held
    25, 25, and 10 distinct host groups. Back navigation returned the same groups,
    filtering covered the full view, and CSV exported 32 filtered hosts while JSON
    retained all 60. A stale revision was refused. Candidate matching associated
    the sample CVE with 120 services using metadata only.
  - [x] Initial Saved Network notes are optional for automatic and manual choices.
    Audit entries record the original scope choice and later scope edits still
    require a reason. Scan Profiles now loads its visible interface control,
    shares the read across task switches, and offers retry when discovery stalls.
    New Scan explains why Run now is disabled by a scope or access check.
    Chromium verified the matching and conflicting contexts, including a reviewed
    empty Global No-Strike list, without launching scans.
    The Linux regression run passed 289 tests with one skip and one existing
    dependency warning. Novice and backend checks and independent review cleared
    this local scope with the documented limitations. The unmodified VM 301
    installation and designated Range still need separate acceptance for these changes.
  - [x] Eighth bounded correction packaging completed for replacement transfer candidate
    `phase2-r9`, carrying exact application image
    `0.16.0-range-test-20261013-phase2-r5` from reviewed source commit `46fbf1d`.
    Update every packaged operator script and the air-gapped guide to the exact image and
    package identities, preserve the existing host-folder upgrade and rollback workflow,
    export NCT with the required Caddy image, and verify the immutable archive, Linux
    checksums, shell syntax, exact-image health/build identity, Hunt automatic loading,
    browser console, and package extraction before offering it for Range transfer. The
    exact image and its archive-loaded copy both report version `0.16.0`, build ID
    `0.16.0-range-test-20261013-phase2-r5`, source commit `46fbf1d`, and immutable image
    ID `sha256:24e5b47e425aa219febf32169ce973fed1e251713ec1888a6b573bfe5335c84c`.
    The exact-image Hunt page completed its automatic empty-data network-wide load with
    no console warning or error. 89 focused Range-script/operator-guide tests pass;
    every delivered shell script passes syntax validation. A fresh ZIP extraction passes
    its 22-file manifest, embedded image checksum, Linux line-ending, current-identity,
    and outer checksum checks. The final ZIP SHA-256 is
    `253b889b59c2c3bcc3a382fc45450a248b9eeebc057d66e4f9e35f149b1c3e37`.
    This remains a transfer candidate until it passes installation, sign-in,
    preserved-data, Range-host Hunt performance, rollback-readiness, and operator
    acceptance checks; it is not Range-accepted, mission-ready, or available on `main`.

### Deviation history

#### 2026-11-02 · Unified Evidence Library navigation index

Planned: combine retained Nmap/import and device evidence in a read-only, filterable
catalog, reusing existing storage metadata without request-time filesystem parsing.

Revised / Implemented: retain direct SQL reads for scan runs and individual import
observations (plus legacy and incomplete import records); add a disposable bounded
metadata-only device index in a protected temporary runtime directory outside the
retained evidence mount. Startup backfill and dirty-before-source-publication hooks
maintain a complete baseline; cache failure reports incomplete coverage and never
fails collection. No authoritative schema, evidence source, existing recovery
inventory or sealed package changes are needed. Import encounter analysis is
withheld when existing shared-byte analysis cannot preserve exact encounter context.

Reason: the current-device selector omits legacy and unprocessed records. Reusing
filesystem history on each page would violate the hybrid lazy-loading requirement.
Placing a cache under retained data would break exact recovery inventories after a
rebuild; the temporary runtime boundary avoids that incompatibility.

Impact / Follow-up: source-qualified encounter IDs, explicit missing/unknown states,
protected downloads and current authority checks remain. Direct file edits outside
supported publication paths require restart/reindex and are not silently discovered
by every filtered GET. Oversized/special/unsafe manifests remain visible unavailable.
Cache identity binds database instance and device root. The administrator source/code
viewer is separate planned work. Independent model/storage gate CLEAR - DOCUMENTED
DEVIATION; final usability/implementation gate recorded in dated completion history.


#### 2026-10-21 · Phase 6.1 Tier A summary export

Planned: Ingest the lowest-cost native Arkime summary export before higher-volume session correlation

Revised / Implemented: Accept one bounded, explicitly NCT-defined Summary CSV v1 with a fixed ordered header, explicit Network Scope, observation point, query window, bounding and query context, declared grouping/export/capture coverage, exact source bytes and separate immutable grouped receipts. Preserve counts as exact decimal text at the API/browser boundary and never add counts across files

Reason: No stable native Tier A Arkime export contract has yet been verified in the isolated Range. Guessing a native format or calculating completeness from aggregate rows would turn operator-provided context into an unsupported evidence claim

Impact / Follow-up: Native-format compatibility remains a separate gate. Recorded completeness is declaration-based and cannot be independently verified from the CSV. These rows do not create current hosts or services, prove an open listener, establish Last Seen, contact Arkime or feed downstream correlation yet, so Phase 6 remains partial

#### 2026-10-20 · Phase 6 initial passive intake

Planned: Begin Arkime support with the lowest-cost Tier A summary export

Revised / Implemented: Begin with a bounded manual Tier D Sessions JSON intake using an exact retained source, explicit Network Scope, sensor, query window and completeness declaration. Retain exact bytes in the Artifact Registry and publish immutable normalized session receipts only after whole-file validation. Do not ingest PCAP, contact Arkime, infer coverage, merge observations across imports or treat passive traffic as proof of an open listener

Reason: The isolated range validation produced a structured Arkime export, while no verified Tier A export is yet available. The retained Range file is not available on the development workstation, so the first adapter is checked against the documented Sessions API shape and representative fixtures without resuming the unstable range host

Impact / Follow-up: Tier A remains required and Phase 6 remains incomplete. This first slice is capped for interactive use, reports partial and unknown coverage explicitly, preserves overlapping observations separately and requires the retained Range export to pass a separate compatibility check before Range readiness or any high-volume, live API, correlation or timeline work

#### 2026-10-13 · Phase 3 Range recovery and clean-state acceptance

Planned: Recover preserved data through the guarded Phase 3 R3 path after identifying the stopped source container's HTTPS binding

Revised / Implemented: Read the binding from the stopped container's saved configuration and fail closed for missing, multiple, or invalid values. Preserve the exact schema-origin guard: the retained `phase2-r2` database remains ineligible for the supported late-phase2 recovery path. After the operator declared the retained NCT evidence and accounts nonessential, perform an explicitly authorized NCT-only reset and validate a fresh Phase 3 R3 install

Reason: `docker port` cannot report the binding of a stopped container, and the retained database came from a different schema origin than the reviewed preserved-data migration boundary

Impact / Follow-up: Clean-state Phase 3 R3 Range acceptance passed. Preserved-data migration from `phase2-r2` remains unclaimed. The running Range image is unchanged; the recovery-helper correction must be included in a future transfer package

#### 2026-10-13 · Phase 3 Range schema compatibility

Planned: Require unconditional equality between the recorded schema fingerprint and the live database before every version 4 to version 5 upgrade

Revised / Implemented: For version 4 to version 5 only, permit a mismatch solely when every present late phase2 maintenance group is complete and exactly matches the known SearchSploit cache, Artifact Registry backfill, or exact-content compaction definitions, and removing an allowed subset reproduces the recorded version 4 fingerprint. All altered, incomplete, unrelated, later-version, and otherwise unexplained drift still fails closed

Reason: The `phase2-r4` build legitimately created these maintenance tables after sealing its version 4 fingerprint. The first `phase3-r1` Range attempt therefore rejected supported phase2 state even though the migration guard correctly protected the saved database

Impact / Follow-up: `phase3-r1` is withdrawn. Version 5 now initializes all supported maintenance schemas before sealing its fingerprint. No Range fingerprint is rewritten and no retained maintenance state is deleted. The replacement requires a read-only stopped-database audit, a new exact package, guarded retry, preserved-data checks, and independent review before Range acceptance

#### 2026-10-13, reconciled 2026-10-25 · Phase 3.6 adaptive collection

Planned: Let Mission Environment guide collection and show relevant pivots

Revised / Implemented: The first slice required exact Saved Network associations and left manual targets and unassociated Saved Networks Unknown because no reviewed installation default existed. The later Scope & Safety Setup milestone introduced one explicit administrator-reviewed active Mission Environment scope. Every new Nmap and live device collection now displays and freezes that exact scope before contact, including manual, combined, Map-prepared, unassociated Saved Network and blank device selections. An optional reusable Saved Network association must match it. Missing, stale, prohibited or incompatible context blocks preview, package, schedule and contact with a visible reason. Arkime/Kibana guidance appears only when the tool is declared available and that exact scope declares available or partial coverage

Reason: Addresses, CIDRs, names, previous evidence and tool installation still cannot establish mission authorization. The active context comes only from the administrator's explicit reviewed Mission Environment choice and is rechecked immediately before contact. Requiring new work to retain that reviewed context closes an evidence-provenance gap without turning address matching into scope inference

Impact / Follow-up: This formally supersedes only the earlier manual/unassociated-Unknown rule. Historical evidence is never rewritten and may remain Unknown or unscoped. Authorized remains descriptive and does not grant permission; operator authorization and Global plus run-specific No-Strike controls remain authoritative. Device preview separates the scope used for live contact from any later evidence-assignment suggestion. Actual broader analysis adaptation remains separately gated

#### 2026-10-13 · Phase 3 Mission Environment authorization

Planned: Use Mission Environment declarations to guide collection and analysis

Revised / Implemented: The first slice stores and displays administrator-reviewed availability, coverage, authorization and blind-spot declarations. It does not grant permission, block scans, or change analysis. Existing authorization procedures and No-Strike controls remain authoritative

Reason: A durable, reviewable declaration layer must exist before it can safely affect network contact. Inferring permission from installed tools, addresses, names, targets or old evidence could authorize activity that an operator did not approve

Impact / Follow-up: Unknown is the default; Nmap-prohibited is derived into the blind-spot view; later reviewed gates must add scope-aware warnings/enforcement, adaptive pivots and Arkime/Kibana use. This is an accepted declaration-first deviation and Phase 3 remains incomplete until those gates pass

#### 2026-10-12 · Gate 7 shared storage

Planned: Make PostgreSQL or object storage a dependency for ordinary standalone NCT, or place SQLite behind a sidecar/network service

Revised / Implemented: Preserve embedded SQLite plus local content-addressed files for standalone and single-replica operation. Select PostgreSQL as the future multi-replica transactional authority and an S3-compatible immutable content-addressed object API as its artifact authority. Keep the profile disabled until implementation plus Gate 8 concurrency/failure testing passes

Reason: The approved offline package must remain portable and efficient. SQLite cannot safely provide multi-replica transactional authority through a sidecar, while a shared writable filesystem would leave artifact behavior tied to path and mount semantics. PostgreSQL supplies shared transactions and database time; the object contract supplies immutable conditional creation without making listing authoritative

Impact / Follow-up: Migration is offline into an empty target with a verified cold backup, exact artifact inventory, stable-ID preservation, a cutover receipt and no dual writes. Before the target admits a write, cut back to the unchanged source is allowed. After any target write, preserve the target and restore/reconcile through a separate reviewed generation; automatic reverse migration is not claimed. See `docs/SHARED_STORAGE_ARCHITECTURE.md`.

#### 2026-10-12 · Gate 6 scheduled occurrence controls

Planned: Treat pausing a schedule as a stop request for any occurrence that has not started its next chunk

Revised / Implemented: Define Pause future occurrences as a cadence control only. An already-created occurrence retains its complete frozen chunk plan and may continue; stopping that occurrence uses the scan cancellation path. Protect the cadence control with a monotonic control revision so worker progress cannot overwrite a concurrent pause. If ownership is lost after contact, later chunks remain blocked until an administrator verifies the former scanner stopped and records a reviewed closure; the ambiguous chunk never reopens

Reason: A durable occurrence is one authorized execution with one immutable plan. Silently changing or partly discarding that plan when the reusable cadence is paused would make the occurrence record disagree with what was authorized. Operators also need separate, explicit meaning for pausing future work and stopping contact already assigned

Impact / Follow-up: Schedule actions and the Operator Guide state the boundary. Reviewed closure records actor, reason and confirmation, cancels only unstarted chunks, clears exact recovery blocks and leaves future cadence paused. Tests must retain pause-race, recovery-closure and later-chunk blocking coverage.

#### 2026-10-12 · Kubernetes acceptance gate 5

Planned: Let the NCT application use a namespace-scoped read-only Kubernetes client

Revised / Implemented: Keep all Kubernetes credentials out of the NCT application. Run the optional reader as a separate bounded workload with a dedicated projected short-lived token, namespace Role and ServiceAccount; NCT consumes only its coarse sanitized status over a fixed internal service name

Reason: A token in the NCT web container would unnecessarily expand the consequence of an application compromise, and a sidecar could couple adapter failure to NCT Pod readiness. Kubernetes RBAC also cannot restrict list permission by labels, so application filtering alone cannot make a shared namespace least privilege

Impact / Follow-up: The first profile requires an NCT-only namespace. In a shared namespace the credential can technically list other Deployments, ReplicaSets and Pods even though the adapter requests fixed labels, validates the exact Deployment ownership chain and returns no identifiers or raw objects. Metrics permission is a separate opt-in. Local tests cannot prove target-cluster authorization, namespace isolation, API networking or Metrics API behavior; exact-cluster denied, timeout, truncation and no-metrics exercises remain required.

#### 2026-10-12 · Kubernetes acceptance gate 4C

Planned: Permit an ordinary image rollback after testing a candidate image

Revised / Implemented: Default to restore-based rollback. Direct rollback is machine-authorized only when the old image's own contract proves that it can both read and write the exact current schema version, uses the same evidence-layout contract, and shares the completed migration-plan digest. Changed or unknown compatibility preserves the candidate claim and restores the verified pre-upgrade backup into a separate empty qualified target

Reason: Commit `cb7453e` had no authoritative global schema-compatibility contract. SQLite `user_version` and a schema fingerprint can detect a difference but cannot prove semantic read/write compatibility, and the existing startup schema work spans multiple module-owned transactions. A new image cannot safely declare an old image compatible on its behalf

Impact / Follow-up: Application startup now owns a versioned schema contract and durable migration ledger, remains unready until migration completion, and fails closed on unreadable saved state. The Gate 4C administrator package binds exact images, builds, runtime identities, storage, backup, schema, registered evidence, counts, access checks and downloads. The foundation package cannot prove Kubernetes scheduling or CSI behavior; compatible and restore-required branches still require exact-cluster exercises. See `docs/KUBERNETES_SINGLE_REPLICA.md`

#### 2026-10-10 · Kubernetes acceptance gate 3C

Planned: Let the first single-replica web Deployment retain active scan and device-collection capability

Revised / Implemented: Make the first Kubernetes web profile analysis only: exactly one `Recreate` replica, forced local authentication, no API token or RBAC, all Linux capabilities dropped, and server/UI enforcement that disables Nmap, scheduled execution, SSH device contact and packet capture. Keep import, upload, saved-evidence processing, analysis and portable scan-package creation available. A later collection worker must receive a separately reviewed placement and minimum-privilege profile

Reason: Web replicas cannot assume mission-network reachability and must not automatically inherit raw-network privileges. Combining the first SQLite/PVC acceptance gate with active collection would hide a materially different security and placement boundary

Impact / Follow-up: The renderer requires one exact image digest and a matching passing exact-PVC qualification report from the same numeric user/group. The built-in guide, System Health, scan and device pages expose the analysis-only boundary. This does not block the standalone profile and does not establish live collection, Range, mission or multi-replica readiness. See `docs/KUBERNETES_SINGLE_REPLICA.md`

#### 2026-10-10 · Deployment architecture

Planned: Keep Kubernetes, external databases and server infrastructure outside the requirements for core offline use

Revised / Implemented: Preserve the standalone single-container profile while requiring new runtime, job, storage, identity, health and deployment designs to remain compatible with a future Kubernetes profile. The initial Kubernetes profile remains exactly one NCT application replica; multi-replica operation is blocked until cross-process leases, singleton-operation coordination and a reviewed shared database/artifact design exist

Reason: The user wants the full platform developed with Kubernetes capabilities in mind without losing disconnected-Range operation or forcing a cluster onto small deployments

Impact / Follow-up: Provider-neutral local health comes first, followed by an optional namespace-scoped Kubernetes adapter. SQLite volumes must pass lock, atomic-rename, `fsync` and WAL/SHM qualification; RWO alone is insufficient. Upgrades must prevent an older image from opening an incompatible newer schema. See `docs/KUBERNETES_ARCHITECTURE.md`

#### 2026-10-09 · Phase 0 rendered-browser benchmark

Planned: Run the same Chromium build inside isolated Linux benchmark containers

Revised / Implemented: Use one SHA-256-identified local Windows Chrome/Playwright build for every repeat. Keep each NCT app on a unique internal-only Docker network and reach it only through a disposable dual-network relay published on `127.0.0.1`; block every non-loopback browser request and record the app, relay, network, browser process tree and cleanup identities

Reason: No compatible browser image is installed locally and the NCT Linux test image contains no browser executable; Docker Desktop does not publish a host port directly from an internal-only network

Impact / Follow-up: Preserves isolated app/data/source execution and equal browser settings across revisions while clearly limiting the result to same-host Windows Chrome. The relay is not part of NCT or a deployment package. No Linux-browser, Range, GPU, human-workflow, production-scale or mission-performance claim is made; those remain separate gates

#### 2026-10-08 · Whole-network current device selection

Planned: Reuse Device History's newest records and its existing device-analysis cache

Revised / Implemented: Maintain a rebuildable SQL selector for every active supported device collection, rank only eligible verified summaries per device by retained completion/creation time and run identifier, surface selected integrity conflicts, then reuse one serialized private current-device analysis only when a read-only snapshot proves its exact admission, result, provenance, retained bytes, scope-observation, WAN, contract, and database inputs are unchanged

Reason: Device History's global 100-record window could hide an older distinct device, manifest filesystem time is not a stable evidence ordering contract, and the old cache returned a shared mutable object while omitting exact evidence, scope, and WAN inputs

Impact / Follow-up: Source authority and retained evidence remain unchanged. Formatting-only parsed-manifest changes do not affect selection, while raw manifest bytes still invalidate analysis reuse. Rollback writes are detected and repaired on startup. A damaged newest eligible record is visible rather than hidden by an older record. Cold cache builds are read-only, warm entries invalidate on every captured dependency and database replacement, and changing inputs retry once before a visible conflict

#### 2026-10-08 · Whole-network current-view performance

Planned: Persist the assembled network model as another reusable derived-result family

Revised / Implemented: Use one-entry, process-local serialized caches keyed by exact canonical descriptors, with per-descriptor single-flight builds and pre/post-build source validation. The current evidence view, current device analysis, and Map topology each retain their own exact dependency boundary while shared consumers reuse private serialized copies. Project Current Network host/detail pages from the complete exact-source model with revision-bound server paging

Reason: The assembled views combine immutable evidence with mutable analyst identity/OS choices, Saved Network labels, offline OUI data, and filesystem-backed legacy inputs. Persisting those mixed presentation models would create invalidation and migration authority that the evidence pipeline does not yet define

Impact / Follow-up: Evidence remains authoritative; unverifiable or changing inputs bypass reuse; restart, rollback, database replacement, selected evidence changes, OUI changes, and calculation-contract changes rebuild. Map and Current Network share one exact topology calculation. Current Network responses and browser work are bounded to 100 hosts while LFA and export retain complete-filter semantics. The backend still assembles the complete reusable model, and specialized Hunt, Reach, and Map payload paging plus representative large-installation benchmarking remain future scale work

#### 2026-09-27 · Phase 1

Planned: Add SQLite WAL/busy-timeout reliability controls

Revised / Implemented: Existing code already had WAL + 30s busy timeout; foundation work is focusing on eliminating repeated schema initialization and long/redundant write paths instead of re-adding WAL

Reason: Repository inspection showed WAL was already enabled at startup

Impact / Follow-up: Continue auditing storage modules for request-path DDL and lock-heavy patterns

#### 2026-09-27 · Phase 1

Planned: Cache Searchsploit enrichment by normalized service fingerprint

Revised / Implemented: First implementation caches the sanitized Searchsploit query keyed to the active Exploit-DB dataset identity

Reason: Current enrichment already deduplicates findings into normalized queries; persisting that boundary provides the same reuse benefit with less invasive change

Impact / Follow-up: Later canonical Service entities can reference this cache rather than replacing it

#### 2026-10-08 · Phase 1 candidate evidence

Planned: Use the dataset-scoped SearchSploit query cache as the reusable Hunt enrichment boundary

Revised / Implemented: Keep the query cache as an execution aid, but publish an immutable candidate assessment during new supported scan ingestion. The saved identity binds exact Nmap bytes, offline dataset metadata, and the SearchSploit executable digest; each uncached query must report the frozen database path. Hunt reads that saved result, while route/policy exposure is calculated separately from current retained context

Reason: Field report #38 required page reads to stop recalculating candidates, and review showed that cache warmth, failed commands, executable changes, or a mismatched configuration file could otherwise change or mislabel the same evidence

Impact / Follow-up: Existing cache entries use a new executable-bound namespace. Failed queries publish no result. Historical/manual adoption and reassessment against a newer dataset require future explicit operator actions and do not occur on Hunt reads

#### 2026-09-27 · Phase 1 entities

Planned: Establish canonical Host, Service, Network, and Device entities with normalized ingestion and correlation

Revised / Implemented: The initial internal slice implements explicit-scope IPv4/IPv6 address endpoints, TCP/UDP/SCTP transport endpoints, and immutable artifact-backed assessments. These are scoped endpoint identities and observations; they do not claim physical Host or Device reconciliation

Reason: Addresses can overlap across network contexts, and retained evidence does not yet provide a reviewed stable identifier and assignment rule for safely merging endpoints into physical systems. Existing Saved Networks are editable target selections, so they cannot provide canonical identity or automatic scope inference

Impact / Follow-up: Automatic scope inference and physical Host/Device reconciliation remain deferred. Whole-artifact assignment and correction semantics are reviewed and append-only. Manual imports and eligible finalized scans now use the server-side coordinator to atomically commit assessments, receipts, and immutable assignment links. The first read-only scoped evidence explorer is tracked under Phase 1 steps 3 and 13; it does not select current truth or infer device identity.

#### 2026-09-27 · Phase 1 ingestion wiring

Planned: Replace current import consumers with normalized scoped ingestion

Revised / Implemented: First expose an explicit, post-import, observation-level foundation workflow for manual Nmap uploads beside the unchanged legacy analysis path. Assignment creation, correction and retry remain separate recoverable operations. Administrators manage scope identities; analysts and administrators apply reviewed evidence context; viewers are read-only; authentication-disabled mode attributes changes to the local operator

Reason: Replacing current Analyze, Hunt, Reach and Map consumers in the same step would combine evidence-model migration with a new operator audit workflow and risk stable behavior. Exact observations also cannot be represented safely by the current hash-grouped import history

Impact / Follow-up: Temporary dual processing and storage are expected. Assigning a scope does not change current views. Automated scan artifacts, inference, mixed-scope partitioning, bulk migration and read-model replacement remain separate gates. The observation-level status/history API and UI must make incomplete processing recoverable without creating another observation or assignment root

#### 2026-09-27 · Phase 1

Planned: Nmap imports remain readable through the existing `/data/imports` path model while Artifact Registry is introduced

Revised / Implemented: New imports are stored in the canonical content-addressed artifact store; the raw-download guard was revised to trust either a verified legacy import path or the exact path registered for that SHA-256

Reason: CI exposed that the legacy download endpoint intentionally rejected paths outside `/data/imports`

Impact / Follow-up: Preserves existing download behavior while enabling deduplicated storage; legacy imports remain supported during migration

#### 2026-09-27 · Phase 1

Planned: Introduce Artifact Registry without changing existing import behavior

Revised / Implemented: Artifact Registry integration initially caused the existing raw Nmap download test to reject canonical artifact paths; compatibility validation was updated and the subsequent full CI run passed

Reason: Legacy endpoint assumed all imported XML lived directly under `/data/imports`

Impact / Follow-up: Treat legacy file-layout assumptions as migration compatibility requirements; no Phase 1 item marked complete until green CI

#### 2026-10-03 · Phase 1 delta detection

Planned: Classify evidence as `new`, `changed`, `unchanged`, `no longer observed`, or `not assessed`

Revised / Implemented: Begin with an explicit Record A / Record B comparison of reported service states for one scoped address; label one-sided receipts `recorded only in A/B`

Reason: Current Nmap receipts preserve reported protocol/port states, but target and port coverage may be unknown or incomplete and processing order does not establish observation chronology

Impact / Follow-up: Keep Phase 1 delta detection incomplete. One-sided receipts remain missing evidence, not disappearance or a newly present service. Current-state selection, Last Seen, automatic baselines and coverage-backed lifecycle labels remain separate gates

#### 2026-10-03 · Phase 1 delta coverage

Planned: Add lifecycle labels directly from existing Nmap assessment receipts

Revised / Implemented: Add a versioned coverage-receipt contract first; keep lifecycle labels blocked until records prove successful completion, non-overlapping collection order, confirmed host response, exact protocol/port inclusion and complete omitted-port accounting

Reason: Review found that requested `scaninfo` ports alone do not prove probe completion, host-level `extraports` were not retained, and multi-phase aggregate XML can mix host timing from one phase with completion time from another

Impact / Follow-up: Existing `nmap-endpoints:1` assessments remain readable as historical evidence and do not silently gain stronger claims. Reprocess a current assignment with `nmap-endpoints:2` to create coverage receipts. Ambiguous, incomplete and combined-phase evidence must explain why it is ineligible and resolve to `not assessed` when lifecycle classification is added

#### 2026-10-03 · Phase 1 persistent derived results

Planned: Introduce the common derived-result model after persisting additional analysis families

Revised / Implemented: Establish a minimal immutable result store and one verified Nmap base-analysis adapter before replacing any production cache read

Reason: Existing scan analysis reuse is keyed by file size, modification time and a local integer version. Device summaries and exposure reports have broader dependency and retention contracts that are not yet safe to generalize. Exact computation identity and atomic publication must be proved before migration

Impact / Follow-up: This deliberately introduces family/version identity and immutable input manifests ahead of the broader dependency-graph and analysis-versioning milestones. The first adapter contains only `parse_xml()` output for one verified artifact; run grouping, scope, provenance, overrides, enrichment and current-state claims remain outside. Existing production cache paths remain unchanged pending a separate quality gate

#### 2026-10-03 · Phase 1 production Nmap result migration

Planned: Replace the legacy size/modified-time scan-analysis cache in one step

Revised / Implemented: Migrate only authoritative finalized `nmap_scan` observations for each run's exact `scan.xml`; parse unregistered historical scan XML directly without caching until explicit backfill registers it

Reason: Finalized run-local XML may be a separate copy from canonical artifact storage, historical scans may have no registry observation, and page reads must not create evidence or perform implicit backfill

Impact / Follow-up: Every registered terminal-run analysis verifies both run-local and canonical bytes. Ambiguous, missing, changed or corrupt registered evidence fails explicitly. Per the user's direction that the verified store is the new supported method, disposable legacy cache rows and their table are removed during storage initialization; rollback code can recreate an empty table. Historical scan XML and provenance are not deleted. Unregistered historical files remain usable at the temporary cost of repeated full parsing and verification. Run grouping, scope, overrides, enrichment, provenance, current-state claims and foundation explorer reads remain outside this migration

#### 2026-10-03 · Phase 1 topology result migration

Planned: Reuse the production Nmap base-analysis payload in Map and device correlations

Revised / Implemented: Preserve the existing topology reader as a separate immutable result family while sharing exact scan-source verification and publication safeguards

Reason: The topology reader intentionally differs from Analyze presence semantics: directly substituting the base payload would remove assumed, down, or otherwise legacy-visible host records and change missing-value handling, ordering, and service defaults

Impact / Follow-up: Migrate only automated Map and device-correlation XML reads. Keep graph assembly, source context, device correlation, imports and existing record limits outside the reusable payload. Correcting legacy topology interpretation requires a separate evidence-semantics gate. Device-summary caching remains deferred until its multi-file and command-history dependency contract is defined

#### 2026-10-03 · Phase 1 device-summary result migration

Planned: Replace the device summary cache as one production change

Revised / Implemented: Stage the work: first extract a frozen snapshot calculation and internal verified adapter, then gate production reuse for finalized manual uploads before broader collected-device migration

Reason: Device summaries select among multiple ordered files, distinguish missing from empty history, consume semantic manifest fields, preserve full routes, normalize command history, and can race collection deletion. Manual uploads and active collections also use different Artifact Registry identities

Impact / Follow-up: Per the user's direction, every new manual upload now uses the verified method and cannot fall back to the old cache. A durable lifecycle authority moves from preparing to active only after the file, observation and atomic manifest are verified; deletion leaves a permanent marker before file cleanup. Existing historical, partial and multi-file device collections remain readable through their established path until an explicit adoption gate. Page reads do not create authority or backfill evidence. Full legacy cache retirement remains a later startup migration after those dependent paths move

#### 2026-10-03 · Phase 1 finalized SSH device-summary migration

Planned: Keep the old summary path available for completed multi-file collections until historical adoption is designed

Revised / Implemented: Make verified authority the only supported analysis path for every new completed, untruncated key-based or interactive SSH collection. Freeze configuration, raw-output and command-history roles with exact observations, ordered candidates, content identity and semantic inputs. Failed, timed-out, cancelled, expired or truncated collections retain their files but do not publish analysis. Historical collections retain history and downloads but return an explicit conversion-required status instead of running the old summary path

Reason: The user explicitly selected the verified method as the new way to operate and authorized retiring the old processing route. Silent fallback would allow a new collection with missing authority or changed bytes to bypass the evidence safeguards

Impact / Follow-up: Collection outcome and verification outcome remain separate. A completed collection whose local verification is interrupted stays completed, shows a verification conflict, and can retry locally without contacting the device or creating duplicate observations. The lifecycle row's single artifact fields remain a compatibility pointer to the selected configuration; immutable per-role child inputs are the complete authority for configuration, raw output and command history. Existing legacy cache tables and rows are preserved for rollback and future reviewed migration, but production reads and new collections no longer use or write them. Historical adoption and any later cache-table deletion require a separate non-destructive migration gate

#### 2026-10-03 · Phase 1 dirty-state tracking

Planned: Persist a mutable current/stale flag and propagate invalidation before dependency tracking exists

Revised / Implemented: Begin with a read-only calculation-contract status for the three reusable families already in production. Compare retained analysis version, output schema and declared settings to the running build's shared trusted contracts; label exact matches current, known mismatches stale and unknown or unreadable contracts unknown

Reason: A mutable flag can drift from immutable result metadata, and there is no reviewed dependency graph or worker capable of safely propagating or rebuilding dependent work yet

Impact / Follow-up: This is a partial Step 7 implementation and an early limited Step 9 dependency. Current means only that the calculation contract matches this build; it does not claim that evidence is recent, intact or current on the network. Dependency propagation, input freshness, scheduling and stale-only recomputation remain open

#### 2026-10-03 · Phase 1 dependency graph

Planned: Add graph tables and invalidation propagation before a worker and rebuild contract exist

Revised / Implemented: Begin with a read-only Inputs and source records drill-down derived from the existing immutable result manifest, input rows and exact artifact-observation links

Reason: The three production reusable families already retain direct input edges and provenance links. Copying them into a second graph can drift, while propagation has no reviewed scheduling or failure behavior yet

Impact / Follow-up: Treat a declared input as a direct calculation dependency and an observation link as provenance for that exact role, not another dependency. Verify the saved identity and rows before display; page roles and source encounters separately. Do not infer deleted provenance, inspect source bytes, mark results dirty or schedule rebuilding. This is partial Step 8; reverse impact, result-to-result edges, propagation and scheduling remain open

#### 2026-10-03 · Phase 1 reverse dependency lookup

Planned: Predict invalidation impact and propagate dirty state

Revised / Implemented: Add a read-only, indexed lookup from one verified input role to saved calculation records that declare the same input kind and exact identity

Reason: Automatic invalidation has no reviewed result-to-result graph, scheduling or rebuild behavior. Existing immutable input rows can safely expose recorded direct relationships without creating mutable graph state

Impact / Follow-up: Show verified direct relationships separately from unsupported saved-record candidates. Preserve repeated roles, page candidates deterministically, and validate each supported relationship against its saved computation identity and manifest. This does not predict that a changed file would invalidate an immutable result, inspect source bytes, traverse indirect dependencies, mark work stale or schedule rebuilding. Step 8 remains partial

#### 2026-10-03 · Phase 1 analysis versioning

Planned: Add global invalidation and selective rebuild behavior

Revised / Implemented: Add a read-only saved-calculation version inventory for the three migrated reusable families before defining durable rebuild jobs

Reason: Exact family, rule version, output schema and settings are already retained and classified, but no reviewed persistent-job contract can safely turn compatibility differences into scheduled work

Impact / Follow-up: Group exact retained contracts without merging differing settings, show Current/Stale/Unknown and bounded result drill-down, and keep malformed or unfamiliar groups visible. Counts describe saved calculations, not scans, observations, evidence freshness or jobs required. Other analysis families, invalidation, upgrade handling and selective rebuilding remain open, so Step 9 is partial

#### 2026-10-03 · Phase 1 persistent analysis jobs

Planned: Begin with bulk rebuilding from saved-version groups and automatic stale scheduling

Revised / Implemented: Begin with one explicitly requested durable job for the current Nmap base analysis of one authoritative finalized scan encounter

Reason: A version group can contain several encounters, an old result does not by itself authorize current processing, and bulk/automatic rebuilding needs dependency selection, batching, cancellation and partial-success rules that are not yet reviewed

Impact / Follow-up: Resolve the exact run, observation, digest, size and current calculation contract on the server; keep request identity separate from calculation reuse and encounter provenance; use durable attempt history, restart recovery, short atomic claims, source/authority rechecks and atomic job-result completion. Initially exclude topology, device summaries, historical unregistered files, bulk requests, cancellation, automatic retries and automatic stale scheduling. This is a bounded Step 10 implementation and an early limited Step 11 runner

#### 2026-10-03 · Scan History subnet grouping

Planned: Keep the global newest-25 record window and page older records outside subnet dropdowns

Revised / Implemented: Build a read-only catalog across retained scan metadata, group by each exact recorded canonical CIDR, and page scan rows inside that subnet's dropdown

Reason: Operators could not find older scans after global history paging, and Saved Network IDs could split the same subnet after rename, archive or recreation

Impact / Follow-up: This is a user-directed presentation and pagination correction, not canonical identity merging. Different prefixes stay distinct; scope, Saved Network snapshots, attribution, provenance and exact run actions remain per scan. Multi-subnet scans may appear under each exact recorded subnet with an explicit cross-target note. Host lists and invalid or missing legacy targets remain honestly labelled fallback groups. Catalog and row requests stay bounded and never open XML or artifact files

#### 2026-10-08 · Scan History large-data paging

Planned: Rebuild the subnet catalog and filter every group page from all retained manifest metadata

Revised / Implemented: Maintain a disposable normalized membership index and compact group summary in the scan database; synchronize current writes in their transaction, use pure-SQL dirty markers for writes made by rollback builds, repair those markers at foundation startup, and backfill existing manifests once

Reason: Field report #30 and code review showed that response pagination still performed O(total history) JSON decoding and grouping for every request. Persistent triggers that require a new application-defined SQL function would break older builds after rollback, so the derived index must remain backward-compatible

Impact / Follow-up: The index is derived and can be rebuilt; it never replaces or edits evidence. Exact CIDR, manual-host, legacy, missing-target, multi-group, provenance, and stable-cursor semantics remain unchanged. Tests cover migration, current updates, plain-SQL rollback writes and repair, deletes without foreign-key enforcement, legacy cursor paging, bounded routes, and fallback prevention. Other whole-network scale paths remain open

#### 2026-09-27 · Phase 1 storage

Planned: Replace historical duplicate files during migration

Revised / Implemented: Backfill creates verified canonical copies and checkpoints but retains every historical original; new finalized collections use atomic hard-link replacement with a copy fallback

Reason: Existing consumers still depend on run-local paths; deleting historical evidence requires a separate rollback and reference-recheck gate

Impact / Follow-up: Backfill can temporarily increase used space. Optional compaction remains unimplemented and disabled

#### 2026-10-04 · Phase 1 supported ingestion completion

Planned: Treat separate completed foundation features as a complete ingestion pipeline

Revised / Implemented: Finish one durable staged pipeline for currently supported Nmap and device evidence; keep scope-free calculations separate from scoped observations and require explicit scope where needed

Reason: Existing operator actions use different persistence, retry and status models, and planned passive collectors or physical-device reconciliation would expand this gate without a safe identity contract

Impact / Follow-up: Missing scope is Needs scope, never inferred. Preserve every completed stage when another fails. Generalize the existing single-process worker through additive, preservation-tested pipeline tables, then connect intake, current-state/Last Seen receipts and acceptance benchmarks. The copied legacy queue becomes a trigger-enforced read-only audit archive. All processes must cut over together; ordinary rollback is unsafe because older code cannot see post-cutover work and cannot write the frozen queue. Historical adoption stays explicit and passive collectors remain later phases. See `docs/DERIVED_RESULTS.md`

#### 2026-10-04 · Phase 1 automatic Nmap admission

Planned: Find new eligible work by scanning timestamps or all retained evidence after startup

Revised / Implemented: Mark only new participating manual Nmap observations and scan runs, then commit a frozen admission intent with the authoritative assignment or eligible scan finalization before the durable worker creates a job

Reason: Timestamp selection can silently adopt historical evidence, miss work across clock changes, or switch a retry to a corrected assignment or newer parser. Making immediate job creation part of evidence retention would also make a successful import, assignment or scan depend on queue availability

Impact / Follow-up: Admission intents preserve the exact source, scope decision, actor and processing contract while allowing queue admission after the source transaction. Startup and worker recovery examine only pending intents from explicitly marked sources. Historical rows keep the explicit Queue action; missing scope remains Needs scope; corrections create new intents and cannot redirect older work. This gate covers new manual and automated Nmap evidence only. Device intake, processing retries, current-state selection and Last Seen remain separate gates.

#### 2026-10-04 · Phase 1 automatic device-summary admission

Planned: Calculate verified device summaries while opening a page or silently adopt every active authority after upgrade

Revised / Implemented: Mark only new participating manual uploads and eligible SSH collections, freeze an admission intent when exact device authority activates, then calculate through the shared durable worker

Reason: Page-time calculation can race authority changes and makes navigation perform expensive work. Broad startup adoption would silently change historical processing behavior

Impact / Follow-up: Device summaries are scope-free reusable calculations. Their intents retain the authority revision, selection contract, semantic manifest and ordered exact inputs. Historical unmarked authorities keep their established on-demand behavior until a separate adoption gate. At this admission gate, failed or interrupted calculation required explicit local retry and never contacted the device; Gate 6 later supersedes that retry limit with one fenced recovery attempt from retained evidence. Normalized device observations, Network Scope assignment, physical-device identity, current-state selection and Last Seen remain later gates.

#### 2026-10-04 · Phase 1 latest supported observations / Last Seen foundation

Planned: Build a broad current-state model and exact Last Seen behavior after canonical entity storage

Revised / Implemented: First add a versioned, read-only selector for one scoped Nmap address that separately reports the latest supported source window and the last confirmed positive source window

Reason: Existing immutable receipts can safely order scoped Nmap observations by validated source collection windows, but they cannot yet prove physical-device identity, live state, exact per-service time, device-configuration scope, or disappearance

Impact / Follow-up: Identity remains Network Scope plus IP address. Only current unsuperseded assignments, the supported parser, successful completion and valid source windows may participate. Equal or transitively overlapping windows remain grouped; successful unknown-time records remain visible and block an unqualified latest claim. Every displayed observation links to its retained evidence. A later assumed or incomplete record cannot erase earlier confirmation. This completes only a nested Steps 13-14 slice; broader current state, physical-device reconciliation, device observations, service absence and exact Last Seen remain open. See `docs/ENTITY_FOUNDATION.md`

#### 2026-10-10 · Phase 1 current reported service state

Planned: Treat a selected latest record, upload time, processing time, or scan run ID as current network truth

Revised / Implemented: Add a versioned, read-only selector for one exact IP address in one Network Scope that determines the latest defensible source-reported state independently for each protocol and port

Reason: Current immutable Nmap receipts can prove source collection order and exact port coverage for a bounded set of successful records, but they cannot prove live status, physical-device identity, exact Last Seen, or disappearance. A later narrower scan must not silently inherit an older service state

Impact / Follow-up: “Current” in this view means latest defensible source-reported state only. Only current unsuperseded assignments, `nmap-endpoints:2`, successful completion, strict non-overlapping host collection windows and `nmap-coverage:1` may participate. Unknown, equal, touching or transitively overlapping windows remain unresolved. A latest record that did not assess a port produces Not assessed; it does not carry the older state forward. TCP, UDP and SCTP remain separate. Results use saved database receipts only: they perform no artifact reads, artifact-content hashing, XML parsing, backfill, job creation or writes. The candidate ceiling is enforced before stored JSON payloads are decoded. A hash of assignment identity metadata may bind paging to the same read-only selection revision; it never reads or verifies evidence bytes. Results are paged, revision-bound, candidate-capped and source-linked. Upload, processing and run order are display-only. Physical-device reconciliation, live truth, exact Last Seen and disappearance remain open. See `docs/CURRENT_REPORTED_SERVICE_STATE.md`

#### 2026-10-04 · Phase 1 scoped device observations

Planned: Normalize verified device configuration directly into a broad current-device model

Revised / Implemented: Add a collection-specific, explicitly scoped receipt stage after the reusable scope-free summary; reject mixed or unresolved routing contexts and retain configuration assertions separately from Nmap confirmations

Reason: The reusable summary is presentation-bounded, device configuration does not establish live presence or address time, and physical-device reconciliation does not yet have a reviewed stable-identity contract

Impact / Follow-up: Exact selected configuration bytes are verified before extraction. Append-only scope decisions, immutable interface/address receipts, atomic job publication, exact replay comparison and explicit coverage preserve evidence meaning. Missing or failed normalization preserves the completed summary. This completes a bounded nested Step 13 slice; physical identity, live status, broad current truth and exact Last Seen remain open. See `docs/DEVICE_OBSERVATIONS.md`

#### 2026-10-04 · Phase 1 storage

Planned: Enable optional exact-content compaction after verified backfill

Revised / Implemented: Add a separate administrator-confirmed action that replaces only reviewed exact copies with hard links to canonical content while preserving every logical evidence path and record

Reason: Independent adversarial review reproduced unsafe crash, journal, queue, path-substitution, recovery-integrity and confirmation-ownership cases during implementation; each case was corrected and retained as a regression

Impact / Follow-up: This is single-process maintenance. No second NCT process or external evidence edit may use the data directory during inspection, compaction or recovery. Files must share a filesystem and compatible security metadata; shared paths use canonical filesystem timestamps while recorded evidence timestamps remain. A durable recovery block stops all guarded evidence changes when safe repair cannot be proved. Estimated and measured savings are reported separately; automatic pruning stays disabled. See `docs/EXACT_CONTENT_COMPACTION.md`

#### 2026-09-27 · Phase 1 jobs

Planned: Use the future generic persistent worker

Revised / Implemented: Storage inspection uses one explicit background operation per application process, a persisted status/report and per-file backfill checkpoints

Reason: The generic worker is a later Phase 1 item; Settings must not hash evidence during page reads

Impact / Follow-up: Interrupted jobs are shown as interrupted and can be explicitly rerun; deploy with the existing single application worker until cross-process scheduling is implemented

#### 2026-10-26 · Phase 5 dual-Range deployment and 247_835th clean start

Planned: Upgrade both isolated Range installations to the sealed Phase 5 R1 package while retaining existing NCT data

Revised / Implemented: Install Phase 5 R1 as a clean NCT instance on both Ranges. The 247_42nd Range had no required retained NCT data and was started clean earlier in this deployment. On the 247_835th Range, the old version-6 scheduled-work state recreated unfinished work when the rollback build was started for its normal upgrade check. The packaged stopped-container recovery helper could not run against that older image because its required recovery module was absent. At the user's explicit direction, only `/var/lib/nct` and the `nct` container were removed; the controller and all non-NCT system files were left unchanged. Phase 5 R1 was then installed with a new database and administrator credentials

Reason: The saved scans and evidence on 247_835th were not needed, and continuing a one-off migration would have delayed Range testing while adding avoidable recovery risk

Impact / Follow-up: 247_835th is accepted only as a clean installation. It passed exact build and commit checks, HTTPS `/health`, an administrator-login check, and a stop/start persistence check. Build `0.16.0-range-test-20261025-phase5-r1` at commit `be92fb78e938adc3fced581629d4609ac0a43f6a` is running with restart policy `unless-stopped`. No claim is made that version-6 retained data can migrate through this package. During this installation the interactive administrator-password confirmation failed, so the operator completed the password reset directly and removed the secret content. That manual recovery did not reach the packaged launcher's normal container recreation step, leaving its temporary bootstrap path attached; deleting the path then prevented restart on the older Docker engine. The accepted Range therefore leaves a protected empty file at that exact path. This is a documented one-installation deviation, not a defect attributed to the launcher's completed path. A future package should make an interrupted password prompt easy to resume or clean up, and its stopped-container recovery must run from a helper image that contains the required recovery module

#### 2026-09-27 · Phase 1 reliability

Planned: Read-only storage inventory connection

Revised / Implemented: Extended the shared database helper with read-only mode

Reason: Full regression testing caught the initial inventory bypassing the shared lock policy

Impact / Follow-up: Inventory now retains the common timeout and connection handling; no inventory-time schema writes

#### 2026-10-27 · Independent on-demand update and recovery console

Planned: A signed-in operator uploads one offline update file, reviews validation,
updates NCT through a temporary independent GUI, and can recover without the main
application. Retain evidence, accounts, operator attribution and the terminal fallback;
define the matching Kubernetes controller contract before closing the design gate.

Revised / Implemented: The Docker/Compose adapter uses a trusted native host service
with separate launch-only and authenticated fixed-action sockets. Neither web container
receives Docker control; the console also receives no evidence mount. Short-lived
one-use handoffs, independent recovery codes, a private session store, exact
container/image/plan bindings, shared terminal/GUI maintenance locks and named fenced
helpers protect the boundary. Uploads are bounded while streaming, staged privately,
and checked before tagless image load. A versioned two-file gzip package carries its
checksum and exact tested source builds; existing terminal ZIP packages are deliberately
not executed by this GUI. Image configuration digests and loaded runtime IDs are bound
separately to support OCI image stores without overwriting installed tags.

Reason: The recovery GUI must remain usable when NCT fails. Uploading new host scripts
through the application would defeat that independence. Compatibility is checked by
the candidate's own schema gate on a consistent disposable SQLite copy, then checked
again cold; the older terminal preflight recognizes only schema versions 4/5/6 whereas
this foundation is on version 7. The one-time host installation therefore ships through
the reviewed full release. Live pre-installation work inspection uses a fixed trusted
script with SQL mode=ro and a writable evidence mount solely for SQLite WAL/SHM
housekeeping; an entirely read-only mount can reject a valid read when sidecars are
absent. Stopped immutable checks remain mounted read-only, and repair previews operate
on a verified disposable copy. The isolated HTTPS installer reproduced and verified
this distinction. Disposable Scan History index tables may rebuild; retained scan rows,
artifact identities and original evidence remain checked.

Impact / Follow-up: A durable phase journal, independently extracted cold backup,
inode-bound folder swaps and explicit quarantine preserve both backup-time and later
data. An older image is never started against replacement-modified data. Update,
restore and repair each require fresh account verification. A generation-bound final
restart releases only the update-owned pause and starts normal background services;
ordinary unfinished-work recovery gates remain. Restart replay preserves work produced
after release. Failed final readiness proves the exact writer stopped before recording
a new pause. Restore is explicit once post-release work may exist. Recovery controls
include diagnosis, backup verification, start/stop/restart, exact reviewed work repair
and safe summary export, without an arbitrary shell. Existing waiting scans survive
repair and interrupted contacts remain reviewable. The focused standalone GUI inherits
the NCT palette and normal Guide typography without duplicating the entire application
shell. Its latest-operation controls retain older private receipts/backups for
administrator-led recovery. Upload staging has explicit quotas and capacity checks;
backups and preserved evidence are not silently deleted.

Validation: Independent focused review passed 41 tests, including bounded chunked
requests, policy revocation, corrupt backups, interrupted folder swaps, ownership of
the pause, final-restart crash replay and failed-readiness fencing. Persistent isolated
Docker acceptance passed real NCT file intake, GUI HTTP upload, update, explicit
restore, a deliberately failing release's automatic cold restore, fresh sign-ins,
queued local analysis resumption, passive/storage worker availability and work repair
that preserved the waiting scan and all ordinary contact gates. Separate real HTTPS
installer acceptance passed bootstrap verification, on-demand stop, independent
service-process restart and one-use host recovery. Only systemctl was substituted;
an earlier interrupted volatile fixture and an intermediate test-harness error are
not accepted results. Novice browser review passed Graphite and Sage themes, normal
Guide typography, narrow screens, aligned headings and page scrolling. Full Docker
regression passed 2,181 tests with 21 skipped and one dependency deprecation warning.
Independent completion gate: **CLEAR — DOCUMENTED DEVIATION**, reviewed staged tree
`c2e47f207c7c165703d344311a39ba68e278d14a`. Reviewer independently reran the 41 focused
tests and verified both persistent acceptance result files. All earlier material
findings were resolved. The final roadmap-only edit records this clearance.

Limitations: This is foundation development acceptance for the qualified standalone
bind-mounted Docker/Compose adapter. The equivalent bounded Kubernetes Job/controller
and fencing contract is documented in docs/NCT_UPDATES_AND_RECOVERY.md and linked from
docs/KUBERNETES_ARCHITECTURE.md; its controller remains unimplemented. A real systemd
boot and exact Range storage/network/retained-data acceptance remain deployment gates.
No production evidence, Range installation, stable main checkout or deployment package
was changed by this development work.


#### 2026-10-27 · Full-package retained-data restart qualification and schema 8

Planned: Qualify the full offline release, including the independent console and
one-time host installation, against the exact retained Phase 5 R1 installation.

Revised / Implemented: Qualification found that two Scan History grouping rules had
changed under schema version 7. The first startup succeeded but the next restart
correctly rejected the changed fingerprint. Hold the package and introduce explicit
schema version 8. A transactional migration intent binds the original sealed schema,
its exact rule pair and all seven prior receipts. Retry accepts only that original
pair or the frozen target pair, reconstructs the original fingerprint, and rejects
unrelated changes. Rule replacement is atomic. Completion requires the exact target
pair for both fresh and retained installations; prior receipts are never rewritten.
Startup explicitly initializes the selected database rather than a captured default.

Reason: Loosening the guard or resealing version 7 would conceal an unrecorded schema
change and let an older image open incompatible data. The upgrade must be owned,
restart-safe and independently recoverable.

Impact / Follow-up: The full launcher qualifies only exact Phase 5 R1 schema 7 to
schema 8. Version 6 still requires a separately qualified staged bridge. An older
image must refuse upgraded version 8; rollback uses its untouched version-7 cold
backup. Focused independent schema review returned CLEAR — DOCUMENTED DEVIATION
with 67 checks passed. Full regression, exact-image retained upgrade, repeated
restart, old-image refusal and original-backup boot are required before sealing.
Real Range installation and real systemd boot remain separate acceptance gates.

#### 2026-10-27 · Full offline Updates and Recovery transfer candidate

Completed: Sealed `NCT-Full-Range-20261027-Recovery-r1.zip` (97,992,605 bytes)
from exact foundation source `0bd11969ffd81aad7cbc8335af755b80c9af0639`, build
`0.16.0-range-test-20261027-recovery-r1`. Application, independent pinned console,
Caddy, trusted one-time host setup, internal checksums and START-HERE instructions
are included in this single ZIP. No separate checksum download or Internet access
is needed for the included software; documented Linux host prerequisites still apply.

Validation: Production-release dependencies passed 2,205 tests with 21 skipped and
one dependency deprecation warning. Forty packaged/source bindings, exact archive
image identities, Python syntax, Linux shell syntax and line endings passed. The
real full shell launcher upgraded the exact Phase 5 R1 image over issuing-CA-verified
HTTPS while retaining its account, evidence, environment, mounts, ports, protected
empty bootstrap file and complete restart policy. Original containers remain stopped
with automatic restart disabled. The independently installed console passed handoff,
existing-account verification, final normal-service restart and automatic close.
Ordinary stop/start sign-in passed. The actual older image refused a disposable
upgraded version-8 database, then successfully booted its extracted original version-7
cold backup. A fresh version-8 instance also survived stop/start. Earlier staging
candidates remain unaccepted and must not be distributed.

The final ZIP passed fresh extraction and every internal checksum. The tested
pre-seal manifest is `fea4873b709a77072a7e332aa88fbed085d3e656bd5a478df5603c591cb984c1`;
the final manifest, including VALIDATION.json, is
`5347e29056ea3254b041b5197c80ef57c93eb42cad0011144c84a23a9b452a92`.
Removing only that added receipt entry reconstructs the tested manifest exactly.
ZIP SHA-256: `42e4ddb889e89c65f0994c6729d4567a2d18a1abffcb996c96e8bf0ebb91d38f`.
The receipt binds the full rehearsal and regression results to that committed source.
Novice instructions review: CLEAR. Independent final archive gate:
CLEAR — DOCUMENTED DEVIATION. The reviewer independently verified the ZIP, every
extracted file, both manifest identities, the embedded receipt and the zero-failure
production-dependency test report.

Boundaries: Locally qualified transfer candidate only; neither Range was changed.
The fixture substituted systemctl with the actual copied service process, excluded
only its administrative coordinator from peer checks, and used Docker port admission
instead of host ss. Real systemd boot and target Range storage, networking, sign-in
and operator acceptance remain required. The Kubernetes GUI updater remains pending;
this full package qualifies the standalone bind-mounted Docker/Compose adapter.
Stable main remains clean and unchanged. This roadmap completion is a separate
recording commit; the sealed image remains bound to the source checkpoint above.

#### 2026-10-27 · Phase 6.11 inverse exact-source service comparison — started

Add an on-demand Arkime Traffic Patterns comparison of latest defensible, same-scope
Nmap-reported open services against every destination receipt in one Sessions import.
Match exact destination address, transport and port before any traffic filters or
path paging. Show only “No destination traffic in this selected source,” separate
source windows and completeness declarations; never infer unused services, live
state, physical identity, capture blind spots or shared events. Summary groups and
unknown fields remain unsupported. Read-only bounded candidate pages use the existing
service-state selector and preserve uncertainty. The page must explain when a checked
candidate page contains no qualifying result, independently of later candidate pages.
Load only on explicit operator request and discard stale responses after selection
changes. No schema change, Range operation or sealed-package modification.
Architecture start gate: CLEAR — DOCUMENTED DEVIATION. Completion requires focused
semantic/paging tests, browser and novice review, regression and independent gate.

Implementation checkpoint: on-demand comparison, explicit static/page-flow table,
exact source and UTC context, Guide and How NCT Works are implemented. Later pages
carry a scope-bound candidate-membership revision and return409/restart guidance
if retained membership changes. Every page still selects the latest defensible Nmap
state in one read snapshot. Request ownership includes source, traffic request, task
activation generation and destination element. Independent focused review passed123
tests and host Node runtime checks: CLEAR — DOCUMENTED DEVIATION. Novice browser
review cleared filtering independence, paging, evidence labels, themes, normal Guide
text and headings; narrow screens retain horizontal table navigation. Full regression
and final completion recording remain pending. The sealed transfer ZIP is unchanged.

Completion 2026-10-27: the bounded inverse comparison is locally complete at source
`17af9e44ca0fbf1d1e85228fb2750c3c460abb26`. The full Docker regression passed
2,213 tests with21 skipped and one existing dependency deprecation warning. Host Node
runtime checks additionally verified later-page revision propagation, source replacement,
stale error handling and task-generation ownership. Independent focused review passed
123 tests and returned CLEAR — DOCUMENTED DEVIATION; novice browser review returned
CLEAR. Final browser recheck confirmed revised paging, exact source links, separate
UTC windows, static headings, page vertical scrolling and no console warnings/errors.
The isolated synthetic preview is available at127.0.0.1:18161 under Arkime → Traffic
Patterns; active collection is disabled. No schema, production evidence, Range,
sealed ZIP or stable main change. This is not the completion of all Phase6 correlation:
unknown destination fields/summary groups remain unsupported, each candidate page
reselects current retained Nmap reports, and no physical identity, live-state, complete
visibility, Last Seen or missing-service finding is created. The next broader downstream
work remains historical/service-change interpretation and supported cross-view reuse.

#### 2026-10-27 · Unified destination-port utilization — started

User-directed revision: replace separate primary path and missing-traffic displays
with one destination IP/transport/port table containing first/last reported packet
times, retained session rows, packets and bytes. Observed services do not require
Nmap; only latest defensible same-scope Nmap-open services may have a no-traffic row.
Unknown destination fields keep affected comparisons unresolved and remain visible
as separate observed groups. Totals are exact decimal text; missing totals remain
Unknown with known subtotals, and no-traffic counters/times are Not recorded. Keep
query/capture declarations, raw evidence and separate Nmap windows. No cross-import
merge, deduplication, live-state, utilization-capacity or continuous-activity claim.
One bounded union inventory and source/scope-bound revision protect paging. The
full-source table loads with the selected Sessions source; cached results survive
expression changes without repeating heavy work. Expressions apply explicitly to
collapsed individual-path and ranking drilldowns; they cannot manufacture absence.
Legacy inverse API remains compatible. Architecture gate: CLEAR — DOCUMENTED
DEVIATION from separate views at the user's request. Same-change Guide, How NCT Works,
semantic tests, browser/novice review and completion regression remain required.
No schema, Range or sealed-package changes.

Follow-up user direction: replace the primary first/last timestamp columns with
Recorded traffic span. This is the exact earliest-to-latest retained packet interval,
not continuous activity or summed session duration; gaps are explicitly explained.
Exact UTC timestamps remain in each row's details. Tests verify90-second/30-second
spans, zero and unknown formatting, large counter precision, and unchanged Not recorded
semantics. Novice duration review: CLEAR. Independent duration/cache review: CLEAR.
A failed fresh utilization request invalidates cached results so an expression redraw
cannot silently resurrect stale evidence. The first full regression passed2,216 tests
and caught one old Guide phrase expectation; retained-data wording was restored without
changing the new filter boundary. The affected analytics/UI checks pass; final full
regression completion remains pending. No sealed-package change.

Completion 2026-10-27: unified destination-port utilization and recorded traffic span
are accepted locally at source `b3f0caffca3d572f19547eb1f58ec626f6bee557`. Final full
Docker regression:2,217 passed,21 skipped, one existing dependency warning. Focused
analytics/UI checks passed122 tests; independent combined source review passed127,
duration-focused review passed4, and host Node runtime checks passed stale-response,
revision, failed-cache, zero/unknown duration and large-counter precision cases.
Independent final gate: CLEAR — DOCUMENTED DEVIATION. Novice combined-table and
length walkthroughs: CLEAR. Browser confirmed1m30s/30s spans, exact UTC row details,
Not recorded versus Unknown/known subtotal, separate Nmap evidence, numeric paging,
static headings, page vertical flow and an empty error/warning log. The user-requested
single primary table replaces separate primary displays; full-source totals remain
independent of expression-filtered path/ranking drilldowns and that boundary is explicit.

No schema change, production evidence, Range operation, stable main update or sealed
transfer-package modification occurred. The existing Recovery-r1 ZIP does not contain
this later development milestone and retains its previously recorded checksum. Range
installation, real systemd acceptance and Kubernetes GUI updating remain separate gates.

End-of-session handoff: at the user's request, stop after this milestone, commit/push
all verified work to foundation/evidence-engine-v2, then request normal PC shutdown.
The synthetic loopback-only preview uses the persistent nct-phase6-comparison-preview
volume and has active collection disabled. After Docker Desktop is running next session,
`docker start nct-phase6-comparison-preview` resumes the local18161 preview. Pending
roadmap work remains pending; this completion does not close all Phase6 integration.

### 2026-10-29 — Range application upgrade resumed (in progress)
Verified the sealed Recovery-r1 ZIP and supported Phase5 R1 source live. Full bootstrap check stopped without application changes because the offline host has Python 3.6; recovery requires 3.9+. At user direction, defer recovery-console setup/testing and perform the packaged application-only upgrade. Existing standard runtime/authentication matches the launcher. Preserve cold backup/accounts/evidence, verify target readiness and backup extraction, and fence the retained old container before acceptance. No host Python replacement or sealed-package modification. Target acceptance remains pending.


Range deviation: first application-only attempt failed to create a worker thread and automatically restored the verified pre-upgrade database and original container. Isolated candidate thread test failed under the old Docker default profile; existing deployment already used a compatibility security setting, and the candidate passed under that exact existing setting. Reviewer cleared preserving the original policy in a separate operational staging copy; only its launcher line changes. Sealed ZIP and original extraction remain untouched. Retry in progress; no host security policy or Python replacement. This identifies a launcher runtime-preservation regression for a future correction.


Range application-only result: guarded retry completed successfully with the original deployed compatibility setting retained. Issuing-CA verified HTTPS reports exact Recovery-r1 build/source and healthy readiness before and after application restart. Upgrade inventory checks passed; independent extraction verified all 48,206 backup files by size/SHA256 with zero mismatches; saved accounts 1→1 and scan records 13→13. Retained old container is stopped with automatic restart disabled. No accounts/passwords reset and no evidence wipe. Original ZIP/extraction preserved. Existing-account browser sign-in remains operator acceptance pending because workstation is locked; no claim of full analyst-workflow acceptance. At user direction, host Python remediation and recovery-console installation/testing remain deferred. The sealed ZIP excludes the subsequent unified Arkime utilization milestone. Future packaging must preserve all existing runtime settings, including compatibility security options, rather than reconstructing a partial default runtime.

### 2026-10-29 — Upgrade runtime preservation correction started
Make preservation of the installed container runtime mandatory for terminal application upgrades, independent of recovery-console bootstrap. Use a standalone Python 3.6-compatible helper; preserve security options, mounts, environment, command and full restart policy, replace only image/release identity, and fail before stopping for unsupported networking or a mismatched Docker connection. Verify a freshly extracted cold backup before replacement starts. Keep original restart disabled after success and restore it only on verified rollback. Fresh-install defaults, sealed packages and running Range are untouched. Independent design gate: CLEAR — DOCUMENTED DEVIATION. Completion requires meaningful behavior tests including old-Python execution and isolated Docker acceptance.


Completion — upgrade runtime preservation: terminal upgrades now always use the standalone runtime adapter instead of fresh-install launchers. Original security options (including existing legacy compatibility), mounts, startup command, environment, port bindings and restart retry limits are retained; release identity comes from the replacement image. Preflight checks the local Docker daemon identity and rejects unsupported custom endpoints, implicit volumes and automatically assigned ports before stopping. Independent cold-backup extraction is mandatory. New receipts preserve the original restart policy for later rollback; older receipts retain the stored container's current policy with an explicit warning. Failed candidates are fenced and stopped before restore; an unhealthy restored original is still stopped even if fencing fails. Executed immediate/later rollback tests verify restored bytes, preservation of newer evidence, policy ordering and refusal on inventory mismatch.
Validation: full regression run 2,230 passed, 21 skipped, one existing dependency warning (404.86s). Subsequent final review refinements passed all 77 affected tests, independently rerun by the reviewer; these cover the added rollback receipt/failure paths and built-in guidance. Actual Python 3.6 execution passed. Real disposable Docker acceptance passed for both default security settings and the existing compatibility setting, including mounts, restart retry count and release identity. Independent gate: CLEAR — DOCUMENTED DEVIATION, no material findings remaining. Built-in How NCT Works and operator runbooks updated. This is foundation-only source for the next package; sealed ZIP, running Range and stable main remain untouched. Full updater/recovery installation remains deferred. Local Docker Desktop testing was restored by preserving its stale IPC-only folder and letting Docker recreate the connection; no reset or container/image/evidence deletion occurred.

### 2026-10-29 — Recovery interpreter selection started
Resolve recovery bootstrap's dependence on the host's default Python by selecting and pinning an explicit, separately installed Python 3.9+ interpreter. Invalid explicit choices fail without fallback; all bootstrap calls, service startup and emergency instructions use the same validated executable. System Python is untouched. Verify protected-service accessibility and required host modules before changing NCT. This development slice does not supply offline vendor Python packages or qualify the console on the old Range Docker engine; those and actual systemd/Range acceptance remain separate gates. Do not inherit the application's unrestricted compatibility setting into the independent console. Reviewer design gate: CLEAR — DOCUMENTED DEVIATION.


Completion — recovery interpreter prerequisite: bootstrap selects a separately installed Python 3.9+ runtime, honoring an explicit absolute NCT_RECOVERY_PYTHON without fallback on failure. All Python calls, including nested terminal upgrade helpers, use the validated selected executable. Service startup pins the resolved executable, with systemd path escaping; printed emergency access uses safely quoted exact arguments. Required standard modules and actual host modules are imported read-only before image loading or state changes. Home-directory interpreter paths hidden by ProtectHome are refused. No system-Python replacement, console permission expansion or automatic runtime download occurs. Built-in How NCT Works and package/operator instructions explain the requirement.
Validation: latest affected recovery/installer/operator regression 202 passed, one existing dependency warning (48.51s); independent reviewer subset 87 passed. Actual Python 3.9 selected the runtime and imported the host modules. The isolated real HTTPS installer fixture passed independent service start, application handoff, existing-account verification, on-demand console stop, durable service restart and host access-code recovery. Independent receipt verification confirms web containers lack Docker socket access. Its systemctl action is substituted, so this does not prove actual systemd boot. Reviewer final gate: CLEAR — DOCUMENTED DEVIATION for this prerequisite milestone only. Offline vendor Python provisioning, console compatibility under its intended restrictions on the older Range Docker engine, exact updated transfer package qualification and target systemd/console acceptance remain open. Running Range, sealed ZIP and stable main were unchanged.

### 2026-10-29 — Restricted recovery console compatibility started
Read-only target media inspection found vendor Python 3.9 packages on existing offline media. A disposable exact old console-image thread probe under read-only root, dropped capabilities and no-new-privileges failed on the older Docker engine. No application restart or host installation occurred. Develop a separately identified minimal musl-based console image, preserving the existing restrictions and independent immutable pin. Reproduce the specific clone3 permission-denial failure locally and compare the glibc control with the new console; this is not a full old-engine simulation. Require a distinct-console real HTTPS installer/handoff/recovery exercise. Actual target thread/HTTPS qualification after transfer remains open, and the original sealed image/tag/ZIP must stay unchanged.


Completion — restricted console development: added Dockerfile.recovery using a pinned official Python Alpine base digest and fully pinned requirements-recovery.txt, with only recovery_console, update_transport and update_ui modules. The local amd64 development image nct-recovery-console:local-musl-20261029-r2 has immutable identity sha256:f243426c740bf3c8874a9ebd3ba7cef1618c0489425fecf0fbf5dcde4dc93889. It passes imports/thread creation with read-only root, all capabilities dropped, no-new-privileges and network disabled under an explicit clone3-permission-denial reproduction; the sealed glibc console fails under the same constraints. The fixture preserves the upstream Moby default rules and changes only clone3's errno from 38 to 1. Upstream source https://github.com/moby/profiles/blob/main/seccomp/default.json has SHA256 6416b47770785a41ac59073cdc77d9fe98517df2799dc83ef207e622de3053f6; test profile SHA256 6cbb26d1cbcf67d01acae4a38c2a97a0a64ecfe6f1dd4c48c3725199bdca9153. This reproduces one syscall behavior, not the complete old Docker engine.
The separate-image HTTPS installer fixture passed handoff, existing-account verification, console shutdown, independent-service restart and host access-code recovery. It asserts the exact distinct console ID and absence of Docker/evidence mounts from the console. The first attempt encountered a local fixture port collision; cleanup now waits for the second console shutdown as well, and the fresh isolated retry passed. Latest affected tests 64 passed with one existing dependency warning. Reviewer independently confirmed the receipt, pinned image and restriction reproduction: CLEAR — DOCUMENTED DEVIATION. Local proofs are under artifacts/NCT-Recovery-Console-20261029 and the isolated named acceptance volume. The development image uses a short prior source checkpoint and is not an operational release; a future transfer must bind the committed recipe/dependencies/code to a full source ID and repeat acceptance. Actual target engine, approved offline Python installation, real systemd boot and new transfer package remain open. No running Range application, host Python, security policy or original sealed package was changed.

### 2026-10-29 — Full Recovery-r2 transfer preparation started
Prepare a new immutable full offline package from committed foundation source, including current application features, runtime-preserving terminal upgrade, dedicated restricted recovery console and selected-Python bootstrap. Preserve the earlier ZIP. Extend exact-source qualification to current Recovery-r1 schema8 alongside Phase5 R1 schema7. Each path must independently pass the same staged manifest/images, source identity/ledger/fingerprint checks, preserved accounts/evidence/runtime, verified backup boot, HTTPS sign-in and console handoff before sealing. Package acceptance must bind both paths, not just a single successful receipt. Offline vendor Python installation is documented separately; actual Range/systemd/old-engine acceptance remains pending transfer. No target deployment or main promotion is authorized by local package acceptance.

Preparation review: the initial candidate passed both complete package paths, including schema8 data actually migrated from the exact schema7 release. Reviewer caught a standalone-checker registry dependency and missing fail-closed receipt coverage; both were corrected before those runs. Novice review then caught an emergency command selecting default Python and ambiguity around already-installed helpers. Instructions now use the pinned printed command and exact UI labels. Existing recovery state, configuration, console, service or occupied setup paths are refused before image loading or application changes. Existing-helper upgrades remain outside this package's qualified bootstrap; no receipts are overwritten. A revised committed candidate must repeat both package paths before sealing. The earlier acceptance does not qualify changed payloads.

Old-engine compatibility correction: Docker 18.09 lacks the CLI pull-policy option used by maintenance helpers. Helpers now use the existing local Engine create interface, which cannot download missing images, with the inspected immutable image ID. Fixed reviewed mount/read-only/network-none/entrypoint/environment and restart settings are preserved; unknown options are refused. Bounded attach, explicit exit-code validation and stop-proof cleanup remain required. Missing-image, nonzero-exit, timeout, refused-stop and unsupported-option tests pass; a real local daemon proved create/output/cleanup. This is a scoped compatibility correction, not a Docker upgrade or target qualification. Both intermediate package paths passed, but final source/images must be rebuilt and exercised again. Full regression before this correction: 2,267 passed, 21 skipped; latest affected helper/recovery/package subset: 94 passed.

### 2026-10-29 — Full Recovery-r2 transfer candidate complete

Sealed `NCT-Full-Range-20261029-Recovery-r2.zip`, 121,479,037 bytes, SHA256
`1463616f8e222d09fd00714193c4672cf3f56a249666e6e9f17545058424bbcb`.
Release build `0.16.0-range-test-20261029-recovery-r2` binds application and distinct
recovery-console images to full source `54aa0df9cbc7dd30cb68adbaf21a055761776b5c`.
The ZIP contains all application/console/HTTPS images, host setup and recovery tools,
START-HERE instructions, checksums and both exact-source acceptance records. Vendor
operating-system packages are not included. The prior Recovery-r1 ZIP retains its
original SHA256 and was not overwritten.

Both final staged-package paths passed against tested manifest
`7a8910094cc81f56c8e73e5e4cd49b16a585216a3b6777bbb9692edce857ae87`:
exact Phase5 R1/schema7 and exact Recovery-r1/schema8. The schema8 fixture first
created its account/evidence under Phase5, then migrated through exact Recovery-r1,
preserving completed migrations 1–7 and the independently recorded step 8. Each path
proved retained account/evidence/runtime/bootstrap mounts/restart policy, independently
verified backup and original-image backup boot, issuing-CA HTTPS, console handoff,
existing-account verification, console shutdown and application stop/start. Fresh
schema8 boot/restart and old-image refusal of schema8 were also exercised. Final
helper changes passed 96 affected tests and 109 tests in the exact release image.
The prior full regression passed 2,267 tests with 21 skips and one existing warning;
it preceded the narrow host-helper compatibility correction, which received the
affected and real-daemon checks above.

Independent review verified all 42 source bindings, three archive image configuration
digests/build identities, all 46 manifest-listed files in the ZIP and fresh extraction,
the exact aggregate/embedded receipts and both source histories. Final manifest:
`2d7836f501454686fcfde1272631aa89ea7ebb2dc81228c50908b1bf85c0d9f1`.
All extracted shell scripts passed syntax checks. The final restricted console
passed the specific clone3-permission-denial thread/import reproduction; this does
not simulate the entire older engine. An earlier final fixture was safely refused
for its overly long disposable socket path; a shorter fresh fixture passed without
changing the payload. Novice instructions gate: CLEAR. Independent transfer gate:
CLEAR — DOCUMENTED DEVIATION.

Status: locally qualified transfer candidate on foundation only, not promoted to
main or installed on the Range. Next target gate: provision separately installed
vendor Python 3.9+ from trusted offline media, validate the exact images on the actual
older engine, then verify real systemd, approved network access/trust, existing-account
sign-in, retained evidence and independent-console recovery. Local fixtures substitute
systemctl with the actual copied host service running as a process and explicitly
record actual Range/systemd acceptance as false. No target data, security settings,
host runtime or running application changed during package preparation.

Transfer checkpoint: the VM console's full-file transfer immediately returned an
undefined error for the 121,479,037-byte ZIP, while its tiny checksum transferred
successfully. Two smaller binary parts transferred successfully and were joined
using exclusive creation, preserving existing packages. The target-side combined
ZIP has the exact sealed size/SHA256 above and passes ZIP content verification.
This supports a size-related transfer limitation; the service's exact limit was
not established. The workaround changes transport only, not the release payload.
Package transfer is complete; no extraction, installation, host prerequisite change
or application restart occurred. Actual Range/recovery-service acceptance remains
open. Private operational evidence retains the terminal verification screenshot.

### 2026-10-29 — Recovery-r2 target installation started

User authorized installation after intact transfer. Fresh extraction verified the
sealed manifest. Live retained Recovery-r1/schema8 is healthy with 1 account, 13
scan records and 176 registered artifacts; original runtime and system-Python binary
identity are recorded privately. No recovery helper is installed. The actual Docker
client is 20.10.7 and server 18.09.1; earlier descriptions conflating client/server
versions are corrected here. The local-only helper adapter remains appropriate.
Read-only matching vendor media supplies the separate Python 3.9 prerequisite.
Independent transaction review cleared exactly four signed additive packages from
offline-only repositories with signature checks enabled and weak dependencies
disabled. Preserve system Python and verify it remains unchanged. Exact old-engine
console restrictions, bootstrap preflight, cold backup, retained accounts/evidence,
real systemd, HTTPS and recovery sign-in remain target acceptance gates; no success
is inferred from package or prerequisite qualification.

Target prerequisite deviation: four signed vendor packages installed Python 3.9.13
additively; platform Python binary SHA256 and installed platform packages remain
unchanged. The real minimal host exposed an interpreter-selector packaging error:
it imported nct_update_work, whose app.scan_work_recovery dependency exists only
inside the application image. Workspace-based fixtures had masked that boundary.
Correct the selector to import the stdlib host service only; the work adapter stays
in the application image and is separately checked there. A new isolated-host test
copies only host scripts, removes PYTHONPATH and runs outside the repository.
Affected selector/package/helper tests: 56 passed. Reviewer design gate:
CLEAR — DOCUMENTED DEVIATION. Original sealed ZIP and extraction remain unchanged;
a separate operational staging copy changes exactly this one line, records original
and corrected script SHA256, and maintains its own manifest/patch receipt. App and
console images remain the sealed source54aa0df images. Actual Python3.9 host check
and retained-image adapter check passed; original system Python and running NCT
identities are unchanged. Do not describe the operational installer as byte-identical
to the sealed ZIP or silently modify that ZIP for future transfers.

Recovery-enable interruption: the terminal application upgrade reached exact R2,
but the new host helper's 8 MiB generic output bound rejected the real retained
evidence inventory before the recovery-enable backup or replacement was created.
Its attempted reconciliation encountered the same limit and correctly left NCT
stopped. The saved operation has no candidate, no verified helper backup and no
candidate-write flag; the separate terminal upgrade backup remains preserved.
Develop a fixed 64 MiB bound only for trusted maintenance-helper attach output,
retaining the generic 8 MiB bound, timeout, temporary-file capture, final combined
stdout/stderr bound and stop-proof cleanup. Large-output/default-refusal/ceiling/
timeout and affected recovery tests: 65 passed. Reconcile the saved operation under
the maintenance lock and require account verification before collection release.
Review continuation of launch-socket installation separately rather than rerunning
the one-time installer over existing helper state. Original and corrected host
scripts, operational patch hashes and interrupted receipts must be preserved.

Recovery continuation implementation: the shared first-install transaction now
supports an administrator-reviewed continuation after the earlier operation has
been reconciled and an existing account verified. Preserve the earlier receipt,
create a new operation, verify a new cold backup and reuse the same replacement,
evidence/account verification and rollback. No existing service, configuration or
console is recreated. Exact release/runtime and console mount checks repeat under
the maintenance lock before any journal or stop. Affected tests: 55 passed;
independent reviewer: 39 focused tests passed. Fresh installation and injected
interruption/reconciliation/continuation each passed real HTTPS, account handoff,
console shutdown, helper restart and emergency access on isolated persistent Docker
fixtures. Their systemctl is substituted; actual target acceptance remains open.
Reviewer gate: CLEAR — DOCUMENTED DEVIATION, conditional on actual prior-account
verification before target continuation. Target R2 is running with retained evidence
verified; collection is paused pending that check. Do not claim console setup or
target acceptance complete yet.

Target continuation compatibility correction: the exact under-lock guard refused
before journaling or stopping NCT. Twelve read-only Docker inspections proved that
only the outer Mounts array order varied; all full mount records and other guarded
runtime sections were identical. Compare sorted complete mount records for this
stale-preflight check only, retaining duplicates, every field and all strict console
mount checks. Do not normalize environment, command or permission ordering. Add
permutation acceptance and changed-source/type/RW/extra/duplicate refusal tests.

Target continuation checkpoint: the corrected guard passed and the new independent
operation reached `awaiting_sign_in`. Its new cold backup and retained-evidence
verification both passed. The running application reports exact Recovery-r2/source
54aa0df over CA-verified HTTPS; `/health/readiness` returns `ready`. Read-only database
counts still match the pre-install baseline: 1 account, 13 scan records and 176
registered artifacts. All 48 operational-manifest entries verify. Both retained
application containers are stopped with restart disabled. The independent console
retains its read-only root, dropped capabilities, no-new-privileges setting and
restricted mounts; the real host service is enabled and active.

Acceptance remains in progress: the analyst workstation locked before the NCT GUI
launch and fresh final account-verification check. Collection remains deliberately
paused pending that check. Final activation restart, ordinary restart persistence,
historical-evidence browser inspection, host-service restart/emergency-access check
and on-demand console closure remain open. Do not treat this checkpoint as completed
Range installation or as an exercised GUI update/restore. Private target receipts
and screenshots retain the exact operation, backup and verification details.

Target setup completion checks: NCT's own Updates & Recovery button opened the
independent console. The operator verified the existing account; the durable setup
operation reached `complete`, performed its final activation restart, removed its
update-specific collection pause and restored the original `unless-stopped` policy.
CA-verified build/readiness checks passed. With no unfinished work present, an
ordinary NCT restart passed and counts remained 1 account, 13 scans and 176 artifacts.
All 48,205 retained non-database files were rehashed against the cold snapshot with
zero changes. Original runtime settings match apart from the reviewed launch socket,
its environment variable and container identity/operation metadata.

The real host service restarted successfully using the separately installed vendor
Python 3.9. A fresh host-issued access code reopened the independent console and the
same completed receipt without relying on NCT's launch button. Returning to NCT
stopped the console again. Retained Scan History groups and a completed scan's
details, source context and evidence links remained visible after restart.

Browser acceptance limitation: the representative XML download failed in the Range
Chrome browser with `Failed - Network error`, including one Resume attempt. Bounded
NCT logs showed successful history/detail requests but no corresponding artifact
request or application error. The bounded logs do not establish whether the artifact
request reached NCT or where the download failed. Evidence is intact,
but a successful browser download is **not verified**. Keep this follow-up open and
do not claim unrestricted Range readiness. A later GUI package apply, backup restore
and unfinished-work repair also remain separate live-Range tests; this installation
does not claim to have exercised those actions against retained Range evidence.

Download follow-up isolation: the exact installed image's artifact resolver was
executed with the retained manifest, without initializing application storage or
performing a network request. It resolved the selected XML as `application/xml`;
its 210,344 bytes and SHA256 match the pre-update snapshot. This confirms the file
binding and preserved bytes, not authenticated HTTP transfer or browser saving.
Independent installation/core-recovery gate: CLEAR — DOCUMENTED DEVIATION, with
the browser-download qualification and later live update/restore/repair tests open.

### 2026-10-29 — Scan History evidence-download correction started

The history-details renderer creates artifact links but does not bind the existing
authenticated fetch/Blob download handler. Active-scan and finalized-discovery
renderers do bind it. Correct the history binding and exercise the actual
open-details/click/reopen flow, response filename, download preparation and failures.
Novice review also found that the shared download handler reports through the hidden
scan-builder status. Keep preparation/errors beside the selected evidence links,
using existing theme/status styling and ordinary body typography. Explain the save
path in operator guidance without claiming the browser saved a file. Completion
requires focused runtime tests, isolated browser download/checksum verification and
independent review. Preserve the installed Range and sealed packages; a local fix
does not close the separate Range browser-download qualification.

Development completion: history details now bind each new evidence link to the
existing authenticated fetch/Blob path, including reopening details. Preparation,
HTTP failures and connection/body failures appear in a nearby themed live-status
message instead of the hidden builder. The guide and built-in README explain saving
without claiming disk-save success. The new runtime reproduction failed on the
missing binding, then passed for server filenames, delayed Blob cleanup, 401/404,
network/body errors and reopening. Node artifact and queue suites passed; focused
Docker checks passed (85 primary checks; independent reviewer ran 90 including README
coverage). Two Node wrappers skipped in Docker were executed separately on Windows.

An isolated authenticated browser saved the XML with its server-provided filename;
downloaded SHA256 matched the fixture. Reload/reopen downloaded again. Temporarily
withholding only that fixture file produced visible inline `Artifact not found`,
then the fixture was restored. Graphite and Sage at 980px with guide open/closed
passed feedback/guide readability checks. The novice and independent reviewer cleared
the download workflow. Existing navy responsive history cards under Sage were found
to miss theme overrides; that cosmetic issue is the next separate correction.
Gate: CLEAR — DOCUMENTED DEVIATION. Foundation-only; no Range code, evidence, sealed
package or stable main changed. Actual Range browser saving remains to be verified
after a separately transferred update containing this fix.

### 2026-10-29 — Responsive Scan History theme correction started

Novice and independent browser review found fixed navy responsive history-card
backgrounds and dividers under the Sage palette. Replace those local fixed colors
with the established shared surface/line tokens and legacy fallbacks. Verify the
same retained history at narrow width in Graphite/Sage with the guide open/closed;
preserve grouping, evidence actions and table-label order. Local development only.

Complete on foundation: responsive row surfaces and cell dividers now use the
existing NCT surface/line tokens with legacy fallbacks. The responsive presentation
contract rejects the old fixed colors. Focused UI/README tests: 90 passed; independent
reviewer UI checks: 85 passed. At 980px, browser-computed row and group backgrounds
matched exactly in Sage and Graphite, as did cell and row dividers. Guide-open and
guide-closed views retained readable labels in their original order. Novice and
independent gates: CLEAR. No backend, data, layout, Range or sealed-package change.

### 2026-10-29 — Exact-source GUI update qualification started

Prepare a new application-only GUI update containing the Scan History download and
theme corrections. Qualify only the exact installed Recovery-r2 source, preserving
the independently pinned console and trusted host helper. Use disposable retained
evidence for actual upload/apply/sign-in/restart and isolated failed-update/restore
checks before target transfer. Keep the original full ZIP unchanged. Novice review
also found console action errors disappearing during polling; fix and test that
source separately. Application-only updates cannot replace the installed console,
so those console presentation improvements require a later explicit console update.
Local acceptance does not close the outstanding Range browser-download check.

Console feedback source correction complete: action errors now survive status polling; rejected uploads explicitly stop reporting validation-in-progress; failed operations have an explicit label. Sign-in guidance explains the pause and final restart, and failed-restore guidance names diagnostic export and administrator escalation. Four Node runtime suites passed; focused Docker tests passed 88 with four Node wrappers skipped and executed separately. An actual rejected fixture upload retained its explanation across polling. Novice independently reviewed screenshot/source; independent reviewer cleared the source diff. This is source-only console work, not delivered to the pinned console by the application update. Some host background rejections still require private receipt inspection; no general failure-feedback completion is claimed.

Qualification fixture: exact-source synthetic retained evidence, app-only replacement, unchanged pinned helper/console and receipt checks. Browser leg uses loopback HTTP with the explicit fixture-only insecure setting; a separate CA-verified HTTPS API update/restore leg must use the same package. Actual Range HTTPS browser acceptance remains separate. No external collection or real evidence is used.

### 2026-10-29 — Recovery-r3 application-only update locally qualified

Built `nct-update-20261029-recovery-r3.tar.gz` (74,095,190 bytes), SHA256
`f0261ea6d55af134aebc951406db75bc87653847b6688d409a0a2d30d42cf625`.
Application build `0.16.0-range-test-20261029-recovery-r3` binds full source
`03da1516face51403035e4292ac68cac9279dd65`; the sole qualified source is exact
Recovery-r2 at `54aa0df9cbc7dd30cb68adbaf21a055761776b5c`. The bounded package
contains only release.json and a tagless image.tar. Archive configuration identity
`sha256:c018115367a341af15f67a6129ea5fadac75066d928e1fbea90d4f50a789bc9b`
and image archive SHA256
`cff44eb250337ca1acffe64bb5cf29780f1b37d2b826048027ee2dc2bca89ac5`
were independently verified. The original full Recovery-r2 ZIP retains its original
SHA256. No host-helper or pinned-console replacement is included.

Full regression: 2,308 passed, 22 skipped, one existing dependency warning. The
candidate-derived test overlay also passed 88 focused checks with four Node wrappers
skipped; feedback, artifact, queue and history Node suites passed separately on Windows.
These test tools are absent from the delivered image.

An isolated CA-verified HTTPS exercise used the exact R2 application, independently
pinned R2 console and unchanged trusted host helper. Update, existing-account check,
final activation restart, explicit restore and a deliberately failing candidate all
passed. Assertions covered full runtime and nonrelease settings, the legacy security
setting, restart policy, original account/scan/registry/observation row digests,
retained file hashes and exact image/build identities. The failing candidate actually
started and exited unsuccessfully; the verified original backup restored. Evidence
created after the update was absent from the restored live data and preserved with
its exact hash in the separate quarantine. Authenticated XML downloads after update
and both restore paths passed media type, filename and body-hash checks. All automated
fixture application, console and preserved containers were stopped; receipts remain.

The actual GUI uploaded and validated the same unchanged package, applied it after
operator confirmation, verified the retained account, finished the normal restart
and stopped the console. Scan History then expanded the retained subnet and run and
saved XML with the server filename. Downloaded SHA256
`661beb26136203f52ef7c9465c9a0655186e850b208f9e385aa56191a665a591`
matched the retained fixture. Guide, table and nearby download feedback passed novice
image review. Browser confirmation automation was unavailable, so the operator clicked
OK; the saved update continued without resetting it. An earlier synthetic fixture used
an invalid run identifier; it was corrected and the HTTPS and browser download checks
repeated before qualification. The fixture-only corrections do not change delivered
application code or package bytes.

Local deviation remains explicit: the browser leg uses disposable loopback HTTP;
the same package separately passed CA-verified HTTPS update/restore/API acceptance.
This does not prove actual Range browser saving. Actual Range transfer/installation
and retained XML saving remain pending. The application-only package delivers the
Scan History fixes; the pinned console retains its earlier presentation limitations.
No claim of unrestricted mission readiness, Kubernetes update qualification or stable
main promotion is made. Stop here at user direction; preserve receipts and package for
Range transfer and shut down the local test environments and workstation.

Final local gate: CLEAR - DOCUMENTED DEVIATION. Independent reviewer verified the package, corrected HTTPS receipts, GUI completion, retained XML file checksum and preserved runtime/evidence. Novice image review: CLEAR. Target acceptance remains open.

### 2026-11-02 — Range R3 preflight and recovery-console usability resumed

Rechecked clean foundation HEAD 3a8bba1 and the sealed R3 application-only package;
its size and SHA256 still match the locally qualified release. Range acceptance
remains pending live access: no work Range browser/controller is currently open.
Requested the operator open the logged-in work Range. No target changes made.

In parallel, review a bounded console-only reliability correction: temporary status
connection failures currently expose the emergency access-code form. Preserve the
helper's explicit authorization rejection separately from transport/validation errors,
retain the last reviewed operation during connection loss, disable action controls
until current status returns, and offer retry without replaying a mutation. Clarify
emergency-code versus NCT-account purpose and the normal sign-in after verification.
Do not change session lifetime, authentication, permissions, host update transactions,
TLS checks or sealed package bytes. A future separately qualified console delivery
is required; app-only R3 cannot deliver these source changes to the pinned console.
Completion requires real transport/API checks, UI reconnect/auth tests, two-palette
browser/novice checks and independent review. This is not a general simplification
of update safeguards or a claim that the existing console has been upgraded.

### 2026-11-02 — Live Range validation; mount-order compatibility correction started

The sealed R3 package reached the analyst workstation by SCP and its exact checksum
matched the qualified source. Live preflight found the supported R2 build, no active
unfinished work, and captured private runtime/evidence baselines. GUI upload and
package validation passed. Apply was refused before stopping NCT: the older Docker
engine returned the same complete mount records in a different list order. Image,
application configuration and host configuration remained identical; NCT stayed up.

Documented deployment deviation: correct the trusted host helper's stale-plan check
to compare sorted canonical complete mount records, preserving duplicates and every
field, while keeping all other runtime checks exact. Do not edit the saved plan or
package. Preserve the installed helper and patch receipt, verify its known base hash,
then qualify the bounded correction independently before normal GUI retry. This is
a separate host compatibility correction, not content delivered by app-only R3.
Focused transaction tests: 55 passed, one Node wrapper skipped; reordered mounts
complete backup/apply, actual mount and runtime changes fail before stopping NCT.
Target update/evidence/account/XML acceptance remains pending.

The live verified-base helper correction was independently cleared (76 tests passed,
one Node wrapper skipped), compiled/imported under the selected host Python and
installed atomically with the original, operation and before/after hashes preserved
in private receipts. Restarting the helper invalidated the prior validation through
the existing restart fence. Normal GUI recovery is being used to reconcile that
pre-write operation before fresh package validation. No candidate had been created,
no candidate writes occurred and no backup existed: this path checks/restarts the
unchanged original installation without a data swap or backup restoration. Account
verification remains required. No operation journal or package was edited.

Live reconciliation reached existing-account verification on the original R2 build;
retained evidence verification passed, with no candidate write flag, backup or
quarantine/data swap. The operator must complete the existing-account sign-in check
before the fresh R3 upload can proceed. The pinned console's generic restore wording
is misleading for this pre-write path; record a future copy correction rather than
claiming a backup restore occurred. Latest combined focused run: 84 passed, one
Node wrapper skipped. Independent host correction gate: CLEAR - DOCUMENTED DEVIATION.
R3 target installation and historical XML download are still not complete.

Operator-requested update guidance requirement (2026-11-02): provide an end-to-end
numbered guide and contextual prompts for package transfer/selection, validation,
review/apply, connection loss, interrupted-operation recovery, existing-account
verification, return to normal NCT sign-in, and final historical-evidence/download
checks. State the expected result and next action at each step, whether NCT is
running or paused, and when an operator must wait. Distinguish emergency recovery
code from NCT credentials, app-only update archive from full deployment ZIP, and
pre-write reconciliation from actual backup restoration. Never describe a backup as
restored when none existed. Preserve the normal GUI path and make errors visible
beside the relevant control; do not require the analyst to infer progress from a
terminal. Include this in the separate console delivery and novice acceptance gate.

The operator completed the original-account check; normal R2 readiness returned,
the update-specific pause was absent and the original restart policy was restored.
Reopened recovery through signed-in NCT, uploaded the same R3 archive, and fresh
validation passed. Normal GUI Apply now advanced past the corrected guard into
fence_intent (stopping/checking/backing up original evidence). Target acceptance
remains in progress; do not interpret validation or this phase as installation.

Novice review accepted the quick-step table after clarifying that interrupted
recovery reviews the saved operation/installation, not necessarily a backup.
The next console delivery must use verified host facts for recovery path, possible
replacement writes, backup time/verification, actual folder swap/preservation,
running release, account-check target, NCT state/remaining pauses and allowed next
actions. Unknown facts require administrator review, not an inferred safe route.
Live update observation also exposed coarse progress: fence_intent still says
Stopping NCT while a large backup is already being created. Add explicit saved
backup/check phases and useful wait guidance in the future host/console milestone;
do not patch the helper during an active update or imply a frozen operation.

Operator explicitly requested visible activity/progress during update waits
(2026-11-02): current UI looks hung. Require current saved step, running activity
indicator, elapsed step time and last host progress update; backup byte/file progress
where measurable. Percentage may only come from a real known denominator; otherwise
use an indeterminate indicator. Separate live connection/heartbeat from actual work
advancement so a responsive page cannot falsely imply progressing work. Explain slow
or stale progress and next safe action. Cover this in novice acceptance and the same
separately qualified host/console guidance milestone; sealed R3 stays unchanged.

### 2026-11-02 — Bounded console connection feedback completed on foundation

Implemented typed helper HTTP failures so only an explicit status-authorization
rejection requests recovery access. Connection loss, invalid responses and ordinary
operation errors retain the reviewed operation, disable all actions and offer status
retry without replaying a mutation. Fresh successful status re-enables controls;
malformed repair summaries are rejected before replacing displayed information.
Clarified validation versus installation and emergency code versus account checking.

Verification: 84 focused tests passed, one Node wrapper skipped; Windows Node runtime
passed separately. Real isolated read-only Unix-helper browser fixture proved socket
loss retains disabled prior results without an access prompt, socket return recovers
through status polling, and actual helper 403 exposes emergency access. Dark/default
and materially different light palette checked, including narrow layout and guide
open/closed; screenshots retained privately. Independent source gate and novice
visual gate CLEAR - DOCUMENTED DEVIATION. A hash-only theme navigation initially did
not reload the preview; repeated with a full reload and saved genuine light proofs.

This completes the bounded source correction, not delivery to the pinned Range
console. It does not complete the subsequently requested full guided journey,
truthful host-driven recovery wording or measured progress milestone. Those remain
separate requirements recorded above. No active Range helper was changed by this
source work. Sealed R3 package unchanged.

Live R3 update has now reached awaiting_sign_in: exact R3 build/readiness,
independently restored cold backup and retained evidence checks passed. Operator
existing-account verification/final restart and historical XML download acceptance
remain pending; temporary update pause remains until verification finishes.

### 2026-11-02 — Sign-in verification feedback started

Operator observed password clearing, a silent wait, then NCT opening. Live receipt
confirmed R3 completed existing-account verification/final restart, backup/evidence
checks passed, original restart policy returned and the update pause was absent.
Historical XML browser saving remains pending. Add local sign-in feedback and an
activity indicator beside the submit button, prevent duplicate submission during
verification, explain intentional password clearing, distinguish confirmed success
from an unconfirmed/failed response and preserve visible errors. Do not change
credentials, auth policy, host transactions, sealed package or installed console.
This source-only console correction needs focused runtime and browser/novice review
before commit; separate console delivery is still required for Range availability.

### 2026-11-02 — Sign-in verification feedback completed on foundation

Added normal-size feedback and an indeterminate activity bar immediately beside
Verify sign-in. Submission explains intentional password clearing, renames/disables
the button and describes the account-check/final-restart wait. Success requires a
completed/restored response with confirmed account verification; malformed or
unconfirmed results never announce success or close/navigate. A failed return after
confirmed verification has distinct guidance. Errors remain beside the form and
survive polling; retries never automatically replay credentials or mutation requests.

Windows Node checks passed for delayed success, duplicate submits, failed account
checks, lost connections, failed return and malformed success responses. Focused
Docker suite: 63 passed, one Node wrapper skipped; built-in README contracts: six
passed. Browser read-only fixture checked real five-second waiting/refusal behavior;
dark/default and narrow light surfaces checked, guide open/closed; viewport reset.
Independent reviewer and novice visual gates CLEAR - DOCUMENTED DEVIATION. Updated
operator documentation and built-in How NCT Works in the same change.

Source-only: separate console release still required. No change to Range credentials,
authentication policy, host transaction or installed R3/pinned console. Full guided
recovery journey and host-measured progress remain subsequent work. Actual Range
receipt now confirms R3 complete, account/backup/evidence verified, final restart
complete, update-specific pause absent and normal restart policy restored. Historical
XML browser saving remains a separate unfinished acceptance check.

### 2026-11-02 — Actual Range R2 → R3 update acceptance completed

Normal GUI upload/validation/apply installed the exact sealed R3 application release.
The saved host result is complete: account verification, final restart, independently
restored cold backup and retained-evidence checks passed; the update-specific pause
is absent and the normal restart policy returned. Existing Scan History groups and
retained scan details remain available. A real analyst-browser XML download from a
pre-update scan saved successfully: 210,344 bytes, exact SHA256 matched the previously
retained source. Private VM receipt and screenshots preserve identifiers/checksums;
no specific Range layout is published here.

Console-input limitation resolved using the VM's explicit Reconnect menu control.
Reloading the browser page alone had not reliably restored VM input; the displayed
Save dialog was stale. After Reconnect, workstation inspection found the saved XML
and verified its exact checksum. The Save prompt alone was never treated as success.

Documented target deviation remains the separately reviewed mount-order host fix;
sealed app package and pinned independent-console image were unchanged. Browser
showed an existing Not secure indicator; successful navigation/download does not
prove browser certificate trust. Host CA-verified checks remain separate. This
acceptance covers this actual Docker/Compose installation and preserved-evidence
update/download workflow, not general mission readiness, Kubernetes qualification,
or promotion to main. New source-only console connection/sign-in feedback and the
planned guided journey/measured progress still require separate console delivery.

Final independent target gate: CLEAR - DOCUMENTED DEVIATION for this actual
preserved-evidence R2-to-R3 update and historical browser XML-save acceptance.
No full live backup-restore or unfinished-work repair acceptance is inferred.

### 2026-11-02 — Guided updater/recovery and next full package started

Authorized next milestone: deliver the completed connection/sign-in feedback plus
an end-to-end guide, truthful recovery choices and durable measured activity in a
new full host-helper/console package. Keep existing phase/fencing/backup/rollback
semantics; progress is additive metadata, never permission to recover. Persist
bounded throttled step/count/total timestamps, distinguish connection freshness
from work advancement and show indeterminate activity without a known denominator.
Recovery wording comes from explicit host facts: new operations record False before
replacement writes and True before possible writes; legacy missing markers remain
unknown. Distinguish actual backup swap from original-installation reconciliation
in labels, confirmation, progress, account check and completion. No Range mutation.

Architecture/delivery deviation: app-only updates cannot deliver this milestone.
The full installer currently refuses an already-installed helper, including the
newly accepted R3 target. Build and qualify a separate trusted helper/console upgrade
path preserving configuration, receipts, accounts, evidence and service protections;
do not silently overwrite the old installation or remove its recovery history.
Prepare the next package from exact committed sources with immutable image and
manifest checks, isolated HTTPS update/interruption/restore acceptance, novice
whole-journey and theme checks. Package preparation is separate from target deployment.
Independent design gate CLEAR - DOCUMENTED DEVIATION; implementation gates remain open.

### 2026-11-02 - Guided updater implementation source gate

Implemented durable throttled activity for stopped-data checks, real backup source
bytes, backup hashing/extraction/verification, replacement, account check and final
restart. Existing phase guards remain authoritative. Public status reports only a
bounded configured-container observation; unavailable never means healthy or zero.
Console adds compact step/state/next-action guidance, measured or indeterminate
step activity beside Review, elapsed/stale-work ages separate from connection time,
normal-size collapsible guide and persistent nearby sign-in feedback. Recovery
labels distinguish a confirmed data swap, original reconciliation and unknown legacy
history. How NCT Works and operator instructions updated in the same change.

Separate trusted nct-upgrade-recovery.py supports only the byte-identified patched
R3 helper/console baseline. It preserves application/evidence/operation identity,
service configuration, private file backups and stopped original console; a bounded
write-ahead journal supports explicit interruption rollback. It refuses mixed
release sources, unsafe mounts/security, incomplete operations or changed identities.
The GUI application archive admits R3 only; existing terminal-source qualification
is a separate path. Full-package sealing now requires its own exact helper-upgrade
acceptance receipt as well as every declared terminal-source receipt.

Independent source gate CLEAR - DOCUMENTED DEVIATION permits commit/build/stage
only. Targeted 72 tests and JS runtime checks passed; broader 108 focused checks
also independently passed. Full suite, exact staged Docker/TLS rehearsal and final
novice browser/guide gates remain pending before sealing. Qualification uses a
controlled real helper process instead of systemd in the disposable fixture; actual
host service and browser trust acceptance remain separate Range gates. No Range
change: only a read-only installed-helper hash/guard check reproduced the exact
baseline locally. main remains untouched.

### 2026-11-02 - Exact package rehearsal compatibility deviation

The first staged helper-upgrade rehearsal refused the candidate before any helper
replacement: Docker's newer image store reports a loaded runtime manifest ID,
which differs from the archive's configuration digest. The strict check correctly
halted but assumed these identifiers were identical. Resolve the pinned runtime
through a bounded configuration export/hash and compare those exact bytes to the
verified release archive; retain its engine runtime ID for subsequent container
guards. Repeat exact-package qualification after this source correction. No Range
change or ready-for-transfer claim. Initial broad regression suite: 2362 passed,
22 platform-dependent skips; exact newly built-runtime suite remains in progress.

The deliberately injected real-Docker interruption immediately after console
creation exposed another conservative halt: Docker materializes the unset
OomKillDisable default from null to false. Both preserve enabled OOM protection.
Normalize only that equivalent default when comparing host configuration, retaining
all other fields and explicitly rejecting true or unrelated drift. Unit fixtures
now reproduce this actual engine behavior. Preserve the failed rehearsal journal;
repeat crash recovery and exact-package acceptance from the corrected commit.

### 2026-11-02 - Guided updater and Recovery-r4 transfer package complete locally

[x] Guided updater/recovery source, independent review, novice presentation checks
and exact full-package qualification completed on foundation/evidence-engine-v2.
Payload commit937954bc03e4b21c3e93d7430321a918d8bc59a0. The full ZIP includes both
pinned images, the trusted existing-helper upgrade command, the R3-only GUI app
archive, internal checksums, START-HERE instructions and manifest-bound validation.

Sealed NCT-Full-Range-20261102-Recovery-r4.zip: 195,669,782 bytes; SHA256
db8937a70b966132e4c9f4693dc083f71ee2c7f359a4882d5a85a0cf98290c1b.
Independent final archive gate CLEAR - DOCUMENTED DEVIATION: ZIP CRC passes,
all49 internal manifest files rehashed and44 source bindings verified. Pre-seal
manifest1bd499e4f17c05995641fc046d625966c20aa0587f9f19981e19e23ebb49dd19
binds both terminal-source proofs and the installed R3 helper-upgrade proof.

Actual disposable Docker/CA-verified HTTPS checks passed for terminal schema7
Phase5R1 and migrated schema8 RecoveryR1 sources, preserving accounts/evidence,
settings/mounts/ports/restart policies, console handoff and original-backup boot.
The exact patched R3 helper/old-console path passed immediate-after-create power
loss, explicit rollback of the original helper/console, a fresh successful upgrade,
GUI application update, existing-account verification, authenticated original XML
download and actual backup restore with later evidence preserved separately.
The host upgrade itself left application configuration, evidence and its operation
receipt unchanged. Full-package sealing requires that crash-recovery proof.

Validation: broad2372 tests passed,22 platform/tool-dependent skips, one existing
dependency warning. Final focused153 passed,1 Node-wrapper skip; direct JavaScript
runtime checks passed separately. Independent final upgrader subset27 passed.
Broad runtime was1efe522: final937954 application Python bytes hash
cea5c83e28033d31c6cf451b630127af9d91fa40ce79bdaf904c5de3e64619e5 and all
delivered application dependency versions independently match that tested runtime;
only release identity differs. Final host compatibility corrections have separate
focused and real-package coverage. Novice/source/presentation gate CLEAR across
dark/light,760px and Guide open/closed: normal15px/400 explanation text, aligned
headings and no page-width overflow. Final dark proof also uses the actual packaged
console image with no source override.

Documented qualification limits: controlled service processes substitute for
systemd/ss in the isolated fixtures; actual host boot and browser CA-trust acceptance
remain target checks. Older terminal source proofs do not imply GUI qualification.
Existing-helper admission is the exact patched R3 helper and pinned old console;
other versions are refused. Application uploads never upgrade host scripts.
R4 has not been deployed to Range, Kubernetes updater qualification is unchanged,
and stable main remains clean and untouched. Failed rehearsals, older packages
and private receipts are preserved.

Next: transfer this single full ZIP, follow its existing-helper route on the
supported R3 host, then install the enclosed GUI application archive and verify
normal account access, retained historical XML and actual service/browser trust.
No further roadmap feature work is included in this package milestone.

### 2026-11-02 - Unified Evidence Library started

Authorized next bounded addition: a read-only Evidence Library entry in Account and
settings (hamburger), with Nmap scans/importedXML and device-pull/upload evidence
together; saved network/CIDR, exact scope, saved date, analyst and type filters;
deterministic bounded pagination; original source access and contextual analysis
links. Preserve source-qualified records and every retained observation; SHA256
sharing never merges encounter history. No configuration/source administrator
browser, new collection, contact, repair, compaction or source-content parsing.

Completion criteria: allsupported retained source classes and older/unregistered
records remain findable; filters precede paging; explicit unknown/missing/conflict
meaning; existing download guards preserved; library GET makes no evidence/schema
writes and does not walk/reparse the entire filesystem; guide+How NCT Works updated;
meaningful source/filter/pagination/read-only/auth/download tests, theme/narrow
browser acceptance, independent reviewer and novice gates. Work on foundation only;
main, sealed RecoveryR4 package and actual Range remain unchanged.

Independent initial design gate CLEAR - DOCUMENTED DEVIATION for source-qualified
read-only SQL catalog. Existing device current-selector catalog omits legacy and
unprocessed records: evaluating a separate disposable metadata-only cache with
startup backfill and source-publication updates before downstream implementation.

### 2026-11-02 - Recovery-r4 VM transfer workaround started

Operator reports the full195,669,782-byte ZIP fails Range Send File To VM. Observed
immediate Errorundefined in the current authenticated browser, matching the earlier
size-related transfer issue; the service's exact limit is still unknown. Evidence
Library work is temporarily deferred while resolving this transfer, not cancelled.
Prepared four binary pieces of at most48MiB and a transport-only join script under
Downloads/NCT-Recovery-r4-Transfer-Parts; the original sealed ZIP is unchanged.
Every piece and the recombined ZIP have embedded SHA256 checks, exclusive publication
preserves a different existing output, and no installation runs. Local and independent
Docker join/repeat/occupied-output checks passed (reviewerCLEAR). First actual small
piece is in progress; no target transfer/installation success is inferred yet.
### 2026-11-02 - Recovery-r4 controller transfer verified; workstation SCP pending

All four transport pieces reached the controller through Send File To VM. The
uploaded join script matched its local SHA256 before execution. Every piece passed
its embedded checksum and the controller rebuilt the complete original ZIP with
SHA256 db8937a70b966132e4c9f4693dc083f71ee2c7f359a4882d5a85a0cf98290c1b.
Visible PASS proof: artifacts/nct-r4-range-transfer-verified-20261102.png.
No NCT installation, service change or evidence change was performed.

At the operator's request, copying this full ZIP onward to the analyst Windows VM
using SCP. Controller sign-in was reached, but the initial destination lost its
path separator and the console did not pass the cancel shortcut through. Handed
off cancellation, corrected SCP command and existing-password entry to the user;
workstation transfer and checksum remain pending. Do not treat the verified
controller package as installed or as a verified workstation copy.
### 2026-11-02 - Recovery-r4 analyst workstation SCP verified

Operator completed corrected SCP from the controller to the analyst workstation.
Visible terminal reports 100 percent transfer. Independent workstation PowerShell
check passed exact195,669,782-byte size and full SHA256
DB8937A70B966132E4C9F4693DC083F71EE2C7F359A4882D5A85A0CF98290C1B.
Destination: analyst account Downloads/NCT-Full-Range-20261102-Recovery-r4.zip.
Proof: artifacts/nct-r4-workstation-scp-verified-20261102.png. The transfer hurdle
is resolved; NCT installation/update and target acceptance remain separate/pending.
### 2026-11-02 - Actual Recovery-r4 Range upgrade started

User explicitly authorized updating the verified work Range installation. Following
sealed START-HERE existing Recovery-r3 helper/old R2 console route: fresh extraction,
internal manifest verification, offline image load, unmodified helper preview then
apply, followed by separate GUI application update. Independent procedure reviewer
CLEAR - DOCUMENTED DEVIATION conditional on fresh preview success; real systemd and
CA/browser acceptance remain target checks. Preserve original helper/console,
private journal, accounts, backups and evidence. Completion requires actual R4 build,
account verification/final restart and representative retained XML access. No change
to sealed packages, stable main or Evidence Library implementation in this operation.
### 2026-11-02 - Recovery-r4 target console identity deviation

Unmodified target preview halted before service/application changes: old console
runtime identity differed from the development engine identity hardcoded by the
sealed upgrader. Read-only independent local export and actual target export prove
identical trusted R2 image configuration content
cf8d3141abfcb66450b435cd351e4a7824f70b3d0a67b8ca62fecc465d139548,
R2 source54aa0df9cbc7dd30cb68adbaf21a055761776b5c. Classic Docker uses this
configuration digest as runtime ID; local Docker uses4c1f8e8d... for that same image.

Separate narrowly pinned operational bridge started; original ZIP/package remains
unchanged. It verifies exact qualified full manifest and every file before importing,
sealed upgrader hash, root-owned paths, exact R2 build/source/exported content and
configured-vs-actual console identity, then invokes unchanged sealed upgrade/rollback
with the proven classic identity. No generic accept-any-image or skip-check option.
35 focused Linux tests passed (8 bridge guards/classic lifecycle plus27 existing
upgrade preservation/interruption tests). Independent review and fresh target
preview remain required before apply. Actual Range upgrade is not yet complete.
Bridge qualification completed: corrected the bridge's manifest binding from the
pre-seal qualification receipt to final sealed manifest289f788dee3324600bf43324d1487d51426ab11f066caab4aad7a6741af825b6.
38 independent Linux tests pass with zero skips, including real final package
admission, exact-content rejection cases and interrupted new-console/config rollback.
Reviewer CLEAR - DOCUMENTED DEVIATION. Representative lifecycle engine and Windows
bind-mode permission substitutions are documented test limits; target protected
paths, actual systemd service and fresh complete preview must pass before apply.
Bridge SHA2565b7834a2e99c6c2f545002d54559ac1680f1cfdbf551f5186e1526393b0bfe3d.
### 2026-11-02 - Range recovery helper/console upgraded; GUI application pending

Fresh actual controller bridge preview passed all protected-path, exact-content,
service and compatibility checks. Apply completed every journaled stage and printed
Helper and console upgraded; NCT application and evidence were not replaced.
Target proof: artifacts/nct-r4-helper-upgraded-range-20261102.png; preview proof:
artifacts/nct-r4-classic-preflight-pass-20261102.png. Installed journal/backups and
old console are retained. Application remains R3 until the separate browser update.
Analyst workstation locked during preparation; requested user unlock to continue.

Novice documentation review found no blocking unsafe instruction. Future package
wording must distinguish existing-helper versus first-install paths before the
first terminal command, explicitly name the enclosed GUI tar.gz, condition old-R2
warnings on whether helper upgrade has completed, and require normal browser login
and actual older XML saving in final acceptance. Sealed package remains unchanged.
Additional target verification: actual systemd nct-recovery-host.service is active;
helper-upgrade.json phase complete; original backup retained under protected helper
folder. Config pins exact R4 console configuration0606260094f4a81e4227c9809fa8e5c633ad99b88bfe2b3a18c7f3e9febfff7c.
CA-verified application health still reports unchanged Recovery-r3 source03da1516.
Application update remains pending analyst VM unlock. Operational bridge and its
qualified steps are retained in docs/RECOVERY_R4_CLASSIC_DOCKER_BRIDGE.md.
### 2026-11-02 - Range GUI R3 to R4 application update in progress

Analyst VM unlocked. Verified enclosed GUI archive extracted on the workstation;
exact 74,119,366-byte archive SHA256 af64f1d46ec44c60d001db8af512e238a1c331a3ff00cae75912c3387477c4ab
passed. Reconnected VM console after input stopped reaching the native file picker;
selected archive by visible folder navigation. R4 console upload/validation passed,
showing installed R3 to proposed R4 source937954bc. User-authorized Apply accepted;
actual GUI now reports retained-account/evidence checks followed by measured backup
progress. Final application readiness, account verification/restart and authenticated
older XML download remain pending. Do not describe this in-progress step as complete.
### 2026-11-02 - Actual R4 running; final account acceptance pending

Actual GUI Apply completed cold-backup creation and independent restored-copy
verification, installed exact Recovery-r4 source937954bc03e4b21c3e93d7430321a918d8bc59a0,
and reported health/build and retained evidence Verified. No live-data restore was
performed. GUI is now at Verify sign-in and finish; collection/processing remains
paused until successful existing-account verification and final restart. Visible
form reports HTTP401 for a sign-in attempt; no password was entered by the agent.
Requested operator enter the existing account in the form. Actual older XML browser
save/hash, normal browser login, restart-policy/update-pause and console-closure
checks remain open. Proof: artifacts/nct-r4-range-signin-needed-20261102.png.
Independent reviewer confirmed CLEAR - DOCUMENTED DEVIATION for accurate in-progress
reporting, with these final acceptance checks explicitly outstanding.
### 2026-11-02 - Actual Recovery-r4 Range update acceptance passed

Operator completed existing-account verification and NCT returned to its signed-in
browser. Read-only controller verification confirms operation phase complete,
exact running Recovery-r4 source937954bc03e4b21c3e93d7430321a918d8bc59a0 through
CA-verified health, collection-pause file absent, NCT running with unless-stopped
restart policy, and on-demand recovery console stopped with restart policy no.
Helper reports exact build/readiness, retained evidence and existing-account check
verified. Backup and original helper/console remain retained; no live-data restore.
Proof: artifacts/nct-r4-range-completed-runtime-20261102.png.

Actual signed-in Scan History loaded all six retained subnet/target groups and
three A51-ADM historical rows. Opened original October26 A51-ADM CVE Enriched run,
used Analysis-ready scan evidence XML, completed Windows Save As to a new copy,
and compared against the pre-update desktop download: both210344 bytes, identical
SHA256; newly saved document parses with nmaprun root. Proof:
artifacts/nct-r4-historical-xml-match-20261102.png. This closes representative
historical browser evidence acceptance; it does not claim new live scans, all
product flows, Kubernetes updater or main promotion were tested here.

Usability observation for a later targeted pass: opening scan details adds a long
single-line artifact action list, greatly widening the history table and making
horizontal navigation cumbersome on the analyst VM. Download itself passes; this
layout concern is recorded, not silently considered resolved by update acceptance.
Final reviewer proof correction: independently checked the exact update-specific
recovery/update-maintenance.json marker as well as the separate unfinished-work
recovery/scan-work-paused.json marker: both absent. Exact journal key
controller_sign_in_verified is True. Original application runtime retained stopped
with restart no; replacement runtime policy verified above. Proof:
artifacts/nct-r4-range-final-account-pause-20261102.png. Initial screenshot's
PAUSE_EXISTS checked only the unfinished-work marker; this additional check closes
that distinction without modifying either marker. Top summary updated for deployed
R4 rather than stale R2 wording.
Independent final actual Range quality gate: CLEAR - DOCUMENTED DEVIATION after
review of corrected pause/account proof, R4 runtime, console closure and actual
historical XML save/hash. No remaining blocker for recording update acceptance.
Classic-console bridge qualification remains the documented deployment deviation;
browser certificate trust appearance and history details layout are retained limits.
### 2026-11-02 - Evidence Library metadata catalog implementation resumed

After actual R4 Range acceptance, resumed the bounded unified read-only library on
foundation. Existing current-device selector cannot cover legacy/unprocessed sources;
separate disposable SQLite navigation sidecar is the documented deviation. Startup
backfills bounded allowlisted manifest metadata; central manifest publication marks
dirty before authoritative replacement. Only a complete baseline can restore ready;
index failure preserves collection and reports incomplete device coverage. No GET
schema/evidence writes, global directory walks or source-content parsing. Each import
observation remains separate despite shared bytes; legacy unregistered imports remain.
Filters precede deterministic keyset paging within a read transaction. Explicit scope
assignments, not device preferences, label scope; shared-content import analysis is
withheld where the analyzer cannot retain exact encounter identity. External file
edits outside supported publication require restart/reindex; visible drift blocks
source actions. Initial24 focused checks pass. Independent model re-review is pending
before downstream UI after initial review found and corrected schema, baseline,
authority-status and encounter-context issues. Range/main/sealed packages unchanged.
### 2026-11-02 - Evidence Library interface and acceptance gates

Added hamburger Evidence Library, authenticated read-only catalog/page, type/literal
network-CIDR-device-filename/source/analyst/date/exact-scope filters, deterministic
keyset Next/Previous, per-encounter original files and exact retained scan/device
analysis. Unknown/unavailable and incomplete import/device records remain explicit.
Filters precede paging. Loading/error/empty/draft-filter states are visible; a stale
in-flight filter response cannot re-enable paging using an old cursor. Shared import
bytes retain separate encounters and do not imply encounter-specific analysis.

Built-in Operator Guide includes page overview and focused filter/coverage/paging/
source chunks with normal shared typography. How NCT Works and
[Evidence Library reference](docs/EVIDENCE_LIBRARY.md) describe data use, source
context, literal CIDR and runtime cache limits. Common theme tokens and static table
contract keep headers aligned and use page-level vertical scrolling.

Novice actual browser gate CLEAR: hamburger discovery,31 original fixture encounters
(then32 after one representative completed scan), combined filters, Next/Previous,
UTC date, literal wildcard and unknown scope, original imported XML/device output,
exact retained device/scan analysis, Graphite/Sage at760px with Guide open/closed,
horizontal header/cell alignment, no nested vertical catalog scrolling. Final copy
fixes rechecked: human-readable targets and explicit manifest-only missing output.
Downloaded scan495bytes SHA256 d7fbde1a473ad52398cd6cde45f975a95a9df48d93651995b1da81cfe190d4a5
matches source; imported445byte XML also hash-verified. Proofs in parent artifacts:
evidence-library-novice-final-target-20261102.jpg,
evidence-library-novice-final-manifest-only-20261102.jpg and Graphite/Sage narrow
Guide open/closed images. No Range, main or sealed package changes.

Isolated preview restart deviation: schema comparison found exactly one missing
existing immutable-authority trigger after out-of-band fixture initialization.
Independent reviewer reproduced that exact signature by interrupting the existing
initializer's non-atomic DROP/CREATE sequence. Specific initiating fixture failure
is unproven; no library GET or sidecar write runs that schema initializer. Preserved
comparison script/proof, restored only the exact isolated-fixture trigger from a
fresh baseline and asserted the unchanged saved fingerprint matches again. Preview
startup passed. Do not infer this was a production repair or relax schema guards.
Track atomic device-authority initializer hardening as separate existing reliability
follow-up; avoid calling pytest setup helpers against a running NCT database outside
the test runner. Final independent implementation gate and exact-source regression
results follow below.
Independent final implementation gate CLEAR - DOCUMENTED DEVIATION, novice final
CLEAR, with final screenshots and exact-source downloads reviewed. Focused46 passed,
1 Node-unavailable wrapper skipped; the same actual-inline-script deferred-response
regression executed directly with host Node and passed. A broad run before the final
edge fixes passed2410 with23 environment/optional skips. Final broad rerun is running;
completion commit follows its result. Main remains clean. The separate administrator
Configuration & Source viewer stays unchecked/planned.

- [x] Device collection authority initializer reliability follow-up completed
  2026-11-03: authority and selector-catalog trigger replacement is atomic, with
  deterministic statement-failure, real-process interruption, concurrent-reader,
  restart, saved-fingerprint and prior Phase 5 schema regressions. Disposable setup
  remains test-owned; the normal isolated application startup/restart path passed.
  The exact initiating preview interruption remains unproven; see the completion
  record at the top of this roadmap.
### 2026-11-02 - Unified Evidence Library completed on foundation

Final broad regression:2412 passed,24 environment/optional skips,1 existing Starlette
BlockingPortal deprecation warning in373s. Final incremental incomplete-import LEFT
JOIN/source-link guard and its regression were then included in the46-passed focused
library/API/guide/device-catalog set (1 Node-unavailable wrapper skip). Actual inline
JavaScript deferred-response regression passed directly using host Node. This delta
qualification is explicit rather than claiming the long broad run included a test
added after its collection. Independent implementation gate CLEAR - DOCUMENTED
DEVIATION and novice final CLEAR. Actual preview startup/restart passed after isolated
fixture correction; backend count/filter/read-only/auth/download and5000-row bounded
catalog checks passed. Old and new source encounters remain separate; no automatic
source repair or analysis admission was added.

Completed governing Evidence Library item; separate administrator Configuration &
Source viewer and atomic-authority-initializer reliability follow-up remain planned.
Development preview: http://127.0.0.1:18165/evidence-library using isolated sample
metadata/evidence, active collection disabled. Newest proof in parent artifacts:
evidence-library-final-development-preview-20261102.png. Ready for next package
qualification/transfer; not deployed to Range or promoted to main by this milestone.

### 2026-11-02 — Fresh-r1 full offline kit completed; target installation pending

- User corrected the release target to a fresh Range. The earlier existing-R4-only
  candidate was never sealed or delivered as a fresh installation package.
- Delivered file: `NCT-Full-Range-20261102-Fresh-r1.zip`, 195,698,694 bytes.
  SHA-256: `038f661fa5241960caf226e0b86984027fce0d0264867146e9f9053e7932cac1`.
- Exact packaged source: `58a30e8548c86f6a83a1e530e5dd8ba4d7f3562c`;
  build `0.16.0-range-test-20261102-fresh-r1`. Later validation-record/test-only
  commits do not replace the sealed image source. Final internal manifest SHA-256:
  `c0b708d9be35abcd46f4183aefccfc0055f06f16069a67251ce33c7ab992b05b`.
- Fresh-first START-HERE instructions cover prerequisites, internal checksums,
  check-fresh/fresh admission, interactive admin password selection, CA/firewall
  preparation, browser sign-in and independent console verification. The exact
  R4 GUI update is a separate optional route. Older terminal upgrades, Compose
  installation and Kubernetes updater installation are not newly qualified.
- Exact-package clean-storage full-shell qualification passed: refusals preserve
  existing/symlinked/uninspectable storage and helper locations; a container
  appearing during image loading is refused rather than upgraded. New setup
  created exactly one admin and zero scan/import/artifact/device-authority rows,
  removed the temporary bootstrap secret, and kept the extracted manifest intact
  without Python bytecode files. CA-verified HTTPS, exact app/console identities,
  handoff, account verification/final restart, app stop/start, helper restart,
  emergency access, on-demand console closure and real original XML/configuration
  downloads after new uploads passed. Local systemd/ss/coordinator substitutions
  remain explicit in VALIDATION.json; real host boot/trust/network acceptance is pending.
- The same exact package passed the optional R4 GUI update, explicit verified
  backup restore and a compatible deliberately failing application/automatic
  recovery test. Existing accounts, retained rows/files, runtime settings, recovery
  helper and old pinned console were preserved. Failure fixtures are excluded
  from the ZIP.
- Independent reviewer: CLEAR — DOCUMENTED DEVIATION. Novice: fresh instructions
  CLEAR and packaged Evidence Library/browser checks CLEAR, including uploaded
  device filename/name filters, retained downloads, prepared analysis and visible
  unprepared-source guidance, Graphite/Sage, narrow layouts and shared Guide type.
- Verification: 59 package tests, earlier 91 retained-analysis/library/API/package
  tests and 22 guide/retained follow-up tests passed; Node actual UI regressions
  passed. The final image's 128 application files match source and application
  dependency versions match the previously qualified runtime. All 52 ZIP entries,
  internal hashes, 46 source bindings, archive identities, CRC and outer SHA-256
  were verified after sealing.
- Qualification harness correction only: restart completion is checked in its
  internal journal; the public API intentionally omits that internal flag. Initial
  fresh rehearsals completed setup but their assertion incorrectly expected that
  private field in public status. The corrected full rerun passed; no package
  payload or authentication behavior was changed to satisfy the test.
- Range deployment/evidence and stable main were not changed. The earlier
  authority-initializer interruption-hardening follow-up remains open; this kit
  does not bypass schema checks or claim that separate reliability repair is done.

### 2026-11-02 — Transfer pieces are the standard large-release delivery

- User reported another immediate generic `undefined` error from Send File To VM
  and requested that the previously successful smaller-piece route become normal.
  Historical evidence confirms the prior R4 package transferred as four 48 MiB
  pieces. This establishes a practical transfer size, not the platform's exact
  configured upload limit.
- Added `scripts/split_nct_range_package.py`. Future full-package sealing creates
  checksum-pinned transfer pieces automatically for ZIPs larger than 48 MiB, plus
  JOIN-NCT.sh and short instructions. Source checksum is required; existing transfer
  folders are not overwritten. The join script checks all pieces and the complete
  ZIP, preserves conflicting files/links, publishes atomically and never installs.
- Current external set: `Downloads/NCT-Fresh-r1-Transfer-Parts`, four pieces of
  50,331,648 / 50,331,648 / 50,331,648 / 44,703,750 bytes plus JOIN-NCT.sh.
  Join-script SHA-256:
  `b3e57602fa329d957b6a4108b280cc4aeb9cbf206f3b2bc47c2d5cfcc8ce7d27`.
- Original sealed Fresh-r1 ZIP remains unchanged at 195,698,694 bytes, SHA-256
  `038f661fa5241960caf226e0b86984027fce0d0264867146e9f9053e7932cac1`.
  Both primary and independent reviewer rebuilt the full ZIP, verified all part
  hashes and final SHA/CRC, repeated joining safely, and confirmed another output
  is preserved. 63 package/transfer tests passed including damaged/missing pieces.
  Quality gate: CLEAR. The operating rules and fresh-install guide now require
  this delivery method. Actual transfer and fresh installation on the Range are
  still pending; no sealed package or Range evidence was modified.

### 2026-11-02 — Architecture deviation: compatible application runtime for older Docker

The real fresh host's default-security container test rejected ordinary Python
thread creation in the Debian/glibc application image; the invalid clone3 probe
returned EPERM. The pinned musl recovery-console base passed thread creation on
that same host with network disabled, read-only filesystem and all capabilities
dropped. This supports the older engine/runtime compatibility diagnosis; the
thread error alone was not treated as proof of its precise root cause.

Use the same pinned Python 3.12 Alpine/musl base for the application, while
preserving application code, data contracts, mount/capability/security policies and
independent helper architecture. Requalify the full application suite, external
collection tools, exact fresh installation and optional supported update/restore
paths on the new image. Do not carry the prior Debian runtime dependency or tool
inventory claims forward. The new installer must reject a failed loaded-image
runtime test before creating NCT storage/services. Fresh-r1 remains sealed and
its actual installation is halted; Fresh-r2 must be separately sealed, split,
transferred and admitted on the real host before installation. This deviation
changes the runtime packaging, not evidence identity, scope or ingestion semantics.

### 2026-11-12 — R4 closed-capture accountability correction (source cleared)

- Planned: a requested scan capture accompanies successful scan evidence; the scanner
  and canonical registry retain only authorized reviewed traffic, excluding local
  control-service traffic and No-Strike endpoints.
- Revised: success requires a clean stopped capture with complete classic-PCAP packet
  records. Empty, damaged or abnormally stopped captures remain diagnostic bytes, not
  successful packet evidence. Live or unknown scanner processes retain ownership and
  capacity even if finalizer I/O fails. Terminal publication waits for safe shutdown.
- Reason: real short scheduled traffic exposed a header-only capture; independent
  fault injection found exceptional ownership loss, forced-kill overclaim and unchecked
  fallback downloads. Progress writes must not advertise terminal success early.
- Impact: a previously successful-looking run can now be Failed with scan XML retained.
  A fallback's first discovery capture is preserved and classified separately before a
  replacement starts; no packets are claimed for the stopped approval interval. Legacy
  unclassified captures remain readable rather than rewriting historical receipts.
- Reuse: existing manual/scheduled worker, lease/admission fences, Network Scope and
  No-Strike recertification, Artifact Registry and retained-result consumers. The extra
  discovery file is another observation of the same scan encounter, not a new registry
  or pipeline; exact-content identity and historical links are unchanged.
- Follow-up: complete supported Linux and browser-runtime regression, exact committed
  image traffic/security proof, fresh/retained disposable package rehearsals and separate
  novice/backend/Independent Reviewer gates. No Range change, transfer, sealing or
  main promotion is authorized by this development closeout.

### 2026-11-18 — R9 qualification-guide evidence preparation (no gate clearance)

- Started a bounded, read-only source/test inventory under durable NCT card
  `t_0cfb66c9`; build plan and five-case leaf packet are attached to that card.
  Baseline is `ef252e984cd336bb90cb263574c09e1947f440a4` on
  `foundation/evidence-engine-v2`. No source repair or package change is started.
- Priority: resolve the evidence needed for the existing R9 guide contradiction
  before new capability. `RANGE_FRESH_INSTALL.md` states that every kit is
  fresh-only, while `build_nct_range_package.py` can advertise retained-source
  upgrade routes and copy the same guide to `START-HERE.md`. The current
  fresh-install guide test enforces the unconditional wording. Local Qwen maps
  existing assertions to the lead-defined package-mode cases; the GPT lead must
  independently verify every returned claim. Static inspection is not test proof.
- The historical R9 local clearance does not clear the later live-board finding.
  Reviewer `t_36ed892b` remains blocked with its operator-disposition hold; release
  `t_2e714db4` remains blocked behind it. Correcting advertised upgrade guidance
  versus re-scoping a candidate fresh-only is not silently decided by this work.
- Environment holds remain: Docker's Linux engine API is unavailable, and host
  Python has no `pytest`; Windows/Python 3.14/Node 24 cannot substitute for the
  qualified Debian Bookworm/Python 3.12/Node 22 gates. Real target-host systemd
  boot, exact-candidate rehearsals, novice/backend/final Independent Reviewer
  acceptance, and separate release/Range acceptance remain required. Hunt's
  visible multi-page browser check is still an independent validation gap.
- Next: verify the leaf receipt, then route any authorized repair to the existing
  GPT implementer and subsequent independent gates. No existing blocker is
  cleared; no package staging/sealing/transfer, Range change or main promotion
  is authorized by this planning checkpoint.

### 2026-11-18 — R9 guide repair and new local candidate authorized (not cleared)

- The user explicitly approved correcting the guide while preserving fresh installation
  and the exact supported upgrade routes, creating a new local candidate, and repeating
  qualification. Starting Docker Desktop is authorized. No Range deployment or transfer
  is authorized; no sealing, main promotion or acceptance waiver is implied.
- Docker Desktop has been started and its Linux API reports 29.9.3. The retained
  previews were found stopped and have not been restarted. The existing isolated test
  image directly reports Python 3.12.16 and pytest 8.4.2; Node 22 Bookworm and package
  acceptance-runner images are present. Those are environment checks, not gate passes.
- Preserve the earlier release scope: the corrected candidate will contain c899b15
  plus the minimal guide/test correction, not the later deccef6 Hunt feature. A dedicated
  worktree `nct-r9-guide-repair` / `fix/r9-guide-qualification` starts at c899b15.
  The repair paths are unchanged between c899b15 and current foundation ef252e9.
  The lead owns this primary-roadmap checkpoint; the existing GPT implementer alone
  will own the repair checkout after the static inventory is independently verified.
- Dependency order: verified inventory, focused repair and qualified regression,
  independent source review, exact committed new images/package, fresh and every
  advertised retained-source/helper rehearsal, novice, backend observer, final
  Independent Reviewer, then the separately held release gate. Preserve all old
  package bytes and candidate-bound receipts; never patch a staged package in place.
- The scope-choice hold is resolved. The technical HALTED finding on `t_36ed892b`
  and release hold on `t_2e714db4` remain blocked pending new exact evidence. Real
  systemd, Range acceptance, Hunt multipage validation and mission/main readiness
  remain unverified. Approval and restored Docker do not clear those gates.

### 2026-11-18 — R9 minimal source repair GREEN; independent source gate pending

- The original local inventory run 86 timed out without a receipt (736s against
  720s); it has no acceptance credit. GPT lead direct inspection supplied the
  corrected five-mode matrix, including retained-only updater START-HERE, and
  removed only that preparatory leaf dependency. Product gates were not waived.
- Sole writer `nctimplementer` finished `t_731357ce` at unchanged c899b15 in
  `nct-r9-guide-repair`: only fresh-guide prose, real-stage regression tests and
  its own roadmap changed. Builder/source-admission/sealing semantics and later
  Hunt functionality are unchanged. The frozen three-path binary diff SHA256 is
  `b61b49f8244fd258e3365611751adbeebd0456b68b96b0fe41819d7145f5b7eb`.
- Real qualified new RED was 4 failed / 78 passed against the old guide; repaired
  package GREEN is 82 passed. Full post-repair suite completed in Docker with
  exit 0: 2858 passed, 25 skipped, 1 warning in 469.81s. Node 22 completed all
  26 runtime files; compileall (container-only cache) and diff-check passed.
  Pre-repair 2849/25 and package73 remain baseline controls, not new acceptance.
- Independent read-only source gate `t_6750f213` is run88 on Sol/high against that
  exact frozen diff. The source is not committed or approved until the lead
  independently verifies its real receipt; a source CLEAR cannot clear candidate
  or release gates. Candidate card `t_d34b9ad4` remains explicitly blocked until
  that verification and an exact immutable minimal-repair commit are supplied.
- New candidate scope remains combined fresh + every exact registered retained
  source + helper delivery. It requires new images, real fresh/all-source/helper
  receipts, novice, backend observer and final independent review. All previous
  c899b15 package bytes/receipts remain immutable; old manifest SHA256 is
  `d375fdd9b7b7fd32d36f2ea507473d401b638be5fc6c43297babdff7f9cf6b88`.
  No Range deployment/transfer, sealing, main promotion or mission claim is made.

### 2026-11-18 — R9 source gate E1 HALTED; replacement runtime-bound evidence

- Independent source run88 found no implementation defect, but returned HALTED
  FOR REVIEW for E1: the actual Python Docker requested/realized mount metadata
  names primary `nct-foundation`, while reported commands name the repair. All
  653 retained app/tests/scripts/docs files match the repair; that corroboration
  does not timestamp execution bytes or reconcile metadata. Lead verified the
  contradiction and distinct non-junction host directories. Old regression
  results remain real but cannot clear exact-source qualification on their own.
- No source edits/commit or candidate build followed this finding. All old
  containers, original HALTED receipt and evidence remain preserved. The frozen
  source diff is unchanged. New lead fixtures `nct-r9-guide-e1-*` use no host
  binds: every one of 672 tracked repair files is copied to an isolated container
  layer and checked against its SHA256 manifest INSIDE the runtime before and
  after the actual test command. RED substitutes only the base guide over the
  repaired tests; new RED is4failed/78passed, focused GREEN82passed, compile0,
  with zero before/after mismatches. New full qualification is RUNNING, not yet
  credited. Correctly repair-bound prior Node evidence remains separate.
- New source evidence/commands/manifests are under nctlead scratch
  `nct-r9-e1-execution-registry.json` and `nct-r9-guide-e1-rereview-packet-20261118.md`.
  Independent source re-review run89 on existing Sol/high is activated on
  `t_6750f213`; it must verify full completion and execution-time hashes before a
  new verdict. Candidate `t_d34b9ad4` and original technical/release holds stay
  blocked. No favorable-evidence assumption, scope expansion or waiver is made.

### 2026-11-18 — R9 source CLEAR; minimal commit and local candidate activated

- New no-bind full regression actually completed exit0:2858passed/25skipped/
  1warning in478.02s. All672 tracked SHA256s matched before/after inside runtime.
  New RED4failed/78passed, focus82passed and compile0 also retained zero mismatches.
  Lead separately copied back actual runtime/verifier/manifests and inspected
  completed empty-mount containers; no historical contradiction was rewritten.
- Independent source run89 returned CLEAR for exact frozen diff b61b49f... only.
  Lead read and independently verified its actual receipt, SHA256
  `78ea1a52049de6b0b79850c775013f8aa22ad70a89d35e1badd3bb22cff59314`.
  Reviewer confirmed E1 replacement provenance and preserved the old HALTED receipt.
- Sole-writer ownership returned to lead after reviewer exit. Exact source snapshot
  committed as `f5a084c49818cdc5494522b5adb6fc131d1405a1`, single parent c899b15,
  only ROADMAP/fresh-guide/package-tests. Clean checkout and committed binary diff
  SHA256 still b61b49f8244fd258e3365611751adbeebd0456b68b96b0fe41819d7145f5b7eb.
  No builder/runtime/Hunt changes or main promotion occurred.
- Existing nctimplementer Sol/medium owns candidate `t_d34b9ad4` run90, verified
  owner admission/worker binding/heartbeat. It is activated to build NEW exact
  local images/package and run fresh, all3exact retained sources and helper
  rehearsals. No candidate image/hash/outcome is claimed before real completion.
  Staged downstream fixture `t_b1caff58` stays blocked pending lead verification
  of that candidate; novice/backend observer/final independent review remain ahead.
  Original t_36ed892b and t_2e714db4 hold. No sealing, transfer or Range operation.

### 2026-11-18 — candidate host-platform gap; Linux staging continuation

- Run90 built exact f5a084c app0adbfd932afa.../console605a62f2849f... images;
  lead independently re-inspected their full IDs and exact build/commit ENV.
  Windows stage failed `ModuleNotFoundError: fcntl` in updater import after making
  partial package-r1. That original blocked receipt/partial output is preserved;
  all5rehearsals were NOT RUN. No package success or product clearance inferred.
- Existing candidate card run91 now owns authorized platform remediation only:
  isolated Linux real clean Git bundle/clone at f5a084c, all672 frozen source hashes
  before/after actual unchanged stage, new nonexistent package-r2, then all5real
  rehearsals. No product-source edits/admission bypass or host source mounts.
  New separate Linux receipt required; existing app/console immutable IDs reused.
- Retained Linux probe actually confirmed Python3.12.16/Git2.39.5/Docker20.10.24/
  fcntl; daemon API compatibility remains to verify. Lead verified run91 owner
  admission/worker binding/heartbeat. Fixture t_b1caff58 stays blocked and now
  targets r2 only; novice/backend/final and original technical/release holds remain.

### 2026-11-18 — Linux raw-byte identity preserved; independent provenance gate pending

- Run91 stopped honestly before stage: its real exact-commit Linux clone matched
  all672 committed blobs, but557 raw files differed from reviewed Windows bytes
  solely by CRLF/LF. No stage or five rehearsals ran and package-r2 is absent.
  Original Linux blocked receipt, clone and raw mismatch evidence remain intact.
- Lead prepared a NEW real bundle clone in retained socket-only/no-network
  `nct-r9-guide-linux-reviewedbytes-stage-r2`, with no host source/output binds.
  Exact unmodified reviewed raw files were copied, preserving Git modes. Clone-local
  core.autocrlf=true mirrors original host policy; core.filemode=true remains.
  Normal git add --renormalize refreshed index stat/conversion metadata only:
  all672 index and clean-filter blob IDs still exactly match the committed tree,
  and working/staged diffs and full porcelain status are empty. No source/object
  changes, status mocks, admission weakening or silent byte normalization occurred.
  Initial pre-refresh status failure was retained, not erased or called successful.
- Actual runtime all672 raw hashes match the qualified E1 source manifest and
  current clean repair; zero raw/canonical/index-mode mismatches. Full proof SHA256
  f01ef63b9d53ead6bd3a812bbfc4528e2c0cb0e70cf8d7c5b6d4ba6d8d457314.
  Actual Docker client API1.41 negotiated local daemon API1.56/minimum1.40
  without override. Independent read-only provenance gate `t_325e8dac` must verify
  this source/checkout representation before any unchanged stage/rehearsals.
- Background auto-decomposition generated stale guide-only/new-commit and three-
  receipt instructions. Lead preserved their complete snapshot and corrected
  routing/specs, not release scope: existing independently cleared three-path SHA
  f5a084c is retained, no duplicate commit or regression-test removal. Handoff
  `t_d8fa6089` stays blocked on provenance review/lead acceptance; sole implementer
  `t_cee569c2` then performs unchanged R2 stage and ALL FIVE original rehearsals.
  Root `t_d34b9ad4` is lead-only aggregation/acceptance, not another build writer.
- No source or candidate gate is newly cleared by this checkpoint. Fixture
  `t_b1caff58`, novice/backend/final review, original technical/release holds and
  real-systemd/Range/main readiness remain held. No sealing, transfer, Range
  operation or old-resource cleanup. Existing original source CLEAR is preserved.

### 2026-11-18 — independent Linux provenance CLEAR; unchanged R2 continuation active

- Independent read-only provenance run94 (`t_325e8dac`) returned CLEAR solely for
  unchanged local stage and ALL FIVE original rehearsals. Actual receipt SHA256
  `fbaa74892aa707a08289a08135e9ef6a47a8dcaec876638cabdac7ef790c5cd9`;
  no source reapproval, package acceptance or release/mission waiver is implied.
- Lead read and hashed that receipt and reran the actual no-write runtime verifier:
  all672 reviewed raw contents AND original committed tree/index/clean-filter blobs
  and filesystem modes match; zero mismatches, clean status. Exact f5a084c HEAD,
  c899b15 parent, tree feb95be... and unchanged immutable app/console IDs verified.
  Actual retained runner ID7d13ae59.../image3a4e205... is running, network none,
  sole socket bind, no host source/output binds; host/runtime package-r2 absent.
  Actual checks and acceptance are retained in candidate-root
  `reviewedbytes-lead-acceptance.json` and `reviewedbytes-lead-acceptance-runtime.json`.
- Reviewer distinguished E1 raw CONTENT equality from E1 tar metadata: some shell
  entries in that historical archive are0755, but this checkout correctly uses
  committed100644 modes. This is not a claim of archive-permission equality.
  Original prepare failed honestly; the retained, independently proved index
  refresh is not rewritten as an end-to-end successful original preparation.
- Lead completed HANDOFF ONLY `t_d8fa6089` (run95), adopting the existing cleared
  three-path commit without a duplicate/guide-only commit. Sole writer existing
  nctimplementer Sol/openai-codex now owns `t_cee569c2` run96. Only unchanged R2
  staging, phase-bound all672 before/after proofs and original five real routes
  (fresh, all3exact retained sources, helper delivery) are active. Existing images
  reused; frozen source/config/index untouched. Root `t_d34b9ad4` stays lead-only.
- No stage/rehearsal success is credited yet. All prior failure evidence and
  resources remain preserved. Fixture `t_b1caff58`, novice, backend observer,
  final independent exact-candidate review, original technical `t_36ed892b` and
  release `t_2e714db4` holds remain. No sealing, cleanup, transfer, main promotion,
  real-systemd claim or Range operation is authorized.

### 2026-11-18 — LOCAL R2 execution checkpoint verified; documented image deviation

- Sole implementer `t_cee569c2` completed unchanged new `package-r2` and FIVE
  separate real rehearsals: fresh, recovery-r1, fresh-r2, stability-r26 and helper
  delivery including crash-after-create recovery. Each retained runner exit0/pass
  binds exact source `f5a084c49818cdc5494522b5adb6fc131d1405a1` and package-manifest
  SHA256 `2789fce47238044d5e92cbbdd6ba6a904268272a420c6bd7dd368b760a7af92e`.
  Distinct release.json file SHA256 is
  `0b1995eed76680171941273d7fc627e29badb2070322b0ee042c040f856335f8`.
- Lead `t_d34b9ad4` independently executed read-only source/runtime/package/receipt
  checks: all672 reviewed raw/tree/index/filter/mode proofs before/after stage
  and after the matrix; clean frozen source;56 package entries/52 bindings;
  103 indexed files/ZIP member bytes;24 compressed and uncompressed archive
  layers; distinct runner state/mounts/raw logs/original receipts and actual
  per-fixture app/console image IDs. Prior189 files/565 container IDs/282 volume
  names in the protected record remain present/unchanged as applicable. Lead did
  not rerun builds, stage or rehearsals. Original failed attempts remain failures.
- Independent hosted GPT read-only evidence review returned CLEAR — DOCUMENTED
  DEVIATION. Its exact29-file supplied packet supported the checking logic and
  frozen assertion semantics; reviewer did not independently rerun hashes/tests
  or inspect live Docker. First reviewer access HALT is preserved separately.
  Candidate-root `lead-r2-checkpoint-receipt.md` binds full evidence and scope.
- CORRECTION to upstream receipt/tag prose: final raw inspect and lead readback
  show app tag on original `0adbfd...`, console tag on original `605a62...`, NOT
  normalized archive runtime IDs. Normalized app `d13efa...` exists and ran in
  upgrade/helper cases; fresh used original app. Normalized console `ac3268...`
  is archive-bound/recomputed but not locally inspectable or shown executed.
  Actual candidate consoles used original `605a62...`, admitted by unchanged
  frozen tests. Matching console config/rootfs proves content, not execution.
  Original upstream receipt is unchanged; this addendum corrects its narrative.
- Offline-only console installation from just the packaged archive remains an
  explicit downstream package/release validation requirement. No load/retag,
  rebuild, admission weakening or waiver was performed to make a claim true.
- This is ONLY the LOCAL execution/aggregation checkpoint, not a roadmap feature
  completion or product/release acceptance. Existing fixture `t_b1caff58` remains
  staged/blocked, not launched by this checkpoint. Novice/backend/final independent
  review, original technical/release holds, offline-console execution, actual
  systemd/reboot and Range/mission acceptance remain separate and open. No seal,
  VALIDATION synthesis, transfer/deploy, cleanup, main promotion or new commit.
  Frozen repair source/package remain unchanged; this is an operational primary
  ROADMAP checkpoint only, preserving all preceding entries.

### 2026-11-18 — verified R2 handoff; bounded live QA resumed

- Lead revalidated retained source/review/checkpoint bindings, all56 actual package
  file hashes and exact file set, all FIVE passing original rehearsal receipts
  and their matching exited0 runners, and current all672 raw/canonical/mode source
  identities. Frozen f5a084c repair checkout remains clean. New evidence is
  candidate-root `lead-resume-fixture-preactivation.json`; no rerun or rebuild.
- Explicitly activated existing fixture `t_b1caff58`, sole existing nctimplementer
  Sol/openai-codex run98. One new supported empty retained loopback-only app/helper
  fixture; full socket path byte-length preflight before launch; no source/package
  changes, archive load/retag, fake service/DB state or old-resource cleanup.
- Staged separately, still BLOCKED pending lead verification/access: novice
  `t_fd6474fe` -> read-only backend `t_b9879a3f` -> independent exact-candidate
  reviewer `t_42a3e664`. Local novice/observer run sequentially with fresh bounded
  sessions. Actual nctnovice smoke returned LOCAL MODEL OK; no QA credit implied.
- Original technical/release holds, archive-only console delivery/execution proof,
  actual systemd/reboot and Range/mission acceptance remain open. No sealing,
  transfer, Range deployment, source commit, main promotion or waiver.

### 2026-11-18 — retained fixture readback verified; browser authentication held

- Fixture run98 finished. Lead's retained independent probe verified exact app/
  console/helper identities, loopback bindings, actual helper process and90/92-byte
  sockets, all672 source hashes,56 package entries and27 indexed evidence files.
  Schema9/all9 migrations completed; all10 named evidence/job/lease counts zero;
  readiness healthy. No authenticated runtime-health/concurrency/reboot claim.
- Browser independently reached the actual loopback18377 sign-in page. Approved
  vault inventory is empty; secure login prompt returned save_declined. No secrets
  read/typed or private-file import/auth bypass attempted. Authenticated reviewer
  access remains unestablished; do not retry the prompt in this turn.
- Formal readback confirms novice t_fd6474fe, observer t_b9879a3f and reviewer
  t_42a3e664 remain BLOCKED, each never started. No downstream dispatch or QA credit.
  Evidence: candidate-root lead-live-fixture-independent-verification.json and
  lead-live-qa-auth-checkpoint.md. Existing fixture retained, not recreated.
- This is an access blocker, not a product failure or a new acceptance verdict.
  Original technical/release holds, offline-only console execution, actual systemd/
  reboot and Range/mission acceptance remain open. Frozen source/package unchanged;
  no rebuild/load/retag, cleanup, sealing, transfer, deployment or main promotion.

### Retained fixture — generated test login admitted; novice gate authorized

- User authorized automation-owned passwords for temporary test instances. Reused
  the existing generated fixture credential via encrypted origin-bound vault
  storage and normal browser login. No reset, DB edits, fabricated session,
  fixture recreation, credential disclosure or Hermes core/config/plugin change.
- Actual settled browser /api/auth/me returned HTTP200, authentication enabled,
  test Administrator role. Preserved lead-authenticated-admission.json/.png and
  lead-live-qa-auth-resolved.md; the previous declined-login checkpoint is retained.
  Browser reset and transient post-submit401 observations are documented, not
  mistaken for final authentication failure.
- Fresh read-only pre-novice probe verified all672 source and56 package hashes,
  all27 indexed evidence files, exact retained images/ports/helper process,
  schema9/all9 migrations and ten named zero evidence/job/lease counts. Evidence:
  lead-before-novice-live-readback.json. Source/package remain frozen.
- Admit only bounded novice t_fd6474fe with its own encrypted test-login handle.
  Backend t_b9879a3f and independent reviewer t_42a3e664 remain blocked until
  actual predecessor output is independently checked. This is admission only,
  not novice/backend/final acceptance or source/release clearance. Original
  technical/release, archive-only console execution, actual systemd/reboot,
  Range/mission and transfer/deployment holds remain unchanged.

### Retained novice QA — partial local runs preserved; hosted visual continuation

- Novice run99 timed out at735s/720s after actual normal login and partial
  Mission Environment inspection. Run100, a fresh smaller continuation, timed out
  at765s/720s after real five-page navigation. Neither produced a final novice
  receipt or earned gate acceptance. These are worker execution limits, not proof
  of product failure. Original outputs and run dispositions remain preserved.
- Lead recovered run99 partial checkpoint and PNG hashes, and copied actual run100
  navigation output into novice-run100-nav-record.json. Its five screenshot
  references point to one overwritten temporary shot.png; they do not establish
  five distinct visual captures. Attempted Updates/guide/theme JSON outputs were
  absent. Remaining display/layout/theme/guide/route cases are still unverified.
- Continue the same t_fd6474fe on a temporary gpt-6.1-terra/openai-codex card pin
  after successful hosted model smoke. Profile defaults remain unchanged; remove
  the override after this card completes. Require early incremental novice receipt,
  actual visual evidence with distinct retained captures and the unchanged five
  Gate A cases. No candidate/source/package/runtime recreation or gate waiver.
- Backend observer, final independent review and original release/Range/offline
  console/systemd holds remain blocked until actual predecessor evidence is
  independently verified. A successful process-wait exit never means QA passed.

### Hosted novice run101 — launch-boundary stop; independent assessment required

- Run101 ended BLOCKED, not accepted. It retained nine indexed files (one interim
  novice receipt and eight PNGs); build/source display and remaining guide,
  theme, responsive-layout, empty-state and package-route cases are not all complete.
- The novice clicked “Open update and recovery workspace” despite the no-recovery-
  button restriction. The browser then displayed ERR_CONNECTION_TIMED_OUT for the
  configured host-gateway address192.168.65.254. Preserve this prohibited action and
  failure; do not turn it into successful handoff or generic backend-failure evidence.
- Lead verified the exact console changed from stopped to running; StartedAt
  2026-11-19T03:04:34.599169663Z, restart count0, same container/image and loopback-only
  mapping127.0.0.1:18378->8446. Diagnostic loopback GET returned HTTP200; that does
  not qualify the failed advertised operator URL. No automatic stop/undo/recreation.
- Fresh lead-after-novice101-readback.json confirms unchanged672 source/56 package
  identities, exact retained app/helper and ten zero evidence/job/lease table counts.
  This probe does not freshly measure recovery-operation state or prove absence of
  all mutable effects. lead-novice101-artifact-index.json preserves actual file hashes.
- Read-only independent Sol/high assessment t_d1cdeddf owns the launch/fixture URL
  boundary and safe-continuation determination only; it is NOT final Gate C. Novice
  t_fd6474fe, backend t_b9879a3f and final t_42a3e664 remain blocked. Preserve original
  technical/release/offline-console/systemd/Range holds; no source/package/runtime
  repair, rebuild, transfer, deployment, release approval or main promotion occurred.

### 2026-11-19 — Codex development resumed; R9 local presentation checks started

- GPT-6.2 Sol leads direct Codex development. The independent reviewer remains a
  separate quality gate. Assign bounded checks to the lightest suitable agent and
  increase reasoning effort when the decision needs it. Hermes orchestration is
  paused. Its board and prior handoffs are retained as history. Obsidian's
  `projects/nct/NCT Project Hub.md` links to the governing roadmap and evidence.
- Preserved the pending R9 roadmap history on `foundation/evidence-engine-v2`
  and the clean, separate repair at `f5a084c`. Rechecked all 56 entries of
  `package-r2` in Ubuntu Linux against the preserved manifest SHA-256
  `2789fce47238044d5e92cbbdd6ba6a904268272a420c6bd7dd368b760a7af92e`.
- Independent transition review: CLEAR — DOCUMENTED DEVIATION for local
  presentation-only continuation. Verify the displayed build, navigation, empty
  states, and Operator Guide behavior with distinct evidence for both themes and
  viewport sizes on the exact retained app. Prior partial runs remain partial.
  Keep the failed advertised recovery handoff, backend review, final independent
  review, and release and Range acceptance checks open.
- Started Docker Desktop and verified its Linux engine and the existing app's
  exact container/image identities and loopback binding. Its restart policy
  brought the app back. The retained helper and console are stopped. The committed
  repaired guide matches the staged `START-HERE.md` byte for byte. Reviewing the
  earlier 1440 px closed and 390 px open Guide screenshots confirmed partial
  coverage only. The narrow capture shows substantial overlap and nested scrolling
  that require a fresh interaction check. Chrome stopped at `ERR_CERT_AUTHORITY_INVALID`
  on the isolated app. Resume the presentation checks in a trusted, signed-in
  test-browser session. No operator-path acceptance was earned in this pass.
- A follow-up ran the exact `f5a084c` Git snapshot in an offline Linux test
  container with Python 3.12.14. All 82 full-package tests and all seven selected
  Operator Guide contract tests passed. The Guide reflow assertion covers widths
  from 851 through 1400 px. Keep the 390 px interaction check open. The retained
  R9 application was still running on loopback, and no signed-in R9 tab was
  available in Chrome for the live walkthrough.

- The operator signed in and Codex resumed the R9 presentation walkthrough. The
  live Build details disclosure matched the exact R9 build and `f5a084c` commit.
  Menu and sidebar navigation reached the requested workspaces. Evidence Library
  showed its empty state for all six filters and zero retirement decisions.
  The Guide opened, pinned, scrolled, resized, reset and docked. It used Graphite
  and Sage colors, with desktop side-by-side layout verified at 1440 and 1100 px.
  At 390 px the 347 px Guide overlaid almost the full 351 px workspace in both
  themes. Docking moved the overlay. Closing the Guide and sidebar restored the
  content. Keep this narrow usability finding open. Details are in
  `nct-local-candidates/r9-guide-20261118/codex-r9-presentation-walkthrough.md`.
  The retained recovery helper and console remained stopped. Existing recovery,
  backend, final review and release/Range holds continue.
- Independent review returned CLEAR — DOCUMENTED DEVIATION for this presentation
  checkpoint. Keep the 390 px usability finding open for a separate source fix
  and fresh candidate checks of keyboard focus, dismissal, navigation and access
  to the underlying page controls.

### 2026-11-19 — R9 workstation viewport correction

- Operator clarified that 390 px is outside the R9 analyst workstation acceptance
  cases. The phone-width observation remains historical and its proposed source
  fix is removed from R9 qualification. Use 900 px (the prior R4 desktop baseline)
  and 1024 px alongside normal desktop widths for this retest.
- On exact R9, Active Scans at 900 and 1024 px kept 14 px Guide separation and
  no horizontal page overflow in Graphite and Sage. Keyboard toggle and focus
  worked. At 900 px the actual Active Scan card shrank to 57 px with the Guide
  open and 113 px with it closed. At 1024 px those widths were 171 and 227 px.
  The 900 px wrap is an open analyst usability defect in this candidate.
- The prior R4-reviewed CSS-only container-width stacking fix `79ba54014b1e`
  reproduced the remedy in its isolated preview. Its original diff hash matched
  the recorded value and a dry application check passed against current foundation
  source. Carry that fix forward as a separately reviewed source change and test
  on a new candidate. Preserve the frozen R9 artifact and existing release holds.
- Independent review cleared the corrected test scope and recorded the desktop
  layout defect as open for a new candidate.

### 2026-11-19 — R9 workstation stacking fix started

- Apply the previously reviewed CSS-only layout rule on foundation. Build a
  separate local R9 candidate from the frozen guide repair plus the stacking
  change. Verify Active Scans at 900 and 1024 px, in Graphite and Sage, with
  the Guide open and closed. Confirm wide side-by-side layout and the existing
  idle queue behavior. Independent review and candidate verification follow.

### 2026-11-19 — R9 workstation layout verified locally

- Fresh application build `0.16.0-local-20261119-r9-workstation-r3` at
  `57864bce9f154bc5182fdc59de379450acf7011e` passed all 12 live browser
  combinations. Active Scan and Live Discoveries stacked at 900 and 1024 px,
  and stayed side by side at 1440 px. Graphite and Sage both passed with the
  Guide open and closed. The cards remained readable with no horizontal page
  overflow or workspace overlap. Keyboard toggle kept focus and the full
  idle message was visible.
- A static 40-row sample using the same styles verified that keyboard scrolling
  reaches the last discovery and keeps the table headings visible. All 26
  Node checks passed in Linux. The full Linux Python suite passed 2,859 tests,
  with 25 skipped and one dependency deprecation warning. Application compilation
  passed. Independent review returned CLEAR — DOCUMENTED
  DEVIATION for local layout. Primary browser results are from R3. The
  separate novice browser was unavailable for the R3 spot check.
- This checkpoint covers the local application layout. The existing package,
  recovery, backend and Range release holds continue. Evidence is in
  `nct-local-candidates/r9-guide-20261118/codex-r9-workstation-layout.md`.
  The matching layout source change is committed on foundation as `e034d37`.

### 2026-11-19 — Operator Guide docking at narrower workstation widths started

- Give the Guide and workspace distinct full-width panes above and below
  one another. Reuse Dock for placement and Pin for retaining the current
  explanation. Keep the existing side-by-side layout when there is enough
  width. Verify both positions, keyboard focus, themes and access to workspace
  controls on representative pages at 900 and 1024 px.
- Reuse the existing shared Guide, theme, topic, Pin, dock and size preferences.
  Keep the narrow panes in the ordinary page scroll, with Guide access in the
  sticky header. No additional workspace or evidence requests are needed.

### 2026-11-19 — Separate Operator Guide pane verified in the local browser

- At widths up to 1100 px, the same Guide docks before or after the workspace
  in the page scroll. The header Guide button stays available, the sidebar
  stays visible, and the workspace keeps the same width when Guide closes.
  Wider windows retain the existing side Guide.
- Active Scans passed all eight combinations at 900 and 1024 px in Graphite
  SOC and Sage Operations, with 28 px separation and no horizontal overflow.
  The queue disclosures responded to input. Pin held the selected topic
  through docking, workspace interaction, closing, reopening and scrolling.
  Unpin restored contextual updates. Keyboard docking and height resizing
  preserved focus and reset worked.
- Expanded Map reserves a separate area for an open Guide. All eight
  combinations kept 8 px separation and left the Map controls and exit
  reachable. Closing the Guide restored the Map area. A 1024 to 1440 to 1024 px
  transition kept Dock focus. Device collection and history, Host Inventory,
  Hunt, Reach and normal Map passed both dock positions. The Mission
  Environment tutorial highlighted its field and restored the bottom Guide
  on exit.
- Independent reviewer cleared the local layout after the expanded Map issue
  was corrected. The separate novice browser was unavailable, so the final
  visual evidence is from the primary browser. All 26 Node checks and the
  122 focused Linux tests passed. The full Debian run on the final application
  source had 2,886 passing, 25 skipped and two assertions that still checked
  the old Guide placement or code structure. Both assertions were updated
  and passed in the focused rerun. Application compilation also passed.
- Foundation commit `1ba0304ae3d474a85d9a516f1fb4bd62944f8be4` was built
  from its Git archive as `0.16.0-local-20261119-r9-guide-panes-r3`. The
  browser showed the matching build and commit. The Range package and
  recovery qualification remain separate.

### 2026-11-19 — R9 isolated recovery handoff correction started

- Reuse the exact package-r2 artifacts, fresh installer and existing Linux
  fixture service substitutions. In a new fixture, advertise and publish
  HTTPS on the same loopback address reachable by the helper and the
  dedicated Linux operator browser. Trust only the fixture CA in that browser.
- Start with the independent console stopped. Verify a click from a signed-in
  NCT page, automatic browser authentication in recovery, and stable saved
  operation state. Keep this separate from update, restore and Range acceptance.

### 2026-11-19 — R9 isolated recovery handoff passed in Linux Chromium

- The exact R9 application and original pinned recovery image from
  `package-r2` ran in a fresh fixture. The installer advertised the loopback
  address shared by the operator browser and helper. Both validated HTTPS
  with the fixture CA. Docker published only loopback ports 18387 and 18388.
- A signed-in operator clicked **Open update and recovery workspace**. The
  stopped console started, opened over TLS 1.3 and established an authenticated
  session automatically. The launch, console navigation, exchange and
  authenticated status each returned 200. The browser removed the handoff
  fragment and the manual access-code form stayed hidden.
- The baseline completed operation retained its ID, phase and timestamp.
  Both image identities matched. The app and console lacked Docker socket
  access. Evidence is in
  `nct-local-candidates/r9-handoff-20261119/browser-evidence`.
- This qualifies the operator-browser handoff in the isolated Linux fixture.
  Independent review returned CLEAR — DOCUMENTED DEVIATION for this scope.
  Broader backend and final acceptance, Windows workstation acceptance,
  offline-only console delivery, real systemd/reboot and Range release
  remain separate. Frozen source, artifacts and the prior failed fixture
  were preserved.

### 2026-11-19 — Automatic Codex verification and independent R9 handoff checks

- The operating rules now require the primary agent to hand the tested
  candidate to a novice operator and read-only backend observer without a
  separate prompt. Complete stability and reuse checks after both report,
  then obtain independent review before presenting completion.
- The novice independently signed in and opened the recovery workspace in
  a fresh Linux Chromium session. The reason for the separate workspace and
  the numbered steps were clear. Follow-up: identify the displayed completed
  verification as the previous operation so an operator cannot mistake it
  for checks on a newly uploaded update. No upload or update was attempted.
- The backend observer saw the console start from a clean stop while NCT
  and the helper remained up. Both HTTPS ports stayed loopback-only. The
  completed operation was unchanged, with no restarts, out-of-memory events,
  or errors and lock indicators in the sampled logs. Resource use was low
  at the sampled times.
- The stability and reuse pass found one launch and one exchange for the
  novice click, one active fixture set, and zero scan, import, artifact or
  device-collection records. The existing launch and exchange paths handled
  the journey. The exact R9 Linux recovery and package suite passed 171 tests
  with one skipped. This checkpoint covers the local handoff. Full update,
  restore, workstation and Range acceptance remain separate.
- The operator confirmed that automatic checks include fixing findings and
  rerunning the affected checks. New features require user involvement in
  design, integration and evidence correlation before implementation.
- Started the novice wording correction. Label the stored result as the
  latest completed operation and distinguish it from starting a new update.
  Reuse the existing status response and recovery workspace.
- The correction labels completed and restored results across the console.
  The separate next-action text distinguishes an upload from reviewing the
  saved result. Before work starts, state scope and completion checks.
  During work, explain meaningful deviations and their effect.
- Linux Chromium rendered the revised console at 900 and 1024 px with the
  same saved operation snapshot, zero write requests, Upload available
  and Apply inactive. The novice confirmed clear wording and no clipping.
  The backend observer confirmed that the correction reuses the existing
  status response and leaves operations, requests and persistence alone.
- Stability checks found the same request and polling paths, with 162
  Linux recovery and package checks passed, one skipped, and all 26
  interface checks passed. The wording preview used saved state from the
  live handoff. The original R9 package and live console image remain frozen.
- Independent review returned CLEAR — DOCUMENTED DEVIATION for the workflow
  and wording correction. The operating procedure is committed as
  `6cbec7b` and the wording correction is committed as `b2e380f`.

### 2026-11-19 — Offline R9 archive rehearsal started

- Use the frozen R9 package-r2 at `f5a084c` with a clean Linux Docker
  engine, no outside network and dedicated storage. Verify that the
  installer loads the image archive exactly once, starts the package's
  images and establishes trusted HTTPS.
- Run the novice browser and backend observation on the same candidate,
  followed by stability, reuse and independent review. The fixture runs
  the real installed helper with substituted service controls. Real host
  boot, update/restore and Range remain separate.

### 2026-11-19 — Offline R9 archive installation and handoff verified

- The clean Docker 27.5.1 engine had zero images and no outside network.
  The verified package archive was loaded once. Docker recorded three
  image loads and zero pulls. The exact console from the archive ran as
  archive config digest `sha256:d06a48c723bb79c542cb2a8dee8afc73bc3b96f65bb7e72b5eecfaccf8a3357e`.
- The novice used the actual browser button in offline Chromium and entered
  the console automatically over trusted TLS. The backend observer saw a
  clean console launch, no restarts and no change to the completed recovery
  operation. Nested per-service memory was unavailable and the engine logged
  two cgroup accounting diagnostics.
- Stability checks counted one launch, one exchange, and zero evidence or
  collection rows in the sampled tables. All 171 applicable Linux tests
  passed with one skipped. Independent review returned CLEAR — DOCUMENTED
  DEVIATION for offline install and browser handoff. The original archive
  retains the wording already corrected at `b2e380f`.
- Started at 14:18:47 and closed the local gate at 14:25:52 Chicago time.
  Evidence is in `nct-local-candidates/r9-offline-20261119`. Next is the
  isolated update and restore rehearsal with sample evidence. Actual
  systemd/reboot, Windows workstation and Range acceptance remain open.

### 2026-11-19 — R9 update and restore rehearsal started

- Started at 14:28:24 Chicago time. Use the frozen R9 GUI update from
  package-r2 and the manifest-supported Stability-r26 source in an
  isolated Linux engine with no outside network. Seed an existing account
  and synthetic Nmap XML by the normal import path.
- The novice runs upload, Apply, sign-in and Restore in a real browser.
  Validate the original XML digest on the source, on R9 and after restore.
  Verify that evidence added after the update remains preserved separately
  after restore. Run an independent backend observation and stability pass.

### 2026-11-19 — R9 update and restore rehearsal cleared in isolated Linux

- Closed at 14:42:51 Chicago time. Independent review returned CLEAR —
  DOCUMENTED DEVIATION. The novice used trusted HTTPS to sign in, upload and
  apply the exact frozen R9 update, verify the existing account, and restore
  the exact supported Stability-r26 source. Browser evidence and backend
  observations followed the same operation.
- The original sample XML matched byte for byte before update, after update,
  and after restore. A second XML added after update was preserved separately
  during restore. The restored application passed readiness and database
  integrity checks. The operation recorded one upload, one Apply and one
  Restore. The maintenance pause was released.
- The Linux fixture used substituted service controls and could not provide
  per-container memory accounting. The frozen previous-operation wording is
  corrected on foundation at `b2e380f`. See
  `nct-local-candidates/r9-update-restore-20261119` for the receipt and screenshots.
- The wider Debian regression pass completed with 374 passed and one skipped.
  An incompatible Alpine test runner tripped 10 prerequisite failures;
  the Debian rerun passed those checks on the same frozen product source.

### 2026-11-19 — R9 real Linux host and local Windows browser acceptance started

- Started at 14:42:51 Chicago time. Start the exact offline archive on a
  disposable Debian VM using actual systemd, then verify application
  readiness, installed recovery service startup and operator handoff after
  a full VM power cycle. Use loopback forwarding for a local Windows browser
  rehearsal. Target workstation and Range acceptance remain distinct.

### 2026-11-19 — R9 real Linux host and local Windows acceptance cleared

- Closed at 2026-11-19 14:53:43 Chicago time. The exact frozen package-r2 installed from
  its archive into an empty Docker 27.5.1 engine on a disposable Debian VM.
  A full virtual power-off and power-on changed the real kernel boot ID and
  recovery helper invocation. The enabled helper and exact R9 application
  started automatically. Trusted readiness and existing-account sign-in
  passed. The XML sample matched before and after boot.
- The novice used native Windows Firefox with the lab CA installed only in
  the temporary profile. Normal sign-in, byte-identical XML download and
  the actual recovery workspace button passed. Automatic recovery sign-in
  was verified over HTTPS. The designated operator workstation was not used.
- The backend observer independently verified enabled and active services,
  no unexpected restarts or sampled post-boot errors, and the on-disk
  evidence checksum. Stability verified one launch, one exchange, zero
  update or restore actions, a clean database integrity check and no pause.
- Final local Independent Reviewer result: CLEAR — DOCUMENTED DEVIATION.
  The earlier update/restore nested fixture substituted service controls.
  The VM serial log recorded timing and MSR diagnostics during shutdown
  without an established cause. Post-boot checks passed. The frozen
  wording is corrected separately on foundation.
- The local gate combines the previous five verified package routes,
  archive-only console launch, sample-bearing update and exact restore,
  actual Linux boot, and local Windows browser handoff. Receipts are in
  nct-local-candidates/r9-host-acceptance-20261119 and the Obsidian hub.
  The frozen package remains staged. Release sealing, designated Range
  controller and workstation acceptance, and promotion remain separate.
  Range work awaits the designated target and change-control window.

### 2026-11-19 — Local Proxmox R9 rehearsal started

- Started at 2026-11-19 15:27:31 Chicago time. Use a new disposable guest on local
  Proxmox node Rachael to exercise frozen package-r2. Confirm trusted sign-in,
  the recovery handoff and retained sample after a guest restart.
- The existing NCT VM 301 reports the exact Fresh-r5 commit and is outside
  the staged R9 supported upgrade list. Use isolated sample data. The
  Proxmox network and work Range are outside this rehearsal.

### 2026-11-19 — Local Proxmox R9 rehearsal cleared

- Closed at 2026-11-19 15:42:38 Chicago time. On Rachael, disposable VM 351 verified all
  56 files of the exact frozen package-r2 and completed its fresh install.
  The existing VM 301 still served the same verified Fresh-r5 build.
- A full Proxmox guest power cycle produced a different Debian boot ID.
  The exact R9 app and enabled recovery helper returned automatically.
  The sample XML matched byte for byte and existing sign-in worked.
- Guest-local Chromium verified trusted HTTPS, retained sample access, and
  one successful recovery workspace launch and exchange. SQLite passed its
  integrity check. There was no maintenance pause or duplicate action.
- The test guest started after correction of its GRUB firmware media. The
  installer preflight was adjusted to distinguish Docker's internal bridge
  from a physical interface. The browser client's CA was configured before
  a successful retest. No product or frozen package changes were needed.
- Independent reviewer: CLEAR — DOCUMENTED DEVIATION. Independent reviews
  examined recorded results and scripts. Original browser and installer
  artifacts remain in VM 351. See nct-local-candidates/r9-proxmox-20261119.
  The guest is running without a network adapter. Work Range, operator
  workstation access and in-place Fresh-r5 upgrade remain outside this test.

### 2026-11-19 — Fresh R9 replacement on local Proxmox VM 301 started

- The operator authorized replacing the local Fresh-r5 app and all retained
  NCT data with an empty R9 install and deleting disposable VM 351.
  Retain the underlying VM, network path, service address and certificate
  identity used by the Heimdall tile. Keep the work Range out of scope.
- Proxmox accepted the exact package ISO and all 56 files verified in
  VM 301. Both application and console images passed the installed
  Docker engine's normal-security checks before the cutover.
- The prior VM 351 browser screenshot, boot proofs and manifest log were
  exported and their original hashes verified on Rachael before removal.
  Proxmox removed VM 351 and its two owned disks.

### 2026-11-19 — VM 301 fresh R9 installation cleared

- Closed at 2026-11-19 16:06:58 Chicago time. VM 301 serves exact R9 f5a084c at
  172.22.70.40:8445. The existing certificate makes the unchanged Heimdall
  tile open R9 sign-in in Chrome. Authenticated guest HTTPS sign-in and
  recovery launch, exchange and status passed after the controlled restart.
  The database is healthy with one new admin and zero retained evidence.
- The first cold start exceeded the stock installer's probe window.
  After verifying the real running, empty bootstrap, the packaged receipt
  command and resume path continued the installation. Stopped r5 mount
  references and partial helper state were handled with explicit checks.
  Record the startup timing and retry cleanup for installer follow-up.
- Removed Fresh r5's held application data, helper, containers and exact
  release image tags after acceptance. VM 351 and its two disks were removed
  after exporting and hash-verifying its original test artifacts.
- VM 301 retains its guest OS, resources and Blue Net network. The R9 app
  container reached the Arkime viewer (HTTP 401). Kubernetes installation,
  Arkime authentication and work Range remain separate.
- Independent reviewer CLEAR — DOCUMENTED DEVIATION. Independent backend
  confirmed identity and readiness from Windows using the existing CA.
  Evidence: nct-local-candidates/r9-proxmox-301-20261119/README.md.

### 2026-11-19 — VM 301 follow-up application update

- Built application update `456aa5d` on the exact R9 runtime installed
  on VM 301. Archive SHA-256
  `8d08f2948b7776157a83aba2ed196ce96720831d0198b19728542917f08652fc`.
  It accepts only the exact R9 source `f5a084c`. The disposable upgrade
  verified normal sign-in, readiness, retained XML, and Hunt. Compatible
  recovery restored the verified backup and restarted the new application
  image with the original sample still intact.
- On VM 301, the installed R9 application was healthy, with one account,
  no scans or imports, and no update pause. After the operator uploaded
  the offline reference, SearchSploit reported ready with two indexes.
  No network collection or live matching assessment was started.
- The Windows browser could not reach the listening independent recovery
  port. Kali Blue (VM 103) reached it and received the checksum-verified,
  read-only copy. The operator opened the recovery workspace and the
  verified package was submitted there. The package leaves the installed recovery helper untouched;
  the new fresh-install scripts are for a subsequent installer package.
- The live update stopped the original app before attempting backup verification.
  The data folder contained 47,768 files after the offline library upload.
  Extracting the separate verification copy advanced approximately one file
  per second. The installed helper synchronizes each extracted file separately.
  At the operator's direction, verification was stopped before the candidate
  had started or written live data. The recovery helper checked the original
  data and restarted exact R9 build `f5a084c` without swapping in the backup.
  At 17:49 Chicago time, the existing account passed sign-in verification,
  final readiness passed, and the temporary collection pause cleared. The
  original offline library version and both indexes are present. No scan or
  live CVE match was run. The follow-up update remains unapplied.
- Before retrying, rehearse backup verification in isolated Linux with a
  representative large number of files. The live verification attempt was
  interrupted and its backup was never independently verified.

### 2026-11-19 — Large offline library backup verification rehearsal

- Exercise the original R9 source and staged candidate in a disposable Linux
  environment with approximately 48,000 synthetic files. Measure verification
  and restore, check the existing account and original file hashes, and confirm
  the updater still rejects damage or interruption before replacing live data.
- Disposable verification copies now omit per-file disk synchronization. The
  backup archive, its directory, and operation journal remain durable. A copy
  being restored is synchronized after all writes and metadata changes and
  before swap intent. A synchronization failure leaves live data in place.
- On the same 185,975,065-byte archive, verification extraction fell from
  59.148 to 7.367 seconds. Per-file synchronization calls in the verification
  tree fell from 48,005 to zero. These are isolated Linux measurements.
- The signed-in Chromium walkthrough installed `456aa5d` from original R9
  `f5a084c`, then restored the original runtime and cleared the collection
  pause. Verification and restore extraction took 6.642 and 7.134 seconds
  during that walkthrough. All 48,000 synthetic files and original XML matched
  after recovery. The later XML was preserved separately. The browser and
  backend reviews saw no duplicate operations or unexpected restarts.
- Focused regression tests covered all four extraction purposes, preserved
  modes and ownership, corrupted backups, interrupted swaps, and refusal to
  swap after a synchronization failure. A retry rebuilt the incomplete copy.
  Manually verifying the saved backup also passed while collection stayed
  unpaused. The full suite exposed an outdated modern-docker readiness
  assertion. It now checks the existing trusted HTTPS readiness helper and
  continues checking the original probes for the other launchers.
- Clean Linux rerun passed 2,926 tests. The optional sealed R4 package check
  was skipped because that package was not mounted. All 25 JavaScript runtime
  checks passed. Novice, backend, stability and independent review cleared
  this isolated rehearsal.
- The change is in the host recovery helper. VM 301 stayed on original R9.
  Qualify and apply a trusted helper upgrade before repeating the application
  update on VM 301. The existing application archive cannot replace the helper.

### 2026-11-19 — VM 301 verified helper replacement and application retry

- Rehearsed the exact helper-only replacement with real old and new Linux
  helper processes. Startup failure restored the original helper. An
  interruption after replacement reconciled on retry, and a completed retry
  was idempotent. The original app and recovery operation remained intact.
- On authorized local VM 301, installed the verified `0fa1716` host helper,
  retained the exact prior helper, and confirmed readiness without restarting
  the original R9 app. The old release-specific helper upgrader supports a
  different source and console; this transaction replaced only the host
  helper under its existing maintenance lock.
- Captured original R9 record counts and hashes of both active SearchSploit
  indexes and their metadata. The pinned `456aa5d` archive validated and applied
  through the authenticated recovery workspace in Kali Blue.
- At 19:00 Chicago time, exact build `456aa5d` reported healthy and the recovery
  operation was complete. The independent backup, retained-evidence check, and
  existing-account sign-in passed. The temporary collection pause cleared.
- Both SearchSploit indexes and their version metadata matched their original
  SHA-256 hashes. The updated app showed the same offline database ready.
  Read-only comparison against the verified backup matched the original saved
  network, both scopes, and account identity, role and enabled state. Counts
  matched, including zero scans and artifact observations. No collection or
  live CVE match was run. Independent review cleared this local deployment.

### 2026-11-19 — Offline CVE matching runtime repair and Blue Net retry

- Reproduced the VM 301 failure with the active offline SearchSploit library.
  The official SearchSploit script requires Bash, which was missing from the
  Alpine NCT runtime. Library files alone had made the status appear ready.
- Added Bash to the foundation runtime image and rebuilt on Linux. Confirmed
  Bash in the rebuilt image and passed 30 SearchSploit and automated ingestion
  tests. The foundation image has not been promoted to main or packaged.
- Installed only the official Bash package in the running VM 301 container
  and verified an offline lookup. This live repair survives a container
  restart but must be included in the image used for future recreation.
- Retried only the failed Blue Net SearchSploit assessment through NCT's
  authenticated saved-analysis API. The completed attempt released its worker
  lease and linked the same retained XML and offline library. Their hashes and
  the scan count stayed unchanged. Hunt displayed 42 candidate references
  across four service rows on one system, including 16 unique CVEs. All nine
  product/version queries completed.
- The local instance had no retained scan evidence for the Workstations, DMZ
  or Servers networks at the time of verification.

### 2026-11-19 — R9 Bash rebuild and offline evidence rehearsal started

- Started at 21:11 Chicago time using exact foundation commit `0bed981`.
  Build dedicated application and recovery images. Use disposable Linux with
  synthetic retained evidence to verify fresh-install CVE matching, then take
  a supported source through the update and restore workflow.
- Require novice and backend checks on the same candidate, byte-level
  evidence verification, stability checks, and independent review. This
  qualification is local and does not authorize release sealing or a change
  to either Range installation.

### 2026-11-19 — R9 Bash rebuild and offline evidence rehearsal cleared

- Closed at 21:25 Chicago time. Exact commit `0bed981` produced staged
  local build `0.16.0-local-r9-bash-0bed981`. Linux verified all 56 package
  files and shell syntax. Evidence is under `nct-local-candidates/r9-bash-0bed981`.
- Fresh installation used an empty offline Docker engine. The novice uploaded
  the reference fixture and downloaded the original synthetic XML with matching
  bytes. The official SearchSploit script ran with the Bash shipped in the image.
  One successful query returned 18 candidate references and 14 unique CVEs.
- The exact Stability-r26 source passed the GUI update and restore. Existing
  account sign-in and readiness passed after both operations. The original XML
  and offline reference bytes matched at every stage. Restore preserved later
  XML separately and returned the exact original source image.
- Stability found one upload, one Apply, one Restore, zero active leases,
  successful database integrity checks, and a cleared maintenance pause.
  No scans ran. Linux reported 2,902 passed and 25 skipped. All 26 Node runtime
  checks passed separately. Novice, backend, and independent checks cleared.
- Independent Reviewer: CLEAR — DOCUMENTED DEVIATION. The isolated service
  manager and port checks were substituted, and the intermediate offline
  reference bytes were verified by the backend observer. The staged candidate
  remains unsealed. Other upgrade sources and work Range acceptance are separate.

### 2026-11-19 — Local VM 301 R9 Bash update started

- Started at 21:49 Chicago time. VM 301 was healthy on exact 456aa5d.
  The qualified target image stays byte-identical. A separate update archive
  explicitly admits only that live source. Archive SHA-256 is
  41debc59129aee3a9f6e498127b058b32124bb5efe6cfaa9475bede3f2f2f43a.
- The same-source disposable update and restore used the installed helper
  revision and original R9 console. It verified existing sign-in, original XML,
  six offline reference files, and later-evidence preservation. The test used the
  exact source image without the live container’s manual Bash package addition.
  Independent review cleared the rehearsal with that documented difference.
- Kali Blue received the checksum-verified read-only ISO. NCT and Recovery
  verified the exact package and source. Apply began after the live scan queue
  cleared. The evidence baseline included 99 retained artifacts and 11 evidence
  encounters. Work Range acceptance remains separate.

### 2026-11-19 — Local VM 301 R9 Bash update verified

- Completed at 22:18 Chicago time. Update and Recovery in Kali Blue applied exact
  0bed981 on VM 301. The cold backup passed independent restore verification.
  All 48,047 pre-update files, including 47,763 offline library files, matched
  after Apply. All 111 registered evidence identities matched. SQLite passed.
- The browser retained 99 displayed artifacts, 11 evidence encounters, and all
  10 source links. A Blue Net XML download matched its pre-update hash byte for
  byte. The pre-existing missing directory for the second Servers attempt was
  visible before Apply.
- Packaged Bash 5.3.9 ran a fresh offline lookup against the original two
  SearchSploit indexes using the saved Blue Net evidence. The lookup returned
  18 candidate references and 14 unique CVEs. No new scan ran.
- The Kali form rejected the initial verification. The existing account then
  verified through the same recovery service with the installed HTTPS trust.
  The saved operation reached complete and the collection pause cleared.
  The recovery workspace returned to NCT, readiness passed, and the temporary
  Kali transfer media was detached.
- Independent Reviewer: CLEAR — DOCUMENTED DEVIATION for local VM 301 and the
  same-source rehearsal. Work Range acceptance remains open.

### 2026-11-19 — R9 Range acceptance and standing local validation policy

- The operator accepted the verified local Proxmox run on VM 301 as the R9
  Range acceptance evidence for exact build `0bed981`. The separate work Range
  acceptance task was closed by the operator's decision. See
  `nct-local-candidates/r9-bash-vm301-20261119/README.md` for the actual checks.
- For all future features and fixes, prove the changed workflow in the local
  Proxmox Range before completion. Keep the existing novice, backend, stability
  and independent review checks, with applicable failure, restart and retained
  evidence checks. Record exact build and outcome for each pass.

# Phase 1 stabilization rehearsal · 30 December 2026

**Accepted as the stable local demonstration build on 30 December 2026.** Keep earlier rehearsal packages out of service.

## VM 301 installation and planned restart

30 December 2026, Chicago time. The administrator approved the Recovery change,
vault transfer, update and restart. At 09:06 the installed application was
`45ee6c6`. The package for the retained `4530211` console completed the Recovery
upgrade. Signed-in Recovery showed the earlier saved result before the application
changed. The transfer kept the existing key and authorized only the verified
`6f5a3f1` application. No extra account or device trust was added.

- Application upload SHA-256 `2651cea3b5f6db5e0e0b9f2725cdee5c3251bde307ceaff44c3b7d042fded9f1`.
- Runtime SHA-256 `42c72bddb048ee9a8d65ad24cabab80dec324d7a8727e0eab3919792b5b577e3`.
- Updates and Recovery archived one completed upload, validated the release at
  09:12 and accepted installation at 09:13. The separately restored backup matched
  at 09:16:21. A waiting message at 09:16:31 cleared by 09:16:40 without a retry.
  The installed evidence passed. Existing sign-in passed at 09:18:06. The browser
  returned to NCT automatically after the completed result at 09:18:49.
- The first comparison correctly stopped while the console was closing.
  At 09:19:03 it had exited with code 137 and no out-of-memory flag.
  The retained system log did not cover that stop, so the cause is unknown.
  The repeated comparison passed. All 96,064 files, 193 registered artifacts,
  configuration, permissions, protected key and both managed accounts matched.
  Across 141 tables and 4,926 rows, only sessions changed. Two expired and
  two new administrator sessions appeared. Both retirement histories matched
  their respective protected copies. Three earlier Recovery records and all
  four sets of helper backup files matched. The queue was idle and unpaused.
- Proxmox showed no pending configuration changes. At 09:20 only VM 301
  received a normal shutdown and restart request.

### Automatic startup and signed-in return

The Linux boot ID changed from `30a36ee2-cc6b-4028-b5f9-5896189b586e` to
`f142fd7e-0907-4d76-a52d-d28d99b9b1a2`. The guest initially reported both
services queued. No one started the services manually during this test.

| Chicago time | Observation |
|---|---|
| 09:21:28 | Linux booted. |
| 09:23:45 | The container runtime became active. |
| 09:24:15 | The verified NCT container started with the same identity. |
| 09:24:24 and 09:24:28 | Docker and the Recovery service became active. Both were enabled with zero retries. The console stayed closed until requested. |
| About 09:25:39 and 09:26:10 | Chrome initially reported connection refused. |
| 09:25:47 to 09:26:37 | NCT logged application initialization and completion. The listener opened about 142 seconds after the container started. |
| About 09:26:46 | Reload reached the signed-in Updates and Recovery page. |
| 09:27:41 | Recovery showed the administrator, a fresh helper response, the running application and the saved 6f5a3f1 Update complete result. |
| 09:28 | Return closed the workspace (exit 0) and reached Network Scope. System Health & Storage reported live measurements and 29.4 GiB free of 88.3 GiB. All five work counters were zero. Five items on the displayed page still needed scope review. |

The VM reported substantial disk waits during startup. This observation does
not establish the cause of the delay or explain the earlier worker loss.
Do not treat process start as operator readiness. Record both times on future boots.
No update retry, recovery restore or manual service start was needed.

### Post-restart preservation

The final comparison ran from 09:28:16 to 09:32:44 Chicago. Proxmox returned
the job number after two minutes. The original job continued and exited successfully.
At 09:33 the guest was running and both services were active.

- The certificate-checked health response matched the build and full commit.
  Readiness returned ready and healthy. No pause, maintenance marker or unfinished
  work remained. The same application instance kept its 09:24:15 start time with
  zero retries. Recovery verified the mounted retirement history against the application.
- The operation record, migration journal and original data manifest matched
  their pre-reboot fingerprints. The backup itself matched its recorded checksum.
  The active and archived histories matched their separate protected copies.
  Prior Recovery records, helper backups and the installed service file matched.
- All 96,064 files and 193 registered artifacts matched the baseline. The integrity
  check covered 141 tables and 4,926 rows. The same two expired sessions and two new
  administrator sign-ins accounted for all differences. Both users, all three scopes,
  grants, policies, assignments, audit and both managed accounts matched. The protected
  key matched its recovery copy, trust remained empty and mounts stayed read-only.
  These checks did not attempt device authentication.

**Independent review** · 09:28–09:34 Chicago. The operator walkthrough passed. Backend and independent quality review returned CLEAR — DOCUMENTED DEVIATION for Phase 1 technical acceptance on the local Range. Track the slow boot and the unexplained first console exit. The post-boot console closed cleanly.

### Stable demonstration decision

Use the verified Range build `6f5a3f1` for the demonstration. Keep live evidence
unchanged. Use the qualified isolated copy for actions that change data.

| Show | Acceptance evidence |
|---|---|
| A restricted analyst can obtain an allowed original but cannot open another scope's evidence. | [Fresh and populated checks](#disposable-range-verification) and [original downloads](#reviewed-recovery-6f5a3f1) |
| Two reviewers see one saved decision and one request to refresh. | [Ten paired decisions](#disposable-range-verification) |
| Canceling a Recovery action sends no request. A prior success can be checked separately from current health. | [Cancellation](#reviewed-recovery-6f5a3f1) and [live signed-in return](#automatic-startup-and-signed-in-return) |

Chris accepted `6f5a3f1fdf0ae40f7a8934a78f845092c0fa4f0e` as the stable demonstration build on 30 December 2026 at 09:35 Chicago. This closes Phase 1 and authorizes Phase 2. The live record is in `e07c57f`. The qualified migration for VM 301 used `261d063`.
Mission acceptance and release on main remain separate decisions.

## Matching the Recovery console on VM 301

30 December 2026, Chicago. The application and paired Recovery release remain
`6f5a3f1`. Staging tool `261d063` accepts exactly one starting console per package.
The first live check of the 4530211 package passed at 08:48 without applying changes.
The dated installation receipts link the observed starting console to the installed host.
Keep earlier receipts in order. The generic receipt alone does not identify the latest upgrade.

| Starting console | Sealed manifest SHA-256 | Package SHA-256 |
|---|---|---|
| 4530211 on 301 | `3605065402cadaf5d496f199e89f346c3a3d97ee5c6dc32ac262fd37c8b566e1` | `29b66eae83be4f0d16b69a83d275ca90ac14a23c85a5d348e6459c1b4bc9ba26` |
| 1ae2654 in Linux | `ebfdf2e8fd37a8809fa25a1cfc609a8b7c70b55badc1fd9fe948577cf26beab4` | `0fcf12906faf36fd5ba59e6ca94199fb6e263e12339040538edee9e2af0ce6cb` |

**Offline Linux, 08:43–08:49.** Both packages reproduced. The 114 focused checks
and four boots passed. The first serial capture missed the final marker. The on-disk
record matched that boot and the serial log showed a clean shutdown. The next three
boots had both records. The wrong source package was refused. Interrupted migration,
reversal, reinstallation, sign-in, downloads and rollback with both retirements passed.
Final Linux log SHA-256 `9e5f2bcae67c28689b3f860f1193ad6f051e7d72be6f93c05342ee955a46cb96`.

**Vault transfer rehearsal, 08:52–08:55.** Both reviewers cleared the revised
one-time transfer tool `96d44ef185a92ace51f57b2a2702982ef076f0bf2cfdfe9de0e5abfeb71aeff5`.
It rejects inconsistent verified outcomes, active work and unknown write status.
Reordered mounts compare equal. Changes or duplicates still stop the transfer.
All 56 receipt cases passed. Four private file trials reversed approval after no
change, validation, failure before writes and verified restore. These used synthetic
key material and simulated service checks. Returning approval does not reset the operation
or permit another attempt. Recheck the receipt and runtime before proceeding.

**Matching console trial on local Proxmox.** Only the verified release software
was exported from 301. The first transfer lost contact with the guest. A smaller
block size worked and all 68,771,840 bytes matched before boot. The temporary
export on 301 was removed after verification. The 301 preflight passed again.
The disposable trial used synthetic data with networking disabled. The first boot
showed the same serial recording gap as Linux. The log on disk included the
successful restart marker, exact XML and device downloads and boot ID
`880b2e69-5f00-442e-afc4-b808884a8112`. The console matched the ID and clean
shutdown. The remaining boots continued on that disk.

**Proxmox result, 08:46–09:04.** All four boots passed. The three later boots
matched both disk and serial markers with clean shutdowns. The trial refused the
other package, recovered two injected interruptions, reversed and repeated the
migration, verified sign-in and both downloads, updated NCT and restored the original
application. Both retirement receipts survived and later work stayed separate.
Final log SHA-256 `7070ed98a6d77848c94f818dceb63848dc935b941352b5a1120d4071577ab224`.
Both scratch disks and all three test uploads were cleared. Only the small protected
test logs were kept on the host.

**301 before installation.** At 09:00 all 17 application layers and configuration
matched the staged package. The untagged software was loaded only. The live runtime
was 45ee6c6, idle with three unexpired administrator sessions. At 09:02 the repeat
archive check matched the protected copies, active history, all files and the
configuration. Its strict no-change check stopped at the sessions table. A separate
read-only check established both removed sessions had expired and the new one was
an administrator sign-in. All 140 other tables and vault records matched.

**Deployment review, 09:04 Chicago.** CLEAR — DOCUMENTED DEVIATION for controlled
deployment after maintenance approval. The first boot record gap is documented above.
Recheck for unfinished work and compare preservation before transferring approval.
Verify the live upgrade and signed-in return after a planned boot. Demonstration
approval is a separate decision.

## VM 301 archive and console identity

30 December 2026 · 08:24–08:33 Chicago. The administrator approved archiving only the
inactive history. The Linux trial passed 22 checks including refusal of a damaged receipt
and reversal on a failed final check. Independent review cleared the archive with the
legacy references recorded below. The service stayed up and the queue was idle.

- Verified copies of both histories and the Recovery configuration are under
  `/var/lib/nct/retirement-archive-6f5a3f1` on 301. The inactive original moved intact to
  `retained` under that directory. This protects against a mistaken move, not loss of the VM.
  The mounted directory, its two audit records and the reconciliation receipt stayed put.
  Contents, ownership, modes, modification times and original file identities matched.
  The application verified the one remaining location at revision zero.
- All 96,064 saved files, 193 registered artifacts and 4,926 rows across 141 tables
  matched. Both users, grants, three scopes, two managed accounts, vault protection,
  trust settings and the configuration matched. No active work or pause was present.
- The two stopped November R9 containers still reference the old path. Neither has
  automatic restart enabled. Keep them stopped. Before any legacy use, obtain a new
  comparison under the maintenance and history locks. If there is any divergence, stop.
  For an approved reversal with unchanged history and an absent original path, return
  only the retained original to `/var/lib/nct/retirement-guard`. This restores the
  two-location migration block. Never merge it into the mounted directory.
- Archive script SHA-256 `ac6c5b6028e5ab0b68130f09668c9f5ff02dfb5cad328f8cac2938306c3b009a`.
  The temporary media was ejected and its host upload cleared.

At 08:36 Chicago, preflight correctly refused the rehearsal baseline. The named 4530211
receipt matched the console and configuration. The generic receipt covers an earlier
replacement. Both the field runtime and the exported image configuration matched prior
deployment records. Console restrictions remained in place. The next trial seals one
source console per package and keeps the target application and helper unchanged.
All 114 focused Linux checks passed. This is development clearance only.

## VM 301 retirement check

30 December 2026 · 07:31–07:43 Chicago, image check extended to 07:48 · **History verified. Migration blocked.**

The initial safety check stopped because two real directories exist. The running application
mounts `/var/lib/nct/deployment/retirement-guard`, also the default for the installed
Recovery state directory. The other directory is `/var/lib/nct/retirement-guard`.
Neither directory is empty. The read-only comparison used the validation routines from
`45ee6c6`, a read-only database transaction and a check that the application identity,
start time, configuration and protected record metadata remained stable during observation.

- The database had zero retirements, revision zero and zero indexed retirement identities.
  Both locations matched its installation, data identity, lineage, latest revision and event
  set. Neither held an unresolved restore. Zero retirements says nothing about how many
  original evidence files are stored.
- Five shared receipts passed integrity checks. Their differing fields were the recorded
  times and corresponding checksums. Only the mounted location had the two audit records.
  They showed a hold and a successful reconciliation for the same operation. The resolution
  matched the current database history and its separate reconciliation receipt.
- The health response and completed installation receipt identified `45ee6c6`.
  The [archived package](PHASE1_WORKSTATIONS.md#batch-approval-update-qualification-on-30-december-2026)
  matched the recorded package checksum. The archive configuration identifier (`82853837…`)
  matched the saved manifest. The running identifier (`bb472bb3…`) matched the recorded
  candidate and verified runtime. All 17 ordered filesystem layers, the image creation time
  and five nonempty image settings matched. Independent reconstruction from the archived
  package produced the exact running manifest digest. Streaming the pinned image inside
  301 confirmed that the configuration bytes matched the archived digest. Comparing the
  two different kinds of identifiers directly would incorrectly reject this installation.
- These checks verified retirement records and release identity only. The previous install's
  file verification was not repeated on the live system.

**Earlier hold, superseded by the archive above.** Migration was blocked until the host administrator
approved a storage plan and the safety checks passed. Only the administrator should carry
out an approved plan. Preserve the mounted directory and its restore audit.

**Proposed plan for review.** In a maintenance window, first confirm exclusive access, no pending
work and no other users of either location. Take a protected, verified copy of both histories
and the configuration outside both recognized paths. Repeat the comparison. If anything
differs, stop. The proposed action is to set the unmounted copy aside intact, verify the
mounted history alone with the matching Recovery checks and confirm startup and access.
If verification fails, restore the original layout before resuming work. Do not merge,
overwrite or discard either history. No such action was taken on 301.

In isolated Linux a new synthetic exercise recreated both initialized directories, revision
zero and the additional restore audit on the mounted side. Preflight refused that layout.
Moving only the simulated alternate directory aside allowed verification of the same mounted
directory. Returning it restored the refusal. Both sets of file hashes and inode numbers,
the database bytes and the configuration matched throughout. All 22 focused tests passed
with one dependency deprecation warning. This was an offline verification of the storage
check. It did not test moving a live folder or a production restart.

| Supplemental trial | SHA-256 |
|---|---|
| Two-location comparison | `610ec41af2ebe4d6ced2c1e38eaac559f44b666f2e37d2e2d599faa52fcb6a83` |
| Synthetic Linux exercise | `80bf666ea5be56a6207d380ba54dbff1c64435f0544653dbe36f2645640b704d` |

## Disposable Range verification

The first two attempts stopped after fresh setup. The serial stream lost the completion
message when the login prompt appeared. Both disk records showed success. Masking the
console service alone did not fix the output. Matching the boot IDs to the disk records
allowed an exploratory continuation. That run restored both sample retirement decisions
and matched the Linux acceptance receipt. The final run used fresh disks with separate
login and test output and required both serial and disk results.

**Final repeat · 07:43:48–07:49:04 Chicago.** On Rachael, both read-only test images
matched the checksums below and each converted disk compared equal before use. No virtual
network interfaces were attached. The two-boot installation and four-boot retirement tests
each required a clean power-down and the expected milestone in both serial and saved
output on every boot. All six passed. No interrupt delivery or unchecked MSR warning
appeared in those serial logs.

- The fresh installation receipt matched Linux byte for byte. Fresh and upgraded instances
  checked administrator and restricted access, including denied access across scopes.
  All ten paired submissions produced one accepted decision and one conflict. The separate
  storage test completed 120 concurrent reads.
- The populated rehearsal checked 48,025 backup files, verified sign-in, restored original
  permissions, settings, vault access and evidence, and preserved later work separately.
  The restored Map kept overlapping addresses separate. The longest observed extraction
  and comparison gap was 1.97 seconds. The longest installed check interval was 2.53 seconds.
- The four-boot trial refused competing histories without stopping the test application.
  Migration, update and restore each returned success. Two sample retirement decisions,
  one before migration and one after update, remained verified on the original application
  after rollback. Both downloads, access and later work were checked. This exercises
  a single verified location after the simulated conflict was removed. It does not clear
  the two-location condition on VM 301.

| Disposable check | SHA-256 of saved output at verification |
|---|---|
| Two-boot run | `7e67ee84ed7da1b6999fab683d723c9edcdfcb2829cba5963149894a15b037a5` |
| Four-boot migration, update and restore | `bb81c3b8b8180337d880b46eebda36c1a4b38d0e1a1c37c70a53fdf97e335994` |

**Independent review · CLEAR — DOCUMENTED DEVIATION.** This covers the isolated results
and read-only findings. The initial console capture issue is documented above. Both
rehearsals were repeated in full. The host was cleared of the temporary disks and four
uploaded test images. VM 301 remained running on its original build.

## Reviewed recovery 6f5a3f1

30 December 2026 · Application and Recovery `6f5a3f1fdf0ae40f7a8934a78f845092c0fa4f0e`.
Separate migration tooling `defb4332ac5a7be56a3a233af4da5b715a5e6ef7` pairs this exact console
with its host. Do not mix these components with previous rehearsals.

**Operator safety.** Go to diagnostics expands and focuses the panel. Retry connection reads
status. The recovery dialog identifies the original release, operation and the effect of
restoring the backup or restarting the original software. Cancel has initial focus. Unknown
writes and retirement warnings require the operator to acknowledge administrator review.
This is an acknowledgment, not a second administrator login. The host checks the selected
action and saved operation while holding both locks. It rejects stale, incomplete, duplicate
and overlapping requests before stopping the application. The old unbound restore request
is no longer accepted. Use matching tools for acceptance runs, including baseline tests.

A returning novice tried a simulated interruption with the rendered console in Chrome.
Diagnostics opened in one step. A second Enter, Escape and Cancel returned to review without
a request. A separate isolated Chromium test at 1024 pixels showed no request from a stale
tab and exactly one simulated request after deliberate confirmation. A host test checked
changed backup data even with the same operation and phase. See [operator steps](NCT_UPDATES_AND_RECOVERY.md).

**Isolated Linux.** All 3,639 regression checks across six groups passed. The 453 packaged
checks and 105 migration checks overlap other tests. All 27 JavaScript suites and desktop
browser checks passed. The paired build also passed fresh offline setup and cold restart
on Docker 27.5.1 with the default state location and on 20.10.24 with a custom location.
Both trials resumed interrupted setup and checked account restrictions and original downloads.
Only the newer engine was tested for populated upgrade and rollback.

The populated HTTPS exercise used synthetic 45ee6c6 data. Ten paired reviews saved one
decision per pair and returned a conflict to the other reviewer. A separate storage exercise
made 120 concurrent reads. Checks included the access preview, revocation after sign-in,
Map isolation, Help, saved layout, disk and queues. The update checked a 48,025-file backup,
verified sign-in and restarted. Explicit rollback returned the original application, accounts,
vault access, evidence and permissions. Later changes were preserved separately.

| Observed step | Seconds within that step | Longest observed gap |
|---|---:|---:|
| Database ready after NCT stopped | 0.77 | — |
| Verification copy matched | 13.45 | 2.07 |
| Installed evidence matched | 7.08 | 3.94 |

Timings describe this guest only. The earlier 44-second wait and missing worker remain
unexplained. Keep startup and workload diagnostics if either recurs.

A separate four-boot exercise checked the installed service with a smaller synthetic dataset.
The original application already used one verified retirement history. A competing location
blocked migration while the application continued running. Reversal after interruption,
refusal of damaged records, reapplication and a signed-in restart passed. The first actual
sample retirement predated migration. The second followed update and cold restart. Both receipts
matched on the original 45ee6c6 software after recovery. The upgraded helper remained in place.
The later sample file remained separate. This does not establish the state of VM 301.

Independent backend review matched 845 source files, six staged scripts, the 17 application
layers across fresh and update packages and the eight console layers across fresh and standalone
archives. Loading the standalone console in a separate empty Linux guest produced just the
expected image and started no containers. The web update does not replace the host helper.
Both disposable test discs matched the source disks and all three files on each matched
after extraction. Neither test disc is an installer for VM 301.

Two further boots of separate copies checked delayed Docker availability and a deliberate
stop during startup. The first returned automatically with both sockets reachable and the
console closed. The second showed failed with zero restarts after cancellation. No running
helper remained. The hold blocked an explicit start. A separate maintenance stop persisted
through a Docker restart.
See [startup guidance](NCT_UPDATES_AND_RECOVERY.md#recovery-after-host-startup).

**Independent review · CLEAR — DOCUMENTED DEVIATION.** Proceed to disposable Proxmox only.
The Windows virtualization layer logged an interrupt delivery warning on each guest run.
The two startup fault tests and the empty console import also logged an unchecked MSR write
after the power-down message. Their checks returned success before shutdown. The cause is
unresolved. Keep the logs and check the independent Proxmox runs for similar warnings.

| Test record | SHA-256 |
|---|---|
| Fresh QA ZIP | `4edeebee65a7a69ffa0a47c8608488340242960c47f233ee74cdfadb86ccdc4e` |
| Fresh acceptance | `f26a3591575f59223cd92296875c130dcf4faf48d869602f5dbdb0f063fa23cc` |
| Web update | `2651cea3b5f6db5e0e0b9f2725cdee5c3251bde307ceaff44c3b7d042fded9f1` |
| Migration archive | `c256a80bfceef105666905ddef3a28e6fb5451e2b45b9d2458cd2ec953a171b4` |
| Migration manifest | `2e74b8664ac661741f449677178ba9b12506d8c3936d408a813f0e487ce4cf5a` |
| Console only | `7dd0fd07a949497b79afafaec6ccf421575b9e24d41e5ba87efa551729596f74` |
| Populated Linux report | `09ba207c1b8c725ab3c1958ba890dd58308c10695d84ff8e4141e4bffb6c7266` |
| Combined Linux report | `996b10ebdfb4bf1856396e57e57d6e8c7ed52b1d8223462ec779de0a7ffa63c8` |
| Disposable Range test image | `11a5def3b17e0b31e6e21481f03429b5cf4e487b87b2990aa3a4a9dc559f617d` |
| Disposable retirement test image | `772993118746adaebfe38bd5674357c68faf9aa949e5396a46c8332abd92f83c` |

**Supplemental read-only comparison · 06:05–06:07 Chicago.** A separate copy of the restored
Linux guest matched the application's two retirement events against their protected receipts.
A second empty history folder blocked comparison. Removing only the test folder restored
the same result. The configuration, protected file hashes, container ID and start time
matched before and after. The virtualization interrupt warning and a post-power-down MSR
warning recurred. Independent review cleared the observer alone for read-only use after
sign-in. The test wrapper must stay isolated. No live check or migration is implied.

- Observer SHA-256 `a4b494197b9738cfde77ecba70fed1741817feb32ae194f3d17bb7a7264513fb`
- Trial record SHA-256 `814f7e2fe6d7c1bc7e50f1c23768789fda510ee4262ce5c80682af5fcc2edf48`

**Checks identified before deployment.** See [the later installation](#vm-301-installation-and-planned-restart) for results. Qualify the [installed console](#vm-301-archive-and-console-identity)
before applying the live migration. Repeat the read-only verification at maintenance time.
Stop on disagreement. Preserve existing work, accounts,
permissions, vault access, trust and evidence. Review the baseline and transfer independently.
A live restart needs an approved window. Record the new boot identity and automatic service
startup before manual intervention, including logs if startup fails. Verify signed-in return,
queue preservation, both accounts and a complete file and access comparison.

**Demonstration decision.** Show the exact build, scope-separated evidence and original downloads
with restricted access. Demonstrate review conflict feedback and safe Recovery cancellation.
Present any unresolved exceptions for explicit operator approval. A positive decision covers
the stable demonstration only. Mission release, main and new collection authority remain separate.

## Confirmation safety hold

At 05:43 Chicago the independent reviewer cleared the Linux results below and halted release.
A first-time operator used the rendered console with simulated interrupted status. Cancel sent
no request. The browser initially focused OK, the Guide used "Retry" for a status read and
diagnostics remained collapsed. An older tab could request recovery of a different operation.
No unintended restore was observed. Replace these packages and recheck both platforms.

## Replacement build 7766eb7

30 December 2026 · Isolated Linux only. The earlier 39e4f8a and 1af7c47 packages remain superseded.
Application and Recovery source `7766eb7d3b18b9b7bb0ceaad36e1dadcbf8b778d`.
Migration tooling `f013c18656d6ee607129906bbb460df96f5712ea` stages that exact helper
and requires the existing application to verify the configured retirement history before transfer.
It does not automatically select between two existing histories.

- All 3,636 regression checks passed across six isolated test groups. The extracted software
  matched source. The packaged run passed 452 checks, all 27 JavaScript suites passed and
  the desktop browser walkthrough passed. The separate migration rerun passed 105 checks
  including the older sealed console test. Counts overlap.
- A fresh offline installation on Docker 27.5.1 used the default Recovery state location.
  Docker 20.10.24 used a separate custom state location for fresh installation only.
  Both refused occupied storage, resumed interrupted setup, found one protected history
  before and after boot, and returned matching original XML and device downloads.
  Scripted administrator and restricted-user checks covered default denial, scope inheritance,
  opting out, permission changes and invalidation of earlier sessions.
- The populated 45ee6c6 update used the same application image as fresh setup. It verified a
  48,025-file backup. Ten authenticated review pairs each produced one accepted decision and
  one conflict. Backup extraction and comparison reported within 2.60 seconds between observed
  updates and the installed check within 2.53 seconds. These are observations, not guarantees.
  Restore verified roles, vault access, settings, saved layouts, workload, queue, scoped addresses,
  original evidence and later changes preserved separately. No live network collection.
- The Windows virtualization layer logged interrupt warnings. Count only successful guest
  reports with orderly power-off. Do not infer live health or mission readiness from these tests.

| Record | SHA-256 |
|---|---|
| Fresh offline QA ZIP | `e36486d83f484d3899cff849ca1a1a044448f8c4789aa1d5b4a55c884199e192` |
| Fresh acceptance record | `f7243b5db9360300ddae07436fb4551368f16486b1305a998cfe012e53e56467` |
| Web update | `d90c1ba448dc44be991299b5cabb57b1a044eb3c825bb9371115e3e1fe600ee1` |
| Recovery migration | `5af7a84abe9b253649cdf84b3a6feaa1e830933b159a15213532304315082a43` |
| Migration manifest | `9e522e20ee6e7592e2e09bb3a4f3bea76567b96766e100d0b7ab87e0831749e0` |
| Console-only archive | `fa126c05a3ed284bec012993a7fbcb8a9bed8eba518c9571de0065e504b7863e` |
| Populated Linux report | `f87b610cdbc5fd1e1f29e18d476f67aad8887fc506182e1a65ddbc1448c1e878` |
| Combined Linux report | `e69119e9d960858a2709dde01e78e661044b9efef891fe479f69d30e3789b22d` |

### Combined migration and restore on 7766eb7

A second disposable machine used a real service manager and a synthetic 45ee6c6 installation
with matching storage, fixture accounts, earlier Recovery receipts and protected vault access.
The four boots covered fresh setup, migration, update and restore. The console image was
already present from setup. Its separate archive still requires a transfer check before use.

1. Save a retirement. Add a second possible history location. Migration refused without
   stopping the application. Remove only the empty directory created by the test.
2. Interrupt the migration before rename and before startup. Its own rollback restored the
   original service both times. Check rejection of drift, earlier receipt damage and an active
   pause. Apply, reverse the completed migration, then apply again. Verify original downloads,
   rights, vault, trust file and prior records. An independent boot reopened signed-in Recovery.
3. Use the console's HTTPS operations to validate and apply the package. Verify the account,
   downloads and the same retirement history. Boot the installed release and repeat the checks.
4. Record a second retirement and add a sample file after backup. Restore. Both protected
   retirement receipts matched on the original software. The later file was preserved separately.
   Verify sign-in, permissions, original downloads and protected vault access again.

Separate boots reproduced a Docker failure before Recovery startup. Recovery returned after
Docker retried. Intentional stop during the wait and a maintenance hold prevented automatic
return. A canceled wait can show failed with zero restarts. No claim about the original worker loss.

**Remaining gates** · Both routes still require disposable local Proxmox acceptance for this build.
No network device or live installation was involved. Verify the real retirement locations,
history and independent records on 301 before any migration. If the application is stopped, a
consistent old copy cannot be distinguished from the latest history by inspecting that copy alone.
Keep conflicting histories untouched. Live work needs independent review, an approved window,
a verified planned boot, a complete baseline comparison and explicit operator demonstration sign-off.

## Combined retirement history

The original application kept its retirement records beside the evidence directory.
Recovery inferred a different location beside its own state directory. A populated
test with matching paths could not expose the problem. The combined Linux
rehearsal of 39e4f8a created a second location and required compatible recovery.
No conclusion about actual VM 301 storage follows from this fixture.

An interim helper refused the mismatch. With a verified single location in the
disposable guest, the original application returned after restore. Retirement
receipts from before the backup and after the restart matched byte for byte.
Two original downloads matched. Later work remained separate. This exercised
an interim helper in a test copy and does not qualify a release.

- Update and retained restore must reject competing paths, nested mounts,
  missing records and a replaced directory before stopping a healthy writer.
- Preserve a genuine first-upgrade retry and a stopped restore with its own hold.
  A refusal must direct the operator to the host administrator.
- Repeat fresh setup, populated update, boot and rollback on the exact replacement
  in Linux and disposable Proxmox. Check the actual host read-only before any
  live work. Never merge, reset or copy competing histories as a shortcut.

## What changed

- Recovery now reports when it starts preparing the database and when it starts checking for unfinished work. A simulated 44-second delay and a failed database check verified that the display names the correct step. The original delay could have occurred in more than one operation. The old logs cannot identify which one. A long single operation can still take time.
- Keyboard navigation in Help keeps the selected topic when the page scrolls under a stationary mouse. Moving the pointer deliberately still selects the new topic.
- Switching scopes keeps Host Inventory, Map overview, Approved hostnames, Evidence Library or Arkime open if permitted. NCT clears the old results and checks access again. Guidance distinguishes saved summaries from originals, addresses that share a prefix, firewall-only proposals and administrator handoffs. Restricted users no longer see links they cannot open to manage offline references. No permissions were added.

## Rehearsal evidence

The full Linux run passed 3,518 tests and 27 JavaScript checks. The final Guide, UI and progress rerun passed 147 checks. Another 372 focused checks against package contents and 46 installer compatibility checks passed. These counts overlap. The focused cases covered interrupted work, failed uploads and missing receipts using controlled failures. The [earlier disposable trial](WORK_RECOVERY_2026-12-15.md#disposable-range-result) demonstrated the actual block with unfinished work. Neither trial explains the earlier lost worker.

The browser run covered 1920 with the Guide open and closed, 1024 open and 1440 closed. It checked 434 Guide messages and 248 visible hover and keyboard pairs. The access tests also covered six widths. Hover and focus checks verify behavior. First-use trials below separately check whether readers can act on the text.

| Test | Isolated Linux | Disposable local Proxmox |
|---|---|---|
| Fresh offline install on Docker 27.5.1, interrupted setup, cold boot, original downloads and Recovery return | Passed | Passed |
| Existing data from 45ee6c6, 48,025 files, update, account check, restart and explicit restore | Passed | Passed |
| Both account types, scoped denials, future scopes, revocation, saved layout, disk, workload and queue | Passed | Passed |
| Twenty paired decisions and ten signed-in pairs, one accepted per pair | Passed | Passed |
| Seconds from database preparation to the unfinished-work check | 0.717 | 0.672 |
| Longest observed backup comparison and installed-check intervals in seconds | 2.89 and 2.53 | 1.97 and 2.46 |

Each guest ran without a network adapter. The populated fixture controlled the Recovery helper and used the packaged application. It checked preserved settings, accounts, vault access, separate identities for overlapping addresses and later work retained separately after restore. The timings are observed samples. They do not bound future workloads. A separate ten-pair Linux replay verified the response “Storage changed during review. Refresh and try again.” No duplicate decision or unavailable response recurred. The original unavailable response remains unexplained.

Docker 20.10.24 also passed a fresh install, cold boot, sign-in, revocation and original download checks in isolated Linux. The populated path ran on 27.5.1. The [compatibility matrix](RANGE_COMPATIBILITY_MATRIX.md) uses simulations for other host variations, including the old API workaround. It does not certify every older host.

## First use

These were agent exercises with sample data. They provide no substitute for human demonstration approval.

- A fresh restricted analyst completed all five [first-use tasks](FIRST_USE_PILOT.md) at 1024 × 768 without coaching. The analyst compared dates across two scopes, stayed in Evidence Library and identified when to involve a reviewer. Refresh gave general help. How NCT Works resolved when contact starts.
- A separate analyst initially checked reports and history for pending work. The Guide explained how to locate a specific review, why a partial count cannot establish coverage, how to distinguish broad Hunt matches and how to assess forwarded traffic. That exercise had no pending batch and used a local HTTP page. The follow-up below used HTTPS and two pending results.
- A returning administrator checked single and future scope access, canceled an edit and discarded the draft, then verified removal through a new sign-in. Recovery guidance was reviewed without initiating an update.
- A fresh administrator at 1366 × 768 first tried Available Tools And Access, then found Accounts. The administrator repeated the assignment, preview, discard and removal exercises and identified what restore preserves, without coaching. A preview cancellation leaves the draft available until explicitly discarded.
- A separate HTTPS collector left two simulated reports pending. A fresh reviewer first tried the address, then found Review batch result and downloaded all 12 originals. Each run had four nonempty files, including two with matching contents. The reviewer could verify the handoff in NCT but could not independently establish collector identity from those files. No reviewer approval was made in this exercise.

## Package identity

The backend reviewer compared 841 source files and 55 sealed manifest entries. The fresh and update paths use identical application configuration and all 17 layers. The fresh-only ZIP is sealed for local testing. It is not a live update. The Range runs used the staged payload before sealing. Only the validation record and its manifest changed.

| Item | SHA-256 |
|---|---|
| Staged package manifest | `dbecea2469f83f81d712ea464251d605eefc0588c970ea157e4909d0f32abe93` |
| Application image | `836678f25d7d8857a6d0269e6aa03577689959faedfbd2292080d609bd6df025` |
| Local QA ZIP | `6dbd306143f73e6fb6a6ed51032f2c2a9644a3847bab117d8ec1676e6aafc4fe` |
| Update from 45ee6c6 | `3a9afb6454df0d56a50b3dede01ede061bb0e4deb6c1befc1a636d52fea48650` |
| Fresh receipt on both Linux engines and Proxmox | `1036318dd8a0a87f97916e866456c9c8c6737dcc719dc21276a7a494f4452d2b` |
| Modern Linux run | `5c8d137c869eaca7baaca700c5f60c1a13f2381d2531fe591f9599ffa06535b4` |
| Older Linux run | `d74063017d2ae787ed3a9b659960385bb2479329be13a65530038e5713544c04` |
| Disposable Proxmox run | `8186fde0bab43c225fc8b8041056ff166ae84fdeee6574f45311c9838bd4eee9` |

## Startup exception and remaining decisions

Read-only inspection of VM 301 found Recovery enabled and active with no automatic restarts in its current run. That is insufficient to verify automatic startup. The VM booted on 26 December at 23:55:42 UTC. On 27 December, containerd failed repeatedly. Docker and the dependent Recovery start failed at 00:07:56. Docker started at 00:16:27. The first recorded Recovery start was 01:45:07. This explains why Recovery was unavailable after Docker came back. The initiating container runtime fault remains unknown. The current helper entered service on 30 December, after that boot.

On separate Linux copies of the first installed disk, the test harness deliberately failed the first Docker start. One preparation attempt was invalid because disk journal replay interfered with the fixture. The harness replayed the filesystem journal on new copies before injecting each fault. No original disk was edited.

1. Reproduced the dependency failure. Starting Docker alone left Recovery inactive. A direct startup link brought it back and could be removed.
2. Rejected the direct link. After an intentional Recovery stop, restarting Docker brought the helper back without permission.
3. A separate once-per-boot experiment restored both private sockets with the console stopped. A later Docker restart respected an intentional stop. An explicit helper start still worked. A separate simulation declined to start during an upgrade, lock contention, unfinished sign-in or active worker. This does not prove safety during an actual interrupted upgrade. Independent review halted integration. A deliberate stop before the first successful Docker start is indistinguishable from the boot fault to the experiment. Require a verified failed start in this boot, an explicit maintenance hold, a second check under lock and protection across failure, timeout and retry. Test malformed state and verify actual helper health separately. Neither experiment is included in 86b3776 or installed on VM 301.

At the next authorized maintenance window, first verify that no user work, queued collection, recovery or upgrade is active. Record the current boot identity and baseline access and evidence. After a planned VM 301 reboot verify a different boot identity, successful Docker and helper startup without intervention, authenticated Recovery opening and return, readiness, saved access and unchanged evidence. If the helper fails, preserve the startup history before intervention. A manual start cannot count as a pass.

Independent review cleared the documentation and isolated Range results with the startup exception recorded. The reviewer checked the local records and relied on the primary operator’s Proxmox observation for the remote run. Keep the stable demonstration and Phase 2 on hold for the live boot check and explicit demonstration sign-off. This isolated result does not grant live deployment, mission approval or promotion to main.

## Follow-up on delayed startup · 30 December

The revised helper only waits within the original start attempt. It leaves Docker and the console alone. On disposable Linux boots with systemd 252, the helper recovered after both a failed start and an automatic Docker retry. It accepted connections on both private sockets and left the console stopped. An intentional stop during the wait produced no restarts, even after Docker recovered. Linux labeled this canceled condition failed. A hold suppressed a later start and an explicit start succeeded once the hold was lifted.

A separate service rehearsal rejected incomplete file replacement and a stale start request, accepted the actual maintenance lock owner for both directions, then restored the original service definition and helper bytes. The 330 focused checks included the simulated deadline, early refusal of temporary or disabled Docker startup, changed service files, new holds, interrupted reload and rollback. The first review found late refusals in installation and rollback. Both were moved ahead of changes and the independent reviewer cleared isolated candidate preparation with the cancellation limitation documented.

These are additional startup results. The full-build results above still belong to 86b3776. The cause of the host runtime failure on VM 301 remains unresolved.

## Revised build 39e4f8a

The same foundation source `39e4f8a908f4addd12c64f1ea6490af647bdf447` produced the fresh offline package and a separate update restricted to 45ee6c6. Both platforms booted independent copies of one test disk with no network interface. The uploaded media matched the local SHA-256. Each platform produced the same decoded fresh acceptance record.

| Result | Linux | Local Proxmox |
|---|---|---|
| Interrupted fresh setup, safe resume, cold restart, administrator and restricted access | Passed | Passed |
| Twenty simultaneous review pairs and ten authenticated pairs | One saved decision per pair | One saved decision per pair |
| Update from 45ee6c6, verification of 48,025 files, sign-in and explicit restore | Passed | Passed |
| Delay to the unfinished-work step after database preparation | 0.716 s | 0.659 s |
| Longest observed extraction and comparison gap | 2.95 s | 1.97 s |
| Longest observed installed-file check interval | 2.53 s | 2.53 s |

The populated rehearsal verified selected pre-existing roles, permissions, settings, vault access and evidence. It checked saved layouts, separate Map identities for equal addresses, workload, disk, queue and collection pause behavior. Restore returned the original records and kept later work separately. The populated test used a controlled service and a fixture for release admission. Application restore kept the new helper and console. Helper reversal ran separately. The controlled fixture cannot be used for live deployment. The fresh install ran the actual system service. The older Docker 20.10.24 Linux check covered the fresh path and cold restart only.

The final installed Linux disk also passed separate forced Docker retry and manual cancellation trials. Both sockets were available after automatic recovery, the console stayed closed and no start overrode a deliberate stop. See [administrator instructions](NCT_UPDATES_AND_RECOVERY.md#recovery-after-host-startup) for Linux's cancellation status. A separate Linux service trial repeated guarded starts, stale requests and reload on the earlier disposable installation with all three starting files matched to the retained VM 301 helper hashes. After reversal, the original unit, three files and test configuration matched. This was a service test with a synthetic journal. It did not exercise the live application stack. The offline ZIP is fresh-only. Its helper upgrader does not admit 45ee6c6. The separate application update targets 45ee6c6 but cannot install host changes. A separately qualified service migration is required before live use.

The backend reviewer matched 843 source files, all 17 application layers and the application configuration across both package types. Linux passed 3,569 tests, 27 JavaScript checks, 46 compatibility checks and 415 overlapping checks against packaged code. The repeated warning was a dependency deprecation. Browser checks covered 434 Guide messages and 248 visible hover and focus pairs at desktop layouts. The [first-use exercises](#first-use) on 86b3776 remain separate. A new administrator on 39e4f8a found the boot instructions, retry limits, sign-in and later-evidence behavior from the UI without assistance. They first tried the sidebar. Detailed troubleshooting was easier to find in How NCT Works than the contextual Guide. Track a shorter path to those instructions. At 390 pixels an expanded sidebar obscured the Guide. This lies outside the requested desktop tests and is not a mobile usability pass.

| Local record | SHA-256 |
|---|---|
| Offline QA archive | `0fb39f5df5dc85ce3765c94ec554b15083b270a0a51579306d0548acc25d8965` |
| Update from 45ee6c6 | `2fa3ceef1c0f2c20065e667dbd25a47c23bb8fdb94bdde36af3ed9214c072f24` |
| Proxmox media | `3edcec2003643725afab22242416a36a8cf6df7368c51c17d16a800ce30ccc67` |
| Fresh acceptance record | `8b794626259bf984247ff087a1c2016738decb764eb517ace425ad46e466bd76` |
| Linux combined run | `ebf22baab4848903e3df05b8e6ac13d9856b412b7d4bc629af697491627e8059` |
| Disposable Proxmox combined run | `4b06b081e2747f66d059b1b05274a33c910b73e2b59fae053fdb5566b6cb7aca` |

Before scheduling a live change, independently verify the installed release, enabled services, protected vault access, disposable rollback and retained-data baseline. Require a planned maintenance window for the helper change and reboot. Verify a new boot identity, automatic startup, signed-in Recovery and return, saved rights and unchanged evidence. Preserve startup diagnostics before manual intervention. The original container runtime failure remains unexplained. Phase 2 and the stable demonstration still require the live gate and explicit operator sign-off.

## Native Recovery migration rehearsal

30 December 2026 · 04:25–04:56 Chicago. [Administrator procedure](NCT_UPDATES_AND_RECOVERY.md#phase-1-administrator-rehearsal-for-45ee6c6).
Migration tooling `1af7c47c12b08aa03ce494b763d8329f9e1706e1` is separate from 39e4f8a.
It changes the host service and console only. No change to the sealed offline installer, application,
Recovery host payload or web update. The helper archive needs the exact 39e4f8a console image separately.

A read-only inspection found an older completed journal and two later, separate receipts on 301.
All three referenced backup sets and console identities were present. Only the latest receipt
matched the current console and settings. Host-only replacements occurred between recorded
upgrades. The migration checks the chain in order, keeps previous files and receipts and
rejects a missing link. Only a verified previous rollback permits a retry.

The first review stopped packaging. The access preview could initialize Recovery storage,
and the generic rollback route could skip the dedicated checks. Both were corrected.
Review also added pause, signed-in receipt, schema and mount checks. The admin instructions
now distinguish interrupted recovery from reversing a finished migration. Both platforms returned the same migration report and booted
the migrated service on f42906b. A read-only follow-up on 301 identified an earlier Docker
format difference that the first fixture did not model. The oldest receipt saved three
unused DNS fields as null. The retained console now reports three empty lists.
The original fingerprints matched exactly when those three fields were represented
as recorded. The revised tooling compares those values in memory only for the two
oldest records. It never rewrites a receipt. A changed DNS server still blocked the trial.
The targeted Linux rerun passed 102 checks. One old console test requires its original sealed package and was skipped.

The final trial used isolated sample accounts, two evidence downloads and a protected test vault
key and separate recovery copy. The guest had no network interface to the Range. It used native
systemd and Docker, the original application and console images, three exact source files and
three simulated prior journal entries with separate backup directories. The simulated histories
model the observed relationships. They are not copies of live data. The helper transaction left the existing application running. This tests vault key access and preservation of role assignments.
It does not prove a real device password or grant new trust.

- Refused mixed helper versions, unfinished or missing journal entries, generic recovery,
  rollback of a completed migration and reversal during a maintenance pause.
- Interrupted the migration after container creation and again at service startup. Recovered
  the original installation after each interruption, completed the migration, reversed it
  and reapplied it. Compared the original application, access records, key, trust, operation
  and selected evidence after each transition. Checked earlier journals and backups during
  migration and recovery.
- Both platforms started the migrated service on a second boot, kept the console closed until
  requested and passed signed-in Recovery and both downloads. Both migration reports matched
  byte for byte, as did both restart reports. An early Windows virtualization
  run lost an interrupt during shutdown. The final run also logged an interrupt delivery warning
  but reached guest power-off with a successful retained result. The independent Proxmox guest powered
  down successfully on both boots. The temporary disks and test media were removed after the
  reports were verified.

| Record | SHA-256 |
|---|---|
| Migration transfer | `f2cd0b9f224bb6d0b754a5d079bbaa8e5c62039c1ad3010468955a482803e8d9` |
| Reproduced migration manifest | `0f38464ea279e069e05e93c6ee5dc3f150f737b3f266622685c30823ae9d6739` |
| Revised Proxmox rehearsal media | `875815d2776800151ff9328a6d2c39c4e9ed049c45fe4d1ee432d452b0d538f6` |
| Linux and Proxmox migration | `4f0cc0a6683bcf60b8c17525884673a8aed08088005d9a50bdce1fa1a85d3e4b` |
| Linux and Proxmox next boot | `c6d505cc2f9d329d130dc87de5ee795a6b82321c0c2310acdd5c9a4d19c9f001` |

The second boot kept NCT on 45ee6c6 with Recovery on 39e4f8a. It did not install the application
update. Backend verification matched all six archived files to source and checked the saved guest
disks. Independent review cleared the isolated results with the Windows warnings documented.
The reviewers relied on the primary operator’s direct observation for the Proxmox reports.
Keep the reviewed archive. Staging from a later revision changes the manifest.

**Live boundary** · Do not deploy the superseded f42906b package. The migration archive
does not include the console image or authorize a live change. Confirm the scheduled window,
current 301 state, exact console image, stopped background work, no open drafts or pauses,
protected access and sufficient space. Establish a complete saved-data baseline and run the
revised package's checks on that host before applying. After migration, verify the original
NCT installation, rights, vault access and all evidence before a separately authorized vault
transfer and web update. Verify a new boot identity, automatic service startup, signed-in return
and a complete data comparison. The explicit operator demonstration decision remains open.

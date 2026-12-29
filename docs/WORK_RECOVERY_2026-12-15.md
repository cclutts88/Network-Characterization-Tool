# Interrupted work and concurrent operators

## What the operator sees

In Scan Queue, use **Run unfinished work self-check** when a job appears
stuck. Compare waiting work with the review notice and saved status.
An interrupted job may need review even after the original process is
gone. A verified status file leaves any independent pause in effect.
The check itself starts no work.

After a blocked update, follow Recovery's sign-in prompt to finish
restoring the original installation. Check the saved failure reason
even if recovery succeeded. A completed recovery can mean the original
version is running. When Recovery cannot verify saved work, review
diagnostics with the host administrator before trying another update.
An older helper may report a generic Docker start failure.

## What changed in development

- A late failure handler checks the original execution and schedule
  identities before updating a job. A replacement worker keeps its own
  registration. A surviving child remains supervised through shutdown.
- A failed job or approved stopped recovery can leave a file showing
  Running after the database has committed the result. When a status
  file exists, the transaction now records a pending check. The original
  attempt is recorded as a digest before removing its execution claim.
  A matching active file is preserved before replacement. A changed
  owner, conflicting result or inaccessible file requires review.
- The existing application startup check and both upgrade checks
  recognize pending verification. An acknowledgement for another event
  cannot clear it. A restart after replacement can verify the file
  without replacing it twice. Older unaudited results are left alone.
- The host checks the exit from the attached command and the exact
  stopped helper's identity, image and exit state before identifying
  unfinished work. Only an explicit empty result passes. Other check
  failures remain blocking. No helper output or run paths are copied
  into the unfinished-work message.

## Isolated validation on 15 December 2026

All inputs were synthetic. No live scans, device contacts, operator
cancellations or VM changes were part of this pass.

- Four simultaneous requests competed for two independent slots in
  each of 25 temporary databases. One request of each kind succeeded
  per round. An additional request during local evidence finalization
  stayed queued. Database integrity checks passed.
- One process exited immediately after committing a failed result.
  A second exited after replacing the file and before recording its
  verification. A third finished verification. A fourth checked that
  the original status and sample evidence bytes were preserved, only
  one verification receipt existed and database integrity passed.
- The saved-work check ran in three isolated containers. Real Docker
  attach and container exit codes agreed for unfinished work (42),
  a clear result (0) and a malformed status file (1). Tests also
  covered a different owner, unreadable directory, directory or symlink
  in place of a file, missing status, timeout and cleanup failure.
- The complete Linux run passed 3,154 tests with 25 skips and four
  warnings. The historical sealed R4 fixture was unavailable. Node
  checks ran outside the Linux test image. All 26 standalone Node
  scripts and browser benchmark self-test passed. Headless Chrome
  exercised the Recovery console at 1920 and 1024 pixels and four
  analyst journeys across Graphite SOC and Amber CRT with the guide
  open and closed. The warning remained visible through recovery.
  Reconnecting did not repeat a submitted action.
- In an earlier run, a simulated Docker process truncated a fixture
  state file during a read. That failure left a test lock held. The
  fixture now publishes the entire state atomically and cleans up its
  process group on assertion failure. A history performance check also
  exceeded its five-second limit during overlapping suites. It passed
  on rerun with its original limit. A storage-error regression caught
  during testing was corrected so the synchronous caller receives the
  original disk error while the review hold stays in effect.

## VM 301 installation on December 15

The Range VM was idle before installation. The last scan had completed.
The guest verified the read-only installation media. The first attempt
stopped at manifest verification because the preview had put its receipt
inside the package directory. A second clean extraction kept that receipt
separate. The same manifest and original application fingerprints passed.
The host helper and Recovery console upgraded without restarting the
application. The guest unmounted the media and Proxmox showed an empty
optical drive.

The application moved from `da55914` to `caa5174` in operation
`304b9680`. Recovery checked an independently extracted backup, the
installed application and the existing administrator account. Sign-in
verification returned a temporary HTTP 503. The stored completion receipt
confirmed success without replaying verification. Health and readiness
passed after Recovery closed. All three saved layouts and preferences,
33 evidence entries, 22 ingestion records, 46 jobs, 46 results and five
version groups matched the preflight. The queue was idle and processing
was enabled.

This verifies installation under normal conditions. The destructive
interruption and competing-worker scenarios remain isolated rehearsals.
The original lost renewal has no established cause.

## Remaining validation

Historical status on 15 December. See the [29 December result](#disposable-range-result).

The original missed renewal on VM 301 is unexplained. The recorded
device collection started after the hold. These tests establish how the
application handles competing ownership and interrupted file writes.
They do not establish the cause of that incident or field performance.

The interruption gate remains open. Test the exact app, Recovery
console and trusted host helper together on disposable Range data.
Check a blocked update and return to the original build, restart with
pending file verification, compare original evidence and confirm that
unrelated waiting work was preserved. An app-only update cannot replace
the host helper. The main branch and production data were unchanged.

## Disposable Range result

29 December 2026, 13:31:16–13:54:02 Chicago. **Passed for the tested
interruption and blocked-update paths.** No deployment or mission release.

A disposable application, console and copy of the installed helper ran
on the local VM 301 Docker host with separate data and no external network.
This was an isolated application copy on the existing guest. The fixture
used synthetic records, a saved XML download and a device report. The
installed application stayed on d106929. The rehearsal started with
060123a and deliberately refused the real d106929 package before installation.
The work recovery implementation and helper are unchanged between these
builds. Application changes between them concern the Map, Guide and shell.

| Test | Observed |
|---|---|
| Stop after status replacement and before the audit receipt | A single outstanding verification blocked admission. Restart wrote exactly one receipt and left the failed status file's modification time unchanged. |
| Malformed status and idle control | Unreadable status stopped admission with a distinct verification error. The same check accepted the clean control. |
| Exit with a claimed job and two others waiting | The signed-in self-check identified the interruption, held both waiting records in order and reported collection and local processing paused. No network work ran. |
| Validate and attempt the update over the isolated HTTPS console | Recovery stopped before backup or replacement, restarted the original container without swapping data and kept the specific refusal through sign-in. The original XML download matched. |
| Preview and approve repair, verify sign-in, restart again | The separate repair backup verified. The abandoned run became interrupted. Both pre-interruption status files and partial contents survived. One receipt per interruption. The two waiting rows alone still blocked updates. Neither was replayed. |
| Compare before and after | All 20 tracked fixture files matched by content, five completed run records matched and both queued records matched including order. Database integrity and references passed. The repair backup digest still matched. |

The test compared saved files outside the database, vault and Recovery
state, with separate checks of the database records above. The signed-in
checks used the actual endpoints. Browser checks covered isolated Linux
fixtures. No full live evidence recount was attempted. Cleanup found zero
containers carrying the test label. The installed application and console
identity and startup state, helper files, configuration and last operation
matched preflight. Private test receipts remain separate from live evidence.

Repeat the two forced worker exits only with synthetic data and no route
to monitored hosts. Check a pending-only refusal before adding queued
records. Compare complete rows in order and hash original files before
and after the update refusal, the repair and the extra restart. Require
manual review to remain in effect afterward.

- Reviewed test launcher SHA-256 · `7d3cdf073f1e79c0141e616f92f2b104fa189400f94b5c526affbf1975eb4667`
- Rehearsal SHA-256 · `67aec46876bb30af6ab642af85c09946d304b7b65ee65b8983acfff257cca4d0`
- Update SHA-256 · `eb57667d2f1d67069978466b2bce2fff29c55dbe1f8cc86acc86d84badda479b`

Linux baseline ace27e2 passed 312 focused tests with one existing warning
after correcting test-directory permissions. Queue and Recovery scripts
and Chromium feedback checks passed, including reduced motion. The [GitHub
run](https://github.com/cclutts88/Network-Characterization-Tool/actions/runs/52596706354)
also passed on ace27e2. These checks establish safe handling of the
simulated interruptions. The cause of the December 15 incident remains open.

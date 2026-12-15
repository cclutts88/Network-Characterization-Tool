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

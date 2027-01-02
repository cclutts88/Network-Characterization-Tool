# NCT Updates and Recovery

This feature uses an independent, temporary recovery page. The NCT application
cannot control Docker. A trusted helper installed on the host performs a fixed
set of update and recovery operations. The console normally remains stopped.

## Retained evidence verification

The updated host helper allows up to 15 minutes per immutable snapshot of
stopped data, including the independent restore comparison. Each snapshot
still checks file hashes and database integrity. The helper keeps its combined
64 MiB output limit. A limit failure reports seconds or bytes in the saved
failure detail. Recovery still stops the worker and requires verification
before processing can resume. An application-only upload cannot upgrade
the installed host helper.

### File times during a restore

The Phase 2 host helper records the modification time of each regular file in the cold backup, including fractional seconds. It compares the extracted time with the archive and checks the verification copy against the stopped source. A mismatch stops the operation before replacement. Older archives can only reproduce the precision they recorded. Directory dates, access times and file creation times are outside this check.

If a file time cannot be restored, leave collection paused. Ask the host administrator to check filesystem precision and permissions, then retry the interrupted restore from the same verified backup. Keep the original and any later data. Never correct an observation date using the time a file was restored. Use its receipt and source data.

The replacement-host exercise uses synthetic accounts and a simulated service. It qualifies the archive and extraction paths only. A separately qualified helper upgrade and rollback are required before live use. See [recovery and device trust](INDIVIDUAL_ACCESS.md#recovery-and-protected-device-trust) for independent key custody.

## Normal operator workflow

### Guided progress in the newer helper and console

The compact summary shows the current saved step, a separate observation of the
NCT container, and the next operator action. The detailed activity beside Review
shows elapsed step time and the age of the last work checkpoint. The latest helper
response is separate: a responsive connection does not prove work is advancing.
After a prolonged unchanged checkpoint, keep the workspace open and review
diagnostics; do not repeat Apply. Closing or reloading the browser does not cancel
the saved operation.

Backup creation, checksum checking and extraction of a **separate verification
copy** have their own steps. Measured bytes refer to that step only. Unknown totals
show an indeterminate bar rather than an estimated overall percentage. Completion
still requires the existing build, backup, evidence, account and restart checks.

Before installing, Recovery writes large temporary verification copies in
batches. The entry count includes files and directories already extracted.
The disk write has no percentage. The independent checker then counts files
and compares the restored data with the original. A completed write alone
does not verify the backup.

On Linux each batch uses the existing filesystem synchronization operation.
This can also flush other pending writes on the same filesystem. No per-file
sync is required. Actual rollback retains its final synchronization before
the restored directory can replace live data.

Recovery reports whether a backup was actually swapped. If the replacement never
wrote data, the helper reconciles the original installation without replacing its
data. An actual backup restore returns to the shown backup time and preserves
later evidence separately. Missing write history in an older receipt means unknown
and requires administrator review; it is not proof that the data was unchanged.

These features require the separately upgraded **host helper and console**.
Uploading an application archive does not update them. Existing helper upgrades
must use the trusted full package's separately qualified administrator procedure;
do not rerun the one-time installer over saved recovery state.

When a full package installs the independent helper for the first time on an existing
NCT application, finish that recovery-setup operation before uploading the application
update. Open the workspace, verify the existing account, wait for setup completion,
return to NCT, and reopen the workspace. The included application archive is a second
operation with its own review, apply, and existing-account verification. Keeping these
steps separate prevents an update from starting while recovery setup is still paused.

### Quick steps and expected results

Keep the update file compressed. Put it on the computer whose browser opens NCT;
a file uploaded only to the controller will not appear in that browser's file picker.
A trusted administrator can transfer it to the workstation with SCP. Check the
transferred file against the supplied release checksum before selecting it.

| Step | What you do | What you should see / what happens next |
| --- | --- | --- |
| 1. Prepare | Finish scans and device collection. Obtain the trusted `nct-update-….tar.gz` file. | One compressed GUI-update file on the browser computer. A full deployment ZIP first prepares or upgrades the host helper and console, then supplies this separate GUI-update file. |
| 2. Open | Sign in to NCT, open **Account and settings → Updates & Recovery → Open update and recovery workspace**. | Recovery opens automatically. A code is normally unnecessary; it is an emergency entry method, separate from your NCT password. |
| 3. Check package | Choose the file and select **Upload and validate package** once. | NCT continues running. Upload reaching 100% is followed by validation; wait for **Ready to apply**. Nothing has been installed yet. |
| 4. Review | Check the proposed release and compatibility result, then select **Apply validated update**. | NCT stops temporarily. Recovery checks the saved data, creates and verifies a backup, installs the release and checks retained evidence. Wait on this page. |
| 5. Verify account | At **Verify sign-in and finish**, enter your existing NCT account and select **Verify sign-in** once. | This checks the installed account; it does not change the password or sign your browser into NCT. Wait for the final restart and return to NCT. |
| 6. Check normal use | Sign in normally if prompted. Open Scan History, an older scan, and download its XML. | The installed release is correct, scan details load and a real XML file saves. These checks are separate from the updater's automatic checks. Review any remaining unfinished-work pause before scanning. |

If the connection drops, the update may still be running. Do not upload or apply
again until the saved status is available. Reopen from signed-in NCT, or ask the
host administrator for emergency recovery access if NCT cannot start. An older
pinned console can show a misleading access-code prompt after a connection failure.
That is historical behavior, not the expected flow in the current console; reopen
it from signed-in NCT before using emergency host access.

1. Sign in to NCT and open **Account and settings → Updates & Recovery**.
2. Select **Open update and recovery workspace**. NCT starts the independent
   console, proves its HTTPS endpoint is ready, and sends a two-minute, one-use
   handoff. The handoff is removed from browser history immediately on arrival.
3. Choose the single `nct-update-….tar.gz` file. The image checksum is inside it;
   no second upload is needed. Existing terminal-installer ZIP files remain
   terminal packages and are deliberately rejected by the GUI.
4. Select **Upload and validate package**. NCT continues running. Validation checks
   the bounded two-file package, image checksum and immutable image identity,
   exact tested source build, saved-data compatibility on a disposable database
   copy, and available space. The image is loaded without changing installed tags.
   A checksum verifies bytes, so obtain the package from your trusted release source.
5. Review the build and choose **Apply validated update**. Finish or resolve scans,
   scheduled work, device pulls and other unfinished work first. Apply stops NCT,
   disables automatic restart, checks the writer lock and saved work, checks data
   compatibility again, and creates a cold backup. A separate extraction must match
   the saved inventory before the replacement can write to the evidence folder.
6. The console shows saved progress during the NCT outage. Closing the browser
   does not cancel the operation. Reopen the console through NCT or the host launcher.
7. After exact build, readiness and evidence checks pass, enter an existing NCT
   username and password. The helper tests sign-in against the actual replacement.
   The password is used only for that request and is never saved in receipts. This verifies the account on the installed version; normal browser sign-in to NCT may still be required after returning.
   New collection, local processing and storage maintenance stay paused until
   this verification completes. The temporary update pause never clears a
   separate unfinished-work recovery gate.
8. Successful verification records the result, returns the browser to NCT and
   stops the console. The original container and cold backup remain available.
   Before recording completion the helper performs a journaled final restart of
   the same verified image, releases only its own temporary pause and proves
   readiness again. This activates the ordinary background services skipped while
   verification was paused. Other recovery gates remain intact. If the helper
   restarts during this step, it reconciles the exact runtime without discarding
   work already completed after release. A failed final restart requires a proved
   stop before a new temporary pause is recorded.

The console inherits the active NCT theme during the handoff. Its tables expand
with the page; only horizontal overflow stays inside the table. Its Operator
Guide uses normal body text.

## If something fails

In the updated console source, a temporary network/helper failure keeps the last
checked operation visible with all operation controls disabled. Wait for automatic
status retry or select **Retry connection**. This reads status only; it never repeats
Apply, Restore, or another action. Initial connection failure shows the retry message
without displaying an emergency-code request. Only an explicit access rejection from
the trusted helper opens the access-code form. Normally reopen from signed-in NCT;
when NCT cannot start, ask the host administrator for a fresh emergency code. An
emergency code and the existing NCT account password serve different purposes.

Delivery boundary: an application-only update does not replace the independent
console. These connection messages require a separately qualified console update;
an older Recovery-r2 console retains its earlier connection behavior.

The newer console source also explains the account-check wait beside **Verify
sign-in**. Submitting intentionally clears the password field, disables repeat
submission and shows **Checking sign-in and finishing NCT's restart** with an
activity indicator. The field clearing alone does not mean success or failure.
The console allows up to 15 minutes for a reply from the helper during this
step. It continues to check status separately. If the reply is interrupted,
keep Recovery open. Only a verified result for the same operation and
expected outcome can confirm completion. Choose **Return to NCT** after
that confirmation. No password or installation request is repeated.
Enter your password again only if a fresh check says sign-in is still
needed. For a different operation, check the earlier record separately.
Review diagnostics if Recovery reports an interruption. If verification
passed but returning to NCT failed, reopen NCT rather than applying the update
again. This feedback also requires the separate console delivery.

**Restore saved backup** verifies the original container and image identity,
stops the replacement, verifies and independently restores the cold backup, and
then starts the previous image against that restored data. It never opens the
replacement's changed database with an older image. The table shows the backup
time before restoring.
Fresh account verification is required against the restored version too. A
successful check from the replacement never substitutes for that restored check.

Evidence collected after the backup is preserved in a sibling folder named
`nct-preserved-…`; the exact location appears in the result. It is not merged
automatically into the restored installation. Keep that folder and the stopped
preserved container for investigation or a deliberate evidence import. The original
backup path and receipts also appear in the result. Recovery does not delete them.

After a host-service interruption, the saved operation changes to **Needs recovery
review**. Have the administrator review the saved operation and actual installation
before choosing Restore. The two recovery outcomes below explain whether a backup
is involved. An unverified required backup, changed target, additional writer, missing
original image, or failed data check leaves the previous image stopped. Preserve
the result, choose **Export diagnostic summary**, and give that summary to the NCT host administrator. Keep the backup and preserved-data paths. Do not manually start an older image against the changed data.

There are two different recovery outcomes. If replacement could have written data,
recovery must verify and restore the saved backup, keeping later evidence separate.
If the operation stopped before replacement or any possible replacement writes,
the existing recovery path checks and restarts the unchanged original installation;
it does not restore a backup or swap evidence folders. Existing-account verification
is required in either case. The pinned older console uses generic backup-restore
wording for both paths, so an administrator must review the saved operation before
choosing recovery. Updated prompts must use verified host facts to distinguish
these paths; absence of a backup alone is not proof that recovery is safe.

**Retry connection** only checks status. **Go to diagnostics** opens the recovery controls.
Check the operation, original release and backup time in the confirmation. Cancel is selected
first. Escape leaves NCT unchanged. For unknown writes, export diagnostics and request
administrator review. For a retirement warning, keep both folders and have the administrator
verify the original history. Only then acknowledge review and choose **Restore backup** or
**Restart original NCT** as shown. If another tab changed the operation, review it again.
A mismatched console and helper cannot authorize recovery with the new confirmation.

**Investigate NCT** reads the exact configured container, state, image, capacity
and current recovery result. **Verify saved backup** extracts a fresh copy and
checks its inventory. Start, stop and restart address only that configured NCT
container. Diagnostic export contains a summary rather than passwords, raw
container environment, raw evidence or raw logs. Review paths and identifiers
before sharing it.

**Check unfinished work for repair** stops NCT, makes a verified cold backup and
previews the installed release's existing recovery plan on a disposable copy.
Review the work categories, changes and valid waiting scans that will be preserved.
NCT stays stopped until you choose Apply reviewed work repair or Resume NCT without
repair. Apply binds the exact plan and backup, preserves completed evidence and valid
waiting work, then keeps collection paused for review. Verify an existing account
before returning to NCT, where the existing recovery gates control later resumption.
Resuming without repair can restart the original queues and automation; its
confirmation says so explicitly. A changed plan or failed repair leaves NCT stopped
with its backup available. These controls never silently empty the scan queue.

When NCT cannot provide a signed-in handoff, use the exact emergency command
printed during installation. It pins the selected Python interpreter and actual
paths. For a separate Python 3.9 and the default installation paths, for example:

```sh
sudo /usr/bin/python3.9 /opt/nct-recovery/nct_update_host.py \
  --config /opt/nct-recovery/config.json --access-code
```

Open the printed recovery URL and enter the one-use code within two minutes.
An unhealthy or restarting NCT can start the console automatically, but it still
requires this independent access code. Application failure never bypasses sign-in.

## One-time host installation

Terminal application upgrades preserve the exact installed container settings by
default, including its security options, mounts, environment, startup command and
complete restart policy. Only the image and release identity change. The standalone
runtime helper supports host Python 3.6 or newer and does not install the recovery
service. It verifies a freshly extracted cold backup before starting the replacement.
New upgrade receipts retain the original restart policy, including retry counts;
verified rollback restores it after checking the restored data. Older receipts use
the retained container's current policy and warn that a missing policy is not guessed.
Unsupported network layouts or mismatched Docker connections stop the upgrade before
NCT is stopped. Fresh-install launchers retain their normal defaults. Recovery-console
installation remains a separate Python 3.9-or-newer prerequisite.

The first release containing this feature needs the normal full-package deployment
so its application image includes the new workspace. Then install the host helper
from that reviewed source release. Do not install host code from a GUI upload.
The full package's `nct-install-range.sh` launcher already performs this host setup;
do not run the manual example again after successful bootstrap. The example below
is only for an administrator completing a separately reviewed manual installation.
The host needs Python 3.9 or newer, a Docker CLI supporting `--pull=never`, systemd 243 or newer,
and working local POSIX file locks. Helpers use only locally retained images.
The system's default Python may stay at an older version. Bootstrap searches for
versioned Python 3.13 through 3.9, then `python3`, and validates the required host
modules. To select a separately installed runtime explicitly, set an absolute path,
for example `export NCT_RECOVERY_PYTHON=/usr/bin/python3.9`. An invalid explicit
choice stops setup rather than falling back. The resolved executable is pinned in
the host service and emergency access instructions. Keep it installed at that path;
interpreters under home directories are refused because the protected service cannot
access them. Missing Python must be supplied from approved offline vendor media;
the NCT package does not replace system Python or download an operating-system update.
Use a dedicated, locally attached evidence bind mount with proven SQLite WAL,
atomic rename and filesystem synchronization behavior. Named volumes and shared
application workloads require a separately qualified deployment adapter.

An example with installation-specific addresses and paths:

```sh
sudo python3 scripts/install_nct_recovery.py \
  --container nct \
  --console-image 'sha256:THE_REVIEWED_LOCAL_CONSOLE_IMAGE_ID' \
  --application-url https://NCT_HOST:8445 \
  --console-url https://NCT_HOST:8446 \
  --bind-address NCT_HOST_IP \
  --cert-file /var/lib/nct/tls-material/tls/nct-server.crt \
  --key-file /var/lib/nct/tls-material/tls/nct-server.key \
  --ca-file /var/lib/nct/tls-material/certs/nct-lab-root.crt \
  --enable-container
```

The certificate must be valid for both URLs. The helper verifies it using the
provided certificate authority; it does not ignore TLS errors. The installer
recreates the exact current application image once to add only its launch socket,
preserves the prior container stopped, and creates the separate console stopped.
Initial enablement also creates a verified cold backup and leaves collection
paused until an existing account is verified through the console. The console
must prove that both its GUI and host connection are ready before this restart.
It starts for this initial verification and stops after the verified return to NCT.
The console receives only its control socket, private upload spool and HTTPS
certificate/key. It receives neither Docker control nor the evidence mount.

The initial live unfinished-work check uses a fixed trusted script and SQL
`mode=ro`. Its helper's evidence mount permits SQLite's WAL/SHM housekeeping because
an otherwise read-only query may need to create or open those sidecars; it does
not write evidence records or run schema initialization. All stopped immutable
checks mount evidence read-only. Repair previews instead query a verified
disposable copy. These distinctions avoid treating a read-only mount failure as
proof that no unfinished work exists.

### Phase 1 administrator rehearsal for 45ee6c6

**Historical procedure for the original installation.** VM 301 used the
[separate package](PHASE1_STABILIZATION.md#matching-the-recovery-console-on-vm-301)
for its retained 4530211 console after isolated upgrade, rollback and review.
[The live update](PHASE1_STABILIZATION.md#vm-301-installation-and-planned-restart)
installed 6f5a3f1. Do not repeat this migration on the upgraded system.
The 1ae2654 package is for the Linux test system.

This separate package changes Recovery and its startup service. It leaves NCT running.
Use only on the reviewed 45ee6c6 installation with the exact console named by the package,
88a8273 helper, protected vault and three matching earlier Recovery records.
The offline installer remains fresh-only. Never upload the helper package to the web page.

1. Check the retained console against its installation receipt. The application version alone cannot identify it.
   For the 4530211 console, run `python3 -B scripts/nct_phase1_migration.py --stage NEW_FOLDER --installed-console 4530211` from the reviewed Linux Git checkout.
   For the 1ae2654 rehearsal console, select `--installed-console 1ae2654` instead. Each package accepts only its own source console. Use this choice only when staging. If either identity is uncertain or the records disagree, stop.
   This writes a new folder and prints its manifest checksum. Record the approved checksum independently.
   Keep the exact 6f5a3f1 console image alongside the staged folder, outside it. It comes from the separately verified offline media.
2. Use a protected host directory. Verify the entire transfer, including the scripts, **before** executing
   anything as administrator. Check that the approved console image is loaded. If Recovery is open,
   choose **Return to NCT and close recovery workspace**. Leave NCT and the host service running.
   Check for background work, active sessions and drafts before scheduling maintenance.
3. From the staged directory, run `python3 -B scripts/nct_phase1_migration.py --manifest SHA256`
   as administrator with the independently verified checksum. This checks the installation without
   replacing anything. If any check fails, stop and keep the message and original files.
4. Only in an approved window, repeat that command with `--apply`. It repeats the checks, saves
   the old setup and tests the replacement. Wait for `complete`. Confirm NCT and the Recovery host
   service are running. After migration or a planned reboot the console normally stays stopped until
   you open it from **Updates and Recovery** while signed in. Confirm access, then choose
   **Return to NCT and close recovery workspace**. Compare permissions, vault access and evidence.
   The application update and its vault approval are separate steps.

If interrupted, check only the phase in `/opt/nct-recovery/helper-upgrade.json`. Keep the entire
protected record, earlier receipts, containers and backups private. Use the same staged command and checksum.

| Observed state | Action |
|---|---|
| Migration interrupted with a verified unfinished record | Append `--rollback` to restore the prior Recovery files, console and service. |
| Already rolled back | Stop. Check sign-in and preservation. Run the checks again before a retry. |
| Completed, with original NCT, vault approval and operation unchanged | If a reversal is required, close Recovery and append `--revert`. Verify the original setup before resuming work. |
| Application changed, unknown record, unexpected pause or missing backup | Stop and review. Never reset the journal or use the generic helper command. An application restore does not reverse a service migration. |

### Verify retirement history before an update

NCT keeps evidence retirement decisions outside the backup. Recovery must use the same
protected directory. Fresh setup records the verified application location. An existing
installation may have a different location recorded. Preserve it if the application and
Recovery agree and the records verify.

If the check fails, stop before applying the update. Leave the original application and
both folders intact. Ask the host administrator to compare them. Wait for confirmation
that the check passes before retrying. Do not create a replacement, copy records between
folders or change an installation receipt.

The administrator should compare the application's mounted directory, Recovery configuration,
installation identity, database history and protected receipts without writing to either
location. An equal retirement count alone cannot establish which folder preserves the
restore audit. A successful restore does not resolve competing locations.

### Check Recovery after a planned boot

Before a planned restart, confirm the maintenance window and check for queued
work, drafts, open reviews, running collections, upgrades and restores. Preserve
the access and evidence comparison from before the restart. On the Linux host
record the boot identity and service state before and after the window.

```sh
cat /proc/sys/kernel/random/boot_id
systemctl is-enabled nct-recovery-host.service
systemctl is-active docker.service
systemctl is-active nct-recovery-host.service
systemctl show nct-recovery-host.service -p ActiveEnterTimestamp -p NRestarts
journalctl -b -u containerd.service -u docker.service -u nct-recovery-host.service --no-pager
```

The boot identity must change. Verify that Recovery started on its own after
Docker. From the signed-in application, use **Open update and recovery workspace**
and check status, then return without applying anything. Confirm normal readiness,
the expected pause state, accounts, vault access, queue and saved evidence.

If Docker recovered but Recovery did not, retain the service history before
intervention. Check for a deliberate stop or unfinished maintenance with the
administrator. Keep any hold in place. Do not restart Docker as a test or add
a rule that starts Recovery on every Docker restart. A manual repair can restore
availability but cannot count as a successful automatic boot. See the
[isolated reproduction](PHASE1_STABILIZATION.md#startup-exception-and-remaining-decisions).

### Installed service and access policy

The installed host code is under `/opt/nct-recovery`; its private configuration
is `config.json`. Durable console state is separate from evidence, under
`/var/lib/nct/deployment/recovery-console` by default. The host service is
`nct-recovery-host.service`. Its two private Unix sockets separate application
launch access from authenticated management operations. The application receives
only the launch socket. The console image is pinned independently from application
updates so it remains usable when a replacement fails.

All signed-in operators are allowed by the default self-contained policy. An
administrator can replace `allowed_operators: "all"` in the private host
configuration with an explicit username list and restart the helper. The revised
policy also applies to already-issued console sessions. Host-issued
recovery remains an administrator operation. Receipts retain the operator and exact
package/plan/container/image bindings. Never share the private host-state directory:
it also retains the original container configuration needed for recovery.

The GUI and updated terminal maintenance scripts share
`/var/lib/nct/deployment/maintenance.lock`. For a custom persistent root, set
`NCT_PERSIST_ROOT` consistently when using terminal scripts. Concurrent actions
are refused. Direct Docker commands outside those workflows remain an administrator
responsibility.

The console stops when the verified workflow returns to NCT, or after 15 minutes
without authenticated activity when no recovery is unresolved. Browser polling
keeps an actively viewed workspace available. The host helper may start it for a
failed or restarting NCT; independent authentication remains mandatory.

Private staging allows at most four uploaded packages and 24 GiB of compressed
uploads, with additional free-space checks for upload spooling, expanded image
layers, the Docker image store, cold backup and restoration. Failed uploads
also count. In **Upload and validate**, use **Archive completed updates**
to free staging slots before uploading. When staging reaches its limit, a
new upload archives the oldest eligible completed uploads needed to make
room. Both actions move only the uploaded package files to the helper's
private `archived-uploads` folder. The current operation, backups, receipts
and rollback material stay in place.

After a successful retry, **Archive recovered duplicates** appears when
older receipts match the current verified update. Only attempts that
restarted the original installation before the candidate could write,
with verified sign-in and evidence, qualify. Choose this action before
starting another update. Recovery rechecks the selected set and the
SHA-256 of the current installer and each copy under the maintenance
lock. Only the extra installers move. Recovery never automatically moves
recovered uploads. Other failed, restored, unverified or validated uploads
remain staged for host administrator review.
Archiving frees staging slots and quota, while available disk space on the
same drive stays the same. To reclaim disk space, select **Delete archived
uploads**, review the file count and size, and choose **Permanently delete**.
Cancel to keep the files. Only reviewed, eligible archived installer files
are removed. Backups, receipts, active staging, and the current operation stay
in place. If the archive changes after review, review it again before deleting.
The console's **Staging cleanup guide** walks through both actions.
Disposable verification copies are removed after a successful check; original
backups and preserved post-backup evidence are retained. The GUI works with the
most recent operation; older private receipts and backups remain available for
administrator-led recovery rather than being silently overwritten or deleted.

## Building an air-gapped update file

Build and test the release image first. Name every exact source build whose update
path was tested; a source-build declaration is not a substitute for testing.

```sh
python3 scripts/build_nct_update.py \
  --image THE_LOCAL_RELEASE_IMAGE \
  --source-build EXACT_SOURCE_BUILD_ID@EXACT_SOURCE_COMMIT \
  --output nct-update-RELEASE.tar.gz
```

Repeat `--source-build` for each tested source. The builder produces one gzip file
containing `release.json` and a tagless, single-image Docker archive. The manifest
binds the image checksum, immutable image ID, release build and tested source builds.
The GUI never executes uploaded shell scripts, Python scripts or Compose files.
The archive binds the image configuration digest and every expanded layer identity;
the saved operation separately binds the exact loaded runtime image ID. This
supports both classic Docker image IDs and the newer OCI image-store representation.

## Development acceptance boundary

### Interrupted first installation

Do not rerun the one-time installer over an existing recovery service. Keep its
configuration, operation history and console. First reconcile the interrupted
operation using the installed helper, then verify the existing NCT account in the
recovery workspace. Collection stays paused until that check completes.

For an administrator-reviewed interruption before the launch socket was connected,
`scripts/finish_nct_recovery.py` continues the existing installation. It requires
the exact application/console image identities, build ID and full commit, and the
reviewed console certificate/key file paths. It checks the installed service and
runtime again under the maintenance lock, preserves the previous reconciliation
receipt, creates a new operation and independently verifies a new cold backup.
It then uses the same replacement, evidence check, account check and rollback
transaction as first installation. It does not reinstall the host service, change
accounts or treat an incomplete operation as success. This is an administrator
recovery path, not an extra step in the normal operator update workflow.

Trusted, isolated deployments should prioritize a short operator workflow.
Reducing repeated access and sign-in prompts is planned; the current release's
checks still apply until a simpler flow is implemented and tested.

The dedicated console is built with `Dockerfile.recovery` and its pinned
`requirements-recovery.txt`. It contains only the recovery web interface and socket
transport, not the main application or network collection tools. The pinned official
Python Alpine base uses a different C runtime to avoid the observed thread-creation
failure under the older host's security filter. Do not assume compatibility from the
base name alone: qualify the exact immutable image under read-only root, dropped
capabilities and no-new-privileges on the target. Do not inherit an application's
unrestricted compatibility setting into this console. Local syscall-failure
reproduction and HTTPS acceptance do not substitute for target-engine acceptance.
The existing sealed release and its console tag are unchanged; a new console must
be packaged and transferred with its own exact identity and qualification results.

Automated Docker exercises cover real NCT intake, HTTP upload, replacement, fresh
account checks, backup restore, failed-release recovery and unfinished-work repair.
A separate fixture executes the real host installer, real HTTPS console and copied
host service as a separate process, including its restart and one-use recovery code.
Only the fixture's systemctl call is substituted. A real systemd boot, the exact
Range storage/network setup and retained-data acceptance on that deployment remain
separate gates. Disposable acceptance storage is a persistent named test volume;
the earlier interrupted volatile fixture is not counted as a passing exercise.

## Kubernetes adapter boundary

The first executable adapter is single-container Docker/Compose. The GUI explicitly
reports Kubernetes installation unavailable. The equivalent controller contract
must preserve the same `nct-update-v1` package, plan digest, operator, phases and
receipts. A controller operates on one configured namespace, Deployment and PVC;
it cannot enumerate the cluster or read Secrets. Its service account may read and
patch only that named Deployment and create/watch bounded maintenance Jobs in that
namespace. Job admission must enforce approved images, service account, mounts,
resources, deadlines and an operation label.

Before any maintenance Job mounts evidence for writing, the controller must suspend
dispatch, scale the named workload to zero, prove every previous pod terminated,
fence automatic replacement, acquire the shared recovery lock and prove storage
qualification and the application writer lock. ReadWriteOnce and a replica count
of one do not prove exclusivity. The backup, independent restore, exact build,
readiness, authenticated sign-in and evidence checks match Docker's contract.
Failure uses a verified pre-update restore before an older image can start.
Interrupted Jobs remain fenced until their exact receipts and actual pod state are
reconciled. This is the required design contract; it is not a claim that the
Kubernetes controller is implemented or accepted on a cluster.

### Recovery after host startup

A running container can appear before NCT accepts connections. If the browser refuses a connection after a planned restart, check current readiness and reload once NCT is ready. Do not apply the update again. Open Recovery from the signed-in application and check the operator, last helper response and saved result. Return to NCT, then check **System Health & Storage**. Allow the console to stop before comparing records. [VM 301 example](PHASE1_STABILIZATION.md#automatic-startup-and-signed-in-return).

The helper starts with the host. Docker must already be enabled. If Docker fails at boot or enters an automatic retry, Recovery can wait until 15 minutes after the host reaches multi-user operation. Waiting does not start Docker or open the console. It ends early for unfinished maintenance, unverified sign-in, an interrupted helper upgrade or an operator hold. Normal startup with Docker already running retains the existing interrupted-work checks.

Check `systemctl status docker.service nct-recovery-host.service` and the Recovery service journal. Use `systemctl stop nct-recovery-host.service` to cancel a wait. Linux can report the canceled condition as failed even when the stop worked. Verify the helper has no running process. For a persistent hold, place a root-owned marker at `/etc/nct-recovery.hold` and explicitly stop the helper. The marker alone does not stop an active process. Review the hold with its owner before removing it.

If the wait expired, resolve the Docker failure and confirm no upgrade or maintenance is pending before starting the helper explicitly. Preserve unfinished journals and use the reviewed rollback procedure. Never clear operation records to make a service start. Verify both service status and the signed-in handoff. A helper upgrade is required for this behavior on older installations.

### First upgrade with waiting scans

The isolated transition from 6f5a3f1 uses a separately verified Recovery upgrade
and the exact 487dfaf45 intermediate image. Only this verified first pair
can use this procedure to carry waiting scans. Keep the independent Nmap pause in
place. Check the waiting count before applying. If it differs, stop and review
unfinished work. Never cancel jobs or lift the pause to get past validation.

The first step carries waiting work forward without approving any ranges. In
Mission Environment, select **Compare saved work**. Check the matches and
exceptions, then select **Save comparison only**. This records the comparison
without activating limits. Choose **Review approval and exceptions**. Check each scope,
approve with a reason and validate the next compatible release in Recovery.
After sign-in, check the active ranges and held exceptions before considering
a separate resume of Nmap. Releasing a pause can start eligible work.

A compatible rollback keeps the limits and holds. A return to software without
limits is unsafe after adoption. Recovery refuses to overwrite changes to the
original paused queue or a new approval during the first transition. Keep the
current installation and investigate the difference. An incompatible build
must never serve as the fallback for protected receipts.

#### First adoption rehearsal, 1 January 2027

Use the first-upgrade sequence above. The separate `--scan-transition`
selection in migration tooling at `f6e94cd` binds the new helper and
console. Keep the earlier installer and its checks unchanged. Verify each
installation's own binding and current evidence history independently.
The two packages below are specific to this rehearsal.

| Component | SHA-256 |
| --- | --- |
| Migration manifest identity | `9f1edc49e4a569caec9b0fc9c1107e7e24a594de9510fd36381e7383a6b852b6` |
| Recovery helper | `da36ee115b4a7c6c50f19bc89a576083e351bb495028f7ee6305df70ddafdcfa` |
| Recovery console archive | `c6e99a3b0f9fe8070d4a34dfcd57d37b02f3a7ba3fbfcd8af3dbd2c072ca0739` |
| First upgrade and compatible return, `487dfaf45` | `5421954aac27c897c63ca644dd8381970a7ad4a72c5032e35a505bc2a3dfe1a1` |
| Limit activation, `d300ed543` | `7d87f8a18fc9632f3fe46d57cdc26a8ef8138e0aac3956bafc5126a10550132d` |

Disconnected Linux and local Proxmox guests started the transition on
`6f5a3f1` with synthetic records. The Proxmox rehearsal also recreated the
earlier Recovery installation from its retained software. The helper
survived an interruption during replacement, rollback and reapplication.
The signed-in Recovery workflow was exercised through its API. Both
upgrades, the compatible return and a cold restart passed. All nine
Proxmox boots shut down cleanly. The run finished at 19:12 CST with
12 successful vault comparisons, seven comparisons of the two downloads
and four checks of the active decision. The queue and pause comparison
matched throughout each rehearsal. Each guest had its own test records.

- Three user records, individual grants, linked roles, defaults and saved
  account assignments matched. The assigned vault entry opened to its original
  value. Device trust remained empty.
- Both original downloads matched by content. The evidence registry, archive
  contents and archive times matched. Both retirement decisions survived.
  Later work remained available in the separate rollback copy.
- Two queued scans, two prepared runs, two schedules and the independent
  pause matched throughout. The administrator reviewed six items and
  approved the ranges on the intermediate release. Activation kept one of
  each kind eligible and held one of each outside the limits. The same
  decision and exceptions survived rollback and restart.
- A separate Linux check rejected a stale resume and accepted the reviewed
  one while retaining all three exceptions. Dispatch was simulated. No
  device contact was needed.

This qualifies the scan-limit transition on disposable installations only.
Before live use, verify the installed runtime identities, Recovery binding,
vault access, current queue and administrator decisions on the target.
First enrollment for evidence protection requires its own verified fallback
and history check. Do not use this rehearsal to approve that enrollment.

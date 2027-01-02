# Evidence protection and recovery

## Available in development

Administrators can prepare two separate permissions in Accounts and custom roles. Choose Arkime under Visible pages first. Protect and Release apply to Arkime Sessions receipts in the selected scope once an administrator enables the reviewed installation. Administrators have both rights by default. Saving a permission does not protect, release or retire evidence. Existing roles and templates receive neither permission automatically. The read-only retention preview cannot change a receipt.

## Conditions for enabling actions

Arkime Sessions receipts are the first supported source. The approval workflow is available for isolated trials. VM 301 remains on the demonstration build with live actions disabled. Before rollout, qualify the exact packaged application, separately retained fallback and Recovery helper against the intended storage and replacement machine.

### Administrator review

1. Complete the installation checks below. A host administrator must separately verify the running build, installed helper, fallback and current independent history. The application cannot inspect the running host helper. Do not proceed from a browser preview alone.
2. In Updates and Recovery, choose **Review protection**. Compare the installation, build, helper and fallback with the independent record. Check the decision and retirement counts, active holds and each listed person's actions and scopes. Cancel if anything differs. Fix grants separately in Accounts.
3. Give a reason and choose **Enable protection and release**. A changed review requires a new preview. A missing or mismatched host record, an interrupted decision or a Recovery pause blocks changes. Approval records the administrator, time, reason and the reviewed list. It grants no rights and places no holds.
4. In **Arkime receipts** under Access and saved accounts or in the individual Arkime workspace, review the specific receipt and give a separate reason to protect or release it. NCT checks current permissions again. Release leaves the original intact. Retirement needs a fresh review.

Approval covers the reviewed installation and build. Analysts do not request it for each scan. A different build or a changed history before the first hold requires a fresh host review. Later decisions must extend the enrolled history. Existing holds still apply if new actions are unavailable.

### Independent host record

The host stages `receipt-enrollment.json` under the protected independent history directory using the same owner-only receipt format as the guard. The payload contains `contract` set to `nct-receipt-enrollment-v1`, a fresh `review_id` of 32 lowercase hexadecimal characters, `build_id`, the full 40-character `build_commit`, the verified `helper_sha256` and the eight-field `checkpoint` below. The receipt checksum detects corruption. It cannot establish who reviewed the installation. Never accept this record from the browser or use a rehearsal receipt for live enrollment.

Preserve each `receipt-approved-<review_id>.json` with that history. Only the matching host record can use its approval. Verify the host procedure and exact packages independently before rollout.

### Routine use and recovery

NCT runs without an external backup. Docker Recovery needs space to create and verify a local rollback copy before applying an update. Its temporary verification restore stays on that machine. Losing the host can remove both. A separately stored backup, the latest independent history and separate custody of the matching vault key are needed for recovery after machine loss.

An installation that predates protection needs a trusted starting record before the first hold. A newly checked copy establishes a starting point from the date of the check. It cannot prove an earlier identity that was never recorded independently. Keep that limitation and the comparison results with the record. During normal use analysts do not supply a backup or checkpoint.

### What to keep through a restore

Preserve the independent retirement history alongside the installation. It holds the permanent compatibility requirement and a numbered record of protections and releases. Keep it separate from data backups. Never replace it with the copy from an older backup. Preserve the verified fallback and its qualification record separately from the restored data. A missing or damaged history requires recovery review.

A restored receipt keeps its newest decision. If the receipt is absent from an older backup, its history stays attached to its original identity. A different receipt sharing the same file is unaffected. Releasing a hold leaves the original in place and requires a fresh retirement review. The compatibility requirement remains even when there are no current holds.

### Offline rehearsal

Run `python tests/qualify_receipt_fallback.py` in a disconnected copy with two trusted source archives, each containing `app` and `scripts` at its root. Use the earlier compatible application for `fallback.tar` and the pre-protection version for `legacy.tar`. The rehearsal uses temporary data and a separate application process for each stage. It tests the fallback before recording a trial qualification and checks both older application and helper refusal. Trial records cannot authorize a live installation. Keep the tested archives and their checksums with the test results.

### Packaged fallback on a replacement machine

Keep the latest independent history even when the data backup is older. Whenever a decision changes, preserve a new verified copy and keep its checksum and decision count somewhere independent of the transfer disk. An old copy can still pass its own checksum and silently omit a later release. Stop if you cannot establish which copy is current. Preserve the original installation identity, data path, container name, backup record and snapshot, exact tested packages, matching Recovery helper and fallback qualification. Protect any separate vault recovery key through the established key recovery process. Never put keys in the report.

For the isolated disk rehearsal, use `tests/qualify_packaged_recovery.py` as the guest entry point. Use only disposable Linux machines with no network adapter, an empty local Docker engine, Python 3.11 or later, and a separate writable transfer disk mounted at `/mnt/drill`. Check the guest and package checksums independently before boot. Set `nct.isolated=1` on each boot. Supply the following trusted files under `/opt/kit`:

- `primary.tgz`, `fallback.tgz` and `legacy.tgz` are distinct packaged images. The legacy control must lack protection support.
- `primary/scripts` holds the staged host helper and its dependencies. `legacy-host.py` is the pinned 6f5a3f1 helper. `checks.json` maps relative file names to their SHA-256 checksums.

Run the entry point as root with assertions enabled once per boot. Require the correct stage's `PERSIST_PASS` before continuing. Keep the three boot logs with the test results.

1. Boot with `nct.stage=source` and a blank transfer disk. Verify the trial restore succeeds and record the printed `ANCHOR` separately. Shut down and detach the source system disk.
2. Start a clean replacement with the transfer disk, `nct.stage=replace` and `nct.anchor=<recorded checksum>`. Confirm the transferred fallback restores one active hold and one release. Missing or conflicting decisions must stop startup.
3. Keep the installed images. Reboot that replacement with the same disks and checksum, using `nct.stage=restart`. Check both decisions before releasing the remaining test hold. Verify both releases after restarting the fallback and verify incompatible rollback still fails. Record `NEWEST` separately for `latest-manifest` and `latest-history`. The original transfer remains a three-decision checkpoint. Only the newer copy includes all four decisions.

This test uses synthetic permissions and evidence, a trial qualification record, and controlled starts through Recovery. It does not enable live decisions, exercise automatic startup or certify a different release, machine layout or vault key transfer.

### Upgrade Recovery before the first hold

The transition from 6f5a3f1 is for a host administrator. Leave the running application in place and close the Recovery console. Preserve the active history, its separate archive, earlier Recovery records, an independent backup and the vault recovery material. A live installation needs a separately verified record of its original database identity. If that record was never kept, preserve all copies and arrange an independent first enrollment review. A checksum recorded today can detect later changes. It cannot establish what was on the machine before today.

Use the reviewed migration package and the tested console image. Run `scripts/nct_protection_migration.py` from that package with `--manifest` for the SHA-256 checksum of the reviewed `PACKAGE-MANIFEST.sha256` file and `--binding-sha256` for the independently retained checksum of the active `lineage-binding.json`. With no action selected it only checks prerequisites. Stop on any mismatch. Never substitute the rehearsal setting or copy an old history over the current one.

In a disconnected rehearsal, use `--apply` to upgrade Recovery. Use `--rollback` for an interrupted change or `--revert` to undo a completed helper upgrade while the original application is still in place. Supply the same two checksums each time. Check the saved migration status first. A failed upgrade may already have restored the previous helper. If recovery fails or the status is unclear, preserve the journal and backups and request administrator review. Stop if fallback material or protection decisions already exist. Never remove those records to make a reversal work. Use Update and Recovery separately for the application and its backup. Compare permissions, vault access, original files and the latest retirement decisions after each change. A successful helper upgrade leaves analyst actions disabled.

### Verify one installation before analyst access

Use the offline check for a single quiet installation. It cannot enroll a fallback, activate analyst actions or grant permissions. A match only describes the instant checked. Leave actions off if the current independent record is unavailable, if an operation is in progress or if the check fails. Preserve the original data, independent history, fallback and all recovery copies for review.

1. Confirm the application and installed Recovery helper are the tested versions. Confirm the running container has the intended data and separate history mounts. Use the exact fallback package from the successful recovery rehearsal. The host must already have its protected qualification record and package. Never substitute a trial record for live qualification.
2. Get the latest approved checkpoint from separate custody. Use a single JSON object with the fields below. Never build the expected record from the copy being evaluated. Check the trusted fallback checksum against the rehearsal report. Keep the checkpoint current after each decision or retirement. A previous matching pair cannot establish currency.
3. From the foundation checkout on the isolated administration machine, use the verified script with the intended local application container. The command reads the trusted checkpoint from standard input. The script uses the installed application's existing history checks, reads the database with its current journal and takes the existing history lock without creating it. No password or vault key belongs in the checkpoint.

```sh
docker exec -i "$NCT_CONTAINER" python -B -c "$(cat app/receipt_checkpoint.py)" < "$TRUSTED_CHECKPOINT"
```

4. Require a successful exit, `checkpoint_matches` set to true and the expected decision, active hold and retirement counts. A busy or changing installation can stop the check. Retry only after it is quiet. An unexplained mismatch needs investigation. Do not replace the trusted record to make a check pass. Recheck after any change or restore.

| Field | Independent source |
| --- | --- |
| `installation_id`, `data_identity`, `lineage_id` | Approved installation name, exact storage identity including the binding prefix, and original database lineage |
| `fallback_sha256` | SHA-256 of the entire tested fallback archive |
| `decisions`, `decision_head` | Total protected and released decisions and the latest decision receipt checksum. Only a never-initialized installation uses 0 and `uninitialized`. An initialized history at zero uses its minimum-record checksum. |
| `retirement_revision`, `retirement_head` | Latest retirement revision and event digest. Use 0 and `root` only for independently verified empty retirement history. |

Use integers for counts and revisions. All other values are exact strings. The retirement count can be smaller than the latest revision when numbering skips a value. An old copy that agrees with its own old checkpoint can pass. Independent custody and freshness are essential. The check does not validate a new release, establish who issued the trusted record or replace the full evidence comparison. This offline verifier also rejects duplicate JSON keys. The decision service repeats the comparison with the host's independently approved record under the history and database locks before the first hold. Never derive this input from the live files during the decision or accept it from an analyst. If setup was interrupted after establishing the compatibility minimum, verify the initialized history and use a newly approved record before retrying. Later decisions use the established history.

### Full installation and rollback rehearsal

Use `tests/qualify_installed_recovery.py` only in a disposable, disconnected guest with a blank Docker engine and Python 3.11 or later. This exercises the real offline installer and the installed Update and Recovery service using its authenticated web requests. The synthetic protection record cannot authorize a live installation.

1. Verify the full fresh package at `/opt/package`. Place both rehearsal scripts (`qualify_installed_recovery.py` and `qualify_packaged_recovery.py`) and `app/receipt_checkpoint.py` in `/opt/kit`. Build `new.tgz` from the next compatible revision and `return.tgz` from the original installer image, each listing the other as an accepted source. Include the builder outputs as `new.json` and `return.json` and an incompatible control as `legacy.tgz`. Pin every kit file by name and SHA-256 in `pins.json`. Verify the entire guest image independently.
2. Use a persistent system disk and a separate blank ext4 disk at `/dev/vdb`, mounted on `/mnt/drill`. Disconnect all external network adapters. Boot with `nct.isolated=1`. Run the installed rehearsal script as root after Docker starts, with assertions enabled. Let the installer prompt for the generated administrator password. The script answers those prompts locally.
3. Keep both disks through five cold boots. Require `FULL_PASS` for the expected step, flush and unmount the checkpoint disk, then shut down before each restart. Never start NCT manually between boots. Keep the five logs and the latest checkpoint checksum outside the guest.

| Boot | Required result |
| --- | --- |
| Fresh | Complete the first normal sign-in before checking automatic restart. Verify the fallback image and place one hold. |
| Upgrade | Verify automatic startup, apply the update, verify sign-in and check the original hold. Place a second hold and release the first. |
| Rollback | Check all three decisions on the updated build. Restore the verified backup through Recovery. Confirm the original application returns, later work remains separate and the latest decisions still apply. |
| Restored | Check the same three decisions after automatic startup. Release the remaining hold. |
| Released | Confirm all four decisions after another boot. The installed helper must still refuse an incompatible image. |

**Check scan limits after rollback** · A restore can return the data to backup time while keeping the approved scan limits and their exceptions active. In Mission Environment open **Preview scan limits** and choose **Review approval and exceptions**. Check the active ranges and each exception against the pre-upgrade list. Inspect **Nmap scans** in the header pause details separately. Resuming one exception leaves independent pauses in place. Keep collection paused if the results differ.

Use two builds that both understand scan limits for this rehearsal. On the first boot, set a separate scan pause before adding synthetic work. Compare two queued scans, two schedules and two prepared runs before and after the update. Require three matches and three exceptions. Verify identical saved plans, order, prepared portions and pause after rollback and at each restart. Do not start a scan or lift the pause during this test.

Keep these instructions with the recovery material. Rolling back can restore older Help wording. After machine loss, compare the installation's independent history with the latest separately recorded decision count and checksum. An outdated copy can pass its own checksum. If the latest copy cannot be established, stop and preserve all copies.


#### Compatible scan limits rehearsal, 1 January 2027

The installed service ran five boots on each of two disconnected machines. Both used the same offline test image. Recovery accepted the administrator approval, installed the other build, verified the backup and returned to the original application. The three exceptions matched by kind and ID. Each machine recorded seven identical comparisons of its own waiting work and scan pause. The guest checked four accounts, three individual grants, three receipts and two original files by content, size and timestamp. Later work remained separate. Both machines refused the incompatible control after the final evidence release.

| Verified item | SHA-256 |
| --- | --- |
| Installed fallback update 487dfaf45 | 4adf59603999589d129a767d7b0452731345b8b7d11f1b087b1b2c6fd69431b1 |
| Update 3367e6979 | aff3d1f0ebb857ecd10a5dcda9c4311a55d3c80f4213aa358c3e026f668ce88a |
| Recovery helper | 88521427d6bd6038d02508229b4a84e7009e9e84a60a36cbd581c0eecc9914d3 |
| Offline test image | 494842613e3e7a50a367d2d41883dc5a60a05b441d0fd35d682925d58178eb8b |
| Final Linux checkpoint | 64b1b069ebdd09d405613680b8c4c307e98ad6487a82d18bc01a79c25f1b74ff |
| Final local Proxmox checkpoint | 9b3e26e69b48a8b46ddbd4f65125afb9e7209c2d5dd09a652d0658cc3193512a |

These two revisions differ in the test and roadmap only. They exercise packaged Recovery between compatible versions. The separate scan pause prevented dispatch. The synthetic protection record cannot establish live enrollment or authorize migration from an earlier helper.

### First decision and replacement checks on 1 January 2027

The two offline tests used the same application and Recovery code under different build identities. These packages test handling of version changes and data persistence. They do not demonstrate migration between different protection formats.

| Package | SHA-256 |
| --- | --- |
| Fallback 6da6c9937 | `acd61472cd08103961db01d0a37a68fd54edea65ba049ac97fa66ca524ec2ae6` |
| Update 0c71a6b46 | `0f4ff1fa54f616b04581f01454e92e35e37896777a602a0ead1435e877659923` |

Linux and local Proxmox each completed all five installation boots and three replacement boots. Both packages read the same four decisions. Recovery refused an incompatible start after the last release in both rehearsals. The trial used synthetic installation identities, four users, three grants, three receipts across two scopes and two original files. The separate source trial restored and released a hold using an earlier compatible reader. The synthetic key recovery checks used temporary keys and blocked use without matching trust. Neither the test records nor a verified machine backup can qualify a live installation on their own.

### Populated transition before enrollment

The disconnected rehearsal starts with the older test console and a synthetic installation. The earlier check of the field console is separate. Never use the rehearsal option on an installed system.

1. Confirm the original downloads, permissions, vault access and first retirement. Interrupt the Recovery change, return to the previous version, retry and check the earlier records.
2. From 6f5a3f1, install 6da6c9937, then 0c71a6b46 through Recovery. Sign in and check both downloads, the original retirement, selected user and role records, managed accounts, trust and the archive after each change.
3. Record another retirement and create a file after the backup. Roll back to 6da6c9937. Confirm both retirements still apply, the later file stays in separate recovery storage and the two downloads still match. Repeat after restarting.
4. Verify a distinct boot, successful result and shutdown for each step. Identify test disks by their permanent identifiers. If console output is incomplete, inspect the powered-off guest's own log. Stop if the result is missing.

This checks a populated transition before the first hold. The test uses one archived copy. It cannot approve the live host, replace the comparison of both pairs of history folders or establish independent key custody.

### Field console rehearsal

On 1 January 2027, the running 6f5a3f1 installation matched the saved starting record. The Recovery service was enabled and running. Its on-demand console was closed with a successful exit. The installed and previous console images, service file, managed access, active history and both archive pairs passed comparison. All four linked Recovery records and their helper backup files matched. The inspection covered 141 application tables and four vault tables. Only sign-in sessions changed. All 96,064 inventoried paths and file contents matched.

The administrator read the retained 4530211 software image from the host and verified its configuration and ordered layers. Only the verified software was copied to temporary Proxmox storage. The disconnected Linux guest used synthetic data, two different pairs of history folders and an archived configuration. Sample audit and reconciliation files tested preservation without recreating the original incident. The field migration manifest was `3605065402cadaf5d496f199e89f346c3a3d97ee5c6dc32ac262fd37c8b566e1`. The guest rejected a different console package, two possible active histories, a wrong binding and missing setup. No older-console override was used.

Eight distinct boots and shutdowns covered installation, migration, the demonstration version, Recovery interruption and reversal, both application updates listed above, rollback and restart. The fallback kept the later retirement, both downloads and the separately recovered later file. Both archive pairs retained their contents and file timestamps.

This qualifies the tested transition before enrollment. No live migration or activation was performed. The host still needs its actual package preflight, installation-specific fallback verification and independent first enrollment review. Analyst permissions alone cannot authorize a first hold. Analysts never supply the independent record.

### Acceptance criteria

1. Verify the exact fallback build on isolated data. It must start with protected and released receipts, block retirement of protected receipts, carry forward newer decisions after restore and reject conflicting history. Check that the same tested build is still available when the first hold is requested. A version label alone is insufficient.
2. Before committing the first hold, make the installation's minimum recovery capability durable outside the restored files. Once set, it must survive restarts, releases and older backups. Older incompatible software must never regain write access. Check ordinary updates, helper downgrade, application rollback, restore, interrupted startup, restart without a data swap and replacement-machine recovery. Verify compatibility before database initialization or migration.
3. Keep a separate history of protection decisions tied to the installation and original receipt. Reuse the independent retirement history safeguards without counting a hold as retirement. Fail safely if an interrupted write, missing history or a different installation prevents verification. Never infer an empty history from a missing file.
4. Read the signed-in user, current scope permission, exact receipt and current protection together when saving. Both actions require a reason. Record the actor, server time, receipt identity, scope and decision. Keep source files and their observation times unchanged. Two receipts sharing a file can have different protection.
5. Administrators have both rights. Other users need Arkime and the relevant scope permission. Someone releasing their own hold must still have both rights. A different person needs release permission. Releasing leaves the evidence active and grants no retirement authority.
6. Recheck protection inside the transaction that retires evidence. Reject a stale confirmation even if the receipt was protected and released after preview. A retirement that commits first prevents protection of that retired receipt. Test both orders.

## Recovery checks

| Situation | Expected outcome |
| --- | --- |
| Fallback missing, changed, untested or incompatible | First hold stays unavailable. Explain the missing prerequisite. |
| Older backup predates a hold | A compatible build reapplies the hold before permitting retirement. |
| Older backup shows a hold released later | The newer release wins. Both reasons and the original receipt remain visible. |
| A receipt was created after the backup | Preserve its recorded decisions without inventing a source or applying them to another receipt. |
| All holds released | The minimum recovery capability stays in force. Refuse incompatible rollback. |
| History missing, inconsistent or from another installation | Stop affected actions and identify the mismatch for recovery. Do not silently reset history. |
| Interrupted first hold or recovery | Reconcile the original operation before allowing further changes. A retry cannot duplicate a decision. |

Use synthetic data to exercise these cases on isolated Linux and disposable local Proxmox. Compare originals, timestamps, permissions and existing retirement history before and after. Require independent review before activation. Automatic deletion stays off.

# Phase 1 · Workstations stabilization

29 December 2026 · Chicago · Started 20:50:24 · Foundation 846240a · Based on 78283bf

[Original assessment](WORKSTATION_FIRST_USE.md)

## Changes

- An administrator can limit a person to selected Saved Networks in a named scope. A role without scan rights can be linked first, then the individual allowance added. If the role itself grants scope-wide scans, save the limit before linking. Check each affected scope in the preview. Personal limits survive bulk changes, revocation, reassignment of roles and unlinking. They do not transfer to new scopes.
- Existing grants remain scope-wide on upgrade. The version 19 migration records that choice explicitly. Invalid or stale selections grant no corresponding target. Editing even a network description can require a fresh selection. Review before relying on an old grant.
- The preview distinguishes a saved role from an assignment. Device accounts are assigned separately to each person and scope. Batch review shows device names, ordered command lists and help. Cancel returns focus to the plan. A competing change can interrupt a review. Only that specific read conflict gets one fresh authorization and evidence check. The earlier conflict cannot be attributed with certainty.
- The Approved hostnames view now marks addresses that have no approved name. Help distinguishes coverage, job status and passive observations. Firewall-only proposals use the retained route, carry the missing-hop warning, and leave the original assessment unchanged. No firewall change is applied.
- The existing Hunt and Reach tutorials now share a named topic. The Guide explains personal versus role access and gives a VLAN filter example.

## First fresh walkthrough

An analyst who had no project history used Chrome and the application help in an isolated Linux exercise from 21:01:46 to 21:12:55. Device responses, the signed-in transport context, vault fixtures, scan output and the Arkime service were simulated. No live credentials or network were used.

| Check | Result |
| --- | --- |
| Access | One Individual, one linked role, one selected network, two assigned accounts and no future defaults. The analyst corrected their own reusable role after finding the narrower pattern in Help. The Other scope had no grants. |
| Target | The instructor created and edited Workstations. The restricted user saw only that target. The simulated job was partial. Two workstation addresses appeared in the inventory. The missing aggregate count stayed unknown. |
| Batch | One submission produced two held results. The analyst separately published the router and firewall based on summaries and acknowledged unknown hardware. Both publication records were present. Chrome blocked a configuration link. This trial did not verify that file in Chrome. |
| Passive comparison | The instructor saved a paused definition and requested ten minutes. The analyst saw two sessions without a pull control. One workstation appeared in both sources, one only in active evidence and one only in passive evidence. The destination matched a timed assessment from earlier evidence. Query completion did not establish sensor coverage. |
| Analysis | The instructor found HTTPS in Hunt and evaluated a flow. Firewall only projected Expected Allowed to Expected Blocked. The next hop remained unverified. No route was added. |

The analyst used an administrator separately for subnet editing, Arkime setup, Hunt and Reach. Those activities were not silently added to the restricted role. One network choice initially needed the Space key. Keep testing both pointer and keyboard selection. The full run preceded the last help, confidence wording and download refinements.

## Checks on b4868e4

- Linux passed 366 focused tests and the six-width browser run. The tests cover interrupted migration with grants and role links, restart, refusal by the older version, restoring the saved database, changed ranges, conflicting observations, delayed reads, cancellation and restricted file permissions.
- A separate authorized file response matched the retained bytes. An initial browser test checked only page position. The replacement waits for the actual request, refuses the download and checks the open review. A separate Chromium run on the committed build then allowed a second download, compared all sample bytes and confirmed the review stayed open. The original Chrome block remains unattributed.
- These checks do not qualify a live upgrade, validate live device access or establish mission readiness. VM 301 stays on 1ae2654.
- A second fresh reviewer found the four tutorial topics, opened Hunt and Reach using the keyboard and pointer, and found the VLAN example. They flagged the location of Guided Setup, broad substring matches and terminology. The final role wording separates the two assignment orders.

## Local Proxmox acceptance of b4868e4

Rachael verified the uploaded image before starting a disposable Linux guest. The guest had a temporary disk, no network adapter and no access to VM 301 data. The local guest and Proxmox each passed the same 206 checks with one library deprecation warning. These checks overlap the 366 above. Both guests also passed the browser exercises for scrolling, keyboard, Guide states, assigned accounts, plan review and cancellation at six widths. The Proxmox guest shut down normally after about 69 seconds. VM 301 was running before and after. The verified temporary host copy and mount were removed at 21:27 Chicago.

- Image SHA-256 `58413e9af01d138dc6e3a25ec5f219eda0a0f93881345249004f0dcffcfb20ac`
- Guest application and test tree digest `deb084a71cf13a06f2829263fe56fbccd5aefbc26704e46cbe4fa56c5c3a06f0`. A comparison with the committed files found only line ending differences.

## Repeat on b4868e4 and follow-up fixes

A new operator repeated the assignment in Chrome from 21:28:19 to 21:40:27 Chicago using simulated inputs and no coaching on the steps. The operator saved Workstations and created a reusable role with one personal network allowance. The observer confirmed one simulated job for that exact network and two authorized accounts in one batch. Saving was verified. A separate subnet edit was not established in this run. The partial result still did not give the analyst a specific reason for the missing data.

The analyst found six evidence links for each device. No configuration download was requested during this walkthrough. They used the instructor to set up the one-time Arkime request, use Hunt and Reach, and temporarily grant personal publication and own-batch approval. Both temporary rights were removed after review. Neither was added to the reusable role. The two active addresses ended in .10 and .20. Two Arkime sessions showed .10 and .30 connecting to the training destination on TCP 443. The operators correctly distinguished an observed session from sensor coverage.

Reach went from Unknown before publication to Expected Allowed afterward. The firewall-only proposal projected Expected Blocked, with a gap in the known path. This was a model of one policy decision. No routing changes, device connections or firewall writes occurred.

Two concurrent training copies initially used one Chrome profile on the same host with different ports. Both exercises experienced sign-in interruptions. The timings support session interference. They do not establish a vault unlock requirement or a live authentication defect. Run these exercises sequentially or use separate browser profiles. Each affected action was checked again without concurrent training logins.

- **Draft confirmation** · The analyst reported a stalled browser when leaving a permission draft after saving a role. The underlying cause of the stall remains uncertain. In 159c6c8, changes of person, scope, page and template use the existing in-page dialog. Browser navigation still protects unsaved work. A fresh operator confirmed Keep editing retained both choices and Discard changes left the saved role with no assignments, no future defaults and no unintended grants. The database confirmed one role, no links and no grants. The Proxmox guest passed 206 checks, six browser widths and 12 role layouts.
- **Approval feedback** · The observer confirmed both saved decisions. Each successful approval was followed by a separate workspace read that returned a conflict. In 846240a, a competing database commit permits one fresh read with a full authorization check. Only the read is retried. A second failure after confirmed publication now retains the success message and directs the analyst to Refresh. The original concurrent writer was not identified.
- **Remaining first-use limitations** · The restricted user cannot do the full assignment alone. Keep administrator handoffs explicit. Further review should cover where users look for pending reports, discovery of Guided Setup, partial-result reasons, broad Hunt matches, language for forwarded traffic and a managed Chrome download with a permitted original. Do not expand the role to hide these limits.

## Final verification on 846240a

- From 21:43:11 to 21:45:59 Chicago a fresh operator repeated the two-device approval with a new Individual and two assigned accounts. The trainee had no scan grant. They published pfSense as firewall and VyOS as router, acknowledging unknown hardware for each. Both displayed “Approved and published. The retained original is unchanged.” Each pending review disappeared from the appropriate row. The operator found both links. The server recorded no file download request during this trial. The operator relied on summaries.
- The independent observer verified one submission, two publication writes and two immediate successful workspace refreshes. Both publication records matched their actor, run and scope. All 35 requests completed without errors. Sign-out left zero sessions, unlocks or pending plans. The observer's first report could not parse the scope-wide marker as JSON. A direct read confirmed the trainee had no scan permission.
- 370 focused Linux tests passed. Eight competing-read cases include ordinary failures, changed data, repeated conflicts and revoked access. The browser test forced a successful approval followed by a failed refresh, then confirmed only one approval request after manual refresh. A further 147 tests on b4868e4 covered saved networks, device authority, vault boundaries, the tutorial and passive evidence.
- The final local and disposable Rachael guests each passed 210 checks and the browser exercises at six widths and 12 role layouts. These overlap the Linux totals. The test suite reported a library deprecation. Local Windows emulation also logged interrupt and shutdown warnings. The local guest reported its pass before shutdown, and the Proxmox guest exited with status zero. Proxmox verified the image before boot. Application and test files matched the commit apart from line endings. The guest had no network adapter or live disks. VM 301 was running before and afterward. The temporary mount and verified host copy were removed.
- Image SHA-256 `0bc0921c7c2cc7990cce7083c7119ec4ff52228f9ddf59b426e5342ae37429d2`
- Guest application and test tree digest `24d25f4d321260f51e3fe9ef7ed3738b814ce31f1c954a609ad54179a8591270`
- Graphify refreshed at 846240a. The network choice list is shared by access routes and permission validation. The graph does not cover all embedded browser behavior. No symbols were extracted from the build metadata or Windows browser sample.
- **Follow-up at the time** · Identify the device in each approval message. The same text remained visible across consecutive approvals. Verify opening original batch files from managed Chrome and assess the reviewer handoff with independent approval required. Keep the restricted account limits in place.
- **Status** · Development and isolated local Range checks passed. The live follow-up is recorded below.

## Live installation on VM 301

29 December 2026 · 22:42:19–23:45:13 Chicago · Local Range

- The prior Recovery helper supported database versions through 18. Host update 88a8273 added support for version 19. Before deployment, 284 focused Linux checks passed. The isolated Proxmox rehearsal verified upgrade and restore with 48,025 files, populated permissions and a saved account. It also exercised a failed helper upgrade and return to the previous helper.
- After approval at 23:27, the application image and original data matched the rehearsal and live baseline respectively. Existing vault access transferred to the verified image. Update and Recovery archived one completed upload to free a slot, verified the backup and installed 846240a over 1ae2654. Administrator sign-in and the final restart succeeded. Recovery returned to standby and released the collection pause.
- Update SHA-256 `7d59356fbf73bd564074115af882409688d56796bef6ff77b9211bb4d2752ab4`.
- Two live comparisons, after restart and after browser checks, confirmed 96,064 saved file hashes and 193 registered artifacts. Database integrity and relationships passed across 141 tables. One expected migration completed. Two expired sessions ended and the administrator signed in. Both users, three scopes, permissions, assignments, settings, access history and both vault accounts matched. The protected key matched its recovery copy.
- Chrome showed the new Hunt and Reach category for existing tutorials and the updated access and firewall guidance in How NCT Works. An unsaved permission preview limited the test user to Workstations only. Mouse selection and keyboard clearing worked. Reset left the original zero scan grants intact. VyOS and pfSense both showed enrolled and eligible. Chrome downloaded an 813-byte original Arkime record that matched its receipt and pre-update file by SHA-256.
- VM 301 had no individual grants or trusted device entries. Populated grant migration, restricted-user enforcement, publication and retry behavior were exercised in isolation. Live verification made no permission changes, contacted no devices and started no scans. The separate 30 December exercise covers independent handoff and original batch files. Mission acceptance remains open.

## Independent batch review on 30 December 2026

### What changed

- In My workspace → Device Collections, expand **Review batch result**. Eligible reviewers see the recorded device name, address and original roles before deciding. The approval dialog marks original roles among the supported choices. No role is selected automatically. File links and the review button occupy separate lines.
- The confirmation identifies the device, address, scope and first eight characters of the run. Older records fall back to platform and address when a name is missing. The full run remains available in the review dialog. A failed list refresh after a successful approval keeps the confirmation and tells the reviewer to refresh without approving again.
- The inventory confirmation uses the same retained report. How NCT Works and the Operator Guide describe the handoff. Existing scoped review, file authorization and publication checks remain in force. The restricted result supplies the name only to eligible publishers. No second lookup, storage change, background work, device contact or migration was added.

### Checks for a first-time reviewer

1. In a training scope require a different person to publish batch results. Assign two device accounts to a collector. Give a second person Device Collections, Open retained batch files and Publish reviewed batch results without collection rights.
2. Submit a reviewed batch with both devices. Even with self-approval permission, the collector must see both results held. Without file permission the collector gets no download links.
3. Sign in as the reviewer. Match scope, address and run. Download originals before publishing. Check roles against the configuration and leave unsupported roles clear. Record a reason and acknowledge missing hardware details only if appropriate.
4. Approve one report. Check the confirmation and that the other remains pending. Approve the second and confirm the list clears. A refresh must never publish a second time.

### Observed results

- Two separate Chrome walkthroughs used generated accounts and simulated device responses in isolated Linux. The first exposed a crowded review button and ambiguity between original and supported roles. The corrected version passed a repeat in Graphite SOC and Sage Operations with the Guide open and closed.
- Final Range training scope, one submission, two held reports and exactly two decisions by the other account. VyOS Core at 192.0.2.1 (run b89d9c82) was approved as router. pfSense Edge at 198.51.100.1 (run 60a9425e) was approved as firewall. Both retained unknown hardware. The reviewer had no device accounts. No collection retry, duplicate decision or application error occurred. Two browser icon requests returned access denied. Sign-out left no sessions, unlocks or pending plans.
- Each rehearsal used Chrome to download six files per device. All 12 per rehearsal matched the original sizes and SHA-256 values, including empty error logs. After final publication the 12 source files still matched on disk. The displayed status files changed from held to published as designed. The separate original reports matched the digests in both decisions. Database and relationship checks passed.
- Automated cases covered a blocked download, a missing name, a name containing markup, original role labels, button clearance, denial of stale self-approval and a failed refresh after publication. The earlier firewall help test still expected retired wording about forwarded traffic. It now checks the existing wording that allows keeping the route.
- The initial Linux run under a regular account reported 34 failures. All 33 installation and Recovery checks requiring protected ownership passed under the intended Linux account. The remaining Guide assertion was corrected as described above. The final isolated Linux run passed 3,514 tests with one dependency warning. The one skipped check passed separately with the exact archived R4 package.
- Disposable Linux guests on Windows and local Proxmox each passed 211 checks plus access layouts at six widths and inventory layouts at 900, 1024 and 1680 pixels. These overlap the full suite. The Windows emulator logged a processor warning at power-off after its pass. The Proxmox guest exited successfully and its temporary media was removed. VM 301 remained running on 846240a.
- A stale intermediate disk was caught before upload. The corrected disk matched its source byte for byte. The application and test tree matched across the final Chrome exercise, full Linux suite and both isolated guests.
- Application and tests SHA-256 `dc24087d98985865a88cca9eb0c167791cb1e262ced04e49f1c2d12fc2047178`
- Proxmox test media SHA-256 `55d985c8dc9403c6b90fd24d226a37ee94c4f93b0af65fb17fe2c1bfb249e40b`

These checks cover the isolated handoff. No live device credentials, live collections, production grants or VM 301 files were used for the exercise. Live upgrade qualification and mission acceptance remain separate.

## Batch approval update qualification on 30 December 2026

- At qualification VM 301 ran 846240a. The new package accepts only that source and installs 45ee6c6. Its SHA-256 is `5a2d6591e3701f4b39e948d95355695c8e5c244eb9c3b7a52d2772a322cbb684`. The installed Recovery host matches the candidate. No helper or database upgrade is required.
- 284 focused Linux checks passed with one dependency warning. All 202 packaged paths, 17 image layers and 119 dependency versions were checked. The first comparison picked up Windows line endings. The clean Linux archive matched. The test used the same archive under the required Linux account, leaving Git ownership protections in place. A deliberate permission change failed the 141-table comparison.
- The independent Chrome exercise used the packaged application files, isolated storage and simulated device responses. A separate reviewer approved VyOS Core (router, c83d1a47) and pfSense Edge (firewall, f2a7aab2). Both confirmations matched the report, address, scope and run. All 12 Chrome downloads matched their original sizes and hashes. Neither account retained a session, unlock or plan after sign-out.
- On Proxmox the isolated HTTPS rehearsal verified 48,025 files. It passed update, sign-in, restart and explicit restore. Scope restrictions, role inheritance and opt-out, overlapping IP separation, retained accounts and evidence passed. The restore returned the original grants, settings, key and vault while preserving later changes separately. The longest recorded gaps in backup comparison and installed verification were 8.09 and 13.15 seconds.
- The rehearsal left the running application, Recovery helper, console, configuration and latest live operation unchanged. The exported candidate matched all 17 layers. The live baseline recorded 96,064 files, 193 registered artifacts, 141 application tables and 4,927 rows including two users, two managed accounts, three scopes and no individual grant or independent review rows. Key and recovery copy matched. Device trust was empty.
- Independent review cleared controlled installation after confirmation and a fresh comparison. This record covers qualification. Live verification and mission acceptance are separate.

## VM 301 installation on 30 December 2026

- After authorization at 01:56:13 Chicago, the preflight repeated the live baseline and image checks. Existing vault access moved to the qualified build only. Update and Recovery validated the package above and installed 45ee6c6 from 846240a once. It archived one completed upload. The existing Recovery helper stayed in place.
- Recovery completed the backup at 02:02:27 and verified its restore at 02:03:49 before replacement. It verified the running build, retained evidence and existing administrator sign-in. Chrome returned to NCT. The console stopped and the collection pause cleared.
- The comparisons at 02:06:55 and 02:10:07 matched all 96,064 saved files and 193 registered artifacts. Database integrity passed. Across 141 tables the only changes were two expired sessions removed and one verified administrator session added (4,927 rows to 4,926). Both users, all three scopes, permissions, assignments, policy, history and settings were preserved.
- The vault key and its recovery copy matched the baseline. The protected files remained read-only to NCT and device trust remained empty. Chrome showed both VyOS and pfSense enrolled and eligible. No credentials were displayed or used to contact devices.
- All 202 checked files in the running build matched the qualified package. Live Chrome showed the retained-file, publication and self-approval permissions and the updated How NCT Works handoff instructions. No batch result or release records existed on 301. The two-person approval and original file download test above used isolated data on this exact build. No live permissions were changed or results published for testing.
- Local Range verification only. Mission acceptance remains separate.

## Concurrent network views on 30 December 2026

- The [earlier run](https://github.com/cclutts88/Network-Characterization-Tool/actions/runs/52633389619) built a saved view twice when two readers needed the same evidence. On isolated Linux, ten deliberately staggered pairs each built twice. Ten control pairs built once. Both readers saw correct results. This does not explain unrelated earlier inventory approval or worker interruptions.
- In 59cf167 a reader now finds a saved result or reserves or joins a build under one lock. Evidence checks and expensive processing remain outside that lock. There is no change to stored data, permissions, controls or user guidance.
- The new timing test failed before the change and passed after. Independent review repeated each version 100 times. Backend review exercised changed evidence with 12 readers. The operator review covered Map, Analyze, Hunt, Reach and device analysis.
- [GitHub tests](https://github.com/cclutts88/Network-Characterization-Tool/actions/runs/52711238867) passed. Isolated Linux passed 3,515 tests plus the separate archived release check, with one dependency warning. A reused temporary launcher file caused a shell error after the summary. Source hashes matched and a separate launcher passed all 54 focused tests again. The focused checks overlap the full suite. All 27 JavaScript programs and the isolated browser walkthrough passed.
- On Rachael, disposable read-only containers used the installed 45ee6c6 image with no network, secrets or live data mounted. The first check stopped on a Windows line-ending fingerprint. The Linux original matched Git exactly. The test verified the new module in memory against the SHA-256 of the committed file before running it. No installed files changed.
- The original reproduced the duplicate build. On the correction each of 100 pairs shared one build, kept independent results and refreshed on a different scope with the same sample address. Six concurrent Map requests shared one build. Removing a synthetic source caused one fresh build with only the remaining source. Both tests exited successfully. The disposable copy was removed and the live image, start time and zero restarts were unchanged at 02:37:43 Chicago.
- Independent review CLEAR for the changed module on the local Range. Final package qualification, simultaneous approval testing and demonstration approval remain separate.

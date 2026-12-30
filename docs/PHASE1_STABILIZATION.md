# Phase 1 stabilization rehearsal · 30 December 2026

The candidate is `86b377651ae8b4419a450e5c9cc10ef83eaa6df0` on `foundation/evidence-engine-v2`. VM 301 remains on `45ee6c6` with Recovery host `88a8273`. All exercises used disposable data. No live update, vault transfer, network collection or change to main.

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

# System Health and Recovery launch on VM 301

17 December 2026 · Local Proxmox Range · Foundation branch

## Installed application

Operation `01ca11f4` installed `0.16.0-local-r9-reconnect-cea83ce` over
`0.16.0-local-r9-interfaces-2cc5c09`. The only accepted source was the
installed build. All 165 application files matched
`cea83ce643d5fdd9b65a1cba16f68a365684ed83`. The archive SHA-256 was
`41a8bb0e745140d4a7ada6d47d69a1ed8caeb759f8d5b18cf3c7f348f3ebf998`.

A disposable TLS rehearsal using the prior helper and console completed
an application update, account and evidence checks, and backup restore.
The VM's idle workload, saved evidence and scope history matched before
launch and immediately before Apply. Recovery archived one older installer.
All ten milestones were ordered, with 697 seconds from the upload timestamp
through restart. The independently restored backup, installed evidence,
account and build passed verification. Readiness passed and the maintenance
pause cleared. No live rollback was needed.

## Existing receipt

The same pfSense result changed from Unknown to Current in the status list,
version group and one-result detail. Both visible System Health tables read
Current. View inputs led to a single configuration source record with the
expected filename. No recheck was requested. The original empty assessment,
six reported interfaces, four eligible ownership hints and receipt digest
matched. Current describes rule compatibility. Linked-input inspection
checks provenance separately.

The Library retained 33 items, ingestion history 22 entries, analysis jobs
46 entries, and calculations 47 results in six groups. The Library identity
digest, result IDs and generation times, group identities and counts, three
layouts and Map preferences matched. Nine scope and assignment snapshots
agreed. The Map data still matched all six addresses. Communications kept
four peers and 25 records over six saved windows.

## Recovery opening

Isolated Chromium at 1920 × 903 loaded installed pages through a certificate-
pinned relay. The relay restricted reads, blocked unrelated requests, kept
the NCT session and real one-use codes outside Chromium, and substituted
test fragments to check which launch the page used. Navigation ended at
a test page. The relay separately exchanged the corresponding real code,
checked Recovery status and requested close. The operator's Chrome session
was not controlled.

- With a simulated first browser connection refusal, the installed page
  made two launch requests and two probes. The fresh handoff worked.
- After more than 15 minutes since the close request, the installed page
  opened with one launch and one successful probe. No failure was injected.
- Both checks returned the same completed operation, package, build and
  unchanged milestone timestamps. Neither test repeated installation.
- A separate network-isolated Chromium test with real loopback HTTPS
  listeners verified a normal start, one refusal then success, and two
  refusals with no navigation. The ten synthetic browser cases also checked
  denied access and a non-HTTPS address at two viewport sizes.

## Separate host candidate

Commit `001b8c5` is prepared locally. The VM application update left the
Recovery service and console in place. The prepared helper SHA-256 is
`f469b52caca9d4a25066ad9dde647699b5a75340fbc217bc6a74b02e6b75be25`.

In an isolated timing test, a simulated engine opened a real loopback
listener. An idle tick after readiness and before acknowledgment left the
old helper's listener refusing connections. The prepared helper stayed
reachable. This reproduces a possible cause. Host logs would be needed to
attribute earlier VM incidents. The live first launch succeeded in this run.

A separate supported host upgrade, rollback rehearsal and live host
acceptance remain open. The final sign-in HTTP 503 investigation is separate.
This record covers application behavior in the Range only.

# Passive Inventory, roles and Map · VM 301 · 13 December 2026

## Package and recovery rehearsal

The application-only update targets the isolated schema 16 test VM running
`0.16.0-local-r9-phase3-b2aa68f`. The target is
`0.16.0-local-r9-communications-37348dc`. The installed Recovery console
and three helper scripts stay on the Phase 3 release. The application
needs no schema change or evidence backfill.

| Item | SHA-256 |
| --- | --- |
| Update package | `07b82489f439c2e1a599c73e6df960d8ea52d358647a8ae6c25a2217b78d56d7` |
| Embedded image | `63079ee2858236ba70585eb6489846b48362150fbabbe9bbe8e331b5bcc49b7b` |
| Image configuration | `b769b579cb08a8fa9268dd370b4b26a7c302b8b4de8bb7d155889713f9423ae1` |

The disposable Docker rehearsal used the prior local export images,
installed helper files, a controlled helper process in place of systemd,
TLS verification and a read-only fixture Arkime mount. It verified a
retained XML download byte for byte, account access, ten ordered step
times and the connector configuration. A restore returned to `b2aa68f`
and preserved a later fixture file separately. Only the disposable
environment exercised restore.

## Test coverage

The first Linux run used a temporary directory that prevented execution
of test programs. The full rerun from the same source archive with an
executable temporary filesystem passed 3,082 tests with four warnings.
Of 25 skips, 24 required Node and were covered separately. The historical
R4 bridge test still requires the sealed R4 release.

The isolated Network Changes test was missing the Passive Inventory
controller used by the shared task router. The fixture now checks that
switching to Passive Inventory and back stops the passive view and
preserves the chosen comparison. All 26 Node runtime scripts and the
Phase 0 browser benchmark self-test passed. The fixture change affects
test code only.

## Live checks

Before the update, System Health showed no queued, running, recovering,
attention or safety-stopped work. Recovery validated the proposed commit
`37348dc03fede9faae6651b07f0ee1f9a87eb65d` against the exact running
source build. The upload used the last of four staging slots.

Recovery operation `6878a793` (ID prefix) verified the independently
restored backup at 18:22:41 KST and the retained evidence at 18:25:19.
The existing account passed at 18:25:50. The final restart and readiness
check completed at 18:27:21. All ten timestamps were in order. The
refreshed receipt confirmed the running commit and all verification
results. Two older completed uploads are eligible for archiving. No
installer was archived or deleted.

During the restart the browser reported that it could not confirm
sign-in. That alert briefly remained beside a newer successful receipt
until reload. No sign-in was resubmitted. Track the stale alert in
Recovery separately and reconcile it with the saved operation.

After returning to NCT the active work counters remained zero. The
12 supported evidence encounters, 28 analysis requests, 28 saved
results and four version groups matched the baseline. All 22 visible
Evidence Library rows and link destinations matched exactly. Chrome
confirmed the download of an existing analysis-ready XML file.

## Operator checks at 1920 × 903

- Special Device Roles put 20 possible matches across ten scoped
  addresses first. One address showed multiple candidates with Nmap
  and Arkime references. There were zero saved declarations, so the
  live pass could not verify an MP ID marker or a declared-role mismatch.
- Analyze → Current Network offered both Host Inventory and Passive
  Inventory. Range showed 22 addresses, six saved windows, four sensor
  labels and 313 session records. Changing to WAN Transit showed two
  addresses in one window and cleared the prior host details.
- The first Range address had two peers inside saved ranges and one
  outside. Explore peer reversed the direction of review. Back restored
  the same address list and record time. The six saved windows offered
  distinct Hunt destinations. The first Hunt and Traffic Patterns
  links both filtered the same window by IP in either direction.
- Network Map showed three network devices, ten subnet groups and
  20 observed hosts. Expanding the subnet and opening the same host's
  full details → Expand communications returned exactly the outside
  peer and receipt shown in Analyze. The subnet was collapsed again.
- Enter edit mode → + Device exposed the scope, device confidence,
  address, vendor, analyst, source and notes. Range offered eight
  independent subnet choices with Unlinked, Theorized and Confirmed.
  The form was closed without applying a card or saving a layout.
  Creation, undo and persistence were exercised in the earlier offline
  tests. No live scan, import, role edit or evidence retirement was made.

## Follow-up

Clearing the IP expression in the first retained window returned
396 service keys. The first 15 pages showed zero eligible rows. The
last page (376–396) showed the only observed row. Page the eligible
rows without losing transport, scope, evidence links or bounded reads.
The scope selector also used the plural “1 windows” for WAN Transit.

These checks cover an administrator on the isolated Range. Independent
operator acceptance, a new saved declaration, a saved manual device,
partial configuration imports, fresh installs and mission acceptance
remain outside this deployment check.

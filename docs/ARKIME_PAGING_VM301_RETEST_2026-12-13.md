# Arkime destination service paging · VM 301 · 13 December 2026

## Package verification

The application update targets the isolated test VM running
`0.16.0-local-r9-communications-37348dc`. The proposed application is
`0.16.0-local-r9-paging-89781e0`. Recovery stays on the Phase 3 release.
This change needs no schema migration or evidence backfill.

| Item | SHA-256 |
| --- | --- |
| Update package | `1120fd1269b89c3802c87112f5e5c1f36b5cae19442225e7e6b3efaed782d68b` |
| Embedded image | `cef6a27a0b360d2a8ba5a81e5cee6c525f8459448ea192afb39eaf25e3df0d34` |
| Image configuration | `2bc101b439c0c41d7920ecb19af05e5b2de869f5d547a7404f7ea4e0faeeafd1` |

The 482 application, script and test files matched the final regression
archive after line-ending normalization. Independent review matched all
153 application files in the image to commit
`89781e0d07a94e17111d5feb8e26a39e2914b1bd`. The previous full Linux
run passed 3,085 tests. Separate Node runs covered 24 skips. The sealed
historical R4 release was unavailable.

The disposable Docker rehearsal used a controlled helper process in
place of systemd. It checked TLS, the existing account, retained XML,
the read-only Arkime connector mount and ten ordered step times. It
restored the previous build and kept a later fixture file separately.

## Live baseline

Chrome at 1920 × 959 showed 22 Range addresses across six windows
and 313 session records. From Passive Inventory, open the address
with six windows, choose the first Traffic Patterns link and clear
the IP expression. The retained query ran from 23:48:17 to 23:48:33
UTC on 25 November 2026. This is the same window as the
[original report](COMMUNICATIONS_VM301_RETEST_2026-12-13.md#follow-up).

On `37348dc`, pages 1 through 15 were empty. Page 16 showed one
observed row among keys 376–396. Its displayed values were one
session, 11.005 seconds, 19 packets and 5,338 bytes.

The live work counters were zero. All four upload slots were in use.
Recovery archived two older completed installers, freeing two slots.
The current receipt still showed the same verified backup path.
No installer was deleted.

## Live application update

Recovery validated the exact source and target. The independently
restored cold backup matched the retained evidence at 19:12:33 KST.
Operation `564dbcee` (ID prefix) confirmed retained evidence at
19:14:27, account access at 19:14:46 and restart readiness at
19:15:59. NCT returned to Network Scope. Reopening Recovery showed
all ten completion times in order, the correct running commit and
three of four upload slots in use.

## Live results

- All 22 Evidence Library rows and their link destinations matched
  the baseline. A retained analysis-ready XML download succeeded.
  System Health still showed 12 supported evidence encounters,
  28 analysis requests, 28 results and four version groups. All
  five work counters remained zero.
- The same host had all six original Traffic Patterns links. With
  the expression cleared in the original window, the table displayed
  “Destination services 1–1 of 1” immediately. The visible row matched
  the old page 16 exactly. Neither Previous nor Next appeared.
  Refresh port utilization reproduced the same row and count.
- Exact packet times still showed 23:48:19.060 through 23:48:30.065 UTC.
  The separate Nmap details reported no resolved service report.
  The passive row retained its traffic label.
- In saved-window order, the six Range windows displayed 1, 1, 1, 5,
  4 and 4 eligible rows. The single WAN Transit window displayed one
  row under its own scope. None showed empty pages or extra navigation.
  No saved window needed a second page. The earlier offline Chromium
  test exercised Next, Previous back to page one and Refresh with 26
  rows in four layouts. Live multi-page navigation remains untested.

## Follow-up and limits

On both builds, clicking Clear expression during initial loading
sometimes left the IP expression active. Repeating it once the page
settled opened the whole window. Investigate the timing separately.

This was an administrator check of the local test VM with existing
records. No collection, import, scan or retirement was submitted.
The live VM did not exercise rollback. Independent operator and
mission acceptance remain separate.

# Recovery and Special Device Roles on VM 301 · 14 December 2026

## Installed result

The isolated Proxmox test VM completed operation `3a815f4a` at
20:33:07 KST. It runs application `b646b70`, Recovery helper `75a7da7`
and the existing Phase 3 console image `b2aa68f`. The source application
was `0c8e25a`. This check covers a retained-data update on this VM.
Main, exercise installations and general release qualification are separate.

| Verified component | SHA-256 |
| --- | --- |
| Installed helper | `7b774d0105ad0dc47a509afb98f04ae263234fcd41b4c1dee5aaad0ef63954a8` |
| Helper kit manifest | `96faff26b6d15976684011b076f3a50cda4b618b170a42c389a2da05c82c2ff6` |
| Roles application package | `2922ef605756abe223c14540a37059b6ede21d1f3e27c2c430b44e5f598d93a2` |

The initial operation `5e113d21` hit a combined time or output error
during retained evidence verification. It restored a verified backup
and the existing account. The original message cannot identify which
limit fired. The old helper rejected a simulated 240-second inventory.
The new helper allowed it, rejected an overrun and still enforced the
combined 64 MiB output limit. The allowance applies separately to
each immutable snapshot. File, registry and record-count comparisons
still fail on evidence loss.

## Checks and timing

- Linux passed 3,099 tests with 25 skipped. The Node-dependent checks
  ran separately through 26 scripts and a benchmark self-test. The
  sealed bridge test requires its own release fixture. Four offline
  Chromium journeys passed. Docker/TLS rehearsal covered interruption
  during helper replacement, retained receipts and connector settings,
  the exact roles update, recovery and preservation of later evidence.
  A controlled helper process stood in for systemd in rehearsal.
- Proxmox verified the media checksum. The host preview matched the
  installed stack. The protected helper transaction preserved NCT's
  start time and the previous operation receipt fingerprint. The
  read-only disc was unmounted and ejected. The separate application
  upload matched all 153 application files at the target commit.
- Recovery archived one older completed installer. All ten checklist
  timestamps were in order. Apply began at 20:21:46 KST. The independently
  restored cold backup matched at 20:28:53. The installed build passed
  evidence verification at 20:31:20. Polls bracketed the check at
  approximately 98 seconds, within the old allowance on this run.
- Account verification was recorded at 20:31:40. The client received
  HTTP 503 while waiting for the final restart. The console has a
  90-second request limit on this route. The restart finished 87.5
  seconds after account verification. The specific cause of the 503
  was not established. Reopening Recovery showed
  the same operation complete with account, backup and evidence verified.
  Neither Apply nor the sign-in confirmation was repeated. Check the
  saved receipt before acting on an interrupted response.
- Recovery closed normally. Certificate-pinned health and readiness
  checks passed. The maintenance marker was absent. All five work
  counters were zero. The library digest of identifiers and formats matched across
  the update, with 23 library entries, 12 encounters, 28 analysis requests,
  29 results, five version groups, 99 unique registered artifacts and
  140 observations. The one existing storage issue remained.

## Operator checks in Chrome at 1920 × 959

- Special Device Roles showed 20 possible matches across ten scoped
  addresses and zero saved roles. Four DNS leads had both Nmap and
  Arkime support, one had destination traffic only and all six NTP
  leads had Nmap service evidence only. These are suggestions.
- Review & confirm displayed the address, scope and evidence. Cancel
  left it unconfirmed. Use this role opened the scope picker for NTP
  and started a draft in the selected scope. A custom draft placed the
  optional name above the grid. Enter added a second row after a named
  958/TCP entry. Clear returned to one empty row. No declaration was
  written. Automatic destination matching, source-only rejection and
  persistence were exercised with test data, outside the live board.
- Communications used six saved windows. The two outbound range
  groups and individual internal peers connected to the cards. Four
  incoming paths ended at distinct locations on the selected host
  border. Rendered SVG coordinates matched the card edges within one
  CSS pixel. Internal and External refer to active ranges in this scope.
  External alone does not establish ownership or Internet exposure.
- The existing Map issue reproduced in a temporary tab. A saved board
  reported unsaved changes on load. Four subnet coordinates changed
  on expansion. At 100% zoom nine of 13 cards were clipped. Fit devices
  at 61% brought all cards into view but left those coordinates changed.
  No layout was saved. Investigate automatic placement separately from
  manual positions and locks before introducing personalization presets.

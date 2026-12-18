# Collection boundary and credential assignment on Range VM 301

Recovery operation `63a07f99` installed `0.16.0-local-r9-access-b9f303f`
on 18 December 2026 from `8b142ea`. The installed commit is
`b9f303fb6ca25e5adde6a76cb5d8529fdb3e2f81`. The package SHA-256 is
`77c710d512e8a9cac0370b4e19ccf3931c127f9149524a202b180a7f29b24c36`.

## Live checks

In Chrome, **New Collection → Review collection boundary** opened the
administrator controls in **Credential Vault**. Both Range devices were
blocked for queue planning because the boundary was off. VyOS had one
scoped profile. The pfSense row had none. The vault was locked with no
current entries.

The live preview normalized the VyOS address to a single-host /32 and
showed the profile as eligible under that proposal. The saved boundary,
profile and vault metadata matched before and after preview and again
after the browser checks. The boundary remained off. No credentials
were assigned, no approvals changed and no device was contacted.

## Isolated checks

The installed UI ran through a read-only relay with 157 successful reads,
no page or read errors and no unexpected writes. Both guided tutorials
passed. Browser fixtures exercised boundary edits, account selection,
replacement warnings, stale selections and collection controls. Live
saving, assignment and SSH collection remain untested in this release.

The [operator instructions](DEVICE_VAULT.md) cover scope selection,
Global No-Strike exclusions and explicit selection of a matching profile.
A save requires the reviewed scope, exclusion and boundary revisions to
remain current.

## Release checks

All 176 application files matched the commit. The packaged build passed
162 tests and a disposable update and restore. Recovery verified the
backup, retained evidence and administrator sign-in. All ten completion
times were ordered. NCT finished healthy and idle with maintenance
released.

Seven scope and assignment comparisons matched. The 33 evidence entries,
saved layouts, ownership and physical connection review were unchanged.
Checks passed for passive comparisons, VLAN displays, both map layouts
and offline exports. The final acceptance script and independent review
passed.

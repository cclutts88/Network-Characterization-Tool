# New Collection device table on Range VM 301

Recovery operation `03ecdb35` installed `0.16.0-local-r9-table-8b142ea`
on 18 December 2026 from `12dde4f`. The installed commit is
`8b142eae19c12d7947ddcda181ed773b51b5eaec`. The package SHA-256 is
`31c1bd53dd1c547affeb5d534486d65b3f0ef69ed3f75751afb7c7fdad43218b`.

## What an operator can verify

In **Device Collections → New Collection**, the Range table showed
VyOS and pfSense with their roles and completed pulls. Only VyOS had
an assigned profile. The vault remained locked with no current device
credential. Neither row had a reported neighbor. Both showed **Device
boundary is off**. Selecting the VyOS IP in Chrome opened evidence and
pull history. Opening the manual plan kept Start disabled. Returning
to the queue preserved the expanded row.

The installed UI also ran in an isolated browser with a read-only relay.
It matched the seven table columns and row values to the scoped response.
The 1920-pixel layout had a 16-pixel gap and no panel clipping or overflow.
Search, draft retention, keyboard navigation and both tutorials passed.
A plain-text progress line interrupted the first test run. After correcting
the test relay input, a complete rerun passed with 160 reads, zero read
or page errors and no unexpected writes.

Eligible IP selection, profile application, approval withdrawal during a
pending start, delayed profile save, simulated submission, cancellation
and vault prompts used browser fixtures. No device was contacted. No live
boundary, credential, profile or approval changed. Live credential use
and collection remain untested in this release.

## Release checks

All 176 application files matched the commit. The packaged build passed
158 tests and a disposable update and restore. Recovery needed a second
launch before upload. It applied the package once and verified an
independently restored backup, retained evidence and administrator
sign-in. All ten completion times were ordered. The helper and console
were unchanged.

After restart, NCT was healthy and idle with no maintenance pause.
The 33 evidence entries, three layouts, seven scope and assignment
comparisons, ownership records and physical connection decision matched
the baseline. Checks passed for both map layouts, offline map files,
VLAN displays and passive comparisons across 22 addresses. The final
acceptance script passed.

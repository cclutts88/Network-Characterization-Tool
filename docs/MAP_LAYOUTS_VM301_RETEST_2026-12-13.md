# Map layouts on VM 301 · 13 December 2026

## Package and verification

Recovery accepted an application-only update from
`0.16.0-local-r9-paging-89781e0` to `0.16.0-local-r9-map-0c8e25a`.
The Phase 3 Recovery helper and console remain in place. No migration
or evidence backfill is required.

| Item | SHA-256 |
| --- | --- |
| Update package | `8ebcc70c2d24ede73925980e7b04b30dc32e4fcf2c3f8d98ba590e4ea682aa0d` |
| Embedded image | `4399790d65e96aee13833d1b2e3da6d881ba025adfb19f1fa5960ce3a460b261` |
| Image configuration | `9368d818fadc7fdf45641f6d1a937c85966123ace462dfd9718b11c45f3d7566` |

Independent comparison checked the hashes and all 153 application files
against `0c8e25a9d4155a1e5507358c48110b8e68b22c18`. The disposable
Docker rehearsal exercised TLS, account access, evidence, a read-only
connector mount, all ten ordered checklist times and a backup restore
using a controlled helper process instead of systemd.

## Baseline

At 1920 × 959 in Chrome, Map reported 3 devices, 10 subnet groups,
20 observed hosts and 0 LLDP/CDP links. The prior fresh Spider web
showed 13 node groups with one intersecting pair of rendered group
bounds. One personal or shared layout was available. Its 13 positions
were recorded for comparison without saving any changes.

System Health reported 12 supported evidence encounters, 28 analysis
requests, 28 results, four version groups and five zero work counters.
Before deployment, storage inspection already flagged a missing or
unsafe collection directory and one excluded collection. The update
does not address that warning.

## Live application update in progress

Recovery operation `bfc259da` accepted the exact package digest.
In KST, source validation finished at 21:16:57. The cold backup
finished at 21:19:40 and the independently restored copy matched
at 21:20:49. The running commit matched at 21:21:43. The retained
evidence check passed at 21:23:13. Account verification and final
restart remain pending. Collection and processing stay paused
until Recovery completes.

## Live checks before final restart

- The existing signed-in browser could open Map during the hold.
  At 1920 × 903, fresh Hierarchy displayed the two gateways above
  the firewall and the ten subnets below it. Expanded Spider web
  placed the firewall at the center with branches around it. Both
  layouts showed the same 13 objects with zero intersecting rendered
  node group bounds. Line style switched between right-angle trunks
  and direct. No LLDP/CDP links were available for this check.
- On the existing saved board, temporarily locking one gateway kept
  its exact coordinates through Hierarchy, Spider web and Arrange
  unlocked. After panning by 82 × 30 pixels, dragging the firewall
  moved only the firewall. Panning back changed no world coordinates.
  Undo and Redo restored its two positions. No test edits were saved.
  Discarding the edits and reloading restored all 13 positions from
  the first load on this build and removed the temporary lock.
- All 22 visible Evidence Library rows and the underlying table text
  and link destinations matched. The work counters, evidence totals
  and earlier directory warning matched the baseline. No collection,
  evidence change, storage repair or live backup restore was requested.

## Follow-up before acceptance

1. Expanding the fresh Hierarchy initially left cards outside the
   viewport. Fit devices brought all 13 into view. Retest automatic
   fit on expansion, contraction and differing canvas sizes.
2. Loading the same saved layout showed nine unchanged positions and
   four differently placed subnets versus the previous build. Both
   builds showed unsaved changes immediately after loading. Determine
   whether these four objects have saved coordinates or received
   automatic placement, and retest at identical viewport heights.
   The original layout was never overwritten.
3. Finish the existing-account check and final restart, then repeat
   the read-only Map and evidence checks. These are administrator
   tests on an isolated VM. Mission acceptance remains separate.

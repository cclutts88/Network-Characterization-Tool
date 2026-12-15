# Technical topology and line jumps

## Prepare a diagram

Open **Technical topology** beside **Map presets**. In the expanded
workspace, look in Map controls. The diagram opens one scope at a time.
Check the scope selector first, especially when the analyst board was
showing all scopes. An analyst board using Grid opens the diagram in
Hierarchy. Returning to the board preserves its layout and locks.

- **Hierarchy** places devices above networks and endpoints. **Spider
  web** puts the best-connected device in the center. Placement does
  not establish traffic direction or a physical route.
- **Individual** shows endpoint icons by default. **Subnet boxes** groups
  them against a tinted background with a network heading and count.
  Clear this checkbox to restore individual membership lines. Select a
  subnet to group just its endpoints or use **Group by subnet** for an overview. Use
  the zoom buttons to inspect dense diagrams. Select an inventory icon
  to return to its Map details.
- **Basic** uses generic device labels. **Detailed** includes available
  names, addresses, network ranges, interfaces, VLANs and declared roles.
  **Fields for sharing** lets you choose fields. Changing scopes or
  reopening the diagram restores Basic. A field may contain other
  sensitive text, so review the complete diagram before distribution.
- **Download SVG**, **Download PNG** and **Print / PDF** use the full
  diagram. They exclude analyst controls, private reports, annotations
  and source links. Search and highlighting do not limit a diagram.
  Objects hidden from the board or parked off it are excluded. The
  analyst board's own exports retain their existing content.

## Read the lines

Colors and dash patterns distinguish reported connections, logical or
inferred links, subnet membership and manual links. Manually drawn links
keep their individual confidence. Hosts in Unmapped hosts have no implied
subnet link. Device symbols use available descriptions and roles.
Unknown types keep a question mark. Interface labels may be omitted when
space is tight. Use the analyst board to review original evidence.

**Line jumps** start enabled for Technical topology. For the analyst
board use **Map presets → Shared lines and appearance → Line jumps at
crossings**. The option starts off for existing presets and boards.
Links reach the icons, with labels drawn above the routes. Layout
routing considers crossings, overlaps and existing devices. Routes can
still coincide in dense diagrams. Bridges are drawn where crossing paths
have enough clearance. Tight
bends, shallow crossings and coincident paths may have no arc.
An intersection alone is never evidence of a junction.

## Development checks

The dialog reuses the staged Map, scoped host groups, interface index,
device classification and existing selection and download actions.
It makes no new collection or evidence requests. The diagram is
temporary. The analyst line-jump setting follows existing history and
private preset storage.

Review found an underpass gap drawn on the wrong side for reversed
lines, an empty-scope label error and manual text that could appear in
restricted views. Corrected tests check both endpoint orders, diagonal
crossings, missing scope options and the contents of Basic and IP-only
SVGs. Browser tests cover the two layouts, label controls, individual
and grouped endpoints, switching scopes, SVG and PNG output, hidden
and parked objects, line jumps and Undo. A second offline case placed
39 objects including 30 endpoints without overlapping icons in either
layout. It checked the isolated print document before the system print
dialog and opened an individual endpoint in Map details.

Conflicting interface and VLAN reports were suppressed, and an interface
belonging to another device was rejected. The test retained agreed labels.
On the 30-endpoint example subnet panels removed 30 host membership lines
and reduced Spider web line jumps from 13 to 3. A Hierarchy example
identified two overlapping paths. Reserving straight links first and
placing the two traversing links on separate lanes kept their labels
associated with the intended reports.

The final development suite passed 3,100 tests with 25 skips and four
warnings. The skips covered 24 Node-dependent checks and one unavailable
sealed release fixture. All 26 standalone Node scripts and the benchmark
self-test passed separately. Four offline Chrome configurations passed
across 1024, 1440 and 1920 pixel widths, two themes and both Guide states.
An earlier concurrent run exceeded the history timing limit once. The
test passed alone at 4.10 seconds and again in the final suite.

## Isolated VM 301 verification · December 15, 2026

The application-only update used foundation commit
`9fe80015aecb23fea3841e5490f5a0a9190ec612` over `e505601`. All 158 app
files matched the tested sources. The rehearsed package was
`0.16.0-local-r9-technical-9fe8001`, SHA-256
`3f554213c71104aea59c8fb9982e135c80a5f27cbb721c0f9d02c9109104a094`.
After a local rehearsal, the pinned VM received one upload and one
application. Operation `9be36298` completed all ten steps in order,
including backup verification, evidence and account checks. The restart
step was recorded at 12:58:36 KST. Health and readiness passed. Recovery
closed and processing resumed.

In Chrome at 1920 × 959, each saved analyst board opened with 13 cards
and 13 links. One board included a lock. In the main test scope, the
diagram showed three network devices, eight groups and 20 endpoint
icons. Five groups contained endpoints. All 20 fit inside the correct
panels in both layouts on both boards with no overlapping icons. The
classifier left all 20 endpoint types unknown. Two groups without
network links remained unconnected.

| Technical topology settings | Visible line jumps |
| --- | ---: |
| Spider web with membership lines | 13 |
| Spider web with subnet boxes | 5 |
| Hierarchy with subnet boxes | 2 |
| Spider web with jumps disabled | 0 |

These counts describe this diagram. A jump marks a drawable crossing.
Some routes still run close together or share short segments.

- Selecting a seven-host header left 13 endpoints visible. Grouping all
  subnets reduced the diagram from 31 objects to 11. Restoring individual
  endpoints brought back 31. Selecting an endpoint opened Map details.
- Detailed showed addresses. Disabling IPs and networks removed them.
  Both other scopes showed one object each. Basic returned on scope change.
- The analyst jump control and Undo preserved card positions, locks and
  paths. Neither saved geometry gave a qualifying analyst jump. Offline
  tests exercised analyst crossings. Chrome reported no console errors.
- Downloads and print preparation were checked with synthetic data only.
  No live diagram was exported. Physical printing and saved PDF output
  were outside this check.

Before installation, after restart and after the browser checks, saved
layout hashes and the digest of evidence identifiers, scope references
and formats matched. Counts stayed at 23 library items, 12 encounters,
28 jobs, 29 results and five version groups. All five work counters
were zero. No pause or saved preference change remained. This verifies
the isolated foundation build only. Mission acceptance remains open.

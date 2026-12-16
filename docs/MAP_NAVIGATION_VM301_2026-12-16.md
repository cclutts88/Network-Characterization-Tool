# Technical Map navigation on Range VM 301

On December 16, 2026, the first installation exposed a browser scrolling
problem. A second application update corrected it. Recovery verified both
backups, the retained evidence and administrator sign-in. Each installation
completed all ten steps and released the processing pause.

| Operation | Previous build | Installed build | Package SHA-256 |
| --- | --- | --- | --- |
| `03860dd6` | `c99dde5` | `3ed2c42` | `e99e2dd0a71114b2a9aebc44de6ba365697d9a3c24067d9e2886a6885af8bc3b` |
| `89edaafe` | `3ed2c42` | `cc062df` | `1c5576c3199365952e0e7b1d3048b1486e71b8efd37af4640e1f09f83ed91bbe` |

All 160 application files in each package matched its commit. Both builds
passed isolated update and restore rehearsals. The helper and Recovery
console stayed unchanged. No scans or collections were started or cancelled.

## Live Chrome checks

The 1920 × 959 viewport showed three network devices, nine groups and
18 endpoints in Technical. On the first build, Chrome scrolled the canvas
when a focused subnet grew, moving the heading even though zoom stayed
constant. The correction uses the Map's pan and zoom controls for movement.

| Layout | Zoom | Original vertical shift | Heading before and after the corrected expansion |
| --- | --- | --- | --- |
| Hierarchy | 119% | 68 px | (321.8, 801.6) → (321.8, 802.2) |
| Spider web | 114% | About 205 px | (1403.7, 754.3) → (1403.7, 754.9) |

- Both corrected expansions kept native scroll offsets at zero and zoom
  unchanged. The header center shifted less than one pixel. Clicking
  Overview recentered each view. Back restored the expanded view and
  then the grouped view with matching camera coordinates.
- The default opened with individual endpoints. Start grouped folded all
  five expandable groups on reopen. Returning from Standard with an
  endpoint selected kept its details and opened just its subnet. Turning
  off Start grouped restored Individual. The test left both options off.
- Tab moved an offscreen subnet to the center of the drawing. Enter
  expanded it within one pixel of that position. Chrome reported no
  console errors during the final test.
- Changing VLAN Focus cleared the previous view history. This board
  lacked attributable VLAN or trunk evidence. VLAN-specific paths and
  export isolation were checked with synthetic fixtures only.

## Preservation and scale

The pre-installation and post-browser snapshots matched across both
updates. They covered the evidence identifiers, 33 evidence items, 22
ingestion records, 46 jobs, 46 results, five version groups, three
saved layouts and Map preferences. All five workload counters were zero.

The final build passed 77 focused Python tests, two runtime checks and
four isolated browser configurations. Separate offline tests of the
packaged image used 50 network devices, 25 subnets and 250 endpoints at
1920 and 1440 pixels wide. Both layouts retained heading position and
manual zoom. Switching layouts and reopening used one topology request
per run. Full fit showed all 325 objects with median labels near 2 px.
Use grouping and zoom to read dense diagrams. The scale test used no
live VM data and does not establish production capacity.

# Map deployment on Range VM 301

The application moved from `caa5174` to `be3f995`. This is the
Map update after the [reliability installation](WORK_RECOVERY_2026-12-15.md).
It excludes the later Hunt and Reach work in `c99dde5`.

## Checks before installation

The update package SHA-256 was
`f666f7fbcef25ecaf45b3507184a5e40f6abdfda566bc3ae8fbcb635e8525ef9`.
The package metadata, image, configuration and 160 application files
matched the reviewed build. A disposable installation with the same
Recovery code passed the application update, sign-in, evidence check,
layout edit and backup restore. The local Docker image uses the export
identifier in the release manifest. VM 301 uses the archive identifier.

Recovery verified the prior receipt and a second idle baseline. The
updater archived one eligible previous upload. No queued work was
cancelled. The Map package did not change the Recovery helper or console.

## VM 301 results

Operation `15400372` completed on December 15 at 22:54:35 KST.
Sign-in verification briefly returned HTTP 503 during restart. The
updater read the persisted receipt without replaying sign-in or Apply.
The backup, evidence and account checks passed. All ten checklist
timestamps were in order. Recovery closed and health and readiness
passed. The observed workload was idle with no maintenance pause.

The same three layouts, preferences, 33 evidence entries, 22 ingestion
records, 46 jobs, 46 results and five version groups matched before and
after both updates. The evidence comparison covered identifiers,
scope and source associations, formats and status. Recovery separately
verified the retained data against the backup.

## Map checks

Authenticated read-only requests retrieved the installed UI assets and
the retained Map and layout responses. The Map page and session script
matched the tested assets. A network-isolated Chromium test replayed
the responses in memory at 1920 × 1080. It blocked writes and used a
local test identity. It reported no page errors or attempted writes.
No layout was saved. The VM baseline still matched afterward.

- Standard and Technical showed matching readable labels for three
  scopes. Both Technical layouts displayed the six saved network names
  present on the corresponding subnet records in Detailed mode. Basic
  opened first.
- Turning logical links off removed the inferred paths without moving
  icons. Turning them on restored the path count. Returning to Standard
  preserved positions. The starting board contained no locked nodes.
  Lock behavior was tested on synthetic layouts.
- Hierarchy and Spider web centered the Standard drawing within a
  tenth of a pixel on both axes. With the details pane open, the
  legend cleared it by 15 pixels. The selected VyOS router carried
  into Spider web and **Show in Standard** returned to the board.
- The firewall-to-gateway pair retained ARP and next-hop relationships
  with one white interface address. A separate directly connected
  link displayed the same interface address once. Neither pair had
  a duplicate. The orange captions did not repeat the address.

## Large drawing check

A separate, synthetic Chromium exercise used 50 network devices, 25
subnets and 250 endpoints. At 1920 × 903, Standard initially grouped
the endpoints. Technical opened with individual endpoints. Both
Technical layouts fit 325 objects with median label heights near two
pixels. Grouping reduced this to 75 objects. Expanding one subnet
left 24 folded and showed its ten members. In Spider web this returned
a manual 39% zoom to 25% and shifted the group about 300 pixels.
The overview preserves connections but can lose the analyst's place.
This fixture measures display behavior, not production capacity.

The ordinary install validates successful recovery and data preservation.
No live scans, collection jobs or forced interruption tests were run.

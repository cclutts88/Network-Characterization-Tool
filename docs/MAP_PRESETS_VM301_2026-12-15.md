# Map presets and workspace history on VM 301

## What changed

An analyst can preview a preset, apply it to the current board, or save it
for reuse. Saving a preset leaves the board alone. A default board still
takes priority at startup. Authenticated preferences reuse the analyst view
store and version checks. The display allowlist excludes evidence, scope,
positions, annotations, devices and locks. With authentication off, preferences
stay in the browser. Viewers can use temporary changes.

Line drawing and previews use the same relationship rules. A connection
override wins over board settings. A saved board keeps its own choices.
Line shape does not establish direction, adjacency or a physical path.

## Live reproduction on December 14

Recovery operation 12bdfb66 installed dd3a6a4. On the locked Spider web
copy, a Grid draft with a Direct next-hop rule produced three membership,
two ARP and two next-hop lines in Direct and six configured subnet lines
in Right-angle. A Curved override on one next hop displayed its reason.
Clearing the override restored Direct. Undo recovered the saved positions
and lock. Briefing drew all 13 lines as curves in expanded Map.

After returning to compact Map, Undo kept the expanded zoom and clipped
one card. Fit devices restored the view. A synthetic reproduction also
failed before the fix. The original partial board and the locked copy
remained unchanged. Recovery recorded the successful account check despite
a transient HTTP 503. The verification request was sent once.

## Corrected build

Commit ffcda40 reuses automatic fit on the current canvas after a history
change. A deliberate zoom level stays under the analyst's control. No
additional evidence processing, storage schema or restore workflow was
introduced.

- The offline Linux suite passed 3,100 tests with four warnings. Of the
  25 skips, 24 required Node and one required a separate sealed release.
  All 26 Node runtime scripts and the browser benchmark self-test passed
  separately. The sealed bridge test remains outside this application check.
- Browser journeys exercised compact and expanded workspaces at 1024,
  1440 and 1920 pixels with Graphite and Amber, Guide on and off. They
  covered Undo, Redo and Discard. Upgrade and recovery runs passed 145
  and 11 checks respectively.
- The application package was restricted to dd3a6a4 as its source.
  All 155 application files matched the committed build. Docker rehearsal
  verified the unchanged helper and console, TLS, sign-in, evidence,
  ten ordered checklist times, backup and restore using disposable data.

Package SHA-256
`49de9011e674498b3e876ec31b39e808fac34218fa627ec4cbf062e717b7474e`

## Live retest on December 15

Operation dd8cdea6 completed at 08:05:20 KST with all ten checklist times
in order. Backup, evidence and administrator verification succeeded.
Recovery closed and readiness passed.

Chrome ran at its natural 1920 × 959 viewport. No layouts or preferences
were saved. Measurements below were taken after the workspace settled.

| Action | Layout | Zoom | Clipped cards | Moved cards | Changed locks |
| --- | --- | --- | --- | --- | --- |
| Load locked copy | Spider web | 64% | 0 | 0 | 0 |
| Apply Briefing in expanded view | Hierarchy | 69% | 0 | 0 | 0 |
| Exit expanded view and enter edit mode | Hierarchy | 64% | 0 | 0 | 0 |
| Undo | Spider web | 64% | 0 | 0 | 0 |
| Redo | Hierarchy | 64% | 0 | 0 | 0 |
| Zoom in, then Undo | Spider web | 74% | 1 | 0 | 0 |
| Fit devices | Spider web | 64% | 0 | 0 | 0 |
| Apply Traffic investigation and Undo on partial board | Spider web | 47% | 0 | 0 | 0 |

The compact transition briefly showed one clipped card during resizing.
It settled without input. Automatic Undo restored 13 right-angle lines
and Redo restored 13 curves. The copy kept its one lock. Deliberate zoom
retained the requested magnification even with a card outside the viewport.
Both boards finished clean.

The saved layout digest, evidence identifiers and format associations
matched before installation, after restart and after Chrome. Counts stayed
at 23 library items, 12 encounters, 28 analysis jobs, 29 results and five
version groups. All five work counters were zero, no maintenance pause
remained, and the administrator still had no personal presets or defaults
overriding Hierarchy.

This is an isolated administrator check. Saving presets, concurrent edits,
multiple accounts and destructive recovery tests used synthetic fixtures.
It does not establish mission acceptance or clearance to promote to main.

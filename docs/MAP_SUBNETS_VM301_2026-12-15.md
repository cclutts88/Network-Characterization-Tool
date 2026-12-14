# Subnet expansion on the Map

Open **Map presets → Subnet expansion, grid and labels**. Choose an option,
then **Apply to map** to try it without saving. Save a personal preset
to reuse the setting on other maps. A saved board still opens with its own
setting. Older boards default to Fit and scroll.

- **Fit and scroll** keeps the subnet in place. The list grows into free
  space and shortens when another card is in the way. When there is no
  room below the controls, one host at a time replaces the subtitle.
- **Nudge** tries to show the whole box within 152 map units of its
  anchor, half a standard subnet card's width. A locked or crowded box
  stays put and scrolls. Collapse restores the original anchor.
  Deliberately dragging a card still changes its position.

At 70% zoom or higher, use the wheel over a shortened list, the up and down
buttons, arrow keys, Page Up, Page Down, Home or End. Zoom over the rest
of the board. Select a grouped subnet and open its full Details for the
host list. Individual endpoint cards use their existing layout behavior.

## What was checked

The six-host regression placed a subnet at (140, 220) and a locked device at
(140, 402). The previous 236-unit box overlapped the device by 54 units.
Fit showed four rows with a gap above the device. Nudge shifted only the
subnet up 64 units to show all six. Scrolling reached the final host without
changing zoom. Locking the shifted box retained the original anchor.

Browser fixtures covered both palettes, Guide on and off, widths of 1024,
1440 and 1920 pixels, the Summary zoom cue, two expanded groups, a joined
gateway, a manual card, keyboard navigation, Undo, Redo, collapse, reload
and private preset storage. A separate Details check opened all six hosts.
The Linux suite passed 3,100 tests with 25 skips and four warnings.
Twenty-four skips required Node, covered separately by 26 runtime scripts
and the benchmark self-test. The sealed bridge requires a separate fixture.

The Map reuses scoped grouping and sort order. It fits the visible cards
after placement and before drawing edges and the minimap. Scroll state
is temporary. A preset stores only the display choice. No evidence changes,
new API, migration or extra collection are involved.

## VM 301

Application build 72b1de8 was packaged for ffcda40 only. All 156
application files matched the committed build.

Package SHA-256
`d6a7564835b6b24c45d091462f5404fc8c5e738a022061361f7838d543d112b5`

Disposable rehearsal passed update, account, evidence and backup restore
checks with the same host helper and console. Operation 9e9306ac finished
on December 15 at 08:45:05 KST. The ten recorded times were in order.
The backup, evidence and administrator checks passed. Recovery closed
and maintenance was released.

Chrome used its natural 1920 × 959 viewport on the isolated administrator
account. The following measurements came from the rendered Map.

- The locked Spider web copy opened at 64%. At 74%, expanding the
  seven-host subnet showed rows 1–5. Next hosts showed rows 3–7
  without changing zoom. At 64% the Summary cue offered zoom guidance.
- Switching to Nudge moved only the expanded subnet, from y = 879 to
  about 828.63. It showed all seven hosts at 74% and left ten units of
  clearance. The other twelve cards and the lock stayed in place.
  Collapse restored the original anchor. Undo first restored the nudge
  and then the fitted list.
- All five subnets opened together in Fit and scroll with zero card
  intersections and zero coordinate or lock changes. Undo returned the
  board to its original clean state. The expanded Briefing test still
  returned from 69% to 64% in compact view with all 13 cards visible.
- The other board opened with two groups expanded. Fit used 50% on
  this build, compared with 47% on the earlier build. All 13 cards fit
  without overlap. Reset zoom showed seven hosts in one group
  and one in the other. The board stayed clean.

The combined layout checksum, the evidence identifier and format
checksum, all five counts and idle work counters matched the earlier
history build before installation, after restart and after Chrome.
The administrator's Map preferences were unchanged. Only synthetic fixtures
were used for personal saves and for intentionally crowded joined
gateways. This verifies the isolated Range workflow only.

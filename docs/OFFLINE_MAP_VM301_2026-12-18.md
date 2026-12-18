# Offline Technical Map and scope names on Range VM 301

Verified 18 December 2026. Recovery operation `66e54e2d` installed
`0.16.0-local-r9-offline-6b853c5` from `85f1709`. This includes the
Connection review scope change in `41de9a2`. The application commit is
`6b853c520ffd209ee083dac75ecc6a64f23e834c`. The package SHA-256 is
`59be93904745950b3293d0d6341b87f5a191dce061944eddb768dc0536b9779c`.

## Sending a snapshot

1. Open Technical Map for a named scope. Choose Hierarchy or Spider web.
   Set endpoint grouping, logical links and Fields for sharing. Enable
   VLAN IDs and trunks to offer filters where supported by link evidence.
2. Select **Offline HTML**. The preview shows the file that will be
   downloaded. Check labels, including any free text, and follow links.
   A selected VLAN omits dimmed context outside the focus. The snapshot
   includes the shared diagram beyond the current camera position.
3. Use **Back to map** to change what is included. Preview filters and
   recipient filters affect only the display. Recipients can reset them.
4. Choose **Download HTML** and open the file in a browser with JavaScript
   enabled. The file preserves the chosen layout. Each layout needs its own
   export. It does not update when evidence changes on the server.

## Installed results

A separate offline Chromium context opened both files from disk. Each
download matched its preview exactly. Shared node labels matched the
installed diagram in order. Neither file made a network request.

| Saved Range drawing | Objects | Links | Labels | File bytes |
| --- | ---: | ---: | ---: | ---: |
| Hierarchy, Basic | 30 | 12 | 39 | 34,092 |
| Spider web, Detailed | 30 | 12 | 65 | 41,290 |

- Search, pan, zoom, fit, link visibility, reset, device details and
  navigation between connected objects worked offline. Basic omitted
  the checked identifying labels and addresses. Neither file contained
  the checked internal identifiers, API paths or review metadata.
- Standard and Technical Connection review both showed Range beside
  the transit subnet. Both previews reached Save confirmation. No decision
  was saved. History remained empty and the connection remained inferred.
- Neither saved drawing had filterable VLAN links. Three supplementary
  downloads used the installed Map page with temporary browser data for
  VLANs 10, 20 and 30. They verified connection counts, line and legend
  styles, reset, exclusion of unmatched records and omission of unrelated
  VLAN labels even with Dim others enabled. These are fixture checks.
- The first browser runs reported a service worker exception. A plain
  sandboxed frame reproduced it with Playwright's service worker blocking
  script alone. Removing that test setting left the application and
  sandbox intact. The isolated rerun passed with zero page or read errors.
- The package matched all 171 application files. A disposable upgrade and
  restoration passed before installation. Recovery verified its backup,
  retained evidence and administrator sign-in. All ten completion times
  were in order. Seven history and assignment comparisons matched. Three
  saved layouts, ownership, passive counts and the saved role matched
  the baseline. NCT was idle with the maintenance pause cleared.

This is Range verification using Chromium. Review any intended partner
release separately, including the receiving environment's HTML policy.

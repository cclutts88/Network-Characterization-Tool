# Map role labels and legend on Range VM 301

Verified 17 December 2026. This is a Range check using the NCT application
update path. The installed build is `0.16.0-local-r9-roles-c917b31`,
commit `c917b31912c92e51ce7a87427743a9e52ab162fc`, replacing `bdf94f9`.
The package SHA-256 is
`cac52f429b26863c5615c30d76b09548b5fbed7d8b836e290cf5c38db828a551`.

## Saved Range data

The preflight found one saved directory controller declaration and one
inferred transit relationship. The same records matched before installation,
during browser validation and at the final readback.

- In Standard Map, the collapsed Servers subnet, expanded host row and
  individual host all showed **DC**. The badge cleared the name in each
  view. Its tooltip and accessible label retained the full role name.
  Selecting the individual host showed the declaration and a link to
  Mission Environment. The legend showed DC.
- The inferred transit key showed an orange dashed line matching the
  rendered link. The two configured interfaces share a subnet. The saved
  reports do not establish a direct cable. The four-report connection
  explained the possibility of an intervening switch or virtual bridge
  in Standard and in both Technical layouts. The WAN connection retained
  its two reports. Both groups retained their source links.
- Isolated Chromium at 1920 x 903 used a read-only relay to the installed
  application. The main browser pass had 70 successful reads, no read
  errors, no attempted writes and no page errors. Browser-only layout
  variations exercised grouped and individual IP shortcuts. All three
  saved layouts and Map preferences were unchanged.

## Supplementary examples

To cover roles absent from the saved map, a separate browser session
ran the installed rendering functions with temporary examples. It checked
DC, DNS, NTP and DHCP individually, three simultaneous labels, and the
additional count for four distinct roles with one repeated. The full names
remained available. A confirmed neighbor example produced the solid blue
LLDP/CDP legend key without an inferred transit key. The first test
expectation misencoded a separator. The rerun used its Unicode escape.
These examples made no changes to the saved topology or declarations.

## Update and preservation

The package matched 168 application files. A disposable update and
restore rehearsal passed. Recovery operation `7bfb2dd1` completed with ten
ordered timestamps. The sign-in request returned HTTP 503. The operation
receipt verified sign-in, backup and evidence without a repeated install
or sign-in submission. Recovery closed, readiness passed and no maintenance
pause or active workload remained.

Seven history checks and five report checks matched. Ownership, 33 library
items, 22 ingestion items, 46 analysis jobs, 47 results and six version
groups were preserved. Passive inventory retained 22 addresses across six
windows and 52 scan-only entries on 18 hosts. No collection was started.

# Evidence Library file formats · VM 301 · 13 December 2026

## Release and recovery

- The application and Recovery console come from `120b117`. The GUI
  archive has SHA-256
  `81ceab0cff15f8074b7b11ebc670a40ba9634a945fabded248c290070c320981`.
  Only the host helper comes from `f15a15d`. Its SHA-256 is
  `f4470806954449a7cf83f1f29d1963802c9bb9a00c59655e5f8b2ce7d3b749f7`.
  Phase 3 (`16a92cf`) is separate local work.
- The initial helper and console upgrade left the `c3562af` application
  and receipt unchanged. Two GUI attempts stopped during independent
  backup comparison. Both resumed the original without swapping data.
  Recovery verified the original account and evidence. The second
  recovered operation was `0f739146cfc549fda3de0e4b3576ecc8`.
  All displayed rows matched before retry, including both result pages.
- Both backup comparisons timed out around the 60-second mark. Two
  matching snapshot containers were created but never started. They
  had read-only mounts of separate verification directories, no restart
  policy and stopped receipts. Docker logged two broken pipes. The
  reason for the latency was not established. The copies, containers
  and prior release files were left in place.
- The repair increases only the maintenance helper creation timeout to
  180 seconds. It does not replay creation. The repaired kit pins the
  original app, installed console, old helper and exact recovered receipt.
  The GUI archive is unchanged. The isolated TLS rehearsal used a
  controlled helper process in place of systemd. It preserved the
  previous receipt and journal, recovered after an interrupted console
  replacement, installed the release and restored the original app.
  Tested manifest SHA-256
  `7882c7b0b6410813d9a040f41d3a0e10848a8407903f70353a97751c0741561b`.
  Repair ISO SHA-256
  `ac24bdbe5b95c991b66bce40572a22f73c6c6f9a57c53bf9254da1a646542b60`.
- The live helper replacement preserved the recovered receipt and the
  app start time. The new independent comparison took about 104 seconds
  and passed. Operation `5e2fcb388c25a01fe7330ebb510b4fab` completed.
  HTTPS readiness, running image identities, helper hash, application
  package digest, verified backup, retained evidence, existing sign-in,
  and ten ordered saved checklist times passed. The application started
  at 06:25:20 UTC with zero unexpected restarts. Each GUI attempt
  archived one older completed upload. No archived upload was deleted.
- Both temporary discs were unmounted. VM 301's optical drive was
  restored to empty. Both pages of System Health & Storage matched
  the pre-update baseline across 12 intake records, 28 requests, 28
  results and four groups. Unfinished work was clear after restart.

## Operator results

Maximized Chrome at 100% reported 1920 × 903 CSS pixels. The library
retained the same 22 encounter IDs and row contents in the same order
apart from the new file labels. Counts overlap because an encounter
can retain more than one format.

| File format | Encounters | Cross-check |
| --- | ---: | --- |
| PCAP | 11 | 10 scans and one device collection |
| Nmap XML | 9 | Nine scans, zero imported XML records |
| Device configuration | 1 | Same collection that retained a capture |
| Device state | 1 | Separate pfSense state upload |
| JSON | 9 | Seven Arkime Sessions and two hostname records |
| CSV | 0 | Empty result on this installation |
| Other | 1 | Hostname evidence |

- All 37 displayed scan file destinations matched Scan History. Nine
  scans each offered an aggregate XML, TCP XML, UDP XML and capture.
  Both blue net scans appeared once under Nmap scan plus PCAP, with
  all eight links intact. The tenth scan finished without Nmap. Only
  its PCAP appeared in Scan History. The previous library's extra XML
  link is gone. The other 19 original non-scan links matched.
- Searching for `.pcap` returned zero even with PCAP selected. Clearing
  the text restored the ten scans under Nmap scan plus PCAP. Literal
  `.json` matched two records. Arkime Sessions plus PCAP returned zero.
  Clear filters restored all 22 rows. The Guide explained the distinction.
  The table used 1,406 of 1,406 pixels with the Guide off and 1,042 of
  1,042 with it on. Returned to Network Scope with the Guide off.
- These are link and metadata checks. Live files were not downloaded.
  The rehearsal checked original XML bytes in isolation. No active scans,
  device collection, imports, retirement or Arkime pulls were initiated
  on VM 301. This verifies the tested Range upgrade and retained-data
  workflow only. Fresh installation, stable demo, mission acceptance,
  Phase 3 live validation and Map remain outside this result.

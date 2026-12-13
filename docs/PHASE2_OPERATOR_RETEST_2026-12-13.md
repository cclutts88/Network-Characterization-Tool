# Phase 2 operator retest · VM 301 · 13 December 2026

**Build `c3562af` passed the retained-data walkthrough on VM 301.** This
covers the two Phase 1 defects and the Phase 2 paths below. The walkthrough
used the existing administrator and saved evidence. It did not start scans,
device collection or Arkime pulls, import data, regenerate reports or open Map.
The Guide was restored to off and NCT returned to Network Scope.

## Operator results in maximized Chrome

The live walkthrough used 1920 × 903 CSS pixels at 100% zoom. Earlier
Recovery checks used 1920 × 902 at 80% zoom in a scaled tab. The completed
receipt and Return controls were checked again at 100%.

| Task | Observed result |
| --- | --- |
| Find a scan | All ten scan labels contain one CIDR each. Nine previously repeated it. Saved names, the manual target and separate encounters remain. Literal search for `blue net 172.22.70.0/24` found both runs. |
| Review a configuration | The older configuration opened alone with “One collection open. No comparison has run.” The picker explained the missing earlier record. Device Overview and Device Configurations blocked the later state-only file from comparison. Open evidence was disabled on Overview. The link isolated the correct encounter and Files and context offered the original state file. |
| Review current hosts | The blue net link returned eight hosts. The search hint and focused Guide explained exact matching. A partial address ending in .1 matched .1 and .10. An equals sign reduced that to one. Browser Back restored the exact value, one row and the source link. |
| Open a saved analysis | Inventory and Scan History both reopened the eight-host prepared result `fc020fb2abbd`. Both explained the saved result and offered links back to inventory and history. Direct Import & Investigate still described XML upload. |
| Follow an observation | Direct Traffic Patterns offered Coverage Windows. Seven windows had Analyze traffic actions. A saved Range window showed the source, observation point and local interval before expressions. The first step directed the operator to destination utilization. A local filter matched zero of 101 rows. The source and whole-window receipt remained through filtering and clearing. |
| Understand a report | Selecting Home Default showed “Review One Exposure Report” and explained that exposure remains unknown when no paths were evaluated. The Guide did not repeat the entire summary. |
| Review roles | Accounts explained Viewer, Analyst, Administrator and account audit history. No account was changed. |

With the Guide open, each measured table's content width matched its
available width. No tested row action extended past its container.

| Region | Width in pixels | Retained rows |
| --- | ---: | ---: |
| Networks, Devices And Visibility | 1,103 | 6 |
| Sessions And API Pulls · profiles | 1,103 | 1 |
| Sessions And API Pulls · runs | 1,103 | 3 |
| Sessions And API Pulls · sessions | 1,103 | 7 |
| Retained Summaries | 1,118 | Empty state |
| Coverage Windows | 1,103 | 7 |

## Evidence type and file format

The 22 active encounters comprise ten Nmap scans, two device records,
seven Arkime Sessions and three hostname records. The Evidence type
selector also offers Imported Nmap XML and Arkime Summary. Device
collection / upload includes configurations and state-only files.

Filename search covers recorded encounter metadata. Searching `.json`
returned two hostname records. Neither `.xml` nor `.pcap` returned a
match, even though the second blue net scan offered its XML in Files and
context and its PCAP in Scan History → Open details. A zero result cannot
establish that an attachment is absent. Consider a separate file-format
filter and a hint about the scope of filename search.

## Installation and preservation

- Recovery accepted the exact `cb133a5` source for schema 16. Console
  replacement preserved the previous operation, app start time and zero
  restart count. Selecting the new archive cleared the prior receipt.
  Upload showed measured progress and validation withheld Apply. Recovery
  reported archiving one older completed upload. The two new times
  survived reload. Go to Apply focused the install control.
- One application install ran. Recovery independently restored a cold
  backup and matched it before replacement. Build, readiness, retained
  evidence and the existing account passed. Go to sign-in focused the
  username. After the final restart, NCT returned to Network Scope.
- Operation `67f26cf9efc142fd613531abd4a29182` completed. HTTPS checks,
  running app and console commits, package digest and all ten persisted
  times matched. The new application showed zero unexpected restarts.
  Reopening Recovery showed ten accessible local times from 13:27:39
  to 13:38:08 KST. The Return shortcut was visible at y=592–635 in a
  903-pixel viewport. Page width was 1,905 of 1,905 pixels. The shortcut
  focused Return and the action worked.
- All displayed rows matched across 12 intake records, both pages of
  28 requests and 28 results, and four rule groups. No waiting, processing,
  recovering, attention or safety-stop items were reported. VM 301's
  temporary media was unmounted and its optical drive restored to empty.

## Limits

The live device history had no valid pair. Compatible comparison and
populated summary rows passed only with synthetic records. Only the
delayed synthetic browser test counted utilization requests. The live
check observed the receipt. Rollback was exercised in isolated Docker
with a controlled helper process. VM 301 stayed on the updated build.
This does not qualify a fresh install, stable demo, or mission release.

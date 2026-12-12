# Can a new analyst explain this network?

**NCT novice walkthrough · 12 December 2026 · VM 301 · bad31dc**

**Verdict.** An analyst can trace a retained scan to its original evidence and compare results without contacting a device. I would use this build for a guided demonstration. I would address the scope, source and comparison problems below before asking a new analyst to brief a network independently. This is a usability judgment. The prior deployment and recovery checks stand.

## The task I tried

I arrived signed in and wanted to answer four questions. Which environment am I looking at? What systems have we actually observed? What changed? Which gaps should I report before recommending protective action?

A useful path through the current interface was **Mission Environment → Networks, Devices And Visibility → Current Network → Host Inventory**. I expanded **Evidence and history**, then used **Open source analysis** on the host row. These are separate navigation choices. The visibility table does not take the analyst directly to Inventory. I could also reach an exact result through **Scan History → expand a group → scroll right → Analyze**.

One selected scan showed eight confirmed hosts. Its Map subnet showed seven endpoints and one scanned device. That distinction helps explain the count. A second subnet had zero observations. Its single source was a saved definition. I could report an evidence gap, but the screen did not support a claim that a device configuration confirmed that subnet. A novice should be able to make both judgments directly from the screen.

**Suggested starting screen.** Show the selected environment, evidence dates, counts by source and areas with no supporting observations. Lead with **Review saved network** and **See coverage gaps**. Keep collection setup available separately with its current authorization safeguards. End the review with a short summary of observations, inferences, missing evidence and next decisions.

## Findings that can change the analyst’s conclusion

Each ID gives the observed path, the risk and a check for a future fix. The numbered figures refer to the local visual appendix `NCT-visual-review-2026-12-12.html` beside the repository. The screenshots contain range labels and are intentionally outside Git.

### A1 · The scope shown in Map details was missing from the filter

In expanded Map, select a populated subnet and read **Network Scope** in details. It said **Range**. Map controls offered All scopes, Home, Unresolved and WAN Transit. I could not isolate the named environment through that menu. A novice might brief objects from multiple environments as one network.

Use the same scope membership and label rules for details, available choices and filtering. If an object is unresolved, explain why. **Pass when** the shown scope is selectable and the object remains visible under it, or details clearly explain the exception. Test two environments with a repeated address. In `app/network_map_ui.py`, compare `refreshMapScopes`, `mapTopologyForScope` and `showDetails`. They use different fields. The exact missing-choice cause still needs a fixture.

### A2 · A saved definition was described as device evidence

Select the zero-observation saved subnet, then open **Evidence (1)**. The only receipt said `saved_network`. The second warning said the subnet was present in device configuration evidence. Mission visibility also showed no device configuration for this network. Figure 01B. In `showDetails`, the warning follows a zero-count test without checking that source type.

Use “Saved network definition only. No retained host or device observations for this subnet.” Cite a device only when the matching receipt is present. **Pass when** saved-only, configuration-only and mixed examples each name the correct source and link to it. Preserve the clear explanation that opening a draft starts no work.

### A3 · Different subnets were preselected as a change comparison

From a saved result, open **Changes Over Time → Scan Comparisons**. Earlier baseline and Later scan were different subnets. Compare scans was enabled. The result warned that targets differed and showed eight addresses confirmed only later and two only earlier. A reader could mistake a difference in coverage for network change. Figure 02.

Prefer a comparable earlier result for the selected later one. If none exists, require a deliberate choice. Show scope, target, date and coverage differences beside the selectors. **Pass when** the analyst sees the mismatch before comparison and the result still preserves the existing caution. Selecting a different baseline correctly invalidated the old result. A same-subnet pair also completed.

### A4 · One word describes different levels of the network

Host Inventory said “5 newest network scopes” while the scope menu offered All scopes and Range. Hunt also described five scopes. The inventory summary counts selected scan groups. The filter lists distinct host scopes. Five groups can belong to one environment. See `app/analysis_ui.py`, `app/main.py` and `app/network_inventory.py`.

Use “5 latest scan groups” and show the represented Network Scopes separately. **Pass when** the analyst can name the environment, selected subnet and contributing results without treating them as equivalent. Use the same vocabulary in Hunt and comparisons.

### A5 · Counts need a visible definition and date

Hostname Evidence Overview showed **2 IP addresses** and **2 operator-approved**. Review Hostnames showed **28** addresses in Range, including unnamed observations. Inventory showed **23** current hosts/devices, **23** Nmap hosts and **1** configuration device. At least one row combined both sources. Map showed **3** devices and **20** hosts. The views have different inclusion rules. Neither the differing totals nor matching arithmetic establishes an identity match or a data error.

Give each total a short definition, scope, evidence window and link to the included rows. Distinguish addresses with names, all observed addresses, current inventory and Map categories. Show that source counts overlap. **Pass when** the analyst can explain why 23 plus 1 does not imply 24 machines, and why reviewing names shows more addresses than the name summary.

### A6 · Fit leaves labels and devices obscured

In the unsaved Spider web layout, expanded Map at 100% left some groups above the viewport. **Fit devices** brought them into view at 79%. A router still overlapped a firewall by about 66 × 26 CSS pixels. Link labels crossed the device text and a subnet label. The upper card sat under the toolbar edge. The right side had unused space. Figure 01A.

Fit correctly describes scaling and panning. Improve initial placement and label collision handling, reserve space for fixed controls, and provide an optional untangle preview for existing layouts. Preserve saved positions until confirmed. **Pass when** names, badges and relationship labels can be read and selected independently after fitting this dataset. Distinguish “0 objects off canvas” from “all objects visible in this viewport.”

## Workflow and layout annotations

| ID | Where I got stuck | Recommended change and repeat check |
|---|---|---|
| B1 | Landing opens Network Scope with a gate notice, repeated scope explanation and Create scope. Dashboards is marked Planned. The useful visibility summary is the fourth Mission link. | Offer a review-first path above setup. A returning analyst should reach existing evidence without considering creating or changing a scope. |
| B2 | Networks, Devices And Visibility explains blind spots well but its rows have no direct investigation action. | Add links to filtered inventory and source receipts. Preserve scope and subnet on entry and return. For empty rows offer a coverage explanation. |
| B3 | Scan History → expand a saved group. The 1,984 px table had 1,127 px available with Guide and 1,491 px without it. Analyze began around x=1,975 on a 1,920 px screen. Horizontal scrolling exposed it while losing the run name. | Pin the run identity and primary review action. Put secondary actions in a labeled menu. Verify both remain available while scrolling with Guide open and closed. |
| B4 | Analyze opened the correct verified saved result under Import & Investigate. The Guide asked for an XML upload. The import heading was above the viewport. Figure 05. | Show “Reviewing a saved scan” with source, completion date, scope and a return link. Switch the Guide to interpreting existing evidence. A novice should never need to upload it again. |
| B5 | In Host Inventory, filter to two rows, open the first source analysis and press Back once. Back left me at Import & Investigate, including on a repeat after waiting for the result to load. | Preserve filter, page, scroll and open row. Test Back and an explicit Return to inventory link from the same saved run. |
| B6 | An address ending in .1 also matched .10. The two results were counted, but exports sit below the results without a nearby match-mode reminder. A zero-result query repeated the empty message. | Label partial matches, offer exact address matching and show the filtered count beside export. Provide one Clear filters action in the empty state. Verify exact, partial and zero results. |
| B7 | Direct entry into Arkime → Traffic Patterns said “Choose one retained window above.” No selector appeared there. Coverage Windows → Analyze traffic worked on a saved window. Figure 03. | Link the empty state to Coverage Windows and return to the chosen source. Show the window and observation point before advanced expression controls. |
| B8 | Direct entry to Scoped Hostname Review told me to open a saved Arkime DNS answer. Review Hostnames opened the broader queue. Name Evidence repeated identical session timestamps many times. | Name each task by its outcome, link to the required evidence, group similar receipts with counts and retain individual drill-down. Escape already returned focus to Evidence. |
| B9 | Device Overview led with a scoped VLAN summary showing 0 collections, then a picker with 2 retained collections. One reviewed collection was unassigned. | Lead with the picker. Label the first count “Collections with confirmed VLAN scope” and explain why an unassigned record is excluded. Keep the selection across routes, policy and history as it worked here. |
| B10 | Device Configurations showed “Device analysis complete” after navigating from a single collection. Compare was disabled. The only other dated option for Earlier baseline was later than the current selection. | Say “One collection open. Choose a compatible earlier baseline.” Identify unavailable choices and why. Never imply that a comparison already ran. |
| B11 | In the same full-screen session with Guide, Special Device Roles needed 1,540 px in 1,103 px, Hunt 1,440 in 1,161 and Review Hostnames 1,280 in 1,153. Traffic Patterns also exposed a 1,500 px region in 1,103 px. | Keep each row’s identity and review action visible. Offer a visible horizontal scroll cue and check header alignment at both ends. These measurements establish overflow, not a detached-header defect. |
| B12 | The right-edge Guide tab occupied the center hit point of Map shared notes in ordinary and expanded Map. In expanded mode the personal notes trigger also failed a center hit test. | Separate visible tabs or hide unavailable actions and explain where they live. Verify mouse and keyboard access in each mode, including returning from a drawer. This was a hit test, not a failed note save. |
| B13 | Policy, NAT And Objects produced a long technical view. Same-subnet comparison opened several address details, with later sections more than five screens down. LFA is abbreviated until opened and its subnet filter lives in Inventory. | Lead with a short interpretation, visible active filters and jump links. Collapse unchanged details by default. Expand Least Frequency Analysis in navigation and link to the filter. Verify a return to the same context. |

## Guide, support and handoff annotations

| ID | Observation | Recommendation and check |
|---|---|---|
| C1 | Guided Setup & Tutorials placed focus on Close with a scroll offset of 1,558 px in a 758 px window over 2,316 px of content. The first tutorial and instructions were above view. Unstarted items showed Start tutorial and Restart together. Figure 04. | Start at the heading. Offer a recommended first review and a separate Resume action for saved progress. Hide Restart until useful. Test initial focus, keyboard order and reopening with progress. |
| C2 | Pointing at Device Collections in Mission described activating the control and checking success. The comparison baseline guidance repeated a section title. Pointing at Map’s empty search count gave “How to use this — 0 results.” Figure 06. | Explain the task, the expected result and the limit. For example, “Type a name or address to find a map object. Isolate limits the view to matches.” Test hover and keyboard focus with no query, no matches and matches. |
| C3 | Moving across navigation could change the Guide to a different topic while reading. Its journey list explains stages but offers no direct next step. Pin is available. | Keep the current task as the default. Offer a clear Pin hint and a named next destination. Explain how to resume contextual help. Check that the selected task survives incidental pointer movement. |
| C4 | How NCT Works has roughly 12,500 words of rendered main text. Operator path was the 14th contents link and began with administrator setup. The Evidence Library is in Account and settings. | Put a short “Review an existing network” path first with links to the library, inventory, Map and comparison. Keep the existing reference and plain-language terms. Test with a signed-in analyst who cannot edit setup. |
| C5 | Files and context exposed source files inline. Open analysis and Retire from ordinary use were nearby. Library dates explicitly used UTC, history used local-looking timestamps and Map receipts showed raw ISO time. | Separate lifecycle actions from review. Display timezone and distinguish observed, completed and saved times. Verify one source across all three pages. Keep the existing retention explanation. |
| C6 | System Health showed 0 Needs attention for saved work while intake showed Needs scope and a Waiting summary. Storage showed Active collections skipped 1. | Separate queued work, human decisions, missing prerequisites and last-inspection exclusions. Link to the affected item. Verify an unassigned upload can show a decision without implying an active job. |
| C7 | “Time near max” showed 4.5 minutes for process memory with a 91.7 MiB observed peak. It measures the longest span at or above 95% of that sample peak. | Say “Longest stretch near observed peak” and show the window and actual capacity separately. Check that a flat, lightly loaded sample does not suggest exhaustion. |
| C8 | Reach separated current, out-of-date and missing reports. Outcome definitions were collapsed. Files & Export offered SVG and map data with little indication at the action of which presentation or filters would travel. | Show evidence freshness and meaning near the conclusion. Before export summarize scope, filters, source dates, included objects and limitations. Check the eventual file against that preview in a disposable copy. |

## What worked and what was covered

Chrome used the full **1920 × 1024 CSS pixel** viewport at device pixel ratio 1. The first orientation at 1440 × 900 was repeated full screen. All measurements above are full screen. The build footer identified `0.16.0-local-r9-map-guide-bad31dc`. The already authenticated account had administrator controls. A simulated novice and a read-only source observer reviewed relayed observations. This is a structured walkthrough, not a study of first-time human users.

| Area | Coverage and strengths to preserve |
|---|---|
| Mission and device collection | Network Scope, No-Strike, Available Tools And Access, visibility, Special Device Roles, New Collection, Upload Configuration, WAN Designation and Collection History. Expanded a historical record. Good distinction between active context, permission, device contact and saved analysis. |
| Scans and traffic | Saved Networks, Scan Profiles, New Scan, Active Scans, Schedules, Scan History and Import & Investigate. Coverage Windows, Traffic Patterns, Communication History, Sessions And API Pulls, Communication Summaries and Retained Summaries. Retained analysis was clearly identified on hover. Passive evidence warnings explained what traffic cannot establish. |
| Identity and network | Evidence Overview, DHCP And DNS Evidence, Arkime DNS Answers, Scoped Hostname Review, Hostname Upload and Review Hostnames. Host Inventory, LFA, Device Overview, Interfaces And Routes, Policy, NAT And Objects, Scan Comparisons and Device Configurations. Tested search, disclosure, source navigation, two comparisons and a saved device. |
| Investigation and Map | Network Evidence, Offline Exploit References and Device Command History And Changes. Path Assessment, Proposed Changes and Exposure Reports. Network Map and Files & Export. Checked legend, expanded view, Fit, two subnet detail states, evidence, Hide details, Open full details, Map controls, mouse Close, exit and stored files list. Preserve the visible distinction between a simulation and applied changes. |
| Supporting screens | Accounts, Evidence Library, System Health & Storage, Updates & Recovery entry, How NCT Works, contextual Guide, tutorial catalog and Theme Workshop. Previewed Arctic / Nord and Amber CRT in the workshop. Cancel restored Graphite SOC. Guide returned to its original off state and stayed off after reload. |

**Limits.** Visited all 43 sidebar destinations. Some checks covered entry screens and instructions only. I used existing evidence and did not initiate collection, live pulls, updates, account edits, evidence decisions, note publication, layout saves, data exports or retirement. I did not restart a tutorial, repeat the prior feed-link matrix or test the separate Recovery console. No full theme matrix, role-permission test, restart, failure injection, backend tracing or performance certification was attempted. Health showed zero waiting, processing, recovering, attention and safety-stop jobs at both sampled points. Those snapshots cannot establish continuous health. Independent review cleared the documentation only.

## A short acceptance exercise

Give a new analyst a disposable copy with populated, unassigned and saved-only evidence. Ask them to identify the current environment, explain one host using its receipt, reconcile endpoint and device totals, describe one coverage gap, compare compatible observations and prepare a handoff. Repeat with a different environment using the same address. Record wrong turns, help requests, horizontal scrolling, lost selections and unsupported conclusions. Pass when the analyst can complete the exercise from visible instructions, return to the same evidence, and describe the limits without assistance or starting new work.

# Scope-aware Hostname Evidence

Design for review. The walkthrough uses sample evidence for overlapping address ranges.

## Operator walkthrough

Development and User both use `10.0.0.0/24`. A shared Arkime capture retains a DNS answer for `build-07.dev.test` and another for `desktop-07.users.mil`. Both answers contain `10.0.0.25`. The original capture records `Range`, version 1. Each answer retains its exact JSON and parent Sessions links.

1. In **Hostname Evidence**, open **Scope rules**. An administrator maps `.test` to Development and `.mil` to User. The normal review view shows suggestions and their supporting evidence with the editor collapsed.
2. Open the `build-07.dev.test` suggestion. The matched `.test` rule is visible. A retained Development DHCP lease for that name and IP agrees with a locally observed interface MAC in the same scope and time window. Verify both sources and approve the Development assignment.
3. Review `desktop-07.users.mil` the same way. A User DHCP lease and local ARP observation support a different interface and scope for the shared address.
4. A third name, `remote-07.ops.example`, stays in **Needs review**. It has no matching rule, and Arkime observed the DNS resolver and gateway MACs. The analyst can inspect the original answer and its capture path. A suffix match without independent scope support also stays in review.
5. Open **Host Inventory**, **Hunt**, or **Map**. Development and User each show their approved hostname beside `10.0.0.25`. Each output provides a path to the review decision and its sources.

## Rules and review

- Match the complete DNS label suffix after normalizing case and a trailing dot. `.test` matches `build-07.dev.test`. `contest` and `test.example` remain unmatched. Prefer the longest matching suffix. Reject duplicate rules that map the same normalized suffix to different scopes. Require an active destination scope.
- Show the suggested scope, matching rule, and original capture scope separately. A rule proposes the destination. An operator with the existing hostname review permissions approves or declines it. Approval of a suggestion from a shared capture requires independent scope support for the exact address and observation window. Conflicting evidence and uncertain time or network placement remain visible for review.
- When a scope already has an approved hostname for the same IP, show the existing decision and its evidence. Replacing it requires explicit review of both names. Renaming a scope keeps the same identifier, while decision history retains the label and version viewed at approval. Archive or retirement blocks new use of an ineligible source or scope.
- Keep the decision separate from the source. Record the destination scope ID and reviewed version, normalized IP, hostname, analyst, decision time, reason, source encounter and answer locator, supporting encounter references, and rule version. When required evidence is retired or corrected, suspend the approved name in ordinary views and mark it for re-review. The decision and history remain visible in the review view. Bind approval to the versions of the rule, scope, evidence, and current decision the analyst reviewed. A stale request reloads the evidence and requires renewed confirmation. Repeating the same accepted request produces one decision.
- Reuse normalized evidence already ingested. Apply rules to new observations and let the analyst preview suggestions for selected older evidence. Show changed rules when reviewing prior suggestions. Existing decisions stay attributable to the rule version used at approval. Scan, flow, port, and packet observations retain their recorded scope. Keep scan authorization on the existing Mission Environment path.

## What a MAC can support

Use a source-reported MAC as supporting evidence when the record links that MAC to the same IP on the local network, within a compatible observation window. Record the sensor or collector, observation time and scope, and VLAN or interface when known. Match VLANs through a known sensor or switch context because sites can reuse VLAN IDs. An explicit DHCP lease or an ARP record from a known local segment can provide that context. A captured MAC from a DNS session describes a participant on the captured link. The IP inside the DNS answer may belong to a separate host.

Leave gateway, resolver, multiple possible MACs, unknown link placement, and time conflicts visible as observations. Treat private or randomized MACs as a limited clue. Keep two observations separate when a MAC repeats across scopes or times. An approved name identifies a scoped address for display. It leaves physical device identity open.

## Integration and migration

Reuse the [Network Scope registry](NETWORK_SCOPES.md), the [scoped endpoint and MAC association contracts](ENTITY_FOUNDATION.md), and the existing Hostname Evidence review, Arkime evidence links, and Evidence Library. The MAC association view currently supports retained Nmap evidence, so an Arkime observation needs an adapter with its own source labeling and link checks before it appears there.

Current hostname review groups rows by IP and the saved name is applied by IP in Analyze and Map. Move both selection and lookup to the existing `(scope_id, normalized IP)` endpoint boundary. Carry that key from the assigned source through aggregation, paging, search, exports, and cache invalidation. Reuse the shared lookup across consumers. Label evidence with unknown or ambiguous scope as unresolved.

| Workspace | Expected behavior |
| --- | --- |
| Hostname Evidence | Show raw observations, suggestions, and approved names with their own scope labels and links. Search an IP across scopes and decide on each row independently. |
| Host Inventory | Show one row per scoped endpoint. Changing an approved name in Development changes that row only. A scope filter, export, and detail view carry the same key. |
| Hunt | Keep service and CVE evidence with its original scoped endpoint. The approved name is display context. Name or MAC changes leave the source service and CVE facts available through their own links. |
| Map | In the combined view, give the two known endpoints distinct nodes and labels. The selected scope limits the view. An edge still requires its existing path evidence. Selecting a node opens that endpoint's own evidence. |

Retain all older IP-only decisions and their history in an **Unscoped legacy** review view. Applying one to a scoped endpoint is a new reviewed decision. Use an additive, resumable migration and a tested restore path. Switch all relevant lookups together, including Analyze, saved comparisons, exports, and caches, so old IP-only joins cannot silently apply a name in another scope. A saved source's original reported name remains visible as a source fact.

## Acceptance checks for implementation

- Stage the two same-IP examples through the existing evidence paths. Verify scope rule boundaries, nested suffix priority, declined suggestions, missing corroboration, gateway MAC, reused VLAN, randomized MAC, and unknown or incompatible observation windows.
- Approve both example names. Verify selectors, ordering, source links, filters, pagination, exports, and cached views in Host Inventory, Hunt and Map. Rename, replace, retire, or archive one side and verify behavior per scope. Include unknown-scope and legacy rows in the test data.
- Verify that concurrent approvals and duplicate submissions produce one consistent decision per endpoint. Retire the only supporting source. The approved name is withheld from ordinary results, while its decision stays visible for re-review. Change the rule or scope while review is open and check that approval requires newly confirmed evidence. Rehearse migration against a saved older database and verify original evidence and legacy history after restart and restore.
- Confirm that opening views reads saved results. Exercise the novice browser walkthrough and guide, backend behavior, regression suite, independent review, and local Proxmox acceptance before completing implementation.

## Proposed DHCP and ARP review

Show the candidate under its suggested Network Scope and IP. Keep the suffix rule, original DNS answer time, and Arkime capture scope visible. For the shared address `10.0.0.25`, Development's `build-07.dev.test` and User's `desktop-07.users.mil` can both be ready for separate analyst decisions. A lease for the other scope and a different name at that address is valid evidence for the other candidate. A credible competing claim to the same observation requires review.

- **DHCP can establish a scoped name at the DNS answer time.** Use a retained assignment with the exact normalized full hostname and address, a known active lease interval covering the answer, and a reviewed mapping from the serving DHCP authority and assigned segment to the proposed Network Scope. Retain individual assignments, including reassignment and renewal records, with status, proven start and end, clock basis, and an exact source locator. Expiry alone, import time, a name suffix, or the server's management address cannot establish these facts. Keep the existing Nmap support path.
- **ARP can confirm the local interface.** Compare the lease's typed link-layer MAC with an independently retained IP-to-MAC observation from the same known network segment and a compatible time. Use the collection's device and interface context to distinguish reused VLAN IDs. The observation time must cover the DNS answer within a verified observation window. Keep capture, collection, and validated observation times distinct. A matching ARP entry is optional when DHCP independently qualifies. A comparable directly observed local entry that disagrees with a verified lease MAC blocks approval. Proxy, gateway, resolver, MACs with ambiguous attribution, observations from other scopes, and stale or untimed entries remain visible as context. A DHCP client identifier alone does not establish a MAC. Neither source establishes physical device identity.
- **Needs review** includes missing or ambiguous scope mappings, short names without verified domain context, missing lease starts or time basis, inactive or expired assignments, overlapping assignments with conflicting names, credible local MAC disagreement, and unavailable required originals. Show the reason alongside the relevant records and their source links. ARP by itself cannot establish the name. With no eligible support, the analyst can revisit after collecting or associating evidence through the existing workflows.
- **Approval** uses the existing analyst action and decision history. Make the required sources and any optional corroboration visible before approval. Bind review to the exact DNS answer, its verified parent, the supporting source bytes and locators, authority mapping, scope versions, rule, and interpretation version. Recheck on submit, including when competing evidence arrives. Corrected or retired required support or a newly discovered credible conflict suspends the displayed name pending renewed review. Keep the original decision in history. A DHCP-based approval can continue with sufficient lease evidence when optional ARP is unavailable, retired, stale, or nonlocal and no credible conflict remains. Keep approvals scoped in Host Inventory, Hunt, and Map.

| Link in review | Destination |
| --- | --- |
| Original DNS response | Existing retained answer download, with its exact answer and timestamp identified in the review. |
| Arkime parent session | Existing link to the retained parent encounter and its session. |
| Original DHCP lease | Saved raw CSV, lease export, or device collection output. Show the source record locator and reviewed authority mapping beside the link. |
| Original ARP output | Existing retained device collection file for the command output. Show the command, device, interface, and row locator beside the link. |

Reuse the existing ingestion, review, and evidence retention paths. Current generic DHCP hostname rows can remain observations. They require additional retained assignment facts before they can qualify for approval. Resolve eligible evidence for the selected address and observation time without reprocessing unrelated captures. Add the walkthrough and review guidance with the feature.

Before implementation can be accepted, test one IP in two scopes, DHCP-only approval, missing timing, sequential lease reuse, contradictory overlapping leases, credible ARP disagreement before and after approval, absent or retired optional ARP, proxy ARP, ambiguous authority, retired or modified required sources, and concurrent analyst decisions. Verify links and scoped projections in isolated Linux and on local Proxmox.

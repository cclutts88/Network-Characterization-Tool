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

The initial implementation accepts an original UTF-8 CSV in the format shown
by the template in **Review a DHCP or ARP export**. An administrator reviews
one source, authority and segment per file and selects the Saved Network
actually served. File and row locators open the exact retained bytes.
`source-utc` requires UTC timestamps. `source-offset` requires timestamps with
an explicit UTC offset. Use the same reviewed segment label across DHCP and
ARP only when they describe the same local network. The initial adapter
requires a directly retained CSV. Vendor-specific conversion or linking to
unstructured device output needs a separate adapter that verifies the
original file, source identity, and observation window.

## Native DHCP and ARP source preview

Proposed workflow for review. In **Hostname Evidence → Review a DHCP or ARP
export**, an administrator chooses an original export or a retained device
collection output. The preview identifies its format, collecting source and
time. The administrator confirms each included group against the Saved
Network and segment actually served. A matching CIDR can suggest where to
look. When scopes share that CIDR, the address alone leaves the group
unassigned. The preview shows what can support a decision, what needs
review, and what is outside the selected group. Each finding identifies a
lease block or command row. Before saving, that locator opens the selected
sample or file in the preview. After saving, it opens the preserved original.

One native lease file can carry several served networks. Keep the original
bytes as one retained artifact. Each confirmed group references that same
artifact and carries its own immutable reviewed network, scope, authority,
segment, and exact record locators. Unassigned records remain visible at
their original locations and supply no scoped support. The current CSV
workflow binds one file to one reviewed Saved Network and rejects addresses
outside it. At confirmation, verify the original file hash and current
scope and Saved Network versions again. Opening the inventory and decision
views reads the indexed records.

### Source and review identities

The current CSV evidence ID identifies both the original source and its
single binding. Keep existing CSV IDs and row references valid. For a
native source, distinguish its retained encounter, each immutable binding
revision, and each locator within its original bytes. A locator belongs
to at most one active binding for that encounter. A conflicting assignment
requires resolving the existing binding before another can take effect.
Use the existing artifact, scoped review, and retirement paths. The first
implementation must account for how each existing consumer resolves a
dependence on a native row or an older CSV row.

An exact retry of the same verified encounter and binding reuses the
existing record. A new capture or retained device receipt is a separate
encounter even when the bytes match. Reuse retained content where supported,
while keeping each observation and its verified source times. An upload
or preview timestamp cannot stand in for an unverified observation time.

Correcting one binding creates a new revision and suspends approvals that
require that binding. The original remains available to other groups.
Retiring a source through Evidence Library suspends approvals that require
the source and disables its download for every binding. A name supported
by verified DHCP can remain approved after retirement of optional agreeing
ARP. A recorded conflict suspension requires renewed analyst review even
after its source has been retired.
An ARP record selected from a retained collection references its existing
parent receipt, original output, and locator. Parent retirement or a
failed verification has the same effect for every dependent binding.
Preserve decision history and show the reason an original is unavailable.

### Integration with retained evidence

| Step | Existing NCT path to extend | Acceptance check |
| --- | --- | --- |
| Retain an original native upload | The [Artifact Registry](../app/artifacts.py) can store bytes once and give each collection encounter its own observation. Extend [hostname evidence retention and download](../app/hostname_imports.py) to resolve the new original through that observation. Keep one hostname encounter and manifest for the upload so [Evidence Library retirement](../app/evidence_retirement_sources.py) still has one authority. | Retry exactly and receive the original encounter. Retain another capture with identical bytes and a different verified observation time. Both encounters point to the same bytes and retain their own times. |
| Reference ARP from a retained device collection | Reuse the verified [Device Collection receipt and download](../app/device_configs.py). Bind the command output's exact file identity, checksum, and locator to the parent encounter. If the original per-command output cannot be verified, leave it in Needs review. | Reopening review returns the existing device artifact. Original archive contents and retention ownership stay with Device Collections. |
| Record and review scope | Extend the current [DHCP and ARP indexed review](../app/hostname_network_evidence.py) alongside its existing CSV path. Store the active Saved Network association with each group. Recheck source and association availability at confirmation. Carry the required row's exact binding revision and locator in the existing [scoped hostname decision](../app/scoped_hostnames.py). | A reassigned or corrected group invalidates its dependent approval while the other group and file remain available. Require a fresh review of the new binding. Earlier CSV references continue to resolve. |
| Catalog and retire | Keep one upload encounter in [Evidence Library](../app/evidence_library.py) and filter by the matching set of reviewed scopes without multiplying rows or counts. Retire the encounter through the existing authority. For device output, use the parent collection's retirement event. | Two scopes can find the same upload. Retiring either kind of original removes its download and suspends approvals that require it, leaving the decision histories visible. A distinct active encounter with the same bytes stays available. |
| Display approved names | Keep the existing approved scoped name lookup used by Host Inventory, Hunt, and Map. Use the current review result and cache boundaries for those consumers. | The same IP keeps its independent name in each scope. Every view drops only the name whose required support changed. Opening a view reads indexed evidence without parsing source files again. |

A Linux check of the existing Artifact Registry retained one set of sample
bytes with two separate observation times. An exact retry reused the first
observation, and a retry that changed its time was rejected. The focused
existing evidence, catalog, retirement, and scoped-hostname suite passed
107 cases. Those checks establish the current paths being reused. The
native format adapter and its schema, recovery, and Range checks remain
implementation work after operator review.

The first format is the saved IPv4 lease table from VyOS-Core in the Range.
The observed table names its nine columns, reports lease start and expiration
as `YYYY-MM-DD HH:MM:SS`, and omits timezone offsets. Preserve the original
line and use a reviewed time basis. Do not rely on whitespace token counts
to locate fields. Count a separate configured reservation only as configuration.

An ISC DHCPv4 lease file is a separate candidate. Its
latest declaration describes the state recorded in that file. Correlation
with an earlier DNS answer needs evidence for the time of the answer. A
later release with no verified transition time leaves that earlier claim
in **Needs review**. The latest declaration does not establish a complete
history because the server periodically rewrites the file. Require a
complete active lease, explicit start and end, a full hostname, a usable
unicast MAC, and evidence that covers the answer time. Version the parser
and preserve the original block locator. Short names, unsupported clock
formats, and incomplete leases remain in **Needs review**.
[ISC DHCP lease file format](https://kb.isc.org/docs/isc-dhcp-44-manual-pages-dhcpdleases)

For a retained ARP command, show the device, command, local interface and
collection time from the saved receipt. Link the original command output.
Only source records with a verified local IP–MAC association and an explicit
observation window can support or dispute a lease. A neighbor table's state
and collection time alone leave the row in **Needs review**. Label cached,
proxy and incomplete entries so analysts can see what the device reported.
[iproute2 neighbor table reference](https://kernel.googlesource.com/pub/scm/network/iproute2/iproute2/+/refs/heads/main/man/man8/ip-neighbour.8)

For example, `192.0.2.42` can have an active lease for `build.dev.test` in
Development and `desktop.users.mil` in User Network. Each preview carries
the reviewed source and segment for that scope. Each decision continues to
use its own evidence and manual review. Host Inventory, Hunt and Map read
the existing approved names for the selected scoped endpoint.

Verify source links and locations, overlapping ranges, latest versus
superseded leases, ambiguous bindings, time gaps, read failures, duplicate
imports, correction of one group, retirement of a parent and every
dependent group, and restart without parsing saved copies again. Include
identical bytes from two distinct collection receipts with distinct
observation times.

## Review a short name from a saved VyOS lease

The VM 105 import verified ten lease rows with short names. Open **Review
DNS match** on a saved short-name row in **Scoped Hostname Review**. Show the
short name, IP, reviewed pool and scope, and observed lease window beside
the full name reported by a retained DNS answer. Show the DNS observation
time and the evidence that places the answer address in that scope. Open
the exact original lease line, the saved DNS answer, its parent session,
and the source that supports the scope from this review.

| Review state | Operator outcome |
| --- | --- |
| One supported full name | Review the sources and use the existing **Approve scoped name** action with a reason. |
| Conflicting evidence | Show the competing names or other conflicting evidence with source links. Keep the row in **Needs review**. |
| Missing evidence | Say which check is missing, such as a saved DNS answer, verified scope, complete timing, or available original. Leave the row in **Needs review**. |

The first slice uses saved VyOS IPv4 leases and retained Arkime DNS answers.
Require a direct IPv4 answer with the identical address and an exact,
case-insensitive match between the lease's short label and the full name's
first DNS label. Recheck local active state, valid unicast MAC, start and
expiry, verified clock, and the current reviewed pool binding independently
of the short-name error. The complete DNS observation window must fall
inside the supported lease interval, ending before the capture or expiry
boundary as applicable. A configured reservation and a lease with an
invalid clock or state remain review context even if the text matches.

Require separately verified evidence that places the actual DNS answer
address in the same scope for that observation window. The DNS capture
scope, suffix rule, short name, and address match alone cannot supply
that evidence. The initial implementation uses a retained and reviewed
Nmap observation for the full name and address through the DNS window.
An existing suffix rule must agree with the reviewed scope
for the current approval flow. Show missing or conflicting rules in the
existing Scope rules workflow. Another independently established scope
has its own review for a reused address. Multiple distinct plausible full
names within the reviewed scope or a credible conflicting claim require
further review. Collapse repeat observations of the same eligible full
name while retaining links to their originals.

Use the existing DNS evidence reader, scoped hostname decision and history,
and approved name lookup used by Host Inventory, Hunt and Map. Keep the
short name in the immutable lease record. The local index uses the address,
first DNS label and lease times to find saved Arkime answers tied to a
retained parent session. Existing eligible sources are indexed during the
upgrade. The index keeps the original file and manifest checksums and
the answer number. A review checks up to 24 matching answers and verifies
their originals. Unverified legacy DNS sources and incomplete searches
stay in **Needs review**.

On approval, recheck the DNS answer and parent session, original lease
line, binding and association revisions, independent scope source, and
current decision. Record their exact references with the decision. Retiring
required evidence or changing the reviewed binding suspends the dependent
approval. A credible conflict found later leaves a suspension in decision
history and requires renewed review even after that conflict is retired.
Repeated confirmation of the same decision returns one decision.

Accept with a retained short lease from before this addition, a supported
full-name match, two competing names, a reused IP in another scope, missing
and partial timing, nonlocal and inactive leases, and stale confirmation.
Verify both source links, retirement and late conflicts, repeat submission,
restart, and imported evidence preservation in Linux and local Proxmox.

## Proposed Map view for overlapping scopes

**Set up the association once.** Allow the same range in different explicitly assigned scopes. Show Saved Networks by scope and range, such as Development · `10.0.0.0/24` and User · `10.0.0.0/24`. Selecting a scoped Saved Network supplies its reviewed scope to routine collection when it matches the currently reviewed Mission Environment. A mismatch blocks collection and takes the operator to the existing review for that scope. Retain the existing collection authorization checks and frozen historical records. Plan a compatibility migration for the current active-CIDR uniqueness rule and preserve existing Saved Network identities.

**Show one multi-scope device with separate attachments.** Review scope per device interface, subinterface, or VLAN in its device and routing context. A trunk can carry several scoped attachments. Draw one firewall when device identity is verified, with separate lines to Development and User. Preserve the scoped hosts and subnets as separate nodes. Hovering an interface highlights its line. Clicking opens the existing Map Details pane with the interface, scope assignment, and original configuration evidence. Unknown attachments stay in **Needs review**. A device's attachments do not establish traffic between scopes.

**Show what each Arkime feed sees.** Add a Sensor coverage layer. Put a marker at each capture point and identify the reporting sensor and its location separately. Each reviewed feed mapping identifies the Arkime source and feed, capture interface and attachment, observed directions and filters where known, NAT side, coverage type, scope or scopes, and effective time. Show configured visibility and recent retained observations separately, with links to the placement record and an example session where available. Clearly label local segment coverage, gateway-only coverage, and unknown or stale coverage. A mirrored VLAN can supply local traffic when configured to mirror it. A firewall tap observes traffic crossing the tapped link. Silent traffic is not proof that the sensor can see that traffic or that the network is inactive.

Reuse a reviewed single-scope feed mapping for records it demonstrably covers. Preserve the original feed, capture scope, and record times. Version placement and assignment changes so newer mappings cannot silently rewrite earlier conclusions. A shared feed can show several coverage areas. Assign an individual observation only when retained per-record context identifies a specific reviewed attachment and the evidence partition has passed its review gate. Otherwise show **Needs review**, keep the original links, and request an evidence-backed association. Sensor location, CIDR, a repeated MAC, or a bare VLAN number cannot establish scope alone.

**Show NAT as a change in what each side sees.** For the sample observed TCP session, the Development feed records `10.0.0.25:51234 → 10.200.0.25:443`. The User feed records `10.201.0.25:62001 → 10.0.0.25:443`. The multi-scope firewall translates both ends within their own routing contexts. Opening the connection shows the two scoped tuples, observation times, original Arkime session links, and retained firewall translation event. Configuration alone can support a **Configured translation** label. An **Observed translation** path requires a verifiable association across both sides, using exact tuples, protocol, direction and compatible event times, plus an authoritative translation record or equivalent reviewed evidence. Mark unmatched, ambiguous, or stale translations **Needs review**. Preserve both observation records and their original counts. A separately labeled correlated-connection count can count the proven relationship once.

The preview uses sample sensor locations and traffic. The Development feed is mirrored from VLAN 17 on a lab switch and covers the configured local and gateway traffic. The User feed uses a tap on the firewall's VLAN 42 link and covers gateway crossings. Add the placement and coverage controls with the feature, including guidance for when a feed cannot answer a question. Verify two scopes with identical ranges, a shared feed with ambiguous observations, unknown or changed placements, overlapping or expired NAT mappings, missing source records, and distinct configured and observed paths. Exercise source links, selection, and existing evidence retention in isolated Linux and on local Proxmox.

Map's initial implementation supports SPAN or mirror ports, network taps, and other or unknown capture methods. A retained connector identifies a feed by the verified dataset, source node, and reported VLAN context. Manual imports can anchor an encounter-local placement. Keep multi-VLAN observations unresolved until a specific segment can be supported. Map warns when reviewed feeds cover the same scoped range, and an explicit comparison flags matching scoped session tuples with overlapping times as **Possible duplicate traffic**. The underlying receipts stay separate.

The runtime NAT adapter accepts the `nct-firewall-translation-v1` JSON contract in an original, verified device collection. The export identifies `device_address` and an ordered `events` list. Each event supplies `transport`, timezone-aware `observed_at`, and `before` and `after` objects. Each object has `scope_id`, `attachment`, `interface`, `source_ip`, `source_port`, `destination_ip`, and `destination_port`. Both reviewed placements must bind to the same retained device collection and its exact interfaces. Existing parsed configuration evidence can still be opened as **Configured translation**.

Map also accepts an operator-uploaded native pfSense state file for outbound IPv4 TCP source translations. Save it in the comparison pane with the firewall address shown on a verified pfSense collection. NCT retains the exact file in Device Collection History without adopting it as a device configuration or starting a configuration-analysis job. The original text starts with the firewall hostname and the state timestamp with timezone. Use an Inside session followed by its Translated session on distinct interfaces of that verified firewall and Saved Networks in separate scopes. NCT checks the configured firewall hostname, both exact session tuples, a single established state, and a state timestamp within both session windows. An interface shown as `all` relies on the reviewed capture placements. The result identifies the file as operator-supplied and links all three originals. Unsupported, competing, or unmatched states stay in **Needs review**.

Analysts use the same **Runtime evidence** comparison for either source. The verified common export still comes from the original firewall collection. NCT looks for one exact event in that export, shows its event number alongside the source link, and leaves overlapping claims in **Needs review**. Native exports are recognized at upload and follow their own source and device checks. An unrecognized or mixed file does not qualify for automatic comparison. Leave the firewall link empty for a duplicate-traffic check, or choose **Saved configuration** to inspect configured rules.

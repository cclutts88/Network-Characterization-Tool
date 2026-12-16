# Network Scopes across NCT

Review of 16 December 2026 · Foundation branch · Current behavior and proposed changes

**For an analyst** — Start in Mission Environment to check the shared collection context. Use Evidence Library → Unknown / unassigned → Apply filters to find gaps. Open the original record before making a decision. Selecting a row, changing a filter or finding the same IP on Map does not establish the scope of that record.

**Before sharing** — Standard Map → Export map data includes retained topology beyond the visible filter, plus workspace information. A filtered screen is insufficient to establish what a recipient will get. Check the file contents before sharing. A flat IP list also loses the distinction between identical addresses in different scopes.

## Three decisions that look alike

| Question | Where the decision lives | Consequence |
| --- | --- | --- |
| Which environment am I viewing? | Filters, links and report context on each page | Changes the results shown to this operator. Defaults vary by page. |
| Which environment is approved for live collection? | The recorded Mission Environment review and collection checks | Shared across operators. Changing a dropdown alone does not record a review. |
| Where does this evidence belong? | The original run, import or a confirmed decision for one observation or collection | Retained with the evidence. Corrections in the Nmap upload and device workflows add history. |

A Network Scope gives an address its identity. Two environments can both have `192.0.2.1`. One scope can contain many Saved Networks, subnets and VLANs. Matching an IP, CIDR, VLAN, filename or label is insufficient to join records. The registry keeps a stable ID through renames. Archiving preserves history and prevents new assignments to that scope. Reusing a name creates a different ID.

## Setup and assignment walkthrough

| Surface | What the operator sees and chooses | What persists |
| --- | --- | --- |
| Settings → Mission Environment | Create a named Network Scope or edit an existing one. The old Network Scopes URL redirects here. Select the active collection scope, review Global No-Strike, give the reason and record the review. | Scope metadata and the installation's reviewed collection context have separate histories. Editing coverage or declaring special roles has its own scope and does not assign files. |
| Saved Networks and live Nmap | An untouched new entry can default to the reviewed scope when ready. Existing choices are preserved. Manual targets and unassociated networks use the reviewed context. A conflicting or archived association blocks collection. | The association belongs to the Saved Network. The run retains the context checked at submission. Scheduled work rechecks it. Changing a network later does not move old runs. Repair of a missing automated handoff uses the original run context. |
| Analyze → XML Import | Find the exact manual upload, select an active registered scope, give a reason and confirm **all addresses** belong to it. The word “active” here can mean any unarchived scope. | One decision per upload observation, even for identical files. Correction appends a successor. Eligible new uploads can start local processing. Historical ones may require Queue. Never choose one scope for mixed environments. |
| Device collection and file upload | For live collection, a blank preference uses the reviewed scope. An explicit preference must agree. For an uploaded configuration, a preferred scope can suggest a choice. | Check Device History after analysis → Assign Network Scope → verify the whole collection, supply a reason and save the scope decision. Correcting it preserves the earlier decision. A preference alone does not confirm an upload. |
| Arkime | Session upload, summary upload and pull profile each ask for a registered active scope. The history filter is independent. | The import or profile records that choice. History starts at all active and historical scopes. Its individual options come from the active list. Do not assume the Nmap correction workflow exists here. |

## Where the viewing scope goes

| Surface | Current selection and handoff |
| --- | --- |
| Evidence Library | All scopes initially. Apply filters to review one scope or Unknown / unassigned. Rows use retained scan or Arkime context and current upload or device decisions where available. This is a discovery list. Some gaps may need source-specific review. |
| Current Network → Host Inventory | Defaults to All scopes. Options come from available evidence. A link can open an exact IP and scope. Changing scope kept the IP and fetched the new results but left the original scope in the URL. Reload restored the old scope. The scoped export carries label and ID. The IP-only list deduplicates across scopes. |
| Passive Host Inventory and Communications | Uses a valid link or previous selection, or selects the only available scope. With multiple choices the operator picks one. Changing scope clears IP focus and updates the URL. Invalid links stop with an explanation. Saved windows combine within one scope. Saved-range membership is separate from reviewed network ownership. |
| Hostnames, device details and VLAN evidence | Hostname review can use a linked scope, the reviewed context or a sole option. Device details show the collection's assignment. VLAN evidence can be filtered by scope and collection. Check identity before comparing records by address. |
| Hunt and Reach | Hunt retains scope distinctions in host identity but lacks a dedicated Network Scope filter. Text matches are ambiguous. Saved Reach service links match scope, IP, protocol and port. Totals and exports still cover the whole report. The separate Evaluate in Reach shortcut carries the target without the originating scope. |
| Standard Map | Starts at All. A valid filter can survive refresh within the page. Full reload returned to All. Manual device creation can inherit a selected scope or a sole active choice. Saving that object changes the map. A Map-to-Scan draft can carry a target and exact Saved Network reference. A manual target alone loses the originating scope. Live checks still apply. |
| Technical Map | Opens within the staged Standard Map selection. From All it can use the selected object or choose a first available scope. With two scopes and no selection it chose one without asking. Technical output uses one scope. Search does not restrict export. |
| Standard Map exports | **Export map data** serializes the retained topology and presentation state. **SVG** uses the rendered board. The hidden test host was absent from SVG in the tested case. A single spot check cannot establish that a file is safe to share. |

## Recommended changes in order

1. **Make sharing predictable.** Offer “Export this scope” and a separate “Full map · all scopes” with scope names, counts and an explicit wider-export choice. Check every nested field, including manual positions, hidden objects and workspace metadata. Flag whole-report exports and IP-only lists that drop context.
2. **Keep my place.** Use a consistent “Viewing” control on read pages, including Hunt. Carry the stable ID in links, apply it before paging, and show its human-readable name. Preserve Back and reload. Clear stale IP focus when switching. For an unavailable scope, explain and offer a deliberate reset. Ask before narrowing All to one scope in Technical Map. Show source and reviewed collection scope side by side when drafting from Map or Hunt.
3. **Make assignment discoverable.** Link an unassigned Library row directly to its source decision when supported. Show the proposed scope, why it was suggested, the affected record and correction history. Keep “Collection scope” in Mission Environment and “Assign evidence to” on the confirmation form. A viewing choice must never authorize work or bulk-relabel records.
4. **Protect work in progress.** Preserve unsaved XML Import decisions when another record refreshes. Check access to older records because the list requests the latest 50. In Mission Environment clear the previous history on selection and render a response only if it still belongs to the selected scope and request.

Reuse the registry, server-side checks, immutable assignment histories and the passive inventory's link handling. Keep each operator's view local to their navigation. A second global scope setting would create another shared default. Build the scoped IP menu on verified handoffs. Keep Internal (including mission partners), Likely internal, External and Unknown as a separate ownership review.

## Verification and limits

- **VM 301, read-only** — Three active registered scopes, one available in active inventory and two in passive inventory. The Library's applied Unknown / unassigned filter returned two device collection or upload records. Hunt showed network-wide results. No review, assignment, collection or deployment was performed. The counts describe a point in time.
- **Isolated browser** — Use two scopes with one repeated IP and a host unique to the hidden scope. Open an exact Host Inventory link to Lab, switch to Other and reload. Compare with Passive and a missing scope. Change Arkime history and check the three intake selectors remain blank. Select Other on Standard Map, inspect downloaded JSON and SVG, then open Technical before and after reloading Standard. JSON contained both scope IDs. The browser recorded no writes during these transitions.
- **Isolated editing checks** — Delay Lab's history response, select Lab then Other, wait for Other's history and release Lab's response. The editor still showed Other while the history displayed Lab's event. In XML Import, leave a second record processing, select Lab on the first record and enter a draft reason. On the next poll, both fields cleared. These tests recorded no writes. They demonstrate a display mismatch and draft loss, with no evidence of changes to stored records.
- **Automated checks** — The first focused Python run passed 166 of 175. Nine manual upload route cases failed because the test app and topology reader used different temporary databases. After aligning the test paths, the entire assignment route module passed 12 of 12, including the nine. The broader selection was not rerun in full. Eight UI checks passed covering Saved Networks, inventory paging, Library, Arkime, Hunt, Map, Map handoff and device history. Assignment and correction checks used isolated data.
- **Boundaries** — Screen behavior on the VM, browser reproductions with synthetic responses and source inspection are distinct. No claim of full export sanitization, cross-scope evidence corruption or live correction testing. Recommendations are pending product work.

### Implementation references

- [Registry](NETWORK_SCOPES.md), [assignment contract](EVIDENCE_SCOPE_ASSIGNMENTS.md), [Mission Environment](../app/mission_environment_ui.py), [collection checks](../app/collection_safety_setup.py), [Saved Networks](../app/ui.py)
- [Analyze and uploads](../app/analysis_ui.py), [inventory exports](../app/network_inventory.py), [device history](../app/device_ui.py), [device receipts](../app/device_observations.py), [Arkime](../app/arkime_ui.py), [Library](../app/evidence_library.py)
- [Hunt](../app/hunting_ui.py), [host grouping](../app/hunt_inventory.py), [Reach](../app/reachability_ui.py), [Standard Map](../app/network_map_ui.py), [Technical Map](../app/map_technical_ui.py), [upload route tests](../tests/test_nmap_assignment_routes.py)

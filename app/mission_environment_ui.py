from fastapi.responses import HTMLResponse

from app.network_ownership_ui import OWNERSHIP_LABELS, OWNERSHIP_PANEL, OWNERSHIP_EDITOR


def mission_environment_page() -> HTMLResponse:
    return HTMLResponse(r'''<!doctype html>
<html class="nct-shell-loading" lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NCT · Mission Environment</title><style id="nct-shell-bootstrap">html.nct-shell-loading body{visibility:hidden}</style>
<style>:root{color-scheme:dark;--bg:#09131c;--panel:#112330;--line:#304955;--text:#e8f2f6;--muted:#abc0cb;--accent:#62d9ba;--warn:#f4c66b;--bad:#ff9b9b;--good:#7ff0ca}*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui}header{padding:20px 4vw;border-bottom:1px solid var(--line)}main{max-width:1420px;margin:auto;padding:30px 24px}.panel{margin:0 0 18px;padding:22px;border:1px solid var(--line);border-radius:12px;background:var(--panel)}h1{margin:0;font-size:30px}h2{margin:0 0 10px;font-size:20px}h3{margin:0}.muted,p{color:var(--muted)}.notice{padding:12px 14px;border-left:4px solid var(--warn);background:color-mix(in srgb,var(--warn) 9%,var(--panel));color:var(--text)}.tool-grid{display:grid;grid-template-columns:repeat(4,minmax(210px,1fr));gap:12px}.tool{display:grid;gap:7px;padding:14px;border:1px solid var(--line);border-radius:9px;background:color-mix(in srgb,var(--panel) 80%,var(--bg))}.badge{display:inline-block;width:max-content;padding:2px 9px;border:1px solid var(--line);border-radius:999px;color:var(--muted);font-size:12px}.badge.available,.authorized{border-color:#35bc91;color:#7ff0ca}.badge.prohibited,.bad{border-color:#b85b63;color:#ffacb2}.badge.unknown,.warn{border-color:#a9883b;color:#f4d37e}button,input,select,textarea{font:inherit;border:1px solid var(--line);border-radius:7px;background:color-mix(in srgb,var(--panel) 80%,var(--bg));color:var(--text);padding:9px 11px}button{cursor:pointer;font-weight:750;background:color-mix(in srgb,var(--panel) 72%,var(--accent))}button.primary{background:var(--accent);color:#09251d}button:disabled{opacity:.5;cursor:not-allowed}.table-wrap{overflow-x:auto;overflow-y:visible;max-width:100%;border:1px solid var(--line);border-radius:9px}table{width:100%;min-width:1040px;border-collapse:collapse}th,td{padding:11px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{position:sticky;top:calc(var(--nct-header-height,56px) + 6px);z-index:1;background:color-mix(in srgb,var(--panel) 82%,var(--accent));color:var(--text);font-size:12px}td small{display:block;color:var(--muted)}.actions{display:flex;flex-wrap:wrap;gap:9px;align-items:center}.pager{justify-content:space-between;margin-top:12px}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}label{display:grid;gap:5px;font-weight:700}textarea{min-height:90px;resize:vertical}.checks{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.checks label{display:flex;align-items:flex-start;gap:7px;font-weight:500}.checks input{margin-top:4px}.editor{margin-top:18px;border-top:1px solid var(--line);padding-top:18px}.history{max-height:none;overflow:visible;padding-left:20px}.history li{margin:8px 0}.status{min-height:24px}.scope-name{font-weight:800}.readonly{padding:9px 12px;border:1px solid var(--line);border-radius:7px;background:color-mix(in srgb,var(--text) 4%,var(--panel))}.derived{color:var(--warn)}.step{color:var(--accent);font-weight:800;text-transform:uppercase;font-size:12px;letter-spacing:.08em}.setup-card{padding:16px;border:1px solid var(--line);border-radius:9px;background:color-mix(in srgb,var(--panel) 80%,var(--bg))}.scope-list{display:grid;gap:8px}.scope-list article{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:6px 12px;align-items:center;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:color-mix(in srgb,var(--panel) 72%,var(--bg))}.scope-list article p{grid-column:1;margin:0}.scope-list article button{grid-column:2;grid-row:1/3}.readiness{margin-top:14px;padding:12px 14px;border-left:4px solid var(--warn);background:color-mix(in srgb,var(--panel) 80%,var(--bg))}.readiness.good{border-color:var(--good)}.readiness.bad{border-color:var(--bad)}.entry{display:flex;gap:10px;align-items:center;border-top:1px solid var(--line);padding:9px 0}.entry code{flex:1}.entry button{border-color:var(--bad)}.empty-review{display:flex;align-items:flex-start;gap:9px;font-weight:500}.empty-review input{width:auto;margin-top:5px}.recorded{margin-top:12px;padding:12px;border:1px solid var(--line);border-radius:8px;background:color-mix(in srgb,var(--text) 4%,var(--panel))}
.observed-table .inventory-review{display:inline-block;max-width:100%;padding-block:4px;overflow-wrap:anywhere}
.limit-list{margin:4px 0;padding-left:18px}.basis{font-size:12px;text-transform:capitalize}.section-note{margin-top:10px;font-size:13px}.role-form{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.role-form .wide{grid-column:1/-1}.role-addresses{display:grid;gap:8px}.role-address{padding:9px;border:1px solid var(--line);border-radius:7px;background:color-mix(in srgb,var(--panel) 72%,var(--bg))}.role-address-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.role-address .actions{margin-top:7px}.role-status{font-weight:800}.role-status.evidence_consistent{color:var(--good)}.role-status.some_supporting_evidence{color:var(--accent)}.role-status.insufficient_evidence,.role-status.not_assessed{color:var(--warn)}.role-catalog{margin:14px 0;border:1px solid var(--line);border-radius:9px;background:color-mix(in srgb,var(--panel) 78%,var(--bg))}.role-catalog>summary{cursor:pointer;padding:13px 15px;font-weight:800;color:var(--text)}.role-catalog-body{padding:0 15px 15px}.role-catalog-grid{display:grid;grid-template-columns:repeat(3,minmax(240px,1fr));gap:10px}.role-catalog-card{display:grid;align-content:start;gap:7px;padding:13px;border:1px solid var(--line);border-radius:9px;background:color-mix(in srgb,var(--panel) 72%,var(--bg))}.role-catalog-card.selected{outline:2px solid var(--accent)}.role-catalog-card p,.role-catalog-card small{margin:0}.role-catalog-card button{margin-top:auto}.role-catalog-evidence{border-top:1px solid var(--line);padding-top:6px}.role-catalog-evidence summary{cursor:pointer;color:var(--accent)}.role-catalog-match{padding:6px 0;border-top:1px dotted var(--line)}.role-draft{margin:12px 0;padding:10px 12px;border-left:4px solid var(--warn);background:color-mix(in srgb,var(--warn) 8%,var(--panel))}.role-table{min-width:1024px;table-layout:fixed}.role-table :is(th,td){overflow-wrap:anywhere}.role-table button{max-width:100%;white-space:normal}.role-table th:nth-child(1){width:13%}.role-table th:nth-child(2),.role-table th:nth-child(5){width:14%}.role-table th:nth-child(3),.role-table th:nth-child(6){width:14%}.role-table th:nth-child(4),.role-table th:nth-child(7){width:16%}.role-cell-list{display:grid;gap:9px}.role-cell-card{min-height:72px;padding:8px;border:1px solid var(--line);border-radius:7px;background:color-mix(in srgb,var(--panel) 75%,var(--bg));overflow-wrap:anywhere}.role-cell-card code,.role-cell-card strong{display:block;margin-bottom:4px}.role-empty{color:var(--muted);font-style:italic}.source-links{display:grid;gap:4px}.source-links a{overflow-wrap:anywhere}body.nct-guide-open .tool-grid{grid-template-columns:repeat(2,minmax(220px,1fr))}body.nct-guide-open .role-form,body.nct-guide-open .role-catalog-grid{grid-template-columns:1fr}@media(max-width:1050px){.tool-grid{grid-template-columns:repeat(2,minmax(220px,1fr))}.role-catalog-grid{grid-template-columns:repeat(2,minmax(220px,1fr))}}@media(max-width:700px){main{padding:20px 12px}.tool-grid,body.nct-guide-open .tool-grid,.grid,.checks,.role-form,.role-catalog-grid{grid-template-columns:1fr}}</style>
<style>
#limitPreview{margin-top:12px;overflow-wrap:anywhere}
#limitPreview summary{cursor:pointer;padding:10px 0}
#limitPreview .grid{align-items:end;margin:12px 0}
#limitPreview label,#limitPreview select,#limitPreview textarea{min-width:0;max-width:100%;box-sizing:border-box}
#limitResults,#savedLimitReview{max-height:45vh;overflow:auto}
#limitResults details{border-top:1px solid var(--line)}
#roleReview .role-address{min-width:0;overflow-wrap:anywhere;padding:12px}
#roleReview .role-address-head{margin-bottom:4px}
#roleReview .role-address-head strong:first-child,#specialDeviceRolesPanel a,#roleReview summary{color:var(--accent)}
#roleReview summary{cursor:pointer;width:fit-content}
#roleReview details{margin-top:6px}
#roleReviewPages{margin-top:10px}
#rolePortEditor{min-width:0}
#rolePortEditor .role-port-tools{display:flex;align-items:flex-end;gap:12px;flex-wrap:wrap;margin-bottom:12px}
#rolePortEditor .role-port-tools label{flex:1 1 230px;min-width:0}
#rolePortEditor .role-port-tools input{width:100%;min-width:0}
#rolePortEditor .table-wrap{max-height:315px;overflow:auto}
#rolePortTable{min-width:465px;table-layout:fixed;border-collapse:separate;border-spacing:0}
#rolePortTable th{top:0;padding:9px 10px}
#rolePortTable th:first-child{width:92px}
#rolePortTable th:nth-child(2){width:115px}
#rolePortTable th:last-child{width:96px}
#rolePortTable td{padding:3px;vertical-align:middle;border-right:1px solid var(--line)}
#rolePortTable :is(input,select,button){width:100%;min-width:0;min-height:36px;padding:6px 8px;border:1px solid transparent;border-radius:4px;background:transparent}
#rolePortTable :is(input,select,button):focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
#rolePortTable tr:focus-within td{background:color-mix(in srgb,var(--accent) 7%,var(--panel))}
#rolePortTable button:hover{color:var(--bad)}
#rolePortMessage{color:var(--bad);margin:6px 0 0}
#rolePortMessage:empty{display:none}
.role-dialog{width:min(520px,94vw);max-height:90vh;padding:22px;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:12px;overflow-wrap:anywhere}
.role-dialog::backdrop{background:rgb(0 0 0 / .65)}
.role-dialog form{display:grid;gap:14px;grid-template-columns:minmax(0,1fr)}
.role-dialog :is(h2,p){margin:0}
.role-dialog details{max-height:25vh;overflow:auto}
.role-dialog summary{cursor:pointer;color:var(--accent)}
#confirmRoleError{color:var(--bad)}
#confirmRoleError:empty{display:none}
.role-address-head button{margin-left:auto}
</style>
<script src="/assets/nct-session.js"></script></head><body><header><strong>NCT</strong> · Network Correlation &amp; Triage</header><main>


<div class="notice" data-guide-heading="Collection boundaries" data-guide-note="Exact-scope collection gate active. Context, safety, and visibility stay separate. This page does not grant permission to scan or collect from a device. Every new Nmap or live device collection retains the reviewed active scope; Saved Network associations remain optional reusable context and must match it. Historical evidence can remain Unknown or unscoped. Automatic evidence summaries never change scope, authorize contact, or prove complete coverage."><strong>Collect only with authorization.</strong> New collections use the reviewed active scope and Global No-Strike. Changing the view grants no permission.</div>
<section class="panel" id="missionScopePanel"><h2>Review an existing network</h2><p>Start with saved evidence. Check the Network Scope and observation dates before drawing conclusions. These links do not start a collection.</p><div class="actions"><a href="/analysis#networkOverview">Review saved network</a><a href="/settings/mission-environment#observedCoveragePanel">See coverage gaps</a><a href="/evidence-library">Find original evidence</a></div><div class="step">Step 1</div><h2>Network Scope</h2><p data-guide-heading="Choosing a scope" data-guide-note="Create and manage the stable network contexts used by this installation, then choose the one active context retained by new Nmap scans and live device collections. Several Saved Networks can belong to one scope. Create separate scopes only when an address can mean different systems in isolated or overlapping environments.">Choose the active scope for new collections. Use separate scopes when the same address can mean different systems.</p>
<div class="grid"><div class="setup-card"><h3 id="scopeIdentityTitle">Create a Network Scope</h3><form id="scopeIdentityForm"><input id="identityScopeId" type="hidden"><input id="identityScopeVersion" type="hidden"><label>Scope name<input id="identityScopeLabel" maxlength="100" required placeholder="Example: Home network"></label><label>Description<textarea id="identityScopeDescription" maxlength="500" placeholder="Location, owner, mission, or boundary that makes this context distinct"></textarea></label><label id="identityScopeReasonLabel" hidden>Reason for change<input id="identityScopeReason" maxlength="500" placeholder="Why is this scope changing?"></label><div class="actions"><button class="primary" id="saveIdentityScope" type="submit">Create scope</button><button id="clearIdentityScope" type="button">Clear</button><button id="archiveIdentityScope" type="button" hidden>Archive</button></div></form><p id="identityScopeStatus" role="status" aria-live="polite"></p></div>
<div class="setup-card"><h3>Active collection scope</h3><p>Every new active collection retains this reviewed context. NCT does not infer it from an address, CIDR, filename, or earlier evidence.</p><label>Active Network Scope<select id="safetyScope"><option value="">Choose a scope</option></select></label><div id="safetyRecorded" class="recorded" hidden></div><span class="muted" id="safetyRevision"></span></div></div>
<div class="editor"><div class="actions"><h3>Registered Network Scopes</h3><label><span><input id="showArchivedScopes" type="checkbox"> Show archived</span></label></div><div id="scopeIdentityList" class="scope-list"><p>Loading scopes…</p></div><ol id="scopeIdentityHistory" class="history"><li>Select a scope to inspect its history.</li></ol></div></section>
<section class="panel" id="noStrikePanel"><div class="step">Step 2</div><h2>Global No-Strike and collection review</h2><p data-guide-heading="Exclusion formats" data-guide-note="IPv4 addresses and CIDR ranges NCT must not contact during active collection. Enter one item per line. Broad ranges such as 10.0.0.0/8 are supported. Review this complete list together with the active Network Scope before NCT plans active contact.">Enter one IPv4 address or CIDR per line. These exclusions apply to all active collections.</p>
<div id="noStrikeScopeContext" class="readonly"></div><p><a href="/settings/mission-environment#missionScopePanel">Review Network Scope</a></p>
<label>Add addresses or CIDRs<textarea id="safetyEntries" placeholder="10.0.0.0/8&#10;192.0.2.25"></textarea></label><button id="safetyAdd" type="button">Add exclusions</button><div id="safetyNoStrikeList"></div><div id="safetyReadiness" class="readiness">Loading collection planning readiness…</div><label id="safetyEmptyRow" class="empty-review" hidden><input id="safetyEmpty" type="checkbox"><span>For this review, I confirm that no Global No-Strike exclusions are currently required.</span></label><label>Reason for this review<textarea id="safetyReason" maxlength="500" placeholder="Example: Initial review for this environment"></textarea></label><div class="actions"><button class="primary" id="safetyRecord" type="button">Record Mission Environment review</button></div><p id="safetyStatus" role="status" aria-live="polite"></p>
<details class="setup-card" id="limitPreview" data-guide-context hidden>
<summary data-guide-heading="Preview scan limits" data-guide-note="Before upgrading, compare proposed IPv4 ranges against the saved queue. Save a comparison first. Approval applies only at the next compatible upgrade.">Preview scan limits before upgrade</summary>
<p>Enter proposed allowed ranges by scope. This comparison changes nothing.</p>
<form id="limitForm">
<div id="limitScopes"></div>
<div class="actions"><button type="button" id="addLimitScope">Add another scope</button><button type="submit" id="compareLimits">Compare saved work</button></div>
</form>
<p id="limitStatus" role="status" aria-live="polite"></p><div id="limitResults"></div>
<div class="actions"><button type="button" id="saveLimitReview" hidden>Save comparison only</button>
<button type="button" id="readLimitReview">Check latest saved review</button></div>
<div id="savedLimitReview" role="status" aria-live="polite"></div>
<button type="button" id="readDecision">Review approval and exceptions</button>
<div id="limitDecision" role="status" aria-live="polite" style="overflow-wrap:anywhere"></div>
</details>
</section><section class="panel" id="toolPanel"><h2>Available tools and access</h2><p data-guide-heading="Automatic tool checks" data-guide-note="NCT automatically reports the installed Nmap version and its own bundled Device Configuration capability. Availability never means an active scan is authorized. Record access-path notes for these and the reviewed availability and versions of external tools without entering passwords, tokens, or keys.">Review detected tools and record any additional tools available to the team.</p><div id="tools" class="tool-grid"><p>Loading…</p></div>
<div id="toolEditor" class="editor" hidden><h3 id="toolTitle">Edit tool</h3><p id="toolRuntimeStatus" class="readonly" hidden></p><form id="toolForm"><input id="toolKey" type="hidden"><input id="toolVersion" type="hidden"><div class="grid">
<label>Availability<select id="availability"><option value="unknown">Unknown / unconfigured</option><option value="available">Available</option><option value="unavailable">Unavailable</option></select></label>
<label>Installed or supported version<input id="versionText" maxlength="120" placeholder="Example: 4.6.0"></label>
<label>Access method (omit passwords, tokens and keys)<input id="accessMethod" maxlength="500" placeholder="Example: analyst workstation web interface"></label>
<label>Reason for change<input id="toolReason" maxlength="500" required placeholder="Why is this declaration correct?"></label></div>
<label>Notes<textarea id="toolNotes" maxlength="1000" placeholder="Roles, request process, or operational limits. Do not enter credentials."></textarea></label>
<div class="actions"><button class="primary" id="saveTool" type="submit">Save tool declaration</button><button id="cancelTool" type="button">Close</button></div></form><ol id="toolHistory" class="history"></ol></div></section>
<section class="panel" id="observedCoveragePanel"><h2>Networks, Devices, and Visibility</h2><p data-guide-heading="Reading coverage counts" data-guide-note="This table automatically updates unique reported-address counts, reporting network devices, and visibility from retained Nmap results, device interface evidence, and Arkime records. Individual IPs contribute to counts but do not become rows. A blind spot means current evidence cannot support a conclusion; it does not prove absence.">Review saved addresses by network. A count does not prove every address was checked.</p>{OWNERSHIP_PANEL}<div class="table-wrap" data-nct-table-mode="contained" data-nct-guide-mode="contained" data-nct-narrow-mode="contained" role="region" tabindex="0" aria-label="Networks, Devices, and Visibility table" data-nct-reflow="actions"><table class="observed-table"><thead><tr><th>Scope</th><th>Saved Network</th><th>CIDR range / ownership</th><th>Reported addresses</th><th>Network devices</th><th>Visibility and blind spots</th><th>Latest retained evidence</th></tr></thead><tbody id="observedRows"><tr><td colspan="7">Loading retained evidence summary…</td></tr></tbody></table></div><p id="observedNote" class="section-note muted"></p></section>
<section class="panel" id="specialDeviceRolesPanel"><div class="actions"><h2>Special Device Roles</h2><button id="refreshRoleEvidence" type="button">Refresh retained evidence</button><span id="roleEvidenceStatus" class="muted"></span></div>
<p data-guide-heading="Which roles appear on Map" data-guide-note="Review saved roles and possible matches from retained evidence. Choose a scope to narrow the results or record a role. Only saved declarations appear on the Network Map with a short role label such as DC, DNS or NTP.">Choose a scope to review possible matches. Only saved roles appear on the <a href="/network-map">Network Map</a>.</p>
<label>Network Scope<select id="roleScope" required><option value="">Choose a scope</option></select></label>
<dialog class="role-dialog" id="draftScopeDialog" aria-labelledby="draftScopeTitle"><form id="draftScopeForm">
<h2 id="draftScopeTitle">Choose a scope</h2>
<label>Network Scope<select id="draftScope" required></select></label>
<div class="actions"><button type="submit" class="primary">Start draft</button><button type="button" id="cancelDraftScope">Cancel</button></div>
</form></dialog>
<dialog class="role-dialog" id="confirmRoleDialog" aria-labelledby="confirmRoleTitle"><form id="confirmRoleForm">
<h2 id="confirmRoleTitle">Confirm device role</h2>
<strong id="confirmRoleIdentity"></strong>
<div><p id="confirmRoleSignals"></p><p class="muted" id="confirmRoleWhy"></p></div>
<details id="confirmRoleSources"><summary>Review supporting evidence</summary><div id="confirmRoleLinks"></div></details>
<p>Save only if the mission partner has verified this role. The Network Map will show the saved role on the device. Observed ports and services stay separate.</p>
<label>Service or server name (optional)<input id="confirmRoleLabel" maxlength="120"></label>
<label>How was this role verified?<input id="confirmRoleReason" required maxlength="500" placeholder="Who confirmed it and how?" autocomplete="off"></label>
<p id="confirmRoleError" role="alert"></p>
<div class="actions"><button type="submit" class="primary" id="confirmRoleSave">Confirm and save role</button><button type="button" id="cancelConfirmRole">Cancel</button></div>
</form></dialog>
<div class="actions"><h3>Recognized services and roles</h3><button type="button" id="newPartnerServer" hidden>Add mission partner server</button><button type="button" id="chooseRole">Go to role catalog</button></div>
<p id="roleReviewSummary" tabindex="-1" class="muted" role="status"></p>
<p class="section-note" data-guide-heading="Shared addresses" data-guide-note="Addresses are grouped within one scope. A shared address can represent several devices. Compare saved roles with destination traffic under Arkime → Port utilization by destination IP after choosing a retained Sessions source.">A shared address can represent more than one device. Check its evidence before assigning a role.</p>
<div id="roleConfirmation" tabindex="-1" role="status" hidden><strong></strong> <a href="/network-map">Open Network Map</a></div>
<div id="roleReview" class="role-addresses"></div>
<div class="actions" id="roleReviewPages" hidden><button type="button" id="roleBack">Previous results</button><button type="button" id="roleMore">Next results</button></div>
<details class="role-catalog" id="roleComparison"><summary>Saved role declarations and evidence comparison</summary><div class="role-catalog-body">
<p>Use Review or edit to update a saved address. A possible match is a lead for review. It does not prove a role or create a Map marker.</p>
<small>On smaller screens scroll the table sideways to review all roles.</small><div class="table-wrap role-table-wrap" data-nct-table-mode="contained" data-nct-guide-mode="contained" data-nct-narrow-mode="contained" role="region" tabindex="0" aria-label="Mission Partner Identified roles and possible evidence matches table"><table class="role-table"><thead><tr><th>Role and scope</th><th>Mission Partner Identified IPs</th><th>Declared ports and services</th><th>Evidence for declared devices</th><th>Possible matches shown by evidence</th><th>Observed ports and services</th><th>Why the possible match is shown</th></tr></thead><tbody id="roleRows"><tr><td colspan="7">Loading special device roles…</td></tr></tbody></table></div><p class="section-note muted">Possible matches are same-scope investigation leads recognized from retained evidence. They are not recommendations, live validation, or automatic role assignments. The Map identifies only active mission-partner declarations.</p>
</div></details>
<p data-guide-heading="Multiple roles" data-guide-note="One role can contain primary, alternate, and backup IP addresses, and one IP can have several roles. Each address remains a separate declaration. NCT does not test the live device or authorize collection.">Save each address separately. An address can have several roles.</p>
<details id="roleCatalog" class="role-catalog" open><summary>Common network and server roles · <span id="roleCatalogSummary">choose a scope</span></summary><div class="role-catalog-body"><p data-guide-heading="Starting a declaration" data-guide-note="Choose a role to start a draft. This only fills the declaration form; it does not save, validate, or assign a role. Typical ports are examples only and are never copied into the mission-partner fields.">Choose a role to fill a draft. Nothing is assigned until you save.</p><p class="section-note" id="roleCatalogHelp"></p><div id="roleCatalogGrid" class="role-catalog-grid" aria-live="polite"></div><p class="section-note muted" data-guide-heading="Possible matches" data-guide-note="Possible matches are retained-evidence investigation leads in the selected scope. They are not live validation, recommendations, authorization, proof of a device function, or automatic assignments.">Possible matches need review. They do not authorize collection.</p></div></details>
<p id="roleDraftState" class="role-draft" role="status" aria-live="polite">No role draft selected. Choose a common role above, or use Other mission-specific role.</p>
<form id="roleForm" class="role-form"><input id="roleId" type="hidden"><input id="roleVersion" type="hidden" value="0"><input id="roleKey" type="hidden"><label class="wide" id="customRoleLabel" hidden>Mission-specific function name<input id="customRole" maxlength="120" placeholder="Example: Logistics application"></label><span class="wide muted" id="customRoleHelp" hidden>Give each custom function a name. Save servers separately for different ports or names. NCT looks for other addresses in this scope with matching open services or traffic to these destination ports. Review possible matches above.</span><label class="wide">Mission Partner Identified IP addresses<textarea id="roleAddresses" required placeholder="One IPv4 or IPv6 address per line&#10;10.50.15.10&#10;10.50.15.11"></textarea></label>
<div class="wide" id="rolePortEditor">
<strong id="rolePortTitle">Partner-identified ports and services <span class="muted">(optional)</span></strong>
<p class="section-note muted">Paste spreadsheet rows into an empty port cell or press Enter to move down. Names without ports stay unpaired.</p>
<div class="role-port-tools"><label>Service or server name (optional)<input id="roleDeviceLabel" maxlength="120" placeholder="Add a name for this role"></label><button type="button" id="addRolePort">+ Add row</button></div>
<div class="table-wrap" data-nct-table-mode="contained" data-nct-guide-mode="contained" data-nct-narrow-mode="contained" role="region" aria-labelledby="rolePortTitle" tabindex="0">
<table id="rolePortTable" aria-labelledby="rolePortTitle"><thead><tr><th scope="col">Port</th><th scope="col">Protocol</th><th scope="col">Service name (optional)</th><th scope="col">Action</th></tr></thead>
<tbody id="rolePortRows"></tbody></table></div>
<template id="rolePortRow"><tr><td><input aria-label="Port" inputmode="numeric" maxlength="5" placeholder="443"></td><td><select aria-label="Protocol"><option value="">Choose</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="sctp">SCTP</option></select></td><td><input aria-label="Service name" maxlength="80" placeholder="Add a name"></td><td><button type="button">Remove</button></td></tr></template>
<p id="rolePortMessage" role="status"></p></div><label class="wide">Reason for declaration<input id="roleReason" maxlength="500" required placeholder="Who identified this role and why is the entry being recorded?"></label><div class="actions wide"><button class="primary" id="saveRole" type="submit">Record role for these addresses</button><button id="cancelRole" type="button" hidden>Cancel edit</button></div></form><p id="roleStatus" role="status" aria-live="polite"></p>
<div class="actions" id="roleSavedActions" hidden><button id="reviewSavedRole" type="button">Review saved roles</button><a href="/network-map">Open Network Map</a></div></section>
<section class="panel" id="coveragePanel"><h2>Reviewed coverage declarations</h2><p data-guide-heading="Recorded tool coverage" data-guide-note="These are administrator-recorded descriptions, separate from the automatic evidence summary in Networks, Devices and Visibility. Unknown means no reviewed answer. It does not mean zero, unavailable, prohibited, or healthy.">These descriptions are entered by administrators. They do not verify tool availability.</p>
<div class="table-wrap" data-nct-table-mode="contained" role="region" tabindex="0" aria-label="Mission environment coverage table"><table><thead><tr><th>Network Scope</th><th>Nmap evidence</th><th>Nmap authorization</th><th>Arkime</th><th>Kibana</th><th>Configuration</th><th>Blind spots</th><th>Action</th></tr></thead><tbody id="scopeRows"><tr><td colspan="8">Loading…</td></tr></tbody></table></div>
<div class="actions pager"><span id="pageSummary" class="muted"></span><span class="actions"><button id="previous">Previous</button><button id="next">Next</button></span></div>
<div id="scopeEditor" class="editor" hidden><h3 id="scopeTitle">Edit scope coverage</h3><p class="muted">This records reviewed conditions and does not assign evidence or start a scan. Prohibited blocks later Nmap collection only after an analyst selects a Saved Network in this exact scope and the server rechecks this declaration.</p><form id="scopeForm"><input id="scopeId" type="hidden"><input id="scopeVersion" type="hidden"><div class="grid">
<label>Nmap evidence coverage<select id="nmapCoverage"></select></label><label>Nmap authorization<select id="nmapAuthorization"><option value="unknown">Unknown</option><option value="authorized">Authorized (recorded description)</option><option value="prohibited">Prohibited (blocks exact reviewed scope)</option></select></label>
<label>Arkime coverage<select id="arkimeCoverage"></select></label><label>Kibana / Elastic coverage<select id="kibanaCoverage"></select></label>
<label>Configuration coverage<select id="configCoverage"></select></label><label>Device evidence detail<select id="deviceEvidence"><option value="unknown">Unknown</option><option value="full_configuration">Full configuration</option><option value="partial_configuration">Partial configuration</option><option value="command_output_only">Command output only</option><option value="analyst_known_manual">Analyst-known / manual</option><option value="unavailable">Unavailable</option></select></label></div>
<fieldset><legend>Known blind spots</legend><div id="blindSpots" class="checks"></div><p id="prohibitedNote" class="derived" hidden>Active scan prohibited will be shown automatically from the Nmap authorization selection.</p></fieldset>
<label>Notes<textarea id="scopeNotes" maxlength="1000" placeholder="Describe boundaries, gaps, or how this was verified. Do not enter credentials."></textarea></label>
<label>Reason for change<input id="scopeReason" maxlength="500" required placeholder="Why is this coverage declaration correct?"></label>
<div class="actions"><button class="primary" id="saveScope" type="submit">Save scope coverage</button><button id="cancelScope" type="button">Close</button></div></form><ol id="scopeHistory" class="history"></ol></div></section>
<p id="status" class="status" role="status" aria-live="polite"></p></main>
{OWNERSHIP_LABELS}<script>(()=>{
const $=id=>document.getElementById(id);const coverage=[['unknown','Unknown'],['available','Available'],['partial','Partial'],['unavailable','Unavailable']];
const flags=[['no_passive_coverage','No passive coverage'],['missing_configuration','Missing configuration'],['unknown_nat','Unknown NAT'],['partial_route_knowledge','Partial route knowledge'],['telemetry_gap','Telemetry gap'],['stale_evidence','Stale evidence'],['unsupported_parser_field_mapping','Unsupported parser or field mapping']];
let state={tools:[],scopes:[],scope_total:0,observed_networks:[],special_device_roles:[],special_role_definitions:[],special_role_catalog:[],can_edit:false},safety=null,scopeRecords=[],selectedScopeRecord=null,offset=0,limit=100;
function options(select){select.replaceChildren(...coverage.map(([value,label])=>{const option=document.createElement('option');option.value=value;option.textContent=label;return option}))}
for(const id of ['nmapCoverage','arkimeCoverage','kibanaCoverage','configCoverage'])options($(id));
for(const [value,label] of flags){const wrap=document.createElement('label'),input=document.createElement('input');input.type='checkbox';input.value=value;wrap.append(input,document.createTextNode(label));$('blindSpots').append(wrap)}
async function api(url,options={}){const response=await fetch(url,{credentials:'same-origin',...options});let data={};try{data=await response.json()}catch(_){}if(!response.ok)throw Error(typeof data.detail==='string'?data.detail:'Request failed');return data}
function setStatus(message,bad=false){$('status').textContent=message;$('status').className='status '+(bad?'bad':'')}
function label(value){return String(value||'unknown').replaceAll('_',' ')}
function badge(value){const span=document.createElement('span');span.className='badge '+value;span.textContent=label(value);return span}
function lines(value){return String(value||'').split(/\r?\n|,/).map(item=>item.trim()).filter(Boolean)}
function updateNoStrikeScopeContext(){const scope=state.scopes.find(item=>item.scope_id===$('safetyScope').value);$('noStrikeScopeContext').textContent=scope?`Active collection scope selected for this review: ${scope.scope_label}.`:'No active Network Scope is selected. Complete Network Scope before recording this review.'}
function renderSafety(){const scopeSelect=$('safetyScope'),priorSelectedScope=scopeSelect.value,prompt=document.createElement('option');prompt.value='';prompt.textContent='Choose a scope';scopeSelect.replaceChildren(prompt,...state.scopes.map(item=>{const option=document.createElement('option');option.value=item.scope_id;option.textContent=item.scope_label;return option}));const selected=safety?.scope?.scope_id||safety?.review?.scope_id||(state.scopes.some(item=>item.scope_id===priorSelectedScope)?priorSelectedScope:'');if(selected)scopeSelect.value=selected;const entries=safety?.no_strike?.entries||[];$('safetyNoStrikeList').replaceChildren();if(!entries.length){const p=document.createElement('p');p.className='muted';p.textContent='No shared exclusions are recorded.';$('safetyNoStrikeList').append(p)}for(const entry of entries){const row=document.createElement('div'),code=document.createElement('code'),button=document.createElement('button');row.className='entry';code.textContent=entry;button.type='button';button.textContent='Remove';button.disabled=!state.can_edit;button.onclick=()=>removeSafetyEntry(entry);row.append(code,button);$('safetyNoStrikeList').append(row)}const missing=safety?.missing_checks||[];$('safetyReadiness').className='readiness '+(safety?.ready?'good':'bad');$('safetyReadiness').replaceChildren();const strong=document.createElement('strong');strong.textContent=safety?.message||'Collection planning readiness is unavailable.';$('safetyReadiness').append(strong);if(missing.length){const list=document.createElement('ul');for(const item of missing){const li=document.createElement('li');li.textContent=item;list.append(li)}$('safetyReadiness').append(list)}$('safetyEmptyRow').hidden=Boolean(entries.length);$('safetyEmpty').checked=Boolean(!entries.length&&safety?.review?.empty_no_strike_reviewed);$('safetyEmpty').disabled=!state.can_edit;scopeSelect.disabled=!state.can_edit;$('safetyEntries').disabled=!state.can_edit;$('safetyAdd').disabled=!state.can_edit;$('safetyReason').disabled=!state.can_edit;$('safetyRecord').disabled=!state.can_edit;const review=safety?.review;$('safetyRecorded').hidden=!review;if(review){$('safetyRecorded').textContent=`Recorded review ${review.revision}: ${safety?.scope?.label||review.scope_id}; Global No-Strike ${entries.length?`${entries.length} exclusion${entries.length===1?'':'s'}`:review.empty_no_strike_reviewed?'none required — explicitly reviewed':'empty but not confirmed'}; ${review.reason}; ${review.reviewed_by} at ${new Date(review.reviewed_at).toLocaleString()}.`}$('safetyRevision').textContent=review?`Review ${review.revision}`:'No review recorded';updateNoStrikeScopeContext()}
// Each editor owns its latest request, even if the same record is reopened.
const historyRequests=new WeakMap();
let identityRevision=0;
async function readHistory(root,url){
  const request={};
  historyRequests.set(root,request);
  const message=document.createElement('li');
  message.textContent='Loading history…';
  root.replaceChildren(message);
  try{
    const data=await api(url);
    if(historyRequests.get(root)!==request)return null;
    root.replaceChildren();
    return data;
  }catch(error){
    if(historyRequests.get(root)===request)message.textContent='History could not be loaded. '+error.message;
    return null;
  }
}
function resetScopeIdentity(){identityRevision++;historyRequests.delete($('scopeIdentityHistory'));$('identityScopeStatus').textContent='';selectedScopeRecord=null;$('scopeIdentityForm').reset();$('identityScopeId').value='';$('identityScopeVersion').value='';$('scopeIdentityTitle').textContent='Create a Network Scope';$('saveIdentityScope').textContent='Create scope';$('saveIdentityScope').disabled=!state.can_edit;$('identityScopeReasonLabel').hidden=true;$('identityScopeReason').required=false;$('archiveIdentityScope').hidden=true;$('scopeIdentityHistory').innerHTML='<li>Select a scope to inspect its history.</li>';renderScopeIdentities()}
function renderScopeIdentities(){const root=$('scopeIdentityList'),showArchived=$('showArchivedScopes').checked,records=scopeRecords.filter(item=>showArchived||item.active!==false);root.replaceChildren();if(!records.length){const p=document.createElement('p');p.className='muted';p.textContent='No Network Scopes match this view.';root.append(p);return}const activeId=safety?.scope?.scope_id||safety?.review?.scope_id||'';for(const item of records){const card=document.createElement('article'),title=document.createElement('strong'),description=document.createElement('p'),button=document.createElement('button');title.textContent=`${item.label||item.scope_label}${item.scope_id===activeId?' · active collection scope':''}${item.active===false?' · archived':''}`;description.textContent=item.description||'No description recorded.';button.type='button';button.textContent=state.can_edit?'Manage':'Read only';button.disabled=!state.can_edit;button.onclick=()=>selectScopeIdentity(item.scope_id);card.append(title,description,button);root.append(card)}}
async function selectScopeIdentity(scopeId){const item=scopeRecords.find(record=>record.scope_id===scopeId);if(!item||!state.can_edit)return;identityRevision++;$('identityScopeStatus').textContent='';selectedScopeRecord=item;$('identityScopeId').value=item.scope_id;$('identityScopeVersion').value=item.version;$('identityScopeLabel').value=item.label;$('identityScopeDescription').value=item.description||'';$('identityScopeReason').value='';$('scopeIdentityTitle').textContent=item.active===false?'Archived Network Scope':'Edit Network Scope';$('saveIdentityScope').textContent='Save changes';$('saveIdentityScope').disabled=item.active===false;$('identityScopeReasonLabel').hidden=false;$('identityScopeReason').required=true;$('archiveIdentityScope').hidden=item.active===false;const history=$('scopeIdentityHistory');
  $('scopeIdentityForm').scrollIntoView({behavior:'smooth',block:'nearest'});
  const events=await readHistory(history,`/api/network-scopes/${encodeURIComponent(scopeId)}/history`);
  if(!events)return;
  if(!events.length)history.innerHTML='<li>No saved changes yet.</li>';
  for(const event of [...events].reverse()){
    const row=document.createElement('li'),title=document.createElement('strong'),detail=document.createElement('div');
    const before=event.before?.label,after=event.after?.label;
    const action={created:'Created',updated:'Updated',archived:'Archived',migrated:'Migrated'}[event.event]||event.event;
    title.textContent=before&&after&&before!==after?`Renamed ${before} → ${after}`:action+(after?' · '+after:'');
    detail.className='muted';
    detail.textContent=`Version ${event.new_version} · ${event.actor} · ${new Date(event.recorded_at).toLocaleString()} · ${event.reason}`;
    row.append(title,detail);history.append(row);
  }
}
async function loadScopeRecords(page){
  if(page.can_edit)return api('/api/network-scopes?include_archived=true');
  return (page.scopes||[]).map(item=>({scope_id:item.scope_id,label:item.scope_label,description:'',version:item.network_scope_version,active:true}));
}
async function saveScopeIdentity(event){event.preventDefault();if(!state.can_edit)return;const label=$('identityScopeLabel').value.trim(),description=$('identityScopeDescription').value.trim(),reason=$('identityScopeReason').value.trim();if(!label){$('identityScopeStatus').textContent='Enter a recognizable scope name.';return}const revision=identityRevision,editing=Boolean(selectedScopeRecord);try{let saved;if(selectedScopeRecord){if(!reason){$('identityScopeStatus').textContent='Enter a reason for this change.';return}saved=await api(`/api/network-scopes/${encodeURIComponent(selectedScopeRecord.scope_id)}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_version:selectedScopeRecord.version,label,description,reason})})}else{saved=await api('/api/network-scopes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({label,description,reason:'Created through Mission Environment'})})}const message=editing?'Network Scope updated. Existing evidence identity was not changed.':'Network Scope created. Choose it as the active collection scope when this installation should use it.';await load();if(identityRevision!==revision)return;
  const opening=selectScopeIdentity(saved.scope_id);
  if(identityRevision===revision+1)$('identityScopeStatus').textContent=message;
  await opening;
}catch(error){if(identityRevision===revision)$('identityScopeStatus').textContent=error.message}}
async function archiveScopeIdentity(){if(!selectedScopeRecord||!state.can_edit)return;const reason=$('identityScopeReason').value.trim();if(!reason){$('identityScopeStatus').textContent='Enter a reason before archiving this scope.';return}if(!confirm(`Archive ${selectedScopeRecord.label}? Existing evidence and history remain, but new collection cannot use it.`))return;const revision=identityRevision;try{await api(`/api/network-scopes/${encodeURIComponent(selectedScopeRecord.scope_id)}/archive`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_version:selectedScopeRecord.version,reason})});if(identityRevision===revision){$('showArchivedScopes').checked=true;resetScopeIdentity();$('identityScopeStatus').textContent='Network Scope archived. Existing evidence and history remain retained.'}await load()}catch(error){if(identityRevision===revision)$('identityScopeStatus').textContent=error.message}}async function addSafetyEntries(){const entries=lines($('safetyEntries').value);if(!entries.length){$('safetyStatus').textContent='Enter at least one IPv4 address or CIDR.';return}try{await api('/api/safety/no-strike',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({entries,changed_by:'mission-environment'})});$('safetyEntries').value='';$('safetyStatus').textContent='Global No-Strike updated. Record the Mission Environment review after checking the full list.';safety=await api('/api/collection-safety-setup');renderSafety()}catch(error){$('safetyStatus').textContent=error.message}}
async function removeSafetyEntry(entry){if(!confirm(`Remove ${entry} from the installation-wide Global No-Strike list? The review will become stale.`))return;try{const challenge=await api('/api/safety/no-strike/remove-challenge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify([entry])});await api('/api/safety/no-strike/remove',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({entries:[entry],changed_by:'mission-environment',confirmation:challenge.challenge})});$('safetyStatus').textContent='Exclusion removed. Review and record Mission Environment again.';safety=await api('/api/collection-safety-setup');renderSafety()}catch(error){$('safetyStatus').textContent=error.message}}
async function recordSafety(){const scope=state.scopes.find(item=>item.scope_id===$('safetyScope').value),reason=$('safetyReason').value.trim();if(!scope){$('safetyStatus').textContent='Complete Network Scope before recording this review.';return}if(!reason){$('safetyStatus').textContent='Enter a reason for this review.';return}try{safety=await api('/api/collection-safety-setup/reviews',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scope_id:scope.scope_id,expected_scope_version:Number(scope.network_scope_version),expected_no_strike_revision:Number(safety.no_strike.revision),empty_no_strike_reviewed:$('safetyEmpty').checked,reason})});$('safetyReason').value='';$('safetyStatus').textContent='Mission Environment review recorded.';renderSafety()}catch(error){$('safetyStatus').textContent=error.message;safety=await api('/api/collection-safety-setup');renderSafety()}}
{OWNERSHIP_EDITOR}
function renderObserved(){const body=$('observedRows'),headers=body.closest('table').tHead.rows[0].cells;body.replaceChildren();if(!state.observed_networks?.length){const row=document.createElement('tr'),cell=document.createElement('td');cell.colSpan=7;cell.textContent=state.scopes.length?'No scoped Saved Network or device-identified network ranges are available yet.':'Create a Network Scope to begin the Mission Environment.';row.append(cell);body.append(row)}for(const item of state.observed_networks||[]){const row=document.createElement('tr');const values=[item.scope_label,item.network_name||'Device-identified network',item.network,`${item.reported_address_count||0} unique reported address${item.reported_address_count===1?'':'es'}`];for(const value of values){const cell=document.createElement('td');cell.textContent=value;row.append(cell)}if(item.scope_id&&item.network){ownerCell(item,row.cells[2]);const review=document.createElement('a');review.className='inventory-review';review.href='/analysis?'+new URLSearchParams({inventoryScope:item.scope_id,inventorySubnet:item.network})+'#networkOverview';review.textContent='Review matching inventory group';review.setAttribute('aria-label','Review inventory for '+item.network+' in '+item.scope_label);row.cells[1].append(document.createElement('br'),review)}const devices=document.createElement('td'),deviceCount=document.createElement('strong'),deviceLinks=document.createElement('div');deviceLinks.className='source-links';deviceCount.textContent=`${item.network_device_count||0} network device${item.network_device_count===1?'':'s'} · ${item.device_collection_count||0} collection${item.device_collection_count===1?'':'s'}`;devices.append(deviceCount);for(const source of item.network_device_sources||[]){const link=document.createElement('a');link.href=source.source_url;link.textContent=`${source.label} · ${source.address||'address not reported'}`;deviceLinks.append(link)}if(!(item.network_device_sources||[]).length){const none=document.createElement('small');none.textContent='No retained device configuration source';deviceLinks.append(none)}devices.append(deviceLinks);row.append(devices);const visibility=document.createElement('td'),strong=document.createElement('strong'),sources=document.createElement('small'),list=document.createElement('ul');strong.textContent=item.visibility;sources.textContent=`Nmap ${item.nmap_address_count} · Device ${item.device_address_count} · Arkime ${item.arkime_address_count}`;list.className='limit-list';for(const limit of item.blind_spots||[]){const li=document.createElement('li');li.textContent=limit;list.append(li)}visibility.append(strong,sources,list);row.append(visibility);const latest=document.createElement('td');for(const [name,value] of [['Nmap',item.latest_nmap_at],['Device',item.latest_device_at],['Arkime',item.latest_arkime_at]]){const line=document.createElement('small');line.textContent=`${name}: ${value?new Date(value).toLocaleString():'none retained'}`;latest.append(line)}row.append(latest);Array.from(row.cells).forEach((cell,index)=>cell.dataset.label=headers[index].textContent);body.append(row)}const meta=state.observed_network_metadata||{},unmapped=Number(meta.unmapped_nmap_address_count||0)+Number(meta.unmapped_arkime_address_count||0);$('observedNote').textContent=`Automatic summary from retained metadata only. It makes no network contact and has no authorization effect.${unmapped?` ${unmapped} retained address observation${unmapped===1?' is':'s are'} outside a saved or device-identified range and therefore omitted from this network-level table.`:''}${meta.truncated?' The bounded display was truncated; use source workspaces for complete detail.':''}`}
function roleDefinition(key){return (state.special_role_definitions||[]).find(item=>item.role_key===key)}
function roleScopeOptions(){const select=$('roleScope'),current=select.value,prompt=document.createElement('option');prompt.value='';prompt.textContent='Choose a scope';select.replaceChildren(prompt,...state.scopes.map(item=>{const option=document.createElement('option');option.value=item.scope_id;option.textContent=item.scope_label;return option}));if(current&&[...select.options].some(option=>option.value===current))select.value=current;else if(state.scopes.length===1)select.value=state.scopes[0].scope_id}
function declaredRoleServices(item){
 return [...(item.declared_ports||[]).map(port=>[port,item.declared_port_names?.[port]].filter(Boolean).join(' · ')),
  ...(item.declared_services||[]).map(name=>name+' (port unknown)')];
}
function portError(field,message){
 $('rolePortMessage').textContent=message;field.focus();return null;
}
let roleDraftChanged=false;
$('roleForm').addEventListener('input',()=>{roleDraftChanged=true});
function canReplaceRoleDraft(){
 return !roleDraftChanged||confirm('Discard the unfinished role details? Cancel to keep editing them.');
}
function addRolePort(port='',protocol='',name='',after=null){
 const body=$('rolePortRows'),row=$('rolePortRow').content.firstElementChild.cloneNode(true);
 const [number,transport,label,remove]=row.querySelectorAll('input,select,button');
 number.value=port;transport.value=protocol;label.value=name;
 remove.onclick=()=>{
  const next=row.nextElementSibling||row.previousElementSibling;
  roleDraftChanged=true;row.remove();$('rolePortMessage').textContent='';
  (next?.querySelector('input')||addRolePort()).focus();
 };
 row.onkeydown=event=>{
  if(event.key!=='Enter'||event.isComposing||event.target.tagName!=='INPUT')return;
  event.preventDefault();
  const next=row.nextElementSibling||addRolePort().closest('tr');
  next.cells[event.target.closest('td').cellIndex].querySelector('input').focus();
 };
 number.onpaste=event=>{
  const text=event.clipboardData.getData('text/plain');
  if(!/[\t\n\r]/.test(text))return;
  event.preventDefault();
  if(number.value||transport.value||label.value)return portError(number,'Use an empty row to paste without replacing existing details.');
  const rows=text.trimEnd().split(/\r?\n/).filter(line=>line.trim()).map(line=>line.split('\t').map(cell=>cell.trim()));
  if(!rows.length||rows.length>50||rows.some(([n,p='',service='',...extra])=>
   extra.length||!/^[0-9]{1,5}$/.test(n)||+n<1||+n>65535||!/^(tcp|udp|sctp)$/i.test(p)||service.length>80)){
   return portError(number,'Paste up to 50 rows with a port from 1 to 65535, TCP, UDP or SCTP, and an optional name up to 80 characters.');
  }
  let anchor=row;
  for(const [n,p,service] of rows)anchor=addRolePort(n,p.toLowerCase(),service,anchor).closest('tr');
  roleDraftChanged=true;row.remove();$('rolePortMessage').textContent='';anchor.querySelector('input').focus();
 };
 if(after)after.after(row);else body.append(row);
 return number;
}
function loadRolePorts(item={}){
 $('rolePortRows').replaceChildren();$('rolePortMessage').textContent='';
 for(const key of item.declared_ports||[]){
  const [port,protocol]=key.split('/');addRolePort(port,protocol,item.declared_port_names?.[key]);
 }
 for(const name of item.declared_services||[])addRolePort('','',name);
 if(!$('rolePortRows').children.length)addRolePort();
}
function readRolePorts(){
 const declared_ports=[],declared_port_names={},declared_services=[];
 $('rolePortMessage').textContent='';
 for(const row of $('rolePortRows').rows){
  const [number,transport,label]=row.querySelectorAll('input,select');
  const value=number.value.trim(),name=label.value.trim();
  if(!value&&!transport.value){if(name)declared_services.push(name);continue}
  if(!/^[0-9]{1,5}$/.test(value)||+value<1||+value>65535)return portError(number,'Enter a port from 1 to 65535.');
  if(!transport.value)return portError(transport,'Choose TCP, UDP or SCTP for this port.');
  const key=Number(value)+'/'+transport.value;
  if(declared_ports.includes(key))return portError(number,'Remove the duplicate entry for '+key+'.');
  declared_ports.push(key);if(name)declared_port_names[key]=name;
 }
 if(declared_ports.length>50||declared_services.length>50)return portError($('addRolePort'),'Use up to 50 ports and 50 unpaired names per role.');
 return {declared_ports,declared_port_names,declared_services};
}
$('addRolePort').onclick=()=>addRolePort().focus();
loadRolePorts();
function showCustomRole(){
 const custom=$('roleKey').value==='other';
 $('customRoleHelp').hidden=$('customRoleLabel').hidden=!custom;
 $('customRole').required=custom;
}
$('newPartnerServer').onclick=()=>chooseDraftScope(roleDefinition('other'));
function appendRoleMatchSources(root,match){const sources=match.supporting_sources||[],wrap=document.createElement('div');wrap.className='source-links';if(!sources.length){const unavailable=document.createElement('small');unavailable.textContent='Exact supporting source is unavailable for this legacy result.';wrap.append(unavailable)}for(const source of sources){const line=document.createElement('div'),context=document.createElement('small'),link=document.createElement('a');context.textContent=`${source.source_kind||'Retained evidence'} · ${source.observed_at?new Date(source.observed_at).toLocaleString():'source time unavailable'}`;link.href=source.source_url;link.textContent=[source.label||'Open exact retained source',source.service_name,source.product].filter(Boolean).join(' · ');line.append(context,link);wrap.append(line)}if(match.supporting_sources_truncated){const limited=document.createElement('small');limited.textContent=`Showing ${sources.length} of ${match.supporting_source_count} exact supporting sources.`;wrap.append(limited)}root.append(wrap)}
$('reviewSavedRole').onclick=()=>{$('roleReviewSummary').focus();$('roleReviewSummary').scrollIntoView({block:'center'})};
function canStartRoleDraft(){return state.can_edit&&state.scopes.length>0&&!$('roleId').value}
function chooseDraftScope(definition){
 if(!canStartRoleDraft())return;
 if($('roleScope').value){
  if(!canReplaceRoleDraft())return;
  resetRoleForm();startRoleDraft(definition.role_key);return;
 }
 const dialog=$('draftScopeDialog'),select=$('draftScope'),snapshot=state;
 $('draftScopeTitle').textContent='Choose a scope for '+definition.label;
 select.replaceChildren(...Array.from($('roleScope').options,option=>option.cloneNode(true)));
 select.value='';
 $('cancelDraftScope').onclick=()=>dialog.close();
 $('draftScopeForm').onsubmit=event=>{
  event.preventDefault();dialog.close();
  if(snapshot!==state||!canStartRoleDraft()||!canReplaceRoleDraft())return;
  $('roleScope').value=select.value;
  resetRoleForm();startRoleDraft(definition.role_key);
 };
 dialog.showModal();
}
function renderRoleCatalog(){
 $('newPartnerServer').hidden=!state.can_edit||!roleDefinition('other');
 $('newPartnerServer').disabled=!canStartRoleDraft();
 $('roleCatalogHelp').textContent=!state.can_edit?'Read only. An administrator can record or confirm roles.':
  !state.scopes.length?'Create an active Network Scope to start a draft.':
  $('roleId').value?'Save or cancel your current edit before starting another role.':
  !$('roleScope').value?'Select Use this role to choose a scope and start a draft.':'';
 const root=$('roleCatalogGrid'),scopeId=$('roleScope').value,selected=$('roleKey').value,roles=(state.special_device_roles||[]).filter(item=>item.scope_id===scopeId),catalog=state.special_role_catalog||[];root.replaceChildren();const addresses=new Set(roles.map(item=>item.address)),groups=new Set(roles.map(item=>`${item.role_key}|${item.custom_role||''}`));$('roleCatalogSummary').textContent=scopeId?`${groups.size} recorded role group${groups.size===1?'':'s'} · ${addresses.size} declared address${addresses.size===1?'':'es'}`:'choose a scope';for(const definition of state.special_role_definitions||[]){const card=document.createElement('article'),title=document.createElement('h3'),description=document.createElement('p'),ports=document.createElement('small'),declared=document.createElement('strong'),matches=document.createElement('div'),button=document.createElement('button');const row=catalog.find(item=>item.scope_id===scopeId&&item.role_key===definition.role_key),roleAddresses=new Set(roles.filter(item=>item.role_key===definition.role_key).map(item=>item.address));card.className='role-catalog-card'+(selected===definition.role_key?' selected':'');title.textContent=definition.label;description.textContent=definition.description;ports.textContent=`Typical ports (examples only): ${(definition.typical_ports||[]).length?definition.typical_ports.join(', '):'No reliable generic port rule'}`;declared.textContent=scopeId?`Mission-partner declarations in this scope: ${roleAddresses.size} distinct address${roleAddresses.size===1?'':'es'}`:'Mission-partner declarations: choose a scope';matches.textContent=scopeId?(definition.assessment_support==='declaration_only'?'Possible matches in retained evidence: not assessed from generic ports':`Possible matches in retained evidence: ${row?.possible_match_count||0}`):'Possible matches in retained evidence: choose a scope';if(row?.possible_matches?.length){const details=document.createElement('details'),summary=document.createElement('summary');details.className='role-catalog-evidence';summary.textContent=`Review ${row.possible_matches.length}${row.possible_matches_truncated?' of '+row.possible_match_count:''} retained-evidence match${row.possible_match_count===1?'':'es'}`;details.append(summary);for(const match of row.possible_matches){const item=document.createElement('div'),identity=document.createElement('code'),scope=document.createElement('small'),signals=document.createElement('small'),when=document.createElement('small');item.className='role-catalog-match';identity.textContent=match.address;scope.textContent=`Scope: ${match.scope_label||row.scope_label}`;signals.textContent=roleSignals(match);when.textContent=`Latest retained evidence: ${match.latest_evidence_at?new Date(match.latest_evidence_at).toLocaleString():'time not available'}`;item.append(identity,scope,signals,when);appendRoleMatchSources(item,match);appendConfirmRole(item,row,match);details.append(item)}card.append(details)}button.type='button';button.textContent='Use this role';button.disabled=!canStartRoleDraft();button.setAttribute('aria-pressed',String(selected===definition.role_key));button.onclick=()=>chooseDraftScope(definition);card.prepend(title,description,ports,declared,matches);card.append(button);root.append(card)}}
function startRoleDraft(roleKey){if(!$('roleScope').value){$('roleDraftState').textContent='Choose a Network Scope before starting a role draft.';$('roleScope').focus();return}$('roleId').value='';$('roleVersion').value='0';$('roleKey').value=roleKey;$('customRole').value='';$('roleAddresses').disabled=false;$('saveRole').textContent='Record role for these addresses';$('cancelRole').hidden=false;$('cancelRole').textContent='Clear draft';const definition=roleDefinition(roleKey);$('roleDraftState').textContent=`Draft only — not saved. ${definition?.label||'Role'} selected for ${$('roleScope').selectedOptions[0]?.textContent||'the chosen scope'}. Complete the mission-partner fields below.`;showCustomRole();renderRoleCatalog();$('roleForm').scrollIntoView({behavior:'smooth',block:'nearest'});(roleKey==='other'?$('customRole'):$('roleAddresses')).focus()}
function resetRoleForm(){roleDraftChanged=false;const form=$('roleForm'),scope=$('roleScope').value;form.reset();loadRolePorts();$('roleId').value='';$('roleVersion').value='0';$('roleKey').value='';$('roleAddresses').disabled=false;$('saveRole').textContent='Record role for these addresses';$('cancelRole').hidden=true;$('cancelRole').textContent='Clear draft';roleScopeOptions();if(scope&&[...$('roleScope').options].some(option=>option.value===scope))$('roleScope').value=scope;form.querySelectorAll('input,textarea,button[type=submit]').forEach(node=>node.disabled=!state.can_edit);$('roleDraftState').textContent='No role draft selected. Choose a common role above, or use Other mission-specific role.';showCustomRole();renderRoles()}
function openRole(item){if(!canReplaceRoleDraft())return;roleDraftChanged=false;$('roleId').value=item.role_id;$('roleVersion').value=item.version;$('roleScope').value=item.scope_id;$('roleKey').value=item.role_key;$('customRole').value=item.custom_role||'';$('roleAddresses').value=item.address;$('roleAddresses').disabled=true;$('roleDeviceLabel').value=item.device_label||'';loadRolePorts(item);$('roleReason').value='';$('saveRole').textContent='Save this address declaration';$('cancelRole').hidden=false;$('cancelRole').textContent='Cancel edit';$('roleDraftState').textContent=`Editing saved declaration for ${item.role_label} at ${item.address}. Scope and address are locked. Cancel edit to review another scope.`;showCustomRole();renderRoles();$('roleForm').scrollIntoView({behavior:'smooth',block:'nearest'});$('roleReason').focus()}
async function retireRole(item){const reason=window.prompt(`Why should ${item.address} be retired from ${item.role_label}?`);if(reason===null)return;if(!reason.trim()){$('roleStatus').textContent='Enter a reason to retire the declaration.';return}try{await api(`/api/mission-environment/special-roles/${encodeURIComponent(item.role_id)}`,{method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_version:item.version,reason:reason.trim()})});$('roleStatus').textContent='Role declaration retired. Historical revisions remain retained.';await load()}catch(error){$('roleStatus').textContent=error.message}}
function roleCell(){const cell=document.createElement('td'),list=document.createElement('div');list.className='role-cell-list';cell.append(list);return [cell,list]}
function roleCard(){const card=document.createElement('article');card.className='role-cell-card';return card}
function emptyRoleCard(list,message){const card=roleCard();card.classList.add('role-empty');card.textContent=message;list.append(card)}
function inRoleScope(item){return !$('roleScope').value||item.scope_id===$('roleScope').value}
function roleSignals(match){
 const names=new Set(),ports=new Set();
 for(const s of match.supporting_sources||[]){
  if(s.source_kind!=='Nmap'||!s.port_protocol)continue;
  names.add([s.port_protocol,s.service_name,s.product].filter(Boolean).join(' · '));
  ports.add(s.port_protocol);
 }
 for(const port of match.service_matches||[])if(!ports.has(port))names.add(port);
 return [
  names.size?'Nmap '+[...names].join(', '):'',
  match.traffic_matches?.length?'Arkime '+match.traffic_matches.join(', '):'',
  (match.supporting_sources||[]).some(s=>s.source_kind==='Device configuration')?'Device configuration':''
 ].filter(Boolean).join(' · ')||'No matching signal in the reviewed evidence';
}
function createRoleDeclarations(payload){
 return api('/api/mission-environment/special-roles',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
}
function appendConfirmRole(root,definition,match){
 if(!state.can_edit||!definition.role_key||!match.address||!match.scope_id||match.scope_id!==definition.scope_id)return;
 const button=document.createElement('button');
 button.type='button';button.textContent='Review & confirm';
 button.onclick=()=>openRoleConfirmation(definition,match);
 root.append(button);
}
function openRoleConfirmation(definition,match){
 const snapshot=state,dialog=$('confirmRoleDialog'),form=$('confirmRoleForm'),error=$('confirmRoleError');
 const save=$('confirmRoleSave'),cancel=$('cancelConfirmRole'),links=$('confirmRoleLinks');
 const identity=[definition.role_label||definition.label,match.address,match.scope_label||match.scope_id].join(' · ');
 form.reset();error.textContent='';
 $('confirmRoleIdentity').textContent=identity;
 $('confirmRoleSignals').textContent=roleSignals(match);
 $('confirmRoleWhy').textContent=match.explanation||match.status_label;
 $('confirmRoleSources').open=false;links.replaceChildren();appendRoleMatchSources(links,match);
 for(const link of links.querySelectorAll('a')){link.target='_blank';link.rel='noopener'}
 cancel.onclick=()=>dialog.close();
 dialog.oncancel=event=>{if(save.disabled)event.preventDefault()};
 form.onsubmit=async event=>{
  event.preventDefault();
  if(save.disabled)return;
  if(snapshot!==state||!state.can_edit){error.textContent='The view changed. Close and review this match again.';return}
  const reason=$('confirmRoleReason').value.trim();
  if(!reason){error.textContent='Enter who verified this role and how.';$('confirmRoleReason').focus();return}
  save.disabled=cancel.disabled=true;error.textContent='';
  try{
   await createRoleDeclarations({scope_id:match.scope_id,addresses:[match.address],role_key:definition.role_key,
    custom_role:definition.custom_role||'',device_label:$('confirmRoleLabel').value.trim(),reason});
   dialog.close();
   const refreshed=await load(),notice=$('roleConfirmation');
   notice.querySelector('strong').textContent='Saved · '+identity+(refreshed?'':' · Refresh failed. Reload to see the saved role.');
   notice.hidden=false;notice.focus();notice.scrollIntoView({block:'center'});
  }catch(err){error.textContent=err.message}
  finally{save.disabled=cancel.disabled=false}
 };
 dialog.showModal();
}
function renderRoleReview(start){
 $('roleConfirmation').hidden=true;
 const size=8,saved=(state.special_device_roles||[]).filter(inRoleScope),catalog=(state.special_role_catalog||[]).filter(inRoleScope);
 const rows=saved.map(item=>({item,label:item.role_label,match:item.assessment,saved:true}));
 const custom=new Map();
 for(const role of saved){
  if(role.role_key!=='other'||!role.custom_role)continue;
  const key=JSON.stringify([role.scope_id,role.custom_role.toLowerCase()]);
  if(!custom.has(key))custom.set(key,role);
 }
 for(const role of custom.values())catalog.push({...role,label:role.role_label});
 for(const role of catalog)for(const item of role.possible_matches||[])rows.push({item,label:role.label,match:item,saved:false,definition:role});
 const groups=new Map();
 for(const row of rows){
  const key=JSON.stringify([row.item.scope_id,row.item.address]);
  if(!groups.has(key))groups.set(key,[]);
  groups.get(key).push(row);
 }
 const addresses=[...groups.values()],root=$('roleReview'),summary=$('roleReviewSummary');
 root.replaceChildren();
 const limited=state.special_role_metadata?.truncated||catalog.some(r=>r.possible_matches_truncated)||state.scope_total>state.scopes.length;
 summary.textContent=(rows.length?
  `${saved.length} saved roles · ${rows.length-saved.length} possible matches · Showing ${start+1}–${Math.min(start+size,addresses.length)} of ${addresses.length} scoped addresses`:
  'No saved roles or matching signals in this view. Check the scope and retained evidence.')+(limited?' Partial view. Scope or evidence limits apply.':'')+(state.can_edit?'':' Read only. An administrator can confirm a role.');
 for(const entries of addresses.slice(start,start+size)){
  const group=document.createElement('article'),heading=document.createElement('h3');
  const {address,scope_label}=entries[0].item;
  const savedCount=entries.filter(row=>row.saved).length;
  heading.textContent=[address,scope_label,savedCount>1?savedCount+' saved roles':''].filter(Boolean).join(' · ');
  group.className='role-address';group.append(heading);
  for(const {item,label,match,saved,definition} of entries){
  const card=document.createElement('div'),head=document.createElement('div'),status=document.createElement('strong'),role=document.createElement('strong'),signals=document.createElement('div');
  head.className='role-address-head';
  status.textContent=saved?'Saved role':'Possible match';role.textContent=label;
  head.append(status,role,document.createTextNode(item.device_label||''));
  if(!saved)appendConfirmRole(head,definition,item);
  signals.textContent=roleSignals(match);card.append(head,signals);
  if(saved&&(item.declared_ports?.length||item.declared_services?.length)){
   const declared=document.createElement('small');
   declared.textContent='Declared · '+declaredRoleServices(item).join(', ');
   card.append(declared);
  }
  const details=document.createElement('details'),title=document.createElement('summary'),explanation=document.createElement('p');
  title.textContent=match.status_label+' · Review evidence';explanation.textContent=match.explanation;
  details.append(title,explanation);
  if(match.supporting_sources?.length)appendRoleMatchSources(details,match);
  card.append(details);group.append(card);
  }
  root.append(group);
 }
 $('roleReviewPages').hidden=addresses.length<=size;
 $('roleBack').disabled=start===0;$('roleMore').disabled=start+size>=addresses.length;
 function page(offset){renderRoleReview(offset);summary.scrollIntoView({block:'nearest'})}
 $('roleBack').onclick=()=>page(start-size);$('roleMore').onclick=()=>page(start+size);
}
$('chooseRole').onclick=()=>{
 $('roleCatalog').open=true;
 $('roleCatalog').querySelector('summary').focus();
 $('roleCatalog').scrollIntoView({block:'start'});
};
function renderRoles(){
 roleScopeOptions();renderRoleReview(0);renderRoleCatalog();const body=$('roleRows');body.replaceChildren();const roles=(state.special_device_roles||[]).filter(inRoleScope);
 if(!roles.length){const row=document.createElement('tr'),cell=document.createElement('td');cell.colSpan=7;cell.textContent='No Mission Partner Identified special device roles are recorded in this view.';row.append(cell);body.append(row)}
 const groups=new Map();for(const item of roles){const key=JSON.stringify([item.scope_id,item.role_key,(item.custom_role||'').toLowerCase()]);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(item)}
 for(const items of groups.values()){
  const first=items[0],row=document.createElement('tr'),role=document.createElement('td'),roleName=document.createElement('strong'),scope=document.createElement('small'),labelNote=document.createElement('small');
  roleName.textContent=first.role_label;scope.textContent=`Scope: ${first.scope_label}`;labelNote.textContent=`${items.length} mission-partner identified address${items.length===1?'':'es'}`;role.append(roleName,scope,labelNote);
  const [declaredCell,declaredList]=roleCell(),[declaredDetailsCell,declaredDetailsList]=roleCell(),[assessmentCell,assessmentList]=roleCell(),[possibleCell,possibleList]=roleCell(),[observedCell,observedList]=roleCell(),[whyCell,whyList]=roleCell();
  for(const item of items){
   const declared=roleCard(),address=document.createElement('code'),changed=document.createElement('small'),actions=document.createElement('div'),edit=document.createElement('button'),retire=document.createElement('button');address.textContent=item.address;changed.textContent=`Version ${item.version} · ${item.actor} · ${new Date(item.recorded_at).toLocaleString()}`;actions.className='actions';edit.type='button';edit.textContent='Review or edit';edit.disabled=!state.can_edit;edit.onclick=()=>openRole(item);retire.type='button';retire.textContent='Retire';retire.disabled=!state.can_edit;retire.onclick=()=>retireRole(item);actions.append(edit,retire);declared.append(address);if(item.device_label)declared.append(document.createTextNode(item.device_label));declared.append(changed,actions);declaredList.append(declared);
   const details=roleCard(),services=document.createElement('small');services.textContent=declaredRoleServices(item).join(', ')||'None supplied';details.append(item.address,services);declaredDetailsList.append(details);
   const assessed=roleCard(),status=document.createElement('strong'),explanation=document.createElement('small'),signals=document.createElement('small');status.className=`role-status ${item.assessment.status}`;status.textContent=item.assessment.status_label;explanation.textContent=item.assessment.explanation;signals.textContent=roleSignals(item.assessment);assessed.append(item.address,status,explanation,signals);if(item.assessment.supporting_sources?.length)appendRoleMatchSources(assessed,item.assessment);assessmentList.append(assessed);
  }
  const possible=first.possible_matches||[];
  if(!possible.length){emptyRoleCard(possibleList,'No other same-scope address currently has retained evidence supporting this role.');emptyRoleCard(observedList,'No possible-match signals to show.');emptyRoleCard(whyList,'Nothing is recognized as a possible match. Missing evidence does not prove that no alternate exists.');}
  for(const match of possible){
   const identity=roleCard(),address=document.createElement('code'),status=document.createElement('small');address.textContent=match.address;status.className=`role-status ${match.status}`;status.textContent=match.status_label;identity.append(address,status);appendConfirmRole(identity,first,match);possibleList.append(identity);
   const observed=roleCard(),services=document.createElement('small');services.textContent=roleSignals(match);observed.append(match.address,services);observedList.append(observed);
   const reason=roleCard(),explanation=document.createElement('small');explanation.textContent=match.explanation;reason.append(match.address,explanation);appendRoleMatchSources(reason,match);whyList.append(reason);
  }
  row.append(role,declaredCell,declaredDetailsCell,assessmentCell,possibleCell,observedCell,whyCell);body.append(row)
 }
 const editing=!!$('roleId').value;
 $('roleForm').querySelectorAll('input,textarea,select,#rolePortEditor button,button[type=submit]').forEach(node=>node.disabled=!state.can_edit);
 $('roleScope').disabled=editing||!state.scopes.length;
 $('roleAddresses').disabled=editing||!state.can_edit;
 if(!state.can_edit)$('cancelRole').hidden=true
}function renderTools(){const root=$('tools');root.replaceChildren();for(const item of state.tools){const card=document.createElement('article'),title=document.createElement('h3'),version=document.createElement('div'),access=document.createElement('div'),source=document.createElement('small'),button=document.createElement('button');card.className='tool';title.textContent=item.label;version.textContent=item.version_text?`Version: ${item.version_text}`:'Version not recorded';version.className='muted';access.textContent=item.access_method||'Access method not recorded';access.className='muted';source.textContent=item.runtime_managed?item.runtime_source:'Administrator-reviewed declaration';source.className='muted';button.textContent=state.can_edit?'Review or edit':'View history';button.dataset.missionTool=item.tool_key;button.onclick=()=>openTool(item);card.append(title,badge(item.availability),version,access,source,button);root.append(card)}}
function renderScopes(){const body=$('scopeRows');body.replaceChildren();if(!state.scopes.length){const row=document.createElement('tr'),cell=document.createElement('td');cell.colSpan=8;cell.textContent='No active Network Scopes are registered.';row.append(cell);body.append(row)}for(const item of state.scopes){const row=document.createElement('tr');const scope=document.createElement('td');scope.innerHTML=`<span class="scope-name"></span><small></small>`;scope.querySelector('span').textContent=item.scope_label;scope.querySelector('small').textContent=item.configured?`Reviewed version ${item.version}`:'Unconfigured';row.append(scope);for(const value of [item.nmap_coverage,item.nmap_authorization,item.arkime_coverage,item.kibana_coverage,item.config_coverage]){const cell=document.createElement('td');cell.append(badge(value));row.append(cell)}const blind=document.createElement('td');blind.textContent=item.blind_spots.length?item.blind_spots.map(label).join(', '):item.configured?'No blind spots recorded':'Not reviewed';row.append(blind);const action=document.createElement('td'),button=document.createElement('button');button.textContent=state.can_edit?'Review or edit':'View history';button.dataset.missionScope=item.scope_id;button.onclick=()=>openScope(item);action.append(button);row.append(action);body.append(row)}$('pageSummary').textContent=state.scope_total?`${offset+1}–${Math.min(offset+limit,state.scope_total)} of ${state.scope_total}`:'0 scopes';$('previous').disabled=offset===0;$('next').disabled=offset+limit>=state.scope_total}
async function history(kind,key,root){const data=await readHistory(root,`/api/mission-environment/${kind}/${encodeURIComponent(key)}/history?limit=50`);if(!data)return;if(!data.items.length){const li=document.createElement('li');li.textContent='No saved changes yet.';root.append(li);return}for(const item of data.items){const li=document.createElement('li'),strong=document.createElement('strong'),detail=document.createElement('div');strong.textContent=`Version ${item.new_version}`;detail.className='muted';detail.textContent=`${item.actor} · ${new Date(item.recorded_at).toLocaleString()} · ${item.reason}`;li.append(strong,detail);root.append(li)}}
async function openTool(item){$('toolEditor').hidden=false;$('toolTitle').textContent=`${item.label} declaration`;$('toolKey').value=item.tool_key;$('toolVersion').value=item.version;$('availability').value=item.availability;$('versionText').value=item.version_text;$('accessMethod').value=item.access_method;$('toolNotes').value=item.notes;$('toolReason').value='';$('toolRuntimeStatus').hidden=!item.runtime_managed;$('toolRuntimeStatus').textContent=item.runtime_managed?`${item.runtime_source} Availability and version are read from the running NCT container; record only the access path and operational notes.`:'';$('toolForm').querySelectorAll('input,select,textarea,button[type=submit]').forEach(node=>node.disabled=!state.can_edit);if(item.runtime_managed){$('availability').disabled=true;$('versionText').disabled=true}$('toolEditor').scrollIntoView({behavior:'smooth',block:'nearest'});await history('tool',item.tool_key,$('toolHistory'));}
async function openScope(item){$('scopeEditor').hidden=false;$('scopeTitle').textContent=`${item.scope_label} coverage`;$('scopeId').value=item.scope_id;$('scopeVersion').value=item.version;$('nmapCoverage').value=item.nmap_coverage;$('arkimeCoverage').value=item.arkime_coverage;$('kibanaCoverage').value=item.kibana_coverage;$('configCoverage').value=item.config_coverage;$('nmapAuthorization').value=item.nmap_authorization;$('deviceEvidence').value=item.device_evidence;$('scopeNotes').value=item.notes;$('scopeReason').value='';const stored=new Set(item.blind_spots.filter(value=>value!=='active_scan_prohibited'));$('blindSpots').querySelectorAll('input').forEach(input=>input.checked=stored.has(input.value));$('scopeForm').querySelectorAll('input,select,textarea,button[type=submit]').forEach(node=>node.disabled=!state.can_edit);showProhibited();$('scopeEditor').scrollIntoView({behavior:'smooth',block:'nearest'});await history('scope',item.scope_id,$('scopeHistory'));}
function showProhibited(){$('prohibitedNote').hidden=$('nmapAuthorization').value!=='prohibited'}$('nmapAuthorization').onchange=showProhibited;
function updateRoleEvidenceStatus(){$('roleEvidenceStatus').textContent='Refreshed '+new Date().toLocaleTimeString()}
let pageRevision=0,pendingOffset=offset;
const reviewUrl='/api/mission-environment/scan-limit-review';
const decisionUrl='/api/mission-environment/scan-limit-decision';
let decisionRevision=0;
function resetDecision(){
  decisionRevision++;
  $('limitDecision').replaceChildren();
  $('readDecision').disabled=false;
}
async function loadDecision(body){
  resetDecision();
  const version=decisionRevision,root=$('limitDecision');
  $('readDecision').disabled=true;
  root.textContent='Checking scan limits…';
  try{
    const data=await api(decisionUrl,body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{});
    if(version!==decisionRevision)return;
    root.replaceChildren();
    const line=(text,tag='p')=>{
      const node=document.createElement(tag);node.textContent=text;root.append(node);return node;
    };
    if(body)line({approve:'Approved for the next compatible upgrade.',withdraw:'Pending approval withdrawn.',resume:'Scan limit hold lifted. Other holds still apply.'}[body.action]);
    const action=(title,kind,item)=>{
      const button=line(title,'button');button.type='button';button.dataset.limitAction=kind;
      button.onclick=()=>{
        const reason=window.prompt(title+'? '+(item?item.kind+' · '+item.id+'. Eligible work may start. ':kind==='approve'?'Only listed ranges will be allowed after the upgrade. ':'')+'Enter a reason.');
        if(reason?.trim())loadDecision({action:kind,token:data.token,reason:reason.trim(),...(item?{kind:item.kind,id:item.id}:{})});
      };
      return button;
    };
    function ranges(entry){
      for(const s of entry.proposal.scopes){
        const label=scopeRecords.find(r=>r.scope_id===s.scope_id&&r.version===s.version)?.label||s.scope_id;
        line(label+' · version '+s.version+' · '+s.ranges.trim().split(/\r?\n/).join(', '));
      }
    }
    line(data.active?'Active limits · review '+data.active.revision:'No upgrade limits active','h4');
    if(data.active)ranges(data.active);
    if(data.pending){
      line('Approved for next upgrade · review '+data.pending.revision+' · '+data.pending.actor);
      if(!data.current||data.pending.revision!==data.review)line('Outdated. Withdraw approval and compare again.');
      action('Withdraw approval','withdraw');
    }
    if(data.saved){
      line('Saved review '+data.review+' · '+data.saved.actor+' · '+data.saved.holds.length+(data.saved.holds.length===1?' exception':' exceptions'),'h4');
      ranges(data.saved);
      for(const item of data.saved.holds)root.append(limitResult(item));
      if(!data.pending&&data.review!==(data.active?.revision)){
        if(data.current){
          line('Unlisted scopes will be blocked. Exceptions stay held until explicitly resumed.');
          action('Approve review '+data.review+' for next upgrade','approve');
        }else line('Outdated. Compare saved work again.');
      }
    }else line('Save a comparison to review it for approval.');
    if(data.holds.length)line('Waiting for explicit resume','h4');
    for(const item of data.holds){
      const row=limitResult(item);root.append(row);
      if(item.resumable&&!data.pending){
        row.append(action('Resume '+item.kind+' · '+item.id,'resume',item));
      }else line(data.pending?'Finish or withdraw the pending approval first.':'The work must fit active limits before resume.');
    }
  }catch(error){if(version===decisionRevision)root.textContent=error.message}
  finally{if(version===decisionRevision)$('readDecision').disabled=false}
}
$('readDecision').onclick=()=>loadDecision();
let savedRevision=0;
function resetSavedReview(){
  resetDecision();
  savedRevision++;
  $('savedLimitReview').replaceChildren();
  $('readLimitReview').disabled=false;
}
function limitResult(item){
  const row=document.createElement('details'),summary=document.createElement('summary'),detail=document.createElement('p');
  const name=item.name&&item.name!==item.kind?item.name:'';
  summary.textContent=[item.kind,name,item.scope,label(item.state),item.outcome].filter(Boolean).join(' · ');
  const rangeText=(item.ranges||[]).join(', ')+(item.range_count>item.ranges?.length?' … ('+item.range_count+' ranges)':'');
  detail.textContent=[item.reason,rangeText,'ID '+item.id].filter(Boolean).join(' · ');
  row.append(summary,detail);
  return row;
}
function showSavedReview(saved){
  const root=$('savedLimitReview');
  root.replaceChildren();
  if(!saved){root.textContent='No comparison saved yet.';return}
  const heading=document.createElement('summary');
  heading.textContent='Review '+saved.revision+' · '+(saved.current?'Matched at last check':'Outdated · compare again')+' · Check approval and exceptions for active limits';
  const record=document.createElement('details'),note=document.createElement('p');
  note.textContent=saved.actor+' · '+saved.recorded_at+' · '+saved.holds.length+(saved.holds.length===1?' exception':' exceptions')+' at review';
  record.append(heading,note);
  for(const scope of saved.proposal.scopes){
    const p=document.createElement('p');
    const name=scopeRecords.find(item=>item.scope_id===scope.scope_id&&item.version===scope.version)?.label;
    p.textContent=(name||scope.scope_id)+' · version '+scope.version+' · '+scope.ranges.trim().split(/\r?\n/).filter(s=>s.trim()).join(', ');
    record.append(p);
  }
  for(const hold of saved.holds)record.append(limitResult(hold));
  root.append(record);
}
$('readLimitReview').onclick=async()=>{
  resetSavedReview();
  const revision=savedRevision;
  $('readLimitReview').disabled=true;
  $('savedLimitReview').textContent='Checking the saved review…';
  try{
    const {review}=await api(reviewUrl);
    if(revision===savedRevision)showSavedReview(review);
  }catch(error){
    if(revision===savedRevision)$('savedLimitReview').textContent=error.message;
  }finally{
    if(revision===savedRevision)$('readLimitReview').disabled=false;
  }
};
async function saveLimitReview(body){
  const revision=limitRevision;
  resetSavedReview();
  $('limitForm').inert=true;
  $('saveLimitReview').disabled=true;
  $('readLimitReview').disabled=true;
  $('compareLimits').disabled=true;
  $('limitStatus').textContent='Rechecking the comparison…';
  try{
    const saved=await api(reviewUrl,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    if(revision!==limitRevision)return;
    showSavedReview(saved);
    $('limitStatus').textContent='Review '+saved.revision+' saved. No limits applied or work resumed.';
  }catch(error){
    if(revision===limitRevision){
      $('limitResults').replaceChildren();
      $('limitStatus').textContent=error.message+' Check the latest saved review before retrying.';
    }
  }finally{
    if(revision===limitRevision){
      $('limitForm').inert=false;
      $('compareLimits').disabled=false;
      $('saveLimitReview').hidden=true;
      $('readLimitReview').disabled=false;
    }
  }
}
let limitRevision=0;
function clearLimitResults(){
  limitRevision++;
  $('limitForm').inert=false;
  resetSavedReview();
  $('saveLimitReview').hidden=true;
  $('saveLimitReview').onclick=null;
  $('limitResults').replaceChildren();
  $('limitStatus').textContent='';
  $('compareLimits').disabled=false;
}
function addLimitScope(){
  clearLimitResults();
  const row=document.createElement('div'),scope=document.createElement('select'),ranges=document.createElement('textarea');
  row.className='grid';
  scope.required=true;
  scope.onchange=updateLimitOptions;
  scope.add(new Option('Choose a scope',''));
  for(const item of scopeRecords.filter(s=>s.active)){
    const option=new Option(item.label,item.scope_id);
    option.dataset.version=item.version;
    scope.add(option);
  }
  ranges.required=true;
  ranges.maxLength=8192;
  ranges.placeholder='192.0.2.0/24';
  for(const [field,title,note] of [
    [scope,'Network Scope','Choose each scope once. The same address in another scope needs its own proposal.'],
    [ranges,'Proposed allowed IPv4 ranges, one per line','Use an exact network such as 192.0.2.0/24. The whole target must fit within the ranges for this scope.']
  ]){
    const label=document.createElement('label');
    field.dataset.previewTitle=title;
    field.dataset.previewHint=note;
    label.append(title,field);
    row.append(label);
  }
  const remove=document.createElement('button');
  remove.type='button';
  remove.textContent='Remove from preview';
  remove.hidden=!$('limitScopes').childElementCount;
  remove.onclick=()=>{row.remove();updateLimitOptions();clearLimitResults();$('addLimitScope').focus()};
  row.append(remove);
  $('limitScopes').append(row);
  updateLimitOptions();
  return scope;
}
function updateLimitOptions(){
  const selects=Array.from($('limitScopes').querySelectorAll('select'));
  const used=new Set(selects.map(s=>s.value).filter(Boolean));
  for(const select of selects){
    for(const option of select.options)option.disabled=used.has(option.value)&&select.value!==option.value;
  }
  $('addLimitScope').disabled=selects.length>=Math.min(100,scopeRecords.filter(s=>s.active).length);
}
function setupLimitPreview(){
  clearLimitResults();
  $('limitScopes').replaceChildren();
  $('limitPreview').hidden=!state.can_edit;
  if(state.can_edit)addLimitScope();
}
$('addLimitScope').onclick=()=>addLimitScope().focus();
$('limitForm').oninput=clearLimitResults;
$('limitForm').onchange=clearLimitResults;
$('limitForm').onsubmit=async event=>{
  event.preventDefault();
  if(!state.can_edit)return;
  clearLimitResults();
  const revision=limitRevision;
  const scopes=Array.from($('limitScopes').children,row=>{
    const select=row.querySelector('select');
    return {scope_id:select.value,version:Number(select.selectedOptions[0].dataset.version),ranges:row.querySelector('textarea').value};
  });
  $('compareLimits').disabled=true;
  $('limitStatus').textContent='Comparing saved work…';
  try{
    const {items,comparison,previous_revision}=await api('/api/mission-environment/scan-limit-preview',{
      method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scopes})
    });
    if(revision!==limitRevision)return;
    if(!Array.isArray(items))throw Error('Unable to compare saved work.');
    const results=document.createDocumentFragment();
    for(const item of items)results.append(limitResult(item));
    $('limitResults').append(results);
    $('limitStatus').textContent=items.length
      ? 'Records checked · '+items.length+' · Address limits only. Existing holds and safety checks still apply.'
      : 'No saved schedules, prepared runs or pending scans to compare.';
    if(comparison){
      const exceptions=items.filter(row=>row.outcome!=='Inside proposed limits').length;
      $('limitStatus').textContent+=' Exceptions · '+exceptions+'.'+(previous_revision?' Saving adds a review after revision '+previous_revision+'.':'');
      $('saveLimitReview').hidden=false;
      $('saveLimitReview').disabled=false;
      $('saveLimitReview').onclick=()=>saveLimitReview({proposal:{scopes},comparison});
    }
  }catch(error){
    if(revision===limitRevision)$('limitStatus').textContent=error.message;
  }finally{
    if(revision===limitRevision)$('compareLimits').disabled=false;
  }
};
async function load(target=offset){
 clearLimitResults();
 const revision=++pageRevision;
 pendingOffset=target;
 setStatus('Loading Mission Environment…');
 try{
   const [page,setup]=await Promise.all([api(`/api/mission-environment?limit=${limit}&offset=${target}`),api('/api/collection-safety-setup')]);
   if(revision!==pageRevision)return false;
   const records=await loadScopeRecords(page);
   if(revision!==pageRevision)return false;
   state=page;safety=setup;scopeRecords=records;offset=target;
   // Keep the editor's original version until the operator reopens the record.
   renderScopeIdentities();renderSafety();setupLimitPreview();renderTools();renderObserved();renderOwnership();renderRoles();renderScopes();updateRoleEvidenceStatus();
   $('ownershipStatus').textContent='';
   setStatus(state.can_edit?'Mission Environment loaded. Changes require a reason.':'Mission Environment loaded read-only.');
   return true;
 }catch(error){
   if(revision===pageRevision){pendingOffset=offset;setStatus(error.message,true);$('ownershipStatus').textContent=error.message}
   return false
 }
}
$('roleForm').onsubmit=async event=>{event.preventDefault();if($('roleForm').getAttribute('aria-busy')==='true')return;const portFields=readRolePorts();if(!portFields)return;const roleId=$('roleId').value,addresses=lines($('roleAddresses').value),payload={scope_id:$('roleScope').value,role_key:$('roleKey').value,custom_role:$('customRole').value,device_label:$('roleDeviceLabel').value,...portFields,reason:$('roleReason').value};if(!payload.scope_id){$('roleStatus').textContent='Choose the Network Scope for this declaration.';$('roleScope').focus();return}if(!payload.role_key){$('roleStatus').textContent='Choose a role from the common-role catalog before saving.';$('roleCatalog').open=true;$('roleCatalog').scrollIntoView({behavior:'smooth',block:'nearest'});return}if(!addresses.length){$('roleStatus').textContent='Enter at least one IPv4 or IPv6 address.';return}if(!roleId){const existing=new Set((state.special_device_roles||[]).filter(item=>item.scope_id===payload.scope_id&&item.role_key===payload.role_key&&(item.custom_role||'').toLocaleLowerCase()===(payload.custom_role||'').toLocaleLowerCase()).map(item=>item.address));const duplicates=addresses.filter(address=>existing.has(address));if(duplicates.length){$('roleStatus').textContent=`${duplicates.join(', ')} already has this active role in the selected scope. Use Review or edit for that declaration, or enter a different address.`;return}}$('roleForm').setAttribute('aria-busy','true');$('saveRole').disabled=true;try{if(roleId){await api(`/api/mission-environment/special-roles/${encodeURIComponent(roleId)}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({...payload,expected_version:Number($('roleVersion').value),address:addresses[0]})})}else{await createRoleDeclarations({...payload,addresses})}$('roleSavedActions').hidden=false;const continuation=roleId?null:{scopeId:payload.scope_id,roleKey:payload.role_key,customRole:payload.custom_role};resetRoleForm();await load();if(continuation){$('roleScope').value=continuation.scopeId;startRoleDraft(continuation.roleKey);if(continuation.roleKey==='other')$('customRole').value=continuation.customRole;$('roleDraftState').textContent=`Saved. Ready to add another address to ${continuation.customRole||roleDefinition(continuation.roleKey)?.label||'this role'} in ${$('roleScope').selectedOptions[0]?.textContent||'the selected scope'}.`;$('roleStatus').textContent='Role declarations recorded for every address. The same role and scope remain selected for another entry.'}else $('roleStatus').textContent='Role declaration updated.'}catch(error){$('roleStatus').textContent=error.message}finally{$('roleForm').removeAttribute('aria-busy');$('saveRole').disabled=!state.can_edit}};$('roleScope').onchange=()=>{if(!$('roleId').value&&$('roleKey').value){const definition=roleDefinition($('roleKey').value);$('roleDraftState').textContent=`Draft only — not saved. ${definition?.label||'Role'} now applies to ${$('roleScope').selectedOptions[0]?.textContent||'the chosen scope'}. Complete the mission-partner fields below.`}renderRoles()};$('cancelRole').onclick=resetRoleForm;
$('toolForm').onsubmit=async event=>{event.preventDefault();try{await api(`/api/mission-environment/tools/${encodeURIComponent($('toolKey').value)}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_version:Number($('toolVersion').value),availability:$('availability').value,version_text:$('versionText').value,access_method:$('accessMethod').value,notes:$('toolNotes').value,reason:$('toolReason').value})});historyRequests.delete($('toolHistory'));$('toolEditor').hidden=true;await load();setStatus('Tool declaration saved. Relevant passive guidance will use the new version after analysts review it.')}catch(error){setStatus(error.message,true)}};
$('scopeForm').onsubmit=async event=>{event.preventDefault();try{const blind_spots=[...$('blindSpots').querySelectorAll('input:checked')].map(input=>input.value);await api(`/api/mission-environment/scopes/${encodeURIComponent($('scopeId').value)}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({expected_version:Number($('scopeVersion').value),nmap_coverage:$('nmapCoverage').value,arkime_coverage:$('arkimeCoverage').value,kibana_coverage:$('kibanaCoverage').value,config_coverage:$('configCoverage').value,nmap_authorization:$('nmapAuthorization').value,device_evidence:$('deviceEvidence').value,blind_spots,notes:$('scopeNotes').value,reason:$('scopeReason').value})});historyRequests.delete($('scopeHistory'));$('scopeEditor').hidden=true;await load();$('scopeRows').closest('.table-wrap').scrollLeft=0;setStatus('Coverage declaration saved. Prohibited blocks later Nmap collection after exact review; Unknown does not imply permission.')}catch(error){setStatus(error.message,true)}};
$('scopeIdentityForm').onsubmit=saveScopeIdentity;$('clearIdentityScope').onclick=resetScopeIdentity;$('archiveIdentityScope').onclick=archiveScopeIdentity;$('showArchivedScopes').onchange=renderScopeIdentities;$('refreshRoleEvidence').onclick=async()=>{const button=$('refreshRoleEvidence');button.disabled=true;$('roleEvidenceStatus').textContent='Refreshing retained evidence…';try{await load()}finally{button.disabled=false}};$('safetyScope').onchange=updateNoStrikeScopeContext;$('safetyAdd').onclick=addSafetyEntries;$('safetyRecord').onclick=recordSafety;$('cancelTool').onclick=()=>{historyRequests.delete($('toolHistory'));$('toolEditor').hidden=true};$('cancelScope').onclick=()=>{historyRequests.delete($('scopeHistory'));$('scopeEditor').hidden=true;$('scopeRows').closest('.table-wrap').scrollLeft=0};$('previous').onclick=()=>load(Math.max(0,pendingOffset-limit));$('next').onclick=()=>{if(pendingOffset+limit<state.scope_total)load(pendingOffset+limit)};load();
})();</script></body></html>'''.replace('{OWNERSHIP_LABELS}', OWNERSHIP_LABELS)
                        .replace('{OWNERSHIP_PANEL}', OWNERSHIP_PANEL)
                        .replace('{OWNERSHIP_EDITOR}', OWNERSHIP_EDITOR))

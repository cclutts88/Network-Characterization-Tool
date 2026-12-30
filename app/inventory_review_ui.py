"""Retained Host Inventory controls inside the existing analysis workspace."""

REVIEW_PANEL = r"""
<style>
.inventory-live{display:flex;align-items:center;gap:.8rem;flex-wrap:wrap;padding:.6rem 0}
.inventory-live label{display:flex;align-items:center;gap:.4rem}
.inventory-live input,#hostReview input[type=checkbox]{width:auto}
#networkHostRows .inventory-target{float:right;padding:.2em .38em;line-height:1.2;font-size:1.2rem}
.inventory-decision{display:grid;justify-items:start;gap:.3rem;margin-top:.55rem;overflow-wrap:anywhere}
.table-wrap:has(#massReview,#identityReview){container-type:inline-size}
#identityReview td,#massReview td{white-space:normal;overflow-wrap:anywhere}
#identityReview section,#massReview form{position:sticky;left:.5rem;width:min(100%,calc(100cqi - 1rem));box-sizing:border-box;display:grid;grid-template-columns:minmax(0,1fr);gap:.65rem;padding:.75rem;border-left:3px solid var(--accent)}
#identityReview [role=status]{display:grid;gap:.48rem;line-height:1.45}
#identityReview [role=status]{grid-template-columns:minmax(0,1fr)}
#identityReview .comparison-row{display:grid;grid-template-columns:1fr 1.6fr 1.35fr;gap:.6rem;padding:.4rem 0;border-bottom:1px solid var(--line)}
#identityReview .comparison-row span:last-child{text-align:right}
#identityReview .comparison-result{border-left:3px solid var(--warning,#d79c39);background:var(--panel);padding:.65rem}
#identityReview .comparison-result[data-candidate=true]{border-left-color:var(--accent)}
#identityReview .comparison-profile{margin-bottom:.4rem}
#identityReview summary{cursor:pointer;color:var(--accent)}
#identityReview details[open]{padding:.5rem;border-left:2px solid var(--line)}
#identityReview [role=alert]{font-weight:600}
#massReview fieldset{min-width:0;display:flex;gap:.8rem;flex-wrap:wrap;border:1px solid var(--line)}
#massReview input[type=checkbox]{width:auto}
#massReview input[type=text]{display:block;max-width:40rem}
#identityReview p,#massReview p{margin:0}
#hostReview{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:12px;width:min(94vw,44rem);max-height:88vh;overflow:auto}
#hostReview::backdrop{background:#08121bb3}
#hostReview table{width:100%;min-width:0;table-layout:fixed}
#hostReview td,#hostReview th{text-align:left;white-space:normal;overflow-wrap:anywhere;padding:.4rem}
#hostReview label{display:block;margin:.8rem 0}
</style>
<div class="inventory-live">
  <label><input type="checkbox" id="inventoryLive" checked> Live updates every 30 seconds</label>
  <button class="secondary" type="button" id="inventoryReload">Refresh inventory</button>
  <span id="inventoryActivity" class="meta" role="status"></span>
</div>
<p class="meta" data-guide-heading="Manual target flags" data-guide-note="Live updates read retained evidence. Signed-in analysts and administrators can click ◎ to mark one host Scannable. This saves an inventory flag only. No scan or login starts. All acceptance is manual.">Live updates read saved evidence. Marking a host Scannable starts no scan or login.</p>
<dialog id="hostReview" aria-labelledby="reviewTitle">
  <h3 id="reviewTitle"></h3>
  <p id="reviewContext" class="meta"></p>
  <table><thead><tr><th>Field</th><th>Last verified</th><th>Current evidence</th></tr></thead><tbody id="reviewFields"></tbody></table>
  <form id="reviewForm">
    <label><input type="checkbox" required id="reviewScope"> <span id="reviewScopeText"></span></label>
    <label>Inventory device name <input required maxlength="128" id="reviewName"></label>
    <p class="meta">This label stays in Host Inventory. To change the evidence scope, correct the source assignment first.</p>
    <p class="meta">Keep pending pauses verification only. Use Withdraw approval in the table to remove the Scannable flag.</p>
    <div class="actions"><button type="submit">Mark verified</button>
      <button type="button" class="secondary" id="reviewHold">Keep pending</button>
      <button type="button" class="secondary" id="reviewCancel">Cancel</button></div>
  </form>
  <p id="reviewFeedback" role="alert"></p>
</dialog>
"""

REVIEW_SCRIPT = r"""
const reviewDialog=$('hostReview');
let reviewingHost=null, savingReview=false, inventoryPolling=false;
let lastInventoryRead='';
function inventoryReadStatus(failed=false){
  if(!failed)lastInventoryRead=new Date().toLocaleTimeString();
  $('inventoryActivity').textContent=failed
    ? 'Refresh failed. '+(lastInventoryRead?'Showing the last successful read at '+lastInventoryRead+'.':'No successful read yet.')
    : currentNetwork?.review_unavailable?'Review unavailable. Showing evidence only.':'Inventory read at '+lastInventoryRead;
}
const canReview=()=>['admin','analyst'].includes(authenticatedAnalyst?.role);
function inventoryTarget(host,index){
  if(!canReview()||!host.inventory_review?.actions.includes('approve'))return '';
  const label=`Mark ${host.ip} Scannable in ${host.scope_label} without starting a scan`;
  return `<button class="inventory-target secondary" type="button" data-review="approve" data-index="${index}" aria-label="${esc(label)}" title="${esc(label)}">◎</button>`;
}
function inventoryDecision(host,index){
  const r=host.inventory_review;
  if(!r)return '<div class="meta">Review unavailable</div>';
  const button=(action,label)=>canReview()&&r.actions.includes(action)
    ?`<button type="button" class="secondary" data-review="${action}" data-index="${index}">${label}</button>`:'';
  return `<div class="inventory-decision"><strong>${esc(r.state)}${r.scannable?' · Scannable':''}</strong>
    ${r.scannable&&r.state==='On hold'?'<span class="meta">Only verification is on hold.</span>':''}
    ${r.good?`<span>Last verified name · ${esc(r.good.name)}</span>`:''}
    ${r.reason?`<span class="meta">${esc(r.reason)}</span>`:''}
    ${button('verify','Review host')}${button('withdraw','Withdraw approval')}
    ${!r.actions.includes('verify')?button('hold','Keep pending'):''}</div>`;
}
function identityAction(host,index){
  if(!canReview()||!host.inventory_review?.identity_available)return '';
  return '<div class="inventory-decision"><button type="button" class="secondary" data-identity="'+index+
    '" aria-expanded="false">Device identity</button></div>';
}
function identityContent(data){
  const list=values=>values.map(esc).join(' / ')||'Unknown';
  const link=r=>'<a target="_blank" rel="noopener" href="/evidence-library?device='+encodeURIComponent(r.run)+
    '">'+esc(r.kind)+' · '+esc(networkWhen(r.time))+'</a>';
  const direct=r=>{
    const roles=Object.entries(r.indicators).map(([role,why])=>esc(role)+' ('+esc(why)+')').join(', ');
    return '<p>'+link(r)+' · '+(r.assignment?'Assigned scope':'Recorded scope')+'</p>'+
      '<p><strong>Make</strong> '+list(r.make)+' · <strong>Model</strong> '+list(r.model)+
      ' · <strong>Platform</strong> '+list(r.platform)+'</p>'+
      '<p><strong>Configured roles</strong> '+(roles||'Unknown')+'</p>'+
      (r.analyst_roles.length?'<p>Analyst decision · '+list(r.analyst_roles)+' · '+esc(networkWhen(r.assessed_at))+'</p>':'')+
      (r.selection?'<div><button type="button" class="secondary" data-compare-profile="'+esc(r.selection)+'">Compare profiles</button></div>':'')+
      '<details><summary>Source details</summary><p>Report '+esc(r.run)+' · SHA-256 '+esc(r.digest)+'</p>'+
      '<p>Reported family · '+list(r.families)+' · Saved label · '+esc(r.declared||'Unknown')+'</p>'+
      '<p>Identity source · '+esc(r.section||'Unknown')+'. Roles describe saved configuration, not live operation.</p></details>';
  };
  const [first,...older]=data.reports;
  const mgmt=data.management;
  return '<strong>'+esc(data.address)+' · '+esc(data.scope)+'</strong>'+
    (data.conflicts.length?'<p role="alert">Needs review · Sources disagree on '+list(data.conflicts)+'. Compare the sources below.</p>':'')+
    (data.incomplete?'<p>Partial coverage. Some saved reports could not be included. Check the Evidence Library.</p>':'')+
    (mgmt?'<p><strong>Management address · '+esc(mgmt.reporter)+'</strong><br>'+link(mgmt)+'</p>'+
      '<p>This report lists '+esc(data.address)+' as an interface. Approvals stay with each address.</p>'+
      '<button type="button" class="secondary" data-management="'+esc(mgmt.reporter)+'" data-compare-profile="'+
      esc(mgmt.selection)+'">Compare profiles for '+esc(mgmt.reporter)+'</button>':'')+
    (data.management_issue?'<p>'+esc(data.management_issue)+'</p>':'')+
    (first?direct(first):mgmt?'':'<p>Make, model, platform and roles unknown. No verified direct report matched this address in this scope.</p>')+
    (older.length?'<details><summary>Other direct reports ('+older.length+')</summary>'+older.map(direct).join('')+'</details>':'')+
    (data.neighbors.length?'<details><summary>Neighbor reports ('+data.neighbors.length+')</summary>'+
      data.neighbors.map(r=>'<p>'+link(r)+' · Reported by '+esc(r.reporter||'assigned upload')+
        ' · Family '+list(r.families)+' · Roles '+list(r.roles)+'</p>').join('')+'</details>':'')+
    (data.profiles.length?'<details><summary>Saved profile labels</summary>'+data.profiles.map(p=>
      '<p>'+esc(p.name)+' v'+esc(p.version)+' · '+esc(p.family)+'</p>').join('')+'</details>':'')+
    '<p class="meta">An address can be reused. Neighbor claims, profile labels and adapter vendors cannot confirm device identity. Viewing this does not contact or approve a device.</p>';
}
function comparisonContent(data){
  const view=data.comparison, report=data.reports.find(r=>r.selection===view.selection);
  const list=items=>items.map(esc).join(' / ')||'Unknown';
  const row=(label,left,right)=>'<div class="comparison-row"><strong>'+label+'</strong><span>'+left+
    '</span><span>'+right+'</span></div>';
  const source=r=>'<a href="/evidence-library?device='+encodeURIComponent(r.run)+'" target="_blank" rel="noopener">'+
    esc(r.kind)+' · '+esc(networkWhen(r.time))+'</a>';
  const profile=p=>{
    const status=p.differences.length?p.differences.map(esc).join(' · '):p.candidate?'Family + roles':'On hold';
    return '<div class="comparison-profile">'+
      row(status,'Device evidence','<strong>'+esc(p.name)+' · v'+esc(p.version)+'</strong>')+
      row('Management',esc(data.scope)+' · '+esc(data.address),'Same scope and IP')+
      row('Make / model',list(report.make)+' · '+list(report.model),'Not required')+
      row('Software',list(report.platform),esc(p.family)+' family only')+
      row('Roles',list(Object.keys(report.indicators)),list(p.roles))+'</div>';
  };
  const port=p=>{
    const name=esc(p.interface)+(p.context==='default'?'':p.address?' · VRF '+esc(p.context):' · '+esc(p.context));
    const state={infrastructure:'Infrastructure',stale:'Review again',suggested:'Suggested · Unconfirmed',
      transit:'Transit · Unconfirmed',unknown:'Unknown'}[p.state]||'Needs review';
    return row(name,esc(p.address||'')+(p.vlan?' · VLAN '+esc(p.vlan):''),p.scope?esc(p.scope):state);
  };
  return '<div><button type="button" class="secondary" data-back-identity>Back to identity</button></div>'+
    '<strong>Compare profiles · '+esc(data.address)+' · Collection scope · '+esc(data.scope)+'</strong>'+
    (data.interface_address?'<p>Management report opened from interface '+esc(data.interface_address)+
      '. Approvals stay with each address.</p>':'')+
    '<p>Selected report · '+source(report)+'</p>'+
    '<div class="comparison-result" data-candidate="'+(view.candidates>0)+'"><strong>'+esc(view.title)+'</strong>'+
    view.holds.map(reason=>'<p>'+esc(reason)+'</p>').join('')+
    (!view.profiles.length?'<p>No current profile has this exact IP and scope.</p>':'')+
    '<p>'+(view.candidates?'Family and observed roles agree. ':'')+esc(view.software_check)+'</p>'+
    (view.hardware_unknown?'<p>Hardware details are optional.</p>':'')+'</div>'+
    view.profiles.map(profile).join('')+
    '<details><summary>Compare sources ('+data.reports.length+')</summary>'+
    data.reports.map(r=>'<p>'+(r===report?'Selected · ':'')+source(r)+' · '+list(r.make)+' · '+list(r.model)+
      ' · '+list(r.platform)+' · Configured roles · '+list(Object.keys(r.indicators))+
      (r.analyst_roles.length?' · Reviewed roles · '+list(r.analyst_roles):'')+'</p>').join('')+
    '<p>Return to identity for source details and neighbor claims.</p></details>'+
    '<strong>Interface scopes</strong><p>Connected networks do not change the collection scope.</p>'+
    (view.interfaces.length?view.interfaces.map(port).join(''):'<p>No verified interface links for this report.</p>')+
    '<details><summary>View interface evidence</summary><p>Original report · '+source(report)+'</p>'+
    view.interfaces.map(p=>'<p>'+esc(p.interface)+' · '+esc(p.context)+' · '+esc(p.address||p.vlan)+
      ' · '+esc(p.network||'No linked network')+' · '+(p.revision?'Review '+esc(p.revision):'No review')+'</p>').join('')+
    '<p>Review unresolved attachments separately in the Map interface scopes overlay.</p></details>'+
    '<p class="meta">Comparison only · No profile selected · No device contact · No change to approvals</p>';
}
async function openIdentity(button){
  const host=currentNetwork?.hosts[button.dataset.identity];
  if(!host?.inventory_review?.identity_available)return;
  const closing=button.getAttribute('aria-expanded')==='true';
  $('identityReview')?.remove();
  $('networkHostRows').querySelector('[data-identity][aria-expanded=true]')?.setAttribute('aria-expanded','false');
  if(closing)return;
  button.setAttribute('aria-expanded','true');
  const row=document.createElement('tr');
  row.id='identityReview';
  const cell=row.insertCell();
  cell.colSpan=6;
  button.closest('tr').after(row);
  cell.innerHTML='<section aria-label="Device identity"><div role="status">Comparing saved reports…</div>'+
    '<div><button type="button" class="secondary">Close identity</button></div></section>';
  const panel=cell.querySelector('[role=status]');
  cell.querySelector('button').onclick=()=>{button.click();button.focus()};
  async function loadIdentity(compare,management){
    panel.textContent=compare?'Comparing profiles with the selected report…':'Comparing saved reports…';
    try{
      const data=await inventoryRequest('/api/analysis/network/identity',{method:'POST',
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({ip:host.ip,scope_id:host.scope_id,token:host.inventory_review.token,compare})});
      if(!row.isConnected)return;
      if(data.address!==(management||host.ip)||data.scope_id!==host.scope_id||
          (management&&data.interface_address!==host.ip)||(compare&&data.comparison?.selection!==compare))
        throw new Error('Device changed. Refresh inventory.');
      panel.innerHTML=compare?comparisonContent(data):identityContent(data);
      panel.querySelectorAll('[data-compare-profile]').forEach(b=>b.onclick=()=>loadIdentity(b.dataset.compareProfile,b.dataset.management));
      if(compare){
        const back=panel.querySelector('[data-back-identity]');
        back.onclick=()=>loadIdentity();
        back.focus();
      }
    }catch(error){panel.textContent=error.message}
  }
  await loadIdentity();
}
function massActions(host){
  const results=host.inventory_review?.mass_results;
  if(!canReview()||!results?.length)return '';
  const pending=results.filter(x=>x.complete);
  const failed=results.filter(x=>!x.complete);
  const action=(item,label)=>'<button type="button" class="secondary" data-result="'+esc(item.run_id)+
    '" aria-expanded="false">'+label+(results.length>1?' · '+esc(item.batch)+' · '+esc(networkWhen(item.at)):'')+'</button>';
  return '<div class="inventory-decision">'+(pending.length?'<strong>Awaiting approval · '+pending.length+'</strong>'+
    pending.map(x=>action(x,'Review result')).join(''):'')+
    (failed.length?'<details><summary>Attempt only · '+failed.length+'</summary>'+
      failed.map(x=>action(x,'View attempt')).join('')+'</details>':'')+'</div>';
}
async function inventoryRequest(url,options){
  const response=await fetch(url,options);
  const data=await response.json();
  if(!response.ok)throw Object.assign(new Error(typeof data.detail==='string'?data.detail:'Check the review fields and reopen the result.'),{status:response.status});
  return data;
}
function closeMassReview(publishedRow=null){
  const row=$('massReview');
  if(publishedRow ? row!==publishedRow : savingReview)return false;
  if(!row)return true;
  const dirty=Array.from(row.querySelectorAll('input')).some(field=>
    field.type==='checkbox'?field.checked!==field.defaultChecked:field.value!==field.defaultValue);
  if(!publishedRow&&dirty&&!confirm('Discard your unsaved review? The result will stay pending.'))return false;
  row.remove();
  setStatus('networkStatus',$('networkPageSummary').textContent);
  $('networkHostRows').querySelector('[data-result][aria-expanded=true]')?.setAttribute('aria-expanded','false');
  document.querySelectorAll('[data-paused-for-review]').forEach(control=>{
    control.disabled=false;
    delete control.dataset.pausedForReview;
  });
  $('inventoryActivity').textContent='Review closed. '+($('inventoryLive').checked?'Live updates on.':'Live updates paused.');
  return true;
}
async function openMassResult(button){
  if(savingReview)return;
  const run=button.dataset.result;
  const url='/api/device-configs/mass-results/'+encodeURIComponent(run);
  const closing=button.getAttribute('aria-expanded')==='true';
  if(!closeMassReview()||closing)return;
  // Invalidate any earlier read before awaiting the retained result.
  ++networkRequest;
  clearTimeout(networkSearchTimer);
  const paused='Updates paused. Close the result review before refreshing or changing filters.';
  $('inventoryActivity').textContent=paused;
  setStatus('networkStatus',paused);
  for(const control of document.querySelectorAll('#networkFocus,#networkSearch,#clearNetworkSearch,#networkSubnet,#networkScopeFilter,#networkPageSize,#networkPrevious,#networkNext,#networkHostRows [data-review]')){
    if(!control.disabled){control.dataset.pausedForReview='';control.disabled=true}
  }
  button.setAttribute('aria-expanded','true');
  const row=document.createElement('tr');
  row.id='massReview';
  const cell=row.insertCell();
  cell.colSpan=6;
  button.closest('tr').after(row);
  cell.textContent='Opening retained result…';
  try{
    const item=await inventoryRequest(url);
    if(!row.isConnected)return;
    const id=item.identity||{};
    const unknown=!id.make||!id.model;
    const original=item.original_roles||[];
    const fields=(item.choices||[]).map(role=>
      '<label><input type="checkbox" name="role" value="'+esc(role)+'" '+(original.includes(role)?'checked':'')+
      '> '+esc(role)+' · '+esc(id.indicators[role])+'</label>').join('');
    const files=item.files.map(name=>'<a download href="'+url+'/files/'+encodeURIComponent(name)+'">'+esc(name)+'</a>').join(' · ');
    cell.innerHTML='<form aria-label="Review retained device result"><strong>'+esc(item.address)+' · '+esc(item.scope)+
      ' · Batch '+esc(item.batch)+'</strong><p>'+esc(item.detail)+'</p>'+
      '<p>Platform '+esc(id.platform||item.platform||'unknown')+' · Make '+esc(id.make||'unknown')+
      ' · Model '+esc(id.model||'unknown')+' · Original roles '+esc(original.join(', ')||'unknown')+'</p>'+
      (files?'<p>Original files · '+files+'</p>':'')+
      (item.eligible?'<fieldset><legend>Confirm supported roles</legend>'+fields+'</fieldset>'+
      '<label>Reason for changing roles<input type="text" name="reason" maxlength="200"></label>'+
      (unknown?'<label><input type="checkbox" name="unknown" required> I accept the unknown make or model.</label>':'')+
      '<p>This publishes this device result to NCT. Closing it leaves it pending.</p>':'')+
      '<div class="actions">'+(item.eligible?'<button type="submit">Approve and publish</button>':'')+
      '<button type="button" class="secondary" data-close>Close review</button></div><p role="alert"></p></form>';
    const form=cell.firstElementChild;
    form.scrollIntoView({block:'nearest',inline:'nearest'});
    form.querySelector('[data-close]').onclick=()=>{if(!savingReview){button.click();button.focus()}};
    form.onsubmit=async event=>{
      event.preventDefault();
      if(!item.eligible||savingReview||!row.isConnected)return;
      const feedback=form.querySelector('[role=alert]');
      const fields=new FormData(form);
      const roles=fields.getAll('role'),reason=fields.get('reason').trim();
      if(!roles.length){feedback.textContent='Choose a supported role.';return}
      if(!reason&&(roles.length!==original.length||roles.some(role=>!original.includes(role)))){
        feedback.textContent='Explain the role change before approving.';return
      }
      savingReview=true;
      ++networkRequest;
      const submit=form.querySelector('[type=submit]');
      submit.disabled=true;
      feedback.textContent='Saving approval…';
      try{
        const saved=await inventoryRequest(url+'/publish',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({token:item.token,roles,reason,confirm_unknown:fields.has('unknown')})});
        if(!saved.published)throw new Error('Publication was not confirmed. Reopen this result.');
        const message=['Approved and published',item.device_name||item.platform,item.address,item.scope,'Run '+item.run_id.slice(0,8)].filter(Boolean).join(' · ');
        feedback.textContent=message;
        if(!closeMassReview(row))return;
        if(currentAnalysisTask()==='networkOverview'){
          await loadNetworkPage(networkPage,true,true,true);
          $('inventoryActivity').textContent=message;
        }
      }catch(error){
        feedback.textContent=error.message;
        submit.disabled=error.status===409;
      }
      finally{savingReview=false}
    };
  }catch(error){cell.textContent=error.message}
}
function showHostReview(host){
  const r=host.inventory_review;
  reviewingHost=host;
  $('reviewTitle').textContent=`Review ${host.ip} · ${r.state}`;
  $('reviewContext').textContent=r.good?`Last verified as ${r.good.name} by ${r.good.actor} · ${networkWhen(r.good.at)}`:'No previous verification.';
  $('reviewFields').innerHTML=Object.entries(r.current).map(([field,value])=>{
    const old=r.good?.summary[field];
    return `<tr><th>${esc(field)}</th><td>${esc(old||'—')}</td><td>${r.good&&old!==value?'<strong>Changed · </strong>':''}${esc(value||'—')}</td></tr>`;
  }).join('');
  $('reviewScopeText').textContent=`I confirm the evidence scope is ${r.scope}`;
  $('reviewScope').checked=false;
  $('reviewName').value=r.good?.name||host.hostname||'';
  $('reviewHold').disabled=!r.actions.includes('hold');
  $('reviewFeedback').textContent='';
  reviewDialog.showModal();
}
function liveAllowed(){
  return $('inventoryLive').checked&&!document.hidden&&currentAnalysisTask()==='networkOverview'
    &&!savingReview&&!$('identityReview')&&!$('massReview')&&!reviewDialog.open&&!document.querySelector('#networkHostRows details[open],dialog[open]')
    &&!$('networkOutliersPanel').open&&!$('networkHostRows').contains(document.activeElement)
    &&!document.activeElement?.matches('input,select,textarea,[contenteditable=true]');
}
async function refreshInventory(manual=false){
  if(inventoryPolling||savingReview||(!manual&&!liveAllowed()))return;
  if($('massReview')){
    $('inventoryActivity').textContent='Close the result review to refresh. Your draft is still open.';
    return;
  }
  inventoryPolling=true;
  try{
    await loadNetworkPage(networkPage,false,manual,true,!manual);
  }finally{inventoryPolling=false}
}
async function saveInventoryReview(host,action){
  if(savingReview||!canReview()||!host.inventory_review.actions.includes(action))return;
  const dialog=reviewDialog.open;
  if(action==='verify'&&(!$('reviewScope').checked||!$('reviewName').value.trim())){
    $('reviewFeedback').textContent='Confirm the evidence scope and enter a device name.';return;
  }
  savingReview=true;
  ++networkRequest;
  const feedback=dialog?$('reviewFeedback'):$('inventoryActivity');
  feedback.textContent='Saving decision…';
  try{
    const response=await fetch('/api/analysis/network/review',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({ip:host.ip,scope_id:host.scope_id,token:host.inventory_review.token,action,
        name:action==='verify'?$('reviewName').value.trim():''})});
    const data=await response.json();
    if(!response.ok)throw new Error(typeof data.detail==='string'?data.detail:'Unable to save. Refresh inventory.');
    if(dialog)reviewDialog.close();
    const label={approve:'Marked Scannable',withdraw:'Approval withdrawn',hold:'Kept pending',verify:'Verified'};
    $('inventoryActivity').textContent=`${label[action]} · ${host.ip}`;
    if(currentAnalysisTask()==='networkOverview')await loadNetworkPage(networkPage,false,true,true);
  }catch(error){feedback.textContent=error.message}
  finally{savingReview=false}
}
$('networkHostRows').addEventListener('click',event=>{
  const identity=event.target.closest('button[data-identity]');
  if(identity&&canReview()&&!savingReview){openIdentity(identity);return}
  const result=event.target.closest('button[data-result]');
  if(result&&canReview()&&!savingReview){openMassResult(result);return}
  const b=event.target.closest('button[data-review]');
  if(!b||savingReview||!canReview())return;
  const host=currentNetwork?.hosts[b.dataset.index];
  if(!host?.inventory_review?.actions.includes(b.dataset.review))return;
  if(b.dataset.review==='verify')showHostReview(host);
  else saveInventoryReview(host,b.dataset.review);
});
$('reviewForm').onsubmit=event=>{event.preventDefault();saveInventoryReview(reviewingHost,'verify')};
$('reviewCancel').onclick=()=>{if(!savingReview)reviewDialog.close()};
reviewDialog.oncancel=event=>{if(savingReview)event.preventDefault()};
$('reviewHold').onclick=()=>saveInventoryReview(reviewingHost,'hold');
$('inventoryReload').onclick=()=>refreshInventory(true);
$('inventoryLive').onchange=()=>{$('inventoryActivity').textContent=$('inventoryLive').checked?'Live updates on':'Live updates paused'};
setInterval(()=>refreshInventory(),30000);
"""

"""Retained Host Inventory controls inside the existing analysis workspace."""

REVIEW_PANEL = r"""
<style>
.inventory-live{display:flex;align-items:center;gap:.8rem;flex-wrap:wrap;padding:.6rem 0}
.inventory-live label{display:flex;align-items:center;gap:.4rem}
.inventory-live input,#hostReview input[type=checkbox]{width:auto}
#networkHostRows .inventory-target{float:right;padding:.2em .38em;line-height:1.2;font-size:1.2rem}
.inventory-decision{display:grid;justify-items:start;gap:.3rem;margin-top:.55rem;overflow-wrap:anywhere}
.table-wrap:has(#massReview){container-type:inline-size}
#massReview td{white-space:normal;overflow-wrap:anywhere}
#massReview form{position:sticky;left:.5rem;width:min(100%,calc(100cqi - 1rem));box-sizing:border-box;display:grid;grid-template-columns:minmax(0,1fr);gap:.65rem;padding:.75rem;border-left:3px solid var(--accent)}
#massReview fieldset{min-width:0;display:flex;gap:.8rem;flex-wrap:wrap;border:1px solid var(--line)}
#massReview input[type=checkbox]{width:auto}
#massReview input[type=text]{display:block;max-width:40rem}
#massReview p{margin:0}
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
<p class="meta">Live updates read retained evidence. Signed-in analysts and administrators can click ◎ to mark one host Scannable. This saves an inventory flag only. No scan or login starts. All acceptance is manual.</p>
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
async function massRequest(url,options){
  const response=await fetch(url,options);
  const data=await response.json();
  if(!response.ok)throw new Error(typeof data.detail==='string'?data.detail:'Check the review fields and reopen the result.');
  return data;
}
async function openMassResult(button){
  const run=button.dataset.result;
  const url='/api/device-configs/mass-results/'+encodeURIComponent(run);
  const closing=button.getAttribute('aria-expanded')==='true';
  $('massReview')?.remove();
  $('networkHostRows').querySelector('[data-result][aria-expanded=true]')?.setAttribute('aria-expanded','false');
  if(closing)return;
  button.setAttribute('aria-expanded','true');
  const row=document.createElement('tr');
  row.id='massReview';
  const cell=row.insertCell();
  cell.colSpan=6;
  button.closest('tr').after(row);
  cell.textContent='Opening retained result…';
  try{
    const item=await massRequest(url);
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
        const saved=await massRequest(url+'/publish',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({token:item.token,roles,reason,confirm_unknown:fields.has('unknown')})});
        if(!saved.published)throw new Error('Publication was not confirmed. Reopen this result.');
        const message='Approved and published · '+item.address+' · '+item.scope;
        feedback.textContent=message;
        if(currentAnalysisTask()==='networkOverview'){
          await loadNetworkPage(networkPage,true,true,true);
          $('inventoryActivity').textContent=message;
        }
      }catch(error){feedback.textContent=error.message;submit.disabled=false}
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
    &&!savingReview&&!$('massReview')&&!reviewDialog.open&&!document.querySelector('#networkHostRows details[open],dialog[open]')
    &&!$('networkOutliersPanel').open&&!$('networkHostRows').contains(document.activeElement)
    &&!document.activeElement?.matches('input,select,textarea,[contenteditable=true]');
}
async function refreshInventory(manual=false){
  if(inventoryPolling||savingReview||(!manual&&!liveAllowed()))return;
  inventoryPolling=true;
  try{
    const loaded=await loadNetworkPage(networkPage,false,manual,true,!manual);
    if(loaded)$('inventoryActivity').textContent=currentNetwork?.review_unavailable?'Review unavailable. Showing evidence only.':'Updated '+new Date().toLocaleTimeString();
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

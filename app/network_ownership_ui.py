"""Shared ownership wording and the Mission Environment review editor."""

OWNERSHIP_LABELS = r'''
<script>
function ownershipLabel(item){
 return ({internal:'Internal',external:'External',likely_internal:'Likely internal',
   unknown:'Unknown',automatic:'Review withdrawn'})[item?.classification]||'Unknown';
}
function ownershipDetail(item){
 const source=item?.basis;
 const note=source==='reviewed'?'Reviewed '+item.network:source==='interface'?'Private interface network '+item.network+' · awaiting review':
   source==='limit'?'Interface evidence exceeds the review limit':source==='unresolved'?'No single scope or address':'No matching review or supported interface';
 return ownershipLabel(item)+' · '+note+(item?.exceptions?' · More specific exceptions apply':'');
}
</script>
'''

OWNERSHIP_PANEL = r'''
<style>
#ownershipIntro{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:12px 0}
#ownershipIntro p{flex:1 1 24rem;margin:0}
#ownershipReviews{margin:12px 0}
#ownershipList>div{padding:9px 0;border-top:1px solid var(--line);display:flex;align-items:center;gap:12px;flex-wrap:wrap;overflow-wrap:anywhere}
#ownershipList button{margin-left:auto}
#ownerDialog{background:var(--panel);border:1px solid var(--line);border-radius:12px;color:var(--text);width:min(94vw,540px);padding:20px;max-height:90vh;overflow:auto;overflow-wrap:anywhere}
#ownerDialog::backdrop{background:#0009}
#ownerDialog h2{margin:0 0 10px}
#ownerForm label{display:grid;gap:5px;margin:10px 0}
#ownerForm :is(select,input){width:100%;max-width:100%}
#ownerDialog li{padding:8px 0}
.owner-mark{display:block;font-size:12px;font-weight:600;overflow-wrap:anywhere;margin-top:5px}
.owner-mark[data-owner=internal]{color:var(--accent)}
.owner-mark[data-owner=likely_internal]{color:var(--warn)}
.observed-table button.owner-edit{font-size:12px;white-space:normal;padding:4px 7px;margin-top:5px;max-width:100%;overflow-wrap:anywhere}
</style>
<div id="ownershipIntro">
 <p>Internal includes mission partner networks. External requires review. Likely internal is a configuration hint. Unknown means ownership is undecided.</p>
 <button id="addOwner" type="button" hidden>Classify a network</button>
</div>
<details id="ownershipReviews"><summary id="ownershipCount">Ownership reviews</summary>
 <p>Review a network here even if it has no saved evidence. The most specific review in this scope wins. Changes apply to current views, including older observations. Collection permissions stay separate.</p>
 <div id="ownershipList"></div>
</details>
<div class="actions" id="ownerPages" hidden>
 <button id="ownerPrev" type="button">Previous scopes</button>
 <span id="ownerPage"></span><button id="ownerNext" type="button">Next scopes</button>
</div>
<div role="status" id="ownershipStatus"></div>
<dialog id="ownerDialog" aria-labelledby="ownerTitle">
 <h2 id="ownerTitle">Network ownership</h2>
 <p id="ownerBasis"></p>
 <form id="ownerForm">
  <label>Network Scope<select id="ownerScope" required></select></label>
  <label>Network CIDR<input id="ownerCidr" required maxlength="64" placeholder="192.0.2.0/24"></label>
  <label>Ownership<select id="ownerValue" required>
   <option value="">Choose ownership</option><option value="internal">Internal (includes mission partners)</option>
   <option value="external">External</option><option value="unknown">Unknown</option>
   <option value="automatic">Withdraw review</option>
  </select></label>
  <p class="muted">Unknown overrides a broader review or interface hint. Withdrawing restores the broader review or hint. These choices never authorize collection.</p>
  <label>Reason for review<input id="ownerReason" required maxlength="500" placeholder="Who confirmed this network and how?"></label>
  <button id="ownerSave" class="primary" type="submit">Save ownership</button>
 </form>
 <p id="ownerMessage" role="status"></p>
 <details id="ownerPast"><summary>Review history</summary><ol id="ownerHistory"></ol><button type="button" id="olderOwners" hidden>Older reviews</button></details>
 <div class="actions"><button id="closeOwner" type="button">Close</button></div>
</dialog>
'''

OWNERSHIP_EDITOR = r'''
const ownerApi='/api/mission-environment/network-ownership',ownerDialog=$('ownerDialog');
let ownerDraft=null,ownerSaving=false;
function reviewFor(scope,network){
 return (state.ownership_reviews||[]).find(r=>r.scope_id===scope&&r.network===network);
}
function ownershipButton(item){
 const button=document.createElement('button');
 button.type='button';button.className='owner-edit';
 button.textContent=state.can_edit?'Review':'Details';
 button.setAttribute('aria-label',button.textContent+' ownership for '+item.network+' in '+item.scope_label);
 button.onclick=()=>openOwnership(item);
 return button;
}
function ownerCell(item,cell){
 const badge=document.createElement('span');
 badge.className='owner-mark';badge.dataset.owner=item.ownership?.classification||'unknown';
 badge.textContent=ownershipLabel(item.ownership)+(item.ownership?.exceptions?' · Exceptions':'');
 badge.title=ownershipDetail(item.ownership);
 cell.append(badge,ownershipButton(item));
}
function renderOwnership(){
 const entries=state.ownership_reviews||[],list=$('ownershipList');
 list.replaceChildren();$('addOwner').hidden=!state.can_edit;
 const paged=state.scope_total>limit;
 $('ownerPages').hidden=!paged;
 $('ownerPrev').disabled=offset===0;$('ownerNext').disabled=offset+limit>=state.scope_total;
 $('ownerPage').textContent='Scopes '+(offset+1)+'–'+Math.min(offset+limit,state.scope_total)+' of '+state.scope_total;
 $('ownershipCount').textContent='Ownership reviews'+(paged?' on this page':'')+' · '+entries.length;
 for(const entry of entries){
   const scope=state.scopes.find(s=>s.scope_id===entry.scope_id);
   if(!scope)continue;
   const row=document.createElement('div'),item={...entry,scope_label:scope.scope_label,ownership:{...entry,basis:entry.classification==='automatic'?'withdrawn':'reviewed'}};
   row.append(scope.scope_label+' · '+entry.network+' · '+ownershipLabel(entry),ownershipButton(item));list.append(row);
 }
}
function openOwnership(item){
 if(pendingOffset!==offset||ownerSaving){
   $('ownershipStatus').textContent='Wait for the network list to refresh before opening a review.';return
 }
 const scope=state.scopes.find(s=>s.scope_id===item?.scope_id);
 const existing=item&&reviewFor(item.scope_id,item.network);
 ownerDraft={scope_id:item?.scope_id,network:item?.network,version:existing?.version||0};
 const editable=state.can_edit&&scope?.scope_active!==false;
 $('ownerForm').reset();$('ownerForm').hidden=!editable;
 $('ownerScope').replaceChildren(new Option('Choose a scope',''),...state.scopes.filter(s=>s.scope_active!==false).map(s=>new Option(s.scope_label,s.scope_id)));
 $('ownerScope').value=item?.scope_id||'';$('ownerScope').disabled=!!item;
 $('ownerCidr').value=item?.network||'';$('ownerCidr').readOnly=!!item;
 $('ownerValue').value=existing&&existing.classification!=='automatic'?existing.classification:'';
 const withdraw=$('ownerValue').querySelector('[value=automatic]');
 withdraw.disabled=withdraw.hidden=!existing||existing.classification==='automatic';
 $('ownerReason').value='';$('ownerMessage').textContent='';
 $('ownerBasis').textContent=item?item.scope_label+' · '+item.network+' · '+
   (item.ownership?.basis==='withdrawn'?'Review withdrawn':ownershipDetail(item.ownership)):
   'Add a specific network to this scope, including an outside network. Use /32 or /128 for a single IP.';
 $('ownerPast').hidden=!existing;$('ownerPast').open=!editable&&!!existing;
 $('ownerHistory').replaceChildren();$('olderOwners').hidden=true;
 ownerDialog.showModal();
 if(existing)readOwnerHistory(ownerDraft,0);
}
async function readOwnerHistory(draft,offset){
 const list=$('ownerHistory'),older=$('olderOwners');
 older.hidden=true;
 try{
   const rows=await api(ownerApi+'?'+new URLSearchParams({scope_id:draft.scope_id,network:draft.network,offset}));
   if(draft!==ownerDraft)return;
   for(const row of rows){
     const li=document.createElement('li');
     li.textContent=ownershipLabel(row)+' · '+row.actor+' · '+new Date(row.recorded_at).toLocaleString()+' · '+row.reason;
     list.append(li);
   }
   older.hidden=rows.length!==20;
   older.onclick=()=>readOwnerHistory(draft,offset+rows.length);
 }catch(error){if(draft===ownerDraft)$('ownerMessage').textContent='History unavailable. '+error.message}
}
$('ownerPrev').onclick=()=>$('previous').click();
$('ownerNext').onclick=()=>$('next').click();
$('addOwner').onclick=()=>openOwnership(null);
$('closeOwner').onclick=()=>ownerDialog.close();
ownerDialog.oncancel=event=>{if(ownerSaving)event.preventDefault()};
ownerDialog.onclose=()=>{ownerDraft=null};
$('ownerForm').onsubmit=async event=>{
 event.preventDefault();if(!ownerDraft||ownerSaving||!state.can_edit)return;
 const payload={scope_id:ownerDraft.scope_id||$('ownerScope').value,network:ownerDraft.network||$('ownerCidr').value.trim(),
   classification:$('ownerValue').value,reason:$('ownerReason').value.trim(),expected_version:ownerDraft.version};
 if(!ownerDraft.network&&reviewFor(payload.scope_id,payload.network)){
   $('ownerMessage').textContent='This network has a review. Close this form and open it under Ownership reviews.';return
 }
 if(!payload.reason){$('ownerMessage').textContent='Enter a reason for this review.';return}
 ownerSaving=true;$('ownerSave').disabled=$('closeOwner').disabled=true;
 $('ownerMessage').textContent='Saving ownership…';
 try{
   const saved=await api(ownerApi,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
   ownerDialog.close();
   const name=state.scopes.find(s=>s.scope_id===saved.scope_id)?.scope_label;
   $('ownershipStatus').textContent=[name,saved.network,ownershipLabel(saved)].filter(Boolean).join(' · ')+
     '. Review saved. Refresh open maps and reopen Communications to see changes.';
   try{
     const previous=state,revision=pageRevision;
     const next=await api('/api/mission-environment?'+new URLSearchParams({limit,offset}));
     if(state!==previous||revision!==pageRevision)return;
     state.ownership_reviews=next.ownership_reviews;state.observed_networks=next.observed_networks;
     state.observed_network_metadata=next.observed_network_metadata;renderObserved();renderOwnership();
   }catch{$('ownershipStatus').textContent='Review saved. Reload Mission Environment to display the latest ownership.'}
 }catch(error){$('ownerMessage').textContent=error.message}
 finally{ownerSaving=false;$('ownerSave').disabled=$('closeOwner').disabled=false}
};
'''

"""On-demand review of saved device reports, independent of the vault UI."""

REVIEW_PANEL = r'''
<style>
#collectionPlan {min-width:0;display:grid;grid-template-columns:minmax(0,1fr);gap:16px;align-items:start;scroll-margin-top:84px}
#collectionPlan [hidden] {display:none!important}
#deviceWorkflow {container-type:inline-size;min-width:0}
#planPanel {min-width:0;display:flex;flex-direction:column;padding:0;overflow:hidden;max-height:calc(100dvh - 108px);scroll-margin-top:84px;border-color:var(--accent)}
#planPanel .plan-heading,#planPanel .plan-links {display:flex;align-items:center;flex-wrap:wrap;gap:6px}
#planPanel .plan-heading {justify-content:space-between;padding:12px 16px;border-bottom:1px solid var(--line)}
#planPanel .plan-heading button {font-size:12px;padding:7px 10px}
#planBack {font-weight:700}
#planMessage {padding:9px 16px;font-size:13px;max-height:14dvh;overflow:auto;overflow-wrap:anywhere;border-bottom:1px solid var(--line)}
#planMessage.bad {color:var(--bad)}
#planMessage.warn {color:var(--warn)}
#planMessage.good {color:var(--good)}
#planBody {overflow:auto;min-height:0;overscroll-behavior:contain;container-type:inline-size;overflow-wrap:anywhere;scroll-padding:14px}
#planBody>section {min-width:0;padding:16px;scroll-margin-top:0}
#planBody>section+section {border-top:1px solid var(--line)}
#planBody pre {white-space:pre-wrap;overflow-wrap:anywhere}
#planBody .two {grid-template-columns:repeat(2,minmax(0,1fr))}
#planBody .two>div,#planBody :is(input,textarea,select) {min-width:0;max-width:100%}
#planBody :is(.actions,.section-head) {flex-wrap:wrap}
#planBody button {max-width:100%;white-space:normal}
#deviceWorkflow .review-actions {display:flex;flex-wrap:wrap;gap:8px}
@container (max-width:440px) {#planBody .two {grid-template-columns:minmax(0,1fr)}}
@container (min-width:1090px) {
  #collectionPlan.plan-open {grid-template-columns:minmax(0,1fr) minmax(480px,40%)}
  #collectionPlan.plan-open #deviceWorkflow {grid-column:1}
  #planPanel {position:sticky;top:84px}
}
@container (max-width:1089.99px) {#collectionPlan.plan-open #deviceWorkflow {display:none}}
@media(max-height:520px) {
  #planPanel {max-height:none;position:static}
  #planBody {overflow:visible}
}
#deviceReview .review-body {overflow-wrap:anywhere}
#reviewTotals {font-weight:650}
#reviewList {max-height:440px;overflow:auto;overscroll-behavior:contain}
#reviewList details[open] {background:color-mix(in srgb,var(--accent) 6%,transparent)}
#reviewList summary:hover {background:color-mix(in srgb,var(--accent) 9%,transparent)}
#manualPlan,#reviewList details,#deviceReview {scroll-margin-top:115px}
#deviceWorkflow .review-steps {font-size:13px;color:var(--muted);font-weight:650}
#deviceWorkflow .review-steps b {color:var(--accent)}
#reviewList summary small:empty,#reviewMessage:empty,#reviewPolicy:empty {display:none}
#collectionProfiles>summary {cursor:pointer;font-weight:650}
#deviceVault .profile-manager {max-width:820px;margin:auto}
#reviewCount {margin:12px 0}
#deviceReview .review-head,#deviceReview .review-tools {display:flex;gap:10px;flex-wrap:wrap;align-items:center}
#deviceReview .review-head {justify-content:space-between}
#deviceReview .review-head h2 {margin:0}
#deviceReview .review-tools label {flex:1 1 160px;margin:0}
#deviceReview .review-tools label:first-child {flex:2 1 220px}
#deviceReview .review-tools select,#deviceReview .review-tools input {margin-top:4px}
#reviewList details {border-bottom:1px solid var(--line)}
#reviewList summary {cursor:pointer;padding:14px 2px;display:grid;gap:10px;align-items:center;grid-template-columns:1.4fr 1fr 1fr auto}
#reviewList summary::after {content:'+';font-size:18px}
#reviewList details[open] summary::after {content:'−'}
#reviewList summary strong,#reviewList summary small {display:block}
#reviewList summary small {color:var(--muted);font-size:12px}
#reviewList [data-status] {font-weight:650;border-left:3px solid var(--muted);padding-left:9px}
#reviewList [data-status="approved"] {border-color:var(--good)}
#reviewList [data-status="review"] {border-color:var(--accent)}
#reviewList [data-status="blocked"] {border-color:#d7a347}
#reviewList .review-info {padding:0 12px 16px;border-left:2px solid var(--line)}
#reviewList .review-info p {margin:6px 0}
#reviewList .review-info button {margin:8px 8px 0 0}
@media(max-width:660px){#reviewList summary {grid-template-columns:1fr 1fr auto}
#reviewList summary>span:nth-child(2){grid-row:2;grid-column:1/3}}
</style>
<section class="panel wide" id="deviceWorkflow">
<div id="deviceReview" hidden aria-labelledby="reviewTitle"><div class="review-body">
 <div class="review-head"><h2 id="reviewTitle">Device review queue</h2>
 <div class="review-actions"><button type="button" class="secondary" id="reviewReload">Refresh</button>
 <button type="button" id="reviewClose" aria-controls="planPanel" aria-expanded="false">Enter device manually</button></div></div>
 <p id="reviewTotals" role="status"></p>
 <p class="review-steps"><b>1</b> Choose a device and account &nbsp; &rsaquo; &nbsp; <b>2</b> Review the plan &nbsp; &rsaquo; &nbsp; <b>3</b> Start one collection</p>
 <div class="hint">Expand an IP to review its latest report and accounts. Planning approval never starts a connection.</div>
 <p id="reviewPolicy" class="meta"></p>
 <div class="review-tools">
 <label>Search devices<input type="search" id="reviewSearch" placeholder="IP, name, account or platform"></label>
 <label>Status<select id="reviewFilter"><option value="">All statuses</option><option value="review">Needs review</option><option value="approved">Approved for planning</option><option value="blocked">Blocked</option><option value="known">Known</option></select></label>
 <label>Show<select id="reviewSource"><option value="">All devices</option><option value="peer">Reported neighbors</option><option value="direct">Device reports</option><option value="profile">Saved profiles</option><option value="missing">No profile</option><option value="failed">Last pull failed</option><option value="complete">Last pull completed</option></select></label>
 </div>
 <p id="reviewMessage" role="status"></p><div id="reviewResults"><div id="reviewList"></div>
 <div class="review-head"><span class="meta" id="reviewCount"></span>
 <div><button id="reviewPrev" type="button" class="secondary">Previous</button>
 <button id="reviewNext" type="button" class="secondary">Next</button></div></div></div>
</div></div><p class="hint" id="reviewPreview">The queue requires a signed-in analyst over HTTPS. <button type="button" id="fallbackPlan" aria-controls="planPanel" aria-expanded="false">Enter device manually</button></p></section>
'''

REVIEW_SCRIPT = r'''
const deviceReview=(()=>{
  const dialog=$('deviceReview'),list=$('reviewList'),msg=$('reviewMessage');
  const api='/api/device-configs/review-queue',size=10;
  const status={review:'Needs review',approved:'Approved for planning',blocked:'Blocked',known:'Known'};
  let data=null,offset=0,serial=0,busy=false;
  const add=(parent,tag,text)=>{const e=document.createElement(tag);e.textContent=text;parent.append(e);return e};
  const action=(parent,label,fn)=>{
    const b=add(parent,'button',label);b.type='button';b.className='secondary';b.onclick=fn;
  };
  const direct=o=>['Upload','Collection'].includes(o.kind);
  function lock(value){
    busy=value;
    for(const id of ['reviewClose','reviewReload','reviewSearch','reviewSource','reviewFilter'])$(id).disabled=value;
    for(const b of list.querySelectorAll('button'))b.disabled=value;
    if(value)$('reviewPrev').disabled=$('reviewNext').disabled=true;
  }
  async function decide(row){
    const approve=row.status==='review';
    if(busy||!confirm((approve?'Approve ':'Withdraw approval for ')+row.address+' in '+data.scope+' for planning? No device will be contacted.'))return;
    lock(true);msg.textContent='Saving decision…';
    let message;
    try{
      const r=await fetch(api,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
        fingerprint:row.fingerprint,revision:row.decision?.revision||0,approve})});
      message=r.ok?'Decision saved for '+row.address+'.':r.status===409?'Review changed. No decision saved.':'Decision could not be saved.';
    }catch{message='Save could not be confirmed. Check the refreshed decision before retrying.'}
    finally{lock(false)}
    await refresh(message);
  }
  async function choose(profile,row){
    const index=serial;
    if(busy)return;
    if(!await loadCollectionProfiles()){msg.textContent='Could not load the profile. Refresh and try again.';return}
    if(busy||index!==serial||dialog.hidden||!$('activeDeviceContact').hidden||currentDeviceTask()!=='collectionPlan')return;
    const p=deviceCollectionProfiles.find(v=>v.profile_id===profile.id&&v.version===profile.version);
    if(!p||p.settings.device_address!==row.address){await refresh('The profile changed. Review it again.');return}
    if(!confirm('Load '+profile.account+'@'+row.address+':'+profile.port+' · '+profile.name+'? This replaces the working fields. You still need to review and start the plan.'))return;
    applyCollectionProfile(p);
    openPlan();
  }
  function details(box,row){
    const info=add(box,'div','');info.className='review-info';
    add(info,'p',row.reason+(row.conflict?' · Resolve conflicting identity evidence.':''));
    if(row.decision)add(info,'p',(row.decision.approved?'Approved':'Withdrawn')+' by '+row.decision.actor+' · '+row.decision.time);
    for(const report of row.reports){
      const src=report.source,line=add(info,'p','');
      const source=add(line,'a',report.kind+' · '+src.reporter);
      source.href='/evidence-library?device='+encodeURIComponent(src.run);
      source.target='_blank';source.rel='noopener';
      line.append(' · '+[report.local,report.remote?'peer port '+report.remote:'',report.name,report.chassis?'Chassis '+report.chassis:'',
        report.platform.join(' / '),report.roles.filter(Boolean).join(' + '),
        report.declared?'collection label '+report.declared:'',src.time].filter(Boolean).join(' · '));
    }
    if(row.history?.length){
      add(info,'strong','Recent collection outcomes · up to 10 for this IP');
      for(const h of row.history){
        add(info,'p',[h.status+(h.authentication_failed?' (authentication failed)':''),h.account,
          h.port?'port '+h.port:'',h.version?'profile v'+h.version:'',h.time].filter(Boolean).join(' · '));
      }
    }
    if(!row.profiles.length)add(info,'p','No matching scoped profile. Review the IP and save a named profile separately.');
    for(const p of row.profiles){
      add(info,'p','Profile · '+p.name+' v'+p.version+' · '+p.vendor+' · '+p.account+' · port '+p.port);
      if(['approved','known'].includes(row.status)&&activeCollectionEnabled)
        action(info,'Load '+p.account+' · '+p.name,()=>choose(p,row));
    }
    if(['review','approved'].includes(row.status))
      action(info,row.status==='review'?'Approve IP for planning':'Withdraw approval',()=>decide(row));
  }
  function render(){
    list.replaceChildren();
    const query=$('reviewSearch').value.toLowerCase().trim(),filter=$('reviewFilter').value,source=$('reviewSource').value;
    const rows=(data?.rows||[]).filter(row=>{
      if(filter&&filter!==row.status)return false;
      if(source==='failed'&&row.history?.[0]?.status!=='Failed'||source==='complete'&&row.history?.[0]?.status!=='Completed')return false;
      if(source==='peer'&&!row.peer||source==='profile'&&!row.profiles.length||source==='missing'&&row.profiles.length||
         source==='direct'&&!row.reports.some(direct))return false;
      return !query||[row.address,row.name,...row.platforms,...row.profiles.flatMap(p=>[p.name,p.vendor,p.label,p.account]),
        ...row.reports.flatMap(o=>[o.name,o.declared,o.source.reporter,...o.roles])].join(' ').toLowerCase().includes(query);
    });
    offset=Math.min(offset,Math.max(0,Math.floor((rows.length-1)/size)*size));
    for(const row of rows.slice(offset,offset+size)){
      const box=add(list,'details',''),head=add(box,'summary',''),title=add(head,'span','');
      add(title,'strong',row.name||row.address||'Unidentified device');
      add(title,'small',row.address&&row.name!==row.address?row.address:row.address?'':'No management IPv4');
      const identity=add(head,'span',row.platforms.join(' / ')||'Platform unknown');
      add(identity,'small',[...new Set(row.reports.map(o=>o.kind)),row.profiles.length?'Profile':''].filter(Boolean).join(' · '));
      if(row.history?.length){
        const latest=row.history[0];add(title,'small',latest.status+' · '+(latest.account||'Account unknown'));
      }
      const badge=add(head,'span',status[row.status]);badge.dataset.status=row.status;
      add(badge,'small',row.conflict?'Identity conflict':row.status==='blocked'?row.reason:
        row.profiles.length+' matching profile'+(row.profiles.length===1?'':'s'));
      box.ontoggle=()=>{if(box.open&&box.childElementCount===1)details(box,row)};
    }
    $('reviewPrev').disabled=!offset;$('reviewNext').disabled=offset+size>=rows.length;
    $('reviewCount').textContent=rows.length?(offset+1)+'–'+Math.min(offset+size,rows.length)+' of '+rows.length:
      !data?'':data.rows.length?'No matches. Change the search or filters.':'No scoped devices to review.';
  }
  async function refresh(message=''){
    if(busy)return;
    const id=++serial;
    data=null;render();msg.textContent=message;$('reviewPolicy').textContent='';$('reviewTotals').textContent='Reading retained evidence…';
    try{
      const r=await fetch(api,{cache:'no-store'});if(!r.ok)throw Error();
      const next=await r.json();if(id!==serial)return;
      data=next;
      const count=k=>data.rows.filter(row=>row.status===k).length;
      const summary=(data.scope||'No reviewed scope')+' · '+data.rows.length+' listed · '+count('review')+' need review · '+
        count('approved')+' approved · '+count('blocked')+' blocked';
      $('reviewTotals').textContent=summary;
      $('reviewPolicy').textContent=[...data.warnings,!data.enabled&&data.scope?'An administrator must enable the device boundary for planning approvals.':'',
        !activeCollectionEnabled?'Analysis only. Live collection disabled.':''].filter(Boolean).join(' ');
      render();
    }catch{if(id===serial){$('reviewTotals').textContent='Queue unavailable. Check your session and refresh.'}}
  }
  const panel=$('planPanel'),workspace=$('collectionPlan');
  let returnTo=null;
  function setOpen(open){
    panel.hidden=!open;
    workspace.classList.toggle('plan-open',open);
    for(const id of ['reviewClose','fallbackPlan'])$(id).setAttribute('aria-expanded',String(open));
  }
  function jump(id){
    if(panel.hidden||currentDeviceTask()!=='collectionPlan')return;
    const target=$(id);
    target.scrollIntoView({block:'nearest'});
    if($('planBody').scrollHeight>$('planBody').clientHeight){
      $('planBody').scrollTop+=target.getBoundingClientRect().top-$('planBody').getBoundingClientRect().top;
    }
  }
  function openPlan(field='address'){
    if(!$('activeDeviceContact').hidden)return;
    if(panel.hidden)returnTo=document.activeElement;
    if(currentDeviceTask()!=='collectionPlan'){
      if(window.NCTOpenTask)window.NCTOpenTask('#collectionPlan');else location.hash='collectionPlan';
    }
    setOpen(true);
    $('planMessage').hidden=true;
    $('planBody').scrollTop=0;
    workspace.scrollIntoView({block:'start',behavior:'instant'});
    $(field).focus({preventScroll:true});
    $(field).scrollIntoView({block:'nearest'});
  }
  function backToQueue(){
    if(!$('activeDeviceContact').hidden)return;
    invalidateCollectionPreview();
    setOpen(false);
    const target=returnTo?.isConnected&&$('deviceWorkflow').contains(returnTo)&&returnTo.getClientRects().length
      ?returnTo:dialog.hidden?$('fallbackPlan'):$('reviewClose');
    target.focus({preventScroll:true});
    target.scrollIntoView({block:'nearest'});
    returnTo=null;
  }
  function contact(active){
    $('planBack').disabled=active;
    $('deviceWorkflow').inert=active;
    $('manualPlan').inert=active;
    $('preview').disabled=active;
    if(active)$('startSsh').disabled=true;
    if(active){
      setOpen(true);
      jump('activeDeviceContact');
    }
  }
  $('planBack').onclick=backToQueue;
  for(const button of panel.querySelectorAll('[data-section]')){
    button.onclick=()=>{const id=button.dataset.section;jump(id);$(id).focus({preventScroll:true})};
  }
  panel.addEventListener('keydown',event=>{
    if(event.key==='Escape'&&!event.defaultPrevented&&!document.querySelector('dialog[open]')){
      event.preventDefault();backToQueue();
    }
  });
  $('reviewClose').onclick=$('fallbackPlan').onclick=()=>openPlan();
  document.addEventListener('nct:collection-tutorial',event=>{
    if($('activeDeviceContact').hidden){
      if(!panel.contains(event.detail)&&!panel.hidden)invalidateCollectionPreview();
      setOpen(panel.contains(event.detail));
    }
  });
  $('reviewReload').onclick=()=>refresh();
  for(const id of ['reviewSearch','reviewSource','reviewFilter'])$(id).oninput=()=>{offset=0;render()};
  $('reviewPrev').onclick=()=>{offset-=size;render()};$('reviewNext').onclick=()=>{offset+=size;render()};
  async function refreshAfterCollection(result){
    const after=$('reviewAfter');after.replaceChildren();
    if(dialog.hidden)return;
    await refresh();
    if(!data){after.textContent='Could not refresh device review. Open the queue to retry.';return}
    const peers=data.rows.filter(r=>r.reports.some(o=>!direct(o)&&o.source.run===result.run_id));
    after.textContent=result.status==='completed'?(peers.length?peers.length+' reported neighbor rows from this collection. ':
      'No matching neighbor reports in this queue for the collection. '):'Review the collection outcome before continuing. ';
    action(after,'Open device review queue',()=>{
      $('reviewFilter').value=$('reviewSearch').value='';$('reviewSource').value=peers.length?'peer':'';offset=0;
      render();backToQueue();dialog.scrollIntoView({block:'start'});$('reviewSearch').focus({preventScroll:true});
    });
  }
  return {refresh,refreshAfterCollection,openPlan,contact,jump};
})();
'''

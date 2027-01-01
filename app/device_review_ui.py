"""On-demand review of saved device reports, independent of the vault UI."""

REVIEW_PANEL = r'''
<style>
#collectionPlan {min-width:0;display:grid;grid-template-columns:minmax(0,1fr);gap:16px;align-items:start;scroll-margin-top:84px}
body[data-nct-task="collectionPlan"] #notice:has(~ * #collectionPlan.plan-open #planMessage:not([hidden])) {visibility:hidden}
#collectionPlan [hidden] {display:none!important}
#deviceWorkflow {container-type:inline-size;min-width:0}
#planPanel {min-width:0;display:flex;flex-direction:column;padding:0;overflow:hidden;max-height:calc(100dvh - 108px);scroll-margin-top:84px;border-color:var(--accent)}
#planPanel .plan-heading,#planPanel .plan-links {display:flex;align-items:center;flex-wrap:wrap;gap:6px}
#planPanel .plan-heading {justify-content:space-between;padding:12px 16px;border-bottom:1px solid var(--line)}
#planPanel .plan-submit {margin:0;padding:10px 16px;display:flex;flex-wrap:wrap;gap:8px;border-top:1px solid var(--line)}
#planPanel .plan-submit button {flex:1 1 auto;font-size:13px}
#planPanel .plan-heading button {font-size:12px;padding:7px 10px}
#planBack {font-weight:700}
#planPanel .plan-heading,#planPanel .plan-submit,#planMessage {flex:none}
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
#reviewScroll {max-height:465px;overflow:auto;overscroll-behavior:contain;scroll-padding-top:42px}
#reviewTable {width:100%;table-layout:fixed;border-collapse:separate;border-spacing:0;font-size:13px}
#reviewTable :is(th,td) {text-align:left;padding:11px 8px;vertical-align:middle;border-bottom:1px solid var(--line);white-space:normal;overflow-wrap:anywhere}
#reviewTable th {position:sticky;top:0;background:var(--panel);color:var(--muted);font-size:12px;z-index:1}
#reviewTable th:first-child {width:142px}
#reviewTable th:last-child {width:86px}
#reviewTable .review-row:hover {background:color-mix(in srgb,var(--accent) 4%,transparent)}
#reviewTable .review-row.selected {background:color-mix(in srgb,var(--accent) 9%,transparent)}
#reviewTable .review-row.selected td:first-child {box-shadow:inset 3px 0 var(--accent)}
#reviewList .review-ip {background:transparent!important;color:var(--accent);border:0;padding:6px 0;font:bold 13px monospace;text-decoration:underline;text-underline-offset:3px}
#reviewList .review-ip:hover {text-decoration-thickness:2px}
#reviewList .review-toggle {padding:6px 9px;font-size:12px}
#reviewList small {display:block;color:var(--muted);font-size:12px;margin-top:3px}
#reviewList .review-failure {color:var(--warn)}
#reviewAccountPanel {border-left:3px solid var(--accent);padding:1px 12px 10px;background:color-mix(in srgb,var(--accent) 6%,transparent);margin-bottom:12px}
#reviewAccountPanel p {margin:7px 0 0}
#manualPlan,#deviceReview {scroll-margin-top:115px}
#deviceWorkflow .review-steps {font-size:13px;color:var(--muted);font-weight:650}
#deviceWorkflow .review-steps b {color:var(--accent)}
#reviewList small:empty,#reviewMessage:empty,#reviewPolicy:empty {display:none}
#collectionProfiles>summary {cursor:pointer;font-weight:650}
#deviceVault .profile-manager {max-width:820px;margin:auto}
#reviewCount {margin:12px 0}
#reviewScroll+.review-head {margin-top:6px;border-top:1px solid var(--line)}
#deviceReview .review-head,#deviceReview .review-tools {display:flex;gap:10px;flex-wrap:wrap;align-items:center}
#deviceReview .review-head {justify-content:space-between}
#deviceReview .review-head h2 {margin:0}
#deviceReview .review-tools {margin:12px 0 6px}
#deviceReview .review-tools label {flex:1 1 160px;margin:0}
#deviceReview .review-tools label:first-child {flex:2 1 220px}
#deviceReview .review-tools select,#deviceReview .review-tools input {margin-top:4px}
#reviewTable .compact {display:none}
@container (max-width:880px) {
  #reviewTable .extra {width:0;max-width:0;overflow:hidden;padding:0;visibility:hidden;white-space:nowrap}
  #reviewTable .compact {display:block}
  #reviewTable {min-width:545px}
  #reviewTable :is(th,td) {padding:9px 5px}
  #reviewTable th:first-child {width:136px}
  #reviewTable th:last-child {width:78px}
}
#reviewList .compact-pull {display:none}
@container (max-width:580px) {
  #reviewTable {min-width:0}
  #reviewTable th:first-child {width:29%}
  #reviewTable th:last-child {width:76px}
  #reviewTable th:nth-child(5),#reviewList .review-row>td:nth-child(5) {width:0;max-width:0;overflow:hidden;padding:0;visibility:hidden;white-space:nowrap}
  #reviewList .review-toggle {padding-inline:4px;white-space:nowrap}
  #reviewList .compact-pull {display:block}
}
#reviewList [data-status] {font-weight:650;border-left:3px solid var(--muted);padding-left:9px}
#reviewList [data-status="approved"] {border-color:var(--good)}
#reviewList [data-status="review"] {border-color:var(--accent)}
#reviewList [data-status="blocked"] {border-color:#d7a347}
#reviewList .review-info {padding:0 12px 16px;border-left:2px solid var(--line)}
#reviewList .review-info fieldset {min-width:0;border:1px solid var(--line);padding:12px;margin:10px 0}
#reviewList .review-info fieldset label {display:block;margin:8px 0;overflow-wrap:anywhere}
#reviewList .review-info fieldset input[type=checkbox] {width:auto;margin:0 6px 0 0}
#reviewList .review-info fieldset input[type=text] {display:block;max-width:100%;width:36em}
#reviewList .review-info p {margin:6px 0}
#reviewList .review-info button {margin:8px 8px 0 0}
</style>
<section class="panel wide" id="deviceWorkflow">
<div id="deviceReview" hidden aria-labelledby="reviewTitle"><div class="review-body">
 <div class="review-head"><h2 id="reviewTitle">Device review queue</h2>
 <div class="review-actions"><button type="button" class="secondary" id="reviewReload">Refresh</button>
 <button type="button" id="reviewClose" aria-controls="planPanel" aria-expanded="false">Enter device manually</button></div></div>
 <p id="reviewTotals" role="status"></p>
 <p class="review-steps"><b>1</b> Choose a device and account &nbsp; &rsaquo; &nbsp; <b>2</b> Review the plan &nbsp; &rsaquo; &nbsp; <b>3</b> Start one collection</p>
 <div class="hint" data-guide-heading="Device identity" data-guide-note="Open Details to review hardware, software and roles from retained reports. Match the IP and scope. An Evidence only row opens the source without changing your collection plan.">Select a known or approved IP to fill the plan. Open Details for evidence and restrictions.</div>
 <p id="reviewPolicy" class="meta"></p>
 <button type="button" class="secondary" id="reviewAccess" hidden>Manage boundary and credentials</button>
 <div class="review-tools">
 <label>Search devices<input type="search" id="reviewSearch" placeholder="IP, scope or name"></label>
 <label>Status<select id="reviewFilter"><option value="">All statuses</option><option value="review">Needs review</option><option value="approved">Approved for planning</option><option value="blocked">Blocked</option><option value="known">Known</option><option value="evidence">Evidence only</option></select></label>
 <label>Show<select id="reviewSource"><option value="">All devices</option><option value="management">Management choices</option><option value="skipped">Skipped this review</option><option value="peer">Reported neighbors</option><option value="direct">Device reports</option><option value="profile">Saved profiles</option><option value="missing">No profile</option><option value="failed">Last pull failed</option><option value="complete">Last pull completed</option></select></label>
 </div>
 <div id="managementContext" hidden><span id="managementSource"></span>
 <button id="managementBack" type="button" class="secondary">Back to evidence</button></div>
 <p id="reviewMessage" role="status"></p><div id="reviewResults"><div id="reviewScroll">
 <table id="reviewTable" aria-labelledby="reviewTitle"><thead><tr>
 <th scope="col">IP address</th><th class="extra" scope="col">Device</th><th scope="col">Platform / role</th>
 <th scope="col" class="extra">Accounts</th><th scope="col">Last pull</th><th scope="col">Planning</th><th scope="col">Evidence</th>
 </tr></thead><tbody id="reviewList"></tbody></table></div>
 <div class="review-head"><span class="meta" id="reviewCount"></span>
 <div><button id="reviewPrev" type="button" class="secondary">Previous</button>
 <button id="reviewNext" type="button" class="secondary">Next</button></div></div></div>
</div></div><p class="hint" id="reviewPreview">The queue requires a signed-in analyst over HTTPS. <button type="button" id="fallbackPlan" aria-controls="planPanel" aria-expanded="false">Enter device manually</button></p></section>
'''

REVIEW_SCRIPT = r'''
const deviceReview=(()=>{
  const dialog=$('deviceReview'),list=$('reviewList'),msg=$('reviewMessage');
  const api='/api/device-configs/review-queue',size=10;
  const status={review:'Needs review',approved:'Approved for planning',blocked:'Blocked',known:'Known',evidence:'Evidence only'};
  let data=null,offset=0,serial=0,busy=false;
  const add=(parent,tag,text)=>{const e=document.createElement(tag);e.textContent=text;parent.append(e);return e};
  const action=(parent,label,fn)=>{
    const b=add(parent,'button',label);b.type='button';b.className='secondary';b.onclick=fn;return b;
  };
  const hasProfile=row=>row.profiles.length||row.profile_labels?.length;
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
    if(selection?.row.fingerprint===row.fingerprint)invalidateCollectionPreview();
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
  const picker=$('reviewAccount');
  let selection=null,checking=false;
  const platforms=row=>[...new Set([...row.platforms,...row.profiles.map(p=>p.vendor),
    ...row.reports.map(o=>o.declared)].filter(Boolean).map(v=>v.toLowerCase()))];
  const roles=row=>[...new Set(row.reports.flatMap(o=>o.roles).filter(Boolean).map(v=>v.toLowerCase()))];
  const eligible=row=>row.fingerprint&&row.address&&!row.conflict&&activeCollectionEnabled&&['approved','known'].includes(row.status);
  const skipped=new WeakSet();
  let origin=null;
  function showManagement(row){
    if(busy||checking)return;
    origin={row,offset,query:$('reviewSearch').value,filter:$('reviewFilter').value,source:$('reviewSource').value};
    $('managementSource').textContent='Evidence · '+[row.address||row.name,row.scope_label].filter(Boolean).join(' · ')+
      ' — Choose independently in '+data.scope+'. Verify the device before planning.';
    $('managementContext').hidden=false;
    $('reviewSource').value='management';
    $('reviewFilter').value=$('reviewSearch').value='';
    offset=0;render();
    $('reviewSearch').focus();
  }
  function clearOrigin(){
    origin=null;$('managementContext').hidden=true;$('managementSource').textContent='';
  }
  $('managementBack').onclick=()=>{
    if(!origin||busy||checking)return;
    const previous=origin;
    clearOrigin();
    $('reviewSearch').value=previous.query;$('reviewFilter').value=previous.filter;
    $('reviewSource').value=previous.source;offset=previous.offset;render(previous.row);
  };
  function clearSelection(){
    selection=null;
    $('reviewAccountPanel').hidden=true;
    picker.replaceChildren();
    list.querySelector('.selected')?.classList.remove('selected');
  }
  function draftChanged(){
    if(!selection)return;
    if($('address').value!==selection.row.address||$('preferredScope').value!==selection.scope){
      clearSelection();
      $('username').value=$('additionalCommands').value='';$('port').value='22';
      notice('Target changed. Review the device and enter the account for the new target.','warn');return;
    }
    picker.value='';
  }
  async function prefill(row,link){
    if(busy||checking||!eligible(row)||skipped.has(row)||!data.enabled||!$('activeDeviceContact').hidden)return;
    const scope=data.scope_id,sequence=serial,revision=previewRequestRevision;
    checking=true;
    let ok=false;
    try{ok=await stillEligible({row,scope})}catch{/* Keep any existing draft on failure. */}
    finally{checking=false}
    if(!link.isConnected||sequence!==serial||!link.getClientRects().length||revision!==previewRequestRevision||busy||skipped.has(row)||
       currentDeviceTask()!=='collectionPlan'||!$('activeDeviceContact').hidden)return;
    if(!ok){msg.textContent='Choice unavailable or changed. Refresh and review again. Your draft is unchanged.';return}
    if(!data.scope_id||!deviceScopeOptions.some(s=>s.scope_id===data.scope_id)){
      msg.textContent='The reviewed scope is unavailable. Reload the page and check Mission Environment.';return;
    }
    if(['address','deviceName','username','reason','additionalCommands','collectionProfileName','collectionProfileDescription']
        .some(id=>$(id).value)&&!confirm('Replace the working plan with '+row.address+' in '+data.scope+'? Unsaved device settings and notes will be cleared.'))return;
    const hints=platforms(row),vendor=hints.length===1?hints[0]:'';
    const supported=[...$('vendor').options].some(o=>o.value===vendor);
    const types=roles(row);
    copyCollectionSettings({device_address:row.address,device_name:row.name!==row.address?row.name:'',
      vendor:supported?vendor:'',device_types:types.includes('switch')&&types.length>1?[]:types,
      preferred_scope_id:data.scope_id},true);
    selection={row,scope:data.scope_id};
    list.querySelector('.selected')?.classList.remove('selected');
    link.closest('tr').classList.add('selected');
    $('reviewAccountPanel').hidden=false;
    $('reviewAccountLabel').textContent=['Account for '+row.address,row.name!==row.address?row.name:'',data.scope].filter(Boolean).join(' · ');
    const available=row.profiles.length>0;
    picker.add(new Option(available?'Select an assigned account':'No assigned accounts',''));
    picker.options[0].disabled=true;
    for(const p of row.profiles)picker.add(new Option(p.account+' · '+p.name+' · port '+p.port+' · v'+p.version,p.id));
    picker.disabled=!available;
    $('reviewAccountHint').textContent=available?
      'Select an account to load its settings. Check the SSH request before responding. A saved password requires a recognized password prompt.':
      'Enter an authorized username below or ask an administrator to assign a profile.';
    $('collectionProfiles').open=false;
    openPlan(available?'reviewAccount':'username');
    returnTo=link;
  }
  async function stillEligible(chosen){
    const response=await fetch(api,{cache:'no-store'});
    if(!response.ok)throw Error();
    const next=await response.json(),row=chosen.row;
    return next.enabled&&next.scope_id===chosen.scope&&next.rows.some(item=>eligible(item)&&
      item.address===row.address&&item.fingerprint===row.fingerprint&&item.status===row.status&&
      item.decision?.revision===row.decision?.revision);
  }
  function stale(){
    invalidateCollectionPreview();
    notice('Could not verify this selection. Return to the queue, refresh and select the IP again.','warn');
  }
  async function canSubmit(){
    if(checking)return false;
    if(!selection)return true;
    if(busy){notice('Wait for the planning decision before starting.','warn');return false}
    const chosen=selection,revision=previewRequestRevision;
    checking=true;picker.disabled=true;$('startSsh').disabled=true;
    try{
      const ok=await stillEligible(chosen);
      if(busy||selection!==chosen||revision!==previewRequestRevision||panel.hidden||currentDeviceTask()!=='collectionPlan')return false;
      if(ok&&$('address').value===chosen.row.address&&$('preferredScope').value===chosen.scope)return true;
    }catch{/* A failed recheck cannot authorize contact. */}
    finally{checking=false;picker.disabled=!selection?.row.profiles.length}
    if(chosen===selection)stale();
    return false;
  }
  picker.onchange=async()=>{
    const chosen=selection,profile=chosen?.row.profiles.find(p=>p.id===picker.value);
    if(!profile)return;
    const previous=collectionProfileExact?activeCollectionProfile?.profile_id:'';
    picker.value=previous||'';
    if(checking||busy)return;
    if(!confirm('Apply '+profile.account+'@'+chosen.row.address+':'+profile.port+' · '+profile.name+'? This replaces device settings and commands.'))return;
    invalidateCollectionPreview();
    const revision=previewRequestRevision;
    checking=picker.disabled=true;
    notice('Checking the assigned profile…');
    try{
      const [ok,response]=await Promise.all([stillEligible(chosen),fetch('/api/device-configs/profiles',{cache:'no-store'})]);
      if(!response.ok)throw Error();
      const profiles=await response.json();
      if(selection!==chosen||revision!==previewRequestRevision||panel.hidden||currentDeviceTask()!=='collectionPlan'||!$('activeDeviceContact').hidden)return;
      const p=profiles.find(v=>v.profile_id===profile.id&&v.version===profile.version);
      const s=p?.settings;
      if(!ok||!s||s.device_address!==chosen.row.address||s.preferred_scope_id!==chosen.scope||
          s.username!==profile.account||s.ssh_port!==profile.port||s.vendor!==profile.vendor||p.name!==profile.name||
          $('preferredScope').value!==chosen.scope){stale();return}
      deviceCollectionProfiles=profiles;renderCollectionProfileOptions(p.profile_id);
      applyCollectionProfile(p,true);
      picker.value=profile.id;
      notice('Account applied. Check the capture interface and generate the command set.','good');
    }catch{if(selection===chosen)stale()}
    finally{checking=false;picker.disabled=!selection?.row.profiles.length}
  };
  function identityReview(info,row){
    const a=row.assessment;
    if(!a){add(info,'p','No unambiguous local software report. Labels and neighbor claims are hints only.');return}
    const box=add(info,'fieldset',''),prior=a.decision,observed=Object.keys(a.indicators);
    add(box,'legend','Device identity · '+row.address);
    add(box,'p',[a.family,a.platform].filter((v,i,x)=>x.indexOf(v)===i).join(' · ')+
      ' · Make: '+(a.make||'Unknown')+' · Model: '+(a.model||'Unknown'));
    add(box,'p','Configuration indicators: '+(Object.entries(a.indicators).map(([role,why])=>role+' ('+why+')').join(', ')||'None confirmed'));
    if(!a.token){
      add(box,'p',row.status==='blocked'?row.reason:!a.bound?'Read only. Open Collection History to check the scope, device address and capture receipt. If capture failed, leave this result unverified and ask an administrator to review the run before retrying.':
        'No supported role evidence. Leave this device unclassified.');return;
    }
    if(prior)add(box,'p','Saved by '+prior.actor+' · '+prior.time+' · '+prior.previous.join(' + ')+' → '+prior.roles.join(' + ')+' · '+prior.reason);
    add(box,'p','Check every role that applies. Saving changes only this classification. It does not authorize a connection or change the source report.');
    const tick=(text,checked=false)=>{
      const label=add(box,'label',''),input=add(label,'input','');
      input.type='checkbox';input.checked=checked;label.append(text);return input;
    };
    const roles=a.choices.map(r=>[r,tick(r,(prior?.roles||observed).includes(r))]);
    const unknown=(!a.make||!a.model)?tick('I confirm that the missing hardware details should remain Unknown.'):null;
    const label=add(box,'label','Reason for this decision (no secrets)'),reason=add(label,'input','');
    reason.type='text';reason.maxLength=200;reason.autocomplete='off';
    const preview=add(box,'p',''),note=add(box,'p','');note.setAttribute('role','status');
    function update(){
      const selected=roles.filter(([,input])=>input.checked).map(([role])=>role);
      const gap=selected.some(r=>!observed.includes(r))||observed.some(r=>!selected.includes(r));
      preview.textContent=!selected.length?'Choose at least one role.':selected.includes('switch')&&selected.length>1?
        'No combined switch template. Keep the roles for classification only.':gap?
        'Roles differ from the report. Review the evidence before choosing a template.':
        unknown&&!unknown.checked?'Confirm Unknown to preview the template family.':
        'Template family for review: '+a.family+' · '+selected.join(' + ')+'. Review the actual commands in the collection plan.';
      return selected;
    }
    box.onchange=update;update();
    action(box,'Save classification',async()=>{
      if(busy)return;
      const selected=update();
      if(!selected.length||!reason.value.trim()||(unknown&&!unknown.checked)){
        note.textContent='Select a role, confirm any unknown hardware and give a reason.';return;
      }
      const body={token:a.token,revision:prior?.revision||0,roles:selected,
                  reason:reason.value.trim(),confirm_unknown:!!unknown?.checked};
      lock(true);box.disabled=true;let message;
      try{
        const r=await fetch(api,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
        message=r.ok?'Classification saved for '+row.address+'.':r.status===409?
          'Evidence or review changed. No classification saved.':'Classification could not be saved.';
      }catch{message='Save could not be confirmed. Check Details before retrying.'}
      finally{lock(false)}
      await refresh(message);
    });
  }
  function details(box,row,mark){
    const info=add(box,'div','');info.className='review-info';
    add(info,'p',row.reason+(row.conflict?' · Resolve conflicting identity evidence.':''));
    if(activeCollectionEnabled&&data.enabled&&data.scope_id){
      if(!origin&&$('reviewSource').value!=='management'&&data.rows.some(r=>r!==row&&eligible(r)&&!skipped.has(r)))
        action(info,'Choose management address',()=>showManagement(row)).classList.add('management-choose');
      if(eligible(row)){
        const skip=action(info,skipped.has(row)?'Undo skip':'Skip for now',()=>{
          if(busy||checking)return;
          if(skipped.has(row))skipped.delete(row);else skipped.add(row);
          const wasFiltered=['skipped','management'].includes($('reviewSource').value);
          if(wasFiltered){render();$('reviewSource').focus()}
          else{mark();skip.textContent=skipped.has(row)?'Undo skip':'Skip for now'}
          msg.textContent=row.address+(skipped.has(row)?' skipped until refresh.':' restored to planning choices.')+
            ' Existing plans and queued work are unchanged.';
        });
        skip.classList.add('management-skip');
      }
    }
    if(row.status!=='evidence')identityReview(info,row);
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
    if(row.status==='evidence'){
      for(const profile of row.profile_labels||[])add(info,'p','Profile label · '+[profile.label,profile.vendor].filter(Boolean).join(' · '));
      return;
    }
    if(!row.profiles.length)add(info,'p','No assigned profile for this scope and IP.');
    for(const p of row.profiles){
      add(info,'p','Profile · '+p.name+' v'+p.version+' · '+p.vendor+' · '+p.account+' · port '+p.port);
    }
    if(['review','approved'].includes(row.status))
      action(info,row.status==='review'?'Approve IP for planning':'Withdraw approval',()=>decide(row));
  }
  function render(reopen){
    list.replaceChildren();
    const query=$('reviewSearch').value.toLowerCase().trim(),filter=$('reviewFilter').value,source=$('reviewSource').value;
    const rows=(data?.rows||[]).filter(row=>{
      if(filter&&filter!==row.status)return false;
      if(source==='management'&&(!data.enabled||!eligible(row)||skipped.has(row)))return false;
      if(source==='skipped'&&!skipped.has(row))return false;
      if(source==='failed'&&row.history?.[0]?.status!=='Failed'||source==='complete'&&row.history?.[0]?.status!=='Completed')return false;
      if(source==='peer'&&!row.peer||source==='profile'&&!hasProfile(row)||source==='missing'&&hasProfile(row)||
         source==='direct'&&!row.reports.some(direct))return false;
      return !query||[row.address,row.scope_label,row.name,...row.platforms,...(row.profile_labels||[]).flatMap(p=>[p.label,p.vendor]),...row.profiles.flatMap(p=>[p.name,p.vendor,p.label,p.account]),
        ...row.reports.flatMap(o=>[o.name,o.declared,o.source.reporter,...o.roles])].join(' ').toLowerCase().includes(query);
    });
    offset=Math.min(offset,Math.max(0,Math.floor((rows.length-1)/size)*size));
    for(const row of rows.slice(offset,offset+size)){
      const tr=add(list,'tr',''),ip=add(tr,'td',''),name=add(tr,'td',''),identity=add(tr,'td','');
      const evidence=row.status==='evidence',context=row.scope_label?' · '+row.scope_label:'';
      tr.className='review-row';
      if(row.fingerprint)tr.dataset.key=row.fingerprint;
      tr.classList.toggle('selected',!!row.fingerprint&&selection?.row.fingerprint===row.fingerprint);
      const accounts=add(tr,'td',''),pull=add(tr,'td',''),planning=add(tr,'td',''),more=add(tr,'td','');
      const lower=add(list,'tr',''),box=add(lower,'td','');box.colSpan=7;
      lower.id='review-detail-'+list.childElementCount;lower.hidden=true;
      const toggle=action(more,'Details',()=>{
        if(lower.hidden&&!box.childElementCount)details(box,row,mark);
        lower.hidden=!lower.hidden;
        toggle.setAttribute('aria-expanded',String(!lower.hidden));
        toggle.textContent=lower.hidden?'Details':'Hide';
      });
      toggle.classList.add('review-toggle');
      toggle.setAttribute('aria-expanded','false');toggle.setAttribute('aria-controls',lower.id);
      toggle.setAttribute('aria-label','Details for '+(row.address||row.name||'unknown device')+context);
      const mark=()=>{
        const ready=eligible(row)&&!skipped.has(row);
        link.dataset.fillPlan=String(!!ready);
        link.title=ready?'Fill the next plan':skipped.has(row)?'Skipped · Open Details to undo':row.reason;
        if(context)link.setAttribute('aria-label',row.address+context+(ready?' · Fill plan':' · Details'));
        badge.textContent=skipped.has(row)?'Skipped':status[row.status];
      };
      let link;
      if(row.address){
        link=action(ip,row.address,()=>eligible(row)&&!skipped.has(row)?prefill(row,link):toggle.click());
        link.className='review-ip';
      }else ip.textContent='No IPv4';
      if(context)add(ip,'small',row.scope_label);
      const label=row.name&&row.name!==row.address?row.name:'Unnamed';
      name.className=accounts.className='extra';
      add(name,'strong',label);
      add(ip,'small',label).className='compact';
      add(name,'small',[...new Set(row.reports.map(o=>o.kind))].join(' · '));
      const hints=[...new Set([...platforms(row),...(row.profile_labels||[]).map(p=>p.vendor?.toLowerCase()).filter(Boolean)])];
      identity.textContent=row.platforms.join(' / ')||(hints.length?hints.map(h=>[...$('vendor').options].find(o=>o.value===h)?.textContent||h).join(' / ')+' (label)':'Unknown');
      const assessment=row.assessment;
      if(assessment)add(identity,'small',(assessment.decision?'Reviewed: ':'Suggested: ')+
        ((assessment.decision?.roles||Object.keys(assessment.indicators)).join(' + ')||'Unknown'));
      if(roles(row).length)add(identity,'small','Labels: '+roles(row).join(' + '));
      const users=[...new Set(row.profiles.map(p=>p.account))];
      accounts.textContent=evidence?'—':users.slice(0,2).join(', ')+(users.length>2?' +'+(users.length-2):'')||'None assigned';
      if(!evidence)add(identity,'small',users.length?'User · '+accounts.textContent:'No account').className='compact';
      const last=row.history?.[0];
      add(pull,'span',evidence?'—':last?.status||'No pull').className=last?.status==='Failed'?'review-failure':'';
      if(last)add(pull,'small',last.authentication_failed?'Authentication failed':last.time?.slice(0,10)||last.account||'');
      const badge=add(planning,'div',status[row.status]);badge.dataset.status=row.status;
      if(link)mark();
      if(row===reopen){toggle.click();toggle.focus()}
      if(row.status==='blocked')add(badge,'small',row.reason);
      if(last)add(planning,'small','Last pull · '+[last.status,last.authentication_failed?'Authentication failed':last.time?.slice(0,10)].filter(Boolean).join(' · ')).className='compact-pull';
      if(row.conflict&&row.reason!=='Conflicting identity evidence')add(badge,'small','Identity conflict');
    }
    $('reviewPrev').disabled=!offset;$('reviewNext').disabled=offset+size>=rows.length;
    $('reviewCount').textContent=rows.length?(offset+1)+'–'+Math.min(offset+size,rows.length)+' of '+rows.length:
      !data?'':data.rows.length?'No matches. Change the search or filters.':'No scoped devices to review.';
  }
  async function refresh(message=''){
    if(busy)return;
    clearOrigin();
    if($('reviewSource').value==='skipped')$('reviewSource').value='';
    const id=++serial;$('reviewAccess').hidden=true;
    data=null;render();msg.textContent=message;$('reviewPolicy').textContent='';$('reviewTotals').textContent='Reading retained evidence…';
    try{
      const r=await fetch(api,{cache:'no-store'});if(!r.ok)throw Error();
      const next=await r.json();if(id!==serial)return;
      data=next;
      $('reviewAccess').hidden=currentAnalystRole!=='admin'||$('deviceAccess').hidden;
      $('reviewAccess').textContent=next.enabled?'Manage profile credentials':'Review collection boundary';
      const count=k=>data.rows.filter(row=>row.status===k).length;
      const summary=(data.scope?'Collection scope · '+data.scope:'No reviewed scope')+' · '+data.rows.length+' listed · '+count('review')+' need review · '+
        count('approved')+' approved · '+count('blocked')+' blocked'+(count('evidence')?' · '+count('evidence')+' evidence only':'');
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
  $('reviewAccess').onclick=()=>{
    if(!$('activeDeviceContact').hidden||currentAnalystRole!=='admin')return;
    $('boundaryEditor').open=!data?.enabled;
    if(window.NCTOpenTask)window.NCTOpenTask('#deviceVault');else location.hash='deviceVault';
  };
  $('reviewReload').onclick=()=>refresh();
  for(const id of ['reviewSearch','reviewSource','reviewFilter'])$(id).oninput=()=>{if(id==='reviewSource')clearOrigin();offset=0;render()};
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
  return {refresh,refreshAfterCollection,openPlan,contact,jump,clearSelection,draftChanged,canSubmit};
})();
'''

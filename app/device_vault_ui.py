"""Device controls for administrator-approved profiles and protected destinations."""

VAULT_PANEL = r'''
<style>
#deviceAccess {container-type:inline-size;overflow-wrap:anywhere}
#deviceAccess [hidden] {display:none!important}
#deviceAccess .access-heading,#deviceAccess .actions {display:flex;align-items:center;gap:8px;flex-wrap:wrap}
#deviceAccess .access-heading {justify-content:space-between}
#deviceAccess .access-heading h3,#deviceAccess .access-heading p {margin:0}
#deviceAccess .access-section {border-top:1px solid var(--line);padding:15px 0;margin-top:12px}
#deviceAccess .access-grid {display:grid;grid-template-columns:minmax(0,1fr);gap:14px}
@container(min-width:650px){#deviceAccess .access-grid {grid-template-columns:minmax(0,1fr) minmax(0,1fr)}}
#deviceAccess :is(input,select,textarea,button) {min-width:0;max-width:100%}
#vaultAccounts {list-style:none;margin:0;padding:0;max-height:32dvh;overflow:auto}
#vaultAccounts li {display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));gap:4px 12px;padding:8px 0;border-bottom:1px solid var(--line)}
#deviceAccess #boundaryEnabled {width:auto}
#deviceAccess :is(#boundaryReview,#assignmentTarget) {padding:12px;border-left:3px solid var(--accent);background:color-mix(in srgb,var(--accent) 7%,transparent);margin:12px 0}
#deviceAccess #boundaryImpact {max-height:210px;overflow:auto;white-space:pre-wrap}
#deviceAccess .actions button {white-space:normal}
#deviceAccess .warn {color:var(--warn)}
#deviceAccess #vaultNotice:empty,#boundaryStatus:empty {display:none}
</style>
<details id="deviceAccess" class="profile-manager" hidden>
 <summary>Device boundary and shared vault</summary>
 <div class="access-heading"><p class="hint">Administrator access · Reviewing settings does not contact any device.</p>
 <button type="button" class="secondary" id="refreshAccess">Refresh review</button></div>
 <section class="access-section">
 <div class="access-heading"><h3>1 · Collection boundary</h3><a href="#collectionPlan">Back to New Collection</a></div>
 <p id="boundarySummary" class="meta"></p>
 <p id="boundaryHelp" class="hint"></p>
 <a id="reviewMission" href="/settings/mission-environment#missionScopePanel" hidden>Review Mission Environment</a>
 <details id="boundaryEditor"><summary>Edit device boundary</summary>
  <p class="hint">This rule applies to every operator on this server. Global No-Strike always takes priority. Nmap has separate controls.</p>
  <fieldset id="boundaryFields" disabled style="min-width:0;border:0;padding:0;margin:0">
   <label><input type="checkbox" id="boundaryEnabled"> Limit device pulls to these addresses</label>
   <label for="boundaryEntries">Authorized IPv4 addresses or CIDRs · one per line</label>
   <textarea rows="4" id="boundaryEntries" placeholder="192.0.2.5&#10;192.0.2.16/28"></textarea>
   <p class="hint">Use a single IP for one device. A subnet includes every address in that range. An enabled empty list blocks all device pulls.</p>
   <button id="boundarySave" type="button">Preview boundary</button>
  </fieldset>
  <p id="boundaryStatus" class="warn" role="status"></p>
  <div id="boundaryReview" hidden>
   <strong id="boundaryEffect"></strong>
   <p id="boundaryImpact" class="meta"></p>
   <p class="hint">This preview shows eligibility for vault assignment. It does not approve neighbors, verify passwords or start collections. Saving requires fresh planning decisions for reported neighbors.</p>
   <div class="actions"><button id="boundaryCommit" type="button">Save boundary</button>
   <button id="boundaryCancel" class="secondary" type="button">Discard changes</button></div>
  </div>
 </details>
 </section>
 <section id="vaultControls" class="access-section">
 <h3>2 · Credential assignment</h3>
 <h4 id="vaultAccountsTitle">Accounts</h4>
 <p class="meta" id="vaultCounts" role="status"></p>
 <ul id="vaultAccounts" aria-labelledby="vaultAccountsTitle"></ul>
 <p class="hint">Choose an unassigned account to find matching profiles, or choose a profile directly to manage its credential.</p>
 <div class="access-grid">
  <div>
   <label for="pendingChoice">Unassigned username</label><select id="pendingChoice"></select>
   <div class="actions"><button type="button" id="addPending" class="secondary" disabled>Add account</button>
    <button type="button" id="discardPending" class="secondary" disabled>Remove unassigned account</button></div>
  </div>
  <div>
   <label for="vaultChoice">Device and account</label><select id="vaultChoice"></select>
   <div class="actions" id="directActions"><button type="button" id="vaultApply" class="secondary" disabled>Review profile</button>
    <button type="button" id="vaultEdit" disabled>Add credential</button>
    <button type="button" id="vaultRevoke" class="secondary" disabled>Remove credential</button></div>
  </div>
 </div>
 <div id="assignmentTarget">
  <div id="vaultBinding" class="meta"></div>
  <p class="meta" id="pendingInfo" role="status"></p>
  <button type="button" id="assignPending" disabled>Assign selected account</button>
 </div>
 <p class="hint" data-guide-heading="Missing devices" data-guide-note="Missing a device? In New Collection, choose Enter device manually. Use a fixed IP, the exact SSH username and the named scope. Save under Reusable collection profiles. Saving a profile does not require a pull.">Missing a device? Open New Collection and choose Enter device manually.</p>
 <p id="vaultNotice" class="meta" role="status"></p>
 </section>
 <details id="reviewNeighbors"><summary>Review reported neighbors</summary>
  <p class="hint">Choose a saved profile to see the peers already reported by that device in this scope. New peers require separate review and never inherit credentials.</p>
  <div id="vaultPeers" class="meta"></div>
 </details>
 <details><summary>Vault activity · latest 50</summary><div id="vaultAudit" class="meta"></div></details>
</details>
<dialog id="sealDialog" aria-labelledby="sealTitle"><div class="dialog-body">
 <h2 id="sealTitle">Save shared credential</h2><p id="sealTarget"></p>
 <p class="hint">The shared NCT server stores an encrypted entry. Administrators need the entry passphrase at each use. Keep it separately. If lost, replace the entry. Removing an entry does not change the device password.</p>
 <div id="pendingUserFields" hidden><label for="pendingUser">SSH username</label><input id="pendingUser" autocomplete="off" maxlength="64"></div>
 <div id="vaultPasswordFields"><label for="vaultPassword">Device password</label><input type="password" id="vaultPassword" autocomplete="new-password" maxlength="1024"></div>
 <label for="vaultPhrase">Entry passphrase · at least 16 characters</label><input type="password" id="vaultPhrase" autocomplete="new-password" maxlength="256">
 <div id="repeatFields"><label for="vaultRepeat">Confirm passphrase</label><input type="password" id="vaultRepeat" autocomplete="new-password" maxlength="256"></div>
 <div id="sealStatus" role="status"></div>
 <div class="actions"><button type="button" id="sealSave">Encrypt and save</button><button type="button" id="sealCancel" class="secondary">Cancel</button></div>
</div></dialog>
'''

VAULT_PROMPT = r'''
<details id="vaultPrompt" hidden><summary>Use the saved administrator credential</summary>
 <p id="unlockTarget" class="meta"></p>
 <label for="unlockPhrase">Entry passphrase</label>
 <input type="password" id="unlockPhrase" autocomplete="new-password" maxlength="256">
 <button type="button" id="unlockEntry">Unlock for this prompt and connect</button>
 <div id="unlockStatus" role="status"></div>
</details>
'''

VAULT_SCRIPT = r'''
const deviceAccess=(()=>{
  let state,editing,waiting,seq=0;
  const panel=$('deviceAccess'),select=$('vaultChoice'),notice=$('vaultNotice');
  const chosen=()=>state?.profiles.find(p=>p.profile_id===select.value);
  const label=p=>p.name+' v'+p.version+' · '+p.username+'@'+p.address+':'+p.port+' · '+p.vendor;
  const ref=(p,action)=>({profile_id:p.profile_id,version:p.version,revision:p.revision,binding:p.binding||'0'.repeat(64),action});
  async function api(path,body){
    const r=await fetch('/api/device-configs/'+path,{cache:'no-store',...(body?{method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{})});
    if(!r.ok){
      const error=await r.json().catch(()=>null);
      throw Error(typeof error?.detail==='string'?error.detail:'Access unavailable. Refresh and check permissions.');
    }
    return r.json();
  }
  async function neighbors(){
    const p=chosen(),out=$('vaultPeers');
    out.replaceChildren();
    if(!$('reviewNeighbors').open||!p||!p.binding)return;
    out.textContent='Reading retained topology…';
    try{
      const r=await fetch('/api/network-map',{cache:'no-store'});
      if(!r.ok)throw Error();
      const graph=await r.json();
      if(p!==chosen())return;
      const scoped=graph.nodes.filter(n=>n.scope_id===state.scope.scope_id);
      const devices=scoped.filter(n=>n.ip===p.address&&['device','gateway'].includes(n.kind));
      if(devices.length!==1){out.textContent='No unique device in this scope.';return}
      const seed=devices[0].id,ids=new Set([seed,...scoped.filter(n=>n.device_id===seed).map(n=>n.id)]);
      const peers=new Set(graph.edges.filter(e=>e.relation==='topology_neighbor'&&ids.has(e.source)).map(e=>e.target));
      const listed=scoped.filter(n=>peers.has(n.id)&&n.ip);
      out.textContent=listed.length+' reported neighbor addresses · review only';
      for(const n of listed.slice(0,100)){
        const row=document.createElement('p'),matches=state.profiles.filter(v=>v.address===n.ip&&v.binding);
        row.textContent=n.ip+' · '+(n.vendor||n.platform||'Type unknown')+' · '+
          (matches.length?matches.length+' eligible profiles':'No eligible profile');
        out.append(row);
      }
      if(listed.length>100)out.append('First 100 shown. Use Map for the full view.');
    }catch{out.textContent='Retained topology unavailable.'}
  }
  function renderAccounts(){
    const list=$('vaultAccounts'),pendingAccounts=state.pending||[];
    const add=(account,target,status)=>{
      const row=document.createElement('li');
      for(const text of [account,target,status]){
        const part=document.createElement('span');
        part.textContent=text;row.append(part);
      }
      list.append(row);
    };
    for(const p of state.profiles){
      const status=!p.saved?'No password saved':p.suspended?'Saved · suspended':p.stale?'Saved · review required':'Password saved';
      add(p.name+' v'+p.version+' · '+p.vendor,p.username+'@'+p.address+':'+p.port+' · '+(p.scope||'No scope'),
        status+(!p.binding?' · Blocked':''));
    }
    for(const a of pendingAccounts)add('Unassigned · '+a.id.slice(0,6),a.username+' · '+a.label,'Password saved · no device');
    const count=state.profiles.filter(p=>p.saved).length+pendingAccounts.length;
    $('vaultCounts').textContent=state.profiles.length+' profiles · '+pendingAccounts.length+' unassigned · '+
      (count?count+' saved '+(count===1?'password':'passwords'):'No passwords saved')+' · '+
      state.profiles.filter(p=>p.binding&&p.saved&&!p.stale&&!p.suspended).length+' with a current credential';
  }
  function choices(previous=''){
    const a=staged(),items=state.profiles.filter(p=>!a||compatible(a,p));
    select.replaceChildren();
    if(a||!items.length)select.add(new Option(a?items.length?'Choose a matching device':'No matching devices':'No saved profiles',''));
    for(const p of items){
      const status=!p.binding?'Blocked':p.suspended?'Suspended':p.stale?'Review required':p.saved?'Credential saved':'No credential';
      select.add(new Option(label(p)+' · '+status,p.profile_id));
    }
    if(items.some(p=>p.profile_id===previous))select.value=previous;
    select.disabled=!items.length;
    pick();
  }
  function pick(){
    const p=chosen();
    $('vaultBinding').textContent=p?label(p)+' · '+(p.scope||'No scope')+' · '+(p.reason||'Inside boundary')+
      (p.suspended?' · Authentication failed. Replace the suspended entry.':p.stale?' · Entry suspended. Review and replace.':p.saved?' · Encrypted entry saved':' · No saved credential'):staged()?'':'Save a collection profile with a fixed IP and the reviewed scope first.';
    const assigning=!!staged();
    $('directActions').hidden=assigning;
    $('vaultApply').disabled=assigning||!p?.binding;
    $('vaultEdit').disabled=assigning||!p?.binding;
    $('vaultEdit').textContent=p?.saved?'Replace credential':'Add credential';
    $('vaultRevoke').disabled=assigning||!p?.saved;
    updatePending();neighbors();
  }
  async function refresh(){
    const id=++seq,previous=select.value;
    clearPreview();$('boundaryFields').disabled=true;
    $('boundaryHelp').textContent='';$('reviewMission').hidden=true;
    $('boundaryEntries').value='';$('boundaryEnabled').checked=false;
    const previousAccount=pending.value;state=null;pending.replaceChildren();select.replaceChildren();pick();$('boundarySave').disabled=true;
    $('boundarySummary').textContent='Checking device boundary…';
    $('vaultAudit').replaceChildren();$('vaultAccounts').replaceChildren();$('vaultCounts').textContent='';
    try{
      const data=await api('vault');
      if(id!==seq)return;
      state=data;
      pending.add(new Option('Manage saved profiles · no assignment',''));
      for(const a of data.pending||[])pending.add(new Option(a.username+' · '+a.label+' · '+a.id.slice(0,6),a.id));
      if(data.pending?.some(a=>a.id===previousAccount))pending.value=previousAccount;
      const b=state.boundary;
      const different=b?.enabled&&state.scope&&b.scope_id!==state.scope.scope_id;
      $('boundarySummary').textContent=(state.scope?.label||'Mission Environment review required')+' · '+
        (b?.enabled?'Restricted to '+b.scope_label+' · '+(b.entries.join(', ')||'All pulls blocked'):'Device boundary is off · vault locked');
      $('reviewMission').hidden=!!state.scope;
      $('boundaryHelp').textContent=!state.scope?'Review the active scope and Global No-Strike before editing.':
        different?'The saved boundary belongs to another scope. Saving here replaces it for every operator. Enter the authorized addresses for this scope afresh.':
        !b?.enabled?'Queue planning and credential assignment are locked. Manual plans still use Mission Environment and Global No-Strike. Open Edit device boundary to set the authorized destinations.':
        !b.entries.length?'All device pulls are blocked. Add approved addresses to allow specific destinations.':
        'Only listed destinations in this scope can pass the device boundary. Review each device and its account separately.';
      $('boundaryEntries').value=different?'':(b?.entries||[]).join('\n');
      $('boundaryEnabled').checked=!!b?.enabled;
      $('boundaryFields').disabled=$('boundarySave').disabled=!state.scope;
      renderAccounts();
      for(const e of state.events){
        const row=document.createElement('p');
        row.textContent=e.recorded_at+' · '+e.actor+' · '+e.action+' · '+(e.id.startsWith('pending-')?'Unassigned account '+e.id.slice(8,14):state.profiles.find(p=>p.profile_id===e.id)?.name||'Former profile')+' v'+e.version+' · revision '+e.revision;
        $('vaultAudit').append(row);
      }
      choices(staged()?'':previous);
    }catch(e){$('boundarySummary').textContent=e.message}
  }
  panel.ontoggle=()=>{if(panel.open)refresh()};
  $('reviewNeighbors').ontoggle=neighbors;
  $('refreshAccess').onclick=()=>refresh();select.onchange=pick;
  let boundaryPreview=null,previewId=0,saving=false;
  function clearPreview(){
    previewId++;boundaryPreview=null;$('boundaryReview').hidden=true;
    $('boundaryStatus').textContent='';$('boundarySave').disabled=!state?.scope;
  }
  $('boundaryFields').oninput=clearPreview;
  $('boundaryCancel').onclick=()=>refresh();
  function draft(){
    return {entries:$('boundaryEntries').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean),
      enabled:$('boundaryEnabled').checked,scope_id:state.scope.scope_id,revision:state.boundary?.revision||0};
  }
  $('boundarySave').onclick=async()=>{
    if(!state?.scope||saving)return;
    clearPreview();
    const id=previewId,change=draft(),message=$('boundaryStatus');
    if(!change.enabled&&change.entries.length){message.textContent='Enable the limit or clear the list to disable it.';return}
    if(change.entries.length>128){message.textContent='Use at most 128 addresses or subnets.';return}
    $('boundarySave').disabled=true;message.textContent='Checking scope and profile eligibility…';
    try{
      const result=await api('boundary/preview',change);
      if(id!==previewId)return;
      const b=result.boundary,rows=result.profiles;
      const effect=!b.enabled?'Remove the device limit for all operators. Manual pulls may reach more destinations. Vault use and queue planning will be blocked.':
        !b.entries.length?'Block every device pull for all operators.':
        'Restrict all device pulls to '+b.scope_label+' · '+b.entries.join(', ');
      const overlaps=result.overlaps.length?'Global No-Strike still excludes addresses within '+result.overlaps.join(', '):'';
      $('boundaryEffect').textContent=effect;
      $('boundaryImpact').textContent=[overlaps,rows.filter(p=>p.eligible).length+' of '+rows.length+' active profiles eligible for vault assignment',
        ...rows.map(p=>p.name+' · '+p.address+' · '+(p.eligible?'Eligible':p.reason))].filter(Boolean).join('\n');
      boundaryPreview={change,effect,scope_version:result.scope_version,no_strike_revision:result.no_strike_revision};message.textContent='Preview only. The saved boundary is unchanged.';
      $('boundaryReview').hidden=false;$('boundaryReview').scrollIntoView({block:'nearest'});
    }catch(e){if(id===previewId)message.textContent=e.message}
    finally{if(id===previewId)$('boundarySave').disabled=false}
  };
  $('boundaryCommit').onclick=async()=>{
    if(!boundaryPreview||!state?.scope||saving)return;
    const {change,effect,scope_version,no_strike_revision}=boundaryPreview;
    if(JSON.stringify(change)!==JSON.stringify(draft())){clearPreview();return}
    if(!confirm(effect+'\nSave this installation-wide rule for '+state.scope.label+'?'))return;
    saving=true;clearPreview();$('boundaryFields').disabled=$('refreshAccess').disabled=true;
    $('vaultControls').inert=true;
    try{
      await api('boundary',{...change,scope_version,no_strike_revision});
      invalidateCollectionPreview();await refresh();
      $('boundaryStatus').textContent=state?'Boundary saved. Review the saved rule above before planning a pull.':'Boundary saved. Refresh review to verify the current settings.';
    }catch(e){
      await refresh();
      $('boundaryStatus').textContent='Save could not be confirmed. Check the saved rule above. '+e.message;
    }finally{saving=false;$('refreshAccess').disabled=false;$('vaultControls').inert=false}
  };
  $('vaultApply').onclick=async()=>{
    const p=chosen(),id=seq;if(!p?.binding)return;
    let profiles;
    try{profiles=await api('profiles')}
    catch{notice.textContent='Could not load the profile. Refresh before trying again.';return}
    if(id!==seq||chosen()!==p||panel.hidden||!panel.open||currentDeviceTask()!=='deviceVault')return;
    const match=profiles.find(row=>row.profile_id===p.profile_id&&row.version===p.version);
    if(!match){notice.textContent='Profile changed. Refresh this review.';return}
    if(!$('activeDeviceContact').hidden){notice.textContent='Wait for the current collection to finish before replacing the plan.';return}
    if(!confirm('Replace the current collection fields with '+label(p)+'? No device will be contacted.'))return;
    deviceCollectionProfiles=profiles;renderCollectionProfileOptions(p.profile_id);
    applyCollectionProfile(match);deviceReview.openPlan();notice.textContent='Profile loaded. Review the plan in New collection.';
  };
  const clear=()=>{for(const id of ['pendingUser','vaultPassword','vaultPhrase','vaultRepeat','unlockPhrase'])$(id).value=''};
  const seal=$('sealDialog');
  $('vaultEdit').onclick=()=>{
    editing=chosen();if(!editing?.binding)return;
    openSeal(editing,editing.saved?'Replace shared credential':'Save shared credential',label(editing)+' · '+editing.scope,'profile');
  };
  const pending=$('pendingChoice');
  const staged=()=>state?.pending?.find(a=>a.id===pending.value);
  const pendingRef=a=>({account_id:a.id,username:a.username,scope_id:a.scope,scope_version:a.version});
  const stageKey=(a,revision)=>({binding:'pending '+JSON.stringify(pendingRef(a)),revision});
  const compatible=(a,p)=>Boolean(a&&p?.binding&&a.scope===state.scope?.scope_id&&
    a.version===state.scope?.version&&a.username===p.username);
  function updatePending(){
    const a=staged(),p=chosen();
    $('addPending').disabled=!state?.scope;
    $('discardPending').hidden=$('discardPending').disabled=!a;
    $('assignPending').disabled=!compatible(a,p);
    const matches=a?state.profiles.filter(v=>compatible(a,v)).length:0;
    $('pendingInfo').textContent=!a?(state?.pending?.length?'Select an unassigned username to see matching profiles.':'No unassigned accounts. Use Add account to stage one, or add a credential directly to an eligible profile.'):
      compatible(a,p)?'Move '+a.username+' to '+label(p)+' in '+a.label+(p.saved?' · replaces the saved credential.':'.'):
      !state.scope||a.scope!==state.scope.scope_id||a.version!==state.scope.version?'This account belongs to a different scope or revision. Select an account for the current scope.':
      !state.boundary?.enabled?'Enable a device boundary before assigning an account.':
      matches?matches+' matching profile'+(matches===1?'':'s')+'. Select the intended device and check its IP and SSH port.':
      'No eligible profile matches this username. Check the exact username, named scope, fixed IPv4 address, boundary and Global No-Strike.';
  }
  pending.onchange=()=>{notice.textContent='';if(state)choices()};
  function openSeal(item,title,target,mode){
    clear();editing=item;$('sealStatus').textContent='';$('sealTarget').textContent=target;
    $('sealTitle').textContent=title;
    $('pendingUserFields').hidden=mode!=='new';
    $('vaultPasswordFields').hidden=$('repeatFields').hidden=mode==='assign';
    $('sealSave').textContent=mode==='assign'?'Unlock and assign':'Encrypt and save';
    seal.showModal();
  }
  $('addPending').onclick=()=>{
    if(!state?.scope)return;
    const s=state.scope;
    openSeal({draft:{id:crypto.randomUUID().replaceAll('-',''),scope:s.scope_id,version:s.version}},
      'Add unassigned account',s.label+' · no device assigned','new');
  };
  $('assignPending').onclick=()=>{
    const a=staged(),p=chosen();if(!compatible(a,p))return;
    openSeal({...p,assign:a},p.saved?'Replace device credential':'Assign account',
      label(p)+' · '+p.scope+' · moves the encrypted account to this profile only','assign');
  };
  $('discardPending').onclick=async()=>{
    const a=staged();if(!a||!confirm('Remove unassigned account '+a.username+' in '+a.label+'?'))return;
    try{await api('pending-account',{action:'discard',...pendingRef(a)});notice.textContent='Account removed.';await refresh()}
    catch(e){notice.textContent=e.message}
  };

  seal.addEventListener('cancel',e=>{if($('sealSave').disabled)e.preventDefault()});
  seal.onclose=()=>{clear();editing=null};
  $('sealCancel').onclick=()=>seal.close();
  async function transform(p,phrase,data,opening){
    const utf=new TextEncoder(),salt=opening?data.slice(0,16):crypto.getRandomValues(new Uint8Array(16));
    const iv=opening?data.slice(16,28):crypto.getRandomValues(new Uint8Array(12));
    const material=await crypto.subtle.importKey('raw',utf.encode(phrase),'PBKDF2',false,['deriveKey']);
    const key=await crypto.subtle.deriveKey({name:'PBKDF2',iterations:600000,hash:'SHA-256',salt},material,
      {name:'AES-GCM',length:256},false,[opening?'decrypt':'encrypt']);
    const params={name:'AES-GCM',iv,additionalData:utf.encode('NCT device entry v1 '+p.binding+' '+(opening?p.revision:p.revision+1))};
    if(opening)return new TextDecoder().decode(await crypto.subtle.decrypt(params,key,data.slice(28)));
    const sealed=new Uint8Array(await crypto.subtle.encrypt(params,key,utf.encode(data)));
    return btoa(String.fromCharCode(...salt,...iv,...sealed));
  }
  $('sealSave').onclick=async()=>{
    const p=editing,phrase=$('vaultPhrase').value,password=$('vaultPassword').value;
    if(!p||!seal.open)return;
    if(p.draft){
      p.draft.username=$('pendingUser').value.trim();
      if(!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(p.draft.username)){
        $('sealStatus').textContent='Enter a simple SSH username.';return
      }
    }
    if(!p.assign&&(!password||/[\r\n\0]/.test(password)||phrase.length<16||phrase===password||phrase!==$('vaultRepeat').value)){
      $('sealStatus').textContent='Provide a device password and matching, separate passphrases of at least 16 characters.';return
    }
    clear();$('sealSave').disabled=$('sealCancel').disabled=true;
    try{
      let secret=password;
      if(p.assign){
        const result=await api('vault',{...ref(p,'prepare'),account_id:p.assign.id});
        try{secret=await transform(stageKey(p.assign,1),phrase,Uint8Array.from(atob(result.envelope),c=>c.charCodeAt(0)),true)}
        catch{$('sealStatus').textContent='Unable to unlock. Check the passphrase.';return}
      }
      const envelope=await transform(p.draft?stageKey(p.draft,0):p,phrase,secret,false);
      if(!seal.open||editing!==p)return;
      if(p.draft)await api('pending-account',{...pendingRef(p.draft),action:'add',envelope});
      else await api('vault',{...ref(p,'save'),account_id:p.assign?.id,envelope});
      seal.close();notice.textContent='Encrypted entry saved.';await refresh();
    }catch(e){$('sealStatus').textContent='Save could not be confirmed. Cancel and refresh before retrying.'}
    finally{$('sealSave').disabled=$('sealCancel').disabled=false}
  };
  $('vaultRevoke').onclick=async()=>{
    const p=chosen();
    if(!p?.saved||!confirm('Remove the shared credential for '+label(p)+'? The profile will remain.'))return;
    try{await api('vault',ref(p,'remove'));notice.textContent='Entry removed.';await refresh()}
    catch(e){notice.textContent=e.message}
  };
  $('passwordDialog').addEventListener('close',()=>{clear();waiting=null;$('vaultPrompt').hidden=true});
  window.addEventListener('pagehide',clear);
  $('unlockEntry').onclick=async()=>{
    const p=waiting,session_id=activeSshSession,phrase=$('unlockPhrase').value;
    if(!p||!phrase||!session_id)return;
    $('unlockPhrase').value='';$('unlockEntry').disabled=true;
    try{
      const response=await api('vault',{...ref(p,'release'),session_id});
      const secret=await transform(p,phrase,Uint8Array.from(atob(response.envelope),c=>c.charCodeAt(0)),true);
      if(p!==waiting||session_id!==activeSshSession||!$('passwordDialog').open)return;
      await submitPassword({secret,reference:{...ref(p,'use'),session_id}});
    }catch{$('unlockStatus').textContent='Entry unavailable. Check the prompt, profile and passphrase.'}
    finally{$('unlockEntry').disabled=false}
  };
  return {refresh,async prompt(session,plan){
    $('vaultPrompt').hidden=true;waiting=null;clear();
    if(panel.hidden||!plan?.collection_profile_id)return;
    try{
      const data=await api('vault'),p=data.profiles.find(row=>row.profile_id===plan.collection_profile_id&&row.version===plan.collection_profile_version);
      if(!p?.saved||p.stale||!p.binding||session!==activeSshSession||!$('passwordDialog').open)return;
      waiting=p;$('unlockStatus').textContent='';$('unlockTarget').textContent=label(p)+' · '+p.scope;
      $('vaultPrompt').open=false;$('vaultPrompt').hidden=false;
    }catch{/* The one-time entry remains available. */}
  }};
})();
'''

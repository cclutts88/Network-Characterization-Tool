"""Device controls for administrator-approved profiles and protected destinations."""

VAULT_PANEL = r'''
<details id="deviceAccess" class="profile-manager" hidden>
 <summary>Device boundary and shared vault</summary>
 <p class="hint">Administrator controls · Reviewing saved evidence and profiles never contacts a device.</p>
 <div class="actions"><button type="button" class="secondary" id="refreshAccess">Refresh review</button></div>
 <p id="boundarySummary" class="meta"></p>
 <details><summary>Edit device boundary</summary>
  <p class="hint">One installation-wide rule for device pulls. An enabled boundary blocks other scopes and destinations. An empty enabled list blocks all device pulls. Global No-Strike still applies. Scans have separate controls.</p>
  <label><input type="checkbox" id="boundaryEnabled"> Limit device pulls to these addresses</label>
  <label for="boundaryEntries">IPv4 addresses or CIDRs, one per line</label>
  <textarea rows="3" id="boundaryEntries" placeholder="192.0.2.5&#10;192.0.2.16/28"></textarea>
  <button id="boundarySave" type="button">Review boundary</button>
 </details>
 <h3>Unassigned accounts</h3>
 <p class="hint">Add a username and password for this scope. Assign it to one matching profile below before use.</p>
 <button type="button" id="addPending" disabled>Add account</button>
 <label for="pendingChoice">Unassigned username</label><select id="pendingChoice"></select>
 <p class="meta" id="pendingInfo"></p>
 <h3>Saved profile review</h3>
 <p class="hint">For vault use, save a profile with a fixed IPv4 address and explicitly select the named Network Scope. The automatic scope suggestion does not bind a credential.</p>
 <div class="meta" id="vaultCounts"></div>
 <label for="vaultChoice">Device and account</label><select id="vaultChoice"></select>
 <p id="vaultBinding" class="meta"></p>
 <div class="actions"><button type="button" id="vaultApply" class="secondary">Review profile</button>
 <button type="button" id="assignPending" disabled>Assign selected account</button>
 <button type="button" id="discardPending" class="secondary" disabled>Remove unassigned account</button>
 <button type="button" id="vaultEdit">Add credential</button>
 <button type="button" id="vaultRevoke" class="secondary">Remove credential</button></div>
 <details id="reviewNeighbors"><summary>Review reported neighbors</summary>
  <p class="hint">Choose a saved profile to see the peers already reported by that device in this scope. New peers require separate review and never inherit credentials.</p>
  <div id="vaultPeers" class="meta"></div>
 </details>
 <details><summary>Vault activity · latest 50</summary><div id="vaultAudit" class="meta"></div></details>
 <p id="vaultNotice" class="meta" role="status"></p>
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
  function pick(){
    const p=chosen();
    $('vaultBinding').textContent=p?(p.scope||'No scope')+' · '+(p.reason||'Inside boundary')+
      (p.suspended?' · Authentication failed. Replace the suspended entry.':p.stale?' · Entry suspended. Review and replace.':p.saved?' · Encrypted entry saved':' · No saved credential'):'Save a collection profile with a fixed IP and the reviewed scope first.';
    $('vaultApply').disabled=!p?.binding;
    $('vaultEdit').disabled=!p?.binding;
    $('vaultEdit').textContent=p?.saved?'Replace credential':'Add credential';
    $('vaultRevoke').disabled=!p?.saved;
    updatePending();neighbors();
  }
  async function refresh(){
    const id=++seq,previous=select.value;
    const previousAccount=pending.value;state=null;pending.replaceChildren();select.replaceChildren();pick();$('boundarySave').disabled=true;
    $('boundarySummary').textContent='Checking device boundary…';
    $('vaultAudit').replaceChildren();$('vaultCounts').textContent='';
    try{
      const data=await api('vault');
      if(id!==seq)return;
      state=data;
      pending.add(new Option('Choose an unassigned account',''));
      for(const a of data.pending||[])pending.add(new Option(a.username+' · '+a.label+' · '+a.id.slice(0,6),a.id));
      if(data.pending?.some(a=>a.id===previousAccount))pending.value=previousAccount;
      const b=state.boundary;
      $('boundarySummary').textContent=(state.scope?.label||'Mission Environment review required')+' · '+
        (b?.enabled?'Restricted to '+b.scope_label+' · '+(b.entries.join(', ')||'All pulls blocked'):'No additional restriction · vault locked');
      $('boundaryEntries').value=(b?.entries||[]).join('\n');
      $('boundaryEnabled').checked=!!b?.enabled;
      $('boundarySave').disabled=!state.scope;
      $('vaultCounts').textContent=state.profiles.length+' profiles · '+state.profiles.filter(p=>p.binding).length+' eligible · '+
        state.profiles.filter(p=>p.saved&&!p.stale).length+' with a current credential';
      for(const p of state.profiles)select.add(new Option(label(p)+(p.binding?'':' · Blocked'),p.profile_id));
      if(state.profiles.some(p=>p.profile_id===previous))select.value=previous;
      for(const e of state.events){
        const row=document.createElement('p');
        row.textContent=e.recorded_at+' · '+e.actor+' · '+e.action+' · '+(e.id.startsWith('pending-')?'Unassigned account '+e.id.slice(8,14):state.profiles.find(p=>p.profile_id===e.id)?.name||'Former profile')+' v'+e.version+' · revision '+e.revision;
        $('vaultAudit').append(row);
      }
      pick();
    }catch(e){$('boundarySummary').textContent=e.message}
  }
  panel.ontoggle=()=>{if(panel.open)refresh()};
  $('reviewNeighbors').ontoggle=neighbors;
  $('refreshAccess').onclick=refresh;select.onchange=pick;
  $('boundarySave').onclick=async()=>{
    if(!state?.scope)return;
    const entries=$('boundaryEntries').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    const enabled=$('boundaryEnabled').checked;
    if(!enabled&&entries.length){notice.textContent='Clear the list before disabling the boundary.';return}
    const warning=enabled?entries.length?'Only allow these destinations in '+state.scope.label+'?\n'+entries.join('\n'):
      'Block all device pulls?':'Remove the additional restriction for all device pulls? Vault use will be blocked.';
    if(!confirm(warning))return;
    try{
      await api('boundary',{entries,enabled,scope_id:state.scope.scope_id,revision:state.boundary?.revision||0});
      invalidateCollectionPreview();notice.textContent='Device boundary saved. Review a fresh plan.';await refresh();
    }catch(e){notice.textContent=e.message}
  };
  $('vaultApply').onclick=async()=>{
    const p=chosen(),id=seq;if(!p?.binding)return;
    let profiles;
    try{profiles=await api('profiles')}
    catch{notice.textContent='Could not load the profile. Refresh before trying again.';return}
    if(id!==seq||chosen()!==p||panel.hidden||!panel.open||currentDeviceTask()!=='deviceVault')return;
    const match=profiles.find(row=>row.profile_id===p.profile_id&&row.version===p.version);
    if(!match){notice.textContent='Profile changed. Refresh this review.';return}
    if(!confirm('Replace the current collection fields with '+label(p)+'? No device will be contacted.'))return;
    deviceCollectionProfiles=profiles;renderCollectionProfileOptions(p.profile_id);
    applyCollectionProfile(match);location.hash='collectionPlan';notice.textContent='Profile loaded. Review the plan in New collection.';
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(currentDeviceTask()==='collectionPlan'){$('address').focus({preventScroll:true});$('manualPlan').scrollIntoView({block:'start'})}
    }));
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
    $('discardPending').disabled=!a;
    $('assignPending').disabled=!compatible(a,p);
    $('pendingInfo').textContent=!a?'Save an encrypted account before choosing a device.':
      compatible(a,p)?'Assign to '+label(p)+(p.saved?' · replaces the current entry':''):
      'Select an eligible device profile with the same username and scope version.';
  }
  pending.onchange=updatePending;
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

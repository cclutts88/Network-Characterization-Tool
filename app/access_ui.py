"""Self-contained access workspace. No legacy summary fetches or cross-scope caches."""
PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NCT · Access and saved accounts</title>
<style>
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui}.nct-brand{display:flex;text-transform:uppercase;font-weight:700}
main{container-type:inline-size;padding-bottom:72px}
@scope (main, #dialog) {
:scope{--edge:var(--line);--hint:var(--muted);--alert:var(--nct-text);overflow-wrap:anywhere}
*{min-width:0}
.row,.head,nav{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.head{justify-content:space-between}.grow{flex:1}main{padding-bottom:100px}h1,h2,h3,p{margin:0 0 10px}h1{font-size:28px}h2{font-size:19px}h3{font-size:16px}
p,small,.count{color:var(--hint)}small{font-size:13px}a,.ok,.eyebrow{color:var(--accent)}.eyebrow{letter-spacing:.09em;font-size:12px;font-weight:750;text-transform:uppercase}
button,input,select,textarea{font:inherit;background:var(--bg);color:inherit;padding:8px 12px;border:1px solid var(--edge);border-radius:7px;max-width:100%}
button,select,summary,input[type=checkbox]{cursor:pointer}button{font-size:14px;font-weight:600}button:hover,button[aria-current=true]{border-color:var(--accent);color:var(--accent)}
.primary,.primary:hover{background:var(--accent);color:var(--bg)}:disabled{cursor:default;opacity:.5}
input[type=checkbox]{width:17px;height:17px;flex-shrink:0;accent-color:var(--accent);margin:0 8px 0 0}
label{display:flex;align-items:center;padding:5px 0}.field{display:grid;gap:5px;font-size:14px;font-weight:600}.field>*{font-weight:400;font-size:15px}
section:not(#nct-page-context),aside,.card,dialog{padding:18px;margin:12px 0;border:1px solid var(--edge);background:var(--panel);border-radius:12px;color:inherit}
aside{position:sticky;top:0}dialog{width:min(670px,94vw);margin:auto;max-height:90vh}dialog::backdrop{background:#07111bb3}
.permission-grid{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(302px,1fr);gap:20px;align-items:start}
.options{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(215px,100%),1fr));gap:3px 14px;padding-top:10px}
summary{font-weight:700}details{margin-top:10px}.part{padding:14px 16px}.part h3{margin:0}.part button{padding:6px 10px}
nav{margin:15px 0}.warn{color:var(--alert)}.line{border-top:1px solid var(--edge);padding:12px 0;margin-top:10px}
#rows details button{display:block;margin-top:12px}
#notice:not(:empty){position:sticky;top:0;background:var(--panel);padding:12px;border-left:4px solid currentColor;z-index:3;margin:8px 0}
#notice:has(~ #content :is(.permission-grid,#roleForm,#roleHome)){position:static}
#roleForm :is(h2,h3),#roleHome h3,#question h3{text-transform:none}
:focus-visible{outline:3px solid var(--accent);outline-offset:3px}.nodes{display:flex;gap:10px;flex-wrap:wrap}.nodes span{border:1px solid var(--edge);padding:10px;border-radius:8px}
@container(max-width:790px){.permission-grid{display:block}aside{position:static;max-height:none}}[hidden]{display:none!important}
#tabs button[aria-current=true]{box-shadow:inset 0 -3px var(--accent)}
.warn{border-left:3px solid var(--accent);padding-left:9px}
#pick{align-items:end}#pick label{flex:1 1 180px;max-width:420px}
#pick select{width:100%}
.options label{cursor:pointer}
.options label:hover,.options label:focus-within{background:var(--nct-surface-raised)}
}
</style><script src="/assets/nct-session.js"></script></head><body data-access-mode="__ACCESS_MODE__">
<header><div class="nct-brand"><strong>NCT</strong><span>Network Characterization Tool</span></div></header>
<main id="accessWorkspace" tabindex="0" aria-label="Access and saved accounts"><a href="/admin/users" id="admin" hidden>← Analyst accounts</a>
<div id="notice" role="status"></div><div id="pick" class="row"></div>
<nav id="tabs" aria-label="Available areas"></nav><div id="content"></div></main>
<dialog id="dialog" aria-labelledby="questionTitle"><form id="confirm"><div id="question"></div><div class="row line"><button type="button" id="cancel">Cancel</button>
<button class="primary" id="submit">Confirm</button></div></form></dialog>
<script>
(() => {
'use strict';
const $=id=>document.getElementById(id), all=s=>[...document.querySelectorAll(s)];
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const option=(v,t)=>`<option value="${esc(v)}">${esc(t)}</option>`;
const checked=b=>b?'checked':'', notice=(msg,bad=false)=>{$('notice').className=bad?'warn':'ok';$('notice').textContent=msg};
// All active scopes is an editing destination only. Requests still use the draft's source scope.
let sourceScope='';
const scopeName=()=>$('scope')?.selectedOptions[0]?.text||'';
const url=(name,params={})=>'/api/access/'+name+'?'+new URLSearchParams({scope:sourceScope,...params});
let ctx,current,tab='',version=0,busy=false,dirty=false;
async function checkedResponse(target,body){
 const r=await fetch(target,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(r.status===401){location.replace('/login?next=/access');throw Error('Sign in again.')}
 if(!r.ok){
  const data=await r.json().catch(()=>({}));
  throw Error(typeof data.detail==='string'?data.detail:'This action could not be completed. Refresh and check your access.');
 }
 return r;
}
async function api(name,params={},body){
 return (await checkedResponse(url(name,params),body)).json();
}
function showError(e){notice(e.message,true);$('notice').scrollIntoView({block:'nearest'})}
async function action(fn){
 if(busy)return;
 busy=true; $('pick').inert=$('tabs').inert=$('content').inert=true;
 try{await fn()}catch(e){showError(e)}finally{busy=false;$('pick').inert=$('tabs').inert=$('content').inert=false}
}
function ask(heading,html,label,fn,area=scopeName(),cancelLabel='Cancel'){
 $('question').innerHTML=`<h2 id="questionTitle">${esc(heading)}</h2><p>${esc(area)} · Signed in as ${esc(ctx.username)}</p>${html}`;
 $('cancel').textContent=cancelLabel;
 $('submit').textContent=label;
 const targets=all('#question [data-target] b');
 $('confirm').onsubmit=e=>{e.preventDefault();const fields=new FormData(e.target);
  if(!$('question').querySelector('#questionTitle')||targets.some(t=>!$('question').contains(t)||!t.textContent.trim())){
   $('dialog').close();showError(Error('Review unavailable. Open the review again.'));return
  }
  const first=e.target.querySelector('[name="role"]');
  if(first&&!fields.has('role')){
   first.setCustomValidity('Select at least one role to publish.');first.reportValidity();
   e.target.onchange=()=>first.setCustomValidity('');return
  }
  $('dialog').close();$('question').replaceChildren();action(()=>fn(fields))};
 $('dialog').showModal()
}
// A close event from password verification may arrive after preview opens.
$('dialog').onclose=()=>{if(!$('dialog').open){const plan=$('question').querySelector('[data-target]');$('question').replaceChildren();if(plan)$('plan')?.focus()}};
$('cancel').onclick=()=>$('dialog').close();
window.onpageshow=e=>{if(e.persisted)location.reload()};
function describe(a){return a.name+' · '+a.username+' @ '+a.address+':'+a.port+' · v'+a.version}
function picker(id,label,options){return `<label class="field" data-guide-context>${label}<select id="${id}">${options}</select></label>`}
async function init(){
 ctx=await api('context'); $('admin').hidden=!ctx.admin;
 if(!ctx.admin)$('tabs').setAttribute('aria-label','Assigned views');
 if(!ctx.scopes.length){$('content').innerHTML='<section>No scopes available. Open the Guide or contact an administrator.</section>';return}
 $('pick').innerHTML=picker('scope','Network scope',ctx.scopes.map(s=>option(s.scope_id,s.label)).join(''))+
 (ctx.admin&&ctx.users.length?picker('person','Person',ctx.users.map(u=>option(u.username,u.username+' · '+u.role)).join('')):'')+
 '<button id="refresh">Refresh</button>';
 if(ctx.preferred)$('scope').value=ctx.preferred;
 sourceScope=$('scope').value;
 const user=new URLSearchParams(location.search).get('user');
 if(ctx.users?.some(u=>u.username===user))$('person').value=user;
 if($('person')){
  const el=$('person');
  let previous=el.value;
  el.onchange=()=>{
   const next=el.value;el.value=previous;
   confirmDiscard(()=>{previous=el.value=next;tab='';return load()})
  }
 }
 $('refresh').onclick=()=>leavePage();
 await load()
}
window.addEventListener('beforeunload',event=>{if(dirty){event.preventDefault();event.returnValue=true}});
function confirmDiscard(proceed){
 if(!dirty)return action(proceed);
 const role=tab==='roles';
 ask(role?'Discard role changes?':'Discard permission draft?',
     role?'<p>Your unsaved changes and preview will be lost.</p>':
          '<p>Only unsaved permission changes will be lost. Saved roles and current access stay unchanged.</p>',
     'Discard changes',proceed,role?'Custom roles':scopeName(),'Keep editing');
 $('cancel').focus()
}
function leavePage(destination=tab){
 confirmDiscard(async()=>{
  tab=destination;
  await load();
  if(tab==='roles')requestAnimationFrame(()=>$('createRole')?.focus())
 })
}
function changeScope(previous){
 const next=$('scope').value;$('scope').value=previous;
 confirmDiscard(()=>{
  sourceScope=next;
  // Keep read-only views only if the new workspace still grants them.
  if((ctx.admin&&tab!=='arkime')||!['inventory','map','names','library','arkime'].includes(tab))tab='';
  return load()
 })
}
async function load(message=''){
 const v=++version;
 $('scope').value=sourceScope;
 $('scope').querySelector('[data-all-scopes]')?.remove();
 $('scope').onchange=()=>changeScope(sourceScope);
 dirty=false;notice(message);$('content').replaceChildren();$('tabs').replaceChildren();
 current=await api('workspace');
 const pages=ctx.admin?{...(ctx.users.length?{edit:'Permissions'}:{}),vault:'Saved accounts',roles:'Custom roles',audit:'Activity',arkime:'Arkime receipts'}:
 Object.fromEntries(Object.entries({inventory:'Host Inventory',map:'Map overview',names:'Approved hostnames',devices:'Device Collections',arkime:'Arkime',library:'Evidence Library',nmap:'Nmap',vault:'Saved accounts',audit:'Activity'})
 .filter(([k])=>k==='vault'?['add','replace','revoke'].some(can):can(k)));
 if(!Object.hasOwn(pages,tab))tab=Object.keys(pages)[0];
 for(const [key,text] of Object.entries(pages)){
  const b=document.createElement('button');b.textContent=text;b.setAttribute('aria-current',key===tab);
  if(!ctx.admin)b.dataset.assignedView=key;
  if(key==='roles')b.id='customRoles';
  b.onclick=()=>leavePage(key);$('tabs').append(b)
 }
 if($('person'))$('person').parentElement.hidden=tab!=='edit';
 $('scope').parentElement.hidden=tab==='roles';
 if(tab==='roles')return roleHome(await api('roles'));
 if(tab==='edit')return editor(await api('edit',{username:$('person').value}));
 if(tab==='vault')return accounts();
 if(tab==='devices')return devices();
 if(tab==='nmap')return scopedNetworks();
 if(tab==='audit')return $('content').innerHTML='<section><h2>Recent vault activity</h2>'+ (current.activity.map(r=>`<div class="line">${esc(r.at)} · ${esc(r.actor)} · ${esc(r.action)}<br><small>${esc(r.subject)}</small></div>`).join('')||'No activity yet.')+'</section>';
 if(tab)await page(0,v);
}
const can=k=>current.rights.includes(k);
async function scopedNetworks(){
 const {networks,message,recent}=await api('nmap');
 const choices=networks.map(r=>option(r.network,r.name+' · '+r.cidr)).join('');
 $('content').innerHTML='<section id="scopeScan"><h2>Scan a Saved Network</h2>'+
  (choices?picker('scanNetwork','Saved Network',option('','Choose a network')+choices)+
  '<button id="reviewScan" disabled>Review scan</button>':'<p>'+esc(message)+'</p>')+
  '</section><section><h2>My recent scans</h2>'+
  (recent.map(r=>'<div class="line">'+esc(r.created_at)+' · '+esc(r.status==='completed'&&r.partial?'Completed · partial':r.status.replaceAll('_',' '))+' · '+esc(r.run_id)+'</div>').join('')||'No scans yet.')+'</section>';
 if(!choices)return;
 $('scanNetwork').onchange=()=>{$('reviewScan').disabled=!$('scanNetwork').value};
 $('reviewScan').onclick=()=>action(async()=>{
  const network=$('scanNetwork').value;
  const p=await api('nmap/preview',{},{network});
  ask('Review Nmap scan','<p><strong>'+esc(p.name)+' · '+esc(p.cidr)+'</strong></p>'+
   '<p>Standard profile · '+esc(p.interface)+' · Accountability capture on</p>'+
   '<p>Start scan authorizes network contact. Global No-Strike exclusions apply. Stops if no hosts respond.</p>',
   'Start scan',async()=>{
    const r=await api('nmap/start',{},{network,confirmation:p.confirmation});
    await load('Request accepted. Refresh to check progress. Stay signed in. Reference '+r.run_id);
   });
 });
}
const permissionSection=initial=>([name,items],i)=>`<section class="part" data-part="${i}" ${name==='Approved accounts'?'id="assignments"':''}><div class="head">
 <h3>${esc(name)} <small class="count"></small></h3>${Object.keys(items).length?
 '<div class="row"><button data-all="yes">Grant all in this section</button><button data-all="no">Clear section</button></div>':''}</div>
 <div class="options">${Object.entries(items).map(([id,title])=>`<label data-guide-context data-permission="${esc(title)}" data-explanation="${esc(ctx.explanations[id]||'Assign this eligible device account only in the selected scope. The password stays hidden.')}"><input type="checkbox" data-id="${esc(id)}" ${checked(initial.includes(id))}>${esc(title)}</label>`).join('')||'<small>No eligible accounts. Check Saved accounts.</small>'}</div></section>`;
function editor(data){
 const person=$('person').value, who=ctx.users.find(u=>u.username===person),old=data.grant,rule=data.rule;
 const allowed=Object.fromEntries(data.accounts.filter(a=>a.available).map(a=>[a.id,a]));
 const groups={...ctx.groups,'Approved accounts':Object.fromEntries(Object.entries(allowed).map(([id,a])=>[id,describe(a)]))};
 const labels=Object.assign({},...Object.values(groups));
 const oldIds=[...old.rights,...Object.keys(old.profiles)];
 const initial=[...old.rights,...Object.keys(old.profiles).filter(k=>allowed[k]?.assignment===old.profiles[k])];
 const legacy=who.role!=='individual', scope=$('scope');
 if(data.review.role!==who.role)throw Error('Account role changed. Reload this page before editing.');
 // Use the same scope names and membership as the review, including after Refresh.
 const qualify=data.review.scopes.some(s=>/^all\s+active\s+scopes\b/i.test(s.label.trim()));
 const rows=data.review.scopes.map(s=>qualify?{...s,label:'Single scope · '+s.label}:s);
 if(!rows.some(s=>s.scope===sourceScope))throw Error('Scope changed. Reload this page before editing.');
 scope.replaceChildren(...rows.map(s=>new Option(s.label,s.scope)));
 scope.value=sourceScope;
 const isAccount=id=>Object.hasOwn(allowed,id);
 $('content').innerHTML=`<div class="permission-grid"><div>
 <div class="head"><h2>Permissions for ${esc(person)}</h2><button id="reset">Reset draft</button></div>
 <small id="coverage" role="status"></small>
 ${picker('template','Permission template',option('','Custom')+Object.keys(ctx.templates).map(k=>option(k,k)).join(''))}
 <div class="row"><button id="saveRole">Save as role</button><button id="manageRoles">Manage roles</button></div>
 ${data.linked?`<p id="linkedRole">Linked role · ${esc(data.linked.name)} · v${data.linked.revision}<br>
 Personal additions · ${data.linked.added.map(k=>esc(labels[k])).join(', ')||'None'}<br>
 Personal blocks · ${data.linked.blocked.map(k=>esc(labels[k])).join(', ')||'None'}</p>`:'<p id="linkedRole">Direct permissions · No role linked. Use Manage roles → Assign role to link this person.</p>'}
 ${Object.entries(groups).map(permissionSection(initial)).join('')}
 <section id="networkLimits" hidden><h3>Scan access for this person</h3>
 ${picker('networkMode','Saved Networks',option('some','Selected networks only')+option('all','All current and future eligible networks'))}
 <div id="chooseNetworks"><p>Changing a selected network requires a new review.</p>
 ${data.networks.map(n=>`<label class="line"><input type="checkbox" data-network="${esc(n.key)}" ${checked(old.networks?.includes(n.key))}>${esc(n.name)} · ${esc(n.cidr)}</label>`).join('')||'<p>No eligible network. An administrator must first use Nmap Scans → Scan Details → Saved Networks.</p>'}
 ${old.networks?.some(k=>!data.networks.some(n=>n.key===k))?'<p class="warn">A previous selection is unavailable or changed. Review the list again.</p>':''}</div></section>
 <section id="reviewRule"><h3>Review rule for everyone in ${esc(scopeName())}</h3>
 <label data-guide-context><input type="checkbox" id="independent" ${checked(rule.required)}>Require a different person to publish batch results</label>
 <small>This overrides self-approval for every account, including administrators.</small></section>
 <details id="scopeHistory"><summary>Recent permission changes in this scope</summary>${data.history.map(h=>`<div class="line">${esc(h.at)} · ${esc(h.actor)} changed ${esc(h.subject)}<p>${esc(JSON.parse(h.detail).reason)}</p></div>`).join('')||'None recorded.'}</details>
 </div><aside><p class="eyebrow" id="previewTitle"></p><h2>${esc(person)}</h2>
 ${legacy?`<p class="warn">This replaces the existing ${esc(who.role)} role across all scopes. Only the choices below will remain.</p>`:''}
 <div id="preview" aria-live="polite"></div>
 <label class="field" data-guide-context>Reason for change<textarea id="reason" maxlength="300" placeholder="Describe the work this person needs to do"></textarea></label>
 <button id="review" class="primary">Review changes</button></aside></div>`;
 const boxes=all('#content [data-id]'),selected=()=>boxes.filter(b=>b.checked).map(b=>b.dataset.id);
 const list=ids=>ids.map(k=>esc(labels[k]||'Unavailable account '+k)).join(', ')||'None';
 const accountSection=$('assignments');
 const every=new Option('All active scopes ('+rows.length+')','');
 every.dataset.allScopes='';
 scope.append(every);
 const bulk=()=>scope.selectedOptions[0]===every;
 const mode=$('networkMode');
 mode.value=old.networks===null&&initial.includes('nmap')?'all':'some';
 const networkBoxes=all('#chooseNetworks input');
 const chosen=()=>data.networks.filter((n,i)=>networkBoxes[i].checked);
 const changedNetworks=()=>mode.value==='all'?old.networks!==null:
    JSON.stringify(chosen().map(n=>n.key).sort())!==JSON.stringify(old.networks||[]);
 $('networkLimits').onchange=render;
 function compare(ids){
  let changed=0,cleared=0;
  const summary=rows.map(({label,grant,rule,linked})=>{
   const add=ids.filter(k=>!grant.rights.includes(k)),remove=grant.rights.filter(k=>!ids.includes(k));
   const count=Object.keys(grant.profiles).length,drop=count&&!ids.includes('use');
   if(add.length||remove.length||drop||legacy)changed++;
   if(drop)cleared+=count;
   return `<div class="line"><strong>${esc(label)}</strong>
    ${ids.includes('nmap')?`<p>Scan access · ${grant.networks===null?'All current and future eligible networks':'Keep personal network limits'}</p>`:''}
    ${linked?`<p>Permission changes become personal exceptions to ${esc(linked.name)}.</p>`:''}
    <p>Add · ${list(add)}<br>Remove · ${list(remove)}</p>
    ${count?`<p class="${drop?'warn':''}">${drop?'Remove':'Keep'} ${count} existing account assignment${count===1?'':'s'}</p>`:''}
    ${!count&&ids.some(k=>k==='single'||k==='batch')?'<p class="warn">Cannot collect until an eligible account is assigned.</p>':''}
    ${rule.required?'<p>Independent review remains required. Self-approval is inactive.</p>':''}</div>`
  }).join('');
  return {summary,changed,cleared}
 }
 function render(){
  const across=bulk();
  accountSection.hidden=$('reviewRule').hidden=$('scopeHistory').hidden=across;
  $('previewTitle').textContent='Access preview · '+scopeName();
  if($('linkedRole'))$('linkedRole').hidden=across;
  $('coverage').textContent=across?'Replace permissions in '+rows.map(s=>s.label).join(', ')+'. Account assignments and review rules are managed separately per scope.':'This scope only · '+scopeName();
  const ids=selected().filter(k=>!across||!isAccount(k)),has=k=>ids.includes(k),ind=!across&&$('independent').checked;
  const added=ids.filter(k=>!initial.includes(k)),removed=oldIds.filter(k=>!has(k)||!initial.includes(k));
  const dependencies=Object.entries(ctx.needs).filter(([k,v])=>has(k)&&!has(v)).map(([k,v])=>labels[k]+' requires '+labels[v]);
  if(ids.some(k=>allowed[k])&&!has('use'))dependencies.push('Selected accounts require Use assigned accounts');
  if(ids.some(k=>['single','batch'].includes(k))&&(!has('use')||(!across&&!ids.some(isAccount))))dependencies.push(across?'Collection requires Use assigned accounts':'Starting a collection requires Use assigned accounts and at least one account');
  const scanning=!across&&has('nmap'),restricted=mode.value==='some';
  $('networkLimits').hidden=!scanning;
  $('chooseNetworks').hidden=!restricted;
  const networkEdit=scanning&&changedNetworks();
  if(scanning&&restricted&&!chosen().length)dependencies.push('Select at least one Saved Network or remove scan access.');
  const limitText=scanning?`<p>Scan access · ${restricted?'Only '+(chosen().map(n=>esc(n.name)+' · '+esc(n.cidr)).join(', ')||'No selection'):'All current and future eligible networks'}</p>`:'';
  const diff=across?compare(ids):null;
  const changes=limitText+(across?`<p>Replace permissions in ${diff.changed} of ${rows.length} active scopes.${diff.cleared?` Remove ${diff.cleared} account assignment${diff.cleared===1?'':'s'}.`:''} Review each scope before applying.</p>`:`<p class="ok">Add · ${list(added)}</p><p>Remove · ${list(removed)}</p>${ind!==rule.required?`<p class="warn">${ind?'Require':'Stop requiring'} independent review for everyone in ${esc(scopeName())}.</p>`:''}`);
  dirty=Boolean(networkEdit||across||added.length||removed.length||ind!==rule.required||$('reason').value);
  $('preview').innerHTML=`<p>${list(ids.filter(k=>!(k==='self'&&ind)))}</p>${ind&&has('self')?'<p class="warn">Self-approval is overridden here.</p>':''}<div class="line">${changes}</div>${dependencies.map(s=>`<p class="warn">${esc(s)}</p>`).join('')}`;
  $('review').disabled=!!dependencies.length||!$('reason').value.trim()||!(across?diff.changed:networkEdit||legacy||added.length||removed.length||ind!==rule.required);
  for(const part of all('#content [data-part]'))part.querySelector('.count').textContent=part.querySelectorAll('input:checked').length+' / '+part.querySelectorAll('input').length;
  return changes+(ind&&has('self')?'<p class="warn">Self-approval is saved but inactive. It takes effect if independent review is lifted.</p>':'')
 }
 let previous=sourceScope;
 scope.onchange=()=>{
  if(!bulk()&&scope.value!==sourceScope)return changeScope(previous);
  if(bulk()&&((selected().includes('nmap')&&changedNetworks())||$('independent').checked!==rule.required||boxes.some(b=>isAccount(b.dataset.id)&&b.checked!==initial.includes(b.dataset.id)))){
   scope.value=sourceScope;
   return showError(Error('Apply or reset your scope-specific account, network or review rule changes first.'))
  }
  previous=scope.value;notice('');render()
 };
 let currentTemplate='';
 function customSelection(){currentTemplate=$('template').value='';render()}
 for(const b of all('#content [data-all]'))b.onclick=()=>{for(const x of b.closest('section').querySelectorAll('input'))x.checked=b.dataset.all==='yes';customSelection()};
 for(const b of boxes)b.onchange=customSelection;
 $('template').onchange=e=>{
  const field=e.target,next=field.value;
  if(!next)return customSelection();
  function replace(){
   currentTemplate=field.value=next;
   for(const b of boxes)if(!bulk()||!isAccount(b.dataset.id))b.checked=ctx.templates[next].includes(b.dataset.id);
   render()
  }
  if(!selected().length)return replace();
  field.value=currentTemplate;
  ask('Replace draft selections?',bulk()?'<p>Replace permission choices for all active scopes in this draft.</p>':
      '<p>Replace all group and account selections in this draft.</p>',
      'Use template',replace,scopeName(),'Keep editing');
  $('cancel').focus()
 };
 $('independent').onchange=render;$('reason').oninput=render;
 $('manageRoles').onclick=()=>leavePage('roles');
 $('saveRole').onclick=()=>roleDefinition(null,selected().filter(k=>!isAccount(k)),mode.value==='some'||bulk());
 $('reset').onclick=()=>{notice('');editor(data)};
 $('review').onclick=()=>{
  const ids=selected(),body={previous_role:who.role,convert:legacy,revision:old.revision,rights:ids.filter(k=>!allowed[k]),
    profiles:Object.fromEntries(ids.filter(k=>allowed[k]).map(k=>[k,allowed[k].assignment])),
    independent:$('independent').checked,policy_revision:rule.revision,reason:$('reason').value.trim()};
  if(bulk()){
   const {summary,cleared}=compare(body.rights);
   const request={rights:body.rights,reason:body.reason,convert:legacy,clear_assignments:!!cleared,snapshot:data.review.snapshot};
   return ask('All active scopes · '+person,`<p>Replace permissions with · ${list(body.rights)}</p>${summary}
    <p>Reason · ${esc(body.reason)}</p><p>${esc(person)} will be signed out of every session. Future scopes are excluded.</p>
    ${legacy?'<label><input required type="checkbox">Replace the previous role everywhere.</label>':''}
    ${cleared?`<label><input required type="checkbox">Remove ${cleared} assignment${cleared===1?'':'s'}. Saved passwords stay intact.</label>`:''}`,
    'Apply to all active scopes',async()=>{
      const result=await api('apply-all',{username:person},request);
      who.role='individual';$('person').selectedOptions[0].text=person+' · individual';
      await load('Access updated for '+person+' in '+result.changed+' scope'+(result.changed===1?'':'s')+'.')
    },'All active scopes')
  }
  if(body.rights.includes('nmap')){
   body.networks=mode.value==='some'?chosen().map(n=>n.key):null;
   body.confirm_all_networks=body.networks===null&&old.networks!==null;
  }
  ask('Review access for '+person,render()+`<p>Reason · ${esc(body.reason)}</p><p>${esc(person)} will be signed out of every session.</p>`+
   (body.confirm_all_networks?'<label><input type="checkbox" required>Remove this person’s limit and include all current and future eligible networks.</label>':'')+
   (data.linked?`<p>Permission changes become personal exceptions to ${esc(data.linked.name)}.</p>`:'')+
   (legacy?'<label><input required type="checkbox">Replace the previous role everywhere. Other scopes will be unavailable.</label>':''),
   'Apply changes',async()=>{await api('edit',{username:person},body);who.role='individual';$('person').selectedOptions[0].text=person+' · individual';await load('Access updated for '+person+'.')})
 };
 render()
}

function accounts(){
 $('content').innerHTML='<section><h2>Saved accounts</h2><p>These accounts are shared. Changes affect everyone using the account in this scope.</p><div id="rows"></div></section>';
 if(!current.accounts.length)$('rows').textContent='No active device profiles in this scope.';
 for(const a of current.accounts){
  const d=document.createElement('div'); d.className='line';
  const state=!a.enrolled?'No shared password':a.available?'Enrolled · eligible':'Enrolled · unavailable';
  d.innerHTML=`<h3>${esc(describe(a))}</h3><p>${state}${a.legacy?' · Separate passphrase entry exists':''}</p>
  ${!a.ready?'<p class="warn">Protected server key unavailable</p>':!a.binding?'<p class="warn">Check the active scope, device boundary and profile.</p>':''}<div class="row"></div>`;
  for(const [k,label] of Object.entries({add:'Enroll',replace:'Replace password',revoke:'Suspend'})){
   if(!can(k)||(k==='add')===a.enrolled)continue;
   const b=document.createElement('button'); b.textContent=label; b.disabled=k!=='revoke'&&(!a.ready||!a.binding);
   b.onclick=()=>ask(label+' account',`<strong>${esc(describe(a))}</strong><p>Everyone using this shared account loses access until it is reassigned. Active vault sessions will lock.</p>`+
    (k!=='revoke'?'<label class="field">Device password<input name="secret" type="password" required autocomplete="new-password"></label>':''),label,async fields=>{
     await api('account',{}, {profile:a.id,revision:a.revision,binding:a.binding,action:k,password:fields.get('secret')||''});
     await load('Saved account updated. Review assignments in Permissions.')
    });
   d.querySelector('.row').append(b)
  }
  $('rows').append(d)
 }
}
async function page(offset,v){
 const ark=tab==='arkime',library=tab==='library',params={offset,...(ark||library?{}:{area:tab})},data=await api(ark||library?tab:'hosts',params);
 if(v!==version)return;
 const node=r=>`<span class="line"><b>${esc(r.ip)}</b> ${esc(r.name||(tab==='names'?'No approved hostname':''))} <small>${esc(r.seen)}</small></span>`;
 const rows=tab==='map'?Object.entries(data.items.reduce((by,r)=>{(by[r.network]??=[]).push(r);return by},Object.create(null))).map(([network,items])=>
  `<section><h3>${esc(network)}</h3><div class="nodes">${items.map(node).join('')}</div></section>`).join(''):
 data.items.map(r=>library?`<div class="line">${esc(r.kind.replaceAll('_',' '))} · ${esc(r.saved_at)}</div>`:ark?`<div class="line">${esc(r.query_start)} – ${esc(r.query_end)} · ${esc(r.returned_count)} ${r.returned_count===1?'session':'sessions'}
 <div class="row"><small>Receipt <code>${esc(r.import_id)}</code></small>
 ${ctx.admin||can('protect_receipt')||can('release_receipt')?`<button type="button" data-review-hold="${esc(r.import_id)}" data-guide-heading="Receipt protection" data-guide-note="Review the action for this receipt. A hold blocks retirement. Release removes that block and keeps the evidence active. Each action needs a reason.">Review protection</button>`:''}
 ${can('originals')?`<button type="button" data-assigned-download="original" data-receipt="${esc(r.import_id)}">Download exact source</button>`:''}</div></div>`:
 node(r)).join('');
 $('content').innerHTML=`<section><h2>${esc(scopeName())} · ${esc(document.querySelector('#tabs [aria-current=true]').textContent)}</h2>
 ${tab==='inventory'&&can('export')?`<button type="button" data-assigned-download="hosts">Export this page</button>`:''}
 <div class="${tab==='map'?'nodes':'field'}">${rows||'No retained records in this scope.'}</div>
 <div class="row line"><button id="prev" ${offset?'':'disabled'}>Previous</button>Page ${1+offset/50}<button id="next" ${data.more?'':'disabled'}>Next</button></div></section>`;
 for(const button of all('#content [data-review-hold]')){
  button.onclick=()=>action(async()=>{
   notice('');
   const receipt=button.dataset.reviewHold,selection=sourceScope;
   const plan=await api('arkime/protection',{receipt});
   if(v!==version||selection!==sourceScope)return;
   const hold=plan.action==='protect',label=hold?'Protect receipt':'Release protection';
   ask(label,`<p>Receipt <code>${esc(receipt)}</code></p>
    <p>${hold?'Block retirement until protection is released.':'Allow a separate retirement review. The original stays active.'}</p>
    <label>Reason<textarea required maxlength="500" name="receiptReason"></textarea></label>`,label,async fields=>{
     if(v!==version||selection!==sourceScope)throw Error('Review the receipt again.');
     await api('arkime/protection',{}, {...plan,receipt,reason:fields.get('receiptReason').trim()});
     notice(hold?'Receipt protected.':'Protection released. Evidence remains active.');
    });
  });
 }
 for(const button of all('#content [data-assigned-download]')){
  button.onclick=()=>action(async()=>{
    notice('');
    $('nct-export-status')?.setAttribute('hidden','');
    const receipt=button.dataset.receipt;
    const response=await checkedResponse(ark?url('original',{receipt}):url('hosts',{...params,download:true}));
    if(!response.headers.get('Content-Disposition')?.startsWith('attachment;'))
     throw Error('Download unavailable. Refresh and check your access.');
    const file=await response.blob();
    if(!ark&&JSON.stringify(JSON.parse(await file.text()))!==JSON.stringify(data.items))
     throw Error('This page changed. Refresh and review the hosts before exporting again.');
    if(v===version&&button.isConnected)window.NCTExport.download(ark?receipt+'-original':'hosts-page','json',file);
  })
 }
 $('prev').onclick=()=>action(()=>page(offset-50,v));$('next').onclick=()=>action(()=>page(offset+50,v))
}
function devices(){
 const available=current.accounts.filter(a=>a.assigned).sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0),methods=[['single','Single device'],['batch','Reviewed batch']].filter(([k])=>can(k));
 const collection=methods.length&&can('use')&&available.length;
 $('content').innerHTML=`<section><div class="head"><h2>Devices in ${esc(scopeName())}</h2>
 ${methods.length&&!available.length?'<p>Cannot collect until an eligible account is assigned.</p>':''}
 ${collection?'<div class="row" id="vaultStatus"></div>':''}</div>
 <div id="rows"></div></section>`;
 function showVaultStatus(){
  $('vaultStatus').innerHTML=current.unlocked?'<span class="ok">Verified this session</span><button id="lock">Lock vault</button>':'Vault locked';
  if($('lock'))$('lock').onclick=()=>action(async()=>{await api('lock',{},{});await load('Vault locked.')});
 }
 if(collection)showVaultStatus();
 const ips=new Set([...available.map(a=>a.address),...Object.keys(current.devices)]);
 if(!ips.size)$('rows').textContent='No eligible assigned accounts or pending batch results.';
 for(const ip of ips){
  const row=document.createElement('div');row.className='line';row.innerHTML=`<h3>${esc(ip)}</h3>`;
  for(const a of available.filter(a=>a.address===ip)){
   row.insertAdjacentHTML('beforeend',`<label><input data-account="${esc(a.id)}" type="checkbox">${esc(describe(a))}</label>`)
  }
  for(const r of current.devices[ip]||[]){
   const details=document.createElement('details');
   details.innerHTML=`<summary>Review batch result · ${esc(r.at)} · ${esc(r.run.slice(0,8))}</summary><div></div>`;
   details.ontoggle=async()=>{if(details.open){try{await reviewResult(details.lastChild,r.run,r.at)}catch(e){details.lastChild.textContent=e.message}}};
   row.append(details)
  }
  $('rows').append(row)
 }
 if(!collection||!available.length)return;
 $('content').insertAdjacentHTML('beforeend',`<section><h2>Review collection plan</h2><div class="row">
 ${picker('method','Collection method',methods.map(([k,t])=>option(k,t)).join(''))}
 ${picker('iface','Accountability interface',current.interfaces.map(k=>option(k,k)).join(''))}
 <label class="field grow">Purpose<input id="purpose" maxlength="300"></label><button id="plan" class="primary">Review plan</button></div></section>`);
 $('plan').onclick=()=>{
  const ids=all('[data-account]:checked').map(b=>b.dataset.account);
  if(!ids.length||!$('purpose').value.trim()||!$('iface').value)return showError(Error('Select an account and interface and enter a purpose.'));
  if($('method').value==='single'&&ids.length!==1)return showError(Error('Choose one device or select Reviewed batch.'));
  const plan={mode:$('method').value,accounts:Object.fromEntries(available.filter(a=>ids.includes(a.id)).map(a=>[a.id,a.assignment])),
   interface:$('iface').value,reason:$('purpose').value.trim()};
  const preview=async()=>{
   const data=await api('preview',{},plan);
   if(!data?.confirmation||!Array.isArray(data.targets)||data.targets.length!==ids.length||
      data.targets.some(t=>!t?.address||!t.account||!Number.isInteger(t.port)||t.port<1||t.port>65535||!Array.isArray(t.commands)||!t.commands.length))
    throw Error('Incomplete collection preview. Review the plan again.');
   ask('Confirm collection',`<details><summary>How to review this plan</summary>Check each address and account against your assignment. Expand Commands for each device. If anything differs, cancel and correct the plan. Cancel keeps your selections.</details><p>${esc(plan.reason)} · ${esc(plan.interface)}</p>${data.targets.map(t=>`<div class="line" data-target><strong>${esc(t.name||'Device')}</strong> · <b>${esc(t.account)} @ ${esc(t.address)}:${t.port}</b><details><summary>Commands</summary><ol>${t.commands.map(c=>`<li><code>${esc(c)}</code></li>`).join('')}</ol></details></div>`).join('')}
    <p>${plan.mode==='batch'?'Each result will wait for review on its device row.':'Verified results take effect immediately.'}</p>`,'Start collection',async()=>{
     notice('Collection in progress. Keep this page open.');
     const out=await api('start',{}, {...plan,confirmation:data.confirmation});
     await load(out.results.map(x=>x.address+' · '+x.status).join(' / ')+(out.results.length<ids.length?' · Remaining devices were skipped.':''))
    })
  };
  if(current.unlocked)return action(preview);
  ask('Verify your NCT account','<label class="field">Your NCT password<input name="password" type="password" autocomplete="current-password" required></label><p>This unlocks your session. You will confirm separately before contact.</p>','Verify and preview',async f=>{
    const result=await api('unlock',{}, {password:f.get('password')});
    if(result?.verified!==true)throw Error('Session verification was not confirmed. Refresh and review again.');
    current.unlocked=true;showVaultStatus();notice('Session verified.');await preview()
  })
 }
}
async function reviewResult(container,run,at){
 const data=await api('result',{run});
 const name=typeof data.device_name==='string'?data.device_name.trim():'';
 container.innerHTML=`<p>${name?'<strong>'+esc(name)+'</strong> · ':''}${esc(data.platform)} · ${esc(data.outcome)} · ${esc(data.original_roles.join(', '))}</p>${(data.files||[]).map(filename=>`<a download href="${url('result',{run,filename})}">${esc(filename)}</a>`).join(' · ')}`;
 if(!data.token){container.insertAdjacentHTML('beforeend',`<p>${esc(data.detail||'Publication unavailable.')}</p>`);return}
 const button=document.createElement('button');button.textContent='Review for publication';
 container.append(button);
 const device=[name||data.platform,data.address].filter(Boolean).join(' · ');
 const subject=device+' · '+scopeName()+' · Run '+run.slice(0,8);
 button.onclick=()=>ask('Publish result for '+device,`<p>Batch ${esc(data.batch)} · ${esc(at)}<br>Run ${esc(run)}<br>Original roles · ${esc(data.original_roles.join(', '))}</p><p>${esc(data.identity.make||'Unknown make')} · ${esc(data.identity.model||'Unknown model')}</p>
  <strong>Roles supported by the evidence</strong>
  ${data.choices.map(role=>`<label><input name="role" type="checkbox" value="${esc(role)}">${esc(role)}${data.original_roles.includes(role)?' · original role':''}</label>`).join('')}
  ${data.identity.make&&data.identity.model?'':'<label><input type="checkbox" name="unknown" required>Accept incomplete hardware identification</label>'}
  <label class="field">Reason for approval<input name="reason" required maxlength="200"></label>`,'Approve and publish',async f=>{
    let saved;
    try{
     saved=await api('publish',{run},{token:data.token,roles:f.getAll('role'),reason:f.get('reason'),confirm_unknown:f.has('unknown')});
    }catch(e){throw Error(subject+' · '+e.message)}
    if(saved?.published!==true)throw Error(subject+' · Publication was not confirmed. Refresh and check the result before trying again.');
    const message='Approved and published · '+subject+'. ';
    try{await load(message+'The retained original is unchanged.')}
    catch{showError(Error(message+'The workspace could not reload. Choose Refresh. Do not approve again.'))}
  })
}
__CUSTOM_ROLE_EDITOR__
action(init);
})();
</script></body></html>'''

from app.custom_role_ui import ROLE_EDITOR

PAGE = PAGE.replace("__CUSTOM_ROLE_EDITOR__", ROLE_EDITOR)

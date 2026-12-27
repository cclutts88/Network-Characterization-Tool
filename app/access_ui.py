"""Self-contained access workspace. No legacy summary fetches or cross-scope caches."""
PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NCT · Access and saved accounts</title>
<style>
:root{color-scheme:dark;--bg:#0c131b;--panel:#131f2b;--edge:#334556;--text:#f3f7fa;--hint:#b0c1d3;--accent:#75d9cd;--alert:#ffc274}
@media(prefers-color-scheme:light){:root{color-scheme:light;--bg:#f3f6fa;--panel:white;--edge:#cad5dc;--text:#172436;--hint:#485e70;--accent:#006a64;--alert:#924210}}
*{box-sizing:border-box;min-width:0}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui;overflow-wrap:anywhere}
header,main{max-width:1260px;margin:auto;padding:20px 3vw}header,.row,.head,nav{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
header{border-bottom:1px solid var(--edge)}header strong{font-size:21px;letter-spacing:.08em}
.head{justify-content:space-between}.grow{flex:1}main{padding-bottom:100px}h1,h2,h3,p{margin:0 0 10px}h1{font-size:28px}h2{font-size:19px}h3{font-size:16px}
p,small,.count{color:var(--hint)}small{font-size:13px}a,.ok,.eyebrow{color:var(--accent)}.eyebrow{letter-spacing:.09em;font-size:12px;font-weight:750;text-transform:uppercase}
button,input,select,textarea{font:inherit;background:var(--bg);color:inherit;padding:8px 12px;border:1px solid var(--edge);border-radius:7px;max-width:100%}
button,select,summary,input[type=checkbox]{cursor:pointer}button{font-size:14px;font-weight:600}button:hover,button[aria-current=true]{border-color:var(--accent);color:var(--accent)}
.primary,.primary:hover{background:var(--accent);color:var(--bg)}:disabled{cursor:default;opacity:.5}
input[type=checkbox]{width:17px;height:17px;flex-shrink:0;accent-color:var(--accent);margin:0 8px 0 0}
label{display:flex;align-items:center;padding:5px 0}.field{display:grid;gap:5px;font-size:14px;font-weight:600}.field>*{font-weight:400;font-size:15px}
section,aside,.card,dialog{padding:18px;margin:12px 0;border:1px solid var(--edge);background:var(--panel);border-radius:12px;color:inherit}
aside{position:sticky;top:14px;max-height:calc(100vh - 28px);overflow:auto}dialog{width:min(530px,94vw);margin:auto;max-height:90vh}dialog::backdrop{background:#07111bb3}
.grid{display:grid;grid-template-columns:minmax(0,1.8fr) minmax(302px,1fr);gap:20px;align-items:start}
.options{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(215px,100%),1fr));gap:3px 14px;padding-top:10px}
summary{font-weight:700}details{margin-top:10px}.part{padding:14px 16px}.part h3{margin:0}.part button{padding:6px 10px}
nav{margin:15px 0}.warn{color:var(--alert)}.line{border-top:1px solid var(--edge);padding:12px 0;margin-top:10px}
#notice:not(:empty){position:sticky;top:0;background:var(--panel);padding:12px;border-left:4px solid currentColor;z-index:3;margin:8px 0}
:focus-visible{outline:3px solid var(--accent);outline-offset:3px}.nodes{display:flex;gap:10px;flex-wrap:wrap}.nodes span{border:1px solid var(--edge);padding:10px;border-radius:8px}
@media(max-width:980px){.grid{display:block}aside{position:static;max-height:none}}[hidden]{display:none!important}
</style></head><body>
<header><strong>NCT</strong><span id="who" class="grow"></span><a href="/admin/users" id="admin" hidden>Analyst accounts</a>
<a href="/help/how-nct-works#individual-access" target="_blank" rel="noopener">Guide ↗</a><button id="logout">Sign out</button></header>
<main><p class="eyebrow" id="area">Account</p><h1 id="title">Access and saved accounts</h1>
<div id="notice" role="status"></div><div id="pick" class="row"></div>
<nav id="tabs" aria-label="Available areas"></nav><div id="content"></div></main>
<dialog id="dialog"><form id="confirm"><div id="question"></div><div class="row line"><button type="button" id="cancel">Cancel</button>
<button class="primary" id="submit">Confirm</button></div></form></dialog>
<script>
'use strict';
const $=id=>document.getElementById(id), all=s=>[...document.querySelectorAll(s)];
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const option=(v,t)=>`<option value="${esc(v)}">${esc(t)}</option>`;
const checked=b=>b?'checked':'', notice=(msg,bad=false)=>{$('notice').className=bad?'warn':'ok';$('notice').textContent=msg};
const scope=()=>$('scope')?.value||'', scopeName=()=>$('scope')?.selectedOptions[0]?.text||'';
const url=(name,params={})=>'/api/access/'+name+'?'+new URLSearchParams({scope:scope(),...params});
let ctx,current,tab='',version=0,busy=false,dirty=false;
async function api(name,params={},body){
 const r=await fetch(url(name,params),body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(r.status===401){location.replace('/login?next=/access');throw Error('Sign in again.')}
 const data=await r.json().catch(()=>({}));
 if(!r.ok)throw Error(typeof data.detail==='string'?data.detail:'This action could not be completed. Refresh and check your access.');
 return data;
}
function showError(e){notice(e.message,true);$('notice').scrollIntoView({block:'nearest'})}
async function action(fn){
 if(busy)return;
 busy=true; $('pick').inert=$('tabs').inert=$('content').inert=true;
 try{await fn()}catch(e){showError(e)}finally{busy=false;$('pick').inert=$('tabs').inert=$('content').inert=false}
}
function ask(heading,html,label,fn){
 $('question').innerHTML=`<h2>${esc(heading)}</h2><p>${esc(scopeName())} · Signed in as ${esc(ctx.username)}</p>${html}`;
 $('submit').textContent=label;
 $('confirm').onsubmit=e=>{e.preventDefault();const fields=new FormData(e.target);
  const first=e.target.querySelector('[name="role"]');
  if(first&&!fields.has('role')){
   first.setCustomValidity('Select at least one role to publish.');first.reportValidity();
   e.target.onchange=()=>first.setCustomValidity('');return
  }
  $('dialog').close();$('question').replaceChildren();action(()=>fn(fields))};
 $('dialog').showModal()
}
$('dialog').onclose=()=>{$('question').replaceChildren()};
$('cancel').onclick=()=>$('dialog').close();
$('logout').onclick=async()=>{if((await fetch('/api/auth/logout',{method:'POST'})).ok)location.replace('/login')};
window.onpageshow=e=>{if(e.persisted)location.reload()};
function describe(a){return a.name+' · '+a.username+' @ '+a.address+':'+a.port+' · v'+a.version}
function picker(id,label,options){return `<label class="field">${label}<select id="${id}">${options}</select></label>`}
async function init(){
 ctx=await api('context'); $('who').textContent=ctx.username; $('admin').hidden=!ctx.admin;
 if(!ctx.admin){$('area').textContent='Assigned access';$('title').textContent='My workspace'}
 if(!ctx.scopes.length){$('content').innerHTML='<section>No scopes available. Open the Guide or contact an administrator.</section>';return}
 $('pick').innerHTML=picker('scope','Network scope',ctx.scopes.map(s=>option(s.scope_id,s.label)).join(''))+
 (ctx.admin&&ctx.users.length?picker('person','Person',ctx.users.map(u=>option(u.username,u.username+' · '+u.role)).join('')):'')+
 '<button id="refresh">Refresh</button>';
 const user=new URLSearchParams(location.search).get('user');
 if(ctx.users?.some(u=>u.username===user))$('person').value=user;
 for(const el of all('#pick select')){
  let previous=el.value;
  el.onchange=()=>{if(!discard()){el.value=previous;return}previous=el.value;tab='';action(load)}
 }
 $('refresh').onclick=()=>{if(discard())action(load)};
 await load()
}
function discard(){return !dirty||confirm('Discard your unsaved permission changes?')}
async function load(message=''){
 const v=++version;
 dirty=false;notice(message);$('content').replaceChildren();$('tabs').replaceChildren();
 current=await api('workspace');
 const pages=ctx.admin?{...(ctx.users.length?{edit:'Permissions'}:{}),vault:'Saved accounts',audit:'Activity'}:
 Object.fromEntries(Object.entries({inventory:'Host Inventory',map:'Map overview',names:'Approved hostnames',devices:'Device Collections',arkime:'Arkime',library:'Evidence Library',vault:'Saved accounts',audit:'Activity'})
 .filter(([k])=>k==='vault'?['add','replace','revoke'].some(can):can(k)));
 if(!Object.hasOwn(pages,tab))tab=Object.keys(pages)[0];
 for(const [key,text] of Object.entries(pages)){
  const b=document.createElement('button');b.textContent=text;b.setAttribute('aria-current',key===tab);
  b.onclick=()=>{if(discard()){tab=key;action(load)}};$('tabs').append(b)
 }
 if($('person'))$('person').parentElement.hidden=tab!=='edit';
 if(tab==='edit')return editor(await api('edit',{username:$('person').value}));
 if(tab==='vault')return accounts();
 if(tab==='devices')return devices();
 if(tab==='audit')return $('content').innerHTML='<section><h2>Recent vault activity</h2>'+ (current.activity.map(r=>`<div class="line">${esc(r.at)} · ${esc(r.actor)} · ${esc(r.action)}<br><small>${esc(r.subject)}</small></div>`).join('')||'No activity yet.')+'</section>';
 if(tab)await page(0,v);
}
const can=k=>current.rights.includes(k);
function editor(data){
 const person=$('person').value, who=ctx.users.find(u=>u.username===person),old=data.grant,rule=data.rule;
 const allowed=Object.fromEntries(data.accounts.filter(a=>a.available).map(a=>[a.id,a]));
 const groups={...ctx.groups,'Approved accounts':Object.fromEntries(Object.entries(allowed).map(([id,a])=>[id,describe(a)]))};
 const labels=Object.assign({},...Object.values(groups));
 const oldIds=[...old.rights,...Object.keys(old.profiles)];
 const initial=[...old.rights,...Object.keys(old.profiles).filter(k=>allowed[k]?.assignment===old.profiles[k])];
 const legacy=who.role!=='individual';
 const section=([name,items],i)=>`<section class="part" data-part="${i}"><div class="head">
 <h3>${esc(name)} <small class="count"></small></h3>${Object.keys(items).length?
 '<div class="row"><button data-all="yes">Grant all in this section</button><button data-all="no">Clear section</button></div>':''}</div>
 <div class="options">${Object.entries(items).map(([id,title])=>`<label><input type="checkbox" data-id="${esc(id)}" ${checked(initial.includes(id))}>${esc(title)}</label>`).join('')||'<small>No eligible accounts. Check Saved accounts.</small>'}</div></section>`;
 $('content').innerHTML=`<div class="grid"><div>
 <div class="head"><h2>Permissions for ${esc(person)}</h2><button id="reset">Reset draft</button></div>
 ${picker('template','Template · replaces all choices, including accounts',option('','Custom')+Object.keys(ctx.templates).map(k=>option(k,k)).join(''))}
 ${Object.entries(groups).map(section).join('')}
 <section><h3>Review rule for everyone in ${esc(scopeName())}</h3>
 <label><input type="checkbox" id="independent" ${checked(rule.required)}>Require a different person to publish batch results</label>
 <small>This overrides self-approval for every account, including administrators.</small></section>
 <details><summary>Recent permission changes in this scope</summary>${data.history.map(h=>`<div class="line">${esc(h.at)} · ${esc(h.actor)} changed ${esc(h.subject)}<p>${esc(JSON.parse(h.detail).reason)}</p></div>`).join('')||'None recorded.'}</details>
 </div><aside><p class="eyebrow">Access preview · ${esc(scopeName())}</p><h2>${esc(person)}</h2>
 ${legacy?`<p class="warn">This replaces the existing ${esc(who.role)} role across all scopes. Only the choices below will remain.</p>`:''}
 <div id="preview" aria-live="polite"></div>
 <label class="field">Reason for change<textarea id="reason" maxlength="300" placeholder="Describe the work this person needs to do"></textarea></label>
 <button id="review" class="primary">Review changes</button></aside></div>`;
 const boxes=all('[data-id]'),selected=()=>boxes.filter(b=>b.checked).map(b=>b.dataset.id);
 const list=ids=>ids.map(k=>esc(labels[k]||'Unavailable account '+k)).join(', ')||'None';
 function render(){
  const ids=selected(),has=k=>ids.includes(k),ind=$('independent').checked;
  const added=ids.filter(k=>!initial.includes(k)),removed=oldIds.filter(k=>!has(k)||!initial.includes(k));
  const dependencies=Object.entries(ctx.needs).filter(([k,v])=>has(k)&&!has(v)).map(([k,v])=>labels[k]+' requires '+labels[v]);
  if(ids.some(k=>allowed[k])&&!has('use'))dependencies.push('Selected accounts require Use assigned accounts');
  if(ids.some(k=>['single','batch'].includes(k))&&(!has('use')||!ids.some(k=>allowed[k])))dependencies.push('Starting a collection requires Use assigned accounts and at least one account');
  const changes=`<p class="ok">Add · ${list(added)}</p><p>Remove · ${list(removed)}</p>${ind!==rule.required?`<p class="warn">${ind?'Require':'Stop requiring'} independent review for everyone in ${esc(scopeName())}.</p>`:''}`;
  dirty=Boolean(added.length||removed.length||ind!==rule.required||$('reason').value);
  $('preview').innerHTML=`<p>${list(ids.filter(k=>!(k==='self'&&ind)))}</p>${ind&&has('self')?'<p class="warn">Self-approval is overridden here.</p>':''}<div class="line">${changes}</div>${dependencies.map(s=>`<p class="warn">${esc(s)}</p>`).join('')}`;
  $('review').disabled=!!dependencies.length||!$('reason').value.trim()||!(legacy||added.length||removed.length||ind!==rule.required);
  for(const part of all('[data-part]'))part.querySelector('.count').textContent=part.querySelectorAll('input:checked').length+' / '+part.querySelectorAll('input').length;
  return changes+(ind&&has('self')?'<p class="warn">Self-approval is saved but inactive. It takes effect if independent review is lifted.</p>':'')
 }
 for(const b of all('[data-all]'))b.onclick=()=>{for(const x of b.closest('section').querySelectorAll('input'))x.checked=b.dataset.all==='yes';$('template').value='';render()};
 for(const b of boxes)b.onchange=()=>{$('template').value='';render()};
 $('template').onchange=e=>{if(!e.target.value)return;
  if(selected().length&&!confirm('Replace all group and account selections in this draft?')){e.target.value='';return}
  for(const b of boxes)b.checked=ctx.templates[e.target.value].includes(b.dataset.id);render()};
 $('independent').onchange=render;$('reason').oninput=render;$('reset').onclick=()=>{dirty=false;editor(data)};
 $('review').onclick=()=>{
  const ids=selected(),body={previous_role:who.role,convert:legacy,revision:old.revision,rights:ids.filter(k=>!allowed[k]),
    profiles:Object.fromEntries(ids.filter(k=>allowed[k]).map(k=>[k,allowed[k].assignment])),
    independent:$('independent').checked,policy_revision:rule.revision,reason:$('reason').value.trim()};
  ask('Review access for '+person,render()+`<p>Reason · ${esc(body.reason)}</p><p>${esc(person)} will be signed out of every session.</p>`+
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
 const node=r=>`<span class="line"><b>${esc(r.ip)}</b> ${esc(r.name)} <small>${esc(r.seen)}</small></span>`;
 const rows=tab==='map'?Object.entries(data.items.reduce((by,r)=>{(by[r.network]??=[]).push(r);return by},Object.create(null))).map(([network,items])=>
  `<section><h3>${esc(network)}</h3><div class="nodes">${items.map(node).join('')}</div></section>`).join(''):
 data.items.map(r=>library?`<div class="line">${esc(r.kind.replaceAll('_',' '))} · ${esc(r.saved_at)}</div>`:ark?`<div class="line">${esc(r.query_start)} – ${esc(r.query_end)} · ${esc(r.returned_count)} sessions
 ${can('originals')?`<a href="${url('original',{receipt:r.import_id})}">Download exact source</a>`:''}</div>`:
 node(r)).join('');
 $('content').innerHTML=`<section><h2>${esc(scopeName())} · ${esc(document.querySelector('[aria-current=true]').textContent)}</h2>
 ${tab==='inventory'&&can('export')?`<a href="${url('hosts',{...params,download:true})}">Export this page</a>`:''}
 <div class="${tab==='map'?'nodes':'field'}">${rows||'No retained records in this scope.'}</div>
 <div class="row line"><button id="prev" ${offset?'':'disabled'}>Previous</button>Page ${1+offset/50}<button id="next" ${data.more?'':'disabled'}>Next</button></div></section>`;
 $('prev').onclick=()=>action(()=>page(offset-50,v));$('next').onclick=()=>action(()=>page(offset+50,v))
}
function devices(){
 const available=current.accounts.filter(a=>a.assigned),methods=[['single','Single device'],['batch','Reviewed batch']].filter(([k])=>can(k));
 const collection=methods.length&&can('use');
 $('content').innerHTML=`<section><div class="head"><h2>Devices in ${esc(scopeName())}</h2>
 ${collection?`<div class="row">${current.unlocked?'<span class="ok">Verified this session</span><button id="lock">Lock vault</button>':'Vault locked'}</div>`:''}</div>
 <div id="rows"></div></section>`;
 if($('lock'))$('lock').onclick=()=>action(async()=>{await api('lock',{},{});await load('Vault locked.')});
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
   ask('Confirm collection',`<p>${esc(plan.reason)} · ${esc(plan.interface)}</p>${data.targets.map(t=>`<div class="line"><b>${esc(t.account)} @ ${esc(t.address)}:${t.port}</b><details><summary>Commands</summary>${t.commands.map(esc).join('<br>')}</details></div>`).join('')}
    <p>${plan.mode==='batch'?'Each result will wait for review on its device row.':'Verified results take effect immediately.'}</p>`,'Start collection',async()=>{
     notice('Collection in progress. Keep this page open.');
     const out=await api('start',{}, {...plan,confirmation:data.confirmation});
     await load(out.results.map(x=>x.address+' · '+x.status).join(' / ')+(out.results.length<ids.length?' · Remaining devices were skipped.':''))
    })
  };
  if(current.unlocked)return action(preview);
  ask('Verify your NCT account','<label class="field">Your NCT password<input name="password" type="password" autocomplete="current-password" required></label><p>This unlocks your session. You will confirm separately before contact.</p>','Verify and preview',async f=>{
    await api('unlock',{}, {password:f.get('password')});await load('Session verified.');await preview()
  })
 }
}
async function reviewResult(container,run,at){
 const data=await api('result',{run});
 container.innerHTML=`<p>${esc(data.platform)} · ${esc(data.outcome)} · ${esc(data.original_roles.join(', '))}</p>${(data.files||[]).map(filename=>`<a href="${url('result',{run,filename})}">${esc(filename)}</a>`).join(' · ')}`;
 if(!data.token){container.insertAdjacentHTML('beforeend',`<p>${data.choices?'Publication unavailable.':data.outcome==='complete'?'Publication unavailable. Check review permissions and evidence.':esc(data.detail)}</p>`);return}
 const button=document.createElement('button');button.textContent='Review for publication';container.append(button);
 button.onclick=()=>ask('Publish result for '+data.address,`<p>Batch ${esc(data.batch)} · ${esc(at)}<br>Run ${esc(run)}<br>Original roles · ${esc(data.original_roles.join(', '))}</p><p>${esc(data.identity.make||'Unknown make')} · ${esc(data.identity.model||'Unknown model')}</p>
  ${data.choices.map(role=>`<label><input name="role" type="checkbox" value="${esc(role)}">${esc(role)}</label>`).join('')}
  ${data.identity.make&&data.identity.model?'':'<label><input type="checkbox" name="unknown" required>Accept incomplete hardware identification</label>'}
  <label class="field">Reason for approval<input name="reason" required maxlength="200"></label>`,'Approve and publish',async f=>{
    await api('publish',{run},{token:data.token,roles:f.getAll('role'),reason:f.get('reason'),confirm_unknown:f.has('unknown')});
    await load('Approved and published. The retained original is unchanged.')
  })
}
action(init);
</script></body></html>'''

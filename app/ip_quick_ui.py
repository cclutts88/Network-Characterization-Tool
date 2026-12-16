"""Shared, read-only IP shortcuts for retained evidence views."""

IP_QUICK = r'''
<style>
button.ip-shortcut{display:inline-grid;place-items:center;vertical-align:middle;width:23px;height:23px;padding:0;margin:0 0 0 4px;border-radius:50%;background:transparent;border:1px solid var(--line);color:var(--accent);cursor:pointer}
button.ip-shortcut::before{content:"";width:10px;height:10px;border:2px dotted currentColor;border-radius:50%;background:radial-gradient(circle,currentColor 2px,transparent 2.5px)}
button.ip-shortcut:hover,button.ip-shortcut:focus-visible{border-color:currentColor}
#ipQuick{position:fixed;inset:auto;margin:0;padding:0;box-sizing:border-box;width:min(414px,98vw);max-width:98vw;max-height:96vh;overflow:auto;box-shadow:0 14px 55px #0007;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:22px;font:inherit}
#ipQuick::backdrop{background:#05101a88}
#ipQuick [hidden]{display:none!important}
#ipQuick .ip-ring{height:350px;position:relative;isolation:isolate;background:radial-gradient(circle,transparent 77px,var(--line) 78px,transparent 79px,transparent 125px,var(--line) 126px,transparent 127px)}
#ipQuick .ip-action,#ipQuick .ip-hub{position:absolute;left:var(--x,50%);top:var(--y,50%);transform:translate(-50%,-50%);text-align:center;overflow-wrap:anywhere}
#ipQuick .ip-action{display:grid;place-content:center;border-radius:18px;width:31%;min-height:52px;padding:5px 2px;background:var(--bg);color:var(--text);border:1px solid var(--line);font:600 13px/1.3 system-ui}
#ipQuick .ip-action:is(:hover,:focus-visible,.pointed){background:var(--accent);border-color:var(--accent);color:#06191e}
#ipQuick .ip-hub{width:39%;font-size:14px}
#ipQuick .ip-hub small{display:block;margin-top:6px;max-height:3em;overflow:auto}
#ipQuick .ip-info{padding:18px;overflow-wrap:anywhere}
#ipQuick .ip-bottom{display:flex;gap:10px;align-items:center;padding:10px 14px;border-top:1px solid var(--line);font-size:12px}
#ipQuick .ip-bottom button{margin-left:auto}
#ipQuick select{width:100%;margin:10px 0}
</style>
<dialog id="ipQuick" aria-label="IP quick access">
 <div class="ip-ring">
  <div class="ip-hub"><strong id="ipQuickAddress"></strong><small id="ipQuickScope"></small></div>
  <button class="ip-action" style="--y:14%" data-action="map">Map</button>
  <button class="ip-action" style="--x:82%;--y:31%" data-action="hunt">Hunt</button>
  <button class="ip-action" style="--x:82%;--y:69%" data-action="cves">CVEs<small>Saved candidates</small></button>
  <button class="ip-action" style="--y:86%" data-action="latest">Latest Nmap</button>
  <button class="ip-action" style="--x:18%;--y:69%" data-action="analyze">Analyze</button>
  <button class="ip-action" style="--x:18%;--y:31%" data-action="communications">Communications</button>
 </div>
 <div class="ip-info" hidden></div>
 <div class="ip-bottom"><span id="ipQuickHint"></span><button type="button" class="secondary">Close</button></div>
</dialog>
<script>
globalThis.NCTQuick=(()=>{
 const dialog=document.getElementById('ipQuick'),ring=dialog.querySelector('.ip-ring'),info=dialog.querySelector('.ip-info');
 const hint=document.getElementById('ipQuickHint'),actions=[...ring.querySelectorAll('button')],bound=new WeakMap();
 let current,request,hold,blockUntil=0;
 function target(ip,scope,label,context){
   if(!ip||!(/^[0-9a-f:.]{2,45}$/i.test(ip)&&/[.:]/.test(ip)))return;
   return {ip,scope:scope&&scope!=='unresolved'?scope:'',label,context};
 }
 function button(ip,scope,label,source=''){
   const data=target(ip,scope,label);
   if(!data)return '';
   const el=document.createElement('button');
   el.type='button';el.className='ip-shortcut';el.dataset.ip=ip;el.dataset.scope=data.scope;el.dataset.label=label||'';
   if(source)el.dataset.source=source;
   el.title='Quick access for '+ip+' · Right-click and hold the IP or press Enter here';
   el.setAttribute('aria-label','Quick access for '+ip);el.setAttribute('aria-haspopup','dialog');
   return el.outerHTML;
 }
 function bind(el,ip,scope,label,context){
   const data=target(ip,scope,label,context);
   if(data)bound.set(el,data);
 }
 function find(el){
   for(;el;el=el.parentElement){
     if(bound.has(el))return bound.get(el);
     const btn=el.matches('strong,code')?el.querySelector(':scope > button.ip-shortcut'):el.closest('button.ip-shortcut');
     if(btn){
       const data=target(btn.dataset.ip,btn.dataset.scope,btn.dataset.label);
       if(data)data.source=btn.dataset.source;
       return data;
     }
   }
 }
 function position(point){
   const {width,height}=dialog.getBoundingClientRect();
   const x=point?point.x:innerWidth/2,y=point?point.y:innerHeight/2;
   dialog.style.left=Math.max(0,Math.min(innerWidth-width,x-width/2))+'px';
   dialog.style.top=Math.max(0,Math.min(innerHeight-height,y-(point?175:height/2)))+'px';
 }
 function details(message){
   ring.hidden=true;info.hidden=false;
   const title=document.createElement('strong'),status=document.createElement('p');
   title.textContent=current.ip+' · '+(current.label||'Network Scope');
   status.setAttribute('role','status');status.textContent=message;
   info.replaceChildren(title,status);hint.textContent='Saved evidence only';position();
   return status;
 }
 async function chooseScope(){
   const status=details('Loading Network Scopes…'),signal=request.signal;
   try{
     const response=await fetch('/api/nmap-assignment-scopes',{signal,cache:'no-store'});
     if(!response.ok)throw Error();
     const rows=await response.json();
     if(signal.aborted)return;
     const select=document.createElement('select');
     select.setAttribute('aria-label','Choose Network Scope');
     select.add(new Option('Choose a scope',''));
     for(const row of rows)if(row.scope_id&&row.scope_id!=='unresolved')select.add(new Option(row.label,row.scope_id));
     if(select.length===1)throw Error();
     status.textContent='This IP has no single confirmed scope. Choose where to look. This leaves evidence assignments unchanged.';
     select.onchange=()=>{if(select.value)open({...current,scope:select.value,label:select.selectedOptions[0].text})};
     info.append(select);position();select.focus();
   }catch{if(!signal.aborted)status.textContent='No Network Scopes available. Check your access or refresh.'}
 }
 function open(data,point){
   request?.abort();request=new AbortController();current=data;
   info.hidden=true;ring.hidden=false;
   document.getElementById('ipQuickAddress').textContent=data.ip;
   document.getElementById('ipQuickScope').textContent=data.label||'Selected Network Scope';
   hint.textContent=point?'Point and release · Center or Esc cancels':'Pages open in a new tab. Esc closes this menu.';
   for(const a of actions)a.classList.remove('pointed');
   if(!dialog.open)dialog.showModal();
   position(point);
   if(!data.scope)chooseScope();
   else if(point)dialog.focus({preventScroll:true});
   else actions[0].focus({preventScroll:true});
 }
 async function latest({ip,scope},offset=0,revision=''){
   const status=details('Checking saved scans…'),signal=request.signal;
   const params=new URLSearchParams({ip,scope,offset,revision});
   try{
       const response=await fetch('/api/retained-host-scan?'+params,{signal,cache:'no-store'});
       if(!response.ok)throw Error();
       const data=await response.json();
       if(signal.aborted)return;
       if(data.next_offset>offset&&data.revision){
         status.textContent='No match in the latest '+data.next_offset+' saved scan groups in this scope. Older groups remain.';
         const more=document.createElement('button');
         more.className='secondary';more.textContent='Check older scans';
         more.onclick=()=>latest(current,data.next_offset,data.revision);
         info.append(more);position();more.focus();return;
       }
       const result=data.match;
       if(result===null){status.textContent='No completed, prepared Nmap scan contains this IP in this scope.';position();return}
       if(result.ip!==ip||result.scope_id!==scope||!result.run_id)throw Error();
       status.textContent='Latest saved Nmap scan · '+(result.date||'Date unavailable');
       const link=document.createElement('a');
       link.href='/analysis?'+new URLSearchParams({run:result.run_id,focus:'host',host:ip,hostScope:scope})+'#xmlImport';
       link.target='_blank';link.rel='noopener';link.textContent='Open host result in a new tab';
       info.append(link);link.focus();
   }catch{if(!signal.aborted)status.textContent='Saved scans unavailable. Check access or retry after refreshing.'}
   if(!signal.aborted)position();
 }
 function choose(action){
   if(!dialog.open||!current.scope||ring.hidden)return;
   const {ip,scope}=current;
   if(action==='latest'){latest(current);return}
   dialog.close();
   if(action==='communications'){openCommunications(scope,ip,current.source||'');return}
   const route=action==='map'?'/network-map?'+new URLSearchParams({mapScope:scope,mapIP:ip})
     :action==='analyze'?'/analysis?'+new URLSearchParams({inventoryScope:scope,inventoryIP:ip})+'#networkOverview'
     :'/hunting?'+new URLSearchParams({huntScope:scope,huntIP:ip,...(action==='cves'?{huntCVEs:'1'}:{})})+'#systemsPanel';
   window.open(route,'_blank','noopener');
 }
 dialog.querySelector('.ip-bottom button').onclick=()=>dialog.close();
 dialog.onclose=()=>{if(!dialog.open){request?.abort();stop()}};
 for(const a of actions)a.onclick=()=>choose(a.dataset.action);
 document.addEventListener('click',e=>{
   const btn=e.target.closest?.('button.ip-shortcut');
   if(btn){e.preventDefault();e.stopPropagation();open(find(btn))}
 },true);
 function stop(){
   if(hold){clearTimeout(hold.timer);hold=null}
 }
 function pointed(e){
   if(ring.hidden||!hold?.opened)return;
   const box=ring.getBoundingClientRect(),dx=e.clientX-box.x-box.width/2,dy=e.clientY-box.y-box.height/2;
   if(Math.hypot(e.clientX-hold.x,e.clientY-hold.y)<10||Math.hypot(dx,dy)<66)return;
   const hit=document.elementFromPoint(e.clientX,e.clientY);
   if(hit?.closest('.ip-bottom'))return;
   const direct=hit?.closest('.ip-action');
   return direct||actions[(Math.round(Math.atan2(dx,-dy)*3/Math.PI)+6)%6];
 }
 window.addEventListener('pointerdown',e=>{
   stop();blockUntil=0;
   if(e.button!==2||dialog.open)return;
   const data=find(e.target);
   if(!data)return;
   const state=hold={x:e.clientX,y:e.clientY,id:e.pointerId,data};
   state.timer=setTimeout(()=>{
     if(!e.target.isConnected){stop();return}
     state.opened=true;open(data,state);
   },380);
 },true);
 window.addEventListener('contextmenu',e=>{
   if(hold||performance.now()<blockUntil||dialog.open){
     e.preventDefault();e.stopPropagation();
     if(hold)hold.early=true;
   }
 },true);
 window.addEventListener('pointermove',e=>{
   if(!hold||hold.id!==e.pointerId)return;
   if(!hold.opened){
     if(Math.hypot(e.clientX-hold.x,e.clientY-hold.y)>9)stop();
     return;
   }
   const item=pointed(e);
   for(const a of actions)a.classList.toggle('pointed',a===item);
 },true);
 window.addEventListener('pointerup',e=>{
   if(!hold||hold.id!==e.pointerId)return;
   const state=hold,item=pointed(e);stop();
   if(!state.opened){
     if(state.early&&state.data.context)state.data.context(state.x,state.y);
     return;
   }
   e.preventDefault();e.stopPropagation();blockUntil=performance.now()+500;
   if(!current.scope)return;
   if(item)choose(item.dataset.action);else dialog.close();
 },true);
 window.addEventListener('keydown',e=>{
   if(e.key==='Escape'&&(hold||dialog.open)){
     e.stopPropagation();e.preventDefault();blockUntil=performance.now()+500;stop();dialog.close();
   }
 },true);
 function cancelHold(){if(hold?.opened)dialog.close();stop()}
 window.addEventListener('pointercancel',cancelHold,true);
 window.addEventListener('blur',cancelHold);
 window.addEventListener('resize',()=>{if(dialog.open)position()});
 return {button,bind};
})();
</script>
'''

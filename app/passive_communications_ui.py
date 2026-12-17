"""On-demand logical communication view shared by Analyze and Map."""

from app.network_ownership_ui import OWNERSHIP_LABELS

COMMUNICATIONS = OWNERSHIP_LABELS + r'''
<style>
#communicationMap{color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:14px;width:min(1000px,94vw);max-height:88vh;overflow:auto;padding:clamp(12px,2vw,28px);box-sizing:border-box}
#communicationMap::backdrop{background:rgba(3,10,18,.75)}
#communicationMap :is(button,a,small,code,strong){white-space:normal;overflow-wrap:anywhere;min-width:0}
#communicationMap :is(button,summary){cursor:pointer}
#communicationMap :is(button[hidden],div[hidden]){display:none!important}
#communicationMap .cm-bar{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
#communicationMap h2{font-size:1.25rem;margin:0 auto 0 0}
#communicationMap .cm-graph{position:relative;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,3fr);align-items:center;margin:18px 0}
#communicationMap .cm-root,#communicationMap .cm-node{padding:12px;border-radius:9px;border:1px solid var(--line);background:var(--bg);min-width:0}
#communicationMap .cm-root{text-align:center;border:2px solid var(--accent);overflow-wrap:anywhere}
#communicationMap .cm-row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,2fr);align-items:center;margin:7px 0}
#communicationMap .cm-node{position:relative;grid-column:2;overflow-wrap:anywhere}
#communicationMap .cm-info{min-width:0}
@media(min-width:861px){
 #communicationMap .cm-node{display:flex;align-items:center;justify-content:space-between;gap:10px}
 #communicationMap .cm-node button{flex:none;max-width:42%}
 #communicationMap .cm-info small:last-child{margin-bottom:0}
}
#communicationMap .cm-direction{position:absolute;right:100%;top:50%;transform:translate(-14px,calc(-100% - 4px));white-space:nowrap;font-size:13px;color:var(--accent)}
#communicationMap .cm-links{position:absolute;inset:0;width:100%;height:100%;color:var(--accent);pointer-events:none}
#communicationMap .cm-link{fill:none;stroke:currentColor;stroke-width:2;stroke-dasharray:6 4}
#communicationMap small{display:block;margin:6px 0;color:var(--muted);font-size:13px}
#communicationMap details{padding:8px 0}
#communicationMap .cm-node button{padding:7px 11px}
#communicationMap [aria-pressed=true]{border-color:var(--accent);box-shadow:inset 0 -2px var(--accent)}
@media(max-width:860px){
 #communicationMap .cm-node button{max-width:100%}
 #communicationMap .cm-direction{position:static;display:block;transform:none;margin-bottom:5px}
}
@media(max-width:620px){
 #communicationMap .cm-graph{grid-template-columns:30% minmax(0,1fr)}
 #communicationMap .cm-row{grid-template-columns:23% minmax(0,1fr)}
 #communicationMap .cm-root,#communicationMap .cm-node{padding:8px}
}
</style>
<dialog id="communicationMap" aria-labelledby="cmTitle">
  <div class="cm-bar"><h2 id="cmTitle">Observed communications</h2>
    <button id="cmBack" type="button" class="secondary">Back</button>
    <button id="cmClose" type="button" class="secondary">Close</button></div>
  <p id="cmScope"></p>
  <div class="cm-bar"><button type="button" id="cmPorts">Destination ports</button>
    <button type="button" id="cmOwners">All peers by ownership</button>
    <button type="button" id="cmGroups">All peers by range</button>
    <a id="cmInventory">Review saved windows</a></div>
  <p class="meta">Arrows show reported source and destination. Router hops, successful connections and open ports require separate evidence.</p>
  <div id="cmStatus" role="status" tabindex="-1"></div>
  <div id="cmBody"></div>
  <div class="cm-bar" id="cmPager" hidden><button type="button" id="cmPrevious">Previous</button>
    <span id="cmCount"></span><button type="button" id="cmNext">Next</button></div>
</dialog>
<script>
const openCommunications=(()=>{
 const el=id=>document.getElementById(id),dialog=el('communicationMap'),body=el('cmBody');
 const categories={inside:'In saved ranges',outside:'Outside saved ranges',internal:'Internal',external:'External',likely_internal:'Likely internal',unknown:'Unknown',same:'Same address on both sides'};
 const directionLabel=incoming=>incoming?'To selected IP':'From selected IP';
 const label=p=>directionLabel(p.direction==='to')+' · '+(p.transport||'Unknown transport')+' / '+(p.port??'port unknown');
 const count=(n,word)=>Number(n).toLocaleString()+' '+word+(n===1?'':word==='address'?'es':'s');
 let scope,revision,source,current,controller,historyStack=[];
 function context(config){
  if(config?.matches===null)return '<p>Too many interface records to compare here.</p>';
  if(!config?.matches)return '';
  return '<details><summary>'+count(config.matches,'configuration match')+'</summary>'+
   '<small>Current scope assignments · first five matches. A matching prefix does not establish a physical link or packet route.</small>'+
   config.interfaces.map(r=>'<p><strong>'+esc(r.configuration_filename)+'</strong> · '+esc(r.interface_name)+
    ' · '+esc(r.address)+'/'+r.prefix_length+(r.routing_context?' · '+esc(r.routing_context):'')+
    '<br>'+esc(r.exact?'Same interface IP':'IP falls in '+r.network)+' · <a href="/device-analysis?run='+encodeURIComponent(r.run_id)+
    '">Device evidence</a> · line '+r.source_line_number+'</p>').join('')+'</details>';
 }
 // The two ends of every path are card borders, in the overlay's own coordinates.
 // Spread arrowheads along the host so several incoming records remain legible.
 function connectCards(){
  const links=body.querySelector('.cm-links');
  if(!links)return;
  const box=links.getBoundingClientRect(),host=body.querySelector('.cm-root').getBoundingClientRect();
  const paths=links.querySelectorAll('.cm-link');
  const spacing=Math.min(14,(host.height-24)/Math.max(1,paths.length-1));
  const x=host.right-box.left,mid=host.top-box.top+host.height/2;
  const cards=body.querySelectorAll('.cm-node');
  paths.forEach((path,i)=>{
   const card=cards[i].getBoundingClientRect();
   const y=mid+(i-(paths.length-1)/2)*spacing;
   const end=card.left-box.left,target=card.top-box.top+card.height/2;
   // Leave room for the direction label on wide screens and an arrowhead at each end.
   const gap=end-x,bend=gap>160?gap-130:gap-12;
   path.setAttribute('d',`M ${x} ${y} h 10 C ${x+bend*.6} ${y}, ${x+bend*.5} ${target}, ${x+bend} ${target} H ${end}`);
  });
 }
 const observer=new ResizeObserver(connectCards);
 function drawLinks(){
  const links=body.querySelector('.cm-links');
  if(!links)return;
  observer.observe(body.querySelector('.cm-root'));
  for(const card of body.querySelectorAll('.cm-node')){
   observer.observe(card);
   const path=document.createElementNS(links.namespaceURI,'path');
   path.setAttribute('class','cm-link');
   if(card.classList.contains('cm-left'))path.setAttribute('marker-start','url(#cmArrow)');
   if(card.classList.contains('cm-right'))path.setAttribute('marker-end','url(#cmArrow)');
   links.append(path);
  }
  connectCards();
 }
 function node(item,index){
  const port=current.view==='ports',group=current.view==='groups',same=item.category==='same'||item.peer===current.address;
  const incoming=port?item.direction==='to':item.incoming>0,outgoing=port?!incoming:item.outgoing>0;
  const arrow=same?'Same IP':incoming&&outgoing?'Both ways':directionLabel(incoming);
  const title=port?(item.transport||'Unknown transport')+' / '+(item.port??'port unknown'):group?categories[item.category]:item.peer;
  let extras='';
  if(port&&incoming){
   const scan=item.scan;
   const status=scan?.reported?'Nmap reported '+scan.reported:scan?.status==='unresolved'?'Nmap unresolved':'No conclusive scan result';
   extras='<small>'+esc(status)+'</small>'+(scan?.timing_note?'<small>'+esc(scan.timing_note)+'</small>':'');
   if(scan?.sources?.length)extras+='<details><summary>Scan evidence</summary><small>Saved reports may cover different times.</small>'+
    scan.sources.map((url,i)=>'<a href="'+esc(url)+'">Source '+(i+1)+'</a>').join(' · ')+'</details>';
  }
  if(item.peer&&item.ownership)extras+='<small>'+esc(ownershipDetail(item.ownership))+'</small>';
  if(item.peer)extras+='<a href="/arkime?sessions='+encodeURIComponent(item.import_id)+'&amp;receipt='+encodeURIComponent(item.receipt_id)+
    '#arkimeConnector">Latest record</a><small>'+esc(item.last_packet)+'</small>';
  const action=port?'Group peers':group?'Show addresses':'Explore peer';
  return '<div class="cm-row"><div class="cm-node '+(incoming&&!same?'cm-left ':'')+(outgoing&&!same?'cm-right':'')+'">'+
    '<span class="cm-direction">'+arrow+'</span><div class="cm-info"><strong>'+esc(title)+'</strong><small>'+(item.peers?count(item.peers,'address')+' · ':'')+
    count(item.records,'record')+'</small>'+extras+'</div>'+(same&&item.peer?'':'<button type="button" class="secondary" data-cm="'+index+'">'+action+'</button>')+'</div></div>';
 }
 function render(data){
  const p=data.pagination,ports=current.view==='ports';
  el('cmScope').textContent=data.scope.label+' · '+count(data.window_count,'saved window')+' · Overlapping records can repeat';
  el('cmStatus').textContent=!p.total?'No matching Sessions records in this scope.':ports?
   'Reported destination ports. For traffic from this IP the port belongs to the peer.':
   (current.direction==='both'?'All recorded ports':label(current))+(current.group?' · '+categories[current.group]:'');
  body.innerHTML=!p.total?'':context(data.configuration)+
   (ports?'':current.basis==='range'?'<small>Compared with active saved ranges in this scope. An address outside those ranges may still be internal.</small>':
    '<small>Current ownership in this scope · Internal includes mission partners. External requires review. Likely internal comes from interface evidence. Unknown is undecided.</small>')+
   (current.basis==='range'&&(current.group==='unknown'||data.items.some(item=>item.category==='unknown'))?
    '<small>Unknown means this scope has no active saved ranges for the peer’s IP version.</small>':'')+
   '<div class="cm-graph"><div class="cm-root"><small>Selected IP</small><strong>'+esc(current.address)+'</strong>'+
   (data.ownership?'<small>'+esc(ownershipDetail(data.ownership))+'</small>':'')+'</div><div>'+
   data.items.map(node).join('')+'</div>'+
   '<svg class="cm-links" aria-hidden="true" focusable="false"><defs>'+
   '<marker id="cmArrow" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" refX="9" refY="4.5" orient="auto-start-reverse">'+
   '<path fill="currentColor" d="M0 0 L9 4.5 L0 9 Z"/></marker></defs></svg></div>';
  drawLinks();
  body.onclick=event=>{
   const button=event.target.closest('[data-cm]');if(!button)return;
   const item=data.items[Number(button.dataset.cm)];
   if(ports)navigate({address:current.address,view:'groups',direction:item.direction,transport:item.transport,port:item.port});
   else if(current.view==='groups')navigate({...current,view:'peers',group:item.category,offset:0});
   else navigate({address:item.peer,view:'groups',direction:'both'});
  };
  el('cmPager').hidden=p.total<=p.limit;
  el('cmCount').textContent=(p.offset+1)+'–'+(p.offset+data.items.length)+' of '+p.total;
  el('cmPrevious').disabled=!p.offset;el('cmNext').disabled=!p.has_more;
  el('cmPrevious').onclick=()=>load({...current,offset:p.offset-p.limit});
  el('cmNext').onclick=()=>load({...current,offset:p.offset+p.limit});
 }
 function navigate(next){
  if(historyStack.length>=100)historyStack.shift();
  historyStack.push(current);load({basis:current.basis,...next});
 }
 async function load(next){
  controller?.abort();const active=new AbortController();controller=active;next.basis||='ownership';current=next;
  observer.disconnect();body.replaceChildren();body.onclick=null;el('cmPager').hidden=true;dialog.scrollTop=0;
  el('cmBack').disabled=!historyStack.length;
  el('cmPorts').setAttribute('aria-pressed',String(next.view==='ports'));
  for(const [id,basis] of [['cmGroups','range'],['cmOwners','ownership']]){
   el(id).setAttribute('aria-pressed',String(next.view==='groups'&&next.direction==='both'&&next.basis===basis));
  }
  el('cmStatus').textContent='Reading retained records…';
  el('cmTitle').textContent='Communications · '+next.address;
  el('cmInventory').href='/analysis?'+new URLSearchParams({passiveScope:scope,passiveIP:next.address})+'#passiveInventory';
  const params=new URLSearchParams({scope_id:scope,revision,limit:'6'});
  for(const [key,value] of Object.entries(next))if(value!=null)params.set(key,value);
  try{
   const response=await fetch('/api/analysis/passive-inventory?'+params,{signal:active.signal}),data=await response.json();
   if(active!==controller||!dialog.open)return;
   if(!response.ok)throw new Error(typeof data.detail==='string'?data.detail:'Communication review unavailable.');
   if(data.scope.scope_id!==scope||data.address!==next.address||data.view!==next.view||(data.basis&&data.basis!==next.basis)||
      (revision&&revision!==data.revision)||(source&&source!==data.source_revision))
    throw new Error('Selection changed. Close this view and refresh the scope.');
   revision=data.revision;render(data);
  }catch(error){if(controller===active&&!active.signal.aborted)el('cmStatus').textContent=error.message}
 }
 el('cmPorts').onclick=()=>{if(current.view!=='ports')navigate({address:current.address,view:'ports'})};
 for(const [id,basis] of [['cmGroups','range'],['cmOwners','ownership']]){
  el(id).onclick=()=>{if(current.view!=='groups'||current.direction!=='both'||basis!==current.basis)
   navigate({address:current.address,view:'groups',direction:'both',basis})};
 }
 el('cmBack').onclick=()=>{if(historyStack.length)load(historyStack.pop())};
 el('cmClose').onclick=()=>dialog.close();
 dialog.onclose=()=>{controller?.abort();controller=null;observer.disconnect();body.replaceChildren();body.onclick=null};
 return (scopeId,address,sourceRevision='')=>{
  scope=scopeId;revision='';source=sourceRevision;historyStack=[];el('cmScope').textContent='';
  dialog.showModal();load({address,view:'ports'});
 };
})();
</script>
'''

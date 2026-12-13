"""On-demand logical communication view shared by Analyze and Map."""

COMMUNICATIONS = r'''
<style>
#communicationMap{color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:14px;width:min(1000px,94vw);max-height:88vh;overflow:auto;padding:clamp(12px,2vw,28px);box-sizing:border-box}
#communicationMap::backdrop{background:rgba(3,10,18,.75)}
#communicationMap :is(button,a,small,code,strong){white-space:normal;overflow-wrap:anywhere;min-width:0}
#communicationMap :is(button,summary){cursor:pointer}
#communicationMap :is(button[hidden],div[hidden]){display:none!important}
#communicationMap .cm-bar{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
#communicationMap h2{font-size:1.25rem;margin:0 auto 0 0}
#communicationMap .cm-graph{display:grid;grid-template-columns:minmax(120px,1fr) 3fr;align-items:center;margin:18px 0}
#communicationMap .cm-root,#communicationMap .cm-node{padding:12px;border-radius:9px;border:1px solid var(--line);background:var(--bg);min-width:0}
#communicationMap .cm-root{text-align:center;border:2px solid var(--accent);overflow-wrap:anywhere}
#communicationMap .cm-row{display:grid;grid-template-columns:1fr 2fr;align-items:center;margin:7px 0}
#communicationMap .cm-line{text-align:center;font-size:13px;color:var(--accent);border-bottom:2px dashed currentColor;padding:5px;position:relative}
#communicationMap .cm-left:before,#communicationMap .cm-right:after{content:'';position:absolute;bottom:-6px;border:5px solid transparent}
#communicationMap .cm-left:before{left:-4px;border-right-color:currentColor}
#communicationMap .cm-right:after{right:-4px;border-left-color:currentColor}
#communicationMap small{display:block;margin:6px 0;color:var(--muted);font-size:13px}
#communicationMap details{padding:8px 0}
#communicationMap .cm-node button{max-width:100%;padding:7px 11px}
#communicationMap [aria-pressed=true]{border-color:var(--accent);box-shadow:inset 0 -2px var(--accent)}
@media(max-width:620px){#communicationMap .cm-graph{display:block}#communicationMap .cm-row{grid-template-columns:1fr 2fr}}
</style>
<dialog id="communicationMap" aria-labelledby="cmTitle">
  <div class="cm-bar"><h2 id="cmTitle">Observed communications</h2>
    <button id="cmBack" type="button" class="secondary">Back</button>
    <button id="cmClose" type="button" class="secondary">Close</button></div>
  <p id="cmScope"></p>
  <div class="cm-bar"><button type="button" id="cmPorts">Destination ports</button>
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
 const categories={inside:'Inside saved ranges',outside:'Outside saved ranges',unknown:'No saved ranges for this IP family',same:'Same address on both sides'};
 const label=p=>(p.direction==='to'?'To this IP':'From this IP')+' · '+(p.transport||'Unknown transport')+' / '+(p.port??'port unknown');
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
 function node(item,index){
  const port=current.view==='ports',group=current.view==='groups',same=item.category==='same'||item.peer===current.address;
  const incoming=port?item.direction==='to':item.incoming>0,outgoing=port?!incoming:item.outgoing>0;
  const arrow=same?'Same IP':incoming&&outgoing?'Both ways':incoming?'To this IP':'From this IP';
  const title=port?(item.transport||'Unknown transport')+' / '+(item.port??'port unknown'):group?categories[item.category]:item.peer;
  let extras='';
  if(port&&incoming){
   const scan=item.scan;
   const status=scan?.reported?'Nmap reported '+scan.reported:scan?.status==='unresolved'?'Nmap unresolved':'No conclusive scan result';
   extras='<small>'+esc(status)+'</small>';
   if(scan?.sources?.length)extras+='<details><summary>Scan evidence</summary><small>Saved reports may cover different times.</small>'+
    scan.sources.map((url,i)=>'<a href="'+esc(url)+'">Source '+(i+1)+'</a>').join(' · ')+'</details>';
  }
  if(item.peer)extras+='<a href="/arkime?sessions='+encodeURIComponent(item.import_id)+'&amp;receipt='+encodeURIComponent(item.receipt_id)+
    '#arkimeConnector">Latest record</a><small>'+esc(item.last_packet)+'</small>';
  const action=port?'Group peers':group?'Show addresses':'Explore peer';
  return '<div class="cm-row"><span class="cm-line '+(incoming&&!same?'cm-left ':'')+(outgoing&&!same?'cm-right':'')+'">'+arrow+'</span>'+
    '<div class="cm-node"><strong>'+esc(title)+'</strong><small>'+(item.peers?count(item.peers,'address')+' · ':'')+
    count(item.records,'record')+'</small>'+extras+(same&&item.peer?'':'<button type="button" class="secondary" data-cm="'+index+'">'+action+'</button>')+'</div></div>';
 }
 function render(data){
  const p=data.pagination,ports=current.view==='ports';
  el('cmScope').textContent=data.scope.label+' · '+count(data.window_count,'saved window')+' · Overlapping records can repeat';
  el('cmStatus').textContent=!p.total?'No matching Sessions records in this scope.':ports?
   'Reported destination ports. For traffic from this IP the port belongs to the peer.':
   (current.direction==='both'?'All recorded ports':label(current))+(current.group?' · '+categories[current.group]:'');
  body.innerHTML=!p.total?'':context(data.configuration)+
   (ports?'':'<small>Compared with current saved ranges in this scope. Outside can include other internal networks.</small>')+
   '<div class="cm-graph"><div class="cm-root"><small>Selected IP</small><strong>'+esc(current.address)+'</strong></div><div>'+
   data.items.map(node).join('')+'</div></div>';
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
  historyStack.push(current);load(next);
 }
 async function load(next){
  controller?.abort();const active=new AbortController();controller=active;current=next;
  body.replaceChildren();body.onclick=null;el('cmPager').hidden=true;dialog.scrollTop=0;
  el('cmBack').disabled=!historyStack.length;
  el('cmPorts').setAttribute('aria-pressed',String(next.view==='ports'));
  el('cmGroups').setAttribute('aria-pressed',String(next.view==='groups'&&next.direction==='both'));
  el('cmStatus').textContent='Reading retained records…';
  el('cmTitle').textContent='Communications · '+next.address;
  el('cmInventory').href='/analysis?'+new URLSearchParams({passiveScope:scope,passiveIP:next.address})+'#passiveInventory';
  const params=new URLSearchParams({scope_id:scope,revision,limit:'6'});
  for(const [key,value] of Object.entries(next))if(value!=null)params.set(key,value);
  try{
   const response=await fetch('/api/analysis/passive-inventory?'+params,{signal:active.signal}),data=await response.json();
   if(active!==controller||!dialog.open)return;
   if(!response.ok)throw new Error(typeof data.detail==='string'?data.detail:'Communication review unavailable.');
   if(data.scope.scope_id!==scope||data.address!==next.address||data.view!==next.view||
      (revision&&revision!==data.revision)||(source&&source!==data.source_revision))
    throw new Error('Selection changed. Close this view and refresh the scope.');
   revision=data.revision;render(data);
  }catch(error){if(controller===active&&!active.signal.aborted)el('cmStatus').textContent=error.message}
 }
 el('cmPorts').onclick=()=>{if(current.view!=='ports')navigate({address:current.address,view:'ports'})};
 el('cmGroups').onclick=()=>{if(current.view!=='groups'||current.direction!=='both')navigate({address:current.address,view:'groups',direction:'both'})};
 el('cmBack').onclick=()=>{if(historyStack.length)load(historyStack.pop())};
 el('cmClose').onclick=()=>dialog.close();
 dialog.onclose=()=>{controller?.abort();controller=null;body.replaceChildren();body.onclick=null};
 return (scopeId,address,sourceRevision='')=>{
  scope=scopeId;revision='';source=sourceRevision;historyStack=[];el('cmScope').textContent='';
  dialog.showModal();load({address,view:'ports'});
 };
})();
</script>
'''

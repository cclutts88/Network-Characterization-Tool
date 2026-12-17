"""Analyst device cards stored only in the named Map presentation."""

MANUAL_MAP = r'''
<style>
#manualDeviceDialog{box-sizing:border-box;color:var(--text);background:var(--panel);width:min(680px,94vw);max-height:90vh;overflow:auto;border:1px solid var(--line);border-radius:14px;padding:22px}
#manualDeviceDialog::backdrop{background:rgba(3,10,18,.72)}
#manualDeviceDialog .device-fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
#manualDeviceDialog label{display:grid;gap:5px;font-size:14px;min-width:0;margin:5px 0}
#manualDeviceDialog :is(input,select,textarea){box-sizing:border-box;width:100%;max-width:100%;min-width:0}
#manualDeviceDialog textarea{background:var(--bg);color:var(--text);padding:9px;border:1px solid var(--line);border-radius:6px}
#manualDeviceDialog footer{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
#manualDeviceDialog #manualSubnets label{grid-template-columns:1fr minmax(128px,38%);align-items:center;overflow-wrap:anywhere}
#manualSubnets{max-height:210px;overflow:auto}
#manualDeviceDialog [hidden]{display:none!important}
.manual-device{cursor:pointer}
.manual-device:focus rect,.manual-device:hover rect{stroke-width:4}
.manual-device text{font:600 13px system-ui;fill:var(--text)}
</style>
<dialog id="manualDeviceDialog" aria-labelledby="manualTitle">
 <form id="manualDeviceForm">
  <h2 id="manualTitle">Manual device</h2>
  <p class="meta">This card and its links belong to the Map layout. Save the layout to keep them. Anyone with access to the layout can read these notes.</p>
  <div class="device-fields">
   <label>Network Scope<select name="scope" required></select></label>
   <label>Device name<input name="device" required maxlength="80" placeholder="Branch router"></label>
   <label>Device type<input name="kind" maxlength="48" placeholder="Router, firewall, switch…"></label>
   <label>Device confidence<select name="confidence"><option>Theorized</option><option>Confirmed</option></select></label>
   <label>Address or hostname, if known<input name="address" maxlength="128"></label>
   <label>Vendor and model<input name="model" maxlength="100"></label>
   <label>Analyst or callsign<input name="analyst" required maxlength="80"></label>
   <label>Source description<input name="source" required maxlength="180" placeholder="Partner diagram or briefing"></label>
  </div>
  <label>Notes<textarea name="notes" rows="2" maxlength="1200"></textarea></label>
  <h3>Subnet connections</h3>
  <p class="meta">Set each link separately. Dashed links are theorized. Solid links are analyst-confirmed.</p>
  <div id="manualSubnets"></div><p class="meta" id="manualRecorded"></p>
  <p id="manualError" role="status"></p>
  <footer><button type="submit" id="manualApply">Apply to layout</button>
   <button type="button" id="manualCancel" class="secondary">Close</button>
   <button type="button" id="manualRemove" class="secondary">Remove from layout</button></footer>
 </form>
</dialog>
<script>
const manualDevices=new Map();
const manualCards=(()=>{
 const get=id=>document.getElementById(id),form=get('manualDeviceForm'),dialog=get('manualDeviceDialog');
 const fields=form.elements,scope=fields.namedItem('scope'),subnets=get('manualSubnets');
 let selected=null,generation=0;
 function targets(scopeId){
  return (topology?.nodes||[]).filter(n=>n.kind==='subnet'&&n.scope_id===scopeId&&n.network);
 }
 function links(){
  const existing=manualDevices.get(selected)?.links||[];
  const available=new Map(targets(scope.value).map(n=>[n.id,n.network]));
  const rows=new Map(available);
  for(const link of existing)if(!rows.has(link.id))rows.set(link.id,link.network);
  subnets.replaceChildren();
  for(const [id,network] of rows){
   const label=document.createElement('label'),select=document.createElement('select');
   label.textContent=network+(available.has(id)?'':' · unavailable');
   select.dataset.id=id;select.dataset.network=network;
   for(const option of ['Unlinked','Theorized','Confirmed'])select.add(new Option(option,option));
   select.value=existing.find(l=>l.id===id)?.confidence||'Unlinked';
   select.disabled=!editMode;label.append(select);subnets.append(label);
  }
  if(!rows.size)subnets.textContent='No mapped subnets in this scope. You can add links later.';
 }
 scope.onchange=links;
 async function open(id=null){
  if(dialog.open||layoutSaveBlocks('opening a manual card'))return;
  const card=manualDevices.get(id),request=++generation;
  if(!card&&!editMode)return;
  form.reset();selected=id;scope.replaceChildren();subnets.replaceChildren();
  get('manualTitle').textContent=card?'Manual device · '+card.device:'Add manual device';
  get('manualError').textContent='';
  get('manualRecorded').textContent=card?'Last recorded '+card.recorded+' · '+card.analyst:'';
  for(const input of form.querySelectorAll('.device-fields input,textarea,[name=confidence]')){
   input.disabled=!editMode;
   if(card)input.value=card[input.name]||'';
  }
  if(!card)fields.namedItem('analyst').value=serverWorkspaceAnalyst?.username||'';
  scope.disabled=Boolean(card);get('manualApply').hidden=!editMode;get('manualRemove').hidden=!card||!editMode;
  dialog.showModal();
  if(card)scope.add(new Option(mapDisplayScopes.get(card.scope)||'Unresolved',card.scope));
  else{
   scope.add(new Option('Choose a scope',''));
   const choices=new Map();
   get('manualError').textContent='Loading Network Scopes…';
   try{
    const response=await fetch('/api/nmap-assignment-scopes');
    if(!response.ok)throw new Error();
    for(const s of await response.json())choices.set(s.scope_id,s.label);
   }catch{
    if(dialog.open&&request===generation)get('manualError').textContent='Could not load Network Scopes. Reopen the card to retry.';
    return
   }
   if(!dialog.open||request!==generation)return;
   get('manualError').textContent=choices.size?'':'No active Network Scopes. Create one before adding a card.';
   for(const [key,name] of choices)scope.add(new Option(name,key));
   const filter=get('mapScopeFilter').value;
   if(choices.has(filter)){scope.value=filter;scope.disabled=true}
   else if(choices.size===1)scope.selectedIndex=1;
  }
  links();
 }
 function apply(label,before){
  dialog.close();refreshMapScopes();renderMap();commitHistorySnapshot(before,label);
 }
 function place(card){
  const occupied=[...manualDevices.values(),...currentPositions.values()];
  const clear=(x,y)=>!occupied.some(p=>x<p.x+(p.w||236)+8&&x+244>p.x&&y<p.y+(p.h||88)+8&&y+96>p.y);
  if(clear(card.x,card.y))return true;
  for(let y=mapTopInset+12;y<=mapSize.height-96;y+=104){
   for(let x=12;x<=mapSize.width-244;x+=252){
    if(clear(x,y)){card.x=x;card.y=y;return true}
   }
  }
  return false
 }
 form.onsubmit=event=>{
  event.preventDefault();
  if(!editMode||!scope.value||layoutSaveBlocks('editing a manual card'))return;
  const old=manualDevices.get(selected),before=capturePresentation(),canvas=get('mapCanvas');
  const card={scope:scope.value,scopeLabel:old?.scopeLabel||scope.selectedOptions[0].textContent,
   recorded:new Date().toISOString(),links:[],x:old?.x??Math.max(10,Math.min(mapSize.width-246,(canvas.scrollLeft-(canvas.mapInsetX||0)+40)/zoomLevel)),
   y:old?.y??Math.max(mapTopInset,Math.min(mapSize.height-104,(canvas.scrollTop-(canvas.mapInsetY||0)+100)/zoomLevel))};
  for(const input of form.querySelectorAll('.device-fields input,textarea,[name=confidence]'))card[input.name]=input.value.trim();
  if(!card.device||!card.analyst||!card.source){get('manualError').textContent='Enter the name, analyst and source.';return}
  if(!old&&!place(card)){get('manualError').textContent='No free space for this card. Expand the Map area or move existing cards.';return}
  for(const input of subnets.querySelectorAll('select'))if(input.value!=='Unlinked')
   card.links.push({id:input.dataset.id,network:input.dataset.network,confidence:input.value});
  manualDevices.set(selected||'manual-'+crypto.getRandomValues(new Uint32Array(4)).join('-'),card);
  apply('manual device',before);
 };
 get('manualCancel').onclick=()=>dialog.close();
 get('manualRemove').onclick=()=>{
  if(!editMode||!selected||!confirm('Remove this manual card and its links from the layout?'))return;
  const before=capturePresentation();manualDevices.delete(selected);apply('remove manual device',before);
 };
 const renderedLinks=new Map();
 function updateLinks(id,x,y){
  for(const {line,caption,source,ends,style} of renderedLinks.get(id)||[]){
   ends[source?0:1]=[x,y];
   line.setAttribute('d',samplePath(ends[0],ends[1],style));
   caption.setAttribute('x',(ends[0][0]+ends[1][0])/2);
   caption.setAttribute('y',(ends[0][1]+ends[1][1])/2);
  }
 }
 function render(svg,detour){
  renderedLinks.clear();
  const filter=get('mapScopeFilter').value;
  for(const [id,card] of manualDevices){
   if(!card?.scope||!Array.isArray(card.links)||(filter&&card.scope!==filter))continue;
   const x=Math.max(8,Math.min(mapSize.width-244,Number(card.x)||0)),y=Math.max(mapTopInset,Math.min(mapSize.height-96,Number(card.y)||0));
   const valid=targets(card.scope);
   for(const link of card.links){
    const target=currentPositions.get(link.id);
    if(!target||!valid.some(n=>n.id===link.id&&n.network===link.network))continue;
    const confirmed=link.confidence==='Confirmed';
    const style=effectiveConnectionStyle({relation:'manual_subnet'},null);
    const ends=[[x+118,y+44],[target.x+target.w/2,target.y+target.h/2]];
    const line=svgEl('path',{'data-edge-style':style,fill:'none',stroke:'#f4c95d','stroke-width':2,
     'stroke-dasharray':confirmed?'none':'7 5','data-manual-link':link.confidence,'pointer-events':'none'});
    const caption=svgEl('text',{'data-manual-caption':link.id,fill:'#f4c95d','text-anchor':'middle',
     'font-size':12,'paint-order':'stroke',stroke:'#08141d','stroke-width':4,'pointer-events':'none'});
    for(const key of [id,link.id]){
     if(!renderedLinks.has(key))renderedLinks.set(key,[]);
     renderedLinks.get(key).push({line,caption,source:key===id,ends,style,cardId:id});
    }
    caption.textContent='Manual · '+link.confidence;svg.prepend(line);svg.append(caption);
   }
   const g=svgEl('g',{class:'manual-device',tabindex:0,role:'button',transform:'translate('+x+' '+y+')',
    'aria-label':'Manual device '+card.device+' · '+card.confidence});
   g.append(svgEl('rect',{width:236,height:88,rx:9,fill:'#172530',stroke:'#f4c95d','stroke-width':2,
    'stroke-dasharray':card.confidence==='Confirmed'?'none':'7 5'}));
   [card.device,'Manual · '+card.confidence,card.kind||card.address||'Device',mapDisplayScopes.get(card.scope)||'Unresolved'].forEach((value,i)=>{
    const text=svgEl('text',{x:12,y:20+i*19});text.textContent=short(String(value),29);g.append(text);
   });
   g.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();e.stopPropagation();open(id)}};
   let origin,before,next;
   g.onpointerdown=e=>{
    if(e.button!==0)return;e.stopPropagation();origin=pointerPosition(svg,e);before=capturePresentation();next=null;g.setPointerCapture(e.pointerId);
   };
   g.onpointermove=e=>{
    if(!editMode||!origin)return;
    const p=pointerPosition(svg,e),dx=p.x-origin.x,dy=p.y-origin.y;
    if(Math.hypot(dx,dy)<4&&!next)return;
    next={...card,x:Math.min(mapSize.width-244,Math.max(8,x+dx)),y:Math.min(mapSize.height-96,Math.max(mapTopInset,y+dy))};
    g.setAttribute('transform','translate('+next.x+' '+next.y+')');
    updateLinks(id,next.x+118,next.y+44);
   };
   g.onpointercancel=()=>{origin=null;renderMap()};
   g.onpointerup=e=>{
    if(!origin)return;e.stopPropagation();origin=null;
    if(!next){open(id);return}
    manualDevices.set(id,next);renderMap();commitHistorySnapshot(before,'move manual device');
   };
   g.onclick=e=>e.stopPropagation();svg.append(g);
  }
  for(const key of renderedLinks.keys()){
   const target=currentPositions.get(key);
   if(!target)continue;
   updateLinks(key,target.x+target.w/2,target.y+target.h/2);
   for(const {line,caption,cardId} of renderedLinks.get(key)){
    const route=detour?.(line.getAttribute('d'),cardId,key);
    if(!route)continue;
    line.setAttribute('d',route.path);
    caption.setAttribute('x',route.mid[0]);caption.setAttribute('y',route.mid[1]);
   }
  }
 }
 return {open,render,updateLinks};
})();
</script>
'''

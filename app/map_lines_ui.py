"""Presentation-only grouping of already visible Map connections."""

LINE_DIALOG = r'''
<style>
#mapLineGroup{width:min(480px,92vw);box-sizing:border-box;max-height:82vh;overflow:auto;
  background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:12px;padding:18px}
#mapLineGroup::backdrop{background:#050b13b3}
#mapLineGroup header,#mapLineGroup footer{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}
#mapLineGroup h2{font-size:18px;margin:0}
#mapLineGroup p{font-size:13px;line-height:1.45;color:var(--muted)}
#lineMembers{display:grid;gap:6px;max-height:36vh;overflow:auto;margin:12px 0}
#lineMembers button{white-space:normal;overflow-wrap:anywhere;text-align:left}
#lineMembers small{display:block;font-weight:400;color:var(--muted);margin-top:4px}
#map .line-count{cursor:pointer}
#map .line-count rect{fill:var(--panel);stroke:var(--accent);stroke-width:2}
#map .line-count text{font-size:14px;font-weight:700;fill:var(--text);pointer-events:none}
#map .line-count.split rect{stroke-dasharray:4 3}
#map .line-count:is(:focus-visible,:hover) rect{stroke-width:4}
#map .line-stem{pointer-events:stroke;cursor:pointer}
#map[data-line-width=thin] .edge{stroke-width:1.2}
#map[data-line-width=bold] .edge{stroke-width:4}
#map[data-line-color=accent] .edge{stroke:var(--accent)}
#map[data-line-color=device] .edge{stroke:var(--device)}
#map[data-line-color=interface] .edge{stroke:var(--interface)}
#map[data-line-opacity=soft] .edge{opacity:.5}
#map[data-line-opacity=solid] .edge{opacity:1}
#map .edge:is(.inspected,.interface-preview,.selected,.line-highlight){stroke:var(--accent);stroke-width:4.5;opacity:1}
#map .line-dim{opacity:.2!important}
#map .line-label-hidden{display:none!important}
</style>
<dialog id="mapLineGroup" aria-labelledby="lineGroupTitle">
 <header><h2 id="lineGroupTitle">Shared lines</h2><button class="secondary" type="button" id="lineClose">Close</button></header>
 <p id="lineGroupSummary"></p>
 <div id="lineMembers"></div>
 <p>Choose a connection to see its evidence. The count represents separate connections. It does not indicate a physical junction or hop.</p>
 <footer><button type="button" id="lineSplit">Separate these lines</button><span class="meta">Temporary view</span></footer>
</dialog>
'''

LINE_SCRIPT = r'''
const splitLineGroups=new Set();
let lineGroups=[],sharedEnds=new Map();
function placeLineCount(group,items,incident,obstacles){
  const {box,ux,uy}=group;
  const own=new Set(items.map(i=>i.id));
  const others=incident.filter(i=>!own.has(i.id));
  const half=Math.max(21,9+String(items.length).length*6);
  const span=(ux?box.h:box.w)/2-10;
  const offsets=[0];
  for(let offset=32;offset<=span;offset+=32)offsets.push(-offset,offset);
  if(span>0)offsets.push(-span,span);
  for(const offset of offsets){
    const anchor={x:box.x+(1+ux)*box.w/2+offset*Math.abs(uy),
                  y:box.y+(1+uy)*box.h/2+offset*Math.abs(ux)};
    const joint={x:anchor.x+ux*48,y:anchor.y+uy*48};
    const left=Math.min(anchor.x,joint.x)-half-5,right=Math.max(anchor.x,joint.x)+half+5;
    const top=Math.min(anchor.y,joint.y)-23,bottom=Math.max(anchor.y,joint.y)+23;
    if(obstacles.some(b=>b!==box&&b.x<right&&b.x+b.w>left&&b.y<bottom&&b.y+b.h>top))continue;
    // Keep the count away from independent lines leaving the same side,
    // including manually placed bends and links of a different confidence.
    if(others.some(({point})=>Math.abs(point.x-anchor.x)<half+5&&Math.abs(point.y-anchor.y)<23))continue;
    return {anchor,joint,half};
  }
  return null;
}
function configureLineDrawing(svg,edges,positions){
  for(const key of ['width','color','opacity']){
    svg.setAttribute('data-line-'+key,reachFocus?defaultLines[key]:lineDisplay[key]);
  }
  if((typeof vlanFocus!=='undefined'&&vlanFocus.board.on.checked)||lineDisplay.paths!=='combine'||reachFocus||overlayMode==='speed'||$('search').value.trim())return;
  const buckets=new Map(),incident=new Map();
  // Resolve both ends independently. A connection can join at most one group.
  for(const edge of edges){
    const id=edgeRouteKey(edge);
    if(!positions.has(edge.source)||!positions.has(edge.target))continue;
    for(const [hub,peer] of [[edge.source,edge.target],[edge.target,edge.source]]){
      if(!incident.has(hub))incident.set(hub,[]);
      incident.get(hub).push({id,point:edgeAnchor(positions.get(hub),positions.get(peer))});
    }
    if(!Object.hasOwn(mapRelations,edge.relation)||['other','trace_hop','trace_destination',
      'observed_translation','manual_subnet'].includes(edge.relation)||edgeRoutes.has(id))continue;
    const a=viewNodes.get(edge.source),b=viewNodes.get(edge.target);
    const scope=mapNodeScope(a);
    if(!scope||scope!==mapNodeScope(b)||(edge.scope_id&&edge.scope_id!==scope)||
       (edge.connection_observations||[]).some(o=>o.trace_id||
         [o.scope_id,o.source?.scope_id].some(s=>s&&s!==scope)))continue;
    const style=effectiveConnectionStyle(edge);
    for(const side of ['source','target']){
      const hub=edge[side],peer=side==='source'?edge.target:edge.source;
      const box=positions.get(hub),other=positions.get(peer);
      if(box.circular||hub===peer)continue;
      const dx=other.x+other.w/2-box.x-box.w/2,dy=other.y+other.h/2-box.y-box.h/2;
      const gapX=Math.abs(dx)-(box.w+other.w)/2,gapY=Math.abs(dy)-(box.h+other.h)/2;
      if(Math.max(gapX,gapY)<82)continue;
      const horizontal=gapX>gapY;
      const ux=horizontal?Math.sign(dx):0,uy=horizontal?0:Math.sign(dy);
      const key=JSON.stringify([scope,hub,side,ux,uy,style,edge.relation,edge.confidence||'unknown']);
      if(!buckets.has(key))buckets.set(key,{key,scope,hub,side,ux,uy,box,items:[]});
      buckets.get(key).items.push({id,edge});
    }
  }
  const obstacles=[...positions.values(),...visibleManualCards()];
  for(const item of annotations.values()){
    const r=annotationBounds(item);
    obstacles.push({x:r.left,y:r.top,w:r.right-r.left,h:r.bottom-r.top});
  }
  const used=new Set();
  for(const group of [...buckets.values()].sort((a,b)=>b.items.length-a.items.length||a.key.localeCompare(b.key))){
    const items=group.items.filter(i=>!used.has(i.id));
    if(items.length<2)continue;
    const placement=placeLineCount(group,items,incident.get(group.hub),obstacles);
    if(!placement)continue;
    const {joint,half}=placement;
    Object.assign(group,placement,{items});
    group.key=JSON.stringify([group.key,items.map(i=>i.id).sort()]);
    if(editMode&&items.some(i=>i.id===selectedEdgeId))splitLineGroups.add(group.key);
    group.split=splitLineGroups.has(group.key);
    for(const item of items){
      used.add(item.id);
      if(!group.split)sharedEnds.set(item.id,group);
    }
    obstacles.push({x:joint.x-half,y:joint.y-18,w:half*2,h:36});
    lineGroups.push(group);
  }
}
function lineAnchors(item,a,b){
  const group=sharedEnds.get(item.edgeId);
  if(!group)return [edgeAnchor(a,b),edgeAnchor(b,a)];
  const point={...group.joint,w:0,h:0};
  return group.side==='source'?[group.joint,edgeAnchor(b,point)]:[edgeAnchor(a,point),group.joint];
}
function inspectLineGroup(group){
  const dialog=$('mapLineGroup'),list=$('lineMembers');
  const hub=viewNodes.get(group.hub);
  $('lineGroupTitle').textContent=group.items.length+' connections';
  $('lineGroupSummary').textContent=(hub.label||hub.id)+' · '+(mapDisplayScopes.get(group.scope)||'Unresolved');
  list.replaceChildren();
  for(const {id,edge} of group.items){
    const connection=visibleConnections.get(id);
    if(!connection)continue;
    const button=document.createElement('button'),note=document.createElement('small');
    button.type='button';button.className='secondary';
    button.textContent=(connection.source.label||edge.source)+' ↔ '+(connection.target.label||edge.target);
    note.textContent=(edge.label||mapRelations[edge.relation][0])+' · '+(edge.confidence||'Confidence unknown');
    button.append(note);
    button.onclick=()=>{
      dialog.close();
      if(!visibleConnections.has(id))return;
      selectEdge(id);
      openSelectedObjectDetails();
    };
    list.append(button);
  }
  $('lineClose').onclick=()=>dialog.close();
  $('lineSplit').textContent=group.split?'Rejoin these lines':'Separate these lines';
  $('lineSplit').onclick=()=>{
    dialog.close();
    if(group.items.some(i=>i.id===selectedEdgeId))clearMapSelection();
    if(group.split)splitLineGroups.delete(group.key);else splitLineGroups.add(group.key);
    renderMap();
    lineGroups.find(g=>g.key===group.key)?.badge.focus({preventScroll:true});
  };
  dialog.showModal();
}
function drawLineGroups(svg){
  for(const group of lineGroups){
    const {joint,anchor,items,half,split}=group;
    const label=items.length+' connections at '+(viewNodes.get(group.hub)?.label||group.hub);
    const badge=svgEl('g',{class:'line-count'+(split?' split':''),role:'button',tabindex:0,
      'aria-label':label+(split?' · separated':' · shared'),'aria-haspopup':'dialog',
      transform:'translate('+joint.x+' '+joint.y+')'});
    const title=svgEl('title'),count=svgEl('text',{x:0,y:5,'text-anchor':'middle'});
    title.textContent=label+' · Inspect or '+(split?'rejoin':'separate');
    count.textContent=items.length;
    badge.append(title,svgEl('rect',{x:-half,y:-15,width:half*2,height:30,rx:15}),count);
    const open=e=>{e.stopPropagation();inspectLineGroup(group)};
    badge.onpointerdown=e=>e.stopPropagation();
    badge.onclick=open;
    badge.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();open(e)}};
    if(!split){
      const ref=visibleConnections.get(items[0].id).path;
      const stem=svgEl('path',{class:'edge line-stem',d:'M '+anchor.x+' '+anchor.y+' L '+joint.x+' '+joint.y});
      for(const c of ['inferred','transit','topology'])stem.classList.toggle(c,ref.classList.contains(c));
      stem.onpointerdown=e=>e.stopPropagation();
      stem.onclick=open;group.stem=stem;
      svg.append(stem);
    }
    group.badge=badge;svg.append(badge);
  }
}
function focusMapLines(){
  if(reachFocus)return;
  if(!lineGroups.length&&!lineDisplay.dim&&lineDisplay.labels==='auto'&&lineDisplay.highlight==='selected')return;
  const selected=new Set(selectedNodeIds),related=new Set(selected),active=new Set();
  const any=Boolean(inspectedEdgeId||previewInterfaceId||selected.size);
  const dim=any&&lineDisplay.dim;
  for(const [id,{edge,path,labels}] of visibleConnections){
    const inspect=id===inspectedEdgeId||path.classList.contains('interface-preview');
    const neighbor=selected.has(edge.source)||selected.has(edge.target);
    if(inspect||neighbor){
      related.add(edge.source);related.add(edge.target);active.add(id);
    }
    path.classList.toggle('line-highlight',neighbor&&lineDisplay.highlight==='neighbors');
    path.classList.toggle('line-dim',dim&&!active.has(id));
    for(const label of labels){
      if(label.dataset.portSpeed)continue;
      label.classList.toggle('line-label-hidden',lineDisplay.labels==='off'||(lineDisplay.labels==='selected'&&!inspect));
      label.classList.toggle('line-dim',dim&&!active.has(id));
    }
  }
  for(const [id,node] of currentNodeElements)node.classList.toggle('line-dim',dim&&!related.has(id));
  for(const g of lineGroups){
    const relevant=g.items.some(i=>active.has(i.id));
    g.badge.classList.toggle('line-dim',dim&&!relevant);
    g.stem?.classList.toggle('line-dim',dim&&!relevant);
    g.stem?.classList.toggle('line-highlight',relevant&&(lineDisplay.highlight==='neighbors'||Boolean(inspectedEdgeId||previewInterfaceId)));
  }
}
'''

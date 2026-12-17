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
function verticalLine(a,b,start,end,route){
  return (layoutMode==='hierarchy'&&!route?.direction&&(a.y+a.h<b.y||b.y+b.h<a.y))||
    effectiveEdgeDirection(start,end,route)==='vertical';
}

// Plan the independent routes first. Switching a group between shared and
// separate must not move the other links or write bends into the saved layout.
function planLineSpacing(edges,positions){
  const plans=new Map(),sides=new Map(),tracks={x:new Map(),y:new Map()};
  const spacing=26;
  for(const edge of edges){
    const a=positions.get(edge.source),b=positions.get(edge.target);
    if(!a||!b||a===b)continue;
    const id=edgeRouteKey(edge),route=edgeRoutes.get(id);
    const fixed=!!route?.direction||route?.ratio!=null;
    const ends=[edgeAnchor(a,b),edgeAnchor(b,a)];
    const orthogonal=effectiveConnectionStyle(edge)==='orthogonal';
    const vertical=orthogonal&&verticalLine(a,b,...ends,route);
    plans.set(id,{ends,fixed,orthogonal,vertical,ratio:route?.ratio});
    for(const [i,box,peer] of [[0,a,b],[1,b,a]]){
      if(box.circular)continue;
      const p=ends[i];
      // Leave a facing edge, even for a child far to the side of its parent.
      let onTopOrBottom=Math.abs(p.y-box.y)<.01||Math.abs(p.y-box.y-box.h)<.01;
      if(orthogonal&&!fixed){
        if(vertical&&(box.y+box.h<peer.y||peer.y+peer.h<box.y)){
          p.y=box.y+(peer.y>box.y?box.h:0);
          onTopOrBottom=true;
        }else if(!vertical&&(box.x+box.w<peer.x||peer.x+peer.w<box.x)){
          p.x=box.x+(peer.x>box.x?box.w:0);
          onTopOrBottom=false;
        }
      }
      const axis=onTopOrBottom?'x':'y',normal=onTopOrBottom?'y':'x';
      const key=JSON.stringify([i?edge.target:edge.source,axis,p[normal]>box[normal]+1]);
      if(!sides.has(key))sides.set(key,{box,axis,ports:[]});
      sides.get(key).ports.push({p,id,fixed,peer:peer[axis]+peer[axis==='x'?'w':'h']/2});
    }
  }
  for(const {box,axis,ports} of sides.values()){
    const size=axis==='x'?box.w:box.h,inset=Math.min(10,size/4);
    const lo=box[axis]+inset,hi=box[axis]+size-inset;
    ports.sort((a,b)=>a.p[axis]-b.p[axis]||a.peer-b.peer||a.id.localeCompare(b.id));
    // Fixed bends partition this side into independently usable intervals.
    for(let i=0;i<ports.length;){
      if(ports[i].fixed){i++;continue}
      let end=i+1;
      while(end<ports.length&&!ports[end].fixed)end++;
      const left=i?ports[i-1].p[axis]:lo,right=end<ports.length?ports[end].p[axis]:hi;
      const intervals=end-i-1+Number(i>0)+Number(end<ports.length);
      const gap=Math.min(spacing,Math.max(0,right-left)/Math.max(1,intervals));
      let next=left+(i?gap:0);
      for(let j=i;j<end;j++){
        const last=right-gap*(end-j-1+Number(end<ports.length));
        const p=ports[j].p;
        p[axis]=Math.max(next,Math.min(last,p[axis]));
        next=p[axis]+gap;
      }
      i=end;
    }
  }
  // Each bucket contains parallel segments indexed by their perpendicular
  // coordinate. Include the legs of other routes when choosing a bend.
  function reserve(axis,c,a,b){
    if(Math.abs(a-b)<.01)return;
    const bin=Math.floor(c/spacing),table=tracks[axis];
    if(!table.has(bin))table.set(bin,[]);
    const segment={c,lo:Math.min(a,b),hi:Math.max(a,b)};
    table.get(bin).push(segment);
    return segment;
  }
  function clearanceAt(axis,c,lo,hi,ignore){
    const bin=Math.floor(c/spacing);
    let gap=spacing;
    for(let j=bin-1;j<=bin+1;j++)for(const other of tracks[axis].get(j)||[]){
      if(other!==ignore&&other.lo<hi+5&&other.hi>lo-5)gap=Math.min(gap,Math.abs(other.c-c));
    }
    return gap;
  }
  const bends=[];
  for(const [id,plan] of plans){
    const {ends:[a,b],vertical,fixed,orthogonal}=plan;
    const axis=vertical?'y':'x',along=vertical?'x':'y';
    if(Math.abs(a.x-b.x)<.01)reserve('x',a.x,a.y,b.y);
    else if(Math.abs(a.y-b.y)<.01)reserve('y',a.y,a.x,b.x);
    else if(orthogonal){
      const mid=a[axis]+(b[axis]-a[axis])*(plan.ratio??.5);
      const legs=plan.ends.map(p=>reserve(along,p[along],p[axis],mid));
      if(fixed)reserve(axis,mid,a[along],b[along]);
      else bends.push({plan,id,axis,mid,legs,lo:Math.min(a[along],b[along]),hi:Math.max(a[along],b[along]),
        room:Math.abs(a[axis]-b[axis])/2});
    }
  }
  // Give shorter branches first choice. Try nearby tracks without running
  // along or through another device.
  bends.sort((a,b)=>a.room-b.room||(a.hi-a.lo)-(b.hi-b.lo)||a.id.localeCompare(b.id));
  for(const {plan,axis,mid,legs,lo,hi,room} of bends){
    const along=axis==='x'?'y':'x',size=axis==='x'?'w':'h',length=axis==='x'?'h':'w';
    const blocked=[],limit=Math.max(0,Math.min(room-18,spacing*6));
    for(const box of positions.values()){
      if(box[along]<hi+10&&box[along]+box[length]>lo-10&&
         box[axis]<mid+limit+12&&box[axis]+box[size]>mid-limit-12)
        blocked.push(box);
    }
    let best=mid,clearance=-1;
    for(let i=0;i<=12&&clearance<spacing;i++){
      const offset=Math.min(limit,Math.ceil(i/2)*spacing);
      const c=mid+(i%2?-offset:offset);
      let gap=clearanceAt(axis,c,lo,hi);
      // The longer leg must not extend through a box when the bend moves.
      const extended=plan.ends.find(p=>(p[axis]-mid)*(c-mid)<0);
      if(extended)gap=Math.min(gap,clearanceAt(along,extended[along],Math.min(mid,c),Math.max(mid,c),
        legs[plan.ends.indexOf(extended)]));
      if(blocked.some(box=>box[axis]-12<c&&box[axis]+box[size]+12>c||
        extended&&box[along]-10<extended[along]&&box[along]+box[length]+10>extended[along]&&
        box[axis]<Math.max(mid,c)&&box[axis]+box[size]>Math.min(mid,c)))gap=-1;
      if(gap>clearance){best=c;clearance=gap}
      if(offset===limit&&i%2===0)break;
    }
    plan.bend=best;
    legs.forEach((leg,i)=>{
      if(!leg)return;
      const start=plan.ends[i][axis];
      leg.lo=Math.min(start,best);leg.hi=Math.max(start,best);
    });
    reserve(axis,best,lo,hi);
  }
  return plans;
}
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
function configureLineDrawing(svg,edges,positions,plans){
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
      const point=plans.get(id)?.ends[hub===edge.source?0:1]||edgeAnchor(positions.get(hub),positions.get(peer));
      incident.get(hub).push({id,point});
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
  if(!group)return item.plan?.ends||[edgeAnchor(a,b),edgeAnchor(b,a)];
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

"""Expand grouped hosts after layout, without changing board coordinates."""

EXPANSION_SCRIPT = r'''
const groupScrollRows=new Map();
function boardAnchor(box){
  return box.expansionAnchor||{x:box.x,y:box.y};
}
function groupedNodeDimensions(node,sections,limit=1162){
  const saved=groupedSizes.get(node.id)||{};
  const wide=node.grouped_hosts.length>8||sections.length>2;
  const w=Math.max(304,Math.min(limit,Number(saved.w)||(wide?590:304)));
  const columns=Math.max(1,Math.min(4,Math.floor((w-18)/286)));
  const rows=[];
  for(const section of sections){
    // A short window must never contain a heading with no selectable hosts.
    if(section.showHeading)rows.push({heading:section.label+' · '+section.total});
    const count=Math.ceil(section.total/columns);
    const start=rows.length;
    for(let i=0;i<count;i++)rows.push({hosts:[]});
    section.hosts.forEach((host,i)=>rows[start+i%count].hosts.push(host));
  }
  const h=Math.min(1200,Math.max(104+22*rows.length,Number(saved.h)||0));
  return {w,h,columns,rows};
}
function nearbyExpansion(anchor,size,blockers,joined){
  const gap=10,radius=152;
  // With a joined gateway the shared centerline and the bottom edge are fixed.
  const y0=joined?anchor.y+anchor.h-size.h:anchor.y;
  const x0=joined?anchor.x+(anchor.w-size.w)/2:anchor.x;
  const candidates=new Set([y0]);
  if(!joined)for(const b of blockers){
    candidates.add(b.y-size.h-gap);
    candidates.add(b.y+b.h+gap);
  }
  let best=null,distance=radius;
  for(const y of candidates){
    if(y<mapTopInset||Math.abs(y-anchor.y)>distance)continue;
    // The nearest free x on a row is either the anchor or an interval boundary.
    const row=blockers.filter(b=>y<b.y+b.h+gap&&y+size.h+gap>b.y).sort((a,b)=>a.x-b.x);
    let left=x0,right=x0;
    const hits=(x,b)=>x<b.x+b.w+gap&&x+size.w+gap>b.x;
    for(const b of row)if(hits(right,b))right=b.x+b.w+gap;
    for(let i=row.length-1;i>=0;i--)if(hits(left,row[i]))left=row[i].x-size.w-gap;
    for(const x of [right,left]){
      if(x<10||(joined&&x!==x0))continue;
      const d=Math.hypot(x-anchor.x,y-anchor.y);
      if(d<=distance){best={x,y};distance=d}
    }
    if(distance===0)break;
  }
  return best;
}
function expandSubnetBoxes(positions,cards,width,height){
  if(!endpointModes.size)return {width,height};
  const obstacles=[...cards];
  for(const item of annotations.values()){
    const {left,right,top,bottom}=annotationBounds(item);
    obstacles.push({x:left,y:top,w:right-left,h:bottom-top});
  }
  // Resolve in expansion order. Each open group reserves its displayed space
  // before the next group can grow. All other cards keep their original size.
  for(const [id,mode] of endpointModes){
    const box=positions.get(id),node=viewNodes.get(id);
    if(mode!=='grouped'||!box||!node?.grouped_hosts?.length)continue;
    const sections=groupedEndpointSections(node),joined=gatewayCompanions.get(id);
    const desired=groupedNodeDimensions(node,sections);
    const blockers=[...obstacles];
    for(const [other,b] of positions){
      if(other!==id&&other!==joined)blockers.push(b);
    }
    let size=desired,offset=null;
    if(subnetExpansion==='nudge'&&!positionLocked(id)){
      const nearby=blockers.filter(b=>b.x<box.x+size.w+164&&b.x+b.w>box.x-164&&
        b.y<box.y+size.h+164&&b.y+b.h>box.y-164);
      offset=nearbyExpansion(box,size,nearby,joined);
    }
    if(offset){
      box.expansionAnchor={x:box.x,y:box.y};
      Object.assign(box,offset);
    }else{
      // Try a narrower list when a second column would hit another card.
      let best=-1;
      for(const candidate of [desired,...(desired.w>304?[groupedNodeDimensions(node,sections,304)]:[])]){
        let h=joined?box.h:candidate.h;
        for(const b of blockers){
          if(box.x>=b.x+b.w||box.x+candidate.w<=b.x||box.y>=b.y+b.h)continue;
          h=Math.min(h,b.y-box.y-10);
        }
        if(h<box.h||(joined&&candidate.w>box.w))continue;
        const score=Math.min(candidate.rows.length,Math.floor((h-82)/22))*candidate.columns;
        if(score>best){best=score;size={...candidate,h}}
      }
      if(best<0)size={...desired,h:box.h};
    }
    const capacity=Math.floor((size.h-82)/22);
    if(capacity<1){
      size={...size,w:box.w,h:box.h,columns:1,rows:sections.flatMap(s=>s.hosts.map(host=>({hosts:[host]})))};
    }else if(capacity===1){
      size.rows=size.rows.filter(r=>r.hosts);
    }
    box.w=size.w;box.h=size.h;
    box.groupedLayout={...size,capacity:Math.max(1,capacity),compact:capacity<1};
    width=Math.max(width,Math.ceil(box.x+box.w+24));
    height=Math.max(height,Math.ceil(box.y+box.h+32));
  }
  return {width,height};
}
function drawGroupedHosts(group,node,pos,subtitle,lens){
  const {columns,capacity,compact}=pos.groupedLayout;
  let rows=pos.groupedLayout.rows;
  const filtered=lens?.selected&&!lens.dim;
  if(filtered){
    const hosts=rows.flatMap(r=>r.hosts||[]).filter(h=>lens.visible(h.id));
    rows=[];
    for(let i=0;i<hosts.length;i+=columns)rows.push({hosts:hosts.slice(i,i+columns)});
    subtitle.textContent=hosts.length+' matching endpoints';
  }
  const last=Math.max(0,rows.length-capacity),controls=last>0;
  const columnWidth=(pos.w-18-(compact&&controls?56:0))/columns;
  const body=svgEl('g',{class:'group-host-list'});
  group.append(body);
  // At summary zoom the host rows and their paging controls are hidden.
  const hint=svgEl('text',{x:12,y:42,class:'node-subtitle group-host-hint'});
  hint.textContent='Zoom to 70% for hosts';
  group.append(hint);
  subtitle.classList.add('group-host-summary');
  let first=filtered?0:Math.min(last,groupScrollRows.get(node.id)||0);
  if(shortcutRow){
    const index=rows.findIndex(line=>line.hosts?.some(host=>host.id===shortcutRow));
    if(index>=0){
      first=Math.max(0,Math.min(last,index-Math.floor(capacity/2)));
      if(!filtered)groupScrollRows.set(node.id,first);
    }
  }
  if(compact)subtitle.remove();
  function draw(){
    body.replaceChildren();
    if(controls&&!compact)subtitle.textContent='Rows '+(first+1)+'–'+(first+capacity)+' of '+rows.length+' · Scroll for more';
    for(let i=first;i<Math.min(first+capacity,rows.length);i++){
      const line=rows[i],y=compact?43:96+(i-first)*22;
      if(line.heading){
        const title=svgEl('text',{x:pos.w/2,y,class:'group-section-title','text-anchor':'middle'});
        title.textContent=short(line.heading,Math.floor(pos.w/8));
        body.append(title);
      }else line.hosts.forEach((host,col)=>appendGroupedHost(body,node,host,14+col*columnWidth,y,columnWidth));
    }
    if(lens?.active)for(const el of body.querySelectorAll('[data-group-host]')){
      const id=el.dataset.groupHost,tint=lens.tint(id);
      if(!lens.visible(id))el.style.setProperty('opacity','.13','important');
      if(tint)el.querySelector('rect')?.style.setProperty('stroke',tint,'important');
    }
  }
  draw();
  if(!controls)return;
  const buttons=[];
  function scroll(next){
    first=Math.max(0,Math.min(last,next));
    if(!filtered)groupScrollRows.set(node.id,first);
    draw();
    buttons.forEach((b,i)=>b.setAttribute('aria-disabled',String(i?first===last:first===0)));
  }
  for(const [index,label] of ['Previous','Next'].entries()){
    const x=pos.w-62+index*27;
    const button=svgEl('g',{class:'endpoint-node-control',tabindex:'0',role:'button',
      'aria-label':label+' hosts for '+node.label,'aria-disabled':String(index?first===last:first===0)});
    const text=svgEl('text',{x:x+12,y:43,class:'endpoint-control-text','text-anchor':'middle'});
    text.textContent=index?'▼':'▲';
    button.append(svgEl('rect',{x,y:27,width:24,height:22,class:'endpoint-control-bg'}),text);
    button.onpointerdown=e=>e.stopPropagation();
    button.onclick=e=>{e.stopPropagation();scroll(first+(index?capacity:-capacity))};
    button.onkeydown=e=>{
      if(e.key==='Enter'||e.key===' '){e.preventDefault();button.onclick(e)}
    };
    group.append(button);buttons.push(button);
  }
  group.addEventListener('wheel',e=>{
    if(!e.deltaY||e.ctrlKey||zoomLevel<.7)return;
    e.preventDefault();e.stopPropagation();
    scroll(first+Math.sign(e.deltaY)*Math.min(3,capacity));
  },{passive:false});
  group.addEventListener('keydown',e=>{
    const next={Home:0,End:last,ArrowDown:first+1,ArrowUp:first-1,PageDown:first+capacity,PageUp:first-capacity};
    if(!Object.hasOwn(next,e.key))return;
    e.preventDefault();e.stopPropagation();
    const inBody=body.contains(e.target);
    scroll(next[e.key]);
    if(inBody)body.querySelector('[data-group-host]')?.focus({preventScroll:true});
  });
}
'''

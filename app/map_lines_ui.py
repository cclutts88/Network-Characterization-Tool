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
// Group only the drawing. Preserve the original directional records and their
// own sources. Never infer a physical cable from a next hop or an ARP entry.
function consolidateMapLinks(edges,nodes,standard=false){
  const devices=new Map(nodes.filter(n=>['device','gateway','subnet'].includes(n.kind)&&!n.manual).map(n=>[n.id,n]));
  const {ports,devicePorts}=mapEvidenceIndex(),pairs=new Map(),result=new Map();
  const supported=new Set(['transit_segment','arp_neighbor','next_hop','topology_neighbor','subnet_membership','directly_connected']);
  for(const e of edges){
    if(!supported.has(e.relation)||e.source===e.target)continue;
    const scope=mapNodeScope(devices.get(e.source));
    if(!scope||scope!==mapNodeScope(devices.get(e.target)))continue;
    const reports=e.connection_observations||[];
    if(e.scope_id&&e.scope_id!==scope||reports.some(o=>o.trace_id||
      [o.scope_id,o.source?.scope_id].some(s=>s&&s!==scope)))continue;
    const key=edgePairKey(e);
    if(!pairs.has(key))pairs.set(key,[]);
    pairs.get(key).push(e);
  }
  for(const pair of pairs.values()){
    if(pair.length<2)continue;
    // A subnet membership follows the device IP. Fold it into a configured
    // attachment only when exactly one interface accounts for that same IP.
    const member=pair.find(e=>e.relation==='subnet_membership');
    if(member){
      const ip=devices.get(member.source).ip,net=devices.get(member.target).network;
      const direct=pair.filter(e=>e.relation==='directly_connected'&&e.source===member.source&&
        e.confidence==='confirmed'&&e.source_interface_id&&ip&&net&&
        interfaceAddressIdentity(e.source_interface_address)===ip&&ports.get(e.source_interface_id)?.device_id===e.source&&
        mapNodeScope(ports.get(e.source_interface_id))===mapNodeScope(devices.get(e.source))&&
        member.vlan_id==null&&e.vlan_id==null&&!(e.connection_observations||[]).some(o=>o.vlan_id!=null||
          o.source_interface&&o.source_interface!==ports.get(e.source_interface_id).interface));
      if(direct.length===1&&!(standard&&edgeRoutes.has(edgeRouteKey(member)))){
        result.set(member,null);
        result.set(direct[0],{...direct[0],linkEvidence:[direct[0],member]});
      }
      continue;
    }
    const transit=pair.filter(e=>e.relation==='transit_segment');
    const buckets=new Map();
    for(const e of pair){
      if(!['transit_segment','arp_neighbor','next_hop'].includes(e.relation))continue;
      const reports=e.connection_observations||[];
      // One graph edge can contain routes via different addresses of
      // the same router. The first route label cannot identify them all.
      const peers=new Set(reports.map(o=>interfaceAddressIdentity(o.peer_address)));
      if(e.relation!=='transit_segment'&&(peers.size!==1||peers.has('')))continue;
      const peer=[...peers][0];
      const vlans=new Set([e.vlan_id,...reports.map(o=>o.vlan_id)].filter(v=>v!=null).map(String));
      if(vlans.size>1)continue;
      const vlan=[...vlans][0]||'';
      let valid=true;
      for(const side of ['source','target']){
        const id=e[side+'_interface_id'],port=ports.get(id);
        const names=[e[side+'_interface_name'],...reports.map(o=>o[side+'_interface'])].filter(Boolean);
        if(id&&(!port||port.device_id!==e[side]||mapNodeScope(port)!==mapNodeScope(devices.get(e[side])))||
           names.some(name=>name!==port?.interface))valid=false;
      }
      if(!valid)continue;
      let key;
      if(e.relation==='transit_segment'){
        if(!e.source_interface_id||!e.target_interface_id)continue;
        key=['transit',edgeRouteKey(e),vlan];
      }else{
        const matches=transit.filter(t=>{
          const [near,far]=e.source===t.source?['source','target']:['target','source'];
          for(const [side,port] of [['source',near],['target',far]]){
            const address=interfaceAddressIdentity(e[side+'_interface_address']);
            if(address&&address!==interfaceAddressIdentity(t[port+'_interface_address']))return false;
          }
          if(e.source_interface_id&&e.source_interface_id!==t[near+'_interface_id'])return false;
          if(e.target_interface_id&&e.target_interface_id!==t[far+'_interface_id'])return false;
          return (e.source_interface_id||e.relation==='next_hop')&&
            peer===interfaceAddressIdentity(t[far+'_interface_address']);
        });
        if(matches.length>1)continue;
        if(matches.length)key=['transit',edgeRouteKey(matches[0]),vlan];
        else if(e.source_interface_id)key=['port',peer,e.source,e.source_interface_id,e.target_interface_id||'',
          interfaceAddressIdentity(e.source_interface_address),interfaceAddressIdentity(e.target_interface_address),vlan];
        else continue;
      }
      const k=JSON.stringify(key);
      if(!buckets.has(k))buckets.set(k,[]);
      buckets.get(k).push(e);
    }
    for(const records of buckets.values()){
      if(records.length<2)continue;
      const main=records.find(e=>e.relation==='transit_segment')||records.find(e=>e.relation==='arp_neighbor');
      if(!main||standard&&records.some(e=>e!==main&&edgeRoutes.has(edgeRouteKey(e))))continue;
      if(main.relation!=='transit_segment'&&records.some(e=>e.source!==main.source||e.source_interface_id!==main.source_interface_id))continue;
      for(const e of records)result.set(e,e===main?{...main,linkEvidence:records}:null);
    }
    // Prefer a reported neighbor only with independent identification of
    // both devices and both ports. Never combine parallel physical links.
    const physical=pair.filter(e=>e.relation==='topology_neighbor'&&e.confidence==='confirmed');
    for(const link of physical){
      const reports=link.connection_observations||[],remote=devices.get(link.target);
      const local=ports.get(link.source_interface_id);
      const other=devicePorts.get(link.target)?.get(reportedConnectionInterface(reports,'target').name);
      if(!local||!other||!reports.length||link.vlan_id!=null||result.has(link)||
         local.device_id!==link.source||mapNodeScope(local)!==mapNodeScope(remote)||mapNodeScope(other)!==mapNodeScope(remote)||
         link.target_interface_id&&link.target_interface_id!==other.id||
         reports.some(o=>o.vlan_id!=null||!o.source_interface||o.source_interface!==local.interface||
           !o.peer_address||![remote.ip,...(remote.addresses||[])].includes(o.peer_address)))continue;
      const matches=transit.filter(t=>{
        const [a,b]=t.source===link.source?[local,other]:[other,local];
        return t.source_interface_id===a.id&&t.target_interface_id===b.id&&t.vlan_id==null;
      });
      if(matches.length!==1)continue;
      const t=matches[0];
      if(result.get(t)===null||standard&&edgeRoutes.has(edgeRouteKey(t)))continue;
      if(physical.some(e=>e!==link&&(e.source===link.source?e.source_interface_id===local.id:e.source_interface_id===other.id)))continue;
      const records=result.get(t)?.linkEvidence||[t];
      result.set(link,{...link,linkEvidence:[link,...records]});
      result.set(t,null);
    }
  }
  return edges.map(e=>result.has(e)?result.get(e):e).filter(Boolean);
}

function linkEvidenceSummary(edge,nodes){
  if(!edge.linkEvidence)return '';
  const kind={transit_segment:'Shared transit subnet',arp_neighbor:'ARP neighbor',next_hop:'Routing next hop',
    topology_neighbor:'LLDP or CDP neighbor',directly_connected:'Configured interface',subnet_membership:'Inferred subnet membership'};
  const name=id=>esc(nodes.get(id)?.label||'Unknown device');
  const rows=edge.linkEvidence.map(e=>{
    const transit=e.relation==='transit_segment';
    const ends=transit?['source','target'].map(side=>{
      const port=mapEvidenceIndex().ports.get(e[side+'_interface_id']);
      return '<div>'+name(e[side])+' · '+esc(port?.interface||'Unknown interface')+
        connectionEvidenceLink(port?.detail_source,'Interface source')+'</div>';
    }).join(''):'';
    const reports=(e.connection_observations||[]).map(o=>{
      const source=o.source;
      const caption=[o.protocol,o.source_interface,o.target_interface,o.peer_address,source?.label,source?.timestamp].filter(Boolean).map(esc).join(' · ');
      return '<div>'+caption+connectionEvidenceLink(source)+'</div>'+
        (o.evidence?'<div class="meta">'+esc(o.evidence)+'</div>':'');
    }).join('');
    return '<li><strong>'+kind[e.relation]+'</strong><div>'+name(e.source)+(transit?' ↔ ':' → ')+name(e.target)+'</div>'+
      ends+reports+(!reports&&e.evidence?'<div class="meta">'+esc(e.evidence)+'</div>':'')+mapTrafficLink(e.traffic_url)+'</li>';
  });
  const explanation=edge.relation==='transit_segment'?
    'Both interfaces are configured on the same transit subnet. A switch or virtual bridge may sit between them. Matching LLDP or CDP records can identify the neighboring ports.':
    'One line summarizes related evidence. ARP, routes and subnet membership alone cannot verify a physical cable.';
  return '<details open class="connection-path link-evidence"><summary>Connection evidence ('+rows.length+')</summary>'+
    '<p class="meta">'+explanation+'</p>'+
    '<ul class="list">'+rows.join('')+'</ul></details>';
}

// Route only blocked automatic lines. Work in board coordinates before
// drawing jumps, so exports, the visible line and the hit path agree.
function routeAroundBoxes(boxes,width,height,top=0,bottom=0){
  const used=[];
  function crosses(a,b,box,pad){
    let lo=0,hi=1;
    for(let k=0;k<2;k++){
      const min=box[k]-pad,max=box[k+2]+pad,delta=b[k]-a[k];
      if(!delta){if(a[k]<min||a[k]>max)return false;continue}
      const from=(min-a[k])/delta,to=(max-a[k])/delta;
      lo=Math.max(lo,Math.min(from,to));hi=Math.min(hi,Math.max(from,to));
      if(lo>hi)return false;
    }
    return true;
  }
  function points(d){
    const nums=d.match(/[-+]?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?/gi).map(Number);
    if(d.includes('V'))return [[nums[0],nums[1]],[nums[0],nums[2]],[nums[3],nums[2]],[nums[3],nums[4]]];
    if(d.includes('C'))return Array.from({length:25},(_,i)=>{
      const t=i/24,s=1-t;
      return [0,1].map(k=>s*s*s*nums[k]+3*s*s*t*nums[k+2]+3*s*t*t*nums[k+4]+t*t*t*nums[k+6]);
    });
    return nums.reduce((out,n,i)=>{if(!(i%2))out.push([n,nums[i+1]]);return out},[]);
  }
  const distance=(a,b)=>Math.abs(a[0]-b[0])+Math.abs(a[1]-b[1]);
  return function detour(d,source,target){
    const line=points(d),start=line[0],end=line.at(-1);
    const blocks=boxes.filter(b=>b[4]!==source&&b[4]!==target);
    const blocked=blocks.filter(box=>line.some((p,i)=>i&&crosses(line[i-1],p,box,4)));
    if(!blocked.length)return null;
    // Step away from each attachment first, then try lanes just outside
    // the obstructing rectangles. Keep the search bounded on large maps.
    const exit=(p,id,q)=>{
      const box=boxes.find(b=>b[4]===id);
      if(!box||p[0]<box[0]-.01||p[0]>box[2]+.01||p[1]<box[1]-.01||p[1]>box[3]+.01)return p;
      const dx=p[0]-(box[0]+box[2])/2,dy=p[1]-(box[1]+box[3])/2;
      const horizontal=Math.abs(dx)/(box[2]-box[0])>Math.abs(dy)/(box[3]-box[1]);
      const inside=p[0]>box[0]+1&&p[0]<box[2]-1&&p[1]>box[1]+1&&p[1]<box[3]-1;
      const axis=inside?(Math.abs(q[0]-p[0])>Math.abs(q[1]-p[1])?0:1):horizontal?0:1;
      const direction=(!inside&&Math.sign(horizontal?dx:dy))||Math.sign(q[axis]-p[axis])||1;
      const out=p.slice();
      out[axis]=box[axis+(direction>0?2:0)]+direction*12;
      return out;
    };
    const a=exit(start,source,end),b=exit(end,target,start);
    let best=null,score=Infinity;
    function consider(steps){
      const pts=[];
      for(const p of [start,a,...steps,b,end]){
        if(pts.length&&!distance(p,pts.at(-1)))continue;
        const u=pts.at(-2),v=pts.at(-1);
        if(u&&(u[0]===v[0]&&v[0]===p[0]||u[1]===v[1]&&v[1]===p[1])){
          if(distance(u,p)<distance(u,v)+distance(v,p)-.01)return;
          pts.pop();
        }
        pts.push(p);
      }
      let cost=pts.length*16;
      for(let i=1;i<pts.length;i++){
        const p=pts[i-1],q=pts[i];
        if(q[0]<2||q[0]>width-2||q[1]<top+2||q[1]>height-bottom-2)return;
        cost+=distance(p,q);
        if(cost>=score)return;
        for(const box of boxes){
          if(i===1&&box[4]===source||i===pts.length-1&&box[4]===target)continue;
          if(crosses(p,q,box,3))return;
        }
        const k=p[0]===q[0]?0:1;
        if(used.some(s=>s.k===k&&Math.abs(s.c-p[k])<15&&
           Math.min(s.hi,Math.max(p[1-k],q[1-k]))-Math.max(s.lo,Math.min(p[1-k],q[1-k]))>10))cost+=180;
      }
      if(cost<score){score=cost;best=pts}
    }
    consider([[a[0],b[1]]]);consider([[b[0],a[1]]]);
    const lanes=[new Set(),new Set()];
    for(const box of blocked.slice(0,12))for(const pad of [14,34,6])for(const k of [0,1]){
      lanes[k].add(box[k]-pad);lanes[k].add(box[k+2]+pad);
    }
    for(const x of lanes[0])consider([[x,a[1]],[x,b[1]]]);
    for(const y of lanes[1])consider([[a[0],y],[b[0],y]]);
    if(!best)for(const x of [...lanes[0]].slice(0,8))for(const y of [...lanes[1]].slice(0,8)){
      consider([[x,a[1]],[x,y],[b[0],y]]);
      consider([[a[0],y],[x,y],[x,b[1]]]);
    }
    if(!best)return null;
    let longest=0,mid;
    for(let i=1;i<best.length;i++){
      const p=best[i-1],q=best[i],len=distance(p,q),k=p[0]===q[0]?0:1;
      used.push({k,c:p[k],lo:Math.min(p[1-k],q[1-k]),hi:Math.max(p[1-k],q[1-k])});
      if(len>longest){longest=len;mid=[(p[0]+q[0])/2,(p[1]+q[1])/2]}
    }
    return {path:'M '+best.map(p=>p.join(' ')).join(' L '),mid};
  };
}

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

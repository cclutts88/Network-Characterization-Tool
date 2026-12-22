"""Transient Map and Technical topology VLAN display, using the same retained ports."""

VLAN_SCRIPT = r'''
const vlanFocus=(()=>{
  const colors=new Map(),palette=['#007bb5','#148459','#8856bd','#bd6608','#c14180','#00868a','#5266c7','#967516'];
  const valid=n=>Number.isInteger(n)&&n>0&&n<4095;
  const key=name=>String(name||'').toLowerCase().replace(/\s/g,'').replace(/^tengigabitethernet/,'te')
    .replace(/^twentyfivegige/,'twe').replace(/^gigabitethernet/,'gi').replace(/^fastethernet/,'fa')
    .replace(/^ethernet/,'eth').replace(/^port-channel/,'po');
  const fields=['access','native','allowed','active','forward','blocked','routed'];
  const ids=p=>new Set(fields.flatMap(f=>p?.[f]||[]).filter(valid));
  const carries=(p,v)=>p?.routed?.includes(v)||p?.forward?.includes(v)||
    (p?.mode==='trunk'?p.allowed?.includes(v):p?.mode==='access'&&p.access?.includes(v));
  const matches=(p,v)=>carries(p,v)||p?.native?.includes(v)||p?.blocked?.includes(v)||p?.access?.includes(v);
  const compact=values=>{
    const out=[],list=[...new Set(values)].sort((a,b)=>a-b);
    for(let i=0;i<list.length;i++){
      const start=list[i];while(list[i+1]===list[i]+1)i++;
      out.push(start===list[i]?start:start+'–'+list[i]);
    }
    return out.join(', ');
  };
  function assess(pair,v){
    const [a,b]=pair.ends;
    const ports=pair.ends.filter(Boolean);
    if(!pair.related.has(v))return 'other';
    if(ports.some(p=>p.uncertain))return 'unknown';
    if(ports.some(p=>p.down||p.active&&!p.active.includes(v)||p.blocked?.includes(v)||p.unpruned&&!p.unpruned.includes(v)))return 'blocked';
    if(ports.some(p=>p.allowed&&!p.allowed.includes(v)||
      p.mode==='access'&&p.access&&!p.access.includes(v)))return 'mismatch';
    if(pair.learned)return a?.mode==='access'&&a.access?.includes(v)?'configured':'learned';
    if(!a||(!pair.routed&&!b))return 'unknown';
    if(pair.routed)return a.routed?.includes(v)?'configured':'unknown';
    if(a.mode&&b.mode&&a.mode!==b.mode)return 'mismatch';
    if(a.native&&b.native&&a.native[0]!==b.native[0])return 'mismatch';
    if(a.native?.includes(v)!==b.native?.includes(v)&&(a.native?.includes(v)||b.native?.includes(v)))return 'unknown';
    if(!ports.every(p=>carries(p,v)))return 'unknown';
    if(ports.every(p=>p.forward?.includes(v)))return 'verified';
    return 'configured';
  }
  function pairFor(e,nodes,scope){
    if(!scope||e.confidence!=='confirmed'||!['topology_neighbor','directly_connected','switchport_learning'].includes(e.relation))return null;
    const reports=e.connection_observations||[];
    if(!reports.length||e.scope_id&&e.scope_id!==scope||
        reports.some(o=>[o.scope_id,o.source?.scope_id].some(id=>id&&id!==scope)))return null;
    const a=nodes.get(e.source),b=nodes.get(e.target);
    if(!a||!b||mapNodeScope(a)!==scope||mapNodeScope(b)!==scope)return null;
    const routed=e.relation==='directly_connected',learned=e.relation==='switchport_learning';
    if(routed&&b.kind!=='subnet')return null;
    function end(node,side){
      const ctx=node.vlan_context;
      if(ctx?.scope_id!==scope||!ctx.source?.url)return null;
      const name=reportedConnectionInterface(reports,side).name;
      if(!name||side==='source'&&reports.some(r=>r.source?.url!==ctx.source.url))return null;
      const port=ctx.ports?.[key(name)];
      return port&&key(port.name)===key(name)?port:null;
    }
    // Matching a remote port name alone is insufficient to bind a second report.
    const identified=reports.every(r=>r.peer_address&&[b.ip,...(b.addresses||[])].includes(r.peer_address));
    const ends=[end(a,'source'),routed||learned||!identified?null:end(b,'target')];
    if(routed&&!ends[0]?.routed)return null;
    const observed=new Set(reports.map(r=>r.vlan_id)),only=[...observed][0];
    if(learned&&(!valid(only)||observed.size!==1||a.vlan_context?.scope_id!==scope||
        !a.vlan_context.source?.url||reports.some(r=>r.source?.url!==a.vlan_context.source.url)))return null;
    const related=learned?observed:new Set(ends.flatMap(p=>[...ids(p)]));
    const trunk=ends.some(p=>p?.mode==='trunk'&&!p.uncertain);
    if(!trunk&&!related.size)return null;
    return {ends,related,trunk,routed,learned};
  }
  const names={configured:'Configured',verified:'Verified',mismatch:'Mismatch',blocked:'Blocked',unknown:'Unknown',learned:'Learned MAC'};
  const warning=s=>s==='blocked'||s==='mismatch';
  function describe(p){
    if(!p)return 'No matching port evidence';
    const text=[p.name,p.configured?'Configured '+p.configured:p.mode,p.operational?'Operating '+p.operational:'',
      p.bundle?p.bundle+(p.bundled===true?' bundled':p.bundled===false?' not bundled':' configured'):'',p.down?'Down':'',p.uncertain?'Incomplete or conflicting':''];
    for(const [field,label] of [['access','Access'],['routed','Routed'],['native','Native'],['allowed','Allowed'],['active','Active'],['unpruned','Forwarding after pruning'],['forward','Forwarding'],['blocked','Not forwarding']]){
      if(p[field])text.push(label+' '+(p[field].length?compact(p[field]):'none'));
    }
    return text.filter(Boolean).join(' · ');
  }
  function summary(pair){
    return pair.ends.map((p,i)=>(i?'B · ':'A · ')+describe(p)).join('\n');
  }
  function details(connection){
    const {edge,source,target}=connection, scope=mapNodeScope(source);
    const pair=pairFor(edge,new Map([[edge.source,source],[edge.target,target]]),scope);
    if(!pair)return '';
    const selected=+board.select.value;
    const status=selected&&pair.related.has(selected)?' · VLAN '+selected+' · '+names[assess(pair,selected)]:'';
    const head=(pair.trunk?'Trunk reported':'VLAN evidence')+status;
    return '<section class="connection-path"><h3>'+esc(head)+'</h3>'+pair.ends.map((p,i)=>
      p?'<p>'+esc((i?'B · ':'A · ')+describe(p))+' '+connectionEvidenceLink((i?target:source).vlan_context.source,'Port report')+'</p>':'').join('')+
      (pair.learned?'<p>Learned on VLAN '+[...pair.related][0]+'. A learned MAC does not establish a direct cable.</p>':'')+'</section>';
  }
  function controls(id,tech){
    const panel=document.createElement('details');
    panel.id=id+'VlanPanel';panel.className='vlan-panel';
    panel.innerHTML='<summary>VLAN Focus</summary><div class="vlan-tools">'+
      '<label><input type="checkbox" id="'+id+'VlanOn"> VLAN colors and trunks</label>'+
      '<label>VLAN <select id="'+id+'VlanSelect"><option value="">All VLANs</option></select></label>'+
      '<label>Show <select id="'+id+'VlanMode"><option value="configured">Configured paths</option><option value="verified">Verified only</option><option value="review">Troubleshoot</option></select></label>'+
      '<label><input type="checkbox" id="'+id+'VlanDim"> Dim others</label>'+
      '<label>Color <input type="color" id="'+id+'VlanColor"></label>'+
      '<button type="button" class="secondary" id="'+id+'VlanReset">Clear focus</button></div>'+
      '<div class="vlan-key"></div><div class="vlan-status" role="status"></div>'+
      '<div class="vlan-explain">Solid = forwarding at both ends · dashed = configured · red = blocked or mismatch · gray = incomplete. A routed tag shows local configuration. Matching IDs alone do not establish connectivity. '+
      (tech?'VLAN labels appear in exports when enabled. Offline HTML omits dimmed items outside a selected VLAN. Other Technical exports include them.':'Select a line for port reports. Analyst exports may contain the full board.')+'</div>';
    if(tech)$('techFields').before(panel);else $('featureControlGrid').prepend(panel);
    const get=s=>panel.querySelector('#'+id+'Vlan'+s);
    const c={panel,on:get('On'),select:get('Select'),mode:get('Mode'),dim:get('Dim'),color:get('Color'),
      key:panel.querySelector('.vlan-key'),status:panel.querySelector('.vlan-status'),tech};
    const change=()=>{if(tech)technicalMap.vlanChanged();else renderMap()};
    panel.ontoggle=()=>{if(panel.open&&!c.on.checked&&(!tech||$('technicalMap').open))change()};
    c.reset=()=>{
      c.on.checked=c.dim.checked=false;c.select.value='';c.mode.value='configured';
      c.on.disabled=c.select.disabled=c.mode.disabled=c.dim.disabled=c.color.disabled=true;
    };
    c.reset();
    c.select.onchange=()=>{c.on.checked=true;change()};
    c.mode.onchange=c.dim.onchange=change;
    c.on.onchange=()=>{if(!c.on.checked)c.reset();change()};
    get('Reset').onclick=()=>{c.reset();change()};
    c.color.onchange=()=>{if(c.select.value)colors.set(c.scope+'/'+c.select.value,c.color.value);change()};
    return c;
  }
  const board=controls('map',false),tech=controls('tech',true);
  const clear=document.createElement('button');
  clear.type='button';clear.className='secondary';clear.id='clearVlanFocus';clear.hidden=true;
  clear.onclick=()=>{board.reset();renderMap()};
  $('toggleLegend').before(clear);
  function prepare(c,scope,nodes,edges,groups){
    if(c.scope!==scope||c.data!==topology){c.reset();c.scope=scope;c.data=topology}
    if(!c.panel.open&&!c.on.checked){
      if(!c.tech)clear.hidden=true;
      c.panel.querySelector('summary').textContent='VLAN Focus';
      return {active:false,styles:new Map(),visible:()=>true,tint:()=>null};
    }
    const byId=new Map(nodes.map(n=>[n.id,n])),all=new Set(),pairs=new Map(),markers=new Map(),included=new Set();
    const eligible=!!scope&&scope!=='unresolved'&&(c.tech||!reachFocus);
    const add=(id,v)=>{if(!markers.has(id))markers.set(id,new Set());markers.get(id).add(v);all.add(v)};
    const contexts=new Map(),accessHosts=[];
    if(eligible){
      for(const n of nodes){
        if(mapNodeScope(n)!==scope||n.vlan_context?.scope_id!==scope||!n.vlan_context.source?.url)continue;
        const ports=Object.values(n.vlan_context.ports);
        contexts.set(n.id,ports);
        for(const p of ports)for(const v of ids(p))all.add(v);
      }
      for(const e of edges){
        const pair=pairFor(e,byId,scope);
        if(!pair)continue;
        pairs.set(e,pair);
        if(pair.routed)for(const v of pair.ends[0].routed)add(e.target,v);
        if(pair.learned)add(e.target,[...pair.related][0]);
      }
      for(const g of groups)for(const h of g.hosts){
        if(mapNodeScope(h)!==scope)continue;
        for(const o of h.switchport_observations||[]){
          const sw=byId.get(o.switch_id);
          if(!o.unique_match||!valid(o.vlan_id)||!contexts.has(o.switch_id)||sw.vlan_context.source.url!==o.source_url)continue;
          add(h.id,o.vlan_id);
          const p=sw.vlan_context.ports[key(o.interface)];
          if(p?.mode==='access'&&!p.down&&!p.uncertain&&p.access?.includes(o.vlan_id)&&!p.blocked?.includes(o.vlan_id))
            accessHosts.push([h.id,o.switch_id,o.vlan_id]);
        }
      }
    }
    const list=[...all].sort((a,b)=>a-b),signature=list.join();
    if(c.signature!==signature){
      const prior=c.select.value;
      c.select.replaceChildren(new Option('All VLANs',''),...list.map(v=>new Option('VLAN '+v,v)));
      if(all.has(+prior))c.select.value=prior;
      else if(prior)c.reset();
      c.signature=signature;
    }
    const active=eligible&&c.on.checked,selected=active?+c.select.value:0,mode=c.mode.value,dim=c.dim.checked;
    const defaults=new Map(list.map((v,i)=>[v,palette[i%palette.length]]));
    const color=v=>colors.get(scope+'/'+v)||defaults.get(v)||'#758597';
    c.on.disabled=!eligible;c.select.disabled=!eligible||!list.length;
    c.mode.disabled=c.dim.disabled=c.color.disabled=!selected;
    c.color.value=color(selected);
    c.panel.querySelector('summary').textContent='VLAN Focus'+(selected?' · '+selected+' · '+c.mode.selectedOptions[0].textContent:active?' · All':'');
    const styles=new Map(),stats=new Map();
    if(active)for(const [e,pair] of pairs){
      const v=selected||(pair.related.size===1?[...pair.related][0]:0);
      const state=v?assess(pair,v):'unknown';
      if(selected&&(state==='other'||mode==='verified'&&state!=='verified'||
          mode==='configured'&&!['verified','configured'].includes(state)))continue;
      const title=[pair.trunk?'TRUNK':'',v?'VLAN '+v:pair.related.size?pair.related.size+' VLANs':'',
        v?names[state]:''].filter(Boolean).join(' · ');
      const stroke=warning(state)?'#d74242':state==='unknown'?'#798697':color(v);
      const dash=warning(state)?'12 7 2 7':state==='verified'?'none':state==='configured'?'11 8':'3 7';
      styles.set(e,{title,stroke,dash,state,trunk:pair.trunk,pair});
      stats.set(state,(stats.get(state)||0)+1);
      included.add(e.source);included.add(e.target);
    }
    if(selected){
      if(mode==='configured')for(const [host,owner,v] of accessHosts)if(selected===v){
        included.add(host);included.add(owner);
      }
      for(const [id,ports] of contexts){
        if(mode==='review'&&ports.some(p=>matches(p,selected)))included.add(id);
      }
      for(const g of groups){
        for(const h of g.hosts){
          if(mode==='review'&&markers.get(h.id)?.has(selected))included.add(h.id);
          if(included.has(h.id))included.add(g.id);
        }
      }
    }
    if(!c.tech){
      clear.hidden=!active;
      clear.textContent=(selected?'VLAN '+selected+' · '+c.mode.selectedOptions[0].textContent:'VLAN colors')+' ×';
      clear.title='Clear VLAN Focus';
    }
    c.key.replaceChildren();
    if(active)for(const v of (selected?[selected]:list.slice(0,10))){
      const btn=document.createElement('button');btn.type='button';btn.className='secondary';
      btn.style.borderLeft='9px solid '+color(v);btn.textContent='VLAN '+v;
      btn.onclick=()=>{c.select.value=String(v);c.select.onchange()};
      c.key.append(btn);
    }
    const count=[...stats].map(([k,n])=>n+' '+names[k].toLowerCase()).join(' · ');
    c.status.textContent=!eligible?(reachFocus&&!c.tech?'Exit Reach view to focus on a VLAN.':'Choose one resolved Network Scope to see VLANs.'):
      !list.length&&!pairs.size?'No attributable VLAN or trunk evidence on this board.':
      !active?list.length+' VLAN IDs reported. Select one to focus.':
      (count||'No matching connections.')+(selected&&mode!=='review'?' Use Troubleshoot for gaps and learned endpoints.':'');
    return {active,selected,dim,styles,included,markers,mode,color,
      visible:id=>!selected||included.has(id),
      tint:id=>{const set=markers.get(id);return active&&set?.size===1&&(!selected||set.has(selected))?color([...set][0]):null}};
  }
  function analyst(view){
    const nodes=view.nodes;
    const groups=nodes.filter(n=>groupHosts.has(n.id)).map(n=>({id:n.id,
      hosts:groupHosts.get(n.id).filter(h=>!hiddenNodeIds.has(h.id)&&!parkedNodeIds.has(h.id))}));
    const available=new Set(nodes.map(mapNodeScope).filter(Boolean));
    const scope=$('mapScopeFilter').value||(available.size===1?[...available][0]:null);
    return prepare(board,scope,nodes,view.edges,groups);
  }
  function decorate(svg,lens){
    if(!lens.active)return;
    const conceal=el=>el.style.setProperty(lens.dim?'opacity':'display',lens.dim?'.13':'none','important');
    for(const {path,edge,hit,labels} of visibleConnections.values()){
      const item=lens.styles.get(edge);
      if(item){
        path.style.setProperty('stroke',item.stroke,'important');
        path.style.setProperty('stroke-width',item.trunk?'5':'3','important');
        path.style.setProperty('stroke-dasharray',item.dash,'important');
        path.dataset.vlanState=item.state;
        path.querySelector('title').textContent=item.title+'\n'+summary(item.pair);
        hit.setAttribute('aria-label',item.title+' · Inspect connection');
      }else if(lens.selected){
        for(const el of [path,hit,...labels])conceal(el);
      }else{
        path.style.setProperty('stroke','#94a3b0','important');
        path.style.setProperty('stroke-dasharray','2 7','important');
        path.style.setProperty('opacity','.55','important');
      }
    }
    for(const el of svg.querySelectorAll('[data-node]')){
      const id=el.dataset.node;
      if(!lens.visible(id))conceal(el);
      const tint=lens.tint(id),frame=el.querySelector('rect');
      if(tint&&frame){
        frame.style.setProperty('stroke',tint,'important');
        frame.style.setProperty('stroke-width','4','important');
      }
    }
    if(lens.selected)for(const el of svg.querySelectorAll('.manual-device,[data-manual-link],[data-manual-caption],.capture-marker,.gateway-compound-bridge,.gateway-compound-hull,.wan-uplink,.edge-route-handle'))conceal(el);
  }
  function sharedStates(edge,nodes,scope,selected){
    const pair=pairFor(edge,nodes,scope);
    if(!pair)return [];
    return [...pair.related].filter(v=>!selected||v===selected).map(v=>[v,names[assess(pair,v)]]);
  }
  return {board,tech,analyst,decorate,details,prepare,summary,sharedStates};
})();
'''

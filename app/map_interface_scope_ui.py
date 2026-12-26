"""Optional interface scope display. Never mutate retained topology or export membership."""
SCOPE_SCRIPT = r"""
function withoutInterfaceReviews(graph){
  // A failed refresh may fall back to the previous map for layout and exports.
  // Current scope decisions cannot be established from that snapshot.
  const nodes=graph.nodes.map(({attached_scopes,scope_attachments,...node})=>node);
  return {...graph,nodes};
}
function attachmentLabel(item){
  const prefix=item.vlan?'VLAN '+item.vlan+' · ':'';
  const state={unknown:'Unknown',unresolved:'Left unresolved',suggested:'Suggested',
    confirmed:'Reviewed',infrastructure:'Infrastructure',transit:'Possible transit',
    needs_review:'Needs review',stale:'Changed · review again'}[item.state]||'Unknown';
  const network=item.selected||(item.state==='suggested'?item.choices?.[0]:null);
  return prefix+state+(network?' · '+network.label+' / '+network.name:'');
}
function scopeInk(id){
  const palette=['#37b9e9','#eb9b54','#60c98d','#b296f6','#ed819d','#cbd75c','#60cec2'];
  const i=[...mapDisplayScopes.keys()].sort().indexOf(id);
  return palette[(i+palette.length)%palette.length];
}
function scopeEdgeStyle(edge,left,right){
  if(overlayMode!=='scopes'||reachFocus)return null;
  const a=edge.attachment;
  if(a?.selected)return {label:a.selected.label,color:scopeInk(a.selected.scope_id),dash:'none'};
  if(a?.state==='infrastructure')return {label:'Infrastructure',color:'#a6b3c5',dash:'none'};
  if([left,right].some(p=>p?.infrastructure_kind==='trunk'))return {label:'Shared trunk · configured',color:'#a6b3c5',dash:'9 4'};
  if(edge.relation==='transit_segment'){
    if(['disputed','needs_review'].includes(edge.link_review?.state))return {label:'Review transit',color:'#ecaa45',dash:'4 5'};
    return {label:'Infrastructure · inferred transit',color:'#a6b3c5',dash:'8 4'};
  }
  if(a||edge.relation==='directly_connected')return {label:a?attachmentLabel(a):'Scope unknown',color:'#ecaa45',dash:'4 5'};
  return null;
}
function interfaceScopeView(base,filter){
  if(!base||overlayMode!=='scopes'||reachFocus)return base;
  const byId=new Map(base.nodes.map(n=>[n.id,n])),edges=[],extra=[],hidden=new Set(),used=new Set(),stubs=new Map();
  const added=new Set();
  function project(port,a,edge){
    const chosen=a.selected;
    if(!chosen||!byId.has(chosen.node)||added.has(a.key))return;
    added.add(a.key);
    if(filter&&filter!==chosen.scope_id)return;
    // Only show an anonymous boundary on a different scope's filtered map.
    // Do not copy addresses, other interfaces, evidence or navigation targets.
    let source=port.id;
    if(filter&&filter!==port.scope_id){
      if(!stubs.has(port.device_id)){
        const stub={id:'boundary:'+filter+':'+a.key,kind:'device',label:'Scope boundary '+(stubs.size+1),
          scope_id:filter,sources:[],boundary_only:true};
        stubs.set(port.device_id,stub);extra.push(stub);
      }
      source=stubs.get(port.device_id).id;
      edge=null;
    }
    edges.push({...edge,id:'attachment:'+a.key,source,target:chosen.node,relation:'reviewed_attachment',
      label:'Reviewed interface · '+chosen.label,confidence:'reviewed',attachment:source===port.id?a:{state:'confirmed',selected:{label:chosen.label,name:chosen.name,scope_id:filter}},
      evidence:'Reviewed network association only. No traffic or reachability inferred.'});
  }
  for(const edge of base.edges){
    if(edge.relation!=='directly_connected'){edges.push(edge);continue}
    const port=byId.get(edge.source),network=byId.get(edge.target)?.network;
    const matches=port?.scope_attachments?.filter(a=>a.network===network)||[];
    if(!matches.length){edges.push(edge);continue}
    for(const a of matches){
      if(a.selected){hidden.add(edge.target);project(port,a,edge)}
      else edges.push({...edge,id:edge.id+':'+a.key,attachment:a});
    }
  }
  for(const port of base.nodes)for(const a of port.scope_attachments||[])project(port,a,null);
  for(const e of edges){used.add(e.target);used.add(e.source)}
  const nodes=base.nodes.filter(n=>!hidden.has(n.id)||used.has(n.id)||n.saved_network_id);
  return {nodes:nodes.concat(extra),edges};
}
function scopeSummary(port){
  if(!port)return '';
  const labels=(port.scope_attachments||[]).map(attachmentLabel);
  if(port.infrastructure_kind==='trunk')labels.unshift('Shared trunk');
  if(!labels.length)return 'Scope unknown';
  return labels.slice(0,2).join(' · ')+(labels.length>2?' · +'+(labels.length-2):'');
}
function interfaceScopeReview(port){
  if(!port)return;
  const pane=$('details'),graph=topology,endpoint='/api/network-map/interface-scopes';
  const section=document.createElement('section');
  section.className='link-review interface-scope-review';
  section.innerHTML='<h3>Interface scope</h3><p class="meta">A connection describes where this interface belongs. It never grants access or changes the original collection.</p>';
  pane.append(section);
  if(!port.scope_attachments?.length){
    const p=document.createElement('p');
    p.textContent=port.attachment_issue||'Scope unknown. Check the original interface address, routing context and VLAN evidence.';
    section.append(p);return;
  }
  for(const a of port.scope_attachments){
    const choices=a.network?a.choices:graph.vlan_scope_choices||[];
    const box=document.createElement('div');
    const isVlan=!a.network,exception=a.state!=='suggested';
    const label=a.address||'VLAN '+a.vlan;
    box.innerHTML='<p><strong>'+esc(label)+' · '+esc(a.context)+'</strong></p><p class="review-status">'+esc(attachmentLabel(a))+'</p>'+
      '<p class="meta">Evidence scope · '+esc(mapDisplayScopes.get(a.evidence_scope)||'Recorded separately')+
      ' · <a target="_blank" rel="noopener" href="/evidence-library?device='+encodeURIComponent(a.run)+'">Original report</a></p>'+
      (isVlan?'<p>VLAN IDs can be reused. Confirm the segment from its source before choosing a network.</p>':
      choices.length>1?'<p>Several scopes use this range. Confirm the routing context and source. No network is preselected.</p>':
      !choices.length?'<p>No exact reviewed network. Check <a href="/scans#savedNetworkPanel" target="_blank" rel="noopener">Saved Networks</a>.</p>':'');
    section.append(box);
    if(serverWorkspaceAnalyst?.role==='viewer')continue;
    const edit=document.createElement('details');
    edit.innerHTML='<summary>Review interface scope</summary><form><label>Network or connection type<select required><option value="">Choose an association</option></select></label>'+
      '<label>Reason for an exception or change<input maxlength="240"></label><button type="submit">Save interface review</button></form>'+
      '<p role="status"></p><button type="button" class="secondary">Review history</button><div class="review-history"></div>';
    box.append(edit);
    const form=edit.querySelector('form'),select=form.querySelector('select'),reason=form.querySelector('input'),
      submit=form.querySelector('button'),status=edit.querySelector('[role=status]'),history=edit.querySelector('.review-history');
    for(const n of choices)select.add(new Option(n.label+' · '+n.name+' · '+n.cidr,'net:'+n.saved_network_id));
    select.add(new Option('Infrastructure · no endpoint scope','infrastructure'));
    select.add(new Option('Leave unresolved · clear active association','unresolved'));
    if(!exception&&choices.length===1)select.value='net:'+choices[0].saved_network_id;
    select.onchange=()=>{
      reason.required=exception||!select.value.startsWith('net:');
      reason.parentElement.firstChild.textContent=reason.required?'Reason (required)':'Reason (optional)';
    };
    select.onchange();
    edit.querySelector('button.secondary').onclick=async()=>{
      history.textContent='Loading…';
      try{
        const r=await fetch(endpoint+'?key='+encodeURIComponent(a.key)),rows=await r.json();
        if(!r.ok)throw Error(r.detail||'History unavailable.');
        history.textContent=rows.length?'':'No saved decisions.';
        for(const r of rows){
          const p=document.createElement('article');
          p.textContent=[r.recorded_at,r.actor,r.selected?r.selected.label+' / '+r.selected.name:r.decision,r.reason].filter(Boolean).join(' · ');
          history.append(p);
        }
      }catch(e){history.textContent=e.message}
    };
    form.onsubmit=async event=>{
      event.preventDefault();
      if(graph!==topology||submit.disabled)return;
      submit.disabled=true;
      const value=select.value,network=value.startsWith('net:'),scope=$('mapScopeFilter').value;
      status.textContent='Checking the original report and current network…';
      try{
        const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
          key:a.key,fingerprint:a.fingerprint,revision:a.revision,decision:network?'network':value,
          saved_network_id:network?value.slice(4):null,reason:reason.value.trim()})});
        const saved=await r.json();
        if(!r.ok)throw Error(typeof saved.detail==='string'?saved.detail:'Review the selected network and reason.');
        if(graph!==topology)return;
        const refreshed=await loadMap();
        if(!refreshed){$('notice').hidden=false;$('notice').textContent='Decision saved. Refresh map before another review.';return}
        if($('mapScopeFilter').value===scope&&selectedId===port.device_id&&viewNodes.has(port.device_id)){
          showDetails(viewNodes.get(port.device_id));
          const row=[...pane.querySelectorAll('[data-map-interface]')].find(b=>
            viewNodes.get(port.device_id)?.interfaces?.[Number(b.dataset.mapInterface)]?.name===port.interface);
          row?.click();
        }
        $('notice').hidden=false;$('notice').className='good';
        $('notice').textContent='Interface review saved · '+attachmentLabel(saved)+'. Original evidence unchanged.';
      }catch(e){status.textContent=e.message;submit.disabled=false}
    };
  }
}
"""

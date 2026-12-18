"""Connection decisions live outside the saved board and raw evidence."""

REVIEW_STYLE = """
<style>
.link-review{margin:12px 0;padding:12px;background:var(--panel);border:1px solid var(--line);border-radius:9px;overflow-wrap:anywhere}
.link-review h3{margin:0 0 8px}.link-review summary{cursor:pointer;font-weight:700}
.link-review form,.link-review label{display:grid;gap:6px;min-width:0}
.link-review form{margin-top:10px;gap:12px}
.link-review :is(input,textarea,select){box-sizing:border-box;width:100%;min-width:0;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--text)}
.link-review [hidden]{display:none!important}.link-review footer{display:flex;gap:8px;flex-wrap:wrap}
.link-review .review-status{color:var(--accent);font-weight:700}
.link-review .warning{color:#f5b769}
.link-review .review-history article{padding:9px 0;border-top:1px solid var(--line)}
</style>
"""

REVIEW_SCRIPT = r"""
function reviewTransit(edge){
  return edge.link_review?edge:edge.linkEvidence?.find(item=>item.link_review);
}
function reviewStyle(edge){
  const review=reviewTransit(edge)?.link_review;
  if(review?.state==='confirmed')return {compact:true,label:'Analyst confirmed',detail:'Analyst confirmed · '+review.medium,
    color:'#ff9f44',ink:'#b65307',dash:'none'};
  if(review?.state==='disputed')return {label:'Disputed',detail:'Disputed',color:'#ff6666',ink:'#bd2830',dash:'9 6'};
  if(review?.state==='needs_review')return {label:'Review needed',detail:'Review needed',color:'#ff6666',ink:'#bd2830',dash:'9 6'};
  return null;
}
function mountLinkReview(pane,edge){
  const transit=reviewTransit(edge);
  if(!transit)return;
  const graph=topology,review=transit.link_review,style=reviewStyle(edge);
  const version=review.revision;
  const section=document.createElement(style?.compact?'details':'section');
  section.className='link-review';section.dataset.guideContext='link-review';
  const changed=review.state==='needs_review';
  const active=review.state!=='inferred';
  const actorCanEdit=serverWorkspaceAnalyst?.role!=='viewer';
  const nodes=new Map(topology.nodes.map(n=>[n.id,n]));
  const end=side=>esc(nodes.get(transit[side])?.label)+' · '+esc(transit[side+'_interface_name'])+
    ' ('+esc(transit[side+'_interface_address'])+')';
  const scope=mapDisplayScopes.get(nodes.get(transit.source)?.scope_id)||'Unresolved';
  section.innerHTML=`${style?.compact?'<summary>Connection review'+(review.neighbor_conflict?' <span class="warning">· Neighbor conflict</span>':'')+'</summary>':'<h3>Connection review</h3>'}
    <div class="review-status">${esc(style?.detail||'No active analyst decision')}</div>
    <p class="meta">${esc(scope)} · ${esc(transit.network)}</p>
    <div>${end('source')}</div><div>${end('target')}</div>
    ${changed?'<p class="warning">The saved endpoints or neighbor evidence changed. The previous decision is suspended. Check both interfaces again.</p>':''}
    ${review.neighbor_conflict?'<p class="warning">A saved neighbor report identifies a different device or port on this interface. Check the reports before deciding.</p>':''}
    ${actorCanEdit?`<details class="review-editor"><summary>${active?'Review or revoke decision':'Confirm or dispute connection'}</summary>
    <form>
      <label>Decision<select name="decision"><option value="confirmed">Confirm connection</option>
      <option value="disputed">Dispute connection</option>${active?'<option value="revoked">Revoke decision</option>':''}</select></label>
      <label>Connection type<select name="medium" required><option value="">Choose a type</option><option value="physical">Direct physical</option><option value="virtual">Virtual</option></select></label>
      <label data-basis><span>Verification source</span><input name="basis" maxlength="180" required placeholder="Proxmox bridge or partner diagram"></label>
      <label>Notes (optional)<textarea name="notes" maxlength="1000" rows="2"></textarea></label>
      <small>Shared across layouts in this scope. Source, notes and reviewer stay in NCT. Saved evidence stays unchanged.</small>
      <div role="status" aria-live="polite"></div>
      <footer><button type="submit">Review changes</button><button type="button" class="secondary" hidden>Back</button></footer>
    </form></details>`:'<p class="meta">An analyst or administrator can review this connection.</p>'}
    ${review.revision?'<details class="review-history"><summary>Decision history</summary><div></div></details>':''}`;
  const evidence=pane.querySelector('.link-evidence');
  if(evidence)evidence.before(section);else pane.querySelector('h2').after(section);
  const history=section.querySelector('.review-history');
  if(history)history.ontoggle=async()=>{
    if(!history.open)return;
    const body=history.querySelector('div');
    body.textContent='Loading history…';
    try{
      const response=await fetch('/api/network-map/link-reviews?link_key='+encodeURIComponent(review.link_key));
      if(!response.ok)throw Error();
      const rows=await response.json();
      body.innerHTML=rows.map(row=>`<article><strong>${esc(row.decision)} ${esc(row.medium||'')}</strong>
        <div>${esc(row.actor)} · ${esc(row.recorded_at)}</div>
        <div class="meta">${row.ends.map(e=>esc(e.interface)+' ('+esc(e.address)+')').join(' ↔ ')}</div>
        <div>${esc(row.basis)}</div><div>${esc(row.notes)}</div></article>`).join('')+
        (rows.length===50?'<small>Showing the 50 latest decisions.</small>':'');
    }catch{body.textContent='History unavailable. Close and reopen to retry.';}
  };
  const form=section.querySelector('form');
  if(!form)return;
  const {decision,medium,basis,notes}=form.elements;
  const [submit,back]=form.querySelectorAll('button'),notice=form.querySelector('[role=status]');
  let pending=null,busy=false;
  function controls(){
    for(const input of [decision,medium,basis,notes])input.disabled=busy||!!pending;
    medium.parentElement.hidden=decision.value!=='confirmed';
    medium.required=!medium.parentElement.hidden;
    form.querySelector('[data-basis] span').textContent=medium.required?'Verification source':'Reason';
    back.hidden=!pending;submit.disabled=back.disabled=busy;
    submit.textContent=pending?({confirmed:'Save confirmation',disputed:'Save dispute',revoked:'Revoke decision'})[pending.decision]:'Review changes';
  }
  decision.onchange=controls;
  back.onclick=()=>{pending=null;notice.textContent='';controls();};
  controls();
  form.onsubmit=async event=>{
    event.preventDefault();
    if(busy)return;
    if(!basis.value.trim()){notice.textContent='Enter a source or reason.';return;}
    const payload=pending||{link_key:review.link_key,fingerprint:review.fingerprint,revision:review.revision,
      decision:decision.value,medium:decision.value==='confirmed'?medium.value:null,basis:basis.value.trim(),notes:notes.value.trim()};
    busy=true;controls();notice.textContent=pending?'Saving…':'Checking current interfaces…';
    try{
      const response=await fetch('/api/network-map/link-reviews',{method:'POST',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({...payload,preview:!pending})});
      const data=await response.json();
      if(!response.ok)throw Error(typeof data.detail==='string'?data.detail:'Unable to verify this decision. Refresh the map.');
      const live=topology.edges.find(item=>item.link_review?.link_key===payload.link_key)?.link_review;
      if(graph!==topology||live?.fingerprint!==payload.fingerprint||live.revision!==version||payload.revision!==version){
        throw Error('The displayed map changed. Refresh to see the current decision.');
      }
      if(!pending){
        if(!data.preview)throw Error('Review unavailable. Refresh the map.');
        pending=payload;
        notice.textContent='Ready to save as '+data.actor+'. Check both endpoints above. The map will update for everyone in this scope.';
      }else{
        const saved=data.review;
        if(!saved||saved.link_key!==payload.link_key||saved.fingerprint!==payload.fingerprint||saved.revision!==version+1)
          throw Error('Refresh the map to check the saved decision.');
        const updated={...saved,medium:saved.state==='confirmed'?saved.medium:null};
        Object.assign(live,updated);Object.assign(review,updated);
        renderMap();
        const selected=visibleConnections.get(inspectedEdgeId);
        if(selected&&reviewTransit(selected.edge)?.link_review.link_key===payload.link_key){
          showConnectionDetails(selected);
        }
        technicalMap.reviewChanged(payload.link_key);
      }
    }catch(error){notice.textContent=error.message||'Refresh the map to check whether your decision was saved.';pending=null;}
    finally{busy=false;controls();}
  };
}
"""

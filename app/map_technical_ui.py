"Technical view of the staged Map and reusable line crossings."

TECHNICAL_DIALOG = r'''
<style>
#technicalMap{box-sizing:border-box;background:var(--panel);color:var(--text);border:1px solid var(--line);
 width:100vw;max-width:100vw;height:100dvh;max-height:100dvh;border:0;margin:0;padding:12px;overflow:auto}
.map-view-switch{display:inline-flex;align-items:stretch;gap:2px;flex:none;border:1px solid var(--line);border-radius:9px;padding:3px;background:var(--panel)}
.map-view-switch [aria-current],.map-view-switch button,#technicalMap .map-view-switch button{display:inline-flex;align-items:center;padding:5px 10px;min-height:29px;border-radius:6px;font:600 13px/1.2 system-ui}
.map-view-switch [aria-current]{background:var(--accent);color:#06191e}
.map-view-switch button.secondary{border-color:transparent;background:transparent;color:var(--text)}
.map-view-switch button.secondary:hover{border-color:var(--accent)}
#technicalMap .tech-tools{border:1px solid var(--line);border-radius:10px;padding:7px 10px}
#technicalMap .tech-tools label{white-space:nowrap}
#technicalMap #techStatus{margin-left:auto}
#technicalMap #techFields{margin:0 4px}
#technicalMap #techStage{min-height:320px}
#technicalMap::backdrop{background:#071726c9}
#technicalMap[open]{display:flex;flex-direction:column;gap:10px}
#technicalMap :is(header,footer,.tech-row){display:flex;align-items:center;flex-wrap:wrap;gap:8px 13px}
#technicalMap header{position:static;box-shadow:none;background:transparent;border:0;margin:0;padding:0;width:100%;max-width:none}
#technicalMap h2{font-size:19px;margin:0}
#technicalMap :is(button,select){min-height:32px;padding:6px 10px;font-size:13px;width:auto}
#technicalMap label,#technicalMap summary{display:inline-flex;gap:7px;align-items:center;font-weight:600;font-size:13px;cursor:pointer}
#technicalMap summary{display:list-item}
#technicalMap input[type=checkbox]{width:16px;height:16px;accent-color:var(--accent)}
#techScope{max-width:210px}
#technicalMap .tech-zoom{display:inline-flex;flex:none;gap:6px}
#techStage{display:flex;gap:10px;flex:1 0 300px;min-height:0;position:relative}
/* Only the Map transform can pan this viewport. A hidden overflow
   container also scrolls when Chrome reveals a focused SVG group. */
#techCanvas{min-width:0;flex:1;position:relative;overflow:clip;background:#fff;border-radius:8px;touch-action:none;cursor:grab;overscroll-behavior:contain}
#techCanvas svg{position:absolute;left:0;top:0}
#techCanvas.dragging,#techCanvas.dragging *{cursor:grabbing!important}
#techCanvas .tech-selected>rect:first-child{stroke:var(--accent);stroke-width:3}
#techInspector{box-sizing:border-box;width:min(385px,40%);overflow:auto;overscroll-behavior:contain;overflow-wrap:anywhere;padding:0 12px 14px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--text);font-size:14px}
#techInspector[hidden]{display:none}
#techInspector .tech-actions{position:sticky;top:0;display:flex;justify-content:space-between;align-items:center;gap:5px;flex-wrap:wrap;background:var(--panel);padding:9px 0;border-bottom:1px solid var(--line);z-index:2}
#techInspector .kv{display:grid;grid-template-columns:1fr 1.3fr;gap:7px 10px}
#techEndpoint{border:1px solid var(--line);border-radius:8px;margin:10px 0;padding:12px}
#techEndpoint .tech-identity{display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;align-items:center}
#techEndpoint p{margin:7px 0 11px;line-height:1.4}
#techEndpoint select{display:block;width:100%;max-width:100%;margin:5px 0}
#techEndpoint button{display:block;margin-top:9px}
#techEndpoint p:last-child{margin-bottom:0}
#techInspector .table-wrap{overflow:auto;max-width:100%}
#techInspector :is(.list,.source){overflow-wrap:anywhere}
#techInspector button{white-space:normal;text-align:left}
#techInspector h2{margin-top:8px}
#techInfo .tech-scope-context{display:block;overflow-wrap:anywhere;margin-top:8px;color:var(--accent)}
@media(max-width:850px){#techInspector{position:absolute;right:0;top:0;bottom:0;width:min(360px,90%);z-index:3}}
#techCanvas svg{display:block;margin:auto;max-width:none;user-select:none}
#techCanvas g[role=button]{cursor:pointer}
#techCanvas path[role=button]:is(.tech-selected,:hover,:focus-visible){stroke-width:5}
#techCanvas g[role=button]:is(:focus-visible,:hover)>rect:first-child{stroke:#086ca5;stroke-width:3}
#technicalMap .tech-spacer{margin-left:auto}
#technicalMap footer,#techStatus,#techFields p{font-size:13px;color:var(--muted)}
#techFields p{margin:5px 0}
#techFields[open] summary{margin-bottom:6px}
#techCanvas:focus-visible{outline:2px solid var(--accent)}
#technicalMap #techLocator{position:absolute;bottom:12px;left:12px;width:min(210px,30%);height:min(138px,27%);padding:4px;border:1px solid #7893a7;border-radius:8px;background:#fff;box-shadow:0 2px 10px #122d4430;cursor:crosshair}
#techLocator svg{display:block;width:100%;height:100%}
#techLocator[hidden]{display:none}
#techScopeChooser{width:min(26rem,90vw);color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1.3rem}
#techScopeChooser::backdrop{background:#0009}
#techScopeChooser h2{margin:0}
#techScopeChoice{display:block;width:100%;margin:.4rem 0 1rem}
#techScopeChooser{max-height:85dvh;overflow:auto}
#techCompareList{border:1px solid var(--line);border-radius:8px;margin:0 0 1rem;max-height:40dvh;overflow:auto}
#techCompareList label{display:flex;gap:.6rem;align-items:center;overflow-wrap:anywhere;padding:.45rem}
#techCompareList input{width:1rem;height:1rem;flex:none;accent-color:var(--accent)}
#techScopeChooser footer{display:flex;justify-content:flex-end;gap:.6rem}
#offlinePreview{box-sizing:border-box;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:10px;width:95vw;height:94dvh;padding:16px}
#offlinePreview[open]{display:flex;flex-direction:column;gap:10px}
#offlinePreview h2,#offlinePreview p{margin:0}
#offlinePreview iframe{width:100%;background:white;flex:1;min-height:220px;border:1px solid var(--line)}
#offlinePreview footer{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap}
#offlinePreview::backdrop{background:#001020aa}
</style>
<dialog id="offlinePreview" aria-labelledby="offlineHeading">
 <h2 id="offlineHeading">Preview offline map</h2>
 <p id="offlineSummary"></p>
 <p class="meta">Check all labels, icons and connections before sharing. Filters in this preview only change what you see. Return to Fields for sharing to remove information from the file.</p>
 <iframe id="offlineFrame" sandbox="allow-scripts" title="Interactive offline map preview"></iframe>
 <footer><button class="secondary" id="offlineBack">Back to map</button><button id="offlineSave">Download HTML</button></footer>
</dialog>
<dialog id="techScopeChooser" aria-labelledby="techChooseTitle">
 <h2 id="techChooseTitle">Choose scopes for Technical Map</h2>
 <p id="techChooseHint">Compare visible scopes or open one to export.</p>
 <label>Network Scope<select id="techScopeChoice" autofocus aria-describedby="techChooseHint"></select></label>
 <fieldset id="techCompareList" hidden><legend>Select at least two scopes</legend></fieldset>
 <footer><button type="button" class="secondary" id="techCancelChoice">Cancel</button><button type="button" id="techOpenChoice" disabled>Open Technical Map</button></footer>
</dialog>
<dialog id="technicalMap" aria-labelledby="techTitle">
 <header><h2 id="techTitle" class="sr-only">Technical topology</h2>
  <div class="map-view-switch" role="group" aria-label="Map view"><button class="secondary" id="techClose" title="Return to Standard Map">Standard</button><span aria-current="true">Technical</span></div>
  <label>Network Scope<select id="techScope"></select></label>
  <button id="techChangeScopes" class="secondary" type="button" hidden>Change scopes</button>
  <label>Layout<select id="techLayout"><option value="hierarchy">Hierarchy</option><option value="web">Spider web</option></select></label>
  <span id="techStatus" role="status"></span>
 </header>
 <div class="tech-row tech-tools">
  <label>Labels<select id="techLabels"><option value="basic">Basic</option><option value="detailed">Detailed</option><option value="custom">Custom</option></select></label>
  <label>Endpoints<select id="techHosts"><option value="all">Individual</option><option value="group">Group by subnet</option><option value="mixed" disabled>Mixed</option></select></label>
  <label>Line spacing<select id="techSpacing"><option value="10">Compact</option><option value="22" selected>Standard</option><option value="34">Wide</option></select></label>
  <label><input id="techBoxes" type="checkbox" checked>Subnet boxes</label>
  <label><input id="techJumps" type="checkbox" checked>Line jumps</label>
  <label title="Show inferred connections, next hops, ARP neighbors and transit segments. Manual links and subnet membership are separate."><input id="techLogical" type="checkbox" checked>Show logical links</label>
  <label title="Start Technical with endpoints grouped in this browser tab"><input id="techStartGrouped" type="checkbox">Start grouped</label>
  <label title="Show the current viewport and subnet connections"><input id="techOverview" type="checkbox" aria-controls="techLocator">Overview</label>
  <button class="secondary" id="techBack" title="Restore the previous branch view and zoom" disabled>Back to view</button>
  <button class="secondary" id="techUndo" disabled>Undo</button>
  <button class="secondary" id="techRedo" disabled>Redo</button>
  <button class="secondary" id="techReset" disabled>Reset positions</button>
  <span class="tech-spacer tech-zoom"><button class="secondary" id="techMinus" aria-label="Zoom out of topology">−</button>
  <button class="secondary" id="techFit">Fit</button>
  <button class="secondary" id="techPlus" aria-label="Zoom in on topology">+</button></span>
 </div>
 <details id="techFields"><summary>Fields for sharing</summary>
  <div class="tech-row">
   <label><input type="checkbox" id="techNames">Device names</label>
   <label><input type="checkbox" id="techNetworks">Saved network names</label>
   <label><input type="checkbox" id="techOwnership">Network ownership</label>
   <label><input type="checkbox" id="techEquipment">Make and model</label>
   <label><input type="checkbox" id="techAddresses">IPs and networks</label>
   <label><input type="checkbox" id="techInterfaces">Interfaces</label>
   <label><input type="checkbox" id="techVlanLabels">VLAN IDs and trunks</label>
   <label><input type="checkbox" id="techRoles">Declared roles</label>
   <label><input type="checkbox" id="techScopeName">Scope name</label>
  </div>
  <p>Exports show the selected device icons. Review visible labels before sharing. Names, manual equipment labels, roles and interfaces can contain sensitive text. Exports include the full diagram, even outside the window. Offline HTML excludes dimmed items outside the selected VLAN. Visio uses editable shapes, text and connectors. It includes dimmed items. Line jumps and icons can look different in Visio.</p>
 </details>
 <div id="techStage">
  <div id="techCanvas" tabindex="0" aria-label="Topology diagram"></div>
  <button type="button" id="techLocator" hidden aria-label="Network overview. Click to recenter or press Enter to center the drawing." title="Click to recenter. Orange marks the last subnet and its connections."></button>
  <section id="techInspector" aria-label="Map details" hidden>
   <div class="tech-actions"><button class="secondary" id="techFull">Show in Standard</button><button class="secondary" id="techDismiss">Close details</button></div>
   <div class="meta">Analyst details · excluded from the diagram</div>
   <div id="techInfo" tabindex="-1"></div>
  </section>
 </div>
 <footer><span id="techNote" role="status">Drag to pan or move icons. Scroll to zoom. Select a grouped connection for evidence or an endpoint to review its type. Positions last on this page.</span>
  <span class="tech-spacer"></span>
  <button class="secondary" id="techPrint">Print / PDF</button>
  <button class="secondary" id="techPng">Download PNG</button>
  <button id="techSvg">Download SVG</button>
  <button id="techVisio" type="button" title="Editable Microsoft Visio drawing (.vsdx) of this entire scope view" disabled>Download Visio</button>
  <button id="techBundle" type="button" title="One ZIP with the editable drawing and a PDF snapshot of the same diagram" disabled>Visio + PDF (.zip)</button>
  <button id="techOffline" type="button" disabled>Offline HTML</button>
 </footer>
</dialog>
'''

TECHNICAL_SCRIPT = r'''

// Compute bridges on the drawing only. The two original relationships keep
// their own paths, hit targets and evidence. Work in board units at any zoom.
function bridgePaths(paths,r=9){
  const all=[],runs=[],output=paths.slice();
  const point=(x,y)=>({x,y});
  paths.forEach((d,id)=>{
    const run=[];runs.push(run);
    if(!d||/[^MLHVC\d.eE,\s+-]/.test(d))return;
    const args=d.match(/[MLHVC]|[-+]?(?:\d+\.?\d*|\.\d+)(?:e[-+]?\d+)?/gi)||[];
    let a,total=0,i=0;
    const take=()=>point(+args[i++],+args[i++]);
    const add=b=>{
      const dx=b.x-a.x,dy=b.y-a.y,len=Math.hypot(dx,dy);
      if(len>1e-6){
        // An aligned orthogonal link can have a redundant midpoint. It
        // is not a corner and must not prevent a jump at that position.
        const prev=run.at(-1);
        if(prev&&prev.b.x===a.x&&prev.b.y===a.y&&
           ((!dx&&!prev.ux&&dy*prev.uy>0)||(!dy&&!prev.uy&&dx*prev.ux>0))){
          prev.b=b;prev.len+=len;total+=len;
          prev.right=Math.max(prev.right,b.x);prev.left=Math.min(prev.left,b.x);
          prev.bottom=Math.max(prev.bottom,b.y);prev.top=Math.min(prev.top,b.y);
          a=b;return;
        }
        const seg={id,a,b,len,ux:dx/len,uy:dy/len,left:Math.min(a.x,b.x),right:Math.max(a.x,b.x),
          top:Math.min(a.y,b.y),bottom:Math.max(a.y,b.y),at:total};
        run.push(seg);total+=len;
      }
      a=b;
    };
    while(i<args.length){
      const op=args[i++];
      if(op==='M')a=take();
      else if(op==='L')add(take());
      else if(op==='H')add(point(+args[i++],a.y));
      else if(op==='V')add(point(a.x,+args[i++]));
      else if(op==='C'){
        // Only crossing curves are redrawn as a sampled path.
        const p=a,q=take(),s=take(),t=take();
        const n=Math.min(160,Math.max(24,Math.ceil(Math.hypot(t.x-p.x,t.y-p.y)/9)));
        for(let k=1;k<=n;k++){
          const u=k/n,v=1-u;
          const f=key=>v*v*v*p[key]+3*v*v*u*q[key]+3*v*u*u*s[key]+u*u*u*t[key];
          add(point(f('x'),f('y')));
        }
      }else return;
    }
    run.lengthPx=total;run.curve=d.includes('C');run.marks=[];
    for(const seg of run)all.push(seg);
  });
  all.sort((a,b)=>a.left-b.left||a.id-b.id);
  let active=[];
  const free=(seg,d,span,margin=5)=>{
    const run=runs[seg.id];
    const offset=run.curve?seg.at+d:d,length=run.curve?run.lengthPx:seg.len;
    return offset>span+margin&&length-offset>span+margin&&
      !run.marks.some(m=>Math.abs(m.center-seg.at-d)<m.span+span+4);
  };
  for(const p of all){
    active=active.filter(q=>q.right>=p.left);
    for(const q of active){
      if(q.id===p.id||q.bottom<p.top||p.bottom<q.top)continue;
      const det=p.ux*q.uy-p.uy*q.ux;
      if(Math.abs(det)<0.38)continue;
      const dx=q.a.x-p.a.x,dy=q.a.y-p.a.y;
      const a=(dx*q.uy-dy*q.ux)/det,b=(dx*p.uy-dy*p.ux)/det;
      if(a<0||b<0||a>p.len||b>q.len)continue;
      const radius=r/Math.abs(det);
      const first=Math.abs(p.ux)>Math.abs(q.ux)||(Math.abs(p.ux)===Math.abs(q.ux)&&p.id<q.id);
      const [over,x,under,y]=first?[p,a,q,b]:[q,b,p,a];
      if(!free(over,x,radius)||!free(under,y,0,3))continue;
      // Center the break on the arc itself. Near a corner, turn the arc
      // the other way so the gap never clips a bend or an attachment.
      const gap=7,preferred=over.ux>0?1:0;
      for(const sweep of [preferred,1-preferred]){
        const shift=(first?-1:1)*(sweep?1:-1)*radius/Math.sign(det);
        if(!free(under,y+shift,gap,2))continue;
        runs[over.id].marks.push({center:over.at+x,span:radius,over:true,sweep});
        runs[under.id].marks.push({center:under.at+y+shift,span:gap,over:false});
        break;
      }
    }
    active.push(p);
  }
  runs.forEach((run,id)=>{
    if(!run.marks?.length)return;
    const at=(s,d)=>[s.a.x+(d-s.at)*s.ux,s.a.y+(d-s.at)*s.uy];
    let d='M '+run[0].a.x+' '+run[0].a.y,index=0;
    for(const m of run.marks.sort((a,b)=>a.center-b.center)){
      const start=m.center-m.span,end=m.center+m.span;
      while(index+1<run.length&&run[index+1].at<start){
        const b=run[index++].b;d+=' L '+b.x+' '+b.y;
      }
      const [x,y]=at(run[index],start);
      while(index+1<run.length&&run[index+1].at<end)index++;
      const [u,v]=at(run[index],end);
      d+=' L '+x+' '+y+(m.over?' A '+m.span+' '+m.span+' 0 0 '+m.sweep+' ':' M ')+u+' '+v;
    }
    for(;index<run.length;index++)d+=' L '+run[index].b.x+' '+run[index].b.y;
    output[id]=d;
  });
  return output;
}
function drawMapJumps(svg){
  if(!lineDisplay.jumps)return;
  const paths=[...svg.querySelectorAll('path.edge,path[data-manual-link]')].filter(p=>p.style.display!=='none');
  const result=bridgePaths(paths.map(p=>p.getAttribute('d')));
  paths.forEach((p,i)=>{
    if(p.getAttribute('d')===result[i])return;
    p.setAttribute('d',result[i]);
    visibleConnections.get(p.dataset.edgeId)?.hit.setAttribute('d',result[i]);
  });
}

function mapEquipment(node){
  const reports=node.equipment_reports||[];
  if(!reports.length)return null;
  if(node.equipment_conflict)return {conflict:true};
  const best=reports.find(r=>r.origin==='Show version'&&r.model)||reports.find(r=>r.model)||reports[0];
  return {label:[best.make,best.model].filter(Boolean).join(' '),
    sources:[...new Set(reports.map(r=>r.origin))].join(', ')};
}
function mapEquipmentDetails(node){
  const info=mapEquipment(node);
  if(!info)return '';
  const detail=info.conflict?'Conflicting equipment reports. Review sources.':info.label+' · '+info.sources;
  return '<span>Make and model</span><strong>'+esc(detail)+'</strong>';
}

const technicalMap=(()=>{
  const dialog=$('technicalMap'),canvas=$('techCanvas'),scope=$('techScope'),labels=$('techLabels'),
    layout=$('techLayout'),mode=$('techHosts'),note=$('techNote'),hint=note.textContent;
  const fields=['Names','Networks','Ownership','Equipment','Addresses','Interfaces','VlanLabels','Roles','ScopeName'];
  let scene,zoom=1,width,height,svg,makeVisio,makeOffline,bundling=false;
  const folded=new Set();
  const colors=[['#086c9c','#eaf6fc'],['#137668','#e7f7f3'],['#7657a3','#f3eefe'],['#965214','#fdf2e6']];
  const shapes={
 router:'<ellipse rx="37" ry="17" cy="9" fill="#155681"/><path d="M-37 -7v16q37 26 74 0V-7" fill="#155681"/><ellipse rx="37" ry="17" cy="-7" fill="#278cc0"/><path d="M-25 -7h16m-5 -4 5 4-5 4M25 -7H9m5 -4-5 4 5 4M0 -10v-10m-5 4 5-4 5 4M0 -4V6m-5 -4 5 4 5-4" stroke="white" stroke-width="2.3" fill="none"/>',
 firewall:'<path d="M-33 -16l10 -7h55l-9 7z" fill="#f7ad70"/><path d="M23 -16l9 -7v38l-9 7z" fill="#a54725"/><rect x="-33" y="-16" width="56" height="38" rx="2" fill="#d76a38"/><path d="M-33 -4h56M-33 9h56M-15 -16v12M5 -16v12M-24 -4V9M-5 -4V9M14 -4V9M-15 9v13M5 9v13" stroke="#fff3d9" stroke-width="2" fill="none"/>',
 switch:'<path d="M-44 -6l13 -13h66l10 13z" fill="#4f95af"/><rect x="-44" y="-6" width="89" height="24" rx="4" fill="#204d6b"/><path d="M-15 -10H3l-3 -3M13 -16H-2l3 3" fill="none" stroke="#fff" stroke-width="2"/><path d="M-37 3h54M-37 10h54" stroke="#a8def4" stroke-width="4" stroke-dasharray="6 3"/><circle cx="34" cy="6" r="3" fill="#5ddac1"/>',
 server:'<path d="M-21 -21l8 -6h32l-8 6" fill="#67a99e"/><path d="M11 -21l8 -6v45l-8 6" fill="#13504d"/><rect x="-21" y="-21" width="32" height="45" rx="2" fill="#236c68"/><path d="M-16 -13H0M-16 -5H0M-16 3H0" stroke="#b9e2d9" stroke-width="3"/><circle cx="4" cy="16" r="2" fill="#71f6c8"/>',
 pc:'<path d="M-6 8H6v10l10 3v3h-32v-3l10-3z" fill="#56758b"/><rect x="-28" y="-23" width="56" height="37" rx="4" fill="#204d6b"/><rect x="-24" y="-19" width="48" height="27" rx="1.5" fill="#94d3ec"/><path d="M-24 5V-19H6z" fill="#c2e8f7"/>',
 phone:'<rect x="-16" y="-27" width="32" height="54" rx="6" fill="#205671"/><rect x="-13" y="-20" width="26" height="37" rx="2" fill="#bde5da"/><path d="M-5 -24h10" stroke="white" stroke-width="2"/><circle cy="22" r="2" fill="white"/>',
 printer:'<path d="M-17 0v-24h34V0" fill="#f6faff" stroke="#56758b" stroke-width="2"/><rect x="-26" y="-9" width="52" height="28" rx="4" fill="#305976"/><circle cx="19" cy="-2" r="2" fill="#98eef3"/><path d="M-17 8h34v17h-34z" fill="#f4faff" stroke="#56758b" stroke-width="2"/><path d="M-11 14h22m-22 5H5" stroke="#80a0b3" stroke-width="2"/>',
 laptop:'<rect x="-23" y="-18" width="46" height="32" rx="3" fill="#544976"/><path d="M-19 -14h38v24h-38z" fill="#c7bee9"/><path d="M-19 6v-20H7z" fill="#e5e0fa"/><path d="M-23 14h46l8 5v3h-62v-3z" fill="#877ab2"/><path d="M-6 18H6" stroke="#fff" stroke-width="2"/>',
 endpoint:'<rect x="-27" y="-19" width="54" height="34" rx="5" fill="#e6eff4" stroke="#526d82" stroke-width="2.5"/><path d="M0 16v7m-14 0h28" stroke="#526d82" stroke-width="3"/><circle r="3" cy="-2" fill="#526d82"/>',
 unknown:'<circle r="23" stroke="#727e91" stroke-dasharray="4 3" stroke-width="2" fill="#f4f6fa"/><text text-anchor="middle" y="9" fill="#546175" font-weight="bold" font-size="26">?</text>',
 wireless:'<circle cy="14" r="5" fill="#147696"/><path d="M-11 4Q0 -7 11 4M-20 -5Q0 -24 20 -5M-29 -14Q0 -40 29 -14" stroke="#147696" stroke-width="5" fill="none"/>'
  };
  const types={endpoint:'Generic endpoint',pc:'Workstation',laptop:'Laptop',printer:'Printer',phone:'Phone',server:'Server',wireless:'Access point',
    switch:'Switch',router:'Router',firewall:'Firewall',unknown:'Unknown'};
  const endpointKinds=['endpoint','pc','laptop','printer','phone','server','unknown'];
  let temporaryTypes=new WeakMap();
  function identifyEndpoint(n){
    const scopeId=mapNodeScope(n);
    const label=String(displayOs(n)).trim(),os=label.toLowerCase();
    const role=String(n.role||'').trim().toLowerCase();
    const hints=[role,os].filter(v=>!['','unclassified','unknown','unknown os','unknown server','none','n/a'].includes(v)).join(' ');
    const declared=scopeId&&(n.mission_special_roles||[]).some(r=>r.scope_id===scopeId&&
      (r.role_key==='directory_controller'||String(r.role_key||'').endsWith('_server')));
    const matches=[];
    if(/\b(printer|print device)\b/.test(hints))matches.push('printer');
    if(/\b(laptop|notebook|macbook)\b/.test(hints))matches.push('laptop');
    if(declared||/\bserver\b/.test(hints))matches.push('server');
    if(/\b(workstation|desktop|pc)\b/.test(role)||/\b(workstation|desktop)\b/.test(os))matches.push('pc');
    // An OS family alone cannot distinguish a server and a workstation.
    if(!matches.includes('laptop')&&!matches.includes('pc')&&
       (/\bwindows\s+(?:10|11)\b/.test(os)||(/\bmac\s?os\b/.test(os)&&!/\bserver\b/.test(os))))matches.push('pc');
    if(n.mac_conflict||n.hostname_conflict||matches.length>1)return {kind:'unknown',status:'Unknown',
      reason:n.hostname_conflict?'Hostnames disagree. Compare observation times in Evidence.':n.mac_conflict?'Multiple hardware addresses disagree. Check MAC evidence and observation times before assigning a type.':
        'Conflicting clues suggest '+matches.map(m=>types[m]).join(' and ')+'. Check the role, OS and saved evidence.'};
    if(declared)return {kind:'server',status:'Confirmed role',reason:'A server role was declared in this Network Scope.'};
    if(matches.length){
      const basis=[role&&'role “'+String(n.role).slice(0,90)+'”',os&&!['unclassified','unknown','unknown os','none','n/a'].includes(os)&&'OS “'+label.slice(0,100)+'”'].filter(Boolean);
      return {kind:matches[0],status:'Inferred',reason:'Suggested by the reported '+basis.join(' and ')+'.'};
    }
    if(!hints&&n.ip)return {kind:'endpoint',status:'Unknown',reason:'An address is known. No role or operating system identifies a device type.'};
    return {kind:'unknown',status:'Unknown',reason:'The reported role or OS is too general to identify a device type. Check the saved evidence.'};
  }
  function endpointChoice(n){
    const scopeId=mapNodeScope(n);
    if(!scopeId||n.mac_conflict||n.hostname_conflict)return temporaryTypes.get(n);
    const entry=endpointTypes.get(n.id);
    if(entry?.scope!==scopeId||entry.ip!==(n.ip||'')||!endpointKinds.includes(entry.kind))return null;
    if(entry.mac!==(n.mac||''))return null;
    return entry;
  }
  function symbol(n){
    if(n.kind!=='host')return networkDeviceType(n);
    return (endpointChoice(n)||identifyEndpoint(n)).kind;
  }
  function preset(){
    if(labels.value==='custom'){$('techFields').open=true;return}
    for(const key of fields)$('tech'+key).checked=labels.value==='detailed'||(key==='ScopeName'&&selectedScopes.length>1);
  }
  // Build a scoped projection from the staged board. Neither analyst filters
  // nor device positions are written by the presentation.
  const scopeOf=n=>mapNodeScope(n)||'unresolved';
  const isNet=n=>n.kind==='subnet'||n.kind==='subnet_group';
  function numericAddress(value){
    // The manual address field accepts arbitrary hostnames. Only display
    // literal addresses in the addresses-only view.
    const s=String(value||'').trim();
    if(/^\d{1,3}(\.\d{1,3}){3}$/.test(s)&&s.split('.').every(v=>Number(v)<=255))return s;
    if(s.includes(':')&&/^[a-f0-9:.]+$/i.test(s)){
      try{new URL('http://['+s+']/');return s}catch{}
    }
    return '';
  }
  function projectScope(id,nodes,connections,cards){
    const ids=new Map(nodes.map(n=>[n.id,n]));
    const groups=[],devices=[],edges=[],seen=new Set();
    const hostOrder=(a,b)=>String(a.ip||a.label).localeCompare(String(b.ip||b.label),'en',{numeric:true});
    for(const n of nodes){
      if(!isNet(n)){devices.push(n);continue}
      const hosts=(groupHosts.get(n.id)||[]).filter(h=>!hiddenNodeIds.has(h.id)&&!parkedNodeIds.has(h.id)
        &&scopeOf(h)===id).sort(hostOrder);
      groups.push({...n,hosts});
    }
    for(const [key,c] of cards){
      if(c.scope!==id||!Array.isArray(c.links)||ids.has(key))continue;
      const device={id:key,kind:'device',manual:true,scope_id:id,role:c.kind,label:c.device,ip:numericAddress(c.address),
        hostname:c.device||(numericAddress(c.address)?'':c.address),
        model:typeof c.model==='string'?c.model.trim():'',
        confidence:['Confirmed','Theorized'].includes(c.confidence)?c.confidence:'Unverified'};
      devices.push(device);ids.set(key,device);
      for(const l of c.links){
        const target=ids.get(l.id);
        if(target?.kind==='subnet'&&target.scope_id===c.scope&&target.network===l.network)
          edges.push({source:key,target:l.id,relation:'manual_subnet',confidence:l.confidence==='Confirmed'?'confirmed':'inferred'});
      }
    }
    // Trace steps, translations and learned addresses are not physical links.
    const allowed=new Set(['directly_connected','topology_neighbor','transit_segment','reviewed_scope_attachment','next_hop','arp_neighbor','subnet_membership']);
    for(const e of connections){
      if(!ids.has(e.source)||!ids.has(e.target)||e.source===e.target||!allowed.has(e.relation))continue;
      if(e.scope_id&&e.scope_id!==id)continue;
      if((e.connection_observations||[]).some(o=>[o.scope_id,o.source?.scope_id].some(k=>k&&k!==id)))continue;
      if(id==='unresolved'&&(ids.get(e.source).scope_id||ids.get(e.target).scope_id))continue;
      edges.push(e);
    }
    for(const g of groups)for(const h of g.hosts)seen.add(h.id);
    return {id,devices,groups,edges,count:seen.size};
  }

  // Partition once by retained identity. Never infer a join from a shared address.
  function project(){
    const staged=stagedMapView(parkingView),owners=new Map(),attachments=[],byId=new Map();
    const buckets=new Map(selectedScopes.map(id=>[id,{nodes:[],edges:[],cards:[]}]));
    for(const n of staged.nodes){
      const id=scopeOf(n);
      if(n.kind==='host'||!buckets.has(id))continue;
      buckets.get(id).nodes.push(n);owners.set(n.id,id);byId.set(n.id,n);
    }
    for(const [key,c] of manualDevices)buckets.get(c.scope)?.cards.push([key,c]);
    for(const e of staged.edges){
      const from=owners.get(e.source),to=owners.get(e.target);
      if(!from||!to)continue;
      if(from===to)buckets.get(from).edges.push(e);
      else if(e.relation==='reviewed_scope_attachment'&&e.confidence==='reviewed'&&
          e.traffic_url?.startsWith('/network-map/traffic?')&&to!=='unresolved'&&
          byId.get(e.source).capture_scope_ids?.includes(to)&&byId.get(e.target).kind==='subnet')
        attachments.push(e);
    }
    const parts=Array.from(buckets,([id,b])=>projectScope(id,b.nodes,b.edges,b.cards));
    if(parts.length===1)return parts[0];
    return {parts,attachments,owners,devices:parts.flatMap(p=>p.devices),groups:parts.flatMap(p=>p.groups),
      edges:parts.flatMap(p=>p.edges).concat(attachments),count:parts.reduce((total,p)=>total+p.count,0)};
  }

  function arrangeScope({devices,groups,edges},web,showing){
    const adj=new Map([...devices,...groups].map(n=>[n.id,new Set()]));
    for(const e of edges){
      adj.get(e.source).add(e.target);adj.get(e.target).add(e.source);
    }
    const degree=n=>adj.get(n.id).size;
    const ordered=[...devices].sort((a,b)=>degree(b)-degree(a));
    const boxes=new Map(),members=[];
    const place=(n,x,y,index=0)=>{
      const net=isNet(n);
      const box={n,x,y,w:net?218:n.kind==='host'?166:196,h:net?72:128,index};
      boxes.set(n.id,box);
      return box;
    };
    const hosts=g=>folded.has(g.id)?[]:g.hosts;
    const panels=$('techBoxes').checked;
    const measure=g=>{
      const count=hosts(g).length;
      const cols=Math.max(1,Math.ceil(Math.sqrt(count)));
      return {cols,w:Math.max(244,cols*174+24),h:count?Math.ceil(count/cols)*133+82:72};
    };
    function panel(g,x,y,index){
      const {cols,w,h}=measure(g);
      Object.assign(place(g,x,y,index),{w,h,panel:true});
      const items=orderedHosts(g,hosts(g));
      items.forEach((n,j)=>{
        const row=Math.floor(j/cols),count=Math.min(cols,items.length-row*cols);
        const hx=x+(j%cols-(count-1)/2)*174,hy=y-h/2+140+row*133;
        if(!boxes.has(n.id))place(n,hx,hy,index).parent=g.id;
      });
    }
    const positions=new Map();
    const sortGroups=()=>[...groups].sort((a,b)=>{
      const rank=n=>Math.min(Infinity,...Array.from(adj.get(n.id),id=>positions.get(id)??Infinity));
      return (rank(a)-rank(b))||degree(b)-degree(a);
    });
    const member=(h,x,y,g,index)=>{
      if(!boxes.has(h.id))place(h,x,y,index);
      if(g.kind==='subnet')members.push({source:g.id,target:h.id,relation:'subnet_membership'});
    };
    if(web){
      const all=[...devices,...groups],sizes=new Map(devices.map(n=>[n.id,{w:196,h:128}]));
      const layoutEdges=[...edges];
      for(const g of groups){
        sizes.set(g.id,panels?measure(g):{w:218,h:72});
        if(!panels)for(const h of orderedHosts(g,hosts(g))){
          if(!sizes.has(h.id)){all.push(h);sizes.set(h.id,{w:166,h:128})}
          layoutEdges.push({source:g.id,target:h.id});
        }
      }
      const anchors=wanGatewayIdsForView({nodes:devices});
      const centers=spiderCenters(all,layoutEdges,sizes,anchors,wanGatewayPresentation==='top'&&anchors.length>0);
      for(const n of devices){
        const {x,y}=centers.get(n.id);place(n,x,y);
      }
      groups.forEach((g,i)=>{
        const {x,y}=centers.get(g.id);
        if(panels){panel(g,x,y,i);return}
        place(g,x,y,i);
        for(const h of hosts(g)){
          const p=centers.get(h.id);member(h,p.x,p.y,g,i);
        }
      });
    }else{
      let y=0;
      const tiers=[[],[],[]];
      for(const n of ordered){
        const kind=symbol(n);
        tiers[n.kind==='gateway'||externalWanGatewayIds.has(n.id)?0:
          ['router','firewall'].includes(kind)?1:2].push(n);
      }
      const columnWidth=g=>panels?measure(g).w+24:Math.max(256,Math.min(5,hosts(g).length)*178+32);
      const sortedWidths=groups.map(columnWidth);
      const span=sortedWidths.reduce((a,b)=>a+b,0);
      for(const tier of tiers){
        if(!tier.length)continue;
        const pitch=Math.min(365,Math.max(248,span/tier.length));
        tier.forEach((n,i)=>{
          const x=(i-(tier.length-1)/2)*pitch;
          positions.set(n.id,x);place(n,x,y);
        });
        y+=206;
      }
      let cursor=-span/2;
      sortGroups().forEach((g,i)=>{
        const items=hosts(g),cols=Math.min(5,items.length),w=columnWidth(g);
        const x=cursor+w/2;
        cursor+=w;
        if(panels){panel(g,x,y-36+measure(g).h/2,i);return}
        place(g,x,y,i);
        items.forEach((h,j)=>{
          const row=Math.floor(j/cols),count=Math.min(cols,items.length-row*cols);
          member(h,x+(j%cols-(count-1)/2)*178,y+180+row*163,g,i);
        });
      });
    }
    const list=[...boxes.values()];
    let left=Infinity,top=Infinity,right=-Infinity,bottom=-Infinity;
    for(const b of list){
      const delta=editing.moves.get(b.parent||b.n.id);
      if(delta){b.x+=delta.x;b.y+=delta.y}
      if(!showing(b.n.id))continue;
      left=Math.min(left,b.x-b.w/2);right=Math.max(right,b.x+b.w/2);
      top=Math.min(top,b.y-b.h/2);bottom=Math.max(bottom,b.y+b.h/2);
    }
    if(!Number.isFinite(left))left=top=right=bottom=0;
    return {boxes,links:[...edges,...members],left,right,top,bottom};
  }
  function arrange(web,showing){
    if(scene.parts){
      // Fit independent diagrams into labeled regions. Local moves can resize
      // a region, never move an object into another scope.
      const regions=scene.parts.map(part=>{
        const area=arrangeScope(part,web,showing);
        return {...area,id:part.id,w:Math.max(380,area.right-area.left+104),h:Math.max(240,area.bottom-area.top+132)};
      });
      const columns=Math.max(1,Math.ceil(Math.sqrt(regions.length)));
      const boxes=new Map(),links=[...scene.attachments];
      let y=86;
      width=1140;
      for(let i=0;i<regions.length;i+=columns){
        const row=regions.slice(i,i+columns);
        let x=32;
        for(const region of row){
          region.x=x;region.y=y;
          x+=region.w+26;
        }
        width=Math.max(width,x+6);
        y+=Math.max(...row.map(r=>r.h))+24;
      }
      height=y+78;
      for(const r of regions){
        for(const [id,b] of r.boxes){
          b.x+=Math.round(r.x+(r.w-r.left-r.right)/2);
          b.y+=Math.round(r.y+(r.h+34-r.top-r.bottom)/2);
          boxes.set(id,b);
        }
        for(const e of r.links)links.push(e);
      }
      diagramBoxes=boxes;origin={x:0,y:0};
      return {boxes,links,regions};
    }
    const {boxes,links,left,right,top,bottom}=arrangeScope(scene,web,showing);
    diagramBoxes=boxes;
    width=Math.max(1140,right-left+100);
    height=Math.max(540,bottom-top+214);
    origin={x:Math.round((width-right-left)/2),y:Math.round((height-top-bottom)/2)};
    for(const b of boxes.values()){
      b.x=Math.round(b.x+origin.x);b.y=Math.round(b.y+origin.y);
    }
    return {boxes,links,regions:[]};
  }

  // Allocate the two ends independently. Order connections by the bearing
  // of the peer, with input order breaking ties for reciprocal links.
  function technicalPorts(boxes,links,web,gap){
    const ports=links.map(()=>[]),sides=new Map();
    links.forEach(({source,target},i)=>{
      const pair=[boxes.get(source),boxes.get(target)];
      for(const [end,box] of pair.entries()){
        const other=pair[1-end],net=isNet(box.n);
        const dx=other.x-box.x,dy=other.y-box.y;
        const vertical=web?(!dx||(!net&&Math.abs(dy)>Math.abs(dx))):!!dy;
        const sign=Math.sign(vertical?dy:dx)||1;
        const side=(vertical?'y':'x')+sign;
        if(!sides.has(box))sides.set(box,new Map());
        const lanes=sides.get(box);
        if(!lanes.has(side))lanes.set(side,[]);
        lanes.get(side).push({i,end,vertical,sign,
          bearing:vertical?dx/Math.max(1,Math.abs(dy)):dy/Math.max(1,Math.abs(dx))});
      }
    });
    for(const [box,lanes] of sides){
      const net=isNet(box.n);
      const reach=net?0:({switch:34,router:28,firewall:22}[symbol(box.n)]||18);
      for(const group of lanes.values()){
        const {vertical,sign}=group[0],count=group.length;
        const room=net?(vertical?box.w:box.h)/2-14:vertical?reach:14;
        const step=Math.min(gap,2*room/Math.max(1,count-1));
        group.sort((a,b)=>a.bearing-b.bearing||a.i-b.i);
        group.forEach(({i,end,bearing},rank)=>{
          let offset=(rank-(count-1)/2)*step;
          // Keep opposing diagonals off the same vertical track.
          if(count===1&&!net&&!web&&vertical)
            offset=Math.sign(bearing)*(end?-1:1)*Math.min(reach,gap*.75);
          const x=box.x+(vertical?offset:net?sign*box.w/2:0);
          const y=box.y-(net?0:32)+(vertical?(net?sign*box.h/2:0):offset);
          ports[i][end]=[x,y];
        });
      }
    }
    return ports;
  }

  // Connect to the icon itself under its fill. Never terminate at the
  // invisible selection bounds, which include the label and its padding.
  function linkPaths(boxes,links,web,gap){
    const prior=[],routes=[],obstacles=[...boxes.values()].filter(b=>b.n.kind!=='host');
    const ports=technicalPorts(boxes,links,web,gap);
    const groups=new Map();
    const bundles=links.map(({source,target},i)=>{
      const key=JSON.stringify([source,target].sort());
      if(!groups.has(key))groups.set(key,[]);
      const group=groups.get(key);
      group.push(i);
      return {group,rank:group.length-1};
    });
    const sub=(a,b)=>[a[0]-b[0],a[1]-b[1]];
    const cross=(a,b)=>a[0]*b[1]-a[1]*b[0];
    function cuts(a,b,box){
      let lo=0,hi=1;
      for(const i of [0,1]){
        const center=i?box.y:box.x,half=(i?box.h:box.w)/2+4;
        const delta=b[i]-a[i],v=center-a[i];
        if(!delta){if(Math.abs(v)>half)return false;continue}
        lo=Math.max(lo,(v-Math.sign(delta)*half)/delta);
        hi=Math.min(hi,(v+Math.sign(delta)*half)/delta);
      }
      return lo<=hi;
    }
    function penalty(a,b,c,d){
      if(Math.max(a[0],b[0])+gap<Math.min(c[0],d[0])||Math.max(c[0],d[0])+gap<Math.min(a[0],b[0])||
         Math.max(a[1],b[1])+gap<Math.min(c[1],d[1])||Math.max(c[1],d[1])+gap<Math.min(a[1],b[1]))return 0;
      const v=sub(b,a),w=sub(d,c),u=sub(c,a),det=cross(v,w);
      if(!det){
        const distance=Math.abs(cross(u,v))/(Math.hypot(...v)||1);
        if(distance>=gap)return 0;
        const i=Math.abs(v[0])>Math.abs(v[1])?0:1;
        const overlap=Math.min(Math.max(a[i],b[i]),Math.max(c[i],d[i]))-
          Math.max(Math.min(a[i],b[i]),Math.min(c[i],d[i]));
        if(overlap<=12)return 0;
        if(distance<3)return 1400+overlap;
        // A close parallel run costs more than another bend but less
        // than a crossing. Short, constrained exits can still fit.
        return Math.min(540,overlap*3)*(1-distance/gap);
      }
      const s=cross(u,w)/det,t=cross(u,v)/det;
      if(s<0||s>1||t<0||t>1)return 0;
      if((s===0||s===1)&&(t===0||t===1))return 0;
      return s===0||s===1||t===0||t===1?1100:700;
    }
    // Reserve constrained same-tier paths before routing across tiers.
    // Keep paint order and report identity independent of route order.
    const priority=e=>{
      const a=boxes.get(e.source),b=boxes.get(e.target);
      return isNet(a.n)||isNet(b.n)?2:a.y===b.y?0:1;
    };
    const order=links.map((e,i)=>({e,i,rank:priority(e)})).sort((a,b)=>a.rank-b.rank);
    for(const {e,i} of order){
      const a=boxes.get(e.source),b=boxes.get(e.target);
      const [start,end]=ports[i];
      const [x,y]=start,[u,v]=end;
      const dx=u-x,dy=v-y;
      let best=[start,end],score=Infinity;
      if(b.n.kind==='host'){
        if(web&&Math.abs(dx)>304){
          const lane=b.y-70,k=x+Math.sign(dx)*24;
          best=[start,[k,y],[k,lane],[u,lane],end];
        }else if(!web&&dy>210){
          best=[start,[u+86,y+32],[u+86,v-48],[u,v-48],end];
        }
      }else{
        const options=[];
        const mx=(x+u)/2,my=(y+v)/2;
        // Parallel cables can be closer at the icon than in the open
        // corridor. Stagger bends so outside cables turn first.
        const {group,rank}=bundles[i];
        let spread=null;
        if(group.length>1&&!isNet(a.n)&&!isNet(b.n)){
          const vertical=a.x===b.x,horizontal=a.y===b.y;
          const span=vertical?Math.abs(dy):Math.abs(dx);
          if((vertical||horizontal)&&span>=160){
            const fan=rank-(group.length-1)/2;
            const step=Math.min(gap,136/(group.length-1));
            const lane=(vertical?a.x:a.y-32)+fan*step;
            const inset=(vertical?36:52)+Math.min(rank,group.length-1-rank)*Math.min(10,(span-130)/group.length);
            const reach=Math.sign(vertical?dy:dx)*inset;
            if(vertical&&lane!==x&&lane!==u){
              spread=[start,[x,y+reach],[lane,y+reach],[lane,v-reach],[u,v-reach],end];
            }else if(horizontal&&lane!==y&&lane!==v){
              spread=[start,[x+reach,y],[x+reach,lane],[u-reach,lane],[u-reach,v],end];
            }
            if(spread)options.push(spread);
          }
        }
        if(web||!dx||!dy)options.push([start,end]);
        if(dx&&dy){
          options.push([start,[x,v],end],[start,[u,y],end]);
          options.push([start,[x,my],[u,my],end],[start,[mx,y],[mx,v],end]);
        }
        // Give shared corridors distinct tracks on either side of center.
        if(dx&&dy)for(const shift of [-gap,gap,-gap*2,gap*2]){
          if(Math.abs(dy)/2>Math.abs(shift)+28)
            options.push([start,[x,my+shift],[u,my+shift],end]);
          if(Math.abs(dx)/2>Math.abs(shift)+44)
            options.push([start,[mx+shift,y],[mx+shift,v],end]);
        }
        const blocks=obstacles.filter(o=>o!==a&&o!==b);
        for(const box of blocks){
          if(options.length>=25)break;
          if(!cuts(start,end,box))continue;
          for(const sign of [-1,1]){
            const xx=box.x+sign*(box.w/2+22),yy=box.y+sign*(box.h/2+22);
            options.push([start,[xx,y],[xx,v],end],[start,[x,yy],[u,yy],end]);
          }
        }
        for(const pts of options){
          const segs=pts.slice(1).map((p,i)=>[pts[i],p]);
          let cost=pts===spread?0:segs.length*30;
          if(spread&&pts!==spread)cost+=200;
          for(const [p,q] of segs){
            if(cost>=score)break;
            cost+=Math.hypot(...sub(q,p));
            if(blocks.some(o=>cuts(p,q,o)))cost+=100000;
            for(const [c,d] of prior){
              if(cost>=score)break;
              cost+=penalty(p,q,c,d);
            }
          }
          // Approach a subnet from the outside, never across its contents.
          for(const [box,p] of [[a,pts[1]],[b,pts.at(-2)]]){
            if(!isNet(box.n))continue;
            const contact=box===a?start:end;
            if(Math.abs(contact[0]-box.x)===box.w/2
              ? (p[0]-contact[0])*(contact[0]-box.x)<=0
              : (p[1]-contact[1])*(contact[1]-box.y)<=0)cost+=50000;
          }
          if(cost<score){score=cost;best=pts}
        }
        for(let i=1;i<best.length;i++)prior.push([best[i-1],best[i]]);
      }
      routes[i]='M '+best.map(p=>p.join(' ')).join(' L ');
    }
    return routes;
  }

  const pen=document.createElement('canvas').getContext('2d');
  function text(parent,x,y,value,size=15,weight=500,color='#244257',limit=185,anchor='middle'){
    if(!value)return;
    const node=svgEl('text',{x,y,fill:color,'font-family':'Arial, sans-serif','font-size':size,
      'font-weight':weight,'text-anchor':anchor});
    pen.font=weight+' '+size+'px Arial';
    let str=String(value);
    if(pen.measureText(str).width>limit){
      if(pen.measureText(str).width>limit*1.4){
        str=str.slice(0,80);
        while(str.length&&pen.measureText(str+'…').width>limit*1.4)str=str.slice(0,-1);
        str+='…';
      }
      node.setAttribute('textLength',limit);
      node.setAttribute('lengthAdjust','spacingAndGlyphs');
    }
    node.textContent=str;parent.append(node);
  }
  function regionName(n){
    const id=scopeOf(n);
    return mapDisplayScopes.get(id)||'Unresolved';
  }
  function action(g,label,fn){
    g.setAttribute('role','button');g.setAttribute('aria-label',label);
    g.setAttribute('tabindex',0);g.onclick=fn;
    g.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();fn()}};
  }
  function render(focus,retain=false){
    const prior=origin;
    chooseEditing();
    const web=layout.value==='web',flags=Object.fromEntries(fields.map(k=>[k,$('tech'+k).checked]));
    const unresolved=scope.value==='unresolved',logical=$('techLogical').checked;
    const inferred=e=>unresolved||scene.owners?.get(e.source)==='unresolved'||e.relation==='reviewed_scope_attachment'||(reviewStyle(e)?reviewStyle(e).dash!=='none':
      e.confidence!=='confirmed'||['next_hop','arp_neighbor','transit_segment'].includes(e.relation));
    const included=e=>logical||e.relation==='manual_subnet'||e.relation==='subnet_membership'||!inferred(e);
    const lens=vlanFocus.prepare(vlanFocus.tech,scope.value,[...scene.devices,...scene.groups],scene.edges.filter(included),scene.groups);
    const showing=id=>lens.dim||lens.visible(id);
    const {boxes,links:allLinks,regions}=arrange(web,showing);
    // Keep a reviewed transit long enough to match its independently
    // identified neighbor. Hiding logical lines must not erase a dispute.
    const eligible=allLinks.filter(e=>(included(e)||(!lens.active&&e.link_review))&&
      (!lens.selected||lens.dim||lens.styles.has(e)));
    const links=lens.active?eligible:consolidateMapLinks(eligible,[...scene.devices,...scene.groups])
      .filter(e=>included(e)||e.relation==='topology_neighbor');
    svg=svgEl('svg',{viewBox:'0 0 '+width+' '+height,width,height,'aria-label':'Technical topology'});
    const rect=(x,y,w,h,fill,attrs={})=>svgEl('rect',{x,y,width:w,height:h,fill,...attrs});
    svg.append(rect(0,0,width,height,'#fff'));
    const headers=[];
    regions.forEach((r,i)=>{
      const [ink,fill]=colors[i%colors.length];
      svg.append(rect(r.x,r.y,r.w,r.h,'#fff',{rx:16,stroke:ink,'stroke-width':2,'data-scope-region':r.id}));
      const label=mapDisplayScopes.get(r.id)||'Unresolved';
      const header=svgEl('g',{'aria-label':label});
      header.append(rect(r.x+8,r.y+8,r.w-16,38,fill,{rx:9}));
      text(header,r.x+24,r.y+34,(i+1)+'  ·  '+label,20,700,ink,r.w-52,'start');
      headers.push(header);
    });
    const count=lens.selected?'VLAN '+lens.selected+' · '+lens.styles.size+' connections':scene.devices.length+' network devices   ·   '+scene.groups.length+' groups   ·   '+scene.count+' endpoints';
    const title=regions.length?regions.length+' scope areas':flags.ScopeName&&scope.selectedOptions.length?scope.selectedOptions[0].textContent:'Technical topology';
    text(svg,36,37,title,23,700,'#183449',width-568,'start');
    text(svg,width-36,36,count,16,600,'#2d5369',475,'end');
    text(svg,36,61,layout.selectedOptions[0].textContent+'  /  '+labels.selectedOptions[0].textContent+
      (unresolved?'  /  Unresolved scope':'')+(logical?'':'  /  Logical links hidden'),15,500,'#536a7e',620,'start');
    const obstacles=[...boxes.values()].filter(b=>showing(b.n.id)&&!b.parent)
      .map(b=>[b.x-b.w/2,b.y-b.h/2,b.x+b.w/2,b.y+b.h/2,b.n.id]);
    for(const r of regions)obstacles.push([r.x+8,r.y+8,r.x+r.w-8,r.y+46,null]);
    const detour=routeAroundBoxes(obstacles,width,height,70,76);
    const paths=linkPaths(boxes,links,web,Number($('techSpacing').value)).map((d,i)=>
      detour(d,links[i].source,links[i].target)?.path||d);
    const draw=$('techJumps').checked?bridgePaths(paths,10):paths;
    const edge=(d,color,dash='none')=>svg.appendChild(svgEl('path',{d,fill:'none',stroke:color,
      'stroke-width':2.3,'stroke-linecap':'round','stroke-linejoin':'round','stroke-dasharray':dash}));
    const ports=mapEvidenceIndex().ports;
    const captions=[],drawnLinks=[],reviewKeys=new Map();
    reviewPaths.clear();
    makeVisio=makeOffline=null;
    links.forEach((e,i)=>{
      const a=boxes.get(e.source),b=boxes.get(e.target);
      const member=e.relation==='subnet_membership',manual=e.relation==='manual_subnet';
      const uncertain=inferred(e);
      const vlanStyle=lens.styles.get(e);
      const review=lens.active?null:reviewStyle(e);
      if(review&&!review.compact)reviewKeys.set(review.label,review);
      const color=vlanStyle?vlanStyle.stroke:review?review.ink:member?colors[(isNet(a.n)?a.index:b.index)%colors.length][0]:manual?'#95570a':uncertain?'#875189':'#425e75';
      const path=edge(draw[i],color,vlanStyle?vlanStyle.dash:review?review.dash:member?'5 6':uncertain?'11 6':'none');
      const layer=member?'Membership':manual?'Manual':review?.label||(uncertain?'Logical':'Confirmed');
      const drawn={path,source:e.source,target:e.target,points:paths[i],review,edge:e,layer};
      drawnLinks.push(drawn);
      if(vlanStyle){
        path.setAttribute('stroke-width',vlanStyle.trunk?5:3);
        path.setAttribute('stroke-linecap','butt');
        const inspect=()=>{
          const pane=vlanFocus.tech;
          pane.panel.open=true;
          pane.status.textContent=vlanStyle.title+' · '+vlanFocus.summary(vlanStyle.pair).replace('\n',' / ');
        };
        action(path,vlanStyle.title+' · inspect VLAN evidence',inspect);
        path.style.cursor='pointer';
      }else if(lens.active){
        path.setAttribute('stroke','#94a3b0');path.setAttribute('stroke-dasharray','2 7');
        path.setAttribute('opacity',lens.selected ? .12 : .55);return;
      }
      const transit=reviewTransit(e);
      if(e.relation==='reviewed_scope_attachment'&&e.traffic_url?.startsWith('/network-map/traffic?')){
        action(path,'Inspect reviewed sensor placement',()=>inspectLink(e,path));
        path.style.cursor='pointer';
      }
      if(e.linkEvidence||transit){
        reviewPaths.set(transit?.link_review.link_key||e.id,{edge:e,path});
        // A wider pointer target keeps a dashed link selectable when zoomed out.
        const hit=svgEl('path',{d:draw[i],fill:'none',stroke:'transparent','stroke-width':14,
          'vector-effect':'non-scaling-stroke',class:'tech-link-hit','aria-hidden':'true'});
        hit.style.cursor='pointer';hit.onclick=()=>inspectLink(e,path);
        svg.insertBefore(hit,path);
        action(path,'Inspect connection evidence ('+(e.linkEvidence?.length||1)+')',hit.onclick);
        path.style.cursor='pointer';
      }
      if(member)return;
      const parts=[];
      if(e.relation==='reviewed_scope_attachment')parts.push('Sensor placement');
      if(manual)parts.push(uncertain?'Manual · Theorized':'Manual · Confirmed');
      if(flags.Interfaces||flags.VlanLabels){
        const reports=e.connection_observations||[];
        const port=side=>{
          const confirmed=connectionPort(e,side,ports);
          const reported=reportedConnectionInterface(reports,side).name;
          if(reports.some(o=>o[side+'_interface'])&&!reported)return null;
          if(confirmed&&scopeOf(confirmed)===scopeOf(boxes.get(e[side]).n)){
            if(reported&&confirmed.interface&&confirmed.interface!==reported)return null;
            return confirmed.interface||reported;
          }
          return reported;
        };
        const src=port('source'),dst=port('target');
        const vlans=new Set(reports.map(o=>String(o.vlan_id??'')));
        if(e.vlan_id!=null)vlans.add(String(e.vlan_id));
        const vlan=vlans.size===1?[...vlans][0]:null;
        const names=[src,dst].filter(n=>n&&(flags.VlanLabels||!/\b(?:vlan|vlanif|irb|bvi)\s*[.:\-]?\d/i.test(n)));
        if(flags.Interfaces&&names.length)parts.push(names.join(' ↔ '));
        if(flags.VlanLabels&&vlan&&/^[0-9]{1,4}$/.test(vlan))parts.push('VLAN '+vlan);
      }
      if(vlanStyle)parts.splice(0,parts.length,lens.selected?vlanStyle.title.replace('VLAN '+lens.selected+' · ',''):vlanStyle.title);
      if(review&&!review.compact)parts.unshift(review.detail);
      if(parts.length)captions.push({path,drawn,label:parts.join(' · '),color,trunk:vlanStyle?.trunk});
    });
    const emptyFocus=lens.selected&&!lens.included.size&&!lens.dim;
    if(!boxes.size||emptyFocus)text(svg,width/2,height/2,emptyFocus?'No matching VLAN connections':'No placed objects in this scope',19,600,'#51657b',620);
    const occupied=[...boxes.values(),...regions.map(r=>({x:r.x+r.w/2,y:r.y+27,w:r.w-16,h:38}))];
    for(const d of draw)if(d.includes(' A ')){
      for(const m of d.matchAll(/L ([\d.e+-]+) ([\d.e+-]+) A [\d.e+-]+ [\d.e+-]+ 0 0 [01] ([\d.e+-]+) ([\d.e+-]+)/gi))
        occupied.push({x:(+m[1]+ +m[3])/2,y:(+m[2]+ +m[4])/2,w:42,h:42});
    }
    for(const {path,drawn,label,color,trunk} of captions){
      const length=path.getTotalLength();
      placement:for(const caption of trunk?[label,'TRUNK']:drawn.review&&!drawn.review.compact?[label,drawn.review.detail,drawn.review.label]:[label]){
        const w=Math.min(drawn.review?278:176,16+caption.length*7.5);
        for(const ratio of [.5,.33,.67,.16,.84,.25,.75,.41,.59]){
          const p=path.getPointAtLength(length*ratio);
          if(occupied.some(b=>Math.abs(b.x-p.x)<(b.w+w)/2+3&&Math.abs(b.y-p.y)<b.h/2+11))continue;
          occupied.push({x:p.x,y:p.y,w,h:20});
          svg.append(rect(p.x-w/2,p.y-10,w,20,'#fff',{rx:4}));
          text(svg,p.x,p.y+5,caption,14,600,color,w-6);
          drawn.caption={at:[p.x,p.y],text:svg.lastElementChild.textContent};
          drawn.label=svg.lastElementChild;
          if(path.onclick&&!trunk)for(const el of [svg.lastElementChild,svg.lastElementChild.previousElementSibling]){
            el.style.cursor='pointer';el.onclick=path.onclick;
          }
          break placement;
        }
      }
    }
    const serial=new Map();
    let target;
    for(const {n,x,y,w,h,index,panel} of boxes.values()){
      if(!showing(n.id))continue;
      const g=svgEl('g',{transform:'translate('+x+' '+y+')'});
      if(!lens.visible(n.id))g.setAttribute('opacity',.13);
      const box=boxes.get(n.id);
      box.element=g;elements.set(g,box);
      if(current?.id===n.id)g.classList.add('tech-selected');
      svg.append(g);
      if(isNet(n)){
        const tint=lens.tint(n.id);
        const [color,fill]=tint?[tint,tint+'18']:lens.active?['#506476','#eef2f6']:colors[index%colors.length],hidden=folded.has(n.id);
        const name=n.kind==='subnet_group'?'Unmapped hosts':'Subnet '+(index+1);
        const frame=panel&&!hidden&&n.hosts.length>0;
        const cidr=flags.Addresses&&n.network;
        const raw=String(n.saved_network_name||'').trim();
        const saved=n.network&&raw.endsWith(' · '+n.network)?raw.slice(0,-n.network.length-3).trim():raw;
        // Saved names can include the range, especially for suggested networks.
        const safe=flags.Addresses||!/(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{0,4}:){2}/i.test(saved);
        const networkName=flags.Networks&&safe&&saved&&saved!==n.network?saved:'';
        const title=networkName||cidr||name;
        const split=networkName&&cidr;
        const hostCount=lens.selected?n.hosts.filter(h=>lens.visible(h.id)).length:n.hosts.length;
        const owner=flags.Ownership&&n.ownership?ownershipLabel(n.ownership)+(n.ownership.exceptions?' (exceptions)':'')+' · ':'';
        const amount=owner+(tint?'VLAN '+[...lens.markers.get(n.id)][0]+' · ':'')+hostCount+' endpoint'+(hostCount===1?'':'s')+(hidden?' · grouped':'');
        g.append(rect(-w/2,-h/2,w,h,fill,{rx:12,stroke:color,'stroke-width':1.6,
          'stroke-dasharray':n.kind==='subnet_group'?'6 6':'none'}));
        const header=-h/2;
        if(frame){
          g.append(rect(-w/2+1,header+1,w-2,59,'#ffffff',{rx:11,'fill-opacity':.6}));
          g.append(svgEl('path',{d:'M '+(-w/2)+' '+(header+60)+' h '+w,stroke:color,'stroke-opacity':.42}));
        }
        if(split){
          const first=frame?header+18:-15;
          text(g,0,first,networkName,16,700,color,w-18);
          text(g,0,first+18,cidr,15,500,color,w-18);
          text(g,0,first+36,amount,13,500,tint?'#27455d':color,w-18);
        }else if(frame){
          text(g,0,header+25,title,18,700,color,w-20);
          text(g,0,header+46,amount,14,500,tint?'#27455d':color,w-20);
        }else{
          text(g,0,-5,title,17,700,color,w-14);
          text(g,0,18,amount,14,500,color);
        }
        if(n.hosts.length){
          g.setAttribute('aria-expanded',String(!hidden));
          action(g,(scene.parts?regionName(n)+' · ':'')+(hidden?'Expand ':'Collapse ')+title,()=>toggleBranch(box));
        }
        if(n.id===focus)target=g;
        continue;
      }
      const kind=symbol(n);
      const type=kind==='unknown'&&n.kind!=='host'?'Network device':types[kind];
      const number=(serial.get(type)||0)+1;serial.set(type,number);
      const alias=type+' '+number;
      const candidate=n.hostname||(n.manual?n.label:null);
      const name=flags.Names&&(!numericAddress(candidate)||flags.Addresses)&&candidate;
      const address=flags.Addresses&&numericAddress(n.ip||n.address||n.addresses?.[0]);
      const roles=flags.Roles?[...new Set((n.mission_special_roles||[]).filter(r=>r.scope_id===mapNodeScope(n)&&r.scope_id).map(r=>r.role_label))]:[];
      const provenance=n.manual?'Manual · '+n.confidence:n.kind==='host'?'':networkDeviceEvidence(n)==='inferred'?'Inferred':'';
      g.append(rect(-w/2,-h/2,w,h,'transparent',{rx:10,stroke:'none'}));
      const icon=svgEl('g',{transform:'translate(0 -32)'});
      icon.innerHTML=shapes[kind];g.append(icon);
      if(lens.tint(n.id))g.append(svgEl('circle',{cx:36,cy:-49,r:7,fill:lens.tint(n.id)}));
      const equipment=flags.Equipment&&(n.manual?n.model:mapEquipment(n)?.label);
      const second=address||provenance;
      const third=[address&&provenance,roles.join(' + ')].filter(Boolean).join(' · ');
      const rows=[[name||alias,17,700,'#193249'],[equipment,14,600,'#365874'],
        [second,15,500,'#45647c'],[third,13,600,n.manual?'#914f10':'#166d68']].filter(row=>row[0]);
      // Fit all four labels under the icon without shifting the connection points.
      rows.forEach(([value,size,weight,color],i)=>{
        const baseline=rows.length===4?[10,26,42,57][i]:[16,36,55][i];
        text(g,0,baseline,value,size,weight,color,w-6);
      });
      for(const label of g.querySelectorAll(':scope > text')){
        label.setAttribute('stroke',n.kind==='host'&&$('techBoxes').checked?colors[index%colors.length][1]:'#fff');
        label.setAttribute('stroke-width','5');label.setAttribute('paint-order','stroke');
      }
      globalThis.NCTQuick?.bind(g,n.ip,mapNodeScope(n),mapDisplayScopes.get(n.scope_id));
      action(g,(scene.parts?regionName(n)+' · ':'')+'Inspect '+(name||alias)+' on Map',()=>inspect(n));
    }
    for(const header of headers)svg.append(header);
    // Keep the key separate from the network drawing.
    const beforeLegend=svg.lastElementChild;
    const y=height-39;
    edge('M 35 '+(y-31)+' H '+(width-35),'#dce4eb');
    const keyItems=lens.active?[[36,'#177d7a','none','Verified'],[202,'#177d7a','11 8','Configured'],
      [400,'#d74242','12 7 2 7','Blocked or mismatch'],[660,'#798697','3 7','Incomplete or learned']]:
      [[36,'#425e75','none','Confirmed'],[212,'#875189','11 6','Inferred or logical'],
      [456,'#137668','5 6','Subnet membership'],[717,'#95570a','none','Manual']];
    for(const [x,color,dash,label] of keyItems){
      if(!logical&&label==='Inferred or logical')continue;
      if(label==='Subnet membership'&&$('techBoxes').checked){
        svg.append(rect(x,y-9,36,18,'#e7f7f3',{rx:4,stroke:color,'stroke-width':1.5}));
        if(links.some(e=>e.relation==='subnet_membership'))edge('M '+(x+5)+' '+y+' h 26',color,'5 6');
      }else edge('M '+x+' '+y+' h 36',color,dash);
      text(svg,x+47,y+5,label,15,500,'#51657b',180,'start');
    }
    if($('techJumps').checked){
      edge('M 920 '+(y-20)+' v 7 M 920 '+(y-3)+' v 17 M 898 '+y+' h 14 a 8 8 0 0 1 16 0 h 14','#425e75');
      text(svg,953,y+5,'No connection',15,500,'#51657b',170,'start');
    }
    let keyX=36;
    for(const {label,ink,dash} of reviewKeys.values()){
      edge('M '+keyX+' '+(y+24)+' h 36',ink,dash);
      text(svg,keyX+47,y+29,label,14,600,ink,170,'start');
      keyX+=230;
    }
    canvas.replaceChildren(svg);
    // A dimmed link gives context on the main canvas. Never highlight it
    // as part of a selected VLAN in the overview.
    overviewLinks=lens.selected&&lens.dim?links.filter(e=>lens.styles.has(e)):links;
    drawOverview();
    if(linkPath||current&&!boxes.get(current.id)?.element)dismiss();
    if(retain&&prior){xPan+=(prior.x-origin.x)*zoom;yPan+=(prior.y-origin.y)*zoom;paint()}
    else fit();
    $('techStatus').textContent=count;
    note.textContent=lens.selected?vlanFocus.tech.status.textContent:
      $('mapScopeFilter').value?'To compare scopes, return to Standard and choose All scopes.':hint;
    for(const id of ['techSvg','techPrint','techPng'])$(id).disabled=!!scene.parts||!boxes.size||!!emptyFocus;
    $('techVisio').disabled=$('techSvg').disabled||unresolved||!mapDisplayScopes.has(scope.value);
    $('techBundle').disabled=$('techVisio').disabled||bundling;
    $('techOffline').disabled=$('techVisio').disabled||!!(lens.selected&&!lens.included.size);
    if(!$('techOffline').disabled)makeOffline=()=>{
      const refs=new Map(),copy=staticDiagram(refs);
      const output=offlineSnapshot({copy,refs,beforeLegend,boxes,drawnLinks,lens,flags,scope:scope.value,
        devices:scene.devices,groups:scene.groups,types,isNet,symbol});
      const shared=fields.filter(k=>flags[k]).map(k=>$('tech'+k).parentElement.textContent.trim());
      const summary=[scope.selectedOptions[0].textContent,output.count+' objects',output.connections+' connections',
        output.vlans+' filterable VLANs',lens.selected?'Only VLAN '+lens.selected+' focus matches':'Entire diagram',
        shared.length?'Shared fields include '+shared.join(', '):'Basic symbols and diagram labels only'];
      return {html:output.html,summary:summary.join(' · ')};
    };
    $('techVisio').title=unresolved?'Choose a named scope for Visio':'Editable Microsoft Visio drawing (.vsdx) of this entire scope view';
    // Keep the original route before decorative crossing jumps. Hand only
    // already displayed text, geometry and colors to the file writer.
    if(scene.parts)note.textContent='Select one scope for downloads and VLAN Focus. Sensor placements do not prove traffic between scopes.';
    if(unresolved)note.textContent='Choose a named Network Scope to download a Visio drawing.';
    if(!$('techVisio').disabled)makeVisio=()=>{
      const nodes=[],ids=new Map();
      for(const [id,box] of boxes){
        const {element:g,n,x,y,w,h}=box;
        if(!g)continue;
        const net=isNet(n),frame=g.firstElementChild;
        const labels=[...g.querySelectorAll(':scope > text')];
        const size=Math.max(9,Math.min(net?14:13,...labels.map(t=>{
          pen.font=t.getAttribute('font-weight')+' '+t.getAttribute('font-size')+'px Arial';
          const length=pen.measureText(t.textContent).width;
          return length>0?(w-10)*Number(t.getAttribute('font-size'))/length:14;
        })));
        const color=net?frame.getAttribute('stroke'):g.querySelector(':scope > circle')?.getAttribute('fill');
        const fill=net?frame.getAttribute('fill'):null;
        ids.set(id,nodes.length);
        nodes.push({kind:net?'subnet':symbol(n),x,y,w,h,wLabel:w,size,
          lines:labels.map(t=>t.textContent),dim:g.hasAttribute('opacity'),color,
          frame:net&&box.panel&&!folded.has(id)&&n.hosts.length>0,
          fill:fill?.length===9?'#F3F7FA':fill,pattern:net&&n.kind==='subnet_group'?2:1});
      }
      const wires=drawnLinks.map(({source,target,path,points,caption,review})=>{
        if(!ids.has(source)||!ids.has(target))throw Error('Missing endpoint');
        const dash=path.getAttribute('stroke-dasharray');
        return {from:ids.get(source),to:ids.get(target),points:points.slice(2).split(' L ').map(p=>p.split(' ').map(Number)),
          caption:caption||(review?{text:review.detail,center:true}:null),color:path.hasAttribute('opacity')?'#CED6DC':path.getAttribute('stroke'),
          weight:Number(path.getAttribute('stroke-width')),pattern:dash==='none'?1:dash==='12 7 2 7'?4:/^[235] /.test(dash)?3:2};
      });
      const [heading,summary,subtitle]=[...svg.querySelectorAll(':scope > text')].slice(0,3).map(t=>t.textContent);
      const legend=lens.active?'Solid = verified    ·    Dashed = configured    ·    Red = blocked or mismatch    ·    Dotted = incomplete or learned':
        ['Solid = confirmed',logical?'Dashed = inferred or logical':'','Subnet membership by box or dotted link','Ochre = manual',reviewKeys.size?'Red = disputed or needs review':''].filter(Boolean).join('    ·    ');
      return visioDrawing({nodes,links:wires,width,height,heading,subtitle:subtitle+'   ·   '+summary,legend});
    };
    if(target)target.focus({preventScroll:true});
  }

  const inspector=$('techInspector'),info=$('techInfo'),elements=new WeakMap(),sessions=new Map();
  let current,linkPath,editing,diagramBoxes=new Map(),origin,gesture,autoFit=true,xPan=0,yPan=0,lastTopology;
  function dismiss(){
    if(current)diagramBoxes.get(current.id)?.element?.classList.remove('tech-selected');
    linkPath?.classList.remove('tech-selected');linkPath=null;
    inspector.hidden=true;info.replaceChildren();current=null;
  }
  function endpointPanel(n){
    const scopeId=mapNodeScope(n),automatic=identifyEndpoint(n),choice=endpointChoice(n);
    const panel=document.createElement('section');
    panel.id='techEndpoint';
    panel.innerHTML=`
      <div class="tech-identity"><strong id="techTypeName"></strong><span class="badge" id="techTypeStatus"></span></div>
      <p id="techTypeReason"></p>
      <label for="techType">Device type</label>
      <select id="techType"></select>
      <label><input type="checkbox" id="techTypeConfirmed"> I verified this type</label>
      <button type="button" id="techTypeApply">Apply type</button>
      <p class="meta" id="techTypeHelp"></p>`;
    const select=panel.querySelector('#techType'),verified=panel.querySelector('#techTypeConfirmed');
    const apply=panel.querySelector('button'),help=panel.querySelector('#techTypeHelp');
    const automaticName=types[automatic.kind];
    panel.querySelector('#techTypeName').textContent=types[choice?.kind||automatic.kind];
    panel.querySelector('#techTypeStatus').textContent=choice?(choice.confirmed===true?'Confirmed by analyst':'Manual'):automatic.status;
    panel.querySelector('#techTypeReason').textContent=(choice?'Automatic · '+automaticName+'. ':'')+automatic.reason;
    select.add(new Option('Automatic · '+automaticName,'auto'));
    for(const key of endpointKinds)select.add(new Option(types[key],key));
    select.value=choice?.kind||'auto';
    verified.checked=choice?.confirmed===true;
    const persistent=!!scopeId&&!n.mac_conflict&&!n.hostname_conflict;
    help.textContent=persistent?'Applies to this scoped endpoint in both layouts. Save the Map layout to keep it. Collected evidence stays unchanged.':
      'This endpoint has no unique scope or hardware identity. Changes last until you close Technical topology.';
    const stale=persistent&&!choice&&endpointTypes.has(n.id);
    const update=()=>{
      verified.disabled=['auto','endpoint','unknown'].includes(select.value);
      if(verified.disabled)verified.checked=false;
      apply.textContent=select.value==='auto'?(stale?'Clear saved type':'Use automatic'):'Apply type';
      apply.disabled=!stale&&select.value===(choice?.kind||'auto')&&verified.checked===(choice?.confirmed===true);
    };
    select.onchange=()=>{verified.checked=false;update()};
    verified.onchange=update;update();
    apply.onclick=()=>{
      if(current!==n||!diagramBoxes.get(n.id)?.element)return;
      if(persistent&&layoutSaveInFlight){help.textContent='Wait for the Map layout save to finish.';return}
      const before=persistent?capturePresentation():null;
      const target=persistent?endpointTypes:temporaryTypes,key=persistent?n.id:n;
      if(select.value==='auto')target.delete(key);
      else if(endpointKinds.includes(select.value))target.set(key,{
        kind:select.value,confirmed:verified.checked,scope:scopeId,ip:n.ip||'',mac:n.mac||''
      });
      if(persistent)commitHistorySnapshot(before,'Endpoint device type');
      render(null,true);inspect(n);
    };
    const heading=info.querySelector('h2');
    if(stale){
      help.textContent='The saved identity no longer matches. Automatic identification is in use. '+help.textContent;
    }
    if(heading)heading.after(panel);else info.prepend(panel);
  }
  const reviewPaths=new Map();
  function inspectLink(edge,path){
    dismiss();linkPath=path;inspector.hidden=false;
    path.classList.add('tech-selected');
    $('techFull').hidden=true;
    const nodes=new Map([...scene.devices,...scene.groups].map(n=>[n.id,n]));
    info.innerHTML='<h2>Connection details</h2><p>'+esc(nodes.get(edge.source).label)+' ↔ '+
      esc(nodes.get(edge.target).label)+'</p>'+linkEvidenceSummary(edge,nodes);
    if(edge.relation==='reviewed_scope_attachment'){
      const link=document.createElement('a');
      link.href=edge.traffic_url;link.target='_blank';link.rel='noopener';
      link.textContent='Review sensor placement evidence';
      info.append(link);
    }
    mountLinkReview(info,edge);
    info.focus({preventScroll:true});inspector.scrollTop=0;
  }
  function inspect(n){
    dismiss();current=n;inspector.hidden=false;
    diagramBoxes.get(n.id)?.element?.classList.add('tech-selected');
    $('techFull').hidden=!!n.manual;
    if(n.manual){
      const card=manualDevices.get(n.id);
      const heading=document.createElement('h2');heading.textContent=n.hostname||n.label||'Manual device';
      info.append(heading);
      for(const value of [n.model,card?.address,n.confidence,card?.source,card?.notes]){
        if(!value)continue;
        const row=document.createElement('p');row.textContent=value;info.append(row);
      }
    }else{
      renderBaseDetails(n,info);
      if(n.kind==='host')endpointPanel(n);
      for(const button of info.querySelectorAll('[data-map-interface]')){
        const iface=n.interfaces?.[Number(button.dataset.mapInterface)];
        button.onclick=()=>{
          const port=mapEvidenceIndex().devicePorts.get(n.id)?.get(iface.name);
          info.innerHTML='<button class="secondary" type="button">Back to device</button><h2>'+esc(iface.name)+'</h2>'+interfaceFields(port,port?null:iface.name);
          info.querySelector('button').onclick=()=>inspect(n);inspector.scrollTop=0;
        };
      }
    }
    if(scene.parts){
      const context=document.createElement('strong');
      context.className='tech-scope-context';
      context.textContent=[regionName(n),n.ip||n.network].filter(Boolean).join(' · ');
      info.prepend(context);
    }
    info.focus({preventScroll:true});inspector.scrollTop=0;
  }
  $('techFull').onclick=()=>{
    if(!current||current.manual)return;
    const id=current.id;dialog.close();selectMapNode(id,false,true);openSelectedObjectDetails();
  };
  $('techDismiss').onclick=()=>{const el=linkPath||diagramBoxes.get(current?.id)?.element;dismiss();el?.focus({preventScroll:true})};
  dialog.addEventListener('keydown',e=>{
    if(e.key==='Escape'&&linkPath){e.preventDefault();e.stopPropagation();$('techDismiss').click()}
  },true);
  dialog.oncancel=e=>{if(current||linkPath){e.preventDefault();$('techDismiss').click()}};
  function chooseEditing(){
    if(lastTopology!==topology){sessions.clear();lastTopology=topology}
    const id=JSON.stringify([activeLayoutKey,selectedScopes,layout.value,$('techBoxes').checked]);
    if(!sessions.has(id))sessions.set(id,{moves:new Map(),orders:new Map(),undo:[],redo:[]});
    editing=sessions.get(id);
    $('techUndo').disabled=!editing.undo.length;
    $('techRedo').disabled=!editing.redo.length;
    $('techReset').disabled=!(editing.moves.size||editing.orders.size);
  }
  function orderedHosts(g,items){
    const order=editing.orders.get(g.id);
    if(!order||!items.length)return items;
    const rank=new Map(order.map((id,index)=>[id,index]));
    return [...items].sort((a,b)=>(rank.get(a.id)??Infinity)-(rank.get(b.id)??Infinity));
  }
  const snapshot=()=>({moves:new Map(editing.moves),orders:new Map(editing.orders)});
  function remember(){
    editing.undo.push(snapshot());if(editing.undo.length>50)editing.undo.shift();
    editing.redo=[];
  }
  function restore(from,to){
    if(!editing[from].length)return;
    editing[to].push(snapshot());Object.assign(editing,editing[from].pop());render(null,true);
  }
  $('techUndo').onclick=()=>restore('undo','redo');
  $('techRedo').onclick=()=>restore('redo','undo');
  $('techReset').onclick=()=>{remember();editing.moves.clear();editing.orders.clear();render()};
  // History stores only branch visibility and the camera. Drag edits use Undo.
  const views=[],back=$('techBack'),overview=$('techOverview'),locator=$('techLocator');
  let viewport,overviewLinks=[],lastBranch=null;
  function clearViews(){
    views.length=0;back.disabled=true;lastBranch=null;
  }
  function rememberView(id){
    views.push({id,folded:new Set(folded),zoom,xPan,yPan,autoFit,lastBranch});
    if(views.length>20)views.shift();
    back.disabled=false;
  }
  function headerPoint(box){
    // Expanded boxes grow down from the subnet header. Anchor the heading
    // instead of the midpoint of the newly expanded set of endpoints.
    return {x:box.x,y:box.y-(box.panel&&!folded.has(box.n.id)&&box.n.hosts.length?box.h/2-30:0)};
  }
  function syncGrouping(){
    mode.value=folded.size===0?'all':scene.groups.every(t=>!t.hosts.length||folded.has(t.id))?'group':'mixed';
  }
  function toggleBranch(box){
    const id=box.n.id,old=headerPoint(box);
    rememberView(id);
    lastBranch=id;
    if(folded.has(id))folded.delete(id);else folded.add(id);
    syncGrouping();
    const before=views.at(-1);
    render(id,true);
    const next=headerPoint(diagramBoxes.get(id));
    autoFit=false;
    xPan=before.xPan+(old.x-next.x)*zoom;
    yPan=before.yPan+(old.y-next.y)*zoom;
    paint();
  }
  back.onclick=()=>{
    const previous=views.pop();
    if(!previous)return;
    back.disabled=!views.length;
    folded.clear();for(const id of previous.folded)folded.add(id);
    syncGrouping();lastBranch=previous.lastBranch;
    render(previous.id);
    if(!previous.autoFit){
      autoFit=false;zoom=previous.zoom;xPan=previous.xPan;yPan=previous.yPan;paint();
    }
  };
  function drawOverview(){
    viewport=null;locator.replaceChildren();
    locator.hidden=!overview.checked;
    if(locator.hidden)return;
    const mini=svgEl('svg',{viewBox:'0 0 '+width+' '+height,'aria-hidden':true});
    const radius=Math.max(width/80,height/52,12);
    // Only use the current lens and visible diagram geometry. Never clone
    // labels, identifiers or inspector content into the navigation layer.
    for(const e of overviewLinks){
      const a=diagramBoxes.get(e.source),b=diagramBoxes.get(e.target);
      if(!a?.element||!b?.element||a.parent||b.parent)continue;
      const active=lastBranch===e.source||lastBranch===e.target;
      mini.append(svgEl('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,stroke:active?'#c44916':'#8da5b4',
        'stroke-width':active?2:1,'vector-effect':'non-scaling-stroke'}));
    }
    for(const b of diagramBoxes.values()){
      if(!b.element||b.parent)continue;
      const net=isNet(b.n),w=Math.max(b.w,radius*1.6),h=Math.max(b.h,radius*1.4);
      const fill=b.n.id===lastBranch?'#c44916':net?'#448678':'#244e69';
      mini.append(svgEl('rect',{x:b.x-w/2,y:b.y-h/2,width:w,height:h,rx:net?radius/5:radius,
        fill,opacity:b.element.getAttribute('opacity')||1}));
    }
    viewport=svgEl('rect',{fill:'#2a85bb','fill-opacity':.12,stroke:'#0065b0','stroke-width':2,'vector-effect':'non-scaling-stroke'});
    mini.append(viewport);locator.append(mini);
  }
  function paintOverview(){
    if(!viewport)return;
    const x=Math.max(0,-xPan/zoom),y=Math.max(0,-yPan/zoom);
    viewport.setAttribute('x',x);viewport.setAttribute('y',y);
    viewport.setAttribute('width',Math.max(0,Math.min(width,(canvas.clientWidth-xPan)/zoom)-x));
    viewport.setAttribute('height',Math.max(0,Math.min(height,(canvas.clientHeight-yPan)/zoom)-y));
  }
  overview.onchange=()=>{drawOverview();paintOverview()};
  locator.onclick=e=>{
    const mini=locator.firstElementChild;
    if(!mini)return;
    const p=e.detail?new DOMPoint(e.clientX,e.clientY).matrixTransform(mini.getScreenCTM().inverse()):{x:width/2,y:height/2};
    if(p.x<0||p.y<0||p.x>width||p.y>height)return;
    rememberView(null);autoFit=false;
    xPan=canvas.clientWidth/2-p.x*zoom;yPan=canvas.clientHeight/2-p.y*zoom;paint();
  };
  function paint(){
    const w=width*zoom,h=height*zoom;
    xPan=Math.max(32-w,Math.min(canvas.clientWidth-32,xPan));
    yPan=Math.max(32-h,Math.min(canvas.clientHeight-32,yPan));
    Object.assign(svg.style,{width:w+'px',height:h+'px',transform:'translate('+xPan+'px,'+yPan+'px)'});
    paintOverview();
    $('techFit').textContent='Fit · '+Math.round(zoom*100)+'%';
  }
  function fit(){
    autoFit=true;
    zoom=Math.min(canvas.clientWidth/width,canvas.clientHeight/height,1.8);
    xPan=(canvas.clientWidth-width*zoom)/2;yPan=(canvas.clientHeight-height*zoom)/2;paint();
  }
  function changeZoom(factor,x=canvas.clientWidth/2,y=canvas.clientHeight/2){
    const old=zoom;
    autoFit=false;
    zoom=Math.max(Math.min(canvas.clientWidth/width,canvas.clientHeight/height)*.45,Math.min(6,old*factor));
    xPan=x-(x-xPan)*zoom/old;yPan=y-(y-yPan)*zoom/old;paint();
  }
  canvas.addEventListener('wheel',e=>{
    if(!svg||gesture||!e.deltaY)return;
    e.preventDefault();
    const rect=canvas.getBoundingClientRect();
    changeZoom(e.deltaY<0?1.15:1/1.15,e.clientX-rect.left,e.clientY-rect.top);
  },{passive:false});
  canvas.onpointerdown=e=>{
    if(gesture||!e.isPrimary||![0,1].includes(e.button))return;
    let el=e.target;
    while(el&&el!==canvas&&!elements.has(el))el=el.parentNode;
    const box=e.button===0?elements.get(el):null;
    gesture={id:e.pointerId,x:e.clientX,y:e.clientY,box,startX:xPan,startY:yPan,drag:false};
  };
  canvas.onpointermove=e=>{
    const g=gesture;
    if(!g||g.id!==e.pointerId)return;
    const dx=e.clientX-g.x,dy=e.clientY-g.y;
    if(!g.drag){
      if(Math.hypot(dx,dy)<5)return;
      g.drag=true;canvas.setPointerCapture(g.id);canvas.classList.add('dragging');
      if(g.box)g.parts=[...diagramBoxes.values()].filter(b=>b.element&&(b===g.box||b.parent===g.box.n.id));
    }
    autoFit=false;
    if(!g.box){xPan=g.startX+dx;yPan=g.startY+dy;paint();return}
    for(const b of g.parts)b.element.setAttribute('transform','translate('+(b.x+dx/zoom)+' '+(b.y+dy/zoom)+')');
    note.textContent=g.box.parent?'Drop on another endpoint in this subnet to swap positions.':'Release to place. Links will follow.';
  };
  function finish(e,cancel=false){
    const g=gesture;
    if(!g||g.id!==e.pointerId)return;
    gesture=null;canvas.classList.remove('dragging');
    if(!g.drag||!g.box)return;
    const b=g.box,dx=Math.round((e.clientX-g.x)/zoom),dy=Math.round((e.clientY-g.y)/zoom);
    let message='';
    if(!cancel&&b.parent){
      const peer=[...diagramBoxes.values()].find(p=>p!==b&&p.parent===b.parent&&p.element&&
        Math.abs(b.x+dx-p.x)<p.w/2&&Math.abs(b.y+dy-p.y)<p.h/2);
      if(peer){
        const group=diagramBoxes.get(b.parent).n;
        const order=orderedHosts(group,group.hosts).map(h=>h.id);
        const i=order.indexOf(b.n.id),j=order.indexOf(peer.n.id);
        remember();[order[i],order[j]]=[order[j],order[i]];editing.orders.set(b.parent,order);
      }else message='Drop onto another endpoint in the same subnet to swap positions.';
    }else if(!cancel){
      const prior=editing.moves.get(b.n.id)||{x:0,y:0};
      remember();editing.moves.set(b.n.id,{x:prior.x+dx,y:prior.y+dy});
    }
    render(null,true);if(message)note.textContent=message;
  }
  canvas.onpointerup=e=>finish(e);
  canvas.onpointercancel=canvas.onlostpointercapture=e=>finish(e,true);
  canvas.onpointerleave=e=>{if(gesture&&!gesture.drag)finish(e,true)};
  // Move the camera only for keyboard traversal. Restoring focus after
  // expanding a group must leave the analyst's chosen anchor in place.
  function revealTabStop(){
    const el=document.activeElement;
    if(!dialog.open||!svg?.contains(el))return;
    const box=elements.get(el);
    const bounds=canvas.getBoundingClientRect(),rect=el.getBoundingClientRect();
    const point=box&&isNet(box.n)?headerPoint(box):box;
    const x=point?point.x*zoom+xPan:rect.left+rect.width/2-bounds.left;
    const y=point?point.y*zoom+yPan:rect.top+rect.height/2-bounds.top;
    const overlay=locator.hidden?null:locator.getBoundingClientRect();
    const covered=overlay&&bounds.left+x<overlay.right+24&&bounds.top+y>overlay.top-24;
    if(!covered&&x>=24&&x<=bounds.width-24&&y>=24&&y<=bounds.height-24)return;
    autoFit=false;
    xPan+=bounds.width/2-x;yPan+=bounds.height/2-y;paint();
  }
  dialog.addEventListener('keydown',e=>{
    if(e.key==='Tab')requestAnimationFrame(revealTabStop);
    if(!dialog.open||!(e.ctrlKey||e.metaKey)||!['z','y'].includes(e.key.toLowerCase()))return;
    e.preventDefault();e.stopPropagation();
    $(e.shiftKey||e.key.toLowerCase()==='y'?'techRedo':'techUndo').click();
  });
  function staticDiagram(refs){
    // No analyst SVG, titles, source identifiers, links or hidden labels.
    const copy=svg.cloneNode(true);
    if(refs)Array.from(svg.children).forEach((el,i)=>refs.set(el,copy.children[i]));
    for(const hit of copy.querySelectorAll('.tech-link-hit'))hit.remove();
    for(const selected of copy.querySelectorAll('.tech-selected'))selected.removeAttribute('class');
    for(const el of [copy,...copy.querySelectorAll('*')]){
      for(const key of ['tabindex','aria-label','aria-expanded','role','style'])el.removeAttribute(key);
    }
    return copy;
  }
  function serialize(){return new XMLSerializer().serializeToString(staticDiagram())}
  function printDiagram(){
    const frame=document.createElement('iframe');
    frame.style.cssText='position:fixed;width:1px;height:1px;bottom:0;right:0;border:0';
    document.body.append(frame);
    const doc=frame.contentDocument,style=doc.createElement('style');
    style.textContent='@page{size:landscape;margin:8mm}body{margin:0}svg{display:block;width:100%;height:96vh}';
    doc.head.append(style);doc.body.append(staticDiagram());
    frame.contentWindow.onafterprint=()=>frame.remove();
    frame.contentWindow.print();
    setTimeout(()=>frame.remove(),60000);
  }
  async function raster(w,h,pdf=false){
    const url=URL.createObjectURL(new Blob([serialize()],{type:'image/svg+xml;charset=utf-8'}));
    try{
      const img=new Image();img.src=url;await img.decode();
      // Keep PNG as one bounded canvas. For wide maps paint one PDF tile
      // at a time so a single canvas limit does not shrink all text.
      const scale=pdf?Math.min(2,Math.sqrt(100000000/w/h)):Math.min(2,8192/w,8192/h,Math.sqrt(16000000/w/h));
      const W=Math.ceil(w*scale),H=Math.ceil(h*scale),step=pdf?4000:8192;
      function* tiles(){
        const c=document.createElement('canvas');
        try{
          for(let y=0;y<H;y+=step)for(let x=0;x<W;x+=step){
            c.width=Math.min(W-x,step);c.height=Math.min(H-y,step);
            const ctx=c.getContext('2d');
            ctx.fillStyle='#fff';ctx.fillRect(0,0,c.width,c.height);
            ctx.drawImage(img,-x,-y,W,H);
            yield {canvas:c,x,y};
          }
        }finally{c.width=c.height=0}
      }
      return {W,H,tiles:tiles()};
    }finally{URL.revokeObjectURL(url)}
  }
  async function png(){
    try{
      const {tiles}=await raster(width,height);
      let blob;
      for(const {canvas} of tiles)blob=await new Promise(resolve=>canvas.toBlob(resolve));
      if(!blob)throw Error();
      NCTExport.download('NCT-Technical','png',blob,'image/png');
    }catch{note.textContent='PNG could not be created. Download the SVG instead.'}
  }
  async function downloadBundle(){
    if(bundling||!makeVisio||!dialog.open||!mapSnapshotReady)return;
    const snapshot=makeVisio,w=width,h=height;
    bundling=$('techBundle').disabled=true;
    note.textContent='Preparing Visio and PDF together…';
    try{
      // Capture both projections before yielding. Discard a stale result if
      // the user closes, changes scope or edits the diagram while rendering.
      const drawing=snapshot(),image=await raster(w,h,true);
      const zip=await visioDrawing.bundle(drawing,image,w,h);
      if(snapshot!==makeVisio||!dialog.open||!mapSnapshotReady)return;
      NCTExport.download('NCT-Topology','zip',zip,'application/zip');
      note.textContent='ZIP download started. Extract both files, then open the PDF to review or the Visio drawing to edit.';
    }catch{
      if(snapshot===makeVisio)note.textContent='Could not create the ZIP. Try Download Visio and Print / PDF separately.';
    }finally{
      bundling=false;
      $('techBundle').disabled=$('techVisio').disabled;
    }
  }
  const startGrouped=$('techStartGrouped');
  const startKey='nct-technical-grouped-v1';
  try{startGrouped.checked=sessionStorage.getItem(startKey)==='1'}catch{}
  startGrouped.onchange=()=>{try{sessionStorage.setItem(startKey,startGrouped.checked?'1':'0')}catch{}};
  function load(selected){
    clearViews();dismiss();folded.clear();scene=project();mode.value='all';
    vlanFocus.tech.panel.hidden=!!scene.parts;
    $('techChangeScopes').hidden=!scene.parts;
    $('techScopeName').disabled=!!scene.parts;
    if(scene.parts)$('techScopeName').checked=true;
    if(startGrouped.checked){
      for(const g of scene.groups)if(g.hosts.length&&!g.hosts.some(h=>h.id===selected))folded.add(g.id);
      syncGrouping();
    }
    render();
  }
  const chooser=$('techScopeChooser'),choice=$('techScopeChoice'),proceed=$('techOpenChoice');
  const list=$('techCompareList'),all=':all',some=':selected';
  let sharingPreview=false,selectedScopes=[],available=new Map(),activeChoice='';
  function options(){
    const opts=Array.from(available,([id,name])=>new Option(name,id));
    if(opts.length>1&&!sharingPreview)opts.unshift(new Option('All scopes',all),new Option('Selected scopes…',some));
    return opts;
  }
  function checkedScopes(){
    return [...list.querySelectorAll('input:checked')].map(c=>c.value).filter(id=>available.has(id));
  }
  function validate(){
    list.hidden=choice.value!==some;
    proceed.disabled=!choice.value||(!list.hidden&&checkedScopes().length<2);
  }
  function pick(value=''){
    $('techChooseHint').textContent=!available.size?'No visible objects. Check Standard Map filters.':
      sharingPreview?'Choose one scope to preview the export.':'Compare visible scopes or open one for downloads and VLAN Focus. Standard Map stays unchanged.';
    choice.replaceChildren(new Option('Choose a view',''),...options());
    choice.value=value;choice.disabled=!available.size;
    const legend=document.createElement('legend');legend.textContent='Select at least two scopes';
    list.replaceChildren(legend);
    for(const [id,name] of available){
      const label=document.createElement('label'),box=document.createElement('input');
      box.type='checkbox';box.value=id;box.checked=selectedScopes.includes(id);
      label.append(box,name);list.append(label);
    }
    validate();chooser.showModal();
  }
  function activate(value){
    const next=value===all?[...available.keys()]:value===some?checkedScopes():[value];
    if(!mapSnapshotReady||!topology||!next.length||next.some(id=>!available.has(id))||(value===some&&next.length<2))return;
    if(chooser.open)chooser.close();
    activeChoice=value;selectedScopes=next;
    scope.replaceChildren(...options());scope.value=value;
    vlanFocus.tech.reset();vlanFocus.tech.panel.open=false;
    labels.value='basic';preset();$('techFields').open=sharingPreview;
    const opening=!dialog.open;
    if(opening){
      layout.value=layoutMode==='web'?'web':'hierarchy';$('techBoxes').checked=$('techJumps').checked=$('techLogical').checked=true;
      temporaryTypes=new WeakMap();
      dialog.showModal();
    }
    const focus=opening&&scopeOf(viewNodes.get(selectedId))===value?selectedId:null;
    load(focus);
    const initial=diagramBoxes.get(focus);
    if(!sharingPreview&&initial?.element&&!isNet(initial.n)&&!detailsSuppressed)inspect(initial.n);
  }
  function openTechnicalMap(preview=false){
    if(!mapSnapshotReady||!topology)return;
    sharingPreview=preview;selectedScopes=[];
    const choices=new Map(),names=mapDisplayScopes,active=$('mapScopeFilter').value;
    function add(id){
      if(!active||id===active)choices.set(id,names.get(id)||'Unresolved');
    }
    for(const n of stagedMapView(parkingView).nodes)if(n.kind!=='host')add(scopeOf(n));
    for(const c of manualDevices.values())if(c.scope&&Array.isArray(c.links))add(c.scope);
    available=new Map([...choices].sort((a,b)=>a[1].localeCompare(b[1])));
    if(active&&available.has(active))activate(active);
    else pick();
  }
  $('openTechnical').onclick=()=>openTechnicalMap();
  $('previewVisio').onclick=()=>openTechnicalMap(true);
  $('techChangeScopes').onclick=()=>pick(some);
  choice.onchange=list.onchange=validate;
  proceed.onclick=()=>activate(choice.value);
  $('techCancelChoice').onclick=()=>chooser.close();
  scope.onchange=()=>{
    if(scope.value===some){scope.value=activeChoice;pick(some)}
    else activate(scope.value);
  };
  function resetLabelFocus(){
    if(vlanFocus.tech.on.checked)clearViews();
    vlanFocus.tech.reset();
  }
  labels.onchange=()=>{if(labels.value==='basic')resetLabelFocus();preset();render()};
  for(const key of fields)$('tech'+key).onchange=()=>{
    if(key==='VlanLabels'&&!$('techVlanLabels').checked)resetLabelFocus();
    labels.value='custom';render();
  };
  $('techSpacing').onchange=$('techLogical').onchange=()=>render(null,!autoFit);
  layout.onchange=$('techBoxes').onchange=()=>{clearViews();render()};
  $('techJumps').onchange=()=>render(null,!autoFit);
  mode.onchange=()=>{
    rememberView(null);lastBranch=null;
    folded.clear();
    if(mode.value==='group')for(const g of scene.groups)if(g.hosts.length)folded.add(g.id);
    render();
  };
  $('techFit').onclick=fit;
  $('techPlus').onclick=()=>changeZoom(1.25);
  $('techMinus').onclick=()=>changeZoom(.8);
  $('techClose').onclick=()=>dialog.close();
  $('techSvg').onclick=()=>NCTExport.download('NCT-Technical','svg',serialize(),'image/svg+xml;charset=utf-8');
  $('techVisio').onclick=()=>{
    if(!makeVisio||!dialog.open||!mapSnapshotReady)return;
    try{
      const blob=makeVisio();
      NCTExport.download('NCT-Topology','vsdx',blob);
      note.textContent='Visio download started. Review the full drawing in Visio before sharing.';
    }catch{
      note.textContent='Could not create this Visio drawing. Check for overlapping devices or try grouping endpoints.';
    }
  };
  $('techBundle').onclick=downloadBundle;
  const preview=$('offlinePreview'),frame=$('offlineFrame');
  $('techOffline').onclick=()=>{
    if(!makeOffline||!dialog.open||!mapSnapshotReady)return;
    const snapshot=makeOffline;
    try{
      const {html,summary}=snapshot();
      $('offlineSummary').textContent=summary;
      frame.srcdoc=html;
      $('offlineSave').onclick=()=>{
        if(snapshot===makeOffline&&dialog.open&&mapSnapshotReady){
          NCTExport.download('Network-Topology','html',html,'text/html;charset=utf-8');
          note.textContent='Offline snapshot downloaded. Open the HTML file in a browser.';
        }else note.textContent='The map changed. Preview the offline file again.';
        preview.close();
      };
      preview.showModal();
    }catch{note.textContent='Offline preview unavailable. Check the selected scope and visible connections.'}
  };
  $('offlineBack').onclick=()=>preview.close();
  preview.onclose=()=>{frame.removeAttribute('srcdoc');$('offlineSave').onclick=null};
  $('techPng').onclick=png;
  $('techPrint').onclick=printDiagram;
  dialog.onclose=()=>{clearViews();locator.replaceChildren();viewport=null;overviewLinks=[];dismiss();gesture=null;canvas.replaceChildren();diagramBoxes=new Map();scene=svg=makeVisio=makeOffline=null;folded.clear()};
  const resize=new ResizeObserver(()=>{if(dialog.open&&svg){if(autoFit)fit();else paint()}});
  resize.observe(canvas);
  return {reviewChanged(key){
    if(!dialog.open||!scene)return;
    const selected=linkPath&&[...reviewPaths].find(([,item])=>item.path===linkPath)?.[0];
    // Redraw the export as well as the canvas, but don't replace another
    // connection's form if the analyst moved on while the save was in flight.
    const keepDraft=selected&&selected!==key;
    if(keepDraft)linkPath=null;
    scene=project();render(null,true);
    const next=selected&&reviewPaths.get(selected);
    if(next&&keepDraft){
      linkPath=next.path;linkPath.classList.add('tech-selected');
    }else if(next)inspectLink(next.edge,next.path);
    else if(keepDraft)dismiss();
    else if(selected===key)note.textContent='Decision saved. Enable logical links to see inferred or disputed connections.';
  },vlanChanged(){
    clearViews();
    if(vlanFocus.tech.on.checked){
      $('techVlanLabels').checked=true;
      if(labels.value==='basic')labels.value='custom';
    }
    render();
  }};
})();
'''

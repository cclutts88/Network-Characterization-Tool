"""Portable viewer. Only the sharing diagram and public layer keys cross this boundary."""

OFFLINE_SCRIPT = r'''
function offlineViewer(){
  'use strict';
  const $=id=>document.getElementById(id),stage=$('stage'),svg=stage.querySelector('svg');
  const nodes=[...svg.querySelectorAll('[data-item]')],lines=[...svg.querySelectorAll('[data-layer]')];
  const vlan=$('vlan'),find=$('find'),status=$('status'),details=$('details');
  const groups=new Map(),labels=n=>[...n.querySelectorAll(':scope > text')].map(t=>t.textContent);
  for(const n of nodes){
    n.setAttribute('tabindex',0);n.setAttribute('role','button');
    n.setAttribute('aria-label',labels(n).join(' · '));
  }
  for(const line of lines){
    line.vlans=new Map(JSON.parse(line.dataset.vlans));
    for(const v of line.vlans.keys())groups.set(v,true);
  }
  for(const v of [...groups.keys()].sort((a,b)=>a-b))vlan.add(new Option('VLAN '+v,v));
  if(!groups.size){vlan.disabled=true;vlan.options[0].textContent='No filterable VLAN links'}
  const layers=new Map();
  for(const name of new Set(lines.map(n=>n.dataset.layer))){
    const label=document.createElement('label'),input=document.createElement('input');
    input.type='checkbox';input.checked=true;layers.set(name,input);
    label.append(input,' '+name);$('layers').append(label);
    input.onchange=filter;
  }
  let current=null;
  function clear(){
    current?.classList.remove('chosen');current=null;
    details.hidden=true;$('info').replaceChildren();
  }
  function select(n){
    clear();if(!n)return;
    current=n;n.classList.add('chosen');details.hidden=false;
    const [name,...rest]=labels(n);
    $('heading').textContent=name;
    const info=$('info');
    function row(text,button){
      const el=document.createElement(button?'button':'p');
      el.textContent=text;if(button)el.onclick=button;info.append(el);
    }
    row([n.dataset.item,...rest].join(' · '));
    const i=nodes.indexOf(n);
    if(n.dataset.parent)row('In '+labels(nodes[+n.dataset.parent])[0],()=>go(nodes[+n.dataset.parent]));
    const peers=lines.filter(l=>!l.classList.contains('off')&&[+l.dataset.a,+l.dataset.b].includes(i));
    row(peers.length+' visible connection'+(peers.length===1?'':'s'));
    for(const line of peers){
      const other=nodes[+line.dataset.a===i?+line.dataset.b:+line.dataset.a];
      const state=line.vlans.get(+vlan.value);
      const text=[labels(other)[0],line.dataset.layer,line.dataset.caption,state].filter(Boolean).join(' · ');
      row(text,()=>go(other));
    }
  }
  function filter(){
    const v=+vlan.value,ids=new Set();
    svg.classList.toggle('focused',!!v);
    $('vlanKey').hidden=!v;
    let count=0;
    for(const line of lines){
      const state=line.vlans.get(v);
      if(state)line.dataset.state=state;else delete line.dataset.state;
      const show=layers.get(line.dataset.layer).checked&&(!v||state&&
        ($('quality').value==='all'||state==='Verified'||$('quality').value==='configured'&&state==='Configured'));
      line.classList.toggle('off',!show);
      if(!show)continue;
      count++;ids.add(+line.dataset.a);ids.add(+line.dataset.b);
    }
    $('quality').disabled=!v;
    nodes.forEach((n,i)=>n.classList.toggle('off',!!v&&!ids.has(i)));
    status.textContent=(v?ids.size:nodes.length)+' objects · '+count+' links';
    if(current)select(current.classList.contains('off')?null:current);
    search();
  }
  const vb=svg.viewBox.baseVal,W=vb.width,H=vb.height;
  let z=1,x=0,y=0,drag;
  function paint(){
    const w=stage.clientWidth/z,h=stage.clientHeight/z;
    svg.setAttribute('viewBox',[x-w/2,y-h/2,w,h].join(' '));
  }
  const scale=()=>Math.max(.001,Math.min(stage.clientWidth/W,stage.clientHeight/H));
  function fit(){z=scale();x=W/2;y=H/2;paint()}
  function zoom(f,dx=0,dy=0){
    const prev=z;z=Math.min(Math.max(6,scale()*4),Math.max(scale()/2,z*f));
    x+=dx*(1/prev-1/z);y+=dy*(1/prev-1/z);paint();
  }
  function go(n){
    select(n);const p=n.transform.baseVal.getItem(0).matrix;
    z=Math.max(1,z);x=p.e+Math.min(165,stage.clientWidth*.18)/z;y=p.f;paint();
  }
  function search(){
    const q=find.value.trim().toLowerCase();
    let count=0;
    for(const n of nodes){
      const match=q&&!n.classList.contains('off')&&labels(n).join(' ').toLowerCase().includes(q);
      n.classList.toggle('match',!!match);if(match)count++;
    }
    $('matches').textContent=q?count+(count===1?' match':' matches'):'';
  }
  find.oninput=search;find.onkeydown=e=>{
    if(e.key!=='Enter')return;
    const hits=nodes.filter(n=>n.classList.contains('match'));
    if(hits.length)go(hits[(hits.indexOf(current)+1)%hits.length]);
  };
  vlan.onchange=$('quality').onchange=()=>{filter();if(vlan.value)fit()};
  $('fit').onclick=fit;$('plus').onclick=()=>zoom(1.3);$('minus').onclick=()=>zoom(1/1.3);
  $('close').onclick=()=>{clear();stage.focus()};
  $('reset').onclick=()=>{
    for(const input of layers.values())input.checked=true;
    find.value=vlan.value='';$('quality').value='all';clear();filter();fit();
  };
  stage.onwheel=e=>{
    e.preventDefault();const r=stage.getBoundingClientRect();
    zoom(e.deltaY<0?1.15:1/1.15,e.clientX-r.left-r.width/2,e.clientY-r.top-r.height/2);
  };
  stage.onpointerdown=e=>{
    if(e.button||!e.isPrimary)return;
    drag={id:e.pointerId,x,y,a:e.clientX,b:e.clientY,node:e.target.closest('[data-item]')};
    stage.setPointerCapture(e.pointerId);
  };
  stage.onpointermove=e=>{
    if(!drag||drag.id!==e.pointerId)return;
    const dx=e.clientX-drag.a,dy=e.clientY-drag.b;
    if(!drag.moved&&Math.hypot(dx,dy)<4)return;
    drag.moved=true;x=drag.x-dx/z;y=drag.y-dy/z;paint();
  };
  stage.onpointerup=e=>{if(drag?.id===e.pointerId){if(!drag.moved)select(drag.node);drag=null}};
  stage.onpointercancel=()=>drag=null;
  stage.onkeydown=e=>{
    if(['Enter',' '].includes(e.key))select(e.target.closest('[data-item]'));
    else if(e.key==='Escape')clear();
    else if(e.key==='+'||e.key==='=')zoom(1.3);
    else if(e.key==='-')zoom(1/1.3);
    else if(e.key==='Home')fit();
    else if(e.key.startsWith('Arrow')){
      x+=(Number(e.key==='ArrowRight')-Number(e.key==='ArrowLeft'))*60/z;
      y+=(Number(e.key==='ArrowDown')-Number(e.key==='ArrowUp'))*60/z;paint();
    }else return;
    e.preventDefault();
  };
  window.addEventListener('resize',fit);filter();fit();
}

function offlineDocument(drawing){
  const nonce=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Network topology · Offline snapshot</title>
<style>
*{box-sizing:border-box}body{margin:0;height:100vh;display:flex;flex-direction:column;color:#17384b;font:14px system-ui,sans-serif}
header,nav,footer,#layers{display:flex;flex-wrap:wrap;align-items:center;gap:8px 14px}
header,footer{background:#132f42;color:white;padding:10px 16px}header strong{font-size:17px}header small{color:#94eed9;letter-spacing:1.2px}
nav{padding:9px 16px;background:#f0f6f8;border-bottom:1px solid #cbdce5;max-height:38vh;overflow:auto}
button,input,select{font:inherit;color:#163a50;background:white;border:1px solid #94afbf;border-radius:6px;padding:6px 10px}
input[type=checkbox]{accent-color:#007565}button,select,label,[data-item]{cursor:pointer}
button:hover{background:#daf4f0}#layers{gap:5px 12px}#find{margin-left:auto;width:190px}
#status{margin-left:auto}main{flex:1;position:relative;min-height:0}
#vlanKey{width:100%;font-size:13px}
#vlanKey span{white-space:nowrap;margin-right:14px}
#vlanKey span:before{content:'';display:inline-block;width:28px;margin-right:6px;border-top:3px solid #007969;vertical-align:middle}
#vlanKey span:nth-of-type(2):before{border-top-style:dashed}
#vlanKey span:nth-of-type(3):before{border-color:#c52c39;border-top-style:dashed}
#vlanKey span:nth-of-type(4):before{border-color:#64748b;border-top-style:dotted}
.focused [data-original-key]{display:none}
[data-state]>path{stroke:#64748b;stroke-dasharray:3 7;opacity:1}
[data-state="Verified"]>path{stroke:#007969;stroke-dasharray:none}
[data-state="Configured"]>path{stroke:#007969;stroke-dasharray:11 8}
[data-state="Blocked"]>path,[data-state="Mismatch"]>path{stroke:#c52c39;stroke-dasharray:12 7 2 7}
#stage{height:100%;cursor:grab;touch-action:none;overflow:hidden;user-select:none}
svg{width:100%;height:100%;display:block}.off{display:none}
[data-item]:is(:focus,.match,.chosen)>rect:first-child{stroke:#007e79;stroke-width:3;vector-effect:non-scaling-stroke}
[data-item].chosen>rect:first-child{stroke:#d77000}
aside{position:absolute;right:12px;top:12px;border:1px solid #b2c7d2;border-radius:12px;background:white;box-shadow:0 5px 24px #13364a25;padding:16px;width:min(320px,46%);max-height:90%;overflow:auto;overflow-wrap:anywhere}
#close{float:right}h2{margin:0;font-size:18px}aside button{display:block;text-align:left;margin:4px 0}footer{font-size:12px}
</style></head><body>
<header><strong>Network topology</strong><small>OFFLINE SNAPSHOT</small>
<input id="find" aria-label="Search shared labels" placeholder="Find a label · Enter"><span id="matches" role="status"></span>
<button id="minus" aria-label="Zoom out">−</button><button id="plus" aria-label="Zoom in">+</button><button id="fit">Fit</button><button id="reset">Reset</button></header>
<nav aria-label="Filter connections"><select id="vlan" aria-label="VLAN"><option value="">All shared links</option></select>
<select id="quality" aria-label="VLAN evidence"><option value="all">All reported states</option><option value="configured">Verified or configured</option><option value="verified">Verified only</option></select>
<strong>Link types</strong><div id="layers"></div><span id="status" role="status"></span>
<div id="vlanKey" hidden><strong>VLAN evidence </strong><span>Verified</span><span>Configured</span><span>Blocked or mismatch</span><span>Incomplete or learned</span></div></nav>
<main><div id="stage" tabindex="0" aria-label="Network diagram">${drawing}</div>
<aside hidden id="details"><button id="close">Close</button><h2 id="heading"></h2><div id="info"></div></aside></main>
<footer>Drag to pan · Scroll to zoom · Select an object for shared details · Filters affect only this copy. VLAN reports do not establish end-to-end access.</footer>
<script nonce="${nonce}">(${offlineViewer.toString()})();<\/script></body></html>`;
}

function offlineSnapshot({copy,refs,beforeLegend,boxes,drawnLinks,lens,flags,scope,devices,groups,types,isNet,symbol}){
  // The detached SVG contains the rendered sharing labels only. Rebuild
  // the interactive keys from local positions, never database IDs.
  const items=new Map(),byId=new Map([...devices,...groups].map(n=>[n.id,n]));
  const index=new Map();
  let count=0,connections=0;
  const allowed=new Set('viewBox width height x y cx cy rx ry r fill fill-opacity transform stroke stroke-width stroke-linejoin stroke-linecap stroke-dasharray stroke-opacity paint-order d font-family font-size font-weight text-anchor textLength lengthAdjust opacity'.split(' '));
  for(const el of [copy,...copy.querySelectorAll('*')]){
    if(!['svg','g','rect','circle','path','text','ellipse','polygon','line'].includes(el.localName))throw Error('Unsupported drawing');
    for(const attr of [...el.attributes])if(!allowed.has(attr.name))el.removeAttribute(attr.name);
  }
  for(let el=refs.get(beforeLegend).nextElementSibling;el;el=el.nextElementSibling)el.dataset.originalKey='';
  for(const [id,box] of boxes){
    if(!box.element)continue;
    const g=refs.get(box.element);
    if(!lens.visible(id)){g.remove();continue}
    items.set(id,g);index.set(id,count++);
    g.dataset.item=isNet(box.n)?'Network group':types[symbol(box.n)]||'Device';
  }
  if(!count)throw Error('No shared objects');
  for(const [id,g] of items){
    const parent=boxes.get(id).parent;
    if(index.has(parent))g.dataset.parent=index.get(parent);
  }
  const vlans=new Set();
  drawnLinks.forEach(({source,target,edge,layer,caption,review,path:original,label:originalLabel})=>{
    const path=refs.get(original),elements=[path];
    if(caption){
      const label=refs.get(originalLabel);
      elements.push(label.previousElementSibling,label);
    }
    if(!items.has(source)||!items.has(target)||lens.selected&&!lens.styles.has(edge)){
      elements.forEach(el=>el.remove());return;
    }
    const group=document.createElementNS(copy.namespaceURI,'g');
    path.before(group);group.append(...elements);
    group.dataset.a=index.get(source);group.dataset.b=index.get(target);
    group.dataset.layer=layer==='Confirmed'?'Confirmed topology':layer;
    group.dataset.caption=caption?.text||review?.detail||'';
    const states=flags.VlanLabels?vlanFocus.sharedStates(edge,byId,scope,lens.selected):[];
    group.dataset.vlans=JSON.stringify(states);
    for(const [v] of states)vlans.add(v);
    connections++;
  });
  return {html:offlineDocument(new XMLSerializer().serializeToString(copy)),count,connections,vlans:vlans.size};
}
'''

"""Personal Map settings. Only reusable display choices cross the workspace API."""

import json

from .map_presets import LineDisplay, RELATIONS


PRESET_DIALOG = r'''
<style>
#mapPresets{box-sizing:border-box;width:min(780px,95vw);max-height:92vh;overflow:auto;padding:0;border:1px solid var(--line);border-radius:14px;background:var(--panel);color:var(--text)}
#mapPresets::backdrop{background:#050b13b3}
#mapPresets [hidden]{display:none!important}
#mapPresets :is(header,footer,.mp-row){display:flex;flex-wrap:wrap;align-items:center;gap:10px}
#mapPresets :is(header,footer){position:sticky;z-index:2;padding:14px 20px;background:var(--panel);justify-content:space-between}
#mapPresets header{top:0;border-bottom:1px solid var(--line)}
#mapPresets footer{bottom:0;border-top:1px solid var(--line)}
#mapPresets h2{font-size:19px;margin:0}
#mapPresets .mp-content{padding:16px 20px;display:grid;gap:16px}
#mapPresets .mp-fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(190px,100%),1fr));gap:12px;align-items:end}
#mapPresets label{display:grid;gap:5px;font-weight:600;font-size:13px;min-width:0}
#mapPresets label:has(input[type=checkbox]){display:flex;gap:7px;align-items:center}
#mapPresets :is(input:not([type=checkbox]),select){min-width:0;width:100%;box-sizing:border-box}
#mapPresets input[type=checkbox]{width:16px;height:16px}
#mapPresets .mp-preview{display:grid;grid-template-columns:1fr 1fr;align-items:center;gap:15px;padding:12px 16px;border:1px solid var(--line);border-radius:9px;background:var(--bg)}
#mapPresets svg{display:block;width:100%;height:125px;color:var(--accent)}
#mapPresets p{font-size:13px;line-height:1.45;margin:4px 0;color:var(--muted)}
#mapPresets details{padding:12px;border:1px solid var(--line);border-radius:8px}
#mapPresets summary{cursor:pointer;font-weight:700}
#mapPresets details[open]>summary{margin-bottom:12px}
#mapPresets .mp-rule{display:grid;grid-template-columns:minmax(0,1fr) 48px minmax(110px,145px);align-items:center;border-bottom:1px solid var(--line);padding:5px 0;gap:8px}
#mapPresets .mp-rule svg{height:25px}
#mpNotice{font-size:13px;flex:1 1 200px;overflow-wrap:anywhere}
#mapPresets .mp-picker{flex:1 1 200px}
#mapPresets .mp-row:has(.mp-picker){align-items:end}
#mapPresets button{white-space:normal}
@media(max-width:550px),(max-height:550px){#mapPresets :is(header,footer){position:static}#mapPresets .mp-preview{grid-template-columns:1fr}}
</style>
<dialog id="mapPresets" aria-labelledby="mpTitle">
 <header><h2 id="mpTitle">Map presets</h2><button type="button" id="mpClose" class="secondary">Close</button></header>
 <div class="mp-content">
  <div class="mp-row">
   <label class="mp-picker">Start with<select id="mpSource"></select></label>
   <button id="mpDuplicate" class="secondary">Duplicate</button>
   <button id="mpReset" class="secondary">Reset draft</button>
  </div>
  <div class="mp-preview">
   <svg id="mpPreview" viewBox="0 0 300 128" aria-label="Example layout" role="img"></svg>
   <div><strong id="mpSummary"></strong><p id="mpHint"></p>
    <p>Preview uses sample devices. Line shape has no effect on the evidence.</p></div>
  </div>
  <div class="mp-fields">
   <label>Layout<select id="mpMode"></select></label>
   <label>Connection lines<select id="mpShape"><option value="orthogonal">Right-angle</option><option value="direct">Direct</option><option value="hybrid">Hybrid</option><option value="curved">Curved</option></select></label>
  </div>
  <details id="mpHybrid"><summary>Hybrid rules by connection type</summary>
   <p>Choose a shape for each type. Individual line overrides take priority.</p>
   <div id="mpRules"></div>
  </details>
  <details id="mpLinePanel"><summary>Shared lines and appearance</summary>
   <div class="mp-fields">
    <label>Connection paths<select id="mpPaths" data-line="paths">
     <option value="separate">Separate lines</option><option value="combine">Combine compatible lines</option>
    </select></label>
    <label>Line thickness<select data-line="width"><option value="normal">Standard</option><option value="thin">Thin</option><option value="bold">Bold</option></select></label>
    <label>Line color<select data-line="color"><option value="auto">By relationship</option><option value="accent">Theme accent</option><option value="device">Device color</option><option value="interface">Interface color</option></select></label>
    <label>Line opacity<select data-line="opacity"><option value="auto">Standard</option><option value="soft">50%</option><option value="solid">100%</option></select></label>
    <label>Line labels<select data-line="labels"><option value="auto">Automatic</option><option value="selected">Selected line only</option><option value="off">Hidden</option></select></label>
    <label>Highlight<select data-line="highlight"><option value="selected">Selected line</option><option value="neighbors">Also show connected neighbors</option></select></label>
    <label><input type="checkbox" data-line="jumps">Line jumps at crossings</label>
    <label><input type="checkbox" data-line="dim">Dim unrelated objects on selection</label>
   </div>
   <p id="mpPathHint"></p>
  </details>
  <details id="mpAdvanced"><summary>Subnet expansion, grid and labels</summary>
   <label>Expanded subnets<select id="mpExpansion">
    <option value="fit">Fit and scroll</option>
    <option value="nudge">Nudge</option>
   </select></label>
   <p class="meta" id="mpExpansionHint"></p>
   <div class="mp-fields">
    <label>Grid snapping<select id="mpGrid"><option value="0">Off</option><option value="20">20 px</option><option value="40">40 px</option></select></label>
    <label>Minimap<select id="mpMini"><option value="off">Off</option><option value="small">Small</option><option value="medium">Medium</option><option value="large">Large</option></select></label>
    <label><input type="checkbox" id="mpMagnet">Align nearby connections</label>
    <label><input type="checkbox" id="mpTransit">Show /30 and /31 labels</label>
   </div>
  </details>
  <section id="mpPersonal">
   <div class="mp-row">
    <label class="mp-picker">Preset name<input maxlength="60" id="mpName" placeholder="Give this preset a name"></label>
    <button class="secondary" id="mpSave">Save preset</button>
   </div>
   <p id="mpStorage"></p>
  </section>
  <details id="mpDefaults"><summary>Defaults for new maps</summary>
   <p>Saved boards always open with their own settings. These choices apply to fresh maps.</p>
   <div class="mp-fields" id="mpChoices"><label>Start in<select id="mpStartup"></select></label></div>
   <div class="mp-row" style="margin-top:12px"><button id="mpSaveDefaults" class="secondary">Save defaults</button><button id="mpResetDefaults" class="secondary">Restore built-in defaults</button></div>
  </details>
 </div>
 <footer><span role="status" id="mpNotice"></span><button id="mpApply">Apply to map</button></footer>
</dialog>
'''

PRESET_SCRIPT = r'''
const mapRelations=__MAP_RELATIONS__;
const mapModes={hierarchy:'Hierarchy',web:'Spider web',grid:'Saved arrangement'};
const lineLabels={orthogonal:'Right-angle',direct:'Direct',hybrid:'Hybrid',curved:'Curved'};
const standardLines={hierarchy:'orthogonal',web:'direct',grid:'hybrid'};
const presetKey='nct-map-presets-v1';
const emptyPreferences=()=>({version:0,presets:[],preferred:{},startup:'hierarchy'});
let preferences=emptyPreferences(),presetStorage='unavailable',presetBusy=false;
let hybridRules={},legacyLines=false,lineChoices={};
const starters=[
 {name:'Overview',mode:'hierarchy',style:'orthogonal'},
 {name:'Traffic investigation',mode:'web',style:'direct',transit:true,minimap:'large'},
 {name:'Infrastructure review',mode:'hierarchy',style:'hybrid',grid:20,transit:true},
 {name:'Briefing',mode:'hierarchy',style:'curved',minimap:'off'}
];
let subnetExpansion='fit';
const defaultLines=__DEFAULT_LINES__;
let lineDisplay={...defaultLines};
function normalizedLines(value){
  if(!value||typeof value!=='object'||Array.isArray(value))return null;
  const result={...defaultLines};
  for(const [k,v] of Object.entries(value)){
    if(!Object.hasOwn(defaultLines,k))return null;
    const field=$('mpLinePanel').querySelector('[data-line="'+k+'"]');
    if(['dim','jumps'].includes(k)?typeof v!=='boolean':![...field.options].some(o=>o.value===v))return null;
    result[k]=v;
  }
  return result;
}
function defaultDisplay(mode){
  return {mode,style:standardLines[mode],rules:{},grid:0,magnet:true,minimap:'medium',transit:false,expansion:'fit',lines:{...defaultLines}};
}
function currentDisplay(){
  return {mode:layoutMode,style:edgeStyle,rules:{...hybridRules},grid:gridSize,magnet:lineMagnet,
    minimap:minimapVisible?$('minimapSize').value:'off',transit:showPointToPointTransit,expansion:subnetExpansion,lines:{...lineDisplay}};
}
function preferredDisplay(mode){
  return preferences.presets.find(p=>p.mode===mode&&p.name===preferences.preferred[mode]);
}
function validRules(rules){
  return Object.fromEntries(Object.entries(rules||{}).filter(([key,value])=>
    Object.hasOwn(mapRelations,key)&&['direct','orthogonal'].includes(value)));
}
function hybridShape(relation,rules){
  const key=Object.hasOwn(mapRelations,relation)?relation:'other';
  return rules[key]||mapRelations[key][1];
}
function displayShape(relation,style,rules){
  return style==='hybrid'?hybridShape(relation,rules):style;
}
function rememberLineChoice(){
  lineChoices[layoutMode]={style:edgeStyle,rules:{...hybridRules},legacy:legacyLines};
}
function switchDisplay(mode){
  rememberLineChoice();
  const personal=!activeLayoutKey&&preferredDisplay(mode);
  if(!activeLayoutKey)setDisplay(personal||defaultDisplay(mode));
  layoutMode=mode;
  const choice=lineChoices[mode]||personal||defaultDisplay(mode);
  edgeStyle=choice.style;
  hybridRules=validRules(choice.rules);
  legacyLines=choice.legacy===true;
}
function legacyHybridRules(){
  // Older Hybrid only drew membership and manual links directly.
  return Object.fromEntries(Object.keys(mapRelations).map(key=>[
    key,['subnet_membership','manual_subnet'].includes(key)?'direct':'orthogonal'
  ]));
}
function restoreLineSettings(snapshot){
  lineChoices={};
  for(const mode of Object.keys(mapModes)){
    const choice=snapshot.lineChoices?.[mode];
    if(choice&&Object.hasOwn(lineLabels,choice.style)){
      lineChoices[mode]={style:choice.style,rules:validRules(choice.rules),legacy:choice.legacy===true};
    }
  }
  // Old Hierarchy boards always drew right angles, regardless of the stored selector.
  legacyLines=snapshot.lineFormat!==1;
  hybridRules=validRules(snapshot.hybridRules);
  edgeStyle=legacyLines&&layoutMode==='hierarchy'?'orthogonal':
    Object.hasOwn(lineLabels,snapshot.edgeStyle)?snapshot.edgeStyle:'direct';
  if(legacyLines&&edgeStyle==='hybrid')hybridRules=legacyHybridRules();
}
function setDisplay(p){
  lineDisplay=normalizedLines(p.lines)||{...defaultLines};
  splitLineGroups.clear();
  subnetExpansion=p.expansion==='nudge'?'nudge':'fit';
  layoutMode=$('layoutPreset').value=p.mode;
  edgeStyle=$('edgeStyle').value=p.style;
  legacyLines=false;
  hybridRules=validRules(p.rules);
  gridSize=p.grid;
  $('gridSnap').value=String(gridSize);
  lineMagnet=p.magnet;
  $('lineMagnet').value=lineMagnet?'on':'off';
  showPointToPointTransit=p.transit;
  $('transitVisibility').value=showPointToPointTransit?'show':'hide';
  setMinimapVisibility(p.minimap!=='off');
  if(p.minimap!=='off'){
    $('minimapSize').value=p.minimap;
    setMinimapSize(p.minimap);
  }
}
function validPreferences(value){
  if(!value||!Number.isSafeInteger(value.version)||value.version<0||
     !Object.hasOwn(mapModes,value.startup)||!Array.isArray(value.presets)||value.presets.length>64||
     !value.preferred||typeof value.preferred!=='object'||Array.isArray(value.preferred))return false;
  const names=new Set();
  for(const p of value.presets){
    if(!p||typeof p.name!=='string'||!p.name.trim()||p.name.length>60||names.has(p.name)||
       !Object.hasOwn(mapModes,p.mode)||!Object.hasOwn(lineLabels,p.style)||
       ![0,20,40].includes(p.grid)||typeof p.magnet!=='boolean'||typeof p.transit!=='boolean'||
       !['off','small','medium','large'].includes(p.minimap)||!p.rules||typeof p.rules!=='object'||
       Array.isArray(p.rules)||Object.keys(validRules(p.rules)).length!==Object.keys(p.rules).length||
       (p.expansion!==undefined&&!['fit','nudge'].includes(p.expansion))||
       (p.lines!==undefined&&!normalizedLines(p.lines))||
       Object.keys(p).some(k=>!['name','mode','style','rules','grid','magnet','minimap','transit','expansion','lines'].includes(k)))return false;
    names.add(p.name);
  }
  return Object.entries(value.preferred).every(([mode,name])=>value.presets.some(p=>p.mode===mode&&p.name===name))
    &&Object.keys(value).every(k=>['version','startup','preferred','presets'].includes(k));
}
function readPreferences(response,data){
  try{
    if(!response.ok)return;
    if(serverWorkspaceEnabled){
      const saved=data.map_preferences===undefined?emptyPreferences():data.map_preferences;
      if(!validPreferences(saved))return;
      preferences=saved;
      presetStorage=serverWorkspaceAnalyst.role==='viewer'?'viewer':'account';
    }else if(data.server_persistence===false){
      const local=JSON.parse(localStorage.getItem(presetKey)||'null');
      if(local!==null&&!validPreferences(local))return;
      if(local)preferences=local;
      presetStorage='browser';
    }
  }catch{presetStorage='unavailable';}
}
function initialDisplay(){
  const mode=preferences.startup==='grid'?'hierarchy':preferences.startup;
  return preferredDisplay(mode)||defaultDisplay(mode);
}
function samplePath(a,b,style){
  const [x,y]=a,[u,v]=b;
  const mid=(y+v)/2;
  if(style==='curved')return curvedPath({x,y},{x:u,y:v});
  if(style==='orthogonal')return 'M '+x+' '+y+' V '+mid+' H '+u+' V '+v;
  return 'M '+x+' '+y+' L '+u+' '+v;
}
function curvedPath(a,b){
  // Symmetric controls keep the midpoint label on the curve.
  const x=(a.x+b.x)/2,y=(a.y+b.y)/2;
  const controls=Math.abs(a.x-b.x)>Math.abs(a.y-b.y)?
    [x,a.y,x,b.y]:[a.x,y,b.x,y];
  return 'M '+a.x+' '+a.y+' C '+controls.join(' ')+' '+b.x+' '+b.y;
}
function previewPreset(){
  const p=readDraft(),svg=$('mpPreview');
  const combine=p.lines.paths==='combine';
  $('mpPathHint').textContent=combine
    ?'Select a count to inspect or separate its connections. Only matching lines in the same scope can share a segment. This adds no network hop.'
    :'Each connection follows its own path. Lines can still cross or overlap. Manual routes and traceroutes always stay separate.';
  $('mpExpansionHint').textContent=p.expansion==='nudge'
    ?'Move an unlocked subnet slightly while expanded. Locked or crowded boxes stay in place and scroll.'
    :'Keep the subnet in place. Scroll through hosts when the list reaches another object.';
  const points={
    hierarchy:[[150,14],[76,62],[224,62],[28,112],[116,112],[184,112],[272,112]],
    web:[[150,64],[70,24],[225,24],[20,63],[85,108],[215,108],[280,63]],
    grid:[[42,20],[150,20],[258,20],[42,106],[150,106],[258,106]]
  }[p.mode];
  svg.replaceChildren();
  const paint={stroke:p.lines.color==='auto'?'currentColor':'var(--'+p.lines.color+')',
    'stroke-width':p.lines.width==='bold'?4:p.lines.width==='thin'?1:2,
    opacity:p.lines.opacity==='soft'?0.5:1,fill:'none'};
  const joint=p.mode==='hierarchy'?[150,38]:p.mode==='grid'?[86,60]:[150,35];
  const branches=p.mode==='hierarchy'?[1,2]:p.mode==='grid'?[1,3]:[1,2,3];
  if(combine)svg.append(svgEl('path',{d:samplePath(points[0],joint,'direct'),...paint}));
  for(let i=1;i<points.length;i++){
    const from=p.mode==='web'?0:p.mode==='grid'?[0,0,1,0,1,2][i]:Math.floor((i-1)/2);
    const style=displayShape(i<3?'topology_neighbor':'subnet_membership',p.style,p.rules);
    const start=combine&&branches.includes(i)?joint:points[from];
    svg.append(svgEl('path',{d:samplePath(start,points[i],style),...paint}));
  }
  if(combine){
    const [cx,cy]=joint;
    svg.append(svgEl('circle',{cx,cy,r:10,fill:'var(--panel)',stroke:'currentColor'}));
    const count=svgEl('text',{x:cx,y:cy+4,'text-anchor':'middle','font-size':12,fill:'currentColor'});
    count.textContent=branches.length;svg.append(count);
  }
  for(const [i,[x,y]] of points.entries()){
    svg.append(svgEl('rect',{x:x-18,y:y-10,width:36,height:20,rx:5,stroke:'currentColor',
      fill:i===0?'currentColor':'var(--panel)','stroke-width':2}));
  }
  $('mpSummary').textContent=mapModes[p.mode]+' · '+lineLabels[p.style];
  $('mpHint').textContent=p.mode==='hierarchy'&&p.style!=='orthogonal'?
    'Keeps the hierarchy and uses your line choice.':'Existing locks, positions and line overrides stay in place.';
  $('mpHybrid').hidden=p.style!=='hybrid';
  for(const select of $('mpRules').querySelectorAll('select')){
    select.parentNode.querySelector('path').setAttribute('d',samplePath([2,4],[44,21],select.value));
  }
}
function readDraft(){
  const rules={};
  for(const s of $('mpRules').querySelectorAll('select')){
    const key=s.dataset.rule;
    if(s.value!==mapRelations[key][1])rules[key]=s.value;
  }
  const lines={...defaultLines};
  for(const field of $('mpLinePanel').querySelectorAll('[data-line]')){
    lines[field.dataset.line]=field.type==='checkbox'?field.checked:field.value;
  }
  return {mode:$('mpMode').value,style:$('mpShape').value,rules,lines,
    grid:Number($('mpGrid').value),magnet:$('mpMagnet').checked,
    minimap:$('mpMini').value,transit:$('mpTransit').checked,expansion:$('mpExpansion').value};
}
let draftMode,draftLines={};
function showDraft(p){
  const lines=normalizedLines(p.lines)||defaultLines;
  for(const field of $('mpLinePanel').querySelectorAll('[data-line]')){
    if(field.type==='checkbox')field.checked=lines[field.dataset.line];
    else field.value=lines[field.dataset.line];
  }
  draftMode=p.mode;
  $('mpMode').value=p.mode;
  $('mpShape').value=p.style;
  $('mpGrid').value=String(p.grid);
  $('mpMagnet').checked=p.magnet;
  $('mpMini').value=p.minimap;
  $('mpTransit').checked=p.transit;
  $('mpExpansion').value=p.expansion==='nudge'?'nudge':'fit';
  for(const s of $('mpRules').querySelectorAll('select'))s.value=hybridShape(s.dataset.rule,p.rules);
  previewPreset();
}
function fillPresetPicker(index=-1){
  const picker=$('mpSource');
  picker.replaceChildren(new Option('Current map','current'));
  for(const [label,items,key] of [['Starters',starters,'starter'],['Personal',preferences.presets,'personal']]){
    if(!items.length)continue;
    const group=document.createElement('optgroup');
    group.label=label;
    items.forEach((p,i)=>group.append(new Option(p.name,key+i)));
    picker.append(group);
  }
  if(index>=0)picker.value='personal'+index;
}
function fillPreferred(){
  $('mpStartup').value=preferences.startup==='grid'?'hierarchy':preferences.startup;
  for(const mode of Object.keys(mapModes)){
    const field=$('mpDefault-'+mode);
    field.replaceChildren(new Option('Built-in · '+lineLabels[standardLines[mode]],''));
    for(const p of preferences.presets)if(p.mode===mode)field.append(new Option(p.name,p.name));
    field.value=preferences.preferred[mode]||'';
  }
}
function setPresetAction(){
  const personal=$('mpSource').value.startsWith('personal');
  $('mpSave').textContent=personal?'Update preset':'Save preset';
  $('mpName').readOnly=personal;
}
function selectDraft(){
  draftLines={};
  const selected=$('mpSource').value;
  $('mpSource').querySelector('option[value=copy]')?.remove();
  const p=selected==='current'?currentDisplay():selected.startsWith('starter')?
    starters[Number(selected.slice(7))]:preferences.presets[Number(selected.slice(8))];
  $('mpName').value=p.name||'';
  setPresetAction();
  const mode=selected!=='current'&&p.mode==='grid'?'hierarchy':p.mode;
  showDraft({...defaultDisplay(mode),...p,mode});
  $('mpNotice').textContent='Apply changes this map only. Enter edit mode to Undo.';
}
function openPresetEditor(){
  const editable=['account','browser'].includes(presetStorage);
  $('mpPersonal').hidden=$('mpDefaults').hidden=!editable;
  $('mpStorage').textContent=presetStorage==='browser'?'Saved in this browser only.':'Saved to your account across scopes. Board content stays separate.';
  $('mpDuplicate').hidden=!editable;
  fillPresetPicker();
  fillPreferred();
  selectDraft();
  for(const panel of $('mapPresets').querySelectorAll('details'))panel.open=false;
  if(!editable)$('mpNotice').textContent=presetStorage==='viewer'?'Viewers can preview and apply temporarily.':'Personal storage unavailable. You can still preview and apply.';
  $('mapPresets').showModal();
}
async function persistPreferences(next,selected=-1){
  if(presetBusy||!['account','browser'].includes(presetStorage))return;
  presetBusy=true;
  const dialog=$('mapPresets');
  const controls=[...dialog.querySelectorAll('button:not(#mpClose),input,select')];
  $('openPresets').disabled=true;
  for(const el of controls)el.disabled=true;
  $('mpNotice').textContent='Saving…';
  try{
    if(presetStorage==='account'){
      const uncertain='Save could not be confirmed. Reload and check your presets before retrying.';
      let response,saved;
      try{
        response=await fetch('/api/workspaces/map-preferences',{
          method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(next),
          signal:AbortSignal.timeout(15000)
        });
        if(response.ok)saved=await response.json();
      }catch{throw Error(uncertain);}
      if(response.status===409)throw Error('Presets changed elsewhere. Reload before saving.');
      if(response.status===422)throw Error('Check your preset name and settings.');
      if(!validPreferences(saved)||saved.version!==next.version+1)throw Error(uncertain);
      preferences=saved;
    }else{
      const stored=JSON.parse(localStorage.getItem(presetKey)||'null');
      if((stored!==null&&!validPreferences(stored))||(stored?.version||0)!==next.version)throw Error('Presets changed elsewhere. Reload before saving.');
      const saved={...next,version:next.version+1};
      localStorage.setItem(presetKey,JSON.stringify(saved));
      preferences=saved;
    }
    if(selected>=0){
      fillPresetPicker(selected);
      setPresetAction();
    }
    fillPreferred();
    $('mpNotice').textContent=selected>=0?'Preset saved. Use Apply to change this map.':'Defaults saved for new maps.';
  }catch(e){
    $('mpNotice').textContent=e.message||'Could not save preferences.';
    if(!dialog.open){
      $('notice').hidden=false;
      $('notice').className='bad';
      $('notice').textContent=$('mpNotice').textContent;
    }
  }finally{
    for(const el of controls)el.disabled=false;
    $('openPresets').disabled=false;
    presetBusy=false;
  }
}
function savePreset(){
  const next=structuredClone(preferences),name=$('mpName').value.trim(),mode=$('mpMode').value;
  const selection=$('mpSource').value;
  let index=selection.startsWith('personal')?Number(selection.slice(8)):next.presets.length;
  if(!name||next.presets.some((p,i)=>i!==index&&p.name.toLowerCase()===name.toLowerCase())){
    $('mpNotice').textContent='Enter a unique name for your preset.';
    $('mpName').focus();
    return;
  }
  if(index>=64){$('mpNotice').textContent='You have 64 presets. Update an existing one.';return;}
  if(next.presets[index]&&next.presets[index].mode!==mode&&next.preferred[next.presets[index].mode]===name){
    $('mpNotice').textContent='Duplicate this default preset to change its layout.';
    return;
  }
  $('mpName').value=name;
  next.presets[index]={name,...readDraft()};
  persistPreferences(next,index);
}
function setupPresets(){
  for(const [mode,label] of Object.entries(mapModes)){
    // Keep legacy boards editable without offering Grid for new layouts.
    const option=new Option(label,mode);
    option.hidden=option.disabled=mode==='grid';
    $('mpMode').append(option);
    if(mode!=='grid')$('mpStartup').append(new Option(label,mode));
    const row=document.createElement('label'),select=document.createElement('select');
    row.hidden=mode==='grid';
    row.textContent=label;
    select.id='mpDefault-'+mode;
    row.append(select);
    $('mpChoices').append(row);
  }
  for(const [key,[label]] of Object.entries(mapRelations)){
    const row=document.createElement('label'),select=document.createElement('select');
    row.className='mp-rule';
    row.textContent=label;
    const svg=svgEl('svg',{viewBox:'0 0 46 25','aria-hidden':'true'});
    svg.append(svgEl('path',{stroke:'currentColor','stroke-width':2,fill:'none'}));
    select.dataset.rule=key;
    for(const value of ['direct','orthogonal'])select.append(new Option(lineLabels[value],value));
    row.append(svg,select);
    $('mpRules').append(row);
  }
  $('openPresets').onclick=openPresetEditor;
  $('mpClose').onclick=()=>$('mapPresets').close();
  $('mpSource').onchange=selectDraft;
  $('mpMode').onchange=()=>{
    const draft=readDraft(),mode=draft.mode;
    draftLines[draftMode]={style:draft.style,rules:draft.rules};
    const choice=draftLines[mode]||lineChoices[mode]||preferredDisplay(mode)||defaultDisplay(mode);
    showDraft({...draft,style:choice.style,rules:choice.rules});
  };
  $('mapPresets').addEventListener('change',previewPreset);
  $('mpDuplicate').onclick=()=>{
    const name=$('mpName').value||mapModes[$('mpMode').value];
    if(!$('mpSource').querySelector('option[value=copy]'))$('mpSource').append(new Option('New copy','copy'));
    $('mpSource').value='copy';
    setPresetAction();
    $('mpName').value=name.slice(0,55)+' copy';
    $('mpName').select();
    $('mpNotice').textContent='Choose a name and save the new copy.';
  };
  $('mpReset').onclick=()=>{showDraft(defaultDisplay($('mpMode').value));$('mpNotice').textContent='Draft reset to built-in settings.';};
  $('mpSave').onclick=savePreset;
  $('mpSaveDefaults').onclick=()=>{
    const preferred={};
    for(const mode of Object.keys(mapModes)){
      const name=$('mpDefault-'+mode).value;
      if(name)preferred[mode]=name;
    }
    persistPreferences({...preferences,preferred,startup:$('mpStartup').value});
  };
  $('mpResetDefaults').onclick=()=>persistPreferences({...preferences,preferred:{},startup:'hierarchy'});
  $('mpApply').onclick=()=>{
    if(!topology||layoutSaveBlocks('applying a preset'))return;
    const draft=readDraft(),current=currentDisplay();
    const sameRules=Object.keys(mapRelations).every(key=>
      hybridShape(key,draft.rules)===hybridShape(key,current.rules));
    const sameAppearance=Object.keys(defaultLines).every(k=>current.lines[k]===draft.lines[k]);
    if(sameRules&&sameAppearance&&Object.keys(draft).every(k=>k==='rules'||k==='lines'||current[k]===draft[k])){
      $('mapPresets').close();
      return;
    }
    const before=capturePresentation();
    const sameLines=sameRules&&draft.mode===current.mode&&draft.style===current.style;
    const keepLegacy=legacyLines&&sameLines;
    if(draft.mode!==current.mode)rememberLineChoice();
    setDisplay(draft);
    legacyLines=keepLegacy;
    if(!sameLines)rememberLineChoice();
    renderMap();
    commitHistorySnapshot(before,'apply Map preset');
    $('mapPresets').close();
    requestAnimationFrame(fitMap);
  };
}
'''.replace("__MAP_RELATIONS__", json.dumps(RELATIONS)).replace(
    "__DEFAULT_LINES__", json.dumps(LineDisplay().model_dump())
)

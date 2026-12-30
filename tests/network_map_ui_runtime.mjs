import assert from "node:assert/strict";
import fs from "node:fs";
const location={search:"",origin:"https://nct.invalid"};

const source = ["network_map_ui", "map_link_review_ui"].map(name =>
  fs.readFileSync(new URL("../app/"+name+".py", import.meta.url), "utf8")).join("\n");

function handler(name, asyncFunction = false, raw = false) {
  const prefix = asyncFunction ? "async function" : "function";
  const match = source.match(new RegExp(`^${prefix} ${name}\\(.*$`, "m"));
  assert.ok(match, `Could not find ${name} in app/network_map_ui.py`);
  const rest = source.slice(match.index + match[0].length);
  const block = match[0].trimEnd().endsWith("{") ? rest.match(/^[\s\S]*?^}/m) : null;
  const declaration = match[0] + (block?.[0] ?? "");
  return raw ? declaration : declaration.replaceAll("{{", "{").replaceAll("}}", "}");
}

await eval(`(() => {
  ${handler("scopedMapGraph",false,true)}
  const source={
    nodes:[
      {id:'private-source-1',kind:'host',scope_id:'a',declaration_only:true,ip:'192.0.2.1',services:[{scope_id:'private',ip:'private'}]},
      {id:'net',kind:'subnet',scope_id:'a',network:'192.0.2.0/24',sources:['private']},
      {id:'hidden',kind:'host',scope_id:'private',ip:'192.0.2.1'},
      {id:'mixed',scope_id:'a',capture_scope_ids:['a','private']},
      {id:'conflict',scope_id:'a',collection_scope_id:'private'},
      {id:'duplicate',scope_id:'a'},{id:'duplicate',scope_id:'private'},
      {id:'legacy',label:'private'}
    ],
    edges:[
      {source:'private-source-1',target:'net',relation:'membership',label:'private'},
      {source:'hidden',target:'net'},{source:'mixed',target:'net'},
      {source:'private-source-1',target:'net',scope_id:'private'}
    ],
    summary:{private:1},warnings:['private']
  };
  const graph=scopedMapGraph(source,'a','Office');
  assert.equal(graph.nodes.length,2);
  assert.equal(graph.nodes[0].declaration_only,true);
  assert.deepEqual(graph.edges,[{source:'node-1',target:'node-2',relation:'membership'}]);
  assert.doesNotMatch(JSON.stringify(graph),/private|duplicate|legacy|mixed|conflict/);
  assert.equal(scopedMapGraph(source,'unresolved',''),null);
  assert.equal(scopedMapGraph(source,'',''),null);
  assert.equal(source.nodes[0].id,'private-source-1');
})()`);

await eval(`(() => {
  let summaryTop=0,canvasTop=58;
  const properties=new Map(),expandedTopHistory=[];
  const shell={
    getBoundingClientRect:()=>({top:0,left:0,right:1200,bottom:900}),
    style:{setProperty:(name,value)=>{
      properties.set(name,value);
      if(name==='--expanded-safe-top'){
        expandedTopHistory.push(Number.parseFloat(value));
        summaryTop=Number.parseFloat(value);
        canvasTop=summaryTop+67;
      }
    }},
  };
  const canvas={getBoundingClientRect:()=>({top:canvasTop,left:0,right:1200,bottom:900})};
  const expandedControls={hidden:false,getBoundingClientRect:()=>({top:12,bottom:50})};
  const scaleControls={getBoundingClientRect:()=>({top:12,bottom:63})};
  const document={
    body:{classList:{contains:name=>name==='map-expanded'}},
    querySelector:selector=>selector==='.map-shell'?shell:selector==='.zoom-controls'?scaleControls:null,
  };
  const $=id=>id==='mapCanvas'?canvas:id==='expandedWorkspaceControls'?expandedControls:null;
  ${handler("expandedFloatingControlsSafeTop")}
  ${handler("expandedControlSafeTop")}
  ${handler("updateMapControlsCanvasBounds")}

  updateMapControlsCanvasBounds();
  const stableSummaryTop=summaryTop,stableCanvasTop=canvasTop;
  for(let index=0;index<4;index+=1)updateMapControlsCanvasBounds();
  assert.equal(stableSummaryTop,71,'summary begins below the floating controls');
  assert.equal(summaryTop,stableSummaryTop,'repeated updates must not push the summary downward');
  assert.equal(canvasTop,stableCanvasTop,'repeated updates must not push the canvas downward');
  assert.deepEqual(expandedTopHistory,[71,71,71,71,71]);
  assert.equal(properties.get('--map-control-top'),'148px');
})()`);

await eval(`(() => {
  let state={x:0},activeLayoutKey=null,cleanLayoutSnapshot=null,cleanLayoutFingerprint=null,workingLayoutDirty=false,layoutSaveInFlight=false,serverWorkspaceEnabled=true,serverWorkspaceAnalyst={username:'alice',role:'analyst'};
  const active={layout_id:'layout-a',name:'Alpha',owner:'alice',version:3};
  const controls=new Map();
  for(const id of ['layoutDirtyBar','layoutDirtyMessage','saveCurrentLayout','expandedSaveCurrent','discardLayoutChanges','expandedSaveAsNew','saveLayout','loadLayout','resetLayout','deleteLayout','setDefaultLayout','shareLayout','unsavedOverwrite','unsavedSaveAsNew','unsavedDiscard','unsavedStay'])controls.set(id,{hidden:true,disabled:false,textContent:''});
  const $=id=>controls.get(id);
  const capturePresentation=()=>JSON.parse(JSON.stringify(state));
  const readNamedLayouts=()=>[active];
  const selectedNamedLayout=()=>active;
  const layoutKey=layout=>layout.layout_id;
  const layoutOwnedByAnalyst=layout=>layout.owner==='alice';
  const updateLayoutWorkspaceStatus=()=>{};
  const updateHistoryButtons=()=>{};
  const restorePresentation=snapshot=>{state=JSON.parse(JSON.stringify(snapshot));};
  const undoStack=[],redoStack=[];
  ${handler("presentationFingerprint")}
  ${handler("activeNamedLayout")}
  const topology={nodes:[]};
  ${handler("canLoadLayout")}
  ${handler("syncLayoutDirtyState")}
  ${handler("markLayoutClean")}
  ${handler("commitHistorySnapshot")}
  ${handler("undoPresentation")}

  markLayoutClean(active,state);
  state={x:1};
  commitHistorySnapshot({x:0},'move object');
  assert.equal(workingLayoutDirty,true);
  assert.equal($('layoutDirtyBar').hidden,false);
  assert.equal($('saveCurrentLayout').disabled,false);
  undoPresentation();
  assert.equal(state.x,0);
  assert.equal(workingLayoutDirty,false,'undoing to the saved baseline clears dirty state');
  assert.equal($('layoutDirtyBar').hidden,true);
})()`);

await eval(`(async () => {
  let state={x:1},activeLayoutKey='layout-a',cleanLayoutSnapshot={x:0},cleanLayoutFingerprint=JSON.stringify({x:0}),workingLayoutDirty=true,layoutSaveInFlight=false,pendingLayoutTransition='stay';
  let serverWorkspaceEnabled=true,serverWorkspaceAnalyst={username:'alice',role:'analyst'},serverLayouts=[{layout_id:'layout-a',name:'Alpha',owner:'alice',version:3,is_default:true}],request=null,resolveRequest,requestCount=0;
  const controls=new Map();
  for(const id of ['layoutDirtyBar','layoutDirtyMessage','saveCurrentLayout','expandedSaveCurrent','discardLayoutChanges','expandedSaveAsNew','saveLayout','loadLayout','resetLayout','deleteLayout','setDefaultLayout','shareLayout','unsavedOverwrite','unsavedSaveAsNew','unsavedDiscard','unsavedStay','layoutName','expandedLayoutName','notice'])controls.set(id,{hidden:true,disabled:false,textContent:'',value:'Alpha',className:''});
  const $=id=>controls.get(id);
  const capturePresentation=()=>JSON.parse(JSON.stringify(state));
  const readNamedLayouts=()=>serverLayouts;
  const selectedNamedLayout=()=>serverLayouts[0];
  const writeNamedLayouts=()=>{};
  const layoutKey=layout=>layout.layout_id||layout.name;
  const layoutOwnedByAnalyst=layout=>layout.owner===serverWorkspaceAnalyst.username;
  const updateLayoutWorkspaceStatus=()=>{};
  const refreshNamedLayouts=()=>{};
  const fetch=(url,options)=>new Promise(resolve=>{requestCount+=1;request={url,options};resolveRequest=resolve;});
  ${handler("presentationFingerprint")}
  ${handler("activeNamedLayout")}
  ${handler("layoutSaveBlocks")}
  const topology={nodes:[]};
  ${handler("canLoadLayout")}
  ${handler("syncLayoutDirtyState")}
  ${handler("loadNamedLayout")}
  ${handler("discardLayoutChanges")}
  ${handler("closeUnsavedLayoutDialog")}
  ${handler("persistNamedLayout", true)}

  const save=persistNamedLayout('Alpha',capturePresentation(),serverLayouts[0]);
  await Promise.resolve();
  const payload=JSON.parse(request.options.body);
  assert.equal(payload.layout_id,'layout-a');
  assert.equal(payload.expected_version,3);
  assert.equal($('loadLayout').disabled,true,'loading is disabled while a save is pending');
  assert.equal($('unsavedSaveAsNew').disabled,true,'duplicate dialog saves are disabled');
  assert.equal($('unsavedStay').disabled,true,'the original save transition cannot be replaced while pending');
  const duplicate=await persistNamedLayout('Alpha duplicate',capturePresentation(),null);
  assert.equal(duplicate,null,'a second save cannot start while the first is pending');
  assert.equal(requestCount,1,'only one save request is sent');
  let loadCount=0,dialogCount=0;
  const performLoadNamedLayout=()=>{loadCount+=1;};
  const openUnsavedLayoutDialog=()=>{dialogCount+=1;};
  loadNamedLayout();
  assert.equal(loadCount,0,'a different layout cannot replace the canvas while saving');
  assert.equal(dialogCount,0,'loading does not replace the original pending transition');
  assert.equal(discardLayoutChanges(true),false,'discard cannot replace the canvas while saving');
  assert.equal(closeUnsavedLayoutDialog(),false,'Stay cannot clear the original transition while saving');
  assert.equal(pendingLayoutTransition,'stay');
  state={x:2};
  resolveRequest({ok:true,json:async()=>({layout_id:'layout-a',name:'Alpha',owner:'alice',version:4,snapshot:{x:1}})});
  const result=await save;
  assert.equal(result.currentWasSaved,false);
  assert.equal(workingLayoutDirty,true,'edits made during a save remain unsaved');
  assert.match($('notice').textContent,/newer map changes still need to be saved/);

  const failed=persistNamedLayout('Alpha',capturePresentation(),serverLayouts[0]);
  await Promise.resolve();
  resolveRequest({ok:false,json:async()=>({detail:'version conflict'})});
  assert.equal(await failed,null);
  assert.equal(workingLayoutDirty,true,'failed save must retain dirty state');
  assert.equal(pendingLayoutTransition,'stay','failed save must not continue navigation');
  assert.match($('notice').textContent,/were not saved: version conflict/);
})()`);

await eval(`(async () => {
  let state={x:2},activeLayoutKey='layout-a',cleanLayoutSnapshot={x:1},cleanLayoutFingerprint=JSON.stringify({x:1}),workingLayoutDirty=true,layoutSaveInFlight=false;
  let serverWorkspaceEnabled=true,serverWorkspaceAnalyst={username:'alice',role:'analyst'},serverLayouts=[{layout_id:'layout-a',name:'Alpha',owner:'alice',version:3}];
  const controls=new Map();
  for(const id of ['layoutDirtyBar','layoutDirtyMessage','saveCurrentLayout','expandedSaveCurrent','discardLayoutChanges','expandedSaveAsNew','saveLayout','loadLayout','resetLayout','deleteLayout','setDefaultLayout','shareLayout','unsavedOverwrite','unsavedSaveAsNew','unsavedDiscard','unsavedStay','layoutName','expandedLayoutName','notice'])controls.set(id,{hidden:true,disabled:false,textContent:'',value:'Alpha',className:''});
  const $=id=>controls.get(id);
  const capturePresentation=()=>JSON.parse(JSON.stringify(state));
  const readNamedLayouts=()=>serverLayouts;
  const selectedNamedLayout=()=>serverLayouts[0]||null;
  const layoutKey=layout=>layout.layout_id||layout.name;
  const layoutOwnedByAnalyst=layout=>layout.owner===serverWorkspaceAnalyst.username;
  const updateLayoutWorkspaceStatus=()=>{};
  const refreshNamedLayouts=()=>{};
  const confirm=()=>true;
  const fetch=async()=>({ok:true,json:async()=>({deleted:true})});
  ${handler("presentationFingerprint")}
  ${handler("activeNamedLayout")}
  ${handler("layoutSaveBlocks")}
  const topology={nodes:[]};
  ${handler("canLoadLayout")}
  ${handler("syncLayoutDirtyState")}
  ${handler("markLayoutClean")}
  ${handler("deleteNamedLayout", true, true)}

  await deleteNamedLayout();
  assert.deepEqual(state,{x:2},'deleting the saved copy does not discard visible edits');
  assert.equal(activeLayoutKey,null,'the deleted saved layout no longer owns the canvas');
  assert.equal(workingLayoutDirty,true,'visible edits remain protected as unsaved work');
  assert.equal($('layoutDirtyBar').hidden,false,'navigation will still offer save/discard/stay choices');
  assert.match($('notice').textContent,/still has unsaved changes/);
})()`);

await eval(`(() => {
  const wrappers=[];
  const document={createElement:()=>({className:'',dataset:{},attributes:{},setAttribute(name,value){this.attributes[name]=value},append(node){this.child=node;node.parentElement=this}})};
  const makeTable=label=>({previousElementSibling:{textContent:label},parentElement:{classList:{contains:()=>false}},replaceWith(wrapper){wrappers.push(wrapper)}});
  const tables=[makeTable('Open services'),makeTable('MAC evidence')];
  const root={querySelectorAll:selector=>selector==='table'?tables:[]};
  ${handler("wrapDetailsTables")}

  wrapDetailsTables(root);
  assert.equal(wrappers.length,2);
  for(const wrapper of wrappers){
    assert.equal(wrapper.className,'table-wrap');
    assert.equal(wrapper.dataset.nctTableMode,'contained');
    assert.equal(wrapper.attributes.role,'region');
    assert.equal(wrapper.tabIndex,0);
    assert.match(wrapper.attributes['aria-label'],/table$/);
    assert.ok(wrapper.child,'the original table remains inside the new scrolling region');
  }
})()`);

await eval(`(() => {
  const esc=value=>String(value??'').replace(/[&<>"']/g,character=>character);
  ${handler("serviceObservedAddress")}
  ${handler("interfaceObservedAddresses")}
  ${handler("serviceExposureGroup")}
  ${handler("serviceEvidenceMarkup")}
  ${handler("renderServiceGroups")}
  const node={kind:'device',ip:'192.0.2.1',addresses:['192.0.2.1','10.0.0.1'],interfaces:[{name:'wan0',zone:'WAN',addresses:['192.0.2.1/24']},{name:'lan0',zone:'LAN',addresses:['10.0.0.1/24']}]};
  const services=[
    {address:'192.0.2.1',port:443,protocol:'tcp',service:'https',product:'nginx',version:'1.26',sources:[{label:'WAN scan',url:'/source/wan'}]},
    {address:'10.0.0.1',port:443,protocol:'tcp',service:'https',product:'admin portal',version:'4',sources:[{label:'LAN scan'}]},
    {address:'172.16.0.1',port:22,protocol:'tcp',service:'ssh',product:'OpenSSH'},
  ];
  const html=renderServiceGroups(node,services);
  assert.match(html,/WAN · 192\.0\.2\.1/);
  assert.match(html,/LAN · 10\.0\.0\.1/);
  assert.match(html,/Interface \\/ address not established/);
  assert.match(html,/Observed address 172\.16\.0\.1/);
  assert.match(html,/WAN scan/);
  const mixed=serviceEvidenceMarkup({sources:['automated_nmap','nmap_import','automated_nmap','nmap_import','arkime','configuration_output','device_configuration'].map((kind,i)=>({kind,label:'Item '+i,url:'/item/'+i}))});
  assert.equal((mixed.match(/<summary>/g)||[]).length,3);
  for(const title of ['Nmap (4)','Arkime (1)','Device configuration (2)'])assert.ok(mixed.includes(title));
  assert.equal((mixed.match(/href=/g)||[]).length,7);
  assert.doesNotMatch(serviceEvidenceMarkup({sources:[{kind:'automated_nmap',label:'Arkime'}]}),/summary>Arkime/);
  assert.doesNotMatch(serviceEvidenceMarkup({sources:[]}),/<details/);
  assert.doesNotMatch(serviceEvidenceMarkup({sources:[null,{},[],{kind:'arkime',label:' '}]}),/<details/);
  assert.doesNotMatch(serviceEvidenceMarkup({sources:[{label:'Invalid',url:'javascript:alert(1)'}]}),/href=/);
  for(const url of ['/'+String.fromCharCode(9)+'/outside.test','//outside.test','/'+String.fromCharCode(92)+'outside.test']){
    assert.doesNotMatch(serviceEvidenceMarkup({sources:[{label:'Invalid',url}]}),/href=/);
  }
  assert.match(serviceEvidenceMarkup({sources:[{kind:'custom',label:'Unknown format'}]}),/Other evidence/);
  assert.equal((html.match(/443\\/tcp/g)||[]).length,2,'the same port on two interfaces remains two attributable rows');
  assert.ok(html.indexOf('443/tcp')<html.indexOf('nginx'),'the port and matching fingerprint are rendered in one row');
  const ambiguousNode={kind:'device',addresses:['10.1.0.1'],interfaces:[{name:'red',zone:'RED',addresses:['10.1.0.1/24']},{name:'blue',zone:'BLUE',addresses:['10.1.0.1/24']}]};
  assert.equal(serviceExposureGroup(ambiguousNode,{address:'10.1.0.1',port:443}).kind,'unmatched','duplicate retained interface addresses cannot be attributed by array order');
  assert.equal(serviceExposureGroup(ambiguousNode,{address:'10.1.0.1',interface:'blue',port:443}).label,'BLUE · 10.1.0.1','an explicit retained interface resolves an otherwise ambiguous address');
})()`);

await eval(`(() => {
  ${handler("reviewTransit",false,true)}
  ${handler("reviewStyle",false,true)}
  let detailsSuppressed=true,toggleForce=null,syncForce=null;
  let focused=false,focusOptions=null;
  const missionRole={focus(options){focused=true;focusOptions=options}};
  const details={querySelector:selector=>selector==='.mission-role-details'?missionRole:null,focus(){throw new Error('role details should receive focus')}};
  let expanded=false,controlsBoundsUpdates=0;
  const open={},summary={hidden:true,_html:'',set innerHTML(value){this._html=value},get innerHTML(){return this._html}},workspace={classList:{contains:name=>name==='map-expanded'&&expanded}};
  const $=id=>id==='selectedObjectSummary'?summary:id==='mapWorkspace'?workspace:id==='openSelectedDetails'?open:id==='details'?details:null;
  const esc=value=>String(value),compactServicePorts=()=> '53/tcp, 53/udp',osInferenceTitle=()=> 'Declared role',displayOs=()=> 'Unclassified';
  const toggleWorkspace=force=>{toggleForce=force},syncDetailsVisibility=force=>{syncForce=force};
  const requestAnimationFrame=callback=>callback();
  const updateMapControlsCanvasBounds=()=>{controlsBoundsUpdates++};
  ${handler("openSelectedObjectDetails")}
  ${handler("reportedConnectionInterface")}
  ${handler("connectionSpeed")}
  ${handler("mapTrafficLink")}
  const manualDevices=new Map([['m',{scope:'lab',scopeLabel:'Old label'}]]);
  const topology={scope_labels:{lab:'Lab'},nodes:[
    {scope_id:'lab',scope_label:'Historical name'},
    {scope_id:'b'.repeat(32),scope_label:'b'.repeat(32)},
    {scope_id:'east',scope_label:null},{scope_id:'east',scope_label:'East campus'},
    {scope_id:'west',scope_label:'West campus'},{scope_id:'west'},
    {}
  ]};
  ${handler("mapScopeNames")}
  topology.nodes.push({scope_id:'other',scope_label:'Lab'},{scope_id:'all',scope_label:'All scopes'},
    {scope_id:'12345',scope_label:'Legacy scope 12345'});
  const mapDisplayScopes=mapScopeNames();
  assert.deepEqual([...mapDisplayScopes.values()],['Lab','Unnamed scope 1','East campus','West campus','Unresolved','Lab (2)','All scopes (2)','Unnamed scope 2']);
  ${handler("mapNodeScope")}
  ${handler("mapCommunicationTarget")}
  ${handler("appendEndpointContext")}
  ${handler("renderSelectedObjectSummary")}
  const endpoint={kind:'host',ip:'192.0.2.10',scope_id:'lab'};
  assert.deepEqual(mapCommunicationTarget(endpoint),{ip:endpoint.ip,scope:'lab'});
  for(const change of [{scope_id:'unresolved'},{scope_id:''},{ip:''},{collection_scope_id:'other'},{scope_ids:['lab','other']},{capture_scope_ids:['other']}]){
    const target=mapCommunicationTarget({...endpoint,...change});
    assert.ok(target.reason&&!target.scope&&!target.ip);
  }
  assert.equal(mapCommunicationTarget({...endpoint,kind:'subnet'}),null);
  const document={createElement:()=>({children:[],append(item){this.children.push(item)}})};
  const pivots=[];
  const openCommunications=(...args)=>pivots.push(args);
  ${handler("mapCommunicationButton")}
  const preview=document.createElement('div');
  appendEndpointContext(preview,{...endpoint,scope_label:'Lab',mission_special_roles:
    ['DNS','DNS','Backup','Archive'].map(role_label=>({role_label,address:endpoint.ip}))});
  const [scope,roles,review]=preview.children[0].children;
  assert.equal(scope,'Scope · Lab');
  assert.equal(roles.textContent,'3 declared roles · DNS, Backup +1 more');
  assert.equal(review.textContent,'Communications · 192.0.2.10');
  assert.equal(pivots.length,0);
  review.onclick();
  assert.deepEqual(pivots,[['lab','192.0.2.10']]);
  appendEndpointContext(preview,{...endpoint,capture_scope_ids:['other']});
  assert.deepEqual(preview.children[1].children,['Communications need one known Network Scope for this IP.']);
  appendEndpointContext(preview,{...endpoint,kind:'device',addresses:[endpoint.ip,'192.0.2.11'],
    mission_special_roles:[{role_label:'DNS',address:'192.0.2.11'}]});
  assert.equal(preview.children[2].children[1].textContent,'1 declaration · DNS (192.0.2.11)');
  assert.equal(preview.children[2].children[2].textContent,'Communications · 192.0.2.10');

  renderSelectedObjectSummary({label:'Mission DNS',address:'10.77.0.10'});
  assert.equal(typeof open.onclick,'function','Open full details has native click activation');
  open.onclick();
  assert.equal(detailsSuppressed,false);
  assert.equal(toggleForce,true);
  assert.equal(syncForce,true);
  assert.equal(focused,true,'opening details moves focus to the declared-role explanation');
  assert.deepEqual(focusOptions,{preventScroll:true});

  const connection={
    edge:{connection_observations:[
      {source_interface:'Gi0/1',target_interface:'Gi0/2'},
      {source_interface:'Gi0/1',target_interface:'Gi0/3'}
    ]},
    source:{label:'Router A'},target:{label:'Router B'},
    left:{link_details:{speed:['1000 Mb/s']}},
    right:null
  };
  renderSelectedObjectSummary(null,connection);
  assert.equal(summary.hidden,false,'a connection uses the same compact summary in the regular Map');
  assert.match(summary.innerHTML,/Router A ↔ Router B/);
  assert.ok(summary.innerHTML.includes('End A interface<span title="Gi0/1">Gi0/1'));
  assert.match(summary.innerHTML,/End B interface<span title="Unknown">Unknown/);
  assert.ok(summary.innerHTML.includes('End A speed<span title="1000 Mb/s">1000 Mb/s'));
  assert.match(summary.innerHTML,/End B speed<span title="Unknown">Unknown/);
  assert.doesNotMatch(summary.innerHTML,/Open traffic details/);
  connection.edge.traffic_url='/network-map/traffic?selection=verified';
  renderSelectedObjectSummary(null,connection);
  assert.ok(summary.innerHTML.includes('Open traffic details (new tab)'));
  assert.equal(open.onclick,openSelectedObjectDetails);
  expanded=true;
  renderSelectedObjectSummary(null,connection);
  assert.equal(summary.hidden,true,'expanded details replace the compact connection summary');
  detailsSuppressed=true;
  renderSelectedObjectSummary(null,connection);
  assert.equal(summary.hidden,false,'the connection summary returns when full details are hidden');
  renderSelectedObjectSummary(null);
  assert.equal(summary.hidden,true,'clearing selection hides the shared summary');
  assert.equal(summary.innerHTML,'');
  assert.equal(controlsBoundsUpdates,6,'moving or clearing the compact summary repositions floating controls');
})()`);

await eval(`(() => {
  const reachPathColors={equal_cost:'#73bfff'},reachPathPalette=['#57d6bf','#73bfff','#f4c95d','#c49aff','#ff9f68','#ff7b7b','#35d0f2','#9ad86a'];
  const makeClassList=()=>({values:new Set(),toggle(name,enabled){if(enabled)this.values.add(name);else this.values.delete(name)},contains(name){return this.values.has(name)}});
  const makeItem=dataset=>({dataset:{...dataset},classList:makeClassList(),style:{values:new Map(),setProperty(name,value){this.values.set(name,value)},removeProperty(name){this.values.delete(name)}},attributes:{},setAttribute(name,value){this.attributes[name]=value},removeAttribute(name){delete this.attributes[name]}});
  const nodeItems=['ip:10.1.0.50','subnet:10.1.0.0/24','ip:10.0.0.1','ip:10.0.0.2','subnet:10.2.0.0/24'].map(node=>makeItem({node}));
  const edges=[
    makeItem({edgeSource:'ip:10.1.0.50',edgeTarget:'subnet:10.1.0.0/24',edgeRelation:'subnet_membership'}),
    makeItem({edgeSource:'ip:10.0.0.1',edgeTarget:'subnet:10.1.0.0/24',edgeRelation:'directly_connected'}),
    makeItem({edgeSource:'ip:10.0.0.1',edgeTarget:'subnet:10.2.0.0/24',edgeRelation:'directly_connected'}),
    makeItem({edgeSource:'ip:10.0.0.2',edgeTarget:'subnet:10.1.0.0/24',edgeRelation:'directly_connected'}),
  ];
  const document={querySelectorAll(selector){if(selector==='[data-node]')return nodeItems;if(selector==='[data-group-host]')return[];if(selector==='[data-edge-source]')return edges;return[]}};
  const requestAnimationFrame=callback=>callback(),fitBounds=()=>{},boundsForIds=()=>({});
  const currentPositions=new Map(nodeItems.map(item=>[item.dataset.node,{}]));
  let reachFocusPendingFit=false;
  const topology={
    nodes:[
      {id:'ip:10.1.0.50',ip:'10.1.0.50',label:'Endpoint'},
      {id:'subnet:10.1.0.0/24',network:'10.1.0.0/24',label:'Assessed subnet'},
      {id:'ip:10.0.0.1',ip:'10.0.0.1',label:'Core A'},
      {id:'ip:10.0.0.2',ip:'10.0.0.2',label:'Core B'},
      {id:'subnet:10.2.0.0/24',network:'10.2.0.0/24',label:'Unrelated subnet'},
    ],
    edges:[
      {source:'ip:10.1.0.50',target:'subnet:10.1.0.0/24',relation:'subnet_membership'},
      {source:'ip:10.0.0.1',target:'subnet:10.1.0.0/24',relation:'directly_connected'},
      {source:'ip:10.0.0.1',target:'subnet:10.2.0.0/24',relation:'directly_connected'},
      {source:'ip:10.0.0.2',target:'subnet:10.1.0.0/24',relation:'directly_connected'},
    ],
  };
  const path=id=>({id,role:'equal_cost',label:id==='a'?'Primary retained path':'Alternate retained path',query:{source:'Internet',destination:'10.1.0.50'},destination_network:{cidr:'10.1.0.0/24'},path:[{kind:'route',label:'10.1.0.0/24'}],retained_objects:{selected_path_routes:[{network:'10.1.0.0/24',device:id==='a'?'Core A':'Core B',device_address:id==='a'?'10.0.0.1':'10.0.0.2'}]}});
  let reachFocus={result:{query:{source:'Internet'},active_path_id:'a',path_options:[path('a'),path('b')]},visible_path_ids:['a']};
  const reachFocusNodeIds=new Set(),reachFocusPathNodeIds=new Map(),reachFocusNodeColors=new Map(),reachFocusEdgeColors=new Map();
  ${handler("reachPathOptions", false, true)}
  ${handler("reachPathColorAssignments", false, true)}
  ${handler("reachPathColor", false, true)}
  ${handler("visibleReachPathOptions", false, true)}
  ${handler("addReachFocusValue", false, true)}
  ${handler("ipv4InCidr", false, true)}
  ${handler("resolveReachResultNodes", false, true)}
  ${handler("addReachFocusColor", false, true)}
  ${handler("resolveReachFocusNodes", false, true)}
  ${handler("reachPathMatchesEdge", false, true)}
  ${handler("applyReachFocus", false, true)}

  applyReachFocus();
  assert.equal(reachFocusNodeIds.has('subnet:10.2.0.0/24'),false,'a router-adjacent unrelated subnet is not part of the selected path');
  assert.equal(nodeItems[4].classList.contains('reach-focus-dim'),true);
  assert.equal(edges[2].classList.contains('reach-focus-dim'),true,'the unrelated subnet link remains dim');
  assert.equal(edges[0].classList.contains('reach-focus-match'),true,'the exact endpoint membership remains highlighted');
  assert.equal(edges[1].classList.contains('reach-focus-match'),true,'the selected router branch remains highlighted');
  assert.equal(edges[3].classList.contains('reach-focus-dim'),true,'the unselected alternate router branch remains dim');

  reachFocus.visible_path_ids=['a','b'];
  applyReachFocus();
  const colors=reachPathColorAssignments();
  assert.notEqual(colors.get('a'),colors.get('b'),'two selected same-role paths receive distinct colors');
  assert.equal(edges[0].classList.contains('reach-focus-shared'),true,'a common endpoint segment is explicitly marked shared');
  assert.equal(edges[1].classList.contains('reach-focus-shared'),false);
  assert.equal(edges[3].classList.contains('reach-focus-shared'),false);
  assert.notEqual(edges[1].style.values.get('--reach-focus-color'),edges[3].style.values.get('--reach-focus-color'));

  reachFocus.visible_path_ids=[];
  assert.deepEqual(visibleReachPathOptions(),[],'an explicitly empty path selection remains empty');
  reachFocus.visible_path_ids=['stale-path'];
  assert.deepEqual(visibleReachPathOptions(),[],'a stale path id cannot broaden the selection');

  topology.nodes.push({id:'device:edge',kind:'device',label:'Edge router',addresses:['10.1.0.1','10.2.0.1']});
  topology.edges.push(
    {source:'device:edge',target:'subnet:10.1.0.0/24',relation:'subnet_membership'},
    {source:'device:edge',target:'subnet:10.2.0.0/24',relation:'subnet_membership'},
  );
  const routerEndpointPath={query:{source:'10.1.0.1',destination:'10.1.0.50'},destination_network:{cidr:'10.1.0.0/24'},path:[],retained_objects:{}};
  reachFocus={result:routerEndpointPath,visible_path_ids:[]};
  const routerEndpointResolved=resolveReachResultNodes(routerEndpointPath);
  assert.equal(routerEndpointResolved.nodes.has('device:edge'),true,'the exact queried router address resolves the router endpoint');
  assert.equal(routerEndpointResolved.nodes.has('subnet:10.1.0.0/24'),true,'the exact queried router address retains its supported subnet');
  assert.equal(routerEndpointResolved.nodes.has('subnet:10.2.0.0/24'),false,'another subnet on the same multi-interface router stays unrelated');
})()`);

await eval(`(async () => {
  let mapWorkspaceReady=true,mapActivationRevision=4,task='mapFilesPanel',topology=null,mapSnapshotReady=false,storedLoads=0,mapLoads=0;
  const mapLoadedTasks=new Set();
  const currentMapTask=()=>task;
  const loadStoredFiles=async()=>{storedLoads+=1;return true};
  const loadMap=async()=>{mapLoads+=1;topology={summary:{}};return true};
  ${handler("activateMapTask", true, true)}
  await activateMapTask(4);
  assert.equal(storedLoads,1,'direct Files & Export navigation loads retained file locations');
  assert.equal(mapLoads,1,'direct Files & Export navigation also loads the topology required by exports');
  assert.equal(mapLoadedTasks.has('mapFilesPanel'),true);
  assert.equal(mapLoadedTasks.has('mapWorkspace'),true,'the shared topology load is reused when Map opens afterward');
})()`);

await eval(`(async () => {
  let mapWorkspaceReady=true,mapActivationRevision=1,task='mapFilesPanel',topology=null,mapSnapshotReady=false,mapLoadPromise=null,mapLoads=0,releaseMap;
  const mapLoadedTasks=new Set();
  const currentMapTask=()=>task;
  const loadStoredFiles=async()=>true;
  const performMapLoad=()=>{mapLoads+=1;return new Promise(resolve=>{releaseMap=()=>{mapSnapshotReady=true;topology={summary:{}};resolve(true)}})};
  ${handler("loadMap", true, true)}
  ${handler("activateMapTask", true, true)}
  const files=activateMapTask(1);
  task='mapWorkspace';mapActivationRevision=2;
  const canvas=activateMapTask(2);
  await Promise.resolve();
  assert.equal(mapLoads,1,'Files and Canvas share one delayed topology request');
  releaseMap();
  await Promise.all([files,canvas]);
  assert.equal(mapLoadedTasks.has('mapWorkspace'),true,'the successful shared snapshot is ready for Canvas');
})()`);

await eval(`(async () => {
  let topology=null,mapLoadPromise=null,finishLoad;
  const mapDisplayScopes=new Map([['range','Range'],['transit','WAN']]);
  const networkControl={value:'',options:[],replaceChildren(...options){this.options=options;this.value=options[0].value;}};
  const $=()=>({elements:{saved_network_id:networkControl}});
  function Option(label,value){this.label=label;this.value=value;}
  const performMapLoad=()=>new Promise(resolve=>{finishLoad=resolve;});
  ${handler("loadMap", true, true)}
  ${handler("refreshMapCaptureNetworkChoices", false, true)}

  refreshMapCaptureNetworkChoices();
  const loading=loadMap();
  assert.deepEqual(networkControl.options.map(option=>option.value),['']);
  const blue={saved_network_id:'blue',scope_id:'range',scope_label:'Range',label:'Blue'};
  const transit={saved_network_id:'wan',scope_id:'transit',scope_label:'WAN',label:'Transit'};
  const unscoped={saved_network_id:'unscoped',label:'Unknown'};
  topology={nodes:[blue,transit,unscoped]};
  finishLoad(true);
  assert.equal(await loading,true);
  assert.deepEqual(networkControl.options.map(option=>option.label),['Unplaced on graph','Range · Blue','WAN · Transit'],
    'topology arriving after the receipt handoff supplies the scoped Saved Networks without another load');

  networkControl.value='wan';
  const failed=loadMap();
  finishLoad(false);
  assert.equal(await failed,false);
  assert.equal(networkControl.value,'wan','a failed reload keeps the existing attachment choice');
  const refreshed=loadMap();
  topology={nodes:[blue,{...transit,label:'Transit renamed'}]};
  finishLoad(true);
  await refreshed;
  assert.equal(networkControl.value,'wan','a successful reload keeps the same Saved Network ID');
  assert.equal(networkControl.options[2].label,'WAN · Transit renamed');
  const removed=loadMap();
  topology={nodes:[blue]};
  finishLoad(true);
  await removed;
  assert.equal(networkControl.value,'','a removed network returns to the unplaced option');
})()`);

await eval(`(async () => {
  let topology=null,mapSnapshotReady=false,lastSuccessfulMapSnapshot=null;
  const controls={refresh:{disabled:false},notice:{hidden:true,textContent:'',className:''}};
  const $=id=>controls[id]||{};
  const readiness=[];
  const setMapExportReady=(ready,message,kind)=>readiness.push({ready,message,kind});
  const fetch=async url=>url==='/api/network-map'
    ?{ok:false,json:async()=>({detail:'map failed'})}
    :{ok:true,json:async()=>({gateways:[]})};
  const applyExternalGatewaySemantics=()=>{},protectLockedLayoutFromNewObjects=()=>0,esc=value=>String(value),renderMap=()=>{},updateSelectionVisuals=()=>{},establishLayoutBaseline=()=>{},syncLayoutDirtyState=()=>{};
  const selectedNodeIds=new Set(),viewNodes=new Map();let selectedId=null;
  const emptyDetails=()=>{};
  ${handler("performMapLoad", true, true)}
  assert.equal(await performMapLoad(),false);
  assert.equal(topology,null,'a failed first load publishes no topology snapshot');
  assert.equal(mapSnapshotReady,false,'a failed first render cannot enable export');
  assert.equal(readiness.at(-1).ready,false);
  assert.match(readiness.at(-1).message,/map failed/);
})()`);

await eval(`(async () => {
  let mapActivationRevision=0,mapActivationTask='',mapActivationPromise=null,task='mapWorkspace',activationCount=0,releaseActivation;
  const currentMapTask=()=>task;
  const activateMapTask=async()=>{activationCount+=1;await new Promise(resolve=>{releaseActivation=resolve})};
  const $=()=>({hidden:true,textContent:'',className:''});
  ${handler("requestMapTaskActivation", true, true)}
  const first=requestMapTaskActivation(),duplicate=requestMapTaskActivation();
  await Promise.resolve();
  assert.equal(activationCount,1,'the shell event and direct startup must share one Map activation');
  releaseActivation();
  await Promise.all([first,duplicate]);
  assert.equal(mapActivationPromise,null);
  assert.equal(mapActivationTask,'');
})()`);

await eval(`(async () => {
  const run='a'.repeat(32),ambiguousRun='b'.repeat(32);
  const source=run_id=>({url:'/api/device-configs/'+run_id+'/files/manifest.json'});
  const blue='subnet:blue:192.0.2.0/24',wan='subnet:wan:198.51.100.0/24';
  const device={id:'fw',label:'Firewall',kind:'gateway',scope_id:'blue',sources:[source(run),source(run)],device_configuration_run_ids:[run]};
  const nextHop={id:'next-hop',kind:'gateway',sources:[source(run)]};
  const ambiguous={id:'duplicate-source-a',kind:'device',sources:[source(ambiguousRun)],device_configuration_run_ids:[ambiguousRun]};
  const base={nodes:[{id:blue,kind:'subnet'},{id:wan,kind:'subnet'},device,nextHop,ambiguous,
    {...ambiguous,id:'duplicate-source-b'}],edges:[]};
  const feed=(feed_id,scope_id,network,device_run_id,device_interface)=>({
    feed_id,session:{scope_id},network,device_run_id,device_interface,status:'Reviewed placement',
    revision:1,saved_network_id:'saved-'+scope_id,
  });
  const originalFeeds=[
    feed('blue','blue','192.0.2.0/24',run,'eth0'),
    feed('wan','wan','198.51.100.0/24',run,'eth1'),
    feed('unplaced','blue','192.0.2.0/24',null,null),
    feed('ambiguous','blue','192.0.2.0/24',ambiguousRun,'eth2'),
    {...feed('retired','blue','192.0.2.0/24',run,'eth3'),status:'Needs review'},
  ];
  let overlayMode='none';
  const mapCaptureLayer={open:true,handoff:true,placements:originalFeeds,
    comparison:{status:'Observed translation',before:{scope_id:'blue',network:'192.0.2.0/24'},
      after:{scope_id:'wan',network:'198.51.100.0/24'},traffic_url:'/network-map/traffic?selection=exact'}};
  const svgEl=(tag,attributes={})=>({tag,attributes,children:[],append(...children){this.children.push(...children)}});
  const currentNodeElements=new Map(base.nodes.map(node=>[node.id,svgEl('g')]));
  const positions=new Map(base.nodes.map(node=>[node.id,{w:250,h:68}]));
  const opened=[];
  const showMapCaptureDevice=(node,feeds)=>opened.push([node.id,feeds.map(item=>item.device_interface)]);
  const controls={mapScopeFilter:{value:''},mapCaptureStatus:{textContent:''},
    mapCaptureFeeds:{replaceChildren(){}},mapCaptureDetail:{replaceChildren(){}}};
  const $=id=>controls[id];
  const esc=value=>String(value);
  const clearMapCaptureComparison=()=>{mapCaptureLayer.comparison=null};
  const mapCaptureApi=async()=>{throw new Error('Could not reload capture sources')};
  let redrawn;
  const renderMap=()=>{
    for(const element of currentNodeElements.values())element.children.length=0;
    redrawn=mapCaptureTopology(base);
    applyCaptureMarkers(redrawn.nodes,positions);
  };
  ${handler("mapCaptureDeviceIndex", false, true)}
  ${handler("mapCaptureDeviceSource", false, true)}
  ${handler("mapCaptureTopology", false, true)}
  ${handler("mapTrafficLink", false, true)}
  ${handler("applyCaptureMarkers", false, true)}
  ${handler("refreshMapCaptureLayer", true, true)}

  assert.strictEqual(mapCaptureTopology(base),base,'receipt handoff alone leaves topology unchanged');
  applyCaptureMarkers([{...device,capture_placements:originalFeeds}],positions);
  assert.equal(currentNodeElements.get(device.id).children.length,0);
  overlayMode='capture';
  const plotted=mapCaptureTopology(base),plottedDevice=plotted.nodes.find(node=>node.id===device.id);
  assert.deepEqual(plottedDevice.capture_placements.map(item=>item.feed_id),['blue','wan']);
  assert.equal(plotted.nodes.find(node=>node.id===nextHop.id).capture_placements,undefined);
  assert.deepEqual(plottedDevice.capture_scope_ids,['blue','wan']);
  assert.equal(plotted.edges.filter(edge=>edge.relation==='reviewed_scope_attachment').length,2);
  assert.equal(plotted.edges.filter(edge=>edge.relation==='observed_translation').length,1);
  const attachment=plotted.edges.find(edge=>edge.id==='capture-attachment:blue');
  assert.deepEqual(JSON.parse(new URL(attachment.traffic_url,'https://nct.example').searchParams.get('selection')),
    {kind:'placement',feed_id:'blue',scope_id:'blue',revision:1,saved_network_id:'saved-blue',device_id:'fw'});
  assert.match(mapTrafficLink(attachment.traffic_url),/target="_blank" rel="noopener".*Open traffic details/);
  assert.equal(mapTrafficLink('https://example.test/'),'', 'traffic control accepts only its own workspace');
  assert.equal(plotted.edges.find(edge=>edge.relation==='observed_translation').traffic_url,
    '/network-map/traffic?selection=exact');
  assert.ok(!device.capture_placements,'overlay leaves the retained topology objects untouched');
  assert.ok(plotted.nodes.filter(node=>node.id!==device.id).every(node=>!node.capture_placements));
  applyCaptureMarkers(plotted.nodes,positions);
  const badges=currentNodeElements.get(device.id).children;
  assert.equal(badges.length,1,'one device marker represents both confirmed interfaces');
  assert.match(badges[0].attributes['aria-label'],/Firewall.*2 reviewed capture feeds/);
  assert.equal(badges[0].attributes.transform,'translate(23 52)','the badge stays in the unused device icon column');
  assert.equal(currentNodeElements.get(blue).children.length,0,'a subnet never gets a sensor badge');
  badges[0].onkeydown({key:'Enter',preventDefault(){},stopPropagation(){}});
  assert.deepEqual(opened,[['fw',['eth0','eth1']]]);
  positions.set(device.id,{w:238,h:238,circular:true});
  renderMap();
  assert.equal(badges[0].attributes.transform,'translate(119 69)','the badge sits above the WAN Portal title');
  mapCaptureLayer.request=0;
  const refresh=refreshMapCaptureLayer({redraw:true});
  assert.equal(badges.length,0,'refresh clears the visible marker before the request settles');
  assert.equal(redrawn.edges.length,0,'refresh removes capture-only connections immediately');
  await refresh;
  assert.equal(badges.length,0,'a failed request cannot restore stale markers');
  assert.match(controls.mapCaptureStatus.textContent,/Could not reload capture sources/);
})()`);

await eval(`(async () => {
  let overlayMode='none',scope='',rendered=0,expanded=false,anchor=null;
  const root={hidden:true};
  const compactAnchor={get nextElementSibling(){return anchor===this?root:null},after(){anchor=this}};
  const expandedAnchor={get nextElementSibling(){return anchor===this?root:null},after(){anchor=this}};
  const document={body:{classList:{contains:()=>expanded}},querySelector:()=>compactAnchor};
  const mapCaptureLayer={open:false,handoff:false,scope:null,request:0,placements:[],root};
  const controls={mapScopeFilter:{get value(){return scope}},mapCaptureStatus:{textContent:''},
    mapCaptureFeeds:{replaceChildren(){}},mapCaptureDetail:{replaceChildren(){}},
    mapControlSidebar:{querySelector:()=>expandedAnchor}};
  const $=id=>controls[id],clearMapCaptureComparison=()=>{},renderMap=()=>{rendered++};
  const mapCaptureFeedButton=()=>({});
  const pending=[];
  const mapCaptureApi=url=>new Promise(resolve=>pending.push({url,resolve}));
  ${handler("refreshMapCaptureLayer", true, true)}
  ${handler("syncMapCaptureLayer", false, true)}

  syncMapCaptureLayer();
  assert.equal(pending.length,0,'ordinary Map does not load placements');
  mapCaptureLayer.handoff=true;
  syncMapCaptureLayer();
  assert.equal(root.hidden,false,'handoff opens the form independently');
  assert.equal(overlayMode,'none','handoff does not select a graphical overlay');
  overlayMode='capture';
  syncMapCaptureLayer();
  assert.equal(pending.length,1,'enabling the overlay on a handoff reuses the placements read');
  assert.equal(anchor,compactAnchor);
  expanded=true;
  syncMapCaptureLayer();
  assert.equal(anchor,expandedAnchor,'expanded Map moves the existing panel into its visible controls');
  expanded=false;
  syncMapCaptureLayer();
  assert.equal(anchor,compactAnchor,'compact Map restores the same panel to its original place');
  assert.equal(pending.length,1,'moving the panel does not reload capture evidence');
  scope='wan';
  syncMapCaptureLayer();
  syncMapCaptureLayer();
  assert.deepEqual(pending.map(request=>request.url),['/api/network-map/capture-placements',
    '/api/network-map/capture-placements?scope_id=wan']);
  pending[1].resolve({placements:[{feed_id:'wan'}]});
  await Promise.resolve();
  pending[0].resolve({placements:[{feed_id:'blue'}]});
  await Promise.resolve();
  assert.deepEqual(mapCaptureLayer.placements,[{feed_id:'wan'}],'late results cannot replace the current scope');
  assert.equal(rendered,1);
  overlayMode='none';
  syncMapCaptureLayer();
  assert.equal(root.hidden,false,'hiding the overlay preserves the receipt editor');
  mapCaptureLayer.handoff=false;
  syncMapCaptureLayer();
  assert.equal(root.hidden,true,'ordinary Map closes the coverage panel');
  overlayMode='capture';
  syncMapCaptureLayer();
  syncMapCaptureLayer();
  assert.equal(pending.length,3,'reopening coverage revalidates once in case evidence changed');
  pending[2].resolve({placements:[]});
  await Promise.resolve();
  assert.deepEqual(mapCaptureLayer.placements,[],'a removed placement stays off the reopened overlay');
})()`);


// A next hop and neighbor observation may draw over the same interface.
await eval(`(() => {
  ${['edgePairKey','interfaceAddressIdentity','endpointCaption','connectionLabelLines','spiderCenters'].map(n=>handler(n,false,true)).join('\n')}
  const seen=new Set(),edge={source:'firewall',target:'router',source_interface_id:'wan',
    source_interface_address:'192.0.2.254/24',relation:'next_hop',label:'WAN · vtnet0 · 192.0.2.254/24'};
  assert.equal(endpointCaption(edge,'source',seen),'192.0.2.254/24');
  assert.equal(endpointCaption({...edge,relation:'arp_neighbor'},'source',seen),null);
  assert.deepEqual(connectionLabelLines(edge),['WAN','vtnet0']);
  assert.deepEqual(connectionLabelLines({...edge,label:'192.0.2.254/24 · OPT2 · eth1.20'}),['OPT2','eth1.20']);
  for(const port of ['Gi0/1','GigabitEthernet1/0/24']){
    assert.deepEqual(connectionLabelLines({...edge,label:port,evidence:'Interface: '+port}),[port]);
  }
  assert.deepEqual(connectionLabelLines({...edge,label:'LAN',evidence:'Interface: 2001:db8::1/64'}),['2001:db8::1/64','LAN']);
  const transit={...edge,label:'192.0.2.0/24',target_interface_address:'192.0.2.1/24'};
  assert.equal(endpointCaption(transit,'target',seen),'192.0.2.1/24');
  assert.deepEqual(connectionLabelLines(transit),['192.0.2.0/24']);
  assert.equal(endpointCaption({...edge,target:'other'},'source',seen),null);
  assert.equal(endpointCaption({...edge,target:'other',source_interface_id:'wan2'},'source',seen),'192.0.2.254/24');
  assert.equal(endpointCaption({...edge,target:'other'},'source',null),'192.0.2.254/24');
  const nodes=['firewall','router','a','b','c','d','e','f','g','h','loose'].map((id,i)=>({id,kind:i<2?'device':'subnet'}));
  const links=[edge,...nodes.slice(2,-1).map(({id},i)=>({source:i<4?'firewall':'router',target:id}))];
  const sizes=new Map(nodes.map(n=>[n.id,{w:280,h:90}]));
  const centers=spiderCenters(nodes,links,sizes,['firewall']);
  const at=id=>centers.get(id);
  assert.deepEqual(centers,spiderCenters(nodes,[...links,edge].reverse(),sizes,['firewall']));
  assert.equal(centers.size,nodes.length);
  for(const parent of ['router','firewall']){
    const children=links.slice(1).filter(e=>e.source===parent).map(e=>at(e.target));
    assert.ok(children.some(c=>c.x<at(parent).x)&&children.some(c=>c.x>at(parent).x));
    for(const c of children)assert.ok(Math.hypot(c.x-at(parent).x,c.y-at(parent).y)<620);
  }
  for(const [a,left] of centers)for(const [b,right] of centers)if(a!==b)
    assert.ok(Math.abs(left.x-right.x)>=280||Math.abs(left.y-right.y)>=90);
})()`);

// Exercise the same layout functions as the rendered Map with measured card sizes.
await eval(`(() => {
  const mapTopInset=28,wanGatewayPresentation='portal',manualPositions=new Map(),lockedNodeIds=new Set(),externalWanGatewayIds=new Set();
  let gatewayCompanions=new Map(),gatewayGrouping='joined',layoutMode='web';
  const nodeDimensions=node=>({w:node.w||250,h:node.h||68}),wanGatewayIdsForView=()=>[];
  ${['layoutGraph','gridLayout','hierarchyLayout','spiderCenters','webLayout','layoutForView','applyManualLayoutPositions',
     'applyGatewayCompoundLayout','arrangeMapBoxes'].map(name=>handler(name,false,true)).join('\n')}
  const cards=[{x:460,y:310,w:236,h:88}];
  const nodes=[{kind:'device',id:'core',label:'Core'}],edges=[];
  for(let i=0;i<12;i++){
    const id='s'+i,gateway='g'+i;
    nodes.push({kind:'subnet',id,label:'LAN '+i,w:i%3===0?590:304,h:i%3===0?302:86},
      {kind:'gateway',id:gateway,label:'Gateway '+i});
    edges.push({source:gateway,target:id,relation:'subnet_membership'},
      {source:'core',target:gateway,relation:'topology_neighbor'});
  }
  nodes.push({kind:'gateway',id:'other',label:'Second gateway'});
  edges.push({source:'other',target:'s0',relation:'subnet_membership'});
  const view={nodes,edges};
  const layout=()=>{
    const positions=layoutForView(view,1120,720);
    const pairs=applyGatewayCompoundLayout(view,positions);
    const size=arrangeMapBoxes(view,positions,pairs,1120,720,cards);
    return {positions,pairs,size};
  };
  const check=({positions,pairs,size})=>{
    assert.equal(positions.size,nodes.length);
    assert.equal(pairs.length,12,'a shared subnet has only one joined gateway frame');
    assert.equal(gatewayCompanions.size,24);
    const placed=[...cards];
    for(const [id,a] of positions){
      assert.ok(a.x>=10&&a.y>=28&&a.x+a.w<=size.width&&a.y+a.h<=size.height,'in bounds '+id);
      for(const b of placed)assert.ok(a.x+a.w<=b.x||b.x+b.w<=a.x||a.y+a.h<=b.y||b.y+b.h<=a.y,'overlap '+id);
      placed.push(a);
    }
  };
  {
    const tree={nodes:[],edges:[]};
    const add=(id,kind,parent,w=250)=>{
      tree.nodes.push({id,label:id,kind,w});
      if(parent)tree.edges.push({source:parent,target:id});
    };
    add('border','gateway');
    add('left','device','border');add('right','device','border');
    add('z','subnet','left');add('b','subnet','left');add('a','subnet','right');
    for(let i=0;i<6;i++)add('host'+i,'host','z',200+i*10);
    add('another','host','a');add('loose','host');
    // A second (more distant) link must not pull a host out of its subnet.
    tree.edges.push({source:'host0',target:'border'});
    const p=hierarchyLayout(tree,1120,720);
    const center=id=>p.get(id).x+p.get(id).w/2;
    const end=id=>p.get(id).x+p.get(id).w;
    assert.equal(p.get('host0').y,p.get('host5').y,'wide branches must not wrap across parents');
    assert.equal(center('z'),(p.get('host0').x+end('host5'))/2);
    assert.equal(center('a'),center('another'));
    assert.ok(p.get('another').x-end('host5')>p.get('host1').x-end('host0'));
    assert.ok(p.get('loose').x>end('another'));
    assert.ok(center('left')<center('right')&&center('z')<center('a'));
    assert.deepEqual(hierarchyLayout({...tree,edges:[...tree.edges].reverse()},1120,720),p);
    manualPositions.set('host5',{x:35,y:2200});
    assert.equal(hierarchyLayout(tree,1120,720).get('host5').y,2200);
    manualPositions.clear();
    tree.nodes.find(n=>n.id==='z').label='a';
    tree.edges.push({source:'a',target:'host0'});
    const ties=hierarchyLayout(tree,1120,720);
    assert.deepEqual(hierarchyLayout({nodes:[...tree.nodes].reverse(),edges:[...tree.edges].reverse()},1120,720),ties);
    tree.nodes=[];tree.edges=[];
    for(let i=0;i<24;i++){
      add('sw'+i,'device');add('lan'+i,'subnet','sw'+i);
    }
    const wrapped=hierarchyLayout(tree,1120,720);
    const rows=new Set();
    for(let i=0;i<24;i++){
      const parent=wrapped.get('sw'+i),child=wrapped.get('lan'+i);
      assert.equal(parent.x,child.x);
      assert.ok(parent.y+parent.h<child.y);
      rows.add(parent.y);
    }
    assert.ok(rows.size>1,'wrap whole branches, not their children');
  }
  for(layoutMode of ['web','hierarchy','grid']){
    const first=layout();check(first);
    assert.deepEqual(layout(),first,'same input must produce the same layout');
    lockedNodeIds.add('g0');manualPositions.set('g0',{x:1810,y:600});
    const second=layout();check(second);
    assert.equal(second.positions.get('g0').x,1810);
    assert.equal(second.positions.get('g0').y,600);
    manualPositions.clear();lockedNodeIds.clear();
  }
  ${['expandGatewayCompanions','snapCoordinate','snapUnlockedPositions','parkMapObjects','placeMapObjects','lockedMovement','positionLocked','parkAllUnlockedObjects']
      .map(name=>handler(name,false,true)).join('\n')}
  const parkingView=view;let protectLockedLayout=true;
  const parkedNodeIds=new Set(),viewNodes=new Map(nodes.map(n=>[n.id,n])),selectedNodeIds=new Set();
  const notice={},canvas={scrollLeft:1000,scrollTop:500,clientWidth:850,clientHeight:600};
  const $=id=>id==='notice'?notice:canvas;
  const capturePresentation=()=>({}),commitHistorySnapshot=()=>{},selectMapNode=()=>{},isParkingUnit=()=>true;
  let parkingFocusId=null,selectedId=null,zoomLevel=1,gridSize=0,currentPositions=new Map();
  const renderMap=()=>{
    currentPositions=layoutForView(view,1120,720);
    for(const id of parkedNodeIds)currentPositions.delete(id);
    applyGatewayCompoundLayout(view,currentPositions);
  };
  for(const reversed of [false,true]){
    if(reversed)edges.reverse();
    lockedNodeIds.add('g0');manualPositions.set('g0',{x:1810,y:600});
    renderMap();
    parkMapObjects(['other']);
    assert.deepEqual([...parkedNodeIds],['other']);
    placeMapObjects(['other']);
    assert.equal(parkedNodeIds.size,0);
    parkMapObjects(['s0']);
    assert.equal(parkedNodeIds.size,0,'parking the joined half must respect the lock');
    assert.match(notice.textContent,/Unlock Gateway 0/);
    parkAllUnlockedObjects();
    assert.ok(!parkedNodeIds.has('g0')&&!parkedNodeIds.has('s0'));
    assert.ok(parkedNodeIds.has('other'));
    parkedNodeIds.clear();
    parkedNodeIds.add('g0');parkedNodeIds.add('s0');renderMap();
    placeMapObjects(['s0']);
    assert.equal(parkedNodeIds.size,0);
    assert.deepEqual(manualPositions.get('g0'),{x:1810,y:600});
    manualPositions.clear();lockedNodeIds.clear();
  }
  currentPositions=new Map([['first',{x:10,y:28}],['far',{x:1800,y:1400}]]);
  for(gridSize of [20,40]){
    snapUnlockedPositions();
    assert.ok(manualPositions.get('first').x>=10&&manualPositions.get('first').y>=28);
    assert.deepEqual(manualPositions.get('far'),{x:1800,y:1400});
  }
  manualPositions.clear();
  lockedNodeIds.add('g0');manualPositions.set('g0',{x:10,y:28});
  const edge=layout();
  assert.equal(edge.positions.get('g0').x,10);
  assert.equal(edge.positions.get('g0').y,28);
  assert.equal(gatewayCompanions.has('g0'),false,'do not shift a lock to make room for a frame');
  lockedNodeIds.add('s1');manualPositions.set('s1',{x:240,y:170});
  lockedNodeIds.add('g1');manualPositions.set('g1',{x:320,y:360});
  const saved=layout();
  assert.equal(gatewayCompanions.has('g1'),false,'incompatible locks retain their individual coordinates');
  assert.equal(saved.positions.get('g1').y,360);
  assert.equal(saved.positions.get('s1').y,170);
})()`);
{
  const technical=fs.readFileSync(new URL("../app/map_technical_ui.py",import.meta.url),"utf8");
  const router=technical.slice(technical.indexOf("  function technicalPorts("),technical.indexOf("  const pen="));
  const isNet=n=>n.kind==="subnet",symbol=n=>n.role;
  const {linkPaths,technicalPorts}=eval("(()=>{"+router+";return {linkPaths,technicalPorts}})()");
  const box=(id,x,y,kind="device")=>[id,{n:{id,kind,role:"switch"},x,y,w:196,h:128}];
  const bundle=Array.from({length:5},(_,i)=>i%2?{source:"b",target:"a"}:{source:"a",target:"b"});
  for(const web of [false,true]){
    for(const vertical of [false,true]){
      const boxes=new Map([box("a",200,200),box("b",vertical?200:540,vertical?540:200)]);
      const before=JSON.stringify([...boxes]);
      for(const gap of [10,22,34]){
        const paths=linkPaths(boxes,bundle,web,gap);
        const tracks=paths.map(d=>{
          const pts=d.slice(2).split(" L ").map(p=>p.split(" ").map(Number));
          assert.ok(pts.flat().every(Number.isFinite));
          const axis=vertical?1:0;
          const center=pts.find((p,i)=>i&&Math.min(p[axis],pts[i-1][axis])<350&&Math.max(p[axis],pts[i-1][axis])>350);
          assert.ok(center);
          return center[1-axis];
        });
        for(let i=1;i<tracks.length;i++)assert.equal(tracks[i]-tracks[i-1],gap,"reciprocal links keep separate lanes");
        assert.deepEqual(linkPaths(boxes,bundle,web,gap),paths);
      }
      assert.equal(JSON.stringify([...boxes]),before);
    }
    const hub=new Map([box("a",300,100),box("l",170,440,"subnet"),box("r",430,440,"subnet")]);
    const links=[{source:"r",target:"a"},{source:"a",target:"l"}];
    const [[right,toHub],[fromHub,left]]=technicalPorts(hub,links,web,22);
    assert.equal(toHub[0]-fromHub[0],22,"fan out in peer order independent of report direction");
    assert.equal(right[web?0:1],web?332:376);
    assert.equal(left[web?0:1],web?268:376);
  }
}
{
  const technical=fs.readFileSync(new URL("../app/map_technical_ui.py",import.meta.url),"utf8");
  const endpointTypes=new Map(),displayOs=n=>n.os_display||n.os||"Unclassified";
  const mapNodeScope=n=>n.scope_id||null;
  const classify=technical.slice(technical.indexOf("  const types="),technical.indexOf("  function preset()"));
  const {symbol,identifyEndpoint}=eval("(()=>{"+classify+";return {symbol,identifyEndpoint}})()");
  const host={id:"ip:blue:example",ip:"192.0.2.1",kind:"host",scope_id:"blue"};
  for(const [details,kind] of [
    [{},"endpoint"],[{os:"Unknown OS"},"endpoint"],[{os:"Microsoft Windows 10"},"pc"],
    [{os:"Windows 11 Pro"},"pc"],[{os:"Apple Mac OS X"},"pc"],[{os:"Mac OS X Server"},"server"],[{role:"desktop"},"pc"],
    [{role:"notebook",os:"Windows 11"},"laptop"],[{role:"printer"},"printer"],
    [{os:"Windows Server 2022"},"server"],[{os:"Windows Server 2019 or Windows 10"},"unknown"],
    [{os:"Linux"},"unknown"],[{os_display:"Windows (inferred)"},"unknown"],
    [{os:"Windows 11",mac_conflict:true},"unknown"],[{role:"printer",os:"Windows 11"},"unknown"],
    [{mission_special_roles:[{role_key:"dns_server",scope_id:"gold",role_label:"DNS server"}]},"endpoint"],
    [{mission_special_roles:[{role_key:"directory_controller",scope_id:"blue"}]},"server"],
    [{mission_special_roles:[{role_key:"default_gateway",scope_id:"blue"}]},"endpoint"],
    ...["Server room monitor","Server backup client","Non-server","Special server"].map(role_label=>
      [{mission_special_roles:[{role_key:"other",scope_id:"blue",role_label}]},"endpoint"]),
  ])assert.equal(symbol({...host,...details}),kind,JSON.stringify(details));
  assert.match(identifyEndpoint({...host,mac_conflict:true}).reason,/hardware addresses/);
  assert.match(identifyEndpoint({...host,role:"printer",os:"Windows 11"}).reason,/Printer and Workstation/);
  assert.match(identifyEndpoint({...host,os:"Linux"}).reason,/too general/);
  endpointTypes.set(host.id,{scope:"blue",ip:host.ip,kind:"phone",mac:""});
  assert.equal(symbol(host),"phone");
  assert.equal(symbol({...host,scope_id:"gold"}),"endpoint");
  const manual={ip:host.ip,scope:"blue",kind:"laptop",mac:"",confirmed:true};
  endpointTypes.set(host.id,manual);
  assert.equal(symbol(host),"laptop");
  assert.equal(identifyEndpoint(host).kind,"endpoint");
  for(const other of [{scope_id:"gold"},{scope_id:null},{ip:"192.0.2.2"},{mac:"different"}])
    assert.equal(symbol({...host,...other}),"endpoint");
  endpointTypes.set(host.id,{...manual,kind:"constructor"});
  assert.equal(symbol(host),"endpoint");
}
{
  const render = new Function("esc", handler("formatSource",false,true)+"\n"+
    handler("formatMapEvidence",false,true)+"\nreturn formatMapEvidence;")(String);
  const details=render([{kind:"nmap_import",label:"First XML",url:"/first",raw_url:"/first/raw"}],[
    {ip:"192.0.2.1",hostname:"alpha.test",source_url:"/first",timestamp:null,recorded_at:"2026-05-05"},
    {ip:"192.0.2.1",hostname:"other.test",source_url:"/other",timestamp:"2026-02-02"}]);
  assert.ok(details.includes('href="/first/raw"') && details.indexOf("alpha.test")<details.indexOf("</a>"));
  assert.match(details,/alpha.test.*Observation time unknown · Recorded 2026-05-05/);
  assert.doesNotMatch(details,/other.test|Observed 2026-05-05/);
  assert.match(render([{label:"XML",url:"/scan"}],[{source_url:"/scan",timestamp:"2026-02-01"}]),/Observed 2026-02-01/);
  const receipt = (id, version) => ({kind:"device_configuration",label:id,url:"/run/"+id,configuration_version:version});
  const html = render([receipt("new","v1"),receipt("change"),receipt("old","v1"),receipt("other")]);
  assert.equal((html.match(/Same configuration · 1 more/g)||[]).length,1);
  assert.equal((html.match(/href=/g)||[]).length,4);
  assert.match(html,/new[\s\S]*<details[\s\S]*old[\s\S]*<\/details>[\s\S]*change/);
  assert.doesNotMatch(render([receipt("one"),receipt("two")]), /<details/);
}
console.log("Network Map layout, movement, expanded spacing and endpoint type runtime regressions passed");

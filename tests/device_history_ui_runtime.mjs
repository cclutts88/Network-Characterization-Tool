import assert from "node:assert/strict";
import fs from "node:fs";

const source = fs.readFileSync(new URL("../app/device_ui.py", import.meta.url), "utf8");

function handler(name) {
  const match = source.match(new RegExp(`^(?:async )?function ${name}\\(.*$`, "m"));
  assert.ok(match, `Could not find ${name} in app/device_ui.py`);
  return match[0];
}

await eval(`(async () => {
  const newest=Array.from({length:25},(_,index)=>({run_id:'new-'+index,summary_processing_state:'completed'}));
  const olderRunning={run_id:'older-active',summary_processing_state:'running'};
  const olderCompleted={...olderRunning,summary_processing_state:'completed'};
  const deviceDecisionHosts=new WeakMap();
  ${handler("editingDeviceHistory")}
  let historyDecisionRevision=0,historyRecords=[...newest],historyOffset=25,historyBusy=false,historyPipelineTimer=null;
  let scheduledCallback=null,rendered=[],requested=[];
  const controls=new Map();
  const $=id=>{if(!controls.has(id))controls.set(id,{disabled:false,textContent:'',classList:{toggle:()=>{}}});return controls.get(id)};
  const clearTimeout=()=>{};
  const clearInterval=()=>{};
  const setInterval=()=>1;
  const setTimeout=callback=>{scheduledCallback=callback;return 1};
  const currentDeviceTask=()=> 'deviceHistory';
  const renderHistory=records=>{rendered=records.map(item=>item.run_id)};
  const updateWanCollectionOptions=()=>{};
  const historyJSON=async url=>{
    requested.push(url);
    if(url==='/api/device-configs?limit=25&offset=25')return [olderRunning];
    if(url==='/api/device-configs?limit=26&offset=0')return [...newest,olderCompleted];
    throw new Error('Unexpected URL '+url);
  };
  ${handler("pipelineActive")}
  ${source.match(/^function preserveReceiptPanels\([\s\S]*?^\}/m)[0]}
  ${handler("refreshLoadedHistory")}
  ${handler("loadHistory")}
  await loadHistory(false);
  assert.equal(historyRecords.length,26);
  assert.ok(rendered.includes('older-active'));
  assert.ok(scheduledCallback);
  const poll=scheduledCallback;scheduledCallback=null;await poll();
  assert.equal(historyRecords.length,26);
  assert.ok(rendered.includes('older-active'));
  assert.equal(historyRecords.find(item=>item.run_id==='older-active').summary_processing_state,'completed');
  assert.deepEqual(requested,[
    '/api/device-configs?limit=25&offset=25',
    '/api/device-configs?limit=26&offset=0'
  ]);
  assert.equal(scheduledCallback,null);
})()`);

assert.ok(source.includes("openDevices=new Set"));
assert.ok(source.includes("openRuns=new Set"));
assert.ok(source.includes("device.dataset.deviceAddress=address"));
assert.ok(source.includes("card.dataset.runId=run.run_id"));
assert.ok(source.includes("data-device-scope-assignment") || source.includes("dataset.deviceScopeAssignment"));
assert.ok(source.includes("dataset.deviceScopeReceipts"));
assert.ok(source.includes("Retained by scoped receipts"));
assert.ok(source.includes("delete this unscoped result below"));
assert.ok(source.includes("deletion is unavailable. Review its scope assignment"));
assert.ok(source.includes("blank.selected=!preferredScope"));
assert.ok(source.includes("The former suggestion"));
assert.ok(source.includes("is archived or unavailable, so NCT selected nothing"));
assert.ok(source.includes("Collection-plan scope suggestion"));
assert.ok(source.includes("label not retained"));
assert.ok(!source.includes("run.preferred_scope_label||run.device_scope_assignment?.scope_label"));
assert.ok(source.includes("if(task==='deviceHistory'){const loaded=await Promise.all([loadActiveCollectionMode(),loadDeviceScopeOptions(),loadHistory(true)])"));

await eval(`(() => {
  ${handler("collectionPlanScopeSuggestion")}
  assert.equal(collectionPlanScopeSuggestion({preferred_scope_id:'scope:lab',preferred_scope_label:'Original lab'}),'Original lab · scope:lab');
  assert.equal(collectionPlanScopeSuggestion({profile_preferred_scope_id:'scope:legacy'}),'scope:legacy · label not retained');
  assert.equal(collectionPlanScopeSuggestion({device_scope_assignment:{scope_id:'scope:confirmed',scope_label:'Confirmed'}}),'None','a confirmed assignment must never be relabeled as the original suggestion');
})()`);

await eval(`(() => {
  const copySettingsSource=source.match(/function copyCollectionSettings\\(run,fromQueue=false\\) \\{[\\s\\S]*?\\r?\\n\\}\\r?\\nfunction searchTerm/)[0].replace(/\\r?\\nfunction searchTerm$/, '');
  const controls=new Map([
    ['vendor',{value:''}],['type',{options:[{value:'router',selected:false},{value:'firewall',selected:false},{value:'switch',selected:false}]}],
    ['deviceName',{value:''}],['address',{value:''}],['username',{value:''}],['port',{value:''}],
    ['additionalCommands',{value:''}],['preferredScope',{value:''}],['startSsh',{disabled:false}],
    ['collectionProfile',{value:''}],['collectionProfileName',{value:''}],['collectionProfileDescription',{value:''}],
    ['saveCollectionProfileVersion',{disabled:false}],['archiveCollectionProfile',{disabled:false,textContent:'Delete profile'}],['cancelCollectionProfileDelete',{classList:{add:()=>{}}}],['collectionProfileStatus',{textContent:'',className:''}],
    ['previewBox',{classList:{add:()=>{}}}],['empty',{classList:{remove:()=>{}}}]
  ]);
  const $=id=>controls.get(id);
  let preferred='',message='';
  const renderPreferredScopeOptions=value=>{preferred=value;controls.get('preferredScope').value=value};
  const updateVendorHint=()=>{};
  const notice=value=>{message=value};
  const profileStatus=()=>{};
  const document={querySelector:()=>({scrollIntoView:()=>{}})};
  let activeCollectionProfile={profile_id:'old'},collectionProfileExact=true,pendingCollectionProfileArchive='',current={run_id:'old'};
  ${handler("resetCollectionProfileDelete")}
  controls.set('activeDeviceContact',{hidden:true});
  let opened='',reviewedCollectionPayload={},previewRequestRevision=0;
  ${handler("invalidateCollectionPreview")}
  const deviceReview={clearSelection(){},openPlan:id=>{opened=id}};
  const copyCollectionSettings=eval('('+copySettingsSource.replace(/^function copyCollectionSettings/,'function')+')');
  copyCollectionSettings({vendor:'cisco',device_types:['router','firewall'],device_name:'Edge',device_address:'10.0.0.1',username:'analyst',ssh_port:2222,additional_commands:['show arp','show lldp neighbors'],device_scope_assignment:{scope_id:'scope:edge'}});
  assert.equal(opened,'vendor');
  assert.equal(controls.get('additionalCommands').value,'show arp\\nshow lldp neighbors');
  assert.equal(preferred,'scope:edge');
  assert.equal(controls.get('preferredScope').value,'scope:edge');
  assert.deepEqual(controls.get('type').options.filter(item=>item.selected).map(item=>item.value),['router','firewall']);
  assert.equal(activeCollectionProfile,null);
  assert.equal(collectionProfileExact,false);
  assert.match(message,/validated optional commands and a reviewed Network Scope suggestion/);
})()`);

await eval(`(async () => {
  const archiveSource=source.match(/async function archiveCollectionProfile\\(\\)\\{[\\s\\S]*?\\r?\\nfunction scopeAssignmentEditor/)[0].replace(/\\r?\\nfunction scopeAssignmentEditor$/, '');
  const states={previewHidden:false,emptyShown:false};
  const deviceReview={clearSelection:()=>{states.cleared=true}};
  const controls=new Map([
    ['startSsh',{disabled:false}],
    ['previewBox',{classList:{add:value=>{states.previewHidden=value==='hidden'}}}],
    ['empty',{classList:{remove:value=>{states.emptyShown=value==='hidden'}}}],
    ['saveCollectionProfileVersion',{disabled:false}],['archiveCollectionProfile',{disabled:false,textContent:'Delete profile'}],
    ['cancelCollectionProfileDelete',{classList:{add:()=>{},remove:()=>{}}}],
    ['collectionProfileName',{value:'Profile'}],['collectionProfileDescription',{value:'Description'}]
  ]);
  const $=id=>controls.get(id);
  let activeCollectionProfile={profile_id:'device_profile_0123456789abcdef0123456789abcdef',version:2,name:'QA profile'},collectionProfileExact=true,pendingCollectionProfileArchive='',current={collection_profile:{version:2}},status='';
  const fetch=async()=>({ok:true,json:async()=>({active:false})});
  const apiError=()=>'';
  const loadCollectionProfiles=async()=>{};
  const profileStatus=message=>{status=message};
  ${handler("resetCollectionProfileDelete")}
  controls.set('activeDeviceContact',{hidden:true});
  controls.set('collectionProfile',{value:activeCollectionProfile.profile_id});
  let previewRequestRevision=0,reviewedCollectionPayload=null;
  const notice=()=>{};
  ${source.slice(source.indexOf("function profileMutationGuard("),source.indexOf("async function loadCollectionProfiles("))}
  ${handler("invalidateCollectionPreview")}
  const archiveCollectionProfile=eval('('+archiveSource.replace(/^async function archiveCollectionProfile/,'async function')+')');
  await archiveCollectionProfile();
  assert.match(status,/Select Confirm delete/);
  assert.equal(controls.get('archiveCollectionProfile').textContent,'Confirm delete');
  assert.notEqual(activeCollectionProfile,null);
  await archiveCollectionProfile();
  assert.equal(activeCollectionProfile,null);
  assert.equal(collectionProfileExact,false);
  assert.equal(current,null);
  assert.equal(controls.get('startSsh').disabled,true);
  assert.equal(states.cleared,true);
  assert.equal(states.previewHidden,true);
  assert.equal(states.emptyShown,true);
  assert.match(status,/removed from future use/);
  activeCollectionProfile={profile_id:'previous',name:'Previous',version:1};
  await archiveCollectionProfile();
  const pending=archiveCollectionProfile();
  activeCollectionProfile={profile_id:'different',name:'Different',version:2};
  previewRequestRevision++;
  states.cleared=false;
  await pending;
  assert.equal(activeCollectionProfile.profile_id,'different');
  assert.equal(states.cleared,false);
})()`);

await eval(`(() => {
  const hidden=new Set();
  const controls=new Map([
    ['collectionProfile',{value:'profile-b'}],
    ['archiveCollectionProfile',{disabled:false,textContent:'Confirm delete'}],
    ['cancelCollectionProfileDelete',{classList:{add:value=>hidden.add(value),remove:value=>hidden.delete(value)}}],
    ['saveCollectionProfileVersion',{disabled:false}],
  ]);
  const $=id=>controls.get(id);
  let activeCollectionProfile={profile_id:'profile-a',version:1,name:'Profile A'};
  let pendingCollectionProfileArchive='profile-a:1',status='';
  const profileStatus=message=>{status=message};
  ${handler("resetCollectionProfileDelete")}
  ${handler("collectionProfileSelectionChanged")}
  collectionProfileSelectionChanged();
  assert.equal(pendingCollectionProfileArchive,'');
  assert.equal(controls.get('archiveCollectionProfile').textContent,'Delete profile');
  assert.equal(controls.get('archiveCollectionProfile').disabled,true);
  assert.equal(controls.get('saveCollectionProfileVersion').disabled,true);
  assert.ok(hidden.has('hidden'));
  assert.match(status,/Apply profile before changing or deleting/);
})()`);

await eval(`(async () => {
  const node=(tag,text='')=>({tag,dataset:{},textContent:text,children:[],disabled:false,append(...items){this.children.push(...items)},replaceChildren(...items){this.children=[...items]}});
  const element=(tag,_className,text='')=>node(tag,text);
  const document={createElement:tag=>node(tag)};
  const host=node('div'),button=node('button','View scoped address receipts'),requested=[];
  const run={run_id:'paged-run'};
  const receipt=index=>({interface_name:'Ethernet'+index,address:'10.0.'+Math.floor(index/250)+'.'+(index%250),prefix_length:24,address_family:'ipv4',routing_context_status:'default',routing_context:null,source_line_number:index,source_line:' ip address receipt-'+index});
  const fetch=async url=>{requested.push(url);const offset=Number(new URL(url,'http://nct.local').searchParams.get('offset')),items=Array.from({length:Math.min(100,205-offset)},(_,position)=>receipt(offset+position+1));return{ok:true,json:async()=>({pagination:{total:205,offset,limit:100,has_more:offset+items.length<205},assignment:{scope_label:'Paged Lab'},meaning:'This retained configuration reported these interface addresses.',source:{source_url:'/source',filename:'router.txt'},receipts:items})}};
  const apiError=()=>'';
  const notice=message=>{throw new Error(message)};
  const receiptReads=new WeakMap();
  host.querySelector=()=>null;
  host.dataset={};
  ${source.match(/^function appendInterfaceReview\([\s\S]*?^\}/m)[0]}
  ${source.match(/^async function loadDeviceReceipts\([\s\S]*?^\}/m)[0]}
  const texts=value=>[value.textContent,...value.children.flatMap(texts)];
  const buttons=value=>value.children.flatMap(child=>[...(child.tag==='button'?[child]:[]),...buttons(child)]);
  await loadDeviceReceipts(run,host,button);
  assert.ok(texts(host).includes('Showing 1-100 of 205 retained address receipts.'));
  let nav=buttons(host),previous=nav.find(item=>item.textContent==='Previous addresses'),next=nav.find(item=>item.textContent==='Next addresses');
  assert.equal(previous.disabled,true);assert.equal(next.disabled,false);
  await next.onclick();
  assert.ok(texts(host).includes('Ethernet101 · 10.0.0.101/24'));
  assert.ok(texts(host).includes('Showing 101-200 of 205 retained address receipts.'));
  nav=buttons(host);next=nav.find(item=>item.textContent==='Next addresses');await next.onclick();
  assert.ok(texts(host).includes('Ethernet205 · 10.0.0.205/24'));
  assert.ok(texts(host).includes('Showing 201-205 of 205 retained address receipts.'));
  nav=buttons(host);previous=nav.find(item=>item.textContent==='Previous addresses');next=nav.find(item=>item.textContent==='Next addresses');
  assert.equal(previous.disabled,false);assert.equal(next.disabled,true);
  assert.equal(button.textContent,'Refresh scoped address receipts');
  assert.deepEqual(requested,[
    '/api/device-configs/paged-run/scope-observations/receipts?limit=100&offset=0',
    '/api/device-configs/paged-run/scope-observations/receipts?limit=100&offset=100',
    '/api/device-configs/paged-run/scope-observations/receipts?limit=100&offset=200'
  ]);
})()`);

await eval(`(async () => {
  let deviceActivationRevision=0,deviceActivationTask='',deviceActivationPromise=null,task='collectionPlan',activationCount=0,releaseActivation;
  const currentDeviceTask=()=>task;
  const activateDeviceTask=async()=>{activationCount+=1;await new Promise(resolve=>{releaseActivation=resolve})};
  const notice=message=>{throw new Error(message)};
  const $=()=>({textContent:''});
  ${handler("requestDeviceTaskActivation")}
  const first=requestDeviceTaskActivation(),duplicate=requestDeviceTaskActivation();
  await Promise.resolve();
  assert.equal(activationCount,1,'the shell event and direct startup must share one device activation');
  releaseActivation();
  await Promise.all([first,duplicate]);
  assert.equal(deviceActivationPromise,null);
  assert.equal(deviceActivationTask,'');
})()`);

console.log("Device History UI runtime regressions passed");

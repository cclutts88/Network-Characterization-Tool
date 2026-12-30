import assert from "node:assert/strict";
import fs from "node:fs";

const source = fs.readFileSync(new URL("../app/hunting_ui.py", import.meta.url), "utf8");
function handler(name, prefix = "async function") {
  const match = source.match(new RegExp(`^${prefix} ${name}\\(.*$`, "m"));
  assert.ok(match, `Could not find ${name} in app/hunting_ui.py`);
  return match[0];
}

function syncHandler(name) {
  const match = source.match(new RegExp(`^function ${name}\\(.*$`, "m"));
  assert.ok(match, `Could not find ${name} in app/hunting_ui.py`);
  return match[0];
}

await eval(`(async () => {
  let huntRevision=7,huntPageRequest=0,huntPageController=null,huntOverviewData={hunt_revision:'a'.repeat(64)},huntActiveView='network',systemPage=1,systemPageSize=25,current=null,loadedViewReceipt={at:new Date()},staleHuntRefreshes=0,serverPagedHunt=true,renderingServerPage=false,huntPageRefreshTimer=null;
  const requests=[],statuses=[];
  const controls=new Map([
    ['search',{value:''}],['osFilter',{value:''}],['subnetFilter',{value:''}],['deviceTypeFilter',{value:''}],['category',{value:''}],['protocol',{value:''}],['capability',{value:''}],['cveFilter',{value:''}],['cveYearFilter',{value:''}],['cveStatusFilter',{value:''}],['exposureFilter',{value:''}],['nonstandard',{checked:false}],['matchedOnly',{checked:false}],['findingRows',{innerHTML:''}],['findingSummaryRows',{innerHTML:''}],['exportHuntJson',{disabled:false}],['exportHuntCsv',{disabled:false}]
  ]);
  const $=id=>controls.get(id)||{textContent:'',disabled:false};
  const huntFilterSnapshot=()=>({search:controls.get('search').value,operating_system:'',subnet:'',device_type:'',dataset:'',capability:'',evidence_source:'',nonstandard_only:false,matched_only:false,cve:'',cve_year:'',cve_status:'',exposure:''});
  const setStatus=(message,tone)=>statuses.push([message,tone]);
  const renderServerHuntPage=data=>{current=data};
  let refreshCalls=0;const loadHuntView=async()=>{refreshCalls+=1};
  const timedJson=(endpoint,options={})=>new Promise(resolve=>requests.push({endpoint,signal:options.signal,resolve}));
  const encodeURIComponent=value=>String(value);
  let timerCallback=null;const clearTimeout=()=>{};const setTimeout=callback=>{timerCallback=callback;return 1};
  ${syncHandler("huntViewBase")}
  ${syncHandler("huntServerFilters")}
  ${syncHandler("discardStaleHuntView")}
  ${handler("loadHuntPage")}
  ${syncHandler("queueHuntPage")}
  const older=loadHuntPage(1,7);
  controls.get('search').value='ssh';queueHuntPage(2);
  assert.equal(requests[0].signal.aborted,true,'a filter change must abort the old request before debounce');
  requests[0].resolve({response:{ok:true,status:200},data:{pagination:{offset:0},findings:[{port:1}]}});
  await older;
  assert.equal(current,null,'an old response must not render during the filter debounce');
  const newer=timerCallback();
  requests[1].resolve({response:{ok:true,status:200},data:{pagination:{offset:25},findings:[{port:2}]}});
  await newer;
  assert.deepEqual(current.findings,[{port:2}],'a delayed earlier page must not replace the current page');
  huntOverviewData={hunt_revision:'b'.repeat(64)};current={findings:[{port:2}]};
  const stale=loadHuntPage(1,7);
  requests[2].resolve({response:{ok:false,status:409},data:{detail:'changed'}});
  await stale;
  assert.equal(current,null,'a stale revision must discard rows before refreshing');
  assert.equal(staleHuntRefreshes,1,'a stale revision consumes its one bounded refresh allowance');
  assert.equal(refreshCalls,1,'a stale revision gets one bounded overview refresh');
})()`);

await eval(`(async () => {
  let huntRevision=4,huntActiveView='network',huntOverviewData={hunt_revision:'a'.repeat(64)},staleHuntRefreshes=0,current={findings:[{port:80}]},clicks=0,refreshes=0,discards=0;
  const statuses=[],responses=[];
  const huntExportUrl=()=>'/api/hunting/network/export.csv';
  const huntServerFilters=()=>new URLSearchParams({search:'ssh'});
  const huntFilterSnapshot=()=>({search:'ssh'});
  const setStatus=(message,tone)=>statuses.push([message,tone]);
  const discardStaleHuntView=()=>{discards+=1;huntOverviewData=null;current=null};
  const loadHuntView=async(_view,_stale,_filters)=>{refreshes+=1;huntRevision+=1;huntOverviewData={hunt_revision:'b'.repeat(64)};current={findings:[]}};
  const fetch=async()=>responses.shift();
  const URL={createObjectURL:()=> 'blob:test',revokeObjectURL:()=>{}};
  const document={body:{append:()=>{}},createElement:()=>({click(){clicks+=1},remove(){}})};
  ${handler("downloadHuntExport")}
  responses.push(
    {status:409,ok:false,json:async()=>({detail:'changed'})},
    {status:200,ok:true,redirected:false,blob:async()=>({}),headers:{get:name=>name==='content-type'?'text/csv':name==='x-nct-hunt-revision'?'b'.repeat(64):'attachment; filename="hunt.csv"'}}
  );
  await downloadHuntExport('csv');
  assert.equal(refreshes,1,'a stale export gets one bounded exact-view refresh');
  assert.equal(clicks,1,'the refreshed exact export downloads without leaving Hunt');
  responses.push({status:413,ok:false,json:async()=>({detail:'too large'})});
  await downloadHuntExport('csv');
  assert.equal(clicks,1,'an oversized export must not create a download');
  assert.deepEqual(statuses.at(-1),['too large','bad']);
  huntOverviewData={hunt_revision:'b'.repeat(64)};current={findings:[]};
  responses.push({status:409,ok:false,json:async()=>({detail:'changed again'})});
  await downloadHuntExport('csv',false);
  assert.equal(clicks,1,'a second stale response must not create a download');
  assert.equal(refreshes,1,'a second stale response must not start another refresh');
  assert.deepEqual(statuses.at(-1),['changed again','bad'],'a terminal stale export must leave an actionable error');
  huntOverviewData={hunt_revision:'b'.repeat(64)};current={findings:[]};
  let resolveBody;
  responses.push({status:409,ok:false,json:()=>new Promise(resolve=>{resolveBody=resolve})});
  const delayed=downloadHuntExport('csv');
  await Promise.resolve();await Promise.resolve();
  const discardBefore=discards,refreshBefore=refreshes;
  huntRevision+=1;huntActiveView='other';huntOverviewData={hunt_revision:'c'.repeat(64)};
  resolveBody({detail:'old view'});await delayed;
  assert.equal(discards,discardBefore,'a delayed old export body must not clear the new view');
  assert.equal(refreshes,refreshBefore,'a delayed old export body must not refresh the new view');
})()`);

await eval(`(() => {
  const esc=value=>String(value??'');
  ${syncHandler("passiveNmapContext")}
  const context={label:'Passive only in this scope',reported_state:null,passive_observation:{status:'passively_observed',label:'Passively observed',reason:'This exact retained Arkime source reported this path.'},active_validation:{status:'not_actively_validated',label:'Not actively validated',reason:'No supported same-scope endpoint exists.'},active_sources:[],active_source:null,evidence_windows:{passive:{start:'2030-01-01T00:00:00Z',end:'2030-01-01T01:00:00Z'},active:null,note:'The evidence windows remain separate.'},reason:'No supported same-scope endpoint exists.'};
  const html=passiveNmapContext(context);
  assert.ok(html.includes('Passively observed'),'Hunt must show the passive observation characterization');
  assert.ok(html.includes('Not actively validated'),'Hunt must show the missing active validation characterization');
  assert.ok(html.includes('Passive only in this scope'),'Hunt must preserve the specific active-context status');
  assert.ok(html.includes('Arkime window (UTC)'),'Hunt must retain the exact passive window');
})()`);

await eval(`(async () => {
  let passiveContext=null,passiveRevision=0,passiveRequestController=null;
  const huntQuery=()=>new URLSearchParams();
  const requests=[];
  const state={hidden:true};
  const sourceLink={href:'/arkime?analyze=source-A#arkimeTrafficAnalysis',hidden:false,removeAttribute(name){if(name==='href')delete this.href},classList:{add(name){if(name==='hidden')sourceLink.hidden=true},remove(name){if(name==='hidden')sourceLink.hidden=false}}};
  const controls=new Map([
    ['passiveContextPanel',{classList:{add(){state.hidden=true},remove(){state.hidden=false}}}],
    ['passiveContextTitle',{textContent:''}],['passiveContextSubtitle',{textContent:''}],
    ['passiveContextStatus',{textContent:'',className:''}],['passiveContextResult',{innerHTML:''}],
    ['openPassiveSource',sourceLink]
  ]);
  const $=id=>controls.get(id);
  const encodeURIComponent=value=>String(value);
  const timedJson=(endpoint,options={})=>new Promise(resolve=>requests.push({endpoint,signal:options.signal,resolve}));
  const rendered=[];
  const renderPassiveContext=data=>{passiveContext=data;rendered.push(data.import_id);sourceLink.href='/arkime?analyze='+data.import_id+'#arkimeTrafficAnalysis';sourceLink.hidden=false};
  ${handler("clearPassiveSourceLink", "function")}
  ${handler("clearPassiveContext", "function")}
  ${handler("loadPassiveContext")}
  const older=loadPassiveContext('source-A'),newer=loadPassiveContext('source-B');
  assert.equal(requests[0].signal.aborted,true,'a newer passive selection must cancel the older request');
  requests[1].resolve({response:{ok:true},data:{import_id:'source-B'}});
  await newer;
  requests[0].resolve({response:{ok:true},data:{import_id:'source-A'}});
  await older;
  assert.deepEqual(rendered,['source-B'],'a delayed passive source must not replace the current selection');
  assert.equal(passiveContext.import_id,'source-B');
  assert.match(sourceLink.href,/source-B/,'the exact-source link must belong to the accepted source');
  clearPassiveContext(false);
  assert.equal(sourceLink.href,undefined,'removal must clear the exact-source link');
  assert.equal(sourceLink.hidden,true,'removal must hide the exact-source link');
  const restored=loadPassiveContext('source-B');
  requests[2].resolve({response:{ok:true},data:{import_id:'source-B'}});
  await restored;
  const failed=loadPassiveContext('deleted-source');
  assert.equal(sourceLink.href,undefined,'a pending replacement must clear the earlier source link immediately');
  assert.equal(sourceLink.hidden,true,'a pending replacement must hide the earlier source link');
  requests[3].resolve({response:{ok:false},data:{detail:'Arkime import not found'}});
  await failed;
  assert.equal(passiveContext,null,'a failed selection must clear the previously rendered passive data');
  assert.equal(sourceLink.href,undefined,'a failed replacement must not restore the earlier source link');
  assert.equal(sourceLink.hidden,true,'a failed replacement must leave the exact-source link hidden');
  assert.equal(state.hidden,false,'the failed selection must remain visible as its own error');
  assert.match(controls.get('passiveContextStatus').textContent,/Network Evidence remains independent/);
  assert.match(controls.get('passiveContextResult').innerHTML,/did not substitute another import/);
})()`);

await eval(`(() => {
  const controls=new Map([
    ['cveFilter',{value:''}],['cveYearFilter',{value:''}],['cveStatusFilter',{value:''}],['exposureFilter',{value:''}]
  ]);
  const $=id=>controls.get(id);
  const esc=value=>String(value??'');
  ${syncHandler("candidateCves")}
  ${syncHandler("candidateReferenceMarkup")}
  ${syncHandler("candidatePortGroupMarkup")}
  ${syncHandler("candidateMatchesInlineMarkup")}
  ${syncHandler("candidateInlineMarkup")}
  const hostSlots=[
    {dataset:{hostkey:'scope-a|10.0.0.1',ip:'10.0.0.1',hostname:'router'},innerHTML:''},
    {dataset:{hostkey:'scope-b|10.0.0.2',ip:'10.0.0.2',hostname:'router'},innerHTML:''}
  ];
  const inventorySlot={dataset:{hostkey:'scope-a|10.0.0.1'},innerHTML:''};
  const document={querySelectorAll(selector){
    if(selector==='.finding-match-slot')return[];
    if(selector==='.finding-host-match-slot')return hostSlots;
    if(selector==='.host-cve-slot')return[inventorySlot];
    return[];
  }};
  const ensureCandidateColumns=()=>{};
  const matchA={host_key:'scope-a|10.0.0.1',ip:'10.0.0.1',hostname:'router',port:80,protocol:'tcp',product:'alpha',candidates:[
    {edb_id:'1',title:'A-only',codes:'CVE-2025-0001'},
    {edb_id:'2',title:'A-other',codes:'CVE-2024-0002'},
    {edb_id:'4',title:'A-no-cve',codes:''}
  ]};
  const matchASecond={host_key:'scope-a|10.0.0.1',ip:'10.0.0.1',hostname:'router',port:80,protocol:'tcp',product:'alpha-secondary',candidates:[
    {edb_id:'5',title:'A-second-fingerprint',codes:'CVE-2025-0002'}
  ]};
  const matchB={host_key:'scope-b|10.0.0.2',ip:'10.0.0.2',hostname:'router',port:443,protocol:'tcp',product:'bravo',candidates:[
    {edb_id:'3',title:'B-only',codes:'CVE-2023-0003'}
  ]};
  const searchsploitMatches=new Map([['a',matchA],['a2',matchASecond],['b',matchB]]);
  ${syncHandler("renderFindingMatchBadges")}
  ${syncHandler("renderHostCveDropdowns")}
  renderFindingMatchBadges();
  assert.match(hostSlots[0].innerHTML,/A-only/);
  assert.ok(hostSlots[0].innerHTML.includes('80/tcp · alpha / alpha-secondary · 3 CVEs · 4 candidates'));
  assert.match(hostSlots[0].innerHTML,/CVE-2025-0001 · 1 reference/);
  assert.match(hostSlots[0].innerHTML,/Show all CVEs for this port/);
  assert.match(hostSlots[0].innerHTML,/Candidates without CVE · 1 reference/);
  assert.doesNotMatch(hostSlots[0].innerHTML,/B-only/,'same hostname must not cross scoped host identities');
  assert.match(hostSlots[1].innerHTML,/B-only/);
  assert.doesNotMatch(hostSlots[1].innerHTML,/A-only/);
  controls.get('cveFilter').value='CVE-2025-0001';
  renderHostCveDropdowns({matches:[matchA,matchASecond,matchB]});
  assert.match(inventorySlot.innerHTML,/A-only/);
  assert.doesNotMatch(inventorySlot.innerHTML,/A-other/,'Inventory must apply the selected CVE to its visible list');
  renderFindingMatchBadges();
  assert.match(hostSlots[0].innerHTML,/A-only/);
  assert.doesNotMatch(hostSlots[0].innerHTML,/A-other/,'Systems must apply the selected CVE to its visible list');
})()`);

await eval(`(() => {
  const category={value:''};
  const $=id=>id==='category'?category:null;
  let searchsploitData=null,filterCalls=0,enrichmentCalls=0,summaryCalls=0;
  const applyFilters=()=>filterCalls++;
  const applySearchSploitFilters=()=>enrichmentCalls++;
  const updateFilterSummaries=()=>summaryCalls++;
  ${syncHandler("applyDatasetFilter")}
  const button={dataset:{datasetFilter:'File Transfer'}};
  applyDatasetFilter(button);
  assert.equal(category.value,'File Transfer');
  assert.equal(filterCalls,1);
  assert.equal(summaryCalls,1);
  applyDatasetFilter(button);
  assert.equal(category.value,'','selecting the active Dataset badge again must clear the filter');
  searchsploitData={};
  applyDatasetFilter(button);
  assert.equal(enrichmentCalls,1,'active candidate filters must be reapplied with the Dataset selection');
})()`);

await eval(`(() => {
  const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const rowData=()=>'';
  const originEvidence=()=>'';
  ${syncHandler("macEvidence")}
  const datasetFilterButton=value=>'<button>'+esc(value)+'</button>';
  const stateChips=()=>'<span>observed</span>';
  const summaryStateChips=()=>'<span>observed</span>';
  const findingTransportMarkup=item=>'<code>'+esc(item.port||'-')+'/'+esc(item.protocol||'-')+'</code>';
  const findingMatchKey=item=>[item.host_key,item.protocol,item.port,item.service,item.product,item.version].join('|');
  const renderMatchBasis=item=>esc((item.match_basis||[]).join('; '));
  const pager={systemPageSummary:{textContent:''},systemPagePrevious:{disabled:false},systemPageNext:{disabled:false}};
  const $=id=>pager[id];
  let systemPage=1,systemPageSize=1;
  ${syncHandler("findingGroupKey")}
  ${syncHandler("findingGroups")}
  ${syncHandler("scopeEvidence")}
  ${syncHandler("findingRowMarkup")}
  ${syncHandler("summaryServiceCells")}
  ${syncHandler("renderFindingSummaries")}
  ${syncHandler("systemPageSlice")}
  ${syncHandler("serverPageSummary")}
  const findings=[
    {host_key:'scope-a|10.0.0.10',ip:'10.0.0.10',hostname:'web',subnet:'10.0.0.0/24',device_type:'server',category:'Web',evidence_states:['observed'],evidence_kind:'nmap',protocol:'tcp',port:80,service:'http',product:'nginx',version:'1.24',match_basis:['port']},
    {host_key:'scope-a|10.0.0.10',ip:'10.0.0.10',hostname:'web',subnet:'10.0.0.0/24',device_type:'server',category:'Web',evidence_states:['observed'],evidence_kind:'nmap',protocol:'tcp',port:80,service:'http',product:'Apache',version:'2.4',match_basis:['product']},
    {host_key:'scope-a|10.0.0.10',ip:'10.0.0.10',hostname:'web',subnet:'10.0.0.0/24',device_type:'server',category:'Remote',evidence_states:['observed'],evidence_kind:'nmap',protocol:'tcp',port:22,service:'ssh',product:'OpenSSH',version:'9',match_basis:['service']},
    {host_key:'scope-a|10.0.0.20',ip:'10.0.0.20',hostname:'dns',subnet:'10.0.0.0/24',device_type:'server',category:'Name Resolution',evidence_states:['observed'],evidence_kind:'nmap',protocol:'udp',port:53,service:'domain',product:'BIND',version:'9',match_basis:['service']},
    {host_key:'scope-a|10.0.0.20',ip:'10.0.0.20',hostname:'dns',subnet:'10.0.0.0/24',device_type:'server',category:'Remote',evidence_states:['observed'],evidence_kind:'nmap',protocol:'tcp',port:22,service:'ssh',product:'OpenSSH',version:'9',match_basis:['service']},
    {ip:'10.0.0.99',hostname:'legacy',category:'Legacy A',evidence_states:['observed'],evidence_kind:'nmap',protocol:'tcp',port:1,service:'tcpmux'},
    {ip:'10.0.0.99',hostname:'legacy',category:'Legacy B',evidence_states:['observed'],evidence_kind:'nmap',protocol:'tcp',port:2,service:'compressnet'}
  ];
  const summary=renderFindingSummaries(findings);
  const revised={...findings[0],hostname:'new.test',mac:'02:00:00:00:00:10'};
  assert.equal(findingGroups([findings[0],revised]).length,2,'do not label another device with the first hostname');
  assert.equal((summary.match(/<tr class="finding-summary-row"/g)||[]).length,4,'unkeyed retained rows must remain separate rather than merging by IP or hostname');
  assert.equal((summary.match(/<tr class="finding-summary-continuation" data-inherited-columns="6">/g)||[]).length,3,'each additional service becomes a real continuation row under the same host');
  assert.equal((summary.match(/<th /g)||[]).length,4,'every combined host group keeps one visible host heading');
  assert.doesNotMatch(summary,/colspan="2"/,'port and service must use the real table columns rather than a nested grid');
  assert.match(summary,/id="hunt-summary-host-0" scope="row" rowspan="3"/,'the first multi-service host context spans all three service rows');
  assert.match(summary,/id="hunt-summary-host-1" scope="row" rowspan="2"/,'the second multi-service host context spans both service rows');
  assert.match(summary,/headers="hunt-heading-port hunt-summary-host-0"/,'continuation port cells name both their column and exact host header');
  assert.match(summary,/headers="hunt-heading-service hunt-summary-host-1"/,'a later host group cannot inherit the preceding host header');
  assert.match(summary,/nginx/);
  assert.match(summary,/Apache/,'different product facts on the same port must both remain visible');
  assert.equal((summary.match(/80\\/tcp/g)||[]).length,2,'each retained same-port fingerprint keeps one aligned transport row');
  assert.match(summary,/Each port and service uses the matching table columns/);
  assert.match(summary,/data-hostkey="scope-a\|10\.0\.0\.10"/);
  serverPageSummary({pagination:{total_host_groups:1},findings:[findings[0],revised]});
  assert.ok(pager.systemPageSummary.textContent.includes('1–1 of 1'));
  const disputed={...revised,mixed_service:true,mixed_identity:true,service:null,mac:null};
  for(const output of [renderFindingSummaries([disputed]),findingRowMarkup(disputed)]){
    assert.ok(output.includes('Mixed observations')&&output.includes('MAC withheld'));
    assert.ok(!output.includes('MAC not observed'));
  }
  const groups=findingGroups(findings),firstPage=systemPageSlice(groups);
  assert.equal(firstPage.length,1);
  assert.equal(firstPage[0].length,3,'all separate-port services for the first Hunt IP remain in one paged host group');
  assert.match(pager.systemPageSummary.textContent,/host groups 1–1 of 4/);
  const detailed=findingRowMarkup(findings[0]);
  assert.equal((detailed.match(/<th /g)||[]).length,1,'every filtered row keeps one visible host heading');
  assert.equal(detailed.split('<td').length-1,7,'every standalone filtered row still covers the eight visible headings');
  assert.match(detailed,/finding-match-slot/);
  assert.match(detailed,/id="hunt-finding-host-0" scope="row"/);
  assert.match(detailed,/headers="hunt-heading-service hunt-finding-host-0"/);
  assert.ok(detailed.indexOf('finding-match-slot')>detailed.indexOf('nginx'),'the CVE cell must follow the service and product cell');
  const groupedDetailed=firstPage[0].map((item,index)=>findingRowMarkup(item,index,firstPage[0].length)).join('');
  assert.equal((groupedDetailed.match(/class="finding-row /g)||[]).length,3,'filtered services remain on separate table lines');
  assert.equal(groupedDetailed.split('<strong>10.0.0.10</strong>').length-1,1,'a filtered host identity is shown once for its grouped services');
  assert.equal((groupedDetailed.match(/rowspan="3"/g)||[]).length,2,'host and subnet identity span the filtered service group');
  assert.equal((groupedDetailed.match(/data-host-continuation="true"/g)||[]).length,2,'later service lines are explicitly marked as the same host group');
  assert.match(groupedDetailed,/3 matching services on this host/);
})()`);

console.log("Hunt saved candidate runtime regressions passed");

await eval(`(async () => {
  const controls=new Map([
    ['currentRun',{value:'',innerHTML:'',disabled:true}],
    ['baselineRun',{value:'',innerHTML:'',disabled:false}],
    ['compare',{disabled:false}],
    ['candidateStatus',{textContent:'',className:''}]
  ]);
  const $=id=>controls.get(id);
  const scanRef=item=>({selection:item.selection_run_id,detail:item.selection_run_id});
  const esc=value=>String(value??'');
  const location={search:''};
  const URLSearchParams=globalThis.URLSearchParams;
  let candidates=[],mainStatusCalls=0;
  const setStatus=()=>mainStatusCalls++;
  const responses=[];
  const fetch=async()=>responses.shift();
  const reply=value=>({ok:true,status:200,url:'/api/scan-comparisons/candidates',redirected:false,text:async()=>JSON.stringify(value)});
  ${syncHandler("comparisonCandidateItems")}
  ${syncHandler("optionRows")}
  ${syncHandler("refreshBaselines")}
  ${handler("responseJson")}
  ${handler("loadCandidates")}
  responses.push(reply({items:[{selection_run_id:'run-2'},{selection_run_id:'run-1'}],unavailable:[],pagination:{total:2}}));
  await loadCandidates();
  assert.deepEqual(candidates.map(item=>item.selection_run_id),['run-2','run-1']);
  assert.match(controls.get('currentRun').innerHTML,/run-2/);
  assert.equal(controls.get('currentRun').disabled,false);
  assert.match(controls.get('candidateStatus').textContent,/2 retained scans are available/);
  assert.equal(mainStatusCalls,0,'scan-list success must not overwrite Network Evidence status');
  responses.push(reply([{selection_run_id:'legacy-run'}]));
  await loadCandidates();
  assert.deepEqual(candidates.map(item=>item.selection_run_id),['legacy-run'],'legacy bare-array responses remain supported');
  responses.push(reply({items:null}));
  await loadCandidates();
  assert.equal(controls.get('currentRun').disabled,true);
  assert.match(controls.get('candidateStatus').textContent,/retained scan list could not be opened/i);
  assert.equal(mainStatusCalls,0,'scan-list failure must stay in its own status area');
})()`);

await eval(`(() => {
  const controls=new Map([['category',{value:''}],['datasetPreview',{innerHTML:''}]]);
  const $=id=>controls.get(id);
  const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  let datasetPreviewByName=new Map();
  ${syncHandler("datasetPreviewKey")}
  ${syncHandler("prepareDatasetPreview")}
  ${syncHandler("datasetPreviewText")}
  ${syncHandler("showDatasetPreview")}
  ${syncHandler("resetDatasetPreview")}
  ${syncHandler("datasetFilterButton")}
  ${source.slice(source.indexOf("function portReach("),source.indexOf("function findingTransportMarkup("))}
  ${syncHandler("findingTransport")}
  ${syncHandler("findingTransportMarkup")}
  prepareDatasetPreview([
    {host_key:'scope-a|10.0.0.1',category:'Web Applications & APIs',port:443,protocol:'tcp',service:'https',product:'nginx',version:'1.25'},
    {host_key:'scope-b|10.0.0.2',category:'Web Applications & APIs',port:8080,protocol:'tcp',service:'http',product:'other-server'},
    {host_key:'scope-a|10.0.0.1',category:'Remote Access',port:22,protocol:'tcp',service:'ssh',product:'OpenSSH'}
  ]);
  assert.equal(datasetPreviewText('Web Applications & APIs'),'Web Applications & APIs: 443/tcp · https · nginx 1.25; 8080/tcp · http · other-server');
  assert.equal(datasetPreviewText('Web Applications & APIs',{host_key:'scope-a|10.0.0.1'}),'Web Applications & APIs: 443/tcp · https · nginx 1.25');
  assert.equal(datasetPreviewText('Web Applications & APIs',{host_key:'scope-b|10.0.0.2'}),'Web Applications & APIs: 8080/tcp · http · other-server');
  const button=datasetFilterButton('Web Applications & APIs',{host_key:'scope-a|10.0.0.1'});
  assert.match(button,/aria-describedby="datasetPreview"/);
  assert.match(button,/data-dataset-preview=/);
  assert.match(button,/443\\/tcp/);
  assert.doesNotMatch(button,/8080\\/tcp/,"a host badge must not disclose another host's matching service");
  showDatasetPreview('Remote Access',datasetPreviewText('Remote Access',{host_key:'scope-a|10.0.0.1'}));
  assert.match(controls.get('datasetPreview').innerHTML,/22\\/tcp/);
  const marked=findingTransportMarkup({port:8443,protocol:'tcp',service:'https',nonstandard_port:true});
  assert.match(marked,/nonstandard-port-evidence/);
  assert.match(marked,/>8443\\/tcp</);
  assert.doesNotMatch(marked,/◆/);
  const neutral=findingTransportMarkup({port:443,protocol:'tcp',state:'open|filtered',nonstandard_port:false});
  assert.match(neutral,/Open or filtered/);
  assert.match(neutral,/Reach · Not assessed/);
  assert.doesNotMatch(neutral,/Externally reachable/);
  assert.equal(portReach({evidence_kind:'device_configuration',port:22}),'');
})()`);

import assert from "node:assert/strict";
import fs from "node:fs";

const source = fs.readFileSync(new URL("../app/analysis_ui.py", import.meta.url), "utf8");
const match = source.match(/^function renderNetworkChangeScope\(.*$/m);
assert.ok(match, "Could not find renderNetworkChangeScope in app/analysis_ui.py");

const esc = value => String(value ?? "");
const networkChangeScopeLabel = () => "Lab scope";
const scanRef = value => ({selection: value?.selection || "saved source"});
const evidenceLinks = () => "<span>evidence-link</span>";
const renderHostSnapshot = (host, label) => `${host.ip} ${label}`;
const renderChangedHost = host => host.ip;
const comparisonHostName = host => host.ip || host.key || "Unknown address";
// The extracted task router calls the Passive Inventory controller on every switch.
const passiveView = {
  loads: 0, stops: 0,
  async load() { this.loads += 1; },
  stop() { this.stops += 1; },
};
const renderNetworkChangeScope = Function(
  "esc", "networkChangeScopeLabel", "scanRef", "evidenceLinks",
  "renderHostSnapshot", "renderChangedHost", "comparisonHostName",
  `${sourceFunction("comparisonCoverage")} ${sourceFunction("renderHostGaps")} ${sourceFunction("renderPortGaps")} return (${match[0]})`,
)(esc, networkChangeScopeLabel, scanRef, evidenceLinks,
  renderHostSnapshot, renderChangedHost, comparisonHostName);

{
  const pairing=source.slice(source.indexOf("function comparisonTime("),source.indexOf("function syncComparisonButton("));
  const example=(id,day,scope='alpha',target='one')=>({
    selection_run_id:id,completed_at:'2026-10-0'+day+'T12:00:00Z',
    network_scope:{scope_id:scope,scope_label:'Lab'},scope:{fingerprint:target,targets:[target]}
  });
  const current=example('latest',6), older=example('older',2), matching=example('match',3);
  const items=[current,example('newer',7),example('other-scope',5,'beta'),example('other-target',4,'alpha','two'),older,matching];
  const controls={comparisonBaseline:{value:'other-target'},comparisonCurrent:{value:'latest'}};
  let message;
  const {pick,preview}=Function('automatedItems','$','setStatus','scanRef',pairing+';return {pick:comparisonBaselineFor,preview:updateComparisonPreview}')(items,id=>controls[id],(_,text)=>message=text,item=>({time:'Local '+item.selection_run_id}));
  assert.equal(pick(current),'match');
  assert.equal(pick(older),'');
  assert.equal(pick({...current,network_scope:null}),'');
  assert.equal(pick({...current,scope:{fingerprint:'one',targets:[]}}),'');
  preview();assert.match(message,/Different addresses/);
  controls.comparisonBaseline.value='other-scope';preview();assert.match(message,/same Network Scope/);
  controls.comparisonBaseline.value='newer';preview();assert.match(message,/baseline should be earlier/);
  controls.comparisonBaseline.value='match';matching.coverage={protocols:['TCP']};preview();assert.match(message,/settings differ/);
  matching.network_scope=null;preview();assert.match(message,/same Network Scope/);
  current.network_scope=null;preview();assert.match(message,/unconfirmed/);
}

function sourceFunction(name, asynchronous = false) {
  const match = source.match(new RegExp(`^\\s*${asynchronous ? "async " : ""}function ${name}\\(.*$`, "m"));
  assert.ok(match, `Could not find ${name} in app/analysis_ui.py`);
  if (match[0].trimEnd().endsWith("{")) {
    const end = source.indexOf("\n  }", match.index);
    assert.ok(end > match.index);
    return source.slice(match.index, end + 4).trim();
  }
  return match[0].trim();
}

{
  const nodes={loadNetworkChanges:{},loadMoreNetworkChanges:{classList:{add(){},toggle(){}}},
    networkChangesSummary:{},networkChangesResult:{replaceChildren(){this.innerHTML=''}}};
  const pending=[];
  const load=Function('$','fetch','setStatus','responseError','renderNetworkChangeScope',
    "let networkChangesRequest=0,networkChangesOffset=0,networkChangesItems=[],networkChangesHasMore=false,networkChangesRevision='';"+
    sourceFunction("renderNetworkChanges")+sourceFunction("loadNetworkChanges",true)+";return loadNetworkChanges"
  )(id=>nodes[id],()=>new Promise(resolve=>pending.push(resolve)),()=>{},()=> "failed",renderNetworkChangeScope);
  const group=(id,count)=>({current:{group_id:id},network_scope:{scope_label:id},scope:{fingerprint:"same-range"},
    status:"comparison_complete",summary:{hosts_changed:count,ports_not_assessed:2}});
  const page=(scopes,ok=true)=>({ok,json:async()=>({scopes,pagination:{limit:1,total:2,has_more:true,selection_revision:"test"}})});
  const first=load();pending.shift()(page([group("Office",0)]));await first;
  const second=load(true);pending.shift()(page([group("Office",0),group("Training",1)]));await second;
  const view=nodes.networkChangesResult;
  assert.match(view.innerHTML,/Office · Lab scope/);
  assert.match(view.innerHTML,/Training · Lab scope/);
  assert.match(view.innerHTML,/<b>1<\/b>addresses changed/);
  assert.match(view.innerHTML,/<b>4<\/b>ports not assessed/);
  const late=load(true),fresh=load();
  pending.pop()(page([group("Fresh",1)]));await fresh;
  pending.shift()(page([group("Late",3)]));await late;
  assert.match(view.innerHTML,/Fresh/);
  assert.doesNotMatch(view.innerHTML,/Late/);
  const failed=load();pending.shift()(page([],false));await failed;
  assert.equal(view.innerHTML,"");
  assert.equal(nodes.networkChangesSummary.textContent,"");
}

const incomplete = renderNetworkChangeScope({
  status: "comparison_complete", before: {}, after: {},
  summary: {hosts_changed: 0, ports_not_assessed: 1},
  coverage_only_hosts: [{ip:"192.0.2.11"}],
});
assert.match(incomplete,/0 affected addresses/);
assert.match(incomplete,/Incomplete port coverage only/);
assert.match(incomplete,/192\.0\.2\.11/);
assert.doesNotMatch(incomplete,/Coverage is compatible/);

const unassessed = renderNetworkChangeScope({
  status:"comparison_complete", before:{}, after:{}, summary:{hosts_not_assessed:2},
  hosts_not_assessed:[{ip:"192.0.2.4",observed_side:"before"},{ip:"192.0.2.5",observed_side:"after"}],
});
assert.match(unassessed,/0 affected addresses/);
assert.match(unassessed,/2 hosts not assessed/);
assert.match(unassessed,/192.0.2.4 Confirmed only in the earlier scan/);
assert.match(unassessed,/192.0.2.5 Confirmed only in the later scan/);
assert.doesNotMatch(unassessed,/No changes detected|Coverage is compatible/);

const html = renderNetworkChangeScope({
  status: "comparison_complete",
  before: {selection: "Earlier"},
  after: {selection: "Later"},
  summary: {
    hosts_added: 0,
    hosts_removed: 0,
    hosts_changed: 0,
    routes_not_assessed: 1,
  },
  path_assessments_not_assessed: [{
    key: "192.0.2.10",
    ip: "192.0.2.10",
    route_assessment: {reason: "The later saved source did not retain a complete ordered traceroute path."},
    evidence: {},
  }],
});

assert.match(html, /1 paths not assessed/);
assert.match(html, /Traceroute paths not assessed/);
assert.match(html, /192\.0\.2\.10/);
assert.match(html, /Some traceroute paths were not assessed/);
assert.doesNotMatch(html, /No source-reported host, port, service, product, version, address attribute, MAC, OS, or path changes were detected/);

await eval([
  "(async () => {",
  "let analysisWorkspaceReady=true,analysisActivationRevision=0,analysisActivationPromise=null,analysisActivationTask='',preparedComparisonDeepLink='';",
  "const analysisLoadedTasks=new Set(),automatedItems=[{selection_run_id:'run-a'},{selection_run_id:'run-b'}];",
  "const comparisonHasMore=false;const nodes={comparisonBaseline:{value:''},comparisonCurrent:{value:''},networkChangesPanel:{open:false,scrollIntoView(){this.scrolled=true}}};",
  "const $=id=>nodes[id],location={hash:'#networkChangesPanel',search:'?run=run-b&compare=run-b'};",
  "let candidateLoads=0,processedLoads=0,openTaskCalls=0,statusCalls=0;",
  "const loadComparisonCandidates=async()=>{candidateLoads+=1;return true},loadProcessedEvidenceScopes=async()=>{processedLoads+=1;return true};",
  "const loadNetworkOverview=async()=>true,loadNetworkOutliers=async()=>true,loadNmapAssignments=async()=>true,openRun=async()=>true;",
  "const focusRequestedEvidence=()=>{},stopHiddenAnalysisWork=()=>{},syncComparisonButton=()=>{},setStatus=()=>{statusCalls+=1};",
  "const requestAnimationFrame=callback=>callback(),NCTOpenTask=()=>{openTaskCalls+=1};",
  sourceFunction("currentAnalysisTask"),
  source.slice(source.indexOf("function comparisonForRun("),source.indexOf("function updateComparisonPreview(")),
  sourceFunction("prepareRunComparison"),
  source.slice(source.indexOf("function restoreInventoryScope("),source.indexOf("async function activateAnalysisTask(")),
  sourceFunction("activateAnalysisTask", true),
  sourceFunction("requestAnalysisTaskActivation", true),
  "await requestAnalysisTaskActivation();",
  "assert.equal(nodes.comparisonCurrent.value,'run-b');assert.equal(nodes.comparisonBaseline.value,'','unknown scope must not get an arbitrary baseline');",
  "assert.equal(candidateLoads,1);assert.equal(processedLoads,1);assert.equal(openTaskCalls,0,'the comparison deep link must not reopen its own task');",
  "nodes.comparisonBaseline.value='operator-choice';await requestAnalysisTaskActivation();",
  "assert.equal(nodes.comparisonBaseline.value,'operator-choice','repeat task activation must preserve the analyst baseline');",
  "assert.equal(candidateLoads,1,'repeat task activation must reuse the successful candidate load');",
  "assert.equal(statusCalls,1,'the deep-link selection notice must appear only once');",
  "const stops=passiveView.stops;location.hash='#passiveInventory';await requestAnalysisTaskActivation();",
  "assert.equal(passiveView.loads,1);assert.equal(passiveView.stops,stops);",
  "location.hash='#networkChangesPanel';await requestAnalysisTaskActivation();",
  "assert.equal(passiveView.stops,stops+1);assert.equal(nodes.comparisonBaseline.value,'operator-choice');",
  "})()",
].join("\n"));

await eval([
  "(async () => {",
  "let comparisonRequest=0;const nodes={comparisonBaseline:{value:'earlier'},comparisonCurrent:{value:'later'},comparisonResult:{innerHTML:''},compareRuns:{disabled:false}},$=id=>nodes[id];",
  "const statuses=[],setStatus=(id,message,kind='')=>statuses.push({id,message,kind}),esc=value=>String(value),responseError=()=>'',renderComparisonDetails=()=>{};",
  "const syncComparisonButton=()=>{nodes.compareRuns.disabled=false};",
  "const fetch=async()=>({ok:true,json:async()=>({status:'comparison_complete'})});",
  sourceFunction("compareRuns", true),
  "await compareRuns();",
  "assert.match(statuses.at(-1).message,/Comparison complete/);assert.equal(statuses.at(-1).kind,'good');",
  "})()",
].join("\n"));

await eval([
  "(async () => {",
  "let comparisonRequest=0;const comparisonResult={innerHTML:'',replaceChildren(){this.innerHTML=''}};const nodes={comparisonBaseline:{value:'first'},comparisonCurrent:{value:'second'},comparisonResult,compareRuns:{disabled:false}},$=id=>nodes[id];",
  "const statuses=[],renders=[],setStatus=(id,message,kind='')=>statuses.push({id,message,kind}),esc=value=>String(value),responseError=()=>'',renderComparisonDetails=result=>renders.push(result.name);",
  "const syncComparisonButton=()=>{nodes.compareRuns.disabled=false};let resolveFirst;",
  "const fetch=()=>new Promise(resolve=>{resolveFirst=()=>resolve({ok:true,json:async()=>({name:'old result'})})});",
  source.slice(source.indexOf("function comparisonGuidance("),source.indexOf("function updateComparisonPreview(")),
  sourceFunction("comparisonSelectionChanged"),
  sourceFunction("compareRuns", true),
  "const pending=compareRuns();assert.equal(nodes.compareRuns.disabled,true,'duplicate compare is disabled while pending');",
  "nodes.comparisonCurrent.value='third';comparisonSelectionChanged();",
  "assert.equal(nodes.comparisonResult.innerHTML,'','changing a selection clears the stale Comparing result');",
  "assert.match(statuses.at(-1).message,/Check both results, then choose Compare scans/);",
  "resolveFirst();await pending;",
  "assert.deepEqual(renders,[],'an older comparison cannot replace a newer selection');",
  "assert.equal(statuses.some(item=>/Comparison complete/.test(item.message)),false);",
  "})()",
].join("\n"));

await eval([
  "(async () => {",
  "let analysisWorkspaceReady=true,analysisActivationRevision=0,analysisActivationPromise=null,analysisActivationTask='',preparedComparisonDeepLink='',location={hash:'#networkOutliersPanel',search:''};",
  "const analysisLoadedTasks=new Set(),automatedItems=[],$=()=>({value:''});",
  "let overviewLoads=0,outlierLoads=0;",
  "const loadNetworkOverview=async()=>{overviewLoads+=1;outlierLoads+=1;return true},loadNetworkOutliers=async()=>{outlierLoads+=1;return true};",
  "const loadComparisonCandidates=async()=>true,loadProcessedEvidenceScopes=async()=>true,loadNmapAssignments=async()=>true,openRun=async()=>true;",
  "const focusRequestedEvidence=()=>{},stopHiddenAnalysisWork=()=>{},prepareRunComparison=()=>false;",
  sourceFunction("currentAnalysisTask"),
  source.slice(source.indexOf("function restoreInventoryScope("),source.indexOf("async function activateAnalysisTask(")),
  sourceFunction("activateAnalysisTask", true),
  "await activateAnalysisTask();",
  "assert.equal(overviewLoads,1);assert.equal(outlierLoads,1,'initial LFA activation must not issue a second outlier read after overview loading');",
  "assert.equal(analysisLoadedTasks.has('networkOverview'),true);",
  "})()",
].join("\n"));

await eval([
  "(async () => {",
  "let analysisWorkspaceReady=true,analysisActivationRevision=0,analysisActivationPromise=null,analysisActivationTask='',preparedComparisonDeepLink='',location={hash:'#networkChangesPanel',search:''};",
  "const analysisLoadedTasks=new Set(),automatedItems=[],$=()=>({});",
  "let candidateLoads=0,processedLoads=0,releaseCandidates,releaseScopes;",
  "const loadComparisonCandidates=()=>{candidateLoads+=1;return new Promise(resolve=>{releaseCandidates=()=>resolve(true)})};",
  "const loadProcessedEvidenceScopes=()=>{processedLoads+=1;return new Promise(resolve=>{releaseScopes=()=>resolve(true)})};",
  "const loadNetworkOverview=async()=>true,loadNetworkOutliers=async()=>true,loadNmapAssignments=async()=>true,openRun=async()=>true;",
  "const focusRequestedEvidence=()=>{},stopHiddenAnalysisWork=()=>{},prepareRunComparison=()=>false,setStatus=()=>{};",
  sourceFunction("currentAnalysisTask"),
  source.slice(source.indexOf("function restoreInventoryScope("),source.indexOf("async function activateAnalysisTask(")),
  sourceFunction("activateAnalysisTask", true),
  sourceFunction("requestAnalysisTaskActivation", true),
  "const first=requestAnalysisTaskActivation(),second=requestAnalysisTaskActivation();",
  "assert.equal(candidateLoads,1,'same-task activation must reuse the pending comparison request');",
  "assert.equal(processedLoads,1,'same-task activation must reuse the pending scope request');",
  "releaseCandidates();releaseScopes();await Promise.all([first,second]);",
  "assert.equal(analysisLoadedTasks.has('networkChangesPanel'),true);",
  "})()",
].join("\n"));

await eval([
  "(async () => {",
  "let sourceRevision=0,location={hash:'#xmlImport'},nmapAssignmentRequest=0,nmapAssignmentPoll=null,activeAssignmentScopes=[],rendered=0,cleared=0;",
  "const nodes={nmapAssignmentList:{innerHTML:''},xmlForm:{},recentAssignments:{}},$=id=>nodes[id],setStatus=()=>{},clearTimeout=()=>{cleared+=1};",
  "let pending=[];let fetch=url=>new Promise(resolve=>pending.push(()=>resolve({ok:true,json:async()=>url.includes('assignment-scopes')?[]:[]})));",
  "const renderNmapAssignments=()=>{rendered+=1;return true};",
  sourceFunction("currentAnalysisTask"),
  sourceFunction("assignmentJson", true),
  sourceFunction("targetedObservation"),
  sourceFunction("loadNmapAssignments", true),
  sourceFunction("stopHiddenAnalysisWork"),
  "const departed=loadNmapAssignments();assert.equal(pending.length,2);",
  "location.hash='#networkOverview';stopHiddenAnalysisWork();pending.forEach(resolve=>resolve());",
  "assert.equal(await departed,false,'a response belonging to a departed task must be ignored');",
  "assert.equal(rendered,0,'the departed response must not render hidden assignment work');",
  "location.hash='#xmlImport';fetch=async url=>({ok:true,json:async()=>url.includes('assignment-scopes')?[]:[]});",
  "assert.equal(await loadNmapAssignments(),true,'returning to Import & Investigate must issue a fresh successful read');",
  "assert.equal(rendered,1,'only the fresh re-entry response may render');",
  "assert.ok(cleared>=2,'departure and fresh entry must clear prior polling handles');",
  "})()",
].join("\n"));

await eval([
  "(() => {",
  "let location={hash:'#networkOverview'},nmapAssignmentRequest=7,nmapAssignmentPoll=null,timers=0;",
  "const nodes={manageAssignmentScopes:{classList:{toggle(){}}},nmapAssignmentList:{innerHTML:''}},$=id=>nodes[id];",
  "const authenticatedAnalyst=null,esc=value=>String(value??''),assignmentState=()=>['Processing','pending'],assignmentWhen=()=>'',assignmentForm=()=>'',assignmentHistory=()=>'',assignmentAdmissionActive=()=>false,bindNmapAssignmentActions=()=>{},clearTimeout=()=>{},setStatus=()=>{},loadNmapAssignments=()=>{},setTimeout=()=>{timers+=1;return 1};",
  sourceFunction("currentAnalysisTask"),
  sourceFunction("renderNmapAssignments"),
  "const rendered=renderNmapAssignments([{observation_id:'obs-1',original_filename:'one.xml',actor:'analyst',sha256:'abcdef0123456789',processing_state:'running'}],'',7);",
  "assert.equal(rendered,false,'a late assignment render must be rejected outside its owning task');",
  "assert.equal(timers,0,'a late assignment render must not resurrect hidden polling');",
  "})()",
].join("\n"));
console.log("Network changes path-assessment UI runtime regression passed");

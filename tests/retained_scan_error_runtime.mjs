import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const source=fs.readFileSync('app/analysis_ui.py','utf8').split('\n').find(x=>x.startsWith('async function openRun('));
const nodes=new Map();
const el=id=>{if(!nodes.has(id))nodes.set(id,{innerHTML:'stale source data',title:'old source',textContent:'',hidden:true,classList:{remove(){el(id).hidden=false;},add(){el(id).hidden=true;}},insertAdjacentHTML(_,html){this.innerHTML+=html;},scrollIntoView(){}});return nodes.get(id);};
let resolve;
const calls=[];
const context={URLSearchParams,location:{search:''},sourceRevision:0,$:el,esc:x=>x,encodeURIComponent,currentAnalysis:{old:true},currentContext:{old:true},currentLabel:'old',
  setStatus(id,text){el(id).textContent=text;},responseError:x=>x.detail.message,
  fetch(url,options){calls.push({url,options});return new Promise(r=>resolve=r);},
  scanRef:x=>({primary:x.display_name,secondary:'saved source',detail:'exact source'}),
  renderAnalysis(a,c){el('results').innerHTML=c.identifier;},savedResultSummary:()=>'',currentAnnotationSummary:()=>'',renderAnalysisWarnings:()=>{}};
vm.createContext(context);vm.runInContext(source,context);
const pending=context.openRun('unprepared');
assert.equal(el('analysisPanel').hidden,false,'Loading status must be visible');
assert.equal(el('results').innerHTML,'','Previous source results must be cleared');
assert.equal(context.currentAnalysis,null);
resolve({ok:false,json:async()=>({detail:{message:'Prepare the saved scan from Scan History'}})});
await pending;
assert.match(el('analysisStatus').textContent,/Prepare/);
assert.match(el('analysisTitle').innerHTML,/\/scans#scanHistory/);
assert.equal(el('analysisPanel').hidden,false);
assert.equal(el('results').innerHTML,'');
assert.equal(calls.length,1);assert.equal(calls[0].options,undefined,'No processing request may be sent');
const ready=context.openRun('prepared');
resolve({ok:true,json:async()=>({metadata:{},display_name:'Prepared retained scan',analysis:{}})});
await ready;
assert.equal(el('results').innerHTML,'prepared');
assert.match(el('analysisStatus').textContent,/opened without network contact/);
const failedReady=context.openRun('failed-prepared');
resolve({ok:true,json:async()=>({metadata:{status:'failed'},display_name:'Failed retained scan',analysis:{host_count:0}})});
await failedReady;
assert.equal(el('results').innerHTML,'failed-prepared');
assert.match(el('analysisStatus').textContent,/unsuccessful source/);
assert.match(el('analysisTitle').innerHTML,/Source scan outcome: failed/);
assert.match(el('analysisTitle').innerHTML,/not proof the network was empty/);
assert.doesNotMatch(el('analysisTitle').innerHTML,/Hunt this scan/);
for(const ok of [true,false]){
  const late=context.openRun('late');
  const oldResolve=resolve;
  const selected=context.openRun('selected');
  resolve({ok:true,json:async()=>({metadata:{status:'completed'},analysis:{hosts:[]}})});
  await selected;
  oldResolve({ok,json:async()=>({metadata:{status:'completed'},analysis:{hosts:[]},detail:{message:'Old error'}})});
  await late;
  assert.equal(el('results').innerHTML,'selected');
  assert.doesNotMatch(el('analysisStatus').textContent,/Old error/);
}
const uploadSource=fs.readFileSync('app/analysis_ui.py','utf8').split('\n').find(line=>line.includes("$('xmlForm').onsubmit="));
context.uploadRevision=0;
context.xmlProgress={busy:false,async send(url,form){
  this.busy=true;
  const response=await context.fetch(url,{method:'POST',body:form});
  return {ok:response.ok,data:await response.json()};
},finish(){this.busy=false}};
context.FormData=class { append(){} };
el('xmlFile').files=[{name:'example.xml'}];
vm.runInContext(uploadSource,context);
const submit=()=>el('xmlForm').onsubmit({preventDefault(){}});
const upload=submit();
context.sourceRevision++;
resolve({ok:true,json:async()=>({analysis:{hosts:[]},sha256:'example'})});
await upload;
assert.match(el('xmlStatus').textContent,/Import complete for example.xml/);
assert.equal(el('results').innerHTML,'selected');
const staleUpload=submit(),oldUpload=resolve;
await submit();
assert.equal(resolve,oldUpload,'a second click cannot create a second import');
context.xmlProgress.busy=false; // simulate a superseded request resolving late
const newestUpload=submit();
resolve({ok:false,json:async()=>({detail:'Current upload error'})});
await newestUpload;
oldUpload({ok:false,json:async()=>({detail:'Stale upload error'})});
await staleUpload;
assert.equal(el('xmlStatus').textContent,'Current upload error');
console.log('Retained scan loading, unavailable source and prepared result checks passed');

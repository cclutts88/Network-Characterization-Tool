import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../app/update_ui.py', import.meta.url), 'utf8');
const consoleSource = source.slice(source.indexOf('def console_page'));
const script = consoleSource.match(/<script>([\s\S]*?)<\/script>/)[1];
const elements = new Map();
function element(id) {
  if (!elements.has(id)) elements.set(id, {
    hidden: false, textContent: '', value: '', files: [{}], children: [],
    classList: {add() {}, remove() {}}, open: false, showModal() { this.open = true; },
    close(value = this.returnValue) { this.open = false; this.returnValue = value; return this.onclose(); },
    removeAttribute(name) {delete this[name];}, replaceChildren() { this.children = []; }, append(child) { this.children.push(child); },
  });
  return elements.get(id);
}
const state = {actor: 'fixture', application_url: '/nct', operation: {phase: 'idle'}};
let poll;
const context = vm.createContext({
  document: {getElementById: element, querySelectorAll: () => [], createElement: () => ({children: [], setAttribute(name,value){this[name]=value;}, append(child) {this.children.push(child);}})},
  location: {hash: '', pathname: '/', assign() {}}, history: {replaceState() {}},
  URLSearchParams, sessionStorage: {getItem() {}, setItem() {}}, CSS: {supports: () => false},
  fetch: async () => ({ok: true, json: async () => state}), setInterval(callback) {poll = callback;},
  XMLHttpRequest: class {
    upload = {}; status = 409; responseText = JSON.stringify({detail: 'Choose a GUI update, not a ZIP'});
    open() {} setRequestHeader() {}
    send() { this.upload.onprogress({lengthComputable: true, loaded: 10, total: 10}); this.onload(); }
  },
});
vm.runInContext(script, context);
await vm.runInContext('refresh()', context);
await element('uploadForm').onsubmit({preventDefault() {}});
// The event callback delegates to action; wait until its promise has settled.
await new Promise(resolve => setImmediate(resolve));
assert.match(element('uploadStatus').textContent, /failed: Choose a GUI update/);
assert.equal(element('actionError').hidden, false);
await vm.runInContext('refresh()', context);
await vm.runInContext('refresh()', context);
assert.match(element('actionError').textContent, /not a ZIP/);
assert.equal(element('actionError').hidden, false, 'polling must preserve the action error');
await vm.runInContext("action(async()=>{throw Error('Restore refused: backup changed')})", context);
await vm.runInContext('refresh()', context);
assert.match(element('actionError').textContent, /backup changed/);
await vm.runInContext('action(async()=>{})', context);
assert.equal(element('actionError').hidden, true, 'a deliberate next action clears the previous error');
state.operation = {phase: 'failed', detail: 'Candidate could not start'};
await vm.runInContext('refresh()', context);
assert.match(JSON.stringify(element('checks').children), /Update failed/);
assert.match(consoleSource, /Collection and processing remain paused until verification succeeds/);

for (const phase of ['complete', 'restored']) {
  state.operation = {phase, detail: 'Retained evidence verified.'};
  await vm.runInContext('refresh()', context);
  for (const id of ['status', 'currentStep', 'reviewActivity', 'detail']) {
    assert.equal(element(id).textContent, 'Saved result · Build not recorded. Retained evidence verified.');
  }
  assert.match(element('nextAction').textContent, /System Health & Storage/);
  state.operation = {phase, build_id:'Rejected candidate', build_commit:'a'.repeat(40),
    running_build_id:'R9-qualified', running_build_commit:'b'.repeat(40)};
  await vm.runInContext('refresh()', context);
  for (const id of ['status','currentStep','reviewActivity','detail']) {
    assert.match(element(id).textContent, /^Saved result · R9-qualified \(bbbbbbbbbbbb\)\./);
    assert.doesNotMatch(element(id).textContent, /Rejected candidate|aaaaaaa/);
  }
  for(const [running_build_id,running_build_commit,label] of [
    ['  ', 'c'.repeat(40), 'cccccccccccc'], ['R9','uncommitted','R9'],
    [null, null, 'Build not recorded'], [17, 'unknown', 'Build not recorded']
  ]){
    Object.assign(state.operation,{running_build_id,running_build_commit});
    await vm.runInContext('refresh()',context);
    assert.ok(element('currentStep').textContent.startsWith('Saved result · '+label+'.'));
  }
}

state.operation = {phase: 'validated', detail: 'This package passed validation.'};
await vm.runInContext('refresh()', context);
assert.equal(element('status').textContent, 'This package passed validation.');
assert.match(element('nextAction').textContent, /choose Apply/);

const postCalls = [];
let applyResponse;
context.fetch = async (url, options) => {
  if (options.method === 'GET') return {ok: true, json: async () => state};
  postCalls.push([url, JSON.parse(options.body)]);
  return applyResponse();
};
const dialog = element('applyDialog');
await vm.runInContext('refresh()', context);
assert.equal(element('stagingControls').hidden,true);
state.staging={used:4,limit:4,available_bytes:0,archivable:0,can_archive:false,recovered_candidates:2,recovered_plan:'review-a'};
await vm.runInContext('refresh()',context);
assert.equal(element('archiveRecovered').hidden,false);
assert.match(element('stagingStatus').textContent,/check for duplicates: 2/);
assert.equal(element('archiveCompleted').disabled,true);
element('archiveStatus').focus=()=>{};
applyResponse=async()=>({ok:false,status:409,json:async()=>({detail:'Checksum mismatch. No files moved.'})});
await element('archiveRecovered').onclick();
assert.match(element('archiveStatus').textContent,/Checksum mismatch/);
assert.equal(element('archiveRecovered').disabled,false);
assert.equal(postCalls.splice(0).length,1);
applyResponse=async()=>({ok:true,json:async()=>({archived_uploads:2})});
state.staging={used:2,limit:4,available_bytes:1024,archivable:0,can_archive:false};
await element('archiveRecovered').onclick();
assert.deepEqual(postCalls.splice(0),[['/api/archive-recovered-uploads',{plan_digest:'review-a'}]]);
assert.match(element('archiveStatus').textContent,/Freed 2 slots/);
assert.equal(element('archiveRecovered').hidden,true);
delete state.staging;
const apply = element('apply');
state.operation = {phase: 'validated', build_id: 'Candidate A', plan_digest: 'plan-a'};
await vm.runInContext('refresh()', context);
apply.onclick();
assert.match(element('applyRelease').textContent, /Candidate A/);
dialog.close();
apply.onclick();
dialog.close('cancel');
assert.deepEqual(postCalls, []);

apply.onclick();
state.operation = {phase: 'validated', build_id: 'Candidate B', plan_digest: 'plan-b'};
await vm.runInContext('refresh()', context);
dialog.close('apply');
assert.deepEqual(postCalls, []);
assert.match(element('applyFeedback').textContent, /no longer ready/);

applyResponse = async () => ({ok: false, status: 409, json: async () => ({detail: 'Plan needs another review'})});
apply.onclick();
await dialog.close('apply');
assert.match(element('applyFeedback').textContent, /declined.*Plan needs another review/);
assert.equal(apply.disabled, false);

let finishSubmit;
applyResponse = () => new Promise(resolve => {finishSubmit = resolve;});
apply.onclick();
const pendingApply = dialog.close('apply');
assert.match(element('applyFeedback').textContent, /Sending/);
assert.equal(apply.disabled, true);
apply.onclick();
assert.equal(dialog.open, false);
finishSubmit({ok: true, json: async () => ({accepted: true, attempt: 'new-attempt'})});
await pendingApply;
assert.deepEqual(postCalls, Array.from({length: 2}, () => ['/api/apply', {plan_digest: 'plan-b'}]));
assert.match(element('applyFeedback').textContent, /accepted/);
assert.equal(element('phaseBadge').textContent, 'Waiting for confirmation');
assert.equal(apply.disabled, true, 'an acknowledgement can precede the first saved step');
state.operation.apply_rejection = {attempt: 'old-attempt', detail: 'Earlier failure'};
await vm.runInContext('refresh()', context);
assert.equal(apply.disabled, true, 'an earlier rejection cannot release the new request');
state.operation.apply_rejection = {attempt: 'new-attempt', detail: 'Staged image changed after validation'};
await vm.runInContext('refresh()', context);
assert.match(element('applyFeedback').textContent, /stopped before installation.*Staged image changed/);
assert.equal(element('phaseBadge').textContent, 'Review required');
assert.equal(apply.disabled, false);
assert.equal(postCalls.length, 2);
applyResponse = async () => ({ok: true, json: async () => ({accepted:true,attempt:'second-attempt'})});
apply.onclick();
await dialog.close('apply');
assert.equal(element('phaseBadge').textContent, 'Waiting for confirmation', 'old refusal must not override retry');
assert.deepEqual(postCalls.pop(), ['/api/apply', {plan_digest:'plan-b'}]);

state.operation = {phase: 'validated', build_id: 'Candidate C', plan_digest: 'plan-c'};
await vm.runInContext('refresh()', context);
assert.equal(element('applyFeedback').textContent, '');
applyResponse = async () => {throw Error('Connection dropped');};
apply.onclick();
await dialog.close('apply');
assert.match(element('applyFeedback').textContent, /Could not confirm receipt/);
state.operation.apply_rejection = {attempt: 'unknown-attempt', detail: 'NCT stopped after validation'};
await vm.runInContext('refresh()', context);
assert.match(element('applyFeedback').textContent, /recorded a refusal.*NCT stopped after validation/);
assert.equal(apply.disabled, true, 'a refusal after a lost acknowledgement does not prove request identity');
assert.equal(postCalls.length, 3, 'status refresh never resends Apply');

for (const phase of ['validated', 'repair_review', 'awaiting_sign_in']) {
  state.operation = {phase,id:'saved'};
  context.fetch = async () => ({ok: true, json: async () => state});
  await vm.runInContext('refresh()', context);
  const previous = JSON.stringify(element('checks').children);
  const calls = [];
  context.fetch = async (url, options) => {calls.push([url, options.method]); throw Error('Offline fixture');};
  await vm.runInContext('refresh()', context);
  assert.equal(element('access').hidden, true, 'connection loss must not ask for a code');
  assert.equal(element('workspace').hidden, false, 'keep the last reviewed state');
  assert.equal(element('workspaceControls').disabled, true);
  assert.equal(element('retryStatus').hidden, false);
  assert.equal(JSON.stringify(element('checks').children), previous);
  poll(); await new Promise(resolve => setImmediate(resolve));
  assert.ok(calls.every(([url, method]) => url === '/api/status' && method === 'GET'), 'reconnect cannot replay a mutation');
  context.fetch = async () => ({ok: true, json: async () => state});
  await vm.runInContext('refresh()', context);
  assert.equal(element('workspaceControls').disabled, false);
  assert.equal(element('connectionStatus').hidden, true);
}
for (const bad of [null, [], {}, {operation: []}]) {
  context.fetch = async () => ({ok: true, json: async () => bad});
  await vm.runInContext('refresh()', context);
  assert.equal(element('access').hidden, true);
  assert.equal(element('workspaceControls').disabled, true);
}
context.fetch = async () => ({ok: true, json: async () => state});
await vm.runInContext('refresh()', context);
const reviewed = JSON.stringify(element('checks').children);
for (const badSummary of [true, 'bad', [], {categories:[{actions:[]}],blockers:[],affected_count:0,preserved_scan_queue:0,safe_to_apply:false}]) {
  context.fetch = async () => ({ok: true, json: async () => ({...state, operation:{phase:'repair_review',repair_summary:badSummary}})});
  await vm.runInContext('refresh()', context);
  assert.equal(JSON.stringify(element('checks').children), reviewed, 'malformed summary must not replace the last reviewed display');
  assert.equal(element('workspaceControls').disabled, true);
}
context.fetch = async () => ({ok: true, json: async () => state});
await vm.runInContext('refresh()', context);
const failureText='Update blocked by unfinished work. Review saved status files.';
for (const phase of ['awaiting_restore_sign_in','restored']) {
  const operation={phase,id:'resumed',completion_kind:'original_reconciliation',
    apply_failure:{phase:'fence_intent',detail:failureText,recorded_at:1234}};
  context.fetch=async()=>({ok:true,json:async()=>({...state,operation})});
  await vm.runInContext('refresh()', context);
  assert.equal(element('updateFailure').hidden,false);
  assert.ok(element('updateFailure').textContent.includes(failureText));
  context.fetch=async()=>{throw Error('connection lost')};
  await vm.runInContext('refresh()',context);
  assert.ok(element('updateFailure').textContent.includes(failureText));
}
context.fetch=async()=>({ok:true,json:async()=>state});
await vm.runInContext('refresh()',context);
assert.equal(element('updateFailure').hidden,true);
assert.equal(element('updateFailure').textContent,'');
const failureReviewed = JSON.stringify(element('checks').children);
for (const badFailure of [null, true, [], {}, {phase:'fence_intent',detail:'saved',recorded_at:'now'}]) {
  context.fetch = async () => ({ok: true, json: async () => ({...state, operation:{phase:'restored',apply_failure:badFailure}})});
  await vm.runInContext('refresh()', context);
  assert.equal(JSON.stringify(element('checks').children), failureReviewed, 'malformed saved failure must not replace the last reviewed display');
  assert.equal(element('workspaceControls').disabled, true);
}
context.fetch = async () => ({ok: false, status: 409, json: async () => ({detail: 'Ordinary refusal'})});
await vm.runInContext('refresh()', context);
assert.equal(element('access').hidden, true);
context.fetch = async () => ({ok: false, status: 403, json: async () => ({detail: 'Access expired', access_required: true})});
await vm.runInContext('refresh()', context);
assert.equal(element('access').hidden, false);
assert.equal(element('workspace').hidden, true);
assert.equal(element('workspaceControls').disabled, true);
assert.equal(element('retryStatus').hidden, true);
await vm.runInContext("current={}; $('workspace').hidden=true; $('access').hidden=true", context);
context.fetch = async () => {throw Error('Initially offline');};
await vm.runInContext('refresh()', context);
assert.equal(element('access').hidden, true);
assert.equal(element('workspace').hidden, true);
assert.equal(element('retryStatus').hidden, false);
context.fetch = async () => ({ok: true, json: async () => state});
poll(); await new Promise(resolve => setImmediate(resolve));
assert.equal(element('workspace').hidden, false, 'initial failure automatically retries status');
const handoffCalls=[];
context.fetch = async (url, options) => {handoffCalls.push([url,options.method]); throw Error('Handoff connection lost');};
await vm.runInContext("action(()=>exchange('fixture-only-code'))", context);
assert.equal(element('access').hidden, true);
assert.equal(element('retryStatus').hidden, false);
poll(); await new Promise(resolve=>setImmediate(resolve));
assert.equal(handoffCalls.filter(([url])=>url==='/api/exchange').length,1, 'status retry must not replay a one-use handoff');
for(const id of [undefined,'','   ',23]){
  context.fetch=async url=>{
    assert.equal(url,'/api/status');
    return {ok:true,json:async()=>({...state,operation:{id,phase:'awaiting_sign_in'},sign_in_ready:true})};
  };
  await vm.runInContext('refresh()',context);
  assert.equal(element('verifyButton').disabled,true);
  await element('verifyForm').onsubmit({preventDefault(){}});
}
// A saved sign-in step can become visible before the worker releases its lock.
for(const phase of ['awaiting_sign_in','awaiting_restore_sign_in','awaiting_repair_sign_in']){
  state.operation={id:'reviewed-operation',phase};
  state.sign_in_ready=false;
  const calls=[];
  context.fetch=async(url)=>{calls.push(url);return {ok:true,json:async()=>state};};
  await vm.runInContext('refresh()',context);
  element('password').value='synthetic-only';
  assert.equal(element('verifySection').hidden,true);
  assert.match(element('nextAction').textContent,/Sign-in will appear when it’s ready/);
  await element('verifyForm').onsubmit({preventDefault(){}});
  assert.deepEqual(calls,['/api/status']);
  assert.equal(element('password').value,'synthetic-only');
  state.sign_in_ready=true;
  await vm.runInContext('refresh()',context);
  assert.equal(element('verifySection').hidden,false);
  assert.equal(element('verifyButton').disabled,false);
}

// Older helpers retain their phase-based form with an explicit status notice.
state.operation={id:'reviewed-operation',phase:'awaiting_restore_sign_in'};
delete state.sign_in_ready;
context.fetch=async()=>({ok:true,json:async()=>state});
await vm.runInContext('refresh()',context);
assert.equal(element('verifySection').hidden,false);
assert.match(element('nextAction').textContent,/reports the saved step only/);

// A request-time lock refusal retains the entry and never sends it automatically.
state.sign_in_ready=true;
await vm.runInContext('refresh()',context);
const busyCalls=[];
context.fetch=async(url,options)=>{
  busyCalls.push(url);
  if(url==='/api/status')return {ok:true,json:async()=>({...state,sign_in_ready:false})};
  assert.equal(JSON.parse(options.body).operation_id,'reviewed-operation');
  assert.equal(JSON.parse(options.body).phase,'awaiting_restore_sign_in');
  return {ok:false,status:409,json:async()=>({detail:'Another recovery operation is already running'})};
};
element('password').value='synthetic-only';
await element('verifyForm').onsubmit({preventDefault(){}});
assert.deepEqual(busyCalls,['/api/verify-sign-in','/api/status']);
assert.equal(element('password').value,'synthetic-only');
assert.equal(element('verifyButton').disabled,true);
assert.match(element('verifyFeedback').textContent,/still finishing/);
state.operation={id:'different-operation',phase:'awaiting_sign_in'};
context.fetch=async()=>({ok:true,json:async()=>state});
await vm.runInContext('refresh()',context);
assert.equal(element('password').value,'');

// A delayed account check must explain the cleared field and reject duplicates.
let finishVerification;
const verifyCalls=[];
let destination;
context.location.assign=url=>{destination=url;};
context.fetch=async(url)=>{
  verifyCalls.push(url);
  if(url==='/api/verify-sign-in') return new Promise(resolve=>{finishVerification=resolve;});
  if(url==='/api/status') return {ok:true,json:async()=>({...state,operation:{...state.operation,phase:'release_intent',activity:{active:true,label:'Finishing restart'}}})};
  return {ok:true,json:async()=>({})};
};
element('password').value='synthetic-only';
const pending=element('verifyForm').onsubmit({preventDefault(){}});
await new Promise(resolve=>setImmediate(resolve));
assert.equal(element('password').value,'');
assert.match(element('verifyFeedback').textContent,/Checking sign-in and finishing/);
assert.match(element('verifyFeedback').textContent,/cleared after submission/);
assert.equal(element('verifyProgress').hidden,false);
assert.equal(element('verifyButton').disabled,true);
assert.equal(destination,undefined);
await element('verifyForm').onsubmit({preventDefault(){}});
poll();await new Promise(resolve=>setImmediate(resolve));
assert.deepEqual(verifyCalls,['/api/verify-sign-in','/api/status']);
assert.equal(element('verifySection').hidden,false);
assert.match(element('currentStep').textContent,/Finishing restart/);
finishVerification({ok:true,json:async()=>({url:'/nct',operation:{id:'different-operation',phase:'complete',controller_sign_in_verified:true}})});
await pending;
assert.equal(destination,'/nct');
assert.match(element('verifyFeedback').textContent,/Sign-in and final restart verified/);
assert.equal(element('verifyProgress').hidden,true);
assert.deepEqual(verifyCalls,['/api/verify-sign-in','/api/status','/api/close']);

for(const problem of ['refused','close']){
  state.operation.id=problem;
  destination=undefined;const calls=[];
  context.fetch=async(url)=>{
    calls.push(url);
    if(url==='/api/status') return {ok:true,json:async()=>state};
    if(problem==='refused') return {ok:false,status:403,json:async()=>({detail:'Account check refused'})};
    if(url==='/api/verify-sign-in') return {ok:true,json:async()=>({url:'/nct',operation:{id:problem,phase:'complete',controller_sign_in_verified:true}})};
    throw Error('Close failed');
  };
  await vm.runInContext('refresh()',context);
  calls.length=0;
  element('password').value='synthetic-only';
  await element('verifyForm').onsubmit({preventDefault(){}});
  assert.equal(destination,undefined);
  assert.equal(element('password').value,'');
  assert.equal(element('verifyProgress').hidden,true);
  assert.equal(element('verifyButton').disabled,problem==='close');
  assert.match(element('verifyFeedback').textContent,problem==='close'?/Sign-in and final restart passed/:/could not be confirmed/);
  const feedback=element('verifyFeedback').textContent;
  await vm.runInContext('refresh()',context);
  assert.equal(element('verifyButton').disabled,problem==='close');
  assert.equal(element('verifyFeedback').textContent,feedback,'polling must not erase nearby sign-in feedback');
  assert.equal(element('actionError').hidden,false);
  const original=state.operation;
  const complete={...original,phase:'complete',controller_sign_in_verified:true};
  for(const change of [{phase:'release_intent'},{id:'other'},{phase:'restored'},{controller_sign_in_verified:false},{}]){
    state.operation={...complete,...change};
    await vm.runInContext('refresh()',context);
    assert.equal(element('actionError').hidden,false);
    assert.equal(element('actionError').textContent,feedback);
  }
  state.operation=original;
  await vm.runInContext('refresh()',context);
  assert.equal(calls.filter(x=>x==='/api/verify-sign-in').length,1);
  assert.equal(calls.filter(x=>x==='/api/close').length,problem==='close'?1:0);
  if(problem==='close'){
    state.operation={id:problem,phase:'awaiting_restore_sign_in'};
    await vm.runInContext('refresh()',context);
    assert.equal(element('verifyButton').disabled,false,'same ID can require a new restore verification');
  }
}
// The polling receipt can also arrive before the sign-in connection drops.
for(const phase of ['awaiting_sign_in','awaiting_restore_sign_in','awaiting_repair_sign_in']){
  let disconnect;
  const calls=[];
  state.operation={id:'poll-first',phase};
  context.fetch=async url=>{
    calls.push(url);
    if(url==='/api/status')return {ok:true,json:async()=>state};
    return new Promise((_,reject)=>{disconnect=reject});
  };
  await vm.runInContext('refresh()',context);
  element('password').value='synthetic-only';
  const waiting=element('verifyForm').onsubmit({preventDefault(){}});
  state.operation={id:'poll-first',phase:phase==='awaiting_restore_sign_in'?'restored':'complete',
    controller_sign_in_verified:true,detail:'Finished successfully.'};
  await vm.runInContext('refresh()',context);
  disconnect(Error('Connection lost'));await waiting;
  assert.equal(element('password').value,'');
  assert.equal(element('actionError').hidden,true);
  assert.match(element('status').textContent,/Finished successfully/);
  assert.deepEqual(calls,['/api/status','/api/verify-sign-in','/api/status']);
}
state.operation={id:'different-operation',phase:'awaiting_sign_in'};
context.fetch=async()=>({ok:true,json:async()=>state});
await vm.runInContext('refresh()',context);
// Ambiguous outcomes require a new status read. Neither a stale ready
// poll nor an unrelated action can make the password available again.
const valid={id:'different-operation',phase:'complete',controller_sign_in_verified:true};
for(const response of [null,{}, {url:'/elsewhere',operation:valid},
  ...[{id:'other'},{id:undefined},{phase:'restored'},{phase:'release_intent'},
    {controller_sign_in_verified:false}].map(change=>({url:'/nct',operation:{...valid,...change}})),
  '503','disconnect']){
  const calls=[];destination=undefined;
  let fail,oldReady;
  context.fetch=async url=>{
    calls.push(url);
    if(url==='/api/status')return new Promise(resolve=>{oldReady=resolve});
    return new Promise(resolve=>{fail=resolve});
  };
  const attempt=element('verifyForm').onsubmit({preventDefault(){}});
  const stale=vm.runInContext('refresh()',context);
  fail(response==='disconnect'?Promise.reject(Error('Connection lost')):
    {ok:response!=='503',status:503,json:async()=>response});
  await attempt;
  oldReady({ok:true,json:async()=>state});await stale;
  await vm.runInContext('action(async()=>{})',context);
  assert.equal(element('verifyButton').disabled,true);
  await element('verifyForm').onsubmit({preventDefault(){}});
  assert.equal(destination,undefined);
  assert.deepEqual(calls,['/api/verify-sign-in','/api/status']);
  assert.match(element('signInResult').textContent,/Checking the saved/);
  const original=state.operation;
  for(const change of [{id:undefined},{id:' '},{phase:'release_intent'},{}]){
    context.fetch=async url=>{
      assert.equal(url,'/api/status');
      return {ok:true,json:async()=>({...state,operation:{...valid,...change}})};
    };
    await vm.runInContext('refresh()',context);
    assert.equal(element('verifyButton').disabled,true);
    assert.match(element('signInResult').textContent,Object.keys(change).length?/Checking the saved/:/verified sign-in/);
  }
  context.fetch=async()=>({ok:true,json:async()=>({...state,operation:original})});
  await vm.runInContext('refresh()',context);
  assert.equal(destination,undefined);
}
for(const outcome of ['retry','other','restore','interrupted','restored','unverified']){
  context.fetch=async()=>{throw Error('Lost reply')};
  await element('verifyForm').onsubmit({preventDefault(){}});
  for(const ready of [false,undefined,true]){
    const operation={...state.operation};
    if(ready&&outcome==='other')Object.assign(operation,valid,{id:'other'});
    if(ready&&outcome==='restored')Object.assign(operation,valid,{phase:'restored'});
    if(ready&&outcome==='unverified')Object.assign(operation,valid,{controller_sign_in_verified:false});
    if(ready&&outcome==='restore')operation.phase='awaiting_restore_sign_in';
    if(ready&&outcome==='interrupted')operation.phase='interrupted';
    context.fetch=async()=>({ok:true,json:async()=>({...state,operation,sign_in_ready:ready})});
    await vm.runInContext('refresh()',context);
    assert.equal(element('verifyButton').disabled,!(ready&&['retry','restore'].includes(outcome)));
  }
  assert.equal(element('return').disabled,false);
  const expectedNotice={retry:/still needs sign-in/,other:/different operation/,restore:/different operation/,
    interrupted:/diagnostics/,restored:/does not confirm/,unverified:/does not confirm/};
  assert.match(element('signInResult').textContent,expectedNotice[outcome]);
  context.fetch=async()=>({ok:true,json:async()=>state});
  await vm.runInContext('refresh()',context);
}
assert.ok(!element('verifyFeedback').textContent.includes('synthetic-only'));

// Progress reports measured work only, and legacy recovery never implies a backup swap.
for(const [activity,expected] of [[{active:true,label:'Saving backup',completed:5,total:10,unit:'bytes'},/5 of 10 bytes/],[{active:true,label:'Checking data'},/no measurable total/],[{active:true,completed:20,total:10,unit:'bytes'},/no measurable total/]]){
  state.operation={phase:'fence_intent',activity};
  context.fetch=async()=>({ok:true,json:async()=>state});await vm.runInContext('refresh()',context);
  assert.match(element('activityMeasurement').textContent,expected);
  assert.match(element('nctObservation').textContent,/unavailable/);
}
for(const phase of ['backup_verified','replace_intent']){
  state.operation={phase,backup_verified:true,activity:{active:false,completed:10,total:10,unit:'bytes'}};
  await vm.runInContext('refresh()',context);
  assert.match(element('activityMeasurement').textContent,/Backup verified\. Waiting for the next installation update\./);
  assert.equal(element('activityProgress').hidden,true,'a saved transition has no measured active step');
  assert.match(element('nextAction').textContent,/Keep this workspace open/);
  assert.equal(element('apply').disabled,true,'the next update step must not start a second Apply');
}
state.operation={phase:'interrupted',backup_verified:true};await vm.runInContext('refresh()',context);assert.match(element('nextAction').textContent,/administrator/);
assert.doesNotMatch(element('activityMeasurement').textContent,/Waiting for the next installation update/);
Object.assign(state.operation,{id:'one',recovery_guidance:'guard_review',recovery_revision:'first',recovery_action:'restore',backup_at:900});
await vm.runInContext('refresh()',context);
assert.match(element('nextAction').textContent,/Stop here.*host administrator/);
assert.doesNotMatch(element('nextAction').textContent,/Restore the verified|Resume the original/);
assert.equal(element('rollback').textContent,'Review backup restore');
{
  const originalFetch=context.fetch,calls=[],panel={open:false},heading=element('diagnosticHeading');
  heading.closest=selector=>{assert.equal(selector,'details');return panel};
  let focused=false;
  heading.scrollIntoView=()=>assert.ok(panel.open);
  heading.focus=()=>{focused=panel.open};
  element('goToStep').onclick();
  assert.ok(focused);
  context.fetch=async (url,options)=>{if(options.method==='POST')calls.push([url,JSON.parse(options.body)]);return originalFetch(url)};
  const dialog=element('recoveryDialog'),review=element('reviewConfirmed');
  const acknowledge=()=>{review.checked=true;review.onchange()};
  for(const action of [undefined,'invalid']){
    state.operation.recovery_action=action;
    await vm.runInContext('refresh()',context);
    assert.equal(element('rollback').disabled,true);
    assert.equal(element('rollback').textContent,'Recovery unavailable');
    element('rollback').onclick();
    assert.equal(dialog.open,false);
  }
  state.operation.recovery_action='restore';
  await vm.runInContext('refresh()',context);
  element('rollback').onclick();
  assert.match(consoleSource,/id="recoveryDialog"[^]*?<button value="cancel" autofocus>Cancel/);
  assert.equal(dialog.returnValue,'cancel');
  assert.match(element('reviewReason').textContent,/administrator verified/);
  assert.match(element('recoveryImpact').textContent,/backup time.*later evidence separately/);
  assert.match(element('recoveryPlan').textContent,/Operation one.*Backup/);
  assert.equal(element('confirmRecovery').disabled,true);
  await dialog.close();
  element('rollback').onclick();
  await dialog.close('recover');
  element('rollback').onclick();
  acknowledge();
  await dialog.close('cancel');
  element('rollback').onclick();
  acknowledge();
  state.operation.recovery_revision='second';
  await vm.runInContext('refresh()',context);
  await dialog.close('recover');
  assert.match(element('actionError').textContent,/Recovery changed/);
  assert.deepEqual(calls,[]);
  state.operation.recovery_guidance='unknown';
  state.operation.recovery_action='resume';
  await vm.runInContext('refresh()',context);
  element('rollback').onclick();
  assert.match(element('reviewReason').textContent,/unknown.*exported diagnostics/);
  assert.equal(review.checked,false);
  await dialog.close('cancel');
  state.operation.recovery_guidance='original_reconciliation';
  await vm.runInContext('refresh()',context);
  assert.equal(element('rollback').textContent,'Review original restart');
  element('rollback').onclick();
  assert.ok(element('reviewRequired').hidden);
  assert.match(element('recoveryImpact').textContent,/without replacing data/);
  await dialog.close('recover');
  await dialog.onclose();
  assert.deepEqual(calls,[['/api/rollback',{confirm:'RECOVER REVIEWED',recovery_action:'resume',recovery_revision:'second'}]]);
  context.fetch=originalFetch;
}
state.runtime={available:true,running:false};await vm.runInContext('refresh()',context);assert.match(element('nctObservation').textContent,/stopped/);

const NativeDate=Date;let clock=0;context.Date=class extends NativeDate{static now(){return clock;}};
state.observed_at=100;state.operation={phase:'fence_intent',activity:{active:true,started_at:90,updated_at:95,label:'Slow backup'}};
await vm.runInContext('refresh()',context);clock=60000;await vm.runInContext('updateActivityTimes()',context);
assert.match(element('activityAge').textContent,/Time in this step: 70 seconds/);assert.match(element('activityAge').textContent,/65 seconds ago/);assert.match(element('activityAge').textContent,/not reported a new checkpoint/);
state.operation.activity.active=false;state.operation.phase='complete';await vm.runInContext('refresh()',context);clock+=60000;await vm.runInContext('updateActivityTimes()',context);assert.ok(!element('activityAge').textContent.includes('not reported a new checkpoint'));

for (const [fields,label] of [
  [{kind:'enable_console'},'Console setup complete'],
  [{verification_mode:'fresh_normal_sign_in'},'Console setup complete'],
  [{completion_kind:'work_repair'},'Unfinished-work repair complete'],
  [{},'Operation complete'],
]) {
  state.operation={phase:'complete',backup_verified:true,evidence_verified:true,controller_sign_in_verified:true,...fields};
  await vm.runInContext('refresh()',context);
  assert.equal(element('phaseBadge').textContent,label);
  assert.equal(element('trackList').children.length,0);
  assert.match(JSON.stringify(element('checks').children),new RegExp(label));
}
let xhr;
context.XMLHttpRequest=class {
  upload={}; status=400; responseText=JSON.stringify({detail:'Package not accepted'});
  open() {} setRequestHeader() {} send(){xhr=this;}
};
element('package').files=[{name:'example.tar.gz'}];
state.operation={phase:'complete',completion_kind:'update',detail:'Previous update verified.',running_build_id:'Prior-build'};
await vm.runInContext('refresh()',context);
assert.match(JSON.stringify(element('checks').children),/Update complete/);
assert.match(consoleSource, /id="savedReview">[\s\S]*?id="reviewActivity"[\s\S]*?id="checks"[\s\S]*?id="detail"[\s\S]*?id="applyFeedback"[\s\S]*?<\/div><\/section>/);
assert.equal(element('savedReview').hidden,false);
// A new file takes ownership before the first bytes move. A poll may still
// carry the receipt from the previous installation.
const assertNewUpload = (stage, label) => {
  assert.equal(element('phaseBadge').textContent,label);
  assert.match(element('currentStep').textContent,stage);
  assert.match(element('pendingReview').textContent,stage);
  assert.equal(element('savedReview').hidden,true);
  assert.equal(element('pendingReview').hidden,false);
  assert.equal(element('apply').disabled,true);
  for(const id of ['status','currentStep','phaseBadge','pendingReview','nextAction'])
    assert.doesNotMatch(element(id).textContent,/Previous update|Saved result|Prior-build|Update complete/);
};
element('package').onchange();
await vm.runInContext('refresh()',context);
assertNewUpload(/example\.tar\.gz/,'Your turn');
element('package').files=[];
element('package').onchange();
assert.equal(element('phaseBadge').textContent,'Update complete');
assert.equal(element('savedReview').hidden,false);
element('package').files=[{name:'example.tar.gz'}];
element('package').onchange();
const priorFetch=context.fetch;
let finishPrior;
context.fetch=()=>new Promise(resolve=>{finishPrior=resolve});
const delayed=vm.runInContext('refresh()',context);
const uploadRequest=element('uploadForm').onsubmit({preventDefault(){}});
assert.equal(element('savedReview').hidden,true);
assert.equal(element('pendingReview').hidden,false);
assert.match(element('pendingReview').textContent,/Uploading example\.tar\.gz/);
assert.equal(element('package').disabled,true);
assert.equal(element('workspaceControls').disabled,true);
assert.match(element('currentStep').textContent,/example.tar.gz/);
xhr.upload.onprogress({lengthComputable:true,loaded:32,total:100});
finishPrior({ok:true,json:async()=>state});
await delayed;
context.fetch=priorFetch;
poll();
assertNewUpload(/Uploading example\.tar\.gz/,'Working');
assert.equal(element('percentLabel').textContent,'32%');
xhr.upload.onprogress({lengthComputable:true,loaded:999,total:1000});
assert.equal(element('percentLabel').textContent,'99%');
xhr.upload.onload();
assert.equal(element('trackMeter').hidden,true);
assert.match(element('currentStep').textContent,/Validating/);
await vm.runInContext('refresh()',context);
assert.equal(element('savedReview').hidden,true);
assert.match(element('pendingReview').textContent,/Validating example\.tar\.gz/);
assertNewUpload(/Validating example\.tar\.gz/,'Working');
xhr.onload();
await uploadRequest;
assert.equal(element('pendingReview').hidden,true);
assert.equal(element('savedReview').hidden,false);
assert.match(element('reviewActivity').textContent,/Saved result · Prior-build/);
assert.match(element('actionError').textContent,/Package not accepted/);
assert.doesNotMatch(element('currentStep').textContent,/Prior-build/);
assert.equal(element('phaseBadge').textContent,'Action needs attention');
assert.equal(element('package').disabled,false);
state.operation={phase:'validated',build_id:'Previous candidate',plan_digest:'known'};
await vm.runInContext('refresh()',context);
const replacement=element('uploadForm').onsubmit({preventDefault(){}});
xhr.onload();
await replacement;
assert.equal(element('package').value,'');
assert.match(element('nextAction').textContent,/Apply currently targets Previous candidate/);
assert.match(element('applyFeedback').textContent,/Previous candidate/);

// A stale poll can finish after validation. Only a fresh status may reveal the review.
for(const previous of [state.operation,{phase:'complete',completion_kind:'update',detail:'Previous update verified.'}]){
  state.operation=previous;
  await vm.runInContext('refresh()',context);
  let finishOldPoll;
  context.fetch=()=>new Promise(resolve=>{finishOldPoll=resolve});
  const oldPoll=vm.runInContext('refresh()',context);
  const accepted=element('uploadForm').onsubmit({preventDefault(){}});
  xhr.upload.onload();
  xhr.status=200;
  xhr.responseText='{}';
  xhr.onload();
  await accepted;
  assert.equal(element('savedReview').hidden,true);
  assert.match(element('pendingReview').textContent,/Waiting for Recovery/);
  assert.equal(element('phaseBadge').textContent,'Waiting for status');
  assert.equal(element('goToStep').hidden,true);
  assert.equal(element('trackList').hidden,true);
  assert.equal(element('trackMeter').hidden,true);
  assert.match(element('currentStep').textContent,/Waiting for Recovery/);
  context.fetch=async()=>{throw Error('Network unavailable')};
  finishOldPoll({ok:true,json:async()=>state});
  await oldPoll;
  assert.equal(element('savedReview').hidden,true);
  assert.equal(element('workspaceControls').disabled,true);
  state.operation={phase:'validated',build_id:'New candidate',plan_digest:'new'};
  context.fetch=async()=>({ok:true,json:async()=>state});
  await vm.runInContext('refresh()',context);
  assert.equal(element('pendingReview').hidden,true);
  assert.equal(element('savedReview').hidden,false);
  assert.match(JSON.stringify(element('checks').children),/New candidate/);
  assert.doesNotMatch(JSON.stringify(element('checks').children),/Update complete|Previous candidate/);
  assert.equal(element('apply').disabled,false);
}

for(const phase of ['idle','complete','restored','validated']){
  state.operation={id:'old',phase,completion_kind:'update',detail:'Previous update verified.',
    ...(phase==='validated'?{build_id:'Previous candidate',plan_digest:'old-plan'}:{})};
  await vm.runInContext('refresh()',context);
  element('package').onchange();
  assertNewUpload(/example\.tar\.gz/,'Your turn');
  const prior=xhr;
  const pending=element('uploadForm').onsubmit({preventDefault(){}});
  prior.upload.onload();
  assertNewUpload(/Uploading example\.tar\.gz/,'Working');
  xhr.upload.onload();
  xhr.status=200;
  xhr.responseText=JSON.stringify({id:'new',phase:'validated',plan_digest:'new'});
  xhr.onload();
  await pending;
  await vm.runInContext('refresh()',context);
  assertNewUpload(/Waiting for Recovery/,'Waiting for status');
  assert.doesNotMatch(element('uploadStatus').textContent,/choose Apply/);
  assert.equal(element('workspaceControls').disabled,true);
  state.operation={id:'new',phase:'validated',build_id:'New candidate',plan_digest:'new'};
  await vm.runInContext('refresh()',context);
  assert.equal(element('savedReview').hidden,false);
  assert.equal(element('apply').disabled,false);
  assert.equal(element('workspaceControls').disabled,false);
  assert.match(element('uploadStatus').textContent,/Package checked/);
}
console.log('Recovery feedback, delayed receipts, transfer ownership and account verification checks passed.');

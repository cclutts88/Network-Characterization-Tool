import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const downloadScript=fs.readFileSync(new URL('../app/scan_download_ui.py',import.meta.url),'utf8').split("'''")[1];
const source=fs.readFileSync('app/evidence_library_ui.py','utf8').match(/<script>\r?\n([\s\S]*?)<\/script>/)[1];
const nodes=new Map();
const el=id=>{if(!nodes.has(id))nodes.set(id,{id,value:'',innerHTML:'',textContent:'',disabled:false,hidden:false,listeners:{},replaceChildren(){this.innerHTML='';},addEventListener(name,fn){this.listeners[name]=fn;},reset(){for(const x of nodes.values())x.value='';}});return nodes.get(id);};
const requests=[];
const context={location:{search:'?device='+'a'.repeat(32)},document:{getElementById:el},URLSearchParams,fetch(url){return new Promise(resolve=>requests.push({url,resolve}));}};
vm.runInNewContext(source.replace('{SCAN_DOWNLOAD_JS}',downloadScript),context);
assert.equal(requests.length,1);
assert.ok(requests[0].url.includes('q='+'a'.repeat(32)+'&kind=device'));
el('librarySearch').value='new filter';el('libraryFormat').value='pcap';el('libraryFilters').listeners.change();
requests[0].resolve({ok:true,json:async()=>({items:[],total:100,next_cursor:'["old","cursor"]',scopes:[],device_coverage:'old'})});
await new Promise(setImmediate);
assert.equal(el('libraryNext').disabled,true,'Old response must not enable paging for draft filters');
assert.match(el('libraryStatus').textContent,/Filters changed/);
assert.equal(el('libraryRows').innerHTML,'');
el('libraryFilters').onsubmit({preventDefault(){}});
assert.match(requests[1].url,/q=new\+filter/);
assert.match(requests[1].url,/file_format=pcap/);
assert.equal(new URL('http://test'+requests[1].url).searchParams.get('after'),'');
requests[1].resolve({ok:true,json:async()=>({items:[],total:0,next_cursor:'',scopes:[],device_coverage:'current'})});
await new Promise(setImmediate);
assert.match(el('libraryStatus').textContent,/0 matching/);
assert.equal(el('libraryNext').disabled,true);
console.log('Evidence Library deferred filter response and paging checks passed');

// Exercise the rendered Files and context action, including repeated clicks.
const downloads=[],links=[],released=[],status={};
const box={querySelector:s=>s==='ul'?{append(){}}:status};
el('libraryDetail0').hidden=true;
el('libraryDetail0').firstElementChild={firstElementChild:box};
context.document.createElement=tag=>{
  if(tag==='li')return {append(link){links.push(link)}};
  assert.equal(tag,'a');
  return {getAttribute(k){return this[k]},hasAttribute(k){return k in this},setAttribute(k,v){this[k]=v},removeAttribute(k){delete this[k]},
    click(){downloads.push([this.href,this.download])},remove(){this.removed=true}};
};
context.document.body={append(){}};
context.URL={createObjectURL:()=> 'blob:xml',revokeObjectURL:url=>released.push(url)};
context.setTimeout=fn=>fn();
el('libraryFilters').onsubmit({preventDefault(){}});
const url='/api/scan-runs/run-id/artifacts/xml';
requests.at(-1).resolve({ok:true,json:async()=>({items:[{id:'scan:run-id',kind:'scan',download_url:url}],total:1,scopes:[]})});
await new Promise(setImmediate);
await el('libraryRows').onclick({target:{closest:s=>s==='[data-library-record]'?{dataset:{libraryRecord:'0'},setAttribute(){}}:null}});
const [link]=links;
let prevented=false;
const click=()=>link.onclick({currentTarget:link,preventDefault(){prevented=true}});
const pending=click();
await click();
assert.equal(prevented,true);
assert.equal(requests.filter(r=>r.url===url).length,1);
const response={ok:true,headers:{get:k=>k==='content-type'?'application/xml; charset=utf-8':'attachment; filename="run-id-scan.xml"'},blob:async()=>({size:16})};
requests.at(-1).resolve(response);
await pending;
assert.deepEqual(downloads,[['blob:xml','run-id-scan.xml']]);
assert.deepEqual(released,['blob:xml']);
assert.match(status.textContent,/download prepared/);
for(const [result,expected] of [
  [{ok:false,json:async()=>({detail:'Artifact not found'})},/Artifact not found/],
  [{...response,headers:{get:()=> 'text/html'}},/sign-in/],
  [{...response,blob:async()=>({size:0})},/empty/],
]){
  const attempt=click();
  requests.at(-1).resolve(result);
  await attempt;
  assert.equal(downloads.length,1);
  assert.equal(link.hasAttribute('aria-busy'),false);
  assert.match(status.textContent,expected);
}
console.log('Retained scan XML download, duplicate clicks and error feedback passed');

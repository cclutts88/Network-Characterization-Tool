// Run after tests/render_novice_review.py. Use the installed Playwright Chromium.
// All requests are intercepted. No credentials, service, or range data are used.
const { chromium }=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const root=(process.argv[2]||'/fixture')+'/';
const pages={'/analysis':'analysis','/scans':'scans','/assets/nct-session.js':'session','/assets/nct-scan-references.js':'references','/settings/mission-environment':'mission','/arkime':'arkime','/device-analysis':'device'};
const host={ip:'192.0.2.1',host_key:'key',scope_id:'lab',scope_label:'Lab',source_refs:[{analysis_url:'/analysis?run=saved',label:'Retained example'}]};
const run={run_id:'saved',status:'completed',name:'Example',display_name:'Example',targets:['192.0.2.0/24'],created_at:'2026-01-01T00:00:00Z',completed_at:'2026-01-01T01:00:00Z',analysis_job_status:{current_job:{latest_attempt:{state:'completed'}}}};
const candidate=(day,name,scope='lab')=>({selection_run_id:name,display_name:name,completed_at:'2026-01-0'+day+'T01:00:00Z',scope:{fingerprint:scope,targets:[scope]},network_scope:{scope_id:scope,scope_label:scope}});
(async()=>{
const browser=await chromium.launch({headless:true});
try{
for (const [width,guide,preset] of [[1920,true,'graphite_soc'],[1920,false,'amber_crt'],[1024,true,'amber_crt'],[1440,false,'graphite_soc']]){
const page=await browser.newPage({viewport:{width,height:width===1920?1024:900},timezoneId:'Asia/Seoul'});
page.setDefaultTimeout(4200);
const errors=[];page.on('pageerror',err=>{errors.push(err.message);console.log('page error',err.message.slice(0,125))});
await page.route('**/*',async route=>{
 const url=new URL(route.request().url()),path=url.pathname;
 if(pages[path])return route.fulfill({contentType:path.endsWith('.js')?'application/javascript':'text/html',body:fs.readFileSync(root+pages[path])});
 const data={
 '/api/nmap-assignment-scopes':[{scope_id:'lab',label:'Lab'}],
 '/api/arkime/coverage-windows':{pagination:{total:1,offset:0,has_more:false},items:[{
   import_id:'a'.repeat(64),source_method:'api_pull',provenance_state:'exact_api_run',pull_state:'complete',
   dataset_identity:'saved',scope:{label:'Lab',version:1},operator_sensor:'Observation point',
   query_start:run.created_at,query_end:run.completed_at,bounding_mode:'both',stream_basis:'Retained',
   connector_contract:'contract'.repeat(10),export_completeness:'complete',operator_export_assessment:'complete',
   capture_coverage:'unknown',returned_count:8,continuity:'not_comparable',gap_seconds:null,raw_url:'/saved'
 }]},
 '/api/device-configs':[{...run,device_address:'192.0.2.1'},{...run,run_id:'recent',device_address:'192.0.2.1',completed_at:'2026-01-02T00:00:00Z'}],
 '/api/mission-environment':{scopes:[],tools:[],observed_networks:[{scope_id:'lab',scope_label:'Lab',network:'192.0.2.0/24',network_name:'Example'}]},
 '/api/auth/me':{authentication_enabled:false},
 '/api/workspaces/shell-preferences':{server_persistence:true,preference:{snapshot:{guide_enabled:guide,appearance:{preset}}}},
 '/api/analysis/network/page':{hosts:[host],host_count:1,nmap_host_count:1,source:{scope_summaries:[{display_name:'Example'}]},network_scopes:[{label:'Lab',scope_id:'lab'}],facets:{subnets:[{name:'192.0.2.0/24'}]},pagination:{total:1,limit:25,offset:0}},
 '/api/scan-comparisons/candidates':Number(url.searchParams.get('offset'))?{items:[{...candidate(5,'paged'),run_ids:['child','paged']}],pagination:{has_more:false}}:{pagination:{has_more:true,limit:25},items:[candidate(3,'latest'),candidate(2,'different','other'),candidate(1,'same'),candidate(4,'future'),{...candidate(5,'legacy'),network_scope:null}]},
 '/api/scan-runs/saved/analysis':{display_name:'Saved example',metadata:run,analysis:{hosts:[],host_count:0}},
 '/api/scan-runs-grouped':[],
 '/api/scan-history-groups':{groups:[{group_id:'a',name:'Example',label:'Example',cidr:'192.0.2.0/24',scan_count:1,latest_scan_at:run.completed_at,latest_scan_name:'Example'}]},
 '/api/scan-history-groups/a/runs':{runs:[run]},
 }[path]||{items:[],rows:[],groups:[],runs:[],scopes:[],pagination:{},assignments:[]};
 return route.fulfill({json:data});
});
const go=path=>page.goto('https://nct.invalid'+path);
const button=name=>page.getByRole('button',{name,exact:true});
try{
await go('/analysis?inventoryScope=lab&inventorySubnet=192.0.2.0%2F24#networkOverview');
await page.locator('.network-host-row').waitFor();
assert.equal(await page.locator('#networkScopeFilter').inputValue(),'lab');
assert.equal(await page.locator('#networkSubnet').inputValue(),'192.0.2.0/24');
await page.waitForFunction(()=>!document.documentElement.classList.contains('nct-shell-loading'));
assert.equal(await page.locator('#nct-guide-description').isVisible(),guide);
assert.equal(await page.locator('html').getAttribute('data-nct-theme'),preset);
await button('Account and settings').click();
await button('Guided Setup & Tutorials').click();
assert.equal(await page.locator('.nct-tutorial-center-card').evaluate(e=>e.scrollTop),0);
assert.equal(await page.evaluate(()=>document.activeElement.id),'nct-tutorial-center-title');
assert.equal(await page.locator('.nct-tutorial-track').first().getByText('Restart').count(),0);
await page.locator('#nct-tutorial-center-close').click();
const loaded=page.waitForResponse(r=>r.url().includes('/api/analysis/network/page?')&&r.url().includes('search=192'));
await page.locator('#networkSearch').fill('192');await loaded;
await page.locator('.identity-evidence summary').first().click();
await page.getByText('Open source analysis',{exact:true}).first().click();
await page.locator('#analysisTitle').waitFor();
if(guide)assert.match(await page.innerText('#nct-guide-description'),/selected name|saved scan|retained result|source|saved result/i);
await page.waitForFunction(()=>document.querySelector('#analysisStatus')?.textContent.startsWith('Prepared saved analysis opened'));
await page.goBack();
await page.locator('.network-host-row').waitFor();
assert.equal(await page.locator('#networkSearch').inputValue(),'192');
assert.equal(await page.locator('.identity-evidence[open]').count(),1);
await page.locator('[data-inventory-source]').first().click();
await page.locator('#backToInventory').click();
await page.locator('.network-host-row').waitFor();
assert.equal(await page.inputValue('#networkSearch'),'192');
await go('/analysis#networkChangesPanel');
await page.waitForFunction(()=>document.querySelector('#comparisonBaseline')?.value==='same');
const checkPair=async()=>{
 const preview=await page.innerText('#comparisonPreview');
 assert.doesNotMatch(preview,/T01:00:00Z/);
 for(const id of ['comparisonBaseline','comparisonCurrent']){
  const selected=await page.innerText('#'+id+' option:checked');
  const time=selected.split(' — ').at(-1).replace(/ · Latest$/,'');
  assert.ok(time.includes('10:00')&&preview.includes(time),JSON.stringify({preview,selected}));
 }
 assert.match(await page.innerText('#comparisonStatus'),/selected a matching earlier baseline/);
};
await checkPair();
await page.selectOption('#comparisonBaseline','different');
assert.match(await page.innerText('#comparisonPreview'),/same Network Scope/);
assert.ok(await page.locator('#compareRuns').isDisabled());
assert.doesNotMatch(await page.innerText('#comparisonStatus'),/choose Compare scans/i);
await page.selectOption('#comparisonBaseline','legacy');
assert.ok(await page.locator('#compareRuns').isDisabled());
await page.selectOption('#comparisonBaseline','same');
assert.ok(await page.locator('#compareRuns').isEnabled());
await page.selectOption('#comparisonCurrent','future');
assert.equal(await page.inputValue('#comparisonBaseline'),'same');
await go('/analysis?compare=latest#networkChangesPanel');
await page.waitForFunction(()=>document.activeElement?.id==='specificComparison');
await checkPair();
await go('/analysis?compare=same#networkChangesPanel');
await page.waitForFunction(()=>document.activeElement?.id==='specificComparison');
assert.equal(await page.inputValue('#comparisonBaseline'),'');
assert.match(await page.innerText('#comparisonStatus'),/Choose an earlier baseline/);
await go('/analysis?compare=child#networkChangesPanel');
await page.locator('#loadMoreComparisonScans').waitFor();
assert.equal(await page.inputValue('#comparisonCurrent'),'');
assert.equal(await page.inputValue('#comparisonBaseline'),'');
await page.locator('#loadMoreComparisonScans').click();
await page.waitForFunction(()=>document.querySelector('#comparisonCurrent').value==='paged');
assert.equal(await page.inputValue('#comparisonBaseline'),'future');
await go('/arkime#arkimeTrafficAnalysis');
await page.locator('#trafficAnalysisStatus a').click();
await page.locator('#arkimeCoverageWindows').waitFor();
await page.locator('#coverageRows button').first().waitFor();
const windows=await page.locator('#coverageRows').evaluate(body=>{
 const wrap=body.closest('.table-wrap'),cells=Array.from(body.rows[0].cells);
 return {available:wrap.clientWidth,content:wrap.scrollWidth,labels:cells.filter(c=>getComputedStyle(c,'::before').content.includes(c.dataset.label)).length,
  clipped:cells.some(c=>c.scrollWidth>c.clientWidth+1),buttons:body.querySelectorAll('button').length};
});
console.log({width,guide,windows});
assert.ok(windows.content<=windows.available+1&&!windows.clipped);
assert.equal(windows.buttons,2);
if(windows.available<=1200)assert.equal(windows.labels,7);
await go('/device-analysis#comparisonPanel');
await page.selectOption('#currentRun','saved');
assert.equal(await page.locator('#baselineRun option').count(),1);
await page.selectOption('#currentRun','recent');
assert.equal(await page.locator('#baselineRun option').count(),2);
await page.selectOption('#baselineRun','saved');
assert.ok(await page.locator('#compare').isEnabled());
await go('/settings/mission-environment#missionScopePanel');
await page.getByText('See coverage gaps',{exact:true}).click();
const review=page.locator('#observedRows a').first();
// Reproduce the narrower network-name column seen with the Guide docked.
if(guide)await review.evaluate(a=>a.parentElement.style.width='125px');
await review.scrollIntoViewIfNeeded();
const point=await review.evaluate(a=>{
 const box=a.getBoundingClientRect(),text=document.createRange();
 text.selectNodeContents(a);
 const lines=text.getClientRects();
 const x=box.x+box.width/2,y=lines.length>1?(lines[0].bottom+lines[1].top)/2:box.y+box.height/2;
 return {x,y,lines:lines.length,hit:document.elementFromPoint(x,y)?.closest('a')===a};
});
console.log({width,guide,coverageLink:point});
assert.ok(point.hit,JSON.stringify(point));
if(guide)assert.ok(point.lines>1,'exercise a real multiline link');
await page.mouse.click(point.x,point.y);
await page.locator('.network-host-row').waitFor();
assert.equal(await page.inputValue('#networkScopeFilter'),'lab');
await go('/scans#scanHistory');
await page.locator('#history summary').first().click();
await page.locator('[data-analyze]').first().waitFor();
const result=await page.locator('.history-table').first().evaluate(t=>[t.parentElement.clientWidth,t.parentElement.scrollWidth,t.querySelector('[data-analyze]').getBoundingClientRect().right,innerWidth]);
console.log({width,guide,preset,result});assert.ok(result[1]<=result[0]+1);
assert.ok(result[2] < result[3]);
assert.deepEqual(errors,[]);
} catch(e){console.log('At',page.url(),await page.evaluate(()=>[document.activeElement?.id,document.activeElement?.tagName,document.querySelector('#specificComparison')?.getBoundingClientRect().top,document.documentElement.className,document.querySelector('#networkChangesPanel')?.open]),(await page.locator('main').innerText()).slice(-430));throw e;}
await page.close();
}
}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

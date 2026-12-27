// Run with the output directory from render_novice_review.py. No live requests.
const {chromium}=require('playwright'),fs=require('fs'),assert=require('node:assert/strict');
const dir=process.argv[2],base='https://nct.invalid';
const paths={'/analysis':'view-analysis','/arkime':'view-arkime','/network-map':'view-map','/hunting':'view-hunting',
 '/assets/nct-session.js':'session','/assets/nct-scan-references.js':'references'};
async function exercise(browser,width){
 // The offline preview is an opaque-origin iframe. Playwright's worker-block
 // init script throws there. Keep the fresh context and intercept every request.
 const context=await browser.newContext({viewport:{width,height:950}});
 const scopes=[{scope_id:'lab',label:'Range'},{scope_id:'dev',label:'Development'}],ip='192.0.2.1';
 const records=[...scopes,{scope_id:null,label:'Unknown'}].map(s=>({ip,scope_id:s.scope_id,
   host_key:s.scope_id+'@'+ip,hostname:s.label+'-host',scope_label:s.label}));
 const calls=[],errors=[],writes=[];
 let owner='Analyst',delay;
 context.setDefaultTimeout(7500);
 context.on('page',p=>p.on('pageerror',e=>errors.push(String(e))));
 await context.route('**/*',async route=>{
   const req=route.request(),u=new URL(req.url()),path=u.pathname,params=u.searchParams;
   const reply=json=>route.fulfill({json});
   if(req.method()!=='GET'){writes.push(path);return reply({})}
   if(paths[path])return route.fulfill({body:fs.readFileSync(dir+'/'+paths[path],'utf8').replace('"owner": "Analyst"','"owner": "'+owner+'"'),
     contentType:path.endsWith('.js')?'application/javascript':'text/html'});
   if(path==='/api/auth/me')return reply({authentication_enabled:true,analyst:{username:owner,role:'analyst'}});
   if(path==='/api/workspaces/shell-preferences')return reply({server_persistence:true,preference:{snapshot:{guide_enabled:width===1366,appearance:{preset:width===1024?'amber_crt':'graphite_soc'}}}});
   if(path==='/api/nmap-assignment-scopes')return reply(scopes);
   const scope=params.get('scope')||params.get('scope_id')||'';
   calls.push([path,scope]);
   if(path==='/api/analysis/network/page'){
     if(scope==='dev'&&delay)await delay;
     const offset=Number(params.get('offset')),search=params.get('search');
     const hosts=search==='pages'?[{...records[0],host_key:'h'+offset,hostname:'Fixture '+offset}]:
       records.filter(h=>!scope||scope===(h.scope_id||'unresolved'));
     return reply({hosts,source_revision:'a'.repeat(64),network_scopes:scopes,unassigned_host_count:1,host_count:3,
       pagination:{has_more:search==='pages'&&!offset,total:search==='pages'?26:hosts.length,limit:25,offset}});
   }
   if(path==='/api/network-map')return reply({nodes:scopes.map(s=>({...s,id:'ip:'+s.scope_id+':'+ip,
     kind:'host',addresses:[ip],ip,scope_label:s.label,sources:[]})),summary:{hosts:2},edges:[],warnings:[]});
   if(path.startsWith('/api/hunting/network/'))return reply({source:{kind:'network',display_name:'Network'},
     network_scopes:scopes,hunt_revision:'b'.repeat(64),searchsploit:{matches:[]},hosts:[],findings:[],
     pagination:{total_host_groups:0,total_findings:0,offset:0,limit:25}});
   if(path.startsWith('/api/arkime/'))return reply({items:[],pagination:{offset:0,total:0},source_revision:'c'.repeat(64)});
   return reply({items:[],enabled:false});
 });
 const p=await context.newPage(),inv='/analysis#networkOverview';
 const visit=path=>p.goto(base+path),value=id=>p.inputValue('#'+id);
 const visible=async text=>p.locator('#networkHostRows').getByText(text,{exact:true}).first().waitFor();
 const choose=(id,v)=>p.selectOption('#'+id,v);
 const check=(id,v)=>p.waitForFunction(([id,v])=>document.getElementById(id)?.value===v&&document.getElementById(id+'Viewing'),[id,v]);
 try{
   await visit(inv);await visible('Range-host');assert.equal(await value('networkScopeFilter'),'lab');
   assert.match(await p.innerText('#networkScopeSummary'),/1 unassigned/);
   assert.equal(await p.locator('#networkSummaryCards').isVisible(),false);
   if(process.env.NCT_CAPTURE_DIR)await p.screenshot({path:process.env.NCT_CAPTURE_DIR+'/'+width+'-first.png'});
   let release;delay=new Promise(r=>release=r);
   const pending=p.waitForRequest(r=>r.url().includes('/analysis/network/page?')&&r.url().includes('scope=dev'));
   await choose('networkScopeFilter','dev');await pending;
   await choose('networkScopeFilter','unresolved');await visible('Unknown-host');release();delay=null;
   await choose('networkScopeFilter','');await visible('Development-host');
   assert.equal(await p.locator('.network-host-row').count(),3);
   await visit('/arkime#arkimeCoverageWindows');await check('coverageFilterScope','');
   // Simulate an unsaved value on the separate, currently hidden form.
   await p.locator('#pullScope').evaluate(el=>{el.value='lab'});
   await choose('coverageFilterScope','dev');await p.locator('#coverageRows td').first().waitFor({state:'attached'});
   for(const id of ['summaryFilterScope','filterScope'])assert.equal(await value(id),'dev');
   for(const id of ['scope','summaryScope'])assert.equal(await value(id),'');
   assert.equal(await value('pullScope'),'lab');
   assert.ok(calls.some(([path,s])=>path.endsWith('coverage-windows')&&s==='dev'));
   if(process.env.NCT_CAPTURE_DIR)await p.screenshot({path:process.env.NCT_CAPTURE_DIR+'/'+width+'-arkime.png'});
   await visit('/arkime#arkimeSummaryHistory');await check('summaryFilterScope','dev');
   await p.locator('#summaryRows td').first().waitFor({state:'attached'});
   const other=await context.newPage();
   await other.goto(base+inv);await other.locator('.network-host-row').first().waitFor();
   assert.equal(await other.inputValue('#networkScopeFilter'),'lab');
   await visit('/hunting#huntOverview');await check('huntScopeFilter','dev');
   await p.waitForFunction(()=>!document.getElementById('exportHuntCsv').disabled);
   assert.match(await p.textContent('#exportHuntCsv'),/Development/);
   assert.match(await p.textContent('#exportHuntJson'),/all scopes/);
   await visit('/network-map#mapWorkspace');await check('mapScopeFilter','dev');
   await p.click('#nct-account-toggle');await p.click('#nct-tutorial-menu');
   await p.locator('.nct-tutorial-topic > summary').filter({hasText:'Inventory, Map and comparisons'}).click();
   await p.locator('.nct-tutorial-track').filter({hasText:'Compare scopes and identify endpoints'}).locator('button').first().click();
   for(const id of ['mapScopeFilter','openTechnical']){
     const target=p.locator('#'+id+'.nct-tutorial-target');
     await target.waitFor();
     await target.click({trial:true});
     assert.match(await p.innerText('#nct-tutorial-instruction'),/I finished this step/);
     if(id==='mapScopeFilter')await p.click('#nct-tutorial-next');
   }
   await p.click('#nct-tutorial-exit');
   assert.equal(await value('mapScopeFilter'),'dev');
   assert.equal(await value('mapFileScope'),'dev');
   await p.click('#toggleMapControls');
   const selector=await p.locator('#mapScopeFilter').boundingBox();
   const message=await p.locator('#mapScopeFilterViewing').boundingBox();
   const expand=await p.locator('#expandAll').boundingBox();
   assert.ok(selector.y+selector.height<=expand.y && message.y+message.height<=expand.y,
     'Map viewing scope and explanation must have their own row above Expand all');
   if(process.env.NCT_CAPTURE_DIR)await p.screenshot({path:process.env.NCT_CAPTURE_DIR+'/'+width+'-map.png'});
   await visit('/analysis?inventoryScope=old#networkOverview');await check('networkScopeFilter','old');
   await p.locator('#networkHostRows .network-empty').waitFor();
   assert.match(await p.innerText('#networkScopeFilterViewing'),/archived/);
   await visit(inv);await visible('Development-host');
   await choose('networkScopeFilter','lab');await visible('Range-host');
   await p.fill('#networkSearch','pages');await visible('Fixture 0');
   await p.click('#networkNext');await visible('Fixture 25');
   await p.getByText('Fixture 25',{exact:true}).click();
   await visit('/arkime#arkimeCoverageWindows');await check('coverageFilterScope','lab');
   await visit(inv);await visible('Fixture 25');
   assert.equal(await value('networkSearch'),'pages');
   assert.equal(await p.locator('.network-host-row[data-returned]').count(),1);
   await p.click('#clearNetworkSearch');await visible('Range-host');
   await choose('networkScopeFilter','dev');await visible('Development-host');
   if(process.env.NCT_CAPTURE_DIR)await p.screenshot({path:process.env.NCT_CAPTURE_DIR+'/'+width+'-view.png'});
   await visit('/analysis?inventoryScope=lab&inventoryIP='+ip+'#networkOverview');await visible('Range-host');
   await p.goBack();await visible('Development-host');
   await p.goForward();await visible('Range-host');
   owner='Second';await visit(inv);await visible('Range-host');
   assert.deepEqual(errors,[]);assert.deepEqual(writes.filter(x=>!x.startsWith('/api/workspaces/')),[]);
   console.log('PASS scope, delayed response, alias, counts, archived, two tabs/accounts, Arkime, Map, Hunt, return and write isolation',width);
 }catch(e){console.log(p.url(),errors.slice(-3),calls.slice(-6),(await p.locator('main').innerText()).slice(-360));throw e}
 finally{await context.close()}
}
(async()=>{const b=await chromium.launch({headless:true});try{for(const w of [1366,1024,1920])await exercise(b,w)}finally{await b.close()}})().catch(e=>{console.error(e);process.exitCode=1});

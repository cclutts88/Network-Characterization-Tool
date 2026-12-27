// Offline. Use the directory produced by render_novice_review.py.
const assert=require('node:assert/strict'),fs=require('node:fs'),{chromium}=require('playwright');
const dir=process.argv[2],base='https://nct.invalid';
const importId='arkime_'+'a'.repeat(32),receipt='b'.repeat(64);
const session={receipt_id:receipt,first_packet:'2026-01-01T12:01:00Z',last_packet:'2026-01-01T12:02:00Z',
  source_ordinal:0,source_port:null,destination_port:null,session_id:'training-1',transport:'tcp',source_ip:'192.0.2.4',destination_ip:'192.0.2.2',applications:[],vlans:[]};
const run={connector_id:'viewer',dataset_identity:'one',actor:'analyst',request_kind:'manual',scope_label:'Training',
  operator_sensor:'East mirror',query_start:'2026-01-01T12:00:00Z',query_end:'2026-01-01T12:10:00Z',
  queued_at:'2026-01-01T12:11:00Z',completed_at:'2026-01-01T12:11:02Z',state:'complete',import_id:importId};
async function check(browser,width){
 const p=await browser.newPage({viewport:{width,height:930},timezoneId:'America/Chicago',serviceWorkers:'block'});
 p.setDefaultTimeout(5500);
 const errors=[],writes=[],files={'/arkime':'view-arkime','/network-map':'view-map','/analysis':'view-analysis',
   '/assets/nct-session.js':'session','/assets/nct-scan-references.js':'references'};
 let configured=false,failed=false,retired=false,empty=false,dataset='one',items=[],profiles=[],hold,started;
 let snapshot={guide_enabled:width===1366};
 const saved={...run,scope:{label:'Training',version:1},imported_at:'2026-01-01T12:11:02Z',
    bounding_mode:'both',query_expression:'vlan == 10',returned_count:1,records_filtered:1,
    raw_url:'/api/arkime/imports/'+importId+'/raw',source_method:'api_pull',source_kind:'sessions_json',
    continuity:'not_comparable',gap_seconds:null,stream_basis:'Training',parser_version:'test',
    capture_coverage:'unknown',operator_export_assessment:'unknown',export_completeness:'complete',
    calculated_export_completeness:'complete'};
 const list=items=>({items,pagination:{offset:0,total:items.length,has_more:false}});
 p.on('pageerror',e=>errors.push(e.message));
 await p.route('**/*',async route=>{
   const req=route.request(),u=new URL(req.url()),path=u.pathname;
   const reply=(json,status=200)=>route.fulfill({json,status});
   if(req.method()!=='GET'){
     if(path==='/api/workspaces/shell-preferences')snapshot=req.postDataJSON().snapshot;
     if(path.includes('preferences'))return reply({});
     writes.push(path);
     if(path==='/api/arkime/pull-profiles'){
       const body=req.postDataJSON();
       assert.equal(body.enabled,false);
       profiles=[{...body,profile_id:'demo',scope_label:'Training',version:1,state:'paused',
          next_window_start:'2026-01-01T11:59:50Z',next_window_end:'2026-01-01T12:09:50Z'}];
       return reply(profiles[0]);
     }
     if(path.endsWith('/pull-now'))items=[{...run,state:'queued',import_id:null,completed_at:null}];
     return reply({});
   }
   if(files[path])return route.fulfill({body:fs.readFileSync(dir+'/'+files[path]),contentType:path.endsWith('.js')?'application/javascript':'text/html'});
   if(path==='/api/auth/me')return reply({authentication_enabled:true,analyst:{username:'Training Admin',role:'admin'}});
   if(path==='/api/workspaces/shell-preferences')return reply({server_persistence:true,preference:{snapshot}});
   if(path==='/api/nmap-assignment-scopes')return reply([{scope_id:'lab',label:'Range'},{scope_id:'training',label:'Training'}]);
   if(path==='/api/arkime/connector')return failed?reply({detail:'offline'},503):reply({configured,connector_id:'viewer',dataset_identity:dataset,endpoint:'viewer.invalid'});
   if(path==='/api/arkime/pull-profiles')return reply(list(profiles));
   if(path==='/api/arkime/pull-runs')return reply(list(items));
   if(path==='/api/arkime/imports'||path==='/api/arkime/coverage-windows')return reply(list(items.length?[saved]:[]));
   if(path==='/api/arkime/imports/'+importId+'/raw')return route.fulfill({body:'{"recordsFiltered":1}',contentType:'application/json',headers:{'Content-Disposition':'attachment; filename=receipt.json'}});
   if(path==='/api/arkime/imports/'+importId+'/sessions/'+receipt+'/dns')return reply({state:'ready'});
   if(path==='/api/arkime/imports/'+importId){
     if(retired)return reply({detail:'Retired receipt'},404);
     const data={...run,scope:{label:'Training'},sessions:empty?[]:[session],returned_count:empty?0:1,
       pagination:{offset:0,total:empty?0:1},capture_coverage:'unknown',calculated_export_completeness:'complete'};
     if(hold){const wait=hold;hold=null;started();await wait;data.operator_sensor='Stale response'}
     return reply(data);
   }
   if(path==='/api/network-map/capture-placements')return reply({placements:[],has_more:false});
   if(path==='/api/network-map')return reply({nodes:[],edges:[],warnings:[],summary:{}});
   if(path==='/api/analysis/network/page')return reply({hosts:[],network_scopes:[],pagination:{total:0,offset:0,limit:25}});
   return reply(list([]));
 });
 const text=(selector,hasText)=>p.locator(selector).filter({hasText}).first().waitFor();
 const shot=async label=>{if(process.env.NCT_CAPTURE_DIR)await p.screenshot({path:process.env.NCT_CAPTURE_DIR+'/'+width+'-'+label+'.png'})};
 async function tutorial(title,count){
   await p.click('#nct-account-toggle');await p.click('#nct-tutorial-menu');
   const card=p.locator('.nct-tutorial-track').filter({hasText:title});
   if(!await card.isVisible())await card.locator('..').locator('summary').click();
   await card.locator('button').first().click();
   for(let n=1;n<=count;n++){
     await text('#nct-tutorial-progress','Step '+n+' of '+count);
     await p.locator('.nct-tutorial-target').first().waitFor();
     if(n<count)await p.click('#nct-tutorial-next');
   }
   await p.click('#nct-tutorial-exit');
 }
 try{
   await p.goto(base+'/arkime#arkimeConnector');
   await text('#connectorStatus','not configured');
   assert.ok(await p.isDisabled('#savePullProfile'));
   await p.click('#arkimeSetup summary');
   await text('#arkimeSetup','API-only reader');
   await shot('setup');
   await p.click('#arkimeSetup summary');
   configured=true;
   await p.click('#refreshPulls');await text('#connectorStatus','No complete pull');
   const auto=p.getByRole('checkbox',{name:'Start automatic pulls after saving'});
   await auto.scrollIntoViewIfNeeded();
   const box=await auto.boundingBox(),caption=await p.locator('.pull-auto span').boundingBox();
   assert.ok(box.width<=24 && caption.x>box.x+box.width && Math.abs(box.y+box.height/2-caption.y-caption.height/2)<2);
   assert.equal(await auto.isChecked(),false);
   await shot('schedule');
   await tutorial('Save and Review an Arkime Pull',7);
   assert.deepEqual(writes,[]);
   await p.fill('#pullName','Test window');await p.selectOption('#pullScope','training');await p.fill('#pullSensor','East mirror');
   for(const [control,value] of Object.entries({pullLookback:'10',pullOverlap:'0',pullCadence:'60',pullDelay:'60',pullBounding:'both',pullExpression:''})){
     assert.equal(await p.inputValue('#'+control),value);
   }
   await p.fill('#pullExpression','vlan == 10');
   await p.locator('#pullProfileForm').evaluate(f=>{f.requestSubmit();f.requestSubmit()});
   await text('#pullRows','Next scheduled window (paused)');
   await text('#pullRows','Filter · vlan == 10');await text('#pullRows','Bounding · both');
   assert.equal(await p.inputValue('#pullLookback'),'10');assert.equal(await p.inputValue('#pullOverlap'),'0');
   assert.equal(profiles[0].lookback_minutes,10);assert.equal(profiles[0].overlap_minutes,0);
   await p.getByRole('button',{name:'Pull now',exact:true}).click();await text('#pullRunRows','queued');
   items=[run];await p.click('#refreshPulls');await text('#connectorStatus','Latest complete pull');
   await text('#pullRunRows','Actual query');await text('#pullRunRows','12:10:00 UTC');
   const open=()=>p.getByRole('button',{name:'Open saved result',exact:true}).click();
   const close=()=>p.getByRole('button',{name:'Close saved result',exact:true}).click();
   empty=true;await open();await text('#pullRunRows','0 sessions');await text('#pullRunRows','does not rule out traffic');await close();
   empty=false;retired=true;await open();await text('#pullRunRows','Retired receipt');await close();
   retired=false;failed=true;await p.click('#refreshPulls');await text('#connectorStatus','unavailable');
   assert.ok(await p.isDisabled('#savePullProfile'));
   failed=false;dataset='other';await p.click('#refreshPulls');await text('#connectorStatus','No complete pull');
   for(const missing of [null,'unverified','legacy-unverified']){
     dataset=missing;items=[{...run,dataset_identity:missing||'unverified'}];
     await p.click('#refreshPulls');await text('#connectorStatus','Dataset identity is unverified');
     assert.doesNotMatch(await p.innerText('#connectorStatus'),/No complete pull|Latest complete pull/);
     await open();await text('#pullRunRows','Capture coverage: unknown');await close();
   }
   items=[run];dataset='one';await p.click('#refreshPulls');await text('#connectorStatus','Latest complete pull');
   await open();await text('#pullRunRows','Capture coverage: unknown');
   await p.locator('#pullRunRows').scrollIntoViewIfNeeded();await shot('result');assert.doesNotMatch(await p.innerText('#pullRunRows'),/1 sessions|undefined/);
   const [download]=await Promise.all([p.waitForEvent('download'),p.getByText('Download exact response',{exact:true}).click()]);
   assert.equal(fs.readFileSync(await download.path(),'utf8'),'{"recordsFiltered":1}');
   await p.click('[data-arkime-dns-select]');
   await text('[data-arkime-dns-panel]','192.0.2.4 → 192.0.2.2');
   assert.equal(await p.locator('[data-arkime-dns-pull]').isVisible(),true);
   if(width===1366){
     await p.locator('.session-table td').last().hover({position:{x:2,y:2}});
     await text('#nct-operator-guide','Check the session and scope first');
   }
   await shot('session-dns');
   const original=await p.locator('#pullRunRows [data-arkime-receipt]').getAttribute('href');
   assert.ok(original.includes(importId)&&original.includes(receipt));
   await p.click('#refresh');await text('#rows','12:11:02 UTC');await text('#rows','12:00:00 UTC');
   await p.click('#rows [data-arkime-show-session-receipts]');
   await text('#rows','Use saved session on Map');
   await tutorial('Take a Saved Session to Map',4);
   await p.click('#rows [data-arkime-map]');
   await text('#mapSessionContext','Recorded in Training · East mirror');
   await text('#mapSessionContext',session.first_packet);
   assert.equal(await p.locator('#mapSessionContext a').getAttribute('href'),original);
   assert.equal(await p.locator('#mapCapturePlacement').isVisible(),false);
   await p.waitForFunction(()=>{const r=document.getElementById('mapSessionContext').getBoundingClientRect();
     return r.top>=document.querySelector('header').getBoundingClientRect().bottom && r.bottom<=innerHeight});
   await text('#mapCaptureStatus','No reviewed capture placements in this view.');
   assert.doesNotMatch(await p.innerText('#mapCaptureCoverage'),/undefined|cannot read properties/i);
   await shot('map-receipt');
   assert.equal(await p.inputValue('#mapCaptureCompare [name=before]'),original);
   assert.equal(await p.inputValue('#mapCaptureCompare [name=after]'),'');
   await p.getByText('Record or revise a capture placement',{exact:true}).click();
   const field=p.locator('#mapCapturePlacement [name=session]'),a=await field.inputValue();
   const change=async v=>{await field.fill(v);await field.dispatchEvent('change')};
   let release;hold=new Promise(resolve=>release=resolve);
   const pending=new Promise(resolve=>started=resolve);
   await change('bad');await change(a);await pending;
   await change('bad');await text('#mapSessionContext','unavailable');
   await change(a);await text('#mapSessionContext','East mirror');
   const done=p.waitForResponse(r=>r.url().includes('/imports/'+importId));release();await (await done).finished();
   await p.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
   assert.match(await p.innerText('#mapSessionContext'),/East mirror/);
   await p.route('**/api/arkime/imports/'+importId+'?*',async route=>{
     const sessions=Array.from({length:12},(_,i)=>i===8?{...session,source_ordinal:i}:
       {...session,source_ordinal:i,receipt_id:String(i+1).padStart(64,'0'),session_id:'other-'+i});
     await route.fulfill({json:{...run,scope:{label:'Training'},sessions,returned_count:12,pagination:{offset:0,total:12}}});
   });
   await p.click('#mapSessionContext a');
   await text('#arkimeLinkedSessionRows .focused-session','training-1');
   await p.waitForLoadState('load');
   await p.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>requestAnimationFrame(done)))));
   assert.ok(await p.locator('#arkimeLinkedSessionRows .focused-session').evaluate(row=>{
     const r=row.getBoundingClientRect();
     return row.rowIndex===9 && r.top>=document.querySelector('header').getBoundingClientRect().bottom && r.bottom<=innerHeight;
   }),'Returned session should be visible below the header');
   await shot('returned-receipt');
   await p.goto(base+'/arkime#arkimeCoverageWindows');
   await text('#coverageRows','12:00:00 UTC');await text('#coverageRows','vlan == 10');
   assert.equal(await p.locator('#coverageRows a').first().getAttribute('href'),saved.raw_url);
   await shot('saved-windows');
   await tutorial('Read Arkime Windows and Traffic',3);
   await p.goto(base+'/analysis#networkOverview');
   await tutorial('Review a Host and Hand Off Evidence',6);
   assert.deepEqual(errors,[]);
   assert.deepEqual(writes,['/api/arkime/pull-profiles','/api/arkime/pull-profiles/demo/pull-now']);
   console.log('PASS',width,'setup, paused request, receipts, download, changed dataset, stale Map reply, tutorial steps');
 }catch(e){console.error(p.url(),errors,writes);await shot('failure');throw e}
 finally{await p.close()}
}
(async()=>{const browser=await chromium.launch();try{for(const w of [1366,1024,1920])await check(browser,w)}finally{await browser.close()}})().catch(e=>{console.error(e);process.exitCode=1});

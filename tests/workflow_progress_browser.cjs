// From the repo root, prepare an empty writable fixture directory and run
// python -c "from pathlib import Path; from app.update_ui import console_page; from app.storage_ui import storage_page; p=Path('fixture'); (p/'recovery').write_bytes(console_page().body); (p/'storage').write_bytes(storage_page().body)"
// node tests/workflow_progress_browser.cjs fixture
// Load rendered fixtures only. Intercept every request, including signed-in controls.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const root=process.argv[2];
(async()=>{
 const browser=await chromium.launch({headless:true});
 try {
  for (const [width,height,reduce] of [[1920,1024,false],[1024,900,true],[900,800,false],[760,900,true]]){
   const page=await browser.newPage({viewport:{width,height},reducedMotion:reduce?'reduce':'no-preference'});
   const errors=[],posts=[];
   page.on('pageerror',err=>errors.push(err.message));
   const state={actor:'lab',application_url:'/',observed_at:100,operation:{phase:'idle'}};
   let offline=false;
   await page.route('**/*',route=>{
    const path=new URL(route.request().url()).pathname;
    if(route.request().method()!=='GET')posts.push(path);
    if(path==='/')return route.fulfill({contentType:'text/html',body:fs.readFileSync(root+'/recovery')});
    if(path==='/api/verify-sign-in')return route.fulfill({status:503,json:{detail:'Lost reply'}});
    if(path==='/api/status')return offline?route.abort():route.fulfill({json:state});
    return route.abort();
   });
   const palette=reduce?'#ffbf50':'#74c7ff';
   await page.goto('https://fixture.invalid/#palette='+encodeURIComponent(JSON.stringify({'--blue':palette})));
   const at=id=>page.locator('#'+id);
   const render=async(phase,extra={})=>{
    state.operation={phase,id:'offline',build_commit:'test',...extra};
    await page.evaluate(()=>refresh());
   };
   const active=()=>page.locator('[aria-current=step]').textContent({timeout:1200});
   await at('tracker').waitFor({state:'visible',timeout:4000});
   assert.equal(await active(),'Upload package');
   assert.ok(await at('package').evaluate(e=>e.classList.contains('flow-target')));
   const bounds=async()=>assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   await bounds();
   await render('validated',{build_id:'candidate',plan_digest:'plan'});
   assert.equal(await at('phaseBadge').textContent(),'Your turn');
   await at('goToStep').click();
   assert.equal(await page.evaluate(()=>document.activeElement.id),'apply');
   assert.ok(!await at('applyDialog').isVisible());
   await render('fence_intent',{activity:{active:true,step:'backup_create',label:'Creating backup',unit:'bytes',completed:147498587,total:222379363,updated_at:100,started_at:82}});
   assert.equal(await active(),'Create cold backup');
   assert.equal(await at('percentLabel').textContent(),'66%');
   assert.equal(await at('phaseBadge').evaluate(e=>getComputedStyle(e,'::before').animationName),reduce?'none':'flow-spin');
   assert.equal(await page.locator('.flow-target').count(),0);
   assert.equal(await at('tracker').evaluate(e=>getComputedStyle(e).position),width>980?'sticky':'static');
   await bounds();
   if(width===1920)await at('tracker').screenshot({path:root+'/backup.png'});
   const writing={active:true,step:'backup_extract',label:'Writing verification copy to disk — 96,000 entries extracted',updated_at:99,started_at:30};
   await render('fence_intent',{activity:writing});
   assert.equal(await active(),'Verify restored copy');
   assert.equal(await at('currentStep').textContent(),writing.label);
   assert.ok(!await at('stepPercent').isVisible());
   assert.equal(await at('phaseBadge').textContent(),'Working');
   await bounds();
   if(width===900)await at('tracker').screenshot({path:root+'/writing.png'});
   const setup={active:true,step:'backup_compare',label:'Starting the independent backup checker',updated_at:97,started_at:50};
   await render('fence_intent',{activity:setup});
   assert.equal(await active(),'Verify restored copy');
   assert.equal(await at('currentStep').textContent(),setup.label);
   assert.equal(await at('phaseBadge').textContent(),'Working');
   assert.ok(!await at('stepPercent').isVisible());
   await bounds();
   await render('fence_intent',{activity:{...setup,updated_at:69}});
   assert.equal(await at('phaseBadge').textContent(),'No recent progress report');
   assert.ok(!await at('stepPercent').isVisible());
   const comparing={active:true,step:'backup_compare',label:'Checking restored backup — 24,000 of 48,000 files checked · 2,400,000 bytes read',completed:24000,total:48000,unit:'files',updated_at:98,started_at:48};
   await render('fence_intent',{activity:comparing});
   assert.equal(await at('phaseBadge').textContent(),'Working');
   assert.equal(await at('percentLabel').textContent(),'50%');
   assert.equal(await at('measureName').textContent(),'Files checked');
   assert.equal(await at('currentStep').textContent(),comparing.label);
   await bounds();
   await at('tracker').screenshot({path:root+'/compare-'+width+'.png'});
   await render('fence_intent',{activity:{active:true,step:'backup_compare',label:'Checking database integrity',updated_at:99,started_at:48}});
   assert.ok(!await at('stepPercent').isVisible());
   assert.equal(await active(),'Verify restored copy');
   await render('fence_intent',{activity:{active:true,step:'backup_compare',label:'Comparing restored evidence',updated_at:55,started_at:48}});
   assert.equal(await active(),'Verify restored copy');
   assert.ok(!await at('stepPercent').isVisible());
   assert.equal(await at('phaseBadge').textContent(),'No recent progress report');
   assert.equal(await page.locator('#tracker .flow-active').count(),0);
   for(const label of ['Starting the installed release with collection paused',
      'Checking the installed build and health','Build and health verified — checking readiness']){
    const activity={active:true,step:'start',label,updated_at:99,started_at:75};
    await render('candidate_start_intent',{activity});
    assert.equal(await active(),'Install and start NCT');
    assert.equal(await at('currentStep').textContent(),label);
    assert.equal(await at('phaseBadge').textContent(),'Working');
    assert.ok(!await at('stepPercent').isVisible()&&!await at('verifyButton').isVisible());
    await bounds();
    await render('candidate_start_intent',{activity:{...activity,updated_at:69,started_at:60}});
    assert.equal(await at('phaseBadge').textContent(),'No recent progress report');
   }
   for(const label of ['Stopping the new NCT release for a read-only evidence check',
      'NCT stopped — preparing the database for verification',
      'Database ready — reading the original evidence inventory',
      'Starting the installed evidence checker',
      'Checking installed evidence — items listed · 1',
      'Comparing installed evidence with the original records',
      'Evidence matched — restarting NCT with collection paused',
      'Checking that NCT is ready for sign-in']){
    const activity={active:true,step:'evidence',label,updated_at:99,started_at:55};
    await render('candidate_start_intent',{activity});
    assert.equal(await active(),'Check retained evidence');
    assert.equal(await at('currentStep').textContent(),label);
    assert.equal(await at('phaseBadge').textContent(),'Working');
    assert.ok(!await at('stepPercent').isVisible()&&!await at('verifyButton').isVisible());
    assert.ok(await at('currentStep').evaluate(e=>e.scrollWidth<=e.clientWidth+1&&e.scrollHeight<=e.clientHeight+1));
    await bounds();
    if(label.startsWith('NCT stopped')){
     await at('tracker').screenshot({path:root+'/evidence-'+width+'.png'});
     await render('candidate_start_intent',{activity:{...activity,updated_at:69}});
     assert.equal(await at('phaseBadge').textContent(),'No recent progress report');
    }
   }
   state.sign_in_ready=false;
   await render('awaiting_sign_in');
   assert.ok(!await at('goToStep').isVisible());
   state.sign_in_ready=true;
   await render('awaiting_sign_in');
   assert.equal(await active(),'Verify existing account');
   await at('goToStep').click();
   assert.equal(await page.evaluate(()=>document.activeElement.id),'username');
   if(width===1920)await at('tracker').screenshot({path:root+'/prompt.png'});
   await at('username').fill('fixture');
   assert.equal(await page.locator('.flow-target').getAttribute('id'),'password');
   await at('password').fill('synthetic');
   assert.equal(await page.locator('.flow-target').getAttribute('id'),'verifyButton');
   await at('goToStep').click();
   assert.equal(await page.evaluate(()=>document.activeElement.id),'verifyButton');
   state.sign_in_ready=false;
   await at('verifyButton').click();
   await at('signInResult').waitFor({state:'visible'});
   assert.match(await at('signInResult').textContent(),/Checking the saved/);
   const resultVisible=()=>at('signInResult').evaluate(e=>e.getBoundingClientRect().top>=0&&e.getBoundingClientRect().bottom<=innerHeight);
   assert.ok(await at('return').isDisabled());
   assert.ok(await resultVisible());
   await render('release_intent');
   assert.ok(!await at('verifyButton').isVisible());
   await bounds();
   await render('complete',{completion_kind:'update',controller_sign_in_verified:true});
   assert.match(await at('signInResult').textContent(),/verified sign-in/);
   assert.ok(await resultVisible());
   assert.ok(await at('return').isEnabled());
   assert.equal(await at('detail').textContent(),'Saved result · Build not recorded. Update complete.');
   assert.ok(!await at('actionError').isVisible());
   await bounds();
   assert.deepEqual(posts.splice(0),['/api/verify-sign-in']);
   offline=true;
   await page.evaluate(()=>refresh());
   assert.equal(await at('phaseBadge').textContent(),'Connection lost');
   assert.equal(await page.locator('.flow-target').getAttribute('id'),'retryStatus');
   offline=false;
   await render('interrupted',{detail:'Operator review required'});
   await at('goToStep').click();
   assert.equal(await page.evaluate(()=>document.activeElement.id),'diagnosticHeading');
   await render('complete',{completion_kind:'update',backup_verified:true,evidence_verified:true,controller_sign_in_verified:true});
   assert.equal(await page.locator('#trackList .flow-done').count(),10);
   assert.deepEqual(posts,[]);
   assert.deepEqual(errors,[]);
   console.log('Recovery progress passed',width,height,reduce?'reduced motion':'normal motion');
   await page.close();
  }
  const page=await browser.newPage({viewport:{width:1920,height:1024}});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  const intake={offset:0,total:1,items:[{name:'Saved file',encounter_id:'saved',status:'needs_scope',
    status_label:'Needs scope',next_action:'Review the saved network',links:[],
    stages:[{label:'Source',state:'completed',state_label:'Complete'},{label:'Scope',state:'needs_scope',state_label:'Needs scope'}]}]};
  const jobs={offset:0,total:1,items:[{requested_at:'2026-12-12T01:01:00Z',source_run_id:'example',requested_by:'fixture',
    latest_attempt:{state:'running'},attempt_count:1}]};
  let fail=false;
  await page.route('**/*',route=>{
    const path=new URL(route.request().url()).pathname;
    if(path==='/')return route.fulfill({contentType:'text/html',body:fs.readFileSync(root+'/storage')});
    if(path==='/assets/nct-session.js')return route.fulfill({contentType:'text/javascript',body:''});
    if(path==='/api/system/ingestion-status')return route.fulfill({json:intake});
    if(path==='/api/system/analysis-jobs'&&!fail)return route.fulfill({json:jobs});
    return route.fulfill({status:503,json:{detail:'Offline test'}});
  });
  await page.goto('https://fixture.invalid/');
  await page.locator('#jobRows .flow-active').waitFor({timeout:3500});
  assert.match(await page.locator('#ingestionRows').innerText(),/Your turn/);
  await page.locator('#jobRows summary').click();
  await page.evaluate(()=>refreshJobs());
  assert.equal(await page.locator('#jobRows details[open] summary:focus').count(),1);
  fail=true;
  await page.evaluate(()=>refreshJobs());
  assert.equal(await page.locator('#jobRows .flow-active').count(),0);
  assert.match(await page.locator('#jobStatus').textContent(),/last check/);
  fail=false;
  jobs.items[0].latest_attempt.state='completed';
  await page.locator('#jobRetry').click();
  await page.locator('#jobRows .flow-done').waitFor({timeout:3000});
  assert.deepEqual(errors,[]);
  console.log('Intake, saved work, focus retention and stale status passed');
 }finally{await browser.close()}
})().catch(error=>{console.error(error);process.exitCode=1});

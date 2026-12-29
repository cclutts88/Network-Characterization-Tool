// Offline fixtures from tests/render_novice_review.py. No device or Range access.
const {chromium}=require('playwright'), assert=require('node:assert/strict'), fs=require('node:fs');
const files={'/help/how-nct-works':'assigned-help','/settings/updates':'updates','/scans':'scans','/assets/nct-session.js':'session',
  '/assets/nct-scan-references.js':'references','/hostnames':'hostnames','/admin/users':'accounts'};
const origin='https://nct.invalid';
async function check(browser,width,preset,guideOpen){
  const page=await browser.newPage({viewport:{width,height:860}});
  page.setDefaultTimeout(5000);
  const errors=[],writes=[];
  let reads=0, fail=true, role='admin', diagnosis=0;
  const held=['scan_contact','passive_contact','device_contact','local_processing','storage_maintenance'];
  let pause={state:'diagnosis_required',held,recorded_at:'2026-12-01T10:00:00-06:00'};
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>{
    const r=route.request(), path=new URL(r.url()).pathname;
    const reply=(json,status=200)=>route.fulfill({json,status});
    if(r.method()!=='GET'){
      if(path==='/api/workspaces/shell-preferences')return reply({});
      writes.push(path);
      return reply({},403);
    }
    if(files[path])return route.fulfill({body:fs.readFileSync(process.argv[2]+'/'+files[path]),
      contentType:path.endsWith('.js')?'text/javascript':'text/html'});
    if(path==='/api/auth/me'){
      reads++;
      return fail?reply({},fail===401?401:503):reply({authentication_enabled:true,analyst:{role,username:'Training'},collection_pause:pause});
    }
    if(path==='/api/workspaces/shell-preferences')return reply({server_persistence:true,
      preference:{snapshot:{appearance:{preset},guide_enabled:true}}});
    if(path==='/api/system/scan-work-recovery'){
      diagnosis++;
      return reply({pause:pause&&{state:pause.state,scan_contact_paused:true},plan:{blockers:[]}});
    }
    return reply({items:[],groups:[],runs:[],rows:[],profiles:[]});
  });
  const toggle=page.locator('#nct-pause-toggle'), panel=page.locator('#nct-pause-details');
  const refresh=()=>page.evaluate(()=>document.dispatchEvent(new Event('nct:pause-refresh')));
  const shot=async suffix=>{if(process.env.out)await page.screenshot({path:process.env.out+'/'+width+'-'+preset+'-'+guideOpen+suffix+'.png'})};
  try{
    await page.goto(origin+'/settings/updates');
    await toggle.filter({hasText:'unavailable'}).waitFor();
    assert.equal(await page.innerText('#nct-account-status'),'Account status is temporarily unavailable');
    fail=false;
    await refresh();
    await toggle.filter({hasText:'Collection paused'}).waitFor();
    await page.locator('html[data-nct-theme="'+preset+'"]').waitFor();
    assert.match(await page.innerText('#nct-account-status'),/Training/);
    assert.equal(reads,2);
    const guide=page.locator('#nct-operator-guide');
    if(await guide.isVisible()!==guideOpen)await page.click('#nct-guide-toggle');
    await toggle.focus();await toggle.press('Enter');await panel.waitFor();
    await page.locator('#nct-pause-toggle[aria-expanded=true]').waitFor();
    if(guideOpen)await guide.filter({hasText:'Collection Pauses'}).waitFor();
    const text=await panel.innerText();
    for(const term of ['Unfinished work','Nmap scans','Arkime pulls','Device collections','Local processing','Storage maintenance','10:00:00-06:00','Active scans'])assert.ok(text.includes(term),term);
    for(const l of [panel,toggle]){
      assert.ok(await l.evaluate(e=>{
        const r=e.getBoundingClientRect();
        return r.left>=0&&r.right<=innerWidth&&r.bottom<=innerHeight&&r.top>=0&&e.scrollWidth<=e.clientWidth+1&&e.scrollHeight<=e.clientHeight+1&&e.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));
      }),await l.innerText());
    }
    await shot('-open');
    await page.keyboard.press('Escape');await panel.waitFor({state:'hidden'});
    assert.ok(await toggle.evaluate(e=>document.activeElement===e));
    await toggle.click();
    pause={state:'review_required',held:['storage_maintenance']};await refresh();
    await toggle.filter({hasText:'Background work paused'}).waitFor();
    assert.doesNotMatch(await panel.innerText(),/Arkime|Device collections/);
    assert.match(await panel.innerText(),/Not recorded/);
    fail=true;await refresh();await toggle.filter({hasText:'unavailable'}).waitFor();
    assert.doesNotMatch(await panel.innerText(),/Storage maintenance/);
    fail=false;role='individual';pause={state:'cancellation_review',held:[],cancellation_review:true};await refresh();
    await panel.filter({hasText:'Ask an administrator'}).waitFor();
    assert.equal(await panel.locator('a,button').count(),0);
    assert.equal(diagnosis,0);
    assert.ok(await page.locator('#nct-accounts-link').evaluate(el=>el.hidden));
    assert.equal(await page.getAttribute('#nct-account-status','title'),null);
    assert.match(await page.innerText('#nct-account-status'),/Account changed/);
    fail=401;await refresh();
    await page.locator('#nct-account-status').filter({hasText:'Not signed in'}).waitFor({state:'attached'});
    assert.equal(await page.getAttribute('#nct-account-status','title'),null);
    assert.ok(await page.locator('#nct-account-link').evaluate(el=>!el.hidden));
    fail=false;
    pause=null;await refresh();await toggle.waitFor({state:'hidden'});assert.ok(await panel.isHidden());
    assert.equal(reads,7);
    pause={state:'update_in_progress',held};
    await page.goto(origin+'/help/how-nct-works');
    await toggle.press('Space');await panel.filter({hasText:'Wait for an administrator'}).waitFor();
    assert.ok(await page.locator('#nct-tutorial-menu').evaluate(el=>el.hidden));
    assert.doesNotMatch(await panel.innerText(),/Finish Verify sign-in/);
    assert.match(await page.innerText('main'),/In the full workspace, open Guided Setup/);
    await page.keyboard.press('Escape');
    role='admin';
    await page.goto(origin+'/scans#queuePanel');
    await toggle.click();await panel.filter({hasText:'final restart'}).waitFor();
    await page.locator('#scanRecoveryStatus').filter({hasText:'Finish in Updates'}).waitFor();
    assert.equal(await page.locator('.recovery-host-command').count(),0);
    await page.keyboard.press('Escape');
    await page.click('#nct-account-toggle');await page.click('#nct-tutorial-menu');
    await page.locator('.nct-tutorial-topic summary').filter({hasText:'Mission setup and recovery'}).click();
    await page.locator('[data-track="collection_pause"] button').first().click();
    await page.locator('#scanRecoveryPanel.nct-tutorial-target').waitFor();
    await page.click('#nct-tutorial-next');await page.locator('#checkScanRecovery.nct-tutorial-target').waitFor();
    assert.deepEqual(writes,[]);assert.deepEqual(errors,[]);
    console.log('PASS',width,preset,guideOpen,'retry, partial, unavailable, limited, clear, update, tutorial');
  }catch(e){await shot('-error');console.error(errors,writes,reads,await page.locator('#nct-guide-name').allInnerTexts());throw e}
  finally{await page.close()}
}
(async()=>{
 const browser=await chromium.launch();
 try{
   for(const w of [900,1024,1600])for(const theme of ['graphite_soc','amber_crt'])
     for(const open of [true,false])await check(browser,w,theme,open);
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

// Run with the same offline fixtures as novice_review_browser.cjs.
const {chromium}=require('playwright');
const fs=require('node:fs'), assert=require('node:assert/strict');
const dir=process.argv[2], origin='https://nct.invalid';

async function check(browser,width,preset,role){
  const page=await browser.newPage({viewport:{width,height:920},serviceWorkers:'block'});
  const errors=[],writes=[],requests=[];
  const files={'/hostnames':'hostnames','/assets/nct-session.js':'session'};
  // Old account and browser sizes must not constrain either layout.
  let snapshot={appearance:{preset},guide_enabled:true,guide_dock:'bottom',guide_size:{width:555,height:180}},fail=false;
  if(role==='analyst')snapshot.guided_tutorials={version:1,enabled:true,panel_open:true,active_track:'mission_environment',tracks:{mission_environment:{step_id:'scope-description',completed:false}}};
  await page.addInitScript(()=>localStorage.setItem('nct-operator-guide-size-v1','{"width":555,"height":180}'));
  const ip='192.0.2.9',name='training.example.test';
  page.setDefaultTimeout(4500);
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>{
    const r=route.request(),url=new URL(r.url()),path=url.pathname;
    const reply=(json,status=200)=>route.fulfill({json,status});
    if(r.method()!=='GET'){
      if(path==='/api/workspaces/shell-preferences'&&r.method()==='PUT'){
        snapshot=r.postDataJSON().snapshot;
        return reply({});
      }
      writes.push(path);
      return reply({},403);
    }
    requests.push(path);
    if(files[path])return route.fulfill({body:fs.readFileSync(dir+'/'+files[path]),contentType:path.endsWith('.js')?'text/javascript':'text/html'});
    if(path==='/api/auth/me')return reply({authentication_enabled:true,analyst:{username:'Trainee',role}});
    if(path==='/api/workspaces/shell-preferences')return reply({server_persistence:true,preference:{snapshot}});
    if(path==='/api/hostnames/inventory')return fail?reply({},503):reply({scopes:[{scope_id:'training',label:'Training',active:true}]});
    if(path==='/api/hostnames/arkime-dns')return reply({records:[{ip,hostname:name,session_id:'session',sensor:'lab',ttl_seconds:60,evidence_url:'/source',parent_session_url:'/parent'}]});
    if(path==='/api/hostnames')return reply({rows:[],source_counts:{},row_count:0});
    return reply({});
  });
  const shot=async n=>{if(process.env.NCT_CAPTURE_DIR)await page.screenshot({path:process.env.NCT_CAPTURE_DIR+'/'+width+'-'+n+'.png'});};
  const open=async()=>{await page.click('#nct-account-toggle');await page.click('#nct-tutorial-menu');};
  const topic=page.locator('.nct-tutorial-topic').filter({has:page.locator('summary').filter({hasText:'Hostname evidence'})});
  const card=id=>topic.locator('[data-track="'+id+'"]');
  const step=async n=>{
    await page.locator('#nct-tutorial-progress').filter({hasText:'Step '+n+' of 4'}).waitFor();
    await page.locator('.nct-tutorial-target').first().waitFor();
    assert.ok((await page.innerText('#nct-tutorial-instruction')).length>20);
  };
  try{
    await page.goto(origin+'/hostnames#serverEvidence');
    await page.waitForFunction(()=>!!window.NCTShell);
    const guide=page.locator('#nct-operator-guide');
    if(!await guide.isVisible())await page.locator('#nct-guide-toggle').click();
    const dock=page.locator('#nct-guide-dock'),toggle=page.locator('#nct-guide-toggle');
    const pin=page.locator('#nct-guide-pin');
    assert.equal(await page.locator('#nct-guide-size-reset,#nct-guide-resize').count(),0);
    for(const [w,h] of [[1366,920],[1920,1080],[1101,720],[1024,920],[900,920],[width,920]]){
      await page.setViewportSize({width:w,height:h});
      if(w>1100){
        await guide.locator('#nct-guide-toggle').waitFor();
        assert.ok(await dock.isHidden());
        assert.match(await toggle.getAttribute('aria-label'),/Close/);
        const box=await guide.boundingBox(),header=await page.locator('body>header').boundingBox();
        assert.ok(Math.abs(box.y-header.height-14)<=1&&Math.abs(h-box.y-box.height-14)<=1,JSON.stringify({box,header}));
        assert.equal(box.width,350);
        const main=await page.locator('body>main').boundingBox();
        assert.ok(main.x+main.width<=box.x);
        await pin.click();
        assert.equal(await pin.getAttribute('aria-pressed'),'true');
        await page.keyboard.press('Alt+p');
        assert.equal(await pin.getAttribute('aria-pressed'),'false');
        if(w===1366)await shot('side');
        await toggle.click();
        assert.ok(await guide.isHidden());
        assert.ok(await toggle.evaluate(el=>el===document.activeElement));
        await toggle.press('Enter');
        await guide.locator('#nct-guide-toggle').waitFor();
      }else{
        await page.locator('body>header #nct-guide-toggle').waitFor();
        await dock.waitFor();
        for(const position of ['bottom','top']){
          assert.equal(await guide.getAttribute('data-dock'),position);
          const pane=await guide.boundingBox(),main=await page.locator('body>main').boundingBox();
          assert.ok(position==='top'?pane.y+pane.height<=main.y:main.y+main.height<=pane.y);
          await dock.click();
        }
      }
    }
    const detail=page.locator('#nct-guide-notes details').filter({hasText:'Empty exports'});
    await detail.locator('summary').waitFor({state:'visible'});
    await detail.locator('summary').press('Enter');
    await detail.locator('p').waitFor({state:'visible'});
    assert.ok(await detail.evaluate(el=>el.querySelector('p').textContent===el.sourcePanel.dataset.guideNote));
    const body=guide.locator('.nct-guide-body');
    await body.evaluate(el=>el.scrollTop=el.scrollHeight);
    await page.goto(origin+'/hostnames#operatorImport');
    await detail.waitFor({state:'detached'});
    assert.equal(await body.evaluate(el=>el.scrollTop),0);
    await page.locator('#nct-account-status').filter({hasText:role}).waitFor({state:'attached'});
    await open();
    assert.equal(await page.getAttribute('html','data-nct-theme'),preset);
    assert.equal(await page.locator('#nct-account-menu a[href="/settings/system-health"]').evaluate(e=>e.hidden),role!=='admin');
    if(role==='analyst'){
      assert.equal(await page.locator('body.nct-tutorial-active').count(),0);
      assert.equal(await page.getByText('Prepare the Mission Environment',{exact:true}).count(),0);
    }
    assert.equal(await page.locator('.nct-tutorial-topic').count(),role==='admin'?8:7);
    assert.equal(await page.locator('.nct-tutorial-track').count(),role==='admin'?34:28);
    assert.equal(await page.locator('.nct-tutorial-track:visible').count(),0);
    await shot('topics');
    const summary=topic.locator('summary');
    await summary.press('Enter');
    assert.equal(await topic.locator('article:visible').count(),4);
    await shot('names');
    await summary.press('Space');
    assert.equal(await topic.locator('article:visible').count(),0);
    await summary.click();
    assert.ok(await page.locator('.nct-tutorial-center-card').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    for(const id of ['hostname_upload','hostname_server']){
      await card(id).getByText('Start tutorial').click();
      await step(1);await page.click('#nct-tutorial-next');await step(2);
      await page.click('#nct-tutorial-exit');
      await open();
      await card(id).getByText('Resume tutorial').click();
      await step(2);
      assert.equal(await page.locator('.nct-tutorial-target-label:visible').count(),0);
      await shot(id);
      for(const n of [3,4]){await page.click('#nct-tutorial-next');await step(n);}
      await page.locator('#hostnameInventoryLegacy[open] #search.nct-tutorial-target').waitFor();
      await page.click('#nct-tutorial-exit');
      await open();
      await card(id).getByText('Restart',{exact:true}).click();
      await card(id).getByText('Confirm restart').click();
      await card(id).getByText('Start tutorial').waitFor();
    }
    await page.click('#nct-tutorial-disable');
    assert.equal(await card('hostname_upload').locator('button').isDisabled(),true);
    await page.click('#nct-tutorial-disable');
    await page.keyboard.press('Escape');
    assert.equal(await page.evaluate(()=>document.activeElement.id),'nct-account-toggle');
    fail=true;
    await page.goto(origin+'/hostnames?scope=training#arkimeDnsEvidence');
    await page.locator('#arkimeDnsReviewStatus').filter({hasText:'could not be loaded'}).waitFor();
    fail=false;await page.reload();
    await page.locator('#arkimeDnsRows').filter({hasText:name}).waitFor();
    assert.equal(await page.inputValue('#arkimeDnsScope'),'training');
    assert.equal(await page.locator('#arkimeDnsRows a[href="/parent"]').count(),1);
    if(width===1366){
      await page.locator('#arkimeDnsScope').focus();
      await page.locator('#nct-operator-guide').filter({hasText:'reopen the saved link'}).waitFor();
      await page.locator('#arkimeDnsEvidence h2').hover();
      await page.locator('#nct-operator-guide').filter({hasText:'Open parent Sessions record'}).waitFor();
      await shot('context');
    }
    assert.ok(!requests.includes('/api/network-scopes'));
    assert.deepEqual(writes,[]);assert.deepEqual(errors,[]);
    console.log('PASS topics, keyboard, progress, restart, DNS failure and reload',role,width,preset);
  }catch(e){await shot('error');console.error(errors,writes,page.url());throw e;}
  finally{await page.close();}
}
(async()=>{
  const browser=await chromium.launch();
  try{
    for(const row of [[900,'amber_crt','analyst'],[1024,'graphite_soc','admin'],[1366,'graphite_soc','analyst']])await check(browser,...row);
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});

// Run after render_novice_review.py. Synthetic hosts, no external access.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const fixture=name=>fs.readFileSync(process.argv[2]+'/'+name);
async function exercise(browser,scenario,width,guide,preset){
  const page=await browser.newPage({viewport:{width,height:width===1920?903:900}});
  page.setDefaultTimeout(11000);
  let launches=0,probes=0;
  const errors=[],writes=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url()),path=url.pathname;
    if(req.method()!=='GET')writes.push(req.method()+' '+path);
    if(path==='/settings/updates')return route.fulfill({contentType:'text/html',body:fixture('updates')});
    if(path==='/assets/nct-session.js')return route.fulfill({contentType:'application/javascript',body:fixture('session')});
    if(path==='/api/auth/me')return route.fulfill({json:{authentication_enabled:false}});
    if(path==='/api/workspaces/shell-preferences')
      return route.fulfill({json:{server_persistence:true,preference:{snapshot:{guide_enabled:guide,appearance:{preset}}}}});
    if(path==='/api/updates/launch'){
      launches++;
      if(scenario==='denied')return route.fulfill({status:403,json:{detail:'Access denied'}});
      return route.fulfill({json:{url:scenario==='invalid'?'http://nct.invalid:8446/#handoff=unsafe':'https://nct.invalid:8446/#handoff=code'+launches}});
    }
    if(path==='/health'){
      probes++;
      assert.equal(url.href,'https://nct.invalid:8446/health');
      assert.equal(req.headers().cookie,undefined);
      assert.equal(req.headers().referer,undefined);
      if(scenario==='offline'||(scenario==='retry'&&probes===1))return route.abort('connectionrefused');
      return route.fulfill({headers:{'X-Content-Type-Options':'nosniff'},json:{status:'ready'}});
    }
    if(path==='/')return route.fulfill({contentType:'text/html',body:'<p>Opened</p>'});
    return route.fulfill({json:{}});
  });
  await page.context().addCookies([{name:'test',value:'private',url:'https://nct.invalid/'}]);
  await page.goto('https://nct.invalid/settings/updates');
  const button=page.locator('#openRecovery');
  await button.click();
  if(['ready','retry'].includes(scenario)){
    await page.getByText('Opened').waitFor();
    const fields=new URLSearchParams(new URL(page.url()).hash.slice(1));
    assert.equal(fields.get('handoff'),'code'+launches);
    assert.ok(JSON.parse(fields.get('palette'))['--bg']);
  }else{
    await page.locator('#openRecovery:enabled').waitFor();
    assert.ok(await page.locator('#launchProgress').isHidden());
    assert.match(await page.locator('#updateStatus').innerText(),{denied:/Access denied/,invalid:/invalid launch/,offline:/Cannot reach/}[scenario]);
  }
  assert.equal(launches,['offline','retry'].includes(scenario)?2:1);
  assert.equal(probes,['denied','invalid'].includes(scenario)?0:launches);
  assert.deepEqual(writes,Array(launches).fill('POST /api/updates/launch'));
  assert.deepEqual(errors,[]);
  await page.close();
  console.log('Recovery',scenario,width,guide,preset,'passed');
}
(async()=>{
  const browser=await chromium.launch({headless:true});
  try{
    for(const [width,guide,preset] of [[1920,true,'graphite_soc'],[1024,false,'amber_crt']])
      await Promise.all(['ready','retry','offline','invalid','denied'].map(s=>exercise(browser,s,width,guide,preset)));
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

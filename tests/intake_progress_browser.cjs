// Render with render_novice_review.py. All requests use synthetic responses.
const {chromium}=require('playwright');
const fs=require('node:fs');
const assert=require('node:assert/strict');
const root=process.argv[2]||'/fixture';
const pages={'/analysis':'analysis','/device-config':'configuration','/assets/nct-session.js':'session',
  '/assets/nct-scan-references.js':'references'};
(async()=>{
 const browser=await chromium.launch();
 try{
  for(const [width,guide] of [[1920,true],[1920,false],[1024,true]]){
   for(const xml of [true,false]){
    const page=await browser.newPage({viewport:{width,height:width===1920?1024:900},reducedMotion:guide?'reduce':'no-preference'});
    page.setDefaultTimeout(6000);
    const errors=[],uploads=[];
    page.on('pageerror',e=>errors.push(e.message));
    const api=xml?'/api/import':'/api/device-configs/upload';
    // Routing pauses the request before Chromium transmits any bytes.
    // Drive progress events on the real XHR while its response is withheld.
    await page.addInitScript(path=>{
      window.savedFiles=[];
      window.addEventListener('nct:file-retained',e=>window.savedFiles.push(e.detail));
      const open=XMLHttpRequest.prototype.open;
      XMLHttpRequest.prototype.open=function(method,url,...rest){
        if(url===path)window.testTransfer=this.upload;
        return open.call(this,method,url,...rest);
      };
    },api);
    const success=xml?{analysis:{host_count:0,hosts:[]},sha256:'a'.repeat(64),artifact_observation_id:'obs'}:
      {run_id:'result',vendor:'Example',device_type:'Router',device_address:'192.0.2.4',completed_at:'2026-01-01',artifacts:[]};
    await page.route('**/*',async route=>{
      const path=new URL(route.request().url()).pathname;
      if(pages[path])return route.fulfill({contentType:path.endsWith('.js')?'application/javascript':'text/html',
        body:fs.readFileSync(root+'/'+pages[path])});
      if(path===api){uploads.push(route);return}
      const responses={
        '/api/auth/me':{authentication_enabled:false},
        '/api/workspaces/shell-preferences':{server_persistence:true,preference:{snapshot:{guide_enabled:guide}}},
        '/api/nmap-assignment-scopes':[], '/api/nmap-observations/assignments':[],
        '/api/device-configs':[], '/api/scan-runs-grouped':[]
      };
      return route.fulfill({json:responses[path]||{items:[],rows:[],groups:[],scopes:[],assignments:[]}});
    });
    await page.goto('https://nct.invalid'+(xml?'/analysis#xmlImport':'/device-config#configurationUpload'));
    await page.waitForFunction(()=>!document.documentElement.classList.contains('nct-shell-loading'));
    const file=page.locator(xml?'#xmlFile':'#uploadFile'),button=page.locator(xml?'#xmlSubmit':'#uploadResult');
    const panel=page.locator('#intakeProgress');
    await file.setInputFiles({name:xml?'test.xml':'test.txt',mimeType:xml?'application/xml':'text/plain',buffer:Buffer.from(xml?'<nmaprun/>':'fixture')});
    if(!xml){
      await page.locator('#uploadAddress.flow-target').waitFor();
      await page.fill('#uploadAddress','192.0.2.4');
    }
    assert.match(await panel.innerText(),/Your turn/);
    assert.ok(await button.evaluate(e=>e.classList.contains('flow-target')));
    for(const [i,outcome] of ['disconnect','reject','incomplete','success'].entries()){
      const accepted=outcome==='success';
      const sent=page.waitForRequest(r=>r.url().endsWith(api));
      await button.click();
      const request=await sent;
      assert.match(request.headers()['content-type'],/multipart\/form-data/);
      const progress=(loaded,total)=>page.evaluate(([loaded,total])=>{
        window.testTransfer.dispatchEvent(new ProgressEvent('progress',{lengthComputable:true,loaded,total}));
      },[loaded,total]);
      await progress(37,100);
      assert.match(await panel.innerText(),/37% uploaded/);
      await progress(102,100);
      assert.ok(await page.locator('#intakeMeter').isHidden());
      if(outcome==='disconnect'){
        await uploads.at(-1).abort();
        await panel.locator('li:nth-child(2).flow-issue').waitFor();
        await progress(100,100);
        assert.equal(await panel.locator('.flow-active').count(),0);
        assert.ok(await button.isEnabled()&&await file.isEnabled());
        continue;
      }
      await progress(100,100);
      await panel.getByText(/File sent/).waitFor();
      assert.equal(uploads.length,i+1);
      assert.ok(await file.isDisabled()&&await button.isDisabled());
      assert.equal(await panel.locator('.flow-active').count(),1);
      assert.ok(await page.locator('#intakeMeter').isHidden());
      assert.ok(await panel.evaluate(e=>e.scrollWidth<=e.clientWidth+1));
      if(guide)assert.equal(await panel.locator('.flow-active').evaluate(e=>getComputedStyle(e,'::before').animationName),'none');
      await uploads.at(-1).fulfill(accepted?{json:success}:outcome==='incomplete'?{json:{}}:{status:422,json:{detail:'File rejected'}});
      await panel.locator(accepted?'.flow-done:last-child':'.flow-issue').waitFor();
      assert.ok(await button.isEnabled()&&await file.isEnabled());
      assert.equal(await panel.locator('.flow-active').count(),0);
      assert.equal(await panel.locator('.flow-done').count(),accepted?3:2);
      assert.deepEqual(await page.evaluate(()=>window.savedFiles),accepted?[api]:[]);
    }
    assert.match(await page.innerText(xml?'#xmlStatus':'#uploadResultStatus'),xml?/Original retained/:/Uploaded test.txt/);
    assert.deepEqual(errors,[]);
    console.log({width,guide,api,requests:uploads.length});
    await page.close();
   }
  }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

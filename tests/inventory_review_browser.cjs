// Use the analysis, references and session outputs from render_novice_review.py.
// A fresh browser context intercepts every request, including assets and writes.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const dir=process.argv[2];
async function exercise(browser,width,preset,guide,role){
  const page=await browser.newPage({viewport:{width,height:950},serviceWorkers:'block'});
  page.setDefaultTimeout(5000);
  const errors=[],writes=[];
  page.on('pageerror',e=>errors.push(e.message));
  const ip='192.0.2.1',scope_id='lab',scope_label='Training';
  const current={Hostname:'router',Services:'443/tcp https',MAC:'02:00:00:00:00:01'};
  const r={token:'a'.repeat(64),scope:scope_label,state:'Pending',actions:['approve','verify','hold'],current};
  const host={ip,scope_id,scope_label,hostname:'router',mac:current.MAC,inventory_review:r,
    services:[{port:443,protocol:'tcp',service:'https'}]};
  const result='b'.repeat(32),urlBase='/api/device-configs/mass-results/'+result;
  r.mass_results=[{run_id:result,batch:'Training',complete:true}];
  let published=0;
  const files={'/analysis':'analysis','/assets/nct-session.js':'session','/assets/nct-scan-references.js':'references'};
  let reads=0,extra=[];
  await page.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url()),path=url.pathname;
    if(files[path])return route.fulfill({body:fs.readFileSync(dir+'/'+files[path]),contentType:path==='/analysis'?'text/html':'application/javascript'});
    if(path==='/api/auth/me')return route.fulfill({json:{authentication_enabled:true,analyst:{role,username:'Analyst'}}});
    if(path==='/api/workspaces/shell-preferences')return route.fulfill({json:{server_persistence:true,preference:{snapshot:{guide_enabled:guide,appearance:{preset}}}}});
    if(path==='/api/analysis/network/page'){
      reads++;
      assert.equal(url.searchParams.get('reviews'),'true');
      return route.fulfill({json:{source_revision:'a'.repeat(64),network_scopes:[{scope_id,label:scope_label}],
        hosts:[host,...extra],pagination:{limit:25,total:1+extra.length,offset:0},host_count:1+extra.length}});
    }
    if(path===urlBase)return route.fulfill({json:{
      run_id:result,batch:'Training',address:ip,scope:scope_label,token:'c'.repeat(64),eligible:true,
      original_roles:['router'],choices:['router'],identity:{platform:'VyOS',indicators:{router:'Routing'}},
      files:['router-config.txt'],detail:'Confirm the role.'}});
    if(path===urlBase+'/publish'){
      assert.equal(req.method(),'POST');
      assert.deepEqual(req.postDataJSON(),{token:'c'.repeat(64),roles:['router'],reason:'',confirm_unknown:true});
      if(++published===1)return route.fulfill({status:409,json:{detail:'Evidence changed. Reopen the result.'}});
      delete r.mass_results;
      return route.fulfill({json:{published:true}});
    }
    if(path==='/api/analysis/network/review'){
      const body=req.postDataJSON();
      writes.push(body.action);
      assert.equal(body.ip,ip);
      assert.equal(body.scope_id,scope_id);
      if(body.action==='approve'){r.scannable=true;r.actions=['withdraw','verify','hold']}
      if(body.action==='verify'){r.state='Verified';r.good={name:body.name,summary:{...current},actor:'Analyst'}}
      if(body.action==='hold'){r.state='On hold';r.actions=['withdraw','verify']}
      if(body.action==='withdraw'){r.scannable=false;r.actions=['verify']}
      return route.fulfill({json:{action:body.action}});
    }
    return route.fulfill({json:{}});
  });
  try{
    await page.goto('https://nct.invalid/analysis?inventoryScope=lab#networkOverview');
    const row=page.locator('.network-host-row').first();
    await row.waitFor();
    assert.equal(await page.locator('html').getAttribute('data-nct-theme'),preset);
    assert.equal(await page.locator('#nct-guide-description').isVisible(),guide);
    const action=key=>row.locator('[data-review="'+key+'"]');
    if(role==='viewer'){assert.equal(await row.locator('[data-review],[data-result]').count(),0);return}
    if(guide){
      await page.focus('#inventoryLive');
      await page.locator('#nct-guide-description').filter({hasText:'retained evidence every 30 seconds'}).waitFor();
    }
    const open=row.getByRole('button',{name:'Review result'});
    const expanded=page.locator('#networkHostRows .network-host-row + tr#massReview');
    const submit=expanded.getByRole('button',{name:'Approve and publish'});
    await open.click();
    await submit.waitFor();
    assert.equal(await open.evaluate(b=>b.closest('td').cellIndex),0);
    assert.ok(await expanded.evaluate(tr=>{
      const view=tr.closest('.table-wrap').getBoundingClientRect();
      return Array.from(tr.querySelectorAll('form,button,input,a')).every(el=>{
        const r=el.getBoundingClientRect();
        return r.left>=view.left-1 && r.right<=view.right+1;
      });
    }));
    assert.equal(await expanded.locator('table').count(),0);
    assert.equal(await expanded.locator('a').getAttribute('href'),urlBase+'/files/router-config.txt');
    const before=reads;
    await page.evaluate(()=>{document.activeElement.blur();return refreshInventory()});
    assert.equal(reads,before);
    await submit.click();
    assert.equal(published,0);
    await expanded.locator('[name=unknown]').check();
    await submit.click();
    await expanded.getByText('Evidence changed. Reopen the result.').waitFor();
    await expanded.getByText('Close review').click();
    await open.click();
    await expanded.locator('[name=unknown]').check();
    await submit.click();
    await open.waitFor({state:'detached'});
    await page.getByText('Approved and published',{exact:false}).waitFor();
    assert.equal(published,2);
    extra=[{...host,ip:'192.0.2.9',inventory_review:{...r,actions:[],reason:'Excluded by Global No-Strike.'}}];
    await page.evaluate(()=>{document.activeElement.blur();return refreshInventory()});
    await page.getByText('Excluded by Global No-Strike.').waitFor();
    assert.equal(await page.locator('.inventory-target').count(),1);
    await action('approve').click();
    await action('withdraw').waitFor();
    await action('verify').click();
    await page.fill('#reviewName','East <edge>');
    await page.click('#reviewForm button[type=submit]');
    assert.deepEqual(writes,['approve']);
    await page.check('#reviewScope');
    await page.click('#reviewForm button[type=submit]');
    await row.getByText('Last verified name · East <edge>').waitFor();
    assert.equal(await row.locator('edge').count(),0);
    current.Services='22/tcp ssh';
    r.state='Changed';r.scannable=false;
    await page.click('#inventoryReload');
    await row.getByText('Changed',{exact:true}).waitFor();
    await action('verify').click();
    const comparison=await page.innerText('#reviewFields');
    assert.match(comparison,/443\/tcp/);
    assert.match(comparison,/22\/tcp/);
    const count=reads;
    await page.evaluate(()=>refreshInventory());
    assert.equal(reads,count);
    assert.ok(await page.locator('#hostReview').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
    await page.click('#reviewHold');
    await row.getByText('On hold',{exact:true}).waitFor();
    await action('withdraw').click();
    await action('withdraw').waitFor({state:'detached'});
    assert.deepEqual(writes,['approve','verify','hold','withdraw']);
    assert.equal(await page.inputValue('#networkScopeFilter'),'lab');
    assert.ok(await row.evaluate(tr=>Array.from(tr.cells).every((td,i)=>{
      const head=tr.closest('table').tHead.rows[0].cells[i];
      return getComputedStyle(tr).display==='grid'?td.dataset.label===head.textContent:(
        Math.abs(td.getBoundingClientRect().left-head.getBoundingClientRect().left)<1);
    })));
    assert.deepEqual(errors,[]);
    console.log('PASS',width,preset,guide,role);
  }catch(e){console.error(errors);throw e}
  finally{await page.close()}
}
(async()=>{
  const browser=await chromium.launch({headless:true,channel:process.env.NCT_BROWSER_CHANNEL||undefined});
  try{
    await exercise(browser,1680,'graphite_soc',false,'analyst');
    await exercise(browser,1024,'amber_crt',true,'admin');
    await exercise(browser,900,'graphite_soc',true,'analyst');
    await exercise(browser,1024,'graphite_soc',false,'viewer');
    console.log('PASS viewer read-only');
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

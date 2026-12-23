// Exercise the real review panel in isolation. Intercept every request.
const {chromium}=require('playwright'), assert=require('node:assert/strict');
const fs=require('node:fs'),dir=process.argv[2]; // Optional render_novice_review.py output
const source=fs.readFileSync('app/device_review_ui.py','utf8');
const [panel,script]=[...source.matchAll(/REVIEW_\w+ = r\x27{3}([\s\S]*?)\x27{3}/g)].map(x=>x[1]);
async function run(browser,width,preset,guide){
  const page=await browser.newPage({viewport:{width,height:850},serviceWorkers:'block'});
  page.setDefaultTimeout(4000);
  const writes=[],errors=[];
  page.on('pageerror',e=>{console.error(e.stack);errors.push(e.message)});
  let mode='valid';
  const a={family:'VyOS',platform:'VyOS',make:null,model:null,indicators:{router:'Routing configuration'},
    token:'f'.repeat(64),choices:['firewall','router'],bound:true};
  const row={name:'Edge',address:'192.0.2.1',status:'known',reports:[{kind:'Collection',source:{run:'r',reporter:'Edge'},
    roles:['router'],platform:['VyOS']}],reason:'Local',profiles:[],platforms:['VyOS'],assessment:a};
  await page.route('**/*',async route=>{
    const r=route.request(),path=new URL(r.url()).pathname;
    if(dir&&path==='/device-config')return route.fulfill({contentType:'text/html',body:fs.readFileSync(dir+'/configuration')});
    if(dir&&path==='/assets/nct-session.js')return route.fulfill({contentType:'application/javascript',body:fs.readFileSync(dir+'/session')});
    if(dir&&path==='/api/auth/me')return route.fulfill({json:{authentication_enabled:true,analyst:{role:'analyst',username:'Alex'},active_collection:{enabled:false}}});
    if(dir&&path==='/api/workspaces/shell-preferences')return route.fulfill({json:{server_persistence:true,preference:{snapshot:{guide_enabled:guide,appearance:{preset}}}}});
    if(dir&&path!=='/api/device-configs/review-queue'&&r.method()==='GET')return route.fulfill({json:[]});
    if(path==='/')return route.fulfill({contentType:'text/html',body:'<!doctype html><meta charset="utf-8">'+panel+
      '<select id="reviewAccount"></select><div id="planPanel"></div><button id="planBack"></button><script>const $=id=>document.getElementById(id),currentAnalystRole="analyst",activeCollectionEnabled=false;'+
      script+'; $("deviceReview").hidden=false;deviceReview.refresh()</script>'});
    if(path!=='/api/device-configs/review-queue'){errors.push(path);return route.abort()}
    if(r.method()==='POST'){
      writes.push(r.postDataJSON());
      if(mode==='stale')return route.fulfill({status:409,json:{}});
      a.decision={...writes.at(-1),revision:1,actor:'Alex',time:'Today',previous:['router']};
    }
    return route.fulfill({json:{scope:'Training',enabled:true,rows:[row],warnings:[]}});
  });
  await page.goto('https://fixture.invalid/'+(dir?'device-config#collectionPlan':''));
  const details=page.locator('.review-toggle'),save=page.getByText('Save classification',{exact:true});
  await details.click();
  if(dir){
    assert.equal(await page.locator('html').getAttribute('data-nct-theme'),preset);
    assert.equal(await page.locator('#nct-guide-description').isVisible(),guide);
    assert.ok(await page.locator('#deviceReview').evaluate(e=>e.scrollWidth<=e.clientWidth+1));
  }
  const info=page.locator('.review-info');
  assert.match(await info.innerText(),/Model: Unknown/);
  await save.click();assert.equal(writes.length,0);
  await page.getByLabel(/I confirm/).check();
  assert.match(await info.innerText(),/Template family for review/);
  await page.getByLabel('firewall',{exact:true}).check();
  assert.match(await info.innerText(),/Roles differ/);
  await page.getByLabel(/Reason for this/).fill('Confirmed on asset sheet');
  await save.click();await page.getByText(/Classification saved for/).waitFor();
  assert.deepEqual(writes[0].roles,['firewall','router']);
  await details.click();assert.match(await info.innerText(),/Saved by Alex/);
  mode='stale';await page.getByLabel(/I confirm/).check();
  await page.getByLabel(/Reason for this/).fill('New review');await save.click();
  await page.getByText(/Evidence or review changed/).waitFor();
  assert.equal(writes[1].revision,1);
  a.choices.push('switch');await page.click('#reviewReload');
  await page.getByText(/Evidence or review changed/).waitFor({state:'hidden'});await details.click();
  await page.getByLabel('switch',{exact:true}).check();
  assert.match(await info.innerText(),/No combined switch template/);
  delete a.token;row.status='blocked';row.reason='No-Strike';
  await page.click('#reviewReload');await page.locator('.review-row').getByText('No-Strike').waitFor();
  await details.click();assert.equal(await save.count(),0);
  assert.deepEqual(errors,[]);assert.equal(writes.length,2);
  console.log('PASS identity review, correction, stale decision and blocked IP',width,preset,guide);
  await page.close();
}
(async()=>{const b=await chromium.launch({channel:process.env.NCT_BROWSER_CHANNEL||'chrome'});
  try{for(const [width,preset] of [[1366,'graphite_soc'],[1920,'amber_crt']])
    for(const guide of (dir?[true,false]:[false]))await run(b,width,preset,guide)}finally{await b.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

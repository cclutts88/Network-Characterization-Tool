// node tests/access_browser.cjs [python executable and options]. No external traffic.
const {chromium}=require('playwright'),assert=require('node:assert/strict');
const args=process.argv.slice(2);
const proc=require('node:child_process').spawn(args.shift()||'python',[...args,'tests/access_browser_fixture.py'],{stdio:['pipe','pipe','inherit']});
const replies=require('node:readline').createInterface({input:proc.stdout})[Symbol.asyncIterator]();
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
  const page=await browser.newPage(),errors=[];
  let user='lead';
  page.setDefaultTimeout(6000);
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url());
   assert.equal(url.origin,'https://nct.invalid');
   proc.stdin.write(JSON.stringify({user,path:url.pathname+url.search,method:req.method(),data:req.postData()})+'\n');
   const response=JSON.parse((await replies.next()).value);
   if(response.status!==200)console.error(response.status,url.pathname,response.body.slice(0,150));
   await route.fulfill(response)
  });
  const click=name=>page.getByRole('button',{name,exact:true}).click();
  const part=i=>page.locator('[data-part="'+i+'"]');
  const mark=async(i,on=true)=>part(i).getByText(on?'Grant all in this section':'Clear section').click();
  await page.goto('https://nct.invalid/access?user=alex');
  await page.locator('#scope').selectOption({label:'Training'});
  await click('Saved accounts');
  await click('Enroll');
  await page.locator('input[type=password]').fill(require('crypto').randomBytes(20).toString('hex'));
  await page.locator('#submit').click();
  await page.getByText('Enrolled · eligible').waitFor();
  await click('Permissions');
  await mark(0);
  await mark(2);
  assert.equal(await part(5).locator('input:checked').count(),0);
  await mark(5);await mark(3);await mark(3,false);
  assert.equal(await part(2).locator('input:checked').count(),3);
  await page.locator('#reason').fill('Training');
  for(const width of [900,1024,1366]){
   await page.setViewportSize({width,height:900});
   for(const colorScheme of ['dark','light']){
    await page.emulateMedia({colorScheme});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    assert.deepEqual(await page.evaluate(()=>[...document.querySelectorAll('button,select,.count')].filter(el=>el.offsetWidth&&el.scrollWidth>el.clientWidth+2).map(e=>e.innerText)),[]);
    if(process.env.NCT_VIEW_DIR)await page.screenshot({path:process.env.NCT_VIEW_DIR+'/'+width+'-'+colorScheme+'.png',fullPage:true});
   }
  }
  await click('Review changes');await click('Cancel');await click('Review changes');await click('Apply changes');
  await page.getByText('Access updated for alex.').waitFor();
  await page.locator('#scope').selectOption({label:'Restricted'});
  await page.getByText('No eligible accounts.',{exact:false}).waitFor();
  assert.equal(await page.locator('[data-id]:checked').count(),0);
  user='alex';await page.goto('https://nct.invalid/access');
  await click('Device Collections');
  assert.equal(await page.locator('#scope option').count(),1);
  assert.equal(await page.getByText('Saved accounts',{exact:true}).count(),0);
  await page.locator('[data-account]').check();
  await page.locator('#purpose').fill('Training');await click('Review plan');
  await page.getByText('Verify your NCT account').waitFor();await click('Cancel');
  assert.deepEqual(errors,[]);
  console.log('PASS: saved account, section toggles, review, assigned scope, locked plan and cancellation, six layouts');
 }finally{proc.stdin.end();await browser.close()}
})().catch(e=>{console.error(e);proc.stdin.end();process.exitCode=1});

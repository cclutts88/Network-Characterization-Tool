// Offline design review. Real NCT endpoints, sessions and command previews are out of scope.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=fs.readFileSync(require('node:path').join(__dirname,'../docs/device-identification-review.html'),'utf8');
async function exercise(browser,width,colorScheme){
  const page=await browser.newPage({viewport:{width,height:900},colorScheme,serviceWorkers:'block'});
  const errors=[],requests=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.route('**/*',route=>{requests.push(route.request().url());return route.abort()});
  await page.setContent(html);
  page.setDefaultTimeout(2500);
  const text=id=>page.innerText('#'+id);
  const select=async label=>{
    await page.selectOption('#cases',{label});
    assert.equal(await text('outcome'),'');
    assert.equal(await page.locator('#evidence').evaluate(e=>e.open),false);
    await page.click('summary');
    assert.match(await text('source'),/Training East/);
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  };
  await select('Known router');
  assert.match(await text('facts'),/VyOS/);
  assert.match(await text('plan'),/East v3/);
  assert.ok(await page.isVisible('#preview'));
  assert.ok(await page.isHidden('#commit'));
  await page.click('a[href="#sample-R08"]');
  assert.match(await text('sample-R08'),/Forwarding/);
  await page.click('#next');
  assert.match(await text('outcome'),/No SSH session/);
  assert.match(await text('result'),/Attempt passed · Pending ingestion/);
  assert.match(await text('publication'),/Waiting for analyst/);
  await page.selectOption('#role','Router + Firewall');
  await page.click('#commit');
  assert.match(await text('outcome'),/Sample committed by Lee · Router \+ Firewall/);
  assert.match(await text('publication'),/Committed · 14:43 UTC · Lee · Router \+ Firewall/);
  assert.equal(await text('original'),'Observed roles · Router');
  assert.ok(await page.isDisabled('#commit'));
  await page.click('#reset');
  assert.equal(await text('outcome'),'');
  await select('Virtual firewall');
  assert.match(await text('facts'),/Router \+ Firewall/);
  assert.equal(await text('plan'),'');
  await page.click('#next');
  assert.match(await text('plan'),/pfSense/);
  assert.match(await text('outcome'),/Hardware remains Unknown/);
  assert.ok(await page.isHidden('#receipt'));
  await page.click('#next');
  assert.equal(await page.inputValue('#role'),'Router + Firewall');
  await select('Capture interrupted');
  await page.click('#next');
  assert.match(await text('result'),/Attempt failed · Accountability incomplete · Ingestion blocked/);
  assert.ok(await page.isHidden('#commit'));
  for(const [label,expected] of [
    ['Neighbor report',/Edge East reported Access West/],
    ['Unknown host',/Training West was excluded/],
    ['Profile conflict',/last verified chassis/],
    ['Multiple roles',/cannot represent this combination/],
    ['Unavailable evidence',/withheld/],
    ['Excluded host',/Global No-Strike/],
  ]){
    await select(label);
    assert.match(await text('source'),expected);
    assert.ok(await page.isHidden('#next'));
    assert.ok(await page.isHidden('#receipt'));
    if(['Unavailable evidence','Excluded host'].includes(label))assert.equal(await page.locator('#source a').count(),0);
    assert.doesNotMatch(await text('plan'),/East v3|Gateway v2/);
  }
  assert.deepEqual(errors,[]);
  assert.deepEqual(requests,[]);
  await page.close();
  console.log('PASS',width,colorScheme,'9 cases, log, correction, blocked ingestion, reset, no requests');
}
(async()=>{
  const browser=await chromium.launch({headless:true,channel:process.env.NCT_BROWSER_CHANNEL||undefined});
  try{await exercise(browser,1366,'dark');await exercise(browser,375,'light')}
  finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

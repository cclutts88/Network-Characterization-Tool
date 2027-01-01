// node tests/access_browser.cjs [python executable and options]. No external traffic.
const {chromium}=require('playwright'),assert=require('node:assert/strict');
const args=process.argv.slice(2);
const proc=require('node:child_process').spawn(args.shift()||'python',[...args,'tests/access_browser_fixture.py'],{stdio:['pipe','pipe','inherit']});
const replies=require('node:readline').createInterface({input:proc.stdout})[Symbol.asyncIterator]();
(async()=>{
 // Chrome can send native downloads outside Playwright's page routing.
 // Catch those attempts on loopback and refuse them without any external contact.
 let confirmAttempt;
 const attempted=new Promise(resolve=>{confirmAttempt=resolve});
 const server=require('node:http').createServer((req,res)=>{
  const filename=new URL(req.url,origin).searchParams.get('filename');
  res.writeHead(403);res.end();
  confirmAttempt(filename);
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 server.unref();
 const origin='http://127.0.0.1:'+server.address().port;
 const browser=await chromium.launch({...(process.env.NCT_BUNDLED_CHROMIUM?{}:{channel:'chrome'}),headless:true});
 try{
  const page=await browser.newPage(),errors=[];
  let capture;
  let user='lead',adminOnly=false,renamed=false;
  const restrictedRequests=[];
  const scope=page.locator('#scope'),every='All active scopes (2)';
  const choose=label=>scope.selectOption({label});
  const destination=async label=>{
   assert.equal(await scope.locator('option:checked').innerText(),label);
   assert.equal(await page.textContent('#previewTitle'),'Access preview · '+label);
   for(const id of ['assignments','reviewRule','scopeHistory'])
    assert.equal(await page.locator('#'+id).isVisible(),label!==every);
  };
  const shot=async name=>{
   if(process.env.NCT_VIEW_DIR)await page.screenshot({path:process.env.NCT_VIEW_DIR+'/'+name+'.png'});
  };
  page.setDefaultTimeout(6000);
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',async route=>{
   const req=route.request(),url=new URL(req.url());
   assert.equal(url.origin,origin);
   if(url.pathname.startsWith('/api/access/')&&url.pathname!=='/api/access/context')
    assert.ok(url.searchParams.get('scope'),'Requests must use a real scope');
   if(user!=='lead')restrictedRequests.push(url.pathname);
   proc.stdin.write(JSON.stringify({user,path:url.pathname+url.search,method:req.method(),data:req.postData()})+'\n');
   const response=JSON.parse((await replies.next()).value);
   if(process.env.NCT_READS_ONLY&&url.pathname==='/api/access/original'&&response.status===200)
    capture=Buffer.from(response.body);
   if(!process.env.NCT_READS_ONLY&&!process.env.NCT_ROLES_ONLY&&user==='alex'&&url.pathname==='/api/access/workspace'){
    const data=JSON.parse(response.body);
    data.devices['192.0.2.1']=[{run:'sample',at:'now'}];
    response.body=JSON.stringify(data);
   }
   if(adminOnly&&url.pathname==='/api/access/context'){
    response.body=JSON.stringify({...JSON.parse(response.body),users:[]});
   }
   if(renamed&&url.pathname==='/api/access/edit'&&req.method()==='GET'){
    const data=JSON.parse(response.body);
    data.review.scopes.find(s=>s.label==='Training').label=every;
    response.body=JSON.stringify(data);
   }
   if(response.status!==200)console.error(response.status,url.pathname,response.body.slice(0,150));
   await route.fulfill(response)
  });
  const click=name=>page.getByRole('button',{name,exact:true}).click();
  const sharedGuide=async()=>{
   await page.waitForFunction(()=>window.NCTShell);
   const panel=page.locator('#nct-operator-guide'),toggle=page.locator('#nct-guide-toggle');
   assert.equal(await page.locator('main').getByRole('button',{name:/operator guide/i,includeHidden:true}).count(),0);
   assert.equal(await toggle.count(),1);
   if(await toggle.isVisible()){
    await page.locator('#nct-account-toggle').click();
    await click('Disable Operator Guide');
    await toggle.waitFor({state:'hidden'});
    assert.equal(await panel.isVisible(),false);
   }
   await page.locator('#nct-account-toggle').click();
   await click('Enable Operator Guide');
   await panel.waitFor();
   await toggle.click();
   await panel.waitFor({state:'hidden'});
   await toggle.click();
   await panel.waitFor();
  };
  const part=name=>page.locator('#content [data-part]').filter({has:page.locator('h3').filter({hasText:new RegExp('^'+name+'\\s','i')})});
  const mark=async(i,on=true)=>part(i).getByText(on?'Grant all in this section':'Clear section').click();
  const theme=async preset=>{
   await page.locator('#nct-account-toggle').click();
   await page.locator('#nct-theme-open').click();
   await page.locator('#nct-theme-preset').selectOption(preset);
   await click('Apply and Save');
   await page.waitForFunction(p=>document.documentElement.dataset.nctTheme===p,preset);
  };
  if(process.env.NCT_PROTECTION_ONLY){
   await page.goto(origin+'/access');
   await sharedGuide();
   const field=key=>page.locator('input[data-id="'+key+'"]');
   await field('protect_receipt').waitFor();
   await field('protect_receipt').focus();
   await page.waitForFunction(()=>document.querySelector('#nct-guide-description')?.innerText.includes('verified independent history'));
   assert.ok(!await field('release_receipt').isChecked());
   await page.fill('#reason','Verify staged receipt access');
   await field('release_receipt').check();
   assert.ok(await page.locator('#review').isDisabled());
   await field('arkime').check();
   assert.ok(await page.locator('#review').isEnabled());
   await field('release_receipt').focus();
   await page.waitForFunction(()=>document.querySelector('#nct-guide-description')?.innerText.includes('both permissions'));
   for(const width of [900,1024,1600]){
    await page.setViewportSize({width,height:900});
    await field('release_receipt').scrollIntoViewIfNeeded();
    await shot('grants-'+width);
    await field('release_receipt').click({trial:true});
   }
   await click('Review changes');
   await click('Apply changes');
   await page.getByText(/Access updated for/).waitFor();
   assert.ok(await field('release_receipt').isChecked());
   assert.ok(!await field('protect_receipt').isChecked());
   await click('Custom roles');
   await click('Create role');
   await page.locator('#roleForm [data-id=protect_receipt]').check();
   assert.ok(!await page.locator('#roleForm [data-id=release_receipt]').isChecked());
   await page.fill('#roleName','Receipt reviewer');
   await page.fill('#roleReason','Preview scoped permissions');
   await click('Preview changes');
   await page.locator('#notice').getByText(/Select Arkime under Visible pages/).waitFor();
   await page.locator('#roleForm [data-id=arkime]').check();
   await click('Preview changes');
   await page.getByText(/People 0 · Current assignments 0/).waitFor();
   assert.deepEqual(errors,[]);
   console.log('PASS: separate staged rights, Guide, dependencies and role choices');
   return;
  }
  if(process.env.NCT_RETENTION_ONLY){
   let requests=0;
   page.on('request',req=>{if(req.url().includes('/arkime-retention?'))requests++});
   await page.goto(origin+'/settings/system-health');
   await sharedGuide();
   const input=page.locator('#retentionDays'),results=page.locator('#retentionResults');
   await input.focus();
   await page.waitForFunction(()=>document.querySelector('#nct-guide-description')?.innerText.includes('Packet times'));
   assert.equal(requests,0);
   await input.fill('30');
   await click('Preview retention');
   await results.waitFor();
   assert.equal(await page.locator('#retentionRows tr').count(),10);
   assert.match(await page.innerText('#retentionStatus'),/11 of 11/);
   assert.match(await page.innerText('#retentionRows'),/Capture unknown · operator complete · row count complete/);
   assert.match(await page.innerText('#retentionSize'),/Guaranteed savings: 0 B/);
   await click('Next receipts');
   await page.getByText('Page 2 of 2').waitFor();
   assert.equal(await page.locator('#retentionRows tr').count(),1);
   assert.equal(await page.evaluate(()=>document.activeElement.id),'retentionStatus');
   await page.keyboard.press('Tab');
   assert.equal(await page.evaluate(()=>document.activeElement.getAttribute('aria-label')),'Arkime session receipts');
   await click('Previous receipts');
   await page.getByText('Page 1 of 2').waitFor();
   for(const width of [900,1024,1600]){
    await page.setViewportSize({width,height:860});
    await page.locator('#retentionCheck').scrollIntoViewIfNeeded();
    await page.locator('#retentionRows tr').first().scrollIntoViewIfNeeded();
    await shot('retention-'+width);
    assert.ok(await results.locator('.table-wrap').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    assert.ok(await input.isEditable());
    await page.locator('#retentionCheck').click({trial:true});
   }
   await input.fill('36500');
   assert.ok(await results.isHidden());
   await input.press('Enter');
   await results.waitFor();
   assert.match(await page.innerText('#retentionStatus'),/0 of 11/);
   assert.equal(requests,4);
   assert.deepEqual(errors,[]);
   console.log('PASS: administrator retention preview, Guide, three widths and both paging directions');
   return;
  }
  if(process.env.NCT_READS_ONLY){
   const fs=require('node:fs/promises');
   user='alex';
   const downloads=[];
   page.on('download',d=>downloads.push(d));
   const save=async control=>{
    const pending=page.waitForEvent('download');
    await control.click();
    const download=await pending;
    return fs.readFile(await download.path());
   };
   const content=page.locator('#content');
   const checkGuide=async(control,pattern)=>{
    await control.hover();
    assert.match(await page.innerText('#nct-guide-description'),pattern);
    await control.focus();
    assert.match(await page.innerText('#nct-guide-description'),pattern);
   };
   for(const width of [900,1024,1440]){
    await page.setViewportSize({width,height:820});
    await page.goto(origin+'/access');
    await content.getByText(/alpha\.test/).waitFor();
    await page.evaluate(()=>window.NCTGuide.setGuideEnabled(true));
    const hosts=content.getByRole('button',{name:'Export this page',exact:true});
    await checkGuide(hosts,/just this page/);
    const items=JSON.parse((await save(hosts)).toString());
    assert.equal(items[0].name,'alpha.test');
    assert.ok(!JSON.stringify(items).includes('beta'));
    await choose('Restricted');
    await content.getByText(/beta\.test/).waitFor();
    assert.doesNotMatch(await content.innerText(),/alpha/);
    assert.equal(await hosts.count(),0);
    await click('Arkime');
    await content.locator('code').first().waitFor();
    const sources=content.getByRole('button',{name:'Download exact source',exact:true});
    assert.equal(await sources.count(),0);
    await choose('Training');
    const source=sources.first();
    await source.waitFor();
    await checkGuide(source,/compare receipt IDs/);
    const ids=await content.locator('code').allTextContents();
    assert.equal(new Set(ids).size,2);
    assert.doesNotMatch(await content.innerText(),/1 sessions/);
    const captures=[];
    for(const [index,id] of ids.entries()){
     const raw=await save(sources.nth(index));
     assert.ok(raw.equals(capture),'The downloaded bytes must match the original receipt response');
     assert.ok(downloads.at(-1).suggestedFilename().includes(id));
     captures.push(raw);
    }
    assert.ok(!captures[0].equals(captures[1]));
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    // Simulate a retired link after the list loaded. The real route is tested separately.
    await page.route('**/api/access/original?*',r=>r.fulfill({status:404,json:{detail:'Source unavailable. Refresh the Arkime list.'}}),{times:1});
    await source.click();
    await page.locator('#notice').filter({hasText:'Source unavailable'}).waitFor();
    assert.ok(await page.locator('#nct-export-status').isHidden());
    await click('Host Inventory');
    await hosts.waitFor();
    await page.route('**/api/access/hosts?*',r=>r.fulfill({json:[],headers:{'Content-Disposition':'attachment; filename="hosts-page.json"'}}),{times:1});
    await hosts.click();
    await page.locator('#notice').filter({hasText:'This page changed'}).waitFor();
    assert.equal(downloads.length,3*([900,1024,1440].indexOf(width)+1));
    assert.deepEqual(errors,[]);
    console.log('Assigned hosts, scopes, Guide, downloads, stale page and unavailable source passed',width);
   }
   return;
  }
  if(process.env.NCT_ROLES_ONLY){
   await page.goto(origin+'/access');
   await page.waitForFunction(()=>window.NCTShell);
   await sharedGuide();
   await page.locator('#nct-account-toggle').click();
   await page.locator('#nct-tutorial-menu').click();
   const topic=page.locator('.nct-tutorial-topic[data-topic="Account administration"]');
   if(!await topic.evaluate(el=>el.open))await topic.locator('summary').click();
   await topic.locator('.nct-tutorial-track').filter({hasText:'Manage custom roles'}).getByText('Start tutorial').click();
   for(let step=1;step<=5;step++){
    await page.locator('#nct-tutorial-progress').filter({hasText:'Step '+step+' of 5'}).waitFor();
    if(step===3)assert.match(await page.innerText('#nct-tutorial-panel'),/Include future scopes/);
    if(step<5)await page.locator('#nct-tutorial-next').click();
   }
   await page.locator('#nct-tutorial-exit').click();
   // Cancel the actual editor after preview. No browser prompt or role write.
   const nativeDialogs=[],roleRequests=[];
   const catchDialog=async d=>{nativeDialogs.push(d.message());await d.dismiss()};
   const capture=req=>{const path=new URL(req.url()).pathname;if(path.includes('/roles'))roleRequests.push(path)};
   page.on('dialog',catchDialog);
   page.on('request',capture);
   await click('Custom roles');
   for(const width of [900,1024,1366,2560]){
    await page.setViewportSize({width,height:900});
    if(width===1024)await theme('sage_operations');
    if(width===2560)await theme('graphite_soc');
    await click('Create role');
    await page.fill('#roleName','Map viewer preview');
    await page.locator('#roleForm [data-id=map]').check();
    await page.fill('#roleReason','Check cancellation');
    await click('Preview changes');
    const preview=page.getByText(/People 0 · Current assignments 0/);
    await preview.waitFor();
    for(const trigger of ['Cancel','Refresh','Permissions']){
     await click(trigger);
     const prompt=page.getByRole('dialog',{name:'Discard role changes?'});
     await prompt.waitFor();
     assert.equal(await page.evaluate(()=>document.activeElement.id),'cancel');
     assert.ok(await prompt.evaluate(el=>el.scrollWidth<=el.clientWidth));
     if(trigger==='Refresh')await page.keyboard.press('Escape');
     else await click('Keep editing');
     await prompt.waitFor({state:'hidden'});
     assert.equal(await page.inputValue('#roleName'),'Map viewer preview');
     assert.ok(await preview.isVisible());
    }
    roleRequests.length=0;
    await click('Cancel');
    await click('Discard changes');
    await page.getByText('No custom roles yet.').waitFor();
    assert.deepEqual(roleRequests,['/api/access/roles']);
    assert.deepEqual(nativeDialogs,[]);
    await shot('discard-'+width);
   }
   page.off('request',capture);
   await click('Permissions');
   await page.locator('[data-id=inventory]').check();
   await page.locator('[data-id=map]').check();
   await click('Save as role');
   await page.fill('#roleName','Map reviewer');
   await page.fill('#roleReason','Training');
   await click('Save role');
   await page.getByText(/Role created/).waitFor();
   const draft=page.getByRole('dialog',{name:'Discard permission draft?'});
   const original=await page.locator('#person').inputValue();
   await page.locator('#person').selectOption(original==='alex'?'fixture':'alex');
   await draft.waitFor();
   await page.keyboard.press('Escape');
   assert.equal(await page.locator('#person').inputValue(),original);
   await page.locator('#template').selectOption('Viewer');
   await click('Keep editing');
   await click('Manage roles');
   await draft.waitFor();
   assert.ok(await page.locator('#cancel').evaluate(el=>document.activeElement===el));
   await click('Keep editing');
   assert.ok(await page.locator('[data-id=inventory]').isChecked());
   assert.ok(await page.locator('[data-id=map]').isChecked());
   await page.locator('#template').selectOption('Viewer');
   await click('Use template');
   await page.locator('#template').selectOption('Reviewer');
   await click('Keep editing');
   assert.equal(await page.locator('#template').inputValue(),'Viewer');
   assert.ok(await page.locator('[data-id=inventory]').isChecked());
   await click('Manage roles');
   await click('Discard changes');
   await click('Assign role');
   assert.deepEqual(nativeDialogs,[]);
   page.off('dialog',catchDialog);
   for(const person of ['alex','fixture'])await page.locator('[name=assignee][value='+person+']').check();
   await page.selectOption('#roleCoverage','all');
   assert.ok(await page.isChecked('#includeFuture'));
   await page.locator('#includeFuture').focus();
   assert.match(await page.innerText('#nct-guide-description'),/previous future defaults/);
   await page.uncheck('#includeFuture');
   await page.selectOption('#keepOverrides','replace');
   await page.fill('#roleReason','Current scopes only');
   await click('Preview changes');
   await page.locator('#roleReview').waitFor();
   assert.match(await page.innerText('#roleResult'),/alex · Off → Off/);
   await page.check('#includeFuture');
   assert.equal(await page.locator('#roleReview').count(),0);
   await click('Preview changes');
   await page.locator('#roleReview').waitFor();
   assert.match(await page.innerText('#roleResult'),/fixture · Off → Map reviewer/);
   await click('Review update');
   await page.locator('#cancel').click();
   await click('Review update');
   await click('Apply to all 2 people');
   await click('Edit role');
   assert.equal(await page.innerText('#notice'),'');
   await page.uncheck('[data-id=map]');
   await page.check('[data-id=library]');
   await page.fill('#roleReason','Review retained files');
   await click('Preview changes');
   await page.locator('#roleReview').waitFor();
   assert.equal(await page.locator('#roleResult section h3').count(),5);
   assert.equal(await page.getByText('Loses · Map overview',{exact:true}).count(),4);
   await page.getByText('Before and after').first().click();
   for(const preset of ['default','sage_operations']){
    if(preset!=='default')await theme(preset);
    for(const width of [900,1024,1600]){
     await page.setViewportSize({width,height:900});
     for(const open of [true,false]){
      const guide=page.locator('#nct-operator-guide');
      if(await guide.isVisible()!==open)await page.locator('#nct-guide-toggle').click();
      await guide.waitFor({state:open?'visible':'hidden'});
      await page.locator('#roleReview').scrollIntoViewIfNeeded();
      if(open){
       await page.locator('#roleReview').focus();
       assert.match(await page.innerText('#nct-guide-description'),/preview each person and scope/);
      }
      assert.ok(await page.locator('#accessWorkspace').evaluate(el=>el.scrollWidth<=el.clientWidth+2));
      await page.locator('#roleReview').click({trial:true});
      if(width===1024&&open)await shot('roles-'+preset);
     }
    }
   }
   await click('Review update');
   await click('Apply to all 2 people');
   await page.getByText('Map reviewer · v2',{exact:true}).waitFor();
   await click('Stop future access');
   await page.locator('[name=assignee][value=alex]').check();
   await page.fill('#roleReason','Stop future');
   await click('Preview changes');
   await click('Review update');
   await click('Apply to 1 person');
   await page.getByText(/Future defaults 1/).waitFor();
   for(const person of ['alex','fixture']){
    await click('Remove access');
    await page.locator('[name=assignee][value='+person+']').check();
    await page.locator('[name=destination]').first().check();
    if(person==='fixture')await page.locator('[name=assignee][value=alex]').check();
    await page.fill('#roleReason','Split coverage');
    await click('Preview changes');
    await click('Review update');
    const question=await page.innerText('#question');
    assert.match(question,new RegExp(person+' · (Training|Restricted)'));
    if(person==='fixture')assert.match(question,/No matching assignment · alex/);
    await click('Apply to 1 person');
    await page.locator('#roleHome').waitFor();
   }
   user='alex';
   await page.goto(origin+'/access');
   await page.locator('#tabs button').first().waitFor();
   assert.equal(await page.locator('#customRoles').count(),0);
   assert.deepEqual(errors,[]);
   console.log('PASS custom role draft, future default, opt-out, edit, cancel, sign-in and stop, 12 layouts');
   return;
  }
  await page.goto(origin+'/admin/users');
  await page.locator('#accounts tr').first().waitFor();
  await page.waitForFunction(()=>window.NCTShell);
  await sharedGuide();
  await page.locator('#role').focus();
  assert.match(await page.innerText('#nct-guide-description'),/Individual.*Viewer.*Analyst.*Administrator/);
  await theme('sage_operations');
  await shot('accounts');
  await page.locator('#accounts').scrollIntoViewIfNeeded();
  await shot('accounts-rows');
  await page.waitForTimeout(650);
  await page.locator('a[href="/access?user=alex"]').click();
  await page.waitForFunction(()=>window.NCTShell);
  assert.equal(await page.locator('html').getAttribute('data-nct-theme'),'sage_operations');
  await page.locator('#coverage').waitFor();
  // Check the opening content before hover or focus replaces it with control help.
  assert.equal(await page.textContent('#nct-guide-stage'),'Contextual guidance');
  assert.deepEqual(await page.locator('#nct-guide-steps li').allTextContents(),[
   'Choose a template or select individual permissions.',
   'Check the preview, enter a reason and review each affected scope before applying.'
  ]);
  assert.equal(await page.locator('#nct-guide-process').evaluate(e=>e.hidden),false);
  await shot('access-opening');
  // Use actual input. Locator clicks alone automatically scroll offscreen elements.
  const workspace=page.locator('#accessWorkspace');
  const wheel=async(delta,area=workspace)=>{
   const rect=await area.boundingBox();
   await page.mouse.move(rect.x+rect.width*.38,rect.y+rect.height*.64);
   await page.mouse.wheel(0,delta);
  };
  const edge=bottom=>page.waitForFunction(end=>{
   const m=document.querySelector('#accessWorkspace');
   return m.scrollHeight>m.clientHeight && (end?m.scrollHeight-m.scrollTop-m.clientHeight<2:m.scrollTop<2);
  },bottom);
  const draft=()=>page.locator('#content input:checked').evaluateAll(nodes=>nodes.map(n=>n.dataset.id));
  const initialDraft=await draft();
  for(const width of [2738,1366,1101,1100,1024,900]){
   await page.setViewportSize({width,height:width===2738?1214:760});
   await page.waitForFunction(w=>document.body.classList.contains('nct-guide-stacked')===(w<=1100),width);
   for(const open of [true,false]){
    if(!open)await page.locator('#nct-guide-toggle').click();
    await page.locator('#nct-operator-guide').waitFor({state:open?'visible':'hidden'});
    await wheel(12000);await edge(true);
    assert.ok(await page.locator('.permission-grid').evaluate(grid=>{
     const el=grid.querySelector(getComputedStyle(grid).display==='block'?'#review':'#scopeHistory');
     const r=el.getBoundingClientRect();return el.contains(document.elementFromPoint(r.x+10,r.y+10))
    }),'last control reachable at '+width);
    if(open&&width===1024){
     const guideBody=page.locator('.nct-guide-body');
     await wheel(600,guideBody);
     await page.waitForFunction(()=>document.querySelector('.nct-guide-body').scrollTop>0);
     await edge(true);
    }
    await wheel(-12000);await edge(false);
    await workspace.focus();
    await page.keyboard.press('End');await edge(true);
    await page.keyboard.press('Home');await edge(false);
    assert.deepEqual(await draft(),initialDraft);
   }
   await page.locator('#nct-guide-toggle').click();
  }
  console.log('Access wheel and keyboard passed at six widths, Guide open and closed');
  assert.equal(await page.locator('#allScopes').count(),0);
  assert.equal(await page.locator('#scope option:checked').innerText(),'Training');
  assert.equal(await page.locator('#person').inputValue(),'alex');
  await sharedGuide();
  for(const permission of await page.locator('label[data-permission]').all()){
   await permission.locator('input').focus();
   assert.equal(await page.innerText('#nct-guide-description'),await permission.getAttribute('data-explanation'));
  }
  await scope.focus();
  assert.match(await page.innerText('#nct-guide-description'),/every listed scope/);
  for(const width of [900,1024,1366]){
   await page.setViewportSize({width,height:760});
   await page.locator('[data-id="use"]').focus();
   const guide=await page.locator('#nct-operator-guide').boundingBox();
   assert.ok(guide.y>=0&&guide.y+guide.height<=761);
   await page.locator('#nct-account-toggle').click();
   await page.locator('#nct-tutorial-menu').click();
   const topic=page.locator('.nct-tutorial-topic[data-topic="Account administration"]');
   if(!await topic.evaluate(el=>el.open))await topic.locator('summary').click();
   await topic.getByText(/Start tutorial|Resume tutorial|Review last step/).first().click();
   for(let step=1;step<=5;step++){
    await page.locator('#nct-tutorial-progress').filter({hasText:'Step '+step+' of 5'}).waitFor();
    const panel=await page.locator('#nct-tutorial-panel').boundingBox();
    const main=await page.locator('main').boundingBox();
    assert.ok(main.y+main.height<=panel.y+1,'tutorial clear of form');
    if(step===4)assert.match(await page.innerText('#nct-tutorial-panel'),/allow Nmap/i);
    if(step===5){
     await page.waitForFunction(()=>{
      const panel=document.querySelector('main').getBoundingClientRect();
      const title=document.querySelector('#previewTitle').getBoundingClientRect();
      const button=document.querySelector('#review').getBoundingClientRect();
      return title.top>=panel.top&&button.bottom<=panel.bottom+1;
     });
     await page.locator('#reason').fill('Guide check');
     await page.locator('#reason').scrollIntoViewIfNeeded();
     await page.waitForTimeout(750);
     assert.ok((await page.locator('#previewTitle').boundingBox()).y>=main.y);
     await shot(width+'-guide');
     await page.locator('#reason').fill('');
    }
    if(step!==5)await page.locator('#nct-tutorial-next').click();
   }
   await page.locator('#nct-tutorial-exit').click();
   if(width!==1366){
    await page.locator('#nct-account-toggle').click();
    await page.locator('#nct-tutorial-menu').click();
    await topic.getByText('Restart',{exact:true}).click();
    await topic.getByText('Confirm restart',{exact:true}).click();
    await topic.getByText('Start tutorial').first().waitFor();
    await page.keyboard.press('Escape');
   }
  }
  renamed=true;
  await click('Refresh');
  await page.locator('#coverage').waitFor();
  await destination('Single scope · '+every);
  await choose(every);
  await destination(every);
  await click('Reset draft');
  renamed=false;
  await click('Refresh');
  await page.locator('#coverage').waitFor();
  await destination('Training');
  await page.locator('#independent').check();
  await choose(every);
  await destination('Training');
  assert.match(await page.innerText('#notice'),/scope-specific/);
  await page.setViewportSize({width:1920,height:760});
  await wheel(620);
  await page.waitForFunction(()=>document.querySelector('#accessWorkspace').scrollTop>400);
  assert.ok(await page.locator('#previewTitle').evaluate(el=>{
   const r=el.getBoundingClientRect();
   return r.top>=document.querySelector('#notice').getBoundingClientRect().bottom &&
    document.elementFromPoint(r.left+15,r.top+8)===el;
  }),'scope warning must not cover the preview');
  await shot('access-warning');
  await wheel(-12000);await edge(false);
  assert.ok(await page.locator('#independent').isChecked());
  await page.setViewportSize({width:1366,height:760});
  await click('Reset draft');
  await page.locator('[data-id="inventory"]').check();
  await page.locator('#reason').fill('Single draft');
  await choose(every);
  await destination(every);
  await choose('Training');
  await destination('Training');
  assert.equal(await page.locator('#reason').inputValue(),'Single draft');
  assert.ok(await page.locator('[data-id="inventory"]').isChecked());
  await choose(every);
  await choose('Restricted');
  await click('Keep editing');
  await destination(every);
  await click('Reset draft');
  await destination('Training');
  assert.equal(await scope.locator('[data-all-scopes]').count(),1);
  await choose(every);
  await destination(every);
  await page.locator('#template').selectOption('Viewer');
  await page.locator('#reason').fill('Training overview');
  await page.setViewportSize({width:1440,height:900});
  await page.evaluate(()=>window.scrollTo(0,0));
  await shot('all-scopes');
  await click('Review changes');
  const review=await page.innerText('#question');
  for(const word of ['Training','Restricted','Host Inventory','Map overview'])assert.ok(review.includes(word));
  await shot('review');
  for(const width of [900,1024,1366]){
   await page.setViewportSize({width,height:760});
   await page.locator('#dialog').waitFor();
   await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done()))));
   await shot(width+'-review');
   assert.ok(await page.locator('#dialog').evaluate(e=>e.scrollWidth<=e.clientWidth));
  }
  await click('Cancel');
  await destination(every);
  await click('Review changes');await click('Apply to all active scopes');
  await page.getByText('Access updated for alex in 2 scopes.').waitFor();
  await page.locator('#coverage').waitFor();
  await destination('Training');
  await page.locator('#scope').selectOption({label:'Restricted'});
  await page.waitForSelector('#coverage');
  assert.equal(await page.locator('#content [data-id]:checked').count(),2);
  await choose(every);
  await mark('Visible pages',false);
  await page.locator('#reason').fill('Remove training overview');
  await click('Review changes');await click('Apply to all active scopes');
  await page.getByText('Access updated for alex in 2 scopes.').waitFor();
  await page.locator('#scope').selectOption({label:'Training'});
  await click('Saved accounts');
  assert.equal(await scope.locator('[data-all-scopes]').count(),0);
  await click('Enroll');
  await page.locator('input[type=password]').fill(require('crypto').randomBytes(20).toString('hex'));
  await page.locator('#submit').click();
  await page.getByText('Enrolled · eligible').waitFor();
  await click('Permissions');
  await mark('Visible pages');
  await mark('Collection');
  assert.equal(await part('Approved accounts').locator('input:checked').count(),0);
  await mark('Approved accounts');await mark('Review');await mark('Review',false);
  await choose(every);
  await destination('Training');
  assert.match(await page.innerText('#notice'),/scope-specific/);
  await page.locator('#reset').scrollIntoViewIfNeeded();
  await shot('assignment-guard');
  await page.locator('#reset').click();
  await mark('Visible pages');await mark('Collection');await mark('Approved accounts');
  assert.equal(await page.locator('[data-id="nmap"]').isChecked(),false);
  await page.locator('[data-id="nmap"]').check();
  assert.equal(await part('Collection').locator('input:checked').count(),3);
  assert.equal(await page.locator('#networkMode').inputValue(),'some');
  await page.locator('#networkMode').selectOption('all');
  assert.match(await page.innerText('#preview'),/All current and future eligible networks/);
  await page.locator('#networkMode').selectOption('some');
  await page.locator('#chooseNetworks input').check();
  assert.match(await page.innerText('#preview'),/Only Local/);
  await page.locator('#reason').fill('Training');
  for(const width of [900,1024,1366]){
   await page.setViewportSize({width,height:900});
   for(const colorScheme of ['dark','light']){
    await page.emulateMedia({colorScheme});
    await theme(colorScheme==='dark'?'graphite_soc':'sage_operations');
    assert.equal(await page.locator('#reason').inputValue(),'Training');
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
  adminOnly=true;
  await page.goto(origin+'/access');
  await page.locator('#rows').waitFor();
  assert.equal(await scope.locator('[data-all-scopes]').count(),0);
  assert.equal(await page.locator('#person').count(),0);
  await sharedGuide();
  assert.match(await page.innerText('#nct-guide-relevance'),/non-administrator/);
  adminOnly=false;
  user='alex';await page.goto(origin+'/access');
  await page.waitForFunction(()=>window.NCTShell);
  await sharedGuide();
  assert.equal(await page.textContent('#nct-guide-stage'),'Contextual guidance');
  assert.equal(await page.locator('#nct-guide-steps li').count(),0);
  await click('Nmap');
  await page.locator('#scanNetwork').waitFor();
  await page.locator('#scanNetwork').hover();
  await page.getByText(/Ask an administrator to create or edit the network/).waitFor();
  assert.deepEqual(await page.locator('#scanNetwork option').allTextContents(),['Choose a network','Local · 192.0.2.0/28']);
  await page.locator('#scanNetwork').selectOption({index:1});
  await click('Review scan');await click('Cancel');
  assert.equal(restrictedRequests.includes('/api/access/nmap/start'),false);
  await click('Review scan');await page.locator('#dialog[open]').waitFor();await shot('scope-review');await click('Start scan');
  await page.getByText(/Request accepted/).waitFor();
  await page.locator('#content .line').filter({hasText:'queued'}).waitFor();
  await click('Refresh');await page.locator('#content .line').filter({hasText:'Completed · partial'}).waitFor();
  await click('Device Collections');
  assert.equal(await page.locator('#scope option').count(),1);
  assert.equal(await page.getByText('Saved accounts',{exact:true}).count(),0);
  await page.locator('[data-account]').check();
  await page.locator('#plan').focus();
  await page.getByText(/Enter a purpose and select Review plan/).waitFor();
  await page.locator('#purpose').fill('Training');await click('Review plan');
  await page.getByText('Verify your NCT account').waitFor();await click('Cancel');
  // Finish a locked batch preview without contacting a device. A queued close
  // from the password prompt can arrive after the same dialog has reopened.
  await page.locator('#method').selectOption('batch');
  let verification={},previews=0;
  await page.route('**/api/access/unlock?*',route=>route.fulfill({json:verification}));
  const target={address:'192.0.2.1',name:'Training router',account:'fixture',port:22,commands:['Training']};
  let targets=[target];
  await page.route('**/api/access/preview?*',route=>{
   previews++;return route.fulfill({json:{confirmation:'training',targets}})
  });
  await click('Review plan');
  await page.locator('#question input[type=password]').fill('training');
  await click('Verify and preview');
  await page.getByText(/Session verification was not confirmed/).waitFor();
  assert.equal(previews,0);
  assert.match(await page.innerText('#vaultStatus'),/Vault locked/);
  verification={verified:true};
  await click('Review plan');
  await page.locator('#question input[type=password]').fill('training');
  await click('Verify and preview');
  await page.locator('#dialog[open] #submit').filter({hasText:'Start collection'}).waitFor();
  await page.locator('#dialog').evaluate(d=>d.dispatchEvent(new Event('close')));
  assert.match(await page.innerText('#question'),/fixture @ 192\.0\.2\.1:22/);
  assert.match(await page.innerText('#question'),/Training · test0/);
  assert.match(await page.innerText('#question'),/Training router/);
  await page.locator('#question [data-target] summary').click();
  assert.equal(await page.locator('#question li code').innerText(),'Training');
  await click('Cancel');
  await page.locator('#plan:focus').waitFor();
  assert.equal(await page.inputValue('#purpose'),'Training');
  assert.equal(await page.inputValue('#method'),'batch');
  assert.ok(await page.locator('[data-account]').isChecked());
  for(const selector of ['#question','#question [data-target]']){
   await click('Review plan');
   await page.locator('#question .line').waitFor();
   await page.locator(selector).evaluate(q=>q.replaceChildren());
   await click('Start collection');
   await page.locator('#dialog').waitFor({state:'hidden'});
   assert.ok(!restrictedRequests.includes('/api/access/start'));
  }
  targets=[];
  await click('Review plan');
  await page.getByText(/Incomplete collection preview/).waitFor();
  assert.ok(!await page.locator('#dialog').isVisible());
  await page.unroute('**/api/access/unlock?*');
  await page.unroute('**/api/access/preview?*');
  // A browser refusing a download must not replace the current review with an error page.
  const here=page.url();
  await page.route('**/api/access/result?*',async route=>{
   const filename=new URL(route.request().url()).searchParams.get('filename');
   if(filename){await route.abort('blockedbyclient');confirmAttempt(filename);return}
   await route.fulfill({json:{files:['router-config.txt'],platform:'Test',outcome:'complete',original_roles:['router'],
    device_name:'Core <Lab>',token:'sample',address:'192.0.2.1',batch:'training',choices:['firewall','router'],identity:{make:'Training',model:'Sample'}}});
  });
  await page.locator('#rows details summary').click();
  await page.locator('#rows a[download]').waitFor();
  assert.match(await page.innerText('#rows details'),/Core <Lab>/);
  const link=await page.locator('#rows a[download]').boundingBox();
  const reviewButton=await page.getByRole('button',{name:'Review for publication'}).boundingBox();
  assert.ok(reviewButton.y>=link.y+link.height+8,'Keep review controls clear of downloads');
  await page.locator('#rows a[download]').click();
  assert.equal(await Promise.race([attempted,new Promise(resolve=>setTimeout(resolve,4000))]),'router-config.txt');
  assert.equal(page.url(),here);
  assert.ok(await page.locator('#rows a[download]').isVisible());
  await page.unroute('**/api/access/result?*');
  // Publishing succeeded even if a later refresh encountered competing writes.
  let publishes=0;
  await page.route('**/api/access/publish?*',route=>{publishes++;return route.fulfill({json:{published:true}})});
  await page.route('**/api/access/workspace?*',route=>route.fulfill({status:409,json:{detail:'Review again'}}));
  await click('Review for publication');
  assert.equal(await page.innerText('#questionTitle'),'Publish result for Core <Lab> · 192.0.2.1');
  assert.equal(await page.locator('#question [name=role]:checked').count(),0);
  await page.getByRole('checkbox',{name:'firewall',exact:true}).waitFor();
  await page.getByRole('checkbox',{name:'router · original role',exact:true}).check();
  await page.fill('#question [name=reason]','Training');
  await click('Approve and publish');
  await page.getByText(/Approved and published · Core <Lab> · 192\.0\.2\.1 · Training · Run sample.*Do not approve again/).waitFor();
  await page.unroute('**/api/access/workspace?*');
  await click('Refresh');
  await page.locator('#rows details summary').waitFor();
  assert.equal(publishes,1);
  // Older results may only supply the platform and address.
  await page.route('**/api/access/result?*',route=>route.fulfill({json:{
   platform:'VyOS',outcome:'complete',original_roles:['router'],token:'sample',
   address:'192.0.2.1',batch:'training',choices:['router'],identity:{make:'Training',model:'Sample'}}}));
  await page.locator('#rows details summary').click();
  await click('Review for publication');
  await page.locator('#question [name=role]').check();
  await page.fill('#question [name=reason]','Training');
  await click('Approve and publish');
  await page.getByText('Approved and published · VyOS · 192.0.2.1 · Training · Run sample. The retained original is unchanged.',{exact:true}).waitFor();
  assert.equal(publishes,2);
  await theme('graphite_soc');
  await page.locator('#nct-sidebar a[href^="/help/"]').click();
  await page.waitForFunction(()=>window.NCTShell);
  assert.equal(await page.locator('main h2').first().textContent(),'Start in My workspace');
  assert.doesNotMatch(await page.innerText('main'),/Guided Setup|Manage custom roles/);
  assert.ok(await page.isHidden('#nct-tutorial-menu'));
  const helpDevices=page.getByText('Device Collections · Verify, start and review',{exact:true});
  if(!await page.locator('#nct-operator-guide').isVisible())await page.locator('#nct-guide-toggle').click();
  await helpDevices.focus();
  assert.match(await page.innerText('#nct-guide-description'),/In My workspace.*verify again/);
  await helpDevices.click();
  assert.doesNotMatch(await page.innerText('#nct-guide-description'),/Collection History|Network Devices/);
  await page.getByText('Scoped Nmap · Review one Saved Network').click();
  await page.getByText(/A phase already running/).waitFor();
  await page.locator('main a[href="/access"]').click();
  await page.waitForFunction(()=>window.NCTShell);
  await page.getByRole('button',{name:'Device Collections',exact:true}).waitFor();
  assert.equal(await scope.locator('option').count(),1);
  await page.waitForLoadState('networkidle');
  assert.equal(await page.locator('#nct-sidebar a[href="/network-map"]').count(),0);
  assert.deepEqual(restrictedRequests.filter(path=>!path.startsWith('/api/access/')&&
    !['/access','/help/how-nct-works','/api/auth/me','/assets/nct-session.js'].includes(path)),[]);
  // Compare the same restricted view in two scopes, then lose that view in a third.
  await page.route('**/api/access/context?*',r=>r.fulfill({json:{admin:false,preferred:'a',
    scopes:['a','b','c'].map(scope_id=>({scope_id,label:'Scope '+scope_id}))}}));
  await page.route('**/api/access/workspace?*',r=>{
    const id=new URL(r.request().url()).searchParams.get('scope');
    return r.fulfill({json:{rights:id==='c'?['inventory']:['inventory','map','library']}});
  });
  await page.route('**/api/access/hosts?*',r=>r.fulfill({json:{items:[]}}));
  const libraries=[];
  await page.route('**/api/access/library?*',r=>{
    const id=new URL(r.request().url()).searchParams.get('scope');libraries.push(id);
    return r.fulfill({json:{items:[{kind:'import',saved_at:'date-'+id}]}});
  });
  await page.goto(origin+'/access');
  await page.locator('#tabs [aria-current=true]').waitFor();
  await page.evaluate(()=>{window.NCTGuide.setGuideEnabled(true);window.NCTGuide.setGuidePinned(false)});
  const mapLink=page.locator('#nct-sidebar a').filter({hasText:'Map Overview'});
  await mapLink.hover();
  assert.match(await page.innerText('#nct-guide-description'),/saved network/);
  assert.equal(await scope.inputValue(),'a');
  await click('Evidence Library');
  await page.getByText('import · date-a').waitFor();
  await page.locator('#tabs [aria-current=true]').focus();
  assert.match(await page.innerText('#nct-guide-description'),/evidence types/);
  await choose('Scope b');
  await page.getByText('import · date-b').waitFor();
  assert.equal(await page.getByText('import · date-a').count(),0);
  await choose('Scope c');
  await page.getByText('Scope c · Host Inventory',{exact:true}).waitFor();
  assert.equal(await page.getByText('import · date-b').count(),0);
  assert.deepEqual(libraries,['a','b']);
  assert.equal(await page.locator('#nct-sidebar a[href="/hunting/offline-references"]').count(),0);
  assert.deepEqual(errors,[]);
  console.log('PASS: saved account, section toggles, review, assigned scope, locked plan and cancellation, six layouts');
 }finally{server.close();try{await browser.close()}finally{proc.stdin.end()}}
})().catch(e=>{console.error(e);proc.stdin.end();process.exitCode=1});

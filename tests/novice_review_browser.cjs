// Run after tests/render_novice_review.py. Use the installed Playwright Chromium.
// All requests are intercepted. No credentials, service, or range data are used.
const { chromium }=require('playwright');
async function checkOsExport(page,go,width){
  const digest='5'.repeat(64);
  const host={ip:'192.0.2.55',mac:'02:00:00:00:00:55',os:'Linux',scanner_os:'Linux',
    effective_os:'Linux',scope_id:'lab',scope_label:'Lab',ports:[{port:22,protocol:'tcp',state:'open',service:'ssh'}]};
  const analysis={hosts:[host],up_count:1,os_groups:[],coverage:{},warnings:[]};
  const upload='**/api/import',report='**/api/imports/'+digest;
  await page.route(upload,r=>r.fulfill({json:{sha256:digest,analysis}}));
  await page.route(report,r=>r.fulfill({json:{analysis}}));
  const downloads=[];
  const capture=file=>downloads.push(file);
  page.on('download',capture);
  try{
    await go('/analysis#xmlImport');
    await page.locator('#xmlFile').setInputFiles({name:'example.xml',mimeType:'text/xml',buffer:Buffer.from('<nmaprun/>')});
    await page.locator('#xmlSubmit').click();
    await page.locator('#analysisPanel .host-row').first().waitFor();
    const reload=page.locator('#reloadAnalysis');
    assert.equal(await reload.isVisible(),false);
    for(const [i,id] of ['exportHosts','exportPorts','exportHtml'].entries()){
      const name='Reviewed system '+i;
      host.analyst_os_override={ip:host.ip,os_name:name,revision:i+1,analyst:'Example',reason:'Checked'};
      host.effective_os=name;
      await page.locator('#'+id).click();
      await reload.waitFor();
      assert.equal(downloads.length,i);
      await reload.click();
      await page.locator('.os-analyst').filter({hasText:name}).waitFor();
      assert.equal(await reload.isVisible(),false);
      const file=page.waitForEvent('download');
      await page.locator('#'+id).click();
      const stream=await (await file).createReadStream();
      let content='';
      for await(const chunk of stream)content+=chunk.toString();
      assert.ok(content.includes(name));
      if(i)assert.ok(!content.includes('Reviewed system '+(i-1)));
    }
    assert.equal(downloads.length,3);
    console.log('Outdated OS downloads blocked and refreshed host, port and HTML exports verified',width);
  }finally{
    page.off('download',capture);
    await page.unroute(upload);
    await page.unroute(report);
  }
}

// Expose the message tables only in this isolated fixture. No production hooks.
async function auditGuide(page,go,pages,root){
  const asset='**/assets/nct-session.js';
  const probe=route=>route.fulfill({contentType:'application/javascript',body:
    fs.readFileSync(root+'session','utf8').replace('window.NCTGuide={',
      'window.guideAudit={guideHints,actionGuideHints,actionTextGuideHints,controlGuidance,fieldGuidance};window.NCTGuide={')});
  await page.route(asset,probe);
  try{
    await go('/help/how-nct-works');
    await page.waitForFunction(()=>window.NCTGuide);
    const count=await page.evaluate(()=>{
      let entries=0;
      function inspect(key,value){
        if(!Array.isArray(value)){
          for(const [name,child] of Object.entries(value))inspect(key+'/'+name,child);
          return;
        }
        if(value.length<3||value.slice(0,3).some(text=>typeof text!=='string'||!text.trim())
           ||value[3]!=null&&(!Array.isArray(value[3])||value[3].some(step=>typeof step!=='string'||!step.trim())))
          throw Error('Check Guide text and steps for '+key);
        entries++;
      }
      const {fieldGuidance,...groups}=window.guideAudit;
      inspect('Guide',groups);
      for(const [path,rows] of Object.entries(fieldGuidance))
        for(const [ids,hint] of rows)inspect(path+'/'+ids,hint);
      return entries;
    });
    assert.ok(count>0);
    let checked=0;
    for(const path of Object.keys(pages).filter(key=>!key.startsWith('/assets/'))){
      await go(path);
      await page.waitForFunction(()=>window.NCTGuide&&!document.documentElement.classList.contains('nct-shell-loading'));
      const result=await page.evaluate(()=>{
        window.NCTGuide.setGuideEnabled(true,true);
        const read=()=>['nct-guide-title','nct-guide-description'].map(id=>document.getElementById(id).textContent.trim());
        let total=0;
        for(const el of document.querySelectorAll('main :is(button,input,select,textarea,a,summary)')){
          if(!el.getClientRects().length)continue;
          // Simulate moving onto a control without hard-coding how each page listens.
          for(const event of ['pointerover','pointermove'])
            el.dispatchEvent(new PointerEvent(event,{bubbles:true,pointerType:'mouse'}));
          const [title,text]=read();
          if(el.id==='openPresets'&&!text.includes('Choose Close'))throw Error('Check the Map presets button label');
          if(el.matches('#terms > summary')&&!text.includes('an observation and an assessment'))throw Error('Check parent topic text');
          el.dispatchEvent(new FocusEvent('focusin',{bubbles:true}));
          const [focusTitle,focusText]=read();
          if(!title||!text||title!==focusTitle||text!==focusText)
            throw Error('Guide mismatch on '+location.pathname+' '+(el.id||el.textContent.trim().slice(0,48)));
          total++;
        }
        return total;
      });
      checked+=result;
    }
    assert.ok(checked>0);
    console.log('Guide messages checked',count,'visible hover and focus pairs',checked);
  }finally{await page.unroute(asset,probe);}
}

async function checkLimitPreview(page,go,width){
 const path='/settings/mission-environment#noStrikePanel';
 const routes=[],requests=[];
 const mock=async(url,handler)=>{await page.route(url,handler);routes.push([url,handler])};
 let admin=true,release,started;
 const arrived=new Promise(resolve=>{started=resolve}),hold=new Promise(resolve=>{release=resolve});
 const records=['Lab','Transit','Archived'].map((label,i)=>({label,scope_id:'s'+i,version:i+1,active:i<2}));
 await mock('**/api/mission-environment?**',route=>route.fulfill({json:{
   can_edit:admin,scopes:[],scope_total:0,tools:[],special_role_definitions:[],
   special_device_roles:[],special_role_catalog:[],observed_networks:[]
 }}));
 await mock('**/api/network-scopes?include_archived=true',route=>route.fulfill({json:records}));
 await mock('**/api/mission-environment/scan-limit-preview',async route=>{
   requests.push(route.request().postDataJSON());
   const n=requests.length;
   if(n===1){started();await hold}
   return route.fulfill({json:{comparison:'f'.repeat(64),previous_revision:n===3?1:0,items:n===3?[]:[{
     kind:'Schedule',id:'x'.repeat(54),name:n===1?'Stale':'<b>Daily</b>',state:'Paused',
     scope:'Lab',outcome:'Inside proposed limits',reason:'Address match only. Existing holds still apply'
   }]}});
 });
 try{
   const saves=[];
   let saved=null;
   await mock('**/api/mission-environment/scan-limit-review',async route=>{
     if(route.request().method()==='GET')return route.fulfill({json:{review:saved&&{...saved,current:false}}});
     const body=route.request().postDataJSON();
     saves.push(body);
     if(saves.length>1)return route.fulfill({status:409,json:{detail:'Work changed. Compare again.'}});
     saved={actor:'<b>Owner</b>',recorded_at:'2026-12-30T23:55:11Z',revision:1,proposal:body.proposal,current:true,holds:[
       {kind:'Schedule',id:'s',name:'Daily',scope:'Lab',state:'Paused',outcome:'Outside proposed limits',ranges:['192.0.2.0/28'],range_count:1,reason:'The proposed ranges do not cover every target'}
     ]};
     return route.fulfill({json:saved});
   });
   await go(path);
   const summary=page.locator('#limitPreview > summary'),submit=page.locator('#compareLimits');
   await summary.click({timeout:5000});
   const scopes=page.locator('#limitScopes select'),ranges=page.locator('#limitScopes textarea');
   assert.equal(await scopes.locator('option').count(),3);
   assert.equal(await scopes.inputValue(),'');
   await scopes.selectOption('s0');
   await ranges.fill('192.0.2.0/24');
   const checkHint=async (field,title)=>{
     if(await page.locator('#nct-guide-title').isVisible()){
       await field.focus();
       await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done()))));
       await page.locator('#nct-guide-title').filter({hasText:title}).waitFor({timeout:3000});
     }
   };
   await checkHint(scopes,'Network Scope');
   await checkHint(ranges,'Proposed allowed IPv4 ranges');
   await page.locator('#addLimitScope').click();
   assert(await scopes.last().locator('option[value="s0"]').isDisabled());
   await scopes.last().selectOption('s1');
   await ranges.last().fill('192.0.2.0/24');
   await submit.click();await arrived;
   await ranges.first().fill('192.0.2.1');
   await submit.click();
   const result=page.locator('#limitResults summary');
   await result.waitFor({timeout:4000});
   const late=page.waitForResponse(response=>response.url().endsWith('/scan-limit-preview'));
   release();await (await late).finished();
   await result.click();
   assert.deepEqual(requests[1].scopes,[{scope_id:'s0',version:1,ranges:'192.0.2.1'},
     {scope_id:'s1',version:2,ranges:'192.0.2.0/24'}]);
   await checkHint(result,'Compare the saved targets');
   assert.match(await result.innerText(),/<b>Daily<\/b> · Lab · Paused · Inside proposed limits/);
   assert.match(await page.locator('#limitResults p').innerText(),/Existing holds still apply/);
   assert(await page.locator('#limitPreview').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
   const record=page.locator('#saveLimitReview'),latest=page.locator('#readLimitReview');
   assert.equal(saves.length,0);
   await checkHint(record,'Save comparison only');
   await record.click();
   await page.locator('#limitStatus').filter({hasText:'No limits applied or work resumed'}).waitFor({timeout:4000});
   assert.deepEqual(saves,[{proposal:requests[1],comparison:'f'.repeat(64)}]);
   assert.equal(await record.isVisible(),false);
   await checkHint(latest,'Check the latest review');
   await latest.click();
   const stored=page.locator('#savedLimitReview');
   await stored.locator('summary').filter({hasText:'Outdated'}).click({timeout:4000});
   assert.match(await stored.innerText(),/<b>Owner<\/b>/);
   assert.match(await stored.innerText(),/Transit · version 2/);
   await stored.locator('details details summary').filter({hasText:'Daily · Lab · Paused · Outside proposed limits'}).click();
   assert.match(await stored.innerText(),/192\.0\.2\.0\/28 · ID s/);
   assert.equal(await stored.locator('b').count(),0);
   assert.equal(await ranges.first().inputValue(),'192.0.2.1');
   const actions=[];
   await mock('**/api/mission-environment/scan-limit-decision',async route=>{
     if(route.request().method()==='POST')actions.push(route.request().postDataJSON());
     const n=actions.length;
     await route.fulfill({json:{token:'a'.repeat(64),review:2,current:true,saved:{...saved,revision:2},
       active:{...saved,revision:1,proposal:{scopes:[{scope_id:'s0',version:1,ranges:'192.0.2.0/24'}]}},
       pending:n===1?{...saved,revision:2}:null,
       holds:n<3?[{...saved.holds[0],resumable:true,outcome:'Inside active limits',reason:'Existing holds still apply'}]:[]}});
   });
   await checkHint(page.locator('#readDecision'),'Review approval and exceptions');
   await page.click('#readDecision');
   const approve=page.locator('[data-limit-action=approve]');
   await approve.waitFor({timeout:3000});
   page.once('dialog',d=>d.dismiss());
   await approve.click();
   assert.equal(actions.length,0);
   for(const kind of ['approve','withdraw','resume']){
     const control=page.locator('[data-limit-action='+kind+']');
     if(kind==='resume'){
       await control.waitFor({state:'attached',timeout:4000});
       await page.locator('#limitDecision details').last().locator('summary').click();
       assert.match(await page.locator('#limitDecision').innerText(),/Inside active limits/);
     }
     page.once('dialog',d=>d.accept('Checked waiting work'));
     await control.click({timeout:3500});
   }
   await page.locator('#limitDecision').filter({hasText:'Other holds still apply'}).waitFor({timeout:3000});
   assert.deepEqual(actions.map(a=>a.action),['approve','withdraw','resume']);
   assert.equal(actions[2].id,'s');
   assert.ok(await page.locator('#limitDecision').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
   await page.locator('#limitScopes button:visible').click();
   assert.equal(await result.count(),0);
   await submit.click();
   await page.locator('#limitStatus').filter({hasText:'No saved schedules'}).waitFor({timeout:4000});
   await record.click();
   await page.locator('#limitStatus').filter({hasText:'Work changed'}).waitFor({timeout:4000});
   assert.equal(await record.isVisible(),false);
   assert.equal(await ranges.first().inputValue(),'192.0.2.1');
   assert.equal(saves.length,2);
   admin=false;await page.reload();
   await page.locator('#status').filter({hasText:'read-only'}).waitFor({timeout:4000});
   assert.equal(await summary.isVisible(),false);
   assert.equal(requests.length,3);
   console.log('Scan limit preview, stale reply, pause and reader visibility passed',width);
 }finally{
   release();
   for(const [url,handler] of routes)await page.unroute(url,handler);
 }
 await page.goto('about:blank');
}

async function checkUploadProgress(page,go,width){
  const routes=[],writes=[];
  const mock=async(url,handler)=>{await page.route(url,handler);routes.push([url,handler])};
  const scopes=[{scope_id:'lab',label:'Lab',version:1},{scope_id:'next',label:'Next',version:1}];
  const time='2026-12-01T00:00:00Z';
  const item=(id,done)=>{
    const record={assignment_id:'assignment-'+id,scope_id:'lab',scope_label:'Lab',scope_active:true,
      revision:1,actor:'Analyst',reason:'Initial review',assigned_at:time,processing_complete:done};
    return {observation_id:id,original_filename:id+'.xml',observed_at:time,actor:'Analyst',sha256:'a'.repeat(64),
      current_assignment:record,assignments:[record],assignment_state:done?'foundation_complete':'assigned_pending',
      processing_state:done?'completed':'queued',processing_job:{latest_attempt:{state:done?'completed':'queued'}}};
  };
  let finish,first;
  const watch=r=>{if(r.method()!=='GET'&&r.url().includes('/api/nmap-'))writes.push(r.url())};
  page.on('request',watch);
  try{
    await mock('**/api/nmap-assignment-scopes',r=>r.fulfill({json:scopes}));
    await mock('**/api/nmap-observations/assignments**',async r=>{
      const done=!first;first=false;
      if(done)await finish;
      return r.fulfill({json:[item('earlier',done),item('target',done)]});
    });
    for(const keyboard of [false,true]){
      let release;
      finish=new Promise(resolve=>{release=resolve});first=true;
      try{
        await page.goto('about:blank');
        await go('/analysis#xmlImport');
        const card=page.locator('[data-observation-card="target"]');
        await card.locator(':scope > summary').click();
        await card.getByText('Correct the Network Scope',{exact:true}).click();
        const field=card.locator('[name=reason]'),check=card.locator('[type=checkbox]');
        await card.locator('select').selectOption('next');
        await field.fill('Review this room');
        await check.check();
        await field.evaluate(e=>e.scrollIntoView({block:'center'}));
        if(keyboard){
          await page.mouse.move(3,3);
          await field.focus();
          await field.evaluate(e=>e.setSelectionRange(2,6));
        }else await field.hover();
        const guide=page.locator('#nct-operator-guide');
        const open=await guide.isVisible();
        if(open)await guide.getByText('Explain the scope choice',{exact:false}).waitFor({timeout:3000});
        const box=await field.boundingBox();
        assert.match(await card.locator('.assignment-chip').innerText(),/queued/i);
        release();
        await card.locator('.assignment-chip.complete').waitFor({timeout:5000});
        await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
        const after=await field.boundingBox();
        assert.ok(Math.abs(box.y-after.y)<1.1,'The correction field moved during processing');
        if(keyboard)assert.deepEqual(await field.evaluate(e=>[e===document.activeElement,e.selectionStart,e.selectionEnd]),[true,2,6]);
        else assert.ok(await field.evaluate(e=>e.matches(':hover')));
        if(open)assert.match(await guide.innerText(),/Explain the scope choice/i);
        assert.equal(await field.inputValue(),'Review this room');
        assert.ok(await check.isChecked());
        assert.equal(await card.locator('select').inputValue(),'next');
        assert.equal(await card.locator('.assignment-history tbody tr').count(),1);
      }finally{release()}
    }
    assert.deepEqual(writes,[]);
    await page.goto('about:blank');
    console.log('Upload processing preserved pointer, focus, selection, draft and confirmation',width);
  }finally{page.off('request',watch);for(const pair of routes)await page.unroute(...pair)}
}
async function checkUploadScope(page,go,width){
  let version=1,assigned=false,racing=false;
  const writes=[],routes=[];
  const mock=async (url,handler)=>{await page.route(url,handler);routes.push([url,handler])};
  const decision={scope_id:'lab',scope_label:'Lab',scope_active:true,assignment_id:'first',
    revision:1,assigned_at:'2026-12-01T00:00:00Z',actor:'Analyst',reason:'Lab receipt',processing_complete:true};
  const item={observation_id:'one',observed_at:decision.assigned_at,original_filename:'training-'+('a'.repeat(100))+'.xml',
    sha256:'b'.repeat(64),actor:'Analyst',assignments:[]};
  const save=route=>{
    writes.push(route.request().postDataJSON());
    if(version===1){version=2;return route.fulfill({status:409,json:{detail:'The selected scope changed. Refresh observations and confirm the scope again.'}})}
    assigned=true;
    if(racing)return route.fulfill({status:409,json:{detail:'Updated in a different session'}});
    return route.fulfill({status:201,json:{}});
  };
  try{
    await mock('**/api/nmap-assignment-scopes',r=>r.fulfill({json:[{scope_id:'lab',label:'Lab',version},{scope_id:'other',label:'Other',version:4}]}));
    await mock('**/api/nmap-observations/assignments**',r=>r.fulfill({json:[assigned?
      {...item,assignments:[decision],current_assignment:decision,assignment_state:'foundation_complete'}:item]}));
    await mock('**/api/nmap-observations/one/scope-assignment',save);
    await mock('**/api/nmap-scope-assignments/first/corrections',save);
    await go('/analysis#xmlImport');
    const card=page.locator('[data-observation-card="one"]');
    const reason=card.locator('[name=reason]'),choice=card.locator('select'),confirm=card.locator('[type=checkbox]');
    await choice.selectOption('lab');
    await reason.fill('Lab receipt');
    await confirm.check();
    await card.getByRole('button',{name:'Record scope assignment'}).click();
    await card.locator('.assignment-card-status.bad').filter({hasText:/Review the updated choices/}).waitFor();
    assert.equal(await confirm.isChecked(),false);
    assert.equal(await reason.inputValue(),'Lab receipt');
    await page.click('#refreshNmapAssignments');
    await card.locator('option[value=lab][data-version="2"]').waitFor({state:'attached'});
    assert.equal(await choice.inputValue(),'lab');
    assert.equal(await reason.inputValue(),'Lab receipt');
    assert.equal(await confirm.isChecked(),false);
    assert.ok(await card.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    await confirm.check();
    await card.getByRole('button',{name:'Record scope assignment'}).click();
    await card.getByText('Correct the Network Scope',{exact:true}).click();
    await choice.selectOption('other');
    await reason.fill('Reviewed location');
    await confirm.check();
    await Promise.all([page.waitForResponse(r=>r.url().endsWith('/first/corrections')),
      card.getByRole('button',{name:'Append scope correction'}).click()]);
    assert.deepEqual(writes,[1,2].map(expected_scope_version=>({scope_id:'lab',expected_scope_version,reason:'Lab receipt',whole_artifact_confirmed:true}))
      .concat({destination_scope_id:'other',expected_scope_version:4,reason:'Reviewed location',whole_artifact_confirmed:true}));
    await card.locator('.correction-assignment').waitFor({state:'attached'});
    for(const correction of [false,true]){
      await page.goto('about:blank');
      racing=true;
      assigned=correction;
      await go('/analysis#xmlImport');
      if(correction)await card.getByText('Correct the Network Scope',{exact:true}).click();
      await choice.selectOption(correction?'other':'lab');
      await reason.fill('My draft');
      await confirm.check();
      if(correction)Object.assign(decision,{assignment_id:'second',scope_label:'Other',scope_id:'other',revision:2});
      await card.locator('button[type=submit]').click();
      const notice=card.locator('.assignment-conflict');
      await notice.waitFor();
      assert.ok(await notice.evaluate(el=>{
        const {left,top,width,height,bottom}=el.getBoundingClientRect();
        return top>=0&&bottom<=innerHeight&&[1,height-1].every(y=>el.contains(document.elementFromPoint(left+width/2,top+y)));
      }),'The conflict warning should be visible without scrolling');
      assert.match(await card.innerText(),correction?/Current scope: Other/:/Current scope: Lab/);
      assert.doesNotMatch(await card.innerText(),/No scope assignment has been recorded/);
      assert.equal(await reason.inputValue(),'');
      assert.equal(await confirm.isChecked(),false);
    }
    assert.equal(writes.length,5);
    console.log('Scope changes need fresh confirmation and retain the draft. Competing saves show the latest decision',width);
  }finally{for(const pair of routes)await page.unroute(...pair)}
}
async function checkAssignmentLinks(page,width){
 const visit=path=>page.goto('https://nct.invalid'+path);
 const writes=[],watch=r=>{if(r.method()!=='GET')writes.push(r.method()+' '+r.url())};
 page.on('request',watch);
 const routes=[],mock=async(pattern,handler)=>{routes.push([pattern,handler]);await page.route(pattern,handler)};
 const recorded_at='2026-01-01T12:00:00Z';
 let release,started;
 const hold=new Promise(r=>release=r),pending=new Promise(r=>started=r);
 await mock('**/api/network-scopes/*/history',async route=>{
   const id=route.request().url().split('/').at(-2);
   if(id==='lab'){started();await hold}
   await route.fulfill({json:[{event:id+' event',new_version:1,actor:'local',recorded_at,reason:'review'},
     {event:'updated',new_version:2,before:{label:'Old name'},after:{label:id},actor:'local',recorded_at,reason:'renamed'}]});
 });
 await visit('/settings/mission-environment#missionScopePanel');
 const manage=page.locator('#scopeIdentityList button'),events=page.locator('#scopeIdentityHistory');
 await manage.first().click();await pending;
 assert.match(await events.innerText(),/Loading history/);
 await manage.last().click();
 await events.getByText('other event',{exact:false}).waitFor();
 const delayed=page.waitForResponse(r=>r.url().endsWith('/lab/history'));
 release();await (await delayed).finished();
 await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
 assert.equal(await page.inputValue('#identityScopeLabel'),'Other');
 assert.match(await events.innerText(),/other event/);
 assert.match(await events.locator('li').first().innerText(),/Old name → other/);
 await page.click('#clearIdentityScope');
 assert.doesNotMatch(await events.innerText(),/other event/);

 const upload={observation_id:'old-upload',original_filename:'same.xml',observed_at:recorded_at,
   sha256:'a'.repeat(64),actor:'local',assignments:[]};
 const latest={...upload,observation_id:'recent-upload'};
 const version={revision:1,assignment_id:'decision-1',scope_id:'lab',scope_label:'Lab',scope_active:true,
   assigned_at:recorded_at,actor:'operator',reason:'First decision',processing_complete:true};
 let polls=0,changed=false;
 await mock('**/api/nmap-observations/assignments**',route=>{
   polls++;
   if(polls>1)return route.fulfill({json:Array.from({length:50},(_,i)=>({...upload,observation_id:'incoming-'+i}))});
   return route.fulfill({json:[latest,{...upload,observation_id:'busy',processing_state:'running'}]});
 });
 await mock('**/api/nmap-observations/*/scope-assignment',route=>route.fulfill({json:route.request().url().includes('old-upload')?
   (changed?{...upload,current_assignment:version,assignments:[version]}:upload):latest}));
 const links=['/analysis?assignmentObservation=old-upload#xmlImport','/device-config?assignmentRun=old-run#deviceHistory'];
 await mock('**/api/evidence-library?**',route=>route.fulfill({json:{total:2,can_assign:true,items:links.map((assignment_url,i)=>({
   title:i?'Saved device':'same.xml',kind:i?'device':'import',scope_id:i?'lab':'',assignment_url
 }))}}));
 await mock('**/api/device-configs/*/scope-review',route=>route.fulfill({json:{run_id:'old-run',device_name:'Saved device',
   device_scope_assignment:{...version,scope_label:'Other',scope_id:'other'},assignments:[{...version,revision:2,scope_label:'Other',reason:'Reviewed correction'},version]}}));
 await visit('/evidence-library');
 await page.getByRole('link',{name:'Assign scope',exact:true}).click();
 const exact=page.locator('[data-observation-card="old-upload"]');
 await exact.locator('select').waitFor();
 assert.equal(await exact.locator('select').inputValue(),'');
 assert.equal(polls,0);
 changed=true;await page.click('#refreshNmapAssignments');
 await exact.locator('.assignment-history').waitFor();
 assert.match(await exact.innerText(),/First decision/);
 assert.equal(await exact.locator('.initial-assignment').count(),0);
 await visit('/analysis?assignmentObservation=gone#xmlImport');
 await page.locator('#nmapAssignmentStatus.bad').waitFor();
 assert.equal(await page.locator('.assignment-card').count(),0);
 await visit('/evidence-library');
 await page.getByRole('link',{name:'Review scope',exact:true}).click();
 const review=page.locator('#linkedDeviceAssignment');
 await review.getByText('Change Network Scope').click();
 assert.match(await review.innerText(),/Reviewed correction[\s\S]*First decision/);
 assert.equal(await review.locator('select').inputValue(),'');
 assert.equal(await review.locator('option[value="other"]').count(),0);
 assert.deepEqual(writes,[]);
 let finish;
 const saving=new Promise(resolve=>finish=resolve);
 const correction='/api/device-scope-assignments/decision-1/corrections';
 await mock('**'+correction,async r=>{
   assert.deepEqual(r.request().postDataJSON(),{destination_scope_id:'lab',reason:'Draft correction',whole_collection_confirmed:true});
   await saving;
   return r.fulfill({status:409,json:{detail:'Changed in another session'}});
 });
 await review.locator('select').selectOption('lab');
 await review.getByLabel('Reason for scope decision').fill('Draft correction');
 await review.locator('input[type=checkbox]').check();
 const posting=page.waitForRequest(r=>r.url().endsWith(correction));
 await review.getByText('Save scope decision').click();await posting;
 assert.match(await review.innerText(),/Saving scope decision/);
 assert.equal(await review.locator('[data-device-decision] :is(select,input,button):enabled').count(),0);
 finish();await review.getByText('Changed in another session',{exact:false}).waitFor();
 assert.equal(await review.getByText('Cancel',{exact:true}).isEnabled(),true);
 assert.equal(await review.getByLabel('Reason for scope decision').inputValue(),'Draft correction');
 assert.deepEqual(writes.splice(0),['POST https://nct.invalid'+correction]);
 await visit('/device-config?assignmentRun=gone#deviceHistory');
 await review.locator('.bad').waitFor();
 assert.equal(await page.locator('#deviceHistory select:visible').count(),0);
 // Hold an older Device History poll across a successful decision, then
 // fail the replacement read. Neither may restore the stale assignment form.
 let resume,reads=0;
 const holdPoll=new Promise(r=>resume=r);
 const historyUrl='**/api/device-configs?limit=*';
 const deviceRows=[{run_id:'eligible',device_address:'192.0.2.1',operation:'manual_upload',
   status:'uploaded',created_at:recorded_at,summary_processing_state:'completed'},
   {run_id:'processing',device_address:'192.0.2.1',operation:'manual_upload',
    status:'uploaded',created_at:recorded_at,summary_processing_state:'running'}];
 await mock(historyUrl,async route=>{
   const index=++reads;
   if(index===2)await holdPoll;
   if(index===3)return route.fulfill({status:503,json:{detail:'Refresh failed'}});
   return route.fulfill({json:deviceRows});
 });
 const savePath='/api/device-configs/eligible/scope-observations';
 await mock('**'+savePath,r=>r.fulfill({status:201,json:{assignment:version,state:'queued'}}));
 await visit('/device-config#deviceHistory');
 const normal=page.locator('[data-run-id="eligible"]');
 await page.locator('#historyList .device-summary').first().click();
 await normal.locator('summary').click();
 await page.waitForRequest(r=>r.url().includes('/api/device-configs?limit='));
 await normal.getByText('Assign Network Scope',{exact:true}).click();
 await normal.locator('select').selectOption('lab');
 await normal.getByLabel('Reason for scope decision').fill('Reviewed collection');
 await normal.locator('input[type=checkbox]').check();
 await normal.getByText('Save scope decision').click();
 await normal.locator('[data-saved-decision]').waitFor();
 resume();
 await page.getByText('Refresh failed',{exact:false}).first().waitFor();
 assert.equal(reads,3);
 assert.equal(await normal.locator('[data-device-decision]').count(),0);
 assert.match(await normal.innerText(),/Network Scope saved/);
 assert.equal(await normal.locator('[data-device-scope-assignment]:enabled').count(),0);
 await page.fill('#historySearch','no records match this text');
 assert.equal(await normal.count(),0);
 await page.fill('#historySearch','');
 assert.match(await normal.textContent(),/Network Scope saved/);
 assert.equal(await normal.locator('[data-device-scope-assignment]:enabled').count(),0);
 assert.equal(await normal.getByText('Delete result',{exact:true}).count(),0);
 assert.deepEqual(writes.splice(0),['POST https://nct.invalid'+savePath]);
 // Receipts for the old assignment must not replace a newer correction draft.
 const previous={...deviceRows[0],device_scope_assignment:version,device_observation_state:'completed'};
 await mock(historyUrl,r=>r.fulfill({json:[previous,deviceRows[1]]}));
 let sendReceipts;
 const heldReceipts=new Promise(resolve=>sendReceipts=resolve);
 await mock('**/scope-observations/receipts?**',async r=>{
   await heldReceipts;
   await r.fulfill({json:{assignment:version,pagination:{total:0,offset:0},receipts:[],coverage:{}}});
 });
 await page.reload();
 await page.locator('#historyList .device-summary').first().click();
 await normal.locator('summary').click();
 const fetching=page.waitForRequest(r=>r.url().includes('/scope-observations/receipts?'));
 await normal.getByText('View scoped address receipts').click();await fetching;
 await normal.getByText('Change Network Scope').click();
 await normal.getByLabel('Reason for scope decision').fill('Preserve this correction');
 const receipts=page.waitForResponse(r=>r.url().includes('/scope-observations/receipts?'));
 sendReceipts();await (await receipts).finished();
 await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
 assert.equal(await normal.getByLabel('Reason for scope decision').inputValue(),'Preserve this correction');
 await normal.getByText('Cancel',{exact:true}).click();
 assert.equal(await normal.getByText('View scoped address receipts').isEnabled(),true);
 let rechecked=false,rejectFirst=true,releaseRecheck,failRead=false;
 const delayRecheck=new Promise(resolve=>releaseRecheck=resolve);
 await mock('**/scope-observations/receipts?**',r=>{
   if(failRead){failRead=false;return r.fulfill({status:503,json:{detail:'Unavailable'}})}
   return r.fulfill({json:{
   assignment:version,assessment:{assessment_id:'old',coverage:{}},recheck_available:!rechecked,
   source:{filename:'saved.txt',source_url:'/fixture'},meaning:'Saved evidence.',
   pagination:{total:rechecked?1:0,offset:0,has_more:false},
   recheck:rechecked?{actor:'local',generated_at:recorded_at,coverage:{xml_address_element_count:4}}:null,
   receipts:rechecked?[{interface_name:'igb1',address:'192.0.2.1',prefix_length:24,address_family:'ipv4',
     routing_context_status:'default',source_line_number:2,source_line:'inet 192.0.2.1 netmask 0xffffff00',
     facts:{logical_interface:'lan',configuration_line:9}}]:[]
 }})});
 await mock('**/scope-observations/recheck?assessment_id=old',async r=>{
   if(rejectFirst){
     rejectFirst=false;
     await delayRecheck;
     return r.fulfill({status:409,json:{detail:'Maintenance in progress'}});
   }
   rechecked=true;failRead=true;
   await r.fulfill({json:{created:true}});
 });
 await normal.getByText('View scoped address receipts').click();
 const action=normal.getByRole('button',{name:'Recheck saved interfaces'});
 await action.waitFor();
 assert.match(await normal.innerText(),/without contacting the device/);
 if(await page.locator('#nct-guide-title').isVisible()){
   await action.hover();
   await page.locator('#nct-guide-title').filter({hasText:/Recheck saved interfaces/i}).waitFor();
 }
 await action.click();
 const poll=await page.waitForResponse(r=>r.url().includes('/api/device-configs?limit='));
 await poll.finished();
 await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
 assert.equal(await action.isDisabled(),true);
 releaseRecheck();
 await normal.getByText(/Maintenance in progress/).waitFor();
 await normal.getByText('Refresh scoped address receipts',{exact:true}).click();
 await normal.getByRole('button',{name:'Recheck saved interfaces',disabled:false}).click();
 await normal.getByText('Retry scoped address receipts',{exact:true}).click();
 await normal.getByText('LAN · Matches configuration line 9').waitFor();
 assert.match(await normal.innerText(),/Original assessment preserved/);
 assert.equal(await action.count(),0);
 assert.deepEqual(writes.splice(0),Array(2).fill('POST https://nct.invalid/api/device-configs/eligible/scope-observations/recheck?assessment_id=old'));
 console.log('Explicit saved interface recheck passed',width);
 await visit('/analysis#xmlImport');
 const card=page.locator('[data-observation-card="recent-upload"]');
 await card.locator('select').selectOption('lab');
 await card.locator('[type=checkbox]').check();
 const reason=card.locator('[name=reason]');
 await reason.fill('Draft decision');
 const polled=page.waitForResponse(r=>r.url().includes('/nmap-observations/assignments?'));
 await (await polled).finished();
 await page.waitForFunction(()=>document.querySelector('#nmapAssignmentStatus').classList.contains('good')&&document.querySelectorAll('[data-observation-card]').length===51);
 assert.equal(await card.locator('select').inputValue(),'lab');
 assert.equal(await reason.inputValue(),'Draft decision');
 assert.equal(await card.locator('[type=checkbox]').isChecked(),true);
 assert.equal(await reason.evaluate(n=>n===document.activeElement),true);
 assert.deepEqual(writes,[]);
 page.off('request',watch);
 for(const pair of routes)await page.unroute(...pair);
 console.log('Scope history, exact Library assignments and polling drafts passed',width);
}
async function checkWorkstationPivot(page,width){
 const network='**/api/network-map',layouts='**/api/workspaces/layouts';
 const base={scope_id:'lab',scope_label:'Lab',services:[],sources:[],interfaces:[],routes:[],mac_observations:[],scan_observations:[]};
 const nodes=[{...base,id:'lanA',label:'First',kind:'subnet',network:'192.0.2.0/25'},
   {...base,id:'lanB',label:'Second',kind:'subnet',network:'192.0.2.128/25'},
   {...base,id:'elsewhere',label:'Elsewhere',kind:'host',scope_id:'other',scope_label:'Other',ip:'192.0.2.99'}],edges=[];
 for(let i=1;i<=100;i++){
   const id='work'+i;
   nodes.push({...base,id,kind:'host',label:'Workstation '+i,ip:'192.0.2.'+(i===100?170:i)});
   edges.push({id:'e'+i,source:id,target:i===100?'lanB':'lanA',relation:'subnet_membership',label:'Member'});
 }
 const graph=route=>route.fulfill({json:{generated_at:run.created_at,nodes,edges,summary:{},warnings:[]}});
 let style='grouped',releaseLayout;
 const waitForTopology=new Promise(resolve=>{releaseLayout=resolve});
 const list=async route=>{
   if(style==='individual')await waitForTopology;
   return route.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[
   {layout_id:'desk',name:'Desk',owner:'tester',is_default:true,version:1,snapshot:{layoutMode:'hierarchy',lineFormat:1,endpointStyles:[['lanA',style]]}}]}});
 };
 await page.route(network,graph);await page.route(layouts,list);
 const url='https://nct.invalid/network-map?mapScope=lab&mapIP=192.0.2.99';
 await page.goto(url);
 await page.locator('#map [data-node=lanA] [data-group-host=work99].selected').waitFor();
 await page.waitForFunction(()=>{
   const row=document.querySelector('#map [data-group-host=work99].selected')?.getBoundingClientRect();
   const area=document.querySelector('#mapCanvas').getBoundingClientRect();
   return row&&row.width>0&&row.top>=area.top&&row.bottom<=area.bottom&&row.left>=area.left&&row.right<=area.right;
 });
 assert.equal(await page.locator('#map .node.grouped').count(),1);
 assert.equal(await page.locator('#map [data-node=work99],#map [data-node=elsewhere]').count(),0);
 await page.click('#clear');
 assert.equal(await page.locator('#map .node.grouped').count(),0);
 style='individual';
 await page.goto(url);
 await page.locator('#map [data-node=lanA]').waitFor();
 assert.equal(await page.locator('#map [data-group-host=work99]').count(),0);
 releaseLayout();
 await page.locator('#map [data-node=work99].selected.search-match').waitFor();
 assert.equal(await page.locator('#map .node.grouped').count(),0);
 await page.unroute(network,graph);await page.unroute(layouts,list);
 console.log('Scoped workstation grouped row, adjacent subnet, Clear and Individual passed',width);
}
async function checkIpMenu(page,width){
 const base='https://nct.invalid',ip='192.0.2.10',shortcut='.ip-shortcut[data-ip="'+ip+'"]';
 const ring=page.locator('#ipQuick[open]'),action=name=>ring.locator('[data-action="'+name+'"]');
 const capture=()=>page.evaluate(()=>{window.open=(url,target,features)=>{window.shortcut={url,target,features}}});
 const link=async()=>{
   const {url,target,features}=await page.evaluate(()=>window.shortcut);
   assert.equal(target,'_blank');assert.equal(features,'noopener');return new URL(url,base);
 };
 const press=async locator=>{
   await locator.scrollIntoViewIfNeeded();
   const box=await locator.boundingBox();
   await page.mouse.move(box.x+6,box.y+box.height/2);
   await page.mouse.down({button:'right'});await ring.waitFor();
 };
 const release=()=>page.mouse.up({button:'right'});
 const inventory=base+'/analysis?inventoryScope=lab&inventoryIP='+ip+'#networkOverview';
 await page.goto(inventory);
 const btn=page.locator('#networkHostRows '+shortcut).first();
 await btn.waitFor();await btn.press('Enter');await ring.waitFor();
 assert.equal(await ring.locator('.ip-action').count(),6);
 assert.equal(await ring.locator('#ipQuickScope').innerText(),'Lab');
 await page.keyboard.press('Escape');await ring.waitFor({state:'hidden'});
 await press(page.locator('.host-title').first());await release();
 assert.equal(await ring.isVisible(),false);
 const mapPage='https://nct.invalid/network-map?**';
 const isolated=r=>r.fulfill({contentType:'text/html',body:'<p>Isolated Map tab</p>'});
 await page.context().route(mapPage,isolated);
 await press(page.locator('.host-title').first());
 const opening=page.waitForEvent('popup');
 await action('map').hover();await release();
 const popup=await opening;
 await popup.getByText('Isolated Map tab').waitFor();
 assert.equal(await popup.evaluate(()=>window.opener===null),true);
 const map=new URL(popup.url());
 await popup.close();await page.context().unroute(mapPage,isolated);
 assert.equal(map.searchParams.get('mapScope'),'lab');assert.equal(map.searchParams.get('mapIP'),ip);
 assert.equal(await page.inputValue('#networkSearch'),'='+ip);
 await page.goto(map.href);
 const selected=page.locator('#map .group-host-row.selected[data-group-host="ip:lab:192.0.2.10"]');
 await selected.waitFor();
 assert.equal(await page.locator('#map .node.grouped').count(),1);
 assert.equal(await page.locator('#map [data-node="ip:lab:192.0.2.10"]').count(),0);
 await selected.waitFor();await page.locator('#selectedObjectSummary '+shortcut+',#details '+shortcut+':visible').first().waitFor();
 assert.equal(await page.inputValue('#mapScopeFilter'),'lab');
 await selected.click({button:'right'});await page.locator('#mapContextMenu').waitFor();
 await page.keyboard.press('Escape');
 await press(selected);await page.keyboard.press('Escape');await release();
 assert.equal(await page.isVisible('#mapContextMenu'),false);
 await openTechnical(page,'lab');
 const tech=page.locator('#techCanvas g[aria-label*="Inspect"]').first();
 await press(tech);await release();
 assert.equal(await page.isVisible('#technicalMap'),true);
 await tech.press('Enter');await page.locator('#techInfo '+shortcut).first().click();
 await action('communications').click();await page.locator('#cmBody').getByText('Nmap reported open').waitFor();
 await page.click('#cmClose');await page.click('#techClose');
 await page.click('#clear');assert.ok(!new URL(page.url()).searchParams.has('mapIP'));
 await page.goto(base+'/analysis?passiveScope=lab#passiveInventory');
 const passive=page.locator('#passiveRows '+shortcut);
 await capture();
 await press(page.locator('#passiveRows code').first());
 await ring.getByRole('button',{name:'Close'}).hover();await release();
 assert.equal(await ring.isVisible(),false);
 assert.equal(await page.evaluate(()=>window.shortcut),undefined);
 await passive.click();await action('analyze').click();
 assert.equal((await link()).href,inventory);
 await passive.click();await action('hunt').click();
 assert.equal((await link()).searchParams.get('huntIP'),ip);
 await passive.click();await action('cves').click();
 const cves=await link();
 assert.equal(cves.searchParams.get('huntScope'),'lab');assert.equal(cves.searchParams.get('huntCVEs'),'1');
 const latest='**/api/retained-host-scan?**';
 let mode='blocked',reads=0;
 const scans=route=>{
   reads++;
   const u=new URL(route.request().url());
   assert.equal(u.searchParams.get('scope'),'lab');assert.equal(u.searchParams.get('ip'),ip);
   assert.equal(route.request().method(),'GET');
   if(mode==='older'&&u.searchParams.get('offset')==='0')return route.fulfill({json:{revision:'test',next_offset:12}});
   if(mode==='older'){
     assert.equal(u.searchParams.get('revision'),'test');assert.equal(u.searchParams.get('offset'),'12');
     return route.fulfill({json:{match:null}});
   }
   return route.fulfill(mode==='blocked'?{status:403,json:{}}:{json:{match:mode==='missing'?null:{ip,scope_id:'lab',date:'2030-01-01',run_id:'example'}}});
 };
 await page.route(latest,scans);
 for(const state of ['blocked','missing','older','ready']){
   mode=state;await passive.click();await action('latest').click();
   if(state==='ready')break;
   if(state==='older'){
     const more=ring.getByRole('button',{name:'Check older scans'});
     await more.waitFor();assert.equal(reads,3);await more.click();
   }
   await ring.getByText(state==='blocked'?/Saved scans unavailable/:/No completed/).waitFor();
   assert.equal(await ring.locator('a').count(),0);await page.keyboard.press('Escape');
 }
 const url=await ring.locator('a').getAttribute('href');await page.unroute(latest,scans);
 const result='**/api/scan-runs/example/analysis';
 let scope='lab';
 const report=r=>r.fulfill({json:{current_network_scope:{scope_id:scope,scope_label:'Test'},metadata:{status:'completed'},
   analysis:{hosts:[ip,'192.0.2.100'].map(ip=>({ip,state:'up',os_group:'Unclassified',ports:[]})),host_count:2}}});
 await page.route(result,report);await page.goto(base+url);
 await page.locator('.host-row.evidence-focus').waitFor();
 assert.equal(await page.locator('.host-row:visible').count(),1);
 scope='other';await page.reload();await page.locator('#analysisStatus').getByText(/no longer matches/).waitFor();
 assert.equal(await page.locator('.host-row').count(),0);
 await page.unroute(result,report);
 const unresolved='**/api/analysis/network/page**',options='**/api/nmap-assignment-scopes';
 const unknown=r=>r.fulfill({json:{hosts:[{ip}],source:{},network_scopes:[],pagination:{total:1,offset:0,limit:25}}});
 const scopes=r=>r.fulfill({json:[{scope_id:'other',label:'Other campus'}]});
 await page.route(unresolved,unknown);await page.route(options,scopes);
 await page.goto(base+'/analysis#networkOverview');await btn.click();
 const select=ring.locator('select');
 await select.locator('option[value=other]').waitFor({state:'attached'});
 assert.equal(await select.inputValue(),'');await select.selectOption('other');
 assert.equal(await ring.locator('#ipQuickScope').innerText(),'Other campus');
 await page.keyboard.press('Escape');
 await page.unroute(unresolved,unknown);await page.unroute(options,scopes);
 console.log('Scoped IP menu, gestures, Map, passive IPs and retained scan links passed',width);
}
async function checkOwnership(page,width,guide){
 const url='https://nct.invalid/settings/mission-environment#observedCoveragePanel';
 await page.goto(url);
 const first=page.locator('#observedRows tr').first();
 await first.getByText('Likely internal',{exact:true}).waitFor();
 await first.locator('button.owner-edit').click();
 assert.equal(await page.inputValue('#ownerScope'),'lab');
 assert.ok(await page.isDisabled('#ownerScope'));
 assert.equal(await page.inputValue('#ownerCidr'),'192.0.2.0/24');
 assert.match(await page.innerText('#ownerBasis'),/awaiting review/);
 await page.selectOption('#ownerValue','internal');
 await page.fill('#ownerReason','Confirmed by <partner>');
 await page.click('#ownerSave');
 await first.getByText('Internal',{exact:true}).waitFor();
 await first.locator('button.owner-edit').click();
 await page.click('#ownerPast summary');
 await page.getByText(/Training.*Confirmed by <partner>/).waitFor();
 await page.selectOption('#ownerValue','automatic');
 await page.fill('#ownerReason','Awaiting another review');
 await page.click('#ownerSave');
 await first.getByText('Likely internal',{exact:true}).waitFor();
 await page.click('#addOwner');
 await page.selectOption('#ownerScope','other');
 await page.fill('#ownerCidr','192.0.2.0/24');
 await page.selectOption('#ownerValue','external');
 await page.fill('#ownerReason','Outside partner network');
 await page.click('#ownerSave');
 await page.locator('#ownershipCount').filter({hasText:'2'}).waitFor();
 assert.ok((await page.innerText('#ownershipStatus')).includes('Other · 192.0.2.0/24 · External'));
 await page.click('#ownershipCount');
 assert.match(await page.innerText('#ownershipList'),/Other · 192\.0\.2\.0\/24 · External/);
 assert.match(await first.innerText(),/Likely internal/);
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 console.log('Scoped ownership, review history, withdrawal and same CIDR in two scopes passed',width,guide);
 // Delay each leg of a scope change until a newer page has already rendered.
 for(const slow of ['page','records']){
   const pages='**/api/mission-environment?**',records='**/api/network-scopes?include_archived=true';
   let release,notify,holdRecords=false;
   const held=new Promise(resolve=>{release=resolve}),started=new Promise(resolve=>{notify=resolve});
   const delay=async()=>{notify();await held};
   const servePage=async route=>{
     const offset=Number(new URL(route.request().url()).searchParams.get('offset'));
     if(offset===100){
       if(slow==='page')await delay();
       else holdRecords=true;
     }
     const scope={scope_id:'s'+offset,scope_label:'Office '+offset,blind_spots:[]};
     return route.fulfill({json:{scope_total:201,scopes:[scope],can_edit:true,tools:[],
       special_role_definitions:[],special_device_roles:[],special_role_catalog:[],
       observed_networks:[{...scope,network:'192.0.2.0/24',network_name:'Network '+offset}]}});
   };
   const serveRecords=async route=>{
     if(holdRecords){holdRecords=false;await delay()}
     return route.fulfill({json:[]});
   };
   await page.route(pages,servePage);await page.route(records,serveRecords);
   await page.reload();await page.locator('#ownerNext').waitFor();
   await page.click('#ownerNext');await started;
   await page.click('#ownerNext');
   await page.locator('#observedRows').getByText('Office 200',{exact:true}).waitFor();
   const late=page.waitForResponse(r=>r.url().includes(slow==='page'?'offset=100':'include_archived=true'));
   release();await (await late).finished();
   await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve()))));
   assert.match(await first.innerText(),/Office 200/);
   assert.equal(await page.innerText('#ownerPage'),'Scopes 201–201 of 201');
   await first.locator('button.owner-edit').click();
   assert.equal(await page.inputValue('#ownerScope'),'s200');
   await page.click('#closeOwner');
   await page.unroute(pages,servePage);await page.unroute(records,serveRecords);
 }
 console.log('Out-of-order Mission Environment and scope list responses ignored',width,guide);
}
async function checkViewingScope(page,width){
 const scopes=[{scope_id:'lab',label:'Lab'},{scope_id:'other',label:'Other'}];
 const inv='**/api/analysis/network/page**';
 let rejectSwitch=false;
 const inventory=route=>{
   const selected=new URL(route.request().url()).searchParams.get('scope');
   if(rejectSwitch)return route.fulfill({status:503,json:{detail:'Scope temporarily unavailable'}});
   const hosts=scopes.filter(s=>!selected||s.scope_id===selected).map(s=>({
     host_key:s.scope_id+'-1',scope_id:s.scope_id,scope_label:s.label,hostname:s.label+'-station',ip:'192.0.2.1'
   }));
   return route.fulfill({json:{hosts,host_count:hosts.length,nmap_host_count:hosts.length,
     source:{scope_summaries:[]},network_scopes:scopes,facets:{subnets:[]},pagination:{total:hosts.length,offset:0,limit:25}}});
 };
 await page.route(inv,inventory);
 await page.goto('https://nct.invalid/analysis?inventoryScope=lab&inventoryIP=192.0.2.1#networkOverview');
 await page.locator('.network-host-row').first().waitFor();
 assert.equal(await page.inputValue('#networkSearch'),'=192.0.2.1');
 await page.selectOption('#networkScopeFilter','other');
 await page.locator('#networkHostRows').getByText('Other',{exact:false}).first().waitFor();
 assert.equal(new URL(page.url()).searchParams.get('inventoryScope'),'other');
 const nav=href=>page.locator('[data-task-href="'+href+'"]').first().getAttribute('href');
 assert.equal(await nav('/network-map#mapWorkspace'),'/network-map?mapScope=other#mapWorkspace');
 assert.equal(await nav('/hunting#huntOverview'),'/hunting?huntScope=other#huntOverview');
 assert.equal(new URL(page.url()).searchParams.has('inventoryIP'),false);
 await page.reload();
 await page.locator('.network-host-row').first().waitFor();
 assert.equal(await page.inputValue('#networkScopeFilter'),'other');
 assert.equal(await page.inputValue('#networkSearch'),'');
 rejectSwitch=true;
 await page.selectOption('#networkScopeFilter','lab');
 await page.locator('#networkStatus').getByText('Scope temporarily unavailable').waitFor();
 assert.equal(await page.locator('.network-host-row').count(),0);
 assert.equal(await page.innerText('#networkExportCount'),'');
 assert.match(await page.textContent('#networkOutliersSummary'),/^Least Frequency Analysis/);
 assert.equal(await page.isDisabled('#exportNetworkEndpoints'),true);
 rejectSwitch=false;
 await page.selectOption('#networkScopeFilter','other');
 await page.locator('.network-host-row').first().waitFor();
 assert.equal(await page.isEnabled('#exportNetworkEndpoints'),true);
 const switchPanel=hash=>page.locator('a[data-task-href="/analysis#'+hash+'"]').first().evaluate(a=>a.click());
 await switchPanel('passiveInventory');
 await page.locator('#passiveScope option[value="lab"]').waitFor({state:'attached'});
 await switchPanel('networkOverview');
 await page.selectOption('#networkScopeFilter','lab');
 await page.locator('#networkHostRows').getByText('Lab',{exact:false}).first().waitFor();
 await page.goBack();await page.goBack();
 await page.locator('#networkHostRows').getByText('Other',{exact:false}).first().waitFor();
 assert.equal(await page.inputValue('#networkScopeFilter'),'other');
 await page.goForward();await page.goForward();
 await page.locator('#networkHostRows').getByText('Lab',{exact:false}).first().waitFor();
 assert.equal(await page.inputValue('#networkScopeFilter'),'lab');
 const longId='scope_'+'a'.repeat(140);
 const longRequest=page.waitForRequest(r=>r.url().includes('/network/page?')&&new URL(r.url()).searchParams.get('scope')===longId);
 await page.goto('https://nct.invalid/analysis?inventoryScope='+longId+'#networkOverview');
 await longRequest;
 await page.locator('#networkPageSummary').getByText('0 matching rows').waitFor();
 assert.equal(await page.inputValue('#networkScopeFilter'),longId);
 await page.unroute(inv,inventory);
 const library='**/api/evidence-library?**',filters=[];
 const catalog=route=>{
   const scope=new URL(route.request().url()).searchParams.get('scope');filters.push(scope);
   return route.fulfill({json:{total:scope?2:3,unassigned_count:2,scopes:[],items:[],device_coverage:'test'}});
 };
 await page.route(library,catalog);
 await page.goto('https://nct.invalid/evidence-library');
 await page.locator('#libraryUnassigned').waitFor();
 assert.match(await page.innerText('#libraryUnassigned'),/2$/);
 await page.click('#libraryUnassigned');
 await page.locator('#libraryStatus').getByText('2 matching',{exact:false}).waitFor();
 assert.deepEqual(filters,['','__unknown__']);
 await page.unroute(library,catalog);
 await page.goto('https://nct.invalid/network-map');
 await page.click('#toggleMapControls');
 await page.selectOption('#mapScopeFilter','other');
 assert.equal(new URL(page.url()).searchParams.get('mapScope'),'other');
 assert.equal(await nav('/analysis#networkOverview'),'/analysis?inventoryScope=other#networkOverview');
 await page.reload();
 await page.waitForSelector('#mapScopeFilter option[value="other"]',{state:'attached'});
 assert.equal(await page.inputValue('#mapScopeFilter'),'other');
 await page.locator('a[data-task-href="/network-map#mapFilesPanel"]').first().evaluate(a=>a.click());
 await page.locator('#exportMapJson:enabled').waitFor();
 assert.equal(await page.inputValue('#mapFileScope'),'other');
 const download=async id=>{
   const [file]=await Promise.all([page.waitForEvent('download'),page.click(id)]);
   return JSON.parse(fs.readFileSync(await file.path(),'utf8'));
 };
 await page.selectOption('#mapFileScope','lab');
 await page.click('#previewVisio');
 await page.locator('#technicalMap[open] #techVisio:enabled').waitFor();
 assert.equal(await page.inputValue('#techScope'),'lab');
 assert.ok(await page.locator('#techFields').evaluate(el=>el.open));
 await page.click('#techClose');
 await page.goBack();
 await page.waitForFunction(()=>location.hash==='#mapWorkspace'&&document.getElementById('mapScopeFilter').value==='other');
 assert.equal(await page.inputValue('#mapFileScope'),'other');
 await page.goForward();
 await page.waitForFunction(()=>location.hash==='#mapFilesPanel'&&document.getElementById('mapScopeFilter').value==='lab');
 assert.equal((await download('#exportMapJson')).topology.scope_id,'lab');
 await page.locator('a[data-task-href="/network-map#mapWorkspace"]').first().evaluate(a=>a.click());
 await page.locator('#mapScopeFilter').evaluate(el=>{el.value='other';el.dispatchEvent(new Event('change',{bubbles:true}))});
 await page.goBack();
 await page.waitForFunction(()=>location.hash==='#mapFilesPanel'&&document.getElementById('mapFileScope').value==='lab');
 assert.equal((await download('#exportMapJson')).topology.scope_id,'lab');
 await page.goForward();
 await page.waitForFunction(()=>location.hash==='#mapWorkspace'&&document.getElementById('mapScopeFilter').value==='other');
 await page.locator('a[data-task-href="/network-map#mapFilesPanel"]').first().evaluate(a=>a.click());
 const compact=await download('#exportMapJson');
 assert.equal(compact.export_kind,'single_scope');
 assert.equal(compact.topology.scope_id,'other');
 assert.equal(compact.topology.nodes.length,1);
 assert.match(await page.innerText('#mapExportSummary'),/1 retained node · 0 links/);
 assert.doesNotMatch(JSON.stringify(compact),/192\.0\.2\.10|Branch LAN|manual_positions|presentation|"lab"/);
 const decision=accept=>page.once('dialog',async d=>{assert.match(d.message(),/all scopes/);await (accept?d.accept():d.dismiss())});
 let count=0;const track=()=>count++;
 page.on('download',track);decision(false);await page.click('#exportMapFull');
 decision(true);const full=await download('#exportMapFull');
 assert.equal(count,1);page.off('download',track);
 assert.equal(full.export_kind,'full_map');assert.ok(full.presentation.manual_positions);
 assert.ok(full.topology.nodes.some(n=>n.scope_id==='lab'));
 await page.selectOption('#mapFileScope','');
 assert.equal(await page.isDisabled('#exportMapJson'),true);
 assert.equal(new URL(page.url()).searchParams.has('mapScope'),false);
 await page.goto('https://nct.invalid/network-map?mapScope=missing#mapFilesPanel');
 await page.locator('#exportMapFull:enabled').waitFor();
 assert.equal(await page.inputValue('#mapFileScope'),'missing');
 assert.equal(await page.isDisabled('#exportMapJson'),true);
 console.log('Scoped downloads, cancellation, missing scope and reload passed',width);
}
async function checkHuntReasons(page,width){
 // Exercise the retained page and filter workflow without contacting any host.
   const item={host_key:'test',scope_id:'lab',ip:'192.0.2.1',category:'Remote Access & Administration',port:22,protocol:'tcp',
     service:'ssh',state:'open',reach_assessment:{label:'Internal only',classification:'internal_only',summary:'External access blocked by retained policy.'},match_basis:['port 22/tcp','fingerprint: ssh'],evidence_states:['exposed','inferred','observed','correlated']};
   const transfer={...item,category:'File Transfer',match_basis:['capability inference: SSH may provide SCP/SFTP file transfer'],
     evidence_states:['exposed','inferred']};
   const observed={...item,category:'Other',port:8022,reach_assessment:null,state:'open|filtered',evidence_states:['exposed','observed'],match_basis:['fingerprint: ssh']};
 const api='**/api/hunting/network/**',queries=[];
 const serve=route=>{
   const url=new URL(route.request().url()),exposure=url.searchParams.get('exposure');
   const source={scope_summaries:[],display_name:'Test inventory'};
   const searchsploit={match_count:1,exposure_facets:[{classification:'internal_only',label:'Internal only',match_count:1}]};
   if(url.pathname.endsWith('/overview'))return route.fulfill({json:{source,empty_scope:url.searchParams.get('scope')==='other'?{scope_id:'other',label:'Other'}:null,network_scopes:[{scope_id:'lab',label:'Lab'}],hunt_revision:'a'.repeat(64),searchsploit,findings:[],hosts:[],finding_count:3}});
   if(url.searchParams.get('scope')==='other')return route.fulfill({json:{findings:[],hosts:[],pagination:{total_host_groups:0,total_findings:0,offset:0,limit:25}}});
   queries.push(exposure);
   const findings=[item,transfer,observed].filter(n=>!exposure||n.reach_assessment?.classification===exposure);
   return route.fulfill({json:{findings,hosts:[],searchsploit:{matches:[{...item,exposure:item.reach_assessment,candidates:[]}]},
     pagination:{total_host_groups:1,total_findings:findings.length,offset:0,limit:25}}});
 };
 await page.route(api,serve);
 await page.goto('https://nct.invalid/hunting');
 const summary=page.locator('#findingSummaryRows');
 const badge=summary.locator('.dataset-filter').first();
 const measure=await badge.evaluate(b=>{
   const td=b.closest('td'),rect=b.getBoundingClientRect(),cell=td.getBoundingClientRect();
   return [rect.width,rect.height,rect.right<=cell.right&&b.scrollWidth<=b.clientWidth+1,cell.width];
 });
 console.log('Dataset sizing',width,measure);
 assert.ok(measure[2]&&measure[1]<43&&measure[0]>0);
 if(measure[1]>26)assert.ok(measure[0]<=128);
 const ports=summary.locator('.finding-transport-cell');
 assert.equal(await ports.count(),2);
 assert.match(await ports.first().innerText(),/Internal only/);
 const reportLink=await ports.first().getByText('Saved reports',{exact:false}).getAttribute('href');
 const url=new URL(reportLink,page.url());
 assert.equal(url.hash,'#exposureReportPanel');
 assert.equal(url.searchParams.get('huntScope'),'lab');
 assert.equal(url.searchParams.get('huntPort'),'22');
 assert.match(await ports.last().innerText(),/Open or filtered/);
 assert.match(await ports.last().innerText(),/Not assessed/);
 assert.doesNotMatch(await ports.last().innerText(),/Internal only/);
 assert.equal(await summary.locator('.chip.exposed').count(),0);
 await ports.first().locator('summary').click();
 assert.match(await ports.first().innerText(),/External access blocked/);
 const reason=summary.locator('button.inferred');
 await reason.press('Enter');
 const dialog=page.locator('#inferenceDialog');
 assert.equal(await dialog.locator('li').count(),2);
 assert.match(await dialog.innerText(),/22\/tcp/);
 assert.match(await dialog.innerText(),/Also correlated/);
 assert.match(await dialog.innerText(),/SCP\/SFTP/);
 assert.doesNotMatch(await dialog.innerText(),/8022/);
 await page.keyboard.press('Escape');
 assert.equal(await dialog.isVisible(),false);
 await page.locator('#networkFiltersPanel > summary').click();
 const exposure=page.locator('#exposureFilter');
 const parent=exposure.locator('xpath=ancestor::details[1]');
 if(!await exposure.isVisible())await parent.locator(':scope > summary').click();
 await exposure.selectOption('internal_only');
 await page.locator('#findingRows .finding-row').first().waitFor();
 assert.equal(queries.at(-1),'internal_only');
 assert.equal(await page.locator('#findingRows .finding-row').count(),2);
 assert.doesNotMatch(await page.innerText('#findingRows'),/8022/);
 const single=page.locator('#findingRows button.inferred').last();
 assert.match(await page.locator('#findingRows .finding-transport-cell').first().innerText(),/Internal only/);
 await single.click();assert.equal(await dialog.locator('li').count(),1);
 assert.match(await dialog.innerText(),/File Transfer/);
 await dialog.getByRole('button',{name:'Close'}).click();
 assert.equal(await dialog.isVisible(),false);
 await exposure.selectOption('');
 await summary.locator('.finding-transport-cell').nth(1).waitFor();
 assert.equal(queries.at(-1),null);
 const scoped=page.waitForRequest(r=>r.url().includes('/network/page?')&&new URL(r.url()).searchParams.get('scope')==='lab');
 await page.selectOption('#huntScopeFilter','lab');await scoped;
 await page.locator('#findingRows .finding-row').first().waitFor();
 assert.equal(new URL(page.url()).searchParams.get('huntScope'),'lab');
 await page.reload();await page.locator('#findingRows .finding-row').first().waitFor();
 assert.equal(await page.inputValue('#huntScopeFilter'),'lab');
 const cancelFull=page.waitForEvent('dialog').then(async d=>{assert.match(d.message(),/all scopes/);await d.dismiss()});
 await page.click('#exportHuntJson');await cancelFull;
 const empty=page.waitForRequest(r=>r.url().includes('/network/page?')&&new URL(r.url()).searchParams.get('scope')==='other');
 await page.goto('https://nct.invalid/hunting?huntScope=other#huntOverview');await empty;
 assert.equal(await page.inputValue('#huntScopeFilter'),'other');
 assert.match(await page.locator('#huntScopeFilter option:checked').textContent(),/Other · No findings/);
 for(const candidates of [true,false]){
   const request=page.waitForRequest(r=>r.url().includes('/api/hunting/network/page?'));
   await page.goto('https://nct.invalid/hunting?huntScope=lab&huntIP=192.0.2.1'+(candidates?'&huntCVEs=1':'')+'#systemsPanel');
   const params=new URL((await request).url()).searchParams;
   assert.equal(params.get('scope'),'lab');assert.equal(params.get('search'),'=192.0.2.1');
   assert.equal(params.get('cve_status'),candidates?'with_cve':null);
   await page.locator('#systemsPanel .ip-shortcut:visible').first().click();
   assert.equal(await page.innerText('#ipQuickAddress'),'192.0.2.1');
   await page.keyboard.press('Escape');
 }
 await page.unroute(api,serve);
 console.log('Hunt dataset badge, inference details and Reach filter',width,measure);
}
async function checkCommunicationLinks(page,directions){
 const diagram=page.locator('#cmBody .cm-graph');
 await diagram.waitFor();
 const result=await diagram.evaluate(async graph=>{
  // ResizeObserver runs after layout. Check geometry in visible screen coordinates.
  await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
  const host=graph.querySelector('.cm-root').getBoundingClientRect();
  const paths=graph.querySelectorAll('.cm-link');
  const cards=[...graph.querySelectorAll('.cm-node')];
  return {count:paths.length,rows:cards.map((card,i)=>{
   const box=card.getBoundingClientRect(),p=paths[i],matrix=p.getScreenCTM();
   const start=p.getPointAtLength(0).matrixTransform(matrix),end=p.getPointAtLength(p.getTotalLength()).matrixTransform(matrix);
   const atHost=Math.abs(start.x-host.right)<1&&start.y>host.top+4&&start.y<host.bottom-4;
   const atCard=Math.abs(end.x-box.left)<1&&Math.abs(end.y-box.top-box.height/2)<1;
   const direction=(p.hasAttribute('marker-start')?'in':'')+(p.hasAttribute('marker-end')?'out':'');
   return {atHost,atCard,direction,y:start.y,label:card.querySelector('.cm-direction').textContent};
  })};
 });
 assert.equal(result.count,directions.length);
 assert.deepEqual(result.rows.map(r=>r.direction),directions);
 const labels={in:'To selected IP',out:'From selected IP',inout:'Both ways','':'Same IP'};
 assert.deepEqual(result.rows.map(r=>r.label),directions.map(d=>labels[d]));
 assert.ok(result.rows.every(r=>r.atHost&&r.atCard),JSON.stringify(result));
 assert.equal(new Set(result.rows.map(r=>r.y)).size,directions.length);
 assert.ok(await page.locator('#communicationMap').evaluate(e=>e.scrollWidth<=e.clientWidth+1));
}
async function openTechnical(page,id){
 const active=await page.inputValue('#mapScopeFilter');
 await page.click('#openTechnical');
 if(!active){
   await page.locator('#techScopeChooser[open]').waitFor();
   assert.equal(await page.inputValue('#techScopeChoice'),'');
   assert.equal(await page.isDisabled('#techOpenChoice'),true);
   assert.equal(await page.isVisible('#technicalMap'),false);
   await page.selectOption('#techScopeChoice',id);
   await page.click('#techOpenChoice');
 }
 await page.locator('#technicalMap[open]').waitFor();
 assert.equal(await page.inputValue('#techScope'),active||id);
 assert.equal(await page.inputValue('#mapScopeFilter'),active);
}
async function checkMapModes(page,width,guide){
 const base={scope_id:'lab',scope_label:'Lab',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const nodes=[{...base,id:'border',label:'Border',kind:'gateway'}],edges=[];
 for(let i=0;i<4;i++){
  nodes.push({...base,id:'switch'+i,label:'Switch '+i,kind:'device'},
    {...base,id:'net'+i,label:'LAN '+(3-i),network:'192.0.2.'+(i*32)+'/27',kind:'subnet'});
  edges.push({id:'up'+i,source:'border',target:'switch'+i,relation:'topology_neighbor',label:'Neighbor'},
    {id:'down'+i,source:'switch'+i,target:'net'+i,relation:'directly_connected',label:'Connected'});
 }
 await page.route('**/api/network-map',route=>route.fulfill({json:{
  generated_at:run.created_at,nodes,edges,summary:{gateways:1,devices:4,subnets:4,relationships:8},warnings:[]
 }}));
 await page.goto('https://nct.invalid/network-map');
 await page.locator('[data-node="border"]').first().waitFor();
 const settle=()=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))));
 const boxes=()=>page.locator('#map .node').evaluateAll(items=>Object.fromEntries(items.map(n=>{
  const rect=n.querySelector('rect').getBoundingClientRect();
  return [n.dataset.node,{x:rect.x+rect.width/2,y:rect.y+rect.height/2,w:rect.width,h:rect.height}];
 })));
 // Measure the viewport and objects in the same animation frame. The shell
 // may still be sizing the operator guide during the first map paint.
 const centered=()=>page.waitForFunction(()=>{
  const canvas=document.querySelector('#mapCanvas'),r=canvas.getBoundingClientRect();
  const boxes=Array.from(canvas.querySelectorAll('#map .node'),n=>n.querySelector('rect').getBoundingClientRect());
  const x=(Math.min(...boxes.map(b=>b.left))+Math.max(...boxes.map(b=>b.right)))/2;
  const y=(Math.min(...boxes.map(b=>b.top))+Math.max(...boxes.map(b=>b.bottom)))/2;
  return boxes.length===9&&Math.abs(x-r.left-canvas.clientLeft-canvas.clientWidth/2)<3&&
    Math.abs(y-r.top-canvas.clientTop-canvas.clientHeight/2)<3;
 });
 const topDown=async()=>{
  assert.equal(await page.inputValue('#edgeStyle'),'orthogonal');
  assert.ok(await page.isEnabled('#edgeStyle'));
  const b=await boxes();await centered();
  for(let i=0;i<4;i++){
   const d=b['switch'+i],s=b['net'+i];
   assert.ok(b.border.y+b.border.h/2<d.y-d.h/2&&d.y+d.h/2<s.y-s.h/2,'gateway, device and subnet should form separate levels');
   assert.ok(Math.abs(d.x-s.x)<24,'each subnet belongs under its own switch');
  }
 };
 const radial=async()=>{
  assert.equal(await page.inputValue('#edgeStyle'),'direct');
  assert.ok(await page.isEnabled('#edgeStyle'));
  const b=await boxes(),hub=b.border;await centered();
  const spokes=Array.from({length:4},(_,i)=>b['switch'+i]);
  for(const key of ['x','y']){
   assert.ok(Math.min(...spokes.map(n=>n[key]))<hub[key]-40&&Math.max(...spokes.map(n=>n[key]))>hub[key]+40,'the hub should have branches on both sides');
  }
  const distance=n=>Math.hypot(n.x-hub.x,n.y-hub.y);
  for(let i=0;i<4;i++)assert.ok(distance(b['net'+i])>distance(spokes[i]),'subnets must fan out past the devices');
 };
 await settle();
 assert.equal(await page.inputValue('#layoutPreset'),'hierarchy');
 await topDown();
 await page.selectOption('#layoutPreset','web');await settle();await radial();
 await page.click('#toggleWorkspace');await settle();
 await page.click('#toggleMapControls');await settle();
 assert.equal(await page.locator('#mapControlSidebar #layoutPreset').count(),1);
 await page.selectOption('#layoutPreset','hierarchy');await settle();await topDown();
 await page.selectOption('#layoutPreset','web');await settle();await radial();
 await page.click('#closeMapControls');await page.click('#zoomFit');await settle();
 assert.ok(await page.evaluate(()=>{
   const b=currentContentBounds(),m=document.getElementById('miniMap').viewBox.baseVal;
   const v=document.getElementById('miniViewport').getBBox();
   return Math.abs(b.x+b.width/2-m.x-m.width/2)<2&&Math.abs(b.y+b.height/2-m.y-m.height/2)<2&&
     Math.abs(v.x+v.width/2-m.x-m.width/2)<3&&Math.abs(v.y+v.height/2-m.y-m.height/2)<3;
 }),'expanded drawing and viewport centered in the minimap');
 await page.click('#toggleLegend');
 await page.locator('#map [data-node=border] .node-title').click();await settle();
 await openTechnical(page,'lab');
 assert.equal(await page.inputValue('#techLayout'),'web');
 assert.equal(await page.inputValue('#techScope'),'lab');
 assert.match(await page.innerText('#techInfo'),/Border/);
 await page.click('#techClose');await settle();
 const legend=page.locator('#mapLegendOverlay'),panel=page.locator('#details');
 const aside=await panel.boundingBox(),key=await legend.boundingBox();
 assert.ok(key.width>150&&key.x+key.width<=aside.x-8,'legend clears device details');
 await page.click('#toggleDetails');await settle();
 const closed=await legend.boundingBox();
 assert.ok(closed.x+closed.width>key.x+key.width+200,'legend returns to the right');
 await page.click('#toggleDetails');await page.click('#toggleLegend');
 await page.click('#toggleWorkspace');await settle();
 assert.equal(await page.inputValue('#layoutPreset'),'web');
 await page.click('#toggleEditMode');await settle();await radial();
 await page.selectOption('#layoutPreset','hierarchy');await settle();await topDown();
 await page.click('#undoLayout');await settle();
 assert.equal(await page.inputValue('#layoutPreset'),'web');await radial();
 await page.click('#redoLayout');await settle();await topDown();
 console.log('Hierarchy and center-out Spider web in compact and expanded Map, Undo and Redo passed',width,guide);
}
async function checkDeviceTutorials(page,width){
 const prefs='**/api/workspaces/shell-preferences',auth='**/api/auth/me',vault='**/api/device-configs/vault',api='**/api/device-configs/review-queue';
 const mocks=[
  [prefs,r=>r.fulfill({json:{server_persistence:true,preference:{snapshot:{guide_enabled:false}}}})],
  [vault,r=>r.fulfill({json:{profiles:[],pending:[],events:[],scope:{scope_id:'lab',label:'Lab',version:1}}})],
  [api,r=>r.fulfill({json:{scope:'Lab',enabled:true,warnings:[],rows:[]}})]];
 for(const [path,fn] of mocks)await page.route(path,fn);
 for(const [role,tab,name,total] of [['analyst','collectionPlan','New Collection',20],['admin','deviceVault','Manage the Credential Vault',5]]){
   const identity=r=>r.fulfill({json:{authentication_enabled:true,analyst:{role,username:'tester'},active_collection:{enabled:true}}});
   await page.route(auth,identity);
   await page.goto('about:blank');await page.goto('https://nct.invalid/device-config#'+tab);
   await page.locator('#nct-account-status').filter({hasText:role}).waitFor({state:'attached'});
   await page.click('#nct-account-toggle');await page.click('#nct-tutorial-menu');
   const cards=page.locator('.nct-tutorial-track');
   if(role==='analyst')assert.equal(await cards.filter({hasText:'Manage the Credential Vault'}).count(),0);
   await page.locator('.nct-tutorial-topic > summary').filter({hasText:'Device configurations'}).click();
   await cards.filter({hasText:name}).first().locator('button').first().click();
   for(let i=1;i<=total;i++){
     await page.locator('#nct-tutorial-progress').filter({hasText:'Step '+i+' of '+total}).waitFor({timeout:4000});
     assert.ok((await page.innerText('#nct-tutorial-instruction')).length>15);
     if(role==='analyst'&&i<=19){
       if(i===4)assert.match(await page.innerText('#nct-tutorial-instruction'),/Management choices.*Skip for now/);
       assert.equal(await page.isVisible('#planPanel'),i>=6&&i<=18,'Plan visibility at step '+i);
       if(i!==17)assert.ok(await page.isVisible('.nct-tutorial-target'),'Visible tutorial target '+i);
     }
     if(i<total)await page.click('#nct-tutorial-next');
   }
   await page.click('#nct-tutorial-exit');await page.unroute(auth,identity);
 }
 for(const [path,fn] of mocks)await page.unroute(path,fn);
 console.log('Analyst and administrator tutorial tracks passed',width);
}
async function checkDeviceContexts(page,width){
 const api='**/api/device-configs/review-queue',auth='**/api/auth/me';
 const authMock=r=>r.fulfill({json:{authentication_enabled:true,analyst:{role:'analyst',username:'reviewer'},active_collection:{enabled:true}}});
 const base={address:'192.0.2.1',platforms:['VyOS'],history:[],profiles:[],reports:[]};
 const active={...base,scope_id:'lab',scope_label:'Lab',name:'Lab edge',status:'known',reason:'No reported neighbor link',fingerprint:'d'.repeat(64)};
 const second={...base,scope_id:'west',scope_label:'West',name:'West edge',status:'evidence',
   reason:'Evidence only',reports:[{kind:'Collection',roles:['Router'],platform:['VyOS'],source:{run:'c'.repeat(32),reporter:'West gateway'}}]};
 const writes=[];
 const watch=r=>{if(r.method()!=='GET')writes.push(r.url())};
 const queue=r=>r.fulfill({json:{scope:'Lab',scope_id:'lab',enabled:true,warnings:[],rows:[active,second]}});
 await page.route(auth,authMock);await page.route(api,queue);
 try{
   await page.goto('about:blank');await page.goto('https://nct.invalid/device-config#collectionPlan');
   await page.locator('#reviewTotals').filter({hasText:'1 evidence only'}).waitFor();
   await page.click('#reviewClose');await page.fill('#deviceName','Do not replace');await page.click('#planBack');
   page.on('request',watch);
   const rows=page.locator('#reviewList .review-row');
   await page.fill('#reviewSearch',base.address);
   assert.equal(await rows.count(),2);
   assert.equal(await page.locator('#reviewList .selected').count(),0);
   const west=page.getByRole('button',{name:'192.0.2.1 · West · Details',exact:true});
   if(await page.locator('#nct-guide-title').isVisible()){
     await page.focus('#reviewFilter');
     await page.focus('#reviewSearch');
     await page.locator('#nct-guide-description').filter({hasText:/scope, name, platform/}).waitFor({timeout:3000});
     await west.focus();
     await page.locator('#nct-guide-title').filter({hasText:/Review another scope/i}).waitFor({timeout:3000});
   }
   await west.click();
   const box=page.locator('#reviewList .review-info:visible');
   assert.deepEqual(await box.locator('button').allTextContents(),['Choose management address']);
   assert.ok(await page.locator('#reviewTable').evaluate(e=>e.offsetWidth-e.querySelector('th:last-child').getBoundingClientRect().right+e.getBoundingClientRect().left<4));
   assert.ok(await page.locator('#reviewScroll').evaluate(e=>e.scrollWidth<=e.clientWidth+1),
     'Scope, planning and Details should fit without scrolling sideways');
   assert.equal(await box.getByRole('link',{name:'Collection · West gateway'}).getAttribute('href'),
      '/evidence-library?device='+'c'.repeat(32));
   assert.ok(await page.isHidden('#planPanel'));
   assert.equal(await page.inputValue('#deviceName'),'Do not replace');
   await box.locator('.management-choose').click();
   assert.match(await page.innerText('#managementContext'),/West.*independently in Lab/);
   assert.equal(await rows.count(),1);
   assert.match(await rows.innerText(),/Lab edge/);
   assert.ok(await page.isHidden('#planPanel'));
   assert.equal(await page.inputValue('#deviceName'),'Do not replace');
   await rows.locator('.review-toggle').click();
   await box.locator('.management-skip').click();
   assert.equal(await rows.count(),0);
   await page.click('#managementBack');
   assert.equal(await page.inputValue('#reviewSearch'),base.address);
   assert.equal(await box.locator('a').count(),1);
   await page.selectOption('#reviewSource','skipped');
   assert.equal(await rows.count(),1);
   await rows.locator('.review-ip').click();
   assert.ok(await page.isHidden('#planPanel'));
   await box.getByRole('button',{name:'Undo skip'}).click();
   assert.equal(await rows.count(),0);
   await page.selectOption('#reviewSource','');
   assert.equal(await page.inputValue('#deviceName'),'Do not replace');
   await page.fill('#reviewSearch','West');
   assert.equal(await rows.count(),1);
   await page.selectOption('#reviewFilter','known');
   assert.equal(await rows.count(),0);
   await page.fill('#reviewSearch','');
   assert.equal(await rows.count(),1);
   assert.match(await rows.innerText(),/Lab/);
   await page.selectOption('#reviewFilter','evidence');
   assert.equal(await rows.count(),1);
   assert.match(await rows.innerText(),/West/);
   assert.ok(await rows.evaluate(el=>[...el.cells].filter(c=>c.offsetWidth>0&&getComputedStyle(c).visibility==='visible')
      .every(c=>c.scrollWidth<=c.clientWidth+1)));
   assert.deepEqual(writes,[]);
   console.log('Device evidence separated across scopes, exact source, existing draft and no contact passed',width);
 }finally{page.off('request',watch);await page.unroute(auth,authMock);await page.unroute(api,queue)}
}
async function checkDeviceReview(page,width){
 const api='**/api/device-configs/review-queue',auth='**/api/auth/me';
 const authMock=r=>r.fulfill({json:{authentication_enabled:true,analyst:{role:'analyst',username:'reviewer'},active_collection:{enabled:true}}});
 const peer={name:'switch <alpha>',address:'192.0.2.44',peer:true,platforms:['Cisco'],profiles:[],
  reports:[{kind:'LLDP',source:{run:'a'.repeat(32),reporter:'Core'},local:'eth1',roles:['Switch'],platform:['Cisco']}],
  fingerprint:'b'.repeat(64),status:'review',reason:'Eligible for planning review'};
 peer.history=[{status:'Failed',account:'example',port:22,authentication_failed:true},{status:'Completed',account:'example'}];
 const profile={id:'edge',account:'example',port:22,name:'Edge',version:3,vendor:'cisco'};
 peer.profiles=[profile];
 const picker='**/api/device-configs/profiles',options='**/api/nmap-assignment-scopes';
 let profileScope='lab';
 const pickerMock=r=>r.fulfill({json:[{name:profile.name,version:profile.version,profile_id:profile.id,
   settings:{device_address:peer.address,vendor:'cisco',device_type:'switch',username:'example',ssh_port:22,preferred_scope_id:profileScope}}]});
 const optionMock=r=>r.fulfill({json:[{scope_id:'lab',label:'Lab'}]});
 const interfaces='**/api/scan-runs/interfaces',interfaceFixture=r=>r.fulfill({json:{interfaces:['test0']}});
 await page.route(interfaces,interfaceFixture);
 await page.route(picker,pickerMock);await page.route(options,optionMock);
 const other=Array.from({length:11},(_,i)=>({...peer,address:'192.0.2.'+(i+1),name:'Other '+i,status:'blocked',reason:'Global No-Strike',
   fingerprint:String(i).padStart(64,'0'),peer:false,reports:[],profiles:[],history:[],platforms:[]}));
 Object.assign(other[0],{name:'West gateway',status:'known',platforms:['VyOS'],reason:'No reported neighbor link',
   reports:[{kind:'Collection',roles:['router'],platform:['VyOS'],source:{reporter:'West gateway'}}]});
 let changes=0;
 const queue=async r=>{
  if(r.request().method()==='GET')return r.fulfill({json:{scope:'Lab',scope_id:'lab',enabled:true,warnings:[],rows:[...other,peer]}});
  const body=r.request().postDataJSON();assert.deepEqual(body,{fingerprint:peer.fingerprint,approve:changes===0,revision:changes});
  changes++;peer.status=body.approve?'approved':'review';peer.decision={approved:body.approve,revision:changes,actor:'reviewer',time:'2026-12-18'};
  await r.fulfill({json:peer.decision});
 };
 await page.route(auth,authMock);await page.route(api,queue);
 await page.goto('about:blank');await page.goto('https://nct.invalid/device-config#collectionPlan');
 assert.ok(await page.isHidden('#deviceVault'));
 await page.locator('#reviewTotals').filter({hasText:'12 listed'}).waitFor();
 assert.ok(await page.isHidden('#planPanel'));
 assert.ok(await page.isHidden('#collectionResult'));
 await page.click('#reviewClose');
 assert.equal(await page.evaluate(()=>document.activeElement.id),'address');
 assert.ok(await page.isVisible('#manualPlan'));
 await page.fill('#deviceName','Test draft');
 await page.keyboard.press('Escape');
 assert.ok(await page.isHidden('#planPanel'));
 assert.equal(await page.evaluate(()=>document.activeElement.id),'reviewClose');
 await page.click('#reviewClose');
 assert.equal(await page.inputValue('#deviceName'),'Test draft');
 await page.click('#planBack');
 assert.equal(await page.locator('#reviewList .review-row').count(),10);
 await page.selectOption('#reviewSource','management');
 assert.equal(await page.locator('#reviewList .review-row').count(),1);
 const previous=other[0].fingerprint;
 other[0].fingerprint='e'.repeat(64);
 await page.locator('#reviewList .review-ip').click();
 await page.locator('#reviewMessage').filter({hasText:'Choice unavailable'}).waitFor();
 assert.equal(await page.inputValue('#deviceName'),'Test draft');
 assert.ok(await page.isHidden('#planPanel'));
 other[0].fingerprint=previous;
 await page.selectOption('#reviewSource','');
 assert.ok(await page.isHidden('#reviewAccess'));
 assert.ok(await page.isHidden('#deviceAccess'));
 await page.getByRole('button',{name:'192.0.2.2',exact:true}).click();
 assert.ok(await page.isHidden('#planPanel'));
 assert.match(await page.innerText('#reviewList .review-info'),/Global No-Strike/);
 page.once('dialog',d=>d.accept());
 await page.getByRole('button',{name:'192.0.2.1',exact:true}).click();
 await page.locator('#reviewAccountPanel').waitFor();
 assert.equal(await page.inputValue('#vendor'),'vyos');
 assert.ok(await page.isDisabled('#reviewAccount'));
 assert.equal(await page.inputValue('#username'),'');
 await page.fill('#username','prior');
 await page.fill('#additionalCommands','show arp');
 await page.fill('#reason','private note');
 // A profile save for the previous device may finish after the operator switches IPs.
 let releaseSave,reportSave;
 const savePending=new Promise(resolve=>releaseSave=resolve),saving=new Promise(resolve=>reportSave=resolve);
 const delayedSave=async r=>{
   if(r.request().method()!=='POST')return r.fallback();
   reportSave();await savePending;
   await r.fulfill({json:{name:'West',profile_id:'west',version:1,
     settings:{device_address:'192.0.2.1',vendor:'vyos',device_type:'router',username:'prior',ssh_port:22,preferred_scope_id:'lab'}}});
 };
 await page.route(picker,delayedSave);
 await page.locator('#collectionProfiles summary').click();
 await page.fill('#collectionProfileName','West');
 await page.evaluate(()=>{window.pendingSave=saveNewCollectionProfile()});
 await saving;
 await page.click('#planBack');
 await page.click('#reviewNext');assert.equal(await page.locator('#reviewList .review-row').count(),2);
 await page.selectOption('#reviewSource','peer');assert.equal(await page.locator('#reviewList .review-row').count(),1);
 await page.fill('#reviewSearch','cisco');await page.click('#reviewList .review-ip');
 assert.ok(await page.isHidden('#planPanel'));
 const row=page.locator('#reviewList .review-info:visible');
 assert.match(await page.innerText('#reviewList .review-row'),/switch <alpha>/);
 assert.match(await row.innerText(),/Failed \(authentication failed\)/);
 assert.match(await row.innerText(),/Completed/);
 assert.equal(await row.locator('a').getAttribute('href'),'/evidence-library?device='+'a'.repeat(32));
 assert.ok(await page.locator('#deviceReview').evaluate(e=>e.scrollWidth<=e.clientWidth+1));
 const approve=row.getByRole('button',{name:'Approve IP for planning'});
 page.once('dialog',d=>d.dismiss());await approve.click();assert.equal(changes,0);
 page.once('dialog',d=>d.accept());await approve.click();
 await page.locator('#reviewTotals').filter({hasText:'1 approved'}).waitFor();
 await page.click('#reviewList .review-toggle');assert.match(await row.innerText(),/Approved by reviewer/);
 const dismissed=page.waitForEvent('dialog').then(d=>d.dismiss());
 await page.click('#reviewList .review-ip');await dismissed;
 assert.equal(await page.inputValue('#username'),'prior');
 page.once('dialog',d=>d.accept());await page.click('#reviewList .review-ip');
 await page.locator('#planPanel').waitFor();
 assert.equal(await page.inputValue('#address'),peer.address);
 releaseSave();await page.evaluate(()=>window.pendingSave);
 await page.unroute(picker,delayedSave);
 assert.equal(await page.inputValue('#address'),peer.address);
 assert.equal(await page.inputValue('#deviceName'),peer.name);
 for(const id of ['username','additionalCommands','reason'])assert.equal(await page.inputValue('#'+id),'');
 assert.equal(await page.inputValue('#vendor'),'cisco');
 assert.equal(await page.inputValue('#type'),'switch');
 assert.equal(await page.inputValue('#preferredScope'),'lab');
 assert.equal(await page.locator('#reviewAccount option').count(),2);
 profileScope='wrong';
 page.once('dialog',d=>d.accept());await page.selectOption('#reviewAccount','edge');
 await page.locator('#planMessage').filter({hasText:'Could not verify'}).waitFor({timeout:4000});
 assert.equal(await page.inputValue('#username'),'');
 profileScope='lab';
 page.once('dialog',d=>d.accept());await page.selectOption('#reviewAccount','edge');
 await page.locator('#planMessage').filter({hasText:'Account applied'}).waitFor({timeout:4000});
 assert.equal(await page.inputValue('#username'),'example');
 assert.equal(await page.inputValue('#address'),peer.address);assert.ok(await page.isDisabled('#startSsh'));
 await page.locator('#planPanel').waitFor();
 const dims=await page.evaluate(()=>{
   const panel=document.querySelector('#planPanel'),queue=document.querySelector('#deviceWorkflow');
   const a=panel.getBoundingClientRect(),b=queue.getBoundingClientRect(),body=document.querySelector('#planBody');
   return {panel:a.width,queue:b.width,gap:a.left-b.right,overflow:body.scrollWidth-body.clientWidth,
     clipped:a.top<62||a.right>innerWidth+1||a.left<0||a.bottom>innerHeight+1};
 });
 assert.ok(!dims.clipped&&dims.overflow<2&&dims.panel>0,JSON.stringify(dims));
 for(const [kind,message] of [['good','Collection completed and the exact retained files are verified for analysis.'],
   ['warn','Check the scope and device before continuing. Review the selected account and collection settings.'],
   ['bad','Unable to complete the collection. Check the original device report and review the retained files.']]){
   const ok=await page.evaluate(([kind,message])=>{
     notice(message,kind);
     const e=document.getElementById('planMessage'),r=e.getBoundingClientRect();
     return e.clientHeight>0 && e.scrollHeight<=e.clientHeight+1 && e.scrollWidth<=e.clientWidth+1 &&
       r.top>=document.querySelector('.plan-heading').getBoundingClientRect().bottom-1 &&
       r.bottom<=document.getElementById('planBody').getBoundingClientRect().top+1;
   },[kind,message]);
   assert.ok(ok,'Entire '+kind+' notice must fit at '+width);
 }
 if(width>=1920)assert.ok(dims.queue>0&&dims.gap>0,JSON.stringify(dims));
 if(dims.queue){
   assert.ok(await page.locator('#reviewTable thead').evaluate(e=>e.offsetHeight<75));
   assert.ok(await page.locator('#reviewList .review-row').evaluate(e=>e.offsetHeight<135));
 }
 if(width<=1024)assert.equal(dims.queue,0);
 await page.click('#planBack');
 assert.ok(await row.isVisible());
 await page.click('#reviewClose');
 assert.equal(await page.inputValue('#address'),peer.address);
 const previewURL='**/api/device-configs/preview';
 const previewFixture=r=>r.fulfill({json:{commands:['Preview example'],collection_scope_preview:{ready:true,compatible:true}}});
 await page.route(previewURL,previewFixture);
 await page.locator('#captureInterface option[value="test0"]').waitFor({state:'attached'});
 await page.fill('#reason','Verify assignment survives collection notes');
 await page.route(previewURL,r=>r.fulfill({json:{commands:['Offline preview'],collection_scope_preview:{
   ready:false,compatible:false,missing_checks:['Global No-Strike excludes this address']}}}),{times:1});
 await page.click('#preview');
 await page.locator('#preferredScopePreview').filter({hasText:'Global No-Strike'}).waitFor();
 assert.match(await page.innerText('#planMessage'),/Collection blocked.*Global No-Strike/);
 assert.ok(!await page.locator('#planMessage').evaluate(e=>e.classList.contains('good')));
 assert.ok(await page.isDisabled('#startSsh'));
 await page.click('#preview');
 await page.locator('#commands').filter({hasText:'Preview example'}).waitFor({timeout:4500});
 const startURL='**/api/device-configs/interactive/start';
 let releaseStart,notifyStart,starts=0;
 const holding=new Promise(r=>releaseStart=r),requested=new Promise(r=>notifyStart=r);
 const delayedStart=async r=>{
   const plan=r.request().postDataJSON();
   assert.equal(plan.device_address,peer.address);
   assert.equal(plan.collection_profile_id,profile.id);
   assert.equal(plan.collection_profile_version,profile.version);
   assert.equal(plan.username,profile.account);
   starts++;notifyStart();await holding;
   await r.fulfill({status:409,json:{detail:'Simulated refusal'}});
 };
 await page.route(startURL,delayedStart);
 await page.locator('#startSsh:enabled').waitFor({timeout:4000});
 peer.status='review';
 await page.click('#startSsh');
 await page.locator('#planMessage').filter({hasText:'Could not verify'}).waitFor({timeout:4000});
 assert.equal(starts,0);
 peer.status='approved';
 await page.click('#preview');
 await page.locator('#startSsh:enabled').waitFor({timeout:4000});
 await Promise.all([page.click('#startSsh'),requested]);
 assert.ok(await page.locator('#manualPlan').evaluate(e=>e.inert));
 assert.ok(await page.isDisabled('#preview'));
 assert.ok(await page.isDisabled('#planBack'));
 await page.evaluate(async()=>{refreshCollectionStartState();await generate();await startInteractiveSsh()});
 assert.ok(await page.isDisabled('#startSsh'));
 assert.equal(starts,1);
 releaseStart();
 await page.locator('#planBack:enabled').waitFor({timeout:4000});
 assert.ok(await page.locator('#manualPlan').evaluate(e=>!e.inert));
 await page.unroute(startURL,delayedStart);await page.unroute(previewURL,previewFixture);
 const runId='d'.repeat(32),cancelURL='**/api/device-configs/contact-runs/'+runId+'/cancel';
 const expires=width===1440,knownPrompt=width>=1920;
 const promptFixture=r=>r.fulfill({json:{status:'waiting_for_password',run_id:runId,session_id:'mock',username:'example',
   device_address:peer.address,ssh_port:22,password_prompt:expires?'false':knownPrompt,expires_in_seconds:expires?1:60}});
 let acknowledgeStop;
 const stopReply=new Promise(resolve=>{acknowledgeStop=resolve});
 const cancelFixture=async r=>{
   await stopReply;
   return r.fulfill({json:{status:'cancelling',run_id:runId}});
 };
 const historyURL='**/api/device-configs?limit=100&offset=0';
 let stopped=false;
 const historyFixture=r=>r.fulfill({json:[{run_id:'unrelated',contact_state:'Cancelled'},
   {run_id:runId,contact_state:stopped?'Cancelled':'Cancelling'}]});
 await page.route(startURL,promptFixture);await page.route(cancelURL,cancelFixture);await page.route(historyURL,historyFixture);
 await page.click('#startSsh');
 await page.locator('#passwordDialog[open]').waitFor({timeout:4000});
 assert.equal(await page.textContent('#sshLabel'),knownPrompt?'Device password':'SSH response');
 assert.match(await page.innerText('#sshInstructions'),knownPrompt?/Do not enter your NCT password/:/Do not guess/);
 assert.equal(await page.innerText('#result'),knownPrompt?'Waiting for password':'Waiting for SSH response');
 await page.fill('#sessionPassword','discard-this-fixture');
 assert.ok(await page.isHidden('#vaultPrompt'));
 if(expires){
   await page.locator('#checkDeviceStop:visible').waitFor({timeout:4000});
   assert.equal(await page.inputValue('#sessionPassword'),'');
   assert.match(await page.innerText('#result'),/expired/);
 }else{
   await page.keyboard.press('Escape');
   await page.locator('#activeDeviceContactDetail').filter({hasText:'Waiting for confirmation'}).waitFor({timeout:4000});
   assert.ok(await page.isDisabled('#stopDeviceContact'));
   assert.doesNotMatch(await page.innerText('#activeDeviceContactDetail'),/saved/i);
   assert.equal(await page.inputValue('#sessionPassword'),'');
   assert.match(await page.innerText('#result'),/Cancelling/);
   acknowledgeStop();
 }
 await page.locator('#checkDeviceStop:enabled').waitFor({timeout:4000});
 assert.ok(await page.isDisabled('#planBack'));
 assert.ok(await page.isHidden('#passwordDialog'));
 await page.waitForFunction(()=>document.activeElement.id==='checkDeviceStop',null,{timeout:4000});
 stopped=true;await page.keyboard.press('Enter');
 await page.locator('#planBack:enabled').waitFor({timeout:4000});
 assert.match(await page.innerText('#result'),/Cancelled/);
 assert.ok(await page.isDisabled('#startSsh'));
 await page.unroute(startURL,promptFixture);await page.unroute(cancelURL,cancelFixture);await page.unroute(historyURL,historyFixture);
 await page.click('[data-section="planPreview"]');
 assert.equal(await page.evaluate(()=>document.activeElement.id),'planPreview');
 await page.click('#planBack');
 assert.ok(await page.isDisabled('#startSsh'));
 assert.ok(await page.locator('#previewBox').evaluate(e=>e.classList.contains('hidden')));
 assert.equal(await page.inputValue('#reviewSearch'),'cisco');
 assert.equal(await page.inputValue('#reviewSource'),'peer');
 if(!await row.isVisible())await page.locator('#reviewList .review-toggle').click();
 // On split screens withdraw approval while the final eligibility read is in flight.
 if(width>=1920){
   await page.click('#reviewClose');
   await page.route(previewURL,previewFixture);
   await page.click('#preview');
   await page.locator('#startSsh:enabled').waitFor({timeout:4000});
   let releaseCheck,reportCheck;
   const held=new Promise(resolve=>releaseCheck=resolve),started=new Promise(resolve=>reportCheck=resolve);
   const delayedCheck=async r=>{
     if(r.request().method()!=='GET')return r.fallback();
     const approved=JSON.parse(JSON.stringify(peer));
     await page.unroute(api,delayedCheck);
     reportCheck();await held;
     await r.fulfill({json:{scope:'Lab',scope_id:'lab',enabled:true,rows:[approved]}});
   };
   await page.route(api,delayedCheck);
   await page.route(startURL,delayedStart);
   await page.evaluate(()=>{window.pendingStart=startInteractiveSsh()});
   await started;
   page.once('dialog',d=>d.accept());await row.getByText('Withdraw approval').click();
   await page.locator('#reviewTotals').filter({hasText:'1 need review'}).waitFor();
   releaseCheck();await page.evaluate(()=>window.pendingStart);
   assert.equal(starts,1);
   assert.ok(await page.isDisabled('#startSsh'));
   await page.unroute(startURL,delayedStart);await page.unroute(previewURL,previewFixture);
   await page.click('#planBack');
 }else{
   page.once('dialog',d=>d.accept());await row.getByText('Withdraw approval').click();
   await page.locator('#reviewTotals').filter({hasText:'1 need review'}).waitFor();
 }
 await page.unroute(picker,pickerMock);await page.unroute(options,optionMock);
 await page.selectOption('#reviewFilter','blocked');assert.equal(await page.locator('#reviewList .review-row').count(),0);
 await page.click('#reviewClose');assert.equal(changes,2);
 await page.evaluate(()=>showActiveContact('Waiting','Simulated contact','fixture'));
 assert.ok(await page.isDisabled('#planBack'));
 assert.ok(await page.isVisible('#stopDeviceContact'));
 assert.ok(await page.isEnabled('#stopDeviceContact'));
 await page.keyboard.press('Escape');
 assert.ok(await page.isVisible('#planPanel'));
 await page.evaluate(()=>closeActiveContact());
 assert.equal(await page.inputValue('#address'),peer.address);
 await page.fill('#address','192.0.2.55');
 assert.ok(await page.isHidden('#reviewAccountPanel'));
 assert.equal(await page.inputValue('#username'),'');
 assert.ok(await page.isDisabled('#startSsh'));
 await page.click('#planBack');
 await page.goto('https://nct.invalid/device-config#deviceHistory');
 const copy=page.getByRole('button',{name:'Copy collection settings',exact:true}).first();
 await copy.click({timeout:5500});
 await page.locator('#manualPlan').waitFor({timeout:5500});
 assert.ok(page.url().endsWith('#collectionPlan'));
 assert.ok(await page.isDisabled('#startSsh'));
 await page.unroute(interfaces,interfaceFixture);
 await page.unroute(auth,authMock);await page.unroute(api,queue);
 console.log('Planning queue, source links, filters, approvals and withdrawal passed',width);
}
async function checkDeviceVault(page,width){
 const auth='**/api/auth/me',vault='**/api/device-configs/vault',profiles='**/api/device-configs/profiles';
 const p={profile_id:'p',name:'Edge',address:'192.0.2.15',port:22,version:2,username:'operator',vendor:'vyos',
   scope:'Lab',saved:false,binding:'a'.repeat(64),revision:0};
 let account,stagedEnvelope;
 let envelope,role='admin',resumeSave;
 const pendingSave=new Promise(resolve=>{resumeSave=resolve});
 const phrase='long synthetic entry passphrase',dummy='synthetic password';
 const authRoute=r=>r.fulfill({json:{authentication_enabled:true,analyst:{role,username:'tester'},active_collection:{enabled:true}}});
 const profileRoute=r=>r.fulfill({json:[{profile_id:p.profile_id,version:p.version,name:p.name,
   settings:{username:p.username,device_address:p.address,vendor:p.vendor,device_type:'router',ssh_port:22}}]});
 const pendingRoute='**/api/device-configs/pending-account';
 const previewBoundary='**/api/device-configs/boundary/preview',saveBoundary='**/api/device-configs/boundary';
 let boundary={enabled:false,scope_label:'Lab',scope_id:'lab',entries:[],revision:1},saves=0;
 const proposal=r=>{
   const change=r.request().postDataJSON();
   return r.fulfill({json:{scope_version:1,no_strike_revision:3,boundary:{...change,scope_label:'Lab'},overlaps:['192.0.2.0/24'],
     profiles:[{name:'Edge',address:p.address,eligible:true}]}});
 };
 const saveRule=r=>{
   const change=r.request().postDataJSON();
   assert.deepEqual(change,{scope_id:'lab',scope_version:1,no_strike_revision:3,revision:1,enabled:true,entries:['192.0.2.0/24']});
   saves++;boundary={...change,scope_label:'Lab',revision:2};return r.fulfill({json:boundary});
 };
 await page.route(previewBoundary,proposal);await page.route(saveBoundary,saveRule);
 const storeAccount=r=>{
   const data=r.request().postDataJSON();
   assert.ok(!r.request().postData().includes(phrase)&&!r.request().postData().includes(dummy));
   stagedEnvelope=data.envelope;account={username:data.username,id:data.account_id,scope:data.scope_id,version:data.scope_version,label:'Lab'};
   return r.fulfill({json:{}});
 };
 await page.route(pendingRoute,storeAccount);
 const mock=async r=>{
   if(r.request().method()==='GET')return r.fulfill({json:{scope:{scope_id:'lab',label:'Lab',version:1},pending:account?[account]:[],
     boundary,profiles:boundary.enabled?[p,{...p,profile_id:'different',username:'different'},
       {...p,profile_id:'outside',binding:null,reason:'Outside boundary'}]:[{...p,binding:null,reason:'Boundary off'}],events:[]}});
   const raw=r.request().postData();
   assert.ok(!raw.includes(phrase)&&!raw.includes(dummy));
   const data=JSON.parse(raw);
   if(data.action==='prepare')return r.fulfill({json:{envelope:stagedEnvelope}});
   if(data.account_id){assert.equal(data.account_id,account.id);account=null;assert.notEqual(data.envelope,stagedEnvelope)}
   if(data.action==='release')return r.fulfill({json:{envelope}});
   if(data.action==='save'){await pendingSave;envelope=data.envelope;p.saved=true;p.revision++}
   else {assert.equal(data.action,'remove');p.saved=false;p.revision++}
   return r.fulfill({json:{}});
 };
 await page.route(auth,authRoute);await page.route(vault,mock);await page.route(profiles,profileRoute);
 const queueRoute='**/api/device-configs/review-queue';
 const noBoundary=r=>r.fulfill({json:{scope:'Lab',scope_id:'lab',enabled:false,warnings:[],rows:[]}});
 await page.route(queueRoute,noBoundary);
 await page.goto('https://nct.invalid/device-config#collectionPlan');
 await page.locator('#reviewAccess').filter({hasText:'Review collection boundary'}).click({timeout:10000});
 await page.locator('#deviceAccess').waitFor();assert.ok(await page.isHidden('#collectionPlan'));
 await page.locator('#boundarySummary').filter({hasText:'vault locked'}).waitFor();
 assert.ok(await page.isDisabled('#vaultEdit'));
 await page.check('#boundaryEnabled');
 await page.fill('#boundaryEntries','192.0.2.0/24');
 await page.click('#boundarySave');await page.locator('#boundaryReview').waitFor();
 assert.match(await page.innerText('#boundaryImpact'),/Global No-Strike/);
 assert.equal(saves,0);
 await page.fill('#boundaryEntries','192.0.2.1');
 assert.ok(await page.isHidden('#boundaryReview'));
 await page.fill('#boundaryEntries','192.0.2.0/24');await page.click('#boundarySave');
 page.once('dialog',d=>d.dismiss());await page.click('#boundaryCommit');assert.equal(saves,0);
 page.once('dialog',d=>d.accept());await page.click('#boundaryCommit');
 await page.locator('#boundaryStatus').filter({hasText:'Boundary saved'}).waitFor();
 assert.equal(saves,1);
 await page.locator('#boundaryEditor summary').click();
 await page.locator('#vaultEdit:enabled').waitFor();
 assert.match(await page.innerText('#vaultCounts'),/No passwords saved/);
 assert.equal(await page.locator('#vaultAccounts li').count(),3);
 assert.match(await page.innerText('#vaultAccounts'),/No password saved · Blocked/);
 await page.evaluate(()=>{$('address').value='192.0.2.99'});
 const cancelled=page.waitForEvent('dialog').then(d=>d.dismiss());
 await page.click('#vaultApply');await cancelled;
 assert.equal(await page.inputValue('#address'),'192.0.2.99');assert.ok(page.url().endsWith('#deviceVault'));
 await page.click('#vaultEdit');
 await page.fill('#vaultPassword',dummy);await page.fill('#vaultPhrase',phrase);await page.fill('#vaultRepeat',phrase);
 const saving=page.waitForRequest(req=>req.url().endsWith('/device-configs/vault')&&req.method()==='POST');
 await page.click('#sealSave');await saving;
 assert.ok(await page.isDisabled('#sealCancel'));await page.keyboard.press('Escape');
 assert.ok(await page.isVisible('#sealDialog'));resumeSave();
 await page.locator('#vaultBinding').filter({hasText:'Encrypted entry saved'}).waitFor();
 assert.match(await page.locator('#vaultAccounts li').first().innerText(),/Password saved/);
 for(const secret of [phrase,dummy,envelope])assert.ok(!(await page.innerText('#vaultAccounts')).includes(secret));
 assert.ok(envelope);assert.equal(await page.inputValue('#vaultPassword'),'');
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 await page.click('#addPending');await page.fill('#pendingUser','operator');
 await page.fill('#vaultPassword',dummy);await page.fill('#vaultPhrase',phrase);await page.fill('#vaultRepeat',phrase);
 await page.click('#sealSave');
 await page.locator('#pendingChoice option').nth(1).waitFor({state:'attached'});
 assert.match(await page.innerText('#vaultAccounts'),/Password saved · no device/);
 account.version=2;
 await page.click('#refreshAccess');
 await page.locator('#pendingChoice option').nth(1).waitFor({state:'attached'});
 await page.selectOption('#pendingChoice',{index:1});
 assert.ok(await page.isDisabled('#assignPending'));
 assert.ok(await page.isDisabled('#vaultChoice'));
 assert.match(await page.innerText('#pendingInfo'),/different scope or revision/);
 account.version=1;
 await page.click('#refreshAccess');
 await page.locator('#pendingChoice option').nth(1).waitFor({state:'attached'});
 await page.selectOption('#pendingChoice',{index:1});
 assert.ok(await page.isDisabled('#assignPending'));
 assert.equal(await page.locator('#vaultChoice option').count(),2);
 assert.equal(await page.inputValue('#vaultChoice'),'');
 await page.selectOption('#vaultChoice','p');
 assert.match(await page.innerText('#pendingInfo'),/replaces the saved credential/);
 assert.ok(await page.isDisabled('#vaultEdit'));
 assert.ok(await page.isHidden('#directActions'));
 await page.click('#assignPending');await page.fill('#vaultPhrase','incorrect');await page.click('#sealSave');
 await page.locator('#sealStatus').filter({hasText:'Unable to unlock'}).waitFor();
 await page.fill('#vaultPhrase',phrase);await page.click('#sealSave');
 await page.locator('#sealDialog').waitFor({state:'hidden'});assert.equal(account,null);
 await page.unroute(pendingRoute,storeAccount);
 await page.reload();await page.locator('#deviceAccess').waitFor();
 await page.evaluate(()=>{
   activeSshSession='fake-prompt';
   submitPassword=async payload=>{window.syntheticVaultTest=payload};
   $('passwordDialog').showModal();
   return deviceAccess.prompt(activeSshSession,{collection_profile_id:'p',collection_profile_version:2});
 });
 await page.click('#vaultPrompt summary');await page.fill('#unlockPhrase','wrong');await page.click('#unlockEntry');
 await page.locator('#unlockStatus').filter({hasText:'unavailable'}).waitFor();
 assert.equal(await page.evaluate(()=>!!window.syntheticVaultTest),false);
 await page.fill('#unlockPhrase',phrase);await page.click('#unlockEntry');
 await page.waitForFunction(()=>!!window.syntheticVaultTest);
 assert.ok(await page.evaluate(d=>window.syntheticVaultTest.secret===d&&window.syntheticVaultTest.reference.action==='use',dummy));
 await page.evaluate(()=>{activeSshSession=null;$('passwordDialog').close();delete window.syntheticVaultTest});
 await page.locator('#vaultRevoke:enabled').waitFor();
 page.once('dialog',d=>d.accept());await page.click('#vaultRevoke');
 await page.locator('#vaultBinding').filter({hasText:'No saved credential'}).waitFor();
 const accepted=page.waitForEvent('dialog').then(d=>d.accept());
 await page.click('#vaultApply');await accepted;await page.locator('#manualPlan').waitFor();
 assert.equal(await page.inputValue('#address'),p.address);
 assert.ok(await page.isDisabled('#startSsh'));
 role='analyst';await page.goto('about:blank');await page.goto('https://nct.invalid/device-config#deviceVault');
 await page.waitForFunction(()=>currentAnalystRole==='analyst');
 assert.ok(await page.isHidden('#deviceAccess'));
 await page.unroute(queueRoute,noBoundary);await page.unroute(previewBoundary,proposal);await page.unroute(saveBoundary,saveRule);
 await page.unroute(auth,authRoute);await page.unroute(vault,mock);await page.unroute(profiles,profileRoute);
 console.log('Vault admin controls, sealed fields, reload, invalid unlock, single prompt and removal passed',width);
}
async function checkOfflineFile(page,check){
 await page.click('#techOffline');
 await page.locator('#offlinePreview[open]').waitFor({timeout:4000});
 const frame=page.frameLocator('#offlineFrame');
 await frame.locator('#status').filter({hasText:'links'}).waitFor({timeout:5000});
 const html=await page.locator('#offlineFrame').getAttribute('srcdoc');
 const [download]=await Promise.all([page.waitForEvent('download'),page.click('#offlineSave')]);
 assert.match(download.suggestedFilename(),/\.html$/);
 const file=require('node:path').join(require('node:os').tmpdir(),require('node:crypto').randomUUID()+'.html');
 await download.saveAs(file);
 const raw=fs.readFileSync(file,'utf8');
 assert.equal(raw,html);
 assert.doesNotMatch(raw,/private-|private port|hidden-name|other-site|parked-name|wrong-device-port|\/reports\/|\/api\/|data-node|nct\.invalid|link_key|fingerprint/i);
 const context=await page.context().browser().newContext({offline:true});
 try{
   const copy=await context.newPage(),issues=[];
   copy.on('pageerror',e=>issues.push(e.message));
   copy.on('request',r=>{if(!r.url().startsWith('file:'))issues.push(r.url())});
   await copy.goto(require('node:url').pathToFileURL(file).href);
   assert.deepEqual(issues,[]);
   assert.match(await copy.innerText('#status'),/objects .* links/);
   const view=()=>copy.getAttribute('svg','viewBox');
   const start=await view();await copy.click('#plus');assert.notEqual(await view(),start);
   const zoomed=await view(),b=await copy.locator('#stage').boundingBox();
   await copy.mouse.move(50,b.y+30);await copy.mouse.down();await copy.mouse.move(120,b.y+60);await copy.mouse.up();
   assert.notEqual(await view(),zoomed);await copy.click('#fit');assert.equal(await view(),start);
   const node=copy.locator('[data-item]').first();
   await node.press('Enter');assert.ok(await copy.isVisible('#details'));await copy.click('#close');
   const toggle=copy.locator('#layers input').first();
   await toggle.uncheck();assert.ok(await copy.locator('[data-layer].off').count());
   await copy.click('#reset');
   await check(copy,raw);
   assert.deepEqual(issues,[]);
 }finally{await context.close();fs.unlinkSync(file)}
}
async function checkVlans(page,width,guide){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts';
 const base={kind:'device',scope_id:'north',scope_label:'North',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const ctx=(id,scope_id='north')=>({scope_id,ports:{},source:{url:'/reports/'+id,label:'Private port report'}});
 const nodes=['Core','Branch','Distribution','Partial','Blocked','Mismatch'].map((hostname,i)=>({
   ...base,id:'d'+i,ip:'192.0.2.'+(i+1),label:hostname+' switch',hostname,vlan_context:ctx(i)}));
 const edges=[];
 const port=(index,extra={})=>({name:'Gi0/'+index,mode:'trunk',native:[10],allowed:[10,20,30],...extra});
 for(let i=1;i<6;i++){
   nodes[0].vlan_context.ports['gi0/'+i]=port(i,{forward:[30]});
   if(i!==3)nodes[i].vlan_context.ports['gi0/8']=port(8,[{}, {forward:[30]}, {}, {}, {blocked:[30]}, {native:[20]}][i]);
   edges.push({id:'tr'+i,source:'d0',target:'d'+i,relation:'topology_neighbor',label:'Link '+i,confidence:'confirmed',
     connection_observations:[{source:{url:'/reports/0'},peer_address:'192.0.2.'+(i+1),source_interface:'GigabitEthernet0/'+i,target_interface:'Gi0/8'}]});
 }
 Object.assign(nodes[0],{vendor:'vyos',platform:'Firewall capable',label:'Core',role:'router',
   roles:['router'],role_label:'Router',configuration_indicators:['Filter or access-list text']});
 nodes[1].vlan_context.ports.vlan30={name:'Vlan30',routed:[30]};
 edges.push({id:'bare',source:'d3',target:'d4',relation:'topology_neighbor',label:'No ports',confidence:'confirmed'});
 nodes.push({...base,kind:'subnet',id:'net',label:'Segment',network:'10.0.30.0/24'},
   {...base,id:'external',scope_id:'south',scope_label:'South',label:'Other scope',hostname:'private-other',
      vlan_context:{...ctx(9,'south'),ports:{'gi0/9':port(9,{allowed:[30,444]})}}});
 edges.push({id:'lan',source:'d1',target:'net',relation:'directly_connected',label:'Local',confidence:'confirmed',
   connection_observations:[{source:{url:'/reports/1'},source_interface:'Vlan30'}]});
 for(const [id,v] of [['client30',30],['client20',20]]){
   nodes.push({...base,id,kind:'host',hostname:id,label:id,switchport_observations:[{switch_id:'d1',unique_match:true,source_url:'/reports/1',vlan_id:v}]});
   edges.push({source:id,target:'net',relation:'subnet_membership',id:'m'+id,confidence:'inferred'});
 }
 let reads=0;
 const serve=r=>{reads++;return r.fulfill({json:{generated_at:run.created_at,nodes,edges,summary:{},warnings:[]}})};
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[]}});
 await page.route(layouts,list);await page.route(api,serve);
 await page.goto('https://nct.invalid/network-map');
 await page.locator('#map [data-node=d0] .symbol-router').waitFor();
 await page.click('#toggleMapControls');await page.click('#mapVlanPanel summary');
 assert.ok(await page.isDisabled('#mapVlanSelect'));
 await page.selectOption('#mapScopeFilter','north');
 const positions=()=>page.locator('#map .node').evaluateAll(ns=>ns.map(n=>n.getAttribute('transform')));
 const before=await positions();
 const states=()=>page.locator('#map path[data-vlan-state]').evaluateAll(ps=>ps.map(p=>p.dataset.vlanState).sort());
 assert.doesNotMatch(await page.innerText('#mapVlanPanel'),/444/);
 await page.check('#mapVlanOn');
 assert.match(await page.locator('#map').textContent(),/TRUNK/);
 assert.match(await page.locator('#map path.edge[data-edge-id="bare"]').getAttribute('style'),/2,? 7/);
 await page.selectOption('#mapVlanSelect','30');
 assert.deepEqual(await states(),['configured','configured','verified']);
 await page.selectOption('#mapVlanMode','verified');
 assert.deepEqual(await states(),['verified']);
 assert.equal(await page.locator('#map .edge-hit').evaluateAll(els=>els.filter(el=>getComputedStyle(el).display!=='none').length),1);
 assert.equal(await page.locator('#map .node:visible').count(),2);
 await page.check('#mapVlanDim');assert.ok(await page.locator('#map .node:visible').count()>2);
 await page.uncheck('#mapVlanDim');
 await page.selectOption('#mapVlanMode','review');
 assert.deepEqual(await states(),['blocked','configured','configured','mismatch','unknown','verified']);
 await page.locator('#mapVlanColor').evaluate(c=>{c.value='#007476';c.dispatchEvent(new Event('change'))});
 assert.match(await page.locator('#map [data-vlan-state=verified]').getAttribute('style'),/0, 116, 118|007476/);
 await page.click('#mapVlanReset');assert.deepEqual(await positions(),before);
 assert.deepEqual(await states(),[]);
 await page.click('#toggleMapControls');await openTechnical(page,'north');
 const diagram=page.locator('#techCanvas svg');
 await page.selectOption('#techLabels','basic');
 await diagram.locator('g[aria-label="Inspect Router 1 on Map"]').press('Enter');
 assert.match(await page.innerText('#techInfo'),/Collection roles\s*Router/);
 assert.match(await page.innerText('#techInfo'),/Filter or access-list text/);
 await page.click('#techDismiss');
 await page.click('#techVlanPanel summary');await page.check('#techVlanOn');
 await checkOfflineFile(page,async copy=>{
   assert.deepEqual(await copy.locator('#vlan option').evaluateAll(o=>o.map(e=>e.value)),['','10','20','30']);
   await copy.selectOption('#vlan','30');
   assert.equal(await copy.locator('[data-layer]:visible').count(),6);
   assert.ok(await copy.isVisible('#vlanKey'));
   assert.deepEqual(await copy.locator('#vlanKey span').evaluateAll(keys=>keys.map(key=>{
     const style=getComputedStyle(key,'::before');return [style.borderTopColor,style.borderTopStyle];
   })),[['rgb(0, 121, 105)','solid'],['rgb(0, 121, 105)','dashed'],['rgb(197, 44, 57)','dashed'],['rgb(100, 116, 139)','dotted']]);
   assert.ok(await copy.locator('[data-original-key]').first().isHidden());
   for(const state of ['Blocked','Mismatch']){
     assert.equal(await copy.locator('[data-state='+state+']>path').first().evaluate(p=>getComputedStyle(p).stroke),'rgb(197, 44, 57)');
   }
   await copy.selectOption('#quality','verified');
   assert.equal(await copy.locator('[data-layer]:visible').count(),1);
   assert.equal(await copy.locator('[data-layer]:visible>path').evaluate(p=>getComputedStyle(p).strokeDasharray),'none');
   await copy.selectOption('#quality','configured');
   assert.equal(await copy.locator('[data-layer]:visible').count(),3);
   assert.equal(await copy.locator('[data-state=Configured]>path').first().evaluate(p=>getComputedStyle(p).strokeDasharray),'11px, 8px');
   await copy.click('#reset');
   assert.equal(await copy.locator('[data-state]').count(),0);
   assert.ok(await copy.isHidden('#vlanKey'));
 });
 assert.ok(await diagram.locator('path[stroke="#94a3b0"][stroke-dasharray="2 7"]').count());
 await page.selectOption('#techVlanSelect','30');
 assert.equal(await page.inputValue('#techVlanColor'),'#007476');
 const paths=diagram.locator('path[aria-label*="inspect VLAN evidence"]');
 assert.equal(await paths.count(),3);
 await page.selectOption('#techVlanMode','verified');assert.equal(await paths.count(),1);
 assert.match(await paths.first().getAttribute('aria-label'),/TRUNK · VLAN 30 · Verified/);
 await paths.first().press('Enter');
 assert.match(await page.innerText('#techVlanPanel'),/Native 10.*Allowed 10, 20, 30.*Forwarding 30/);
 await page.selectOption('#techLabels','detailed');
 const save=async()=>{const [dl]=await Promise.all([page.waitForEvent('download'),page.click('#techSvg')]);
   return require('node:fs').readFileSync(await dl.path(),'utf8')};
 const svg=await save();
 assert.match(svg,/VLAN 30/);assert.doesNotMatch(svg,/Distribution|Partial|client20|private-other|\/reports\/|Private port/);
 await checkOfflineFile(page,async(copy,raw)=>{
   assert.doesNotMatch(raw,/Distribution|Partial|client20|private-other/);
   assert.equal(await copy.locator('[data-item]').count(),2);
   assert.deepEqual(await copy.locator('#vlan option').evaluateAll(o=>o.map(e=>e.value)),['','30']);
 });
 const [drawing]=await Promise.all([page.waitForEvent('download'),page.click('#techVisio')]);
 assert.match(drawing.suggestedFilename(),/\.vsdx$/);
 const visio=fs.readFileSync(await drawing.path(),'utf8');
 assert.match(visio,/VLAN 30/);assert.doesNotMatch(visio,/Distribution|Partial|client20|private-other|\/reports\/|Private port/);
 await page.selectOption('#techLayout','web');
 await page.selectOption('#techVlanMode','review');assert.equal(await paths.count(),6);
 assert.match(await diagram.textContent(),/client30/);assert.doesNotMatch(await diagram.textContent(),/client20/);
 await page.selectOption('#techVlanSelect','20');
 await page.click('#techFields summary');await page.uncheck('#techAddresses');await page.click('#techFields summary');
 await page.check('#techVlanDim');
 await checkOfflineFile(page,async(copy,raw)=>{
   assert.match(raw,/Spider web/);assert.match(raw,/client20/);
   assert.doesNotMatch(raw,/VLAN 30|client30|10\.0\.30\./);
   assert.deepEqual(await copy.locator('#vlan option').evaluateAll(o=>o.map(e=>e.value)),['','20']);
 });
 await page.uncheck('#techVlanDim');await page.selectOption('#techVlanSelect','30');
 await page.selectOption('#techHosts','group');assert.ok(await page.isEnabled('#techBack'));
 await page.click('#techFields summary');await page.uncheck('#techVlanLabels');
 assert.ok(await page.isDisabled('#techBack'));
 assert.ok(!await page.isChecked('#techVlanOn'));
 assert.doesNotMatch(await save(),/VLAN ?30|TRUNK|007476/i);
 await page.selectOption('#techVlanSelect','30');
 await page.selectOption('#techHosts','all');assert.ok(await page.isEnabled('#techBack'));
 await page.selectOption('#techLabels','basic');assert.ok(!await page.isChecked('#techVlanOn'));
 assert.ok(await page.isDisabled('#techBack'));
 assert.doesNotMatch(await save(),/VLAN 30|TRUNK|client30|007476/);
 await page.click('#techClose');
 await page.click('#toggleMapControls');
 await page.selectOption('#mapVlanSelect','30');
 await page.locator('#map .edge-hit[aria-label*="Verified"]').first().press('Enter');
 assert.match(await page.innerText('#details'),/Trunk reported.*VLAN 30/);
 assert.equal(reads,1);
 // A partial trunk table may have no mode column. An explicit "none"
 // still excludes that VLAN, even with STP forwarding at both ends.
 const blockedPort=nodes[1].vlan_context.ports['gi0/8'];
 delete blockedPort.mode;blockedPort.allowed=[];
 await page.unroute(layouts,list);
 for(let i=0;i<24;i++){
   const id='paged'+i;
   nodes.push({...base,id,kind:'host',hostname:id,label:id,switchport_observations:[
     {switch_id:'d1',unique_match:true,source_url:'/reports/1',vlan_id:i%2?30:20}]});
   edges.push({source:id,target:'net',relation:'subnet_membership',id:'m'+id,confidence:'inferred'});
 }
 const snapshot={layoutMode:'web',manualPositions:[['net',{x:140,y:220}],['d0',{x:140,y:402}],['d1',{x:475,y:220}]],
   endpointModes:[['net','grouped']],lockedNodeIds:['net','d0']};
 const grouped=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[
   {layout_id:'office',name:'Office',owner:'tester',is_default:true,snapshot}]}});
 await page.route(layouts,grouped);
 await page.reload();await page.locator('#map [data-node="net"].locked').waitFor();
 await page.click('#toggleMapControls');await page.selectOption('#mapScopeFilter','north');
 await page.click('#mapVlanPanel summary');await page.selectOption('#mapVlanSelect','30');
 await page.selectOption('#mapVlanMode','review');
 assert.equal(await page.locator('#map path.edge[data-edge-id="tr1"]').getAttribute('data-vlan-state'),'mismatch');
 const net=page.locator('#map [data-node="net"]');
 const rows=()=>net.locator('[data-group-host]').evaluateAll(ns=>ns.map(n=>n.dataset.groupHost));
 const initial=await rows();
 await net.press('End');const end=await rows();
 assert.ok(initial.length&&end.length);assert.notDeepEqual(initial,end);
 for(const id of [...initial,...end])assert.ok(id==='client30'||Number(id.slice(5))%2===1,id);
 await page.unroute(api,serve);await page.unroute(layouts,grouped);
 console.log('VLAN Focus, trunks, modes, scope, hidden exports, port inspection and restoration passed',width,guide);
}
async function checkOverlayDiscard(page,width,guide){
 const device={id:'edge',kind:'device',label:'Border',scope_id:'lab',scope_label:'Lab',
   interfaces:[],routes:[],services:[],sources:[],scan_observations:[],mac_observations:[]};
 const nodes=[device,{...device,id:'lan',kind:'subnet',network:'192.0.2.0/24',label:'LAN'}];
 const routes=[
  ['**/api/network-map',()=>({generated_at:run.created_at,nodes,edges:[],summary:{},warnings:[]})],
  ['**/api/network-map/capture-placements*',()=>({placements:[]})],
  ['**/api/workspaces/layouts',()=>({server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[]})],
 ];
 const writes=[],handlers=[];
 for(const [url,data] of routes){
   const handle=r=>{
     if(r.request().method()!=='GET')writes.push(r.request().method());
     return r.fulfill({json:data()});
   };
   await page.route(url,handle);
   // Retain our handler so earlier test routes stay intact.
   handlers.push([url,handle]);
 }
 const bar=page.locator('#layoutDirtyBar'),discard=page.locator('#discardLayoutChanges');
 const leaveBlocked=()=>page.evaluate(()=>!window.dispatchEvent(new Event('beforeunload',{cancelable:true})));
 const confirm=async accept=>{
   const pending=page.waitForEvent('dialog');
   const click=discard.click();
   const dialog=await pending;
   assert.match(dialog.message(),/Discard all unsaved map changes/);
   if(accept)await dialog.accept();else await dialog.dismiss();
   await click;
 };
 await page.goto('https://nct.invalid/network-map');
 await page.locator('#map [data-node="edge"]').waitFor();
 await page.getByRole('button',{name:'Map controls',exact:true}).click();
 await page.selectOption('#overlayMode','capture');
 await bar.waitFor();
 // A newly visible device becomes part of the board, even after the overlay is removed.
 nodes.push({...device,id:'new',label:'New router'});
 await page.click('#refresh');
 await page.locator('#map [data-node="new"]').waitFor();
 await confirm(false);
 assert.equal(await page.inputValue('#overlayMode'),'capture');
 assert.ok(await bar.isVisible()&&await leaveBlocked());
 await confirm(true);
 assert.equal(await page.inputValue('#overlayMode'),'none');
 assert.ok(await bar.isHidden(),'Discard should clear the warning on a refreshed board');
 assert.ok(!await leaveBlocked());
 assert.ok(await page.locator('#map [data-node="new"]').isVisible());
 // Returning an overlay to None by hand must never clear an unrelated edit.
 await page.selectOption('#gridSnap','20');
 await page.selectOption('#overlayMode','capture');
 await page.selectOption('#overlayMode','none');
 await confirm(false);
 assert.equal(await page.inputValue('#gridSnap'),'20');
 assert.ok(await bar.isVisible()&&await leaveBlocked());
 await confirm(true);
 assert.equal(await page.inputValue('#gridSnap'),'0');
 assert.ok(await bar.isHidden()&&!await leaveBlocked());
 assert.deepEqual(writes,[]);
 for(const [url,handle] of handlers)await page.unroute(url,handle);
 console.log('Map discard, refresh, cancel and protected grid edit passed',width,guide);
}


async function checkEndpointTypes(page,width,guide){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts';
 const nodes=[],edges=[];
 for(const scope of ['blue','gold','third']){
   const base={scope_id:scope,scope_label:scope==='blue'?'Blue network':scope==='gold'?'Gold network':'Third network',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
   const target='net-'+scope;
   nodes.push({...base,id:target,kind:'subnet',label:'LAN',network:'192.0.2.0/24'});
   for(const [i,details] of [{os:'Microsoft Windows 11'},{},{os:'Windows Server 2022'},
     {mission_special_roles:[{role_key:'dns_server',scope_id:scope,role_label:'DNS server'}]},
     {os:'Windows 10',role:'printer'},{os:'macOS'},{mac_conflict:true}].entries()){
     const source=scope+i,ip='192.0.2.'+(i+1);
     nodes.push({...base,id:source,kind:'host',ip,hostname:'client-'+i,label:'client-'+i,...details});
     edges.push({source,target,relation:'subnet_membership',id:source+'-link',confidence:'inferred'});
   }
 }
 const serve=r=>r.fulfill({json:{generated_at:run.created_at,nodes,edges,summary:{},warnings:[]}});
 const unassigned={kind:'device',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 nodes.push({...unassigned,id:'router-a',label:'Router A',capture_scope_ids:['blue','gold']},
   {...unassigned,id:'router-b',label:'Router B'});
 edges.push({source:'router-a',target:'router-b',id:'unresolved-wire',relation:'directly_connected',confidence:'confirmed'},
   {source:'router-a',target:'net-blue',id:'reviewed-feed',relation:'reviewed_scope_attachment',
    confidence:'reviewed',traffic_url:'/network-map/traffic?selection=example'},
   {source:'router-b',target:'net-gold',id:'unsupported',relation:'topology_neighbor',confidence:'confirmed'});
 const layout={layout_id:'personal',version:1,name:'Desk',owner:'tester',is_default:true,snapshot:{layoutMode:'hierarchy',lineFormat:1}};
 let saves=0;
 const list=r=>{
   if(r.request().method()==='POST'){
     const payload=r.request().postDataJSON();
     assert.equal(payload.layout_id,'personal');assert.equal(payload.expected_version,1);
     layout.snapshot=payload.snapshot;layout.version++;saves++;
     return r.fulfill({json:layout});
   }
   return r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[layout]}});
 };
 await page.route(layouts,list);await page.route(api,serve);
 const open=async()=>{
   await page.goto('https://nct.invalid/network-map');
   await page.locator('#map [data-node="net-blue"]').waitFor();
   await openTechnical(page,'blue');
   await page.selectOption('#techLabels','detailed');
 };
 const inspect=async(i,name,status)=>{
   await page.locator('#techCanvas g[aria-label="Inspect client-'+i+' on Map"]').press('Enter');
   assert.equal(await page.innerText('#techTypeName'),name);
   assert.equal(await page.innerText('#techTypeStatus'),status);
   assert.ok(await page.locator('#techEndpoint').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
 };
 await open();
 const diagram=page.locator('#techCanvas svg');
 await page.selectOption('#techScope',':selected');
 await page.check('#techCompareList input[value=gold]');
 await page.click('#techOpenChoice');
 assert.equal(await diagram.locator('[data-scope-region]').count(),2);
 assert.equal(await page.locator('#techInspector').isVisible(),false);
 for(const id of ['techVisio','techBundle','techOffline','techPng','techPrint','techSvg'])
   assert.equal(await page.isDisabled('#'+id),true,id);
 await page.selectOption('#techLabels','detailed');
 assert.equal((await diagram.textContent()).split('192.0.2.1').length-1,2);
 assert.doesNotMatch(await diagram.textContent(),/Third network|Unresolved/);
 assert.match(await diagram.textContent(),/Blue network/);
 assert.match(await diagram.textContent(),/Gold network/);
 assert.equal(await page.locator('.tech-zoom').evaluate(el=>new Set([...el.children].map(b=>b.offsetTop)).size),1);
 for(const layout of ['web','hierarchy']){
   await page.selectOption('#techLayout',layout);
   assert.ok(await diagram.evaluate(svg=>{
     const areas=[...svg.querySelectorAll('[data-scope-region]')].map(el=>el.getBoundingClientRect());
     return areas[0].right<areas[1].left&&[...svg.querySelectorAll('g[role=button]')].every(el=>{
       const b=el.getBoundingClientRect();
       return areas.filter(a=>b.left>=a.left&&b.right<=a.right&&b.top>=a.top&&b.bottom<=a.bottom).length===1;
     });
   }));
 }
 if(process.env.NCT_CAPTURE_DIR)await page.screenshot({path:process.env.NCT_CAPTURE_DIR+'/compare-'+width+'-'+guide+'.png'});
 for(const label of ['Blue network','Gold network']){
   await diagram.locator('g[aria-label="'+label+' · Inspect client-0 on Map"]').press('Enter');
   assert.equal(await page.innerText('#techInfo .tech-scope-context'),label+' · 192.0.2.1');
   await page.click('#techDismiss');
 }
 await page.click('#techChangeScopes');
 await page.uncheck('#techCompareList input[value=blue]');
 assert.equal(await page.isDisabled('#techOpenChoice'),true);
 await page.click('#techCancelChoice');
 assert.equal(await diagram.locator('[data-scope-region]').count(),2);
 await page.selectOption('#techScope',':all');
 assert.equal(await diagram.locator('[data-scope-region]').count(),4);
 assert.match(await diagram.textContent(),/Third network/);
 assert.match(await diagram.textContent(),/Unresolved/);
 const placement=diagram.locator('[aria-label="Inspect reviewed sensor placement"]');
 await placement.press('Enter');
 assert.equal(await page.locator('#techInfo a').getAttribute('href'),'/network-map/traffic?selection=example');
 await page.click('#techDismiss');
 const lines=diagram.locator(':scope > path[stroke="#875189"][stroke-dasharray="11 6"]:not([d$="h 36"])');
 assert.equal(await lines.count(),2);
 await page.uncheck('#techLogical');
 assert.equal(await lines.count(),0);
 assert.equal(await placement.count(),0);
 await page.check('#techLogical');
 await page.selectOption('#techScope','blue');
 assert.equal(await page.isEnabled('#techSvg'),true);
 await page.selectOption('#techLabels','detailed');
 await inspect(6,'Unknown','Unknown');
 assert.match(await page.innerText('#techTypeReason'),/hardware addresses/);
 await page.selectOption('#techType','printer');await page.click('#techTypeApply');
 await inspect(6,'Printer','Manual');
 await page.click('#techClose');await openTechnical(page,'blue');
 await page.selectOption('#techLabels','detailed');
 await inspect(6,'Unknown','Unknown');
 await inspect(1,'Generic endpoint','Unknown');
 await inspect(2,'Server','Inferred');
 await inspect(3,'Server','Confirmed role');
 await inspect(4,'Unknown','Unknown');
 await inspect(5,'Workstation','Inferred');
 await inspect(0,'Workstation','Inferred');
 assert.match(await page.innerText('#techTypeReason'),/Windows 11/);
 await page.selectOption('#techType','phone');
 await page.check('#techTypeConfirmed');await page.click('#techTypeApply');
 assert.equal(await page.innerText('#techTypeStatus'),'Confirmed by analyst');
 // Traffic details must leave an uncommitted device edit in the original Map tab.
 const traffic='https://nct.invalid/network-map/traffic?selection=example';
 const detail=route=>route.fulfill({contentType:'text/html',body:'<h1>Saved example</h1>'});
 await page.context().route(traffic,detail);
 await page.selectOption('#techScope',':all');
 await placement.press('Enter');
 const [tab]=await Promise.all([page.waitForEvent('popup'),page.locator('#techInfo a').click()]);
 await tab.getByText('Saved example').waitFor();
 assert.equal(tab.url(),traffic);
 await tab.close();
 await page.context().unroute(traffic,detail);
 assert.equal(saves,0);
 assert.equal(await page.inputValue('#techScope'),':all');
 await page.click('#techDismiss');
 await page.selectOption('#techScope','blue');
 await page.selectOption('#techLabels','detailed');
 await inspect(0,'Phone','Confirmed by analyst');
 console.log('Traffic details opened separately with scope and pending edit intact',width,guide);
 await page.selectOption('#techLayout','web');await inspect(0,'Phone','Confirmed by analyst');
 await page.selectOption('#techScope','gold');await page.selectOption('#techLabels','detailed');
 await inspect(0,'Workstation','Inferred');
 await page.selectOption('#techScope','blue');await inspectBasic();
 async function inspectBasic(){
   await page.selectOption('#techLabels','basic');
   const icon=page.locator('#techCanvas g[aria-label="Inspect Phone 1 on Map"]');
   await icon.press('Enter');
   const [dl]=await Promise.all([page.waitForEvent('download'),page.click('#techSvg')]);
   const svg=require('node:fs').readFileSync(await dl.path(),'utf8');
   assert.match(svg,/Phone 1/);assert.doesNotMatch(svg,/client-0|192\.0\.2\.|Confirmed by analyst|techType|DNS server|blue0/);
 }
 await page.click('#techClose');assert.equal(saves,0);
 page.once('dialog',d=>d.accept());
 await page.click('#saveCurrentLayout');
 await page.waitForFunction(()=>document.querySelector('#layoutDirtyBar').hidden);
 assert.equal(saves,1);
 assert.equal(layout.snapshot.endpointTypes.length,1);
 await open();await inspect(0,'Phone','Confirmed by analyst');
 await page.selectOption('#techType','auto');await page.click('#techTypeApply');
 await inspect(0,'Workstation','Inferred');
 await page.click('#techClose');
 nodes.find(n=>n.id==='blue0').mac='02:00:00:00:00:01';
 await open();await inspect(0,'Workstation','Inferred');
 assert.match(await page.innerText('#techTypeApply'),/Clear saved type/);
 await page.click('#techTypeApply');
 assert.ok(await page.isDisabled('#techTypeApply'));
 await page.click('#techClose');
 assert.ok(await page.isVisible('#layoutDirtyBar'));
 assert.equal(saves,1);await page.unroute(layouts,list);await page.unroute(api,serve);
 console.log('Endpoint types, scoped manual confirmation, layout save, reload, reset and safe SVG passed',width,guide);
}
async function checkTechnical(page,width,guide){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts';
 const base={kind:'device',scope_id:'lab',scope_label:'North campus',services:[],sources:[{kind:'device_configuration',label:'private-source'}],
   interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const nodes=['Edge router','Firewall','Core switch','Branch switch'].map((name,i)=>({
   ...base,id:'n'+i,label:name,hostname:'unit-'+i,ip:'192.0.2.'+(i+1)}));
 const hardware=(model,origin='LLDP/CDP')=>({make:'Cisco',model,origin});
 nodes[0].equipment_reports=[hardware('ISR4331-K9','Show version'),hardware('isr4331-k9')];
 nodes[1].vendor='AdapterVendor';
 nodes[2].equipment_reports=[hardware('WS-C3850')];
 nodes[3].equipment_reports=[hardware('C9300'),hardware('C9200')];
 nodes[3].equipment_conflict=true;
 const edges=[['n0','n3'],['n1','n2'],['n0','n1'],['n2','n3']].map(([source,target],i)=>({
   id:'wire'+i,source,target,relation:'topology_neighbor',confidence:'confirmed',label:'Neighbor '+i,
   connection_observations:[{source_interface:'Gi0/'+i,evidence:'private-report'}]}));
 edges[0].connection_observations.push({source_interface:'conflict',vlan_id:281});
 edges[3].relation='next_hop';
 edges[0].connection_observations[0].vlan_id=282;
 edges[1].target_interface_id='wrong';
 edges[1].connection_observations[0].vlan_id=283;
 nodes.push({...base,id:'wrong',kind:'interface',interface:'wrong-device-port',label:'wrong-port',device_id:'n0',detail_source:{url:'/reports/0'}});
 edges[1].connection_observations[0].source={url:'/reports/0'};
 const point=[[100,80],[960,80],[100,570],[960,570]];
 const snapshot={layoutMode:'hierarchy',edgeStyle:'direct',lineFormat:1,manualPositions:point.map(([x,y],i)=>['n'+i,{x,y}]),
   lockedNodeIds:['n0'],hiddenNodeIds:['secret'],parkedNodeIds:['parked']};
 nodes.push({...base,id:'secret',label:'Hidden',hostname:'hidden-name'},{...base,id:'parked',label:'Parked',hostname:'parked-name'},
   {...base,id:'foreign',scope_id:'south',scope_label:'Other site',hostname:'other-site',label:'Foreign',ip:'192.0.2.1',
     equipment_reports:[hardware('ASR1001')]});
 for(let g=0;g<3;g++){
   const id='network'+g;
   nodes.push({...base,kind:'subnet',id,label:'Segment'+g,network:'10.0.'+g+'.0/24',
     ownership:{classification:g===0?'likely_internal':'internal',basis:g===0?'interface':'reviewed',network:'10.0.'+g+'.0/24'},
     saved_network_name:['Office LAN','Servers','Print · 10.0.2.0/24'][g]});
   edges.push({id:'sub'+g,source:g===2?'n3':'n2',target:id,relation:'directly_connected',label:'Link',confidence:'confirmed'});
   for(let j=0;j<3;j++){
     const h='h'+g+'-'+j;
     nodes.push({...base,kind:'host',id:h,ip:'10.0.'+g+'.'+(j+1),label:'Client '+j,hostname:'endpoint-'+g+'-'+j,
        role:['workstation','server','printer'][g],mission_special_roles:g===1&&j===0?[{scope_id:'lab',role_label:'DNS server',reason:'private-note'}]:[]});
     edges.push({id:'member'+h,source:h,target:id,relation:'subnet_membership',confidence:'inferred'});
   }
 }
 snapshot.knownNodeIds=nodes.map(n=>n.id);
 nodes[0].scope_label=nodes[0].scope_id;
 nodes.at(-1).scope_label=null;
 nodes.find(n=>n.id==='h1-0').equipment_reports=[hardware('UCS-C220')];
 let reads=0;
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[
   {layout_id:'t',name:'Test',owner:'tester',is_default:true,snapshot}]}});
 const serve=r=>{reads++;return r.fulfill({json:{generated_at:run.created_at,nodes,edges,summary:{},warnings:[]}})};
 await page.route(layouts,list);await page.route(api,serve);
 await page.goto('https://nct.invalid/network-map');
 await page.locator('#map [data-node=n0].locked').waitFor();
 const board=()=>page.locator('#map .node,#map .edge-hit').evaluateAll(els=>els.map(el=>[el.getAttribute('transform'),el.getAttribute('d'),el.classList.contains('locked')]));
 assert.doesNotMatch(await page.locator('#map [data-node=network0] .node-subtitle').textContent(),/Likely internal/);
 assert.match(await page.locator('#map [data-node=network0]').getAttribute('aria-label'),/Likely internal/);
 const before=await board(),diagram=page.locator('#techCanvas svg');
 await page.click('#openTechnical');
 assert.equal(await page.locator('#techScopeChoice option[value="lab"]').textContent(),'North campus');
 await page.keyboard.press('Escape');
 assert.deepEqual(await board(),before);
 assert.equal(await page.inputValue('#mapScopeFilter'),'');
 await openTechnical(page,'lab');
 await diagram.waitFor();
 const read=()=>diagram.textContent();
 assert.equal(await page.inputValue('#techScope'),'lab');
 for(const control of ['#mapScopeFilter','#techScope']){
   assert.equal(await page.locator(control+' option[value="lab"]').textContent(),'North campus');
 }
 assert.equal(await page.inputValue('#techLabels'),'basic');
 assert.equal(await page.inputValue('#techHosts'),'all');
 assert.equal(await page.isChecked('#techJumps'),true);
 assert.equal(await page.isChecked('#techBoxes'),true);
 assert.match(await read(),/9 endpoints/);
 assert.doesNotMatch(await read(),/10\.0\.|192\.0\.|unit-|North campus|private|other-site/);
 const save=async id=>{
   const [download]=await Promise.all([page.waitForEvent('download'),page.click(id)]);
   return require('node:fs').readFileSync(await download.path());
 };
 const vsdx=async()=>{
   const data=await save('#techVisio');
   assert.equal(data.readUInt32LE(),0x04034b50);
   const raw=data.toString('utf8');
   assert.match(raw,/visio\/pages\/page1.xml/);
   assert.match(raw,/FromCell="BeginX"/);assert.match(raw,/FromCell="EndX"/);
   assert.doesNotMatch(raw,/private-|hidden-name|parked-name|other-site|wrong-device-port|\/reports\/|data-node|<script|TargetMode=/i);
   return raw;
 };
 const anonymous=await vsdx();
 await checkOfflineFile(page,async(copy,raw)=>{
   assert.doesNotMatch(raw,/10\.0\.|192\.0\.|unit-|North campus|Cisco|Office LAN|DNS server|Gi0\/|Likely internal/);
   assert.ok(await copy.isDisabled('#vlan'));
 });
 const pair=await save('#techBundle');
 assert.equal(pair.readUInt32LE(),0x04034b50);
 assert.ok(pair.includes('NCT-Topology.vsdx')&&pair.includes('NCT-Topology.pdf'));
 assert.ok(pair.includes('%PDF-1.4')&&pair.includes('%%EOF'));
 assert.equal(pair.subarray(30+pair.readUInt16LE(26),30+pair.readUInt16LE(26)+pair.readUInt32LE(18)).toString(),anonymous);
 assert.match(await page.innerText('#techNote'),/Extract both files/);
 assert.doesNotMatch(anonymous,/10\.0\.|192\.0\.|unit-|North campus|Cisco|Office LAN|DNS server/);
 const basic=(await save('#techSvg')).toString();
 assert.doesNotMatch(basic,/Office LAN|Servers|Print ·|Likely internal|Internal/);
 assert.doesNotMatch(basic,/10\.0\.|192\.0\.|unit-|North campus|private|other-site|<script|href=|data-node|tabindex|onclick|aria-label|role=|<title|<desc/);
 assert.match(basic,/No connection/);
 assert.doesNotMatch(basic,/Cisco|ISR4331|WS-C3850|UCS-C220|AdapterVendor|ASR1001/i);
 const img=await save('#techPng');
 assert.equal(img.subarray(1,4).toString(),'PNG');
 const canvas=page.locator('#techCanvas');
 const bounds=await canvas.boundingBox();
 const drag=async(x,y,dx,dy)=>{
   await page.mouse.move(x,y);await page.mouse.down();
   await page.mouse.move(x+dx,y+dy,{steps:9});await page.mouse.up();
 };
 const transform=()=>diagram.evaluate(el=>el.style.transform);
 const start=await transform(),startWidth=await diagram.evaluate(el=>el.getBoundingClientRect().width);
 await drag(bounds.x+16,bounds.y+16,55,40);
 assert.notEqual(await transform(),start);
 await page.mouse.wheel(0,-120);
 await page.waitForFunction(w=>document.querySelector('#techCanvas svg').getBoundingClientRect().width>w,startWidth);
 await page.click('#techFit');assert.equal(await transform(),start);
 const firstIcon=diagram.locator('g[aria-label^="Inspect "]').first();
 await firstIcon.click();
 await page.locator('#techInspector').waitFor();
 assert.ok(await page.isVisible('#technicalMap'));
 assert.doesNotMatch((await save('#techSvg')).toString(),/Private|private|tech-selected|Cisco|192\.0\./);
 await page.click('#techDismiss');
 await page.click('#techFit');
 await page.selectOption('#techLabels','detailed');
 assert.match(await read(),/unit-0/);
 assert.match(await read(),/DNS server/);
 assert.match(await read(),/10\.0\.1\.1/);
 assert.doesNotMatch(await read(),/hidden-name|other-site|parked-name|private/);
 const fullVisio=await vsdx();
 await checkOfflineFile(page,async(copy,raw)=>{
   for(const s of ['unit-0','Cisco ISR4331-K9','North campus','Office LAN','DNS server','10.0.1.1'])assert.ok(raw.includes(s),s);
   await copy.fill('#find','unit-0');await copy.press('#find','Enter');
   assert.equal(await copy.innerText('#heading'),'unit-0');
   assert.match(await copy.innerText('#info'),/ISR4331-K9/);
   assert.ok(await copy.locator('#info button').count());
 });
 for(const s of ['unit-0','Cisco ISR4331-K9','DNS server','North campus','Office LAN','Likely internal','10.0.1.1'])assert.ok(fullVisio.includes(s),s);
 const detail=(await save('#techSvg')).toString();
 assert.match(detail,/Likely internal/);
 assert.match(detail,/Cisco ISR4331-K9/);assert.match(detail,/Cisco WS-C3850/);
 assert.match(detail,/Cisco UCS-C220/);
 assert.doesNotMatch(detail,/AdapterVendor|C9300|C9200|ASR1001|Show version|LLDP\/CDP/);
 assert.doesNotMatch(detail,/hidden-name|other-site|parked-name|private/);
 assert.match(detail,/North campus/);
 assert.ok(await page.isChecked('#techLogical'));
 const logical=diagram.locator(':scope > path[stroke="#875189"]');
 assert.ok(await logical.count()>1);
 const placed=()=>diagram.locator(':scope > g').evaluateAll(gs=>gs.map(g=>g.getAttribute('transform')));
 const beforeHide=await placed();
 await page.uncheck('#techLogical');
 assert.equal(await logical.count(),0);
 assert.deepEqual(await placed(),beforeHide);
 const wiredVisio=await vsdx();
 assert.ok((wiredVisio.match(/FromCell="BeginX"/g)||[]).length<(fullVisio.match(/FromCell="BeginX"/g)||[]).length);
 const physical=(await save('#techSvg')).toString();
 await page.locator('#techScope').evaluate(s=>{
   s.selectedOptions[0].textContent='Lab </svg><img src=x onerror=alert(1)>';
   document.querySelector('#techLogical').dispatchEvent(new Event('change'));
 });
 await checkOfflineFile(page,async(copy,raw)=>{
   assert.match(raw,/Logical links hidden/);
   assert.equal(await copy.locator('[data-layer=Logical],img').count(),0);
   assert.match(await copy.locator('svg').textContent(),/Lab <\/svg><img/);
   assert.equal(await copy.locator('script').count(),1);
 });
 await page.locator('#techScope').evaluate(s=>s.selectedOptions[0].textContent='North campus');
 assert.match(physical,/Logical links hidden/);
 assert.doesNotMatch(physical,/#875189|Inferred or logical/);
 assert.match(physical,/Gi0\/1/);
 await page.check('#techLogical');assert.ok(await logical.count()>1);
 // The export status changes the footer height. Let auto-fit finish before measuring the drag.
 await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
 assert.equal((detail.match(/10\.0\.2\.0\/24/g)||[]).length,1,'a saved name with the CIDR shows the range once');
 assert.match(detail,/Office LAN/);assert.match(detail,/10\.0\.0\.0\/24/);
 assert.doesNotMatch(detail,/Gi0\/0|conflict|wrong-device-port|VLAN 28[12]/);
 assert.match(detail,/Gi0\/1/);
 assert.match(detail,/VLAN 283/);
 const unit=diagram.locator('g[aria-label="Inspect unit-0 on Map"]');
 const icon=unit.locator(':scope > g').first();
 const card=await icon.boundingBox(),pos=()=>unit.getAttribute('transform');
 const original=await pos();
 const paths=()=>diagram.locator(':scope > path').evaluateAll(els=>els.map(el=>el.getAttribute('d')));
 const oldPaths=await paths();
 await drag(card.x+card.width/2,card.y+card.height/2,48,30);
 assert.ok(await page.isHidden('#techInspector'));
 assert.notEqual(await pos(),original);assert.notDeepEqual(await paths(),oldPaths);
 const moved=await icon.boundingBox();
 assert.ok(Math.abs(moved.x-card.x-48)<2&&Math.abs(moved.y-card.y-30)<2);
 await page.click('#techUndo');assert.equal(await pos(),original);
 await page.click('#techRedo');assert.notEqual(await pos(),original);
 await page.click('#techReset');assert.equal(await pos(),original);
 await page.click('#techFit');
 const child=j=>diagram.locator('g[aria-label="Inspect endpoint-0-'+j+' on Map"]');
 const one=await child(0).boundingBox(),two=await child(1).boundingBox();
 await drag(one.x+one.width/2,one.y+one.height/2,two.x-one.x,two.y-one.y);
 const swapped=await child(0).boundingBox();
 assert.ok(Math.abs(swapped.x-two.x)<2&&Math.abs(swapped.y-two.y)<2);
 await page.click('#techUndo');
 const frame=diagram.locator('g[aria-expanded=true]').first();
 const rect=await frame.boundingBox();
 await drag(rect.x+rect.width/2,rect.y+9,22,8);
 const shifted=await child(0).boundingBox();
 assert.ok(Math.abs(shifted.x-one.x-22)<2&&Math.abs(shifted.y-one.y-8)<2);
 await page.click('#techReset');await page.click('#techFit');
 for(const value of ['hierarchy','web']){
   await page.selectOption('#techLayout',value);
   assert.equal(await page.inputValue('#techSpacing'),'22');
   const tracks=()=>diagram.locator(':scope > path[stroke-dasharray]').evaluateAll(ps=>ps.slice(0,7).map(p=>p.getAttribute('d')));
   const coords=()=>diagram.locator(':scope > g').evaluateAll(gs=>gs.map(g=>g.getAttribute('transform')));
   const standard=await tracks(),positions=await coords();
   assert.ok((await vsdx()).includes(value==='web'?'Spider web':'Hierarchy'));
   await page.selectOption('#techSpacing','10');
   const compact=await tracks();
   await page.selectOption('#techSpacing','34');
   const wide=await tracks();
   assert.notDeepEqual(compact,wide);
   assert.deepEqual(await coords(),positions);
   if(value==='hierarchy'){
     const distance=paths=>Math.abs(parseFloat(paths[4].slice(2))-parseFloat(paths[5].slice(2)));
     assert.deepEqual([compact,standard,wide].map(distance),[10,22,34]);
   }
   const spaced=(await save('#techSvg')).toString();
   for(const d of wide)assert.ok(spaced.includes('d="'+d+'"'));
   await page.selectOption('#techSpacing','22');
   assert.deepEqual(await tracks(),standard);
   const overlaps=await diagram.locator(':scope > g').evaluateAll(gs=>{
     const frames=gs.filter(g=>g.hasAttribute('aria-expanded'));
     for(const host of gs.filter(g=>g.getAttribute('aria-label')?.startsWith('Inspect endpoint-'))){
       const rect=host.getBoundingClientRect();
       if(frames.filter(g=>{const p=g.firstElementChild.getBoundingClientRect();return p.x<rect.x&&p.y<rect.y&&p.right>rect.right&&p.bottom>rect.bottom}).length!==1)return true;
     }
     gs=gs.filter(g=>!g.hasAttribute('aria-expanded'));
     const boxes=gs.map(g=>g.querySelector('rect')?.getBoundingClientRect()).filter(Boolean);
     return boxes.some((a,i)=>boxes.slice(i+1).some(b=>a.x<b.right-.1&&a.right>b.x+.1&&a.y<b.bottom-.1&&a.bottom>b.y+.1));
   });
   assert.equal(overlaps,false);
   const membership=diagram.locator(':scope > path[stroke-dasharray="5 6"]');
   assert.equal(await membership.count(),0,'subnet panels replace host spokes');
   const geometry=await diagram.evaluate(svg=>{
     const nodes=[...svg.querySelectorAll(':scope > g')];
     const strokes=[...svg.querySelectorAll(':scope > path[stroke-dasharray]')].filter(p=>p.getAttribute('d').startsWith('M ')&&!p.getAttribute('d').includes(' h '));
     const atIcon=nodes.filter(g=>g.getAttribute('aria-label')?.startsWith('Inspect unit-')).every(g=>{
       const box=g.querySelector('g').getBoundingClientRect();
       return strokes.some(p=>[0,p.getTotalLength()].some(d=>{
         const pt=p.getPointAtLength(d).matrixTransform(svg.getScreenCTM());
         return pt.x>=box.left&&pt.x<=box.right&&pt.y>=box.top&&pt.y<=box.bottom;
       }));
     });
     return {atIcon,halo:nodes.filter(g=>g.querySelector('g')).every(g=>g.querySelector(':scope > text')?.getAttribute('paint-order')==='stroke')};
   });
   assert.ok(geometry.atIcon&&geometry.halo);
   if(value==='hierarchy'){
     const top=await diagram.locator(':scope > path[stroke-dasharray]').evaluateAll(paths=>paths.slice(0,4).map(p=>{
       const d=p.getAttribute('d').split(' L ');
       return [d[0].slice(2),d[1]].map(v=>v.split(' ').slice(0,2).map(Number));
     }));
     // Cross-tier routes leave vertically. They must not ride along the
     // horizontal connections between the two devices in either row.
     for(const [start,turn] of top.slice(0,2))assert.equal(start[0],turn[0]);
     assert.notEqual(top[0][1][1],top[1][1][1],'independent cross-tier routes must use different horizontal lanes');
     for(const [start,turn] of top.slice(2))assert.equal(start[1],turn[1]);
   }
   await page.uncheck('#techBoxes');assert.equal(await membership.count(),10);
   await page.check('#techBoxes');
   await page.uncheck('#techJumps');assert.doesNotMatch(await read(),/No connection/);await page.check('#techJumps');
 }
 await page.click('#techFields summary');
 await page.uncheck('#techEquipment');
 assert.doesNotMatch(await vsdx(),/Cisco|ISR4331|WS-C3850|UCS-C220/i);
 const noHardware=(await save('#techSvg')).toString();
 assert.doesNotMatch(noHardware,/Cisco|ISR4331|WS-C3850|UCS-C220/i);
 assert.match(noHardware,/unit-0/);
 await page.uncheck('#techOwnership');
 assert.doesNotMatch((await save('#techSvg')).toString(),/Likely internal/);
 await page.uncheck('#techNetworks');
 const unnamed=(await save('#techSvg')).toString();
 assert.doesNotMatch(unnamed,/Office LAN|Servers|Print ·/);assert.match(unnamed,/10\.0\.0\.0\/24/);
 await page.check('#techNetworks');await page.uncheck('#techAddresses');
 assert.match(await read(),/Office LAN/);
 assert.equal(await page.inputValue('#techLabels'),'custom');assert.doesNotMatch(await read(),/10\.0\.|192\.0\./);
 await page.selectOption('#techHosts','group');
 const groupedVisio=await vsdx();
 assert.doesNotMatch(groupedVisio,/endpoint-1-0|10\.0\.|192\.0\./);
 assert.match(groupedVisio,/Office LAN/);
 assert.doesNotMatch(await read(),/endpoint-1-0/);
 assert.equal(await page.isVisible('#techLocator'),false);
 await page.check('#techOverview');
 await page.click('#techPlus');
 const camera=()=>diagram.evaluate(el=>el.style.cssText);
 const headingCenter=async rect=>{
   const r=await rect.boundingBox();
   return [r.x+r.width/2,r.y+r.height/2];
 };
 const groupedCamera=await camera(),groupZoom=await page.innerText('#techFit');
 const anchor=await headingCenter(diagram.locator('g[aria-expanded=false] > rect').first());
 await diagram.locator('g[aria-expanded=false]').first().press('Enter');
 assert.equal(await page.inputValue('#techHosts'),'mixed');
 const expandedAnchor=await headingCenter(diagram.locator('g[aria-expanded=true] > rect').nth(1));
 assert.ok(anchor.every((v,i)=>Math.abs(expandedAnchor[i]-v)<2),'expanding a subnet keeps its heading anchored');
 assert.equal(await page.innerText('#techFit'),groupZoom);
 assert.equal(await page.locator('#techLocator rect[fill="#c44916"]').count(),1);
 assert.equal(await page.locator('#techLocator text').count(),0);
 assert.doesNotMatch((await save('#techSvg')).toString(),/techLocator|#c44916/);
 const expandedCamera=await camera();
 const marker=await headingCenter(page.locator('#techLocator rect[fill="#c44916"]'));
 await page.mouse.click(...marker);
 assert.notEqual(await camera(),expandedCamera);
 await page.click('#techBack');assert.equal(await camera(),expandedCamera);
 await page.selectOption('#techHosts','all');
 await page.click('#techBack');assert.equal(await page.inputValue('#techHosts'),'mixed');
 assert.equal(await diagram.locator('g[aria-expanded=true]').count(),1);
 await page.click('#techBack');assert.equal(await camera(),groupedCamera);
 assert.equal(await page.inputValue('#techHosts'),'group');
 await page.uncheck('#techOverview');
 // A focused SVG group can cause Chromium to scroll an overflow:hidden
 // canvas independently of our camera, especially near the lower edge.
 for(const label of ['hierarchy','web']){
   await page.selectOption('#techLayout',label);
   for(let i=0;i<4;i++)await page.click('#techPlus');
   const branch=diagram.locator('g[aria-expanded=false]').first();
   const beforeOpen=await headingCenter(branch.locator('rect').first());
   const zoomBefore=await page.innerText('#techFit');
   await branch.press('Enter');
   const panel=diagram.locator('g[aria-expanded=true]').first();
   await panel.evaluate(g=>g.scrollIntoView({block:'nearest',inline:'nearest',container:'nearest'}));
   const nativeOffset=await page.locator('#techCanvas').evaluate(el=>[el.scrollLeft,el.scrollTop]);
   assert.deepEqual(nativeOffset,[0,0],label+' must use only the Map camera to pan');
   const afterOpen=await headingCenter(panel.locator('rect').nth(1));
   assert.ok(beforeOpen.every((v,i)=>Math.abs(afterOpen[i]-v)<2),label+' keeps the zoomed heading in place');
   assert.equal(await page.innerText('#techFit'),zoomBefore);
   await page.click('#techBack');
   const afterBack=await headingCenter(branch.locator('rect').first());
   assert.ok(beforeOpen.every((v,i)=>Math.abs(afterBack[i]-v)<2),label+' restores the grouped heading');
   if(label==='web')await page.check('#techOverview');
   await page.locator('#techCanvas').focus();
   for(let k=0;k<6;k++){
     await page.keyboard.press('Tab');
     await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
     assert.ok(await page.locator('#techCanvas').evaluate(c=>{
       const rect=c.getBoundingClientRect(),el=document.activeElement,r=el.getBoundingClientRect();
       const x=r.x+r.width/2,y=r.y+r.height/2;
       const mini=document.getElementById('techLocator'),m=mini.getBoundingClientRect();
       const clear=mini.hidden||x>m.right||y<m.top;
       return clear&&c.contains(el)&&x>=rect.left&&x<=rect.right&&y>=rect.top&&y<=rect.bottom&&!c.scrollLeft&&!c.scrollTop;
     }),label+' keeps keyboard focus visible using the camera');
   }
   if(label==='web')await page.uncheck('#techOverview');
 }
 await page.check('#techStartGrouped');
 await page.click('#techClose');await openTechnical(page,'lab');
 assert.equal(await page.inputValue('#techHosts'),'group');
 await page.uncheck('#techStartGrouped');
 await page.selectOption('#techHosts','all');
 assert.equal(await page.isEnabled('#techBack'),true);
 await page.click('#techBack');assert.equal(await page.inputValue('#techHosts'),'group');
 assert.equal(await diagram.locator('g[aria-expanded=true]').count(),0);
 await page.selectOption('#techHosts','all');
 assert.equal(await diagram.locator('g[aria-expanded=false]').count(),0);
 await page.selectOption('#techScope','south');assert.equal(await page.inputValue('#techLabels'),'basic');
 assert.equal(await page.isChecked('#techEquipment'),false);
 assert.equal(await page.isEnabled('#techBack'),false);
 assert.doesNotMatch(await read(),/ASR1001/);
 const single=await diagram.locator(':scope > g[role=button]').first().boundingBox(),area=await page.locator('#techCanvas').boundingBox();
 assert.ok(Math.abs(single.x+single.width/2-area.x-area.width/2)<3&&Math.abs(single.y+single.height/2-area.y-area.height/2)<3,'single device centered');
 await page.selectOption('#techLabels','detailed');assert.match(await read(),/other-site/);assert.doesNotMatch(await read(),/unit-|endpoint-1/);
 assert.match(await read(),/Cisco ASR1001/);assert.doesNotMatch(await read(),/ISR4331|WS-C3850/i);
 await page.click('#techClose');assert.deepEqual(await board(),before);
 assert.equal(reads,1);
 await page.click('#openPresets');await page.click('#mpLinePanel summary');
 // Obstacle avoidance can remove the crossing in this fixture. The locked,
 // unobstructed fixture in checkSeparateCrossings verifies actual default arcs.
 assert.ok(before.some(row=>row[1]?.startsWith('M ')));
 assert.equal(await page.isChecked('[data-line=jumps]'),true);await page.uncheck('[data-line=jumps]');await page.click('#mpApply');
 assert.ok(!(await board()).some(row=>row[1]?.includes(' A ')));
 const results=await page.evaluate(()=>[
   bridgePaths(['M 0 50 L 100 50','M 50 0 L 50 100']),
   bridgePaths(['M 0 50 L 100 50','M 50 50 L 50 100']),
   bridgePaths(['M 0 50 L 100 50','M 0 50 L 0 100']),
   bridgePaths(['M 0 50 L 100 50','M 0 60 L 100 60']),
   bridgePaths(['M 0 0 C 50 0 50 100 100 100','M 0 50 L 100 50'])
 ]);
 assert.match(results[0][0],/ A /);assert.match(results[0][1],/ M /);
 for(const same of results.slice(1,4))assert.doesNotMatch(same.join(''),/ A /);
 assert.match(results[4].join(''),/ A /);
 const gaps=await page.evaluate(()=>{
   const rows=[];
   for(const left of [false,true])for(const up of [false,true])for(const dx of [-25,0,25]){
     const a=left?'M 100 50 L 0 50':'M 0 50 L 100 50';
     const b=up?'M '+(50+dx)+' 100 L '+(50-dx)+' 0':'M '+(50-dx)+' 0 L '+(50+dx)+' 100';
     const result=bridgePaths([a,b]),reverse=bridgePaths([b,a]);
     const nums=result[1].match(/-?[\d.]+/g).map(Number);
     rows.push({same:result[1]===reverse[0],mid:(nums[3]+nums[5])/2});
   }
   return rows;
 });
 assert.ok(gaps.every(g=>g.same&&Math.abs(g.mid-41)<.01));

 await page.click('#toggleEditMode');await page.click('#undoLayout');assert.deepEqual(await board(),before);
 snapshot.lineDisplay={jumps:false};
 snapshot.manualDevices=[['manual-A',{device:'Private-name',address:'hostname-only',scope:'lab',scopeLabel:'North campus',kind:'router',
   model:'Private-model QX100',
   links:[{id:'network0',network:'10.0.0.0/24',confidence:'Theorized'}],confidence:'private-confidence',x:175,y:190}]];
 await page.reload();await page.locator('#map .manual-device').waitFor();
 assert.ok(!(await board()).some(row=>row[1]?.includes(' A ')),'saved layout can disable jumps');
 await openTechnical(page,'lab');
 assert.match(await read(),/Manual · Unverified/);
 assert.doesNotMatch((await save('#techSvg')).toString(),/private-|hostname-only/i);
 await page.selectOption('#techLabels','custom');await page.check('#techAddresses');
 const ipOnly=(await save('#techSvg')).toString();
 assert.match(ipOnly,/10\.0\.0\.1/);assert.doesNotMatch(ipOnly,/private-|hostname-only|other-site|North campus/i);
 await page.uncheck('#techAddresses');await page.check('#techEquipment');
 const hardwareOnly=(await save('#techSvg')).toString();
 assert.match(hardwareOnly,/Private-model QX100/);assert.match(hardwareOnly,/Cisco WS-C3850/);
 assert.doesNotMatch(hardwareOnly,/Private-name|hostname-only|192\.0\.|10\.0\.|North campus/);
 await page.selectOption('#techLabels','detailed');
 await diagram.locator('g[aria-label="Inspect unit-0 on Map"]').press('Enter');
 assert.match(await page.innerText('#techInfo'),/Cisco ISR4331-K9 · Show version, LLDP\/CDP/);
 await page.click('#techFull');
 await page.locator('#details').waitFor({state:'visible'});
 assert.match(await page.innerText('#details'),/Cisco ISR4331-K9 · Show version, LLDP\/CDP/);
 await page.goto('https://nct.invalid/network-map?mapScope=lab');await openTechnical(page,'lab');await page.selectOption('#techLabels','detailed');
 await page.locator('#techCanvas g[aria-label="Inspect unit-3 on Map"]').press('Enter');
 assert.match(await page.innerText('#techInfo'),/Conflicting equipment reports/);
 snapshot.manualDevices=[];nodes.length=0;edges.length=0;
 await page.reload();await page.click('#openTechnical');
 assert.match(await page.innerText('#techChooseHint'),/No visible objects/);
 assert.ok(await page.isDisabled('#techOpenChoice'));
 await page.click('#techCancelChoice');
 assert.equal(await page.isVisible('#technicalMap'),false);
 await page.unroute(layouts,list);await page.unroute(api,serve);
 console.log('Technical topology, both layouts, scope, SVG, PNG, individual hosts, grouping, line jumps and Undo passed',width,guide);
}
async function checkLinkReviews(page,width){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts',reviews='**/api/network-map/link-reviews*';
 const base={kind:'device',scope_id:'lab',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const scope_labels={lab:'Range & Lab',other:'Range & Lab'};
 const nodes=['Edge','Core'].map((label,i)=>({...base,id:'unit'+i,label,kind:i?'device':'gateway',ip:'192.0.2.'+(i+1)}));
 const port=(id,device_id,address)=>({...base,id,kind:'interface',device_id,interface:id,label:id,addresses:[address],
   detail_source:{url:'/api/device-configs/verified/records',label:'Fixture'}});
 nodes.push(port('em0','unit0','192.0.2.1/30'),port('eth0','unit1','192.0.2.2/30'));
 let review={link_key:'a'.repeat(64),fingerprint:'b'.repeat(64),state:'inferred',revision:0};
 const events=[];
 let release,submitted,neighbor=false,extra=false;
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[]}});
 const serve=r=>r.fulfill({json:{generated_at:run.created_at,nodes,scope_labels,summary:{},warnings:[],edges:[
   {id:'pair',source:'unit0',target:'unit1',relation:'transit_segment',network:'192.0.2.0/30',label:'192.0.2.0/30',
    source_interface_id:'em0',target_interface_id:'eth0',source_interface_address:'192.0.2.1',target_interface_address:'192.0.2.2',
    source_interface_name:'em0',target_interface_name:'eth0',confidence:'inferred',link_review:review},
    ...(extra?[{id:'alternate',source:'unit0',target:'unit1',relation:'transit_segment',network:'192.0.2.4/30',
      label:'192.0.2.4/30',source_interface_name:'em1',target_interface_name:'eth1',
      source_interface_address:'192.0.2.5',target_interface_address:'192.0.2.6',confidence:'inferred',
      link_review:{...review,link_key:'d'.repeat(64),state:'inferred',revision:0}}]:[]),
    ...(neighbor?[{id:'neighbor',source:'em0',target:'unit1',relation:'topology_neighbor',confidence:'confirmed',
      connection_observations:[{protocol:'LLDP',source_interface:'em0',target_interface:'eth0',peer_address:'192.0.2.2'}]}]:[])
 ]}});
 const decide=async route=>{
   if(route.request().method()==='GET')return route.fulfill({json:events});
   const body=route.request().postDataJSON();
   assert.equal(body.revision,review.revision);
   if(body.preview)return route.fulfill({json:{preview:true,actor:'Analyst-7'}});
   review={...review,state:body.decision==='revoked'?'inferred':body.decision,medium:body.medium,revision:review.revision+1};
   if(body.decision==='revoked')delete review.medium;
   events.unshift({...body,actor:'Analyst-7',recorded_at:'Today',ends:[]});
   if(submitted){submitted();await new Promise(done=>{release=done})}
   return route.fulfill({json:{preview:false,review}});
 };
 await page.route(api,serve);await page.route(layouts,list);await page.route(reviews,decide);
 await page.goto('https://nct.invalid/network-map?mapScope=lab');
 const edge=page.locator('#map .edge-hit[data-edge-relation=transit_segment]');
 const select=async()=>{
   // Wait for both topology and presentation preferences before targeting an SVG link.
   await page.locator('#openPresets:enabled').waitFor({state:'attached'});
   await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done()))));
   await edge.press('Enter');
   if(await page.isVisible('#openSelectedDetails'))await page.click('#openSelectedDetails');
 };
 const change=async(pane,decision,expected)=>{
   const reviewPane=page.locator(pane+' .link-review');
   if(await reviewPane.evaluate(el=>el.matches('details:not([open])')))await reviewPane.locator(':scope > summary').click();
   assert.match(await reviewPane.locator('p.meta').innerText(),/^Range & Lab · 192\.0\.2\./);
   await reviewPane.locator('.review-editor summary').click();
   await reviewPane.locator('[name=decision]').selectOption(decision);
   if(decision==='confirmed')await reviewPane.locator('[name=medium]').selectOption('virtual');
   await reviewPane.locator('[name=basis]').fill('Private-source');
   await reviewPane.locator('[name=notes]').fill('Private-comment <sample>');
   const n=events.length;
   await reviewPane.getByRole('button',{name:'Review changes'}).click();
   await reviewPane.getByText(/Ready to save as Analyst-7/).waitFor({timeout:5000});
   assert.equal(events.length,n);
   await reviewPane.locator('button[type=submit]').click();
   if(expected)await reviewPane.locator('.review-status').filter({hasText:expected}).waitFor({state:'attached',timeout:5000});
   if(expected)assert.equal(events.length,n+1);
 };
 const read=async id=>{
   const [file]=await Promise.all([page.waitForEvent('download'),page.locator(id).evaluate(el=>el.click())]);
   const data=fs.readFileSync(await file.path()).toString('utf8');
   assert.doesNotMatch(data,/Private-source|Private-comment|Analyst-7/);
   return data;
 };
 await select();
 await change('#details','confirmed','Analyst confirmed');
 assert.equal(await page.locator('#map path.edge.transit').evaluate(e=>getComputedStyle(e).strokeDasharray),'none');
 assert.doesNotMatch(await page.textContent('#mapLegendItems'),/Analyst confirmed/);
 assert.match(await read('#exportMapSvg'),/Analyst confirmed/);
 const scoped=JSON.parse(await read('#exportMapJson'));
 assert.deepEqual(scoped.topology.edges[0].link_review,{state:'confirmed',medium:'virtual'});
 review.neighbor_conflict=true;
 await page.reload();await select();
 assert.match(await page.innerText('#details details.link-review > summary'),/Neighbor conflict/);
 assert.equal(await page.locator('#map text').filter({hasText:'Analyst confirmed'}).count(),0);
 assert.ok(await page.isHidden('#details .review-status'));
 await page.click('#details details.link-review > summary');
 assert.match(await page.innerText('#details .review-status'),/Analyst confirmed/);
 await page.click('#details .review-history summary');
 await page.locator('#details .review-history article').first().waitFor({timeout:5000});
 assert.match(await page.innerText('#details .review-history'),/Private-comment <sample>/);
 assert.equal(await page.locator('#details sample').count(),0);
 await openTechnical(page,'lab');
 const line=page.locator('#techCanvas path[aria-label^="Inspect connection evidence"]');
 await page.uncheck('#techLogical');assert.equal(await line.count(),1);
 await page.check('#techLogical');
 for(const layout of ['web','hierarchy']){
   await page.selectOption('#techLayout',layout);
   assert.equal(await line.getAttribute('stroke-dasharray'),'none');
   assert.doesNotMatch(await read('#techSvg'),/Analyst confirmed/);
   assert.equal(await line.getAttribute('stroke'),'#b65307');
   assert.match(await read('#techVisio'),/Analyst confirmed/);
 }
 const both=await read('#techBundle');
 assert.match(both,/Analyst confirmed/);assert.match(both,/%PDF/);
 assert.match(await read('#techPng'),/PNG/);
 await page.locator('#techInterfaces').evaluate(el=>{el.checked=true;el.dispatchEvent(new Event('change',{bubbles:true}))});
 const labelled=await read('#techSvg');
 assert.match(labelled,/em0/);
 assert.match(await read('#techVisio'),/em0/);
 await line.press('Enter');
 assert.equal(await page.locator('#techCanvas text').filter({hasText:'Analyst confirmed ·'}).count(),0);
 assert.ok(await page.isHidden('#techInfo .review-status'));
 assert.match(await page.innerText('#techInfo details.link-review > summary'),/Neighbor conflict/);
 const saving=new Promise(done=>{submitted=done});
 await change('#techInfo','disputed',null);
 await saving;await page.click('#techDismiss');submitted=null;release();
 await page.locator('#techCanvas path[stroke-dasharray="9 6"][role=button]').waitFor({state:'attached',timeout:5000});
 assert.ok(await page.isHidden('#techInspector'));
 assert.match(await page.locator('#details .review-status').textContent(),/Disputed/);
 assert.equal(await line.getAttribute('stroke-dasharray'),'9 6');
 assert.match(await read('#techSvg'),/Disputed/);
 await page.click('#techClose');
 neighbor=true;
 await page.reload();await edge.or(page.locator('#map .edge-hit[data-edge-relation=topology_neighbor]')).first().waitFor({state:'attached'});
 await openTechnical(page,'lab');
 await page.uncheck('#techLogical');
 assert.equal(await line.count(),1);
 assert.equal(await line.getAttribute('stroke-dasharray'),'9 6');
 assert.match(await read('#techVisio'),/Disputed/);
 await page.click('#techClose');
 neighbor=false;
 await page.reload();await select();await change('#details','revoked','No active');
 await change('#details','confirmed','Analyst confirmed');
 await change('#details','revoked','No active');
 page.once('dialog',d=>d.accept());
 const full=JSON.parse(await read('#exportMapFull'));
 assert.equal(full.topology.edges[0].link_review.medium,null);
 assert.equal(full.topology.edges[0].link_review.state,'inferred');
 assert.equal(await page.locator('#map [data-review]').count(),0);
 assert.equal(await page.locator('#mapLegendItems [data-legend=transit]').count(),1);
 const waiting=new Promise(done=>{submitted=done});
 const editor=page.locator('#details .review-editor');
 await editor.locator('summary').click();
 await editor.locator('[name=medium]').selectOption('physical');
 await editor.locator('[name=basis]').fill('Other source');
 await editor.locator('button[type=submit]').click();
 await editor.getByText(/Ready to save/).waitFor();
 await editor.locator('button[type=submit]').click();await waiting;
 await page.evaluate(()=>{
   topology=structuredClone(topology);
   Object.assign(topology.edges[0].link_review,{revision:99,state:'needs_review',fingerprint:'c'.repeat(64)});
 });
 release();
 await editor.getByText(/displayed map changed/).waitFor({timeout:5000});
 assert.equal(await page.evaluate(()=>topology.edges[0].link_review.revision),99);
 extra=true;await page.reload();await edge.first().waitFor({state:'attached'});
 await openTechnical(page,'lab');
 const deferred=new Promise(done=>{submitted=done});
 await line.first().press('Enter');
 await change('#techInfo','disputed',null);await deferred;
 await line.last().press('Enter');
 await page.click('#techInfo .review-editor summary');
 await page.fill('#techInfo [name=basis]','Draft for the second link');
 submitted=null;release();
 await page.locator('#techCanvas path[stroke-dasharray="9 6"][role=button]').waitFor({state:'attached',timeout:5000});
 assert.equal(await page.inputValue('#techInfo [name=basis]'),'Draft for the second link');
 await page.click('#techClose');
 extra=false;
 nodes.unshift({...base,id:'different',scope_id:'other',label:'Other gateway'});
 await page.goto('https://nct.invalid/network-map');
 await select();
 assert.equal(await page.inputValue('#mapScopeFilter'),'');
 assert.equal(await page.innerText('#details .link-review p.meta'),'Range & Lab (2) · 192.0.2.0/30');
 await page.unroute(api,serve);await page.unroute(layouts,list);await page.unroute(reviews,decide);
 console.log('Connection preview, confirm, dispute, revoke, history, scoped JSON, SVG and Visio bundle passed',width);
}
async function checkConnectionEvidence(page,width){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts';
 const base={kind:'device',scope_id:'lab',scope_label:'Lab',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const nodes=['Edge','Core','WAN'].map((label,i)=>({...base,id:'unit'+i,label}));
 const source={url:'/api/device-configs/fixture/records',label:'Private report',timestamp:'2026-01-01'};
 const port=(id,device_id,address)=>({...base,id,kind:'interface',device_id,interface:id,label:id,addresses:[address],detail_source:source});
 nodes.push(port('em0','unit0','192.0.2.1/30'),port('eth0','unit1','192.0.2.2/30'),port('wan0','unit0','192.0.2.18/28'));
 const report=(id,from,target,relation)=>({id,source:from,target,relation,confidence:'confirmed',label:'Route via 192.0.2.1',
    connection_observations:[{source,source_interface:from==='unit1'?null:from,peer_address:from==='unit1'?'192.0.2.1':from==='em0'?'192.0.2.2':'192.0.2.17',evidence:'Private <sample> report'}]});
 const edges=[
   {id:'pair',source:'unit0',target:'unit1',relation:'transit_segment',network:'192.0.2.0/30',label:'192.0.2.0/30',
    source_interface_id:'em0',target_interface_id:'eth0',source_interface_address:'192.0.2.1/30',target_interface_address:'192.0.2.2/30',confidence:'inferred'},
   report('a','em0','unit1','next_hop'),report('b','em0','unit1','arp_neighbor'),report('c','unit1','unit0','next_hop'),
   report('d','wan0','unit2','next_hop'),report('e','wan0','unit2','arp_neighbor')
 ];
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[]}});
 const serve=r=>r.fulfill({json:{generated_at:run.created_at,nodes,edges,summary:{},warnings:[]}});
 await page.route(layouts,list);await page.route(api,serve);
 await page.goto('https://nct.invalid/network-map?mapScope=lab');
 const wires=page.locator('#map .edge-hit');
 await wires.first().waitFor({state:'attached'});
 assert.equal(await wires.count(),2);
 const transitKey=page.locator('#mapLegendItems [data-legend=transit]');
 assert.match(await transitKey.textContent(),/Inferred transit link · shared subnet/);
 assert.equal(await transitKey.locator('i').evaluate(el=>getComputedStyle(el).borderTopStyle),'dashed');
 assert.equal(await transitKey.locator('i').evaluate(el=>getComputedStyle(el).borderTopColor),
   await page.locator('#map .edge.transit.inferred').first().evaluate(el=>getComputedStyle(el).stroke));
 assert.ok(await page.evaluate(()=>{
   const e={source:'unit0',source_interface_id:'em0',source_interface_address:'192.0.2.1/30',relation:'arp_neighbor',
     connection_observations:[{source:{url:'/api/device-configs/unrelated'}}]};
   const port=connectionPort(e,'source',mapEvidenceIndex().ports);
   return port===null&&!interfaceFields(port,'em0',e.connection_observations[0].source).includes('192.0.2.1');
 }));
 for(const [relation,n] of [['arp_neighbor',2],['transit_segment',4]]){
   await page.locator('#map .edge-hit[data-edge-relation="'+relation+'"]').press('Enter');
   assert.match(await page.innerText('#selectedObjectSummary'),/Evidence \([24]\)/i);
   const panel=page.locator('#details .link-evidence');
   assert.equal(await panel.locator('li').count(),n);
   assert.equal(await panel.locator('a').count(),n===4?5:2);
   assert.match(await panel.innerText(),/Private <sample> report/);
   if(n===4)assert.match(await panel.innerText(),/Core → Edge/);
 }
 assert.deepEqual(await page.evaluate(()=>{
   const raw=buildView(),test=mutate=>{
     const e=structuredClone(raw.edges);
     mutate(e);
     return consolidateMapLinks(e,raw.nodes).length;
   };
   return [
     test(edges=>edges.reverse()),
     test(edges=>{edges.find(e=>e.id==='c').connection_observations[0].peer_address='192.0.2.99'}),
     test(edges=>{edges.find(e=>e.id==='c').connection_observations.push({peer_address:'192.0.2.99'})}),
     test(edges=>{edges.find(e=>e.id==='collapsed:a').connection_observations.push({peer_address:'192.0.2.99'})}),
     test(edges=>{edges.find(e=>e.id==='collapsed:d').connection_observations[0].peer_address='192.0.2.44'}),
     test(edges=>{edges.find(e=>e.id==='collapsed:d').vlan_id=7}),
     test(edges=>{edges.find(e=>e.id==='collapsed:d').connection_observations[0].source={scope_id:'other'}}),
     test(edges=>{edges.find(e=>e.id==='collapsed:d').source_interface_id='em0'}),
     test(edges=>{edges.push({...edges.find(e=>e.id==='pair'),id:'second'})}),
     test(edges=>{edges.push({...edges.find(e=>e.id==='pair'),id:'physical',relation:'topology_neighbor'})})
   ];
 }),[2,3,3,3,3,3,3,3,6,3]);
 assert.deepEqual(await page.evaluate(()=>{
   const raw=buildView(),devices=structuredClone(raw.nodes);
   devices.find(n=>n.id==='unit0').ip='192.0.2.1';
   devices.find(n=>n.id==='unit1').ip='192.0.2.2';
   devices.push({kind:'subnet',id:'segment',network:'192.0.2.0/30',scope_id:'lab'});
   const link={id:'neighbor',source:'unit0',target:'unit1',source_interface_id:'em0',relation:'topology_neighbor',confidence:'confirmed',
     connection_observations:[{protocol:'LLDP',source_interface:'em0',target_interface:'eth0',peer_address:'192.0.2.2'}]};
   const direct={id:'direct',source:'unit0',target:'segment',source_interface_id:'em0',source_interface_address:'192.0.2.1/30',
     relation:'directly_connected',confidence:'confirmed'};
   const member={id:'inferred',source:'unit0',target:'segment',relation:'subnet_membership',confidence:'inferred'};
   const group=()=>consolidateMapLinks([...raw.edges,link,direct,member],devices);
   const counts=group().map(e=>[e.relation,e.linkEvidence?.length]).sort();
   link.connection_observations[0].target_interface='wrong';
   direct.source_interface_address='192.0.2.9/30';
   return [counts,group().length];
 }),[[['arp_neighbor',2],['directly_connected',2],['topology_neighbor',5]],5]);
 await openTechnical(page,'lab');
 const paths=page.locator('#techCanvas path[aria-label^="Inspect connection evidence"]');
 for(const layout of ['hierarchy','web']){
   await page.selectOption('#techLayout',layout);
   assert.equal(await paths.count(),2);
   for(const n of [2,4]){
     await page.locator('#techCanvas path[aria-label="Inspect connection evidence ('+n+')"]').press('Enter');
     assert.equal(await page.locator('#techInfo .link-evidence li').count(),n);
     if(n===4)assert.match(await page.innerText('#techInfo'),/virtual bridge.+LLDP or CDP/);
     assert.match(await page.innerText('#techInfo'),/Private <sample> report/);
     assert.equal(await page.locator('#techInfo sample').count(),0);
     await page.keyboard.press('Escape');
     assert.ok(await page.isHidden('#techInspector'));
     assert.ok(await page.isVisible('#technicalMap'));
   }
 }
 await paths.first().press('Enter');
 const exported=page.waitForEvent('download');await page.click('#techSvg');
 const data=fs.readFileSync(await (await exported).path(),'utf8');
 assert.doesNotMatch(data,/Private|Inspect connection|tech-selected|tech-link-hit|device-configs/);
 await page.uncheck('#techLogical');assert.equal(await paths.count(),0);assert.ok(await page.isHidden('#techInspector'));
 await page.check('#techLogical');assert.equal(await paths.count(),2);
 await page.click('#techClose');
 await page.unroute(layouts,list);await page.unroute(api,serve);
 console.log('Logical evidence, reverse direction, ambiguous interfaces, VLANs and private export passed',width);
}
async function checkSeparateCrossings(page,width){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts';
 const base={kind:'device',scope_id:'lab',scope_label:'Lab',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const nodes=['Firewall','Core router','Upstream','WAN','Branch'].map((label,i)=>({...base,id:'box'+i,label}));
 nodes[0].role='firewall';
 const edges=[
   {id:'transit',source:'box0',target:'box1',relation:'transit_segment',confidence:'inferred',label:'Transit'},
   {id:'peer',source:'box1',target:'box0',relation:'arp_neighbor',confidence:'confirmed',label:'Peer'},
   {id:'wan',source:'box2',target:'box3',relation:'next_hop',confidence:'inferred',label:'WAN'},
   {id:'branch',source:'box2',target:'box4',relation:'topology_neighbor',confidence:'confirmed',label:'Branch'}
 ];
 const points=[[64,278],[1064,278],[62,60],[576,481],[972,481]];
 const snapshot={layoutMode:'hierarchy',edgeStyle:'orthogonal',lineFormat:1,manualPositions:points.map(([x,y],i)=>['box'+i,{x,y}]),
   lockedNodeIds:nodes.map(n=>n.id),knownNodeIds:nodes.map(n=>n.id)};
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[
   {layout_id:'separate',name:'Separate',owner:'tester',is_default:true,snapshot}]}});
 const serve=r=>r.fulfill({json:{generated_at:run.created_at,nodes,edges,summary:{},warnings:[]}});
 await page.route(layouts,list);await page.route(api,serve);
 await page.goto('https://nct.invalid/network-map');
 await page.locator('#map [data-node=box0].locked').waitFor();
 const paths=()=>page.locator('#map path.edge[data-edge-id]').evaluateAll(items=>Object.fromEntries(items.map(n=>[
   n.dataset.edgeId,n.getAttribute('d')
 ])));
 const drawn=await paths();
 const hit=await page.locator('#map .edge-hit').evaluateAll(items=>Object.fromEntries(items.map(n=>[n.dataset.edgeId,n.getAttribute('d')])));
 assert.deepEqual(hit,drawn);
 const y=d=>Number(d.split(' ')[2]);
 assert.ok(Math.abs(y(drawn.transit)-y(drawn.peer))>=20);
 for(const name of ['transit','peer'])assert.match(drawn[name],/ A /);
 for(const name of ['wan','branch'])assert.match(drawn[name],/ M /);
 await page.click('#openPresets');await page.click('#mpLinePanel summary');
 await page.uncheck('[data-line=jumps]');await page.click('#mpApply');
 const plain=await paths();
 assert.doesNotMatch(Object.values(plain).join(''),/ A /);
 assert.ok(Math.abs(y(plain.transit)-y(plain.peer))>=20);
 const bendY=d=>Number(d.split(' ')[5]);
 assert.ok(Math.abs(bendY(plain.wan)-bendY(plain.branch))>=25);
 for(const a of ['wan','branch'])for(const b of ['transit','peer'])
   assert.ok(Math.abs(bendY(plain[a])-y(plain[b]))>=25);
 const top=await page.locator('#map [data-node=box0]').evaluate(n=>n.transform.baseVal.getItem(0).matrix.f);
 for(const a of ['wan','branch'])assert.ok(bendY(plain[a])<top-10,'clear unrelated firewall');
 const around=await page.evaluate(()=>{
   const boxes=[[10,110,110,190,'a'],[480,110,580,190,'b'],[210,75,355,225,'block']];
   const avoid=routeAroundBoxes(boxes,600,300);
   const drawn=['M 110 150 L 480 150','M 110 150 C 295 150 295 150 480 150','M 110 150 V 150 H 480 V 150']
     .map(d=>avoid(d,'a','b').path);
   const clear=avoid('M 110 110 L 120 110 L 120 45 L 465 45 L 465 110 L 480 110','a','b');
   return {drawn,clear};
 });
 assert.equal(around.clear,null);
 for(const d of around.drawn){
   assert.match(d,/^M 110 150 L .* L 480 150$/);
   const pts=d.slice(2).split(' L ').map(v=>v.split(' ').map(Number));
   for(const [[x,y],[u,v]] of pts.slice(1).map((p,i)=>[pts[i],p]))
     assert.ok(Math.max(x,u)<210||Math.min(x,u)>355||Math.max(y,v)<75||Math.min(y,v)>225);
 }
 const cases=await page.evaluate(()=>[
   bridgePaths(['M 0 50 L 50 50 L 50 50 L 100 50','M 50 0 L 50 100']),
   bridgePaths(['M 0 50 L 100 50','M 0 42 L 50 42 L 50 100']),
   bridgePaths(['M 0 50 L 100 50','M 0 58 L 50 58 L 50 0']),
   bridgePaths(['M 0 50 L 100 50','M 50 50 L 50 100'])
 ]);
 for(const [over,under] of cases.slice(0,3)){
   assert.match(over,/ A /);assert.match(under,/ M /);
   const nums=under.split(' M ').map(s=>s.match(/-?[\d.]+/g).map(Number));
   assert.ok(Math.abs(nums[0].at(-1)-nums[1][1])>=14);
 }
 assert.match(cases[1][0],/ A 9 9 0 0 0 /);
 assert.match(cases[2][0],/ A 9 9 0 0 1 /);
 assert.doesNotMatch(cases[3].join(''),/ A /);
 await page.unroute(layouts,list);await page.unroute(api,serve);
 console.log('Independent parallel links, close bends, hit paths and crossing gaps passed',width);
}
async function checkSharedLines(page,width,guide){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts';
 const base={kind:'device',scope_id:'lab',scope_label:'Lab',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const nodes=[{...base,id:'core',label:'Core'}],edges=[],points=[['core',{x:425,y:64}]];
 // Compare the underlying routes exactly, without gaps added at changed crossings.
 const snapshot={layoutMode:'hierarchy',edgeStyle:'orthogonal',lineFormat:1,lineDisplay:{jumps:false},
  manualPositions:points,lockedNodeIds:['core'],edgeRoutes:[['e5',{style:'orthogonal'}]]};
 for(let i=0;i<6;i++){
  const id='branch'+i;
  nodes.push({...base,id,label:'Branch '+i,scope_id:i===3?'other':'lab'});
  points.push([id,{x:80+343*(i%3),y:i<3?360:570}]);
  edges.push({id:'e'+i,source:'core',target:id,confidence:i===4?'inferred':'confirmed',
    relation:'topology_neighbor',label:'Neighbor '+i,connection_observations:[
      {protocol:'lldp',source_interface:'port '+i,target_interface:'uplink',evidence:'Report '+i}]});
 }
 snapshot.knownNodeIds=nodes.map(n=>n.id);
 let reads=0;
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[
   {layout_id:'original',name:'Before presets',owner:'tester',is_default:true,snapshot}
 ]}});
 const serve=r=>{reads++;return r.fulfill({json:{generated_at:run.created_at,nodes,edges,
  summary:{devices:nodes.length,relationships:edges.length},warnings:[]}})};
 await page.route(layouts,list);await page.route(api,serve);
 await page.goto('https://nct.invalid/network-map');
 await page.locator('#map [data-node=core].locked').waitFor();
 const count=page.locator('#map .line-count'),stem=page.locator('#map .line-stem');
 const paths=()=>page.locator('#map .edge-hit').evaluateAll(els=>els.map(el=>el.getAttribute('d')));
 const coords=()=>page.locator('#map .node').evaluateAll(els=>els.map(el=>el.getAttribute('transform')));
 const initial=await paths(),positions=await coords();
 assert.equal(initial.length,6);assert.equal(await count.count(),0);
 const controls=async()=>{await page.click('#openPresets');await page.click('#mpLinePanel summary')};
 await controls();
 assert.equal(await page.inputValue('#mpPaths'),'separate');
 await page.selectOption('#mpPaths','combine');
 for(const [key,v] of Object.entries({width:'bold',color:'interface',opacity:'soft',labels:'selected',highlight:'neighbors'}))
  await page.selectOption('#mpLinePanel [data-line='+key+']',v);
 await page.check('[data-line=dim]');
 assert.equal(await count.count(),0);assert.deepEqual(await paths(),initial);
 assert.ok(await page.locator('#mapPresets').evaluate(d=>d.scrollWidth<=d.clientWidth+1));
 await page.click('#mpApply');
 assert.equal(await count.count(),1);assert.equal(await stem.count(),1);
 assert.equal(await count.locator('text').textContent(),'3');
 const combined=await paths(),combinedStem=await stem.getAttribute('d');
 assert.equal(new Set(combined.slice(0,3).map(d=>d.split(' L ')[0])).size,1);
 assert.deepEqual(combined.slice(3),initial.slice(3),'scope, confidence and manual overrides stay separate');
 const joint=await count.evaluate(n=>n.transform.baseVal.getItem(0).matrix.e);
 for(const d of initial.slice(3))assert.ok(Math.abs(Number(d.split(' ')[1])-joint)>24,
   'count must stay clear of independent lines on the same side');
 assert.deepEqual(await coords(),positions);
 const paint=await stem.evaluate(el=>[getComputedStyle(el).opacity,getComputedStyle(el).strokeWidth]);
 assert.deepEqual(paint,['0.5','4px']);
 assert.ok(await page.locator('#map .edge-label').first().isHidden());
 await count.press('Enter');
 assert.equal(await page.locator('#lineMembers button').count(),3);
 await page.click('#lineSplit');
 assert.deepEqual(await paths(),initial);assert.equal(await stem.count(),0);
 await count.click();await page.click('#lineSplit');
 assert.deepEqual(await paths(),combined);
 await page.click('#toggleEditMode');
 await page.click('#undoLayout');
 assert.equal(await count.count(),0);assert.deepEqual(await paths(),initial);
 assert.ok(await page.locator('#layoutDirtyBar').isHidden());
 await page.click('#redoLayout');
 assert.deepEqual(await paths(),combined);
 await page.click('#toggleEditMode');
 await page.fill('#search','Core');assert.equal(await count.count(),0);
 await page.fill('#search','');assert.equal(await count.count(),1);
 await page.locator('#map [data-node=branch0]').press('Enter');
 assert.equal(await page.locator('#map .edge.line-highlight:not(.line-stem)').count(),1);
 assert.ok(await page.locator('[data-node=branch1].line-dim').count());
 await count.click();
 await page.locator('#lineMembers button').filter({hasText:'Branch 1'}).click();
 await page.locator('#details').getByText('Connection details',{exact:true}).waitFor();
 assert.match(await page.innerText('#details'),/Core ↔ Branch 1/);
 await page.getByText('Saved reports (1)',{exact:true}).click();
 assert.match(await page.innerText('#details'),/Report 1/);
 assert.doesNotMatch(await page.innerText('#details'),/Report 0|Report 2/);
 assert.equal(await page.locator('#map .edge-label:visible').count(),1);
 assert.equal(reads,1,'line interactions reuse loaded topology');
 await page.click('#toggleWorkspace');
 for(const [mode,style] of [['web','direct'],['grid','curved'],['hierarchy','hybrid']]){
  snapshot.layoutMode=mode;snapshot.edgeStyle=style;snapshot.lineDisplay={paths:'combine',jumps:false};
  await page.reload();await page.locator('#map [data-node=core].locked').waitFor();
  assert.equal(await count.count(),1);
  assert.equal(await count.locator('text').textContent(),'3');
  const drawn=await paths();
  if(style==='curved')assert.match(drawn[1],/ C /);
  if(style==='direct')assert.equal(drawn[1].split(' L ').length,2);
  assert.deepEqual(await coords(),positions);
 }
 snapshot.layoutMode='hierarchy';snapshot.edgeStyle='orthogonal';snapshot.lineDisplay={paths:'combine'};
 await page.reload();await page.locator('#map [data-node=core].locked').waitFor();
 assert.equal(await count.count(),1);
 assert.deepEqual(await paths(),await page.evaluate(p=>bridgePaths(p).slice(0,-1),[...combined,combinedStem]),'shared branches and the stem inherit the default jumps');
 nodes[0].capture_scope_ids=['lab','other'];
 await page.reload();await page.locator('#map [data-node=core].locked').waitFor();
 assert.equal(await count.count(),0,'an ambiguous scope cannot share lines');
 delete nodes[0].capture_scope_ids;
 const detail={url:'/fixture/source',label:'Example source'};
 nodes.push({...base,id:'core-port',kind:'interface',device_id:'core',interface:'port 0',
  detail_source:detail,link_details:{speed:['1 Gbps']}});
 edges[0].source_interface_id='core-port';
 edges[0].connection_observations[0].source=detail;
 snapshot.overlayMode='speed';
 for(const labels of ['off','selected']){
  snapshot.lineDisplay={paths:'combine',labels};
  await page.reload();await page.locator('#map [data-node=core].locked').waitFor();
  assert.equal(await count.count(),0);
  const speed=page.locator('#map [data-port-speed]');
  assert.equal(await speed.textContent(),'1 Gbps');
  assert.ok(await speed.isVisible(),'Port speeds override line label preferences');
 }
 delete snapshot.overlayMode;
 delete snapshot.lineDisplay;
 Object.assign(edges[0],{relation:'next_hop',interface_label:true,label:'WAN · eth0 · 192.0.2.254/24',
   source_interface_address:'192.0.2.254/24'});
 edges.push({...edges[0],id:'neighbor',relation:'arp_neighbor'});
 await page.reload();await page.locator('#map [data-node=core].locked').waitFor();
 assert.equal(await count.count(),0);
 const address=page.locator('#map .edge-endpoint-label:visible').filter({hasText:'192.0.2.254/24'});
 assert.equal(await address.count(),1);
 assert.ok(await address.evaluate(el=>{
   const ip=el.getBoundingClientRect();
   return [...document.querySelectorAll('#map .edge-label')].every(label=>{
     const other=label.getBoundingClientRect();
     return ip.left>=other.right||ip.right<=other.left||ip.top>=other.bottom||ip.bottom<=other.top;
   });
 }),'address clears interface names');
 assert.equal(await page.locator('#map .edge-label tspan').filter({hasText:'192.0.2.254/24'}).count(),0);
 snapshot.lineDisplay={paths:'separate',labels:'selected'};
 await page.reload();await page.locator('#map [data-node=core].locked').waitFor();
 for(const id of ['e0','neighbor']){
   await page.locator('#map .edge-hit[data-edge-id="'+id+'"]').press('Enter');
   assert.equal(await address.count(),1);
   assert.equal(await address.getAttribute('data-edge-id'),id);
 }
 await page.unroute(layouts,list);await page.unroute(api,serve);
 console.log('Separate default, shared lines, scope, confidence, overrides, inspection, labels and history passed',width,guide);
}
async function checkSubnetExpansion(page,width,guide){
 const api='**/api/network-map',layouts='**/api/workspaces/layouts';
 const base={scope_id:'lab',scope_label:'Lab',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const net={...base,id:'net',kind:'subnet',label:'Office',network:'192.0.2.0/24'};
 const hosts=Array.from({length:6},(_,i)=>({...base,kind:'host',id:'host'+i,label:'Client '+i,ip:'192.0.2.'+(i+1)}));
 const nodes=[net,...hosts,{...base,id:'below',label:'Below',kind:'device'},{...base,id:'right',label:'Right',kind:'device'}];
 const edges=hosts.map(h=>({source:h.id,target:net.id,relation:'subnet_membership',id:'member'+h.id}));
 const roles=[['directory_controller','Directory service / domain controller'],['dns_server','DNS server'],['ntp_server','Time server (NTP)']];
 const mark=(n,items)=>Object.assign(n,{mission_partner_identified:true,mission_special_roles:items.map(([role_key,role_label])=>({role_key,role_label,scope_id:'lab',address:n.ip}))});
 mark(hosts[0],roles);mark(hosts[1],roles.slice(1,2));mark(hosts[2],[['other','Portal <lab>']]);
 mark(nodes.find(n=>n.id==='below'),roles);
 nodes.find(n=>n.id==='below').label='WWWWWWWWWWWWWWW';
 const snapshot={layoutMode:'web',edgeStyle:'direct',manualPositions:[['net',{x:140,y:220}],['below',{x:140,y:402}],['right',{x:475,y:220}]],lockedNodeIds:['below']};
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[
  {layout_id:'office',name:'Office layout',owner:'tester',is_default:true,snapshot}
 ]}});
 const data=r=>r.fulfill({json:{generated_at:run.created_at,nodes,edges,summary:{hosts:hosts.length,devices:2,subnets:1,relationships:edges.length},warnings:[]}});
 await page.route(layouts,list);await page.route(api,data);
 const boxes=()=>page.locator('#map .node').evaluateAll(items=>Object.fromEntries(items.map(n=>{
  const {e:x,f:y}=n.transform.baseVal.getItem(0).matrix;
  const {width:w,height:h}=n.querySelector('rect').getBBox();
  return [n.dataset.node,{x,y,w,h}];
 })));
 const expand=()=>page.getByRole('button',{name:'Expand endpoints for Office',exact:true}).click();
 await page.goto('https://nct.invalid/network-map');
 await page.locator('#map [data-node="below"].locked').waitFor();
 const subnet=page.locator('#map [data-node="net"]');
 assert.equal(await subnet.locator('.mission-role-marker').textContent(),'DC · DNS +2');
 assert.match(await page.locator('#mapLegendItems [data-legend=mission-special]').getAttribute('title'),/DNS — DNS server.*Portal <lab>/);
 assert.match(await subnet.getAttribute('aria-label'),/Time server \(NTP\).*Portal <lab>/);
 assert.equal(await page.locator('#map [data-node="below"] .mission-role-marker').textContent(),'DC · DNS · NTP');
 assert.ok(await page.locator('#map [data-node="below"]').evaluate(n=>{
   const box=selector=>n.querySelector(selector).getBBox();
   const title=box('.node-title'),badge=box('.mission-role-marker'),lock=box('.node-lock');
   return title.x+title.width<badge.x&&badge.x+badge.width<lock.x;
 }));
 const before=await boxes();
 const clear=async()=>{
  const {net,below,right}=await boxes();
  assert.deepEqual(below,before.below);assert.deepEqual(right,before.right);
  for(const b of [below,right]){
   assert.ok(net.x+net.w<=b.x||b.x+b.w<=net.x||net.y+net.h<=b.y||b.y+b.h<=net.y,
    'expanded subnet covered a neighbor '+JSON.stringify({net,b}));
  }
  return net;
 };
 await expand();
 assert.equal(await subnet.locator('.mission-role-marker').count(),0);
 assert.deepEqual(await subnet.locator('.group-mission-role-marker').allTextContents(),['DC · DNS · NTP','DNS','Portal…']);
 assert.equal(await page.locator('#map lab,#mapLegendItems lab').count(),0);
 assert.match(await subnet.locator('[data-group-host=host0] title').textContent(),/Directory service.+DNS server.+Time server/);
 const fit=await clear();
 assert.equal(fit.x,before.net.x);assert.equal(fit.y,before.net.y);
 assert.ok(fit.h>before.net.h);
 const visible=()=>page.locator('#map .group-host-row').evaluateAll(items=>items.map(e=>e.dataset.groupHost));
 const zoom=()=>page.innerText('#zoomValue');
 const scale=await zoom();
 assert.deepEqual(await visible(),['host0','host1','host2','host3']);
 const hint=page.locator('#map .group-host-hint');
 for(let step=0;step<5&&parseInt(await zoom())>=70;step++)await page.click('#zoomOut');
 assert.ok(await hint.isVisible());
 assert.equal(await hint.textContent(),'Zoom to 70% for hosts');
 assert.ok(await page.locator('#map .group-host-summary').isHidden());
 assert.ok(await page.locator('#map .group-host-row').first().isHidden());
 for(let step=0;step<5&&parseInt(await zoom())<parseInt(scale);step++)await page.click('#zoomIn');
 assert.ok(await hint.isHidden());
 assert.ok(await page.locator('#map .group-host-summary').isVisible());
 await page.locator('#map .group-host-row').first().hover();
 await page.mouse.wheel(0,130);
 await page.locator('[data-group-host="host5"]').waitFor({timeout:3000});
 assert.equal(await zoom(),scale);
 const previous=page.getByRole('button',{name:'Previous hosts for Office'});
 await previous.click();
 assert.equal((await visible())[0],'host0');
 await previous.press('End');
 assert.ok((await visible()).includes('host5'));
 await previous.press('Home');
 await page.click('#openPresets');
 await page.click('#mpAdvanced summary');
 assert.equal(await page.inputValue('#mpExpansion'),'fit');
 await page.selectOption('#mpExpansion','nudge');
 assert.deepEqual(await boxes(),{...before,net:fit},'preview does not move cards');
 await page.click('#mpApply');
 const nudged=await clear();
 assert.ok(nudged.y<fit.y&&fit.y-nudged.y<=152);
 assert.equal(nudged.x,fit.x);
 assert.equal((await visible()).length,6);
 await page.click('#toggleEditMode');
 await page.click('#undoLayout');
 assert.deepEqual(await clear(),fit);
 await page.click('#redoLayout');
 assert.deepEqual(await clear(),nudged);
 await page.getByRole('button',{name:'Collapse endpoints for Office'}).click();
 assert.deepEqual(await boxes(),before);
 await page.click('#undoLayout');
 assert.deepEqual(await clear(),nudged);
 await page.locator('#map [data-node=net] .node-title').click();
 await page.keyboard.press('l');
 await page.locator('#map [data-node=net].locked').waitFor();
 assert.deepEqual(await clear(),fit,'locking a temporary Nudge must retain the original anchor');
 await page.getByRole('button',{name:'Collapse endpoints for Office'}).click();
 assert.deepEqual(await boxes(),before);
 snapshot.subnetExpansion='nudge';snapshot.lockedNodeIds.push('net');
 snapshot.endpointModes=[['net','grouped']];
 await page.reload();await page.locator('#map [data-node="net"].locked').waitFor();
 assert.deepEqual(await clear(),fit);
 assert.equal((await visible()).length,4);
 snapshot.manualPositions[1][1].y=600;
 await page.reload();await page.locator('#map [data-node="net"].locked').waitFor();
 assert.equal((await visible()).length,6);
 assert.equal((await boxes()).net.y,fit.y);
 snapshot.knownNodeIds=['net','right','below','gw'];
 nodes.push({...base,id:'gw',kind:'gateway',label:'Joined router'});
 edges.push({id:'gateway',source:'gw',target:'net',relation:'subnet_membership'});
 await page.reload();await page.locator('#map .gateway-compound-hull').waitFor();
 const tight=await boxes();
 assert.deepEqual(tight.net,before.net);
 assert.ok(tight.gw.y>=tight.net.y+tight.net.h);
 assert.deepEqual(await visible(),['host0']);
 await previous.press('End');
 assert.deepEqual(await visible(),['host5']);
 await page.locator('[data-group-host="host5"]').click();
 assert.deepEqual(await boxes(),tight);
 // A manual card and a second open subnet also reserve their own space.
 nodes.pop();edges.pop();
 nodes.push({...net,id:'net2',label:'Lower office',network:'198.51.100.0/24'});
 for(const h of hosts){
  nodes.push({...h,id:'lower'+h.id,ip:h.ip.replace('192.0.2.','198.51.100.')});
  edges.push({id:'lower'+h.id,source:'lower'+h.id,target:'net2',relation:'subnet_membership'});
 }
 snapshot.knownNodeIds.push('net2');
 snapshot.endpointModes.push(['net2','grouped']);
 snapshot.manualPositions.push(['net2',{x:140,y:364}]);
 snapshot.lockedNodeIds.push('net2');
 snapshot.manualDevices=[['m',{scope:'lab',scopeLabel:'Lab',device:'Router',kind:'Router',confidence:'Confirmed',x:140,y:502,links:[]}]];
 for(const mode of ['hierarchy','grid','web']){
  snapshot.layoutMode=mode;
  await page.reload();await page.locator('#map [data-node="net2"].locked').waitFor();
  const both=await boxes();
  assert.ok(both.net.y+both.net.h<=both.net2.y);
  assert.ok(both.net2.y+both.net2.h<=502);
  assert.equal(both.net2.y,364);assert.equal(both.net.y,220);
  assert.ok(await page.locator('#layoutDirtyBar').isHidden());
 }
 await page.unroute(layouts,list);await page.unroute(api,data);
 console.log('Subnet Fit and scroll, Nudge, history, gateway, multiple groups and manual device passed',width,guide);
}
async function checkMapPresets(page,width,guide){
 const layouts='**/api/workspaces/layouts',settings='**/api/workspaces/map-preferences';
 const base={mode:'web',style:'hybrid',rules:{topology_neighbor:'direct'},name:'Spokes',grid:20,minimap:'small',magnet:false,transit:false};
 let prefs={version:2,startup:'web',preferred:{web:'Spokes'},presets:[base]};
 let writes=0,conflict=false,boardDefault=false,viewer=false,fail=false;
 const saved={layout_id:'shared',name:'Shared plan',owner:'other',visibility:'shared',
  snapshot:{layoutMode:'hierarchy',edgeStyle:'direct',manualPositions:[['border',{x:1200,y:88}]],
    knownNodeIds:['border',...[0,1,2,3].flatMap(i=>['switch'+i,'net'+i])],lockedNodeIds:['border'],
    edgeRoutes:[['up0',{style:'direct'}]]}};
 const list=route=>{
  assert.equal(route.request().method(),'GET');
  return route.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:viewer?'viewer':'analyst'},
    layouts:[{...saved,is_default:boardDefault}],map_preferences:prefs}});
 };
 const store=route=>{
  writes++;
  if(fail)return route.abort();
  const data=route.request().postDataJSON();
  assert.equal(data.version,prefs.version);
  if(conflict)return route.fulfill({status:409,json:{detail:'Conflict'}});
  prefs={...data,version:data.version+1};
  return route.fulfill({json:prefs});
 };
 await page.route(layouts,list);await page.route(settings,store);
 const open=async()=>{await page.click('#openPresets');await page.locator('#mapPresets').waitFor()};
 const shape=id=>page.locator('#map .edge-hit[data-edge-id="'+id+'"]').getAttribute('data-edge-style');
 const unchanged=()=>page.locator('#layoutDirtyBar').isHidden();
 const coords=()=>page.locator('#map .node').evaluateAll(ns=>Object.fromEntries(ns.map(n=>[n.dataset.node,n.getAttribute('transform')])));
 const ready=async()=>{await page.reload();await page.locator('#openPresets:enabled').waitFor()};
 await ready();
 assert.equal(await page.inputValue('#layoutPreset'),'web');
 assert.equal(await shape('up1'),'direct');assert.equal(await shape('down1'),'orthogonal');
 assert.ok(await unchanged());
 await open();
 assert.equal(await page.locator('#mpAdvanced').getAttribute('open'),null);
 assert.equal(await page.locator('#mpRules select').count(),14);
 assert.equal(await page.locator('#mpSource option').count(),6);
 await page.click('#mpApply');
 assert.ok(await unchanged(),'unchanged preferences must not dirty a board');
 await open();
 const fits=()=>page.locator('#mapPresets').evaluate(d=>d.scrollWidth<=d.clientWidth+1&&
   [...d.querySelectorAll('button,select,input')].filter(e=>e.offsetWidth).every(e=>e.getBoundingClientRect().right<=d.getBoundingClientRect().right+1));
 assert.ok(await fits());
 await page.selectOption('#mpSource','personal0');
 await page.click('#mpDuplicate');
 await page.fill('#mpName','Custom');
 await page.click('#mpLinePanel summary');
 await page.selectOption('#mpPaths','combine');
 await page.click('#mpLinePanel summary');
 await page.click('#mpAdvanced summary');
 await page.selectOption('#mpExpansion','nudge');
 await page.click('#mpAdvanced summary');
 await page.click('#mpHybrid summary');
 await page.selectOption('#mpRules [data-rule="topology_neighbor"]','orthogonal');
 await page.selectOption('#mpRules [data-rule="directly_connected"]','direct');
 assert.ok(await fits());
 assert.equal(await shape('up1'),'direct','preview cannot affect the board');
 await page.click('#mpSave');
 await page.locator('#mpNotice').filter({hasText:'Preset saved'}).waitFor();
 assert.equal(prefs.presets.length,2);
 assert.equal(prefs.presets[0].rules.topology_neighbor,'direct');
 assert.equal(prefs.presets[1].expansion,'nudge');
 assert.equal(prefs.presets[1].lines.paths,'combine');
 assert.deepEqual(Object.keys(prefs.presets[1]).sort(),['expansion','grid','lines','magnet','minimap','mode','name','rules','style','transit']);
 await page.click('#mpDefaults summary');
 await page.selectOption('#mpDefault-web','Custom');
 await page.click('#mpSaveDefaults');
 await page.locator('#mpNotice').filter({hasText:'Defaults saved'}).waitFor();
 assert.equal(await shape('up1'),'direct');
 await page.click('#mpApply');
 assert.equal(await shape('up1'),'orthogonal');assert.equal(await shape('down1'),'direct');
 assert.ok(!await unchanged());
 await page.click('#toggleEditMode');await page.click('#undoLayout');
 assert.ok(await unchanged());assert.equal(await shape('up1'),'direct');
 await ready();
 assert.equal(await shape('down1'),'direct');
 await open();assert.equal(await page.inputValue('#mpPaths'),'combine');
 await page.click('#mpClose');
 await page.selectOption('#layoutPreset','hierarchy');
 await open();assert.equal(await page.inputValue('#mpPaths'),'separate');
 await page.click('#mpClose');
 assert.equal(await page.inputValue('#gridSnap'),'0');
 assert.equal(await page.inputValue('#minimapSize'),'medium');
 assert.equal(await page.inputValue('#lineMagnet'),'on');
 await page.click('#toggleMapControls');
 await page.selectOption('#edgeStyle','curved');
 await page.click('#closeMapControls');
 await page.selectOption('#layoutPreset','web');
 assert.equal(await page.inputValue('#edgeStyle'),'hybrid');
 assert.equal(await page.inputValue('#gridSnap'),'20');
 await page.selectOption('#layoutPreset','hierarchy');
 assert.equal(await page.inputValue('#edgeStyle'),'curved');
 boardDefault=true;
 await ready();
 assert.equal(await page.inputValue('#layoutPreset'),'hierarchy');
 assert.equal(await shape('up0'),'direct','line override takes priority');
 assert.equal(await shape('up1'),'orthogonal','legacy Hierarchy ignores old dormant selector');
 const locked=await coords();
 assert.ok(await unchanged());
 await open();assert.equal(await page.inputValue('#mpPaths'),'separate');
 await page.click('#mpClose');
 await page.click('#toggleWorkspace');await page.click('#toggleMapControls');await open();
 await page.selectOption('#mpSource','starter3');
 await page.click('#mpApply');
 assert.equal(await shape('up1'),'curved');assert.equal(await shape('up0'),'direct');
 assert.match(await page.locator('#map .edge-hit[data-edge-id="up1"]').getAttribute('d'),/ C /);
 assert.deepEqual(await coords(),locked);
 assert.ok(await page.locator('#map [data-node="border"].locked').count());
 await page.click('#closeMapControls');await page.click('#toggleWorkspace');
 await page.click('#toggleEditMode');
 const viewport=page.viewportSize();
 await page.setViewportSize({width:viewport.width-130,height:viewport.height-180});
 const assertFit=async label=>{
  const clipped=await page.evaluate(async()=>{
   await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
   const b=document.querySelector('#mapCanvas').getBoundingClientRect();
   return [...document.querySelectorAll('#map .node')].filter(n=>{
    const r=n.querySelector('rect').getBoundingClientRect();
    return r.left<b.left-1||r.right>b.right+1||r.top<b.top-1||r.bottom>b.bottom+1;
   }).map(n=>n.dataset.node);
  });
  assert.deepEqual(clipped,[],label+' must use current canvas bounds');
  assert.deepEqual(await coords(),locked);
 };
 await assertFit('compact');
 await page.click('#undoLayout');await assertFit('undo expanded preset');
 assert.ok(await unchanged());
 assert.equal(await shape('up1'),'orthogonal');
 await page.click('#redoLayout');await assertFit('redo preset');
 await page.click('#zoomIn');
 const manualZoom=await page.innerText('#zoomValue');
 await page.click('#undoLayout');
 assert.equal(await page.innerText('#zoomValue'),manualZoom,'Undo must respect manual zoom');
 await page.click('#zoomFit');
 await page.setViewportSize(viewport);
 await assertFit('restored viewport');
 assert.ok(await unchanged());
 await open();await page.selectOption('#mpSource','personal1');await page.click('#mpReset');
 assert.equal(await page.inputValue('#mpShape'),'direct');
 conflict=true;
 await page.click('#mpSave');
 await page.locator('#mpNotice').filter({hasText:'elsewhere'}).waitFor();
 assert.equal(prefs.presets[1].style,'hybrid');
 conflict=false;
 await page.click('#mpDefaults summary');await page.click('#mpResetDefaults');
 await page.locator('#mpNotice').filter({hasText:'Defaults saved'}).waitFor();
 assert.deepEqual(prefs.preferred,{});assert.equal(prefs.startup,'hierarchy');assert.equal(prefs.presets.length,2);
 await page.click('#mpClose');
 assert.ok(await unchanged());
 fail=true;await open();await page.selectOption('#mpSource','personal0');
 await page.click('#mpSave');
 await page.locator('#mpNotice').filter({hasText:'could not be confirmed'}).waitFor();
 await page.keyboard.press('Escape');assert.ok(await page.isHidden('#mapPresets'));
 assert.ok(await unchanged());fail=false;
 viewer=true;await ready();await open();
 assert.ok(await page.isHidden('#mpSave'));await page.keyboard.press('Escape');
 assert.equal(writes,5);
 viewer=false;boardDefault=false;
 prefs={...prefs,startup:'grid',preferred:{grid:'Spokes'},presets:[{...base,mode:'grid'}]};
 await ready();assert.equal(await page.inputValue('#layoutPreset'),'hierarchy');
 await open();assert.equal(await page.inputValue('#mpStartup'),'hierarchy');
 await page.selectOption('#mpSource','personal0');
 assert.equal(await page.inputValue('#mpMode'),'hierarchy');
 assert.equal(await page.inputValue('#mpShape'),'hybrid');
 await page.click('#mpApply');
 assert.equal(await page.inputValue('#layoutPreset'),'hierarchy');
 assert.equal(writes,5);
 prefs={...prefs,presets:[null]};await ready();await open();
 assert.ok(await page.isHidden('#mpSave'));
 assert.equal(await shape('up1'),'orthogonal');
 await page.keyboard.press('Escape');
 await page.unroute(layouts,list);await page.unroute(settings,store);
 console.log('Map preset preview, scoped preferences, conflict, Hybrid, curves, locks, legacy board and Undo passed',width,guide);
}
async function checkLegacyLineRules(page,width,guide){
 const path='**/api/workspaces/layouts';
 const card={scope:'lab',scopeLabel:'Lab',device:'Router',kind:'Router',confidence:'Confirmed',x:80,y:80,
  links:[{id:'net0',network:'192.0.2.0/27',confidence:'Theorized'}]};
 let mode='grid';
 const list=r=>r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},
  layouts:[{layout_id:'previous',name:'Previous',owner:'tester',is_default:true,
    snapshot:{layoutMode:mode,edgeStyle:mode==='grid'?'hybrid':'direct',manualDevices:[['manual-router',card]]}}]}});
 await page.route(path,list);
 const line=page.locator('#map [data-manual-link="Theorized"]');
 const manual=()=>line.getAttribute('data-edge-style');
 for(mode of ['grid','hierarchy']){
  await page.reload();await line.waitFor();
  assert.equal(await manual(),'direct');
  await page.click('#openPresets');
  for(const id of ['layoutPreset','mpMode','mpStartup']){
   assert.deepEqual(await page.locator('#'+id+' option:enabled').evaluateAll(opts=>opts.map(o=>o.value)),['hierarchy','web']);
  }
  assert.ok(await page.isHidden('#mpDefault-grid'));
  if(mode==='hierarchy'){
   await page.selectOption('#mpMode','web');
   await page.selectOption('#mpMode',mode);
  }
  if(mode==='grid'){
   assert.equal(await page.inputValue('#mpRules [data-rule=arp_neighbor]'),'orthogonal');
   assert.equal(await page.inputValue('#mpRules [data-rule=manual_subnet]'),'direct');
  }
  await page.click('#mpAdvanced summary');await page.selectOption('#mpMini','off');
  await page.click('#mpApply');assert.equal(await manual(),'direct','minimap edit must retain original manual link shape');
  await page.click('#toggleEditMode');await page.click('#undoLayout');
  assert.ok(await page.isHidden('#layoutDirtyBar'));
  if(mode==='grid'){
   await page.click('#openPresets');
   await page.click('#mpReset');
   await page.click('#mpApply');
   assert.equal(await manual(),'orthogonal','explicit modern Hybrid rules must take effect');
   assert.equal(await line.getAttribute('stroke-dasharray'),'7 5');
   await page.click('#undoLayout');
   assert.equal(await manual(),'direct');
   assert.ok(await page.isHidden('#layoutDirtyBar'));
   await page.selectOption('#layoutPreset','web');
   await page.click('#undoLayout');
   assert.equal(await page.inputValue('#layoutPreset'),'grid');
   assert.equal(await page.inputValue('#edgeStyle'),'hybrid');
   assert.equal(await manual(),'direct');
   assert.ok(await page.isHidden('#layoutDirtyBar'));
  }
 }
 await page.unroute(path,list);
 console.log('Legacy Hybrid preview, manual link shape, confidence and Undo passed',width,guide);
}
async function checkLegacyDefault(page,width,guide){
 const node={id:'ip:lab:192.0.2.10',scope_id:'lab',scope_label:'Lab',ip:'192.0.2.10',label:'Legacy switch',kind:'device',services:[],sources:[],interfaces:[],routes:[],scan_observations:[],mac_observations:[]};
 const old='ip:192.0.2.10',layout={layout_id:'legacy',name:'Legacy',owner:'tester',is_default:true,
  snapshot:{manualPositions:[[old,{x:1860,y:520}]],lockedNodeIds:[old],knownNodeIds:[old]}};
 const map='**/api/network-map',saved='**/api/workspaces/layouts';
 for(const first of ['layout','topology']){
  let release;
  const ready=new Promise(resolve=>{release=resolve});
  const serveMap=async r=>{
   if(first==='layout')await ready;
   await r.fulfill({json:{generated_at:run.created_at,nodes:[node],edges:[],summary:{devices:1},warnings:[]}});
  };
  const serveSaved=async r=>{
   if(first==='topology')await ready;
   await r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts:[layout]}});
  };
  await page.route(map,serveMap);
  await page.route(saved,serveSaved);
  await page.reload();
  try{
   await page.locator(first==='layout'?'#savedLayouts option[value="legacy"]':'#map .node').waitFor({state:'attached'});
   if(first==='layout')assert.ok(await page.isDisabled('#loadLayout'),'Load must wait for device IDs');
  }finally{release()}
  await page.locator('#map .node').waitFor();
  await page.waitForFunction(()=>document.querySelector('#layoutName').value==='Legacy');
  assert.ok(await page.isEnabled('#loadLayout'),'Load should unlock after device IDs arrive');
  const readState=()=>page.locator('#map .node').evaluate(n=>{
   const m=n.transform.baseVal.getItem(0).matrix;
   return [m.e,m.f,n.classList.contains('locked'),document.querySelector('#layoutDirtyBar').hidden];
  });
  assert.deepEqual(await readState(),[1860,520,true,true],first+' arrived first');
  await page.click('#loadLayout');
  assert.deepEqual(await readState(),[1860,520,true,true],'explicit reload after '+first+' arrived first');
  await page.unroute(map,serveMap);await page.unroute(saved,serveSaved);
 }
 console.log('Scoped legacy lock and position restored in both response orders',width,guide);
}
async function checkPartialLayouts(page,width,guide){
 // The retained board has positions for the equipment but none for four subnets.
 const positions=[['border',{x:1240,y:65}],...[0,1,2,3].map(i=>['switch'+i,{x:80+i*770,y:480}])];
 const knownNodeIds=[...positions.map(([id])=>id),'net0','net1','net2','net3'];
 const layouts=['web','hierarchy','grid'].map(layoutMode=>({
  layout_id:layoutMode,name:'Partial '+layoutMode,owner:'tester',is_default:layoutMode==='web',
  snapshot:{layoutMode,manualPositions:positions,knownNodeIds,lockedNodeIds:['border'],zoomLevel:1}
 }));
 const route='**/api/workspaces/layouts';
 const requests=[];
 await page.route(route,r=>{
  requests.push(r.request().method());
  return r.fulfill({json:{server_persistence:true,analyst:{username:'tester',role:'analyst'},layouts}});
 });
 const settle=()=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))));
 const read=async()=>{
  await settle();
  return page.evaluate(()=>{
   const canvas=document.querySelector('#mapCanvas').getBoundingClientRect();
   const nodes=[...document.querySelectorAll('#map .node')],coords={},clipped=[];
   for(const n of nodes){
    const m=n.transform.baseVal.getItem(0).matrix,r=n.querySelector('rect').getBoundingClientRect();
    coords[n.dataset.node]=[m.e,m.f];
    if(r.left<canvas.left-1||r.top<canvas.top-1||r.bottom>canvas.bottom+1||r.right>canvas.right+1)clipped.push(n.dataset.node);
   }
   return {coords,clipped,dirty:!document.querySelector('#layoutDirtyBar').hidden,locked:document.querySelector('#map [data-node="border"]').classList.contains('locked')};
  });
 };
 const original=page.viewportSize();
 await page.reload();
 await page.locator('#map [data-node="border"].locked').waitFor();
 for(const layout of layouts){
  const mode=layout.layout_id;
  if(!layout.is_default){
   await page.selectOption('#savedLayouts',mode);
   await page.click('#loadLayout');
  }
  const initial=await read();
  assert.equal(await page.inputValue('#layoutPreset'),mode);
  assert.equal(Object.keys(initial.coords).length,9);
  for(const [id,pos] of positions)assert.deepEqual(initial.coords[id],[pos.x,pos.y]);
  const stable=async step=>{
   const current=await read(),key=mode+' '+step;
   assert.deepEqual(current.coords,initial.coords,key+' moved an object');
   assert.deepEqual(current.clipped,[],key+' clipped '+current.clipped);
   assert.ok(current.locked&&!current.dirty,key+' should retain the lock and remain clean');
  };
  await page.click('#toggleWorkspace');await stable('expand');
  assert.deepEqual(initial.clipped,[],mode+' load should fit');
  assert.equal(initial.dirty,false,mode+' load should start clean');
  await page.setViewportSize({width:width-116,height:original.height-110});await stable('resize');
  await page.click('#zoomIn');await settle();
  const customZoom=await page.innerText('#zoomValue');
  await page.setViewportSize({width:width-85,height:original.height-90});
  const zoomed=await read();
  assert.deepEqual(zoomed.coords,initial.coords);
  assert.equal(await page.innerText('#zoomValue'),customZoom,'resizing must respect deliberate zoom');
  assert.equal(zoomed.dirty,false);
  await page.click('#zoomFit');await stable('fit');
  await page.click('#toggleWorkspace');await stable('exit');
  await page.setViewportSize(original);await stable('restore size');
  if(layout.is_default){
   await page.locator('a[href="/network-map#mapFilesPanel"]:visible').first().click();
   await page.locator('#mapCanvas').waitFor({state:'hidden'});
   const hiddenZoom=await page.textContent('#zoomValue');
   await page.setViewportSize({width:width-90,height:original.height-100});await settle();
   assert.equal(await page.textContent('#zoomValue'),hiddenZoom,'hidden board must not refit to zero');
   await page.locator('a[href="/network-map#mapWorkspace"]:visible').first().click();
   await page.locator('#mapCanvas').waitFor();await stable('return from Files');
   await page.setViewportSize(original);await stable('restore after Files');
   if(guide){
    await page.click('#nct-guide-toggle');await stable('Guide toggle');
    await page.click('#nct-guide-toggle');await stable('Guide restore');
   }
  }
 }
 await page.selectOption('#layoutPreset','web');await settle();
 assert.ok((await read()).dirty,'an actual layout change must still prompt to save');
 await page.click('#toggleWorkspace');await settle();
 assert.ok((await read()).dirty,'expansion must retain unsaved edits');
 await page.click('#toggleWorkspace');await settle();
 await page.click('#toggleEditMode');await settle();
 await page.click('#undoLayout');await settle();
 assert.equal((await read()).dirty,false,'undo should return to the loaded baseline');
 assert.deepEqual(requests,['GET']);
 await page.unroute(route);
 console.log('Partial saved boards stay clean, fixed and visible for all three layouts',width,guide);
}
async function checkMapMovement(page,width,guide){
 const nodes=[],edges=[];
 for(let i=0;i<24;i++){
  const base={label:'Branch '+i,scope_id:'lab',scope_label:'Lab',services:[],sources:[],interfaces:[],routes:[],mac_observations:[],scan_observations:[]};
  nodes.push({...base,id:'lan'+i,kind:'subnet',network:'192.0.2.'+8*i+'/29',host_count:0});
  nodes.push({...base,id:'gw'+i,kind:'gateway',ip:'192.0.2.'+(8*i+1)});
  edges.push({id:'e'+i,source:'gw'+i,target:'lan'+i,relation:'subnet_membership',label:'Member'});
 }
 await page.route('**/api/network-map',route=>route.fulfill({json:{
  generated_at:run.created_at,nodes,edges,summary:{gateways:24,subnets:24,relationships:24},warnings:[]
 }}));
 await page.goto('https://nct.invalid/network-map');
 await page.locator('#map .node').first().waitFor();
 const settle=()=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve(true))))));
 await settle();
 const collisions=await page.locator('#map .node').evaluateAll(items=>{
  const boxes=items.map(n=>n.querySelector('rect').getBoundingClientRect());
  return boxes.reduce((count,a,i)=>count+boxes.slice(i+1).filter(b=>a.x<b.right-1&&a.right>b.x+1&&a.y<b.bottom-1&&a.bottom>b.y+1).length,0);
 });
 assert.equal(await page.locator('#map .node').count(),48);
 assert.equal(collisions,0);
 await page.click('#toggleWorkspace');await settle();
 await page.click('#toggleMapControls');
 await page.selectOption('#gatewayGrouping','joined');await settle();
 await page.click('#closeMapControls');await settle();
 assert.equal(await page.locator('.gateway-compound-hull').count(),24);
 // This exercise checks pixel-for-pixel drag and scroll at actual size.
 await page.click('#zoomReset');await settle();
 await page.click('#toggleEditMode');await settle();
 const hit=await page.evaluate(()=>{
  const box=document.getElementById('mapCanvas').getBoundingClientRect(),result=[];
  for(const n of document.querySelectorAll('#map .node')){
   const r=n.querySelector('rect').getBoundingClientRect(),x=r.left+45,y=r.top+24;
   if(x<box.x+150||x>box.right-260||y<box.y+150||y>box.bottom-120||document.elementFromPoint(x,y)?.closest('.node')!==n)continue;
   result.push({x,y,id:n.dataset.node,delta:Math.abs(x-box.x-box.width/2)+Math.abs(y-box.y-box.height/2)});
  }
  return result.sort((a,b)=>a.delta-b.delta)[0];
 });
 assert.ok(hit,'expected a visible node in the expanded workspace');
 const node=page.locator('#map [data-node="'+hit.id+'"]');
 const where=()=>node.evaluate(el=>{const m=el.transform.baseVal.getItem(0).matrix;return [m.e,m.f]});
 const from=await where();
 await page.mouse.move(hit.x,hit.y);await page.mouse.down();await settle();
 await page.mouse.move(hit.x+95,hit.y+60,{steps:10});await page.mouse.up();await settle();
 const dropped=await where();
 assert.ok(Math.abs(dropped[0]-from[0]-95)<1&&Math.abs(dropped[1]-from[1]-60)<1,'first drag must follow the pointer');
 const pan=async delta=>{
  const point=await page.evaluate(()=>{
   const box=document.querySelector('#mapCanvas').getBoundingClientRect();
   for(let y=box.top+105;y<box.bottom-75;y+=15)for(let x=box.left+160;x<box.right-160;x+=15)
    if(document.elementFromPoint(x,y)?.id==='map')return {x,y};
  });
  assert.ok(point,'expected space to pan the canvas');
  const scroll=()=>page.locator('#mapCanvas').evaluate(el=>el.scrollLeft);
  const before=await scroll();
  await page.mouse.move(point.x,point.y);await page.mouse.down();
  await page.mouse.move(point.x+delta,point.y+34,{steps:6});await page.mouse.up();await settle();
  assert.ok(Math.abs((await scroll())-before+delta)<2,'the viewport should pan by the drag distance');
  assert.deepEqual(await where(),dropped,'panning must leave the dropped coordinates unchanged');
 };
 await pan(-110);
 await page.keyboard.press('l');await settle();
 assert.ok(await node.evaluate(el=>el.classList.contains('locked')));
 await pan(110);
 await page.click('#zoomOut');await settle();
 assert.deepEqual(await where(),dropped);
 await page.click('#toggleWorkspace');await settle();
 assert.deepEqual(await where(),dropped);
 const arranged=page.locator('#arrangeUnlocked');
 if(!await arranged.isVisible())await page.click('#toggleMapControls');
 await arranged.click();await settle();
 assert.deepEqual(await where(),dropped,'arranging unlocked objects must preserve the locked position');
 await page.click('#undoLayout');await settle();
 assert.deepEqual(await where(),dropped);
 await page.fill('#layoutName','Position check');
 await page.click('#saveLayout');await page.locator('#layoutDirtyBar').waitFor({state:'hidden'});
 await page.reload();
 const entry=page.locator('#savedLayouts option').filter({hasText:'Position check'});
 await entry.waitFor({state:'attached'});
 await page.selectOption('#savedLayouts',await entry.getAttribute('value'));
 await page.click('#loadLayout');await settle();
 assert.deepEqual(await where(),dropped);
 assert.ok(await node.evaluate(el=>el.classList.contains('locked')));
 assert.equal(await page.inputValue('#gatewayGrouping'),'joined');
 const partner=hit.id.startsWith('gw')?hit.id.replace('gw','lan'):hit.id.replace('lan','gw');
 const companion=page.locator('#map [data-node="'+partner+'"]');
 const joinedPosition=await companion.getAttribute('transform');
 await page.selectOption('#layoutPreset','web');await settle();
 assert.equal(await page.inputValue('#gatewayGrouping'),'separate');
 assert.deepEqual(await where(),dropped,'Spider web must respect the saved lock');
 assert.notEqual(await companion.getAttribute('transform'),joinedPosition,'an unlocked companion must join the new layout');
 await page.selectOption('#layoutPreset','hierarchy');await settle();
 assert.deepEqual(await where(),dropped,'Hierarchy must respect the saved lock');
 console.log('No initial overlap, first drag, pan, lock, zoom and saved layout passed',width,guide);
}

const assert=require('node:assert/strict');
const fs=require('node:fs');
const root=(process.argv[2]||'/fixture')+'/';
const stateId='b'.repeat(32);
const pages={'/settings/updates':'updates','/admin/users':'accounts','/assets/nct-evidence-retirement.js':'retirement','/evidence-library':'library','/analysis':'analysis','/scans':'scans','/assets/nct-session.js':'session','/assets/nct-scan-references.js':'references','/settings/mission-environment':'mission','/arkime':'arkime','/device-config':'configuration','/device-analysis':'device','/reachability':'reachability'};
pages['/network-map']='map';pages['/hunting']='hunting';
const host={ip:'192.0.2.1',host_key:'key',scope_id:'lab',scope_label:'Lab',source_refs:[{analysis_url:'/analysis?run=saved',label:'Retained example'}]};
const run={run_id:'saved',status:'completed',name:'Example',display_name:'Example',targets:['192.0.2.0/24'],created_at:'2026-01-01T00:00:00Z',completed_at:'2026-01-01T01:00:00Z',analysis_job_status:{current_job:{latest_attempt:{state:'completed'}}}};
const retained={import_id:'a'.repeat(64),scope:{scope_id:'lab',label:'Lab',version:1},scope_label:'Lab',operator_sensor:'Observation point',
  query_start:run.created_at,query_end:run.completed_at,imported_at:run.completed_at,queued_at:run.created_at,actor:'Example',
  bounding_mode:'both',summary_basis:'all_groups',returned_count:8,export_completeness:'complete',capture_coverage:'unknown',
  raw_url:'/saved',parser_version:'test',name:'Example',state:'complete',version:1,next_window_start:run.created_at,next_window_end:run.completed_at};
const pair={items:[retained,{...retained,name:'Long'.repeat(45),operator_sensor:'Observation'.repeat(16),import_id:'c'.repeat(64)}],
  pagination:{offset:0,total:2,has_more:false}};
const candidate=(day,name,scope='lab')=>({selection_run_id:name,display_name:name,completed_at:'2026-01-0'+day+'T01:00:00Z',scope:{fingerprint:scope,targets:[scope]},network_scope:{scope_id:scope,scope_label:scope}});
const reports=['empty','ordinary','stale','missing'].map((name,index)=>({
  name,saved_network_id:name,cidr:'192.0.2.0/24',has_report:name!=='missing',
  freshness:name==='stale'?'out_of_date':'current',generated_at:run.completed_at,
  service_count:index===1?1:0,evaluated_path_count:index===1?1:0,source_count:1
}));
function reportFixture(summary){
  const empty=summary.service_count===0;
  const services=empty?[]:[{service_key:'example',scope_id:'lab',ip:'192.0.2.5',port:443,protocol:'tcp',service:'https'}];
  return {summary,report:{...summary,target:summary,services,disclaimer:'Saved evidence only.',
    searchsploit:{warnings:empty?['One query reached the 25-candidate limit.']:[]},
    sources:[{source_id:'source',name:'Example source',results:services.map(({service_key})=>({service_key,outcome:'Unknown'}))}]
  }};
}
(async()=>{
const browser=await chromium.launch({headless:true});
try{
for (const [width,guide,preset] of [[1920,true,'graphite_soc'],[1920,false,'amber_crt'],[1024,true,'amber_crt'],[1440,false,'graphite_soc']]){
const page=await browser.newPage({viewport:{width,height:width===1920?903:900},timezoneId:'Asia/Seoul'});
page.setDefaultTimeout(8000);
let releaseUtilization;
const utilizationGate=new Promise(resolve=>{releaseUtilization=resolve});
const retirementRequests=[],passiveRequests=[],rolePosts=[];
let adminRoles=false;
const recordedRoles=[],ownerLog=[],ownerReviews=new Map();
let hold,release;const pending=new Promise(resolve=>{release=resolve});
const errors=[],analysisRequests=[],utilizationRequests=[];page.on('pageerror',err=>{errors.push(err.message);console.log('page error',err.message.slice(0,125))});
await page.route('**/*',async route=>{
 const url=new URL(route.request().url()),path=url.pathname;
 if(path==='/api/mission-environment/network-ownership'){
   if(route.request().method()==='GET')return route.fulfill({json:ownerLog.filter(r=>
     r.scope_id===url.searchParams.get('scope_id')&&r.network===url.searchParams.get('network'))});
   const body=route.request().postDataJSON();
   assert.ok(adminRoles);
   assert.equal(body.expected_version,ownerReviews.get(body.scope_id)?.version||0);
   const row={...body,actor:'Training',recorded_at:run.completed_at,version:body.expected_version+1};
   ownerLog.unshift(row);ownerReviews.set(body.scope_id,row);
   return route.fulfill({json:row});
 }
 if(path==='/api/mission-environment/special-roles'&&route.request().method()==='POST'){
   assert.ok(adminRoles);
   const body=route.request().postDataJSON();
   rolePosts.push(body);
   const recordedRole={...body,address:body.addresses[0],role_id:'saved-'+rolePosts.length,role_label:body.custom_role||'Web server',scope_label:'Lab',
      version:1,actor:'Training',recorded_at:run.completed_at,assessment:{status_label:'Some supporting evidence',explanation:'Training'}};
   recordedRoles.unshift(recordedRole);
   return route.fulfill({json:{created:1,records:[recordedRole]}});
 }
 if(path.startsWith('/api/mission-environment/special-roles/')&&route.request().method()==='PATCH'){
   const saved=recordedRoles.find(item=>path.endsWith('/'+item.role_id)),body=route.request().postDataJSON();
   assert.ok(adminRoles&&saved&&saved.version===body.expected_version&&saved.address===body.address);
   Object.assign(saved,body,{version:saved.version+1});
   return route.fulfill({json:saved});
 }
 if(path==='/api/analysis/passive-inventory'){
   const id=url.searchParams.get('scope_id'),address=url.searchParams.get('address')||'';
   passiveRequests.push([id,address]);
   const view=url.searchParams.get('view');
   if(view==='scan_only'){
    const q=url.searchParams,offset=Number(q.get('offset')),limit=Number(q.get('limit'));
    if(offset||limit===100)assert.equal(q.get('revision'),'filtered');
    else assert.ok(['filtered','b'.repeat(64)].includes(q.get('revision')));
    const empty=q.get('search')==='=192.0.2.99';
    const items=empty?[]:Array.from({length:52},(_,i)=>({
      address:i<50?'192.0.2.11':'192.0.2.10',transport:'udp',port:i+3,host_revision:'scans',
      scan:{reported:'open',ended:run.created_at,timing_note:'Verified UDP phase',sources:['/udp-source']}
    })).slice(offset,offset+limit);
    return route.fulfill({json:{scope:{scope_id:id,label:id},address,items,view,revision:'filtered',
      source_revision:'b'.repeat(64),matching_addresses:empty?0:2,window_count:2,sensor_count:1,record_count:4,
      pagination:{offset,total:empty?0:52,limit,has_more:!empty&&offset+limit<52}}});
   }
   if(view==='compare')return route.fulfill({json:{
    scope:{scope_id:id,label:id},address,view,revision:'scans',source_revision:'b'.repeat(64),
    window_count:2,sensor_count:1,record_count:4,comparisons:{review:1,scan_only:1,both:0,unconfirmed:0},
    items:[{transport:'tcp',port:443,records:2,last_packet:run.completed_at,comparison:'review',import_id:'saved-1',receipt_id:'latest',scan:{reported:'closed',ended:run.created_at,timing_note:'Verified TCP phase',sources:['/saved']}},
     {transport:'udp',port:53,records:0,comparison:'scan_only',scan:{reported:'open'}}],
    pagination:{offset:0,total:2,has_more:false}}});
   if(view){
    const peer=address==='192.0.2.10'?'198.51.100.4':'192.0.2.12';
    const category=address==='192.0.2.10'?'outside':'inside';
    const allPeers=address==='192.0.2.10'&&url.searchParams.get('direction')==='both';
    const directions=[{incoming:3,outgoing:0},{incoming:1,outgoing:1},{incoming:0,outgoing:1},{incoming:1,outgoing:0}];
    const items=view==='ports'?[{direction:'to',transport:'tcp',port:443,peers:1,records:2,scan:{reported:'open',timing_note:'Verified TCP phase',sources:['/saved']}}]:
     view==='groups'?allPeers?[
      {category:'outside',peers:4,incoming:5,outgoing:2,records:7},
      {category:'inside',peers:1,incoming:0,outgoing:1,records:1},
      {category:'unknown',peers:1,incoming:1,outgoing:0,records:1},
      {category:'same',peers:1,incoming:1,outgoing:0,records:1},
     ]:[{category,peers:1,incoming:2,outgoing:0,records:2}]:
     (allPeers?directions:[{incoming:2,outgoing:0}]).map(({incoming,outgoing},i)=>({
      peer:i?'198.51.100.'+(4+i):peer,incoming,outgoing,records:incoming+outgoing,
      import_id:'saved-1',receipt_id:'first-1',last_packet:run.completed_at}));
    const basis=url.searchParams.get('basis');
    for(const item of items){
      if(view==='groups'&&basis==='ownership')item.category=({inside:'internal',outside:'external'})[item.category]||item.category;
      if(item.peer)item.ownership={classification:'external',network:'198.51.100.0/24',basis:'reviewed'};
    }
    return route.fulfill({json:{scope:{scope_id:id,label:id},address,items,view,basis,
     ownership:{classification:'internal',network:'192.0.2.0/24',basis:'reviewed'},revision:'review',source_revision:'b'.repeat(64),
     configuration:view==='ports'?{matches:1,interfaces:[{configuration_filename:'partner.txt',interface_name:'LAN',address:'192.0.2.254',prefix_length:24,network:'192.0.2.0/24',source_line_number:7,run_id:'saved'}]}:{},
     window_count:2,pagination:{offset:0,total:items.length,limit:6,has_more:false}}});
   }
   if(!id)return route.fulfill({json:{scopes:['lab','other'].map(scope_id=>({scope_id,label:scope_id,active:true,windows:scope_id==='other'?1:2}))}});
   if(hold&&id==='lab')await pending;
   const rows=address?(id==='other'||address.startsWith('2001:')?[1]:[1,2]).map(index=>({...retained,import_id:'saved-'+index,scope_version:1,
    calculated_export_completeness:'partial',records:2,first_packet:run.created_at,last_packet:run.completed_at,
    first_receipt:'first-'+index,last_receipt:'last-'+index})):
    [id==='lab'?'192.0.2.10':'192.0.2.99','2001:db8:1234:5678:abcd:1234:5678:9abc'].map(address=>({
     address,observed_ports:[{port:443,transport:'tcp',records:2}],observed_port_count:1,windows:id==='other'||address.startsWith('2001:')?1:2,first_packet:run.created_at,last_packet:run.completed_at}));
   return route.fulfill({json:{scope:{scope_id:id,label:id},address,items:rows,revision:'b'.repeat(64),
    window_count:id==='other'?1:2,sensor_count:1,record_count:id==='other'?2:4,pagination:{offset:0,total:rows.length,has_more:false}}});
 }
 if(pages[path])return route.fulfill({contentType:path.endsWith('.js')?'application/javascript':'text/html',body:fs.readFileSync(root+pages[path])});
 if(path.startsWith('/api/evidence-retirements')&&route.request().method()==='POST'){
   retirementRequests.push([path,route.request().postDataJSON()]);
   return route.fulfill({json:{identity_count:1,impact:['Removed from review'],confirmation:'RETIRE '+stateId,review_token:'fixture'}});
 }
 if(path==='/api/evidence-library'&&url.searchParams.get('file_format')==='pcap'){
   const items=url.searchParams.get('kind')==='scan'&&!url.searchParams.get('q')?[{
     id:'scan:saved',kind:'scan',title:'Saved scan',formats:['xml','pcap'],
     download_url:'/api/scan-runs/saved/artifacts/xml',
     attachments:[{label:'Packet capture (PCAP)',url:'/api/scan-runs/saved/artifacts/pcap'}]
   }]:[];
   return route.fulfill({json:{total:items.length,items}});
 }
 if(path.startsWith('/api/device-analysis/'))analysisRequests.push(url.href);
 const report=reports.find(r=>path==='/api/reachability/exposure-reports/'+r.saved_network_id);
 if(report)return route.fulfill({json:reportFixture(report)});
 if(path==='/api/arkime/service-utilization'){
   utilizationRequests.push(url.searchParams.get('import_id'));
   await utilizationGate;
   const offset=Number(url.searchParams.get('offset'));
   assert.equal(url.searchParams.get('candidate_revision'),
     [2,3].includes(utilizationRequests.length)?'d'.repeat(64):null);
   const rows=Array.from({length:26},(_,i)=>({
     address:'192.0.2.10',port:1234+i,protocol:'tcp',label:'No traffic recorded in this selected source',
     traffic_status:'not_recorded',retained_session_rows:0,active_label:'Nmap reported open',
     role_review:i===0?{status:'review_port',roles:['DNS server','Training <archive>'],declared:[],typical:[]}:null
   })).slice(offset,offset+25);
   return route.fulfill({json:{...retained,import_id:url.searchParams.get('import_id'),rows,candidate_revision:'d'.repeat(64),
     pagination:{candidate_total:26,has_more:offset===0},checked_candidates:rows.length}});
 }
 const expression=url.searchParams.get('expression');
 const hosts=[host,{...host,host_key:'other',ip:'192.0.2.10'}].filter(h=>!url.searchParams.get('search')?.startsWith('=')||url.searchParams.get('search')==='='+h.ip);
 const focus=url.searchParams.get('passive_ip');
 if(focus&&['/api/hunting/passive-context','/api/arkime/traffic-analysis'].includes(path)){
  if(url.searchParams.get('passive_scope')!=='lab')return route.fulfill({status:422,json:{detail:'Scope mismatch'}});
  return route.fulfill({json:{...retained,import_id:url.searchParams.get('import_id'),passive_ip:focus,source_kind:'sessions_json',
   active_filters:[{field:'ip.dst',operator:'==',value:focus}],filter_expression:'ip.dst == '+focus,
   filtered_row_count:1,unfiltered_row_count:2,correlated_path_count:1,correlated_paths:[{
    source_ip:'198.51.100.4',destination_ip:focus,destination_port:443,transport:'tcp',first_packet:run.created_at,last_packet:run.completed_at,
    retained_session_rows:1,receipt_ordinals:[0],known_packet_total:2,known_byte_total:40
   }]}})
 }
 if(path==='/api/arkime/traffic-analysis'&&url.searchParams.get('import_id')==='c'.repeat(64))
   return route.fulfill({json:{...retained,import_id:'c'.repeat(64),source_kind:'summary_csv',analysis_mode:'reported_summary_groups',
     operator_sensor:'Other observation point',reported_groups:[],active_filters:[],unfiltered_row_count:0,filtered_row_count:0}});

 const data={
 '/api/network-map':{generated_at:run.created_at,summary:{devices:0,gateways:0,hosts:1,interfaces:0,relationships:0,subnets:0},edges:[],warnings:[],nodes:[
  {id:'subnet:lab:203.0.113.0/24',kind:'subnet',network:'203.0.113.0/24',label:'Branch LAN',scope_id:'lab',scope_label:'Lab',sources:[],host_count:0},
  {id:'subnet:other:203.0.113.0/24',kind:'subnet',network:'203.0.113.0/24',label:'Other LAN',scope_id:'other',scope_label:'Other',sources:[],host_count:0},
  {id:'ip:lab:192.0.2.10',kind:'host',label:'192.0.2.10',ip:'192.0.2.10',addresses:guide?['192.0.2.10','192.0.2.11']:['192.0.2.10'],scope_id:'lab',scope_label:'Lab',
   mission_partner_identified:true,mission_special_roles:['DNS server','Backup server'].map((role_label,index)=>({
    role_key:index?'backup_server':'dns_server',role_label,scope_id:'lab',scope_label:'Lab',address:guide&&index?'192.0.2.11':'192.0.2.10',declared_services:[index?'Backup':'DNS'],declared_ports:['53/tcp'],declared_port_names:{'53/tcp':'Transfer'},
    declared_by:'Training',declared_at:run.completed_at,source_url:'/settings/mission-environment#specialDeviceRolesPanel'
   })),services:[
    {address:'192.0.2.10',protocol:'tcp',port:53,service:'DNS',sources:['automated_nmap','nmap_import','automated_nmap','nmap_import','arkime','device_configuration'].map((kind,i)=>({kind,label:'Source '+i+' '+('x'.repeat(70)),url:'/record/'+i,timestamp:run.created_at}))},
    {address:'192.0.2.10',protocol:'udp',port:53,service:'DNS',sources:[{kind:'automated_nmap',label:'Single scan',url:'/udp'}]},
    {address:'192.0.2.10',protocol:'tcp',port:443,service:'HTTPS',sources:[]}
   ],sources:[],interfaces:[],routes:[],mac_observations:[],scan_observations:[]}]},
 '/api/auth/users':[], '/api/auth/audit':[],
 '/api/arkime/pull-profiles':{...pair,items:pair.items.map((row,i)=>({...row,enabled:i===0}))},
 '/api/arkime/pull-runs':{...pair,items:pair.items.map((row,i)=>({...row,state:i?'running':'failed'}))},'/api/arkime/imports':pair,'/api/arkime/summary-imports':pair,
 '/api/arkime/traffic-analysis':{...retained,import_id:url.searchParams.get('import_id'),source_kind:'sessions_json',unfiltered_row_count:8,filtered_row_count:2,
   active_filters:expression?[{field:'ip.src',operator:'==',value:'192.0.2.1'}]:[],filter_expression:expression||'',
   metric_definition:'Saved rows',top_source_addresses:[],top_destination_addresses:[],public_destination_addresses:[],
   destination_port_activity:[],transport_activity:[],application_activity:[],vlan_activity:[],correlated_paths:[]},
 '/api/reachability/exposure-reports':{reports},
 '/api/device-analysis/saved':{run_id:'saved',interfaces:[],device:{name:'Earlier example'}},
 '/api/device-analysis/recent':{run_id:'recent',interfaces:[],device:{name:'Later example'}},
 '/api/device-analysis/compare':{summary:{interfaces_added:1}},
 '/api/nmap-assignment-scopes':[{scope_id:'lab',label:'Lab'},{scope_id:'other',label:'Other'},{scope_id:'empty',label:'Empty'}],
 '/api/arkime/coverage-windows':{pagination:{total:1,offset:0,has_more:false},items:[{
   import_id:'a'.repeat(64),source_method:'api_pull',provenance_state:'exact_api_run',pull_state:'complete',
   dataset_identity:'saved',scope:{label:'Lab',version:1},operator_sensor:'Observation point',
   query_start:run.created_at,query_end:run.completed_at,bounding_mode:'both',stream_basis:'Retained',
   connector_contract:'contract'.repeat(10),export_completeness:'complete',operator_export_assessment:'complete',
   capture_coverage:'unknown',returned_count:8,continuity:'not_comparable',gap_seconds:null,raw_url:'/saved'
 }]},
 '/api/evidence-library':{total:1,can_retire:true,items:[{kind:'device',source_family:'device_collection',encounter_id:stateId,retire_eligible:true,saved_at:'2026-01-01T18:30:45+00:00',id:'device:'+stateId,source_id:stateId,detail_url:'/api/device-configs/'+stateId,status:'Retained pfSense state file'}]},
 ['/api/device-configs/'+stateId]:{artifacts:[{name:'state.txt',url:'/api/device-configs/'+stateId+'/files/state.txt'}]},
 '/api/device-configs':[
 {...run,run_id:stateId,operation:'pfsense_state_upload',status:'retained',completed_at:'2026-01-01T02:00:00Z',device_address:'192.0.2.1'},
 {...run,run_id:'state-earliest',operation:'pfsense_state_upload',status:'retained',completed_at:'2025-12-01T02:00:00Z',device_address:'192.0.2.1'},
 {...run,run_id:'unverified',operation:'configuration_pull',summary_processing_state:'historical',completed_at:'2026-01-01T03:00:00Z',device_address:'192.0.2.1'},
 {...run,run_id:'waiting',summary_processing_state:'waiting',completed_at:'2026-01-01T03:00:00Z',device_address:'192.0.2.1'},
 {...run,operation:'manual_upload',status:'uploaded',summary_processing_state:'historical',device_address:'192.0.2.1'},
 {...run,run_id:'recent',operation:'configuration_pull',summary_verification_status:'verified',summary_processing_state:'completed',device_address:'192.0.2.1',completed_at:'2026-01-02T00:00:00Z'}],
 '/api/network-scopes':[{scope_id:'lab',label:'Lab',active:true},{scope_id:'other',label:'Other',active:true}],
 '/api/mission-environment':{can_edit:adminRoles,special_role_definitions:[
   {role_key:'web_application_server',label:'Web server',description:'Web services',typical_ports:['443/tcp']},
   {role_key:'other',label:'Other mission-specific role',description:'Custom function',typical_ports:[]}],scope_total:2,scopes:[{scope_id:'lab',scope_label:'Lab',blind_spots:[]},{scope_id:'other',scope_label:'Other',blind_spots:[]}],tools:[],
 special_device_roles:['DNS server','Backup server','Archive'].map((role_label,index)=>({
    scope_id:index===2?'other':'lab',scope_label:index===2?'Other':'Lab',address:'192.0.2.10',role_label,role_key:['dns_server','backup_server','other'][index],
    version:1,actor:'Training',recorded_at:run.completed_at,assessment:{status_label:'Not assessed',explanation:'Training'}
 })),
 special_role_catalog:[{scope_id:'lab',role_key:'web_application_server',label:'Web server',possible_match_count:1,possible_matches:[{
    address:'192.0.2.10',scope_id:'lab',scope_label:'Lab',status_label:'Some supporting evidence',
    supporting_sources:[{source_kind:'Nmap',service_name:'https',port_protocol:'443/tcp',product:'Example',source_url:'/saved'}]
 }]}],
 ownership_reviews:[...ownerReviews.values()],
 observed_networks:[{scope_id:'lab',scope_label:'Lab',network:'192.0.2.0/24',network_name:'Example',
   ownership:ownerReviews.get('lab')?.classification==='internal'?{...ownerReviews.get('lab'),basis:'reviewed'}:
    {classification:'likely_internal',network:'192.0.2.0/24',basis:'interface'}},{scope_id:'lab',scope_label:'Lab',network:'192.0.3.0/24',network_name:'LongName'.repeat(24),latest_device_at:run.completed_at}]},
 '/api/auth/me':{authentication_enabled:false},
 '/api/workspaces/shell-preferences':{server_persistence:true,preference:{snapshot:{guide_enabled:guide,appearance:{preset},guided_tutorials:{version:1,tracks:{mission_environment:{step_id:'scope-description',completed:false}}}}}},
 '/api/analysis/network/page':{hosts,host_count:hosts.length,nmap_host_count:hosts.length,source:{scope_summaries:[{display_name:'Example'}]},network_scopes:[{label:'Lab',scope_id:'lab'}],facets:{subnets:[{name:'192.0.2.0/24'}]},pagination:{total:hosts.length,limit:25,offset:0}},
 '/api/scan-comparisons/candidates':Number(url.searchParams.get('offset'))?{items:[{...candidate(5,'paged'),run_ids:['child','paged']}],pagination:{has_more:false}}:{pagination:{has_more:true,limit:25},items:[candidate(3,'latest'),candidate(2,'different','other'),candidate(1,'same'),candidate(4,'future'),{...candidate(5,'legacy'),network_scope:null}]},
 '/api/scan-runs/saved/analysis':{display_name:'Saved example',metadata:run,analysis:{hosts:[],host_count:0}},
 '/api/scan-runs-grouped':[],
 '/api/scan-history-groups':{groups:[{group_id:'a',name:'Example',label:'Example',cidr:'192.0.2.0/24',scan_count:1,latest_scan_at:run.completed_at,latest_scan_name:'Example'}]},
 '/api/scan-history-groups/a/runs':{runs:[run]},
 }[path]||{items:[],rows:[],groups:[],runs:[],scopes:[],pagination:{},assignments:[]};
 if(path==='/api/mission-environment'&&recordedRoles.length){
   data.special_device_roles.unshift(...recordedRoles.map(role=>role.custom_role==='Logistics'?{
     ...role,possible_matches:[{scope_id:'lab',scope_label:'Lab',address:'192.0.2.43',
       traffic_matches:['958/tcp (destination)'],status_label:'Some supporting evidence',
       explanation:'Arkime recorded traffic to 958/tcp.',supporting_sources:[{source_kind:'Arkime',source_url:'/saved'}]}]
   }:role));
   Object.assign(data.special_role_catalog[0],{possible_match_count:0,possible_matches:[]});
 }
 return route.fulfill({json:data});
});
const go=path=>page.goto('https://nct.invalid'+path);
const checkLayout=async id=>{
 const body=page.locator('#'+id);
 await body.locator(':scope > tr > td[data-label]').first().waitFor();
 const result=await body.evaluate(b=>{
   const wrap=b.closest('.table-wrap'),heads=Array.from(b.closest('table').tHead.rows[0].cells);
   const rows=Array.from(b.rows).filter(r=>r.cells.length>1);
   const stacked=getComputedStyle(rows[0]).display==='grid';
   return {width:wrap.clientWidth,content:wrap.scrollWidth,rows:rows.length,stacked,
    valid:rows.every(r=>Array.from(r.cells).every((c,i)=>c.dataset.label===heads[i].textContent&&c.clientWidth>=1&&
      c.scrollWidth<=c.clientWidth+1&&(stacked?getComputedStyle(c,'::before').content.includes(c.dataset.label):
      Math.abs(c.getBoundingClientRect().left-heads[i].getBoundingClientRect().left)<1)))};
 });
 console.log(id,result);
 assert.ok(result.valid&&result.rows===2&&result.content<=result.width+1,JSON.stringify(result));
};
const button=name=>page.getByRole('button',{name,exact:true});
try{
if(guide){
 pages['/help/how-nct-works']='help';
 if(width===1920){
   pages['/hostnames']='hostnames';
   await auditGuide(page,go,pages,root);
 }
 await go('/help/how-nct-works');
 if(width===1920){
   const auth='**/api/auth/me';
   for(const role of ['analyst','viewer','admin']){
     await page.route(auth,route=>route.fulfill({json:{authentication_enabled:true,analyst:{username:'role-check',role}}}));
     await go('/hunting');
     await page.waitForFunction(role=>document.querySelector('#nct-account-status')?.textContent.endsWith(' · '+role),role);
     const links=page.locator('a[href="/hunting/offline-references"]');
     if(role==='admin')assert.ok(await links.count()>=2);
     else{
       assert.equal(await links.count(),0);
       assert.match(await page.locator('main').textContent(),/Offline exploit references \(administrator only\)/i);
     }
     await page.unroute(auth);
   }
   await go('/help/how-nct-works');
 }
 const topics=page.locator('details.help-topic');
 assert.equal(await topics.count(),25);
 assert.equal(await page.locator('main > p.callout').count(),0);
 assert.equal(await page.locator('.help-topic[open]').count(),0);
 // A keyboard jump can scroll another topic beneath the stationary pointer.
 await page.evaluate(()=>{window.NCTGuide.setGuideEnabled(true);window.NCTGuide.setGuidePinned(false);});
 await page.locator('.quick-links a[href="#review"]').focus();
 await page.keyboard.press('Enter');
 const review=page.locator('#review > summary');
 await page.locator('#review[open] > summary:focus').waitFor();
 const guideTitle=()=>page.locator('#nct-guide-title').innerText();
 const focusedTitle=await guideTitle();
 const other=page.locator('#individual-access > summary');
 await other.scrollIntoViewIfNeeded();
 await other.dispatchEvent('pointerover',{pointerType:'mouse'});
 assert.equal(await guideTitle(),focusedTitle);
 await other.hover();
 assert.notEqual(await guideTitle(),focusedTitle);
 await other.focus();
 await review.focus();
 assert.equal(await guideTitle(),focusedTitle);
 await go('/help/how-nct-works');
 const first=page.locator('.quick-links a[href="#arkime-setup"]');
 await first.focus();await page.keyboard.press('Enter');
 await page.locator('#arkime-setup[open]').waitFor();
 await page.keyboard.press('Space');
 await page.locator('#arkime-setup:not([open])').waitFor();
 await first.click();await page.locator('#arkime-setup[open]').waitFor();
 await page.locator('a[href="#context"]').click();
 await page.locator('#context[open]').waitFor();
 await page.goBack();
 assert.equal(await page.evaluate(()=>location.hash),'#arkime-setup');
 await go('/help/how-nct-works#individual-access');
 await page.locator('#individual-access[open]').waitFor();
 assert.deepEqual(await page.evaluate(()=>Array.from(document.querySelectorAll('main a[href^="#"]')).filter(a=>!document.getElementById(a.hash.slice(1))).map(a=>a.hash)),[]);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
 for(const [path,id,title] of [['/network-map','openPresets','Map Presets'],['/settings/updates','openRecovery','Updates And Recovery'],['/hunting','protocol','Evidence Source'],['/reachability','protocol','Path Protocol'],['/device-config','username','SSH Username'],['/arkime','refreshPulls','Refresh Pull Status']]){
   await go(path);
   await page.waitForFunction(()=>window.NCTGuide);
   const text=await page.locator('#'+id).evaluate(c=>{
     c.dispatchEvent(new PointerEvent('pointerover',{bubbles:true}));
     const guide=()=>document.querySelector('#nct-guide-title').textContent;
     const pointer=guide();
     c.dispatchEvent(new FocusEvent('focusin',{bubbles:true}));
     return [pointer,guide()];
   });
   assert.deepEqual(text.map(s=>s.toLowerCase()),Array(2).fill(title.toLowerCase()));
 }
 await go('/network-map');
 await page.waitForFunction(()=>window.NCTGuide);
 const items=await page.evaluate(()=>{
   const box=document.createElement('div');box.className='interface-scope-review';
   const input=document.createElement('button');box.append(input);document.querySelector('main').append(box);
   input.dispatchEvent(new FocusEvent('focusin',{bubbles:true}));
   const result=Array.from(document.querySelectorAll('#nct-guide-steps li'),li=>li.textContent);
   box.remove();return result;
 });
 assert.equal(items.length,2);assert.ok(items.every(s=>s.length>10));
}
await go('/analysis?inventoryScope=lab&inventorySubnet=192.0.2.0%2F24#networkOverview');
await page.locator('.network-host-row').first().waitFor();
assert.equal(await page.locator('#networkScopeFilter').inputValue(),'lab');
assert.equal(await page.locator('#networkSubnet').inputValue(),'192.0.2.0/24');
await page.waitForFunction(()=>!document.documentElement.classList.contains('nct-shell-loading'));
assert.equal(await page.locator('#nct-guide-description').isVisible(),guide);
assert.equal(await page.locator('html').getAttribute('data-nct-theme'),preset);
await button('Account and settings').click();
await button('Guided Setup & Tutorials').click();
assert.equal(await page.locator('.nct-tutorial-center-card').evaluate(e=>e.scrollTop),0);
assert.equal(await page.evaluate(()=>document.activeElement.id),'nct-tutorial-center-title');
assert.equal(await page.locator('.nct-tutorial-track').first().getByText('Restart').count(),0);
const tracks=page.locator('#nct-tutorial-track-list');
await tracks.locator('summary').filter({hasText:'Mission setup and recovery'}).click();
const progress=await tracks.innerText();
assert.match(progress,/Administrator setup · Step 2 of/);
assert.doesNotMatch(progress,/Open Updates & Recovery/);
const activeId=()=>page.evaluate(()=>document.activeElement.id);
await page.keyboard.press('Escape');
assert.equal(await activeId(),'nct-account-toggle');
assert.equal(await button('Account and settings').getAttribute('aria-expanded'),'false');
await page.keyboard.press('Tab');
assert.ok(await page.evaluate(()=>document.activeElement!==document.body&&document.activeElement.offsetWidth>0));
assert.notEqual(await activeId(),'nct-account-toggle');
await button('Account and settings').click();
await button('Guided Setup & Tutorials').click();
assert.equal(await tracks.innerText(),progress);
await page.locator('#nct-tutorial-center-close').click();
assert.equal(await activeId(),'nct-account-toggle');
assert.equal(await page.locator('.network-host-row').count(),2);
await page.mouse.move(1,1);
await page.focus('#networkSearch');
if(guide)await page.locator('#nct-guide-description').filter({hasText:'=192.0.2.1'}).waitFor();
await page.locator('#networkSearch').fill('=192.0.2.1');
await page.waitForFunction(()=>document.querySelectorAll('.network-host-row').length===1);
await page.locator('.identity-evidence summary').first().click();
await page.getByText('Open source analysis',{exact:true}).first().click();
await page.locator('#analysisTitle').waitFor();
if(guide)await page.locator('#nct-guide-description').filter({hasText:/selected name|saved scan|retained result|source|saved result/i}).waitFor();
await page.waitForFunction(()=>document.querySelector('#analysisStatus')?.textContent.startsWith('Prepared saved analysis opened'));
assert.match(await page.innerText('#nct-page-context'),/Review a saved scan/);
assert.ok(await page.isHidden('#xmlForm'));
await page.goBack();
await page.locator('.network-host-row').first().waitFor();
assert.equal(await page.locator('#networkSearch').inputValue(),'=192.0.2.1');
assert.equal(await page.locator('.identity-evidence[open]').count(),1);
assert.equal(await page.locator('.network-host-row').count(),1);
assert.match(await page.innerText('.network-host-row'),/192\.0\.2\.1\b/);
await page.locator('[data-inventory-source]').first().click();
await page.locator('#backToInventory').click();
await page.locator('.network-host-row').first().waitFor();
assert.equal(await page.inputValue('#networkSearch'),'=192.0.2.1');
// A floating step badge used to cover the neighbouring refresh interval.
if(width===1024){
 const viewport=page.viewportSize();
 await page.setViewportSize({width:900,height:768});
 await button('Account and settings').click();
 await button('Guided Setup & Tutorials').click();
 const track=tracks.locator('[data-track="inventory_handoff"]');
 await tracks.locator('.nct-tutorial-topic').filter({has:page.locator('[data-track="inventory_handoff"]')}).locator('summary').click();
 await track.getByText('Start tutorial').click();
 await page.locator('#networkScopeFilter.nct-tutorial-target').waitFor();
 await page.click('#nct-tutorial-next');
 const refresh=page.locator('#inventoryReload.nct-tutorial-target');
 await refresh.waitFor();
 await page.waitForFunction(()=>{
   const main=document.querySelector('body>main').getBoundingClientRect();
   const panel=document.querySelector('#nct-tutorial-panel').getBoundingClientRect();
   const row=document.querySelector('.inventory-live').getBoundingClientRect();
   const progress=document.querySelector('#nct-tutorial-progress').getBoundingClientRect();
   const head=document.querySelector('.nct-tutorial-head').getBoundingClientRect();
   return main.bottom<=panel.top && row.top>=main.top && row.bottom<=main.bottom && progress.top>=head.bottom;
 });
 assert.match(await page.innerText('.inventory-live label'),/every 30 seconds/);
 assert.equal(await page.locator('.nct-tutorial-target-label').count(),0);
 assert.match(await page.innerText('#nct-tutorial-progress'),/Step 2 of 6/i);
 await refresh.click({trial:true});
 await page.click('#nct-tutorial-exit');
 await page.setViewportSize(viewport);
 console.log('Inventory interval and tutorial highlight passed at 900');
}
await go('/analysis#networkChangesPanel');
await page.waitForFunction(()=>document.querySelector('#comparisonBaseline')?.value==='same');
const checkPair=async()=>{
 const preview=await page.innerText('#comparisonPreview');
 assert.doesNotMatch(preview,/T01:00:00Z/);
 for(const id of ['comparisonBaseline','comparisonCurrent']){
  const selected=await page.innerText('#'+id+' option:checked');
  const time=selected.split(' — ').at(-1).replace(/ · Latest$/,'');
  assert.ok(time.includes('10:00')&&preview.includes(time),JSON.stringify({preview,selected}));
 }
 assert.match(await page.innerText('#comparisonStatus'),/selected a matching earlier baseline/);
};
await checkPair();
await page.selectOption('#comparisonBaseline','different');
assert.match(await page.innerText('#comparisonPreview'),/same Network Scope/);
assert.ok(await page.locator('#compareRuns').isDisabled());
assert.doesNotMatch(await page.innerText('#comparisonStatus'),/choose Compare scans/i);
await page.selectOption('#comparisonBaseline','legacy');
assert.ok(await page.locator('#compareRuns').isDisabled());
await page.selectOption('#comparisonBaseline','same');
assert.ok(await page.locator('#compareRuns').isEnabled());
await page.selectOption('#comparisonCurrent','future');
assert.equal(await page.inputValue('#comparisonBaseline'),'same');
await go('/analysis?compare=latest#networkChangesPanel');
await page.waitForFunction(()=>document.activeElement?.id==='specificComparison');
await checkPair();
await go('/analysis?compare=same#networkChangesPanel');
await page.waitForFunction(()=>document.activeElement?.id==='specificComparison');
assert.equal(await page.inputValue('#comparisonBaseline'),'');
assert.match(await page.innerText('#comparisonStatus'),/Choose an earlier baseline/);
await go('/analysis?compare=child#networkChangesPanel');
await page.locator('#loadMoreComparisonScans').waitFor();
assert.equal(await page.inputValue('#comparisonCurrent'),'');
assert.equal(await page.inputValue('#comparisonBaseline'),'');
await page.locator('#loadMoreComparisonScans').click();
await page.waitForFunction(()=>document.querySelector('#comparisonCurrent').value==='paged');
assert.equal(await page.inputValue('#comparisonBaseline'),'future');
await go('/arkime#arkimeTrafficAnalysis');
await page.locator('#trafficAnalysisStatus a').click();
await page.locator('#arkimeCoverageWindows').waitFor();
await page.locator('#coverageRows button').first().waitFor();
const windows=await page.locator('#coverageRows').evaluate(body=>{
 const wrap=body.closest('.table-wrap'),cells=Array.from(body.rows[0].cells);
 return {available:wrap.clientWidth,content:wrap.scrollWidth,labels:cells.filter(c=>getComputedStyle(c,'::before').content.includes(c.dataset.label)).length,
  clipped:cells.some(c=>c.scrollWidth>c.clientWidth+1),buttons:body.querySelectorAll('button').length};
});
console.log({width,guide,windows});
assert.ok(windows.content<=windows.available+1&&!windows.clipped);
assert.equal(windows.buttons,2);
if(windows.available<=1200)assert.equal(windows.labels,7);
const utilizationStarted=page.waitForRequest(r=>r.url().includes('/api/arkime/service-utilization?'));
await button('Analyze traffic').first().click();
await utilizationStarted;
await page.locator('#trafficContext').waitFor();
const selected=await page.innerText('#trafficContext');
assert.ok(selected.includes(retained.import_id)&&selected.includes('Observation point')&&selected.includes('Lab')&&
  selected.includes('2026-01-01 00:00:00 UTC through 2026-01-01 01:00:00 UTC'),selected);
assert.ok((await page.locator('#trafficContext').boundingBox()).y<(await page.locator('#trafficExpressionInput').boundingBox()).y);
const pendingUtilization=await page.locator('#serviceComparisonResult').elementHandle();
assert.deepEqual(utilizationRequests,[retained.import_id]);
const combined=page.getByText('Passive Inventory · all windows in this scope',{exact:true});
assert.equal(await combined.getAttribute('href'),'/analysis?passiveScope=lab#passiveInventory');
await page.fill('#trafficExpressionInput','ip.src == 192.0.2.1');
await page.click('#trafficApplyExpression');
await page.locator('#trafficAnalysisResult').filter({hasText:'Filtered 2 of 8'}).waitFor();
assert.equal(await page.innerText('#trafficContext'),selected);
assert.ok(await pendingUtilization.evaluate(node=>node===document.querySelector('#serviceComparisonResult')));
releaseUtilization();
const utilization=page.locator('#serviceComparisonResult').filter({hasText:'Exact Arkime source and receipts'});
await utilization.waitFor();
await utilization.getByText('Review port · 2 saved roles',{exact:true}).click();
assert.match(await utilization.innerText(),/DNS server, Training <archive>/);
assert.match(await utilization.innerText(),/Check any other functions with the service owner/);
await page.click('#trafficClearFilters');
await page.locator('#trafficAnalysisResult').filter({hasNotText:'Filtered 2 of 8'}).waitFor();
await utilization.waitFor();
assert.deepEqual(utilizationRequests,[retained.import_id]);
assert.match(await utilization.innerText(),/Destination services 1–25 of 26/);
await button('Next services').click();
await utilization.filter({hasText:'Destination services 26–26 of 26'}).waitFor();
assert.equal(await utilization.locator('tbody tr').count(),1);
assert.match(await utilization.innerText(),/1259 \/ tcp/);
assert.equal(await button('Next services').count(),0);
await button('Previous services').click();
await utilization.filter({hasText:'Destination services 1–25 of 26'}).waitFor();
assert.equal(await utilization.locator('tbody tr').count(),25);
assert.equal(await button('Previous services').count(),0);
assert.deepEqual(utilizationRequests,Array(3).fill(retained.import_id));
await button('Refresh port utilization').click();
await utilization.filter({hasText:'Destination services 1–25 of 26'}).waitFor();
assert.equal(utilizationRequests.length,4);
await go('/arkime?analyze='+'c'.repeat(64)+'#arkimeTrafficAnalysis');
await page.locator('#trafficContext').filter({hasText:'Other observation point'}).waitFor();
assert.match(await page.innerText('#trafficContext'),/Saved communication summary.*Start with the reported groups/s);
await go('/arkime#arkimeConnector');
for(const id of ['pullRows','pullRunRows','rows'])await checkLayout(id);
if(guide){
 for(const [label,expected] of [['Pull now',/new window from Arkime/],['Retry same window',/contacts Arkime again/],['Enable',/schedule contact Arkime/],['Pause',/future scheduled requests/],['Cancel',/stop this attempt/]]){
   const trigger=page.locator('#pullRows,#pullRunRows').getByRole('button',{name:label,exact:true}).first();
   await trigger.hover();
   assert.match(await page.innerText('#nct-guide-description'),expected);
 }
}
await go('/arkime#arkimeSummaryHistory');
await checkLayout('summaryRows');
await go('/reachability#exposureReportPanel');
const row=id=>page.locator('.exposure-network[data-network-id="'+id+'"] > summary');
const waitText=async(selector,text)=>page.locator(selector).filter({hasText:text}).first().waitFor();
await row('empty').waitFor();
assert.match(await row('empty').innerText(),/No paths evaluated/);
assert.match(await row('empty').innerText(),/Ports unchanged/);
assert.match(await row('stale').innerText(),/Out of date/);
assert.doesNotMatch(await row('missing').innerText(),/No paths evaluated/);
assert.doesNotMatch(await row('ordinary').innerText(),/No paths evaluated/);
await row('empty').click();
if(guide)await page.locator('#nct-guide-title').filter({hasText:/review one exposure report/i}).waitFor();
await waitText('#reportStatus','Exposure is unknown');
assert.match(await page.innerText('#reportStatus'),/no observed services.*Saved evidence only.*wider inventory.*25-candidate limit/);
assert.ok(await page.locator('#reportFilters').isHidden());
assert.ok(await page.locator('#exportReport').isEnabled());
await row('ordinary').click();
await waitText('#reportFilterCount','1 of 1 evaluated paths shown.');
assert.doesNotMatch(await page.innerText('#reportStatus'),/wider inventory|Exposure is unknown/);
await page.check('#reportCandidates');
await waitText('#reportFilterCount','No paths match these filters');
assert.match(await page.innerText('#reportFilterCount'),/0 of 1.*uncheck/);
const cancelReport=page.waitForEvent('dialog').then(async d=>{assert.match(d.message(),/all services/);await d.dismiss()});
await page.click('#exportReport');await cancelReport;
await page.uncheck('#reportCandidates');
await waitText('#reportFilterCount','1 of 1');
await row('stale').click();
await waitText('#reportFreshness','out of date');
await waitText('#reportStatus','Exposure is unknown');
assert.match(await row('stale').innerText(),/No paths evaluated/);
for(const [scope,protocol,port,found] of [['lab','tcp',443,true],['other','tcp',443,false],['lab','udp',443,false],['lab','tcp',444,false]]){
 await go('/reachability?huntScope='+scope+'&huntIP=192.0.2.5&huntPort='+port+'&huntProtocol='+protocol+'#exposureReportPanel');
 await row('ordinary').click();
 await waitText('#reportFilterCount',found?'1 of 1':'no matching service');
 assert.equal(await page.locator('.report-result:not(.hidden)').count(),found?1:0);
 await page.click('#clearHuntReportFocus');
 await waitText('#reportFilterCount','1 of 1');
 assert.ok(!new URL(page.url()).searchParams.has('huntScope'));
}
await go('/device-analysis?run='+stateId+'#deviceEvidencePicker');
await waitText('#eligibilityHint','pfSense state file');
assert.ok(await page.isDisabled('#analyze')&&await page.isDisabled('#compare'));
assert.equal(await page.locator('#baselineRun option').count(),1);
await page.click('#originalRecord');
assert.equal(await page.locator('[data-retire-record]').count(),0);
await page.locator('[data-library-record]').first().click();
const times=page.locator('.library-detail time');
assert.equal(await times.first().innerText(),'2026-01-01T18:30:45.000Z');
assert.equal(await times.last().innerText(),await page.evaluate(()=>new Date('2026-01-02T03:30:45+09:00').toLocaleString(undefined,{dateStyle:'medium',timeStyle:'long'})));
const manage=page.locator('.library-management');
const retire=manage.locator('[data-retire-record]');
assert.equal(await retire.isVisible(),false);
await manage.locator('summary').press('Enter');
assert.match(await manage.innerText(),/original files and audit history remain/);
assert.equal(await retire.isVisible(),true);
await retire.click();
await waitText('#nctRetirementSource',stateId);
assert.equal(await page.innerText('#nctRetirementChallenge'),'RETIRE '+stateId);
await page.click('#nctRetirementCancel');
assert.equal(await page.locator('#nctRetirementDialog').isVisible(),false);
assert.deepEqual(retirementRequests,[['/api/evidence-retirements/preview',{source_family:'device_collection',encounter_id:stateId}]]);
await manage.locator('summary').press('Enter');
assert.equal(await retire.isVisible(),false);
assert.equal(await page.inputValue('#librarySearch'),stateId);
assert.equal(await page.locator('.library-files a').first().getAttribute('href'),'/api/device-configs/'+stateId+'/files/state.txt');
await page.click('#libraryReset');
await page.selectOption('#libraryType','scan');
await page.fill('#librarySearch','.pcap');
await page.selectOption('#libraryFormat','pcap');
await page.click('#libraryFilters button[type=submit]');
await waitText('#libraryRows','clear the search text');
assert.equal(await page.inputValue('#librarySearch'),'.pcap');
await page.fill('#librarySearch','');
await page.click('#libraryFilters button[type=submit]');
await waitText('#libraryRows','Files · PCAP · Nmap XML');
const overflow=await page.locator('#libraryRows').evaluate(el=>{
 const area=el.closest('.table-wrap');
 return area.scrollWidth>area.clientWidth;
});
assert.equal(await page.locator('.library-scroll-hint').isVisible(),overflow);
await page.click('[data-library-record]');
assert.equal(await page.locator('.library-management').count(),0);
await waitText('.library-detail','Save time unavailable');
assert.deepEqual(await page.locator('.library-files a').evaluateAll(links=>links.map(a=>a.getAttribute('href'))),
 ['/api/scan-runs/saved/artifacts/xml','/api/scan-runs/saved/artifacts/pcap']);
const filterBounds=await page.locator('#libraryFilters').evaluate(form=>{
 const r=form.getBoundingClientRect();
 return [...form.querySelectorAll('input,select,.library-actions button')].every(el=>{
  const box=el.getBoundingClientRect();
  return box.width>0&&box.left>=r.left-1&&box.right<=r.right+1;
 });
});
assert.ok(filterBounds,'File format and adjacent controls must fit the form');
await page.selectOption('#libraryType','arkime_sessions');
await page.click('#libraryFilters button[type=submit]');
await waitText('#libraryRows','No records match');
await page.click('#libraryReset');
await waitText('#libraryRows','Retained pfSense state file');
assert.equal(await page.inputValue('#libraryFormat'),'');
console.log('File format filter, capture link and reset passed',width,guide);
assert.deepEqual(analysisRequests,[]);
await go('/device-analysis#deviceEvidencePicker');
await page.selectOption('#currentRun','unverified');
await waitText('#eligibilityHint','no verified configuration');
assert.ok(await page.isDisabled('#analyze')&&await page.isDisabled('#compare'));
await page.selectOption('#currentRun','waiting');
assert.ok(await page.isDisabled('#analyze')&&await page.isDisabled('#compare'));
await page.selectOption('#currentRun','saved');
assert.equal(await page.locator('#baselineRun option').count(),1);
await page.click('#analyze');
await waitText('#status','One collection open. No comparison has run.');
for(const task of ['routingEvidenceSection','policyEvidenceSection','comparisonPanel']){
 await go('/device-analysis#'+task);
 await page.locator('body[data-nct-task="'+task+'"]').waitFor();
 assert.equal(await page.inputValue('#currentRun'),'saved');
 await waitText('#status','One collection open. No comparison has run.');
}
assert.match(await page.innerText('#baselineHint'),/pfSense state files only/);
assert.ok(await page.locator('#compare').isDisabled());
await page.selectOption('#currentRun','recent');
assert.equal(await page.locator('#baselineRun option').count(),2);
await page.selectOption('#baselineRun','saved');
assert.ok(await page.locator('#compare').isEnabled());
await waitText('#status','Two collections selected');
await page.click('#compare');
await waitText('#status','Collection comparison complete.');
await waitText('#comparison','interfaces added');
await go('/device-analysis#deviceEvidencePicker');
await page.click('#analyze');
await waitText('#status','One collection open. No comparison has run. Choose Compare collections');
assert.ok(await page.locator('#comparisonPanel').isHidden());
assert.equal(await page.textContent('#comparison'),'');
await page.click('#compare');
await waitText('#comparison','interfaces added');
assert.equal(new URL(page.url()).hash,'#comparisonPanel');
const count=analysisRequests.length;
await page.selectOption('#currentRun',stateId);
assert.ok(await page.isDisabled('#analyze')&&await page.isDisabled('#compare'));
assert.equal(await page.inputValue('#baselineRun'),'');
assert.equal(await page.textContent('#comparison'),'');
assert.equal(analysisRequests.length,count);
await go('/settings/mission-environment#missionScopePanel');
const missionUrl=page.url();
const nmapGroup=page.locator('[data-path-group="Nmap scans"]');
if(!await nmapGroup.evaluate(e=>e.open))await nmapGroup.locator(':scope > summary').click();
const scanMenu=page.locator('[data-path-group="Scan Details"] > summary');
const description=page.locator('#nct-guide-description');
await scanMenu.hover();
if(guide){
 assert.match(await description.innerText(),/Saved Networks.*Network Scope.*Scan Profiles/);
 assert.match(await page.innerText('#nct-guide-data-use'),/selected network and profile version/);
 await page.locator('#nct-guide-pin').click();
 await nmapGroup.locator(':scope > summary').focus();
 assert.match(await description.innerText(),/Saved Networks.*Scan Profiles/);
 await page.locator('#nct-guide-pin').click();
 await nmapGroup.locator(':scope > summary').focus();
 await page.keyboard.press('Tab');
 assert.ok(await scanMenu.evaluate(e=>e===document.activeElement));
 assert.match(await page.innerText('#nct-guide-data-use'),/selected network and profile version/);
 assert.match(await description.innerText(),/Saved Networks.*Scan Profiles/);
}else assert.equal(await description.isVisible(),false);
await scanMenu.press('Enter');
assert.equal(page.url(),missionUrl);
console.log('Tutorial focus, source details, Management and Scan Details passed',width,guide);
await page.getByText('See coverage gaps',{exact:true}).click();
await checkLayout('observedRows');
assert.ok(await page.isHidden('#addOwner'));
assert.equal(await page.locator('#observedRows button.owner-edit').first().innerText(),'Details');
const review=page.locator('#observedRows a').first();
// Reproduce the narrower network-name column seen with the Guide docked.
if(guide)await review.evaluate(a=>a.parentElement.style.width='125px');
await review.scrollIntoViewIfNeeded();
const point=await review.evaluate(a=>{
 const box=a.getBoundingClientRect(),text=document.createRange();
 text.selectNodeContents(a);
 const lines=text.getClientRects();
 const x=box.x+box.width/2,y=lines.length>1?(lines[0].bottom+lines[1].top)/2:box.y+box.height/2;
 return {x,y,lines:lines.length,hit:document.elementFromPoint(x,y)?.closest('a')===a};
});
console.log({width,guide,coverageLink:point});
assert.ok(point.hit,JSON.stringify(point));
if(guide)assert.ok(point.lines>1,'exercise a real multiline link');
await page.mouse.click(point.x,point.y);
await page.locator('.network-host-row').first().waitFor();
assert.equal(await page.inputValue('#networkScopeFilter'),'lab');
await go('/settings/mission-environment#specialDeviceRolesPanel');
const roleReview=page.locator('#roleReview');
await roleReview.getByText('192.0.2.10 · Lab · 2 saved roles',{exact:true}).waitFor();
assert.equal(await roleReview.locator('article').count(),2);
const reviewMatch=roleReview.getByRole('button',{name:'Review & confirm'});
assert.equal(await reviewMatch.count(),0);
const useRole=page.locator('#roleCatalogGrid article').filter({hasText:'Web server'}).getByRole('button',{name:'Use this role'});
assert.ok(await useRole.isDisabled());
assert.match(await roleReview.innerText(),/Possible match.*Web server.*443\/tcp · https · Example/s);
await page.selectOption('#roleScope',{label:'Other'});
assert.match(await roleReview.innerText(),/Archive/);
assert.doesNotMatch(await roleReview.innerText(),/DNS server|Possible match/);
assert.equal(await page.locator('#saveRole').isDisabled(),true);
adminRoles=true;
await page.reload();
await reviewMatch.waitFor();
assert.equal(await page.inputValue('#roleScope'),'');
await useRole.click();
await page.click('#cancelDraftScope');
assert.equal(await page.inputValue('#roleKey'),'');
await useRole.click();
await page.selectOption('#draftScope','lab');
await page.click('#draftScopeForm button[type=submit]');
assert.equal(await page.inputValue('#roleScope'),'lab');
assert.equal(await page.inputValue('#roleKey'),'web_application_server');
await page.fill('#roleAddresses','192.0.2.80');
await page.fill('#roleReason','Unfinished draft');
const portRows=page.locator('#rolePortRows tr');
await page.fill('#roleDeviceLabel','Lab portal');
assert.ok(await page.locator('#roleDeviceLabel').evaluate(input=>
 input.getBoundingClientRect().bottom<=document.querySelector('#rolePortTable thead').getBoundingClientRect().top));
const pastePorts=async text=>portRows.first().getByLabel('Port',{exact:true}).evaluate((input,text)=>{
 const clipboardData=new DataTransfer();clipboardData.setData('text/plain',text);
 input.dispatchEvent(new ClipboardEvent('paste',{clipboardData,bubbles:true,cancelable:true}));
},text);
await pastePorts('53\ttcp\tTransfer\n70000\tudp\tInvalid');
assert.match(await page.innerText('#rolePortMessage'),/65535/);
assert.equal(await portRows.count(),1);
await pastePorts('53\tTCP\tTransfer\r\n53\tudp\tResolver\r\n8443\ttcp\t\r\n');
assert.equal(await portRows.count(),3);
assert.equal(await portRows.last().getByLabel('Service name').inputValue(),'');
await portRows.last().getByLabel('Service name').press('Enter');
assert.equal(await portRows.count(),4);
assert.ok(await portRows.last().getByLabel('Service name').evaluate(e=>e===document.activeElement));
await portRows.last().getByRole('button',{name:'Remove'}).click();
await page.click('#addRolePort');
await portRows.last().getByLabel('Port',{exact:true}).fill('53');
await portRows.last().getByLabel('Protocol').selectOption('tcp');
await page.click('#saveRole');
assert.match(await page.innerText('#rolePortMessage'),/duplicate/);
assert.equal(rolePosts.length,0);
await portRows.last().getByRole('button',{name:'Remove'}).click();
assert.ok(await page.locator('#rolePortTable').evaluate(table=>{
 const cells=Array.from(table.rows[1].cells);
 return table.parentElement.scrollWidth<=table.parentElement.clientWidth+1&&cells.every((cell,i)=>
   Math.abs(cell.getBoundingClientRect().left-table.rows[0].cells[i].getBoundingClientRect().left)<1);
}));
await page.click('#roleCatalogGrid details summary');
await page.locator('#roleCatalogGrid').getByRole('button',{name:'Review & confirm'}).click();
await page.keyboard.press('Escape');
await reviewMatch.click();
const confirmDialog=page.locator('#confirmRoleDialog');
assert.match(await confirmDialog.innerText(),/Web server · 192.0.2.10 · Lab.*443\/tcp · https · Example/s);
await page.click('#confirmRoleSave');
assert.ok(await confirmDialog.isVisible());
await page.fill('#confirmRoleReason','   ');
await page.click('#confirmRoleSave');
assert.equal(rolePosts.length,0);
await page.click('#cancelConfirmRole');
await reviewMatch.click();
await page.fill('#confirmRoleReason','Partner inventory');
await page.click('#confirmRoleSave');
await page.locator('#roleConfirmation').waitFor();
assert.deepEqual(rolePosts,[{scope_id:'lab',addresses:['192.0.2.10'],role_key:'web_application_server',
 custom_role:'',device_label:'',reason:'Partner inventory'}]);
assert.doesNotMatch(await page.innerText('#roleConfirmation'),/Refresh failed/);
assert.match(await roleReview.textContent(),/Lab · 3 saved roles/);
assert.doesNotMatch(await roleReview.innerText(),/Possible match|Archive/);
assert.equal(await page.inputValue('#roleAddresses'),'192.0.2.80');
assert.equal(await page.inputValue('#roleReason'),'Unfinished draft');
assert.equal(await portRows.nth(1).getByLabel('Service name').inputValue(),'Resolver');
await page.click('#saveRole');
await roleReview.getByText('192.0.2.80 · Lab',{exact:true}).waitFor();
assert.equal(rolePosts[1].device_label,'Lab portal');
assert.deepEqual(rolePosts[1].declared_ports,['53/tcp','53/udp','8443/tcp']);
assert.deepEqual(rolePosts[1].declared_port_names,{'53/tcp':'Transfer','53/udp':'Resolver'});
assert.deepEqual(rolePosts[1].declared_services,[]);
assert.match(await roleReview.innerText(),/53\/tcp · Transfer, 53\/udp · Resolver, 8443\/tcp/);
await page.click('#roleComparison summary');
await page.locator('#roleRows tr').filter({hasText:'Web server'}).getByRole('button',{name:'Review or edit'}).first().click();
assert.equal(await portRows.count(),3);
assert.equal(await page.inputValue('#roleDeviceLabel'),'Lab portal');
assert.equal(await portRows.first().getByLabel('Service name').inputValue(),'Transfer');
assert.equal(await portRows.nth(1).getByLabel('Protocol').inputValue(),'udp');
assert.equal(await portRows.nth(1).getByLabel('Service name').inputValue(),'Resolver');
assert.ok(await useRole.isDisabled());
await page.click('#cancelRole');
assert.equal(await portRows.count(),1);
await page.click('#newPartnerServer');
await page.fill('#customRole','Unfinished function');
await page.fill('#roleDeviceLabel','Unfinished server');
await page.fill('#roleAddresses','192.0.2.40');
await page.fill('#roleReason','Draft reason');
await pastePorts('958\ttcp\tDraft');
page.once('dialog',dialog=>dialog.dismiss());
await page.click('#newPartnerServer');
assert.equal(await page.inputValue('#customRole'),'Unfinished function');
assert.equal(await portRows.first().getByLabel('Port',{exact:true}).inputValue(),'958');
page.once('dialog',dialog=>dialog.accept());
await page.click('#newPartnerServer');
for(const id of ['customRole','roleDeviceLabel','roleAddresses','roleReason'])assert.equal(await page.inputValue('#'+id),'');
assert.equal(await portRows.first().getByLabel('Port',{exact:true}).inputValue(),'');
for(const [fn,label,address,port] of [['Logistics','Stock A','192.0.2.41','958'],['Scheduling','Calendar B','192.0.2.42','9443']]){
 await page.click('#newPartnerServer');
 assert.equal(await page.inputValue('#customRole'),'');
 await page.fill('#customRole',fn);
 await page.fill('#roleDeviceLabel',label);
 await page.fill('#roleAddresses',address);
 await pastePorts(port+'\ttcp\t'+fn+' portal');
 await page.fill('#roleReason','Partner list');
 await page.click('#saveRole');
 await roleReview.getByText(fn,{exact:true}).first().waitFor();
}
await page.locator('#roleRows tr').filter({hasText:'Logistics'}).getByRole('button',{name:'Review or edit'}).click();
assert.equal(await page.inputValue('#roleAddresses'),'192.0.2.41');
assert.equal(await page.inputValue('#roleDeviceLabel'),'Stock A');
await page.fill('#roleDeviceLabel','Inventory A');
await page.fill('#roleReason','Updated partner list');
await page.click('#saveRole');
await roleReview.getByText('Inventory A').waitFor();
const customLead=roleReview.locator('article').filter({hasText:'192.0.2.43'});
assert.ok((await customLead.innerText()).includes('958/tcp (destination)'));
await customLead.getByRole('button',{name:'Review & confirm'}).click();
assert.equal(await page.innerText('#confirmRoleIdentity'),'Logistics · 192.0.2.43 · Lab');
await page.click('#cancelConfirmRole');
assert.equal(rolePosts.length,4);
assert.match(await roleReview.innerText(),/Scheduling.*Calendar B.*9443\/tcp · Scheduling portal/s);
assert.match(await roleReview.innerText(),/Logistics.*Inventory A.*958\/tcp · Logistics portal/s);
await page.selectOption('#roleScope','other');
assert.match(await roleReview.innerText(),/Archive/);
assert.doesNotMatch(await roleReview.innerText(),/Web server/);
adminRoles=false;
console.log('Scoped server roles, manual draft, match confirmation and destination-port review passed',width,guide);
assert.equal(passiveRequests.length,0);
await go('/analysis?passiveScope=lab#passiveInventory');
await page.locator('#passiveRows').getByText('192.0.2.10').waitFor();
assert.equal(await page.locator('#networkOverview').isVisible(),false);
await checkLayout('passiveRows');
assert.match(await page.innerText('#passiveRows'),/443\/tcp/);
const scanOnly=page.locator('#passiveScanOnly');
assert.equal(await scanOnly.isChecked(),false);
await scanOnly.check();
await page.locator('#passiveStatus').filter({hasText:'52 open ports across 2 IPs'}).waitFor();
assert.equal(await page.locator('#passiveRows tr').count(),25);
await page.click('#passiveNext');
await page.locator('#passivePage').filter({hasText:'26–50 of 52 ports'}).waitFor();
await page.click('#passiveNext');
await page.locator('#passivePage').filter({hasText:'51–52 of 52 ports'}).waitFor();
await checkLayout('passiveRows');
assert.match(await page.innerText('#passiveRows'),/53\/udp/);
assert.match(await page.innerText('#passiveRows'),/Verified UDP phase/);
assert.equal(await page.locator('#passiveRows a').first().getAttribute('href'),'/udp-source');
await page.locator('#passiveRows [data-compare]').first().click();
await page.locator('#passiveRows').getByText('Review difference').waitFor();
await page.getByRole('button',{name:'Back to scan-only ports'}).click();
await page.locator('#passivePage').filter({hasText:'51–52 of 52 ports'}).waitFor();
assert.ok(await scanOnly.isChecked());
await page.selectOption('#passiveSize','100');
await page.locator('#passivePage').filter({hasText:'1–52 of 52 ports'}).waitFor();
assert.equal(await page.locator('#passiveRows tr').count(),52);
assert.ok(await page.isDisabled('#passiveNext'));
await page.selectOption('#passiveSize','25');
await page.locator('#passivePage').filter({hasText:'1–25 of 52 ports'}).waitFor();
await page.fill('#passiveSearch','=192.0.2.99');
await page.locator('#passiveStatus').filter({hasText:'No scan-only open ports'}).waitFor();
await page.fill('#passiveSearch','');
await scanOnly.uncheck();
await page.locator('#passiveRows').getByText('192.0.2.10').waitFor();
console.log('Scope-wide scan-only filter, source links, paging and Back passed',width,guide);
await page.locator('#passiveRows [data-compare]').first().click();
await page.locator('#passiveRows').getByText('Review difference').waitFor();
assert.match(await page.innerText('#passiveRows'),/closed/);
assert.match(await page.innerText('#passiveRows'),/Verified TCP phase/);
assert.match(await page.innerText('#passiveRows'),/Open in scan only/);
assert.equal(await page.locator('#passiveRows a').first().getAttribute('href'),'/arkime?sessions=saved-1&receipt=latest#arkimeConnector');
assert.equal(await page.locator('#passiveRows a').last().getAttribute('href'),'/saved');
await checkLayout('passiveRows');
await page.click('#passiveBack');
await page.locator('#passiveRows [data-compare]').first().waitFor();
assert.ok(!await page.locator('#passiveCounting').evaluate(e=>e.open));
await page.locator('#passiveRows [data-communications]').first().click();
await page.locator('#cmBody').getByText('Nmap reported open').waitFor();
assert.match(await page.innerText('#cmBody'),/Verified TCP phase/);
await page.locator('#cmBody').getByText('1 configuration match').click();
assert.match(await page.innerText('#cmBody'),/192\.0\.2\.0\/24/);
await checkCommunicationLinks(page,['in']);
await page.locator('#cmBody').getByText('Group peers').click();
await page.locator('#cmBody').getByText('External',{exact:true}).waitFor();
await page.locator('#cmBody').getByText('Show addresses').click();
await page.locator('#cmBody').getByText('198.51.100.4').waitFor();
await page.locator('#cmBody').getByText('Explore peer').click();
await page.locator('#cmBody').getByText('Internal',{exact:true}).waitFor();
await page.locator('#cmBody').getByText('Show addresses').click();
await page.locator('#cmBody').getByText('192.0.2.12').waitFor();
assert.ok(await page.locator('#communicationMap').evaluate(e=>e.scrollWidth<=e.clientWidth+1));
await page.click('#cmBack');await page.click('#cmBack');
await page.locator('#cmBody').getByText('198.51.100.4').waitFor();
assert.match(await page.innerText('#cmTitle'),/192\.0\.2\.10/);
await page.click('#cmClose');
await page.locator('#passiveRows [data-passive-address]').first().click();
await page.locator('#passiveRows').getByText('Open in Hunt').first().waitFor();
await checkLayout('passiveRows');
assert.equal(await page.locator('#passiveRows a').first().getAttribute('href'),'/arkime?sessions=saved-1&receipt=first-1#arkimeConnector');
const huntAddress='/hunting?arkime=saved-1&passiveScope=lab&passiveIP=192.0.2.10#huntOverview';
assert.equal(await page.locator('#passiveRows').getByText('Open in Hunt').first().getAttribute('href'),huntAddress);
assert.ok(!await page.locator('#passiveRows a').first().isVisible());
await page.locator('#passiveRows summary').first().click();
await page.locator('#passiveRows a').first().waitFor();
const checkHost=await page.getAttribute('#passiveCheckHost','href');
const checkTraffic=await page.locator('#passiveRows').getByText('Traffic Patterns').first().getAttribute('href');
await page.click('#passiveBack');
await page.locator('#passiveRows').getByText('192.0.2.10').waitFor();
await page.locator('#passiveRows button').last().click();
await page.locator('#passiveRows').getByText('Open in Hunt').waitFor();
assert.match(await page.innerText('#passiveTotalLabel'),/Entire scope · lab/);
assert.equal(await page.innerText('#passivePage'),'1–1 of 1 window');
assert.deepEqual(await page.locator('#passiveScope option[value]:not([value=""])').allTextContents(),['lab · 2 windows','other · 1 window']);
await page.click('#passiveBack');
await page.locator('#passiveRows').getByText('192.0.2.10').waitFor();
hold=true;
const waiting=page.waitForRequest(req=>req.url().includes('passive-inventory?scope_id=lab'));
await page.selectOption('#passiveSize','50');await waiting;
await page.selectOption('#passiveScope','other');release();
await page.locator('#passiveRows').getByText('192.0.2.99').waitFor();
assert.doesNotMatch(await page.innerText('#passiveRows'),/192\.0\.2\.10/);
assert.equal(new URL(page.url()).searchParams.get('passiveScope'),'other');
await page.reload();
await page.locator('#passiveRows').getByText('192.0.2.99').waitFor();
assert.equal(await page.inputValue('#passiveScope'),'other');
assert.equal(await page.locator('#passiveCounts .card').filter({hasText:'Saved window'}).textContent(),'1Saved window');
await page.locator('#passiveInventory').getByText('Host Inventory',{exact:true}).click();
await page.locator('.network-host-row').first().waitFor();
assert.equal(await page.locator('#passiveInventory').isVisible(),false);
await page.click('#openPassiveInventory');
await page.locator('#passiveRows').getByText('192.0.2.99').waitFor();
console.log('Passive scope, layout, evidence links and stale response passed',width,guide);
await go(checkHost);
await page.locator('.network-host-row').first().waitFor();
assert.equal(await page.inputValue('#networkSearch'),'=192.0.2.10');
assert.equal(await page.inputValue('#networkScopeFilter'),'lab');
await page.locator('.identity-evidence summary').first().click();
await page.getByText('Check passive records for this IP in the same scope').click();
await page.locator('#passiveRows button').first().waitFor();
assert.equal(await page.inputValue('#passiveSearch'),'=192.0.2.10');
// Open from a host and click Clear once as soon as it becomes available.
const trafficReads=[];
const watchTraffic=req=>{const u=new URL(req.url());if(u.pathname==='/api/arkime/traffic-analysis')trafficReads.push(u.searchParams)};
page.on('request',watchTraffic);
await go(checkTraffic);
await page.click('#trafficClearFilters');
await utilization.waitFor();
page.off('request',watchTraffic);
assert.equal(trafficReads.length,2);
assert.equal(trafficReads[0].get('passive_ip'),'192.0.2.10');
assert.equal(trafficReads[1].get('import_id'),'saved-1');
assert.equal(trafficReads[1].get('filters'),'[]');
for(const key of ['passive_ip','passive_scope'])assert.ok(!trafficReads[1].has(key));
const cleared=new URL(page.url());
assert.equal(cleared.searchParams.get('analyze'),'saved-1');
assert.equal(cleared.hash,'#arkimeTrafficAnalysis');
for(const key of ['passiveIP','passiveScope'])assert.ok(!cleared.searchParams.has(key));
assert.equal(await page.inputValue('#trafficExpressionInput'),'');
assert.equal(utilizationRequests.at(-1),'saved-1');
console.log('Single Clear expression from Inventory passed',width,guide);
await go(checkTraffic);
await page.locator('#trafficAnalysisResult').getByText('198.51.100.4').first().waitFor();
assert.equal(await page.locator('#serviceComparisonResult').count(),0);
await page.locator('#trafficAnalysisResult .hunt-handoff').click();
await page.locator('#passiveContextResult').getByText('198.51.100.4').first().waitFor();
assert.match(await page.innerText('#passiveContextSubtitle'),/192\.0\.2\.10/);
await page.click('#removePassiveContext');
assert.ok(!new URL(page.url()).searchParams.has('passiveIP'));
adminRoles=true;await checkAssignmentLinks(page,width);await checkOwnership(page,width,guide);adminRoles=false;
await checkIpMenu(page,width);
await checkWorkstationPivot(page,width);
await checkViewingScope(page,width);
await checkHuntReasons(page,width);
await go('/network-map');
await page.locator('[aria-label$="to individual endpoint view"]').first().click();
await page.locator('[aria-label^="Expand endpoints for"]').first().click();
await page.locator('[data-node="ip:lab:192.0.2.10"]').first().click();
const compact=page.locator('#selectedObjectSummary');
await compact.getByText(guide?'2 declarations · DNS server (192.0.2.10), Backup server (192.0.2.11)':
  '2 declared roles · DNS server, Backup server',{exact:true}).waitFor();
assert.match(await compact.innerText(),/Scope · Lab/);
assert.equal(await page.locator('[data-node="ip:lab:192.0.2.10"] .mission-role-marker').textContent(),'DNS · Backup');
assert.ok(await compact.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
const viewport=()=>page.locator('#mapCanvas').evaluate(el=>[el.scrollLeft,el.scrollTop,el.querySelector('svg').getBoundingClientRect().width]);
const quick=page.locator('#summaryCommunications');
assert.equal(await quick.innerText(),'Communications · 192.0.2.10');
await quick.focus();
const originalViewport=await viewport();
const beforePivot=passiveRequests.length;
await page.keyboard.press('Enter');
await page.locator('#cmBody').getByText('Nmap reported open').waitFor();
assert.deepEqual(passiveRequests.slice(beforePivot),[['lab','192.0.2.10']]);
await page.locator('#cmBody').getByText('1 configuration match').click();
assert.match(await page.innerText('#cmBody'),/192\.0\.2\.0\/24/);
await page.click('#cmGroups');
const comm=page.locator('#cmBody');
for(const name of ['Outside saved ranges','In saved ranges','Unknown','Same address on both sides'])await comm.getByText(name,{exact:true}).waitFor();
assert.match(await comm.innerText(),/active saved ranges in this scope/);
assert.match(await comm.innerText(),/no active saved ranges for the peer/);
await page.click('#cmOwners');
for(const name of ['External','Internal','Unknown','Same address on both sides'])await comm.getByText(name,{exact:true}).waitFor();
assert.match(await comm.innerText(),/Internal · Reviewed 192\.0\.2\.0\/24/);
await checkCommunicationLinks(page,['inout','out','in','']);
await comm.locator('.cm-node').filter({hasText:'External'}).getByText('Show addresses').click();
await comm.getByText('198.51.100.4').waitFor();
assert.match(await page.innerText('#cmStatus'),/External/);
assert.match(await comm.innerText(),/External · Reviewed 198\.51\.100\.0\/24/);
await checkCommunicationLinks(page,['in','inout','out','in']);
if(width===1920&&guide){
 const original=page.viewportSize();
 await page.setViewportSize({width:390,height:844});
 await checkCommunicationLinks(page,['in','inout','out','in']);
 await page.setViewportSize(original);
 await checkCommunicationLinks(page,['in','inout','out','in']);
}
console.log('Communications card anchors, direction, scoped labels and resize passed',width,guide);
await comm.locator('.cm-node').filter({hasText:'198.51.100.4'}).getByText('Explore peer').click();
await page.locator('#cmBody').getByText('Show addresses').click();
await page.locator('#cmBody').getByText('192.0.2.12').waitFor();
await page.click('#cmBack');await page.click('#cmBack');
await page.locator('#cmBody').getByText('198.51.100.4').waitFor();
assert.match(await page.innerText('#cmTitle'),/192\.0\.2\.10/);
await page.keyboard.press('Escape');
await page.locator('#communicationMap').waitFor({state:'hidden'});
assert.ok(await quick.evaluate(button=>document.activeElement===button));
assert.deepEqual(await viewport(),originalViewport);
assert.match(await compact.innerText(),/192\.0\.2\.10/);
await page.getByText('Open full details',{exact:true}).click();
const roleDetails=page.locator('#details .mission-role-details');
// The pane is visible before Open full details finishes moving keyboard focus.
await page.locator('#details .mission-role-details:focus').waitFor();
const ports=page.locator('#details .service-exposure-table tbody tr');
assert.equal(await ports.count(),3);
assert.deepEqual(await ports.first().locator('summary').allTextContents(),['Nmap (4)','Arkime (1)','Device configuration (1)']);
assert.deepEqual(await ports.nth(1).locator('summary').allTextContents(),['Nmap (1)']);
assert.equal(await ports.last().locator('summary').count(),0);
assert.equal(await ports.locator('details[open]').count(),0);
for(const summary of await ports.first().locator('summary').all())await summary.press('Enter');
await ports.first().locator('a:visible').nth(5).waitFor({timeout:4000});
assert.equal(await ports.first().locator('a:visible').count(),6);
assert.deepEqual(await ports.first().locator('a').evaluateAll(links=>links.map(a=>a.getAttribute('href'))),Array.from({length:6},(_,i)=>'/record/'+i));
assert.ok(await ports.first().evaluate(el=>[el,el.closest('table'),el.closest('.service-exposure-group'),...el.querySelectorAll('li')].every(e=>e.scrollWidth<=e.clientWidth+1)),'Service sources fit the Details pane');
if(process.env.NCT_CAPTURE_DIR){
 await ports.first().locator('summary').first().scrollIntoViewIfNeeded();
 await page.locator('#details').screenshot({path:process.env.NCT_CAPTURE_DIR+'/ports-'+width+'-'+guide+'.png'});
}
for(const summary of await ports.first().locator('summary').all())await summary.press('Enter');
console.log('Scoped service evidence groups passed',width,guide);
assert.equal(await roleDetails.locator('li').count(),2);
assert.match(await roleDetails.innerText(),/Known services: Backup/);
assert.match(await roleDetails.innerText(),/53\/tcp · Transfer/);
assert.equal(await roleDetails.locator('li code').last().innerText(),guide?'192.0.2.11':'192.0.2.10');
assert.equal(await roleDetails.locator('a').first().getAttribute('href'),'/settings/mission-environment#specialDeviceRolesPanel');
await page.click('#expandCommunications');
await page.locator('#cmBody').getByText('Nmap reported open').waitFor();
await page.click('#cmOwners');
await page.locator('#cmBody').getByText('External',{exact:true}).waitFor();
await page.keyboard.press('Escape');
await page.locator('#communicationMap').waitFor({state:'hidden'});
await page.locator('#expandCommunications').waitFor();
console.log('Map, peer pivot, Host Inventory, Arkime and Hunt passed',width,guide);
await page.click('#toggleWorkspace');
await page.click('#toggleEditMode');
await page.click('#addManualDevice');
const manual=page.locator('#manualDeviceDialog');
await manual.locator('[name=scope]').selectOption('empty');
assert.match(await manual.innerText(),/No mapped subnets/);
await manual.locator('[name=scope]').selectOption('lab');
await manual.locator('[name=device]').fill('Partner router');
await manual.locator('[name=analyst]').fill('Analyst');
await manual.locator('[name=source]').fill('Partner diagram');
await manual.locator('[name=confidence]').selectOption('Confirmed');
assert.equal(await manual.locator('#manualSubnets select').count(),1);
await manual.locator('#manualSubnets select').selectOption('Theorized');
await page.click('#manualApply');
const card=page.locator('g.manual-device');
await card.waitFor();
assert.match(await card.textContent(),/Manual · Confirmed/);
assert.equal(await card.locator('rect').getAttribute('stroke-dasharray'),'none');
assert.equal(await page.locator('[data-manual-link="Theorized"]').getAttribute('stroke-dasharray'),'7 5');
await page.click('#undoLayout');
assert.equal(await card.count(),0);
await page.click('#redoLayout');
await card.waitFor();
await page.fill('#layoutName','Partner review');
await page.click('#saveLayout');
await page.locator('#layoutDirtyBar').waitFor({state:'hidden'});
await page.reload();
await page.locator('#savedLayouts option').filter({hasText:'Partner review'}).waitFor({state:'attached'});
await page.selectOption('#savedLayouts',{index:1});
await page.click('#loadLayout');
await card.waitFor();
await card.focus();await page.keyboard.press('Enter');
assert.equal(await manual.locator('[name=source]').inputValue(),'Partner diagram');
assert.equal(await manual.locator('#manualSubnets select').inputValue(),'Theorized');
await page.click('#manualCancel');
await page.click('#toggleEditMode');
await card.focus();await page.keyboard.press('Enter');
await manual.locator('[name=confidence]').selectOption('Theorized');
await manual.locator('#manualSubnets select').selectOption('Confirmed');
await page.click('#manualApply');
assert.match(await card.textContent(),/Manual · Theorized/);
assert.equal(await card.locator('rect').getAttribute('stroke-dasharray'),'7 5');
assert.equal(await page.locator('[data-manual-link="Confirmed"]').getAttribute('stroke-dasharray'),'none');
await card.focus();await page.keyboard.press('Enter');
page.once('dialog',d=>d.accept());
await page.click('#manualRemove');
assert.equal(await card.count(),0);
assert.equal(await page.locator('[data-manual-link]').count(),0);
await page.click('#undoLayout');
assert.equal(await page.locator('[data-manual-link="Confirmed"]').count(),1);
await page.click('#undoLayout');
assert.match(await card.textContent(),/Manual · Confirmed/);
assert.equal(await page.locator('[data-manual-link="Theorized"]').count(),1);
await page.click('#arrangeUnlocked');
assert.match(await card.textContent(),/Manual · Confirmed/);
assert.equal(await page.locator('[data-manual-link="Theorized"]').count(),1);
const linkedSubnet=page.locator('#map [data-node="subnet:lab:203.0.113.0/24"]');
const validateLink=()=>linkedSubnet.evaluate(node=>{
 const p=node.transform.baseVal.getItem(0).matrix,rect=node.querySelector('rect');
 const line=document.querySelector('#map [data-manual-link]'),caption=document.querySelector('#map [data-manual-caption]');
 const x=p.e+rect.width.baseVal.value/2,y=p.f+rect.height.baseVal.value/2;
 const a=line.getPointAtLength(0),b=line.getPointAtLength(line.getTotalLength());
 const errors=[x-b.x,y-b.y,
  (x+a.x)/2-Number(caption.getAttribute('x')),(y+a.y)/2-Number(caption.getAttribute('y'))];
 return {x,y,error:Math.max(...errors.map(Math.abs))};
});
await linkedSubnet.scrollIntoViewIfNeeded();
const originLink=await validateLink(),box=await linkedSubnet.locator(':scope > rect').first().boundingBox();
await page.mouse.move(box.x+box.width/2,box.y+box.height/2);
await page.mouse.down();await page.mouse.move(box.x+box.width/2+42,box.y+box.height/2+37,{steps:6});
assert.ok((await validateLink()).error<0.1,'manual link and caption must follow the drag');
await page.mouse.up();
const movedLink=await validateLink();
assert.ok(Math.hypot(movedLink.x-originLink.x,movedLink.y-originLink.y)>5,'linked subnet moved');
assert.ok(movedLink.error<0.1,'line must end at subnet center and caption must be at midpoint after drop');
await page.click('#undoLayout');
assert.ok((await validateLink()).error<0.1);
console.log('Manual line and caption track subnet movement',width,guide);
console.log('Map multi-role details, compact communication pivot, keyboard return and independent confidence edits passed',width,guide);
if(width===1920&&guide){
 for(let i=2;i<=5;i++){
  await page.click('#addManualDevice');
  await manual.locator('[name=scope]').selectOption(i===5?'empty':'lab');
  await manual.locator('[name=device]').fill('Partner '+i);
  await manual.locator('[name=analyst]').fill('Example');
  await manual.locator('[name=source]').fill('Call');
  await page.click('#manualApply');
 }
 assert.equal(await card.count(),5);
 assert.equal(await card.evaluateAll(rows=>new Set(rows.map(row=>row.getAttribute('transform'))).size),5);
 await page.click('#toggleMapControls');
 await page.selectOption('#mapScopeFilter','empty');
 assert.equal(await card.count(),1);assert.match(await card.textContent(),/Partner 5/);
 await page.click('#closeMapControls');
}
await page.click('#toggleMapControls');await page.selectOption('#mapScopeFilter','other');
assert.equal(await card.count(),0);
console.log('Manual card, separate link confidence, undo, layout reload and isolation passed',width,guide);
{
 const endpoint='**/api/scan-runs/queue/status';
 const held=r=>r.fulfill({json:{interruption:'Interrupted during processing. No worker owns this run. Review the Unfinished work self-check. Waiting jobs are on hold.',
   runs:[{...run,status:'running'},{...run,run_id:'waiting',status:'queued',queue_position:1}]}});
 const recovery='**/api/system/scan-work-recovery';
 let fileReview=false;
 const check=r=>r.fulfill({json:{pause:null,live_scan_run_ids:[],cancel_file_review:fileReview,
   plan:{blockers:[],scans:fileReview?[]:[{run_id:'interrupted',action:'interrupt_for_review',status:'running'}]}}});
 await page.route(recovery,check);
 await page.route(endpoint,held);
 await go('/scans#queuePanel');
 await page.locator('#currentRunHeading').filter({hasText:'Interrupted · review required'}).waitFor();
 assert.match(await page.innerText('#currentEmpty'),/Unfinished work self-check/);
 assert.ok(await page.isHidden('#current'));
 assert.match(await page.innerText('#queueSummary'),/1 waiting/);
 await page.waitForFunction(()=>document.querySelector('#scanRecoveryBadge')?.textContent==='Review');
 assert.equal(await page.textContent('#liveDiscoveriesState'),'On hold');
 await page.unroute(endpoint,held);
 fileReview=true;
 const blocked=r=>r.fulfill({json:{interruption:'Cancellation saved. A status file needs review.',runs:[]}});
 await page.route(endpoint,blocked);
 await page.reload();
 await page.waitForFunction(()=>document.querySelector('#scanRecoveryBadge')?.textContent==='Blocked'&&document.querySelector('#liveDiscoveriesState')?.textContent==='On hold');
 assert.match(await page.innerText('#currentEmpty'),/file needs review/);
 assert.match(await page.textContent('#scanRecoveryDetails'),/needs verification/);
 await page.unroute(endpoint,blocked);
 await page.unroute(recovery,check);
 console.log('Interrupted work shows a review notice and preserves waiting count',width,guide);
}
await go('/scans#scanHistory');
await page.locator('#history summary').first().click();
await page.locator('[data-analyze]').first().waitFor();
const result=await page.locator('.history-table').first().evaluate(t=>[t.parentElement.clientWidth,t.parentElement.scrollWidth,t.querySelector('[data-analyze]').getBoundingClientRect().right,innerWidth]);
console.log({width,guide,preset,result});assert.ok(result[1]<=result[0]+1);
assert.ok(result[2] < result[3]);
await page.locator('[data-analyze]').first().click();
await page.locator('#analysisStatus').filter({hasText:'Prepared saved analysis opened'}).waitFor();
assert.match(await page.innerText('#nct-page-context'),/Review a saved scan/);
assert.ok(await page.isHidden('#xmlForm'));
await page.click('#backToScanHistory');
await page.locator('#history summary').first().waitFor();
await go('/analysis?run=saved');
await page.locator('#analysisStatus').filter({hasText:'Prepared saved analysis opened'}).waitFor();
await page.click('#openXmlImport');
await page.locator('#xmlFile').waitFor();
assert.match(await page.innerText('#nct-page-context'),/Upload authorized Nmap XML/);
await go('/admin/users');
await page.locator('#role').waitFor();
if(guide){
 await page.locator('#nct-guide-title').filter({hasText:/analyst accounts/i}).waitFor();
 await page.focus('#role');
 assert.match(await page.innerText('#nct-guide-description'),/Viewer.*Analyst.*Administrator/);
}
await checkOsExport(page,go,width);
await checkLimitPreview(page,go,width);
await checkUploadProgress(page,go,width);
await checkUploadScope(page,go,width);
await checkMapModes(page,width,guide);
await checkMapPresets(page,width,guide);
await checkLegacyLineRules(page,width,guide);
await checkLegacyDefault(page,width,guide);
await checkPartialLayouts(page,width,guide);
await checkMapMovement(page,width,guide);
await checkSubnetExpansion(page,width,guide);
await checkVlans(page,width,guide);
await checkTechnical(page,width,guide);
await checkOverlayDiscard(page,width,guide);
await checkEndpointTypes(page,width,guide);
await checkLinkReviews(page,width);
await checkDeviceContexts(page,width);
await checkDeviceReview(page,width);
await checkDeviceTutorials(page,width);
await page.goto('about:blank');await checkDeviceVault(page,width);
await checkConnectionEvidence(page,width);
await checkSeparateCrossings(page,width);
await checkSharedLines(page,width,guide);
assert.deepEqual(errors,[]);
} catch(e){console.log('At',page.url(),await page.evaluate(()=>[document.activeElement?.id,document.querySelector('#status')?.textContent,document.activeElement?.tagName,document.querySelector('#specificComparison')?.getBoundingClientRect().top,document.documentElement.className,document.querySelector('#networkChangesPanel')?.open]),(await page.locator('main').innerText()).slice(-430));throw e;}
await page.close();
}
}finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

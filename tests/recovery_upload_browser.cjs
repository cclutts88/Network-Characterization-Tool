// Render console_page().body as recovery in the fixture directory. All routes
// are synthetic. Watch visible DOM changes between polling checkpoints too.
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const html=fs.readFileSync((process.argv[2]||'/fixture')+'/recovery');
(async()=>{
  const browser=await chromium.launch();
  try{
    for(const width of [1920,1024]){
      const page=await browser.newPage({viewport:{width,height:903}});
      page.setDefaultTimeout(12000);
      const keys=['upload','validate','apply','stop','backup','verify_backup','install','evidence','account','restart'];
      const times=Object.fromEntries(keys.map((key,i)=>[key,1797000000+i]));
      const old={checklist_completed_at:times,id:'old',phase:'complete',completion_kind:'update',detail:'Previous release verified.',
        backup_verified:true,evidence_verified:true,controller_sign_in_verified:true};
      const next={checklist_completed_at:{upload:1797000810,validate:1797000811,restart:1797000812},id:'new',phase:'validated',plan_digest:'test-plan',build_id:'Candidate B'};
      const errors=[],posts=[];
      let reads=0,releasePoll,releaseUpload;
      const pollGate=new Promise(resolve=>{releasePoll=resolve});
      const validationGate=new Promise(resolve=>{releaseUpload=resolve});
      page.on('pageerror',e=>errors.push(e.message));
      await page.route('**/*',async route=>{
        const path=new URL(route.request().url()).pathname;
        if(path==='/')return route.fulfill({contentType:'text/html',body:html});
        if(path==='/api/status'){
          const count=++reads;
          if(count===2)await pollGate;
          return route.fulfill({json:{actor:'operator',application_url:'/nct',operation:count<4?old:next}});
        }
        posts.push(path);
        if(path!=='/api/upload')return route.abort();
        await validationGate;
        return route.fulfill({json:next});
      });
      await page.goto('https://recovery.invalid/');
      await page.locator('#phaseBadge').getByText('Update complete',{exact:true}).waitFor();
      const stamps=page.locator('#trackList time');
      assert.deepEqual(await stamps.evaluateAll(rows=>rows.map(t=>t.dateTime)),Object.values(times).map(at=>new Date(at*1000).toISOString()));
      assert.ok(await page.locator('#trackTimeNote').isVisible());
      const checkAction=async()=>{
        const visible=await page.locator('#goToStep').evaluate(button=>{
          const tracker=button.closest('#tracker').getBoundingClientRect(),box=button.getBoundingClientRect();
          return box.height>0&&box.top>=tracker.top&&box.bottom<=Math.min(innerHeight,tracker.bottom)&&box.right<=tracker.right;
        });
        assert.ok(visible,'Next action must be visible before scrolling the checklist');
      };
      await checkAction();
      const pendingPoll=page.waitForRequest(r=>r.url().endsWith('/api/status'));
      await page.locator('#package').setInputFiles({name:'new.tar.gz',mimeType:'application/gzip',buffer:Buffer.from('sample')});
      await page.evaluate(()=>{
        window.stale=[];
        const inspect=()=>{
          const content=document.body.innerText;
          if(/Update complete|Latest completed operation|Previous release verified/.test(content))
            window.stale.push(content.slice(0,340));
        };
        inspect();
        new MutationObserver(inspect).observe(document.body,{childList:true,attributes:true,subtree:true,characterData:true});
      });
      await pendingPoll;
      assert.equal(await stamps.count(),0);
      const sent=page.waitForRequest(r=>r.url().endsWith('/api/upload'));
      await page.locator('#upload').click();
      await sent;
      const delayed=page.waitForResponse(r=>r.url().endsWith('/api/status'));
      releasePoll();
      await delayed;
      assert.ok(await page.locator('#savedReview').isHidden());
      assert.ok(await page.locator('#apply').isDisabled());
      releaseUpload();
      await page.locator('#pendingReview').getByText(/previous operation/).waitFor();
      assert.ok(await page.locator('#apply').isDisabled());
      await page.locator('#checks').getByText('Candidate B',{exact:false}).waitFor();
      assert.ok(await page.locator('#apply').isEnabled());
      assert.deepEqual(await page.evaluate(()=>window.stale),[]);
      assert.deepEqual(errors,[]);
      assert.deepEqual(posts,['/api/upload']);
      assert.equal(await stamps.count(),2);
      await checkAction();
      const updated=await stamps.allTextContents();
      assert.ok(updated.every(value=>value.length>0));
      await page.reload();
      await stamps.first().waitFor();
      assert.deepEqual(await stamps.allTextContents(),updated);
      console.log({width,reads,posts,stale:0});
      await page.close();
    }
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

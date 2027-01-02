from fastapi.responses import HTMLResponse

from .workflow_progress import PROGRESS_CSS


APPROVAL = r'''
<section class="panel" id="receiptSetup" data-guide-heading="Evidence protection" data-guide-note="Choose Review protection to check this installation. Compare the build and fallback with the host review. Check every listed person and scope before enabling. Stop if a detail differs. This does not start a scan or protect a receipt.">
<h2>Evidence protection</h2>
<p>Enable holds and releases for saved Arkime Sessions receipts. Scans use their existing permissions and safety checks.</p>
<button type="button" id="reviewProtection">Review protection</button>
<p role="status" id="protectionStatus"></p>
<div hidden id="protectionPlan" style="overflow-wrap:anywhere">
<h3 id="protectionHeading"></h3>
<div id="protectionDetails"></div>
<p>Administrators have both actions. Other people need separate scope permissions. No permissions change.</p>
<ul id="protectionPeople"></ul>
<p>After the first hold, Recovery blocks older incompatible builds even after every hold is released.</p>
<form id="protectionConfirm" hidden>
<label>Reason for enabling protection<br><textarea id="protectionReason" required maxlength="500" rows="2" style="width:100%;max-width:42rem;color:inherit;background:var(--bg);padding:.6rem"></textarea></label>
<p><button type="button" id="cancelProtection">Cancel</button>
<button type="submit" id="enableProtection">Enable protection and release</button></p>
</form></div></section>
<script>
(()=>{
 const get=id=>document.getElementById(id), start=get('reviewProtection'), plan=get('protectionPlan'),
 form=get('protectionConfirm'), reason=get('protectionReason'), status=get('protectionStatus');
 let review=null;
 function reset(){review=null;plan.hidden=form.hidden=true;reason.value='';reason.setCustomValidity('')}
 function add(parent,tag,value){const item=document.createElement(tag);item.textContent=value;parent.append(item)}
 async function check(body){
  if(start.disabled)return;
  reset();start.disabled=true;status.textContent='Checking this installation and its recovery files…';
  try{
   const r=await fetch('/api/access/protection',{method:body?'POST':'GET',cache:'no-store',
    headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined,redirect:'error'});
   const data=await r.json();
   if(!r.ok)throw Error(typeof data.detail==='string'?data.detail:'Sign in as an administrator and review again.');
   const details=get('protectionDetails'),people=get('protectionPeople');
   details.replaceChildren();people.replaceChildren();
   get('protectionHeading').textContent=data.installation+' · '+data.build;
   add(details,'p','Verified fallback · SHA-256 '+data.fallback);
   add(details,'p','Host-reviewed Recovery helper · SHA-256 '+data.helper);
   add(details,'p',[ [data.holds,'active hold'],[data.decisions,'decision'],[data.retirements,'retirement'] ].map(([n,label])=>n+' '+label+(n===1?'':'s')).join(' · '));
   for(const row of data.assigned)add(people,'li',row.username+' · '+row.scope+' · '+row.actions.join(' and '));
   if(!data.assigned.length)add(people,'li','No other users have these permissions.');
   status.textContent=data.enabled?'Enabled by '+data.actor+' · '+data.time+'. Open Arkime receipts in Access and saved accounts.':
     'Host record and histories match. Review who can use these actions.';
   review=data.review;plan.hidden=false;form.hidden=data.enabled||!review;
  }catch(e){status.textContent=e.message||'Review again to check whether approval was saved.'}
  finally{start.disabled=false}
 }
 start.onclick=()=>check();
 get('cancelProtection').onclick=()=>{reset();status.textContent='Review cancelled. Nothing changed.';start.focus()};
 reason.oninput=()=>reason.setCustomValidity('');
 form.onsubmit=e=>{e.preventDefault();if(!review)return;
  if(!reason.value.trim()){reason.setCustomValidity('Enter a reason.');reason.reportValidity();return}
  check({review,reason:reason.value.trim()})};
 window.addEventListener('pageshow',e=>{if(e.persisted){reset();status.textContent='Review again.'}});
})();
</script>
'''


def updates_page(*, admin=False):
    return HTMLResponse(r'''<!doctype html><html lang="en" class="nct-shell-loading"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NCT · Updates and Recovery</title><style id="nct-shell-bootstrap">html.nct-shell-loading body{visibility:hidden}</style>
<style>:root{--bg:#09131c;--panel:#112330;--line:#304955;--text:#e8f2f6;--muted:#abc0cb;--blue:#74c7ff}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui}header{padding:20px 4vw}main{max-width:1100px;margin:auto;padding:32px 24px}.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:24px;margin:20px 0}h1{font-size:28px}h2{font-size:20px}p,li{color:var(--muted)}button{background:var(--panel);color:var(--text);border:1px solid var(--blue);border-radius:7px;padding:12px 18px;cursor:pointer}button:disabled{opacity:.6;cursor:wait}[hidden]{display:none!important}progress{width:100%}</style><script src="/assets/nct-session.js"></script></head><body data-updates-workspace><header>NCT · Network Correlation &amp; Triage</header><main><h1>Updates and Recovery</h1>
<section class="panel" data-guide-context="nct-updates"><h2>Open the recovery workspace</h2><p data-guide-heading="Recovery workspace" data-guide-note="Use the independent recovery workspace to upload an offline NCT update, review its checks, install it, or restore the saved pre-update version. It stays available while NCT restarts.">Use the separate recovery workspace for offline updates, repairs or restore.</p><ol><li>Open the workspace while signed in. NCT starts it and verifies that it is ready.</li><li>Upload the single NCT update <code>.tar.gz</code> file and review the exact release and source-build checks. Validation does not replace NCT.</li><li>Choose Apply after current scan and collection work has finished. The helper checks the stopped data, independently verifies a cold backup, and then replaces NCT.</li><li data-guide-heading="Final sign-in" data-guide-note="For updates, repairs and restored installations, verify an existing NCT account in the workspace. A proven new empty installation uses its first normal Administrator sign-in instead. Return to NCT after the build, health, sign-in and retained-evidence checks pass.">Verify an existing NCT account after restart. Return only when all checks pass.</li></ol><p>If an update fails, the workspace keeps the result and offers Restore saved backup. Restore returns to the backup time and preserves evidence collected after the backup separately.</p><button id="openRecovery" type="button">Open update and recovery workspace</button><progress id="launchProgress" hidden aria-label="Starting recovery workspace"></progress><p id="updateStatus" role="status" aria-live="polite"></p></section>
<section class="panel"><h2>Deployment support</h2><p data-guide-heading="Recovery prerequisites" data-guide-note="The trusted recovery helper must be installed once on the NCT host. The application does not receive Docker control. If NCT cannot start, use the host recovery launcher to open the same workspace with a short-lived access code.">An administrator must install the recovery helper on the host before use.</p><p data-guide-heading="Supported installations" data-guide-note="Updates support one Docker or Docker Compose NCT container with a dedicated bind-mounted evidence directory. Kubernetes updates remain unavailable until the separate controller and storage acceptance checks are completed.">Updates support a single Docker or Compose installation. Kubernetes updates are unavailable.</p></section>''' + (APPROVAL if admin else "") + r'''</main><script>
async function requestWorkspace(){
  const response=await fetch('/api/updates/launch',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',redirect:'error'});
  const value=await response.json();
  if(!response.ok)throw Error(value.detail||'Recovery workspace did not start.');
  let url;
  try{url=new URL(value.url)}catch{throw Error('Recovery returned an invalid launch address.')}
  if(url.protocol!=='https:'||url.username||url.password||url.pathname!=='/'||url.search||url.origin===location.origin||!/^#handoff=[A-Za-z0-9_-]+$/.test(url.hash))
    throw Error('Recovery returned an invalid launch address.');
  return url;
}
async function workspaceReachable(url){
  // The helper verifies the readiness contract. This opaque request only checks
  // browser connectivity. Never send the handoff, cookies or referring page.
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),5000);
  try{
    await fetch(new URL('/health',url.origin),{mode:'no-cors',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',signal:controller.signal});
    return true;
  }catch{return false}finally{clearTimeout(timer)}
}
document.getElementById('openRecovery').onclick=async()=>{
  const button=document.getElementById('openRecovery'),status=document.getElementById('updateStatus'),progress=document.getElementById('launchProgress');
  if(button.disabled)return;
  button.disabled=true;progress.hidden=false;
  status.textContent='Starting the independent recovery workspace and checking readiness…';
  try{
    let url=await requestWorkspace();
    // Older helpers can finish a pending stop just after acknowledging startup.
    await new Promise(resolve=>setTimeout(resolve,3200));
    if(!await workspaceReachable(url)){
      status.textContent='The workspace did not respond. Trying to open it once more…';
      url=await requestWorkspace();
      if(!await workspaceReachable(url))throw Error('Cannot reach the recovery workspace. Check the connection to the recovery host and try again.');
    }
    const palette={};
    for(const key of ['--bg','--panel','--line','--text','--muted','--blue'])
      palette[key]=getComputedStyle(document.documentElement).getPropertyValue(key).trim();
    location.assign(url.href+'&palette='+encodeURIComponent(JSON.stringify(palette)));
  }catch(error){status.textContent=error.message;button.disabled=false;progress.hidden=true}
};
</script></body></html>''', headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"})


def console_page():
    return HTMLResponse(r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NCT Recovery Console</title><style>
:root{color-scheme:dark;--bg:#09131c;--panel:#112330;--line:#304955;--text:#e8f2f6;--muted:#abc0cb;--blue:#74c7ff}*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui}header{border-bottom:1px solid var(--line);padding:20px max(24px,5vw)}main{max-width:1120px;margin:auto;padding:24px}h1{font-size:26px}h2{font-size:19px}p,small{color:var(--muted)}section,details{background:var(--panel);border:1px solid var(--line);padding:20px;border-radius:10px;margin:18px 0}summary{cursor:pointer}fieldset{border:0;padding:0;margin:0;min-width:0}button,input{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:9px 12px}button{cursor:pointer}button:disabled{opacity:.5;cursor:default}button.primary{border-color:var(--blue)}label{display:block;margin:12px 0}input{max-width:100%;display:block}progress{width:100%;accent-color:var(--blue)}.journey{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px}.journey h2{font-size:15px;margin:0}.journey p{margin:8px 0 0}.step-activity{border-left:3px solid var(--blue);padding:0 14px;margin-bottom:20px}.step-activity p{margin:8px 0}@media(max-width:800px){.journey{grid-template-columns:1fr;gap:12px}main{padding:18px}section,details{padding:16px}}.actions{display:flex;gap:10px;flex-wrap:wrap}.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:10px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{width:30%}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.5 system-ui}.warning{border-left:4px solid #d7ab47}a{color:var(--blue)}dialog{width:min(32rem,calc(100% - 32px));color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:20px}dialog h2{margin-top:0}dialog::backdrop{background:rgba(0,0,0,.65)}:focus-visible{outline:2px solid var(--blue);outline-offset:3px}
''' + PROGRESS_CSS + r'''
main{max-width:1440px}
#workspace{display:grid;grid-template-columns:minmax(0,1fr) 21rem;gap:26px;align-items:start}
.recovery-body{grid-area:1/1;min-width:0}
#workspaceControls{width:100%;margin:0}
#tracker{grid-area:1/2;position:sticky;top:1rem;max-height:calc(100vh - 2rem);overflow:auto;
  padding:18px;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow-wrap:anywhere}
#tracker h2{margin:0 0 .55rem}
#tracker p{margin:.35em 0}
#trackList{list-style:none;padding:0;margin:.4em 0 0}
#trackList li{display:flex;padding:.18em .55em;border-inline-start:3px solid transparent;font-weight:450;color:var(--muted)}
#trackList time{display:block;font-size:.82em;font-variant-numeric:tabular-nums;color:var(--muted)}
#trackList li[aria-current]{font-weight:700;color:var(--text);border-color:var(--blue);background:var(--bg)}
#trackMeter label{display:flex;justify-content:space-between;gap:8px;margin:10px 0 0}
#trackMeter progress{display:block}
#checkpoint{display:block;margin-top:.5rem;font-variant-numeric:tabular-nums}
.flow-next{border-block:1px solid var(--line);padding-block:.5rem;margin-block:.5rem}
#goToStep{width:100%;border-color:var(--blue);margin-top:.4rem;color:var(--blue)}
.journey{display:block;margin-top:0}
#tracker button:focus-visible{outline-offset:2px}
@media(max-width:980px),(max-height:540px){
 #workspace{display:flex;flex-direction:column;gap:16px}
 #tracker,.recovery-body{position:static;max-height:none;width:100%}
 #trackList{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,14rem),1fr))}
}
</style></head><body><header><strong>NCT</strong> · Independent Recovery Console</header><main><h1>Updates and Recovery</h1><p>This workspace remains available while NCT stops or restarts. All actions are recorded with the operator. Closing the browser does not cancel an update.</p><p id="status" role="status" aria-live="polite">Connecting to recovery helper…</p><p id="actionError" tabindex="-1" role="alert" hidden></p><p id="connectionStatus" role="status" hidden></p><button id="retryStatus" type="button" hidden>Retry connection</button><progress id="busy" hidden aria-label="Recovery operation running"></progress>
<section id="access" hidden><h2>Host recovery access</h2><p>This emergency code is needed when opening recovery without a current NCT handoff. Normally, sign in to NCT and open Updates & Recovery to enter automatically. If NCT cannot start, ask the NCT host administrator for the one-use code from the recovery launcher; it expires after two minutes. This is separate from your NCT account password.</p><form id="accessForm"><label>Recovery access code<input id="code" type="password" autocomplete="off" required></label><button>Open recovery workspace</button></form></section>
<div id="workspace" hidden>
<aside id="tracker" aria-labelledby="trackTitle">
  <h2 id="trackTitle">Update checklist</h2>
  <div role="status" aria-atomic="true"><strong id="phaseBadge"></strong>
    <p id="currentStep"></p></div>
  <div id="trackMeter" hidden>
    <label for="stepPercent"><span id="measureName"></span> <strong id="percentLabel"></strong></label>
    <progress id="stepPercent" max="100"></progress>
  </div>
  <small id="checkpoint"></small>
  <div class="flow-next"><strong>What to do next</strong><p id="nextAction"></p>
    <button type="button" id="goToArchive" hidden>Go to Archive recovered duplicates</button>
    <button type="button" id="goToStep" hidden></button></div>
  <small id="trackTimeNote" hidden>Last completed · your local time</small>
  <ol id="trackList" aria-label="Steps"></ol>
</aside>
<div class="recovery-body">
<section class="journey" aria-label="Update progress"><h2>NCT observation</h2><p id="nctObservation"></p></section><fieldset id="workspaceControls"><section><h2>1. Upload and validate</h2><p>Choose a trusted NCT update <code>.tar.gz</code> package. Its image checksum is included. Validation checks the exact installed build, image identity, saved data compatibility and space. It loads the release image locally but does not replace or stop NCT. Original terminal deployment ZIP packages use the terminal installer.</p><form id="uploadForm"><label>Offline update package<input id="package" type="file" accept=".gz,.tgz" required></label><button id="upload" class="primary">Upload and validate package</button></form><p id="uploadStatus" role="status"></p>
<div id="stagingControls" hidden>
  <p id="stagingStatus" tabindex="-1"></p>
  <div class="actions">
    <button id="archiveCompleted" type="button" aria-describedby="stagingStatus stagingHelp" disabled>Archive completed updates</button>
    <button id="archiveRecovered" type="button" aria-describedby="stagingStatus stagingHelp" hidden disabled>Archive recovered duplicates</button>
    <button id="reviewArchivedUploads" type="button" aria-describedby="stagingHelp" hidden disabled>Delete archived uploads</button>
  </div>
  <p id="stagingHelp">Archiving moves installers to a private folder and frees upload slots. Backups, receipts, and the current update stay in place. Only older completed updates can move automatically. <a id="cleanupGuideLink" href="#cleanupGuide">Staging cleanup guide</a></p>
  <p id="archiveStatus" tabindex="-1" role="status"></p>
  <p id="deleteStatus" role="status"></p>
</div></section>
<section><h2>2. Review and apply</h2>
<p id="pendingReview" role="status" hidden></p>
<p id="updateFailure" class="warning" role="status" hidden></p>
<div id="savedReview"><div class="step-activity"><p id="reviewActivity" role="status"></p><progress id="activityProgress" hidden aria-label="Measured work in the current step"></progress><p id="activityMeasurement"></p><p id="activityAge"></p><p id="connectionAge"></p></div><div class="table-wrap" data-nct-table-mode="static"><table><thead><tr><th>Check</th><th>Result</th></tr></thead><tbody id="checks"></tbody></table></div><p id="detail"></p><button id="apply" class="primary" aria-describedby="applyFeedback" disabled>Apply validated update</button><p id="applyFeedback" tabindex="-1" role="status"></p><p>Apply stops NCT, checks unfinished work, verifies schema compatibility again, makes and independently restores a cold backup, then replaces NCT. Unresolved work blocks the update.</p></div></section>
<p id="signInResult" role="status" tabindex="-1" hidden></p>
<section id="verifySection" hidden><h2 id="verifyHeading">3. Verify sign-in and finish</h2><p>Use an existing NCT account. The password is sent only to your local NCT instance for this check and is never saved by the recovery helper. Collection and processing remain paused until verification succeeds. NCT then performs its final restart and resumes only the services paused for this update. This check confirms the running NCT version accepts your existing account; it does not sign your browser into NCT. Normal NCT sign-in may be needed after returning.</p><form id="verifyForm"><label>NCT username<input id="username" autocomplete="username" required></label><label>NCT password<input id="password" type="password" autocomplete="current-password" required></label><button id="verifyButton">Verify sign-in</button></form><p id="verifyFeedback" role="status" aria-live="polite">The password field clears when submitted. Wait here for the sign-in and final restart result.</p><progress id="verifyProgress" hidden aria-label="Checking sign-in and final restart"></progress></section>
<section id="repairSection" hidden><h2>Review unfinished-work repair</h2><p>NCT is stopped for this review. The check preserves completed evidence and valid waiting scans. Apply only after reviewing the affected work and blockers. Restored collection remains paused for review in NCT.</p><pre id="repairSummary" tabindex="-1"></pre><div class="actions"><button id="applyRepair" disabled>Apply reviewed work repair</button><button id="cancelRepair">Resume NCT without repair</button></div></section>
<section id="compatibleRecoverySection" class="warning" hidden><h2>Start the checked recovery version</h2><p>The saved backup and protected retirement history were restored, but the older NCT version cannot safely read them. It remains stopped. The helper has already checked one exact recovery version without using your saved data. Choose this action to start only that checked version, verify readiness and retained evidence, and then continue to normal sign-in verification.</p><button id="resumeCompatible" class="primary">Start checked recovery version</button></section>
<details><summary id="diagnosticHeading">Recovery controls and diagnostics</summary><p>Start, stop and restart affect only the configured NCT container. Review diagnostics before recovery. The host distinguishes an actual backup restore from resuming the original installation without a backup swap. Older records may require administrator review.</p><div class="actions"><button data-action="diagnose">Investigate NCT</button><button data-action="verify-backup">Verify saved backup</button><button id="prepareRepair">Check unfinished work for repair</button><button data-action="start">Start NCT</button><button data-action="stop">Stop NCT</button><button data-action="restart">Restart NCT</button><button id="rollback">Restore saved backup</button><button id="export">Export diagnostic summary</button></div><pre id="diagnostic" role="status"></pre></details>
<details id="operatorGuide"><summary>Operator Guide</summary><ol><li>Transfer the single NCT update .tar.gz file to the computer running this browser, then choose it here. The full deployment ZIP is for the host installer.</li><li>If staging is full, uploads archive older completed files automatically. Use Archive completed updates to make room ahead of time.</li><li>Wait for upload and package checks. NCT continues running during validation.</li><li>For the first upgrade with waiting scans, keep Nmap paused. Check the waiting count. In Mission Environment, review limits and exceptions before the next upgrade. Resume scans only after confirming active limits.</li><li>Compare the installed and proposed releases. Choose Apply validated update, then Install update to confirm. Watch for the request result and the current step below.</li><li>NCT stops while the helper checks saved data and unfinished work.</li><li>The helper creates a cold backup, checks its checksum, and extracts a separate verification copy.</li><li>Byte counts describe only the named step, not the entire update. Steps without a known total show an indeterminate bar.</li><li>After installation, Recovery stops the new release to prepare the database and check retained evidence. It restarts NCT with collection paused. Wait for the sign-in prompt.</li><li>Enter an existing NCT account when prompted. Clearing the password field means it was submitted, not that it was rejected.</li><li>If the reply is lost, keep Recovery open while it checks the saved result. Wait for verified completion and choose Return to NCT. Only sign in again if Recovery asks. Do not apply the update again.</li><li>After returning, sign in normally if prompted, check the installed release, open an older scan in Scan History and save its XML. Keep the original full deployment ZIP for host recovery.</li></ol><h3 id="cleanupGuide">Free staging slots or disk space</h3>
<ol>
  <li>To make room for another upload, select <strong>Archive completed updates</strong>. Recovery also archives the oldest eligible uploads automatically when staging fills.</li>
  <li>After a successful retry, choose <strong>Archive recovered duplicates</strong> if offered. Recovery checks the current installer and copies from earlier attempts that safely restarted the original version. Only identical copies move. If staging remains full, ask the host administrator to review the remaining files. Deleting archived files cannot free upload slots.</li>
  <li>To reclaim disk space, select <strong>Delete archived uploads</strong>. Read the number and size of the files in the confirmation.</li>
  <li>Select <strong>Permanently delete</strong> to remove these installer files, or <strong>Cancel</strong> to keep them. Recovery preserves backups, receipts, staged files, and the current update. Keep a separate installer copy if you may need that exact package again.</li>
</ol><p>How to use this: follow Upload → Review → Apply → Verify. Keep this page open to see saved progress. If the connection drops, wait for automatic status retry or choose Retry connection. The last checked information remains visible with actions disabled until fresh status arrives. Retry connection only reads status. To recover, open Recovery controls and diagnostics. Check the operation and backup time before confirming. Cancel or press Escape to leave NCT unchanged. Use a new NCT handoff or emergency host code only when access has expired. The helper retains the operation.</p><p>How NCT uses this: the verified backup protects the existing accounts and evidence before the new release writes to them. A saved receipt connects the operator, package, original installation and verification results. Recovery identifies whether it will restore a backup or reconcile the original installation. Only an actual backup restore returns evidence to the backup time; later data is preserved separately. Older records may need administrator review.</p><p>After a host interruption, the helper pauses for explicit recovery review. It never guesses that an incomplete update succeeded. If recovery cannot prove the required container identity or backup, it stops and explains the failure.</p></details><button id="return">Return to NCT and close recovery workspace</button></fieldset></div></div>
<dialog id="deleteArchiveDialog" aria-labelledby="deleteArchiveHeading" aria-describedby="deleteArchiveSummary deleteArchiveScope">
  <h2 id="deleteArchiveHeading">Permanently delete archived uploads?</h2>
  <p id="deleteArchiveSummary"></p>
  <p id="deleteArchiveScope">Backups, receipts, staged files, and the current update stay in place.</p>
  <form method="dialog" class="actions">
    <button value="cancel" autofocus>Cancel</button>
    <button value="delete">Permanently delete</button>
  </form>
</dialog>
<dialog id="applyDialog" aria-labelledby="applyHeading" aria-describedby="applyRelease applyImpact">
  <h2 id="applyHeading">Install this NCT update?</h2>
  <p id="applyRelease"></p>
  <p id="applyImpact">Recovery will stop NCT and verify a backup before installing. Keep this page open to follow progress.</p>
  <form method="dialog" class="actions">
    <button value="cancel" autofocus>Cancel</button>
    <button value="apply" class="primary">Install update</button>
  </form>
</dialog>
<dialog id="recoveryDialog" aria-labelledby="recoveryHeading" aria-describedby="recoveryPlan recoveryImpact">
  <h2 id="recoveryHeading"></h2>
  <p id="recoveryPlan"></p>
  <p id="recoveryImpact"></p>
  <label id="reviewRequired"><input type="checkbox" id="reviewConfirmed"> <span id="reviewReason"></span></label>
  <form method="dialog" class="actions">
    <button value="cancel" autofocus>Cancel</button>
    <button value="recover" id="confirmRecovery"></button>
  </form>
</dialog></main><script>
const $=id=>document.getElementById(id);let current={},applicationUrl='',working=false,reconnecting=false,verifying=false,refreshing=false,activityClock=null;
let applyNeedsReview=false,reviewedApply=null,submittedApply=null,applyAttempt=null,shownRejection=null;
const signInPhases=['awaiting_sign_in','awaiting_restore_sign_in','awaiting_repair_sign_in'];
let signInReady=false,legacySignIn=false,signInRevision=0;
// This view observes the existing request and the helper's last saved state.
// It never sends an action, advances a phase or starts another status timer.
const installSteps=['Upload package','Validate package','Review and apply','Stop and check saved work',
  'Create cold backup','Verify restored copy','Install and start NCT','Check retained evidence',
  'Verify existing account','Restart and check readiness'];
const completionKeys=['upload','validate','apply','stop','backup','verify_backup','install','evidence','account','restart'];
const installPhases={validated:2,fence_intent:3,backup_verified:6,replace_intent:6,candidate_created:6,
  candidate_start_intent:6,awaiting_sign_in:8,release_intent:9,complete:10};
const workSteps={stop:3,saved_data:3,inventory:3,backup_create:4,backup_hash:5,backup_extract:5,
  backup_compare:5,install:6,start:6,evidence:7,account:8,final_restart:9};
let refreshAfterTransfer=false,transfer=null,markedControl=null,lastList='',uploadNote='',errorStep='';
let uploadFailure='',selection=null,previousReceipt=null,recoveredPlan=null,stagingBlocked=false;
let verifyingCopiesSince=null;
function statusKey(op=current){return JSON.stringify([op.id,op.phase,op.plan_digest])}
function pendingPackage(){
  if(selection?.key!==statusKey())return null;
  return selection.name;
}
function showSelection(){
  const name=pendingPackage();
  $('pendingReview').hidden=!name;
  $('savedReview').hidden=!!name;
  if(name){
    $('pendingReview').textContent=name+' selected. Upload and validate it to review the release.';
    $('apply').disabled=true;
    message('Package selected. Validation has not started.');
  }else{
    $('apply').disabled=!canApply();
    message(operationStatusText('Recovery workspace ready.'));
  }
}
$('package').onchange=()=>{
  if(working||transfer||previousReceipt||!['idle','complete','restored','validated'].includes(current.phase))return;
  const file=$('package').files[0];
  selection=file?{key:statusKey(),name:file.name}:null;
  if(file)$('uploadStatus').textContent='';
  showSelection();
  updateTracker();
};
function measuredWork(value){
  return Number.isSafeInteger(value.completed)&&Number.isSafeInteger(value.total)&&
    value.completed>=0&&value.total>0&&value.completed<=value.total&&['bytes','files'].includes(value.unit);
}
function isSetup(){
  return current.kind==='enable_console'||current.completion_kind==='console_enable'||current.verification_mode==='fresh_normal_sign_in';
}
function completedLabel(){
  if(current.phase==='restored')return 'Recovery complete';
  if(isSetup())return 'Console setup complete';
  if(current.kind==='repair'||current.completion_kind==='work_repair')return 'Unfinished-work repair complete';
  return current.completion_kind==='update'?'Update complete':'Operation complete';
}
function trackerModel(){
  const phase=current.phase,activity=current.activity||{};
  if(reconnecting)return {kind:'issue',label:'Connection lost',text:'The last known status may be out of date.',
    next:'Waiting for fresh status. Retrying checks status only.',target:'retryStatus',jump:'Go to Retry connection'};
  if(transfer)return {steps:installSteps,index:transfer.sent?1:0,kind:'active',label:'Working',
    text:(transfer.sent?'Validating ':'Uploading ')+transfer.name,
    next:transfer.sent?'Review the proposed release when validation finishes.':'Recovery will validate the package next.',
    measurement:transfer.sent?null:transfer};
  const selectedName=pendingPackage();
  if(selectedName)return {steps:installSteps,index:0,kind:'input',label:'Your turn',
    text:selectedName+' selected.',next:'Choose Upload and validate package to continue.',
    target:'upload',jump:'Go to upload'};
  if(!$('pendingReview').hidden)return {kind:'wait',label:'Waiting for status',
    text:$('pendingReview').textContent,next:'Wait for a fresh status before reviewing the release.'};
  if(uploadFailure&&phase==='validated'&&current.build_id&&canApply()&&!applyNeedsReview){
    return {kind:'issue',label:'Review the saved release',text:uploadFailure,
      next:'Apply currently targets '+current.build_id+'. Check the release and commit below before continuing.',
      target:'applyFeedback',jump:'Review saved release'};
  }
  if(pendingSignInReceipt&&current.id===pendingSignInReceipt.id&&
     !['failed','interrupted'].includes(phase))
    return {kind:'wait',label:'Checking sign-in result',text:$('signInResult').textContent,
      next:'Keep Recovery open. Do not apply the update again.'};
  if(errorStep===statusKey()&&!$('actionError').hidden&&$('actionError').textContent)return {kind:'issue',label:'Action needs attention',
    text:$('actionError').textContent,next:'Review the action message and saved status before trying again.',
    target:'actionError',jump:'Read action message'};
  if(['failed','interrupted'].includes(phase))return {kind:'issue',label:'Needs attention',
    text:current.detail||'Recovery stopped before completion.',next:'Review diagnostics before recovery. '+recoveryText(),
    target:'diagnosticHeading',jump:'Go to diagnostics'};
  if(phase==='idle')return {steps:installSteps,index:0,kind:'input',label:'Your turn',
    text:'Choose an offline update package.',next:'Select the trusted .tar.gz file, then upload it for validation.',
    target:'package',jump:'Go to package chooser'};
  if(phase==='validated'){
    const pending=!!submittedApply;
    if(applyNeedsReview)return {kind:'issue',label:'Review required',text:$('applyFeedback').textContent,
      next:'Check the saved release and request status.',target:'applyFeedback',jump:'Read request status'};
    if(pending)return {steps:installSteps,index:2,kind:'wait',label:'Waiting for confirmation',
      text:'Waiting for the first saved installation step.',next:'Keep this page open. Do not submit again.'};
    if(!canApply())return {kind:'wait',label:'Waiting for a plan',text:operationStatusText('No applicable update plan is available.')};
    return {steps:installSteps,index:2,kind:'input',label:'Your turn',text:'Package validated. Review the release.',
      next:'Check the release and any waiting work below before Apply. Keep the Nmap pause in place. NCT will stop for the backup.',target:'apply',jump:'Go to Apply validated update'};
  }
  if(phase==='repair_review')return {kind:'input',label:'Your turn',text:'Review unfinished work.',
    next:'Read the repair plan and blockers before choosing an action.',target:'repairSummary',jump:'Go to repair plan'};
  if(phase==='awaiting_compatible_recovery')return {kind:'input',label:'Your turn',
    text:'Review the checked recovery version.',target:'resumeCompatible',jump:'Go to recovery review'};
  if(['complete','restored'].includes(phase))return {kind:'done',label:completedLabel(),
    text:operationStatusText('Operation finished.'),steps:completedLabel()==='Update complete'&&current.backup_verified&&current.evidence_verified&&current.controller_sign_in_verified?installSteps:[],index:installSteps.length,
    target:'return',jump:'Go to Return to NCT'};
  // A restore or repair may share the backup, sign-in and restart phases.
  // Show its reported activity without asserting that an update took place.
  const isInstall=!isSetup()&&current.kind!=='repair'&&(!current.completion_kind||current.completion_kind==='update')&&
    Object.hasOwn(installPhases,phase)&&!!current.build_commit;
  const index=activity.active&&Object.hasOwn(workSteps,activity.step)?workSteps[activity.step]:installPhases[phase];
  const path=isInstall?{steps:installSteps,index}:{};
  if(awaitingSignIn()&&!verifying){
    if(!canVerify())return {kind:'wait',label:'Finishing checks',text:signInWaitText(),next:signInWaitText()};
    return {...path,kind:'input',label:'Your turn',text:'Verify an existing NCT account.',
      target:!$('username').value?'username':!$('password').value?'password':'verifyButton',jump:'Go to sign-in'};
  }
  const active=activity.active===true;
  const fallback=verifying?'Checking sign-in and final readiness…':isInstall?installSteps[index]:current.detail;
  return {...path,kind:active||verifying?'active':'wait',label:active||verifying?'Working':'Waiting for status',
    text:active&&activity.label?activity.label:fallback||'Waiting for a saved checkpoint.',
    measurement:active?activity:null,
    next:isInstall&&installSteps[index+1]?'Next · '+installSteps[index+1]+'. Keep this workspace open.':undefined};
}
function staleWork(){
  if(!activityClock||activityClock.activity.active!==true)return false;
  const {server,client,activity}=activityClock;
  return Number.isFinite(activity.updated_at)&&server+(Date.now()-client)/1000-activity.updated_at>=30;
}
function write(id,value){if($(id).textContent!==value)$(id).textContent=value}
function updateTracker(){
  if($('workspace').hidden)return;
  const model=trackerModel();
  const showStaging=stagingBlocked&&(model.kind==='done'||current.phase==='idle'&&model.kind==='input');
  $('goToArchive').hidden=!showStaging||!recoveredPlan||!!verifyingCopiesSince;
  if(showStaging)model.next=verifyingCopiesSince?'Checking installer checksums. Please wait.':
    recoveredPlan?'Staging full. Choose Archive recovered duplicates before uploading again.':
    'Staging full. Ask the host administrator to review the staged installers.';
  if(verifyingCopiesSince||showStaging&&current.phase==='idle')model.target=null;
  if(model.kind==='active'&&!transfer&&staleWork()){
    model.label='No recent progress report';
    model.next='The last check may still be running. Check the connection and last work update below before taking action. Do not start another update.';
    model.kind='wait';
  }
  const {kind,index,steps=[],measurement}=model;

  write('trackTitle',steps.length?'Update checklist':'Recovery status');
  $('phaseBadge').className='flow-mark flow-'+kind;
  write('phaseBadge',model.label);
  write('currentStep',model.text);
  if(model.next)write('nextAction',model.next);
  // Only saved timestamps for this operation. A replacement upload may
  // still be waiting for the helper to retire the preceding receipt.
  const saved=transfer||selection||previousReceipt?{}:current.checklist_completed_at||{};
  const times=steps.map((_,i)=>{
    const at=saved[completionKeys[i]];
    return i<index&&Number.isFinite(at)&&at>0&&at<=8640000000000?at:null;
  });
  const key=JSON.stringify([index,kind,model.label,steps,times]);
  if(key!==lastList){
    lastList=key;
    const list=$('trackList');list.replaceChildren();list.hidden=!steps.length;
    $('trackTimeNote').hidden=!times.some(Boolean);
    steps.forEach((step,i)=>{
      const row=document.createElement('li'),mode=i<index?'done':i===index?kind:'future';
      row.className='flow-mark flow-'+mode;
      let label=(i<index?'Completed':i===index?model.label:'Upcoming')+' · '+step;
      if(times[i]){
        const date=new Date(times[i]*1000),stamp=document.createElement('time'),text=document.createElement('span');
        stamp.dateTime=date.toISOString();
        stamp.textContent=date.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'medium'});
        text.textContent=step;
        text.append(stamp);
        row.append(text);
        label+=' · Last completed '+stamp.textContent+' local time';
      }else row.textContent=step;
      row.setAttribute('aria-label',label);
      if(i===index)row.setAttribute('aria-current','step');
      list.append(row);
    });
  }
  const measurable=measurement&&measuredWork(measurement);
  $('trackMeter').hidden=!measurable;
  if(measurable){
    const pct=Math.floor(measurement.completed/measurement.total*100);
    $('stepPercent').value=pct;
    write('measureName',transfer?'Upload':measurement.unit==='files'?'Files checked':'This step');
    write('percentLabel',pct+'%');
  }else{$('stepPercent').removeAttribute('value');write('percentLabel','')}
  if(!transfer&&!measurement)write('checkpoint','');
  if(markedControl&&markedControl!==model.target)$(markedControl).classList.remove('flow-target');
  markedControl=model.target||null;
  $('goToStep').hidden=!markedControl;
  if(markedControl){
    if(kind!=='done')$(markedControl).classList.add('flow-target');
    write('goToStep',model.jump);
  }
}
$('username').oninput=$('password').oninput=()=>{if(canVerify())updateTracker()};
$('goToArchive').onclick=()=>$('archiveRecovered').focus();
$('goToStep').onclick=()=>{
  if(!markedControl)return;
  const field=$(markedControl);
  if(markedControl==='diagnosticHeading')field.closest('details').open=true;
  field.scrollIntoView({block:'center'});
  field.focus({preventScroll:true});
};
function awaitingSignIn(){return signInPhases.includes(current.phase)}
function canVerify(){return signInReady&&!reconnecting&&!verifying}
function renderSignIn(){
  $('verifySection').hidden=!verifying&&!canVerify();
  $('verifyButton').disabled=!canVerify();
  $('return').disabled=verifying||!!pendingSignInReceipt;
  $('username').disabled=verifying;
  $('password').disabled=verifying;
}
function signInWaitText(){return 'Recovery is finishing its checks. Sign-in will appear when it’s ready.'}
function recoveryText(){if(current.recovery_guidance==='guard_review')return 'Stop here. Keep the NCT and Recovery retirement folders intact. Ask the host administrator to verify the original history before retrying.';return current.recovery_guidance==='original_reconciliation'?'Resume the original NCT installation. No backup will be swapped.':current.recovery_guidance==='backup_restore'?'Restore the verified pre-update backup. Evidence collected after that backup will be preserved separately.':'The saved history does not establish whether the replacement wrote data. Ask the host administrator to review recovery before continuing.'}
function updateActivityTimes(){
  if(verifyingCopiesSince){
    $('checkpoint').textContent=Math.floor((Date.now()-verifyingCopiesSince)/1000)+' s checking installers';
    return;
  }
  if(transfer){
    const elapsed=Math.floor((Date.now()-transfer.started)/1000);
    $('checkpoint').textContent=elapsed+' s in this step'+(transfer.sent?' · No validation total reported.':'');
    return;
  }
  if(!activityClock||reconnecting)return;
  const activity=activityClock.activity,now=activityClock.server+(Date.now()-activityClock.client)/1000;const age=Number.isFinite(activity.updated_at)?Math.max(0,Math.floor(now-activity.updated_at)):null,elapsed=Number.isFinite(activity.started_at)?Math.max(0,Math.floor(now-activity.started_at)):null;
  if(activity.active===true){
    const stale=age!==null&&age>=30;
    $('checkpoint').textContent=[elapsed!==null?elapsed+' s in this step':'',age!==null?'Last checkpoint '+age+' s ago':'No checkpoint time',stale?'No recent checkpoint. Check diagnostics if this continues.':''].filter(Boolean).join(' · ');
    if(stale&&$('phaseBadge').className==='flow-mark flow-active')updateTracker();
  }
  $('activityAge').textContent=(activity.active&&elapsed!==null?'Time in this step: '+elapsed+' seconds. ':'')+(age!==null?'Last work update '+age+' seconds ago.':'No work-update time reported by this helper.')+(activity.active===true&&age!==null&&age>=30?' Work has not reported a new checkpoint recently; keep this page open and review diagnostics if it continues.':'')+' A connected helper does not prove work is advancing.';}
function operationStatusText(fallback){
  if(!['complete','restored'].includes(current.phase))return current.detail||fallback;
  // The proposed release can be different from the build verified after restore.
  const id=typeof current.running_build_id==='string'?current.running_build_id.trim():'';
  const commit=current.running_build_commit;
  const revision=typeof commit==='string'&&/^[a-f0-9]{7,64}$/i.test(commit)?commit.slice(0,12):'';
  const build=id&&revision&&!id.includes(revision)?id+' ('+revision+')':id||revision||'Build not recorded';
  return 'Saved result · '+build+'. '+(current.detail||completedLabel()+'.');
}
function showActivity(state){const activity=current.activity||{},wait=awaitingSignIn()&&!signInReady&&!verifying,measured=measuredWork(activity);const liveStep=wait?signInWaitText():activity.active&&typeof activity.label==='string'?activity.label:operationStatusText('Choose an update package to begin.');$('reviewActivity').textContent=liveStep;const runtime=state.runtime;$('nctObservation').textContent=runtime&&runtime.available===true&&typeof runtime.running==='boolean'?(runtime.running?'NCT container is running; application readiness is checked separately.':'NCT container is stopped.'):'NCT container state is unavailable. This does not establish application health.';$('nextAction').textContent=verifying?'Wait here for sign-in verification and the final restart.':wait?signInWaitText():legacySignIn?'This Recovery helper reports the saved step only. If it is still finishing, wait for status and try again.':current.phase==='validated'?'Review the installed and proposed release, then choose Apply.':current.phase==='awaiting_sign_in'?'Enter an existing NCT account below to finish the update.':current.phase==='awaiting_compatible_recovery'?'Review and start the exact checked recovery version below. The older version remains stopped.':current.phase==='awaiting_restore_sign_in'?'Verify your existing account after recovery. '+recoveryText():['failed','interrupted'].includes(current.phase)?'Review diagnostics before recovery. '+recoveryText():['complete','restored'].includes(current.phase)?'For current health, return to NCT and open System Health & Storage. To start a new update, upload its package below.':current.phase==='repair_review'?'Review the affected records and blockers below. Apply only the reviewed repair, or resume without repair.':current.phase==='awaiting_repair_sign_in'?'Verify your existing NCT account to finish the reviewed repair.':current.phase==='idle'?'Choose the NCT update .tar.gz file.':'Keep this workspace open. Closing it does not cancel host work.';$('verifyHeading').textContent=current.phase==='awaiting_restore_sign_in'?(current.recovery_outcome&&current.recovery_outcome.backup_swapped===true?'3. Verify sign-in after backup restoration':current.recovery_outcome&&current.recovery_outcome.backup_swapped===false?'3. Verify sign-in after original installation recovery':'3. Verify sign-in after recovery'):'3. Verify sign-in and finish';const bar=$('activityProgress');bar.hidden=activity.active!==true;if(measured){bar.max=activity.total;bar.value=activity.completed}else bar.removeAttribute('value');$('activityMeasurement').textContent=activity.active?(measured?activity.completed.toLocaleString()+' of '+activity.total.toLocaleString()+' '+activity.unit+' processed for this step.':'This step has no measurable total; no percentage is estimated.'):current.backup_verified===true&&['backup_verified','replace_intent'].includes(current.phase)?'Backup verified. Waiting for the next installation update.':'No active work step reported.';$('activityAge').textContent=Number.isFinite(activity.updated_at)?'Last work update: '+new Date(activity.updated_at*1000).toLocaleString()+'. A connected helper does not prove work is advancing.':'No work-update time reported by this helper.';$('rollback').disabled=!canReviewRecovery();$('rollback').textContent=!canReviewRecovery()?'Recovery unavailable':current.recovery_action==='resume'?'Review original restart':'Review backup restore';$('connectionAge').textContent='Last helper response: '+new Date().toLocaleTimeString();activityClock={activity,server:Number.isFinite(state.observed_at)?state.observed_at:Date.now()/1000,client:Date.now()};updateActivityTimes()}
const fragment=new URLSearchParams(location.hash.slice(1)),handoff=fragment.get('handoff');history.replaceState(null,'',location.pathname);try{const serialized=fragment.get('palette')||sessionStorage.getItem('nct-recovery-palette')||'{}',palette=JSON.parse(serialized);for(const key of ['--bg','--panel','--line','--text','--muted','--blue'])if(typeof palette[key]==='string'&&palette[key].length<100&&CSS.supports('color',palette[key]))document.documentElement.style.setProperty(key,palette[key]);sessionStorage.setItem('nct-recovery-palette',serialized)}catch(_){}
async function api(route,body,method='POST'){const response=await fetch('/api'+route,{method,headers:{'Content-Type':'application/json','X-NCT-Recovery':'1'},...(method==='GET'?{}:{body:JSON.stringify(body||{})})});const value=await response.json();if(!response.ok){const error=Error(value.detail||'Recovery action failed');error.signInBusy=route==='/verify-sign-in'&&response.status===409&&value.detail==='Another recovery operation is already running';error.recoveryRejected=response.status>=400&&response.status<500&&typeof value?.detail==='string';error.accessRequired=route==='/status'&&value.access_required===true&&response.status===403;throw error}return value}
// A final restart may interrupt the sign-in response. Only a verified
// receipt for the same operation can resolve that particular warning.
let pendingSignInReceipt=null,confirmedSignIn=null;
function verifiedReceipt(operation,expected){
  return operation?.id===expected.id&&operation?.phase===expected.phase&&operation.controller_sign_in_verified===true;
}
function signInResult(text){
  if($('signInResult').textContent===text&&text)return;
  $('signInResult').hidden=!text;
  $('signInResult').textContent=text;
  if(text)$('signInResult').scrollIntoView?.({block:'nearest'});
}
function reconcileSignIn(state){
  const pending=pendingSignInReceipt;
  if(!pending)return;
  if(current.id!==pending.id||(awaitingSignIn()&&current.phase!==pending.start)){
    signInResult('Recovery is showing a different operation or sign-in step. Check the earlier result separately.');
  }else if(verifiedReceipt(current,pending)){
    signInResult('Recovery verified sign-in and completed the restart. Return to NCT to review the result.');
  }else if(['complete','restored'].includes(current.phase)){
    signInResult('The saved result does not confirm this sign-in. Check the operation history before continuing.');
  }else if(['interrupted','failed'].includes(current.phase)){
    signInResult('Recovery stopped before completion. Review diagnostics before continuing.');
  }else if(current.phase===pending.start&&state?.sign_in_ready===true){
    $('verifyFeedback').textContent='Recovery still needs sign-in. Enter your password and choose Verify sign-in again.';
    signInResult($('verifyFeedback').textContent);
  }else{
    signInResult(current.phase===pending.start&&state&&state.sign_in_ready===undefined?
      'This older helper cannot confirm readiness. Check the saved step and reopen Recovery if it still needs sign-in.':
      'The reply was interrupted. Checking the saved sign-in result. Do not apply the update again.');
    return;
  }
  pendingSignInReceipt=null;
}
function message(text){if($('status').textContent!==text)$('status').textContent=text}
async function action(work){
  if(working)return;
  working=true;
  if(!pendingSignInReceipt)signInResult('');
  $('actionError').hidden=true;
  $('actionError').textContent='';
  $('busy').hidden=false;
  try{await work()}catch(error){
    errorStep=statusKey();
    $('actionError').textContent=error.message;
    $('actionError').hidden=false;
    message(error.message);
  }finally{working=false;$('busy').hidden=true;updateTracker();updateActivityTimes()}
}
function render(state){if(!state||typeof state!=='object'||Array.isArray(state)||!state.operation||typeof state.operation!=='object'||Array.isArray(state.operation)||typeof state.operation.phase!=='string'||typeof state.application_url!=='string'||typeof state.actor!=='string')throw Error('Recovery helper returned an invalid status.');const summary=state.operation.repair_summary;if(summary!==undefined&&summary!==null&&(typeof summary!=='object'||Array.isArray(summary)||!Number.isInteger(summary.affected_count)||summary.affected_count<0||!Number.isInteger(summary.preserved_scan_queue)||summary.preserved_scan_queue<0||typeof summary.safe_to_apply!=='boolean'||!Array.isArray(summary.categories)||!Array.isArray(summary.blockers)||!summary.blockers.every(item=>typeof item==='string')||!summary.categories.every(group=>group&&typeof group.category==='string'&&Array.isArray(group.actions)&&group.actions.every(item=>item&&typeof item.action==='string'&&typeof item.record==='string'))))throw Error('Recovery helper returned an invalid repair summary.');const failure=state.operation.apply_failure;if(failure!==undefined&&(failure===null||typeof failure!=='object'||Array.isArray(failure)||typeof failure.phase!=='string'||typeof failure.detail!=='string'||!Number.isFinite(failure.recorded_at)))throw Error('Recovery helper returned an invalid saved update failure.');if(current.plan_digest!==state.operation.plan_digest){submittedApply=null;applyAttempt=null;shownRejection=null;applyFeedback('')}if(state.sign_in_ready!==undefined&&typeof state.sign_in_ready!=='boolean')throw Error('Recovery helper returned an invalid sign-in status.');
  if((pendingSignInReceipt||signInPhases.includes(state.operation.phase))&&
     (typeof state.operation.id!=='string'||!state.operation.id.trim()))
    throw Error('Recovery did not identify the operation. Waiting for fresh status.');
  if(current.id!==state.operation.id||current.phase!==state.operation.phase)$('password').value='';
  if(previousReceipt&&state.operation.phase==='validated')
    $('uploadStatus').textContent=uploadNote+' Package checked. Review the release and choose Apply to install it.';
  previousReceipt=null;
  if(!pendingSignInReceipt&&(current.id!==state.operation.id||
     (current.phase!==state.operation.phase&&signInPhases.includes(state.operation.phase)))){
    signInResult('');
    $('verifyFeedback').textContent='';
  }
  current=state.operation;
  reconcileSignIn(state);
  if(!pendingPackage())selection=null;
  legacySignIn=awaitingSignIn()&&state.sign_in_ready===undefined&&current.activity?.active!==true;
  const alreadyConfirmed=current.id===confirmedSignIn?.id&&current.phase===confirmedSignIn?.start;
  signInReady=!pendingSignInReceipt&&!alreadyConfirmed&&awaitingSignIn()&&(state.sign_in_ready===true||legacySignIn);
  $('updateFailure').hidden=!failure;
  $('updateFailure').textContent=failure?'Update stopped. '+failure.detail:'';
  showApplyRejection(current.apply_rejection);applicationUrl=state.application_url;$('workspace').hidden=false;$('access').hidden=true;const rows=[['Operator',state.actor],['Current saved step',awaitingSignIn()&&!signInReady&&!verifying?signInWaitText():current.activity&&current.activity.active&&typeof current.activity.label==='string'?current.activity.label:({idle:'Ready',validated:'Ready to apply',fence_intent:'Stopping NCT',backup_verified:'Backup verified',replace_intent:'Replacing NCT',candidate_created:'Starting the new version',awaiting_compatible_recovery:'Review checked recovery version',compatible_recovery_create_intent:'Creating checked recovery version',compatible_recovery_created:'Checked recovery version ready',compatible_recovery_start_intent:'Starting checked recovery version',awaiting_sign_in:'Verify your NCT sign-in',awaiting_restore_sign_in:'Verify sign-in after recovery',awaiting_repair_sign_in:'Verify NCT after repair',repair_review:'Review unfinished work',repair_intent:'Repairing unfinished work',repair_verified:'Repair verified',release_intent:'Finishing verification',complete:completedLabel(),failed:'Update failed — review recovery result',restored:({work_repair:'Unfinished-work repair complete',preview_cancel:'Preview closed without repair',backup_restore:'Saved backup restored',original_reconciliation:'Original installation resumed without a backup swap',original_restart_unknown_history:'Original installation resumed; earlier write history unknown'})[current.completion_kind]||'Recovery complete',interrupted:'Needs recovery review',restore_intent:'Recovering the original installation',restore_swap_intent:'Returning to the backup time'})[current.phase]||'Working'],['Installed to proposed release',(current.installed_build_id||'Installed release not reported')+' to '+(current.build_id||'No package validated')],['Commit',current.build_commit||'—'],['Last verified running build',current.running_build_id||'Not yet verified'],['Running build commit',current.running_build_commit||'Not yet verified'],...(failure?[['Update failure that started recovery',failure.detail+' · saved at '+new Date(failure.recorded_at*1000).toLocaleString()]]:[]),['Cold backup',current.backup_verified?'Verified · '+new Date(current.backup_at*1000).toLocaleString():current.activity&&current.activity.active&&current.activity.step==='backup_create'?'Creating — verification follows':current.backup_path||current.activity&&['backup_hash','backup_extract','backup_compare'].includes(current.activity.step)?'Awaiting independent verification':'No verified backup reported'],['Preserved post-backup data',current.quarantine_path||'No restore performed'],['Saved backup file',current.backup_path||'Not yet created'],['Retained evidence',current.evidence_verified?'Verified':'Not yet checked'],['Existing-account sign-in',current.controller_sign_in_verified?'Verified':'Not yet checked']];$('checks').replaceChildren();for(const [key,value] of rows){const row=document.createElement('tr');for(const text of [key,value]){const cell=document.createElement('td');cell.textContent=text;row.append(cell)}$('checks').append(row)}$('detail').textContent=operationStatusText(current.phase==='idle'?'Upload a package to begin.':'Checking the current operation.');$('apply').disabled=!canApply();renderSignIn();$('busy').hidden=!working&&['idle','validated','complete','restored','failed','interrupted','awaiting_sign_in','awaiting_compatible_recovery','awaiting_restore_sign_in','awaiting_repair_sign_in'].includes(current.phase);showActivity(state);
  if(current.phase!=='validated'&&$('uploadStatus').textContent.includes('Package checked.'))$('uploadStatus').textContent=uploadNote;
  if(current.phase!=='validated'&&submittedApply)applyFeedback('');
  if(uploadFailure&&current.phase==='validated'&&current.build_id&&canApply()&&!applyNeedsReview)
    applyFeedback('The upload did not confirm a new release. Apply currently targets '+current.build_id+'.');
  if(current.activity?.active||awaitingSignIn())$('detail').textContent=$('reviewActivity').textContent;
  if(pendingPackage())return showSelection();
  $('pendingReview').hidden=true;
  $('savedReview').hidden=false;
  message(current.activity?.active||awaitingSignIn()?$('reviewActivity').textContent:operationStatusText('Recovery workspace ready.'))}
function renderStaging(staging){
  recoveredPlan=staging?.recovered_plan||null;
  stagingBlocked=staging?.available_bytes===0;
  $('stagingControls').hidden=!staging;
  if(!staging)return;
  $('stagingStatus').textContent=staging.used+' of '+staging.limit+' upload slots in use. '+(staging.archivable
    ? staging.archivable+' older completed '+(staging.archivable===1?'upload is':'uploads are')+' available to archive.'
    : 'No older completed uploads are available.');
  if(recoveredPlan){
    $('stagingStatus').textContent+=' Recovered uploads to check for duplicates: '+staging.recovered_candidates+'. Select Archive recovered duplicates to verify and move exact matches.';
  }else if(stagingBlocked){
    $('stagingStatus').textContent+=' Another upload needs more staging space. Ask the host administrator to review staged files.';
  }
  $('archiveRecovered').hidden=$('archiveRecovered').disabled=!recoveredPlan;
  $('archiveCompleted').disabled=!staging.can_archive;
  $('reviewArchivedUploads').hidden=typeof staging.can_review_archived_uploads!=='boolean';
  $('reviewArchivedUploads').disabled=staging.can_review_archived_uploads!==true;
}
function archivedText(count){
  return count===1?'Archived 1 completed upload and freed 1 slot.':'Archived '+count+' completed uploads and freed '+count+' slots.';
}
async function refresh(){if(refreshing)return;refreshing=true;const revision=signInRevision;try{const state=await api('/status',null,'GET');if(revision!==signInRevision||transfer)return;
  // A status response can still refer to the prior receipt after the POST.
  // Keep the review closed and retry status only, without another upload.
  if(previousReceipt&&state?.operation&&statusKey(state.operation)===previousReceipt){
    $('pendingReview').textContent='Waiting for Recovery to report the new release. The last response was for the previous operation.';
    message('Upload received. Waiting for current release details.');
    return;
  }
  render(state);renderStaging(state.staging);reconnecting=false;renderSignIn();$('workspaceControls').disabled=false;$('connectionStatus').hidden=true;$('retryStatus').hidden=true;const canUpload=['idle','validated','complete','restored','failed'].includes(current.phase);$('upload').disabled=!canUpload||stagingBlocked;$('package').disabled=!canUpload||stagingBlocked;$('repairSection').hidden=current.phase!=='repair_review';$('compatibleRecoverySection').hidden=!['awaiting_compatible_recovery','compatible_recovery_create_intent','compatible_recovery_created','compatible_recovery_start_intent'].includes(current.phase);if(current.repair_summary){const summary=current.repair_summary,lines=[`Work records needing repair: ${summary.affected_count}`,`Valid waiting scans preserved: ${summary.preserved_scan_queue}`,`Can apply: ${summary.safe_to_apply?'Yes':'Blocked'}`,...(summary.blockers||[])];for(const group of summary.categories||[]){lines.push('',group.category.replaceAll('_',' ')+':');for(const item of group.actions)lines.push('  '+item.record+' · '+item.action.replaceAll('_',' '))}$('repairSummary').textContent=lines.join('\n');$('applyRepair').disabled=!summary.safe_to_apply||!summary.affected_count}if(current.phase==='repair_review'){$('busy').hidden=true;message('Review the unfinished-work plan. NCT remains stopped.')}}catch(error){if(transfer||revision!==signInRevision)return;$('workspaceControls').disabled=true;$('busy').hidden=true;if(error.accessRequired){reconnecting=false;$('workspace').hidden=true;$('access').hidden=false;$('connectionStatus').hidden=true;$('retryStatus').hidden=true;message('Recovery access has expired or is missing. Reopen from NCT, or use a fresh host recovery code.')}else{reconnecting=true;$('access').hidden=true;$('connectionStatus').hidden=false;$('retryStatus').hidden=false;$('connectionStatus').textContent='Recovery status is unavailable. Last checked information is shown with actions disabled. Retrying does not repeat an update or recovery action. '+error.message;message('Waiting for a fresh recovery status.')}renderSignIn();}finally{
  refreshing=false;
  if(refreshAfterTransfer){refreshAfterTransfer=false;await refresh()}
  else{updateTracker();updateActivityTimes()}
}}
async function exchange(code){try{await api('/exchange',{code});$('code').value='';await refresh()}catch(error){await refresh();throw error}}
$('retryStatus').onclick=()=>{if(!working)refresh()};
$('accessForm').onsubmit=event=>{event.preventDefault();action(()=>exchange($('code').value))};
$('uploadForm').onsubmit=event=>{
  event.preventDefault();
  return action(async()=>{
    const file=$('package').files[0];
    if(!file)throw Error('Choose an NCT update package');
    signInRevision++;
    uploadNote='';
    uploadFailure='';
    selection=null;
    transfer={started:Date.now(),sent:false,name:file.name||'the selected package'};
    $('workspaceControls').disabled=true;
    $('package').disabled=$('upload').disabled=$('apply').disabled=true;
    // A receipt belongs to the last saved operation until a fresh status arrives.
    $('savedReview').hidden=true;
    $('pendingReview').hidden=false;
    $('pendingReview').textContent='Uploading '+transfer.name+'. Review will be available after validation.';
    $('uploadStatus').textContent='Uploading and validating. NCT continues running.';
    message('Uploading the selected update package');
    updateTracker();updateActivityTimes();
    try{
      const result=await new Promise((resolve,reject)=>{
        const request=new XMLHttpRequest();
        const attempt=transfer;
        request.open('POST','/api/upload');
        request.setRequestHeader('X-NCT-Recovery','1');
        request.upload.onload=()=>{
          if(transfer!==attempt||attempt.sent)return;
          transfer={started:Date.now(),sent:true,name:attempt.name};
          $('uploadStatus').textContent='Upload sent — checking the package';
          $('pendingReview').textContent='Validating '+transfer.name+'. The release details will appear here.';
          message('Checking the uploaded package');
          updateTracker();updateActivityTimes();
        };
        request.upload.onprogress=event=>{
          if(transfer!==attempt||attempt.sent||!event.lengthComputable)return;
          Object.assign(transfer,{completed:event.loaded,total:event.total,unit:'bytes'});
          if(!measuredWork(transfer))return updateTracker();
          if(event.loaded===event.total)return request.upload.onload();
          updateTracker();
          $('uploadStatus').textContent='Upload '+$('percentLabel').textContent+' · validation follows';
        };
        request.onload=()=>{
          try{
            const value=JSON.parse(request.responseText);
            if(request.status>=400)throw Error(value.detail);
            resolve(value);
          }catch(error){reject(error)}
        };
        request.onerror=()=>reject(Error('Upload interrupted. Reopen recovery workspace to inspect status.'));
        request.send(file);
      });
      previousReceipt=statusKey();
      uploadNote=result.archived_uploads?archivedText(result.archived_uploads):'';
      $('uploadStatus').textContent=uploadNote+' Waiting for a matching release before review.';
    }catch(error){
      uploadFailure='Upload or validation failed: '+error.message;
      $('uploadStatus').textContent=uploadFailure;
      $('package').value='';
      throw Error('Could not confirm the new upload. '+error.message);
    }finally{
      transfer=null;
      if(!uploadFailure)message('Upload received. Waiting for current release details.');
      $('pendingReview').textContent='Waiting for Recovery to confirm the saved release.';
      if(refreshing)refreshAfterTransfer=true;
      else await refresh();
    }
  });
};
function archiveUploads(plan){return action(async()=>{
  $(plan?'archiveRecovered':'archiveCompleted').disabled=true;
  $('archiveStatus').textContent=plan?'Checking installer checksums before archiving…':'Archiving completed uploads…';
  if(plan){verifyingCopiesSince=Date.now();updateTracker();updateActivityTimes()}
  try{
    const {archived_uploads: count}=plan?await api('/archive-recovered-uploads',{plan_digest:plan}):await api('/archive-completed-updates');
    if(!Number.isSafeInteger(count)||count<0)throw Error('Recovery returned an invalid archive result.');
    $('archiveStatus').textContent=plan?'Verified and archived '+count+' recovered '+(count===1?'duplicate. Freed 1 slot.':'duplicates. Freed '+count+' slots.'):
      count?archivedText(count):'No completed uploads were available to archive.';
  }catch(error){
    $('archiveStatus').textContent='Check the staging slots before retrying. '+error.message;
    throw error;
  }finally{
    verifyingCopiesSince=null;
    await refresh();
    if(plan)$('archiveStatus').focus();
  }
})}
$('archiveCompleted').onclick=()=>archiveUploads(null);
$('archiveRecovered').onclick=()=>recoveredPlan&&archiveUploads(recoveredPlan);
function archiveSize(bytes){
  if(bytes<1024)return bytes.toLocaleString()+' bytes';
  const units=['KiB','MiB','GiB','TiB'];
  const index=Math.min(units.length,Math.floor(Math.log(bytes)/Math.log(1024)))-1;
  return (bytes/1024**(index+1)).toLocaleString(undefined,{maximumFractionDigits:1})+' '+units[index];
}
let deletionPlan=null;
$('cleanupGuideLink').onclick=()=>{$('operatorGuide').open=true;};
$('reviewArchivedUploads').onclick=()=>action(async()=>{
  $('deleteStatus').textContent='Checking archived uploads…';
  try{
    const plan=await api('/archived-uploads',null,'GET');
    if(!Number.isSafeInteger(plan?.count)||plan.count<0||!Number.isSafeInteger(plan.bytes)||plan.bytes<0||!/^[0-9a-f]{64}$/.test(plan.plan_digest))throw Error('Recovery returned an invalid archive list.');
    if(!plan.count){$('deleteStatus').textContent='No archived uploads are available to delete.';return}
    deletionPlan=plan;
    $('deleteArchiveSummary').textContent=plan.count+' archived '+(plan.count===1?'upload':'uploads')+' · '+archiveSize(plan.bytes);
    $('deleteStatus').textContent='';
    $('deleteArchiveDialog').returnValue='cancel';
    $('deleteArchiveDialog').showModal();
  }catch(error){
    $('deleteStatus').textContent='Could not review archived uploads. '+error.message;
    throw error;
  }
});
$('deleteArchiveDialog').onclose=()=>{
  const plan=deletionPlan;
  deletionPlan=null;
  if(!plan)return;
  if($('deleteArchiveDialog').returnValue!=='delete'){
    $('deleteStatus').textContent='Cancelled. Archived uploads were kept.';
    return;
  }
  return action(async()=>{
    $('deleteStatus').textContent='Deleting confirmed archived uploads…';
    try{
      const result=await api('/delete-archived-uploads',{plan_digest:plan.plan_digest,confirm:'DELETE ARCHIVED UPLOADS'});
      if(result.deleted_uploads!==plan.count||result.deleted_bytes!==plan.bytes)throw Error('Recovery returned an incomplete deletion result.');
      $('deleteStatus').textContent='Deleted '+plan.count+' archived '+(plan.count===1?'upload':'uploads')+' · '+archiveSize(plan.bytes)+'.';
    }catch(error){
      $('deleteStatus').textContent='Review the current archive before retrying. '+error.message;
      throw error;
    }finally{
      await refresh();
    }
  });
};
function canApply(){
  return current.phase==='validated'&&!!current.plan_digest&&submittedApply!==current.plan_digest;
}
function applyFeedback(text,needsReview=false){
  applyNeedsReview=needsReview;
  const feedback=$('applyFeedback');
  if(feedback.textContent!==text)feedback.textContent=text;
}
function showApplyRejection(rejected){
  if(!rejected||typeof rejected.attempt!=='string'||typeof rejected.detail!=='string')return;
  if(shownRejection===rejected.attempt||(submittedApply&&applyAttempt&&applyAttempt!==rejected.attempt))return;
  const uncertain=submittedApply&&applyAttempt===null;
  shownRejection=rejected.attempt;
  if(uncertain){
    applyFeedback('Recovery recorded a refusal before installation. '+rejected.detail+' Reopen the workspace to check the latest status before trying again.',true);
  }else{
    submittedApply=null;
    applyAttempt=null;
    applyFeedback('Recovery stopped before installation. '+rejected.detail,true);
  }
}
$('apply').onclick=()=>{
  const dialog=$('applyDialog');
  if(working||$('workspaceControls').disabled||dialog.open||!canApply())return;
  reviewedApply={digest:current.plan_digest,build:current.build_id};
  $('applyRelease').textContent='Install '+reviewedApply.build+'?';
  dialog.returnValue='cancel';
  dialog.showModal();
};
$('applyDialog').onclose=()=>{
  const plan=reviewedApply;
  reviewedApply=null;
  if(!plan||$('applyDialog').returnValue!=='apply')return;
  if(working||$('workspaceControls').disabled||!canApply()||plan.digest!==current.plan_digest||plan.build!==current.build_id){
    applyFeedback('The reviewed update is no longer ready to apply. Check the current release and try again.',true);
    return;
  }
  applyNeedsReview=false;
  uploadFailure='';
  submittedApply=plan.digest;
  $('uploadStatus').textContent=uploadNote;
  updateTracker();
  $('apply').disabled=true;
  return action(async()=>{
    applyFeedback('Sending the update request…');
    try{
      const result=await api('/apply',{plan_digest:plan.digest});
      if(result?.accepted!==true&&!(result?.plan_digest===plan.digest&&typeof result.phase==='string'&&result.phase!=='validated')){
        throw Error('Missing update acknowledgement');
      }
      applyAttempt=typeof result.attempt==='string'?result.attempt:null;
      applyFeedback('Recovery accepted the request. Watch the current step for saved progress.');
    }catch(error){
      if(error.recoveryRejected){
        submittedApply=null;
        applyFeedback('Recovery declined the request. '+error.message,true);
      }else{
        applyFeedback('Could not confirm receipt of the update request. Check the current step before retrying. Recovery will keep checking status.',true);
      }
    }
    await refresh();
  });
};
$('resumeCompatible').onclick=()=>action(async()=>{if(!confirm('Start the exact checked recovery version against the verified restored backup? The older version remains stopped.'))return;await api('/resume-compatible',{confirm:'START COMPATIBLE RECOVERY'});await refresh()});
function canReviewRecovery(){
  return !!current.recovery_revision&&['restore','resume'].includes(current.recovery_action);
}
let reviewedRecovery=null;
$('reviewConfirmed').onchange=()=>{$('confirmRecovery').disabled=!$('reviewConfirmed').checked};
$('rollback').onclick=()=>{
  const dialog=$('recoveryDialog');
  if(dialog.open||working||reconnecting||$('workspaceControls').disabled||!canReviewRecovery())return;
  const restore=current.recovery_action==='restore';
  const guard=current.recovery_guidance==='guard_review';
  const review=guard||!['backup_restore','original_reconciliation'].includes(current.recovery_guidance);
  reviewedRecovery={revision:current.recovery_revision,action:current.recovery_action,review};
  const time=Number.isFinite(current.backup_at)?new Date(current.backup_at*1000).toLocaleString():'time unavailable';
  write('recoveryHeading',restore?'Restore the saved backup?':'Restart the original NCT installation?');
  write('recoveryPlan','Operation '+current.id+' · Original release '+(current.installed_build_id||'unknown')+(restore?' · Backup '+time:''));
  write('recoveryImpact',restore?'NCT may stop. Restoring returns data to the backup time and keeps later evidence separately. Compatible releases can keep approved limits and exceptions. Check active limits and the separate Nmap pause before resuming scans.':'NCT may stop. Recovery resumes the original installation without replacing data with a backup.');
  $('reviewRequired').hidden=!review;
  write('reviewReason',guard?'The host administrator verified the original retirement history.':'Earlier writes are unknown. I exported diagnostics and the host administrator reviewed recovery.');
  $('reviewConfirmed').checked=false;
  $('confirmRecovery').disabled=review;
  write('confirmRecovery',restore?'Restore backup':'Restart original NCT');
  dialog.returnValue='cancel';
  dialog.showModal();
};
$('recoveryDialog').onclose=()=>{
  const plan=reviewedRecovery;
  reviewedRecovery=null;
  if(!plan||$('recoveryDialog').returnValue!=='recover'||(plan.review&&!$('reviewConfirmed').checked))return;
  return action(async()=>{
    if(reconnecting||$('workspaceControls').disabled||plan.action!==current.recovery_action||plan.revision!==current.recovery_revision)
      throw Error('Recovery changed. Refresh status and review the current operation before continuing.');
    await api('/rollback',{confirm:'RECOVER REVIEWED',recovery_action:plan.action,recovery_revision:plan.revision});
    await refresh();
  });
};
$('prepareRepair').onclick=()=>action(async()=>{if(!confirm('Stop NCT and make a verified cold backup to review unfinished work? NCT stays stopped until you apply the repair or resume without changes.'))return;await api('/prepare-repair');await refresh()});
$('applyRepair').onclick=()=>action(async()=>{if(!confirm('Apply this exact unfinished-work repair? Completed evidence and valid waiting scans are preserved. Collection remains paused for review.'))return;await api('/apply-repair',{plan_digest:current.plan_digest});await refresh()});
$('cancelRepair').onclick=()=>action(async()=>{if(!confirm('Resume NCT without repair? Its existing queues and automation may start again.'))return;await api('/cancel-repair',{confirm:'RESUME'});await refresh()});
$('verifyForm').onsubmit=event=>{
  event.preventDefault();
  if(!canVerify()||working)return;
  return action(async()=>{
    verifying=true;
    signInRevision++;
    const {id:operationId,phase}=current;
    const expected={id:operationId,start:phase,phase:phase==='awaiting_restore_sign_in'?'restored':'complete'};
    const returnUrl=applicationUrl;
    const password=$('password').value;
    $('password').value='';
    renderSignIn();updateTracker();
    $('verifyButton').textContent='Checking sign-in…';
    $('verifyProgress').hidden=false;
    $('verifyFeedback').textContent='Checking sign-in and finishing NCT’s restart. Please wait—you will return to NCT automatically. The password field has been cleared after submission.';
    let confirmed=false;
    try{
      const operation={operation_id:operationId,phase};
      const verified=await api('/verify-sign-in',{username:$('username').value,password,...operation});
      if(!returnUrl||verified?.url!==returnUrl||!verifiedReceipt(verified.operation,expected))
        throw Error('Recovery returned an incomplete sign-in result.');
      confirmed=true;
      confirmedSignIn=expected;
      signInRevision++;
      signInReady=false;
      $('verifyFeedback').textContent='Sign-in and final restart verified. Returning to NCT…';
      await api('/close');
      location.assign(verified.url);
    }catch(error){
      if(error.signInBusy){
        signInRevision++;
        signInReady=false;
        if(current.id===operationId&&current.phase===phase)$('password').value=password;
        $('verifyFeedback').textContent='Recovery was still finishing its checks. Choose Verify sign-in again when it becomes available.';
        await refresh();
        return;
      }
      if(!confirmed&&!error.recoveryRejected){
        // Drop in-flight status reads. A new ready observation is required
        // for another attempt. A verified terminal poll may already be here.
        signInRevision++;
        signInReady=false;
        pendingSignInReceipt=expected;
        reconcileSignIn();
        $('verifyFeedback').textContent=$('signInResult').textContent;
        return;
      }
      $('verifyFeedback').textContent=(confirmed?'Sign-in and final restart passed, but returning to NCT could not be completed. Reopen NCT to check the result; do not apply the update again. ':'Sign-in completion could not be confirmed. Check the current recovery status before trying again. ')+error.message;
      if(confirmed)signInResult($('verifyFeedback').textContent);
      throw Error($('verifyFeedback').textContent);
    }finally{
      verifying=false;
      $('verifyProgress').hidden=true;
      $('verifyButton').textContent='Verify sign-in';
      renderSignIn();
    }
  });
};
document.querySelectorAll('[data-action]').forEach(button=>button.onclick=()=>action(async()=>{const name=button.dataset.action;if(['stop','restart'].includes(name)&&!confirm(name+' the configured NCT instance?'))return;$('diagnostic').textContent=JSON.stringify(await api('/'+name,{},name==='diagnose'?'GET':'POST'),null,2);await refresh()}));
$('export').onclick=()=>action(async()=>{const value=await api('/diagnose',null,'GET'),url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'})),link=document.createElement('a');link.href=url;link.download='nct-recovery-summary.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000)});
$('return').onclick=()=>action(async()=>{const value=await api('/close');location.assign(value.url)});
if(handoff)action(()=>exchange(handoff));else refresh();setInterval(()=>{updateActivityTimes();if(document.visibilityState!=='hidden'&&(!working||verifying)&&(!$('workspace').hidden||reconnecting))refresh()},3000);
</script></body></html>''')

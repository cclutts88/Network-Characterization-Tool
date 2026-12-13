"""Shared status markers. Safe to embed in the standalone, offline console."""

PROGRESS_CSS = r"""
.flow-mark{display:inline-flex;align-items:baseline;gap:.55em;font-weight:650;line-height:1.45}
.flow-mark::before{display:inline-block;flex:none;width:1.15em;text-align:center;content:"○"}
.flow-done::before{content:"✓"}
.flow-active,.flow-input,.flow-done::before{color:var(--blue,var(--accent))}
.flow-active::before{content:"";width:.85em;height:.85em;border:.14em solid currentColor;
  border-right-color:transparent;border-radius:50%;animation:flow-spin 1.2s linear infinite}
.flow-input::before{content:"➜"}
.flow-wait::before{content:"Ⅱ"}
.flow-issue::before{content:"!";border:1px solid;border-radius:50%;line-height:1.15}
.flow-issue{color:var(--text);text-decoration:underline dotted;text-underline-offset:.24em}
.flow-target{outline:2px solid var(--blue,var(--accent));outline-offset:4px;scroll-margin:6rem}
.flow-target:focus-visible{outline:4px double var(--blue,var(--accent));outline-offset:5px}
@keyframes flow-spin{to{transform:rotate(1turn)}}
@media(prefers-reduced-motion:reduce){.flow-active::before{animation:none}}
"""


INTAKE_PANEL = r"""
<aside id="intakeProgress" aria-label="File progress" hidden>
  <ol><li></li><li></li><li></li></ol>
  <div id="intakeMeter" hidden>
    <progress aria-label="Upload progress"></progress><span></span>
  </div>
  <p role="status" aria-live="polite"></p>
</aside>"""


INTAKE_CSS = PROGRESS_CSS + r"""
#intakeProgress[hidden],#intakeMeter[hidden]{display:none!important}
#intakeProgress{margin:14px 0;padding:12px 16px;border:1px solid var(--line);border-radius:9px}
#intakeProgress ol{display:flex;flex-wrap:wrap;gap:8px 22px;list-style:none;margin:0;padding:0}
#intakeProgress p{margin:8px 0 0;overflow-wrap:anywhere}
#intakeMeter{display:flex;align-items:center;gap:12px;margin-top:10px}
#intakeMeter progress{flex:1;width:0;accent-color:var(--blue,var(--accent))}
"""


# The two file forms share one transfer per submission. Only the browser can
# measure bytes sent. The existing application response confirms the last step.
INTAKE_SCRIPT = r"""
function fileProgress(fileInput,submit,status,finalStep,requiredField){
  const panel=document.getElementById('intakeProgress'),steps=panel.querySelectorAll('li');
  const meter=document.getElementById('intakeMeter'),bar=meter.querySelector('progress');
  const labels=['Choose file','Upload',finalStep];
  let target=null,busy=false,sent=false,endpoint;
  function show(index,kind,text,control=null){
    target?.classList.remove('flow-target');
    target=control;
    target?.classList.add('flow-target');
    panel.hidden=false;
    meter.hidden=true;
    steps.forEach((step,i)=>{
      const state=i<index?'done':i===index?kind:'future';
      step.className='flow-mark flow-'+state;
      step.textContent=labels[i];
      step.setAttribute('aria-label',({done:'Complete',active:'Working',input:'Your turn',
        issue:'Needs attention',future:'Upcoming'})[state]+' · '+labels[i]);
      if(i===index)step.setAttribute('aria-current','step');
      else step.removeAttribute('aria-current');
    });
    panel.querySelector('p').textContent=text;
  }
  function ready(){
    if(busy)return;
    const file=fileInput.files[0];
    if(!file)return show(0,'input','Your turn · Choose a file to continue.',fileInput);
    if(requiredField&&!requiredField.value.trim())
      return show(1,'input','Your turn · Enter the device address before uploading.',requiredField);
    show(1,'input','Your turn · Select “'+submit.textContent.trim()+'” to send '+file.name+'.',submit);
  }
  fileInput.addEventListener('change',()=>{if(!busy){status.textContent='';ready()}});
  requiredField?.addEventListener('input',()=>{if(!busy&&fileInput.files.length)ready()});
  function send(url,form){
    if(busy)throw Error('An upload is already in progress.');
    busy=true;
    endpoint=url;
    sent=false;
    fileInput.disabled=submit.disabled=true;
    show(1,'active','Uploading '+fileInput.files[0].name+'. Keep this page open.');
    return new Promise((resolve,reject)=>{
      const xhr=new XMLHttpRequest();
      function stopTracking(){xhr.upload.onload=xhr.upload.onprogress=null}
      xhr.open('POST',url);
      xhr.upload.onload=()=>{
        if(sent)return;
        sent=true;
        show(2,'active','File sent. Waiting for NCT to confirm the result.');
        status.textContent='';
      };
      xhr.upload.onprogress=event=>{
        if(sent)return;
        const {loaded,total}=event;
        meter.hidden=true;
        if(!event.lengthComputable||!Number.isSafeInteger(total)||!Number.isSafeInteger(loaded)||
           total<=0||loaded<0||loaded>total)return;
        if(loaded===total)return xhr.upload.onload();
        bar.max=total;bar.value=loaded;
        meter.querySelector('span').textContent=Math.floor(100*loaded/total)+'% uploaded';
        meter.hidden=false;
      };
      xhr.onerror=xhr.onabort=xhr.ontimeout=()=>{
        stopTracking();
        reject(Error('Connection interrupted. Check saved evidence before retrying.'));
      };
      xhr.onload=()=>{
        stopTracking();
        sent=true;
        let data;
        try{data=JSON.parse(xhr.responseText)}catch{
          reject(Error('Could not confirm the result. Check saved evidence before retrying.'));return;
        }
        const ok=xhr.status>=200&&xhr.status<300;
        resolve({ok,data});
      };
      xhr.send(form);
    });
  }
  function finish(success){
    busy=false;
    fileInput.disabled=submit.disabled=false;
    if(success){
      show(3,'done','File saved. Review the result below.');
      window.dispatchEvent(new CustomEvent('nct:file-retained',{detail:endpoint}));
    }else show(sent?2:1,'issue',
      'Needs attention · Review the message before trying again.');
  }
  return {send,finish,ready,get busy(){return busy}};
}
"""

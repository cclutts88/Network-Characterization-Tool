from fastapi.responses import HTMLResponse

from app.evidence_files import FILE_FORMATS
from app.scan_download_ui import SCAN_DOWNLOAD_JS


def evidence_library_page():
    formats = "".join(f'<option value="{key}">{label}</option>' for key, label in FILE_FORMATS.items())
    return HTMLResponse(r'''<!doctype html>
<html class="nct-shell-loading" lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NCT · Evidence Library</title><style id="nct-shell-bootstrap">html.nct-shell-loading body{visibility:hidden}</style>
<style>
:root{color-scheme:dark;--bg:#09131c;--panel:#112330;--line:#304955;--text:#e8f2f6;--muted:#abc0cb;--accent:#62d9ba}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui}body>header{padding:20px 4vw;border-bottom:1px solid var(--line)}main{max-width:1700px;margin:auto;padding:28px 3vw 60px}h1{margin:6px 0 12px}h2{font-size:18px}.hint{color:var(--muted)}.panel{background:var(--panel);padding:20px;border:1px solid var(--line);border-radius:10px}.library-filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,205px),1fr));gap:12px;margin:20px 0}.library-filters :is(label,input,select){min-width:0;max-width:100%}.library-filters label{display:grid;gap:5px;font-size:13px}input,select,button,.button-link{font:inherit;background:var(--bg);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:9px;min-height:40px}button,.button-link{cursor:pointer}button:disabled{opacity:.5;cursor:default}a{color:var(--accent)}.library-actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.table-wrap{overflow-x:auto;overflow-y:visible}table{width:100%;min-width:1000px;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:12px 10px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}th{position:static;font-size:12px;text-transform:uppercase;color:var(--muted)}td{max-width:300px}td:nth-child(2){min-width:180px}.library-detail{padding:16px;max-width:100%;white-space:normal}.library-detail ul{display:flex;flex-wrap:wrap;gap:12px 24px;list-style:none;padding:0}.library-detail code{overflow-wrap:anywhere}.library-message{min-height:28px;margin:12px 0}.library-loading{height:4px;background:var(--accent);animation:pulse 1s infinite alternate} @keyframes pulse{to{opacity:.25}}[hidden]{display:none!important}@media(prefers-reduced-motion:reduce){.library-loading{animation:none}}@media(max-width:650px){main{padding:20px 12px}.panel{padding:12px}}
.library-management{border-top:1px solid var(--line);padding-top:12px;margin-top:16px}.library-management summary{cursor:pointer;width:fit-content;font-weight:600}[data-retire-record]{border-style:dashed;color:var(--nct-text,var(--text))}.library-scroll-hint{display:none}
.panel[aria-label="Retained evidence catalog"]{container-type:inline-size}
@container (max-width:999px){.library-scroll-hint{display:block}}
</style><script src="/assets/nct-session.js"></script><script src="/assets/nct-evidence-retirement.js"></script></head><body>
<header><strong>NCT</strong> · Network Correlation &amp; Triage</header><main>
<p class="hint">Evidence</p><h1>Evidence Library</h1>
<p data-guide-heading="Evidence types" data-guide-note="Find active retained Nmap, device, Arkime, and hostname evidence together. Retired encounters stay in the audit record but no longer appear in this working catalog. Use the filters, then open a record’s files or analysis.">Find saved evidence across scans, devices, Arkime and hostname imports.</p>
<section class="panel" aria-label="Retained evidence catalog">
<p class="hint" id="libraryFormatHint" data-guide-heading="Finding an attachment" data-guide-note="Looking for a file extension? Clear the search text and choose File format. Select Apply filters, then open Files and context. A scan can have both PCAP and Nmap XML.">To find an extension, clear search and choose File format.</p>
<form id="libraryFilters" class="library-filters" data-library-help="filters">
<label>Network, CIDR, device or filename<input id="librarySearch" type="search" maxlength="200" placeholder="Example: Office Servers or 10.2.0.0/24"></label>
<label>Evidence type<select id="libraryType"><option value="">All types</option><option value="scan">Nmap scan</option><option value="import">Imported Nmap XML</option><option value="device">Device collection / upload</option><option value="arkime_sessions">Arkime Sessions</option><option value="arkime_summary">Arkime Summary</option><option value="hostname">Hostname server evidence</option></select></label>
<label>File format<select id="libraryFormat" aria-describedby="libraryFormatHint"><option value="">All formats</option>{FILE_FORMATS}</select></label>
<label>Network Scope<select id="libraryScope"><option value="">All scopes</option><option value="__unknown__">Unknown / unassigned</option></select></label>
<label>Analyst<input id="libraryAnalyst" type="search" maxlength="100" placeholder="Recorded analyst name"></label>
<label>Saved from (UTC)<input id="libraryFrom" type="date"></label><label>Saved through (UTC)<input id="libraryThrough" type="date"></label>
<div class="library-actions"><button type="submit">Apply filters</button><button id="libraryReset" type="button">Clear filters</button></div></form>
<p class="hint" data-library-help="meaning" data-guide-heading="Encounters and files" data-guide-note="Each matching scan, import, upload or collection counts as one retained encounter. The same device can appear many times. Dates filter by save time in UTC. Open Files and context for the source. The recorded state does not prove file integrity, current device health, or complete network coverage. Unknown means no usable value was recorded.">Each result is one saved encounter. Open Files and context for originals.</p>
<div id="libraryLoading" class="library-loading" role="progressbar" aria-label="Loading evidence" hidden></div>
<p id="libraryStatus" role="status" aria-live="polite" class="library-message">Loading retained evidence…</p>
<button type="button" id="libraryUnassigned" hidden></button>
<p id="libraryCoverage" class="hint" data-library-help="coverage"></p>
<p class="hint library-scroll-hint">Scroll the table right to reach Files and context. With the table focused, use the arrow keys.</p>
<div class="table-wrap" data-nct-table-mode="static" tabindex="0" role="region" aria-label="Retained evidence results"><table aria-label="Retained evidence"><thead><tr><th>Saved (UTC)</th><th>Type / evidence</th><th>Network / device</th><th>Network Scope</th><th>Analyst</th><th>Recorded state</th><th>Open</th></tr></thead><tbody id="libraryRows"></tbody></table></div>
<div class="library-actions" style="margin-top:16px" data-library-help="paging"><button id="libraryPrevious" type="button" disabled>Previous</button><button id="libraryNext" type="button" disabled>Next</button><span id="libraryPage"></span></div>
<p class="hint" data-guide-heading="Search and date filters" data-guide-note="Saved dates describe when NCT retained the record. They may differ from collection times inside the original evidence. Search matches literal recorded text; a CIDR search does not calculate subnet membership. Imported XML without recorded network metadata remains searchable by filename and source ID.">Dates filter by UTC save time. The original observation can be earlier or later.</p>
</section>
<section class="panel" id="retirementAudit" hidden><h2>Retirement audit</h2><p class="hint">This is a bounded record of evidence encounters removed from ordinary use. Original files remain retained; this list does not provide source downloads or analysis shortcuts.</p><button id="loadRetirementAudit" type="button">Load retirement audit</button><p id="retirementAuditStatus" role="status"></p><div class="table-wrap" data-nct-table-mode="static"><table aria-label="Evidence retirement audit"><thead><tr><th>Revision</th><th>Recorded (UTC)</th><th>Evidence type</th><th>Encounter</th><th>Operator</th><th>Reason</th></tr></thead><tbody id="retirementAuditRows"></tbody></table></div></section>
</main><script>
(() => {'use strict';
const el=id=>document.getElementById(id), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let cursor='',next='',stack=[],page=1,revision=0,records=[],busy=false,canRetire=false;
const labels={scan:'Nmap scan',import:'Imported Nmap XML',device:'Device collection / upload',arkime_sessions:'Arkime Sessions',arkime_summary:'Arkime Summary',hostname:'Hostname server evidence'};
function formatSummary(record){
  const labels=Array.from(el('libraryFormat').options||[])
    .filter(option=>option.value&&record.formats?.includes(option.value))
    .map(option=>option.textContent);
  return labels.length?'<br><span class="hint">Files · '+esc(labels.join(' · '))+'</span>':'';
}
function controls(){el('libraryPrevious').disabled=busy||!stack.length;el('libraryNext').disabled=busy||!next;}
async function load(){el('libraryUnassigned').hidden=true;const mine=++revision;busy=true;controls();el('libraryLoading').hidden=false;el('libraryRows').replaceChildren();el('libraryStatus').textContent='Loading retained evidence…';
const params=new URLSearchParams({q:el('librarySearch').value,kind:el('libraryType').value,file_format:el('libraryFormat').value,scope:el('libraryScope').value,analyst:el('libraryAnalyst').value,start:el('libraryFrom').value,end:el('libraryThrough').value,limit:'25',after:cursor});
try{const response=await fetch('/api/evidence-library?'+params),data=await response.json();if(!response.ok)throw Error(data.detail||'Evidence could not be loaded');if(mine!==revision)return;
records=data.items;canRetire=data.can_retire===true;el('retirementAudit').hidden=!canRetire;next=data.next_cursor||'';const selected=el('libraryScope').value;el('libraryScope').innerHTML='<option value="">All scopes</option><option value="__unknown__">Unknown / unassigned</option>'+(data.scopes||[]).map(s=>`<option value="${esc(s.id)}">${esc(s.label)}</option>`).join('');el('libraryScope').value=selected;
const unknown=Number(data.unassigned_count||0);
el('libraryUnassigned').hidden=Boolean(selected)||!unknown;
el('libraryUnassigned').textContent='Review unknown / unassigned · '+unknown;
el('libraryCoverage').textContent=data.device_coverage;el('libraryStatus').textContent=`${data.total} matching retained encounter${data.total===1?'':'s'}. ${records.length} on this page.`;el('libraryPage').textContent=`Page ${page} · newest saved first`;
el('libraryRows').innerHTML=records.map((r,i)=>`<tr><td>${esc(r.saved_at)}</td><td>${esc(labels[r.kind])}<br><strong>${esc(r.title)}</strong>${formatSummary(r)}</td><td>${esc(r.network)}</td><td>${esc(r.scope_name)}</td><td>${esc(r.actor)}</td><td>${esc(r.status)}</td><td><div class="library-actions"><button type="button" data-library-record="${i}" aria-expanded="false">Files and context</button>${r.analysis_url?`<a href="${esc(r.analysis_url)}">Open analysis</a>`:''}${data.can_assign&&r.assignment_url?`<a href="${esc(r.assignment_url)}">${r.scope_id?'Review scope':'Assign scope'}</a>`:''}</div></td></tr><tr id="libraryDetail${i}" hidden><td colspan="7"><div class="library-detail" data-library-help="source"></div></td></tr>`).join('')||'<tr><td colspan="7">No records match these filters. For a file extension, clear the search text and choose File format. Clear filters to see all retained evidence.</td></tr>';
}catch(error){if(mine===revision){next='';el('libraryStatus').textContent=error.message;el('libraryCoverage').textContent='No evidence was changed. Check System Health or try again.';}}finally{if(mine===revision){busy=false;el('libraryLoading').hidden=true;controls();}}}
el('libraryFilters').onsubmit=e=>{e.preventDefault();cursor='';stack=[];page=1;load();};
el('libraryUnassigned').onclick=()=>{el('libraryScope').value='__unknown__';el('libraryFilters').requestSubmit()};
function filtersEdited(){el('libraryUnassigned').hidden=true;revision++;cursor='';next='';stack=[];page=1;busy=false;records=[];el('libraryLoading').hidden=true;el('libraryRows').replaceChildren();el('libraryStatus').textContent='Filters changed. Select Apply filters to load matching evidence.';el('libraryPage').textContent='';controls();}
el('libraryFilters').addEventListener('input',filtersEdited);
el('libraryFilters').addEventListener('change',filtersEdited);
el('libraryReset').onclick=()=>{el('libraryFilters').reset();cursor='';stack=[];page=1;load();};
el('libraryNext').onclick=()=>{stack.push(cursor);cursor=next;page++;load();};el('libraryPrevious').onclick=()=>{cursor=stack.pop()||'';page=Math.max(1,page-1);load();};
{SCAN_DOWNLOAD_JS}
function savedTime(value){
  // Only convert an explicitly zoned instant. Never infer a zone from this browser.
  if(typeof value!=='string'||!/(?:Z|[+-]\d\d:\d\d)$/i.test(value))return 'Save time unavailable';
  const saved=new Date(value);
  if(!Number.isFinite(saved.getTime()))return 'Save time unavailable';
  const local=saved.toLocaleString(undefined,{dateStyle:'medium',timeStyle:'long'});
  return `Saved (UTC) <time>${saved.toISOString()}</time> · Local time <time>${esc(local)}</time>`;
}
function management(r,index){
  if(!canRetire||!r.retire_eligible)return '';
  return `<details class="library-management" data-library-help="management">
    <summary>Management</summary>
    <p id="retireImpact${index}">Retiring this encounter removes it from ordinary review, downloads and analysis for everyone. The original files and audit history remain. Review the impact before confirming.</p>
    <button type="button" data-retire-record="${index}" aria-describedby="retireImpact${index}">Retire from ordinary use</button>
  </details>`;
}
async function saveScanXml(event,status){
  event.preventDefault();
  const link=event.currentTarget;
  if(link.hasAttribute('aria-busy'))return;
  link.setAttribute('aria-busy','true');
  status.textContent='Preparing the original XML…';
  try{
    await prepareScanDownload(link.getAttribute('href'),'scan.xml',true);
    status.textContent='XML download prepared. Check your browser’s downloads or save prompt.';
  }catch(error){
    status.textContent=error.message||'Could not prepare the XML. Try again.';
  }finally{
    link.removeAttribute('aria-busy');
  }
}
el('libraryRows').onclick=async e=>{const retire=e.target.closest('[data-retire-record]');if(retire){const r=records[Number(retire.dataset.retireRecord)];await window.NCTRetirement.review({sourceFamily:r.source_family,encounterId:r.encounter_id,label:(labels[r.kind]||r.kind)+' · '+r.title,button:retire,onError:error=>{el('libraryStatus').textContent=error.message},after:()=>{cursor='';stack=[];page=1;load();}});return;}const button=e.target.closest('[data-library-record]');if(!button)return;const index=Number(button.dataset.libraryRecord),r=records[index],row=el('libraryDetail'+index),box=row.firstElementChild.firstElementChild;if(!row.hidden){row.hidden=true;button.setAttribute('aria-expanded','false');return;}row.hidden=false;button.setAttribute('aria-expanded','true');
box.innerHTML=`<p><strong>Retained encounter:</strong> <code>${esc(r.id)}</code></p><p>${savedTime(r.saved_at)}</p><p>${r.kind==='import'?'Imports with identical bytes can appear more than once because each encounter has its own analyst, time and scope. The original download may use the first saved filename. Analysis remains in Import & Investigate so a shared-content result cannot be mistaken for this encounter’s scope.':r.analysis_url?'Files are opened through the existing source checks. Analysis opens the retained source; it does not start collection.':'Use the file links below to review the original evidence.'}</p><p class="library-file-status" role="status"></p><ul class="library-files"></ul>${management(r,index)}`;
const list=box.querySelector('ul'),status=box.querySelector('.library-file-status');if(r.download_url){const li=document.createElement('li'),a=document.createElement('a');a.href=r.download_url;if(r.kind==='scan')a.onclick=event=>saveScanXml(event,status);a.textContent=r.kind==='scan'||r.kind==='import'?'Save original analysis-ready XML':r.kind==='hostname'?'Save original hostname evidence':'Save original Arkime evidence';li.append(a);list.append(li);}
for(const file of r.attachments||[]){
  const li=document.createElement('li'),a=document.createElement('a');
  a.href=file.url;
  a.textContent=file.label;
  if(r.kind==='scan'&&file.url.endsWith('_xml'))a.onclick=event=>saveScanXml(event,status);
  li.append(a);list.append(li);
}
if(r.kind==='device'&&r.detail_url){status.textContent='Checking this collection’s retained files…';try{const response=await fetch(r.detail_url),data=await response.json();if(!response.ok)throw Error(data.detail||'Files unavailable');for(const f of data.artifacts||[]){if(typeof f.url!=='string'||!f.url.startsWith('/api/device-configs/'+encodeURIComponent(r.source_id)+'/files/'))continue;const li=document.createElement('li'),a=document.createElement('a');a.href=f.url;a.textContent=f.name;li.append(a);list.append(li);}const outputs=(data.artifacts||[]).filter(f=>f.name!=='manifest.json');status.textContent=outputs.length?'Select a file to save it. Follow your browser’s save prompt.':list.children.length?'Only the manifest is retained; no configuration or output file is available for this encounter.':'No retained files are currently available.';}catch(error){status.textContent=error.message;}}else if(r.download_url||r.attachments?.length){status.textContent='Select a file to save it. Downloads check the retained source.';}else{status.textContent='This source is unavailable or needs review. Refresh the library after resolving the recorded issue.';}};
el('loadRetirementAudit').onclick=async()=>{const status=el('retirementAuditStatus');status.textContent='Loading the bounded audit…';try{const response=await fetch('/api/evidence-retirements?limit=100&offset=0'),data=await response.json();if(!response.ok)throw Error(data.detail||'Retirement audit unavailable');const items=Array.isArray(data.items)?data.items:[];el('retirementAuditRows').innerHTML=items.map(r=>`<tr><td>${esc(r.revision)}</td><td>${esc(r.retired_at)}</td><td>${esc(r.source_family)}</td><td><code>${esc(r.encounter_id)}</code></td><td>${esc(r.actor)}</td><td>${esc(r.reason)}</td></tr>`).join('')||'<tr><td colspan="6">No evidence retirement decisions are recorded.</td></tr>';status.textContent=`${items.length} retirement record${items.length===1?'':'s'} shown. This list has no source download or analysis links.`;}catch(error){status.textContent=error.message;}};
const device=new URLSearchParams(location.search).get('device');
if(/^[a-f0-9]{32}$/.test(device)){el('librarySearch').value=device;el('libraryType').value='device';}
load();})();
</script></body></html>'''.replace('{FILE_FORMATS}', formats).replace('{SCAN_DOWNLOAD_JS}', SCAN_DOWNLOAD_JS))

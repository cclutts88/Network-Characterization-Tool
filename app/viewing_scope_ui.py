"""Read-only analysis context. Never bind collection or assignment fields here."""

import json
import sqlite3

from fastapi.responses import HTMLResponse

from .collection_safety_setup import collection_safety_status_on_connection
from .database import connect_database


def viewing_page(page, db_path, analyst):
    # Only scope names, IDs and the preference owner. Never embed review or exclusion data.
    context = {"owner": (analyst or {}).get("username") or "local-operator",
               "scopes": [], "active": "", "collection": "Unavailable"}
    try:
        with connect_database(db_path, read_only=True) as db:
            setup = collection_safety_status_on_connection(db)
            context["scopes"] = [list(row) for row in db.execute(
                "SELECT scope_id, label, active FROM network_scopes ORDER BY label_key, scope_id"
            )]
            if setup["ready"]:
                context["active"] = setup["scope"]["scope_id"]
                context["collection"] = setup["scope"]["label"]
            else:
                context["collection"] = "Needs review"
    except (sqlite3.Error, ValueError):
        # Keep read-only evidence usable while setup is unavailable.
        pass
    return render_viewing_page(page, context)


def render_viewing_page(page, context):
    payload = json.dumps(context).replace("<", r"\u003c")
    script = VIEW.replace("__CONTEXT__", payload)
    return HTMLResponse(page.body.decode().replace("</head>", script + "</head>", 1),
                        headers={"Cache-Control": "private, no-store"})


VIEW = r"""
<style>
.nct-view-hint{display:block;font-weight:400;font-size:.88rem;line-height:1.45;
  margin-top:5px;color:var(--muted);overflow-wrap:anywhere;white-space:normal}
.network-host-row[data-returned] td:first-child{box-shadow:inset 4px 0 var(--accent)}
</style>
<script>
globalThis.NCTViewing=(()=>{
  const ctx=__CONTEXT__, key='nct.view.v1:'+ctx.owner;
  const known=new Map(ctx.scopes.map(([id,label,active])=>[id,label+(active?'':' · archived')]));
  known.set('unresolved','Unassigned');
  let limited=false;
  const read=(suffix='')=>{try{return sessionStorage.getItem(key+suffix)}catch{limited=true;return null}};
  let saved=read();
  function store(suffix,value){
    try{sessionStorage.setItem(key+suffix,value)}catch{limited=true}
  }
  function selected(param){
    const q=new URLSearchParams(location.search);
    if(param && q.has(param))return q.get(param);
    return saved??ctx.active;
  }
  function choose(control){
    saved=control.value;
    store('',saved);
    show(control);
  }
  function show(control){
    const id=control.value;
    const label=known.get(id)||control.selectedOptions[0]?.text||'Unavailable';
    let hint=document.getElementById(control.id+'Viewing');
    if(!hint){
      hint=document.createElement('span');hint.className='nct-view-hint';
      hint.id=control.id+'Viewing';hint.setAttribute('role','status');
      control.after(hint);
      control.setAttribute('aria-describedby',hint.id);
    }
    hint.textContent='Viewing '+(id?label:'All scopes')+' · Collection scope: '+ctx.collection+
      (id!==ctx.active?' · Viewing only. Collection stays unchanged.':'')+
      (limited?' · Tab memory unavailable.':'');
  }
  function bind(control,id){
    const options=new Map([...control.options].map(o=>[o.value,o]));
    for(const [value,name] of known){
      if(!options.has(value))control.add(new Option(name,value));
      else if(value==='unresolved'||name.endsWith(' · archived')||/unavailable/i.test(options.get(value).text))options.get(value).text=name;
    }
    if(id&&![...control.options].some(o=>o.value===id))control.add(new Option('Scope unavailable',id));
    control.value=id;show(control);
  }
  // Only position and filters. Never persist a decision, draft, result or approval token.
  function rememberInventory(state){store(':inventory',JSON.stringify(state))}
  function inventory(scope){
    try{
      const s=JSON.parse(read(':inventory'));
      if(s?.scope===scope&&Number.isInteger(s.page)&&s.page>0&&typeof s.search==='string')return s;
    }catch{}
    return null;
  }
  return {selected,choose,bind,show,rememberInventory,inventory};
})();
</script>
"""

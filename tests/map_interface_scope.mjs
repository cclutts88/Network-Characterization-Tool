import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

// Run the shipped overlay against two identical ranges with different owners.
const script = readFileSync(new URL('../app/map_interface_scope_ui.py', import.meta.url), 'utf8')
  .split('SCOPE_SCRIPT = r"""')[1].split('"""')[0];
const runtime = {overlayMode:'scopes', reachFocus:null, mapDisplayScopes:new Map([['dev','Development'],['user','Users']])};
vm.runInNewContext(script, runtime);
const base = {nodes:[{kind:'device',id:'private-owner',scope_id:'mgmt'}, {id:'original',network:'10.0.0.0/24'}],edges:[]};
for(const id of ['dev','user']){
  const network='10.0.0.0/24';
  const selected={scope_id:id,node:id,name:'saved '+id,label:runtime.mapDisplayScopes.get(id)};
  const port={id:'port-'+id,device_id:'private-owner',scope_id:'mgmt',kind:'interface',
    scope_attachments:[{key:'review-'+id,network,address:'10.0.0.1/24',state:'confirmed',selected,run:'private-report'}]};
  base.nodes.push(port,{kind:'subnet',id,scope_id:id,network});
  base.edges.push({source:port.id,target:'original',relation:'directly_connected'});
}
const before=JSON.stringify(base);
const all=runtime.interfaceScopeView(base,'');
assert.equal(all.edges.length,2);
for(const scope of ['dev','user']){
  assert.equal(all.edges.find(e=>e.source==='port-'+scope).target,scope);
  const one=runtime.interfaceScopeView(base,scope);
  assert.equal(one.edges.length,1);
  const edge=one.edges[0],boundary=one.nodes.find(n=>n.id===edge.source);
  assert.equal(edge.target,scope);
  assert.equal(boundary.boundary_only,true);
  assert.equal(boundary.scope_id,scope);
  assert.doesNotMatch(JSON.stringify([edge,boundary]),/private-|10\.0\.0\.1/);
}
const fallback=runtime.withoutInterfaceReviews(base);
assert.equal(fallback.nodes.some(n=>n.scope_attachments),false);
assert.equal(JSON.stringify(base),before);
assert.match(runtime.scopeEdgeStyle({relation:'transit_segment'}).label,/inferred/);
assert.match(runtime.scopeEdgeStyle({}, {infrastructure_kind:'trunk'}).label,/trunk/);
runtime.overlayMode='none';
assert.equal(runtime.interfaceScopeView(base,''),base);
console.log('PASS reviewed projections preserve originals and isolate scope boundaries');

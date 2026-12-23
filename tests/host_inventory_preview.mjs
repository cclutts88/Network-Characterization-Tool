// Offline interaction checks for the design preview. No browser or network needed.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const html = fs.readFileSync(new URL('../docs/host-inventory-preview.html', import.meta.url), 'utf8');
assert.match(html, /connect-src 'none'/);
const source = html.match(/<script>([\s\S]*?)<\/script>/)[1];
function element() {
  return {
    children: [], dataset: {}, textContent: '',
    append(child) { this.children.push(child); },
    get rows() { return this.children; },
    insertRow() { const row = element(); this.append(row); return row; },
    insertCell() { return this.insertRow(); },
    setAttribute(name, value) { this[name] = value; },
    replaceChildren() { this.children = []; },
    showModal() { this.open = true; },
    close() { this.open = false; },
    setCustomValidity(value) { this.error = value; },
    reportValidity() {},
  };
}
const ids = new Map([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], element()]));
const byId = id => ids.get(id);
const document = {getElementById: byId, createElement: element, querySelector: () => null};
vm.runInNewContext(source, {document}, {timeout: 1000});
const click = id => byId(id).onclick();
const all = el => [el, ...el.children.flatMap(all)];
const row = ip => byId('hosts').rows.find(r => all(r).some(el => el.textContent === ip));
const content = ip => all(row(ip)).map(el => el.textContent).join(' ');
const action = (ip, label) => all(row(ip)).find(el => el.textContent === label);
const mark = ip => action(ip, 'Mark '+ip+' scannable in Training East');
const batch = () => { click('replay'); click('apply'); };
const fresh = '192.0.2.18', known = '192.0.2.9', changed = '192.0.2.35';
const submit = () => byId('reviewForm').onsubmit({preventDefault() {}});

assert.equal(byId('hosts').rows.length, 7);
for (const ip of ['192.0.2.60', '192.0.2.27', '198.51.100.4']) {
  assert.equal(mark(ip), undefined);
  assert.match(content(ip), /Blocked/);
}
click('observe');
assert.ok(mark('192.0.2.81'));
mark(fresh).onclick();
assert.match(content(fresh), /Scannable/);
assert.match(content(fresh), /Observation only/);
all(byId('filters')).find(el => el.textContent === 'Blocked 3').onclick();
assert.equal(byId('hosts').rows.length, 3);
click('replay');
assert.match(html, /all eligible hosts in Training East, even those hidden by filters/);
assert.match(byId('counts').textContent, /4 eligible · 4 excluded from this batch/);
assert.equal(byId('members').children.length, 8);
click('apply');
assert.match(content(fresh), /Analyst required/);
assert.match(content(known), /Last good · east-core-01.*auto-accept 19:12/);
assert.match(content(changed), /Changed · analyst required/);
action(changed, 'Review result').onclick();
const comparison = byId('comparison').children.map(el => el.textContent);
assert.deepEqual(comparison, ['Services changed', 'Last good · SMB · 445/TCP',
  'Proposed · SMB · 445/TCP, HTTPS · 443/TCP']);
click('cancel');
click('advance');
assert.match(content(known), /Auto-accepted/);
assert.match(content(changed), /Review result/);
assert.match(content(fresh), /Review result/);
assert.ok(mark('192.0.2.81'));
action(fresh, 'Review result').onclick();
submit();
assert.equal(byId('review').open, true);
byId('scope').value = 'Training East';
byId('device').value = '  ';
submit();
assert.ok(byId('device').error);
byId('device').value = 'Lab terminal';
byId('device').oninput();
submit();
assert.match(content(fresh), /Lab terminal Verified/);
batch();
action(known, 'Review result').onclick();
click('cancel');
action(fresh, 'Withdraw').onclick();
batch();
click('advance');
assert.match(content(known), /Review held/);
assert.match(content(fresh), /Not approved.*Lab terminal.*Review held/);
assert.match(content(changed), /Review held · analyst required/);
assert.doesNotMatch(content('192.0.2.60'), /Sample batch/);
click('reset');
assert.ok(mark(fresh));
assert.equal(byId('hosts').rows.length, 7);
console.log('Synthetic inventory interactions passed');

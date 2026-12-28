package panel

import "testing"

func TestPanelAuthUI(t *testing.T) {
	for _, realm := range []string{"cn", "global"} {
		for _, scenario := range []string{"key", "poll", "deadline", "stale", "accounts"} {
			t.Run(realm+"/"+scenario, func(t *testing.T) {
				if got := runPanelNode(t, "auth-ui.cjs", authUIHarness, realm, scenario); got != "ok" {
					t.Fatalf("incomplete scenario: %q", got)
				}
			})
		}
	}
}

const authUIHarness = `
const vm = require('node:vm'), assert = require('node:assert/strict');
const [realm, scenario] = process.argv.slice(2);
const els = {}, timers = new Set(), requests = [], stored = [];
let now = Date.parse('2026-01-01T00:00:00Z');
class Clock extends Date { static now() { return now; } }
function el(id) {
  const classes = new Set();
  return els[id] ||= {classList:{add:x=>classes.add(x), remove:x=>classes.delete(x),
    contains:x=>classes.has(x), toggle(){}}, querySelector:el, querySelectorAll:()=>[], style:{}, dataset:{}, value:'',
    addEventListener(){}, setAttribute(){}, focus(){}, appendChild(){}};
}
function timer(fn, ms, repeat=false) {
  const t = {fn, ms, due:now+ms, repeat};
  timers.add(t);
  return t;
}
const flush = () => new Promise(resolve => setImmediate(resolve));
async function tick(ms) {
  now += ms;
  for (const t of [...timers]) if (t.due <= now && timers.has(t)) {
    if (t.repeat) t.due = now+t.ms; else timers.delete(t);
    t.fn();
    await flush();
  }
}
const ctx = vm.createContext({
  document:{getElementById:el, querySelectorAll:()=>[], querySelector:()=>({value:realm}),
    documentElement:el('root'), body:el('body'), createElement:el, addEventListener(){}},
  localStorage:{getItem:()=>null,setItem:(k,v)=>stored.push([k,v])},
  location:{hash:'#accounts', origin:'http://localhost'}, Date:Clock,
  matchMedia:()=>({addEventListener(){}}), addEventListener(){},
  setTimeout:timer, setInterval:(fn,ms)=>timer(fn,ms,true),
  clearInterval:t=>timers.delete(t), clearTimeout:t=>timers.delete(t),
  fetch:()=>new Promise(()=>{}), URL, console, FormData:class {append(){}}
});
ctx.window = ctx;
const run = code => vm.runInContext(code,ctx);
run(require('node:fs').readFileSync('app.js','utf8'));
ctx.fetch = (path, opts) => new Promise(resolve => {
  requests.push({path,opts,reply(status,data,extra={}) {
    resolve({status,ok:status>=200&&status<300,url:'http://localhost'+path,
      json:async()=>{ if(data===null) throw Error('<html>secret</html>'); return data; },...extra});
  }});
});
run("adminKey='key-secret'");
const invalid = {ok:false,error:'invalid_admin_key'};
const start = {state:'state-secret',url:'http://localhost/?state=state-secret'};
async function begin() {
  ctx.openAdd(); ctx.startAddLogin();
  const req = requests.shift();
  assert.equal(JSON.parse(req.opts.body).realm, realm);
  req.reply(200,start); await flush();
  await tick(3000);
  assert.equal(requests.length,1);
  const poll = requests.shift();
  assert.match(poll.path,/login\/poll\?state=state-secret/);
  return poll;
}
function clean() {
  assert.equal(el('addUrl').textContent,'');
  assert.equal(el('addQr').innerHTML,'');
  assert(el('btnCopyUrl').hidden && el('btnOpenUrl').hidden);
}
async function main() {
  if (scenario==='key') {
    for (const [status,data,extra] of [[401,{error:'business'}],[401,{error:invalid.error}],
        [401,null],[410,null],[401,invalid,{redirected:true}],[401,invalid,{url:'http://localhost/login'}],
        [401,invalid,{headers:{get:()=> 'text/html'}}],[200,null,{redirected:true}],[403,{error:'<html>secret</html>'}]]) {
      const p = ctx.api('overview');
      requests.shift().reply(status,data,extra);
      await assert.rejects(p,e=>e.status===status && !e.message.includes('secret'));
      assert.equal(run('adminKey'),'key-secret');
      assert(!el('keyVeil').classList.contains('on'));
    }
    el('keyInput').value='old';
    const old = el('btnKey').onclick();
    run("adminKey='new'");
    requests.shift().reply(401,invalid); await old;
    assert.equal(run('adminKey'),'new');
    assert(!el('keyVeil').classList.contains('on'));
    el('keyInput').value='new';
    const first = el('btnKey').onclick();
    el('keyInput').value='new';
    const second = el('btnKey').onclick();
    requests.shift().reply(401,invalid); await first;
    requests.shift().reply(503,null); await second;
    assert.equal(run('adminKey'),'new');
    assert(!el('keyVeil').classList.contains('on'));
    const p = ctx.api('overview');
    requests.shift().reply(401,invalid);
    await assert.rejects(p,e=>e.status===401);
    assert.equal(run('adminKey'),'');
    assert(el('keyVeil').classList.contains('on'));
  }
  if (scenario==='poll') {
    const poll = await begin();
    ctx.switchAddTab('login');
    ctx.startAddLogin();
    await ctx.pollLogin();
    await tick(9000);
    assert.equal(requests.length,0,'overlapping poll');
    const retry = now+12345;
    poll.reply(200,{done:false,save_pending:true,retry_at:new Date(retry).toISOString(),message:'token-secret'});
    await flush();
    clean();
    const msg = el('addErr').textContent;
    assert(!el('addErr').hidden);
    assert.match(msg,/仅重试保存/);
    assert.match(msg,/\d+:\d+/);
    assert.doesNotMatch(msg,/secret/);
    await ctx.pollLogin();
    await tick(12344); assert.equal(requests.length,0);
    await tick(1); assert.equal(requests.length,1);
    requests.shift().reply(200,{done:true,realm,uid:'u',balance_error:'token-secret'});
    await flush(); clean();
    assert(!el('addDone').hidden);
    assert.doesNotMatch(el('addDone').textContent,/重登|secret/);
    const staleClose = [...timers].find(t=>t.ms===1600);
    assert(staleClose);
    ctx.closeAdd(); ctx.openAdd(); staleClose.fn(); await tick(3000);
    assert(el('addVeil').classList.contains('on'));
    for (const [status,data] of [[410,null],[409,{}],[404,{}],[200,{fatal:true,message:'token-secret'}],[200,{expired:true}]]) {
      (await begin()).reply(status,data); await flush();
      await tick(6000); assert.equal(requests.length,0);
      assert(!el('addErr').hidden); assert.doesNotMatch(el('addErr').textContent,/secret/);
      clean();
    }
  }
  if (scenario==='stale') {
    ctx.openAdd(); ctx.startAddLogin();
    const old = requests.shift();
    ctx.switchAddTab('import'); ctx.switchAddTab('login');
    old.reply(200,start); await flush(); await tick(3000);
    assert.equal(requests.length,0); clean();
    ctx.switchAddTab('import');
    el('importFile').files = [{}];
    const pending = el('importFile').onchange();
    const upload = requests.shift();
    assert(!upload.opts.headers['Content-Type']);
    ctx.openAdd();
    upload.reply(401,invalid); await pending;
    assert(el('importErr').hidden);
    assert.equal(run('adminKey'),'key-secret');
    const prev = await begin();
    ctx.closeAdd();
    const current = await begin();
    prev.reply(401,invalid); await flush();
    assert.equal(run('adminKey'),'key-secret');
    current.reply(200,{done:false,retry_at:new Date(now+10000).toISOString()});
    await flush(); await tick(9999); assert.equal(requests.length,0);
    const stalePoll = [...timers].find(t=>t.due===now+1);
    assert(stalePoll);
    ctx.switchAddTab('import'); clean(); await tick(5000);
    stalePoll.fn(); await flush();
    assert.equal(requests.length,0);
    const late = await begin();
    ctx.openAdd();
    late.reply(200,{done:true,uid:'old'}); await flush(); await tick(2000);
    assert(el('addDone').hidden && el('addVeil').classList.contains('on'));
  }
  if (scenario==='deadline') {
    const poll = await begin();
    poll.reply(429,{retry_at:new Date(now+60000).toISOString()});
    await flush(); await tick(59999); assert.equal(requests.length,0);
    await tick(1); assert.equal(requests.length,1);
    requests.shift().reply(200,{done:false,retry_at:new Date(now+900000).toISOString()});
    await flush(); await tick(900000);
    assert.equal(requests.length,0);
    clean(); assert.match(el('addErr').textContent,/过期|超出/);
  }
  if (scenario==='accounts') {
    const verify = {realm,uid:'verify',paused:true,login_verification_required:true,cool_remaining_sec:60};
    const rows = [verify,{realm,uid:'manual',paused:true},{realm,uid:'restricted',paused:true,upstream_restricted:true},
      {realm,uid:'active'},{realm,uid:'cool',cool_remaining_sec:60},
      {realm,uid:'auth',cool_kind:'auth',cool_remaining_sec:60},{realm,uid:'revoked',paused:true,renew_dead_kind:'revoked'}];
    ctx.renderAccounts([verify]);
    const html = el('accBody').innerHTML;
    assert.match(html,/核实登录/); assert.match(html,/重新授权/);
    assert.doesNotMatch(html,/已禁用|封号|已暂停选号|data-a="(resume|revive)"/);
    ctx.rows = rows;
    run('overviewData={accounts:rows}; rows.forEach(s=>accSel.add(s.uid)); batchTogglePause=(ids,a)=>{this.batch=[ids,a]}');
    ctx.renderAccounts(rows);
    for (const text of ['平台限制中','已暂停选号','限流冷却','认证冷却','data-a="resume"','data-a="pause"'])
      assert(el('accBody').innerHTML.includes(text),text);
    el('btnSelResume').onclick();
    assert.equal(JSON.stringify(ctx.batch),'[["manual"],"resume"]');
  }
  assert.doesNotMatch(JSON.stringify(stored),/secret/);
  console.log('ok');
}
main().catch(e=>{console.error(e);process.exitCode=1});
`

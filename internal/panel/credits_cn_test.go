package panel

import (
	"os"
	"os/exec"
	"testing"
)

func TestCNExpiryInDifferentBrowserZones(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for frontend tests")
	}
	source := `const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const raw=fs.readFileSync('app.js','utf8');
const code=raw.slice(raw.indexOf('const PK_DAY_MS'),raw.indexOf('function renderExpiryDistribution'))+
raw.slice(raw.indexOf('function expBatches'),raw.indexOf('function expiryRowsHtml'));
const ctx={};vm.createContext(ctx);vm.runInContext(code,ctx);
const now=Date.parse('2035-12-24T01:20:00+08:00');
const soon=Date.parse('2035-12-25T23:59:59+08:00');
assert.equal(ctx.pkExpiryText(soon,now),'剩余 1 天');
assert.equal(ctx.pkExpiryText(now,now),'已到期');
assert.equal(ctx.pkExpiryText(now+720000,now),'剩余 12 分钟');
assert.equal(ctx.pkExpiryText(now+22*3600000,now),'剩余 22 小时');
const todayEnd=Date.parse('2035-12-24T23:59:00+08:00');
const segments=ctx.pkAccountSegments({remain:100,packages:[
 {remain:200,expires_at:now-1000},{remain:50,expires_at:todayEnd},{remain:50,expires_at:soon}]},now);
assert.equal(segments.length,2);
assert.equal(segments[0].days,0);assert.equal(segments[1].days,1);
assert.equal(ctx.expBatches([{end_time:'2035-12-24T17:30:00Z',remain:30}])[0].date,'2035-12-25');
assert.equal(ctx.expDaysLeft('2035-12-25',new Date('2035-12-24T00:00:00Z')),1);`
	for _, tz := range []string{"Asia/Shanghai", "America/Los_Angeles", "UTC"} {
		cmd := exec.Command(node, "-e", source)
		cmd.Env = append(os.Environ(), "TZ="+tz)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s %v: %s", tz, err, b)
		}
	}
}

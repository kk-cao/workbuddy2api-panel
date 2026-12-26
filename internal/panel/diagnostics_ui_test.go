package panel

import (
	"os/exec"
	"testing"
)

func TestDiagnosticPanelSampleCoverage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for frontend tests")
	}
	script := `const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const raw=fs.readFileSync('app.js','utf8');
const output={};
const current={label:'global:test',requests:4,failures:0,credit_samples:3,credits:7,
  priced_tokens:20000,priced_credits:2,cache_samples:3,hit_tokens:90,miss_tokens:10};
const ctx={diagGroup:'models',diagData:{models:[current]},$:()=>output,fmtTok:String,esc:String};
vm.createContext(ctx);
vm.runInContext(raw.slice(raw.indexOf('function diagRate('),raw.indexOf('function renderDiagChart(')),ctx);
assert.equal(ctx.creditText({credit_samples:1,credits:0}),'0');
assert.equal(ctx.creditText({credit_samples:0,credits:0}),'—');
assert.equal(ctx.compareText(current,current,'credits'),'计费样本不足');
assert.equal(ctx.compareText(current,null,'requests'),'暂无可比时段');
assert.equal(ctx.compareText(current,{hit_tokens:85,miss_tokens:15},'cache'),'较前期 +5 个百分点');
ctx.renderDiagGroups();
assert.match(output.innerHTML,/90\.0%/);
assert.match(output.innerHTML,/>1\.0000<\/td>/);
assert.doesNotMatch(output.innerHTML,/>3\.5000<\/td>/);
current.priced_tokens=0;
ctx.renderDiagGroups();
assert.doesNotMatch(output.innerHTML,/Infinity|NaN/);`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("diagnostic display: %v %s", err, out)
	}
}

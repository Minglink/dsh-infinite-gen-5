import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import os from 'node:os';import {apply} from './evals/fusion/model_guard.mjs';import {modelTasks,judgeModelAnswer,hash} from './evals/fusion/model_cases.mjs';import {runModelAlgorithm} from './evals/fusion/model_algorithm.mjs';
function fixture(t) {
  // Windows TEMP may use a short (8.3) alias. Keep a single physical path
  // across the fixture, worker and the provider's artifact identity checks.
  const tempRoot = fs.realpathSync.native(os.tmpdir());
  const root = fs.mkdtempSync(path.join(tempRoot, 'ig5-model-boundary-'));
  t.after(() => {
    assert.equal(path.dirname(root), tempRoot);
    fs.rmSync(root, { recursive: true, force: true });
  });
  return root;
}
test('A-E is nested exposure with one shared call/output budget, never an oracle or arbitrary execution action',async t=>{
 const root=fixture(t);for(const [index,group]of [...'ABCDE'].entries()){let tool,gate;const ctx={systemPrompt:{section:s=>assert.equal(s.complete,true),suppressRuntimeContext(){}},tools:{register:t=>{tool=t;},guard(){}},effect:fn=>fn(),on:(event,fn)=>{if(event==='tools/pre-execute')gate=fn;}};apply(ctx,{taskId:modelTasks[0].id,group,log:path.join(root,group+'.log'),runRoot:root});assert.equal(tool.parameters.properties.action.enum.length,[2,3,4,6,7][index]);assert.equal(gate({name:'read_file'},()=>assert.fail()).kind,'deny');assert.equal((await tool.execute({action:'task'})).sourceSha256,hash((await tool.execute({action:'task'})).payload));await assert.rejects(tool.execute({action:'task',path:'secret'}));await assert.rejects(tool.execute({action:'oracle'}));for(let i=0;i<19;i++)gate({name:'ig5_fusion_eval'},()=>({ok:true}));assert.equal(gate({name:'ig5_fusion_eval'},()=>assert.fail()).kind,'deny');}
});
test('fixed E path runs original provider/solver and original VM data worker; no model supplied code or labels',async t=>{
 const root=fixture(t),bv=await runModelAlgorithm(modelTasks[0],root);assert.equal(bv.status,'verified-candidate');assert.equal(bv.equivalentInIR,true);assert.equal(bv.verification.cleanup.ownedRootExitConfirmed,true);const vm=await runModelAlgorithm(modelTasks[1],root);assert.equal(vm.cleanupConfirmed,true);assert.equal(vm.checks[0].initialResultSensitivity,true);assert.equal(vm.nativeProved,false);
});
test('model assertion cannot substitute values, source citations or scope boundaries',()=>{
 const good={returns:['0x0','0x1','0xff'],wholeFunctionRecovered:false,nativeProved:false,sourceRefs:['a'.repeat(64)]};assert.equal(judgeModelAnswer(modelTasks[0],good).verdict,'pass');for(const bad of [{...good,returns:['0x0']},{...good,wholeFunctionRecovered:true},{...good,nativeProved:true},{...good,sourceRefs:[]}])assert.equal(judgeModelAnswer(modelTasks[0],bad).verdict,'fail');
});

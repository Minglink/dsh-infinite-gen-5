import test from 'node:test';
import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { detachJobScope } from '../index.js';

// 与 source/worker_manager.js checkCancelled() 同语义：父 store 的 signal 已 abort 就拒绝启动。
function checkCancelled(scope) {
  if (scope.getStore()?.signal?.aborted) {
    throw Object.assign(new Error('IG5 operation cancelled before execution'), { code: 'ABORT_ERR' });
  }
}

test('后台作业脱离调用 signal：工具返回后父 signal 已 abort，作业仍能启动并保留上下文', async () => {
  const scope = new AsyncLocalStorage();
  const parent = new AbortController();
  let ran = 0;
  await scope.run({ engine: 'reverse', agentId: 'agent-1', signal: parent.signal }, async () => {
    const done = detachJobScope(scope, async () => {
      const store = scope.getStore();
      assert.equal(store.engine, 'reverse');
      assert.equal(store.agentId, 'agent-1');
      assert.equal(store.signal.aborted, false);
      checkCancelled(scope);
      ran += 1;
      return { status: 'completed' };
    });
    parent.abort(); // 宿主在工具返回后 abort 调用 signal
    assert.deepEqual(await done, { status: 'completed' });
  });
  assert.equal(ran, 1);
});

test('负向对照：直接继承父 store 时同样的 abort 会抛 ABORT_ERR（证明该回归测试能抓到旧行为）', async () => {
  const scope = new AsyncLocalStorage();
  const parent = new AbortController();
  await scope.run({ engine: 'reverse', agentId: 'agent-1', signal: parent.signal }, async () => {
    parent.abort();
    assert.throws(() => checkCancelled(scope), { code: 'ABORT_ERR' });
  });
});

test('无 scope 时直接执行，不吞异常', async () => {
  assert.equal(await detachJobScope(undefined, async () => 42), 42);
  await assert.rejects(detachJobScope({}, async () => { throw new Error('boom'); }), { message: 'boom' });
});

test('传入作业专属 signal 时：父 abort 不影响作业，显式 jobAbort 才中止作业', async () => {
  const scope = new AsyncLocalStorage();
  const parent = new AbortController();
  const jobAbort = new AbortController();
  await scope.run({ engine: 'ghidra', agentId: 'agent-2', signal: parent.signal }, async () => {
    parent.abort();
    await detachJobScope(scope, async () => {
      const store = scope.getStore();
      assert.equal(store.engine, 'ghidra');
      assert.equal(store.signal, jobAbort.signal);
      assert.equal(store.signal.aborted, false);
      checkCancelled(scope);
      jobAbort.abort('cancelled');
      assert.throws(() => checkCancelled(scope), { code: 'ABORT_ERR' });
    }, jobAbort.signal);
  });
});

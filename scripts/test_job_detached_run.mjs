import test from 'node:test';
import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { apply, detachJobScope } from '../index.js';
import { WorkerManager } from '../source/worker_manager.js';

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

// Exercise the registered tool, actual admission queue and JSONL client. The
// child is an in-memory event emitter and no engine or target is executed.
const turn = () => new Promise(resolve => setImmediate(resolve));
function backgroundFixture(t, admissions) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-open-jobs-'));
  const target = path.join(home, 'inert.txt');
  fs.writeFileSync(target, 'not an executable');
  const children = [], requests = [], jobs = [], effects = [], tools = new Map();
  let manager;
  const track = WorkerManager.prototype.trackJob;
  t.mock.method(WorkerManager.prototype, 'trackJob', function (...args) {
    if (!manager && admissions) this.admissions = admissions;
    manager = this;
    this.projects = {
      open: () => ({ projectId: 'project', artifactId: 'artifact' }),
      attachEngine: () => ({ attachmentId: 'attachment', dbRevision: 0 }),
      closeAttachment() {},
    };
    return track.apply(this, args);
  });
  t.mock.method(WorkerManager.prototype, 'spawnWorker', () => {
    const child = Object.assign(new EventEmitter(), { exitCode: null, __ig5TransportTerminated: true,
      stdin: new EventEmitter(), stdout: new EventEmitter(), stderr: new EventEmitter() });
    child.stdin.write = data => { requests.push(JSON.parse(data)); return true; };
    children.push(child);
    return child;
  });
  const controller = {
    start({ run }) {
      const id = String(jobs.length + 1);
      const progress = [], output = [];
      jobs.push({ id, progress, output, ...run({ id,
        updateProgress: p => progress.push(p), append: text => output.push(text) }) });
      return id;
    },
  };
  t.after(async () => {
    for (const child of children) child.__ig5Client?.dispose();
    manager?.sessions.clear();
    for (const dispose of effects.reverse()) await dispose();
    fs.rmSync(home, { recursive: true, force: true });
  });
  apply({
    tools: { register(tool) { tools.set(tool.name, tool); return () => tools.delete(tool.name); } },
    get: name => name === 'jobs' ? controller : undefined,
    on() { return () => {}; }, inject() { return { dispose() {} }; },
    effect(body) { const dispose = body(); if (typeof dispose === 'function') effects.push(dispose); },
  }, { home, artifactDir: path.join(home, 'artifacts'), projectRoot: path.join(home, 'projects'),
    backgroundOpen: true, toolset: 'core', openTimeoutMs: 2000 });
  const send = message => children.at(-1).stdout.emit('data', Buffer.from(JSON.stringify(message) + '\n'));
  return {
    children, requests, send, target,
    get manager() { return manager; },
    async open(signal) {
      const result = await tools.get('ig5_open').execute({ path: target }, { agent: { id: 'owner' }, signal });
      assert.equal(result.kind, 'background');
      assert.equal(result.jobId, jobs.at(-1).id);
      return jobs.at(-1);
    },
    async ready() {
      await turn();
      send({ ig5: 'ready' });
      await turn();
      assert.equal(requests.at(-1).method, 'open');
    },
    succeed() { send({ id: requests.at(-1).id, result: { target, n_funcs: 2, bits: 64 } }); },
  };
}

for (const cancelled of [0, 1]) {
  test('cancelling the ' + (cancelled ? 'waiter' : 'initiator') + ' leaves the shared open available to its peer', async t => {
    const f = backgroundFixture(t);
    const parent = new AbortController();
    const first = await f.open(parent.signal);
    parent.abort();
    await f.ready();
    const second = await f.open();
    const [leaving, remaining] = cancelled ? [second, first] : [first, second];
    const original = f.manager.get(f.target);
    leaving.cancel('user cancelled');
    leaving.cancel('duplicate');
    assert.equal((await leaving.done).status, 'killed');
    assert.equal(f.manager.jobs.get(leaving.id).detail, 'user cancelled');
    assert.equal(f.manager.jobs.get(remaining.id).state, 'running');
    assert.equal(f.manager.get(f.target), original);
    assert.equal(f.manager.launching.size, 1);
    f.send({ ig5: 'progress', id: f.requests[0].id, payload: { pct: 50 } });
    assert.deepEqual(leaving.progress, []);
    assert.deepEqual(remaining.progress, ['working 50%']);
    f.succeed();
    const done = await remaining.done;
    assert.equal(done.status, 'completed');
    assert.equal(JSON.parse(done.result).n_funcs, 2);
    remaining.cancel('late');
    f.manager.finishJob(leaving.id, 'failed', 'late worker error');
    assert.equal(f.manager.jobs.get(leaving.id).state, 'killed');
    assert.equal(f.manager.jobs.get(remaining.id).state, 'completed');
    assert.equal(f.manager.get(f.target), original);
    assert.equal(f.requests.length, 1);
    assert.equal(f.children.length, 1);
    assert.equal(f.manager.launching.size, 0);
  });
}

for (const phase of ['startup', 'rpc', 'reply']) {
  test('last cancellation during ' + phase + ' reclaims only the pending static worker', async t => {
    const f = backgroundFixture(t);
    const first = await f.open();
    if (phase !== 'startup') await f.ready();
    else await turn();
    const debugKey = f.manager.sessionKey(f.target, 'x64dbg');
    const other = { controlOwner: 'another-agent' };
    f.manager.sessions.set(debugKey, other);
    const close = t.mock.method(f.manager, 'close');
    const attach = t.mock.method(f.manager.projects, 'attachEngine');
    if (phase === 'reply') f.succeed();
    first.cancel('stop');
    assert.equal((await first.done).status, 'killed');
    await turn();
    assert.equal(close.mock.callCount(), 0, 'cancelling a job must never close by path');
    assert.equal(attach.mock.callCount(), 0);
    assert.equal(f.manager.sessions.get(debugKey), other);
    assert.equal(f.manager.get(f.target), undefined);
    assert.equal(f.children[0].__ig5Client.disposed, true);
    assert.equal(f.manager.launching.size, 0);
    assert.equal(f.manager.jobs.get(first.id).state, 'killed');
    assert.equal(first.output.length, 0);
  });
}

test('an open cancelled before admission does not spawn, and a new explicit open can proceed', async t => {
  let admit;
  const f = backgroundFixture(t, new Promise(resolve => { admit = resolve; }));
  const first = await f.open();
  first.cancel();
  assert.equal((await first.done).status, 'killed');
  const next = await f.open();
  assert.equal(f.children.length, 0);
  admit();
  await f.ready();
  f.succeed();
  assert.equal((await next.done).status, 'completed');
  assert.equal(f.children.length, 1);
  assert.equal(f.manager.jobs.get(first.id).state, 'killed');
});

test('an unrelated worker error is reported as a failure, not a cancellation', async t => {
  const f = backgroundFixture(t);
  const job = await f.open();
  await f.ready();
  f.send({ id: f.requests[0].id, error: { code: 'MOCK_OPEN', message: 'controlled open error' } });
  const result = await job.done;
  assert.equal(result.status, 'failed');
  assert.match(result.detail, /controlled open error/);
  assert.equal(f.manager.jobs.get(job.id).state, 'failed');
  assert.equal(f.manager.sessions.size, 0);
});

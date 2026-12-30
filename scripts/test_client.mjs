import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import test from 'node:test';
import { runKnowledge } from '../source/knowledge_catalog.js';
import { WorkerManager } from '../source/worker_manager.js';
import os from 'node:os';
import path from 'node:path';
import { knowledgeHash } from '../source/knowledge_io.js';
import { documentIdentity } from '../source/knowledge_documents.js';
import { publishPublicKnowledgeV2 } from '../source/knowledge_publish_v2.js';
import { publicDocument, publicMethod } from './fixtures/research_v2.mjs';

const source = fs.readFileSync(new URL('../client.js', import.meta.url), 'utf8');
let currentHarness;
const React = {
  createElement: (type, props, ...children) => ({ type, props: props || {}, children: children.flat(Infinity).filter(x => x !== null && x !== undefined && x !== false) }),
  useState(initial) {
    const h = currentHarness, i = h.cursor++;
    if (!(i in h.cells)) h.cells[i] = typeof initial === 'function' ? initial() : initial;
    return [h.cells[i], value => { h.cells[i] = typeof value === 'function' ? value(h.cells[i]) : value; }];
  },
  useRef(initial) { const h = currentHarness, i = h.cursor++; return h.cells[i] ||= { current: initial }; },
  useMemo(fn, deps) {
    const h = currentHarness, i = h.cursor++, old = h.cells[i];
    if (!old || !same(old.deps, deps)) h.cells[i] = { deps, value: fn() };
    return h.cells[i].value;
  },
  useEffect(fn, deps) {
    const h = currentHarness, i = h.cursor++, old = h.effects[i];
    if (!old || !same(old.deps, deps)) h.pending.push(() => { old?.cleanup?.(); h.effects[i] = { deps, cleanup: fn() }; });
  },
};
const same = (a, b) => !!a && !!b && a.length === b.length && a.every((x, i) => Object.is(x, b[i]));
let request = () => { throw new Error('unexpected network call'); };
let api;
const sandbox = { window: { __ModuleLoader__: { load: value => { api = value.factory(name => { assert.equal(name, 'react'); return React; }); } } }, console, URL, URLSearchParams, fetch: (...args) => request(...args), setTimeout, clearTimeout, location: { href: 'http://localhost/test' }, navigator: {} };
vm.runInNewContext(source, sandbox, { filename: 'client.js' });
const ui = api.__test;

test('fusion history renders explicit cross-block, candidate, VM identity and unknown boundaries as safe native cards',()=>{
 for(const value of [{schema:'ig5-cff-state-report-v1',summary:{verifiedRoutes:2,competingVariables:[{}],routes:[{predecessor:0,dispatcher:1,destination:2,status:'verified-in-scope',condition:'<script>literal</script>'}]}},{schema:'ig5-small-vm-check-v1',identities:[{complete:false,missing:['memoryEpoch']}],pairs:[{a:0,b:1,status:'distinct',differences:['tableSha256']}],checks:[{index:0,status:'pass-in-finite-model',cases:32,initialResultSensitivity:true}]},{schema:'ig5-bitvector-verification-v1',status:'pass',original:{nodes:[{},{}]},candidate:{nodes:[{}]}}]){
  const tree=ui.FusionEvidence({report:{id:'owned-history',fusion:{value,responseTruncated:true}}}),rendered=text(tree);assert(rendered.includes('历史摘要'));assert(rendered.includes('尚未重绑'));assert(rendered.includes('预览有省略'));assert(!nodes(tree,n=>n.type==='script'||n.type==='iframe'||n.props.dangerouslySetInnerHTML).length);assert(rendered.includes('未由此升级'));
 }
 assert.equal(ui.FusionEvidence({report:{value:{schema:'unknown-future-schema'}}}),null);
});

test('original article view retains native cards, renders source text safely and follows verified reference links', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ig5-ui-doc-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const body = '# MBA original\n<script>not executable</script>\n' + '原文'.repeat(1600), sourceUrl = 'https://example.com/paper';
  const doc = { schema: 'ig5-source-document-v1', id: documentIdentity(sourceUrl, knowledgeHash(body)), title: 'Original article', author: 'Research author', sourceUrl,
    body, contentSha256: knowledgeHash(body), publishedAt: null, retrievedAt: '2026-10-24T00:00:00.000Z', license: 'test fixture', rightsStatus: 'local-reference-only', methodIds: ['mba-synthesis'], reviewNotes: ['原文代码只作为资料。'] };
  fs.mkdirSync(path.join(root, 'knowledge-v1')); fs.writeFileSync(path.join(root, 'knowledge-v1', 'catalog.json'), JSON.stringify({ schema: 'ig5-knowledge-catalog-v1', cards: [], documents: [doc] }));
  request = async url => {
    const q = new URL(url, 'http://test').searchParams, input = { action: q.get('action') };
    for (const key of ['query','category','generation','cursor']) if (q.has(key)) input[key] = q.get(key);
    for (const key of ['offset','limit']) if (q.has(key)) input[key] = Number(q.get(key));
    if (q.has('id')) input.ref = { id: q.get('id'), sha256: q.get('sha256') };
    return { ok: true, json: async () => ({ data: runKnowledge({ projectRoot: root }, input) }) };
  };
  const h = harness(ui.KnowledgeView); h.render(); await settle(); h.render();
  button(h.tree, '原文').props.onClick(); await settle(); h.render();
  nodes(h.tree, n => n.type === 'button' && text(n).includes('Original article'))[0].props.onClick(); await settle(); h.render();
  assert.equal(button(h.tree, '生成方法应用草稿').props.disabled, true);
  assert(text(h.tree).includes('<script>not executable</script>')); assert.equal(nodes(h.tree, n => n.type === 'script' || n.props.dangerouslySetInnerHTML).length, 0);
  assert(nodes(h.tree, n => n.props.className === 'ig5-card').length > 0); assert(text(h.tree).includes('阅读提示'));
  button(h.tree, '继续读取原文').props.onClick(); await settle(); h.render(); assert(text(h.tree).includes('原文已读完'));
  assert.equal(button(h.tree, '生成方法应用草稿').props.disabled, false);
  button(h.tree, 'MBA：候选合成与独立等价核验').props.onClick(); await settle(); h.render();
  assert(text(h.tree).includes('方法笔记')); assert(text(h.tree).includes('参考原文')); h.unmount();
});

test('v2 typed sources and withdrawn history retain the existing knowledge view and explicit status', async t => {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'ig5-ui-v2-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const published=publishPublicKnowledgeV2({projectRoot:root,expectedGeneration:'absent',upserts:[publicMethod(),publicDocument('v2-ui-document','<script>literal v2 text</script>')],withdrawals:[]});
  request=async url=>{const q=new URL(url,'http://test').searchParams,input={action:q.get('action')};for(const k of ['query','category','generation','cursor'])if(q.has(k))input[k]=q.get(k);for(const k of ['offset','limit'])if(q.has(k))input[k]=Number(q.get(k));if(q.has('id'))input.ref={id:q.get('id'),sha256:q.get('sha256')};return {ok:true,json:async()=>({data:runKnowledge({projectRoot:root},input)})};};
  const h=harness(ui.KnowledgeView);h.render();await settle();h.render();
  nodes(h.tree,n=>n.type==='input' && n.props['aria-label']==='检索研究方法')[0].props.onChange({target:{value:'fixture'}});h.render();button(h.tree,'检索方法').props.onClick();await settle();h.render();
  nodes(h.tree,n=>n.type==='button' && text(n).includes('Fixture research document'))[0].props.onClick();await settle();h.render();assert(text(h.tree).includes('Synthetic test fixture'));
  button(h.tree,'原文').props.onClick();await settle();h.render();
  const ref=runKnowledge({projectRoot:root},{action:'documents'}).items[0].ref;
  publishPublicKnowledgeV2({projectRoot:root,expectedGeneration:published.generation,upserts:[],withdrawals:[{ref,reason:'Fixture correction',replacementRef:null}]});
  nodes(h.tree,n=>n.type==='button' && text(n).includes('Fixture research document'))[0].props.onClick();await settle();h.render();
  assert(text(h.tree).includes('此资料已撤回'));assert(text(h.tree).includes('原创笔记'));assert(text(h.tree).includes('<script>literal v2 text</script>'));assert.equal(nodes(h.tree,n=>n.type==='script' || n.props.dangerouslySetInnerHTML).length,0);h.unmount();
});

test('research view browses real local references, preserves drafts and never submits', async () => {
  let inserted = '', submissions = 0;
  request = async url => {
    const q = new URL(url, 'http://test').searchParams;
    assert.equal(q.get('type'), 'knowledge'); assert.equal(q.has('target'), false); assert.equal(q.has('engine'), false);
    const input = { action: q.get('action') };
    for (const key of ['query','category','generation','cursor']) if (q.has(key)) input[key] = q.get(key);
    for (const key of ['limit','offset']) if (q.has(key)) input[key] = Number(q.get(key));
    if (q.has('id')) input.ref = { id: q.get('id'), sha256: q.get('sha256') };
    return { ok: true, json: async () => ({ data: runKnowledge({}, input) }) };
  };
  const actions = { captureInsertion() { return {}; }, insertText(value) { inserted = value; return true; }, persistDraft() {}, submit() { submissions++; } };
  const h = harness(ui.KnowledgeView, { inputActions: actions }); h.render(); await settle(); h.render();
  assert(text(h.tree).includes('研究资料与方法'));
  nodes(h.tree, n => n.type === 'button' && text(n).includes('MBA：候选合成'))[0].props.onClick(); await settle(); h.render();
  assert(text(h.tree).includes('unknown 保留原式'));
  button(h.tree, '生成方法应用草稿').props.onClick(); h.render();
  button(h.tree, '插入方法草稿（待发送）').props.onClick(); h.render();
  assert.match(inserted, /ig5_profile/); assert.match(inserted, /sha256/); assert.equal(submissions, 0);
  assert(text(h.tree).includes('尚未发送或执行')); h.unmount();
});

test('late research detail and draft cannot cross target or attachment changes', async () => {
  const late = deferred();
  request = async url => {
    const q = new URL(url, 'http://test').searchParams;
    if (q.get('action') === 'read') return late.promise;
    return { ok: true, json: async () => ({ data: runKnowledge({}, { action: 'methods' }) }) };
  };
  const h = harness(ui.KnowledgeView, { target: 'old.exe', engine: 'reverse', session: { attachmentId: 'old' } });
  h.render(); await settle(); h.render(); nodes(h.tree, n => n.type === 'button' && text(n).includes('MBA：候选合成'))[0].props.onClick();
  h.render({ target: 'new.exe', engine: 'reverse', session: { attachmentId: 'new' } });
  const ref = runKnowledge({}, { action: 'search', query: 'MBA' }).items[0].ref;
  late.resolve({ ok: true, json: async () => ({ data: { ...runKnowledge({}, { action: 'read', ref }), body: 'OLD-PRIVATE-RESEARCH' } }) });
  await settle(); h.render(); assert(!text(h.tree).includes('OLD-PRIVATE-RESEARCH')); assert(!text(h.tree).includes('生成方法应用草稿')); h.unmount();
});
const plain = value => JSON.parse(JSON.stringify(value));
function harness(component, props = {}) {
  return { component, props, cells: [], effects: [], pending: [], cursor: 0, tree: null,
    render(nextProps) { if (nextProps) this.props = nextProps; this.cursor = 0; currentHarness = this; this.tree = component(this.props); currentHarness = null; this.pending.splice(0).forEach(fn => fn()); return this.tree; },
    unmount() { this.effects.forEach(e => e?.cleanup?.()); },
  };
}
function nodes(node, predicate) { if (!node || typeof node !== 'object') return []; return (predicate(node) ? [node] : []).concat((node.children || []).flatMap(x => nodes(x, predicate))); }
function text(node) { return typeof node === 'string' || typeof node === 'number' ? String(node) : (node?.children || []).map(text).join(''); }
function button(tree, label) { const found = nodes(tree, n => n.type === 'button' && text(n) === label)[0]; assert.ok(found, `button ${label}`); return found; }
function row(tree, label) { const found = nodes(tree, n => n.type === 'tr' && text(n).includes(label) && typeof n.props.onClick === 'function')[0]; assert.ok(found, `row ${label}`); return found; }
const response = data => ({ ok: true, status: 200, json: async () => ({ data }) });
const mountedSession = { target: 'same.exe', engine: 'reverse', projectId: 'project', artifactId: 'artifact', sha256: '1'.repeat(64), provider: 'ghidra', attachmentId: 'old-owner', dbRevision: 3 };
const scopedResponse = (session, data) => ({ ok: true, status: 200, json: async () => ({ ...session, data: { ...data, _ig5: { ...session } } }) });
const settle = async () => { for (let i = 0; i < 8; i++) await Promise.resolve(); };
function deferred() { let resolve, reject; const promise = new Promise((yes, no) => { resolve = yes; reject = no; }); return { promise, resolve, reject }; }
function markup(node) {
  const escape = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  if (typeof node === 'string' || typeof node === 'number') return escape(node);
  if (!node) return '';
  assert.ok(node.props && Array.isArray(node.children), 'Objects are not valid as a React child');
  assert.equal(node.props.dangerouslySetInnerHTML, undefined, 'renderer must not inject HTML');
  return `<${typeof node.type === 'string' ? node.type : 'component'}>${(node.children || []).map(markup).join('')}</${typeof node.type === 'string' ? node.type : 'component'}>`;
}

test('CFG layout preserves branches, loops and disconnected blocks without invalid edges', () => {
  const graph = ui.layoutCfg({ blocks: [{ id: 0, succs: [1, 2] }, { id: 1, succs: [0] }, { id: 2, succs: [] }, { id: 9, succs: [] }], edges: [{ from: 0, to: 1 }, { from: 0, to: 2 }, { from: 1, to: 0 }, { from: 0, to: 1 }, { from: 0, to: 99 }] });
  assert.equal(graph.nodes.length, 4); assert.equal(graph.edges.length, 3);
  assert.equal(graph.edges[0].label, '分支 1'); assert.equal(graph.edges[1].label, '分支 2'); assert.equal(graph.edges[2].label, '回边');
  assert.ok(graph.edges.every(e => !/NaN|undefined/.test(e.path)));
  assert.equal(new Set(graph.nodes.map(n => `${n.x},${n.y}`)).size, 4);
});

test('investigation reads exact snapshots, drafts through the composer and never executes or submits', async () => {
  const brief = { taskId: 't1', snapshot: { taskRevision: 4, researchRevision: 2 }, question: '<script>question</script>',
    acceptance: { status: 'partial' }, workStatus: 'completed', resourceStatus: 'retained-unknown',
    nextExperiments: [{ rationale: 'missing evidence', request: { tool: 'ig5_decompile', target: 'same.exe', ea: '0x1000' } }] };
  let inserted = '', persisted = 0, requests = [];
  request = async url => { const q = new URL(url, 'http://local').searchParams; requests.push(q);
    assert.equal(q.get('type'),'investigation'); assert(q.has('expected_snapshot'));
    return scopedResponse(mountedSession,q.get('action') === 'list' ? { tasks: [{ taskId: 't1', taskRevision: 4, goal: 'Task One' }] } : brief); };
  const h = harness(ui.InvestigationView,{ target: 'same.exe', engine: 'reverse', session: mountedSession,
    inputActions: { captureInsertion: () => ({ start: 2 }), insertText: value => { inserted = value; return true; }, persistDraft: () => persisted++ } });
  h.render(); await settle(); h.render(); button(h.tree,'Task One').props.onClick(); await settle(); h.render();
  assert(markup(h.tree).includes('&lt;script&gt;question&lt;/script&gt;'));
  assert(text(h.tree).includes('completed') && text(h.tree).includes('partial') && text(h.tree).includes('retained-unknown'));
  assert.equal(requests[1].get('task_revision'),'4');
  button(h.tree,'生成实验草稿 1').props.onClick(); h.render(); await button(h.tree,'插入调查草稿（待发送）').props.onClick();
  assert(inserted.includes('ig5_decompile')); assert.equal(persisted,1); assert.equal(requests.length,3);
  h.unmount();
});

test('investigation hides old task evidence and drafts during same-target database reopen before effects settle', async () => {
  const late = deferred(); let calls = 0;
  request = async url => {
    calls++; const q = new URL(url,'http://local').searchParams;
    return q.get('action') === 'list' ? scopedResponse(mountedSession,{ tasks: [{ taskId: 'old', taskRevision: 1, goal: 'OldTask' }] }) : late.promise;
  };
  const h = harness(ui.InvestigationView,{ target: 'same.exe', engine: 'reverse', session: mountedSession });
  h.render(); await settle(); h.render(); button(h.tree,'OldTask').props.onClick();
  h.render({ target: 'same.exe', engine: 'reverse', session: { ...mountedSession, attachmentId: 'new-owner' } });
  assert(!text(h.tree).includes('OldTask'));
  late.resolve(scopedResponse(mountedSession,{ taskId: 'old', snapshot: { taskRevision: 1 }, question: 'OLD-SECRET-EVIDENCE' }));
  await settle(); h.render(); assert(!text(h.tree).includes('OLD-SECRET-EVIDENCE')); assert(calls >= 3); h.unmount();
});
test('fusion investigation buttons make only exact read proposal drafts and revalidate before composer insertion',async()=>{
 const brief={taskId:'t1',snapshot:{taskRevision:4,researchRevision:2},question:'Owned fixture',nextExperiments:[]};let calls=0,inserted='';request=async url=>{calls++;const q=new URL(url,'http://local').searchParams;return scopedResponse(mountedSession,q.get('action')==='list'?{tasks:[{taskId:'t1',taskRevision:4,goal:'Fixture'}]}:brief);};
 const h=harness(ui.InvestigationView,{target:'same.exe',engine:'reverse',session:mountedSession,inputActions:{captureInsertion:()=>({}),insertText:s=>{inserted=s;return true;}}});h.render();await settle();h.render();button(h.tree,'Fixture').props.onClick();await settle();h.render();const before=calls;
 button(h.tree,'生成实验建议草稿').props.onClick();h.render();assert.equal(calls,before);const draft=nodes(h.tree,n=>n.type==='textarea')[0].props.value;assert(draft.includes('experiment-shadow'));assert(draft.includes('shadow'));assert(!draft.includes('assist'));await button(h.tree,'插入调查草稿（待发送）').props.onClick();assert.equal(calls,before+1);assert(inserted.includes('experiment-shadow'));h.unmount();
});
test('all-analysis mode hides saved fusion detail and late response after target attachment changes',async()=>{
 const late=deferred();request=async url=>{const q=new URL(url,'http://local').searchParams;return q.get('type')==='analyses'?response({items:[analysisItem('old-report')],total:1}):late.promise;};const h=harness(ui.AnalysisView,{target:'A.exe',engine:'ghidra',session:{attachmentId:'a'}});h.render();await settle();h.render();analysisButton(h.tree,'old-report').props.onClick();h.render();h.render({target:'B.exe',engine:'ghidra',session:{attachmentId:'b'}});late.resolve(response({id:'old-report',value:{secret:'OLD-FUSION-DETAIL'}}));await settle();h.render();assert(!text(h.tree).includes('OLD-FUSION-DETAIL'));assert(!nodes(h.tree,n=>n.type===ui.AnalysisEvidence).length);h.unmount();
});

test('pending investigation draft revalidation cannot insert after switching tasks with identical revision numbers', async () => {
  const late = deferred(); let reads = 0, inserted = 0;
  const makeBrief = id => ({ taskId: id, snapshot: { taskRevision: 1, researchRevision: 1 }, question: id,
    nextExperiments: [{ request: { tool: 'ig5_decompile', target: 'same.exe', ea: '0x1000' } }] });
  request = async url => {
    const q = new URL(url,'http://local').searchParams;
    if(q.get('action') === 'list') return scopedResponse(mountedSession,{ tasks: ['One','Two'].map(id => ({ taskId: id, taskRevision: 1, goal: id })) });
    reads++; if(reads === 2) return late.promise;
    return scopedResponse(mountedSession,makeBrief(q.get('id')));
  };
  const h = harness(ui.InvestigationView,{ target: 'same.exe', engine: 'reverse', session: mountedSession,
    inputActions: { captureInsertion: () => ({}), insertText: () => { inserted++; return true; }, persistDraft: () => assert.fail('stale draft persisted') } });
  h.render(); await settle(); h.render(); button(h.tree,'One').props.onClick(); await settle(); h.render();
  button(h.tree,'生成实验草稿 1').props.onClick(); h.render(); const pending = button(h.tree,'插入调查草稿（待发送）').props.onClick();
  button(h.tree,'Two').props.onClick(); await settle(); h.render();
  late.resolve(scopedResponse(mountedSession,makeBrief('One'))); await pending;
  assert.equal(inserted,0); h.unmount();
});

test('large CFG is bounded and truthfully marks truncation', () => {
  const graph = ui.layoutCfg({ blocks: Array.from({ length: 310 }, (_, id) => ({ id, succs: [id + 1] })) });
  assert.equal(graph.nodes.length, 300); assert.equal(graph.truncated, true); assert.equal(graph.edges.length, 299);
});

test('variable highlighting respects identifiers and never interprets source as HTML', () => {
  const parts = plain(ui.highlightParts('key = monkey + key2 + key; // <script>x</script>', 'key'));
  assert.deepEqual(parts.filter(p => p.match).map(p => p.text), ['key', 'key']);
  const tree = { type: 'pre', props: {}, children: ui.renderCodeLines([{ line_no: 19, code: '<img src=x onerror=alert(1)> key' }], 'key') };
  assert.ok(markup(tree).includes('&lt;img')); assert.ok(!markup(tree).includes('<img'));
  assert.equal(ui.highlightParts('a.b + aXb', 'a.b').filter(p => p.match).length, 1);
});

test('audit normalization uses actual nested journal fields and preserves offset zero', () => {
  const item = ui.normalizeAudit({ ts: '2026-10-09T00:00:00Z', tool: 'ig5_patch_bytes', args: { target: 'C:/sample.exe', ea: '0x401000' }, detail: { before: '90', after: 'cc', fileOffset: 0 }, isError: false });
  assert.equal(item.target, 'C:/sample.exe'); assert.equal(item.ea, '0x401000'); assert.equal(item.fileOffset, 0); assert.equal(item.before, '90');
  assert.equal(ui.normalizedTarget('C:/A/B.EXE'), ui.normalizedTarget('c:\\a\\b.exe'));
  assert.equal(ui.normalizeAudit({ result: { isError: true, value: 'failed' } }).isError, true);
});

test('audit normalization prefers executed backend evidence and preserves legacy Reverse history', () => {
  const inferred = ui.normalizeAudit({ args: { target: 'a.exe' }, detail: { _ig5: { engine: 'ghidra' } } });
  assert.equal(inferred.engine, 'ghidra', 'omitting engine must not relabel a Ghidra result as Reverse');
  const inferredTarget = ui.normalizeAudit({ args: { action: 'define' }, detail: { _ig5: { target: 'a.exe', engine: 'ghidra' } } });
  assert.equal(inferredTarget.target, 'a.exe'); assert.equal(inferredTarget.engine, 'ghidra');
  assert.equal(ui.normalizeAudit({ args: { target: 'original.exe' }, detail: { _ig5: { target: 'executed.exe' } } }).target, 'executed.exe');
  assert.equal(ui.normalizeAudit({ args: { target: 'original.exe' }, detail: { destination: { target: 'destination.exe' }, _ig5: { target: 'source.exe' } } }).target, 'destination.exe');
  assert.equal(ui.normalizeAudit({ args: { engine: 'reverse' }, detail: { _ig5: { engine: 'ghidra' } } }).engine, 'ghidra');
  assert.equal(ui.normalizeAudit({ args: { engine: 'reverse' }, detail: { destination: { engine: 'ghidra' }, _ig5: { engine: 'reverse' } } }).engine, 'ghidra');
  assert.equal(ui.normalizeAudit({ args: { target: 'a.exe' } }).engine, 'reverse', 'unbound legacy history retains its original backend');
});

test('structure draft serializes target and C declaration without executing a write', () => {
  const declaration = 'struct Packet { char value[32]; };\n// "quoted"';
  const draft = ui.buildStructDraft('C:\\samples\\a.exe', declaration);
  assert.doesNotMatch(draft, /免审批|全自动/);
  const args = JSON.parse(draft.slice(draft.indexOf('{')));
  assert.equal(args.action, 'define'); assert.equal(args.decl, declaration); assert.equal(args.target, 'C:\\samples\\a.exe'); assert.equal(args.op, undefined);
});

test('structure editor inserts an editable draft through native selection APIs without submit/fetch', () => {
  const calls = [], span = { revision: 4, start: 7, end: 7 };
  const h = harness(ui.StructEditor, { target: 'sample.exe', inputActions: { captureInsertion: () => span, insertText: (...args) => { calls.push(['insert', ...args]); return true; }, persistDraft: () => calls.push(['persist']), submit: () => { throw new Error('must not submit'); } } });
  h.render(); button(h.tree, '生成调用草稿').props.onClick(); h.render();
  const draft = nodes(h.tree, n => n.type === 'textarea' && n.props['aria-label'] === '待发送工具调用草稿')[0];
  draft.props.onChange({ target: { value: draft.props.value + '\n请先核查类型名。' } }); h.render();
  button(h.tree, '插入会话草稿（待发送）').props.onClick(); h.render();
  assert.equal(calls[0][0], 'insert'); assert.equal(calls[0][2], span); assert.ok(calls[0][1].includes('请先核查类型名。')); assert.equal(calls[1][0], 'persist'); assert.match(text(h.tree), /尚未发送或执行/);
});

test('structure editor retains draft when composer is unavailable or refuses stale insertion', () => {
  const h = harness(ui.StructEditor, { target: 'sample.exe' }); h.render(); button(h.tree, '生成调用草稿').props.onClick(); h.render(); button(h.tree, '插入会话草稿（待发送）').props.onClick(); h.render();
  assert.match(text(h.tree), /复制下方草稿/);
  assert.ok(nodes(h.tree, n => n.type === 'textarea' && n.props['aria-label'] === '待发送工具调用草稿')[0].props.value.includes('ig5_struct'));
  const locked = harness(ui.StructEditor, { target: 'sample.exe', inputActions: { captureInsertion: () => ({}), insertText: () => false, persistDraft: () => assert.fail('must not persist rejected insertion') } });
  locked.render(); button(locked.tree, '生成调用草稿').props.onClick(); locked.render(); button(locked.tree, '插入会话草稿（待发送）').props.onClick(); locked.render(); assert.match(text(locked.tree), /暂不可用/);
});

test('CFG nodes retain double-click and keyboard actions instead of being captured by canvas pan', () => {
  const opened = [], h = harness(ui.CfgGraph, { cfg: { blocks: [{ id: 0, start: '0x1000', end: '0x1004', insns: 1, succs: [] }] }, onOpen: block => opened.push(block.start) });
  h.render(); h.render(); const svg = nodes(h.tree, n => n.type === 'svg')[0], block = nodes(h.tree, n => n.type === 'g' && n.props.role === 'button')[0];
  let captured = false;
  svg.props.onPointerDown({ button: 0, target: { closest: () => true }, currentTarget: { setPointerCapture: () => { captured = true; } } });
  assert.equal(captured, false); block.props.onDoubleClick(); block.props.onKeyDown({ key: 'Enter' }); assert.deepEqual(opened, ['0x1000', '0x1000']);
});

test('request generations reject old selections', () => {
  const gate = ui.makeRequestGate(), first = gate.next(), second = gate.next();
  assert.equal(gate.isCurrent(first), false); assert.equal(gate.isCurrent(second), true); gate.next(); assert.equal(gate.isCurrent(second), false);
});

test('POSIX sample identities remain case-sensitive while Windows spellings match', () => {
  assert.notEqual(ui.normalizedTarget('/home/user/A.exe'), ui.normalizedTarget('/home/user/a.exe'));
  assert.equal(ui.normalizedTarget('C:/A/B.EXE'), ui.normalizedTarget('c:\\a\\b.exe'));
});

test('touch pinch preserves its focal point and clamps zoom; touch blocks open read-only', () => {
  for (const viewport of [{ width: 329, height: 360 }, { width: 900, height: 440 }]) {
    const graph = { width: 624, height: 700 }, fit = ui.cfgFitCamera(graph, viewport.width, viewport.height);
    assert.ok(fit.x >= 11.99 && fit.y >= 11.99);
    assert.ok(fit.x + graph.width * fit.scale <= viewport.width - 11.99);
    assert.ok(fit.y + graph.height * fit.scale <= viewport.height - 11.99);
  }
  const start = ui.cfgPinchStart([{ x: 100, y: 100 }, { x: 200, y: 100 }], { scale: 1, x: 0, y: 0 });
  const camera = ui.cfgPinchCamera(start, [{ x: 50, y: 100 }, { x: 250, y: 100 }]);
  assert.equal(camera.scale, 2); assert.equal(camera.x, -150); assert.equal(camera.y, -100);
  assert.equal(ui.cfgPinchCamera(start, [{ x: -10000, y: 100 }, { x: 10000, y: 100 }]).scale, 4);
  const opened = [], h = harness(ui.CfgGraph, { cfg: { blocks: [{ id: 0, start: '0x1000', succs: [] }] }, onOpen: n => opened.push(n.start) });
  h.render(); const svg = nodes(h.tree, n => n.type === 'svg')[0];
  const event = (id, x, y) => ({pointerType: 'touch',pointerId:id,clientX:x,clientY:y,target:{closest:()=>({getAttribute:()=> '0'})},currentTarget:{setPointerCapture(){},getBoundingClientRect:()=>({width:800,left:0,top:0})}});
  svg.props.onPointerDown(event(1,100,100)); svg.props.onPointerUp(event(1,100,100)); assert.deepEqual(opened, ['0x1000']);
  svg.props.onPointerDown(event(2,100,100)); svg.props.onPointerMove(event(2,130,100)); svg.props.onPointerUp(event(2,130,100)); assert.equal(opened.length,1);
  svg.props.onPointerDown(event(3,100,100)); svg.props.onPointerDown(event(4,200,100));
  svg.props.onPointerMove(event(3,50,100)); svg.props.onPointerMove(event(4,250,100));
  svg.props.onPointerUp(event(3,50,100)); svg.props.onPointerUp(event(4,250,100)); assert.equal(opened.length,1);
  for (const id of [5,6,7]) svg.props.onPointerDown(event(id,100,100));
  for (const id of [5,6,7]) svg.props.onPointerUp(event(id,100,100));
  assert.equal(opened.length,1); h.unmount();
});

test('environment view reports missing local runtime and never assumes mobile execution', () => {
  const h = harness(ui.EnvironmentCard, { config: { host: { id: 'linux-arm64', supported: true }, engines: [{ id: 'ghidra', available: false, source: 'bundled', reason: '<missing ARM64 runtime>' }] } });
  h.render(); assert.match(text(h.tree), /Ghidra · 不可用/); assert.ok(markup(h.tree).includes('&lt;missing ARM64 runtime&gt;'));
  h.render({ config: { host: { id: 'ios-arm64', supported: false }, engines: [] } }); assert.match(text(h.tree), /移动界面可用不代表引擎已移植/); h.unmount();
});

test('environment explains optional Reverse and distinguishes discovery from native readiness', () => {
  const h = harness(ui.EnvironmentCard, { config: { host: { id: 'win32-x64', supported: true }, engines: [{ id: 'reverse', available: false, reason: '未发现本机安装；随包 Ghidra 可用。' }] } });
  h.render(); assert.match(text(h.tree), /Reverse · 不可用/); assert.match(text(h.tree), /未发现本机安装/);
  h.render({ config: { host: { id: 'win32-x64', supported: true }, engines: [{ id: 'reverse', available: true, runtimeReady: null, reason: '尚未验证原生启动' }] } });
  assert.match(text(h.tree), /已发现，待验证/); assert.match(text(h.tree), /尚未验证原生启动/);
  h.render({ config: { host: { id: 'win32-x64', supported: true }, engines: [{ id: 'reverse', available: true, runtimeReady: false, readiness: 'startup-failed', reason: '原生启动检查失败' }] } });
  assert.match(text(h.tree), /Reverse · 启动失败/); assert.doesNotMatch(text(h.tree), /Reverse · 可用/);
  h.render({ config: { host: { id: 'win32-x64', supported: true }, engines: [{ id: 'reverse', available: true, runtimeReady: true, reason: '原生启动检查通过' }] } });
  assert.match(text(h.tree), /Reverse · 可用/); assert.doesNotMatch(text(h.tree), /待验证/); h.unmount();
});

test('bundled Reverse reports its actual provider and startup readiness without requiring an external installation', () => {
  const core = { id: 'reverse', label: 'Reverse · 内置', provider: 'ghidra', distribution: 'bundled', source: 'bundled', available: true, runtimeReady: null, readiness: 'ready-to-start' };
  const config = engine => ({ host: { id: 'win32-x64', supported: true }, engines: [engine] });
  const h = harness(ui.EnvironmentCard, { config: config(core) }); h.render();
  assert.match(text(h.tree), /Reverse · 内置 · 待启动验证/);
  assert.match(text(h.tree), /五代核心与 Ghidra 提供/);
  assert.doesNotMatch(text(h.tree), /Reverse · 不可用|未发现本机安装|已发现，待验证/);
  assert.ok(nodes(h.tree, n => n.type === 'span' && n.props.className === 'ig5-chip warn').some(n => text(n).includes('Reverse')));
  h.render({ config: config({ ...core, runtimeReady: true, readiness: 'startup-verified' }) });
  assert.match(text(h.tree), /Reverse · 内置 · 可用/);
  assert.ok(nodes(h.tree, n => n.type === 'span' && n.props.className === 'ig5-chip read').some(n => text(n).includes('Reverse')));
  h.render({ config: config({ ...core, runtimeReady: false, readiness: 'startup-failed', reason: '内置进程未成功启动' }) });
  assert.match(text(h.tree), /Reverse · 内置 · 启动失败/); assert.doesNotMatch(text(h.tree), /Reverse · 内置 · 可用/);
  h.render({ config: config({ ...core, available: false, readiness: 'missing-runtime', reason: '<runtime.json 缺失>' }) });
  assert.match(text(h.tree), /Reverse · 内置 · 不可用/);
  assert.ok(markup(h.tree).includes('&lt;runtime.json 缺失&gt;')); h.unmount();
});

test('pending lazy CFG reads cannot replace a newer function or survive same-function reload', async () => {
  const cfgReads = [];
  request = url => {
    const q = new URL(url, 'http://test').searchParams, type = q.get('type'), ea = q.get('ea');
    if (type === 'cfg') { const d = deferred(); cfgReads.push({ ea, d }); return d.promise; }
    return Promise.resolve(response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'one' }, { ea: '0x2000', name: 'two' }], total: 2 } : type === 'decompile' ? { ea, code: 'return 0;' } : { rows: [] }));
  };
  const h = harness(ui.FunctionsView, { target: '/home/sample.exe' }); h.render(); await settle(); h.render();
  row(h.tree, 'one').props.onClick(); h.render(); button(h.tree, '控制流 (CFG)').props.onClick(); h.render();
  row(h.tree, 'two').props.onClick(); h.render(); row(h.tree, 'two').props.onClick(); h.render();
  assert.equal(cfgReads.length, 3);
  cfgReads[2].d.resolve(response({ blocks: [], marker: 'current' })); await settle(); h.render();
  for (const old of cfgReads.slice(0, 2)) old.d.resolve(response({ blocks: [], marker: 'stale' }));
  await settle(); h.render(); assert.equal(nodes(h.tree, n => n.type === ui.CfgGraph)[0].props.cfg.marker, 'current'); h.unmount();
});

test('rapid function selections keep newest code, CFG and variable data', async () => {
  const pending = new Map();
  request = url => {
    const q = new URL(url, 'http://test').searchParams, type = q.get('type'), ea = q.get('ea');
    if (type === 'funcs') return Promise.resolve(response({ funcs: [{ ea: '0x1000', name: 'first', size: 4 }, { ea: '0x2000', name: 'second', size: 4 }], total: 2 }));
    const d = deferred(); pending.set(`${type}:${ea}`, d); return d.promise;
  };
  const h = harness(ui.FunctionsView, { target: 'sample.exe' }); h.render(); await settle(); h.render();
  row(h.tree, 'first').props.onClick(); h.render(); row(h.tree, 'second').props.onClick();
  assert.ok(!pending.has('cfg:0x2000') && !pending.has('slice:0x2000'), 'heavy views are requested on selection of that view');
  for (const ea of ['0x2000', '0x1000']) for (const type of ['decompile', 'xrefs', 'calls']) pending.get(`${type}:${ea}`).resolve(response(type === 'decompile' ? { ea, name: ea === '0x2000' ? 'second' : 'first', code: `code-${ea}` } : { rows: [] }));
  await settle(); h.render(); assert.match(text(h.tree), /code-0x2000/); assert.ok(!text(h.tree).includes('code-0x1000'));
  button(h.tree, '控制流 (CFG)').props.onClick(); h.render(); pending.get('cfg:0x2000').resolve(response({ blocks: [], edges: [], marker: '0x2000' })); await settle(); h.render(); assert.equal(nodes(h.tree, n => n.type === ui.CfgGraph)[0].props.cfg.marker, '0x2000');
  button(h.tree, '变量与切片').props.onClick(); h.render(); pending.get('slice:0x2000').resolve(response({ variables: [{ name: 'v-0x2000' }] })); await settle(); h.render(); assert.match(text(h.tree), /v-0x2000/); assert.ok(!text(h.tree).includes('v-0x1000')); h.unmount();
});

test('focused variable click requests var and highlights returned source line', async () => {
  const urls = [];
  request = url => {
    urls.push(url); const q = new URL(url, 'http://test').searchParams, type = q.get('type');
    return Promise.resolve(response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main', size: 4 }], total: 1 } : type === 'decompile' ? { ea: '0x1000', name: 'main', code: 'key = 2;' } : type === 'slice' ? { variables: [{ name: 'key', type: 'int', size: 4 }], slice_lines: q.get('var') ? [{ line_no: 4, code: 'key = 2;' }] : [] } : type === 'cfg' ? { blocks: [], edges: [] } : { rows: [] }));
  };
  const h = harness(ui.FunctionsView, { target: 'sample.exe' }); h.render(); await settle(); h.render(); row(h.tree, 'main').props.onClick(); await settle(); h.render(); button(h.tree, '变量与切片').props.onClick(); h.render(); await settle(); h.render(); row(h.tree, 'key').props.onClick(); await settle(); h.render();
  assert.ok(urls.some(url => new URL(url, 'http://test').searchParams.get('var') === 'key')); assert.equal(nodes(h.tree, n => n.type === 'mark').map(text).join(''), 'key'); h.unmount();
});

test('failed xrefs or calls remain explicit while the independently successful result stays navigable', async () => {
  for (const failingType of ['xrefs', 'calls']) {
    const successfulType = failingType === 'xrefs' ? 'calls' : 'xrefs';
    const navigations = [];
    request = url => {
      const type = new URL(url, 'http://fixture').searchParams.get('type');
      if (type === failingType) return Promise.resolve({ ok: true, status: 200, json: async () => ({ error: '<native read failed>' }) });
      return Promise.resolve(response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 }
        : type === 'decompile' ? { ea: '0x1000', name: 'main', code: 'return 1;' }
        : successfulType === 'calls' ? { calls: [{ ea: '0x2000', name: 'callee-ok', refs: 1 }] }
        : { hits: [{ target: '0x1000', other: '0x2004', func_ea: '0x2000', func: 'caller-ok' }] }));
    };
    const props = { target: 'same.exe', engine: 'reverse' };
    const h = harness(ui.FunctionsView, props); h.render(); await settle(); h.render(); row(h.tree, 'main').props.onClick(); await settle(); h.render();
    h.render({ ...props, onNavigate: value => navigations.push(value) });
    assert.match(text(h.tree), /读取失败/); assert.match(text(h.tree), /<native read failed>/);
    assert.ok(!text(h.tree).includes('无外部交叉调用记录'), 'a failed read is not proof that no relations exist');
    assert.ok(markup(h.tree).includes('&lt;native read failed&gt;'), 'failure messages are escaped text');
    const success = nodes(h.tree, n => n.type === 'span' && typeof n.props.onClick === 'function' && text(n).includes(successfulType === 'calls' ? 'callee-ok' : 'caller-ok'))[0];
    assert.ok(success, 'the successful section remains visible'); success.props.onClick();
    assert.equal(navigations[0].ea, '0x2000'); h.unmount();
  }
});

// These fields are the real worker contracts, not the historical preview's
// rows/str aliases: ig5_worker.py and adapters/ghidra/worker.py agree on
// xrefs.hits, calls.calls and strings[].text; listing uses items or rows.
test('real worker calls and xref fields render names and navigate to the function or raw source address', async () => {
  for (const engine of ['reverse', 'ghidra']) {
    const navigations = [];
    request = url => {
      const type = new URL(url, 'http://fixture').searchParams.get('type');
      return Promise.resolve(response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 }
        : type === 'decompile' ? { ea: '0x1000', name: 'main', code: 'return 1;' }
        : type === 'calls' ? { calls: [{ ea: '0x2000', name: 'real-callee', refs: 1 }], total: 1 }
        : { hits: [{ target: '0x1000', other: '0x3004', func: 'real-caller', func_ea: '0x3000' },
                   { target: '0x1000', other: '0x4004', func: null, func_ea: null }], total: 2 }));
    };
    const h = harness(ui.FunctionsView, { target: 'real.exe', engine });
    h.render(); await settle(); h.render(); row(h.tree, 'main').props.onClick(); await settle(); h.render();
    h.render({ target: 'real.exe', engine, onNavigate: value => navigations.push(value) });
    assert.match(text(h.tree), /1 个子调用 · 2 个交叉引用/); assert.ok(!text(h.tree).includes('无外部交叉调用记录'));
    for (const label of ['real-callee', 'real-caller', '0x4004']) {
      const chip = nodes(h.tree, n => n.type === 'span' && typeof n.props.onClick === 'function' && text(n).includes(label))[0];
      assert.ok(chip, label + ' must remain visible'); chip.props.onClick();
    }
    assert.deepEqual(navigations.map(value => value.ea), ['0x2000', '0x3000', '0x4004']); h.unmount();
  }
});

test('real worker string text is displayed, filtered and linked through hits references', async () => {
  for (const engine of ['reverse', 'ghidra']) {
    const navigations = [];
    request = url => Promise.resolve(response(new URL(url, 'http://fixture').searchParams.get('type') === 'strings'
      ? { strings: [{ ea: '0x5000', length: 10, text: 'packet-key' }, { ea: '0x6000', length: 5, text: 'other' }], total: 2 }
      : { hits: [{ target: '0x5000', other: '0x1004', func_ea: '0x1000', func: 'decode-packet' }], total: 1 }));
    const h = harness(ui.StringsView, { target: 'real.exe', engine, onNavigate: value => navigations.push(value) });
    h.render(); await settle(); h.render(); assert.match(text(h.tree), /packet-key/); assert.ok(!text(h.tree).includes('undefined'));
    nodes(h.tree, n => n.type === 'input')[0].props.onChange({ target: { value: 'packet' } }); h.render();
    assert.match(text(h.tree), /匹配 1 \/ 2 项/); assert.ok(!nodes(h.tree, n => n.type === 'td').map(text).includes('other'));
    button(h.tree, '查引用').props.onClick(); await settle(); h.render(); button(h.tree, 'decode-packet · 0x1000').props.onClick();
    assert.equal(navigations[0].ea, '0x1000'); h.unmount();
  }
});

test('both real listing contracts render numeric permissions and imports without invalid React values', async () => {
  for (const [engine, key] of [['reverse', 'items'], ['ghidra', 'rows']]) {
    request = url => {
      const kind = new URL(url, 'http://fixture').searchParams.get('kind');
      const entries = kind === 'imports' ? [{ module: 'fixture.dll', ea: '0x8000', name: 'real_import', ordinal: 0 }]
        : [0, 5, 6, 7].map((perm, index) => ({ name: 'segment' + index, start: '0x1000', end: '0x2000', size: 4096, class: 'CODE', perm }));
      return Promise.resolve(response({ kind, [key]: entries, total: entries.length }));
    };
    const h = harness(ui.ListingView, { target: 'real.exe', engine }); h.render(); await settle(); h.render();
    assert.match(text(h.tree), /segment0/); assert.match(text(h.tree), /segment3/); markup(h.tree);
    const permissions = nodes(h.tree, n => n.type === 'td').map(text);
    for (const expected of ['---', 'r-x', 'rw-', 'rwx']) assert.ok(permissions.includes(expected), engine + ': ' + expected);
    button(h.tree, '导入函数 (Imports)').props.onClick(); h.render(); await settle(); h.render();
    assert.match(text(h.tree), /real_import/); assert.match(text(h.tree), /fixture.dll/); h.unmount();
  }
});

test('missing Ghidra type ordinal and slice role are displayed as unprovided', async () => {
  request = url => {
    const type = new URL(url, 'http://fixture').searchParams.get('type');
    return Promise.resolve(response(type === 'struct' ? { items: [{ name: 'Packet', size: 8, is_struct: true }] }
      : type === 'listing' ? { rows: [] } : type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 }
      : type === 'decompile' ? { ea: '0x1000', name: 'main', code: 'return 1;' }
      : type === 'slice' ? { variables: [{ name: 'unknown-role', type: 'int', size: 4 }], slice_lines: [] } : { rows: [] }));
  };
  const listing = harness(ui.ListingView, { target: 'real.exe', engine: 'ghidra' }); listing.render(); await settle(); listing.render();
  button(listing.tree, '结构体与类型 (Structs)').props.onClick(); listing.render(); await settle(); listing.render();
  assert.match(text(listing.tree), /Packet/); assert.match(text(listing.tree), /—/); assert.ok(!text(listing.tree).includes('undefined')); listing.unmount();
  const functions = harness(ui.FunctionsView, { target: 'real.exe', engine: 'ghidra' }); functions.render(); await settle(); functions.render();
  row(functions.tree, 'main').props.onClick(); await settle(); functions.render();
  button(functions.tree, '变量与切片').props.onClick(); functions.render(); await settle(); functions.render();
  const variableRow = nodes(functions.tree, n => n.type === 'tr' && text(n).includes('unknown-role'))[0];
  assert.match(text(variableRow), /角色未提供/); assert.ok(!text(variableRow).includes('局部变量')); functions.unmount();
});

test('malformed native relation arrays are explicit failures even when a legacy rows alias is empty', async () => {
  request = url => {
    const type = new URL(url, 'http://fixture').searchParams.get('type');
    return Promise.resolve(response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 }
      : type === 'decompile' ? { ea: '0x1000', name: 'main', code: 'return 1;' }
      : type === 'calls' ? { calls: [null], rows: [] } : { hits: 'invalid-native-data', rows: [] }));
  };
  const h = harness(ui.FunctionsView, { target: 'real.exe' }); h.render(); await settle(); h.render();
  row(h.tree, 'main').props.onClick(); await settle(); h.render();
  assert.match(text(h.tree), /分析数据格式无效: xrefs.hits/); assert.match(text(h.tree), /分析数据格式无效: calls.calls/);
  assert.ok(!text(h.tree).includes('无外部交叉调用记录')); h.unmount();
});

test('related HTTP and network failures never paint empty success or overwrite a newer function', async () => {
  const pending = [];
  request = url => {
    const q = new URL(url, 'http://fixture').searchParams, type = q.get('type');
    if (type === 'funcs') return Promise.resolve(response({ funcs: [{ ea: '0x1000', name: 'old' }, { ea: '0x2000', name: 'new' }], total: 2 }));
    if (type === 'decompile') return Promise.resolve(response({ ea: q.get('ea'), name: q.get('ea'), code: 'return 1;' }));
    if (q.get('ea') === '0x1000') { const d = deferred(); pending.push({ type, d }); return d.promise; }
    return Promise.resolve(response({ rows: [] }));
  };
  const h = harness(ui.FunctionsView, { target: 'same.exe', engine: 'reverse' }); h.render(); await settle(); h.render();
  row(h.tree, 'old').props.onClick(); await settle(); h.render();
  assert.match(text(h.tree), /正在读取关联调用链/); assert.ok(!text(h.tree).includes('0 个子调用'));
  assert.ok(!text(h.tree).includes('无外部交叉调用记录'), 'pending reads must not look like confirmed empty results');
  row(h.tree, 'new').props.onClick(); await settle(); h.render();
  for (const item of pending) if (item.type === 'xrefs') item.d.resolve({ ok: false, status: 503 }); else item.d.reject(new Error('old network failure'));
  await settle(); h.render(); assert.ok(!text(h.tree).includes('503')); assert.ok(!text(h.tree).includes('old network failure'));
  assert.match(text(h.tree), /无外部交叉调用记录/, 'confirmed empty reads for the newer selection remain valid'); h.unmount();

  request = url => {
    const type = new URL(url, 'http://fixture').searchParams.get('type');
    if (type === 'xrefs') return Promise.resolve({ ok: false, status: 503 });
    if (type === 'calls') return Promise.reject(new Error('current network failure'));
    return Promise.resolve(response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 } : { ea: '0x1000', name: 'main', code: 'return 1;' }));
  };
  const errors = harness(ui.FunctionsView, { target: 'same.exe', engine: 'reverse' }); errors.render(); await settle(); errors.render(); row(errors.tree, 'main').props.onClick(); await settle(); errors.render();
  assert.match(text(errors.tree), /HTTP 503/); assert.match(text(errors.tree), /current network failure/);
  assert.ok(!text(errors.tree).includes('无外部交叉调用记录')); errors.unmount();
});

test('switching target invalidates pending function reads and removes old code', async () => {
  const pending = [];
  request = url => {
    const q = new URL(url, 'http://test').searchParams;
    if (q.get('type') === 'funcs') return Promise.resolve(response({ funcs: [{ ea: '0x1000', name: q.get('target'), size: 4 }], total: 1 }));
    const d = deferred(); pending.push({ d, type: q.get('type') }); return d.promise;
  };
  const h = harness(ui.FunctionsView, { target: 'old.exe' }); h.render(); await settle(); h.render(); row(h.tree, 'old.exe').props.onClick(); h.render(); h.render({ target: 'new.exe' });
  for (const { d, type } of pending) d.resolve(response(type === 'decompile' ? { ea: '0x1000', name: 'old', code: 'STALE_CODE' } : type === 'cfg' ? { blocks: [], edges: [] } : type === 'slice' ? { variables: [] } : { rows: [] }));
  await settle(); h.render(); assert.ok(!text(h.tree).includes('STALE_CODE')); assert.match(text(h.tree), /new.exe/); assert.match(text(h.tree), /选择函数，查看当前静态引擎/); h.unmount();
});

test('CFG block jump uses only read-only disassembly and displays instructions', async () => {
  const urls = [], block = { id: 0, start: '0x1000', end: '0x1004', succs: [], insns: 1 };
  request = url => { urls.push(url); const q = new URL(url, 'http://test').searchParams, type = q.get('type'); return Promise.resolve(response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main', size: 4 }], total: 1 } : type === 'decompile' ? { ea: '0x1000', name: 'main', code: 'return 0;' } : type === 'cfg' ? { blocks: [block], edges: [] } : type === 'slice' ? { variables: [] } : type === 'disasm' ? { rows: [{ ea: '0x1000', bytes: '90', text: 'nop' }] } : { rows: [] })); };
  const h = harness(ui.FunctionsView, { target: 'sample.exe' }); h.render(); await settle(); h.render(); row(h.tree, 'main').props.onClick(); await settle(); h.render(); button(h.tree, '控制流 (CFG)').props.onClick(); h.render(); await settle(); h.render(); nodes(h.tree, n => n.type === ui.CfgGraph)[0].props.onOpen(block); await settle(); h.render();
  assert.match(text(h.tree), /反汇编（只读）/); assert.match(text(h.tree), /nop/); assert.ok(urls.some(url => url.includes('type=disasm'))); h.unmount();
});

test('audit renderer filters targets, escapes malicious text, paginates and refreshes', async () => {
  const urls = [];
  request = url => { urls.push(url); return Promise.resolve(response({ rows: [{ tool: '<script>alert(1)</script>', args: { target: 'C:/a.exe', ea: '0x1000' }, ts: 'now', detail: { before: '90', after: 'cc', fileOffset: 0 } }, { tool: 'other-target', args: { target: 'C:/b.exe' } }], total: 25, offset: 0, limit: 20 })); };
  const h = harness(ui.PatchesView, { target: 'C:/a.exe' }); h.render(); await settle(); h.render(); assert.ok(!text(h.tree).includes('other-target')); assert.match(text(h.tree), /文件偏移: 0/); assert.ok(markup(h.tree).includes('&lt;script&gt;')); assert.ok(!markup(h.tree).includes('<script>'));
  button(h.tree, '下一页').props.onClick(); h.render(); await settle(); h.render(); assert.ok(urls.some(url => url.includes('offset=20')));
  const before = urls.length; button(h.tree, '刷新记录').props.onClick(); h.render(); await settle(); assert.ok(urls.length > before); h.unmount();
});

test('same target in different engines has a distinct selection and explicit draft engine', () => {
  const reverse = { key: 'same', target: 'C:/a.exe', engine: 'reverse' }, ghidra = { ...reverse, engine: 'ghidra' };
  assert.notEqual(ui.sessionIdentity(reverse), ui.sessionIdentity(ghidra));
  const draft = ui.buildStructDraft('C:/a.exe', 'struct A { int x; };', 'ghidra');
  assert.equal(JSON.parse(draft.slice(draft.indexOf('{'))).engine, 'ghidra');
  assert.equal(ui.parseWorkbenchFocus(JSON.stringify({ v: 1, target: 'a.exe', engine: 'ghidra', ea: '0xfffff80000000001' })).ea, '0xfffff80000000001');
  assert.equal(ui.parseWorkbenchFocus({ kind: 'ig5', v: 1, target: 'a.exe', engine: 'ghidra', ea: '0x1000' }).ea, '0x1000');
  assert.equal(ui.parseWorkbenchFocus({ kind: 'other', v: 1, target: 'a.exe', engine: 'ghidra', ea: '0x1000' }), null);
  assert.equal(ui.parseWorkbenchFocus(null), null);
  assert.equal(ui.parseWorkbenchFocus([]), null);
  assert.equal(ui.parseWorkbenchFocus(JSON.stringify({ v: 1, target: 'a.exe', engine: 'x64dbg', ea: '0x1' })), null);
  assert.equal(ui.parseWorkbenchFocus(JSON.stringify({ v: 1, target: 'a.exe', engine: 'reverse', ea: 9007199254740992 })), null);
});

test('switching only engine invalidates pending function reads at the same target', async () => {
  const pending = [];
  request = url => {
    const q = new URL(url, 'http://test').searchParams, engine = q.get('engine'), type = q.get('type');
    assert.ok(['reverse', 'ghidra'].includes(engine));
    if (type === 'funcs') return Promise.resolve(response({ funcs: [{ ea: '0x1000', name: `${engine}-main`, size: 4 }], total: 1 }));
    const d = deferred(); pending.push({ d, type, engine }); return d.promise;
  };
  const h = harness(ui.FunctionsView, { target: 'same.exe', engine: 'reverse' }); h.render(); await settle(); h.render(); row(h.tree, 'reverse-main').props.onClick();
  h.render({ target: 'same.exe', engine: 'ghidra' }); await settle(); h.render(); row(h.tree, 'ghidra-main').props.onClick();
  for (const engine of ['ghidra', 'reverse']) for (const item of pending.filter(x => x.engine === engine)) item.d.resolve(response(item.type === 'decompile' ? { ea: '0x1000', name: engine, code: `${engine}-CODE` } : item.type === 'cfg' ? { blocks: [], edges: [] } : item.type === 'slice' ? { variables: [] } : { rows: [] }));
  await settle(); h.render(); assert.match(text(h.tree), /ghidra-CODE/); assert.ok(!text(h.tree).includes('reverse-CODE')); h.unmount();
});

test('workbench excludes dynamic sessions and validates native focus artifact identity', async () => {
  const sessions = [
    { key: 'r', target: 'same.exe', engine: 'reverse', alive: true, projectId: 'p', artifactId: 'a', dbRevision: 2 },
    { key: 'g', target: 'same.exe', engine: 'ghidra', alive: true, projectId: 'p', artifactId: 'a', dbRevision: 3 },
    { key: 'x', target: 'same.exe', engine: 'x64dbg', alive: true },
  ];
  request = () => Promise.resolve({ ok: true, json: async () => ({ sessions, jobs: [] }) });
  let acknowledgements = 0;
  const focus = { v: 1, target: 'same.exe', engine: 'ghidra', artifactId: 'a', projectId: 'p', ea: '0x1000' };
  const props = { viewRequest: { view: 'ig5', focus: JSON.stringify(focus) }, completeViewRequest: () => acknowledgements++ };
  const h = harness(ui.Workbench, props); h.render(); await settle(); h.render(); h.render();
  const overview = nodes(h.tree, node => node.type === ui.OverviewCard)[0];
  assert.equal(overview.props.sessions.length, 2); assert.equal(overview.props.currentSession.engine, 'ghidra');
  assert.equal(nodes(h.tree, node => node.type === ui.FunctionsView)[0].props.focus.ea, '0x1000'); assert.equal(acknowledgements, 1);
  h.render({ ...props, viewRequest: { view: 'ig5', focus: JSON.stringify({ ...focus, artifactId: 'replaced' }) } }); h.render();
  assert.match(text(h.tree), /身份不匹配/);
  h.render({ ...props, viewRequest: { view: 'ig5', focus: { kind: 'ig5', open: true } } }); h.render();
  assert.ok(!text(h.tree).includes('无法识别地址导航请求'));
  assert.equal(acknowledgements, 3);
  h.render({ ...props, viewRequest: { view: 'ig5', focus: { kind: 'other' } } }); h.render();
  assert.match(text(h.tree), /无法识别地址导航请求/);
  h.unmount();
});

test('function navigation calls the host openView contract with a typed ConversationFocus', async () => {
  request = () => Promise.resolve({ ok: true, json: async () => ({ sessions: [{ key: 'g', target: 'same.exe', engine: 'ghidra', alive: true, artifactId: 'a' }], jobs: [] }) });
  const calls = [], h = harness(ui.Workbench, { openView: (...args) => calls.push(args) }); h.render(); await settle(); h.render();
  nodes(h.tree, node => node.type === ui.FunctionsView)[0].props.onNavigate({ ea: '0x1000', name: 'main' });
  assert.equal(calls.length, 1); assert.equal(calls[0][0], 'ig5');
  const focus = calls[0][1]; assert.equal(typeof focus, 'object'); assert.equal(focus.kind, 'ig5'); assert.equal(focus.v, 1); assert.equal(focus.engine, 'ghidra'); assert.equal(focus.target, 'same.exe'); assert.equal(focus.artifactId, 'a'); assert.equal(focus.ea, '0x1000'); h.unmount();
});

test('DSH 0.3 client registers ConversationViewDefinition for ig5 focus and badge emits open-only focus', () => {
  assert.deepEqual([...api.inject], ['slots', 'uiConversation']);
  const views = [], slotEntries = [];
  api.apply({
    uiConversation: { views: { register: def => { views.push(def); return () => {}; } } },
    slots: {
      inject: (_name, cb) => cb(),
      register: (opts, comp) => { slotEntries.push({ opts, comp }); return () => {}; },
    },
  });
  assert.equal(views.length, 1);
  assert.equal(views[0].target, 'ig5');
  assert.deepEqual([...views[0].accepts], ['ig5']);
  const builder = views[0].create();
  assert.equal(builder.replace(), builder.empty);
  assert.equal(builder.apply(), builder.empty);
  const badgeEntry = slotEntries.find(e => e.opts.id === 'ig5-badge');
  assert.ok(badgeEntry);
  const opened = [];
  const idleBadgeEl = badgeEntry.comp({ openView: (...args) => opened.push(args), useProjection: () => ({ calls: 0, errors: 0, running: null }) });
  const bhIdle = harness(idleBadgeEl.type, idleBadgeEl.props);
  bhIdle.render();
  assert.equal(nodes(bhIdle.tree, n => n.props.className === 'ig5-badge').length, 0, 'Unused session must hide composer IG5 badge (#49)');
  bhIdle.unmount();

  const badgeEl = badgeEntry.comp({ openView: (...args) => opened.push(args), useProjection: () => ({ calls: 1, errors: 0 }) });
  const bh = harness(badgeEl.type, badgeEl.props);
  bh.render();
  const badgeNode = nodes(bh.tree, n => n.props.className === 'ig5-badge')[0];
  badgeNode.props.onClick();
  assert.equal(opened.length, 1);
  assert.equal(opened[0][0], 'ig5');
  assert.equal(opened[0][1].kind, 'ig5');
  assert.equal(opened[0][1].open, true);
  bh.unmount();
});

test('static close/reopen between feed polls remounts results even at the same artifact and revision', async () => {
  const session = { key: 'same', target: 'same.exe', engine: 'reverse', alive: true, projectId: 'p', artifactId: 'a', sha256: 'hash', provider: 'ghidra', attachmentId: 'old-owner', dbRevision: 3 };
  request = () => Promise.resolve({ ok: true, json: async () => ({ sessions: [session], jobs: [] }) });
  const h = harness(ui.Workbench, {}); h.render(); await settle(); h.render();
  const original = nodes(h.tree, n => n.type === ui.FunctionsView)[0];
  const feedCell = h.cells.findIndex(cell => cell && Array.isArray(cell.sessions));
  assert.ok(feedCell >= 0, 'actual feed state is present');
  // There is no intermediate empty poll: path, session key, hash and dbRevision all remain unchanged.
  h.cells[feedCell] = { sessions: [{ ...session, attachmentId: 'new-owner' }], jobs: [] }; h.render();
  const replaced = nodes(h.tree, n => n.type === ui.FunctionsView)[0];
  assert.notEqual(replaced.props.key, original.props.key, 'React must dispose old code/CFG/slice state for the replacement owner');
  assert.equal(replaced.props.session.attachmentId, 'new-owner');
  assert.equal(replaced.props.target, original.props.target);
  // An ordinary feed refresh from the same owner preserves the current selection.
  h.cells[feedCell] = { sessions: [{ ...session, attachmentId: 'new-owner', uptimeMs: 4000 }], jobs: [] }; h.render();
  assert.equal(nodes(h.tree, n => n.type === ui.FunctionsView)[0].props.key, replaced.props.key);
  h.unmount();
});

test('static reads send an immutable mounted snapshot and keep its response provenance', async () => {
  const session = { ...mountedSession }, pending = deferred(); let sent;
  request = url => { sent = JSON.parse(new URL(url, 'http://test').searchParams.get('expected_snapshot')); return pending.promise; };
  const read = ui.readData('funcs', session.target, { limit: 1 }, session.engine, session);
  session.attachmentId = 'new-owner'; session.dbRevision++;
  assert.deepEqual(sent, mountedSession, 'request must capture the view identity at dispatch');
  pending.resolve(scopedResponse(mountedSession, { funcs: [], total: 0 }));
  const data = await read;
  assert.deepEqual(plain(data._ig5), mountedSession);
});

test('static reads reject every mismatched outer or worker identity and missing provenance', async () => {
  for (const layer of ['outer', 'worker']) for (const field of Object.keys(mountedSession)) {
    request = () => Promise.resolve({ ok: true, json: async () => {
      const envelope = { ...mountedSession, data: { funcs: [], _ig5: { ...mountedSession } } };
      (layer === 'outer' ? envelope : envelope.data._ig5)[field] = field === 'dbRevision' ? 4 : 'other';
      return envelope;
    } });
    await assert.rejects(ui.readData('funcs', 'same.exe', {}, 'reverse', mountedSession), /会话已变化/, layer + '.' + field);
  }
  for (const envelope of [{ data: { funcs: [] } }, { ...mountedSession, data: { funcs: [] } }, { ...mountedSession, data: { funcs: [], _ig5: {} } }]) {
    request = () => Promise.resolve({ ok: true, json: async () => envelope });
    await assert.rejects(ui.readData('funcs', 'same.exe', {}, 'reverse', mountedSession), /会话已变化/);
  }
});

test('function list distinguishes stale reads from empty results, discards old rows and supports retry', async () => {
  let step = 0, refreshed = 0;
  const stale = deferred();
  request = async url => {
    const query = new URL(url, 'http://test').searchParams;
    assert.equal(query.get('type'), 'funcs');
    assert.deepEqual(JSON.parse(query.get('expected_snapshot')), mountedSession);
    ++step;
    if (step === 1) return scopedResponse(mountedSession, { funcs: [{ ea: '0x1000', name: 'previous-row' }], total: 1 });
    if (step === 2) return stale.promise;
    if (step === 3) return scopedResponse(mountedSession, { funcs: [], total: 0 });
    if (step === 4) return scopedResponse(mountedSession, { funcs: null });
    return scopedResponse(mountedSession, { funcs: [{ ea: '0x2000', name: 'new-row' }], total: 1 });
  };
  const h = harness(ui.FunctionsView, { target: mountedSession.target, engine: mountedSession.engine,
    session: mountedSession, onRefreshFeed: () => { refreshed++; } });
  h.render(); await settle(); row(h.render(), 'previous-row');
  button(h.tree, '全部函数').props.onClick(); h.render();
  assert.doesNotMatch(text(h.render()), /previous-row|0 项/);
  const envelope = await scopedResponse(mountedSession, { funcs: [{ name: 'stale-row', ea: '0x3000' }], total: 1 }).json();
  envelope.data._ig5.dbRevision--;
  stale.resolve({ ok: true, json: async () => envelope });
  await settle();
  const error = nodes(h.render(), n => n.props.role === 'alert')[0];
  assert.match(text(error), /函数列表读取失败.*会话已变化/);
  assert.doesNotMatch(text(h.tree), /previous-row|stale-row|0 项|下一页/);
  button(h.tree, '刷新并重试').props.onClick(); h.render(); await settle();
  assert.match(text(h.render()), /0 项/);
  assert.doesNotMatch(text(h.tree), /读取失败|刷新并重试/);
  button(h.tree, '仅用户代码').props.onClick(); h.render(); await settle();
  assert.match(text(h.render()), /函数列表格式无效/);
  button(h.tree, '刷新并重试').props.onClick(); h.render(); await settle();
  row(h.render(), 'new-row');
  assert.equal(refreshed, 2);
  assert.equal(step, 5);
  h.unmount();
});

test('pre-request reopen cannot paint a new attachment into a view with the old feed', async () => {
  const next = { ...mountedSession, attachmentId: 'new-owner' }, requests = [];
  request = url => {
    const q = new URL(url, 'http://test').searchParams; requests.push(q);
    const type = q.get('type');
    return Promise.resolve(scopedResponse(type === 'funcs' ? mountedSession : next, type === 'funcs'
      ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 }
      : type === 'decompile' ? { ea: '0x1000', code: 'NEW_ATTACHMENT_RESULT' } : type === 'calls' ? { calls: [] } : { hits: [] }));
  };
  const h = harness(ui.FunctionsView, { target: 'same.exe', engine: 'reverse', session: mountedSession });
  h.render(); await settle(); h.render(); row(h.tree, 'main').props.onClick(); await settle(); h.render();
  assert.ok(!text(h.tree).includes('NEW_ATTACHMENT_RESULT'));
  assert.match(text(h.tree), /会话已变化/);
  assert.equal(requests.length, 4);
  assert.ok(requests.every(q => JSON.parse(q.get('expected_snapshot')).attachmentId === 'old-owner'));
  h.unmount();
});

test('all static workbench views and nested IR reads receive the mounted snapshot', async () => {
  request = () => Promise.resolve({ ok: true, json: async () => ({ sessions: [{ ...mountedSession, key: 's', alive: true }], jobs: [] }) });
  const workbench = harness(ui.Workbench); workbench.render(); await settle(); workbench.render();
  for (const [tab, component] of [['funcs', ui.FunctionsView], ['strings', ui.StringsView], ['listing', ui.ListingView], ['scan', ui.ScanView]]) {
    nodes(workbench.tree, n => typeof n.props.onSelectTab === 'function')[0].props.onSelectTab(tab); workbench.render();
    assert.deepEqual(plain(nodes(workbench.tree, n => n.type === component)[0].props.session), { ...mountedSession, key: 's', alive: true });
  }
  workbench.unmount();
  for (const [component, fixture] of [[ui.FunctionsView, { funcs: [], total: 0 }], [ui.StringsView, { strings: [], total: 0 }], [ui.ListingView, { items: [] }], [ui.ScanView, {}], [ui.IrView, { kind: 'pcode' }]]) {
    let count = 0;
    request = url => { count++; assert.deepEqual(JSON.parse(new URL(url, 'http://test').searchParams.get('expected_snapshot')), mountedSession); return Promise.resolve(scopedResponse(mountedSession, fixture)); };
    const h = harness(component, { target: 'same.exe', engine: 'reverse', ea: '0x1000', session: mountedSession }); h.render(); await settle(); h.render();
    assert.ok(count > 0); h.unmount();
  }
  request = url => {
    const type = new URL(url, 'http://test').searchParams.get('type');
    return Promise.resolve(scopedResponse(mountedSession, type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 } : type === 'decompile' ? { ea: '0x1000', code: 'return 1;' } : { rows: [] }));
  };
  const functions = harness(ui.FunctionsView, { target: 'same.exe', engine: 'reverse', session: mountedSession }); functions.render(); await settle(); functions.render();
  row(functions.tree, 'main').props.onClick(); await settle(); functions.render(); button(functions.tree, 'Ghidra p-code').props.onClick(); functions.render();
  assert.deepEqual(plain(nodes(functions.tree, n => n.type === ui.IrView)[0].props.session), mountedSession); functions.unmount();
});

test('incomplete ready attachment identity is rejected before a static fetch', async () => {
  let fetched = false; request = () => { fetched = true; return Promise.resolve(response({})); };
  for (const change of [{ provider: '' }, { dbRevision: -1 }, { dbRevision: -0 }, { sha256: undefined }, { attachmentId: undefined, alive: true }, { attachmentId: null, alive: true }]) await assert.rejects(ui.readData('funcs', 'same.exe', {}, 'reverse', { ...mountedSession, ...change }), /身份尚未就绪/);
  assert.equal(fetched, false);
});

test('persistent analysis audit and cached debug reads retain their independent scope', async () => {
  request = url => { assert.equal(new URL(url, 'http://test').searchParams.has('expected_snapshot'), false); return Promise.resolve(response({ rows: [], state: 'idle' })); };
  for (const type of ['analyses', 'analysis_result', 'approvals', 'debug_state']) await ui.readData(type, 'same.exe', {}, 'reverse', mountedSession);
});

test('static provider and project replacement invalidate view state independently of path', async () => {
  const session = { key: 'same', target: 'same.exe', engine: 'reverse', alive: true, projectId: 'p', artifactId: 'a', sha256: 'hash', provider: 'ghidra', attachmentId: 'owner', dbRevision: 3 };
  request = () => Promise.resolve({ ok: true, json: async () => ({ sessions: [session], jobs: [] }) });
  const h = harness(ui.Workbench, {}); h.render(); await settle(); h.render();
  const original = nodes(h.tree, n => n.type === ui.FunctionsView)[0].props.key;
  const feedCell = h.cells.findIndex(cell => cell && Array.isArray(cell.sessions));
  for (const change of [{ provider: 'commercial' }, { projectId: 'other-project' }, { sha256: 'other-hash' }, { artifactId: 'other-artifact' }, { dbRevision: 4 }]) {
    h.cells[feedCell] = { sessions: [{ ...session, ...change }], jobs: [] }; h.render();
    assert.notEqual(nodes(h.tree, n => n.type === ui.FunctionsView)[0].props.key, original, 'static identity replacement must not inherit native results');
  }
  h.unmount();
});

test('runtime view reads cached debug_state only and escapes register values', async () => {
  const urls = [];
  request = (url, options) => { urls.push(url); assert.equal(options, undefined); return Promise.resolve(response({ state: 'paused', runId: 'run_A', stopSeq: 3, regs: { rax: '<script>unsafe</script>' } })); };
  const h = harness(ui.RuntimeView, { sessions: [{ key: 'x', target: 'a.exe', engine: 'x64dbg' }], refresh: 1 }); h.render(); await settle(); h.render();
  assert.match(text(h.tree), /run_A/); assert.match(text(h.tree), /只读缓存/); assert.ok(markup(h.tree).includes('&lt;script&gt;')); assert.ok(!markup(h.tree).includes('<script>'));
  assert.ok(urls.every(url => { const q = new URL(url, 'http://test').searchParams; return q.get('type') === 'debug_state' && q.get('engine') === 'x64dbg'; })); h.unmount();
});

test('Ghidra IR selection requests explicit level and keeps source distinct', async () => {
  const urls = [];
  request = url => { urls.push(url); return Promise.resolve(response({ kind: 'pcode', operations: ['COPY r0, 1'] })); };
  const h = harness(ui.IrView, { target: 'a.exe', engine: 'ghidra', ea: '0x1000' }); h.render(); await settle(); h.render();
  nodes(h.tree, node => node.type === 'select')[0].props.onChange({ target: { value: 'raw' } }); h.render(); await settle(); h.render();
  assert.ok(urls.some(url => { const q = new URL(url, 'http://test').searchParams; return q.get('type') === 'ir' && q.get('engine') === 'ghidra' && q.get('level') === 'raw' && q.get('limit') === '120'; }));
  assert.match(text(h.tree), /不对应 Reverse/); assert.match(text(h.tree), /COPY r0/); h.unmount();
});

test('deobfuscation view requests only the read-only overlay and rejects a late result after function selection changes', async () => {
  const urls = [], pending = [];
  request = url => { urls.push(url); const query = new URL(url, 'http://test').searchParams;
    return query.get('action') === 'deobfuscate' ? new Promise(resolve => pending.push(resolve)) : Promise.resolve(response({ kind: 'pcode' })); };
  const h = harness(ui.IrView, { target: 'a.exe', engine: 'ghidra', ea: '0x1000' }); h.render(); await settle(); h.render();
  nodes(h.tree, node => node.type === 'select')[0].props.onChange({ target: { value: 'deobfuscate' } }); h.render();
  const query = new URL(urls.at(-1), 'http://test').searchParams;
  assert.equal(query.get('type'), 'microcode'); assert.equal(query.get('action'), 'deobfuscate'); assert.equal(query.get('max_steps'), '100000');
  assert.equal(query.has('rules'), false); assert.match(text(h.tree), /不修改程序/);
  h.render({ ...h.props, ea: '0x2000' });
  pending[0](response({ deobfuscation: { algorithm: 'OLD_SUMMARY_ONLY', constants: ['OLD_FUNCTION_ONLY'] } })); await settle(); h.render();
  assert(!text(h.tree).includes('OLD_FUNCTION_ONLY'));
  assert(!text(h.tree).includes('OLD_SUMMARY_ONLY'));
  pending[1](response({ deobfuscation: { constants: ['NEW_FUNCTION_ONLY'] } })); await settle(); h.render();
  assert.match(text(h.tree), /NEW_FUNCTION_ONLY/);
  h.render({ ...h.props, ea: '0x3000' });
  assert.equal(nodes(h.tree, node => node.props['aria-label'] === '去混淆结论摘要').length, 0);
  h.unmount();
});

test('IR ignores polling telemetry but immediately invalidates on every evidence identity change', async () => {
  const urls = [];
  request = url => { urls.push(url); const snapshot = JSON.parse(new URL(url, 'http://test').searchParams.get('expected_snapshot')); return Promise.resolve(scopedResponse(snapshot, { deobfuscation: { algorithm: 'BOUND_RESULT' } })); };
  let session = { ...mountedSession, key: 'session-1', uptimeMs: 10, lastOp: 'status', progress: 50 };
  const h = harness(ui.IrView, { target: session.target, engine: session.engine, ea: '0x1000', session });
  h.render(); await settle(); h.render();
  control(h.tree, 'p-code 层级').props.onChange({ target: { value: 'deobfuscate' } }); h.render(); await settle(); h.render();
  assert.equal(urls.length, 2); assert.match(text(h.tree), /BOUND_RESULT/);
  for (let tick = 1; tick <= 3; tick++) {
    session = { ...session, uptimeMs: 1000 * tick, lastOp: 'microcode', progress: tick };
    h.render({ ...h.props, session }); await settle(); h.render();
    assert.equal(urls.length, 2); assert.match(text(h.tree), /BOUND_RESULT/);
  }
  for (const field of ['key', 'target', 'engine', 'projectId', 'artifactId', 'sha256', 'provider', 'attachmentId', 'dbRevision']) {
    const before = urls.length;
    session = { ...session, [field]: field === 'dbRevision' ? session[field] + 1 : session[field] + '-changed' };
    h.render({ ...h.props, session });
    assert.doesNotMatch(text(h.tree), /BOUND_RESULT/);
    assert.equal(urls.length, before + 1);
    await settle(); h.render(); assert.match(text(h.tree), /BOUND_RESULT/);
  }
  h.unmount();
});

test('deobfuscation evidence summary precedes huge raw graphs and bounds escaped branch and route previews', async () => {
  const urls = [], evidence = { algorithm: 'sccp-bitvector-v1', partial: false, evidenceTruncated: true,
    branchDecisions: Array.from({ length: 9 }, (_, index) => ({ block: index, ea: '0x1000', condition: '0x0', destination: 20, discarded: [21] })),
    unreachableBlocks: [21], unresolved: [{ opcode: 'LOAD' }], expressionSimplifications: [{ replacement: { opcode: 'INT_XOR' } }], indirectTransfers: [{ targetsResolved: false }],
    dispatcherRoutes: Array.from({ length: 9 }, (_, index) => ({ predecessor: index, dispatcher: 30, destination: 31, pathTruncated: true,
      path: [{ block: 30, destination: 31, condition: '<script>unsafe</script>' }], stateEvidence: [{ ssa: 4, width: 32, value: '0x2' }], stateEvidenceTruncated: true })) };
  request = (url, options) => { urls.push(url); assert.equal(options, undefined); return Promise.resolve(response({ blocks: ['GRAPH_FIRST', 'x'.repeat(65000)], deobfuscation: evidence })); };
  const h = harness(ui.IrView, { target: 'a.exe', engine: 'ghidra', ea: '0x1000' }); h.render(); await settle(); h.render();
  control(h.tree, 'p-code 层级').props.onChange({ target: { value: 'deobfuscate' } }); h.render(); await settle(); h.render();
  const summary = nodes(h.tree, node => node.props['aria-label'] === '去混淆结论摘要')[0];
  assert(summary); assert.match(text(summary), /已返回分支证明：9 · 不可达块：1 · 分发器路径：9 · 未决项：1/);
  assert.match(text(summary), /局部表达式化简：1 · 间接目标依赖切片：1/);
  assert.match(text(summary), /证据截断：是/); assert.match(text(summary), /块 0 @ 0x1000/); assert.match(text(summary), /入口 0 → 分发器 30 → 目标 31/);
  assert.match(text(summary), /SSA 4 = 0x2 \/ 32 位/); assert.match(text(summary), /路径已截断/); assert.match(text(summary), /赋值已截断/);
  assert.match(text(summary), /前 8 条/); assert(!text(summary).includes('块 8 @')); assert(!text(summary).includes('入口 8 →'));
  assert(markup(summary).includes('&lt;script&gt;')); assert(!markup(summary).includes('<script>'));
  assert(text(h.tree).indexOf('去混淆结论') < text(h.tree).indexOf('GRAPH_FIRST'));
  assert.equal(text(nodes(h.tree, node => node.props['aria-label'] === 'IR 原始结果')[0]).length, 64000);
  assert.equal(urls.length, 2); h.unmount();
});

test('deobfuscation summary distinguishes missing counts from explicit empty evidence and partial results', async () => {
  request = () => Promise.resolve(response({ deobfuscation: { partial: true, branchDecisions: [], evidenceTruncated: false } }));
  const h = harness(ui.IrView, { target: 'a.exe', engine: 'ghidra', ea: '0x1000' }); h.render(); await settle(); h.render();
  control(h.tree, 'p-code 层级').props.onChange({ target: { value: 'deobfuscate' } }); h.render(); await settle(); h.render();
  const summary = nodes(h.tree, node => node.props['aria-label'] === '去混淆结论摘要')[0];
  assert.match(text(summary), /算法：未提供/); assert.match(text(summary), /分析范围：不完整/);
  assert.match(text(summary), /已返回分支证明：0 · 不可达块：未提供 · 分发器路径：未提供 · 未决项：未提供/);
  assert.match(text(summary), /返回 0 条不代表不存在/); h.unmount();
});

test('protocol state report summarizes real coverage and validation without invented counts or execution', () => {
  request = () => assert.fail('state summary must not request data or execute tools');
  const report = { id: 'validation-report', value: { state: { status: 'bounded-observation-model', method: 'bounded-future-equivalence-replay',
    coverage: { trainingTraces: 4, includedTraces: 3, excludedTraces: 1, observedEvents: 12 },
    holdout: { accepted: 2, rejected: 1, unknown: 3, model: 'merged-hypothesis' }, sourceResultId: '<script>producer</script>', selectedModel: 'merged-hypothesis', ambiguity: { mergeHypothesis: true } } } };
  const h = harness(ui.AnalysisEvidence, { report }); h.render();
  const summary = nodes(h.tree, node => node.props['aria-label'] === '协议状态结论摘要')[0];
  assert.match(text(summary), /训练轨迹：4 · 纳入：3 · 排除：1 · 已观察事件：12/);
  assert.match(text(summary), /验证：接受 2 · 拒绝 1 · 未知 3 · 模型：merged-hypothesis/);
  assert.match(text(summary), /来源模型报告：<script>producer<\/script> · 选定模型：merged-hypothesis/);
  assert.match(text(summary), /合并假设：有/); assert.match(text(summary), /不能据此还原隐藏服务器状态/);
  assert(markup(summary).includes('&lt;script&gt;')); assert(!markup(summary).includes('<script>'));
  h.render({ report: { id: 'partial-report', responseTruncated: true, value: { state: { coverage: { trainingTraces: 0 }, holdout: {} } } } });
  assert.match(text(h.tree), /训练轨迹：0 · 纳入：未提供/); assert.match(text(h.tree), /验证：接受 未提供 · 拒绝 未提供 · 未知 未提供/);
  assert.match(text(h.tree), /当前报告预览已截断/); assert(!text(h.tree).includes('producer')); h.unmount();
});

test('protocol state drafts preserve model producer and explicit bounded inference without executing', () => {
  const input = { ref: 'sha256:' + 'a'.repeat(64), result_id: '11111111-2222-3333-4444-555555555555' };
  request = () => assert.fail('state draft must not make requests');
  const h = harness(ui.AnalysisDraft, {}); h.render();
  control(h.tree, '数据分析领域').props.onChange({ target: { value: 'protocol' } }); h.render();
  control(h.tree, '数据分析操作').props.onChange({ target: { value: 'state_infer' } }); h.render();
  button(h.tree, '填入分析参数模板').props.onClick(); h.render();
  const options = JSON.parse(control(h.tree, '分析附加参数 JSON').props.value);
  assert.equal(options.state_model.merge, 'future-equivalent');
  assert.equal(options.state_model.max_events, 4096);
  const inference = ui.buildAnalysisDraft('protocol', 'state_infer', input, JSON.stringify(options));
  assert.equal(JSON.parse(inference.slice(inference.indexOf('{'))).action, 'state_infer');
  const validation = ui.buildAnalysisDraft('protocol', 'state_validate', input, JSON.stringify({ state_model: { result_id: '22222222-2222-3333-4444-555555555555', model: 'prefix-tree' } }));
  const value = JSON.parse(validation.slice(validation.indexOf('{')));
  assert.equal(value.input.result_id, input.result_id); assert.equal(value.state_model.result_id, '22222222-2222-3333-4444-555555555555');
  h.unmount();
});

test('bundled Reverse exposes p-code using the Reverse session route and actual Ghidra provider', async () => {
  const session = { ...mountedSession, target: 'a.exe' };
  request = url => {
    const q = new URL(url, 'http://test').searchParams;
    assert.equal(q.get('engine'), 'reverse');
    return Promise.resolve(scopedResponse(session, q.get('type') === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 } : q.get('type') === 'decompile' ? { ea: '0x1000', code: 'return 1;' } : { rows: [] }));
  };
  const props = { target: 'a.exe', engine: 'reverse', session };
  const h = harness(ui.FunctionsView, props); h.render(); await settle(); h.render();
  row(h.tree, 'main').props.onClick(); h.render(); await settle(); h.render();
  button(h.tree, 'Ghidra p-code').props.onClick(); h.render();
  const ir = nodes(h.tree, n => n.type === ui.IrView)[0]; assert.ok(ir); assert.equal(ir.props.engine, 'reverse');
  h.render({ ...props, session: { ...session, provider: 'commercial' } });
  assert.equal(nodes(h.tree, n => n.type === 'button' && text(n) === 'Ghidra p-code').length, 0); h.unmount();
});

test('audit view includes only selected engine at the same target', async () => {
  const rows = [
    { tool: 'ghidra-note', args: { target: 'a.exe', engine: 'ghidra' } },
    { tool: 'ghidra-inferred-note', args: { target: 'a.exe' }, detail: { _ig5: { engine: 'ghidra' } } },
    { tool: 'ig5_sync', args: { target: 'a.exe', engine: 'reverse' }, detail: { destination: { target: 'a.exe', engine: 'ghidra' }, _ig5: { target: 'other.exe', engine: 'reverse' }, note: 'sync destination evidence' } },
    { tool: 'ig5_struct', args: { action: 'define' }, detail: { _ig5: { target: 'a.exe', engine: 'ghidra' }, note: 'inferred struct target' } },
    { tool: 'foreign-executed-note', args: { target: 'a.exe' }, detail: { _ig5: { target: 'other.exe', engine: 'ghidra' } } },
    { tool: 'reverse-note', args: { target: 'a.exe' } },
  ];
  for (const engine of ['ghidra', 'reverse']) {
    request = url => { assert.equal(new URL(url, 'http://test').searchParams.get('engine'), engine); return Promise.resolve(response({ rows, total: rows.length })); };
    const h = harness(ui.PatchesView, { target: 'a.exe', engine }); h.render(); await settle(); h.render();
    if (engine === 'ghidra') {
      assert.match(text(h.tree), /ghidra-note/); assert.match(text(h.tree), /ghidra-inferred-note/); assert.match(text(h.tree), /sync destination evidence/);
      assert.match(text(h.tree), /inferred struct target/); assert.ok(!text(h.tree).includes('reverse-note'));
    } else {
      assert.match(text(h.tree), /reverse-note/); assert.ok(!text(h.tree).includes('ghidra-note'));
      assert.ok(!text(h.tree).includes('ghidra-inferred-note')); assert.ok(!text(h.tree).includes('sync destination evidence'));
      assert.ok(!text(h.tree).includes('inferred struct target'));
    }
    assert.ok(!text(h.tree).includes('foreign-executed-note')); h.unmount();
  }
});

test('overview preserves partial analysis status instead of presenting completion', () => {
  const h = harness(ui.OverviewCard, { currentSession: { target: 'a.exe', engine: 'ghidra', partial: true, n_funcs: 17 }, sessions: [], runningCount: 0 });
  h.render(); assert.match(text(h.tree), /部分分析结果/); assert.ok(!text(h.tree).includes('分析会话就绪'));
  assert.ok(nodes(h.tree, node => node.props?.className === 'ig5-chip warn').length); h.unmount();
});

test('overview exposes the official GitHub project without taking over the workbench', () => {
  const h = harness(ui.OverviewCard, { sessions: [], currentSession: null, runningCount: 0 });
  h.render();
  const links = nodes(h.tree, node => node.type === 'a' && node.props?.className === 'ig5-project-link');
  assert.equal(links.length, 1);
  assert.equal(text(links[0]), 'GitHub 项目 ↗');
  assert.equal(links[0].props.href, 'https://github.com/Minglink/dsh-infinite-gen-5');
  assert.equal(links[0].props.target, '_blank');
  assert.equal(links[0].props.rel, 'noopener noreferrer');
  h.unmount();
});

test('empty workbench uses the configured default and does not imply Reverse analysis', async () => {
  request = () => Promise.resolve({ ok: true, json: async () => ({ config: { engine: 'ghidra' }, sessions: [], jobs: [] }) });
  const h = harness(ui.Workbench, {}); h.render(); await settle(); h.render();
  assert.equal(nodes(h.tree, n => n.type === ui.FunctionsView)[0].props.engine, 'ghidra'); h.unmount();
  const overview = harness(ui.OverviewCard, { sessions: [], currentSession: null, runningCount: 0 });
  overview.render(); assert.match(text(overview.tree), /尚无分析结果/); assert.doesNotMatch(text(overview.tree), /Reverse 分析结果/); overview.unmount();
  const catalog = harness(ui.ToolsMatrixView, {}); catalog.render();
  for (const name of ['ig5_microcode', 'ig5_run_idapython', 'ig5_switches', 'ig5_switch_repair', 'ig5_vtables', 'ig5_sync']) assert.match(text(catalog.tree), new RegExp(name));
  assert.match(text(catalog.tree), /默认 Reverse 内置核心/);
  assert.match(text(catalog.tree), /ig5_microcode 返回实际 IG5\/Ghidra IR/);
  assert.match(text(catalog.tree), /ig5_run_idapython 提供有界兼容 API/);
  assert.doesNotMatch(text(catalog.tree), /仍需已有本机 Reverse/);
  assert.match(text(catalog.tree), /ig5_sync 需要两个静态数据库/);
  assert.match(text(catalog.tree), /ig5_ir level=kernel 无需启动 Java 或商业引擎/);
  assert.match(text(catalog.tree), /跳转表读取、修复与虚表分析也支持 Ghidra/); catalog.unmount();
});

test('runtime target switch never labels the previous target snapshot as the new target', async () => {
  const a = { key: 'a', target: 'A.exe', engine: 'x64dbg', artifactId: 'artifact-A' };
  const b = { key: 'b', target: 'B.exe', engine: 'x64dbg', artifactId: 'artifact-B' };
  const oldRefresh = deferred(), nextTarget = deferred(); let aReads = 0;
  request = url => new URL(url, 'http://test').searchParams.get('target') === 'A.exe'
    ? (++aReads === 1 ? Promise.resolve(response({ state: 'paused', runId: 'run-A', regs: { rip: '0xAAA' } })) : oldRefresh.promise)
    : nextTarget.promise;
  const h = harness(ui.RuntimeView, { sessions: [a, b], refresh: 1 }); h.render(); await settle(); h.render();
  assert.match(text(h.tree), /run-A/);
  h.render({ sessions: [a, b], refresh: 2 });
  nodes(h.tree, node => node.type === 'select')[0].props.onChange({ target: { value: ui.sessionIdentity(b) } });
  h.render(); h.render();
  assert.match(text(h.tree), /B.exe/); assert.ok(!text(h.tree).includes('run-A')); assert.ok(!text(h.tree).includes('0xAAA'));
  oldRefresh.resolve(response({ state: 'paused', runId: 'late-A', regs: { rip: '0xAAA' } })); await settle(); h.render();
  assert.ok(!text(h.tree).includes('late-A'));
  nextTarget.resolve(response({ state: 'paused', runId: 'run-B', regs: { rip: '0xBBB' } })); await settle(); h.render();
  assert.match(text(h.tree), /run-B/); assert.ok(!text(h.tree).includes('0xAAA')); h.unmount();
});

test('runtime replacement at the same path hides the old artifact snapshot', async () => {
  const session = { key: 'same', target: 'same.exe', engine: 'x64dbg', artifactId: 'old', attachmentId: 'old-attachment' };
  const next = deferred(); let reads = 0;
  request = () => ++reads === 1 ? Promise.resolve(response({ runId: 'old-run', regs: { rip: '0xAAA' } })) : next.promise;
  const h = harness(ui.RuntimeView, { sessions: [session], refresh: 1 }); h.render(); await settle(); h.render();
  assert.match(text(h.tree), /old-run/);
  h.render({ sessions: [{ ...session, artifactId: 'new', attachmentId: 'new-attachment' }], refresh: 1 }); h.render();
  assert.ok(!text(h.tree).includes('old-run')); assert.ok(!text(h.tree).includes('0xAAA'));
  next.resolve(response({ runId: 'new-run' })); await settle(); h.render(); assert.match(text(h.tree), /new-run/); h.unmount();
});

const scanFixture = (marker = 'AES S-box') => ({ schemaVersion: 2, sourceEngine: 'ghidra',
  entropies: [{ name: '.rdata', ea: '0x140003000', size: 8192, sampledBytes: 4096, entropy: 7.6543, truncated: true,
    interpretation: 'high entropy is only a compression/encryption/random-data clue', coverage: [{ start: '0x140003000', size: 4096 }] }],
  crypto_markers: [{ name: marker, marker, ea: '0x140003110', kind: 'cipher', constantRole: 'substitution-table',
    evidence: { byteOrder: 'byte-array', verifiedBytes: 256, segment: '.rdata', claim: 'constant bytes match; algorithm use and keys are unproven' } }],
  suspicious_apis: [{ module: 'bcrypt.dll', api: 'BCryptDecrypt', category: 'crypto', ea: '0x140005100',
    addressRole: 'import-slot', addressSpace: 'memory', interpretation: 'import presence is a lead; behavior is unproven' }],
  coverage: { bytesRead: 4096, sampling: 'bounded prefix/middle/suffix; unobserved bytes are not classified' },
  truncated: true, limits: { max_bytes: 4096 }, idb_modified: false,
});
const fingerprintFixture = { abi: 'MSVC', total_functions: 4, library_functions_count: 1, library_ratio: 0.25, user_functions_count: 3, sample_library_funcs: [{ name: 'memcpy' }] };
function control(tree, label) { const found = nodes(tree, n => n.props?.['aria-label'] === label)[0]; assert.ok(found, `control ${label}`); return found; }
function edit(h, label, value) { control(h.tree, label).props.onChange({ target: { value } }); h.render(); }

test('scan normalization accepts canonical structured markers/API evidence and legacy aliases', () => {
  const canonical = ui.normalizeScan(scanFixture());
  assert.equal(canonical.crypto_markers[0].name, 'AES S-box'); assert.equal(canonical.suspicious_apis[0].api, 'BCryptDecrypt');
  assert.equal(canonical.suspicious_apis[0].module, 'bcrypt.dll'); assert.equal(canonical.entropies[0].sampledBytes, 4096); assert.equal(canonical.truncated, true);
  const legacy = ui.normalizeScan({ entropy: [{ segment: '.data', entropy: 6.5 }], crypto: ['MD5 IV', { marker: 'SHA-256 K', ea: '0x2000' }], suspiciousApis: ['recv', { name: 'CryptDecrypt', module: 'advapi32.dll' }] });
  assert.equal(legacy.entropies[0].name, '.data'); assert.equal(legacy.crypto_markers[1].name, 'SHA-256 K');
  assert.equal(legacy.suspicious_apis[0].api, 'recv'); assert.equal(legacy.suspicious_apis[1].api, 'CryptDecrypt');
  assert.equal(ui.normalizeScan({ crypto_markers: [], crypto: ['stale legacy'] }).crypto_markers.length, 0);
});

test('scan renderer uses structured canonical hits as text rather than React object children', async () => {
  const urls = [];
  request = (url, options) => { assert.equal(options, undefined); urls.push(url); return Promise.resolve(response(new URL(url, 'http://test').searchParams.get('type') === 'scan' ? scanFixture('<script>sample-marker</script>') : fingerprintFixture)); };
  const h = harness(ui.ScanView, { target: 'sample.exe', engine: 'ghidra' }); h.render(); await settle(); h.render();
  assert.match(text(h.tree), /bcrypt.dll!BCryptDecrypt/); assert.match(text(h.tree), /7.654/); assert.match(text(h.tree), /采样或截断/);
  assert.ok(markup(h.tree).includes('&lt;script&gt;sample-marker&lt;/script&gt;')); assert.ok(!markup(h.tree).includes('<script>'));
  assert.ok(!text(h.tree).includes('[object Object]')); assert.ok(urls.every(url => new URL(url, 'http://test').searchParams.get('engine') === 'ghidra'));
  h.unmount();
});

test('scan target and engine changes hide old evidence before late responses arrive', async () => {
  const reads = [];
  request = url => { const q = new URL(url, 'http://test').searchParams; const d = deferred(); reads.push({ target: q.get('target'), engine: q.get('engine'), type: q.get('type'), d }); return d.promise; };
  const h = harness(ui.ScanView, { target: 'A.exe', engine: 'reverse' }); h.render();
  h.render({ target: 'B.exe', engine: 'ghidra' });
  for (const r of reads.filter(r => r.target === 'B.exe')) r.d.resolve(response(r.type === 'scan' ? scanFixture('CURRENT') : { ...fingerprintFixture, abi: 'CURRENT-ABI' }));
  await settle(); h.render(); assert.match(text(h.tree), /CURRENT/);
  for (const r of reads.filter(r => r.target === 'A.exe')) r.d.resolve(response(r.type === 'scan' ? scanFixture('STALE') : { ...fingerprintFixture, abi: 'STALE-ABI' }));
  await settle(); h.render(); assert.ok(!text(h.tree).includes('STALE'));
  h.render({ target: 'B.exe', engine: 'reverse' }); assert.ok(!text(h.tree).includes('CURRENT'));
  for (const r of reads.filter(r => r.target === 'B.exe' && r.engine === 'reverse')) r.d.resolve(response(r.type === 'scan' ? scanFixture('NEW-ENGINE') : fingerprintFixture));
  await settle(); h.render(); assert.match(text(h.tree), /NEW-ENGINE/); h.unmount();
});

test('analysis draft serializes explicit data/schema and refuses JSON source/action overrides', () => {
  const input = { encoding: 'hex', data: '000141' };
  const draft = ui.buildAnalysisDraft('protocol', 'decode', input, '{"schema":{"fields":[{"name":"len","type":"u16","offset":0}]},"framing":{"type":"length-prefix"}}', 'A.exe');
  const args = JSON.parse(draft.slice(draft.indexOf('{')));
  assert.deepEqual(args.input, input); assert.equal(args.action, 'decode'); assert.equal(args.target, 'A.exe'); assert.equal(args.schema.fields[0].name, 'len');
  for (const key of ['input', 'action', 'target', 'engine', '__proto__', 'constructor', 'prototype']) assert.throws(() => ui.buildAnalysisDraft('crypto', 'inspect', input, `{"${key}":"override"}`, 'A.exe'), /不能覆盖/);
  for (const params of ['[]', 'null', '"string"', 'invalid JSON']) assert.throws(() => ui.buildAnalysisDraft('crypto', 'inspect', input, params, 'A.exe'));
  assert.throws(() => ui.buildAnalysisDraft('protocol', 'transform', input, '{}'), /无效/); assert.throws(() => ui.buildAnalysisDraft('unknown', 'inspect', input, '{}'));
  assert.equal({}.override, undefined);
});

test('data analysis editor inserts an editable draft and never fetches/submits/executes', () => {
  request = () => assert.fail('draft editing must not call HTTP');
  const calls = [], span = { revision: 5, start: 8, end: 8 };
  const h = harness(ui.AnalysisDraft, { target: 'A.exe', inputActions: { captureInsertion: () => span, insertText: (...args) => { calls.push(['insert', ...args]); return true; }, persistDraft: () => calls.push(['persist']), submit: () => assert.fail('must not submit'), execute: () => assert.fail('must not execute') } });
  h.render(); edit(h, '数据分析领域', 'protocol'); edit(h, '数据分析操作', 'decode'); edit(h, '分析数据来源', 'hex'); edit(h, '分析输入文件或字节', '000141');
  edit(h, '分析附加参数 JSON', '{"framing":{"type":"length-prefix"}}'); button(h.tree, '生成分析草稿').props.onClick(); h.render();
  const draft = control(h.tree, '待发送数据分析草稿'); draft.props.onChange({ target: { value: draft.props.value + '\n请核查长度字段假设。' } }); h.render();
  button(h.tree, '插入会话草稿（待发送）').props.onClick(); h.render();
  assert.equal(calls[0][0], 'insert'); assert.equal(calls[0][2], span); assert.ok(calls[0][1].includes('请核查长度字段假设。')); assert.equal(calls[1][0], 'persist'); assert.match(text(h.tree), /尚未发送或执行/);
  h.unmount();
});

test('analysis source/target edits clear old drafts and stale composer insertion does not persist', () => {
  const h = harness(ui.AnalysisDraft, { target: 'A.exe', inputActions: { captureInsertion: () => ({}), insertText: () => false, persistDraft: () => assert.fail('must not persist refused insertion') } });
  h.render(); edit(h, '分析输入文件或字节', 'C:/captures/one.pcap'); button(h.tree, '生成分析草稿').props.onClick(); h.render();
  button(h.tree, '插入会话草稿（待发送）').props.onClick(); h.render(); assert.match(text(h.tree), /编辑器内容已变化/);
  edit(h, '分析输入文件或字节', 'C:/captures/two.pcap'); assert.equal(nodes(h.tree, n => n.props?.['aria-label'] === '待发送数据分析草稿').length, 0);
  button(h.tree, '生成分析草稿').props.onClick(); h.render(); assert.ok(control(h.tree, '待发送数据分析草稿').props.value.includes('two.pcap'));
  h.render({ ...h.props, target: 'B.exe' }); h.render();
  assert.equal(nodes(h.tree, n => n.props?.['aria-label'] === '待发送数据分析草稿').length, 0); h.unmount();
});

test('automatic recovery and inference editors create bounded templates without submitting or reading keys', () => {
  request = () => assert.fail('draft templates must not execute or fetch');
  const h = harness(ui.AnalysisDraft, { target: 'A.exe', engine: 'ghidra', inputActions: { submit: () => assert.fail('must not submit') } });
  h.render(); edit(h, '分析数据来源', 'hex'); edit(h, '分析输入文件或字节', '010203');
  edit(h, '数据分析操作', 'recover'); assert.match(text(h.tree), /完整候选可用 recipe.key_ref/);
  button(h.tree, '填入分析参数模板').props.onClick(); h.render();
  assert.equal(JSON.parse(control(h.tree, '分析附加参数 JSON').props.value).recovery.max_work_bytes, 16777216);
  button(h.tree, '生成分析草稿').props.onClick(); h.render();
  const recovered = control(h.tree, '待发送数据分析草稿').props.value;
  const cryptoArgs = JSON.parse(recovered.slice(recovered.indexOf('{'))); assert.equal(cryptoArgs.action, 'recover'); assert.equal(cryptoArgs.engine, 'ghidra');
  edit(h, '数据分析领域', 'protocol'); edit(h, '数据分析操作', 'infer'); assert.match(text(h.tree), /独立 holdout_samples/);
  button(h.tree, '填入分析参数模板').props.onClick(); h.render();
  assert.equal(JSON.parse(control(h.tree, '分析附加参数 JSON').props.value).inference.boundary, 'unknown');
  button(h.tree, '生成分析草稿').props.onClick(); h.render();
  const inferred = control(h.tree, '待发送数据分析草稿').props.value; assert.equal(JSON.parse(inferred.slice(inferred.indexOf('{'))).action, 'infer'); h.unmount();
});

test('same-target analysis engine changes hide drafts immediately and preserve the new engine', () => {
  const h = harness(ui.AnalysisDraft, { target: 'A.exe', engine: 'reverse' }); h.render(); edit(h, '分析输入文件或字节', 'C:/one.bin');
  button(h.tree, '生成分析草稿').props.onClick(); h.render(); assert.ok(control(h.tree, '待发送数据分析草稿').props.value.includes('reverse'));
  h.render({ target: 'A.exe', engine: 'ghidra' }); assert.equal(nodes(h.tree, n => n.props?.['aria-label'] === '待发送数据分析草稿').length, 0);
  h.render(); button(h.tree, '生成分析草稿').props.onClick(); h.render(); assert.ok(control(h.tree, '待发送数据分析草稿').props.value.includes('ghidra')); h.unmount();
});

test('explicit recovery and inferred decode drafts retain nested key references and delimiter framing', () => {
  const keyRef = { ref: 'sha256:' + 'b'.repeat(64), result_id: '11111111-2222-3333-4444-555555555555' };
  const draft = ui.buildAnalysisDraft('crypto', 'transform', { encoding: 'hex', data: 'ff' }, JSON.stringify({ recipe: { kind: 'xor', key_ref: keyRef } }), 'A.exe', 'ghidra');
  const args = JSON.parse(draft.slice(draft.indexOf('{'))); assert.deepEqual(args.recipe.key_ref, keyRef); assert.equal(args.recipe.key, undefined);
  const decoded = ui.buildAnalysisDraft('protocol', 'decode', { encoding: 'hex', data: '410a' }, JSON.stringify({ framing: { type: 'delimiter', delimiterHex: '0a', includeDelimiter: true }, schema: { fields: [] } }));
  assert.equal(JSON.parse(decoded.slice(decoded.indexOf('{'))).framing.type, 'delimiter');
});

const analysisItem = (id, target = '', engine = 'ghidra') => ({ id, kind: 'protocol', action: 'decode', createdAt: '2026-10-10T09:00:00Z', ...(target ? { association: { target, engine } } : {}) });

test('evidence reuse keeps producer, exact stream span and sensitive key refs without executing guesses', () => {
  const report = { id: '11111111-2222-3333-4444-555555555555', input: { ref: 'sha256:' + 'a'.repeat(64) }, association: { target: 'A.exe', engine: 'ghidra' }, value: { inference: { format: 'stream' } } };
  const protocol = { framing: { type: 'varint-prefix', maxBytes: 5 }, schema: { fields: [] }, decodeInput: { startOffset: 4, byteLength: 20 } };
  const decoded = ui.analysisReuseDraft(report, protocol, 'protocol'), args = JSON.parse(decoded.slice(decoded.indexOf('{')));
  assert.equal(args.offset, 4); assert.equal(args.length, 20); assert.equal(args.input.result_id, report.id); assert.equal(args.engine, 'ghidra');
  assert.throws(() => ui.analysisReuseDraft({ ...report, value: { inference: { format: 'capture' } } }, protocol, 'protocol'), /捕获容器/);
  assert.throws(() => ui.analysisReuseDraft(report, { ...protocol, decodeInput: { startOffset: -1, byteLength: 20 } }, 'protocol'), /范围/);
  const key = { kind: 'xor', keyComplete: true, keyMaterial: { dataRef: { ref: 'sha256:' + 'b'.repeat(64), sensitive: true } } };
  const decrypt = ui.analysisReuseDraft(report, key, 'crypto'), crypto = JSON.parse(decrypt.slice(decrypt.indexOf('{')));
  assert.equal(crypto.recipe.key_ref.result_id, report.id); assert.equal(crypto.recipe.key, undefined);
  assert.throws(() => ui.analysisReuseDraft(report, { ...key, keyComplete: false }, 'crypto'), /补齐/);
});

test('candidate table and byte preview produce editable reuse/archive drafts without submit or key reads', () => {
  request = () => assert.fail('evidence view must not fetch');
  const inserted = [], report = { id: '11111111-2222-3333-4444-555555555555', input: { ref: 'sha256:' + 'a'.repeat(64) }, value: { previewHex: '010203', inference: { format: 'stream', coverage: { status: 'partial', analyzedGroups: 1, eligibleGroups: 2, skippedGroups: 1 }, candidates: [{ framing: { type: 'tlv', typeSize: 1, lengthSize: 1 }, schema: { fields: [] }, score: 0.7, validation: { status: 'not-requested' }, decodeInput: { startOffset: 0, byteLength: 3 } }] } } };
  const h = harness(ui.AnalysisEvidence, { report, inputActions: { captureInsertion: () => ({}), insertText: value => { inserted.push(value); return true; }, persistDraft() {}, submit: () => assert.fail('must not submit') } }); h.render();
  assert.match(text(h.tree), /分析覆盖: partial/); assert.match(text(h.tree), /01 02 03/);
  button(h.tree, '生成复用草稿').props.onClick(); h.render(); assert.match(control(h.tree, '证据复用草稿').props.value, /tlv/);
  button(h.tree, '插入证据草稿（待发送）').props.onClick(); h.render(); assert.equal(inserted.length, 1); assert.match(text(h.tree), /尚未发送或执行/);
  button(h.tree, '生成归档报告草稿').props.onClick(); h.render(); assert.equal(JSON.parse(control(h.tree, '证据复用草稿').props.value.split('\n').slice(1).join('\n')).history.action, 'archive');
  h.render({ ...h.props, report: { ...report, id: 'another-report' } }); assert.equal(nodes(h.tree, node => node.props?.['aria-label'] === '证据复用草稿').length, 0); h.unmount();
});

test('partial audit pages advance opaque cursors, return to prior snapshot and reset on refresh', async () => {
  const queries = []; request = url => { const query = new URL(url, 'http://test').searchParams; queries.push(query); return Promise.resolve(response({ rows: [], total: null, totalLowerBound: 1, hasMore: true, partial: true, nextCursor: query.get('cursor') ? 'older-cursor' : 'first-cursor', issues: ['invalid-json-row'] })); };
  const h = harness(ui.PatchesView, { target: 'A.exe' }); h.render(); await settle(); h.render();
  assert.match(text(h.tree), /有界审计视图/); assert.match(text(h.tree), /至少/); assert.equal(button(h.tree, '下一页').props.disabled, false);
  button(h.tree, '下一页').props.onClick(); h.render(); await settle(); h.render(); assert.equal(queries.at(-1).get('cursor'), 'first-cursor');
  button(h.tree, '上一页').props.onClick(); h.render(); await settle(); h.render(); assert.equal(queries.at(-1).get('cursor'), null);
  button(h.tree, '下一页').props.onClick(); h.render(); await settle(); h.render(); button(h.tree, '刷新记录').props.onClick(); h.render(); await settle(); h.render(); assert.equal(queries.at(-1).get('cursor'), null); h.unmount();
});

test('partial analysis totals remain lower bounds and archived pages reset selection scope', async () => {
  const queries = []; request = url => { const query = new URL(url, 'http://test').searchParams; queries.push(query); return Promise.resolve(response({ items: [analysisItem('partial-result')], total: null, totalLowerBound: 12, partial: true, indexing: true, hasMore: true })); };
  const h = harness(ui.AnalysisView, {}); h.render(); await settle(); h.render(); assert.match(text(h.tree), /索引尚未完成/); assert.match(text(h.tree), /至少 12/); assert.equal(button(h.tree, '下一页分析结果').props.disabled, false);
  button(h.tree, '下一页分析结果').props.onClick(); h.render(); await settle(); h.render(); assert.equal(queries.at(-1).get('offset'), '20');
  button(h.tree, '活动报告').props.onClick(); h.render(); await settle(); h.render(); assert.equal(queries.at(-1).get('archived'), 'true'); assert.equal(queries.at(-1).get('offset'), '0'); h.unmount();
});

test('analysis ref editor keeps the explicit producer result ID inside input and clears changed drafts', () => {
  const inserted = [];
  request = () => assert.fail('draft editor must not fetch or execute');
  const h = harness(ui.AnalysisDraft, { target: 'fixture.exe', inputActions: { captureInsertion: () => ({}), insertText: value => { inserted.push(value); return true; }, persistDraft() {}, submit: () => assert.fail('must not submit') } });
  h.render();
  nodes(h.tree, n => n.type === 'select' && n.props['aria-label'] === '分析数据来源')[0].props.onChange({ target: { value: 'ref' } }); h.render();
  const ref = 'sha256:' + 'a'.repeat(64), resultId = '11111111-2222-3333-4444-555555555555';
  nodes(h.tree, n => n.type === 'input' && n.props['aria-label'] === '分析输入文件或字节')[0].props.onChange({ target: { value: ref } }); h.render();
  const producer = nodes(h.tree, n => n.type === 'input' && n.props['aria-label'] === '来源分析报告 ID')[0]; assert.ok(producer);
  producer.props.onChange({ target: { value: resultId } }); h.render();
  button(h.tree, '生成分析草稿').props.onClick(); h.render();
  const draft = nodes(h.tree, n => n.type === 'textarea' && n.props['aria-label'] === '待发送数据分析草稿')[0];
  const args = JSON.parse(draft.props.value.slice(draft.props.value.indexOf('{')));
  assert.deepEqual(plain(args.input), { ref, result_id: resultId }); assert.equal(args.result_id, undefined);
  button(h.tree, '插入会话草稿（待发送）').props.onClick(); assert.equal(inserted.length, 1);
  nodes(h.tree, n => n.type === 'input' && n.props['aria-label'] === '来源分析报告 ID')[0].props.onChange({ target: { value: '' } }); h.render();
  assert.equal(nodes(h.tree, n => n.type === 'textarea' && n.props['aria-label'] === '待发送数据分析草稿').length, 0);
  button(h.tree, '生成分析草稿').props.onClick(); h.render();
  const unbound = nodes(h.tree, n => n.type === 'textarea' && n.props['aria-label'] === '待发送数据分析草稿')[0];
  assert.equal(JSON.parse(unbound.props.value.slice(unbound.props.value.indexOf('{'))).input.result_id, undefined);
  h.unmount();
});

function analysisButton(tree, id) { const found = nodes(tree, n => n.type === 'button' && n.props.key === id)[0]; assert.ok(found, `analysis ${id}`); return found; }
test('analysis index/result use GET without target or engine for all data and escape evidence', async () => {
  const urls = [];
  request = (url, options) => { assert.equal(options, undefined); urls.push(url); const q = new URL(url, 'http://test').searchParams;
    return Promise.resolve(response(q.get('type') === 'analyses' ? { items: [analysisItem('all-1', 'G.exe', 'ghidra')], total: 1 } : { resultId: 'all-1', responseTruncated: true, note: '<img src=x onerror=alert(1)>' })); };
  const h = harness(ui.AnalysisView, { target: '', engine: 'reverse' }); h.render(); await settle(); h.render();
  analysisButton(h.tree, 'all-1').props.onClick(); h.render(); await settle(); h.render();
  assert.ok(urls.every(url => { const q = new URL(url, 'http://test').searchParams; return ['analyses', 'analysis_result'].includes(q.get('type')) && !q.get('target') && !q.has('engine'); }));
  assert.match(text(h.tree), /有界摘要/); assert.ok(markup(h.tree).includes('&lt;img')); assert.ok(!markup(h.tree).includes('<img')); h.unmount();
});

test('analysis target filter sends selected engine and clears late list/result from old scope', async () => {
  const reads = [];
  request = (url, options) => { assert.equal(options, undefined); const q = new URL(url, 'http://test').searchParams; const d = deferred(); reads.push({ q, d }); return d.promise; };
  const h = harness(ui.AnalysisView, { target: 'A.exe', engine: 'ghidra' }); h.render();
  reads[0].d.resolve(response({ items: [analysisItem('all-result')], total: 1 })); await settle(); h.render();
  analysisButton(h.tree, 'all-result').props.onClick(); h.render();
  button(h.tree, '全部数据结果').props.onClick(); h.render();
  assert.equal(reads.at(-1).q.get('target'), 'A.exe'); assert.equal(reads.at(-1).q.get('engine'), 'ghidra');
  h.render({ target: 'B.exe', engine: 'reverse' });
  const newList = reads.at(-1); assert.equal(newList.q.get('target'), 'B.exe'); assert.equal(newList.q.get('engine'), 'reverse');
  newList.d.resolve(response({ items: [analysisItem('current-B', 'B.exe', 'reverse')], total: 1 })); await settle(); h.render();
  for (const old of reads.slice(1, -1)) old.d.resolve(response(old.q.get('type') === 'analyses' ? { items: [analysisItem('STALE-A', 'A.exe')], total: 1 } : { note: 'STALE-ALL-RESULT' }));
  await settle(); h.render(); assert.ok(!text(h.tree).includes('STALE')); analysisButton(h.tree, 'current-B'); h.unmount();
});

test('analysis rapid selections reject late results and do not execute an analysis tool', async () => {
  const pending = new Map(), urls = [];
  request = (url, options) => { assert.equal(options, undefined); urls.push(url); const q = new URL(url, 'http://test').searchParams;
    if (q.get('type') === 'analyses') return Promise.resolve(response({ items: [analysisItem('one'), analysisItem('two')] }));
    assert.equal(q.get('type'), 'analysis_result'); const d = deferred(); pending.set(q.get('id'), d); return d.promise; };
  const h = harness(ui.AnalysisView, {}); h.render(); await settle(); h.render();
  analysisButton(h.tree, 'one').props.onClick(); h.render(); analysisButton(h.tree, 'two').props.onClick(); h.render();
  pending.get('two').resolve(response({ marker: 'CURRENT-TWO' })); await settle(); h.render();
  pending.get('one').resolve(response({ marker: 'STALE-ONE' })); await settle(); h.render();
  assert.match(text(h.tree), /CURRENT-TWO/); assert.ok(!text(h.tree).includes('STALE-ONE')); assert.ok(urls.every(url => url.startsWith('/ig5-data?'))); h.unmount();
});

test('analysis current-target filter without a loaded target reports guidance without a request', async () => {
  let reads = 0;
  request = () => { reads++; return Promise.resolve(response({ items: [] })); };
  const h = harness(ui.AnalysisView, { target: '' }); h.render(); await settle(); h.render();
  button(h.tree, '全部数据结果').props.onClick(); h.render(); h.render();
  assert.equal(reads, 1); assert.match(text(h.tree), /请载入目标或选择全部数据结果/); h.unmount();
});

test('analysis history paginates, rejects late page responses and resets offset when scope changes', async () => {
  const reads = [];
  request = (url, options) => { assert.equal(options, undefined); const q = new URL(url, 'http://test').searchParams; assert.equal(q.get('type'), 'analyses'); const d = deferred(); reads.push({ q, d }); return d.promise; };
  const offset = () => Number(reads.at(-1).q.get('offset') || 0);
  const h = harness(ui.AnalysisView, { target: 'A.exe', engine: 'ghidra' }); h.render();
  assert.equal(offset(), 0);
  reads[0].d.resolve(response({ items: [analysisItem('PAGE0')], total: 65, offset: 0 })); await settle(); h.render();
  const next = button(h.tree, '下一页分析结果'); assert.equal(Boolean(next.props.disabled), false); next.props.onClick(); h.render();
  assert.equal(offset(), 20); const latePage = reads.at(-1);
  button(h.tree, '刷新分析结果').props.onClick(); h.render(); assert.equal(offset(), 20);
  const freshPage = reads.at(-1); assert.notEqual(freshPage, latePage);
  freshPage.d.resolve(response({ items: [analysisItem('CURRENT-PAGE20')], total: 65, offset: 20 })); await settle(); h.render();
  latePage.d.resolve(response({ items: [analysisItem('STALE-PAGE20')], total: 65, offset: 20 })); await settle(); h.render();
  analysisButton(h.tree, 'CURRENT-PAGE20'); assert.ok(!text(h.tree).includes('STALE-PAGE20'));
  const previous = button(h.tree, '上一页分析结果'); assert.equal(Boolean(previous.props.disabled), false); previous.props.onClick(); h.render(); assert.equal(offset(), 0);
  reads.at(-1).d.resolve(response({ items: [analysisItem('PAGE0-RETURN')], total: 65, offset: 0 })); await settle(); h.render();
  button(h.tree, '下一页分析结果').props.onClick(); h.render(); const lateAllPage = reads.at(-1); assert.equal(offset(), 20);
  button(h.tree, '全部数据结果').props.onClick(); h.render();
  assert.equal(offset(), 0); assert.equal(reads.at(-1).q.get('target'), 'A.exe'); assert.equal(reads.at(-1).q.get('engine'), 'ghidra');
  reads.at(-1).d.resolve(response({ items: [analysisItem('A-PAGE0', 'A.exe', 'ghidra')], total: 45, offset: 0 })); await settle(); h.render();
  lateAllPage.d.resolve(response({ items: [analysisItem('STALE-ALL-PAGE20')], total: 65, offset: 20 })); await settle(); h.render();
  analysisButton(h.tree, 'A-PAGE0'); assert.ok(!text(h.tree).includes('STALE-ALL'));
  button(h.tree, '下一页分析结果').props.onClick(); h.render(); const lateTargetPage = reads.at(-1); assert.equal(offset(), 20);
  h.render({ target: 'B.exe', engine: 'reverse' });
  assert.equal(offset(), 0); assert.equal(reads.at(-1).q.get('target'), 'B.exe'); assert.equal(reads.at(-1).q.get('engine'), 'reverse');
  reads.at(-1).d.resolve(response({ items: [analysisItem('B-PAGE0', 'B.exe', 'reverse')], total: 1, offset: 0 })); await settle(); h.render();
  lateTargetPage.d.resolve(response({ items: [analysisItem('STALE-A-PAGE20', 'A.exe', 'ghidra')], total: 45, offset: 20 })); await settle(); h.render();
  analysisButton(h.tree, 'B-PAGE0'); assert.ok(!text(h.tree).includes('STALE-A'));
  assert.equal(button(h.tree, '上一页分析结果').props.disabled, true); assert.equal(button(h.tree, '下一页分析结果').props.disabled, true);
  h.unmount();
});

test('function view keeps long code intact and labels only a mapped ELF address', async () => {
  const code = 'void main() {\n' + '  value ^= input;\n'.repeat(900) + '  /* <script>literal</script> */\n  return;\n}\n';
  for (const addresses of [{ status: 'mapped', space: 'elf_vaddr', value: '0x401000' }, { status: 'unknown', space: 'elf_vaddr', value: '0xdead' }]) {
    request = async url => {
      const type = new URL(url, 'http://test').searchParams.get('type');
      return response(type === 'funcs' ? { funcs: [{ ea: '0x1000', name: 'main' }], total: 1 }
        : type === 'decompile' ? { ea: '0x1000', name: 'main', code, addresses } : { rows: [] });
    };
    const h = harness(ui.FunctionsView, { target: 'owned.elf', engine: 'ghidra' });
    h.render(); await settle(); h.render(); row(h.tree, 'main').props.onClick(); await settle(); h.render();
    const pre = nodes(h.tree, node => node.type === 'pre' && node.props.className.includes('ig5-code-box'))[0];
    assert.equal(text(pre), code);
    assert.equal(text(h.tree).includes('ELF vaddr '), addresses.status === 'mapped');
    assert(markup(pre).includes('&lt;script&gt;literal&lt;/script&gt;'));
    h.unmount();
  }
});

test('v1.5.0 lossless C syntax tokenizer highlights keywords/types/literals/comments and escapes HTML safely', () => {
  const sample = '#include <stdint.h>\nuint64_t __fastcall decrypt_buf(BYTE *buf, int len) {\n  // <script>comment</script>\n  if (len == 0x10) return 0;\n  const char *tag = "<img onerror=1>";\n  return sub_401000(buf);\n}\n';
  const tokens = ui.tokenizeC(sample);
  assert.equal(tokens.map(t => t.text).join(''), sample, 'tokenizer must be 100% byte-for-byte lossless');
  assert.ok(tokens.some(t => t.kind === 'pre' && t.text.includes('#include')));
  assert.ok(tokens.some(t => t.kind === 'type' && t.text === 'uint64_t'));
  assert.ok(tokens.some(t => t.kind === 'kw' && t.text === 'return'));
  assert.ok(tokens.some(t => t.kind === 'num' && t.text === '0x10'));
  assert.ok(tokens.some(t => t.kind === 'str' && t.text.includes('<img')));
  assert.ok(tokens.some(t => t.kind === 'cmt' && t.text.includes('<script>')));
  assert.ok(tokens.some(t => t.kind === 'fn' && t.text === 'sub_401000'));
  const tree = { type: 'pre', props: {}, children: ui.renderHighlightedCode(sample) };
  assert.equal(text(tree), sample);
  assert.ok(markup(tree).includes('&lt;script&gt;comment&lt;/script&gt;'));
  assert.ok(!markup(tree).includes('<script>'));
});

test('v1.5.0 QuickActionBar stays idle on mount and dispatches POST /ig5-action on explicit 1-click open', async () => {
  const actions = [];
  request = async (url, init) => {
    actions.push({ url, method: init?.method, body: JSON.parse(init.body) });
    return { ok: true, status: 200, json: async () => ({ ok: true, tool: 'ig5_open', result: { n_funcs: 42 } }) };
  };
  let refreshed = 0;
  const h = harness(ui.QuickActionBar, { currentSession: null, defaultEngine: 'ghidra', onRefresh: () => { refreshed += 1; } });
  h.render();
  assert.equal(actions.length, 0, 'QuickActionBar must never fire requests on mount');
  edit(h, '一键载入样本路径', 'C:\\samples\\target.exe');
  button(h.tree, '⚡ 一键载入分析').props.onClick();
  await settle(); h.render();
  assert.equal(actions.length, 1);
  assert.equal(actions[0].url, '/ig5-action');
  assert.equal(actions[0].method, 'POST');
  assert.deepEqual(actions[0].body, { tool: 'ig5_open', args: { path: 'C:\\samples\\target.exe', engine: 'ghidra' } });
  assert.equal(refreshed, 1);
  assert.match(text(h.tree), /函数数: 42/);
  h.unmount();
});

test('automatic analysis preserves scan errors after empty or successful function discovery and on retry', async () => {
  for (const withEntry of [false, true]) {
    let fail = true;
    const calls = [];
    request = async (url, init) => {
      assert.equal(url, '/ig5-action');
      const { tool } = JSON.parse(init.body);
      calls.push(tool);
      const scanFailure = { ok: false, error: 'scan unavailable' };
      const result = tool === 'ig5_funcs' ? { funcs: withEntry ? [{ ea: '0x1234' }] : [] } :
        tool === 'ig5_scan' && fail ? scanFailure : { ok: true };
      return { json: async () => tool === 'ig5_scan' && fail && !withEntry ? scanFailure : { ok: true, result } };
    };
    const h = harness(ui.AiMissionControl, { currentSession: mountedSession,
      dash: { last: 'ig5_scan', recent: [{ tool: 'ig5_scan', stage: 'triage', status: 'ok' }] } });
    const run = async () => {
      button(h.render(), '🚀 一键全自动逆向').props.onClick();
      await new Promise(resolve => setImmediate(resolve));
      return text(h.render());
    };
    const failed = await run();
    assert.match(failed, /部分完成/);
    assert.match(failed, /scan unavailable/);
    assert.doesNotMatch(failed, /扫描完成|全自动分析完成|全自动流水线完成/);
    const triage = nodes(h.tree, n => n.props.key === 'triage')[0];
    assert.ok(triage && !triage.props.className.includes('done'));
    assert.equal(calls.includes('ig5_decompile'), withEntry);
    fail = false;
    const recovered = await run();
    assert.match(recovered, /扫描完成/);
    assert.doesNotMatch(recovered, /部分完成|scan unavailable/);
    h.unmount();
  }
});

test('jobs feed and all approval labels follow the host mode, including missing or invalid values', async t => {
  let tick, mode;
  const oldTimer = sandbox.setTimeout;
  sandbox.setTimeout = fn => { tick = fn; return null; };
  const h = harness(ui.Workbench);
  t.after(() => { h.unmount(); sandbox.setTimeout = oldTimer; });
  request = async url => {
    assert.equal(url, '/ig5-jobs');
    const data = WorkerManager.prototype.snapshot.call({
      cfg: { approvalMode: mode, toolset: 'full' }, status: () => [], engines: () => [], jobs: new Map(),
    });
    assert.equal(data.config.approvalMode, ['strict', 'auto'].includes(mode) ? mode : null);
    if (mode === undefined) delete data.config.approvalMode; // previous hosts omit this field
    return { json: async () => data };
  };
  h.render(); await settle();
  nodes(h.render(), n => n.props.onSelectTab)[0].props.onSelectTab('tools');
  for (const [value, expected] of [[undefined, '审批策略未知'], ['auto', '全自动模式'], ['strict', '严格审批'], ['other', '审批策略未知']]) {
    mode = value;
    tick(); await settle();
    const tree = h.render();
    for (const view of [ui.QuickActionBar, ui.OverviewCard, ui.ToolsMatrixView]) {
      const child = harness(view, nodes(tree, n => n.type === view)[0].props);
      const rendered = text(child.render());
      assert.ok(rendered.includes(expected), view.name + ' ' + value);
      if (value !== 'auto') assert.doesNotMatch(rendered, /免审批|全自动模式|可直接提交操作/);
      if (value === 'strict' && view === ui.ToolsMatrixView) assert.match(rendered, /禁止直接执行/);
      child.unmount();
    }
  }
});

test('job polling propagates runtime and budget changes independently but ignores clock-only ticks', async t => {
  let tick, n = 0;
  const oldTimer = sandbox.setTimeout;
  sandbox.setTimeout = fn => { tick = fn; return null; };
  const h = harness(ui.Workbench);
  t.after(() => { h.unmount(); sandbox.setTimeout = oldTimer; });
  request = async url => {
    assert.equal(url, '/ig5-jobs');
    ++n;
    const data = { now: n, jobs: [], activeBudgets: { count: 1, items: [{ used: n < 3 ? 1 : 2 }] },
      sessions: [{ ...mountedSession, engine: 'x64dbg', alive: true, uptimeMs: n * 100,
        runtime: { state: 'paused', stopSeq: Math.min(n, 2) } }] };
    return { json: async () => data };
  };
  h.render();
  await settle();
  nodes(h.render(), node => node.props.onSelectTab)[0].props.onSelectTab('runtime');
  const expected = [[1,1,1], [2,1,2], [2,2,3], [2,2,3]];
  for (const [i, [expectedSeq, expectedUsed, expectedRefresh]] of expected.entries()) {
    if (i > 0) { tick(); await settle(); }
    const tree = h.render();
    const runtime = nodes(tree, node => node.type === ui.RuntimeView)[0].props;
    const bar = nodes(tree, node => node.type === ui.QuickActionBar)[0].props;
    assert.equal(runtime.sessions[0].runtime.stopSeq, expectedSeq);
    assert.equal(runtime.refresh, expectedRefresh);
    assert.equal(bar.activeBudgets.items[0].used, expectedUsed);
  }
  assert.equal(n, 4);
});

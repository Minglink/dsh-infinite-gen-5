import {validateBVContract,validateBitvectorAST} from './bitvector_contract.js';
import {planningDigest} from './planning_identity.js';
export const PROVIDER_ID='ig5-local-bv-rewrite-v1';
export const PROVIDER_VERSION='20261121-local-bv-2';
export const PROVIDER_LIMITS=Object.freeze({visitedNodes:128,ruleChecks:512,rewrites:64,passes:1,outputBytes:65536});
export const PROVIDER_RULES=Object.freeze([
 'zero-identity','unit-product','zero-product','same-sub-xor','idempotent-bitwise','all-ones-mask',
 'double-involution','constant-branch','same-branches','full-extract',
 'mba-disjoint-sum','mba-or-and-sum','mba-or-minus-and','mba-sum-minus-double-and','mba-xor-plus-and',
 'mba-double-or-minus-xor','mba-sum-minus-or','mba-or-minus-xor','mba-de-morgan-and','mba-de-morgan-or',
 'mba-not-plus-one','mba-neg-minus-one',
]);
const failure=reason=>Object.assign(new Error(reason),{code:'CANDIDATE_PROVIDER_LIMIT'});
/** Single internal candidate source. No solver, evaluator, filesystem, dynamic code or upstream oracle. */
export function proposeLocalBitvector(contract){
 validateBVContract(contract);
 const original=contract.original,arena=[],interned=new Map(),mapped=[],steps=[];let checks=0;
 const same=(a,b)=>a===b,zero=id=>arena[id].op==='const'&&arena[id].value==='0x0';
 const one=id=>arena[id].op==='const'&&arena[id].value==='0x1';
 const two=id=>arena[id].op==='const'&&arena[id].value==='0x2';
 const all=id=>arena[id].op==='const'&&BigInt(arena[id].value)===(1n<<BigInt(arena[id].bits))-1n;
 const sameUnordered=(xArgs,yArgs)=>xArgs.length===2&&yArgs.length===2&&((xArgs[0]===yArgs[0]&&xArgs[1]===yArgs[1])||(xArgs[0]===yArgs[1]&&xArgs[1]===yArgs[0]));
 function intern(node){const {id:unused,...body}=node,key=planningDigest(body);if(interned.has(key))return interned.get(key);if(arena.length>=128)throw failure('Candidate arena exceeds 128 nodes');const id=arena.length;arena.push({id,...body});interned.set(key,id);return id;}
 function attempt(condition,id,rule){if(++checks>512)throw failure('Candidate rule-check budget exceeded');return condition?{id,rule}:null;}
 function doubledInner(nodeId,innerOp,bits){
  const n=arena[nodeId];
  if(n.bits!==bits)return null;
  if(n.op==='mul'){
   const [m0,m1]=n.args;
   const target=two(m0)?arena[m1]:two(m1)?arena[m0]:null;
   return target&&target.op===innerOp&&target.bits===bits?target:null;
  }
  if(n.op==='shl'&&one(n.args[1])){
   const target=arena[n.args[0]];
   return target&&target.op===innerOp&&target.bits===bits?target:null;
  }
  return null;
 }
 for(const source of original.nodes){
  const node={...source,args:source.args.map(i=>mapped[i])},args=node.args;let replacement=null;
  if(args.length===2){
   const [a,b]=args;
   replacement=attempt(['add','or','xor','shl','lshr','ashr'].includes(node.op)&&zero(b),a,'zero-identity')
    ||attempt(['add','or','xor'].includes(node.op)&&zero(a),b,'zero-identity')
    ||attempt(node.op==='sub'&&zero(b),a,'zero-identity')
    ||attempt(node.op==='mul'&&(one(a)||one(b)),one(a)?b:a,'unit-product')
    ||attempt(['mul','and'].includes(node.op)&&(zero(a)||zero(b)),zero(a)?a:b,'zero-product')
    ||attempt(['sub','xor'].includes(node.op)&&same(a,b),null,'same-sub-xor')
    ||attempt(['and','or'].includes(node.op)&&same(a,b),a,'idempotent-bitwise')
    ||attempt(node.op==='and'&&(all(a)||all(b)),all(a)?b:a,'all-ones-mask');
   if(!replacement&&node.op==='add'){
    for(const [first,second] of [[a,b],[b,a]]){
     if(++checks>512)throw failure('Candidate rule-check budget exceeded');
     const x=arena[first],y=arena[second];
     // (~x) + 1 == -x modulo 2^bits
     if(x.op==='not'&&x.bits===node.bits&&one(second)){replacement={id:intern({op:'neg',bits:node.bits,args:x.args}),rule:'mba-not-plus-one'};break;}
     // (-x) + (-1) == ~x modulo 2^bits
     if(x.op==='neg'&&x.bits===node.bits&&all(second)){replacement={id:intern({op:'not',bits:node.bits,args:x.args}),rule:'mba-neg-minus-one'};break;}
     // (x XOR y) + 2*(x AND y) == x + y  (supports both 2*v and v<<1)
     const dblAnd=x.op==='xor'&&x.bits===node.bits?doubledInner(second,'and',node.bits):null;
     if(dblAnd&&sameUnordered(x.args,dblAnd.args)){replacement={id:intern({op:'add',bits:node.bits,args:x.args}),rule:'mba-disjoint-sum'};break;}
     // (x OR y) + (x AND y) == x + y
     if(x.op==='or'&&y.op==='and'&&x.bits===node.bits&&y.bits===node.bits&&sameUnordered(x.args,y.args)){replacement={id:intern({op:'add',bits:node.bits,args:x.args}),rule:'mba-or-and-sum'};break;}
     // (x XOR y) + (x AND y) == x | y
     if(x.op==='xor'&&y.op==='and'&&x.bits===node.bits&&y.bits===node.bits&&sameUnordered(x.args,y.args)){replacement={id:intern({op:'or',bits:node.bits,args:x.args}),rule:'mba-xor-plus-and'};break;}
    }
   }else if(!replacement&&node.op==='sub'){
    if(++checks>512)throw failure('Candidate rule-check budget exceeded');
    const x=arena[a],y=arena[b];
    // (-x) - 1 == ~x modulo 2^bits
    if(x.op==='neg'&&x.bits===node.bits&&one(b)){replacement={id:intern({op:'not',bits:node.bits,args:x.args}),rule:'mba-neg-minus-one'};}
    // (x OR y) - (x AND y) == x ^ y
    else if(x.op==='or'&&y.op==='and'&&x.bits===node.bits&&y.bits===node.bits&&sameUnordered(x.args,y.args)){replacement={id:intern({op:'xor',bits:node.bits,args:x.args}),rule:'mba-or-minus-and'};}
    // (x + y) - 2*(x AND y) == x ^ y
    else if(x.op==='add'&&x.bits===node.bits){
     const dblAnd=doubledInner(b,'and',node.bits);
     if(dblAnd&&sameUnordered(x.args,dblAnd.args)){replacement={id:intern({op:'xor',bits:node.bits,args:x.args}),rule:'mba-sum-minus-double-and'};}
     // (x + y) - (x OR y) == x & y
     else if(y.op==='or'&&y.bits===node.bits&&sameUnordered(x.args,y.args)){replacement={id:intern({op:'and',bits:node.bits,args:x.args}),rule:'mba-sum-minus-or'};}
    }
    // (x OR y) - (x XOR y) == x & y
    else if(x.op==='or'&&y.op==='xor'&&x.bits===node.bits&&y.bits===node.bits&&sameUnordered(x.args,y.args)){replacement={id:intern({op:'and',bits:node.bits,args:x.args}),rule:'mba-or-minus-xor'};}
    // 2*(x OR y) - (x XOR y) == x + y
    else if(y.op==='xor'&&y.bits===node.bits){
     const dblOr=doubledInner(a,'or',node.bits);
     if(dblOr&&sameUnordered(dblOr.args,y.args)){replacement={id:intern({op:'add',bits:node.bits,args:y.args}),rule:'mba-double-or-minus-xor'};}
    }
   }
  }else if(args.length===1){
   const a=arena[args[0]];
   replacement=attempt(['not','neg'].includes(node.op)&&a.op===node.op,a.args[0],'double-involution')
    ||attempt(node.op==='extract'&&node.offset===0&&node.bits===a.bits,args[0],'full-extract');
   // De Morgan identities: ~(~x | ~y) -> x & y, ~(~x & ~y) -> x | y
   if(!replacement&&node.op==='not'&&(a.op==='or'||a.op==='and')&&a.bits===node.bits){
    if(++checks>512)throw failure('Candidate rule-check budget exceeded');
    const l=arena[a.args[0]],r=arena[a.args[1]];
    if(l.op==='not'&&r.op==='not'&&l.bits===node.bits&&r.bits===node.bits){
     replacement={id:intern({op:a.op==='or'?'and':'or',bits:node.bits,args:[l.args[0],r.args[0]]}),rule:a.op==='or'?'mba-de-morgan-and':'mba-de-morgan-or'};
    }
   }
  }else if(node.op==='ite'){
   replacement=attempt(same(args[1],args[2]),args[1],'same-branches')
    ||attempt(arena[args[0]].op==='const',zero(args[0])?args[2]:args[1],'constant-branch');
  }
  if(replacement){
   if(steps.length>=64)throw failure('Candidate rewrite budget exceeded');
   if(replacement.id===null)replacement.id=intern({op:'const',bits:node.bits,args:[],value:'0x0'});
   mapped.push(replacement.id);steps.push({sourceNode:source.id,rule:replacement.rule});
  }else mapped.push(intern(node));
 }
 // Export only the reachable closure; no hidden discarded-node proof or side-effect removal.
 const nodes=[],ids=new Map();
 function copy(id){if(ids.has(id))return ids.get(id);const node=arena[id],args=node.args.map(copy),fresh=nodes.length;nodes.push({...node,id:fresh,args});ids.set(id,fresh);return fresh;}
 const ast={nodes,root:copy(mapped[original.root])},checked=validateBitvectorAST(ast,contract.variables);
 const cost=value=>({nodes:value.nodes.length,operators:value.nodes.filter(n=>!['var','const'].includes(n.op)).length});
 const originalCost=cost(original),candidateCost=cost(ast),improved=candidateCost.nodes<originalCost.nodes&&candidateCost.operators<originalCost.operators;
 const candidate=improved?checked.ast:structuredClone(original);
 const result={schema:'ig5-bitvector-provider-v1',providerId:PROVIDER_ID,providerVersion:PROVIDER_VERSION,originalDigest:contract.originalDigest,premiseDigest:contract.premiseDigest,
  status:improved?'candidate':'unchanged',candidate,candidateDigest:planningDigest(candidate),cost:{original:originalCost,candidate:improved?candidateCost:originalCost,metric:'reachable nodes and non-leaf operators; no runtime/model benefit claim'},
  work:{visitedNodes:original.nodes.length,ruleChecks:checks,rewrites:steps.length,passes:1},steps,verified:false,nativeTargetExecuted:false,businessAccepted:false};
 if(Buffer.byteLength(JSON.stringify(result))>65536)throw failure('Candidate output exceeds 64 KiB');return result;
}

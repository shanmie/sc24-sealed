'use strict';
// Two separate read-only inputs. No cloud credentials are sent to either data origin.
// Only encrypted immutable data, never the runtime or raw rows, enter the git index.
const fs=require('node:fs'),crypto=require('node:crypto'),zlib=require('node:zlib'),path=require('node:path');
const OLD='https://raw.githubusercontent.com/shanmie/draw-notes-archive/main/archive.json';
const ALT='https://wbkd29r4.qwenwork.host/api/archive.json';
const FEED='https://shengcai49-records.jauntybaton128.chatgpt.site/v1/snapshot';
const read=(p)=>fs.existsSync(p)?JSON.parse(fs.readFileSync(p,'utf8')):null;
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
const derive=(key,name)=>Buffer.from(crypto.hkdfSync('sha256',key,'sealed24-v1',name,32));
function crypt(key,label,data,open=false){
 if(!Buffer.isBuffer(key)||key.length!==32)throw Error('key');
 if(!open){
  const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',key,iv);c.setAAD(Buffer.from(label));
  return Buffer.concat([iv,c.update(zlib.gzipSync(data)),c.final(),c.getAuthTag()])
 }
 const c=crypto.createDecipheriv('aes-256-gcm',key,data.subarray(0,12));c.setAAD(Buffer.from(label));c.setAuthTag(data.subarray(-16));
 return zlib.gunzipSync(Buffer.concat([c.update(data.subarray(12,-16)),c.final()]),{maxOutputLength:16000000})
}
function encode(key,entries,revision){
 const b=Buffer.concat([Buffer.from('SC24'),crypt(key,'classic24/'+revision,JSON.stringify({revision,entries}))]);
 if(b.length>1750000)throw Error('capacity');
 return {schema:24,bytes:b.length,revision,encrypted:b.toString('base64')}
}
function decode(key,p){
 const b=Buffer.from(p.encrypted,'base64');
 if(p.schema!==24||b.length!==p.bytes||b.toString('ascii',0,4)!=='SC24'||!Number.isSafeInteger(p.revision)||p.revision<1)throw Error('ledger');
 const plain=JSON.parse(crypt(key,'classic24/'+p.revision,b.subarray(4),true));
 if(plain.revision!==p.revision||!Array.isArray(plain.entries))throw Error('ledger');
 return plain.entries
}
async function json(url,fetcher){
 const r=await fetcher(url,{credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(14000)});
 if(r.status!==200||!r.headers.get('content-type')?.match(/json|text\/plain|octet-stream/))throw Error('response');
 const chunks=[];let size=0;for await(const chunk of r.body){size+=chunk.length;if(size>2401000)throw Error('capacity');chunks.push(chunk)}
 return [JSON.parse(Buffer.concat(chunks)),Number(r.headers.get('X-Revision'))]
}
function mirror(p,rev,prev){
 const {revision,encrypted,bytes}=p;
 if(revision!==rev||!Number.isSafeInteger(rev)||rev<1||typeof encrypted!=='string'||!Number.isSafeInteger(bytes)||bytes<33||bytes>1750000)throw Error('revision');
 const data=Buffer.from(encrypted,'base64');
 if(data.length!==bytes||data.toString('base64')!==encrypted||data.subarray(0,4).toString()!=='SC12')throw Error('payload');
 if(prev&&prev.revision>=rev){
   if(prev.revision>rev||prev.encrypted!==encrypted)throw Error('mismatch');
   return null
 }
 return {revision,encrypted,bytes}
}
function write(file,obj){
 const buf=Buffer.from(JSON.stringify(obj)+'\n');fs.writeFileSync(file+'.next',buf);fs.renameSync(file+'.next',file)
}
// Public delivery receipt: digests of public draws and encrypted envelopes only.
// A pre-existing ticket must validate against the saved history, not just the new output.
function receipt33(prior,output,p,l,previous,updated,run,now){
 const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b),fp=a=>hash(JSON.stringify(a));
 const legal=(xs,n)=>Array.isArray(xs)&&xs.length===n&&new Set(xs).size===n&&xs.every(i=>Number.isInteger(i)&&i>=1&&i<=49);
 const valid=(t,k)=>t?.desk==='classic'&&t.region===k&&t.methods?.length===(k==='hk'?48:32)&&
  Date.parse(t.savedAt)<Date.parse(t.date+'T19:00:00+08:00')&&Date.parse(t.savedAt)<=now&&
  new Set(t.methods.map(m=>m.id)).size===t.methods.length&&t.methods.some(m=>m.id==='final'&&m.numbers.length===6)&&
  t.methods.every(m=>m.id&&m.version&&legal(m.numbers,({one:1,three:3,six:6,five:6})[m.group]));
 const regions={};
 for(const k of ['mo','moOld','hk']){
  const list=output.rows[k],row=list.at(-1),before=list.at(-2);
  if(!row||!legal(row.slice(2),7))throw Error('row');
  const entries=output.entries.filter(e=>e.ticket.region===k&&!e.conflict);
  const find=es=>es?.find(e=>e.ticket.region===k&&e.ticket.id===row[0]&&!e.conflict);
  const old=find(prior?.entries),e=find(entries),t=e?.ticket;
  const future=entries.filter(a=>a.ticket.cut===row[0]&&!a.result);
  const next=future.length===1?future[0].ticket:null;
  const lockedNext=!!(valid(next,k)&&next.date>row[1]&&eq(future[0].prior,row));
  const ok=!!(old&&before&&valid(t,k)&&eq(t,old.ticket)&&t.date===row[1]&&t.cut===before[0]&&
    eq(e.prior,before)&&eq(e.result?.row,row)&&Date.parse(e.result.at)<=now&&
    Date.parse(e.result.at)>=Date.parse(t.date+'T21:30:00+08:00')&&
    eq(t.methods.map(m=>m.numbers.includes(row[8])),e.result.hits));
  regions[k]={rowHash:fp(row),ok,lockedNext,nextHash:lockedNext?fp([next.id,next.date,next.cut]):null};
 }
 const data={v:1,mirror:p.revision,mirrorHash:hash(Buffer.from(p.encrypted,'base64')),ledger:l.revision,ledgerHash:hash(Buffer.from(l.encrypted,'base64')),regions};
 const same=previous?.mirror===data.mirror&&previous?.mirrorHash===data.mirrorHash;
 if(same&&Object.keys(data).every(k=>eq(data[k],previous[k])))return null;
 const at=new Date(now).toISOString();
 return {...data,at,run,updatedMirror:updated||!!(same&&previous.updatedMirror),
  mirrorRun:updated?run:(same?previous.mirrorRun:''),mirrorAt:updated?at:(same?previous.mirrorAt:'')};
}
async function rotate(root,keyDir,fetcher=fetch){
 let evidence;
 const dir=n=>path.join(keyDir,n),log={};
 const primary=(async()=>{
   const [doc,rev]=await json(FEED,fetcher);
   const x=mirror(doc,rev,read(dir('mirror.json')));
   if(x)write(dir('mirror.json'),x);
   log.mirror=x?'updated':'same'
 })();
 const classic=(async()=>{
   let doc;
   try{[doc]=await json(OLD,fetcher)}catch{[doc]=await json(ALT,fetcher)}
   if(doc.version!==1)throw Error('archive');
   const prev=read(dir('ledger.json')),privateState=read(dir('history.json')),stateKey=derive(root,'state'),key=derive(root,'viewer');
   if(!!prev!==!!privateState)throw Error('missing');
   const prior=prev?JSON.parse(crypt(stateKey,'state/'+prev.revision,Buffer.from(privateState.encrypted,'base64'),true)):null;
   if(prior&&JSON.stringify(prior.entries)!==JSON.stringify(decode(key,prev)))throw Error('inconsistent');
   const conf=read(dir('runtime.json'));
   const engine=crypt(derive(root,'runtime'),'runtime/v1',Buffer.from(conf.encrypted,'base64'),true);
   if(conf.hash!==hash(engine))throw Error('runtime');
   const pack={exports:{}};new Function('require','module',engine.toString('utf8'))(require,pack);
   const now=Date.now(),output=await pack.exports(prior,doc);
   if(!output.entries.length)throw Error('no tickets');
   for(const e of output.entries){
     const t=e.ticket,history=output.rows[t.region],i=history.findIndex(x=>x[0]===t.cut);
     if(i<0||!t.savedAt||Date.parse(t.savedAt)>=Date.parse(t.date+'T19:00:00+08:00')||!Number.isFinite(Date.parse(t.savedAt)))throw Error('bad stamp');
     if(!e.prior)e.prior=history[i];
     if(JSON.stringify(e.prior)!==JSON.stringify(history[i]))throw Error('cut');
     if(e.result&&JSON.stringify(e.result.row)!==JSON.stringify(history[i+1]))throw Error('settlement');
     if(!prior?.entries.some(x=>x.ticket.region===t.region&&x.ticket.id===t.id)&&Date.parse(t.savedAt)<now-1000)throw Error('late');
   }
   if(prior)for(const e of prior.entries){
     const n=output.entries.find(x=>x.ticket.id===e.ticket.id&&x.ticket.region===e.ticket.region);
     if(!n||JSON.stringify(n.ticket)!==JSON.stringify(e.ticket)||e.result&&JSON.stringify(n.result)!==JSON.stringify(e.result))throw Error('history changed')
   }
   if(!prior||JSON.stringify(prior.entries)!==JSON.stringify(output.entries)||JSON.stringify(prior.rows)!==JSON.stringify(output.rows)){
     const revision=(prev?.revision||0)+1,next=encode(key,output.entries,revision);
     if(JSON.stringify(decode(key,next))!==JSON.stringify(output.entries))throw Error('readback');
     write(dir('history.json'),{...privateState,encrypted:crypt(stateKey,'state/'+revision,JSON.stringify(output)).toString('base64')});
     write(dir('ledger.json'),next);log.ledger='updated';
   }else log.ledger='same';
   if(Object.values(output.regions).some(x=>/error|missing|invalid|conflict/.test(x.status)))throw Error('partial');
   evidence={prior,output,previous:privateState?.proof33};
 })();
 const result=await Promise.allSettled([primary,classic]);
 if(result[0].status==='rejected')log.mirror='unavailable';
 if(result[1].status==='rejected')log.ledger='unavailable';
 if(evidence&&log.mirror!=='unavailable'&&/^\d+$/.test(process.env.GITHUB_RUN_ID||'')){
  try{
   const proof33=receipt33(evidence.prior,evidence.output,read(dir('mirror.json')),read(dir('ledger.json')),evidence.previous,log.mirror==='updated',process.env.GITHUB_RUN_ID,Date.now());
   if(proof33)write(dir('history.json'),{...read(dir('history.json')),proof33});
   log.receipt=proof33?'updated':'same';
  }catch{log.receipt='unavailable'}
 }
 return log
}
module.exports={receipt33,crypt,derive,encode,decode,rotate,mirror,hash};
if(require.main===module){
 const root=Buffer.from(process.env.ARCHIVE_KEY||'','base64');delete process.env.ARCHIVE_KEY;
 if(root.length!==32)process.exit(2);
 rotate(root,__dirname).then(r=>{console.log(JSON.stringify(r));if(Object.values(r).includes('unavailable'))process.exitCode=1}).catch(()=>{process.exitCode=1})
}


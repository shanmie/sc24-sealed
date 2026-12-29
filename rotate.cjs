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
async function rotate(root,keyDir,fetcher=fetch){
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
     write(dir('history.json'),{encrypted:crypt(stateKey,'state/'+revision,JSON.stringify(output)).toString('base64')});
     write(dir('ledger.json'),next);log.ledger='updated';
   }else log.ledger='same';
   if(Object.values(output.regions).some(x=>/error|missing|invalid|conflict/.test(x.status)))throw Error('partial');
 })();
 const result=await Promise.allSettled([primary,classic]);
 if(result[0].status==='rejected')log.mirror='unavailable';
 if(result[1].status==='rejected')log.ledger='unavailable';
 return log
}
module.exports={crypt,derive,encode,decode,rotate,mirror,hash};
if(require.main===module){
 const root=Buffer.from(process.env.ARCHIVE_KEY||'','base64');delete process.env.ARCHIVE_KEY;
 if(root.length!==32)process.exit(2);
 rotate(root,__dirname).then(r=>{console.log(JSON.stringify(r));if(Object.values(r).includes('unavailable'))process.exitCode=1}).catch(()=>{process.exitCode=1})
}


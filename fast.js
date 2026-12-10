'use strict';
/**
 * Direct, stateless Lava.top checkout for CRM. No Google API requests on customer's path.
 * Secret config: PAYMENT_LINK_KEY (64 hex bytes), GATEWAY_ADMIN_TOKEN, LAVA_API_KEY.
 * In the linked Google Script, createPermanentLink() obtains opaque encrypted URLs from /admin/sign.
 * Lava is the source of truth; old invoice IDs are sealed into each customer URL.
 */
const crypto = require('node:crypto');
const Redis = require('ioredis');
const URL_TOKEN_RE = /^[a-zA-Z0-9_-]{90,4096}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEAD = {
  'Cache-Control':'no-store, private, max-age=0',
  'Referrer-Policy':'no-referrer',
  'X-Content-Type-Options':'nosniff',
  'X-Frame-Options':'DENY',
  'Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self' https://app.lava.top; frame-ancestors 'none'"
};
const lockMap=new Map();
const paymentCache=new Map();
const orderCache=new Map();
// A separate short-lived cache survives a free web instance redeploy or sleep.
// Status and duplicate-prevention checks always come from Lava.top.
const redis=process.env.REDIS_URL ? new Redis(process.env.REDIS_URL,{
  connectTimeout:2500,maxRetriesPerRequest:1,
  retryStrategy:n=>Math.min(1000,250*n),
}) : null;
if(redis)redis.on('error',()=>{});
function cacheKey(order){return 'ilioshots:checkout:'+crypto.createHash('sha256').update(order.token).digest('hex');}
function encryptCache(record){
  const iv=crypto.randomBytes(12);
  const c=crypto.createCipheriv('aes-256-gcm',key(),iv);
  c.setAAD(Buffer.from('lava-payment-url-2026'));
  const encrypted=Buffer.concat([c.update(JSON.stringify(record),'utf8'),c.final()]);
  return Buffer.concat([iv,c.getAuthTag(),encrypted]).toString('base64url');
}
function decryptCache(stored){
  const bytes=Buffer.from(stored,'base64url');
  if(bytes.length<30||bytes.length>4096)throw Error('Invalid invoice cache record');
  const c=crypto.createDecipheriv('aes-256-gcm',key(),bytes.subarray(0,12));
  c.setAuthTag(bytes.subarray(12,28));
  c.setAAD(Buffer.from('lava-payment-url-2026'));
  return JSON.parse(Buffer.concat([c.update(bytes.subarray(28)),c.final()]).toString('utf8'));
}
async function cacheGet(order){
  if(!redis)return null;
  try {
    const stored=await redis.get(cacheKey(order));
    if(!stored)return null;
    const record=decryptCache(stored);
    if(!UUID_RE.test(String(record.id||''))||!isLavaUrl(record.url)||!Number.isFinite(record.exp)||record.exp<=Date.now())return null;
    return record;
  }catch(e){console.warn('Invoice link cache read unavailable');return null;}
}
async function cacheWrite(order,result,ttlMs){
  if(!redis)throw Error('Хранилище ссылок оплаты не настроено.');
  const exp=Date.now()+ttlMs-45000;
  const stored=encryptCache({id:result.id,url:result.paymentUrl,exp});
  const response=await redis.set(cacheKey(order),stored,'PX',Math.max(1000,ttlMs-15000));
  if(response!=='OK')throw Error('Хранилище ссылок оплаты не сохранило счёт.');
}
async function cachePreflight(){
  if(!redis)throw Error('Хранилище ссылок оплаты не настроено.');
  if(await redis.ping()!=='PONG')throw Error('Хранилище ссылок оплаты недоступно.');
}
class AwaitInvoiceExpiration extends Error{
  constructor(waitMs){super('Ожидание окончания предыдущего счёта');this.waitMs=Math.max(2000,Math.ceil(waitMs));}
}
const API_BASE=process.env.LAVA_API_BASE || 'https://gate.lava.top';
const TIMEOUT=12000;
const IDLE_TIMEOUT=15*60*1000;
const PROCESSING_HOLD=60*60*1000;
function escapeHtml(x){return String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function reply(res,status,title,text,link){
  const button=link?'<a href="'+escapeHtml(link)+'" class="b">Попробовать ещё раз</a>':'';
  const html='<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+escapeHtml(title)+'</title><style>body{margin:0;background:#f6f7fb;color:#171c32;font:16px/1.5 system-ui,Arial,sans-serif}.card{width:min(430px,calc(100% - 56px));margin:12vh auto 0;background:#fff;border-radius:20px;padding:24px;text-align:center;box-shadow:0 6px 35px #0e153219}h1{font-size:23px;margin:12px 0}p{color:#586176}.spin{width:26px;height:26px;border:3px solid #dfe4ff;border-top-color:#3847de;border-radius:50%;animation:spin 1s linear infinite;margin:20px auto}@keyframes spin{to{transform:rotate(360deg)}}button,.b{display:block;width:100%;box-sizing:border-box;border:0;border-radius:12px;background:#394cde;color:#fff;padding:14px;text-decoration:none;font:inherit;font-weight:650;cursor:pointer;margin-top:22px}.small{font-size:13px}</style></head><body><main class="card"><h1>'+escapeHtml(title)+'</h1><p>'+escapeHtml(text)+'</p>'+button+'</main></body></html>';
  res.writeHead(status,{...HEAD,'Content-Type':'text/html; charset=utf-8'});res.end(html);
}
function stableCompare(a,b){const x=Buffer.from(String(a||''));const y=Buffer.from(String(b||''));return x.length===y.length&&crypto.timingSafeEqual(x,y);}
function key(){const k=String(process.env.PAYMENT_LINK_KEY||'');if(!/^[a-f0-9]{64}$/i.test(k))throw Error('Сервис ещё не настроен: ключ ссылок отсутствует');return Buffer.from(k,'hex');}
function pack(obj){const iv=crypto.randomBytes(12);const cipher=crypto.createCipheriv('aes-256-gcm',key(),iv);cipher.setAAD(Buffer.from('ilioshots-lava-1'));const ct=Buffer.concat([cipher.update(JSON.stringify(obj),'utf8'),cipher.final()]);return Buffer.concat([iv,cipher.getAuthTag(),ct]).toString('base64url');}
function unpack(s){if(!URL_TOKEN_RE.test(s))throw Error('Некорректная ссылка');const bytes=Buffer.from(s,'base64url');if(bytes.length<30||bytes.length>4096)throw Error('Некорректная ссылка');const dec=crypto.createDecipheriv('aes-256-gcm',key(),bytes.subarray(0,12));dec.setAuthTag(bytes.subarray(12,28));dec.setAAD(Buffer.from('ilioshots-lava-1'));const obj=JSON.parse(Buffer.concat([dec.update(bytes.subarray(28)),dec.final()]).toString('utf8'));return validateOrder(obj);}
function validateOrder(p){
  if(!p||p.v!==1||typeof p.token!=='string'||!/^[a-f0-9]{64}$/i.test(p.token)) throw Error('Неверные данные заказа');
  if(!Number.isInteger(p.row)||p.row<6||p.row>505)throw Error('Неверная строка CRM');
  if(typeof p.email!=='string'||p.email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(p.email))throw Error('Неверный email');
  if(!['EUR','USD','RUB'].includes(p.currency))throw Error('Неверная валюта');
  if(!Number.isFinite(p.amount)||p.amount<=0||Math.abs(Math.round(p.amount*100)-p.amount*100)>1e-6)throw Error('Неверная сумма');
  if(!UUID_RE.test(p.offerId))throw Error('Неверный ID цены Lava');
  if(!Array.isArray(p.oldIds)||p.oldIds.length>40||p.oldIds.some(x=>!UUID_RE.test(x)))throw Error('Неверная история счетов');
  if(p.allowed!==true)throw Error('Платёж запрещён в CRM');
  return p;
}
function tag(order){return 'crm'+crypto.createHash('sha256').update(order.token).digest('hex').slice(0,36);}
function urlForId(id){return `${API_BASE}/api/v2/invoices/${encodeURIComponent(id)}`;}
function normalizeStatus(s){return String(s||'').trim().toUpperCase().replace(/-/g,'_');}
function createdMs(o){const d=o?.datetime||o?.createdAt||o?.created_at;const a=d?Date.parse(d):NaN;return Number.isFinite(a)?a:null;}
async function lavaFetch(path, apiKey, method='GET', payload){
  const r=await fetch(`${API_BASE}${path}`,{method,headers:{'X-Api-Key':apiKey,'Accept':'application/json',...(payload?{'Content-Type':'application/json'}:{})},body:payload?JSON.stringify(payload):undefined,signal:AbortSignal.timeout(TIMEOUT),redirect:'error'});
  let body;try{body=await r.json();}catch(e){throw Error('Lava.top вернула некорректный ответ');}
  if(!r.ok||!body||typeof body!=='object')throw Error('Lava.top недоступна (HTTP '+r.status+'). Новый счёт не создан.');
  return {body,statusCode:r.status};
}
function pickInvoice(resp){return resp?.data?.id ?resp.data:resp?.invoice?.id?resp.invoice:resp;}
async function invoiceById(id,apiKey){const r=await lavaFetch('/api/v2/invoices/'+encodeURIComponent(id),apiKey);const inv=pickInvoice(r.body);if(!UUID_RE.test(inv.id||''))throw Error('Lava.top не вернула ID счёта');const status=normalizeStatus(inv.status);if(!['NEW','IN_PROGRESS','COMPLETED','FAILED'].includes(status))throw Error('Lava.top вернула неизвестный статус');return {...inv,status};}
async function invoicesByEmail(order,apiKey){
  // Lava applies repeated invoiceStatuses values as an intersection, not a union.
  // Query each status independently, in parallel, then deduplicate by invoice ID.
  const statuses=['NEW','IN_PROGRESS','COMPLETED','FAILED'];
  const scan=async status=>{
    const all=[];
    for(let page=0;page<10;page++){
      const params=new URLSearchParams({buyerEmail:order.email,page:String(page),size:'100',invoiceStatuses:status});
      const r=await lavaFetch('/api/v2/invoices?'+params.toString(),apiKey);
      const items=Array.isArray(r.body.items)?r.body.items:(Array.isArray(r.body.data?.items)?r.body.data.items:null);
      if(!items)throw Error('Lava.top вернула необычный список счетов. Новый счёт не создан.');
      all.push(...items);
      const total=Number(r.body.total??r.body.data?.total);
      if(items.length<100||(Number.isFinite(total)&&all.length>=total))return all;
    }
    throw Error('Слишком много счетов: нужна сверка в Lava.top. Новый счёт не создан.');
  };
  const batches=await Promise.all(statuses.map(scan));
  const uniq=new Map();
  for(const item of batches.flat()){
    if(!UUID_RE.test(String(item.id||'')))throw Error('Lava.top вернула некорректный ID счёта.');
    if(!uniq.has(item.id))uniq.set(item.id,item);
  }
  return [...uniq.values()];
}
async function readPast(order,apiKey){
  const ids=new Map();
  for(const id of order.oldIds){ids.set(id,await invoiceById(id,apiKey));}
  const utm=tag(order);
  for(const invoice of await invoicesByEmail(order,apiKey)){
    const content=invoice?.clientUtm?.utm_content;
    if(content!==utm)continue;
    if(!UUID_RE.test(invoice.id||''))throw Error('Некорректный ID счёта из Lava.top');
    if(!ids.has(invoice.id))ids.set(invoice.id,await invoiceById(invoice.id,apiKey));
  }
  return [...ids.values()].sort((a,b)=>(createdMs(b)||0)-(createdMs(a)||0));
}
async function retrievePaymentLink(invoice,apiKey){
  const r=await lavaFetch('/api/v1/invoice?id='+encodeURIComponent(invoice.id),apiKey);
  const data=pickInvoice(r.body);return typeof data.paymentUrl==='string' ? data.paymentUrl : null;
}
function isLavaUrl(u){try{const x=new URL(u);return x.protocol==='https:'&&x.hostname==='app.lava.top'&&x.pathname.startsWith('/');}catch(e){return false;}}
function redirect(res,url){if(!isLavaUrl(url))throw Error('Lava.top вернула небезопасную ссылку');res.writeHead(303,{...HEAD,Location:url});res.end();}
async function checkout(order){
  const apiKey=process.env.LAVA_API_KEY;
  if(!apiKey||apiKey.length<10)throw Error('Новый сервер оплаты ещё не подключён к Lava.top.');
  const [history,persisted]=await Promise.all([readPast(order,apiKey),cacheGet(order)]);
  if(history.some(i=>i.status==='COMPLETED'))return {paid:true};
  const now=Date.now(),ttl=order.currency==='RUB'?24*3600e3:15*60e3;
  // Avoid double issuance while a new invoice is not yet visible in Lava's search index.
  const active=orderCache.get(order.token);
  if(active && active.exp>now){
    const inv=await invoiceById(active.id,apiKey);
    if(inv.status==='COMPLETED')return {paid:true};
    if(['NEW','IN_PROGRESS'].includes(inv.status))return {url:active.url,id:active.id,reused:true};
    orderCache.delete(order.token);
  }
  // Reuse the exact URL captured at invoice creation, even after Render redeploys.
  if(persisted && persisted.exp>now){
    const same=history.find(i=>i.id===persisted.id);
    if(same && ['NEW','IN_PROGRESS'].includes(same.status)){
      return {url:persisted.url,id:persisted.id,reused:true};
    }
  }
  // A fresh IN_PROGRESS invoice can still have an active Lava payment URL.
  // Reuse it BEFORE enforcing the 60-minute risk hold.
  const recent=history.find(i=>['NEW','IN_PROGRESS'].includes(i.status)&&createdMs(i)!==null&&now-createdMs(i)>=0&&now-createdMs(i)<ttl-60000);
  if(recent){
    const cache=paymentCache.get(recent.id);
    const cachedUrl=cache&&cache.exp>now?cache.url:null;
    if(isLavaUrl(cachedUrl))return {url:cachedUrl,id:recent.id,reused:true};
    // Lava.top never returns paymentUrl on GET. A lost pre-existing link must
    // expire before a replacement can safely be issued.
    throw new AwaitInvoiceExpiration(createdMs(recent)+ttl+3*60*1000-now);
  }
  const progress=history.filter(i=>{
    if(i.status!=='IN_PROGRESS')return false;
    const issued=createdMs(i);
    if(issued===null||now-issued<0)return true;
    const age=now-issued;
    // During the published invoice TTL plus a three-minute grace period, do not issue another.
    if(age<ttl+3*60*1000)return true;
    // If a customer actually entered card details, hold for a bank result longer.
    const bankSignal=!!String(i.buyer?.cardMask||'').trim() || !!i.receipt?.id;
    return bankSignal && age<PROCESSING_HOLD;
  });
  if(progress.length){
    const noBank=progress.filter(i=>!String(i.buyer?.cardMask||'').trim()&&!i.receipt?.id);
    const ages=noBank.map(i=>createdMs(i)).filter(t=>t!==null);
    if(ages.length===progress.length){
      throw new AwaitInvoiceExpiration(Math.max(...ages.map(t=>t+ttl+3*60*1000-now)));
    }
    throw Error('Предыдущий платёж ещё обрабатывается. Чтобы избежать двойного списания, повторный счёт пока не создаётся.');
  }
  // Never create a payable invoice unless its return URL can be persisted.
  await cachePreflight();
  const request={email:order.email,offerId:order.offerId,currency:order.currency,amount:order.amount,clientUtm:{utm_source:'ilioshots_crm',utm_medium:'oneclick',utm_campaign:'reels3',utm_content:tag(order)}};
  const out=await lavaFetch('/api/v3/invoice',apiKey,'POST',request);
  if(out.statusCode!==201)throw Error('Не удалось создать счёт Lava.top (HTTP '+out.statusCode+').');
  const result=pickInvoice(out.body);
  if(!UUID_RE.test(result.id||'')||!isLavaUrl(result.paymentUrl))throw Error('Создан счёт Lava.top, но его ссылка неизвестна. Повторять запрос сейчас нельзя.');
  // Persist the checkout URL before sending the customer to Lava.top.
  try {await cacheWrite(order,result,ttl);}
  catch(e){console.warn('Invoice created but external link cache failed. Customer still receives the current checkout URL.');}
  paymentCache.set(result.id,{url:result.paymentUrl,exp:now+ttl});
  orderCache.set(order.token,{id:result.id,url:result.paymentUrl,exp:now+ttl-60000});
  setTimeout(()=>paymentCache.delete(result.id),Math.min(ttl+120000,86400000)).unref?.();
  setTimeout(()=>{if(orderCache.get(order.token)?.id===result.id)orderCache.delete(order.token);},Math.min(ttl+120000,86400000)).unref?.();
  // Sync to Google is strictly outside checkout latency; proof is checked in Apps Script.
  setImmediate(()=>{syncToGoogle(order,result).catch(()=>console.warn('CRM sync deferred; Lava invoice already issued.'));});
  return {url:result.paymentUrl,id:result.id,reused:false};
}
async function syncToGoogle(order,invoice){
  const endpoint=process.env.GAS_API_URL;
  const secret=process.env.GATEWAY_ADMIN_TOKEN;
  if(!endpoint||!secret)return;
  const body={mode:'new_invoice',token:order.token,invoiceId:invoice.id,issuedAt:new Date().toISOString()};
  const payload=JSON.stringify(body);
  const signature=crypto.createHmac('sha256',secret).update(payload).digest('hex');
  await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({body,signature}),signal:AbortSignal.timeout(25000)});
}
function getCookies(req){const out={};for(const part of String(req.headers.cookie||'').split(';')){const i=part.indexOf('=');if(i>0)out[part.slice(0,i).trim()]=part.slice(i+1).trim();}return out;}
async function getBody(req,max=7000){let s='',n=0;for await(const chunk of req){n+=chunk.length;if(n>max)throw Error('Слишком большой запрос');s+=chunk.toString('utf8');}return s;}
function initial(res,s){unpack(s);const nonce=crypto.randomBytes(16).toString('hex');const content='<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>Переход к оплате</title><style>body{background:#f6f7fb;color:#171c32;font:16px system-ui,Arial,sans-serif;text-align:center;padding:11vh 20px}.card{max-width:430px;margin:auto;background:#fff;padding:35px 20px;border-radius:18px}.spin{width:29px;height:29px;border:3px solid #dde4ff;border-top-color:#394cde;border-radius:50%;animation:rotate 1s linear infinite;margin:auto}@keyframes rotate{to{transform:rotate(360deg)}}button{padding:12px 25px;background:#394cde;color:#fff;border:0;border-radius:9px;cursor:pointer;font:inherit}</style></head><body><main class="card"><div class="spin"></div><h2>Переходим к оплате</h2><p>Проверяем счёт и открываем Lava.top.</p><form method="POST" action="/v2/issue" id="go"><input type="hidden" name="o" value="'+escapeHtml(s)+'"><input type="hidden" name="nonce" value="'+nonce+'"><button>Продолжить</button></form></main><script>document.getElementById("go").requestSubmit();</script></body></html>';
  res.writeHead(200,{...HEAD,'Content-Type':'text/html; charset=utf-8','Set-Cookie':'lava_fast_nonce='+nonce+'; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Lax'});res.end(content);
}
function waitingPage(res,waitMs,opaque){
  const ms=Math.min(Math.max(2000,Math.ceil(waitMs)),3600000);
  const target='/v2/pay?o='+encodeURIComponent(opaque);
  const page='<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>Обновляем счёт Lava.top</title><meta http-equiv="refresh" content="'+Math.ceil(ms/1000)+';url='+escapeHtml(target)+'"><style>body{margin:0;background:#f5f6fb;color:#18213a;font:16px/1.5 system-ui,Arial,sans-serif}.card{width:min(440px,calc(100% - 48px));box-sizing:border-box;margin:12vh auto;background:white;border-radius:20px;text-align:center;padding:30px 22px;box-shadow:0 6px 30px #15233a15}h1{font-size:23px}p{color:#4e5871}.time{font-size:28px;font-weight:650;font-variant-numeric:tabular-nums}</style></head><body><main class="card"><h1>Обновляем счёт</h1><p>Предыдущий счёт ещё действует, но Lava.top не позволяет восстановить его ссылку. Чтобы избежать повторной оплаты, новый счёт откроется автоматически после окончания предыдущего.</p><div class="time" id="remaining"></div><p>Страницу можно оставить открытой.</p></main><script>(function(){const until=Date.now()+'+ms+';const to='+JSON.stringify(target)+';function tick(){const s=Math.max(0,Math.ceil((until-Date.now())/1000));document.getElementById("remaining").textContent=Math.floor(s/60)+":"+String(s%60).padStart(2,"0");if(s===0)location.replace(to)}tick();setInterval(tick,1000)})();</script></body></html>';
  res.writeHead(200,{...HEAD,'Content-Type':'text/html; charset=utf-8'});res.end(page);
}
async function issue(req,res){
  if(!String(req.headers['content-type']||'').startsWith('application/x-www-form-urlencoded'))return reply(res,415,'Ошибка запроса','Неверный формат отправки.');
  const params=new URLSearchParams(await getBody(req));
  const nonce=params.get('nonce'),token=params.get('o');
  if(!nonce||nonce!==getCookies(req).lava_fast_nonce)return reply(res,403,'Не удалось начать оплату','Откройте ссылку из сообщения ещё раз.');
  const order=unpack(token);
  if(!lockMap.has(order.token))lockMap.set(order.token,Promise.resolve());
  const prev=lockMap.get(order.token);
  let release;const done=new Promise(resolve=>release=resolve);
  lockMap.set(order.token,done);
  try{
    await prev;
    let result;
    try{result=await checkout(order);}
    catch(e){if(e instanceof AwaitInvoiceExpiration)return waitingPage(res,e.waitMs,token);throw e;}
    if(result.paid)return reply(res,200,'Оплата уже получена','Повторный платёж не требуется.');
    return redirect(res,result.url);
  }finally{release();if(lockMap.get(order.token)===done)lockMap.delete(order.token);}
}
async function sign(req,res){
  if(!stableCompare(req.headers['x-admin-secret'],process.env.GATEWAY_ADMIN_TOKEN))return reply(res,403,'Доступ запрещён','Недостаточно прав');
  if(!String(req.headers['content-type']||'').startsWith('application/json'))return reply(res,415,'Ошибка','Формат должен быть JSON');
  const obj=validateOrder(JSON.parse(await getBody(req,10000)));
  const opaque=pack(obj);
  const url=`https://${req.headers.host}/v2/pay?o=${opaque}`;
  res.writeHead(200,{...HEAD,'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify({url}));
}
async function handle(req,res){
  const url=new URL(req.url,'http://localhost');
  if(url.pathname==='/v2/ready' && req.method==='GET'){
    let store=false;
    try{store=!!redis&&(await redis.ping())==='PONG';}catch(e){store=false;}
    const ready=!!process.env.LAVA_API_KEY && !!process.env.PAYMENT_LINK_KEY && store;
    res.writeHead(ready?200:503,{...HEAD,'Content-Type':'application/json; charset=utf-8'});
    res.end(JSON.stringify({ready,directLavaApi:!!process.env.LAVA_API_KEY,paymentLinkCache:store}));
    return true;
  }
  if(url.pathname==='/v2/pay'&&req.method==='GET'){
    try{initial(res,url.searchParams.get('o')||'');}catch(e){reply(res,404,'Ссылка недействительна','Обратитесь к организатору за новой ссылкой.');}return true;
  }
  if(url.pathname==='/v2/issue'&&req.method==='POST'){
    try{await issue(req,res);}catch(e){console.warn('Direct checkout error:',e.message);if(!res.headersSent)reply(res,409,'Не удалось открыть оплату',e.message);}return true;
  }
  if(url.pathname==='/admin/sign'&&req.method==='POST'){
    try{await sign(req,res);}catch(e){if(!res.headersSent)reply(res,422,'Не удалось подготовить ссылку',e.message);}return true;
  }
  return false;
}
module.exports={handle,_test:{validateOrder,pack,unpack,tag,checkout}};
'use strict';
const http = require('node:http');
const fast = require('./fast.js');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT) || 10000;
const GAS_API_URL = process.env.GAS_API_URL || '';
const TOKEN_RE = /^[a-f0-9]{64}$/i;
const HEADERS = {
  'Cache-Control': 'no-store, private, max-age=0',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self' https://app.lava.top; base-uri 'none'; frame-ancestors 'none'"
};
function html(res, status, content, extra) {
  res.writeHead(status, {...HEADERS,'Content-Type':'text/html; charset=utf-8', ...(extra||{})});
  res.end('<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Оплата обучения</title><style>body{margin:0;background:#f5f6fb;color:#192035;font:16px/1.5 system-ui,-apple-system,Arial,sans-serif}.card{width:min(430px,calc(100% - 48px));margin:12vh auto 0;background:#fff;border-radius:20px;padding:24px;box-shadow:0 10px 40px #1f2c5120;text-align:center}h1{font-size:23px;margin:12px 0}p{color:#5c667c}.spin{width:26px;height:26px;border:3px solid #dfe4ff;border-top-color:#3847de;border-radius:50%;animation:spin 1s linear infinite;margin:22px auto}@keyframes spin{to{transform:rotate(360deg)}}button,a.action{display:block;width:100%;box-sizing:border-box;border:0;border-radius:12px;background:#354bdb;color:#fff;padding:14px;text-decoration:none;font:inherit;font-weight:650;cursor:pointer;margin-top:22px}.small{font-size:13px}</style></head><body><main class="card">'+content+'</main></body></html>');
}
function escapeHtml(s) {return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function validateToken(t){return typeof t==='string' && TOKEN_RE.test(t);}
function cookies(req){
  const out={};const value=String(req.headers.cookie||'');
  for(const item of value.split(';')){const index=item.indexOf('=');if(index>0)out[item.slice(0,index).trim()]=item.slice(index+1).trim();}
  return out;
}
async function bodyParams(req) {
  let total=0,buf='';
  for await (const chunk of req) {
    total+=chunk.length;
    if(total>2048)throw Error('Слишком большой запрос');
    buf+=chunk.toString('utf8');
  }
  return new URLSearchParams(buf);
}
function initialPage(res,token){
  const nonce=crypto.randomBytes(16).toString('hex');
  const content='<div class="spin"></div><h1>Переходим к оплате</h1><p>Создаём свежий счёт Lava.top и автоматически открываем страницу оплаты.</p>'+
    '<form id="start" method="POST" action="/go">'+
    '<input type="hidden" name="t" value="'+escapeHtml(token)+'">'+
    '<input type="hidden" name="nonce" value="'+nonce+'">'+
    '<button type="submit">Продолжить к оплате</button></form>'+
    '<p class="small">Если автоматический переход не сработал, нажмите кнопку.</p>'+
    '<script>document.getElementById("start").requestSubmit();</script>';
  html(res,200,content,{
    'Set-Cookie':'lava_go_nonce='+nonce+'; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Lax'
  });
}
async function checkout(req,res){
  if(!String(req.headers['content-type']||'').startsWith('application/x-www-form-urlencoded')) return html(res,415,'<h1>Неверный формат запроса</h1>');
  const data=await bodyParams(req);const token=data.get('t'),nonce=data.get('nonce');
  const expected=cookies(req).lava_go_nonce;
  if(!validateToken(token)||!nonce||nonce!==expected) return html(res,403,'<h1>Не удалось открыть оплату</h1><p>Откройте ссылку из сообщения ещё раз.</p>');
  if(!GAS_API_URL.startsWith('https://script.google.com/macros/s/')) return html(res,503,'<h1>Оплата временно недоступна</h1><p>Сервис подключения не настроен.</p>');
  try {
    const endpoint=new URL(GAS_API_URL);
    endpoint.searchParams.set('mode','gateway');
    endpoint.searchParams.set('t',token);
    const response=await fetch(endpoint.toString(),{
      method:'GET',redirect:'follow',
      headers:{'Accept':'application/json'},
      signal:AbortSignal.timeout(85000)
    });
    if(!response.ok) throw Error('GAS HTTP '+response.status);
    const data=await response.json();
    if(data && data.paid) return html(res,200,'<h1>Этот платёж уже оплачен</h1><p>Повторная оплата не требуется.</p>');
    if(!data || data.ok!==true || typeof data.url!=='string') {
      const error=(data && typeof data.error==='string') ? data.error : 'Счёт пока не удалось подготовить.';
      return html(res,409,'<h1>Не удалось подготовить оплату</h1><p>'+escapeHtml(error).slice(0,350)+'</p><p class="small">Счёт не создавался повторно без проверки старого платежа.</p>');
    }
    const target=new URL(data.url);
    if(target.protocol!=='https:' || target.hostname!=='app.lava.top') throw Error('Unexpected checkout target');
    res.writeHead(303,{
      ...HEADERS,
      'Location':target.href,
      'Set-Cookie':'lava_go_nonce=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax'
    });
    res.end();
  } catch(e) {
    console.error('Payment gateway failed:',e && e.name ? e.name : 'error');
    html(res,502,'<h1>Сейчас не получается открыть оплату</h1><p>Пожалуйста, откройте исходную ссылку ещё раз или напишите организатору.</p>');
  }
}
const server=http.createServer(async(req,res)=>{
  try {
    if(await fast.handle(req,res)) return;
    const u=new URL(req.url,'http://localhost');
    if(u.pathname==='/health' && req.method==='GET'){
      res.writeHead(200,{...HEADERS,'Content-Type':'text/plain; charset=utf-8'});return res.end('ok');
    }
    if(u.pathname==='/pay' && req.method==='GET'){
      const token=u.searchParams.get('t');
      if(!validateToken(token))return html(res,404,'<h1>Ссылка недействительна</h1><p>Попросите новую ссылку у организатора.</p>');
      return initialPage(res,token);
    }
    if(u.pathname==='/go' && req.method==='POST')return await checkout(req,res);
    return html(res,404,'<h1>Страница не найдена</h1>');
  } catch(err) {
    console.error('Gateway handler failed');
    if(!res.headersSent) html(res,500,'<h1>Ошибка соединения</h1><p>Попробуйте ещё раз.</p>');
    else res.end();
  }
});
server.listen(PORT,'0.0.0.0',()=>console.log('Lava payment gateway started on port '+PORT));

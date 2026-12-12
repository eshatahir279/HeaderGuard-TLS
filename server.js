#!/usr/bin/env node
/* HeaderGuard-TLS local server. Zero dependencies, Node 18+.
 *   node server.js   -> http://127.0.0.1:8787   (env: PORT, HOST, ALLOW_PRIVATE=1 for local testing only) */
'use strict';
const http=require('http'),fs=require('fs'),path=require('path');
const PORT=+process.env.PORT||8787,HOST=process.env.HOST||'127.0.0.1',MAX_BODY=8*1024;
const {audit,limited,userErr,ALLOW_PRIVATE}=require('./lib/core');
const PAGE=path.join(__dirname,'public','index.html');
const CSP="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
http.createServer(async(req,res)=>{
  const send=(c,o,h={})=>{res.writeHead(c,{'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff',...h});res.end(JSON.stringify(o))};
  try{
    const p=new URL(req.url,'http://x').pathname;
    if((req.method==='GET'||req.method==='HEAD')&&(p==='/'||p==='/index.html')){
      res.writeHead(200,{'content-type':'text/html; charset=utf-8','content-security-policy':CSP,'x-content-type-options':'nosniff','referrer-policy':'no-referrer','x-frame-options':'DENY','cache-control':'no-store'});
      return req.method==='HEAD'?res.end():fs.createReadStream(PAGE).pipe(res);
    }
    if(p!=='/api/audit')return send(404,{error:'Not found'});
    if(req.method!=='POST')return send(405,{error:'Use POST'},{allow:'POST'});
    if(!/application\/json/i.test(req.headers['content-type']||''))return send(415,{error:'Send application/json'});
    if(limited(req.socket.remoteAddress))return send(429,{error:'Rate limit reached: 30 audits per minute.'});
    let body='';for await(const c of req){body+=c;if(body.length>MAX_BODY)return send(413,{error:'Request too large'})}
    let j;try{j=JSON.parse(body)}catch{return send(400,{error:'Invalid JSON'})}
    if(typeof j.target!=='string'||!j.target.trim())return send(400,{error:'Missing "target" URL'});
    send(200,await audit(j.target.trim()));
  }catch(e){
    if(e.user)return send(e.status||400,{error:e.message});
    console.error(e);send(500,{error:'Internal error'});
  }
}).listen(PORT,HOST,()=>console.log('HeaderGuard-TLS on http://'+HOST+':'+PORT+(ALLOW_PRIVATE?'  (private targets ALLOWED)':'')));

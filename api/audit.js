/* Vercel serverless function: POST /api/audit {target} */
'use strict';
const {audit,limited}=require('../lib/core');
module.exports=async(req,res)=>{
  const send=(c,o,h={})=>{res.statusCode=c;const H={'content-type':'application/json','cache-control':'no-store','x-content-type-options':'nosniff',...h};for(const k in H)res.setHeader(k,H[k]);res.end(JSON.stringify(o))};
  try{
    if(req.method!=='POST')return send(405,{error:'Use POST'},{allow:'POST'});
    if(!/application\/json/i.test(req.headers['content-type']||''))return send(415,{error:'Send application/json'});
    const ip=(req.headers['x-forwarded-for']||'').split(',')[0].trim()||req.socket.remoteAddress;
    if(limited(ip))return send(429,{error:'Rate limit reached: 30 audits per minute.'});
    let j=req.body;if(typeof j==='string'){try{j=JSON.parse(j)}catch{return send(400,{error:'Invalid JSON'})}}
    if(!j||typeof j.target!=='string'||!j.target.trim()||j.target.length>2048)return send(400,{error:'Missing "target" URL'});
    send(200,await audit(j.target.trim()));
  }catch(e){
    if(e.user)return send(e.status||400,{error:e.message});
    console.error(e);send(500,{error:'Internal error'});
  }
};

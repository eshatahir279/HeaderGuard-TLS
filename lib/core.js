
'use strict';
const http=require('http'),https=require('https'),dns=require('dns').promises,net=require('net'),fs=require('fs'),path=require('path');
const PORT=+process.env.PORT||8787,HOST=process.env.HOST||'127.0.0.1',ALLOW_PRIVATE=process.env.ALLOW_PRIVATE==='1';
const MAX_REDIRECTS=5,TIMEOUT=8000,MAX_BODY=8*1024,ALLOWED_PORTS=new Set([80,443,8080,8443]);
const userErr=(m,status=400)=>Object.assign(new Error(m),{user:true,status});

/* simple per-IP rate limit: 30 audits / minute */
const hits=new Map();
setInterval(()=>hits.clear(),300000).unref();
function limited(ip){const now=Date.now(),a=(hits.get(ip)||[]).filter(t=>now-t<60000);a.push(now);hits.set(ip,a);return a.length>30}

/* SSRF guard: every hop is resolved, checked, then the connection is pinned to the checked address */
function isPrivateIp(ip){
  if(net.isIPv4(ip)){const [a,b]=ip.split('.').map(Number);
    return a===0||a===10||a===127||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===192&&b===0)||(a===198&&(b===18||b===19))||a>=224}
  const v=ip.toLowerCase(),m=v.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if(m)return isPrivateIp(m[1]);
  return v==='::'||v==='::1'||v.startsWith('::ffff:')||/^f[cd]/.test(v)||/^fe[89ab]/.test(v)||v.startsWith('ff');
}
async function resolvePublic(host){
  const list=net.isIP(host)?[{address:host,family:net.isIP(host)}]:await dns.lookup(host,{all:true}).catch(()=>{throw userErr('Host did not resolve.')});
  if(!list.length)throw userErr('Host did not resolve.');
  if(!ALLOW_PRIVATE&&list.some(x=>isPrivateIp(x.address)))throw userErr('Target resolves to a private or reserved address, which is blocked.');
  return list[0];
}
function checkUrl(u){
  if(!/^https?:$/.test(u.protocol))throw userErr('Only http and https targets are supported.');
  if(u.username||u.password)throw userErr('Credentials in URLs are not allowed.');
  if(u.port&&!ALLOWED_PORTS.has(+u.port)&&!ALLOW_PRIVATE)throw userErr('Port '+u.port+' is not allowed. Use 80, 443, 8080 or 8443.');
}

async function fetchOnce(u,legacy=true){
  const secure=u.protocol==='https:',host=u.hostname.replace(/^\[|\]$/g,''),ip=await resolvePublic(host),tls={};
  return new Promise((resolve,reject)=>{
    const req=(secure?https:http).request({
      host,port:u.port||(secure?443:80),path:u.pathname+u.search,method:'GET',agent:false,timeout:TIMEOUT,
      headers:{'user-agent':'HeaderGuard-TLS/1.0','accept':'*/*'},
      lookup:(h,o,cb)=>o&&o.all?cb(null,[{address:ip.address,family:ip.family}]):cb(null,ip.address,ip.family),
      /* audit even bad certs and legacy protocols: we report them instead of refusing */
      ...(secure?(legacy?{rejectUnauthorized:false,minVersion:'TLSv1',ciphers:'DEFAULT@SECLEVEL=0'}:{rejectUnauthorized:false}):{})
    },res=>{
      const out={status:res.statusCode,message:res.statusMessage,version:res.httpVersion,rawHeaders:res.rawHeaders,location:res.headers.location,tls};
      res.destroy();resolve(out);
    });
    req.on('socket',s=>{if(secure)s.once('secureConnect',()=>{
      const v=s.getProtocol(),c=s.getCipher(),cert=s.getPeerCertificate()||{};
      tls.version=v==='TLSv1'?'TLSv1.0':v;tls.cipher=c&&c.name;tls.trusted=s.authorized;tls.authError=s.authorizationError||null;
      tls.certExpires=cert.valid_to||null;tls.certSubject=cert.subject&&cert.subject.CN||null;tls.certIssuer=cert.issuer&&cert.issuer.O||null;
    })});
    req.on('timeout',()=>req.destroy(userErr('Connection timed out.',504)));
    req.on('error',e=>{if(e.user)return reject(e);if(secure&&legacy&&/ERR_SSL|ERR_TLS|EPROTO/.test(e.code||''))return resolve(fetchOnce(u,false));reject(userErr('Could not connect: '+(e.code||e.message),502))});
    req.end();
  });
}

async function audit(target){
  let u;try{u=new URL(/^[a-z]+:\/\//i.test(target)?target:'https://'+target)}catch{throw userErr('That is not a valid URL.')}
  const chain=[];
  for(let i=0;i<=MAX_REDIRECTS;i++){
    checkUrl(u);
    const r=await fetchOnce(u).catch(e=>{if(e.user)throw e;return fetchOnce(u,false)});chain.push({url:u.href,status:r.status});
    if(r.status>=300&&r.status<400&&r.location&&i<MAX_REDIRECTS){u=new URL(r.location,u);continue}
    const lines=['HTTP/'+r.version+' '+r.status+(r.message?' '+r.message:'')];
    if(r.tls.version)lines.push('X-TLS-Version: '+r.tls.version,'X-TLS-Cipher: '+(r.tls.cipher||'unknown'));
    if(r.tls.certExpires)lines.push('X-TLS-Cert-Expires: '+r.tls.certExpires);
    if(r.tls.trusted===false)lines.push('X-TLS-Cert-Trusted: false ('+r.tls.authError+')');
    for(let k=0;k<r.rawHeaders.length;k+=2){if(!/^x-tls-/i.test(r.rawHeaders[k]))lines.push(r.rawHeaders[k]+': '+String(r.rawHeaders[k+1]).replace(/[\r\n]+/g,' '))}
    return {target,finalUrl:u.href,status:r.status,chain,tls:r.tls,rawHeaders:lines.join('\n')};
  }
  throw userErr('Too many redirects.',508);
}


module.exports={audit,limited,userErr,ALLOW_PRIVATE};

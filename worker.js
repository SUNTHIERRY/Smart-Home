const COOKIE = "suntech_admin";
const DATA_KEY = "site-content-v1";
const SESSION_SECONDS = 8 * 60 * 60;
const encoder = new TextEncoder();

function json(data, status=200, headers={}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type":"application/json; charset=utf-8", "cache-control":"no-store", ...headers } });
}
function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
}
function unb64url(value) {
  const padded = value.replace(/-/g,"+").replace(/_/g,"/") + "=".repeat((4-value.length%4)%4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}
async function sign(value, secret) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value))));
}
function safeEqual(a,b) {
  const x=encoder.encode(a), y=encoder.encode(b);
  if(x.length!==y.length)return false;
  let diff=0; for(let i=0;i<x.length;i++)diff|=x[i]^y[i];
  return diff===0;
}
async function makeSession(env) {
  const nonce = new Uint8Array(24); crypto.getRandomValues(nonce);
  const payload = b64url(encoder.encode(JSON.stringify({exp:Math.floor(Date.now()/1000)+SESSION_SECONDS, nonce:b64url(nonce)})));
  return payload+"."+await sign(payload, env.SESSION_SECRET);
}
async function isAdmin(request, env) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="));
  if(!match || !env.SESSION_SECRET)return false;
  const value=match.slice(COOKIE.length+1), parts=value.split(".");
  if(parts.length!==2)return false;
  if(!safeEqual(await sign(parts[0],env.SESSION_SECRET),parts[1]))return false;
  try { return JSON.parse(new TextDecoder().decode(unb64url(parts[0]))).exp > Math.floor(Date.now()/1000); } catch { return false; }
}
function sameOrigin(request) {
  const origin=request.headers.get("Origin");
  if(!origin)return false;
  try { return new URL(origin).host===new URL(request.url).host; } catch { return false; }
}
function cookie(value,maxAge=SESSION_SECONDS) {
  return `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
function validContent(data) {
  if(!data || typeof data!=="object" || Array.isArray(data))return false;
  for(const section of ["texts","images"]) {
    if(data[section]!==undefined && (!data[section] || typeof data[section]!=="object" || Array.isArray(data[section])))return false;
    for(const [key,value] of Object.entries(data[section]||{})) {
      if(key.length>180 || typeof value!=="string" || value.length>100000)return false;
      if(section==="images" && /data:image\//i.test(value))return false;
    }
  }
  return true;
}
export default {
  async fetch(request, env) {
    const url=new URL(request.url);
    if(url.pathname==="/api/login" && request.method==="POST") {
      if(!sameOrigin(request))return json({error:"Invalid request origin"},403);
      const missingSecrets=[!env.ADMIN_PASSWORD?"ADMIN_PASSWORD":null,!env.SESSION_SECRET?"SESSION_SECRET":null].filter(Boolean);
      if(missingSecrets.length)return json({error:"Worker is missing: "+missingSecrets.join(", ")},503);
      let body; try { body=await request.json(); } catch { return json({error:"Invalid JSON"},400); }
      const username=String(body.username||"");
      const password=String(body.password||"");
      if(username!==(env.ADMIN_USERNAME||"sunjiejie") || !safeEqual(password,env.ADMIN_PASSWORD))return json({error:"Incorrect username or password"},401);
      const token=await makeSession(env);
      return json({ok:true},200,{"set-cookie":cookie(token)});
    }
    if(url.pathname==="/api/logout" && request.method==="POST") {
      if(!sameOrigin(request))return json({error:"Invalid request origin"},403);
      return json({ok:true},200,{"set-cookie":cookie("",0)});
    }
    if(url.pathname==="/api/session" && request.method==="GET") {
      return json({authenticated:await isAdmin(request,env)});
    }
    if(url.pathname.startsWith("/media/") && request.method==="GET") {
      if(!env.SITE_IMAGES)return new Response("Image storage is not configured", {status:503});
      const key=url.pathname.slice("/media/".length);
      if(!key.startsWith("site/") || key.includes(".."))return new Response("Not found",{status:404});
      const object=await env.SITE_IMAGES.get(key);
      if(!object)return new Response("Not found",{status:404});
      return new Response(object.body,{headers:{"content-type":object.httpMetadata?.contentType||"application/octet-stream","cache-control":"public, max-age=31536000, immutable","etag":object.httpEtag}});
    }
    if(url.pathname==="/api/upload-image" && request.method==="POST") {
      if(!sameOrigin(request))return json({error:"Invalid request origin"},403);
      if(!await isAdmin(request,env))return json({error:"Authentication required"},401);
      if(!env.SITE_IMAGES)return json({error:"Cloud image storage is not configured"},503);
      const type=(request.headers.get("Content-Type")||"").split(";")[0].trim().toLowerCase();
      const extensions={"image/jpeg":"jpg","image/png":"png","image/webp":"webp","image/gif":"gif"};
      if(!extensions[type])return json({error:"Please upload a JPG, PNG, WEBP or GIF image."},415);
      const bytes=await request.arrayBuffer();
      if(bytes.byteLength===0 || bytes.byteLength>8*1024*1024)return json({error:"Image must be smaller than 8 MB."},413);
      const key="site/"+crypto.randomUUID()+"."+extensions[type];
      await env.SITE_IMAGES.put(key,bytes,{httpMetadata:{contentType:type,cacheControl:"public, max-age=31536000, immutable"}});
      return json({ok:true,url:"/media/"+key});
    }
    if(url.pathname==="/api/site-content" && request.method==="GET") {
      const content=await env.SITE_DATA.get(DATA_KEY,"json");
      return json(content||{texts:{},images:{}});
    }
    if(url.pathname==="/api/site-content" && request.method==="PUT") {
      if(!sameOrigin(request))return json({error:"Invalid request origin"},403);
      if(!await isAdmin(request,env))return json({error:"Authentication required"},401);
      const raw=await request.text();
      if(raw.length>450000)return json({error:"Content is too large. Image files must be uploaded to R2 rather than stored as base64."},413);
      let incoming; try { incoming=JSON.parse(raw); } catch { return json({error:"Invalid JSON"},400); }
      if(!validContent(incoming))return json({error:"Invalid content. Base64 image data is not supported yet; use an existing image URL or path."},400);
      const current=await env.SITE_DATA.get(DATA_KEY,"json")||{texts:{},images:{}};
      const merged={texts:{...(current.texts||{}),...(incoming.texts||{})},images:{...(current.images||{}),...(incoming.images||{})},updatedAt:new Date().toISOString()};
      const serialized=JSON.stringify(merged);
      if(serialized.length>450000)return json({error:"Cloud content exceeds the safe storage limit."},413);
      await env.SITE_DATA.put(DATA_KEY,serialized);
      return json({ok:true,updatedAt:merged.updatedAt});
    }
    return env.ASSETS.fetch(request);
  }
};

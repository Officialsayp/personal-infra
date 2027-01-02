// Public static sites only. No API eligibility checks, credentials, or health data.
const UK_COUNTRIES = new Set(["AD","AE","AF","AG","AL","AM","AO","AR","AT","AU","AW","AX","AZ","BA","BB","BD","BE","BF","BG","BH","BI","BJ","BL","BM","BN","BO","BR","BS","BT","BW","BZ","CA","CD","CF","CG","CH","CI","CL","CM","CO","CR","CV","CY","CZ","DE","DJ","DK","DM","DO","DZ","EC","EE","EG","ER","ES","ET","FI","FJ","FM","FO","FR","GA","GB","GD","GE","GF","GH","GL","GM","GN","GP","GQ","GR","GT","GW","GY","HN","HR","HT","HU","ID","IE","IL","IN","IQ","IS","IT","JM","JO","JP","KE","KG","KH","KI","KM","KN","KR","KW","KY","KZ","LA","LB","LC","LI","LK","LR","LS","LT","LU","LV","LY","MA","MC","MD","ME","MF","MG","MH","MK","ML","MM","MN","MQ","MR","MT","MU","MV","MW","MX","MY","MZ","NA","NC","NE","NG","NI","NL","NO","NP","NR","NZ","OM","PA","PE","PF","PG","PH","PK","PL","PM","PS","PT","PW","PY","QA","RE","RO","RS","RW","SA","SB","SC","SD","SE","SG","SH","SI","SJ","SK","SL","SM","SN","SO","SR","SS","ST","SV","SZ","TD","TF","TG","TH","TJ","TL","TM","TN","TO","TR","TT","TV","TW","TZ","UA","UG","US","UY","UZ","VA","VC","VN","VU","WF","WS","YE","YT","ZA","ZM","ZW"]);
const SITES = Object.freeze({
  "maxzolotoy.com": {zone:"maxzolotoy.com", host:"maxzolotoy.com"},
  "www.maxzolotoy.com": {zone:"maxzolotoy.com", host:"www.maxzolotoy.com"},
  "zolotoy.dev": {zone:"zolotoy.dev", host:"zolotoy.dev"},
  "geo-edge-probe.maxzolotoy.com": {zone:"maxzolotoy.com", host:"maxzolotoy.com", probe:true},
  "geo-edge-probe.zolotoy.dev": {zone:"zolotoy.dev", host:"zolotoy.dev", probe:true}
});
const ALLOWED_HEADERS = ["accept","accept-language","user-agent","if-modified-since","if-none-match","range","if-range"];
const FAIL = new Set([500,502,503,504,520,521,522,523,524,525,526,527,530]);
const BLOCK = /^\/(?:api|sync|admin|auth|login|oauth|account|private|internal)(?:\/|$)/i;
const ACME = /^\/\.well-known\/acme-challenge\/([A-Za-z0-9_-]{20,128})$/;
export const regionFor = country => UK_COUNTRIES.has(country) ? "uk" : "ru";
const error = (code,message) => new Response(message,{status:code,headers:{"Content-Type":"text/plain; charset=utf-8","Cache-Control":"no-store"}});
async function boundedBody(response) {
  if(!response.body || Number(response.headers.get("content-length")||0)>512) { if(response.body) await response.body.cancel(); return null; }
  const reader=response.body.getReader(), chunks=[];
  let size=0;
  try {
    while(true) { const {done,value}=await reader.read(); if(done)break; size+=value.byteLength; if(size>512) {await reader.cancel();return null;} chunks.push(value); }
    const result=new Uint8Array(size); let off=0; for(const b of chunks){result.set(b,off);off+=b.byteLength;} return new TextDecoder().decode(result);
  } finally {reader.releaseLock();}
}
async function challenge(request,site,token,upstream) {
  const dst=new URL("http://"+site.host+"/.well-known/acme-challenge/"+token);
  const responses=await Promise.all(["uk","ru"].map(async region=>{
    try {
      const r=await upstream(dst.toString(),{
        method:"GET",redirect:"manual",signal:AbortSignal.timeout(6000),
        cf:{resolveOverride:region+"-edge-origin."+site.zone,cacheTtl:0,cacheEverything:false}
      });
      if(r.status!==200){if(r.body)await r.body.cancel();return null;}
      const body=await boundedBody(r);
      const value=body?.trimEnd();
      if(!value || !value.startsWith(token+".") || !/^[A-Za-z0-9_-]{43}$/.test(value.slice(token.length+1)))return null;
      return value;
    } catch {return null;}
  }));
  const present=responses.filter(Boolean);
  if(!present.length || new Set(present).size!==1)return error(404,"Challenge not found");
  return new Response(request.method==="HEAD"?null:present[0],{status:200,headers:{"Content-Type":"text/plain; charset=utf-8","Cache-Control":"no-store","X-Robots-Tag":"noindex, nofollow"}});
}
export async function handle(request, upstream=fetch) {
  const incoming = new URL(request.url);
  const site = Object.hasOwn(SITES,incoming.hostname) ? SITES[incoming.hostname] : null;
  if (!site || !["https:","http:"].includes(incoming.protocol)) return error(404,"Not found");
  if (request.method!=="GET" && request.method!=="HEAD") return error(405,"Method not allowed");
  let path;
  try { path=decodeURIComponent(incoming.pathname); } catch { return error(400,"Bad request"); }
  const legacyAuth=site.host==="zolotoy.dev" && /^\/auth(\/+(login|register|profile|sessions|admin))?\/*$/.test(path);
  if ((BLOCK.test(path) && !legacyAuth) || path.includes("\\") || path.startsWith("//")) return error(404,"Not found");
  const acme=ACME.exec(path);
  if(acme) return challenge(request,site,acme[1],upstream);
  if(path.startsWith("/.well-known/acme-challenge/"))return error(404,"Not found");
  const country=request.cf?.country;
  const preferred=regionFor(country);
  const other=preferred==="uk"?"ru":"uk";
  // Form the origin URL from an allowlisted hostname rather than user-supplied host/URL.
  const destination=new URL("https://"+site.host);
  destination.pathname=incoming.pathname;
  destination.search=incoming.search;
  const headers=new Headers();
  for (const key of ALLOWED_HEADERS) { const v=request.headers.get(key); if(v!==null) headers.set(key,v); }
  for(const region of [preferred,other]) {
    const target=region+"-edge-origin."+site.zone;
    try {
      const response=await upstream(destination.toString(),{
        method:request.method,headers,redirect:"manual",
        signal:AbortSignal.timeout(6000),
        cf:{resolveOverride:target,cacheTtl:0,cacheEverything:false}
      });
      if(FAIL.has(response.status)) { if(response.body) await response.body.cancel(); continue; }
      const result=new Response(response.body,response);
      result.headers.set("X-Geo-Origin",region);
      if(!site.probe) return result;
      result.headers.set("X-Geo-Country",typeof country==="string"?country:"unknown");
      result.headers.set("X-Robots-Tag","noindex, nofollow");
      result.headers.set("Cache-Control","no-store");
      return result;
    } catch { /* Retry only the other fixed public static origin. */ }
  }
  return error(503,"Service temporarily unavailable");
}
export default {fetch(request) { return handle(request); }};

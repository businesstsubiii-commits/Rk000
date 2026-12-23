// R K SUPERMART - Cloudflare Pages Advanced Mode _worker.js
// Configure D1 binding: DB -> your D1 database; Secret: SESSION_SECRET. Owner credentials are created once at /setup-owner.
const enc = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{'content-type':'application/json; charset=utf-8', 'cache-control':'no-store', ...headers}});
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0));
async function derive(password, salt) { const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']); return b64(await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:210000,hash:'SHA-256'},key,256)); }
async function sign(payload, secret) { const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']); const body=b64(enc.encode(JSON.stringify(payload))); const sig=b64(await crypto.subtle.sign('HMAC',key,enc.encode(body))); return `${body}.${sig}`; }
async function verify(token, secret) { try { const [body,sig]=token.split('.'); const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']); if(!await crypto.subtle.verify('HMAC',key,unb64(sig),enc.encode(body))) return null; const p=JSON.parse(new TextDecoder().decode(unb64(body))); return p.exp>Date.now()/1000?p:null; } catch { return null; } }
function cookie(name,value,maxAge) { return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`; }
async function currentAdmin(req, env) { const raw=(req.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('rk_session='))?.slice(11); if(!raw)return null; const p=await verify(raw,env.SESSION_SECRET); if(!p)return null; return await env.DB.prepare('SELECT id,email,role,enabled FROM admin_users WHERE id=? AND enabled=1').bind(p.id).first(); }
async function handleApi(request,env) {
 const u=new URL(request.url), path=u.pathname.replace(/^\/api\/?/,'');
 if(request.method==='OPTIONS') return new Response(null,{headers:{'Access-Control-Allow-Origin':u.origin,'Access-Control-Allow-Credentials':'true','Access-Control-Allow-Headers':'Content-Type','Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS'}});
 if(path==='health' && request.method==='GET') return json({ok:true,service:'rk-supermart-cloudflare-d1',database:!!env.DB});
 if(path==='site-state' && request.method==='GET') { const row=await env.DB.prepare("SELECT value,updated_at FROM site_state WHERE id='rk_admin_payload'").first(); return json({value:row?.value?JSON.parse(row.value):{},updatedAt:row?.updated_at||null}); }
 if(path==='bootstrap' && request.method==='POST') {
   const count=await env.DB.prepare('SELECT COUNT(*) AS n FROM admin_users').first();
   if((count?.n||0)!==0)return json({error:'Owner pehle se set hai. Bootstrap band hai.'},409);
   const body=await request.json().catch(()=>({}));
   const username=String(body.username||'').trim().toLowerCase(), password=String(body.password||'');
   if(!/^[a-z0-9._-]{3,40}$/.test(username)||password.length<12)return json({error:'Username 3-40 characters ka ho (a-z, 0-9, dot, _ ya -) aur password minimum 12 characters ka ho.'},400);
   const salt=crypto.getRandomValues(new Uint8Array(16)), hash=await derive(password,salt);
   await env.DB.prepare('INSERT INTO admin_users(id,email,password_hash,salt,role,enabled) VALUES(?,?,?,?,?,1)').bind(crypto.randomUUID(),username,hash,b64(salt),'owner').run();
   return json({ok:true,message:'Owner account created. Ab Admin Login se sign in karein.'});
 }
 if(path==='login' && request.method==='POST') {
   const body=await request.json().catch(()=>({}));
   const username=String(body.username||body.email||'').trim().toLowerCase(), password=String(body.password||'');
   if(!username||!password)return json({error:'Username aur password dono required hain.'},400);
   const row=await env.DB.prepare('SELECT id,email,password_hash,salt,role,enabled FROM admin_users WHERE email=?').bind(username).first();
   if(!row||!row.enabled)return json({error:'Invalid username ya password.'},401);
   const actual=await derive(password,unb64(row.salt));
   if(actual!==row.password_hash)return json({error:'Invalid username ya password.'},401);
   const token=await sign({id:row.id,exp:Math.floor(Date.now()/1000)+28800},env.SESSION_SECRET);
   return json({ok:true,email:row.email,username:row.email,role:row.role},200,{ 'set-cookie':cookie('rk_session',token,28800) });
 }
 if(path==='logout' && request.method==='POST') return json({ok:true},200,{'set-cookie':cookie('rk_session','',0)});
 if(path==='site-state' && request.method==='PUT') {
   const admin=await currentAdmin(request,env);
   if(!admin)return json({error:'Admin session expired. Dobara login karo.'},401);
   const body=await request.json().catch(()=>null);
   if(!body||typeof body.value!=='object'||Array.isArray(body.value))return json({error:'Invalid site payload.'},400);
   const value=JSON.stringify(body.value);
   if(value.length>1800000)return json({error:'Website data 1.8 MB se bada hai. Import ko split karna hoga.'},413);
   await env.DB.prepare("INSERT INTO site_state(id,value,updated_at) VALUES('rk_admin_payload',?,CURRENT_TIMESTAMP) ON CONFLICT(id) DO UPDATE SET value=excluded.value,updated_at=CURRENT_TIMESTAMP").bind(value).run();
   return json({ok:true,updatedAt:new Date().toISOString()});
 }
 if(path==='me' && request.method==='GET') { const admin=await currentAdmin(request,env); return admin?json({authenticated:true,email:admin.email,username:admin.email,role:admin.role}):json({authenticated:false},401); }
 if(path==='admins' && request.method==='GET') {
   const admin=await currentAdmin(request,env);
   if(!admin||admin.role!=='owner')return json({error:'Owner access required.'},403);
   const {results}=await env.DB.prepare('SELECT id,email,role,enabled,created_at FROM admin_users ORDER BY created_at').all();
   return json({admins:results});
 }
 if(path==='admins' && request.method==='POST') {
   const admin=await currentAdmin(request,env);
   if(!admin||admin.role!=='owner')return json({error:'Owner access required.'},403);
   const body=await request.json().catch(()=>({}));
   const username=String(body.username||body.email||'').trim().toLowerCase(), password=String(body.password||'');
   if(!/^[a-z0-9._-]{3,40}$/.test(username)||password.length<12)return json({error:'Valid username aur minimum 12-character password required.'},400);
   const salt=crypto.getRandomValues(new Uint8Array(16)), hash=await derive(password,salt);
   try { await env.DB.prepare('INSERT INTO admin_users(id,email,password_hash,salt,role,enabled) VALUES(?,?,?,?,?,1)').bind(crypto.randomUUID(),username,hash,b64(salt),body.role==='owner'?'owner':'admin').run(); }
   catch { return json({error:'Username pehle se registered hai.'},409); }
   return json({ok:true});
 }
 return json({error:'Not found'},404);
}


// Automatic D1 schema setup: no separate schema.sql file is needed.
let schemaReady;
async function ensureSchema(env) {
  if (!env.DB) throw new Error('D1 binding missing. Add a D1 binding named DB in Pages Settings > Functions > D1 database bindings.');
  if (!schemaReady) {
    schemaReady = (async () => {
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS site_state (
        id TEXT PRIMARY KEY, value TEXT NOT NULL,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`).run();
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_users (
        id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, -- stores admin username (legacy column name)
        password_hash TEXT NOT NULL, salt TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin' CHECK(role IN ('owner','admin')),
        enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`).run();
      await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_admin_users_username ON admin_users(email)').run();
    })().catch(error => { schemaReady = null; throw error; });
  }
  await schemaReady;
}

export default {
  async fetch(request, env, ctx) {
    try { await ensureSchema(env); }
    catch (error) { return new Response('Pages D1 database setup error: ' + error.message, {status: 500}); }
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) return handleApi(request, env);
    if (url.pathname === '/setup-owner') return new Response(`<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><title>R K Supermart Owner Setup</title><main style="font:16px Arial;max-width:420px;margin:10vh auto;padding:24px"><h2>R K SUPERMART Owner Setup</h2><p>Ye sirf pehli baar chalega. Strong password (minimum 12 characters) rakhein.</p><form id=f><p><input name=username type=text minlength=3 maxlength=40 pattern="[a-zA-Z0-9._-]+" placeholder="Owner username" required style="box-sizing:border-box;width:100%;padding:12px"></p><p><input name=password type=password minlength=12 placeholder="Password (12+ characters)" required style="box-sizing:border-box;width:100%;padding:12px"></p><button style="padding:12px 18px">Create Owner Admin</button></form><pre id=m></pre><script>f.onsubmit=async e=>{e.preventDefault();let b=Object.fromEntries(new FormData(f));let r=await fetch('/api/bootstrap',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)});let j=await r.json();m.textContent=j.message||j.error||'Request complete';if(r.ok)f.remove()}</script></main>`,{headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store'}});
    // Pages Advanced Mode serves the website files from the Pages ASSETS binding.
    // The site's index.html is deployed from the public/ directory.
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method Not Allowed', {status:405});
    if (!env.ASSETS) return new Response('Pages ASSETS binding missing. Deploy this project as a Cloudflare Pages project in Advanced Mode.', {status:500});
    return env.ASSETS.fetch(request);
  }
};

const SESSION_DAYS = 7;
const PASSWORD_ITERATIONS = 310000;
const DEFAULT_PERMISSIONS = { read: true, writeData: false, manageAccounts: false, deleteActivity: false };
const ADMIN_PERMISSIONS = { read: true, writeData: true, manageAccounts: true, deleteActivity: true };

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
}
function fail(message, status = 400) { return json({ error: message }, status); }
function b64(bytes) { let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); }
function unb64(value) { return Uint8Array.from(atob(value), c => c.charCodeAt(0)); }
function randomToken(bytes = 32) { const a = crypto.getRandomValues(new Uint8Array(bytes)); return [...a].map(x => x.toString(16).padStart(2, "0")).join(""); }
async function sha256(value) { return b64(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))); }
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(salt), iterations: PASSWORD_ITERATIONS }, key, 256);
  return b64(bits);
}
async function readJson(request) { try { return await request.json(); } catch { return null; } }
function cookieToken(request) {
  const cookie = request.headers.get("Cookie") || "";
  const m = cookie.match(/(?:^|;\s*)aod_session=([A-Za-z0-9]+)/);
  return m?.[1] || null;
}
function cookieHeader(token, maxAge = SESSION_DAYS * 86400) {
  return `aod_session=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
function safeUser(row) {
  let permissions = DEFAULT_PERMISSIONS;
  try { permissions = { ...DEFAULT_PERMISSIONS, ...JSON.parse(row.permissions_json || "{}")} } catch {}
  return { id: row.id, name: row.name, username: row.username, type: row.account_type, permissions };
}
async function audit(env, user, action, detail = "") {
  await env.DB.prepare("INSERT INTO audit_log (id,user_id,username,action,detail,created_at) VALUES (?,?,?,?,?,?)")
    .bind(crypto.randomUUID(), user?.id || null, user?.username || "system", action, String(detail).slice(0, 500), Date.now()).run();
}
async function getUser(request, env) {
  const token = cookieToken(request);
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(`SELECT users.* FROM sessions JOIN users ON users.id=sessions.user_id
    WHERE sessions.token_hash=? AND sessions.expires_at>? AND users.active=1`).bind(tokenHash, Date.now()).first();
  return row ? safeUser(row) : null;
}
function requirePermission(user, permission) { return !!user && !!user.permissions?.[permission]; }
function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  try { return new URL(origin).host === new URL(request.url).host; } catch { return false; }
}

async function handleApi(request, env) {
  if (!sameOrigin(request)) return fail("Origine refusée.", 403);
  const url = new URL(request.url), path = url.pathname, method = request.method;

  if (path === "/api/health" && method === "GET") return json({ ok: true, service: "AOD-MC-GESTION" });

  if (path === "/api/setup" && method === "POST") {
    if (!env.SETUP_KEY) return fail("La clé de configuration initiale n'est pas définie dans Cloudflare.", 503);
    const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first();
    if (Number(count?.n || 0) > 0) return fail("Le compte administrateur initial existe déjà.", 409);
    const body = await readJson(request);
    if (!body || body.setupKey !== env.SETUP_KEY) return fail("Clé de configuration incorrecte.", 403);
    const name = String(body.name || "").trim(), username = String(body.username || "").trim(), password = String(body.password || "");
    if (name.length < 2 || username.length < 3 || !/^[a-zA-Z0-9._-]+$/.test(username) || password.length < 12) return fail("Nom, identifiant ou mot de passe invalide. Le mot de passe doit contenir au moins 12 caractères.");
    const id = crypto.randomUUID(), salt = b64(crypto.getRandomValues(new Uint8Array(16))), hash = await passwordHash(password, salt), now = Date.now();
    try {
      await env.DB.prepare("INSERT INTO users (id,name,username,password_salt,password_hash,account_type,permissions_json,active,created_at,updated_at) VALUES (?,?,?,?,?,'manager',?,1,?,?)")
        .bind(id, name, username, salt, hash, JSON.stringify(ADMIN_PERMISSIONS), now, now).run();
    } catch { return fail("Impossible de créer ce compte. Vérifie que l'identifiant n'est pas déjà utilisé.", 409); }
    await audit(env, { id, username }, "Initial admin created", "Premier compte administrateur");
    return json({ ok: true, message: "Compte administrateur créé. Tu peux maintenant te connecter." }, 201);
  }

  if (path === "/api/login" && method === "POST") {
    const body = await readJson(request);
    const username = String(body?.username || "").trim(), password = String(body?.password || "");
    if (!username || !password) return fail("Saisis ton identifiant et ton mot de passe.");
    const now = Date.now();
    const ipHash = await sha256(request.headers.get("CF-Connecting-IP") || "unknown-client");
    await env.DB.prepare("DELETE FROM login_attempts WHERE attempted_at<?").bind(now - 86400000).run();
    const attempts = await env.DB.prepare("SELECT COUNT(*) AS n FROM login_attempts WHERE ip_hash=? AND attempted_at>?").bind(ipHash, now - 900000).first();
    if (Number(attempts?.n || 0) >= 10) return fail("Trop de tentatives. Réessaie dans 15 minutes.", 429);
    const row = await env.DB.prepare("SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1").bind(username).first();
    const hash = row ? await passwordHash(password, row.password_salt) : "";
    if (!row || hash !== row.password_hash) {
      await env.DB.prepare("INSERT INTO login_attempts (ip_hash,attempted_at) VALUES (?,?)").bind(ipHash, now).run();
      return fail("Identifiant ou mot de passe incorrect.", 401);
    }
    await env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash=?").bind(ipHash).run();
    const token = randomToken(), tokenHash = await sha256(token), loginNow = Date.now(), expires = loginNow + SESSION_DAYS * 86400000;
    await env.DB.prepare("INSERT INTO sessions (id,user_id,token_hash,expires_at,created_at) VALUES (?,?,?,?,?)")
      .bind(crypto.randomUUID(), row.id, tokenHash, expires, loginNow).run();
    await audit(env, safeUser(row), "Login", "Connexion réussie");
    return json({ ok: true }, 200, { "set-cookie": cookieHeader(token) });
  }

  if (path === "/api/logout" && method === "POST") {
    const token = cookieToken(request);
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "set-cookie": cookieHeader("", 0) });
  }

  const user = await getUser(request, env);
  if (path === "/api/me" && method === "GET") return user ? json({ user }) : fail("Connexion requise.", 401);
  if (!user) return fail("Connexion requise.", 401);

  if (path === "/api/state" && method === "GET") {
    if (!requirePermission(user, "read")) return fail("Tu n'as pas l'autorisation de consulter les données.", 403);
    const row = await env.DB.prepare("SELECT payload_json FROM app_state WHERE id=1").first();
    if (!row) return json({ data: { members: [], tx: [], fines: [], stock: [], moves: [], activity: [] }, settings: {} });
    try { return json(JSON.parse(row.payload_json)); } catch { return fail("Les données enregistrées sont illisibles.", 500); }
  }
  if (path === "/api/state" && method === "PUT") {
    if (!requirePermission(user, "writeData")) return fail("Ton compte ne possède pas l'autorisation de modifier les données.", 403);
    const body = await readJson(request);
    if (!body || typeof body !== "object" || !body.data || !Array.isArray(body.data.members) || !Array.isArray(body.data.tx)) return fail("Format de données invalide.");
    const previous = await env.DB.prepare("SELECT payload_json FROM app_state WHERE id=1").first();
    if (previous && !requirePermission(user, "deleteActivity")) {
      let oldActivity=[]; try { oldActivity=JSON.parse(previous.payload_json).data?.activity || []; } catch {}
      const nextIds=new Set((body.data.activity || []).map(a=>String(a.id)));
      if (oldActivity.some(a=>!nextIds.has(String(a.id)))) return fail("La suppression d'entrées du journal nécessite une autorisation distincte.",403);
    }
    const payload = JSON.stringify({ data: body.data, settings: body.settings || {} });
    if (payload.length > 1_500_000) return fail("Sauvegarde trop volumineuse.", 413);
    await env.DB.prepare(`INSERT INTO app_state (id,payload_json,updated_at,updated_by) VALUES (1,?,?,?)
      ON CONFLICT(id) DO UPDATE SET payload_json=excluded.payload_json,updated_at=excluded.updated_at,updated_by=excluded.updated_by`)
      .bind(payload, Date.now(), user.id).run();
    await audit(env, user, "Data updated", "Mise à jour des données du club");
    return json({ ok: true });
  }

  if (path === "/api/users" && method === "GET") {
    if (!requirePermission(user, "manageAccounts")) return fail("Gestion des comptes non autorisée.", 403);
    const result = await env.DB.prepare("SELECT id,name,username,account_type,permissions_json,active FROM users ORDER BY created_at ASC").all();
    return json({ users: (result.results || []).filter(x => x.active).map(x => ({ id:x.id,name:x.name,username:x.username,type:x.account_type,permissions:JSON.parse(x.permissions_json || "{}") })) });
  }
  if (path === "/api/users" && method === "POST") {
    if (!requirePermission(user, "manageAccounts")) return fail("Gestion des comptes non autorisée.", 403);
    const body = await readJson(request), name=String(body?.name||"").trim(), username=String(body?.username||"").trim(), password=String(body?.password||"");
    if (name.length < 2 || username.length < 3 || !/^[a-zA-Z0-9._-]+$/.test(username) || password.length < 12) return fail("Vérifie le nom, l'identifiant (3 caractères minimum) et le mot de passe (12 caractères minimum).");
    const type = body.type === "manager" ? "manager" : "member";
    const permissions = { ...DEFAULT_PERMISSIONS, ...(body.permissions || {}) };
    if (type === "member") permissions.manageAccounts = false;
    const id=crypto.randomUUID(), salt=b64(crypto.getRandomValues(new Uint8Array(16))), hash=await passwordHash(password,salt), now=Date.now();
    try { await env.DB.prepare("INSERT INTO users (id,name,username,password_salt,password_hash,account_type,permissions_json,active,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
      .bind(id,name,username,salt,hash,type,JSON.stringify(permissions),1,now,now).run(); }
    catch { return fail("Cet identifiant est déjà utilisé.",409); }
    await audit(env,user,"Account created",`Compte créé : ${username}`);
    return json({ ok:true,id },201);
  }
  const userMatch = path.match(/^\/api\/users\/([0-9a-f-]+)$/i);
  if (userMatch && method === "PATCH") {
    if (!requirePermission(user, "manageAccounts")) return fail("Gestion des comptes non autorisée.",403);
    const target = await env.DB.prepare("SELECT id,account_type FROM users WHERE id=? AND active=1").bind(userMatch[1]).first();
    if (!target) return fail("Compte introuvable.",404);
    const body=await readJson(request);
    if (body?.permissions && typeof body.permissions === "object") {
      const p={...DEFAULT_PERMISSIONS,...body.permissions};
      if(target.account_type==="member")p.manageAccounts=false;
      await env.DB.prepare("UPDATE users SET permissions_json=?,updated_at=? WHERE id=?").bind(JSON.stringify(p),Date.now(),target.id).run();
      await audit(env,user,"Permissions changed",`Permissions modifiées pour ${target.id}`);
    }
    return json({ok:true});
  }
  if (userMatch && method === "DELETE") {
    if (!requirePermission(user, "manageAccounts")) return fail("Gestion des comptes non autorisée.",403);
    if (userMatch[1] === user.id) return fail("Tu ne peux pas désactiver ton propre compte.",400);
    await env.DB.prepare("UPDATE users SET active=0,updated_at=? WHERE id=?").bind(Date.now(),userMatch[1]).run();
    await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(userMatch[1]).run();
    await audit(env,user,"Account disabled",`Compte désactivé : ${userMatch[1]}`);
    return json({ok:true});
  }

  const activityMatch = path.match(/^\/api\/activity\/([^/]+)$/);
  if (activityMatch && method === "DELETE") {
    if (!requirePermission(user,"deleteActivity")) return fail("Suppression du journal non autorisée.",403);
    const row=await env.DB.prepare("SELECT payload_json FROM app_state WHERE id=1").first();
    if(!row)return fail("Journal introuvable.",404);
    const payload=JSON.parse(row.payload_json), before=(payload.data?.activity||[]).length;
    payload.data.activity=(payload.data.activity||[]).filter(a=>String(a.id)!==decodeURIComponent(activityMatch[1]));
    if(payload.data.activity.length===before)return fail("Entrée introuvable.",404);
    await env.DB.prepare("UPDATE app_state SET payload_json=?,updated_at=?,updated_by=? WHERE id=1").bind(JSON.stringify(payload),Date.now(),user.id).run();
    await audit(env,user,"Activity entry deleted",`Entrée ${activityMatch[1]} supprimée`);
    return json({ok:true});
  }
  return fail("Route API introuvable.",404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try { return await handleApi(request, env); }
      catch (error) { console.error("AOD API error", error); return fail("Erreur interne du serveur.",500); }
    }
    return env.ASSETS.fetch(request);
  }
};

const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');

const PORT = Number(process.env.PORT || 8400);
const DB_HOST = process.env.DB_HOST || 'hoj-mysql';
const DB_PORT = Number(process.env.DB_PORT || 3306);
const DB_USER = process.env.DB_USER || 'root';
const DB_PASSWORD = process.env.DB_PASSWORD || 'hoj123456';
const DB_NAME = process.env.DB_NAME || 'hoj';
const JWT_SECRET = process.env.JWT_SECRET || 'akioi-sso-jwt-secret-2026';
const SSL_CERT = process.env.SSL_CERT || '';
const SSL_KEY = process.env.SSL_KEY || '';

const pool = mysql.createPool({
  host: DB_HOST,
  port: DB_PORT,
  user: DB_USER,
  password: DB_PASSWORD,
  database: DB_NAME,
  charset: 'utf8mb4',
  waitForConnections: true,
  connectionLimit: 10
});

const sessions = new Map(); // sid -> { uid, username, realname, email, avatar, roles, exp }
const authCodes = new Map(); // code -> { uid, clientId, redirectUri, exp }

function md5(str) {
  return crypto.createHash('md5').update(String(str)).digest('hex');
}

function randId(bytes = 24) {
  return crypto.randomBytes(bytes).toString('hex');
}

function isRedirectAllowed(client, redirectUri) {
  if (!client || !redirectUri) return false;
  const list = String(client.redirect_uris || '').split(/[,\r\n]+/).map(s => s.trim()).filter(Boolean);
  return list.some(prefix => redirectUri.startsWith(prefix));
}

function getSession(req) {
  const sid = req.cookies && req.cookies.akioi_sso_sid;
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s || s.exp < Date.now()) {
    sessions.delete(sid);
    return null;
  }
  return s;
}

async function loadUserByUid(uid) {
  const [rows] = await pool.query('SELECT uuid, username, realname, nickname, email, avatar, status FROM user_info WHERE uuid = ? LIMIT 1', [uid]);
  if (!rows.length) return null;
  const u = rows[0];
  const [rRows] = await pool.query('SELECT r.role FROM role r JOIN user_role ur ON ur.role_id = r.id WHERE ur.uid = ?', [uid]);
  u.roles = rRows.map(r => r.role);
  return u;
}

function issueCodeAndRedirect(res, user, clientId, redirectUri, state) {
  const code = randId(20);
  authCodes.set(code, { uid: user.uuid, clientId, redirectUri, exp: Date.now() + 5 * 60 * 1000 });
  const sep = redirectUri.includes('?') ? '&' : '?';
  let url = `${redirectUri}${sep}code=${encodeURIComponent(code)}`;
  if (state) url += `&state=${encodeURIComponent(state)}`;
  return res.redirect(302, url);
}

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// CORS for browser SDK & OIDC discovery
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.get('/akioi-sso-client.js', (req, res) => {
  res.sendFile(__dirname + '/akioi-sso-client.js');
});

app.get('/.well-known/openid-configuration', (req, res) => {
  const proto = req.headers['x-forwarded-proto'] || (SSL_CERT ? 'https' : req.protocol);
  const base = `${proto}://${req.headers.host}`;
  res.json({
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    userinfo_endpoint: `${base}/userinfo`,
    end_session_endpoint: `${base}/logout`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    scopes_supported: ['openid', 'profile', 'email'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic']
  });
});

function renderLoginHtml({ clientName, clientId, redirectUri, state, error, user }) {
  const esc = s => String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  return `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Akioi 统一单点登录 (SSO)</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,#eff6ff,#f8fafc,#ecfeff);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Microsoft YaHei",sans-serif;padding:16px}
.card{width:100%;max-width:400px;background:#fff;border-radius:16px;padding:32px 28px;box-shadow:0 20px 50px rgba(15,23,42,.08);border:1px solid #e2e8f0}
h2{margin:0 0 6px;text-align:center;color:#0f172a;font-size:21px}
.sub{margin:0 0 20px;text-align:center;color:#64748b;font-size:13px}
input{width:100%;height:40px;padding:0 12px;border:1px solid #cbd5e1;border-radius:8px;margin-bottom:12px;font-size:14px}
button{width:100%;height:40px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
button:hover{background:#1d4ed8}
.err{background:#fef2f2;color:#dc2626;border:1px solid #fecaca;padding:8px 10px;border-radius:8px;font-size:13px;margin-bottom:12px}
.ok{background:#ecfdf5;color:#047857;border:1px solid #a7f3d0;padding:12px;border-radius:8px;font-size:13px;text-align:center;margin-bottom:12px}
.links{margin-top:14px;text-align:center;font-size:12px;color:#64748b}
.links a{color:#2563eb;text-decoration:none}
</style></head><body><div class="card">
<h2>Akioi 单点登录中心</h2>
<p class="sub">${clientName ? '正在登录应用：<b>' + esc(clientName) + '</b>' : '使用 Akioi 账号一站式登录全站服务'}</p>
${error ? '<div class="err">' + esc(error) + '</div>' : ''}
${user ? '<div class="ok">当前已登录：<b>' + esc(user.username) + '</b><br><br><a href="/logout">退出登录</a></div>' : `
<form method="POST" action="/login">
  <input type="hidden" name="client_id" value="${esc(clientId)}">
  <input type="hidden" name="redirect_uri" value="${esc(redirectUri)}">
  <input type="hidden" name="state" value="${esc(state)}">
  <input name="username" placeholder="Akioi 用户名" required autofocus>
  <input name="password" type="password" placeholder="密码" required>
  <button type="submit">登录并授权</button>
</form>`}
<div class="links">Powered by Akioi SSO · OAuth2 / OIDC</div>
</div></body></html>`;
}

app.get('/', (req, res) => {
  const user = getSession(req);
  res.send(renderLoginHtml({ user }));
});

app.get('/authorize', async (req, res) => {
  try {
    const clientId = String(req.query.client_id || '').trim();
    const redirectUri = String(req.query.redirect_uri || '').trim();
    const state = String(req.query.state || '');
    let client = null;
    if (clientId) {
      const [rows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
      client = rows[0] || null;
      if (!client) return res.status(400).send(renderLoginHtml({ error: '未注册或已禁用的 client_id' }));
      if (!isRedirectAllowed(client, redirectUri)) {
        return res.status(403).send(renderLoginHtml({ clientName: client.name, error: 'redirect_uri 不在白名单中' }));
      }
    }
    const sess = getSession(req);
    if (sess && client && redirectUri) {
      return issueCodeAndRedirect(res, sess, clientId, redirectUri, state);
    }
    res.send(renderLoginHtml({ clientName: client ? client.name : '', clientId, redirectUri, state, user: client ? null : sess }));
  } catch (e) {
    res.status(500).send('SSO Server Error: ' + e.message);
  }
});

app.post('/login', async (req, res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    const clientId = String(req.body.client_id || '').trim();
    const redirectUri = String(req.body.redirect_uri || '').trim();
    const state = String(req.body.state || '');

    const [rows] = await pool.query('SELECT uuid, username, password, realname, nickname, email, avatar, status FROM user_info WHERE username = ? LIMIT 1', [username]);
    const u = rows[0];
    if (!u || u.status !== 0 || (u.password !== md5(password) && u.password !== password)) {
      return res.status(401).send(renderLoginHtml({ clientId, redirectUri, state, error: '用户名或密码错误' }));
    }
    const fullUser = await loadUserByUid(u.uuid);
    const sid = randId(24);
    sessions.set(sid, { ...fullUser, exp: Date.now() + 24 * 3600 * 1000 });
    res.cookie('akioi_sso_sid', sid, { httpOnly: true, sameSite: 'lax', maxAge: 24 * 3600 * 1000 });

    if (clientId && redirectUri) {
      const [cRows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
      if (cRows[0] && isRedirectAllowed(cRows[0], redirectUri)) {
        return issueCodeAndRedirect(res, fullUser, clientId, redirectUri, state);
      }
    }
    res.redirect('/');
  } catch (e) {
    res.status(500).send('Login Error: ' + e.message);
  }
});

app.post('/token', async (req, res) => {
  try {
    let clientId = req.body.client_id || '';
    let clientSecret = req.body.client_secret || '';
    if ((!clientId || !clientSecret) && req.headers.authorization && req.headers.authorization.startsWith('Basic ')) {
      const decoded = Buffer.from(req.headers.authorization.slice(6), 'base64').toString('utf8');
      const idx = decoded.indexOf(':');
      if (idx > 0) { clientId = decoded.slice(0, idx); clientSecret = decoded.slice(idx + 1); }
    }
    const code = String(req.body.code || '');
    const [cRows] = await pool.query('SELECT * FROM sso_client WHERE client_id = ? AND status = 1 LIMIT 1', [clientId]);
    if (!cRows[0] || cRows[0].client_secret !== clientSecret) {
      return res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client credentials' });
    }
    const entry = authCodes.get(code);
    if (!entry || entry.exp < Date.now() || entry.clientId !== clientId) {
      authCodes.delete(code);
      return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid or expired code' });
    }
    authCodes.delete(code);
    const user = await loadUserByUid(entry.uid);
    const accessToken = jwt.sign({ sub: user.uuid, username: user.username, roles: user.roles }, JWT_SECRET, { expiresIn: '24h' });
    res.json({ access_token: accessToken, token_type: 'Bearer', expires_in: 86400, scope: 'openid profile email' });
  } catch (e) {
    res.status(500).json({ error: 'server_error', error_description: e.message });
  }
});

app.get('/userinfo', async (req, res) => {
  try {
    let token = req.headers.authorization || '';
    if (token.startsWith('Bearer ')) token = token.slice(7).trim();
    if (!token) return res.status(401).json({ error: 'invalid_token' });
    const payload = jwt.verify(token, JWT_SECRET);
    const u = await loadUserByUid(payload.sub);
    if (!u) return res.status(404).json({ error: 'user_not_found' });
    res.json({
      sub: u.uuid,
      preferred_username: u.username,
      username: u.username,
      name: u.realname || u.username,
      nickname: u.nickname || '',
      email: u.email || '',
      picture: u.avatar || '',
      roles: u.roles || []
    });
  } catch (e) {
    res.status(401).json({ error: 'invalid_token' });
  }
});

app.get('/logout', (req, res) => {
  const sid = req.cookies && req.cookies.akioi_sso_sid;
  if (sid) sessions.delete(sid);
  res.clearCookie('akioi_sso_sid');
  const next = req.query.redirect_uri || '/';
  res.redirect(next);
});

if (SSL_CERT && SSL_KEY && fs.existsSync(SSL_CERT) && fs.existsSync(SSL_KEY)) {
  https.createServer({ cert: fs.readFileSync(SSL_CERT), key: fs.readFileSync(SSL_KEY) }, app)
    .listen(PORT, () => console.log(`Akioi SSO (HTTPS) listening on :${PORT}`));
} else {
  http.createServer(app)
    .listen(PORT, () => console.log(`Akioi SSO (HTTP) listening on :${PORT}`));
}
